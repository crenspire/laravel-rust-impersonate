//! Starting, leaving, and reading an impersonation.

use std::fmt;

use laravel::auth::{Access, Auth};
use laravel::axum::extract::FromRequestParts;
use laravel::axum::http::header::REFERER;
use laravel::axum::http::request::Parts;
use laravel::http::Request;
use laravel::session::Session;
use laravel::time::Timestamp;
use serde::Serialize;
use serde_json::Value;

use crate::config::{ImpersonateConfig, is_local_path};
use crate::context::{track, untrack};
use crate::error::ImpersonationError;
use crate::events::{ImpersonationEnded, ImpersonationStarted};
use crate::impersonatable::Impersonatable;

/// The session key under which the package keeps an impersonation: the impersonator's ID
/// (`_impersonate.by`), the page to return to (`.return_to`), and when it started and expires
/// (`.started_at` and `.expires_at`, Unix seconds, `0` for never). The Go package uses the same
/// keys.
pub const SESSION_KEY: &str = "_impersonate";

pub(crate) const BY_KEY: &str = "_impersonate.by";
const RETURN_TO_KEY: &str = "_impersonate.return_to";
const STARTED_AT_KEY: &str = "_impersonate.started_at";
const EXPIRES_AT_KEY: &str = "_impersonate.expires_at";

/// The current request's impersonation, as a handler or middleware argument on routes in the `web`
/// group. `U` is the session guard's user type.
///
/// ```no_run
/// use crenspire_impersonate::Impersonation;
/// use laravel::prelude::*;
/// # use crenspire_impersonate::Impersonatable;
/// # use laravel::auth::{Access, Authenticatable, RememberToken};
/// # use laravel::hash::PasswordHash;
/// # use laravel::model::model;
/// # #[model] #[derive(Authenticatable)] pub struct User { pub id: u64, pub email: String, pub is_admin: bool, #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken> }
/// # impl Impersonatable for User {
/// #     async fn find_by_auth_id(id: &u64) -> laravel::Result<Option<Self>> { User::find(*id).await }
/// #     async fn can_impersonate(&self) -> laravel::Result<Access> { Ok(self.is_admin.into()) }
/// # }
///
/// pub async fn store(impersonation: Impersonation<User>, user: User) -> laravel::Result<Redirect> {
///     impersonation.take(&user).await?;
///
///     Ok(Redirect::to("/dashboard"))
/// }
///
/// pub async fn destroy(impersonation: Impersonation<User>) -> laravel::Result<Redirect> {
///     let back = impersonation.leave().await?;
///
///     Ok(Redirect::to(back))
/// }
/// ```
///
/// On a route without a session, extracting it fails with a `500`.
pub struct Impersonation<U: Impersonatable> {
    auth: Auth<U>,
    session: Session,
    referer: Option<String>,
}

impl<U: Impersonatable> fmt::Debug for Impersonation<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Impersonation")
            .field("active", &self.is_impersonating())
            .finish_non_exhaustive()
    }
}

impl<U: Impersonatable, S: Send + Sync> FromRequestParts<S> for Impersonation<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        let auth = Auth::<U>::from_request_parts(parts, state).await?;
        let session = Session::from_request_parts(parts, state).await?;
        let referer = parts
            .headers
            .get(REFERER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);

        Ok(Self { auth, session, referer })
    }
}

/// Whether the logged-in user may impersonate a target, and who they are.
enum Verdict<U> {
    Allowed(U),
    Refused(laravel::Error),
}

impl<U: Impersonatable> Impersonation<U> {
    /// Builds the impersonation of a request, for middleware written as a [`Middleware`] impl,
    /// which receive the request whole.
    ///
    /// [`Middleware`]: laravel::http::Middleware
    ///
    /// # Errors
    ///
    /// Fails when the request has no session, or no session guard for `U`.
    pub async fn of(request: Request) -> laravel::Result<Self> {
        let (mut parts, _body) = request.into_http().into_parts();

        Self::from_request_parts(&mut parts, &()).await
    }

    /// Logs the logged-in user in as `target`, so the session acts as `target` until
    /// [`leave`](Self::leave). The logged-in user must pass
    /// [`can_impersonate`](Impersonatable::can_impersonate), and `target` must pass
    /// [`can_be_impersonated_by`](Impersonatable::can_be_impersonated_by).
    ///
    /// `take` stores the impersonator's ID and the page to return to (the `Referer`, or else the
    /// session's previous URL) in the session, then logs `target` in with
    /// [`Auth::login`] without remembering them, which gives the session a new ID and leaves the
    /// impersonator's remember cookie alone. It adds the impersonator's ID to the context and
    /// dispatches [`ImpersonationStarted`].
    ///
    /// # Errors
    ///
    /// Fails with [`ImpersonationError::Disabled`] (`404`) when the package is off, a `401` for a
    /// guest, [`ImpersonationError::Nested`] while already impersonating,
    /// [`ImpersonationError::SelfImpersonation`] for the logged-in user themselves, or the
    /// abilities' denial (`403` unless the [`Access`] says otherwise). Also fails when an ability
    /// or the login fails.
    pub async fn take(&self, target: &U) -> laravel::Result<()> {
        let impersonator = match self.check(target).await? {
            Verdict::Allowed(impersonator) => impersonator,
            Verdict::Refused(error) => return Err(error),
        };

        let ttl_minutes = laravel::config().section::<ImpersonateConfig>().ttl_minutes;
        let now = laravel::now().timestamp().as_second();
        let expires = if ttl_minutes == 0 {
            0
        } else {
            let ttl = i64::try_from(ttl_minutes.saturating_mul(60)).unwrap_or(i64::MAX);
            now.saturating_add(ttl)
        };
        self.session.put(BY_KEY, impersonator.auth_id());
        self.session.put(RETURN_TO_KEY, self.return_url());
        self.session.put(STARTED_AT_KEY, now);
        self.session.put(EXPIRES_AT_KEY, expires);

        if let Err(error) = self.auth.login(target).await {
            self.session.forget(SESSION_KEY);
            return Err(error);
        }
        track(&impersonator.auth_id());

        dispatch(ImpersonationStarted {
            impersonator,
            impersonated: target.clone(),
        })
        .await;

        Ok(())
    }

    /// Whether the logged-in user may impersonate `target` now, for showing an "Impersonate"
    /// button only to those who may press it.
    ///
    /// # Errors
    ///
    /// Fails when loading the user or an ability fails. A denial is `Ok(false)`.
    pub async fn can_take(&self, target: &U) -> laravel::Result<bool> {
        Ok(matches!(self.check(target).await?, Verdict::Allowed(_)))
    }

    /// Ends the impersonation: logs the impersonator back in (with [`Auth::login`], again without
    /// touching remember cookies, and with a new session ID), removes the impersonation from the
    /// session and the context, dispatches [`ImpersonationEnded`], and returns the page that the
    /// impersonation started from.
    ///
    /// If the impersonator's account no longer exists, `leave` logs the session out of this device
    /// instead and returns `/`.
    ///
    /// # Errors
    ///
    /// Fails with [`ImpersonationError::NotImpersonating`] (`409`) when the session isn't
    /// impersonating anyone, or when finding the impersonator or logging them in fails.
    pub async fn leave(&self) -> laravel::Result<String> {
        self.end(false).await
    }

    /// Ends the session on this device only. Unlike [`Auth::logout`], it doesn't give the user a
    /// new remember token, so the impersonated user's remember cookies on their own devices keep
    /// working. Laravel Rust 0.3 has no public logout for one device, so this invalidates the
    /// session, which drops the login from the next request on.
    fn logout_this_device(&self) -> laravel::Result<()> {
        self.session.invalidate()
    }

    /// Logs the session out. While impersonating, it logs out only this device by invalidating the
    /// session, so the impersonated user's remember cookies on their own devices keep working, and dispatches [`ImpersonationEnded`]. Otherwise it calls
    /// [`Auth::logout`]. Call it from your logout handler in place of `auth.logout()`.
    ///
    /// # Errors
    ///
    /// Fails as [`Auth::logout`] does, or when finding the impersonator fails.
    pub async fn logout(&self) -> laravel::Result<()> {
        let Some(id) = self.impersonator_id() else {
            return self.auth.logout().await;
        };
        let impersonated = self.auth.user().await?;
        let impersonator = U::find_by_auth_id(&id).await?;

        self.logout_this_device()?;
        untrack();
        dispatch(ImpersonationEnded {
            impersonator,
            impersonated,
            expired: false,
        })
        .await;

        Ok(())
    }

    /// Whether the session is impersonating someone.
    #[must_use]
    pub fn is_impersonating(&self) -> bool {
        self.session.has(BY_KEY)
    }

    /// The impersonator's ID, or `None` when the session isn't impersonating anyone.
    #[must_use]
    pub fn impersonator_id(&self) -> Option<U::Id> {
        self.session.get(BY_KEY)
    }

    /// Loads the impersonator with [`Impersonatable::find_by_auth_id`], or returns `None` when
    /// the session isn't impersonating anyone or their account no longer exists.
    ///
    /// # Errors
    ///
    /// Fails when finding the user fails.
    pub async fn impersonator(&self) -> laravel::Result<Option<U>> {
        match self.impersonator_id() {
            Some(id) => U::find_by_auth_id(&id).await,
            None => Ok(None),
        }
    }

    /// The impersonation's [`State`], for views and Inertia pages.
    #[must_use]
    pub fn state(&self) -> State {
        State::of::<U>(&self.session)
    }

    /// Ends the impersonation, for [`leave`](Self::leave) and for the middleware once it expired.
    pub(crate) async fn end(&self, expired: bool) -> laravel::Result<String> {
        let Some(id) = self.impersonator_id() else {
            return Err(ImpersonationError::NotImpersonating.into());
        };
        let return_to = self
            .session
            .get::<String>(RETURN_TO_KEY)
            .filter(|url| is_on_this_site(url))
            .unwrap_or_else(|| "/".to_owned());
        let impersonated = self.auth.user().await?;
        let impersonator = U::find_by_auth_id(&id).await?;

        self.session.forget(SESSION_KEY);
        untrack();

        let Some(impersonator) = impersonator else {
            self.logout_this_device()?;
            dispatch(ImpersonationEnded {
                impersonator: None,
                impersonated,
                expired,
            })
            .await;

            return Ok("/".to_owned());
        };

        self.auth.login(&impersonator).await?;
        dispatch(ImpersonationEnded {
            impersonator: Some(impersonator),
            impersonated,
            expired,
        })
        .await;

        Ok(return_to)
    }

    /// Checks everything `take` needs, returning a refusal rather than failing, so that
    /// [`can_take`](Self::can_take) can answer `false`.
    async fn check(&self, target: &U) -> laravel::Result<Verdict<U>> {
        if !laravel::config().section::<ImpersonateConfig>().enabled {
            return Ok(Verdict::Refused(ImpersonationError::Disabled.into()));
        }
        let Some(impersonator) = self.auth.user().await? else {
            return Ok(Verdict::Refused(laravel::abort(401)));
        };
        if self.is_impersonating() {
            return Ok(Verdict::Refused(ImpersonationError::Nested.into()));
        }
        if impersonator.auth_id() == target.auth_id() {
            return Ok(Verdict::Refused(ImpersonationError::SelfImpersonation.into()));
        }

        let access = impersonator.can_impersonate().await?;
        if !access.allowed() {
            return Ok(Verdict::Refused(refusal(access)));
        }
        let access = target.can_be_impersonated_by(&impersonator).await?;
        if !access.allowed() {
            return Ok(Verdict::Refused(refusal(access)));
        }

        Ok(Verdict::Allowed(impersonator))
    }

    /// The page the request came from, as a path: its `Referer` when that is on this site, else
    /// the session's previous URL, else `/`.
    fn return_url(&self) -> String {
        self.referer
            .clone()
            .filter(|referer| is_on_this_site(referer))
            .or_else(|| self.session.previous_url())
            .map_or_else(|| "/".to_owned(), |url| path_of(&url))
    }
}

/// The path, query and fragment of `url`, so a full URL on this site is stored as a local path.
fn path_of(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    match rest.find(['/', '?', '#']) {
        Some(start) if rest[start..].starts_with('/') => rest[start..].to_owned(),
        Some(start) => format!("/{}", &rest[start..]),
        None => "/".to_owned(),
    }
}

/// The error that a denied [`Access`] renders as.
fn refusal(access: Access) -> laravel::Error {
    match access.authorize() {
        Err(error) => error,
        Ok(()) => laravel::abort(403),
    }
}

/// Whether `url` is a path on this host, or a full URL on this application's origin.
fn is_on_this_site(url: &str) -> bool {
    if is_local_path(url) {
        return true;
    }
    let origin = laravel::url::to("/");

    url == origin
        || url
            .strip_prefix(origin.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Dispatches an event, reporting its listeners' errors rather than returning them.
async fn dispatch<E: Send + Sync + 'static>(event: E) {
    if let Err(error) = laravel::event::dispatch(event).await {
        laravel::report(error);
    }
}

/// The impersonation of a request, for views and Inertia pages. Pages receive it as
/// `{"active": true, "impersonator_id": 1, "started_at": "...", "expires_at": "...", "leave_url": "..."}`,
/// or `{"active": false}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct State {
    /// Whether the session is impersonating a user.
    pub active: bool,
    /// The impersonator's ID, as the session stores it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impersonator_id: Option<Value>,
    /// When the impersonation started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// When the middleware ends the impersonation, or `None` when it has no TTL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// The URL of the [`leave`](crate::leave) route, or `None` when the application didn't turn the
    /// package's routes on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leave_url: Option<String>,
}

impl State {
    /// The state that `session` holds, for user type `U`.
    #[must_use]
    pub fn of<U: Impersonatable>(session: &Session) -> Self {
        let Some(id) = session.get::<Value>(BY_KEY).filter(|id| !id.is_null()) else {
            return Self::default();
        };
        let at = |key: &str| {
            session
                .get::<i64>(key)
                .filter(|seconds| *seconds > 0)
                .and_then(|seconds| Timestamp::from_second(seconds).ok())
        };

        Self {
            active: true,
            impersonator_id: Some(id),
            started_at: at(STARTED_AT_KEY),
            expires_at: at(EXPIRES_AT_KEY),
            leave_url: laravel::url::route(crate::routes::leave::<U>, ()).ok(),
        }
    }

    /// Whether the impersonation's TTL has passed.
    pub(crate) fn expired(&self) -> bool {
        self.expires_at
            .is_some_and(|expires| laravel::now().timestamp().as_second() >= expires.as_second())
    }
}

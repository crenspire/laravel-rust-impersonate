//! The middleware that follows impersonations, and the one that protects routes from them.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use laravel::http::{IntoResponse, Method, Middleware, Next, Redirect, Request, Response};
use serde_json::Value;

use crate::config::ImpersonateConfig;
use crate::context::track;
use crate::error::ImpersonationError;
use crate::impersonatable::Impersonatable;
use crate::impersonation::{BY_KEY, Impersonation, State};

/// Follows the session's impersonation on every `web` request. The service provider appends it
/// to the `web` group, so applications don't add it themselves.
///
/// While the session impersonates someone, it adds the impersonator's ID to the context (hidden,
/// and under `IMPERSONATE_LOG_KEY`), so log lines and the jobs that the request dispatches record
/// who is really acting, and shares the [`State`] with views as `impersonation`. Once the
/// impersonation's TTL has passed, or the package is turned off, it ends the impersonation as
/// [`Impersonation::leave`] does and redirects the browser to the page the impersonation
/// started from (with a `303` for non-`GET` requests), so a form that was open as the
/// impersonated user can't be submitted as the impersonator.
pub struct ImpersonationMiddleware<U> {
    user: PhantomData<fn() -> U>,
}

impl<U> ImpersonationMiddleware<U> {
    /// Returns the middleware.
    #[must_use]
    pub const fn new() -> Self {
        Self { user: PhantomData }
    }
}

impl<U> Default for ImpersonationMiddleware<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> Clone for ImpersonationMiddleware<U> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for ImpersonationMiddleware<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ImpersonationMiddleware")
    }
}

impl<U: Impersonatable> Middleware for ImpersonationMiddleware<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Ok(session) = request.session().cloned() else {
            return Ok(next.run(request).await);
        };
        let Some(id) = session.get::<Value>(BY_KEY).filter(|id| !id.is_null()) else {
            return Ok(next.run(request).await);
        };

        let state = State::of::<U>(&session);
        let enabled = laravel::config().section::<ImpersonateConfig>().enabled;
        if !enabled || state.expired() {
            let safe = *request.method() == Method::GET || *request.method() == Method::HEAD;
            let to = Impersonation::<U>::of(request).await?.end(true).await?;
            let redirect = if safe {
                Redirect::to(to)
            } else {
                Redirect::to(to).status(303)
            };

            return Ok(redirect.into_response());
        }

        track(&id);
        laravel::view::share("impersonation", &state);

        Ok(next.run(request).await)
    }
}

/// Keeps impersonators away from routes that only the account's owner should use, such as
/// changing the password, the email address, or billing details:
///
/// ```no_run
/// use crenspire_impersonate::ProtectFromImpersonation;
/// # use laravel::routing::Router;
/// # async fn update_password() {}
///
/// # fn routes(route: &mut Router) {
/// route.middleware(ProtectFromImpersonation::new()).group(|route| {
///     route.put("/settings/password", update_password);
/// });
/// # }
/// ```
///
/// While the session is impersonating, the request fails with
/// [`ImpersonationError::Protected`] (`403`), or is redirected to the path that
/// [`redirect_to`](Self::redirect_to) set.
#[derive(Debug, Clone, Default)]
pub struct ProtectFromImpersonation {
    redirect: Option<Arc<str>>,
}

impl ProtectFromImpersonation {
    /// Returns the middleware, which refuses impersonated requests with a `403`.
    #[must_use]
    pub const fn new() -> Self {
        Self { redirect: None }
    }

    /// Redirects impersonated requests to `path` instead of refusing them.
    #[must_use]
    pub fn redirect_to(path: impl Into<Arc<str>>) -> Self {
        Self {
            redirect: Some(path.into()),
        }
    }
}

impl Middleware for ProtectFromImpersonation {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let impersonating = request.session().is_ok_and(|session| session.has(BY_KEY));
        if !impersonating {
            return Ok(next.run(request).await);
        }
        match &self.redirect {
            Some(path) => Ok(Redirect::to(path.to_string()).into_response()),
            None => Err(ImpersonationError::Protected.into()),
        }
    }
}

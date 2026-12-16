//! User impersonation for [Laravel Rust](https://github.com/laravel/rust-framework), in the
//! spirit of `lab404/laravel-impersonate`: trusted users, such as support staff, log in as
//! another user and return to their own account afterwards.
//!
//! Implement [`Impersonatable`] for your user type, then register the provider in `src/app.rs`
//! next to the session guard:
//!
//! ```no_run
//! # mod app {
//! # use crenspire_impersonate::Impersonatable;
//! # use laravel::auth::{Access, Authenticatable, RememberToken};
//! # use laravel::hash::PasswordHash;
//! # use laravel::model::model;
//! # #[model] #[derive(Authenticatable)] pub struct User { pub id: u64, pub email: String, pub is_admin: bool, #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken> }
//! # impl Impersonatable for User {
//! #     async fn find_by_auth_id(id: &u64) -> laravel::Result<Option<Self>> { User::find(*id).await }
//! #     async fn can_impersonate(&self) -> laravel::Result<Access> { Ok(self.is_admin.into()) }
//! # }
//! # }
//! # use app::User;
//! use crenspire_impersonate::ImpersonateServiceProvider;
//! use laravel::{Application, model};
//!
//! Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(ImpersonateServiceProvider::<User>::new());
//!     })
//!     .with_auth(|auth, _| {
//!         auth.session::<model::Users<User>>();
//!     });
//! ```
//!
//! Handlers start and end impersonations through the [`Impersonation`] extractor, and any code
//! reads the state with [`is_impersonating`] and [`impersonator_id`]. Protect owner-only routes
//! with [`ProtectFromImpersonation`], show the `impersonate::banner` view, and share
//! [`State`] with Inertia pages.
//!
//! # Configuration
//!
//! [`ImpersonateConfig`] reads these environment variables, which the Go package shares:
//!
//! | Variable | Default | Meaning |
//! | --- | --- | --- |
//! | `IMPERSONATE_ENABLED` | `true` | Turns impersonation on. |
//! | `IMPERSONATE_TTL` | `0` | Minutes an impersonation lasts; `0` for no limit. |
//! | `IMPERSONATE_ROUTES` | `false` | Registers `POST /impersonate/{id}` and `POST /impersonate/leave`. |
//! | `IMPERSONATE_TAKE_REDIRECT` | `/` | Where the take route redirects. |
//! | `IMPERSONATE_LEAVE_REDIRECT` | none | Where the leave route redirects, instead of back. |
//! | `IMPERSONATE_LOG_KEY` | `impersonator` | The context key that puts the impersonator's ID on log lines. |
//!
//! The package targets Laravel Rust 0.3, which is in beta, and may need changes when the framework
//! releases breaking changes.

#![warn(missing_docs)]

mod config;
mod context;
mod error;
mod events;
mod impersonatable;
mod impersonation;
mod middleware;
mod routes;

use std::fmt;
use std::marker::PhantomData;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use self::config::ImpersonateConfig;
pub use self::context::{HIDDEN_KEY, impersonator_id, is_impersonating};
pub use self::error::ImpersonationError;
pub use self::events::{ImpersonationEnded, ImpersonationStarted};
pub use self::impersonatable::Impersonatable;
pub use self::impersonation::{Impersonation, SESSION_KEY, State};
pub use self::middleware::{ImpersonationMiddleware, ProtectFromImpersonation};
pub use self::routes::{leave, take};

/// The package's service provider for user type `U`. Register it in `src/app.rs` with
/// `with_providers`.
///
/// It reads [`ImpersonateConfig`], registers the `impersonate` view namespace, appends
/// [`ImpersonationMiddleware`] to the `web` group, and registers [`take`] and [`leave`] when
/// `IMPERSONATE_ROUTES` is on.
pub struct ImpersonateServiceProvider<U> {
    user: PhantomData<fn() -> U>,
}

impl<U> ImpersonateServiceProvider<U> {
    /// Returns the provider.
    #[must_use]
    pub const fn new() -> Self {
        Self { user: PhantomData }
    }
}

impl<U> Default for ImpersonateServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for ImpersonateServiceProvider<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ImpersonateServiceProvider")
    }
}

impl<U: Impersonatable> ServiceProvider for ImpersonateServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.views().namespace("impersonate", laravel::embed!("resources/views"));
        app.middleware().web(|web| {
            web.append(ImpersonationMiddleware::<U>::new());
        });

        let config = app.config().section::<ImpersonateConfig>();
        let routes = config.enabled && config.routes;
        if routes {
            app.routing().web(routes::routes::<U>);
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<ImpersonateConfig>().clone();
        let redirects = [
            ("IMPERSONATE_TAKE_REDIRECT", Some(config.take_redirect.as_str())),
            ("IMPERSONATE_LEAVE_REDIRECT", config.leave_redirect.as_deref()),
        ];
        for (name, path) in redirects {
            if let Some(path) = path
                && !config::is_local_path(path)
            {
                return Err(laravel::abort_with(
                    500,
                    format!("{name} is `{path}`: set it to a path on this application, like /dashboard"),
                ));
            }
        }

        Ok(())
    }
}

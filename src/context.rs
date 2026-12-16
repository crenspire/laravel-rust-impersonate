//! The impersonator's ID in the context, for log lines, jobs, and code without a request.

use laravel::auth::Authenticatable;
use laravel::context::{self, Context};
use serde::Serialize;
use serde_json::Value;

use crate::config::ImpersonateConfig;

/// The hidden context value (see `laravel::context::add_hidden`) that carries the impersonator's
/// ID through an impersonated request and into the jobs it dispatches.
pub const HIDDEN_KEY: &str = "impersonator";

/// Whether the current request is impersonating a user, or the current job was dispatched by an
/// impersonated request. Returns `false` outside the application.
///
/// It reads the context that [`ImpersonationMiddleware`](crate::ImpersonationMiddleware) fills, so
/// on a route it reflects the session from the start of the request, updated by
/// [`Impersonation::take`](crate::Impersonation::take) and
/// [`Impersonation::leave`](crate::Impersonation::leave) during it.
#[must_use]
pub fn is_impersonating() -> bool {
    Context::current().is_some() && context::get_hidden::<Value>(HIDDEN_KEY).is_some_and(|id| !id.is_null())
}

/// The ID of the user who is impersonating in the current request or job, or `None` when no one
/// is (or outside the application):
///
/// ```no_run
/// # #[derive(Clone)] pub struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = u64;
/// #     fn auth_id(&self) -> u64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// if let Some(admin_id) = crenspire_impersonate::impersonator_id::<User>() {
///     // Record that an admin did this...
/// }
/// ```
#[must_use]
pub fn impersonator_id<U: Authenticatable>() -> Option<U::Id> {
    Context::current()?;
    context::get_hidden(HIDDEN_KEY)
}

/// Adds the impersonator's ID to the context: hidden, for jobs and [`impersonator_id`], and under
/// the configured log key, for log lines.
pub(crate) fn track(id: &impl Serialize) {
    if Context::current().is_none() {
        return;
    }
    context::add_hidden(HIDDEN_KEY, id);
    let key = log_key();
    if !key.is_empty() {
        context::add(&key, id);
    }
}

/// Removes what [`track`] added.
pub(crate) fn untrack() {
    if Context::current().is_none() {
        return;
    }
    context::forget_hidden(HIDDEN_KEY);
    let key = log_key();
    if !key.is_empty() {
        context::forget(&key);
    }
}

fn log_key() -> String {
    laravel::config().section::<ImpersonateConfig>().log_key.clone()
}

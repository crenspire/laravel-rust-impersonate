//! The package's errors.

use laravel::errors::Status;

/// An impersonation that can't start or end, or a route it may not use.
///
/// A handler that returns one with `?` responds with the variant's status and message. To check
/// for one, downcast the `laravel::Error`:
///
/// ```no_run
/// use crenspire_impersonate::ImpersonationError;
///
/// # fn example(error: laravel::Error) {
/// if let Some(ImpersonationError::Nested) = error.downcast_ref::<ImpersonationError>() {
///     // Leave first...
/// }
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Status)]
pub enum ImpersonationError {
    /// `IMPERSONATE_ENABLED` is off.
    #[error("Impersonation is turned off.")]
    #[status(404)]
    Disabled,

    /// A user tried to impersonate themselves.
    #[error("You can't impersonate yourself.")]
    #[status(403)]
    SelfImpersonation,

    /// The session is already impersonating someone: leave first, then impersonate the next user.
    #[error("Leave the current impersonation before impersonating someone else.")]
    #[status(403)]
    Nested,

    /// The session isn't impersonating anyone, so there is nothing to leave.
    #[error("You aren't impersonating anyone.")]
    #[status(409)]
    NotImpersonating,

    /// [`ProtectFromImpersonation`](crate::ProtectFromImpersonation) refused an impersonated
    /// request.
    #[error("This action isn't available while impersonating a user.")]
    #[status(403)]
    Protected,
}

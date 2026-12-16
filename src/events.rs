//! The events that impersonation dispatches.
//!
//! Listen for them like any other event, naming your user type:
//!
//! ```no_run
//! use crenspire_impersonate::ImpersonationStarted;
//! use laravel::Application;
//! use laravel::event::Event;
//! # #[derive(Clone)] pub struct User { pub id: u64 }
//!
//! Application::configure().with_events(|events, _| {
//!     events.listen(|event: Event<ImpersonationStarted<User>>| async move {
//!         println!("{} is impersonating {}", event.impersonator.id, event.impersonated.id);
//!     });
//! });
//! ```
//!
//! The package reports listener errors rather than returning them, as Laravel does for its own
//! authentication events, because the session has already changed when they run.

/// Dispatched once [`Impersonation::take`](crate::Impersonation::take) has logged the
/// impersonator in as another user.
#[derive(Clone, Debug)]
pub struct ImpersonationStarted<U> {
    /// The user who started impersonating.
    pub impersonator: U,
    /// The user being impersonated, who is now the logged-in user.
    pub impersonated: U,
}

/// Dispatched once an impersonation ends: [`Impersonation::leave`](crate::Impersonation::leave)
/// logged the impersonator back in, [`Impersonation::logout`](crate::Impersonation::logout) logged
/// the session out, or the middleware ended an expired impersonation.
#[derive(Clone, Debug)]
pub struct ImpersonationEnded<U> {
    /// The user who was impersonating, or `None` when their account no longer exists.
    pub impersonator: Option<U>,
    /// The user who was impersonated, or `None` when their account no longer exists.
    pub impersonated: Option<U>,
    /// Whether the impersonation ended because its TTL passed or the package was turned off.
    pub expired: bool,
}

//! What a user type provides to be impersonated.

use std::future::Future;

use laravel::auth::{Access, Authenticatable};

/// A user type that can impersonate and be impersonated. Implement it for your `User`:
///
/// ```no_run
/// use crenspire_impersonate::Impersonatable;
/// use laravel::auth::{Access, Authenticatable, RememberToken};
/// use laravel::hash::PasswordHash;
/// use laravel::model::model;
///
/// #[model]
/// #[derive(Authenticatable)]
/// pub struct User {
///     pub id: u64,
///     pub email: String,
///     pub is_admin: bool,
///     #[serde(skip)]
///     pub password: PasswordHash,
///     #[serde(skip)]
///     pub remember_token: Option<RememberToken>,
/// }
///
/// impl Impersonatable for User {
///     async fn find_by_auth_id(id: &u64) -> laravel::Result<Option<Self>> {
///         User::find(*id).await
///     }
///
///     async fn can_impersonate(&self) -> laravel::Result<Access> {
///         Ok(self.is_admin.into())
///     }
///
///     async fn can_be_impersonated_by(&self, _impersonator: &Self) -> laravel::Result<Access> {
///         Ok(if self.is_admin { Access::deny("Admins can't be impersonated.") } else { Access::allow() })
///     }
/// }
/// ```
///
/// Whatever these abilities decide, nobody can impersonate themselves or start a second
/// impersonation while one is running.
pub trait Impersonatable: Authenticatable {
    /// Finds the user with this ID, as [`Authenticatable::auth_id`] returns it, or `None` when
    /// there is none. The take route and [`Impersonation::leave`](crate::Impersonation::leave)
    /// use it. Apply the same conditions as your [`UserProvider`](laravel::auth::UserProvider),
    /// such as leaving out suspended accounts.
    ///
    /// # Errors
    ///
    /// Fails when the user can't be looked up, such as when the database is down.
    fn find_by_auth_id(id: &Self::Id) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;

    /// Whether this user may impersonate others. There is no default: an application decides who
    /// may impersonate, such as administrators or support staff.
    ///
    /// # Errors
    ///
    /// Fails when the check fails, such as a query inside it; the request then fails with a `500`.
    fn can_impersonate(&self) -> impl Future<Output = laravel::Result<Access>> + Send;

    /// Whether `impersonator` may impersonate this user. Every user may be impersonated by
    /// default; deny it for administrators, for example.
    ///
    /// # Errors
    ///
    /// Fails when the check fails.
    fn can_be_impersonated_by(&self, impersonator: &Self) -> impl Future<Output = laravel::Result<Access>> + Send {
        let _ = impersonator;
        async { Ok(Access::allow()) }
    }
}

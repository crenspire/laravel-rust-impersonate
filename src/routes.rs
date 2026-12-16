//! The routes that `IMPERSONATE_ROUTES` turns on.

use laravel::auth::Authenticate;
use laravel::config::Section;
use laravel::http::Redirect;
use laravel::routing::{Params, Router};

use crate::config::ImpersonateConfig;
use crate::impersonatable::Impersonatable;
use crate::impersonation::Impersonation;

/// Registers the package's routes behind [`Authenticate`].
pub(crate) fn routes<U: Impersonatable>(route: &mut Router) {
    route.middleware(Authenticate).group(|route| {
        route.post("/impersonate/leave", leave::<U>);
        route.post("/impersonate/{id}", take::<U>);
    });
}

/// `POST /impersonate/{id}`: impersonates the user whose ID is `{id}` with
/// [`Impersonation::take`], then redirects to `IMPERSONATE_TAKE_REDIRECT`. Answers `404` when no
/// user has that ID. Link to it with `route!(crenspire_impersonate::take::<User>, user.id)`.
///
/// # Errors
///
/// Fails as [`Impersonation::take`] does.
pub async fn take<U: Impersonatable>(
    impersonation: Impersonation<U>,
    config: Section<ImpersonateConfig>,
    Params(id): Params<U::Id>,
) -> laravel::Result<Redirect> {
    let Some(target) = U::find_by_auth_id(&id).await? else {
        return Err(laravel::abort(404));
    };
    impersonation.take(&target).await?;

    Ok(Redirect::to(config.take_redirect.clone()))
}

/// `POST /impersonate/leave`: ends the impersonation with [`Impersonation::leave`], then
/// redirects to `IMPERSONATE_LEAVE_REDIRECT`, or else to the page the impersonation started from.
///
/// # Errors
///
/// Fails as [`Impersonation::leave`] does.
pub async fn leave<U: Impersonatable>(
    impersonation: Impersonation<U>,
    config: Section<ImpersonateConfig>,
) -> laravel::Result<Redirect> {
    let back = impersonation.leave().await?;

    Ok(Redirect::to(config.leave_redirect.clone().unwrap_or(back)))
}

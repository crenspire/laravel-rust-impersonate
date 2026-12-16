mod common;

use common::user;
use crenspire_impersonate::{ImpersonationEnded, ImpersonationStarted};
use laravel::event;
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn admins_can_impersonate_and_leave(app: Application) -> laravel::Result<()> {
    let admin = user("Admin", true).await?;
    let taylor = user("Taylor", false).await?;
    let events = event::fake()
        .only::<ImpersonationStarted<common::User>>()
        .only::<ImpersonationEnded<common::User>>();

    let login = app.post(&format!("/login/{}", admin.id)).await;
    login.assert_ok().assert_authenticated_as(&admin);

    let taken = app
        .post(&format!("/impersonate/{}", taylor.id))
        .from("/admin/users")
        .with_cookies_from(&login)
        .await;
    taken
        .assert_redirect_to("/")
        .assert_authenticated_as(&taylor)
        .assert_session_has("_impersonate.by", admin.id)
        .assert_session_has("_impersonate.return_to", "/admin/users")
        .assert_cookie_missing("remember_web");
    events.assert_dispatched::<ImpersonationStarted<common::User>>();

    let page = app.get("/whoami").with_cookies_from(&taken).await;
    page.assert_ok().assert_see(&format!("{}|{}", taylor.id, admin.id));

    let left = app.post("/impersonate/leave").with_cookies_from(&taken).await;
    left.assert_redirect_to("/admin/users")
        .assert_authenticated_as(&admin)
        .assert_session_missing("_impersonate");
    events.assert_dispatched::<ImpersonationEnded<common::User>>();

    app.get("/whoami")
        .with_cookies_from(&left)
        .await
        .assert_see(&format!("{}|", admin.id));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn only_allowed_users_can_impersonate(app: Application) -> laravel::Result<()> {
    let admin = user("Admin", true).await?;
    let other_admin = user("Other", true).await?;
    let taylor = user("Taylor", false).await?;
    let abigail = user("Abigail", false).await?;

    let as_taylor = app.post(&format!("/login/{}", taylor.id)).await;
    app.post(&format!("/impersonate/{}", abigail.id))
        .with_cookies_from(&as_taylor)
        .await
        .assert_forbidden();

    let as_admin = app.post(&format!("/login/{}", admin.id)).await;
    for target in [other_admin.id, admin.id] {
        app.post(&format!("/impersonate/{target}"))
            .with_cookies_from(&as_admin)
            .await
            .assert_forbidden();
    }
    app.post("/impersonate/999999")
        .with_cookies_from(&as_admin)
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn impersonation_cannot_be_nested(app: Application) -> laravel::Result<()> {
    let admin = user("Admin", true).await?;
    let taylor = user("Taylor", false).await?;
    let abigail = user("Abigail", false).await?;

    let login = app.post(&format!("/login/{}", admin.id)).await;
    let taken = app
        .post(&format!("/impersonate/{}", taylor.id))
        .with_cookies_from(&login)
        .await;
    app.post(&format!("/impersonate/{}", abigail.id))
        .with_cookies_from(&taken)
        .await
        .assert_forbidden();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn leaving_without_impersonating_is_a_conflict(app: Application) -> laravel::Result<()> {
    let admin = user("Admin", true).await?;
    let login = app.post(&format!("/login/{}", admin.id)).await;

    app.post("/impersonate/leave")
        .with_cookies_from(&login)
        .await
        .assert_status(409);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn protected_routes_refuse_impersonators(app: Application) -> laravel::Result<()> {
    let admin = user("Admin", true).await?;
    let taylor = user("Taylor", false).await?;

    let login = app.post(&format!("/login/{}", admin.id)).await;
    app.put("/settings/password")
        .with_cookies_from(&login)
        .await
        .assert_ok();

    let taken = app
        .post(&format!("/impersonate/{}", taylor.id))
        .with_cookies_from(&login)
        .await;
    app.put("/settings/password")
        .with_cookies_from(&taken)
        .await
        .assert_forbidden();

    Ok(())
}

fn app_with_ttl() -> Application {
    common::configure().with_env("IMPERSONATE_TTL", "30").create()
}

#[laravel::test(app = app_with_ttl)]
async fn impersonation_expires_after_the_ttl(app: Application) -> laravel::Result<()> {
    let admin = user("Admin", true).await?;
    let taylor = user("Taylor", false).await?;

    let login = app.post(&format!("/login/{}", admin.id)).await;
    let taken = app
        .post(&format!("/impersonate/{}", taylor.id))
        .from("/admin/users")
        .with_cookies_from(&login)
        .await;

    app.travel(29.minutes());
    let still = app.get("/whoami").with_cookies_from(&taken).await;
    still.assert_see(&format!("{}|{}", taylor.id, admin.id));

    app.travel(2.minutes());
    app.get("/whoami")
        .with_cookies_from(&still)
        .await
        .assert_redirect_to("/admin/users")
        .assert_authenticated_as(&admin)
        .assert_session_missing("_impersonate");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_out_while_impersonating_ends_it(app: Application) -> laravel::Result<()> {
    let admin = user("Admin", true).await?;
    let taylor = user("Taylor", false).await?;

    let login = app.post(&format!("/login/{}", admin.id)).await;
    let taken = app
        .post(&format!("/impersonate/{}", taylor.id))
        .with_cookies_from(&login)
        .await;
    app.post("/logout")
        .with_cookies_from(&taken)
        .await
        .assert_redirect_to("/")
        .assert_guest()
        .assert_session_missing("_impersonate");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_banner_shows_only_while_impersonating(app: Application) -> laravel::Result<()> {
    let admin = user("Admin", true).await?;
    let taylor = user("Taylor", false).await?;

    let login = app.post(&format!("/login/{}", admin.id)).await;
    app.get("/banner")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_dont_see("You are impersonating");

    let taken = app
        .post(&format!("/impersonate/{}", taylor.id))
        .with_cookies_from(&login)
        .await;
    app.get("/banner")
        .with_cookies_from(&taken)
        .await
        .assert_ok()
        .assert_see("You are impersonating another user")
        .assert_see("/impersonate/leave");

    Ok(())
}

#[laravel::test]
async fn an_external_take_redirect_stops_the_application() {
    let error = common::configure()
        .with_env("IMPERSONATE_TAKE_REDIRECT", "https://evil.example")
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("IMPERSONATE_TAKE_REDIRECT"), "{error}");
}

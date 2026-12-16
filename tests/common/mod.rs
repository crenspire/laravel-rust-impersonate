//! The test application: a `User` model, the users table, and routes that log users in and read
//! the impersonation.

#![allow(dead_code, reason = "each test crate uses a part of the helpers")]

use crenspire_impersonate::{Impersonatable, ImpersonateServiceProvider, Impersonation, ProtectFromImpersonation};
use laravel::auth::{Access, Auth, Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::view::View;

laravel::db::migrations!(pub fn migrations = "tests/migrations");

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: u64,
    pub name: String,
    pub email: String,
    pub is_admin: bool,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Impersonatable for User {
    async fn find_by_auth_id(id: &u64) -> laravel::Result<Option<Self>> {
        User::find(*id).await
    }

    async fn can_impersonate(&self) -> laravel::Result<Access> {
        Ok(self.is_admin.into())
    }

    async fn can_be_impersonated_by(&self, _impersonator: &Self) -> laravel::Result<Access> {
        Ok(if self.is_admin {
            Access::deny("Admins can't be impersonated.")
        } else {
            Access::allow()
        })
    }
}

async fn login(auth: Auth<User>, Params(id): Params<u64>) -> laravel::Result<&'static str> {
    let user = User::find(id).await?.ok_or_else(|| laravel::abort(404))?;
    auth.login(&user).await?;

    Ok("ok")
}

async fn whoami(auth: Auth<User>) -> laravel::Result<String> {
    let id = auth.id().await?.map(|id| id.to_string()).unwrap_or_default();
    let impersonator = crenspire_impersonate::impersonator_id::<User>()
        .map(|id| id.to_string())
        .unwrap_or_default();

    Ok(format!("{id}|{impersonator}"))
}

async fn logout(impersonation: Impersonation<User>) -> laravel::Result<Redirect> {
    impersonation.logout().await?;

    Ok(Redirect::to("/"))
}

async fn banner() -> View {
    view("impersonate::banner", data! {})
}

async fn changed() -> &'static str {
    "changed"
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("IMPERSONATE_ROUTES", "true"),
        ])
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::<User>::new());
        })
        .with_migrations(migrations())
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/login/{id}", login);
                route.post("/logout", logout);
                route.get("/whoami", whoami);
                route.get("/banner", banner);
                route
                    .put("/settings/password", changed)
                    .middleware(ProtectFromImpersonation::new());
            });
        })
        .refresh_database()
}

pub fn create() -> Application {
    configure().create()
}

/// Creates a user named `name`.
pub async fn user(name: &str, is_admin: bool) -> laravel::Result<User> {
    create!(User {
        name,
        email: format!("{}@example.com", name.to_lowercase()),
        is_admin,
        password: "password",
    })
    .await
}

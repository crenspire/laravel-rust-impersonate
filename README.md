# Impersonate for Laravel Rust

<!-- crenspire:header -->
![Laravel Rust 0.3](https://img.shields.io/badge/Laravel%20Rust-0.3-ff2d20) ![Rust 1.99+](https://img.shields.io/badge/rust-1.99%2B-dea584) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Go: [crenspire/laravel-go-impersonate](https://github.com/crenspire/laravel-go-impersonate).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-rust-impersonate](https://crenspire.github.io/laravel-rust-impersonate/)

`crenspire-impersonate` lets trusted users, such as support staff, log in as another user of a [Laravel Rust](https://github.com/laravel/rust-framework) application and return to their own account afterwards. It is the Rust counterpart of `github.com/crenspire/laravel-go-impersonate` for Laravel Go (same session keys and environment variables) and of `lab404/laravel-impersonate`.

> [!NOTE]
> This crate targets Laravel Rust **0.3** (beta). The framework may change between releases, so pin a version and check the changelog when you upgrade.

## Installation

```shell
cargo add crenspire-impersonate
```

Until the crate is published on crates.io, add it from GitHub instead:

```shell
cargo add crenspire-impersonate --git https://github.com/crenspire/laravel-rust-impersonate
```

Implement `Impersonatable` for your user and register the provider next to the session guard in `src/app.rs`:

```rust
use crenspire_impersonate::{Impersonatable, ImpersonateServiceProvider};
use laravel::auth::Access;
use laravel::{Application, model};

impl Impersonatable for User {
    async fn find_by_auth_id(id: &u64) -> laravel::Result<Option<Self>> {
        User::find(*id).await
    }

    async fn can_impersonate(&self) -> laravel::Result<Access> {
        Ok(self.is_admin.into())
    }

    // Optional; everyone may be impersonated by default.
    async fn can_be_impersonated_by(&self, _admin: &Self) -> laravel::Result<Access> {
        Ok(if self.is_admin { Access::deny("Admins can't be impersonated.") } else { Access::allow() })
    }
}

Application::configure()
    .with_providers(|providers| {
        providers.add(ImpersonateServiceProvider::<User>::new());
    })
    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>();
    })
```

The provider appends `ImpersonationMiddleware` to the `web` group for you. Nobody can impersonate themselves or start a second impersonation while one runs.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `IMPERSONATE_ENABLED` | `true` | Turns impersonation on. When off, `take` fails with a `404`, the routes aren't registered, and running impersonations end on their next request. |
| `IMPERSONATE_TTL` | `0` | Minutes an impersonation lasts; the next request after that ends it. `0` means no limit. |
| `IMPERSONATE_ROUTES` | `false` | Registers `POST /impersonate/{id}` (`crenspire_impersonate::take`) and `POST /impersonate/leave` (`crenspire_impersonate::leave`). |
| `IMPERSONATE_TAKE_REDIRECT` | `/` | Where the take route redirects. Must be a local path. |
| `IMPERSONATE_LEAVE_REDIRECT` | (back to where it started) | Where the leave route redirects. Must be a local path. |
| `IMPERSONATE_LOG_KEY` | `impersonator` | The context key that puts the impersonator's ID on log lines; empty to leave it off. |

Override in code with `config.section_mut::<ImpersonateConfig>()` in `with_config`.

## Usage

```rust
use crenspire_impersonate::Impersonation;

pub async fn store(impersonation: Impersonation<User>, user: User) -> laravel::Result<Redirect> {
    impersonation.take(&user).await?;
    Ok(Redirect::to("/dashboard"))
}

pub async fn destroy(impersonation: Impersonation<User>) -> laravel::Result<Redirect> {
    Ok(Redirect::to(impersonation.leave().await?))
}
```

`take` stores the impersonator's ID and the return page (the `Referer`, else the session's previous URL) in the session, then calls `auth.login(&target)` without `remember`, which regenerates the session ID and never touches remember cookies. `leave` logs the impersonator back in the same way. In your logout handler call `impersonation.logout()` instead of `auth.logout()`, so the impersonated user's remember cookies on their own devices survive.

With the routes on, link to them with `route!(crenspire_impersonate::take::<User>, user.id)` and `route!(crenspire_impersonate::leave::<User>, ())`.

Read the state anywhere:

```rust
crenspire_impersonate::is_impersonating();          // bool, in requests and jobs
crenspire_impersonate::impersonator_id::<User>();   // Option<u64>
impersonation.impersonator().await?;                // Option<User>
impersonation.can_take(&user).await?;               // for "Impersonate" buttons
```

### Protecting routes

```rust
route.middleware(ProtectFromImpersonation::new()).group(|route| {
    route.put("/settings/password", settings::update_password);
});
```

Impersonated requests get a `403`, or a redirect with `ProtectFromImpersonation::redirect_to("/settings")`.

### Banner and Inertia

`{% include "impersonate::banner" %}` renders a banner with a **Leave impersonation** button while impersonating. Override it in `resources/views/vendor/impersonate/banner.html`; it reads the `impersonation` value that the middleware shares with views.

For Inertia, share the state from your middleware's `share`:

```rust
let impersonation = crenspire_impersonate::State::of::<User>(request.session()?);
Ok(props! { "impersonation" => impersonation })
```

### Events, logs, and jobs

`ImpersonationStarted<U>` and `ImpersonationEnded<U>` (with `expired`) are dispatched; listener errors are reported, not returned. `take`/`leave` use `auth.login`, so `LoggedIn` fires too. While impersonating, the middleware adds the impersonator's ID to the context (`impersonator` on log lines, and the hidden `impersonator` value), which queued jobs inherit.

## Testing

```shell
cargo test
```

The tests use SQLite in memory.

## Roadmap

- A quiet login that doesn't fire `LoggedIn`, once the framework offers one.
- Policy-function abilities (`#[policy]`) as an alternative to the `Impersonatable` methods.

## More packages

This package is one of crenspire's community packages for Laravel Rust. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).

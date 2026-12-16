//! The package's settings, read from `IMPERSONATE_*` environment variables.

use laravel::config::Section;

/// The package's configuration section.
///
/// Every field reads an environment variable. An application may change the settings in code from
/// `with_config`, which runs after the package's provider:
///
/// ```no_run
/// use crenspire_impersonate::ImpersonateConfig;
/// use laravel::Application;
///
/// Application::configure().with_config(|config, _| {
///     config.section_mut::<ImpersonateConfig>().ttl_minutes = 30;
/// });
/// ```
#[derive(Debug, Clone, Section)]
pub struct ImpersonateConfig {
    /// Whether impersonation is on. When it is off, [`Impersonation::take`](crate::Impersonation::take)
    /// fails with a `404`, the routes aren't registered, and the middleware ends any impersonation
    /// still stored in a session.
    #[env("IMPERSONATE_ENABLED", default = true)]
    pub enabled: bool,

    /// How many minutes an impersonation lasts before the middleware ends it on the next request.
    /// `0` means it lasts until the user leaves or the session ends.
    #[env("IMPERSONATE_TTL", default = 0)]
    pub ttl_minutes: u64,

    /// Whether to register `POST /impersonate/{id}` ([`take`](crate::take)) and
    /// `POST /impersonate/leave` ([`leave`](crate::leave)) in the `web` group.
    #[env("IMPERSONATE_ROUTES", default = false)]
    pub routes: bool,

    /// Where the take route sends the browser once it is logged in as the other user.
    #[env("IMPERSONATE_TAKE_REDIRECT", default = "/")]
    pub take_redirect: String,

    /// Where the leave route sends the browser once the impersonator is back. Unless set, the
    /// browser returns to the page that the impersonation started from.
    #[env("IMPERSONATE_LEAVE_REDIRECT")]
    pub leave_redirect: Option<String>,

    /// The context key (see `laravel::context::add`) that carries the impersonator's ID on every
    /// log line of an impersonated request and of the jobs it dispatches. An empty key keeps the
    /// ID out of log lines; jobs still receive it as the hidden value [`HIDDEN_KEY`](crate::HIDDEN_KEY).
    #[env("IMPERSONATE_LOG_KEY", default = "impersonator")]
    pub log_key: String,
}

/// Whether browsers read `path` as a path on this host. They read `//evil.example` and
/// `/\evil.example` as another host.
pub(crate) fn is_local_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && !path.starts_with("/\\") && !path.contains(['\t', '\r', '\n'])
}

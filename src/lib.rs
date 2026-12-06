//! Apache denylist sink for `laravel-rust-scanner-guard`: every banned IP and `ip_blocklist` entry as an Apache `Require not ip` line.

use std::path::PathBuf;

use laravel::config::{Config, Env};
use laravel::container::Container;
use laravel::foundation::ServiceProvider;
use laravel_rust_scanner_guard::{
    DenylistEntry, DenylistSink, ScannerGuard, SinkFuture, comment, sync_file,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApacheConfig {
    /// `SCANNER_GUARD_APACHE_PATH`, default `storage/app/scanner-guard/apache-denylist.conf` (relative to
    /// the working directory). Include it from the server config.
    pub path: PathBuf,
    /// `SCANNER_GUARD_APACHE_RELOAD_COMMAND`, e.g. `sudo apachectl graceful`. `None` = no reload.
    pub reload_command: Option<String>,
}

impl Default for ApacheConfig {
    fn default() -> Self {
        Self {
            path: "storage/app/scanner-guard/apache-denylist.conf".into(),
            reload_command: None,
        }
    }
}

/// A `<RequireAll>` block: `Require all granted` plus a `Require not ip` per entry, comments on
/// their own line (Apache reads a trailing one as an IP).
#[must_use]
pub fn contents(entries: &[DenylistEntry]) -> String {
    if entries.is_empty() {
        return "# nothing banned\n".into();
    }
    let lines: Vec<String> = entries
        .iter()
        .map(|entry| format!("\t{}\n\tRequire not ip {}", comment(entry), entry.ip))
        .collect();
    // `Require not` alone can't succeed, it needs a positive sibling.
    format!(
        "<RequireAll>\n\tRequire all granted\n{}\n</RequireAll>\n",
        lines.join("\n")
    )
}

pub struct ApacheSink {
    config: ApacheConfig,
}

impl ApacheSink {
    #[must_use]
    pub fn new(config: ApacheConfig) -> Self {
        Self { config }
    }
}

impl DenylistSink for ApacheSink {
    fn name(&self) -> &str {
        "apache"
    }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(async move {
            sync_file(
                &self.config.path,
                &contents(entries),
                self.config.reload_command.as_deref(),
            )
        })
    }
}

/// Reads `SCANNER_GUARD_APACHE_*` and adds [`ApacheSink`] to the registered `ScannerGuard`.
pub struct ScannerGuardApacheServiceProvider;

impl ServiceProvider for ScannerGuardApacheServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let filled = |name: &str| env.get::<String>(name).filter(|v| !v.trim().is_empty());
        config.set(ApacheConfig {
            path: filled("SCANNER_GUARD_APACHE_PATH")
                .map_or_else(|| ApacheConfig::default().path, PathBuf::from),
            reload_command: filled("SCANNER_GUARD_APACHE_RELOAD_COMMAND"),
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<ApacheConfig>().clone();
        app.resolve::<ScannerGuard>()
            .await?
            .add_sink(ApacheSink::new(config));
        Ok(())
    }
}

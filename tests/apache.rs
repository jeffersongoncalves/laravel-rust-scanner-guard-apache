use laravel::config::Env;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_scanner_guard::{DenylistEntry, ScannerGuard, ScannerGuardServiceProvider};
use laravel_rust_scanner_guard_apache::{ScannerGuardApacheServiceProvider, contents};
use laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider;

#[test]
fn file_contents() {
    let at: Timestamp = "2026-11-20T10:00:00Z".parse().unwrap();
    let entries = [
        DenylistEntry {
            ip: "185.177.72.0/24".into(),
            reason: "static".into(),
            expires_at: None,
        },
        DenylistEntry {
            ip: "203.0.113.7".into(),
            reason: "scanner_path".into(),
            expires_at: Some(at),
        },
    ];
    assert_eq!(
        contents(&entries),
        "<RequireAll>\n\tRequire all granted\n\t# static\n\tRequire not ip 185.177.72.0/24\n\t# scanner_path, expires 2026-11-20T10:00:00Z\n\tRequire not ip 203.0.113.7\n</RequireAll>\n"
    );
    assert_eq!(contents(&[]), "# nothing banned\n");
}

#[tokio::test]
async fn the_provider_adds_the_sink() {
    let dir = std::env::temp_dir().join(format!("sg-apache-{}", std::process::id()));
    let path = dir.join("denylist.conf");
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("SCANNER_GUARD_APACHE_PATH", path.to_str().unwrap()),
        ]))
        .with_providers(|providers| {
            providers.add(VisitorFingerprintServiceProvider);
            providers.add(ScannerGuardServiceProvider);
            providers.add(ScannerGuardApacheServiceProvider);
        })
        .create();
    let guard = app.resolve::<ScannerGuard>().await;
    let sinks = guard.sinks();
    assert_eq!(sinks.len(), 1);
    assert_eq!(sinks[0].name(), "apache");

    let entry = DenylistEntry {
        ip: "203.0.113.7".into(),
        reason: "static".into(),
        expires_at: None,
    };
    sinks[0].sync(&[entry]).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "<RequireAll>\n\tRequire all granted\n\t# static\n\tRequire not ip 203.0.113.7\n</RequireAll>\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

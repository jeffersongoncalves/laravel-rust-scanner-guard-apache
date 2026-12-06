![Laravel Rust Scanner Guard Apache](banners/laravel-rust-scanner-guard-apache.png)



# Laravel Rust Scanner Guard Apache

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-scanner-guard-apache?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-apache/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-scanner-guard-apache/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-apache/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-scanner-guard-apache?style=flat-square)](LICENSE.md)



Apache denylist sink for [laravel-rust-scanner-guard](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard). Writes every banned IP and `ip_blocklist` entry as an Apache `Require not ip` line, so banned scanners are rejected by Apache before they reach the app.



```apache

<RequireAll>

	Require all granted

	# static

	Require not ip 185.177.72.0/24

	# scanner_path, expires 2026-11-20T10:00:00Z

	Require not ip 203.0.113.7

</RequireAll>

```



Rust port of [jeffersongoncalves/laravel-scanner-guard-apache](https://github.com/jeffersongoncalves/laravel-scanner-guard-apache). Same file, same lines, same env vars.



> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.



## Installation



```toml

[dependencies]

laravel-rust-scanner-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard" }

laravel-rust-scanner-guard-apache = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-apache" }

```



```rust

Application::configure()

    .with_providers(|providers| {

        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);

        providers.add(laravel_rust_scanner_guard::ScannerGuardServiceProvider);

        providers.add(laravel_rust_scanner_guard_apache::ScannerGuardApacheServiceProvider);

    })

```



`IncludeOptional` the file from a `<Location "/">` in your virtual host:



```apache

<Location "/">

    IncludeOptional /var/www/app/storage/app/scanner-guard/apache-denylist.conf

</Location>

```



`scanner-guard:sync-denylist` now runs every minute, and right after every ban, unban and blocklist change.



## Configuration



| Env | Default | Meaning |

|---|---|---|

| `SCANNER_GUARD_APACHE_PATH` | `storage/app/scanner-guard/apache-denylist.conf` | Relative to the app's working directory |

| `SCANNER_GUARD_APACHE_RELOAD_COMMAND` | — | e.g. `sudo apachectl graceful` |



The file is only rewritten when its content changes, through a temp file renamed over the target, so Apache never reads a half-written list. Apache only re-reads the file on reload: the command runs after a write, never otherwise. A non-zero exit is logged, never returned, and every sync runs it again until it succeeds (a `.reload` file next to the list marks it). The app's user must be allowed to run it without a password (sudoers).



### Behind a proxy or CDN



`Require not ip` matches the connection's address. Behind Cloudflare or a load balancer, restore the client IP first with `mod_remoteip` (`RemoteIPHeader CF-Connecting-IP` + `RemoteIPTrustedProxy`), trusting only the proxy's ranges. Otherwise the denylist never matches a visitor.



## Testing



```bash

cargo test

```



## License



The MIT License (MIT). See [LICENSE](LICENSE.md).


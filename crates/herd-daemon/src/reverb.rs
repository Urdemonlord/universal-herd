//! Reverb per project (protocol 1.21): Laravel Reverb
//! websocket server for one Laravel project.
//!
//! Reverb is a Laravel package, not a global binary. Herd
//! never installs it into a project. Detection is
//! `laravel/reverb` in `composer.json` require, or a
//! `config/reverb.php` file. Start runs the project PHP:
//! `php artisan reverb:start --host=127.0.0.1 --port=<port>`.
//! The bind is forced to loopback, the package default is
//! `0.0.0.0:8080`. Credentials (`REVERB_APP_ID`,
//! `REVERB_APP_KEY`, `REVERB_APP_SECRET`) stay in the
//! project `.env`; Herd wires only host, port, and scheme.

use crate::state::ServiceDef;
use std::fs;
use std::path::Path;
use std::time::Duration;

/// Preferred loopback port, the Reverb default.
pub const REVERB_DEFAULT_PORT: u16 = 8080;
/// Service kind stored on the definition. The proxy route
/// and `projects.list` serving derivation exclude this
/// kind: a websocket server is not the site server.
pub const REVERB_KIND: &str = "reverb";
/// What the operator runs in the project when the package
/// is absent. Herd shows it, never runs it.
pub const REVERB_INSTALL_HINT: &str =
    "composer require laravel/reverb, then php artisan reverb:install";

const READY_TIMEOUT: Duration = Duration::from_secs(30);
const READY_POLL: Duration = Duration::from_millis(200);

/// True when the project carries Reverb: the package in
/// `composer.json` require, or the published config file.
/// An unparsable `composer.json` is not detection, unless
/// the config file exists (fail closed, same shape as
/// `env::looks_like_laravel`).
pub fn reverb_detected(project: &Path) -> bool {
    if project.join("config").join("reverb.php").is_file() {
        return true;
    }
    let Ok(text) = fs::read_to_string(project.join("composer.json")) else {
        return false;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    json.get("require")
        .and_then(|value| value.as_object())
        .is_some_and(|requires| requires.contains_key("laravel/reverb"))
}

/// Stored definition for one project. Env stays empty:
/// Reverb reads its credentials from the project `.env`.
pub fn reverb_service_def(name: &str, php_binary: &Path, project: &Path, port: u16) -> ServiceDef {
    ServiceDef {
        name: name.to_string(),
        command: php_binary.to_string_lossy().into_owned(),
        args: vec![
            "artisan".to_string(),
            "reverb:start".to_string(),
            "--host=127.0.0.1".to_string(),
            format!("--port={port}"),
        ],
        port: Some(port),
        workdir: Some(project.to_string_lossy().into_owned()),
        kind: Some(REVERB_KIND.to_string()),
        env: Vec::new(),
    }
}

/// The `.env` keys `reverb.wire_env` writes. Credentials
/// and `VITE_REVERB_*` are never touched.
pub fn reverb_env_writes(port: u16) -> Vec<(String, String)> {
    vec![
        ("REVERB_HOST".to_string(), "127.0.0.1".to_string()),
        ("REVERB_PORT".to_string(), port.to_string()),
        ("REVERB_SCHEME".to_string(), "http".to_string()),
    ]
}

/// Poll a TCP connect until the port accepts. A websocket
/// server need not answer HTTP 200 on `/`, so readiness is
/// accept plus the caller confirming the child is alive,
/// so a foreign process on the port cannot fake it.
pub async fn wait_reverb_ready(port: u16) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "reverb did not accept connections on 127.0.0.1:{port} within {} s",
                READY_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::unique_suffix;

    fn temp_project() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("herd-reverb-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detection_reads_require_and_config_file() {
        let dir = temp_project();
        assert!(!reverb_detected(&dir));
        fs::write(dir.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
            .unwrap();
        assert!(!reverb_detected(&dir));
        fs::write(
            dir.join("composer.json"),
            r#"{"require": {"laravel/framework": "^12.0", "laravel/reverb": "^1.0"}}"#,
        )
        .unwrap();
        assert!(reverb_detected(&dir));
        fs::write(dir.join("composer.json"), "not json").unwrap();
        assert!(!reverb_detected(&dir), "unparsable composer.json is not detection");
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::write(dir.join("config").join("reverb.php"), "<?php return [];").unwrap();
        assert!(reverb_detected(&dir), "config file alone detects");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_def_forces_loopback_and_project_workdir() {
        let def = reverb_service_def(
            "reverb-shop-0test",
            Path::new("/usr/bin/php"),
            Path::new("/srv/shop"),
            8081,
        );
        assert_eq!(def.command, "/usr/bin/php");
        assert_eq!(def.args, vec!["artisan", "reverb:start", "--host=127.0.0.1", "--port=8081"]);
        assert_eq!(def.port, Some(8081));
        assert_eq!(def.workdir.as_deref(), Some("/srv/shop"));
        assert_eq!(def.kind.as_deref(), Some("reverb"));
        assert!(def.env.is_empty());
    }

    #[test]
    fn env_writes_touch_only_host_port_scheme() {
        let writes = reverb_env_writes(8081);
        let keys: Vec<&str> = writes.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["REVERB_HOST", "REVERB_PORT", "REVERB_SCHEME"]);
        assert_eq!(writes[1].1, "8081");
    }
}

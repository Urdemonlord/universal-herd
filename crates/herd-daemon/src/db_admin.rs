//! DB admin UI (protocol 1.20): Adminer single-file PHP
//! served on loopback port 8081 for the managed MySQL and
//! PostgreSQL services.
//!
//! Adminer refuses a login with an empty password, and the
//! managed databases run root with an empty password on
//! loopback. Herd does not change root: it creates a
//! dedicated `herd_admin` user with a generated password
//! (see `db::mysql_ensure_admin_user` and
//! `db::postgres_ensure_admin_user`), so projects already
//! wired with the empty root password keep working. The
//! password lives in `<config>/db-admin-password`, mode
//! 0600, never in argv, logs, or `state.db`. It leaves the
//! daemon only through `db.admin_config`.
//!
//! Facts verified 12 Dec 2026 against the real file:
//! - Adminer 6.3.2 English build from the GitHub release
//!   `vrana/adminer` v6.3.2. The pinned SHA-256 is the
//!   release asset digest, confirmed by downloading the
//!   file and hashing it locally.
//! - The login form posts `auth[driver]`, `auth[server]`,
//!   `auth[username]`, `auth[password]`, plus a CSRF
//!   `token`. `verify_token` in the file also requires
//!   `Sec-Fetch-Site` same-origin or empty, so a POST from
//!   the desktop webview cannot auto-login. The honest
//!   flow is a prefilled login URL plus Reveal and paste.
//! - Prefill URL shape from `auth_url` in the file:
//!   MySQL `?server=127.0.0.1:<port>&username=herd_admin`,
//!   PostgreSQL `?pgsql=127.0.0.1:<port>&username=herd_admin`.
//! - The file checks `extension_loaded("mysqli")` and
//!   `extension_loaded("pgsql")`. A PHP without those
//!   extensions cannot log in to that engine; install
//!   reports which extensions the resolved PHP has.

use crate::install::{HttpClient, unique_suffix, verify_file_sha256};
use crate::share::write_secret_file;
use crate::state::ServiceDef;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Pinned Adminer release.
pub const ADMINER_VERSION: &str = "6.3.2";
/// Pinned SHA-256 of `adminer-6.3.2-en.php`, the GitHub
/// release asset digest, confirmed locally 12 Dec 2026.
pub const ADMINER_SHA256: &str = "818b2f21c0a7b230e6cf30899a941ad858d2d0209d186350247197f4c0929f28";
/// Fixed loopback port.
pub const DB_ADMIN_PORT: u16 = 8081;
/// Supervisor service name.
pub const DB_ADMIN_SERVICE_NAME: &str = "db-admin";
/// Dedicated database user for Adminer logins.
pub const DB_ADMIN_USER: &str = "herd_admin";

const DOWNLOAD_URL: &str =
    "https://github.com/vrana/adminer/releases/download/v6.3.2/adminer-6.3.2-en.php";
/// The file is about 438 KB. The cap bounds a hostile or
/// broken download.
const MAX_DOWNLOAD_BYTES: u64 = 4 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const READY_TIMEOUT: Duration = Duration::from_secs(15);
const READY_POLL: Duration = Duration::from_millis(200);

/// Test-only SHA-256 override, same pattern as
/// `db::set_test_postgres_bin_dir`: the integration test
/// seeds a fake Adminer file and pins its hash, so install
/// takes the managed branch without the network. The
/// caller must hold `runtimes::TEST_PATH_LOCK` while set
/// and clear it when done.
static TEST_ADMINER_SHA256: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn set_test_adminer_sha256(sha256: &str) {
    *TEST_ADMINER_SHA256.lock().unwrap() = Some(sha256.to_string());
}

pub fn clear_test_adminer_sha256() {
    *TEST_ADMINER_SHA256.lock().unwrap() = None;
}

fn pinned_sha256() -> String {
    TEST_ADMINER_SHA256.lock().unwrap().clone().unwrap_or_else(|| ADMINER_SHA256.to_string())
}

pub fn adminer_download_url() -> &'static str {
    DOWNLOAD_URL
}

/// `<config>/adminer`: the single file lives here as
/// `index.php`, so `php -S` serves it at `/`.
pub fn adminer_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("adminer")
}

pub fn adminer_file_path(config_dir: &Path) -> PathBuf {
    adminer_dir(config_dir).join("index.php")
}

/// Admin password file, mode 0600. Never in `state.db`.
pub fn db_admin_password_path(config_dir: &Path) -> PathBuf {
    config_dir.join("db-admin-password")
}

/// Stored definition. Env stays empty: the password never
/// reaches the child, Adminer asks the operator for it.
pub fn db_admin_service_def(php_binary: &Path, config_dir: &Path) -> ServiceDef {
    ServiceDef {
        name: DB_ADMIN_SERVICE_NAME.to_string(),
        command: php_binary.to_string_lossy().into_owned(),
        args: vec![
            "-S".to_string(),
            format!("127.0.0.1:{DB_ADMIN_PORT}"),
            "-t".to_string(),
            adminer_dir(config_dir).to_string_lossy().into_owned(),
        ],
        port: Some(DB_ADMIN_PORT),
        workdir: Some(adminer_dir(config_dir).to_string_lossy().into_owned()),
        kind: Some("db-admin".to_string()),
        env: Vec::new(),
    }
}

/// Prefilled Adminer login URL for one engine. The
/// password is never in the URL; the operator pastes it
/// from Reveal. Shape from `auth_url` in the Adminer file.
pub fn db_admin_login_url(db_type: &str, db_port: u16) -> Option<String> {
    match db_type {
        "mysql" => Some(format!(
            "http://127.0.0.1:{DB_ADMIN_PORT}/?server=127.0.0.1:{db_port}&username={DB_ADMIN_USER}"
        )),
        "postgres" => Some(format!(
            "http://127.0.0.1:{DB_ADMIN_PORT}/?pgsql=127.0.0.1:{db_port}&username={DB_ADMIN_USER}"
        )),
        _ => None,
    }
}

/// The stored admin password, created on first use. 48 hex
/// characters. The file is mode 0600.
pub fn ensure_admin_password(config_dir: &Path) -> Result<String, String> {
    if let Some(password) = read_admin_password(config_dir) {
        return Ok(password);
    }
    let password = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        &uuid::Uuid::new_v4().simple().to_string()[..16]
    );
    write_secret_file(&db_admin_password_path(config_dir), &format!("{password}\n"))?;
    Ok(password)
}

pub fn read_admin_password(config_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(db_admin_password_path(config_dir)).ok()?;
    let password = text.trim();
    if password.is_empty() { None } else { Some(password.to_string()) }
}

/// Which database extensions the resolved PHP carries.
/// Adminer needs `mysqli` for MySQL and `pgsql` for
/// PostgreSQL. Blocking; runs `php -m`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhpDbExtensions {
    pub mysqli: bool,
    pub pgsql: bool,
}

pub fn php_db_extensions(php_binary: &Path) -> Result<PhpDbExtensions, String> {
    let output = Command::new(php_binary)
        .arg("-m")
        .output()
        .map_err(|error| format!("cannot run {} -m: {error}", php_binary.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} -m exited with {}: {}",
            php_binary.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(parse_php_modules(&String::from_utf8_lossy(&output.stdout)))
}

pub fn parse_php_modules(output: &str) -> PhpDbExtensions {
    let has = |name: &str| output.lines().any(|line| line.trim().eq_ignore_ascii_case(name));
    PhpDbExtensions { mysqli: has("mysqli"), pgsql: has("pgsql") }
}

#[derive(Debug, Clone)]
pub struct AdminerInstalled {
    pub version: String,
    pub source: &'static str,
    pub path: PathBuf,
}

/// Install: a managed file already on disk wins when it
/// still hashes to the pin. A file that does not hash to
/// the pin is never served; it is replaced by the pinned
/// download, verified against the pinned SHA-256. The
/// admin password is created here when absent and kept
/// across reinstalls. Blocking.
pub fn install_adminer(
    config_dir: &Path,
    client: &dyn HttpClient,
) -> Result<AdminerInstalled, String> {
    let dir = adminer_dir(config_dir);
    fs::create_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    ensure_admin_password(config_dir)?;
    let managed = adminer_file_path(config_dir);
    let sha = pinned_sha256();
    if managed.is_file() && verify_file_sha256(&managed, &sha).is_ok() {
        return Ok(AdminerInstalled {
            version: ADMINER_VERSION.to_string(),
            source: "managed",
            path: managed,
        });
    }
    let download_path = dir.join(format!(".adminer-download-{}", unique_suffix()));
    if let Err(error) =
        client.fetch_file(DOWNLOAD_URL, &download_path, MAX_DOWNLOAD_BYTES, DOWNLOAD_TIMEOUT)
    {
        let _ = fs::remove_file(&download_path);
        return Err(error);
    }
    if let Err(error) = verify_file_sha256(&download_path, &sha) {
        let _ = fs::remove_file(&download_path);
        return Err(error);
    }
    let _ = fs::remove_file(&managed);
    if let Err(error) = fs::rename(&download_path, &managed) {
        let _ = fs::remove_file(&download_path);
        return Err(format!(
            "cannot move {} into {}: {error}",
            download_path.display(),
            managed.display()
        ));
    }
    Ok(AdminerInstalled {
        version: ADMINER_VERSION.to_string(),
        source: "downloaded",
        path: managed,
    })
}

/// Poll `GET /` until it answers 200. The caller also
/// confirms the supervisor child is still alive, so a
/// foreign process on the port cannot fake readiness.
pub async fn wait_db_admin_ready() -> Result<(), String> {
    let ready = crate::managed_http::wait_http_ok(
        &format!("http://127.0.0.1:{DB_ADMIN_PORT}/"),
        READY_TIMEOUT,
        READY_POLL,
    )
    .await;
    if ready {
        return Ok(());
    }
    Err(format!("adminer did not answer GET / within {} s", READY_TIMEOUT.as_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_and_url_are_the_verified_release() {
        assert_eq!(ADMINER_VERSION, "6.3.2");
        assert_eq!(ADMINER_SHA256.len(), 64);
        assert!(ADMINER_SHA256.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(adminer_download_url().contains("v6.3.2"));
        assert!(adminer_download_url().ends_with("adminer-6.3.2-en.php"));
    }

    #[test]
    fn login_urls_prefill_without_password() {
        assert_eq!(
            db_admin_login_url("mysql", 3306).unwrap(),
            "http://127.0.0.1:8081/?server=127.0.0.1:3306&username=herd_admin"
        );
        assert_eq!(
            db_admin_login_url("postgres", 5432).unwrap(),
            "http://127.0.0.1:8081/?pgsql=127.0.0.1:5432&username=herd_admin"
        );
        assert!(db_admin_login_url("redis", 6379).is_none());
    }

    #[test]
    fn service_def_carries_no_secret() {
        let config = PathBuf::from("/tmp/herd-test-config");
        let def = db_admin_service_def(Path::new("/usr/bin/php"), &config);
        assert_eq!(def.name, "db-admin");
        assert_eq!(def.port, Some(8081));
        assert!(def.env.is_empty());
        assert_eq!(def.args[0], "-S");
        assert_eq!(def.args[1], "127.0.0.1:8081");
    }

    #[test]
    fn password_is_created_once_and_stored_0600() {
        let dir = std::env::temp_dir().join(format!("herd-db-admin-pw-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let first = ensure_admin_password(&dir).unwrap();
        assert_eq!(first.len(), 48);
        assert_eq!(ensure_admin_password(&dir).unwrap(), first);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                fs::metadata(db_admin_password_path(&dir)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn php_modules_parse() {
        let out = "[PHP Modules]\nCore\nmysqli\nPDO\npgsql\n";
        assert_eq!(parse_php_modules(out), PhpDbExtensions { mysqli: true, pgsql: true });
        let out = "[PHP Modules]\nCore\nPDO\n";
        assert_eq!(parse_php_modules(out), PhpDbExtensions { mysqli: false, pgsql: false });
    }
}

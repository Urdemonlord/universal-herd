//! Meilisearch managed search service (protocol 1.19).
//!
//! The daemon provisions one Meilisearch binary (pinned
//! v1.60.1, SHA-256 pinned per platform from the GitHub
//! release asset digests, verified 12 Dec 2026 by downloading
//! the linux-amd64 asset and hashing it) and runs it as the
//! supervisor service `meilisearch` on loopback port 7700.
//! `lib.rs` holds only thin RPC handlers.
//!
//! Facts verified against the real binary (12 Dec 2026):
//! - `meilisearch --version` prints `meilisearch 1.60.1`.
//! - `--http-addr`, `--db-path`, `--env production`, and
//!   `--no-analytics` are the flags used here; the master key
//!   comes from the `MEILI_MASTER_KEY` environment variable,
//!   never argv, so it stays out of `ps` output.
//! - `GET /health` answers `{"status":"available"}` without
//!   auth; every other route needs the master key.
//!
//! The master key is generated locally at install, stored in
//! `<config>/meilisearch/master-key` with mode 0600, and
//! injected into the child environment at start time only.
//! It is never written to `state.db` (the stored service
//! definition carries no env) and never logged. It leaves
//! the daemon only through `search.config` and
//! `search.wire_env`, which exist to put it in a project
//! `.env`.

use crate::install::{HttpClient, unique_suffix, verify_file_sha256};
use crate::share::write_secret_file;
use crate::state::ServiceDef;
use crate::supervisor::Supervisor;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Pinned Meilisearch release.
pub const MEILISEARCH_VERSION: &str = "1.60.1";
/// Fixed loopback port. The `.env` contract depends on it.
pub const MEILISEARCH_PORT: u16 = 7700;
/// Supervisor service name.
pub const MEILISEARCH_SERVICE_NAME: &str = "meilisearch";

const RELEASE_BASE: &str = "https://github.com/meilisearch/meilisearch/releases/download/v1.60.1";
/// The raw binary is about 356 MB. The cap leaves headroom
/// and still bounds a hostile or broken download.
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(900);
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const READY_POLL: Duration = Duration::from_millis(200);

/// Official asset filename and pinned SHA-256 for one
/// (os, arch) pair. Hashes are the GitHub release asset
/// digests for v1.60.1, read from the GitHub API on
/// 12 Dec 2026. The linux-amd64 digest was confirmed by
/// downloading the asset and hashing it locally. The
/// enterprise assets are never used. A platform with no
/// entry is refused, never guessed.
pub fn meilisearch_asset(os: &str, arch: &str) -> Result<(&'static str, &'static str), String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok((
            "meilisearch-linux-amd64",
            "26c0be1309175050ce9b4d86b0f7653575af77595c1c4504a9892c1d1ecf7a27",
        )),
        ("linux", "aarch64") => Ok((
            "meilisearch-linux-aarch64",
            "c5a527e4b6eef3e1e31d557439388669711a4443f978899349cb50d8a47772a1",
        )),
        ("macos", "x86_64") => Ok((
            "meilisearch-macos-amd64",
            "cb73fb03d2ccb913f0ca4ca5f2c0fe4afbd46666cd4f8d578511caf4a8265c2d",
        )),
        ("macos", "aarch64") => Ok((
            "meilisearch-macos-apple-silicon",
            "e800373fab30225177a40a86196d9ec00cce4009f9c83207d4a735eec1c49c6a",
        )),
        ("windows", "x86_64") => Ok((
            "meilisearch-windows-amd64.exe",
            "86ce09b09df50a0705bf4872c7c09e554122af1f2b9d0ff3ccbd92370ae6e2b3",
        )),
        _ => Err(format!(
            "meilisearch v{MEILISEARCH_VERSION} has no verified asset for {os}-{arch}; \
            install a Meilisearch binary for this platform yourself and put it on PATH, \
            then run search.install again"
        )),
    }
}

pub fn meilisearch_download_url(filename: &str) -> String {
    format!("{RELEASE_BASE}/{filename}")
}

/// `<config>/meilisearch`: binary, database, and key live here.
pub fn meilisearch_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("meilisearch")
}

pub fn meilisearch_binary_name() -> &'static str {
    if cfg!(windows) { "meilisearch.exe" } else { "meilisearch" }
}

pub fn meilisearch_binary_path(config_dir: &Path) -> PathBuf {
    meilisearch_dir(config_dir).join(meilisearch_binary_name())
}

/// Master key file, mode 0600. Never in `state.db`.
pub fn meilisearch_key_path(config_dir: &Path) -> PathBuf {
    meilisearch_dir(config_dir).join("master-key")
}

pub fn meilisearch_args(config_dir: &Path) -> Vec<String> {
    vec![
        "--http-addr".to_string(),
        format!("127.0.0.1:{MEILISEARCH_PORT}"),
        "--db-path".to_string(),
        meilisearch_dir(config_dir).join("data.ms").to_string_lossy().into_owned(),
        "--env".to_string(),
        "production".to_string(),
        "--no-analytics".to_string(),
    ]
}

/// Stored definition. Env stays empty on purpose: the master
/// key is injected at start time, so `state.db` never holds
/// the secret.
pub fn meilisearch_service_def(binary: &Path, config_dir: &Path) -> ServiceDef {
    ServiceDef {
        name: MEILISEARCH_SERVICE_NAME.to_string(),
        command: binary.to_string_lossy().into_owned(),
        args: meilisearch_args(config_dir),
        port: Some(MEILISEARCH_PORT),
        workdir: Some(meilisearch_dir(config_dir).to_string_lossy().into_owned()),
        kind: Some("search".to_string()),
        env: Vec::new(),
    }
}

/// Parse `meilisearch 1.60.1` from `--version` output.
pub fn parse_meilisearch_version(output: &str) -> Result<String, String> {
    let first = output.lines().next().unwrap_or("").trim();
    if let Some(version) = first.strip_prefix("meilisearch ") {
        let version = version.trim();
        if !version.is_empty() && version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Ok(version.to_string());
        }
    }
    Err(format!("could not parse a version from `meilisearch --version` output: {output:?}"))
}

pub fn meilisearch_version(binary: &Path) -> Result<String, String> {
    let output = Command::new(binary)
        .arg("--version")
        .output()
        .map_err(|error| format!("cannot run {} --version: {error}", binary.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} --version exited with {}: {}",
            binary.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    parse_meilisearch_version(&String::from_utf8_lossy(&output.stdout))
}

pub fn detect_system_meilisearch() -> Option<PathBuf> {
    if let Some(path) = Supervisor::resolve_binary("meilisearch") {
        return Some(path);
    }
    if cfg!(windows) {
        return Supervisor::resolve_binary("meilisearch.exe");
    }
    None
}

#[derive(Debug, Clone)]
pub struct MeilisearchInstalled {
    pub version: String,
    pub source: &'static str,
    pub path: PathBuf,
}

/// Install: managed binary already on disk wins, then a
/// system binary on PATH, then the pinned download verified
/// against the pinned SHA-256. The master key is created
/// here when absent and kept across reinstalls, so existing
/// indexes and wired `.env` files stay valid. Blocking.
pub fn install_meilisearch(
    config_dir: &Path,
    client: &dyn HttpClient,
) -> Result<MeilisearchInstalled, String> {
    let dir = meilisearch_dir(config_dir);
    fs::create_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    ensure_master_key(config_dir)?;
    let managed = meilisearch_binary_path(config_dir);
    if managed.is_file() {
        let version = meilisearch_version(&managed)?;
        return Ok(MeilisearchInstalled { version, source: "managed", path: managed });
    }
    if let Some(system) = detect_system_meilisearch() {
        let version = meilisearch_version(&system)?;
        return Ok(MeilisearchInstalled { version, source: "system", path: system });
    }
    let (filename, sha) = meilisearch_asset(std::env::consts::OS, std::env::consts::ARCH)?;
    let download_path = dir.join(format!(".meilisearch-download-{}", unique_suffix()));
    let url = meilisearch_download_url(filename);
    if let Err(error) =
        client.fetch_file(&url, &download_path, MAX_DOWNLOAD_BYTES, DOWNLOAD_TIMEOUT)
    {
        let _ = fs::remove_file(&download_path);
        return Err(error);
    }
    if let Err(error) = verify_file_sha256(&download_path, sha) {
        let _ = fs::remove_file(&download_path);
        return Err(error);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&download_path, fs::Permissions::from_mode(0o755)).map_err(
            |error| format!("cannot make {} executable: {error}", download_path.display()),
        )?;
    }
    if let Err(error) = fs::rename(&download_path, &managed) {
        let _ = fs::remove_file(&download_path);
        return Err(format!(
            "cannot move {} into {}: {error}",
            download_path.display(),
            managed.display()
        ));
    }
    let version = meilisearch_version(&managed)?;
    Ok(MeilisearchInstalled { version, source: "downloaded", path: managed })
}

/// The stored master key, created on first use. Two UUIDs
/// give 64 hex characters. The file is mode 0600.
pub fn ensure_master_key(config_dir: &Path) -> Result<String, String> {
    if let Some(key) = read_master_key(config_dir) {
        return Ok(key);
    }
    let key = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    write_secret_file(&meilisearch_key_path(config_dir), &format!("{key}\n"))?;
    Ok(key)
}

pub fn read_master_key(config_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(meilisearch_key_path(config_dir)).ok()?;
    let key = text.trim();
    if key.is_empty() { None } else { Some(key.to_string()) }
}

/// Poll `GET /health` until it answers 200.
pub async fn wait_meilisearch_ready() -> Result<(), String> {
    let ready = crate::managed_http::wait_http_ok(
        &format!("http://127.0.0.1:{MEILISEARCH_PORT}/health"),
        READY_TIMEOUT,
        READY_POLL,
    )
    .await;
    if ready {
        return Ok(());
    }
    Err({ format!("meilisearch did not answer GET /health within {} s", READY_TIMEOUT.as_secs()) })
}

/// `.env` writes for `search.wire_env`. Scout reads
/// `MEILISEARCH_HOST` and `MEILISEARCH_KEY`.
pub fn search_env_writes(master_key: &str) -> Vec<(String, String)> {
    vec![
        ("MEILISEARCH_HOST".to_string(), format!("http://127.0.0.1:{MEILISEARCH_PORT}")),
        ("MEILISEARCH_KEY".to_string(), master_key.to_string()),
    ]
}

pub fn search_config_env(master_key: &str) -> Vec<String> {
    search_env_writes(master_key).into_iter().map(|(key, value)| format!("{key}={value}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_table_covers_every_supported_platform() {
        for (os, arch, filename) in [
            ("linux", "x86_64", "meilisearch-linux-amd64"),
            ("linux", "aarch64", "meilisearch-linux-aarch64"),
            ("macos", "x86_64", "meilisearch-macos-amd64"),
            ("macos", "aarch64", "meilisearch-macos-apple-silicon"),
            ("windows", "x86_64", "meilisearch-windows-amd64.exe"),
        ] {
            let (asset, sha) = meilisearch_asset(os, arch).unwrap();
            assert_eq!(asset, filename, "{os}-{arch}");
            assert_eq!(sha.len(), 64, "{os}-{arch}");
            assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()), "{os}-{arch}");
            assert!(meilisearch_download_url(asset).contains(MEILISEARCH_VERSION));
            assert!(!asset.contains("enterprise"), "enterprise assets are never used");
        }
        assert_eq!(
            meilisearch_asset("linux", "x86_64").unwrap().1,
            "26c0be1309175050ce9b4d86b0f7653575af77595c1c4504a9892c1d1ecf7a27"
        );
        assert!(meilisearch_asset("windows", "aarch64").is_err());
        assert!(meilisearch_asset("freebsd", "x86_64").is_err());
    }

    #[test]
    fn version_parses_the_real_output() {
        assert_eq!(parse_meilisearch_version("meilisearch 1.60.1\n").unwrap(), "1.60.1");
        assert!(parse_meilisearch_version("meilisearch version 1.60.1").is_err());
        assert!(parse_meilisearch_version("").is_err());
    }

    #[test]
    fn service_def_carries_no_secret_env() {
        let config = PathBuf::from("/tmp/herd-test-config");
        let def = meilisearch_service_def(&meilisearch_binary_path(&config), &config);
        assert_eq!(def.name, "meilisearch");
        assert_eq!(def.port, Some(7700));
        assert_eq!(def.kind.as_deref(), Some("search"));
        assert!(def.env.is_empty(), "the master key must never reach state.db");
        assert!(!def.args.iter().any(|a| a.contains("master")), "key never rides in argv");
    }

    #[test]
    fn master_key_is_created_once_and_stored_0600() {
        let dir = std::env::temp_dir().join(format!("herd-search-key-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let first = ensure_master_key(&dir).unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(ensure_master_key(&dir).unwrap(), first, "key is stable across calls");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                fs::metadata(meilisearch_key_path(&dir)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_writes_match_the_scout_contract() {
        assert_eq!(
            search_env_writes("secret-key"),
            vec![
                ("MEILISEARCH_HOST".to_string(), "http://127.0.0.1:7700".to_string()),
                ("MEILISEARCH_KEY".to_string(), "secret-key".to_string()),
            ]
        );
    }
}

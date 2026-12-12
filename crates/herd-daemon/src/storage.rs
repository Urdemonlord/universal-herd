//! S3-compatible object storage managed service
//! (protocol 1.19), MinIO-compatible.
//!
//! Upstream MinIO ended community distribution: the
//! `minio/minio` repository is archived and every
//! `dl.min.io` community path answers 410 Gone (verified
//! 12 Dec 2026). The daemon therefore provisions Silo, the
//! PGSTY community fork of the open-source MinIO server
//! (AGPL-3.0, same `server` command, same `MINIO_ROOT_*`
//! environment, same on-disk format, full web console).
//! The service is still called MinIO in the UI and docs
//! because that is the compatibility contract Laravel
//! projects wire against. The fork is named honestly in
//! `storage.status` and the docs.
//!
//! Pinned release `RELEASE.2026-12-07T07-00-00Z`, SHA-256
//! per platform from the GitHub release asset digests,
//! verified 12 Dec 2026 by downloading the linux-amd64
//! tarball and hashing it. Facts verified against the real
//! binary: `silo --version` prints `silo version
//! RELEASE.2026-12-07T07-00-00Z (commit-id=...)`;
//! `silo server --address 127.0.0.1:9000 --console-address
//! 127.0.0.1:9001 <data>` serves the S3 API and console;
//! `GET /minio/health/live` and `/minio/health/ready`
//! answer 200; root credentials come from
//! `MINIO_ROOT_USER` and `MINIO_ROOT_PASSWORD`.
//!
//! Root credentials are generated locally at install and
//! stored in `<config>/minio/credentials` with mode 0600.
//! They are injected into the child environment at start
//! time only, never written to `state.db`, never logged.
//! They leave the daemon only through `storage.config`
//! and `storage.wire_env`.

use crate::install::{
    HttpClient, MAX_EXTRACT_ENTRIES, MAX_EXTRACTED_BYTES, extract_tar_gz_with_limits,
    extract_zip_with_limits, unique_suffix, verify_file_sha256,
};
use crate::share::write_secret_file;
use crate::state::ServiceDef;
use crate::supervisor::Supervisor;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Pinned Silo release (MinIO fork).
pub const MINIO_VERSION: &str = "RELEASE.2026-12-07T07-00-00Z";
/// Fixed loopback S3 API port. The `.env` contract depends on it.
pub const MINIO_API_PORT: u16 = 9000;
/// Fixed loopback console port.
pub const MINIO_CONSOLE_PORT: u16 = 9001;
/// Supervisor service name.
pub const MINIO_SERVICE_NAME: &str = "minio";
/// Default bucket written by `storage.wire_env`.
pub const MINIO_DEFAULT_BUCKET: &str = "herd";

const RELEASE_BASE: &str =
    "https://github.com/pgsty/silo/releases/download/RELEASE.2026-12-07T07-00-00Z";
const ASSET_STEM: &str = "silo_20261207070000.0.0";
const MAX_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const READY_POLL: Duration = Duration::from_millis(200);

/// Official asset filename and pinned SHA-256 for one
/// (os, arch) pair. Hashes are the GitHub release asset
/// digests, read from the GitHub API on 12 Dec 2026. The
/// linux-amd64 digest was confirmed by downloading the
/// tarball and hashing it locally.
pub fn minio_asset(os: &str, arch: &str) -> Result<(String, &'static str), String> {
    let (suffix, sha) = match (os, arch) {
        ("linux", "x86_64") => (
            "linux_amd64.tar.gz",
            "8667a204e198a8f5fa08d1a006dd5016ae7a44e48307c50eb4dcb56153e5e9ed",
        ),
        ("linux", "aarch64") => (
            "linux_arm64.tar.gz",
            "106732f4e7b746cbb44ed7f28218e36b7dc25b3c80cf1062a9a66b557163b9da",
        ),
        ("macos", "x86_64") => (
            "darwin_amd64.tar.gz",
            "f01f56e7101556ec7dcbc13c3e51006b2eabec1951113589e648b93e68a9b590",
        ),
        ("macos", "aarch64") => (
            "darwin_arm64.tar.gz",
            "2c6ed8bf65fa342ee2bb839fc96a39bbc511c708958f70bc1bdde6d28001e5d6",
        ),
        ("windows", "x86_64") => (
            "windows_amd64.zip",
            "08f06a06987f666be75ce6a197c152bb37c9cc118c720686e3a1238f6b33faf0",
        ),
        ("windows", "aarch64") => (
            "windows_arm64.zip",
            "94deac2ee05adc9bfbbc6e30d50d81b91b120af9843f4548c5d4bcfbad1c376c",
        ),
        _ => {
            return Err(format!(
                "minio (silo {MINIO_VERSION}) has no verified asset for {os}-{arch}; \
                install a MinIO or Silo binary for this platform yourself and put it on PATH, \
                then run storage.install again"
            ));
        }
    };
    Ok((format!("{ASSET_STEM}_{suffix}"), sha))
}

pub fn minio_download_url(filename: &str) -> String {
    format!("{RELEASE_BASE}/{filename}")
}

/// `<config>/minio`: binary, data, and credentials live here.
pub fn minio_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("minio")
}

pub fn minio_data_dir(config_dir: &Path) -> PathBuf {
    minio_dir(config_dir).join("data")
}

/// The managed binary keeps the fork name `silo`. A system
/// binary may be `minio` or `silo`.
pub fn minio_binary_name() -> &'static str {
    if cfg!(windows) { "silo.exe" } else { "silo" }
}

pub fn minio_binary_path(config_dir: &Path) -> PathBuf {
    minio_dir(config_dir).join(minio_binary_name())
}

/// Root credentials file, mode 0600. Two lines:
/// `user` then `password`. Never in `state.db`.
pub fn minio_credentials_path(config_dir: &Path) -> PathBuf {
    minio_dir(config_dir).join("credentials")
}

pub fn minio_args(config_dir: &Path) -> Vec<String> {
    vec![
        "server".to_string(),
        "--address".to_string(),
        format!("127.0.0.1:{MINIO_API_PORT}"),
        "--console-address".to_string(),
        format!("127.0.0.1:{MINIO_CONSOLE_PORT}"),
        "--certs-dir".to_string(),
        minio_dir(config_dir).join("certs").to_string_lossy().into_owned(),
        minio_data_dir(config_dir).to_string_lossy().into_owned(),
    ]
}

/// Stored definition. Env stays empty on purpose: root
/// credentials are injected at start time, so `state.db`
/// never holds the secret.
pub fn minio_service_def(binary: &Path, config_dir: &Path) -> ServiceDef {
    ServiceDef {
        name: MINIO_SERVICE_NAME.to_string(),
        command: binary.to_string_lossy().into_owned(),
        args: minio_args(config_dir),
        port: Some(MINIO_API_PORT),
        workdir: Some(minio_dir(config_dir).to_string_lossy().into_owned()),
        kind: Some("storage".to_string()),
        env: Vec::new(),
    }
}

/// Parse the version from `silo --version` or
/// `minio --version` output. Both print
/// `<name> version RELEASE.... (commit-id=...)` first.
pub fn parse_minio_version(output: &str) -> Result<String, String> {
    let first = output.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let _name = parts.next();
    if parts.next() == Some("version")
        && let Some(version) = parts.next()
        && !version.is_empty()
    {
        return Ok(version.to_string());
    }
    Err(format!("could not parse a version from `--version` output: {output:?}"))
}

pub fn minio_version(binary: &Path) -> Result<String, String> {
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
    parse_minio_version(&String::from_utf8_lossy(&output.stdout))
}

pub fn detect_system_minio() -> Option<PathBuf> {
    for name in ["silo", "minio"] {
        if let Some(path) = Supervisor::resolve_binary(name) {
            return Some(path);
        }
        if cfg!(windows)
            && let Some(path) = Supervisor::resolve_binary(&format!("{name}.exe"))
        {
            return Some(path);
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct MinioInstalled {
    pub version: String,
    pub source: &'static str,
    pub path: PathBuf,
}

/// Install: managed binary already on disk wins, then a
/// system `silo` or `minio` on PATH, then the pinned
/// download verified against the pinned SHA-256 and
/// extracted. Root credentials are created here when
/// absent and kept across reinstalls. Blocking.
pub fn install_minio(config_dir: &Path, client: &dyn HttpClient) -> Result<MinioInstalled, String> {
    let dir = minio_dir(config_dir);
    fs::create_dir_all(minio_data_dir(config_dir)).map_err(|error| {
        format!("cannot create {}: {error}", minio_data_dir(config_dir).display())
    })?;
    ensure_credentials(config_dir)?;
    let managed = minio_binary_path(config_dir);
    if managed.is_file() {
        let version = minio_version(&managed)?;
        return Ok(MinioInstalled { version, source: "managed", path: managed });
    }
    if let Some(system) = detect_system_minio() {
        let version = minio_version(&system)?;
        return Ok(MinioInstalled { version, source: "system", path: system });
    }
    let (filename, sha) = minio_asset(std::env::consts::OS, std::env::consts::ARCH)?;
    let archive_path = dir.join(format!(".minio-download-{}", unique_suffix()));
    let url = minio_download_url(&filename);
    if let Err(error) = client.fetch_file(&url, &archive_path, MAX_DOWNLOAD_BYTES, DOWNLOAD_TIMEOUT)
    {
        let _ = fs::remove_file(&archive_path);
        return Err(error);
    }
    if let Err(error) = verify_file_sha256(&archive_path, sha) {
        let _ = fs::remove_file(&archive_path);
        return Err(error);
    }
    let extract_dir = dir.join(format!(".minio-extract-{}", unique_suffix()));
    if let Err(error) = fs::create_dir_all(&extract_dir) {
        let _ = fs::remove_file(&archive_path);
        return Err(format!("cannot create {}: {error}", extract_dir.display()));
    }
    let extracted = if filename.ends_with(".zip") {
        extract_zip_with_limits(
            &archive_path,
            &extract_dir,
            MAX_EXTRACTED_BYTES,
            MAX_EXTRACT_ENTRIES,
        )
    } else {
        extract_tar_gz_with_limits(
            &archive_path,
            &extract_dir,
            MAX_EXTRACTED_BYTES,
            MAX_EXTRACT_ENTRIES,
        )
    };
    if let Err(error) = extracted {
        let _ = fs::remove_dir_all(&extract_dir);
        let _ = fs::remove_file(&archive_path);
        return Err(error);
    }
    let _ = fs::remove_file(&archive_path);
    let binary = extract_dir.join(minio_binary_name());
    if !binary.is_file() {
        let _ = fs::remove_dir_all(&extract_dir);
        return Err(format!(
            "minio archive {filename} did not contain a {} binary; refusing to install",
            minio_binary_name()
        ));
    }
    let _ = fs::remove_file(&managed);
    if let Err(error) = fs::rename(&binary, &managed) {
        let _ = fs::remove_dir_all(&extract_dir);
        return Err(format!(
            "cannot move {} into {}: {error}",
            binary.display(),
            managed.display()
        ));
    }
    let _ = fs::remove_dir_all(&extract_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&managed, fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("cannot make {} executable: {error}", managed.display()))?;
    }
    let version = minio_version(&managed)?;
    Ok(MinioInstalled { version, source: "downloaded", path: managed })
}

#[derive(Debug, Clone)]
pub struct MinioCredentials {
    pub user: String,
    pub password: String,
}

/// Root credentials, created on first use. The user is
/// `herd` plus 8 hex characters. The password is 48 hex
/// characters. MinIO requires at least 8 password
/// characters. The file is mode 0600.
pub fn ensure_credentials(config_dir: &Path) -> Result<MinioCredentials, String> {
    if let Some(credentials) = read_credentials(config_dir) {
        return Ok(credentials);
    }
    let user = format!("herd{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let password = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        &uuid::Uuid::new_v4().simple().to_string()[..16]
    );
    write_secret_file(&minio_credentials_path(config_dir), &format!("{user}\n{password}\n"))?;
    Ok(MinioCredentials { user, password })
}

pub fn read_credentials(config_dir: &Path) -> Option<MinioCredentials> {
    let text = fs::read_to_string(minio_credentials_path(config_dir)).ok()?;
    let mut lines = text.lines();
    let user = lines.next()?.trim().to_string();
    let password = lines.next()?.trim().to_string();
    if user.is_empty() || password.is_empty() {
        None
    } else {
        Some(MinioCredentials { user, password })
    }
}

/// Poll `GET /minio/health/live` until it answers 200.
pub async fn wait_minio_ready() -> Result<(), String> {
    let ready = crate::managed_http::wait_http_ok(
        &format!("http://127.0.0.1:{MINIO_API_PORT}/minio/health/live"),
        READY_TIMEOUT,
        READY_POLL,
    )
    .await;
    if ready {
        return Ok(());
    }
    Err({
        format!("minio did not answer GET /minio/health/live within {} s", READY_TIMEOUT.as_secs())
    })
}

/// `.env` writes for `storage.wire_env`, the Laravel S3
/// disk contract against a local MinIO endpoint.
pub fn storage_env_writes(credentials: &MinioCredentials) -> Vec<(String, String)> {
    vec![
        ("AWS_ACCESS_KEY_ID".to_string(), credentials.user.clone()),
        ("AWS_SECRET_ACCESS_KEY".to_string(), credentials.password.clone()),
        ("AWS_DEFAULT_REGION".to_string(), "us-east-1".to_string()),
        ("AWS_BUCKET".to_string(), MINIO_DEFAULT_BUCKET.to_string()),
        ("AWS_ENDPOINT".to_string(), format!("http://127.0.0.1:{MINIO_API_PORT}")),
        ("AWS_USE_PATH_STYLE_ENDPOINT".to_string(), "true".to_string()),
    ]
}

pub fn storage_config_env(credentials: &MinioCredentials) -> Vec<String> {
    storage_env_writes(credentials)
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_table_covers_every_supported_platform() {
        for (os, arch, suffix) in [
            ("linux", "x86_64", "linux_amd64.tar.gz"),
            ("linux", "aarch64", "linux_arm64.tar.gz"),
            ("macos", "x86_64", "darwin_amd64.tar.gz"),
            ("macos", "aarch64", "darwin_arm64.tar.gz"),
            ("windows", "x86_64", "windows_amd64.zip"),
            ("windows", "aarch64", "windows_arm64.zip"),
        ] {
            let (asset, sha) = minio_asset(os, arch).unwrap();
            assert!(asset.ends_with(suffix), "{os}-{arch}: {asset}");
            assert_eq!(sha.len(), 64, "{os}-{arch}");
            assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()), "{os}-{arch}");
            assert!(minio_download_url(&asset).contains("pgsty/silo"));
        }
        assert_eq!(
            minio_asset("linux", "x86_64").unwrap().1,
            "8667a204e198a8f5fa08d1a006dd5016ae7a44e48307c50eb4dcb56153e5e9ed"
        );
        assert!(minio_asset("freebsd", "x86_64").is_err());
    }

    #[test]
    fn version_parses_silo_and_minio_output() {
        assert_eq!(
            parse_minio_version(
                "silo version RELEASE.2026-12-07T07-00-00Z (commit-id=ce33110)\nRuntime: go1.27.4"
            )
            .unwrap(),
            "RELEASE.2026-12-07T07-00-00Z"
        );
        assert_eq!(
            parse_minio_version("minio version RELEASE.2025-09-07T16-13-09Z").unwrap(),
            "RELEASE.2025-09-07T16-13-09Z"
        );
        assert!(parse_minio_version("something else").is_err());
        assert!(parse_minio_version("").is_err());
    }

    #[test]
    fn service_def_carries_no_secret_env() {
        let config = PathBuf::from("/tmp/herd-test-config");
        let def = minio_service_def(&minio_binary_path(&config), &config);
        assert_eq!(def.name, "minio");
        assert_eq!(def.port, Some(9000));
        assert_eq!(def.kind.as_deref(), Some("storage"));
        assert!(def.env.is_empty(), "root credentials must never reach state.db");
        assert!(def.args.iter().any(|a| a == "127.0.0.1:9001"));
    }

    #[test]
    fn credentials_are_created_once_and_stored_0600() {
        let dir = std::env::temp_dir().join(format!("herd-storage-cred-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let first = ensure_credentials(&dir).unwrap();
        assert!(first.user.starts_with("herd"));
        assert_eq!(first.password.len(), 48);
        let second = ensure_credentials(&dir).unwrap();
        assert_eq!(second.user, first.user);
        assert_eq!(second.password, first.password);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                fs::metadata(minio_credentials_path(&dir)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_writes_match_the_laravel_s3_contract() {
        let credentials =
            MinioCredentials { user: "herd1234".to_string(), password: "secret".to_string() };
        let writes = storage_env_writes(&credentials);
        assert_eq!(writes.len(), 6);
        assert_eq!(writes[0], ("AWS_ACCESS_KEY_ID".to_string(), "herd1234".to_string()));
        assert_eq!(writes[3], ("AWS_BUCKET".to_string(), "herd".to_string()));
        assert_eq!(writes[4], ("AWS_ENDPOINT".to_string(), "http://127.0.0.1:9000".to_string()));
        assert_eq!(writes[5], ("AWS_USE_PATH_STYLE_ENDPOINT".to_string(), "true".to_string()));
    }
}

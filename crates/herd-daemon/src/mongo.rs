//! MongoDB managed service (protocol 1.22).
//!
//! The daemon provisions one MongoDB Community `mongod`
//! binary (pinned 8.3.18, SHA-256 pinned per platform from
//! the official `fastdl.mongodb.org` `.sha256` files, read
//! 12 Dec 2026; the linux x86_64 archive was downloaded in
//! the sandbox and its hash matches the official file) and
//! runs it as the supervisor service `mongodb` on loopback
//! port 27017. `lib.rs` holds only thin RPC handlers.
//!
//! License: MongoDB Community is SSPL, not an OSI open
//! source license. Herd downloads the binary to the user's
//! own machine and runs it locally; it does not offer
//! MongoDB as a service to third parties. The docs say
//! this plainly, same honesty rule as the Silo fork.
//!
//! Facts verified against the real binary (12 Dec 2026):
//! - `mongod --version` prints `db version v8.3.18` first.
//! - `--dbpath`, `--bind_ip 127.0.0.1`, `--port 27017`, and
//!   `--wiredTigerCacheSizeGB 0.25` start a standalone
//!   server; the log shows `cache_size=256M` and
//!   `Waiting for connections`; an OP_MSG `hello` against
//!   `admin` answers `isWritablePrimary` and `ok`.
//! - No `--auth`: loopback only, no credentials, the same
//!   shape as the other managed databases. Anything that
//!   can reach 127.0.0.1:27017 can read and write.
//! - The WiredTiger cache is capped at 0.25 GB. The
//!   MongoDB manual (Configuration File Options,
//!   `storage.wiredTiger.engineConfig.cacheSizeGB`) says
//!   values range from 0.25 GB to 10000 GB and the default
//!   is the larger of 50% of (RAM - 1 GB) or 0.256 GB, so
//!   0.25 is the smallest cap the server accepts and keeps
//!   a laptop from giving half its RAM to a local service.
//! - MongoDB 5.0 and later need AVX on x86_64. A CPU
//!   without AVX fails at start; the supervisor log tail
//!   in the start error says so.
//!
//! Download sizes for the pinned archives (Content-Length
//! from fastdl.mongodb.org, 12 Dec 2026): linux x86_64
//! 91,732,866 bytes, linux aarch64 85,195,011, macOS x86_64
//! 97,494,316, macOS arm64 89,177,438, Windows x86_64
//! 925,097,067 (the Windows zip carries extra tools and
//! symbols; only `bin/mongod.exe` is kept). The linux
//! archive is the Ubuntu 22.04 build, so it needs glibc
//! 2.35 or newer; older systems can put their own `mongod`
//! on PATH and install takes the system branch.

use crate::install::{
    HttpClient, extract_tar_gz_with_limits, extract_zip_with_limits, unique_suffix,
    verify_file_sha256,
};
use crate::state::ServiceDef;
use crate::supervisor::Supervisor;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Pinned MongoDB Community release (8.x line, Arya Q1).
pub const MONGO_VERSION: &str = "8.3.18";
/// Fixed loopback port. The `.env` contract depends on it.
pub const MONGO_PORT: u16 = 27017;
/// Supervisor service name.
pub const MONGO_SERVICE_NAME: &str = "mongodb";
/// Default database in the wired `MONGODB_URI`.
pub const MONGO_DEFAULT_DATABASE: &str = "herd";
/// Hint shown in status, config, and wire results. Herd
/// never installs the Laravel package and never touches
/// `DB_CONNECTION` (Arya Q3); both stay the project's
/// choice.
pub const MONGO_INSTALL_HINT: &str = "Laravel needs the laravel/mongodb package \
    (composer require laravel/mongodb) and DB_CONNECTION=mongodb in .env; \
    Herd writes MONGODB_URI only and never installs the package for you";

const DOWNLOAD_BASE: &str = "https://fastdl.mongodb.org";
/// The Windows zip is about 925 MB. The cap leaves headroom
/// and still bounds a hostile or broken download.
const MAX_DOWNLOAD_BYTES: u64 = 1536 * 1024 * 1024;
/// Extracted cap for this service only: the Windows zip
/// expands well past the shared 1 GiB archive limit before
/// `bin/mongod.exe` is lifted out and the rest dropped.
const MAX_EXTRACTED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_EXTRACT_ENTRIES: usize = 100_000;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(1800);
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const READY_POLL: Duration = Duration::from_millis(200);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Official archive path, filename, and pinned SHA-256 for
/// one (os, arch) pair. Hashes are the official
/// `<archive>.sha256` files on fastdl.mongodb.org, read
/// 12 Dec 2026. The linux x86_64 hash was confirmed by
/// downloading the archive and hashing it locally. A
/// platform with no entry is refused, never guessed:
/// MongoDB ships no Windows arm64 archive.
pub fn mongo_asset(
    os: &str,
    arch: &str,
) -> Result<(&'static str, &'static str, &'static str), String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok((
            "linux/mongodb-linux-x86_64-ubuntu2204-8.3.18.tgz",
            "mongodb-linux-x86_64-ubuntu2204-8.3.18",
            "3d3c42c9592debd63124ec59d92b597f4548cff9c0e6085f9f5ad62303e8256e",
        )),
        ("linux", "aarch64") => Ok((
            "linux/mongodb-linux-aarch64-ubuntu2204-8.3.18.tgz",
            "mongodb-linux-aarch64-ubuntu2204-8.3.18",
            "0aa9f22cff6f599b3ecffd07e25eefce6ecd83e9fd11d14e02f0ff7487691c93",
        )),
        ("macos", "x86_64") => Ok((
            "osx/mongodb-macos-x86_64-8.3.18.tgz",
            "mongodb-macos-x86_64-8.3.18",
            "42b0951df0ca51b5e297b7c4b4512553f76be02bd411189fd3719fafc151ce35",
        )),
        ("macos", "aarch64") => Ok((
            "osx/mongodb-macos-arm64-8.3.18.tgz",
            "mongodb-macos-arm64-8.3.18",
            "8df346787eb0264157608764a95190aa8b60ca78384ffd0d1460afb827e9ae60",
        )),
        ("windows", "x86_64") => Ok((
            "windows/mongodb-windows-x86_64-8.3.18.zip",
            "mongodb-windows-x86_64-8.3.18",
            "a910b89743faf00fa4065eaecf73c4906262391cd1691e4c7e7e50d8f1a8dc9a",
        )),
        _ => Err(format!(
            "mongodb {MONGO_VERSION} has no verified archive for {os}-{arch}; \
            install a mongod binary for this platform yourself and put it on PATH, \
            then run mongo.install again"
        )),
    }
}

pub fn mongo_download_url(archive_path: &str) -> String {
    format!("{DOWNLOAD_BASE}/{archive_path}")
}

/// `<config>/mongodb`: binary and data live here.
pub fn mongo_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("mongodb")
}

pub fn mongo_data_dir(config_dir: &Path) -> PathBuf {
    mongo_dir(config_dir).join("data")
}

pub fn mongo_binary_name() -> &'static str {
    if cfg!(windows) { "mongod.exe" } else { "mongod" }
}

pub fn mongo_binary_path(config_dir: &Path) -> PathBuf {
    mongo_dir(config_dir).join(mongo_binary_name())
}

pub fn mongo_uri() -> String {
    format!("mongodb://127.0.0.1:{MONGO_PORT}/{MONGO_DEFAULT_DATABASE}")
}

/// Standalone, loopback only, no auth, WiredTiger cache
/// capped at the documented minimum (see module docs).
pub fn mongo_args(config_dir: &Path) -> Vec<String> {
    vec![
        "--dbpath".to_string(),
        mongo_data_dir(config_dir).to_string_lossy().into_owned(),
        "--bind_ip".to_string(),
        "127.0.0.1".to_string(),
        "--port".to_string(),
        MONGO_PORT.to_string(),
        "--wiredTigerCacheSizeGB".to_string(),
        "0.25".to_string(),
    ]
}

/// Stored definition. No env and no secret: MongoDB here
/// runs without auth on loopback, like the other managed
/// databases.
pub fn mongo_service_def(binary: &Path, config_dir: &Path) -> ServiceDef {
    ServiceDef {
        name: MONGO_SERVICE_NAME.to_string(),
        command: binary.to_string_lossy().into_owned(),
        args: mongo_args(config_dir),
        port: Some(MONGO_PORT),
        workdir: Some(mongo_dir(config_dir).to_string_lossy().into_owned()),
        kind: Some("mongo".to_string()),
        env: Vec::new(),
    }
}

/// Parse `db version v8.3.18` from `--version` output.
pub fn parse_mongo_version(output: &str) -> Result<String, String> {
    let first = output.lines().next().unwrap_or("").trim();
    if let Some(version) = first.strip_prefix("db version ") {
        let version = version.trim().strip_prefix('v').unwrap_or(version.trim());
        if !version.is_empty() && version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Ok(version.to_string());
        }
    }
    Err(format!("could not parse a version from `mongod --version` output: {output:?}"))
}

pub fn mongo_version(binary: &Path) -> Result<String, String> {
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
    parse_mongo_version(&String::from_utf8_lossy(&output.stdout))
}

pub fn detect_system_mongod() -> Option<PathBuf> {
    if let Some(path) = Supervisor::resolve_binary("mongod") {
        return Some(path);
    }
    if cfg!(windows) {
        return Supervisor::resolve_binary("mongod.exe");
    }
    None
}

#[derive(Debug, Clone)]
pub struct MongoInstalled {
    pub version: String,
    pub source: &'static str,
    pub path: PathBuf,
}

/// Install: managed binary already on disk wins, then a
/// system `mongod` on PATH, then the pinned download
/// verified against the pinned SHA-256 and extracted.
/// Only `bin/mongod` is kept from the archive, plus the
/// license files next to it. Data survives reinstall.
/// Blocking.
pub fn install_mongo(config_dir: &Path, client: &dyn HttpClient) -> Result<MongoInstalled, String> {
    let dir = mongo_dir(config_dir);
    fs::create_dir_all(mongo_data_dir(config_dir)).map_err(|error| {
        format!("cannot create {}: {error}", mongo_data_dir(config_dir).display())
    })?;
    let managed = mongo_binary_path(config_dir);
    if managed.is_file() {
        let version = mongo_version(&managed)?;
        return Ok(MongoInstalled { version, source: "managed", path: managed });
    }
    if let Some(system) = detect_system_mongod() {
        let version = mongo_version(&system)?;
        return Ok(MongoInstalled { version, source: "system", path: system });
    }
    let (archive_path, stem, sha) = mongo_asset(std::env::consts::OS, std::env::consts::ARCH)?;
    let download_path = dir.join(format!(".mongodb-download-{}", unique_suffix()));
    let url = mongo_download_url(archive_path);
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
    let extract_dir = dir.join(format!(".mongodb-extract-{}", unique_suffix()));
    if let Err(error) = fs::create_dir_all(&extract_dir) {
        let _ = fs::remove_file(&download_path);
        return Err(format!("cannot create {}: {error}", extract_dir.display()));
    }
    let extracted = if archive_path.ends_with(".zip") {
        extract_zip_with_limits(
            &download_path,
            &extract_dir,
            MAX_EXTRACTED_BYTES,
            MAX_EXTRACT_ENTRIES,
        )
    } else {
        extract_tar_gz_with_limits(
            &download_path,
            &extract_dir,
            MAX_EXTRACTED_BYTES,
            MAX_EXTRACT_ENTRIES,
        )
    };
    if let Err(error) = extracted {
        let _ = fs::remove_dir_all(&extract_dir);
        let _ = fs::remove_file(&download_path);
        return Err(error);
    }
    let _ = fs::remove_file(&download_path);
    let root = extract_dir.join(stem);
    let binary = root.join("bin").join(mongo_binary_name());
    if !binary.is_file() {
        let _ = fs::remove_dir_all(&extract_dir);
        return Err(format!(
            "mongodb archive {archive_path} did not contain bin/{}; refusing to install",
            mongo_binary_name()
        ));
    }
    for license in ["LICENSE-Community.txt", "THIRD-PARTY-NOTICES"] {
        let from = root.join(license);
        if from.is_file() {
            let _ = fs::copy(&from, dir.join(license));
        }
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
    let version = mongo_version(&managed)?;
    Ok(MongoInstalled { version, source: "downloaded", path: managed })
}

/// Poll a TCP connect to 127.0.0.1:27017. mongod has no
/// HTTP health route; the caller also checks the child is
/// still alive after this passes, so a foreign process
/// holding the port cannot fake readiness.
pub async fn wait_mongo_ready() -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let connect = tokio::net::TcpStream::connect(("127.0.0.1", MONGO_PORT));
        if tokio::time::timeout(CONNECT_TIMEOUT, connect).await.is_ok_and(|r| r.is_ok()) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "mongod did not accept TCP connections on 127.0.0.1:{MONGO_PORT} within {} s",
                READY_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

/// `.env` writes for `mongo.wire_env`. Only `MONGODB_URI`;
/// `DB_CONNECTION` is never touched (Arya Q3).
pub fn mongo_env_writes() -> Vec<(String, String)> {
    vec![("MONGODB_URI".to_string(), mongo_uri())]
}

pub fn mongo_config_env() -> Vec<String> {
    mongo_env_writes().into_iter().map(|(key, value)| format!("{key}={value}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_table_covers_every_supported_platform() {
        for (os, arch, archive) in [
            ("linux", "x86_64", "linux/mongodb-linux-x86_64-ubuntu2204-8.3.18.tgz"),
            ("linux", "aarch64", "linux/mongodb-linux-aarch64-ubuntu2204-8.3.18.tgz"),
            ("macos", "x86_64", "osx/mongodb-macos-x86_64-8.3.18.tgz"),
            ("macos", "aarch64", "osx/mongodb-macos-arm64-8.3.18.tgz"),
            ("windows", "x86_64", "windows/mongodb-windows-x86_64-8.3.18.zip"),
        ] {
            let (asset, stem, sha) = mongo_asset(os, arch).unwrap();
            assert_eq!(asset, archive, "{os}-{arch}");
            assert!(asset.contains(stem), "{os}-{arch}");
            assert_eq!(sha.len(), 64, "{os}-{arch}");
            assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()), "{os}-{arch}");
            assert!(mongo_download_url(asset).starts_with("https://fastdl.mongodb.org/"));
            assert!(asset.contains(MONGO_VERSION), "{os}-{arch}");
        }
        assert_eq!(
            mongo_asset("linux", "x86_64").unwrap().2,
            "3d3c42c9592debd63124ec59d92b597f4548cff9c0e6085f9f5ad62303e8256e"
        );
        assert!(mongo_asset("windows", "aarch64").is_err(), "no Windows arm64 archive exists");
        assert!(mongo_asset("freebsd", "x86_64").is_err());
    }

    #[test]
    fn version_parses_the_real_output() {
        assert_eq!(parse_mongo_version("db version v8.3.18\nBuild Info: {\n").unwrap(), "8.3.18");
        assert_eq!(parse_mongo_version("db version v7.0.14").unwrap(), "7.0.14");
        assert!(parse_mongo_version("mongod 8.3.18").is_err());
        assert!(parse_mongo_version("").is_err());
    }

    #[test]
    fn service_def_is_loopback_no_auth_small_cache() {
        let config = PathBuf::from("/tmp/herd-test-config");
        let def = mongo_service_def(&mongo_binary_path(&config), &config);
        assert_eq!(def.name, "mongodb");
        assert_eq!(def.port, Some(27017));
        assert_eq!(def.kind.as_deref(), Some("mongo"));
        assert!(def.env.is_empty());
        assert!(def.args.iter().any(|a| a == "127.0.0.1"), "loopback bind only");
        assert!(!def.args.iter().any(|a| a == "--auth"), "no auth, loopback shape");
        let cache = def.args.iter().position(|a| a == "--wiredTigerCacheSizeGB").unwrap();
        assert_eq!(def.args[cache + 1], "0.25", "documented minimum cache cap");
    }

    #[test]
    fn env_writes_touch_mongodb_uri_only() {
        assert_eq!(
            mongo_env_writes(),
            vec![("MONGODB_URI".to_string(), "mongodb://127.0.0.1:27017/herd".to_string())]
        );
        assert!(MONGO_INSTALL_HINT.contains("laravel/mongodb"));
        assert!(MONGO_INSTALL_HINT.contains("DB_CONNECTION"));
    }
}

//! Managed database services (v1, v0.3.0).
//!
//! One instance per database type (`"postgres"`, `"mysql"`), a
//! single pinned version per type, installed under
//! `<config>/databases/bin/<type>/<version>/` with its data under
//! `<config>/databases/data/<name>/`. Binaries and data live in
//! separate trees so uninstalling the binaries never touches the
//! data (the data dir is only removed with an explicit
//! `--delete-data`).
//!
//! Sources, in the same words the design doc uses:
//! - PostgreSQL 17: the EnterpriseDB zip on Windows (verified
//!   against its published `.sha256`), a system install on macOS
//!   and Linux (Homebrew `postgresql@17`, `apt postgresql-17`,
//!   or the distribution's package). The EDB macOS zip has no
//!   published SHA-256 (its `.sha256` object answers 403 on the
//!   CDN, verified 5 Dec 2026), so macOS uses the system
//!   install too: an archive without a publisher checksum is
//!   never installed, even when the download itself works.
//! - MySQL 8.0: the Oracle tarball/zip, verified with GPG
//!   (see `gpg.rs`; Oracle publishes no SHA-256 for these
//!   archives, only MD5 and a detached signature).
//!
//! MySQL 8.0 reached end of support in April 2026 and 8.0.46 is
//! the final 8.0 release; the pinned version is the newest 8.0
//! Oracle ships, and the decision to ship 8.0 in v1 was Arya's
//! (5 Dec 2026). Nothing here guesses at a newer 8.0.
//!
//! The credentials are fixed by design: user `root`, empty
//! password, loopback only. That is a development-only choice
//! (the design doc's Q5); the daemons bind 127.0.0.1 and the
//! connection info says so.

use crate::gpg;
use crate::install::{
    DOWNLOAD_TIMEOUT, HttpClient, METADATA_TIMEOUT, extract_tar_gz_with_limits,
    extract_tar_xz_with_limits, extract_zip_with_limits, unique_suffix, verify_file_sha256,
};
use crate::runtimes::{
    SOURCE_SYSTEM_MANAGER, extract_version, find_program, path_dirs, run_child_with_timeout,
};
use crate::state::{DbService, ServiceDef};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

// ---------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------

/// PostgreSQL major version v1 installs (17.12 is the newest 17.x
/// on the EDB CDN, verified live 5 Dec 2026).
pub const POSTGRES_MAJOR: u32 = 17;
/// Exact PostgreSQL version v1 installs.
pub const POSTGRES_VERSION: &str = "17.12";
/// MySQL 8.0 version v1 installs (8.0.46, released 2026-04-21, is
/// the final 8.0 release; see the module docs).
pub const MYSQL_VERSION: &str = "8.0.46";

/// Default ports, from the runtime catalog (`catalog_default` in
/// `services.rs` already lists these).
pub const POSTGRES_DEFAULT_PORT: u16 = 5432;
pub const MYSQL_DEFAULT_PORT: u16 = 3306;

/// Install source recorded in the registry for a PostgreSQL
/// archive install.
pub const SOURCE_POSTGRES_ARCHIVE: &str = "postgres-archive";
/// Install source recorded in the registry for a MySQL archive
/// install.
pub const SOURCE_MYSQL_ARCHIVE: &str = "mysql-archive";

/// MySQL archives are ~851 MB (Linux) and ~236 MB (Windows); the
/// runtime cap of 256 MB (`MAX_ARCHIVE_BYTES`) is too small, so
/// database archives get their own 1 GiB cap. An archive over the
/// cap is refused before it is downloaded in full.
pub const MAX_DB_ARCHIVE_BYTES: u64 = 1 << 30;
/// Extracted database trees are a few GB at most; the cap is a
/// safety bound, not a target.
pub const MAX_DB_EXTRACTED_BYTES: u64 = 4 << 30;
/// A database archive carries at most a few thousand files.
pub const MAX_DB_EXTRACT_ENTRIES: usize = 20_000;

/// The client commands (`psql`, `mysql`, `pg_dump`, ...) get 60 s
/// each; a dump of a large database is still bounded by this, and
/// the caller reports the timeout instead of hanging the RPC.
pub const DB_CLIENT_TIMEOUT: Duration = Duration::from_secs(60);
/// A server binary gets 30 s to answer `--version`.
pub const DB_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// `initdb` / `mysqld --initialize-insecure` get 10 minutes; a
/// first init on a slow disk is the one place a long wait is
/// legitimate.
pub const DB_INIT_TIMEOUT: Duration = Duration::from_secs(600);
/// How long `db.install` waits for the freshly started server to
/// answer its readiness probe before rolling the install back.
pub const DB_READY_TIMEOUT: Duration = Duration::from_secs(60);
/// How many times `db.install` retries the start with a fresh
/// port when the spawn fails (same shape as
/// `SERVE_PORT_ATTEMPTS` in the serve handler).
pub const DB_INSTALL_START_ATTEMPTS: usize = 3;

/// The database types v1 knows: PostgreSQL 17 and MySQL 8.0.
pub fn known_db_types() -> &'static [&'static str] {
    &["postgres", "mysql"]
}

/// Default port for a database type, or `None` for an unknown type.
pub fn default_port(db_type: &str) -> Option<u16> {
    match db_type {
        "postgres" => Some(POSTGRES_DEFAULT_PORT),
        "mysql" => Some(MYSQL_DEFAULT_PORT),
        _ => None,
    }
}

/// Pinned version for a database type, or `None` for an unknown
/// type. The only version v1 installs; `--version` accepts it and
/// refuses anything else.
pub fn pinned_version(db_type: &str) -> Option<&'static str> {
    match db_type {
        "postgres" => Some(POSTGRES_VERSION),
        "mysql" => Some(MYSQL_VERSION),
        _ => None,
    }
}

/// System databases `db.drop` refuses to drop, per type.
pub fn system_databases(db_type: &str) -> &'static [&'static str] {
    match db_type {
        "postgres" => &["postgres", "template0", "template1"],
        "mysql" => &["mysql", "information_schema", "performance_schema", "sys"],
        _ => &[],
    }
}

/// Default database `db.connection` reports when no database is
/// named: PostgreSQL's own `postgres` database; MySQL has no
/// default, so the URL carries no database at all.
pub fn default_database(db_type: &str) -> Option<&'static str> {
    match db_type {
        "postgres" => Some("postgres"),
        _ => None,
    }
}

/// Names of the database services that should start when the
/// daemon boots: the ones with `autostart` set. Pure, so the
/// selection is unit-testable; the daemon's boot task starts
/// exactly these and logs failures without failing boot.
pub fn autostart_services(services: &[DbService]) -> Vec<String> {
    services.iter().filter(|s| s.autostart).map(|s| s.name.clone()).collect()
}

// ---------------------------------------------------------------------
// Download URLs (test-overridable, like `InstallUrls`)
// ---------------------------------------------------------------------

/// Base URLs for database archives. The production values are
/// the publishers' CDNs; tests point them at a local server.
#[derive(Debug, Clone)]
pub struct DbInstallUrls {
    /// `https://get.enterprisedb.com/postgresql` in production.
    pub postgres_base: String,
    /// `https://cdn.mysql.com/Downloads/MySQL-8.0` in production.
    pub mysql_base: String,
}

impl Default for DbInstallUrls {
    fn default() -> Self {
        Self {
            postgres_base: "https://get.enterprisedb.com/postgresql".to_string(),
            mysql_base: "https://cdn.mysql.com/Downloads/MySQL-8.0".to_string(),
        }
    }
}

/// Archive file name for a PostgreSQL EDB zip, e.g.
/// `postgresql-17.12-1-windows-x64-binaries.zip`. The `-1` is the
/// EDB build number for the 17.12 release.
pub fn postgres_archive_filename(version: &str) -> String {
    format!("postgresql-{version}-1-windows-x64-binaries.zip")
}

/// Archive file name for a MySQL release, per platform.
pub fn mysql_archive_filename(version: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("mysql-{version}-winx64.zip")
    } else if cfg!(target_os = "macos") {
        let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "x86_64" };
        // 8.0.46 ships macos15 archives (macos14 file names 404).
        format!("mysql-{version}-macos15-{arch}.tar.gz")
    } else {
        format!("mysql-{version}-linux-glibc2.28-x86_64.tar.xz")
    }
}

// ---------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------

/// `<config>/databases`.
pub fn databases_root(config_dir: &Path) -> PathBuf {
    config_dir.join("databases")
}

/// `<config>/databases/bin/<db_type>/<version>`.
pub fn db_bin_dir(config_dir: &Path, db_type: &str, version: &str) -> PathBuf {
    databases_root(config_dir).join("bin").join(db_type).join(version)
}

/// `<config>/databases/data/<name>`.
pub fn db_data_dir(config_dir: &Path, name: &str) -> PathBuf {
    databases_root(config_dir).join("data").join(name)
}

/// Resolve the directory that holds the database tools from a
/// stored install record: an archive install stores the version
/// root (`databases/bin/<type>/<version>`), and the tools live
/// in `bin/` under it; a system-manager install stores the
/// tools directory itself. Any other source is treated as an
/// archive layout: the only stored layout with a `bin/` subdir,
/// so a wrong guess fails closed (the tool path does not exist)
/// instead of running a stranger's binary.
pub fn db_tools_dir(source: &str, binary_dir: &Path) -> PathBuf {
    if source == SOURCE_SYSTEM_MANAGER { binary_dir.to_path_buf() } else { binary_dir.join("bin") }
}

/// Resolve one database tool inside a tools dir: Windows archives
/// contain `postgres.exe` / `mysqld.exe` etc., so the spawn path
/// needs the `.exe` suffix there; elsewhere the bare name.
pub fn db_tool_path(bin_dir: &Path, tool: &str) -> PathBuf {
    if cfg!(target_os = "windows") {
        bin_dir.join(format!("{tool}.exe"))
    } else {
        bin_dir.join(tool)
    }
}

// ---------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------

/// A database name is a SQL identifier: it must start with a
/// letter or underscore, then letters, digits, `_`, or `$`, and
/// be at most 63 bytes (PostgreSQL's identifier limit; MySQL
/// allows 64, so 63 is safe for both). Anything else is refused
/// before it reaches a client command, so the name can be
/// embedded in `CREATE DATABASE "name"` without quoting worries.
pub fn validate_database_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("database name must not be empty".to_string());
    }
    if name.len() > 63 {
        return Err(format!("database name {name:?} is longer than 63 characters"));
    }
    let mut chars = name.chars();
    let first = chars.next().expect("non-empty name");
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(format!("database name {name:?} must start with a letter or underscore"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return Err(format!(
            "database name {name:?} may only contain letters, digits, '_' and '$'"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Process helper
// ---------------------------------------------------------------------

/// Run a command and wait for it to finish, killing the whole
/// process tree on timeout (via `runtimes::run_child_with_timeout`:
/// own process group, piped drains, group kill on timeout). A
/// non-zero exit is an error whose message carries the trimmed
/// stderr, so the caller can say what the tool itself said.
pub fn run_command_timeout(
    binary: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let output = run_child_with_timeout(binary, args, timeout, &[]).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            format!("{} timed out after {timeout:?}", binary.display())
        } else {
            format!("failed to run {}: {e}", binary.display())
        }
    })?;
    if output.status.success() {
        Ok(output)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        if stderr.is_empty() {
            Err(format!("{} exited with status {}", binary.display(), output.status))
        } else {
            Err(format!("{} failed: {stderr}", binary.display()))
        }
    }
}

/// Run a command with a timeout and return its stdout as text.
/// The timeout kill goes through `kill_child_tree` so a hung
/// child (and any children it spawned) does not outlive the call.
pub fn run_capture_timeout(
    binary: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    let output = run_command_timeout(binary, args, timeout)?;
    String::from_utf8(output.stdout)
        .map_err(|e| format!("{} printed non-UTF-8 output: {e}", binary.display()))
}

/// Probe a server binary's version: `<binary> --version`, first
/// semver-looking token of the output. `postgres --version`
/// prints `postgres (PostgreSQL) 17.12`; `mysqld --version`
/// prints `mysqld  Ver 8.0.46 ...`.
pub fn probe_binary_version(binary: &Path) -> Result<String, String> {
    let output = run_capture_timeout(binary, &["--version"], DB_PROBE_TIMEOUT)?;
    extract_version(&output).ok_or_else(|| {
        format!("{} --version printed no version: {}", binary.display(), output.trim())
    })
}

// ---------------------------------------------------------------------
// Install plan (pure decision)
// ---------------------------------------------------------------------

/// How a database type is installed on this platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbInstallAction {
    /// Download the publisher archive, verify it, extract it.
    ViaArchive,
    /// Use an install the OS package manager already put on the
    /// machine; refuse with a clear manual command when absent.
    ViaSystemManager,
}

/// Decide how a database type is installed here, before any
/// download or directory is touched. Windows takes the archive
/// for both engines; macOS and Linux take the system install
/// for PostgreSQL (no publisher checksum exists for the EDB
/// macOS zip) and the archive for MySQL.
pub fn install_plan(db_type: &str) -> Result<DbInstallAction, String> {
    match db_type {
        "postgres" => {
            if cfg!(target_os = "windows") {
                Ok(DbInstallAction::ViaArchive)
            } else {
                Ok(DbInstallAction::ViaSystemManager)
            }
        }
        "mysql" => Ok(DbInstallAction::ViaArchive),
        other => Err(format!(
            "unknown database type {other:?}; known types: {}",
            known_db_types().join(", ")
        )),
    }
}

// ---------------------------------------------------------------------
// PostgreSQL archive (Windows)
// ---------------------------------------------------------------------

/// Parse an EDB `.sha256` file: one line, `<hex>  <filename>`.
/// The filename must match the archive being verified, and the
/// hash must be 64 lowercase hex digits. Anything else is a
/// refusal, not a fallback.
pub fn parse_edb_sha256(text: &str, filename: &str) -> Result<String, String> {
    let line = text.lines().next().ok_or_else(|| "empty .sha256 file".to_string())?;
    let mut parts = line.split_whitespace();
    let hash = parts.next().ok_or_else(|| "empty .sha256 file".to_string())?;
    let name = parts.next().ok_or_else(|| format!("malformed .sha256 line: {line:?}"))?;
    if name != filename {
        return Err(format!(".sha256 names {name:?}, expected {filename:?}; refusing to verify"));
    }
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(".sha256 hash {hash:?} is not 64 hex digits"));
    }
    Ok(hash.to_lowercase())
}

/// Result of a successful archive/system install: the binaries
/// and the initialized data dir, ready to be registered and
/// started by the caller. The caller owns the registry row, the
/// service definition, and the rollback on a later failure.
#[derive(Debug, Clone)]
pub struct DbInstalled {
    pub name: String,
    pub db_type: String,
    pub version: String,
    pub binary_dir: PathBuf,
    pub data_dir: PathBuf,
    pub source: String,
    /// True when the install reused a data dir that already existed
    /// (kept by an uninstall without `--delete-data`): rollback
    /// must not delete it, or a failed reinstall would destroy
    /// data the operator deliberately kept.
    pub reused_data_dir: bool,
}

/// A data dir is reusable for a fresh install when it already
/// holds an initialized cluster of the same major version:
/// PostgreSQL writes `PG_VERSION` (major only, e.g. `17`) at
/// init; MySQL writes the `mysql/` system-schema dir. Anything
/// else in the way is refused, so a reinstall never re-inits
/// over unrelated files.
fn postgres_data_dir_reusable(data_dir: &Path, version: &str) -> bool {
    let major = version.split('.').next().unwrap_or(version);
    match fs::read_to_string(data_dir.join("PG_VERSION")) {
        Ok(found) => found.trim() == major,
        Err(_) => false,
    }
}

fn mysql_data_dir_reusable(data_dir: &Path) -> bool {
    data_dir.join("mysql").is_dir()
}

/// Install PostgreSQL on Windows: download the EDB zip plus its
/// `.sha256`, verify, extract into a temp dir, probe the version,
/// then init the data dir (into a temp dir, renamed into place).
/// The caller passes the resolved port only for the returned
/// record; the binaries do not need it until start.
pub fn install_postgres_archive(
    config_dir: &Path,
    version: &str,
    urls: &DbInstallUrls,
    http: &dyn HttpClient,
) -> Result<DbInstalled, String> {
    let filename = postgres_archive_filename(version);
    let archive_url = format!("{}/{filename}", urls.postgres_base);
    let sha_url = format!("{archive_url}.sha256");
    let bin_dir = db_bin_dir(config_dir, "postgres", version);
    if bin_dir.exists() {
        return Err(format!(
            "PostgreSQL {version} binaries already exist at {}; refusing to re-install over them",
            bin_dir.display()
        ));
    }
    let data_dir = db_data_dir(config_dir, "postgres");
    let reused_data_dir = if data_dir.exists() {
        if postgres_data_dir_reusable(&data_dir, version) {
            true
        } else {
            return Err(format!(
                "PostgreSQL data directory {} already exists and is not an initialized PostgreSQL {} cluster; refusing to re-init over it",
                data_dir.display(),
                version.split('.').next().unwrap_or(version)
            ));
        }
    } else {
        false
    };
    let tmp_root = databases_root(config_dir).join(format!(".tmp-{}", unique_suffix()));
    fs::create_dir_all(&tmp_root)
        .map_err(|e| format!("failed to create temp dir {}: {e}", tmp_root.display()))?;
    let result = install_postgres_archive_inner(
        config_dir,
        version,
        http,
        &archive_url,
        &sha_url,
        &filename,
        &bin_dir,
        &data_dir,
        &tmp_root,
        reused_data_dir,
    );
    let _ = fs::remove_dir_all(&tmp_root);
    if result.is_err() {
        // The bin dir did not exist when this call started (checked
        // above), so anything there now is this attempt's partial
        // work: a failed init after a successful rename must not
        // leave binaries behind for the next retry to trip over.
        // The data dir can only appear via a successful init, which
        // is the last step, so there is nothing to clean there.
        let _ = fs::remove_dir_all(&bin_dir);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn install_postgres_archive_inner(
    config_dir: &Path,
    version: &str,
    http: &dyn HttpClient,
    archive_url: &str,
    sha_url: &str,
    filename: &str,
    bin_dir: &Path,
    data_dir: &Path,
    tmp_root: &Path,
    reused_data_dir: bool,
) -> Result<DbInstalled, String> {
    let archive_path = tmp_root.join(filename);
    http.fetch_file(archive_url, &archive_path, MAX_DB_ARCHIVE_BYTES, DOWNLOAD_TIMEOUT)
        .map_err(|e| format!("failed to download {archive_url}: {e}"))?;
    let expected_bytes = http
        .fetch_bytes(sha_url, 4096, METADATA_TIMEOUT)
        .map_err(|e| format!("failed to download {sha_url}: {e}"))?;
    let expected = String::from_utf8(expected_bytes)
        .map_err(|e| format!("{sha_url} is not valid UTF-8: {e}"))?;
    let expected = parse_edb_sha256(&expected, filename)?;
    verify_file_sha256(&archive_path, &expected)?;
    let extract_tmp = tmp_root.join("extract");
    fs::create_dir_all(&extract_tmp)
        .map_err(|e| format!("failed to create {}: {e}", extract_tmp.display()))?;
    extract_zip_with_limits(
        &archive_path,
        &extract_tmp,
        MAX_DB_EXTRACTED_BYTES,
        MAX_DB_EXTRACT_ENTRIES,
    )
    .map_err(|e| format!("failed to extract {filename}: {e}"))?;
    // The EDB zip has one root dir, `pgsql/`, holding `bin/`,
    // `lib/`, `share/`. The extractor strips that root, so the
    // binaries land directly in `extract_tmp/bin`.
    let extracted_bin = extract_tmp.join("bin");
    let server = db_tool_path(&extracted_bin, "postgres");
    if !server.exists() {
        return Err(format!(
            "archive {filename} did not contain bin/postgres; refusing to install an incomplete tree"
        ));
    }
    let probed = probe_binary_version(&server)?;
    if probed != version {
        return Err(format!(
            "archive {filename} contains PostgreSQL {probed}, expected {version}; refusing to install"
        ));
    }
    fs::create_dir_all(bin_dir.parent().expect("bin dir has a parent")).map_err(|e| {
        format!(
            "failed to create {}: {e}",
            bin_dir.parent().expect("bin dir has a parent").display()
        )
    })?;
    fs::rename(&extract_tmp, bin_dir)
        .map_err(|e| format!("failed to move binaries into {}: {e}", bin_dir.display()))?;
    // `bin_dir` is the version root (bin/, lib/, share/); the
    // tools `init_postgres` runs live in bin/.
    if !reused_data_dir {
        init_postgres(config_dir, &bin_dir.join("bin"), data_dir)?;
    }
    Ok(DbInstalled {
        name: "postgres".to_string(),
        db_type: "postgres".to_string(),
        version: version.to_string(),
        binary_dir: bin_dir.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        source: SOURCE_POSTGRES_ARCHIVE.to_string(),
        reused_data_dir,
    })
}

/// Initialize a PostgreSQL data directory: `initdb -D <tmp> -U
/// root --auth=trust`, then atomically rename the temp dir into
/// place (the PR-A pattern: a failed init leaves no half-made
/// data dir behind). `initdb` refuses to run as root; that
/// failure is reported verbatim so the operator knows why.
pub fn init_postgres(config_dir: &Path, bin_dir: &Path, data_dir: &Path) -> Result<(), String> {
    let initdb = db_tool_path(bin_dir, "initdb");
    if !initdb.exists() {
        return Err(format!("{} has no initdb; refusing to init", bin_dir.display()));
    }
    let tmp_data =
        databases_root(config_dir).join("data").join(format!(".tmp-postgres-{}", unique_suffix()));
    let data_parent = tmp_data.parent().expect("data dir has a parent");
    fs::create_dir_all(data_parent)
        .map_err(|e| format!("failed to create {}: {e}", data_parent.display()))?;
    let result = run_command_timeout(
        &initdb,
        &["-D", &tmp_data.to_string_lossy(), "-U", "root", "--auth=trust"],
        DB_INIT_TIMEOUT,
    );
    match result {
        Ok(_) => {
            fs::rename(&tmp_data, data_dir).map_err(|e| {
                let _ = fs::remove_dir_all(&tmp_data);
                format!("failed to move data dir into {}: {e}", data_dir.display())
            })?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_data);
            if e.contains("cannot be run as root") {
                Err(format!(
                    "initdb refuses to run as root; run the Herd daemon as a normal user to install PostgreSQL ({e})"
                ))
            } else {
                Err(format!("initdb failed: {e}"))
            }
        }
    }
}

// ---------------------------------------------------------------------
// MySQL archive (all platforms)
// ---------------------------------------------------------------------

/// Install MySQL: download the Oracle archive plus its `.asc`,
/// verify the archive with GPG (see `gpg.rs`; Oracle publishes
/// no SHA-256 for these archives, only MD5 and a detached
/// signature, and the design decision is GPG, not MD5), extract
/// into a temp dir, probe the version, then init the data dir
/// (into a temp dir, renamed into place). The caller passes the
/// resolved port only for the returned record; the binaries do
/// not need it until start.
pub fn install_mysql_archive(
    config_dir: &Path,
    version: &str,
    urls: &DbInstallUrls,
    http: &dyn HttpClient,
) -> Result<DbInstalled, String> {
    let filename = mysql_archive_filename(version);
    let archive_url = format!("{}/{filename}", urls.mysql_base);
    let sig_url = format!("{archive_url}.asc");
    let bin_dir = db_bin_dir(config_dir, "mysql", version);
    if bin_dir.exists() {
        return Err(format!(
            "MySQL {version} binaries already exist at {}; refusing to re-install over them",
            bin_dir.display()
        ));
    }
    let data_dir = db_data_dir(config_dir, "mysql");
    let reused_data_dir = if data_dir.exists() {
        if mysql_data_dir_reusable(&data_dir) {
            true
        } else {
            return Err(format!(
                "MySQL data directory {} already exists and is not an initialized MySQL cluster; refusing to re-init over it",
                data_dir.display()
            ));
        }
    } else {
        false
    };
    let tmp_root = databases_root(config_dir).join(format!(".tmp-{}", unique_suffix()));
    fs::create_dir_all(&tmp_root)
        .map_err(|e| format!("failed to create temp dir {}: {e}", tmp_root.display()))?;
    let result = install_mysql_archive_inner(
        config_dir,
        version,
        http,
        &archive_url,
        &sig_url,
        &filename,
        &bin_dir,
        &data_dir,
        &tmp_root,
        reused_data_dir,
    );
    let _ = fs::remove_dir_all(&tmp_root);
    if result.is_err() {
        // The bin dir did not exist when this call started (checked
        // above), so anything there now is this attempt's partial
        // work: a failed init after a successful rename must not
        // leave binaries behind for the next retry to trip over.
        // The data dir can only appear via a successful init, which
        // is the last step, so there is nothing to clean there.
        let _ = fs::remove_dir_all(&bin_dir);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn install_mysql_archive_inner(
    config_dir: &Path,
    version: &str,
    http: &dyn HttpClient,
    archive_url: &str,
    sig_url: &str,
    filename: &str,
    bin_dir: &Path,
    data_dir: &Path,
    tmp_root: &Path,
    reused_data_dir: bool,
) -> Result<DbInstalled, String> {
    let archive_path = tmp_root.join(filename);
    http.fetch_file(archive_url, &archive_path, MAX_DB_ARCHIVE_BYTES, DOWNLOAD_TIMEOUT)
        .map_err(|e| format!("failed to download {archive_url}: {e}"))?;
    let sig_bytes = http
        .fetch_bytes(sig_url, 8192, METADATA_TIMEOUT)
        .map_err(|e| format!("failed to download {sig_url}: {e}"))?;
    let signature =
        String::from_utf8(sig_bytes).map_err(|e| format!("{sig_url} is not valid UTF-8: {e}"))?;
    // GPG verification streams the archive (the Linux archive is
    // ~851 MB) instead of holding it in memory. Any failure
    // refuses the install: there is no unverified path.
    let mut archive_file = fs::File::open(&archive_path)
        .map_err(|e| format!("failed to read {}: {e}", archive_path.display()))?;
    gpg::verify_mysql_archive(&mut archive_file, &signature)
        .map_err(|e| format!("GPG verification of {filename} failed: {e}"))?;
    drop(archive_file);
    let extract_tmp = tmp_root.join("extract");
    fs::create_dir_all(&extract_tmp)
        .map_err(|e| format!("failed to create {}: {e}", extract_tmp.display()))?;
    let extracted = if cfg!(target_os = "windows") {
        extract_zip_with_limits(
            &archive_path,
            &extract_tmp,
            MAX_DB_EXTRACTED_BYTES,
            MAX_DB_EXTRACT_ENTRIES,
        )
    } else if filename.ends_with(".tar.xz") {
        extract_tar_xz_with_limits(
            &archive_path,
            &extract_tmp,
            MAX_DB_EXTRACTED_BYTES,
            MAX_DB_EXTRACT_ENTRIES,
        )
    } else {
        extract_tar_gz_with_limits(
            &archive_path,
            &extract_tmp,
            MAX_DB_EXTRACTED_BYTES,
            MAX_DB_EXTRACT_ENTRIES,
        )
    };
    extracted.map_err(|e| format!("failed to extract {filename}: {e}"))?;
    // The Oracle archives have one root dir
    // (`mysql-8.0.46-linux-glibc2.28-x86_64/`, `mysql-8.0.46-winx64/`,
    // `mysql-8.0.46-macos15-arm64/`) holding `bin/`, `lib/`,
    // `share/`. The extractor strips that root, so the binaries
    // land directly in `extract_tmp/bin`.
    let extracted_bin = extract_tmp.join("bin");
    let server = db_tool_path(&extracted_bin, "mysqld");
    if !server.exists() {
        return Err(format!(
            "archive {filename} did not contain bin/mysqld; refusing to install an incomplete tree"
        ));
    }
    let probed = probe_binary_version(&server)?;
    if probed != version {
        return Err(format!(
            "archive {filename} contains MySQL {probed}, expected {version}; refusing to install"
        ));
    }
    fs::create_dir_all(bin_dir.parent().expect("bin dir has a parent")).map_err(|e| {
        format!(
            "failed to create {}: {e}",
            bin_dir.parent().expect("bin dir has a parent").display()
        )
    })?;
    fs::rename(&extract_tmp, bin_dir)
        .map_err(|e| format!("failed to move binaries into {}: {e}", bin_dir.display()))?;
    // `bin_dir` is the version root (bin/, lib/, share/); the
    // tools `init_mysql` runs live in bin/.
    if !reused_data_dir {
        init_mysql(config_dir, &bin_dir.join("bin"), data_dir)?;
    }
    Ok(DbInstalled {
        name: "mysql".to_string(),
        db_type: "mysql".to_string(),
        version: version.to_string(),
        binary_dir: bin_dir.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        source: SOURCE_MYSQL_ARCHIVE.to_string(),
        reused_data_dir,
    })
}

/// `--user=root` when the daemon runs as root on Unix: `mysqld`
/// refuses to run as root otherwise, at init and at start alike.
/// Non-root and non-Unix need nothing.
fn mysql_user_arg() -> Option<String> {
    #[cfg(unix)]
    {
        if unsafe { libc::getuid() } == 0 {
            return Some("--user=root".to_string());
        }
    }
    None
}

/// Initialize a MySQL data directory: `mysqld
/// --initialize-insecure --datadir=<tmp>`, then atomically rename
/// the temp dir into place (the PR-A pattern: a failed init leaves
/// no half-made data dir behind). `--initialize-insecure` creates
/// the root account with an empty password, matching the design's
/// fixed credentials; no `my.cnf` is written, the server is
/// started with its arguments on the command line.
pub fn init_mysql(config_dir: &Path, bin_dir: &Path, data_dir: &Path) -> Result<(), String> {
    let mysqld = db_tool_path(bin_dir, "mysqld");
    if !mysqld.exists() {
        return Err(format!("{} has no mysqld; refusing to init", bin_dir.display()));
    }
    let tmp_data =
        databases_root(config_dir).join("data").join(format!(".tmp-mysql-{}", unique_suffix()));
    let data_parent = tmp_data.parent().expect("data dir has a parent");
    fs::create_dir_all(data_parent)
        .map_err(|e| format!("failed to create {}: {e}", data_parent.display()))?;
    let tmp_str = tmp_data.to_string_lossy().into_owned();
    let mut args = vec!["--initialize-insecure".to_string(), "--datadir".to_string(), tmp_str];
    if let Some(user) = mysql_user_arg() {
        args.push(user);
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = run_command_timeout(&mysqld, &arg_refs, DB_INIT_TIMEOUT);
    match result {
        Ok(_) => {
            fs::rename(&tmp_data, data_dir).map_err(|e| {
                let _ = fs::remove_dir_all(&tmp_data);
                format!("failed to move data dir into {}: {e}", data_dir.display())
            })?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_data);
            Err(format!("mysqld --initialize-insecure failed: {e}"))
        }
    }
}

// ---------------------------------------------------------------------
// PostgreSQL system install (macOS / Linux)
// ---------------------------------------------------------------------

/// Candidate bin dirs for a system PostgreSQL 17, in probe
/// order: Homebrew first on macOS, then the distribution
/// layouts, then PATH. Each candidate is probed with
/// `postgres --version` and only a 17.x is accepted.
pub fn postgres_system_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    // Test-only override (the integration test points it at its
    // fake-PostgreSQL shims): first, so a host with a real
    // PostgreSQL 17 cannot hijack the test's tools. Follows the
    // `HERD_CONFIG_DIR` precedent in lib.rs.
    if let Ok(dir) = std::env::var("HERD_TEST_POSTGRES_BIN_DIR")
        && !dir.is_empty()
    {
        candidates.push(PathBuf::from(dir));
    }
    #[cfg(target_os = "macos")]
    {
        candidates.push(PathBuf::from("/opt/homebrew/opt/postgresql@17/bin"));
        candidates.push(PathBuf::from("/usr/local/opt/postgresql@17/bin"));
    }
    #[cfg(target_os = "linux")]
    {
        candidates.push(PathBuf::from("/usr/lib/postgresql/17/bin"));
        candidates.push(PathBuf::from("/usr/pgsql-17/bin"));
    }
    if let Some(found) = find_program("postgres", &path_dirs())
        && let Some(dir) = found.parent().map(|p| p.to_path_buf())
        && !candidates.contains(&dir)
    {
        candidates.push(dir);
    }
    candidates
}

/// Find a system PostgreSQL 17: probe each candidate bin dir and
/// return the first whose `postgres --version` is 17.x, with its
/// full version. Refuses with a manual install command when
/// none is found.
pub fn detect_postgres_system() -> Result<(PathBuf, String), String> {
    for dir in postgres_system_candidates() {
        let server = dir.join("postgres");
        if !server.exists() {
            continue;
        }
        match probe_binary_version(&server) {
            Ok(version) if version.starts_with("17.") => return Ok((dir, version)),
            Ok(version) => {
                return Err(format!(
                    "system PostgreSQL at {} is version {version}, expected 17.x; \
                     install PostgreSQL 17 or remove it from the path",
                    dir.display()
                ));
            }
            Err(_) => continue,
        }
    }
    Err(format!(
        "no system PostgreSQL 17 found; install it first: {}",
        postgres_system_install_hint()
    ))
}

/// The manual install command for this platform, mirroring the
/// runtime system-install hints.
pub fn postgres_system_install_hint() -> String {
    #[cfg(target_os = "macos")]
    {
        "brew install postgresql@17".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        if find_program("apt-get", &path_dirs()).is_some() {
            "sudo apt-get install -y postgresql-17".to_string()
        } else if find_program("dnf", &path_dirs()).is_some() {
            "sudo dnf install -y postgresql17-server".to_string()
        } else {
            "install PostgreSQL 17 with your OS package manager".to_string()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        "install PostgreSQL 17 with your OS package manager".to_string()
    }
}

/// Install PostgreSQL from the system: detect, probe, then init
/// the data dir. The binaries stay where the package manager put
/// them; only the data dir is Herd's.
pub fn install_postgres_system(config_dir: &Path) -> Result<DbInstalled, String> {
    let (bin_dir, version) = detect_postgres_system()?;
    let data_dir = db_data_dir(config_dir, "postgres");
    let reused_data_dir = if data_dir.exists() {
        if postgres_data_dir_reusable(&data_dir, &version) {
            true
        } else {
            return Err(format!(
                "PostgreSQL data directory {} already exists and is not an initialized PostgreSQL {} cluster; refusing to re-init over it",
                data_dir.display(),
                version.split('.').next().unwrap_or(&version)
            ));
        }
    } else {
        false
    };
    if !reused_data_dir {
        init_postgres(config_dir, &bin_dir, &data_dir)?;
    }
    Ok(DbInstalled {
        name: "postgres".to_string(),
        db_type: "postgres".to_string(),
        version,
        binary_dir: bin_dir,
        data_dir,
        source: SOURCE_SYSTEM_MANAGER.to_string(),
        reused_data_dir,
    })
}

// ---------------------------------------------------------------------
// Service definition, readiness, client commands
// ---------------------------------------------------------------------

/// Build the supervisor service definition for a database
/// service: an absolute binary path, a fixed workdir (the data
/// dir), the loopback bind, and the port. PostgreSQL is started
/// with `-c` flags instead of editing `postgresql.conf`, so the
/// data dir stays exactly as `initdb` left it.
pub fn postgres_service_def(bin_dir: &Path, data_dir: &Path, port: u16) -> ServiceDef {
    ServiceDef {
        name: "postgres".to_string(),
        kind: Some("postgres".to_string()),
        command: db_tool_path(bin_dir, "postgres").to_string_lossy().into_owned(),
        args: vec![
            "-D".to_string(),
            data_dir.to_string_lossy().into_owned(),
            "-c".to_string(),
            "listen_addresses=127.0.0.1".to_string(),
            "-c".to_string(),
            format!("port={port}"),
        ],
        workdir: Some(data_dir.to_string_lossy().into_owned()),
        port: Some(port),
    }
}

/// Readiness check for a running PostgreSQL: `pg_isready -h
/// 127.0.0.1 -p <port>`. A TCP connect is not enough (the server
/// accepts connections before it is ready to answer queries).
pub fn postgres_ready(bin_dir: &Path, port: u16) -> bool {
    run_command_timeout(
        &db_tool_path(bin_dir, "pg_isready"),
        &["-h", "127.0.0.1", "-p", &port.to_string()],
        Duration::from_secs(5),
    )
    .is_ok()
}

/// Poll a readiness check until it passes or the timeout elapses.
/// The poll is every 250 ms; a timeout is an error naming the
/// service, so the caller can roll the install back.
pub fn wait_ready<F: Fn() -> bool>(name: &str, timeout: Duration, check: F) -> Result<(), String> {
    let start = std::time::Instant::now();
    loop {
        if check() {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!("{name} did not become ready within {timeout:?}; check its log"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Run a PostgreSQL client command (`psql` / `pg_dump`) with the
/// loopback connection and the root trust login. `PGCONNECT_TIMEOUT`
/// bounds the connect itself; the outer timeout bounds the whole
/// command. The password env is deliberately unset: trust auth
/// needs no password, and an inherited `PGPASSWORD` would only
/// confuse the failure mode.
pub fn run_postgres_client(
    bin_dir: &Path,
    tool: &str,
    port: u16,
    database: &str,
    extra_args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let binary = db_tool_path(bin_dir, tool);
    let port = port.to_string();
    let mut args: Vec<&str> = vec!["-h", "127.0.0.1", "-p", &port, "-U", "root"];
    if tool == "psql" {
        args.extend(["-d", database, "-v", "ON_ERROR_STOP=1"]);
    } else if tool == "pg_dump" {
        args.extend(["-d", database]);
    }
    args.extend(extra_args);
    let output = run_child_with_timeout(
        &binary,
        &args,
        timeout,
        &[("PGCONNECT_TIMEOUT", Some("5")), ("PGPASSWORD", None)],
    )
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            format!("{tool} timed out after {timeout:?}")
        } else {
            format!("failed to run {}: {e}", binary.display())
        }
    })?;
    if output.status.success() {
        Ok(output)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        if stderr.is_empty() {
            Err(format!("{tool} exited with status {}", output.status))
        } else {
            Err(format!("{tool} failed: {stderr}"))
        }
    }
}

/// Create a PostgreSQL database. The name was validated by
/// `validate_database_name`, so the quoted identifier is safe.
pub fn postgres_create(bin_dir: &Path, port: u16, database: &str) -> Result<(), String> {
    validate_database_name(database)?;
    run_postgres_client(
        bin_dir,
        "psql",
        port,
        "postgres",
        &["-c", &format!("CREATE DATABASE \"{database}\"")],
        DB_CLIENT_TIMEOUT,
    )?;
    Ok(())
}

/// Drop a PostgreSQL database. System databases are refused.
pub fn postgres_drop(bin_dir: &Path, port: u16, database: &str) -> Result<(), String> {
    validate_database_name(database)?;
    if system_databases("postgres").contains(&database) {
        return Err(format!(
            "refusing to drop system database {database:?}; it belongs to PostgreSQL itself"
        ));
    }
    run_postgres_client(
        bin_dir,
        "psql",
        port,
        "postgres",
        &["-c", &format!("DROP DATABASE \"{database}\"")],
        DB_CLIENT_TIMEOUT,
    )?;
    Ok(())
}

/// Temp path for a backup in flight: a unique file in the same
/// directory as the target, so the finalize stays on one filesystem.
/// The caller dumps into this path and finalizes it into place only
/// on success; a failed dump leaves no partial file behind to block
/// a retry, and two concurrent backups to the same target cannot
/// interleave.
fn backup_temp_path(file: &Path) -> PathBuf {
    let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let parent = file.parent().unwrap_or_else(|| Path::new(""));
    parent.join(format!(".herd-backup-{name}-{}", unique_suffix()))
}

/// Move a finished backup into place without replacing a file that
/// appeared at the target after the preflight check: `fs::rename`
/// on Unix silently overwrites an existing destination, which would
/// break the backup contract ("the target must not already exist").
/// A hard link fails when the destination exists, on Unix and on
/// Windows, and the temp file lives in the same directory as the
/// target, so the link stays on one filesystem. The temp file is
/// removed afterwards either way.
///
/// A link failure that is not a target race (a filesystem without
/// hard links, such as exFAT or FAT32, or a cross-device target)
/// falls back to an exclusive create + copy (`finalize_backup_by_copy`),
/// which keeps the same no-overwrite contract.
fn finalize_backup(tmp: &Path, file: &Path) -> Result<(), String> {
    match fs::hard_link(tmp, file) {
        Ok(()) => {
            let _ = fs::remove_file(tmp);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(tmp);
            Err(format!("backup target {} already exists; remove it first", file.display()))
        }
        Err(error) => {
            // The link itself failed, not a target race: the
            // filesystem may not support hard links at all
            // (exFAT/FAT32), or the target may be on another
            // device. The copy helper removes the temp file on
            // every path, including its own failures, so this
            // arm must not remove it again.
            finalize_backup_by_copy(tmp, file).map_err(|copy_error| {
                format!(
                    "failed to move backup into {}: {copy_error} (hard link failed: {error})",
                    file.display()
                )
            })
        }
    }
}

/// Copy a finished backup into place when the filesystem cannot
/// hard-link it. The target is created with `create_new` (O_EXCL
/// on Unix, CREATE_NEW on Windows): an atomic no-replace create,
/// so a file that appears at the target in between still fails
/// instead of being overwritten. Never `fs::rename` here: it
/// overwrites on Unix and would reopen the TOCTOU hole
/// `finalize_backup` closed. A failed copy removes the partial
/// target and the temp file, so no half-written backup is left
/// behind; the temp file is removed on every path.
fn finalize_backup_by_copy(tmp: &Path, file: &Path) -> Result<(), String> {
    let mut dest = match fs::OpenOptions::new().write(true).create_new(true).open(file) {
        Ok(dest) => dest,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(tmp);
            return Err(format!(
                "backup target {} already exists; remove it first",
                file.display()
            ));
        }
        Err(error) => {
            let _ = fs::remove_file(tmp);
            return Err(format!("failed to create backup target {}: {error}", file.display()));
        }
    };
    let mut src = match fs::File::open(tmp) {
        Ok(src) => src,
        Err(error) => {
            drop(dest);
            let _ = fs::remove_file(file);
            let _ = fs::remove_file(tmp);
            return Err(format!("failed to read backup temp file {}: {error}", tmp.display()));
        }
    };
    if let Err(error) = std::io::copy(&mut src, &mut dest) {
        drop(dest);
        let _ = fs::remove_file(file);
        let _ = fs::remove_file(tmp);
        return Err(format!("failed to copy backup into {}: {error}", file.display()));
    }
    drop(dest);
    let _ = fs::remove_file(tmp);
    Ok(())
}

/// Dump one PostgreSQL database to `file` with `pg_dump`. The
/// target must not already exist (overwriting a user's file
/// silently is not a backup); the parent dir must exist.
pub fn postgres_backup(
    bin_dir: &Path,
    port: u16,
    database: &str,
    file: &Path,
) -> Result<(), String> {
    validate_database_name(database)?;
    if file.exists() {
        return Err(format!("backup target {} already exists; remove it first", file.display()));
    }
    if let Some(parent) = file.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        return Err(format!("backup directory {} does not exist", parent.display()));
    }
    let tmp = backup_temp_path(file);
    let tmp_arg = tmp.to_string_lossy().into_owned();
    if let Err(error) = run_postgres_client(
        bin_dir,
        "pg_dump",
        port,
        database,
        &["-f", &tmp_arg],
        DB_CLIENT_TIMEOUT,
    ) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    finalize_backup(&tmp, file)?;
    Ok(())
}

/// Restore a PostgreSQL database from a `pg_dump` file. The
/// database must already exist (`db.create` first); `psql -f`
/// replays the dump.
pub fn postgres_restore(
    bin_dir: &Path,
    port: u16,
    database: &str,
    file: &Path,
) -> Result<(), String> {
    validate_database_name(database)?;
    if !file.exists() {
        return Err(format!("restore file {} does not exist", file.display()));
    }
    run_postgres_client(
        bin_dir,
        "psql",
        port,
        database,
        &["-f", &file.to_string_lossy()],
        DB_CLIENT_TIMEOUT,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------
// MySQL service definition, readiness, client commands
// ---------------------------------------------------------------------

/// Build the supervisor service definition for MySQL:
/// `--no-defaults` first, so the server never picks up an
/// `/etc/my.cnf` or `~/.my.cnf` that would override the datadir
/// or the port; everything it needs is on this command line.
/// The data dir is the workdir, the bind is loopback only.
pub fn mysql_service_def(bin_dir: &Path, data_dir: &Path, port: u16) -> ServiceDef {
    let mut args = vec![
        "--no-defaults".to_string(),
        format!("--datadir={}", data_dir.to_string_lossy()),
        "--bind-address=127.0.0.1".to_string(),
        // `--bind-address` covers only the classic protocol: the X
        // Plugin defaults to all interfaces (MySQL 8.0 Reference
        // Manual 22.5.6.2, `mysqlx_bind_address` default `*`), so
        // without this a managed MySQL listens on 0.0.0.0:33060.
        "--mysqlx-bind-address=127.0.0.1".to_string(),
        format!("--port={port}"),
    ];
    if let Some(user) = mysql_user_arg() {
        args.push(user);
    }
    ServiceDef {
        name: "mysql".to_string(),
        kind: Some("mysql".to_string()),
        command: db_tool_path(bin_dir, "mysqld").to_string_lossy().into_owned(),
        args,
        workdir: Some(data_dir.to_string_lossy().into_owned()),
        port: Some(port),
    }
}

/// Readiness check for a running MySQL: `mysqladmin ping -h
/// 127.0.0.1 -P <port> -u root`. A TCP connect is not enough
/// (the server accepts connections before it is ready to answer
/// queries). An inherited `MYSQL_PWD` is removed: the login is
/// root with an empty password, and a stray password env would
/// only confuse the failure mode.
pub fn mysql_ready(bin_dir: &Path, port: u16) -> bool {
    let port = port.to_string();
    run_child_with_timeout(
        &db_tool_path(bin_dir, "mysqladmin"),
        &["ping", "-h", "127.0.0.1", "-P", &port, "-u", "root", "--protocol=TCP"],
        Duration::from_secs(5),
        &[("MYSQL_PWD", None)],
    )
    .map(|output| output.status.success())
    .unwrap_or(false)
}

/// Run a MySQL client command (`mysql` / `mysqldump`) with the
/// loopback connection and the root login. `--protocol=TCP`
/// forces TCP even for 127.0.0.1 (the socket path would depend
/// on the data dir otherwise). The password env is deliberately
/// unset, same as the PostgreSQL side unsets `PGPASSWORD`.
pub fn run_mysql_client(
    bin_dir: &Path,
    tool: &str,
    port: u16,
    extra_args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let binary = db_tool_path(bin_dir, tool);
    let port = port.to_string();
    let mut args: Vec<&str> = vec!["-h", "127.0.0.1", "-P", &port, "-u", "root", "--protocol=TCP"];
    args.extend(extra_args);
    let output =
        run_child_with_timeout(&binary, &args, timeout, &[("MYSQL_PWD", None)]).map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                format!("{tool} timed out after {timeout:?}")
            } else {
                format!("failed to run {}: {e}", binary.display())
            }
        })?;
    if output.status.success() {
        Ok(output)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        if stderr.is_empty() {
            Err(format!("{tool} exited with status {}", output.status))
        } else {
            Err(format!("{tool} failed: {stderr}"))
        }
    }
}

/// Create a MySQL database. The name was validated by
/// `validate_database_name`, so the backtick-quoted identifier
/// is safe.
pub fn mysql_create(bin_dir: &Path, port: u16, database: &str) -> Result<(), String> {
    validate_database_name(database)?;
    run_mysql_client(
        bin_dir,
        "mysql",
        port,
        &["-e", &format!("CREATE DATABASE `{database}`")],
        DB_CLIENT_TIMEOUT,
    )?;
    Ok(())
}

/// Drop a MySQL database. System databases are refused.
pub fn mysql_drop(bin_dir: &Path, port: u16, database: &str) -> Result<(), String> {
    validate_database_name(database)?;
    if system_databases("mysql").iter().any(|name| name.eq_ignore_ascii_case(database)) {
        return Err(format!(
            "refusing to drop system database {database:?}; it belongs to MySQL itself"
        ));
    }
    run_mysql_client(
        bin_dir,
        "mysql",
        port,
        &["-e", &format!("DROP DATABASE `{database}`")],
        DB_CLIENT_TIMEOUT,
    )?;
    Ok(())
}

/// Dump one MySQL database to `file` with `mysqldump`. The
/// target must not already exist (overwriting a user's file
/// silently is not a backup); the parent dir must exist.
pub fn mysql_backup(bin_dir: &Path, port: u16, database: &str, file: &Path) -> Result<(), String> {
    validate_database_name(database)?;
    if file.exists() {
        return Err(format!("backup target {} already exists; remove it first", file.display()));
    }
    if let Some(parent) = file.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        return Err(format!("backup directory {} does not exist", parent.display()));
    }
    let tmp = backup_temp_path(file);
    let result_file = format!("--result-file={}", tmp.to_string_lossy());
    // `--routines` and `--events` are off by default (MySQL 8.0
    // Reference Manual 6.5.4): a plain dump silently omits stored
    // procedures, functions, and scheduled events.
    if let Err(error) = run_mysql_client(
        bin_dir,
        "mysqldump",
        port,
        &[database, "--routines", "--events", &result_file],
        DB_CLIENT_TIMEOUT,
    ) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    finalize_backup(&tmp, file)?;
    Ok(())
}

/// Restore a MySQL database from a `mysqldump` file. The
/// database must already exist (`db.create` first). `mysql`
/// takes no script file argument and the process helper closes
/// stdin, so the file is replayed with the client's `source`
/// command, which takes the rest of the line as the file name
/// (spaces in the path are safe).
pub fn mysql_restore(bin_dir: &Path, port: u16, database: &str, file: &Path) -> Result<(), String> {
    validate_database_name(database)?;
    if file.to_string_lossy().chars().any(|c| c.is_ascii_control()) {
        return Err("restore file path must not contain control characters".to_string());
    }
    if !file.exists() {
        return Err(format!("restore file {} does not exist", file.display()));
    }
    run_mysql_client(
        bin_dir,
        "mysql",
        port,
        &["-D", database, "-e", &format!("source {}", file.to_string_lossy())],
        DB_CLIENT_TIMEOUT,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------
// Per-type dispatch (lib.rs calls these; the switch lives here)
// ---------------------------------------------------------------------

/// Service definition for a database type. Unknown types are an
/// error; the caller only reaches here for known types.
pub fn db_service_def(
    db_type: &str,
    bin_dir: &Path,
    data_dir: &Path,
    port: u16,
) -> Result<ServiceDef, String> {
    match db_type {
        "postgres" => Ok(postgres_service_def(bin_dir, data_dir, port)),
        "mysql" => Ok(mysql_service_def(bin_dir, data_dir, port)),
        other => Err(format!("unknown database type {other:?}")),
    }
}

/// Readiness check for a database type. An unknown type is
/// never ready (fail closed).
pub fn db_ready(db_type: &str, bin_dir: &Path, port: u16) -> bool {
    match db_type {
        "postgres" => postgres_ready(bin_dir, port),
        "mysql" => mysql_ready(bin_dir, port),
        _ => false,
    }
}

/// Create a database of the service's type.
pub fn db_create(db_type: &str, bin_dir: &Path, port: u16, database: &str) -> Result<(), String> {
    match db_type {
        "postgres" => postgres_create(bin_dir, port, database),
        "mysql" => mysql_create(bin_dir, port, database),
        other => Err(format!("unknown database type {other:?}")),
    }
}

/// Drop a database of the service's type.
pub fn db_drop(db_type: &str, bin_dir: &Path, port: u16, database: &str) -> Result<(), String> {
    match db_type {
        "postgres" => postgres_drop(bin_dir, port, database),
        "mysql" => mysql_drop(bin_dir, port, database),
        other => Err(format!("unknown database type {other:?}")),
    }
}

/// Back up one database of the service's type.
pub fn db_backup(
    db_type: &str,
    bin_dir: &Path,
    port: u16,
    database: &str,
    file: &Path,
) -> Result<(), String> {
    match db_type {
        "postgres" => postgres_backup(bin_dir, port, database, file),
        "mysql" => mysql_backup(bin_dir, port, database, file),
        other => Err(format!("unknown database type {other:?}")),
    }
}

/// Restore one database of the service's type.
pub fn db_restore(
    db_type: &str,
    bin_dir: &Path,
    port: u16,
    database: &str,
    file: &Path,
) -> Result<(), String> {
    match db_type {
        "postgres" => postgres_restore(bin_dir, port, database, file),
        "mysql" => mysql_restore(bin_dir, port, database, file),
        other => Err(format!("unknown database type {other:?}")),
    }
}

// ---------------------------------------------------------------------
// Connection info
// ---------------------------------------------------------------------

/// Connection info for a database service: the URL and the
/// environment a framework (Laravel, in the v2 `.env` wiring)
/// expects. The URL carries no password: the login is root with
/// an empty password on 127.0.0.1, by design. The note says so
/// plainly, so no caller mistakes it for a production setup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbConnectionInfo {
    pub url: String,
    pub env: Vec<(String, String)>,
    pub note: String,
}

pub fn connection_info(
    db_type: &str,
    port: u16,
    database: Option<&str>,
) -> Result<DbConnectionInfo, String> {
    match db_type {
        "postgres" => {
            let database = database.unwrap_or("postgres");
            validate_database_name(database)?;
            Ok(DbConnectionInfo {
                url: format!("postgresql://root@127.0.0.1:{port}/{database}"),
                env: vec![
                    ("DB_CONNECTION".to_string(), "pgsql".to_string()),
                    ("DB_HOST".to_string(), "127.0.0.1".to_string()),
                    ("DB_PORT".to_string(), port.to_string()),
                    ("DB_DATABASE".to_string(), database.to_string()),
                    ("DB_USERNAME".to_string(), "root".to_string()),
                    ("DB_PASSWORD".to_string(), String::new()),
                ],
                note: "development only: root with no password, loopback only".to_string(),
            })
        }
        "mysql" => {
            let url = match database {
                Some(db) => {
                    validate_database_name(db)?;
                    format!("mysql://root@127.0.0.1:{port}/{db}")
                }
                None => format!("mysql://root@127.0.0.1:{port}"),
            };
            let env = vec![
                ("DB_CONNECTION".to_string(), "mysql".to_string()),
                ("DB_HOST".to_string(), "127.0.0.1".to_string()),
                ("DB_PORT".to_string(), port.to_string()),
                ("DB_DATABASE".to_string(), database.unwrap_or("").to_string()),
                ("DB_USERNAME".to_string(), "root".to_string()),
                ("DB_PASSWORD".to_string(), String::new()),
            ];
            Ok(DbConnectionInfo {
                url,
                env,
                note: "development only: root with no password, loopback only".to_string(),
            })
        }
        other => Err(format!("unknown database type {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::Write;

    #[test]
    fn autostart_services_selects_only_flagged() {
        let services = vec![
            DbService {
                name: "postgres".to_string(),
                db_type: "postgres".to_string(),
                version: "17.12".to_string(),
                binary_dir: "/bin".to_string(),
                data_dir: "/data".to_string(),
                port: 5432,
                source: "postgres-archive".to_string(),
                autostart: true,
                installed_at: 0,
            },
            DbService {
                name: "mysql".to_string(),
                db_type: "mysql".to_string(),
                version: "8.0.46".to_string(),
                binary_dir: "/bin".to_string(),
                data_dir: "/data".to_string(),
                port: 3306,
                source: "mysql-archive".to_string(),
                autostart: false,
                installed_at: 0,
            },
        ];
        assert_eq!(autostart_services(&services), vec!["postgres".to_string()]);
        assert!(autostart_services(&[]).is_empty());
    }

    #[test]
    fn validate_database_name_accepts_identifiers() {
        assert!(validate_database_name("mydb").is_ok());
        assert!(validate_database_name("_private").is_ok());
        assert!(validate_database_name("app_db$1").is_ok());
        assert!(validate_database_name("A").is_ok());
    }

    #[test]
    fn validate_database_name_rejects_bad_names() {
        assert!(validate_database_name("").is_err());
        assert!(validate_database_name("1db").is_err());
        assert!(validate_database_name("my-db").is_err());
        assert!(validate_database_name("my db").is_err());
        assert!(validate_database_name("my\"db").is_err());
        assert!(validate_database_name(&"a".repeat(64)).is_err());
    }

    #[test]
    fn parse_edb_sha256_accepts_matching_line() {
        let hash = "a2cd8a774389347b70be7748ac4a37ef43cb6ee539c5fc3e85ae264b15e4a04c";
        let text = format!("{hash}  postgresql-17.12-1-windows-x64-binaries.zip\n");
        assert_eq!(
            parse_edb_sha256(&text, "postgresql-17.12-1-windows-x64-binaries.zip").unwrap(),
            hash
        );
    }

    #[test]
    fn parse_edb_sha256_rejects_mismatch_and_garbage() {
        let hash = "a2cd8a774389347b70be7748ac4a37ef43cb6ee539c5fc3e85ae264b15e4a04c";
        // Wrong filename.
        let text = format!("{hash}  other.zip\n");
        assert!(parse_edb_sha256(&text, "postgresql-17.12-1-windows-x64-binaries.zip").is_err());
        // Short hash.
        let text = "abcd  postgresql-17.12-1-windows-x64-binaries.zip\n";
        assert!(parse_edb_sha256(text, "postgresql-17.12-1-windows-x64-binaries.zip").is_err());
        // Empty file.
        assert!(parse_edb_sha256("", "x.zip").is_err());
    }

    #[test]
    fn catalog_knows_postgres_and_mysql() {
        assert_eq!(known_db_types(), &["postgres", "mysql"]);
        assert_eq!(pinned_version("postgres"), Some("17.12"));
        assert_eq!(pinned_version("mysql"), Some("8.0.46"));
        assert_eq!(default_port("postgres"), Some(5432));
        assert_eq!(default_port("mysql"), Some(3306));
        assert_eq!(default_port("redis"), None);
        assert_eq!(default_database("postgres"), Some("postgres"));
        assert_eq!(default_database("mysql"), None);
    }

    #[test]
    fn install_plan_mysql_is_archive_everywhere() {
        assert_eq!(install_plan("mysql").unwrap(), DbInstallAction::ViaArchive);
    }

    #[test]
    fn install_plan_postgres_is_system_on_unix() {
        if cfg!(target_os = "windows") {
            assert_eq!(install_plan("postgres").unwrap(), DbInstallAction::ViaArchive);
        } else {
            assert_eq!(install_plan("postgres").unwrap(), DbInstallAction::ViaSystemManager);
        }
        assert!(install_plan("redis").is_err());
    }

    #[test]
    fn connection_info_postgres_url_and_env() {
        let info = connection_info("postgres", 5432, Some("appdb")).unwrap();
        assert_eq!(info.url, "postgresql://root@127.0.0.1:5432/appdb");
        assert!(info.env.contains(&("DB_CONNECTION".to_string(), "pgsql".to_string())));
        assert!(info.env.contains(&("DB_DATABASE".to_string(), "appdb".to_string())));
        assert!(info.env.contains(&("DB_USERNAME".to_string(), "root".to_string())));
        assert!(info.env.contains(&("DB_PASSWORD".to_string(), String::new())));
        assert!(info.note.contains("loopback only"));
        let default = connection_info("postgres", 5433, None).unwrap();
        assert_eq!(default.url, "postgresql://root@127.0.0.1:5433/postgres");
        assert!(connection_info("postgres", 5432, Some("bad-name")).is_err());
        assert!(connection_info("redis", 6379, None).is_err());
    }

    #[test]
    fn connection_info_mysql_url_without_database() {
        let info = connection_info("mysql", 3306, None).unwrap();
        assert_eq!(info.url, "mysql://root@127.0.0.1:3306");
        let with_db = connection_info("mysql", 3306, Some("appdb")).unwrap();
        assert_eq!(with_db.url, "mysql://root@127.0.0.1:3306/appdb");
    }

    #[test]
    fn postgres_drop_refuses_system_databases_without_running_anything() {
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        for system in system_databases("postgres") {
            assert!(postgres_drop(&dir, 5432, system).is_err());
        }
    }

    #[test]
    fn mysql_drop_refuses_system_databases_without_running_anything() {
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        for system in system_databases("mysql") {
            assert!(mysql_drop(&dir, 3306, system).is_err());
        }
    }

    #[test]
    fn mysql_backup_refuses_existing_target() {
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("dump.sql");
        fs::write(&target, "existing").unwrap();
        assert!(mysql_backup(&dir, 3306, "appdb", &target).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mysql_restore_refuses_missing_file() {
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        assert!(mysql_restore(&dir, 3306, "appdb", &dir.join("nope.sql")).is_err());
    }

    #[test]
    fn mysql_service_def_binds_loopback_and_names_mysql() {
        let def = mysql_service_def(Path::new("/bin"), Path::new("/data"), 3306);
        assert_eq!(def.name, "mysql");
        assert_eq!(
            def.command,
            db_tool_path(Path::new("/bin"), "mysqld").to_string_lossy().into_owned()
        );
        assert!(def.args.contains(&"--no-defaults".to_string()));
        assert!(def.args.contains(&"--datadir=/data".to_string()));
        assert!(def.args.contains(&"--bind-address=127.0.0.1".to_string()));
        assert!(def.args.contains(&"--mysqlx-bind-address=127.0.0.1".to_string()));
        assert!(def.args.contains(&"--port=3306".to_string()));
        assert_eq!(def.workdir.as_deref(), Some("/data"));
        assert_eq!(def.port, Some(3306));
    }

    #[test]
    fn mysql_drop_refuses_system_database_case_insensitively() {
        // C2: the validator accepts uppercase, and MySQL resolves
        // names case-insensitively on Windows/macOS, so `MYSQL`
        // must be refused exactly like `mysql`.
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        for name in ["MYSQL", "Mysql", "mysql", "INFORMATION_SCHEMA", "Sys"] {
            let err = mysql_drop(&dir, 3306, name).unwrap_err();
            assert!(err.contains("system database"), "{name}: {err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mysql_restore_refuses_control_characters_in_path() {
        // C3: `source <path>` takes the rest of the line, so a
        // newline in the path would append SQL as root.
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        for evil in [
            "dump.sql
DROP DATABASE appdb; --",
            "dump.sql\rDROP DATABASE appdb; --",
        ] {
            let err = mysql_restore(&dir, 3306, "appdb", &dir.join(evil)).unwrap_err();
            assert!(err.contains("control characters"), "{evil:?}: {err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn postgres_backup_removes_partial_file_on_dump_failure() {
        // C15: a failed dump must leave neither a partial file at
        // the target nor a temp file behind.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("pg_dump");
        {
            let mut file = fs::File::create(&script).unwrap();
            writeln!(file, "#!/bin/sh").unwrap();
            writeln!(file, "while [ $# -gt 0 ]; do").unwrap();
            writeln!(file, "  if [ \"$1\" = \"-f\" ]; then echo partial > \"$2\"; fi").unwrap();
            writeln!(file, "  shift").unwrap();
            writeln!(file, "done").unwrap();
            writeln!(file, "echo herd-fixture-ran >&2").unwrap();
            writeln!(file, "exit 1").unwrap();
        }
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let target = dir.join("dump.sql");
        let err = postgres_backup(&dir, 5432, "appdb", &target).unwrap_err();
        assert!(
            err.contains("herd-fixture-ran"),
            "dump fixture did not reach its intentional failure: {err}"
        );
        assert!(!target.exists(), "failed backup left a partial file at the target");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".herd-backup-"))
            .collect();
        assert!(leftovers.is_empty(), "failed backup left temp files behind: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn postgres_backup_does_not_overwrite_target_that_appears_during_dump() {
        // F1: the preflight check is not a reservation. A file
        // that appears at the target while the dump runs must
        // survive: the finalize must fail instead of silently
        // overwriting it. The fixture creates the target itself
        // (it knows the temp file's directory) and then succeeds.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("pg_dump");
        {
            let mut file = fs::File::create(&script).unwrap();
            writeln!(file, "#!/bin/sh").unwrap();
            writeln!(file, "out=\"\"").unwrap();
            writeln!(file, "while [ $# -gt 0 ]; do").unwrap();
            writeln!(file, "  if [ \"$1\" = \"-f\" ]; then out=\"$2\"; echo dumped > \"$2\"; fi")
                .unwrap();
            writeln!(file, "  shift").unwrap();
            writeln!(file, "done").unwrap();
            writeln!(file, "echo intruder > \"$(dirname \"$out\")/dump.sql\"").unwrap();
            writeln!(file, "exit 0").unwrap();
        }
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let target = dir.join("dump.sql");
        let err = postgres_backup(&dir, 5432, "appdb", &target).unwrap_err();
        assert!(
            err.contains("already exists"),
            "backup overwrote the target instead of failing: {err}"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "intruder\n",
            "backup overwrote the file that appeared during the dump"
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".herd-backup-"))
            .collect();
        assert!(leftovers.is_empty(), "failed backup left temp files behind: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finalize_backup_by_copy_copies_temp_into_place() {
        // R3: the copy fallback itself, unit-tested directly.
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join("tmp.sql");
        let target = dir.join("dump.sql");
        fs::write(&tmp, "dumped\n").unwrap();
        finalize_backup_by_copy(&tmp, &target).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "dumped\n");
        assert!(!tmp.exists(), "copy fallback left the temp file behind");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finalize_backup_by_copy_refuses_existing_target() {
        // R3: the exclusive create must fail, not overwrite, when
        // the target appears in between; the pre-existing file
        // survives untouched and the temp file is removed.
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join("tmp.sql");
        let target = dir.join("dump.sql");
        fs::write(&tmp, "dumped\n").unwrap();
        fs::write(&target, "intruder\n").unwrap();
        let err = finalize_backup_by_copy(&tmp, &target).unwrap_err();
        assert!(err.contains("already exists"), "copy fallback overwrote the target: {err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "intruder\n");
        assert!(!tmp.exists(), "failed copy left the temp file behind");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finalize_backup_by_copy_removes_partial_target_when_copy_fails() {
        // R3: a failed copy must not leave a half-written backup
        // behind. The temp file here is a directory, so opening
        // it succeeds but reading it fails (EISDIR): the empty
        // target created by the exclusive create is removed, and
        // the error surfaces. (A directory, not chmod 000: the
        // tests can run as root, where mode bits do not block a
        // read.)
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join("tmp.sql");
        let target = dir.join("dump.sql");
        fs::create_dir(&tmp).unwrap();
        let err = finalize_backup_by_copy(&tmp, &target).unwrap_err();
        // On Unix opening a directory succeeds and the read fails
        // with EISDIR during the copy; on Windows opening a
        // directory fails outright (Access denied), so the failure
        // surfaces at the open instead of the copy. Either way the
        // contract is the same: an error is returned and the
        // partial target is removed.
        assert!(
            err.contains("failed to copy") || err.contains("failed to read backup temp file"),
            "unexpected error: {err}"
        );
        assert!(!target.exists(), "failed copy left a partial target behind");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn finalize_backup_falls_back_to_copy_when_hard_link_fails() {
        // R3: the dispatch, end to end. /tmp and /dev/shm are
        // separate tmpfs mounts, so a hard link between them
        // fails with EXDEV, exactly like a link onto an exFAT
        // stick (whose filesystem has no hard links at all).
        // The probe link must fail first: if the two dirs ever
        // land on one filesystem, this test would silently stop
        // exercising the fallback.
        let probe_src = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        let probe_dst = PathBuf::from("/dev/shm").join(format!("herd-db-test-{}", unique_suffix()));
        fs::write(&probe_src, "x").unwrap();
        assert!(
            fs::hard_link(&probe_src, &probe_dst).is_err(),
            "probe hard link across /tmp and /dev/shm succeeded; the fallback is not exercised here"
        );
        let _ = fs::remove_file(&probe_src);
        let tmp = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        let target = PathBuf::from("/dev/shm").join(format!("herd-db-test-{}", unique_suffix()));
        fs::write(&tmp, "dumped\n").unwrap();
        finalize_backup(&tmp, &target).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "dumped\n");
        assert!(!tmp.exists(), "finalize left the temp file behind");
        let _ = fs::remove_file(&target);
    }

    #[test]
    fn mysql_archive_filename_matches_the_platform() {
        if cfg!(target_os = "windows") {
            assert_eq!(mysql_archive_filename("8.0.46"), "mysql-8.0.46-winx64.zip");
        } else if cfg!(target_os = "macos") {
            assert!(mysql_archive_filename("8.0.46").starts_with("mysql-8.0.46-macos15-"));
            assert!(mysql_archive_filename("8.0.46").ends_with(".tar.gz"));
        } else {
            assert_eq!(
                mysql_archive_filename("8.0.46"),
                "mysql-8.0.46-linux-glibc2.28-x86_64.tar.xz"
            );
        }
    }

    #[test]
    fn postgres_backup_refuses_existing_target() {
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("dump.sql");
        fs::write(&target, "existing").unwrap();
        assert!(postgres_backup(&dir, 5432, "appdb", &target).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn postgres_restore_refuses_missing_file() {
        let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
        assert!(postgres_restore(&dir, 5432, "appdb", &dir.join("nope.sql")).is_err());
    }

    #[test]
    fn db_paths_follow_the_layout() {
        let config = Path::new("/cfg");
        assert_eq!(databases_root(config), PathBuf::from("/cfg/databases"));
        assert_eq!(
            db_bin_dir(config, "postgres", "17.12"),
            PathBuf::from("/cfg/databases/bin/postgres/17.12")
        );
        assert_eq!(db_data_dir(config, "postgres"), PathBuf::from("/cfg/databases/data/postgres"));
    }

    /// Resolve a Unix tool from its usual homes: Linux keeps
    /// `true`/`false`/`sleep` in `/bin`, macOS in `/usr/bin`.
    /// `None` when the tool is nowhere to be found.
    #[cfg(unix)]
    fn unix_tool(name: &str) -> Option<PathBuf> {
        for dir in ["/bin", "/usr/bin"] {
            let path = Path::new(dir).join(name);
            if path.exists() {
                return Some(path);
            }
        }
        None
    }

    #[test]
    fn run_command_timeout_reports_exit_and_timeout() {
        #[cfg(unix)]
        {
            let Some(true_path) = unix_tool("true") else { return };
            let Some(false_path) = unix_tool("false") else { return };
            let Some(sleep_path) = unix_tool("sleep") else { return };
            assert!(run_command_timeout(&true_path, &[], Duration::from_secs(5)).is_ok());
            assert!(run_command_timeout(&false_path, &[], Duration::from_secs(5)).is_err());
            let err =
                run_command_timeout(&sleep_path, &["5"], Duration::from_millis(200)).unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
    }

    #[test]
    fn wait_ready_returns_on_first_success_and_times_out() {
        assert!(wait_ready("x", Duration::from_secs(5), || true).is_ok());
        let err = wait_ready("x", Duration::from_millis(300), || false).unwrap_err();
        assert!(err.contains("did not become ready"), "{err}");
    }

    #[test]
    fn probe_binary_version_reads_a_fake_postgres() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
            fs::create_dir_all(&dir).unwrap();
            let script = dir.join("postgres");
            {
                let mut file = fs::File::create(&script).unwrap();
                writeln!(file, "#!/bin/sh").unwrap();
                writeln!(file, "echo 'postgres (PostgreSQL) 17.12'").unwrap();
            }
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(probe_binary_version(&script).unwrap(), "17.12");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn db_tools_dir_resolves_both_stored_layouts() {
        let root = Path::new("/cfg/databases/bin/mysql/8.0.46");
        assert_eq!(
            db_tools_dir(SOURCE_MYSQL_ARCHIVE, root),
            PathBuf::from("/cfg/databases/bin/mysql/8.0.46/bin")
        );
        assert_eq!(
            db_tools_dir(SOURCE_POSTGRES_ARCHIVE, root),
            PathBuf::from("/cfg/databases/bin/mysql/8.0.46/bin")
        );
        let tools = Path::new("/usr/lib/postgresql/17/bin");
        assert_eq!(db_tools_dir(SOURCE_SYSTEM_MANAGER, tools), tools.to_path_buf());
    }

    #[test]
    fn archive_layout_resolves_tools_through_bin() {
        // Unix only: the fake tools are shell scripts. Builds a
        // version root exactly as an archive install leaves it
        // (bin/, lib/, share/ under the root) and proves init,
        // the service definition, readiness, and the client all
        // resolve through bin/ — the layout the live MySQL test
        // caught init missing (it joined `mysqld` onto the root).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let base = std::env::temp_dir().join(format!("herd-db-test-{}", unique_suffix()));
            let root = base.join("8.0.46");
            let bin = root.join("bin");
            fs::create_dir_all(&bin).unwrap();
            let write_shim = |name: &str, body: &str| {
                let path = bin.join(name);
                fs::write(&path, body).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            };
            // mysqld --initialize-insecure --datadir <tmp>
            // (--user=root is appended as root): create the
            // datadir it is given.
            write_shim(
                "mysqld",
                "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in --datadir) mkdir -p \"$2\"; shift 2;; *) shift;; esac; done\n",
            );
            write_shim("mysqladmin", "#!/bin/sh\nexit 0\n");
            write_shim("mysql", "#!/bin/sh\nexit 0\n");
            write_shim("mysqldump", "#!/bin/sh\nexit 0\n");
            // initdb -D <tmp> -U root --auth=trust: create the dir.
            write_shim(
                "initdb",
                "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -D) mkdir -p \"$2\"; shift 2;; *) shift;; esac; done\n",
            );
            write_shim("postgres", "#!/bin/sh\nexit 0\n");
            write_shim("pg_isready", "#!/bin/sh\nexit 0\n");
            write_shim("psql", "#!/bin/sh\nexit 0\n");
            write_shim("pg_dump", "#!/bin/sh\nexit 0\n");

            let config = base.join("config");
            let mysql_data = base.join("mysql-data");
            let tools = db_tools_dir(SOURCE_MYSQL_ARCHIVE, &root);
            assert_eq!(tools, bin);
            assert!(
                init_mysql(&config, &root, &mysql_data).is_err(),
                "init against the version root must fail: mysqld lives in bin/"
            );
            init_mysql(&config, &tools, &mysql_data).unwrap();
            assert!(mysql_data.exists(), "fake mysqld must have created the data dir");
            let def = db_service_def("mysql", &tools, &mysql_data, 3306).unwrap();
            assert_eq!(def.command, bin.join("mysqld").to_string_lossy());
            assert!(db_ready("mysql", &tools, 3306));
            assert!(
                run_mysql_client(
                    &tools,
                    "mysql",
                    3306,
                    &["-e", "SELECT 1"],
                    Duration::from_secs(5)
                )
                .is_ok()
            );

            let pg_data = base.join("pg-data");
            let pg_tools = db_tools_dir(SOURCE_POSTGRES_ARCHIVE, &root);
            assert_eq!(pg_tools, bin);
            assert!(
                init_postgres(&config, &root, &pg_data).is_err(),
                "init against the version root must fail: initdb lives in bin/"
            );
            init_postgres(&config, &pg_tools, &pg_data).unwrap();
            assert!(pg_data.exists(), "fake initdb must have created the data dir");
            let pg_def = db_service_def("postgres", &pg_tools, &pg_data, 5432).unwrap();
            assert_eq!(pg_def.command, bin.join("postgres").to_string_lossy());
            assert!(db_ready("postgres", &pg_tools, 5432));
            let _ = fs::remove_dir_all(&base);
        }
    }
}

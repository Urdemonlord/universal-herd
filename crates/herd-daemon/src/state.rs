//! Persistent daemon state, stored in SQLite in the OS config directory
//! next to `daemon.token` (see `docs/daemon-g1-g4.md`).
//!
//! The store used to be a JSON file (`state.json`); the SQLite schema
//! is its direct replacement, same entities, same fields, one table
//! per entity plus a `meta` table holding the schema version. The
//! field and column names match the BSD §7 table columns. A config
//! dir that still holds `state.json` and no `state.db` is migrated
//! once on load, unless the `state.json.migrated` marker is present:
//! the JSON is read with the same validation it always had, every
//! row is inserted in one transaction into a temporary database
//! file, and that file is renamed into place only after the
//! transaction commits, so a failed migration leaves no database
//! behind and the next load retries from the intact JSON. A
//! `state.json.migrated` marker is written after the rename. The
//! marker is checked whenever the database is missing, even when
//! the JSON itself is gone (an operator may archive it after
//! migrating), so a lost database never restarts empty by accident.
//! The JSON file itself is left untouched as a human-readable backup
//! and never read again once the database exists. If the database is
//! missing but the marker is present, it was deleted after a
//! successful migration, and load refuses to re-migrate from the
//! stale JSON: that would silently roll the state back, so it fails
//! loudly instead.
//!
//! The in-memory `State` struct is still the read model: callers
//! read `store.state.<field>` under the Tokio read lock, exactly as
//! before. `save()` rewrites the whole state inside one SQLite
//! transaction (delete all rows, insert the current rows, commit),
//! so a failed save rolls the transaction back and `apply()` restores
//! the previous in-memory state, exactly like the atomic JSON rename
//! did. Row-level write-through is future work if the state ever
//! grows enough for the rewrite cost to matter.

use fs2::FileExt;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    fmt, fs,
    io::{self},
    path::{Path, PathBuf},
    time::Duration,
};

/// The SQLite database file, in the config dir next to `daemon.token`.
pub const STATE_FILE: &str = "state.db";
/// The old JSON store, read once for migration and then left alone.
pub const LEGACY_STATE_FILE: &str = "state.json";
/// Marker written after a successful JSON migration.
pub const MIGRATED_MARKER: &str = "state.json.migrated";
/// Lock file proving at most one daemon owns this config dir.
/// Held with an exclusive non-blocking flock for the daemon's
/// lifetime (see `acquire_daemon_lock`); a second daemon fails to
/// start instead of racing the first one's migration.
pub const DAEMON_LOCK_FILE: &str = "daemon.lock";
/// Current SQLite schema version, stored in the `meta` table.
/// Version 1 is the PR #30 schema (six tables). Version 2 (PR-A,
/// v0.3.0) adds `runtime_installs` and `runtime_defaults` for the
/// runtime registry. Version 3 (managed databases v1, v0.3.0)
/// adds `db_services` for the database registry. Version 4
/// (generic serve) adds the `env` column to `services`.
pub const SCHEMA_VERSION: u32 = 4;
/// Version of the legacy JSON format, still checked while migrating.
pub const STATE_VERSION: u32 = 1;

/// A validation failure: bad user input, reported as JSON-RPC -32602.
#[derive(Debug)]
pub enum StateError {
    Invalid(String),
    Io(io::Error),
    /// A SQLite failure (open, schema, read, or write), reported as
    /// JSON-RPC -32010 like any other internal state error.
    Db(String),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => write!(f, "{message}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Db(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<io::Error> for StateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rusqlite::Error> for StateError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Db(error.to_string())
    }
}

pub type StateResult<T> = Result<T, StateError>;

fn invalid(message: impl Into<String>) -> StateError {
    StateError::Invalid(message.into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Link {
    /// Canonical absolute path of the linked project directory.
    pub path: String,
    /// Normalized domain, always with a suffix (default `.test`).
    pub domain: String,
}

/// A runtime version installed by the daemon itself (PR-A, v0.3.0).
/// System runtimes (found on PATH, or installed by the OS package
/// manager before the daemon ever ran) are never recorded here.
/// `path` is the install directory, not the binary: the binary lives
/// under it (`bin/node` on Unix, `node.exe` / `php.exe` at the root
/// on Windows), except for `system-manager` rows, where `path` is
/// the directory that holds the binary (e.g. the Homebrew cellar
/// bin dir or `/usr/bin`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeInstall {
    pub runtime: String,
    /// Resolved full version, e.g. "22.23.5" or "8.3.37".
    pub version: String,
    pub path: String,
    /// How it was installed: "node-archive" | "php-zip" |
    /// "system-manager".
    pub source: String,
    /// Unix seconds when the install finished.
    pub installed_at: u64,
}

/// A global default version per runtime (PR-B writes it; PR-A only
/// creates the table and reports it through `runtimes.list`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDefault {
    pub runtime: String,
    pub version: String,
}

/// A managed database service (managed databases v1, v0.3.0): one
/// row per instance. `name` is the service name (`"postgres"` or
/// `"mysql"` in v1, one instance per type); `binary_dir` is the
/// directory holding the server binaries (an extracted archive
/// under `<config>/databases/bin/<type>/<version>`, or the system
/// bin dir for a `system-manager` row); `data_dir` is the
/// initialized data directory under
/// `<config>/databases/data/<name>`. Binary and data dirs are
/// separate so uninstalling the binaries never touches the data
/// (the data dir is only removed with an explicit `--delete-data`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbService {
    pub name: String,
    /// `"postgres"` | `"mysql"` (v1).
    pub db_type: String,
    /// Resolved full version, e.g. "17.12" or "8.0.46".
    pub version: String,
    pub binary_dir: String,
    pub data_dir: String,
    pub port: u16,
    /// How it was installed: "postgres-archive" | "mysql-archive" |
    /// "system-manager".
    pub source: String,
    /// Start this service automatically when the daemon boots.
    /// Default off; opt-in at install time (`db.install`
    /// `autostart`).
    #[serde(default)]
    pub autostart: bool,
    /// Unix seconds when the install finished.
    pub installed_at: u64,
}

/// A per-project runtime pin (G2): one project locked to one
/// installed runtime version. `path` is the canonical project dir.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePin {
    pub path: String,
    pub runtime: String,
    /// Pinned version, e.g. `"24.22.1"`; `None` means "use the
    /// global default for this runtime" (PR-B §4.4 step 2), falling
    /// back to the system version when no default is set.
    #[serde(default)]
    pub version: Option<String>,
}

/// A local HTTPS certificate record (G3). The actual key/cert files
/// live under `certs/` in the config dir; this row is the index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainCert {
    pub domain: String,
    pub cert_file: String,
    pub key_file: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub issuer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDef {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub workdir: Option<String>,
    /// Catalog kind when the definition came from a built-in default
    /// (e.g. `"postgres"`), `None` for a fully custom command.
    #[serde(default)]
    pub kind: Option<String>,
    /// Extra environment for the child, applied over the daemon
    /// environment at spawn. Generic serve sets `PORT` and
    /// `HOST` here (schema 4). Empty for every older definition.
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    /// Canonical absolute paths of parked roots.
    #[serde(default)]
    pub parked_paths: Vec<String>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub services: Vec<ServiceDef>,
    /// G2 runtime pins, one per project path.
    #[serde(default)]
    pub runtime_pins: Vec<RuntimePin>,
    /// G3 secured domains (certificate index; files live in `certs/`).
    #[serde(default)]
    pub domains: Vec<DomainCert>,
    /// PR-A runtime registry: versions installed by the daemon.
    #[serde(default)]
    pub runtime_installs: Vec<RuntimeInstall>,
    /// PR-A runtime defaults (empty until PR-B writes them).
    #[serde(default)]
    pub runtime_defaults: Vec<RuntimeDefault>,
    /// Managed databases v1: one row per installed database
    /// service (empty until `db.install` writes one).
    #[serde(default)]
    pub db_services: Vec<DbService>,
}

/// Validate and normalize a domain. Lowercases the input, appends the
/// default `.test` suffix when no dot is present, and rejects empty
/// domains, bad characters, empty labels, and labels that start or end
/// with `-`.
pub fn normalize_domain(input: &str) -> StateResult<String> {
    let mut domain = input.trim().to_lowercase();
    if domain.is_empty() {
        return Err(invalid("domain must not be empty"));
    }
    if !domain.contains('.') {
        domain.push_str(".test");
    }
    if domain.len() > 253 {
        return Err(invalid("domain is too long (max 253 characters)"));
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err(invalid(format!("domain {domain:?} is malformed")));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid(format!("domain label {label:?} is empty or too long")));
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(invalid(format!(
                "domain label {label:?} contains invalid characters; use only a-z, 0-9 and '-'"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid(format!("domain label {label:?} must not start or end with '-'")));
        }
    }
    Ok(domain)
}

/// Maximum service name length, in characters. 128, not 64:
/// the PR #36 injective escaping (`-` -> `--`, `.` -> `-0`)
/// lengthens names, and a 64 limit would reject domains that
/// served fine under the old escaping (round 8 R6).
pub const MAX_SERVICE_NAME_LEN: usize = 128;

/// Validate a service name: 1-128 chars, lowercase letters, digits, `-`,
/// not starting or ending with `-`.
pub fn validate_service_name(name: &str) -> StateResult<()> {
    if name.is_empty() || name.len() > MAX_SERVICE_NAME_LEN {
        return Err(invalid(format!("service name must be 1-{MAX_SERVICE_NAME_LEN} characters")));
    }
    if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(invalid(format!(
            "service name {name:?} is invalid; use only a-z, 0-9 and '-'"
        )));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err(invalid(format!("service name {name:?} must not start or end with '-'")));
    }
    Ok(())
}

/// Built-in catalog: known service names and their default binary + port.
/// The binary is only a default; `services.start` still checks that it
/// exists in PATH and fails clearly when it does not.
pub fn catalog_default(name: &str) -> Option<(&'static str, u16)> {
    match name {
        "postgres" => Some(("postgres", 5432)),
        "mysql" => Some(("mysqld", 3306)),
        "redis" => Some(("redis-server", 6379)),
        "mailpit" => Some(("mailpit", 1025)),
        _ => None,
    }
}

/// Derive a safe auto-domain for a project folder name, e.g.
/// `my_app` -> `my-app.test`. Returns `None` when nothing usable
/// remains, or when the label would exceed the 63-character DNS
/// limit (such a name cannot be secured, so the project gets no
/// auto-domain instead of an unusable one).
pub fn auto_domain(name: &str) -> Option<String> {
    let mut cleaned: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    while cleaned.contains("--") {
        cleaned = cleaned.replace("--", "-");
    }
    let cleaned = cleaned.trim_matches('-').to_string();
    // `cleaned` is ASCII only, so its byte length is its label length.
    if cleaned.is_empty() || cleaned.len() > 63 { None } else { Some(format!("{cleaned}.test")) }
}

/// Open (creating it mode 0600 on Unix when missing) and
/// exclusively lock the daemon lock file. The lock is advisory and
/// OS-enforced: `flock(LOCK_EX|LOCK_NB)` on Unix,
/// `LockFileEx(FAIL_IMMEDIATELY)` on Windows (fs2). The returned
/// `File` is the guard: dropping it closes the file and releases
/// the lock, so it must be stored in `DaemonState` for the daemon's
/// lifetime. A second daemon in the same config dir gets a clear
/// error instead of racing the first one's migration and
/// overwriting its database.
pub fn acquire_daemon_lock(dir: &Path) -> StateResult<fs::File> {
    let lock_path = dir.join(DAEMON_LOCK_FILE);
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&lock_path)?;
    if let Err(error) = file.try_lock_exclusive() {
        if is_lock_contention(&error) {
            return Err(invalid(format!(
                "another Herd daemon is already running with config dir {}; refusing to start a second one",
                dir.display()
            )));
        }
        return Err(StateError::Io(error));
    }
    // Best-effort owner hint for the operator: the pid of the
    // daemon holding the lock. A stale pid from a crashed run is
    // overwritten on the next acquire; the lock itself, not this
    // text, is what excludes the second daemon.
    {
        use std::io::Write;
        let _ = file.set_len(0);
        let _ = file.write_all(format!("{}\n", std::process::id()).as_bytes());
    }
    Ok(file)
}

/// Whether an fs2 lock error means "already locked" rather than a
/// real I/O failure. fs2 defines the contended error per platform
/// (EWOULDBLOCK on Unix, ERROR_LOCK_VIOLATION on Windows);
/// comparing raw OS codes keeps this correct on both.
fn is_lock_contention(error: &io::Error) -> bool {
    error.raw_os_error() == fs2::lock_contended_error().raw_os_error()
}

/// Record that the legacy JSON was migrated. The marker is the
/// rollback guard: load refuses to re-migrate from the stale JSON
/// while it exists. A failure here must fail the load loudly (the
/// caller uses `?`), because serving mutations from a migrated
/// database without a durable guard risks silently rolling them
/// back if the database is lost later. The next start then loads
/// the database that is already there and repairs the marker.
fn write_marker(dir: &Path) -> StateResult<()> {
    fs::write(
        dir.join(MIGRATED_MARKER),
        format!(
            "migrated from {LEGACY_STATE_FILE} by herd-daemon; schema version {SCHEMA_VERSION}\n"
        ),
    )?;
    Ok(())
}

/// Owns the on-disk state file and the in-memory copy.
#[derive(Debug)]
pub struct StateStore {
    path: PathBuf,
    pub state: State,
}

impl StateStore {
    /// Load state from `dir/state.db`, migrating once from
    /// `dir/state.json` when the database does not exist yet, or
    /// start empty when neither file exists. A corrupt database, a
    /// corrupt JSON file, or an unknown version of either is an
    /// error: never silently discard user state. A missing database
    /// with the migration marker present is an error too, checked
    /// even when the JSON itself is gone: the database was deleted
    /// after a successful migration, and re-migrating from the
    /// stale JSON (or starting empty over the loss) would silently
    /// roll the state back.
    pub fn load(dir: &Path) -> StateResult<Self> {
        let path = dir.join(STATE_FILE);
        if path.exists() {
            let (mut conn, _created) = open_connection(&path)?;
            let state = read_state(&conn)?;
            // A version-1 database loads fine and is upgraded here,
            // in place, before the store is handed out: every
            // `StateStore` ever returned holds a version-4 database.
            migrate_schema_v1_to_v2(&mut conn)?;
            migrate_schema_v2_to_v3(&mut conn)?;
            migrate_schema_v3_to_v4(&mut conn)?;
            // Repair a marker lost to a crash between the migration
            // rename and the marker write, or to a failed marker
            // write the operator retried past: the database is
            // authoritative, and a later loss of it must not
            // re-import the stale JSON. The database is only
            // repaired, never re-migrated. When the JSON is gone
            // there is nothing stale to re-import, so no repair
            // is needed either.
            let marker = dir.join(MIGRATED_MARKER);
            if dir.join(LEGACY_STATE_FILE).exists() && !marker.exists() {
                let _ = write_marker(dir);
            }
            return Ok(Self { path, state });
        }
        // The marker is checked whenever the database is missing,
        // before looking at the JSON: an operator may archive or
        // delete the JSON after a migration, and a missing database
        // with the marker present still means "migrated once, then
        // deleted", never "start empty".
        let marker = dir.join(MIGRATED_MARKER);
        if marker.exists() {
            let legacy = dir.join(LEGACY_STATE_FILE);
            if legacy.exists() {
                // The marker proves a migration already succeeded.
                // The database is gone now, so re-migrating from
                // the stale JSON would silently roll the state back
                // to migration time. Refuse loudly instead of
                // guessing: the operator restores the database from
                // backup, or keeps the JSON and deletes ONLY the
                // marker while the daemon is stopped to start over
                // from the JSON on purpose. Deleting the JSON too
                // would destroy the very source the recovery
                // starts from.
                return Err(invalid(format!(
                    "state database {} is missing but migration marker {} exists; refusing to re-migrate from stale {}. Restore {} from backup, or keep {} and delete only {} while the daemon is stopped to start over from the JSON on purpose",
                    path.display(),
                    marker.display(),
                    LEGACY_STATE_FILE,
                    path.display(),
                    LEGACY_STATE_FILE,
                    MIGRATED_MARKER
                )));
            }
            return Err(invalid(format!(
                "state database {} is missing but migration marker {} exists; the migrated state is gone and there is no {} to recover from. Restore {} from backup",
                path.display(),
                marker.display(),
                LEGACY_STATE_FILE,
                path.display()
            )));
        }
        let legacy = dir.join(LEGACY_STATE_FILE);
        if legacy.exists() {
            let state = load_legacy_json(&legacy)?;
            let store = Self { path: path.clone(), state };
            store.save_new_via_temp()?;
            // Loud marker write: without a durable rollback guard
            // the daemon must not serve mutations from this
            // database. The next start loads the database that is
            // already there and repairs the marker.
            write_marker(dir)?;
            return Ok(store);
        }
        Ok(Self { path, state: State { version: STATE_VERSION, ..Default::default() } })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Apply a mutation and persist it: the in-memory state is only
    /// published after the save succeeds. On any failure (mutation or
    /// save) the previous state is restored, so a caller told the
    /// operation failed never observes its effects, and a later
    /// successful save cannot resurrect it.
    pub fn apply(&mut self, mutate: impl FnOnce(&mut Self) -> StateResult<()>) -> StateResult<()> {
        let previous = self.state.clone();
        if let Err(error) = mutate(self) {
            self.state = previous;
            return Err(error);
        }
        if let Err(error) = self.save() {
            self.state = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Write the whole in-memory state to SQLite inside one
    /// transaction: delete every row, insert the current rows,
    /// commit. A failure rolls the transaction back, and `apply()`
    /// restores the previous in-memory state on top of that, so a
    /// caller told the operation failed never observes its effects.
    /// The database file is created mode 0600 on Unix, like
    /// `daemon.token`.
    ///
    /// A first save publishes through a temporary file instead:
    /// if schema creation or the write fails, no partial
    /// `state.db` is left behind for validation to reject on
    /// every later retry and restart. A database that already
    /// exists is rewritten in place.
    pub fn save(&self) -> StateResult<()> {
        if !self.path.exists() {
            return self.save_new_via_temp();
        }
        let (mut conn, created) = open_connection(&self.path)?;
        write_state(&mut conn, &self.state, created)
    }

    /// Write the state to a temporary database file in the same
    /// directory and rename it into place only after the
    /// transaction commits, so a failed or interrupted migration
    /// never leaves a database behind: the next load retries from
    /// the intact JSON instead of finding an empty database that
    /// shadows it. First saves use the same path, so a failure
    /// during schema creation leaves no partial database for
    /// validation to reject on every later retry. The temporary
    /// file is removed on failure (best-effort); a stale one from
    /// a crashed run is removed before opening, since no live
    /// process can share this process id.
    fn save_new_via_temp(&self) -> StateResult<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let temp_path = dir.join(format!("{STATE_FILE}.tmp.{}", std::process::id()));
        let _ = fs::remove_file(&temp_path);
        let result = (|| {
            {
                let (mut conn, created) = open_connection(&temp_path)?;
                write_state(&mut conn, &self.state, created)?;
            }
            // The connection is dropped (and its SQLite handles
            // closed) before the rename: on Windows the bundled
            // SQLite VFS opens without FILE_SHARE_DELETE, so
            // renaming a file with an open connection fails with
            // ERROR_SHARING_VIOLATION (32) and every migration
            // fails. Unix allows the rename with open handles,
            // which is why this only showed up on Windows CI.
            fs::rename(&temp_path, &self.path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result
    }

    pub fn park(&mut self, path: &str) -> StateResult<()> {
        if self.state.parked_paths.iter().any(|p| p == path) {
            return Err(invalid(format!("path {path:?} is already parked")));
        }
        self.state.parked_paths.push(path.to_string());
        self.state.parked_paths.sort();
        Ok(())
    }

    pub fn unpark(&mut self, path: &str) -> StateResult<()> {
        let before = self.state.parked_paths.len();
        self.state.parked_paths.retain(|p| p != path);
        if self.state.parked_paths.len() == before {
            return Err(invalid(format!("path {path:?} is not parked")));
        }
        Ok(())
    }

    pub fn link(&mut self, path: &str, domain: String) -> StateResult<()> {
        if self.state.links.iter().any(|l| l.path == path) {
            return Err(invalid(format!("path {path:?} is already linked; unlink it first")));
        }
        if self.state.links.iter().any(|l| l.domain == domain) {
            return Err(invalid(format!("domain {domain:?} is already linked to another project")));
        }
        self.state.links.push(Link { path: path.to_string(), domain });
        Ok(())
    }

    pub fn unlink(&mut self, path: &str) -> StateResult<()> {
        let before = self.state.links.len();
        self.state.links.retain(|l| l.path != path);
        if self.state.links.len() == before {
            return Err(invalid(format!("path {path:?} is not linked")));
        }
        Ok(())
    }

    pub fn add_service(&mut self, def: ServiceDef) -> StateResult<()> {
        validate_service_name(&def.name)?;
        if def.command.trim().is_empty() {
            return Err(invalid("service command must not be empty"));
        }
        if self.state.services.iter().any(|s| s.name == def.name) {
            return Err(invalid(format!("service {:?} already exists", def.name)));
        }
        self.state.services.push(def);
        Ok(())
    }

    pub fn remove_service(&mut self, name: &str) -> StateResult<()> {
        let before = self.state.services.len();
        self.state.services.retain(|s| s.name != name);
        if self.state.services.len() == before {
            return Err(invalid(format!("service {name:?} does not exist")));
        }
        Ok(())
    }

    pub fn service(&self, name: &str) -> Option<&ServiceDef> {
        self.state.services.iter().find(|s| s.name == name)
    }

    /// Set (or replace) a project's runtime pin. At most one pin per
    /// path; re-pinning the same project overwrites the old pin.
    pub fn set_runtime_pin(&mut self, pin: RuntimePin) -> StateResult<()> {
        if pin.runtime.trim().is_empty() {
            return Err(invalid("runtime pin must name a runtime"));
        }
        self.state.runtime_pins.retain(|p| p.path != pin.path);
        self.state.runtime_pins.push(pin);
        Ok(())
    }

    pub fn clear_runtime_pin(&mut self, path: &str) -> StateResult<()> {
        let before = self.state.runtime_pins.len();
        self.state.runtime_pins.retain(|p| p.path != path);
        if self.state.runtime_pins.len() == before {
            return Err(invalid(format!("path {path:?} has no runtime pin")));
        }
        Ok(())
    }

    pub fn runtime_pin(&self, path: &str) -> Option<&RuntimePin> {
        self.state.runtime_pins.iter().find(|p| p.path == path)
    }

    /// Record a runtime version the daemon installed, replacing any
    /// row for the same (runtime, version). The row is only a
    /// record: it does not prove the files still exist, and an
    /// install of the same version refuses while the row and the
    /// directory both exist.
    pub fn set_runtime_install(&mut self, install: RuntimeInstall) -> StateResult<()> {
        if install.runtime.trim().is_empty() || install.version.trim().is_empty() {
            return Err(invalid("runtime install must name a runtime and a version"));
        }
        if install.path.trim().is_empty() {
            return Err(invalid("runtime install must name an install path"));
        }
        self.state
            .runtime_installs
            .retain(|i| !(i.runtime == install.runtime && i.version == install.version));
        self.state.runtime_installs.push(install);
        Ok(())
    }

    /// Remove a runtime install row. Errors when the row does not
    /// exist, so an uninstall of a version the daemon never
    /// installed is a caller error, not a silent no-op.
    pub fn remove_runtime_install(&mut self, runtime: &str, version: &str) -> StateResult<()> {
        let before = self.state.runtime_installs.len();
        self.state.runtime_installs.retain(|i| !(i.runtime == runtime && i.version == version));
        if self.state.runtime_installs.len() == before {
            return Err(invalid(format!(
                "runtime {runtime} version {version} is not installed by Herd"
            )));
        }
        Ok(())
    }

    pub fn runtime_install(&self, runtime: &str, version: &str) -> Option<&RuntimeInstall> {
        self.state.runtime_installs.iter().find(|i| i.runtime == runtime && i.version == version)
    }

    /// Record a managed database service, replacing any row for
    /// the same name. The row is only a record: it does not prove
    /// the files still exist, and an install of the same service
    /// refuses while the row and the directories both exist.
    pub fn set_db_service(&mut self, service: DbService) -> StateResult<()> {
        if service.name.trim().is_empty()
            || service.db_type.trim().is_empty()
            || service.version.trim().is_empty()
        {
            return Err(invalid("database service must name a service, a type, and a version"));
        }
        if service.binary_dir.trim().is_empty() || service.data_dir.trim().is_empty() {
            return Err(invalid("database service must name a binary dir and a data dir"));
        }
        if service.port == 0 {
            return Err(invalid("database service must name a port"));
        }
        self.state.db_services.retain(|s| s.name != service.name);
        self.state.db_services.push(service);
        Ok(())
    }

    /// Remove a database service row. Errors when the row does not
    /// exist, so an uninstall of a service the daemon never
    /// installed is a caller error, not a silent no-op.
    pub fn remove_db_service(&mut self, name: &str) -> StateResult<()> {
        let before = self.state.db_services.len();
        self.state.db_services.retain(|s| s.name != name);
        if self.state.db_services.len() == before {
            return Err(invalid(format!("database service {name:?} is not installed by Herd")));
        }
        Ok(())
    }

    pub fn db_service(&self, name: &str) -> Option<&DbService> {
        self.state.db_services.iter().find(|s| s.name == name)
    }

    pub fn runtime_default(&self, runtime: &str) -> Option<&RuntimeDefault> {
        self.state.runtime_defaults.iter().find(|d| d.runtime == runtime)
    }

    /// Set (or replace) the global default version for a runtime.
    /// The version string is stored verbatim: a minor/major
    /// ("8.4", "22") resolves at resolve-time to the unique
    /// installed patch of that line, so installing a newer patch
    /// moves the default to it. Resolution fails when two patches
    /// of the line are installed (ambiguous) or none is.
    pub fn set_runtime_default(&mut self, default: RuntimeDefault) -> StateResult<()> {
        if default.runtime.trim().is_empty() || default.version.trim().is_empty() {
            return Err(invalid("runtime default must name a runtime and a version"));
        }
        self.state.runtime_defaults.retain(|d| d.runtime != default.runtime);
        self.state.runtime_defaults.push(default);
        Ok(())
    }

    /// Clear the global default for a runtime. Errors when there
    /// is no default, so clearing is a caller error, not a silent
    /// no-op (same rule as `clear_runtime_pin`).
    pub fn clear_runtime_default(&mut self, runtime: &str) -> StateResult<()> {
        let before = self.state.runtime_defaults.len();
        self.state.runtime_defaults.retain(|d| d.runtime != runtime);
        if self.state.runtime_defaults.len() == before {
            return Err(invalid(format!("runtime {runtime} has no global default")));
        }
        Ok(())
    }

    /// Insert or replace a domain's certificate record.
    pub fn upsert_domain(&mut self, cert: DomainCert) {
        self.state.domains.retain(|d| d.domain != cert.domain);
        self.state.domains.push(cert);
        self.state.domains.sort_by(|a, b| a.domain.cmp(&b.domain));
    }

    pub fn remove_domain(&mut self, domain: &str) -> StateResult<()> {
        let before = self.state.domains.len();
        self.state.domains.retain(|d| d.domain != domain);
        if self.state.domains.len() == before {
            return Err(invalid(format!("domain {domain:?} is not secured")));
        }
        Ok(())
    }

    pub fn domain_cert(&self, domain: &str) -> Option<&DomainCert> {
        self.state.domains.iter().find(|d| d.domain == domain)
    }
}

/// Schema for a fresh database. Column names match the JSON field
/// names (BSD §7). Tables keep their implicit rowid, and reads use
/// `ORDER BY rowid` so a reload reproduces the in-memory insertion
/// order exactly (links, services, and pins are insertion-ordered;
/// parked paths and domains are sorted on insert anyway).
const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS parked_paths(path TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS links(path TEXT PRIMARY KEY, domain TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS services(name TEXT PRIMARY KEY, command TEXT NOT NULL, args TEXT NOT NULL, port INTEGER, workdir TEXT, kind TEXT, env TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS runtime_pins(path TEXT PRIMARY KEY, runtime TEXT NOT NULL, version TEXT);
CREATE TABLE IF NOT EXISTS domains(domain TEXT PRIMARY KEY, cert_file TEXT NOT NULL, key_file TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, issuer TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runtime_installs(runtime TEXT NOT NULL, version TEXT NOT NULL, path TEXT NOT NULL, source TEXT NOT NULL, installed_at INTEGER NOT NULL, PRIMARY KEY (runtime, version));
CREATE TABLE IF NOT EXISTS runtime_defaults(runtime TEXT PRIMARY KEY, version TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS db_services(name TEXT PRIMARY KEY, type TEXT NOT NULL, version TEXT NOT NULL, binary_dir TEXT NOT NULL, data_dir TEXT NOT NULL, port INTEGER NOT NULL, source TEXT NOT NULL, autostart INTEGER NOT NULL DEFAULT 0, installed_at INTEGER NOT NULL);
";

/// Write the whole state into an open connection inside one
/// transaction: delete every row, insert the current rows, update
/// the schema version, commit. A failure rolls the transaction
/// back. Used by `save()` for the live database and by the
/// migration path for the temporary database.
fn write_state(conn: &mut Connection, state: &State, created: bool) -> StateResult<()> {
    ensure_schema(conn, created)?;
    let tx = conn.transaction()?;
    tx.execute_batch(
        "DELETE FROM parked_paths; DELETE FROM links; DELETE FROM services; \
         DELETE FROM runtime_pins; DELETE FROM domains; \
         DELETE FROM runtime_installs; DELETE FROM runtime_defaults; \
         DELETE FROM db_services;",
    )?;
    {
        let mut stmt = tx.prepare("INSERT INTO parked_paths(path) VALUES (?1)")?;
        for path in &state.parked_paths {
            stmt.execute([path])?;
        }
    }
    {
        let mut stmt = tx.prepare("INSERT INTO links(path, domain) VALUES (?1, ?2)")?;
        for link in &state.links {
            stmt.execute([&link.path, &link.domain])?;
        }
    }
    {
        let mut stmt = tx.prepare(
            "INSERT INTO services(name, command, args, port, workdir, kind, env) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for service in &state.services {
            let args = serde_json::to_string(&service.args)
                .map_err(|error| invalid(format!("cannot serialize service args: {error}")))?;
            let env = serde_json::to_string(&service.env)
                .map_err(|error| invalid(format!("cannot serialize service env: {error}")))?;
            stmt.execute(rusqlite::params![
                service.name,
                service.command,
                args,
                service.port.map(i64::from),
                service.workdir,
                service.kind,
                env,
            ])?;
        }
    }
    {
        let mut stmt =
            tx.prepare("INSERT INTO runtime_pins(path, runtime, version) VALUES (?1, ?2, ?3)")?;
        for pin in &state.runtime_pins {
            stmt.execute(rusqlite::params![pin.path, pin.runtime, pin.version])?;
        }
    }
    {
        let mut stmt = tx.prepare(
            "INSERT INTO domains(domain, cert_file, key_file, created_at, expires_at, issuer) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for domain in &state.domains {
            // Checked conversion, mirroring the read side: the read
            // rejects a negative stored value, so the write must
            // reject a value that does not fit instead of wrapping
            // it silently with `as`.
            let created_at = i64::try_from(domain.created_at).map_err(|_| {
                invalid(format!(
                    "domain {} created_at {} is out of range for storage",
                    domain.domain, domain.created_at
                ))
            })?;
            let expires_at = i64::try_from(domain.expires_at).map_err(|_| {
                invalid(format!(
                    "domain {} expires_at {} is out of range for storage",
                    domain.domain, domain.expires_at
                ))
            })?;
            stmt.execute(rusqlite::params![
                domain.domain,
                domain.cert_file,
                domain.key_file,
                created_at,
                expires_at,
                domain.issuer,
            ])?;
        }
    }
    {
        let mut stmt = tx.prepare(
            "INSERT INTO runtime_installs(runtime, version, path, source, installed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for install in &state.runtime_installs {
            let installed_at = i64::try_from(install.installed_at).map_err(|_| {
                invalid(format!(
                    "runtime {} {} installed_at {} is out of range for storage",
                    install.runtime, install.version, install.installed_at
                ))
            })?;
            stmt.execute(rusqlite::params![
                install.runtime,
                install.version,
                install.path,
                install.source,
                installed_at,
            ])?;
        }
    }
    {
        let mut stmt =
            tx.prepare("INSERT INTO runtime_defaults(runtime, version) VALUES (?1, ?2)")?;
        for default in &state.runtime_defaults {
            stmt.execute(rusqlite::params![default.runtime, default.version])?;
        }
    }
    {
        let mut stmt = tx.prepare(
            "INSERT INTO db_services(name, type, version, binary_dir, data_dir, port, source, autostart, installed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for service in &state.db_services {
            let installed_at = i64::try_from(service.installed_at).map_err(|_| {
                invalid(format!(
                    "database service {} installed_at {} is out of range for storage",
                    service.name, service.installed_at
                ))
            })?;
            stmt.execute(rusqlite::params![
                service.name,
                service.db_type,
                service.version,
                service.binary_dir,
                service.data_dir,
                i64::from(service.port),
                service.source,
                i64::from(service.autostart),
                installed_at,
            ])?;
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?1)",
        [SCHEMA_VERSION.to_string()],
    )?;
    tx.commit()?;
    Ok(())
}

/// Open a connection to the database file, creating the file with
/// mode 0600 on Unix first when it does not exist yet (rusqlite
/// would create it with the default mode). The daemon is a single
/// process with a single writer, so no connection pooling: each
/// save opens its own connection and closes it. Returns whether
/// the file was newly created by this call: callers that write
/// must know, because only a genuinely new database may have its
/// schema created (see `ensure_schema`).
fn open_connection(path: &Path) -> StateResult<(Connection, bool)> {
    let created = if !path.exists() {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(path)?);
        true
    } else {
        false
    };
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_millis(5000))?;
    Ok((conn, created))
}

/// Create the tables when missing and check the stored schema
/// version. A newer version than this build knows is an error: the
/// database may belong to a newer daemon, and guessing at its rows
/// would silently discard user state.
///
/// `created` says whether the file was just created by this
/// process: only then may the schema be created. For a database
/// that already existed, creation is forbidden and the schema is
/// validated instead (see `validate_schema`): a database missing a
/// table, or a zero-byte file, is corrupt and must fail loudly,
/// never be silently repaired into an empty state.
fn ensure_schema(conn: &Connection, created: bool) -> StateResult<()> {
    if !created {
        return validate_schema(conn);
    }
    conn.execute_batch(SCHEMA_SQL)?;
    let version: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |row| row.get(0))
        .optional()?;
    match version.as_deref() {
        None => {
            conn.execute(
                "INSERT INTO meta(key, value) VALUES ('schema_version', ?1)",
                [SCHEMA_VERSION.to_string()],
            )?;
        }
        Some("1") | Some("2") | Some("3") => {}
        Some(other) => {
            return Err(invalid(format!(
                "unsupported state schema version {other} (expected {SCHEMA_VERSION}); refusing to load"
            )));
        }
    }
    Ok(())
}

/// Check an existing database without modifying it: every expected
/// table must exist and the stored schema version must be one this
/// build knows. Runs only SELECTs, so a rejected database is left
/// byte-identical. A zero-byte file has no tables and is rejected
/// as corrupt, not initialized as empty.
///
/// Version 1 (PR #30) has six tables; version 2 (PR-A) adds
/// `runtime_installs` and `runtime_defaults`; version 3 (managed
/// databases v1) adds `db_services`. A version-1 database
/// is accepted here and migrated to version 2 by `load` right
/// after `read_state`, and a version-2 database is migrated to
/// version 3 the same way; the migration is what makes the new
/// tables appear, never this check.
fn validate_schema(conn: &Connection) -> StateResult<()> {
    let version: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |row| row.get(0))
        .optional()?;
    let expected_tables: &[&str] = match version.as_deref() {
        Some("1") => &["meta", "parked_paths", "links", "services", "runtime_pins", "domains"],
        Some("2") => &[
            "meta",
            "parked_paths",
            "links",
            "services",
            "runtime_pins",
            "domains",
            "runtime_installs",
            "runtime_defaults",
        ],
        Some("3") | Some("4") => &[
            "meta",
            "parked_paths",
            "links",
            "services",
            "runtime_pins",
            "domains",
            "runtime_installs",
            "runtime_defaults",
            "db_services",
        ],
        Some(other) => {
            return Err(StateError::Db(format!(
                "unsupported state schema version {other} (expected {SCHEMA_VERSION}); refusing to load"
            )));
        }
        None => {
            return Err(StateError::Db(
                "state database is corrupt: schema version is missing; refusing to load"
                    .to_string(),
            ));
        }
    };
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN \
         ('meta', 'parked_paths', 'links', 'services', 'runtime_pins', 'domains', \
         'runtime_installs', 'runtime_defaults', 'db_services')",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut present = Vec::new();
    for row in rows {
        present.push(row?);
    }
    let missing: Vec<&&str> =
        expected_tables.iter().filter(|table| !present.iter().any(|name| name == *table)).collect();
    if !missing.is_empty() {
        return Err(StateError::Db(format!(
            "state database is corrupt: missing table(s) {}; refusing to load",
            missing.iter().map(|table| **table).collect::<Vec<&str>>().join(", ")
        )));
    }
    Ok(())
}

/// Read the whole state out of an open database. Rows come back in
/// insertion order (`ORDER BY rowid`), matching the in-memory order
/// the JSON file preserved.
fn read_state(conn: &Connection) -> StateResult<State> {
    // A database that already exists is validated, never created:
    // `load` only calls this after the file was found on disk.
    ensure_schema(conn, false)?;
    let mut state = State { version: STATE_VERSION, ..Default::default() };
    {
        let mut stmt = conn.prepare("SELECT path FROM parked_paths ORDER BY rowid")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        for row in rows {
            state.parked_paths.push(row?);
        }
    }
    {
        let mut stmt = conn.prepare("SELECT path, domain FROM links ORDER BY rowid")?;
        let rows = stmt.query_map([], |row| Ok(Link { path: row.get(0)?, domain: row.get(1)? }))?;
        for row in rows {
            state.links.push(row?);
        }
    }
    {
        // The `env` column exists only on a version-4 database.
        // Older databases load with empty env and are migrated by
        // `load` right after this returns.
        let has_env = stored_schema_version(conn)?.as_deref() == Some("4");
        let sql = if has_env {
            "SELECT name, command, args, port, workdir, kind, env FROM services ORDER BY rowid"
        } else {
            "SELECT name, command, args, port, workdir, kind, '[]' FROM services ORDER BY rowid"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            let args_text: String = row.get(2)?;
            let args: Vec<String> = serde_json::from_str(&args_text).map_err(|error| {
                rusqlite::Error::InvalidColumnName(format!("service args are corrupt: {error}"))
            })?;
            let port: Option<i64> = row.get(3)?;
            let port = match port {
                None => None,
                Some(value) => Some(u16::try_from(value).map_err(|_| {
                    rusqlite::Error::InvalidColumnName(format!(
                        "service port {value} is out of range"
                    ))
                })?),
            };
            let env_text: String = row.get(6)?;
            let env: Vec<(String, String)> = serde_json::from_str(&env_text).map_err(|error| {
                rusqlite::Error::InvalidColumnName(format!("service env is corrupt: {error}"))
            })?;
            Ok(ServiceDef {
                name: row.get(0)?,
                command: row.get(1)?,
                args,
                port,
                workdir: row.get(4)?,
                kind: row.get(5)?,
                env,
            })
        })?;
        for row in rows {
            state.services.push(row.map_err(StateError::from)?);
        }
    }
    {
        let mut stmt =
            conn.prepare("SELECT path, runtime, version FROM runtime_pins ORDER BY rowid")?;
        let rows = stmt.query_map([], |row| {
            Ok(RuntimePin { path: row.get(0)?, runtime: row.get(1)?, version: row.get(2)? })
        })?;
        for row in rows {
            state.runtime_pins.push(row?);
        }
    }
    {
        let mut stmt = conn.prepare(
            "SELECT domain, cert_file, key_file, created_at, expires_at, issuer \
             FROM domains ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            let created_at: i64 = row.get(3)?;
            let expires_at: i64 = row.get(4)?;
            let created_at = u64::try_from(created_at).map_err(|_| {
                rusqlite::Error::InvalidColumnName(format!(
                    "domain created_at {created_at} is out of range"
                ))
            })?;
            let expires_at = u64::try_from(expires_at).map_err(|_| {
                rusqlite::Error::InvalidColumnName(format!(
                    "domain expires_at {expires_at} is out of range"
                ))
            })?;
            Ok(DomainCert {
                domain: row.get(0)?,
                cert_file: row.get(1)?,
                key_file: row.get(2)?,
                created_at,
                expires_at,
                issuer: row.get(5)?,
            })
        })?;
        for row in rows {
            state.domains.push(row.map_err(StateError::from)?);
        }
    }
    // Version-2 tables only exist on a version-2-or-newer database.
    // A version-1 database loads with empty registry rows and is
    // migrated by `load` right after this returns. The version-3
    // table is read only on a version-3 database; a version-2
    // database loads with no database services and is migrated
    // right after this returns.
    let stored_version = stored_schema_version(conn)?;
    if matches!(stored_version.as_deref(), Some("2") | Some("3") | Some("4")) {
        {
            let mut stmt = conn.prepare(
                "SELECT runtime, version, path, source, installed_at \
                 FROM runtime_installs ORDER BY rowid",
            )?;
            let rows = stmt.query_map([], |row| {
                let installed_at: i64 = row.get(4)?;
                let installed_at = u64::try_from(installed_at).map_err(|_| {
                    rusqlite::Error::InvalidColumnName(format!(
                        "runtime installed_at {installed_at} is out of range"
                    ))
                })?;
                Ok(RuntimeInstall {
                    runtime: row.get(0)?,
                    version: row.get(1)?,
                    path: row.get(2)?,
                    source: row.get(3)?,
                    installed_at,
                })
            })?;
            for row in rows {
                state.runtime_installs.push(row.map_err(StateError::from)?);
            }
        }
        {
            let mut stmt =
                conn.prepare("SELECT runtime, version FROM runtime_defaults ORDER BY rowid")?;
            let rows = stmt.query_map([], |row| {
                Ok(RuntimeDefault { runtime: row.get(0)?, version: row.get(1)? })
            })?;
            for row in rows {
                state.runtime_defaults.push(row?);
            }
        }
    }
    if matches!(stored_version.as_deref(), Some("3") | Some("4")) {
        let mut stmt = conn.prepare(
            "SELECT name, type, version, binary_dir, data_dir, port, source, autostart, installed_at \
             FROM db_services ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            let port: i64 = row.get(5)?;
            let port = u16::try_from(port).map_err(|_| {
                rusqlite::Error::InvalidColumnName(format!(
                    "database service port {port} is out of range"
                ))
            })?;
            let installed_at: i64 = row.get(8)?;
            let installed_at = u64::try_from(installed_at).map_err(|_| {
                rusqlite::Error::InvalidColumnName(format!(
                    "database service installed_at {installed_at} is out of range"
                ))
            })?;
            let autostart: i64 = row.get(7)?;
            Ok(DbService {
                name: row.get(0)?,
                db_type: row.get(1)?,
                version: row.get(2)?,
                binary_dir: row.get(3)?,
                data_dir: row.get(4)?,
                port,
                source: row.get(6)?,
                autostart: autostart != 0,
                installed_at,
            })
        })?;
        for row in rows {
            state.db_services.push(row.map_err(StateError::from)?);
        }
    }
    Ok(state)
}

/// Read the stored schema version from the `meta` table, if the
/// table and the row exist. Used by `read_state` (to decide whether
/// the version-2 tables exist) and by the schema migration.
fn stored_schema_version(conn: &Connection) -> StateResult<Option<String>> {
    let version: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |row| row.get(0))
        .optional()?;
    Ok(version)
}

/// Migrate a version-1 database to version 2 in place: create the
/// two registry tables and stamp the version. Runs inside one
/// transaction, so a failure leaves the database at version 1.
/// Idempotent: a version-2 (or newer) database is left alone.
fn migrate_schema_v1_to_v2(conn: &mut Connection) -> StateResult<()> {
    if stored_schema_version(conn)?.as_deref() != Some("1") {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS runtime_installs(runtime TEXT NOT NULL, version TEXT NOT NULL, path TEXT NOT NULL, source TEXT NOT NULL, installed_at INTEGER NOT NULL, PRIMARY KEY (runtime, version)); \
         CREATE TABLE IF NOT EXISTS runtime_defaults(runtime TEXT PRIMARY KEY, version TEXT NOT NULL); \
         UPDATE meta SET value = '2' WHERE key = 'schema_version';",
    )?;
    tx.commit()?;
    Ok(())
}

/// Migrate a version-2 database to version 3 in place: create the
/// database-services registry table and stamp the version. Same
/// shape as `migrate_schema_v1_to_v2`: one transaction, idempotent.
fn migrate_schema_v2_to_v3(conn: &mut Connection) -> StateResult<()> {
    if stored_schema_version(conn)?.as_deref() != Some("2") {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS db_services(name TEXT PRIMARY KEY, type TEXT NOT NULL, version TEXT NOT NULL, binary_dir TEXT NOT NULL, data_dir TEXT NOT NULL, port INTEGER NOT NULL, source TEXT NOT NULL, autostart INTEGER NOT NULL DEFAULT 0, installed_at INTEGER NOT NULL); \
         UPDATE meta SET value = '3' WHERE key = 'schema_version';",
    )?;
    tx.commit()?;
    Ok(())
}

/// Migrate a version-3 database to version 4 in place: add the
/// `env` column to `services` with an empty default, so every
/// existing definition keeps its exact behavior, and stamp the
/// version. Same shape as `migrate_schema_v2_to_v3`: one
/// transaction, idempotent.
fn migrate_schema_v3_to_v4(conn: &mut Connection) -> StateResult<()> {
    if stored_schema_version(conn)?.as_deref() != Some("3") {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute_batch(
        "ALTER TABLE services ADD COLUMN env TEXT NOT NULL DEFAULT '[]'; \
         UPDATE meta SET value = '4' WHERE key = 'schema_version';",
    )?;
    tx.commit()?;
    Ok(())
}

/// Read the old JSON store with the exact validation it always had:
/// a corrupt file or an unknown version is an error.
fn load_legacy_json(path: &Path) -> StateResult<State> {
    let text = fs::read_to_string(path)?;
    let parsed: State = serde_json::from_str(&text)
        .map_err(|error| invalid(format!("state file {} is corrupt: {error}", path.display())))?;
    if parsed.version != STATE_VERSION {
        return Err(invalid(format!(
            "unsupported state version {} (expected {STATE_VERSION}); refusing to load {}",
            parsed.version,
            path.display()
        )));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An exclusive temp dir that is removed when the guard
    /// drops, so a panic mid-test never leaves the fixture
    /// behind. The name is exclusive (pid + timestamp + a
    /// counter), so a stale dir from an earlier run can never
    /// be mistaken for this run's dir. Derefs to `PathBuf`,
    /// so existing `&dir` and `dir.join(...)` uses keep
    /// working; explicit `fs::remove_dir_all(&dir)` calls in
    /// the tests stay valid and are harmless (the guard's
    /// `Drop` removes what is left).
    struct TempDirGuard {
        path: PathBuf,
    }

    static TEMP_DIR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            for _ in 0..100 {
                let n = TEMP_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let path = std::env::temp_dir()
                    .join(format!("herd-state-test-{tag}-{}-{nanos}-{n}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
                }
            }
            panic!("cannot create an exclusive temp dir for {tag}");
        }
    }

    impl std::ops::Deref for TempDirGuard {
        type Target = PathBuf;

        fn deref(&self) -> &PathBuf {
            &self.path
        }
    }

    impl AsRef<Path> for TempDirGuard {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn tmp_dir(tag: &str) -> TempDirGuard {
        TempDirGuard::new(tag)
    }

    #[test]
    fn domain_normalization_and_rejection() {
        assert_eq!(normalize_domain("myapp").unwrap(), "myapp.test");
        assert_eq!(normalize_domain("MyApp.TEST").unwrap(), "myapp.test");
        assert_eq!(normalize_domain("api.v2.test").unwrap(), "api.v2.test");
        assert!(normalize_domain("").is_err());
        assert!(normalize_domain("foo_bar.test").is_err());
        assert!(normalize_domain("-bad.test").is_err());
        assert!(normalize_domain("bad-.test").is_err());
        assert!(normalize_domain(".test").is_err());
        assert!(normalize_domain("a..test").is_err());
        assert!(normalize_domain("sp ace.test").is_err());
    }

    #[test]
    fn service_name_validation() {
        assert!(validate_service_name("postgres").is_ok());
        assert!(validate_service_name("my-service-2").is_ok());
        assert!(validate_service_name("").is_err());
        assert!(validate_service_name("MyService").is_err());
        assert!(validate_service_name("bad_name").is_err());
        assert!(validate_service_name("-bad").is_err());
        assert!(validate_service_name("bad-").is_err());
        assert!(validate_service_name("x".repeat(129).as_str()).is_err());
    }
    #[test]
    fn service_name_validation_allows_128_but_not_129() {
        // R6: the limit is 128 (was 64). A 128-character name
        // is accepted, 129 is not.
        assert!(validate_service_name("x".repeat(128).as_str()).is_ok());
        assert!(validate_service_name("x".repeat(129).as_str()).is_err());
    }

    #[test]
    fn state_roundtrip_is_atomic_and_survives_reload() {
        let dir = tmp_dir("roundtrip");
        let mut store = StateStore::load(&dir).unwrap();
        assert!(store.state.parked_paths.is_empty());
        store.park("/srv/projects").unwrap();
        store.link("/srv/projects/web", "web.test".to_string()).unwrap();
        store
            .add_service(ServiceDef {
                name: "redis".into(),
                command: "redis-server".into(),
                args: vec![],
                port: Some(6379),
                workdir: None,
                kind: Some("redis".into()),
                env: Vec::new(),
            })
            .unwrap();
        store.save().unwrap();

        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.parked_paths, vec!["/srv/projects".to_string()]);
        assert_eq!(reloaded.state.links.len(), 1);
        assert_eq!(reloaded.state.links[0].domain, "web.test");
        assert_eq!(reloaded.state.services.len(), 1);
        assert_eq!(reloaded.state.services[0].port, Some(6379));

        // A corrupt file must fail loudly, never silently reset.
        fs::write(dir.join(STATE_FILE), "{not json").unwrap();
        assert!(StateStore::load(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn apply_rolls_back_when_save_fails() {
        let dir = tmp_dir("apply-rollback");
        let mut store = StateStore::load(&dir).unwrap();
        // Deleting the directory makes save fail (no place for the
        // temp file), so the mutation must not stick in memory either.
        fs::remove_dir_all(&dir).unwrap();
        assert!(store.apply(|s| s.park("/a")).is_err());
        assert!(store.state.parked_paths.is_empty());
        assert!(store.apply(|s| s.link("/a/web", "web.test".to_string())).is_err());
        assert!(store.state.links.is_empty());
        // And a mutation that itself fails leaves state untouched.
        let dir2 = tmp_dir("apply-rollback2");
        let mut store2 = StateStore::load(&dir2).unwrap();
        store2.park("/a").unwrap();
        assert!(store2.apply(|s| s.park("/a")).is_err());
        assert_eq!(store2.state.parked_paths, vec!["/a".to_string()]);
        fs::remove_dir_all(dir2).unwrap();
    }

    #[test]
    fn park_link_unlink_reject_duplicates_and_unknowns() {
        let dir = tmp_dir("dupes");
        let mut store = StateStore::load(&dir).unwrap();
        store.park("/a").unwrap();
        assert!(store.park("/a").is_err());
        assert!(store.unpark("/b").is_err());
        store.link("/a/web", "web.test".to_string()).unwrap();
        assert!(store.link("/a/web", "other.test".to_string()).is_err());
        assert!(store.link("/a/api", "web.test".to_string()).is_err());
        assert!(store.unlink("/a/api").is_err());
        store.unlink("/a/web").unwrap();
        store.unpark("/a").unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn auto_domain_sanitizes_folder_names() {
        assert_eq!(auto_domain("my_app").as_deref(), Some("my-app.test"));
        assert_eq!(auto_domain("My App!").as_deref(), Some("my-app.test"));
        assert_eq!(auto_domain("---").as_deref(), None);
    }

    #[test]
    fn auto_domain_rejects_labels_over_63_chars() {
        assert_eq!(auto_domain(&"a".repeat(64)), None);
        assert_eq!(auto_domain(&"a".repeat(63)), Some(format!("{}.test", "a".repeat(63))));
    }

    #[test]
    fn runtime_pins_replace_and_clear() {
        let dir = tmp_dir("pins");
        let mut store = StateStore::load(&dir).unwrap();
        store
            .set_runtime_pin(RuntimePin {
                path: "/srv/web".into(),
                runtime: "node".into(),
                version: Some("24.22.1".into()),
            })
            .unwrap();
        assert_eq!(store.runtime_pin("/srv/web").unwrap().version.as_deref(), Some("24.22.1"));
        // Re-pinning replaces, it does not duplicate.
        store
            .set_runtime_pin(RuntimePin {
                path: "/srv/web".into(),
                runtime: "node".into(),
                version: Some("22.0.0".into()),
            })
            .unwrap();
        assert_eq!(store.state.runtime_pins.len(), 1);
        assert_eq!(store.runtime_pin("/srv/web").unwrap().version.as_deref(), Some("22.0.0"));
        assert!(store.clear_runtime_pin("/srv/other").is_err());
        store.clear_runtime_pin("/srv/web").unwrap();
        assert!(store.runtime_pin("/srv/web").is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn domain_records_upsert_remove_and_survive_reload() {
        let dir = tmp_dir("domains");
        let mut store = StateStore::load(&dir).unwrap();
        store.upsert_domain(DomainCert {
            domain: "myapp.test".into(),
            cert_file: "myapp.test.crt".into(),
            key_file: "myapp.test.key".into(),
            created_at: 1_700_000_000,
            expires_at: 1_771_290_000,
            issuer: "Herd Local CA".into(),
        });
        assert_eq!(store.domain_cert("myapp.test").unwrap().expires_at, 1_771_290_000);
        // Upsert replaces the row.
        store.upsert_domain(DomainCert {
            domain: "myapp.test".into(),
            cert_file: "myapp.test.crt".into(),
            key_file: "myapp.test.key".into(),
            created_at: 1_800_000_000,
            expires_at: 1_871_290_000,
            issuer: "Herd Local CA".into(),
        });
        assert_eq!(store.state.domains.len(), 1);
        assert_eq!(store.domain_cert("myapp.test").unwrap().created_at, 1_800_000_000);
        assert!(store.remove_domain("other.test").is_err());
        store.save().unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.domain_cert("myapp.test").unwrap().expires_at, 1_871_290_000);
        store.remove_domain("myapp.test").unwrap();
        assert!(store.domain_cert("myapp.test").is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_state_file_without_new_fields_still_loads() {
        let dir = tmp_dir("compat");
        fs::write(
            dir.join(LEGACY_STATE_FILE),
            "{\"version\": 1, \"parked_paths\": [], \"links\": [], \"services\": []}",
        )
        .unwrap();
        // The old JSON migrates on load: the new fields default to
        // empty, exactly as the JSON reader did before.
        let store = StateStore::load(&dir).unwrap();
        assert!(store.state.runtime_pins.is_empty());
        assert!(store.state.domains.is_empty());
        assert!(dir.join(STATE_FILE).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn catalog_defaults_cover_the_documented_services() {
        assert_eq!(catalog_default("postgres"), Some(("postgres", 5432)));
        assert_eq!(catalog_default("mysql"), Some(("mysqld", 3306)));
        assert_eq!(catalog_default("redis"), Some(("redis-server", 6379)));
        assert_eq!(catalog_default("mailpit"), Some(("mailpit", 1025)));
        assert_eq!(catalog_default("custom"), None);
    }

    fn full_state() -> State {
        let mut state = State { version: STATE_VERSION, ..Default::default() };
        state.parked_paths = vec!["/srv/projects".into(), "/srv/other".into()];
        state.links = vec![Link { path: "/srv/projects/web".into(), domain: "web.test".into() }];
        state.services = vec![ServiceDef {
            name: "redis".into(),
            command: "redis-server".into(),
            args: vec!["--port".into(), "6379".into()],
            port: Some(6379),
            workdir: Some("/srv/projects".into()),
            kind: Some("redis".into()),
            env: Vec::new(),
        }];
        state.runtime_pins = vec![
            RuntimePin {
                path: "/srv/projects/web".into(),
                runtime: "node".into(),
                version: Some("24.22.1".into()),
            },
            RuntimePin { path: "/srv/projects/api".into(), runtime: "php".into(), version: None },
        ];
        state.domains = vec![DomainCert {
            domain: "web.test".into(),
            cert_file: "web.test.crt".into(),
            key_file: "web.test.key".into(),
            created_at: 1_700_000_000,
            expires_at: 1_771_290_000,
            issuer: "Herd Local CA".into(),
        }];
        state
    }

    #[test]
    fn sqlite_roundtrip_all_entities_survive_reload() {
        let dir = tmp_dir("sqlite-roundtrip");
        let mut store = StateStore::load(&dir).unwrap();
        assert!(store.state.parked_paths.is_empty());
        // Loading an empty dir creates no file yet, same as the JSON
        // store: the database appears on the first save.
        assert!(!dir.join(STATE_FILE).exists());
        store.state = full_state();
        store.save().unwrap();
        assert!(dir.join(STATE_FILE).exists());
        assert!(!dir.join(LEGACY_STATE_FILE).exists());

        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(
            reloaded.state.parked_paths,
            vec!["/srv/projects".to_string(), "/srv/other".to_string()]
        );
        assert_eq!(reloaded.state.links.len(), 1);
        assert_eq!(reloaded.state.links[0].domain, "web.test");
        assert_eq!(reloaded.state.services.len(), 1);
        let service = &reloaded.state.services[0];
        assert_eq!(service.args, vec!["--port".to_string(), "6379".to_string()]);
        assert_eq!(service.port, Some(6379));
        assert_eq!(service.workdir.as_deref(), Some("/srv/projects"));
        assert_eq!(service.kind.as_deref(), Some("redis"));
        assert_eq!(reloaded.state.runtime_pins.len(), 2);
        assert_eq!(
            reloaded.runtime_pin("/srv/projects/web").unwrap().version.as_deref(),
            Some("24.22.1")
        );
        assert_eq!(reloaded.runtime_pin("/srv/projects/api").unwrap().version, None);
        assert_eq!(reloaded.state.domains.len(), 1);
        assert_eq!(reloaded.domain_cert("web.test").unwrap().issuer, "Herd Local CA");
        assert_eq!(reloaded.domain_cert("web.test").unwrap().expires_at, 1_771_290_000);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sqlite_insertion_order_survives_reload() {
        let dir = tmp_dir("sqlite-order");
        let mut store = StateStore::load(&dir).unwrap();
        // Deliberately non-sorted insertion order: a reload must
        // reproduce it, not sort it.
        store.link("/srv/zeta", "zeta.test".to_string()).unwrap();
        store.link("/srv/alpha", "alpha.test".to_string()).unwrap();
        store.link("/srv/mid", "mid.test".to_string()).unwrap();
        store
            .add_service(ServiceDef {
                name: "zsvc".into(),
                command: "zsvc".into(),
                args: vec![],
                port: None,
                workdir: None,
                kind: None,
                env: Vec::new(),
            })
            .unwrap();
        store
            .add_service(ServiceDef {
                name: "asvc".into(),
                command: "asvc".into(),
                args: vec![],
                port: None,
                workdir: None,
                kind: None,
                env: Vec::new(),
            })
            .unwrap();
        store.save().unwrap();

        let reloaded = StateStore::load(&dir).unwrap();
        let domains: Vec<&str> = reloaded.state.links.iter().map(|l| l.domain.as_str()).collect();
        assert_eq!(domains, vec!["zeta.test", "alpha.test", "mid.test"]);
        let names: Vec<&str> = reloaded.state.services.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["zsvc", "asvc"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sqlite_args_with_special_characters_roundtrip() {
        let dir = tmp_dir("sqlite-args");
        let mut store = StateStore::load(&dir).unwrap();
        store
            .add_service(ServiceDef {
                name: "weird".into(),
                command: "/bin/echo".into(),
                args: vec![
                    "hello world".into(),
                    "quote\"d".into(),
                    "uni\u{1F600}".into(),
                    "--flag=value".into(),
                ],
                port: None,
                workdir: None,
                kind: None,
                env: Vec::new(),
            })
            .unwrap();
        store.save().unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(
            reloaded.state.services[0].args,
            vec!["hello world", "quote\"d", "uni\u{1F600}", "--flag=value"]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sqlite_null_fields_survive_reload() {
        let dir = tmp_dir("sqlite-nulls");
        let mut store = StateStore::load(&dir).unwrap();
        store
            .add_service(ServiceDef {
                name: "plain".into(),
                command: "plain".into(),
                args: vec![],
                port: None,
                workdir: None,
                kind: None,
                env: Vec::new(),
            })
            .unwrap();
        store
            .set_runtime_pin(RuntimePin {
                path: "/srv/plain".into(),
                runtime: "node".into(),
                version: None,
            })
            .unwrap();
        store.save().unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        let service = &reloaded.state.services[0];
        assert_eq!(service.port, None);
        assert_eq!(service.workdir, None);
        assert_eq!(service.kind, None);
        assert_eq!(reloaded.runtime_pin("/srv/plain").unwrap().version, None);
        fs::remove_dir_all(dir).unwrap();
    }

    fn legacy_json_text() -> String {
        serde_json::to_string_pretty(&full_state()).unwrap()
    }

    #[test]
    fn migration_from_legacy_json_restores_state() {
        let dir = tmp_dir("sqlite-migrate");
        fs::write(dir.join(LEGACY_STATE_FILE), legacy_json_text()).unwrap();
        let store = StateStore::load(&dir).unwrap();
        assert_eq!(store.state.parked_paths.len(), 2);
        assert_eq!(store.state.links[0].domain, "web.test");
        assert_eq!(store.state.services[0].port, Some(6379));
        assert_eq!(store.domain_cert("web.test").unwrap().issuer, "Herd Local CA");
        // The marker appears, the JSON is untouched, the DB exists.
        assert!(dir.join(MIGRATED_MARKER).exists());
        assert!(dir.join(STATE_FILE).exists());
        assert_eq!(fs::read_to_string(dir.join(LEGACY_STATE_FILE)).unwrap(), legacy_json_text());

        // A later load uses the database and ignores the JSON, even
        // when the JSON changes afterwards.
        let mut changed = full_state();
        changed.parked_paths.push("/srv/changed".into());
        fs::write(dir.join(LEGACY_STATE_FILE), serde_json::to_string_pretty(&changed).unwrap())
            .unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.parked_paths.len(), 2);
        assert!(!reloaded.state.parked_paths.iter().any(|p| p == "/srv/changed"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn migration_from_schema_v3_adds_empty_env() {
        // Build a version-3 database by hand: services has no
        // env column. Load must migrate it to version 4, keep
        // the service, and give it empty env. A saved env must
        // then round-trip.
        let dir = tmp_dir("sqlite-migrate-v3");
        let db_path = dir.join(STATE_FILE);
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL); \
                 INSERT INTO meta VALUES ('schema_version', '3'); \
                 CREATE TABLE parked_paths(path TEXT PRIMARY KEY); \
                 CREATE TABLE links(path TEXT PRIMARY KEY, domain TEXT NOT NULL UNIQUE); \
                 CREATE TABLE services(name TEXT PRIMARY KEY, command TEXT NOT NULL, args TEXT NOT NULL, port INTEGER, workdir TEXT, kind TEXT); \
                 INSERT INTO services VALUES ('web', 'node', '[]', 3000, '/srv/web', 'node'); \
                 CREATE TABLE runtime_pins(path TEXT PRIMARY KEY, runtime TEXT NOT NULL, version TEXT); \
                 CREATE TABLE domains(domain TEXT PRIMARY KEY, cert_file TEXT NOT NULL, key_file TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, issuer TEXT NOT NULL); \
                 CREATE TABLE runtime_installs(runtime TEXT NOT NULL, version TEXT NOT NULL, path TEXT NOT NULL, source TEXT NOT NULL, installed_at INTEGER NOT NULL, PRIMARY KEY (runtime, version)); \
                 CREATE TABLE runtime_defaults(runtime TEXT PRIMARY KEY, version TEXT NOT NULL); \
                 CREATE TABLE db_services(name TEXT PRIMARY KEY, type TEXT NOT NULL, version TEXT NOT NULL, binary_dir TEXT NOT NULL, data_dir TEXT NOT NULL, port INTEGER NOT NULL, source TEXT NOT NULL, autostart INTEGER NOT NULL DEFAULT 0, installed_at INTEGER NOT NULL);",
            )
            .unwrap();
        }
        let mut store = StateStore::load(&dir).unwrap();
        assert_eq!(store.state.services.len(), 1);
        assert_eq!(store.state.services[0].env, Vec::<(String, String)>::new());
        {
            let conn = Connection::open(&db_path).unwrap();
            assert_eq!(stored_schema_version(&conn).unwrap().as_deref(), Some("4"));
        }
        store.state.services[0].env = vec![("PORT".to_string(), "3000".to_string())];
        store.save().unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.services[0].env, vec![("PORT".to_string(), "3000".to_string())]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn migration_from_corrupt_json_fails_loudly() {
        let dir = tmp_dir("sqlite-migrate-corrupt");
        fs::write(dir.join(LEGACY_STATE_FILE), "{not json").unwrap();
        assert!(StateStore::load(&dir).is_err());
        assert!(!dir.join(STATE_FILE).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn migration_from_unknown_json_version_fails() {
        let dir = tmp_dir("sqlite-migrate-version");
        let mut state = full_state();
        state.version = 99;
        fs::write(dir.join(LEGACY_STATE_FILE), serde_json::to_string_pretty(&state).unwrap())
            .unwrap();
        assert!(StateStore::load(&dir).is_err());
        assert!(!dir.join(STATE_FILE).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_db_fails_loudly() {
        let dir = tmp_dir("sqlite-corrupt");
        fs::write(dir.join(STATE_FILE), b"this is not a sqlite database").unwrap();
        assert!(StateStore::load(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unknown_schema_version_fails_loudly() {
        let dir = tmp_dir("sqlite-schema-version");
        let mut store = StateStore::load(&dir).unwrap();
        store.state = full_state();
        store.save().unwrap();
        let conn = rusqlite::Connection::open(dir.join(STATE_FILE)).unwrap();
        conn.execute("UPDATE meta SET value = '99' WHERE key = 'schema_version'", []).unwrap();
        drop(conn);
        let before = fs::read(dir.join(STATE_FILE)).unwrap();
        let err = StateStore::load(&dir).expect_err("load must reject an unknown schema version");
        // A corrupt schema is an internal state error (-32010),
        // not invalid params: the client sent a valid request.
        assert!(matches!(err, StateError::Db(_)), "unexpected error variant: {err}");
        // Validation runs only SELECTs: the rejected database is
        // left byte-identical, not modified before its version
        // was rejected.
        assert_eq!(fs::read(dir.join(STATE_FILE)).unwrap(), before);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn db_file_mode_is_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_dir("sqlite-mode");
        let mut store = StateStore::load(&dir).unwrap();
        store.state = full_state();
        store.save().unwrap();
        let mode = fs::metadata(dir.join(STATE_FILE)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn apply_rolls_back_when_db_save_fails() {
        let dir = tmp_dir("sqlite-apply-rollback");
        let mut store = StateStore::load(&dir).unwrap();
        store.park("/srv/projects").unwrap();
        store.save().unwrap();
        // Break the save the same way the TLS cert-state test does:
        // replace the database file with a directory, so opening a
        // connection fails. Keep the bytes to repair afterwards.
        let db_path = dir.join(STATE_FILE);
        let bytes = fs::read(&db_path).unwrap();
        fs::remove_file(&db_path).unwrap();
        fs::create_dir(&db_path).unwrap();
        assert!(store.apply(|s| s.park("/srv/other")).is_err());
        assert_eq!(store.state.parked_paths, vec!["/srv/projects".to_string()]);
        fs::remove_dir(&db_path).unwrap();
        fs::write(&db_path, bytes).unwrap();
        assert!(store.apply(|s| s.park("/srv/other")).is_ok());
        assert_eq!(store.state.parked_paths.len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    fn temp_files_left(dir: &Path) -> bool {
        fs::read_dir(dir)
            .map(|entries| {
                entries.flatten().any(|entry| {
                    entry.file_name().to_string_lossy().starts_with(&format!("{STATE_FILE}.tmp."))
                })
            })
            .unwrap_or(false)
    }

    #[test]
    fn load_refuses_remigrate_when_marker_exists_but_db_missing() {
        let dir = tmp_dir("sqlite-no-remigrate");
        fs::write(dir.join(LEGACY_STATE_FILE), legacy_json_text()).unwrap();
        fs::write(
            dir.join(MIGRATED_MARKER),
            "migrated from state.json by herd-daemon; schema version 1\n",
        )
        .unwrap();
        let err =
            StateStore::load(&dir).expect_err("load must refuse to re-migrate from stale JSON");
        assert!(err.to_string().contains("state.db"), "unexpected error: {err}");
        // The message must tell the operator to keep the JSON and
        // delete only the marker, never to delete the JSON itself:
        // deleting the JSON would destroy the very source the
        // recovery starts from.
        assert!(
            err.to_string().contains("keep state.json and delete only state.json.migrated"),
            "unexpected error: {err}"
        );
        // Nothing was created and the JSON is untouched.
        assert!(!dir.join(STATE_FILE).exists());
        assert_eq!(fs::read_to_string(dir.join(LEGACY_STATE_FILE)).unwrap(), legacy_json_text());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_refuses_start_when_marker_exists_but_json_is_gone() {
        // The marker is checked whenever the database is missing,
        // not only when the JSON is still there: an operator may
        // archive the JSON after migrating and lose the database
        // later, and that must still fail loudly, never start
        // empty over the loss.
        let dir = tmp_dir("sqlite-no-remigrate-nojson");
        fs::write(dir.join(LEGACY_STATE_FILE), legacy_json_text()).unwrap();
        let store = StateStore::load(&dir).unwrap();
        assert_eq!(store.state.parked_paths.len(), 2);
        drop(store);
        fs::remove_file(dir.join(LEGACY_STATE_FILE)).unwrap();
        fs::remove_file(dir.join(STATE_FILE)).unwrap();
        assert!(dir.join(MIGRATED_MARKER).exists());
        let err = StateStore::load(&dir)
            .expect_err("load must refuse to start empty when the marker proves a migration");
        assert!(err.to_string().contains("state.db"), "unexpected error: {err}");
        // With no JSON left there is nothing to recover from, so
        // the message must only name the backup restore.
        assert!(err.to_string().contains("Restore"), "unexpected error: {err}");
        assert!(
            err.to_string().contains("no state.json to recover from"),
            "unexpected error: {err}"
        );
        assert!(!dir.join(STATE_FILE).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_repairs_marker_when_db_exists_but_marker_lost() {
        // A crash between the migration rename and the marker
        // write (or a failed marker write the operator retried
        // past) leaves a good database with no marker. The next
        // load repairs the marker instead of leaving the rollback
        // guard missing for a later database loss.
        let dir = tmp_dir("sqlite-marker-repair");
        fs::write(dir.join(LEGACY_STATE_FILE), legacy_json_text()).unwrap();
        let store = StateStore::load(&dir).unwrap();
        assert_eq!(store.state.parked_paths.len(), 2);
        drop(store);
        fs::remove_file(dir.join(MIGRATED_MARKER)).unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.parked_paths.len(), 2);
        assert!(dir.join(MIGRATED_MARKER).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn migration_marker_write_failure_fails_loudly() {
        // A dangling symlink at the marker path makes the marker
        // write fail (fs::write follows it to a missing target)
        // while the marker check still sees "no marker", so the
        // migration runs and then must fail loudly instead of
        // returning success without a durable rollback guard.
        use std::os::unix::fs::symlink;
        let dir = tmp_dir("sqlite-marker-fail");
        fs::write(dir.join(LEGACY_STATE_FILE), legacy_json_text()).unwrap();
        symlink("/definitely/not/a/herd-target", dir.join(MIGRATED_MARKER)).unwrap();
        assert!(StateStore::load(&dir).is_err());
        // The migration itself did publish the database; only the
        // marker is missing, and the JSON is untouched.
        assert!(dir.join(STATE_FILE).exists());
        assert!(!dir.join(MIGRATED_MARKER).exists());
        assert_eq!(fs::read_to_string(dir.join(LEGACY_STATE_FILE)).unwrap(), legacy_json_text());
        // The next start loads the database that is already there
        // and repairs the marker.
        fs::remove_file(dir.join(MIGRATED_MARKER)).unwrap();
        let store = StateStore::load(&dir).unwrap();
        assert_eq!(store.state.parked_paths.len(), 2);
        assert!(dir.join(MIGRATED_MARKER).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn zero_byte_db_is_rejected_not_initialized() {
        // A zero-byte database file is corrupt (truncated, or a
        // first save killed mid-schema), never a fresh database to
        // initialize as empty.
        let dir = tmp_dir("sqlite-zero-byte");
        fs::write(dir.join(STATE_FILE), b"").unwrap();
        let err = StateStore::load(&dir).expect_err("load must reject a zero-byte database");
        // A corrupt schema is an internal state error (-32010),
        // not invalid params: the client sent a valid request.
        assert!(matches!(err, StateError::Db(_)), "unexpected error variant: {err}");
        assert_eq!(fs::read(dir.join(STATE_FILE)).unwrap().len(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn db_missing_a_table_is_rejected_not_repaired() {
        // A database that lost a table is corrupt: load must fail
        // loudly, not silently recreate the empty table and return
        // a state without those rows.
        let dir = tmp_dir("sqlite-missing-table");
        let mut store = StateStore::load(&dir).unwrap();
        store.state = full_state();
        store.save().unwrap();
        drop(store);
        let conn = rusqlite::Connection::open(dir.join(STATE_FILE)).unwrap();
        conn.execute("DROP TABLE services", []).unwrap();
        drop(conn);
        let err = StateStore::load(&dir).expect_err("load must reject a database missing a table");
        assert!(err.to_string().contains("services"), "unexpected error: {err}");
        // The rejection is an internal state error (-32010),
        // not invalid params: the database itself is corrupt.
        assert!(matches!(err, StateError::Db(_)), "unexpected error variant: {err}");
        // The table is still missing: load did not repair it.
        let conn = rusqlite::Connection::open(dir.join(STATE_FILE)).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'services'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        drop(conn);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_migration_leaves_no_db_and_retries_from_json() {
        let dir = tmp_dir("sqlite-migrate-fail");
        // Duplicate domain: the JSON parses fine (no validation on
        // read), but the migration insert violates the UNIQUE
        // constraint, so the save fails deterministically, after
        // the temporary database was created and before any rename.
        let mut broken = full_state();
        broken.links.push(Link { path: "/srv/projects/api".into(), domain: "web.test".into() });
        let broken_text = serde_json::to_string_pretty(&broken).unwrap();
        fs::write(dir.join(LEGACY_STATE_FILE), &broken_text).unwrap();
        assert!(StateStore::load(&dir).is_err());
        // No database was left behind, no marker, no temp file,
        // and the JSON is byte-identical, so the next load retries.
        assert!(!dir.join(STATE_FILE).exists());
        assert!(!dir.join(MIGRATED_MARKER).exists());
        assert!(!temp_files_left(&dir));
        assert_eq!(fs::read_to_string(dir.join(LEGACY_STATE_FILE)).unwrap(), broken_text);
        // Repair the JSON and the retry migrates cleanly.
        fs::write(dir.join(LEGACY_STATE_FILE), legacy_json_text()).unwrap();
        let store = StateStore::load(&dir).unwrap();
        assert_eq!(store.state.links[0].domain, "web.test");
        assert!(dir.join(STATE_FILE).exists());
        assert!(dir.join(MIGRATED_MARKER).exists());
        assert!(!temp_files_left(&dir));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_first_save_leaves_no_db_and_retries() {
        // A first save that fails (here: the temporary path is
        // blocked by a directory, so the temp database cannot be
        // created) must not leave a partial state.db behind: the
        // next save retries from scratch instead of hitting
        // validation on a half-initialized file.
        let dir = tmp_dir("sqlite-first-save-retry");
        let mut store = StateStore::load(&dir).unwrap();
        store.state = full_state();
        let temp_path = dir.join(format!("{STATE_FILE}.tmp.{}", std::process::id()));
        fs::create_dir(&temp_path).unwrap();
        assert!(store.save().is_err());
        assert!(!dir.join(STATE_FILE).exists());
        fs::remove_dir(&temp_path).unwrap();
        assert!(!temp_files_left(&dir));
        store.save().unwrap();
        assert!(dir.join(STATE_FILE).exists());
        assert!(!temp_files_left(&dir));
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.parked_paths, store.state.parked_paths);
        assert_eq!(reloaded.state.links.len(), store.state.links.len());
        assert_eq!(reloaded.state.services.len(), store.state.services.len());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_installs_upsert_remove_and_survive_reload() {
        let dir = tmp_dir("runtime-installs");
        let mut store = StateStore::load(&dir).unwrap();
        assert!(store.state.runtime_installs.is_empty());
        assert!(store.state.runtime_defaults.is_empty());
        store
            .set_runtime_install(RuntimeInstall {
                runtime: "node".into(),
                version: "22.23.5".into(),
                path: "/cfg/runtimes/node/22.23.5".into(),
                source: "node-archive".into(),
                installed_at: 1_700_000_000,
            })
            .unwrap();
        // Re-installing the same version replaces, it does not duplicate.
        store
            .set_runtime_install(RuntimeInstall {
                runtime: "node".into(),
                version: "22.23.5".into(),
                path: "/cfg/runtimes/node/22.23.5".into(),
                source: "node-archive".into(),
                installed_at: 1_700_000_001,
            })
            .unwrap();
        assert_eq!(store.state.runtime_installs.len(), 1);
        assert_eq!(store.state.runtime_installs[0].installed_at, 1_700_000_001);
        assert_eq!(store.runtime_install("node", "22.23.5").unwrap().source, "node-archive");
        assert!(store.runtime_install("node", "20.0.0").is_none());
        assert!(store.remove_runtime_install("node", "20.0.0").is_err());
        store.remove_runtime_install("node", "22.23.5").unwrap();
        assert!(store.state.runtime_installs.is_empty());
        assert!(
            store
                .set_runtime_install(RuntimeInstall {
                    runtime: "php".into(),
                    version: "8.3.37".into(),
                    path: "/cfg/runtimes/php/8.3.37".into(),
                    source: "php-zip".into(),
                    installed_at: 1_700_000_002,
                })
                .is_ok()
        );
        store.save().unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.runtime_installs.len(), 1);
        assert_eq!(reloaded.state.runtime_installs[0].runtime, "php");
        assert_eq!(reloaded.state.runtime_installs[0].version, "8.3.37");
        assert_eq!(reloaded.state.runtime_installs[0].source, "php-zip");
        assert_eq!(reloaded.state.runtime_installs[0].installed_at, 1_700_000_002);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_defaults_survive_reload() {
        let dir = tmp_dir("runtime-defaults");
        let mut store = StateStore::load(&dir).unwrap();
        store
            .state
            .runtime_defaults
            .push(RuntimeDefault { runtime: "php".into(), version: "8.4.0".into() });
        store.save().unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.runtime_default("php").unwrap().version, "8.4.0");
        assert!(reloaded.runtime_default("node").is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    /// A version-1 database (the PR #30 schema, built here by hand
    /// from the v1 DDL because current code never creates one) loads
    /// with its rows intact and is migrated to version 4 in place
    /// (via versions 2 and 3, in one load).
    #[test]
    fn schema_v1_database_migrates_to_v2_on_load() {
        let dir = tmp_dir("schema-v1-migration");
        let db_path = dir.join(STATE_FILE);
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL); \
                 CREATE TABLE parked_paths(path TEXT PRIMARY KEY); \
                 CREATE TABLE links(path TEXT PRIMARY KEY, domain TEXT NOT NULL UNIQUE); \
                 CREATE TABLE services(name TEXT PRIMARY KEY, command TEXT NOT NULL, args TEXT NOT NULL, port INTEGER, workdir TEXT, kind TEXT); \
                 CREATE TABLE runtime_pins(path TEXT PRIMARY KEY, runtime TEXT NOT NULL, version TEXT); \
                 CREATE TABLE domains(domain TEXT PRIMARY KEY, cert_file TEXT NOT NULL, key_file TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, issuer TEXT NOT NULL); \
                 INSERT INTO meta(key, value) VALUES ('schema_version', '1'); \
                 INSERT INTO runtime_pins(path, runtime, version) VALUES ('/srv/web', 'node', '22.0.0');",
            )
            .unwrap();
        }
        let mut store = StateStore::load(&dir).unwrap();
        // The v1 rows survive, the registries start empty.
        assert_eq!(store.state.runtime_pins.len(), 1);
        assert_eq!(store.runtime_pin("/srv/web").unwrap().runtime, "node");
        assert!(store.state.runtime_installs.is_empty());
        assert!(store.state.runtime_defaults.is_empty());
        assert!(store.state.db_services.is_empty());
        // The database on disk is version 3 now.
        let version: String = {
            let conn = Connection::open(&db_path).unwrap();
            conn.query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |row| {
                row.get(0)
            })
            .unwrap()
        };
        assert_eq!(version, "4");
        // A second load is a no-op migration, and new rows persist.
        store
            .set_runtime_install(RuntimeInstall {
                runtime: "node".into(),
                version: "22.23.5".into(),
                path: "/cfg/runtimes/node/22.23.5".into(),
                source: "node-archive".into(),
                installed_at: 1_700_000_000,
            })
            .unwrap();
        store
            .set_db_service(DbService {
                name: "postgres".into(),
                db_type: "postgres".into(),
                version: "17.12".into(),
                binary_dir: "/cfg/databases/bin/postgres/17.12".into(),
                data_dir: "/cfg/databases/data/postgres".into(),
                port: 5432,
                source: "postgres-archive".into(),
                autostart: false,
                installed_at: 1_700_000_000,
            })
            .unwrap();
        store.save().unwrap();
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.runtime_pins.len(), 1);
        assert_eq!(reloaded.state.runtime_installs.len(), 1);
        assert_eq!(reloaded.state.db_services.len(), 1);
        assert_eq!(reloaded.db_service("postgres").unwrap().port, 5432);
        assert!(!reloaded.db_service("postgres").unwrap().autostart);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A version-2 database (built here by hand from the v2 DDL)
    /// loads with its registry rows intact and is migrated to
    /// version 4 in place, gaining an empty `db_services` table.
    #[test]
    fn schema_v2_database_migrates_to_v3_on_load() {
        let dir = tmp_dir("schema-v2-migration");
        let db_path = dir.join(STATE_FILE);
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL); \
                 CREATE TABLE parked_paths(path TEXT PRIMARY KEY); \
                 CREATE TABLE links(path TEXT PRIMARY KEY, domain TEXT NOT NULL UNIQUE); \
                 CREATE TABLE services(name TEXT PRIMARY KEY, command TEXT NOT NULL, args TEXT NOT NULL, port INTEGER, workdir TEXT, kind TEXT); \
                 CREATE TABLE runtime_pins(path TEXT PRIMARY KEY, runtime TEXT NOT NULL, version TEXT); \
                 CREATE TABLE domains(domain TEXT PRIMARY KEY, cert_file TEXT NOT NULL, key_file TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, issuer TEXT NOT NULL); \
                 CREATE TABLE runtime_installs(runtime TEXT NOT NULL, version TEXT NOT NULL, path TEXT NOT NULL, source TEXT NOT NULL, installed_at INTEGER NOT NULL, PRIMARY KEY (runtime, version)); \
                 CREATE TABLE runtime_defaults(runtime TEXT PRIMARY KEY, version TEXT NOT NULL); \
                 INSERT INTO meta(key, value) VALUES ('schema_version', '2'); \
                 INSERT INTO runtime_installs(runtime, version, path, source, installed_at) VALUES ('node', '22.23.5', '/cfg/runtimes/node/22.23.5', 'node-archive', 1700000000); \
                 INSERT INTO runtime_defaults(runtime, version) VALUES ('node', '22');",
            )
            .unwrap();
        }
        let store = StateStore::load(&dir).unwrap();
        assert_eq!(store.state.runtime_installs.len(), 1);
        assert_eq!(store.state.runtime_defaults.len(), 1);
        assert!(store.state.db_services.is_empty());
        let version: String = {
            let conn = Connection::open(&db_path).unwrap();
            conn.query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |row| {
                row.get(0)
            })
            .unwrap()
        };
        assert_eq!(version, "4");
        // A second load is a no-op migration.
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.runtime_installs.len(), 1);
        assert!(reloaded.state.db_services.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn save_rejects_domain_timestamp_above_i64_max() {
        let dir = tmp_dir("sqlite-timestamp-range");
        let mut store = StateStore::load(&dir).unwrap();
        store.state = full_state();
        store.state.domains[0].created_at = u64::MAX;
        assert!(store.save().is_err());
        store.state.domains[0].created_at = 1_700_000_000;
        store.state.domains[0].expires_at = u64::MAX;
        assert!(store.save().is_err());
        store.state.domains[0].expires_at = 1_800_000_000;
        assert!(store.save().is_ok());
        let reloaded = StateStore::load(&dir).unwrap();
        assert_eq!(reloaded.state.domains[0].created_at, 1_700_000_000);
        assert_eq!(reloaded.state.domains[0].expires_at, 1_800_000_000);
        fs::remove_dir_all(dir).unwrap();
    }
}

use anyhow::{Context, Result};
use certs::{
    CA_ISSUER, StashedLeaf, certs_dir, create_leaf, leaf_crt_file_name, leaf_exists,
    leaf_key_file_name, remove_leaf, stash_leaf,
};
#[cfg(test)]
use certs::{leaf_crt_path, leaf_key_path};
use db::{
    DB_READY_TIMEOUT, DbInstallAction, DbInstalled, autostart_services, connection_info, db_backup,
    db_create, db_drop, db_ensure_admin_user, db_ready, db_restore, db_service_def, db_tools_dir,
    default_port, install_mysql_archive, install_plan as db_install_plan, install_postgres_archive,
    install_postgres_system, install_redis_system, pinned_version, wait_ready,
};
use directories::ProjectDirs;
use dns::DnsHandle;
use dumps::DumpsState;
use herd_core::{ProjectCandidate, detect_project, scan_projects};
use herd_protocol::{PROTOCOL_VERSION, Request, Response};
use install::{
    InstallUrls, Installed, RustlsHttpClient, clear_pending_install, ensure_composer_phar,
    install_node, install_php_system, install_php_windows, reconcile_pending_installs,
};
use mail::{
    MAILPIT_SERVICE_NAME, MAILPIT_SMTP_PORT, MAILPIT_UI_PORT, MailpitApiError, MailpitClient,
};
use proxy::ProxyHandle;
use runtimes::{
    InstallAction, InstallEnv, ResolveError, RuntimeInfo, SOURCE_SYSTEM_MANAGER,
    bin_dir_for_install, binary_path_for_install, detect_runtimes, detect_runtimes_in,
    detect_runtimes_in_each, find_program, herd_bin_dirs, herd_search_dirs, install_plan,
    known_runtime, known_runtime_names, path_dirs, query_toolchain_version,
    report_installed_version, resolve_installed_version, resolve_runtime_for_project,
    runtimes_root,
};
use serde_json::{Value, json};
use share::ShareRecord;
#[cfg(test)]
use state::Link;
use state::{
    DbService, DomainCert, MAX_SERVICE_NAME_LEN, RuntimeDefault, RuntimeInstall, RuntimePin,
    ServiceDef, State, StateError, StateStore, auto_domain, catalog_default, normalize_domain,
    validate_service_name,
};
use std::{
    collections::HashMap,
    fs, io,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use supervisor::Supervisor;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Mutex, RwLock},
};
use tracing::{info, warn};

pub mod certs;
pub mod db;
pub mod db_admin;
pub mod dns;
pub mod dumps;
pub mod env;
pub mod gpg;
pub mod install;
pub mod mail;
pub mod managed_http;
pub mod mongo;
pub mod proxy;
pub mod reverb;
pub mod runtimes;
pub mod search;
pub mod share;
pub mod state;
pub mod storage;
pub mod supervisor;
pub mod tls;
pub mod trust;

pub const DEFAULT_PORT: u16 = 47831;

/// Depth of the parked-folder scan behind `known_projects` /
/// `known_domains`: projects at or directly inside a parked root,
/// plus up to two more levels of nesting (only direct children get
/// an auto-domain). The `projects.scan` RPC has its own user-facing
/// default and does not use this constant.
pub(crate) const KNOWN_SCAN_DEPTH: usize = 3;

/// Config directory. `HERD_CONFIG_DIR` overrides the OS directory; it is
/// a test/dev escape hatch (the integration test points it at a temp dir)
/// and is not part of the normal user flow.
pub fn config_dir() -> Result<PathBuf> {
    if let Ok(dir) = std::env::var("HERD_CONFIG_DIR") {
        let path = PathBuf::from(dir);
        fs::create_dir_all(&path)?;
        return Ok(path);
    }
    let dirs = ProjectDirs::from("id", "Meow Labs", "Universal Herd")
        .context("cannot resolve OS config directory")?;
    let path = dirs.config_dir().to_path_buf();
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn load_or_create_token() -> Result<String> {
    let path = config_dir()?.join("daemon.token");
    if path.exists() {
        return Ok(fs::read_to_string(path)?.trim().to_string());
    }
    let token = uuid::Uuid::new_v4().to_string();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    use std::io::Write;
    file.write_all(token.as_bytes())?;
    Ok(token)
}

/// Shared daemon state: the persistent JSON store plus the in-memory
/// service supervisor. One instance is shared by all client connections.
pub struct DaemonState {
    store: RwLock<StateStore>,
    supervisor: Mutex<Supervisor>,
    /// The config directory (state.db, daemon.token, certs/, logs/).
    config_dir: PathBuf,
    /// The config-dir lock file (`daemon.lock`), held exclusively
    /// for the daemon's lifetime. Never read; its only job is to
    /// be open and locked, so the OS releases it when this daemon
    /// exits or crashes and a second daemon fails to start instead
    /// of racing this one's migration. See
    /// `state::acquire_daemon_lock`.
    _daemon_lock: fs::File,
    /// Serializes certificate creation (G3): `create_leaf` and
    /// `ensure_ca` share fixed temp paths, so two concurrent
    /// `domains.secure` calls could overwrite each other's key/CSR.
    /// Held across the whole blocking certificate call, and by
    /// `domains.unsecure` while it deletes the leaf files.
    certs: Mutex<()>,
    /// Serializes CA trust install/uninstall: the two handlers
    /// shell out to the OS trust store (copy/remove the anchor,
    /// then refresh the bundle), and an uninstall interleaved
    /// between an install's copy and its refresh would report
    /// `installed: true` for a bundle that does not contain the
    /// CA. Held across the whole blocking call, refresh included.
    /// Trust handlers also take `certs` first (lock order
    /// certs, then trust, C-10): `domains.secure` writes
    /// `ca.crt` non-atomically under `certs` while generating
    /// the CA, and a concurrent trust install reading that
    /// file under `trust` alone could copy a half-written CA
    /// into the system store. The two locks never overlap in
    /// the other direction, so this order cannot deadlock.
    trust: Mutex<()>,
    /// Serializes runtime operations (PR-A): `projects.set_runtime`
    /// and `runtimes.uninstall` both take this lock and hold it
    /// through the whole handler, so a pin cannot commit after
    /// the uninstall check but before the removal. `runtimes.use`
    /// (PR-B) takes it too, so a default cannot be set for a
    /// version an uninstall is removing. Lock order:
    /// this lock before any store lock, never the reverse, and
    /// no other handler takes it. Holding it across the
    /// `spawn_blocking` removal is safe: the blocking closure
    /// takes no locks, so there is no circular wait (the same
    /// shape as `certs` held across the blocking certificate
    /// call in `domains.secure`).
    runtimes: Mutex<()>,
    /// Serializes database lifecycle operations: `db.install`,
    /// `db.uninstall`, and the five client handlers (`db.create`,
    /// `db.drop`, `db.connection`, `db.backup`, `db.restore`) all
    /// take this lock and hold it through the whole handler, so a
    /// client call cannot use a service an uninstall is removing.
    /// They used to share the `runtimes` lock, which made a long
    /// database download or dump block project runtime commands
    /// that need the same guard (F7). Lock order: this lock
    /// before any store lock, never the reverse, and no handler
    /// takes both this lock and `runtimes`. Holding it across the
    /// `spawn_blocking` install and removal is safe: the blocking
    /// closures take no locks, so there is no circular wait.
    db: Mutex<()>,
    /// Serializes `.env` wiring (R7-C1): `db.wire_env` takes
    /// this lock after the hook and holds it through the
    /// revalidation scan and the side effects (database create
    /// and the `.env` write), while the four `projects.{park,unpark,
    /// link,unlink}` handlers take it before `store.write()`.
    /// That makes the two sides mutually exclusive, so no
    /// registration change can slip between the revalidation
    /// and the effects, without holding the store read guard
    /// across the subprocess and the write (which would stall
    /// every new store reader behind a queued writer). Lock
    /// order: `db` (taken by the wire handler first), then
    /// this lock, then the store lock; the mutators take this
    /// lock before the store write and never take `db`. No
    /// handler takes this lock twice, and no store reader
    /// takes it, so this order cannot deadlock.
    wire: Mutex<()>,
    /// Serializes mail lifecycle operations: `mail.install`,
    /// `mail.uninstall`, `mail.start`, and `mail.stop` all take
    /// this lock and hold it through the whole handler, so an
    /// uninstall cannot remove the service definition while a
    /// start is registering it. Lock order: this lock before
    /// any store or supervisor lock, never the reverse, and no
    /// handler holds this lock together with `db`. `mail.wire_env`
    /// does NOT take it: it uses the `wire` lock like
    /// `db.wire_env`, because wiring is config, not lifecycle.
    mail: Mutex<()>,
    /// Serializes search and storage lifecycle operations,
    /// same shape and lock order as `mail`. One lock for
    /// both: they never need to run lifecycle work at the
    /// same time, and one lock cannot deadlock with itself.
    /// `search.wire_env` and `storage.wire_env` do not take
    /// it; they use the `wire` lock like `mail.wire_env`.
    managed: Mutex<()>,
    /// Serializes share lifecycle operations: `share.start` and
    /// `share.stop` both take this lock and hold it through the
    /// whole handler, so a stop cannot remove the service
    /// definition while a start is registering it. Lock order:
    /// this lock before any store, `shares`, or supervisor lock,
    /// never the reverse, and no handler holds this lock
    /// together with `db` or `mail`.
    share: Mutex<()>,
    /// Live shares, keyed by site: the public URL of each
    /// running tunnel, in daemon memory only (Q10). A restart
    /// empties it; no share state is ever written to `state.db`.
    /// Read briefly by `share.list`/`share.url` (which do NOT
    /// take the `share` lock); written by `share.start`/`share.stop`
    /// under that lock. Whenever the map and the supervisor are
    /// locked together, the order is map first, supervisor second.
    shares: Mutex<HashMap<String, ShareRecord>>,
    /// In-memory dump store (v0.4.0, Dumps): ring buffer,
    /// capture set, and dump-server flag (design Q15). Never
    /// persisted to `state.db`; a restart empties it. Lock
    /// order: this lock before any store or supervisor lock,
    /// never the reverse, like `share`.
    dumps: Mutex<DumpsState>,
    /// Database names whose `herd_admin` user this daemon
    /// session has created or reset (protocol 1.20). Memory
    /// only: after a restart the user still exists in the
    /// database, but status reports not-ready until the next
    /// `db.admin_install` or `db.admin_start` re-ensures it.
    db_admin_ready: Mutex<std::collections::HashSet<String>>,
    /// The running HTTP proxy (PR-1), if `proxy.start` was called.
    /// Only the proxy handlers touch this slot; the HTTP request
    /// handler never locks it, so it cannot deadlock against the
    /// store/supervisor locks.
    proxy: Mutex<Option<ProxyHandle>>,
    /// The running DNS server (PR-2), if `dns.start` was called.
    /// Same ownership rule as the proxy slot.
    dns: Mutex<Option<DnsHandle>>,
}

impl DaemonState {
    pub fn load(dir: &std::path::Path) -> Result<Arc<Self>, StateError> {
        // The lock comes first, before any existence check inside
        // the store load: two daemons starting in the same config
        // dir must serialize here, not after one of them has
        // already migrated. The guard is stored in the struct, so
        // it lives as long as the daemon; on any error below it
        // drops and the lock is released.
        fs::create_dir_all(dir).map_err(StateError::Io)?;
        let daemon_lock = state::acquire_daemon_lock(dir)?;
        let mut store = StateStore::load(dir)?;
        // Finding #25 (PR-B): adopt orphaned archive installs
        // (a crash between the rename and the registry row) and
        // drop stale markers. Best-effort: a failed reconcile
        // leaves the marker for the next startup and never fails
        // daemon startup.
        reconcile_pending_installs(dir, &mut store);
        // Share (v0.4.0, Q10): a tunnel is runtime-only, so a
        // `share-*` definition without a live process is a
        // leftover from a previous session. Drop it at boot, so
        // `services.start` cannot resurrect a tunnel whose URL
        // died with the old daemon. Best-effort like the
        // reconcile above.
        share::reconcile_stale_share_defs(&mut store);
        let supervisor = Supervisor::new(dir.join("logs")).map_err(StateError::Io)?;
        Ok(Arc::new(Self {
            store: RwLock::new(store),
            supervisor: Mutex::new(supervisor),
            config_dir: dir.to_path_buf(),
            _daemon_lock: daemon_lock,
            certs: Mutex::new(()),
            trust: Mutex::new(()),
            runtimes: Mutex::new(()),
            db: Mutex::new(()),
            wire: Mutex::new(()),
            mail: Mutex::new(()),
            managed: Mutex::new(()),
            share: Mutex::new(()),
            shares: Mutex::new(HashMap::new()),
            dumps: Mutex::new(DumpsState::default()),
            db_admin_ready: Mutex::new(std::collections::HashSet::new()),
            proxy: Mutex::new(None),
            dns: Mutex::new(None),
        }))
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// The in-memory dump store (ring buffer + capture set +
    /// server flag). The `dumps` module locks it; handlers lock
    /// it briefly for capture/list/clear/status.
    pub(crate) fn dumps_state(&self) -> &Mutex<DumpsState> {
        &self.dumps
    }

    /// Known projects as (path, domain) pairs, for dump
    /// attribution (`dumps::attribute_site`). Read under the
    /// store lock, then the lock is dropped before any
    /// filesystem work in the caller.
    pub(crate) async fn known_project_paths(&self) -> Vec<(PathBuf, Option<String>)> {
        let store = self.store.read().await;
        known_projects(&store, KNOWN_SCAN_DEPTH)
            .into_iter()
            .map(|(project, domain, _)| (project.path, domain))
            .collect()
    }
}

pub async fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("herd_daemon=info".parse()?),
        )
        .init();
    let token = load_or_create_token()?;
    let dir = config_dir()?;
    let state = DaemonState::load(&dir)
        .map_err(|error| anyhow::anyhow!("cannot load daemon state: {error}"))?;
    let listener = TcpListener::bind(("127.0.0.1", DEFAULT_PORT)).await.with_context(|| {
        format!("cannot bind localhost:{DEFAULT_PORT}; is another Herd daemon running?")
    })?;
    // Managed databases v1: start the services the operator opted
    // into autostart. Best-effort and in the background: a failed
    // autostart is logged, never a failed boot. Spawned only after
    // the bind succeeds, so a bind failure cannot leave autostarted
    // databases running without a supervisor.
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move { start_autostart_db_services(&state).await });
    }
    // Mail (v0.4.0, Q1 ON): autostart is the install itself —
    // there is no autostart flag in v0.4.0, so an installed
    // Mailpit starts with the daemon. Best-effort like the
    // database autostart: a failed start is logged, never a
    // failed boot.
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move { start_autostart_mail(&state).await });
    }
    // Search and storage (protocol 1.19): installed services
    // start with the daemon, same rule as Mail. Secrets are
    // injected into the child env here, never stored.
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move { start_autostart_managed(&state).await });
    }
    // Dumps (v0.4.0, Q12): the dump server listens on
    // 127.0.0.1:9912 from boot, so a capture started before any
    // `dumps.*` call already has somewhere to send to.
    // Best-effort like the autostarts above: a bind failure
    // (another daemon holds 9912) is recorded on the dumps
    // state and reported by `dumps.status`, never a failed boot.
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move { dumps::ensure_dump_server(&state).await });
    }
    info!(port = DEFAULT_PORT, "Universal Herd daemon started");
    serve(listener, state, token).await
}

/// Accept loop, split out of `run` so tests can serve on a port 0
/// listener with a temp config dir.
pub async fn serve(listener: TcpListener, state: Arc<DaemonState>, token: String) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let token = token.clone();
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(error) = handle_client(stream, token, state).await {
                warn!(%error, "client connection ended with error");
            }
        });
    }
}

async fn handle_client(stream: TcpStream, token: String, state: Arc<DaemonState>) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    while reader.read_line(&mut line).await? > 0 {
        let response = match serde_json::from_str::<Request>(&line) {
            Ok(request) if request.token.as_deref() == Some(token.as_str()) => {
                dispatch(request, Arc::clone(&state)).await
            }
            Ok(request) => Response::error(request.id, -32001, "unauthorized"),
            Err(error) => {
                Response::error(serde_json::Value::Null, -32700, format!("parse error: {error}"))
            }
        };
        let mut encoded = serde_json::to_vec(&response)?;
        encoded.push(b'\n');
        write.write_all(&encoded).await?;
        line.clear();
    }
    Ok(())
}

fn invalid_params(id: Value, message: impl Into<String>) -> Response {
    Response::error(id, -32602, message)
}

fn internal_error(id: Value, message: impl Into<String>) -> Response {
    Response::error(id, -32010, message)
}

/// Map a resolution failure to its JSON-RPC code: a caller error
/// is -32602, broken daemon state is -32010.
fn resolve_error(id: Value, error: ResolveError) -> Response {
    match error {
        ResolveError::Invalid(message) => invalid_params(id, message),
        ResolveError::Internal(message) => internal_error(id, message),
    }
}

/// Map a state error to its JSON-RPC code: bad input is -32602, IO and
/// anything else is -32010.
fn state_error(id: Value, error: StateError) -> Response {
    match error {
        StateError::Invalid(message) => invalid_params(id, message),
        StateError::Io(error) => internal_error(id, format!("state error: {error}")),
        StateError::Db(message) => internal_error(id, format!("state error: {message}")),
    }
}

fn required_str<'a>(request: &'a Request, field: &str) -> Result<&'a str, Response> {
    request
        .params
        .get(field)
        .and_then(|v| v.as_str())
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| invalid_params(request.id.clone(), format!("params.{field} is required")))
}

/// An optional `version` param: missing and explicit null both
/// mean "no version pinned", but a present non-string value
/// (e.g. `"version": 185`) is a type error, not an omission:
/// silently treating it as omitted would pin no version in
/// `projects.set_runtime` or install the default toolchain in
/// `runtimes.install` when the caller asked for something else.
fn optional_version_param(request: &Request) -> Result<Option<String>, Response> {
    match request.params.get("version") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(version)) => Ok(Some(version.clone())),
        Some(_) => Err(invalid_params(request.id.clone(), "params.version must be a string")),
    }
}

/// Detect runtimes with Herd installs prepended, so a freshly
/// installed version is visible to `runtimes.list` and to the
/// `set_runtime` check right away (see `herd_search_dirs`).
async fn detect_runtimes_herd_aware(state: &DaemonState) -> Vec<RuntimeInfo> {
    let installs = state.store.read().await.state.runtime_installs.clone();
    tokio::task::spawn_blocking(move || detect_runtimes_in(&herd_search_dirs(&installs)))
        .await
        .unwrap_or_default()
}

/// Detect runtimes from PATH only, without Herd installs
/// prepended. Used by `runtimes.which` and `runtimes.use`, so the
/// system step of §4.4 sees the real system versions instead of a
/// Herd install shadowing them.
async fn detect_runtimes_path_only() -> Vec<RuntimeInfo> {
    tokio::task::spawn_blocking(detect_runtimes).await.unwrap_or_default()
}

/// Detect companion binaries in registered Herd bin dirs only,
/// without PATH: npm inside a Herd Node archive has no registry
/// row of its own, so it is invisible to PATH-only detection.
/// Used by `runtimes.which` and `runtimes.use` alongside the
/// PATH-only list, so an explicit pin or default naming a
/// companion binary resolves even when that binary is absent
/// from PATH. The system step (§4.4 step 4) still uses the
/// PATH-only list alone.
async fn detect_runtimes_companions(state: &DaemonState) -> Vec<RuntimeInfo> {
    let installs = state.store.read().await.state.runtime_installs.clone();
    // Each bin dir separately: `detect_runtimes_in` keeps only the
    // first binary per name across all dirs, so an npm in an older
    // Node archive would never appear next to the npm in the
    // newest one.
    tokio::task::spawn_blocking(move || detect_runtimes_in_each(&herd_bin_dirs(&installs)))
        .await
        .unwrap_or_default()
}

/// The pin for a path, decided by the nearest known project
/// on the path (PR #36 G4a). `known_paths` is the list of
/// project directories from `known_projects_in` (parked
/// marker-bearing dirs plus linked projects, the same "known"
/// that `projects.set_runtime` and `projects.serve` enforce):
/// the walk stops at the first ancestor that is a known project
/// and returns that project's exact pin (or `None` when it has
/// none). A subdirectory of a project inherits that project's
/// pin; a nested known project is independent, so it never
/// inherits its parent's pin; a pin whose path is not a known
/// project (unlinked after pinning) is ignored. When no known
/// project is on the path there is no pin, and resolution falls
/// through to the default and the system version. This single
/// function serves both `runtimes.which` and `projects.serve`,
/// so the two can never diverge again (the old
/// `pin_for_path_or_ancestor` walked past a nested project to
/// the parent's pin, while serve used the exact pin only).
fn pin_for_nearest_project(
    pins: &[RuntimePin],
    known_paths: &[PathBuf],
    path: &Path,
) -> Option<RuntimePin> {
    let mut current = Some(path);
    while let Some(dir) = current {
        if known_paths.iter().any(|known| same_project(known, dir)) {
            return pins.iter().find(|pin| same_project(Path::new(&pin.path), dir)).cloned();
        }
        current = dir.parent();
    }
    None
}

/// If a pin or default for a runtime other than `install.runtime`
/// would stop resolving when `install` is removed, return a message
/// saying so. A companion binary (npm inside a Herd Node archive)
/// has no registry row of its own, so the same-runtime pin/default
/// guard in `runtimes.uninstall` cannot see the dependency; removing
/// the directory would break the pin or default the way removing a
/// pinned version would. A pin/default that still resolves without
/// this install (the same companion version in another archive, or
/// on PATH) does not block, and one that is already broken does not
/// block either: removing the directory makes neither worse.
fn companion_dependency_blocks_removal(
    installs: &[RuntimeInstall],
    defaults: &[RuntimeDefault],
    pins: &[RuntimePin],
    detected: &[RuntimeInfo],
    companions: &[RuntimeInfo],
    install: &RuntimeInstall,
) -> Option<String> {
    let bin_dir = bin_dir_for_install(&install.source, &install.runtime, Path::new(&install.path));
    // An entry pointing into the directory being removed does not
    // survive the removal, in either list: the simulated resolution
    // below must not count it, or a bin dir that is on PATH would
    // make the guard pass while the binary it points at is deleted.
    let outside_removed_dir = |info: &RuntimeInfo| {
        info.path
            .as_deref()
            .map(|path| Path::new(path).parent() != Some(bin_dir.as_path()))
            .unwrap_or(true)
    };
    // Resolution without this install: its row is gone, and so are
    // the companion and PATH entries from its bin dir.
    let installs_left: Vec<RuntimeInstall> = installs
        .iter()
        .filter(|row| !(row.runtime == install.runtime && row.version == install.version))
        .cloned()
        .collect();
    let companions_left: Vec<RuntimeInfo> =
        companions.iter().filter(|info| outside_removed_dir(info)).cloned().collect();
    let detected_left: Vec<RuntimeInfo> =
        detected.iter().filter(|info| outside_removed_dir(info)).cloned().collect();
    for pin in pins.iter().filter(|pin| pin.runtime != install.runtime) {
        let current = resolve_runtime_for_project(
            installs,
            defaults,
            Some(pin),
            detected,
            companions,
            &pin.runtime,
        );
        if let Ok(current) = current
            && current.binary.parent() == Some(bin_dir.as_path())
            && resolve_runtime_for_project(
                &installs_left,
                defaults,
                Some(pin),
                &detected_left,
                &companions_left,
                &pin.runtime,
            )
            .is_err()
        {
            return Some(format!(
                "version {} of {} is needed by the pin for project {} ({}), which resolves to a companion binary in this install's directory; clear the pin with `projects.clear_runtime` first",
                install.version, install.runtime, pin.path, pin.runtime
            ));
        }
    }
    for default in defaults.iter().filter(|default| default.runtime != install.runtime) {
        let current = resolve_runtime_for_project(
            installs,
            defaults,
            None,
            detected,
            companions,
            &default.runtime,
        );
        if let Ok(current) = current
            && current.binary.parent() == Some(bin_dir.as_path())
            && resolve_runtime_for_project(
                &installs_left,
                defaults,
                None,
                &detected_left,
                &companions_left,
                &default.runtime,
            )
            .is_err()
        {
            return Some(format!(
                "version {} of {} is needed by the global default for {} ({}); clear the default with `runtimes.use` first",
                install.version, install.runtime, default.runtime, default.version
            ));
        }
    }
    None
}

/// Record a finished install in the registry. On a registry-save
/// failure the installed directory is removed again, so the row
/// and the files never disagree: a caller told the install failed
/// can retry, instead of hitting "already installed" for files
/// that are not recorded anywhere. The removal is skipped for a
/// system-manager install: its row points at the parent dir of
/// the manager's `php` binary (a shared bin dir like /usr/bin),
/// and deleting that would remove files the daemon did not
/// install. A failed removal is reported, not discarded: the
/// error names the path that is still there and what to do with
/// it before retrying. Two concurrent installs for the same
/// version cannot leave a row pointing at deleted files: the
/// store write lock is held from the row save through the
/// removal below, so a second install cannot save its row while
/// this cleanup runs, and a row is only saved while its
/// directory still exists (checked below, under the same lock).
async fn record_installed(
    state: &DaemonState,
    installed: install::Installed,
) -> Result<install::Installed, String> {
    let row = RuntimeInstall {
        runtime: installed.runtime.clone(),
        version: installed.version.clone(),
        path: installed.path.to_string_lossy().into_owned(),
        source: installed.source.to_string(),
        installed_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
    };
    let mut store = state.store.write().await;
    // A concurrent install for the same version may be cleaning
    // up this directory after its own registry-save failure:
    // refuse to record a row whose files are gone, instead of
    // leaving a registry row that points at nothing. Checked
    // under the store lock, so it cannot race with the cleanup
    // below, which holds the same lock while it removes the
    // directory.
    if !installed.path.exists() {
        return Err(format!(
            "installed {} {} but its directory {} is no longer there; retry `runtimes.install`",
            installed.runtime,
            installed.version,
            installed.path.display()
        ));
    }
    if let Err(error) = store.apply(|s| s.set_runtime_install(row)) {
        let dir = installed.path.clone();
        let dir_display = dir.display().to_string();
        // A retry of an already-registered version (finding #25
        // adoption with a leftover marker) must not delete the
        // registered files when the save fails: the row is still
        // there, so the directory belongs to a recorded install.
        // `apply` rolled the in-memory state back, so the row
        // below is the pre-existing one.
        let already_registered =
            store.runtime_install(&installed.runtime, &installed.version).is_some();
        // No `drop(store)` here: the lock is held across the
        // removal below, so the check above and the removal are
        // one critical section. A concurrent install for the
        // same version cannot save its row in between (its
        // `record_installed` blocks on this lock), and when it
        // runs afterwards the directory check above refuses a
        // row for the removed files.
        if installed.source == SOURCE_SYSTEM_MANAGER {
            return Err(format!(
                "installed {} {} but could not record it in the registry: {error}; the package-manager files were kept at {dir_display} (remove them by hand, or leave them: the install is not recorded, so a retry reinstalls them)",
                installed.runtime, installed.version
            ));
        }
        if already_registered {
            return Err(format!(
                "installed {} {} but could not record it in the registry: {error}; the existing install at {dir_display} was kept because it is already registered",
                installed.runtime, installed.version
            ));
        }
        // Round 2 PR #35: a directory adopted without a pending
        // marker (F13: a PHP install from before markers existed)
        // is pre-existing user files, not something this attempt
        // created. A marker means herd's own install flow owns
        // the directory — a fresh install writes it before the
        // rename, a #25 adoption requires it — and only then is
        // removal the right cleanup on a failed save. Without a
        // marker, keep the directory; the retry re-adopts it.
        // Round 3 PR #35: the signal is the marker FILE's
        // existence, not whether it parses. Herd is the only
        // writer and it writes atomically (temp + rename), so an
        // existing file proves herd ownership even if the content
        // was damaged afterwards; with parseability as the
        // signal, a damaged marker would make every retry return
        // "kept" and the install could never complete.
        if !install::pending_marker_exists(
            state.config_dir(),
            &installed.runtime,
            &installed.version,
        ) {
            return Err(format!(
                "installed {} {} but could not record it in the registry: {error}; the existing install at {dir_display} was kept because it predates herd's install markers (no pending marker); retry `runtimes.install` to adopt it again",
                installed.runtime, installed.version
            ));
        }
        let removal = tokio::task::spawn_blocking(move || fs::remove_dir_all(&dir)).await;
        // The directory is gone (or the removal failed); the
        // lock can go before the marker cleanup below, which
        // only touches a file next to the removed directory.
        drop(store);
        match removal {
            Ok(Ok(())) => {
                // The directory is gone, so nothing is left to
                // adopt: drop the pending marker too.
                clear_pending_install(state.config_dir(), &installed.runtime, &installed.version);
            }
            Ok(Err(io_error)) => {
                return Err(format!(
                    "installed {} {} but could not record it in the registry: {error}; the install directory {dir_display} could not be removed ({io_error}); remove it by hand before retrying `runtimes.install`, or the retry reports \"already installed\"",
                    installed.runtime, installed.version
                ));
            }
            Err(join_error) => {
                return Err(format!(
                    "installed {} {} but could not record it in the registry: {error}; the install directory {dir_display} could not be removed (the cleanup task failed: {join_error}); remove it by hand before retrying `runtimes.install`, or the retry reports \"already installed\"",
                    installed.runtime, installed.version
                ));
            }
        }
        return Err(format!(
            "installed {} {} but could not record it in the registry: {error}; the install directory was removed, retry `runtimes.install`",
            installed.runtime, installed.version
        ));
    }
    // The row is durable: the pending marker's job is done.
    clear_pending_install(state.config_dir(), &installed.runtime, &installed.version);
    Ok(installed)
}

fn canonical_dir(request: &Request, field: &str) -> Result<PathBuf, Response> {
    let raw = required_str(request, field)?;
    let path = fs::canonicalize(raw).map_err(|_| {
        invalid_params(request.id.clone(), format!("params.{field} does not exist: {raw}"))
    })?;
    if !path.is_dir() {
        return Err(invalid_params(
            request.id.clone(),
            format!("params.{field} is not a directory: {}", path.display()),
        ));
    }
    Ok(path)
}

/// Lexically absolutize and normalize a path without touching the
/// filesystem: `.` segments are dropped, `..` pops the previous
/// segment. Used for comparing stored paths whose spelling may
/// differ (`/srv/web/.` vs `/srv/web`); see `stored_dir` and the
/// proxy route computation.
pub fn lexical_normalize(raw: &Path) -> PathBuf {
    let absolute = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(raw)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// True when two paths name the same project directory: lexical
/// normalization first (covers spelling differences like
/// `/srv/web/.` vs `/srv/web` without touching the filesystem),
/// then canonical identity via `stored_dir` (covers symlinks: a
/// parked project discovered as `/park/app` and the same project
/// linked or stored as its canonical `/srv/app`). Used by `enrich`
/// and the proxy route computation, so a symlinked project is never
/// served twice or missed by its own service.
pub(crate) fn same_project(a: &Path, b: &Path) -> bool {
    if lexical_normalize(a) == lexical_normalize(b) {
        return true;
    }
    stored_dir(a) == stored_dir(b)
}

/// Absolutize a path without touching the filesystem and without
/// collapsing `..`: `.` segments are dropped (they never change what
/// a path names), but `..` is left for the OS to resolve when the
/// path is canonicalized. Collapsing `..` lexically first is wrong
/// after a symlink: `/base/link/../proj` with `link -> /other/child`
/// names `/other/proj`, while the lexical collapse gives `/base/proj`.
/// See `stored_dir`.
fn absolute_no_dot(raw: &Path) -> PathBuf {
    let absolute = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(raw)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a path naming a stored registration (unpark/unlink):
/// canonicalize when the directory still exists, otherwise
/// canonicalize the deepest existing ancestor and append the deleted
/// tail lexically, so symlinks in the surviving prefix still
/// resolve (e.g. on macOS /var is a symlink to /private/var, and a
/// directory deleted under it must still match the canonical path
/// stored when it was linked). `..` segments are left for the OS:
/// a `..` after a symlink pops the symlink's target, which a lexical
/// collapse would get wrong. When the prefix does not resolve either,
/// a `..` is cancelled lexically against the next component popped
/// off the tail. Only when the symlink itself is in the deleted tail
/// can the path no longer be resolved, and that case still reports
/// "not parked/linked".
pub fn stored_dir(raw: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(raw) {
        return canonical;
    }
    let absolute = absolute_no_dot(raw);
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    // A `..` popped off the tail cancels the next component popped
    // (the one it follows in the original path), so neither is
    // appended: the `..` itself is never stored, and the cancelled
    // component is not stored either.
    let mut skip = 0usize;
    let mut prefix = absolute.as_path();
    loop {
        // Windows `fs::canonicalize` resolves `..` lexically before
        // opening the path, so a prefix still containing `..` can
        // "succeed" by collapsing to an existing ancestor (e.g.
        // `C:\proj` for `base\gone\..\..\proj`), which skips the
        // pending-`..` accounting entirely. Only attempt canonicalize
        // once the prefix has no `..` left; until then keep peeling.
        // Unix realpath fails on a missing intermediate component, so
        // this changes nothing there.
        if !prefix.components().any(|c| matches!(c, Component::ParentDir))
            && let Ok(canonical) = fs::canonicalize(prefix)
        {
            // A `..` that was peeled off the tail cancels a
            // component of the surviving prefix: pop that
            // many components off the canonical prefix before
            // appending the tail, or the result names a
            // directory under the cancelled component
            // (`/base/keep/gone/../../proj` must resolve to
            // `/base/proj`, not `/base/keep/proj`). When the
            // prefix has too few components to pop, the path
            // cannot be resolved at all, so fall back to the
            // absolute spelling as before.
            let mut out = canonical;
            for _ in 0..skip {
                if !out.pop() {
                    return absolute;
                }
            }
            for component in suffix.iter().rev() {
                out.push(component);
            }
            return out;
        }
        match prefix.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                match prefix.components().next_back() {
                    Some(Component::ParentDir) => skip += 1,
                    Some(Component::Normal(name)) if skip == 0 => {
                        suffix.push(name.to_os_string());
                    }
                    Some(Component::Normal(_)) => skip -= 1,
                    _ => {}
                }
                prefix = parent;
            }
            _ => return absolute,
        }
    }
}

/// Resolve a `services.create` workdir to its stored spelling: the
/// directory must exist, and the stored value is the canonical path
/// (like `projects.link`, so a spelling such as `/srv/web/.` matches
/// the linked project in route computation). The spelling as given is
/// accepted when the OS resolves it; otherwise it is retried with
/// `.` segments dropped only. `..` is never resolved lexically: after
/// a symlink it pops the symlink's target, so a lexical collapse can
/// name a different directory than the OS would (see
/// `absolute_no_dot`). On Windows a canonical path carries the `\\?\`
/// verbatim prefix, under which a trailing `/.` is not resolved by
/// the OS, so the raw spelling fails `is_dir` even though the
/// directory exists (the proxy_pr1 dotsvc case); dropping the `.`
/// fixes that spelling without ever touching `..`.
/// Checking the raw spelling first keeps previously accepted inputs
/// byte-identical: same stored value on success, same message on
/// rejection.
fn resolve_service_workdir(dir: &str) -> Result<String, String> {
    let raw = PathBuf::from(dir);
    // C-9: check the raw spelling first. A `..` the OS resolves
    // (the directory exists) is accepted as given: the doc above
    // promises the spelling as given is accepted when the OS
    // resolves it, and the stored value stays canonical anyway
    // because `stored_dir` canonicalizes an existing directory.
    if raw.is_dir() {
        return Ok(path_string(&stored_dir(&raw)));
    }
    // Only the lexical fallback rejects `..`: `drop_dot_segments`
    // rebuilds the path with `PathBuf::push`, and under a Windows
    // verbatim (`\\?\`) prefix pushing `..` pops the last Normal
    // component, so a spelling the OS cannot resolve would be
    // silently rewritten to an unrelated directory.
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "params.workdir is not a directory: {dir} (.. must resolve through the OS, not lexically)"
        ));
    }
    let normalized = drop_dot_segments(&raw);
    if !normalized.is_dir() {
        return Err(format!("params.workdir is not a directory: {dir}"));
    }
    Ok(path_string(&stored_dir(&normalized)))
}

/// Absolutize a path without touching the filesystem, dropping `.`
/// segments only; `..` segments are left exactly as spelled, for the
/// OS to resolve (or for the caller to reject). One exception is a
/// Windows verbatim (`\\?\`) prefix, under which `PathBuf::push`
/// resolves `..` lexically by popping the previous component; see
/// `drop_dot_segments_keeps_verbatim_prefix`.
fn drop_dot_segments(raw: &Path) -> PathBuf {
    let absolute = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(raw)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        if !matches!(component, Component::CurDir) {
            out.push(component.as_os_str());
        }
    }
    out
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

/// How many times `projects.serve` retries starting `php -S`
/// when the chosen port is already taken (design section 6.1:
/// bind port 0 first, small retry on EADDRINUSE).
const SERVE_PORT_ATTEMPTS: usize = 3;

/// Docroot for a PHP project (design section 3.3): the first
/// candidate holding `index.php`, `public` then the project
/// root.
fn php_docroot(project: &Path) -> PathBuf {
    let public = project.join("public");
    if public.join("index.php").is_file() { public } else { project.to_path_buf() }
}

/// Router script for `php -S`: `<docroot>/index.php` when it
/// exists, so a Laravel `public/index.php` works as the front
/// controller (design section 3.3).
fn php_router(docroot: &Path) -> Option<PathBuf> {
    let router = docroot.join("index.php");
    router.is_file().then_some(router)
}

/// Escape a path for embedding in a PHP single-quoted string:
/// backslash first (so an existing `\` does not eat the escape
/// added for a quote), then the quote itself.
fn php_escape_single_quoted(path: &str) -> String {
    path.replace('\\', "\\\\").replace('\'', "\\'")
}

/// The synthesized `php -S` router for a project (PR #36 F4a):
/// a file that exists under the docroot is served directly by
/// `php -S` (`return false`), everything else falls through to
/// the front controller. Just before the front controller it
/// requires `auto_prepend_file` when set (Dumps capture, PHP
/// Bug #64566: `php -S` ignores the prepend when a router
/// script is given). The docroot is embedded at synthesis
/// time, escaped for a PHP single-quoted string. `realpath`
/// resolves symlinks and `..`, and the prefix check keeps the
/// candidate inside the docroot, so a request path cannot escape
/// it. Written under `<config_dir>/routers/`, never in the user's
/// repo, and only when `<docroot>/index.php` exists: without a
/// front controller `php -S` already serves statics directly, so
/// no router is needed. The request path is taken as sent
/// (origin-form): the query and fragment are cut by hand instead
/// of `parse_url`, which would read a leading `//` as an
/// authority and validate a different path than PHP serves. It
/// is decoded with `rawurldecode` (a `+` in a path is a literal
/// plus, not a space), and a path containing a NUL byte skips
/// `realpath` (it would throw in PHP 8) and falls through to
/// the front controller. The prefix check uses `strpos(...) ===
/// 0`, which works on PHP 7 as well as PHP 8
/// (`str_starts_with` needs PHP 8.0+).
fn synthesized_router_php(docroot: &Path, domain: &str) -> String {
    let docroot = php_escape_single_quoted(&docroot.to_string_lossy());
    format!(
        r#"<?php
// Synthesized by Universal Herd `projects.serve` for {domain}.
// Serves files that exist under the docroot directly; everything
// else falls through to the front controller. Do not edit: this
// file is regenerated on every serve and removed on unserve.
$docroot = '{docroot}';
// The path as sent (origin-form): cut the query and fragment by
// hand instead of a URL parser, which would read a leading "//" as
// an authority and validate a different path than PHP serves.
// A NUL byte skips realpath (it would throw in PHP 8) and falls
// through to the front controller.
$uri = $_SERVER['REQUEST_URI'];
$cut = strcspn($uri, '?#');
$request_path = rawurldecode(substr($uri, 0, $cut));
$real_docroot = realpath($docroot);
$candidate = strpos($request_path, "\0") !== false || $real_docroot === false
    ? false
    : realpath($real_docroot . $request_path);
if ($candidate !== false && is_file($candidate) && strpos($candidate, $real_docroot . DIRECTORY_SEPARATOR) === 0) {{
    return false;
}}
// PHP Bug #64566: `php -S` ignores `auto_prepend_file` when a
// router script is given, so the dump-capture bootstrap (set
// via `-d auto_prepend_file=...` on the serve command) would
// never run. Require it here, after the static check: statics
// return above without running PHP, so this keeps prepend
// semantics. When capture is off no `-d` flag is set and this
// is a no-op. `is_file` guards a bootstrap that vanished
// between serve and request: a plain require would fatal every
// page of a capturing site, while the guard only drops capture.
$prepend = ini_get('auto_prepend_file');
if ($prepend !== '' && $prepend !== false && is_file($prepend)) {{
    require $prepend;
}}
require $docroot . '/index.php';
"#,
    )
}

/// Where a project's synthesized router lives:
/// `<config_dir>/routers/<service-name>.php`. The service name
/// is unique per serve and filename-safe on every OS.
fn synthesized_router_path(config_dir: &Path, service_name: &str) -> PathBuf {
    config_dir.join("routers").join(format!("{service_name}.php"))
}

/// Write (or overwrite, idempotently) a project's synthesized
/// router and return its absolute path. The content does not
/// depend on the port, so one write per serve attempt is enough.
/// The path must be absolute because the supervisor starts PHP
/// in the project directory, so a relative router argument
/// would resolve against the wrong directory.
fn write_synthesized_router(
    config_dir: &Path,
    service_name: &str,
    docroot: &Path,
    domain: &str,
) -> std::io::Result<PathBuf> {
    let path = synthesized_router_path(config_dir, service_name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, synthesized_router_php(docroot, domain))?;
    std::path::absolute(&path)
}

/// Remove a project's synthesized router. Best-effort by
/// design: a missing file (a pre-F4a serve never wrote one) is
/// fine, and an orphaned file is inert because nothing
/// references it once the service definition is gone.
fn remove_synthesized_router(config_dir: &Path, service_name: &str) -> std::io::Result<()> {
    match std::fs::remove_file(synthesized_router_path(config_dir, service_name)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Encode a domain into the suffix of a service name. `-`
/// maps to `--` and `.` maps to `-0`; every other character
/// (alphabet `[a-z0-9]` per `normalize_domain`) maps to itself.
/// This is a prefix code, so it is injective: `foo.bar.test`
/// and `foo-bar.test` encode differently (`foo-0bar-0test` vs
/// `foo--bar-0test`), where the old dot-to-dash sanitizing
/// collapsed both to `foo-bar-test` (round 1 PR #35 F2). The
/// first and last domain characters are always `[a-z0-9]`, so
/// the encoded suffix never starts or ends with `-`, and the
/// output alphabet `[a-z0-9-]` passes `validate_service_name`.
/// There is no production decode: `serving` is derived from
/// workdir, not from the name, and `unserve` finds the service
/// by workdir; decode is only a test helper proving the
/// encoding is reversible.
fn encode_service_domain(domain: &str) -> String {
    let mut encoded = String::with_capacity(domain.len());
    for c in domain.chars() {
        match c {
            '-' => encoded.push_str("--"),
            '.' => encoded.push_str("-0"),
            _ => encoded.push(c),
        }
    }
    encoded
}

/// Service name for a served project: `php-<domain>` (design
/// section 3.3), with the domain escaped because service names
/// allow only `a-z, 0-9, '-'` (state.rs `validate_service_name`).
fn php_service_name(domain: &str) -> String {
    format!("php-{}", encode_service_domain(domain))
}

/// Synthesize the `php -S` service definition for a project
/// (design section 3.3): the absolute php binary, a loopback
/// address, the docroot, and the router when one exists. The
/// router is the synthesized one from `write_synthesized_router`
/// (PR #36 F4a), passed in by the caller, which decides whether
/// a front controller exists at all.
fn php_service_def(
    project: &Path,
    domain: &str,
    binary: &Path,
    port: u16,
    router: Option<&Path>,
    capture_bootstrap: Option<&Path>,
) -> ServiceDef {
    let docroot = php_docroot(project);
    let mut args = vec![
        "-S".to_string(),
        format!("127.0.0.1:{port}"),
        "-t".to_string(),
        docroot.to_string_lossy().into_owned(),
    ];
    if let Some(router) = router {
        args.push(router.to_string_lossy().into_owned());
    }
    // Dumps (v0.4.0, Q13): a capturing site gets the bootstrap
    // prepended before `-S`, so `dump()` sends to the dump
    // server instead of printing to the page.
    if let Some(bootstrap) = capture_bootstrap {
        args = dumps::args_with_prepend(&args, bootstrap);
    }
    ServiceDef {
        name: php_service_name(domain),
        command: binary.to_string_lossy().into_owned(),
        args,
        port: Some(port),
        workdir: Some(project.to_string_lossy().into_owned()),
        kind: Some("php".to_string()),
        env: Vec::new(),
    }
}

/// Service name for a generic served project: `site-<domain>`,
/// domain escaped like `php_service_name`.
fn site_service_name(domain: &str) -> String {
    format!("site-{}", encode_service_domain(domain))
}

/// The start script for a Node.js project: `dev` first, then
/// `start`, from `package.json` scripts. No script is a refusal
/// that names what is missing. Herd never guesses a file to run.
/// Malformed JSON is a refusal with the parse error.
fn node_start_script(project: &Path) -> Result<String, String> {
    let manifest = project.join("package.json");
    let text = fs::read_to_string(&manifest)
        .map_err(|error| format!("cannot read {}: {error}", manifest.display()))?;
    let parsed: Value = serde_json::from_str(&text)
        .map_err(|error| format!("{} is not valid JSON: {error}", manifest.display()))?;
    let scripts = parsed.get("scripts");
    for name in ["dev", "start"] {
        if let Some(script) = scripts
            .and_then(|scripts| scripts.get(name))
            .and_then(Value::as_str)
            .filter(|script| !script.trim().is_empty())
        {
            let _ = script;
            return Ok(name.to_string());
        }
    }
    Err(format!(
        "project {} has no \"dev\" or \"start\" script in package.json; add one, for example \"dev\": \"node server.js\"",
        project.display()
    ))
}

/// The command as shown to the user before and after serve.
fn node_serve_command(script: &str) -> String {
    format!("npm run {script}")
}

/// How a Python project is served. Chosen from marker files in
/// the project root, in priority order. Herd never guesses a
/// file to run: no marker is a refusal naming what was looked
/// for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PythonPlan {
    /// Django: `manage.py` in the root. The port is an
    /// argument, Django does not read the `PORT` env.
    Django,
    /// FastAPI/Starlette style: uvicorn named in
    /// `pyproject.toml` or `requirements.txt`, ASGI app in
    /// `main.py` (module `main`) or `app/main.py` (module
    /// `app.main`).
    Uvicorn { module: String },
    /// A plain entry script that reads `PORT` and `HOST`.
    Script { file: String },
}

impl PythonPlan {
    /// Args after the python binary, for one allocated port.
    fn args(&self, port: u16) -> Vec<String> {
        match self {
            PythonPlan::Django => vec![
                "manage.py".to_string(),
                "runserver".to_string(),
                format!("127.0.0.1:{port}"),
                "--noreload".to_string(),
            ],
            PythonPlan::Uvicorn { module } => vec![
                "-m".to_string(),
                "uvicorn".to_string(),
                format!("{module}:app"),
                "--host".to_string(),
                "127.0.0.1".to_string(),
                "--port".to_string(),
                port.to_string(),
            ],
            PythonPlan::Script { file } => vec![file.clone()],
        }
    }

    /// The command as shown to the user. `PORT` stands for the
    /// allocated port, known only at serve time.
    fn display(&self) -> String {
        match self {
            PythonPlan::Django => {
                "python manage.py runserver 127.0.0.1:PORT --noreload".to_string()
            }
            PythonPlan::Uvicorn { module } => {
                format!("python -m uvicorn {module}:app --host 127.0.0.1 --port PORT")
            }
            PythonPlan::Script { file } => format!("python {file}"),
        }
    }
}

/// Uvicorn named as a dependency. Plain text scan of
/// `pyproject.toml` and `requirements.txt`, case-insensitive.
/// A comment mentioning uvicorn also matches; that limit is
/// accepted, the serve then fails visibly in the log instead
/// of silently running something else.
fn mentions_uvicorn(project: &Path) -> bool {
    ["pyproject.toml", "requirements.txt"].iter().any(|name| {
        fs::read_to_string(project.join(name))
            .map(|text| text.to_lowercase().contains("uvicorn"))
            .unwrap_or(false)
    })
}

fn python_plan(project: &Path) -> Result<PythonPlan, String> {
    if project.join("manage.py").is_file() {
        return Ok(PythonPlan::Django);
    }
    if mentions_uvicorn(project) {
        if project.join("main.py").is_file() {
            return Ok(PythonPlan::Uvicorn { module: "main".to_string() });
        }
        if project.join("app").join("main.py").is_file() {
            return Ok(PythonPlan::Uvicorn { module: "app.main".to_string() });
        }
    }
    for file in ["main.py", "app.py"] {
        if project.join(file).is_file() {
            return Ok(PythonPlan::Script { file: file.to_string() });
        }
    }
    Err(format!(
        "project {} has no Python entry Herd can serve; looked for manage.py, uvicorn in pyproject.toml or requirements.txt with main.py or app/main.py, main.py, and app.py",
        project.display()
    ))
}

/// The project venv python, when `.venv` exists in the root.
/// It beats PATH, because the venv holds the project
/// dependencies. An explicit runtime pin beats the venv.
fn venv_python(project: &Path) -> Option<PathBuf> {
    let candidates = [
        project.join(".venv").join("bin").join("python"),
        project.join(".venv").join("Scripts").join("python.exe"),
    ];
    candidates.into_iter().find(|candidate| candidate.is_file())
}

/// Child env for a generic serve: `PORT` and `HOST` set by Herd,
/// plus the resolved runtime bin dir prepended to `PATH` so a
/// pinned node is the node npm runs. Nothing else. The project
/// `.env` stays the project's business.
fn generic_serve_env(port: u16, bin_dir: Option<&Path>) -> Vec<(String, String)> {
    let mut env =
        vec![("PORT".to_string(), port.to_string()), ("HOST".to_string(), "127.0.0.1".to_string())];
    if let Some(bin_dir) = bin_dir {
        let current = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs = vec![bin_dir.to_path_buf()];
        dirs.extend(std::env::split_paths(&current));
        if let Ok(joined) = std::env::join_paths(dirs) {
            env.push(("PATH".to_string(), joined.to_string_lossy().into_owned()));
        }
    }
    env
}

/// The npm binary for a resolved node: the sibling next to the
/// node binary first (`npm.cmd` on Windows), then PATH.
fn npm_binary(node_binary: &Path) -> Option<PathBuf> {
    if let Some(dir) = node_binary.parent() {
        for name in ["npm", "npm.cmd", "npm.exe"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    find_program("npm", &path_dirs())
}

/// Last lines of a service log, for a serve failure error. The
/// definition stays, so the full log stays readable. Only a
/// bounded tail is read: a long-running service log grows
/// without bound, and the error needs 20 lines, not the file.
fn service_log_tail(log_path: &Path) -> String {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL_BYTES: u64 = 64 * 1024;
    let Ok(mut file) = fs::File::open(log_path) else {
        return String::new();
    };
    let Ok(len) = file.metadata().map(|metadata| metadata.len()) else {
        return String::new();
    };
    if len > TAIL_BYTES && file.seek(SeekFrom::Start(len - TAIL_BYTES)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(20);
    lines[start..].join("\n")
}

/// How long generic serve waits for the allocated port to
/// accept before reporting serving with a warning.
const GENERIC_SERVE_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Serve a Node.js project: `npm run <script>` as a supervisor
/// service with `PORT` and `HOST` in its env. The proxy routes
/// the domain to the port because the definition carries one
/// and is running. Readiness is a TCP accept on the port. A
/// process that exits first is an error with the log tail, and
/// the definition stays. A live process that never accepts
/// within the timeout is serving with a warning, because some
/// frameworks bind late or bind their own port.
struct GenericServe {
    /// Service definition kind: `node` or `python`.
    kind: &'static str,
    /// Runtime name in the result: `node` or `python`.
    runtime: &'static str,
    version: Option<String>,
    binary: PathBuf,
    /// Command as shown to the user.
    command: String,
    /// Extra child env beyond PORT, HOST, and PATH.
    extra_env: Vec<(String, String)>,
}

async fn serve_generic_project(
    state: &Arc<DaemonState>,
    id: Value,
    path: &Path,
    domain: &str,
    serve: GenericServe,
    args_for_port: impl Fn(u16) -> Vec<String>,
) -> Response {
    let name = site_service_name(domain);
    if name.len() > MAX_SERVICE_NAME_LEN {
        return invalid_params(
            id,
            format!(
                "domain {domain:?} is too long to serve: the service name {name:?} exceeds {MAX_SERVICE_NAME_LEN} characters"
            ),
        );
    }
    let command = serve.command.clone();
    let path_text = path_string(path);
    let mut last_error = String::new();
    for _attempt in 0..SERVE_PORT_ATTEMPTS {
        let port = match free_loopback_port().await {
            Ok(port) => port,
            Err(error) => {
                return internal_error(id, format!("cannot allocate a port: {error}"));
            }
        };
        let mut env = generic_serve_env(port, serve.binary.parent());
        env.extend(serve.extra_env.iter().cloned());
        let def = ServiceDef {
            name: name.clone(),
            command: serve.binary.to_string_lossy().into_owned(),
            args: args_for_port(port),
            port: Some(port),
            workdir: Some(path_text.clone()),
            kind: Some(serve.kind.to_string()),
            env,
        };
        let started = {
            let mut store = state.store.write().await;
            let mut supervisor = state.supervisor.lock().await;
            if supervisor.is_running(&name) {
                let port = store
                    .service(&name)
                    .and_then(|def| def.port)
                    .map(|port| format!(" (port {port})"))
                    .unwrap_or_default();
                return invalid_params(
                    id,
                    format!(
                        "project {} is already serving at http://{domain}{port}",
                        path.display()
                    ),
                );
            }
            // A stale definition from an earlier serve is ours
            // to replace when it names this project and kind.
            // Anything else with the same name is the user's.
            if let Some(existing) = store.service(&name) {
                let ours = existing.kind.as_deref() == Some(serve.kind)
                    && existing
                        .workdir
                        .as_deref()
                        .is_some_and(|workdir| same_project(Path::new(workdir), path));
                if !ours {
                    return invalid_params(
                        id,
                        format!(
                            "service {name:?} already exists; remove it with `services.remove` first"
                        ),
                    );
                }
                if let Err(error) = store.apply(|s| s.remove_service(&name)) {
                    return state_error(id, error);
                }
            }
            match store.apply(|s| s.add_service(def.clone())) {
                Ok(()) => supervisor.start(&def).await.map(|_| ()),
                Err(error) => return state_error(id, error),
            }
        };
        if let Err(message) = started {
            // The definition stays, so the log stays readable.
            // Retry with a fresh port: a bind collision exits
            // the same way a broken script does.
            let log_path = {
                let supervisor = state.supervisor.lock().await;
                supervisor.log_path(&name)
            };
            let tail = service_log_tail(&log_path);
            last_error = if tail.is_empty() { message } else { format!("{message}\n{tail}") };
            continue;
        }
        // Readiness: poll the port until it accepts, the
        // process exits, or the timeout passes.
        let deadline = tokio::time::Instant::now() + GENERIC_SERVE_READY_TIMEOUT;
        loop {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return Response::success(
                    id,
                    json!({
                        "path": path_text, "domain": domain,
                        "url": format!("http://{domain}"),
                        "port": port, "runtime": serve.runtime,
                        "version": serve.version,
                        "command": command,
                    }),
                );
            }
            let running = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.is_running(&name)
            };
            if !running {
                let log_path = {
                    let supervisor = state.supervisor.lock().await;
                    supervisor.log_path(&name)
                };
                let tail = service_log_tail(&log_path);
                last_error = format!("{command} exited before accepting on port {port}");
                if !tail.is_empty() {
                    last_error = format!("{last_error}\n{tail}");
                }
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Response::success(
                    id,
                    json!({
                        "path": path_text, "domain": domain,
                        "url": format!("http://{domain}"),
                        "port": port, "runtime": serve.runtime,
                        "version": serve.version,
                        "command": command,
                        "warning": format!(
                            "{command} is running but did not accept on port {port} within {}s; it may ignore PORT or bind late, check the service log",
                            GENERIC_SERVE_READY_TIMEOUT.as_secs()
                        ),
                    }),
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    internal_error(
        id,
        format!(
            "could not start {command} after {SERVE_PORT_ATTEMPTS} attempts; last error: {last_error}"
        ),
    )
}

/// A free loopback port: bind 127.0.0.1:0, read the port,
/// release. The caller binds it again immediately; a collision
/// in between is retried by the serve handler (design
/// section 6.1).
async fn free_loopback_port() -> io::Result<u16> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    Ok(listener.local_addr()?.port())
}

/// The preferred loopback port when it is free, else a fresh free
/// port: a database install wants its catalog port (5432/3306)
/// when nothing else holds it, and any free port when it is
/// taken. The bind is released immediately; the caller binds it
/// again at start, and the install handler retries on a
/// collision in between.
async fn preferred_loopback_port(preferred: u16) -> u16 {
    match tokio::net::TcpListener::bind(("127.0.0.1", preferred)).await {
        Ok(listener) => {
            drop(listener);
            preferred
        }
        Err(_) => free_loopback_port().await.unwrap_or(preferred),
    }
}

/// Start the database services flagged `autostart` when the
/// daemon boots. Best-effort: each failure is logged and boot
/// continues, so a broken autostart can never take the daemon
/// down with it. A service whose definition is missing is
/// skipped the same way (the row outlived its definition).
async fn start_autostart_db_services(state: &DaemonState) {
    let names: Vec<String> = {
        let store = state.store.read().await;
        autostart_services(&store.state.db_services)
    };
    for name in names {
        // Re-fetch under the guard and hold it across the start:
        // an uninstall that removes the row in between must block
        // on the store lock instead of racing the spawn.
        let store = state.store.read().await;
        let Some(def) = store.service(&name).cloned() else {
            continue;
        };
        let mut supervisor = state.supervisor.lock().await;
        if supervisor.is_running(&name) {
            continue;
        }
        match supervisor.start(&def).await {
            Ok(pid) => info!(service = %name, pid, "autostarted database service"),
            Err(message) => warn!(
                service = %name,
                %message,
                "failed to autostart database service; start it with services.start"
            ),
        }
    }
}

/// Mail (v0.4.0, Q1 ON): an installed Mailpit starts with the
/// daemon — autostart is the install itself, there is no
/// autostart flag in v0.4.0. Same best-effort shape as the
/// database autostart: a failure is logged, never a failed boot.
/// No readiness poll here either (the database autostart does
/// not poll); `mail.status` reports the truth afterwards.
async fn start_autostart_mail(state: &DaemonState) {
    let def = {
        let store = state.store.read().await;
        store.service(MAILPIT_SERVICE_NAME).cloned()
    };
    let Some(def) = def else {
        return;
    };
    let mut supervisor = state.supervisor.lock().await;
    if supervisor.is_running(MAILPIT_SERVICE_NAME) {
        return;
    }
    match supervisor.start(&def).await {
        Ok(pid) => info!(service = MAILPIT_SERVICE_NAME, pid, "autostarted mailpit service"),
        Err(message) => warn!(
            service = MAILPIT_SERVICE_NAME,
            %message,
            "failed to autostart mailpit service; start it with mail.start"
        ),
    }
}

/// Whether the `mailpit` service is running right now
/// (reaps exited children first, like every other status read).
async fn mail_is_running(state: &DaemonState) -> bool {
    let mut supervisor = state.supervisor.lock().await;
    supervisor.is_running(MAILPIT_SERVICE_NAME)
}

/// Search, storage, and MongoDB (protocols 1.19, 1.22):
/// installed services
/// start with the daemon, same rule as Mail. The secret env
/// is injected into the spawn definition only; the stored
/// definition never carries it.
async fn start_autostart_managed(state: &DaemonState) {
    for (name, env) in [
        (
            search::MEILISEARCH_SERVICE_NAME,
            search::read_master_key(state.config_dir())
                .map(|key| vec![("MEILI_MASTER_KEY".to_string(), key)]),
        ),
        (
            storage::MINIO_SERVICE_NAME,
            storage::read_credentials(state.config_dir()).map(|credentials| {
                vec![
                    ("MINIO_ROOT_USER".to_string(), credentials.user),
                    ("MINIO_ROOT_PASSWORD".to_string(), credentials.password),
                ]
            }),
        ),
        // MongoDB (protocol 1.22) has no secret: loopback,
        // no auth. Empty env, autostart like the others.
        (mongo::MONGO_SERVICE_NAME, Some(Vec::new())),
    ] {
        let def = {
            let store = state.store.read().await;
            store.service(name).cloned()
        };
        let Some(mut def) = def else { continue };
        let Some(env) = env else {
            warn!(service = name, "installed but its secret file is missing; not autostarting");
            continue;
        };
        def.env = env;
        let mut supervisor = state.supervisor.lock().await;
        if supervisor.is_running(name) {
            continue;
        }
        match supervisor.start(&def).await {
            Ok(pid) => info!(service = name, pid, "autostarted managed service"),
            Err(message) => {
                warn!(service = name, %message, "failed to autostart managed service")
            }
        }
    }
}

/// Start failure message for a managed service: reason, log
/// path, and log tail. The tail can name a bind conflict.
/// Secrets are never in argv or env dumps, so the tail is
/// safe to return.
async fn managed_start_failure_message(state: &DaemonState, name: &str, reason: &str) -> String {
    let (log_path, tail) = {
        let supervisor = state.supervisor.lock().await;
        let path = supervisor.log_path(name);
        let tail = supervisor.logs(name, 10).map(|(lines, _)| lines).unwrap_or_default();
        (path, tail)
    };
    let mut message = format!("{reason}; check {}", log_path.display());
    if !tail.is_empty() {
        message.push_str("\nlast log lines:\n");
        message.push_str(&tail.join("\n"));
    }
    message
}

/// Shared uninstall for search and storage: stop, remove the
/// managed binary only when the daemon downloaded it, remove
/// the log and the definition, keep data unless
/// `delete_data`. Returns an error response on failure.
async fn managed_uninstall(
    state: &DaemonState,
    request_id: Value,
    name: &str,
    label: &str,
    managed_binary: PathBuf,
    dir: PathBuf,
    delete_data: bool,
) -> Result<(), Response> {
    let def = {
        let store = state.store.read().await;
        match store.service(name).cloned() {
            Some(def) => def,
            None => {
                return Err(invalid_params(
                    request_id,
                    format!("{label} is not installed; run its install method first"),
                ));
            }
        }
    };
    let log_path = {
        let mut supervisor = state.supervisor.lock().await;
        let log_path = supervisor.log_path(name);
        if supervisor.is_running(name)
            && let Err(message) = supervisor.stop(name).await
        {
            return Err(internal_error(request_id, message));
        }
        log_path
    };
    let binary = PathBuf::from(&def.command);
    if binary == managed_binary {
        match fs::remove_file(&binary) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(internal_error(
                    request_id,
                    format!("cannot remove {}: {error}", binary.display()),
                ));
            }
        }
    }
    if let Err(error) = remove_file_if_exists(&log_path) {
        return Err(internal_error(request_id, error));
    }
    {
        let mut store = state.store.write().await;
        if let Err(error) = store.apply(|s| s.remove_service(name)) {
            return Err(state_error(request_id, error));
        }
    }
    if delete_data {
        match fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(internal_error(
                    request_id,
                    format!(
                        "{label} was uninstalled but {} could not be removed: {error}",
                        dir.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Resolve the PHP binary for DB admin, same resolution as
/// project serve without a pin: Herd default, then system.
/// Returns an error response on failure.
async fn resolve_db_admin_php(state: &DaemonState, request_id: Value) -> Result<PathBuf, Response> {
    let (installs, defaults) = {
        let store = state.store.read().await;
        (store.state.runtime_installs.clone(), store.state.runtime_defaults.clone())
    };
    let detected = detect_runtimes_path_only().await;
    let companions = detect_runtimes_companions(state).await;
    match tokio::task::spawn_blocking(move || {
        resolve_runtime_for_project(&installs, &defaults, None, &detected, &companions, "php")
    })
    .await
    {
        Ok(Ok(resolved)) => Ok(resolved.binary),
        Ok(Err(error)) => Err(resolve_error(request_id, error)),
        Err(error) => Err(internal_error(request_id, format!("resolve task failed: {error}"))),
    }
}

/// Installed MySQL and PostgreSQL services with live
/// running flags, for DB admin status and user creation.
async fn db_admin_databases(state: &DaemonState) -> Vec<(DbService, bool)> {
    let services: Vec<DbService> = {
        let store = state.store.read().await;
        store
            .state
            .db_services
            .iter()
            .filter(|service| matches!(service.db_type.as_str(), "mysql" | "postgres"))
            .cloned()
            .collect()
    };
    let mut supervisor = state.supervisor.lock().await;
    services
        .into_iter()
        .map(|service| {
            let running = supervisor.is_running(&service.name);
            (service, running)
        })
        .collect()
}

/// Create or reset `herd_admin` in every running managed
/// MySQL and PostgreSQL. A stopped database is skipped:
/// its user is created on the next `db.admin_start` after
/// it runs, and status says so through `user_ready`.
/// Returns per-database results for the caller to report.
/// The caller holds the managed lock.
async fn ensure_db_admin_users(
    state: &DaemonState,
    password: &str,
) -> Vec<(String, Result<(), String>)> {
    let mut results = Vec::new();
    for (service, running) in db_admin_databases(state).await {
        if !running {
            continue;
        }
        let bin_dir = db_tools_dir(&service.source, Path::new(&service.binary_dir));
        let db_type = service.db_type.clone();
        let port = service.port;
        let password = password.to_string();
        let result = tokio::task::spawn_blocking(move || {
            db_ensure_admin_user(&db_type, &bin_dir, port, &password)
        })
        .await
        .unwrap_or_else(|error| Err(format!("admin user task failed: {error}")));
        if result.is_ok() {
            state.db_admin_ready.lock().await.insert(service.name.clone());
        }
        results.push((service.name, result));
    }
    results
}

/// JSON rows for DB admin status and config.
async fn db_admin_database_rows(state: &DaemonState) -> Value {
    let ready = state.db_admin_ready.lock().await.clone();
    let rows: Vec<Value> = db_admin_databases(state)
        .await
        .into_iter()
        .map(|(service, running)| {
            json!({
                "name": service.name,
                "type": service.db_type,
                "port": service.port,
                "running": running,
                "user_ready": ready.contains(&service.name),
                "login_url": db_admin::db_admin_login_url(&service.db_type, service.port),
            })
        })
        .collect();
    Value::Array(rows)
}

/// One known project resolved for the `reverb.*` methods:
/// canonical path, domain when it has one, project name,
/// and the runtime pin nearest the path.
struct ReverbProject {
    path: PathBuf,
    domain: Option<String>,
    name: String,
    pin: Option<RuntimePin>,
}

/// Resolve `params.path` to a known project, same scope as
/// `projects.serve` and the wire methods: park or link
/// first. A domain is not required; Reverb binds its own
/// loopback port.
async fn resolve_reverb_project(
    state: &DaemonState,
    request: &Request,
) -> Result<ReverbProject, Response> {
    let path = canonical_dir(request, "path")?;
    let store = state.store.read().await;
    let found = known_projects(&store, KNOWN_SCAN_DEPTH);
    let Some((project, domain, _)) = found.iter().find(|(p, _, _)| same_project(&p.path, &path))
    else {
        return Err(invalid_params(
            request.id.clone(),
            format!("path {} is not a known project; park or link it first", path.display()),
        ));
    };
    let known_paths: Vec<PathBuf> =
        found.iter().map(|(project, _, _)| project.path.clone()).collect();
    let pin = pin_for_nearest_project(&store.state.runtime_pins, &known_paths, &path);
    Ok(ReverbProject { path, domain: domain.clone(), name: project.name.clone(), pin })
}

/// The stored Reverb definition for one project, found by
/// kind plus workdir, so a domain change cannot orphan it.
async fn reverb_definition(state: &DaemonState, project: &Path) -> Option<ServiceDef> {
    let store = state.store.read().await;
    store
        .state
        .services
        .iter()
        .find(|def| {
            def.kind.as_deref() == Some(reverb::REVERB_KIND)
                && def
                    .workdir
                    .as_deref()
                    .is_some_and(|workdir| same_project(Path::new(workdir), project))
        })
        .cloned()
}

/// Service name for a project's Reverb: `reverb-<domain>`
/// with the serve escaping, or the project name plus a
/// path hash when the project has no domain. Unique per
/// project either way.
fn reverb_service_name(project: &ReverbProject) -> String {
    match &project.domain {
        Some(domain) => format!("reverb-{}", encode_service_domain(domain)),
        None => {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            let mut hasher = DefaultHasher::new();
            project.path.hash(&mut hasher);
            let slug: String = project
                .name
                .to_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect();
            let slug = slug.trim_matches('-');
            let slug = if slug.is_empty() { "project" } else { slug };
            format!("reverb-{slug}-{:08x}", hasher.finish() as u32)
        }
    }
}

/// First free loopback port at or after `preferred`,
/// scanning upward. The bind is released immediately; the
/// start handler retries when the child loses the race.
/// Falls back to an ephemeral port when the scan window
/// is full.
async fn reverb_free_port(preferred: u16, exclude: &[u16]) -> u16 {
    for candidate in preferred..preferred.saturating_add(100) {
        if exclude.contains(&candidate) {
            continue;
        }
        if tokio::net::TcpListener::bind(("127.0.0.1", candidate)).await.is_ok() {
            return candidate;
        }
    }
    free_loopback_port().await.unwrap_or(preferred)
}

/// Status JSON shared by `reverb.status` and the start and
/// stop results.
async fn reverb_status_json(state: &DaemonState, project: &ReverbProject) -> Value {
    let def = reverb_definition(state, &project.path).await;
    let running = match &def {
        Some(def) => {
            let mut supervisor = state.supervisor.lock().await;
            supervisor.is_running(&def.name)
        }
        None => false,
    };
    let detected = reverb::reverb_detected(&project.path);
    json!({
        "path": project.path.display().to_string(),
        "domain": project.domain,
        "laravel": env::looks_like_laravel(&project.path),
        "detected": detected,
        "running": running,
        "port": def.as_ref().and_then(|def| def.port),
        "default_port": reverb::REVERB_DEFAULT_PORT,
        "service": def.as_ref().map(|def| def.name.clone()),
        "install_hint": if detected { Value::Null } else { json!(reverb::REVERB_INSTALL_HINT) },
    })
}

fn delete_data_param(request: &Request) -> Result<bool, Response> {
    match request.params.get("delete_data") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(invalid_params(request.id.clone(), "params.delete_data must be a boolean")),
    }
}

/// Shared `wire_env` for search, storage, MongoDB, Reverb. Same scope and
/// locking shape as `mail.wire_env`: known Laravel project
/// only, scope check before any side effect, `wire` lock
/// held from revalidation through the atomic `.env` write
/// with its one-time backup. Install is not required; the
/// secret is created on demand so the wired values match
/// the service when it is installed later.
async fn managed_wire_env(
    state: &DaemonState,
    request: &Request,
    method: &str,
    writes: Vec<(String, String)>,
    hint: Option<&str>,
) -> Response {
    let path = match canonical_dir(request, "path") {
        Ok(path) => path,
        Err(response) => return response,
    };
    let state_snapshot = {
        let store = state.store.read().await;
        store.state.clone()
    };
    let path_for_task = path.clone();
    let method_owned = method.to_string();
    let scoped = tokio::task::spawn_blocking(move || {
        let known = known_projects_in(&state_snapshot, KNOWN_SCAN_DEPTH);
        if !known.iter().any(|(project, _, _)| same_project(&project.path, &path_for_task)) {
            return Err(format!(
                "project at {} is not known to the daemon; park its parent with projects.park or link it with projects.link first",
                path_for_task.display()
            ));
        }
        if !env::looks_like_laravel(&path_for_task) {
            return Err(format!(
                "project at {} does not look like Laravel (no artisan file and no laravel/framework in composer.json); {method_owned} only wires Laravel projects",
                path_for_task.display()
            ));
        }
        Ok(())
    })
    .await;
    match scoped {
        Ok(Ok(())) => {}
        Ok(Err(message)) => return invalid_params(request.id.clone(), message),
        Err(error) => {
            return internal_error(request.id.clone(), format!("scope check task failed: {error}"));
        }
    }
    let path_for_task = path.clone();
    let writes_for_task = writes.clone();
    let validated = tokio::task::spawn_blocking(move || {
        env::validate_env_writes(&path_for_task.join(".env"), &writes_for_task, None)
    })
    .await;
    match validated {
        Ok(Ok(())) => {}
        Ok(Err(message)) => return invalid_params(request.id.clone(), message),
        Err(error) => {
            return internal_error(
                request.id.clone(),
                format!("wire validation task failed: {error}"),
            );
        }
    }
    let _wire_guard = state.wire.lock().await;
    let still_known = {
        let store = state.store.read().await;
        let snapshot = store.state.clone();
        drop(store);
        let path_for_scan = path.clone();
        tokio::task::spawn_blocking(move || {
            known_projects_in(&snapshot, KNOWN_SCAN_DEPTH)
                .iter()
                .any(|(candidate, _, _)| same_project(&candidate.path, &path_for_scan))
        })
        .await
    };
    let still_known = match still_known {
        Ok(known) => known,
        Err(error) => {
            return internal_error(
                request.id.clone(),
                format!("wire revalidation task failed: {error}"),
            );
        }
    };
    if !still_known {
        return invalid_params(
            request.id.clone(),
            format!(
                "project at {} is no longer known to the daemon (its registration was removed during the wire); park its parent with projects.park or link it with projects.link first",
                path.display()
            ),
        );
    }
    let path_for_task = path.clone();
    let edited = tokio::task::spawn_blocking(move || {
        env::apply_env_writes(&path_for_task.join(".env"), &writes, None)
    })
    .await;
    let result = match edited {
        Ok(Ok(result)) => result,
        Ok(Err(message)) => return internal_error(request.id.clone(), message),
        Err(error) => {
            return internal_error(request.id.clone(), format!("wire task failed: {error}"));
        }
    };
    let backup = result.backup.map(|path| path.to_string_lossy().into_owned());
    let mut result = json!({
        "path": path.display().to_string(),
        "keys": result.keys,
        "backup": backup,
        "note": "run `php artisan config:clear` in the project so Laravel picks up the new values (cached config ignores .env changes)",
    });
    if let Some(hint) = hint {
        result["hint"] = json!(hint);
    }
    Response::success(request.id.clone(), result)
}

/// Start/readiness failure message: the reason, the supervisor
/// log path, and the log tail when it says anything (a bind
/// conflict shows up there as `address already in use`).
async fn mail_start_failure_message(state: &DaemonState, reason: &str) -> String {
    let (log_path, tail) = {
        let supervisor = state.supervisor.lock().await;
        let path = supervisor.log_path(MAILPIT_SERVICE_NAME);
        let tail =
            supervisor.logs(MAILPIT_SERVICE_NAME, 10).map(|(lines, _)| lines).unwrap_or_default();
        (path, tail)
    };
    let mut message = format!("{reason}; check {}", log_path.display());
    if !tail.is_empty() {
        message.push_str("\nlast log lines:\n");
        message.push_str(&tail.join("\n"));
    }
    message
}

/// Cross-check one live record against its tunnel log. The
/// log is the source of truth for the running tunnel's URL;
/// the shares map is only a cache. A tunnel restarted outside
/// `share` (`services.stop` + `services.start`) prints a NEW
/// URL into the same append-only log while the map still
/// holds the dead one, so a URL found in the log tail wins
/// and corrects the record in place. Only the URL changes:
/// `started_at` stays the original share start. A log with
/// no URL (the tunnel is still starting, the tail rotated
/// past the box) leaves the record as it is, never an error.
/// The caller holds both locks, shares map first, supervisor
/// second (see the `shares` field).
fn share_correct_url(record: &mut ShareRecord, supervisor: &Supervisor) {
    let name = share::share_service_name(&record.site);
    if let Some(url) = supervisor
        .logs(&name, 50)
        .ok()
        .and_then(|(lines, _)| share::parse_share_url(&record.provider, &lines.join("\n")))
    {
        record.url = url;
    }
}

/// The live share record for a site, if any: the shares map
/// must hold the site AND the supervisor must still have the
/// process. A map entry whose process died (a crash, a manual
/// `services.stop`) is stale and is removed, so `share.list`/
/// `share.url` never report a dead tunnel. A live entry is
/// cross-checked against the tunnel log first (see
/// `share_correct_url`), so a manual restart cannot leave a
/// dead URL in the map. The check and the fetch happen under
/// one shares-lock acquisition: the old two-step read (ask,
/// then fetch) could return a URL whose tunnel died between
/// the two locks. Lock order: shares map first, supervisor
/// second (see the `shares` field).
async fn share_live_record(state: &DaemonState, site: &str) -> Option<ShareRecord> {
    let name = share::share_service_name(site);
    let mut shares = state.shares.lock().await;
    let mut supervisor = state.supervisor.lock().await;
    if !supervisor.is_running(&name) {
        shares.remove(site);
        return None;
    }
    let record = shares.get_mut(site)?;
    share_correct_url(record, &supervisor);
    Some(record.clone())
}

/// Start/readiness failure message for a share: the reason, the
/// supervisor log path, and the log tail when it says anything
/// (a tunnel that cannot reach Cloudflare says so there).
async fn share_start_failure_message(state: &DaemonState, name: &str, reason: &str) -> String {
    let (log_path, tail) = {
        let supervisor = state.supervisor.lock().await;
        let path = supervisor.log_path(name);
        let tail = supervisor.logs(name, 10).map(|(lines, _)| lines).unwrap_or_default();
        (path, tail)
    };
    let mut message = format!("{reason}; check {}", log_path.display());
    if !tail.is_empty() {
        message.push_str("\nlast log lines:\n");
        message.push_str(&tail.join("\n"));
    }
    message
}

/// Load a database service row and require it to be running, for
/// the client-command handlers (`db.create`, `db.drop`,
/// `db.connection`, `db.backup`, `db.restore`). Both failures are
/// caller errors (-32602), so the message is returned and the
/// caller maps it with `invalid_params`.
async fn db_service_running(state: &DaemonState, name: &str) -> Result<DbService, String> {
    let store = state.store.read().await;
    let Some(service) = store.db_service(name).cloned() else {
        return Err(format!("database service {name:?} is not installed by Herd"));
    };
    let mut supervisor = state.supervisor.lock().await;
    let running = supervisor.is_running(name);
    if !running {
        return Err(format!(
            "database service {name:?} is not running; start it with services.start"
        ));
    }
    Ok(service)
}

/// Remove a database service's registry row and service definition
/// after a failed install/start, ignoring missing rows: rollback
/// must not fail because one of the two was never written. Takes
/// the store guard from the caller, so a caller that already holds
/// the store write lock (the readiness rollback, F6) can deregister
/// without re-locking. The error is returned: a caller that ignores
/// a failed rollback would report "rolled back" while the rows are
/// still registered.
fn deregister_db_service(store: &mut StateStore, name: &str) -> Result<(), String> {
    store
        .apply(|s| {
            let _ = s.remove_service(name);
            let _ = s.remove_db_service(name);
            Ok(())
        })
        .map_err(|error| error.to_string())
}

/// Same as `deregister_db_service`, taking the store write lock
/// itself, for callers that do not hold it yet.
async fn rollback_db_registration(state: &DaemonState, name: &str) -> Result<(), String> {
    let mut store = state.store.write().await;
    deregister_db_service(&mut store, name)
}

/// Start a Redis service definition and wait until it answers
/// its readiness probe. Used by the `db.restore` paths, so a
/// failed restore can put the previous data back and prove the
/// service runs again before reporting.
async fn start_redis_and_wait(
    state: &DaemonState,
    def: &ServiceDef,
    bin_dir: &Path,
    port: u16,
) -> Result<u32, String> {
    let pid = {
        let mut supervisor = state.supervisor.lock().await;
        supervisor.start(def).await?
    };
    let ready_bin = bin_dir.to_path_buf();
    let ready = tokio::task::spawn_blocking(move || {
        wait_ready("redis", DB_READY_TIMEOUT, move || db_ready("redis", &ready_bin, port))
    })
    .await;
    match ready {
        Ok(Ok(())) => Ok(pid),
        Ok(Err(message)) => Err(message),
        Err(error) => Err(format!("readiness check task failed: {error}")),
    }
}

/// Roll back a Redis restore after the replacement: stop the
/// service, put the previous `dump.rdb` back, start again.
/// Returns `Ok(())` when the service runs again on the previous
/// dump. `reason` names the failure that triggered the rollback
/// and is quoted in the error paths. Extracted (R7-R4) so the
/// "did not start" path and the post-start dbfilename mismatch
/// path share the same rollback mechanics; the callers format
/// their own success message, because the mismatch path cannot
/// honestly say "the previous data was restored" (the rollback
/// puts the file back, but the service then loads whatever file
/// the conf still names).
#[allow(clippy::too_many_arguments)]
async fn rollback_redis_restore(
    state: &DaemonState,
    name: &str,
    def: &ServiceDef,
    bin_dir: &Path,
    port: u16,
    data_dir: &Path,
    log_path: &Path,
    reason: &str,
) -> Result<(), String> {
    {
        let mut supervisor = state.supervisor.lock().await;
        let _ = supervisor.stop(name).await;
    }
    let rolled_back: Result<(), String> = match tokio::task::spawn_blocking({
        let data_dir = data_dir.to_path_buf();
        move || db::redis_restore_rollback(&data_dir)
    })
    .await
    {
        Ok(result) => result,
        Err(error) => Err(format!("rollback task failed: {error}")),
    };
    if let Err(rollback_error) = rolled_back {
        return Err(format!(
            "{reason}; rolling back to the previous dump also failed: {rollback_error}; check {}",
            log_path.display()
        ));
    }
    start_redis_and_wait(state, def, bin_dir, port).await.map_err(|restart_error| {
        format!(
            "{reason}; the previous data was restored but the service could not be started again: {restart_error}; check {}",
            log_path.display()
        )
    })?;
    Ok(())
}

/// Restore a Redis instance (design doc Q7): the service is
/// stopped, `dump.rdb` is replaced (the previous file kept as
/// a safety copy), the service is started again, and readiness
/// is polled. When the restart fails, the previous `dump.rdb`
/// is put back and the service is started again, so a failed
/// restore never leaves the instance with a dump it cannot
/// load. The handler already checked that the service is
/// installed and running; this function checks the file and
/// the absent `database` before stopping anything.
#[allow(clippy::too_many_arguments)]
async fn restore_redis(
    state: &DaemonState,
    id: Value,
    name: &str,
    service: &DbService,
    database: Option<String>,
    file_path: &Path,
    file: &str,
) -> Response {
    if database.is_some() {
        return invalid_params(
            id,
            "Redis restore covers the whole instance; do not pass params.database",
        );
    }
    let bin_dir = db_tools_dir(&service.source, &PathBuf::from(&service.binary_dir));
    let data_dir = PathBuf::from(&service.data_dir);
    let port = service.port;
    let def = {
        let store = state.store.read().await;
        store.service(name).cloned()
    };
    let Some(def) = def else {
        return internal_error(
            id,
            format!("database service {name:?} has no service definition; refusing to restore"),
        );
    };
    let log_path = {
        let supervisor = state.supervisor.lock().await;
        supervisor.log_path(name)
    };
    // Check the file before stopping anything: a bad file is
    // refused while the instance is still up.
    let checked: Result<(), String> = match tokio::task::spawn_blocking({
        let file_path = file_path.to_path_buf();
        move || db::redis_restore_check(&file_path)
    })
    .await
    {
        Ok(result) => result,
        Err(error) => Err(format!("restore check task failed: {error}")),
    };
    if let Err(message) = checked {
        return invalid_params(id, message);
    }
    // R2-R12: refuse a restore while AOF is on, before the
    // service is stopped: with AOF enabled Redis loads the AOF
    // at startup and ignores the replaced dump.rdb, so the
    // restore would report success while the old data is
    // served. The conf check runs on a blocking thread (file
    // I/O) like the file check above.
    let aof_checked: Result<(), String> = match tokio::task::spawn_blocking({
        let data_dir = data_dir.clone();
        move || db::redis_restore_aof_check(&data_dir)
    })
    .await
    {
        Ok(result) => result,
        Err(error) => Err(format!("restore AOF check task failed: {error}")),
    };
    if let Err(message) = aof_checked {
        return invalid_params(id, message);
    }
    // R7-R5: refuse before stopping when the running instance's
    // live snapshot and the restart conf disagree about the dump
    // file. The instance saves under the active name, the restart
    // would load the conf's name, and a rollback would put back a
    // `dump.rdb` that never held the live data. This runs while
    // the instance is still up, via the same redis-cli path the
    // backup uses (R7-R1).
    let active_checked: Result<(), String> = match tokio::task::spawn_blocking({
        let bin_dir = bin_dir.clone();
        let data_dir = data_dir.clone();
        move || db::redis_restore_active_matches_conf(&bin_dir, port, &data_dir)
    })
    .await
    {
        Ok(result) => result,
        Err(error) => Err(format!("restore active-dbfilename check task failed: {error}")),
    };
    if let Err(message) = active_checked {
        return invalid_params(id, message);
    }
    // Stop, replace, start. A failure at any step reports with
    // the service running again on its previous data whenever
    // that is still possible.
    #[cfg(test)]
    run_test_restore_hook();
    if let Err(message) = {
        let mut supervisor = state.supervisor.lock().await;
        supervisor.stop(name).await
    } {
        return internal_error(id, message);
    }
    let replaced: Result<(), String> = match tokio::task::spawn_blocking({
        let data_dir = data_dir.clone();
        let file_path = file_path.to_path_buf();
        move || db::redis_restore_replace(&data_dir, &file_path)
    })
    .await
    {
        Ok(result) => result,
        Err(error) => Err(format!("restore task failed: {error}")),
    };
    if let Err(message) = replaced {
        return match start_redis_and_wait(state, &def, &bin_dir, port).await {
            Ok(_) => internal_error(
                id,
                format!("{message}; the service was started again with its previous data"),
            ),
            Err(restart_error) => internal_error(
                id,
                format!(
                    "{message}; the service could not be started again: {restart_error}; check {}",
                    log_path.display()
                ),
            ),
        };
    }
    match start_redis_and_wait(state, &def, &bin_dir, port).await {
        Ok(_) => {
            // R7-R4: PONG only proves the service answers, not
            // what it loaded. The conf is re-read at start, so
            // a `dbfilename` change between the preflight and
            // this start would serve another dataset while this
            // restore reports success. Ask the running instance
            // what it saves under; on a mismatch (or when the
            // instance cannot be asked, fail closed) roll back
            // exactly as when the dump did not start. Honest
            // limit: the rollback puts the previous `dump.rdb`
            // back, but the service then loads whatever file the
            // conf still names, so the success message says so
            // instead of claiming the previous data was restored.
            let active = match tokio::task::spawn_blocking({
                let bin_dir = bin_dir.clone();
                move || db::redis_active_dbfilename(&bin_dir, port)
            })
            .await
            {
                Ok(result) => result,
                Err(error) => Err(format!("post-start dbfilename check task failed: {error}")),
            };
            let mismatch: Option<(String, String)> = match active {
                Ok(name) if name == "dump.rdb" => None,
                Ok(name) => Some((
                    format!("the restored service loads dbfilename {name:?} instead of dump.rdb"),
                    format!(
                        "the previous dump.rdb was put back, but the service now loads {name:?} because the configuration still names it; fix the configuration, then restore again"
                    ),
                )),
                Err(error) => Some((
                    format!(
                        "the restored service could not be asked which dump file it loads ({error})"
                    ),
                    "the previous dump.rdb was put back and the service is running again, but which dump file it loads could not be confirmed"
                        .to_string(),
                )),
            };
            if let Some((reason, running_note)) = mismatch {
                return match rollback_redis_restore(
                    state, name, &def, &bin_dir, port, &data_dir, &log_path, &reason,
                )
                .await
                {
                    Ok(()) => internal_error(id, format!("{reason}; {running_note}")),
                    Err(message) => internal_error(id, message),
                };
            }
            // Success: the safety copy is no longer needed.
            let data_dir = data_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(db::redis_restore_safety_path(&data_dir));
            })
            .await;
            Response::success(id, json!({"name": name, "file": file, "restored": true}))
        }
        Err(message) => {
            let reason = format!("restored dump did not start ({message})");
            match rollback_redis_restore(
                state, name, &def, &bin_dir, port, &data_dir, &log_path, &reason,
            )
            .await
            {
                Ok(()) => internal_error(
                    id,
                    format!(
                        "restored dump did not start: {message}; the previous data was restored and the service is running again"
                    ),
                ),
                Err(message) => internal_error(id, message),
            }
        }
    }
}

/// Remove a directory, treating a missing directory as success:
/// a retried uninstall after a partial cleanup must not fail on
/// what is already gone. Any other error fails the caller.
fn remove_dir_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("failed to remove {}: {error}", path.display())),
    }
}

/// Same NotFound-tolerant rule for a single file (the service log).
fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("failed to remove {}: {error}", path.display())),
    }
}

/// Remove the directories a failed install created: the data dir
/// always (unless it was reused from a previous install: deleting
/// it would destroy data the operator deliberately kept), the
/// binary dir only for archive installs (a system install's
/// binaries belong to the OS package manager). Runs on a blocking
/// thread: the trees are large.
async fn remove_db_install_dirs(
    source: &str,
    binary_dir: &Path,
    data_dir: &Path,
    keep_data_dir: bool,
) -> Result<(), String> {
    let binary_dir = binary_dir.to_path_buf();
    let data_dir = data_dir.to_path_buf();
    let source = source.to_string();
    tokio::task::spawn_blocking(move || {
        if !db::is_system_source(&source) {
            remove_dir_if_exists(&binary_dir)?;
        }
        if !keep_data_dir {
            remove_dir_if_exists(&data_dir)?;
        }
        Ok(())
    })
    .await
    .map_err(|error| format!("install cleanup task failed: {error}"))?
}

/// Stage the previous leaf pair on a blocking thread: staging
/// copies the key and restricts it with `icacls` on Windows,
/// which runs several synchronous processes and must not block
/// the async dispatch worker. The cert guard stays held across
/// the await, so no other secure/unsecure can interleave with
/// the staging, the creation, or the restore.
async fn stash_leaf_blocking(certs: PathBuf, domain: String) -> io::Result<StashedLeaf> {
    tokio::task::spawn_blocking(move || stash_leaf(&certs, &domain))
        .await
        .map_err(|error| io::Error::other(format!("certificate staging task failed: {error}")))?
}

/// Restore a staged pair on a blocking thread, for the same
/// reason: restoring re-restricts the key with `icacls`. A
/// successful restore consumes the staged copies; a failed one
/// keeps them, and the paths are returned alongside the error
/// so the caller can name them in its message.
async fn restore_stashed_leaf(
    stashed: StashedLeaf,
    certs: PathBuf,
    domain: String,
) -> (io::Result<()>, Vec<PathBuf>) {
    let staged_paths: Vec<PathBuf> =
        stashed.staged_paths().iter().map(|path| path.to_path_buf()).collect();
    let result = tokio::task::spawn_blocking(move || {
        let result = stashed.restore(&certs, &domain);
        if result.is_ok() {
            stashed.discard();
        }
        result
    })
    .await
    .map_err(|error| io::Error::other(format!("certificate restore task failed: {error}")));
    match result {
        Ok(result) => (result, staged_paths),
        Err(error) => (Err(error), staged_paths),
    }
}

fn staged_paths_text(paths: &[PathBuf]) -> String {
    paths.iter().map(|path| path.display().to_string()).collect::<Vec<_>>().join(", ")
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The result of classifying a service for `services.start` /
/// `services.stop` (R6-C1): the store read guard plus the
/// database lock when the target is a managed database service.
/// Both guards borrow `DaemonState`; the struct exists so the
/// classify -> lock -> revalidate sequence (R4-R7, R5-R7) lives
/// in one place instead of being duplicated between the two
/// handlers, and so a future handler cannot get the order wrong.
struct ClassifiedService<'a> {
    /// The store read guard. Held through the supervisor call on
    /// the plain path; on the managed path it is the RETAKEN
    /// guard (the classification guard was released before
    /// `state.db` was taken, lock order db -> store).
    store: tokio::sync::RwLockReadGuard<'a, StateStore>,
    /// The database lock, present only while the target is still
    /// a managed database service. `revalidate` drops it when the
    /// service is no longer managed (R5-C5).
    db_lock: Option<tokio::sync::MutexGuard<'a, ()>>,
    /// Whether the target was managed at classification time.
    managed: bool,
}

impl ClassifiedService<'_> {
    /// Revalidate under the database lock: the service could have
    /// been uninstalled between the classification and the lock. A
    /// service that no longer exists is refused by the caller; one
    /// that exists but is no longer managed is a plain service now.
    /// That is reachable, not impossible: `db.uninstall` can
    /// complete and `services.create` can re-add the same name
    /// while this call waits on the db lock (R5-C5), so the lock
    /// is dropped and the call proceeds without it. The store
    /// guard is kept, so the plain path still holds it through
    /// the supervisor call (R5-R7).
    fn revalidate(&mut self, name: &str) {
        if self.managed && self.store.db_service(name).is_none() {
            self.db_lock.take();
        }
    }
}

/// Classify a service name for `services.start` / `services.stop`
/// (R6-C1): refuse an unregistered name at classification (R5-C2),
/// then take `state.db` only for a managed database service, with
/// the classification guard released first (lock order
/// db -> store -> supervisor, R5-R7). A plain service never waits
/// behind a database lifecycle operation holding `state.db`
/// (R4-R7), and the returned guard is held through the supervisor
/// call, so `db.install` cannot register and start a service with
/// this name in between and have the call run without `state.db`.
/// `services.remove` needs the store write lock, so it cannot
/// interleave either.
async fn classify_service<'a>(
    state: &'a DaemonState,
    name: &str,
) -> Result<ClassifiedService<'a>, String> {
    let store = state.store.read().await;
    let managed = match store.service(name) {
        Some(_) => store.db_service(name).is_some(),
        None => return Err(format!("service {name:?} does not exist")),
    };
    let (store, db_lock) = if managed {
        drop(store);
        let db_lock = state.db.lock().await;
        (state.store.read().await, Some(db_lock))
    } else {
        (store, None)
    };
    Ok(ClassifiedService { store, db_lock, managed })
}

#[allow(clippy::too_many_lines)]
async fn dispatch(request: Request, state: Arc<DaemonState>) -> Response {
    if request.jsonrpc != "2.0" {
        return Response::error(request.id, -32600, "invalid JSON-RPC version");
    }
    match request.method.as_str() {
        "system.status" => Response::success(
            request.id,
            json!({
                "name": "Universal Herd", "version": env!("CARGO_PKG_VERSION"),
                "protocol": PROTOCOL_VERSION, "status": "running", "platform": std::env::consts::OS,
            }),
        ),
        "system.shutdown" => {
            // The desktop calls this on exit when it started the
            // daemon, so an installer can replace herd.exe (a running
            // executable is locked on Windows). The response is
            // written first: exit on a task after a short delay, so
            // the caller sees the success instead of a dropped
            // connection. State is already persisted atomically on
            // every mutation, so no save is needed here. Supervised
            // services are stopped before the exit: they run in their
            // own process groups with no parent-death signal, so an
            // exit without stopping them would orphan them.
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                let mut supervisor = state.supervisor.lock().await;
                supervisor.stop_all().await;
                std::process::exit(0);
            });
            Response::success(request.id, json!({"shutdown": true}))
        }
        "projects.scan" => {
            let path = request.params.get("path").and_then(|v| v.as_str()).map(PathBuf::from);
            let Some(path) = path else {
                return invalid_params(request.id, "params.path is required");
            };
            let depth =
                request.params.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(3) as usize;
            match scan_projects(&path, depth) {
                Ok(projects) => Response::success(request.id, json!({"projects": projects})),
                Err(error) => internal_error(request.id, format!("project scan failed: {error}")),
            }
        }
        "projects.park" => {
            let path = match canonical_dir(&request, "path") {
                Ok(path) => path,
                Err(response) => return response,
            };
            let path = path_string(&path);
            // R7-C1: take the wire lock before the store write,
            // so a `db.wire_env` revalidation cannot slip
            // between this mutation and the write (see the
            // `wire` field docs). Held only across the apply.
            let _wire_guard = state.wire.lock().await;
            let mut store = state.store.write().await;
            match store.apply(|s| s.park(&path)) {
                Ok(()) => Response::success(request.id, json!({"path": path, "parked": true})),
                Err(error) => state_error(request.id, error),
            }
        }
        "projects.unpark" => {
            let path = match required_str(&request, "path") {
                Ok(raw) => path_string(&stored_dir(Path::new(raw))),
                Err(response) => return response,
            };
            // R7-C1: take the wire lock before the store write
            // (see the `wire` field docs and `projects.park`).
            let _wire_guard = state.wire.lock().await;
            let mut store = state.store.write().await;
            match store.apply(|s| s.unpark(&path)) {
                Ok(()) => Response::success(request.id, json!({"path": path, "parked": false})),
                Err(error) => state_error(request.id, error),
            }
        }
        "projects.link" => {
            let path = match canonical_dir(&request, "path") {
                Ok(path) => path,
                Err(response) => return response,
            };
            let domain = match required_str(&request, "domain").and_then(|raw| {
                normalize_domain(raw).map_err(|error| state_error(request.id.clone(), error))
            }) {
                Ok(domain) => domain,
                Err(response) => return response,
            };
            let path = path_string(&path);
            // R7-C1: take the wire lock before the store write
            // (see the `wire` field docs and `projects.park`).
            let _wire_guard = state.wire.lock().await;
            let mut store = state.store.write().await;
            match store.apply(|s| s.link(&path, domain.clone())) {
                Ok(()) => Response::success(request.id, json!({"path": path, "domain": domain})),
                Err(error) => state_error(request.id, error),
            }
        }
        "projects.unlink" => {
            let path = match required_str(&request, "path") {
                Ok(raw) => path_string(&stored_dir(Path::new(raw))),
                Err(response) => return response,
            };
            // R7-C1: take the wire lock before the store write
            // (see the `wire` field docs and `projects.park`).
            let _wire_guard = state.wire.lock().await;
            let mut store = state.store.write().await;
            match store.apply(|s| s.unlink(&path)) {
                Ok(()) => Response::success(request.id, json!({"path": path, "linked": false})),
                Err(error) => state_error(request.id, error),
            }
        }
        "projects.list" => {
            let depth =
                request.params.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(3) as usize;
            let store = state.store.read().await;
            let found = known_projects(&store, depth);
            // The running service names, once: `serving` is derived
            // from running services (design section 5.2), not new
            // state. Same rule as `route_target`: a running service
            // whose workdir is the project, declaring a port. Not
            // limited to kind "php": a user's own service (a Node
            // server, say) also serves the project through the
            // proxy, and is honestly reported as serving.
            let mut supervisor = state.supervisor.lock().await;
            let running: std::collections::HashSet<String> =
                supervisor.running_names().into_iter().collect();
            let mut projects = Vec::with_capacity(found.len());
            for (p, domain, source) in &found {
                let runtime = store
                    .runtime_pin(&path_string(&p.path))
                    .map(|pin| json!({"runtime": pin.runtime, "version": pin.version}));
                let serving = store
                    .state
                    .services
                    .iter()
                    .find(|def| {
                        def.kind.as_deref() != Some(reverb::REVERB_KIND)
                            && def.port.is_some()
                            && running.contains(&def.name)
                            && def
                                .workdir
                                .as_deref()
                                .is_some_and(|workdir| same_project(Path::new(workdir), &p.path))
                    })
                    .map(|def| json!({"port": def.port}));
                // Generic serve: the exact command a Node.js or
                // Python project would run, shown before first serve.
                // Null for other kinds and when no script exists.
                let serve_command = if p.kind == "Node.js" {
                    node_start_script(&p.path).ok().map(|script| node_serve_command(&script))
                } else if p.kind == "Python" {
                    python_plan(&p.path).ok().map(|plan| plan.display())
                } else {
                    None
                };
                // Reverb (protocol 1.21): per Laravel project
                // status for the desktop row. Null for other
                // kinds. `port` is the stored definition port,
                // null before the first start.
                let reverb_status = if p.kind == "PHP" {
                    let def = store.state.services.iter().find(|def| {
                        def.kind.as_deref() == Some(reverb::REVERB_KIND)
                            && def
                                .workdir
                                .as_deref()
                                .is_some_and(|workdir| same_project(Path::new(workdir), &p.path))
                    });
                    let detected = reverb::reverb_detected(&p.path);
                    json!({
                        "laravel": env::looks_like_laravel(&p.path),
                        "detected": detected,
                        "running": def.is_some_and(|def| running.contains(&def.name)),
                        "port": def.and_then(|def| def.port),
                        "install_hint": if detected { Value::Null } else { json!(reverb::REVERB_INSTALL_HINT) },
                    })
                } else {
                    Value::Null
                };
                projects.push(json!({
                    "name": p.name, "path": p.path, "kind": p.kind, "manifest": p.manifest,
                    "domain": domain, "source": source, "runtime": runtime, "serving": serving,
                    "serve_command": serve_command, "reverb": reverb_status,
                }));
            }
            Response::success(
                request.id,
                json!({
                    "projects": projects,
                    // The configured park roots exactly as stored,
                    // including roots with no project yet: the
                    // desktop renders these directly instead of
                    // deriving them from project paths.
                    "parked_paths": store.state.parked_paths,
                }),
            )
        }
        "runtimes.list" => {
            let (installs, defaults) = {
                let store = state.store.read().await;
                (store.state.runtime_installs.clone(), store.state.runtime_defaults.clone())
            };
            let detected = detect_runtimes_herd_aware(&state).await;
            let mut runtimes: Vec<Value> = Vec::new();
            for info in detected {
                // `source` is registry-driven, not path-driven: a
                // version the daemon installed (even through the
                // system package manager) is "herd", a version it
                // never touched is "system". A binary with no
                // registry row of its own is still "herd" when it
                // lives in a Herd install's bin dir: npm ships
                // inside a Herd Node archive, so its parent dir
                // is the Node row's bin dir even though npm itself
                // has no row.
                let info_bin_dir = info
                    .path
                    .as_ref()
                    .map(|binary| {
                        Path::new(binary)
                            .parent()
                            .map(|parent| parent.to_path_buf())
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                let source = if installs
                    .iter()
                    .any(|install| install.runtime == info.name && install.version == info.version)
                    || installs.iter().any(|install| {
                        bin_dir_for_install(
                            &install.source,
                            &install.runtime,
                            Path::new(&install.path),
                        ) == info_bin_dir
                    }) {
                    "herd"
                } else {
                    "system"
                };
                runtimes.push(json!({
                    "name": info.name,
                    "display": info.display,
                    "binary": info.binary,
                    "path": info.path,
                    "version": info.version,
                    "source": source,
                }));
            }
            // A system-manager row points at a shared bin dir
            // whose binary the package manager can upgrade in
            // place: after PHP 8.3.36 -> 8.3.37 the stale row
            // would be listed next to the live version, both
            // pointing at the same binary. Probe each recorded
            // path once (in a blocking task: the probe runs the
            // binary) and list a system-manager row only when
            // the version there still matches the row.
            let system_versions: std::collections::HashSet<(String, String)> = {
                let rows: Vec<(String, String, PathBuf)> = installs
                    .iter()
                    .filter(|install| {
                        install.source == SOURCE_SYSTEM_MANAGER
                            && !runtimes.iter().any(|runtime| {
                                runtime["name"] == install.runtime
                                    && runtime["version"] == install.version
                            })
                    })
                    .map(|install| {
                        let binary = binary_path_for_install(
                            &install.source,
                            &install.runtime,
                            Path::new(&install.path),
                        );
                        (install.runtime.clone(), install.version.clone(), binary)
                    })
                    .filter(|(_, _, binary)| binary.exists())
                    .collect();
                tokio::task::spawn_blocking(move || {
                    let mut live = std::collections::HashSet::new();
                    for (runtime, version, binary) in rows {
                        let bin_dir =
                            binary.parent().map(|parent| parent.to_path_buf()).unwrap_or_default();
                        let probed = detect_runtimes_in(std::slice::from_ref(&bin_dir));
                        if probed.iter().any(|info| info.name == runtime && info.version == version)
                        {
                            live.insert((runtime, version));
                        }
                    }
                    live
                })
                .await
                .unwrap_or_default()
            };
            // Registry rows whose binary was not detected (the
            // probe failed, or the binary was removed by hand):
            // report them anyway when the binary still exists, so
            // the row stays visible and `runtimes.uninstall` can
            // clean it up. A row whose binary is gone is not
            // reported; reinstalling that version upserts the row.
            for install in &installs {
                if runtimes.iter().any(|runtime| {
                    runtime["name"] == install.runtime && runtime["version"] == install.version
                }) {
                    continue;
                }
                let binary = binary_path_for_install(
                    &install.source,
                    &install.runtime,
                    Path::new(&install.path),
                );
                if !binary.exists() {
                    continue;
                }
                if install.source == SOURCE_SYSTEM_MANAGER
                    && !system_versions
                        .contains(&(install.runtime.clone(), install.version.clone()))
                {
                    continue;
                }
                let spec = known_runtime(&install.runtime);
                runtimes.push(json!({
                    "name": install.runtime,
                    "display": spec.map(|spec| spec.display).unwrap_or(&install.runtime),
                    "binary": spec.map(|spec| spec.binary).unwrap_or(&install.runtime),
                    "path": binary,
                    "version": install.version,
                    "source": "herd",
                }));
            }
            let defaults: serde_json::Map<String, Value> = defaults
                .iter()
                .map(|default| (default.runtime.clone(), Value::String(default.version.clone())))
                .collect();
            Response::success(request.id, json!({"runtimes": runtimes, "defaults": defaults}))
        }
        "runtimes.install" => {
            let runtime = match required_str(&request, "runtime") {
                Ok(runtime) => runtime.to_string(),
                Err(response) => return response,
            };
            let version = match optional_version_param(&request) {
                Ok(version) => version,
                Err(response) => return response,
            };
            let action = match install_plan(&runtime, version.as_deref(), InstallEnv::detect()) {
                Ok(action) => action,
                Err(message) => return internal_error(request.id, message),
            };
            match action {
                InstallAction::ViaRustup { toolchain } => {
                    let toolchain_for_query = toolchain.clone();
                    let installed = tokio::task::spawn_blocking(move || {
                        let output = std::process::Command::new("rustup")
                            .args(["toolchain", "install", &toolchain])
                            .output();
                        match output {
                            Ok(output) if output.status.success() => Ok(()),
                            Ok(output) => {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                Err(stderr
                                    .lines()
                                    .last()
                                    .unwrap_or("rustup failed")
                                    .trim()
                                    .to_string())
                            }
                            Err(error) => Err(format!("cannot run rustup: {error}")),
                        }
                    })
                    .await;
                    match installed {
                        Ok(Ok(())) => {}
                        Ok(Err(message)) => return internal_error(request.id, message),
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("install task failed: {error}"),
                            );
                        }
                    }
                    // Report the version that was actually installed, not the
                    // daemon's active compiler: `RUSTUP_TOOLCHAIN` can make
                    // re-detection report a different toolchain than the one
                    // just installed.
                    let version = match version {
                        Some(requested) => {
                            report_installed_version(Some(requested), &toolchain_for_query, None)
                        }
                        None => {
                            let toolchain = toolchain_for_query.clone();
                            let queried = tokio::task::spawn_blocking(move || {
                                let rustup = find_program("rustup", &path_dirs())?;
                                query_toolchain_version(&rustup, &toolchain)
                            })
                            .await
                            .unwrap_or_default();
                            report_installed_version(None, &toolchain_for_query, queried)
                        }
                    };
                    Response::success(
                        request.id,
                        json!({"runtime": runtime, "version": version, "installed": true}),
                    )
                }
                InstallAction::ViaNodeArchive { requested } => {
                    let config_dir = state.config_dir().to_path_buf();
                    let result = tokio::task::spawn_blocking(move || {
                        install_node(
                            &config_dir,
                            &requested,
                            &InstallUrls::default(),
                            &RustlsHttpClient::new(),
                        )
                    })
                    .await;
                    let installed = match result {
                        Ok(Ok(installed)) => installed,
                        Ok(Err(message)) => return internal_error(request.id, message),
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("install task failed: {error}"),
                            );
                        }
                    };
                    match record_installed(&state, installed).await {
                        Ok(installed) => Response::success(
                            request.id,
                            json!({"runtime": installed.runtime, "version": installed.version, "installed": true, "path": installed.path}),
                        ),
                        Err(message) => internal_error(request.id, message),
                    }
                }
                InstallAction::ViaPhpZip { requested } => {
                    let config_dir = state.config_dir().to_path_buf();
                    let result =
                        tokio::task::spawn_blocking(move || -> Result<Installed, String> {
                            let installed = install_php_windows(
                                &config_dir,
                                &requested,
                                &InstallUrls::default(),
                                &RustlsHttpClient::new(),
                            )?;
                            // Design section 4.2: a PHP install also
                            // provisions composer.phar. It runs before
                            // the registry row is recorded, so a phar
                            // failure leaves no half-installed row; the
                            // retry adopts the PHP directory that is
                            // already in place.
                            ensure_composer_phar(
                                &config_dir,
                                &InstallUrls::default(),
                                &RustlsHttpClient::new(),
                            )
                            .map_err(|error| {
                                format!(
                                    "{error}; PHP itself is installed at {}",
                                    installed.path.display()
                                )
                            })?;
                            Ok(installed)
                        })
                        .await;
                    let installed = match result {
                        Ok(Ok(installed)) => installed,
                        Ok(Err(message)) => return internal_error(request.id, message),
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("install task failed: {error}"),
                            );
                        }
                    };
                    match record_installed(&state, installed).await {
                        Ok(installed) => Response::success(
                            request.id,
                            json!({"runtime": installed.runtime, "version": installed.version, "installed": true, "path": installed.path}),
                        ),
                        Err(message) => internal_error(request.id, message),
                    }
                }
                InstallAction::ViaSystemManager { manager, package, requested } => {
                    let config_dir = state.config_dir().to_path_buf();
                    let result =
                        tokio::task::spawn_blocking(move || -> Result<Installed, String> {
                            let installed = install_php_system(&requested, manager, &package)?;
                            // Same composer.phar provisioning as the zip
                            // arm (design section 4.2), before the
                            // registry row is recorded.
                            ensure_composer_phar(
                                &config_dir,
                                &InstallUrls::default(),
                                &RustlsHttpClient::new(),
                            )
                            .map_err(|error| {
                                format!(
                                    "{error}; PHP itself is installed at {}",
                                    installed.path.display()
                                )
                            })?;
                            Ok(installed)
                        })
                        .await;
                    let installed = match result {
                        Ok(Ok(installed)) => installed,
                        Ok(Err(message)) => return internal_error(request.id, message),
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("install task failed: {error}"),
                            );
                        }
                    };
                    match record_installed(&state, installed).await {
                        Ok(installed) => Response::success(
                            request.id,
                            json!({"runtime": installed.runtime, "version": installed.version, "installed": true, "path": installed.path}),
                        ),
                        Err(message) => internal_error(request.id, message),
                    }
                }
            }
        }
        "runtimes.uninstall" => {
            let runtime = match required_str(&request, "runtime") {
                Ok(runtime) => runtime.to_string(),
                Err(response) => return response,
            };
            let version = match required_str(&request, "version") {
                Ok(version) => version.to_string(),
                Err(response) => return response,
            };
            // One runtime-operation lock for the whole handler
            // (see the `runtimes` field): a `set_runtime` pin
            // cannot commit after the check below but before the
            // removal.
            let _runtime_lock = state.runtimes.lock().await;
            // Resolve the request against the registry: an exact
            // match wins; otherwise a minor/major prefix ("8.3",
            // "22") matches when it names exactly one row.
            let install = {
                let store = state.store.read().await;
                let exact = store
                    .state
                    .runtime_installs
                    .iter()
                    .find(|install| install.runtime == runtime && install.version == version);
                match exact {
                    Some(install) => Some(install.clone()),
                    None => {
                        let prefix = format!("{version}.");
                        let matches: Vec<&RuntimeInstall> = store
                            .state
                            .runtime_installs
                            .iter()
                            .filter(|install| {
                                install.runtime == runtime && install.version.starts_with(&prefix)
                            })
                            .collect();
                        if matches.len() == 1 {
                            Some(matches[0].clone())
                        } else if matches.is_empty() {
                            None
                        } else {
                            let versions: Vec<&str> =
                                matches.iter().map(|install| install.version.as_str()).collect();
                            return invalid_params(
                                request.id,
                                format!(
                                    "version {version:?} of {runtime} matches several installed versions ({}); uninstall one full version at a time",
                                    versions.join(", ")
                                ),
                            );
                        }
                    }
                }
            };
            let install = match install {
                Some(install) => install,
                None => {
                    return invalid_params(
                        request.id,
                        format!(
                            "runtime {runtime} version {version} is not installed by Herd; install it with `runtimes.install` first"
                        ),
                    );
                }
            };
            // A version a project pins cannot be removed under it.
            // A pin with no version means "whatever is installed":
            // it blocks removal only when this is the last
            // installed version of the runtime, because with
            // another version left the pin still resolves.
            {
                let store = state.store.read().await;
                if let Some(pin) = store.state.runtime_pins.iter().find(|pin| {
                    pin.runtime == runtime
                        && (pin.version.as_deref() == Some(install.version.as_str())
                            || (pin.version.is_none()
                                && !store.state.runtime_installs.iter().any(|other| {
                                    other.runtime == runtime && other.version != install.version
                                })))
                }) {
                    return invalid_params(
                        request.id,
                        format!(
                            "version {} of {runtime} is pinned by project {}; clear the pin with `projects.clear_runtime` first",
                            install.version, pin.path
                        ),
                    );
                }
                // A minor default ("22") protects the patch it
                // resolves to: the unique installed version of
                // that line. It protects nothing when the line is
                // ambiguous (two patches): the default is already
                // broken there, and blocking the uninstall would
                // trap the repair (uninstall one patch).
                let default_uses = |default: &RuntimeDefault, version: &str| {
                    default.version == version
                        || version.starts_with(&format!("{}.", default.version))
                };
                if let Some(default) = store.state.runtime_defaults.iter().find(|default| {
                    default.runtime == runtime
                        && default_uses(default, &install.version)
                        && !store.state.runtime_installs.iter().any(|other| {
                            other.runtime == runtime
                                && other.version != install.version
                                && default_uses(default, &other.version)
                        })
                }) {
                    return invalid_params(
                        request.id,
                        format!(
                            "version {} of {runtime} is the global default; clear the default before uninstalling",
                            default.version
                        ),
                    );
                }
            }
            // A pin or default for another runtime can still
            // depend on this install through a companion binary
            // (npm inside a Node archive): the same-runtime guard
            // above cannot see it. Refuse while the removal would
            // break that pin or default. No probing when no other
            // runtime has a pin or default at all.
            let companion_block = {
                let store = state.store.read().await;
                let has_other_ref =
                    store.state.runtime_pins.iter().any(|pin| pin.runtime != runtime)
                        || store
                            .state
                            .runtime_defaults
                            .iter()
                            .any(|default| default.runtime != runtime);
                if !has_other_ref {
                    None
                } else {
                    let installs = store.state.runtime_installs.clone();
                    let pins = store.state.runtime_pins.clone();
                    let defaults = store.state.runtime_defaults.clone();
                    drop(store);
                    let detected = detect_runtimes_path_only().await;
                    let companions = detect_runtimes_companions(&state).await;
                    companion_dependency_blocks_removal(
                        &installs,
                        &defaults,
                        &pins,
                        &detected,
                        &companions,
                        &install,
                    )
                }
            };
            if let Some(reason) = companion_block {
                return invalid_params(request.id, reason);
            }
            // System-manager installs belong to the OS package
            // manager: the daemon removes only its row, never the
            // files, and tells the operator how to remove the
            // package itself.
            let files_kept = install.source == SOURCE_SYSTEM_MANAGER;
            if !files_kept {
                let root = runtimes_root(state.config_dir());
                let dir = Path::new(&install.path);
                if !dir.starts_with(&root) {
                    return internal_error(
                        request.id,
                        format!(
                            "refusing to delete {}: it is outside the runtimes directory {}",
                            dir.display(),
                            root.display()
                        ),
                    );
                }
                if dir.exists() {
                    let dir = dir.to_path_buf();
                    let display = dir.display().to_string();
                    let removed =
                        tokio::task::spawn_blocking(move || fs::remove_dir_all(&dir)).await;
                    match removed {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            return internal_error(
                                request.id,
                                format!(
                                    "could not remove {display}: {error}; the registry row was left in place"
                                ),
                            );
                        }
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("uninstall task failed: {error}"),
                            );
                        }
                    }
                }
            }
            let mut store = state.store.write().await;
            match store.apply(|s| s.remove_runtime_install(&runtime, &install.version)) {
                Ok(()) => Response::success(
                    request.id,
                    json!({"runtime": runtime, "version": install.version, "uninstalled": true, "files_kept": files_kept}),
                ),
                Err(error) => state_error(request.id, error),
            }
        }
        "runtimes.use" => {
            let runtime = match required_str(&request, "runtime") {
                Ok(runtime) => runtime.to_string(),
                Err(response) => return response,
            };
            if known_runtime(&runtime).is_none() {
                return invalid_params(
                    request.id,
                    format!(
                        "unknown runtime {runtime:?}; known runtimes: {}",
                        known_runtime_names().join(", ")
                    ),
                );
            }
            let version = match optional_version_param(&request) {
                Ok(version) => version,
                Err(response) => return response,
            };
            // One runtime-operation lock for the whole handler
            // (see the `runtimes` field): a default cannot be set
            // for a version an uninstall is removing.
            let _runtime_lock = state.runtimes.lock().await;
            match version {
                Some(wanted) => {
                    // The default must name an installed version:
                    // a default pointing at nothing would fail
                    // every later resolution instead of failing
                    // here, clearly. The stored string is verbatim
                    // ("8.4"); it resolves at resolve-time.
                    let installs = {
                        let store = state.store.read().await;
                        store.state.runtime_installs.clone()
                    };
                    // PATH-only: a Herd install must not shadow
                    // the system version this validation is about.
                    // Companions (binaries in registered bin
                    // dirs, e.g. npm inside a Herd Node archive)
                    // are consulted too, so a default naming one
                    // is not rejected as not installed.
                    let detected = detect_runtimes_path_only().await;
                    let companions = detect_runtimes_companions(&state).await;
                    // Resolve on a blocking thread: for a
                    // system-manager row the probe runs the
                    // binary, and a Tokio worker must not block
                    // on a child process.
                    let runtime_for_resolve = runtime.clone();
                    let wanted_for_resolve = wanted.clone();
                    let resolved = tokio::task::spawn_blocking(move || {
                        resolve_installed_version(
                            &installs,
                            &detected,
                            &companions,
                            &runtime_for_resolve,
                            &wanted_for_resolve,
                        )
                    })
                    .await;
                    let resolved = match resolved {
                        Ok(resolved) => resolved,
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("resolve task failed: {error}"),
                            );
                        }
                    };
                    match resolved {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            return invalid_params(
                                request.id,
                                format!(
                                    "version {wanted:?} of {runtime} is not installed; install it with `runtimes.install`"
                                ),
                            );
                        }
                        Err(error) => return resolve_error(request.id, error),
                    }
                    let mut store = state.store.write().await;
                    match store.apply(|s| {
                        s.set_runtime_default(RuntimeDefault {
                            runtime: runtime.clone(),
                            version: wanted.clone(),
                        })
                    }) {
                        Ok(()) => Response::success(
                            request.id,
                            json!({"runtime": runtime, "version": wanted}),
                        ),
                        Err(error) => state_error(request.id, error),
                    }
                }
                None => {
                    let mut store = state.store.write().await;
                    match store.apply(|s| s.clear_runtime_default(&runtime)) {
                        Ok(()) => Response::success(
                            request.id,
                            json!({"runtime": runtime, "version": Value::Null}),
                        ),
                        Err(error) => state_error(request.id, error),
                    }
                }
            }
        }
        "runtimes.which" => {
            let path = match canonical_dir(&request, "path") {
                Ok(path) => path,
                Err(response) => return response,
            };
            let runtime = match required_str(&request, "runtime") {
                Ok(runtime) => runtime.to_string(),
                Err(response) => return response,
            };
            if known_runtime(&runtime).is_none() {
                return invalid_params(
                    request.id,
                    format!(
                        "unknown runtime {runtime:?}; known runtimes: {}",
                        known_runtime_names().join(", ")
                    ),
                );
            }
            // Read-only: no runtime-operation lock (same as
            // `runtimes.list`). The path need not be a known
            // project: without a pin the resolution falls through
            // to the default and the system version.
            let (installs, defaults, pin) = {
                let store = state.store.read().await;
                // The same known-project list `projects.serve`
                // uses, so the pin walk stops at the same project
                // in both places (PR #36 G4a).
                let known = known_projects(&store, KNOWN_SCAN_DEPTH);
                let known_paths: Vec<PathBuf> =
                    known.iter().map(|(project, _, _)| project.path.clone()).collect();
                (
                    store.state.runtime_installs.clone(),
                    store.state.runtime_defaults.clone(),
                    pin_for_nearest_project(&store.state.runtime_pins, &known_paths, &path),
                )
            };
            // PATH-only: the system step (§4.4 step 4) must see
            // the real system versions, not a Herd install
            // shadowing them. Companions (binaries in registered
            // bin dirs) are consulted for the pin and default
            // steps only, so a pin naming one resolves even when
            // it is absent from PATH.
            let detected = detect_runtimes_path_only().await;
            let companions = detect_runtimes_companions(&state).await;
            // Resolve on a blocking thread (see `runtimes.use`):
            // the system-manager probe runs the binary.
            let runtime_for_resolve = runtime.clone();
            let resolved = tokio::task::spawn_blocking(move || {
                resolve_runtime_for_project(
                    &installs,
                    &defaults,
                    pin.as_ref(),
                    &detected,
                    &companions,
                    &runtime_for_resolve,
                )
            })
            .await;
            let resolved = match resolved {
                Ok(resolved) => resolved,
                Err(error) => {
                    return internal_error(request.id, format!("resolve task failed: {error}"));
                }
            };
            match resolved {
                Ok(resolved) => Response::success(
                    request.id,
                    json!({
                        "path": path,
                        "runtime": runtime,
                        "binary": resolved.binary,
                        "version": resolved.version,
                        "source": resolved.source,
                        "via": resolved.via,
                    }),
                ),
                Err(error) => resolve_error(request.id, error),
            }
        }
        "projects.set_runtime" => {
            let path = match canonical_dir(&request, "path") {
                Ok(path) => path,
                Err(response) => return response,
            };
            let runtime = match required_str(&request, "runtime") {
                Ok(runtime) => runtime.to_string(),
                Err(response) => return response,
            };
            if known_runtime(&runtime).is_none() {
                return invalid_params(
                    request.id,
                    format!(
                        "unknown runtime {runtime:?}; known runtimes: {}",
                        known_runtime_names().join(", ")
                    ),
                );
            }
            let version = match optional_version_param(&request) {
                Ok(version) => version,
                Err(response) => return response,
            };
            // One runtime-operation lock for the whole handler
            // (see the `runtimes` field): the pin commit below
            // cannot interleave with an uninstall's check and
            // removal of the same version.
            let _runtime_lock = state.runtimes.lock().await;
            {
                let store = state.store.read().await;
                let depth = KNOWN_SCAN_DEPTH;
                if !known_projects(&store, depth).iter().any(|(p, _, _)| p.path == path) {
                    return invalid_params(
                        request.id,
                        format!(
                            "path {} is not a known project; park or link it first",
                            path.display()
                        ),
                    );
                }
            }
            if let Some(wanted) = &version {
                let detected = detect_runtimes_herd_aware(&state).await;
                match detected.iter().find(|r| r.name == runtime) {
                    None => {
                        return invalid_params(
                            request.id,
                            format!(
                                "runtime {runtime:?} is not installed on this machine; install it with `runtimes.install` (e.g. `herd runtimes install {runtime}`)"
                            ),
                        );
                    }
                    Some(found) if found.version != *wanted => {
                        return invalid_params(
                            request.id,
                            format!(
                                "version {wanted:?} of {runtime} is not installed (installed version is {}); install it with `runtimes.install`",
                                found.version
                            ),
                        );
                    }
                    Some(_) => {}
                }
            }
            let pin = RuntimePin {
                path: path_string(&path),
                runtime: runtime.clone(),
                version: version.clone(),
            };
            let mut store = state.store.write().await;
            match store.apply(|s| s.set_runtime_pin(pin)) {
                Ok(()) => Response::success(
                    request.id,
                    json!({"path": path, "runtime": runtime, "version": version}),
                ),
                Err(error) => state_error(request.id, error),
            }
        }
        "projects.clear_runtime" => {
            // Clearing must also work after the directory was deleted,
            // so resolve the stored path without requiring it to exist.
            let path = match required_str(&request, "path") {
                Ok(raw) => path_string(&stored_dir(Path::new(raw))),
                Err(response) => return response,
            };
            let mut store = state.store.write().await;
            match store.apply(|s| s.clear_runtime_pin(&path)) {
                Ok(()) => Response::success(request.id, json!({"path": path, "pinned": false})),
                Err(error) => state_error(request.id, error),
            }
        }
        "projects.serve" => {
            let path = match canonical_dir(&request, "path") {
                Ok(path) => path,
                Err(response) => return response,
            };
            // One runtime-operation lock for the whole handler (see
            // the `runtimes` field): the resolve + create + start
            // cannot interleave with an uninstall removing the
            // resolved version.
            let _runtime_lock = state.runtimes.lock().await;
            // A known project with a domain, same check as
            // `projects.set_runtime`.
            let (domain, pin, kind) = {
                let store = state.store.read().await;
                let found = known_projects(&store, KNOWN_SCAN_DEPTH);
                let Some((project, domain, _)) =
                    found.iter().find(|(p, _, _)| same_project(&p.path, &path))
                else {
                    return invalid_params(
                        request.id,
                        format!(
                            "path {} is not a known project; park or link it first",
                            path.display()
                        ),
                    );
                };
                let Some(domain) = domain.clone() else {
                    return invalid_params(
                        request.id,
                        format!(
                            "project {} has no domain; link it with `projects.link` first",
                            path.display()
                        ),
                    );
                };
                let known_paths: Vec<PathBuf> =
                    found.iter().map(|(project, _, _)| project.path.clone()).collect();
                let pin = pin_for_nearest_project(&store.state.runtime_pins, &known_paths, &path);
                (domain, pin, project.kind.clone())
            };
            // Generic serve: PHP, Node.js, and Python. Other
            // kinds have no safe default command yet, so refuse
            // and name the kind instead of guessing.
            let runtime_name = match kind.as_str() {
                "PHP" => "php",
                "Node.js" => "node",
                "Python" => "python",
                other => {
                    return invalid_params(
                        request.id,
                        format!(
                            "project {} is a {other} project; `projects.serve` serves PHP, Node.js, and Python projects",
                            path.display()
                        ),
                    );
                }
            };
            // A pin to another runtime is not silently ignored:
            // the pin must match the project kind, so say so.
            if let Some(pin) = &pin
                && pin.runtime != runtime_name
            {
                let pinned = match &pin.version {
                    Some(version) => format!("{} {version}", pin.runtime),
                    None => format!("{} (default)", pin.runtime),
                };
                return invalid_params(
                    request.id,
                    format!(
                        "project {} is pinned to {pinned}; `projects.serve` serves this {kind} project with {runtime_name}, clear the pin with `projects.clear_runtime` first",
                        path.display()
                    ),
                );
            }
            // Node.js: resolve the start script before anything
            // else. No script means refuse. Never guess a file.
            let node_script = if runtime_name == "node" {
                match node_start_script(&path) {
                    Ok(script) => Some(script),
                    Err(message) => return invalid_params(request.id, message),
                }
            } else {
                None
            };
            // Python: resolve the entry plan the same way. No
            // marker means refuse. Never guess a file.
            let python = if runtime_name == "python" {
                match python_plan(&path) {
                    Ok(plan) => Some(plan),
                    Err(message) => return invalid_params(request.id, message),
                }
            } else {
                None
            };
            // A project venv beats PATH for Python, because it
            // holds the project dependencies. An explicit pin
            // beats the venv. The venv path needs no runtime
            // resolution, so serve straight from it.
            if let Some(plan) = &python
                && pin.is_none()
                && let Some(binary) = venv_python(&path)
            {
                let serve = GenericServe {
                    kind: "python",
                    runtime: "python",
                    version: None,
                    binary,
                    command: plan.display(),
                    extra_env: vec![("PYTHONUNBUFFERED".to_string(), "1".to_string())],
                };
                let plan = plan.clone();
                return serve_generic_project(
                    &state,
                    request.id,
                    &path,
                    &domain,
                    serve,
                    move |port| plan.args(port),
                )
                .await;
            }
            // Resolve php via section 4.4, same pattern as
            // `runtimes.which`: PATH-only detection + companions,
            // resolve on a blocking thread (the system-manager
            // probe runs the binary).
            let (installs, defaults) = {
                let store = state.store.read().await;
                (store.state.runtime_installs.clone(), store.state.runtime_defaults.clone())
            };
            let detected = detect_runtimes_path_only().await;
            let companions = detect_runtimes_companions(&state).await;
            let resolved = match tokio::task::spawn_blocking(move || {
                resolve_runtime_for_project(
                    &installs,
                    &defaults,
                    pin.as_ref(),
                    &detected,
                    &companions,
                    runtime_name,
                )
            })
            .await
            {
                Ok(Ok(resolved)) => resolved,
                Ok(Err(error)) => return resolve_error(request.id, error),
                Err(error) => {
                    return internal_error(request.id, format!("resolve task failed: {error}"));
                }
            };
            if let Some(script) = node_script {
                let Some(npm) = npm_binary(&resolved.binary) else {
                    return internal_error(
                        request.id,
                        format!(
                            "npm not found next to {} or on PATH; install Node.js with npm first",
                            resolved.binary.display()
                        ),
                    );
                };
                let serve = GenericServe {
                    kind: "node",
                    runtime: "node",
                    version: Some(resolved.version.clone()),
                    binary: npm,
                    command: node_serve_command(&script),
                    extra_env: Vec::new(),
                };
                return serve_generic_project(
                    &state,
                    request.id,
                    &path,
                    &domain,
                    serve,
                    move |_| vec!["run".to_string(), script.clone()],
                )
                .await;
            }
            if let Some(plan) = python {
                // No venv, or an explicit pin: the resolved
                // Python binary runs the plan.
                let serve = GenericServe {
                    kind: "python",
                    runtime: "python",
                    version: Some(resolved.version.clone()),
                    binary: resolved.binary.clone(),
                    command: plan.display(),
                    extra_env: vec![("PYTHONUNBUFFERED".to_string(), "1".to_string())],
                };
                return serve_generic_project(
                    &state,
                    request.id,
                    &path,
                    &domain,
                    serve,
                    move |port| plan.args(port),
                )
                .await;
            }
            let name = php_service_name(&domain);
            // Dumps (v0.4.0, Q13): a site with capture ON gets
            // the prepend arg in its `php -S` invocation. Read
            // before the store write lock below (lock order:
            // dumps, then store, then supervisor), and write the
            // bootstrap here so a hand-deleted file cannot leave
            // a serve with a dangling prepend.
            let capturing = state.dumps_state().lock().await.is_capturing(&domain);
            let capture_bootstrap = if capturing {
                match dumps::ensure_bootstrap(state.config_dir()).await {
                    Ok(path) => Some(path),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("cannot write the dump bootstrap: {error}"),
                        );
                    }
                }
            } else {
                None
            };
            if name.len() > MAX_SERVICE_NAME_LEN {
                return invalid_params(
                    request.id,
                    format!(
                        "domain {domain:?} is too long to serve: the service name {name:?} exceeds {MAX_SERVICE_NAME_LEN} characters"
                    ),
                );
            }
            let path_text = path_string(&path);
            let mut last_error = String::new();
            for _attempt in 0..SERVE_PORT_ATTEMPTS {
                let port = match free_loopback_port().await {
                    Ok(port) => port,
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("cannot allocate a port: {error}"),
                        );
                    }
                };
                // Add + start under the store write lock (lock
                // order: store, then supervisor, as in
                // `services.start`), so a concurrent serve sees
                // the definition and fails cleanly instead of
                // racing the start. The router is written here
                // too, after the conflict checks: a rejected
                // serve must not touch the running project's
                // router, and unserve (which takes the same
                // locks) cannot delete a router serve just
                // wrote.
                let started = {
                    let mut store = state.store.write().await;
                    let mut supervisor = state.supervisor.lock().await;
                    if supervisor.is_running(&name) {
                        let port = store
                            .service(&name)
                            .and_then(|def| def.port)
                            .map(|port| format!(" (port {port})"))
                            .unwrap_or_default();
                        return invalid_params(
                            request.id,
                            format!(
                                "project {} is already serving at http://{domain}{port}",
                                path.display()
                            ),
                        );
                    }
                    // A stale definition from an earlier serve
                    // (the daemon was restarted, or a previous
                    // serve crashed): it names this project and
                    // this kind, so it is ours to replace.
                    // Anything else with the same name belongs
                    // to the user. Only the ownership is decided
                    // here; the removal happens after the router
                    // is written, so a failed write leaves the
                    // definition in place (round 9 C9-4).
                    let stale = if let Some(existing) = store.service(&name) {
                        let ours = existing.kind.as_deref() == Some("php")
                            && existing
                                .workdir
                                .as_deref()
                                .is_some_and(|workdir| same_project(Path::new(workdir), &path));
                        if ours {
                            true
                        } else {
                            return invalid_params(
                                request.id,
                                format!(
                                    "service {name:?} already exists; remove it with `services.remove` first"
                                ),
                            );
                        }
                    } else {
                        false
                    };
                    // The synthesized router (PR #36 F4a): only
                    // when a front controller exists; without one
                    // `php -S` serves statics directly and no router
                    // is needed. Written here, after the
                    // already-serving and ownership checks but
                    // before the stale definition is removed, and
                    // under the same locks unserve takes: a
                    // rejected serve must not touch the running
                    // project's router (round 8 R1), a failed
                    // write leaves the stale definition in place
                    // (round 9 C9-4), and unserve cannot delete a
                    // router serve just wrote (round 8 R2).
                    // Written once per attempt, so a retry
                    // rewrites the same deterministic content.
                    let docroot = php_docroot(&path);
                    let router = match php_router(&docroot) {
                        Some(_) => {
                            match write_synthesized_router(
                                state.config_dir(),
                                &name,
                                &docroot,
                                &domain,
                            ) {
                                Ok(path) => Some(path),
                                Err(error) => {
                                    return internal_error(
                                        request.id,
                                        format!("cannot write the synthesized router: {error}"),
                                    );
                                }
                            }
                        }
                        None => None,
                    };
                    // Remove the stale definition now that the
                    // router is written. If this fails, the
                    // router just written has no definition to
                    // serve, so remove it too (best-effort, like
                    // the add_service error arm below).
                    if stale && let Err(error) = store.apply(|s| s.remove_service(&name)) {
                        let _ = remove_synthesized_router(state.config_dir(), &name);
                        return state_error(request.id, error);
                    }
                    let def = php_service_def(
                        &path,
                        &domain,
                        &resolved.binary,
                        port,
                        router.as_deref(),
                        capture_bootstrap.as_deref(),
                    );
                    match store.apply(|s| s.add_service(def.clone())) {
                        Ok(()) => match supervisor.start(&def).await {
                            Ok(_) => Ok(()),
                            Err(message) => {
                                // Roll the definition back so a
                                // failed serve leaves nothing
                                // behind to trap the next attempt,
                                // and remove the synthesized
                                // router written for this attempt
                                // for the same reason.
                                let rollback = store.apply(|s| s.remove_service(&name));
                                let mut rollback_error =
                                    rollback.err().map(|error| error.to_string());
                                if router.is_some()
                                    && let Err(error) =
                                        remove_synthesized_router(state.config_dir(), &name)
                                {
                                    let text =
                                        format!("could not remove the synthesized router: {error}");
                                    rollback_error = Some(match rollback_error {
                                        Some(existing) => format!("{existing}; {text}"),
                                        None => text,
                                    });
                                }
                                Err((message, rollback_error))
                            }
                        },
                        Err(error) => {
                            // A failed state save must not leave
                            // the router behind (round 8 C2).
                            let _ = remove_synthesized_router(state.config_dir(), &name);
                            return state_error(request.id, error);
                        }
                    }
                };
                match started {
                    Ok(()) => {
                        return Response::success(
                            request.id,
                            json!({
                                "path": path_text, "domain": domain,
                                "url": format!("http://{domain}"),
                                "port": port, "runtime": "php", "version": resolved.version,
                                "note": "php -S is a single-threaded development server; concurrent requests queue.",
                            }),
                        );
                    }
                    Err((message, rollback_error)) => {
                        last_error = match rollback_error {
                            Some(rollback) => format!(
                                "{message} (also failed to remove the service definition: {rollback})"
                            ),
                            None => message,
                        };
                        // Retry with a fresh port: the usual cause
                        // is a collision in the window between the
                        // port allocation and the php bind (design
                        // section 6.1). A non-port failure surfaces
                        // unchanged after the last attempt.
                    }
                }
            }
            internal_error(
                request.id,
                format!(
                    "could not start php -S after {SERVE_PORT_ATTEMPTS} attempts; last error: {last_error}"
                ),
            )
        }
        "projects.unserve" => {
            // Unserve must also work after the directory was
            // deleted, so resolve the stored path without
            // requiring it to exist (same as `projects.unlink`).
            let path = match required_str(&request, "path") {
                Ok(raw) => path_string(&stored_dir(Path::new(raw))),
                Err(response) => return response,
            };
            // Find the serve definitions by workdir, not by
            // domain: the domain is unrecoverable for a deleted
            // parked project, and a project linked twice can
            // have two serve definitions on one workdir.
            let mut store = state.store.write().await;
            let mut supervisor = state.supervisor.lock().await;
            let names: Vec<String> = store
                .state
                .services
                .iter()
                .filter(|def| {
                    matches!(def.kind.as_deref(), Some("php") | Some("node") | Some("python"))
                        && def.workdir.as_deref().is_some_and(|workdir| {
                            same_project(Path::new(workdir), Path::new(&path))
                        })
                })
                .map(|def| def.name.clone())
                .collect();
            for name in &names {
                if supervisor.is_running(name)
                    && let Err(message) = supervisor.stop(name).await
                {
                    return internal_error(
                        request.id,
                        format!("cannot stop service {name:?}: {message}"),
                    );
                }
                if let Err(error) = store.apply(|s| s.remove_service(name)) {
                    return state_error(request.id, error);
                }
                // Best-effort: a pre-F4a serve never wrote a
                // router file, and an orphaned one is inert
                // once the definition is gone.
                let _ = remove_synthesized_router(state.config_dir(), name);
            }
            Response::success(request.id, json!({"path": path, "serving": false}))
        }
        "domains.secure" => {
            let domain = match required_str(&request, "domain").and_then(|raw| {
                normalize_domain(raw).map_err(|error| state_error(request.id.clone(), error))
            }) {
                Ok(domain) => domain,
                Err(response) => return response,
            };
            {
                let store = state.store.read().await;
                if !known_domains(&store, KNOWN_SCAN_DEPTH).iter().any(|d| d == &domain) {
                    return invalid_params(
                        request.id,
                        format!(
                            "domain {domain:?} is not linked to any project; link a project first with projects.link"
                        ),
                    );
                }
            }
            let openssl = match find_program("openssl", &path_dirs()) {
                Some(path) => path,
                None => {
                    return internal_error(
                        request.id,
                        "openssl is not installed; install openssl to create local certificates",
                    );
                }
            };
            let certs = certs_dir(state.config_dir());
            let domain_for_task = domain.clone();
            // Serialize certificate creation per config directory:
            // create_leaf (and ensure_ca) share fixed temp paths, so
            // two concurrent secures could overwrite each other's
            // key/CSR. The guard is held across the blocking call.
            let _cert_guard = state.certs.lock().await;
            // Stash a copy of the previous pair first: create_leaf
            // installs the new pair before the record is saved, so
            // without this a failed save would destroy the pair that
            // was working before the call. Staging runs on a
            // blocking thread (it restricts the staged key with
            // `icacls` on Windows); the guard above stays held
            // across the await.
            let stashed = match stash_leaf_blocking(certs.clone(), domain.clone()).await {
                Ok(stashed) => stashed,
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("cannot stage the previous certificate: {error}"),
                    );
                }
            };
            let created = tokio::task::spawn_blocking(move || {
                create_leaf(&certs, &domain_for_task, &openssl)
            })
            .await;
            let expires_at = match created {
                Ok(Ok(expires_at)) => expires_at,
                Ok(Err(message)) => {
                    stashed.discard();
                    return internal_error(request.id, message);
                }
                Err(error) => {
                    stashed.discard();
                    return internal_error(request.id, format!("certificate task failed: {error}"));
                }
            };
            let record = DomainCert {
                domain: domain.clone(),
                cert_file: leaf_crt_file_name(&domain),
                key_file: leaf_key_file_name(&domain),
                created_at: unix_secs(SystemTime::now()),
                expires_at,
                issuer: CA_ISSUER.to_string(),
            };
            let mut store = state.store.write().await;
            match store.apply(|s| {
                s.upsert_domain(record);
                Ok(())
            }) {
                Ok(()) => {
                    stashed.discard();
                    Response::success(
                        request.id,
                        json!({"domain": domain, "secured": true, "expires_at": expires_at, "issuer": CA_ISSUER}),
                    )
                }
                Err(error) => {
                    // The new pair is installed but the record did
                    // not persist: remove the new pair and put the
                    // previous pair back, so the domain keeps
                    // serving the old certificate instead of losing
                    // TLS entirely. The restore runs on a blocking
                    // thread (it re-restricts the key with `icacls`
                    // on Windows).
                    let certs = certs_dir(state.config_dir());
                    let _ = remove_leaf(&certs, &domain);
                    match restore_stashed_leaf(stashed, certs, domain.clone()).await {
                        (Ok(()), _) => state_error(request.id, error),
                        (Err(restore_error), staged_paths) => internal_error(
                            request.id,
                            format!(
                                "certificate record did not persist and the previous certificate could not be restored: {restore_error}; staged copy kept at {}",
                                staged_paths_text(&staged_paths)
                            ),
                        ),
                    }
                }
            }
        }
        "domains.unsecure" => {
            let domain = match required_str(&request, "domain").and_then(|raw| {
                normalize_domain(raw).map_err(|error| state_error(request.id.clone(), error))
            }) {
                Ok(domain) => domain,
                Err(response) => return response,
            };
            let certs = certs_dir(state.config_dir());
            // Stage a copy of the pair first, then delete the live
            // files, then remove the record: when the record save
            // fails, the staged copy is put back, so a failed
            // unsecure never leaves the record pointing at files
            // that are already gone.
            let _cert_guard = state.certs.lock().await;
            let stashed = match stash_leaf_blocking(certs.clone(), domain.clone()).await {
                Ok(stashed) => stashed,
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("cannot stage the certificate files: {error}"),
                    );
                }
            };
            if let Err(error) = remove_leaf(&certs, &domain) {
                // `remove_leaf` deletes the key first: a failure on
                // the crt leaves the key already gone, so restore
                // the pair from the stash instead of discarding the
                // only backup while the record still points at it.
                // When the restore itself fails, keep the staged
                // copy and name its path, like the save-failure
                // branch in `domains.secure`. The restore runs on
                // a blocking thread (it re-restricts the key with
                // `icacls` on Windows).
                return match restore_stashed_leaf(stashed, certs, domain.clone()).await {
                    (Ok(()), _) => internal_error(
                        request.id,
                        format!("cannot delete certificate files: {error}"),
                    ),
                    (Err(restore_error), staged_paths) => internal_error(
                        request.id,
                        format!(
                            "cannot delete certificate files: {error}; the previous certificate could not be restored: {restore_error}; staged copy kept at {}",
                            staged_paths_text(&staged_paths)
                        ),
                    ),
                };
            }
            let mut store = state.store.write().await;
            match store.apply(|s| s.remove_domain(&domain)) {
                Ok(()) => {
                    stashed.discard();
                    Response::success(request.id, json!({"domain": domain, "secured": false}))
                }
                Err(error) => match restore_stashed_leaf(stashed, certs, domain.clone()).await {
                    (Ok(()), _) => state_error(request.id, error),
                    (Err(restore_error), staged_paths) => internal_error(
                        request.id,
                        format!(
                            "certificate record did not persist and the certificate files could not be restored: {restore_error}; staged copy kept at {}",
                            staged_paths_text(&staged_paths)
                        ),
                    ),
                },
            }
        }
        "domains.list" => {
            // Read under the certs lock, in the same order as the
            // mutation paths (`domains.secure`/`unsecure` lock
            // certs, then the store): otherwise a re-secure that
            // already installed a new pair but has not saved its
            // record yet makes list report the old expiry as the
            // current one.
            let _cert_guard = state.certs.lock().await;
            let store = state.store.read().await;
            let certs = certs_dir(state.config_dir());
            let known = known_projects(&store, KNOWN_SCAN_DEPTH);
            let mut domains: Vec<(String, String)> = Vec::new();
            for (project, domain, _) in &known {
                if let Some(domain) = domain {
                    let entry = (domain.clone(), path_string(&project.path));
                    if !domains.contains(&entry) {
                        domains.push(entry);
                    }
                }
            }
            domains.sort();
            let out: Vec<Value> = domains
                .iter()
                .map(|(domain, project)| {
                    let record = store.domain_cert(domain);
                    let secured = record.is_some_and(|_| leaf_exists(&certs, domain));
                    json!({
                        "domain": domain, "project": project,
                        "secured": secured,
                        "expires_at": if secured { record.map(|r| r.expires_at) } else { None },
                        "issuer": if secured { record.map(|r| r.issuer.clone()) } else { None },
                    })
                })
                .collect();
            Response::success(request.id, json!({"domains": out}))
        }
        "services.list" => {
            let defs = {
                let store = state.store.read().await;
                store.state.services.clone()
            };
            let mut supervisor = state.supervisor.lock().await;
            let mut out = Vec::new();
            for def in &defs {
                let status = supervisor.status(&def.name);
                let healthy = supervisor.healthy(def).await;
                out.push(json!({
                    "name": def.name, "command": def.command, "args": def.args,
                    "port": def.port, "workdir": def.workdir, "kind": def.kind,
                    "env": def.env,
                    "status": status,
                    "pid": supervisor.pid(&def.name),
                    "started_at": supervisor.started_at(&def.name).map(unix_secs),
                    "healthy": healthy,
                    "last_exit_code": supervisor.last_exit_code(&def.name),
                }));
            }
            Response::success(request.id, json!({"services": out}))
        }
        "services.create" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            if let Err(error) = validate_service_name(&name) {
                return state_error(request.id, error);
            }
            let command =
                request.params.get("command").and_then(|v| v.as_str()).map(str::to_string);
            let catalog = catalog_default(&name);
            let (command, kind) = match (command, catalog) {
                (Some(command), _) => (command, None),
                (None, Some((binary, _))) => (binary.to_string(), Some(name.clone())),
                (None, None) => {
                    return invalid_params(
                        request.id,
                        "params.command is required (or use a known service name: postgres, mysql, redis, mailpit)",
                    );
                }
            };
            let args: Vec<String> = request
                .params
                .get("args")
                .and_then(|v| v.as_array())
                .map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let port = match request.params.get("port") {
                Some(Value::Null) | None => catalog.map(|(_, port)| port),
                Some(value) => match value.as_u64() {
                    Some(port) if (1..=65535).contains(&port) => Some(port as u16),
                    _ => return invalid_params(request.id, "params.port must be 1-65535"),
                },
            };
            let workdir = match request.params.get("workdir").and_then(|v| v.as_str()) {
                Some(dir) => match resolve_service_workdir(dir) {
                    Ok(workdir) => Some(workdir),
                    Err(message) => return invalid_params(request.id, message),
                },
                None => None,
            };
            let def = ServiceDef { name, command, args, port, workdir, kind, env: Vec::new() };
            let mut store = state.store.write().await;
            match store.apply(|s| s.add_service(def.clone())) {
                Ok(()) => Response::success(request.id, serde_json::to_value(def).unwrap()),
                Err(error) => state_error(request.id, error),
            }
        }
        "services.start" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            // R6-C1: classify + lock + revalidate live in one
            // helper (`classify_service`): classify first
            // (R4-R7), the guard held through the supervisor
            // call on the plain path, released before `state.db`
            // and retaken on the managed path (R5-R7), ghost
            // refused at classification (R5-C2).
            let mut classified = match classify_service(&state, &name).await {
                Ok(classified) => classified,
                Err(message) => return invalid_params(request.id, message),
            };
            let def = match classified.store.service(&name) {
                Some(def) => def.clone(),
                None => {
                    return invalid_params(request.id, format!("service {name:?} does not exist"));
                }
            };
            classified.revalidate(&name);
            let mut supervisor = state.supervisor.lock().await;
            match supervisor.start(&def).await {
                Ok(pid) => Response::success(
                    request.id,
                    json!({"name": name, "pid": pid, "status": "running"}),
                ),
                Err(message) if message.contains("already running") => {
                    invalid_params(request.id, message)
                }
                Err(message) => internal_error(request.id, message),
            }
        }
        "services.stop" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            // R6-C1: same helper as `services.start`. A name
            // that is not registered is refused at classification
            // (R5-C2). If the service vanished entirely between
            // classification and here, only possible on the
            // managed path where the guard was released, the
            // supervisor reports the unknown service itself.
            let mut classified = match classify_service(&state, &name).await {
                Ok(classified) => classified,
                Err(message) => return invalid_params(request.id, message),
            };
            classified.revalidate(&name);
            let mut supervisor = state.supervisor.lock().await;
            match supervisor.stop(&name).await {
                Ok(code) => Response::success(
                    request.id,
                    json!({"name": name, "status": "stopped", "exit_code": code}),
                ),
                Err(message) => invalid_params(request.id, message),
            }
        }
        "services.remove" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            // Same lock order as `services.start` (store, then
            // supervisor): the running check and the definition removal
            // are atomic with respect to a concurrent start, so a
            // removed service can never keep running without a
            // definition.
            let log_path = {
                let mut store = state.store.write().await;
                let mut supervisor = state.supervisor.lock().await;
                if store.db_service(&name).is_some() {
                    return invalid_params(
                        request.id,
                        format!(
                            "service {name:?} is a managed database; remove it with db.uninstall"
                        ),
                    );
                }
                if supervisor.is_running(&name) {
                    return invalid_params(
                        request.id,
                        format!("service {name:?} is running; stop it first"),
                    );
                }
                if let Err(error) = store.apply(|s| s.remove_service(&name)) {
                    return state_error(request.id, error);
                }
                supervisor.log_path(&name)
            };
            let _ = fs::remove_file(log_path);
            Response::success(request.id, json!({"name": name, "removed": true}))
        }
        "services.logs" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            let store = state.store.read().await;
            if store.service(&name).is_none() {
                return invalid_params(request.id, format!("service {name:?} does not exist"));
            }
            let supervisor = state.supervisor.lock().await;
            // Live tail (protocol 1.18): an explicit byte offset
            // reads only what was appended since. No offset keeps
            // the old tail behavior and reports where a follow
            // client should start.
            if let Some(offset) = request.params.get("offset").and_then(|v| v.as_u64()) {
                match supervisor.logs_since(&name, offset) {
                    Ok((lines, next_offset, truncated)) => Response::success(
                        request.id,
                        json!({"name": name, "lines": lines, "next_offset": next_offset, "truncated": truncated}),
                    ),
                    Err(error) => internal_error(request.id, format!("cannot read logs: {error}")),
                }
            } else {
                let lines =
                    request.params.get("lines").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
                let lines = lines.clamp(1, 1000);
                match supervisor.logs(&name, lines) {
                    Ok((lines, next_offset)) => Response::success(
                        request.id,
                        json!({"name": name, "lines": lines, "next_offset": next_offset, "truncated": false}),
                    ),
                    Err(error) => internal_error(request.id, format!("cannot read logs: {error}")),
                }
            }
        }
        "proxy.routes" => {
            let routes = proxy::current_routes(&state).await;
            Response::success(request.id, json!({"routes": routes}))
        }
        "proxy.start" => {
            let port = match request.params.get("port") {
                Some(Value::Null) | None => proxy::DEFAULT_PROXY_PORT,
                Some(value) => match value.as_u64() {
                    Some(port) if (1..=65535).contains(&port) => port as u16,
                    _ => return invalid_params(request.id, "params.port must be 1-65535"),
                },
            };
            // TLS is on by default (443); an explicit null disables
            // it, so an unprivileged `proxy.start` on a custom HTTP
            // port keeps working without a TLS listener.
            let tls_port = match request.params.get("tls_port") {
                Some(Value::Null) => None,
                None => Some(tls::DEFAULT_TLS_PORT),
                Some(value) => match value.as_u64() {
                    Some(port) if (1..=65535).contains(&port) => Some(port as u16),
                    _ => {
                        return invalid_params(
                            request.id,
                            "params.tls_port must be 1-65535 or null",
                        );
                    }
                },
            };
            let mut slot = state.proxy.lock().await;
            if let Some(handle) = slot.as_ref() {
                if handle.is_terminated() {
                    // The listener gave up after repeated accept
                    // errors: reap the dead handle so a fresh proxy
                    // can start instead of refusing forever. Drop
                    // the slot lock while the old handle drains:
                    // holding it would block `proxy.status` (and a
                    // concurrent `proxy.stop`) for the whole drain.
                    // Re-check the slot after re-locking: another
                    // start may have won it while we were draining.
                    let old = slot.take().unwrap();
                    drop(slot);
                    old.stop().await;
                    slot = state.proxy.lock().await;
                    if slot.is_some() {
                        return internal_error(
                            request.id,
                            "proxy is already running; stop it first with proxy.stop",
                        );
                    }
                } else {
                    return internal_error(
                        request.id,
                        "proxy is already running; stop it first with proxy.stop",
                    );
                }
            }
            match proxy::start_proxy(Arc::clone(&state), port, tls_port).await {
                Ok(handle) => {
                    let started_at = unix_secs(handle.started_at);
                    let tls_port = handle.tls_port;
                    *slot = Some(handle);
                    Response::success(
                        request.id,
                        json!({"running": true, "port": port, "tls_port": tls_port, "started_at": started_at}),
                    )
                }
                Err(message) => internal_error(request.id, message),
            }
        }
        "proxy.stop" => {
            // Take the handle out and drop the slot lock before
            // draining: `stop` waits for the connections to finish
            // (up to the grace period), and holding the lock that
            // whole time would block `proxy.status` and a
            // concurrent `proxy.start`.
            let handle = {
                let mut slot = state.proxy.lock().await;
                let Some(handle) = slot.take() else {
                    return invalid_params(request.id, "proxy is not running");
                };
                handle
            };
            let port = handle.port;
            let tls_port = handle.tls_port;
            handle.stop().await;
            Response::success(
                request.id,
                json!({"running": false, "port": port, "tls_port": tls_port}),
            )
        }
        "proxy.status" => {
            let slot = state.proxy.lock().await;
            match slot.as_ref() {
                // A terminated listener is reported as not running:
                // the old code kept reporting running: true after the
                // accept loop had died.
                Some(handle) if !handle.is_terminated() => Response::success(
                    request.id,
                    json!({"running": true, "port": handle.port, "tls_port": handle.tls_port, "started_at": unix_secs(handle.started_at)}),
                ),
                _ => Response::success(
                    request.id,
                    json!({"running": false, "port": null, "tls_port": null, "started_at": null}),
                ),
            }
        }
        "dns.start" => {
            // Validation order matters: the port, the upstream
            // port, and the already-running check all run before
            // the system upstream is resolved. Resolving it first
            // gave the wrong error on machines without a
            // resolv.conf nameserver (Windows): a second start
            // reported "cannot determine the system DNS resolver"
            // instead of "already running", and a bad
            // upstream_port reported -32010 instead of -32602.
            let port = match request.params.get("port") {
                Some(Value::Null) | None => dns::DEFAULT_DNS_PORT,
                Some(value) => match value.as_u64() {
                    Some(port) if (1..=65535).contains(&port) => port as u16,
                    _ => return invalid_params(request.id, "params.port must be 1-65535"),
                },
            };
            let explicit_upstream = match request.params.get("upstream") {
                Some(Value::Null) | None => None,
                Some(value) => {
                    match value.as_str().and_then(|text| text.parse::<std::net::IpAddr>().ok()) {
                        Some(upstream) => Some(upstream),
                        None => {
                            return invalid_params(
                                request.id,
                                "params.upstream must be an IP address",
                            );
                        }
                    }
                }
            };
            let upstream_port = match request.params.get("upstream_port") {
                Some(Value::Null) | None => 53,
                Some(value) => match value.as_u64() {
                    Some(port) if (1..=65535).contains(&port) => port as u16,
                    _ => {
                        return invalid_params(request.id, "params.upstream_port must be 1-65535");
                    }
                },
            };
            let mut slot = state.dns.lock().await;
            if let Some(handle) = slot.as_ref() {
                if handle.is_finished() {
                    // The server task died on its own: reap the dead
                    // handle so a fresh DNS server can start.
                    let old = slot.take().unwrap();
                    old.stop().await;
                } else {
                    return internal_error(
                        request.id,
                        "dns is already running; stop it first with dns.stop",
                    );
                }
            }
            let upstream = match explicit_upstream {
                Some(upstream) => upstream,
                None => match dns::system_upstream() {
                    Some(upstream) => upstream,
                    None => {
                        return internal_error(
                            request.id,
                            "cannot determine the system DNS resolver from /etc/resolv.conf; pass params.upstream explicitly, e.g. your router address or 8.8.8.8",
                        );
                    }
                },
            };
            // A self-loop must never start: with the upstream
            // set to 127.0.0.1 and the upstream port equal to
            // the listener port, the forwarder sends every
            // non-.test query to its own listener, which
            // forwards it again. The 2s timeout ends each wait
            // but does not stop the chain, and the daemon
            // exhausts tasks, sockets, or ephemeral ports until
            // dns.stop. Loopback upstreams on other ports stay
            // valid (a fake upstream in tests, a local resolver
            // on another port).
            if upstream == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                && upstream_port == port
            {
                return internal_error(
                    request.id,
                    "upstream 127.0.0.1 with upstream_port equal to port points at this DNS listener; pass a different upstream or upstream_port",
                );
            }
            match dns::start_dns(Arc::clone(&state), port, upstream, upstream_port).await {
                Ok(handle) => {
                    let started_at = unix_secs(handle.started_at);
                    let answer = json!({
                        "running": true, "port": port, "started_at": started_at,
                        "upstream": upstream.to_string(), "upstream_port": upstream_port,
                    });
                    *slot = Some(handle);
                    Response::success(request.id, answer)
                }
                Err(message) => internal_error(request.id, message),
            }
        }
        "dns.stop" => {
            let mut slot = state.dns.lock().await;
            let Some(handle) = slot.take() else {
                return invalid_params(request.id, "dns is not running");
            };
            let port = handle.port;
            handle.stop().await;
            Response::success(request.id, json!({"running": false, "port": port}))
        }
        "dns.status" => {
            let domains = dns::answered_domains(&state).await.len();
            let slot = state.dns.lock().await;
            match slot.as_ref() {
                Some(handle) if !handle.is_finished() => Response::success(
                    request.id,
                    json!({
                        "running": true, "port": handle.port,
                        "started_at": unix_secs(handle.started_at),
                        "upstream": handle.upstream.to_string(),
                        "upstream_port": handle.upstream_port, "domains": domains,
                    }),
                ),
                _ => Response::success(
                    request.id,
                    json!({
                        "running": false, "port": null, "started_at": null,
                        "upstream": null, "upstream_port": null, "domains": domains,
                    }),
                ),
            }
        }
        "dns.install" => match tokio::task::spawn_blocking(dns::install_resolver).await {
            Ok(Ok((method, detail))) => Response::success(
                request.id,
                json!({"installed": true, "method": method.as_str(), "detail": detail}),
            ),
            Ok(Err(message)) => internal_error(request.id, message),
            Err(error) => internal_error(request.id, format!("install task failed: {error}")),
        },
        "dns.uninstall" => match tokio::task::spawn_blocking(dns::uninstall_resolver).await {
            Ok(Ok((method, detail))) => Response::success(
                request.id,
                json!({"installed": false, "method": method.as_str(), "detail": detail}),
            ),
            Ok(Err(message)) => internal_error(request.id, message),
            Err(error) => internal_error(request.id, format!("uninstall task failed: {error}")),
        },
        // Trust install/uninstall run on a blocking thread: they
        // shell out to the OS trust store (update-ca-certificates,
        // security, PowerShell) and must not block the RPC loop.
        // The CLI asks for explicit confirmation before calling
        // these; the daemon itself does not prompt.
        "trust.install" => {
            let config_dir = state.config_dir().to_path_buf();
            // Serialize against `trust.uninstall`: the whole
            // operation, refresh included, runs under one lock.
            // Take `certs` first (C-10, lock order certs, then
            // trust): `install_ca_trust` reads `ca.crt`, which
            // `domains.secure` writes non-atomically under
            // `certs` while generating the CA.
            let _cert_guard = state.certs.lock().await;
            let _trust_guard = state.trust.lock().await;
            match tokio::task::spawn_blocking(move || trust::install_ca_trust(&config_dir)).await {
                Ok(Ok((method, detail))) => Response::success(
                    request.id,
                    json!({"installed": true, "method": method.as_str(), "detail": detail}),
                ),
                Ok(Err(message)) => internal_error(request.id, message),
                Err(error) => internal_error(request.id, format!("install task failed: {error}")),
            }
        }
        "trust.uninstall" => {
            let config_dir = state.config_dir().to_path_buf();
            // Serialize against `trust.install`: the whole
            // operation, refresh included, runs under one lock.
            // Take `certs` first, same order as `trust.install`
            // (C-10): uninstall reads `ca.crt` to decide whether
            // the anchor is its own.
            let _cert_guard = state.certs.lock().await;
            let _trust_guard = state.trust.lock().await;
            match tokio::task::spawn_blocking(move || trust::uninstall_ca_trust(&config_dir)).await
            {
                Ok(Ok((method, detail))) => Response::success(
                    request.id,
                    json!({"installed": false, "method": method.as_str(), "detail": detail}),
                ),
                Ok(Err(message)) => internal_error(request.id, message),
                Err(error) => internal_error(request.id, format!("uninstall task failed: {error}")),
            }
        }
        "system.doctor" => {
            let report = dns::doctor_report(&state).await;
            Response::success(request.id, report)
        }
        "db.list" => {
            let services = {
                let store = state.store.read().await;
                (store.state.db_services.clone(), store.state.services.clone())
            };
            let mut supervisor = state.supervisor.lock().await;
            let mut out = Vec::new();
            for service in &services.0 {
                let def = services.1.iter().find(|d| d.name == service.name);
                let healthy = match def {
                    Some(def) => supervisor.healthy(def).await,
                    None => None,
                };
                out.push(json!({
                    "name": service.name,
                    "type": service.db_type,
                    "version": service.version,
                    "binary_dir": service.binary_dir,
                    "data_dir": service.data_dir,
                    "port": service.port,
                    "source": service.source,
                    "autostart": service.autostart,
                    "installed_at": service.installed_at,
                    "status": supervisor.status(&service.name),
                    "pid": supervisor.pid(&service.name),
                    "healthy": healthy,
                }));
            }
            Response::success(request.id, json!({"databases": out}))
        }
        "db.install" => {
            let db_type = match required_str(&request, "type") {
                Ok(db_type) => db_type.to_string(),
                Err(response) => return response,
            };
            if !db::known_db_types().contains(&db_type.as_str()) {
                return invalid_params(
                    request.id,
                    format!(
                        "unknown database type {db_type:?}; known types: {}",
                        db::known_db_types().join(", ")
                    ),
                );
            }
            let version = match optional_version_param(&request) {
                Ok(version) => version,
                Err(response) => return response,
            };
            // Redis has no pinned version: the detected system
            // version is recorded, and `--version` is refused
            // (there is nothing to install a different version
            // of). PostgreSQL and MySQL keep the pinned version.
            let version = if db_type == "redis" {
                if let Some(requested) = version {
                    return invalid_params(
                        request.id,
                        format!(
                            "Redis has no pinned version; do not pass --version ({requested:?}), the detected system version is recorded instead"
                        ),
                    );
                }
                String::new()
            } else {
                match version {
                    Some(requested) => {
                        if Some(requested.as_str()) != pinned_version(&db_type) {
                            return invalid_params(
                                request.id,
                                format!(
                                    "only version {} is supported for {db_type} in v1; refusing {requested:?}",
                                    pinned_version(&db_type)
                                        .expect("known type has a pinned version")
                                ),
                            );
                        }
                        requested
                    }
                    None => pinned_version(&db_type)
                        .expect("known type has a pinned version")
                        .to_string(),
                }
            };
            let autostart = match request.params.get("autostart") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(value)) => *value,
                Some(_) => {
                    return invalid_params(request.id, "params.autostart must be a boolean");
                }
            };
            let name = db_type.clone();
            {
                let store = state.store.read().await;
                if store.db_service(&name).is_some() {
                    return invalid_params(
                        request.id,
                        format!("database service {name:?} is already installed"),
                    );
                }
            }
            {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(&name) {
                    return invalid_params(
                        request.id,
                        format!("database service {name:?} is already running"),
                    );
                }
            }
            let action = match db_install_plan(&db_type) {
                Ok(action) => action,
                Err(message) => return internal_error(request.id, message),
            };
            // One database-lifecycle lock for the whole handler
            // (see the `db` field): the install + register
            // + start cannot interleave with an uninstall
            // removing the same service.
            let _db_lock = state.db.lock().await;
            let config_dir = state.config_dir().to_path_buf();
            let version_for_install = version.clone();
            let db_type_for_install = db_type.clone();
            let installed: DbInstalled = match tokio::task::spawn_blocking(move || {
                match action {
                    DbInstallAction::ViaArchive => match db_type_for_install.as_str() {
                        "postgres" => install_postgres_archive(
                            &config_dir,
                            &version_for_install,
                            &db::DbInstallUrls::default(),
                            &RustlsHttpClient::new(),
                        ),
                        "mysql" => install_mysql_archive(
                            &config_dir,
                            &version_for_install,
                            &db::DbInstallUrls::default(),
                            &RustlsHttpClient::new(),
                        ),
                        // The `known_db_types` gate above keeps
                        // any other type from reaching here.
                        other => Err(format!(
                            "database type {other:?} has no archive install in this build"
                        )),
                    },
                    DbInstallAction::ViaSystemManager => match db_type_for_install.as_str() {
                        "postgres" => install_postgres_system(&config_dir),
                        "redis" => install_redis_system(&config_dir),
                        // The `install_plan` gate above keeps any
                        // other type from reaching here.
                        other => Err(format!(
                            "database type {other:?} has no system install in this build"
                        )),
                    },
                }
            })
            .await
            {
                Ok(Ok(installed)) => installed,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(request.id, format!("install task failed: {error}"));
                }
            };
            let installed_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            // The log path for the failure messages below: after a
            // rollback the service definition is gone, so
            // `services.logs` cannot read it anymore; the path
            // itself is the only pointer to the server's output.
            let log_path = {
                let supervisor = state.supervisor.lock().await;
                supervisor.log_path(&name)
            };
            // First attempt takes the catalog port when it is
            // free; a collision retries with a fresh free port,
            // same shape as `projects.serve`.
            let mut port = preferred_loopback_port(
                default_port(&db_type).expect("known type has a default port"),
            )
            .await;
            let mut last_error = String::new();
            let mut started: Option<u32> = None;
            for _attempt in 0..db::DB_INSTALL_START_ATTEMPTS {
                let def = match db_service_def(
                    &db_type,
                    &db_tools_dir(&installed.source, &installed.binary_dir),
                    &installed.data_dir,
                    port,
                ) {
                    Ok(def) => def,
                    Err(message) => {
                        if let Err(cleanup) = remove_db_install_dirs(
                            &installed.source,
                            &installed.binary_dir,
                            &installed.data_dir,
                            installed.reused_data_dir,
                        )
                        .await
                        {
                            return internal_error(
                                request.id,
                                format!("{message}; install cleanup also failed: {cleanup}"),
                            );
                        }
                        return internal_error(request.id, message);
                    }
                };
                let row = DbService {
                    name: name.clone(),
                    db_type: db_type.clone(),
                    version: installed.version.clone(),
                    binary_dir: installed.binary_dir.to_string_lossy().into_owned(),
                    data_dir: installed.data_dir.to_string_lossy().into_owned(),
                    port,
                    source: installed.source.clone(),
                    autostart,
                    installed_at,
                };
                let result = {
                    let mut store = state.store.write().await;
                    let mut supervisor = state.supervisor.lock().await;
                    if supervisor.is_running(&name) {
                        // The binaries and data dir are already on
                        // disk: remove what this attempt created so
                        // a retry does not trip over the leftovers.
                        // A reused data dir is kept.
                        drop(supervisor);
                        drop(store);
                        if let Err(cleanup) = remove_db_install_dirs(
                            &installed.source,
                            &installed.binary_dir,
                            &installed.data_dir,
                            installed.reused_data_dir,
                        )
                        .await
                        {
                            return internal_error(
                                request.id,
                                format!(
                                    "database service {name:?} is already running; install cleanup also failed: {cleanup}"
                                ),
                            );
                        }
                        return invalid_params(
                            request.id,
                            format!("database service {name:?} is already running"),
                        );
                    }
                    if let Err(error) = store.apply(|s| {
                        s.add_service(def.clone())?;
                        s.set_db_service(row.clone())
                    }) {
                        // The binaries and data dir are on disk
                        // but the registry refused them: remove
                        // what this attempt created so a retry
                        // does not report "already installed".
                        drop(supervisor);
                        drop(store);
                        if let Err(cleanup) = remove_db_install_dirs(
                            &installed.source,
                            &installed.binary_dir,
                            &installed.data_dir,
                            installed.reused_data_dir,
                        )
                        .await
                        {
                            return internal_error(
                                request.id,
                                format!("{error}; install cleanup also failed: {cleanup}"),
                            );
                        }
                        return state_error(request.id, error);
                    }
                    supervisor.start(&def).await
                };
                match result {
                    Ok(pid) => {
                        started = Some(pid);
                        break;
                    }
                    Err(message) => {
                        if let Err(rollback_error) = rollback_db_registration(&state, &name).await {
                            return internal_error(
                                request.id,
                                format!(
                                    "could not start database service {name:?}: {message}; rollback also failed: {rollback_error}"
                                ),
                            );
                        }
                        last_error = message;
                        port = free_loopback_port().await.unwrap_or(port);
                    }
                }
            }
            let Some(mut pid) = started else {
                let cleanup_error = remove_db_install_dirs(
                    &installed.source,
                    &installed.binary_dir,
                    &installed.data_dir,
                    installed.reused_data_dir,
                )
                .await
                .err();
                return internal_error(
                    request.id,
                    match cleanup_error {
                        Some(cleanup) => format!(
                            "could not start database service {name:?}: {last_error}; install cleanup also failed: {cleanup}; check {}",
                            log_path.display()
                        ),
                        None => format!(
                            "could not start database service {name:?}: {last_error}; check {}",
                            log_path.display()
                        ),
                    },
                );
            };
            // The process spawned, but a TCP connect is not
            // readiness: wait for pg_isready / mysqladmin ping
            // before reporting success. A timeout rolls the
            // whole install back (stop, unregister, remove
            // dirs) so a half-installed service never lingers.
            let ready_bin = db_tools_dir(&installed.source, &installed.binary_dir);
            let ready_port = port;
            let ready_name = name.clone();
            let ready_type = db_type.clone();
            let ready = tokio::task::spawn_blocking(move || {
                wait_ready(&ready_name, DB_READY_TIMEOUT, move || {
                    db_ready(&ready_type, &ready_bin, ready_port)
                })
            })
            .await;
            let ready_message = match ready {
                Ok(Ok(())) => None,
                Ok(Err(message)) => Some(message),
                Err(error) => Some(format!("readiness check task failed: {error}")),
            };
            let ready_message = if ready_message.is_none() {
                // Report the PID of the process that is actually
                // running now, not the one the start loop spawned:
                // a concurrent stop + start during readiness can
                // replace the process, and the old PID would be
                // stale (F5). `pid` reaps first, so `None` means
                // the child exited in between.
                let current = {
                    let mut supervisor = state.supervisor.lock().await;
                    supervisor.pid(&name)
                };
                match current {
                    Some(current_pid) => {
                        pid = current_pid;
                        None
                    }
                    None => {
                        Some("database service exited during readiness; check its log".to_string())
                    }
                }
            } else {
                ready_message
            };
            if let Some(message) = ready_message {
                // Roll back under the store write lock first, then
                // the supervisor lock, across the stop, the
                // deregistration, and the dir removal (F6): the old
                // code stopped under the supervisor lock, released
                // it, and only then deregistered, so a concurrent
                // `services.start` could spawn a replacement from
                // the still-registered definition and the rollback
                // would delete the install dirs under the live
                // process. The store write lock blocks that start;
                // the supervisor lock blocks stop/start. Only stop
                // when a child is actually running; if the stop
                // fails, fail closed and deregister nothing, so
                // the live service stays registered.
                let mut store = state.store.write().await;
                let mut supervisor = state.supervisor.lock().await;
                let stop_result = if supervisor.is_running(&name) {
                    supervisor.stop(&name).await
                } else {
                    Ok(None)
                };
                if let Err(stop_error) = stop_result {
                    return internal_error(
                        request.id,
                        format!(
                            "database service {name:?} started but did not become ready: {message}; rollback failed: could not stop the service: {stop_error}; the install was NOT rolled back, check {}",
                            log_path.display()
                        ),
                    );
                }
                if let Err(rollback_error) = deregister_db_service(&mut store, &name) {
                    return internal_error(
                        request.id,
                        format!(
                            "database service {name:?} started but did not become ready: {message}; rollback failed: {rollback_error}; the install was NOT rolled back, check {}",
                            log_path.display()
                        ),
                    );
                }
                if let Err(cleanup) = remove_db_install_dirs(
                    &installed.source,
                    &installed.binary_dir,
                    &installed.data_dir,
                    installed.reused_data_dir,
                )
                .await
                {
                    return internal_error(
                        request.id,
                        format!(
                            "database service {name:?} started but did not become ready: {message}; the install was rolled back but cleanup failed: {cleanup}; check {}",
                            log_path.display()
                        ),
                    );
                }
                return internal_error(
                    request.id,
                    format!(
                        "database service {name:?} started but did not become ready: {message}; the install was rolled back; check {}",
                        log_path.display()
                    ),
                );
            }
            Response::success(
                request.id,
                json!({
                    "name": name, "type": db_type, "version": installed.version,
                    "port": port, "pid": pid, "status": "running", "autostart": autostart,
                }),
            )
        }
        "db.uninstall" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            let delete_data = match request.params.get("delete_data") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(value)) => *value,
                Some(_) => {
                    return invalid_params(request.id, "params.delete_data must be a boolean");
                }
            };
            // One database-lifecycle lock for the whole handler
            // (see the `db` field): the stop + delete +
            // unregister cannot interleave with a client call
            // using this service.
            let _db_lock = state.db.lock().await;
            let service = {
                let store = state.store.read().await;
                match store.db_service(&name) {
                    Some(service) => service.clone(),
                    None => {
                        return invalid_params(
                            request.id,
                            format!("database service {name:?} is not installed by Herd"),
                        );
                    }
                }
            };
            // Stop, delete, and unregister under the store-write
            // + supervisor locks: a `services.start` cannot restart
            // the service between the stop and the removal, and the
            // locks are held across the blocking deletion so the
            // atomicity holds. An uninstall is rare and
            // operator-initiated; a few seconds of contention is
            // worth not deleting dirs under a live process.
            {
                let mut store = state.store.write().await;
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(&name)
                    && let Err(message) = supervisor.stop(&name).await
                {
                    return internal_error(request.id, message);
                }
                let log_path = supervisor.log_path(&name);
                let binary_dir = PathBuf::from(&service.binary_dir);
                let data_dir = PathBuf::from(&service.data_dir);
                let source = service.source.clone();
                let delete_result = tokio::task::spawn_blocking(move || {
                    if !db::is_system_source(&source) {
                        remove_dir_if_exists(&binary_dir)?;
                    }
                    if delete_data {
                        remove_dir_if_exists(&data_dir)?;
                    }
                    remove_file_if_exists(&log_path)?;
                    Ok::<(), String>(())
                })
                .await;
                match delete_result {
                    Ok(Ok(())) => {}
                    Ok(Err(message)) => return internal_error(request.id, message),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("uninstall cleanup task failed: {error}"),
                        );
                    }
                }
                if let Err(error) = store.apply(|s| {
                    let _ = s.remove_service(&name);
                    s.remove_db_service(&name)
                }) {
                    return state_error(request.id, error);
                }
            }
            Response::success(
                request.id,
                json!({"name": name, "uninstalled": true, "data_removed": delete_data}),
            )
        }
        "db.create" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            let database = match required_str(&request, "database") {
                Ok(database) => database.to_string(),
                Err(response) => return response,
            };
            if let Err(message) = db::validate_database_name(&database) {
                return invalid_params(request.id, message);
            }
            // One database-lifecycle lock for the whole handler
            // (see the `db` field): the operation cannot
            // interleave with an uninstall removing this service.
            let _db_lock = state.db.lock().await;
            let service = match db_service_running(&state, &name).await {
                Ok(service) => service,
                Err(message) => return invalid_params(request.id, message),
            };
            // Redis has no named databases: a caller error
            // (-32602), not a failed client command.
            if service.db_type == "redis" {
                return invalid_params(
                    request.id,
                    "Redis has no named databases; `db.create` does not apply to redis",
                );
            }
            let bin_dir = db_tools_dir(&service.source, &PathBuf::from(&service.binary_dir));
            let port = service.port;
            let db_type_for_task = service.db_type.clone();
            let database_for_task = database.clone();
            let result = tokio::task::spawn_blocking(move || {
                db_create(&db_type_for_task, &bin_dir, port, &database_for_task)
            })
            .await;
            match result {
                Ok(Ok(())) => Response::success(
                    request.id,
                    json!({"name": name, "database": database, "created": true}),
                ),
                Ok(Err(message)) => internal_error(request.id, message),
                Err(error) => internal_error(request.id, format!("create task failed: {error}")),
            }
        }
        "db.drop" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            let database = match required_str(&request, "database") {
                Ok(database) => database.to_string(),
                Err(response) => return response,
            };
            if let Err(message) = db::validate_database_name(&database) {
                return invalid_params(request.id, message);
            }
            // One database-lifecycle lock for the whole handler
            // (see the `db` field): the operation cannot
            // interleave with an uninstall removing this service.
            let _db_lock = state.db.lock().await;
            let service = match db_service_running(&state, &name).await {
                Ok(service) => service,
                Err(message) => return invalid_params(request.id, message),
            };
            // Redis has no named databases: a caller error
            // (-32602), not a failed client command.
            if service.db_type == "redis" {
                return invalid_params(
                    request.id,
                    "Redis has no named databases; `db.drop` does not apply to redis",
                );
            }
            let bin_dir = db_tools_dir(&service.source, &PathBuf::from(&service.binary_dir));
            let port = service.port;
            let db_type_for_task = service.db_type.clone();
            let database_for_task = database.clone();
            let result = tokio::task::spawn_blocking(move || {
                db_drop(&db_type_for_task, &bin_dir, port, &database_for_task)
            })
            .await;
            match result {
                Ok(Ok(())) => Response::success(
                    request.id,
                    json!({"name": name, "database": database, "dropped": true}),
                ),
                Ok(Err(message)) => internal_error(request.id, message),
                Err(error) => internal_error(request.id, format!("drop task failed: {error}")),
            }
        }
        "db.connection" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            let database = match request.params.get("database") {
                None | Some(Value::Null) => None,
                Some(Value::String(database)) => Some(database.clone()),
                Some(_) => {
                    return invalid_params(request.id, "params.database must be a string");
                }
            };
            // One database-lifecycle lock for the whole handler
            // (see the `db` field): the operation cannot
            // interleave with an uninstall removing this service.
            let _db_lock = state.db.lock().await;
            let service = match db_service_running(&state, &name).await {
                Ok(service) => service,
                Err(message) => return invalid_params(request.id, message),
            };
            let bin_dir = db_tools_dir(&service.source, &PathBuf::from(&service.binary_dir));
            let port = service.port;
            let db_type_for_task = service.db_type.clone();
            let ready =
                tokio::task::spawn_blocking(move || db_ready(&db_type_for_task, &bin_dir, port))
                    .await
                    .unwrap_or(false);
            if !ready {
                return internal_error(
                    request.id,
                    format!(
                        "database service {name:?} is running but did not answer its readiness probe; check its log with services.logs"
                    ),
                );
            }
            let info = match connection_info(&service.db_type, port, database.as_deref()) {
                Ok(info) => info,
                Err(message) => return invalid_params(request.id, message),
            };
            let env: serde_json::Map<String, Value> = info
                .env
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect();
            Response::success(
                request.id,
                json!({"name": name, "url": info.url, "env": env, "note": info.note}),
            )
        }
        "db.backup" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            // `database` is required for PostgreSQL and MySQL
            // but forbidden for Redis (the whole instance is
            // backed up), so it is parsed optional here and the
            // type decides below, once the service is known.
            let database = match request.params.get("database") {
                None | Some(Value::Null) => None,
                Some(Value::String(database)) => Some(database.clone()),
                Some(_) => {
                    return invalid_params(request.id, "params.database must be a string");
                }
            };
            let file = match required_str(&request, "file") {
                Ok(file) => file.to_string(),
                Err(response) => return response,
            };
            let file_path = PathBuf::from(&file);
            if !file_path.is_absolute() {
                return invalid_params(
                    request.id,
                    "params.file must be an absolute path (the daemon resolves nothing relative to the caller)",
                );
            }
            // One database-lifecycle lock for the whole handler
            // (see the `db` field): the operation cannot
            // interleave with an uninstall removing this service.
            let _db_lock = state.db.lock().await;
            let service = match db_service_running(&state, &name).await {
                Ok(service) => service,
                Err(message) => return invalid_params(request.id, message),
            };
            if service.db_type == "redis" && database.is_some() {
                return invalid_params(
                    request.id,
                    "Redis backup covers the whole instance; do not pass params.database",
                );
            }
            let database = match database {
                Some(database) => {
                    if let Err(message) = db::validate_database_name(&database) {
                        return invalid_params(request.id, message);
                    }
                    database
                }
                None => {
                    if service.db_type != "redis" {
                        return invalid_params(request.id, "params.database is required");
                    }
                    String::new()
                }
            };
            let bin_dir = db_tools_dir(&service.source, &PathBuf::from(&service.binary_dir));
            let data_dir = PathBuf::from(&service.data_dir);
            let port = service.port;
            let db_type_for_task = service.db_type.clone();
            let database_for_task = database.clone();
            let result = tokio::task::spawn_blocking(move || {
                db_backup(
                    &db_type_for_task,
                    &bin_dir,
                    &data_dir,
                    port,
                    &database_for_task,
                    &file_path,
                )
            })
            .await;
            match result {
                Ok(Ok(())) => {
                    // Redis has no database: the result carries
                    // no `database` field, instead of an empty
                    // string that would look like a name.
                    let mut result = json!({"name": name, "file": file, "backed_up": true});
                    if service.db_type != "redis" {
                        result["database"] = json!(database);
                    }
                    Response::success(request.id, result)
                }
                Ok(Err(message)) => internal_error(request.id, message),
                Err(error) => internal_error(request.id, format!("backup task failed: {error}")),
            }
        }
        "db.restore" => {
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            // `database` is required for PostgreSQL and MySQL
            // but forbidden for Redis (the whole instance is
            // restored), so it is parsed optional here and the
            // type decides below, once the service is known.
            let database = match request.params.get("database") {
                None | Some(Value::Null) => None,
                Some(Value::String(database)) => Some(database.clone()),
                Some(_) => {
                    return invalid_params(request.id, "params.database must be a string");
                }
            };
            let file = match required_str(&request, "file") {
                Ok(file) => file.to_string(),
                Err(response) => return response,
            };
            let file_path = PathBuf::from(&file);
            if !file_path.is_absolute() {
                return invalid_params(
                    request.id,
                    "params.file must be an absolute path (the daemon resolves nothing relative to the caller)",
                );
            }
            // One database-lifecycle lock for the whole handler
            // (see the `db` field): the operation cannot
            // interleave with an uninstall removing this service.
            let _db_lock = state.db.lock().await;
            let service = match db_service_running(&state, &name).await {
                Ok(service) => service,
                Err(message) => return invalid_params(request.id, message),
            };
            // Redis restore is stop-replace-start with a rollback
            // to the previous dump.rdb, orchestrated in
            // `restore_redis`; PostgreSQL and MySQL replay a dump
            // file into an existing database.
            if service.db_type == "redis" {
                return restore_redis(
                    &state,
                    request.id.clone(),
                    &name,
                    &service,
                    database,
                    &file_path,
                    &file,
                )
                .await;
            }
            let database = match database {
                Some(database) => {
                    if let Err(message) = db::validate_database_name(&database) {
                        return invalid_params(request.id, message);
                    }
                    database
                }
                None => return invalid_params(request.id, "params.database is required"),
            };
            let bin_dir = db_tools_dir(&service.source, &PathBuf::from(&service.binary_dir));
            let data_dir = PathBuf::from(&service.data_dir);
            let port = service.port;
            let db_type_for_task = service.db_type.clone();
            let database_for_task = database.clone();
            let result = tokio::task::spawn_blocking(move || {
                db_restore(
                    &db_type_for_task,
                    &bin_dir,
                    &data_dir,
                    port,
                    &database_for_task,
                    &file_path,
                )
            })
            .await;
            match result {
                Ok(Ok(())) => Response::success(
                    request.id,
                    json!({"name": name, "database": database, "file": file, "restored": true}),
                ),
                Ok(Err(message)) => internal_error(request.id, message),
                Err(error) => internal_error(request.id, format!("restore task failed: {error}")),
            }
        }
        "db.wire_env" => {
            let path = match canonical_dir(&request, "path") {
                Ok(path) => path,
                Err(response) => return response,
            };
            let name = match required_str(&request, "name") {
                Ok(name) => name.to_string(),
                Err(response) => return response,
            };
            let category = match required_str(&request, "category") {
                Ok(category) => category.to_string(),
                Err(response) => return response,
            };
            if !matches!(category.as_str(), "database" | "queue" | "cache" | "session") {
                return invalid_params(
                    request.id,
                    "params.category must be one of: database, queue, cache, session",
                );
            }
            // `database` is meaningful only for the database
            // category (which database DB_DATABASE points at,
            // auto-created when the service runs); the Redis
            // categories have no named database.
            let database = match request.params.get("database") {
                None | Some(Value::Null) => None,
                Some(Value::String(database)) => Some(database.clone()),
                Some(_) => {
                    return invalid_params(request.id, "params.database must be a string");
                }
            };
            if category != "database" && database.is_some() {
                return invalid_params(
                    request.id,
                    "params.database only applies to the database category",
                );
            }
            if let Some(database) = &database
                && let Err(message) = db::validate_database_name(database)
            {
                return invalid_params(request.id, message);
            }
            // One database-lifecycle lock for the whole handler
            // (see the `db` field): the operation cannot
            // interleave with an uninstall removing this service.
            let _db_lock = state.db.lock().await;
            let service = {
                let store = state.store.read().await;
                match store.db_service(&name) {
                    Some(service) => service.clone(),
                    None => {
                        return invalid_params(
                            request.id,
                            format!("database service {name:?} is not installed by Herd"),
                        );
                    }
                }
            };
            // Category versus service type: the database category
            // needs a SQL service, the Redis categories need
            // Redis. A mismatch is a caller error, not a failed
            // write.
            let is_redis = service.db_type == "redis";
            if category == "database" && is_redis || category != "database" && !is_redis {
                return invalid_params(
                    request.id,
                    format!(
                        "category {category:?} does not apply to a {} service",
                        service.db_type
                    ),
                );
            }
            let running = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.is_running(&name)
            };
            // The scope check runs before any side effect: a
            // failed wire on an unknown or non-Laravel project
            // must not create a database first. The
            // known-project scan walks the filesystem, so it
            // runs on a blocking thread; the daemon-known
            // snapshot is cloned under the store read lock
            // first, so no lock is held across the walk.
            let state_snapshot = {
                let store = state.store.read().await;
                store.state.clone()
            };
            let path_for_task = path.clone();
            let scoped = tokio::task::spawn_blocking(move || {
                let known = known_projects_in(&state_snapshot, KNOWN_SCAN_DEPTH);
                if !known.iter().any(|(project, _, _)| same_project(&project.path, &path_for_task))
                {
                    return Err(format!(
                        "project at {} is not known to the daemon; park its parent with projects.park or link it with projects.link first",
                        path_for_task.display()
                    ));
                }
                if !env::looks_like_laravel(&path_for_task) {
                    return Err(format!(
                        "project at {} does not look like Laravel (no artisan file and no laravel/framework in composer.json); db.wire_env only wires Laravel projects",
                        path_for_task.display()
                    ));
                }
                Ok(())
            })
            .await;
            match scoped {
                Ok(Ok(())) => {}
                Ok(Err(message)) => return invalid_params(request.id, message),
                Err(error) => {
                    return internal_error(request.id, format!("scope check task failed: {error}"));
                }
            }
            // Keys come from `connection_info`, except
            // DB_DATABASE: `connection_info` defaults it to
            // `postgres` (or empty for MySQL) when the caller
            // did not name a database, and writing that default
            // would wipe the user's own setting. The database
            // key is written only when the caller specified one.
            // The writes are built before the auto-create below
            // so the `.env` can be validated first.
            let info = match connection_info(&service.db_type, service.port, None) {
                Ok(info) => info,
                Err(message) => return invalid_params(request.id, message),
            };
            let mut writes: Vec<(String, String)> = match category.as_str() {
                "database" => {
                    info.env.into_iter().filter(|(key, _)| key != "DB_DATABASE").collect()
                }
                _ => {
                    // Queue, cache, and session all use the
                    // Redis keys from `connection_info`, plus
                    // one driver key each.
                    let mut writes = info.env;
                    match category.as_str() {
                        "queue" => {
                            writes.push(("QUEUE_CONNECTION".to_string(), "redis".to_string()))
                        }
                        "cache" => {
                            writes.push(("CACHE_STORE".to_string(), "redis".to_string()));
                            writes.push(("CACHE_DRIVER".to_string(), "redis".to_string()));
                        }
                        "session" => {
                            writes.push(("SESSION_DRIVER".to_string(), "redis".to_string()));
                        }
                        _ => unreachable!(),
                    }
                    writes
                }
            };
            if category == "database"
                && let Some(database) = &database
            {
                writes.push(("DB_DATABASE".to_string(), database.clone()));
            }
            // Validate the `.env` file before any side effect:
            // a missing file, a duplicate target key, a
            // malformed file, or a non-empty `DB_URL` /
            // `REDIS_URL` (which Laravel lets override the
            // host and port this wire writes) fails the wire
            // here, before the auto-create below can leave an
            // orphan database behind. The writer re-validates
            // at write time, so a concurrent edit in between
            // is still caught. (The scope check already ran
            // above, before the auto-create.)
            let url_key = if category == "database" { "DB_URL" } else { "REDIS_URL" };
            let path_for_task = path.clone();
            let writes_for_task = writes.clone();
            let validated = tokio::task::spawn_blocking(move || {
                env::validate_env_writes(
                    &path_for_task.join(".env"),
                    &writes_for_task,
                    Some(url_key),
                )
            })
            .await;
            match validated {
                Ok(Ok(())) => {}
                Ok(Err(message)) => return invalid_params(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("wire validation task failed: {error}"),
                    );
                }
            }
            // R7-C1/R7-C2/R7-R6/R7-R7: revalidate the
            // registration by re-running the same scan the scope
            // check used, instead of the round-6 lexical check
            // (`project_still_registered`, deleted). The lexical
            // check was wrong in both directions: a symlinked
            // parked project (`<parked>/myapp -> /elsewhere/myapp`)
            // passes the scope check (which resolves symlinks)
            // but fails a lexical prefix test on the canonical
            // path, and a path under a skipped directory
            // (`/sites/vendor/myapp` after its link is removed)
            // passes prefix + depth while the scanner never
            // finds it. The re-scan is the definition of "the
            // daemon still knows this project": it finds
            // symlinked projects and never finds skipped dirs.
            // The scan runs lock-free in `spawn_blocking` (the
            // same call as the scope check), on a snapshot
            // cloned under a brief store read, and the store
            // read guard is NOT held across the subprocess and
            // the `.env` write: holding it there stalls every
            // new store reader behind a queued writer (R7-C1).
            // The race the guard closed is closed differently:
            // the wire holds the `wire` lock from here through
            // the side effects, and the four `projects.*`
            // mutators take the same lock before `store.write()`,
            // so no registration change can slip between this
            // revalidation and the effects. Lock order is
            // db -> wire -> store -> supervisor: this handler
            // already holds `_db_lock`, and no supervisor lock
            // is taken while the guard is held.
            #[cfg(test)]
            run_test_wire_env_hook();
            let _wire_guard = state.wire.lock().await;
            let still_known = {
                let store = state.store.read().await;
                let snapshot = store.state.clone();
                drop(store);
                let path_for_scan = path.clone();
                tokio::task::spawn_blocking(move || {
                    known_projects_in(&snapshot, KNOWN_SCAN_DEPTH)
                        .iter()
                        .any(|(candidate, _, _)| same_project(&candidate.path, &path_for_scan))
                })
                .await
            };
            let still_known = match still_known {
                Ok(known) => known,
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("wire revalidation task failed: {error}"),
                    );
                }
            };
            if !still_known {
                return invalid_params(
                    request.id,
                    format!(
                        "project at {} is no longer known to the daemon (its registration was removed during the wire); park its parent with projects.park or link it with projects.link first",
                        path.display()
                    ),
                );
            }
            // Auto-create the database first when the service
            // runs and the caller named one: wiring then points
            // at a database that exists. An already-existing
            // database is fine; any other create error fails
            // the wire (a .env pointing at a database that
            // cannot be created would be a lie). No auto-install
            // and no auto-start: a stopped service is wired
            // anyway, and the result says so.
            if category == "database"
                && running
                && let Some(database) = &database
            {
                let bin_dir = db_tools_dir(&service.source, &PathBuf::from(&service.binary_dir));
                let port = service.port;
                let db_type_for_task = service.db_type.clone();
                let database_for_task = database.clone();
                let created = tokio::task::spawn_blocking(move || {
                    db_create(&db_type_for_task, &bin_dir, port, &database_for_task)
                })
                .await;
                match created {
                    Ok(Ok(())) => {}
                    Ok(Err(message)) => {
                        let lower = message.to_lowercase();
                        if !lower.contains("already exists") && !lower.contains("database exists") {
                            return internal_error(request.id, message);
                        }
                    }
                    Err(error) => {
                        return internal_error(request.id, format!("create task failed: {error}"));
                    }
                }
            }
            // The file edit runs on a blocking thread: it
            // does file I/O. The `.env` was already validated
            // above, so a failure here is the write itself
            // (backup, temp file, rename) or a concurrent edit:
            // server-side, not bad caller input.
            let path_for_task = path.clone();
            let edited = tokio::task::spawn_blocking(move || {
                env::apply_env_writes(&path_for_task.join(".env"), &writes, Some(url_key))
            })
            .await;
            let result = match edited {
                Ok(Ok(result)) => result,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(request.id, format!("wire task failed: {error}"));
                }
            };
            let backup = result.backup.map(|path| path.to_string_lossy().into_owned());
            let mut note = String::from(
                "run `php artisan config:clear` in the project so Laravel picks up the new values (cached config ignores .env changes)",
            );
            if !running {
                note.push_str(&format!(
                    "; the {name} service is not running, start it with services.start"
                ));
            }
            Response::success(
                request.id,
                json!({
                    "path": path.display().to_string(),
                    "name": name,
                    "category": category,
                    "keys": result.keys,
                    "backup": backup,
                    "running": running,
                    "note": note,
                }),
            )
        }
        "mail.install" => {
            // One mail-lifecycle lock for the whole handler (see
            // the `mail` field): the install + register cannot
            // interleave with an uninstall removing the same
            // service. The download runs on a blocking thread
            // (network + file I/O), like `db.install`.
            let _mail_lock = state.mail.lock().await;
            {
                let store = state.store.read().await;
                if store.service(MAILPIT_SERVICE_NAME).is_some() {
                    return invalid_params(request.id, "mailpit is already installed");
                }
            }
            let config_dir = state.config_dir().to_path_buf();
            let installed = match tokio::task::spawn_blocking(move || {
                mail::install_mailpit(&config_dir, &RustlsHttpClient::new())
            })
            .await
            {
                Ok(Ok(installed)) => installed,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("mail install task failed: {error}"),
                    );
                }
            };
            let def = mail::mailpit_service_def(&installed.path, state.config_dir());
            let mut store = state.store.write().await;
            match store.apply(|s| s.add_service(def)) {
                Ok(()) => Response::success(
                    request.id,
                    json!({
                        "version": installed.version,
                        "source": installed.source,
                        "path": installed.path.display().to_string(),
                    }),
                ),
                Err(error) => {
                    // The row did not land: a downloaded binary
                    // with no definition would be orphaned, so
                    // it goes away again. A system binary is
                    // never touched.
                    if installed.source == "downloaded" {
                        let _ = fs::remove_file(&installed.path);
                    }
                    state_error(request.id, error)
                }
            }
        }
        "mail.uninstall" => {
            let delete_data = match request.params.get("delete_data") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(value)) => *value,
                Some(_) => {
                    return invalid_params(request.id, "params.delete_data must be a boolean");
                }
            };
            let _mail_lock = state.mail.lock().await;
            let def = {
                let store = state.store.read().await;
                match store.service(MAILPIT_SERVICE_NAME).cloned() {
                    Some(def) => def,
                    None => {
                        return invalid_params(
                            request.id,
                            "mailpit is not installed; run mail.install first",
                        );
                    }
                }
            };
            // Stop first; a service that is not running is not
            // an error here. A stop that fails after the
            // running check is: like `db.uninstall`, it is
            // reported instead of leaving a running mailpit
            // with no definition behind.
            let log_path = {
                let mut supervisor = state.supervisor.lock().await;
                let log_path = supervisor.log_path(MAILPIT_SERVICE_NAME);
                if supervisor.is_running(MAILPIT_SERVICE_NAME)
                    && let Err(message) = supervisor.stop(MAILPIT_SERVICE_NAME).await
                {
                    return internal_error(request.id, message);
                }
                log_path
            };
            // The binary goes away only when the daemon
            // downloaded it: a system binary on PATH belongs to
            // the operator, never to this uninstall.
            let binary = PathBuf::from(&def.command);
            if binary == mail::mailpit_binary_path(state.config_dir()) {
                match fs::remove_file(&binary) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("cannot remove {}: {error}", binary.display()),
                        );
                    }
                }
            }
            // The supervisor log goes away with the service, like
            // `db.uninstall`: a stale mailpit.log would outlive
            // the install it describes.
            if let Err(error) = remove_file_if_exists(&log_path) {
                return internal_error(request.id, error);
            }
            {
                let mut store = state.store.write().await;
                if let Err(error) = store.apply(|s| s.remove_service(MAILPIT_SERVICE_NAME)) {
                    return state_error(request.id, error);
                }
            }
            if delete_data {
                let dir = mail::mailpit_dir(state.config_dir());
                match fs::remove_dir_all(&dir) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!(
                                "mailpit was uninstalled but {} could not be removed: {error}",
                                dir.display()
                            ),
                        );
                    }
                }
            }
            Response::success(request.id, json!({"removed": true}))
        }
        "mail.start" => {
            let _mail_lock = state.mail.lock().await;
            let def = {
                let store = state.store.read().await;
                match store.service(MAILPIT_SERVICE_NAME).cloned() {
                    Some(def) => def,
                    None => {
                        return invalid_params(
                            request.id,
                            "mailpit is not installed; run mail.install first",
                        );
                    }
                }
            };
            {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(MAILPIT_SERVICE_NAME) {
                    return Response::success(request.id, json!({"running": true}));
                }
            }
            if let Err(error) = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.start(&def).await
            } {
                let message = mail_start_failure_message(
                    &state,
                    &format!("could not start mailpit: {error}"),
                )
                .await;
                // The install stays: a failed start (a port
                // conflict, a missing directory) is transient,
                // and destroying the definition + binary would
                // force a re-download to retry it.
                return internal_error(request.id, message);
            }
            if let Err(error) = mail::wait_mailpit_ready().await {
                {
                    let mut supervisor = state.supervisor.lock().await;
                    let _ = supervisor.stop(MAILPIT_SERVICE_NAME).await;
                }
                let message = mail_start_failure_message(
                    &state,
                    &format!("mailpit started but did not become ready: {error}"),
                )
                .await;
                // The install stays, same as above: the operator
                // fixes the cause and retries `mail.start`.
                return internal_error(request.id, message);
            }
            Response::success(request.id, json!({"running": true}))
        }
        "mail.stop" => {
            let _mail_lock = state.mail.lock().await;
            let mut supervisor = state.supervisor.lock().await;
            if !supervisor.is_running(MAILPIT_SERVICE_NAME) {
                return Response::success(request.id, json!({"running": false}));
            }
            match supervisor.stop(MAILPIT_SERVICE_NAME).await {
                Ok(_) => Response::success(request.id, json!({"running": false})),
                Err(error) => internal_error(request.id, error),
            }
        }
        "mail.status" => {
            let (installed, running) = {
                let store = state.store.read().await;
                let installed = store.service(MAILPIT_SERVICE_NAME).is_some();
                drop(store);
                let mut supervisor = state.supervisor.lock().await;
                let running = supervisor.is_running(MAILPIT_SERVICE_NAME);
                (installed, running)
            };
            let messages = if running {
                let client = MailpitClient::new();
                match client.get_json("/api/v1/messages?limit=1").await {
                    Ok(body) => match mail::mailpit_list_total(&body) {
                        Some(total) => Value::from(total),
                        None => {
                            return internal_error(
                                request.id,
                                "Mailpit API GET /api/v1/messages?limit=1 did not report a message total",
                            );
                        }
                    },
                    Err(MailpitApiError::NotFound) => {
                        return internal_error(
                            request.id,
                            "Mailpit API GET /api/v1/messages?limit=1 returned HTTP 404",
                        );
                    }
                    Err(MailpitApiError::Failed(message)) => {
                        return internal_error(request.id, message);
                    }
                }
            } else {
                Value::Null
            };
            Response::success(
                request.id,
                json!({
                    "installed": installed,
                    "running": running,
                    "smtp_port": MAILPIT_SMTP_PORT,
                    "ui_port": MAILPIT_UI_PORT,
                    "messages": messages,
                }),
            )
        }
        "mail.list" => {
            let limit = match request.params.get("limit") {
                None | Some(Value::Null) => 50u64,
                Some(Value::Number(number)) => match number.as_u64() {
                    Some(value) => value,
                    None => {
                        return invalid_params(
                            request.id,
                            "params.limit must be a non-negative integer",
                        );
                    }
                },
                Some(_) => return invalid_params(request.id, "params.limit must be a number"),
            };
            let limit = limit.clamp(1, 500);
            let start = match request.params.get("start") {
                None | Some(Value::Null) => 0u64,
                Some(Value::Number(number)) => match number.as_u64() {
                    Some(value) => value,
                    None => {
                        return invalid_params(
                            request.id,
                            "params.start must be a non-negative integer",
                        );
                    }
                },
                Some(_) => return invalid_params(request.id, "params.start must be a number"),
            };
            let query = match request.params.get("query") {
                None | Some(Value::Null) => None,
                Some(Value::String(query)) => Some(query.clone()),
                Some(_) => return invalid_params(request.id, "params.query must be a string"),
            };
            if !mail_is_running(&state).await {
                return invalid_params(
                    request.id,
                    "mailpit is not running; start it with mail.start",
                );
            }
            let path = match &query {
                Some(query) => format!(
                    "/api/v1/search?query={}&limit={limit}&start={start}",
                    mail::url_encode_query(query)
                ),
                None => format!("/api/v1/messages?limit={limit}&start={start}"),
            };
            let client = MailpitClient::new();
            let body = match client.get_json(&path).await {
                Ok(body) => body,
                Err(MailpitApiError::NotFound) => {
                    return internal_error(
                        request.id,
                        format!("Mailpit API GET {path} returned HTTP 404"),
                    );
                }
                Err(MailpitApiError::Failed(message)) => {
                    return internal_error(request.id, message);
                }
            };
            let total = mail::mailpit_list_total(&body).unwrap_or(0);
            let messages = mail::mailpit_messages(&body);
            Response::success(request.id, json!({"total": total, "messages": messages}))
        }
        "mail.get" => {
            let id = match required_str(&request, "id") {
                Ok(id) => id.to_string(),
                Err(response) => return response,
            };
            if let Err(message) = mail::validate_message_id(&id) {
                return invalid_params(request.id, message);
            }
            if !mail_is_running(&state).await {
                return invalid_params(
                    request.id,
                    "mailpit is not running; start it with mail.start",
                );
            }
            let client = MailpitClient::new();
            match client.get_json(&format!("/api/v1/message/{id}")).await {
                Ok(body) => Response::success(request.id, body),
                Err(MailpitApiError::NotFound) => invalid_params(request.id, "message not found"),
                Err(MailpitApiError::Failed(message)) => internal_error(request.id, message),
            }
        }
        "mail.delete" => {
            let id = match required_str(&request, "id") {
                Ok(id) => id.to_string(),
                Err(response) => return response,
            };
            if let Err(message) = mail::validate_message_id(&id) {
                return invalid_params(request.id, message);
            }
            if !mail_is_running(&state).await {
                return invalid_params(
                    request.id,
                    "mailpit is not running; start it with mail.start",
                );
            }
            let client = MailpitClient::new();
            // Mailpit has no per-message DELETE endpoint, and a
            // delete-by-IDs of an unknown id is a silent no-op
            // (HTTP 200), so existence is checked first: a
            // missing message is -32602, not a fake success.
            match client.get_json(&format!("/api/v1/message/{id}")).await {
                Ok(_) => {}
                Err(MailpitApiError::NotFound) => {
                    return invalid_params(request.id, "message not found");
                }
                Err(MailpitApiError::Failed(message)) => {
                    return internal_error(request.id, message);
                }
            }
            match client.delete_raw("/api/v1/messages", Some(json!({"IDs": [id]}))).await {
                Ok(_) => Response::success(request.id, json!({"deleted": true})),
                Err(MailpitApiError::NotFound) => internal_error(
                    request.id,
                    "Mailpit API DELETE /api/v1/messages returned HTTP 404",
                ),
                Err(MailpitApiError::Failed(message)) => internal_error(request.id, message),
            }
        }
        "mail.delete_all" => {
            if !mail_is_running(&state).await {
                return invalid_params(
                    request.id,
                    "mailpit is not running; start it with mail.start",
                );
            }
            let client = MailpitClient::new();
            // Mailpit's delete-all answers the plain text `ok`
            // with no count, so the total is read first.
            let before = match client.get_json("/api/v1/messages?limit=1").await {
                Ok(body) => match mail::mailpit_list_total(&body) {
                    Some(total) => total,
                    None => {
                        return internal_error(
                            request.id,
                            "Mailpit API GET /api/v1/messages?limit=1 did not report a message total",
                        );
                    }
                },
                Err(MailpitApiError::NotFound) => {
                    return internal_error(
                        request.id,
                        "Mailpit API GET /api/v1/messages?limit=1 returned HTTP 404",
                    );
                }
                Err(MailpitApiError::Failed(message)) => {
                    return internal_error(request.id, message);
                }
            };
            match client.delete_raw("/api/v1/messages", None).await {
                Ok(_) => Response::success(request.id, json!({"deleted": before})),
                Err(MailpitApiError::NotFound) => internal_error(
                    request.id,
                    "Mailpit API DELETE /api/v1/messages returned HTTP 404",
                ),
                Err(MailpitApiError::Failed(message)) => internal_error(request.id, message),
            }
        }
        "mail.config" => Response::success(
            request.id,
            json!({
                "host": "127.0.0.1",
                "smtp_port": MAILPIT_SMTP_PORT,
                "ui_port": MAILPIT_UI_PORT,
                "env": mail::mail_config_env(),
            }),
        ),
        "mail.wire_env" => {
            let path = match canonical_dir(&request, "path") {
                Ok(path) => path,
                Err(response) => return response,
            };
            let username_param = match request.params.get("username") {
                None | Some(Value::Null) => None,
                Some(Value::String(username)) => Some(username.clone()),
                Some(_) => {
                    return invalid_params(request.id, "params.username must be a string");
                }
            };
            if let Some(username) = &username_param
                && let Err(message) = mail::validate_mail_username(username)
            {
                return invalid_params(request.id, message);
            }
            // The scope check runs before any side effect, like
            // `db.wire_env`: a failed wire on an unknown or
            // non-Laravel project must not touch the `.env`.
            // No `mail` lock is taken here and no install is
            // required: the `.env` values are pure config, and
            // wiring them does not need the service (a conscious
            // deviation from `db.wire_env`, which refuses an
            // uninstalled service).
            let state_snapshot = {
                let store = state.store.read().await;
                store.state.clone()
            };
            let path_for_task = path.clone();
            let scoped = tokio::task::spawn_blocking(move || {
                let known = known_projects_in(&state_snapshot, KNOWN_SCAN_DEPTH);
                if !known.iter().any(|(project, _, _)| same_project(&project.path, &path_for_task))
                {
                    return Err(format!(
                        "project at {} is not known to the daemon; park its parent with projects.park or link it with projects.link first",
                        path_for_task.display()
                    ));
                }
                if !env::looks_like_laravel(&path_for_task) {
                    return Err(format!(
                        "project at {} does not look like Laravel (no artisan file and no laravel/framework in composer.json); mail.wire_env only wires Laravel projects",
                        path_for_task.display()
                    ));
                }
                Ok(())
            })
            .await;
            match scoped {
                Ok(Ok(())) => {}
                Ok(Err(message)) => return invalid_params(request.id, message),
                Err(error) => {
                    return internal_error(request.id, format!("scope check task failed: {error}"));
                }
            }
            // The username is the explicit param, else APP_NAME
            // from the project's `.env` (Herd's rule). A missing
            // APP_NAME is a caller error naming it.
            let username = match username_param {
                Some(username) => username,
                None => {
                    let path_for_task = path.clone();
                    let named = tokio::task::spawn_blocking(move || {
                        mail::read_app_name(&path_for_task.join(".env"))
                    })
                    .await;
                    match named {
                        Ok(Ok(username)) => username,
                        Ok(Err(message)) => return invalid_params(request.id, message),
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("username task failed: {error}"),
                            );
                        }
                    }
                }
            };
            if let Err(message) = mail::validate_mail_username(&username) {
                return invalid_params(request.id, message);
            }
            let writes = mail::mail_env_writes(&username);
            // Validate the `.env` file before any side effect:
            // a missing file, a duplicate target key, or a
            // malformed file fails the wire here. There is no
            // mail URL key: Laravel has no MAIL_URL override
            // for the individual MAIL_* fields, so `None` is
            // passed (unlike `db.wire_env`'s DB_URL/REDIS_URL).
            let path_for_task = path.clone();
            let writes_for_task = writes.clone();
            let validated = tokio::task::spawn_blocking(move || {
                env::validate_env_writes(&path_for_task.join(".env"), &writes_for_task, None)
            })
            .await;
            match validated {
                Ok(Ok(())) => {}
                Ok(Err(message)) => return invalid_params(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("wire validation task failed: {error}"),
                    );
                }
            }
            // R7-C1, same shape as `db.wire_env`: hold the
            // `wire` lock from the revalidation through the
            // side effects, so no registration change can slip
            // between them. No test hook is copied over: the
            // hook exists to prove the re-scan catches an
            // unlink, and the re-scan here is the same call.
            let _wire_guard = state.wire.lock().await;
            let still_known = {
                let store = state.store.read().await;
                let snapshot = store.state.clone();
                drop(store);
                let path_for_scan = path.clone();
                tokio::task::spawn_blocking(move || {
                    known_projects_in(&snapshot, KNOWN_SCAN_DEPTH)
                        .iter()
                        .any(|(candidate, _, _)| same_project(&candidate.path, &path_for_scan))
                })
                .await
            };
            let still_known = match still_known {
                Ok(known) => known,
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("wire revalidation task failed: {error}"),
                    );
                }
            };
            if !still_known {
                return invalid_params(
                    request.id,
                    format!(
                        "project at {} is no longer known to the daemon (its registration was removed during the wire); park its parent with projects.park or link it with projects.link first",
                        path.display()
                    ),
                );
            }
            let path_for_task = path.clone();
            let edited = tokio::task::spawn_blocking(move || {
                env::apply_env_writes(&path_for_task.join(".env"), &writes, None)
            })
            .await;
            let result = match edited {
                Ok(Ok(result)) => result,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(request.id, format!("wire task failed: {error}"));
                }
            };
            let backup = result.backup.map(|path| path.to_string_lossy().into_owned());
            // Like `db.wire_env`: the result names the
            // config:clear the operator still owes (cached
            // config ignores .env changes).
            let note = "run `php artisan config:clear` in the project so Laravel picks up the new values (cached config ignores .env changes)";
            Response::success(
                request.id,
                json!({
                    "path": path.display().to_string(),
                    "keys": result.keys,
                    "backup": backup,
                    "note": note,
                }),
            )
        }
        "search.install" => {
            let _managed_lock = state.managed.lock().await;
            {
                let store = state.store.read().await;
                if store.service(search::MEILISEARCH_SERVICE_NAME).is_some() {
                    return invalid_params(request.id, "meilisearch is already installed");
                }
            }
            let config_dir = state.config_dir().to_path_buf();
            let installed = match tokio::task::spawn_blocking(move || {
                search::install_meilisearch(&config_dir, &RustlsHttpClient::new())
            })
            .await
            {
                Ok(Ok(installed)) => installed,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("search install task failed: {error}"),
                    );
                }
            };
            let def = search::meilisearch_service_def(&installed.path, state.config_dir());
            let mut store = state.store.write().await;
            match store.apply(|s| s.add_service(def)) {
                Ok(()) => Response::success(
                    request.id,
                    json!({
                        "version": installed.version,
                        "source": installed.source,
                        "path": installed.path.display().to_string(),
                        "port": search::MEILISEARCH_PORT,
                    }),
                ),
                Err(error) => {
                    if installed.source == "downloaded" {
                        let _ = fs::remove_file(&installed.path);
                    }
                    state_error(request.id, error)
                }
            }
        }
        "search.uninstall" => {
            let delete_data = match delete_data_param(&request) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let _managed_lock = state.managed.lock().await;
            match managed_uninstall(
                &state,
                request.id.clone(),
                search::MEILISEARCH_SERVICE_NAME,
                "meilisearch",
                search::meilisearch_binary_path(state.config_dir()),
                search::meilisearch_dir(state.config_dir()),
                delete_data,
            )
            .await
            {
                Ok(()) => Response::success(request.id, json!({"removed": true})),
                Err(response) => response,
            }
        }
        "search.start" => {
            let _managed_lock = state.managed.lock().await;
            let mut def = {
                let store = state.store.read().await;
                match store.service(search::MEILISEARCH_SERVICE_NAME).cloned() {
                    Some(def) => def,
                    None => {
                        return invalid_params(
                            request.id,
                            "meilisearch is not installed; run search.install first",
                        );
                    }
                }
            };
            {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(search::MEILISEARCH_SERVICE_NAME) {
                    return Response::success(request.id, json!({"running": true}));
                }
            }
            let config_dir = state.config_dir().to_path_buf();
            let key =
                match tokio::task::spawn_blocking(move || search::ensure_master_key(&config_dir))
                    .await
                {
                    Ok(Ok(key)) => key,
                    Ok(Err(message)) => return internal_error(request.id, message),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("master key task failed: {error}"),
                        );
                    }
                };
            def.env = vec![("MEILI_MASTER_KEY".to_string(), key)];
            if let Err(error) = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.start(&def).await
            } {
                let message = managed_start_failure_message(
                    &state,
                    search::MEILISEARCH_SERVICE_NAME,
                    &format!("could not start meilisearch: {error}"),
                )
                .await;
                return internal_error(request.id, message);
            }
            if let Err(error) = search::wait_meilisearch_ready().await {
                {
                    let mut supervisor = state.supervisor.lock().await;
                    let _ = supervisor.stop(search::MEILISEARCH_SERVICE_NAME).await;
                }
                let message = managed_start_failure_message(
                    &state,
                    search::MEILISEARCH_SERVICE_NAME,
                    &format!("meilisearch started but did not become ready: {error}"),
                )
                .await;
                return internal_error(request.id, message);
            }
            {
                let mut supervisor = state.supervisor.lock().await;
                if !supervisor.is_running(search::MEILISEARCH_SERVICE_NAME) {
                    drop(supervisor);
                    let message = managed_start_failure_message(
                        &state,
                        search::MEILISEARCH_SERVICE_NAME,
                        "meilisearch exited during startup; the port may be held by another process",
                    )
                    .await;
                    return internal_error(request.id, message);
                }
            }
            Response::success(request.id, json!({"running": true}))
        }
        "search.stop" => {
            let _managed_lock = state.managed.lock().await;
            let mut supervisor = state.supervisor.lock().await;
            if !supervisor.is_running(search::MEILISEARCH_SERVICE_NAME) {
                return Response::success(request.id, json!({"running": false}));
            }
            match supervisor.stop(search::MEILISEARCH_SERVICE_NAME).await {
                Ok(_) => Response::success(request.id, json!({"running": false})),
                Err(error) => internal_error(request.id, error),
            }
        }
        "search.status" => {
            let (installed, running) = {
                let store = state.store.read().await;
                let installed = store.service(search::MEILISEARCH_SERVICE_NAME).is_some();
                drop(store);
                let mut supervisor = state.supervisor.lock().await;
                let running = supervisor.is_running(search::MEILISEARCH_SERVICE_NAME);
                (installed, running)
            };
            Response::success(
                request.id,
                json!({
                    "installed": installed,
                    "running": running,
                    "port": search::MEILISEARCH_PORT,
                    "host": format!("http://127.0.0.1:{}", search::MEILISEARCH_PORT),
                    "version": search::MEILISEARCH_VERSION,
                }),
            )
        }
        "search.config" => {
            let _managed_lock = state.managed.lock().await;
            let config_dir = state.config_dir().to_path_buf();
            let key =
                match tokio::task::spawn_blocking(move || search::ensure_master_key(&config_dir))
                    .await
                {
                    Ok(Ok(key)) => key,
                    Ok(Err(message)) => return internal_error(request.id, message),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("master key task failed: {error}"),
                        );
                    }
                };
            Response::success(
                request.id,
                json!({
                    "host": format!("http://127.0.0.1:{}", search::MEILISEARCH_PORT),
                    "port": search::MEILISEARCH_PORT,
                    "env": search::search_config_env(&key),
                }),
            )
        }
        "search.wire_env" => {
            let _managed_lock = state.managed.lock().await;
            let config_dir = state.config_dir().to_path_buf();
            let key =
                match tokio::task::spawn_blocking(move || search::ensure_master_key(&config_dir))
                    .await
                {
                    Ok(Ok(key)) => key,
                    Ok(Err(message)) => return internal_error(request.id, message),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("master key task failed: {error}"),
                        );
                    }
                };
            managed_wire_env(
                &state,
                &request,
                "search.wire_env",
                search::search_env_writes(&key),
                None,
            )
            .await
        }
        "storage.install" => {
            let _managed_lock = state.managed.lock().await;
            {
                let store = state.store.read().await;
                if store.service(storage::MINIO_SERVICE_NAME).is_some() {
                    return invalid_params(request.id, "minio is already installed");
                }
            }
            let config_dir = state.config_dir().to_path_buf();
            let installed = match tokio::task::spawn_blocking(move || {
                storage::install_minio(&config_dir, &RustlsHttpClient::new())
            })
            .await
            {
                Ok(Ok(installed)) => installed,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("storage install task failed: {error}"),
                    );
                }
            };
            let def = storage::minio_service_def(&installed.path, state.config_dir());
            let mut store = state.store.write().await;
            match store.apply(|s| s.add_service(def)) {
                Ok(()) => Response::success(
                    request.id,
                    json!({
                        "version": installed.version,
                        "source": installed.source,
                        "path": installed.path.display().to_string(),
                        "api_port": storage::MINIO_API_PORT,
                        "console_port": storage::MINIO_CONSOLE_PORT,
                    }),
                ),
                Err(error) => {
                    if installed.source == "downloaded" {
                        let _ = fs::remove_file(&installed.path);
                    }
                    state_error(request.id, error)
                }
            }
        }
        "storage.uninstall" => {
            let delete_data = match delete_data_param(&request) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let _managed_lock = state.managed.lock().await;
            match managed_uninstall(
                &state,
                request.id.clone(),
                storage::MINIO_SERVICE_NAME,
                "minio",
                storage::minio_binary_path(state.config_dir()),
                storage::minio_dir(state.config_dir()),
                delete_data,
            )
            .await
            {
                Ok(()) => Response::success(request.id, json!({"removed": true})),
                Err(response) => response,
            }
        }
        "storage.start" => {
            let _managed_lock = state.managed.lock().await;
            let mut def = {
                let store = state.store.read().await;
                match store.service(storage::MINIO_SERVICE_NAME).cloned() {
                    Some(def) => def,
                    None => {
                        return invalid_params(
                            request.id,
                            "minio is not installed; run storage.install first",
                        );
                    }
                }
            };
            {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(storage::MINIO_SERVICE_NAME) {
                    return Response::success(request.id, json!({"running": true}));
                }
            }
            let config_dir = state.config_dir().to_path_buf();
            let credentials =
                match tokio::task::spawn_blocking(move || storage::ensure_credentials(&config_dir))
                    .await
                {
                    Ok(Ok(credentials)) => credentials,
                    Ok(Err(message)) => return internal_error(request.id, message),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("credentials task failed: {error}"),
                        );
                    }
                };
            def.env = vec![
                ("MINIO_ROOT_USER".to_string(), credentials.user),
                ("MINIO_ROOT_PASSWORD".to_string(), credentials.password),
            ];
            if let Err(error) = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.start(&def).await
            } {
                let message = managed_start_failure_message(
                    &state,
                    storage::MINIO_SERVICE_NAME,
                    &format!("could not start minio: {error}"),
                )
                .await;
                return internal_error(request.id, message);
            }
            if let Err(error) = storage::wait_minio_ready().await {
                {
                    let mut supervisor = state.supervisor.lock().await;
                    let _ = supervisor.stop(storage::MINIO_SERVICE_NAME).await;
                }
                let message = managed_start_failure_message(
                    &state,
                    storage::MINIO_SERVICE_NAME,
                    &format!("minio started but did not become ready: {error}"),
                )
                .await;
                return internal_error(request.id, message);
            }
            {
                let mut supervisor = state.supervisor.lock().await;
                if !supervisor.is_running(storage::MINIO_SERVICE_NAME) {
                    drop(supervisor);
                    let message = managed_start_failure_message(
                        &state,
                        storage::MINIO_SERVICE_NAME,
                        "minio exited during startup; the port may be held by another process",
                    )
                    .await;
                    return internal_error(request.id, message);
                }
            }
            Response::success(request.id, json!({"running": true}))
        }
        "storage.stop" => {
            let _managed_lock = state.managed.lock().await;
            let mut supervisor = state.supervisor.lock().await;
            if !supervisor.is_running(storage::MINIO_SERVICE_NAME) {
                return Response::success(request.id, json!({"running": false}));
            }
            match supervisor.stop(storage::MINIO_SERVICE_NAME).await {
                Ok(_) => Response::success(request.id, json!({"running": false})),
                Err(error) => internal_error(request.id, error),
            }
        }
        "storage.status" => {
            let (installed, running) = {
                let store = state.store.read().await;
                let installed = store.service(storage::MINIO_SERVICE_NAME).is_some();
                drop(store);
                let mut supervisor = state.supervisor.lock().await;
                let running = supervisor.is_running(storage::MINIO_SERVICE_NAME);
                (installed, running)
            };
            Response::success(
                request.id,
                json!({
                    "installed": installed,
                    "running": running,
                    "api_port": storage::MINIO_API_PORT,
                    "console_port": storage::MINIO_CONSOLE_PORT,
                    "endpoint": format!("http://127.0.0.1:{}", storage::MINIO_API_PORT),
                    "console": format!("http://127.0.0.1:{}", storage::MINIO_CONSOLE_PORT),
                    "version": storage::MINIO_VERSION,
                    "engine": "silo (MinIO community fork)",
                }),
            )
        }
        "storage.config" => {
            let _managed_lock = state.managed.lock().await;
            let config_dir = state.config_dir().to_path_buf();
            let credentials =
                match tokio::task::spawn_blocking(move || storage::ensure_credentials(&config_dir))
                    .await
                {
                    Ok(Ok(credentials)) => credentials,
                    Ok(Err(message)) => return internal_error(request.id, message),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("credentials task failed: {error}"),
                        );
                    }
                };
            Response::success(
                request.id,
                json!({
                    "endpoint": format!("http://127.0.0.1:{}", storage::MINIO_API_PORT),
                    "console": format!("http://127.0.0.1:{}", storage::MINIO_CONSOLE_PORT),
                    "api_port": storage::MINIO_API_PORT,
                    "console_port": storage::MINIO_CONSOLE_PORT,
                    "bucket": storage::MINIO_DEFAULT_BUCKET,
                    "env": storage::storage_config_env(&credentials),
                }),
            )
        }
        "storage.wire_env" => {
            let _managed_lock = state.managed.lock().await;
            let config_dir = state.config_dir().to_path_buf();
            let credentials =
                match tokio::task::spawn_blocking(move || storage::ensure_credentials(&config_dir))
                    .await
                {
                    Ok(Ok(credentials)) => credentials,
                    Ok(Err(message)) => return internal_error(request.id, message),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("credentials task failed: {error}"),
                        );
                    }
                };
            managed_wire_env(
                &state,
                &request,
                "storage.wire_env",
                storage::storage_env_writes(&credentials),
                None,
            )
            .await
        }
        "mongo.install" => {
            let _managed_lock = state.managed.lock().await;
            {
                let store = state.store.read().await;
                if store.service(mongo::MONGO_SERVICE_NAME).is_some() {
                    return invalid_params(request.id, "mongodb is already installed");
                }
            }
            let config_dir = state.config_dir().to_path_buf();
            let installed = match tokio::task::spawn_blocking(move || {
                mongo::install_mongo(&config_dir, &RustlsHttpClient::new())
            })
            .await
            {
                Ok(Ok(installed)) => installed,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("mongo install task failed: {error}"),
                    );
                }
            };
            let def = mongo::mongo_service_def(&installed.path, state.config_dir());
            let mut store = state.store.write().await;
            match store.apply(|s| s.add_service(def)) {
                Ok(()) => Response::success(
                    request.id,
                    json!({
                        "version": installed.version,
                        "source": installed.source,
                        "path": installed.path.display().to_string(),
                        "port": mongo::MONGO_PORT,
                        "uri": mongo::mongo_uri(),
                    }),
                ),
                Err(error) => {
                    if installed.source == "downloaded" {
                        let _ = fs::remove_file(&installed.path);
                    }
                    state_error(request.id, error)
                }
            }
        }
        "mongo.uninstall" => {
            let delete_data = match delete_data_param(&request) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let _managed_lock = state.managed.lock().await;
            match managed_uninstall(
                &state,
                request.id.clone(),
                mongo::MONGO_SERVICE_NAME,
                "mongodb",
                mongo::mongo_binary_path(state.config_dir()),
                mongo::mongo_dir(state.config_dir()),
                delete_data,
            )
            .await
            {
                Ok(()) => Response::success(request.id, json!({"removed": true})),
                Err(response) => response,
            }
        }
        "mongo.start" => {
            let _managed_lock = state.managed.lock().await;
            let def = {
                let store = state.store.read().await;
                match store.service(mongo::MONGO_SERVICE_NAME).cloned() {
                    Some(def) => def,
                    None => {
                        return invalid_params(
                            request.id,
                            "mongodb is not installed; run mongo.install first",
                        );
                    }
                }
            };
            {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(mongo::MONGO_SERVICE_NAME) {
                    return Response::success(request.id, json!({"running": true}));
                }
            }
            // mongod refuses a missing dbpath. Recreate it so
            // a data dir removed by hand does not brick start.
            if let Err(error) = fs::create_dir_all(mongo::mongo_data_dir(state.config_dir())) {
                return internal_error(
                    request.id,
                    format!(
                        "cannot create {}: {error}",
                        mongo::mongo_data_dir(state.config_dir()).display()
                    ),
                );
            }
            if let Err(error) = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.start(&def).await
            } {
                let message = managed_start_failure_message(
                    &state,
                    mongo::MONGO_SERVICE_NAME,
                    &format!("could not start mongodb: {error}"),
                )
                .await;
                return internal_error(request.id, message);
            }
            if let Err(error) = mongo::wait_mongo_ready().await {
                {
                    let mut supervisor = state.supervisor.lock().await;
                    let _ = supervisor.stop(mongo::MONGO_SERVICE_NAME).await;
                }
                let message = managed_start_failure_message(
                    &state,
                    mongo::MONGO_SERVICE_NAME,
                    &format!("mongodb started but did not become ready: {error}"),
                )
                .await;
                return internal_error(request.id, message);
            }
            {
                let mut supervisor = state.supervisor.lock().await;
                if !supervisor.is_running(mongo::MONGO_SERVICE_NAME) {
                    drop(supervisor);
                    let message = managed_start_failure_message(
                        &state,
                        mongo::MONGO_SERVICE_NAME,
                        "mongodb exited during startup; the port may be held by another process",
                    )
                    .await;
                    return internal_error(request.id, message);
                }
            }
            Response::success(request.id, json!({"running": true}))
        }
        "mongo.stop" => {
            let _managed_lock = state.managed.lock().await;
            let mut supervisor = state.supervisor.lock().await;
            if !supervisor.is_running(mongo::MONGO_SERVICE_NAME) {
                return Response::success(request.id, json!({"running": false}));
            }
            match supervisor.stop(mongo::MONGO_SERVICE_NAME).await {
                Ok(_) => Response::success(request.id, json!({"running": false})),
                Err(error) => internal_error(request.id, error),
            }
        }
        "mongo.status" => {
            let (installed, running) = {
                let store = state.store.read().await;
                let installed = store.service(mongo::MONGO_SERVICE_NAME).is_some();
                drop(store);
                let mut supervisor = state.supervisor.lock().await;
                let running = supervisor.is_running(mongo::MONGO_SERVICE_NAME);
                (installed, running)
            };
            Response::success(
                request.id,
                json!({
                    "installed": installed,
                    "running": running,
                    "port": mongo::MONGO_PORT,
                    "uri": mongo::mongo_uri(),
                    "version": mongo::MONGO_VERSION,
                    "install_hint": mongo::MONGO_INSTALL_HINT,
                }),
            )
        }
        "mongo.config" => {
            // No secret exists to protect, so no managed lock:
            // the answer is static and stays available while
            // an install download runs.
            Response::success(
                request.id,
                json!({
                    "uri": mongo::mongo_uri(),
                    "port": mongo::MONGO_PORT,
                    "env": mongo::mongo_config_env(),
                    "install_hint": mongo::MONGO_INSTALL_HINT,
                }),
            )
        }
        "mongo.wire_env" => {
            let _managed_lock = state.managed.lock().await;
            managed_wire_env(
                &state,
                &request,
                "mongo.wire_env",
                mongo::mongo_env_writes(),
                Some(mongo::MONGO_INSTALL_HINT),
            )
            .await
        }
        "db.admin_install" => {
            let _managed_lock = state.managed.lock().await;
            {
                let store = state.store.read().await;
                if store.service(db_admin::DB_ADMIN_SERVICE_NAME).is_some() {
                    return invalid_params(request.id, "db admin is already installed");
                }
            }
            let php = match resolve_db_admin_php(&state, request.id.clone()).await {
                Ok(php) => php,
                Err(response) => return response,
            };
            let extensions = {
                let php = php.clone();
                match tokio::task::spawn_blocking(move || db_admin::php_db_extensions(&php)).await {
                    Ok(Ok(extensions)) => extensions,
                    Ok(Err(message)) => return internal_error(request.id, message),
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!("php extension check failed: {error}"),
                        );
                    }
                }
            };
            let config_dir = state.config_dir().to_path_buf();
            let installed = match tokio::task::spawn_blocking(move || {
                db_admin::install_adminer(&config_dir, &RustlsHttpClient::new())
            })
            .await
            {
                Ok(Ok(installed)) => installed,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("db admin install task failed: {error}"),
                    );
                }
            };
            let def = db_admin::db_admin_service_def(&php, state.config_dir());
            {
                let mut store = state.store.write().await;
                if let Err(error) = store.apply(|s| s.add_service(def)) {
                    return state_error(request.id, error);
                }
            }
            let config_dir = state.config_dir().to_path_buf();
            let password = match tokio::task::spawn_blocking(move || {
                db_admin::ensure_admin_password(&config_dir)
            })
            .await
            {
                Ok(Ok(password)) => password,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("admin password task failed: {error}"),
                    );
                }
            };
            let user_results = ensure_db_admin_users(&state, &password).await;
            let user_errors: Vec<Value> = user_results
                .iter()
                .filter_map(|(name, result)| {
                    result.as_ref().err().map(|message| json!({"name": name, "error": message}))
                })
                .collect();
            Response::success(
                request.id,
                json!({
                    "version": installed.version,
                    "source": installed.source,
                    "path": installed.path.display().to_string(),
                    "port": db_admin::DB_ADMIN_PORT,
                    "url": format!("http://127.0.0.1:{}/", db_admin::DB_ADMIN_PORT),
                    "user": db_admin::DB_ADMIN_USER,
                    "php": php.display().to_string(),
                    "php_extensions": {
                        "mysqli": extensions.mysqli,
                        "pgsql": extensions.pgsql,
                    },
                    "databases": db_admin_database_rows(&state).await,
                    "user_errors": user_errors,
                }),
            )
        }
        "db.admin_uninstall" => {
            let delete_data = match delete_data_param(&request) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let _managed_lock = state.managed.lock().await;
            {
                let store = state.store.read().await;
                if store.service(db_admin::DB_ADMIN_SERVICE_NAME).is_none() {
                    return invalid_params(
                        request.id,
                        "db admin is not installed; run db.admin_install first",
                    );
                }
            }
            {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(db_admin::DB_ADMIN_SERVICE_NAME)
                    && let Err(message) = supervisor.stop(db_admin::DB_ADMIN_SERVICE_NAME).await
                {
                    return internal_error(request.id, message);
                }
            }
            if let Err(error) =
                remove_file_if_exists(&db_admin::adminer_file_path(state.config_dir()))
            {
                return internal_error(request.id, error);
            }
            {
                let mut store = state.store.write().await;
                if let Err(error) =
                    store.apply(|s| s.remove_service(db_admin::DB_ADMIN_SERVICE_NAME))
                {
                    return state_error(request.id, error);
                }
            }
            state.db_admin_ready.lock().await.clear();
            if delete_data {
                let dir = db_admin::adminer_dir(state.config_dir());
                match fs::remove_dir_all(&dir) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return internal_error(
                            request.id,
                            format!(
                                "db admin was uninstalled but {} could not be removed: {error}",
                                dir.display()
                            ),
                        );
                    }
                }
                if let Err(error) =
                    remove_file_if_exists(&db_admin::db_admin_password_path(state.config_dir()))
                {
                    return internal_error(request.id, error);
                }
            }
            Response::success(request.id, json!({"removed": true}))
        }
        "db.admin_start" => {
            let _managed_lock = state.managed.lock().await;
            {
                let store = state.store.read().await;
                if store.service(db_admin::DB_ADMIN_SERVICE_NAME).is_none() {
                    return invalid_params(
                        request.id,
                        "db admin is not installed; run db.admin_install first",
                    );
                }
            }
            // Ensure the login user in every running database
            // first, also when Adminer already runs: a
            // database started after Adminer gets its user on
            // the next Open, which calls start again.
            let config_dir = state.config_dir().to_path_buf();
            let password = match tokio::task::spawn_blocking(move || {
                db_admin::ensure_admin_password(&config_dir)
            })
            .await
            {
                Ok(Ok(password)) => password,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("admin password task failed: {error}"),
                    );
                }
            };
            let user_results = ensure_db_admin_users(&state, &password).await;
            let user_errors: Vec<Value> = user_results
                .iter()
                .filter_map(|(name, result)| {
                    result.as_ref().err().map(|message| json!({"name": name, "error": message}))
                })
                .collect();
            {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(db_admin::DB_ADMIN_SERVICE_NAME) {
                    return Response::success(
                        request.id,
                        json!({
                            "running": true,
                            "url": format!("http://127.0.0.1:{}/", db_admin::DB_ADMIN_PORT),
                            "databases": db_admin_database_rows(&state).await,
                            "user_errors": user_errors,
                        }),
                    );
                }
            }
            let php = match resolve_db_admin_php(&state, request.id.clone()).await {
                Ok(php) => php,
                Err(response) => return response,
            };
            let def = db_admin::db_admin_service_def(&php, state.config_dir());
            {
                // Refresh the stored definition: the resolved
                // PHP may have changed since install.
                let mut store = state.store.write().await;
                let def = def.clone();
                if let Err(error) = store.apply(|s| {
                    let _ = s.remove_service(db_admin::DB_ADMIN_SERVICE_NAME);
                    s.add_service(def)
                }) {
                    return state_error(request.id, error);
                }
            }
            if let Err(error) = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.start(&def).await
            } {
                let message = managed_start_failure_message(
                    &state,
                    db_admin::DB_ADMIN_SERVICE_NAME,
                    &format!("could not start db admin: {error}"),
                )
                .await;
                return internal_error(request.id, message);
            }
            if let Err(error) = db_admin::wait_db_admin_ready().await {
                {
                    let mut supervisor = state.supervisor.lock().await;
                    let _ = supervisor.stop(db_admin::DB_ADMIN_SERVICE_NAME).await;
                }
                let message = managed_start_failure_message(
                    &state,
                    db_admin::DB_ADMIN_SERVICE_NAME,
                    &format!("db admin started but did not become ready: {error}"),
                )
                .await;
                return internal_error(request.id, message);
            }
            {
                let mut supervisor = state.supervisor.lock().await;
                if !supervisor.is_running(db_admin::DB_ADMIN_SERVICE_NAME) {
                    drop(supervisor);
                    let message = managed_start_failure_message(
                        &state,
                        db_admin::DB_ADMIN_SERVICE_NAME,
                        "db admin exited during startup; the port may be held by another process",
                    )
                    .await;
                    return internal_error(request.id, message);
                }
            }
            Response::success(
                request.id,
                json!({
                    "running": true,
                    "url": format!("http://127.0.0.1:{}/", db_admin::DB_ADMIN_PORT),
                    "databases": db_admin_database_rows(&state).await,
                    "user_errors": user_errors,
                }),
            )
        }
        "db.admin_stop" => {
            let _managed_lock = state.managed.lock().await;
            let mut supervisor = state.supervisor.lock().await;
            if !supervisor.is_running(db_admin::DB_ADMIN_SERVICE_NAME) {
                return Response::success(request.id, json!({"running": false}));
            }
            match supervisor.stop(db_admin::DB_ADMIN_SERVICE_NAME).await {
                Ok(_) => Response::success(request.id, json!({"running": false})),
                Err(error) => internal_error(request.id, error),
            }
        }
        "db.admin_status" => {
            let installed = {
                let store = state.store.read().await;
                store.service(db_admin::DB_ADMIN_SERVICE_NAME).is_some()
            };
            let running = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.is_running(db_admin::DB_ADMIN_SERVICE_NAME)
            };
            Response::success(
                request.id,
                json!({
                    "installed": installed,
                    "running": running,
                    "port": db_admin::DB_ADMIN_PORT,
                    "url": format!("http://127.0.0.1:{}/", db_admin::DB_ADMIN_PORT),
                    "version": db_admin::ADMINER_VERSION,
                    "user": db_admin::DB_ADMIN_USER,
                    "databases": db_admin_database_rows(&state).await,
                }),
            )
        }
        "db.admin_config" => {
            let _managed_lock = state.managed.lock().await;
            let config_dir = state.config_dir().to_path_buf();
            let password = match tokio::task::spawn_blocking(move || {
                db_admin::ensure_admin_password(&config_dir)
            })
            .await
            {
                Ok(Ok(password)) => password,
                Ok(Err(message)) => return internal_error(request.id, message),
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("admin password task failed: {error}"),
                    );
                }
            };
            Response::success(
                request.id,
                json!({
                    "url": format!("http://127.0.0.1:{}/", db_admin::DB_ADMIN_PORT),
                    "port": db_admin::DB_ADMIN_PORT,
                    "user": db_admin::DB_ADMIN_USER,
                    "password": password,
                    "databases": db_admin_database_rows(&state).await,
                }),
            )
        }
        "reverb.status" => {
            let project = match resolve_reverb_project(&state, &request).await {
                Ok(project) => project,
                Err(response) => return response,
            };
            Response::success(request.id, reverb_status_json(&state, &project).await)
        }
        "reverb.start" => {
            // One runtime-operation lock for the whole handler,
            // same as `projects.serve`: resolve plus create plus
            // start cannot interleave with an uninstall removing
            // the resolved PHP.
            let _runtime_lock = state.runtimes.lock().await;
            let project = match resolve_reverb_project(&state, &request).await {
                Ok(project) => project,
                Err(response) => return response,
            };
            if !env::looks_like_laravel(&project.path) {
                return invalid_params(
                    request.id,
                    format!(
                        "project {} does not look like Laravel (no artisan file and no laravel/framework in composer.json); reverb.start only runs Laravel projects",
                        project.path.display()
                    ),
                );
            }
            if !reverb::reverb_detected(&project.path) {
                return invalid_params(
                    request.id,
                    format!(
                        "laravel/reverb is not installed in {}; run {} in the project first",
                        project.path.display(),
                        reverb::REVERB_INSTALL_HINT
                    ),
                );
            }
            if let Some(pin) = &project.pin
                && pin.runtime != "php"
            {
                let pinned = match &pin.version {
                    Some(version) => format!("{} {version}", pin.runtime),
                    None => format!("{} (default)", pin.runtime),
                };
                return invalid_params(
                    request.id,
                    format!(
                        "project {} is pinned to {pinned}; reverb.start runs it with php, clear the pin with `projects.clear_runtime` first",
                        project.path.display()
                    ),
                );
            }
            // Idempotent: a running Reverb for this project is
            // the answer, whatever port it holds.
            if let Some(def) = reverb_definition(&state, &project.path).await {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(&def.name) {
                    drop(supervisor);
                    return Response::success(
                        request.id,
                        reverb_status_json(&state, &project).await,
                    );
                }
            }
            // Resolve the project PHP, pin included, same
            // pattern as `projects.serve`.
            let (installs, defaults) = {
                let store = state.store.read().await;
                (store.state.runtime_installs.clone(), store.state.runtime_defaults.clone())
            };
            let detected = detect_runtimes_path_only().await;
            let companions = detect_runtimes_companions(&state).await;
            let pin = project.pin.clone();
            let resolved = match tokio::task::spawn_blocking(move || {
                resolve_runtime_for_project(
                    &installs,
                    &defaults,
                    pin.as_ref(),
                    &detected,
                    &companions,
                    "php",
                )
            })
            .await
            {
                Ok(Ok(resolved)) => resolved,
                Ok(Err(error)) => return resolve_error(request.id, error),
                Err(error) => {
                    return internal_error(request.id, format!("resolve task failed: {error}"));
                }
            };
            let name = match reverb_definition(&state, &project.path).await {
                Some(def) => def.name,
                None => reverb_service_name(&project),
            };
            if name.len() > MAX_SERVICE_NAME_LEN {
                return invalid_params(
                    request.id,
                    format!(
                        "service name {name:?} exceeds {MAX_SERVICE_NAME_LEN} characters; link the project under a shorter domain first"
                    ),
                );
            }
            // A foreign service with our name is the user's,
            // never silently replaced. Ours is kind reverb on
            // this workdir, handled above.
            {
                let store = state.store.read().await;
                if let Some(existing) = store.service(&name) {
                    let ours = existing.kind.as_deref() == Some(reverb::REVERB_KIND)
                        && existing
                            .workdir
                            .as_deref()
                            .is_some_and(|workdir| same_project(Path::new(workdir), &project.path));
                    if !ours {
                        return invalid_params(
                            request.id,
                            format!(
                                "service {name:?} already exists; remove it with `services.remove` first"
                            ),
                        );
                    }
                }
            }
            // Port: the stored port when free (wire stays
            // true), else 8080, else the next free port up.
            // A lost bind race retries on a fresh port.
            let preferred = reverb_definition(&state, &project.path)
                .await
                .and_then(|def| def.port)
                .unwrap_or(reverb::REVERB_DEFAULT_PORT);
            let mut tried: Vec<u16> = Vec::new();
            let mut last_error = String::new();
            for _attempt in 0..SERVE_PORT_ATTEMPTS {
                let port = reverb_free_port(preferred, &tried).await;
                tried.push(port);
                let def = reverb::reverb_service_def(&name, &resolved.binary, &project.path, port);
                {
                    let mut store = state.store.write().await;
                    let def = def.clone();
                    let name = name.clone();
                    if let Err(error) = store.apply(|s| {
                        let _ = s.remove_service(&name);
                        s.add_service(def)
                    }) {
                        return state_error(request.id, error);
                    }
                }
                let started = {
                    let mut supervisor = state.supervisor.lock().await;
                    supervisor.start(&def).await
                };
                if let Err(error) = started {
                    last_error = format!("could not start reverb: {error}");
                    continue;
                }
                match reverb::wait_reverb_ready(port).await {
                    Ok(()) => {
                        let alive = {
                            let mut supervisor = state.supervisor.lock().await;
                            supervisor.is_running(&name)
                        };
                        if alive {
                            return Response::success(
                                request.id,
                                reverb_status_json(&state, &project).await,
                            );
                        }
                        last_error =
                            "reverb exited during startup; the port may be held by another process"
                                .to_string();
                    }
                    Err(error) => {
                        let alive = {
                            let mut supervisor = state.supervisor.lock().await;
                            supervisor.is_running(&name)
                        };
                        if alive {
                            // The child runs but never accepted:
                            // a project config problem, not a
                            // port race. Stop it and say so.
                            let mut supervisor = state.supervisor.lock().await;
                            let _ = supervisor.stop(&name).await;
                            drop(supervisor);
                            let message = managed_start_failure_message(
                                &state,
                                &name,
                                &format!("reverb started but did not become ready: {error}"),
                            )
                            .await;
                            return internal_error(request.id, message);
                        }
                        last_error = format!("reverb exited during startup: {error}");
                    }
                }
            }
            let message = managed_start_failure_message(
                &state,
                &name,
                &format!(
                    "could not start reverb after {SERVE_PORT_ATTEMPTS} attempts; last error: {last_error}"
                ),
            )
            .await;
            internal_error(request.id, message)
        }
        "reverb.stop" => {
            let project = match resolve_reverb_project(&state, &request).await {
                Ok(project) => project,
                Err(response) => return response,
            };
            // Idempotent. The definition stays, like search
            // and storage stop: the stored port keeps the
            // wired `.env` true on the next start. Unserve
            // deletes its definition because the proxy route
            // derives from it; no route derives from Reverb.
            if let Some(def) = reverb_definition(&state, &project.path).await {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(&def.name)
                    && let Err(error) = supervisor.stop(&def.name).await
                {
                    return internal_error(request.id, error);
                }
            }
            Response::success(request.id, reverb_status_json(&state, &project).await)
        }
        "reverb.wire_env" => {
            let project = match resolve_reverb_project(&state, &request).await {
                Ok(project) => project,
                Err(response) => return response,
            };
            // The stored port when a definition exists, else
            // the default the first start will prefer. The
            // shared wire path revalidates known plus Laravel
            // and writes atomically with a one-time backup.
            let port = reverb_definition(&state, &project.path)
                .await
                .and_then(|def| def.port)
                .unwrap_or(reverb::REVERB_DEFAULT_PORT);
            managed_wire_env(
                &state,
                &request,
                "reverb.wire_env",
                reverb::reverb_env_writes(port),
                None,
            )
            .await
        }
        "share.start" => {
            let _share_lock = state.share.lock().await;
            let site = match required_str(&request, "site") {
                Ok(site) => site.to_string(),
                Err(response) => return response,
            };
            if let Err(message) = share::validate_share_site(&site) {
                return invalid_params(request.id, message);
            }
            let provider = match request.params.get("provider") {
                None | Some(Value::Null) => "cloudflared".to_string(),
                Some(Value::String(value)) => value.clone(),
                Some(_) => {
                    return invalid_params(request.id, "params.provider must be a string");
                }
            };
            if share::provider_for(&provider).is_none() {
                return invalid_params(
                    request.id,
                    format!(
                        "unknown provider {provider:?}; supported providers are \
                        \"cloudflared\" and \"expose\""
                    ),
                );
            }
            // Provider-specific params are refused for the other
            // provider, never silently ignored: a caller that
            // asked for a subdomain must know it did not get
            // one, and a caller that asked for allowed-mail
            // must know expose does not enforce it.
            let mut expose_params: [Option<String>; 3] = [None, None, None];
            for (index, field) in ["server", "subdomain", "basic_auth"].iter().enumerate() {
                match request.params.get(field) {
                    None | Some(Value::Null) => {}
                    Some(Value::String(value)) => {
                        if provider != "expose" {
                            return invalid_params(
                                request.id,
                                format!(
                                    "params.{field} is not supported by provider \
                                    cloudflared; use provider \"expose\" or omit it"
                                ),
                            );
                        }
                        expose_params[index] = Some(value.clone());
                    }
                    Some(_) => {
                        return invalid_params(
                            request.id,
                            format!("params.{field} must be a string"),
                        );
                    }
                }
            }
            let [server, subdomain, basic_auth] = expose_params;
            if let Some(server) = &server
                && let Err(message) = share::validate_expose_label("server", server)
            {
                return invalid_params(request.id, message);
            }
            if let Some(subdomain) = &subdomain
                && let Err(message) = share::validate_expose_label("subdomain", subdomain)
            {
                return invalid_params(request.id, message);
            }
            if let Some(basic_auth) = &basic_auth
                && let Err(message) = share::validate_basic_auth(basic_auth)
            {
                return invalid_params(request.id, message);
            }
            let allowed_mail: Vec<String> = match request.params.get("allowed_mail") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::String(value)) => value
                    .split(',')
                    .map(|entry| entry.trim().to_string())
                    .filter(|entry| !entry.is_empty())
                    .collect(),
                Some(Value::Array(items)) => {
                    // An array element may itself be
                    // comma-separated (the CLI sends one array
                    // element per `--allowed-mail` flag, and a
                    // flag value may hold commas), and entries
                    // may carry spaces: split and trim exactly
                    // like the string branch above.
                    let mut out = Vec::new();
                    for item in items {
                        match item.as_str() {
                            Some(value) => {
                                for entry in value.split(',') {
                                    let entry = entry.trim().to_string();
                                    if !entry.is_empty() {
                                        out.push(entry);
                                    }
                                }
                            }
                            None => {
                                return invalid_params(
                                    request.id,
                                    "params.allowed_mail must be a string or an array of strings",
                                );
                            }
                        }
                    }
                    out
                }
                Some(_) => {
                    return invalid_params(
                        request.id,
                        "params.allowed_mail must be a string or an array of strings",
                    );
                }
            };
            if provider == "expose" && !allowed_mail.is_empty() {
                return invalid_params(
                    request.id,
                    "params.allowed_mail is not supported by provider expose; \
                    use provider \"cloudflared\" or omit it",
                );
            }
            for entry in &allowed_mail {
                if let Err(message) = share::validate_allowed_mail(entry) {
                    return invalid_params(request.id, message);
                }
            }
            // The site must be a known domain, and its secured flag
            // decides the tunnel target. Read under the certs lock,
            // in the same order as `domains.list`, so a re-secure
            // in flight cannot make this read a stale record. The
            // project path and pin ride along for the expose PHP
            // resolution below.
            let (known, secured, pin) = {
                let _cert_guard = state.certs.lock().await;
                let store = state.store.read().await;
                let found = known_projects(&store, KNOWN_SCAN_DEPTH);
                let known =
                    found.iter().any(|(_, domain, _)| domain.as_deref() == Some(site.as_str()))
                        || known_domains(&store, KNOWN_SCAN_DEPTH).iter().any(|d| d == &site);
                let project_path = found
                    .iter()
                    .find(|(_, domain, _)| domain.as_deref() == Some(site.as_str()))
                    .map(|(project, _, _)| project.path.clone());
                let pin = project_path.as_ref().and_then(|path| {
                    let known_paths: Vec<PathBuf> =
                        found.iter().map(|(project, _, _)| project.path.clone()).collect();
                    pin_for_nearest_project(&store.state.runtime_pins, &known_paths, path)
                });
                let certs = certs_dir(state.config_dir());
                let secured = store.domain_cert(&site).is_some_and(|_| leaf_exists(&certs, &site));
                (known, secured, pin)
            };
            if !known {
                return invalid_params(
                    request.id,
                    format!(
                        "site {site:?} is not known to the daemon; park its parent with \
                        projects.park or link it with projects.link first"
                    ),
                );
            }
            // Idempotent start: a live share returns its URL
            // without spawning a second tunnel, whichever
            // provider the caller asked for. The record names
            // the provider that is actually running.
            if let Some(record) = share_live_record(&state, &site).await {
                // Same dashboard a fresh expose start returns:
                // read it from the running tunnel's log. The
                // record itself does not store it.
                let dashboard = if record.provider == "expose" {
                    let name = share::share_service_name(&site);
                    let supervisor = state.supervisor.lock().await;
                    supervisor
                        .logs(&name, 50)
                        .ok()
                        .and_then(|(lines, _)| share::parse_expose_dashboard(&lines.join("\n")))
                        .map(Value::String)
                        .unwrap_or(Value::Null)
                } else {
                    Value::Null
                };
                return Response::success(
                    request.id,
                    json!({
                        "site": record.site,
                        "provider": record.provider,
                        "url": record.url,
                        "dashboard": dashboard,
                    }),
                );
            }
            let name = share::share_service_name(&site);
            // The definition check comes first, before the
            // supervisor recovery below: dots in a site become
            // dashes in the service name, so `foo.bar.test` and
            // `foo-bar.test` share `share-foo-bar-test`, and a
            // recovery that runs first would hand back the
            // other site's URL. A definition whose site is a
            // different site, or no share tunnel at all, is
            // refused here.
            let def = {
                let store = state.store.read().await;
                store.service(&name).cloned()
            };
            if let Some(def) = &def {
                match share::service_def_site(def).as_deref() {
                    Some(host) if host == site => {}
                    Some(host) => {
                        return invalid_params(
                            request.id,
                            format!(
                                "service {name:?} already exists for site {host:?} (dots in a \
                                site become dashes in the service name); share names collide"
                            ),
                        );
                    }
                    None => {
                        return invalid_params(
                            request.id,
                            format!(
                                "service {name:?} already exists but is not a share tunnel; \
                                remove it with services.remove {name} first"
                            ),
                        );
                    }
                }
            }
            // A definition from the other provider is replaced,
            // not reused: its command and argv shape belong to
            // that provider. The unfiltered definition still
            // names the provider of a tunnel that is already
            // running, which the recovery below must parse with
            // that provider's parser, not the requested one.
            let running_def = def.clone();
            let def = def.filter(|def| share::service_def_provider(def) == Some(provider.as_str()));
            {
                let mut supervisor = state.supervisor.lock().await;
                if supervisor.is_running(&name) {
                    // A tunnel runs but the map has no URL for it
                    // (a manual `services.start`, or a stop racing
                    // this start): recover the URL from the log it
                    // already printed, instead of spawning a second
                    // tunnel or reporting a start that never happened.
                    // The definition names the provider that is
                    // actually running, and its parser reads the log.
                    let running_provider = running_def
                        .as_ref()
                        .and_then(share::service_def_provider)
                        .unwrap_or("cloudflared");
                    let found = supervisor.logs(&name, 50).ok().and_then(|(lines, _)| {
                        let text = lines.join("\n");
                        share::parse_share_url(running_provider, &text)
                            .map(|url| (url, share::parse_expose_dashboard(&text)))
                    });
                    match found {
                        Some((url, dashboard)) => {
                            let dashboard = if running_provider == "expose" {
                                dashboard.map(Value::String).unwrap_or(Value::Null)
                            } else {
                                Value::Null
                            };
                            drop(supervisor);
                            let mut shares = state.shares.lock().await;
                            shares.insert(
                                site.clone(),
                                ShareRecord::new(&site, running_provider, &url),
                            );
                            return Response::success(
                                request.id,
                                json!({
                                    "site": site,
                                    "provider": running_provider,
                                    "url": url,
                                    "dashboard": dashboard,
                                }),
                            );
                        }
                        None => {
                            return internal_error(
                                request.id,
                                format!(
                                    "a tunnel for site {site:?} is already running but no public \
                                    URL was found in its log; stop it with services.stop {name} \
                                    and run share.start again"
                                ),
                            );
                        }
                    }
                }
            }
            let target = share::ShareTarget {
                site: site.clone(),
                secured,
                allowed_mail: allowed_mail.clone(),
                server,
                subdomain,
                basic_auth,
            };
            // Build the definition for the requested provider.
            // An existing definition of the same provider keeps
            // its command (the seeded/fake path in tests, the
            // operator-managed path in production) and only its
            // args and workdir are rebuilt from the params. A
            // fresh start provisions first: cloudflared binary,
            // or Expose PHAR plus a resolved PHP.
            let config_dir = state.config_dir().to_path_buf();
            let fresh_def = if def.is_none() {
                if provider == "expose" {
                    // No token, no spawn: without one the client
                    // starts a browser login flow and polls for
                    // minutes, which must never happen under the
                    // supervisor.
                    if share::read_expose_token(&config_dir).is_none() {
                        return internal_error(
                            request.id,
                            "no Expose token is stored; set one with `herd share token \
                            <TOKEN>` or in Settings, then run share.start again"
                                .to_string(),
                        );
                    }
                    // Provision first: which client runs decides
                    // whether PHP matters at all. A system
                    // `expose` binary finds PHP through its own
                    // shebang, so an old or missing resolved PHP
                    // must not block it. Only the managed PHAR
                    // needs the resolved PHP, gated at >= 8.2.
                    let provision_dir = config_dir.clone();
                    let installed = match tokio::task::spawn_blocking(move || {
                        share::install_expose(&provision_dir, &RustlsHttpClient::new())
                    })
                    .await
                    {
                        Ok(Ok(installed)) => installed,
                        Ok(Err(message)) => return internal_error(request.id, message),
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("share provision task failed: {error}"),
                            );
                        }
                    };
                    // Heal the generated client config from the
                    // stored token before spawning.
                    if let Err(message) = share::write_expose_local_config(&config_dir) {
                        return internal_error(request.id, message);
                    }
                    Some(match installed {
                        share::ExposeBinary::System(binary) => {
                            share::expose_service_def(&binary, None, &config_dir, &target)
                        }
                        share::ExposeBinary::ManagedPhar(phar) => {
                            // Resolve PHP like `projects.serve`:
                            // project pin, then global default,
                            // then system.
                            let (installs, defaults) = {
                                let store = state.store.read().await;
                                (
                                    store.state.runtime_installs.clone(),
                                    store.state.runtime_defaults.clone(),
                                )
                            };
                            let detected = detect_runtimes_path_only().await;
                            let companions = detect_runtimes_companions(&state).await;
                            let pin = pin.clone();
                            let resolved = match tokio::task::spawn_blocking(move || {
                                resolve_runtime_for_project(
                                    &installs,
                                    &defaults,
                                    pin.as_ref(),
                                    &detected,
                                    &companions,
                                    "php",
                                )
                            })
                            .await
                            {
                                Ok(Ok(resolved)) => resolved,
                                Ok(Err(error)) => return resolve_error(request.id, error),
                                Err(error) => {
                                    return internal_error(
                                        request.id,
                                        format!("resolve task failed: {error}"),
                                    );
                                }
                            };
                            match share::php_version_at_least(
                                &resolved.version,
                                share::EXPOSE_MIN_PHP,
                            ) {
                                Ok(true) => {}
                                Ok(false) => {
                                    let (major, minor, _) = share::EXPOSE_MIN_PHP;
                                    return internal_error(
                                        request.id,
                                        format!(
                                            "Expose needs PHP {major}.{minor} or newer; the \
                                            resolved PHP is {} ({})",
                                            resolved.version,
                                            resolved.binary.display()
                                        ),
                                    );
                                }
                                Err(message) => return internal_error(request.id, message),
                            }
                            share::expose_service_def(
                                &resolved.binary,
                                Some(&phar),
                                &config_dir,
                                &target,
                            )
                        }
                    })
                } else {
                    let provision_dir = config_dir.clone();
                    let installed = match tokio::task::spawn_blocking(move || {
                        share::ensure_cloudflared(&provision_dir, None, &RustlsHttpClient::new())
                    })
                    .await
                    {
                        Ok(Ok(installed)) => installed,
                        Ok(Err(message)) => return internal_error(request.id, message),
                        Err(error) => {
                            return internal_error(
                                request.id,
                                format!("share provision task failed: {error}"),
                            );
                        }
                    };
                    if !target.allowed_mail.is_empty() {
                        match share::version_at_least(
                            &installed.version,
                            share::ALLOWED_MAIL_MIN_VERSION,
                        ) {
                            Ok(true) => {}
                            Ok(false) => {
                                let (major, minor, patch) = share::ALLOWED_MAIL_MIN_VERSION;
                                return invalid_params(
                                    request.id,
                                    format!(
                                        "--allowed-mail needs cloudflared {major}.{minor}.{patch} or \
                                        newer (found {})",
                                        installed.version
                                    ),
                                );
                            }
                            Err(message) => return internal_error(request.id, message),
                        }
                    }
                    Some(share::cloudflared_service_def(&installed.path, &config_dir, &target))
                }
            } else {
                None
            };
            let def = match (def, fresh_def) {
                (Some(mut def), _) => {
                    // The definition is derived state: the RPC
                    // params are the source of truth, so the args
                    // are rebuilt from them (a domain secured after
                    // the first share, or different options, must
                    // reach the tunnel). The command stays. For
                    // expose the PHAR prefix is the first arg when
                    // it names a `.phar` file; a system binary
                    // carries no prefix.
                    let (args, workdir) = if provider == "expose" {
                        if share::read_expose_token(&config_dir).is_none() {
                            return internal_error(
                                request.id,
                                "no Expose token is stored; set one with `herd share token \
                                <TOKEN>` or in Settings, then run share.start again"
                                    .to_string(),
                            );
                        }
                        if let Err(message) = share::write_expose_local_config(&config_dir) {
                            return internal_error(request.id, message);
                        }
                        let mut args = Vec::new();
                        if let Some(first) = def.args.first()
                            && first.ends_with(".phar")
                        {
                            args.push(first.clone());
                        }
                        args.extend(share::expose_args(&target));
                        (args, share::expose_dir(&config_dir))
                    } else {
                        // The existing binary is version-checked,
                        // like the fresh path: an old cloudflared
                        // must not silently drop --allowed-mail.
                        let existing = PathBuf::from(&def.command);
                        let provision_dir = config_dir.clone();
                        let installed = match tokio::task::spawn_blocking(move || {
                            share::ensure_cloudflared(
                                &provision_dir,
                                Some(&existing),
                                &RustlsHttpClient::new(),
                            )
                        })
                        .await
                        {
                            Ok(Ok(installed)) => installed,
                            Ok(Err(message)) => return internal_error(request.id, message),
                            Err(error) => {
                                return internal_error(
                                    request.id,
                                    format!("share provision task failed: {error}"),
                                );
                            }
                        };
                        if !target.allowed_mail.is_empty() {
                            match share::version_at_least(
                                &installed.version,
                                share::ALLOWED_MAIL_MIN_VERSION,
                            ) {
                                Ok(true) => {}
                                Ok(false) => {
                                    let (major, minor, patch) = share::ALLOWED_MAIL_MIN_VERSION;
                                    return invalid_params(
                                        request.id,
                                        format!(
                                            "--allowed-mail needs cloudflared {major}.{minor}.{patch} or \
                                            newer (found {})",
                                            installed.version
                                        ),
                                    );
                                }
                                Err(message) => return internal_error(request.id, message),
                            }
                        }
                        (share::cloudflared_args(&target), share::cloudflared_dir(&config_dir))
                    };
                    let workdir = workdir.to_string_lossy().into_owned();
                    if def.args != args || def.workdir.as_deref() != Some(workdir.as_str()) {
                        let mut store = state.store.write().await;
                        let update = store.apply(|s| {
                            if let Some(existing) =
                                s.state.services.iter_mut().find(|d| d.name == name)
                            {
                                existing.args = args.clone();
                                existing.workdir = Some(workdir.clone());
                                existing.kind = Some("share".to_string());
                            }
                            Ok(())
                        });
                        if let Err(error) = update {
                            return state_error(request.id, error);
                        }
                        def.args = args;
                        def.workdir = Some(workdir);
                        def.kind = Some("share".to_string());
                    }
                    def
                }
                (None, Some(def)) => {
                    let mut store = state.store.write().await;
                    // A definition of the other provider may
                    // still sit under this name; replace it.
                    let applied = store.apply(|s| {
                        s.state.services.retain(|d| d.name != name);
                        s.add_service(def.clone())
                    });
                    match applied {
                        Ok(()) => def,
                        Err(error) => return state_error(request.id, error),
                    }
                }
                (None, None) => unreachable!("fresh def is built when no def exists"),
            };
            // The supervisor log is append-only, and the wait
            // below returns the first URL it finds in the last
            // 50 lines: a log left by a dead tunnel (crash, a
            // direct `services.stop`, daemon restart, or a
            // failed `share.stop`) still holds that tunnel's
            // URL, and a fresh start would return it instead
            // of the new tunnel's URL. Remove the stale log
            // before spawning so the wait can only see this
            // run's lines. `share.stop` removes the log on its
            // clean path; this covers every other path.
            {
                let log_path = {
                    let supervisor = state.supervisor.lock().await;
                    supervisor.log_path(&name)
                };
                if let Err(error) = remove_file_if_exists(&log_path) {
                    return internal_error(request.id, error);
                }
            }
            if let Err(error) = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.start(&def).await
            } {
                let message = share_start_failure_message(
                    &state,
                    &name,
                    &format!("could not start {provider}: {error}"),
                )
                .await;
                // The definition stays: a failed start (a bad flag,
                // a missing directory) is transient, and destroying
                // the definition would force a re-provision to retry
                // it (same rule as `mail.start`).
                return internal_error(request.id, message);
            }
            // The wait locks the supervisor per poll, never
            // across the whole wait: a slow tunnel start must
            // not block every other supervisor operation.
            let url_result = share::wait_for_tunnel_url(&state.supervisor, &name, &provider).await;
            let (url, dashboard) = match url_result {
                Ok(found) => found,
                Err(error) => {
                    let mut supervisor = state.supervisor.lock().await;
                    let _ = supervisor.stop(&name).await;
                    let message = share_start_failure_message(&state, &name, &error).await;
                    // The definition stays, same as above: the
                    // operator fixes the cause and retries
                    // `share.start`.
                    return internal_error(request.id, message);
                }
            };
            {
                let mut shares = state.shares.lock().await;
                shares.insert(site.clone(), ShareRecord::new(&site, &provider, &url));
            }
            Response::success(
                request.id,
                json!({
                    "site": site,
                    "provider": provider,
                    "url": url,
                    "dashboard": dashboard.map(Value::String).unwrap_or(Value::Null),
                }),
            )
        }
        "share.stop" => {
            let site = match required_str(&request, "site") {
                Ok(site) => site.to_string(),
                Err(response) => return response,
            };
            if let Err(message) = share::validate_share_site(&site) {
                return invalid_params(request.id, message);
            }
            let _share_lock = state.share.lock().await;
            let name = share::share_service_name(&site);
            // Dots in a site become dashes in the service name,
            // so `foo.bar.test` and `foo-bar.test` share
            // `share-foo-bar-test`: refuse to stop another
            // site's tunnel (or a non-share service that
            // happens to use the name). No definition means
            // nothing was ever shared here, and the stop stays
            // idempotent.
            {
                let store = state.store.read().await;
                if let Some(def) = store.service(&name) {
                    match share::service_def_site(def).as_deref() {
                        Some(host) if host == site => {}
                        Some(host) => {
                            return invalid_params(
                                request.id,
                                format!(
                                    "service {name:?} belongs to site {host:?} (dots in a site \
                                    become dashes in the service name); stop that site instead"
                                ),
                            );
                        }
                        None => {
                            return invalid_params(
                                request.id,
                                format!(
                                    "service {name:?} is not a share tunnel; remove it with \
                                    services.remove {name} first"
                                ),
                            );
                        }
                    }
                }
            }
            let log_path = {
                let mut supervisor = state.supervisor.lock().await;
                let log_path = supervisor.log_path(&name);
                if supervisor.is_running(&name) {
                    match supervisor.stop(&name).await {
                        Ok(_) => {}
                        Err(error) => return internal_error(request.id, error),
                    }
                }
                log_path
            };
            // The share is gone either way: drop the map entry,
            // the service definition, and the log, so a stopped
            // share leaves nothing behind. A `share-*` definition
            // is Herd-managed by definition; the tunnel's URL is
            // dead the moment the process stops, so a leftover
            // definition could only be started again with a stale
            // URL. The binary stays in `<config>/cloudflared/` for
            // the next `share.start` (no re-download).
            {
                let mut shares = state.shares.lock().await;
                shares.remove(&site);
            }
            // A real store error is reported, like
            // `mail.uninstall`: a failed write must not
            // silently leave the definition behind. The
            // definition may legitimately be absent (a stop
            // for a site that was never shared), so only
            // remove when it exists.
            {
                let mut store = state.store.write().await;
                if store.service(&name).is_some()
                    && let Err(error) = store.apply(|s| s.remove_service(&name))
                {
                    return state_error(request.id, error);
                }
            }
            if let Err(error) = remove_file_if_exists(&log_path) {
                return internal_error(request.id, error);
            }
            Response::success(request.id, json!({"site": site, "sharing": false}))
        }
        "share.list" => {
            // One pass under both locks (shares map first,
            // supervisor second): prune records whose process
            // died, and cross-check each live record against
            // its tunnel log, so a manual restart cannot leave
            // a dead URL in the list either (see
            // `share_correct_url`).
            let mut shares = state.shares.lock().await;
            let mut supervisor = state.supervisor.lock().await;
            let mut sites: Vec<String> = shares.keys().cloned().collect();
            sites.sort();
            let mut live = Vec::new();
            for site in sites {
                if supervisor.is_running(&share::share_service_name(&site)) {
                    if let Some(record) = shares.get_mut(&site) {
                        share_correct_url(record, &supervisor);
                        live.push(record.clone());
                    }
                } else {
                    shares.remove(&site);
                }
            }
            Response::success(request.id, json!({"shares": live}))
        }
        "share.url" => {
            let site = match required_str(&request, "site") {
                Ok(site) => site.to_string(),
                Err(response) => return response,
            };
            if let Err(message) = share::validate_share_site(&site) {
                return invalid_params(request.id, message);
            }
            match share_live_record(&state, &site).await {
                Some(record) => {
                    Response::success(request.id, json!({"site": site, "url": record.url}))
                }
                None => invalid_params(
                    request.id,
                    format!("site {site:?} is not being shared; start it with share.start"),
                ),
            }
        }
        "share.status" => {
            // Both providers, no downloads: status only reports
            // what is already in place. The expose version is
            // the pin, reported only while the managed PHAR
            // still hashes to it.
            let config_dir = state.config_dir().to_path_buf();
            let found = tokio::task::spawn_blocking(move || {
                let cloudflared = share::detect_cloudflared(&config_dir).map(|path| {
                    let version = share::cloudflared_version(&path).ok();
                    (true, version)
                });
                let expose_installed = share::expose_phar_path(&config_dir).is_file()
                    || share::detect_system_expose().is_some();
                let expose_version = share::managed_expose_version(&config_dir);
                let token_set = share::read_expose_token(&config_dir).is_some();
                (cloudflared, expose_installed, expose_version, token_set)
            })
            .await;
            match found {
                Ok((cloudflared, expose_installed, expose_version, token_set)) => {
                    let (cloudflared_installed, cloudflared_version) = match cloudflared {
                        Some((installed, version)) => (installed, version),
                        None => (false, None),
                    };
                    Response::success(
                        request.id,
                        json!({
                            "cloudflared": {
                                "installed": cloudflared_installed,
                                "version": cloudflared_version,
                            },
                            "expose": {
                                "installed": expose_installed,
                                "version": expose_version,
                                "token_set": token_set,
                            },
                        }),
                    )
                }
                Err(error) => {
                    internal_error(request.id, format!("share status task failed: {error}"))
                }
            }
        }
        "share.set_token" => {
            // Store or clear the Expose token. The token is
            // never echoed back, never logged, and never
            // written to state.db: it lives in
            // `<config>/expose-token` (mode 0600) plus the
            // generated client config beside the PHAR.
            let token = match request.params.get("token") {
                Some(Value::String(value)) => value.trim().to_string(),
                _ => {
                    return invalid_params(request.id, "params.token must be a string");
                }
            };
            if !token.is_empty()
                && let Err(message) = share::validate_expose_token(&token)
            {
                return invalid_params(request.id, message);
            }
            // File I/O on a blocking thread, like share.status:
            // the async runtime must not stall on disk.
            let config_dir = state.config_dir().to_path_buf();
            let stored = tokio::task::spawn_blocking(move || {
                if token.is_empty() {
                    share::clear_expose_token(&config_dir).map(|()| false)
                } else {
                    share::store_expose_token(&config_dir, &token).map(|()| true)
                }
            })
            .await;
            match stored {
                Ok(Ok(stored)) => {
                    Response::success(request.id, json!({"stored": stored, "token_set": stored}))
                }
                Ok(Err(message)) => internal_error(request.id, message),
                Err(error) => {
                    internal_error(request.id, format!("share token task failed: {error}"))
                }
            }
        }
        "dumps.capture" => {
            let site = match required_str(&request, "site") {
                Ok(site) => site.to_string(),
                Err(response) => return response,
            };
            if let Err(message) = share::validate_share_site(&site) {
                return invalid_params(request.id, message);
            }
            let on = match request.params.get("on") {
                Some(Value::Bool(on)) => *on,
                _ => return invalid_params(request.id, "params.on must be a boolean"),
            };
            // The site must be a known domain, same check as
            // `share.start`.
            let known = {
                let store = state.store.read().await;
                known_domains(&store, KNOWN_SCAN_DEPTH).iter().any(|d| d == &site)
            };
            if !known {
                return invalid_params(
                    request.id,
                    format!(
                        "site {site:?} is not known to the daemon; park its parent with \
                        projects.park or link it with projects.link first"
                    ),
                );
            }
            // The dump server must be up before any capture can
            // land, and the bootstrap must exist before any
            // `php -S` is told to prepend it.
            dumps::ensure_dump_server(&state).await;
            let bootstrap = match dumps::ensure_bootstrap(state.config_dir()).await {
                Ok(path) => path,
                Err(error) => {
                    return internal_error(
                        request.id,
                        format!("cannot write the dump bootstrap: {error}"),
                    );
                }
            };
            // Already in the wanted state: the running service
            // (if any) already has the right args.
            if state.dumps_state().lock().await.is_capturing(&site) == on {
                return Response::success(request.id, json!({"site": site, "capturing": on}));
            }
            // Re-serve: the php service for this site, if one
            // exists, restarts with/without the prepend. A site
            // that is not serving yet only records the flag;
            // its next `projects.serve` reads it (lock order:
            // dumps, then store, then supervisor).
            let name = php_service_name(&site);
            let def = {
                let store = state.store.read().await;
                store.service(&name).cloned()
            };
            let Some(mut def) = def else {
                state.dumps_state().lock().await.set_capturing(&site, on);
                return Response::success(request.id, json!({"site": site, "capturing": on}));
            };
            if def.kind.as_deref() != Some("php") {
                return invalid_params(
                    request.id,
                    format!(
                        "service {name:?} already exists but is not a php service; remove it \
                        with services.remove {name} first"
                    ),
                );
            }
            let new_args = if on {
                dumps::args_with_prepend(&def.args, &bootstrap)
            } else {
                dumps::args_without_prepend(&def.args)
            };
            if new_args == def.args {
                state.dumps_state().lock().await.set_capturing(&site, on);
                return Response::success(request.id, json!({"site": site, "capturing": on}));
            }
            let running = {
                let mut supervisor = state.supervisor.lock().await;
                supervisor.is_running(&name)
            };
            if running {
                let stopped = {
                    let mut supervisor = state.supervisor.lock().await;
                    supervisor.stop(&name).await
                };
                if let Err(error) = stopped {
                    return internal_error(
                        request.id,
                        format!("could not stop {name} to toggle capture: {error}"),
                    );
                }
            }
            {
                let mut store = state.store.write().await;
                let update = store.apply(|s| {
                    if let Some(existing) = s.state.services.iter_mut().find(|d| d.name == name) {
                        existing.args = new_args.clone();
                        Ok(())
                    } else {
                        // The service was removed between the read
                        // above and this write (the stop await in
                        // between is a long window): fail closed
                        // instead of silently restarting a service
                        // the store no longer knows.
                        Err(StateError::Invalid(format!(
                            "service {name:?} was removed while toggling capture"
                        )))
                    }
                });
                if let Err(error) = update {
                    return state_error(request.id, error);
                }
            }
            def.args = new_args;
            if running {
                let started = {
                    let mut supervisor = state.supervisor.lock().await;
                    supervisor.start(&def).await
                };
                if let Err(error) = started {
                    // The flag stays off: the next capture call
                    // retries the re-serve instead of reporting
                    // a capture that is not live. The definition
                    // keeps the new args, so a plain
                    // `projects.serve` also retries it.
                    return internal_error(
                        request.id,
                        format!("could not restart {name} with capture toggled: {error}"),
                    );
                }
            }
            state.dumps_state().lock().await.set_capturing(&site, on);
            Response::success(request.id, json!({"site": site, "capturing": on}))
        }
        "dumps.list" => {
            dumps::ensure_dump_server(&state).await;
            let site = match request.params.get("site") {
                None | Some(Value::Null) => None,
                Some(Value::String(value)) => Some(value.clone()),
                Some(_) => {
                    return invalid_params(request.id, "params.site must be a string");
                }
            };
            let kind = match request.params.get("type") {
                None | Some(Value::Null) => None,
                Some(Value::String(value)) if value == "dump" || value == "dd" => {
                    Some(value.clone())
                }
                Some(_) => {
                    return invalid_params(request.id, "params.type must be \"dump\" or \"dd\"");
                }
            };
            let search = match request.params.get("search") {
                None | Some(Value::Null) => None,
                Some(Value::String(value)) => Some(value.clone()),
                Some(_) => {
                    return invalid_params(request.id, "params.search must be a string");
                }
            };
            let limit = match request.params.get("limit") {
                None | Some(Value::Null) => 100,
                Some(Value::Number(value)) => match value.as_u64() {
                    Some(value) => (value as usize).clamp(1, 500),
                    None => {
                        return invalid_params(request.id, "params.limit must be a number");
                    }
                },
                Some(_) => {
                    return invalid_params(request.id, "params.limit must be a number");
                }
            };
            // `keep` is the wire for the "Keep entries" toggle
            // (design Q15): a call that carries it sets the
            // daemon-side flag, sticky until the next such call.
            // A call without it leaves the flag untouched.
            let keep = match request.params.get("keep") {
                None | Some(Value::Null) => None,
                Some(Value::Bool(value)) => Some(*value),
                Some(_) => {
                    return invalid_params(request.id, "params.keep must be a boolean");
                }
            };
            let (entries, total, keep_entries) = {
                let mut dumps = state.dumps_state().lock().await;
                if let Some(keep) = keep {
                    dumps.set_keep(keep);
                }
                let mut entries = dumps.snapshot();
                if let Some(site) = &site {
                    entries.retain(|entry| &entry.site == site);
                }
                if let Some(kind) = &kind {
                    entries.retain(|entry| &entry.kind == kind);
                }
                if let Some(search) = &search {
                    let needle = search.to_lowercase();
                    entries.retain(|entry| {
                        entry.text.to_lowercase().contains(&needle)
                            || entry.file.to_lowercase().contains(&needle)
                            || entry.site.to_lowercase().contains(&needle)
                    });
                }
                let total = entries.len();
                entries.truncate(limit);
                (entries, total, dumps.keep_entries())
            };
            Response::success(
                request.id,
                json!({"entries": entries, "total": total, "keep_entries": keep_entries}),
            )
        }
        "dumps.clear" => {
            dumps::ensure_dump_server(&state).await;
            let site = match request.params.get("site") {
                None | Some(Value::Null) => None,
                Some(Value::String(value)) => Some(value.clone()),
                Some(_) => {
                    return invalid_params(request.id, "params.site must be a string");
                }
            };
            let cleared = {
                let mut dumps = state.dumps_state().lock().await;
                dumps.clear(site.as_deref())
            };
            Response::success(request.id, json!({"cleared": cleared}))
        }
        "dumps.status" => {
            dumps::ensure_dump_server(&state).await;
            let dumps = state.dumps_state().lock().await;
            Response::success(
                request.id,
                json!({
                    "server_running": dumps.server_running(),
                    "port": dumps::DUMP_SERVER_PORT,
                    "sites_capturing": dumps.capturing_sites(),
                    "keep_entries": dumps.keep_entries(),
                    "entries": dumps.entry_count(),
                    "server_error": dumps.server_error(),
                }),
            )
        }
        _ => Response::error(request.id, -32601, "method not found"),
    }
}

/// All projects the daemon knows about: every project found by
/// scanning the parked paths, plus every linked project. Each entry
/// carries its domain (when linked, or auto-derived when parked) and
/// its source. Shared by `projects.list`, the G2 pin validation, and
/// the G3 known-domain check, so the three can never disagree about
/// what "known" means.
///
/// The `&State` core: callers clone `State` under the store read
/// lock, drop the lock, then call this, so the lock is never held
/// across a filesystem walk. `known_projects` is the thin wrapper
/// for callers that already hold the store.
pub(crate) fn known_projects_in(
    state: &State,
    depth: usize,
) -> Vec<(ProjectCandidate, Option<String>, &'static str)> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut enriched: Vec<(ProjectCandidate, Option<String>, &'static str)> = Vec::new();
    for root in &state.parked_paths {
        let root_path = PathBuf::from(root);
        if let Ok(projects) = scan_projects(&root_path, depth) {
            for project in projects {
                if found.contains(&project.path) {
                    continue;
                }
                let (domain, source) = enrich(&project, state);
                found.push(project.path.clone());
                enriched.push((project, domain, source));
            }
        }
    }
    for link in &state.links {
        let link_path = PathBuf::from(&link.path);
        if found.iter().any(|p| same_project(p, &link_path)) {
            continue;
        }
        let project = detect_project(&link_path).unwrap_or(ProjectCandidate {
            name: link_path.file_name().and_then(|v| v.to_str()).unwrap_or("project").to_string(),
            path: link_path.clone(),
            kind: "Unknown".into(),
            manifest: String::new(),
        });
        found.push(link_path);
        enriched.push((project, Some(link.domain.clone()), "Linked"));
    }
    enriched.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    enriched
}

/// Test-only hook that runs in `db.wire_env` after the `.env`
/// validation and before the registration revalidation (R6-R4,
/// re-scan in R7), so a test can unlink the project
/// deterministically in that window and prove the revalidation
/// catches it. Production code never sets it. Precedent:
/// `TEST_PUBLISH_HOOK` in env.rs (R4-R6).
#[cfg(test)]
static TEST_WIRE_ENV_HOOK: std::sync::Mutex<Option<Box<dyn Fn() + Send>>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn run_test_wire_env_hook() {
    let guard = TEST_WIRE_ENV_HOOK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hook) = guard.as_ref() {
        hook();
    }
}

/// Test-only hook that runs in `db.restore` (Redis) just before
/// the service is stopped (R7-R4), so a test can change what the
/// fake redis-cli answers between the preflight checks and the
/// post-start verification and prove the restore rolls back.
/// Production code never sets it. Precedent:
/// `TEST_WIRE_ENV_HOOK` above.
#[cfg(test)]
static TEST_RESTORE_HOOK: std::sync::Mutex<Option<Box<dyn Fn() + Send>>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn run_test_restore_hook() {
    let guard = TEST_RESTORE_HOOK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hook) = guard.as_ref() {
        hook();
    }
}

fn known_projects(
    store: &StateStore,
    depth: usize,
) -> Vec<(ProjectCandidate, Option<String>, &'static str)> {
    known_projects_in(&store.state, depth)
}

/// Every domain the daemon knows about: linked domains plus the
/// auto-domains of parked projects.
pub(crate) fn known_domains_in(state: &State, depth: usize) -> Vec<String> {
    let mut domains: Vec<String> =
        known_projects_in(state, depth).into_iter().filter_map(|(_, domain, _)| domain).collect();
    domains.sort();
    domains.dedup();
    domains
}

fn known_domains(store: &StateStore, depth: usize) -> Vec<String> {
    known_domains_in(&store.state, depth)
}

/// Domain and source for a scanned project: a link to the same
/// project wins (compared by canonical identity, so a symlinked
/// parked project linked under its canonical path still matches),
/// then a project sitting directly in (or equal to) a parked path
/// gets an auto-domain and source `Parked`, otherwise `Scanned`
/// with no domain.
fn enrich(project: &ProjectCandidate, state: &State) -> (Option<String>, &'static str) {
    if let Some(link) = state.links.iter().find(|l| same_project(&project.path, Path::new(&l.path)))
    {
        return (Some(link.domain.clone()), "Linked");
    }
    for root in &state.parked_paths {
        let root_path = PathBuf::from(root);
        let direct = project.path == root_path
            || project.path.parent().is_some_and(|parent| parent == root_path);
        if direct {
            return (auto_domain(&project.name), "Parked");
        }
    }
    (None, "Scanned")
}

pub fn token_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("daemon.token"))
}

pub fn read_token() -> io::Result<String> {
    Ok(fs::read_to_string(token_path().map_err(io::Error::other)?)?.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    // Round 1 PR #35: every consumer of these is `cfg(unix)`
    // (the fake-php serve tests), so on Windows the import was
    // unused and clippy failed the build.
    #[cfg(unix)]
    use crate::runtimes::{
        TEST_PATH_LOCK, clear_test_path_prepend, set_test_path_override, set_test_path_prepend,
    };

    /// An exclusive temp dir that is removed when the guard
    /// drops, so a panic mid-test never leaves the fixture
    /// behind. The name is exclusive (pid + timestamp + a
    /// counter), so a stale dir from an earlier run can never
    /// be mistaken for this run's dir. Same pattern as the
    /// integration-test guard in `tests/tls_pr3.rs`, duplicated
    /// here because each test module is its own crate scope.
    struct TempDirGuard {
        path: PathBuf,
    }

    static TEMP_DIR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            for _ in 0..100 {
                let n = TEMP_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let nanos =
                    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
                let path = std::env::temp_dir()
                    .join(format!("{prefix}-{}-{nanos}-{n}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
                }
            }
            panic!("cannot create an exclusive temp dir for {prefix}");
        }

        fn path(&self) -> &PathBuf {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn stored_dir_canonicalizes_when_present_and_deleted() {
        let base_guard = TempDirGuard::new("herd-stored-dir-test");
        let base = base_guard.path();
        let target = base.join("sub").join("proj");
        fs::create_dir_all(&target).unwrap();
        // Existing directory: canonicalized (resolves `.` segments and
        // symlinks, e.g. /var on macOS is a symlink to /private/var),
        // so the expectation is canonicalized too.
        let target_canonical = fs::canonicalize(&target).unwrap();
        assert_eq!(stored_dir(&base.join("sub").join(".").join("proj")), target_canonical);
        // Deleted directory: the surviving prefix still resolves, so
        // the deleted path matches what was stored when it existed.
        // The expectation is the canonical base (identical to `base`
        // unless the temp dir itself is reached through a symlink).
        let base_canonical = fs::canonicalize(base).unwrap();
        let deleted_target = base_canonical.join("sub").join("proj");
        fs::remove_dir_all(base).unwrap();
        assert_eq!(stored_dir(&target), deleted_target);
        assert_eq!(
            stored_dir(&base.join("sub").join("..").join("sub").join("proj")),
            deleted_target
        );
        // A relative path is resolved against the current directory.
        let cwd = std::env::current_dir().unwrap();
        let relative = target.strip_prefix(&cwd).ok().map(|p| p.to_path_buf());
        if let Some(relative) = relative {
            assert_eq!(stored_dir(&relative), target);
        }
        // Deleted directory under a symlinked parent: the symlink in
        // the surviving prefix still resolves, so the deleted path
        // matches what was stored when it existed (the macOS TMPDIR
        // case: /var is a symlink to /private/var).
        let link_guard = TempDirGuard::new("herd-stored-dir-link");
        let link_base = link_guard.path();
        let real = link_base.join("real");
        let target = real.join("proj");
        fs::create_dir_all(&target).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, link_base.join("link")).unwrap();
        #[cfg(unix)]
        {
            let target_canonical = fs::canonicalize(&target).unwrap();
            let via_link = link_base.join("link").join("proj");
            assert_eq!(stored_dir(&via_link), target_canonical);
            fs::remove_dir_all(&target).unwrap();
            assert_eq!(stored_dir(&via_link), target_canonical);
        }
    }

    /// A pending `..` peeled off a deleted tail cancels a
    /// component of the surviving prefix: `/base/keep/gone/../../proj`
    /// with `gone` and `proj` deleted names `/base/proj`, not
    /// `/base/keep/proj` (the `..` after `gone` cancels `gone`,
    /// the second `..` cancels `keep`).
    #[test]
    fn stored_dir_applies_pending_dotdot_to_the_surviving_prefix() {
        let guard = TempDirGuard::new("herd-stored-dir-skip");
        let base = guard.path();
        let keep = base.join("keep");
        fs::create_dir_all(&keep).unwrap();
        let base_canonical = fs::canonicalize(base).unwrap();
        assert_eq!(
            stored_dir(&base.join("keep").join("gone").join("..").join("..").join("proj")),
            base_canonical.join("proj")
        );
        // Too many `..` for the surviving prefix: the path cannot
        // be resolved, so the absolute spelling is returned. The
        // missing `gone` keeps every prefix unresolvable until
        // `base` itself, which has too few components left to
        // absorb the pending `..`. Twelve `..` (eleven pending
        // after `gone` cancels one) exceeds any plausible temp-dir
        // depth: four was enough on Linux (`/tmp/<name>`) but
        // macOS temp dirs are eight components deep
        // (`/private/var/folders/xx/<hash>/T/<name>`), so four
        // `..` resolved there instead of falling back.
        let mut raw = base.join("gone");
        for _ in 0..12 {
            raw = raw.join("..");
        }
        raw = raw.join("proj");
        assert_eq!(stored_dir(&raw), raw);
    }

    /// A `..` after a symlink pops the symlink's target, even when
    /// the named directory is already deleted (CodeRabbit 4728466162:
    /// `/base/link -> /other/child`, then `/base/link/../proj` names
    /// `/other/proj`, not `/base/proj`).
    #[test]
    #[cfg(unix)]
    fn stored_dir_resolves_dotdot_after_symlink_when_deleted() {
        let guard = TempDirGuard::new("herd-stored-dir-dotdot");
        let base = guard.path();
        let other = base.join("other");
        let child = other.join("child");
        let target = other.join("proj");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&child, base.join("link")).unwrap();
        // The stored spelling is the canonical path from when the
        // directory still existed.
        let stored = fs::canonicalize(&target).unwrap();
        fs::remove_dir_all(&target).unwrap();
        assert_eq!(stored_dir(&base.join("link").join("..").join("proj")), stored);
    }

    #[test]
    fn service_workdir_accepts_trailing_dot_spelling() {
        let guard = TempDirGuard::new("herd-workdir-test");
        let base = guard.path();
        let target = base.join("proj");
        fs::create_dir_all(&target).unwrap();
        // A workdir spelled with a trailing `/.` stores the canonical
        // directory (the proxy_pr1 dotsvc case: on Windows the stored
        // path is spelled `...\blog/.`, which the OS refuses under the
        // `\\?\` verbatim prefix).
        let canonical = fs::canonicalize(&target).unwrap();
        assert_eq!(
            resolve_service_workdir(&format!("{}/.", target.to_string_lossy())).unwrap(),
            canonical.to_string_lossy()
        );
        assert_eq!(
            resolve_service_workdir(&target.to_string_lossy()).unwrap(),
            canonical.to_string_lossy()
        );
    }

    #[test]
    fn service_workdir_accepts_dotdot_spelling_resolved_by_os() {
        // C-9: a `..` spelling the OS resolves is accepted, and
        // the stored value is still the canonical path (via
        // `stored_dir`), so route matching against `projects.link`
        // is unaffected.
        let guard = TempDirGuard::new("herd-workdir-dotdot");
        let base = guard.path();
        let target = base.join("proj");
        let sibling = base.join("sub");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        let canonical = fs::canonicalize(&target).unwrap();
        assert_eq!(
            resolve_service_workdir(&format!("{}/../proj", sibling.to_string_lossy())).unwrap(),
            canonical.to_string_lossy()
        );
        // A `..` spelling the OS cannot resolve is still
        // rejected, never rewritten lexically.
        let error =
            resolve_service_workdir(&format!("{}/../nope", sibling.to_string_lossy())).unwrap_err();
        assert!(error.contains("is not a directory"), "{error}");
    }

    #[test]
    fn service_workdir_rejects_missing_directory() {
        // The missing path lives inside the fixture dir, which
        // exists, but is never created itself.
        let guard = TempDirGuard::new("herd-workdir-missing");
        let missing = guard.path().join("nope");
        let missing_str = missing.to_string_lossy();
        let error = resolve_service_workdir(&missing_str).unwrap_err();
        assert!(error.contains("is not a directory"), "{error}");
        assert!(error.contains(&*missing_str), "{error}");
    }

    #[test]
    fn drop_dot_segments_only_drops_curdir() {
        // Absolute per platform: on Windows a drive-less `/a/...`
        // is not absolute, so `drop_dot_segments` would join it
        // onto the current directory and the expectation would
        // never match.
        let root = if cfg!(windows) { PathBuf::from("C:\\a") } else { PathBuf::from("/a") };
        assert_eq!(
            drop_dot_segments(&root.join(".").join("b").join(".").join("c")),
            root.join("b").join("c")
        );
        // `..` is left exactly as spelled, for the OS to resolve.
        assert_eq!(drop_dot_segments(&root.join("..").join("b")), root.join("..").join("b"));
    }

    /// A verbatim (`\\?\`) spelling keeps its prefix while `.`
    /// segments are dropped. `..` is NOT left as spelled here:
    /// `PathBuf::push` resolves `..` lexically under a verbatim
    /// prefix (it pops the previous Normal component), so
    /// `a\..\b` rebuilds as just `b`. Production code never
    /// relies on the literal spelling: `resolve_service_workdir`
    /// only reaches `drop_dot_segments` when the OS could not
    /// resolve the raw spelling, and rejects `..` there.
    #[test]
    #[cfg(windows)]
    fn drop_dot_segments_keeps_verbatim_prefix() {
        assert_eq!(
            drop_dot_segments(Path::new("\\\\?\\C:\\a\\.\\b")),
            PathBuf::from("\\\\?\\C:\\a\\b")
        );
        assert_eq!(
            drop_dot_segments(Path::new("\\\\?\\C:\\a\\..\\b")),
            PathBuf::from("\\\\?\\C:\\b")
        );
    }

    #[test]
    #[cfg(unix)]
    fn service_workdir_rejects_dotdot_spelling_when_os_resolution_fails() {
        // Linux analogue of the Windows verbatim-prefix case: the raw
        // spelling is unresolvable by the OS, but the lexically
        // normalized spelling names an existing directory. `link`
        // points at `other/real`, so the OS resolves `link/../x` to
        // `other/x` (missing), while the lexical reading is `base/x`
        // (present). The old code accepted the lexical reading and
        // stored an unrelated directory; the fallback must reject
        // `..` instead of guessing what the OS would resolve.
        let guard = TempDirGuard::new("herd-workdir-link");
        let base = guard.path();
        let real = base.join("other").join("real");
        fs::create_dir_all(&real).unwrap();
        let target = base.join("x");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&real, base.join("link")).unwrap();
        let spelled = base.join("link").join("..").join("x");
        assert!(!spelled.is_dir(), "test setup: OS must not resolve the spelling");
        let error = resolve_service_workdir(&spelled.to_string_lossy()).unwrap_err();
        assert!(error.contains("is not a directory"), "{error}");
    }

    fn rpc_request(method: &str, params: Value) -> Request {
        Request { jsonrpc: "2.0".into(), id: json!(1), method: method.into(), params, token: None }
    }

    /// A partial `remove_leaf` in `domains.unsecure` must not
    /// destroy the staged key: when deleting the crt fails after
    /// the key is already gone, the handler restores the key from
    /// the stash instead of discarding it. (CodeRabbit PR #13
    /// ronde 2, R2A-5.) The crt delete is forced to fail by
    /// replacing the crt file with a directory, so `remove_file`
    /// errors on it after the key was removed.
    #[tokio::test]
    async fn unsecure_restores_key_when_crt_delete_fails() {
        if find_program("openssl", &path_dirs()).is_none() {
            eprintln!("skipping: openssl is not installed");
            return;
        }
        let guard = TempDirGuard::new("herd-unsecure-restore");
        let base = guard.path();
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let web = base.join("web");
        fs::create_dir_all(&web).unwrap();
        fs::write(web.join("package.json"), "{}").unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let response = dispatch(
            rpc_request("projects.link", json!({"path": web, "domain": "myapp"})),
            Arc::clone(&state),
        )
        .await;
        assert!(response.error.is_none(), "{response:?}");
        let response = dispatch(
            rpc_request("domains.secure", json!({"domain": "myapp.test"})),
            Arc::clone(&state),
        )
        .await;
        assert!(response.error.is_none(), "{response:?}");
        let certs = certs_dir(&config_dir);
        let key_path = leaf_key_path(&certs, "myapp.test");
        let crt_path = leaf_crt_path(&certs, "myapp.test");
        let key_before = fs::read(&key_path).unwrap();
        fs::remove_file(&crt_path).unwrap();
        fs::create_dir(&crt_path).unwrap();
        let response = dispatch(
            rpc_request("domains.unsecure", json!({"domain": "myapp.test"})),
            Arc::clone(&state),
        )
        .await;
        let error = response.error.expect("unsecure must fail when the crt cannot be deleted");
        assert!(error.message.contains("cannot delete certificate files"), "{}", error.message);
        // The key is back from the stash: the record still points
        // at the pair, so discarding the only backup would have
        // left the domain without TLS.
        assert_eq!(fs::read(&key_path).unwrap(), key_before);
        // A successful restore consumes the staged copies.
        assert!(
            !certs.read_dir().unwrap().any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".keep-")),
            "staged copies must be discarded after a successful restore"
        );
    }

    /// A corrupt database is an internal state error (-32010),
    /// not invalid params (-32602): the client sent a valid
    /// request, the server's own persisted state is broken.
    /// `validate_schema` returns `StateError::Db`; this pins
    /// the mapping end of that chain (the variant end is pinned
    /// by the state tests asserting `StateError::Db`).
    #[test]
    fn state_error_maps_db_to_internal_error() {
        let id = json!(1);
        let response = state_error(id.clone(), StateError::Db("state database is corrupt".into()));
        let error = response.error.expect("a Db error must produce an error response");
        assert_eq!(error.code, -32010, "{}", error.message);
        let response = state_error(id, StateError::Invalid("bad input".into()));
        let error = response.error.expect("an Invalid error must produce an error response");
        assert_eq!(error.code, -32602, "{}", error.message);
    }

    /// A present but non-string `version` is a -32602 type error,
    /// not an omission: `"version": 185` must not silently pin
    /// no version (`projects.set_runtime`) or install the
    /// default toolchain (`runtimes.install`).
    #[tokio::test]
    async fn non_string_version_is_rejected_with_invalid_params() {
        let guard = TempDirGuard::new("herd-version-type");
        let config_dir = guard.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let response = dispatch(
            rpc_request("runtimes.install", json!({"runtime": "rust", "version": 185})),
            Arc::clone(&state),
        )
        .await;
        let error = response.error.expect("a non-string version must be rejected");
        assert_eq!(error.code, -32602, "{}", error.message);
        assert!(error.message.contains("params.version must be a string"), "{}", error.message);
        // The same check in `projects.set_runtime`, reached after
        // the path and runtime checks pass.
        let web = guard.path().join("web");
        fs::create_dir_all(&web).unwrap();
        let response = dispatch(
            rpc_request(
                "projects.set_runtime",
                json!({"path": web, "runtime": "node", "version": 185}),
            ),
            Arc::clone(&state),
        )
        .await;
        let error = response.error.expect("a non-string version must be rejected");
        assert_eq!(error.code, -32602, "{}", error.message);
        assert!(error.message.contains("params.version must be a string"), "{}", error.message);
        // Missing and null versions still mean "no version".
        assert!(optional_version_param(&rpc_request("x", json!({}))).unwrap().is_none());
        assert!(
            optional_version_param(&rpc_request("x", json!({"version": null}))).unwrap().is_none()
        );
        assert_eq!(
            optional_version_param(&rpc_request("x", json!({"version": "1.85.0"})))
                .unwrap()
                .as_deref(),
            Some("1.85.0")
        );
    }

    /// `projects.list` exposes the configured park roots as
    /// stored, including a root with no project yet.
    #[tokio::test]
    async fn projects_list_exposes_parked_paths() {
        let guard = TempDirGuard::new("herd-parked-paths");
        let config_dir = guard.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let empty = dispatch(rpc_request("projects.list", json!({})), Arc::clone(&state)).await;
        assert!(empty.error.is_none(), "{empty:?}");
        assert_eq!(empty.result.unwrap()["parked_paths"], json!([]));
        let parked_dir = guard.path().join("projects");
        fs::create_dir_all(&parked_dir).unwrap();
        let parked_canonical = fs::canonicalize(&parked_dir).unwrap();
        let parked =
            dispatch(rpc_request("projects.park", json!({"path": parked_dir})), Arc::clone(&state))
                .await;
        assert!(parked.error.is_none(), "{parked:?}");
        let listed = dispatch(rpc_request("projects.list", json!({})), Arc::clone(&state)).await;
        assert!(listed.error.is_none(), "{listed:?}");
        assert_eq!(
            listed.result.unwrap()["parked_paths"],
            json!([parked_canonical.to_string_lossy()])
        );
    }

    fn parked_state(root: &Path, links: Vec<Link>) -> State {
        State { version: 1, parked_paths: vec![path_string(root)], links, ..Default::default() }
    }

    fn known_domain_for(state: &State, name: &str) -> Option<(Option<String>, &'static str)> {
        known_projects_in(state, KNOWN_SCAN_DEPTH)
            .into_iter()
            .find(|(project, _, _)| project.name == name)
            .map(|(_, domain, source)| (domain, source))
    }

    #[test]
    fn known_projects_in_gives_direct_parked_projects_an_auto_domain() {
        let guard = TempDirGuard::new("herd-known-parked");
        let root = guard.path();
        let direct = root.join("myapp");
        fs::create_dir_all(&direct).unwrap();
        fs::write(direct.join("package.json"), "{}").unwrap();
        let state = parked_state(root, vec![]);
        assert_eq!(
            known_domain_for(&state, "myapp"),
            Some((Some("myapp.test".to_string()), "Parked"))
        );
        assert_eq!(known_domains_in(&state, KNOWN_SCAN_DEPTH), vec!["myapp.test".to_string()]);
    }

    #[test]
    fn known_projects_in_gives_a_project_at_the_parked_root_itself_an_auto_domain() {
        let guard = TempDirGuard::new("herd-known-root");
        let root = guard.path();
        fs::write(root.join("package.json"), "{}").unwrap();
        let root_name = root.file_name().and_then(|v| v.to_str()).unwrap().to_string();
        let state = parked_state(root, vec![]);
        let (domain, source) = known_domain_for(&state, &root_name).unwrap();
        assert_eq!(source, "Parked");
        assert_eq!(domain, auto_domain(&root_name));
    }

    #[test]
    fn known_projects_in_gives_nested_projects_no_domain() {
        let guard = TempDirGuard::new("herd-known-nested");
        let root = guard.path();
        let nested = root.join("group").join("deep");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("package.json"), "{}").unwrap();
        let state = parked_state(root, vec![]);
        assert_eq!(known_domain_for(&state, "deep"), Some((None, "Scanned")));
        assert!(known_domains_in(&state, KNOWN_SCAN_DEPTH).is_empty());
    }

    #[test]
    fn known_projects_in_link_wins_over_the_parked_auto_domain() {
        let guard = TempDirGuard::new("herd-known-link-wins");
        let root = guard.path();
        let direct = root.join("myapp");
        fs::create_dir_all(&direct).unwrap();
        fs::write(direct.join("package.json"), "{}").unwrap();
        let state = parked_state(
            root,
            vec![Link { path: path_string(&direct), domain: "custom.test".into() }],
        );
        assert_eq!(
            known_domain_for(&state, "myapp"),
            Some((Some("custom.test".to_string()), "Linked"))
        );
        assert_eq!(known_domains_in(&state, KNOWN_SCAN_DEPTH), vec!["custom.test".to_string()]);
    }

    #[test]
    fn known_projects_in_ignores_a_root_that_is_not_parked() {
        let guard = TempDirGuard::new("herd-known-unparked");
        let root = guard.path();
        let direct = root.join("myapp");
        fs::create_dir_all(&direct).unwrap();
        fs::write(direct.join("package.json"), "{}").unwrap();
        let state = State { version: 1, parked_paths: vec![], links: vec![], ..Default::default() };
        assert!(known_projects_in(&state, KNOWN_SCAN_DEPTH).is_empty());
        assert!(known_domains_in(&state, KNOWN_SCAN_DEPTH).is_empty());
    }

    /// Serializes the tests that use `TEST_WIRE_ENV_HOOK`: the
    /// hook is one process-global slot, so two such tests
    /// running concurrently would overwrite each other's hook
    /// (the round-6 race test was the only user, so it never
    /// showed). Held for the whole test; the hook closure and
    /// the wire task never take it, so it cannot deadlock.
    static WIRE_HOOK_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Register a test-only wire hook that signals when the wire
    /// reaches it and waits until released; unregisters on drop,
    /// so a panic cannot leak it into another test. (Same pattern
    /// as `PublishHookGuard` in env.rs, R4-R6.) R7-C4/R7-R9: the
    /// round-6 `sleep(400)` + fixed 100 ms delay in the test did
    /// not prove the wire had reached the hook before the unlink,
    /// so under load the test could see the earlier scope error
    /// instead of the revalidation error, or miss the race
    /// entirely. The hook now signals on entry and waits for the
    /// test to release it; the test waits for the signal (10 s
    /// timeout, failing the test instead of hanging), issues the
    /// unlink, then releases.
    struct WireHookGuard {
        shared: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }
    impl WireHookGuard {
        fn signalled() -> Self {
            let shared =
                std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
            let entered = std::sync::Arc::clone(&shared);
            let mut guard = TEST_WIRE_ENV_HOOK.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(Box::new(move || {
                let (entered_lock, entered_cvar) = &*entered;
                let mut entered_guard = entered_lock.lock().unwrap_or_else(|e| e.into_inner());
                *entered_guard = true;
                entered_cvar.notify_one();
                // Wait until the test releases us (or the guard
                // drops, which releases too). A spurious wakeup
                // re-checks the flag, so we only leave when the
                // test says so.
                while *entered_guard {
                    entered_guard =
                        entered_cvar.wait(entered_guard).unwrap_or_else(|e| e.into_inner());
                }
            }));
            WireHookGuard { shared }
        }
        /// Wait for the wire to enter the hook, then return.
        /// Fails the test (instead of hanging) when the wire
        /// does not arrive within 10 s.
        fn wait_for_entry(&self) {
            let (lock, cvar) = &*self.shared;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, _timed_out) = cvar
                .wait_timeout_while(guard, std::time::Duration::from_secs(10), |entered| !*entered)
                .unwrap_or_else(|e| e.into_inner());
            assert!(*guard, "wire did not reach the hook within 10 s");
        }
        /// Release the wire from the hook.
        fn release(&self) {
            let (lock, cvar) = &*self.shared;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            *guard = false;
            cvar.notify_one();
        }
    }
    impl Drop for WireHookGuard {
        fn drop(&mut self) {
            // Release first, so a wire still waiting in the hook
            // does not block the test teardown, then unregister.
            self.release();
            let mut guard = TEST_WIRE_ENV_HOOK.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
    }

    // Multi-thread: the hook blocks its worker thread with a
    // plain sleep, so the unlink issued by this task needs a
    // second worker to run while the wire is in the hook.
    #[tokio::test(flavor = "multi_thread")]
    async fn wire_env_refuses_a_project_unlinked_mid_wire() {
        // R6-R4: an unlink landing after the scope scan but
        // before the side effects must fail the wire, not let
        // it create a database and edit .env for a project the
        // daemon no longer knows. R7-C4/R7-R9: the hook signals
        // on entry and waits, so the unlink provably lands in
        // that window (no fixed sleep).
        let _hook_serial = WIRE_HOOK_TEST_LOCK.lock().await;
        let guard = TempDirGuard::new("herd-wire-unlink-race");
        let config_dir = guard.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let project = guard.path().join("myapp");
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join("artisan"), "#!/usr/bin/env php\n").unwrap();
        fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
            .unwrap();
        let original_env = "DB_HOST=x\n";
        fs::write(project.join(".env"), original_env).unwrap();
        dispatch_result(&state, "projects.link", json!({"path": project, "domain": "myapp"}))
            .await
            .unwrap();
        // A postgres service definition, not running: the wire
        // still edits .env for it, but creates no database.
        {
            let mut store = state.store.write().await;
            store.state.db_services.push(DbService {
                name: "postgres".into(),
                db_type: "postgres".into(),
                version: "17.12".into(),
                binary_dir: guard.path().join("bin").to_string_lossy().into_owned(),
                data_dir: guard.path().join("data").to_string_lossy().into_owned(),
                port: 5432,
                source: "postgres-archive".into(),
                autostart: false,
                installed_at: 0,
            });
        }
        let hook = WireHookGuard::signalled();
        let wire_state = Arc::clone(&state);
        let wire_project = project.clone();
        let wire = tokio::spawn(async move {
            dispatch(
                rpc_request(
                    "db.wire_env",
                    json!({"path": wire_project, "name": "postgres", "category": "database", "database": "myapp"}),
                ),
                wire_state,
            )
            .await
        });
        // R7-C4/R7-R9: wait until the wire is inside the hook
        // (10 s timeout inside `wait_for_entry`), so the unlink
        // provably lands in the revalidation window instead of
        // before the scope check; then release the hook so the
        // wire can run the revalidation against the unlinked
        // registration.
        hook.wait_for_entry();
        let unlinked = dispatch_result(&state, "projects.unlink", json!({"path": project})).await;
        assert!(unlinked.is_ok(), "{unlinked:?}");
        hook.release();
        let response = wire.await.unwrap();
        let error = response.error.expect("the raced wire must fail");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("no longer known"), "{}", error.message);
        assert_eq!(fs::read_to_string(project.join(".env")).unwrap(), original_env);
        assert!(
            !project.join(".env.universal-herd.bak").exists(),
            "no backup may be taken by a failed wire"
        );
    }

    // R7-C2/R7-R6: a symlinked parked project wires fine. The
    // scope scan finds `<parked>/myapp -> /elsewhere/myapp`
    // (it follows symlinks); the round-6 lexical revalidation
    // rejected the canonical path because no parked root is a
    // lexical prefix of it. The re-scan revalidation accepts
    // whatever the scan finds.
    #[tokio::test]
    #[cfg(unix)]
    async fn wire_env_accepts_a_symlinked_parked_project() {
        let guard = TempDirGuard::new("herd-wire-symlink-parked");
        let config_dir = guard.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let real = guard.path().join("real").join("myapp");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("artisan"), "#!/usr/bin/env php\n").unwrap();
        fs::write(real.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
            .unwrap();
        fs::write(real.join(".env"), "DB_HOST=x\n").unwrap();
        let parked = guard.path().join("park");
        fs::create_dir_all(&parked).unwrap();
        std::os::unix::fs::symlink(&real, parked.join("myapp")).unwrap();
        dispatch_result(&state, "projects.park", json!({"path": parked})).await.unwrap();
        {
            let mut store = state.store.write().await;
            store.state.db_services.push(DbService {
                name: "postgres".into(),
                db_type: "postgres".into(),
                version: "17.12".into(),
                binary_dir: guard.path().join("bin").to_string_lossy().into_owned(),
                data_dir: guard.path().join("data").to_string_lossy().into_owned(),
                port: 5432,
                source: "postgres-archive".into(),
                autostart: false,
                installed_at: 0,
            });
        }
        let wired = dispatch(
            rpc_request(
                "db.wire_env",
                json!({"path": real, "name": "postgres", "category": "database", "database": "myapp"}),
            ),
            Arc::clone(&state),
        )
        .await;
        assert!(wired.error.is_none(), "{wired:?}");
        assert!(
            fs::read_to_string(real.join(".env")).unwrap().contains("DB_DATABASE=myapp\n"),
            "the wire edits .env for a symlinked parked project"
        );
    }

    // R7-R7: a project under a skipped directory (`vendor`)
    // that is known ONLY through its link must fail the wire
    // when the link is removed mid-wire. The round-6 lexical
    // revalidation accepted it (prefix + depth), even though
    // the scanner never finds it; the re-scan revalidation
    // does not.
    #[tokio::test(flavor = "multi_thread")]
    async fn wire_env_refuses_a_project_unlinked_from_a_skipped_dir_mid_wire() {
        let _hook_serial = WIRE_HOOK_TEST_LOCK.lock().await;
        let guard = TempDirGuard::new("herd-wire-vendor-unlink");
        let config_dir = guard.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let sites = guard.path().join("sites");
        let project = sites.join("vendor").join("myapp");
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join("artisan"), "#!/usr/bin/env php\n").unwrap();
        fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
            .unwrap();
        let original_env = "DB_HOST=x\n";
        fs::write(project.join(".env"), original_env).unwrap();
        dispatch_result(&state, "projects.park", json!({"path": sites})).await.unwrap();
        dispatch_result(&state, "projects.link", json!({"path": project, "domain": "myapp"}))
            .await
            .unwrap();
        {
            let mut store = state.store.write().await;
            store.state.db_services.push(DbService {
                name: "postgres".into(),
                db_type: "postgres".into(),
                version: "17.12".into(),
                binary_dir: guard.path().join("bin").to_string_lossy().into_owned(),
                data_dir: guard.path().join("data").to_string_lossy().into_owned(),
                port: 5432,
                source: "postgres-archive".into(),
                autostart: false,
                installed_at: 0,
            });
        }
        let hook = WireHookGuard::signalled();
        let wire_state = Arc::clone(&state);
        let wire_project = project.clone();
        let wire = tokio::spawn(async move {
            dispatch(
                rpc_request(
                    "db.wire_env",
                    json!({"path": wire_project, "name": "postgres", "category": "database", "database": "myapp"}),
                ),
                wire_state,
            )
            .await
        });
        hook.wait_for_entry();
        let unlinked = dispatch_result(&state, "projects.unlink", json!({"path": project})).await;
        assert!(unlinked.is_ok(), "{unlinked:?}");
        hook.release();
        let response = wire.await.unwrap();
        let error = response.error.expect("the raced wire must fail");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("no longer known"), "{}", error.message);
        assert_eq!(fs::read_to_string(project.join(".env")).unwrap(), original_env);
    }

    // R7-R7 (positive control): removing a link must NOT fail
    // the wire when a parked registration still covers the
    // project. The project sits directly under the parked root,
    // so the re-scan still finds it after the unlink.
    #[tokio::test(flavor = "multi_thread")]
    async fn wire_env_still_wires_a_parked_project_after_its_link_is_removed() {
        let _hook_serial = WIRE_HOOK_TEST_LOCK.lock().await;
        let guard = TempDirGuard::new("herd-wire-parked-unlink");
        let config_dir = guard.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let sites = guard.path().join("sites");
        let project = sites.join("myapp");
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join("artisan"), "#!/usr/bin/env php\n").unwrap();
        fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
            .unwrap();
        fs::write(project.join(".env"), "DB_HOST=x\n").unwrap();
        dispatch_result(&state, "projects.park", json!({"path": sites})).await.unwrap();
        dispatch_result(&state, "projects.link", json!({"path": project, "domain": "myapp"}))
            .await
            .unwrap();
        {
            let mut store = state.store.write().await;
            store.state.db_services.push(DbService {
                name: "postgres".into(),
                db_type: "postgres".into(),
                version: "17.12".into(),
                binary_dir: guard.path().join("bin").to_string_lossy().into_owned(),
                data_dir: guard.path().join("data").to_string_lossy().into_owned(),
                port: 5432,
                source: "postgres-archive".into(),
                autostart: false,
                installed_at: 0,
            });
        }
        let hook = WireHookGuard::signalled();
        let wire_state = Arc::clone(&state);
        let wire_project = project.clone();
        let wire = tokio::spawn(async move {
            dispatch(
                rpc_request(
                    "db.wire_env",
                    json!({"path": wire_project, "name": "postgres", "category": "database", "database": "myapp"}),
                ),
                wire_state,
            )
            .await
        });
        hook.wait_for_entry();
        let unlinked = dispatch_result(&state, "projects.unlink", json!({"path": project})).await;
        assert!(unlinked.is_ok(), "{unlinked:?}");
        hook.release();
        let response = wire.await.unwrap();
        assert!(response.error.is_none(), "{response:?}");
        assert!(
            fs::read_to_string(project.join(".env")).unwrap().contains("DB_DATABASE=myapp\n"),
            "the wire edits .env when the parked registration survives the unlink"
        );
    }

    /// Fake `redis-server` (a python TCP listener on `--port`)
    /// and `redis-cli` (`ping` via TCP connect, `dbfilename`
    /// from a `$DATA_DIR/.fake-dbfilename` file, default
    /// `dump.rdb`) for the R7-R4 restore test. Same shape as
    /// the `install_redis_shims` fakes in the db_v1 integration
    /// test, trimmed to the commands the restore path uses.
    /// The cli derives the data dir from its own path
    /// (`<guard>/bin/redis-cli` -> `<guard>/data`), so the
    /// bin and data dirs must be siblings.
    // R8-W1: the scripts are only used by the `#[cfg(unix)]`
    // restore tests below; without the gate they are dead code
    // on Windows and clippy `-D warnings` fails the build.
    #[cfg(unix)]
    const FAKE_REDIS_SERVER_SCRIPT: &str = r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "Redis server v=7.2.0 sha=00000000:0 malloc=libc bits=64"
  exit 0
fi
PORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2;;
    *) shift;;
  esac
done
exec python3 -c 'import socket,sys,time
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(16)
while True:
    conn, _ = s.accept()
    conn.close()' "$PORT"
"#;

    #[cfg(unix)]
    const FAKE_REDIS_CLI_SCRIPT: &str = r#"#!/bin/sh
DATA_DIR="$(dirname "$0")/../data"
PORT=""
CMD=""
while [ $# -gt 0 ]; do
  case "$1" in
    -p) PORT="$2"; shift 2;;
    -h) shift 2;;
    *) CMD="$1"; shift;;
  esac
done
case "$CMD" in
  ping)
    python3 -c 'import socket,sys
s=socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except OSError:
    sys.exit(1)' "$PORT"
    if [ $? -eq 0 ]; then echo PONG; else exit 1; fi
    ;;
  dbfilename)
    echo "dbfilename"
    cat "$DATA_DIR/.fake-dbfilename" 2>/dev/null || echo "dump.rdb"
    ;;
  *) echo "redis-cli: unsupported command in test shim: $CMD" >&2; exit 1;;
esac
"#;

    #[cfg(unix)]
    fn write_fake_redis_shims(bin: &Path) {
        write_executable(bin, "redis-server", FAKE_REDIS_SERVER_SCRIPT);
        write_executable(bin, "redis-cli", FAKE_REDIS_CLI_SCRIPT);
    }

    /// Register a test-only restore hook that flips the fake
    /// redis-cli's `dbfilename` answer; unregisters on drop, so
    /// a panic cannot leak it into another test. (Same pattern
    /// as `WireHookGuard` above.)
    // R8-W1: only used by the `#[cfg(unix)]` restore tests
    // below; without the gate the struct and its impls are dead
    // code on Windows and clippy `-D warnings` fails the build.
    #[cfg(unix)]
    struct RestoreHookGuard;
    #[cfg(unix)]
    impl RestoreHookGuard {
        fn flip_dbfilename_to(data_dir: &Path, name: &str) -> Self {
            let file = data_dir.join(".fake-dbfilename");
            let name = name.to_string();
            let mut guard = TEST_RESTORE_HOOK.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(Box::new(move || {
                fs::write(&file, &name).unwrap();
            }));
            RestoreHookGuard
        }
    }
    #[cfg(unix)]
    impl Drop for RestoreHookGuard {
        fn drop(&mut self) {
            let mut guard = TEST_RESTORE_HOOK.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
    }

    // R7-R4: a `dbfilename` change between the preflight and
    // the restart must not report success. The hook flips the
    // fake redis-cli's answer after the preflight checks, so
    // the post-start verification sees `custom.rdb`, rolls
    // back, and reports an error naming the mismatch; the
    // previous dump is back and the service runs again.
    #[tokio::test]
    #[cfg(unix)]
    async fn db_restore_rolls_back_when_the_live_dbfilename_changes_before_restart() {
        let guard = TempDirGuard::new("herd-restore-dbfilename");
        let config_dir = guard.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let bin = guard.path().join("bin");
        let data = guard.path().join("data");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("redis.conf"), "appendonly no\ndbfilename dump.rdb\n").unwrap();
        fs::write(data.join("dump.rdb"), "REDIS0012previous-data").unwrap();
        write_fake_redis_shims(&bin);
        let port = free_loopback_port().await.unwrap();
        {
            let mut store = state.store.write().await;
            store.state.db_services.push(DbService {
                name: "redis".into(),
                db_type: "redis".into(),
                version: "7.2.0".into(),
                binary_dir: bin.to_string_lossy().into_owned(),
                data_dir: data.to_string_lossy().into_owned(),
                port,
                source: "system-manager".into(),
                autostart: false,
                installed_at: 0,
            });
            store.state.services.push(db::redis_service_def(&bin, &data, port));
        }
        dispatch_result(&state, "services.start", json!({"name": "redis"})).await.unwrap();
        let restore_file = guard.path().join("restore.rdb");
        fs::write(&restore_file, "REDIS0012restored-data").unwrap();
        let _hook = RestoreHookGuard::flip_dbfilename_to(&data, "custom.rdb");
        let response = dispatch(
            rpc_request("db.restore", json!({"name": "redis", "file": restore_file})),
            Arc::clone(&state),
        )
        .await;
        let error = response.error.expect("the restore must fail on the dbfilename mismatch");
        assert!(error.message.contains("custom.rdb"), "{}", error.message);
        assert_eq!(
            fs::read_to_string(data.join("dump.rdb")).unwrap(),
            "REDIS0012previous-data",
            "the rollback puts the previous dump back"
        );
        let listed = dispatch_result(&state, "db.list", json!({})).await.unwrap();
        assert_eq!(listed["databases"][0]["status"], "running", "the service runs again");
    }

    // R8-C1: the service is already gone — the usual "did not
    // start" case, where the process exited and was reaped — so
    // there is nothing to stop and the rollback must proceed.
    // This pins the R8-C1 analysis: `supervisor.stop`'s only
    // reachable error is "not running" (already gone, benign),
    // so a future change that propagates every stop error would
    // refuse this safe rollback. Calls the helper directly: no
    // dispatch path reaches it with a service that was never
    // started.
    #[tokio::test]
    #[cfg(unix)]
    async fn rollback_redis_restore_proceeds_when_the_service_is_already_gone() {
        let guard = TempDirGuard::new("herd-restore-already-gone");
        let config_dir = guard.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let bin = guard.path().join("bin");
        let data = guard.path().join("data");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("redis.conf"), "appendonly no\ndbfilename dump.rdb\n").unwrap();
        fs::write(data.join("dump.rdb"), "REDIS0012replacement-data").unwrap();
        fs::write(data.join(".herd-restore-prev.rdb"), "REDIS0012previous-data").unwrap();
        write_fake_redis_shims(&bin);
        let port = free_loopback_port().await.unwrap();
        let def = db::redis_service_def(&bin, &data, port);
        {
            let mut store = state.store.write().await;
            store.state.db_services.push(DbService {
                name: "redis".into(),
                db_type: "redis".into(),
                version: "7.2.0".into(),
                binary_dir: bin.to_string_lossy().into_owned(),
                data_dir: data.to_string_lossy().into_owned(),
                port,
                source: "system-manager".into(),
                autostart: false,
                installed_at: 0,
            });
            store.state.services.push(def.clone());
        }
        let log_path = { state.supervisor.lock().await.log_path("redis") };
        rollback_redis_restore(&state, "redis", &def, &bin, port, &data, &log_path, "test reason")
            .await
            .unwrap();
        assert_eq!(
            fs::read_to_string(data.join("dump.rdb")).unwrap(),
            "REDIS0012previous-data",
            "the rollback puts the previous dump back"
        );
        assert!(
            !data.join(".herd-restore-prev.rdb").exists(),
            "the rollback consumes the safety copy"
        );
        let listed = dispatch_result(&state, "db.list", json!({})).await.unwrap();
        assert_eq!(listed["databases"][0]["status"], "running", "the service runs again");
    }

    #[test]
    #[cfg(unix)]
    fn known_projects_in_link_wins_for_symlinked_parked_project() {
        let guard = TempDirGuard::new("herd-known-link-symlink");
        let root = guard.path();
        let real = root.join("real").join("myapp");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("package.json"), "{}").unwrap();
        let park = root.join("park");
        fs::create_dir_all(&park).unwrap();
        std::os::unix::fs::symlink(&real, park.join("myapp")).unwrap();
        // `projects.link` stores the canonical path, while discovery
        // keeps the symlinked path, so only a canonical comparison
        // recognizes the link.
        let canonical = fs::canonicalize(&real).unwrap();
        let state = parked_state(
            &park,
            vec![Link { path: path_string(&canonical), domain: "custom.test".into() }],
        );
        assert_eq!(
            known_domain_for(&state, "myapp"),
            Some((Some("custom.test".to_string()), "Linked"))
        );
        assert_eq!(known_domains_in(&state, KNOWN_SCAN_DEPTH), vec!["custom.test".to_string()]);
        assert_eq!(known_projects_in(&state, KNOWN_SCAN_DEPTH).len(), 1);
    }

    #[test]
    fn known_projects_in_gives_overlong_folder_names_no_auto_domain() {
        let guard = TempDirGuard::new("herd-known-long-name");
        let root = guard.path();
        let long = "a".repeat(64);
        let direct = root.join(&long);
        fs::create_dir_all(&direct).unwrap();
        fs::write(direct.join("package.json"), "{}").unwrap();
        let state = parked_state(root, vec![]);
        assert_eq!(known_domain_for(&state, &long), Some((None, "Parked")));
        assert!(known_domains_in(&state, KNOWN_SCAN_DEPTH).is_empty());
        let ok = "a".repeat(63);
        let direct_ok = root.join(&ok);
        fs::create_dir_all(&direct_ok).unwrap();
        fs::write(direct_ok.join("package.json"), "{}").unwrap();
        assert_eq!(known_domain_for(&state, &ok), Some((Some(format!("{ok}.test")), "Parked")));
        assert_eq!(known_domains_in(&state, KNOWN_SCAN_DEPTH), vec![format!("{ok}.test")]);
    }

    /// Break the registry save the same way the state tests do:
    /// put a directory where `state.db` belongs, so opening a
    /// connection fails. (`DaemonState::load` does not create the
    /// file; the first save does, so it may not exist yet.)
    fn break_state_db(dir: &Path) {
        let db_path = dir.join(state::STATE_FILE);
        if db_path.is_file() {
            fs::remove_file(&db_path).unwrap();
        }
        fs::create_dir(&db_path).unwrap();
    }

    #[tokio::test]
    async fn record_installed_keeps_system_manager_files_on_save_failure() {
        let dir = TempDirGuard::new("record-system");
        let state = DaemonState::load(dir.path()).unwrap();
        // A system-manager row points at a shared bin dir: break
        // the registry save and prove the dir is NOT removed.
        let bin_dir = dir.path().join("fake-bin");
        fs::create_dir(&bin_dir).unwrap();
        let marker = bin_dir.join("php");
        fs::write(&marker, b"#!/bin/sh\necho PHP\n").unwrap();
        break_state_db(dir.path());
        let installed = install::Installed {
            runtime: "php".to_string(),
            version: "8.3.37".to_string(),
            path: bin_dir.clone(),
            source: SOURCE_SYSTEM_MANAGER,
        };
        let err = record_installed(&state, installed).await.unwrap_err();
        assert!(err.contains("kept"), "{err}");
        assert!(err.contains(&bin_dir.display().to_string()), "{err}");
        assert!(marker.exists(), "system-manager files must survive a failed save");
    }

    /// Round 2 PR #35: a PHP directory adopted without a pending
    /// marker (F13: an install from before markers existed) is
    /// pre-existing user files, not something this attempt
    /// created. A failed registry save must keep it, including a
    /// customized php.ini; the retry re-adopts the directory.
    #[tokio::test]
    async fn record_installed_keeps_adopted_files_on_save_failure() {
        let dir = TempDirGuard::new("record-adopted");
        let state = DaemonState::load(dir.path()).unwrap();
        // A pre-existing PHP install, no pending marker anywhere:
        // this is exactly what the F13 adoption hands over.
        let install_dir = dir.path().join("runtimes").join("php").join("8.3.37");
        fs::create_dir_all(&install_dir).unwrap();
        let php_ini = install_dir.join("php.ini");
        fs::write(&php_ini, b"; customized\n").unwrap();
        break_state_db(dir.path());
        let installed = install::Installed {
            runtime: "php".to_string(),
            version: "8.3.37".to_string(),
            path: install_dir.clone(),
            source: crate::runtimes::SOURCE_PHP_ZIP,
        };
        let err = record_installed(&state, installed).await.unwrap_err();
        assert!(err.contains("kept"), "{err}");
        assert!(err.contains(&install_dir.display().to_string()), "{err}");
        assert!(php_ini.exists(), "an adopted install must survive a failed save");
    }

    /// Round 3 PR #35: a marker file that exists but does not
    /// parse is still proof of herd ownership (herd is the only
    /// writer, and it writes atomically), so a failed registry
    /// save must remove the directory instead of keeping it
    /// forever: with parseability as the signal, every retry
    /// would return "kept" and the install could never complete.
    #[tokio::test]
    async fn record_installed_removes_files_on_save_failure_with_corrupt_marker() {
        let dir = TempDirGuard::new("record-corrupt-marker");
        let state = DaemonState::load(dir.path()).unwrap();
        let install_dir = dir.path().join("runtimes").join("php").join("8.3.37");
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("php"), b"fake").unwrap();
        // A marker file with damaged content: herd's atomic writer
        // can never produce this, only outside damage can.
        let marker_dir = dir.path().join("runtimes").join(".pending");
        fs::create_dir_all(&marker_dir).unwrap();
        fs::write(marker_dir.join("php-8.3.37.json"), b"{not json").unwrap();
        break_state_db(dir.path());
        let installed = install::Installed {
            runtime: "php".to_string(),
            version: "8.3.37".to_string(),
            path: install_dir.clone(),
            source: crate::runtimes::SOURCE_PHP_ZIP,
        };
        let err = record_installed(&state, installed).await.unwrap_err();
        assert!(err.contains("was removed"), "{err}");
        assert!(!install_dir.exists(), "a damaged marker still proves herd ownership");
    }

    #[tokio::test]
    async fn record_installed_keeps_registered_files_on_save_failure() {
        let dir = TempDirGuard::new("record-registered");
        // Seed a registry row for the version first, then break
        // the save: a retry of this already-registered version
        // (finding #25 adoption with a leftover marker) must not
        // delete the registered files when the row cannot be
        // re-saved.
        let install_dir = dir.path().join("runtimes").join("node").join("22.23.5");
        fs::create_dir_all(install_dir.join("bin")).unwrap();
        let marker = install_dir.join("bin").join("node");
        fs::write(&marker, b"fake").unwrap();
        {
            let mut store = StateStore::load(dir.path()).unwrap();
            store
                .apply(|s| {
                    s.set_runtime_install(RuntimeInstall {
                        runtime: "node".to_string(),
                        version: "22.23.5".to_string(),
                        path: install_dir.to_string_lossy().into_owned(),
                        source: crate::runtimes::SOURCE_NODE_ARCHIVE.to_string(),
                        installed_at: 1_700_000_000,
                    })
                })
                .unwrap();
        }
        let state = DaemonState::load(dir.path()).unwrap();
        break_state_db(dir.path());
        let installed = install::Installed {
            runtime: "node".to_string(),
            version: "22.23.5".to_string(),
            path: install_dir.clone(),
            source: crate::runtimes::SOURCE_NODE_ARCHIVE,
        };
        let err = record_installed(&state, installed).await.unwrap_err();
        assert!(err.contains("already registered"), "{err}");
        assert!(marker.exists(), "a registered install must survive a failed save");
    }

    #[tokio::test]
    async fn record_installed_reports_a_failed_cleanup() {
        let dir = TempDirGuard::new("record-cleanup");
        let state = DaemonState::load(dir.path()).unwrap();
        // The install dir is a regular file, so remove_dir_all
        // fails even as root: the error must name the path and
        // say to remove it by hand. The pending marker marks this
        // as a fresh install (herd-owned files), so the failed
        // cleanup path is reached instead of the adopted-dir keep.
        let file = dir.path().join("install-dir");
        fs::write(&file, b"not a dir").unwrap();
        install::write_pending_install(
            dir.path(),
            "node",
            "22.23.5",
            crate::runtimes::SOURCE_NODE_ARCHIVE,
        )
        .unwrap();
        break_state_db(dir.path());
        let installed = install::Installed {
            runtime: "node".to_string(),
            version: "22.23.5".to_string(),
            path: file.clone(),
            source: crate::runtimes::SOURCE_NODE_ARCHIVE,
        };
        let err = record_installed(&state, installed).await.unwrap_err();
        assert!(err.contains(&file.display().to_string()), "{err}");
        assert!(err.contains("remove it by hand"), "{err}");
        assert!(file.exists(), "the path must still be there for the operator to remove");
    }

    #[tokio::test]
    async fn record_installed_refuses_a_missing_directory() {
        let dir = TempDirGuard::new("record-missing-dir");
        let state = DaemonState::load(dir.path()).unwrap();
        // The directory vanished between the install and the
        // registry save (a concurrent install's cleanup removed
        // it after its own save failed): recording a row for it
        // would leave the registry pointing at nothing.
        let missing = dir.path().join("runtimes").join("node").join("22.23.5");
        let installed = install::Installed {
            runtime: "node".to_string(),
            version: "22.23.5".to_string(),
            path: missing.clone(),
            source: crate::runtimes::SOURCE_NODE_ARCHIVE,
        };
        let err = record_installed(&state, installed).await.unwrap_err();
        assert!(err.contains("no longer there"), "{err}");
        let store = StateStore::load(dir.path()).unwrap();
        assert!(
            store.runtime_install("node", "22.23.5").is_none(),
            "no row must be recorded for a missing directory"
        );
    }

    fn companion_node_install(version: &str) -> RuntimeInstall {
        RuntimeInstall {
            runtime: "node".to_string(),
            version: version.to_string(),
            path: format!("/tmp/herd-test/node/{version}"),
            source: crate::runtimes::SOURCE_NODE_ARCHIVE.to_string(),
            installed_at: 1_700_000_000,
        }
    }

    fn companion_npm_in(node: &RuntimeInstall, version: &str) -> RuntimeInfo {
        let bin = bin_dir_for_install(&node.source, &node.runtime, Path::new(&node.path));
        RuntimeInfo {
            name: "npm".to_string(),
            display: "npm".to_string(),
            binary: "npm".to_string(),
            path: Some(bin.join("npm").to_string_lossy().into_owned()),
            version: version.to_string(),
        }
    }

    fn companion_pin(runtime: &str, version: &str) -> RuntimePin {
        RuntimePin {
            path: "/srv/web".to_string(),
            runtime: runtime.to_string(),
            version: Some(version.to_string()),
        }
    }

    #[test]
    fn companion_pin_blocks_removal_of_its_node_archive() {
        let node22 = companion_node_install("22.23.5");
        let installs = vec![node22.clone()];
        let companions = vec![companion_npm_in(&node22, "10.9.2")];
        let pins = vec![companion_pin("npm", "10.9.2")];
        let reason =
            companion_dependency_blocks_removal(&installs, &[], &pins, &[], &companions, &node22)
                .expect("the pin depends on this archive");
        assert!(reason.contains("/srv/web"), "{reason}");
        assert!(reason.contains("clear the pin"), "{reason}");
    }

    #[test]
    fn companion_pin_does_not_block_when_another_archive_provides_it() {
        let node22 = companion_node_install("22.23.5");
        let node20 = companion_node_install("20.18.1");
        let installs = vec![node22.clone(), node20.clone()];
        let companions =
            vec![companion_npm_in(&node22, "10.9.2"), companion_npm_in(&node20, "10.9.2")];
        let pins = vec![companion_pin("npm", "10.9.2")];
        assert!(
            companion_dependency_blocks_removal(&installs, &[], &pins, &[], &companions, &node22)
                .is_none(),
            "the pin still resolves through the other archive"
        );
    }

    #[test]
    fn companion_pin_on_path_only_does_not_block_removal() {
        let node22 = companion_node_install("22.23.5");
        let installs = vec![node22.clone()];
        let detected = vec![RuntimeInfo {
            name: "npm".to_string(),
            display: "npm".to_string(),
            binary: "npm".to_string(),
            path: Some("/usr/bin/npm".to_string()),
            version: "10.9.2".to_string(),
        }];
        let pins = vec![companion_pin("npm", "10.9.2")];
        assert!(
            companion_dependency_blocks_removal(&installs, &[], &pins, &detected, &[], &node22)
                .is_none(),
            "the pin resolves on PATH, not into this archive"
        );
    }

    #[test]
    fn companion_default_blocks_removal_of_its_node_archive() {
        let node22 = companion_node_install("22.23.5");
        let installs = vec![node22.clone()];
        let companions = vec![companion_npm_in(&node22, "10.9.2")];
        let defaults =
            vec![RuntimeDefault { runtime: "npm".to_string(), version: "10".to_string() }];
        let reason = companion_dependency_blocks_removal(
            &installs,
            &defaults,
            &[],
            &[],
            &companions,
            &node22,
        )
        .expect("the default depends on this archive");
        assert!(reason.contains("global default for npm"), "{reason}");
        assert!(reason.contains("clear the default"), "{reason}");
    }

    #[test]
    fn same_runtime_pin_is_ignored_by_the_companion_guard() {
        let node22 = companion_node_install("22.23.5");
        let installs = vec![node22.clone()];
        let pins = vec![companion_pin("node", "22.23.5")];
        assert!(
            companion_dependency_blocks_removal(&installs, &[], &pins, &[], &[], &node22).is_none(),
            "the same-runtime guard handles this pin, not the companion guard"
        );
    }

    #[test]
    fn already_broken_companion_pin_does_not_block_removal() {
        let node22 = companion_node_install("22.23.5");
        let installs = vec![node22.clone()];
        let companions = vec![companion_npm_in(&node22, "10.8.2")];
        let pins = vec![companion_pin("npm", "10.9.2")];
        assert!(
            companion_dependency_blocks_removal(&installs, &[], &pins, &[], &companions, &node22)
                .is_none(),
            "the pin resolves nowhere already, so removal makes nothing worse"
        );
    }

    /// A bin dir on PATH does not save the pin: the PATH entry
    /// points at a binary inside the directory being removed, so
    /// the simulated resolution must exclude it like the
    /// companion entry, or the guard passes and the uninstall
    /// deletes the binary the pin resolves to.
    #[test]
    fn companion_pin_blocks_removal_when_bin_dir_is_on_path() {
        let node22 = companion_node_install("22.23.5");
        let installs = vec![node22.clone()];
        let npm_in_archive = companion_npm_in(&node22, "10.9.2");
        let companions = vec![npm_in_archive.clone()];
        let detected = vec![npm_in_archive];
        let pins = vec![companion_pin("npm", "10.9.2")];
        let reason = companion_dependency_blocks_removal(
            &installs,
            &[],
            &pins,
            &detected,
            &companions,
            &node22,
        )
        .expect("the pin depends on this archive, PATH entry included");
        assert!(reason.contains("/srv/web"), "{reason}");
        assert!(reason.contains("clear the pin"), "{reason}");
    }

    #[test]
    fn companion_default_blocks_removal_when_bin_dir_is_on_path() {
        let node22 = companion_node_install("22.23.5");
        let installs = vec![node22.clone()];
        let npm_in_archive = companion_npm_in(&node22, "10.9.2");
        let companions = vec![npm_in_archive.clone()];
        let detected = vec![npm_in_archive];
        let defaults =
            vec![RuntimeDefault { runtime: "npm".to_string(), version: "10".to_string() }];
        let reason = companion_dependency_blocks_removal(
            &installs,
            &defaults,
            &[],
            &detected,
            &companions,
            &node22,
        )
        .expect("the default depends on this archive, PATH entry included");
        assert!(reason.contains("global default for npm"), "{reason}");
        assert!(reason.contains("clear the default"), "{reason}");
    }

    /// One dispatch call, unwrapped to either the result value or
    /// the (code, message) error. The serve tests use this instead
    /// of repeating the match on `Response`.
    // R7-R8: this helper is plain dispatch + JSON matching, no
    // Unix API, so it is available on every platform. It used to
    // be `#[cfg(unix)]` (round 1 PR #35, when its only callers
    // were the cfg(unix) serve tests); the round-6 race test is
    // the first all-platform caller, and the gate broke the
    // Windows build (E0425).
    async fn dispatch_result(
        state: &Arc<DaemonState>,
        method: &str,
        params: Value,
    ) -> Result<Value, (i32, String)> {
        let response = dispatch(rpc_request(method, params), Arc::clone(state)).await;
        match (response.result, response.error) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => Err((error.code, error.message)),
            (result, error) => {
                panic!("malformed response for {method}: result={result:?} error={error:?}")
            }
        }
    }

    #[test]
    fn php_docroot_prefers_public_index_php() {
        let guard = TempDirGuard::new("herd-php-docroot");
        let project = guard.path().join("app");
        fs::create_dir_all(project.join("public")).unwrap();
        fs::write(project.join("public").join("index.php"), "<?php echo 1;").unwrap();
        assert_eq!(php_docroot(&project), project.join("public"));
        assert_eq!(
            php_router(&project.join("public")),
            Some(project.join("public").join("index.php"))
        );
    }

    #[test]
    fn php_docroot_falls_back_to_project_root() {
        let guard = TempDirGuard::new("herd-php-docroot-root");
        let project = guard.path().join("app");
        fs::create_dir_all(&project).unwrap();
        assert_eq!(php_docroot(&project), project);
        assert_eq!(php_router(&project), None);
    }

    /// Inverse of `encode_service_domain`, test-only proof that
    /// the encoding is reversible. No production code needs it:
    /// `serving` is derived from workdir, not from the name.
    fn decode_service_domain(encoded: &str) -> String {
        let mut out = String::with_capacity(encoded.len());
        let mut chars = encoded.chars();
        while let Some(c) = chars.next() {
            if c == '-' {
                match chars.next() {
                    Some('-') => out.push('-'),
                    Some('0') => out.push('.'),
                    _ => panic!("invalid escape in service name {encoded:?}"),
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn php_service_name_escapes_dots_and_dashes() {
        assert_eq!(php_service_name("myapp.test"), "php-myapp-0test");
        assert_eq!(php_service_name("foo-bar.test"), "php-foo--bar-0test");
    }

    #[test]
    fn php_service_name_is_injective_for_collision_pair() {
        // Round 1 PR #35 F2: these two domains collided under
        // dot-to-dash sanitizing.
        assert_ne!(php_service_name("foo.bar.test"), php_service_name("foo-bar.test"));
        assert_eq!(php_service_name("foo.bar.test"), "php-foo-0bar-0test");
        assert_eq!(php_service_name("foo-bar.test"), "php-foo--bar-0test");
    }

    #[test]
    fn encode_service_domain_round_trips() {
        for domain in ["myapp.test", "foo.bar.test", "foo-bar.test", "a-b.c-d.test", "x.test"] {
            let encoded = encode_service_domain(domain);
            assert_eq!(decode_service_domain(&encoded), domain, "{domain} -> {encoded}");
            assert!(validate_service_name(&format!("php-{encoded}")).is_ok(), "{encoded}");
        }
    }

    #[test]
    fn php_service_name_allows_previously_accepted_long_domain() {
        // R6: 55 'a's + ".test" produced a 64-character name
        // under the old encoding (accepted) and 65 under the
        // new one (rejected by the old 64 limit). The limit is
        // 128 now, so this domain serves again.
        let domain = format!("{}.test", "a".repeat(55));
        let name = php_service_name(&domain);
        assert_eq!(name.len(), 65);
        assert!(validate_service_name(&name).is_ok(), "{name}");
    }

    fn test_pin(path: &str, version: &str) -> RuntimePin {
        RuntimePin {
            path: path.to_string(),
            runtime: "php".to_string(),
            version: Some(version.to_string()),
        }
    }

    #[test]
    fn nearest_project_pin_stops_at_nested_project_without_pin() {
        // PR #36 G4a: a nested known project without its own pin
        // gets the default, not the parent's pin.
        let pins = vec![test_pin("/sites/parent", "8.3.12")];
        let known: Vec<PathBuf> = vec!["/sites/parent".into(), "/sites/parent/nested".into()];
        assert_eq!(pin_for_nearest_project(&pins, &known, Path::new("/sites/parent/nested")), None);
        assert_eq!(
            pin_for_nearest_project(&pins, &known, Path::new("/sites/parent/nested/public")),
            None
        );
    }

    #[test]
    fn nearest_project_pin_inherits_for_subdirectories() {
        let pins = vec![test_pin("/sites/parent", "8.3.12")];
        let known: Vec<PathBuf> = vec!["/sites/parent".into()];
        let pin = pin_for_nearest_project(&pins, &known, Path::new("/sites/parent/public"));
        assert_eq!(pin.and_then(|p| p.version), Some("8.3.12".to_string()));
    }

    #[test]
    fn nearest_project_pin_prefers_nested_projects_own_pin() {
        let pins =
            vec![test_pin("/sites/parent", "8.3.12"), test_pin("/sites/parent/nested", "8.4.0")];
        let known: Vec<PathBuf> = vec!["/sites/parent".into(), "/sites/parent/nested".into()];
        let pin = pin_for_nearest_project(&pins, &known, Path::new("/sites/parent/nested"));
        assert_eq!(pin.and_then(|p| p.version), Some("8.4.0".to_string()));
    }

    #[test]
    fn nearest_project_pin_is_none_without_a_known_ancestor() {
        let pins = vec![test_pin("/sites/parent", "8.3.12")];
        let known: Vec<PathBuf> = vec!["/sites/parent".into()];
        assert_eq!(pin_for_nearest_project(&pins, &known, Path::new("/sites/other")), None);
    }

    #[test]
    fn nearest_project_pin_ignores_pins_on_unknown_paths() {
        // A pin whose path is not a known project (the project
        // was unlinked after pinning) does not leak into its
        // children: the walk stops only at known projects.
        let pins = vec![test_pin("/sites/gone", "8.3.12")];
        let known: Vec<PathBuf> = vec![];
        assert_eq!(pin_for_nearest_project(&pins, &known, Path::new("/sites/gone/sub")), None);
    }

    #[test]
    fn synthesized_router_serves_existing_files_and_falls_through() {
        let docroot = Path::new("/srv/myapp/public");
        let content = synthesized_router_php(docroot, "myapp.test");
        assert!(content.contains("$docroot = '/srv/myapp/public';"), "{content}");
        assert!(content.contains("return false;"), "{content}");
        assert!(content.contains("require $docroot . '/index.php';"), "{content}");
        assert!(
            content.contains("strpos($candidate, $real_docroot . DIRECTORY_SEPARATOR) === 0"),
            "{content}"
        );
        assert!(content.contains("myapp.test"), "{content}");
    }

    #[test]
    fn synthesized_router_requires_auto_prepend_file_before_front_controller() {
        // BUG-LIVE-1: `php -S` ignores `auto_prepend_file` when
        // a router script is given (PHP Bug #64566), so the
        // dump-capture bootstrap set via `-d` on the serve
        // command never ran. The router requires it itself,
        // after the static check (statics return above without
        // running PHP, so this keeps prepend semantics) and
        // before the front controller. When capture is off no
        // `-d` flag is set, `ini_get` is empty, and this is a
        // no-op. `is_file` guards a bootstrap that vanished
        // between serve and request: a plain require would
        // fatal every page of a capturing site.
        let docroot = Path::new("/srv/myapp/public");
        let content = synthesized_router_php(docroot, "myapp.test");
        assert!(content.contains("$prepend = ini_get('auto_prepend_file');"), "{content}");
        assert!(content.contains("is_file($prepend)"), "{content}");
        assert!(content.contains("require $prepend;"), "{content}");
        let static_check = content.find("return false;").unwrap();
        let prepend_require = content.find("require $prepend;").unwrap();
        let front_controller = content.find("require $docroot . '/index.php';").unwrap();
        assert!(static_check < prepend_require, "{content}");
        assert!(prepend_require < front_controller, "{content}");
    }

    #[test]
    fn synthesized_router_decodes_percent_encoded_paths() {
        // C1/R5: REQUEST_URI stays percent-encoded, so the path
        // must be decoded with rawurldecode before the
        // filesystem lookup, or files with spaces or non-ASCII
        // names fall through to the front controller.
        // rawurldecode, not urldecode: a `+` in a path is a
        // literal plus, not a space.
        let docroot = Path::new("/srv/myapp/public");
        let content = synthesized_router_php(docroot, "myapp.test");
        assert!(
            content.contains("$request_path = rawurldecode(substr($uri, 0, $cut));"),
            "{content}"
        );
        assert!(!content.contains("$request_path = parse_url("), "{content}");
    }

    #[test]
    fn synthesized_router_uses_php7_compatible_prefix_check() {
        // R3: str_starts_with is PHP 8.0+, but the daemon can
        // resolve any PHP from PATH, so the router must work on
        // PHP 7 too. strpos(...) === 0 is the equivalent that
        // works on every version.
        let docroot = Path::new("/srv/myapp/public");
        let content = synthesized_router_php(docroot, "myapp.test");
        assert!(!content.contains("str_starts_with"), "{content}");
        assert!(
            content.contains("strpos($candidate, $real_docroot . DIRECTORY_SEPARATOR) === 0"),
            "{content}"
        );
    }

    #[test]
    fn synthesized_router_extracts_origin_form_path() {
        // R9-1: parse_url treats a leading "//" as an authority,
        // so the guard would validate a different path than PHP
        // serves. The path is taken as sent (origin-form): the
        // query and fragment are cut by hand, then rawurldecode.
        let docroot = Path::new("/srv/myapp/public");
        let content = synthesized_router_php(docroot, "myapp.test");
        assert!(!content.contains("parse_url"), "{content}");
        assert!(content.contains("$cut = strcspn($uri, '?#');"), "{content}");
        assert!(
            content.contains("$request_path = rawurldecode(substr($uri, 0, $cut));"),
            "{content}"
        );
    }

    #[test]
    fn synthesized_router_rejects_nul_byte_paths() {
        // R9-3: a decoded NUL byte would make realpath() throw
        // in PHP 8 (HTTP 500). Such a path must skip realpath
        // and fall through to index.php.
        let docroot = Path::new("/srv/myapp/public");
        let content = synthesized_router_php(docroot, "myapp.test");
        assert!(content.contains("strpos($request_path, \"\\0\") !== false"), "{content}");
    }

    #[test]
    fn synthesized_router_escapes_docroot_for_single_quotes() {
        // A docroot with a quote and a backslash must not break
        // out of the PHP string literal.
        let docroot = Path::new("/srv/o'brien\\app/public");
        let content = synthesized_router_php(docroot, "myapp.test");
        assert!(content.contains("$docroot = '/srv/o\\'brien\\\\app/public';"), "{content}");
    }

    #[test]
    fn synthesized_router_path_is_deterministic_per_service() {
        let config = Path::new("/cfg");
        assert_eq!(
            synthesized_router_path(config, "php-myapp-0test"),
            PathBuf::from("/cfg/routers/php-myapp-0test.php")
        );
    }

    #[test]
    fn write_and_remove_synthesized_router_round_trip() {
        let guard = TempDirGuard::new("herd-router");
        let config = guard.path();
        let docroot = Path::new("/srv/myapp/public");
        let path =
            write_synthesized_router(config, "php-myapp-0test", docroot, "myapp.test").unwrap();
        assert_eq!(path, synthesized_router_path(config, "php-myapp-0test"));
        assert!(path.is_file());
        assert!(fs::read_to_string(&path).unwrap().contains("/srv/myapp/public"));
        // Overwriting is idempotent: a second serve writes the
        // same content.
        let path2 =
            write_synthesized_router(config, "php-myapp-0test", docroot, "myapp.test").unwrap();
        assert_eq!(path, path2);
        remove_synthesized_router(config, "php-myapp-0test").unwrap();
        assert!(!path.exists());
        // Removing again is fine (idempotent): a pre-F4a serve
        // never wrote a router file.
        remove_synthesized_router(config, "php-myapp-0test").unwrap();
    }

    #[test]
    fn write_synthesized_router_returns_absolute_path() {
        // R4: with a relative config dir the returned path must
        // still be absolute. The supervisor starts PHP in the
        // project directory, so a relative router argument would
        // resolve against the wrong directory and the start
        // would fail.
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let rel = PathBuf::from(format!("herd-router-abs-{}", std::process::id()));
        let _guard = RemoveOnDrop(rel.clone());
        let path = write_synthesized_router(
            &rel,
            "php-myapp-0test",
            Path::new("/srv/myapp/public"),
            "myapp.test",
        )
        .unwrap();
        assert!(path.is_absolute(), "{path:?}");
        assert!(path.is_file());
        assert!(path.ends_with("routers/php-myapp-0test.php"), "{path:?}");
    }

    #[test]
    fn node_start_script_prefers_dev_then_start() {
        let guard = TempDirGuard::new("herd-node-script");
        let project = guard.path().join("app");
        fs::create_dir_all(&project).unwrap();
        fs::write(
            project.join("package.json"),
            r#"{"scripts": {"start": "node s.js", "dev": "node d.js"}}"#,
        )
        .unwrap();
        assert_eq!(node_start_script(&project).unwrap(), "dev");
        fs::write(project.join("package.json"), r#"{"scripts": {"start": "node s.js"}}"#).unwrap();
        assert_eq!(node_start_script(&project).unwrap(), "start");
    }

    #[test]
    fn node_start_script_refuses_missing_and_malformed() {
        let guard = TempDirGuard::new("herd-node-script-bad");
        let project = guard.path().join("app");
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join("package.json"), r#"{"scripts": {"test": "node t.js"}}"#).unwrap();
        let error = node_start_script(&project).unwrap_err();
        assert!(error.contains("no \"dev\" or \"start\" script"), "{error}");
        fs::write(project.join("package.json"), "{not json").unwrap();
        let error = node_start_script(&project).unwrap_err();
        assert!(error.contains("not valid JSON"), "{error}");
        fs::write(project.join("package.json"), r#"{"scripts": {"dev": "  "}}"#).unwrap();
        assert!(node_start_script(&project).is_err());
    }

    #[test]
    fn python_plan_priority_order() {
        let guard = TempDirGuard::new("herd-python-plan");
        let project = guard.path().join("app");
        fs::create_dir_all(project.join("app")).unwrap();
        // No marker: refusal names what was looked for.
        let error = python_plan(&project).unwrap_err();
        assert!(error.contains("manage.py"), "{error}");
        assert!(error.contains("uvicorn"), "{error}");
        assert!(error.contains("app.py"), "{error}");
        // app.py alone.
        fs::write(project.join("app.py"), "").unwrap();
        assert_eq!(
            python_plan(&project).unwrap(),
            PythonPlan::Script { file: "app.py".to_string() }
        );
        // main.py beats app.py.
        fs::write(project.join("main.py"), "").unwrap();
        assert_eq!(
            python_plan(&project).unwrap(),
            PythonPlan::Script { file: "main.py".to_string() }
        );
        // Uvicorn named: main.py becomes the ASGI module.
        fs::write(project.join("requirements.txt"), "fastapi\nuvicorn\n").unwrap();
        assert_eq!(
            python_plan(&project).unwrap(),
            PythonPlan::Uvicorn { module: "main".to_string() }
        );
        // app/main.py when no root main.py.
        fs::remove_file(project.join("main.py")).unwrap();
        fs::write(project.join("app").join("main.py"), "").unwrap();
        assert_eq!(
            python_plan(&project).unwrap(),
            PythonPlan::Uvicorn { module: "app.main".to_string() }
        );
        // Django beats everything.
        fs::write(project.join("manage.py"), "").unwrap();
        assert_eq!(python_plan(&project).unwrap(), PythonPlan::Django);
        assert_eq!(
            PythonPlan::Django.args(8000),
            ["manage.py", "runserver", "127.0.0.1:8000", "--noreload"]
        );
        assert_eq!(
            PythonPlan::Uvicorn { module: "app.main".to_string() }.args(8000),
            ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"]
        );
    }

    #[test]
    fn venv_python_found_in_dot_venv() {
        let guard = TempDirGuard::new("herd-python-venv");
        let project = guard.path().join("app");
        fs::create_dir_all(&project).unwrap();
        assert_eq!(venv_python(&project), None);
        let bin = project.join(".venv").join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("python"), "").unwrap();
        assert_eq!(venv_python(&project), Some(bin.join("python")));
    }

    #[test]
    fn generic_serve_env_sets_port_host_and_path() {
        let env = generic_serve_env(4321, Some(Path::new("/opt/node/bin")));
        assert!(env.contains(&("PORT".to_string(), "4321".to_string())));
        assert!(env.contains(&("HOST".to_string(), "127.0.0.1".to_string())));
        let path = env.iter().find(|(key, _)| key == "PATH").expect("PATH set");
        assert!(path.1.starts_with("/opt/node/bin"), "{}", path.1);
        let env = generic_serve_env(4321, None);
        assert_eq!(env.len(), 2);
    }

    #[test]
    fn site_service_name_escapes_domain() {
        assert_eq!(site_service_name("myapp.test"), "site-myapp-0test");
    }

    #[test]
    fn php_service_def_args_include_router_when_present() {
        let guard = TempDirGuard::new("herd-php-def");
        let project = guard.path().join("app");
        fs::create_dir_all(project.join("public")).unwrap();
        fs::write(project.join("public").join("index.php"), "<?php echo 1;").unwrap();
        let router = synthesized_router_path(guard.path(), "php-myapp-0test");
        let def = php_service_def(
            &project,
            "myapp.test",
            Path::new("/usr/bin/php"),
            8123,
            Some(&router),
            None,
        );
        assert_eq!(def.name, "php-myapp-0test");
        assert_eq!(def.command, "/usr/bin/php");
        assert_eq!(def.port, Some(8123));
        assert_eq!(def.workdir.as_deref(), Some(project.to_str().unwrap()));
        assert_eq!(def.kind.as_deref(), Some("php"));
        assert_eq!(
            def.args,
            vec![
                "-S".to_string(),
                "127.0.0.1:8123".to_string(),
                "-t".to_string(),
                project.join("public").to_string_lossy().into_owned(),
                router.to_string_lossy().into_owned(),
            ]
        );
    }

    #[test]
    fn php_service_def_args_omit_router_when_absent() {
        let guard = TempDirGuard::new("herd-php-def-norouter");
        let project = guard.path().join("app");
        fs::create_dir_all(&project).unwrap();
        let def =
            php_service_def(&project, "myapp.test", Path::new("/usr/bin/php"), 8123, None, None);
        assert_eq!(
            def.args,
            vec![
                "-S".to_string(),
                "127.0.0.1:8123".to_string(),
                "-t".to_string(),
                project.to_string_lossy().into_owned(),
            ]
        );
    }

    /// A fake `php` for the serve tests (Unix only): answers
    /// `--version` like real PHP and mimics `php -S` by binding
    /// the requested loopback address and answering every GET
    /// with 200. Real PHP execution stays unverified in the
    /// sandbox (see DIAGNOSIS.md); this proves resolve ->
    /// ServiceDef -> supervisor -> proxy routing.
    #[cfg(unix)]
    const FAKE_PHP_SCRIPT: &str = r#"#!/usr/bin/env python3
import http.server
import sys

if "--version" in sys.argv:
    print("PHP 8.3.12 (cli) (built: Dec  3 2026 00:00:00) (NTS)")
    sys.exit(0)

# Mimic `php -S 127.0.0.1:PORT -t DOCROOT [ROUTER]`.
addr = sys.argv[sys.argv.index("-S") + 1]
host, port = addr.rsplit(":", 1)
docroot = sys.argv[sys.argv.index("-t") + 1]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"fake-php-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

http.server.HTTPServer((host, int(port)), Handler).serve_forever()
"#;

    /// Holds TEST_PATH_LOCK and a test PATH prepend/override for
    /// the whole serve test body, clearing both on drop. The serve
    /// tests run on a current-thread runtime so the (non-Send)
    /// lock guard may be held across awaits; without the lock, a
    /// sync override test on another thread could swap the PATH
    /// mid-detection.
    #[cfg(unix)]
    struct ServePathLock {
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    #[cfg(unix)]
    impl ServePathLock {
        fn prepend(dir: &Path) -> Self {
            let lock = TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
            set_test_path_prepend(vec![dir.to_path_buf()]);
            Self { _lock: lock }
        }

        fn replace_with_empty() -> Self {
            let lock = TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
            set_test_path_override(Some(vec![]));
            Self { _lock: lock }
        }
    }

    #[cfg(unix)]
    impl Drop for ServePathLock {
        fn drop(&mut self) {
            clear_test_path_prepend();
            set_test_path_override(None);
        }
    }

    #[cfg(unix)]
    fn write_executable(dir: &Path, name: &str, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(&path, contents).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }

    #[cfg(unix)]
    fn fake_php_bin(base: &Path) -> PathBuf {
        let dir = base.join("fakebin");
        fs::create_dir_all(&dir).unwrap();
        write_executable(&dir, "php", FAKE_PHP_SCRIPT);
        dir
    }

    #[cfg(unix)]
    fn fake_node_bin(dir: &Path) {
        write_executable(dir, "node", "#!/bin/sh\necho v24.22.1\n");
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(unix)]
    async fn serve_and_unserve_with_fake_php() {
        let guard = TempDirGuard::new("herd-serve");
        let base = guard.path();
        let fakebin = fake_php_bin(base);
        let _path = ServePathLock::prepend(&fakebin);
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let web = base.join("web");
        fs::create_dir_all(web.join("public")).unwrap();
        fs::write(web.join("composer.json"), "{}").unwrap();
        fs::write(web.join("public").join("index.php"), "<?php echo 'hi';").unwrap();
        // Round 1 PR #35: serve canonicalizes the project path,
        // so on macOS the service reports /private/var/... while
        // this test compared against /var/... (the symlinked temp
        // dir). Canonicalize here, like serve_prc.rs does.
        let web = fs::canonicalize(&web).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();

        let linked =
            dispatch_result(&state, "projects.link", json!({"path": web, "domain": "myapp"}))
                .await
                .unwrap();
        assert_eq!(linked["domain"], "myapp.test");

        let served = dispatch_result(&state, "projects.serve", json!({"path": web})).await.unwrap();
        assert_eq!(served["domain"], "myapp.test");
        assert_eq!(served["url"], "http://myapp.test");
        assert_eq!(served["runtime"], "php");
        assert_eq!(served["version"], "8.3.12");
        assert!(served["port"].as_u64().is_some_and(|port| port > 0), "{served}");
        assert!(
            served["note"].as_str().is_some_and(|note| note.contains("single-threaded")),
            "{served}"
        );
        let port = served["port"].as_u64().unwrap();

        // A second serve refuses: the site is already serving.
        let (_, message) =
            dispatch_result(&state, "projects.serve", json!({"path": web})).await.unwrap_err();
        assert!(message.contains("already serving"), "{message}");

        // The synthesized definition is a php service on the project.
        let services = dispatch_result(&state, "services.list", json!({})).await.unwrap();
        let def = services["services"]
            .as_array()
            .unwrap()
            .iter()
            .find(|service| service["name"] == "php-myapp-0test")
            .expect("serve must create the php service");
        assert_eq!(def["kind"], "php");
        assert_eq!(def["status"], "running");
        assert_eq!(def["port"], port);
        let args = def["args"].as_array().unwrap();
        assert_eq!(args[0], "-S");
        assert_eq!(args[1], format!("127.0.0.1:{port}"));
        assert_eq!(args[2], "-t");
        assert_eq!(args[3].as_str(), Some(web.join("public").to_str().unwrap()));
        // The router is the synthesized one in the config dir
        // (PR #36 F4a), not `index.php` itself.
        let router = synthesized_router_path(&config_dir, "php-myapp-0test");
        assert_eq!(
            fs::canonicalize(args[4].as_str().unwrap()).unwrap(),
            fs::canonicalize(&router).unwrap()
        );
        let router_content = fs::read_to_string(&router).unwrap();
        assert!(router_content.contains(web.join("public").to_str().unwrap()), "{router_content}");
        assert!(router_content.contains("return false;"), "{router_content}");

        // projects.list reports the serving port.
        let listed = dispatch_result(&state, "projects.list", json!({})).await.unwrap();
        let project = listed["projects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["path"].as_str() == Some(web.to_str().unwrap()))
            .expect("project must be listed");
        assert_eq!(project["serving"]["port"], port);

        // Unserve stops the service and removes its definition.
        let unserved =
            dispatch_result(&state, "projects.unserve", json!({"path": web})).await.unwrap();
        assert_eq!(unserved["serving"], false);
        let services = dispatch_result(&state, "services.list", json!({})).await.unwrap();
        assert!(
            !services["services"]
                .as_array()
                .unwrap()
                .iter()
                .any(|service| service["name"] == "php-myapp-0test"),
            "unserve must remove the synthesized service"
        );
        // Unserve also removes the synthesized router file.
        assert!(!router.exists(), "unserve must remove the synthesized router");
        let listed = dispatch_result(&state, "projects.list", json!({})).await.unwrap();
        let project = listed["projects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["path"].as_str() == Some(web.to_str().unwrap()))
            .unwrap();
        assert_eq!(project["serving"], Value::Null);

        // Unserve is idempotent, and serving again works after it.
        let unserved =
            dispatch_result(&state, "projects.unserve", json!({"path": web})).await.unwrap();
        assert_eq!(unserved["serving"], false);
        let served = dispatch_result(&state, "projects.serve", json!({"path": web})).await.unwrap();
        assert!(served["port"].as_u64().is_some());
        dispatch_result(&state, "projects.unserve", json!({"path": web})).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(unix)]
    async fn rejected_serve_leaves_running_project_router_untouched() {
        // R1: two parked roots each hold a project named `shop`,
        // so both resolve to shop.test. Serving the second one
        // must fail AND must not touch the first one's router:
        // before the fix the router was written before the
        // already-serving check, so the running PHP process
        // would execute the second project's index.php.
        let guard = TempDirGuard::new("herd-serve-collide");
        let base = guard.path();
        let fakebin = fake_php_bin(base);
        let _path = ServePathLock::prepend(&fakebin);
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let mk_shop = |root: &str| -> PathBuf {
            let shop = base.join(root).join("shop");
            fs::create_dir_all(shop.join("public")).unwrap();
            fs::write(shop.join("composer.json"), "{}").unwrap();
            fs::write(shop.join("public").join("index.php"), "<?php echo 'hi';").unwrap();
            fs::canonicalize(&shop).unwrap()
        };
        let shop_a = mk_shop("root-a");
        let shop_b = mk_shop("root-b");
        let state = DaemonState::load(&config_dir).unwrap();
        dispatch_result(&state, "projects.park", json!({"path": base.join("root-a")}))
            .await
            .unwrap();
        dispatch_result(&state, "projects.park", json!({"path": base.join("root-b")}))
            .await
            .unwrap();
        let served =
            dispatch_result(&state, "projects.serve", json!({"path": shop_a})).await.unwrap();
        assert_eq!(served["domain"], "shop.test");
        let router = synthesized_router_path(&config_dir, "php-shop-0test");
        let before = fs::read_to_string(&router).unwrap();
        assert!(before.contains(shop_a.join("public").to_str().unwrap()), "{before}");
        let (_, message) =
            dispatch_result(&state, "projects.serve", json!({"path": shop_b})).await.unwrap_err();
        assert!(message.contains("already serving"), "{message}");
        let after = fs::read_to_string(&router).unwrap();
        assert_eq!(before, after, "a rejected serve must not touch the running router");
        assert!(after.contains(shop_a.join("public").to_str().unwrap()), "{after}");
        assert!(!after.contains(shop_b.join("public").to_str().unwrap()), "{after}");
        dispatch_result(&state, "projects.unserve", json!({"path": shop_a})).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(unix)]
    async fn router_write_failure_keeps_stale_definition() {
        // C9-4: the stale definition must survive a failed router
        // write. The router is written before the stale
        // definition is removed, so a write failure returns an
        // error with the definition still in place.
        let guard = TempDirGuard::new("herd-serve-stale-router");
        let base = guard.path();
        let fakebin = fake_php_bin(base);
        let _path = ServePathLock::prepend(&fakebin);
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        // Block the router write: a plain file where the routers
        // directory would be makes create_dir_all fail.
        fs::write(config_dir.join("routers"), "not a directory").unwrap();
        let web = base.join("web");
        fs::create_dir_all(web.join("public")).unwrap();
        fs::write(web.join("composer.json"), "{}").unwrap();
        fs::write(web.join("public").join("index.php"), "<?php echo 'hi';").unwrap();
        let web = fs::canonicalize(&web).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        dispatch_result(&state, "projects.link", json!({"path": web, "domain": "myapp"}))
            .await
            .unwrap();
        // Seed a stale definition directly: kind php, same
        // workdir, never started, so the supervisor has no
        // child for it.
        let name = php_service_name("myapp.test");
        let def = php_service_def(&web, "myapp.test", &fakebin.join("php"), 18080, None, None);
        {
            let mut store = state.store.write().await;
            store.apply(|s| s.add_service(def)).unwrap();
        }
        let (code, message) =
            dispatch_result(&state, "projects.serve", json!({"path": web})).await.unwrap_err();
        assert!(message.contains("cannot write the synthesized router"), "{code} {message}");
        let store = state.store.read().await;
        assert!(
            store.service(&name).is_some(),
            "stale definition must survive a failed router write"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(unix)]
    async fn serve_accepts_previously_accepted_long_domain() {
        // R6 end-to-end: 55 'a's + ".test" served under the old
        // encoding (64-character name) and must serve again
        // under the new one (65 characters, over the old limit).
        let guard = TempDirGuard::new("herd-serve-longdomain");
        let base = guard.path();
        let fakebin = fake_php_bin(base);
        let _path = ServePathLock::prepend(&fakebin);
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let web = base.join("web");
        fs::create_dir_all(web.join("public")).unwrap();
        fs::write(web.join("composer.json"), "{}").unwrap();
        fs::write(web.join("public").join("index.php"), "<?php echo 'hi';").unwrap();
        let web = fs::canonicalize(&web).unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        let domain = "a".repeat(55);
        dispatch_result(&state, "projects.link", json!({"path": web, "domain": domain}))
            .await
            .unwrap();
        let served = dispatch_result(&state, "projects.serve", json!({"path": web})).await.unwrap();
        assert_eq!(served["domain"], format!("{}.test", "a".repeat(55)));
        dispatch_result(&state, "projects.unserve", json!({"path": web})).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(unix)]
    async fn serve_requires_a_known_project() {
        let guard = TempDirGuard::new("herd-serve-unknown");
        let base = guard.path();
        let fakebin = fake_php_bin(base);
        let _path = ServePathLock::prepend(&fakebin);
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let web = base.join("web");
        fs::create_dir_all(&web).unwrap();
        fs::write(web.join("composer.json"), "{}").unwrap();
        let state = DaemonState::load(&config_dir).unwrap();

        let (code, message) =
            dispatch_result(&state, "projects.serve", json!({"path": web})).await.unwrap_err();
        assert_eq!(code, -32602);
        assert!(message.contains("not a known project"), "{message}");
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(unix)]
    async fn serve_requires_a_domain() {
        let guard = TempDirGuard::new("herd-serve-nodomain");
        let base = guard.path();
        let fakebin = fake_php_bin(base);
        let _path = ServePathLock::prepend(&fakebin);
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let root = base.join("park");
        let nested = root.join("nested").join("app");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("composer.json"), "{}").unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        dispatch_result(&state, "projects.park", json!({"path": root})).await.unwrap();

        let (code, message) =
            dispatch_result(&state, "projects.serve", json!({"path": nested})).await.unwrap_err();
        assert_eq!(code, -32602);
        assert!(message.contains("no domain"), "{message}");
        assert!(message.contains("link"), "{message}");
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(unix)]
    async fn serve_refuses_a_non_php_pin() {
        let guard = TempDirGuard::new("herd-serve-nonphp");
        let base = guard.path();
        let fakebin = fake_php_bin(base);
        fake_node_bin(&fakebin);
        let _path = ServePathLock::prepend(&fakebin);
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let web = base.join("web");
        fs::create_dir_all(&web).unwrap();
        fs::write(web.join("composer.json"), "{}").unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        dispatch_result(&state, "projects.link", json!({"path": web, "domain": "myapp"}))
            .await
            .unwrap();
        dispatch_result(
            &state,
            "projects.set_runtime",
            json!({"path": web, "runtime": "node", "version": "24.22.1"}),
        )
        .await
        .unwrap();

        let (code, message) =
            dispatch_result(&state, "projects.serve", json!({"path": web})).await.unwrap_err();
        assert_eq!(code, -32602);
        assert!(message.contains("pinned to node"), "{message}");
        assert!(message.contains("clear_runtime"), "{message}");
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(unix)]
    async fn serve_fails_when_no_php_is_available() {
        let guard = TempDirGuard::new("herd-serve-nophp");
        let base = guard.path();
        // An empty PATH hides every real binary, so the test is
        // hermetic on machines that do have PHP installed.
        let _path = ServePathLock::replace_with_empty();
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let web = base.join("web");
        fs::create_dir_all(&web).unwrap();
        fs::write(web.join("composer.json"), "{}").unwrap();
        let state = DaemonState::load(&config_dir).unwrap();
        dispatch_result(&state, "projects.link", json!({"path": web, "domain": "myapp"}))
            .await
            .unwrap();

        let (code, message) =
            dispatch_result(&state, "projects.serve", json!({"path": web})).await.unwrap_err();
        assert_eq!(code, -32602);
        assert!(message.contains("runtimes.install"), "{message}");
    }
}

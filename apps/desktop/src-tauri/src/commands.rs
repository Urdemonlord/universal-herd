//! Tauri commands: thin wrappers over the daemon JSON-RPC client.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::client;

fn err_string(error: anyhow::Error) -> String {
    format!("{error:#}")
}

fn home_dir() -> Option<PathBuf> {
    // `HOME` is usually unset on Windows, where `USERPROFILE`
    // holds the same directory; without the fallback the "empty
    // for home" placeholder fails before reaching `projects.scan`.
    // No `dirs` dependency: the two variables cover every platform
    // this app runs on.
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from)
}

/// Canonicalize a user supplied directory for a clear error when it
/// does not exist or is not a directory.
fn canonical_dir(path: &str) -> Result<PathBuf, String> {
    let raw = if path.trim().is_empty() {
        home_dir().ok_or_else(|| {
            "no directory given and no home directory found (HOME is not set; USERPROFILE is not set either)".to_string()
        })?
    } else {
        PathBuf::from(path.trim())
    };
    std::fs::canonicalize(&raw)
        .map_err(|e| format!("cannot access {}: {e}", raw.display()))
        .and_then(|absolute| {
            if absolute.is_dir() {
                Ok(absolute)
            } else {
                Err(format!("{} is not a directory", absolute.display()))
            }
        })
}

#[tauri::command]
pub async fn daemon_status() -> Result<Value, String> {
    client::call("system.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn scan_projects(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("projects.scan", json!({"path": absolute, "max_depth": 3}))
        .await
        .map_err(err_string)
}

#[tauri::command]
pub async fn list_projects() -> Result<Value, String> {
    client::call("projects.list", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn list_runtimes() -> Result<Value, String> {
    client::call("runtimes.list", json!({})).await.map_err(err_string)
}

// Runtime pin UI (v0.4.0, Q23-Q27): four one-line wrappers over the
// daemon RPC that already exists. No new daemon method, no protocol
// change: the desktop and the CLI read and write the same pins in
// `state.db`.
#[tauri::command]
pub async fn set_runtime(
    path: String,
    runtime: String,
    version: Option<String>,
) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    // A null `version` pins the runtime without a version (the
    // daemon's `optional_version_param` treats null like a missing
    // key), so the plain object is enough here.
    client::call(
        "projects.set_runtime",
        json!({"path": absolute, "runtime": runtime, "version": version}),
    )
    .await
    .map_err(err_string)
}

#[tauri::command]
pub async fn clear_runtime(path: String) -> Result<Value, String> {
    // No canonical_dir: clearing must also work after the directory
    // was deleted (the daemon resolves the stored path without
    // requiring it to exist).
    client::call("projects.clear_runtime", json!({"path": path})).await.map_err(err_string)
}

// Generic serve: one-line wrappers over projects.serve and
// projects.unserve. Serve runs project code, so it only ever
// runs from this explicit click. The UI shows the command
// first (projects.list serve_command).
#[tauri::command]
pub async fn serve_project(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("projects.serve", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn unserve_project(path: String) -> Result<Value, String> {
    // No canonical_dir: unserve must also work after the
    // directory was deleted.
    client::call("projects.unserve", json!({"path": path})).await.map_err(err_string)
}

#[tauri::command]
pub async fn runtimes_use(runtime: String, version: Option<String>) -> Result<Value, String> {
    // A null `version` clears the global default for this runtime.
    // No UI control calls this yet (defaults are display-only in
    // this PR); the command exists so the Runtimes tab can set a
    // default without a new RPC later.
    client::call("runtimes.use", json!({"runtime": runtime, "version": version}))
        .await
        .map_err(err_string)
}

#[tauri::command]
pub async fn runtimes_which(path: String, runtime: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("runtimes.which", json!({"path": absolute, "runtime": runtime}))
        .await
        .map_err(err_string)
}

#[tauri::command]
pub async fn list_services() -> Result<Value, String> {
    client::call("services.list", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn list_domains() -> Result<Value, String> {
    client::call("domains.list", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn secure_domain(domain: String) -> Result<Value, String> {
    client::call("domains.secure", json!({"domain": domain})).await.map_err(err_string)
}

#[tauri::command]
pub async fn dns_status() -> Result<Value, String> {
    client::call("dns.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn dns_start(
    port: Option<u16>,
    upstream: Option<String>,
    upstream_port: Option<u16>,
) -> Result<Value, String> {
    // A null is the daemon default for every one of these
    // (`dns.start` in the daemon treats null like a missing key),
    // so the plain object is enough here.
    client::call(
        "dns.start",
        json!({"port": port, "upstream": upstream, "upstream_port": upstream_port}),
    )
    .await
    .map_err(err_string)
}

#[tauri::command]
pub async fn dns_stop() -> Result<Value, String> {
    client::call("dns.stop", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn dns_install() -> Result<Value, String> {
    client::call("dns.install", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn dns_uninstall() -> Result<Value, String> {
    client::call("dns.uninstall", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn proxy_status() -> Result<Value, String> {
    client::call("proxy.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn proxy_routes() -> Result<Value, String> {
    client::call("proxy.routes", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn proxy_start(port: Option<u16>, tls_port: Option<u16>) -> Result<Value, String> {
    // A null `tls_port` would DISABLE TLS in the daemon, not use
    // the default 443, so a missing value must leave the key out
    // instead of sending null. Same for `port`.
    let mut params = serde_json::Map::new();
    if let Some(port) = port {
        params.insert("port".into(), json!(port));
    }
    if let Some(tls_port) = tls_port {
        params.insert("tls_port".into(), json!(tls_port));
    }
    client::call("proxy.start", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn proxy_stop() -> Result<Value, String> {
    client::call("proxy.stop", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn doctor() -> Result<Value, String> {
    client::call("system.doctor", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn trust_install() -> Result<Value, String> {
    client::call("trust.install", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn trust_uninstall() -> Result<Value, String> {
    client::call("trust.uninstall", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn park_project(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("projects.park", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn link_project(path: String, domain: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("projects.link", json!({"path": absolute, "domain": domain}))
        .await
        .map_err(err_string)
}

#[tauri::command]
pub async fn start_service(name: String) -> Result<Value, String> {
    client::call("services.start", json!({"name": name})).await.map_err(err_string)
}

#[tauri::command]
pub async fn stop_service(name: String) -> Result<Value, String> {
    client::call("services.stop", json!({"name": name})).await.map_err(err_string)
}

#[tauri::command]
pub async fn service_logs(
    name: String,
    lines: Option<u32>,
    offset: Option<u64>,
) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    params.insert("name".into(), json!(name));
    if let Some(lines) = lines {
        params.insert("lines".into(), json!(lines));
    }
    if let Some(offset) = offset {
        params.insert("offset".into(), json!(offset));
    }
    client::call("services.logs", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn create_service(
    name: String,
    command: Option<String>,
    args: Vec<String>,
    port: Option<u16>,
    workdir: Option<String>,
) -> Result<Value, String> {
    // Mirror the CLI `services create` arm exactly: `name` and
    // `args` are always sent; `command` is left out when blank so
    // the daemon catalog fills it (an explicit empty command is
    // rejected by `add_service`); `port` is left out when absent
    // so the catalog port applies; `workdir` is canonicalized to
    // an absolute path first. A missing key is not the same as an
    // empty value here, so blank values leave the key out instead
    // of sending an empty string (see `proxy_start`).
    let mut params = serde_json::Map::new();
    params.insert("name".into(), json!(name));
    params.insert("args".into(), json!(args));
    if let Some(command) = command.filter(|c| !c.trim().is_empty()) {
        params.insert("command".into(), json!(command));
    }
    if let Some(port) = port {
        params.insert("port".into(), json!(port));
    }
    if let Some(workdir) = workdir.filter(|w| !w.trim().is_empty()) {
        let absolute = canonical_dir(&workdir)?;
        params.insert("workdir".into(), json!(absolute));
    }
    client::call("services.create", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_status() -> Result<Value, String> {
    client::call("mail.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_list(
    limit: Option<u32>,
    start: Option<u32>,
    query: Option<String>,
) -> Result<Value, String> {
    // Only the keys the caller gave are sent: a null `limit`
    // must not override the daemon default.
    let mut params = serde_json::Map::new();
    if let Some(limit) = limit {
        params.insert("limit".into(), json!(limit));
    }
    if let Some(start) = start {
        params.insert("start".into(), json!(start));
    }
    if let Some(query) = query.filter(|q| !q.trim().is_empty()) {
        params.insert("query".into(), json!(query));
    }
    client::call("mail.list", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_get(id: String) -> Result<Value, String> {
    client::call("mail.get", json!({"id": id})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_delete(id: String) -> Result<Value, String> {
    client::call("mail.delete", json!({"id": id})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_delete_all() -> Result<Value, String> {
    client::call("mail.delete_all", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_config() -> Result<Value, String> {
    client::call("mail.config", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_install() -> Result<Value, String> {
    client::call("mail.install", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_uninstall(delete_data: Option<bool>) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    if let Some(delete_data) = delete_data {
        params.insert("delete_data".into(), json!(delete_data));
    }
    client::call("mail.uninstall", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_start() -> Result<Value, String> {
    client::call("mail.start", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_stop() -> Result<Value, String> {
    client::call("mail.stop", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mail_wire_env(path: String, username: Option<String>) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    let mut params = serde_json::Map::new();
    params.insert("path".into(), json!(absolute));
    if let Some(username) = username.filter(|u| !u.trim().is_empty()) {
        params.insert("username".into(), json!(username));
    }
    client::call("mail.wire_env", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn search_status() -> Result<Value, String> {
    client::call("search.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn search_config() -> Result<Value, String> {
    client::call("search.config", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn search_install() -> Result<Value, String> {
    client::call("search.install", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn search_uninstall(delete_data: Option<bool>) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    if let Some(delete_data) = delete_data {
        params.insert("delete_data".into(), json!(delete_data));
    }
    client::call("search.uninstall", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn search_start() -> Result<Value, String> {
    client::call("search.start", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn search_stop() -> Result<Value, String> {
    client::call("search.stop", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn search_wire_env(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("search.wire_env", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn storage_status() -> Result<Value, String> {
    client::call("storage.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn storage_config() -> Result<Value, String> {
    client::call("storage.config", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn storage_install() -> Result<Value, String> {
    client::call("storage.install", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn storage_uninstall(delete_data: Option<bool>) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    if let Some(delete_data) = delete_data {
        params.insert("delete_data".into(), json!(delete_data));
    }
    client::call("storage.uninstall", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn storage_start() -> Result<Value, String> {
    client::call("storage.start", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn storage_stop() -> Result<Value, String> {
    client::call("storage.stop", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn storage_wire_env(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("storage.wire_env", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mongo_status() -> Result<Value, String> {
    client::call("mongo.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mongo_config() -> Result<Value, String> {
    client::call("mongo.config", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mongo_install() -> Result<Value, String> {
    client::call("mongo.install", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mongo_uninstall(delete_data: Option<bool>) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    if let Some(delete_data) = delete_data {
        params.insert("delete_data".into(), json!(delete_data));
    }
    client::call("mongo.uninstall", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn mongo_start() -> Result<Value, String> {
    client::call("mongo.start", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mongo_stop() -> Result<Value, String> {
    client::call("mongo.stop", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn mongo_wire_env(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("mongo.wire_env", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn db_admin_status() -> Result<Value, String> {
    client::call("db.admin_status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn db_admin_config() -> Result<Value, String> {
    client::call("db.admin_config", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn db_admin_install() -> Result<Value, String> {
    client::call("db.admin_install", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn db_admin_uninstall(delete_data: Option<bool>) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    if let Some(delete_data) = delete_data {
        params.insert("delete_data".into(), json!(delete_data));
    }
    client::call("db.admin_uninstall", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn db_admin_start() -> Result<Value, String> {
    client::call("db.admin_start", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn db_admin_stop() -> Result<Value, String> {
    client::call("db.admin_stop", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn reverb_status(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("reverb.status", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn reverb_start(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("reverb.start", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn reverb_stop(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("reverb.stop", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn reverb_wire_env(path: String) -> Result<Value, String> {
    let absolute = canonical_dir(&path)?;
    client::call("reverb.wire_env", json!({"path": absolute})).await.map_err(err_string)
}

#[tauri::command]
pub async fn share_start(
    site: String,
    provider: Option<String>,
    server: Option<String>,
    subdomain: Option<String>,
    basic_auth: Option<String>,
    allowed_mail: Option<Vec<String>>,
) -> Result<Value, String> {
    // Only the keys the caller gave are sent: a null `provider`
    // must not override the daemon default.
    let mut params = serde_json::Map::new();
    params.insert("site".into(), json!(site));
    if let Some(provider) = provider.filter(|p| !p.trim().is_empty()) {
        params.insert("provider".into(), json!(provider));
    }
    if let Some(server) = server.filter(|s| !s.trim().is_empty()) {
        params.insert("server".into(), json!(server));
    }
    if let Some(subdomain) = subdomain.filter(|s| !s.trim().is_empty()) {
        params.insert("subdomain".into(), json!(subdomain));
    }
    if let Some(basic_auth) = basic_auth.filter(|b| !b.trim().is_empty()) {
        params.insert("basic_auth".into(), json!(basic_auth));
    }
    if let Some(allowed_mail) = allowed_mail.filter(|m| !m.is_empty()) {
        params.insert("allowed_mail".into(), json!(allowed_mail));
    }
    client::call("share.start", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn share_stop(site: String) -> Result<Value, String> {
    client::call("share.stop", json!({"site": site})).await.map_err(err_string)
}

#[tauri::command]
pub async fn share_list() -> Result<Value, String> {
    client::call("share.list", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn share_url(site: String) -> Result<Value, String> {
    client::call("share.url", json!({"site": site})).await.map_err(err_string)
}

#[tauri::command]
pub async fn dumps_capture(site: String, on: bool) -> Result<Value, String> {
    client::call("dumps.capture", json!({"site": site, "on": on})).await.map_err(err_string)
}

#[tauri::command]
pub async fn dumps_list(
    site: Option<String>,
    kind: Option<String>,
    search: Option<String>,
    keep: Option<bool>,
) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    if let Some(site) = site.filter(|s| !s.trim().is_empty()) {
        params.insert("site".into(), json!(site));
    }
    if let Some(kind) = kind.filter(|k| !k.trim().is_empty()) {
        params.insert("type".into(), json!(kind));
    }
    if let Some(search) = search.filter(|s| !s.trim().is_empty()) {
        params.insert("search".into(), json!(search));
    }
    if let Some(keep) = keep {
        params.insert("keep".into(), json!(keep));
    }
    client::call("dumps.list", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn dumps_clear(site: Option<String>) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    if let Some(site) = site.filter(|s| !s.trim().is_empty()) {
        params.insert("site".into(), json!(site));
    }
    client::call("dumps.clear", Value::Object(params)).await.map_err(err_string)
}

#[tauri::command]
pub async fn dumps_status() -> Result<Value, String> {
    client::call("dumps.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn share_status() -> Result<Value, String> {
    client::call("share.status", json!({})).await.map_err(err_string)
}

#[tauri::command]
pub async fn share_set_token(token: String) -> Result<Value, String> {
    // The token goes to the daemon and is never read back: the
    // reply only says whether one is stored. An empty token
    // removes the stored one.
    client::call("share.set_token", json!({ "token": token })).await.map_err(err_string)
}

/// Where the daemon binary lives.
///
/// There is no standalone `herd-daemon` binary in this repo: the
/// daemon runs as `herd daemon` (CLI binary). So look for `herd-daemon`
/// first (a future standalone binary), then `herd` on PATH, then beside
/// the running executable (the installed app ships the CLI as a Tauri
/// sidecar there), then the CLI build output of this workspace.
fn find_daemon_binary() -> Option<(PathBuf, Option<&'static str>)> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        for (name, arg) in [("herd-daemon", None), ("herd", Some("daemon"))] {
            let candidate = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            if candidate.is_file() {
                return Some((candidate, arg));
            }
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for (name, arg) in [("herd-daemon", None), ("herd", Some("daemon"))] {
            let candidate = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            if candidate.is_file() {
                return Some((candidate, arg));
            }
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.join("../../..");
    for (name, arg) in [("herd-daemon", None), ("herd", Some("daemon"))] {
        let candidate = workspace_root
            .join("target")
            .join("debug")
            .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        if candidate.is_file() {
            return Some((candidate, arg));
        }
    }
    None
}

/// Whether this app session started the daemon. Only a daemon this
/// session started is stopped on exit: a daemon the user started by
/// hand (or another app instance) keeps running.
static DAEMON_STARTED_BY_APP: AtomicBool = AtomicBool::new(false);

/// Pid of the daemon this session started, when known. The flag
/// alone cannot tell our daemon from one the user started by hand
/// after ours died, so shutdown verifies this pid still belongs to
/// a herd daemon process before sending `system.shutdown` (M-39).
static DAEMON_STARTED_PID: AtomicU64 = AtomicU64::new(0);

/// True when `pid` is still a running herd daemon process: the
/// argv names the herd binary with the `daemon` subcommand
/// (Linux `/proc`, `ps` on macOS) or the Windows image name is a
/// herd binary. A bare pid-liveness check would also match a
/// recycled pid owned by an unrelated process.
#[cfg(unix)]
fn process_is_herd_daemon(pid: u64) -> bool {
    if let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).filter(|part| !part.is_empty()).collect();
        let argv0_is_herd = args.first().is_some_and(|arg| {
            std::str::from_utf8(arg).ok().is_some_and(|text| {
                std::path::Path::new(text)
                    .file_name()
                    .is_some_and(|name| name == "herd" || name == "herd-daemon")
            })
        });
        return argv0_is_herd && args.iter().any(|arg| arg == b"daemon");
    }
    // No /proc (macOS): ask ps for the command line. A missing pid
    // exits non-zero with empty stdout, so this is false there too.
    std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
        .map(|output| {
            let text = String::from_utf8_lossy(&output.stdout);
            text.contains("herd") && text.contains("daemon")
        })
        .unwrap_or(false)
}

#[cfg(windows)]
fn process_is_herd_daemon(pid: u64) -> bool {
    // A missing pid reports "No tasks are running which match the
    // specified criteria.", which contains no "herd".
    std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).to_lowercase().contains("herd"))
        .unwrap_or(false)
}

/// Stop the daemon if this app session started it, so an installer
/// can replace herd.exe (a running executable is locked on Windows)
/// and no orphan daemon is left behind. Best effort: a daemon that
/// is already gone is not an error.
pub async fn stop_daemon_if_started() -> Result<Value, String> {
    if !DAEMON_STARTED_BY_APP.load(Ordering::Relaxed) {
        return Ok(json!({"stopped": false, "reason": "daemon was not started by this app"}));
    }
    let pid = DAEMON_STARTED_PID.load(Ordering::Relaxed);
    DAEMON_STARTED_BY_APP.store(false, Ordering::Relaxed);
    DAEMON_STARTED_PID.store(0, Ordering::Relaxed);
    if pid == 0 || !process_is_herd_daemon(pid) {
        // Ours died and the user started another daemon by hand
        // since (or the pid was never recorded): the daemon
        // answering now is not ours, so leave it alone.
        return Ok(json!({
            "stopped": false,
            "reason": "the daemon this app started is no longer running; a daemon answering now was started by hand and is left alone"
        }));
    }
    match client::call("system.shutdown", json!({})).await {
        Ok(result) => Ok(json!({"stopped": true, "result": result})),
        Err(error) => Ok(json!({"stopped": false, "reason": err_string(error)})),
    }
}

#[tauri::command]
pub async fn start_daemon() -> Result<Value, String> {
    if let Ok(status) = client::call("system.status", json!({})).await {
        // The daemon answering now was not started by this call.
        // Leave the ownership flag (and pid) alone: this session
        // may have started the daemon in an earlier call, and the
        // answering daemon cannot be told apart from a foreign
        // one here, so clearing the flag would lose our daemon
        // at exit (M-38).
        return Ok(json!({"started": false, "already_running": true, "status": status}));
    }
    let (binary, arg) = find_daemon_binary().ok_or_else(|| {
        "Herd daemon binary not found. Start the daemon manually with `herd daemon` \
         in a terminal, then press Start daemon again."
            .to_string()
    })?;
    let mut command = tokio::process::Command::new(&binary);
    if let Some(arg) = arg {
        command.arg(arg);
    }
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let child = command
        .spawn()
        .with_context(|| format!("failed to start {}", binary.display()))
        .map_err(err_string)?;
    let pid = child.id().expect("spawned daemon process has no pid");
    drop(child);
    for _ in 0..25 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        if let Ok(status) = client::call("system.status", json!({})).await {
            DAEMON_STARTED_BY_APP.store(true, Ordering::Relaxed);
            DAEMON_STARTED_PID.store(pid as u64, Ordering::Relaxed);
            return Ok(json!({"started": true, "pid": pid, "status": status}));
        }
    }
    Err(format!(
        "daemon process started (pid {pid}) but did not answer on 127.0.0.1:47831 \
         within 5 seconds. Check whether it exited, or start it manually with \
         `herd daemon`."
    ))
}

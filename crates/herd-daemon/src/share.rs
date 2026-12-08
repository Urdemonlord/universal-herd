//! Cloudflare Quick Tunnel sharing (v0.4.0, Share G7).
//!
//! The daemon provisions one cloudflared binary (pinned
//! 2026.12.0, SHA-256 pinned per platform — Cloudflare publishes
//! no checksum file for this release, so the pinned hashes below
//! ARE the verification) and runs it as the supervisor service
//! `share-<site>` per shared site. All share behaviour lives
//! here; `lib.rs` holds only thin RPC handlers (parse params,
//! take the `share` lock, call this module, shape JSON).
//!
//! Facts verified against the real binary (spike S3, re-run
//! 8 Dec 2026 while building this module):
//!
//! - `cloudflared --version` prints `cloudflared version
//!   2026.12.0 (built 2026-12-03-14:52 UTC)`.
//! - `cloudflared tunnel --url http://127.0.0.1:80
//!   --http-host-header <site>` is the documented quick-tunnel
//!   shape; `--no-tls-verify` is the flag for a self-signed
//!   origin; `--allowed-mail` (repeatable or comma-separated)
//!   exists since 2026.9.2.
//! - The quick-tunnel URL is printed in a log box:
//!   `INF |  Your quick Tunnel has been created! Visit it at (it may
//!   take some time to be reachable):  |` followed by
//!   `INF |  https://<words>.trycloudflare.com  |`
//!   (three independent sources agree: flavio-copes.com,
//!   expose.dev, relay-ai docs). The parser reads the
//!   `https://….trycloudflare.com` token, not the box.
//! - A quick tunnel has no uptime guarantee, a 200 in-flight
//!   request limit, no SSE, and a new URL every run; anyone
//!   with the URL can access the site.
//!
//! What is NOT verified in the sandbox (live-only, see
//! `docs/daemon-share.md`): a real tunnel against
//! `api.trycloudflare.com` (the sandbox egress proxy blocks it
//! with 403), the time until the URL appears, Host routing
//! against the real proxy, an HTTPS site, the `--allowed-mail`
//! PIN flow, and Vite HMR through the tunnel.

use crate::install::{
    HttpClient, MAX_EXTRACT_ENTRIES, MAX_EXTRACTED_BYTES, extract_tar_gz_with_limits,
    unique_suffix, verify_file_sha256,
};
use crate::proxy::DEFAULT_PROXY_PORT;
use crate::state::{ServiceDef, StateStore};
use crate::supervisor::Supervisor;
use crate::tls::DEFAULT_TLS_PORT;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Pinned cloudflared release (the spike S3 binary is 2026.12.0;
/// `--allowed-mail` needs 2026.9.2 or newer, so this pin clears
/// it with margin).
pub const CLOUDFLARED_VERSION: &str = "2026.12.0";
/// Oldest cloudflared that supports `--allowed-mail`
/// (design §4.1: "butuh cloudflared 2026.9.2+").
pub const ALLOWED_MAIL_MIN_VERSION: (u64, u64, u64) = (2026, 9, 2);
/// Supervisor service name prefix (the site follows, with `.`
/// replaced by `-`: service names allow only `[a-z0-9-]`).
pub const SHARE_SERVICE_PREFIX: &str = "share-";
/// How long `share.start` waits for the tunnel URL to appear in
/// the supervisor log (poll every 250 ms). A guess, not a
/// measurement: the time was never measured live (spike S3),
/// so the first live run must measure it and tune this.
pub const SHARE_URL_TIMEOUT: Duration = Duration::from_secs(60);
const SHARE_URL_POLL: Duration = Duration::from_millis(250);
/// Grace period cloudflared gets on SIGTERM before it exits: 1 s
/// fits inside the supervisor's 3 s STOP_GRACE, so `share.stop`
/// exits cleanly instead of via SIGKILL (the 30 s default would
/// never fit). `--no-autoupdate` keeps the tunnel from
/// restarting itself with an unpinned version.
const CLOUDFLARED_GRACE_PERIOD: &str = "1s";

/// Base of the pinned release download. Only `github.com` is
/// ever fetched (design §1.5: HTTPS + only hosts written in code).
const CLOUDFLARED_RELEASE_BASE: &str =
    "https://github.com/cloudflare/cloudflared/releases/download/2026.12.0";
/// Whole-download deadline (the assets are 20-56 MB).
const CLOUDFLARED_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
/// Largest asset accepted (the real assets are 20-56 MB).
const CLOUDFLARED_MAX_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;

/// The official asset filename and its pinned SHA-256 for one
/// (os, arch) pair. `os`/`arch` use Rust's `std::env::consts`
/// spellings (`linux`/`macos`/`windows`, `x86_64`/`aarch64`).
///
/// Every hash below was computed 8 Dec 2026 by downloading the
/// asset from the 2026.12.0 release and running `sha256sum` on
/// it. The linux-amd64 hash matches the spike record exactly
/// (`55a73f40…ba3ef`). Cloudflare publishes no checksum file for
/// this release (26 assets, no `*sha256*` / `*checksum*`), so
/// there is no publisher checksum to check against — these pins
/// replace it. A platform with no entry here is refused, never
/// guessed.
///
/// The asset shapes are NOT uniform (unlike Mailpit, whose
/// assets are all tarballs/zips): linux and windows are bare
/// binaries, darwin is a `.tgz` holding one top-level
/// `cloudflared` file (checked with `tar tzf` on both). There
/// is no windows-arm64 asset in this release, so the table has
/// five entries, not six.
pub fn cloudflared_asset(os: &str, arch: &str) -> Result<(&'static str, &'static str), String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok((
            "cloudflared-linux-amd64",
            "55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef",
        )),
        ("linux", "aarch64") => Ok((
            "cloudflared-linux-arm64",
            "113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373",
        )),
        ("macos", "x86_64") => Ok((
            "cloudflared-darwin-amd64.tgz",
            "09d1bf18ac1659e14d008e4111be2e312b0227173ace39f96219c8e1fa3bf5a7",
        )),
        ("macos", "aarch64") => Ok((
            "cloudflared-darwin-arm64.tgz",
            "898c3fbb9660b56c1badc03e9cb978e9c503c206dc9ce611126da681de726d60",
        )),
        ("windows", "x86_64") => Ok((
            "cloudflared-windows-amd64.exe",
            "d0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba",
        )),
        _ => Err(format!(
            "cloudflared v{CLOUDFLARED_VERSION} has no verified asset for {os}-{arch}; \
            install a cloudflared binary for this platform yourself and put it on PATH, \
            then run share.start again"
        )),
    }
}

/// Download URL for one asset filename.
pub fn cloudflared_download_url(filename: &str) -> String {
    format!("{CLOUDFLARED_RELEASE_BASE}/{filename}")
}

/// `<config>/cloudflared`: binary lives here.
pub fn cloudflared_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("cloudflared")
}

/// Binary filename: `cloudflared`, `cloudflared.exe` on Windows.
pub fn cloudflared_binary_name() -> &'static str {
    if cfg!(windows) { "cloudflared.exe" } else { "cloudflared" }
}

/// Absolute path of the daemon-managed cloudflared binary.
pub fn cloudflared_binary_path(config_dir: &Path) -> PathBuf {
    cloudflared_dir(config_dir).join(cloudflared_binary_name())
}

/// Parse `YYYY.MM.P` from `cloudflared --version` output. The
/// first line is `cloudflared version 2026.12.0 (built
/// 2026-12-03-14:52 UTC)`: the version is the first token made
/// only of digits and dots (the build date has dashes, so it
/// cannot match). Returns the version without any prefix.
pub fn parse_cloudflared_version(output: &str) -> Result<String, String> {
    let first_line = output.lines().next().unwrap_or("");
    for token in first_line.split_whitespace() {
        if !token.is_empty()
            && token.contains('.')
            && token.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return Ok(token.to_string());
        }
    }
    Err(format!("could not parse a version from `cloudflared --version` output: {output:?}"))
}

/// Split a dotted version into a `(year, month, patch)` tuple.
/// Rejects anything that is not three numeric parts.
pub fn parse_version_tuple(version: &str) -> Result<(u64, u64, u64), String> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("version {version:?} is not a dotted YYYY.MM.P triple"));
    }
    let mut out = [0u64; 3];
    for (index, part) in parts.iter().enumerate() {
        out[index] = part
            .parse::<u64>()
            .map_err(|_| format!("version {version:?} has a non-numeric part {part:?}"))?;
    }
    Ok((out[0], out[1], out[2]))
}

/// Whether `version` is at least `minimum` (tuple compare).
pub fn version_at_least(version: &str, minimum: (u64, u64, u64)) -> Result<bool, String> {
    Ok(parse_version_tuple(version)? >= minimum)
}

/// Run `cloudflared --version` and parse the version. Blocking:
/// call from `spawn_blocking`. The real binary prints to stdout;
/// stderr is tried when stdout parses to nothing, so a future
/// release that moves the line cannot silently break the check.
pub fn cloudflared_version(binary: &Path) -> Result<String, String> {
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
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    match parse_cloudflared_version(&stdout) {
        Ok(version) => Ok(version),
        Err(_) => {
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            parse_cloudflared_version(&stderr)
        }
    }
}

/// Find a `cloudflared` binary on PATH, if the operator installed
/// one (e.g. `brew install cloudflared`). Windows also tries the
/// `.exe` spelling, which `Supervisor::resolve_binary` alone
/// would miss (it joins the bare name onto each PATH entry).
pub fn detect_system_cloudflared() -> Option<PathBuf> {
    if let Some(path) = Supervisor::resolve_binary("cloudflared") {
        return Some(path);
    }
    if cfg!(windows) {
        return Supervisor::resolve_binary("cloudflared.exe");
    }
    None
}

/// A cloudflared binary the daemon can run, in preference order:
/// the daemon-managed (pinned) binary first, then a system
/// binary on PATH. The managed binary wins because it is the
/// pinned version; a system binary can be any version.
pub fn detect_cloudflared(config_dir: &Path) -> Option<PathBuf> {
    let managed = cloudflared_binary_path(config_dir);
    if managed.is_file() {
        return Some(managed);
    }
    detect_system_cloudflared()
}

/// Result of `install_cloudflared` / `ensure_cloudflared`.
#[derive(Debug, Clone)]
pub struct CloudflaredInstalled {
    pub version: String,
    /// Absolute binary path.
    pub path: PathBuf,
}

/// Install cloudflared: use the daemon-managed binary when one
/// is already in place, else a system binary when one is on
/// PATH, otherwise download the pinned asset, verify its
/// SHA-256, and move the binary into place. Blocking (network +
/// file I/O): call from `spawn_blocking`. The caller registers
/// the service definition; this function only puts the binary
/// where the definition points.
pub fn install_cloudflared(
    config_dir: &Path,
    client: &dyn HttpClient,
) -> Result<CloudflaredInstalled, String> {
    // The service definition points the supervisor workdir at
    // this dir, and `Command::current_dir` fails when it does
    // not exist — so it is created for every source, not only
    // for a download.
    let dir = cloudflared_dir(config_dir);
    fs::create_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    // A managed binary from an earlier share survives
    // `share.stop` (stop removes the service definition, not
    // the binary): reuse it instead of downloading again.
    let managed = cloudflared_binary_path(config_dir);
    if managed.is_file() {
        let version = cloudflared_version(&managed)?;
        return Ok(CloudflaredInstalled { version, path: managed });
    }
    if let Some(system) = detect_system_cloudflared() {
        let version = cloudflared_version(&system)?;
        return Ok(CloudflaredInstalled { version, path: system });
    }
    let (filename, sha) = cloudflared_asset(std::env::consts::OS, std::env::consts::ARCH)?;
    let download_path = dir.join(format!(".cloudflared-download-{}", unique_suffix()));
    let url = cloudflared_download_url(filename);
    if let Err(error) = client.fetch_file(
        &url,
        &download_path,
        CLOUDFLARED_MAX_DOWNLOAD_BYTES,
        CLOUDFLARED_DOWNLOAD_TIMEOUT,
    ) {
        let _ = fs::remove_file(&download_path);
        return Err(error);
    }
    if let Err(error) = verify_file_sha256(&download_path, sha) {
        let _ = fs::remove_file(&download_path);
        return Err(error);
    }
    // Darwin assets are `.tgz` (one top-level `cloudflared`);
    // linux and windows assets are bare binaries (no archive).
    let binary = if filename.ends_with(".tgz") {
        let extract_dir = dir.join(format!(".cloudflared-extract-{}", unique_suffix()));
        if let Err(error) = fs::create_dir_all(&extract_dir) {
            let _ = fs::remove_file(&download_path);
            return Err(format!("cannot create {}: {error}", extract_dir.display()));
        }
        if let Err(error) = extract_tar_gz_with_limits(
            &download_path,
            &extract_dir,
            MAX_EXTRACTED_BYTES,
            MAX_EXTRACT_ENTRIES,
        ) {
            let _ = fs::remove_dir_all(&extract_dir);
            let _ = fs::remove_file(&download_path);
            return Err(error);
        }
        let _ = fs::remove_file(&download_path);
        let binary = extract_dir.join(cloudflared_binary_name());
        if !binary.is_file() {
            let _ = fs::remove_dir_all(&extract_dir);
            return Err(format!(
                "cloudflared archive {filename} did not contain a {} binary; refusing to install",
                cloudflared_binary_name()
            ));
        }
        // The extracted binary must land in the managed path;
        // the temp extract dir goes away either way.
        let final_path = cloudflared_binary_path(config_dir);
        let _ = fs::remove_file(&final_path);
        if let Err(error) = fs::rename(&binary, &final_path) {
            let _ = fs::remove_dir_all(&extract_dir);
            return Err(format!(
                "cannot move {} into {}: {error}",
                binary.display(),
                final_path.display()
            ));
        }
        let _ = fs::remove_dir_all(&extract_dir);
        final_path
    } else {
        let final_path = cloudflared_binary_path(config_dir);
        let _ = fs::remove_file(&final_path);
        if let Err(error) = fs::rename(&download_path, &final_path) {
            let _ = fs::remove_file(&download_path);
            return Err(format!(
                "cannot move {} into {}: {error}",
                download_path.display(),
                final_path.display()
            ));
        }
        final_path
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("cannot make {} executable: {error}", binary.display()))?;
    }
    let version = cloudflared_version(&binary)?;
    Ok(CloudflaredInstalled { version, path: binary })
}

/// Ensure a runnable cloudflared binary for `share.start`:
/// when the site already has a service definition, its binary
/// is version-checked and reused (that is the seeded/fake path
/// in tests, and the operator-managed path in production);
/// otherwise `install_cloudflared` provisions one. Blocking:
/// call from `spawn_blocking`.
pub fn ensure_cloudflared(
    config_dir: &Path,
    existing_binary: Option<&Path>,
    client: &dyn HttpClient,
) -> Result<CloudflaredInstalled, String> {
    if let Some(binary) = existing_binary {
        let version = cloudflared_version(binary)?;
        return Ok(CloudflaredInstalled { version, path: binary.to_path_buf() });
    }
    install_cloudflared(config_dir, client)
}

/// A site name must be a domain the daemon knows (checked by
/// the handler against `known_domains_in`); this is only the
/// shape check, run before that lookup: lowercase letters,
/// digits, dots and dashes, no leading/trailing `-`/`.`, no
/// `..`, at least one dot (domains always carry a suffix).
pub fn validate_share_site(site: &str) -> Result<(), String> {
    if site.is_empty() {
        return Err("params.site must not be empty".to_string());
    }
    if site.len() > 253 {
        return Err(format!("params.site {site:?} is longer than 253 characters"));
    }
    if !site.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-'))
    {
        return Err(format!(
            "params.site {site:?} must use only lowercase letters, digits, '.' and '-'"
        ));
    }
    if site.starts_with(['-', '.']) || site.ends_with(['-', '.']) {
        return Err(format!("params.site {site:?} must not start or end with '-' or '.'"));
    }
    if site.contains("..") {
        return Err(format!("params.site {site:?} must not contain '..'"));
    }
    if !site.contains('.') {
        return Err(format!(
            "params.site {site:?} must be a domain (with a suffix, e.g. \"myapp.test\")"
        ));
    }
    Ok(())
}

/// One `--allowed-mail` entry: an email address (`user@domain`)
/// or a wildcard domain (`*@example.com`, the cloudflared docs
/// example). No whitespace, no control characters, and the `@`
/// (or `*.` prefix) must be present — anything else is refused
/// before it reaches cloudflared, which would fail the tunnel
/// with a cryptic error instead.
pub fn validate_allowed_mail(entry: &str) -> Result<(), String> {
    if entry.is_empty() {
        return Err("params.allowed_mail entries must not be empty".to_string());
    }
    if entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("params.allowed_mail entry {entry:?} must not contain whitespace"));
    }
    let wildcard = entry.strip_prefix("*.").is_some_and(|rest| !rest.is_empty());
    let email = match entry.split_once('@') {
        Some((local, domain)) => !local.is_empty() && !domain.is_empty() && !domain.contains('@'),
        None => false,
    };
    if !wildcard && !email {
        return Err(format!(
            "params.allowed_mail entry {entry:?} must be an email address (user@domain) \
            or a wildcard domain (*.example.com)"
        ));
    }
    Ok(())
}

/// Supervisor service name for one site. Dots are not allowed
/// in service names (`validate_service_name` allows only
/// `[a-z0-9-]`), so they become dashes.
pub fn share_service_name(site: &str) -> String {
    format!("{SHARE_SERVICE_PREFIX}{}", site.replace('.', "-"))
}

/// The `--http-host-header` value of a service definition, if
/// the definition carries one. The collision check in
/// `share.start` uses it: two domains that map to the same
/// service name (`foo.bar.test` vs `foo-bar.test`) must not
/// silently share one tunnel.
pub fn service_def_host_header(def: &ServiceDef) -> Option<String> {
    let mut args = def.args.iter();
    while let Some(arg) = args.next() {
        if arg == "--http-host-header" {
            return args.next().cloned();
        }
    }
    None
}

/// Everything the tunnel argv needs, already validated by the
/// handler: the site, whether it is HTTPS-secured, and the
/// `--allowed-mail` entries (empty means no access control).
#[derive(Debug, Clone)]
pub struct ShareTarget {
    pub site: String,
    pub secured: bool,
    pub allowed_mail: Vec<String>,
}

/// The exact cloudflared command line (design §4.1): the local
/// proxy as the origin (`127.0.0.1:80`, or `https://127.0.0.1:443`
/// with `--no-tls-verify` for a secured site, whose CA is
/// Herd's self-signed local CA), the site as the Host header so
/// the proxy routes to the right site, `--grace-period 1s` so a
/// stop exits cleanly inside the supervisor's 3 s grace, and
/// `--no-autoupdate` so the tunnel never restarts itself with
/// an unpinned version.
pub fn cloudflared_args(target: &ShareTarget) -> Vec<String> {
    let mut args = vec![
        "tunnel".to_string(),
        "--url".to_string(),
        if target.secured {
            format!("https://127.0.0.1:{DEFAULT_TLS_PORT}")
        } else {
            format!("http://127.0.0.1:{DEFAULT_PROXY_PORT}")
        },
        "--http-host-header".to_string(),
        target.site.clone(),
    ];
    if target.secured {
        args.push("--no-tls-verify".to_string());
    }
    for mail in &target.allowed_mail {
        args.push("--allowed-mail".to_string());
        args.push(mail.clone());
    }
    args.push("--grace-period".to_string());
    args.push(CLOUDFLARED_GRACE_PERIOD.to_string());
    args.push("--no-autoupdate".to_string());
    args
}

/// Service definition for one site's tunnel, stored in the
/// `services` table under `share-<site>`. `port: None`: a tunnel
/// opens no local port, so `healthy()` means "the process is
/// alive". `kind: "share"`.
pub fn cloudflared_service_def(
    binary: &Path,
    config_dir: &Path,
    target: &ShareTarget,
) -> ServiceDef {
    ServiceDef {
        name: share_service_name(&target.site),
        command: binary.to_string_lossy().into_owned(),
        args: cloudflared_args(target),
        port: None,
        workdir: Some(cloudflared_dir(config_dir).to_string_lossy().into_owned()),
        kind: Some("share".to_string()),
    }
}

/// One live share, held in daemon memory only (Q10): a restart
/// empties it, and no share state is ever written to `state.db`.
#[derive(Debug, Clone, Serialize)]
pub struct ShareRecord {
    pub site: String,
    pub provider: String,
    pub url: String,
    /// Unix seconds when the share started.
    pub started_at: u64,
}

impl ShareRecord {
    pub fn new(site: &str, url: &str) -> Self {
        Self {
            site: site.to_string(),
            provider: "cloudflared".to_string(),
            url: url.to_string(),
            started_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0),
        }
    }
}

/// The provider interface (design §4.2): a provider names
/// itself, answers what it supports, and builds its tunnel
/// argv. Lifecycle (spawn, readiness, stop, logs) stays with
/// the supervisor + handler, so the Expose follow-up only
/// fills in its own capabilities + argv without touching the
/// RPC methods.
pub trait ShareProvider {
    fn name(&self) -> &'static str;
    fn supports_subdomain(&self) -> bool;
    fn supports_basic_auth(&self) -> bool;
    fn supports_vite(&self) -> bool;
    fn supports_allowed_mail(&self) -> bool;
    fn tunnel_args(&self, target: &ShareTarget) -> Vec<String>;
}

/// The Cloudflare Quick Tunnel driver: no subdomain, no basic
/// auth, no Vite HMR handling (design §4.1 documents all three
/// as gaps the Expose follow-up closes); `--allowed-mail` is
/// supported (needs cloudflared 2026.9.2+, the pin is
/// 2026.12.0).
pub struct CloudflaredProvider;

impl ShareProvider for CloudflaredProvider {
    fn name(&self) -> &'static str {
        "cloudflared"
    }

    fn supports_subdomain(&self) -> bool {
        false
    }

    fn supports_basic_auth(&self) -> bool {
        false
    }

    fn supports_vite(&self) -> bool {
        false
    }

    fn supports_allowed_mail(&self) -> bool {
        true
    }

    fn tunnel_args(&self, target: &ShareTarget) -> Vec<String> {
        cloudflared_args(target)
    }
}

/// Parse the public URL out of supervisor log text. The
/// quick-tunnel box prints the URL as one
/// `https://<words>.trycloudflare.com` token on its own line
/// (verified from three independent sources, see the module
/// docs); the scan takes the LAST token whose host is exactly
/// `<labels>.trycloudflare.com`. The log is append-only and
/// can hold several runs (a tunnel restarted outside `share`
/// reprints its box into the same file), so only the newest
/// URL belongs to the live tunnel. Other log lines (the
/// "Requesting new quick Tunnel" notice, the "Registered tunnel
/// connection" lines, the disclaimer) contain no such token, so
/// they cannot false-positive. A token with a path or query is
/// taken whole; a host like `example.trycloudflare.com.evil.com`
/// is refused (the suffix must be at the end of the host).
pub fn parse_tunnel_url(log_text: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in log_text.lines() {
        for (index, _) in line.match_indices("https://") {
            let rest = &line[index..];
            let token: String =
                rest.chars().take_while(|c| !c.is_whitespace() && *c != '|').collect();
            let host = token.strip_prefix("https://").unwrap_or("").split('/').next().unwrap_or("");
            let Some(labels) = host.strip_suffix(".trycloudflare.com") else { continue };
            if !labels.is_empty()
                && labels.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                found = Some(token);
            }
        }
    }
    found
}

/// Wait for the tunnel URL to appear in the service log (poll
/// every 250 ms, up to `SHARE_URL_TIMEOUT`). Returns the URL, or
/// an error naming the log when the process exits first or the
/// wait times out. The supervisor is locked once per poll, not
/// across the whole wait: a slow tunnel start must not block
/// every other supervisor operation (the old signature took
/// `&mut Supervisor`, so its caller held the lock for up to
/// 60 s). The caller stops the service on error.
pub async fn wait_for_tunnel_url(
    supervisor: &tokio::sync::Mutex<Supervisor>,
    name: &str,
) -> Result<String, String> {
    let deadline = tokio::time::Instant::now() + SHARE_URL_TIMEOUT;
    loop {
        let (url, running, log_path) = {
            let mut supervisor = supervisor.lock().await;
            let url = supervisor
                .logs(name, 50)
                .ok()
                .and_then(|lines| parse_tunnel_url(&lines.join("\n")));
            let running = supervisor.is_running(name);
            (url, running, supervisor.log_path(name))
        };
        if let Some(url) = url {
            return Ok(url);
        }
        if !running {
            return Err(format!(
                "cloudflared exited before publishing a tunnel URL; check {}",
                log_path.display()
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "cloudflared did not publish a tunnel URL within {} s; check {}",
                SHARE_URL_TIMEOUT.as_secs(),
                log_path.display()
            ));
        }
        tokio::time::sleep(SHARE_URL_POLL).await;
    }
}

/// Drop stale `share-*` service definitions at daemon startup:
/// a tunnel is runtime-only (Q10), so a definition without a
/// live process is a leftover from a previous session, and
/// `services.start` on it would resurrect a tunnel whose URL
/// died with the old daemon. Best-effort, mirroring
/// `reconcile_pending_installs`: a failed write leaves the
/// definitions for the next startup and never fails the boot.
pub fn reconcile_stale_share_defs(store: &mut StateStore) {
    // Only definitions the share flow created (kind "share"):
    // `services.create` accepts any name, so a user service
    // that merely starts with `share-` must survive the boot.
    let _ = store.apply(|s| {
        s.state.services.retain(|def| {
            !(def.name.starts_with(SHARE_SERVICE_PREFIX) && def.kind.as_deref() == Some("share"))
        });
        Ok(())
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::sha256_hex;

    #[test]
    fn asset_table_covers_every_supported_platform() {
        // (os, arch, asset filename); the linux-amd64 hash is the
        // spike-recorded one, the rest were hashed 8 Dec 2026.
        for (os, arch, filename) in [
            ("linux", "x86_64", "cloudflared-linux-amd64"),
            ("linux", "aarch64", "cloudflared-linux-arm64"),
            ("macos", "x86_64", "cloudflared-darwin-amd64.tgz"),
            ("macos", "aarch64", "cloudflared-darwin-arm64.tgz"),
            ("windows", "x86_64", "cloudflared-windows-amd64.exe"),
        ] {
            let (asset, sha) = cloudflared_asset(os, arch).unwrap();
            assert_eq!(asset, filename, "{os}-{arch}");
            assert_eq!(sha.len(), 64, "{os}-{arch} hash is not SHA-256 hex");
            assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()), "{os}-{arch} hash");
            assert!(
                cloudflared_download_url(asset)
                    .starts_with("https://github.com/cloudflare/cloudflared/")
            );
            assert!(cloudflared_download_url(asset).contains(CLOUDFLARED_VERSION));
        }
        assert_eq!(
            cloudflared_asset("linux", "x86_64").unwrap().1,
            "55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef",
            "linux-amd64 hash must match the spike record"
        );
    }

    #[test]
    fn asset_table_refuses_unverified_platforms() {
        // No windows-arm64 asset exists in the 2026.12.0 release;
        // the rest are platforms cloudflared never shipped.
        for (os, arch) in [
            ("windows", "aarch64"),
            ("linux", "riscv64"),
            ("linux", "x86"),
            ("freebsd", "x86_64"),
            ("macos", "x86"),
            ("windows", "arm"),
        ] {
            let error = cloudflared_asset(os, arch).unwrap_err();
            assert!(error.contains("no verified asset"), "{os}-{arch}: {error}");
        }
    }

    #[test]
    fn sha256_verification_accepts_the_pinned_hash_and_rejects_a_wrong_one() {
        let dir = std::env::temp_dir().join(format!("herd-share-sha-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("file.bin");
        fs::write(&path, b"abc").unwrap();
        // "abc" hashes to the well-known test vector; the
        // assertion pins `verify_file_sha256` to it, not to a
        // hash this test computed itself.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        verify_file_sha256(
            &path,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .unwrap();
        let error = verify_file_sha256(
            &path,
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap_err();
        assert!(error.contains("SHA-256 mismatch"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_def_uses_the_proxy_target_and_share_kind() {
        let config = PathBuf::from("/tmp/herd-test-config");
        let binary = PathBuf::from("/tmp/herd-test-config/cloudflared/cloudflared");
        let target =
            ShareTarget { site: "myapp.test".to_string(), secured: false, allowed_mail: vec![] };
        let def = cloudflared_service_def(&binary, &config, &target);
        let workdir = config.join("cloudflared").to_string_lossy().into_owned();
        assert_eq!(def.name, "share-myapp-test");
        assert_eq!(def.command, "/tmp/herd-test-config/cloudflared/cloudflared");
        assert_eq!(
            def.args,
            vec![
                "tunnel".to_string(),
                "--url".to_string(),
                "http://127.0.0.1:80".to_string(),
                "--http-host-header".to_string(),
                "myapp.test".to_string(),
                "--grace-period".to_string(),
                "1s".to_string(),
                "--no-autoupdate".to_string(),
            ]
        );
        assert_eq!(def.port, None);
        assert_eq!(def.workdir.as_deref(), Some(workdir.as_str()));
        assert_eq!(def.kind.as_deref(), Some("share"));

        // Secured site: HTTPS origin + --no-tls-verify.
        let target = ShareTarget {
            site: "secure.test".to_string(),
            secured: true,
            allowed_mail: vec!["arya@example.test".to_string(), "*@example.com".to_string()],
        };
        let def = cloudflared_service_def(&binary, &config, &target);
        assert_eq!(def.name, "share-secure-test");
        assert_eq!(
            def.args,
            vec![
                "tunnel".to_string(),
                "--url".to_string(),
                "https://127.0.0.1:443".to_string(),
                "--http-host-header".to_string(),
                "secure.test".to_string(),
                "--no-tls-verify".to_string(),
                "--allowed-mail".to_string(),
                "arya@example.test".to_string(),
                "--allowed-mail".to_string(),
                "*@example.com".to_string(),
                "--grace-period".to_string(),
                "1s".to_string(),
                "--no-autoupdate".to_string(),
            ]
        );
        // The collision check reads the Host header back.
        assert_eq!(service_def_host_header(&def).as_deref(), Some("secure.test"));
    }

    #[test]
    fn version_parses_the_real_output_and_ignores_the_build_date() {
        // Byte-for-byte shape of the real `cloudflared --version`
        // output recorded 8 Dec 2026 (binary from the spike):
        // the build date has dashes, so it must never be
        // mistaken for the version.
        let output = "cloudflared version 2026.12.0 (built 2026-12-03-14:52 UTC)\n";
        assert_eq!(parse_cloudflared_version(output).unwrap(), "2026.12.0");
        assert_eq!(
            parse_cloudflared_version("cloudflared version 2026.9.2\n").unwrap(),
            "2026.9.2"
        );
        assert!(parse_cloudflared_version("cloudflared version\n").is_err());
        assert!(parse_cloudflared_version("").is_err());
        assert!(parse_cloudflared_version("something else entirely").is_err());
    }

    #[test]
    fn version_tuple_comparison_gates_allowed_mail() {
        assert_eq!(parse_version_tuple("2026.12.0").unwrap(), (2026, 12, 0));
        assert_eq!(parse_version_tuple("2026.9.2").unwrap(), (2026, 9, 2));
        assert!(parse_version_tuple("2026.12").is_err());
        assert!(parse_version_tuple("2026.12.x").is_err());
        assert!(parse_version_tuple("2026.12.0.1").is_err());
        assert!(version_at_least("2026.12.0", ALLOWED_MAIL_MIN_VERSION).unwrap());
        assert!(version_at_least("2026.9.2", ALLOWED_MAIL_MIN_VERSION).unwrap());
        assert!(!version_at_least("2026.9.1", ALLOWED_MAIL_MIN_VERSION).unwrap());
        assert!(!version_at_least("2025.12.0", ALLOWED_MAIL_MIN_VERSION).unwrap());
        // A valid but ancient triple is below the minimum, not an
        // error; an unparseable version is the error case.
        assert!(!version_at_least("1.0.0", ALLOWED_MAIL_MIN_VERSION).unwrap());
        assert!(version_at_least("not-a-version", ALLOWED_MAIL_MIN_VERSION).is_err());
    }

    #[test]
    fn tunnel_url_parses_the_real_log_box_from_each_source() {
        // flavio-copes.com (cloudflared 2026.9.1, Mac): the box
        // lines verbatim, including the `INF |` prefix.
        let flavio = "2026-12-04T10:00:00Z INF Requesting new quick Tunnel on trycloudflare.com...\n\
            2026-12-04T10:00:01Z INF +--------------------------------------------------------------------------------------------+\n\
            2026-12-04T10:00:01Z INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |\n\
            2026-12-04T10:00:01Z INF |  https://kingston-inside-best-graphic.trycloudflare.com  |\n\
            2026-12-04T10:00:01Z INF +--------------------------------------------------------------------------------------------+\n";
        assert_eq!(
            parse_tunnel_url(flavio).as_deref(),
            Some("https://kingston-inside-best-graphic.trycloudflare.com")
        );
        // expose.dev blog shape (no timestamp prefix).
        let expose = "INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |\n\
            INF |  https://quiet-marble-otter.trycloudflare.com  |\n";
        assert_eq!(
            parse_tunnel_url(expose).as_deref(),
            Some("https://quiet-marble-otter.trycloudflare.com")
        );
        // No URL anywhere: nothing to parse.
        assert_eq!(
            parse_tunnel_url("INF Requesting new quick Tunnel on trycloudflare.com...\n"),
            None
        );
        assert_eq!(parse_tunnel_url(""), None);
        // The LAST URL wins: the log is append-only, so a
        // restarted tunnel's box lands after the previous run's
        // box, and only the newest URL belongs to the live
        // tunnel (the recovery path reads a log that can hold
        // several runs; the wait path reads a log cleared
        // before spawn, so it holds one URL either way).
        let two = "INF |  https://first-words.trycloudflare.com  |\n\
            INF |  https://second-words.trycloudflare.com  |\n";
        assert_eq!(
            parse_tunnel_url(two).as_deref(),
            Some("https://second-words.trycloudflare.com")
        );
        // A lookalike host with a longer suffix is refused.
        assert_eq!(
            parse_tunnel_url("INF |  https://example.trycloudflare.com.evil.com  |\n"),
            None
        );
        // An empty label before the suffix is refused.
        assert_eq!(parse_tunnel_url("INF |  https://.trycloudflare.com  |\n"), None);
        // A URL with a path is taken whole.
        assert_eq!(
            parse_tunnel_url("INF |  https://some-words.trycloudflare.com/foo  |\n").as_deref(),
            Some("https://some-words.trycloudflare.com/foo")
        );
    }

    #[test]
    fn site_validation_rejects_shapes_that_cannot_be_domains() {
        validate_share_site("myapp.test").unwrap();
        validate_share_site("a.b.c.test").unwrap();
        validate_share_site("my-app.test").unwrap();
        for bad in [
            "",
            "MYAPP.test",
            "myapp",
            "myapp.",
            ".myapp.test",
            "-myapp.test",
            "myapp.test-",
            "myapp..test",
            "my app.test",
            "myapp/test",
            "myapp_test.test",
        ] {
            assert!(validate_share_site(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn allowed_mail_validation_rejects_non_addresses() {
        validate_allowed_mail("arya@example.test").unwrap();
        validate_allowed_mail("*@example.com").unwrap();
        validate_allowed_mail("*.example.com").unwrap();
        for bad in ["", "plain-word", "user@", "@example.com", "user@exa mple.com", "*@", "*."] {
            assert!(validate_allowed_mail(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn service_name_maps_dots_to_dashes() {
        assert_eq!(share_service_name("myapp.test"), "share-myapp-test");
        assert_eq!(share_service_name("a.b.c.test"), "share-a-b-c-test");
        assert_eq!(
            share_service_name("my-app.test"),
            "share-my-app-test",
            "a dash in the domain stays a dash"
        );
    }

    #[test]
    fn reconcile_drops_only_share_defs_at_boot() {
        use crate::state::StateStore;
        let dir =
            std::env::temp_dir().join(format!("herd-share-reconcile-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let mut store = StateStore::load(&dir).unwrap();
        store
            .apply(|s| {
                s.add_service(ServiceDef {
                    name: "share-myapp-test".to_string(),
                    command: "/bin/true".to_string(),
                    args: vec![],
                    port: None,
                    workdir: None,
                    kind: Some("share".to_string()),
                })?;
                s.add_service(ServiceDef {
                    name: "mailpit".to_string(),
                    command: "/bin/true".to_string(),
                    args: vec![],
                    port: Some(8025),
                    workdir: None,
                    kind: Some("mail".to_string()),
                })?;
                // A user service that merely starts with
                // `share-` (no share kind) is not ours.
                s.add_service(ServiceDef {
                    name: "share-notes".to_string(),
                    command: "/bin/true".to_string(),
                    args: vec![],
                    port: None,
                    workdir: None,
                    kind: None,
                })?;
                Ok(())
            })
            .unwrap();
        reconcile_stale_share_defs(&mut store);
        assert!(store.service("share-myapp-test").is_none(), "stale share def must go");
        assert!(store.service("mailpit").is_some(), "other services must stay");
        assert!(store.service("share-notes").is_some(), "a user service named share-* must stay");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn provider_capabilities_match_the_design() {
        let provider = CloudflaredProvider;
        assert_eq!(provider.name(), "cloudflared");
        assert!(!provider.supports_subdomain());
        assert!(!provider.supports_basic_auth());
        assert!(!provider.supports_vite());
        assert!(provider.supports_allowed_mail());
        let target =
            ShareTarget { site: "myapp.test".to_string(), secured: false, allowed_mail: vec![] };
        assert_eq!(provider.tunnel_args(&target), cloudflared_args(&target));
    }
}

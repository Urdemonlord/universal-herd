//! Mailpit SMTP sink (v0.4.0, Mail G6).
//!
//! The daemon provisions one Mailpit binary (pinned v1.33.1,
//! SHA-256 pinned per platform — Mailpit publishes no checksum
//! file for this release, so the pinned hashes below ARE the
//! verification) and runs it as the supervisor service `mailpit`.
//! All Mailpit behaviour lives here; `lib.rs` holds only thin
//! RPC handlers (parse params, take the `mail` lock, call this
//! module, shape JSON).
//!
//! Facts verified against the real binary (spike S2/S4, re-run
//! 7 Dec 2026 while building this module):
//!
//! - `mailpit version` prints `mailpit v1.33.1 compiled with
//!   go1.27.3 on linux/amd64`, plus an "Update available: v1.34.1"
//!   notice on later lines; the parser reads the first line only.
//! - `--max 500` is the retention flag (`--max-messages` does not
//!   exist); `--smtp-auth-accept-any` needs
//!   `--smtp-auth-allow-insecure` for plaintext auth.
//! - `GET /api/v1/messages` returns `total` (inbox total),
//!   `messages_count` (matching total), `count` (page size) and
//!   `messages`; `GET /api/v1/search` returns the same shape with
//!   `total` still the inbox total and `messages_count` the
//!   matching total, so `mail.list` reports `messages_count`.
//! - `GET /api/v1/message/{id}` returns the full message object;
//!   a missing id is HTTP 404 with the plain-text body
//!   `404 page not found`.
//! - There is NO per-message DELETE endpoint in v1.33.1:
//!   `DELETE /api/v1/message/{id}` is HTTP 405. A single message
//!   is deleted with `DELETE /api/v1/messages` and a JSON body
//!   `{"IDs": ["<id>"]}` (verified live: only that message goes
//!   away). An unknown id in `IDs` is a silent no-op (HTTP 200),
//!   so `mail.delete` GETs the message first and reports -32602
//!   when it does not exist.
//! - `DELETE /api/v1/messages` with no body deletes everything
//!   and answers the plain-text body `ok` (HTTP 200) — no count.
//!   `mail.delete_all` therefore counts from `mail.status`
//!   before deleting.
//! - The SMTP username lands in `mailbox.Metadata` JSON and as a
//!   tag (with `--tags-username`); per-app filtering is a search
//!   for `tag:<username>`. One inbox still applies (Q2).

use crate::install::{
    HttpClient, MAX_EXTRACT_ENTRIES, MAX_EXTRACTED_BYTES, extract_tar_gz_with_limits,
    extract_zip_with_limits, unique_suffix, verify_file_sha256,
};
use crate::state::ServiceDef;
use crate::supervisor::Supervisor;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request as HyperRequest, StatusCode};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Pinned Mailpit release (v1.34.1 exists; the pin stays
/// v1.33.1 per the v0.4.0 design).
pub const MAILPIT_VERSION: &str = "1.33.1";
/// SMTP port, following Herd (Q3), not Mailpit's 1025 default.
pub const MAILPIT_SMTP_PORT: u16 = 2525;
/// Web UI + REST API port.
pub const MAILPIT_UI_PORT: u16 = 8025;
/// Supervisor service name for Mailpit.
pub const MAILPIT_SERVICE_NAME: &str = "mailpit";
/// Retention: the most recent N messages (Mailpit default).
pub const MAILPIT_MAX_MESSAGES: u16 = 500;
/// Loopback base URL for the Mailpit REST API.
pub const MAILPIT_BASE_URL: &str = "http://127.0.0.1:8025";

/// Base of the pinned release download. Only `github.com` is
/// ever fetched (design §1.5: HTTPS + only hosts written in code).
const MAILPIT_RELEASE_BASE: &str = "https://github.com/axllent/mailpit/releases/download/v1.33.1";
/// Whole-download deadline (the ~11 MB tarball over a slow link).
const MAILPIT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
/// Largest archive accepted (the real assets are ~10-11 MB).
const MAILPIT_MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;
/// Per-call deadline for Mailpit REST API calls.
const MAILPIT_API_TIMEOUT: Duration = Duration::from_secs(10);
/// Readiness bound for `mail.start` (poll every 100 ms).
const MAILPIT_READY_TIMEOUT: Duration = Duration::from_secs(10);
const MAILPIT_READY_POLL: Duration = Duration::from_millis(100);

/// The official asset filename and its pinned SHA-256 for one
/// (os, arch) pair. `os`/`arch` use Rust's `std::env::consts`
/// spellings (`linux`/`macos`/`windows`, `x86_64`/`aarch64`);
/// the asset names use Go spellings (`linux-amd64`,
/// `darwin-arm64`, `windows-amd64.zip`).
///
/// Every hash below was computed 7 Dec 2026 by downloading the
/// asset from the v1.33.1 release and running `sha256sum` on it.
/// The linux-amd64 hash matches the spike record exactly
/// (`84d7fe37…ab51716`). Mailpit publishes no checksum file for
/// this release (8 assets, tarballs/zips only), so there is no
/// publisher checksum to check against — these pins replace it.
/// A platform with no entry here is refused, never guessed.
pub fn mailpit_asset(os: &str, arch: &str) -> Result<(&'static str, &'static str), String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok((
            "mailpit-linux-amd64.tar.gz",
            "84d7fe375ebef25df26758984dc0d5d5e17d8c0734cb2e77be7873b14ab51716",
        )),
        ("linux", "aarch64") => Ok((
            "mailpit-linux-arm64.tar.gz",
            "3c5f076cb676d6980e47da030861c6d60f1f5614103dea93cccbcdfc43198e12",
        )),
        ("macos", "x86_64") => Ok((
            "mailpit-darwin-amd64.tar.gz",
            "d8ca2a9da16c977189f2514a7fc28f8a47fe050bd2b0296a13c815288b5fe39f",
        )),
        ("macos", "aarch64") => Ok((
            "mailpit-darwin-arm64.tar.gz",
            "15703838762355d42befeb1c942f3a5cc53bcf1fa3ba6abc216a05dd254a8ac2",
        )),
        ("windows", "x86_64") => Ok((
            "mailpit-windows-amd64.zip",
            "0bcf8f1e7c21005b30c206064ff2f37dac602ef66774e558379d326f5673d652",
        )),
        ("windows", "aarch64") => Ok((
            "mailpit-windows-arm64.zip",
            "3f0bedc92aa55003588446920532eb9368547a8d151ea6a6d93a24490c00b45e",
        )),
        _ => Err(format!(
            "mailpit v{MAILPIT_VERSION} has no verified asset for {os}-{arch}; \
            install a Mailpit binary for this platform yourself and put it on PATH, \
            then run mail.install again"
        )),
    }
}

/// Download URL for one asset filename.
pub fn mailpit_download_url(filename: &str) -> String {
    format!("{MAILPIT_RELEASE_BASE}/{filename}")
}

/// `<config>/mailpit`: binary, SQLite database, and data live here.
pub fn mailpit_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("mailpit")
}

/// Binary filename: `mailpit`, `mailpit.exe` on Windows.
pub fn mailpit_binary_name() -> &'static str {
    if cfg!(windows) { "mailpit.exe" } else { "mailpit" }
}

/// Absolute path of the daemon-managed Mailpit binary.
pub fn mailpit_binary_path(config_dir: &Path) -> PathBuf {
    mailpit_dir(config_dir).join(mailpit_binary_name())
}

/// The exact Mailpit command line. Fixed ports are the contract
/// (design §6.1 + coordinator decision): dynamic allocation
/// would make `mail.config` lie about the `.env` values.
pub fn mailpit_args(config_dir: &Path) -> Vec<String> {
    let dir = mailpit_dir(config_dir);
    vec![
        "--smtp".to_string(),
        format!("127.0.0.1:{MAILPIT_SMTP_PORT}"),
        "--listen".to_string(),
        format!("127.0.0.1:{MAILPIT_UI_PORT}"),
        "--database".to_string(),
        dir.join("mailpit.db").to_string_lossy().into_owned(),
        "--max".to_string(),
        MAILPIT_MAX_MESSAGES.to_string(),
        "--smtp-auth-accept-any".to_string(),
        "--smtp-auth-allow-insecure".to_string(),
        "--tags-username".to_string(),
    ]
}

/// Service definition for Mailpit, stored in the `services`
/// table under the name `mailpit`. `binary` is the absolute
/// binary path (downloaded path, or the system path when the
/// source is `system`).
pub fn mailpit_service_def(binary: &Path, config_dir: &Path) -> ServiceDef {
    ServiceDef {
        name: MAILPIT_SERVICE_NAME.to_string(),
        command: binary.to_string_lossy().into_owned(),
        args: mailpit_args(config_dir),
        port: Some(MAILPIT_UI_PORT),
        workdir: Some(mailpit_dir(config_dir).to_string_lossy().into_owned()),
        kind: Some("mail".to_string()),
        env: Vec::new(),
    }
}

/// Parse `... vX.Y.Z ...` from `mailpit version` output.
/// Only the first line is read: later lines carry an "Update
/// available" notice (for a NEWER version, which must never be
/// mistaken for the installed one). The first line starts with
/// the invoked path (`/path/to/mailpit v1.33.1 compiled with
/// go1.27.3 ...`), so the version is the first `v<digits>`
/// token on that line, not a fixed prefix. Returns the version
/// without the `v`.
pub fn parse_mailpit_version(output: &str) -> Result<String, String> {
    let first_line = output.lines().next().unwrap_or("");
    for token in first_line.split_whitespace() {
        if let Some(version) = token.strip_prefix('v')
            && !version.is_empty()
            && version.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return Ok(version.to_string());
        }
    }
    Err(format!("could not parse a version from `mailpit version` output: {output:?}"))
}

/// Run `mailpit version` and parse the version. Blocking: call
/// from `spawn_blocking`.
pub fn mailpit_version(binary: &Path) -> Result<String, String> {
    let output = Command::new(binary)
        .arg("version")
        .output()
        .map_err(|error| format!("cannot run {} version: {error}", binary.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} version exited with {}: {}",
            binary.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    parse_mailpit_version(&String::from_utf8_lossy(&output.stdout))
}

/// Find a `mailpit` binary on PATH, if the operator installed
/// one (e.g. `brew install mailpit`). Windows also tries the
/// `.exe` spelling, which `Supervisor::resolve_binary` alone
/// would miss (it joins the bare name onto each PATH entry).
pub fn detect_system_mailpit() -> Option<PathBuf> {
    if let Some(path) = Supervisor::resolve_binary("mailpit") {
        return Some(path);
    }
    if cfg!(windows) {
        return Supervisor::resolve_binary("mailpit.exe");
    }
    None
}

/// Result of `install_mailpit`.
#[derive(Debug, Clone)]
pub struct MailpitInstalled {
    pub version: String,
    /// `"system"` (from PATH) or `"downloaded"`.
    pub source: &'static str,
    /// Absolute binary path.
    pub path: PathBuf,
}

/// Install Mailpit: use a system binary when one is on PATH,
/// otherwise download the pinned asset, verify its SHA-256,
/// extract it, and move the binary into place atomically.
/// Blocking (network + file I/O): call from `spawn_blocking`.
/// The caller registers the service definition; this function
/// only puts the binary where the definition points.
pub fn install_mailpit(
    config_dir: &Path,
    client: &dyn HttpClient,
) -> Result<MailpitInstalled, String> {
    // The service definition points the supervisor workdir at
    // this dir, and `Command::current_dir` fails when it does
    // not exist — so it is created for both sources, not only
    // for a download (a system binary never took the download
    // branch, so without this its `mail.start` could never
    // spawn).
    let dir = mailpit_dir(config_dir);
    fs::create_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    if let Some(system) = detect_system_mailpit() {
        let version = mailpit_version(&system)?;
        return Ok(MailpitInstalled { version, source: "system", path: system });
    }
    let (filename, sha) = mailpit_asset(std::env::consts::OS, std::env::consts::ARCH)?;
    let archive_path = dir.join(format!(".mailpit-download-{}", unique_suffix()));
    let url = mailpit_download_url(filename);
    if let Err(error) =
        client.fetch_file(&url, &archive_path, MAILPIT_MAX_DOWNLOAD_BYTES, MAILPIT_DOWNLOAD_TIMEOUT)
    {
        let _ = fs::remove_file(&archive_path);
        return Err(error);
    }
    if let Err(error) = verify_file_sha256(&archive_path, sha) {
        let _ = fs::remove_file(&archive_path);
        return Err(error);
    }
    let extract_dir = dir.join(format!(".mailpit-extract-{}", unique_suffix()));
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
    let binary = extract_dir.join(mailpit_binary_name());
    if !binary.is_file() {
        let _ = fs::remove_dir_all(&extract_dir);
        return Err(format!(
            "mailpit archive {filename} did not contain a {} binary; refusing to install",
            mailpit_binary_name()
        ));
    }
    let final_path = mailpit_binary_path(config_dir);
    // A stale binary from a failed earlier install is replaced,
    // not left to shadow the fresh download.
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&final_path, fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("cannot make {} executable: {error}", final_path.display()))?;
    }
    let version = mailpit_version(&final_path)?;
    Ok(MailpitInstalled { version, source: "downloaded", path: final_path })
}

/// Read `APP_NAME` from `.env` text: the first `APP_NAME=...`
/// entry wins; `#` comments and blank lines are skipped; an
/// `export` prefix (any whitespace after it, mirroring
/// `env::parse_entry`) and single/double quotes are honoured; a
/// trailing comment after a quoted value is ignored. An empty
/// or missing value is `None` (the caller reports it).
pub fn env_app_name(env_text: &str) -> Option<String> {
    for raw_line in env_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
            _ => line,
        };
        let Some((key, value)) = line.split_once('=') else { continue };
        if key.trim() != "APP_NAME" {
            continue;
        }
        let value = value.trim();
        let unquoted = if value.len() >= 2 && (value.starts_with('"') || value.starts_with('\'')) {
            // Quoted: the content up to the closing quote;
            // anything after it (a trailing comment) is not
            // part of the value. Unterminated means this entry
            // is unusable, so keep looking for a later one.
            let quote = value.as_bytes()[0] as char;
            let Some(end) = value[1..].find(quote) else { continue };
            &value[1..1 + end]
        } else {
            value.split('#').next().unwrap_or("").trim()
        };
        let unquoted = unquoted.trim();
        if unquoted.is_empty() {
            return None;
        }
        return Some(unquoted.to_string());
    }
    None
}

/// Read `APP_NAME` from a `.env` file (blocking file I/O).
pub fn read_app_name(env_path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(env_path)
        .map_err(|error| format!("cannot read {} for APP_NAME: {error}", env_path.display()))?;
    env_app_name(&text).ok_or_else(|| {
        format!(
            "no APP_NAME in {}; set APP_NAME in the project's .env or pass params.username",
            env_path.display()
        )
    })
}

/// A mail username must survive three places unchanged: the
/// SMTP AUTH username, a Mailpit tag, and an unquoted `.env`
/// value (phpdotenv rejects internal whitespace in unquoted
/// values, and `#` would start a comment). Anything else is a
/// caller error with a clear message, not a silently mangled
/// `.env` line.
pub fn validate_mail_username(username: &str) -> Result<(), String> {
    if username.is_empty() {
        return Err("mail username must not be empty".to_string());
    }
    if !username.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return Err(format!(
            "mail username {username:?} must use only letters, digits, '.', '_' and '-' \
            (it becomes the SMTP username, a Mailpit tag, and an unquoted .env value); \
            set APP_NAME to such a value or pass params.username"
        ));
    }
    Ok(())
}

/// A Mailpit message id is the server-generated token from
/// `mail.list` (22 base62-ish characters in practice). Anything
/// else — `/`, `..`, spaces, query characters — is refused
/// before it reaches a URL.
pub fn validate_message_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("params.id must not be empty".to_string());
    }
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
        return Err(format!(
            "params.id {id:?} is not a Mailpit message id (letters, digits, '-' and '_' only)"
        ));
    }
    Ok(())
}

/// Percent-encode a search query for a URL query string
/// (unreserved characters pass through; everything else,
/// including `:` and spaces, is encoded).
pub fn url_encode_query(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// What a Mailpit API call can fail with. `NotFound` is the
/// caller's 404 (a missing message); anything else is a
/// daemon/service failure.
#[derive(Debug, Clone)]
pub enum MailpitApiError {
    NotFound,
    Failed(String),
}

/// Minimal HTTP client for the Mailpit REST API: plain HTTP on
/// loopback, the hyper-util legacy client exactly as `proxy.rs`
/// builds it (`Client::builder(TokioExecutor::new()).build_http()`),
/// bodies via `http-body-util`. No new dependency.
pub struct MailpitClient {
    client: Client<HttpConnector, Full<Bytes>>,
}

impl Default for MailpitClient {
    fn default() -> Self {
        Self::new()
    }
}

impl MailpitClient {
    pub fn new() -> Self {
        Self { client: Client::builder(TokioExecutor::new()).build_http() }
    }

    /// One call. Returns the status and the raw body bytes; a
    /// non-2xx status is NOT an error here — the caller decides
    /// (404 means "message not found", anything else is a failure).
    /// Each call is bounded by `MAILPIT_API_TIMEOUT`.
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(StatusCode, Vec<u8>), String> {
        let uri = format!("{MAILPIT_BASE_URL}{path}");
        let mut builder = HyperRequest::builder().method(method).uri(&uri);
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let body_bytes = match body {
            Some(value) => Bytes::from(
                serde_json::to_vec(&value)
                    .map_err(|error| format!("cannot encode Mailpit request body: {error}"))?,
            ),
            None => Bytes::new(),
        };
        let request = builder
            .body(Full::new(body_bytes))
            .map_err(|error| format!("cannot build Mailpit request for {uri}: {error}"))?;
        let call = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|error| format!("Mailpit API request to {uri} failed: {error}"))?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|error| format!("Mailpit API response from {uri} failed: {error}"))?
                .to_bytes();
            Ok::<_, String>((status, bytes.to_vec()))
        };
        match tokio::time::timeout(MAILPIT_API_TIMEOUT, call).await {
            Ok(result) => result,
            Err(_) => Err(format!(
                "Mailpit API request to {uri} timed out after {} s",
                MAILPIT_API_TIMEOUT.as_secs()
            )),
        }
    }

    /// `GET {path}` parsed as JSON. 404 becomes `NotFound`;
    /// any other non-2xx status, or an unparsable body, is
    /// `Failed` naming the status and a short body snippet.
    pub async fn get_json(&self, path: &str) -> Result<Value, MailpitApiError> {
        let (status, body) =
            self.request(Method::GET, path, None).await.map_err(MailpitApiError::Failed)?;
        if status == StatusCode::NOT_FOUND {
            return Err(MailpitApiError::NotFound);
        }
        if !status.is_success() {
            return Err(MailpitApiError::Failed(format!(
                "Mailpit API GET {path} returned HTTP {status}: {}",
                snippet(&body)
            )));
        }
        serde_json::from_slice(&body).map_err(|error| {
            MailpitApiError::Failed(format!(
                "Mailpit API GET {path} returned unparsable JSON: {error}"
            ))
        })
    }

    /// `DELETE {path}` with an optional JSON body. Returns the
    /// raw body (Mailpit answers delete calls with the plain
    /// text `ok`, not JSON). 404 becomes `NotFound`; any other
    /// non-2xx status is `Failed`.
    pub async fn delete_raw(
        &self,
        path: &str,
        body: Option<Value>,
    ) -> Result<Vec<u8>, MailpitApiError> {
        let (status, raw) =
            self.request(Method::DELETE, path, body).await.map_err(MailpitApiError::Failed)?;
        if status == StatusCode::NOT_FOUND {
            return Err(MailpitApiError::NotFound);
        }
        if !status.is_success() {
            return Err(MailpitApiError::Failed(format!(
                "Mailpit API DELETE {path} returned HTTP {status}: {}",
                snippet(&raw)
            )));
        }
        Ok(raw)
    }

    /// `GET /livez` is 200 when Mailpit answers. Anything else
    /// (including a refused connection) is "not ready yet".
    pub async fn livez(&self) -> bool {
        matches!(
            self.request(Method::GET, "/livez", None).await,
            Ok((status, _)) if status == StatusCode::OK
        )
    }
}

/// Poll `GET /livez` until it answers 200 (every 100 ms, up to
/// 10 s, the S4-proven readiness shape).
pub async fn wait_mailpit_ready() -> Result<(), String> {
    let client = MailpitClient::new();
    let deadline = tokio::time::Instant::now() + MAILPIT_READY_TIMEOUT;
    loop {
        if client.livez().await {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "mailpit did not answer GET /livez within {} s",
                MAILPIT_READY_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(MAILPIT_READY_POLL).await;
    }
}

/// Short lossy preview of a response body for error messages
/// (first 200 characters; a full HTML error page must never
/// land in an RPC error).
fn snippet(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let mut short: String = text.chars().take(200).collect();
    if text.chars().count() > 200 {
        short.push('…');
    }
    short
}

/// Total message count of a list/search response: Mailpit's
/// `messages_count` is the matching total (`total` is the inbox
/// total even for a search, so it would lie about a filtered
/// list); `total` is the fallback for responses without it.
pub fn mailpit_list_total(body: &Value) -> Option<u64> {
    body.get("messages_count").or_else(|| body.get("total")).and_then(|value| value.as_u64())
}

/// The `messages` array of a list/search response (`[]` when
/// the field is missing or not an array).
pub fn mailpit_messages(body: &Value) -> Vec<Value> {
    body.get("messages").and_then(|value| value.as_array()).cloned().unwrap_or_default()
}

/// The `.env` writes `mail.wire_env` makes. `MAIL_PASSWORD` is
/// empty: Mailpit runs `--smtp-auth-accept-any`, and Laravel
/// sends the username with an empty password (S2 proved the
/// transport accepts it; Laravel itself against a real app is
/// still live-only).
pub fn mail_env_writes(username: &str) -> Vec<(String, String)> {
    vec![
        ("MAIL_MAILER".to_string(), "smtp".to_string()),
        ("MAIL_HOST".to_string(), "127.0.0.1".to_string()),
        ("MAIL_PORT".to_string(), MAILPIT_SMTP_PORT.to_string()),
        ("MAIL_USERNAME".to_string(), username.to_string()),
        ("MAIL_PASSWORD".to_string(), String::new()),
    ]
}

/// The `.env` values `mail.config` reports. `MAIL_USERNAME` is a
/// placeholder, not a value: it must be replaced with the
/// project's APP_NAME (or wired with `mail.wire_env`).
pub fn mail_config_env() -> Vec<String> {
    vec![
        "MAIL_MAILER=smtp".to_string(),
        "MAIL_HOST=127.0.0.1".to_string(),
        format!("MAIL_PORT={MAILPIT_SMTP_PORT}"),
        "MAIL_USERNAME=<app-name>".to_string(),
        "MAIL_PASSWORD=".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::sha256_hex;
    use serde_json::json;

    #[test]
    fn asset_table_covers_every_supported_platform() {
        // (os, arch, asset filename); the linux-amd64 hash is the
        // spike-recorded one, the rest were hashed 7 Dec 2026.
        for (os, arch, filename) in [
            ("linux", "x86_64", "mailpit-linux-amd64.tar.gz"),
            ("linux", "aarch64", "mailpit-linux-arm64.tar.gz"),
            ("macos", "x86_64", "mailpit-darwin-amd64.tar.gz"),
            ("macos", "aarch64", "mailpit-darwin-arm64.tar.gz"),
            ("windows", "x86_64", "mailpit-windows-amd64.zip"),
            ("windows", "aarch64", "mailpit-windows-arm64.zip"),
        ] {
            let (asset, sha) = mailpit_asset(os, arch).unwrap();
            assert_eq!(asset, filename, "{os}-{arch}");
            assert_eq!(sha.len(), 64, "{os}-{arch} hash is not SHA-256 hex");
            assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()), "{os}-{arch} hash");
            assert!(mailpit_download_url(asset).starts_with("https://github.com/axllent/mailpit/"));
            assert!(mailpit_download_url(asset).contains(MAILPIT_VERSION));
        }
        assert_eq!(
            mailpit_asset("linux", "x86_64").unwrap().1,
            "84d7fe375ebef25df26758984dc0d5d5e17d8c0734cb2e77be7873b14ab51716",
            "linux-amd64 hash must match the spike record"
        );
    }

    #[test]
    fn asset_table_refuses_unverified_platforms() {
        for (os, arch) in [
            ("linux", "riscv64"),
            ("linux", "x86"),
            ("freebsd", "x86_64"),
            ("macos", "x86"),
            ("windows", "arm"),
        ] {
            let error = mailpit_asset(os, arch).unwrap_err();
            assert!(error.contains("no verified asset"), "{os}-{arch}: {error}");
        }
    }

    #[test]
    fn sha256_verification_accepts_the_pinned_hash_and_rejects_a_wrong_one() {
        let dir = std::env::temp_dir().join(format!("herd-mail-sha-test-{}", unique_suffix()));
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
    fn service_def_uses_the_fixed_ports_and_mail_kind() {
        let config = PathBuf::from("/tmp/herd-test-config");
        let binary = PathBuf::from("/tmp/herd-test-config/mailpit/mailpit");
        let def = mailpit_service_def(&binary, &config);
        // The joined paths are built with PathBuf::join, like
        // the production code: on Windows the separator is `\`,
        // so a literal with `/` would fail there.
        let db_path = config.join("mailpit").join("mailpit.db").to_string_lossy().into_owned();
        let workdir = config.join("mailpit").to_string_lossy().into_owned();
        assert_eq!(def.name, "mailpit");
        assert_eq!(def.command, "/tmp/herd-test-config/mailpit/mailpit");
        assert_eq!(
            def.args,
            vec![
                "--smtp".to_string(),
                "127.0.0.1:2525".to_string(),
                "--listen".to_string(),
                "127.0.0.1:8025".to_string(),
                "--database".to_string(),
                db_path,
                "--max".to_string(),
                "500".to_string(),
                "--smtp-auth-accept-any".to_string(),
                "--smtp-auth-allow-insecure".to_string(),
                "--tags-username".to_string(),
            ]
        );
        assert_eq!(def.port, Some(8025));
        assert_eq!(def.workdir.as_deref(), Some(workdir.as_str()));
        assert_eq!(def.kind.as_deref(), Some("mail"));
    }

    #[test]
    fn version_parses_the_real_output_and_ignores_the_update_notice() {
        // Byte-for-byte shape of the real `mailpit version`
        // output recorded 7 Dec 2026 (binary from the spike):
        // the first line starts with the invoked path, and
        // the update notice names a NEWER version that must
        // never be mistaken for the installed one.
        let output = "/home/hatch/workspace/universal-herd/v0.4.0-spikes/mailpit-bin/mailpit v1.33.1 compiled with go1.27.3 on linux/amd64\n\
            \n\
            Update available: v1.34.1\n\
            Run `mailpit version -u` to update (requires read/write access to install directory).\n";
        assert_eq!(parse_mailpit_version(output).unwrap(), "1.33.1");
        assert_eq!(
            parse_mailpit_version("mailpit v1.33.1 compiled with go1.27.3").unwrap(),
            "1.33.1"
        );
        assert_eq!(parse_mailpit_version("/usr/local/bin/mailpit v1.33.1").unwrap(), "1.33.1");
        assert!(parse_mailpit_version("mailpit version 1.33.1").is_err());
        assert!(parse_mailpit_version("").is_err());
        assert!(parse_mailpit_version("something else entirely").is_err());
    }

    #[test]
    fn list_response_total_uses_messages_count_not_inbox_total() {
        // Real payload shape from the spike Mailpit (3 messages
        // in the inbox, `limit=1`): `total` is the inbox total,
        // `messages_count` repeats it here; the search case is
        // what separates them (see the next test).
        let body: Value = serde_json::from_str(
            r#"{"total":3,"unread":3,"count":1,"messages_count":3,"messages_unread":3,"start":0,
            "tags":["laravel-app","other-app"],
            "messages":[{"ID":"2WTeTcyREREzitblpSxviL","MessageID":"5THRysoyF4OXtjSihs3k3I@mailpit",
            "Read":false,"From":{"Name":"","Address":"noreply@laravel-app.test"},
            "To":[{"Name":"","Address":"arya@example.test"}],"Cc":null,"Bcc":null,"ReplyTo":[],
            "Subject":"S2 other user","Created":"2026-12-07T12:25:45.886Z",
            "Username":"other-app","Tags":["other-app"],"Size":461,"Attachments":0,
            "Snippet":"Halo, ini isi pesan test S2."}]}"#,
        )
        .unwrap();
        assert_eq!(mailpit_list_total(&body), Some(3));
        let messages = mailpit_messages(&body);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0]["ID"], "2WTeTcyREREzitblpSxviL");
        assert_eq!(messages[0]["Username"], "other-app");
        assert_eq!(messages[0]["Tags"][0], "other-app");
        // Search: inbox total stays 3, matching total is 2.
        let search: Value = serde_json::from_str(
            r#"{"total":3,"unread":2,"count":2,"messages_count":2,"messages_unread":2,"start":0,
            "tags":["laravel-app","other-app"],"messages":[]}"#,
        )
        .unwrap();
        assert_eq!(mailpit_list_total(&search), Some(2));
        // A response without either count has no total.
        assert_eq!(mailpit_list_total(&json!({"messages": []})), None);
        assert!(mailpit_messages(&json!({})).is_empty());
    }

    #[test]
    fn message_response_passes_through_verbatim() {
        // Real `GET /api/v1/message/{id}` payload recorded
        // 7 Dec 2026 (one field per line in the probe; the
        // values below are the recorded ones).
        let body: Value = serde_json::from_str(
            r#"{"ID":"2WTeTcyREREzitblpSxviL","MessageID":"5THRysoyF4OXtjSihs3k3I@mailpit",
            "From":{"Name":"","Address":"noreply@laravel-app.test"},
            "To":[{"Name":"","Address":"arya@example.test"}],"Cc":[],"Bcc":[],"ReplyTo":[],
            "ReturnPath":"noreply@laravel-app.test","Subject":"S2 other user",
            "ListUnsubscribe":{"Header":"","Links":[],"Errors":"","HeaderPost":""},
            "Date":"2026-12-07T12:25:45.886Z","Tags":["other-app"],"Username":"other-app",
            "Text":"Halo, ini isi pesan test S2.\r\n","HTML":"","Size":461,
            "Inline":[],"Attachments":[]}"#,
        )
        .unwrap();
        assert_eq!(body["ID"], "2WTeTcyREREzitblpSxviL");
        assert_eq!(body["Username"], "other-app");
        assert_eq!(body["Text"], "Halo, ini isi pesan test S2.\r\n");
        assert_eq!(body["Attachments"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn env_app_name_reads_plain_quoted_and_export_forms() {
        assert_eq!(env_app_name("APP_NAME=laravel-app\n"), Some("laravel-app".to_string()));
        assert_eq!(env_app_name("# comment\nAPP_NAME=\"My App\"\n"), Some("My App".to_string()));
        assert_eq!(env_app_name("export APP_NAME='quoted-app'\n"), Some("quoted-app".to_string()));
        // A commented-out APP_NAME does not count.
        assert_eq!(env_app_name("# APP_NAME=commented\n"), None);
        // Empty and missing are both "no name".
        assert_eq!(env_app_name("APP_NAME=\n"), None);
        assert_eq!(env_app_name("APP_NAME=\"\"\n"), None);
        assert_eq!(env_app_name("DB_HOST=127.0.0.1\n"), None);
        // First entry wins.
        assert_eq!(env_app_name("APP_NAME=first\nAPP_NAME=second\n"), Some("first".to_string()));
        // An unquoted trailing comment is not part of the value.
        assert_eq!(env_app_name("APP_NAME=myapp # the app\n"), Some("myapp".to_string()));
        // `export` with a tab or two spaces is still the prefix.
        assert_eq!(env_app_name("export\tAPP_NAME=tab-app\n"), Some("tab-app".to_string()));
        assert_eq!(env_app_name("export  APP_NAME=two-space\n"), Some("two-space".to_string()));
        // A trailing comment after a quoted value is ignored,
        // and `#` inside quotes is part of the value.
        assert_eq!(
            env_app_name("APP_NAME=\"quoted-app\" # trailing\n"),
            Some("quoted-app".to_string())
        );
        assert_eq!(
            env_app_name("APP_NAME='single-app' # trailing\n"),
            Some("single-app".to_string())
        );
        assert_eq!(env_app_name("APP_NAME=\"hash#inside\"\n"), Some("hash#inside".to_string()));
        // An unterminated quote is unusable; a later valid
        // entry still wins.
        assert_eq!(
            env_app_name("APP_NAME=\"unterminated\nAPP_NAME=later\n"),
            Some("later".to_string())
        );
    }

    #[test]
    fn mail_username_validation_rejects_values_that_would_break_env_or_tags() {
        for good in ["laravel-app", "my_app", "app.v2", "APP1"] {
            validate_mail_username(good).unwrap();
        }
        for bad in ["", "My App", "app#1", "app/name", "app\nname", "app=name", "app\"x"] {
            assert!(validate_mail_username(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn message_id_validation_rejects_path_like_values() {
        validate_message_id("2WTeTcyREREzitblpSxviL").unwrap();
        validate_message_id("abc-123_XYZ").unwrap();
        for bad in ["", "../etc/passwd", "a/b", "a b", "a?id=1", "a#b", ".."] {
            assert!(validate_message_id(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn query_encoding_escapes_search_syntax() {
        assert_eq!(url_encode_query("tag:laravel-app"), "tag%3Alaravel-app");
        assert_eq!(url_encode_query("hello world"), "hello%20world");
        assert_eq!(url_encode_query("plain"), "plain");
        assert_eq!(url_encode_query("a+b@c"), "a%2Bb%40c");
    }

    #[test]
    fn env_writes_and_config_shape_match_the_contract() {
        assert_eq!(
            mail_env_writes("laravel-app"),
            vec![
                ("MAIL_MAILER".to_string(), "smtp".to_string()),
                ("MAIL_HOST".to_string(), "127.0.0.1".to_string()),
                ("MAIL_PORT".to_string(), "2525".to_string()),
                ("MAIL_USERNAME".to_string(), "laravel-app".to_string()),
                ("MAIL_PASSWORD".to_string(), String::new()),
            ]
        );
        assert_eq!(
            mail_config_env(),
            vec![
                "MAIL_MAILER=smtp",
                "MAIL_HOST=127.0.0.1",
                "MAIL_PORT=2525",
                "MAIL_USERNAME=<app-name>",
                "MAIL_PASSWORD=",
            ]
        );
    }
}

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
//!
//! The second provider is Expose (design section 4.2, Q7):
//! the pinned PHAR client 3.2.4 run with the resolved PHP
//! (>= 8.2, the client's composer requirement). Facts verified
//! against the 3.2.4 source and the real PHAR in the sandbox
//! (11 Dec 2026):
//!
//! - `expose token <TOKEN>` stores the token in
//!   `~/.expose/config.php`; the config loader
//!   (`app/Support/ExposeConfig.php`) reads, in order, the
//!   `EXPOSE_CONFIG_FILE` env var, then `.expose.php` in the
//!   current directory, then `~/.expose/config.php`. Herd
//!   isolates its config by running the PHAR with workdir
//!   `<config>/expose/` and a generated `.expose.php` there
//!   (mode 0600), so the token never rides in argv and the
//!   operator's own `~/.expose` is never touched.
//! - With no token the client starts a browser login flow
//!   and polls for minutes (`ensureExposeSetup` ->
//!   `triggerLogin`, proven live in the sandbox: banner,
//!   "Opening your browser to login...", then a hang). The
//!   handler therefore refuses an expose start without a
//!   stored token before spawning anything.
//! - `expose share http(s)://<site>` is the target shape; the
//!   client resolves the site through DNS at 127.0.0.1
//!   (`expose.dns` config default) and connects to the local
//!   proxy with the site as Host, TLS verification off, so a
//!   secured site works with Herd's self-signed CA. The
//!   default subdomain requested is the site slug; the server
//!   assigns the real one and the client prints a connection
//!   table with `Public URL` and `Dashboard` rows
//!   (`app/Client.php`, `CliLogger::renderConnectionTable`).
//! - The dashboard binds the first free port from 4040
//!   (`Factory::detectNextAvailablePort`); the printed
//!   `Dashboard` row carries the real port.
//! - A free (Hobby) token's own setup sets
//!   `default_server` to `free` (the EU free server, resolved
//!   through `https://expose.dev/api/servers`); the generated
//!   Herd config does the same, and a Pro operator passes
//!   `server` explicitly. Basic auth is enforced client-side
//!   (`CheckBasicAuthentication` modifier); whether the
//!   server also gates it by plan is NOT verified (no live
//!   token in the sandbox).
//! - The PHAR also needs the `dom` and `pdo_sqlite` PHP
//!   extensions at runtime (proven in the sandbox: missing
//!   `DOMDocument`, then missing sqlite driver), although its
//!   composer.json only declares `ext-json`.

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

/// Pinned Expose client release. The PHAR lives in the repo at
/// `builds/expose` (no release assets, no publisher checksum),
/// so the pin is the tag in the download URL plus the SHA-256
/// below, computed 11 Dec 2026 from the tag tarball and
/// confirmed byte-identical against the raw download. The
/// client needs PHP ^8.2 (its composer.json).
pub const EXPOSE_VERSION: &str = "3.2.4";
pub const EXPOSE_PHAR_SHA256: &str =
    "ddcb38896d911c0e246ad90902ae677cfcf1edf80555b659f3d1d3fe9e4addde";
/// Only `raw.githubusercontent.com` is ever fetched for the
/// PHAR (design section 1.5: HTTPS + only hosts in code).
const EXPOSE_DOWNLOAD_URL: &str =
    "https://raw.githubusercontent.com/exposedev/expose/3.2.4/builds/expose";
/// Whole-download deadline (the PHAR is 18 MB).
const EXPOSE_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
/// Largest PHAR accepted (the real one is 18 MB).
const EXPOSE_MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;
/// Oldest PHP the Expose client runs on (composer `^8.2`).
pub const EXPOSE_MIN_PHP: (u64, u64, u64) = (8, 2, 0);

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

/// `<config>/expose`: the managed PHAR and the generated
/// `.expose.php` live here. It is also the supervisor workdir
/// for expose tunnels, which is how the client finds the
/// isolated config (`.expose.php` in the current directory
/// wins over `~/.expose/config.php`).
pub fn expose_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("expose")
}

/// Absolute path of the daemon-managed Expose PHAR.
pub fn expose_phar_path(config_dir: &Path) -> PathBuf {
    expose_dir(config_dir).join("expose.phar")
}

/// Absolute path of the stored Expose token (mode 0600, the
/// `daemon.token` pattern, Q11). The token is never written
/// to `state.db` and never logged.
pub fn expose_token_path(config_dir: &Path) -> PathBuf {
    config_dir.join("expose-token")
}

/// The generated client config the PHAR reads from its
/// workdir. It carries the token, so it is mode 0600 too.
pub fn expose_local_config_path(config_dir: &Path) -> PathBuf {
    expose_dir(config_dir).join(".expose.php")
}

/// Find an `expose` binary on PATH, if the operator installed
/// one (Composer global, a manual PHAR). Windows also tries
/// the `.exe` spelling, like cloudflared detection.
pub fn detect_system_expose() -> Option<PathBuf> {
    // Through `runtimes::resolve_command`, not the raw PATH:
    // same result in production, and tests can prepend a fake
    // bin dir without mutating the process environment. The
    // executable bit is checked here: `find_program` only
    // proves a file exists, and a non-executable `expose` on
    // PATH must not count as installed.
    let found = crate::runtimes::resolve_command("expose").or_else(|| {
        if cfg!(windows) { crate::runtimes::resolve_command("expose.exe") } else { None }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let executable = fs::metadata(&found)
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0);
        if !executable {
            return None;
        }
    }
    Some(found)
}

/// Whether a managed PHAR is in place. `share.status` reports
/// the pinned version only when the file still hashes to the
/// pin: the managed PHAR is verified at download, so a match
/// proves the version without running PHP, and a replaced
/// file reports no version instead of a false one.
pub fn managed_expose_version(config_dir: &Path) -> Option<String> {
    let phar = expose_phar_path(config_dir);
    if !phar.is_file() {
        return None;
    }
    verify_file_sha256(&phar, EXPOSE_PHAR_SHA256).ok()?;
    Some(EXPOSE_VERSION.to_string())
}

/// How an expose tunnel is launched: the managed PHAR run
/// with the resolved PHP, or a system `expose` binary run
/// directly (its shebang finds PHP).
#[derive(Debug, Clone)]
pub enum ExposeBinary {
    ManagedPhar(PathBuf),
    System(PathBuf),
}

/// Install the Expose client: the daemon-managed PHAR when
/// one is in place, else a system `expose` on PATH, otherwise
/// download the pinned PHAR, verify its SHA-256, and move it
/// into place. Same preference order as cloudflared.
/// Blocking: call from `spawn_blocking`.
pub fn install_expose(config_dir: &Path, client: &dyn HttpClient) -> Result<ExposeBinary, String> {
    // The service definition points the supervisor workdir at
    // this dir, and the generated `.expose.php` lives here:
    // create it for every source, not only for a download.
    let dir = expose_dir(config_dir);
    fs::create_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let managed = expose_phar_path(config_dir);
    if managed.is_file() && verify_file_sha256(&managed, EXPOSE_PHAR_SHA256).is_ok() {
        return Ok(ExposeBinary::ManagedPhar(managed));
    }
    // A managed PHAR that no longer hashes to the pin is
    // corrupted or replaced: never run it. It also keeps the
    // managed preference, so the fix is a fresh pinned
    // download below, not a silent switch to a system binary.
    if !managed.is_file()
        && let Some(system) = detect_system_expose()
    {
        return Ok(ExposeBinary::System(system));
    }
    let download_path = dir.join(format!(".expose-download-{}", unique_suffix()));
    if let Err(error) = client.fetch_file(
        EXPOSE_DOWNLOAD_URL,
        &download_path,
        EXPOSE_MAX_DOWNLOAD_BYTES,
        EXPOSE_DOWNLOAD_TIMEOUT,
    ) {
        let _ = fs::remove_file(&download_path);
        return Err(error);
    }
    if let Err(error) = verify_file_sha256(&download_path, EXPOSE_PHAR_SHA256) {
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
    Ok(ExposeBinary::ManagedPhar(managed))
}

/// SDDL for a secret file DACL on Windows: protected (no
/// inherited ACEs), one allow ACE, file full access, for
/// OWNER RIGHTS (the file owner, the user who created it).
/// Microsoft SDDL: `D:P` is a protected DACL, `A` allow,
/// `FA` file full access, `OW` owner rights.
#[cfg(any(windows, test))]
const SECRET_FILE_SDDL: &str = "D:P(A;;FA;;;OW)";

/// Restrict a file's Windows DACL to its owner. The DACL
/// comes from `SECRET_FILE_SDDL` through
/// ConvertStringSecurityDescriptorToSecurityDescriptorW,
/// then SetNamedSecurityInfoW applies it with
/// DACL_SECURITY_INFORMATION | PROTECTED_DACL, so folder
/// ACLs no longer inherit into the file. Any failure is an
/// error: a secret is never left with inherited access.
#[cfg(windows)]
fn restrict_secret_file_acl(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    let sddl: Vec<u16> = SECRET_FILE_SDDL.encode_utf16().chain([0]).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SDDL_REVISION_1 is 1.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if converted == 0 || descriptor.is_null() {
        return Err(format!(
            "cannot build the secret file ACL for {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let mut dacl_present = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = 0;
    let read = unsafe {
        GetSecurityDescriptorDacl(descriptor, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    let result = if read == 0 || dacl_present == 0 || dacl.is_null() {
        Err(format!(
            "cannot read the secret file ACL for {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ))
    } else {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(format!("cannot restrict the ACL of {}: windows error {status}", path.display()))
        }
    };
    unsafe { LocalFree(descriptor) };
    result
}

/// Write a secret file readable only by its owner: mode
/// 0600 on Unix, an owner-only DACL on Windows. A temp
/// file in the same directory plus rename means a crash
/// never leaves a half-written secret. The temp file is
/// restricted before any secret byte is written, so the
/// contents are never briefly readable by others.
pub(crate) fn write_secret_file(path: &Path, contents: &str) -> Result<(), String> {
    let dir = path.parent().ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let temp = dir.join(format!(".secret-{}", unique_suffix()));
    let write_result = (|| -> Result<(), String> {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temp)
            .map_err(|error| format!("cannot write {}: {error}", temp.display()))?;
        #[cfg(windows)]
        restrict_secret_file_acl(&temp)?;
        file.write_all(contents.as_bytes())
            .map_err(|error| format!("cannot write {}: {error}", temp.display()))
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(format!("cannot move {} into {}: {error}", temp.display(), path.display()));
    }
    Ok(())
}

/// The stored Expose token, if one is set. An absent, empty,
/// or whitespace-only file means no token.
pub fn read_expose_token(config_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(expose_token_path(config_dir)).ok()?;
    let token = text.trim();
    if token.is_empty() { None } else { Some(token.to_string()) }
}

/// Escape a token for a single-quoted PHP string literal.
fn php_single_quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

/// Regenerate `<config>/expose/.expose.php` from the stored
/// token. The client merges this over its built-in config:
/// `auth_token` is the credential, and `default_server` is
/// `free` because that is what the client's own setup writes
/// for a free token (the EU free server); a Pro operator
/// passes `server` per share. Called on every token change
/// and every expose start, so a hand-deleted file heals.
pub fn write_expose_local_config(config_dir: &Path) -> Result<(), String> {
    let token =
        read_expose_token(config_dir).ok_or_else(|| "no Expose token is stored".to_string())?;
    let contents = format!(
        "<?php\n\n// Generated by Herd from the stored Expose token. Do not edit.\nreturn [\n    'auth_token' => '{}',\n    'default_server' => 'free',\n];\n",
        php_single_quoted(&token)
    );
    write_secret_file(&expose_local_config_path(config_dir), &contents)
}

/// Store the Expose token (mode 0600) and regenerate the
/// client config from it. The token itself is never returned
/// or logged by any caller.
pub fn store_expose_token(config_dir: &Path, token: &str) -> Result<(), String> {
    write_secret_file(&expose_token_path(config_dir), &format!("{token}\n"))?;
    write_expose_local_config(config_dir)
}

/// Remove the stored token and the generated client config.
/// Absent files are fine: clearing is idempotent.
pub fn clear_expose_token(config_dir: &Path) -> Result<(), String> {
    for path in [expose_token_path(config_dir), expose_local_config_path(config_dir)] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("cannot remove {}: {error}", path.display()));
            }
        }
    }
    Ok(())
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

/// One Expose label param (`subdomain` or `server`): a single
/// DNS-style label, lowercase letters, digits and dashes, no
/// leading or trailing dash, at most 63 characters. Anything
/// else is refused before it reaches the client argv.
pub fn validate_expose_label(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("params.{field} must not be empty"));
    }
    if value.len() > 63 {
        return Err(format!("params.{field} {value:?} is longer than 63 characters"));
    }
    if !value.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err(format!(
            "params.{field} {value:?} must use only lowercase letters, digits and '-'"
        ));
    }
    if value.starts_with('-') || value.ends_with('-') {
        return Err(format!("params.{field} {value:?} must not start or end with '-'"));
    }
    Ok(())
}

/// The Expose `basic_auth` param: `user:pass` with both sides
/// non-empty (the password may itself contain `:`). Control
/// characters are refused; the value rides in the client
/// argv, which is how the upstream CLI takes it too.
pub fn validate_basic_auth(value: &str) -> Result<(), String> {
    if value.chars().any(|c| c.is_control()) {
        return Err("params.basic_auth must not contain control characters".to_string());
    }
    match value.split_once(':') {
        Some((user, pass)) if !user.is_empty() && !pass.is_empty() => Ok(()),
        _ => Err("params.basic_auth must be user:pass with both sides non-empty".to_string()),
    }
}

/// A stored Expose token: no whitespace or control characters
/// inside (a pasted token with a trailing newline is trimmed
/// by the handler before this check).
pub fn validate_expose_token(token: &str) -> Result<(), String> {
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("params.token must not contain whitespace".to_string());
    }
    Ok(())
}

/// Whether a resolved PHP version string (`8.3.6`, possibly
/// with a suffix like `8.4.0-dev`) is at least `minimum`.
/// Unparseable versions are an error, never a silent pass.
pub fn php_version_at_least(version: &str, minimum: (u64, u64, u64)) -> Result<bool, String> {
    let numeric: String = version.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let numeric = numeric.trim_end_matches('.');
    let mut parts = [0u64; 3];
    for (index, part) in numeric.split('.').enumerate() {
        if index >= 3 || part.is_empty() {
            return Err(format!("version {version:?} is not a dotted PHP version"));
        }
        parts[index] = part
            .parse::<u64>()
            .map_err(|_| format!("version {version:?} is not a dotted PHP version"))?;
    }
    if numeric.is_empty() {
        return Err(format!("version {version:?} is not a dotted PHP version"));
    }
    Ok((parts[0], parts[1], parts[2]) >= minimum)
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

/// The site a share service definition tunnels, whichever
/// provider built it: cloudflared carries it in
/// `--http-host-header`, expose carries it in the
/// `share http(s)://<site>` target argument. The collision
/// check in `share.start`/`share.stop` uses it: two domains
/// that map to the same service name (`foo.bar.test` vs
/// `foo-bar.test`) must not silently share one tunnel, and a
/// definition with no readable site is not a share tunnel.
pub fn service_def_site(def: &ServiceDef) -> Option<String> {
    if let Some(host) = service_def_host_header(def) {
        return Some(host);
    }
    let mut args = def.args.iter();
    while let Some(arg) = args.next() {
        if arg == "share"
            && let Some(target) = args.next()
            && let Some(host) =
                target.strip_prefix("https://").or_else(|| target.strip_prefix("http://"))
        {
            let host = host.split('/').next().unwrap_or("");
            if !host.is_empty() {
                return Some(host.to_string());
            }
        }
    }
    None
}

/// The provider that built a share service definition, read
/// back from its argv shape: `--http-host-header` means
/// cloudflared, a `share http(s)://<site>` target means
/// expose. The recovery path uses it to pick the log parser
/// for a tunnel restarted outside `share`.
pub fn service_def_provider(def: &ServiceDef) -> Option<&'static str> {
    if service_def_host_header(def).is_some() {
        return Some("cloudflared");
    }
    if service_def_site(def).is_some() {
        return Some("expose");
    }
    None
}

/// Everything the tunnel argv needs, already validated by the
/// handler: the site, whether it is HTTPS-secured, the
/// cloudflared `--allowed-mail` entries (empty means no
/// access control), and the expose-only `server` /
/// `subdomain` / `basic_auth` options.
#[derive(Debug, Clone)]
pub struct ShareTarget {
    pub site: String,
    pub secured: bool,
    pub allowed_mail: Vec<String>,
    pub server: Option<String>,
    pub subdomain: Option<String>,
    pub basic_auth: Option<String>,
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
        env: Vec::new(),
    }
}

/// The exact Expose client arguments after the binary (and
/// after the PHAR path for the managed client): `share` the
/// site URL itself, so the client resolves it through local
/// DNS (127.0.0.1, where the Herd DNS forwarder answers) and
/// connects to the local proxy with the site as Host, TLS
/// verification off for a secured site. `--no-interaction`
/// and `--no-ansi` keep the supervisor log plain and free of
/// prompts. The token is not here: it rides in the generated
/// `.expose.php` in the workdir.
pub fn expose_args(target: &ShareTarget) -> Vec<String> {
    let mut args = vec![
        "share".to_string(),
        if target.secured {
            format!("https://{}", target.site)
        } else {
            format!("http://{}", target.site)
        },
    ];
    if let Some(subdomain) = &target.subdomain {
        args.push(format!("--subdomain={subdomain}"));
    }
    if let Some(server) = &target.server {
        args.push(format!("--server={server}"));
    }
    if let Some(basic_auth) = &target.basic_auth {
        args.push(format!("--basicAuth={basic_auth}"));
    }
    args.push("--no-interaction".to_string());
    args.push("--no-ansi".to_string());
    args
}

/// Service definition for one site's expose tunnel. `command`
/// is the resolved PHP binary with the PHAR path as first
/// argument (managed), or a system `expose` binary with no
/// prefix. Workdir is `<config>/expose`, where the generated
/// `.expose.php` carries the token. `port: None`: the
/// dashboard port is the client's own (first free from 4040),
/// not a Herd readiness port.
pub fn expose_service_def(
    command: &Path,
    phar: Option<&Path>,
    config_dir: &Path,
    target: &ShareTarget,
) -> ServiceDef {
    let mut args = Vec::new();
    if let Some(phar) = phar {
        args.push(phar.to_string_lossy().into_owned());
    }
    args.extend(expose_args(target));
    ServiceDef {
        name: share_service_name(&target.site),
        command: command.to_string_lossy().into_owned(),
        args,
        port: None,
        workdir: Some(expose_dir(config_dir).to_string_lossy().into_owned()),
        kind: Some("share".to_string()),
        env: Vec::new(),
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
    pub fn new(site: &str, provider: &str, url: &str) -> Self {
        Self {
            site: site.to_string(),
            provider: provider.to_string(),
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

/// The Expose driver: subdomain, basic auth, and Vite HMR
/// handling are what it adds over cloudflared (design
/// section 4.2); `--allowed-mail` is cloudflared-only.
pub struct ExposeProvider;

impl ShareProvider for ExposeProvider {
    fn name(&self) -> &'static str {
        "expose"
    }

    fn supports_subdomain(&self) -> bool {
        true
    }

    fn supports_basic_auth(&self) -> bool {
        true
    }

    fn supports_vite(&self) -> bool {
        true
    }

    fn supports_allowed_mail(&self) -> bool {
        false
    }

    fn tunnel_args(&self, target: &ShareTarget) -> Vec<String> {
        expose_args(target)
    }
}

/// The provider driver for a validated provider name.
pub fn provider_for(name: &str) -> Option<Box<dyn ShareProvider>> {
    match name {
        "cloudflared" => Some(Box::new(CloudflaredProvider)),
        "expose" => Some(Box::new(ExposeProvider)),
        _ => None,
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

/// Strip ANSI escape sequences from one log line. The Expose
/// client renders its connection table through Termwind,
/// which can emit colour codes even with `--no-ansi` on some
/// paths, and clears the terminal with `ESC c` at startup;
/// the parsers below must not depend on either.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI sequence: ESC [ params final-byte. A lone
            // two-byte escape (ESC c terminal reset, etc.)
            // needs no skip beyond its second byte.
            if let Some('[') = chars.next() {
                for next in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&next) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse the public URL out of an Expose supervisor log. The
/// client prints a connection table whose `Public URL` row
/// carries `https://<subdomain>.<server-host>` (or a custom
/// domain); only a token on that labelled row counts, so a
/// trycloudflare URL or the dashboard row can never
/// false-positive here. The LAST labelled URL wins, like the
/// cloudflared parser: the log is append-only and a restarted
/// tunnel appends a fresh table.
pub fn parse_expose_url(log_text: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in log_text.lines() {
        let line = strip_ansi(line);
        let Some(rest) = line.split("Public URL").nth(1) else { continue };
        for (index, _) in rest.match_indices("https://") {
            let token: String = rest[index..]
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '|')
                .collect::<String>()
                .trim_end_matches([')', '.', ','])
                .to_string();
            let host = token.strip_prefix("https://").unwrap_or("").split('/').next().unwrap_or("");
            if host.contains('.')
                && host.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')
                })
                && !host.starts_with(['.', '-'])
                && !host.ends_with(['.', '-'])
            {
                found = Some(token);
            }
        }
    }
    found
}

/// Parse the dashboard URL out of an Expose supervisor log:
/// the connection table's `Dashboard` row carries
/// `http://127.0.0.1:<port>` with the first free port from
/// 4040. Last labelled row wins, same as the URL parser.
pub fn parse_expose_dashboard(log_text: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in log_text.lines() {
        let line = strip_ansi(line);
        let Some(rest) = line.split("Dashboard").nth(1) else { continue };
        for (index, _) in rest.match_indices("http://127.0.0.1:") {
            let token: String =
                rest[index..].chars().take_while(|c| !c.is_whitespace() && *c != '|').collect();
            let port = token.strip_prefix("http://127.0.0.1:").unwrap_or("");
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                found = Some(token);
            }
        }
    }
    found
}

/// The public URL in a tunnel log, parsed with the parser of
/// the provider that owns the tunnel. The parsers are kept
/// apart on purpose: a cloudflared log must not satisfy the
/// expose parser and the other way round.
pub fn parse_share_url(provider: &str, log_text: &str) -> Option<String> {
    match provider {
        "expose" => parse_expose_url(log_text),
        _ => parse_tunnel_url(log_text),
    }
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
    provider: &str,
) -> Result<(String, Option<String>), String> {
    let deadline = tokio::time::Instant::now() + SHARE_URL_TIMEOUT;
    loop {
        let (found, running, log_path) = {
            let mut supervisor = supervisor.lock().await;
            let found = supervisor.logs(name, 50).ok().and_then(|(lines, _)| {
                let text = lines.join("\n");
                parse_share_url(provider, &text).map(|url| (url, parse_expose_dashboard(&text)))
            });
            let running = supervisor.is_running(name);
            (found, running, supervisor.log_path(name))
        };
        if let Some((url, dashboard)) = found {
            // Only expose has a dashboard; never report one
            // for cloudflared even if its log mentions the word.
            let dashboard = if provider == "expose" { dashboard } else { None };
            return Ok((url, dashboard));
        }
        if !running {
            return Err(format!(
                "{provider} exited before publishing a tunnel URL; check {}",
                log_path.display()
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "{provider} did not publish a tunnel URL within {} s; check {}",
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
        let target = ShareTarget {
            site: "myapp.test".to_string(),
            secured: false,
            allowed_mail: vec![],
            server: None,
            subdomain: None,
            basic_auth: None,
        };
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
            server: None,
            subdomain: None,
            basic_auth: None,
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
                    env: Vec::new(),
                })?;
                s.add_service(ServiceDef {
                    name: "mailpit".to_string(),
                    command: "/bin/true".to_string(),
                    args: vec![],
                    port: Some(8025),
                    workdir: None,
                    kind: Some("mail".to_string()),
                    env: Vec::new(),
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
                    env: Vec::new(),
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
        let target = ShareTarget {
            site: "myapp.test".to_string(),
            secured: false,
            allowed_mail: vec![],
            server: None,
            subdomain: None,
            basic_auth: None,
        };
        assert_eq!(provider.tunnel_args(&target), cloudflared_args(&target));
    }

    #[test]
    fn expose_provider_capabilities_and_args() {
        let provider = ExposeProvider;
        assert_eq!(provider.name(), "expose");
        assert!(provider.supports_subdomain());
        assert!(provider.supports_basic_auth());
        assert!(provider.supports_vite());
        assert!(!provider.supports_allowed_mail());
        assert!(provider_for("cloudflared").is_some());
        assert!(provider_for("expose").is_some());
        assert!(provider_for("ngrok").is_none());

        let target = ShareTarget {
            site: "myapp.test".to_string(),
            secured: false,
            allowed_mail: vec![],
            server: None,
            subdomain: None,
            basic_auth: None,
        };
        assert_eq!(
            expose_args(&target),
            vec![
                "share".to_string(),
                "http://myapp.test".to_string(),
                "--no-interaction".to_string(),
                "--no-ansi".to_string(),
            ]
        );
        let target = ShareTarget {
            site: "secure.test".to_string(),
            secured: true,
            allowed_mail: vec![],
            server: Some("eu-1".to_string()),
            subdomain: Some("my-app".to_string()),
            basic_auth: Some("arya:secret".to_string()),
        };
        assert_eq!(
            provider.tunnel_args(&target),
            vec![
                "share".to_string(),
                "https://secure.test".to_string(),
                "--subdomain=my-app".to_string(),
                "--server=eu-1".to_string(),
                "--basicAuth=arya:secret".to_string(),
                "--no-interaction".to_string(),
                "--no-ansi".to_string(),
            ]
        );
        // The token never rides in argv.
        assert!(!expose_args(&target).iter().any(|arg| arg.contains("--auth=")));
    }

    #[test]
    fn expose_service_def_uses_php_phar_and_isolated_workdir() {
        let config = PathBuf::from("/tmp/herd-test-config");
        let php = PathBuf::from("/usr/bin/php");
        let phar = expose_phar_path(&config);
        let target = ShareTarget {
            site: "myapp.test".to_string(),
            secured: false,
            allowed_mail: vec![],
            server: None,
            subdomain: None,
            basic_auth: None,
        };
        let def = expose_service_def(&php, Some(&phar), &config, &target);
        assert_eq!(def.name, "share-myapp-test");
        assert_eq!(def.command, "/usr/bin/php");
        assert_eq!(def.args[0], phar.to_string_lossy());
        assert_eq!(def.args[1], "share");
        assert_eq!(def.args[2], "http://myapp.test");
        assert_eq!(def.workdir.as_deref(), Some(expose_dir(&config).to_string_lossy().as_ref()));
        assert_eq!(def.kind.as_deref(), Some("share"));
        assert_eq!(service_def_site(&def).as_deref(), Some("myapp.test"));
        assert_eq!(service_def_provider(&def), Some("expose"));

        // A system expose binary carries no PHAR prefix.
        let system = PathBuf::from("/usr/local/bin/expose");
        let def = expose_service_def(&system, None, &config, &target);
        assert_eq!(def.args[0], "share");
        assert_eq!(service_def_site(&def).as_deref(), Some("myapp.test"));

        // The cloudflared shape reads back as cloudflared.
        let def = cloudflared_service_def(&PathBuf::from("/bin/cloudflared"), &config, &target);
        assert_eq!(service_def_site(&def).as_deref(), Some("myapp.test"));
        assert_eq!(service_def_provider(&def), Some("cloudflared"));
    }

    #[test]
    fn expose_url_parses_the_connection_table() {
        // Shape from Client.php + CliLogger::renderConnectionTable:
        // banner, then labelled rows. ANSI codes included: the
        // parser must not depend on --no-ansi taking effect.
        let log = "\u{1b}c  > Expose\n  Shared site               http://myapp.test\n  Dashboard                 http://127.0.0.1:4040\n  Public URL                \u{1b}[1mhttps://myapp.sharedwithexpose.com\u{1b}[22m\n";
        assert_eq!(parse_expose_url(log).as_deref(), Some("https://myapp.sharedwithexpose.com"));
        assert_eq!(parse_expose_dashboard(log).as_deref(), Some("http://127.0.0.1:4040"));
        // Dashboard port is the first free from 4040, not fixed.
        let log = "  Dashboard                 http://127.0.0.1:4043\n  Public URL                https://abc-123.sharedwithexpose.com\n";
        assert_eq!(parse_expose_dashboard(log).as_deref(), Some("http://127.0.0.1:4043"));
        // Last table wins: a restarted tunnel appends a new one.
        let two = "  Public URL                https://first.sharedwithexpose.com\n  Public URL                https://second.sharedwithexpose.com\n";
        assert_eq!(parse_expose_url(two).as_deref(), Some("https://second.sharedwithexpose.com"));
        // No labelled row, no URL: the banner and error lines
        // from the real no-token / fake-token sandbox runs.
        assert_eq!(parse_expose_url("  > Expose\nCould not connect to the server.\n"), None);
        assert_eq!(parse_expose_url(""), None);
        // Cross-provider false positives are refused both ways.
        let cloudflared_log = "INF |  https://quiet-marble-otter.trycloudflare.com  |\n";
        assert_eq!(parse_expose_url(cloudflared_log), None);
        assert_eq!(parse_share_url("expose", cloudflared_log), None);
        let expose_log = "  Public URL                https://myapp.sharedwithexpose.com\n";
        assert_eq!(parse_tunnel_url(expose_log), None);
        assert_eq!(
            parse_share_url("cloudflared", expose_log),
            None,
            "an expose table must not satisfy the cloudflared parser"
        );
        assert_eq!(
            parse_share_url("expose", expose_log).as_deref(),
            Some("https://myapp.sharedwithexpose.com")
        );
        // Trailing punctuation from surrounding prose is not
        // part of the URL.
        for suffix in [")", ".", ",", ")."] {
            let log = format!("  Public URL  https://myapp.sharedwithexpose.com{suffix}\n");
            assert_eq!(
                parse_expose_url(&log).as_deref(),
                Some("https://myapp.sharedwithexpose.com"),
                "suffix {suffix:?}"
            );
        }
    }

    /// An HttpClient that always fails and counts fetches: the
    /// install tests must never touch the network.
    struct FailingClient {
        fetches: std::sync::atomic::AtomicUsize,
    }

    impl HttpClient for FailingClient {
        fn fetch_bytes(
            &self,
            _url: &str,
            _max_bytes: u64,
            _timeout: Duration,
        ) -> Result<Vec<u8>, String> {
            Err("offline in test".to_string())
        }

        fn fetch_file(
            &self,
            _url: &str,
            _dest: &Path,
            _max_bytes: u64,
            _timeout: Duration,
        ) -> Result<(), String> {
            self.fetches.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err("offline in test".to_string())
        }
    }

    #[test]
    fn install_expose_never_runs_a_corrupt_managed_phar() {
        let dir =
            std::env::temp_dir().join(format!("herd-expose-install-test-{}", unique_suffix()));
        let expose = expose_dir(&dir);
        fs::create_dir_all(&expose).unwrap();
        // A managed PHAR that does not hash to the pin.
        fs::write(expose_phar_path(&dir), b"corrupt phar").unwrap();
        let client = FailingClient { fetches: std::sync::atomic::AtomicUsize::new(0) };
        let result = install_expose(&dir, &client);
        assert!(result.is_err(), "corrupt PHAR must not be returned: {result:?}");
        assert_eq!(
            client.fetches.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "mismatch must attempt a fresh pinned download"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expose_param_validation() {
        validate_expose_label("subdomain", "my-app").unwrap();
        validate_expose_label("server", "eu-1").unwrap();
        validate_expose_label("server", "free").unwrap();
        for bad in ["", "-eu", "eu-", "EU-1", "eu_1", "eu.1", "eu 1", "eu/1"] {
            assert!(validate_expose_label("server", bad).is_err(), "{bad:?} must be refused");
        }
        validate_basic_auth("arya:secret").unwrap();
        validate_basic_auth("arya:p:a:ss").unwrap();
        for bad in ["", "arya", ":secret", "arya:", "arya:sec\nret"] {
            assert!(validate_basic_auth(bad).is_err(), "{bad:?} must be refused");
        }
        validate_expose_token("abc123").unwrap();
        assert!(validate_expose_token("abc 123").is_err());
        assert!(validate_expose_token("abc\n123").is_err());
    }

    #[test]
    fn php_version_gate_for_expose() {
        assert!(php_version_at_least("8.3.6", EXPOSE_MIN_PHP).unwrap());
        assert!(php_version_at_least("8.2.0", EXPOSE_MIN_PHP).unwrap());
        assert!(php_version_at_least("8.4.0-dev", EXPOSE_MIN_PHP).unwrap());
        assert!(!php_version_at_least("8.1.31", EXPOSE_MIN_PHP).unwrap());
        assert!(!php_version_at_least("7.4.33", EXPOSE_MIN_PHP).unwrap());
        assert!(php_version_at_least("not-a-version", EXPOSE_MIN_PHP).is_err());
        assert!(php_version_at_least("", EXPOSE_MIN_PHP).is_err());
    }

    #[test]
    fn expose_token_store_clear_and_local_config() {
        let dir = std::env::temp_dir().join(format!("herd-expose-token-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_expose_token(&dir), None);
        store_expose_token(&dir, "tok'en\\with").unwrap();
        assert_eq!(read_expose_token(&dir).as_deref(), Some("tok'en\\with"));
        let local = fs::read_to_string(expose_local_config_path(&dir)).unwrap();
        assert!(local.contains("'auth_token' => 'tok\\'en\\\\with'"), "{local}");
        assert!(local.contains("'default_server' => 'free'"), "{local}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [expose_token_path(&dir), expose_local_config_path(&dir)] {
                let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{} must be 0600", path.display());
            }
        }
        clear_expose_token(&dir).unwrap();
        assert_eq!(read_expose_token(&dir), None);
        assert!(!expose_token_path(&dir).exists());
        assert!(!expose_local_config_path(&dir).exists());
        // Clearing again is idempotent.
        clear_expose_token(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn secret_file_sddl_is_owner_only_and_protected() {
        assert_eq!(SECRET_FILE_SDDL, "D:P(A;;FA;;;OW)");
    }

    #[cfg(windows)]
    #[test]
    fn secret_file_windows_acl_has_one_ace() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{
            ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
            GetAclInformation, PSECURITY_DESCRIPTOR,
        };
        let dir = std::env::temp_dir().join(format!("herd-secret-acl-test-{}", unique_suffix()));
        let path = dir.join("secret");
        write_secret_file(&path, "s3cret\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "s3cret\n");
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(status, 0);
        assert!(!dacl.is_null());
        let mut info = ACL_SIZE_INFORMATION::default();
        let ok = unsafe {
            GetAclInformation(
                dacl,
                &mut info as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(info.AceCount, 1);
        unsafe { LocalFree(descriptor) };
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expose_pin_is_well_formed() {
        assert_eq!(EXPOSE_PHAR_SHA256.len(), 64);
        assert!(EXPOSE_PHAR_SHA256.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(
            EXPOSE_DOWNLOAD_URL.starts_with("https://raw.githubusercontent.com/exposedev/expose/")
        );
        assert!(EXPOSE_DOWNLOAD_URL.contains(EXPOSE_VERSION));
        assert!(EXPOSE_DOWNLOAD_URL.ends_with("/builds/expose"));
    }
}

//! Download, verify, and extract runtime archives (PR-A, v0.3.0).
//!
//! Node comes from the official nodejs.org/dist archives (every OS).
//! PHP on Windows comes from the official windows.php.net NTS zips,
//! verified against the SBOM (`.cdx.json`) that ships next to each
//! archive, because php.net publishes no `.sha256` files and its
//! download pages list a SHA-256 only for the current stable branch.
//! PHP on macOS and Linux is delegated to the OS package manager
//! (Homebrew / apt / dnf) and never downloaded as a third-party
//! binary.
//!
//! Every fact about the upstream layout used here was verified live
//! on 3 Dec 2026 (see the PR body): Node `index.json` lists
//! versions newest-first with `files` keys `linux-x64`, `osx-arm64`
//! (the archive is `darwin-arm64`), `win-x64`, and a
//! `SHASUMS256.txt` per release dir; PHP NTS x64 zips exist for
//! 8.1-8.6 with VS tags vs16 (8.1-8.3), vs17 (8.4-8.5), vs18 (8.6),
//! and the SBOM carries the zip's SHA-256 plus properties naming
//! the file, the compiler, the thread safety, and the architecture
//! (one real 8.3.37 zip was downloaded and hashed to exactly the
//! SBOM value).
//!
//! Install order is download + verify + extract + probe + atomic
//! rename, and only then is the registry row recorded (by the
//! caller, through `StateStore::apply`): a failed install never
//! leaves a row pointing at half-extracted files, and a failed
//! registry write is followed by removing the installed directory.
//! Archives are never extracted in place: they go to a
//! `.tmp`-suffixed sibling directory that is renamed into place,
//! so a crash mid-extract cannot leave a directory that looks
//! installed but is not.

use crate::runtimes::{
    SOURCE_NODE_ARCHIVE, SOURCE_PHP_ZIP, SOURCE_SYSTEM_MANAGER, SystemManager, bin_dir_for_install,
    detect_runtimes_in, extract_version, find_program, install_dir, minor_of, path_dirs,
    probe_runtime_version, runtimes_root,
};
use crate::state::{RuntimeInstall, StateStore};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use flate2::read::GzDecoder;
use lzma_rust2::XzReader;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Official Node.js distribution root.
pub const NODE_DIST_BASE: &str = "https://nodejs.org/dist";
/// php.net releases API: `?json&version=8.3` returns the current
/// patch release for a minor (a JSON object with a `version` field).
pub const PHP_RELEASES_API_BASE: &str = "https://www.php.net/releases/index.php?json";
/// Canonical host for versioned PHP Windows zips (windows.php.net
/// itself 302s here for the archive files).
pub const PHP_DOWNLOADS_BASE: &str = "https://downloads.php.net/~windows/releases/archives";
/// Official Composer download: the latest stable phar, and its
/// publisher SHA-256 (design section 4.2). Both verified live
/// 4 Dec 2026: the phar answers HTTP 200 (Last-Modified 3 Dec
/// 2026) and the checksum file holds one 64-hex digest.
pub const COMPOSER_PHAR_URL: &str = "https://getcomposer.org/composer.phar";
pub const COMPOSER_PHAR_SHA256_URL: &str = "https://getcomposer.org/composer.phar.sha256";
/// Largest composer.phar accepted: the real file is ~3 MB, so
/// 16 MB leaves ample headroom while bounding a bad mirror.
pub const COMPOSER_PHAR_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Largest archive accepted: the biggest Node/PHP archive is
/// ~35 MB, so 256 MB leaves ample headroom while bounding a
/// compromised or misconfigured mirror.
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
/// Largest total decompressed size accepted from one archive, and
/// most entries in it: the biggest real archive extracts to
/// ~230 MB (Node, mostly npm) with well under 20,000 entries, so
/// 1 GiB / 100,000 entries leaves ample headroom while bounding a
/// zip or gzip bomb that fits inside the 256 MB download cap.
pub const MAX_EXTRACTED_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_EXTRACT_ENTRIES: usize = 100_000;
/// Largest metadata document accepted (index.json, SHASUMS, SBOM).
pub const MAX_METADATA_BYTES: u64 = 8 * 1024 * 1024;
/// Archive downloads may take minutes on a slow link.
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
/// Metadata fetches should be fast.
pub const METADATA_TIMEOUT: Duration = Duration::from_secs(30);

/// Where archives come from. The defaults are the official hosts;
/// tests point them at a local fixture server instead, so no test
/// ever touches the network.
#[derive(Debug, Clone)]
pub struct InstallUrls {
    pub node_dist: String,
    pub php_releases_api: String,
    pub php_downloads: String,
    pub composer_phar: String,
    pub composer_phar_sha256: String,
}

impl Default for InstallUrls {
    fn default() -> Self {
        Self {
            node_dist: NODE_DIST_BASE.to_string(),
            php_releases_api: PHP_RELEASES_API_BASE.to_string(),
            php_downloads: PHP_DOWNLOADS_BASE.to_string(),
            composer_phar: COMPOSER_PHAR_URL.to_string(),
            composer_phar_sha256: COMPOSER_PHAR_SHA256_URL.to_string(),
        }
    }
}

/// The shared composer.phar (design section 4.2):
/// `<config_dir>/runtimes/composer/composer.phar`.
pub fn composer_phar_path(config_dir: &Path) -> PathBuf {
    runtimes_root(config_dir).join("composer").join("composer.phar")
}

/// Download the latest composer.phar from getcomposer.org and
/// verify it against the publisher's SHA-256, then atomically
/// place it at `composer_phar_path(config_dir)`. Idempotent: a
/// phar already there whose digest matches is kept without
/// re-downloading; a stale or corrupt one is replaced. The
/// checksum file is fetched first and must parse as one 64-hex
/// digest: without a trustworthy expectation, there is nothing
/// to verify against, so the whole install fails (design
/// section 4.3 rule 2).
pub fn ensure_composer_phar(
    config_dir: &Path,
    urls: &InstallUrls,
    http: &dyn HttpClient,
) -> Result<PathBuf, String> {
    let expected_bytes =
        http.fetch_bytes(&urls.composer_phar_sha256, MAX_METADATA_BYTES, METADATA_TIMEOUT)?;
    let expected_text = String::from_utf8(expected_bytes).map_err(|error| {
        format!("composer checksum file from {} is not UTF-8: {error}", urls.composer_phar_sha256)
    })?;
    let expected = expected_text.split_whitespace().next().ok_or_else(|| {
        format!("composer checksum file from {} is empty", urls.composer_phar_sha256)
    })?;
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "composer checksum file from {} is malformed: expected one 64-hex SHA-256 digest, got {expected:?}",
            urls.composer_phar_sha256
        ));
    }
    let dest = composer_phar_path(config_dir);
    if dest.is_file() && verify_file_sha256(&dest, expected).is_ok() {
        return Ok(dest);
    }
    let parent = dest.parent().expect("composer.phar always has a parent directory");
    fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    let temp = parent.join(format!(".composer-{}.download", unique_suffix()));
    let downloaded =
        http.fetch_file(&urls.composer_phar, &temp, COMPOSER_PHAR_MAX_BYTES, DOWNLOAD_TIMEOUT);
    if let Err(error) = downloaded {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = verify_file_sha256(&temp, expected) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp, &dest) {
        let _ = fs::remove_file(&temp);
        return Err(format!("cannot place {}: {error}", dest.display()));
    }
    Ok(dest)
}

/// A finished install, ready to be recorded in the registry by the
/// caller. `path` is the install directory (see `state.rs`).
#[derive(Debug, Clone)]
pub struct Installed {
    pub runtime: String,
    pub version: String,
    pub path: PathBuf,
    pub source: &'static str,
}

/// The minimal HTTP surface the installer needs, so tests can serve
/// fixture bytes without a network. `fetch_file` streams to disk
/// (archives are tens of megabytes); `fetch_bytes` holds the whole
/// body in memory and is only used for small metadata documents.
pub trait HttpClient {
    fn fetch_bytes(&self, url: &str, max_bytes: u64, timeout: Duration) -> Result<Vec<u8>, String>;
    fn fetch_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
    ) -> Result<(), String>;
}

/// The real client: plain HTTP/1.1 over rustls, on std sockets.
/// No HTTP library: ureq 2 was tried first and removed on
/// 3 Dec 2026, because it sends the request target in absolute
/// form (`GET https://host/path`) for every request behind an
/// HTTP proxy (ureq 2.12.1 `src/unit.rs`, `send_prelude`, citing
/// RFC 7230 section 5.3.2), including HTTPS requests inside a
/// CONNECT tunnel, where origin form is correct. The sandbox
/// egress proxy's MITM rejects absolute form inside the tunnel:
/// it returns a short response and closes the connection, which
/// surfaced as `peer closed connection without sending TLS
/// close_notify` while reading the status line. Proven the same
/// day with a minimal rustls probe (same TLS config, same proxy,
/// same request bytes): origin form (`GET /path`) returns the
/// full body, absolute form returns 0 bytes and EOF. This client
/// sends origin form, exactly like curl, and is the only
/// production HTTP path in the daemon.
///
/// Trust comes from the OS certificate store
/// (`rustls-native-certs`), not the bundled Mozilla roots: a
/// machine behind a TLS-intercepting proxy (corporate networks,
/// and this sandbox's egress proxy, whose CA arrives via
/// `SSL_CERT_FILE`) must verify against the store the operator
/// configured, exactly like curl does. Proxying mirrors
/// `proxy-from-env`: `ALL_PROXY`, then `HTTPS_PROXY`, then
/// `HTTP_PROXY` (upper- or lowercase), with `NO_PROXY` bypass.
/// Only `http://` proxies are supported; the CONNECT tunnel
/// carries the TLS session end to end.
pub struct RustlsHttpClient {
    tls_config: Result<Arc<rustls::ClientConfig>, String>,
    use_proxy: bool,
}

/// Largest response header block accepted.
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Longest single response line accepted while framing a response
/// (chunk-size lines, trailer lines): a chunk size is a few hex
/// digits, a trailer is a header line; anything longer is a
/// flooding peer, not a response.
const MAX_RESPONSE_LINE_BYTES: usize = 4096;
/// Most symlink hops followed while resolving one extraction path
/// (the same bound the kernel uses before reporting ELOOP).
const MAX_SYMLINK_FOLLOWS: usize = 40;
/// Most redirects followed for one fetch.
const MAX_REDIRECTS: usize = 5;
const USER_AGENT: &str = "herd-runtime-install";

impl Default for RustlsHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl RustlsHttpClient {
    pub fn new() -> Self {
        Self { tls_config: build_tls_config(), use_proxy: true }
    }

    /// Test support: skip the proxy environment entirely, so a
    /// test against a local server never depends on the ambient
    /// `HTTP_PROXY`/`NO_PROXY`.
    pub fn no_proxy() -> Self {
        Self { tls_config: build_tls_config(), use_proxy: false }
    }

    fn proxy(&self) -> Result<Option<ProxyParts>, String> {
        if !self.use_proxy {
            return Ok(None);
        }
        proxy_from_env()
    }

    fn connect_tcp(&self, host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
        let addrs: Vec<std::net::SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|error| format!("cannot resolve {host}:{port}: {error}"))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("cannot resolve {host}:{port}: no addresses"));
        }
        let mut last_error = String::new();
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => {
                    stream
                        .set_read_timeout(Some(timeout))
                        .map_err(|error| format!("cannot set the read timeout: {error}"))?;
                    stream
                        .set_write_timeout(Some(timeout))
                        .map_err(|error| format!("cannot set the write timeout: {error}"))?;
                    stream
                        .set_nodelay(true)
                        .map_err(|error| format!("cannot set TCP_NODELAY: {error}"))?;
                    return Ok(stream);
                }
                Err(error) => last_error = format!("{error}"),
            }
        }
        Err(format!("cannot connect to {host}:{port}: {last_error}"))
    }

    fn open_tcp(&self, host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
        match self.proxy()? {
            Some(proxy) if !no_proxy_bypass(host) => {
                self.connect_via_proxy(&proxy, host, port, timeout)
            }
            _ => self.connect_tcp(host, port, timeout),
        }
    }

    fn connect_via_proxy(
        &self,
        proxy: &ProxyParts,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, String> {
        let mut stream = self.connect_tcp(&proxy.host, proxy.port, timeout)?;
        let mut request = format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: {USER_AGENT}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let Some(auth) = &proxy.auth {
            request.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
        }
        request.push_str("\r\n");
        let proxy_addr = format!("{}:{}", proxy.host, proxy.port);
        stream.write_all(request.as_bytes()).map_err(|error| {
            format!("cannot send CONNECT to the proxy at {proxy_addr}: {error}")
        })?;
        stream.flush().map_err(|error| {
            format!("cannot send CONNECT to the proxy at {proxy_addr}: {error}")
        })?;
        // Read the CONNECT response one byte at a time: the proxy
        // sends nothing else until the TLS handshake starts, but a
        // buffered read could still swallow bytes that belong to
        // the handshake, so no buffering here.
        let head = read_until_blank_line(&mut stream, 8192, "proxy CONNECT response")?;
        let status_line = head.lines().next().unwrap_or("");
        let status = parse_status_line(status_line)?;
        if status != 200 {
            return Err(format!(
                "proxy at {proxy_addr} refused CONNECT {host}:{port}: {status_line}"
            ));
        }
        Ok(stream)
    }

    fn connect_tls(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
        let config = self.tls_config.as_ref().map_err(|error| error.clone())?;
        let stream = self.open_tcp(host, port, timeout)?;
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|error| format!("bad TLS server name {host:?}: {error}"))?;
        let connection = rustls::ClientConnection::new(config.clone(), server_name)
            .map_err(|error| format!("cannot start TLS for {host}: {error}"))?;
        let mut tls = rustls::StreamOwned::new(connection, stream);
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|error| format!("TLS handshake with {host} failed: {error}"))?;
        Ok(tls)
    }

    /// One request, no redirect following. Returns the status,
    /// the headers (lowercase names), and a reader for the body
    /// framed by `Content-Length`, chunked encoding, or close.
    fn get_once(
        &self,
        url: &str,
        timeout: Duration,
    ) -> Result<(u16, Headers, Box<dyn Read>), String> {
        let parts = parse_url(url)?;
        let mut stream: Box<dyn ReadWrite> = if parts.scheme_https {
            Box::new(self.connect_tls(&parts.host, parts.port, timeout)?)
        } else {
            Box::new(self.open_tcp(&parts.host, parts.port, timeout)?)
        };
        // Origin form, exactly like curl: the request target is
        // the path, never the absolute URI. (See the struct docs:
        // absolute form inside a CONNECT tunnel is what broke
        // ureq against this sandbox's egress proxy.)
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n\r\n",
            parts.target,
            parts.authority()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|error| format!("GET {url} failed while sending the request: {error}"))?;
        stream
            .flush()
            .map_err(|error| format!("GET {url} failed while sending the request: {error}"))?;
        let mut reader = BufReader::new(stream);
        let mut total = 0usize;
        let status_line = read_header_line(&mut reader, &mut total, url)?;
        let status = parse_status_line(&status_line)?;
        let mut headers = Vec::new();
        loop {
            let line = read_header_line(&mut reader, &mut total, url)?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| format!("GET {url} returned a malformed header {line:?}"))?;
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
        if let Some(encoding) = header(&headers, "content-encoding")
            && encoding != "identity"
        {
            return Err(format!(
                "GET {url} returned Content-Encoding: {encoding}, which this client does not decode (it never advertises gzip)"
            ));
        }
        let body: Box<dyn Read> = if header(&headers, "transfer-encoding").is_some_and(|value| {
            value.split(',').any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        }) {
            Box::new(ChunkedReader::new(reader))
        } else if let Some(length) = header(&headers, "content-length") {
            let length: u64 = length.parse().map_err(|_| {
                format!("GET {url} returned an unparsable Content-Length: {length:?}")
            })?;
            Box::new(reader.take(length))
        } else {
            Box::new(UntilCloseReader::new(reader))
        };
        Ok((status, headers, body))
    }

    /// One request, following redirects, under one elapsed-time
    /// deadline: every hop and address attempt gets only the time
    /// left on the whole fetch, so a slow peer cannot stretch one
    /// fetch to six per-hop timeouts. Only 2xx returns here.
    fn get(
        &self,
        url: &str,
        deadline: Instant,
    ) -> Result<(Headers, Box<dyn Read>, Instant), String> {
        let mut current = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let remaining = remaining_until(deadline, &current)?;
            let (status, headers, body) = self.get_once(&current, remaining)?;
            match status {
                200..=299 => return Ok((headers, body, deadline)),
                301 | 302 | 303 | 307 | 308 => {
                    let location = header(&headers, "location").ok_or_else(|| {
                        format!(
                            "GET {current} redirected (HTTP {status}) without a Location header"
                        )
                    })?;
                    drop(body);
                    current = resolve_redirect(&current, location)?;
                }
                _ => return Err(format!("GET {current} returned HTTP {status}")),
            }
        }
        Err(format!("GET {url} redirected too many times (over {MAX_REDIRECTS})"))
    }
}

impl HttpClient for RustlsHttpClient {
    fn fetch_bytes(&self, url: &str, max_bytes: u64, timeout: Duration) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        let (headers, body, deadline) = self.get(url, deadline)?;
        check_length(header(&headers, "content-length"), max_bytes, url)?;
        let mut out = Vec::new();
        read_body(body, deadline, max_bytes, url, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(out)
    }

    fn fetch_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let (headers, body, deadline) = self.get(url, deadline)?;
        check_length(header(&headers, "content-length"), max_bytes, url)?;
        let mut file = fs::File::create(dest)
            .map_err(|error| format!("cannot create {}: {error}", dest.display()))?;
        let result = read_body(body, deadline, max_bytes, url, |chunk| {
            file.write_all(chunk).map_err(|error| {
                format!("GET {url} failed while writing {}: {error}", dest.display())
            })
        });
        if let Err(error) = result {
            let _ = fs::remove_file(dest);
            return Err(error);
        }
        Ok(())
    }
}

/// Time left on one fetch, or a timeout error when the deadline
/// has passed.
fn remaining_until(deadline: Instant, url: &str) -> Result<Duration, String> {
    deadline.checked_duration_since(Instant::now()).ok_or_else(|| format!("GET {url} timed out"))
}

/// Read a response body to completion under one deadline, calling
/// `sink` per chunk and refusing a body over `max_bytes`. Every
/// read gets only the time left on the whole fetch: a body that
/// drips past the deadline fails here instead of hanging the
/// install. One in-flight read can still run to the socket
/// timeout set when its hop started, so the bound is the deadline
/// plus one read, not the deadline exactly.
fn read_body(
    mut body: Box<dyn Read>,
    deadline: Instant,
    max_bytes: u64,
    url: &str,
    mut sink: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        if Instant::now() >= deadline {
            return Err(format!("GET {url} timed out"));
        }
        let read = body
            .read(&mut buf)
            .map_err(|error| format!("GET {url} failed while reading the body: {error}"))?;
        if read == 0 {
            return Ok(());
        }
        total += read as u64;
        if total > max_bytes {
            return Err(format!("GET {url} returned more than {max_bytes} bytes"));
        }
        sink(&buf[..read])?;
    }
}

/// Response headers with lowercase names.
type Headers = Vec<(String, String)>;

/// A stream that can be read and written: plain TCP or a TLS
/// session over TCP. Both are used through the same box.
trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Build the shared TLS config from the OS certificate store.
/// The error is carried, not logged-and-ignored: an empty store
/// would make every HTTPS fetch fail with a confusing
/// verification error, so the first fetch reports this instead.
fn build_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let certs = rustls_native_certs::load_native_certs()
        .map_err(|error| format!("cannot load the OS certificate store: {error}"))?;
    let (valid, invalid) = roots.add_parsable_certificates(certs);
    if valid == 0 {
        return Err(format!(
            "the OS certificate store holds no usable certificates ({invalid} unparsable)"
        ));
    }
    let config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
    .map_err(|error| format!("cannot build the TLS config: {error}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

/// An `http(s)://` URL split into its parts. `target` is the
/// origin-form request target (`/path?query`), always starting
/// with `/`.
#[derive(Debug, Clone)]
struct UrlParts {
    scheme_https: bool,
    host: String,
    port: u16,
    target: String,
}

impl UrlParts {
    fn authority(&self) -> String {
        let default = if self.scheme_https { 443 } else { 80 };
        let host =
            if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == default { host } else { format!("{host}:{}", self.port) }
    }

    fn origin(&self) -> String {
        format!("{}://{}", if self.scheme_https { "https" } else { "http" }, self.authority())
    }
}

fn default_port(scheme_https: bool) -> u16 {
    if scheme_https { 443 } else { 80 }
}

fn parse_url(url: &str) -> Result<UrlParts, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "unsupported URL (need http:// or https://)".to_string())?;
    let scheme_https = match scheme {
        "https" => true,
        "http" => false,
        _ => {
            return Err(format!("unsupported URL scheme {scheme:?} (need http:// or https://)"));
        }
    };
    let (authority, target) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        return Err("URL userinfo is not supported; remove the userinfo from the URL".to_string());
    }
    if authority.is_empty() {
        return Err(format!("URL has no host: {url:?}"));
    }
    let (host, port) = parse_authority(authority, scheme_https)?;
    Ok(UrlParts { scheme_https, host, port, target })
}

fn parse_authority(authority: &str, scheme_https: bool) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) =
            rest.split_once(']').ok_or_else(|| format!("bad IPv6 authority {authority:?}"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse::<u16>().map_err(|_| format!("bad port in {authority:?}"))?,
            None if after.is_empty() => default_port(scheme_https),
            None => return Err(format!("bad authority {authority:?}")),
        };
        return Ok((host.to_string(), port));
    }
    match authority.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err(format!("bad authority {authority:?}"));
            }
            Ok((
                host.to_string(),
                port.parse::<u16>().map_err(|_| format!("bad port in {authority:?}"))?,
            ))
        }
        None => Ok((authority.to_string(), default_port(scheme_https))),
    }
}

/// An `http://` proxy from the environment, mirroring
/// `proxy-from-env`: `ALL_PROXY` first, then `HTTPS_PROXY`,
/// then `HTTP_PROXY`, upper- or lowercase.
#[derive(Debug, Clone)]
struct ProxyParts {
    host: String,
    port: u16,
    auth: Option<String>,
}

/// Parse an `http://` proxy URL from the environment. The error
/// names the variable and the scheme only: the raw value can hold
/// `user:pass@` credentials, and the error reaches the RPC client,
/// so it is never echoed back.
fn parse_proxy(raw: &str, env_key: &str) -> Result<ProxyParts, String> {
    let rest = raw.strip_prefix("http://").ok_or_else(|| {
        let scheme = raw.split("://").next().filter(|scheme| !scheme.is_empty() && *scheme != raw);
        match scheme {
            Some(scheme) => format!(
                "unsupported proxy scheme {scheme:?} in {env_key} (only http:// proxies are supported)"
            ),
            None => format!("unsupported proxy in {env_key} (only http:// proxies are supported)"),
        }
    })?;
    let (auth, hostport) = match rest.split_once('@') {
        Some((credentials, hostport)) => (Some(BASE64.encode(credentials)), hostport),
        None => (None, rest),
    };
    let hostport = hostport.split('/').next().unwrap_or(hostport);
    let (host, port) = parse_authority(hostport, false)?;
    Ok(ProxyParts { host, port, auth })
}

fn proxy_from_env() -> Result<Option<ProxyParts>, String> {
    for key in ["ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
    {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return parse_proxy(&value, key).map(Some);
            }
        }
    }
    Ok(None)
}

fn no_proxy_bypass(host: &str) -> bool {
    let Ok(raw) = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")) else {
        return false;
    };
    raw.split(',').map(str::trim).any(|entry| {
        entry == "*"
            || host == entry
            || host.ends_with(&format!(".{entry}"))
            || (entry.starts_with('.') && host.ends_with(entry))
    })
}

/// Resolve a redirect `Location` against the URL that produced
/// it: absolute URLs pass through, absolute paths keep the
/// origin, relative paths replace the last path segment. An
/// HTTPS-to-HTTP redirect is refused: the checksum or SBOM
/// fetched over cleartext would authenticate nothing, so a
/// downgrade is an error instead of a follow.
fn resolve_redirect(current: &str, location: &str) -> Result<String, String> {
    if location.contains("://") {
        let target = parse_url(location)?;
        let base = parse_url(current)?;
        if base.scheme_https && !target.scheme_https {
            return Err(format!(
                "refusing to follow an HTTPS-to-HTTP redirect from {current} to {location}; a checksum fetched over cleartext authenticates nothing"
            ));
        }
        return Ok(location.to_string());
    }
    let base = parse_url(current)?;
    if location.starts_with('/') {
        return Ok(format!("{}{}", base.origin(), location));
    }
    let prefix = base.target.rsplit_once('/').map(|(prefix, _)| prefix).unwrap_or("");
    Ok(format!("{}{}/{}", base.origin(), prefix, location))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn parse_status_line(line: &str) -> Result<u16, String> {
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("unsupported HTTP response {line:?}"));
    }
    parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("unparsable HTTP status line {line:?}"))
}

/// One response header line (without the trailing CRLF), with a
/// running cap on the total header block. The line itself is
/// capped before it is allocated: `take` bounds the read, so a
/// peer sending one giant line cannot exhaust memory before the
/// total-size check runs.
fn read_header_line(
    reader: &mut impl BufRead,
    total: &mut usize,
    url: &str,
) -> Result<String, String> {
    let remaining = MAX_HEADER_BYTES.saturating_sub(*total);
    let mut line = Vec::new();
    let read =
        reader.by_ref().take(remaining as u64 + 1).read_until(b'\n', &mut line).map_err(
            |error| format!("GET {url} failed while reading the response headers: {error}"),
        )?;
    if read == 0 {
        return Err(format!(
            "GET {url} failed: connection closed while reading the response headers"
        ));
    }
    if line.len() > remaining {
        return Err(format!(
            "GET {url} returned a header line over the {MAX_HEADER_BYTES} byte header cap"
        ));
    }
    if !line.ends_with(b"\n") {
        return Err(format!(
            "GET {url} failed: connection closed in the middle of a response header"
        ));
    }
    *total += line.len();
    Ok(String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string())
}

/// One framing line (a chunk-size line or a trailer line), capped
/// before allocation like `read_header_line`, but without a URL
/// for the error: chunked framing errors surface as `io::Error`
/// through the `Read` impl.
fn read_bounded_line(reader: &mut impl BufRead, max: usize, what: &str) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let read = reader.by_ref().take(max as u64 + 1).read_until(b'\n', &mut line)?;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("connection closed while reading the {what}"),
        ));
    }
    if line.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{what} exceeds {max} bytes"),
        ));
    }
    if !line.ends_with(b"\n") {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("connection closed in the middle of the {what}"),
        ));
    }
    Ok(line)
}

/// Read until a blank line (`\r\n\r\n` or `\n\n`), one byte at a
/// time, so a buffered read can never swallow bytes that belong
/// to the next protocol layer (used for the CONNECT response,
/// which is followed by the TLS handshake on the same socket).
fn read_until_blank_line(
    reader: &mut impl Read,
    max_bytes: usize,
    what: &str,
) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= max_bytes {
            return Err(format!("{what} exceeds {max_bytes} bytes"));
        }
        match reader.read(&mut byte) {
            Ok(0) => return Err(format!("connection closed while reading the {what}")),
            Ok(_) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") || buf.ends_with(b"\n\n") {
                    break;
                }
            }
            Err(error) => return Err(format!("failed while reading the {what}: {error}")),
        }
    }
    String::from_utf8(buf).map_err(|_| format!("{what} is not valid UTF-8"))
}

/// Reads a `Transfer-Encoding: chunked` body: hex chunk sizes
/// (extensions after `;` ignored), one CRLF after each chunk,
/// a zero-size chunk plus trailers end the body. Chunk-size lines
/// and trailer lines are capped before allocation
/// (`read_bounded_line`), and the trailer block as a whole is
/// capped at the header budget, so framing cannot exhaust memory
/// before the body cap applies.
struct ChunkedReader<R: BufRead> {
    inner: R,
    chunk_left: u64,
    trailer_total: usize,
    done: bool,
}

impl<R: BufRead> ChunkedReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, chunk_left: 0, trailer_total: 0, done: false }
    }
}

impl<R: BufRead> Read for ChunkedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        while self.chunk_left == 0 {
            let line = read_bounded_line(&mut self.inner, MAX_RESPONSE_LINE_BYTES, "chunk size")?;
            let size_text = String::from_utf8_lossy(&line);
            let size_str = size_text.trim().split(';').next().unwrap_or("");
            let size = u64::from_str_radix(size_str, 16).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad chunk size {size_str:?}"))
            })?;
            if size == 0 {
                loop {
                    let trailer =
                        read_bounded_line(&mut self.inner, MAX_RESPONSE_LINE_BYTES, "trailer")?;
                    self.trailer_total += trailer.len();
                    if self.trailer_total > MAX_HEADER_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("chunked trailers exceed {MAX_HEADER_BYTES} bytes"),
                        ));
                    }
                    if trailer == b"\r\n" || trailer == b"\n" {
                        break;
                    }
                }
                self.done = true;
                return Ok(0);
            }
            self.chunk_left = size;
        }
        let want = (self.chunk_left as usize).min(buf.len());
        let read = self.inner.read(&mut buf[..want])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed inside a chunk",
            ));
        }
        self.chunk_left -= read as u64;
        if self.chunk_left == 0 {
            let mut crlf = [0u8; 2];
            self.inner.read_exact(&mut crlf)?;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk not followed by CRLF",
                ));
            }
        }
        Ok(read)
    }
}

/// Reads until the peer closes. A TLS peer that closes without
/// `close_notify` surfaces as `UnexpectedEof` from rustls; that
/// is the terminator here, not an error (this framing has no
/// other end marker, so a truncated body is undetectable by
/// design and the caller's checksum catches it for archives).
struct UntilCloseReader<R: Read>(R);

impl<R: Read> UntilCloseReader<R> {
    fn new(inner: R) -> Self {
        Self(inner)
    }
}

impl<R: Read> Read for UntilCloseReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
            other => other,
        }
    }
}

/// Reject a response whose declared length already exceeds the cap,
/// before reading the body.
fn check_length(header: Option<&str>, max_bytes: u64, url: &str) -> Result<(), String> {
    if let Some(value) = header
        && let Ok(declared) = value.parse::<u64>()
        && declared > max_bytes
    {
        return Err(format!("GET {url} declares {declared} bytes, over the {max_bytes} byte cap"));
    }
    Ok(())
}

/// Serves canned bytes per URL. Test support: unit tests and the
/// integration tests register the exact responses they need, and an
/// unregistered URL is a loud error instead of a network call. The
/// map is empty by default, so production code can never serve a
/// fixture by accident.
#[derive(Default)]
pub struct FixtureHttpClient {
    pub responses: HashMap<String, Vec<u8>>,
}

impl FixtureHttpClient {
    pub fn with(mut self, url: &str, body: impl Into<Vec<u8>>) -> Self {
        self.responses.insert(url.to_string(), body.into());
        self
    }
}

impl HttpClient for FixtureHttpClient {
    fn fetch_bytes(
        &self,
        url: &str,
        max_bytes: u64,
        _timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let body =
            self.responses.get(url).ok_or_else(|| format!("fixture has no response for {url}"))?;
        if body.len() as u64 > max_bytes {
            return Err(format!("fixture response for {url} exceeds {max_bytes} bytes"));
        }
        Ok(body.clone())
    }

    fn fetch_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
    ) -> Result<(), String> {
        let body = self.fetch_bytes(url, max_bytes, timeout)?;
        fs::write(dest, body).map_err(|error| format!("cannot write {}: {error}", dest.display()))
    }
}

/// The (os, arch) pair the official archives are named for.
/// `std::env::consts::OS` is "macos" where the archive says
/// "darwin", and "windows" where it says "win".
fn current_platform() -> (&'static str, &'static str) {
    (std::env::consts::OS, std::env::consts::ARCH)
}

/// The official archive filename for a Node version on one
/// platform, e.g. `node-v22.23.5-linux-x64.tar.gz`. Verified live
/// against the nodejs.org/dist index (3 Dec 2026): macOS archives
/// are `darwin-arm64`/`darwin-x64` (the index `files` keys say
/// `osx-*`, the files say `darwin-*`), Windows is `win-x64.zip`
/// or `win-arm64.zip`, Linux is `linux-x64.tar.gz` or
/// `linux-arm64.tar.gz`. ARM64 is published for Linux and Windows
/// too (verified against the v22.16.0 SHASUMS256.txt, 3 Dec 2026).
pub fn node_archive_filename(version: &str, os: &str, arch: &str) -> Result<String, String> {
    let suffix = match (os, arch) {
        ("linux", "x86_64") => "linux-x64.tar.gz",
        ("linux", "aarch64") => "linux-arm64.tar.gz",
        ("macos", "aarch64") => "darwin-arm64.tar.gz",
        ("macos", "x86_64") => "darwin-x64.tar.gz",
        ("windows", "x86_64") => "win-x64.zip",
        ("windows", "aarch64") => "win-arm64.zip",
        _ => {
            return Err(format!(
                "Node.js has no official archive for {os}/{arch}; supported: linux/x86_64, linux/aarch64, macos/aarch64, macos/x86_64, windows/x86_64, windows/aarch64"
            ));
        }
    };
    Ok(format!("node-v{version}-{suffix}"))
}

/// A version string the daemon trusts enough to put in a URL or a
/// filesystem path: exactly three nonempty numeric fields.
fn is_plain_full_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Resolve a requested Node version against the release index
/// (`index.json`, newest first): a major ("22") resolves to the
/// newest patch release of that major, a full version ("22.23.5")
/// must match exactly. Returns the full version without the `v`.
pub fn resolve_node_version(index_json: &str, requested: &str) -> Result<String, String> {
    let parsed: serde_json::Value = serde_json::from_str(index_json)
        .map_err(|error| format!("nodejs.org index.json is not valid JSON: {error}"))?;
    let releases =
        parsed.as_array().ok_or_else(|| "nodejs.org index.json is not a JSON array".to_string())?;
    let is_major = !requested.contains('.');
    for release in releases {
        let version = release.get("version").and_then(|value| value.as_str()).unwrap_or("");
        let plain = version.strip_prefix('v').unwrap_or(version);
        // The index supplies the rest of the version for a major
        // request, so a malformed entry must not reach a URL or a
        // path: skip it and take the next matching release instead
        // of trusting the first field. A full-version request can
        // only match its exact string, so the same skip makes it a
        // clean "not found".
        if !is_plain_full_version(plain) {
            continue;
        }
        let matches =
            if is_major { plain.split('.').next() == Some(requested) } else { plain == requested };
        if matches {
            return Ok(plain.to_string());
        }
    }
    Err(format!("Node.js {requested} was not found in the nodejs.org release index"))
}

/// Find one file's SHA-256 in a `SHASUMS256.txt` body
/// (`<64-hex>  <filename>` per line, two spaces). Returns the
/// lowercase hex digest.
pub fn parse_shasums(text: &str, filename: &str) -> Result<String, String> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("");
        if name == filename {
            if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(hash.to_ascii_lowercase());
            }
            return Err(format!("SHASUMS256.txt has a malformed hash for {filename}: {hash:?}"));
        }
    }
    Err(format!("SHASUMS256.txt has no entry for {filename}"))
}

/// The Visual Studio toolchain a PHP Windows zip was built with,
/// per minor (verified against the windows.php.net `-latest`
/// listing, 3 Dec 2026).
pub fn php_vs_tag(minor: &str) -> Option<&'static str> {
    match minor {
        "8.1" | "8.2" | "8.3" => Some("vs16"),
        "8.4" | "8.5" => Some("vs17"),
        _ => None,
    }
}

/// Resolve a requested PHP minor against the php.net releases API
/// body (`{"version": "8.3.37", ...}`): returns the current patch
/// release for that minor. A full version is returned as-is by the
/// caller, never through here.
pub fn resolve_php_patch(releases_json: &str, minor: &str) -> Result<String, String> {
    let parsed: serde_json::Value = serde_json::from_str(releases_json)
        .map_err(|error| format!("php.net releases API returned invalid JSON: {error}"))?;
    let version = parsed
        .get("version")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "php.net releases API returned no `version` field".to_string())?;
    let ok = version.starts_with(&format!("{minor}."))
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if !ok {
        return Err(format!(
            "php.net releases API returned version {version:?} for minor {minor:?}; refusing to guess"
        ));
    }
    Ok(version.to_string())
}

/// The official PHP Windows NTS zip name, e.g.
/// `php-8.3.37-nts-Win32-vs16-x64.zip`.
pub fn php_zip_filename(full_version: &str, vs_tag: &str) -> String {
    format!("php-{full_version}-nts-Win32-{vs_tag}-x64.zip")
}

/// Extract the zip's SHA-256 from its SBOM (`.cdx.json`), after
/// cross-checking the SBOM properties against the request: the
/// file name, the compiler tag, `nts` thread safety, and `x64`
/// architecture must all match, or the SBOM belongs to a different
/// build and the download is refused.
pub fn parse_php_sbom(
    sbom_json: &str,
    expected_filename: &str,
    expected_vs: &str,
) -> Result<String, String> {
    let parsed: serde_json::Value = serde_json::from_str(sbom_json)
        .map_err(|error| format!("PHP SBOM is not valid JSON: {error}"))?;
    let component = parsed
        .get("metadata")
        .and_then(|metadata| metadata.get("component"))
        .ok_or_else(|| "PHP SBOM has no metadata.component".to_string())?;
    let properties = component
        .get("properties")
        .and_then(|properties| properties.as_array())
        .ok_or_else(|| "PHP SBOM component has no properties array".to_string())?;
    let property = |name: &str| -> Option<&str> {
        properties.iter().find_map(|property| {
            let is_name = property.get("name").and_then(|value| value.as_str()) == Some(name);
            if is_name { property.get("value").and_then(|value| value.as_str()) } else { None }
        })
    };
    let checks = [
        ("artifact-file-name", expected_filename),
        ("artifact-compiler", expected_vs),
        ("thread-safety", "nts"),
        ("architecture", "x64"),
    ];
    for (name, expected) in checks {
        match property(name) {
            Some(actual) if actual == expected => {}
            Some(actual) => {
                return Err(format!(
                    "PHP SBOM {name} is {actual:?}, expected {expected:?}; refusing a build that does not match the request"
                ));
            }
            None => {
                return Err(format!("PHP SBOM is missing property {name}; refusing to verify"));
            }
        }
    }
    let hashes = component
        .get("hashes")
        .and_then(|hashes| hashes.as_array())
        .ok_or_else(|| "PHP SBOM component has no hashes array".to_string())?;
    for hash in hashes {
        let is_sha256 = hash.get("alg").and_then(|value| value.as_str()) == Some("SHA-256");
        if is_sha256 {
            let content = hash
                .get("content")
                .and_then(|value| value.as_str())
                .ok_or_else(|| "PHP SBOM SHA-256 hash has no content".to_string())?;
            if content.len() == 64 && content.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(content.to_ascii_lowercase());
            }
            return Err(format!("PHP SBOM SHA-256 hash is malformed: {content:?}"));
        }
    }
    Err("PHP SBOM has no SHA-256 hash".to_string())
}

/// SHA-256 of a byte slice, lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Verify a file's SHA-256 against an expected digest, streamed so
/// a 256 MB archive is never held in memory. On mismatch the file
/// is left in place (the caller deletes it); the error names both
/// digests so a bad download is distinguishable from a wrong
/// expectation.
pub fn verify_file_sha256(path: &Path, expected: &str) -> Result<(), String> {
    let file = fs::File::open(path)
        .map_err(|error| format!("cannot open {} for verification: {error}", path.display()))?;
    let mut reader = io::BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|error| format!("cannot read {} for verification: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let actual = hex::encode(hasher.finalize());
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(format!(
            "SHA-256 mismatch for {}: expected {expected}, got {actual}; the download may be corrupt or tampered with, refusing to install",
            path.display()
        ))
    }
}

/// Reject an archive entry name that would escape the destination:
/// absolute paths, `..` components (either separator), and Windows
/// drive letters. A rejected name fails the whole install.
pub fn check_zip_slip(name: &str) -> Result<(), String> {
    let is_absolute = name.starts_with('/') || name.starts_with('\\');
    let has_drive =
        name.len() >= 2 && name.as_bytes()[0].is_ascii_alphabetic() && name.as_bytes()[1] == b':';
    let has_parent = name.split(['/', '\\']).any(|part| part == "..");
    if is_absolute || has_drive || has_parent {
        return Err(format!(
            "archive entry {name:?} would escape the install directory; refusing to extract"
        ));
    }
    Ok(())
}

/// The single top-level directory every entry lives under, if
/// there is one (Node archives: `node-v22.23.5-linux-x64/`). The
/// install strips it, so the install dir holds `bin/` directly.
/// Returns `None` when entries disagree (PHP zips: files at the
/// root) or when any entry is a bare file at the root.
fn single_root_dir(names: &[PathBuf]) -> Option<PathBuf> {
    let first = names.first()?.components().next()?.as_os_str().to_owned();
    let mut any_nested = false;
    for name in names {
        let mut components = name.components();
        if components.next().map(|c| c.as_os_str()) != Some(first.as_os_str()) {
            return None;
        }
        if components.next().is_some() {
            any_nested = true;
        }
    }
    // A bare file at the root (or an archive of one file) has
    // nothing to strip: stripping it would leave an empty path.
    if !any_nested {
        return None;
    }
    Some(PathBuf::from(first))
}

/// Strip the single root dir from an entry path, if one was found.
fn strip_root(path: &Path, root: &Option<PathBuf>) -> PathBuf {
    match root {
        Some(root) => {
            path.strip_prefix(root).map(|p| p.to_path_buf()).unwrap_or_else(|_| path.to_path_buf())
        }
        None => path.to_path_buf(),
    }
}

/// Resolve `rel` (a path inside the extraction, after root
/// stripping) against `dest`, following symlinks that already
/// exist on disk (created by earlier entries). Returns the real
/// absolute path the entry would land on, or an error when it
/// would escape `dest`. A symlink target is resolved the same
/// way, so a chain of links cannot smuggle a `..` past a lexical
/// check: each hop is re-resolved from scratch, and loops are
/// cut off at the kernel's ELOOP bound.
fn resolve_extraction_path(dest: &Path, rel: &Path) -> Result<PathBuf, String> {
    let dest_canon = fs::canonicalize(dest).map_err(|error| {
        format!("cannot resolve the install directory {}: {error}", dest.display())
    })?;
    let mut work: Vec<String> = rel
        .components()
        .map(|component| match component {
            std::path::Component::Normal(name) => Ok(name.to_string_lossy().into_owned()),
            std::path::Component::CurDir => Ok(".".to_string()),
            std::path::Component::ParentDir => Ok("..".to_string()),
            _ => Err(format!("archive entry {rel:?} is not a relative path; refusing to extract")),
        })
        .collect::<Result<_, _>>()?;
    let mut current = dest_canon.clone();
    let mut followed = 0usize;
    let mut idx = 0;
    while idx < work.len() {
        let component = work[idx].clone();
        if component == "." {
            idx += 1;
            continue;
        }
        if component == ".." {
            if !current.pop() || !current.starts_with(&dest_canon) {
                return Err(format!(
                    "archive entry {rel:?} would escape the install directory; refusing to extract"
                ));
            }
            idx += 1;
            continue;
        }
        current.push(&component);
        if let Ok(target) = fs::read_link(&current) {
            followed += 1;
            if followed > MAX_SYMLINK_FOLLOWS {
                return Err(format!(
                    "archive entry {rel:?} follows more than {MAX_SYMLINK_FOLLOWS} symlinks; refusing to extract"
                ));
            }
            let base =
                current.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| dest_canon.clone());
            let joined = if target.is_absolute() { target } else { base.join(target) };
            let resolved = crate::lexical_normalize(&joined);
            if !resolved.starts_with(&dest_canon) {
                return Err(format!(
                    "archive entry {rel:?} would escape the install directory through a symlink; refusing to extract"
                ));
            }
            // Re-resolve from the start: the target may itself
            // contain symlinks, and the remaining components
            // apply after it.
            let mut new_work: Vec<String> = resolved
                .strip_prefix(&dest_canon)
                .unwrap_or(&resolved)
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            new_work.extend(work[idx + 1..].iter().cloned());
            work = new_work;
            current = dest_canon.clone();
            idx = 0;
            continue;
        }
        idx += 1;
    }
    if !current.starts_with(&dest_canon) {
        return Err(format!(
            "archive entry {rel:?} would escape the install directory; refusing to extract"
        ));
    }
    Ok(current)
}

/// Extract a zip archive into `dest`, with zip-slip protection, the
/// single root dir stripped, and Unix permissions restored from the
/// entries that carry them. Symlink entries are created as
/// symlinks (Unix only) when their target resolves inside `dest`,
/// like the tar extractor; anything else is refused.
pub(crate) fn extract_zip(archive: &Path, dest: &Path) -> Result<(), String> {
    extract_zip_with_limits(archive, dest, MAX_EXTRACTED_BYTES, MAX_EXTRACT_ENTRIES)
}

pub(crate) fn extract_zip_with_limits(
    archive: &Path,
    dest: &Path,
    max_bytes: u64,
    max_entries: usize,
) -> Result<(), String> {
    let file = fs::File::open(archive)
        .map_err(|error| format!("cannot open {}: {error}", archive.display()))?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|error| format!("{} is not a valid zip archive: {error}", archive.display()))?;
    let mut names = Vec::new();
    // Declared sizes are checked up front; the actual bytes are
    // counted again while writing, so a lying header cannot
    // smuggle a bomb past the declared total.
    let mut declared: u64 = 0;
    for index in 0..zip.len() {
        let entry = zip
            .by_index(index)
            .map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
        let name = entry.enclosed_name().ok_or_else(|| {
            format!("zip entry {} is not a safe path; refusing to extract", entry.name())
        })?;
        if names.len() >= max_entries {
            return Err(format!(
                "zip archive has more than {max_entries} entries; refusing to extract"
            ));
        }
        if !entry.is_dir() {
            declared += entry.size();
            if declared > max_bytes {
                return Err(format!(
                    "zip archive extracts to more than {max_bytes} bytes; refusing to extract"
                ));
            }
        }
        names.push(name);
    }
    let root = single_root_dir(&names);
    let mut written: u64 = 0;
    for index in 0..zip.len() {
        let mut entry = zip
            .by_index(index)
            .map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
        let name = entry.enclosed_name().ok_or_else(|| {
            format!("zip entry {} is not a safe path; refusing to extract", entry.name())
        })?;
        check_zip_slip(&name.to_string_lossy())?;
        let rel = strip_root(&name, &root);
        let is_symlink = entry.unix_mode().is_some_and(|mode| mode & 0o170000 == 0o120000);
        if entry.is_dir() {
            let out = resolve_extraction_path(dest, &rel)?;
            fs::create_dir_all(&out)
                .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
        } else if is_symlink {
            // The entry content is the link target.
            let mut target = String::new();
            entry
                .read_to_string(&mut target)
                .map_err(|error| format!("cannot read zip symlink {}: {error}", name.display()))?;
            let target_path = PathBuf::from(target.trim_end_matches(['\r', '\n']));
            let link_dir = rel.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            // The target must resolve inside `dest`, with
            // symlinks created by earlier entries taken into
            // account.
            resolve_extraction_path(dest, &link_dir.join(&target_path))?;
            let out = resolve_extraction_path(dest, &rel)?;
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target_path, &out)
                .map_err(|error| format!("cannot create symlink {}: {error}", out.display()))?;
            #[cfg(not(unix))]
            {
                let _ = target_path;
                return Err(format!(
                    "zip symlink {} cannot be extracted on this platform; refusing to install",
                    name.display()
                ));
            }
        } else {
            let parent_rel = rel.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let parent = resolve_extraction_path(dest, &parent_rel)?;
            fs::create_dir_all(&parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            // A symlink left by an earlier entry at this path is
            // unlinked, not written through: the entry lands as a
            // fresh file at its own path.
            let out = dest.join(&rel);
            if fs::symlink_metadata(&out).is_ok_and(|meta| meta.file_type().is_symlink()) {
                fs::remove_file(&out).map_err(|error| {
                    format!("cannot replace symlink {}: {error}", out.display())
                })?;
            }
            let mut out_file = fs::File::create(&out)
                .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
            let bytes = io::copy(&mut entry, &mut out_file)
                .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
            written += bytes;
            if written > max_bytes {
                return Err(format!(
                    "zip archive extracts to more than {max_bytes} bytes; refusing to extract"
                ));
            }
            #[cfg(unix)]
            if let Some(mode) = entry.unix_mode() {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out, fs::Permissions::from_mode(mode & 0o777));
            }
        }
    }
    Ok(())
}

/// Extract a `.tar.gz` archive into `dest`, with the same
/// protections as `extract_zip`. Symlinks are only created when
/// their target resolves inside the destination (Node archives
/// ship `bin/npm` symlinks pointing at `../lib/...`, which stays
/// inside); hard links and other special entries are refused.
/// The target check resolves symlinks created by earlier entries,
/// so a link in the path cannot smuggle a `..` past the check
/// (`d/m -> ..`, then `d/m/y -> ../../evil` is refused).
pub(crate) fn extract_tar_gz(archive: &Path, dest: &Path) -> Result<(), String> {
    extract_tar_gz_with_limits(archive, dest, MAX_EXTRACTED_BYTES, MAX_EXTRACT_ENTRIES)
}

pub(crate) fn extract_tar_gz_with_limits(
    archive: &Path,
    dest: &Path,
    max_bytes: u64,
    max_entries: usize,
) -> Result<(), String> {
    extract_tar_with_limits(archive, dest, max_bytes, max_entries, "tar.gz", |file| {
        GzDecoder::new(file)
    })
}

/// Extract a `.tar.xz` archive into `dest`, with the same
/// limits and guards as `extract_tar_gz_with_limits`. The
/// Linux MySQL archive is xz-compressed; the decoder is pure
/// Rust (`lzma-rust2`, no system liblzma), so the extraction
/// works the same on every platform.
pub(crate) fn extract_tar_xz_with_limits(
    archive: &Path,
    dest: &Path,
    max_bytes: u64,
    max_entries: usize,
) -> Result<(), String> {
    extract_tar_with_limits(archive, dest, max_bytes, max_entries, "tar.xz", |file| {
        XzReader::new(file, false)
    })
}

/// Shared tar extraction: two passes over the archive (first
/// pass collects entries and enforces the budgets, second
/// pass writes), one root dir stripped, zip-slip and
/// symlink-escape guards. The decoder is supplied by the
/// caller so `.tar.gz` and `.tar.xz` share the logic.
fn extract_tar_with_limits<D: Read>(
    archive: &Path,
    dest: &Path,
    max_bytes: u64,
    max_entries: usize,
    label: &str,
    decoder: impl Fn(fs::File) -> D,
) -> Result<(), String> {
    let file = fs::File::open(archive)
        .map_err(|error| format!("cannot open {}: {error}", archive.display()))?;
    let mut tar = tar::Archive::new(decoder(file));
    let entries = tar.entries().map_err(|error| {
        format!("{} is not a valid {label} archive: {error}", archive.display())
    })?;
    let mut names = Vec::new();
    let mut raw_entries: Vec<(PathBuf, tar::EntryType, Option<PathBuf>)> = Vec::new();
    let mut declared: u64 = 0;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
        let path = entry
            .path()
            .map_err(|error| format!("tar entry has an unreadable path: {error}"))?
            .to_path_buf();
        check_zip_slip(&path.to_string_lossy())?;
        if raw_entries.len() >= max_entries {
            return Err(format!(
                "{label} archive has more than {max_entries} entries; refusing to extract"
            ));
        }
        if entry.header().entry_type().is_file() {
            declared += entry
                .header()
                .size()
                .map_err(|error| format!("tar entry has an unreadable size: {error}"))?;
            if declared > max_bytes {
                return Err(format!(
                    "{label} archive extracts to more than {max_bytes} bytes; refusing to extract"
                ));
            }
        }
        let link = if entry.header().entry_type().is_symlink() {
            Some(
                entry
                    .link_name()
                    .map_err(|error| {
                        format!("tar symlink {path:?} has an unreadable target: {error}")
                    })?
                    .ok_or_else(|| format!("tar symlink {path:?} has no target"))?
                    .to_path_buf(),
            )
        } else {
            None
        };
        names.push(path.clone());
        raw_entries.push((path, entry.header().entry_type(), link));
    }
    let root = single_root_dir(&names);
    // Re-open: `entries()` borrows the archive, and extraction
    // needs a second pass over the same stream.
    let file = fs::File::open(archive)
        .map_err(|error| format!("cannot open {}: {error}", archive.display()))?;
    let mut tar = tar::Archive::new(decoder(file));
    let entries = tar.entries().map_err(|error| {
        format!("{} is not a valid {label} archive: {error}", archive.display())
    })?;
    let mut written: u64 = 0;
    for (entry, (path, entry_type, link)) in entries.zip(raw_entries) {
        let mut entry =
            entry.map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
        let rel = strip_root(&path, &root);
        if entry_type.is_dir() {
            let out = resolve_extraction_path(dest, &rel)?;
            fs::create_dir_all(&out)
                .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
        } else if entry_type.is_file() {
            written += entry
                .header()
                .size()
                .map_err(|error| format!("tar entry has an unreadable size: {error}"))?;
            if written > max_bytes {
                return Err(format!(
                    "{label} archive extracts to more than {max_bytes} bytes; refusing to extract"
                ));
            }
            let parent_rel = rel.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let parent = resolve_extraction_path(dest, &parent_rel)?;
            fs::create_dir_all(&parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            let out = dest.join(&rel);
            if fs::symlink_metadata(&out).is_ok_and(|meta| meta.file_type().is_symlink()) {
                fs::remove_file(&out).map_err(|error| {
                    format!("cannot replace symlink {}: {error}", out.display())
                })?;
            }
            entry
                .unpack(&out)
                .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
        } else if entry_type.is_symlink() {
            let target = link.unwrap_or_default();
            let link_dir = rel.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            // The target must resolve inside `dest`, with
            // symlinks created by earlier entries taken into
            // account.
            resolve_extraction_path(dest, &link_dir.join(&target))?;
            let out = resolve_extraction_path(dest, &rel)?;
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &out)
                .map_err(|error| format!("cannot create symlink {}: {error}", out.display()))?;
            #[cfg(not(unix))]
            {
                let _ = target;
                return Err(format!(
                    "tar symlink {path:?} cannot be extracted on this platform; refusing to install"
                ));
            }
        } else {
            return Err(format!(
                "tar entry {path:?} has unsupported type {entry_type:?}; refusing to extract"
            ));
        }
    }
    Ok(())
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique suffix for temp files and dirs (pid + nanoseconds +
/// a counter), so two concurrent installs of the same version
/// never share a temp path.
pub(crate) fn unique_suffix() -> String {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}-{n}", std::process::id())
}

/// Probe an install dir for a working binary of `runtime` and
/// return the version it reports. Detection reuses the hardened
/// probe (`probe_runtime_version`: 5s deadline, process-group
/// kill, one retry on a transient failure), so a corrupt binary
/// cannot hang the install.
fn probe_installed(runtime: &str, source: &str, dir: &Path) -> Result<String, String> {
    let bin_dir = bin_dir_for_install(source, runtime, dir);
    match probe_runtime_version(runtime, &bin_dir) {
        Ok(Some(version)) => Ok(version),
        // No binary at all: the old message, unchanged.
        Ok(None) => Err(format!(
            "the installed {runtime} binary at {} did not report a version; the archive may be corrupt",
            bin_dir.display()
        )),
        // The binary is there but the probe failed (F13): name the
        // reason instead of hiding it behind the corrupt-archive
        // guess, so a transient failure reads as one.
        Err(error) => Err(format!(
            "the installed {runtime} binary at {} did not report a version ({error}); the archive may be corrupt",
            bin_dir.display()
        )),
    }
}

/// A pending archive install (finding #25, PR-B): written to disk
/// before the atomic rename into place, deleted once the registry
/// row is durable. A crash between the rename and the row leaves
/// the directory without a row; the marker is what distinguishes
/// that orphan from a properly registered install, so a reinstall
/// can adopt it instead of refusing "already installed".
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingInstall {
    pub runtime: String,
    pub version: String,
    pub source: String,
}

/// Directory holding pending-install markers:
/// `<config_dir>/runtimes/.pending/`.
fn pending_marker_dir(config_dir: &Path) -> PathBuf {
    runtimes_root(config_dir).join(".pending")
}

fn pending_marker_path(config_dir: &Path, runtime: &str, version: &str) -> PathBuf {
    pending_marker_dir(config_dir).join(format!("{runtime}-{version}.json"))
}

/// Persist a pending install before the rename. Written via a
/// temp file + rename, so a partially written marker never parses
/// as a real one. A temp file left by a crash after the write holds
/// valid JSON, which is why discovery (`read_pending_installs`)
/// only reads `.json` files. A write failure is a hard install
/// error: proceeding without the marker would silently reopen the
/// #25 gap.
pub fn write_pending_install(
    config_dir: &Path,
    runtime: &str,
    version: &str,
    source: &str,
) -> Result<(), String> {
    let dir = pending_marker_dir(config_dir);
    fs::create_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let pending = PendingInstall {
        runtime: runtime.to_string(),
        version: version.to_string(),
        source: source.to_string(),
    };
    let body = serde_json::to_string(&pending)
        .map_err(|error| format!("cannot encode pending install: {error}"))?;
    let tmp = dir.join(format!(".{runtime}-{version}-{}.tmp", unique_suffix()));
    fs::write(&tmp, body).map_err(|error| format!("cannot write {}: {error}", tmp.display()))?;
    fs::rename(&tmp, pending_marker_path(config_dir, runtime, version)).map_err(|error| {
        let _ = fs::remove_file(&tmp);
        format!("cannot write pending install marker: {error}")
    })?;
    Ok(())
}

/// Delete a pending marker. Best-effort: a missing marker is not
/// an error, and a failed delete never fails the install.
pub fn clear_pending_install(config_dir: &Path, runtime: &str, version: &str) {
    let _ = fs::remove_file(pending_marker_path(config_dir, runtime, version));
}

/// Read one pending marker. `None` when there is no marker or it
/// does not parse: a corrupt marker is never trusted.
pub fn read_pending_install(
    config_dir: &Path,
    runtime: &str,
    version: &str,
) -> Option<PendingInstall> {
    let body = fs::read_to_string(pending_marker_path(config_dir, runtime, version)).ok()?;
    serde_json::from_str(&body).ok()
}

/// Whether a pending marker file exists for this install,
/// regardless of whether it parses. Existence is the provenance
/// signal: herd is the only writer of this file and it writes
/// atomically (temp file + rename), so a file at this path proves
/// herd's own flow owns the directory even if the content was
/// damaged afterwards. Parseability is only needed where the
/// marker's content is read (`read_pending_install`,
/// `read_pending_installs`).
pub fn pending_marker_exists(config_dir: &Path, runtime: &str, version: &str) -> bool {
    pending_marker_path(config_dir, runtime, version).is_file()
}

/// All pending markers, skipping ones that do not parse. Only
/// canonical `.json` files are read: a crash after writing the
/// temp file leaves a `.tmp` with valid JSON, and treating it as
/// pending would re-adopt the orphan on every startup.
pub fn read_pending_installs(config_dir: &Path) -> Vec<PendingInstall> {
    let dir = pending_marker_dir(config_dir);
    let Ok(entries) = fs::read_dir(&dir) else { return Vec::new() };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if entry.path().extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let Ok(body) = fs::read_to_string(entry.path()) else { continue };
        if let Ok(pending) = serde_json::from_str::<PendingInstall>(&body) {
            out.push(pending);
        }
    }
    out
}

/// Adopt one pending install: the directory must exist and its
/// binary must report the marker's version. `Ok(None)` means the
/// directory is gone (the install never finished). `Err` means the
/// directory is there but corrupt or the wrong version: the marker
/// is left in place so the reinstall path can refuse with a clear
/// message. The marker is NOT cleared here: the caller clears it
/// only after the registry row is durable, so a crash between
/// adoption and the row leaves the marker for the next reconcile.
fn try_adopt_pending(
    config_dir: &Path,
    pending: &PendingInstall,
) -> Result<Option<Installed>, String> {
    let dir = install_dir(config_dir, &pending.runtime, &pending.version);
    if !dir.exists() {
        return Ok(None);
    }
    let source = match pending.source.as_str() {
        SOURCE_NODE_ARCHIVE => SOURCE_NODE_ARCHIVE,
        SOURCE_PHP_ZIP => SOURCE_PHP_ZIP,
        other => {
            return Err(format!(
                "the orphaned {} {} install at {} has an unknown source {other:?}; remove the directory by hand and reinstall",
                pending.runtime,
                pending.version,
                dir.display()
            ));
        }
    };
    match probe_installed(&pending.runtime, source, &dir) {
        Ok(probed) if probed == pending.version => Ok(Some(Installed {
            runtime: pending.runtime.clone(),
            version: pending.version.clone(),
            path: dir,
            source,
        })),
        Ok(probed) => Err(format!(
            "the orphaned {} {} install at {} reports version {probed}; remove the directory by hand and reinstall",
            pending.runtime,
            pending.version,
            dir.display()
        )),
        Err(error) => Err(format!(
            "the orphaned {} {} install at {} could not be probed ({error}); remove the directory by hand and reinstall",
            pending.runtime,
            pending.version,
            dir.display()
        )),
    }
}

/// Adopt an orphaned install on reinstall (finding #25): when the
/// final directory already exists and a pending marker says the
/// install never reached the registry, probe the directory and
/// return it without re-downloading, so the caller records the
/// row. `Ok(None)` means there is no marker: the directory is a
/// registered install (or an orphan from before markers existed)
/// and the caller refuses as before.
fn adopt_orphan_install(
    config_dir: &Path,
    runtime: &str,
    version: &str,
) -> Result<Option<Installed>, String> {
    let Some(pending) = read_pending_install(config_dir, runtime, version) else {
        return Ok(None);
    };
    match try_adopt_pending(config_dir, &pending)? {
        Some(installed) => {
            // Do NOT clear the marker here: the caller
            // (`record_installed`) clears it only once the
            // registry row is durable. Clearing it now would
            // reopen the #25 gap for a crash between the
            // adoption and the row write (orphan with no
            // marker, no row, and no recovery).
            Ok(Some(installed))
        }
        None => {
            clear_pending_install(config_dir, runtime, version);
            Ok(None)
        }
    }
}

/// Reconcile pending installs at daemon startup (finding #25): an
/// orphaned directory whose binary reports the marker's version
/// gets its registry row; a marker whose directory is gone is
/// deleted; a corrupt orphan is left for the reinstall path to
/// refuse clearly. Best-effort: a failed row write leaves the
/// marker for the next startup, and never fails daemon startup.
pub fn reconcile_pending_installs(config_dir: &Path, store: &mut StateStore) {
    for pending in read_pending_installs(config_dir) {
        match try_adopt_pending(config_dir, &pending) {
            Ok(Some(installed)) => {
                // Round 1 PR #35: a PHP row must never be recorded
                // without composer.phar. The phar is provisioned
                // by the install handler, after the PHP install
                // itself; if that step failed, the marker stays
                // and the retry adopts the directory and provisions
                // the phar. Recording the row here would report
                // PHP as installed while `herd composer` has
                // nothing to run. (The check is existence only:
                // a placed phar always matched the publisher
                // digest when it was placed.)
                if installed.runtime == "php" && !composer_phar_path(config_dir).is_file() {
                    continue;
                }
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
                if store.apply(|s| s.set_runtime_install(row)).is_ok() {
                    clear_pending_install(config_dir, &pending.runtime, &pending.version);
                }
            }
            Ok(None) => {
                clear_pending_install(config_dir, &pending.runtime, &pending.version);
            }
            Err(_) => {}
        }
    }
}

/// Download, verify, extract, and probe a Node.js install, then
/// atomically rename it into `<config_dir>/runtimes/node/<full>`.
/// The caller records the registry row only after this returns
/// `Ok`. A failure deletes the temp archive and temp dir.
pub fn install_node(
    config_dir: &Path,
    requested: &str,
    urls: &InstallUrls,
    http: &dyn HttpClient,
) -> Result<Installed, String> {
    let index = http.fetch_bytes(
        &format!("{}/index.json", urls.node_dist),
        MAX_METADATA_BYTES,
        METADATA_TIMEOUT,
    )?;
    let index = String::from_utf8(index)
        .map_err(|_| "nodejs.org index.json is not valid UTF-8".to_string())?;
    let full = resolve_node_version(&index, requested)?;
    let (os, arch) = current_platform();
    let filename = node_archive_filename(&full, os, arch)?;
    let dir = install_dir(config_dir, "node", &full);
    if dir.exists() {
        // Finding #25: an orphaned directory (a crash between the
        // rename and the registry row) is adopted here instead of
        // refused, so the caller records the row.
        if let Some(installed) = adopt_orphan_install(config_dir, "node", &full)? {
            return Ok(installed);
        }
        return Err(format!(
            "Node.js {full} is already installed at {}; run `runtimes.uninstall` first",
            dir.display()
        ));
    }
    let root = runtimes_root(config_dir);
    fs::create_dir_all(&root)
        .map_err(|error| format!("cannot create {}: {error}", root.display()))?;
    let archive_path = root.join(format!(".node-{full}-{}.download", unique_suffix()));
    let cleanup_archive = |path: &Path| {
        let _ = fs::remove_file(path);
    };
    let archive_url = format!("{}/v{full}/{filename}", urls.node_dist);
    if let Err(error) =
        http.fetch_file(&archive_url, &archive_path, MAX_ARCHIVE_BYTES, DOWNLOAD_TIMEOUT)
    {
        cleanup_archive(&archive_path);
        return Err(error);
    }
    let shasums = http
        .fetch_bytes(
            &format!("{}/v{full}/SHASUMS256.txt", urls.node_dist),
            MAX_METADATA_BYTES,
            METADATA_TIMEOUT,
        )
        .inspect_err(|_| cleanup_archive(&archive_path))?;
    let shasums = String::from_utf8(shasums).map_err(|_| {
        cleanup_archive(&archive_path);
        "nodejs.org SHASUMS256.txt is not valid UTF-8".to_string()
    })?;
    let expected =
        parse_shasums(&shasums, &filename).inspect_err(|_| cleanup_archive(&archive_path))?;
    if let Err(error) = verify_file_sha256(&archive_path, &expected) {
        cleanup_archive(&archive_path);
        return Err(error);
    }
    let tmp_dir = root.join(format!(".node-{full}-{}.tmp", unique_suffix()));
    let extracted = (|| -> Result<(), String> {
        fs::create_dir_all(&tmp_dir)
            .map_err(|error| format!("cannot create {}: {error}", tmp_dir.display()))?;
        if filename.ends_with(".zip") {
            extract_zip(&archive_path, &tmp_dir)?;
        } else {
            extract_tar_gz(&archive_path, &tmp_dir)?;
        }
        let probed = probe_installed("node", SOURCE_NODE_ARCHIVE, &tmp_dir)?;
        if probed != full {
            return Err(format!(
                "the downloaded Node.js reports version {probed}, expected {full}; refusing to install a build that does not match the request"
            ));
        }
        if dir.exists() {
            return Err(format!(
                "Node.js {full} was installed by another install while this one ran; refusing to overwrite {}",
                dir.display()
            ));
        }
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
        }
        // Finding #25: persist the pending install before the
        // rename, so a crash before the registry row leaves a
        // marker the reinstall (or the next startup) can adopt.
        write_pending_install(config_dir, "node", &full, SOURCE_NODE_ARCHIVE)?;
        fs::rename(&tmp_dir, &dir)
            .map_err(|error| format!("cannot move {} into place: {error}", tmp_dir.display()))?;
        Ok(())
    })();
    cleanup_archive(&archive_path);
    if let Err(error) = extracted {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(error);
    }
    Ok(Installed {
        runtime: "node".to_string(),
        version: full,
        path: dir,
        source: SOURCE_NODE_ARCHIVE,
    })
}

/// Download, verify, extract, and probe a PHP Windows install,
/// then atomically rename it into
/// `<config_dir>/runtimes/php/<full>`. The `php.ini-development`
/// shipped in the zip is copied to `php.ini` when no `php.ini`
/// exists yet (design decision Q7: no per-version php.ini, just
/// the development default so PHP starts).
pub fn install_php_windows(
    config_dir: &Path,
    requested: &str,
    urls: &InstallUrls,
    http: &dyn HttpClient,
) -> Result<Installed, String> {
    let minor = minor_of(requested);
    let full = if requested.split('.').count() == 2 {
        let body = http.fetch_bytes(
            &format!("{}&version={minor}", urls.php_releases_api),
            MAX_METADATA_BYTES,
            METADATA_TIMEOUT,
        )?;
        let body = String::from_utf8(body)
            .map_err(|_| "php.net releases API returned invalid UTF-8".to_string())?;
        resolve_php_patch(&body, &minor)?
    } else {
        requested.to_string()
    };
    let vs = php_vs_tag(&minor_of(&full)).ok_or_else(|| {
        format!(
            "PHP {full} has no Windows VS toolchain in the catalog; supported minors are 8.1-8.5"
        )
    })?;
    let filename = php_zip_filename(&full, vs);
    let dir = install_dir(config_dir, "php", &full);
    if dir.exists() {
        // Finding #25: adopt an orphaned directory (see
        // `install_node`).
        if let Some(installed) = adopt_orphan_install(config_dir, "php", &full)? {
            return Ok(installed);
        }
        // Round 1 PR #35: a directory that probes to the
        // requested version is adopted even without a marker
        // (a PHP install from before markers existed, or a
        // registered install being re-run). The caller then
        // provisions composer.phar and upserts the registry
        // row, so reinstalling an existing PHP is the recovery
        // for a missing phar instead of an error. A directory
        // that probes to another version is still refused as
        // before; a directory whose probe fails (F13) reports
        // the probe error, which names the transient cause and
        // is retryable, instead of the misleading
        // "already installed".
        match probe_installed("php", SOURCE_PHP_ZIP, &dir) {
            Ok(probed) if probed == full => {
                return Ok(Installed {
                    runtime: "php".to_string(),
                    version: full,
                    path: dir,
                    source: SOURCE_PHP_ZIP,
                });
            }
            Ok(_) => {
                return Err(format!(
                    "PHP {full} is already installed at {}; run `runtimes.uninstall` first",
                    dir.display()
                ));
            }
            Err(error) => return Err(error),
        }
    }
    let root = runtimes_root(config_dir);
    fs::create_dir_all(&root)
        .map_err(|error| format!("cannot create {}: {error}", root.display()))?;
    let archive_path = root.join(format!(".php-{full}-{}.download", unique_suffix()));
    let cleanup_archive = |path: &Path| {
        let _ = fs::remove_file(path);
    };
    let zip_url = format!("{}/{}", urls.php_downloads, filename);
    if let Err(error) =
        http.fetch_file(&zip_url, &archive_path, MAX_ARCHIVE_BYTES, DOWNLOAD_TIMEOUT)
    {
        cleanup_archive(&archive_path);
        return Err(error);
    }
    let sbom = http
        .fetch_bytes(&format!("{zip_url}.cdx.json"), MAX_METADATA_BYTES, METADATA_TIMEOUT)
        .inspect_err(|_| cleanup_archive(&archive_path))?;
    let sbom = String::from_utf8(sbom).map_err(|_| {
        cleanup_archive(&archive_path);
        "PHP SBOM is not valid UTF-8".to_string()
    })?;
    let expected =
        parse_php_sbom(&sbom, &filename, vs).inspect_err(|_| cleanup_archive(&archive_path))?;
    if let Err(error) = verify_file_sha256(&archive_path, &expected) {
        cleanup_archive(&archive_path);
        return Err(error);
    }
    let tmp_dir = root.join(format!(".php-{full}-{}.tmp", unique_suffix()));
    let extracted = (|| -> Result<(), String> {
        fs::create_dir_all(&tmp_dir)
            .map_err(|error| format!("cannot create {}: {error}", tmp_dir.display()))?;
        extract_zip(&archive_path, &tmp_dir)?;
        let development_ini = tmp_dir.join("php.ini-development");
        let ini = tmp_dir.join("php.ini");
        if development_ini.exists() && !ini.exists() {
            fs::copy(&development_ini, &ini).map_err(|error| {
                format!("cannot copy {} to {}: {error}", development_ini.display(), ini.display())
            })?;
        }
        let probed = probe_installed("php", SOURCE_PHP_ZIP, &tmp_dir)?;
        if probed != full {
            return Err(format!(
                "the downloaded PHP reports version {probed}, expected {full}; refusing to install a build that does not match the request"
            ));
        }
        if dir.exists() {
            return Err(format!(
                "PHP {full} was installed by another install while this one ran; refusing to overwrite {}",
                dir.display()
            ));
        }
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
        }
        // Finding #25: persist the pending install before the
        // rename (see `install_node`).
        write_pending_install(config_dir, "php", &full, SOURCE_PHP_ZIP)?;
        fs::rename(&tmp_dir, &dir)
            .map_err(|error| format!("cannot move {} into place: {error}", tmp_dir.display()))?;
        Ok(())
    })();
    cleanup_archive(&archive_path);
    if let Err(error) = extracted {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(error);
    }
    Ok(Installed { runtime: "php".to_string(), version: full, path: dir, source: SOURCE_PHP_ZIP })
}

/// The PHP version `dnf list <package>` says it would install, if
/// it can be read from the listing: the first line whose package
/// column is `php.<arch>` contributes its version column
/// (`8.3.14-1.fc40` -> `8.3.14`). The Available section wins; the
/// Installed section is the fallback when no update is listed (in
/// that case the installed version is what an install would leave
/// in place).
fn dnf_list_candidate_version(listing: &str) -> Option<String> {
    let mut available: Option<String> = None;
    let mut installed: Option<String> = None;
    let mut in_available = false;
    for line in listing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Available Packages") {
            in_available = true;
            continue;
        }
        if trimmed.starts_with("Installed Packages") {
            in_available = false;
            continue;
        }
        let mut columns = trimmed.split_whitespace();
        let name = columns.next().unwrap_or("");
        let Some(arch) = name.strip_prefix("php.") else { continue };
        if arch.is_empty() {
            continue;
        }
        let version_release = columns.next().unwrap_or("");
        let version = version_release.split('-').next().unwrap_or("");
        let Some(parsed) = extract_version(version) else { continue };
        if in_available {
            available = Some(parsed);
        } else {
            installed = Some(parsed);
        }
    }
    available.or(installed)
}

/// Install PHP through the OS package manager (Homebrew on macOS,
/// apt or dnf on Linux). No binary is downloaded by the daemon:
/// the manager fetches it from the OS repositories. Runs without
/// `sudo`: when the manager needs privileges it fails, and the
/// error tells the operator the exact command to run by hand.
/// On success the installed version is probed (at the formula
/// prefix on Homebrew, from PATH otherwise), and the row points
/// at the directory holding the binary.
pub fn install_php_system(
    requested: &str,
    manager: SystemManager,
    package: &str,
) -> Result<Installed, String> {
    let (program, args, manual): (&str, Vec<&str>, String) = match manager {
        SystemManager::Brew => {
            ("brew", vec!["install", package], format!("brew install {package}"))
        }
        SystemManager::Apt => (
            "apt-get",
            vec!["install", "-y", package],
            format!("sudo apt-get install -y {package}"),
        ),
        SystemManager::Dnf => {
            ("dnf", vec!["install", "-y", package], format!("sudo dnf install -y {package}"))
        }
    };
    // Resolve the manager through the same PATH the daemon uses
    // for detection (and that tests override), instead of the
    // process PATH `Command::new` would search on its own.
    let program_path = find_program(program, &path_dirs()).ok_or_else(|| {
        format!("`{program}` was not found on PATH; install PHP manually with `{manual}`")
    })?;
    // DNF installs the distribution's default PHP unless a stream
    // is pinned, and the minor was only checked after the install
    // below: a mismatch changed machine state and was then
    // refused. Ask what the manager would install first, and
    // refuse before anything runs when it is the wrong minor.
    if manager == SystemManager::Dnf {
        let list_output = std::process::Command::new(&program_path)
            .args(["list", package])
            .output()
            .map_err(|error| {
                format!(
                    "failed to run `{program} list {package}`: {error}; install PHP manually with `{manual}`"
                )
            })?;
        if !list_output.status.success() {
            let stderr = String::from_utf8_lossy(&list_output.stderr);
            return Err(format!(
                "`{program} list {package}` failed (exit {}): {}; install PHP manually with `{manual}`",
                list_output.status,
                stderr.trim()
            ));
        }
        let listing = String::from_utf8_lossy(&list_output.stdout);
        let minor = minor_of(requested);
        match dnf_list_candidate_version(&listing) {
            Some(candidate) if minor_of(&candidate) == minor => {}
            Some(candidate) => {
                return Err(format!(
                    "`{program}` would install PHP {candidate}, but {requested} was requested; enable the matching stream first (e.g. `sudo dnf module enable php:{minor}`) or install the requested minor manually"
                ));
            }
            None => {
                return Err(format!(
                    "cannot tell which PHP version `{program} list {package}` would install; install PHP manually with `{manual}`, then retry `runtimes.install`"
                ));
            }
        }
    }
    let mut command = std::process::Command::new(&program_path);
    command.args(&args);
    if manager == SystemManager::Brew {
        command.env("HOMEBREW_NO_AUTO_UPDATE", "1");
    }
    let output = command.output().map_err(|error| {
        format!("failed to run `{program}`: {error}; install PHP manually with `{manual}`")
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(20).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        return Err(format!(
            "`{program} install {package}` failed (exit {}):\n{}\nInstall PHP manually with `{manual}`, then retry `runtimes.install`",
            output.status,
            tail.join("\n")
        ));
    }
    // Homebrew's versioned formulae are keg-only: `brew install
    // php@8.3` does not link `php` into PATH, so the binary must
    // be probed at the formula prefix, not looked up on PATH (a
    // PATH lookup would miss it, or probe an unrelated PHP that
    // happens to be installed).
    let (php, bin_dir) = if manager == SystemManager::Brew {
        let prefix_output = std::process::Command::new(&program_path)
            .args(["--prefix", package])
            .output()
            .map_err(|error| {
                format!(
                    "failed to run `{program} --prefix {package}`: {error}; install PHP manually with `{manual}`"
                )
            })?;
        if !prefix_output.status.success() {
            let stderr = String::from_utf8_lossy(&prefix_output.stderr);
            return Err(format!(
                "`{program} --prefix {package}` failed (exit {}): {}; install PHP manually with `{manual}`",
                prefix_output.status,
                stderr.trim()
            ));
        }
        let prefix = String::from_utf8_lossy(&prefix_output.stdout).trim().to_string();
        if prefix.is_empty() || !Path::new(&prefix).is_absolute() {
            return Err(format!(
                "`{program} --prefix {package}` printed an unusable prefix {prefix:?}; install PHP manually with `{manual}`"
            ));
        }
        let bin_dir = Path::new(&prefix).join("bin");
        (bin_dir.join("php"), bin_dir)
    } else {
        let php = find_program("php", &path_dirs()).ok_or_else(|| {
            format!(
                "`{program}` reported success but `php` is not on PATH; install PHP manually with `{manual}`"
            )
        })?;
        let bin_dir = php.parent().map(|parent| parent.to_path_buf()).unwrap_or_default();
        (php, bin_dir)
    };
    let found = detect_runtimes_in(std::slice::from_ref(&bin_dir));
    let info = found.iter().find(|info| info.name == "php").ok_or_else(|| {
        format!("PHP was installed but {} did not report a version", php.display())
    })?;
    let minor = minor_of(requested);
    if info.version != minor && !info.version.starts_with(&format!("{minor}.")) {
        return Err(format!(
            "`{program}` installed PHP {}, but {requested} was requested; the package manager chose a different minor. Pin the project to {} or install the requested minor manually",
            info.version, info.version
        ));
    }
    Ok(Installed {
        runtime: "php".to_string(),
        version: info.version.clone(),
        path: bin_dir,
        source: SOURCE_SYSTEM_MANAGER,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    // Only the Unix-gated system-manager tests below use these;
    // without the gate, Windows clippy reports an unused import
    // (the tests do not exist there).
    #[cfg(unix)]
    use crate::runtimes::{TEST_PATH_LOCK, set_test_path_override};
    use std::io::Cursor;

    /// Exclusive temp dir, same pattern as the state tests.
    struct TempDirGuard {
        path: PathBuf,
    }

    static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            for _ in 0..100 {
                let n = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let path = std::env::temp_dir()
                    .join(format!("herd-install-test-{tag}-{}-{nanos}-{n}", std::process::id()));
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

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Clears the test PATH override on drop, so a failing assert
    /// cannot poison later tests. Only constructed by the
    /// Unix-gated system-manager tests; without the gate, Windows
    /// clippy reports the struct as never constructed.
    #[cfg(unix)]
    struct PathOverrideGuard;
    #[cfg(unix)]
    impl Drop for PathOverrideGuard {
        fn drop(&mut self) {
            set_test_path_override(None);
        }
    }

    #[test]
    fn node_archive_filename_per_platform() {
        assert_eq!(
            node_archive_filename("22.23.5", "linux", "x86_64").unwrap(),
            "node-v22.23.5-linux-x64.tar.gz"
        );
        assert_eq!(
            node_archive_filename("22.23.5", "macos", "aarch64").unwrap(),
            "node-v22.23.5-darwin-arm64.tar.gz"
        );
        assert_eq!(
            node_archive_filename("22.23.5", "macos", "x86_64").unwrap(),
            "node-v22.23.5-darwin-x64.tar.gz"
        );
        assert_eq!(
            node_archive_filename("22.23.5", "windows", "x86_64").unwrap(),
            "node-v22.23.5-win-x64.zip"
        );
        // ARM64 is published for Linux and Windows too (verified
        // against the v22.16.0 SHASUMS256.txt, 3 Dec 2026).
        assert_eq!(
            node_archive_filename("22.23.5", "linux", "aarch64").unwrap(),
            "node-v22.23.5-linux-arm64.tar.gz"
        );
        assert_eq!(
            node_archive_filename("22.23.5", "windows", "aarch64").unwrap(),
            "node-v22.23.5-win-arm64.zip"
        );
        // No official archive for these: a clear error, not a 404.
        assert!(node_archive_filename("22.23.5", "plan9", "x86_64").is_err());
    }

    #[test]
    fn resolve_node_version_major_and_full() {
        let index = r#"[{"version":"v24.23.0","files":["linux-x64"]},{"version":"v22.23.5","files":["linux-x64"]},{"version":"v22.22.0","files":["linux-x64"]},{"version":"v20.19.0","files":["linux-x64"]}]"#;
        assert_eq!(resolve_node_version(index, "22").unwrap(), "22.23.5");
        assert_eq!(resolve_node_version(index, "20").unwrap(), "20.19.0");
        assert_eq!(resolve_node_version(index, "22.22.0").unwrap(), "22.22.0");
        assert!(resolve_node_version(index, "18").is_err());
        assert!(resolve_node_version(index, "22.23.6").is_err());
        assert!(resolve_node_version("not json", "22").is_err());
        // A malformed entry must not poison the index: the next
        // matching release wins, and a full-version request for a
        // malformed version is a clean "not found".
        let malformed = r#"[{"version":"v22.foo","files":["linux-x64"]},{"version":"v22.23.5","files":["linux-x64"]}]"#;
        assert_eq!(resolve_node_version(malformed, "22").unwrap(), "22.23.5");
        assert!(resolve_node_version(malformed, "22.foo").is_err());
        let only_malformed = r#"[{"version":"v22.foo","files":["linux-x64"]}]"#;
        assert!(resolve_node_version(only_malformed, "22").is_err());
    }

    #[test]
    fn parse_shasums_finds_the_right_file() {
        let hash = "c5".repeat(32);
        let text = format!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  node-v22.23.5-linux-x64.tar.xz\n{hash}  node-v22.23.5-linux-x64.tar.gz\n"
        );
        assert_eq!(parse_shasums(&text, "node-v22.23.5-linux-x64.tar.gz").unwrap(), hash);
        assert!(parse_shasums(&text, "node-v22.23.5-win-x64.zip").is_err());
        assert!(
            parse_shasums(
                "short  node-v22.23.5-linux-x64.tar.gz\n",
                "node-v22.23.5-linux-x64.tar.gz"
            )
            .is_err()
        );
    }

    #[test]
    fn php_vs_tag_per_minor() {
        assert_eq!(php_vs_tag("8.1"), Some("vs16"));
        assert_eq!(php_vs_tag("8.2"), Some("vs16"));
        assert_eq!(php_vs_tag("8.3"), Some("vs16"));
        assert_eq!(php_vs_tag("8.4"), Some("vs17"));
        assert_eq!(php_vs_tag("8.5"), Some("vs17"));
        assert_eq!(php_vs_tag("8.6"), None);
        assert_eq!(php_vs_tag("7.4"), None);
    }

    #[test]
    fn resolve_php_patch_from_api_body() {
        assert_eq!(
            resolve_php_patch(r#"{"version":"8.3.37","date":"03 Dec 2026"}"#, "8.3").unwrap(),
            "8.3.37"
        );
        // The API answering for another minor is refused, not trusted.
        assert!(resolve_php_patch(r#"{"version":"8.4.0"}"#, "8.3").is_err());
        assert!(resolve_php_patch(r#"{"date":"03 Dec 2026"}"#, "8.3").is_err());
        assert!(resolve_php_patch("not json", "8.3").is_err());
    }

    fn sbom_fixture() -> String {
        let hash = "3".repeat(64);
        format!(
            r#"{{"metadata":{{"component":{{"hashes":[{{"alg":"SHA-256","content":"{hash}"}}],"properties":[{{"name":"artifact-file-name","value":"php-8.3.37-nts-Win32-vs16-x64.zip"}},{{"name":"artifact-compiler","value":"vs16"}},{{"name":"thread-safety","value":"nts"}},{{"name":"architecture","value":"x64"}}]}}}}}}"#
        )
    }

    #[test]
    fn parse_php_sbom_accepts_matching_and_rejects_mismatch() {
        let sbom = sbom_fixture();
        assert_eq!(
            parse_php_sbom(&sbom, "php-8.3.37-nts-Win32-vs16-x64.zip", "vs16").unwrap(),
            "3".repeat(64)
        );
        // Wrong compiler tag: the SBOM belongs to another build.
        assert!(parse_php_sbom(&sbom, "php-8.3.37-nts-Win32-vs16-x64.zip", "vs17").is_err());
        // Wrong filename: same.
        assert!(parse_php_sbom(&sbom, "php-8.4.0-nts-Win32-vs17-x64.zip", "vs16").is_err());
        // No SHA-256 hash at all.
        assert!(parse_php_sbom(
            r#"{"metadata":{"component":{"hashes":[{"alg":"MD5","content":"abc"}],"properties":[{"name":"artifact-file-name","value":"php-8.3.37-nts-Win32-vs16-x64.zip"},{"name":"artifact-compiler","value":"vs16"},{"name":"thread-safety","value":"nts"},{"name":"architecture","value":"x64"}]}}}"#,
            "php-8.3.37-nts-Win32-vs16-x64.zip",
            "vs16"
        )
        .is_err());
        assert!(parse_php_sbom("not json", "php-8.3.37-nts-Win32-vs16-x64.zip", "vs16").is_err());
    }

    #[test]
    fn sha256_and_verify_file() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let dir = TempDirGuard::new("sha256");
        let file = dir.join("data.bin");
        fs::write(&file, b"hello").unwrap();
        let expected = sha256_hex(b"hello");
        assert!(verify_file_sha256(&file, &expected).is_ok());
        assert!(verify_file_sha256(&file, &"0".repeat(64)).is_err());
    }

    #[test]
    fn zip_slip_names_are_rejected() {
        for bad in ["../evil", "a/../../evil", "/absolute", "\\absolute", "C:\\evil", "a\\..\\evil"]
        {
            assert!(check_zip_slip(bad).is_err(), "{bad}");
        }
        for good in ["node", "bin/node", "a/b/c.txt", "php.exe"] {
            assert!(check_zip_slip(good).is_ok(), "{good}");
        }
    }

    /// A minimal Node archive: `{root}/bin/node` is a shell script
    /// that prints the version, plus a README and an npm symlink,
    /// mirroring the real layout. `root` is the archive's top dir
    /// (e.g. `node-v22.23.5-darwin-arm64`).
    /// Unix-only: every caller is a `#[cfg(unix)]` test (the
    /// symlink roundtrip and the Node fixture installs), so on
    /// Windows the helper would be dead code and clippy
    /// `-D warnings` fails the build.
    #[cfg(unix)]
    fn fake_node_tar_gz(root: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let script = b"#!/bin/sh\necho \"v22.23.5\"\n";
        let mut header = tar::Header::new_gnu();
        header.set_path(format!("{root}/bin/node")).unwrap();
        header.set_size(script.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(script)).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_path(format!("{root}/README.md")).unwrap();
        header.set_size(5);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(b"hello")).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_path(format!("{root}/bin/npm")).unwrap();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_link_name("../lib/node_modules/npm/bin/npm-cli.js").unwrap();
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(&[][..])).unwrap();
        let bytes = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        io::copy(&mut Cursor::new(bytes), &mut encoder).unwrap();
        encoder.finish().unwrap()
    }

    /// Same 3-entry shape as `fake_node_tar_gz`, but with no
    /// symlink entry: the tar extractor refuses symlinks on
    /// non-Unix platforms by design, so a test that asserts a
    /// generous budget succeeds (the budget test) must not feed
    /// it a symlink. The symlink itself is covered by the
    /// Unix-gated roundtrip test.
    fn fake_plain_tar_gz(root: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let script = b"#!/bin/sh\necho \"v22.23.5\"\n";
        let mut header = tar::Header::new_gnu();
        header.set_path(format!("{root}/bin/node")).unwrap();
        header.set_size(script.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(script)).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_path(format!("{root}/README.md")).unwrap();
        header.set_size(5);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(b"hello")).unwrap();
        let npm = b"#!/bin/sh\necho npm\n";
        let mut header = tar::Header::new_gnu();
        header.set_path(format!("{root}/bin/npm")).unwrap();
        header.set_size(npm.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(npm)).unwrap();
        let bytes = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        io::copy(&mut Cursor::new(bytes), &mut encoder).unwrap();
        encoder.finish().unwrap()
    }

    /// The fixture archive's root dir and filename on this
    /// platform, derived from the filename the installer itself
    /// picks, so the fixture tests run on every target instead of
    /// hardcoding Linux x64 (which is why the macOS CI run
    /// panicked on `node-v22.23.5-darwin-arm64.tar.gz`).
    fn current_node_fixture() -> (String, String) {
        let (os, arch) = current_platform();
        let filename = node_archive_filename("22.23.5", os, arch).unwrap();
        let stem =
            filename.strip_suffix(".tar.gz").or_else(|| filename.strip_suffix(".zip")).unwrap();
        (stem.to_string(), filename)
    }

    #[test]
    #[cfg(unix)]
    fn extract_tar_gz_roundtrip_strips_root_and_keeps_symlink() {
        let dir = TempDirGuard::new("tar-extract");
        let archive = dir.join("node.tar.gz");
        fs::write(&archive, fake_node_tar_gz(&current_node_fixture().0)).unwrap();
        let dest = dir.join("out");
        fs::create_dir(&dest).unwrap();
        extract_tar_gz(&archive, &dest).unwrap();
        // Root stripped: bin/node lives directly under dest.
        let node = dest.join("bin").join("node");
        assert!(node.exists());
        assert_eq!(fs::read_to_string(&node).unwrap(), "#!/bin/sh\necho \"v22.23.5\"\n");
        assert!(dest.join("README.md").exists());
        let npm = dest.join("bin").join("npm");
        assert_eq!(
            fs::read_link(&npm).unwrap(),
            PathBuf::from("../lib/node_modules/npm/bin/npm-cli.js")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&node).unwrap().permissions().mode() & 0o777, 0o755);
        }
    }

    #[test]
    fn extract_tar_gz_rejects_escaping_entry() {
        let dir = TempDirGuard::new("tar-slip");
        // The tar crate refuses to *write* a `..` path (its
        // `set_path` errors), so the escaping entry is built byte
        // by byte: a 512-byte ustar header naming "../evil", its
        // data block, and the two zero end blocks.
        let mut tar_bytes = Vec::new();
        let mut header = [0u8; 512];
        header[..7].copy_from_slice(b"../evil");
        header[100..108].copy_from_slice(b"0000644\0");
        header[124..136].copy_from_slice(b"00000000004\0");
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|b| *b as u32).sum();
        let sum_text = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(sum_text.as_bytes());
        tar_bytes.extend_from_slice(&header);
        let mut data = [0u8; 512];
        data[..4].copy_from_slice(b"evil");
        tar_bytes.extend_from_slice(&data);
        tar_bytes.extend_from_slice(&[0u8; 1024]);
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        io::copy(&mut Cursor::new(tar_bytes), &mut encoder).unwrap();
        let archive = dir.join("evil.tar.gz");
        fs::write(&archive, encoder.finish().unwrap()).unwrap();
        let dest = dir.join("out");
        fs::create_dir(&dest).unwrap();
        assert!(extract_tar_gz(&archive, &dest).is_err());
        assert!(!dir.join("evil").exists());
    }

    /// A minimal PHP zip: `php` (shell script printing the
    /// version), `php.ini-development`, and an ext dir, all at the
    /// root like the real zip.
    fn fake_php_zip() -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o755);
        writer.start_file("php", options).unwrap();
        io::copy(
            &mut Cursor::new(b"#!/bin/sh\necho \"PHP 8.3.37 (cli) (built: Dec 3 2026)\"\n"),
            &mut writer,
        )
        .unwrap();
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o644);
        writer.start_file("php.ini-development", options).unwrap();
        io::copy(&mut Cursor::new(b"; php.ini-development\n"), &mut writer).unwrap();
        writer.add_directory("ext/", options).unwrap();
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn extract_zip_roundtrip_and_blocks_slip() {
        let dir = TempDirGuard::new("zip-extract");
        let archive = dir.join("php.zip");
        fs::write(&archive, fake_php_zip()).unwrap();
        let dest = dir.join("out");
        fs::create_dir(&dest).unwrap();
        extract_zip(&archive, &dest).unwrap();
        assert!(dest.join("php").exists());
        assert!(dest.join("php.ini-development").exists());
        assert!(dest.join("ext").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(dest.join("php")).unwrap().permissions().mode() & 0o777, 0o755);
        }
        // A zip with an escaping entry is refused whole.
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("../evil", options).unwrap();
        io::copy(&mut Cursor::new(b"evil"), &mut writer).unwrap();
        let evil = dir.join("evil.zip");
        fs::write(&evil, writer.finish().unwrap().into_inner()).unwrap();
        let dest2 = dir.join("out2");
        fs::create_dir(&dest2).unwrap();
        assert!(extract_zip(&evil, &dest2).is_err());
        assert!(!dir.join("evil").exists());
    }

    /// Full Node install against fixture bytes: index, SHASUMS
    /// (with the real hash of the fixture archive), and archive.
    /// The fixture filename comes from the installer itself, so
    /// this runs on macOS ARM64 as well as Linux x64.
    #[test]
    #[cfg(unix)]
    fn install_node_from_fixture_bytes() {
        let dir = TempDirGuard::new("node-install");
        let (root, filename) = current_node_fixture();
        let archive = fake_node_tar_gz(&root);
        let hash = sha256_hex(&archive);
        let urls = InstallUrls {
            node_dist: "https://fixtures.invalid/node".to_string(),
            ..InstallUrls::default()
        };
        let shasums_url = "https://fixtures.invalid/node/v22.23.5/SHASUMS256.txt";
        let archive_url = format!("https://fixtures.invalid/node/v22.23.5/{filename}");
        let http = FixtureHttpClient::default()
            .with(
                "https://fixtures.invalid/node/index.json",
                r#"[{"version":"v22.23.5","files":["linux-x64"]}]"#,
            )
            .with(shasums_url, format!("{hash}  {filename}\n"))
            .with(archive_url.as_str(), archive);
        let installed = install_node(&dir, "22", &urls, &http).unwrap();
        assert_eq!(installed.version, "22.23.5");
        assert_eq!(installed.source, SOURCE_NODE_ARCHIVE);
        assert_eq!(installed.path, dir.join("runtimes").join("node").join("22.23.5"));
        assert!(installed.path.join("bin").join("node").exists());
        // No temp files left behind.
        assert!(!dir.join("runtimes").read_dir().unwrap().any(|entry| {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            name.contains(".tmp") || name.contains(".download")
        }));
        // A second install of the same version refuses: in
        // production `record_installed` clears the pending marker
        // once the registry row is durable, so simulate that step
        // here; without the marker the orphaned directory is not
        // adopted (see `install_node_adopts_orphan_with_pending_marker`).
        clear_pending_install(&dir, "node", "22.23.5");
        assert!(install_node(&dir, "22", &urls, &http).is_err());
    }

    /// Finding #25: a second install over a directory left by an
    /// install that crashed before the registry row was written
    /// adopts the directory instead of re-downloading it. The
    /// fixture client serves no archive here, so a download
    /// attempt would fail and prove the adoption skipped it.
    #[test]
    #[cfg(unix)]
    fn install_node_adopts_orphan_with_pending_marker() {
        let dir = TempDirGuard::new("node-adopt");
        let (root, filename) = current_node_fixture();
        let archive = fake_node_tar_gz(&root);
        let hash = sha256_hex(&archive);
        let urls = InstallUrls {
            node_dist: "https://fixtures.invalid/node".to_string(),
            ..InstallUrls::default()
        };
        let shasums_url = "https://fixtures.invalid/node/v22.23.5/SHASUMS256.txt";
        let archive_url = format!("https://fixtures.invalid/node/v22.23.5/{filename}");
        let http = FixtureHttpClient::default()
            .with(
                "https://fixtures.invalid/node/index.json",
                r#"[{"version":"v22.23.5","files":["linux-x64"]}]"#,
            )
            .with(shasums_url, format!("{hash}  {filename}\n"))
            .with(archive_url.as_str(), archive);
        let installed = install_node(&dir, "22", &urls, &http).unwrap();
        assert_eq!(installed.version, "22.23.5");
        // The pending marker is still present: the caller
        // (`record_installed`) clears it only once the registry
        // row is durable, and this test never records the row.
        // That is exactly the crashed-install state.
        assert!(read_pending_install(&dir, "node", "22.23.5").is_some());
        // A retry with no archive available adopts the orphan
        // instead of downloading.
        let http_no_archive = FixtureHttpClient::default().with(
            "https://fixtures.invalid/node/index.json",
            r#"[{"version":"v22.23.5","files":["linux-x64"]}]"#,
        );
        let adopted = install_node(&dir, "22", &urls, &http_no_archive).unwrap();
        assert_eq!(adopted.version, "22.23.5");
        assert_eq!(adopted.path, installed.path);
        assert_eq!(adopted.source, SOURCE_NODE_ARCHIVE);
    }

    /// Finding #25 marker round-trip: write, read back, list,
    /// clear. A corrupt marker is never trusted: the single read
    /// returns None and the list skips it.
    #[test]
    fn pending_marker_roundtrip_and_corrupt_marker_is_skipped() {
        let dir = TempDirGuard::new("pending-marker");
        write_pending_install(&dir, "node", "22.23.5", "node-archive").unwrap();
        let read = read_pending_install(&dir, "node", "22.23.5").expect("marker reads back");
        assert_eq!(read.runtime, "node");
        assert_eq!(read.version, "22.23.5");
        assert_eq!(read.source, "node-archive");
        assert_eq!(read_pending_installs(&dir).len(), 1);
        // Clearing twice is fine (best-effort, no error).
        clear_pending_install(&dir, "node", "22.23.5");
        clear_pending_install(&dir, "node", "22.23.5");
        assert!(read_pending_install(&dir, "node", "22.23.5").is_none());
        // A corrupt marker file: unreadable as a marker, skipped
        // by the list, never trusted.
        let marker_dir = dir.join("runtimes").join(".pending");
        fs::create_dir_all(&marker_dir).unwrap();
        fs::write(marker_dir.join("node-22.23.5.json"), "{not json").unwrap();
        assert!(read_pending_install(&dir, "node", "22.23.5").is_none());
        assert!(read_pending_installs(&dir).is_empty());
    }

    /// A temp file left by a crash after the write holds valid
    /// marker JSON, but discovery only reads canonical `.json`
    /// files, so it is ignored instead of re-adopted on every
    /// startup.
    #[test]
    fn pending_temp_marker_is_ignored_by_discovery() {
        let dir = TempDirGuard::new("pending-temp");
        let marker_dir = dir.join("runtimes").join(".pending");
        fs::create_dir_all(&marker_dir).unwrap();
        fs::write(
            marker_dir.join(".node-22.23.5-abc123.tmp"),
            r#"{"runtime":"node","version":"22.23.5","source":"node-archive"}"#,
        )
        .unwrap();
        assert!(read_pending_installs(&dir).is_empty());
        assert!(read_pending_install(&dir, "node", "22.23.5").is_none());
    }

    #[test]
    #[cfg(unix)]
    fn install_node_rejects_a_wrong_checksum() {
        let dir = TempDirGuard::new("node-bad-checksum");
        let (root, filename) = current_node_fixture();
        let archive = fake_node_tar_gz(&root);
        let urls = InstallUrls {
            node_dist: "https://fixtures.invalid/node".to_string(),
            ..InstallUrls::default()
        };
        let shasums_url = "https://fixtures.invalid/node/v22.23.5/SHASUMS256.txt";
        let archive_url = format!("https://fixtures.invalid/node/v22.23.5/{filename}");
        let http = FixtureHttpClient::default()
            .with(
                "https://fixtures.invalid/node/index.json",
                r#"[{"version":"v22.23.5","files":["linux-x64"]}]"#,
            )
            .with(shasums_url, format!("{}  {filename}\n", "0".repeat(64)))
            .with(archive_url.as_str(), archive);
        let err = install_node(&dir, "22", &urls, &http).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(!dir.join("runtimes").join("node").join("22.23.5").exists());
    }

    /// Full PHP Windows install against fixture bytes. On Linux the
    /// fake `php` script stands in for `php.exe`; the zip, SBOM,
    /// and API shapes are the real ones. Unix-only: the install
    /// probes an executable shell script.
    #[test]
    #[cfg(unix)]
    fn install_php_windows_from_fixture_bytes() {
        let dir = TempDirGuard::new("php-install");
        let zip = fake_php_zip();
        let hash = sha256_hex(&zip);
        let sbom = format!(
            r#"{{"metadata":{{"component":{{"hashes":[{{"alg":"SHA-256","content":"{hash}"}}],"properties":[{{"name":"artifact-file-name","value":"php-8.3.37-nts-Win32-vs16-x64.zip"}},{{"name":"artifact-compiler","value":"vs16"}},{{"name":"thread-safety","value":"nts"}},{{"name":"architecture","value":"x64"}}]}}}}}}"#
        );
        let urls = InstallUrls {
            php_releases_api: "https://fixtures.invalid/php-api".to_string(),
            php_downloads: "https://fixtures.invalid/php-dl".to_string(),
            ..InstallUrls::default()
        };
        let http = FixtureHttpClient::default()
            .with("https://fixtures.invalid/php-api&version=8.3", r#"{"version":"8.3.37"}"#)
            .with("https://fixtures.invalid/php-dl/php-8.3.37-nts-Win32-vs16-x64.zip", zip)
            .with(
                "https://fixtures.invalid/php-dl/php-8.3.37-nts-Win32-vs16-x64.zip.cdx.json",
                sbom,
            );
        let installed = install_php_windows(&dir, "8.3", &urls, &http).unwrap();
        assert_eq!(installed.version, "8.3.37");
        assert_eq!(installed.source, SOURCE_PHP_ZIP);
        assert!(installed.path.join("php").exists());
        // Q7: php.ini-development was copied to php.ini.
        assert!(installed.path.join("php.ini").exists());
        assert_eq!(
            fs::read_to_string(installed.path.join("php.ini")).unwrap(),
            "; php.ini-development\n"
        );
    }

    /// Round 1 PR #35: a PHP directory from before PR-C (no
    /// pending marker) that probes to the requested version is
    /// adopted, so re-running the install provisions
    /// composer.phar instead of refusing "already installed".
    #[test]
    #[cfg(unix)]
    fn install_php_windows_adopts_an_existing_directory_that_probes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDirGuard::new("php-adopt-no-marker");
        let install = install_dir(&dir, "php", "8.3.37");
        fs::create_dir_all(&install).unwrap();
        let php = install.join("php");
        fs::write(&php, "#!/bin/sh\necho \"PHP 8.3.37 (cli) (built: Dec  3 2026)\"\n").unwrap();
        fs::set_permissions(&php, fs::Permissions::from_mode(0o755)).unwrap();
        let urls = InstallUrls {
            php_releases_api: "https://fixtures.invalid/php-api".to_string(),
            php_downloads: "https://fixtures.invalid/php-dl".to_string(),
            ..InstallUrls::default()
        };
        // No fixture bytes registered: adoption must not download.
        let http = FixtureHttpClient::default();
        let adopted = install_php_windows(&dir, "8.3.37", &urls, &http).unwrap();
        assert_eq!(adopted.version, "8.3.37");
        assert_eq!(adopted.path, install);
        assert_eq!(adopted.source, SOURCE_PHP_ZIP);
    }

    #[test]
    #[cfg(unix)]
    fn install_php_windows_still_refuses_a_mismatched_existing_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDirGuard::new("php-adopt-mismatch");
        let install = install_dir(&dir, "php", "8.3.37");
        fs::create_dir_all(&install).unwrap();
        let php = install.join("php");
        fs::write(&php, "#!/bin/sh\necho \"PHP 8.3.36 (cli) (built: Dec  3 2026)\"\n").unwrap();
        fs::set_permissions(&php, fs::Permissions::from_mode(0o755)).unwrap();
        let urls = InstallUrls {
            php_releases_api: "https://fixtures.invalid/php-api".to_string(),
            php_downloads: "https://fixtures.invalid/php-dl".to_string(),
            ..InstallUrls::default()
        };
        let http = FixtureHttpClient::default();
        let error = install_php_windows(&dir, "8.3.37", &urls, &http).unwrap_err();
        assert!(error.contains("already installed"), "unexpected error: {error}");
    }

    /// Round 10 (F13): a fake `php` that fails to run must report
    /// the probe failure, not "already installed". Before the fix
    /// the probe error was swallowed and the install refused the
    /// directory as if another version lived there.
    #[test]
    #[cfg(unix)]
    fn install_php_windows_reports_a_failed_probe_instead_of_already_installed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDirGuard::new("php-adopt-probe-fails");
        let install = install_dir(&dir, "php", "8.3.37");
        fs::create_dir_all(&install).unwrap();
        let php = install.join("php");
        fs::write(&php, "#!/bin/sh\necho \"PHP 8.3.37 (cli)\"\nexit 1\n").unwrap();
        fs::set_permissions(&php, fs::Permissions::from_mode(0o755)).unwrap();
        let urls = InstallUrls {
            php_releases_api: "https://fixtures.invalid/php-api".to_string(),
            php_downloads: "https://fixtures.invalid/php-dl".to_string(),
            ..InstallUrls::default()
        };
        let http = FixtureHttpClient::default();
        let error = install_php_windows(&dir, "8.3.37", &urls, &http).unwrap_err();
        assert!(!error.contains("already installed"), "unexpected error: {error}");
        assert!(error.contains("did not report a version"), "unexpected error: {error}");
    }

    /// Round 10 (F13): same as above for a binary that runs fine
    /// but prints no parseable version.
    #[test]
    #[cfg(unix)]
    fn install_php_windows_reports_an_unparseable_probe_instead_of_already_installed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDirGuard::new("php-adopt-probe-garbage");
        let install = install_dir(&dir, "php", "8.3.37");
        fs::create_dir_all(&install).unwrap();
        let php = install.join("php");
        fs::write(&php, "#!/bin/sh\necho \"not a version at all\"\n").unwrap();
        fs::set_permissions(&php, fs::Permissions::from_mode(0o755)).unwrap();
        let urls = InstallUrls {
            php_releases_api: "https://fixtures.invalid/php-api".to_string(),
            php_downloads: "https://fixtures.invalid/php-dl".to_string(),
            ..InstallUrls::default()
        };
        let http = FixtureHttpClient::default();
        let error = install_php_windows(&dir, "8.3.37", &urls, &http).unwrap_err();
        assert!(!error.contains("already installed"), "unexpected error: {error}");
        assert!(error.contains("did not report a version"), "unexpected error: {error}");
    }

    #[test]
    fn install_php_windows_rejects_a_wrong_sbom_hash() {
        let dir = TempDirGuard::new("php-bad-sbom");
        let zip = fake_php_zip();
        let sbom = format!(
            r#"{{"metadata":{{"component":{{"hashes":[{{"alg":"SHA-256","content":"{}"}}],"properties":[{{"name":"artifact-file-name","value":"php-8.3.37-nts-Win32-vs16-x64.zip"}},{{"name":"artifact-compiler","value":"vs16"}},{{"name":"thread-safety","value":"nts"}},{{"name":"architecture","value":"x64"}}]}}}}}}"#,
            "0".repeat(64)
        );
        let urls = InstallUrls {
            php_releases_api: "https://fixtures.invalid/php-api".to_string(),
            php_downloads: "https://fixtures.invalid/php-dl".to_string(),
            ..InstallUrls::default()
        };
        let http = FixtureHttpClient::default()
            .with("https://fixtures.invalid/php-api&version=8.3", r#"{"version":"8.3.37"}"#)
            .with("https://fixtures.invalid/php-dl/php-8.3.37-nts-Win32-vs16-x64.zip", zip)
            .with(
                "https://fixtures.invalid/php-dl/php-8.3.37-nts-Win32-vs16-x64.zip.cdx.json",
                sbom,
            );
        let err = install_php_windows(&dir, "8.3", &urls, &http).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(!dir.join("runtimes").join("php").join("8.3.37").exists());
    }

    /// The system-manager path, with a fake `brew` on a replaced
    /// PATH. Homebrew's versioned formulae are keg-only, so the
    /// fake manager answers `--prefix php@8.3` with a cellar dir
    /// and installs the php shim there on `install`: no `php` is
    /// ever on the test PATH, so a PATH-only probe (the old code)
    /// would miss it. A failing manager exits 1.
    #[test]
    #[cfg(unix)]
    fn install_php_system_delegates_and_probes() {
        let _path_lock = TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let dir = TempDirGuard::new("php-system");
        let bin = dir.join("bin");
        fs::create_dir(&bin).unwrap();
        let brew = bin.join("brew");
        let prefix = dir.join("cellar").join("php@8.3");
        fs::write(
            &brew,
            format!(
                r#"#!/bin/sh
PREFIX="{}"
if [ "$1" = "--prefix" ]; then echo "$PREFIX"; exit 0; fi
mkdir -p "$PREFIX/bin"
cat > "$PREFIX/bin/php" <<'EOF'
#!/bin/sh
echo "PHP 8.3.37 (cli)"
EOF
chmod +x "$PREFIX/bin/php"
"#,
                prefix.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&brew, fs::Permissions::from_mode(0o755)).unwrap();
        }
        set_test_path_override(Some(vec![bin.clone()]));
        let _guard = PathOverrideGuard;
        let installed = install_php_system("8.3", SystemManager::Brew, "php@8.3").unwrap();
        assert_eq!(installed.version, "8.3.37");
        assert_eq!(installed.source, SOURCE_SYSTEM_MANAGER);
        assert_eq!(installed.path, prefix.join("bin"));
    }

    #[test]
    #[cfg(unix)]
    fn install_php_system_reports_a_failed_manager() {
        let _path_lock = TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let dir = TempDirGuard::new("php-system-fail");
        let bin = dir.join("bin");
        fs::create_dir(&bin).unwrap();
        let brew = bin.join("brew");
        fs::write(&brew, "#!/bin/sh\necho \"Error: no such formula\" >&2\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&brew, fs::Permissions::from_mode(0o755)).unwrap();
        }
        set_test_path_override(Some(vec![bin]));
        let _guard = PathOverrideGuard;
        let err = install_php_system("8.3", SystemManager::Brew, "php@8.3").unwrap_err();
        assert!(err.contains("no such formula"), "{err}");
        assert!(err.contains("brew install php@8.3"), "{err}");
    }

    #[test]
    fn dnf_list_candidate_version_prefers_available() {
        let listing = "Installed Packages\nphp.x86_64    8.1.27-1.fc40    fedora\nAvailable Packages\nphp.x86_64    8.3.14-1.fc40    fedora\n";
        assert_eq!(dnf_list_candidate_version(listing).as_deref(), Some("8.3.14"));
        let installed_only = "Installed Packages\nphp.x86_64    8.3.14-1.fc40    fedora\n";
        assert_eq!(dnf_list_candidate_version(installed_only).as_deref(), Some("8.3.14"));
        assert!(dnf_list_candidate_version("nothing useful here\n").is_none());
        assert!(dnf_list_candidate_version("").is_none());
    }

    /// The DNF path, with a fake `dnf` on a replaced PATH: `list`
    /// prints a canned listing, `install` writes a php shim into
    /// the same bin dir and logs the call. The pre-flight must
    /// refuse a wrong minor before `install` ever runs.
    #[test]
    #[cfg(unix)]
    fn install_php_system_dnf_preflight_checks_the_stream_first() {
        let _path_lock = TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let dir = TempDirGuard::new("php-dnf");
        let bin = dir.join("bin");
        fs::create_dir(&bin).unwrap();
        let dnf = bin.join("dnf");
        fs::write(
            &dnf,
            format!(
                r#"#!/bin/sh
DIR="{}"
if [ "$1" = "list" ]; then cat "$DIR/list-output.txt"; exit 0; fi
echo "install $@" >> "$DIR/calls.log"
mkdir -p "$DIR/bin"
cat > "$DIR/bin/php" <<'EOF'
#!/bin/sh
echo "PHP 8.3.37 (cli)"
EOF
chmod +x "$DIR/bin/php"
"#,
                dir.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dnf, fs::Permissions::from_mode(0o755)).unwrap();
        }
        set_test_path_override(Some(vec![bin.clone()]));
        let _guard = PathOverrideGuard;
        // Matching minor: the install runs and is probed.
        fs::write(
            dir.join("list-output.txt"),
            "Available Packages\nphp.x86_64    8.3.14-1.fc40    fedora\n",
        )
        .unwrap();
        let installed = install_php_system("8.3", SystemManager::Dnf, "php").unwrap();
        assert_eq!(installed.version, "8.3.37");
        assert_eq!(installed.source, SOURCE_SYSTEM_MANAGER);
        assert!(dir.join("calls.log").exists());
        // Wrong minor: refused before installing anything, and
        // the previous php shim is untouched.
        fs::write(
            dir.join("list-output.txt"),
            "Available Packages\nphp.x86_64    8.4.1-1.fc40    fedora\n",
        )
        .unwrap();
        fs::remove_file(dir.join("calls.log")).unwrap();
        let err = install_php_system("8.3", SystemManager::Dnf, "php").unwrap_err();
        assert!(err.contains("8.4.1"), "{err}");
        assert!(err.contains("module enable php:8.3"), "{err}");
        assert!(!dir.join("calls.log").exists());
        // Unparseable listing: fail closed, install nothing.
        fs::write(dir.join("list-output.txt"), "nothing useful here\n").unwrap();
        let err = install_php_system("8.3", SystemManager::Dnf, "php").unwrap_err();
        assert!(err.contains("cannot tell which PHP version"), "{err}");
        assert!(!dir.join("calls.log").exists());
    }

    /// Serves one canned response per accepted connection on a
    /// loopback socket and records each request head. The server
    /// thread drains the connection after replying, so a client
    /// that drops a redirect hop early does not RST the socket.
    fn serve_http(responses: Vec<Vec<u8>>, requests: Arc<std::sync::Mutex<Vec<String>>>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else { return };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => head.push(byte[0]),
                    }
                }
                requests.lock().unwrap().push(String::from_utf8_lossy(&head).into_owned());
                if stream.write_all(&response).is_err() {
                    return;
                }
                let _ = stream.flush();
                let mut sink = [0u8; 1024];
                while let Ok(n) = stream.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            }
        });
        port
    }

    /// Regression test for the ureq removal: the request target
    /// must be origin form (`GET /path`), never the absolute URI
    /// ureq sent behind a proxy.
    #[test]
    fn rustls_client_sends_origin_form() {
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let port = serve_http(
            vec![b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec()],
            Arc::clone(&requests),
        );
        let client = RustlsHttpClient::no_proxy();
        let body = client
            .fetch_bytes(&format!("http://127.0.0.1:{port}/hello"), 1024, Duration::from_secs(10))
            .unwrap();
        assert_eq!(body, b"hello");
        let captured = requests.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(captured[0].starts_with("GET /hello HTTP/1.1\r\n"), "{}", captured[0]);
        assert!(!captured[0].contains("http://127.0.0.1"), "{}", captured[0]);
        assert!(captured[0].contains(&format!("Host: 127.0.0.1:{port}\r\n")), "{}", captured[0]);
    }

    #[test]
    fn rustls_client_follows_redirect_and_reads_chunked() {
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let port = serve_http(
            vec![
                b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n".to_vec(),
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                    .to_vec(),
            ],
            Arc::clone(&requests),
        );
        let client = RustlsHttpClient::no_proxy();
        let body = client
            .fetch_bytes(&format!("http://127.0.0.1:{port}/start"), 1024, Duration::from_secs(10))
            .unwrap();
        assert_eq!(body, b"hello world");
        let captured = requests.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert!(captured[0].starts_with("GET /start HTTP/1.1\r\n"), "{}", captured[0]);
        assert!(captured[1].starts_with("GET /final HTTP/1.1\r\n"), "{}", captured[1]);
    }

    #[test]
    fn rustls_client_rejects_http_errors_and_oversize_bodies() {
        let client = RustlsHttpClient::no_proxy();
        let port = serve_http(
            vec![b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()],
            Arc::new(std::sync::Mutex::new(Vec::new())),
        );
        let err = client
            .fetch_bytes(&format!("http://127.0.0.1:{port}/missing"), 1024, Duration::from_secs(10))
            .unwrap_err();
        assert!(err.contains("404"), "{err}");
        let port = serve_http(
            vec![b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec()],
            Arc::new(std::sync::Mutex::new(Vec::new())),
        );
        let err = client
            .fetch_bytes(&format!("http://127.0.0.1:{port}/big"), 10, Duration::from_secs(10))
            .unwrap_err();
        assert!(err.contains("over the 10 byte cap"), "{err}");
    }

    #[test]
    fn rustls_client_streams_a_file() {
        let dir = TempDirGuard::new("rustls-file");
        let dest = dir.join("out.bin");
        let port = serve_http(
            vec![b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec()],
            Arc::new(std::sync::Mutex::new(Vec::new())),
        );
        let client = RustlsHttpClient::no_proxy();
        client
            .fetch_file(&format!("http://127.0.0.1:{port}/f"), &dest, 1024, Duration::from_secs(10))
            .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"hello");
    }

    #[test]
    fn chunked_reader_decodes_chunks_and_trailers() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n";
        let mut reader = ChunkedReader::new(Cursor::new(raw.to_vec()));
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn url_proxy_and_redirect_parsing() {
        let parts = parse_url("https://nodejs.org/dist/index.json").unwrap();
        assert!(parts.scheme_https);
        assert_eq!(parts.host, "nodejs.org");
        assert_eq!(parts.port, 443);
        assert_eq!(parts.target, "/dist/index.json");
        assert_eq!(parts.authority(), "nodejs.org");
        let parts = parse_url("http://127.0.0.1:8080/a?b=c").unwrap();
        assert!(!parts.scheme_https);
        assert_eq!(parts.port, 8080);
        assert_eq!(parts.target, "/a?b=c");
        assert_eq!(parts.authority(), "127.0.0.1:8080");
        assert!(parse_url("ftp://example.com/x").is_err());
        assert!(parse_url("https://user@example.com/").is_err());
        let proxy = parse_proxy("http://user:pass@hatch-egress-proxy:3128", "HTTPS_PROXY").unwrap();
        assert_eq!(proxy.host, "hatch-egress-proxy");
        assert_eq!(proxy.port, 3128);
        assert_eq!(proxy.auth.as_deref(), Some("dXNlcjpwYXNz"));
        let proxy = parse_proxy("http://proxy:3128/", "HTTP_PROXY").unwrap();
        assert!(proxy.auth.is_none());
        // The error names the variable and the scheme only: the
        // raw value (which can hold user:pass@ credentials) is
        // never echoed back to the RPC client.
        let err = parse_proxy("socks5://user:pass@proxy:1080", "ALL_PROXY").unwrap_err();
        assert!(err.contains("socks5"), "{err}");
        assert!(err.contains("ALL_PROXY"), "{err}");
        assert!(!err.contains("user:pass"), "{err}");
        assert!(!err.contains("proxy:1080"), "{err}");
        assert!(parse_proxy("proxy:3128", "HTTP_PROXY").is_err());
        assert_eq!(
            resolve_redirect("https://example.com/a/b", "https://other.com/c").unwrap(),
            "https://other.com/c"
        );
        assert_eq!(
            resolve_redirect("https://example.com/a/b", "/c").unwrap(),
            "https://example.com/c"
        );
        assert_eq!(
            resolve_redirect("https://example.com/a/b", "c").unwrap(),
            "https://example.com/a/c"
        );
        // HTTPS-to-HTTP is refused: the checksum fetched over
        // cleartext would authenticate nothing. HTTP-to-HTTP
        // (loopback fixtures) and HTTPS-to-HTTPS stay allowed.
        assert!(resolve_redirect("https://example.com/a", "http://example.com/b").is_err());
        assert_eq!(
            resolve_redirect("http://127.0.0.1/a", "http://127.0.0.1/b").unwrap(),
            "http://127.0.0.1/b"
        );
    }

    /// A raw TCP server that runs `behavior` once per accepted
    /// connection, for timeout tests where the canned `serve_http`
    /// cannot stall or drip.
    fn serve_behavior<F>(behavior: F) -> u16
    where
        F: Fn(std::net::TcpStream) + Send + Sync + 'static,
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let behavior = Arc::new(behavior);
        std::thread::spawn(move || {
            while let Ok((stream, _)) = listener.accept() {
                let behavior = Arc::clone(&behavior);
                std::thread::spawn(move || behavior(stream));
            }
        });
        port
    }

    #[test]
    fn rustls_client_deadline_bounds_a_blackhole() {
        // Accept and never reply, never close: the fetch must
        // fail within about one timeout, not hang.
        let port = serve_behavior(|_stream: std::net::TcpStream| {
            std::thread::sleep(Duration::from_secs(30));
        });
        let client = RustlsHttpClient::no_proxy();
        let start = std::time::Instant::now();
        let err = client
            .fetch_bytes(&format!("http://127.0.0.1:{port}/slow"), 1024, Duration::from_millis(500))
            .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(3), "took {:?}: {err}", start.elapsed());
    }

    #[test]
    fn rustls_client_deadline_bounds_a_slow_drip() {
        // Headers at once, then one byte per 200 ms: the body
        // read must fail at the deadline instead of dripping
        // forever under a fresh per-read budget.
        let port = serve_behavior(|mut stream: std::net::TcpStream| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
            let _ = stream.flush();
            for _ in 0..100 {
                std::thread::sleep(Duration::from_millis(200));
                if stream.write_all(b"x").is_err() {
                    return;
                }
                let _ = stream.flush();
            }
        });
        let client = RustlsHttpClient::no_proxy();
        let start = std::time::Instant::now();
        let err = client
            .fetch_bytes(&format!("http://127.0.0.1:{port}/drip"), 1024, Duration::from_secs(1))
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(3), "took {:?}", start.elapsed());
    }

    #[test]
    fn rustls_client_refuses_unbounded_framing() {
        let client = RustlsHttpClient::no_proxy();
        // One header line over the 64 KB header cap.
        let mut overlong = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        overlong.extend(std::iter::repeat_n(b'a', 70_000));
        overlong.extend(b"\r\n\r\n");
        let port = serve_http(vec![overlong], Arc::new(std::sync::Mutex::new(Vec::new())));
        let err = client
            .fetch_bytes(
                &format!("http://127.0.0.1:{port}/big-header"),
                1024,
                Duration::from_secs(10),
            )
            .unwrap_err();
        assert!(err.contains("header"), "{err}");
        // One chunk-size line over the 4 KB line cap.
        let mut overlong_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        overlong_chunk.extend(std::iter::repeat_n(b'f', 5000));
        overlong_chunk.extend(b"\r\n");
        let port = serve_http(vec![overlong_chunk], Arc::new(std::sync::Mutex::new(Vec::new())));
        let err = client
            .fetch_bytes(
                &format!("http://127.0.0.1:{port}/big-chunk"),
                1024,
                Duration::from_secs(10),
            )
            .unwrap_err();
        assert!(err.contains("chunk size"), "{err}");
        // A trailer block over the cumulative 64 KB cap.
        let mut trailers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for _ in 0..700 {
            trailers.extend(b"X-T: ");
            trailers.extend(std::iter::repeat_n(b'a', 100));
            trailers.extend(b"\r\n");
        }
        trailers.extend(b"\r\n");
        let port = serve_http(vec![trailers], Arc::new(std::sync::Mutex::new(Vec::new())));
        let err = client
            .fetch_bytes(
                &format!("http://127.0.0.1:{port}/big-trailers"),
                1024,
                Duration::from_secs(10),
            )
            .unwrap_err();
        assert!(err.contains("trailers"), "{err}");
    }

    #[test]
    fn extract_budgets_refuse_oversize_and_overcount_archives() {
        let dir = TempDirGuard::new("extract-budget");
        let archive = dir.join("node.tar.gz");
        fs::write(&archive, fake_plain_tar_gz(&current_node_fixture().0)).unwrap();
        // The plain archive holds ~50 bytes of content in 3
        // entries: a 10 byte total budget refuses it, a generous
        // budget takes it, a 2-entry cap refuses it.
        let dest = dir.join("out");
        fs::create_dir(&dest).unwrap();
        assert!(extract_tar_gz_with_limits(&archive, &dest, 10, 100_000).is_err());
        let dest2 = dir.join("out2");
        fs::create_dir(&dest2).unwrap();
        assert!(extract_tar_gz_with_limits(&archive, &dest2, 1_000_000, 100_000).is_ok());
        let dest3 = dir.join("out3");
        fs::create_dir(&dest3).unwrap();
        assert!(extract_tar_gz_with_limits(&archive, &dest3, 1_000_000, 2).is_err());
        // Same for the zip fixture (3 entries, ~70 bytes).
        let zip = dir.join("php.zip");
        fs::write(&zip, fake_php_zip()).unwrap();
        let dest4 = dir.join("out4");
        fs::create_dir(&dest4).unwrap();
        assert!(extract_zip_with_limits(&zip, &dest4, 10, 100_000).is_err());
        let dest5 = dir.join("out5");
        fs::create_dir(&dest5).unwrap();
        assert!(extract_zip_with_limits(&zip, &dest5, 1_000_000, 100_000).is_ok());
        let dest6 = dir.join("out6");
        fs::create_dir(&dest6).unwrap();
        assert!(extract_zip_with_limits(&zip, &dest6, 1_000_000, 2).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn extract_tar_gz_rejects_symlink_chain_escape() {
        let dir = TempDirGuard::new("tar-chain");
        let mut builder = tar::Builder::new(Vec::new());
        // d/m -> .. : lexically fine (depth 1 -> 0), but d/m
        // becomes the dest root.
        let mut header = tar::Header::new_gnu();
        header.set_path("node-v22.23.5-linux-x64/d/m").unwrap();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_link_name("..").unwrap();
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(&[][..])).unwrap();
        // d/m/y -> ../../evil : lexically fine (depth 2 -> 0),
        // but through d/m it resolves outside dest.
        let mut header = tar::Header::new_gnu();
        header.set_path("node-v22.23.5-linux-x64/d/m/y").unwrap();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_link_name("../../evil").unwrap();
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(&[][..])).unwrap();
        // A file through the chain would land outside dest.
        let mut header = tar::Header::new_gnu();
        header.set_path("node-v22.23.5-linux-x64/d/m/y/pwned").unwrap();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(b"evil")).unwrap();
        let bytes = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        io::copy(&mut Cursor::new(bytes), &mut encoder).unwrap();
        let archive = dir.join("chain.tar.gz");
        fs::write(&archive, encoder.finish().unwrap()).unwrap();
        let dest = dir.join("out");
        fs::create_dir(&dest).unwrap();
        assert!(extract_tar_gz(&archive, &dest).is_err());
        assert!(!dir.join("evil").exists());
        assert!(!dir.join("pwned").exists());
        // The first link (d/m -> ..) is itself inside dest, so
        // it is created; nothing outside dest was written.
        assert_eq!(fs::read_link(dest.join("d").join("m")).unwrap(), PathBuf::from(".."));
    }

    #[test]
    #[cfg(unix)]
    fn extract_zip_refuses_symlink_escape_and_keeps_legit_links() {
        let dir = TempDirGuard::new("zip-symlink");
        let file_options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o644);
        // A symlink to an absolute target, then a file through it.
        // (`unix_permissions(0o120777)` cannot build a symlink
        // entry: the zip crate masks it to 0o777. `add_symlink`
        // sets the S_IFLNK bit itself.)
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .add_symlink(
                "x",
                "/tmp/evil",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
        writer.start_file("x/pwned", file_options).unwrap();
        io::copy(&mut Cursor::new(b"evil"), &mut writer).unwrap();
        let archive = dir.join("evil.zip");
        fs::write(&archive, writer.finish().unwrap().into_inner()).unwrap();
        let dest = dir.join("out");
        fs::create_dir(&dest).unwrap();
        assert!(extract_zip(&archive, &dest).is_err());
        assert!(!Path::new("/tmp/evil/pwned").exists());
        // A legitimate in-dest symlink round-trips.
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .add_symlink(
                "bin/npm",
                "../lib/npm-cli.js",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
        writer.start_file("lib/npm-cli.js", file_options).unwrap();
        io::copy(&mut Cursor::new(b"cli"), &mut writer).unwrap();
        let good = dir.join("good.zip");
        fs::write(&good, writer.finish().unwrap().into_inner()).unwrap();
        let dest2 = dir.join("out2");
        fs::create_dir(&dest2).unwrap();
        extract_zip(&good, &dest2).unwrap();
        assert_eq!(
            fs::read_link(dest2.join("bin").join("npm")).unwrap(),
            PathBuf::from("../lib/npm-cli.js")
        );
        assert!(dest2.join("lib").join("npm-cli.js").exists());
    }

    #[test]
    fn node_windows_archive_layout() {
        // Windows Node zips put node.exe at the root (same for
        // x64 and arm64): extracting one must yield node.exe at
        // the dest root. No probing, so this runs everywhere.
        assert_eq!(
            node_archive_filename("22.23.5", "windows", "x86_64").unwrap(),
            "node-v22.23.5-win-x64.zip"
        );
        assert_eq!(
            node_archive_filename("22.23.5", "windows", "aarch64").unwrap(),
            "node-v22.23.5-win-arm64.zip"
        );
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("node.exe", options).unwrap();
        io::copy(&mut Cursor::new(b"fake-node-exe"), &mut writer).unwrap();
        writer.start_file("README.md", options).unwrap();
        io::copy(&mut Cursor::new(b"readme"), &mut writer).unwrap();
        let dir = TempDirGuard::new("win-layout");
        let archive = dir.join("node.zip");
        fs::write(&archive, writer.finish().unwrap().into_inner()).unwrap();
        let dest = dir.join("out");
        fs::create_dir(&dest).unwrap();
        extract_zip(&archive, &dest).unwrap();
        assert!(dest.join("node.exe").exists());
        assert!(dest.join("README.md").exists());
    }

    /// composer.phar provisioning (PR-C, design section 4.2):
    /// download + verify against the publisher SHA-256 + atomic
    /// placement, idempotent when the file already matches.
    fn composer_fixture_urls() -> InstallUrls {
        InstallUrls {
            composer_phar: "https://getcomposer.org/composer.phar".to_string(),
            composer_phar_sha256: "https://getcomposer.org/composer.phar.sha256".to_string(),
            ..InstallUrls::default()
        }
    }

    #[test]
    fn ensure_composer_phar_downloads_and_verifies() {
        let dir = TempDirGuard::new("composer-phar");
        let phar = b"fake-composer-phar";
        let digest = sha256_hex(phar);
        let urls = composer_fixture_urls();
        let http = FixtureHttpClient::default()
            .with(&urls.composer_phar_sha256, format!("{digest}  composer.phar\n"))
            .with(&urls.composer_phar, phar.to_vec());
        let placed = ensure_composer_phar(&dir, &urls, &http).unwrap();
        assert_eq!(placed, composer_phar_path(&dir));
        assert_eq!(fs::read(&placed).unwrap(), phar);
    }

    #[test]
    fn ensure_composer_phar_skips_a_matching_existing_file() {
        let dir = TempDirGuard::new("composer-phar-skip");
        let phar = b"fake-composer-phar";
        let digest = sha256_hex(phar);
        let dest = composer_phar_path(&dir);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, phar).unwrap();
        let urls = composer_fixture_urls();
        // The phar URL is deliberately unregistered: a matching
        // file must never be re-downloaded.
        let http =
            FixtureHttpClient::default().with(&urls.composer_phar_sha256, format!("{digest}\n"));
        let placed = ensure_composer_phar(&dir, &urls, &http).unwrap();
        assert_eq!(placed, dest);
        assert_eq!(fs::read(&dest).unwrap(), phar);
    }

    #[test]
    fn ensure_composer_phar_replaces_a_corrupt_existing_file() {
        let dir = TempDirGuard::new("composer-phar-replace");
        let phar = b"fake-composer-phar";
        let digest = sha256_hex(phar);
        let dest = composer_phar_path(&dir);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"stale bytes").unwrap();
        let urls = composer_fixture_urls();
        let http = FixtureHttpClient::default()
            .with(&urls.composer_phar_sha256, format!("{digest}\n"))
            .with(&urls.composer_phar, phar.to_vec());
        let placed = ensure_composer_phar(&dir, &urls, &http).unwrap();
        assert_eq!(fs::read(&placed).unwrap(), phar);
    }

    #[test]
    fn ensure_composer_phar_refuses_a_bad_digest() {
        let dir = TempDirGuard::new("composer-phar-bad");
        let phar = b"fake-composer-phar";
        let digest = sha256_hex(phar);
        let urls = composer_fixture_urls();
        let http = FixtureHttpClient::default()
            .with(&urls.composer_phar_sha256, format!("{digest}\n"))
            .with(&urls.composer_phar, b"tampered".to_vec());
        let error = ensure_composer_phar(&dir, &urls, &http).unwrap_err();
        assert!(error.contains("SHA-256 mismatch"), "unexpected error: {error}");
        assert!(!composer_phar_path(&dir).exists());
    }

    #[test]
    fn ensure_composer_phar_removes_temp_when_placement_fails() {
        let dir = TempDirGuard::new("composer-phar-placement");
        let phar = b"fake-composer-phar";
        let digest = sha256_hex(phar);
        let dest = composer_phar_path(&dir);
        // A directory at the destination makes the final rename
        // fail; the verified temp download must not be left behind.
        fs::create_dir_all(&dest).unwrap();
        let urls = composer_fixture_urls();
        let http = FixtureHttpClient::default()
            .with(&urls.composer_phar_sha256, format!("{digest}\n"))
            .with(&urls.composer_phar, phar.to_vec());
        let error = ensure_composer_phar(&dir, &urls, &http).unwrap_err();
        assert!(error.contains("cannot place"), "unexpected error: {error}");
        let leftovers: Vec<_> = fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".composer-"))
            .collect();
        assert!(leftovers.is_empty(), "temp download left behind: {leftovers:?}");
    }

    #[test]
    fn ensure_composer_phar_refuses_a_malformed_checksum_file() {
        let dir = TempDirGuard::new("composer-phar-malformed");
        let urls = composer_fixture_urls();
        let http = FixtureHttpClient::default().with(&urls.composer_phar_sha256, "not-a-digest\n");
        let error = ensure_composer_phar(&dir, &urls, &http).unwrap_err();
        assert!(error.contains("malformed"), "unexpected error: {error}");
    }
}

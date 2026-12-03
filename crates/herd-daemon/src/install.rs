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
    detect_runtimes_in, find_program, install_dir, minor_of, path_dirs, runtimes_root,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use flate2::read::GzDecoder;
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
    time::Duration,
};

/// Official Node.js distribution root.
pub const NODE_DIST_BASE: &str = "https://nodejs.org/dist";
/// php.net releases API: `?json&version=8.3` returns the current
/// patch release for a minor (a JSON object with a `version` field).
pub const PHP_RELEASES_API_BASE: &str = "https://www.php.net/releases/index.php?json";
/// Canonical host for versioned PHP Windows zips (windows.php.net
/// itself 302s here for the archive files).
pub const PHP_DOWNLOADS_BASE: &str = "https://downloads.php.net/~windows/releases/archives";
/// Largest archive accepted: the biggest Node/PHP archive is
/// ~35 MB, so 256 MB leaves ample headroom while bounding a
/// compromised or misconfigured mirror.
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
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
}

impl Default for InstallUrls {
    fn default() -> Self {
        Self {
            node_dist: NODE_DIST_BASE.to_string(),
            php_releases_api: PHP_RELEASES_API_BASE.to_string(),
            php_downloads: PHP_DOWNLOADS_BASE.to_string(),
        }
    }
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

    /// One request, following redirects. Only 2xx returns here.
    fn get(&self, url: &str, timeout: Duration) -> Result<(Headers, Box<dyn Read>), String> {
        let mut current = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let (status, headers, body) = self.get_once(&current, timeout)?;
            match status {
                200..=299 => return Ok((headers, body)),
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
        let (headers, body) = self.get(url, timeout)?;
        check_length(header(&headers, "content-length"), max_bytes, url)?;
        let mut out = Vec::new();
        body.take(max_bytes + 1)
            .read_to_end(&mut out)
            .map_err(|error| format!("GET {url} failed while reading the body: {error}"))?;
        if out.len() as u64 > max_bytes {
            return Err(format!("GET {url} returned more than {max_bytes} bytes"));
        }
        Ok(out)
    }

    fn fetch_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
    ) -> Result<(), String> {
        let (headers, body) = self.get(url, timeout)?;
        check_length(header(&headers, "content-length"), max_bytes, url)?;
        let mut file = fs::File::create(dest)
            .map_err(|error| format!("cannot create {}: {error}", dest.display()))?;
        let mut limited = body.take(max_bytes + 1);
        let written = io::copy(&mut limited, &mut file).map_err(|error| {
            format!("GET {url} failed while writing {}: {error}", dest.display())
        })?;
        if written > max_bytes {
            let _ = fs::remove_file(dest);
            return Err(format!("GET {url} returned more than {max_bytes} bytes"));
        }
        Ok(())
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
        .ok_or_else(|| format!("unsupported URL {url:?} (need http:// or https://)"))?;
    let scheme_https = match scheme {
        "https" => true,
        "http" => false,
        _ => return Err(format!("unsupported URL scheme {scheme:?} in {url:?}")),
    };
    let (authority, target) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        return Err(format!("URL userinfo is not supported: {url:?}"));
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

fn parse_proxy(raw: &str) -> Result<ProxyParts, String> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported proxy {raw:?} (only http:// proxies are supported)"))?;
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
                return parse_proxy(&value).map(Some);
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
/// origin, relative paths replace the last path segment.
fn resolve_redirect(current: &str, location: &str) -> Result<String, String> {
    if location.contains("://") {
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
/// running cap on the total header block.
fn read_header_line(
    reader: &mut impl BufRead,
    total: &mut usize,
    url: &str,
) -> Result<String, String> {
    let mut line = Vec::new();
    let read = reader
        .read_until(b'\n', &mut line)
        .map_err(|error| format!("GET {url} failed while reading the response headers: {error}"))?;
    if read == 0 {
        return Err(format!(
            "GET {url} failed: connection closed while reading the response headers"
        ));
    }
    *total += line.len();
    if *total > MAX_HEADER_BYTES {
        return Err(format!("GET {url} returned more than {MAX_HEADER_BYTES} bytes of headers"));
    }
    Ok(String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string())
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
/// a zero-size chunk plus trailers end the body.
struct ChunkedReader<R: BufRead> {
    inner: R,
    chunk_left: u64,
    done: bool,
}

impl<R: BufRead> ChunkedReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, chunk_left: 0, done: false }
    }
}

impl<R: BufRead> Read for ChunkedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        while self.chunk_left == 0 {
            let mut line = Vec::new();
            let read = self.inner.read_until(b'\n', &mut line)?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed inside a chunked body",
                ));
            }
            let size_text = String::from_utf8_lossy(&line);
            let size_str = size_text.trim().split(';').next().unwrap_or("");
            let size = u64::from_str_radix(size_str, 16).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad chunk size {size_str:?}"))
            })?;
            if size == 0 {
                loop {
                    let mut trailer = Vec::new();
                    let read = self.inner.read_until(b'\n', &mut trailer)?;
                    if read == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "connection closed inside chunked trailers",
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
/// `osx-*`, the files say `darwin-*`), Windows is `win-x64.zip`,
/// Linux is `linux-x64.tar.gz`. Only x64 is supported on Linux and
/// Windows; Apple Silicon adds arm64 on macOS.
pub fn node_archive_filename(version: &str, os: &str, arch: &str) -> Result<String, String> {
    let suffix = match (os, arch) {
        ("linux", "x86_64") => "linux-x64.tar.gz",
        ("macos", "aarch64") => "darwin-arm64.tar.gz",
        ("macos", "x86_64") => "darwin-x64.tar.gz",
        ("windows", "x86_64") => "win-x64.zip",
        _ => {
            return Err(format!(
                "Node.js has no official archive for {os}/{arch}; supported: linux/x86_64, macos/aarch64, macos/x86_64, windows/x86_64"
            ));
        }
    };
    Ok(format!("node-v{version}-{suffix}"))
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

/// Extract a zip archive into `dest`, with zip-slip protection, the
/// single root dir stripped, and Unix permissions restored from the
/// entries that carry them.
fn extract_zip(archive: &Path, dest: &Path) -> Result<(), String> {
    let file = fs::File::open(archive)
        .map_err(|error| format!("cannot open {}: {error}", archive.display()))?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|error| format!("{} is not a valid zip archive: {error}", archive.display()))?;
    let mut names = Vec::new();
    for index in 0..zip.len() {
        let entry = zip
            .by_index(index)
            .map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
        let name = entry.enclosed_name().ok_or_else(|| {
            format!("zip entry {} is not a safe path; refusing to extract", entry.name())
        })?;
        names.push(name);
    }
    let root = single_root_dir(&names);
    for index in 0..zip.len() {
        let mut entry = zip
            .by_index(index)
            .map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
        let name = entry.enclosed_name().ok_or_else(|| {
            format!("zip entry {} is not a safe path; refusing to extract", entry.name())
        })?;
        check_zip_slip(&name.to_string_lossy())?;
        let out = dest.join(strip_root(&name, &root));
        if entry.is_dir() {
            fs::create_dir_all(&out)
                .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
        } else {
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            }
            let mut out_file = fs::File::create(&out)
                .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
            io::copy(&mut entry, &mut out_file)
                .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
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
/// their target is relative and resolves inside the destination
/// (Node archives ship `bin/npm` symlinks pointing at
/// `../lib/...`, which stays inside); hard links and other special
/// entries are refused.
fn extract_tar_gz(archive: &Path, dest: &Path) -> Result<(), String> {
    let file = fs::File::open(archive)
        .map_err(|error| format!("cannot open {}: {error}", archive.display()))?;
    let mut tar = tar::Archive::new(GzDecoder::new(file));
    let entries = tar
        .entries()
        .map_err(|error| format!("{} is not a valid tar.gz archive: {error}", archive.display()))?;
    let mut names = Vec::new();
    let mut raw_entries: Vec<(PathBuf, tar::EntryType, Option<PathBuf>)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
        let path = entry
            .path()
            .map_err(|error| format!("tar entry has an unreadable path: {error}"))?
            .to_path_buf();
        check_zip_slip(&path.to_string_lossy())?;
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
    let mut tar = tar::Archive::new(GzDecoder::new(file));
    let entries = tar
        .entries()
        .map_err(|error| format!("{} is not a valid tar.gz archive: {error}", archive.display()))?;
    for (entry, (path, entry_type, link)) in entries.zip(raw_entries) {
        let mut entry =
            entry.map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
        let out = dest.join(strip_root(&path, &root));
        if entry_type.is_dir() {
            fs::create_dir_all(&out)
                .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
        } else if entry_type.is_file() {
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            }
            entry
                .unpack(&out)
                .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
        } else if entry_type.is_symlink() {
            let target = link.unwrap_or_default();
            // Resolve the target lexically against the symlink's
            // directory (relative to `dest`): `..` may climb out
            // of a subdirectory, but never out of `dest` itself.
            // `bin/npm -> ../lib/...` resolves to `lib/...`
            // (inside); `bin/x -> ../../etc/passwd` would escape.
            let link_dir = strip_root(&path, &root)
                .parent()
                .map(|parent| parent.to_path_buf())
                .unwrap_or_default();
            let mut depth = link_dir.components().count();
            let mut escapes = target.is_absolute();
            for component in target.components() {
                match component {
                    std::path::Component::ParentDir => {
                        if depth == 0 {
                            escapes = true;
                            break;
                        }
                        depth -= 1;
                    }
                    std::path::Component::Normal(_) => depth += 1,
                    std::path::Component::CurDir => {}
                    _ => {
                        escapes = true;
                        break;
                    }
                }
            }
            if escapes {
                return Err(format!(
                    "tar symlink {path:?} points outside the install directory ({target:?}); refusing to extract"
                ));
            }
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
fn unique_suffix() -> String {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}-{n}", std::process::id())
}

/// Probe an install dir for a working binary of `runtime` and
/// return the version it reports. Detection reuses the hardened
/// probe (`detect_runtimes_in`: 5s deadline, process-group kill),
/// so a corrupt binary cannot hang the install.
fn probe_installed(runtime: &str, source: &str, dir: &Path) -> Result<String, String> {
    let bin_dir = bin_dir_for_install(source, runtime, dir);
    let found = detect_runtimes_in(std::slice::from_ref(&bin_dir));
    let info = found.iter().find(|info| info.name == runtime).ok_or_else(|| {
        format!(
            "the installed {runtime} binary at {} did not report a version; the archive may be corrupt",
            bin_dir.display()
        )
    })?;
    Ok(info.version.clone())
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
        return Err(format!(
            "PHP {full} is already installed at {}; run `runtimes.uninstall` first",
            dir.display()
        ));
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

/// Install PHP through the OS package manager (Homebrew on macOS,
/// apt or dnf on Linux). No binary is downloaded by the daemon:
/// the manager fetches it from the OS repositories. Runs without
/// `sudo`: when the manager needs privileges it fails, and the
/// error tells the operator the exact command to run by hand.
/// On success the installed version is probed from PATH, and the
/// row points at the directory holding the binary.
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
    let mut command = std::process::Command::new(program_path);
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
    let php = find_program("php", &path_dirs()).ok_or_else(|| {
        format!(
            "`{program}` reported success but `php` is not on PATH; install PHP manually with `{manual}`"
        )
    })?;
    let bin_dir = php.parent().map(|parent| parent.to_path_buf()).unwrap_or_default();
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
    /// cannot poison later tests.
    struct PathOverrideGuard;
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
        // No official archive for these: a clear error, not a 404.
        assert!(node_archive_filename("22.23.5", "linux", "aarch64").is_err());
        assert!(node_archive_filename("22.23.5", "windows", "aarch64").is_err());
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

    /// A minimal Node archive: `node-v22.23.5-linux-x64/bin/node`
    /// is a shell script that prints the version, plus a README and
    /// an npm symlink, mirroring the real layout.
    fn fake_node_tar_gz() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let script = b"#!/bin/sh\necho \"v22.23.5\"\n";
        let mut header = tar::Header::new_gnu();
        header.set_path("node-v22.23.5-linux-x64/bin/node").unwrap();
        header.set_size(script.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(script)).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_path("node-v22.23.5-linux-x64/README.md").unwrap();
        header.set_size(5);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &mut Cursor::new(b"hello")).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_path("node-v22.23.5-linux-x64/bin/npm").unwrap();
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

    #[test]
    fn extract_tar_gz_roundtrip_strips_root_and_keeps_symlink() {
        let dir = TempDirGuard::new("tar-extract");
        let archive = dir.join("node.tar.gz");
        fs::write(&archive, fake_node_tar_gz()).unwrap();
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
    #[test]
    fn install_node_from_fixture_bytes() {
        let dir = TempDirGuard::new("node-install");
        let archive = fake_node_tar_gz();
        let hash = sha256_hex(&archive);
        let urls = InstallUrls {
            node_dist: "https://fixtures.invalid/node".to_string(),
            ..InstallUrls::default()
        };
        let http = FixtureHttpClient::default()
            .with(
                "https://fixtures.invalid/node/index.json",
                r#"[{"version":"v22.23.5","files":["linux-x64"]}]"#,
            )
            .with(
                "https://fixtures.invalid/node/v22.23.5/SHASUMS256.txt",
                format!("{hash}  node-v22.23.5-linux-x64.tar.gz\n"),
            )
            .with("https://fixtures.invalid/node/v22.23.5/node-v22.23.5-linux-x64.tar.gz", archive);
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
        // A second install of the same version refuses.
        assert!(install_node(&dir, "22", &urls, &http).is_err());
    }

    #[test]
    fn install_node_rejects_a_wrong_checksum() {
        let dir = TempDirGuard::new("node-bad-checksum");
        let archive = fake_node_tar_gz();
        let urls = InstallUrls {
            node_dist: "https://fixtures.invalid/node".to_string(),
            ..InstallUrls::default()
        };
        let http = FixtureHttpClient::default()
            .with(
                "https://fixtures.invalid/node/index.json",
                r#"[{"version":"v22.23.5","files":["linux-x64"]}]"#,
            )
            .with(
                "https://fixtures.invalid/node/v22.23.5/SHASUMS256.txt",
                format!("{}  node-v22.23.5-linux-x64.tar.gz\n", "0".repeat(64)),
            )
            .with("https://fixtures.invalid/node/v22.23.5/node-v22.23.5-linux-x64.tar.gz", archive);
        let err = install_node(&dir, "22", &urls, &http).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(!dir.join("runtimes").join("node").join("22.23.5").exists());
    }

    /// Full PHP Windows install against fixture bytes. On Linux the
    /// fake `php` script stands in for `php.exe`; the zip, SBOM,
    /// and API shapes are the real ones.
    #[test]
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
    /// PATH: the fake manager writes a fake `php` shim into the
    /// same bin dir and exits 0, and a failing one exits 1.
    #[test]
    fn install_php_system_delegates_and_probes() {
        let _path_lock = TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let dir = TempDirGuard::new("php-system");
        let bin = dir.join("bin");
        fs::create_dir(&bin).unwrap();
        let brew = bin.join("brew");
        // The fake manager writes a fake `php` shim next to
        // itself (its own directory), then exits 0.
        fs::write(
            &brew,
            "#!/bin/sh\nDIR=\"$(dirname \"$0\")\"\ncat > \"$DIR/php\" <<'EOF'\n#!/bin/sh\necho \"PHP 8.3.37 (cli)\"\nEOF\nchmod +x \"$DIR/php\"\n",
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
        assert_eq!(installed.path, bin);
    }

    #[test]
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
        let proxy = parse_proxy("http://user:pass@hatch-egress-proxy:3128").unwrap();
        assert_eq!(proxy.host, "hatch-egress-proxy");
        assert_eq!(proxy.port, 3128);
        assert_eq!(proxy.auth.as_deref(), Some("dXNlcjpwYXNz"));
        let proxy = parse_proxy("http://proxy:3128/").unwrap();
        assert!(proxy.auth.is_none());
        assert!(parse_proxy("socks5://proxy:1080").is_err());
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
    }
}

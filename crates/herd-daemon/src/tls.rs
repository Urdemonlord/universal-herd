//! TLS termination for the proxy (PR-3): SNI-based certificate
//! selection from the leaves `domains.secure` created with the
//! OpenSSL CLI. Certificate creation stays in `certs.rs`; this
//! module only loads and serves what is already on disk.
//!
//! The resolver reads the leaf files on every handshake instead of
//! caching them: a re-secured domain works without restarting the
//! proxy, and a deleted leaf stops serving at once. The files are
//! small and handshakes are rare on a local dev proxy, so the
//! extra reads are not a cost worth caching for.
//!
//! API checked against the vendored rustls 0.23.46 sources (the
//! same versions the PR-0 spike proved): `ServerConfig` is built
//! with the ring provider and a cert resolver, never with a
//! single certificate, because each linked domain has its own
//! leaf.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio_rustls::TlsAcceptor;

use crate::certs::{certs_dir, leaf_crt_path, leaf_key_path};

/// The default TLS listen port: browsers reach `https://name.test`
/// on 443, the same way they reach `http://name.test` on 80.
pub const DEFAULT_TLS_PORT: u16 = 443;

/// Load the leaf certificate + key for one domain from the certs
/// dir, if both files exist and parse. `None` means "no leaf for
/// this name": the handshake fails, it never falls back to another
/// domain's certificate, so a client can never be served a leaf
/// for a name it did not ask for.
pub fn load_certified_key(
    certs: &Path,
    domain: &str,
    provider: &CryptoProvider,
) -> Option<Arc<CertifiedKey>> {
    let crt_path = leaf_crt_path(certs, domain);
    let key_path = leaf_key_path(certs, domain);
    if !crt_path.is_file() || !key_path.is_file() {
        return None;
    }
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(&crt_path).ok()?.collect::<Result<_, _>>().ok()?;
    if chain.is_empty() {
        return None;
    }
    let key = PrivateKeyDer::from_pem_file(&key_path).ok()?;
    // `from_der` also verifies the key matches the certificate;
    // a mismatched pair (e.g. a half-replaced leaf) is refused
    // instead of served.
    CertifiedKey::from_der(chain, key, provider).ok().map(Arc::new)
}

/// SNI resolver over the daemon's certs dir. DNS names are
/// case-insensitive and leaf files are stored lowercase, so the
/// SNI name is lowercased before lookup.
#[derive(Debug)]
pub struct HerdCertResolver {
    certs: PathBuf,
    provider: Arc<CryptoProvider>,
}

impl ResolvesServerCert for HerdCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = client_hello.server_name()?;
        load_certified_key(&self.certs, &name.to_ascii_lowercase(), &self.provider)
    }
}

/// Build a TLS acceptor serving leaves from the config dir's
/// certs dir. Succeeds even when no leaf exists yet: the resolver
/// is lazy, so a domain secured later works without a proxy
/// restart, and every handshake for an unsecured name fails.
pub fn build_tls_config(config_dir: &Path) -> Result<TlsAcceptor, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let resolver =
        HerdCertResolver { certs: certs_dir(config_dir), provider: Arc::clone(&provider) };
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS versions unavailable: {error}"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::{create_leaf, ensure_ca};
    use crate::runtimes::{find_program, path_dirs};
    use std::fs;

    fn provider() -> CryptoProvider {
        rustls::crypto::ring::default_provider()
    }

    fn tmp_certs(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("herd-tls-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn load_certified_key_returns_none_without_leaf() {
        let certs = tmp_certs("none");
        assert!(load_certified_key(&certs, "web.test", &provider()).is_none());
        let _ = fs::remove_dir_all(&certs);
    }

    #[test]
    fn load_certified_key_roundtrip_with_real_openssl() {
        let Some(openssl) = find_program("openssl", &path_dirs()) else {
            // No openssl on this machine: the error path is the test.
            return;
        };
        let certs = tmp_certs("roundtrip");
        ensure_ca(&certs, &openssl).unwrap();
        create_leaf(&certs, "web.test", &openssl).unwrap();
        let loaded = load_certified_key(&certs, "web.test", &provider());
        assert!(loaded.is_some(), "the leaf just created should load");
        assert_eq!(loaded.unwrap().cert.len(), 1);
        // No leaf for any other name, and a missing key file is
        // refused instead of served.
        assert!(load_certified_key(&certs, "blog.test", &provider()).is_none());
        fs::remove_file(leaf_key_path(&certs, "web.test")).unwrap();
        assert!(load_certified_key(&certs, "web.test", &provider()).is_none());
        let _ = fs::remove_dir_all(&certs);
    }

    #[test]
    fn build_tls_config_succeeds_without_any_leaf() {
        let config_dir = tmp_certs("config");
        assert!(build_tls_config(&config_dir).is_ok());
        let _ = fs::remove_dir_all(&config_dir);
    }
}

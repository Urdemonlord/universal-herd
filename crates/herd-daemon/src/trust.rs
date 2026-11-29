//! Local CA trust (PR-3): install the daemon's CA into the OS
//! trust store, and remove it again. The CA itself is created by
//! `domains.secure` (`certs.rs`); this module only moves it into
//! and out of the system store.
//!
//! Like `dns::install_resolver`, there is no setuid/sudo helper:
//! registration needs privilege, so as a non-root user the
//! command fails and the error names the exact privileged command
//! to run instead of pretending it worked. Install and uninstall
//! are idempotent: installing an already-trusted CA (or removing
//! one that was never installed) succeeds with a note, it does
//! not fail and does not duplicate the entry.
//!
//! The live paths mutate the real system trust store and need
//! privilege, so they are only exercised by tests when
//! `HERD_TEST_LIVE_TRUST=1` is set (see `tests/tls_pr3.rs`).
//! The safe paths (no CA yet, not installed, non-root refusal)
//! are tested without the flag.

/// `fs` is only used by the Linux, macOS, and Windows branches
/// (and the unit tests, which need it on every OS): the Windows
/// branches shell out to PowerShell but read the CA file to
/// compare thumbprints.
#[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(any(test, target_os = "macos", target_os = "windows"))]
use crate::certs::CA_ISSUER;
use crate::certs::{ca_crt_path, certs_dir};
use crate::dns::{Check, run_command};
#[cfg(target_os = "linux")]
use crate::runtimes::{find_program, path_dirs};

/// How the CA was installed, for `trust.install` replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustMethod {
    /// Linux, Debian/Ubuntu `/usr/local/share/ca-certificates`
    /// + `update-ca-certificates`.
    DebianCaCertificates,
    /// macOS, System keychain via `security add-trusted-cert`.
    MacOsKeychain,
    /// Windows, Local Machine Root store via PowerShell.
    WindowsRootStore,
}

impl TrustMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DebianCaCertificates => "debian-ca-certificates",
            Self::MacOsKeychain => "macos-keychain",
            Self::WindowsRootStore => "windows-root-store",
        }
    }
}

/// The Herd CA certificate path, or the error to report when no
/// CA exists yet. Trust install needs a CA first.
fn ca_path_or_error(config_dir: &Path) -> Result<PathBuf, String> {
    let ca = ca_crt_path(&certs_dir(config_dir));
    if ca.is_file() {
        Ok(ca)
    } else {
        Err("no Herd CA yet; run `herd domains secure <domain>` first".into())
    }
}

/// True when the system bundle text already contains this CA
/// certificate. Pure over the text so it is unit-testable without
/// a trust store. The CA file ends with a newline; `trim` keeps a
/// bundle that stores the block without a trailing newline from
/// reporting a false no. Linux-only: the other platforms compare
/// certificates, not bundle text.
#[cfg(any(test, target_os = "linux"))]
fn bundle_contains_ca(bundle: &str, ca: &str) -> bool {
    let ca = ca.trim();
    !ca.is_empty() && bundle.contains(ca)
}

/// Install the Herd CA into the OS trust store. Returns the
/// method used and what was done (or that it was already
/// trusted).
pub fn install_ca_trust(config_dir: &Path) -> Result<(TrustMethod, String), String> {
    #[cfg(target_os = "linux")]
    {
        let ca = ca_path_or_error(config_dir)?;
        let bundle = Path::new("/etc/ssl/certs/ca-certificates.crt");
        if let (Ok(ca_text), Ok(bundle_text)) =
            (fs::read_to_string(&ca), fs::read_to_string(bundle))
            && bundle_contains_ca(&bundle_text, &ca_text)
        {
            return Ok((
                TrustMethod::DebianCaCertificates,
                "Herd CA is already in the system bundle".into(),
            ));
        }
        if find_program("update-ca-certificates", &path_dirs()).is_none() {
            return Err(
                "update-ca-certificates was not found; this machine does not use the Debian CA store. \
                Install the CA manually into your distribution's store, e.g. on RHEL/Fedora copy the CA to \
                /etc/pki/ca-trust/source/anchors/herd-ca.crt and run `sudo update-ca-trust`"
                    .into(),
            );
        }
        let dest = Path::new("/usr/local/share/ca-certificates/herd-ca.crt");
        // R2A-10 (code part): refuse to overwrite a dest file
        // that holds a different certificate. The shared anchor
        // path may already belong to another Herd CA (or another
        // CA entirely); silently replacing it would break the
        // HTTPS that trusts it.
        if dest.is_file()
            && let (Ok(dest_bytes), Ok(ca_bytes)) = (fs::read(dest), fs::read(&ca))
            && !same_ca_bytes(&dest_bytes, &ca_bytes)
        {
            return Err(format!(
                "{} already contains a different certificate than the Herd CA; refusing to overwrite it. \
                Remove it by hand if it really is a stale Herd CA, then run `herd trust install` again",
                dest.display()
            ));
        }
        fs::copy(&ca, dest).map_err(|error| {
            format!(
                "cannot copy the Herd CA to {}: {error}. Trust install needs privilege: run as root, \
                or run `sudo cp {} /usr/local/share/ca-certificates/herd-ca.crt && sudo update-ca-certificates` yourself",
                dest.display(),
                ca.display(),
            )
        })?;
        run_command("update-ca-certificates", &[]).map_err(|error| {
            format!(
                "{error}. Trust install needs privilege: run `sudo update-ca-certificates` yourself"
            )
        })?;
        Ok((
            TrustMethod::DebianCaCertificates,
            "installed the Herd CA into /usr/local/share/ca-certificates/herd-ca.crt and ran update-ca-certificates"
                .into(),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let ca = ca_path_or_error(config_dir)?;
        let ca_pem =
            fs::read_to_string(&ca).map_err(|error| format!("cannot read the Herd CA: {error}"))?;
        let ca_str = ca.to_string_lossy().into_owned();
        // R2B-11: presence in the keychain is not root trust.
        // A certificate can sit in the System keychain with no
        // trust settings (imported by hand, or left over after a
        // `remove-trusted-cert`). Verify the trust settings with
        // `verify-cert` before reporting "already trusted"; when
        // the check fails, fall through to `add-trusted-cert`,
        // which (re-)applies the settings to the cert that is
        // already there. A verification failure never blocks the
        // install: the worst case is one redundant
        // `add-trusted-cert`, never a false "already trusted".
        let mut already_present = false;
        if let Ok(found_pem) = run_command(
            "security",
            &[
                "find-certificate",
                "-p",
                "-c",
                CA_ISSUER,
                "-a",
                "/Library/Keychains/System.keychain",
            ],
        ) && keychain_has_current_ca(&ca_pem, &found_pem)
        {
            already_present = true;
            if run_command("security", &macos_verify_cert_args(&ca_str)).is_ok() {
                return Ok((
                    TrustMethod::MacOsKeychain,
                    "Herd CA is already in the System keychain".into(),
                ));
            }
        }
        run_command(
            "security",
            &[
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                "/Library/Keychains/System.keychain",
                &ca_str,
            ],
        )
        .map_err(|error| {
            format!(
                "{error}. Trust install needs privilege: run as root, or run \
                `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain {ca_str}` yourself"
            )
        })?;
        Ok((
            TrustMethod::MacOsKeychain,
            if already_present {
                "Herd CA was already in the System keychain; applied the trusted-root settings to it"
                    .into()
            } else {
                "added the Herd CA to the System keychain as a trusted root".into()
            },
        ))
    }
    #[cfg(target_os = "windows")]
    {
        let ca = ca_path_or_error(config_dir)?;
        let ca_str = ca.to_string_lossy().into_owned();
        // R2B-8: a subject match is not the current CA. After a
        // regeneration, a stale Herd CA with the same subject
        // would report "already installed" while the new CA was
        // never imported. Compare thumbprints instead: only an
        // identical SHA-1 is a no-op; anything else falls
        // through to the import below. A CA whose thumbprint
        // cannot be computed is imported, never claimed trusted.
        let current_thumbprint =
            fs::read_to_string(&ca).ok().and_then(|ca_pem| ca_thumbprint(&ca_pem));
        if let Ok(found) =
            run_command("powershell", &["-NoProfile", "-Command", &windows_list_command()])
            && let Some(thumbprint) = &current_thumbprint
            && list_contains_thumbprint(&found, thumbprint)
        {
            return Ok((
                TrustMethod::WindowsRootStore,
                "Herd CA is already in the Local Machine Root store".into(),
            ));
        }
        run_command("powershell", &["-NoProfile", "-Command", &windows_install_command(&ca_str)])
            .map_err(|error| {
            format!(
                "{error}. Trust install needs an elevated PowerShell: run PowerShell as \
                Administrator and run `{}` yourself",
                windows_install_command(&ca_str)
            )
        })?;
        Ok((
            TrustMethod::WindowsRootStore,
            "imported the Herd CA into the Local Machine Root store".into(),
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = config_dir;
        Err("CA trust install is not implemented for this OS yet".into())
    }
}

/// Undo `install_ca_trust`: remove the Herd CA from the OS trust
/// store. A CA that was never installed is not an error;
/// uninstall is idempotent.
pub fn uninstall_ca_trust(config_dir: &Path) -> Result<(TrustMethod, String), String> {
    #[cfg(target_os = "linux")]
    {
        // The Linux store path does not depend on the daemon
        // config dir; the other platforms read the CA from it.
        // The CA file is only used to compare the anchor's
        // contents (R2A-10): uninstall still works after the
        // config dir was deleted, it just cannot tell a foreign
        // anchor from a Herd one.
        let dest = Path::new("/usr/local/share/ca-certificates/herd-ca.crt");
        let ca = ca_path_or_error(config_dir).ok();
        uninstall_ca_trust_linux(dest, ca.as_deref(), || run_command("update-ca-certificates", &[]))
    }
    #[cfg(target_os = "macos")]
    {
        // No CA file is needed: uninstall removes whatever Herd CA
        // is in the keychain, identified by fingerprint. The
        // certificates are enumerated first, their trust settings
        // removed per exported certificate, then each item is
        // deleted by its SHA-1 hash.
        //
        // R2B-5: a failed store query is an error, not proof of
        // absence. A no-op success requires a query that ran and
        // found nothing.
        let hashes_output = run_command(
            "security",
            &[
                "find-certificate",
                "-Z",
                "-c",
                CA_ISSUER,
                "-a",
                "/Library/Keychains/System.keychain",
            ],
        )
        .map_err(|error| format!("cannot query the System keychain: {error}"))?;
        let hashes = parse_keychain_hashes(&hashes_output);
        if hashes.is_empty() {
            return Ok((
                TrustMethod::MacOsKeychain,
                "Herd CA is not in the System keychain; nothing to uninstall".into(),
            ));
        }
        // R2B-12: `remove-trusted-cert -d` needs a certificate
        // file, but the CA file may be gone (config dir deleted,
        // CA regenerated). Export each matching keychain
        // certificate to a temp file and remove the trust
        // settings from that, instead of skipping the step when
        // the CA file is missing. Best effort, as before: if the
        // settings were already removed by hand this fails, but
        // the cert deletion below is the authoritative cleanup.
        // The CA file is kept only as a fallback when the
        // keychain export itself fails.
        match run_command(
            "security",
            &[
                "find-certificate",
                "-p",
                "-c",
                CA_ISSUER,
                "-a",
                "/Library/Keychains/System.keychain",
            ],
        ) {
            Ok(found_pem) => {
                for pem in split_pem_blocks(&found_pem) {
                    let tmp = temp_pem_path();
                    if fs::write(&tmp, &pem).is_ok() {
                        let tmp_str = tmp.to_string_lossy().into_owned();
                        let _ = run_command("security", &["remove-trusted-cert", "-d", &tmp_str]);
                        let _ = fs::remove_file(&tmp);
                    }
                }
            }
            Err(_) => {
                if let Ok(ca) = ca_path_or_error(config_dir) {
                    let ca_str = ca.to_string_lossy().into_owned();
                    let _ = run_command("security", &["remove-trusted-cert", "-d", &ca_str]);
                }
            }
        }
        // R2B-6: delete by fingerprint, not by name. A
        // `delete-certificate -c` match is ambiguous once two
        // generations of the CA share the issuer name, and on
        // some macOS versions it deletes only the first match,
        // leaving the uninstall half-done.
        for hash in &hashes {
            run_command(
                "security",
                &["delete-certificate", "-Z", hash, "/Library/Keychains/System.keychain"],
            )
            .map_err(|error| {
                format!(
                    "{error}. Trust uninstall needs privilege: run as root, or run \
                    `sudo security delete-certificate -c '{CA_ISSUER}' /Library/Keychains/System.keychain` yourself"
                )
            })?;
        }
        Ok((TrustMethod::MacOsKeychain, "removed the Herd CA from the System keychain".into()))
    }
    #[cfg(target_os = "windows")]
    {
        // No CA file is needed: uninstall removes whatever Herd CA
        // is in the store, identified by subject.
        let _ = config_dir;
        // R2B-5: a failed store query is an error, not proof of
        // absence. A no-op success requires a query that ran and
        // found nothing.
        let found = run_command("powershell", &["-NoProfile", "-Command", &windows_list_command()])
            .map(|output| !output.trim().is_empty())
            .map_err(|error| format!("cannot query the Local Machine Root store: {error}"))?;
        if !found {
            return Ok((
                TrustMethod::WindowsRootStore,
                "Herd CA is not in the Local Machine Root store; nothing to uninstall".into(),
            ));
        }
        run_command("powershell", &["-NoProfile", "-Command", &windows_remove_command()]).map_err(
            |error| {
                format!(
                    "{error}. Trust uninstall needs an elevated PowerShell: run PowerShell as \
                    Administrator and run `{}` yourself",
                    windows_remove_command()
                )
            },
        )?;
        Ok((
            TrustMethod::WindowsRootStore,
            "removed the Herd CA from the Local Machine Root store".into(),
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = config_dir;
        Err("CA trust uninstall is not implemented for this OS yet".into())
    }
}

/// Linux uninstall against an explicit store path, so the
/// no-op path (nothing installed) is unit-testable without
/// touching the real system store: the default integration test
/// must never call `trust.uninstall`, because it would delete a
/// real installed Herd CA when one is present.
///
/// `ca` is the CA being uninstalled, when the config dir still
/// has one; `refresh` runs `update-ca-certificates` and is a
/// parameter so tests can stub it (the real command needs
/// privilege and rewrites the system bundle).
#[cfg(any(test, target_os = "linux"))]
fn uninstall_ca_trust_linux<F>(
    dest: &Path,
    ca: Option<&Path>,
    refresh: F,
) -> Result<(TrustMethod, String), String>
where
    F: FnOnce() -> Result<String, String>,
{
    let present = dest.is_file();
    if present {
        // R2A-10 (code part): only remove the anchor when it
        // holds the CA being uninstalled. A foreign certificate
        // at the shared path must never be deleted by a Herd
        // uninstall. When the CA file is gone there is nothing
        // to compare against, so the anchor is removed as before.
        if let Some(ca_path) = ca
            && let (Ok(dest_bytes), Ok(ca_bytes)) = (fs::read(dest), fs::read(ca_path))
            && !same_ca_bytes(&dest_bytes, &ca_bytes)
        {
            return Err(format!(
                "{} contains a different certificate than the Herd CA being uninstalled; refusing to remove it. \
                Remove it by hand if it really is a stale Herd CA, then run `sudo update-ca-certificates` yourself",
                dest.display()
            ));
        }
        fs::remove_file(dest).map_err(|error| {
            format!(
                "cannot remove {}: {error}. Trust uninstall needs privilege: run as root, \
                or run `sudo rm /usr/local/share/ca-certificates/herd-ca.crt && sudo update-ca-certificates` yourself",
                dest.display(),
            )
        })?;
    }
    // R2B-10: refresh the bundle even when the anchor was never
    // there. Without it, a bundle that still contains the CA
    // (installed by hand, or left over from a partial uninstall)
    // keeps trusting it after a "successful" uninstall. A failed
    // refresh is an error, not a silent no-op.
    refresh().map_err(|error| {
        if present {
            format!(
                "{error}. The CA file was removed but the bundle was not refreshed: run `sudo update-ca-certificates` yourself"
            )
        } else {
            format!(
                "{error}. The system bundle was not refreshed: run `sudo update-ca-certificates` yourself"
            )
        }
    })?;
    Ok((
        TrustMethod::DebianCaCertificates,
        if present {
            "removed the Herd CA from /usr/local/share/ca-certificates and ran update-ca-certificates"
                .into()
        } else {
            "Herd CA was not installed in the system bundle; nothing to uninstall (system bundle refreshed)"
                .into()
        },
    ))
}

/// True when two PEM byte strings hold the same certificate,
/// ignoring leading/trailing whitespace (a trailing newline is
/// not part of the certificate). Pure over bytes so it is
/// unit-testable without a trust store.
#[cfg(any(test, target_os = "linux"))]
fn same_ca_bytes(a: &[u8], b: &[u8]) -> bool {
    fn trim(bytes: &[u8]) -> &[u8] {
        let mut start = 0;
        let mut end = bytes.len();
        while start < end && matches!(bytes[start], b' ' | b'\t' | b'\r' | b'\n') {
            start += 1;
        }
        while end > start && matches!(bytes[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
            end -= 1;
        }
        &bytes[start..end]
    }
    trim(a) == trim(b)
}

/// PowerShell that prints the thumbprint of every Herd CA in the
/// Local Machine Root store (empty output when none is present).
/// Shared by install, uninstall, and the doctor probe so the
/// subject match stays in one place.
///
/// The store is queried through .NET (`X509Store`), not the
/// `Cert:` drive: the drive is provided by the PKI module, and
/// CI proved it stays missing in a non-interactive
/// `-NoProfile -Command` session even after an explicit
/// `Import-Module PKI`. The .NET query needs no module and no
/// drive, and comparing the `Subject` property (not parsing
/// command output) keeps the match independent of the Windows
/// UI language.
#[cfg(any(test, target_os = "windows"))]
fn windows_list_command() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine'); $store.Open('ReadOnly'); $store.Certificates | Where-Object {{ $_.Subject -eq 'CN={CA_ISSUER}' }} | Select-Object -ExpandProperty Thumbprint"
    )
}

/// PowerShell that imports the Herd CA into the Local Machine
/// Root store. Shared by the install call and its error message
/// so the manual fallback prints exactly what install runs.
#[cfg(any(test, target_os = "windows"))]
fn windows_install_command(ca_str: &str) -> String {
    // R2B-9: the path is interpolated into a single-quoted
    // PowerShell string literal, so a `'` in it must be doubled
    // (`''`), or the command breaks (or, worse, the tail of the
    // path is parsed as code). Doubling is the PowerShell
    // escaping for single-quoted literals.
    let escaped = ca_str.replace('\'', "''");
    format!(
        "$ErrorActionPreference = 'Stop'; $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{escaped}'); $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine'); $store.Open('ReadWrite'); $store.Add($cert)"
    )
}

/// PowerShell that removes every Herd CA from the Local Machine
/// Root store. The matches are collected into an array first:
/// removing from the store while enumerating its live
/// certificate collection would invalidate the enumerator.
#[cfg(any(test, target_os = "windows"))]
fn windows_remove_command() -> String {
    // `$ErrorActionPreference = 'Stop'` first: a failed `Open`
    // is only statement-terminating by default, so without it
    // the script would carry on with an unopened store, find
    // zero certificates, and report a successful removal that
    // never happened.
    format!(
        "$ErrorActionPreference = 'Stop'; $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine'); $store.Open('ReadWrite'); @($store.Certificates | Where-Object {{ $_.Subject -eq 'CN={CA_ISSUER}' }}) | ForEach-Object {{ $store.Remove($_) }}"
    )
}

/// Normalized body of a PEM certificate (the base64 payload,
/// no header, footer, or whitespace), so the same certificate
/// compares equal regardless of line wrapping.
#[cfg(any(test, target_os = "macos", target_os = "windows"))]
fn pem_body(pem: &str) -> String {
    pem.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect()
}

/// True when any certificate in `keychain_pem` (PEM blocks
/// printed by `security find-certificate -p`) is the same
/// certificate as `ca_pem`. Pure over the text so it is
/// unit-testable without a keychain.
#[cfg(any(test, target_os = "macos"))]
fn keychain_has_current_ca(ca_pem: &str, keychain_pem: &str) -> bool {
    let current = pem_body(ca_pem);
    if current.is_empty() {
        return false;
    }
    keychain_pem.split("-----BEGIN CERTIFICATE-----").skip(1).any(|block| {
        let end = block.find("-----END CERTIFICATE-----").unwrap_or(block.len());
        pem_body(&block[..end]) == current
    })
}

/// SHA-1 hashes printed by `security find-certificate -Z`, one
/// per matching certificate. The line is matched tolerantly
/// (`SHA-1 hash:` may be quoted in the attribute dump);
/// anything that is not a hash line is ignored.
#[cfg(any(test, target_os = "macos"))]
fn parse_keychain_hashes(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once("SHA-1 hash:")?;
            let hash = rest
                .trim()
                .trim_matches('"')
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches('"');
            if hash.is_empty() { None } else { Some(hash.to_string()) }
        })
        .collect()
}

/// The individual PEM blocks in `find-certificate -p` output,
/// each a complete `-----BEGIN/END CERTIFICATE-----` block.
#[cfg(any(test, target_os = "macos"))]
fn split_pem_blocks(pem: &str) -> Vec<String> {
    pem.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|block| {
            let end = block.find("-----END CERTIFICATE-----")?;
            Some(format!("-----BEGIN CERTIFICATE-----{}-----END CERTIFICATE-----\n", &block[..end]))
        })
        .collect()
}

/// Arguments for `security verify-cert -c <ca> -p ssl`: checks
/// whether the CA is trusted for SSL, which is what the
/// `add-trusted-cert -r trustRoot` settings grant (R2B-11).
#[cfg(any(test, target_os = "macos"))]
fn macos_verify_cert_args(ca_str: &str) -> [&str; 5] {
    ["verify-cert", "-c", ca_str, "-p", "ssl"]
}

/// Unique temp path for one exported keychain certificate
/// (R2B-12). The file is written, passed to
/// `remove-trusted-cert -d`, and removed right after. macOS-only:
/// its only caller is the macOS uninstall path, so compiling it
/// for tests on other platforms would leave it unused.
#[cfg(target_os = "macos")]
fn temp_pem_path() -> PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    std::env::temp_dir().join(format!("herd-remove-trusted-{}-{nanos}.pem", std::process::id()))
}

/// SHA-1 digest of `data`, as lowercase hex. Implemented here
/// (stdlib only) because the daemon has no hash dependency and
/// the Windows store reports thumbprints as SHA-1.
#[cfg(any(test, target_os = "windows"))]
fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp =
                a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}

/// Decode standard base64 (whitespace ignored, padding
/// tolerated). `None` on any character outside the alphabet.
#[cfg(any(test, target_os = "windows"))]
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut nbits = 0;
    for &byte in input.as_bytes() {
        if byte == b'=' {
            break;
        }
        if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        acc = (acc << 6) | value(byte)?;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Some(out)
}

/// SHA-1 thumbprint of a PEM certificate (the form PowerShell's
/// `X509Certificate2.Thumbprint` reports: uppercase hex without
/// separators). `None` when the PEM is not decodable.
#[cfg(any(test, target_os = "windows"))]
fn ca_thumbprint(ca_pem: &str) -> Option<String> {
    let der = base64_decode(&pem_body(ca_pem))?;
    if der.is_empty() {
        return None;
    }
    Some(sha1_hex(&der).to_ascii_uppercase())
}

/// True when the thumbprint list printed by
/// `windows_list_command` contains `thumbprint`. Shared by the
/// Windows install no-op check (R2B-8) and the doctor probe
/// (R2A-25) so both agree on what "the current CA" means.
#[cfg(any(test, target_os = "windows"))]
fn list_contains_thumbprint(list_output: &str, thumbprint: &str) -> bool {
    let want = thumbprint.trim();
    !want.is_empty() && list_output.lines().any(|line| line.trim().eq_ignore_ascii_case(want))
}

/// Whether the Herd CA exists, and whether the OS trusts it.
/// Moved here from `dns.rs` when trust install landed (PR-3):
/// the probe reads the same stores install writes, so it lives
/// with the install code. Every probe reports what it actually
/// found; anything that cannot be detected is `unknown`, never a
/// guessed yes.
pub fn probe_ca_trust(config_dir: &Path) -> (bool, Check, String) {
    let ca = ca_crt_path(&certs_dir(config_dir));
    if !ca.exists() {
        return (
            false,
            Check::No,
            "no Herd CA yet; run `herd domains secure <domain>` first".into(),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let bundle = std::path::Path::new("/etc/ssl/certs/ca-certificates.crt");
        match (fs::read_to_string(&ca), fs::read_to_string(bundle)) {
            (Ok(ca_text), Ok(bundle_text)) => {
                if bundle_contains_ca(&bundle_text, &ca_text) {
                    (true, Check::Yes, "Herd CA is in /etc/ssl/certs/ca-certificates.crt".into())
                } else {
                    (
                        true,
                        Check::No,
                        "Herd CA exists but is not in the system bundle; run `herd trust install`"
                            .into(),
                    )
                }
            }
            (Err(error), _) => (true, Check::Unknown, format!("cannot read the Herd CA: {error}")),
            (_, Err(_)) => (
                true,
                Check::Unknown,
                "no Debian/Ubuntu CA bundle found; RHEL-style trust stores are not probed yet"
                    .into(),
            ),
        }
    }
    #[cfg(target_os = "macos")]
    {
        // `find-certificate -c` matches by name only, so an
        // older Herd CA would report the current one as trusted.
        // Compare the certificate itself instead: print the
        // keychain matches as PEM and check whether any of them
        // is byte-for-byte the current CA.
        match fs::read_to_string(&ca) {
            Err(error) => (true, Check::Unknown, format!("cannot read the Herd CA: {error}")),
            Ok(ca_pem) => match run_command(
                "security",
                &[
                    "find-certificate",
                    "-p",
                    "-c",
                    CA_ISSUER,
                    "-a",
                    "/Library/Keychains/System.keychain",
                ],
            ) {
                Ok(found_pem)
                    if !found_pem.contains("-----BEGIN CERTIFICATE-----") =>
                {
                    (
                        true,
                        Check::No,
                        "Herd CA is not in the System keychain; run `herd trust install`".into(),
                    )
                }
                Ok(found_pem) if keychain_has_current_ca(&ca_pem, &found_pem) => {
                    (true, Check::Yes, "Herd CA is in the System keychain".into())
                }
                Ok(_) => (
                    true,
                    Check::No,
                    "a Herd CA is in the System keychain, but it is not the current one; run `herd trust install`"
                        .into(),
                ),
                // The query itself failed to run (no `security`
                // binary, a broken keychain): that is not proof
                // the CA is absent, so report unknown with the
                // diagnostic instead of a confident no.
                Err(error) => (
                    true,
                    Check::Unknown,
                    format!("cannot query the System keychain: {error}"),
                ),
            },
        }
    }
    #[cfg(target_os = "windows")]
    {
        // R2A-25: compare thumbprints, not the subject. A stale
        // Herd CA with the same subject used to report trusted
        // after a regeneration; only the current CA's SHA-1
        // thumbprint is a yes, another Herd CA is a no with a
        // pointer at the fix.
        let current_thumbprint = match fs::read_to_string(&ca) {
            Ok(ca_pem) => match ca_thumbprint(&ca_pem) {
                Some(thumbprint) => thumbprint,
                None => {
                    return (
                        true,
                        Check::Unknown,
                        "cannot parse the Herd CA certificate; run `herd trust install`".into(),
                    );
                }
            },
            Err(error) => {
                return (true, Check::Unknown, format!("cannot read the Herd CA: {error}"));
            }
        };
        match run_command("powershell", &["-NoProfile", "-Command", &windows_list_command()]) {
            Ok(found) if list_contains_thumbprint(&found, &current_thumbprint) => {
                (true, Check::Yes, "Herd CA is in the Local Machine Root store".into())
            }
            Ok(found) if !found.trim().is_empty() => (
                true,
                Check::No,
                "a Herd CA is in the Local Machine Root store, but it is not the current one; run `herd trust install`"
                    .into(),
            ),
            Ok(_) => (
                true,
                Check::No,
                "Herd CA is not in the Local Machine Root store; run `herd trust install`".into(),
            ),
            Err(error) => (
                true,
                Check::Unknown,
                format!("cannot query the Local Machine Root store: {error}"),
            ),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = ca;
        (true, Check::Unknown, "CA trust detection is not implemented for this OS yet".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_body_ignores_line_wrapping() {
        let a = "-----BEGIN CERTIFICATE-----\nAAAABBBB\nCCCC\n-----END CERTIFICATE-----\n";
        let b = "-----BEGIN CERTIFICATE-----\nAAAA\nBBBBCCCC\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_body(a), pem_body(b));
        assert_eq!(pem_body(a), "AAAABBBBCCCC");
    }

    #[test]
    fn keychain_match_needs_the_same_certificate() {
        let ca = "-----BEGIN CERTIFICATE-----\nAAAABBBB\n-----END CERTIFICATE-----\n";
        let same_wrapped = "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----\n";
        let other = "-----BEGIN CERTIFICATE-----\nXXXXYYYY\n-----END CERTIFICATE-----\n";
        assert!(keychain_has_current_ca(ca, same_wrapped));
        assert!(!keychain_has_current_ca(ca, other));
        assert!(!keychain_has_current_ca(ca, ""));
        assert!(!keychain_has_current_ca("", same_wrapped));
        // An older cert next to the current one still matches.
        let both = format!("{other}{same_wrapped}");
        assert!(keychain_has_current_ca(ca, &both));
    }

    #[test]
    fn bundle_contains_ca_ignores_trailing_newline() {
        let ca = "-----BEGIN CERTIFICATE-----\nAAAABBBB\n-----END CERTIFICATE-----\n";
        let bundle = format!("other cert\n{ca}");
        assert!(bundle_contains_ca(&bundle, ca));
        assert!(bundle_contains_ca(&bundle, ca.trim()));
        assert!(!bundle_contains_ca(
            &bundle,
            "-----BEGIN CERTIFICATE-----\nXXXX\n-----END CERTIFICATE-----\n"
        ));
        assert!(!bundle_contains_ca(&bundle, ""));
        assert!(!bundle_contains_ca("", ca));
    }

    #[test]
    fn windows_list_command_queries_the_dotnet_store_without_the_cert_drive() {
        let command = windows_list_command();
        assert!(command.starts_with("$ErrorActionPreference = 'Stop'; "), "{command}");
        assert!(command.contains("X509Store"), "{command}");
        assert!(command.contains("'Root'"), "{command}");
        assert!(command.contains("'LocalMachine'"), "{command}");
        assert!(command.contains("Open('ReadOnly')"), "{command}");
        assert!(command.contains("CN=Herd Local CA"), "{command}");
        assert!(command.contains("Select-Object -ExpandProperty Thumbprint"), "{command}");
        assert!(!command.contains("Cert:"), "{command}");
        assert!(!command.contains("Import-Module"), "{command}");
    }

    #[test]
    fn windows_install_command_stops_on_a_failed_store_open() {
        let command = windows_install_command("C:\\herd\\ca.crt");
        assert!(command.starts_with("$ErrorActionPreference = 'Stop'; "), "{command}");
        assert!(command.contains("X509Certificate2('C:\\herd\\ca.crt')"), "{command}");
        assert!(command.contains("Open('ReadWrite')"), "{command}");
        assert!(command.contains("Add($cert)"), "{command}");
        assert!(!command.contains("Cert:"), "{command}");
    }

    #[test]
    fn windows_remove_command_removes_by_subject_without_the_cert_drive() {
        let command = windows_remove_command();
        assert!(command.starts_with("$ErrorActionPreference = 'Stop'; "), "{command}");
        assert!(command.contains("X509Store"), "{command}");
        assert!(command.contains("Open('ReadWrite')"), "{command}");
        assert!(command.contains("CN=Herd Local CA"), "{command}");
        assert!(command.contains("Remove($_)"), "{command}");
        assert!(!command.contains("Cert:"), "{command}");
        assert!(!command.contains("Import-Module"), "{command}");
    }

    #[test]
    fn install_without_a_ca_reports_the_missing_ca() {
        let config_dir =
            std::env::temp_dir().join(format!("herd-trust-test-noca-{}", std::process::id()));
        let _ = fs::remove_dir_all(&config_dir);
        fs::create_dir_all(&config_dir).unwrap();
        let error = install_ca_trust(&config_dir).unwrap_err();
        assert!(error.contains("no Herd CA yet"), "{error}");
        let _ = fs::remove_dir_all(&config_dir);
    }

    fn trust_tmp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("herd-trust-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn linux_uninstall_noop_when_dest_absent() {
        // R2B-10: the no-op path now refreshes the bundle too;
        // the refresh is stubbed so no system store is touched.
        let dir = trust_tmp_dir("noop");
        let dest = dir.join("herd-ca.crt");
        let refreshed = std::cell::Cell::new(false);
        let (method, detail) = uninstall_ca_trust_linux(&dest, None, || {
            refreshed.set(true);
            Ok("refreshed".to_string())
        })
        .unwrap();
        assert!(refreshed.get(), "bundle refresh must run even when the anchor is absent");
        assert_eq!(method, TrustMethod::DebianCaCertificates);
        assert!(detail.contains("nothing to uninstall"), "{detail}");
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_uninstall_propagates_a_failed_refresh_when_dest_absent() {
        // R2B-10: a failed refresh is an error, not a silent
        // no-op, even when there was nothing to remove.
        let dir = trust_tmp_dir("refresh-fail");
        let dest = dir.join("herd-ca.crt");
        let error = uninstall_ca_trust_linux(&dest, None, || {
            Err("update-ca-certificates failed: boom".to_string())
        })
        .unwrap_err();
        assert!(error.contains("not refreshed"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_uninstall_refuses_a_foreign_anchor() {
        // R2A-10 (code part): uninstall must not delete an
        // anchor that holds a different certificate.
        let dir = trust_tmp_dir("foreign");
        let dest = dir.join("herd-ca.crt");
        let ca = dir.join("current-ca.crt");
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nFOREIGN\n-----END CERTIFICATE-----\n")
            .unwrap();
        fs::write(&ca, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        let refreshed = std::cell::Cell::new(false);
        let error = uninstall_ca_trust_linux(&dest, Some(&ca), || {
            refreshed.set(true);
            Ok("refreshed".to_string())
        })
        .unwrap_err();
        assert!(error.contains("different certificate"), "{error}");
        assert!(dest.is_file(), "foreign anchor must survive the uninstall");
        assert!(!refreshed.get(), "nothing changed, so no refresh is needed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_uninstall_removes_a_matching_anchor_and_refreshes() {
        let dir = trust_tmp_dir("matching");
        let dest = dir.join("herd-ca.crt");
        let ca = dir.join("current-ca.crt");
        // Same certificate, different trailing newline: the
        // comparison tolerates surrounding whitespace.
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----")
            .unwrap();
        fs::write(&ca, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        let refreshed = std::cell::Cell::new(false);
        let (method, detail) = uninstall_ca_trust_linux(&dest, Some(&ca), || {
            refreshed.set(true);
            Ok("refreshed".to_string())
        })
        .unwrap();
        assert_eq!(method, TrustMethod::DebianCaCertificates);
        assert!(detail.contains("removed"), "{detail}");
        assert!(!dest.exists());
        assert!(refreshed.get());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_ca_bytes_ignores_surrounding_whitespace() {
        assert!(same_ca_bytes(b"ABC\n", b"ABC"));
        assert!(same_ca_bytes(b"  ABC  \n", b"ABC"));
        assert!(!same_ca_bytes(b"ABC", b"ABD"));
        assert!(!same_ca_bytes(b"", b"ABC"));
    }

    #[test]
    fn sha1_hex_matches_known_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"The quick brown fox jumps over the lazy dog"),
            "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
        );
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn base64_decode_round_trips() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("QUJD").unwrap(), b"ABC");
        assert_eq!(base64_decode("YWJjZA==").unwrap(), b"abcd");
        assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
        assert!(base64_decode("aGVsbG8!").is_none());
    }

    #[test]
    fn ca_thumbprint_is_the_sha1_of_the_der() {
        // DER bytes "abc" (not a real certificate, but the
        // thumbprint is just SHA-1 over the DER).
        let pem = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";
        assert_eq!(ca_thumbprint(pem).as_deref(), Some("A9993E364706816ABA3E25717850C26C9CD0D89D"));
        assert_eq!(ca_thumbprint("!!!"), None);
        assert_eq!(
            ca_thumbprint("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n"),
            None
        );
    }

    #[test]
    fn list_contains_thumbprint_matches_case_insensitively() {
        let output = "ABCDEF0123456789ABCDEF0123456789ABCDEF01\r\n1234567890ABCDEF1234567890ABCDEF12345678\r\n";
        assert!(list_contains_thumbprint(output, "abcdef0123456789abcdef0123456789abcdef01"));
        assert!(list_contains_thumbprint(output, "  ABCDEF0123456789ABCDEF0123456789ABCDEF01  "));
        assert!(!list_contains_thumbprint(output, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
        assert!(!list_contains_thumbprint("", "ABCDEF0123456789ABCDEF0123456789ABCDEF01"));
        assert!(!list_contains_thumbprint(output, ""));
    }

    #[test]
    fn parse_keychain_hashes_reads_sha1_lines() {
        let output = "keychain: \"/Library/Keychains/System.keychain\"\nclass: \"certificate\"\nattributes:\n    \"alis\"<blob>=\"Herd Local CA\"\n    SHA-1 hash: 12AB34CD56EF789012AB34CD56EF789012AB34CD\n    \"SHA-1 hash: AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555\"\nSHA-256 hash: 9999888877776666555544443333222211110000\n";
        assert_eq!(
            parse_keychain_hashes(output),
            vec![
                "12AB34CD56EF789012AB34CD56EF789012AB34CD",
                "AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"
            ]
        );
        assert!(parse_keychain_hashes("nothing here\n").is_empty());
    }

    #[test]
    fn split_pem_blocks_splits_each_certificate() {
        let a = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let b = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";
        let both = format!("{a}{b}");
        assert_eq!(split_pem_blocks(&both), vec![a.to_string(), b.to_string()]);
        assert!(split_pem_blocks("no certs here").is_empty());
    }

    #[test]
    fn macos_verify_cert_args_check_ssl_trust() {
        assert_eq!(
            macos_verify_cert_args("/tmp/herd/ca.crt"),
            ["verify-cert", "-c", "/tmp/herd/ca.crt", "-p", "ssl"]
        );
    }

    #[test]
    fn windows_install_command_doubles_single_quotes_in_the_path() {
        // R2B-9: a `'` in the path must become `''` inside the
        // single-quoted PowerShell literal.
        let command = windows_install_command("C:\\herd\\o'brien\\ca.crt");
        assert!(command.contains("X509Certificate2('C:\\herd\\o''brien\\ca.crt')"), "{command}");
    }
}

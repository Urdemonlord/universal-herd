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

/// `fs` is only used by the Linux and macOS branches (and the
/// unit tests, which need it on every OS): the Windows branches
/// shell out to PowerShell and never touch the filesystem.
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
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
            return Ok((
                TrustMethod::MacOsKeychain,
                "Herd CA is already in the System keychain".into(),
            ));
        }
        let ca_str = ca.to_string_lossy().into_owned();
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
            "added the Herd CA to the System keychain as a trusted root".into(),
        ))
    }
    #[cfg(target_os = "windows")]
    {
        let ca = ca_path_or_error(config_dir)?;
        let ca_str = ca.to_string_lossy().into_owned();
        if let Ok(found) =
            run_command("powershell", &["-NoProfile", "-Command", &windows_list_command()])
            && !found.trim().is_empty()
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
        let _ = config_dir;
        // The CA file is not needed to uninstall: the installed
        // copy lives in the system store, so uninstall also works
        // after the daemon config dir was deleted.
        let dest = Path::new("/usr/local/share/ca-certificates/herd-ca.crt");
        uninstall_ca_trust_linux(dest)
    }
    #[cfg(target_os = "macos")]
    {
        // No CA file is needed: uninstall removes whatever Herd CA
        // is in the keychain, identified by name. When the CA file
        // exists, its trust settings are removed first; without it
        // the certificate deletion below is the whole uninstall.
        let present = run_command(
            "security",
            &[
                "find-certificate",
                "-p",
                "-c",
                CA_ISSUER,
                "-a",
                "/Library/Keychains/System.keychain",
            ],
        )
        .map(|found_pem| found_pem.contains("-----BEGIN CERTIFICATE-----"))
        .unwrap_or(false);
        if !present {
            return Ok((
                TrustMethod::MacOsKeychain,
                "Herd CA is not in the System keychain; nothing to uninstall".into(),
            ));
        }
        if let Ok(ca) = ca_path_or_error(config_dir) {
            let ca_str = ca.to_string_lossy().into_owned();
            // Best effort: remove the trust settings first. If they
            // were already removed by hand this fails, but the cert
            // item below is the authoritative cleanup, so its failure
            // is the one that matters.
            let _ = run_command("security", &["remove-trusted-cert", "-d", &ca_str]);
        }
        run_command(
            "security",
            &["delete-certificate", "-c", CA_ISSUER, "/Library/Keychains/System.keychain"],
        )
        .map_err(|error| {
            format!(
                "{error}. Trust uninstall needs privilege: run as root, or run \
                `sudo security delete-certificate -c {CA_ISSUER} /Library/Keychains/System.keychain` yourself"
            )
        })?;
        Ok((TrustMethod::MacOsKeychain, "removed the Herd CA from the System keychain".into()))
    }
    #[cfg(target_os = "windows")]
    {
        // No CA file is needed: uninstall removes whatever Herd CA
        // is in the store, identified by subject.
        let _ = config_dir;
        let found = run_command("powershell", &["-NoProfile", "-Command", &windows_list_command()])
            .map(|output| !output.trim().is_empty())
            .unwrap_or(false);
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
#[cfg(any(test, target_os = "linux"))]
fn uninstall_ca_trust_linux(dest: &Path) -> Result<(TrustMethod, String), String> {
    if !dest.is_file() {
        return Ok((
            TrustMethod::DebianCaCertificates,
            "Herd CA was not installed in the system bundle; nothing to uninstall".into(),
        ));
    }
    fs::remove_file(dest).map_err(|error| {
        format!(
            "cannot remove {}: {error}. Trust uninstall needs privilege: run as root, \
            or run `sudo rm /usr/local/share/ca-certificates/herd-ca.crt && sudo update-ca-certificates` yourself",
            dest.display(),
        )
    })?;
    run_command("update-ca-certificates", &[]).map_err(|error| {
        format!(
            "{error}. The CA file was removed but the bundle was not refreshed: run `sudo update-ca-certificates` yourself"
        )
    })?;
    Ok((
        TrustMethod::DebianCaCertificates,
        "removed the Herd CA from /usr/local/share/ca-certificates and ran update-ca-certificates"
            .into(),
    ))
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
    format!(
        "$ErrorActionPreference = 'Stop'; $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{ca_str}'); $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine'); $store.Open('ReadWrite'); $store.Add($cert)"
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
#[cfg(any(test, target_os = "macos"))]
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
        // Subject match only: a stale Herd CA with the same
        // subject reports trusted, the same limitation the macOS
        // probe had before it compared PEM bodies. A thumbprint
        // compare needs the CA's SHA-1, which is not computed
        // here yet.
        match run_command("powershell", &["-NoProfile", "-Command", &windows_list_command()]) {
            Ok(found) if !found.trim().is_empty() => {
                (true, Check::Yes, "Herd CA is in the Local Machine Root store".into())
            }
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

    #[test]
    fn linux_uninstall_noop_when_dest_absent() {
        // The no-op path, pinned in isolation: no system store
        // is touched, no command is run, nothing is created.
        let dir = std::env::temp_dir().join(format!("herd-trust-test-noop-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("herd-ca.crt");
        let (method, detail) = uninstall_ca_trust_linux(&dest).unwrap();
        assert_eq!(method, TrustMethod::DebianCaCertificates);
        assert!(detail.contains("nothing to uninstall"), "{detail}");
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

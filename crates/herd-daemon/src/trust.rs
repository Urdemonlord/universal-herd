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

/// Quote one argument for a POSIX shell command printed in a
/// recovery message (M-30): single-quote the whole argument and
/// escape an embedded `'` as `'\''`, so a CA path with spaces or
/// an apostrophe does not split the printed command. The RPC path
/// itself passes arguments separately and needs no quoting.
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// Fail-closed guard for the shared Linux anchor path (R3N-12).
/// Returns `Ok` only when writing/removing the anchor is safe:
/// the anchor is absent, or it holds exactly the CA being
/// installed/uninstalled. Every other state refuses: a different
/// certificate there, an anchor that cannot be read, a CA that
/// cannot be read, or no local CA at all to compare against.
/// `verb` is "overwrite" (install) or "remove" (uninstall);
/// `manual` names what the operator should run instead.
#[cfg(any(test, target_os = "linux"))]
fn linux_anchor_guard(
    dest: &Path,
    ca: Option<&Path>,
    verb: &str,
    manual: &str,
) -> Result<(), String> {
    if !dest.is_file() {
        return Ok(());
    }
    let Some(ca_path) = ca else {
        return Err(format!(
            "{} exists but there is no local Herd CA to compare it against; refusing to {verb} it. {manual}",
            dest.display()
        ));
    };
    let dest_bytes = match fs::read(dest) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(format!(
                "cannot read {}: {error}; refusing to {verb} it without knowing what it holds. {manual}",
                dest.display()
            ));
        }
    };
    let ca_bytes = match fs::read(ca_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(format!(
                "cannot read the Herd CA at {}: {error}; refusing to {verb} {} without comparing. {manual}",
                ca_path.display(),
                dest.display()
            ));
        }
    };
    if !same_ca_bytes(&dest_bytes, &ca_bytes) {
        return Err(format!(
            "{} contains a different certificate than the Herd CA; refusing to {verb} it. {manual}",
            dest.display()
        ));
    }
    Ok(())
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
        // R2A-10 / R3N-12 (code part): refuse to overwrite a dest
        // file that holds a different certificate. The shared
        // anchor path may already belong to another Herd CA (or
        // another CA entirely); silently replacing it would break
        // the HTTPS that trusts it. The guard is fail-closed: an
        // unreadable anchor or CA refuses too, instead of falling
        // through to the copy.
        linux_anchor_guard(
            dest,
            Some(&ca),
            "overwrite",
            "Remove it by hand if it really is a stale Herd CA, then run `herd trust install` again",
        )?;
        fs::copy(&ca, dest).map_err(|error| {
            format!(
                "cannot copy the Herd CA to {}: {error}. Trust install needs privilege: run as root, \
                or run `sudo cp {} /usr/local/share/ca-certificates/herd-ca.crt && sudo update-ca-certificates` yourself",
                dest.display(),
                shell_quote(&ca.to_string_lossy()),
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
                `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain {}` yourself",
                shell_quote(&ca_str)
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
        // contents (R2A-10 / R3N-12): without it, uninstall
        // refuses to remove the anchor rather than deleting a
        // possibly foreign certificate blind.
        let dest = Path::new("/usr/local/share/ca-certificates/herd-ca.crt");
        let ca = ca_path_or_error(config_dir).ok();
        let bundle = Path::new("/etc/ssl/certs/ca-certificates.crt");
        uninstall_ca_trust_linux(dest, ca.as_deref(), Some(bundle), || {
            run_command("update-ca-certificates", &[])
        })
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
        let entries = parse_keychain_entries(&hashes_output);
        if entries.is_empty() {
            return Ok((
                TrustMethod::MacOsKeychain,
                "Herd CA is not in the System keychain; nothing to uninstall".into(),
            ));
        }
        // R3N-10: `-c` is a substring match, so the enumeration
        // can return certificates that merely contain "Herd Local
        // CA" in their name. Delete only entries whose SHA-1
        // matches the current CA; when there is no current CA,
        // only entries whose CN is exactly the Herd CA name. When
        // the current CA exists but cannot be parsed, nothing is
        // deleted: identity cannot be verified, so refusing is the
        // only safe choice. Anything skipped is reported, never
        // deleted.
        let current_thumbprint = match ca_path_or_error(config_dir) {
            Ok(ca) => {
                match fs::read_to_string(&ca).ok().and_then(|ca_pem| ca_thumbprint(&ca_pem)) {
                    Some(thumbprint) => Some(thumbprint),
                    None => {
                        return Err(
                        "cannot parse the Herd CA certificate, so keychain entries cannot be identified; refusing to delete any. Remove the Herd CA from the System keychain by hand with `sudo security delete-certificate -c 'Herd Local CA' /Library/Keychains/System.keychain`"
                            .into(),
                    );
                    }
                }
            }
            Err(_) => None,
        };
        let (to_delete, skipped) = macos_hashes_to_delete(&entries, current_thumbprint.as_deref());
        if to_delete.is_empty() {
            return Ok((
                TrustMethod::MacOsKeychain,
                format!(
                    "found {} certificate(s) in the System keychain whose name contains \"Herd Local CA\", but none matched the current CA; nothing removed (skipped: {})",
                    entries.len(),
                    skipped.join(", ")
                ),
            ));
        }
        // R2B-12 / R3N-11: `remove-trusted-cert -d` needs a
        // certificate file, but the CA file may be gone (config dir
        // deleted, CA regenerated). Export each matching keychain
        // certificate to a temp file and remove the trust settings
        // from that, instead of skipping the step when the CA file
        // is missing. A failed cleanup keeps the item: deleting it
        // would orphan the trust settings with their only source
        // gone, unless verification proves the settings are
        // already absent. The CA file is kept only as a fallback
        // when no exported block matches the hash.
        let exported = run_command(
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
        .ok()
        .map(|found_pem| split_pem_blocks(&found_pem))
        .unwrap_or_default();
        let ca_fallback = ca_path_or_error(config_dir).ok();
        let mut retained: Vec<String> = Vec::new();
        let mut removed: Vec<String> = Vec::new();
        for hash in &to_delete {
            let mut cleanup: Option<(bool, Option<bool>)> = None;
            if let Some(pem) = macos_pem_for_hash(&exported, hash) {
                // C-14: exclusive creation, retried with a fresh
                // name on collision, so a planted symlink at the
                // predictable temp path cannot redirect this write.
                for _ in 0..10 {
                    let tmp = temp_pem_path();
                    match write_exclusive(&tmp, pem.as_bytes()) {
                        Ok(()) => {
                            let tmp_str = tmp.to_string_lossy().into_owned();
                            cleanup = Some(macos_remove_trusted_cert(&tmp_str));
                            let _ = fs::remove_file(&tmp);
                            break;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            }
            if cleanup.is_none() {
                if let Some(ca) = &ca_fallback {
                    let ca_str = ca.to_string_lossy().into_owned();
                    cleanup = Some(macos_remove_trusted_cert(&ca_str));
                }
            }
            let may_delete =
                cleanup.is_some_and(|(ok, verified)| macos_may_delete_after_cleanup(ok, verified));
            if !may_delete {
                retained.push(hash.clone());
                continue;
            }
            // R2B-6: delete by fingerprint, not by name. A
            // `delete-certificate -c` match is ambiguous once two
            // generations of the CA share the issuer name, and on
            // some macOS versions it deletes only the first match,
            // leaving the uninstall half-done.
            match run_command(
                "security",
                &["delete-certificate", "-Z", hash, "/Library/Keychains/System.keychain"],
            ) {
                Ok(_) => removed.push(hash.clone()),
                Err(error) => retained.push(format!("{hash} ({error})")),
            }
        }
        if !retained.is_empty() {
            let ca_arg = ca_fallback
                .as_ref()
                .map(|ca| shell_quote(&ca.to_string_lossy()))
                .unwrap_or_else(|| "'<path to the Herd CA certificate>'".to_string());
            return Err(format!(
                "could not remove the trust settings for {} keychain certificate(s), so they were kept (hashes: {}). Trust uninstall needs privilege: run as root, or run `sudo security remove-trusted-cert -d {ca_arg}` for each, then `sudo security delete-certificate -Z <hash> /Library/Keychains/System.keychain` yourself",
                retained.len(),
                retained.join(", ")
            ));
        }
        Ok((
            TrustMethod::MacOsKeychain,
            format!("removed {} Herd CA certificate(s) from the System keychain", removed.len()),
        ))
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
/// has one; `bundle` is the system bundle path, read back after
/// the refresh to verify the CA is really gone (R3N-13); `refresh`
/// runs `update-ca-certificates` and is a parameter so tests can
/// stub it (the real command needs privilege and rewrites the
/// system bundle).
#[cfg(any(test, target_os = "linux"))]
fn uninstall_ca_trust_linux<F>(
    dest: &Path,
    ca: Option<&Path>,
    bundle: Option<&Path>,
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
        // R2A-10 / R3N-12 (code part): only remove the anchor when
        // it holds the CA being uninstalled. A foreign certificate
        // at the shared path must never be deleted by a Herd
        // uninstall. The guard is fail-closed: when the CA file is
        // gone, or either file cannot be read, refuse rather than
        // deleting blind.
        linux_anchor_guard(
            dest,
            ca,
            "remove",
            "Remove it by hand if it really is a stale Herd CA, then run `sudo update-ca-certificates` yourself",
        )?;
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
    // R3N-13: verify the refresh actually dropped the CA from the
    // bundle. Another anchor can carry the same CA, in which case
    // install reports trusted and this uninstall must not report
    // success while TLS still trusts it.
    if let (Some(bundle_path), Some(ca_path)) = (bundle, ca) {
        let bundle_text = fs::read_to_string(bundle_path).map_err(|error| {
            format!(
                "removed the anchor and refreshed the bundle, but the system bundle at {} could not be read back to verify: {error}. Run `sudo update-ca-certificates` yourself and check the CA is gone",
                bundle_path.display()
            )
        })?;
        let ca_text = fs::read_to_string(ca_path).map_err(|error| {
            format!(
                "removed the anchor and refreshed the bundle, but the Herd CA at {} could not be read back to verify: {error}. Run `sudo update-ca-certificates` yourself and check the CA is gone",
                ca_path.display()
            )
        })?;
        if bundle_contains_ca(&bundle_text, &ca_text) {
            return Err(
                "the Herd CA is still in the system bundle after the refresh, so another anchor still provides it; remove that anchor separately (see /usr/local/share/ca-certificates/ and /etc/ca-certificates.conf), then run `sudo update-ca-certificates` yourself"
                    .into(),
            );
        }
    }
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

/// True when two PEM byte strings hold the same certificate.
/// The comparison is over the normalized PEM body (C-18), so the
/// same certificate re-wrapped at a different line width, or with
/// CRLF instead of LF endings, still compares equal; a trailing
/// newline was never part of the certificate either. Pure over
/// bytes so it is unit-testable without a trust store. Anything
/// that is not a PEM block falls back to the old
/// whitespace-trimmed byte comparison.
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
    fn pem_normalized(bytes: &[u8]) -> Option<String> {
        let text = std::str::from_utf8(bytes).ok()?;
        if !text.contains("-----BEGIN CERTIFICATE-----") {
            return None;
        }
        Some(pem_body(text))
    }
    match (pem_normalized(a), pem_normalized(b)) {
        (Some(left), Some(right)) => !left.is_empty() && left == right,
        _ => trim(a) == trim(b),
    }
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
#[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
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

/// One certificate from `security find-certificate -Z` output:
/// its SHA-1 hash and the common name from the `alis` attribute
/// when the dump carries one. Entries are parsed in order, so the
/// name belongs to the hash that follows it (R3N-10).
#[cfg(any(test, target_os = "macos"))]
struct KeychainEntry {
    hash: String,
    cn: Option<String>,
}

/// SHA-1 hashes printed by `security find-certificate -Z`, one
/// per matching certificate. The line is matched tolerantly
/// (`SHA-1 hash:` may be quoted in the attribute dump);
/// anything that is not a hash line is ignored.
#[cfg(any(test, target_os = "macos"))]
fn parse_keychain_hashes(output: &str) -> Vec<String> {
    parse_keychain_entries(output).into_iter().map(|entry| entry.hash).collect()
}

#[cfg(any(test, target_os = "macos"))]
fn parse_keychain_entries(output: &str) -> Vec<KeychainEntry> {
    let mut entries = Vec::new();
    let mut cn: Option<String> = None;
    for line in output.lines() {
        if let Some((_, rest)) = line.split_once("<blob>=") {
            cn = Some(rest.trim().trim_matches('"').to_string());
        }
        if let Some((_, rest)) = line.split_once("SHA-1 hash:") {
            let hash = rest
                .trim()
                .trim_matches('"')
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches('"');
            if !hash.is_empty() {
                entries.push(KeychainEntry { hash: hash.to_string(), cn: cn.take() });
            }
        }
    }
    entries
}

/// Which keychain entries uninstall may delete (R3N-10). When the
/// current CA's thumbprint is known, only an entry with that
/// thumbprint is deleted: a substring `-c` match can return other
/// certificates whose CN merely contains "Herd Local CA". When
/// there is no current CA, only entries whose CN is exactly the
/// Herd CA name are deleted. The rest are reported back as
/// skipped, never deleted; a verified no-match is a no-op success.
#[cfg(any(test, target_os = "macos"))]
fn macos_hashes_to_delete(
    entries: &[KeychainEntry],
    current_thumbprint: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let mut delete = Vec::new();
    let mut skipped = Vec::new();
    for entry in entries {
        let matches = match current_thumbprint {
            Some(thumbprint) => entry.hash.eq_ignore_ascii_case(thumbprint),
            None => entry.cn.as_deref() == Some(CA_ISSUER),
        };
        if matches {
            delete.push(entry.hash.clone());
        } else {
            skipped.push(entry.hash.clone());
        }
    }
    (delete, skipped)
}

/// The exported PEM block whose SHA-1 thumbprint is `hash`, so
/// `remove-trusted-cert` runs against the exact certificate being
/// deleted (R3N-11). `None` when no exported block matches.
#[cfg(any(test, target_os = "macos"))]
fn macos_pem_for_hash(pem_blocks: &[String], hash: &str) -> Option<String> {
    pem_blocks
        .iter()
        .find(|block| {
            ca_thumbprint(block).is_some_and(|thumbprint| thumbprint.eq_ignore_ascii_case(hash))
        })
        .cloned()
}

/// Whether a keychain item may be deleted after its trust-settings
/// cleanup (R3N-11). A successful cleanup always allows the
/// delete. A failed cleanup allows it only when verification
/// proves the settings are already gone (`Some(false)`); a cert
/// still trusted, or a verification that could not run, keeps the
/// item so the settings are not orphaned with their source gone.
#[cfg(any(test, target_os = "macos"))]
fn macos_may_delete_after_cleanup(cleanup_ok: bool, verify_trusted: Option<bool>) -> bool {
    cleanup_ok || verify_trusted == Some(false)
}

/// Map a `verify-cert` outcome to the probe's trust verdict
/// (R3N-14). A run that succeeded means the CA is trusted for
/// SSL; a run that failed means the settings are absent
/// (untrusted), unless the `security` tool itself could not run,
/// which is unknown, not a no.
#[cfg(any(test, target_os = "macos"))]
fn macos_verify_outcome(outcome: &Result<String, String>) -> Check {
    match outcome {
        Ok(_) => Check::Yes,
        Err(error) if error.starts_with("cannot run ") => Check::Unknown,
        Err(_) => Check::No,
    }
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

/// Remove the trust settings for the certificate at `pem_path`
/// (R3N-11). Returns `(cleanup_ok, verify_trusted)`: on failure,
/// `verify-cert` is run to check whether the settings are already
/// gone (`Some(false)`), still present (`Some(true)`), or could
/// not be checked (`None`, e.g. the `security` tool itself failed).
#[cfg(target_os = "macos")]
fn macos_remove_trusted_cert(pem_path: &str) -> (bool, Option<bool>) {
    if run_command("security", &["remove-trusted-cert", "-d", pem_path]).is_ok() {
        return (true, None);
    }
    match run_command("security", &macos_verify_cert_args(pem_path)) {
        Ok(_) => (false, Some(true)),
        Err(error) if error.starts_with("cannot run ") => (false, None),
        Err(_) => (false, Some(false)),
    }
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

/// Write `contents` to `path`, creating it exclusively (C-14):
/// `create_new` fails when the path already exists (or is a
/// symlink to something that does), so a planted symlink can
/// never redirect a privileged write. The caller retries with a
/// fresh temp path on `AlreadyExists`.
#[cfg(any(test, target_os = "macos"))]
fn write_exclusive(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    std::io::Write::write_all(&mut file, contents)
}

/// SHA-1 digest of `data`, as lowercase hex. Implemented here
/// (stdlib only) because the daemon has no hash dependency and
/// the Windows store reports thumbprints as SHA-1.
#[cfg(any(test, target_os = "macos", target_os = "windows"))]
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
#[cfg(any(test, target_os = "macos", target_os = "windows"))]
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
#[cfg(any(test, target_os = "macos", target_os = "windows"))]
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
                    // R3N-14: presence in the keychain is not root
                    // trust. Verify the SSL trust settings the same
                    // way install does; a cert that sits in the
                    // keychain with no settings is untrusted, and a
                    // verification that could not run is unknown.
                    let ca_str = ca.to_string_lossy().into_owned();
                    let outcome = run_command("security", &macos_verify_cert_args(&ca_str));
                    match macos_verify_outcome(&outcome) {
                        Check::Yes => (
                            true,
                            Check::Yes,
                            "Herd CA is in the System keychain and trusted for SSL".into(),
                        ),
                        Check::No => (
                            true,
                            Check::No,
                            "Herd CA is in the System keychain but is not trusted for SSL; run `herd trust install`"
                                .into(),
                        ),
                        Check::Unknown => (
                            true,
                            Check::Unknown,
                            format!(
                                "Herd CA is in the System keychain, but its trust could not be verified: {}",
                                outcome.unwrap_err()
                            ),
                        ),
                    }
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
        let guard = TrustTempDir::new("noca");
        let error = install_ca_trust(guard.path()).unwrap_err();
        assert!(error.contains("no Herd CA yet"), "{error}");
    }

    /// Exclusive temp dir for trust tests, removed on drop
    /// (R3N-15): the old `trust_tmp_dir` helper reused a PID-based
    /// path and only cleaned up on the happy path, so a panicking
    /// assert left a directory of certificates behind. Same
    /// pattern as `TempDirGuard` in tests/tls_pr3.rs.
    struct TrustTempDir {
        path: PathBuf,
    }

    static TRUST_TMP_DIR_COUNTER: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);

    impl TrustTempDir {
        fn new(tag: &str) -> Self {
            for _ in 0..100 {
                let n = TRUST_TMP_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let path = std::env::temp_dir()
                    .join(format!("herd-trust-test-{tag}-{}-{nanos}-{n}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
                }
            }
            panic!("cannot create an exclusive temp dir for herd-trust-test-{tag}");
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TrustTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn linux_uninstall_noop_when_dest_absent() {
        // R2B-10: the no-op path now refreshes the bundle too;
        // the refresh is stubbed so no system store is touched.
        let dir_guard = TrustTempDir::new("noop");
        let dir = dir_guard.path();
        let dest = dir.join("herd-ca.crt");
        let refreshed = std::cell::Cell::new(false);
        let (method, detail) = uninstall_ca_trust_linux(&dest, None, None, || {
            refreshed.set(true);
            Ok("refreshed".to_string())
        })
        .unwrap();
        assert!(refreshed.get(), "bundle refresh must run even when the anchor is absent");
        assert_eq!(method, TrustMethod::DebianCaCertificates);
        assert!(detail.contains("nothing to uninstall"), "{detail}");
        assert!(!dest.exists());
    }

    #[test]
    fn linux_uninstall_propagates_a_failed_refresh_when_dest_absent() {
        // R2B-10: a failed refresh is an error, not a silent
        // no-op, even when there was nothing to remove.
        let dir_guard = TrustTempDir::new("refresh-fail");
        let dir = dir_guard.path();
        let dest = dir.join("herd-ca.crt");
        let error = uninstall_ca_trust_linux(&dest, None, None, || {
            Err("update-ca-certificates failed: boom".to_string())
        })
        .unwrap_err();
        assert!(error.contains("not refreshed"), "{error}");
    }

    #[test]
    fn linux_uninstall_refuses_a_foreign_anchor() {
        // R2A-10 (code part): uninstall must not delete an
        // anchor that holds a different certificate.
        let dir_guard = TrustTempDir::new("foreign");
        let dir = dir_guard.path();
        let dest = dir.join("herd-ca.crt");
        let ca = dir.join("current-ca.crt");
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nFOREIGN\n-----END CERTIFICATE-----\n")
            .unwrap();
        fs::write(&ca, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        let refreshed = std::cell::Cell::new(false);
        let error = uninstall_ca_trust_linux(&dest, Some(&ca), None, || {
            refreshed.set(true);
            Ok("refreshed".to_string())
        })
        .unwrap_err();
        assert!(error.contains("different certificate"), "{error}");
        assert!(dest.is_file(), "foreign anchor must survive the uninstall");
        assert!(!refreshed.get(), "nothing changed, so no refresh is needed");
    }

    #[test]
    fn linux_uninstall_removes_a_matching_anchor_and_refreshes() {
        let dir_guard = TrustTempDir::new("matching");
        let dir = dir_guard.path();
        let dest = dir.join("herd-ca.crt");
        let ca = dir.join("current-ca.crt");
        // Same certificate, different trailing newline: the
        // comparison tolerates surrounding whitespace.
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----")
            .unwrap();
        fs::write(&ca, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        // A bundle that does not contain the CA: the post-refresh
        // read-back (R3N-13) passes and the uninstall succeeds.
        let bundle = dir.join("ca-certificates.crt");
        fs::write(&bundle, "other certificates\n").unwrap();
        let refreshed = std::cell::Cell::new(false);
        let (method, detail) = uninstall_ca_trust_linux(&dest, Some(&ca), Some(&bundle), || {
            refreshed.set(true);
            Ok("refreshed".to_string())
        })
        .unwrap();
        assert_eq!(method, TrustMethod::DebianCaCertificates);
        assert!(detail.contains("removed"), "{detail}");
        assert!(!dest.exists());
        assert!(refreshed.get());
    }

    #[test]
    fn same_ca_bytes_ignores_surrounding_whitespace() {
        assert!(same_ca_bytes(b"ABC\n", b"ABC"));
        assert!(same_ca_bytes(b"  ABC  \n", b"ABC"));
        assert!(!same_ca_bytes(b"ABC", b"ABD"));
        assert!(!same_ca_bytes(b"", b"ABC"));
    }

    #[test]
    fn same_ca_bytes_ignores_pem_wrapping_and_line_endings() {
        // C-18: the same certificate re-wrapped, with CRLF instead
        // of LF, is the same certificate; a different body is not.
        let wrapped =
            b"-----BEGIN CERTIFICATE-----\r\nAAAABBBB\r\nCCCC\r\n-----END CERTIFICATE-----\r\n";
        let rewrapped = b"-----BEGIN CERTIFICATE-----\nAAAA\nBBBBCCCC\n-----END CERTIFICATE-----\n";
        assert!(same_ca_bytes(wrapped, rewrapped));
        assert!(same_ca_bytes(rewrapped, wrapped));
        let other = b"-----BEGIN CERTIFICATE-----\nXXXXYYYY\n-----END CERTIFICATE-----\n";
        assert!(!same_ca_bytes(wrapped, other));
        assert!(!same_ca_bytes(wrapped, b""));
    }

    #[test]
    fn write_exclusive_refuses_to_overwrite() {
        // C-14: the second write to the same path fails and the
        // first contents survive untouched.
        let guard = TrustTempDir::new("exclusive");
        let path = guard.path().join("cert.pem");
        let pem = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        write_exclusive(&path, pem).unwrap();
        assert_eq!(fs::read(&path).unwrap(), pem);
        let error = write_exclusive(&path, b"other").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), pem);
    }

    #[test]
    #[cfg(unix)]
    fn write_exclusive_refuses_a_symlink() {
        // C-14: a symlink at the temp path must not redirect the
        // privileged write to its target.
        let guard = TrustTempDir::new("exclusive-link");
        let victim = guard.path().join("victim.pem");
        fs::write(&victim, b"original").unwrap();
        let link = guard.path().join("link.pem");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let error = write_exclusive(&link, b"replacement").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&victim).unwrap(), b"original");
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
    #[test]
    fn shell_quote_quotes_paths_with_spaces_and_quotes() {
        assert_eq!(shell_quote("/tmp/herd/ca.crt"), "'/tmp/herd/ca.crt'");
        assert_eq!(shell_quote("/tmp/herd dir/ca.crt"), "'/tmp/herd dir/ca.crt'");
        let quoted = shell_quote("/tmp/o'brien/ca.crt");
        assert!(quoted.starts_with('\''), "{quoted}");
        assert!(quoted.ends_with('\''), "{quoted}");
        assert!(quoted.contains("o'\\''brien"), "{quoted}");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn linux_anchor_guard_allows_a_missing_anchor() {
        let guard = TrustTempDir::new("guard-missing");
        let dest = guard.path().join("herd-ca.crt");
        let ca = guard.path().join("current-ca.crt");
        assert!(linux_anchor_guard(&dest, Some(&ca), "remove", "manual").is_ok());
        assert!(linux_anchor_guard(&dest, None, "remove", "manual").is_ok());
    }

    #[test]
    fn linux_anchor_guard_refuses_without_a_local_ca() {
        let guard = TrustTempDir::new("guard-noca");
        let dest = guard.path().join("herd-ca.crt");
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        let error = linux_anchor_guard(&dest, None, "remove", "run manual").unwrap_err();
        assert!(error.contains("no local Herd CA"), "{error}");
        assert!(error.contains("refusing to remove"), "{error}");
    }

    #[test]
    fn linux_anchor_guard_refuses_an_unreadable_ca() {
        let guard = TrustTempDir::new("guard-badca");
        let dest = guard.path().join("herd-ca.crt");
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        let missing = guard.path().join("missing-ca.crt");
        let error =
            linux_anchor_guard(&dest, Some(&missing), "overwrite", "run manual").unwrap_err();
        assert!(error.contains("cannot read the Herd CA"), "{error}");
    }

    #[test]
    fn linux_anchor_guard_accepts_a_matching_anchor() {
        let guard = TrustTempDir::new("guard-matching");
        let dest = guard.path().join("herd-ca.crt");
        let ca = guard.path().join("current-ca.crt");
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----")
            .unwrap();
        fs::write(&ca, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        assert!(linux_anchor_guard(&dest, Some(&ca), "remove", "manual").is_ok());
        fs::write(&ca, "-----BEGIN CERTIFICATE-----\nOTHER\n-----END CERTIFICATE-----\n").unwrap();
        let error = linux_anchor_guard(&dest, Some(&ca), "remove", "manual").unwrap_err();
        assert!(error.contains("different certificate"), "{error}");
    }

    #[test]
    fn linux_uninstall_refuses_when_the_ca_is_gone() {
        // R3N-12: no local CA means no proof the anchor is ours.
        let guard = TrustTempDir::new("uninstall-noca");
        let dest = guard.path().join("herd-ca.crt");
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        let refreshed = std::cell::Cell::new(false);
        let error = uninstall_ca_trust_linux(&dest, None, None, || {
            refreshed.set(true);
            Ok("refreshed".to_string())
        })
        .unwrap_err();
        assert!(error.contains("no local Herd CA"), "{error}");
        assert!(dest.is_file(), "anchor must survive the refusal");
        assert!(!refreshed.get(), "nothing changed, so no refresh is needed");
    }

    #[test]
    fn linux_uninstall_refuses_when_the_ca_cannot_be_read() {
        let guard = TrustTempDir::new("uninstall-badca");
        let dest = guard.path().join("herd-ca.crt");
        fs::write(&dest, "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n")
            .unwrap();
        let missing = guard.path().join("missing-ca.crt");
        let error =
            uninstall_ca_trust_linux(&dest, Some(&missing), None, || Ok("refreshed".to_string()))
                .unwrap_err();
        assert!(error.contains("cannot read the Herd CA"), "{error}");
        assert!(dest.is_file(), "anchor must survive the refusal");
    }

    #[test]
    fn linux_uninstall_fails_when_another_anchor_still_provides_the_ca() {
        // R3N-13: the anchor is gone but the bundle still trusts
        // the CA, so the uninstall must fail instead of reporting
        // installed:false.
        let guard = TrustTempDir::new("uninstall-other-anchor");
        let dest = guard.path().join("herd-ca.crt");
        let ca = guard.path().join("current-ca.crt");
        let bundle = guard.path().join("ca-certificates.crt");
        let pem = "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----\n";
        fs::write(&dest, pem).unwrap();
        fs::write(&ca, pem).unwrap();
        fs::write(&bundle, format!("other cert\n{pem}")).unwrap();
        let error = uninstall_ca_trust_linux(&dest, Some(&ca), Some(&bundle), || {
            Ok("refreshed".to_string())
        })
        .unwrap_err();
        assert!(error.contains("still in the system bundle"), "{error}");
        assert!(!dest.exists(), "the anchor itself was removed");
    }

    #[test]
    fn parse_keychain_entries_pairs_hashes_with_names() {
        let output = "keychain: \"/Library/Keychains/System.keychain\"\nclass: \"certificate\"\nattributes:\n    \"alis\"<blob>=\"My Herd Local CA\"\n    SHA-1 hash: 1111111111111111111111111111111111111111\n    \"alis\"<blob>=\"Herd Local CA\"\n    SHA-1 hash: 2222222222222222222222222222222222222222\n";
        let entries = parse_keychain_entries(output);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].hash, "1111111111111111111111111111111111111111");
        assert_eq!(entries[0].cn.as_deref(), Some("My Herd Local CA"));
        assert_eq!(entries[1].hash, "2222222222222222222222222222222222222222");
        assert_eq!(entries[1].cn.as_deref(), Some("Herd Local CA"));
        assert!(parse_keychain_entries("nothing here\n").is_empty());
    }

    #[test]
    fn macos_hashes_to_delete_matches_only_the_current_ca() {
        // R3N-10: a substring `-c` match returns the lookalike
        // "My Herd Local CA" too; only the thumbprint match is deleted.
        let entries = vec![
            KeychainEntry {
                hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                cn: Some("Herd Local CA".to_string()),
            },
            KeychainEntry {
                hash: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string(),
                cn: Some("My Herd Local CA".to_string()),
            },
            KeychainEntry {
                hash: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC".to_string(),
                cn: None,
            },
        ];
        let (delete, skipped) =
            macos_hashes_to_delete(&entries, Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert_eq!(delete, vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]);
        assert_eq!(
            skipped,
            vec![
                "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
            ]
        );
        // No current CA: only the exact-CN entry is deleted.
        let (delete, skipped) = macos_hashes_to_delete(&entries, None);
        assert_eq!(delete, vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]);
        assert_eq!(skipped.len(), 2);
    }

    #[test]
    fn macos_pem_for_hash_finds_the_matching_block() {
        // DER bytes "abc" thumbprint to A9993E36... (see
        // ca_thumbprint_is_the_sha1_of_the_der).
        let a = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";
        let b = "-----BEGIN CERTIFICATE-----\nYWJjZA==\n-----END CERTIFICATE-----\n";
        let blocks = vec![a.to_string(), b.to_string()];
        assert_eq!(
            macos_pem_for_hash(&blocks, "A9993E364706816ABA3E25717850C26C9CD0D89D").as_deref(),
            Some(a)
        );
        assert_eq!(
            macos_pem_for_hash(&blocks, "a9993e364706816aba3e25717850c26c9cd0d89d").as_deref(),
            Some(a)
        );
        assert_eq!(macos_pem_for_hash(&blocks, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), None);
    }

    #[test]
    fn macos_may_delete_after_cleanup_needs_proof_when_cleanup_fails() {
        assert!(macos_may_delete_after_cleanup(true, None));
        assert!(macos_may_delete_after_cleanup(true, Some(true)));
        // Cleanup failed but verification proved the settings are gone.
        assert!(macos_may_delete_after_cleanup(false, Some(false)));
        // Cleanup failed and the cert is still trusted: keep the item.
        assert!(!macos_may_delete_after_cleanup(false, Some(true)));
        // Cleanup failed and verification could not run: keep the item.
        assert!(!macos_may_delete_after_cleanup(false, None));
    }

    #[test]
    fn macos_verify_outcome_distinguishes_untrusted_from_unknown() {
        assert_eq!(macos_verify_outcome(&Ok(String::new())), Check::Yes);
        assert_eq!(
            macos_verify_outcome(&Err(
                "security verify-cert -c /tmp/ca.crt -p ssl failed with status exit status: 1"
                    .to_string()
            )),
            Check::No
        );
        assert_eq!(
            macos_verify_outcome(&Err("cannot run security: not found in PATH".to_string())),
            Check::Unknown
        );
    }
}

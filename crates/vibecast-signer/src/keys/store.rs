//! Atomic writes of the key, certificate and bearer-token files, and reading the token.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use serde::Serialize;
use vibecast_security::{normalize_bearer_token, sha256_hex};

use crate::error::SignerError;
use crate::proto::{cert_validity_iso, parse_x509_der};

#[cfg(unix)]
use super::out_file::is_own;
use super::out_file::OutFile;
use super::spki::{
    encode_pem, ensure_spki_matches, parse_cast_shell_conf_pkcs8_key, KeyBootstrapReport,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Summary returned by [`write_cert_pem_atomic`] and [`crate::donor::sync_cert_pem_from_donor`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CertSyncReport {
    pub tls_cert_sha256: String,
    pub subject_public_key_sha256: String,
    pub not_before: String,
    pub not_after: String,
    pub updated: bool,
    pub cert_path: String,
}

struct TempFileGuard<'a> {
    target: &'a OutFile,
    name: OsString,
    armed: bool,
}

impl TempFileGuard<'_> {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.target.remove_sibling(&self.name);
        }
    }
}

const TEMP_PREFIX: &[u8] = b".";
const TEMP_SUFFIX: &[u8] = b".tmp";

fn unique_temp_name(target: &OsStr) -> Result<OsString, SignerError> {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::fill(&mut rnd)
        .map_err(|_| SignerError::Donor("CSPRNG failure creating temp file".into()))?;
    let suffix = format!(".{}.{seq}.{}.tmp", std::process::id(), hex::encode(rnd));
    let mut name = OsString::with_capacity(TEMP_PREFIX.len() + target.len() + suffix.len());
    name.push(".");
    name.push(target);
    name.push(suffix);
    Ok(name)
}

/// How old a temporary file must be before it counts as left behind by a killed process.
const STALE_TEMP_AGE: Duration = Duration::from_secs(3600);

/// Remove temporary files for `target` that a killed process left behind; they may
/// hold a copy of a private key or the token. Recent ones may belong to a running writer.
fn remove_stale_temp_files(target: &OutFile) {
    for name in target.sibling_names().unwrap_or_default() {
        if is_temp_file_name(&name, target.name()) && is_stale(target.sibling_metadata(&name)) {
            let _ = target.remove_sibling(&name);
        }
    }
}

/// Whether `file_name` is a name that `unique_temp_name` makes for a file named `target`.
fn is_temp_file_name(file_name: &OsStr, target: &OsStr) -> bool {
    let bytes = file_name.as_encoded_bytes();
    let target_bytes = target.as_encoded_bytes();
    let id = bytes
        .strip_prefix(TEMP_PREFIX)
        .and_then(|rest| rest.strip_prefix(target_bytes))
        .and_then(|rest| rest.strip_prefix(b"."))
        .and_then(|rest| rest.strip_suffix(TEMP_SUFFIX));
    // `<pid>.<seq>.<random>`
    id.is_some_and(|id| {
        let mut parts = id.split(|&b| b == b'.');
        let (Some(pid), Some(seq), Some(rnd), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        rnd.len() == 12
            && [pid, seq, rnd]
                .into_iter()
                .all(|p| !p.is_empty() && p.iter().all(u8::is_ascii_hexdigit))
    })
}

fn is_stale(meta: io::Result<fs::Metadata>) -> bool {
    let age = || meta.ok()?.modified().ok()?.elapsed().ok();
    age().is_some_and(|age| age > STALE_TEMP_AGE)
}

/// Create the file `name`, which must not exist, next to `target` with explicit Unix
/// permissions, write `data`, and `sync_all()` it. The returned guard unlinks the file on
/// drop unless disarmed.
fn write_new_file_synced<'a>(
    target: &'a OutFile,
    name: &OsStr,
    data: &[u8],
    mode: u32,
) -> io::Result<TempFileGuard<'a>> {
    let (mut file, guard) = create_new_file(target, name, mode)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(guard)
}

/// Create the empty file `name`, which must not exist, next to `target` with explicit
/// Unix permissions. Some file systems ignore modes: if `mode` denies group and others
/// access but the file grants it, that is an error, so a secret is never written to such
/// a file.
fn create_new_file<'a>(
    target: &'a OutFile,
    name: &OsStr,
    mode: u32,
) -> io::Result<(fs::File, TempFileGuard<'a>)> {
    let file = target.create_new(name, mode)?;
    let guard = TempFileGuard {
        target,
        name: name.to_owned(),
        armed: true,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        #[cfg(test)]
        if tests::IGNORE_MODES.get() {
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        if mode & 0o077 == 0 && file.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::other(
                "the file system lets group or others access a file created with mode 0600",
            ));
        }
    }
    Ok((file, guard))
}

/// Make a finished rename or link in `target`'s directory durable. The new file is
/// already in place, so a failure is only logged.
fn sync_dir(target: &OutFile) {
    if let Err(err) = target.sync_dir() {
        let file = target.name().to_string_lossy();
        tracing::warn!(%file, %err, "failed to sync the directory of a new file");
    }
}

/// Atomically write `data` to `path` with explicit Unix file permissions, replacing a
/// symlink at `path`. On Unix, a symlink in place of one of its directories is an error if
/// another user may have placed it.
///
/// Creates missing parent directories with mode `0o700` on Unix when `mode`
/// denies group/other access (`mode & 0o077 == 0`), and uses the default umask
/// otherwise. In the first case, a file system that grants group or
/// others access anyway is an error, and `path` is left unchanged.
pub fn write_bytes_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), SignerError> {
    let dir_mode = if mode & 0o077 == 0 { 0o700 } else { 0o777 };
    replace_file(&OutFile::open(path, false, Some(dir_mode))?, data, mode)
}

fn replace_file(target: &OutFile, data: &[u8], mode: u32) -> Result<(), SignerError> {
    remove_stale_temp_files(target);
    let tmp = write_new_file_synced(target, &unique_temp_name(target.name())?, data, mode)?;
    target.replace_with(&tmp.name)?;
    tmp.disarm();
    sync_dir(target);
    Ok(())
}

/// Extract `pkcs8-rsa-private-key` from a donor Cast shell configuration JSON
/// payload and write it as a `0o600` PKCS#8 PEM file.
///
/// Accepts PKCS#8 `PRIVATE KEY` PEM blocks, PKCS#1 `RSA PRIVATE KEY` PEM blocks
/// (wrapped into PKCS#8 `PrivateKeyInfo`), and base64-encoded PKCS#8 DER. If
/// `donor_cert_der` is given, a key that does not match it is an error and
/// `key_out` is left unchanged.
pub fn extract_pkcs8_key_from_cast_shell_conf(
    conf_json: &[u8],
    key_out: &Path,
    donor_cert_der: Option<&[u8]>,
) -> Result<KeyBootstrapReport, SignerError> {
    let (pkcs8_pem, key_bits, spki_sha256) = parse_cast_shell_conf_pkcs8_key(conf_json)?;
    if let Some(cert_der) = donor_cert_der {
        ensure_spki_matches(&spki_sha256, &super::spki::cert_spki_sha256(cert_der)?)?;
    }
    write_bytes_atomic(key_out, pkcs8_pem.as_bytes(), 0o600)?;

    Ok(KeyBootstrapReport {
        key_type: "RSA".into(),
        key_bits,
        subject_public_key_sha256: spki_sha256,
        key_path: key_out.display().to_string(),
    })
}

#[cfg(unix)]
pub(crate) fn warn_if_permissive_mode(path: &Path, metadata: &fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        tracing::warn!(
            path = %path.display(),
            mode = format_args!("{mode:04o}"),
            "secret file has permissive permissions; consider restricting to 0600"
        );
    }
}

#[cfg(not(unix))]
pub(crate) fn warn_if_permissive_mode(_path: &Path, _metadata: &fs::Metadata) {}

/// Another user who owns the token file knows the token, and could have the donor sign.
#[cfg(unix)]
fn ensure_token_owner(metadata: &fs::Metadata, is_own: impl Fn(u32) -> bool) -> io::Result<()> {
    let uid = std::os::unix::fs::MetadataExt::uid(metadata);
    if is_own(uid) {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "it belongs to user id {uid}, but must belong to root or the user that runs the \
         signer; delete it to have a new token created, or, only if you put it there \
         yourself, change its owner with `chown`"
    )))
}

fn read_token_file_inner(path: &Path) -> Result<Option<String>, SignerError> {
    let read_err = |err: io::Error| {
        SignerError::Donor(format!(
            "failed to read token file {}: {err}",
            path.display()
        ))
    };
    let target = match OutFile::open(path, true, None) {
        Ok(target) => target,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(read_err(err)),
    };
    let Some(mut file) = target.open_existing().map_err(read_err)? else {
        return Ok(None);
    };
    let meta = file.metadata().map_err(read_err)?;
    #[cfg(unix)]
    ensure_token_owner(&meta, is_own).map_err(read_err)?;
    let mut raw = String::new();
    file.read_to_string(&mut raw).map_err(read_err)?;
    warn_if_permissive_mode(path, &meta);
    normalize_bearer_token(&raw, format_args!("token file {}", path.display()))
        .map(Some)
        .map_err(|error| SignerError::BadRequest(error.to_string()))
}

fn read_token_file(path: &Path) -> Result<String, SignerError> {
    read_token_file_inner(path)?.ok_or_else(|| {
        SignerError::Donor(format!(
            "failed to read token file {}: {}",
            path.display(),
            io::Error::from(io::ErrorKind::NotFound)
        ))
    })
}

fn read_all(mut file: fs::File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Whether a file with this content may be replaced by a certificate: it is empty, or
/// contains only valid PEM `CERTIFICATE` blocks (and whitespace).
fn is_replaceable_cert_file(bytes: &[u8]) -> bool {
    let mut rest = bytes.trim_ascii();
    if rest.is_empty() {
        return true;
    }
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    while !rest.is_empty() {
        if !rest.starts_with(BEGIN) {
            return false;
        }
        let after_begin = &rest[BEGIN.len()..];
        if !after_begin.starts_with(b"\n") && !after_begin.starts_with(b"\r\n") {
            return false;
        }
        let Some(end_offset) = after_begin.windows(END.len()).position(|w| w == END) else {
            return false;
        };
        if !after_begin[..end_offset].ends_with(b"\n") {
            return false;
        }
        let block_end = BEGIN.len() + end_offset + END.len();
        let Ok((leftover, pem)) = x509_parser::pem::parse_x509_pem(&rest[..block_end]) else {
            return false;
        };
        if !leftover.trim_ascii().is_empty()
            || pem.label != "CERTIFICATE"
            || parse_x509_der(&pem.contents, "existing certificate file").is_err()
        {
            return false;
        }
        let tail = &rest[block_end..];
        if !tail.is_empty() && !tail.starts_with(b"\n") && !tail.starts_with(b"\r\n") {
            return false;
        }
        rest = tail.trim_ascii();
    }
    true
}

/// Validate a DER X.509 certificate, optionally compare its SPKI SHA-256
/// against a precomputed `expected_spki`, and atomically write it as PEM
/// (`0o644`) if changed. On Unix, follows a symlink at `cert_path`, even if its target
/// does not exist yet, unless another user may have placed it. Refuses to replace a file
/// that is not a PEM certificate, such as a private key or the bearer token.
pub(crate) fn write_cert_pem_atomic_with_expected_spki(
    tls_cert_der: &[u8],
    cert_path: &Path,
    expected_spki: Option<&str>,
) -> Result<CertSyncReport, SignerError> {
    let cert = parse_x509_der(tls_cert_der, "donor TLS peer certificate")?;
    let cert_sha256 = sha256_hex(tls_cert_der);
    let spki_sha256 = sha256_hex(cert.public_key().raw);
    let (not_before, not_after) = cert_validity_iso(&cert);

    if let Some(expected) = expected_spki {
        ensure_spki_matches(expected, &spki_sha256)?;
    }

    let pem_bytes = encode_pem("CERTIFICATE", tls_cert_der).into_bytes();
    let file_err = |action: &str, err: &dyn std::fmt::Display| {
        SignerError::Donor(format!(
            "failed to {action} certificate file {}: {err}",
            cert_path.display()
        ))
    };
    let file = OutFile::open(cert_path, true, Some(0o777)).map_err(|err| file_err("open", &err))?;
    let existing = file
        .open_existing()
        .and_then(|file| file.map(read_all).transpose())
        .map_err(|err| file_err("read", &err))?;
    if !existing.as_deref().is_none_or(is_replaceable_cert_file) {
        return Err(file_err("replace", &"it does not hold a PEM certificate"));
    }
    let updated = existing.as_deref() != Some(pem_bytes.as_slice());
    if updated {
        replace_file(&file, &pem_bytes, 0o644).map_err(|err| file_err("write", &err))?;
    }

    Ok(CertSyncReport {
        tls_cert_sha256: cert_sha256,
        subject_public_key_sha256: spki_sha256,
        not_before,
        not_after,
        updated,
        cert_path: cert_path.display().to_string(),
    })
}

/// Validate a DER X.509 certificate (optionally asserting SPKI match against
/// `key_path`) and atomically write it as PEM (`0o644`) if changed. On Unix, follows a
/// symlink at `cert_path` unless another user may have placed it. Refuses to replace a
/// file that is not a PEM certificate, such as a private key or the bearer token.
pub fn write_cert_pem_atomic(
    tls_cert_der: &[u8],
    cert_path: &Path,
    key_path: Option<&Path>,
) -> Result<CertSyncReport, SignerError> {
    let expected_spki = match key_path {
        Some(path) => Some(super::spki::key_spki_sha256(path)?),
        None => None,
    };
    write_cert_pem_atomic_with_expected_spki(tls_cert_der, cert_path, expected_spki.as_deref())
}

/// Load an existing bearer token from `path`, or atomically create a 32-byte
/// base64url token file (mode `0o600`) without exposing partial writes or
/// clobbering an existing file or dangling symlink.
///
/// Logs a `tracing::warn!` on Unix when an existing readable token file grants
/// group or other permissions (`mode & 0o077 != 0`), without logging its value.
///
/// On a file system without hard links, `load_or_create_token_file` writes the token in place, so a reader
/// may briefly see an incomplete file. If the file system gives group or others access
/// to a new token file, creating it is an error.
///
/// On Unix, a token file that belongs to neither root nor the current user is an error,
/// and so is a symlink on its path that another user may have placed.
pub fn load_or_create_token_file(path: &Path) -> Result<String, SignerError> {
    load_or_create_token_file_with(path, OutFile::link_to)
}

fn load_or_create_token_file_with(
    path: &Path,
    hard_link: impl Fn(&OutFile, &OsStr) -> io::Result<()>,
) -> Result<String, SignerError> {
    if let Some(token) = read_token_file_inner(path)? {
        // An existing token is never written again, so clean up here too.
        if let Ok(target) = OutFile::open(path, false, Some(0o700)) {
            remove_stale_temp_files(&target);
        }
        return Ok(token);
    }

    let target = OutFile::open(path, false, Some(0o700))?;
    remove_stale_temp_files(&target);

    let mut random_bytes = [0u8; 32];
    aws_lc_rs::rand::fill(&mut random_bytes)
        .map_err(|_| SignerError::Donor("CSPRNG failure generating bearer token".into()))?;
    let token = BASE64_URL_SAFE_NO_PAD.encode(random_bytes);
    let contents = format!("{token}\n");

    let tmp_name = unique_temp_name(target.name())?;
    let tmp = write_new_file_synced(&target, &tmp_name, contents.as_bytes(), 0o600)?;
    let created = match hard_link(&target, &tmp_name) {
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists => {
            write_new_file_synced(&target, target.name(), contents.as_bytes(), 0o600)
                .map(TempFileGuard::disarm)
        }
        res => res,
    };
    // Unlink the temporary hard-link name in all outcomes.
    drop(tmp);

    match created {
        Ok(()) => {
            sync_dir(&target);
            Ok(token)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => read_token_file(path),
        Err(err) => Err(SignerError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    thread_local! {
        /// Makes files created by this thread end up with mode 0644, as on a file system
        /// that ignores modes.
        pub(super) static IGNORE_MODES: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    #[cfg(unix)]
    #[derive(Clone, Default)]
    struct SharedLogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    #[cfg(unix)]
    struct SharedLogGuard(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    #[cfg(unix)]
    impl Write for SharedLogGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuf {
        type Writer = SharedLogGuard;

        fn make_writer(&'a self) -> Self::Writer {
            SharedLogGuard(std::sync::Arc::clone(&self.0))
        }
    }

    #[test]
    fn token_file_creation_reuse_and_empty_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("nested").join("signer.token");

        let created = load_or_create_token_file(&token_path).unwrap();
        assert!(created.len() >= 40);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reused = load_or_create_token_file(&token_path).unwrap();
        assert_eq!(reused, created);

        let empty_path = dir.path().join("empty.token");
        fs::write(&empty_path, "   \n").unwrap();
        assert!(load_or_create_token_file(&empty_path).is_err());

        // Leading UTF-8 BOM stripped to match ExternalIdentityProvider normalization.
        let bom_path = dir.path().join("bom.token");
        fs::write(&bom_path, "\u{feff}my-secret-token\r\n").unwrap();
        assert_eq!(
            load_or_create_token_file(&bom_path).unwrap(),
            "my-secret-token"
        );

        // Embedded control characters rejected.
        let ctrl_path = dir.path().join("ctrl.token");
        fs::write(&ctrl_path, "bad\x00token\n").unwrap();
        assert!(load_or_create_token_file(&ctrl_path).is_err());

        // Pre-existing parent directory permissions must not be overwritten to 0o700.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let shared_dir = dir.path().join("shared");
            fs::create_dir(&shared_dir).unwrap();
            fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let shared_token = shared_dir.join("signer.token");
            let _ = load_or_create_token_file(&shared_token).unwrap();
            let mode = fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);

            // Newly created nested directory is set to 0o700.
            let nested_mode = fs::metadata(token_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(nested_mode, 0o700);
        }

        // Concurrent initial creation converges on one identical non-empty token.
        let race_path = dir.path().join("race.token");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let p = race_path.clone();
                std::thread::spawn(move || load_or_create_token_file(&p).unwrap())
            })
            .collect();
        let results: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(results.iter().all(|t| t == &results[0] && t.len() >= 40));
    }

    #[cfg(unix)]
    #[test]
    fn missing_directories_of_a_secret_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();

        let target = existing.join("a").join("b").join("secret.key");
        write_bytes_atomic(&target, b"key", 0o600).unwrap();

        assert_eq!(
            fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(existing.join("a"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(existing.join("a").join("b"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let file_as_parent = dir.path().join("file_node");
        fs::write(&file_as_parent, b"not a directory").unwrap();
        assert!(write_bytes_atomic(&file_as_parent.join("child"), b"key", 0o600).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn permissive_token_file_is_accepted_without_logging_the_token() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("wide.token");
        let secret = "super-secret-bearer-token-value-123456";
        fs::write(&token_path, format!("{secret}\n")).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).unwrap();

        let buf = SharedLogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();

        let loaded = tracing::subscriber::with_default(subscriber, || {
            load_or_create_token_file(&token_path).unwrap()
        });
        assert_eq!(loaded, secret);

        let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!logs.contains(secret), "warning must never log token value");
    }

    #[test]
    fn write_bytes_atomic_replaces_and_cleans_up_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("sub").join("data.bin");
        write_bytes_atomic(&target, b"first", 0o644).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }

        write_bytes_atomic(&target, b"second", 0o600).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let entries: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("data.bin")]);

        // Private mode creates a missing parent dir with mode 0o700 on Unix.
        let private_target = dir.path().join("priv_dir").join("secret.key");
        write_bytes_atomic(&private_target, b"secret", 0o600).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(private_target.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn cert_write_never_replaces_a_private_key_file() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert_der = rcgen::CertificateParams::new(vec!["donor".to_string()])
            .unwrap()
            .self_signed(&kp)
            .unwrap()
            .der()
            .to_vec();
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("device.key.pem");
        let key_pem = kp.serialize_pem();
        fs::write(&key_path, &key_pem).unwrap();

        // Same path given twice, and the key reached through another spelling.
        let alias = dir.path().join(".").join("device.key.pem");
        for (cert_path, pin) in [
            (&key_path, Some(key_path.as_path())),
            (&alias, Some(key_path.as_path())),
            (&key_path, None),
        ] {
            assert!(write_cert_pem_atomic(&cert_der, cert_path, pin).is_err());
            assert!(fs::read_to_string(&key_path).unwrap() == key_pem);
        }
    }

    fn test_cert_der() -> Vec<u8> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["donor".to_string()]).unwrap();
        params.self_signed(&kp).unwrap().der().to_vec()
    }

    #[test]
    fn cert_write_never_replaces_a_file_that_is_not_a_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let cert_der = test_cert_der();
        let token_path = dir.path().join("signer.token");
        let token = load_or_create_token_file(&token_path).unwrap();
        let err = write_cert_pem_atomic(&cert_der, &token_path, None).unwrap_err();
        assert!(err.to_string().contains("signer.token"), "{err}");
        assert!(load_or_create_token_file(&token_path).unwrap() == token);

        let der_key = dir.path().join("device.key.der");
        fs::write(&der_key, [0x30, 0x82, 0x04, 0xbe]).unwrap();
        assert!(write_cert_pem_atomic(&cert_der, &der_key, None).is_err());

        // An older certificate and an empty file are replaced.
        let cert_path = dir.path().join("donor.cert.pem");
        fs::write(&cert_path, "").unwrap();
        for der in [&cert_der, &test_cert_der()] {
            assert!(
                write_cert_pem_atomic(der, &cert_path, None)
                    .unwrap()
                    .updated
            );
        }

        // A valid certificate chain may be replaced.
        let chain = format!(
            "{}{}",
            encode_pem("CERTIFICATE", &cert_der),
            encode_pem("CERTIFICATE", &test_cert_der())
        );
        fs::write(&cert_path, &chain).unwrap();
        assert!(
            write_cert_pem_atomic(&cert_der, &cert_path, None)
                .unwrap()
                .updated
        );

        // Non-certificate files mentioning the marker, trailing garbage, corrupt PEM,
        // or a cert combined with a key must not be overwritten.
        let valid_pem = encode_pem("CERTIFICATE", &cert_der);
        for (name, bad) in [
            ("script.sh", "#!/bin/sh\necho BEGIN CERTIFICATE-----\n".to_string()),
            ("trailing.pem", format!("{valid_pem}extra garbage\n")),
            (
                "combined.pem",
                format!("{valid_pem}-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----\n"),
            ),
            (
                "corrupt.pem",
                "-----BEGIN CERTIFICATE-----\nnot-base64!!!\n-----END CERTIFICATE-----\n".to_string(),
            ),
        ] {
            let path = dir.path().join(name);
            fs::write(&path, &bad).unwrap();
            assert!(
                write_cert_pem_atomic(&cert_der, &path, None).is_err(),
                "{name} should be refused"
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), bad, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn dangling_token_symlink_creates_no_missing_directories() {
        use std::os::unix::fs::symlink;

        let dir = private_tempdir();
        let missing = dir.path().join("missing_a").join("missing_b");
        let link = dir.path().join("signer.token");
        symlink(missing.join("signer.token"), &link).unwrap();

        let err = load_or_create_token_file(&link).unwrap_err();
        assert!(
            err.to_string().contains("No such file")
                || err.to_string().contains("not found")
                || err.to_string().contains("exists"),
            "{err}"
        );
        assert!(
            !dir.path().join("missing_a").exists(),
            "read-only lookup must not create directories behind a symlink"
        );
    }

    /// Unlike `tempdir`, not writable by the group under umask 002.
    #[cfg(unix)]
    fn private_tempdir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = tempfile::Builder::new();
        builder.permissions(fs::Permissions::from_mode(0o700));
        builder.tempdir().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn cert_write_follows_a_symlink() {
        let dir = private_tempdir();
        let real = dir.path().join("real.pem");
        let link = dir.path().join("donor.cert.pem");
        fs::write(&real, "").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let cert_der = test_cert_der();
        write_cert_pem_atomic(&cert_der, &link, None).unwrap();
        assert!(link.is_symlink());
        assert_eq!(
            fs::read_to_string(&real).unwrap(),
            encode_pem("CERTIFICATE", &cert_der)
        );
    }

    #[cfg(unix)]
    fn make_dir(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir(path).unwrap();
        // Set again, because the umask limits the mode of a new directory.
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cert_write_refuses_a_symlink_that_others_may_have_placed() {
        use std::os::unix::fs::symlink;

        let cert_der = test_cert_der();
        let pem = encode_pem("CERTIFICATE", &cert_der);
        for shared_mode in [0o777, 0o770, 0o1777] {
            let dir = private_tempdir();
            let own = dir.path().join("own");
            let shared = dir.path().join("shared");
            make_dir(&own, 0o755);
            make_dir(&shared, shared_mode);
            make_dir(&shared.join("sub"), 0o755);
            symlink(own.join("a.pem"), shared.join("link.pem")).unwrap();
            symlink(&own, shared.join("dir")).unwrap();
            symlink(own.join("c.pem"), shared.join("sub/link.pem")).unwrap();
            symlink("../shared/dir/d.pem", own.join("via.pem")).unwrap();
            symlink("../shared/e.pem", own.join("link.pem")).unwrap();
            // Others cannot change the entries of this user in a sticky directory.
            let is_sticky = shared_mode & 0o1000 != 0;
            for (path, target) in [
                (shared.join("link.pem"), "a.pem"),
                (shared.join("dir/b.pem"), "b.pem"),
                (shared.join("sub/link.pem"), "c.pem"),
                (own.join("via.pem"), "d.pem"),
            ] {
                let result = write_cert_pem_atomic(&cert_der, &path, None);
                if is_sticky {
                    result.unwrap();
                    assert_eq!(fs::read_to_string(own.join(target)).unwrap(), pem);
                } else {
                    let err = result.unwrap_err().to_string();
                    assert!(err.contains("/shared is writable by group"), "{err}");
                    assert!(!own.join(target).exists(), "{}", path.display());
                }
            }
            // The user's own link may lead into a shared directory, and a path without
            // links may name a file there.
            for path in [own.join("link.pem"), shared.join("plain.pem")] {
                write_cert_pem_atomic(&cert_der, &path, None).unwrap();
            }
            assert_eq!(fs::read_to_string(shared.join("e.pem")).unwrap(), pem);
        }
    }

    #[cfg(unix)]
    #[test]
    fn secrets_are_not_written_through_a_directory_symlink_that_others_may_have_placed() {
        use std::os::unix::fs::symlink;

        let dir = private_tempdir();
        let own = dir.path().join("own");
        let shared = dir.path().join("shared");
        make_dir(&own, 0o755);
        make_dir(&shared, 0o777);
        symlink(&own, shared.join("dir")).unwrap();
        fs::write(own.join("key"), "old key").unwrap();
        write_bytes_atomic(&shared.join("dir/key"), b"new", 0o600).unwrap_err();
        assert_eq!(fs::read_to_string(own.join("key")).unwrap(), "old key");
        let token = shared.join("dir/token");
        load_or_create_token_file(&token).unwrap_err();
        assert!(!own.join("token").exists());

        // The user's own directory symlink is followed.
        symlink(&own, dir.path().join("dir")).unwrap();
        write_bytes_atomic(&dir.path().join("dir/key"), b"new", 0o600).unwrap();
        assert_eq!(fs::read_to_string(own.join("key")).unwrap(), "new");
        load_or_create_token_file(&dir.path().join("dir/token")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_token_that_another_user_may_have_chosen_is_refused() {
        use std::os::unix::fs::symlink;

        let dir = private_tempdir();
        let own = dir.path().join("own.token");
        let content = "known-to-the-other-user";
        fs::write(&own, content).unwrap();

        // Another user's link can lead to any file whose content they know.
        let shared = dir.path().join("shared");
        make_dir(&shared, 0o777);
        let link = shared.join("signer.token");
        symlink(&own, &link).unwrap();
        let err = load_or_create_token_file(&link).unwrap_err().to_string();
        assert!(err.contains("shared is writable by group"), "{err}");
        assert!(!err.contains(content));

        // The user's own link is followed.
        let own_link = dir.path().join("link.token");
        symlink(&own, &own_link).unwrap();
        assert!(load_or_create_token_file(&own_link).unwrap() == content);

        // A real file of another user would need a second user id.
        let metadata = fs::metadata(&own).unwrap();
        ensure_token_owner(&metadata, is_own).unwrap();
        let err = ensure_token_owner(&metadata, |_| false).unwrap_err();
        assert!(err.to_string().contains("delete it"), "{err}");
        assert!(is_own(0) && is_own(rustix::process::geteuid().as_raw()));
        assert!(!is_own(rustix::process::geteuid().as_raw() + 1));
    }

    // `rustix` has no `mkfifoat` for macOS.
    #[cfg(target_os = "linux")]
    #[test]
    fn cert_write_refuses_a_named_pipe_without_waiting() {
        let dir = private_tempdir();
        let pipe = dir.path().join("donor.cert.pem");
        let mode = rustix::fs::Mode::from_raw_mode(0o644);
        rustix::fs::mkfifoat(rustix::fs::CWD, &pipe, mode).unwrap();
        let err = write_cert_pem_atomic(&test_cert_der(), &pipe, None).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn cert_write_is_not_redirected_by_a_symlink_placed_after_the_check() {
        use std::os::unix::fs::symlink;

        let dir = private_tempdir();
        let certs = dir.path().join("certs");
        let victim = dir.path().join("victim");
        make_dir(&victim, 0o755);
        let file = OutFile::open(&certs.join("donor.cert.pem"), true, Some(0o777)).unwrap();
        let stale_name = ".donor.cert.pem.1.0.0123456789ab.tmp";
        for dir in [&certs, &victim] {
            let stale = fs::File::create(dir.join(stale_name)).unwrap();
            let old = std::time::SystemTime::now() - 2 * STALE_TEMP_AGE;
            stale.set_modified(old).unwrap();
        }
        fs::rename(&certs, dir.path().join("moved")).unwrap();
        symlink(&victim, &certs).unwrap();
        replace_file(&file, b"certificate", 0o644).unwrap();
        // Neither the certificate nor the clean-up of temporary files went there.
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 1);
        assert!(!dir.path().join("moved").join(stale_name).exists());
        assert!(dir.path().join("moved/donor.cert.pem").exists());

        // The same for a link in place of the file itself.
        let secret = victim.join("secret");
        fs::write(&secret, "secret").unwrap();
        let path = dir.path().join("donor.cert.pem");
        let file = OutFile::open(&path, true, Some(0o777)).unwrap();
        symlink(&secret, &path).unwrap();
        file.open_existing().unwrap_err();
        replace_file(&file, b"certificate", 0o644).unwrap();
        assert_eq!(fs::read_to_string(&secret).unwrap(), "secret");
        assert!(!path.is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn cert_write_creates_the_missing_target_of_a_symlink() {
        let dir = private_tempdir();
        let link = dir.path().join("donor.cert.pem");
        // A chain of relative links, resolved from each link's own directory.
        make_dir(&dir.path().join("sub"), 0o755);
        std::os::unix::fs::symlink("sub/second.pem", &link).unwrap();
        std::os::unix::fs::symlink("real.pem", dir.path().join("sub/second.pem")).unwrap();
        let cert_der = test_cert_der();
        write_cert_pem_atomic(&cert_der, &link, None).unwrap();
        assert!(link.is_symlink());
        assert_eq!(
            fs::read_to_string(dir.path().join("sub/real.pem")).unwrap(),
            encode_pem("CERTIFICATE", &cert_der)
        );

        // Under umask 002 a directory created for the target is writable by the group.
        let link = dir.path().join("new.pem");
        std::os::unix::fs::symlink("new/dir/real.pem", &link).unwrap();
        write_cert_pem_atomic(&cert_der, &link, None).unwrap();
        for created in ["new", "new/dir"] {
            use std::os::unix::fs::PermissionsExt;
            let created = dir.path().join(created);
            fs::set_permissions(created, fs::Permissions::from_mode(0o775)).unwrap();
        }
        assert!(
            !write_cert_pem_atomic(&cert_der, &link, None)
                .unwrap()
                .updated
        );

        let looped = dir.path().join("loop.pem");
        std::os::unix::fs::symlink("loop.pem", &looped).unwrap();
        write_cert_pem_atomic(&cert_der, &looped, None).unwrap_err();
        assert!(looped.is_symlink());
    }

    #[test]
    fn loading_an_existing_token_removes_its_stale_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signer.token");
        let token = load_or_create_token_file(&path).unwrap();
        // As if killed between linking the token and removing its first name.
        let leftover = dir
            .path()
            .join(unique_temp_name("signer.token".as_ref()).unwrap());
        fs::hard_link(&path, &leftover).unwrap();
        let old = std::time::SystemTime::now() - 2 * STALE_TEMP_AGE;
        let file = fs::File::options().write(true).open(&leftover).unwrap();
        file.set_modified(old).unwrap();

        assert!(load_or_create_token_file(&path).unwrap() == token);
        assert!(!leftover.exists());
        assert!(path.exists());
    }

    #[test]
    fn write_removes_only_stale_temp_files_of_its_own_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("device.key.pem");
        let old = std::time::SystemTime::now() - 2 * STALE_TEMP_AGE;
        let make = |name: &str, modified: Option<std::time::SystemTime>| {
            let path = dir.path().join(name);
            let file = fs::File::create(&path).unwrap();
            if let Some(t) = modified {
                file.set_modified(t).unwrap();
            }
            path
        };
        let stale = make(".device.key.pem.4242.0.0123456789ab.tmp", Some(old));
        let kept = [
            make(".device.key.pem.4242.1.0123456789ab.tmp", None),
            make(".other.pem.4242.0.0123456789ab.tmp", Some(old)),
            make(".device.key.pem.backup.tmp", Some(old)),
        ];
        write_bytes_atomic(&target, b"data", 0o600).unwrap();
        assert!(!stale.exists());
        for path in kept {
            assert!(path.exists(), "{}", path.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn secrets_are_refused_if_the_file_system_lets_others_read_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        let no_links =
            |_: &OutFile, _: &OsStr| Err(io::Error::from(io::ErrorKind::PermissionDenied));
        IGNORE_MODES.set(true);
        load_or_create_token_file(&path).unwrap_err();
        load_or_create_token_file_with(&path, no_links).unwrap_err();
        // Refused before there is any data to write: this function gets none.
        let target = OutFile::open(&path, false, Some(0o700)).unwrap();
        assert!(create_new_file(&target, target.name(), 0o600).is_err());
        write_bytes_atomic(&path, b"key", 0o600).unwrap_err();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        // Public files are not affected.
        write_bytes_atomic(&path, b"certificate", 0o644).unwrap();
    }

    #[test]
    fn token_file_is_created_without_hard_link_support() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signer.token");
        let no_links =
            |_: &OutFile, _: &OsStr| Err(io::Error::from(io::ErrorKind::PermissionDenied));
        let token = load_or_create_token_file_with(&path, no_links).unwrap();
        assert!(load_or_create_token_file(&path).unwrap() == token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn extract_pkcs8_key_handles_b64_der_pem_and_pkcs1_rsa() {
        use aws_lc_rs::encoding::AsDer;
        use base64::prelude::{Engine, BASE64_STANDARD};

        let kp = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs8_der = kp.as_der().unwrap();
        let pkcs8_b64 = BASE64_STANDARD.encode(pkcs8_der.as_ref());
        let pkcs8_pem = encode_pem("PRIVATE KEY", pkcs8_der.as_ref());

        let dir = tempfile::tempdir().unwrap();
        let out_b64 = dir.path().join("b64.key.pem");
        let conf_b64 = serde_json::json!({ "pkcs8-rsa-private-key": pkcs8_b64 }).to_string();
        let r1 =
            extract_pkcs8_key_from_cast_shell_conf(conf_b64.as_bytes(), &out_b64, None).unwrap();
        assert_eq!(r1.key_type, "RSA");
        assert_eq!(r1.key_bits, 2048);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&out_b64).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let out_pem = dir.path().join("pem.key.pem");
        let conf_pem = serde_json::json!({ "pkcs8-rsa-private-key": pkcs8_pem }).to_string();
        let r2 =
            extract_pkcs8_key_from_cast_shell_conf(conf_pem.as_bytes(), &out_pem, None).unwrap();
        assert_eq!(r1.subject_public_key_sha256, r2.subject_public_key_sha256);

        // The PKCS#1 key inside is wrapped back into the same PKCS#8 key.
        let pkcs1_der = crate::keys::spki::extract_pkcs1_from_pkcs8(pkcs8_der.as_ref());

        let out_pkcs1 = dir.path().join("from_pkcs1.key.pem");
        let conf_pkcs1 = serde_json::json!({
            "pkcs8-rsa-private-key": encode_pem("RSA PRIVATE KEY", pkcs1_der)
        })
        .to_string();
        let r_pkcs1 =
            extract_pkcs8_key_from_cast_shell_conf(conf_pkcs1.as_bytes(), &out_pkcs1, None)
                .unwrap();
        assert_eq!(r_pkcs1.key_type, "RSA");
        assert_eq!(r_pkcs1.key_bits, 2048);
        assert_eq!(
            r_pkcs1.subject_public_key_sha256,
            r1.subject_public_key_sha256
        );
        assert!(fs::read_to_string(&out_pkcs1)
            .unwrap()
            .starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert_eq!(
            super::super::key_spki_sha256(&out_pkcs1).unwrap(),
            r1.subject_public_key_sha256
        );

        // Reject invalid / non-RSA / malformed PKCS#1 payloads.
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"not-json", &out_pem, None).is_err());
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"[]", &out_pem, None).is_err());
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"{}", &out_pem, None).is_err());
        let ec_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ec_conf =
            serde_json::json!({ "pkcs8-rsa-private-key": ec_kp.serialize_pem() }).to_string();
        assert!(
            extract_pkcs8_key_from_cast_shell_conf(ec_conf.as_bytes(), &out_pem, None).is_err()
        );
        let bad_pkcs1_pem = encode_pem("RSA PRIVATE KEY", &[0x30, 0x03, 0x02, 0x01, 0x00]);
        let bad_conf = serde_json::json!({ "pkcs8-rsa-private-key": bad_pkcs1_pem }).to_string();
        assert!(
            extract_pkcs8_key_from_cast_shell_conf(bad_conf.as_bytes(), &out_pkcs1, None).is_err()
        );
    }
}

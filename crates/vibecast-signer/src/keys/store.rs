//! Atomic file persistence, private directory creation, and bearer-token file helpers.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use serde::Serialize;
use vibecast_security::{normalize_bearer_token, sha256_hex};

use crate::error::SignerError;
use crate::proto::{cert_validity_iso, parse_x509_der};

use super::spki::{encode_pem, parse_cast_shell_conf_pkcs8_key, KeyBootstrapReport};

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

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn unique_temp_path(target: &Path) -> Result<PathBuf, SignerError> {
    let file_name = target
        .file_name()
        .ok_or_else(|| SignerError::Donor(format!("invalid output path: {}", target.display())))?;
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::fill(&mut rnd)
        .map_err(|_| SignerError::Donor("CSPRNG failure creating temp file".into()))?;
    let tmp_name = format!(
        ".{}.{}.{seq}.{}.tmp",
        file_name.to_string_lossy(),
        std::process::id(),
        hex::encode(rnd)
    );
    Ok(target.with_file_name(tmp_name))
}

/// Create a unique sibling temporary file next to `target` with explicit Unix
/// permissions, write `data`, and `sync_all()` it. The returned guard unlinks
/// the temp file on drop unless disarmed.
fn write_temp_file_synced(
    target: &Path,
    data: &[u8],
    mode: u32,
) -> Result<TempFileGuard, SignerError> {
    let tmp_path = unique_temp_path(target)?;
    let guard = TempFileGuard::new(tmp_path);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut file = opts.open(guard.path())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    file.write_all(data)?;
    file.sync_all()?;
    Ok(guard)
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Atomically write `data` to `path` with explicit Unix file permissions.
///
/// Creates missing parent directories with mode `0o700` on Unix when `mode`
/// denies group/other access (`mode & 0o077 == 0`), and uses default umask
/// (`create_dir_all`) otherwise.
pub fn write_bytes_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), SignerError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if mode & 0o077 == 0 {
                ensure_private_parent_dir(path)?;
            } else {
                fs::create_dir_all(parent)?;
            }
        }
    }
    let tmp = write_temp_file_synced(path, data, mode)?;
    fs::rename(tmp.path(), path)?;
    tmp.disarm();
    sync_parent_dir(path)?;
    Ok(())
}

/// Extract `pkcs8-rsa-private-key` from a donor Cast shell configuration JSON
/// payload and write it as a `0o600` PKCS#8 PEM file.
///
/// Accepts PKCS#8 `PRIVATE KEY` PEM blocks, PKCS#1 `RSA PRIVATE KEY` PEM blocks
/// (wrapped into PKCS#8 `PrivateKeyInfo`), and base64-encoded PKCS#8 DER.
pub fn extract_pkcs8_key_from_cast_shell_conf(
    conf_json: &[u8],
    key_out: &Path,
) -> Result<KeyBootstrapReport, SignerError> {
    let (pkcs8_pem, key_bits, spki_sha256) = parse_cast_shell_conf_pkcs8_key(conf_json)?;
    write_bytes_atomic(key_out, pkcs8_pem.as_bytes(), 0o600)?;

    Ok(KeyBootstrapReport {
        key_type: "RSA".into(),
        key_bits,
        subject_public_key_sha256: spki_sha256,
        key_path: key_out.display().to_string(),
    })
}

/// Create missing parent directories for `path` step-by-step using mode `0o700`
/// on Unix, without modifying pre-existing directories.
pub(super) fn ensure_private_parent_dir(path: &Path) -> Result<(), SignerError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    let mut current = PathBuf::new();
    for component in parent.components() {
        current.push(component.as_os_str());
        if matches!(
            component,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) || current.is_dir()
        {
            continue;
        }
        match builder.create(&current) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if !current.is_dir() {
                    return Err(SignerError::Io(err));
                }
            }
            Err(err) => return Err(SignerError::Io(err)),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn warn_if_permissive_mode(path: &Path, metadata: &fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        tracing::warn!(
            path = %path.display(),
            mode = format_args!("{mode:04o}"),
            "token file has permissive permissions; consider restricting to 0600"
        );
    }
}

#[cfg(not(unix))]
fn warn_if_permissive_mode(_path: &Path, _metadata: &fs::Metadata) {}

fn read_token_file_inner(path: &Path) -> Result<Option<String>, SignerError> {
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(SignerError::Donor(format!(
                "failed to read token file {}: {err}",
                path.display()
            )));
        }
    };
    let mut raw = String::new();
    file.read_to_string(&mut raw).map_err(|e| {
        SignerError::Donor(format!("failed to read token file {}: {e}", path.display()))
    })?;
    if let Ok(meta) = file.metadata() {
        warn_if_permissive_mode(path, &meta);
    }
    normalize_bearer_token(&raw, format_args!("token file {}", path.display()))
        .map(Some)
        .map_err(SignerError::BadRequest)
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

/// Validate a DER X.509 certificate, optionally compare its SPKI SHA-256
/// against a precomputed `expected_spki`, and atomically write it as PEM
/// (`0o644`) if changed.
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
        if spki_sha256 != expected {
            return Err(SignerError::TlsKeyMismatch {
                expected_spki: expected.to_owned(),
                actual_spki: spki_sha256,
            });
        }
    }

    let pem_bytes = encode_pem("CERTIFICATE", tls_cert_der).into_bytes();
    let existing = fs::read(cert_path).ok();
    let updated = existing.as_deref() != Some(pem_bytes.as_slice());
    if updated {
        write_bytes_atomic(cert_path, &pem_bytes, 0o644)?;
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
/// `key_path`) and atomically write it as PEM (`0o644`) if changed.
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
pub fn load_or_create_token_file(path: &Path) -> Result<String, SignerError> {
    if let Some(token) = read_token_file_inner(path)? {
        return Ok(token);
    }

    ensure_private_parent_dir(path)?;

    let mut random_bytes = [0u8; 32];
    aws_lc_rs::rand::fill(&mut random_bytes)
        .map_err(|_| SignerError::Donor("CSPRNG failure generating bearer token".into()))?;
    let token = BASE64_URL_SAFE_NO_PAD.encode(random_bytes);
    let contents = format!("{token}\n");

    let tmp = write_temp_file_synced(path, contents.as_bytes(), 0o600)?;
    let link_res = fs::hard_link(tmp.path(), path);
    // Unlink the temporary hard-link name in all outcomes.
    drop(tmp);

    match link_res {
        Ok(()) => {
            sync_parent_dir(path)?;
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
    fn ensure_private_parent_dir_modes_and_errors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();

        let target = existing.join("a").join("b").join("secret.key");
        ensure_private_parent_dir(&target).unwrap();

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
        assert!(ensure_private_parent_dir(&file_as_parent.join("child")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn permissive_token_file_reads_and_warns_without_leaking_token() {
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
        assert!(logs.contains("WARN"), "expected WARN log, got: {logs}");
        assert!(
            logs.contains(&token_path.display().to_string()),
            "expected path in warning, got: {logs}"
        );
        assert!(
            logs.contains("0644"),
            "expected octal mode in warning, got: {logs}"
        );
        assert!(!logs.contains(secret), "warning must never log token value");

        // A 0o600 file must not emit a permissive-mode warning.
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        let buf_private = SharedLogBuf::default();
        let subscriber_private = tracing_subscriber::fmt()
            .with_writer(buf_private.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let loaded_private = tracing::subscriber::with_default(subscriber_private, || {
            load_or_create_token_file(&token_path).unwrap()
        });
        assert_eq!(loaded_private, secret);
        let private_logs = String::from_utf8(buf_private.0.lock().unwrap().clone()).unwrap();
        assert!(
            private_logs.is_empty(),
            "expected no WARN for 0600 token file, got: {private_logs}"
        );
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
        let r1 = extract_pkcs8_key_from_cast_shell_conf(conf_b64.as_bytes(), &out_b64).unwrap();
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
        let r2 = extract_pkcs8_key_from_cast_shell_conf(conf_pem.as_bytes(), &out_pem).unwrap();
        assert_eq!(r1.subject_public_key_sha256, r2.subject_public_key_sha256);

        // Extract PKCS#1 inner key from PKCS#8 and verify wrapping round-trips identically.
        let (tag, body, rest) = crate::proto::read_der_tlv(pkcs8_der.as_ref()).unwrap();
        assert_eq!(tag, 0x30);
        assert!(rest.is_empty());
        let (_vtag, _ver, rest) = crate::proto::read_der_tlv(body).unwrap();
        let (_atag, _alg, rest) = crate::proto::read_der_tlv(rest).unwrap();
        let (ptag, pkcs1_der, rest) = crate::proto::read_der_tlv(rest).unwrap();
        assert_eq!(ptag, 0x04);
        assert!(rest.is_empty());

        let out_pkcs1 = dir.path().join("from_pkcs1.key.pem");
        let conf_pkcs1 = serde_json::json!({
            "pkcs8-rsa-private-key": encode_pem("RSA PRIVATE KEY", pkcs1_der)
        })
        .to_string();
        let r_pkcs1 =
            extract_pkcs8_key_from_cast_shell_conf(conf_pkcs1.as_bytes(), &out_pkcs1).unwrap();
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
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"not-json", &out_pem).is_err());
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"[]", &out_pem).is_err());
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"{}", &out_pem).is_err());
        let ec_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ec_conf =
            serde_json::json!({ "pkcs8-rsa-private-key": ec_kp.serialize_pem() }).to_string();
        assert!(extract_pkcs8_key_from_cast_shell_conf(ec_conf.as_bytes(), &out_pem).is_err());
        let bad_pkcs1_pem = encode_pem("RSA PRIVATE KEY", &[0x30, 0x03, 0x02, 0x01, 0x00]);
        let bad_conf = serde_json::json!({ "pkcs8-rsa-private-key": bad_pkcs1_pem }).to_string();
        assert!(extract_pkcs8_key_from_cast_shell_conf(bad_conf.as_bytes(), &out_pkcs1).is_err());
    }
}

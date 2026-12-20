//! Private-key, TLS certificate PEM, bearer-token, and ADB bootstrap helpers.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::prelude::{Engine, BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use tokio::process::Command;
use vibecast_security::sha256_hex;

use crate::error::SignerError;
use crate::proto::{cert_validity_iso, parse_x509_der};

/// Default path of the donor's `cast_shell.conf.large` on Android TV.
pub const DEFAULT_CAST_SHELL_CONF_PATH: &str =
    "/data/data/com.google.android.apps.mediashell/app_cast_shell/cast_shell.conf.large";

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

/// Summary returned by [`extract_pkcs8_key_from_cast_shell_conf`] and
/// [`bootstrap_adb_key`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KeyBootstrapReport {
    pub key_type: String,
    pub key_bits: usize,
    pub subject_public_key_sha256: String,
    pub key_path: String,
}

/// Encode DER bytes as a standard PEM block with 64-character base64 lines.
#[must_use]
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64_STANDARD.encode(der);
    let mut out = String::with_capacity(label.len() * 2 + b64.len() + b64.len() / 64 + 32);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Return the lowercase SHA-256 hex digest of an X.509 DER certificate's
/// `SubjectPublicKeyInfo` DER.
pub fn cert_spki_sha256(cert_der: &[u8]) -> Result<String, SignerError> {
    let cert = parse_x509_der(cert_der, "donor TLS peer certificate")?;
    Ok(sha256_hex(cert.public_key().raw))
}

/// Load a PEM private key from `key_path` and return its public SPKI SHA-256 hex.
pub fn key_spki_sha256(key_path: &Path) -> Result<String, SignerError> {
    let key_bytes = fs::read(key_path)
        .map_err(|e| SignerError::Donor(format!("failed to load local TLS private key: {e}")))?;
    let private_key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| SignerError::Donor(format!("failed to load local TLS private key: {e}")))?;
    signing_key_spki_sha256(&private_key)
}

fn signing_key_spki_sha256(private_key: &PrivateKeyDer<'_>) -> Result<String, SignerError> {
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(private_key)
        .map_err(|e| SignerError::Donor(format!("unsupported local TLS private key: {e}")))?;
    let spki = signing_key.public_key().ok_or_else(|| {
        SignerError::Donor("local TLS private key does not expose a public SPKI".into())
    })?;
    Ok(sha256_hex(spki.as_ref()))
}

/// Atomically write `data` to `path` with explicit Unix file permissions.
pub fn write_bytes_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), SignerError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = unique_temp_path(path)?;

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SignerError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SignerError::Io(err));
    }
    Ok(())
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

/// Verify that `cert_der`'s SPKI matches `key_path` when `key_path` is `Some`.
pub fn ensure_key_matches_cert(
    cert_der: &[u8],
    key_path: Option<&Path>,
) -> Result<(), SignerError> {
    if let Some(kp) = key_path {
        let actual_spki = cert_spki_sha256(cert_der)?;
        let expected_spki = key_spki_sha256(kp)?;
        if actual_spki != expected_spki {
            return Err(SignerError::TlsKeyMismatch {
                expected_spki,
                actual_spki,
            });
        }
    }
    Ok(())
}

#[cfg(unix)]
fn chmod_dir_private(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn chmod_dir_private(_dir: &Path) {}

/// Create missing parent directories for `path`, applying `0o700` only to
/// directories created by this call (never modifying pre-existing directories).
fn ensure_private_parent_dir(path: &Path) -> Result<(), SignerError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    let mut to_create = Vec::new();
    let mut cur = parent;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        to_create.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    fs::create_dir_all(parent)?;
    for dir in to_create.into_iter().rev() {
        chmod_dir_private(&dir);
    }
    Ok(())
}

fn normalize_bearer_token(raw: &str, source_label: &str) -> Result<String, SignerError> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(SignerError::BadRequest(format!("{source_label} is empty")));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(SignerError::BadRequest(format!(
            "{source_label} contains invalid control characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn read_token_file(path: &Path) -> Result<String, SignerError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        SignerError::Donor(format!("failed to read token file {}: {e}", path.display()))
    })?;
    normalize_bearer_token(&raw, &format!("token file {}", path.display()))
}

/// Validate a DER X.509 certificate (optionally asserting SPKI match against
/// `key_path`) and atomically write it as PEM (`0o644`) if changed.
pub fn write_cert_pem_atomic(
    tls_cert_der: &[u8],
    cert_path: &Path,
    key_path: Option<&Path>,
) -> Result<CertSyncReport, SignerError> {
    let cert = parse_x509_der(tls_cert_der, "donor TLS peer certificate")?;
    let cert_sha256 = sha256_hex(tls_cert_der);
    let spki_sha256 = sha256_hex(cert.public_key().raw);
    let (not_before, not_after) = cert_validity_iso(&cert);

    if let Some(kp) = key_path {
        let expected_spki = key_spki_sha256(kp)?;
        if spki_sha256 != expected_spki {
            return Err(SignerError::TlsKeyMismatch {
                expected_spki,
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

/// Load an existing bearer token from `path`, or atomically create a 32-byte
/// base64url token file (mode `0o600`) without exposing partial writes or
/// clobbering an existing file or dangling symlink.
pub fn load_or_create_token_file(path: &Path) -> Result<String, SignerError> {
    match fs::read_to_string(path) {
        Ok(raw) => return normalize_bearer_token(&raw, &format!("token file {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SignerError::Donor(format!(
                "failed to read token file {}: {err}",
                path.display()
            )));
        }
    }

    ensure_private_parent_dir(path)?;

    let mut random_bytes = [0u8; 32];
    aws_lc_rs::rand::fill(&mut random_bytes)
        .map_err(|_| SignerError::Donor("CSPRNG failure generating bearer token".into()))?;
    let token = BASE64_URL_SAFE_NO_PAD.encode(random_bytes);
    let contents = format!("{token}\n");

    let tmp_path = unique_temp_path(path)?;
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SignerError::Io(err));
    }

    let link_res = fs::hard_link(&tmp_path, path);
    let _ = fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => Ok(token),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => read_token_file(path),
        Err(err) => Err(SignerError::Io(err)),
    }
}

/// Extract `pkcs8-rsa-private-key` from a donor `cast_shell.conf.large` JSON
/// payload and write it as a `0o600` PKCS#8 PEM file.
pub fn extract_pkcs8_key_from_cast_shell_conf(
    conf_json: &[u8],
    key_out: &Path,
) -> Result<KeyBootstrapReport, SignerError> {
    let text = std::str::from_utf8(conf_json)
        .map_err(|_| SignerError::Donor("invalid JSON in donor cast_shell configuration".into()))?;
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| SignerError::Donor("invalid JSON in donor cast_shell configuration".into()))?;
    let obj = value.as_object().ok_or_else(|| {
        SignerError::Donor("donor cast_shell configuration must be a JSON object".into())
    })?;
    let raw_key = obj
        .get("pkcs8-rsa-private-key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SignerError::Donor(
                "donor cast_shell configuration missing pkcs8-rsa-private-key".into(),
            )
        })?;

    let private_key: PrivateKeyDer<'static> = if raw_key.contains("BEGIN") {
        PrivateKeyDer::from_pem_slice(raw_key.as_bytes())
            .map_err(|_| SignerError::Donor("failed to parse donor pkcs8-rsa-private-key".into()))?
    } else {
        let der = BASE64_STANDARD.decode(raw_key).map_err(|_| {
            SignerError::Donor("failed to parse donor pkcs8-rsa-private-key".into())
        })?;
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
    };

    let PrivateKeyDer::Pkcs8(pkcs8) = &private_key else {
        return Err(SignerError::Donor(
            "donor pkcs8-rsa-private-key must be PKCS#8 encoded".into(),
        ));
    };

    let rsa_pair = aws_lc_rs::rsa::KeyPair::from_pkcs8(pkcs8.secret_pkcs8_der()).map_err(|_| {
        SignerError::Donor("donor pkcs8-rsa-private-key is not an RSA private key".into())
    })?;
    let key_bits = rsa_pair.public_modulus_len() * 8;
    let spki_sha256 = signing_key_spki_sha256(&private_key)?;

    let pkcs8_pem = encode_pem("PRIVATE KEY", pkcs8.secret_pkcs8_der());
    ensure_private_parent_dir(key_out)?;
    write_bytes_atomic(key_out, pkcs8_pem.as_bytes(), 0o600)?;

    Ok(KeyBootstrapReport {
        key_type: "RSA".into(),
        key_bits,
        subject_public_key_sha256: spki_sha256,
        key_path: key_out.display().to_string(),
    })
}

fn validate_remote_conf_path(conf_path: &str) -> Result<(), SignerError> {
    let valid_chars = conf_path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if !conf_path.starts_with('/')
        || conf_path.len() < 2
        || !valid_chars
        || conf_path.split('/').any(|seg| seg == "..")
    {
        return Err(SignerError::BadRequest("invalid donor conf_path".into()));
    }
    Ok(())
}

/// Read the donor's `cast_shell.conf.large` over ADB root and extract `Key_B`
/// as a `0o600` PKCS#8 PEM file.
pub async fn bootstrap_adb_key(
    key_out: &Path,
    adb_serial: Option<&str>,
    conf_path: &str,
) -> Result<KeyBootstrapReport, SignerError> {
    validate_remote_conf_path(conf_path)?;
    let mut cmd = Command::new("adb");
    if let Some(serial) = adb_serial {
        cmd.arg("-s").arg(serial);
    }
    cmd.arg("shell")
        .arg(format!("su -c \"cat {conf_path}\""))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .map_err(|_| SignerError::Donor("failed to invoke adb: timeout".into()))?
        .map_err(|e| SignerError::Donor(format!("failed to invoke adb: {e}")))?;

    if !output.status.success() || output.stdout.is_empty() {
        return Err(SignerError::Donor(
            "failed to read donor cast_shell config over adb root".into(),
        ));
    }
    extract_pkcs8_key_from_cast_shell_conf(&output.stdout, key_out)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn remote_conf_path_allowlist_rejects_injection_and_traversal() {
        assert!(validate_remote_conf_path(DEFAULT_CAST_SHELL_CONF_PATH).is_ok());
        for bad in [
            "",
            "relative/path",
            "/",
            "/`id`",
            "/tmp/a\\`id\\`",
            "/tmp/$(id)",
            "/tmp/a;id",
            "/tmp/a>out",
            "/tmp/a b",
            "/tmp/a\0b",
            "/data/../etc/passwd",
        ] {
            assert!(
                validate_remote_conf_path(bad).is_err(),
                "expected reject: {bad:?}"
            );
        }
    }

    #[test]
    fn extract_pkcs8_key_handles_b64_der_and_pem() {
        use aws_lc_rs::encoding::AsDer;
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
            let mode = fs::metadata(&out_b64).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let out_pem = dir.path().join("pem.key.pem");
        let conf_pem = serde_json::json!({ "pkcs8-rsa-private-key": pkcs8_pem }).to_string();
        let r2 = extract_pkcs8_key_from_cast_shell_conf(conf_pem.as_bytes(), &out_pem).unwrap();
        assert_eq!(r1.subject_public_key_sha256, r2.subject_public_key_sha256);

        // Reject invalid / non-RSA payloads.
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"not-json", &out_pem).is_err());
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"[]", &out_pem).is_err());
        assert!(extract_pkcs8_key_from_cast_shell_conf(b"{}", &out_pem).is_err());

        let ec_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ec_conf =
            serde_json::json!({ "pkcs8-rsa-private-key": ec_kp.serialize_pem() }).to_string();
        assert!(extract_pkcs8_key_from_cast_shell_conf(ec_conf.as_bytes(), &out_pem).is_err());
    }
}

//! PEM/DER encoding, SPKI hashing, key/certificate matching, and donor key parsing.

use std::fs::{File, Metadata};
use std::io::Read;
use std::path::Path;

use base64::prelude::{Engine, BASE64_STANDARD};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use vibecast_security::sha256_hex;

use crate::error::SignerError;
use crate::proto::parse_x509_der;

use super::store::warn_if_permissive_mode;

/// Summary returned by [`super::extract_pkcs8_key_from_cast_shell_conf`] and
/// [`super::bootstrap_adb_key`].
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

/// Open a PEM private key file for [`read_key_spki`].
pub(crate) fn open_key_file(key_path: &Path) -> Result<(File, Metadata), SignerError> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{open, Mode, OFlags};
        let fd = open(
            key_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| local_key_err(key_path, format!("{KEY_LOAD_FAILED}: {err}")))?;
        File::from(fd)
    };
    #[cfg(not(unix))]
    let file = File::open(key_path)
        .map_err(|err| local_key_err(key_path, format!("{KEY_LOAD_FAILED}: {err}")))?;
    let meta = file
        .metadata()
        .map_err(|err| local_key_err(key_path, format!("{KEY_LOAD_FAILED}: {err}")))?;
    if !meta.is_file() {
        return Err(local_key_err(
            key_path,
            format!("{KEY_LOAD_FAILED}: path is not a regular file"),
        ));
    }
    Ok((file, meta))
}

/// Read an opened PEM private key file and return its public SPKI SHA-256 hex.
///
/// Logs a warning on Unix when group or others may access the file.
pub(crate) fn read_key_spki(
    key_path: &Path,
    mut file: File,
    meta: &Metadata,
) -> Result<String, SignerError> {
    warn_if_permissive_mode(key_path, meta);
    let mut key_bytes = Vec::new();
    file.read_to_end(&mut key_bytes)
        .map_err(|err| local_key_err(key_path, format!("{KEY_LOAD_FAILED}: {err}")))?;
    key_spki_sha256_bytes(&key_bytes).map_err(|err| local_key_err(key_path, err.to_string()))
}

const KEY_LOAD_FAILED: &str = "failed to load local TLS private key";

fn local_key_err(key_path: &Path, reason: String) -> SignerError {
    SignerError::LocalKey {
        path: key_path.to_path_buf(),
        reason,
    }
}

/// Load a PEM private key from `key_path` and return its public SPKI SHA-256 hex.
///
/// Logs a warning on Unix when group or others may access the file.
pub fn key_spki_sha256(key_path: &Path) -> Result<String, SignerError> {
    let (file, meta) = open_key_file(key_path)?;
    read_key_spki(key_path, file, &meta)
}

/// Parse PEM private key bytes and return the public SPKI SHA-256 hex.
fn key_spki_sha256_bytes(key_bytes: &[u8]) -> Result<String, SignerError> {
    // The parser's error text can quote the input, so drop it: it would put key
    // bytes in logs and HTTP error bodies.
    let private_key = PrivateKeyDer::from_pem_slice(key_bytes).map_err(|_| {
        SignerError::Donor(format!("{KEY_LOAD_FAILED}: not a valid PEM private key"))
    })?;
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

/// Check the donor certificate's SPKI digest against the local key's.
pub(crate) fn ensure_spki_matches(
    expected_spki: &str,
    actual_spki: &str,
) -> Result<(), SignerError> {
    if actual_spki != expected_spki {
        return Err(SignerError::TlsKeyMismatch {
            expected_spki: expected_spki.to_owned(),
            actual_spki: actual_spki.to_owned(),
        });
    }
    Ok(())
}

/// Append an ASN.1 DER definite length using short form (`< 128`) or long form (`>= 128`).
fn push_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = len.to_be_bytes();
        let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let len_bytes = &be[first_nonzero..];
        out.push(0x80 | (len_bytes.len() as u8));
        out.extend_from_slice(len_bytes);
    }
}

fn push_der_tlv(tag: u8, content: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    push_der_len(content.len(), out);
    out.extend_from_slice(content);
}

/// Wrap PKCS#1 `RSAPrivateKey` DER bytes inside a PKCS#8 `PrivateKeyInfo`:
/// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }, OCTET STRING pkcs1_der }`.
fn wrap_pkcs1_rsa_in_pkcs8(pkcs1_der: &[u8]) -> Vec<u8> {
    const PKCS8_RSA_HEADER: &[u8] = &[
        0x02, 0x01, 0x00, // INTEGER 0 (version)
        0x30, 0x0d, // SEQUENCE (AlgorithmIdentifier, 13 bytes)
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, // OID 1.2.840.113549.1.1.1 (rsaEncryption)
        0x05, 0x00, // NULL
    ];

    let mut body = PKCS8_RSA_HEADER.to_vec();
    push_der_tlv(0x04, pkcs1_der, &mut body); // OCTET STRING
    let mut out = Vec::new();
    push_der_tlv(0x30, &body, &mut out); // SEQUENCE
    out
}

/// Parse `pkcs8-rsa-private-key` from a donor Cast shell configuration JSON
/// payload, returning `(pkcs8_pem, key_bits, spki_sha256)`.
///
/// Accepts PKCS#8 `PRIVATE KEY` PEM blocks, PKCS#1 `RSA PRIVATE KEY` PEM blocks
/// (wrapped into PKCS#8 `PrivateKeyInfo`), and base64-encoded PKCS#8 DER.
pub(super) fn parse_cast_shell_conf_pkcs8_key(
    conf_json: &[u8],
) -> Result<(String, usize, String), SignerError> {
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

    let parsed_key: PrivateKeyDer<'static> = if raw_key.contains("BEGIN") {
        PrivateKeyDer::from_pem_slice(raw_key.as_bytes())
            .map_err(|_| SignerError::Donor("failed to parse donor pkcs8-rsa-private-key".into()))?
    } else {
        let der = BASE64_STANDARD.decode(raw_key).map_err(|_| {
            SignerError::Donor("failed to parse donor pkcs8-rsa-private-key".into())
        })?;
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
    };

    let pkcs8_key: PrivatePkcs8KeyDer<'static> = match parsed_key {
        PrivateKeyDer::Pkcs8(pkcs8) => pkcs8,
        PrivateKeyDer::Pkcs1(pkcs1) => {
            PrivatePkcs8KeyDer::from(wrap_pkcs1_rsa_in_pkcs8(pkcs1.secret_pkcs1_der()))
        }
        _ => {
            return Err(SignerError::Donor(
                "donor pkcs8-rsa-private-key must be PKCS#8 or PKCS#1 RSA encoded".into(),
            ));
        }
    };

    let rsa_pair =
        aws_lc_rs::rsa::KeyPair::from_pkcs8(pkcs8_key.secret_pkcs8_der()).map_err(|_| {
            SignerError::Donor("donor pkcs8-rsa-private-key is not an RSA private key".into())
        })?;
    let key_bits = rsa_pair.public_modulus_len() * 8;
    let pkcs8_pem = encode_pem("PRIVATE KEY", pkcs8_key.secret_pkcs8_der());
    let spki_sha256 = signing_key_spki_sha256(&PrivateKeyDer::Pkcs8(pkcs8_key))?;
    Ok((pkcs8_pem, key_bits, spki_sha256))
}

/// The PKCS#1 key inside a PKCS#8 `PrivateKeyInfo`.
#[cfg(test)]
pub(super) fn extract_pkcs1_from_pkcs8(pkcs8_der: &[u8]) -> &[u8] {
    use x509_parser::der_parser::asn1_rs::Any;
    use x509_parser::prelude::FromDer;

    let (_, key_info) = Any::from_der(pkcs8_der).unwrap();
    let (rest, _version) = Any::from_der(key_info.data).unwrap();
    let (rest, _alg_id) = Any::from_der(rest).unwrap();
    let (_, private_key) = Any::from_der(rest).unwrap();
    private_key.data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_len_encoding_handles_short_and_long_forms() {
        for (len, expected) in [
            (0usize, vec![0x00]),
            (127, vec![0x7f]),
            (128, vec![0x81, 0x80]),
            (255, vec![0x81, 0xff]),
            (256, vec![0x82, 0x01, 0x00]),
            (65536, vec![0x83, 0x01, 0x00, 0x00]),
        ] {
            let mut out = Vec::new();
            push_der_len(len, &mut out);
            assert_eq!(out, expected, "unexpected DER length for {len}");
        }
    }

    #[test]
    fn malformed_key_pem_error_never_echoes_key_bytes() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pem = kp.serialize_pem();
        for (name, broken) in [
            ("escaped newlines", pem.trim_end().replace('\n', "\\n")),
            ("newlines dropped", pem.replace('\n', "")),
            ("escaped trailing newline", pem.replace('\n', "\\n")),
        ] {
            let msg = key_spki_sha256_bytes(broken.as_bytes())
                .unwrap_err()
                .to_string();
            // Not asserted with `assert_eq!`: a failure must not print the key either.
            assert!(
                msg == "failed to load local TLS private key: not a valid PEM private key",
                "{name}: unexpected error text ({} bytes)",
                msg.len()
            );
        }
    }

    #[test]
    fn extract_pkcs1_helper_round_trips_through_wrap() {
        use aws_lc_rs::encoding::AsDer;
        let kp = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs8_der = kp.as_der().unwrap();
        let pkcs1_der = extract_pkcs1_from_pkcs8(pkcs8_der.as_ref());
        let wrapped = wrap_pkcs1_rsa_in_pkcs8(pkcs1_der);
        // Not `assert_eq!`: a failure must not print the key.
        assert!(wrapped == pkcs8_der.as_ref(), "wrapped key differs");
    }

    #[cfg(unix)]
    #[test]
    fn open_key_file_rejects_symlinks_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.pem");
        std::fs::write(&target, b"dummy").unwrap();
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_key_file(&link).is_err(), "symlink must be rejected");

        let fifo = dir.path().join("fifo.pem");
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .unwrap();
        assert!(open_key_file(&fifo).is_err(), "FIFO must be rejected");
    }
}

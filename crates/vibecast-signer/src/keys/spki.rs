//! PEM/DER encoding, SPKI hashing, key/certificate matching, and donor key parsing.

use std::fs;
use std::path::Path;

use aws_lc_rs::signature::KeyPair as _;
use base64::prelude::{Engine, BASE64_STANDARD};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use vibecast_security::sha256_hex;

use crate::error::SignerError;
use crate::proto::parse_x509_der;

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

/// Load a PEM private key from `key_path` and return its public SPKI SHA-256 hex.
pub fn key_spki_sha256(key_path: &Path) -> Result<String, SignerError> {
    let key_bytes = fs::read(key_path)
        .map_err(|e| SignerError::Donor(format!("failed to load local TLS private key: {e}")))?;
    key_spki_sha256_bytes(&key_bytes)
}

/// Parse PEM private key bytes and return the public SPKI SHA-256 hex.
pub(crate) fn key_spki_sha256_bytes(key_bytes: &[u8]) -> Result<String, SignerError> {
    let private_key = PrivateKeyDer::from_pem_slice(key_bytes)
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

/// Verify that `actual_spki` matches `key_path` when `key_path` is `Some`.
pub(super) fn ensure_key_matches_spki(
    actual_spki: &str,
    key_path: Option<&Path>,
) -> Result<(), SignerError> {
    if let Some(kp) = key_path {
        let expected_spki = key_spki_sha256(kp)?;
        if actual_spki != expected_spki {
            return Err(SignerError::TlsKeyMismatch {
                expected_spki,
                actual_spki: actual_spki.to_string(),
            });
        }
    }
    Ok(())
}

/// Verify that `cert_der`'s SPKI matches `key_path` when `key_path` is `Some`.
pub fn ensure_key_matches_cert(
    cert_der: &[u8],
    key_path: Option<&Path>,
) -> Result<(), SignerError> {
    if let Some(kp) = key_path {
        let actual_spki = cert_spki_sha256(cert_der)?;
        ensure_key_matches_spki(&actual_spki, Some(kp))?;
    }
    Ok(())
}

fn der_len_encoded_size(len: usize) -> usize {
    if len < 0x80 {
        1
    } else {
        let be = len.to_be_bytes();
        let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        1 + (be.len() - first_nonzero)
    }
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

    let inner_len =
        PKCS8_RSA_HEADER.len() + 1 + der_len_encoded_size(pkcs1_der.len()) + pkcs1_der.len();
    let total_len = 1 + der_len_encoded_size(inner_len) + inner_len;
    let mut out = Vec::with_capacity(total_len);
    out.push(0x30); // SEQUENCE
    push_der_len(inner_len, &mut out);
    out.extend_from_slice(PKCS8_RSA_HEADER);
    out.push(0x04); // OCTET STRING
    push_der_len(pkcs1_der.len(), &mut out);
    out.extend_from_slice(pkcs1_der);
    out
}

/// Compute the SPKI SHA-256 hex digest from a PKCS#1 `RSAPublicKey` DER slice
/// without re-parsing the private key.
fn rsa_pkcs1_pub_spki_sha256(pkcs1_pub_der: &[u8]) -> String {
    const SPKI_RSA_ALG_ID: &[u8] = &[
        0x30, 0x0d, // SEQUENCE (AlgorithmIdentifier, 13 bytes)
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, // OID 1.2.840.113549.1.1.1 (rsaEncryption)
        0x05, 0x00, // NULL
    ];

    let bit_string_content_len = 1 + pkcs1_pub_der.len();
    let inner_len = SPKI_RSA_ALG_ID.len()
        + 1
        + der_len_encoded_size(bit_string_content_len)
        + bit_string_content_len;
    let total_len = 1 + der_len_encoded_size(inner_len) + inner_len;
    let mut spki = Vec::with_capacity(total_len);
    spki.push(0x30); // SEQUENCE
    push_der_len(inner_len, &mut spki);
    spki.extend_from_slice(SPKI_RSA_ALG_ID);
    spki.push(0x03); // BIT STRING
    push_der_len(bit_string_content_len, &mut spki);
    spki.push(0x00); // 0 unused bits
    spki.extend_from_slice(pkcs1_pub_der);
    sha256_hex(&spki)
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
    let spki_sha256 = rsa_pkcs1_pub_spki_sha256(rsa_pair.public_key().as_ref());
    let pkcs8_pem = encode_pem("PRIVATE KEY", pkcs8_key.secret_pkcs8_der());
    Ok((pkcs8_pem, key_bits, spki_sha256))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::read_der_tlv;

    fn extract_pkcs1_from_pkcs8(pkcs8_der: &[u8]) -> &[u8] {
        let (tag, body, rest) = read_der_tlv(pkcs8_der).unwrap();
        assert_eq!(tag, 0x30);
        assert!(rest.is_empty());

        let (tag, version, rest) = read_der_tlv(body).unwrap();
        assert_eq!(tag, 0x02);
        assert_eq!(version, &[0x00]);

        let (tag, _alg_id, rest) = read_der_tlv(rest).unwrap();
        assert_eq!(tag, 0x30);

        let (tag, pkcs1, rest) = read_der_tlv(rest).unwrap();
        assert_eq!(tag, 0x04);
        assert!(rest.is_empty());
        pkcs1
    }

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
    fn single_parse_spki_matches_signing_key_spki() {
        use aws_lc_rs::encoding::AsDer;
        let kp = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs8_der = kp.as_der().unwrap();
        let conf = serde_json::json!({
            "pkcs8-rsa-private-key": encode_pem("PRIVATE KEY", pkcs8_der.as_ref())
        })
        .to_string();
        let (pem, bits, spki_sha) = parse_cast_shell_conf_pkcs8_key(conf.as_bytes()).unwrap();
        assert_eq!(bits, 2048);
        assert_eq!(spki_sha, key_spki_sha256_bytes(pem.as_bytes()).unwrap());
    }

    #[test]
    fn extract_pkcs1_helper_round_trips_through_wrap() {
        use aws_lc_rs::encoding::AsDer;
        let kp = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs8_der = kp.as_der().unwrap();
        let pkcs1_der = extract_pkcs1_from_pkcs8(pkcs8_der.as_ref());
        let wrapped = wrap_pkcs1_rsa_in_pkcs8(pkcs1_der);
        let parsed = aws_lc_rs::rsa::KeyPair::from_pkcs8(&wrapped).unwrap();
        assert_eq!(parsed.public_modulus_len() * 8, 2048);
        assert_eq!(
            rsa_pkcs1_pub_spki_sha256(parsed.public_key().as_ref()),
            key_spki_sha256_bytes(encode_pem("PRIVATE KEY", &wrapped).as_bytes()).unwrap()
        );
    }
}

//! Cast V2 `DeviceAuthMessage` encoding, parsing, CRL rewriting, and X.509/RSA
//! verification helpers backed by `vibecast-proto`, `x509-parser`, and
//! `aws-lc-rs`.

use aws_lc_rs::signature;
use prost::Message;
use serde::Serialize;
use vibecast_proto::{AuthChallenge, DeviceAuthMessage, HashAlgorithm, SignatureAlgorithm};
use vibecast_security::{now_unix, sha256_hex};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::{FromDer, X509Error};

use crate::error::SignerError;

/// Cast V2 device-authentication namespace.
pub const DEVICE_AUTH_NAMESPACE: &str = "urn:x-cast:com.google.cast.tp.deviceauth";

/// Maximum serialized `DeviceAuthMessage` challenge size accepted.
pub const MAX_CHALLENGE_BYTES: usize = 4096;

/// Maximum `sender_nonce` byte length accepted.
pub const MAX_NONCE_BYTES: usize = 1024;

// Standard X.509 signature algorithm OIDs (RFC 3279 / RFC 4055 / RFC 5758).
const OID_RSA_SHA1: &[u64] = &[1, 2, 840, 113549, 1, 1, 5];
const OID_RSA_SHA256: &[u64] = &[1, 2, 840, 113549, 1, 1, 11];
const OID_RSA_SHA384: &[u64] = &[1, 2, 840, 113549, 1, 1, 12];
const OID_RSA_SHA512: &[u64] = &[1, 2, 840, 113549, 1, 1, 13];
const OID_ECDSA_SHA256: &[u64] = &[1, 2, 840, 10045, 4, 3, 2];
const OID_ECDSA_SHA384: &[u64] = &[1, 2, 840, 10045, 4, 3, 3];

/// Verified metadata extracted from a donor `DeviceAuthMessage` response.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VerificationSummary {
    pub tls_cert_sha256: String,
    pub tls_cert_not_before: String,
    pub tls_cert_not_after: String,
    pub client_cert_sha256: String,
    pub client_cert_subject: String,
    pub intermediate_count: usize,
    pub sender_nonce_matched: bool,
    pub signature_verified: bool,
    pub chain_verified: bool,
    pub crl_present: bool,
    pub crl_bytes: usize,
}

/// Encode a Cast `DeviceAuthMessage` containing an `AuthChallenge`.
pub fn build_device_auth_challenge(
    nonce: &[u8],
    signature_algorithm: i32,
    hash_algorithm: i32,
) -> Result<Vec<u8>, SignerError> {
    if nonce.is_empty() || nonce.len() > MAX_NONCE_BYTES {
        return Err(SignerError::BadRequest(format!(
            "nonce must be 1..{MAX_NONCE_BYTES} bytes"
        )));
    }
    if signature_algorithm != SignatureAlgorithm::RsassaPkcs1v15 as i32
        && signature_algorithm != SignatureAlgorithm::RsassaPss as i32
    {
        return Err(SignerError::BadRequest(
            "signature_algorithm must be 1 (PKCS1v15) or 2 (PSS)".into(),
        ));
    }
    if hash_algorithm != HashAlgorithm::Sha1 as i32
        && hash_algorithm != HashAlgorithm::Sha256 as i32
    {
        return Err(SignerError::BadRequest(
            "hash_algorithm must be 0 (SHA1) or 1 (SHA256)".into(),
        ));
    }
    if signature_algorithm == SignatureAlgorithm::RsassaPss as i32
        && hash_algorithm == HashAlgorithm::Sha1 as i32
    {
        return Err(SignerError::BadRequest(
            "RSASSA_PSS with SHA1 is not supported".into(),
        ));
    }
    let msg = DeviceAuthMessage {
        challenge: Some(AuthChallenge {
            signature_algorithm: Some(signature_algorithm),
            sender_nonce: Some(nonce.to_vec()),
            hash_algorithm: Some(hash_algorithm),
        }),
        response: None,
        error: None,
    };
    Ok(msg.encode_to_vec())
}

/// Extract `(sender_nonce, signature_algorithm, hash_algorithm)` from a
/// serialized `DeviceAuthMessage` containing an `AuthChallenge`.
pub fn parse_challenge(challenge_payload: &[u8]) -> Result<(Vec<u8>, i32, i32), SignerError> {
    if challenge_payload.is_empty() || challenge_payload.len() > MAX_CHALLENGE_BYTES {
        return Err(SignerError::BadRequest(
            "challenge payload size is invalid".into(),
        ));
    }
    let msg = DeviceAuthMessage::decode(challenge_payload)
        .map_err(|_| SignerError::BadRequest("malformed DeviceAuthMessage protobuf".into()))?;
    let challenge = msg.challenge.ok_or_else(|| {
        SignerError::BadRequest("DeviceAuthMessage missing challenge field".into())
    })?;
    let nonce = challenge.sender_nonce.unwrap_or_default();
    if nonce.is_empty() || nonce.len() > MAX_NONCE_BYTES {
        return Err(SignerError::BadRequest(
            "AuthChallenge missing valid sender_nonce".into(),
        ));
    }
    // Defaults match proto2 cast_channel.proto: RSASSA_PKCS1v15 (1) and SHA1 (0).
    let sig_alg = challenge
        .signature_algorithm
        .unwrap_or(SignatureAlgorithm::RsassaPkcs1v15 as i32);
    let hash_alg = challenge
        .hash_algorithm
        .unwrap_or(HashAlgorithm::Sha1 as i32);
    if sig_alg == SignatureAlgorithm::RsassaPss as i32 && hash_alg == HashAlgorithm::Sha1 as i32 {
        return Err(SignerError::BadRequest(
            "RSASSA_PSS with SHA1 is not supported".into(),
        ));
    }
    Ok((nonce, sig_alg, hash_alg))
}

/// Replace or strip `AuthResponse.crl` (field 7) without altering signed fields.
pub fn replace_auth_response_crl(
    device_auth_payload: &[u8],
    crl: Option<&[u8]>,
) -> Result<Vec<u8>, SignerError> {
    let mut msg = DeviceAuthMessage::decode(device_auth_payload)
        .map_err(|_| SignerError::BadRequest("malformed DeviceAuthMessage protobuf".into()))?;
    let response = msg
        .response
        .as_mut()
        .ok_or_else(|| SignerError::BadRequest("DeviceAuthMessage missing AuthResponse".into()))?;
    response.crl = crl.map(<[u8]>::to_vec);
    Ok(msg.encode_to_vec())
}

/// Format a Unix timestamp (seconds since epoch) as UTC ISO-8601
/// (`YYYY-MM-DDTHH:MM:SS+00:00`).
#[must_use]
pub fn format_unix_iso8601_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if m <= 2 {
        y += 1;
    }

    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}+00:00")
}

/// Extract `(not_before, not_after)` ISO-8601 UTC strings from a parsed X.509 cert.
#[must_use]
pub fn cert_validity_iso(cert: &X509Certificate<'_>) -> (String, String) {
    let validity = cert.validity();
    (
        format_unix_iso8601_utc(validity.not_before.timestamp()),
        format_unix_iso8601_utc(validity.not_after.timestamp()),
    )
}

/// Parse a DER-encoded X.509 certificate, returning an error if trailing bytes exist.
pub fn parse_x509_der<'a>(der: &'a [u8], label: &str) -> Result<X509Certificate<'a>, SignerError> {
    let (rem, cert) =
        X509Certificate::from_der(der).map_err(|_: x509_parser::nom::Err<X509Error>| {
            SignerError::Donor(format!("invalid {label}"))
        })?;
    if !rem.is_empty() {
        return Err(SignerError::Donor(format!(
            "invalid {label}: unexpected trailing bytes"
        )));
    }
    Ok(cert)
}

/// Verify nonce binding, RSA signature over `nonce || tls_cert_der`,
/// certificate validity windows, intermediate CA constraints, and adjacent
/// certificate chain links in a donor `DeviceAuthMessage`.
///
/// Returns `Err` only for malformed protobufs, donor `AuthError`, missing
/// `AuthResponse`, or unparseable DER. Verification failures (nonce mismatch,
/// invalid signature, expired certs, non-CA intermediates, or broken chain links)
/// return `Ok(VerificationSummary)` with `sender_nonce_matched`,
/// `signature_verified`, and/or `chain_verified` set to `false`; callers must
/// check all three flags before trusting the response.
///
/// Note: `aws-lc-rs` enforces digest-length salt (`hLen`) for `RSASSA_PSS`
/// verification, and `vibecast-signer` bundles no Google Cast Root CA anchor;
/// callers should pin the donor via `--sync-key-path` and/or
/// `expected_tls_cert_sha256`.
pub fn verify_device_auth_response(
    device_auth_payload: &[u8],
    nonce: &[u8],
    tls_cert_der: &[u8],
) -> Result<VerificationSummary, SignerError> {
    verify_device_auth_response_for_challenge(device_auth_payload, nonce, tls_cert_der, None)
}

/// Like [`verify_device_auth_response`], additionally requiring the donor
/// response's `(signature_algorithm, hash_algorithm)` to match `expected_algs`
/// when provided. A mismatch against `expected_algs` returns
/// `Ok(VerificationSummary)` with `signature_verified` set to `false` (not
/// `Err`), so callers must inspect all three verification flags before
/// trusting the response.
pub fn verify_device_auth_response_for_challenge(
    device_auth_payload: &[u8],
    nonce: &[u8],
    tls_cert_der: &[u8],
    expected_algs: Option<(i32, i32)>,
) -> Result<VerificationSummary, SignerError> {
    let msg = DeviceAuthMessage::decode(device_auth_payload)
        .map_err(|_| SignerError::Donor("malformed DeviceAuthMessage from donor".into()))?;

    if let Some(err) = msg.error {
        return Err(SignerError::Donor(format!(
            "donor returned AuthError (error_type={})",
            err.error_type
        )));
    }
    let response = msg
        .response
        .ok_or_else(|| SignerError::Donor("donor response missing AuthResponse".into()))?;

    let tls_cert = parse_x509_der(tls_cert_der, "TLS peer certificate")?;
    let (tls_cert_not_before, tls_cert_not_after) = cert_validity_iso(&tls_cert);

    let client_cert_der = &response.client_auth_certificate;
    let client_cert = parse_x509_der(client_cert_der, "device X.509 certificate")?;

    let mut intermediates = Vec::with_capacity(response.intermediate_certificate.len());
    for inter_der in &response.intermediate_certificate {
        intermediates.push(parse_x509_der(inter_der, "intermediate X.509 certificate")?);
    }

    let returned_nonce = response.sender_nonce.as_deref().unwrap_or(&[]);
    let sender_nonce_matched = !returned_nonce.is_empty() && returned_nonce == nonce;

    let sig_alg = response
        .signature_algorithm
        .unwrap_or(SignatureAlgorithm::RsassaPkcs1v15 as i32);
    let hash_alg = response
        .hash_algorithm
        .unwrap_or(HashAlgorithm::Sha1 as i32);
    let algs_matched =
        expected_algs.is_none_or(|(req_sig, req_hash)| sig_alg == req_sig && hash_alg == req_hash);

    let mut signed_data = Vec::with_capacity(nonce.len() + tls_cert_der.len());
    signed_data.extend_from_slice(nonce);
    signed_data.extend_from_slice(tls_cert_der);

    let signature_verified = algs_matched
        && verify_rsa_signature(
            &response.signature,
            &client_cert,
            &signed_data,
            sig_alg,
            hash_alg,
        );

    let now = now_unix();
    let validity_ok = is_cert_valid_at(&tls_cert, now)
        && is_cert_valid_at(&client_cert, now)
        && intermediates.iter().all(|c| is_cert_valid_at(c, now));
    let intermediates_are_cas = intermediates.iter().all(is_valid_ca_cert);

    let mut chain: Vec<&X509Certificate<'_>> = Vec::with_capacity(1 + intermediates.len());
    chain.push(&client_cert);
    for inter in &intermediates {
        chain.push(inter);
    }
    let chain_verified = !intermediates.is_empty()
        && validity_ok
        && intermediates_are_cas
        && chain
            .windows(2)
            .all(|pair| verify_issued_by(pair[0], pair[1]));

    let crl = response.crl.as_deref().unwrap_or(&[]);

    Ok(VerificationSummary {
        tls_cert_sha256: sha256_hex(tls_cert_der),
        tls_cert_not_before,
        tls_cert_not_after,
        client_cert_sha256: sha256_hex(client_cert_der),
        client_cert_subject: client_cert.subject().to_string(),
        intermediate_count: intermediates.len(),
        sender_nonce_matched,
        signature_verified,
        chain_verified,
        crl_present: !crl.is_empty(),
        crl_bytes: crl.len(),
    })
}

fn is_cert_valid_at(cert: &X509Certificate<'_>, unix_secs: i64) -> bool {
    let validity = cert.validity();
    validity.not_before.timestamp() <= unix_secs && unix_secs <= validity.not_after.timestamp()
}

fn is_valid_ca_cert(cert: &X509Certificate<'_>) -> bool {
    let Ok(Some(bc)) = cert.basic_constraints() else {
        return false;
    };
    if !bc.value.ca {
        return false;
    }
    match cert.key_usage() {
        Ok(Some(ku)) => ku.value.key_cert_sign(),
        Ok(None) => true,
        Err(_) => false,
    }
}

fn verify_rsa_signature(
    sig: &[u8],
    cert: &X509Certificate<'_>,
    signed_data: &[u8],
    signature_algorithm: i32,
    hash_algorithm: i32,
) -> bool {
    if sig.is_empty() {
        return false;
    }
    // `aws-lc-rs` RSA verification takes the inner RSAPublicKey PKCS#1 bitstring,
    // NOT the outer SubjectPublicKeyInfo wrapper.
    let key_bytes = cert.public_key().subject_public_key.data.as_ref();
    match (signature_algorithm, hash_algorithm) {
        (1, 1) => {
            verify_with_alg(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                key_bytes,
                signed_data,
                sig,
            ) || verify_with_alg(
                &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                key_bytes,
                signed_data,
                sig,
            )
        }
        (1, 0) => {
            verify_with_alg(
                &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                key_bytes,
                signed_data,
                sig,
            ) || verify_with_alg(
                &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                key_bytes,
                signed_data,
                sig,
            )
        }
        (2, 1) => verify_with_alg(
            &signature::RSA_PSS_2048_8192_SHA256,
            key_bytes,
            signed_data,
            sig,
        ),
        _ => false,
    }
}

fn verify_issued_by(child: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    if child.issuer() != issuer.subject() {
        return false;
    }
    let tbs = child.tbs_certificate.as_ref();
    let sig = child.signature_value.data.as_ref();
    let issuer_key = issuer.public_key().subject_public_key.data.as_ref();
    let oid_iter = child.signature_algorithm.algorithm.iter();
    let oid_arcs: Vec<u64> = match oid_iter {
        Some(iter) => iter.collect(),
        None => return false,
    };

    match oid_arcs.as_slice() {
        OID_RSA_SHA1 => {
            verify_with_alg(
                &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                issuer_key,
                tbs,
                sig,
            ) || verify_with_alg(
                &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                issuer_key,
                tbs,
                sig,
            )
        }
        OID_RSA_SHA256 => {
            verify_with_alg(&signature::RSA_PKCS1_2048_8192_SHA256, issuer_key, tbs, sig)
                || verify_with_alg(
                    &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                    issuer_key,
                    tbs,
                    sig,
                )
        }
        OID_RSA_SHA384 => {
            verify_with_alg(&signature::RSA_PKCS1_2048_8192_SHA384, issuer_key, tbs, sig)
        }
        OID_RSA_SHA512 => {
            verify_with_alg(&signature::RSA_PKCS1_2048_8192_SHA512, issuer_key, tbs, sig)
        }
        OID_ECDSA_SHA256 => {
            verify_with_alg(&signature::ECDSA_P256_SHA256_ASN1, issuer_key, tbs, sig)
        }
        OID_ECDSA_SHA384 => {
            verify_with_alg(&signature::ECDSA_P384_SHA384_ASN1, issuer_key, tbs, sig)
        }
        _ => false,
    }
}

fn verify_with_alg(
    alg: &'static dyn signature::VerificationAlgorithm,
    public_key_bytes: &[u8],
    message: &[u8],
    sig: &[u8],
) -> bool {
    signature::UnparsedPublicKey::new(alg, public_key_bytes)
        .verify(message, sig)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_unix_iso8601_matches_known_dates() {
        assert_eq!(format_unix_iso8601_utc(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(
            format_unix_iso8601_utc(1_700_000_000),
            "2023-11-14T22:13:20+00:00"
        );
        // Leap day 2024-02-29T12:34:56Z
        assert_eq!(
            format_unix_iso8601_utc(1_709_210_096),
            "2024-02-29T12:34:56+00:00"
        );
    }

    #[test]
    fn challenge_round_trip_and_bounds() {
        let encoded = build_device_auth_challenge(b"0123456789abcdef", 1, 1).unwrap();
        let (nonce, sig_alg, hash_alg) = parse_challenge(&encoded).unwrap();
        assert_eq!(nonce, b"0123456789abcdef");
        assert_eq!(sig_alg, 1);
        assert_eq!(hash_alg, 1);

        assert!(build_device_auth_challenge(b"", 1, 1).is_err());
        assert!(build_device_auth_challenge(b"ok", 99, 1).is_err());
        assert!(build_device_auth_challenge(b"ok", 1, 99).is_err());
        assert!(build_device_auth_challenge(b"ok", 2, 0).is_err());
        let pss_sha1 = DeviceAuthMessage {
            challenge: Some(AuthChallenge {
                signature_algorithm: Some(2),
                sender_nonce: Some(b"ok".to_vec()),
                hash_algorithm: Some(0),
            }),
            response: None,
            error: None,
        }
        .encode_to_vec();
        assert!(parse_challenge(&pss_sha1).is_err());
        assert!(parse_challenge(b"").is_err());
    }

    #[test]
    fn crl_replace_and_strip_preserve_other_fields() {
        let msg = DeviceAuthMessage {
            challenge: None,
            response: Some(vibecast_proto::AuthResponse {
                signature: b"sig".to_vec(),
                client_auth_certificate: b"cert".to_vec(),
                intermediate_certificate: vec![b"ica".to_vec()],
                signature_algorithm: Some(1),
                sender_nonce: Some(b"nonce".to_vec()),
                hash_algorithm: Some(1),
                crl: Some(b"old-crl".to_vec()),
            }),
            error: None,
        }
        .encode_to_vec();

        let replaced = replace_auth_response_crl(&msg, Some(b"new-crl")).unwrap();
        let decoded = DeviceAuthMessage::decode(replaced.as_slice()).unwrap();
        let resp = decoded.response.unwrap();
        assert_eq!(resp.crl.as_deref(), Some(&b"new-crl"[..]));
        assert_eq!(resp.signature, b"sig");
        assert_eq!(resp.sender_nonce.as_deref(), Some(&b"nonce"[..]));

        let stripped = replace_auth_response_crl(&msg, None).unwrap();
        let decoded = DeviceAuthMessage::decode(stripped.as_slice()).unwrap();
        assert!(decoded.response.unwrap().crl.is_none());
    }
}

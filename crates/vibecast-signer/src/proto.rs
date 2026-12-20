//! Cast V2 `DeviceAuthMessage` encoding, parsing, CRL rewriting, and X.509/RSA
//! verification helpers backed by `vibecast-proto`, `x509-parser`, and
//! `aws-lc-rs`.

use aws_lc_rs::signature;
use prost::Message;
use serde::Serialize;
use vibecast_proto::{AuthChallenge, DeviceAuthMessage, HashAlgorithm, SignatureAlgorithm};
use vibecast_security::{now_unix, sha256_hex};
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::asn1_rs::{Any, Class, Tag};
use x509_parser::prelude::{FromDer, X509Error};
use x509_parser::x509::AlgorithmIdentifier;

use crate::error::SignerError;

/// Cast V2 device-authentication namespace.
pub use vibecast_proto::DEVICE_AUTH_NAMESPACE;

/// Maximum serialized `DeviceAuthMessage` challenge size accepted.
pub const MAX_CHALLENGE_BYTES: usize = 4096;

/// Maximum `sender_nonce` byte length accepted.
pub const MAX_NONCE_BYTES: usize = 1024;

/// Generate a 16-byte cryptographically random nonce for Cast `AuthChallenge`.
pub(crate) fn random_nonce_16() -> Result<[u8; 16], SignerError> {
    let mut nonce = [0u8; 16];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| SignerError::Donor("CSPRNG failure generating nonce".into()))?;
    Ok(nonce)
}

// Standard X.509 signature, hash, and MGF1 algorithm OIDs as DER content bytes
// (RFC 3279 / RFC 4055 / RFC 5758), compared directly without heap allocation.
// 1.2.840.113549.1.1.5 (sha1WithRSAEncryption)
const OID_RSA_SHA1_DER: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
// 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
const OID_RSA_SHA256_DER: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
// 1.2.840.113549.1.1.12 (sha384WithRSAEncryption)
const OID_RSA_SHA384_DER: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
// 1.2.840.113549.1.1.13 (sha512WithRSAEncryption)
const OID_RSA_SHA512_DER: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
// 1.2.840.113549.1.1.10 (id-RSASSA-PSS)
const OID_RSA_PSS_DER: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
// 1.2.840.113549.1.1.8 (id-mgf1)
const OID_MGF1_DER: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
// 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
const OID_ECDSA_SHA256_DER: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
// 1.2.840.10045.4.3.3 (ecdsa-with-SHA384)
const OID_ECDSA_SHA384_DER: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
// 1.3.14.3.2.26 (id-sha1)
const OID_SHA1_DER: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
// 2.16.840.1.101.3.4.2.1 (id-sha256)
const OID_SHA256_DER: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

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

fn validate_challenge_algorithms(
    signature_algorithm: i32,
    hash_algorithm: i32,
) -> Result<(), SignerError> {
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
    Ok(())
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
    validate_challenge_algorithms(signature_algorithm, hash_algorithm)?;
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
    let msg = DeviceAuthMessage::decode(challenge_payload).map_err(|_| malformed_proto_err())?;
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
    validate_challenge_algorithms(sig_alg, hash_alg)?;
    Ok((nonce, sig_alg, hash_alg))
}

#[derive(Debug, Clone, Copy)]
struct ProtoFieldSpan {
    number: u32,
    wire_type: u8,
    start: usize,
    end: usize,
    payload: Option<(usize, usize)>,
}

const FIELD_DEVICE_AUTH_RESPONSE: u32 = 2;
const FIELD_AUTH_RESPONSE_CRL: u32 = 7;
const WIRE_TYPE_LENGTH_DELIMITED: u8 = 2;

const fn proto_field_tag(field_number: u32, wire_type: u8) -> u8 {
    ((field_number as u8) << 3) | wire_type
}

fn malformed_proto_err() -> SignerError {
    SignerError::BadRequest("malformed DeviceAuthMessage protobuf".into())
}

fn malformed_donor_proto_err() -> SignerError {
    SignerError::Donor("malformed DeviceAuthMessage protobuf".into())
}

fn decode_varint(input: &[u8], pos: &mut usize) -> Result<u64, SignerError> {
    let mut result: u64 = 0;
    for i in 0..10 {
        let byte = *input.get(*pos).ok_or_else(malformed_donor_proto_err)?;
        *pos += 1;
        // The 10th byte may only carry bit 0 (value 0 or 1).
        if i == 9 && byte > 1 {
            return Err(malformed_donor_proto_err());
        }
        result |= u64::from(byte & 0x7f) << (i * 7);
        if byte & 0x80 == 0 {
            return Ok(result);
        }
    }
    Err(malformed_donor_proto_err())
}

fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn read_proto_field(input: &[u8], pos: &mut usize) -> Result<ProtoFieldSpan, SignerError> {
    let start = *pos;
    let tag = decode_varint(input, pos)?;
    let number_u64 = tag >> 3;
    if number_u64 == 0 || number_u64 > u64::from((1u32 << 29) - 1) {
        return Err(malformed_donor_proto_err());
    }
    let number = number_u64 as u32;
    let wire_type = (tag & 0x07) as u8;
    let payload = match wire_type {
        // Varint
        0 => {
            let _ = decode_varint(input, pos)?;
            None
        }
        // 64-bit fixed
        1 => {
            let end = pos.checked_add(8).ok_or_else(malformed_donor_proto_err)?;
            if end > input.len() {
                return Err(malformed_donor_proto_err());
            }
            *pos = end;
            None
        }
        // Length-delimited
        WIRE_TYPE_LENGTH_DELIMITED => {
            let len_u64 = decode_varint(input, pos)?;
            let len = usize::try_from(len_u64).map_err(|_| malformed_donor_proto_err())?;
            let payload_start = *pos;
            let payload_end = payload_start
                .checked_add(len)
                .ok_or_else(malformed_donor_proto_err)?;
            if payload_end > input.len() {
                return Err(malformed_donor_proto_err());
            }
            *pos = payload_end;
            Some((payload_start, payload_end))
        }
        // 32-bit fixed
        5 => {
            let end = pos.checked_add(4).ok_or_else(malformed_donor_proto_err)?;
            if end > input.len() {
                return Err(malformed_donor_proto_err());
            }
            *pos = end;
            None
        }
        // Reject deprecated groups (3, 4) and invalid wire types (6, 7).
        _ => return Err(malformed_donor_proto_err()),
    };
    Ok(ProtoFieldSpan {
        number,
        wire_type,
        start,
        end: *pos,
        payload,
    })
}

fn rewrite_auth_response_crl(
    inner: &[u8],
    crl: Option<&[u8]>,
    out: &mut Vec<u8>,
) -> Result<(), SignerError> {
    out.clear();
    let mut pos = 0;
    while pos < inner.len() {
        let field = read_proto_field(inner, &mut pos)?;
        if field.number == FIELD_AUTH_RESPONSE_CRL {
            if field.wire_type != WIRE_TYPE_LENGTH_DELIMITED {
                return Err(malformed_donor_proto_err());
            }
            continue;
        }
        out.extend_from_slice(&inner[field.start..field.end]);
    }
    if let Some(new_crl) = crl {
        out.push(proto_field_tag(
            FIELD_AUTH_RESPONSE_CRL,
            WIRE_TYPE_LENGTH_DELIMITED,
        ));
        encode_varint(new_crl.len() as u64, out);
        out.extend_from_slice(new_crl);
    }
    Ok(())
}

/// Replace or strip `AuthResponse.crl` (field 7) via raw protobuf wire-format
/// splicing, preserving all other fields (including unknown fields) verbatim.
///
/// Returns `SignerError::Donor` on malformed donor wire data or missing `AuthResponse`.
pub fn replace_auth_response_crl(
    device_auth_payload: &[u8],
    crl: Option<&[u8]>,
) -> Result<Vec<u8>, SignerError> {
    let mut fields = Vec::new();
    let mut pos = 0;
    let mut last_response_idx: Option<usize> = None;
    while pos < device_auth_payload.len() {
        let field = read_proto_field(device_auth_payload, &mut pos)?;
        if field.number == FIELD_DEVICE_AUTH_RESPONSE {
            if field.wire_type != WIRE_TYPE_LENGTH_DELIMITED {
                return Err(malformed_donor_proto_err());
            }
            last_response_idx = Some(fields.len());
        }
        fields.push(field);
    }
    let last_response_idx = last_response_idx
        .ok_or_else(|| SignerError::Donor("DeviceAuthMessage missing AuthResponse".into()))?;

    let extra = crl.map_or(0, |c| c.len().saturating_add(16));
    let mut out = Vec::with_capacity(device_auth_payload.len().saturating_add(extra));
    let mut scratch = Vec::new();
    for (idx, field) in fields.into_iter().enumerate() {
        if field.number == FIELD_DEVICE_AUTH_RESPONSE {
            let (payload_start, payload_end) =
                field.payload.ok_or_else(malformed_donor_proto_err)?;
            let append_crl = if idx == last_response_idx { crl } else { None };
            rewrite_auth_response_crl(
                &device_auth_payload[payload_start..payload_end],
                append_crl,
                &mut scratch,
            )?;
            out.push(proto_field_tag(
                FIELD_DEVICE_AUTH_RESPONSE,
                WIRE_TYPE_LENGTH_DELIMITED,
            ));
            encode_varint(scratch.len() as u64, &mut out);
            out.extend_from_slice(&scratch);
        } else {
            out.extend_from_slice(&device_auth_payload[field.start..field.end]);
        }
    }
    Ok(out)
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
    verify_device_auth_response_with_spki(
        device_auth_payload,
        nonce,
        tls_cert_der,
        None,
        expected_algs,
    )
    .map(|(summary, _)| summary)
}

/// Like [`verify_device_auth_response_for_challenge`], additionally reusing an
/// already-computed `tls_cert_sha256` and returning `(summary, tls_cert_spki_sha256)`
/// so callers avoid re-parsing `tls_cert_der`.
pub(crate) fn verify_device_auth_response_with_spki(
    device_auth_payload: &[u8],
    nonce: &[u8],
    tls_cert_der: &[u8],
    precomputed_tls_sha256: Option<&str>,
    expected_algs: Option<(i32, i32)>,
) -> Result<(VerificationSummary, String), SignerError> {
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
    let tls_cert_spki_sha256 = sha256_hex(tls_cert.public_key().raw);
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
    let mut non_self_issued_cas_below = 0usize;
    let mut intermediates_are_cas = true;
    for cert in &intermediates {
        if !is_valid_ca_cert(cert, non_self_issued_cas_below) {
            intermediates_are_cas = false;
            break;
        }
        if cert.subject() != cert.issuer() {
            non_self_issued_cas_below += 1;
        }
    }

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

    let tls_cert_sha256 = match precomputed_tls_sha256 {
        Some(existing) => existing.to_string(),
        None => sha256_hex(tls_cert_der),
    };
    Ok((
        VerificationSummary {
            tls_cert_sha256,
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
        },
        tls_cert_spki_sha256,
    ))
}

fn is_cert_valid_at(cert: &X509Certificate<'_>, unix_secs: i64) -> bool {
    let validity = cert.validity();
    validity.not_before.timestamp() <= unix_secs && unix_secs <= validity.not_after.timestamp()
}

fn is_valid_ca_cert(cert: &X509Certificate<'_>, non_self_issued_cas_below: usize) -> bool {
    let Ok(Some(bc)) = cert.basic_constraints() else {
        return false;
    };
    if !bc.value.ca {
        return false;
    }
    if let Some(max_path_len) = bc.value.path_len_constraint {
        if usize::try_from(max_path_len).is_ok_and(|max| non_self_issued_cas_below > max) {
            return false;
        }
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
            verify_rsa_pkcs1_with_fallback(key_bytes, signed_data, sig, HashAlgorithm::Sha256)
        }
        (1, 0) => verify_rsa_pkcs1_with_fallback(key_bytes, signed_data, sig, HashAlgorithm::Sha1),
        (2, 1) => verify_with_alg(
            &signature::RSA_PSS_2048_8192_SHA256,
            key_bytes,
            signed_data,
            sig,
        ),
        _ => false,
    }
}

fn verify_rsa_pkcs1_with_fallback(
    public_key_bytes: &[u8],
    message: &[u8],
    sig: &[u8],
    hash_alg: HashAlgorithm,
) -> bool {
    let (primary, legacy): (
        &'static dyn signature::VerificationAlgorithm,
        &'static dyn signature::VerificationAlgorithm,
    ) = match hash_alg {
        HashAlgorithm::Sha1 => (
            &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        ),
        HashAlgorithm::Sha256 => (
            &signature::RSA_PKCS1_2048_8192_SHA256,
            &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        ),
    };
    verify_with_alg(primary, public_key_bytes, message, sig)
        || verify_with_alg(legacy, public_key_bytes, message, sig)
}

fn algorithm_identifiers_match(
    outer: &AlgorithmIdentifier<'_>,
    inner: &AlgorithmIdentifier<'_>,
) -> bool {
    if outer.algorithm.as_bytes() != inner.algorithm.as_bytes() {
        return false;
    }
    match (&outer.parameters, &inner.parameters) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.header.class() == b.header.class()
                && a.header.tag() == b.header.tag()
                && a.header.is_constructed() == b.header.is_constructed()
                && a.header.length() == b.header.length()
                && a.header.raw_tag() == b.header.raw_tag()
                && a.data == b.data
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PssHash {
    Sha1,
    Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RsassaPssParams {
    hash: PssHash,
    salt_length: u32,
}

/// Read one DER TLV element `(tag_byte, content, rest)` with strict DER length rules.
pub(crate) fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, after_tag) = input.split_first()?;
    let (&len_byte, after_len_byte) = after_tag.split_first()?;
    let (len, content_start) = if len_byte < 0x80 {
        (usize::from(len_byte), after_len_byte)
    } else if len_byte == 0x80 || len_byte == 0xff {
        // Indefinite length (0x80) and reserved (0xff) are invalid in DER.
        return None;
    } else {
        let count = usize::from(len_byte & 0x7f);
        let (len_bytes, rest) = after_len_byte.split_at_checked(count)?;
        // DER requires minimal length encoding: no leading zero byte and value >= 0x80.
        if *len_bytes.first()? == 0 {
            return None;
        }
        let mut val: usize = 0;
        for &b in len_bytes {
            val = val.checked_mul(256)?.checked_add(usize::from(b))?;
        }
        if val < 0x80 {
            return None;
        }
        (val, rest)
    };
    let (content, rest) = content_start.split_at_checked(len)?;
    Some((tag, content, rest))
}

fn read_der_exact_tlv(input: &[u8], expected_tag: u8) -> Option<&[u8]> {
    let (tag, content, rest) = read_der_tlv(input)?;
    if tag != expected_tag || !rest.is_empty() {
        return None;
    }
    Some(content)
}

fn parse_der_non_negative_u32(input: &[u8]) -> Option<u32> {
    let content = read_der_exact_tlv(input, 0x02)?;
    let (&first, rest) = content.split_first()?;
    // Reject negative INTEGER (sign bit set).
    if first & 0x80 != 0 {
        return None;
    }
    let digits = if first == 0 {
        match rest.first() {
            Some(&next) if next & 0x80 != 0 => rest,
            None => content,
            _ => return None,
        }
    } else {
        content
    };
    let mut val: u32 = 0;
    for &b in digits {
        val = val.checked_mul(256)?.checked_add(u32::from(b))?;
    }
    Some(val)
}

fn parse_der_algorithm_id(input: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let seq = read_der_exact_tlv(input, 0x30)?;
    let (oid_tag, oid_bytes, rem) = read_der_tlv(seq)?;
    if oid_tag != 0x06 || oid_bytes.is_empty() {
        return None;
    }
    if rem.is_empty() {
        return Some((oid_bytes, None));
    }
    let (_param_tag, _param_content, after_param) = read_der_tlv(rem)?;
    if !after_param.is_empty() {
        return None;
    }
    Some((oid_bytes, Some(rem)))
}

fn parse_pss_hash_alg(alg_id_der: &[u8]) -> Option<PssHash> {
    let (oid, params) = parse_der_algorithm_id(alg_id_der)?;
    if let Some(p) = params {
        if p != [0x05, 0x00] {
            return None;
        }
    }
    match oid {
        OID_SHA1_DER => Some(PssHash::Sha1),
        OID_SHA256_DER => Some(PssHash::Sha256),
        _ => None,
    }
}

/// Parse DER-encoded `RSASSA-PSS-params` SEQUENCE content bytes (RFC 4055 §3.1).
///
/// Accepts SHA-1 and SHA-256 (rejecting SHA-224/384/512 and other digests) and
/// permits explicitly encoded `DEFAULT` fields.
fn parse_rsassa_pss_params_bytes(mut rest: &[u8]) -> Option<RsassaPssParams> {
    let mut hash_alg: Option<PssHash> = None;
    let mut mgf1_hash: Option<PssHash> = None;
    let mut salt_length: Option<u32> = None;
    let mut trailer_field: Option<u32> = None;
    let mut last_idx: Option<u8> = None;

    while !rest.is_empty() {
        let (tag, content, after) = read_der_tlv(rest)?;
        let field_idx = match tag {
            0xa0 => 0,
            0xa1 => 1,
            0xa2 => 2,
            0xa3 => 3,
            _ => return None,
        };
        if last_idx.is_some_and(|prev| field_idx <= prev) {
            return None;
        }
        last_idx = Some(field_idx);

        match field_idx {
            0 => hash_alg = Some(parse_pss_hash_alg(content)?),
            1 => {
                let (mgf_oid, mgf_params) = parse_der_algorithm_id(content)?;
                if mgf_oid != OID_MGF1_DER {
                    return None;
                }
                mgf1_hash = Some(parse_pss_hash_alg(mgf_params?)?);
            }
            2 => salt_length = Some(parse_der_non_negative_u32(content)?),
            3 => trailer_field = Some(parse_der_non_negative_u32(content)?),
            _ => return None,
        }
        rest = after;
    }

    let hash = hash_alg.unwrap_or(PssHash::Sha1);
    let mgf_hash = mgf1_hash.unwrap_or(PssHash::Sha1);
    let salt_len = salt_length.unwrap_or(20);
    let trailer = trailer_field.unwrap_or(1);

    if trailer != 1 || mgf_hash != hash {
        return None;
    }

    Some(RsassaPssParams {
        hash,
        salt_length: salt_len,
    })
}

fn verify_rsassa_pss_cert_signature(
    params: Option<&Any<'_>>,
    issuer_key: &[u8],
    tbs: &[u8],
    sig: &[u8],
) -> bool {
    let Some(any) = params else {
        return false;
    };
    if any.header.class() != Class::Universal
        || any.header.tag() != Tag::Sequence
        || !any.header.is_constructed()
    {
        return false;
    }
    let Some(pss) = parse_rsassa_pss_params_bytes(any.data) else {
        return false;
    };
    match pss.hash {
        // `aws-lc-rs` hardcodes RSA_PSS_SALTLEN_DIGEST (32 bytes for SHA-256).
        PssHash::Sha256 if pss.salt_length == 32 => {
            verify_with_alg(&signature::RSA_PSS_2048_8192_SHA256, issuer_key, tbs, sig)
        }
        // `aws-lc-rs` has no RSA-PSS-SHA1 verifier and does not support custom salt lengths.
        _ => false,
    }
}

fn verify_issued_by(child: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    if child.issuer() != issuer.subject() {
        return false;
    }
    if !algorithm_identifiers_match(&child.signature_algorithm, &child.tbs_certificate.signature) {
        return false;
    }
    let tbs = child.tbs_certificate.as_ref();
    let sig = child.signature_value.data.as_ref();
    let issuer_key = issuer.public_key().subject_public_key.data.as_ref();

    match child.signature_algorithm.algorithm.as_bytes() {
        OID_RSA_SHA1_DER => {
            verify_rsa_pkcs1_with_fallback(issuer_key, tbs, sig, HashAlgorithm::Sha1)
        }
        OID_RSA_SHA256_DER => {
            verify_rsa_pkcs1_with_fallback(issuer_key, tbs, sig, HashAlgorithm::Sha256)
        }
        OID_RSA_SHA384_DER => {
            verify_with_alg(&signature::RSA_PKCS1_2048_8192_SHA384, issuer_key, tbs, sig)
        }
        OID_RSA_SHA512_DER => {
            verify_with_alg(&signature::RSA_PKCS1_2048_8192_SHA512, issuer_key, tbs, sig)
        }
        OID_RSA_PSS_DER => verify_rsassa_pss_cert_signature(
            child.signature_algorithm.parameters.as_ref(),
            issuer_key,
            tbs,
            sig,
        ),
        OID_ECDSA_SHA256_DER => {
            verify_with_alg(&signature::ECDSA_P256_SHA256_ASN1, issuer_key, tbs, sig)
        }
        OID_ECDSA_SHA384_DER => {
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
    fn parse_challenge_rejects_unknown_algs_with_shared_errors() {
        let make_raw = |sig_alg: Option<i32>, hash_alg: Option<i32>| {
            DeviceAuthMessage {
                challenge: Some(AuthChallenge {
                    signature_algorithm: sig_alg,
                    sender_nonce: Some(b"nonce-123".to_vec()),
                    hash_algorithm: hash_alg,
                }),
                response: None,
                error: None,
            }
            .encode_to_vec()
        };

        // Unknown signature_algorithm (including UNSPECIFIED=0).
        for bad_sig in [0, 3, 99, -1] {
            let build_err = build_device_auth_challenge(b"nonce-123", bad_sig, 1).unwrap_err();
            let parse_err = parse_challenge(&make_raw(Some(bad_sig), Some(1))).unwrap_err();
            assert_eq!(build_err.to_string(), parse_err.to_string());
        }

        // Unknown hash_algorithm.
        for bad_hash in [2, 99, -1] {
            let build_err = build_device_auth_challenge(b"nonce-123", 1, bad_hash).unwrap_err();
            let parse_err = parse_challenge(&make_raw(Some(1), Some(bad_hash))).unwrap_err();
            assert_eq!(build_err.to_string(), parse_err.to_string());
        }

        // Shared (RSASSA_PSS=2, SHA1=0) error message.
        let build_err = build_device_auth_challenge(b"nonce-123", 2, 0).unwrap_err();
        let parse_err = parse_challenge(&make_raw(Some(2), Some(0))).unwrap_err();
        assert_eq!(build_err.to_string(), parse_err.to_string());

        // Missing/empty sender_nonce is rejected.
        let empty_nonce = DeviceAuthMessage {
            challenge: Some(AuthChallenge {
                signature_algorithm: Some(1),
                sender_nonce: Some(Vec::new()),
                hash_algorithm: Some(1),
            }),
            response: None,
            error: None,
        }
        .encode_to_vec();
        assert!(parse_challenge(&empty_nonce).is_err());

        // Omitted optional algs default to (PKCS1v15=1, SHA1=0).
        let (nonce, sig_alg, hash_alg) = parse_challenge(&make_raw(None, None)).unwrap();
        assert_eq!(nonce, b"nonce-123");
        assert_eq!((sig_alg, hash_alg), (1, 0));
    }

    #[test]
    fn crl_splice_preserves_unknown_fields_and_handles_edge_cases() {
        let mut resp_inner = Vec::new();
        // Known fields: 1 (signature), 2 (cert), 7 (first old crl).
        resp_inner.extend_from_slice(&[0x0a, 0x03, b's', b'i', b'g']);
        resp_inner.extend_from_slice(&[0x12, 0x04, b'c', b'e', b'r', b't']);
        // Unknown fields in AuthResponse:
        // field 10 varint (wire type 0): (10 << 3) | 0 = 0x50
        let unk_r_varint = [0x50, 0xac, 0x02];
        // field 11 fixed64 (wire type 1): (11 << 3) | 1 = 0x59
        let unk_r_fixed64 = [0x59, 1, 2, 3, 4, 5, 6, 7, 8];
        // field 12 length-delimited (wire type 2): (12 << 3) | 2 = 0x62
        let unk_r_bytes = [0x62, 0x03, 0xaa, 0xbb, 0xcc];
        // field 13 fixed32 (wire type 5): (13 << 3) | 5 = 0x6d
        let unk_r_fixed32 = [0x6d, 0xde, 0xad, 0xbe, 0xef];
        resp_inner.extend_from_slice(&unk_r_varint);
        resp_inner.extend_from_slice(&[0x3a, 0x04, b'o', b'l', b'd', b'1']);
        resp_inner.extend_from_slice(&unk_r_fixed64);
        resp_inner.extend_from_slice(&unk_r_bytes);
        resp_inner.extend_from_slice(&[0x3a, 0x04, b'o', b'l', b'd', b'2']);
        resp_inner.extend_from_slice(&unk_r_fixed32);

        // Unknown fields in DeviceAuthMessage:
        // field 20 varint (0): (20 << 3) | 0 = 0xa0, 0x01
        let unk_m_varint = [0xa0, 0x01, 0x7f];
        // field 21 fixed64 (1): (21 << 3) | 1 = 0xa9, 0x01
        let unk_m_fixed64 = [0xa9, 0x01, 8, 7, 6, 5, 4, 3, 2, 1];
        // field 22 length-delimited (2): (22 << 3) | 2 = 0xb2, 0x01
        let unk_m_bytes = [0xb2, 0x01, 0x02, 0x42, 0x43];
        // field 23 fixed32 (5): (23 << 3) | 5 = 0xbd, 0x01
        let unk_m_fixed32 = [0xbd, 0x01, 0xca, 0xfe, 0xba, 0xbe];

        let mut msg = Vec::new();
        msg.extend_from_slice(&unk_m_varint);
        msg.extend_from_slice(&unk_m_fixed64);
        msg.push(0x12);
        encode_varint(resp_inner.len() as u64, &mut msg);
        msg.extend_from_slice(&resp_inner);
        msg.extend_from_slice(&unk_m_bytes);
        msg.extend_from_slice(&unk_m_fixed32);

        let contains_slice =
            |haystack: &[u8], needle: &[u8]| haystack.windows(needle.len()).any(|w| w == needle);

        // Replace with Some(new_crl).
        let replaced = replace_auth_response_crl(&msg, Some(b"new-crl")).unwrap();
        for unk in [
            &unk_m_varint[..],
            &unk_m_fixed64[..],
            &unk_m_bytes[..],
            &unk_m_fixed32[..],
        ] {
            assert!(contains_slice(&replaced, unk));
        }
        for unk in [
            &unk_r_varint[..],
            &unk_r_fixed64[..],
            &unk_r_bytes[..],
            &unk_r_fixed32[..],
        ] {
            assert!(contains_slice(&replaced, unk));
        }
        assert!(!contains_slice(&replaced, b"old1"));
        assert!(!contains_slice(&replaced, b"old2"));
        let decoded = DeviceAuthMessage::decode(replaced.as_slice()).unwrap();
        assert_eq!(
            decoded.response.unwrap().crl.as_deref(),
            Some(&b"new-crl"[..])
        );

        // Replace with Some(&[]) encodes field 7 with length 0.
        let empty = replace_auth_response_crl(&msg, Some(&[])).unwrap();
        let decoded_empty = DeviceAuthMessage::decode(empty.as_slice()).unwrap();
        assert_eq!(
            decoded_empty.response.unwrap().crl.as_deref(),
            Some(&[][..])
        );

        // Strip with None omits field 7 completely while keeping unknown fields.
        let stripped = replace_auth_response_crl(&msg, None).unwrap();
        for unk in [
            &unk_m_varint[..],
            &unk_m_fixed64[..],
            &unk_m_bytes[..],
            &unk_m_fixed32[..],
        ] {
            assert!(contains_slice(&stripped, unk));
        }
        for unk in [
            &unk_r_varint[..],
            &unk_r_fixed64[..],
            &unk_r_bytes[..],
            &unk_r_fixed32[..],
        ] {
            assert!(contains_slice(&stripped, unk));
        }
        let decoded_stripped = DeviceAuthMessage::decode(stripped.as_slice()).unwrap();
        assert!(decoded_stripped.response.unwrap().crl.is_none());

        // Multiple field 2 (response) occurrences: strips CRL from both, appends only to last.
        let mut multi = Vec::new();
        multi.extend_from_slice(&[0x12, 0x06, 0x3a, 0x04, b'o', b'l', b'd', b'1']);
        multi.extend_from_slice(&[0x12, 0x06, 0x0a, 0x01, b's', 0x12, 0x01, b'c']);
        let multi_replaced = replace_auth_response_crl(&multi, Some(b"last")).unwrap();
        let mut pos = 0;
        let mut crls = Vec::new();
        while pos < multi_replaced.len() {
            let f = read_proto_field(&multi_replaced, &mut pos).unwrap();
            assert_eq!(f.number, 2);
            let (ps, pe) = f.payload.unwrap();
            let inner = &multi_replaced[ps..pe];
            let mut ipos = 0;
            let mut found = None;
            while ipos < inner.len() {
                let inf = read_proto_field(inner, &mut ipos).unwrap();
                if inf.number == 7 {
                    let (cs, ce) = inf.payload.unwrap();
                    found = Some(inner[cs..ce].to_vec());
                }
            }
            crls.push(found);
        }
        assert_eq!(crls, vec![None, Some(b"last".to_vec())]);
    }

    #[test]
    fn crl_splice_rejects_malformed_wire_data() {
        let cases: &[&[u8]] = &[
            // Missing AuthResponse.
            &[],
            &[0x50, 0x01],
            // Truncated varint tag / value.
            &[0x80],
            &[0x50, 0x80],
            // Truncated fixed64 / fixed32.
            &[0x59, 1, 2, 3],
            &[0x6d, 1, 2],
            // Truncated length-delimited payload.
            &[0x12, 0x05, 0x0a, 0x01],
            // Deprecated group wire types (3, 4) and invalid wire types (6, 7).
            &[0x13],
            &[0x14],
            &[0x16],
            &[0x17],
            // Field number 0.
            &[0x00, 0x00],
            // Wrong wire type for field 2 (response).
            &[0x10, 0x01],
            // Wrong wire type for field 7 (crl) inside response.
            &[0x12, 0x02, 0x38, 0x01],
            // Overlong varint (>10 bytes).
            &[
                0x50, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
            ],
            // 10th varint byte > 1 (u64 overflow).
            &[
                0x50, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02,
            ],
            // Length overflow (u64::MAX).
            &[
                0x12, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
            ],
        ];
        for case in cases {
            assert!(
                matches!(
                    replace_auth_response_crl(case, Some(b"crl")),
                    Err(SignerError::Donor(_))
                ),
                "expected SignerError::Donor for malformed input: {case:02x?}"
            );
        }
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 5);
        out.push(tag);
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn rsassa_pss_params_parser_validation() {
        let alg_id = |oid: &[u8], param: Option<&[u8]>| {
            let mut body = der_tlv(0x06, oid);
            if let Some(p) = param {
                body.extend_from_slice(p);
            }
            der_tlv(0x30, &body)
        };
        let sha1_alg = alg_id(OID_SHA1_DER, Some(&[0x05, 0x00]));
        let sha256_alg = alg_id(OID_SHA256_DER, Some(&[0x05, 0x00]));
        let sha384_alg = alg_id(
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            Some(&[0x05, 0x00]),
        );
        let mgf1_sha1 = alg_id(OID_MGF1_DER, Some(&sha1_alg));
        let mgf1_sha256 = alg_id(OID_MGF1_DER, Some(&sha256_alg));

        // Empty SEQUENCE -> defaults (SHA-1, MGF1-SHA-1, saltLength=20, trailerField=1).
        assert_eq!(
            parse_rsassa_pss_params_bytes(&[]),
            Some(RsassaPssParams {
                hash: PssHash::Sha1,
                salt_length: 20,
            })
        );

        // Explicit SHA-256 with matching MGF1-SHA-256, saltLength=32, trailerField=1.
        let mut pss_sha256 = Vec::new();
        pss_sha256.extend_from_slice(&der_tlv(0xa0, &sha256_alg));
        pss_sha256.extend_from_slice(&der_tlv(0xa1, &mgf1_sha256));
        pss_sha256.extend_from_slice(&der_tlv(0xa2, &der_tlv(0x02, &[32])));
        pss_sha256.extend_from_slice(&der_tlv(0xa3, &der_tlv(0x02, &[1])));
        assert_eq!(
            parse_rsassa_pss_params_bytes(&pss_sha256),
            Some(RsassaPssParams {
                hash: PssHash::Sha256,
                salt_length: 32,
            })
        );

        // Explicit SHA-1 without NULL param still accepted.
        let mut pss_sha1_no_null = Vec::new();
        pss_sha1_no_null.extend_from_slice(&der_tlv(0xa0, &alg_id(OID_SHA1_DER, None)));
        pss_sha1_no_null.extend_from_slice(&der_tlv(
            0xa1,
            &alg_id(OID_MGF1_DER, Some(&alg_id(OID_SHA1_DER, None))),
        ));
        assert_eq!(
            parse_rsassa_pss_params_bytes(&pss_sha1_no_null),
            Some(RsassaPssParams {
                hash: PssHash::Sha1,
                salt_length: 20,
            })
        );

        // MGF1 hash mismatch (SHA-256 hash, MGF1-SHA-1).
        let mut mismatch = Vec::new();
        mismatch.extend_from_slice(&der_tlv(0xa0, &sha256_alg));
        mismatch.extend_from_slice(&der_tlv(0xa1, &mgf1_sha1));
        assert_eq!(parse_rsassa_pss_params_bytes(&mismatch), None);

        // Omitted MGF1 defaults to SHA-1 -> mismatches SHA-256 hash.
        assert_eq!(
            parse_rsassa_pss_params_bytes(&der_tlv(0xa0, &sha256_alg)),
            None
        );

        // Non-MGF1 maskGenAlgorithm rejected.
        let bad_mgf = alg_id(OID_SHA256_DER, Some(&sha256_alg));
        assert_eq!(
            parse_rsassa_pss_params_bytes(&der_tlv(0xa1, &bad_mgf)),
            None
        );

        // Unsupported hash OID (SHA-384) rejected.
        let mut unsupported_hash = Vec::new();
        unsupported_hash.extend_from_slice(&der_tlv(0xa0, &sha384_alg));
        unsupported_hash
            .extend_from_slice(&der_tlv(0xa1, &alg_id(OID_MGF1_DER, Some(&sha384_alg))));
        assert_eq!(parse_rsassa_pss_params_bytes(&unsupported_hash), None);

        // Bad trailerField (!= 1) rejected.
        assert_eq!(
            parse_rsassa_pss_params_bytes(&der_tlv(0xa3, &der_tlv(0x02, &[2]))),
            None
        );

        // Negative, non-minimal, and overflowing saltLength rejected.
        assert_eq!(
            parse_rsassa_pss_params_bytes(&der_tlv(0xa2, &der_tlv(0x02, &[0x80]))),
            None
        );
        assert_eq!(
            parse_rsassa_pss_params_bytes(&der_tlv(0xa2, &der_tlv(0x02, &[0x00, 0x20]))),
            None
        );
        assert_eq!(
            parse_rsassa_pss_params_bytes(&der_tlv(0xa2, &der_tlv(0x02, &[1, 0, 0, 0, 0]))),
            None
        );

        // Out-of-order / duplicate tags rejected.
        let mut out_of_order = Vec::new();
        out_of_order.extend_from_slice(&der_tlv(0xa1, &mgf1_sha1));
        out_of_order.extend_from_slice(&der_tlv(0xa0, &sha1_alg));
        assert_eq!(parse_rsassa_pss_params_bytes(&out_of_order), None);

        let mut duplicate = Vec::new();
        duplicate.extend_from_slice(&der_tlv(0xa2, &der_tlv(0x02, &[20])));
        duplicate.extend_from_slice(&der_tlv(0xa2, &der_tlv(0x02, &[20])));
        assert_eq!(parse_rsassa_pss_params_bytes(&duplicate), None);

        // Incompatible saltLength for SHA-256 (aws-lc-rs requires 32) rejected in verifier.
        let mut bad_salt_sha256 = Vec::new();
        bad_salt_sha256.extend_from_slice(&der_tlv(0xa0, &sha256_alg));
        bad_salt_sha256.extend_from_slice(&der_tlv(0xa1, &mgf1_sha256));
        bad_salt_sha256.extend_from_slice(&der_tlv(0xa2, &der_tlv(0x02, &[20])));
        let bad_salt_seq = der_tlv(0x30, &bad_salt_sha256);
        let seq_any = Any::from_der(&bad_salt_seq).unwrap().1;
        assert!(!verify_rsassa_pss_cert_signature(
            Some(&seq_any),
            &[],
            &[],
            &[]
        ));

        // Non-SEQUENCE / missing params rejected.
        assert!(!verify_rsassa_pss_cert_signature(None, &[], &[], &[]));
        let null_any = Any::from_der(&[0x05, 0x00]).unwrap().1;
        assert!(!verify_rsassa_pss_cert_signature(
            Some(&null_any),
            &[],
            &[],
            &[]
        ));
    }

    #[test]
    fn is_valid_ca_cert_enforces_path_len_constraint() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        let make_ca = |cn: &str, bc: BasicConstraints| {
            let kp = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.distinguished_name.push(DnType::CommonName, cn);
            params.is_ca = IsCa::Ca(bc);
            params.self_signed(&kp).unwrap().der().to_vec()
        };

        let ca0_der = make_ca("CA pathLen=0", BasicConstraints::Constrained(0));
        let ca1_der = make_ca("CA pathLen=1", BasicConstraints::Constrained(1));
        let ca_unconstrained_der = make_ca("CA unconstrained", BasicConstraints::Unconstrained);

        let ca0 = parse_x509_der(&ca0_der, "ca0").unwrap();
        let ca1 = parse_x509_der(&ca1_der, "ca1").unwrap();
        let ca_unconstrained = parse_x509_der(&ca_unconstrained_der, "ca_unconstrained").unwrap();

        assert!(is_valid_ca_cert(&ca0, 0));
        assert!(!is_valid_ca_cert(&ca0, 1));
        assert!(is_valid_ca_cert(&ca1, 0));
        assert!(is_valid_ca_cert(&ca1, 1));
        assert!(!is_valid_ca_cert(&ca1, 2));
        assert!(is_valid_ca_cert(&ca_unconstrained, 5));
    }

    #[test]
    fn verify_issued_by_rejects_outer_inner_sig_alg_mismatch() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        let kp = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "Test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let valid_der = params.self_signed(&kp).unwrap().der().to_vec();
        let valid_cert = parse_x509_der(&valid_der, "valid").unwrap();
        assert!(verify_issued_by(&valid_cert, &valid_cert));

        // Splice an explicit NULL parameter into the outer `signatureAlgorithm`
        // without touching TBS or signature bytes (same OID, mismatched params).
        let (cert_tag, cert_content, cert_rest) = read_der_tlv(&valid_der).unwrap();
        assert_eq!(cert_tag, 0x30);
        assert!(cert_rest.is_empty());
        let (_tbs_tag, _tbs_content, after_tbs) = read_der_tlv(cert_content).unwrap();
        let tbs_tlv = &cert_content[..cert_content.len() - after_tbs.len()];
        let (alg_tag, alg_content, sig_val_tlv) = read_der_tlv(after_tbs).unwrap();
        assert_eq!(alg_tag, 0x30);

        let mut tampered_alg_content = alg_content.to_vec();
        tampered_alg_content.extend_from_slice(&[0x05, 0x00]);
        let mut tampered_body = Vec::new();
        tampered_body.extend_from_slice(tbs_tlv);
        tampered_body.extend_from_slice(&der_tlv(0x30, &tampered_alg_content));
        tampered_body.extend_from_slice(sig_val_tlv);
        let tampered_der = der_tlv(0x30, &tampered_body);

        let tampered_cert = parse_x509_der(&tampered_der, "tampered").unwrap();
        assert!(!verify_issued_by(&tampered_cert, &valid_cert));
    }

    #[test]
    fn algorithm_identifiers_match_covers_present_parameters() {
        let oid = x509_parser::der_parser::oid!(1.2.840 .113549 .1 .1 .11);
        let null_a = Any::from_der(&[0x05, 0x00]).unwrap().1;
        let null_b = Any::from_der(&[0x05, 0x00]).unwrap().1;
        let oct_diff = Any::from_der(&[0x04, 0x01, 0x00]).unwrap().1;
        let mk = |parameters| AlgorithmIdentifier {
            algorithm: oid.clone(),
            parameters,
        };
        assert!(algorithm_identifiers_match(&mk(None), &mk(None)));
        assert!(!algorithm_identifiers_match(
            &mk(None),
            &mk(Some(null_a.clone()))
        ));
        assert!(algorithm_identifiers_match(
            &mk(Some(null_a.clone())),
            &mk(Some(null_b))
        ));
        assert!(!algorithm_identifiers_match(
            &mk(Some(null_a)),
            &mk(Some(oct_diff))
        ));
    }

    #[test]
    fn verify_rsassa_pss_cert_signature_accepts_valid_sha256_vector() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
        use aws_lc_rs::signature::{KeyPair as _, RSA_PSS_SHA256};

        let ca_kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let sha256_alg = der_tlv(0x30, &der_tlv(0x06, OID_SHA256_DER));
        let mgf1_sha256 = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_MGF1_DER), sha256_alg.clone()].concat(),
        );
        let mut pss_params = Vec::new();
        pss_params.extend_from_slice(&der_tlv(0xa0, &sha256_alg));
        pss_params.extend_from_slice(&der_tlv(0xa1, &mgf1_sha256));
        pss_params.extend_from_slice(&der_tlv(0xa2, &der_tlv(0x02, &[32])));
        let pss_seq = der_tlv(0x30, &pss_params);
        let seq_any = Any::from_der(&pss_seq).unwrap().1;

        // Build SPKI DER for the ephemeral RSA-2048 public key.
        let pkcs1_pub = ca_kp.public_key().as_ref();
        let mut bit_str = Vec::with_capacity(1 + pkcs1_pub.len());
        bit_str.push(0x00);
        bit_str.extend_from_slice(pkcs1_pub);
        let rsa_alg_id = der_tlv(
            0x30,
            &[
                der_tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                ),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let spki_der = der_tlv(0x30, &[rsa_alg_id, der_tlv(0x03, &bit_str)].concat());

        let tbs = b"synthetic-tbs-certificate-bytes";
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; ca_kp.public_modulus_len()];
        ca_kp.sign(&RSA_PSS_SHA256, &rng, tbs, &mut sig).unwrap();
        assert!(verify_rsassa_pss_cert_signature(
            Some(&seq_any),
            &spki_der,
            tbs,
            &sig
        ));
        // Tampered TBS must fail verification.
        assert!(!verify_rsassa_pss_cert_signature(
            Some(&seq_any),
            &spki_der,
            b"tampered-tbs-bytes",
            &sig
        ));
    }

    #[test]
    fn verify_device_auth_response_enforces_path_len_across_intermediates() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

        let make_ca_params = |cn: &str, bc: BasicConstraints| {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.is_ca = IsCa::Ca(bc);
            p
        };

        // Two intermediates where Root has pathLenConstraint=0 -> chain_verified must be false,
        // while the same chain with pathLenConstraint=1 must pass.
        let run_case = |root_bc: BasicConstraints| {
            let root_kp = KeyPair::generate().unwrap();
            let root_params = make_ca_params("Root CA", root_bc);
            let root_cert = root_params.self_signed(&root_kp).unwrap();
            let root_issuer = Issuer::new(root_params, &root_kp);

            let sub_kp = KeyPair::generate().unwrap();
            let sub_params = make_ca_params("Sub CA", BasicConstraints::Unconstrained);
            let sub_cert = sub_params.signed_by(&sub_kp, &root_issuer).unwrap();
            let sub_issuer = Issuer::new(sub_params, &sub_kp);

            let leaf_kp = KeyPair::generate().unwrap();
            let mut leaf_params = CertificateParams::new(Vec::<String>::new()).unwrap();
            leaf_params
                .distinguished_name
                .push(DnType::CommonName, "Leaf");
            let leaf_cert = leaf_params.signed_by(&leaf_kp, &sub_issuer).unwrap();

            let tls_kp = KeyPair::generate().unwrap();
            let tls_cert = make_ca_params("TLS", BasicConstraints::Unconstrained)
                .self_signed(&tls_kp)
                .unwrap();

            let payload = DeviceAuthMessage {
                challenge: None,
                response: Some(vibecast_proto::AuthResponse {
                    signature: vec![0u8; 256],
                    client_auth_certificate: leaf_cert.der().to_vec(),
                    intermediate_certificate: vec![
                        sub_cert.der().to_vec(),
                        root_cert.der().to_vec(),
                    ],
                    signature_algorithm: Some(SignatureAlgorithm::RsassaPkcs1v15 as i32),
                    sender_nonce: Some(b"n".to_vec()),
                    hash_algorithm: Some(HashAlgorithm::Sha256 as i32),
                    crl: None,
                }),
                error: None,
            }
            .encode_to_vec();

            verify_device_auth_response(&payload, b"n", tls_cert.der()).unwrap()
        };

        assert!(!run_case(BasicConstraints::Constrained(0)).chain_verified);
        assert!(run_case(BasicConstraints::Constrained(1)).chain_verified);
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

//! Cast V2 `DeviceAuthMessage` encoding, parsing, and X.509/RSA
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

// Standard X.509 signature algorithm OIDs as DER content bytes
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
// 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
const OID_ECDSA_SHA256_DER: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
// 1.2.840.10045.4.3.3 (ecdsa-with-SHA384)
const OID_ECDSA_SHA384_DER: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
/// Metadata and check results of a donor `DeviceAuthMessage` response. Trust it only
/// if [`Self::fully_verified`].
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

impl VerificationSummary {
    /// Whether the nonce, the signature and the certificate chain all passed.
    #[must_use]
    pub fn fully_verified(&self) -> bool {
        self.sender_nonce_matched && self.signature_verified && self.chain_verified
    }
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
    if response_verification_alg(signature_algorithm, hash_algorithm).is_none() {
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
            "nonce must be 1..={MAX_NONCE_BYTES} bytes"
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
/// serialized `DeviceAuthMessage` containing an `AuthChallenge`. The nonce is
/// optional in the protocol; an omitted one is returned empty.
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
    if nonce.len() > MAX_NONCE_BYTES {
        return Err(SignerError::BadRequest(
            "AuthChallenge sender_nonce is too long".into(),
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

fn malformed_proto_err() -> SignerError {
    SignerError::BadRequest("malformed DeviceAuthMessage protobuf".into())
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

/// Verify the echoed nonce, RSA signature over `nonce || tls_cert_der`,
/// certificate validity windows, intermediate CA constraints, and adjacent
/// certificate chain links in a donor `DeviceAuthMessage`.
///
/// Returns `Err` only for malformed protobufs, donor `AuthError`, missing
/// `AuthResponse`, or unparseable DER. Verification failures (nonce mismatch,
/// invalid signature, expired certs, non-CA intermediates, or broken chain links)
/// return `Ok(VerificationSummary)` with `sender_nonce_matched`,
/// `signature_verified`, and/or `chain_verified` set to `false`; callers must
/// check [`VerificationSummary::fully_verified`] before trusting the response.
///
/// `aws-lc-rs` enforces digest-length salt (`hLen`) for `RSASSA_PSS`
/// verification, and `vibecast-signer` bundles no Google Cast Root CA anchor;
/// callers should pin the donor via `--sync-key-path` and/or
/// `expected_tls_cert_sha256`.
///
/// An empty `nonce` matches a response that omits it; the response is then not bound
/// to a specific challenge.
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
/// `Err`), so callers must check [`VerificationSummary::fully_verified`] before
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
    let sender_nonce_matched = returned_nonce == nonce;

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
        && response_verification_alg(sig_alg, hash_alg).is_some_and(|alg| {
            // The inner PKCS#1 `RSAPublicKey`, without its `SubjectPublicKeyInfo` wrapper.
            let key = client_cert.public_key().subject_public_key.data.as_ref();
            verify_with_alg(alg, key, &signed_data, &response.signature)
        });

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

// The `1024_8192` PKCS#1 v1.5 verifiers accept every key size from 1024 to 8192 bits.
static RSA_PKCS1_SHA1: &dyn signature::VerificationAlgorithm =
    &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY;
static RSA_PKCS1_SHA256: &dyn signature::VerificationAlgorithm =
    &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY;

/// The verifier for a Cast `(signature_algorithm, hash_algorithm)` pair, or `None` if
/// the pair is not supported.
fn response_verification_alg(
    signature_algorithm: i32,
    hash_algorithm: i32,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    let sig_alg = SignatureAlgorithm::try_from(signature_algorithm).ok()?;
    let hash_alg = HashAlgorithm::try_from(hash_algorithm).ok()?;
    match (sig_alg, hash_alg) {
        (SignatureAlgorithm::RsassaPkcs1v15, HashAlgorithm::Sha1) => Some(RSA_PKCS1_SHA1),
        (SignatureAlgorithm::RsassaPkcs1v15, HashAlgorithm::Sha256) => Some(RSA_PKCS1_SHA256),
        (SignatureAlgorithm::RsassaPss, HashAlgorithm::Sha256) => {
            Some(&signature::RSA_PSS_2048_8192_SHA256)
        }
        _ => None,
    }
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

// The fields of the only `RSASSA-PSS-params` (RFC 4055 section 3.1) that `aws-lc-rs`
// can verify: SHA-256, MGF1 with SHA-256, a 32-byte salt and trailerField 1. DER leaves
// one choice per hash identifier, an explicit NULL parameter or none.
const PSS_HASH_SHA256: [&[u8]; 2] = [
    &[
        0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00,
    ],
    &[
        0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ],
];
const PSS_MGF1_SHA256: [&[u8]; 2] = [
    &[
        0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08,
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    ],
    &[
        0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08,
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ],
];
const PSS_SALT_LENGTH_32: &[u8] = &[0xa2, 0x03, 0x02, 0x01, 0x20];
/// trailerField 1 is the default; an explicit encoding is accepted too.
const PSS_TRAILER_FIELD_1: &[u8] = &[0xa3, 0x03, 0x02, 0x01, 0x01];

/// Whether `content`, the content of an `RSASSA-PSS-params` SEQUENCE, is one that
/// `aws-lc-rs` can verify. The bytes are compared because `x509-parser`'s own
/// `RsaSsaPssParams` skips data it does not expect.
fn is_supported_pss_params(content: &[u8]) -> bool {
    fn strip_any<'a>(input: &'a [u8], fields: &[&[u8]]) -> Option<&'a [u8]> {
        fields.iter().find_map(|&field| input.strip_prefix(field))
    }
    strip_any(content, &PSS_HASH_SHA256)
        .and_then(|rest| strip_any(rest, &PSS_MGF1_SHA256))
        .and_then(|rest| rest.strip_prefix(PSS_SALT_LENGTH_32))
        .is_some_and(|trailer| trailer.is_empty() || trailer == PSS_TRAILER_FIELD_1)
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
    is_supported_pss_params(any.data)
        && verify_with_alg(&signature::RSA_PSS_2048_8192_SHA256, issuer_key, tbs, sig)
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
        OID_RSA_SHA1_DER => verify_with_alg(RSA_PKCS1_SHA1, issuer_key, tbs, sig),
        OID_RSA_SHA256_DER => verify_with_alg(RSA_PKCS1_SHA256, issuer_key, tbs, sig),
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

        // sender_nonce is optional, but bounded.
        let make_nonce = |sender_nonce| {
            DeviceAuthMessage {
                challenge: Some(AuthChallenge {
                    signature_algorithm: Some(1),
                    sender_nonce,
                    hash_algorithm: Some(1),
                }),
                response: None,
                error: None,
            }
            .encode_to_vec()
        };
        for absent in [None, Some(Vec::new())] {
            let (nonce, _, _) = parse_challenge(&make_nonce(absent)).unwrap();
            assert!(nonce.is_empty());
        }
        assert!(parse_challenge(&make_nonce(Some(vec![1; MAX_NONCE_BYTES + 1]))).is_err());

        // Omitted optional algs default to (PKCS1v15=1, SHA1=0).
        let (nonce, sig_alg, hash_alg) = parse_challenge(&make_raw(None, None)).unwrap();
        assert_eq!(nonce, b"nonce-123");
        assert_eq!((sig_alg, hash_alg), (1, 0));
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

    const SHA1_OID: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
    const SHA256_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const SHA384_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    const MGF1_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
    const NULL: &[u8] = &[0x05, 0x00];

    fn alg_id(oid: &[u8], param: &[u8]) -> Vec<u8> {
        der_tlv(0x30, &[&der_tlv(0x06, oid), param].concat())
    }

    /// Every DER encoding of the supported parameters, built field by field.
    fn supported_pss_params() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for hash_param in [NULL, &[]] {
            for mgf_hash_param in [NULL, &[]] {
                for trailer in [Vec::new(), der_tlv(0xa3, &der_tlv(0x02, &[1]))] {
                    let mgf = alg_id(MGF1_OID, &alg_id(SHA256_OID, mgf_hash_param));
                    out.push(
                        [
                            der_tlv(0xa0, &alg_id(SHA256_OID, hash_param)),
                            der_tlv(0xa1, &mgf),
                            der_tlv(0xa2, &der_tlv(0x02, &[32])),
                            trailer,
                        ]
                        .concat(),
                    );
                }
            }
        }
        out
    }

    #[test]
    fn pss_params_accept_only_the_supported_encodings() {
        let supported = supported_pss_params();
        assert_eq!(supported.len(), 8);
        for params in &supported {
            assert!(is_supported_pss_params(params), "{params:02x?}");
        }

        // Any change of one byte, and any cut or extra byte, is refused unless it
        // gives another supported encoding.
        let check = |changed: &[u8]| {
            let expected = supported.iter().any(|p| p == changed);
            assert_eq!(is_supported_pss_params(changed), expected, "{changed:02x?}");
        };
        for params in &supported {
            for at in 0..=params.len() {
                check(&params[..at]);
                for byte in 0..=u8::MAX {
                    let mut extra = params.clone();
                    extra.insert(at, byte);
                    check(&extra);
                    if at < params.len() {
                        let mut changed = params.clone();
                        changed[at] = byte;
                        check(&changed);
                    }
                }
            }
        }
    }

    #[test]
    fn pss_params_reject_other_algorithms_and_malformed_fields() {
        let hash = |oid| der_tlv(0xa0, &alg_id(oid, NULL));
        let mgf = |oid| der_tlv(0xa1, &alg_id(MGF1_OID, &alg_id(oid, NULL)));
        let salt = |int: &[u8]| der_tlv(0xa2, &der_tlv(0x02, int));
        let trailer = |int: &[u8]| der_tlv(0xa3, &der_tlv(0x02, int));
        let sha256 = hash(SHA256_OID);
        let mgf_sha256 = mgf(SHA256_OID);
        assert!(is_supported_pss_params(
            &[&sha256[..], &mgf_sha256, &salt(&[32]), &trailer(&[1])].concat()
        ));

        let not_mgf1 = der_tlv(0xa1, &alg_id(SHA256_OID, &alg_id(SHA256_OID, NULL)));
        let no_mgf_hash = der_tlv(0xa1, &alg_id(MGF1_OID, &[]));
        // 0x81 0x0d instead of 0x0d: a length DER does not allow.
        let mut long_length = vec![0xa0, 0x10, 0x30, 0x81, 0x0d];
        long_length.extend_from_slice(&sha256[4..]);
        let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
            ("all defaults (SHA-1)", vec![]),
            ("SHA-1", vec![hash(SHA1_OID), mgf(SHA1_OID)]),
            (
                "SHA-384",
                vec![hash(SHA384_OID), mgf(SHA384_OID), salt(&[48])],
            ),
            (
                "MGF1 hash differs",
                vec![sha256.clone(), mgf(SHA1_OID), salt(&[32])],
            ),
            ("hash omitted", vec![mgf_sha256.clone(), salt(&[32])]),
            ("MGF omitted", vec![sha256.clone(), salt(&[32])]),
            ("not MGF1", vec![sha256.clone(), not_mgf1, salt(&[32])]),
            (
                "MGF1 without hash",
                vec![sha256.clone(), no_mgf_hash, salt(&[32])],
            ),
            (
                "salt omitted (20)",
                vec![sha256.clone(), mgf_sha256.clone()],
            ),
            (
                "salt 20",
                vec![sha256.clone(), mgf_sha256.clone(), salt(&[20])],
            ),
            (
                "salt negative",
                vec![sha256.clone(), mgf_sha256.clone(), salt(&[0x80])],
            ),
            (
                "salt padded",
                vec![sha256.clone(), mgf_sha256.clone(), salt(&[0, 32])],
            ),
            (
                "salt overflows",
                vec![sha256.clone(), mgf_sha256.clone(), salt(&[1, 0, 0, 0, 32])],
            ),
            (
                "trailer 2",
                vec![
                    sha256.clone(),
                    mgf_sha256.clone(),
                    salt(&[32]),
                    trailer(&[2]),
                ],
            ),
            (
                "out of order",
                vec![mgf_sha256.clone(), sha256.clone(), salt(&[32])],
            ),
            (
                "duplicate salt",
                vec![sha256, mgf_sha256.clone(), salt(&[32]), salt(&[32])],
            ),
            (
                "non-minimal length",
                vec![long_length, mgf_sha256, salt(&[32])],
            ),
        ];
        for (name, fields) in cases {
            assert!(!is_supported_pss_params(&fields.concat()), "{name}");
        }

        // Missing or non-SEQUENCE parameters.
        assert!(!verify_rsassa_pss_cert_signature(None, &[], &[], &[]));
        let null_any = Any::from_der(NULL).unwrap().1;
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
        let (_, cert_seq) = Any::from_der(&valid_der).unwrap();
        let cert_content = cert_seq.data;
        let (after_tbs, _tbs) = Any::from_der(cert_content).unwrap();
        let tbs_tlv = &cert_content[..cert_content.len() - after_tbs.len()];
        let (sig_val_tlv, alg_seq) = Any::from_der(after_tbs).unwrap();
        let alg_content = alg_seq.data;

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
        let pss_seq = der_tlv(0x30, &supported_pss_params()[0]);
        let seq_any = Any::from_der(&pss_seq).unwrap().1;
        // As in a parsed certificate, the key is the bare PKCS#1 `RSAPublicKey`.
        let issuer_key = ca_kp.public_key().as_ref();

        let tbs = b"synthetic-tbs-certificate-bytes";
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; ca_kp.public_modulus_len()];
        ca_kp.sign(&RSA_PSS_SHA256, &rng, tbs, &mut sig).unwrap();
        assert!(verify_rsassa_pss_cert_signature(
            Some(&seq_any),
            issuer_key,
            tbs,
            &sig
        ));
        // Tampered TBS must fail verification.
        assert!(!verify_rsassa_pss_cert_signature(
            Some(&seq_any),
            issuer_key,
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
}

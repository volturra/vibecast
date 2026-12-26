//! Build the binary `DeviceAuthMessage` sent on the deviceauth namespace.
//!
//! The signature is *not* computed at runtime — it is selected from the bundle's
//! pre-computed values based on the hash algorithm the sender requested.

use prost::Message;

use vibecast_proto::cast_channel::auth_error::ErrorType;
use vibecast_proto::{
    AuthError, AuthResponse, DeviceAuthMessage, HashAlgorithm, SignatureAlgorithm,
};

use crate::bundle::CertificateBundle;

/// Build a serialized `DeviceAuthMessage` carrying an `AuthResponse`.
///
/// `crl` overrides the bundle's embedded CRL when provided.
#[must_use]
pub fn build_auth_response(
    bundle: &CertificateBundle,
    hash_algorithm: HashAlgorithm,
    crl: Option<&[u8]>,
) -> Vec<u8> {
    let signature = match hash_algorithm {
        HashAlgorithm::Sha1 => bundle.signature_sha1.clone(),
        HashAlgorithm::Sha256 => bundle.signature_sha256.clone(),
    };

    let response = AuthResponse {
        signature,
        client_auth_certificate: bundle.device_cert_der.clone(),
        intermediate_certificate: bundle.intermediate_certs_der.clone(),
        signature_algorithm: Some(SignatureAlgorithm::RsassaPkcs1v15 as i32),
        sender_nonce: None,
        hash_algorithm: Some(hash_algorithm as i32),
        crl: crl.map(<[u8]>::to_vec).or_else(|| bundle.crl.clone()),
    };

    DeviceAuthMessage {
        challenge: None,
        response: Some(response),
        error: None,
    }
    .encode_to_vec()
}

/// Build a serialized `DeviceAuthMessage` carrying an `AuthError`.
#[must_use]
pub fn build_auth_error(error_type: ErrorType) -> Vec<u8> {
    DeviceAuthMessage {
        challenge: None,
        response: None,
        error: Some(AuthError {
            error_type: error_type as i32,
        }),
    }
    .encode_to_vec()
}

/// The hash algorithm that a sender's encoded challenge asks to have signed.
///
/// Returns `Err(None)`, which gets no reply, if `payload` cannot be decoded as
/// protobuf. Returns `Err(Some(error))`, which is sent to the peer, for unsupported
/// algorithms and, with `require_challenge`, for an empty payload or one without a
/// challenge.
pub fn parse_challenge(
    payload: &[u8],
    require_challenge: bool,
) -> Result<HashAlgorithm, Option<ErrorType>> {
    if require_challenge && payload.is_empty() {
        return Err(Some(ErrorType::InternalError));
    }
    let message = DeviceAuthMessage::decode(payload).map_err(|_| None)?;
    if require_challenge && message.challenge.is_none() {
        return Err(Some(ErrorType::InternalError));
    }

    // proto2 defaults: hash=SHA1, signature=RSASSA_PKCS1v15 when unset.
    let challenge = message.challenge.unwrap_or_default();
    let hash = challenge
        .hash_algorithm
        .unwrap_or(HashAlgorithm::Sha1 as i32);
    let signature = challenge
        .signature_algorithm
        .unwrap_or(SignatureAlgorithm::RsassaPkcs1v15 as i32);
    if signature != SignatureAlgorithm::RsassaPkcs1v15 as i32 {
        return Err(Some(ErrorType::SignatureAlgorithmUnavailable));
    }
    HashAlgorithm::try_from(hash).map_err(|_| Some(ErrorType::SignatureAlgorithmUnavailable))
}

/// Answer a sender's encoded challenge with the bundle's pre-computed signature, or
/// with an `AuthError` if it asks for something else. Returns `None` if `payload`
/// cannot be decoded, which a receiver leaves unanswered.
#[must_use]
pub fn answer_challenge(
    bundle: &CertificateBundle,
    payload: &[u8],
    crl: Option<&[u8]>,
) -> Option<Vec<u8>> {
    match parse_challenge(payload, false) {
        Ok(hash) => Some(build_auth_response(bundle, hash, crl)),
        Err(error) => error.map(build_auth_error),
    }
}

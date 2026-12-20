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

/// Normalize a bearer token by trimming surrounding whitespace, stripping a
/// leading UTF-8 BOM (`\u{feff}`), trimming again, and rejecting empty values
/// or embedded control characters.
pub fn normalize_bearer_token(
    raw: &str,
    source_label: impl std::fmt::Display,
) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(format!("{source_label} is empty"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!(
            "{source_label} contains invalid control characters"
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::normalize_bearer_token;

    #[test]
    fn normalize_bearer_token_trims_and_strips_bom() {
        assert_eq!(
            normalize_bearer_token("  \u{feff}  my-secret-token\r\n", "token file").unwrap(),
            "my-secret-token"
        );
        assert_eq!(
            normalize_bearer_token("\u{feff}abc", "bearer_token").unwrap(),
            "abc"
        );
    }

    #[test]
    fn normalize_bearer_token_rejects_empty_and_control_chars() {
        assert_eq!(
            normalize_bearer_token("   \u{feff}\r\n ", "token file x").unwrap_err(),
            "token file x is empty"
        );
        assert_eq!(
            normalize_bearer_token("bad\x00token\n", "bearer_token").unwrap_err(),
            "bearer_token contains invalid control characters"
        );
        assert_eq!(
            normalize_bearer_token("bad\x1btoken", "bearer_token").unwrap_err(),
            "bearer_token contains invalid control characters"
        );
    }
}

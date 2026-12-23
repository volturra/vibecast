//! Error types for `vibecast-signer`.

use std::path::PathBuf;

use thiserror::Error;

/// Errors raised during challenge parsing, donor TLS exchange, verification,
/// key management, or HTTP request validation.
#[derive(Debug, Error)]
pub enum SignerError {
    /// Invalid caller input, configuration, token file, or challenge payload.
    /// Maps to HTTP `400` on `POST /sign` (`GET /health` and
    /// `GET /identity` return `503` for all errors).
    #[error("{0}")]
    BadRequest(String),

    /// Donor's active TLS peer certificate differs from the expected digest
    /// (maps to HTTP `409` with `error: "tls_cert_rotated"`, or HTTP `503` if
    /// the `sync_key_path` check fails; SPKI mismatch returns
    /// `error: "tls_key_mismatch"`).
    #[error("donor TLS certificate rotated: expected={expected_sha256} actual={actual_sha256}")]
    TlsCertRotated {
        expected_sha256: String,
        actual_sha256: String,
        not_before: String,
        not_after: String,
        tls_cert_der: Vec<u8>,
    },

    /// Donor's TLS certificate public key (SPKI) does not match the configured
    /// local private key (maps to HTTP `503` with `error: "tls_key_mismatch"`).
    #[error(
        "donor TLS cert public key ({actual_spki}) does not match local key ({expected_spki})"
    )]
    TlsKeyMismatch {
        expected_spki: String,
        actual_spki: String,
    },

    /// The local private key file cannot be used (maps to HTTP `503`, whose body
    /// gives only `reason`).
    #[error("{}: {reason}", path.display())]
    LocalKey { path: PathBuf, reason: String },

    /// Donor communication, verification, or configuration failure
    /// (maps to HTTP `503`).
    #[error("{0}")]
    Donor(String),

    /// Underlying filesystem or socket I/O error (maps to HTTP `503`).
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

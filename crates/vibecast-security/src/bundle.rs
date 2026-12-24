//! [`CertificateBundle`]: all cryptographic material for one active certificate.

use std::time::{SystemTime, UNIX_EPOCH};

use md5::{Digest, Md5};
use sha2::Sha256;

use crate::error::SecurityError;
use crate::store::{cert_validity, first_pem_der};
use crate::tls::certified_key;

/// Current wall-clock time as whole seconds since the Unix epoch.
#[must_use]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Lowercase SHA-256 hex digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// All cryptographic material needed for Cast device authentication and TLS.
///
/// Device-auth signatures are *pre-computed* (harvested from a real device) and
/// stored verbatim. A bundle from [`from_tls_pem`](Self::from_tls_pem) has none: a
/// `DeviceAuthSigner` answers the challenges then.
#[derive(Clone)]
pub struct CertificateBundle {
    /// TLS server certificate (PEM).
    pub peer_cert_pem: Vec<u8>,
    /// TLS server private key (PEM; PKCS#1, PKCS#8, or SEC1).
    pub peer_key_pem: Vec<u8>,
    /// Peer certificate in DER (derived from `peer_cert_pem` at load time).
    pub peer_cert_der: Vec<u8>,
    /// Manufacturing device certificate (DER), or the peer certificate itself in a
    /// bundle without signatures.
    pub device_cert_der: Vec<u8>,
    /// Intermediate CA chain, each certificate in DER.
    pub intermediate_certs_der: Vec<Vec<u8>>,
    /// Pre-computed auth signature for a SHA-1 challenge.
    pub signature_sha1: Vec<u8>,
    /// Pre-computed auth signature for a SHA-256 challenge.
    pub signature_sha256: Vec<u8>,
    /// Peer certificate validity start (Unix seconds).
    pub not_valid_before: i64,
    /// Peer certificate validity end (Unix seconds).
    pub not_valid_after: i64,
    /// Optional CRL payload included in auth responses.
    pub crl: Option<Vec<u8>>,
}

impl CertificateBundle {
    /// Build a runtime bundle from a standalone PEM TLS certificate and key pair.
    ///
    /// Intended for deployments where Cast device-auth signatures come from a
    /// `DeviceAuthSigner` rather than precomputed manifest entries. Validates
    /// that the private key matches the certificate's public key and that the
    /// certificate is currently within its validity window.
    pub fn from_tls_pem(
        peer_cert_pem: Vec<u8>,
        peer_key_pem: Vec<u8>,
        crl: Option<Vec<u8>>,
    ) -> Result<Self, SecurityError> {
        let peer_cert_der = first_pem_der(&peer_cert_pem, "tls_cert")?;
        let (not_valid_before, not_valid_after) = cert_validity(&peer_cert_der, "tls_cert")?;
        let bundle = Self {
            peer_cert_pem,
            peer_key_pem,
            device_cert_der: peer_cert_der.clone(),
            peer_cert_der,
            intermediate_certs_der: Vec::new(),
            signature_sha1: Vec::new(),
            signature_sha256: Vec::new(),
            not_valid_before,
            not_valid_after,
            crl,
        };
        if !bundle.is_valid() {
            return Err(SecurityError::Cert {
                field: "tls_cert",
                reason: "certificate is expired or not yet valid".into(),
            });
        }
        certified_key(&bundle)?;
        Ok(bundle)
    }

    /// Whether this peer certificate is valid at `unix_secs`.
    #[must_use]
    pub fn is_valid_at(&self, unix_secs: i64) -> bool {
        self.not_valid_before <= unix_secs && unix_secs <= self.not_valid_after
    }

    /// Whether this peer certificate is valid right now.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.is_valid_at(now_unix())
    }

    /// MD5 hex digest of the peer certificate DER, to identify it in logs. This is
    /// not the mDNS `cd` value, which is the per-receiver cloud device id.
    #[must_use]
    pub fn cert_digest_md5(&self) -> String {
        hex::encode(Md5::digest(&self.peer_cert_der))
    }

    /// The device certificate's SubjectPublicKeyInfo in DER, for the eureka
    /// `public_key` field (base64 of this).
    pub fn device_public_key_der(&self) -> Result<Vec<u8>, SecurityError> {
        let (_, cert) =
            x509_parser::parse_x509_certificate(&self.device_cert_der).map_err(|e| {
                SecurityError::Cert {
                    field: "cpu",
                    reason: e.to_string(),
                }
            })?;
        Ok(cert.public_key().raw.to_vec())
    }
}

impl std::fmt::Debug for CertificateBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Avoid dumping key/cert/signature bytes into logs.
        f.debug_struct("CertificateBundle")
            .field("not_valid_before", &self.not_valid_before)
            .field("not_valid_after", &self.not_valid_after)
            .field("intermediates", &self.intermediate_certs_der.len())
            .field("has_crl", &self.crl.is_some())
            .finish()
    }
}

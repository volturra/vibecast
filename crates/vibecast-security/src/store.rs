//! [`CertificateStore`]: manifest loading and active-certificate selection.

use std::path::Path;

use base64::prelude::{Engine, BASE64_STANDARD};
use serde::Deserialize;

use crate::bundle::{now_unix, CertificateBundle};
use crate::error::SecurityError;

/// How long before the active certificate expires a later one replaces it.
pub const ROTATE_BEFORE_EXPIRY_SECS: i64 = 60 * 60;

/// A collection of peer certificates with automatic active-cert selection.
///
/// The manifest holds one device/intermediate chain shared by many peer
/// certificates, each with its own validity window and pre-computed signatures.
#[derive(Debug)]
pub struct CertificateStore {
    bundles: Vec<CertificateBundle>,
    active: usize,
}

impl CertificateStore {
    /// Build a store from pre-constructed bundles, selecting the one valid now.
    pub fn new(mut bundles: Vec<CertificateBundle>) -> Result<Self, SecurityError> {
        if bundles.is_empty() {
            return Err(SecurityError::Manifest {
                field: "certs",
                reason: "at least one certificate is required".into(),
            });
        }
        bundles.sort_by_key(|b| b.not_valid_before);
        let active = find_valid(&bundles, now_unix()).ok_or(SecurityError::NoValidCert)?;
        Ok(Self { bundles, active })
    }

    /// Load a store from a manifest JSON file.
    pub fn from_manifest_path(path: impl AsRef<Path>) -> Result<Self, SecurityError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_manifest_str(&raw)
    }

    /// Load a store from manifest JSON text.
    ///
    /// Expected shape: `{"cpu": <PEM>, "ica": <PEM>, "certs": [{...}], "crl"?: <b64>}`.
    pub fn from_manifest_str(json: &str) -> Result<Self, SecurityError> {
        let manifest: RawManifest = serde_json::from_str(json)?;
        Self::new(manifest.into_bundles()?)
    }

    /// The currently selected valid bundle.
    #[must_use]
    pub fn active_bundle(&self) -> &CertificateBundle {
        &self.bundles[self.active]
    }

    /// Rotate to another valid certificate if the active one is not valid, or to
    /// one that expires later if it expires within the hour. Call this more than once
    /// an hour: then no connection gets an expired certificate, unless the next one
    /// only starts when the active one ends. The switch then waits for the next call.
    ///
    /// Returns the new active bundle when a rotation occurred, else `None`.
    pub fn rotate_if_needed(
        &mut self,
        now: i64,
    ) -> Result<Option<&CertificateBundle>, SecurityError> {
        let active = &self.bundles[self.active];
        if active.is_valid_at(now) && expires_after_margin(active, now) {
            return Ok(None);
        }
        let next = find_valid(&self.bundles, now).ok_or(SecurityError::NoValidCert)?;
        if next == self.active {
            return Ok(None);
        }
        let _ = crate::tls::certified_key(&self.bundles[next])?;
        self.active = next;
        Ok(Some(&self.bundles[self.active]))
    }
}

/// The first certificate valid at `now` that is not about to expire, else the
/// valid one that expires last.
fn find_valid(bundles: &[CertificateBundle], now: i64) -> Option<usize> {
    let valid = || (0..bundles.len()).filter(|&i| bundles[i].is_valid_at(now));
    valid()
        .find(|&i| expires_after_margin(&bundles[i], now))
        .or_else(|| valid().max_by_key(|&i| bundles[i].not_valid_after))
}

fn expires_after_margin(bundle: &CertificateBundle, now: i64) -> bool {
    bundle.not_valid_after > now.saturating_add(ROTATE_BEFORE_EXPIRY_SECS)
}

// --- Manifest wire format --------------------------------------------------

#[derive(Deserialize)]
struct RawManifest {
    cpu: String,
    ica: String,
    certs: Vec<RawCert>,
    #[serde(default)]
    crl: Option<String>,
}

#[derive(Deserialize)]
struct RawCert {
    pu: String,
    pr: String,
    sig_sha1: String,
    sig_sha256: String,
}

impl RawManifest {
    fn into_bundles(self) -> Result<Vec<CertificateBundle>, SecurityError> {
        require_non_empty(&self.cpu, "cpu")?;
        require_non_empty(&self.ica, "ica")?;
        if self.certs.is_empty() {
            return Err(SecurityError::Manifest {
                field: "certs",
                reason: "must be a non-empty list".into(),
            });
        }

        let device_cert_der = first_pem_der(self.cpu.as_bytes(), "cpu")?;
        let intermediate_certs_der = all_pem_ders(self.ica.as_bytes(), "ica")?;
        let crl = match self.crl {
            None => None,
            Some(ref s) => {
                require_non_empty(s, "crl")?;
                Some(decode_b64(s, "crl")?)
            }
        };

        let mut bundles = Vec::with_capacity(self.certs.len());
        for cert in self.certs {
            require_non_empty(&cert.pu, "pu")?;
            require_non_empty(&cert.pr, "pr")?;
            require_non_empty(&cert.sig_sha1, "sig_sha1")?;
            require_non_empty(&cert.sig_sha256, "sig_sha256")?;

            let peer_cert_der = first_pem_der(cert.pu.as_bytes(), "pu")?;
            let (not_valid_before, not_valid_after) = cert_validity(&peer_cert_der, "pu")?;

            let bundle = CertificateBundle {
                peer_cert_pem: cert.pu.into_bytes(),
                peer_key_pem: cert.pr.into_bytes(),
                peer_cert_der,
                device_cert_der: device_cert_der.clone(),
                intermediate_certs_der: intermediate_certs_der.clone(),
                signature_sha1: decode_b64(&cert.sig_sha1, "sig_sha1")?,
                signature_sha256: decode_b64(&cert.sig_sha256, "sig_sha256")?,
                not_valid_before,
                not_valid_after,
                crl: crl.clone(),
            };
            let _ = crate::tls::certified_key(&bundle)?;
            bundles.push(bundle);
        }
        Ok(bundles)
    }
}

fn require_non_empty(value: &str, field: &'static str) -> Result<(), SecurityError> {
    if value.is_empty() {
        return Err(SecurityError::Manifest {
            field,
            reason: "must be a non-empty string".into(),
        });
    }
    Ok(())
}

fn decode_b64(value: &str, field: &'static str) -> Result<Vec<u8>, SecurityError> {
    BASE64_STANDARD
        .decode(value.as_bytes())
        .map_err(|source| SecurityError::Base64 { field, source })
}

/// Decode all `CERTIFICATE` PEM blocks in `pem` into their DER contents.
fn all_pem_ders(pem: &[u8], field: &'static str) -> Result<Vec<Vec<u8>>, SecurityError> {
    let mut ders = Vec::new();
    for item in x509_parser::pem::Pem::iter_from_buffer(pem) {
        let block = item.map_err(|e| SecurityError::Cert {
            field,
            reason: e.to_string(),
        })?;
        if block.label == "CERTIFICATE" {
            ders.push(block.contents);
        }
    }
    if ders.is_empty() {
        return Err(SecurityError::Cert {
            field,
            reason: "no PEM certificate found".into(),
        });
    }
    Ok(ders)
}

pub(crate) fn first_pem_der(pem: &[u8], field: &'static str) -> Result<Vec<u8>, SecurityError> {
    all_pem_ders(pem, field).map(|mut ders| ders.swap_remove(0))
}

pub(crate) fn cert_validity(der: &[u8], field: &'static str) -> Result<(i64, i64), SecurityError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| SecurityError::Cert {
        field,
        reason: e.to_string(),
    })?;
    let validity = cert.validity();
    Ok((
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    ))
}

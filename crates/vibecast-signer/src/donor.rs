//! Live Cast V2 donor TLS client forwarding `AuthChallenge` payloads over
//! port `8009`.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use prost::Message;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls12_signature;
use rustls::crypto::verify_tls13_signature;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_util::codec::Framed;
use vibecast_proto::cast_channel::cast_message::{PayloadType, ProtocolVersion};
use vibecast_proto::{CastCodec, CastMessage, DeviceAuthMessage};
use vibecast_security::sha256_hex;

use crate::error::SignerError;
use crate::keys::{write_cert_pem_atomic, CertSyncReport};
use crate::proto::{
    build_device_auth_challenge, cert_validity_iso, parse_challenge, parse_x509_der,
    replace_auth_response_crl, verify_device_auth_response_for_challenge, VerificationSummary,
    DEVICE_AUTH_NAMESPACE,
};

/// Verified signing result produced by [`RemoteDonorSigner`].
#[derive(Debug, Clone)]
pub struct SignResult {
    pub device_auth_response: Vec<u8>,
    pub tls_cert_der: Vec<u8>,
    pub elapsed_ms: f64,
    pub summary: VerificationSummary,
}

/// TLS verifier accepting self-signed/Google-Cast donor peer certificates
/// (Cast receivers authenticate via `AuthChallenge`/`AuthResponse`, not WebPKI),
/// while still enforcing real TLS 1.2/1.3 handshake signature verification.
#[derive(Debug)]
struct DonorCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl DonorCertVerifier {
    fn new() -> Self {
        Self {
            algs: rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for DonorCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn build_donor_tls_config() -> ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DonorCertVerifier::new()))
        .with_no_client_auth()
}

fn parse_donor_endpoint(host: &str) -> Result<(String, ServerName<'static>), SignerError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(SignerError::BadRequest(format!(
            "invalid donor host: {host}"
        )));
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some(inner) = after_open.strip_suffix(']') else {
            return Err(SignerError::BadRequest(format!(
                "invalid donor host: {host}"
            )));
        };
        let ip: IpAddr = inner
            .parse()
            .map_err(|_| SignerError::BadRequest(format!("invalid donor host: {host}")))?;
        return Ok((inner.to_string(), ServerName::IpAddress(ip.into())));
    }
    if trimmed.contains('[') || trimmed.contains(']') {
        return Err(SignerError::BadRequest(format!(
            "invalid donor host: {host}"
        )));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok((trimmed.to_string(), ServerName::IpAddress(ip.into())));
    }
    let server_name = ServerName::try_from(trimmed.to_string())
        .map_err(|_| SignerError::BadRequest(format!("invalid donor host: {host}")))?;
    Ok((trimmed.to_string(), server_name))
}

async fn connect_donor_tls(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(TlsStream<TcpStream>, Vec<u8>), SignerError> {
    let (connect_host, server_name) = parse_donor_endpoint(host)?;
    let connector = TlsConnector::from(Arc::new(build_donor_tls_config()));

    let connect_fut = async {
        let tcp = TcpStream::connect((connect_host.as_str(), port)).await?;
        let tls = connector.connect(server_name, tcp).await?;
        Ok::<_, std::io::Error>(tls)
    };
    let tls_stream = tokio::time::timeout(timeout, connect_fut)
        .await
        .map_err(|_| SignerError::Donor("failed to connect to donor: timeout".into()))?
        .map_err(|e| SignerError::Donor(format!("failed to connect to donor: {e}")))?;

    let end_entity_der = {
        let peer_certs =
            tls_stream.get_ref().1.peer_certificates().ok_or_else(|| {
                SignerError::Donor("donor supplied no TLS peer certificate".into())
            })?;
        peer_certs
            .first()
            .ok_or_else(|| SignerError::Donor("donor supplied no TLS peer certificate".into()))?
            .as_ref()
            .to_vec()
    };

    Ok((tls_stream, end_entity_der))
}

/// Connect to the donor over TLS and return its active peer certificate DER.
pub async fn fetch_donor_tls_cert_der(
    donor_host: &str,
    donor_port: u16,
    timeout: Duration,
) -> Result<Vec<u8>, SignerError> {
    let (_stream, cert_der) = connect_donor_tls(donor_host, donor_port, timeout).await?;
    Ok(cert_der)
}

/// Fetch the donor's live TLS certificate and atomically sync `cert_path`,
/// optionally verifying that its SPKI matches `key_path`.
pub async fn sync_cert_pem_from_donor(
    donor_host: &str,
    donor_port: u16,
    cert_path: &Path,
    key_path: Option<&Path>,
    timeout: Duration,
) -> Result<CertSyncReport, SignerError> {
    let cert_der = fetch_donor_tls_cert_der(donor_host, donor_port, timeout).await?;
    write_cert_pem_atomic(&cert_der, cert_path, key_path)
}

/// Live signer forwarding Cast V2 `AuthChallenge` payloads to a donor receiver.
#[derive(Debug, Clone)]
pub struct RemoteDonorSigner {
    pub donor_host: String,
    pub donor_port: u16,
    pub timeout: Duration,
    pub override_crl: Option<Vec<u8>>,
    pub strip_crl: bool,
}

impl RemoteDonorSigner {
    /// Construct a new donor signer targeting `donor_host:donor_port`.
    #[must_use]
    pub fn new(donor_host: impl Into<String>, donor_port: u16, timeout: Duration) -> Self {
        Self {
            donor_host: donor_host.into(),
            donor_port,
            timeout,
            override_crl: None,
            strip_crl: false,
        }
    }

    /// Build a challenge from `nonce` and forward it to the donor.
    pub async fn sign_nonce(
        &self,
        nonce: &[u8],
        signature_algorithm: i32,
        hash_algorithm: i32,
        expected_tls_cert_sha256: Option<&str>,
    ) -> Result<SignResult, SignerError> {
        let challenge = build_device_auth_challenge(nonce, signature_algorithm, hash_algorithm)?;
        self.sign_challenge(&challenge, expected_tls_cert_sha256)
            .await
    }

    /// Forward an encoded `DeviceAuthMessage` challenge to the donor and verify
    /// the returned `AuthResponse`.
    pub async fn sign_challenge(
        &self,
        challenge_payload: &[u8],
        expected_tls_cert_sha256: Option<&str>,
    ) -> Result<SignResult, SignerError> {
        let (nonce, req_sig_alg, req_hash_alg) = parse_challenge(challenge_payload)?;
        let started = Instant::now();

        let (tls_stream, tls_cert_der) =
            connect_donor_tls(&self.donor_host, self.donor_port, self.timeout).await?;
        let tls_sha256 = sha256_hex(&tls_cert_der);
        let tls_cert = parse_x509_der(&tls_cert_der, "donor TLS peer certificate")?;
        let (not_before, not_after) = cert_validity_iso(&tls_cert);

        if let Some(expected) = expected_tls_cert_sha256 {
            let expected_norm = expected.trim().to_ascii_lowercase();
            if expected_norm != tls_sha256 {
                return Err(SignerError::TlsCertRotated {
                    expected_sha256: expected_norm,
                    actual_sha256: tls_sha256,
                    not_before,
                    not_after,
                    tls_cert_der,
                });
            }
        }

        let msg = CastMessage {
            protocol_version: ProtocolVersion::Castv210 as i32,
            source_id: "sender-0".into(),
            destination_id: "receiver-0".into(),
            namespace: DEVICE_AUTH_NAMESPACE.into(),
            payload_type: PayloadType::Binary as i32,
            payload_utf8: None,
            payload_binary: Some(challenge_payload.to_vec()),
        };

        let mut framed = Framed::new(tls_stream, CastCodec);
        tokio::time::timeout(self.timeout, framed.send(msg))
            .await
            .map_err(|_| SignerError::Donor("donor auth exchange failed: send timeout".into()))?
            .map_err(|e| SignerError::Donor(format!("donor auth exchange failed: {e}")))?;

        let response_msg = tokio::time::timeout(self.timeout, framed.next())
            .await
            .map_err(|_| SignerError::Donor("donor auth exchange failed: read timeout".into()))?
            .ok_or_else(|| {
                SignerError::Donor("donor auth exchange failed: connection closed".into())
            })?
            .map_err(|e| SignerError::Donor(format!("donor auth exchange failed: {e}")))?;

        drop(framed);

        if response_msg.namespace != DEVICE_AUTH_NAMESPACE
            || response_msg.payload_type != PayloadType::Binary as i32
        {
            return Err(SignerError::Donor(
                "donor returned non-deviceauth message".into(),
            ));
        }

        let mut payload = response_msg.payload_binary.unwrap_or_default();
        if self.strip_crl || self.override_crl.is_some() {
            // Surface donor AuthError or malformed frames as SignerError::Donor (503)
            // before rewriting CRL.
            let decoded = DeviceAuthMessage::decode(payload.as_slice())
                .map_err(|_| SignerError::Donor("malformed DeviceAuthMessage from donor".into()))?;
            if let Some(err) = decoded.error {
                return Err(SignerError::Donor(format!(
                    "donor returned AuthError (error_type={})",
                    err.error_type
                )));
            }
            let crl = if self.strip_crl {
                None
            } else {
                self.override_crl.as_deref()
            };
            payload = replace_auth_response_crl(&payload, crl).map_err(|e| {
                SignerError::Donor(format!("rewriting donor AuthResponse CRL: {e}"))
            })?;
        }

        let summary = verify_device_auth_response_for_challenge(
            &payload,
            &nonce,
            &tls_cert_der,
            Some((req_sig_alg, req_hash_alg)),
        )?;
        if !(summary.sender_nonce_matched && summary.signature_verified && summary.chain_verified) {
            return Err(SignerError::Donor(format!(
                "donor AuthResponse failed verification: nonce={} sig={} chain={}",
                summary.sender_nonce_matched, summary.signature_verified, summary.chain_verified
            )));
        }

        let elapsed_ms = (started.elapsed().as_secs_f64() * 100_000.0).round() / 100.0;
        Ok(SignResult {
            device_auth_response: payload,
            tls_cert_der,
            elapsed_ms,
            summary,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_donor_endpoint_handles_ipv6_brackets() {
        let (host, _) = parse_donor_endpoint("[::1]").unwrap();
        assert_eq!(host, "::1");
        let (host, _) = parse_donor_endpoint("  [2001:db8::1]  ").unwrap();
        assert_eq!(host, "2001:db8::1");
        let (host, _) = parse_donor_endpoint("10.0.30.40").unwrap();
        assert_eq!(host, "10.0.30.40");
        assert!(parse_donor_endpoint("[::1").is_err());
        assert!(parse_donor_endpoint("::1]").is_err());
        assert!(parse_donor_endpoint("   ").is_err());
        assert!(parse_donor_endpoint("[not-an-ip]").is_err());
    }
}

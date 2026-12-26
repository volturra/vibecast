//! Live Cast V2 donor TLS client forwarding `AuthChallenge` payloads
//! (port `8009` by default).

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls12_signature;
use rustls::crypto::verify_tls13_signature;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_util::codec::Framed;
use vibecast_proto::cast_channel::cast_message::{PayloadType, ProtocolVersion};
use vibecast_proto::{CastCodec, CastMessage};
use vibecast_security::sha256_hex;

use crate::error::SignerError;
use crate::keys::{write_cert_pem_atomic, CertSyncReport};
use crate::proto::{
    build_device_auth_challenge, cert_validity_iso, parse_challenge, parse_x509_der,
    verify_device_auth_response_with_spki, VerificationSummary, DEVICE_AUTH_NAMESPACE,
};

/// Verified signing result produced by [`RemoteDonorSigner`].
#[derive(Debug, Clone)]
pub struct SignResult {
    pub device_auth_response: Vec<u8>,
    pub tls_cert_der: Vec<u8>,
    pub elapsed_ms: f64,
    pub summary: VerificationSummary,
}

/// Crate-internal pairing of [`SignResult`] with the already-computed donor TLS
/// certificate SPKI SHA-256 hex digest.
pub(crate) struct SignResultWithSpki {
    pub result: SignResult,
    pub tls_cert_spki_sha256: String,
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

static DONOR_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

fn build_donor_tls_config() -> ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DonorCertVerifier::new()))
        .with_no_client_auth();
    // Disable session resumption so every donor connection performs a full TLS
    // handshake and observes live certificate rotation instead of a cached cert.
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg
}

fn donor_tls_connector() -> &'static TlsConnector {
    DONOR_TLS_CONNECTOR.get_or_init(|| TlsConnector::from(Arc::new(build_donor_tls_config())))
}

pub(crate) fn remaining_timeout(deadline: tokio::time::Instant) -> Result<Duration, SignerError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(SignerError::Donor("donor operation timed out".into()));
    }
    Ok(remaining)
}

/// Split a donor host (IP, bracketed IPv6 or DNS name, without a port) into the
/// connect host and TLS server name. Does no network I/O.
pub(crate) fn parse_donor_endpoint(
    host: &str,
) -> Result<(String, ServerName<'static>), SignerError> {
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

/// Delay before also trying the next address while earlier attempts are pending.
const CONNECT_STAGGER: Duration = Duration::from_millis(250);

/// Connect to the first of `addrs` that answers. Tries the next address as soon
/// as an attempt fails, or after [`CONNECT_STAGGER`] while earlier attempts are pending,
/// so an address that drops packets does not hold up the others.
async fn connect_first_reachable(
    addrs: &[SocketAddr],
    deadline: tokio::time::Instant,
) -> Result<TcpStream, SignerError> {
    // A short deadline still leaves time to start every attempt.
    let share =
        remaining_timeout(deadline)? / u32::try_from(addrs.len().max(1)).unwrap_or(u32::MAX);
    let stagger = share.min(CONNECT_STAGGER);
    let mut untried = addrs.iter().copied();
    let mut attempts = tokio::task::JoinSet::new();
    let mut last_err = None;
    loop {
        if let Some(addr) = untried.next() {
            attempts.spawn(TcpStream::connect(addr));
        }
        let wait_until = if untried.len() == 0 {
            deadline
        } else {
            deadline.min(tokio::time::Instant::now() + stagger)
        };
        match tokio::time::timeout_at(wait_until, attempts.join_next()).await {
            Ok(Some(Ok(Ok(tcp)))) => return Ok(tcp),
            Ok(Some(Ok(Err(err)))) => last_err = Some(err.to_string()),
            Ok(Some(Err(err))) => last_err = Some(err.to_string()),
            Ok(None) => break,
            Err(_) if wait_until == deadline => {
                last_err = Some(match last_err {
                    Some(err) => format!("timeout (another address: {err})"),
                    None => "timeout".into(),
                });
                break;
            }
            Err(_) => {}
        }
    }
    Err(SignerError::Donor(format!(
        "failed to connect to donor: {}",
        last_err.as_deref().unwrap_or("host has no addresses")
    )))
}

async fn connect_donor_tls(
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
) -> Result<(TlsStream<TcpStream>, Vec<u8>), SignerError> {
    let (connect_host, server_name) =
        parse_donor_endpoint(host).map_err(|err| SignerError::Donor(err.to_string()))?;
    let connector = donor_tls_connector();

    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        remaining_timeout(deadline)?,
        tokio::net::lookup_host((connect_host.as_str(), port)),
    )
    .await
    .map_err(|_| SignerError::Donor("failed to resolve donor host: timeout".into()))?
    .map_err(|e| SignerError::Donor(format!("failed to resolve donor host: {e}")))?
    .collect();
    let tcp = connect_first_reachable(&addrs, deadline).await?;
    // Best effort: it only saves latency on the small challenge.
    let _ = tcp.set_nodelay(true);

    let tls_timeout = remaining_timeout(deadline)?;
    let tls_stream = tokio::time::timeout(tls_timeout, connector.connect(server_name, tcp))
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
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| SignerError::BadRequest("timeout overflows instant".into()))?;
    let (_stream, cert_der) = connect_donor_tls(donor_host, donor_port, deadline).await?;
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

/// Operations the HTTP routes and the cert poller may run on the donor at once.
const MAX_CONCURRENT_DONOR_OPS: usize = 8;

/// Live signer forwarding Cast V2 `AuthChallenge` payloads to a donor receiver.
///
/// Clones share one limit on concurrent donor operations. The HTTP routes and the
/// cert poller observe it; the methods here do not.
#[derive(Debug, Clone)]
pub struct RemoteDonorSigner {
    pub donor_host: String,
    pub donor_port: u16,
    pub timeout: Duration,
    op_permits: Arc<Semaphore>,
}

impl RemoteDonorSigner {
    /// Construct a new donor signer targeting `donor_host:donor_port`.
    #[must_use]
    pub fn new(donor_host: impl Into<String>, donor_port: u16, timeout: Duration) -> Self {
        Self {
            donor_host: donor_host.into(),
            donor_port,
            timeout,
            op_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DONOR_OPS)),
        }
    }

    /// Reserve one of the concurrent donor operations, or `None` if all are in use.
    pub(crate) fn try_start_op(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.op_permits).try_acquire_owned().ok()
    }

    /// Build a challenge from `nonce` and forward it to the donor.
    pub async fn sign_nonce(
        &self,
        nonce: &[u8],
        signature_algorithm: i32,
        hash_algorithm: i32,
        expected_tls_cert_sha256: Option<&str>,
    ) -> Result<SignResult, SignerError> {
        self.sign_nonce_with_spki(
            nonce,
            signature_algorithm,
            hash_algorithm,
            expected_tls_cert_sha256,
        )
        .await
        .map(|r| r.result)
    }

    pub(crate) async fn sign_nonce_with_spki(
        &self,
        nonce: &[u8],
        signature_algorithm: i32,
        hash_algorithm: i32,
        expected_tls_cert_sha256: Option<&str>,
    ) -> Result<SignResultWithSpki, SignerError> {
        let challenge = build_device_auth_challenge(nonce, signature_algorithm, hash_algorithm)?;
        self.sign_challenge_inner(
            challenge,
            nonce,
            signature_algorithm,
            hash_algorithm,
            expected_tls_cert_sha256,
        )
        .await
    }

    /// Forward an encoded `DeviceAuthMessage` challenge to the donor and verify
    /// the returned `AuthResponse`.
    pub async fn sign_challenge(
        &self,
        challenge_payload: &[u8],
        expected_tls_cert_sha256: Option<&str>,
    ) -> Result<SignResult, SignerError> {
        self.sign_challenge_with_spki(challenge_payload, expected_tls_cert_sha256)
            .await
            .map(|r| r.result)
    }

    pub(crate) async fn sign_challenge_with_spki(
        &self,
        challenge_payload: &[u8],
        expected_tls_cert_sha256: Option<&str>,
    ) -> Result<SignResultWithSpki, SignerError> {
        let (nonce, req_sig_alg, req_hash_alg) = parse_challenge(challenge_payload)?;
        self.sign_challenge_inner(
            challenge_payload.to_vec(),
            &nonce,
            req_sig_alg,
            req_hash_alg,
            expected_tls_cert_sha256,
        )
        .await
    }

    async fn sign_challenge_inner(
        &self,
        challenge_payload: Vec<u8>,
        nonce: &[u8],
        req_sig_alg: i32,
        req_hash_alg: i32,
        expected_tls_cert_sha256: Option<&str>,
    ) -> Result<SignResultWithSpki, SignerError> {
        let started = Instant::now();
        let deadline = tokio::time::Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| SignerError::BadRequest("timeout overflows instant".into()))?;

        let (tls_stream, tls_cert_der) =
            connect_donor_tls(&self.donor_host, self.donor_port, deadline).await?;

        let precomputed_tls_sha256 = if let Some(expected) = expected_tls_cert_sha256 {
            let expected_norm = expected.trim().to_ascii_lowercase();
            let tls_sha256 = sha256_hex(&tls_cert_der);
            if expected_norm != tls_sha256 {
                let tls_cert = parse_x509_der(&tls_cert_der, "donor TLS peer certificate")?;
                let (not_before, not_after) = cert_validity_iso(&tls_cert);
                return Err(SignerError::TlsCertRotated {
                    expected_sha256: expected_norm,
                    actual_sha256: tls_sha256,
                    not_before,
                    not_after,
                    tls_cert_der,
                });
            }
            Some(tls_sha256)
        } else {
            None
        };

        let msg = CastMessage {
            protocol_version: ProtocolVersion::Castv210 as i32,
            source_id: "sender-0".into(),
            destination_id: "receiver-0".into(),
            namespace: DEVICE_AUTH_NAMESPACE.into(),
            payload_type: PayloadType::Binary as i32,
            payload_utf8: None,
            payload_binary: Some(challenge_payload),
        };

        let mut framed = Framed::new(tls_stream, CastCodec);
        let send_timeout = remaining_timeout(deadline)?;
        tokio::time::timeout(send_timeout, framed.send(msg))
            .await
            .map_err(|_| SignerError::Donor("donor auth exchange failed: send timeout".into()))?
            .map_err(|e| SignerError::Donor(format!("donor auth exchange failed: {e}")))?;

        let read_timeout = remaining_timeout(deadline)?;
        let response_msg = tokio::time::timeout(read_timeout, framed.next())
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

        let payload = response_msg.payload_binary.unwrap_or_default();

        let (summary, tls_cert_spki_sha256) = verify_device_auth_response_with_spki(
            &payload,
            nonce,
            &tls_cert_der,
            precomputed_tls_sha256.as_deref(),
            Some((req_sig_alg, req_hash_alg)),
        )?;
        if !summary.fully_verified() {
            return Err(SignerError::Donor(format!(
                "donor AuthResponse failed verification: nonce={} sig={} chain={}",
                summary.sender_nonce_matched, summary.signature_verified, summary.chain_verified
            )));
        }

        let elapsed_ms = (started.elapsed().as_secs_f64() * 100_000.0).round() / 100.0;
        Ok(SignResultWithSpki {
            result: SignResult {
                device_auth_response: payload,
                tls_cert_der,
                elapsed_ms,
                summary,
            },
            tls_cert_spki_sha256,
        })
    }
}

/// A TLS acceptor with a self-signed certificate for `key`, and that certificate.
#[cfg(test)]
pub(crate) fn test_tls_acceptor(key: &rcgen::KeyPair) -> (tokio_rustls::TlsAcceptor, Vec<u8>) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert_der = params.self_signed(key).unwrap().der().to_vec();
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![CertificateDer::from(cert_der.clone())], priv_key)
    .unwrap();
    (
        tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)),
        cert_der,
    )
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

    #[tokio::test]
    async fn remaining_timeout_reports_remaining_and_expired() {
        let future_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let remaining = remaining_timeout(future_deadline).expect("future deadline should be Ok");
        assert!(!remaining.is_zero() && remaining <= Duration::from_secs(1));

        let expired_deadline = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(5)).await;
        match remaining_timeout(expired_deadline) {
            Err(SignerError::Donor(msg)) => assert!(msg.contains("timed out")),
            other => panic!("expected SignerError::Donor timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connect_falls_through_an_address_that_never_answers() {
        // A listener with a full accept queue drops further SYNs.
        let dead = tokio::net::TcpSocket::new_v4().unwrap();
        dead.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead = dead.listen(1).unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(conn) =
            tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(dead_addr)).await
        {
            queued.push(conn.unwrap());
        }

        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let start = Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let tcp = connect_first_reachable(&[dead_addr, live_addr], deadline)
            .await
            .unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), live_addr);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "waited {:?} on the dead address",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn connect_moves_on_at_once_from_addresses_that_refuse() {
        // Bound but not listening: connections are refused.
        let refusing = tokio::net::TcpSocket::new_v4().unwrap();
        refusing.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let mut addrs = vec![refusing.local_addr().unwrap(); 12];
        addrs.push(live_addr);

        let start = Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let tcp = connect_first_reachable(&addrs, deadline).await.unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), live_addr);
        assert!(start.elapsed() < CONNECT_STAGGER * 6);

        let err = connect_first_reachable(&addrs[..2], deadline)
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains("timeout"), "{err}");
    }

    #[tokio::test]
    async fn connect_timeout_still_names_an_address_that_refused() {
        let refusing = tokio::net::TcpSocket::new_v4().unwrap();
        refusing.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        // A listener with a full accept queue drops further SYNs.
        let silent = tokio::net::TcpSocket::new_v4().unwrap();
        silent.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let silent = silent.listen(1).unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(conn) =
            tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(silent_addr)).await
        {
            queued.push(conn.unwrap());
        }

        let addrs = [refusing.local_addr().unwrap(), silent_addr];
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        let err = connect_first_reachable(&addrs, deadline)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("timeout") && err.contains("refused"), "{err}");
    }

    #[tokio::test]
    async fn malformed_donor_host_is_a_donor_error_for_library_callers() {
        // `resolve_settings` refuses such a host; a library caller can still pass it,
        // and `POST /sign` must not blame its client with a `400`.
        let signer = RemoteDonorSigner::new("10.0.0.1:8009", 8009, Duration::from_secs(1));
        let err = signer.sign_nonce(b"nonce", 1, 1, None).await.unwrap_err();
        assert!(matches!(err, SignerError::Donor(_)), "{err:?}");
    }

    #[tokio::test]
    async fn sign_nonce_enforces_shared_deadline_across_phases() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let (acceptor, _) = test_tls_acceptor(&kp);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Each phase waits less than the 150ms total timeout, but combined (210ms)
        // exceeds it. Only a shared deadline fails with a timeout instead of EOF.
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(90)).await;
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut framed = Framed::new(tls, CastCodec);
            let _ = framed.next().await;
            tokio::time::sleep(Duration::from_millis(120)).await;
            drop(framed);
        });

        let signer = RemoteDonorSigner::new(
            addr.ip().to_string(),
            addr.port(),
            Duration::from_millis(150),
        );
        let err = signer
            .sign_nonce(b"0123456789abcdef", 1, 1, None)
            .await
            .expect_err("slow multi-phase donor must exceed shared deadline");
        match err {
            SignerError::Donor(msg) => assert!(
                msg.contains("timeout") || msg.contains("timed out"),
                "unexpected donor error: {msg}"
            ),
            other => panic!("expected SignerError::Donor timeout, got {other:?}"),
        }

        let _ = server.await;
    }
}

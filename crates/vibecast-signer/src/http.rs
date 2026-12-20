//! Loopback HTTP JSON server wrapping [`RemoteDonorSigner`].

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::{Engine, BASE64_STANDARD};
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vibecast_sdk::is_loopback_ip;

use crate::donor::{fetch_donor_tls_cert_der, RemoteDonorSigner};
use crate::error::SignerError;
use crate::keys::{cert_spki_sha256, encode_pem, ensure_key_matches_cert, write_cert_pem_atomic};
use crate::proto::{cert_validity_iso, parse_x509_der, MAX_CHALLENGE_BYTES, MAX_NONCE_BYTES};

const MAX_BODY_BYTES: usize = 65_536;

/// Coordinates concurrent `sync_cert_path` writers using monotonic fetch
/// sequence numbers without holding a lock across donor network I/O so stale
/// snapshots can never overwrite a newer certificate.
#[derive(Debug, Default)]
pub struct CertSyncCoord {
    next_seq: AtomicU64,
    last_written_seq: std::sync::Mutex<u64>,
}

impl CertSyncCoord {
    /// Allocate a sequence number before starting a donor TLS certificate fetch.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Write `cert_der` only if `seq` is strictly newer than the last committed
    /// write. Returns `Ok(Some(updated))` when written, or `Ok(None)` if skipped
    /// as stale.
    pub fn write_if_newer(
        &self,
        seq: u64,
        cert_der: &[u8],
        cert_path: &std::path::Path,
        key_path: Option<&std::path::Path>,
    ) -> Result<Option<bool>, SignerError> {
        let mut last = self
            .last_written_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if seq <= *last {
            return Ok(None);
        }
        let report = write_cert_pem_atomic(cert_der, cert_path, key_path)?;
        *last = seq;
        Ok(Some(report.updated))
    }

    /// Run [`Self::write_if_newer`] on Tokio's blocking pool so disk I/O,
    /// `fsync`, and lock contention never stall async worker threads.
    pub async fn write_if_newer_async(
        self: &Arc<Self>,
        seq: u64,
        cert_der: Vec<u8>,
        cert_path: PathBuf,
        key_path: Option<PathBuf>,
    ) -> Result<Option<bool>, SignerError> {
        let coord = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            coord.write_if_newer(seq, &cert_der, &cert_path, key_path.as_deref())
        })
        .await
        .map_err(|err| SignerError::Donor(format!("cert sync worker failed: {err}")))?
    }
}

/// Shared state for the loopback HTTP signing server.
pub struct HttpAppConfig {
    pub signer: Arc<RemoteDonorSigner>,
    pub sync_cert_path: Option<PathBuf>,
    pub sync_key_path: Option<PathBuf>,
    pub auth_token: Option<String>,
    pub cert_sync: Arc<CertSyncCoord>,
}

impl std::fmt::Debug for HttpAppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpAppConfig")
            .field("donor_host", &self.signer.donor_host)
            .field("donor_port", &self.signer.donor_port)
            .field("sync_cert_path", &self.sync_cert_path)
            .field("sync_key_path", &self.sync_key_path)
            .field("has_auth_token", &self.auth_token.is_some())
            .finish()
    }
}

/// Build the Axum [`Router`] exposing `GET /health`, `GET /identity`, and
/// `POST /sign` with Origin, Host, bearer-token, and body-size enforcement.
pub fn create_router(state: Arc<HttpAppConfig>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/identity", get(identity_handler))
        .route("/sign", post(sign_handler))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_middleware,
        ))
        .with_state(state)
}

/// Spawn a cancellable background task that periodically syncs the donor's
/// live TLS certificate to `sync_cert_path`, using `cert_sync` to avoid stale
/// overwrites without holding a lock across donor network I/O.
pub fn spawn_cert_poller(
    signer: Arc<RemoteDonorSigner>,
    sync_cert_path: PathBuf,
    sync_key_path: Option<PathBuf>,
    interval: Duration,
    cert_sync: Arc<CertSyncCoord>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if interval.is_zero() {
            return;
        }
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // First tick fires immediately; skip it because initial sync runs before bind.
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = async { let _ = shutdown_rx.wait_for(|&stopped| stopped).await; } => {
                    break;
                }
                _ = ticker.tick() => {
                    let seq = cert_sync.next_seq();
                    let fetch_result = tokio::select! {
                        biased;
                        _ = async { let _ = shutdown_rx.wait_for(|&stopped| stopped).await; } => {
                            break;
                        }
                        res = fetch_donor_tls_cert_der(
                            &signer.donor_host,
                            signer.donor_port,
                            signer.timeout,
                        ) => res,
                    };
                    match fetch_result {
                        Ok(cert_der) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            if let Err(err) = cert_sync
                                .write_if_newer_async(
                                    seq,
                                    cert_der,
                                    sync_cert_path.clone(),
                                    sync_key_path.clone(),
                                )
                                .await
                            {
                                tracing::warn!(%err, "background donor TLS cert sync failed");
                            }
                        }
                        Err(err) => {
                            tracing::warn!(%err, "background donor TLS cert sync failed");
                        }
                    }
                }
            }
        }
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
    }
    diff == 0
}

/// Strictly validate an HTTP `Host` header as a loopback literal or `localhost`.
#[must_use]
pub fn is_loopback_host_header(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let host = if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return false;
        };
        if end == 0 {
            return false;
        }
        let inner = &after_bracket[..end];
        let rest = &after_bracket[end + 1..];
        if !rest.is_empty() {
            let Some(port) = rest.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        return inner.parse::<IpAddr>().is_ok_and(is_loopback_ip);
    } else if let Some((h, port)) = trimmed.split_once(':') {
        if port.contains(':') || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        trimmed
    };

    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

async fn security_middleware(
    State(state): State<Arc<HttpAppConfig>>,
    req: Request,
    next: Next,
) -> Response {
    if req.headers().contains_key(header::ORIGIN) {
        return json_error(StatusCode::FORBIDDEN, "browser origin rejected");
    }
    if let Some(host_val) = req.headers().get(header::HOST) {
        let ok = host_val.to_str().is_ok_and(is_loopback_host_header);
        if !ok {
            return json_error(StatusCode::FORBIDDEN, "non-loopback host header rejected");
        }
    }
    if let Some(expected_token) = state.auth_token.as_deref() {
        let authorized = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
            .is_some_and(|(scheme, provided)| {
                scheme == "Bearer"
                    && !provided.is_empty()
                    && constant_time_eq(provided.as_bytes(), expected_token.as_bytes())
            });
        if !authorized {
            let mut resp = json_error(StatusCode::UNAUTHORIZED, "unauthorized");
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return resp;
        }
    }
    next.run(req).await
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn random_nonce_16() -> Result<[u8; 16], SignerError> {
    let mut nonce = [0u8; 16];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| SignerError::Donor("CSPRNG failure generating nonce".into()))?;
    Ok(nonce)
}

fn tls_key_mismatch_response(err: &SignerError) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": "tls_key_mismatch",
            "detail": err.to_string(),
        })),
    )
        .into_response()
}

fn check_key_or_response(cert_der: &[u8], key_path: Option<&std::path::Path>) -> Option<Response> {
    match ensure_key_matches_cert(cert_der, key_path) {
        Ok(()) => None,
        Err(err @ SignerError::TlsKeyMismatch { .. }) => Some(tls_key_mismatch_response(&err)),
        Err(err) => Some(json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            &err.to_string(),
        )),
    }
}

async fn health_handler(State(state): State<Arc<HttpAppConfig>>) -> Response {
    let nonce = match random_nonce_16() {
        Ok(n) => n,
        Err(err) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "ready": false, "error": err.to_string() })),
            )
                .into_response();
        }
    };
    match state.signer.sign_nonce(&nonce, 1, 1, None).await {
        Ok(result) => {
            if let Err(err) =
                ensure_key_matches_cert(&result.tls_cert_der, state.sync_key_path.as_deref())
            {
                let body = match err {
                    SignerError::TlsKeyMismatch { .. } => {
                        json!({ "ready": false, "error": "tls_key_mismatch", "detail": err.to_string() })
                    }
                    other => json!({ "ready": false, "error": other.to_string() }),
                };
                return (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response();
            }
            (
                StatusCode::OK,
                Json(json!({
                    "ready": true,
                    "tls_cert_sha256": result.summary.tls_cert_sha256,
                    "tls_cert_not_after": result.summary.tls_cert_not_after,
                    "client_cert_subject": result.summary.client_cert_subject,
                    "chain_verified": result.summary.chain_verified,
                    "crl_present": result.summary.crl_present,
                    "elapsed_ms": result.elapsed_ms,
                })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "ready": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn identity_handler(State(state): State<Arc<HttpAppConfig>>) -> Response {
    let tls_cert_der = match fetch_donor_tls_cert_der(
        &state.signer.donor_host,
        state.signer.donor_port,
        state.signer.timeout,
    )
    .await
    {
        Ok(der) => der,
        Err(err) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
    };

    let cert = match parse_x509_der(&tls_cert_der, "donor TLS peer certificate") {
        Ok(c) => c,
        Err(err) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
    };

    let cert_sha256 = vibecast_security::sha256_hex(&tls_cert_der);
    let spki_sha256 = match cert_spki_sha256(&tls_cert_der) {
        Ok(s) => s,
        Err(err) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
    };
    let (not_before, not_after) = cert_validity_iso(&cert);

    if let Some(resp) = check_key_or_response(&tls_cert_der, state.sync_key_path.as_deref()) {
        return resp;
    }

    let pem = encode_pem("CERTIFICATE", &tls_cert_der);
    (
        StatusCode::OK,
        Json(json!({
            "tls_cert_pem": pem,
            "tls_cert_sha256": cert_sha256,
            "subject_public_key_sha256": spki_sha256,
            "not_before": not_before,
            "not_after": not_after,
        })),
    )
        .into_response()
}

fn decode_b64_bounded(val: &Value, label: &str, max_bytes: usize) -> Result<Vec<u8>, SignerError> {
    let s = val
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= max_bytes * 2)
        .ok_or_else(|| SignerError::BadRequest(format!("invalid {label}")))?;
    let raw = BASE64_STANDARD
        .decode(s)
        .map_err(|_| SignerError::BadRequest(format!("invalid base64 in {label}")))?;
    if raw.is_empty() || raw.len() > max_bytes {
        return Err(SignerError::BadRequest(format!("invalid {label} length")));
    }
    Ok(raw)
}

fn parse_strict_i32(val: &Value, field: &str) -> Result<i32, SignerError> {
    // `serde_json::Value::as_i64` returns None for booleans, floats, and strings.
    let n = val
        .as_i64()
        .ok_or_else(|| SignerError::BadRequest(format!("{field} must be an integer")))?;
    i32::try_from(n).map_err(|_| SignerError::BadRequest(format!("{field} is out of range")))
}

async fn sign_handler(State(state): State<Arc<HttpAppConfig>>, body: Bytes) -> Response {
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "JSON body required"),
    };
    let Some(obj) = parsed.as_object() else {
        return json_error(StatusCode::BAD_REQUEST, "JSON object required");
    };

    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "challenge_b64"
                | "nonce_b64"
                | "signature_algorithm"
                | "hash_algorithm"
                | "expected_tls_cert_sha256"
        ) {
            return json_error(StatusCode::BAD_REQUEST, "unknown field");
        }
    }

    let has_challenge = obj.contains_key("challenge_b64");
    let has_nonce = obj.contains_key("nonce_b64");
    if has_challenge == has_nonce {
        return json_error(
            StatusCode::BAD_REQUEST,
            "supply exactly one of challenge_b64 or nonce_b64",
        );
    }

    let expected_sha256: Option<String> = match obj.get("expected_tls_cert_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Some(s.clone())
        }
        Some(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "expected_tls_cert_sha256 must be 64 hex chars",
            );
        }
    };

    let fetch_seq = state.cert_sync.next_seq();
    let sign_result = if has_challenge {
        if obj.contains_key("signature_algorithm") || obj.contains_key("hash_algorithm") {
            return json_error(
                StatusCode::BAD_REQUEST,
                "algorithms apply only with nonce_b64",
            );
        }
        let challenge_bytes =
            match decode_b64_bounded(&obj["challenge_b64"], "challenge_b64", MAX_CHALLENGE_BYTES) {
                Ok(b) => b,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
            };
        state
            .signer
            .sign_challenge(&challenge_bytes, expected_sha256.as_deref())
            .await
    } else {
        let nonce_bytes = match decode_b64_bounded(&obj["nonce_b64"], "nonce_b64", MAX_NONCE_BYTES)
        {
            Ok(b) => b,
            Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
        };
        let sig_alg = match obj.get("signature_algorithm") {
            Some(v) => match parse_strict_i32(v, "signature_algorithm") {
                Ok(n) => n,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
            },
            None => 1,
        };
        let hash_alg = match obj.get("hash_algorithm") {
            Some(v) => match parse_strict_i32(v, "hash_algorithm") {
                Ok(n) => n,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
            },
            None => 1,
        };
        state
            .signer
            .sign_nonce(&nonce_bytes, sig_alg, hash_alg, expected_sha256.as_deref())
            .await
    };

    match sign_result {
        Ok(result) => {
            if let Some(resp) =
                check_key_or_response(&result.tls_cert_der, state.sync_key_path.as_deref())
            {
                return resp;
            }
            let response_b64 = BASE64_STANDARD.encode(&result.device_auth_response);
            let s = result.summary;
            (
                StatusCode::OK,
                Json(json!({
                    "response_b64": response_b64,
                    "tls_cert_sha256": s.tls_cert_sha256,
                    "tls_cert_not_before": s.tls_cert_not_before,
                    "tls_cert_not_after": s.tls_cert_not_after,
                    "client_cert_sha256": s.client_cert_sha256,
                    "client_cert_subject": s.client_cert_subject,
                    "intermediate_count": s.intermediate_count,
                    "sender_nonce_matched": s.sender_nonce_matched,
                    "signature_verified": s.signature_verified,
                    "chain_verified": s.chain_verified,
                    "crl_present": s.crl_present,
                    "crl_bytes": s.crl_bytes,
                    "elapsed_ms": result.elapsed_ms,
                })),
            )
                .into_response()
        }
        Err(SignerError::BadRequest(msg)) => json_error(StatusCode::BAD_REQUEST, &msg),
        Err(SignerError::TlsCertRotated {
            expected_sha256,
            actual_sha256,
            not_before,
            not_after,
            tls_cert_der,
        }) => {
            if let Some(resp) = check_key_or_response(&tls_cert_der, state.sync_key_path.as_deref())
            {
                return resp;
            }
            let mut cert_synced = false;
            if let Some(sync_cert_path) = state.sync_cert_path.as_deref() {
                if !tls_cert_der.is_empty() {
                    match state
                        .cert_sync
                        .write_if_newer_async(
                            fetch_seq,
                            tls_cert_der,
                            sync_cert_path.to_path_buf(),
                            None,
                        )
                        .await
                    {
                        Ok(Some(updated)) => cert_synced = updated,
                        Ok(None) => cert_synced = false,
                        Err(err @ SignerError::TlsKeyMismatch { .. }) => {
                            return tls_key_mismatch_response(&err);
                        }
                        Err(err) => {
                            return json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string());
                        }
                    }
                }
            }
            (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "tls_cert_rotated",
                    "expected_sha256": expected_sha256,
                    "actual_sha256": actual_sha256,
                    "not_before": not_before,
                    "not_after": not_after,
                    "cert_synced": cert_synced,
                })),
            )
                .into_response()
        }
        Err(err) => json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_loopback_validation() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:8011",
            "127.0.0.2:8080",
            "localhost",
            "localhost:8011",
            "LOCALHOST:8011",
            "[::1]",
            "[::1]:8011",
        ] {
            assert!(is_loopback_host_header(ok), "expected loopback: {ok}");
        }
        for bad in [
            "",
            "evil.com",
            "evil.com:8011",
            "127.0.0.1.evil.com",
            "192.168.1.1:8011",
            "[::1",
            "[::1]extra",
            "[::1]:abc",
            "127.0.0.1:",
            "127.0.0.1:80:80",
            "foo.localhost:8011",
        ] {
            assert!(!is_loopback_host_header(bad), "expected reject: {bad}");
        }
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    #[test]
    fn cert_sync_coord_skips_stale_writes_and_preserves_order() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("donor.cert.pem");
        let make_der = |cn: &str| {
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
            params.self_signed(&kp).unwrap().der().to_vec()
        };
        let cert_v1 = make_der("v1");
        let cert_v2 = make_der("v2");

        let coord = CertSyncCoord::default();
        let s1 = coord.next_seq();
        let s2 = coord.next_seq();
        assert!(s2 > s1);

        // Newer fetch commits first.
        assert_eq!(
            coord
                .write_if_newer(s2, &cert_v2, &cert_path, None)
                .unwrap(),
            Some(true)
        );
        // Delayed older fetch is skipped without overwriting cert_v2.
        assert_eq!(
            coord
                .write_if_newer(s1, &cert_v1, &cert_path, None)
                .unwrap(),
            None
        );
        let expected_v2 = encode_pem("CERTIFICATE", &cert_v2);
        assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), expected_v2);
    }

    #[tokio::test]
    async fn cert_sync_coord_write_if_newer_async_skips_stale() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("donor.cert.pem");
        let make_der = |cn: &str| {
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
            params.self_signed(&kp).unwrap().der().to_vec()
        };
        let cert_v1 = make_der("async-v1");
        let cert_v2 = make_der("async-v2");

        let coord = Arc::new(CertSyncCoord::default());
        let s1 = coord.next_seq();
        let s2 = coord.next_seq();
        assert_eq!(
            coord
                .write_if_newer_async(s2, cert_v2.clone(), cert_path.clone(), None)
                .await
                .unwrap(),
            Some(true)
        );
        assert_eq!(
            coord
                .write_if_newer_async(s1, cert_v1, cert_path.clone(), None)
                .await
                .unwrap(),
            None
        );
        let expected_v2 = encode_pem("CERTIFICATE", &cert_v2);
        assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), expected_v2);
    }

    #[tokio::test]
    async fn spawn_cert_poller_cancels_inflight_fetch_on_shutdown() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let stall_task = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                let _ = accepted_tx.send(());
                // Hold socket open without replying so TLS handshake stalls.
                std::future::pending::<()>().await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let signer = Arc::new(RemoteDonorSigner::new(
            addr.ip().to_string(),
            addr.port(),
            Duration::from_secs(30),
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let poller = spawn_cert_poller(
            signer,
            dir.path().join("donor.cert.pem"),
            None,
            Duration::from_millis(20),
            Arc::new(CertSyncCoord::default()),
            shutdown_rx,
        );

        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("poller connected to stalling donor")
            .unwrap();
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), poller)
            .await
            .expect("poller exited promptly on shutdown")
            .unwrap();
        stall_task.abort();
    }
}

//! Loopback HTTP JSON server wrapping [`RemoteDonorSigner`].

use std::net::IpAddr;
use std::path::PathBuf;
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
use vibecast_security::sha256_hex;

use crate::donor::{fetch_donor_tls_cert_der, sync_cert_pem_from_donor, RemoteDonorSigner};
use crate::error::SignerError;
use crate::keys::{encode_pem, key_spki_sha256, write_cert_pem_atomic};
use crate::proto::{cert_validity_iso, parse_x509_der, MAX_CHALLENGE_BYTES, MAX_NONCE_BYTES};

const MAX_BODY_BYTES: usize = 65_536;

/// Shared state for the loopback HTTP signing server.
pub struct HttpAppConfig {
    pub signer: Arc<RemoteDonorSigner>,
    pub sync_cert_path: Option<PathBuf>,
    pub sync_key_path: Option<PathBuf>,
    pub auth_token: Option<String>,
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
/// live TLS certificate to `sync_cert_path`.
pub fn spawn_cert_poller(
    signer: Arc<RemoteDonorSigner>,
    sync_cert_path: PathBuf,
    sync_key_path: Option<PathBuf>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        // First tick fires immediately; skip it because initial sync runs before bind.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(err) = sync_cert_pem_from_donor(
                        &signer.donor_host,
                        signer.donor_port,
                        &sync_cert_path,
                        sync_key_path.as_deref(),
                        signer.timeout,
                    ).await {
                        tracing::warn!(%err, "background donor TLS cert sync failed");
                    }
                }
                _ = async { let _ = shutdown_rx.wait_for(|&stopped| stopped).await; } => {
                    break;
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
        Ok(result) => (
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
            .into_response(),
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

    let cert_sha256 = sha256_hex(&tls_cert_der);
    let spki_sha256 = sha256_hex(cert.public_key().raw);
    let (not_before, not_after) = cert_validity_iso(&cert);

    if let Some(key_path) = state.sync_key_path.as_deref() {
        let expected_spki = match key_spki_sha256(key_path) {
            Ok(s) => s,
            Err(err) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
        };
        if spki_sha256 != expected_spki {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "error": "tls_key_mismatch",
                    "detail": format!(
                        "donor TLS cert public key ({spki_sha256}) does not match local key ({expected_spki})"
                    ),
                })),
            )
                .into_response();
        }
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
            let mut cert_synced = false;
            if let Some(sync_cert_path) = state.sync_cert_path.as_deref() {
                if !tls_cert_der.is_empty() {
                    match write_cert_pem_atomic(
                        &tls_cert_der,
                        sync_cert_path,
                        state.sync_key_path.as_deref(),
                    ) {
                        Ok(info) => cert_synced = info.updated,
                        Err(err @ SignerError::TlsKeyMismatch { .. }) => {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({
                                    "error": "tls_key_mismatch",
                                    "detail": err.to_string(),
                                })),
                            )
                                .into_response();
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
}

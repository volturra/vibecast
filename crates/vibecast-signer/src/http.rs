//! Loopback HTTP JSON server wrapping [`RemoteDonorSigner`].

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::{Engine, BASE64_STANDARD};
use serde_json::{json, Value};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use vibecast_net::is_loopback_host_str;
use vibecast_proto::{HashAlgorithm, SignatureAlgorithm};

use crate::donor::{fetch_donor_tls_cert_der, RemoteDonorSigner};
use crate::error::SignerError;
use crate::keys::{cert_spki_sha256, encode_pem, key_spki_sha256_bytes, write_cert_pem_atomic};
use crate::proto::{cert_validity_iso, parse_x509_der, MAX_CHALLENGE_BYTES, MAX_NONCE_BYTES};

const MAX_BODY_BYTES: usize = 65_536;
const DEFAULT_MAX_CONCURRENT_DONOR_OPS: usize = 8;
const MAX_KEY_SPKI_CACHE_ENTRIES: usize = 16;

/// Coordinates concurrent `sync_cert_path` writers using monotonic fetch
/// sequence numbers without holding a lock across donor network I/O so stale
/// snapshots can never overwrite a newer certificate. Tracks ordering
/// independently per `cert_path`.
#[derive(Debug, Default)]
pub struct CertSyncCoord {
    next_seq: AtomicU64,
    last_written_seq: std::sync::Mutex<HashMap<PathBuf, u64>>,
}

impl CertSyncCoord {
    /// Allocate a sequence number before starting a donor TLS certificate fetch.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Write `cert_der` only if `seq` is strictly newer than the last committed
    /// write for `cert_path`. Returns `Ok(Some(updated))` when written, or
    /// `Ok(None)` if skipped as stale.
    pub fn write_if_newer(
        &self,
        seq: u64,
        cert_der: &[u8],
        cert_path: &Path,
        key_path: Option<&Path>,
    ) -> Result<Option<bool>, SignerError> {
        let mut last_by_path = self
            .last_written_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&last) = last_by_path.get(cert_path) {
            if seq <= last {
                return Ok(None);
            }
        }
        let report = write_cert_pem_atomic(cert_der, cert_path, key_path)?;
        last_by_path.insert(cert_path.to_path_buf(), seq);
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyFileStamp {
    modified: SystemTime,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl KeyFileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        let modified = meta.modified().ok()?;
        let len = meta.len();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                modified,
                len,
                dev: meta.dev(),
                ino: meta.ino(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self { modified, len })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedKeySpki {
    stamp: KeyFileStamp,
    spki_sha256: String,
}

#[derive(Debug, Default)]
struct KeySpkiCache {
    entries: std::sync::Mutex<HashMap<PathBuf, CachedKeySpki>>,
}

impl KeySpkiCache {
    fn get_or_load(&self, key_path: &Path) -> Result<String, SignerError> {
        let mut file = std::fs::File::open(key_path).map_err(|e| {
            SignerError::Donor(format!("failed to load local TLS private key: {e}"))
        })?;
        let meta = file.metadata().map_err(|e| {
            SignerError::Donor(format!("failed to load local TLS private key: {e}"))
        })?;
        let stamp = KeyFileStamp::from_metadata(&meta);

        if let Some(ref stamp) = stamp {
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = entries.get(key_path) {
                if &cached.stamp == stamp {
                    return Ok(cached.spki_sha256.clone());
                }
            }
        }

        let mut key_bytes = Vec::new();
        file.read_to_end(&mut key_bytes).map_err(|e| {
            SignerError::Donor(format!("failed to load local TLS private key: {e}"))
        })?;
        let spki_sha256 = key_spki_sha256_bytes(&key_bytes)?;
        if let Some(stamp) = stamp {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if entries.len() >= MAX_KEY_SPKI_CACHE_ENTRIES && !entries.contains_key(key_path) {
                entries.clear();
            }
            entries.insert(
                key_path.to_path_buf(),
                CachedKeySpki {
                    stamp,
                    spki_sha256: spki_sha256.clone(),
                },
            );
        }
        Ok(spki_sha256)
    }
}

struct RouterState {
    config: Arc<HttpAppConfig>,
    donor_semaphore: Arc<Semaphore>,
    key_spki_cache: Arc<KeySpkiCache>,
}

fn create_router_with_state(router_state: Arc<RouterState>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/identity", get(identity_handler))
        .route("/sign", post(sign_handler))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&router_state),
            security_middleware,
        ))
        .with_state(router_state)
}

/// Build the Axum [`Router`] exposing `GET /health`, `GET /identity`, and
/// `POST /sign` with Origin, Host, bearer-token, and body-size enforcement.
pub fn create_router(state: Arc<HttpAppConfig>) -> Router {
    let router_state = Arc::new(RouterState {
        config: state,
        donor_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_DONOR_OPS)),
        key_spki_cache: Arc::new(KeySpkiCache::default()),
    });
    create_router_with_state(router_state)
}

/// Spawn a cancellable background task that periodically syncs the donor's
/// live TLS certificate to `sync_cert_path`, using `cert_sync` to avoid stale
/// overwrites without holding a lock across donor network I/O.
///
/// Skips the first immediate [`tokio::time::interval`] tick so the first poll
/// fires after `interval` (assuming the caller ran the initial sync before bind).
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
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Strictly validate an HTTP `Host` header as a loopback literal, `localhost`,
/// or `*.localhost` (with optional single trailing root dot on hostnames).
#[must_use]
pub fn is_loopback_host_header(raw: &str) -> bool {
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if raw.starts_with('[') {
        let Some(end) = raw.find(']') else {
            return false;
        };
        let host = &raw[..=end];
        let rest = &raw[end + 1..];
        if !rest.is_empty() {
            let Some(port) = rest.strip_prefix(':') else {
                return false;
            };
            if !is_valid_port(port) {
                return false;
            }
        }
        return is_loopback_host_str(host);
    }
    let host = if let Some((h, port)) = raw.split_once(':') {
        if !is_valid_port(port) {
            return false;
        }
        h
    } else {
        raw
    };
    if host.starts_with('[') || host.ends_with(']') {
        return false;
    }
    is_loopback_host_str(host)
}

async fn security_middleware(
    State(state): State<Arc<RouterState>>,
    req: Request,
    next: Next,
) -> Response {
    if req.headers().contains_key(header::ORIGIN) {
        return json_error(StatusCode::FORBIDDEN, "browser origin rejected");
    }
    let mut hosts = req.headers().get_all(header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(host_val), None) => {
            if !host_val.to_str().is_ok_and(is_loopback_host_header) {
                return json_error(StatusCode::FORBIDDEN, "non-loopback host header rejected");
            }
        }
        _ => {
            return json_error(
                StatusCode::FORBIDDEN,
                "missing or duplicate host header rejected",
            );
        }
    }
    if let Some(expected_token) = state.config.auth_token.as_deref() {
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
    json_error_with_ready(status, message, false)
}

fn json_error_with_ready(status: StatusCode, message: &str, include_ready: bool) -> Response {
    let body = if include_ready {
        json!({ "ready": false, "error": message })
    } else {
        json!({ "error": message })
    };
    (status, Json(body)).into_response()
}

fn acquire_donor_permit(
    semaphore: &Arc<Semaphore>,
    include_ready: bool,
) -> Result<OwnedSemaphorePermit, Box<Response>> {
    Arc::clone(semaphore).try_acquire_owned().map_err(|_| {
        Box::new(json_error_with_ready(
            StatusCode::SERVICE_UNAVAILABLE,
            "donor busy",
            include_ready,
        ))
    })
}

pub(crate) fn random_nonce_16() -> Result<[u8; 16], SignerError> {
    let mut nonce = [0u8; 16];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| SignerError::Donor("CSPRNG failure generating nonce".into()))?;
    Ok(nonce)
}

fn tls_key_mismatch_response(err: &SignerError, include_ready: bool) -> Response {
    let body = if include_ready {
        json!({
            "ready": false,
            "error": "tls_key_mismatch",
            "detail": err.to_string(),
        })
    } else {
        json!({
            "error": "tls_key_mismatch",
            "detail": err.to_string(),
        })
    };
    (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
}

fn key_check_error_response(err: &SignerError, include_ready: bool) -> Response {
    match err {
        SignerError::TlsKeyMismatch { .. } => tls_key_mismatch_response(err, include_ready),
        other => json_error_with_ready(
            StatusCode::SERVICE_UNAVAILABLE,
            &other.to_string(),
            include_ready,
        ),
    }
}

async fn check_key_spki_or_response_cached(
    cache: &Arc<KeySpkiCache>,
    actual_spki: &str,
    key_path: &Path,
    include_ready: bool,
) -> Option<Response> {
    let cache = Arc::clone(cache);
    let key_path = key_path.to_path_buf();
    let actual_spki = actual_spki.to_owned();
    let res = tokio::task::spawn_blocking(move || {
        let expected_spki = cache.get_or_load(&key_path)?;
        if actual_spki != expected_spki {
            return Err(SignerError::TlsKeyMismatch {
                expected_spki,
                actual_spki,
            });
        }
        Ok(())
    })
    .await;
    match res {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(key_check_error_response(&err, include_ready)),
        Err(join_err) => Some(json_error_with_ready(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("key check worker failed: {join_err}"),
            include_ready,
        )),
    }
}

async fn check_key_or_response_cached(
    cache: &Arc<KeySpkiCache>,
    cert_der: &[u8],
    key_path: &Path,
    include_ready: bool,
) -> Option<Response> {
    let actual_spki = match cert_spki_sha256(cert_der) {
        Ok(s) => s,
        Err(err) => return Some(key_check_error_response(&err, include_ready)),
    };
    check_key_spki_or_response_cached(cache, &actual_spki, key_path, include_ready).await
}

async fn health_handler(State(state): State<Arc<RouterState>>) -> Response {
    let nonce = match random_nonce_16() {
        Ok(n) => n,
        Err(err) => {
            return json_error_with_ready(StatusCode::SERVICE_UNAVAILABLE, &err.to_string(), true);
        }
    };
    let donor_permit = match acquire_donor_permit(&state.donor_semaphore, true) {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let sign_result = state
        .config
        .signer
        .sign_nonce(
            &nonce,
            SignatureAlgorithm::RsassaPkcs1v15 as i32,
            HashAlgorithm::Sha256 as i32,
            None,
        )
        .await;
    drop(donor_permit);
    match sign_result {
        Ok(result) => {
            if let Some(key_path) = state.config.sync_key_path.as_deref() {
                if let Some(resp) = check_key_or_response_cached(
                    &state.key_spki_cache,
                    &result.tls_cert_der,
                    key_path,
                    true,
                )
                .await
                {
                    return resp;
                }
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
        Err(err) => json_error_with_ready(StatusCode::SERVICE_UNAVAILABLE, &err.to_string(), true),
    }
}

async fn identity_handler(State(state): State<Arc<RouterState>>) -> Response {
    let donor_permit = match acquire_donor_permit(&state.donor_semaphore, false) {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let fetch_result = fetch_donor_tls_cert_der(
        &state.config.signer.donor_host,
        state.config.signer.donor_port,
        state.config.signer.timeout,
    )
    .await;
    drop(donor_permit);
    let tls_cert_der = match fetch_result {
        Ok(der) => der,
        Err(err) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
    };

    let cert = match parse_x509_der(&tls_cert_der, "donor TLS peer certificate") {
        Ok(c) => c,
        Err(err) => return json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
    };

    let cert_sha256 = vibecast_security::sha256_hex(&tls_cert_der);
    let spki_sha256 = vibecast_security::sha256_hex(cert.public_key().raw);
    let (not_before, not_after) = cert_validity_iso(&cert);

    if let Some(key_path) = state.config.sync_key_path.as_deref() {
        if let Some(resp) =
            check_key_spki_or_response_cached(&state.key_spki_cache, &spki_sha256, key_path, false)
                .await
        {
            return resp;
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

enum SignInput {
    Challenge(Vec<u8>),
    Nonce {
        nonce: Vec<u8>,
        sig_alg: i32,
        hash_alg: i32,
    },
}

async fn sign_handler(State(state): State<Arc<RouterState>>, body: Bytes) -> Response {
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

    let sign_input = if has_challenge {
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
        SignInput::Challenge(challenge_bytes)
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
            None => SignatureAlgorithm::RsassaPkcs1v15 as i32,
        };
        let hash_alg = match obj.get("hash_algorithm") {
            Some(v) => match parse_strict_i32(v, "hash_algorithm") {
                Ok(n) => n,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
            },
            None => HashAlgorithm::Sha256 as i32,
        };
        SignInput::Nonce {
            nonce: nonce_bytes,
            sig_alg,
            hash_alg,
        }
    };

    let donor_permit = match acquire_donor_permit(&state.donor_semaphore, false) {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let fetch_seq = state.config.cert_sync.next_seq();
    let sign_result = match sign_input {
        SignInput::Challenge(challenge_bytes) => {
            state
                .config
                .signer
                .sign_challenge(&challenge_bytes, expected_sha256.as_deref())
                .await
        }
        SignInput::Nonce {
            nonce,
            sig_alg,
            hash_alg,
        } => {
            state
                .config
                .signer
                .sign_nonce(&nonce, sig_alg, hash_alg, expected_sha256.as_deref())
                .await
        }
    };
    drop(donor_permit);

    match sign_result {
        Ok(result) => {
            if let Some(key_path) = state.config.sync_key_path.as_deref() {
                if let Some(resp) = check_key_or_response_cached(
                    &state.key_spki_cache,
                    &result.tls_cert_der,
                    key_path,
                    false,
                )
                .await
                {
                    return resp;
                }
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
            let key_path = state.config.sync_key_path.as_deref();
            let mut cert_synced = false;
            let mut fallback_cert_der: Option<Vec<u8>> = None;
            if let Some(sync_cert_path) = state.config.sync_cert_path.as_deref() {
                if !tls_cert_der.is_empty() {
                    let der_for_fallback = key_path.map(|_| tls_cert_der.clone());
                    match state
                        .config
                        .cert_sync
                        .write_if_newer_async(
                            fetch_seq,
                            tls_cert_der,
                            sync_cert_path.to_path_buf(),
                            state.config.sync_key_path.clone(),
                        )
                        .await
                    {
                        Ok(Some(updated)) => {
                            cert_synced = updated;
                        }
                        Ok(None) => {
                            fallback_cert_der = der_for_fallback;
                        }
                        Err(err @ SignerError::TlsKeyMismatch { .. }) => {
                            return tls_key_mismatch_response(&err, false);
                        }
                        Err(err) => {
                            return json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string());
                        }
                    }
                } else {
                    fallback_cert_der = key_path.map(|_| tls_cert_der);
                }
            } else {
                fallback_cert_der = key_path.map(|_| tls_cert_der);
            }
            if let (Some(cert_der), Some(kp)) = (fallback_cert_der, key_path) {
                if let Some(resp) =
                    check_key_or_response_cached(&state.key_spki_cache, &cert_der, kp, false).await
                {
                    return resp;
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_test_cert_der(cn: &str) -> Vec<u8> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.self_signed(&kp).unwrap().der().to_vec()
    }

    fn assert_cert_pem_eq(cert_path: &Path, expected_der: &[u8]) {
        assert_eq!(
            std::fs::read_to_string(cert_path).unwrap(),
            encode_pem("CERTIFICATE", expected_der)
        );
    }

    fn test_http_config() -> Arc<HttpAppConfig> {
        Arc::new(HttpAppConfig {
            signer: Arc::new(RemoteDonorSigner::new(
                "127.0.0.1",
                1,
                Duration::from_secs(1),
            )),
            sync_cert_path: None,
            sync_key_path: None,
            auth_token: None,
            cert_sync: Arc::new(CertSyncCoord::default()),
        })
    }

    async fn send_raw_http(addr: std::net::SocketAddr, request: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[test]
    fn host_header_loopback_validation() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:1",
            "127.0.0.1:8011",
            "127.0.0.1:65535",
            "127.0.0.2:8080",
            "localhost",
            "localhost:8011",
            "localhost.:8011",
            "LOCALHOST:8011",
            "sub.localhost:8011",
            "sub.localhost.:8011",
            "foo.localhost:8011",
            "[::1]",
            "[::1]:1",
            "[::1]:8011",
            "[::1]:65535",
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
            "[::1]:0",
            "[::1]:65536",
            "[::1]:99999",
            "[::1]:08011",
            "[::1]:+8011",
            "[::1].:8011",
            "[localhost]:8011",
            "[127.0.0.1]:8011",
            "127.0.0.1.:8011",
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:99999",
            "127.0.0.1:08011",
            "127.0.0.1:+8011",
            "127.0.0.1:80:80",
            "localhost..:8011",
            ".localhost:8011",
            "foo..localhost:8011",
            " localhost:8011",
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
        let cert_v1 = make_test_cert_der("v1");
        let cert_v2 = make_test_cert_der("v2");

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
        assert_cert_pem_eq(&cert_path, &cert_v2);
    }

    #[test]
    fn cert_sync_coord_tracks_paths_independently() {
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.cert.pem");
        let path_b = dir.path().join("b.cert.pem");
        let cert_a_new = make_test_cert_der("a-new");
        let cert_a_old = make_test_cert_der("a-old");
        let cert_b = make_test_cert_der("b");

        let coord = CertSyncCoord::default();
        let s1 = coord.next_seq();
        let s2 = coord.next_seq();
        let s3 = coord.next_seq();

        assert_eq!(
            coord
                .write_if_newer(s3, &cert_a_new, &path_a, None)
                .unwrap(),
            Some(true)
        );
        // Stale for path_a.
        assert_eq!(
            coord
                .write_if_newer(s2, &cert_a_old, &path_a, None)
                .unwrap(),
            None
        );
        // Lower seq must still succeed for distinct path_b.
        assert_eq!(
            coord.write_if_newer(s1, &cert_b, &path_b, None).unwrap(),
            Some(true)
        );
        assert_cert_pem_eq(&path_a, &cert_a_new);
        assert_cert_pem_eq(&path_b, &cert_b);
    }

    #[tokio::test]
    async fn cert_sync_coord_write_if_newer_async_skips_stale() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("donor.cert.pem");
        let cert_v1 = make_test_cert_der("async-v1");
        let cert_v2 = make_test_cert_der("async-v2");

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
        assert_cert_pem_eq(&cert_path, &cert_v2);
    }

    #[tokio::test]
    async fn security_middleware_rejects_missing_and_duplicate_host_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, create_router(test_http_config()))
                .await
                .unwrap();
        });

        let missing_resp =
            send_raw_http(addr, "GET /health HTTP/1.1\r\nConnection: close\r\n\r\n").await;
        assert!(
            missing_resp.starts_with("HTTP/1.1 403"),
            "expected 403 for missing Host, got: {missing_resp}"
        );

        let dup_same_resp = send_raw_http(
            addr,
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:8011\r\nHost: 127.0.0.1:8011\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            dup_same_resp.starts_with("HTTP/1.1 403"),
            "expected 403 for duplicate Host, got: {dup_same_resp}"
        );

        let dup_mixed_resp = send_raw_http(
            addr,
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:8011\r\nHost: evil.com:8011\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            dup_mixed_resp.starts_with("HTTP/1.1 403"),
            "expected 403 for duplicate mixed Host, got: {dup_mixed_resp}"
        );

        server.abort();
    }

    #[test]
    fn key_spki_cache_hits_invalidates_and_stays_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let cache = KeySpkiCache::default();
        let key_path = dir.path().join("device.key.pem");

        let kp1 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        std::fs::write(&key_path, kp1.serialize_pem()).unwrap();
        let spki1 = cache.get_or_load(&key_path).unwrap();
        assert_eq!(cache.entries.lock().unwrap().len(), 1);

        // Replace cached value with a sentinel for identical file stamp to
        // deterministically verify cache hit without sleeping.
        {
            let mut entries = cache.entries.lock().unwrap();
            entries.get_mut(&key_path).unwrap().spki_sha256 = "sentinel-hit".into();
        }
        assert_eq!(cache.get_or_load(&key_path).unwrap(), "sentinel-hit");

        // Atomically replace key with a different key of the exact same byte
        // length (without sleeping or altering length) and confirm invalidation
        // via Unix file identity (dev/ino/ctime).
        let kp2 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pem1 = kp1.serialize_pem();
        let pem2 = kp2.serialize_pem();
        assert_eq!(pem1.len(), pem2.len());
        crate::keys::write_bytes_atomic(&key_path, pem2.as_bytes(), 0o600).unwrap();
        let expected_spki2 = crate::keys::key_spki_sha256(&key_path).unwrap();
        assert_ne!(expected_spki2, spki1);
        assert_eq!(cache.get_or_load(&key_path).unwrap(), expected_spki2);

        // Verify permission revocation fails instead of serving a cached entry
        // (skipped when running as root, which bypasses mode 0o000).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let orig_mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let opened = std::fs::File::open(&key_path);
            if opened.is_err() {
                let err = cache.get_or_load(&key_path).unwrap_err();
                assert!(matches!(err, SignerError::Donor(_)));
            }
            drop(opened);
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(orig_mode))
                .unwrap();
            assert_eq!(cache.get_or_load(&key_path).unwrap(), expected_spki2);
        }

        // Verify cache remains bounded at <= MAX_KEY_SPKI_CACHE_ENTRIES.
        for i in 0..(MAX_KEY_SPKI_CACHE_ENTRIES + 4) {
            let p = dir.path().join(format!("k-{i}.pem"));
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            std::fs::write(&p, kp.serialize_pem()).unwrap();
            let _ = cache.get_or_load(&p).unwrap();
            assert!(cache.entries.lock().unwrap().len() <= MAX_KEY_SPKI_CACHE_ENTRIES);
        }
    }

    #[tokio::test]
    async fn donor_semaphore_saturation_returns_503_without_deadlocking() {
        let router_state = Arc::new(RouterState {
            config: test_http_config(),
            donor_semaphore: Arc::new(Semaphore::new(1)),
            key_spki_cache: Arc::new(KeySpkiCache::default()),
        });
        let held = Arc::clone(&router_state.donor_semaphore)
            .try_acquire_owned()
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = create_router_with_state(Arc::clone(&router_state));
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let host = format!("127.0.0.1:{}", addr.port());
        let health_resp = send_raw_http(
            addr,
            &format!("GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(health_resp.starts_with("HTTP/1.1 503"), "{health_resp}");
        assert!(health_resp.contains("\"donor busy\""), "{health_resp}");
        assert!(health_resp.contains("\"ready\":false"), "{health_resp}");

        let identity_resp = send_raw_http(
            addr,
            &format!("GET /identity HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(identity_resp.starts_with("HTTP/1.1 503"), "{identity_resp}");
        assert!(identity_resp.contains("\"donor busy\""), "{identity_resp}");

        let sign_body = r#"{"nonce_b64":"AQIDBA=="}"#;
        let sign_resp = send_raw_http(
            addr,
            &format!(
                "POST /sign HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sign_body}",
                sign_body.len()
            ),
        )
        .await;
        assert!(sign_resp.starts_with("HTTP/1.1 503"), "{sign_resp}");
        assert!(sign_resp.contains("\"donor busy\""), "{sign_resp}");

        drop(held);
        assert_eq!(router_state.donor_semaphore.available_permits(), 1);
        server.abort();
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

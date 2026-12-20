//! Loopback HTTP JSON server wrapping [`RemoteDonorSigner`].

use std::collections::HashMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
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
use crate::keys::{
    cert_spki_sha256, encode_pem, key_spki_sha256_bytes, write_cert_pem_atomic_with_expected_spki,
};
use crate::proto::{
    cert_validity_iso, parse_x509_der, random_nonce_16, MAX_CHALLENGE_BYTES, MAX_NONCE_BYTES,
};

const MAX_BODY_BYTES: usize = 65_536;
const MAX_KEY_SPKI_CACHE_ENTRIES: usize = 16;
const MAX_COORD_PATHS: usize = 64;
const DEFAULT_MAX_CONCURRENT_DONOR_OPS: usize = 8;

enum CertWriteOutcome {
    Written(bool),
    Stale(Vec<u8>),
}

/// Normalize `path` for coordinator keying: canonicalize when possible, or
/// canonicalize the longest existing ancestor and clean `.`/`..` lexically.
fn normalize_coord_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut comps: Vec<Component<'_>> = abs.components().collect();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while matches!(
        comps.last(),
        Some(Component::Normal(_) | Component::CurDir | Component::ParentDir)
    ) {
        let prefix: PathBuf = comps.iter().collect();
        if let Ok(canon) = std::fs::canonicalize(&prefix) {
            let mut out = canon;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return clean_lexical_path(&out);
        }
        let comp = comps.pop().expect("loop condition ensures non-empty");
        suffix.push(comp.as_os_str().to_os_string());
    }
    clean_lexical_path(&abs)
}

fn clean_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[derive(Debug, Default)]
struct CoordMap {
    entries: HashMap<PathBuf, Arc<std::sync::Mutex<u64>>>,
    evicted_max_seq: u64,
}

/// Coordinates concurrent `sync_cert_path` writers using monotonic fetch
/// sequence numbers without holding a lock across donor network I/O so stale
/// snapshots can never overwrite a newer certificate. Also owns the shared
/// donor concurrency semaphore used by HTTP handlers and `spawn_cert_poller`.
///
/// Tracks ordering independently per normalized `cert_path` (canonicalized
/// when existing, or longest existing ancestor plus lexical cleanup otherwise)
/// with a per-path mutex held across disk I/O outside the map lock. Prunes idle
/// entries (`Arc::get_mut` succeeds) once the map reaches `MAX_COORD_PATHS`
/// (64), raises a conservative evicted high-water mark so delayed writes for
/// evicted paths can never overwrite newer certificates, and never evicts
/// active concurrent paths mid-flight.
#[derive(Debug)]
pub struct CertSyncCoord {
    next_seq: AtomicU64,
    last_written_seq: std::sync::Mutex<CoordMap>,
    donor_semaphore: Arc<Semaphore>,
}

impl Default for CertSyncCoord {
    fn default() -> Self {
        Self {
            next_seq: AtomicU64::new(0),
            last_written_seq: std::sync::Mutex::new(CoordMap::default()),
            donor_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_DONOR_OPS)),
        }
    }
}

impl CertSyncCoord {
    /// Allocate a sequence number before starting a donor TLS certificate fetch.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(crate) fn donor_semaphore(&self) -> &Arc<Semaphore> {
        &self.donor_semaphore
    }

    fn path_lock(&self, cert_path: &Path) -> Arc<std::sync::Mutex<u64>> {
        let key = normalize_coord_path(cert_path);
        let mut state = self
            .last_written_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.entries.get(&key) {
            return Arc::clone(entry);
        }
        if state.entries.len() >= MAX_COORD_PATHS {
            let mut evicted_max = state.evicted_max_seq;
            state.entries.retain(|_, v| {
                if let Some(mutex) = Arc::get_mut(v) {
                    let seq = *mutex.get_mut().unwrap_or_else(|e| e.into_inner());
                    evicted_max = evicted_max.max(seq);
                    false
                } else {
                    true
                }
            });
            state.evicted_max_seq = evicted_max;
        }
        let entry = Arc::new(std::sync::Mutex::new(state.evicted_max_seq));
        state.entries.insert(key, Arc::clone(&entry));
        entry
    }

    fn write_if_newer_inner(
        &self,
        seq: u64,
        cert_der: &[u8],
        cert_path: &Path,
        key_path: Option<&Path>,
        key_spki_cache: Option<&KeySpkiCache>,
    ) -> Result<Option<bool>, SignerError> {
        let lock = self.path_lock(cert_path);
        let mut last_seq = lock.lock().unwrap_or_else(|e| e.into_inner());
        if seq <= *last_seq {
            return Ok(None);
        }
        let expected_spki = match (key_path, key_spki_cache) {
            (Some(kp), Some(cache)) => Some(cache.get_or_load(kp)?),
            (Some(kp), None) => Some(crate::keys::key_spki_sha256(kp)?),
            (None, _) => None,
        };
        let report = write_cert_pem_atomic_with_expected_spki(
            cert_der,
            cert_path,
            expected_spki.as_deref(),
        )?;
        *last_seq = seq;
        Ok(Some(report.updated))
    }

    /// Write `cert_der` only if `seq` is strictly newer than the last committed
    /// write for normalized `cert_path`. Returns `Ok(Some(updated))` when
    /// written, or `Ok(None)` if skipped as stale.
    pub fn write_if_newer(
        &self,
        seq: u64,
        cert_der: &[u8],
        cert_path: &Path,
        key_path: Option<&Path>,
    ) -> Result<Option<bool>, SignerError> {
        self.write_if_newer_inner(seq, cert_der, cert_path, key_path, None)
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
        match self
            .write_if_newer_with_cache_async(seq, cert_der, cert_path, key_path, None)
            .await?
        {
            CertWriteOutcome::Written(updated) => Ok(Some(updated)),
            CertWriteOutcome::Stale(_) => Ok(None),
        }
    }

    async fn write_if_newer_with_cache_async(
        self: &Arc<Self>,
        seq: u64,
        cert_der: Vec<u8>,
        cert_path: PathBuf,
        key_path: Option<PathBuf>,
        key_spki_cache: Option<Arc<KeySpkiCache>>,
    ) -> Result<CertWriteOutcome, SignerError> {
        let coord = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let outcome = coord.write_if_newer_inner(
                seq,
                &cert_der,
                &cert_path,
                key_path.as_deref(),
                key_spki_cache.as_deref(),
            )?;
            match outcome {
                Some(updated) => Ok(CertWriteOutcome::Written(updated)),
                None => Ok(CertWriteOutcome::Stale(cert_der)),
            }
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

/// Stamp identifying the on-disk state of a private-key file.
///
/// On Unix, file identity (`dev`, `ino`) and metadata-change time (`ctime`,
/// `ctime_nsec`) detect same-tick, same-length atomic replacements; non-Unix
/// targets fall back to `(modified, len)` because `std::fs::Metadata` provides
/// no portable inode/ctime equivalent.
#[derive(Debug, PartialEq, Eq)]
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

#[derive(Debug, PartialEq, Eq)]
struct CachedKeySpki {
    stamp: KeyFileStamp,
    spki_sha256: String,
}

#[derive(Debug, Default)]
struct KeySpkiCache {
    entries: std::sync::Mutex<HashMap<PathBuf, CachedKeySpki>>,
}

fn key_load_err(err: impl std::fmt::Display) -> SignerError {
    SignerError::Donor(format!("failed to load local TLS private key: {err}"))
}

impl KeySpkiCache {
    fn get_or_load(&self, key_path: &Path) -> Result<String, SignerError> {
        let mut file = std::fs::File::open(key_path).map_err(key_load_err)?;
        let meta = file.metadata().map_err(key_load_err)?;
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
        file.read_to_end(&mut key_bytes).map_err(key_load_err)?;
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
/// `POST /sign` with Origin, Host, bearer-token, body-size enforcement, and a
/// shared donor concurrency semaphore (`DEFAULT_MAX_CONCURRENT_DONOR_OPS = 8`,
/// returning fail-fast `503 {"error": "donor busy"}` when saturated, with
/// `"ready": false` on `GET /health`).
pub fn create_router(state: Arc<HttpAppConfig>) -> Router {
    let donor_semaphore = Arc::clone(state.cert_sync.donor_semaphore());
    let router_state = Arc::new(RouterState {
        config: state,
        donor_semaphore,
        key_spki_cache: Arc::new(KeySpkiCache::default()),
    });
    create_router_with_state(router_state)
}

/// Spawn a cancellable background task that periodically syncs the donor's
/// live TLS certificate to `sync_cert_path`, using `cert_sync` to avoid stale
/// overwrites without holding a lock across donor network I/O.
///
/// Shares `cert_sync`'s donor concurrency semaphore with HTTP handlers and
/// skips a poll tick when all permits are busy. The first poll fires one
/// period after spawn (the caller attempts the initial sync before bind).
///
/// Pass `initially_synced = true` if that initial sync succeeded. If it did not
/// (e.g. the donor was down at startup), the poller retries every
/// [`INITIAL_SYNC_RETRY`] (capped at `interval`) until a sync succeeds, then
/// polls every `interval` — or stops, when `interval` is zero. With a zero
/// `interval` and a successful initial sync it returns without polling.
pub fn spawn_cert_poller(
    signer: Arc<RemoteDonorSigner>,
    sync_cert_path: PathBuf,
    sync_key_path: Option<PathBuf>,
    interval: Duration,
    initially_synced: bool,
    cert_sync: Arc<CertSyncCoord>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut synced = initially_synced;
        if synced && interval.is_zero() {
            return;
        }
        let retry = if interval.is_zero() {
            INITIAL_SYNC_RETRY
        } else {
            interval.min(INITIAL_SYNC_RETRY)
        };
        let mut ticker = poll_ticker(if synced { interval } else { retry }).await;
        loop {
            tokio::select! {
                biased;
                _ = async { let _ = shutdown_rx.wait_for(|&stopped| stopped).await; } => {
                    break;
                }
                _ = ticker.tick() => {
                    let Ok(donor_permit) = Arc::clone(cert_sync.donor_semaphore()).try_acquire_owned() else {
                        tracing::debug!("skipping background donor TLS cert poll; donor busy");
                        continue;
                    };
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
                    drop(donor_permit);
                    match fetch_result {
                        Ok(cert_der) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            match cert_sync
                                .write_if_newer_async(
                                    seq,
                                    cert_der,
                                    sync_cert_path.clone(),
                                    sync_key_path.clone(),
                                )
                                .await
                            {
                                // `Ok(None)` counts as synced: a newer fetch already wrote the cert.
                                Ok(_) if !synced => {
                                    tracing::info!("synced donor TLS certificate after startup failure");
                                    synced = true;
                                    if interval.is_zero() {
                                        break;
                                    }
                                    ticker = poll_ticker(interval).await;
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    tracing::warn!(%err, "background donor TLS cert sync failed");
                                }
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

/// Retry period for the background cert sync while the startup sync has not
/// yet succeeded (see [`spawn_cert_poller`]).
pub const INITIAL_SYNC_RETRY: Duration = Duration::from_secs(10);

/// A poll ticker whose first tick is one `period` from now.
async fn poll_ticker(period: Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick fires immediately; consume it.
    ticker.tick().await;
    ticker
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
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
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
        .sign_nonce_with_spki(
            &nonce,
            SignatureAlgorithm::RsassaPkcs1v15 as i32,
            HashAlgorithm::Sha256 as i32,
            None,
        )
        .await;
    drop(donor_permit);
    match sign_result {
        Ok(with_spki) => {
            if let Some(key_path) = state.config.sync_key_path.as_deref() {
                if let Some(resp) = check_key_spki_or_response_cached(
                    &state.key_spki_cache,
                    &with_spki.tls_cert_spki_sha256,
                    key_path,
                    true,
                )
                .await
                {
                    return resp;
                }
            }
            let result = with_spki.result;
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
                .sign_challenge_with_spki(&challenge_bytes, expected_sha256.as_deref())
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
                .sign_nonce_with_spki(&nonce, sig_alg, hash_alg, expected_sha256.as_deref())
                .await
        }
    };
    drop(donor_permit);

    match sign_result {
        Ok(with_spki) => {
            if let Some(key_path) = state.config.sync_key_path.as_deref() {
                if let Some(resp) = check_key_spki_or_response_cached(
                    &state.key_spki_cache,
                    &with_spki.tls_cert_spki_sha256,
                    key_path,
                    false,
                )
                .await
                {
                    return resp;
                }
            }
            let result = with_spki.result;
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
            handle_tls_cert_rotated(
                &state,
                fetch_seq,
                expected_sha256,
                actual_sha256,
                not_before,
                not_after,
                tls_cert_der,
            )
            .await
        }
        Err(err) => json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
    }
}

async fn handle_tls_cert_rotated(
    state: &Arc<RouterState>,
    fetch_seq: u64,
    expected_sha256: String,
    actual_sha256: String,
    not_before: String,
    not_after: String,
    tls_cert_der: Vec<u8>,
) -> Response {
    let key_path = state.config.sync_key_path.as_deref();
    let mut cert_synced = false;
    let fallback_cert_der: Option<Vec<u8>> = match state.config.sync_cert_path.as_deref() {
        Some(sync_cert_path) if !tls_cert_der.is_empty() => {
            match state
                .config
                .cert_sync
                .write_if_newer_with_cache_async(
                    fetch_seq,
                    tls_cert_der,
                    sync_cert_path.to_path_buf(),
                    state.config.sync_key_path.clone(),
                    Some(Arc::clone(&state.key_spki_cache)),
                )
                .await
            {
                Ok(CertWriteOutcome::Written(updated)) => {
                    cert_synced = updated;
                    None
                }
                Ok(CertWriteOutcome::Stale(returned_der)) => key_path.map(|_| returned_der),
                Err(err) => return key_check_error_response(&err, false),
            }
        }
        _ => key_path.map(|_| tls_cert_der),
    };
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
        #[cfg(unix)]
        let expected_spki2 = {
            let kp2 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let pem1 = kp1.serialize_pem();
            let pem2 = kp2.serialize_pem();
            assert_eq!(pem1.len(), pem2.len());
            crate::keys::write_bytes_atomic(&key_path, pem2.as_bytes(), 0o600).unwrap();
            let expected = crate::keys::key_spki_sha256(&key_path).unwrap();
            assert_ne!(expected, spki1);
            assert_eq!(cache.get_or_load(&key_path).unwrap(), expected);
            expected
        };
        // Non-Unix targets use (modified, len), so verify invalidation with a
        // length-changing key replacement.
        #[cfg(not(unix))]
        let _expected_spki2 = {
            let kp2 = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
            let pem2 = kp2.serialize_pem();
            assert_ne!(kp1.serialize_pem().len(), pem2.len());
            crate::keys::write_bytes_atomic(&key_path, pem2.as_bytes(), 0o600).unwrap();
            let expected = crate::keys::key_spki_sha256(&key_path).unwrap();
            assert_ne!(expected, spki1);
            assert_eq!(cache.get_or_load(&key_path).unwrap(), expected);
            expected
        };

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
            true,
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

    #[test]
    fn cert_sync_coord_normalizes_dot_segments_and_bounds_idle_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path_canonical = dir.path().join("donor.cert.pem");
        let path_dotted = dir.path().join(".").join("donor.cert.pem");
        let cert_v1 = make_test_cert_der("norm-v1");
        let cert_v2 = make_test_cert_der("norm-v2");

        let coord = CertSyncCoord::default();
        let s1 = coord.next_seq();
        let s2 = coord.next_seq();

        assert_eq!(
            coord
                .write_if_newer(s2, &cert_v2, &path_canonical, None)
                .unwrap(),
            Some(true)
        );
        // Treat the same path via `./` as stale and refuse to overwrite.
        assert_eq!(
            coord
                .write_if_newer(s1, &cert_v1, &path_dotted, None)
                .unwrap(),
            None
        );
        assert_cert_pem_eq(&path_canonical, &cert_v2);

        // Prune idle entries once the map reaches MAX_COORD_PATHS.
        for i in 0..(MAX_COORD_PATHS + 10) {
            let p = dir.path().join(format!("p-{i}.cert.pem"));
            let _ = coord.path_lock(&p);
        }
        assert!(coord.last_written_seq.lock().unwrap().entries.len() <= MAX_COORD_PATHS);
    }

    #[test]
    fn cert_sync_coord_eviction_preserves_high_water_mark_and_active_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.cert.pem");
        let path_active = dir.path().join("active.cert.pem");
        let cert_v1 = make_test_cert_der("evict-v1");
        let cert_v2 = make_test_cert_der("evict-v2");
        let cert_v3 = make_test_cert_der("evict-v3");

        let coord = CertSyncCoord::default();
        let s1 = coord.next_seq();
        let s2 = coord.next_seq();
        assert_eq!(
            coord.write_if_newer(s2, &cert_v2, &path_a, None).unwrap(),
            Some(true)
        );

        let active_arc = coord.path_lock(&path_active);
        for i in 0..MAX_COORD_PATHS {
            let p = dir.path().join(format!("other-{i}.cert.pem"));
            let _ = coord.path_lock(&p);
        }

        // Active entry must survive eviction and map stays bounded.
        {
            let state = coord.last_written_seq.lock().unwrap();
            assert!(state.entries.len() <= MAX_COORD_PATHS);
            assert!(state.evicted_max_seq >= s2);
            let retained = state
                .entries
                .get(&normalize_coord_path(&path_active))
                .unwrap();
            assert!(Arc::ptr_eq(retained, &active_arc));
        }

        // Stale seq issued before eviction must still be rejected.
        assert_eq!(
            coord.write_if_newer(s1, &cert_v1, &path_a, None).unwrap(),
            None
        );
        assert_cert_pem_eq(&path_a, &cert_v2);

        // Fresh seq after eviction writes normally.
        let s3 = coord.next_seq();
        assert_eq!(
            coord.write_if_newer(s3, &cert_v3, &path_a, None).unwrap(),
            Some(true)
        );
        assert_cert_pem_eq(&path_a, &cert_v3);
        drop(active_arc);
    }

    #[cfg(unix)]
    #[test]
    fn normalize_coord_path_resolves_symlink_ancestor_across_missing_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real");
        let link_dir = dir.path().join("link");
        std::fs::create_dir(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let alias_missing_parent = link_dir.join("missing").join("..").join("cert.pem");
        let canonical_target = real_dir.join("cert.pem");
        assert_eq!(
            normalize_coord_path(&alias_missing_parent),
            normalize_coord_path(&canonical_target)
        );

        let coord = CertSyncCoord::default();
        let cert_v1 = make_test_cert_der("sym-v1");
        let cert_v2 = make_test_cert_der("sym-v2");
        let s1 = coord.next_seq();
        let s2 = coord.next_seq();
        assert_eq!(
            coord
                .write_if_newer(s2, &cert_v2, &canonical_target, None)
                .unwrap(),
            Some(true)
        );
        assert_eq!(
            coord
                .write_if_newer(s1, &cert_v1, &alias_missing_parent, None)
                .unwrap(),
            None
        );
        assert_cert_pem_eq(&canonical_target, &cert_v2);
    }

    #[tokio::test]
    async fn spawn_cert_poller_skips_when_donor_semaphore_saturated() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicU64::new(0));
        let accepted_task = Arc::clone(&accepted);
        let (first_conn_tx, first_conn_rx) = tokio::sync::oneshot::channel();
        let first_conn_tx = Arc::new(std::sync::Mutex::new(Some(first_conn_tx)));
        let server = tokio::spawn(async move {
            loop {
                if let Ok((_stream, _)) = listener.accept().await {
                    accepted_task.fetch_add(1, Ordering::Relaxed);
                    if let Some(tx) = first_conn_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let signer = Arc::new(RemoteDonorSigner::new(
            addr.ip().to_string(),
            addr.port(),
            Duration::from_secs(2),
        ));
        let cert_sync = Arc::new(CertSyncCoord::default());
        let mut held = Vec::new();
        while let Ok(permit) = Arc::clone(cert_sync.donor_semaphore()).try_acquire_owned() {
            held.push(permit);
        }
        assert!(!held.is_empty());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let poller = spawn_cert_poller(
            Arc::clone(&signer),
            dir.path().join("donor.cert.pem"),
            None,
            Duration::from_millis(15),
            true,
            Arc::clone(&cert_sync),
            shutdown_rx,
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            0,
            "poller must skip ticks while donor semaphore is saturated"
        );
        // Release one permit and verify the poller actually polls.
        held.pop();
        tokio::time::timeout(Duration::from_secs(1), first_conn_rx)
            .await
            .expect("poller resumed after permit released")
            .unwrap();
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), poller)
            .await
            .unwrap()
            .unwrap();
        drop(held);
        server.abort();
    }

    #[tokio::test]
    async fn router_shares_coord_donor_semaphore() {
        let config = test_http_config();
        let coord_sem = Arc::clone(config.cert_sync.donor_semaphore());
        let mut held = Vec::new();
        while let Ok(permit) = Arc::clone(&coord_sem).try_acquire_owned() {
            held.push(permit);
        }
        assert_eq!(coord_sem.available_permits(), 0);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = create_router(config);
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let host = format!("127.0.0.1:{}", addr.port());
        let resp = send_raw_http(
            addr,
            &format!("GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
        assert!(resp.contains("\"donor busy\""), "{resp}");

        drop(held);
        server.abort();
    }

    #[tokio::test]
    async fn sign_handler_stale_cert_write_still_checks_sync_key_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("donor.cert.pem");
        let key_path = dir.path().join("device.key.pem");

        let kp_expected = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        std::fs::write(&key_path, kp_expected.serialize_pem()).unwrap();
        let cert_newer = rcgen::CertificateParams::new(vec!["newer".to_string()])
            .unwrap()
            .self_signed(&kp_expected)
            .unwrap()
            .der()
            .to_vec();
        let cert_stale_wrong_key = make_test_cert_der("stale-wrong-key");

        let coord = Arc::new(CertSyncCoord::default());
        let stale_seq = coord.next_seq();
        let newer_seq = coord.next_seq();
        assert_eq!(
            coord
                .write_if_newer(newer_seq, &cert_newer, &cert_path, Some(&key_path))
                .unwrap(),
            Some(true)
        );

        let router_state = Arc::new(RouterState {
            config: Arc::new(HttpAppConfig {
                signer: Arc::new(RemoteDonorSigner::new(
                    "127.0.0.1",
                    1,
                    Duration::from_secs(1),
                )),
                sync_cert_path: Some(cert_path.clone()),
                sync_key_path: Some(key_path),
                auth_token: None,
                cert_sync: Arc::clone(&coord),
            }),
            donor_semaphore: Arc::new(Semaphore::new(1)),
            key_spki_cache: Arc::new(KeySpkiCache::default()),
        });

        let resp = handle_tls_cert_rotated(
            &router_state,
            stale_seq,
            "0".repeat(64),
            "1".repeat(64),
            "2020-01-01T00:00:00+00:00".into(),
            "2099-01-01T00:00:00+00:00".into(),
            cert_stale_wrong_key,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "tls_key_mismatch");
        // Newer cert on disk must remain untouched.
        assert_cert_pem_eq(&cert_path, &cert_newer);
    }
}

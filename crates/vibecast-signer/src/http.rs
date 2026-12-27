//! Loopback HTTP JSON server wrapping [`RemoteDonorSigner`].

use std::future::{ready, Ready};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::accept::Accept;
use axum_server::Handle;
use base64::prelude::{Engine, BASE64_STANDARD};
use hyper_util::rt::TokioTimer;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use vibecast_net::is_loopback_host_str;
use vibecast_proto::{HashAlgorithm, SignatureAlgorithm};

use crate::donor::{fetch_donor_tls_cert_der, RemoteDonorSigner};
use crate::error::SignerError;
use crate::keys::{
    cert_spki_sha256, encode_pem, ensure_spki_matches, open_key_file, read_key_spki,
    write_cert_pem_atomic_with_expected_spki,
};
use crate::proto::{
    build_device_auth_challenge, cert_validity_iso, parse_challenge, parse_x509_der,
    random_nonce_16, MAX_CHALLENGE_BYTES, MAX_NONCE_BYTES,
};

const MAX_BODY_BYTES: usize = 65_536;
/// Open client connections; stays well below the smallest usual limit of 256 descriptors.
const MAX_CONNECTIONS: usize = 64;
/// How long a client may take to send its request head, and again its body.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Keeps the synced certificate file up to date with the donor and checks the donor
/// against the local private key.
///
/// The router and [`spawn_cert_poller`] must share one instance: it orders their
/// writes, so that a certificate observed earlier never replaces one observed later.
/// The signer numbers observations when a donor operation returns, just after its handshake.
#[derive(Debug, Default)]
pub struct CertSync {
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    next_seq: AtomicU64,
    /// Held across the file write, so that writes happen one at a time.
    last_written_seq: Mutex<u64>,
    key_spki: Mutex<Option<CachedKeySpki>>,
}

impl CertSync {
    /// Sync to `cert_path` and pin the donor to the private key at `key_path`; each is
    /// skipped if `None`.
    #[must_use]
    pub fn new(cert_path: Option<PathBuf>, key_path: Option<PathBuf>) -> Self {
        Self {
            cert_path,
            key_path,
            ..Self::default()
        }
    }

    /// The local key's SPKI digest, or `None` without a key path. The key is parsed
    /// again only when the file changes. Blocks on file I/O.
    ///
    /// Logs a warning on Unix when group or others may access the key file.
    pub fn key_spki_sha256(&self) -> Result<Option<String>, SignerError> {
        let Some(key_path) = self.key_path.as_deref() else {
            return Ok(None);
        };
        let mut cached = self.key_spki.lock().unwrap_or_else(|e| e.into_inner());
        let (file, meta) = open_key_file(key_path)?;
        let stamp = KeyFileStamp::from_metadata(&meta);
        if let Some(cached) = cached.as_ref() {
            if stamp.as_ref() == Some(&cached.stamp) {
                return Ok(Some(cached.spki_sha256.clone()));
            }
        }
        let spki_sha256 = read_key_spki(key_path, file, &meta)?;
        *cached = stamp.map(|stamp| CachedKeySpki {
            stamp,
            spki_sha256: spki_sha256.clone(),
        });
        Ok(Some(spki_sha256))
    }

    /// Number a donor certificate. Call it as soon as the donor operation returns:
    /// numbers order observations, not starts.
    fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Check a donor certificate's SPKI digest against the local key, if there is one.
    async fn check_spki(self: &Arc<Self>, actual_spki: String) -> Result<(), SignerError> {
        if self.key_path.is_none() {
            return Ok(());
        }
        let this = Arc::clone(self);
        run_blocking(move || match this.key_spki_sha256()? {
            Some(expected_spki) => ensure_spki_matches(&expected_spki, &actual_spki),
            None => Ok(()),
        })
        .await
    }

    /// Sync the certificate observed as number `seq`, unless a later one was already
    /// synced. Returns whether the file changed.
    async fn write_if_newer(
        self: &Arc<Self>,
        seq: u64,
        cert_der: Vec<u8>,
    ) -> Result<bool, SignerError> {
        let this = Arc::clone(self);
        run_blocking(move || {
            let Some(cert_path) = this.cert_path.as_deref() else {
                return Ok(false);
            };
            let mut last_seq = this
                .last_written_seq
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if seq <= *last_seq {
                return Ok(false);
            }
            let expected_spki = this.key_spki_sha256()?;
            let report = write_cert_pem_atomic_with_expected_spki(
                &cert_der,
                cert_path,
                expected_spki.as_deref(),
            )?;
            *last_seq = seq;
            Ok(report.updated)
        })
        .await
    }
}

/// Run file I/O off the async worker threads.
async fn run_blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, SignerError> + Send + 'static,
) -> Result<T, SignerError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| SignerError::Donor(format!("file worker failed: {err}")))?
}

/// Shared state for the loopback HTTP signing server.
pub struct HttpAppConfig {
    pub signer: Arc<RemoteDonorSigner>,
    pub auth_token: Option<String>,
    pub cert_sync: Arc<CertSync>,
}

impl std::fmt::Debug for HttpAppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpAppConfig")
            .field("donor_host", &self.signer.donor_host)
            .field("donor_port", &self.signer.donor_port)
            .field("sync_cert_path", &self.cert_sync.cert_path)
            .field("sync_key_path", &self.cert_sync.key_path)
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

/// Build the Axum [`Router`] exposing `GET /health`, `GET /identity`, and
/// `POST /sign` with `Origin`, `Sec-Fetch-Site`, `Host`, bearer-token, and
/// body-size enforcement. While the donor's operation limit is reached
/// ([`RemoteDonorSigner`]), they fail fast with `503 {"error": "donor busy"}`,
/// with `"ready": false` on `GET /health`.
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

/// Serve `app` on `listener` until `handle` shuts it down. Limits the number
/// of open connections and the time a client may take to send a request head,
/// so clients that hold connections open cannot use up file descriptors.
///
/// Bind `listener` to a loopback address: this function does not check it.
pub async fn serve_http(
    listener: std::net::TcpListener,
    app: Router,
    handle: Handle<SocketAddr>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let mut server = axum_server::from_tcp(listener)?
        .handle(handle)
        .acceptor(CappedAcceptor(Arc::new(Semaphore::new(MAX_CONNECTIONS))))
        .http1_only();
    server
        .http_builder()
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_READ_TIMEOUT)
        .keep_alive(false);
    server.serve(app.into_make_service()).await
}

/// Refuses connections above the limit.
#[derive(Clone)]
struct CappedAcceptor(Arc<Semaphore>);

impl<S> Accept<TcpStream, S> for CappedAcceptor {
    type Stream = CappedStream;
    type Service = S;
    type Future = Ready<io::Result<(CappedStream, S)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        ready(match Arc::clone(&self.0).try_acquire_owned() {
            Ok(permit) => Ok((
                CappedStream {
                    stream,
                    _permit: permit,
                },
                service,
            )),
            Err(_) => Err(io::Error::other("too many connections")),
        })
    }
}

/// A connection that gives its slot back when it is dropped.
struct CappedStream {
    stream: TcpStream,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for CappedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for CappedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Retry period for the background cert sync until a first sync has succeeded (see
/// [`spawn_cert_poller`]).
pub const INITIAL_SYNC_RETRY: Duration = Duration::from_secs(10);

/// Spawn a cancellable background task that syncs the donor's live TLS certificate
/// to `cert_sync`'s certificate path, at once and then every `interval`.
///
/// If the first fetch succeeds but the certificate cannot be used (it does not match
/// the local key, or the file cannot be written), the task ends with that error. Every
/// later failure is only logged. Until a sync has succeeded, the task retries every
/// [`INITIAL_SYNC_RETRY`], or every `interval` if that is shorter and not zero; after
/// that it polls every `interval`, or ends if `interval` is zero.
///
/// Counts towards `signer`'s operation limit, and skips a poll while it is reached.
pub fn spawn_cert_poller(
    signer: Arc<RemoteDonorSigner>,
    interval: Duration,
    cert_sync: Arc<CertSync>,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<Result<(), SignerError>> {
    tokio::spawn(async move {
        poll_donor_cert(
            &signer,
            interval,
            INITIAL_SYNC_RETRY,
            &cert_sync,
            shutdown_rx,
        )
        .await
    })
}

async fn poll_donor_cert(
    signer: &RemoteDonorSigner,
    interval: Duration,
    initial_retry: Duration,
    cert_sync: &Arc<CertSync>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), SignerError> {
    let retry = if interval.is_zero() {
        initial_retry
    } else {
        interval.min(initial_retry)
    };
    let mut synced = false;
    let mut first_fetch = true;
    let mut ticker = poll_ticker(retry);
    loop {
        let fetch = async {
            ticker.tick().await;
            let Some(permit) = signer.try_start_op() else {
                tracing::debug!("skipping background donor TLS cert poll; donor busy");
                return None;
            };
            let res =
                fetch_donor_tls_cert_der(&signer.donor_host, signer.donor_port, signer.timeout)
                    .await;
            let seq = cert_sync.next_seq();
            drop(permit);
            Some((res, seq))
        };
        let fetched = tokio::select! {
            biased;
            _ = shutdown_rx.wait_for(|&stopped| stopped) => return Ok(()),
            fetched = fetch => fetched,
        };
        let Some((fetch_result, seq)) = fetched else {
            continue;
        };
        let is_first = std::mem::replace(&mut first_fetch, false);
        let sync_result = match fetch_result {
            Ok(cert_der) => match cert_sync.write_if_newer(seq, cert_der).await {
                Err(err) if is_first => return Err(err),
                res => res,
            },
            Err(err) => Err(err),
        };
        match sync_result {
            Ok(updated) => {
                if !synced {
                    synced = true;
                    tracing::info!(updated, "synced donor TLS certificate");
                    if interval.is_zero() {
                        return Ok(());
                    }
                    ticker = poll_ticker(interval);
                    // Consume the immediate first tick.
                    ticker.tick().await;
                }
            }
            Err(err) => tracing::warn!(%err, "background donor TLS cert sync failed"),
        }
    }
}

/// A ticker whose first tick is immediate.
fn poll_ticker(period: Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker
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
    State(state): State<Arc<HttpAppConfig>>,
    req: Request,
    next: Next,
) -> Response {
    if req.headers().contains_key(header::ORIGIN) {
        return json_error(StatusCode::FORBIDDEN, "browser origin rejected");
    }
    // Browsers omit `Origin` on no-cors GETs (`<img>`, `<iframe>`), but still send
    // `Sec-Fetch-Site`; `none` marks a load the user started directly (typed URL,
    // bookmark).
    if req
        .headers()
        .get_all("sec-fetch-site")
        .iter()
        .any(|site| site != "none")
    {
        return json_error(StatusCode::FORBIDDEN, "browser request rejected");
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
    if let Some(expected_token) = state.auth_token.as_deref() {
        let authorized = req
            .headers()
            .get(header::AUTHORIZATION)
            // Compare bytes: `to_str` fails on non-ASCII tokens.
            .and_then(|v| v.as_bytes().split_at_checked("Bearer ".len()))
            .is_some_and(|(scheme, provided)| {
                scheme.eq_ignore_ascii_case(b"Bearer ")
                    && !provided.is_empty()
                    && aws_lc_rs::constant_time::verify_slices_are_equal(
                        provided,
                        expected_token.as_bytes(),
                    )
                    .is_ok()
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

fn donor_busy(include_ready: bool) -> Response {
    json_error_with_ready(StatusCode::SERVICE_UNAVAILABLE, "donor busy", include_ready)
}

/// The `503` for a failed donor operation or key check. Clients log only the status,
/// so this helper logs the cause, including the key file's path, which the body omits.
fn unavailable(err: &SignerError, include_ready: bool) -> Response {
    tracing::warn!(%err, "request failed");
    let detail = match err {
        SignerError::LocalKey { reason, .. } => reason.clone(),
        _ => err.to_string(),
    };
    if !matches!(err, SignerError::TlsKeyMismatch { .. }) {
        return json_error_with_ready(StatusCode::SERVICE_UNAVAILABLE, &detail, include_ready);
    }
    let mut body = json!({ "error": "tls_key_mismatch", "detail": detail });
    if include_ready {
        body["ready"] = false.into();
    }
    (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
}

async fn health_handler(State(state): State<Arc<HttpAppConfig>>) -> Response {
    let nonce = match random_nonce_16() {
        Ok(n) => n,
        Err(err) => return unavailable(&err, true),
    };
    let Some(donor_permit) = state.signer.try_start_op() else {
        return donor_busy(true);
    };
    let sign_result = state
        .signer
        .sign_nonce_with_spki(
            &nonce,
            SignatureAlgorithm::RsassaPkcs1v15 as i32,
            HashAlgorithm::Sha256 as i32,
            None,
        )
        .await;
    drop(donor_permit);
    let signed = match sign_result {
        Ok(signed) => signed,
        Err(err) => return unavailable(&err, true),
    };
    if let Err(err) = state
        .cert_sync
        .check_spki(signed.tls_cert_spki_sha256)
        .await
    {
        return unavailable(&err, true);
    }
    let result = signed.result;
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

async fn identity_handler(State(state): State<Arc<HttpAppConfig>>) -> Response {
    let Some(donor_permit) = state.signer.try_start_op() else {
        return donor_busy(false);
    };
    let fetch_result = fetch_donor_tls_cert_der(
        &state.signer.donor_host,
        state.signer.donor_port,
        state.signer.timeout,
    )
    .await;
    drop(donor_permit);
    let tls_cert_der = match fetch_result {
        Ok(der) => der,
        Err(err) => return unavailable(&err, false),
    };

    let cert = match parse_x509_der(&tls_cert_der, "donor TLS peer certificate") {
        Ok(c) => c,
        Err(err) => return unavailable(&err, false),
    };

    let cert_sha256 = vibecast_security::sha256_hex(&tls_cert_der);
    let spki_sha256 = vibecast_security::sha256_hex(cert.public_key().raw);
    let (not_before, not_after) = cert_validity_iso(&cert);

    if let Err(err) = state.cert_sync.check_spki(spki_sha256.clone()).await {
        return unavailable(&err, false);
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

async fn sign_handler(State(state): State<Arc<HttpAppConfig>>, req: Request) -> Response {
    let read_body = Bytes::from_request(req, &());
    let body = match tokio::time::timeout(REQUEST_READ_TIMEOUT, read_body).await {
        Ok(Ok(body)) => body,
        Ok(Err(rejection)) => return rejection.into_response(),
        Err(_) => return json_error(StatusCode::REQUEST_TIMEOUT, "request body timed out"),
    };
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

    let challenge = if has_challenge {
        if obj.contains_key("signature_algorithm") || obj.contains_key("hash_algorithm") {
            return json_error(
                StatusCode::BAD_REQUEST,
                "algorithms apply only with nonce_b64",
            );
        }
        // Parsed here too, so that a bad challenge is a `400` even while the donor is busy.
        decode_b64_bounded(&obj["challenge_b64"], "challenge_b64", MAX_CHALLENGE_BYTES)
            .and_then(|challenge| parse_challenge(&challenge).map(|_| challenge))
    } else {
        challenge_from_nonce(obj)
    };
    let challenge = match challenge {
        Ok(challenge) => challenge,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
    };

    let Some(donor_permit) = state.signer.try_start_op() else {
        return donor_busy(false);
    };
    let sign_result = state
        .signer
        .sign_challenge_with_spki(&challenge, expected_sha256.as_deref())
        .await;
    // A rotation is returned right after the handshake that observed the cert.
    let fetch_seq = state.cert_sync.next_seq();
    drop(donor_permit);

    let signed = match sign_result {
        Ok(signed) => signed,
        Err(SignerError::BadRequest(msg)) => return json_error(StatusCode::BAD_REQUEST, &msg),
        Err(SignerError::TlsCertRotated {
            expected_sha256,
            actual_sha256,
            not_before,
            not_after,
            tls_cert_der,
        }) => {
            return match sync_rotated_cert(&state.cert_sync, fetch_seq, tls_cert_der).await {
                Ok(cert_synced) => (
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
                    .into_response(),
                Err(err) => unavailable(&err, false),
            };
        }
        Err(err) => return unavailable(&err, false),
    };
    if let Err(err) = state
        .cert_sync
        .check_spki(signed.tls_cert_spki_sha256)
        .await
    {
        return unavailable(&err, false);
    }
    let result = signed.result;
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

/// Build the challenge for a `nonce_b64` request.
fn challenge_from_nonce(obj: &serde_json::Map<String, Value>) -> Result<Vec<u8>, SignerError> {
    let nonce = decode_b64_bounded(&obj["nonce_b64"], "nonce_b64", MAX_NONCE_BYTES)?;
    let algorithm = |field: &str, default: i32| {
        obj.get(field)
            .map_or(Ok(default), |v| parse_strict_i32(v, field))
    };
    build_device_auth_challenge(
        &nonce,
        algorithm(
            "signature_algorithm",
            SignatureAlgorithm::RsassaPkcs1v15 as i32,
        )?,
        algorithm("hash_algorithm", HashAlgorithm::Sha256 as i32)?,
    )
}

/// Sync a rotated donor certificate. Returns whether the file changed, or an error if
/// the certificate does not match the local key.
async fn sync_rotated_cert(
    cert_sync: &Arc<CertSync>,
    seq: u64,
    cert_der: Vec<u8>,
) -> Result<bool, SignerError> {
    cert_sync.check_spki(cert_spki_sha256(&cert_der)?).await?;
    // The rotation is real even if the file could not be updated, and the client needs
    // the 409 to refresh. Key-pin and local-key failures still surface as 503.
    classify_rotation_sync_result(cert_sync.write_if_newer(seq, cert_der).await)
}

fn classify_rotation_sync_result(res: Result<bool, SignerError>) -> Result<bool, SignerError> {
    match res {
        Ok(updated) => Ok(updated),
        Err(err @ (SignerError::TlsKeyMismatch { .. } | SignerError::LocalKey { .. })) => Err(err),
        Err(err) => {
            tracing::warn!(%err, "failed to sync rotated donor TLS certificate");
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::donor::test_tls_acceptor;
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

    fn test_http_config(
        cert_path: Option<PathBuf>,
        key_path: Option<PathBuf>,
    ) -> Arc<HttpAppConfig> {
        Arc::new(HttpAppConfig {
            signer: Arc::new(RemoteDonorSigner::new(
                "127.0.0.1",
                1,
                Duration::from_secs(1),
            )),
            auth_token: None,
            cert_sync: Arc::new(CertSync::new(cert_path, key_path)),
        })
    }

    fn spawn_router(config: Arc<HttpAppConfig>) -> (SocketAddr, Handle<SocketAddr>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = Handle::new();
        tokio::spawn(serve_http(listener, create_router(config), handle.clone()));
        (addr, handle)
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

    #[tokio::test]
    async fn security_middleware_enforces_bearer_token() {
        let config = Arc::new(HttpAppConfig {
            signer: Arc::new(RemoteDonorSigner::new(
                "127.0.0.1",
                1,
                Duration::from_secs(1),
            )),
            auth_token: Some("secret-token".to_string()),
            cert_sync: Arc::new(CertSync::new(None, None)),
        });
        let (addr, handle) = spawn_router(config);
        for (auth, want) in [
            ("", "401"),
            ("Authorization: Bearer secret-tokeN\r\n", "401"),
            ("Authorization: Bearer secret-token-extra\r\n", "401"),
            ("Authorization: Bearer secret-token\r\n", "503"),
        ] {
            let req = format!(
                "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth}Connection: close\r\n\r\n",
                addr.port()
            );
            let resp = send_raw_http(addr, &req).await;
            assert!(
                resp.starts_with(&format!("HTTP/1.1 {want}")),
                "auth={auth:?} got={resp:?}"
            );
        }
        handle.shutdown();
    }

    #[tokio::test]
    async fn cert_sync_skips_an_older_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("donor.cert.pem");
        let cert_v1 = make_test_cert_der("v1");
        let cert_v2 = make_test_cert_der("v2");

        let sync = Arc::new(CertSync::new(Some(cert_path.clone()), None));
        let s1 = sync.next_seq();
        let s2 = sync.next_seq();
        assert!(s2 > s1);

        assert!(sync.write_if_newer(s2, cert_v2.clone()).await.unwrap());
        assert!(!sync.write_if_newer(s1, cert_v1).await.unwrap());
        assert_cert_pem_eq(&cert_path, &cert_v2);
    }

    #[tokio::test]
    async fn security_middleware_rejects_missing_and_duplicate_host_headers() {
        let (addr, server) = spawn_router(test_http_config(None, None));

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

        server.shutdown();
    }

    #[tokio::test]
    async fn key_file_errors_name_the_path_but_the_response_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("missing.key.pem");
        let sync = CertSync::new(None, Some(key_path.clone()));
        let err = sync.key_spki_sha256().unwrap_err();
        assert!(err.to_string().contains("missing.key.pem"), "{err}");
        let library_err = crate::keys::key_spki_sha256(&key_path).unwrap_err();
        assert_eq!(err.to_string(), library_err.to_string());

        let response = unavailable(&err, false);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("failed to load local TLS private key"),
            "{body}"
        );
        assert!(!body.contains("missing.key.pem"), "{body}");
    }

    #[test]
    fn key_spki_cache_hits_and_invalidates() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("device.key.pem");
        let sync = CertSync::new(None, Some(key_path.clone()));
        let key_spki = || sync.key_spki_sha256().map(Option::unwrap);

        let kp1 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        std::fs::write(&key_path, kp1.serialize_pem()).unwrap();
        let spki1 = key_spki().unwrap();

        // Replace cached value with a sentinel for identical file stamp to
        // deterministically verify cache hit without sleeping.
        sync.key_spki.lock().unwrap().as_mut().unwrap().spki_sha256 = "sentinel-hit".into();
        assert_eq!(key_spki().unwrap(), "sentinel-hit");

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
            assert_eq!(key_spki().unwrap(), expected);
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
            assert_eq!(key_spki().unwrap(), expected);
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
                let err = key_spki().unwrap_err();
                assert!(matches!(err, SignerError::LocalKey { .. }));
            }
            drop(opened);
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(orig_mode))
                .unwrap();
            assert_eq!(key_spki().unwrap(), expected_spki2);
        }
    }

    #[tokio::test]
    async fn donor_saturation_returns_503_without_deadlocking() {
        let config = test_http_config(None, None);
        let mut held = Vec::new();
        while let Some(permit) = config.signer.try_start_op() {
            held.push(permit);
        }
        let (addr, server) = spawn_router(config);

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

        // An invalid request is the client's fault, busy or not.
        let sign = |body: &str| {
            let request = format!(
                "POST /sign HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            async move { send_raw_http(addr, &request).await }
        };
        for bad in [
            r#"{"nonce_b64":"AQIDBA==","signature_algorithm":9}"#,
            r#"{"challenge_b64":"AQIDBA=="}"#,
        ] {
            let resp = sign(bad).await;
            assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        }

        // Once an operation ends, requests reach the donor (which is down) again.
        drop(held);
        let resp = sign(sign_body).await;
        assert!(resp.contains("failed to connect to donor"), "{resp}");
        server.shutdown();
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

        let signer = Arc::new(RemoteDonorSigner::new(
            addr.ip().to_string(),
            addr.port(),
            Duration::from_secs(30),
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let poller = spawn_cert_poller(
            signer,
            Duration::from_millis(20),
            Arc::new(CertSync::default()),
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
            .unwrap()
            .unwrap();
        stall_task.abort();
    }

    /// A donor that completes TLS handshakes, on the address `listener` is bound to.
    fn spawn_tls_donor(
        listener: tokio::net::TcpListener,
        key: &rcgen::KeyPair,
    ) -> (JoinHandle<()>, Vec<u8>) {
        let (acceptor, cert_der) = test_tls_acceptor(key);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });
        (task, cert_der)
    }

    #[tokio::test]
    async fn cert_poller_with_zero_interval_retries_until_one_sync_then_ends() {
        // Bound but not listening: connections are refused until `listen`.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("donor.cert.pem");
        let signer = RemoteDonorSigner::new("127.0.0.1", addr.port(), Duration::from_secs(2));
        let sync = Arc::new(CertSync::new(Some(cert_path.clone()), None));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let poller = tokio::spawn(async move {
            let retry = Duration::from_millis(20);
            poll_donor_cert(&signer, Duration::ZERO, retry, &sync, shutdown_rx).await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!poller.is_finished());

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let (donor, cert_der) = spawn_tls_donor(socket.listen(16).unwrap(), &key);
        tokio::time::timeout(Duration::from_secs(5), poller)
            .await
            .expect("poller ended after its first sync")
            .unwrap()
            .unwrap();
        assert_cert_pem_eq(&cert_path, &cert_der);
        donor.abort();
    }

    #[tokio::test]
    async fn cert_poller_keeps_polling_after_a_first_sync() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let (donor, cert_der) = spawn_tls_donor(listener, &key);
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("donor.cert.pem");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let poller = spawn_cert_poller(
            Arc::new(RemoteDonorSigner::new(
                "127.0.0.1",
                port,
                Duration::from_secs(2),
            )),
            Duration::from_millis(20),
            Arc::new(CertSync::new(Some(cert_path.clone()), None)),
            shutdown_rx,
        );
        // The second round shows that a later poll restores the file.
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !cert_path.exists() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("certificate synced");
            assert_cert_pem_eq(&cert_path, &cert_der);
            std::fs::remove_file(&cert_path).unwrap();
        }
        let _ = shutdown_tx.send(true);
        poller.await.unwrap().unwrap();
        donor.abort();
    }

    #[tokio::test]
    async fn cert_poller_ends_with_an_error_only_if_the_first_fetch_is_unusable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let donor_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let (donor, _) = spawn_tls_donor(listener, &donor_key);
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("donor.cert.pem");
        let key_path = dir.path().join("device.key.pem");
        let start = || {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let poller = spawn_cert_poller(
                Arc::new(RemoteDonorSigner::new(
                    "127.0.0.1",
                    port,
                    Duration::from_secs(2),
                )),
                Duration::from_millis(20),
                Arc::new(CertSync::new(
                    Some(cert_path.clone()),
                    Some(key_path.clone()),
                )),
                shutdown_rx,
            );
            (poller, shutdown_tx)
        };
        let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();

        std::fs::write(&key_path, other_key.serialize_pem()).unwrap();
        let (poller, _shutdown_tx) = start();
        let err = tokio::time::timeout(Duration::from_secs(5), poller)
            .await
            .expect("mismatch ends the poller")
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, SignerError::TlsKeyMismatch { .. }), "{err:?}");
        assert!(!cert_path.exists());

        std::fs::write(&key_path, donor_key.serialize_pem()).unwrap();
        let (poller, shutdown_tx) = start();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !cert_path.exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("certificate synced");
        std::fs::write(&key_path, other_key.serialize_pem()).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!poller.is_finished(), "a later mismatch ended the poller");
        let _ = shutdown_tx.send(true);
        poller.await.unwrap().unwrap();
        donor.abort();
    }

    #[tokio::test]
    async fn spawn_cert_poller_skips_while_donor_is_saturated() {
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

        let signer = Arc::new(RemoteDonorSigner::new(
            addr.ip().to_string(),
            addr.port(),
            Duration::from_secs(2),
        ));
        let mut held = Vec::new();
        while let Some(permit) = signer.try_start_op() {
            held.push(permit);
        }
        assert!(!held.is_empty());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let poller = spawn_cert_poller(
            Arc::clone(&signer),
            Duration::from_millis(15),
            Arc::new(CertSync::default()),
            shutdown_rx,
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            0,
            "poller must skip ticks while the donor is saturated"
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
            .unwrap()
            .unwrap();
        drop(held);
        server.abort();
    }

    #[tokio::test]
    async fn stale_rotated_cert_is_still_checked_against_the_local_key() {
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

        let sync = Arc::new(CertSync::new(Some(cert_path.clone()), Some(key_path)));
        let stale_seq = sync.next_seq();
        let newer_seq = sync.next_seq();
        assert!(sync
            .write_if_newer(newer_seq, cert_newer.clone())
            .await
            .unwrap());

        let err = sync_rotated_cert(&sync, stale_seq, cert_stale_wrong_key)
            .await
            .unwrap_err();
        assert!(matches!(err, SignerError::TlsKeyMismatch { .. }), "{err:?}");
        // Newer cert on disk must remain untouched.
        assert_cert_pem_eq(&cert_path, &cert_newer);
    }

    #[tokio::test]
    async fn duplicate_sec_fetch_site_header_is_rejected() {
        let (addr, handle) = spawn_router(test_http_config(None, None));
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /health HTTP/1.1\r\n\
                 Host: {addr}\r\n\
                 Sec-Fetch-Site: none\r\n\
                 Sec-Fetch-Site: cross-site\r\n\
                 Connection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        handle.graceful_shutdown(Some(Duration::from_secs(1)));
    }

    #[test]
    fn rotation_sync_propagates_key_errors_and_softens_cert_write_errors() {
        let err = classify_rotation_sync_result(Err(SignerError::LocalKey {
            path: "/tmp/device.key.pem".into(),
            reason: "unreadable".into(),
        }))
        .unwrap_err();
        assert!(matches!(err, SignerError::LocalKey { .. }), "{err:?}");

        let err = classify_rotation_sync_result(Err(SignerError::TlsKeyMismatch {
            expected_spki: "a".into(),
            actual_spki: "b".into(),
        }))
        .unwrap_err();
        assert!(matches!(err, SignerError::TlsKeyMismatch { .. }), "{err:?}");

        assert!(
            !classify_rotation_sync_result(Err(SignerError::Donor("disk full".into()))).unwrap()
        );
        assert!(classify_rotation_sync_result(Ok(true)).unwrap());
    }
}

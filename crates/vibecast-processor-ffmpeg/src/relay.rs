//! LAN HTTP byte-range media relay matching DLNA/Sonos renderer headers.

use std::collections::{HashMap, VecDeque};
use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

pub use vibecast_audio_common::{local_address_for, normalize_ip, GuardedListener};

const RELAY_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_FILES_PER_SESSION: usize = 4;
const DEFAULT_MAX_TOTAL_FILES: usize = 32;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_MAX_HTTP_CONNS: usize = 32;
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_OPEN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
struct RelayEntry {
    path: PathBuf,
    mime_type: String,
    size: u64,
    converted: bool,
}

#[derive(Default)]
struct RelayStore {
    entries: HashMap<String, RelayEntry>,
    session_order: HashMap<String, VecDeque<String>>,
    global_order: VecDeque<String>,
    total_bytes: u64,
}

/// Bounded temporary-file HTTP server serving prepared audio files over LAN
/// with `Range` (`206`), `HEAD`, and DLNA/Sonos transfer headers.
pub struct MediaRelayServer {
    temp_dir: Mutex<Option<TempDir>>,
    temp_root: PathBuf,
    bind_host: String,
    auto_detected_host: bool,
    public_host: std::sync::RwLock<String>,
    port: u16,
    max_files_per_session: usize,
    max_total_files: usize,
    max_total_bytes: u64,
    store: Arc<RwLock<RelayStore>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for MediaRelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let host = self
            .public_host
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        f.debug_struct("MediaRelayServer")
            .field("bind_host", &self.bind_host)
            .field("public_host", &host)
            .field("port", &self.port)
            .finish()
    }
}

impl MediaRelayServer {
    /// Bind and spawn a relay server listening on `(bind_host, port)`.
    pub async fn start(
        bind_host: impl Into<String>,
        port: u16,
        public_host: Option<String>,
    ) -> std::io::Result<Self> {
        let bind_host = bind_host.into();
        let listener = TcpListener::bind((bind_host.as_str(), port)).await?;
        let bound_port = listener.local_addr()?.port();
        let (auto_detected_host, resolved_host) = match public_host {
            Some(host) if !host.trim().is_empty() => (false, host.trim().to_string()),
            _ if bind_host == "0.0.0.0" || bind_host == "::" || bind_host.is_empty() => {
                let detected = local_address_for("8.8.8.8")
                    .or_else(|_| local_address_for("192.0.2.1"))
                    .or_else(|_| local_address_for("2001:db8::1"))
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|_| {
                        tracing::warn!(
                            "unable to determine routed LAN IP for MediaRelayServer; falling back to 127.0.0.1"
                        );
                        "127.0.0.1".to_string()
                    });
                (true, detected)
            }
            _ => (false, bind_host.clone()),
        };

        let temp_dir = tokio::task::spawn_blocking(|| {
            tempfile::Builder::new()
                .prefix("vibecast-audio-relay-")
                .tempdir()
        })
        .await
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))??;
        let temp_root = temp_dir.path().to_path_buf();
        let store = Arc::new(RwLock::new(RelayStore::default()));
        let app_store = Arc::clone(&store);
        let router = Router::new()
            .route("/media/{token}", get(serve_media).head(head_media))
            .with_state(app_store);

        let guarded = GuardedListener::new(
            listener,
            DEFAULT_MAX_HTTP_CONNS,
            RELAY_IDLE_TIMEOUT,
            RELAY_HEADER_TIMEOUT,
            None,
            None,
        );
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let server = axum::serve(guarded, router).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            if let Err(error) = server.await {
                tracing::warn!(%error, "media relay HTTP server exited with error");
            }
        });

        Ok(Self {
            temp_dir: Mutex::new(Some(temp_dir)),
            temp_root,
            bind_host,
            auto_detected_host,
            public_host: std::sync::RwLock::new(resolved_host),
            port: bound_port,
            max_files_per_session: DEFAULT_MAX_FILES_PER_SESSION,
            max_total_files: DEFAULT_MAX_TOTAL_FILES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            store,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            task: Mutex::new(Some(task)),
        })
    }

    /// Update the advertised `public_host` only when `bind_host` was wildcarded
    /// and `[processor].public_host` was not explicitly configured.
    pub fn set_public_host_if_auto(&self, host: impl Into<String>) {
        if !self.auto_detected_host {
            return;
        }
        let h = host.into();
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            if let Ok(mut guard) = self.public_host.write() {
                *guard = trimmed.to_string();
            }
        }
    }

    /// Return current advertised `(host, port)` pair.
    #[must_use]
    pub fn public_origin(&self) -> (String, u16) {
        let host = self
            .public_host
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "127.0.0.1".to_string());
        (host, self.port)
    }

    /// Directory where the processor writes prepared temporary media files.
    #[must_use]
    pub fn temp_root(&self) -> &std::path::Path {
        &self.temp_root
    }

    /// Bound TCP port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Base HTTP URL (`http://<public_host>:<port>`).
    #[must_use]
    pub fn base_url(&self) -> String {
        let (host, port) = self.public_origin();
        format!("http://{}:{}", vibecast_sdk::format_url_host(&host), port)
    }

    /// Generate a fresh opaque file path inside the relay's temp directory.
    #[must_use]
    pub fn allocate_temp_path(&self, suffix: &str) -> PathBuf {
        let token = Uuid::new_v4().simple().to_string();
        let clean_suffix = suffix.trim_start_matches('.');
        let filename = if clean_suffix.is_empty() {
            token
        } else {
            format!("{token}.{clean_suffix}")
        };
        self.temp_root.join(filename)
    }

    /// Register a prepared file for `session_id`, returning its HTTP URL.
    pub async fn register_file(
        &self,
        session_id: &str,
        path: PathBuf,
        mime_type: String,
        size: u64,
        converted: bool,
    ) -> String {
        struct RegisteredEvictionGuard<'a> {
            store: &'a RwLock<RelayStore>,
            token: Option<String>,
            pending_evictions: Vec<PathBuf>,
        }
        impl Drop for RegisteredEvictionGuard<'_> {
            fn drop(&mut self) {
                if let Some(token) = self.token.take() {
                    if let Ok(mut guard) = self.store.write() {
                        if let Some(path) = remove_token_locked(&mut guard, &token) {
                            self.pending_evictions.push(path);
                        }
                    }
                }
                for path in self.pending_evictions.drain(..) {
                    let _ = std::fs::remove_file(path);
                }
            }
        }

        let mut path_guard = crate::TempFileCleanup::new(path);
        let token = Uuid::new_v4().simple().to_string();
        let evicted_paths = {
            let mut evicted_paths = Vec::new();
            let mut guard = self.store.write().unwrap();
            let owned_path = path_guard.path.take().expect("path present");
            guard.total_bytes = guard.total_bytes.saturating_add(size);
            guard.entries.insert(
                token.clone(),
                RelayEntry {
                    path: owned_path,
                    mime_type,
                    size,
                    converted,
                },
            );
            guard.global_order.push_back(token.clone());

            let mut expired_tokens = Vec::new();
            {
                let queue = guard
                    .session_order
                    .entry(session_id.to_string())
                    .or_default();
                queue.push_back(token.clone());
                while queue.len() > self.max_files_per_session {
                    if let Some(old_token) = queue.pop_front() {
                        expired_tokens.push(old_token);
                    }
                }
            }
            for old_token in expired_tokens {
                if let Some(old) = guard.entries.remove(&old_token) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(old.size);
                    evicted_paths.push(old.path);
                }
            }

            while (guard.entries.len() > self.max_total_files
                || guard.total_bytes > self.max_total_bytes)
                && !guard.global_order.is_empty()
            {
                let Some(oldest) = guard.global_order.pop_front() else {
                    break;
                };
                if oldest == token {
                    guard.global_order.push_back(oldest);
                    break;
                }
                if let Some(old) = guard.entries.remove(&oldest) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(old.size);
                    evicted_paths.push(old.path);
                }
            }
            evicted_paths
        };

        let mut evict_guard = RegisteredEvictionGuard {
            store: &self.store,
            token: Some(token.clone()),
            pending_evictions: evicted_paths,
        };
        while let Some(path) = evict_guard.pending_evictions.pop() {
            let _ = tokio::fs::remove_file(path).await;
        }
        evict_guard.token = None;
        format!("{}/media/{token}", self.base_url())
    }

    /// Remove and delete the temporary media file for a specific `/media/<token>` URL.
    pub async fn remove_url(&self, url: &str) {
        let Some(token) = url.rsplit('/').next().filter(|t| !t.is_empty()) else {
            return;
        };
        let evicted_path = {
            let mut guard = self.store.write().unwrap();
            remove_token_locked(&mut guard, token)
        };
        if let Some(path) = evicted_path {
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    /// Remove and delete all temporary media files owned by `session_id`.
    pub async fn remove_session(&self, session_id: &str) {
        let evicted_paths = {
            let mut evicted_paths = Vec::new();
            let mut guard = self.store.write().unwrap();
            if let Some(tokens) = guard.session_order.remove(session_id) {
                for token in tokens {
                    if let Some(entry) = guard.entries.remove(&token) {
                        guard.total_bytes = guard.total_bytes.saturating_sub(entry.size);
                        evicted_paths.push(entry.path);
                    }
                }
            }
            evicted_paths
        };
        for path in evicted_paths {
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    /// Gracefully shut down the HTTP listener and remove all registered files.
    pub async fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let task = self.task.lock().unwrap().take();
        if let Some(task) = task {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        let paths: Vec<PathBuf> = {
            let mut guard = self.store.write().unwrap();
            guard.session_order.clear();
            guard.global_order.clear();
            guard.total_bytes = 0;
            guard.entries.drain().map(|(_, e)| e.path).collect()
        };
        for path in paths {
            let _ = tokio::fs::remove_file(path).await;
        }
        if let Some(dir) = self.temp_dir.lock().unwrap().take() {
            let _ = tokio::task::spawn_blocking(move || drop(dir)).await;
        }
    }
}

fn remove_token_locked(guard: &mut RelayStore, token: &str) -> Option<PathBuf> {
    let entry = guard.entries.remove(token)?;
    guard.total_bytes = guard.total_bytes.saturating_sub(entry.size);
    guard.global_order.retain(|t| t != token);
    guard.session_order.retain(|_, queue| {
        queue.retain(|t| t != token);
        !queue.is_empty()
    });
    Some(entry.path)
}

async fn head_media(
    Path(token): Path<String>,
    State(store): State<Arc<RwLock<RelayStore>>>,
    headers: HeaderMap,
) -> Response {
    serve_common(&token, &store, &headers, true).await
}

async fn serve_media(
    Path(token): Path<String>,
    State(store): State<Arc<RwLock<RelayStore>>>,
    headers: HeaderMap,
) -> Response {
    serve_common(&token, &store, &headers, false).await
}

async fn serve_common(
    token: &str,
    store: &Arc<RwLock<RelayStore>>,
    req_headers: &HeaderMap,
    is_head: bool,
) -> Response {
    let entry = store.read().unwrap().entries.get(token).cloned();
    let Some(entry) = entry else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let parsed_range = match req_headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match parse_byte_range(raw, entry.size) {
            Ok(range) => Some(range),
            Err(()) => {
                let mut builder = Response::builder().status(StatusCode::RANGE_NOT_SATISFIABLE);
                if let Ok(val) = HeaderValue::from_str(&format!("bytes */{}", entry.size)) {
                    builder = builder.header(CONTENT_RANGE, val);
                }
                return builder
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::RANGE_NOT_SATISFIABLE.into_response());
            }
        },
        None => None,
    };

    let (status, start, len) = match parsed_range {
        Some((start, end)) => (StatusCode::PARTIAL_CONTENT, start, end - start + 1),
        None => (StatusCode::OK, 0, entry.size),
    };

    let body = if is_head {
        match tokio::time::timeout(RELAY_OPEN_TIMEOUT, tokio::fs::try_exists(&entry.path)).await {
            Ok(Ok(true)) => Body::empty(),
            _ => return StatusCode::NOT_FOUND.into_response(),
        }
    } else {
        let Ok(Ok(mut file)) =
            tokio::time::timeout(RELAY_OPEN_TIMEOUT, tokio::fs::File::open(&entry.path)).await
        else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let limited = file.take(len);
        Body::from_stream(ReaderStream::with_capacity(limited, RELAY_CHUNK_BYTES))
    };

    let features = dlna_features(&entry.mime_type, entry.converted);
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, entry.mime_type)
        .header(CONTENT_LENGTH, len.to_string())
        .header(ACCEPT_RANGES, "bytes")
        .header("contentFeatures.dlna.org", features)
        .header("transferMode.dlna.org", "Streaming")
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header(CONNECTION, "close");

    if status == StatusCode::PARTIAL_CONTENT {
        let range_val = format!("bytes {start}-{}/{}", start + len - 1, entry.size);
        builder = builder.header(CONTENT_RANGE, range_val);
    }

    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn dlna_features(mime: &str, converted: bool) -> String {
    let pn = if mime.eq_ignore_ascii_case("audio/mpeg") {
        "DLNA.ORG_PN=MP3;"
    } else {
        ""
    };
    let ci = u8::from(converted);
    format!("{pn}DLNA.ORG_OP=01;DLNA.ORG_CI={ci};DLNA.ORG_FLAGS=01700000000000000000000000000000")
}

/// Parse single byte range `bytes=START-END`, `bytes=START-`, or `bytes=-SUFFIX`
/// (`bytes=` matched safely across UTF-8 boundaries and case-insensitively).
fn parse_byte_range(raw: &str, total: u64) -> Result<(u64, u64), ()> {
    if total == 0 {
        return Err(());
    }
    let trimmed = raw.trim();
    let Some(prefix) = trimmed.get(..6) else {
        return Err(());
    };
    if !prefix.eq_ignore_ascii_case("bytes=") {
        return Err(());
    }
    let spec = trimmed.get(6..).ok_or(())?;
    if spec.contains(',') {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total.saturating_sub(suffix);
        return Ok((start, total - 1));
    }
    let start: u64 = start_s.parse().map_err(|_| ())?;
    if start >= total {
        return Err(());
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        let parsed_end: u64 = end_s.parse().map_err(|_| ())?;
        if parsed_end < start {
            return Err(());
        }
        parsed_end.min(total - 1)
    };
    Ok((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_bracketed_ipv6_and_utf8_range_safety() {
        let ip = local_address_for("[::1]").unwrap();
        assert_eq!(ip, std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        assert_eq!(parse_byte_range("BYTES=0-3", 10), Ok((0, 3)));
        assert!(parse_byte_range("⚡=0-3", 10).is_err());
    }
}

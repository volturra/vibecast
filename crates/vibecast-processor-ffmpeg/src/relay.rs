//! LAN HTTP byte-range media relay matching DLNA/Sonos renderer headers.

use std::collections::{HashMap, VecDeque};
use std::io::SeekFrom;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{ACCEPT_RANGES, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, RwLock};
use tokio::task::JoinHandle;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

const RELAY_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_FILES_PER_SESSION: usize = 2;

/// Determine the local IP address routed toward `target_host` using a
/// connectionless UDP socket probe (no packets are transmitted).
pub fn local_address_for(target_host: &str) -> std::io::Result<IpAddr> {
    if let Ok(ip) = target_host.trim().parse::<IpAddr>() {
        if ip.is_loopback() {
            return Ok(if ip.is_ipv6() {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            });
        }
    }
    let bind_addr: SocketAddr = if target_host.contains(':') {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.connect((target_host, 9))?;
    Ok(sock.local_addr()?.ip())
}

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
}

/// Bounded temporary-file HTTP server serving prepared audio files over LAN
/// with `Range` (`206`), `HEAD`, and DLNA/Sonos transfer headers.
pub struct MediaRelayServer {
    _temp_dir: Arc<TempDir>,
    temp_root: PathBuf,
    bind_host: String,
    public_host: String,
    port: u16,
    max_files_per_session: usize,
    store: Arc<RwLock<RelayStore>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for MediaRelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaRelayServer")
            .field("bind_host", &self.bind_host)
            .field("public_host", &self.public_host)
            .field("port", &self.port)
            .finish()
    }
}

impl MediaRelayServer {
    /// Bind and spawn a relay server listening on `(bind_host, port)`.
    ///
    /// If `public_host` is `None` and `bind_host` is a wildcard address
    /// (`0.0.0.0` or `::`), the host's default LAN IP is resolved once at startup.
    pub async fn start(
        bind_host: impl Into<String>,
        port: u16,
        public_host: Option<String>,
    ) -> std::io::Result<Self> {
        let bind_host = bind_host.into();
        let listener = TcpListener::bind((bind_host.as_str(), port)).await?;
        let bound_port = listener.local_addr()?.port();
        let public_host = match public_host {
            Some(host) if !host.trim().is_empty() => host.trim().to_string(),
            _ if bind_host == "0.0.0.0" || bind_host == "::" || bind_host.is_empty() => {
                local_address_for("8.8.8.8")
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|_| "127.0.0.1".to_string())
            }
            _ => bind_host.clone(),
        };

        let temp_dir = Arc::new(
            tempfile::Builder::new()
                .prefix("vibecast-audio-relay-")
                .tempdir()?,
        );
        let temp_root = temp_dir.path().to_path_buf();
        let store = Arc::new(RwLock::new(RelayStore::default()));
        let app_store = Arc::clone(&store);
        let router = Router::new()
            .route("/media/{token}", get(serve_media).head(head_media))
            .with_state(app_store);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let server = axum::serve(listener, router).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            if let Err(error) = server.await {
                tracing::warn!(%error, "media relay HTTP server exited with error");
            }
        });

        Ok(Self {
            _temp_dir: temp_dir,
            temp_root,
            bind_host,
            public_host,
            port: bound_port,
            max_files_per_session: DEFAULT_MAX_FILES_PER_SESSION,
            store,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            task: Mutex::new(Some(task)),
        })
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
        format!(
            "http://{}:{}",
            vibecast_sdk::format_url_host(&self.public_host),
            self.port
        )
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
    /// Evicts older files past `max_files_per_session` for that session.
    pub async fn register_file(
        &self,
        session_id: &str,
        path: PathBuf,
        mime_type: String,
        size: u64,
        converted: bool,
    ) -> String {
        let token = Uuid::new_v4().simple().to_string();
        let mut evicted_paths = Vec::new();
        {
            let mut guard = self.store.write().await;
            guard.entries.insert(
                token.clone(),
                RelayEntry {
                    path,
                    mime_type,
                    size,
                    converted,
                },
            );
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
                    evicted_paths.push(old.path);
                }
            }
        }
        for path in evicted_paths {
            let _ = tokio::fs::remove_file(path).await;
        }
        format!("{}/media/{token}", self.base_url())
    }

    /// Remove and delete all temporary media files owned by `session_id`.
    pub async fn remove_session(&self, session_id: &str) {
        let mut evicted_paths = Vec::new();
        {
            let mut guard = self.store.write().await;
            if let Some(tokens) = guard.session_order.remove(session_id) {
                for token in tokens {
                    if let Some(entry) = guard.entries.remove(&token) {
                        evicted_paths.push(entry.path);
                    }
                }
            }
        }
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
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), task).await;
        }
        let paths: Vec<PathBuf> = {
            let mut guard = self.store.write().await;
            guard.session_order.clear();
            guard.entries.drain().map(|(_, e)| e.path).collect()
        };
        for path in paths {
            let _ = tokio::fs::remove_file(path).await;
        }
    }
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
    let entry = {
        let guard = store.read().await;
        guard.entries.get(token).cloned()
    };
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
        Body::empty()
    } else {
        let Ok(mut file) = tokio::fs::File::open(&entry.path).await else {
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

/// Parse single byte range `bytes=START-END`, `bytes=START-`, or `bytes=-SUFFIX`.
fn parse_byte_range(raw: &str, total: u64) -> Result<(u64, u64), ()> {
    if total == 0 {
        return Err(());
    }
    let spec = raw.trim().strip_prefix("bytes=").ok_or(())?;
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

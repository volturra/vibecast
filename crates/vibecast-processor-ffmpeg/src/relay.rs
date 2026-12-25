//! LAN HTTP relay serving prepared files with byte ranges and DLNA response headers.

use std::collections::{HashMap, VecDeque};
use std::io::SeekFrom;
use std::net::{IpAddr, Ipv4Addr};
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

use vibecast_audio_common::{local_address_for, GuardedListener};

const RELAY_CHUNK_BYTES: usize = 64 * 1024;
/// A session is one load here. It has one audio file and one cover. Only a load that is repeated
/// under the same ID has more, of which the sink may still read the last ones.
const DEFAULT_MAX_FILES_PER_SESSION: usize = 4;
const DEFAULT_MAX_TOTAL_FILES: usize = 32;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
/// Largest-size files the relay keeps room for, so one speaker's load does not evict the
/// file another is playing.
const FILES_WITHIN_TOTAL_BYTES: u64 = 8;
const DEFAULT_MAX_HTTP_CONNS: usize = 32;
/// Leaves connections to the speakers if one LAN client opens as many as it can.
const MAX_HTTP_CONNS_PER_PEER: usize = DEFAULT_MAX_HTTP_CONNS / 2;
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_OPEN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
struct RelayEntry {
    path: PathBuf,
    mime_type: String,
    size: u64,
}

#[derive(Default)]
struct RelayStore {
    entries: HashMap<String, RelayEntry>,
    session_order: HashMap<String, VecDeque<String>>,
    global_order: VecDeque<String>,
    total_bytes: u64,
    /// The user this process runs as, who owns the temp directory.
    owner: u32,
}

/// Serves prepared audio and cover art over LAN HTTP, with `Range` (`206`), `HEAD`, and
/// DLNA/Sonos transfer headers. Limits the number and total size of its files.
pub struct MediaRelayServer {
    temp_dir: Mutex<Option<TempDir>>,
    bind_host: String,
    ipv4_only: bool,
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
        let local_addr = listener.local_addr()?;
        let (bound_port, ipv4_only) = (local_addr.port(), local_addr.is_ipv4());
        let (auto_detected_host, resolved_host) = match public_host {
            Some(host) if !host.trim().is_empty() => (false, host.trim().to_string()),
            _ if vibecast_sdk::is_wildcard_host_str(&bind_host) => {
                let detected = detect_lan_ip(ipv4_only).unwrap_or_else(|| {
                    tracing::warn!("no routed LAN IP yet for MediaRelayServer; using 127.0.0.1");
                    Ipv4Addr::LOCALHOST.into()
                });
                (true, detected.to_string())
            }
            _ => (false, bind_host.clone()),
        };

        let (temp_dir, owner) = tokio::task::spawn_blocking(|| {
            let dir = create_temp_dir()?;
            let owner = owner_of(&dir.path().symlink_metadata()?);
            Ok::<_, std::io::Error>((dir, owner))
        })
        .await
        .map_err(std::io::Error::other)??;
        let store = Arc::new(RwLock::new(RelayStore {
            owner,
            ..RelayStore::default()
        }));
        let app_store = Arc::clone(&store);
        let router = Router::new()
            .route("/media/{token}", get(serve_media).head(head_media))
            // One request per connection, errors included, so that a client without a media
            // token cannot keep a connection slot.
            .layer(axum::middleware::map_response(close_connection))
            .with_state(app_store);

        let guarded = GuardedListener::new(
            listener,
            DEFAULT_MAX_HTTP_CONNS,
            RELAY_IDLE_TIMEOUT,
            RELAY_HEADER_TIMEOUT,
            None,
            None,
        )
        .with_max_per_peer(MAX_HTTP_CONNS_PER_PEER);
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
            bind_host,
            ipv4_only,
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

    /// Raise the limit on all files together to fit several of `max_file_bytes`.
    pub(crate) fn fit_total_bytes_to(&mut self, max_file_bytes: u64) {
        self.max_total_bytes = max_file_bytes
            .saturating_mul(FILES_WITHIN_TOTAL_BYTES)
            .max(DEFAULT_MAX_TOTAL_BYTES);
    }

    /// Replace the advertised host, unless [`start`](Self::start) got a `public_host` or a
    /// `bind_host` that is not a wildcard address. An IPv6 address is ignored if the relay
    /// listens on IPv4 only.
    pub fn set_public_host_if_auto(&self, host: impl Into<String>) {
        if !self.auto_detected_host {
            return;
        }
        let h = host.into();
        let trimmed = h.trim();
        let ip = vibecast_audio_common::parse_ip_ignoring_zone(trimmed);
        let unreachable = self.ipv4_only && ip.is_some_and(|ip| ip.is_ipv6());
        if !trimmed.is_empty() && !unreachable {
            if let Ok(mut guard) = self.public_host.write() {
                *guard = trimmed.to_string();
            }
        }
    }

    /// Advertised `(host, port)`.
    ///
    /// Instead of an auto-detected host that is loopback, or that this machine does not have
    /// at the moment, this is the detected LAN address, unless the media checks would refuse
    /// it as restricted.
    #[must_use]
    pub fn public_origin(&self) -> (String, u16) {
        let host = self
            .public_host
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "127.0.0.1".to_string());
        if self.auto_detected_host {
            if let Some(current) = replacement_host(&host, || detect_lan_ip(self.ipv4_only)) {
                return (current, self.port);
            }
        }
        (host, self.port)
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

    /// Generate a fresh opaque file path inside the relay's temp directory, which is replaced
    /// if a cleaner of temporary files has removed it. Fails after the shutdown.
    pub fn allocate_temp_path(&self, suffix: &str) -> std::io::Result<PathBuf> {
        let mut guard = self.temp_dir.lock().unwrap();
        let dir = guard
            .as_mut()
            .ok_or_else(|| std::io::Error::other("the media relay is shut down"))?;
        let owner = self.store.read().unwrap().owner;
        if !is_own_dir(dir.path(), owner) {
            // Whatever has the old name now is not ours to delete.
            let _ = std::mem::replace(dir, create_temp_dir()?).keep();
        }
        let token = Uuid::new_v4().simple().to_string();
        let clean_suffix = suffix.trim_start_matches('.');
        let filename = if clean_suffix.is_empty() {
            token
        } else {
            format!("{token}.{clean_suffix}")
        };
        Ok(dir.path().join(filename))
    }

    /// Serve the file at `path`, of exactly `size` bytes, for `session_id`, and return its
    /// HTTP URL. The relay owns the file from now on. This deletes the oldest files if the
    /// session has more than 4, or all sessions together exceed the limits.
    pub async fn register_file(
        &self,
        session_id: &str,
        path: PathBuf,
        mime_type: String,
        size: u64,
    ) -> String {
        struct RegisteredEvictionGuard<'a> {
            store: &'a RwLock<RelayStore>,
            token: Option<String>,
            pending_evictions: PendingDeletes,
        }
        impl Drop for RegisteredEvictionGuard<'_> {
            fn drop(&mut self) {
                if let Some(token) = self.token.take() {
                    if let Ok(mut guard) = self.store.write() {
                        if let Some(path) = remove_token_locked(&mut guard, &token) {
                            self.pending_evictions.0.push(path);
                        }
                    }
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
                evicted_paths.extend(remove_token_locked(&mut guard, &old_token));
            }

            while (guard.entries.len() > self.max_total_files
                || guard.total_bytes > self.max_total_bytes)
                && guard.global_order.front() != Some(&token)
            {
                let Some(oldest) = guard.global_order.pop_front() else {
                    break;
                };
                evicted_paths.extend(remove_token_locked(&mut guard, &oldest));
            }
            evicted_paths
        };

        let mut evict_guard = RegisteredEvictionGuard {
            store: &self.store,
            token: Some(token.clone()),
            pending_evictions: PendingDeletes(evicted_paths),
        };
        evict_guard.pending_evictions.finish().await;
        evict_guard.token = None;
        format!("{}/media/{token}", self.base_url())
    }

    /// Delete the temporary media file behind a `/media/<token>` URL.
    pub async fn remove_url(&self, url: &str) {
        self.take_url(url).finish().await;
    }

    /// Forget the file behind `url`. It is deleted when the result is dropped.
    pub(crate) fn take_url(&self, url: &str) -> PendingDeletes {
        let token = url.rsplit('/').next().unwrap_or_default();
        let path = remove_token_locked(&mut self.store.write().unwrap(), token);
        PendingDeletes(path.into_iter().collect())
    }

    /// Delete all temporary media files owned by `session_id`.
    pub async fn remove_session(&self, session_id: &str) {
        let mut evicted = PendingDeletes(Vec::new());
        {
            let mut guard = self.store.write().unwrap();
            let tokens = guard.session_order.remove(session_id).unwrap_or_default();
            for token in tokens {
                evicted.0.extend(remove_token_locked(&mut guard, &token));
            }
        }
        evicted.finish().await;
    }

    /// Shut down the HTTP server and remove all registered files. Responses that are still
    /// running after 3 seconds are cut.
    pub async fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let task = self.task.lock().unwrap().take();
        if let Some(mut task) = task {
            let stopped = tokio::time::timeout(Duration::from_secs(3), &mut task).await;
            if stopped.is_err() {
                task.abort();
            }
        }
        let paths: Vec<PathBuf> = {
            let mut guard = self.store.write().unwrap();
            guard.session_order.clear();
            guard.global_order.clear();
            guard.total_bytes = 0;
            guard.entries.drain().map(|(_, e)| e.path).collect()
        };
        PendingDeletes(paths).finish().await;
        let dir = self.temp_dir.lock().unwrap().take();
        if let Some(dir) = dir {
            let _ = tokio::task::spawn_blocking(move || drop(dir)).await;
        }
    }
}

fn create_temp_dir() -> std::io::Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("vibecast-audio-relay-");
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    builder.tempdir()
}

#[cfg(unix)]
fn owner_of(metadata: &std::fs::Metadata) -> u32 {
    std::os::unix::fs::MetadataExt::uid(metadata)
}

#[cfg(not(unix))]
fn owner_of(_metadata: &std::fs::Metadata) -> u32 {
    0
}

/// Whether `dir` is a directory of the user `owner`. Once a cleaner of temporary files has
/// removed the relay's directory, another local user can create one with its name.
fn is_own_dir(dir: &std::path::Path, owner: u32) -> bool {
    dir.symlink_metadata()
        .is_ok_and(|metadata| metadata.is_dir() && owner_of(&metadata) == owner)
}

/// This machine's address on the routed network; IPv4 only if `ipv4_only`.
fn detect_lan_ip(ipv4_only: bool) -> Option<IpAddr> {
    ["8.8.8.8", "192.0.2.1", "2001:db8::1"]
        .iter()
        .filter_map(|target| local_address_for(target).ok())
        .find(|ip| ip.is_ipv4() || !ipv4_only)
}

/// The host to advertise instead of `host`, if that is a loopback address (there was no
/// network at the start) or one that this machine no longer has. Sinks on this machine would
/// refuse a restricted address.
fn replacement_host(host: &str, detect: impl FnOnce() -> Option<IpAddr>) -> Option<String> {
    let ip: IpAddr = host.parse().ok()?;
    if !ip.is_loopback() && std::net::UdpSocket::bind((ip, 0)).is_ok() {
        return None;
    }
    detect()
        .filter(|ip| !vibecast_sdk::is_restricted_ip(*ip, false))
        .map(|ip| ip.to_string())
}

/// Files the store no longer knows. They are deleted even if the task that does it is
/// aborted.
pub(crate) struct PendingDeletes(Vec<PathBuf>);

impl PendingDeletes {
    async fn finish(&mut self) {
        while let Some(path) = self.0.pop() {
            let _ = tokio::fs::remove_file(path).await;
        }
    }
}

impl Drop for PendingDeletes {
    fn drop(&mut self) {
        for path in self.0.drain(..) {
            let _ = std::fs::remove_file(path);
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

async fn close_connection(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    response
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
    let (entry, owner) = {
        let store = store.read().unwrap();
        (store.entries.get(token).cloned(), store.owner)
    };
    let Some(entry) = entry else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let parsed_range = match req_headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match parse_byte_range(raw, entry.size) {
            Ok(range) => range,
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

    let path = entry.path.clone();
    let open = tokio::task::spawn_blocking(move || {
        path.parent()
            .is_some_and(|dir| is_own_dir(dir, owner))
            .then(|| std::fs::File::open(&path).ok())
            .flatten()
    });
    let Ok(Ok(Some(file))) = tokio::time::timeout(RELAY_OPEN_TIMEOUT, open).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let body = if is_head {
        Body::empty()
    } else {
        let mut file = tokio::fs::File::from_std(file);
        if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let limited = file.take(len);
        Body::from_stream(ReaderStream::with_capacity(limited, RELAY_CHUNK_BYTES))
    };

    let features = dlna_features(&entry.mime_type);
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, entry.mime_type)
        .header(CONTENT_LENGTH, len.to_string())
        .header(ACCEPT_RANGES, "bytes")
        .header("contentFeatures.dlna.org", features)
        .header("transferMode.dlna.org", "Streaming")
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff");

    if status == StatusCode::PARTIAL_CONTENT {
        let range_val = format!("bytes {start}-{}/{}", start + len - 1, entry.size);
        builder = builder.header(CONTENT_RANGE, range_val);
    }

    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Says the same as the metadata that the sinks send to the renderer: `CI=0`, not converted.
fn dlna_features(mime: &str) -> String {
    let pn = if mime.eq_ignore_ascii_case("audio/mpeg") {
        "DLNA.ORG_PN=MP3;"
    } else {
        ""
    };
    format!("{pn}DLNA.ORG_OP=01;DLNA.ORG_CI=0;DLNA.ORG_FLAGS=01700000000000000000000000000000")
}

/// The inclusive `(start, end)` offsets that a `Range` header asks for. `None` if it is to be
/// ignored: it is malformed, in another unit, or names several ranges. An error if it lies
/// outside the file.
fn parse_byte_range(raw: &str, total: u64) -> Result<Option<(u64, u64)>, ()> {
    let parse_u64 = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let range = raw
        .split_once('=')
        .filter(|(unit, _)| unit.trim().eq_ignore_ascii_case("bytes"))
        .and_then(|(_, range)| range.split_once('-'));
    let Some((first, last)) = range else {
        return Ok(None);
    };
    let (first, last) = (first.trim(), last.trim());
    let (start, end) = match (parse_u64(first), parse_u64(last)) {
        (Some(start), Some(end)) if start <= end => (start, end),
        (Some(start), None) if last.is_empty() => (start, u64::MAX),
        (None, Some(count)) if first.is_empty() => (total.saturating_sub(count), u64::MAX),
        _ => return Ok(None),
    };
    if start >= total {
        return Err(());
    }
    Ok(Some((start, end.min(total - 1))))
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::Poll;

    use super::*;

    #[test]
    fn handles_bracketed_ipv6_and_utf8_range_safety() {
        let ip = local_address_for("[::1]").unwrap();
        assert_eq!(ip, std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        for (range, expected) in [
            ("BYTES=0-3", Ok(Some((0, 3)))),
            ("bytes=4-", Ok(Some((4, 9)))),
            ("bytes=-3", Ok(Some((7, 9)))),
            ("bytes=-30", Ok(Some((0, 9)))),
            ("bytes=8-30", Ok(Some((8, 9)))),
            ("bytes=10-", Err(())),
            ("bytes=-0", Err(())),
            ("⚡=0-3", Ok(None)),
            ("bytes=3-1", Ok(None)),
            ("bytes=0-1,4-5", Ok(None)),
            ("bytes=x-", Ok(None)),
        ] {
            assert_eq!(parse_byte_range(range, 10), expected, "{range}");
        }
    }

    /// Register a file for each of `sessions`. Returns the paths.
    async fn register(relay: &MediaRelayServer, sessions: &[&str]) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for session in sessions {
            let path = relay.allocate_temp_path("mp3").unwrap();
            std::fs::write(&path, b"x").unwrap();
            relay
                .register_file(session, path.clone(), "audio/mpeg".into(), 1)
                .await;
            paths.push(path);
        }
        paths
    }

    #[tokio::test]
    async fn one_client_cannot_take_every_connection() {
        let relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        let mut open = Vec::new();
        for i in 0..=MAX_HTTP_CONNS_PER_PEER {
            let address = ("127.0.0.1", relay.port());
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let wait = Duration::from_millis(if i < MAX_HTTP_CONNS_PER_PEER {
                20
            } else {
                5000
            });
            let end = tokio::time::timeout(wait, stream.read_u8()).await;
            assert_eq!(end.is_ok(), i == MAX_HTTP_CONNS_PER_PEER, "{i}");
            open.push(stream);
        }
    }

    #[tokio::test]
    async fn the_oldest_files_are_evicted_and_forgotten() {
        let mut relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        relay.max_files_per_session = 2;
        relay.max_total_files = 3;
        let paths = register(&relay, &["a", "a", "a", "b", "b"]).await;
        let kept: Vec<_> = paths.iter().map(|path| path.exists()).collect();
        assert_eq!(kept, [false, false, true, true, true]);

        relay.remove_session("b").await;
        let store = relay.store.read().unwrap();
        assert_eq!((store.entries.len(), store.total_bytes), (1, 1));
        assert_eq!(
            (store.global_order.len(), store.session_order.len()),
            (1, 1)
        );
    }

    #[tokio::test]
    async fn a_removed_temp_directory_is_replaced() {
        let relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        let path = relay.allocate_temp_path("mp3").unwrap();
        let dir = path.parent().unwrap();
        assert_eq!(
            relay.allocate_temp_path("mp3").unwrap().parent(),
            Some(dir),
            "kept"
        );
        std::fs::remove_dir(dir).unwrap();
        let replaced = relay.allocate_temp_path("mp3").unwrap();
        std::fs::write(&replaced, b"x").unwrap();
        #[cfg(unix)]
        {
            let metadata = replaced.parent().unwrap().metadata().unwrap();
            let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
            assert_eq!(mode & 0o777, 0o700);
        }

        relay.shutdown().await;
        assert!(relay.allocate_temp_path("mp3").is_err());
        assert!(!replaced.parent().unwrap().exists());
    }

    /// A test cannot create another user's directory, so it changes the owner the relay expects.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_temp_directory_of_another_user_is_not_used() {
        let relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        let path = relay.allocate_temp_path("mp3").unwrap();
        std::fs::write(&path, b"x").unwrap();
        let url = relay
            .register_file("a", path.clone(), "audio/mpeg".into(), 1)
            .await;
        let client = reqwest::Client::new();
        let statuses = || async {
            let get = client.get(&url).send().await.unwrap().status();
            (get, client.head(&url).send().await.unwrap().status())
        };
        assert_eq!(statuses().await, (StatusCode::OK, StatusCode::OK));

        relay.store.write().unwrap().owner ^= 1;
        assert_eq!(
            statuses().await,
            (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND)
        );
        let next = relay.allocate_temp_path("mp3").unwrap();
        assert_ne!(next.parent(), path.parent());
        assert!(path.exists(), "the directory of another user was deleted");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn an_auto_detected_host_is_replaced_once_it_is_gone() {
        let vpn = || Some("10.8.0.2".parse().unwrap());
        let cgnat = || Some("100.101.102.103".parse().unwrap());
        // 203.0.113.1 is a documentation address, which no machine has.
        for gone in ["127.0.0.1", "203.0.113.1"] {
            assert_eq!(replacement_host(gone, vpn).as_deref(), Some("10.8.0.2"));
            assert_eq!(replacement_host(gone, cgnat), None);
            assert_eq!(replacement_host(gone, || None), None);
        }
        let Some(own) = detect_lan_ip(true) else {
            return;
        };
        assert!(own.is_ipv4());
        assert_eq!(replacement_host(&own.to_string(), vpn), None);

        let relay = MediaRelayServer::start("0.0.0.0", 0, None).await.unwrap();
        relay.set_public_host_if_auto("203.0.113.1");
        if !vibecast_sdk::is_restricted_ip(own, false) {
            assert_eq!(relay.public_origin().0, own.to_string());
        }
    }

    #[tokio::test]
    async fn an_ipv4_relay_does_not_advertise_an_ipv6_host() {
        let relay = MediaRelayServer::start("0.0.0.0", 0, None).await.unwrap();
        relay.set_public_host_if_auto("192.0.2.1");
        relay.set_public_host_if_auto("2001:db8::1");
        assert_eq!(*relay.public_host.read().unwrap(), "192.0.2.1");
    }

    #[tokio::test]
    async fn an_aborted_session_stop_still_deletes_all_files() {
        let mut relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        (relay.max_files_per_session, relay.max_total_files) = (50, 50);
        let paths = register(&relay, &["a"; 50]).await;
        let mut stop = Box::pin(relay.remove_session("a"));
        let first_poll = std::future::poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx))).await;
        assert!(first_poll.is_pending());
        drop(stop);
        tokio::time::timeout(Duration::from_secs(5), async {
            while paths.iter().any(|path| path.exists()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a file was left behind");
    }

    #[test]
    fn parse_byte_range_rejects_plus_prefixed_offsets() {
        assert_eq!(parse_byte_range("bytes=+0-3", 10), Ok(None));
        assert_eq!(parse_byte_range("bytes=-+4", 10), Ok(None));
        assert_eq!(parse_byte_range("bytes=0-3", 10), Ok(Some((0, 3))));
    }
}

//! The player bridge: an axum HTTP/WebSocket server where external players
//! (browser / Kodi) register, receive their command stream, and report playback
//! state — plus the proxy routes for DRM licenses, manifests and media bytes.
//!
//! Each `/player` WebSocket connection is an independent player: its first frame
//! is a `register` message carrying the player's id, name, and capabilities. The
//! bridge emits a [`PlayerEvent::Registered`] carrying a per-player command sink
//! ([`Player`]) and a per-player [`PlayerReport`] stream, so the orchestrator can
//! give that player its own Cast receiver. There is no cross-player fan-out: a
//! command sent to one player's sink reaches only that player's socket.
//!
//! The license, manifest and media handler registries are plain maps shared across
//! all players' receivers. Each receiver chooses a globally unique key, the
//! `session_id` of a [`ProxyRegistrar`], for every load.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::header::{
    ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, HOST, ORIGIN, RANGE,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, Method, StatusCode, Version};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinHandle;
use url::Url;

use vibecast_player_api::headers::{filter_upstream_headers, filter_upstream_response_headers};
use vibecast_player_api::{
    normalize_and_validate_registration, AppSettingsPayload, ClientMessage, LicenseHandler,
    LicenseRequest, ManifestHandler, ManifestProxyRequest, MediaHandler, MediaProxyRequest, Player,
    PlayerCommand, PlayerRegistration, PlayerReport, ProxyRegistrar, RouteId, RouteKind,
    ServerMessage, SettingOptionPayload, SettingPayload, SettingsSnapshotMessage,
    SettingsUpdateResultMessage, SettingsUpdateStatus, CLOSE_CODE_REJECTED, CLOSE_CODE_SUPERSEDED,
};
use vibecast_sdk::{
    base_mime, constant_time_eq, format_url_host, is_loopback_host_str, is_loopback_ip,
    parse_byte_range, resolve_loopback_host, strip_host_brackets,
};
use vibecast_settings::{
    AppSettingsReader, AppSettingsSchema, PlayerSettings, SettingDescriptor, SettingMutation,
    SettingValue, SettingsService, SettingsServiceError, SettingsSnapshot,
};

use crate::listener::{counted_as, BoundedListener, ConnectionLimits, Peer, PeerUsage, Slot};
use crate::web::{PLAYER_HTML, PLAYER_HTML_CONTENT_TYPE, PLAYER_JS, PLAYER_JS_CONTENT_TYPE};

/// Lifecycle events emitted by the bridge as players connect and disconnect.
///
/// Both variants carry an `epoch`: a per-connection token, unique across the
/// bridge's lifetime, that distinguishes two sockets sharing the same
/// `player_id` (two browser tabs, or an overlapping reconnect). The orchestrator
/// uses it so a stale connection's [`Disconnected`](Self::Disconnected) can't
/// tear down the newer receiver that replaced it.
pub enum PlayerEvent {
    /// A player registered. Carries its command sink and report stream so the
    /// orchestrator can bind it to a dedicated Cast receiver.
    Registered {
        /// Reported identity + capabilities (boxed: much larger than the other
        /// variant).
        registration: Box<PlayerRegistration>,
        /// Command sink for this player (routes only to its socket).
        player: Arc<dyn Player>,
        /// Playback reports from this player.
        reports: mpsc::Receiver<PlayerReport>,
        /// Settings scoped to this player's stable id.
        settings: PlayerSettings,
        /// Per-connection token identifying the socket this registration came
        /// from.
        epoch: u64,
    },
    /// The player with this id disconnected; the orchestrator tears down its receiver.
    Disconnected {
        /// The player id from its registration.
        player_id: String,
        /// The epoch of the socket that disconnected (matches its
        /// [`Registered`](Self::Registered) epoch).
        epoch: u64,
    },
}

/// A per-player command sink: serializes commands to one socket's out channel.
struct PlayerSink {
    out: mpsc::Sender<String>,
}

#[async_trait]
impl Player for PlayerSink {
    async fn send(&self, command: PlayerCommand) {
        if let Some(text) = to_json(&ServerMessage::Playback(command)) {
            let _ = self.out.send(text).await;
        }
    }
}

fn to_json(message: &ServerMessage) -> Option<String> {
    serde_json::to_string(message)
        .inspect_err(|error| tracing::error!(%error, "failed to serialize a player message"))
        .ok()
}

// -- bridge server ---------------------------------------------------------

/// Paths of the proxy routes, which the player page also knows.
const LICENSE_PATH: &str = "/license";
const MANIFEST_PATH: &str = "/manifest";
const MEDIA_PATH: &str = "/media";

/// How long [`PlayerBridge::stop`] waits for requests in progress. The platform
/// gives the whole call 5 s.
const STOP_TIMEOUT: Duration = Duration::from_secs(3);
/// Open `/player` sockets of all clients together.
pub const MAX_WS_CONNECTIONS: usize = 64;
/// `/player` sockets of one client address, so that others can still connect. All
/// players behind one reverse proxy share it.
const MAX_WS_CONNECTIONS_PER_PEER: usize = 32;
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on one inbound WebSocket message; real client frames are a few KiB.
const MAX_WS_MESSAGE_BYTES: usize = 256 * 1024;
/// How often the bridge pings a player. Any inbound frame proves it is alive.
const PING_INTERVAL: Duration = Duration::from_secs(15);
/// Consecutive unanswered pings after which a player counts as gone.
const MAX_UNANSWERED_PINGS: u32 = 3;
/// How long one outbound frame may wait on a player that stopped reading.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on a license challenge; real ones are a few KiB.
const MAX_LICENSE_REQUEST_BYTES: usize = 256 * 1024;
/// How long a client may take to send a license challenge.
const LICENSE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Manifest requests that one client address may have in progress per session;
/// more have to wait. A manifest can take tens of megabytes until the client has
/// read it.
const MAX_MANIFEST_REQUESTS: usize = 4;
/// Manifests above this size share [`MAX_LARGE_MANIFEST_BYTES`].
const LARGE_MANIFEST_BYTES: usize = 1024 * 1024;
/// Memory that the large manifests of all sessions may take while clients read
/// them. Beyond it, or beyond [`MAX_LARGE_MANIFEST_BYTES_PER_PEER`], the bridge
/// answers 503 to requests for large manifests. Small ones are exempt.
const MAX_LARGE_MANIFEST_BYTES: usize = 256 * 1024 * 1024;
/// The part of [`MAX_LARGE_MANIFEST_BYTES`] that one client address may take.
const MAX_LARGE_MANIFEST_BYTES_PER_PEER: usize = 128 * 1024 * 1024;
/// How long a client may take to read a manifest.
const MANIFEST_DELIVERY_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a manifest request may outlive its handler. A player that is still
/// opening the old title must get the new LOAD first: it would report a failed
/// request as an error of the session, which the new title shares.
const REPLACED_MANIFEST_GRACE: Duration = Duration::from_secs(5);
/// Close reason for a player whose id an in-process sink owns.
const OWNED_IN_PROCESS: &str = "player id owned by an in-process sink";
/// Close reason for a player id restricted to loopback connections.
const LOOPBACK_ONLY_PLAYER: &str = "player id is restricted to loopback connections";
/// Close reason for a player id requiring a per-launch authentication token.
const PLAYER_TOKEN_INVALID: &str = "player id requires a valid authentication token";
const MANIFEST_PIECE_BYTES: usize = 64 * 1024;
/// Upper bound on bytes read/buffered per HTTP media request or stream chunk. The
/// client gets the first byte only when the whole chunk is there, and every open
/// connection can hold one chunk, so keep it small.
const MAX_MEDIA_CHUNK_BYTES: usize = 1024 * 1024;

/// Which manifest of a session a request asks for: its route and HLS child.
type ManifestKey = (RouteId, Option<usize>);

/// A session's manifest handler and what its requests share.
struct SessionManifests {
    handler: Arc<dyn ManifestHandler>,
    /// [`MAX_MANIFEST_REQUESTS`] permits for each client.
    permits: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
    /// Memory that each manifest above [`LARGE_MANIFEST_BYTES`] took last time.
    large: Mutex<HashMap<ManifestKey, usize>>,
}

struct ManifestEntry {
    session: Arc<SessionManifests>,
    /// Dropped with the entry, which ends the requests that subscribed to it.
    registered: watch::Sender<()>,
}

/// A media handler, keyed in [`BridgeState::media`] by its URL token.
#[derive(Clone)]
struct MediaRegistration {
    /// The key that the hub registered it under.
    session_id: String,
    handler: Arc<dyn MediaHandler>,
}

/// Shared, cheaply-cloneable bridge state (axum handler state).
#[derive(Clone)]
struct BridgeState {
    events: mpsc::Sender<PlayerEvent>,
    settings: SettingsService,
    licenses: Arc<Mutex<HashMap<String, Arc<dyn LicenseHandler>>>>,
    manifests: Arc<Mutex<HashMap<String, ManifestEntry>>>,
    /// Bytes counted against [`MAX_LARGE_MANIFEST_BYTES`].
    large_manifests: PeerUsage,
    media: Arc<Mutex<HashMap<String, MediaRegistration>>>,
    resolved_host: Arc<str>,
    configured_port: u16,
    port: Arc<AtomicU16>,
    /// Monotonic counter handing each socket a unique per-connection epoch.
    epochs: Arc<AtomicU64>,
    /// Current writable connection epoch for each stable player id.
    current_epochs: Arc<Mutex<HashMap<String, u64>>>,
    /// Player ids currently owned by trusted in-process sinks (`register_sink`),
    /// mapped to their claimed epoch so WebSocket clients cannot hijack them.
    inproc_players: Arc<Mutex<HashMap<String, u64>>>,
    /// Player ids restricted to loopback `/player` WebSocket connections.
    loopback_only_players: Arc<HashSet<String>>,
    /// Per-launch secret tokens required for specific player ids.
    player_tokens: Arc<HashMap<String, String>>,
    /// Open `/player` sockets, limited to [`MAX_WS_CONNECTIONS`] and, per client
    /// address, to [`MAX_WS_CONNECTIONS_PER_PEER`].
    players: PeerUsage,
    ping_interval: Duration,
    limits: ConnectionLimits,
}

impl BridgeState {
    fn license_handler(&self, session_id: &str) -> Option<Arc<dyn LicenseHandler>> {
        self.licenses.lock().unwrap().get(session_id).cloned()
    }

    /// The session's manifests, and a watch that ends when they are unregistered.
    fn session_manifests(
        &self,
        session_id: &str,
    ) -> Option<(Arc<SessionManifests>, watch::Receiver<()>)> {
        let manifests = self.manifests.lock().unwrap();
        let entry = manifests.get(session_id)?;
        Some((entry.session.clone(), entry.registered.subscribe()))
    }

    fn media_registration(&self, token: &str) -> Option<MediaRegistration> {
        self.media.lock().unwrap().get(token).cloned()
    }

    fn serving_port(&self) -> Option<u16> {
        let port = self.port.load(Ordering::SeqCst);
        (port != 0).then_some(port)
    }

    fn effective_port(&self) -> u16 {
        self.serving_port().unwrap_or(self.configured_port)
    }

    /// The base URL of a session's proxy route.
    fn proxy_url(&self, path: &str, key: &str) -> String {
        let host = format_url_host(&self.resolved_host);
        format!("http://{host}:{}{path}/{key}", self.effective_port())
    }
}

struct RunningTasks {
    server: JoinHandle<()>,
    shutdown: oneshot::Sender<()>,
}

/// HTTP/WebSocket bridge where external players register and receive commands.
pub struct PlayerBridge {
    state: BridgeState,
    bind_host: Arc<str>,
    tasks: Mutex<Option<RunningTasks>>,
}

impl PlayerBridge {
    /// Create a bridge. Construction is side-effect free: no tasks are spawned
    /// and no runtime is required until [`start`](Self::start). The bridge
    /// sends player lifecycle events on `events`, and `settings` supplies each registered
    /// player with its scoped app settings.
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        port: u16,
        events: mpsc::Sender<PlayerEvent>,
        settings: SettingsService,
    ) -> Self {
        let host = host.into();
        let bare = bare_host(&host);
        // `bare_host` strips brackets so `"[::]"` reaches `resolve_loopback_host` as `"::"`
        // (matching `start()`, which binds `bare_host(&self.bind_host)`).
        let resolved_host = resolve_loopback_host(&bare).unwrap_or(bare);

        let state = BridgeState {
            events,
            settings,
            licenses: Arc::new(Mutex::new(HashMap::new())),
            manifests: Arc::new(Mutex::new(HashMap::new())),
            large_manifests: PeerUsage::default(),
            media: Arc::new(Mutex::new(HashMap::new())),
            resolved_host: Arc::from(resolved_host.as_str()),
            configured_port: port,
            port: Arc::new(AtomicU16::new(0)),
            epochs: Arc::new(AtomicU64::new(0)),
            current_epochs: Arc::new(Mutex::new(HashMap::new())),
            inproc_players: Arc::new(Mutex::new(HashMap::new())),
            loopback_only_players: Arc::new(HashSet::new()),
            player_tokens: Arc::new(HashMap::new()),
            players: PeerUsage::default(),
            ping_interval: PING_INTERVAL,
            limits: ConnectionLimits::default(),
        };

        Self {
            state,
            bind_host: Arc::from(host.as_str()),
            tasks: Mutex::new(None),
        }
    }

    /// Restrict the given player ids so only loopback `/player` WebSocket
    /// connections may register them.
    #[must_use]
    pub fn with_loopback_only_players(mut self, players: HashSet<String>) -> Self {
        self.state.loopback_only_players = Arc::new(players);
        self
    }

    /// Require a matching per-launch authentication token when registering the
    /// given player ids over `/player` WebSocket. Any unexpected `authToken`
    /// presented for an unlisted `player_id` is also rejected.
    #[must_use]
    pub fn with_player_tokens(mut self, tokens: HashMap<String, String>) -> Self {
        self.state.player_tokens = Arc::new(tokens);
        self
    }

    /// Claim `player_id` for an in-process sink so `/player` WebSocket clients
    /// cannot hijack it or continue issuing `settingsUpdate` under its old epoch.
    ///
    /// The bridge counts the epochs of WebSocket connections up from 0. The caller
    /// must take `epoch` from a range that those never reach (the platform counts
    /// up from `1 << 62`), and must not use one twice.
    ///
    /// Returns `None` if an active in-process claim already holds `player_id`.
    /// Otherwise returns the WebSocket watermark: connections with a lower epoch
    /// registered before the claim, so the sink replaces them, and those with a
    /// higher one after it.
    pub fn claim_inproc_player(&self, player_id: &str, epoch: u64) -> Option<u64> {
        let mut inproc = self.state.inproc_players.lock().unwrap();
        if inproc.contains_key(player_id) {
            return None;
        }
        let mut current = self.state.current_epochs.lock().unwrap();
        let ws_watermark = self.state.epochs.fetch_add(1, Ordering::Relaxed);
        inproc.insert(player_id.to_string(), epoch);
        current.insert(player_id.to_string(), epoch);
        Some(ws_watermark)
    }

    /// Release in-process ownership when its `vibecast_platform::SinkHandle`
    /// unregisters or drops.
    pub fn release_inproc_player(&self, player_id: &str, epoch: u64) {
        let mut inproc = self.state.inproc_players.lock().unwrap();
        if inproc.get(player_id).copied() == Some(epoch) {
            inproc.remove(player_id);
        }
        let mut current = self.state.current_epochs.lock().unwrap();
        if current.get(player_id).copied() == Some(epoch) {
            current.remove(player_id);
        }
    }

    /// Bind the listener and start serving. A second call while already running
    /// is a no-op.
    pub async fn start(&self) -> std::io::Result<()> {
        if self.tasks.lock().unwrap().is_some() {
            return Ok(());
        }

        let listener =
            tokio::net::TcpListener::bind((bare_host(&self.bind_host), self.state.configured_port))
                .await?;
        let port = listener.local_addr()?.port();
        self.state.port.store(port, Ordering::SeqCst);

        let listener = BoundedListener::new(listener, self.state.limits);
        let app = router(self.state.clone());
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_handle = tokio::spawn(async move {
            let app = app.into_make_service_with_connect_info::<Peer>();
            let served = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            if let Err(error) = served {
                tracing::error!(%error, "player bridge server stopped");
            }
        });

        *self.tasks.lock().unwrap() = Some(RunningTasks {
            server: server_handle,
            shutdown: shutdown_tx,
        });

        let url_host = format_url_host(&self.state.resolved_host);
        tracing::info!(
            host = %self.state.resolved_host,
            port,
            "player bridge started (web=http://{}:{}/)",
            url_host,
            port
        );
        Ok(())
    }

    /// Stop serving: clear the session handlers, close the listener, and wait up to
    /// 3 s for requests in progress. Those that take longer run on until they
    /// finish, their client goes away or the runtime ends. Safe to call when not
    /// running.
    pub async fn stop(&self) {
        // First, in case the caller stops waiting.
        self.state.port.store(0, Ordering::SeqCst);
        self.state.licenses.lock().unwrap().clear();
        self.state.manifests.lock().unwrap().clear();
        self.state.media.lock().unwrap().clear();
        let tasks = self.tasks.lock().unwrap().take();
        if let Some(tasks) = tasks {
            let _ = tasks.shutdown.send(());
            let mut server = tasks.server;
            match tokio::time::timeout(STOP_TIMEOUT, &mut server).await {
                Ok(Err(error)) => {
                    tracing::warn!(%error, "player bridge server task join failed");
                }
                Err(_) => {
                    tracing::warn!(
                        "player bridge requests still in progress; closing the listener"
                    );
                    server.abort();
                    let _ = server.await;
                }
                Ok(Ok(())) => {}
            }
        }
        tracing::info!("player bridge stopped");
    }

    /// The bound TCP port (available after [`start`](Self::start)).
    #[must_use]
    pub fn serving_port(&self) -> Option<u16> {
        self.state.serving_port()
    }
}

impl ProxyRegistrar for PlayerBridge {
    fn register_license(&self, session_id: &str, handler: Arc<dyn LicenseHandler>) -> String {
        let mut licenses = self.state.licenses.lock().unwrap();
        licenses.insert(session_id.to_string(), handler);
        self.state.proxy_url(LICENSE_PATH, session_id)
    }

    fn unregister_license(&self, session_id: &str) {
        self.state.licenses.lock().unwrap().remove(session_id);
    }

    fn register_manifest(&self, session_id: &str, handler: Arc<dyn ManifestHandler>) -> String {
        let entry = ManifestEntry {
            session: Arc::new(SessionManifests {
                handler,
                permits: Mutex::default(),
                large: Mutex::default(),
            }),
            registered: watch::Sender::new(()),
        };
        let mut manifests = self.state.manifests.lock().unwrap();
        manifests.insert(session_id.to_string(), entry);
        self.state.proxy_url(MANIFEST_PATH, session_id)
    }

    fn unregister_manifest(&self, session_id: &str) {
        self.state.manifests.lock().unwrap().remove(session_id);
    }

    fn register_media(&self, session_id: &str, handler: Arc<dyn MediaHandler>) -> String {
        // The route serves raw bytes to whoever knows its URL, and every sender
        // sees the session id, so the URL gets a token that nobody can guess.
        let token = uuid::Uuid::new_v4().simple().to_string();
        let url = self.state.proxy_url(MEDIA_PATH, &token);
        let registration = MediaRegistration {
            session_id: session_id.to_string(),
            handler,
        };
        let mut media = self.state.media.lock().unwrap();
        media.retain(|_, registered| registered.session_id != session_id);
        media.insert(token, registration);
        url
    }

    fn unregister_media(&self, session_id: &str) {
        let mut media = self.state.media.lock().unwrap();
        media.retain(|_, registered| registered.session_id != session_id);
    }
}

fn router(state: BridgeState) -> Router {
    Router::new()
        .route("/", get(serve_page))
        .route("/index.html", get(serve_page))
        .route("/player.js", get(serve_script))
        .route("/player", get(ws_handler))
        .route(
            &format!("{LICENSE_PATH}/{{session_id}}"),
            post(license_handler),
        )
        .route(
            &format!("{MANIFEST_PATH}/{{session_id}}/{{route_path}}"),
            get(manifest_handler).head(manifest_handler),
        )
        .route(
            &format!("{MEDIA_PATH}/{{token}}/{{route_path}}"),
            get(media_handler).head(media_handler),
        )
        .layer(middleware::from_fn(refuse_http2))
        .with_state(state)
}

/// The connection limits bound the requests of a client only while a connection
/// carries one request at a time. No player needs HTTP/2, but another crate in the
/// build can switch it on.
async fn refuse_http2(request: Request, next: Next) -> Response {
    if request.version() == Version::HTTP_2 {
        return StatusCode::HTTP_VERSION_NOT_SUPPORTED.into_response();
    }
    next.run(request).await
}

fn is_cross_site_query_navigation(headers: &HeaderMap, uri: &axum::http::Uri) -> bool {
    if uri.query().is_none_or(str::is_empty) {
        return false;
    }
    for value in headers.get_all("sec-fetch-site") {
        let Ok(site) = value.to_str() else {
            return true;
        };
        if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
            return true;
        }
    }
    false
}

async fn serve_page(
    headers: HeaderMap,
    uri: axum::http::Uri,
    State(state): State<BridgeState>,
) -> Response {
    // `/player` refuses a page opened by another name, so say so here.
    let requested = requested_url(&headers, "http");
    if let Some(host) = requested.as_ref().and_then(Url::host_str) {
        if !is_allowed_host_target(&bare_host(host), &state.resolved_host) {
            return (
                StatusCode::FORBIDDEN,
                "Open this page by IP address, as localhost, by a .local name or by the \
                 configured bind host. The player cannot connect from other host names.\n",
            )
                .into_response();
        }
    }
    if is_cross_site_query_navigation(&headers, &uri) {
        return (
            StatusCode::FORBIDDEN,
            "Cross-site navigation with player query parameters is rejected.\n",
        )
            .into_response();
    }
    // The page registers a player as soon as it loads, so another site must not
    // be able to load it in a frame.
    (
        [
            (CONTENT_TYPE, PLAYER_HTML_CONTENT_TYPE),
            (X_FRAME_OPTIONS, "DENY"),
        ],
        PLAYER_HTML,
    )
        .into_response()
}

async fn serve_script() -> impl IntoResponse {
    ([(CONTENT_TYPE, PLAYER_JS_CONTENT_TYPE)], PLAYER_JS)
}

/// The URL of the server as the client addressed it in `Host`. `scheme` gives a
/// `Host` without a port its default.
fn requested_url(headers: &HeaderMap, scheme: &str) -> Option<Url> {
    let host = headers.get(HOST)?.to_str().ok()?;
    Url::parse(&format!("{scheme}://{host}")).ok()
}

fn bare_host(host: &str) -> String {
    strip_host_brackets(host.trim().trim_end_matches('.')).to_ascii_lowercase()
}

fn is_allowed_host_target(host_bare: &str, resolved_host: &str) -> bool {
    is_loopback_host_str(host_bare)
        || host_bare.parse::<IpAddr>().is_ok()
        || host_bare.ends_with(".local")
        || host_bare == bare_host(resolved_host)
}

fn is_allowed_ws_origin(headers: &HeaderMap, resolved_host: &str, port: u16) -> bool {
    let Some(origin_header) = headers.get(ORIGIN) else {
        // Not a browser. A native client that does send Origin, as some
        // WebSocket libraries do by default, must pass the checks below.
        return true;
    };
    let Ok(origin_raw) = origin_header.to_str() else {
        // Non-UTF-8 Origin header is malformed: reject rather than bypass.
        return false;
    };
    let Ok(origin_url) = Url::parse(origin_raw) else {
        return false;
    };
    if !matches!(origin_url.scheme(), "http" | "https")
        || !origin_url.username().is_empty()
        || origin_url.password().is_some()
    {
        return false;
    }
    let Some(origin_host) = origin_url.host_str() else {
        return false;
    };
    let Some(origin_port) = origin_url.port_or_known_default() else {
        return false;
    };

    // Behind a TLS proxy, a `Host` without a port means 443, the default of the
    // origin's scheme. But a browser also omits the port when it connects to a
    // bridge on port 80 directly, from the page of another server on the same host.
    // Only a proxy can add the header, not a web page.
    if port == 80 && origin_url.scheme() == "https" && !headers.contains_key("x-forwarded-proto") {
        return false;
    }
    let Some(req_url) = requested_url(headers, origin_url.scheme()) else {
        return false;
    };
    if !req_url.username().is_empty()
        || req_url.password().is_some()
        || req_url.path() != "/"
        || req_url.query().is_some()
        || req_url.fragment().is_some()
    {
        return false;
    }
    let Some(req_host) = req_url.host_str() else {
        return false;
    };
    if req_url.port_or_known_default() != Some(origin_port) {
        return false;
    }

    let origin_bare = bare_host(origin_host);
    let req_bare = bare_host(req_host);
    if !is_allowed_host_target(&req_bare, resolved_host) {
        return false;
    }
    if is_loopback_host_str(&origin_bare) && is_loopback_host_str(&req_bare) {
        return true;
    }
    origin_bare == req_bare
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    State(state): State<BridgeState>,
) -> Response {
    if !is_allowed_ws_origin(&headers, &state.resolved_host, state.effective_port()) {
        tracing::warn!(
            origin = ?headers.get(ORIGIN),
            host = ?headers.get(HOST),
            "rejected cross-origin player WebSocket"
        );
        return (StatusCode::FORBIDDEN, "cross-origin WebSocket rejected").into_response();
    }
    let slot = Slot::claim(
        &state.players,
        peer.addr,
        1,
        MAX_WS_CONNECTIONS_PER_PEER,
        MAX_WS_CONNECTIONS,
    );
    let Some(slot) = slot else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many connected players, in total or from this address",
        )
            .into_response();
    };
    let peer_is_loopback = is_loopback_ip(peer.addr);
    peer.mark_upgraded();
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state, slot, peer_is_loopback))
}

/// Send one frame; `false` when the socket failed or the player stopped reading.
async fn send_frame(sink: &mut SplitSink<WebSocket, Message>, frame: Message) -> bool {
    matches!(
        tokio::time::timeout(SEND_TIMEOUT, sink.send(frame)).await,
        Ok(Ok(()))
    )
}

/// Send a terminal close frame so the player does not reconnect automatically.
async fn close_with_code(
    sink: &mut SplitSink<WebSocket, Message>,
    code: u16,
    reason: &'static str,
) {
    let close = CloseFrame {
        code,
        reason: reason.into(),
    };
    send_frame(sink, Message::Close(Some(close))).await;
}

/// Tell the player not to reconnect, because its id belongs to someone else.
async fn close_superseded(sink: &mut SplitSink<WebSocket, Message>, reason: &'static str) {
    close_with_code(sink, CLOSE_CODE_SUPERSEDED, reason).await;
}

/// Tell the player not to reconnect, because its registration was rejected by policy.
async fn close_rejected(sink: &mut SplitSink<WebSocket, Message>, reason: &'static str) {
    close_with_code(sink, CLOSE_CODE_REJECTED, reason).await;
}

/// The revision of each app's settings that the player has; `None` before it got
/// any.
type SentRevisions = Option<BTreeMap<String, u64>>;

/// The snapshot frame that brings the player from `sent` up to date, if it is not.
async fn settings_snapshot(
    service: &SettingsService,
    settings: &PlayerSettings,
    sent: &mut SentRevisions,
) -> Result<Option<String>, SettingsServiceError> {
    let mut apps = Vec::new();
    for schema in service.catalog().apps() {
        let snapshot = settings.reader(schema.app_id()).await?.snapshot();
        apps.push(app_settings_payload(schema, &snapshot));
    }
    let revisions = apps
        .iter()
        .map(|app| (app.app_key.clone(), app.revision))
        .collect();
    if sent.as_ref() == Some(&revisions) {
        return Ok(None);
    }
    *sent = Some(revisions);
    let snapshot = SettingsSnapshotMessage::new(apps);
    Ok(to_json(&ServerMessage::SettingsSnapshot(snapshot)))
}

fn app_settings_payload(
    schema: &AppSettingsSchema,
    snapshot: &SettingsSnapshot,
) -> AppSettingsPayload {
    let settings = schema
        .settings()
        .iter()
        .map(|descriptor| {
            let (kind, options) = match descriptor {
                SettingDescriptor::Boolean { .. } => ("boolean", Vec::new()),
                SettingDescriptor::Choice { choices, .. } => (
                    "choice",
                    choices
                        .iter()
                        .map(|choice| SettingOptionPayload {
                            value: choice.value.clone(),
                            label: choice.label.clone(),
                        })
                        .collect(),
                ),
                SettingDescriptor::Integer { .. } => ("integer", Vec::new()),
                SettingDescriptor::Number { .. } => ("number", Vec::new()),
                SettingDescriptor::String { .. } => ("string", Vec::new()),
            };
            let (min, max) = match descriptor {
                SettingDescriptor::Integer { min, max, .. } => (
                    min.map(SettingValue::Integer),
                    max.map(SettingValue::Integer),
                ),
                SettingDescriptor::Number { min, max, .. } => {
                    (min.map(SettingValue::Number), max.map(SettingValue::Number))
                }
                _ => (None, None),
            };
            SettingPayload {
                key: descriptor.key().to_owned(),
                label: descriptor.label().to_owned(),
                description: descriptor.description().map(str::to_owned),
                kind: kind.to_owned(),
                default: descriptor.default_value(),
                value: snapshot
                    .values()
                    .get(descriptor.key())
                    .cloned()
                    .unwrap_or_else(|| descriptor.default_value()),
                writable: descriptor.scope() == vibecast_settings::SettingScope::AppPlayer,
                min,
                max,
                options,
            }
        })
        .collect();

    AppSettingsPayload {
        app_key: schema.app_id().to_owned(),
        display_name: schema.display_name().to_owned(),
        revision: snapshot.revision(),
        settings,
    }
}

async fn current_app_settings_payload(
    service: &SettingsService,
    settings: &PlayerSettings,
    app_key: &str,
) -> Option<AppSettingsPayload> {
    let schema = service.catalog().app(app_key)?;
    let snapshot = settings.reader(app_key).await.ok()?.snapshot();
    Some(app_settings_payload(schema, &snapshot))
}

async fn apply_settings_update(
    service: &SettingsService,
    settings: &PlayerSettings,
    request_id: String,
    app_key: String,
    expected_revision: u64,
    changes: std::collections::BTreeMap<String, Option<vibecast_settings::SettingValue>>,
) -> ServerMessage {
    let schema = service.catalog().app(&app_key);
    let mutations = changes
        .into_iter()
        .map(|(key, value)| match value {
            Some(value) => SettingMutation::Set { key, value },
            None => SettingMutation::Reset { key },
        })
        .collect();

    let result = settings
        .compare_and_set(&app_key, expected_revision, mutations)
        .await;
    let (status, app) = match result {
        Ok(snapshot) => {
            let app = service
                .catalog()
                .app(&app_key)
                .map(|schema| app_settings_payload(schema, &snapshot));
            (SettingsUpdateStatus::Applied, app)
        }
        Err(SettingsServiceError::Conflict { .. }) => (
            SettingsUpdateStatus::Conflict,
            current_app_settings_payload(service, settings, &app_key).await,
        ),
        Err(error) => {
            // The other errors can echo the client's input.
            if matches!(error, SettingsServiceError::Persistence(_)) {
                tracing::error!(app_key, %error, "failed to save player settings");
            } else {
                let app_key = schema.map(AppSettingsSchema::app_id);
                tracing::warn!(app_key, "player settings update rejected");
            }
            (
                SettingsUpdateStatus::Rejected,
                current_app_settings_payload(service, settings, &app_key).await,
            )
        }
    };
    let app = app.unwrap_or_else(|| AppSettingsPayload {
        app_key: app_key.clone(),
        display_name: app_key,
        revision: 0,
        settings: Vec::new(),
    });

    ServerMessage::SettingsUpdateResult(SettingsUpdateResultMessage::new(request_id, status, app))
}

fn is_player_token_invalid(
    player_tokens: &HashMap<String, String>,
    player_id: &str,
    provided: Option<&str>,
) -> bool {
    let Some(expected) = player_tokens.get(player_id) else {
        // Reject unexpected tokens for non-token player IDs to block cross-site
        // URL fragment injection (`#id=...&authToken=x`).
        return provided.is_some();
    };
    let Some(actual) = provided else {
        return true;
    };
    !constant_time_eq(expected.as_bytes(), actual.as_bytes())
}

fn is_loopback_restriction_violated(
    loopback_only_players: &HashSet<String>,
    player_id: &str,
    peer_is_loopback: bool,
) -> bool {
    !peer_is_loopback && loopback_only_players.contains(player_id)
}

async fn handle_socket(socket: WebSocket, state: BridgeState, _slot: Slot, peer_is_loopback: bool) {
    let (mut sink, mut stream) = socket.split();

    // The first frame must be a `register` client message within FIRST_FRAME_TIMEOUT.
    let Ok(Some(Ok(Message::Text(first_frame)))) =
        tokio::time::timeout(FIRST_FRAME_TIMEOUT, stream.next()).await
    else {
        return;
    };
    let Ok(ClientMessage::Register {
        player: mut registration,
        auth_token,
    }) = serde_json::from_str::<ClientMessage>(first_frame.as_str())
    else {
        tracing::warn!("first player frame was not a valid register message");
        return;
    };

    if let Err(error) = normalize_and_validate_registration(&mut registration) {
        tracing::warn!(%error, "rejecting invalid player registration");
        return;
    }

    let player_id = registration.player_id.clone();
    if is_loopback_restriction_violated(&state.loopback_only_players, &player_id, peer_is_loopback)
    {
        tracing::warn!(
            player_id,
            "rejecting non-loopback registration for loopback-only player id"
        );
        close_rejected(&mut sink, LOOPBACK_ONLY_PLAYER).await;
        return;
    }
    if is_player_token_invalid(&state.player_tokens, &player_id, auth_token.as_deref()) {
        tracing::warn!(
            player_id,
            "rejecting registration with missing or invalid player auth token"
        );
        close_rejected(&mut sink, PLAYER_TOKEN_INVALID).await;
        return;
    }
    let owned_in_process = |inproc: &HashMap<String, u64>| {
        let owned = inproc.contains_key(&player_id);
        if owned {
            tracing::warn!(
                player_id,
                "an in-process sink owns the id of a new player; refusing it"
            );
        }
        owned
    };
    let refused = owned_in_process(&state.inproc_players.lock().unwrap());
    if refused {
        close_superseded(&mut sink, OWNED_IN_PROCESS).await;
        return;
    }
    let player_settings = match state.settings.player(player_id.clone()) {
        Ok(settings) => settings,
        Err(error) => {
            tracing::warn!(player_id, %error, "failed to open player settings");
            return;
        }
    };
    let mut settings_readers = Vec::new();
    for schema in state.settings.catalog().apps() {
        match player_settings.reader(schema.app_id()).await {
            Ok(reader) => settings_readers.push(reader),
            Err(error) => {
                tracing::warn!(player_id, %error, "failed to subscribe to player settings");
                return;
            }
        }
    }
    let mut sent_revisions = None;
    let snapshot =
        match settings_snapshot(&state.settings, &player_settings, &mut sent_revisions).await {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(player_id, %error, "failed to build player settings snapshot");
                return;
            }
        };
    if !send_frame(&mut sink, Message::Text(snapshot.into())).await {
        return;
    }

    struct AbortOnDrop(Vec<JoinHandle<()>>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            for task in self.0.drain(..) {
                task.abort();
            }
        }
    }

    let (settings_changed_tx, mut settings_changed_rx) = mpsc::channel::<()>(1);
    let mut settings_watch_tasks = AbortOnDrop(Vec::new());
    for reader in settings_readers {
        settings_watch_tasks
            .0
            .push(spawn_settings_watch(reader, settings_changed_tx.clone()));
    }
    drop(settings_changed_tx);

    let (out_tx, mut out_rx) = mpsc::channel::<String>(64);
    let (reports_tx, reports_rx) = mpsc::channel::<PlayerReport>(64);
    let player: Arc<dyn Player> = Arc::new(PlayerSink { out: out_tx });

    let Ok(permit) = state.events.reserve().await else {
        return;
    };
    let epoch = {
        let inproc = state.inproc_players.lock().unwrap();
        (!owned_in_process(&inproc)).then(|| {
            let epoch = state.epochs.fetch_add(1, Ordering::Relaxed);
            state
                .current_epochs
                .lock()
                .unwrap()
                .insert(player_id.clone(), epoch);
            permit.send(PlayerEvent::Registered {
                registration,
                player,
                reports: reports_rx,
                settings: player_settings.clone(),
                epoch,
            });
            epoch
        })
    };
    let Some(epoch) = epoch else {
        close_superseded(&mut sink, OWNED_IN_PROCESS).await;
        return;
    };
    tracing::info!(player_id = %player_id, "player registered");

    let mut ping = tokio::time::interval_at(
        tokio::time::Instant::now() + state.ping_interval,
        state.ping_interval,
    );
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut unanswered_pings = 0;
    // A report waiting for room in `reports_tx`. Reading and pinging pause until
    // then, but commands keep flowing: the receiver's hub may be waiting for
    // room in the command queue before it takes the next report.
    let mut pending_report = None;

    loop {
        tokio::select! {
            permit = reports_tx.reserve(), if pending_report.is_some() => {
                if let (Ok(permit), Some(report)) = (permit, pending_report.take()) {
                    permit.send(report);
                }
                unanswered_pings = 0;
            }
            _ = ping.tick(), if pending_report.is_none() => {
                if unanswered_pings >= MAX_UNANSWERED_PINGS {
                    tracing::info!(player_id = %player_id, "player stopped answering pings");
                    break;
                }
                unanswered_pings += 1;
                if !send_frame(&mut sink, Message::Ping(Bytes::new())).await {
                    break;
                }
            }
            outgoing = out_rx.recv() => {
                match outgoing {
                    Some(text) => {
                        if !send_frame(&mut sink, Message::Text(text.into())).await {
                            break;
                        }
                    }
                    None => break,
                }
            }
            // Without apps in the catalog there is nothing to watch.
            Some(()) = settings_changed_rx.recv() => {
                match settings_snapshot(&state.settings, &player_settings, &mut sent_revisions)
                    .await
                {
                    Ok(Some(text)) => {
                        if !send_frame(&mut sink, Message::Text(text.into())).await {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        tracing::warn!(%error, player_id, "failed to refresh player settings snapshot");
                    }
                }
            }
            incoming = stream.next(), if pending_report.is_none() => {
                unanswered_pings = 0;
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<ClientMessage>(text.as_str()) {
                            Ok(message @ ClientMessage::State { .. })
                            | Ok(message @ ClientMessage::Error { .. })
                            | Ok(message @ ClientMessage::Volume { .. }) => {
                                pending_report = message.into_report();
                            }
                            Ok(ClientMessage::SettingsUpdate {
                                request_id,
                                app_key,
                                expected_revision,
                                changes,
                            }) => {
                                if state.current_epochs.lock().unwrap().get(&player_id).copied()
                                    != Some(epoch)
                                {
                                    tracing::warn!(player_id, "rejecting settings update from stale player connection");
                                    break;
                                }
                                let response = apply_settings_update(
                                    &state.settings,
                                    &player_settings,
                                    request_id,
                                    app_key,
                                    expected_revision,
                                    changes,
                                ).await;
                                if let ServerMessage::SettingsUpdateResult(result) = &response {
                                    // Only catalog apps: a client can name any number of others.
                                    if let Some(revision) = sent_revisions
                                        .as_mut()
                                        .and_then(|sent| sent.get_mut(&result.app.app_key))
                                    {
                                        *revision = result.app.revision;
                                    }
                                }
                                if let Some(text) = to_json(&response) {
                                    if !send_frame(&mut sink, Message::Text(text.into())).await {
                                        break;
                                    }
                                }
                            }
                            Ok(ClientMessage::Ping) => {}
                            Ok(ClientMessage::Register { .. }) => {
                                tracing::warn!(player_id, "ignoring repeated player registration");
                            }
                            Err(_) => tracing::warn!("invalid player message payload"),
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }

    drop(settings_watch_tasks);

    let _ = state
        .events
        .send(PlayerEvent::Disconnected {
            player_id: player_id.clone(),
            epoch,
        })
        .await;
    let superseded = {
        let mut current_epochs = state.current_epochs.lock().unwrap();
        let current = current_epochs.get(&player_id).copied();
        if current == Some(epoch) {
            current_epochs.remove(&player_id);
        }
        current.is_some_and(|current| current != epoch)
    };
    if superseded {
        close_superseded(&mut sink, "player id registered by a newer connection").await;
    }
    tracing::info!(player_id = %player_id, "player disconnected");
}

fn spawn_settings_watch(
    mut reader: AppSettingsReader,
    changed: mpsc::Sender<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while reader.changed().await.is_ok() {
            if changed.send(()).await.is_err() {
                break;
            }
        }
    })
}

async fn license_handler(
    Path(session_id): Path<String>,
    State(state): State<BridgeState>,
    Query(params): Query<HashMap<String, String>>,
    request_headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(handler) = state.license_handler(&session_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Read only now, so that a client without a session cannot fill memory.
    let read = axum::body::to_bytes(body, MAX_LICENSE_REQUEST_BYTES);
    let body = match tokio::time::timeout(LICENSE_REQUEST_TIMEOUT, read).await {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };

    let content_type = request_headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let route_id = params.get("route").and_then(|raw| raw.parse().ok());
    let request = LicenseRequest {
        session_id,
        body: body.to_vec(),
        content_type,
        route_id,
        headers: filter_upstream_headers(&request_headers),
    };

    match handler.handle_license(request).await {
        Ok(response) => Response::builder()
            .status(response.status)
            .header(CONTENT_TYPE, license_content_type(&response.content_type))
            .header("x-content-type-options", "nosniff")
            .body(Body::from(response.body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(error) => {
            tracing::warn!(%error, "license request failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The content type for a license response. The upstream chooses its own, and a
/// browser would run HTML or XML with this bridge's origin.
fn license_content_type(upstream: &str) -> &'static str {
    if base_mime(upstream).eq_ignore_ascii_case("application/json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

async fn manifest_handler(
    method: Method,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path((session_id, route_path)): Path<(String, String)>,
    State(state): State<BridgeState>,
    Query(params): Query<HashMap<String, String>>,
    request_headers: HeaderMap,
) -> Response {
    let peer = peer.addr;
    let Some((session, registered)) = state.session_manifests(&session_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let route_segment = route_path.split('.').next().unwrap_or("");
    let Ok(route_id) = route_segment.parse::<RouteId>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let child = match params.get("child") {
        Some(raw) => match raw.parse::<usize>() {
            Ok(idx) => Some(idx),
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        },
        None => None,
    };
    let is_head = method == Method::HEAD;
    let request = ManifestProxyRequest {
        session_id,
        route_id,
        method,
        headers: filter_upstream_headers(&request_headers),
        child,
    };

    // Large manifests count from before the fetch, so that a refused request costs
    // no fetch.
    let key = (route_id, child);
    let claim = |bytes| {
        let slot = Slot::claim(
            &state.large_manifests,
            peer,
            bytes,
            MAX_LARGE_MANIFEST_BYTES_PER_PEER,
            MAX_LARGE_MANIFEST_BYTES,
        );
        if slot.is_none() {
            tracing::warn!(bytes, "too many large manifests in delivery");
        }
        slot
    };
    let permits = session
        .permits
        .lock()
        .unwrap()
        .entry(counted_as(peer))
        .or_insert_with(|| Arc::new(Semaphore::new(MAX_MANIFEST_REQUESTS)))
        .clone();
    // A handler of one load must not hold up the next, so the requests for it end
    // with it.
    let mut replaced = Box::pin(handler_replaced(registered));
    let answer = tokio::select! {
        answer = async {
            let permit = permits.acquire_owned().await;
            let expected = session.large.lock().unwrap().get(&key).copied();
            let memory = match expected {
                Some(bytes) if !is_head => Some(claim(bytes)?),
                _ => None,
            };
            Some((session.handler.handle_manifest(request).await, permit, memory))
        } => answer,
        _ = &mut replaced => return StatusCode::NOT_FOUND.into_response(),
    };
    let Some((result, permit, expected_memory)) = answer else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match result {
        Ok(response) => {
            let mut builder = Response::builder()
                .status(response.status)
                .header(CONTENT_TYPE, response.content_type)
                .header("x-content-type-options", "nosniff");
            for (name, value) in &filter_upstream_response_headers(&response.headers) {
                builder = builder.header(name, value);
            }
            // A live player refreshes the same URL, so a cached manifest would
            // stall playback.
            builder = builder.header("cache-control", "no-store, max-age=0");
            let body = if is_head {
                // The handler does not know the length, and an empty body would
                // state it as 0.
                Body::from_stream(futures_util::stream::empty::<Result<Bytes, Infallible>>())
            } else {
                drop(expected_memory);
                // The body can have reserved more than it uses.
                let allocated = response.body.capacity();
                let memory = if allocated > LARGE_MANIFEST_BYTES {
                    session.large.lock().unwrap().insert(key, allocated);
                    let Some(memory) = claim(allocated) else {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    };
                    Some(memory)
                } else {
                    session.large.lock().unwrap().remove(&key);
                    None
                };
                builder = builder.header(CONTENT_LENGTH, response.body.len());
                deliver_manifest(response.body.into(), (permit, memory), replaced)
            };
            builder
                .body(body)
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(error) => {
            tracing::warn!(%error, "manifest request failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Completes [`REPLACED_MANIFEST_GRACE`] after the [`ManifestEntry`] is dropped.
async fn handler_replaced(mut registered: watch::Receiver<()>) {
    let _ = registered.changed().await;
    tokio::time::sleep(REPLACED_MANIFEST_GRACE).await;
}

/// A body that yields `manifest` in pieces and frees it, with `permits`, once the
/// client has read it, went away or took longer than [`MANIFEST_DELIVERY_TIMEOUT`],
/// or once `replaced` completes.
fn deliver_manifest(
    mut manifest: Bytes,
    permits: impl Send + 'static,
    replaced: Pin<Box<dyn Future<Output = ()> + Send>>,
) -> Body {
    let (pieces, received) = mpsc::channel::<Result<Bytes, Infallible>>(1);
    tokio::spawn(async move {
        let _permits = permits;
        let delivery = tokio::time::timeout(MANIFEST_DELIVERY_TIMEOUT, async {
            while !manifest.is_empty() {
                // A copy: a slice would keep the whole manifest in memory while a
                // client that stopped reading has it queued.
                let piece = manifest.split_to(manifest.len().min(MANIFEST_PIECE_BYTES));
                let piece = Bytes::copy_from_slice(&piece);
                if pieces.send(Ok(piece)).await.is_err() {
                    break;
                }
            }
        });
        tokio::select! {
            delivered = delivery => {
                if delivered.is_err() {
                    tracing::warn!("a player did not read its manifest in time; giving up");
                }
            }
            _ = replaced => {}
        }
    });
    Body::from_stream(futures_util::stream::unfold(
        received,
        |mut received| async move { received.recv().await.map(|piece| (piece, received)) },
    ))
}

fn media_response_builder(
    status: StatusCode,
    content_type: Option<&str>,
) -> axum::http::response::Builder {
    let mut builder = Response::builder()
        .status(status)
        .header(ACCEPT_RANGES, "bytes")
        .header("x-content-type-options", "nosniff")
        .header("cache-control", "no-store, max-age=0");
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    builder
}

fn bound_range_end(start: u64, end_exclusive: Option<u64>, max_chunk: u64) -> u64 {
    let cap = start.saturating_add(max_chunk);
    match end_exclusive {
        Some(end) => end.min(cap),
        None => cap,
    }
}

fn range_not_satisfiable(total_len: Option<u64>) -> Response {
    let content_range = match total_len {
        Some(total) => format!("bytes */{total}"),
        None => "bytes */*".to_string(),
    };
    media_response_builder(StatusCode::RANGE_NOT_SATISFIABLE, None)
        .header(CONTENT_RANGE, content_range)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn media_content_range(start: u64, len: u64, total_len: Option<u64>) -> String {
    let end_inclusive = start.saturating_add(len.saturating_sub(1));
    match total_len {
        Some(total) => format!("bytes {start}-{end_inclusive}/{total}"),
        None => format!("bytes {start}-{end_inclusive}/*"),
    }
}

fn media_error_response(
    status_code: u16,
    content_type: &str,
    body: Bytes,
    total_len: Option<u64>,
) -> Response {
    if status_code == StatusCode::RANGE_NOT_SATISFIABLE.as_u16() {
        return range_not_satisfiable(total_len);
    }
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY);
    media_response_builder(status, Some(content_type))
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn media_handler(
    method: Method,
    Path((token, route_path)): Path<(String, String)>,
    State(state): State<BridgeState>,
    request_headers: HeaderMap,
) -> Response {
    let Some(MediaRegistration {
        session_id,
        handler,
    }) = state.media_registration(&token)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let route_segment = route_path.split('.').next().unwrap_or("");
    let Ok(route_id) = route_segment.parse::<RouteId>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if route_id.kind() != RouteKind::Media {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let Some(meta) = handler.media_meta(route_id).await else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let is_head = method == Method::HEAD;
    let max_chunk = MAX_MEDIA_CHUNK_BYTES as u64;

    let mut range_values = request_headers.get_all(RANGE).iter();
    let requested_range = match (range_values.next(), range_values.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => return range_not_satisfiable(meta.total_len),
        (Some(val), None) => {
            let Ok(raw) = val.to_str() else {
                return range_not_satisfiable(meta.total_len);
            };
            match parse_byte_range(raw, meta.total_len) {
                Some(parsed) => Some(parsed),
                None => return range_not_satisfiable(meta.total_len),
            }
        }
    };

    if is_head {
        // Without a total length, an open range has no end to state. A server may
        // ignore the range of a HEAD request.
        let requested_range =
            requested_range.filter(|(_, end)| meta.total_len.is_some() || end.is_some());
        let builder = if let Some((start, end_exclusive)) = requested_range {
            let bounded_end = bound_range_end(start, end_exclusive, max_chunk);
            let len = bounded_end.saturating_sub(start);
            media_response_builder(StatusCode::PARTIAL_CONTENT, Some(&meta.content_type))
                .header(CONTENT_LENGTH, len.to_string())
                .header(
                    CONTENT_RANGE,
                    media_content_range(start, len, meta.total_len),
                )
        } else {
            let mut b = media_response_builder(StatusCode::OK, Some(&meta.content_type));
            if let Some(total) = meta.total_len {
                b = b.header(CONTENT_LENGTH, total.to_string());
            }
            b
        };
        return builder
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    if let Some((start, end_exclusive)) = requested_range {
        let bounded_end = bound_range_end(start, end_exclusive, max_chunk);
        let requested_len = bounded_end.saturating_sub(start);
        let request = MediaProxyRequest {
            session_id,
            route_id,
            headers: filter_upstream_headers(&request_headers),
            start,
            end_exclusive: Some(bounded_end),
        };
        match handler.handle_media(request).await {
            Ok(response) => {
                let total_len = response.total_len.or(meta.total_len);
                if response.status >= 400 {
                    return media_error_response(
                        response.status,
                        &response.content_type,
                        response.body,
                        total_len,
                    );
                }
                let actual_len = response.body.len() as u64;
                if actual_len > requested_len {
                    tracing::warn!(
                        actual_len,
                        requested_len,
                        "media handler exceeded requested range bound"
                    );
                    return StatusCode::BAD_GATEWAY.into_response();
                }
                if actual_len == 0 {
                    return range_not_satisfiable(total_len);
                }
                media_response_builder(StatusCode::PARTIAL_CONTENT, Some(&response.content_type))
                    .header(CONTENT_LENGTH, actual_len.to_string())
                    .header(
                        CONTENT_RANGE,
                        media_content_range(start, actual_len, total_len),
                    )
                    .body(Body::from(response.body))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
            Err(error) => {
                tracing::warn!(%error, "media range request failed");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    } else if meta.total_len == Some(0) {
        media_response_builder(StatusCode::OK, Some(&meta.content_type))
            .header(CONTENT_LENGTH, "0")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    } else {
        // Stream every non-zero full GET in bounded chunks so short reads are
        // completed cleanly, premature EOF errors instead of silently truncating,
        // and large/unknown-length resources never buffer fully in memory.
        let filtered_headers = filter_upstream_headers(&request_headers);
        let total_len = meta.total_len;
        let content_type = meta.content_type;
        struct StreamState {
            handler: Arc<dyn MediaHandler>,
            session_id: String,
            route_id: RouteId,
            headers: HeaderMap,
            offset: u64,
            total_len: Option<u64>,
            done: bool,
        }
        let init = StreamState {
            handler,
            session_id,
            route_id,
            headers: filtered_headers,
            offset: 0,
            total_len,
            done: false,
        };
        let stream = futures_util::stream::unfold(init, move |mut st| async move {
            if st.done || st.total_len.is_some_and(|t| st.offset >= t) {
                return None;
            }
            let end = bound_range_end(st.offset, st.total_len, max_chunk);
            let requested_len = end.saturating_sub(st.offset);
            let req = MediaProxyRequest {
                session_id: st.session_id.clone(),
                route_id: st.route_id,
                headers: st.headers.clone(),
                start: st.offset,
                end_exclusive: Some(end),
            };
            match st.handler.handle_media(req).await {
                Ok(resp) => {
                    if resp.status >= 400 {
                        st.done = true;
                        return Some((
                            Err(std::io::Error::other(format!(
                                "media handler returned HTTP {}",
                                resp.status
                            ))),
                            st,
                        ));
                    }
                    let chunk_len = resp.body.len() as u64;
                    if chunk_len > requested_len {
                        st.done = true;
                        return Some((
                            Err(std::io::Error::other("media handler exceeded chunk bound")),
                            st,
                        ));
                    }
                    if chunk_len == 0 {
                        if st.total_len.is_some_and(|t| st.offset < t) {
                            st.done = true;
                            return Some((
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "media source ended before advertised length",
                                )),
                                st,
                            ));
                        }
                        return None;
                    }
                    st.offset = st.offset.saturating_add(chunk_len);
                    Some((Ok(resp.body), st))
                }
                Err(error) => {
                    st.done = true;
                    Some((Err(std::io::Error::other(error.to_string())), st))
                }
            }
        });
        let mut builder = media_response_builder(StatusCode::OK, Some(&content_type));
        if let Some(total) = total_len {
            builder = builder.header(CONTENT_LENGTH, total.to_string());
        }
        builder
            .body(Body::from_stream(stream))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::body::to_bytes;
    use axum::extract::connect_info::MockConnectInfo;
    use axum::http::Request;
    use serde_json::{json, Value};
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    use super::*;
    use tokio::net::TcpStream;
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
    use vibecast_messages::{PlayerState, StreamType};
    use vibecast_player_api::{
        LicenseResponse, ManifestProxyResponse, PlaybackMediaPayload, PlaybackStreamPayload,
        ProxyError, ProxyResult,
    };
    use vibecast_settings::{
        AppSettingsSchema, ChoiceOption, MemorySettingsPersistence, SettingDescriptor,
        SettingScope, SettingValue, SettingsCatalog,
    };

    fn media() -> PlaybackMediaPayload {
        PlaybackMediaPayload {
            streams: vec![PlaybackStreamPayload {
                url: "https://example.com/manifest.mpd".into(),
                content_type: "application/dash+xml".into(),
                drm: None,
                headers: Default::default(),
            }],
            stream_type: StreamType::Buffered,
            ..Default::default()
        }
    }

    fn settings_catalog() -> SettingsCatalog {
        SettingsCatalog::new(vec![AppSettingsSchema::with_display_name(
            "test-app",
            "Test App",
            vec![
                SettingDescriptor::Choice {
                    key: "quality".to_owned(),
                    label: "Quality".to_owned(),
                    description: Some("Preferred playback quality".to_owned()),
                    scope: SettingScope::AppPlayer,
                    default: "auto".to_owned(),
                    choices: vec![
                        ChoiceOption::new("auto", "Automatic"),
                        ChoiceOption::new("high", "High"),
                    ],
                },
                SettingDescriptor::Number {
                    key: "volume".to_owned(),
                    label: "Volume".to_owned(),
                    description: None,
                    scope: SettingScope::AppPlayer,
                    default: 0.5,
                    min: Some(0.0),
                    max: Some(1.0),
                },
            ],
        )
        .unwrap()])
        .unwrap()
    }

    async fn bridge() -> (PlayerBridge, mpsc::Receiver<PlayerEvent>) {
        let (events_tx, events_rx) = mpsc::channel(16);
        let settings = SettingsService::new(
            settings_catalog(),
            Arc::new(MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        (
            PlayerBridge::new("127.0.0.1", 0, events_tx, settings),
            events_rx,
        )
    }

    async fn http_get(bridge: &PlayerBridge, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        drive(
            bridge,
            Request::builder().uri(uri).body(Body::empty()).unwrap(),
        )
        .await
    }

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20));

    /// The routes as a client at `peer` reaches them.
    fn router_for(state: &BridgeState, peer: IpAddr) -> Router {
        router(state.clone()).layer(MockConnectInfo(Peer::for_test(peer)))
    }

    async fn drive(
        bridge: &PlayerBridge,
        request: Request<Body>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        use tower::ServiceExt;
        let response = router_for(&bridge.state, PEER)
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    fn content_type(headers: &HeaderMap) -> &str {
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
    }

    #[tokio::test]
    async fn serves_default_shaka_player_page() {
        let (bridge, _events) = bridge().await;
        let (status, headers, body) = http_get(&bridge, "/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(content_type(&headers).starts_with("text/html"));
        assert_eq!(headers[X_FRAME_OPTIONS], "DENY");
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn page_is_refused_under_host_names_the_player_cannot_connect_from() {
        let (bridge, _events) = bridge().await;
        for (host, expected) in [
            ("nas:8010", StatusCode::FORBIDDEN),
            ("192.168.1.10:8010", StatusCode::OK),
            ("[::1]:8010", StatusCode::OK),
            ("tv.local:8010", StatusCode::OK),
            ("localhost", StatusCode::OK),
        ] {
            let request = Request::builder()
                .uri("/")
                .header(HOST, host)
                .body(Body::empty())
                .unwrap();
            let (status, _, _) = drive(&bridge, request).await;
            assert_eq!(status, expected, "{host}");
        }
    }

    #[tokio::test]
    async fn serves_player_script() {
        let (bridge, _events) = bridge().await;
        let (status, headers, body) = http_get(&bridge, "/player.js").await;
        assert_eq!(status, StatusCode::OK);
        assert!(content_type(&headers).contains("javascript"));
        assert!(!body.is_empty());
    }

    #[test]
    fn player_js_max_playback_rate_matches_sdk() {
        let line = crate::web::PLAYER_JS
            .lines()
            .find(|l| l.trim_start().starts_with("const MAX_PLAYBACK_RATE = "))
            .expect("MAX_PLAYBACK_RATE constant in player.js");
        let raw = line
            .trim()
            .strip_prefix("const MAX_PLAYBACK_RATE = ")
            .and_then(|s| s.strip_suffix(';'))
            .expect("numeric literal");
        let parsed: f64 = raw.parse().expect("valid f64");
        assert_eq!(parsed, vibecast_sdk::MAX_PLAYBACK_RATE);
    }

    #[tokio::test]
    async fn start_and_stop() {
        let (bridge, _events) = bridge().await;
        bridge.start().await.expect("start");
        assert!(bridge.serving_port().is_some());
        bridge.stop().await;
        assert!(bridge.serving_port().is_none());
    }

    #[tokio::test]
    async fn stop_finishes_in_the_time_its_caller_gives_it() {
        use tokio::io::AsyncWriteExt;

        struct Unanswered(mpsc::Sender<()>);

        #[async_trait]
        impl LicenseHandler for Unanswered {
            async fn handle_license(
                &self,
                _request: LicenseRequest,
            ) -> ProxyResult<LicenseResponse> {
                self.0.send(()).await.unwrap();
                std::future::pending().await
            }
        }

        let (bridge, _events) = bridge().await;
        bridge.start().await.expect("start");
        let (reached_tx, mut reached) = mpsc::channel(1);
        bridge.register_license("sess", Arc::new(Unanswered(reached_tx)));
        let port = bridge.serving_port().unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let request = b"POST /license/sess HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n";
        client.write_all(request).await.unwrap();
        reached.recv().await.unwrap();

        tokio::time::pause();
        // The platform's limit.
        tokio::time::timeout(Duration::from_secs(5), bridge.stop())
            .await
            .expect("stop finishes by itself");
    }

    #[test]
    fn clients_know_the_paths_and_the_close_code() {
        let kodi = include_str!("../../../kodi/service.vibecast/service.py");
        for path in [LICENSE_PATH, MANIFEST_PATH] {
            assert!(PLAYER_JS.contains(&format!("\"{path}/\"")), "{path}");
            assert!(kodi.contains(&format!("\"{path}/\"")), "{path}");
        }
        assert!(PLAYER_JS.contains(&format!("^\\{MEDIA_PATH}\\/[0-9a-f]{{32}}\\/b")));
        let code = format!("CLOSE_CODE_SUPERSEDED = {CLOSE_CODE_SUPERSEDED}");
        assert!(PLAYER_JS.contains(&code));
        assert!(kodi.contains(&code));
        let rejected = format!("CLOSE_CODE_REJECTED = {CLOSE_CODE_REJECTED}");
        assert!(PLAYER_JS.contains(&rejected));
        assert!(kodi.contains(&rejected));
        assert!(kodi.contains(&format!("\"{MEDIA_PATH}/[0-9a-f]{{32}}/b")));
        let protocol = include_str!("../../../kodi/service.vibecast/protocol.py");
        let limit = vibecast_player_api::protocol::MAX_PLAYER_LABEL_LEN;
        assert!(protocol.contains(&format!("MAX_NAME_BYTES = {limit}\n")));
        assert!(kodi.contains(&format!(
            "BRIDGE_PROXY_PATHS = (\"{LICENSE_PATH}/\", \"{MANIFEST_PATH}/\")"
        )));
        let hub_rs = include_str!("../../vibecast-core/src/hub.rs");
        assert!(hub_rs.contains("const VOLUME_EPSILON: f64 = 1e-3;"));
        assert!(PLAYER_JS.contains("const VOLUME_EPSILON = 0.001;"));
    }

    #[tokio::test]
    async fn a_player_stays_connected_without_configurable_apps() {
        let (events_tx, mut events) = mpsc::channel(16);
        let settings = SettingsService::new(
            SettingsCatalog::new(Vec::new()).unwrap(),
            Arc::new(MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        let bridge = PlayerBridge::new("127.0.0.1", 0, events_tx, settings);
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        ws.send(WsMessage::Text(register_frame().into()))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws).await["apps"], json!([]));
        let PlayerEvent::Registered { player, .. } = recv_event(&mut events).await else {
            panic!("expected Registered");
        };
        player
            .send(PlayerCommand::Pause {
                session_id: "s1".into(),
            })
            .await;
        assert_eq!(next_json(&mut ws).await["type"], "pause");
        assert!(events.try_recv().is_err());
        bridge.stop().await;
    }

    #[tokio::test]
    async fn a_client_that_does_not_register_is_disconnected() {
        let (bridge, _events) = bridge().await;
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        while let Some(Ok(_)) = ws.next().await {}
        let waited = started.elapsed();
        assert!(
            waited >= FIRST_FRAME_TIMEOUT / 2 && waited < FIRST_FRAME_TIMEOUT * 2,
            "{waited:?}"
        );
    }

    #[tokio::test]
    async fn a_player_that_stops_reading_is_disconnected() {
        let (mut bridge, mut events) = bridge().await;
        // Only the send timeout can end the connection.
        bridge.state.ping_interval = Duration::from_secs(3600);
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        ws.send(WsMessage::Text(register_frame().into()))
            .await
            .unwrap();
        let PlayerEvent::Registered { player, .. } = recv_event(&mut events).await else {
            panic!("expected Registered");
        };
        let sender = tokio::spawn(async move {
            for _ in 0..200 {
                player
                    .send(PlayerCommand::Pause {
                        session_id: "x".repeat(1024 * 1024),
                    })
                    .await;
            }
        });
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let event = events.recv().await;
        assert!(matches!(event, Some(PlayerEvent::Disconnected { .. })));
        assert!(started.elapsed() < SEND_TIMEOUT * 2);
        sender.abort();
    }

    #[tokio::test]
    async fn a_web_page_of_another_origin_cannot_open_a_player_socket() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (bridge, _events) = bridge().await;
        bridge.start().await.expect("start");
        let port = bridge.serving_port().unwrap();
        for (origin, allowed) in [
            (format!("http://127.0.0.1:{port}"), true),
            ("https://evil.example".into(), false),
        ] {
            let url = format!("ws://127.0.0.1:{port}/player");
            let mut request = url.into_client_request().unwrap();
            request
                .headers_mut()
                .insert(ORIGIN, origin.parse().unwrap());
            match connect_async(request).await {
                Ok(_) => assert!(allowed, "{origin}"),
                Err(tokio_tungstenite::tungstenite::Error::Http(refused)) => {
                    assert!(!allowed, "{origin}");
                    assert_eq!(refused.status(), 403);
                }
                Err(error) => panic!("{origin}: {error}"),
            }
        }
        bridge.stop().await;
    }

    fn register_frame() -> String {
        json!({
            "type": "register",
            "player": {
                "playerId": "  player-1  ",
                "name": "  Test Player  ",
                "capabilities": {
                    "platform": "android",
                    "drm": [{ "system": "com.widevine.alpha", "securityLevel": "L1" }],
                    "videoCodecs": ["hevc", "h264"],
                    "maxResolution": { "width": 1920, "height": 1080 }
                }
            }
        })
        .to_string()
    }

    async fn connect(bridge: &PlayerBridge) -> WebSocketStream<MaybeTlsStream<TcpStream>> {
        let port = bridge.serving_port().expect("serving");
        let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}/player"))
            .await
            .expect("ws connect");
        ws
    }

    async fn next_json<S>(ws: &mut S) -> Value
    where
        S: StreamExt<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        loop {
            match tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("frame within timeout")
            {
                Some(Ok(WsMessage::Text(text))) => {
                    return serde_json::from_str(text.as_str()).expect("json frame")
                }
                Some(Ok(_)) => continue,
                other => panic!("unexpected ws frame: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn registration_delivers_capabilities_command_sink_and_reports() {
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;

        // Register.
        ws.send(WsMessage::Text(register_frame().into()))
            .await
            .expect("send register");

        let snapshot = next_json(&mut ws).await;
        assert_eq!(snapshot["type"], "settingsSnapshot");

        // The bridge emits the protocol registration and a player-scoped settings handle.
        let event = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("event within timeout")
            .expect("event");
        let (registration, player, mut reports, settings) = match event {
            PlayerEvent::Registered {
                registration,
                player,
                reports,
                settings,
                ..
            } => (registration, player, reports, settings),
            PlayerEvent::Disconnected { .. } => panic!("expected Registered"),
        };
        assert_eq!(registration.player_id, "player-1");
        assert_eq!(registration.name, "Test Player");
        assert_eq!(
            registration.capabilities.platform.as_deref(),
            Some("android")
        );
        assert_eq!(
            registration.capabilities.drm[0].system,
            "com.widevine.alpha"
        );
        assert_eq!(settings.player_id(), "player-1");

        // A command sent to this player's sink reaches its socket.
        player
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: media(),
            })
            .await;
        let command = next_json(&mut ws).await;
        assert_eq!(command["type"], "load");
        assert_eq!(command["sessionId"], "s1");
        assert!(command.get("playback").is_none());

        // Re-registering is ignored and does not replace this connection.
        ws.send(WsMessage::Text(register_frame_with_id("other").into()))
            .await
            .expect("send repeated register");

        // A report from the socket reaches this player's report stream.
        ws.send(WsMessage::Text(
            json!({
                "type": "state",
                "sessionId": "s1",
                "playerState": "PLAYING",
                "currentTime": 12.0
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send report");
        let report = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .expect("report within timeout")
            .expect("report");
        match report {
            PlayerReport::State {
                session_id,
                player_state,
                ..
            } => {
                assert_eq!(session_id, "s1");
                assert_eq!(player_state, PlayerState::Playing);
            }
            other => panic!("expected state report, got {other:?}"),
        }

        // Closing the socket emits Disconnected.
        ws.close(None).await.ok();
        let event = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("event within timeout")
            .expect("event");
        assert!(matches!(
            event,
            PlayerEvent::Disconnected { player_id, .. } if player_id == "player-1"
        ));

        bridge.stop().await;
    }

    #[tokio::test]
    async fn settings_snapshot_update_reset_rejection_and_conflict() {
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        ws.send(WsMessage::Text(register_frame().into()))
            .await
            .expect("send register");

        let snapshot = next_json(&mut ws).await;
        assert_eq!(snapshot["type"], "settingsSnapshot");
        assert_eq!(snapshot["apps"][0]["appKey"], "test-app");
        assert_eq!(snapshot["apps"][0]["displayName"], "Test App");
        assert_eq!(snapshot["apps"][0]["revision"], 0);
        assert_eq!(snapshot["apps"][0]["settings"][0]["key"], "quality");
        assert_eq!(snapshot["apps"][0]["settings"][0]["kind"], "choice");
        assert_eq!(snapshot["apps"][0]["settings"][0]["default"], "auto");
        assert_eq!(snapshot["apps"][0]["settings"][0]["value"], "auto");
        assert_eq!(
            snapshot["apps"][0]["settings"][0]["options"],
            json!([
                { "value": "auto", "label": "Automatic" },
                { "value": "high", "label": "High" }
            ])
        );
        assert!(snapshot["apps"][0]["settings"][0].get("min").is_none());
        assert_eq!(snapshot["apps"][0]["settings"][1]["min"], 0.0);
        assert_eq!(snapshot["apps"][0]["settings"][1]["max"], 1.0);

        let (_player, _reports, settings) = match recv_event(&mut events).await {
            PlayerEvent::Registered {
                player,
                reports,
                settings,
                ..
            } => (player, reports, settings),
            PlayerEvent::Disconnected { .. } => panic!("expected Registered"),
        };
        assert_eq!(settings.player_id(), "player-1");

        ws.send(WsMessage::Text(
            json!({
                "type": "settingsUpdate",
                "requestId": "set",
                "appKey": "test-app",
                "expectedRevision": 0,
                "changes": { "quality": "high" }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send update");
        let applied = next_json(&mut ws).await;
        assert_eq!(applied["type"], "settingsUpdateResult");
        assert_eq!(applied["requestId"], "set");
        assert_eq!(applied["status"], "applied");
        assert_eq!(applied["app"]["revision"], 1);
        assert_eq!(applied["app"]["settings"][0]["value"], "high");

        ws.send(WsMessage::Text(
            json!({
                "type": "settingsUpdate",
                "requestId": "reset",
                "appKey": "test-app",
                "expectedRevision": 1,
                "changes": { "quality": null }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send reset");
        let reset = next_json(&mut ws).await;
        assert_eq!(reset["status"], "applied");
        assert_eq!(reset["app"]["revision"], 2);
        assert_eq!(reset["app"]["settings"][0]["value"], "auto");

        ws.send(WsMessage::Text(
            json!({
                "type": "settingsUpdate",
                "requestId": "conflict",
                "appKey": "test-app",
                "expectedRevision": 1,
                "changes": { "quality": "high" }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send conflicting update");
        let conflict = next_json(&mut ws).await;
        assert_eq!(conflict["status"], "conflict");
        assert_eq!(conflict["app"]["revision"], 2);
        assert_eq!(conflict["app"]["settings"][0]["value"], "auto");

        ws.send(WsMessage::Text(
            json!({
                "type": "settingsUpdate",
                "requestId": "invalid",
                "appKey": "test-app",
                "expectedRevision": 2,
                "changes": { "quality": "invalid" }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send invalid update");
        let rejected = next_json(&mut ws).await;
        assert_eq!(rejected["status"], "rejected");
        assert_eq!(rejected["app"]["revision"], 2);
        assert_eq!(rejected["app"]["settings"][0]["value"], "auto");

        drop(ws);
        bridge.stop().await;
    }

    #[tokio::test]
    async fn initial_snapshot_precedes_and_integral_number_update_is_applied() {
        use vibecast_settings::SettingKey;

        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        ws.send(WsMessage::Text(register_frame().into()))
            .await
            .expect("send register");
        ws.send(WsMessage::Text(
            json!({
                "type": "settingsUpdate",
                "requestId": "number",
                "appKey": "test-app",
                "expectedRevision": 0,
                "changes": { "volume": 1 }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send update");

        let snapshot = next_json(&mut ws).await;
        assert_eq!(snapshot["type"], "settingsSnapshot");
        assert_eq!(snapshot["apps"][0]["revision"], 0);

        let (settings, player) = match recv_event(&mut events).await {
            PlayerEvent::Registered {
                settings, player, ..
            } => (settings, player),
            PlayerEvent::Disconnected { .. } => panic!("expected Registered"),
        };
        let applied = next_json(&mut ws).await;
        assert_eq!(applied["type"], "settingsUpdateResult");
        assert_eq!(applied["requestId"], "number");
        assert_eq!(applied["status"], "applied");
        assert_eq!(applied["app"]["revision"], 1);

        let stored = settings.reader("test-app").await.unwrap().snapshot();
        assert_eq!(
            stored
                .get(SettingKey::<f64>::new("volume"))
                .expect("number type"),
            Some(1.0)
        );

        drop(player);
        drop(ws);
        bridge.stop().await;
    }

    #[tokio::test]
    async fn external_settings_change_pushes_a_fresh_snapshot() {
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        ws.send(WsMessage::Text(register_frame().into()))
            .await
            .expect("send register");
        let initial = next_json(&mut ws).await;
        assert_eq!(initial["apps"][0]["revision"], 0);

        let (_player, _reports, settings) = match recv_event(&mut events).await {
            PlayerEvent::Registered {
                player,
                reports,
                settings,
                ..
            } => (player, reports, settings),
            PlayerEvent::Disconnected { .. } => panic!("expected Registered"),
        };
        settings
            .compare_and_set(
                "test-app",
                0,
                vec![SettingMutation::Set {
                    key: "quality".to_owned(),
                    value: SettingValue::String("high".to_owned()),
                }],
            )
            .await
            .expect("external update");

        let pushed = next_json(&mut ws).await;
        assert_eq!(pushed["type"], "settingsSnapshot");
        assert_eq!(pushed["apps"][0]["revision"], 1);
        assert_eq!(pushed["apps"][0]["settings"][0]["value"], "high");

        drop(ws);
        bridge.stop().await;
    }

    #[tokio::test]
    async fn http2_requests_are_refused() {
        let (bridge, _events) = bridge().await;
        for (version, expected) in [(Version::HTTP_11, 200), (Version::HTTP_2, 505)] {
            let request = Request::builder()
                .uri("/player.js")
                .version(version)
                .body(Body::empty())
                .unwrap();
            assert_eq!(drive(&bridge, request).await.0, expected);
        }
    }

    #[tokio::test]
    async fn one_address_cannot_hold_every_player_place() {
        let (bridge, _events) = bridge().await;
        bridge.start().await.unwrap();
        let port = bridge.serving_port().unwrap();
        let mut players = Vec::new();
        #[cfg(target_os = "linux")]
        let mut others = Vec::new();
        for _ in 0..MAX_WS_CONNECTIONS_PER_PEER {
            players.push(connect(&bridge).await);
        }
        let from = |address: [u8; 4]| async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((address, 0).into()).unwrap();
            let server = ([127, 0, 0, 1], port).into();
            let stream = socket.connect(server).await.unwrap();
            tokio_tungstenite::client_async(format!("ws://{server}/player"), stream).await
        };
        match from([127, 0, 0, 1]).await {
            Err(tokio_tungstenite::tungstenite::Error::Http(refused)) => {
                assert_eq!(refused.status(), 503);
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        #[cfg(target_os = "linux")] // Only Linux answers on all of 127.0.0.0/8.
        {
            for _ in MAX_WS_CONNECTIONS_PER_PEER..MAX_WS_CONNECTIONS {
                let (ws, _) = from([127, 0, 0, 2])
                    .await
                    .expect("another address connects");
                others.push(ws);
            }
            assert!(from([127, 0, 0, 3]).await.is_err(), "all places are taken");
        }
    }

    #[tokio::test]
    async fn non_register_first_frame_is_rejected() {
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;

        // A report before registering is invalid; the connection is dropped
        // without emitting any event.
        ws.send(WsMessage::Text(
            json!({ "type": "state", "sessionId": "s1", "playerState": "IDLE" })
                .to_string()
                .into(),
        ))
        .await
        .expect("send");

        assert_eq!(closed_with(&mut ws).await, None);
        assert!(events.try_recv().is_err(), "no event should be emitted");
        bridge.stop().await;
    }

    #[tokio::test]
    async fn empty_registration_identity_is_rejected() {
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");

        for player in [
            json!({ "playerId": "   ", "name": "Kodi" }),
            json!({ "playerId": "p1", "name": "   " }),
        ] {
            let mut ws = connect(&bridge).await;
            ws.send(WsMessage::Text(
                json!({ "type": "register", "player": player })
                    .to_string()
                    .into(),
            ))
            .await
            .expect("send invalid registration");
            assert_eq!(closed_with(&mut ws).await, None);
        }
        assert!(events.try_recv().is_err(), "no event should be emitted");
        bridge.stop().await;
    }

    /// Drain `ws` until it ends, returning the close code if one was sent.
    async fn closed_with(ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>) -> Option<u16> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match ws.next().await {
                    Some(Ok(WsMessage::Close(frame))) => return frame.map(|f| f.code.into()),
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => return None,
                }
            }
        })
        .await
        .expect("socket closed by the bridge")
    }

    #[tokio::test]
    async fn superseded_connection_is_closed_with_the_superseded_code() {
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");
        let mut first = connect(&bridge).await;
        first
            .send(WsMessage::Text(register_frame_with_id("same").into()))
            .await
            .unwrap();
        let first_registration = recv_event(&mut events).await;
        let mut second = connect(&bridge).await;
        second
            .send(WsMessage::Text(register_frame_with_id("same").into()))
            .await
            .unwrap();
        let _second_registration = recv_event(&mut events).await;

        // The orchestrator retires the replaced receiver, dropping its sink.
        drop(first_registration);
        assert_eq!(closed_with(&mut first).await, Some(CLOSE_CODE_SUPERSEDED));
        bridge.stop().await;
    }

    #[tokio::test]
    async fn silent_player_is_disconnected_and_answering_player_is_kept() {
        let (mut bridge, mut events) = bridge().await;
        bridge.state.ping_interval = Duration::from_millis(250);
        bridge.start().await.expect("start");

        // Reading the socket answers pings.
        let mut alive = connect(&bridge).await;
        alive
            .send(WsMessage::Text(register_frame_with_id("alive").into()))
            .await
            .unwrap();
        let _alive = recv_event(&mut events).await;
        let reader = tokio::spawn(async move { while let Some(Ok(_)) = alive.next().await {} });

        // This one is never read again, like a player that lost power.
        let mut silent = connect(&bridge).await;
        silent
            .send(WsMessage::Text(register_frame_with_id("silent").into()))
            .await
            .unwrap();
        let _silent = recv_event(&mut events).await;

        match recv_event(&mut events).await {
            PlayerEvent::Disconnected { player_id, .. } => assert_eq!(player_id, "silent"),
            PlayerEvent::Registered { .. } => panic!("expected Disconnected"),
        }
        // Longer than an unanswering player would stay.
        tokio::time::sleep(bridge.state.ping_interval * (MAX_UNANSWERED_PINGS + 2)).await;
        assert!(events.try_recv().is_err(), "answering player must stay");
        assert!(!reader.is_finished());
        reader.abort();
        bridge.stop().await;
    }

    #[tokio::test]
    async fn commands_flow_while_reports_wait_to_be_read() {
        const COUNT: usize = 200;
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        ws.send(WsMessage::Text(register_frame_with_id("busy").into()))
            .await
            .unwrap();
        let PlayerEvent::Registered {
            player,
            mut reports,
            ..
        } = recv_event(&mut events).await
        else {
            panic!("expected Registered");
        };

        for i in 0..COUNT {
            let frame = json!({
                "type": "state",
                "sessionId": "s1",
                "playerState": "PLAYING",
                "currentTime": i
            });
            ws.send(WsMessage::Text(frame.to_string().into()))
                .await
                .unwrap();
        }
        let reader = tokio::spawn(async move { while let Some(Ok(_)) = ws.next().await {} });
        while reports.len() < reports.max_capacity() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..COUNT {
                player
                    .send(PlayerCommand::Pause {
                        session_id: "s1".into(),
                    })
                    .await;
            }
        })
        .await
        .expect("commands must not wait for reports");

        for i in 0..COUNT {
            let report = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .expect("report within timeout");
            let Some(PlayerReport::State { current_time, .. }) = report else {
                panic!("expected a state report");
            };
            assert_eq!(current_time, i as f64);
        }
        reader.abort();
        bridge.stop().await;
    }

    #[tokio::test]
    async fn oversized_first_message_is_rejected() {
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        let mut frame = register_frame_with_id("big");
        frame.push_str(&" ".repeat(MAX_WS_MESSAGE_BYTES));
        let _ = ws.send(WsMessage::Text(frame.into())).await;
        closed_with(&mut ws).await;
        assert!(events.try_recv().is_err());
        bridge.stop().await;
    }

    fn register_frame_with_id(player_id: &str) -> String {
        json!({
            "type": "register",
            "player": { "playerId": player_id, "name": "Dup Player" }
        })
        .to_string()
    }

    async fn recv_event(events: &mut mpsc::Receiver<PlayerEvent>) -> PlayerEvent {
        tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("event within timeout")
            .expect("event")
    }

    #[tokio::test]
    async fn duplicate_player_id_gets_distinct_epochs() {
        let (bridge, mut events) = bridge().await;
        bridge.start().await.expect("start");

        // Two sockets reuse the same player_id (e.g. two browser tabs, or an
        // overlapping reconnect).
        let mut ws1 = connect(&bridge).await;
        ws1.send(WsMessage::Text(register_frame_with_id("dup").into()))
            .await
            .expect("register ws1");
        // Retain the command sink + report stream so the socket stays open
        // (dropping the sink closes the socket, as a real orchestrator holds it).
        let (epoch1, _player1, _reports1) = match recv_event(&mut events).await {
            PlayerEvent::Registered {
                registration,
                player,
                reports,
                epoch,
                ..
            } => {
                assert_eq!(registration.player_id, "dup");
                (epoch, player, reports)
            }
            PlayerEvent::Disconnected { .. } => panic!("expected Registered"),
        };

        let mut ws2 = connect(&bridge).await;
        ws2.send(WsMessage::Text(register_frame_with_id("dup").into()))
            .await
            .expect("register ws2");
        let (epoch2, _player2, _reports2) = match recv_event(&mut events).await {
            PlayerEvent::Registered {
                player,
                reports,
                epoch,
                ..
            } => (epoch, player, reports),
            PlayerEvent::Disconnected { .. } => panic!("expected Registered"),
        };

        // Each connection is tagged with a distinct epoch.
        assert_ne!(epoch1, epoch2);

        // Consume both initial snapshots, then prove the older socket cannot
        // mutate the stable player's settings after the newer epoch took over.
        let _ = next_json(&mut ws1).await;
        let _ = next_json(&mut ws2).await;
        ws1.send(WsMessage::Text(
            json!({
                "type": "settingsUpdate",
                "requestId": "stale",
                "appKey": "test-app",
                "expectedRevision": 0,
                "changes": { "quality": "high" }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send stale update");
        match recv_event(&mut events).await {
            PlayerEvent::Disconnected { player_id, epoch } => {
                assert_eq!(player_id, "dup");
                assert_eq!(epoch, epoch1);
            }
            PlayerEvent::Registered { .. } => panic!("expected Disconnected"),
        }
        let settings = bridge.state.settings.player("dup").unwrap();
        let reader = settings.reader("test-app").await.unwrap();
        assert_eq!(
            reader.snapshot().values()["quality"],
            SettingValue::String("auto".to_owned())
        );

        drop(ws2);
        bridge.stop().await;
    }

    struct EchoLicense;

    #[async_trait]
    impl LicenseHandler for EchoLicense {
        async fn handle_license(&self, request: LicenseRequest) -> ProxyResult<LicenseResponse> {
            Ok(LicenseResponse::ok(request.body))
        }
    }

    #[tokio::test]
    async fn license_proxy_round_trip() {
        let (bridge, _events) = bridge().await;
        bridge.register_license("sess", Arc::new(EchoLicense));
        let request = Request::builder()
            .method(Method::POST)
            .uri("/license/sess")
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(vec![1u8, 2, 3]))
            .unwrap();
        let (status, _headers, body) = drive(&bridge, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, vec![1, 2, 3]);
    }

    #[tokio::test]
    async fn license_proxy_missing_handler_returns_404() {
        let (bridge, _events) = bridge().await;
        let request = Request::builder()
            .method(Method::POST)
            .uri("/license/unknown")
            .body(Body::from(vec![0u8]))
            .unwrap();
        let (status, _headers, _body) = drive(&bridge, request).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test(start_paused = true)]
    async fn license_request_bodies_are_bounded() {
        let (bridge, _events) = bridge().await;
        bridge.register_license("sess", Arc::new(EchoLicense));
        let stalled =
            || Body::from_stream(futures_util::stream::pending::<Result<Bytes, Infallible>>());
        let status = |session: &'static str, body: Body| {
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("/license/{session}"))
                .body(body)
                .unwrap();
            let bridge = &bridge;
            async move { drive(bridge, request).await.0 }
        };

        // Without a session, the body is not read.
        let started = tokio::time::Instant::now();
        assert_eq!(status("unknown", stalled()).await, StatusCode::NOT_FOUND);
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(status("sess", stalled()).await, StatusCode::REQUEST_TIMEOUT);
        assert_eq!(started.elapsed(), LICENSE_REQUEST_TIMEOUT);
        let oversized = Body::from(vec![0; MAX_LICENSE_REQUEST_BYTES + 1]);
        assert_eq!(
            status("sess", oversized).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[tokio::test]
    async fn route_and_child_selectors_reach_the_handlers() {
        struct Selected;

        #[async_trait]
        impl LicenseHandler for Selected {
            async fn handle_license(
                &self,
                request: LicenseRequest,
            ) -> ProxyResult<LicenseResponse> {
                Ok(LicenseResponse::ok(
                    format!("{:?}", request.route_id).into_bytes(),
                ))
            }
        }

        #[async_trait]
        impl ManifestHandler for Selected {
            async fn handle_manifest(
                &self,
                request: ManifestProxyRequest,
            ) -> ProxyResult<ManifestProxyResponse> {
                Ok(ManifestProxyResponse {
                    body: format!("{:?}", request.child).into_bytes(),
                    content_type: "application/vnd.apple.mpegurl".into(),
                    status: 200,
                    headers: HeaderMap::new(),
                })
            }
        }

        let (bridge, _events) = bridge().await;
        bridge.register_license("sess", Arc::new(Selected));
        bridge.register_manifest("sess", Arc::new(Selected));
        for (query, expected) in [
            ("?route=r2", Some(RouteId::license(2))),
            ("?route=nonsense", None),
            ("", None),
        ] {
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("/license/sess{query}"))
                .body(Body::empty())
                .unwrap();
            let (_, _, body) = drive(&bridge, request).await;
            assert_eq!(body, format!("{expected:?}").into_bytes(), "{query}");
        }
        for (query, status, body) in [
            ("?child=3", 200, "Some(3)"),
            ("", 200, "None"),
            ("?child=-1", 400, ""),
        ] {
            let answer = http_get(&bridge, &format!("/manifest/sess/m0.m3u8{query}")).await;
            assert_eq!((answer.0.as_u16(), answer.2), (status, body.into()));
        }
    }

    struct ErrorLicense;

    #[async_trait]
    impl LicenseHandler for ErrorLicense {
        async fn handle_license(&self, _request: LicenseRequest) -> ProxyResult<LicenseResponse> {
            Ok(LicenseResponse {
                body: b"denied".to_vec(),
                content_type: "text/plain".into(),
                status: 403,
            })
        }
    }

    #[tokio::test]
    async fn license_proxy_preserves_explicit_error_response() {
        let (bridge, _events) = bridge().await;
        bridge.register_license("sess", Arc::new(ErrorLicense));
        let request = Request::builder()
            .method(Method::POST)
            .uri("/license/sess")
            .body(Body::from(vec![0u8]))
            .unwrap();
        let (status, _headers, body) = drive(&bridge, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, b"denied");
    }

    #[tokio::test]
    async fn license_content_type_cannot_run_in_a_browser() {
        struct TypedLicense(&'static str);

        #[async_trait]
        impl LicenseHandler for TypedLicense {
            async fn handle_license(
                &self,
                _request: LicenseRequest,
            ) -> ProxyResult<LicenseResponse> {
                Ok(LicenseResponse {
                    body: b"<script></script>".to_vec(),
                    content_type: self.0.into(),
                    status: 200,
                })
            }
        }

        let (bridge, _events) = bridge().await;
        for (upstream, served) in [
            ("text/html", "application/octet-stream"),
            ("application/xhtml+xml", "application/octet-stream"),
            ("application/json; charset=utf-8", "application/json"),
        ] {
            bridge.register_license("sess", Arc::new(TypedLicense(upstream)));
            let request = Request::builder()
                .method(Method::POST)
                .uri("/license/sess")
                .body(Body::from(vec![0u8]))
                .unwrap();
            let (_status, headers, _body) = drive(&bridge, request).await;
            assert_eq!(content_type(&headers), served);
        }
    }

    struct FailingLicense;

    #[async_trait]
    impl LicenseHandler for FailingLicense {
        async fn handle_license(&self, _request: LicenseRequest) -> ProxyResult<LicenseResponse> {
            Err(ProxyError::Internal("boom".into()))
        }
    }

    #[tokio::test]
    async fn license_proxy_unhandled_error_returns_500() {
        let (bridge, _events) = bridge().await;
        bridge.register_license("sess", Arc::new(FailingLicense));
        let request = Request::builder()
            .method(Method::POST)
            .uri("/license/sess")
            .body(Body::from(vec![0u8]))
            .unwrap();
        let (status, _headers, _body) = drive(&bridge, request).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test(start_paused = true)]
    async fn unread_manifests_are_bounded_and_expire() {
        use tower::ServiceExt;

        struct Sized(usize);

        #[async_trait]
        impl ManifestHandler for Sized {
            async fn handle_manifest(
                &self,
                _request: ManifestProxyRequest,
            ) -> ProxyResult<ManifestProxyResponse> {
                Ok(ManifestProxyResponse {
                    body: vec![0; self.0],
                    content_type: "application/dash+xml".into(),
                    status: 200,
                    headers: HeaderMap::new(),
                })
            }
        }

        let (bridge, _events) = bridge().await;
        bridge.register_manifest("sess", Arc::new(Sized(1024 * 1024)));
        let get_from = |session: String| {
            let request = Request::builder()
                .uri(format!("/manifest/{session}/m0.mpd"))
                .body(Body::empty())
                .unwrap();
            router_for(&bridge.state, PEER).oneshot(request)
        };
        let get = || get_from("sess".into());
        let started = tokio::time::Instant::now();
        let mut unread = Vec::new();
        for _ in 0..MAX_MANIFEST_REQUESTS {
            unread.push(get().await.unwrap());
        }
        assert_eq!(started.elapsed(), Duration::ZERO);

        // The next request waits until the unread ones expire, and is complete.
        let response = get().await.unwrap();
        assert!(started.elapsed() >= MANIFEST_DELIVERY_TIMEOUT);
        assert_eq!(response.headers()[CONTENT_LENGTH], "1048576");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.len(), 1024 * 1024);
        let expired = to_bytes(unread.remove(0).into_body(), usize::MAX).await;
        assert!(expired.unwrap().len() < 1024 * 1024);

        // A new handler ends the requests for the old one, but not at once.
        let read_late = get().await.unwrap();
        let old = get().await.unwrap();
        tokio::task::yield_now().await;
        bridge.register_manifest("sess", Arc::new(Sized(1024 * 1024)));
        let complete = to_bytes(old.into_body(), usize::MAX).await.unwrap();
        assert_eq!(complete.len(), 1024 * 1024);
        tokio::time::sleep(REPLACED_MANIFEST_GRACE * 2).await;
        let ended = to_bytes(read_late.into_body(), usize::MAX).await.unwrap();
        assert!(ended.len() < 1024 * 1024);

        // Another client does not wait for the places of this one.
        let mut unread = Vec::new();
        for _ in 0..MAX_MANIFEST_REQUESTS {
            unread.push(get().await.unwrap());
        }
        let started = tokio::time::Instant::now();
        let request = Request::builder()
            .uri("/manifest/sess/m0.mpd")
            .body(Body::empty())
            .unwrap();
        let other = router_for(&bridge.state, IpAddr::from([192, 168, 1, 21])).oneshot(request);
        assert_eq!(other.await.unwrap().status(), StatusCode::OK);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn large_manifests_share_limited_memory() {
        use tower::ServiceExt;

        /// Returns `len` bytes in a buffer of `capacity`, and counts its calls.
        struct Reserved {
            len: usize,
            capacity: usize,
            calls: AtomicU64,
        }

        #[async_trait]
        impl ManifestHandler for Reserved {
            async fn handle_manifest(
                &self,
                _request: ManifestProxyRequest,
            ) -> ProxyResult<ManifestProxyResponse> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let mut body = Vec::with_capacity(self.capacity);
                body.resize(self.len, 0);
                Ok(ManifestProxyResponse {
                    body,
                    content_type: "application/dash+xml".into(),
                    status: 200,
                    headers: HeaderMap::new(),
                })
            }
        }

        let (bridge, _events) = bridge().await;
        let register = |session: &str, len, capacity| {
            let calls = AtomicU64::new(0);
            let handler = Arc::new(Reserved {
                len,
                capacity,
                calls,
            });
            bridge.register_manifest(session, handler.clone());
            handler
        };
        let get = |session: &str, host: u8| {
            let request = Request::builder()
                .uri(format!("/manifest/{session}/m0.mpd"))
                .body(Body::empty())
                .unwrap();
            let peer = IpAddr::from([192, 168, 1, host]);
            let answer = router_for(&bridge.state, peer).oneshot(request);
            async move { answer.await.unwrap() }
        };
        let half = MAX_LARGE_MANIFEST_BYTES_PER_PEER / 2;
        register("small", 10, 10);
        // The limit counts reserved memory, not only what the manifest uses.
        register("a", 10, half);
        register("b", half, half);
        let refused = register("c", half, half);

        let _a = get("a", 1).await;
        let b = get("b", 1).await;
        assert_eq!(
            get("c", 1).await.status(),
            503,
            "this client's share is full"
        );
        assert_eq!(get("small", 1).await.status(), 200);
        let _other = [get("a", 2).await, get("b", 2).await];
        assert_eq!(get("c", 3).await.status(), 503, "all memory is taken");

        // By now the size is known, so a refused request calls no handler.
        let calls = refused.calls.load(Ordering::SeqCst);
        assert_eq!(get("c", 1).await.status(), 503);
        assert_eq!(refused.calls.load(Ordering::SeqCst), calls);

        to_bytes(b.into_body(), usize::MAX).await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(get("c", 1).await.status(), 200);
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_within_the_grace_period_gets_no_second_one() {
        use tower::ServiceExt;

        struct Slow;

        #[async_trait]
        impl ManifestHandler for Slow {
            async fn handle_manifest(
                &self,
                _request: ManifestProxyRequest,
            ) -> ProxyResult<ManifestProxyResponse> {
                tokio::time::sleep(REPLACED_MANIFEST_GRACE / 2).await;
                Ok(ManifestProxyResponse {
                    body: vec![0; LARGE_MANIFEST_BYTES],
                    content_type: "application/dash+xml".into(),
                    status: 200,
                    headers: HeaderMap::new(),
                })
            }
        }

        let (bridge, _events) = bridge().await;
        bridge.register_manifest("sess", Arc::new(Slow));
        let request = Request::builder()
            .uri("/manifest/sess/m0.mpd")
            .body(Body::empty())
            .unwrap();
        let response = tokio::spawn(router_for(&bridge.state, PEER).oneshot(request));
        tokio::task::yield_now().await;
        bridge.unregister_manifest("sess");
        let response = response.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        tokio::time::sleep(REPLACED_MANIFEST_GRACE * 3 / 4).await;
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(body.len() < LARGE_MANIFEST_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_handler_ends_a_slow_request_after_a_grace_period() {
        use tower::ServiceExt;

        struct Unanswered;

        #[async_trait]
        impl ManifestHandler for Unanswered {
            async fn handle_manifest(
                &self,
                _request: ManifestProxyRequest,
            ) -> ProxyResult<ManifestProxyResponse> {
                std::future::pending().await
            }
        }

        let (bridge, _events) = bridge().await;
        bridge.register_manifest("sess", Arc::new(Unanswered));
        let request = Request::builder()
            .uri("/manifest/sess/m0.mpd")
            .body(Body::empty())
            .unwrap();
        let response = tokio::spawn(router_for(&bridge.state, PEER).oneshot(request));
        tokio::time::sleep(Duration::from_secs(1)).await;
        bridge.unregister_manifest("sess");
        let replaced = tokio::time::Instant::now();
        let response = response.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let waited = replaced.elapsed();
        assert!(waited >= REPLACED_MANIFEST_GRACE && waited < REPLACED_MANIFEST_GRACE * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_manifest_leaves_memory_while_its_client_stalls() {
        struct Owned {
            bytes: Vec<u8>,
            _alive: Arc<()>,
        }

        impl AsRef<[u8]> for Owned {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        for unregisters in [false, true] {
            let alive = Arc::new(());
            let manifest = Bytes::from_owner(Owned {
                bytes: vec![b'x'; 1024 * 1024],
                _alive: alive.clone(),
            });
            let registered = watch::Sender::new(());
            let replaced = Box::pin(handler_replaced(registered.subscribe()));
            let mut stalled = deliver_manifest(manifest, (), replaced).into_data_stream();
            let _unsent = stalled.next().await.unwrap().unwrap();
            assert_eq!(Arc::strong_count(&alive), 2);
            if unregisters {
                drop(registered);
                tokio::time::sleep(REPLACED_MANIFEST_GRACE * 2).await;
            } else {
                tokio::time::sleep(MANIFEST_DELIVERY_TIMEOUT * 2).await;
            }
            assert_eq!(Arc::strong_count(&alive), 1);
        }
    }

    struct StaticManifest;

    #[async_trait]
    impl ManifestHandler for StaticManifest {
        async fn handle_manifest(
            &self,
            request: ManifestProxyRequest,
        ) -> ProxyResult<ManifestProxyResponse> {
            Ok(ManifestProxyResponse {
                body: if request.method == Method::HEAD {
                    Vec::new()
                } else {
                    format!("manifest for {}", request.route_id).into_bytes()
                },
                content_type: "application/dash+xml".into(),
                status: 200,
                headers: HeaderMap::new(),
            })
        }
    }

    #[tokio::test]
    async fn manifest_proxy_round_trip() {
        let (bridge, _events) = bridge().await;
        bridge.register_manifest("sess", Arc::new(StaticManifest));
        let (status, headers, body) = http_get(&bridge, "/manifest/sess/m0.mpd").await;
        assert_eq!(status, StatusCode::OK);
        assert!(content_type(&headers).contains("dash"));
        assert_eq!(body, b"manifest for m0");
    }

    #[tokio::test]
    async fn manifest_proxy_head_request() {
        let (bridge, _events) = bridge().await;
        bridge.register_manifest("sess", Arc::new(StaticManifest));
        let request = Request::builder()
            .method(Method::HEAD)
            .uri("/manifest/sess/m0.mpd")
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = drive(&bridge, request).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty());
        assert!(
            !headers.contains_key(CONTENT_LENGTH),
            "the length is unknown"
        );
    }

    #[tokio::test]
    async fn a_manifest_handler_learns_that_the_request_is_a_head() {
        struct SeenMethods(Mutex<Vec<Method>>);

        #[async_trait]
        impl ManifestHandler for SeenMethods {
            async fn handle_manifest(
                &self,
                request: ManifestProxyRequest,
            ) -> ProxyResult<ManifestProxyResponse> {
                self.0.lock().unwrap().push(request.method.clone());
                StaticManifest.handle_manifest(request).await
            }
        }

        let (bridge, _events) = bridge().await;
        let handler = Arc::new(SeenMethods(Mutex::default()));
        bridge.register_manifest("sess", handler.clone());
        for method in [Method::HEAD, Method::GET] {
            let request = Request::builder()
                .method(method)
                .uri("/manifest/sess/m0.mpd")
                .body(Body::empty())
                .unwrap();
            drive(&bridge, request).await;
        }
        assert_eq!(*handler.0.lock().unwrap(), [Method::HEAD, Method::GET]);
    }

    struct HeaderManifest;

    #[async_trait]
    impl ManifestHandler for HeaderManifest {
        async fn handle_manifest(
            &self,
            _request: ManifestProxyRequest,
        ) -> ProxyResult<ManifestProxyResponse> {
            let mut headers = HeaderMap::new();
            headers.insert("connection", "keep-alive".parse().unwrap());
            headers.insert("cache-control", "max-age=600".parse().unwrap());
            headers.insert("etag", "\"v1\"".parse().unwrap());
            headers.insert("clear-site-data", "\"storage\"".parse().unwrap());
            headers.insert("retry-after", "7".parse().unwrap());
            Ok(ManifestProxyResponse {
                body: b"ok".to_vec(),
                content_type: "application/dash+xml".into(),
                status: 200,
                headers,
            })
        }
    }

    #[tokio::test]
    async fn manifest_proxy_relays_no_hop_by_hop_caching_or_origin_wide_headers() {
        let (bridge, _events) = bridge().await;
        bridge.register_manifest("sess", Arc::new(HeaderManifest));
        let (status, headers, _body) = http_get(&bridge, "/manifest/sess/m0.mpd").await;
        assert_eq!(status, StatusCode::OK);
        for name in ["connection", "etag", "clear-site-data"] {
            assert!(!headers.contains_key(name), "{name}");
        }
        let cache_control: Vec<_> = headers.get_all("cache-control").iter().collect();
        assert_eq!(cache_control, ["no-store, max-age=0"]);
        assert_eq!(headers["retry-after"], "7");
    }

    #[test]
    fn ws_origin_policy_rejects_cross_origin_rebinding_and_port_mismatch() {
        let resolved = "192.168.1.10";
        let native = HeaderMap::new();
        assert!(is_allowed_ws_origin(&native, resolved, 8010));

        let mut evil = HeaderMap::new();
        evil.insert(ORIGIN, "https://evil.example".parse().unwrap());
        evil.insert(HOST, "192.168.1.10:8010".parse().unwrap());
        assert!(!is_allowed_ws_origin(&evil, resolved, 8010));

        // DNS rebinding: attacker controls external Origin == Host pointing to local IP.
        let mut rebind = HeaderMap::new();
        rebind.insert(ORIGIN, "http://evil.example:8010".parse().unwrap());
        rebind.insert(HOST, "evil.example:8010".parse().unwrap());
        assert!(!is_allowed_ws_origin(&rebind, resolved, 8010));

        let mut same = HeaderMap::new();
        same.insert(ORIGIN, "http://192.168.1.10:8010".parse().unwrap());
        same.insert(HOST, "192.168.1.10:8010".parse().unwrap());
        assert!(is_allowed_ws_origin(&same, resolved, 8010));

        // LAN mDNS hostname with port must not parse `mybox.local` as a URI scheme.
        let mut mdns_same = HeaderMap::new();
        mdns_same.insert(ORIGIN, "http://mybox.local:8010".parse().unwrap());
        mdns_same.insert(HOST, "mybox.local:8010".parse().unwrap());
        assert!(is_allowed_ws_origin(&mdns_same, resolved, 8010));

        let mut loopback_same = HeaderMap::new();
        loopback_same.insert(ORIGIN, "http://127.0.0.1:8010".parse().unwrap());
        loopback_same.insert(HOST, "localhost:8010".parse().unwrap());
        assert!(is_allowed_ws_origin(&loopback_same, resolved, 8010));

        // Reject cross-port loopback (e.g. localhost:3000 -> localhost:8010).
        let mut loopback_cross_port = HeaderMap::new();
        loopback_cross_port.insert(ORIGIN, "http://localhost:3000".parse().unwrap());
        loopback_cross_port.insert(HOST, "127.0.0.1:8010".parse().unwrap());
        assert!(!is_allowed_ws_origin(&loopback_cross_port, resolved, 8010));

        // Reject cross-host loopback (localhost:8010 -> 192.168.1.10:8010).
        let mut loopback_cross_host = HeaderMap::new();
        loopback_cross_host.insert(ORIGIN, "http://localhost:8010".parse().unwrap());
        loopback_cross_host.insert(HOST, "192.168.1.10:8010".parse().unwrap());
        assert!(!is_allowed_ws_origin(&loopback_cross_host, resolved, 8010));

        // Reject Origin without Host.
        let mut no_host = HeaderMap::new();
        no_host.insert(ORIGIN, "http://127.0.0.1:8010".parse().unwrap());
        assert!(!is_allowed_ws_origin(&no_host, resolved, 8010));

        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            ORIGIN,
            axum::http::HeaderValue::from_bytes(b"http://\xff.example").unwrap(),
        );
        assert!(!is_allowed_ws_origin(&non_utf8, resolved, 8010));
    }

    #[tokio::test]
    async fn inproc_ownership_blocks_websocket_hijacking() {
        let (bridge, mut events) = bridge().await;
        assert!(bridge.claim_inproc_player("sink-1", 42).is_some());
        // Neither older nor newer duplicate claims can overwrite a live in-process owner.
        assert!(bridge.claim_inproc_player("sink-1", 41).is_none());
        assert!(bridge.claim_inproc_player("sink-1", 43).is_none());
        assert!(bridge
            .state
            .inproc_players
            .lock()
            .unwrap()
            .contains_key("sink-1"));
        assert_eq!(
            bridge
                .state
                .current_epochs
                .lock()
                .unwrap()
                .get("sink-1")
                .copied(),
            Some(42)
        );

        // A player with that id is told not to reconnect.
        bridge.start().await.expect("start");
        let mut ws = connect(&bridge).await;
        ws.send(WsMessage::Text(register_frame_with_id("sink-1").into()))
            .await
            .unwrap();
        assert_eq!(closed_with(&mut ws).await, Some(CLOSE_CODE_SUPERSEDED));
        assert!(events.try_recv().is_err());

        bridge.release_inproc_player("sink-1", 99);
        assert!(bridge
            .state
            .inproc_players
            .lock()
            .unwrap()
            .contains_key("sink-1"));
        bridge.release_inproc_player("sink-1", 42);
        assert!(!bridge
            .state
            .inproc_players
            .lock()
            .unwrap()
            .contains_key("sink-1"));
    }

    #[tokio::test]
    async fn ipv6_proxy_urls_are_bracketed_and_ws_host_port_defaults_by_origin_scheme() {
        assert_eq!(format_url_host("::1"), "[::1]");
        assert_eq!(format_url_host("[::1]"), "[::1]");
        assert_eq!(format_url_host("127.0.0.1"), "127.0.0.1");

        let (base_bridge, _rx) = bridge().await;
        let (tx, _rx2) = mpsc::channel(4);
        let ipv6_bridge = PlayerBridge::new("::1", 8010, tx, base_bridge.state.settings.clone());
        struct DummyHandler;
        #[async_trait]
        impl LicenseHandler for DummyHandler {
            async fn handle_license(&self, _req: LicenseRequest) -> ProxyResult<LicenseResponse> {
                unreachable!()
            }
        }
        #[async_trait]
        impl ManifestHandler for DummyHandler {
            async fn handle_manifest(
                &self,
                _req: ManifestProxyRequest,
            ) -> ProxyResult<ManifestProxyResponse> {
                unreachable!()
            }
        }
        let h = Arc::new(DummyHandler);
        assert_eq!(
            ipv6_bridge.register_license("s1", h.clone()),
            "http://[::1]:8010/license/s1"
        );
        assert_eq!(
            ipv6_bridge.register_manifest("s1", h),
            "http://[::1]:8010/manifest/s1"
        );

        for (raw, expected) in [
            ("::", "::1"),
            ("[::]", "::1"),
            (" 0.0.0.0 ", "127.0.0.1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
        ] {
            let (tx, _rx) = mpsc::channel(4);
            let b = PlayerBridge::new(raw, 8010, tx, base_bridge.state.settings.clone());
            assert_eq!(b.state.resolved_host.as_ref(), expected, "raw={raw:?}");
        }

        let (tx, _rx) = mpsc::channel(4);
        let bracketed = PlayerBridge::new("[::1]", 0, tx, base_bridge.state.settings.clone());
        match bracketed.start().await {
            Ok(()) => {
                assert!(bracketed.serving_port().is_some_and(|p| p > 0));
                let url = bracketed.register_license("s2", Arc::new(DummyHandler));
                assert!(url.starts_with("http://[::1]:"), "{url}");
                bracketed.stop().await;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::PermissionDenied
                ) => {}
            Err(err) => panic!("unexpected IPv6 bind error: {err}"),
        }

        for (origin, host, allowed) in [
            ("http://localhost", "localhost", true),
            // A TLS proxy on port 443 that keeps `Host`.
            ("https://tv.local", "tv.local", true),
            ("https://tv.local", "tv.local:8010", false),
            ("https://tv.local", "tv.local:80", false),
            ("http://tv.local", "tv.local:443", false),
            ("https://evil.example", "tv.local", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(ORIGIN, origin.parse().unwrap());
            headers.insert(HOST, host.parse().unwrap());
            let result = is_allowed_ws_origin(&headers, "127.0.0.1", 8010);
            assert_eq!(result, allowed, "{origin} -> {host}");
        }

        // On port 80, a browser that connects directly also omits the port.
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "https://tv.local".parse().unwrap());
        headers.insert(HOST, "tv.local".parse().unwrap());
        assert!(!is_allowed_ws_origin(&headers, "127.0.0.1", 80));
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(is_allowed_ws_origin(&headers, "127.0.0.1", 80));
        headers.insert(ORIGIN, "http://tv.local".parse().unwrap());
        assert!(is_allowed_ws_origin(&headers, "127.0.0.1", 80));
    }

    #[tokio::test]
    async fn media_route_serves_get_head_ranges_416_bounds_and_404_after_unregister() {
        use vibecast_player_api::{MediaHandler, MediaProxyMeta, MediaProxyResponse};

        struct MemMediaHandler {
            data: Bytes,
            content_type: String,
            expose_len: bool,
        }

        #[async_trait]
        impl MediaHandler for MemMediaHandler {
            async fn media_meta(&self, route_id: RouteId) -> Option<MediaProxyMeta> {
                (route_id == RouteId::media(0)).then(|| MediaProxyMeta {
                    content_type: self.content_type.clone(),
                    total_len: self.expose_len.then_some(self.data.len() as u64),
                })
            }

            async fn handle_media(
                &self,
                request: MediaProxyRequest,
            ) -> ProxyResult<MediaProxyResponse> {
                if request.route_id != RouteId::media(0) {
                    return Ok(MediaProxyResponse {
                        body: Bytes::new(),
                        content_type: "text/plain".into(),
                        total_len: None,
                        status: 404,
                    });
                }
                let start = request.start as usize;
                let end = request
                    .end_exclusive
                    .map(|e| (e as usize).min(self.data.len()))
                    .unwrap_or(self.data.len());
                if self.expose_len && start >= self.data.len() && !self.data.is_empty() {
                    return Ok(MediaProxyResponse {
                        body: Bytes::new(),
                        content_type: "text/plain".into(),
                        total_len: self.expose_len.then_some(self.data.len() as u64),
                        status: 416,
                    });
                }
                Ok(MediaProxyResponse {
                    body: self.data.slice(start.min(end)..end),
                    content_type: self.content_type.clone(),
                    total_len: self.expose_len.then_some(self.data.len() as u64),
                    status: 200,
                })
            }
        }

        let (b, _rx) = bridge().await;
        let payload = Bytes::from_static(b"0123456789abcdef");
        let url_base = b.register_media(
            "sess1-1",
            Arc::new(MemMediaHandler {
                data: payload.clone(),
                content_type: "audio/ogg".into(),
                expose_len: true,
            }),
        );
        let path = |url: &str| Url::parse(url).unwrap().path().to_string();
        let base = path(&url_base);
        assert!(!url_base.contains("sess1"), "guessable: {url_base}");
        let send = |method: Method, uri: &str, range: Option<&str>| {
            let state = b.state.clone();
            let uri = uri.to_string();
            let range = range.map(str::to_string);
            async move {
                let mut builder = Request::builder().method(method).uri(uri);
                if let Some(r) = range {
                    builder = builder.header(RANGE, r);
                }
                let req = builder.body(Body::empty()).unwrap();
                tower::ServiceExt::oneshot(router_for(&state, PEER), req)
                    .await
                    .unwrap()
            }
        };

        // 200 full GET.
        let full = send(Method::GET, &format!("{base}/b0?v=1"), None).await;
        assert_eq!(full.status(), StatusCode::OK);
        assert_eq!(full.headers().get(ACCEPT_RANGES).unwrap(), "bytes");
        assert_eq!(full.headers().get(CONTENT_TYPE).unwrap(), "audio/ogg");
        assert_eq!(full.headers().get(CONTENT_LENGTH).unwrap(), "16");
        assert_eq!(
            to_bytes(full.into_body(), usize::MAX).await.unwrap(),
            payload
        );

        // The key starts with the session id, which every Cast sender sees, so
        // neither opens the route.
        for guess in ["sess1", "sess1-1"] {
            let guessed = send(Method::GET, &format!("/media/{guess}/b0?v=1"), None).await;
            assert_eq!(guessed.status(), StatusCode::NOT_FOUND, "{guess}");
        }

        // The next load of the session has its own URL.
        let next_url = b.register_media(
            "sess1-2",
            Arc::new(MemMediaHandler {
                data: payload.clone(),
                content_type: "audio/ogg".into(),
                expose_len: true,
            }),
        );
        assert_ne!(next_url, url_base);

        // HEAD without Range.
        let head = send(Method::HEAD, &format!("{base}/b0?v=1"), None).await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers().get(ACCEPT_RANGES).unwrap(), "bytes");
        assert_eq!(head.headers().get(CONTENT_LENGTH).unwrap(), "16");
        assert!(to_bytes(head.into_body(), usize::MAX)
            .await
            .unwrap()
            .is_empty());

        // 206 partial GET.
        let partial = send(Method::GET, &format!("{base}/b0?v=1"), Some("bytes=2-5")).await;
        assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            partial.headers().get(CONTENT_RANGE).unwrap(),
            "bytes 2-5/16"
        );
        assert_eq!(partial.headers().get(CONTENT_LENGTH).unwrap(), "4");
        assert_eq!(
            to_bytes(partial.into_body(), usize::MAX).await.unwrap(),
            Bytes::from_static(b"2345")
        );

        // 206 suffix range.
        let suffix = send(Method::GET, &format!("{base}/b0?v=1"), Some("bytes=-4")).await;
        assert_eq!(suffix.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            suffix.headers().get(CONTENT_RANGE).unwrap(),
            "bytes 12-15/16"
        );
        assert_eq!(
            to_bytes(suffix.into_body(), usize::MAX).await.unwrap(),
            Bytes::from_static(b"cdef")
        );

        // 416 out-of-range and malformed ranges.
        for bad in ["bytes=99-120", "bytes=5-2", "bytes=0-1,3-4", "items=0-1"] {
            let resp = send(Method::GET, &format!("{base}/b0?v=1"), Some(bad)).await;
            assert_eq!(
                resp.status(),
                StatusCode::RANGE_NOT_SATISFIABLE,
                "expected 416 for {bad}"
            );
            assert_eq!(resp.headers().get(CONTENT_RANGE).unwrap(), "bytes */16");
        }

        // 400 on wrong route kind.
        let bad_route = send(Method::GET, &format!("{base}/m0?v=1"), None).await;
        assert_eq!(bad_route.status(), StatusCode::BAD_REQUEST);

        // 404 on unknown route index.
        let missing_route = send(Method::GET, &format!("{base}/b9?v=1"), None).await;
        assert_eq!(missing_route.status(), StatusCode::NOT_FOUND);

        // Bounded hostile range on a resource larger than MAX_MEDIA_CHUNK_BYTES.
        let large_len = MAX_MEDIA_CHUNK_BYTES + 128;
        let large_url = b.register_media(
            "sess-large",
            Arc::new(MemMediaHandler {
                data: Bytes::from(vec![b'x'; large_len]),
                content_type: "audio/mpeg".into(),
                expose_len: true,
            }),
        );
        let hostile_range = format!("bytes=0-{}", u64::MAX / 2);
        let hostile = send(
            Method::GET,
            &format!("{}/b0", path(&large_url)),
            Some(&hostile_range),
        )
        .await;
        assert_eq!(hostile.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            hostile.headers().get(CONTENT_RANGE).unwrap(),
            &format!("bytes 0-{}/{large_len}", MAX_MEDIA_CHUNK_BYTES - 1)
        );
        assert_eq!(
            to_bytes(hostile.into_body(), usize::MAX)
                .await
                .unwrap()
                .len(),
            MAX_MEDIA_CHUNK_BYTES
        );

        // Large resource GET without Range streams all bytes cleanly.
        let streamed = send(Method::GET, &format!("{}/b0", path(&large_url)), None).await;
        assert_eq!(streamed.status(), StatusCode::OK);
        assert_eq!(
            streamed.headers().get(CONTENT_LENGTH).unwrap(),
            &large_len.to_string()
        );
        assert_eq!(
            to_bytes(streamed.into_body(), usize::MAX)
                .await
                .unwrap()
                .len(),
            large_len
        );

        // Unregister removes route -> 404, but not that of another load.
        b.unregister_media("sess1-1");
        let after = send(Method::GET, &format!("{base}/b0?v=1"), None).await;
        assert_eq!(after.status(), StatusCode::NOT_FOUND);
        let next = send(Method::GET, &format!("{}/b0", path(&next_url)), None).await;
        assert_eq!(next.status(), StatusCode::OK);

        // Short-read source (<= MAX_MEDIA_CHUNK_BYTES) still returns full body without truncation.
        struct ShortReadHandler {
            data: Bytes,
            step: usize,
            total_len: Option<u64>,
        }
        #[async_trait]
        impl MediaHandler for ShortReadHandler {
            async fn media_meta(&self, route_id: RouteId) -> Option<MediaProxyMeta> {
                (route_id == RouteId::media(0)).then(|| MediaProxyMeta {
                    content_type: "audio/ogg".into(),
                    total_len: self.total_len,
                })
            }
            async fn handle_media(
                &self,
                request: MediaProxyRequest,
            ) -> ProxyResult<MediaProxyResponse> {
                let s = request.start as usize;
                let e = request
                    .end_exclusive
                    .map(|x| (x as usize).min(self.data.len()))
                    .unwrap_or(self.data.len())
                    .min(s.saturating_add(self.step));
                Ok(MediaProxyResponse {
                    body: if s >= self.data.len() {
                        Bytes::new()
                    } else {
                        self.data.slice(s..e)
                    },
                    content_type: "audio/ogg".into(),
                    total_len: self.total_len,
                    status: 200,
                })
            }
        }
        let short_url = b.register_media(
            "sess-short",
            Arc::new(ShortReadHandler {
                data: payload.clone(),
                step: 4,
                total_len: Some(payload.len() as u64),
            }),
        );
        let short_full = send(Method::GET, &format!("{}/b0", path(&short_url)), None).await;
        assert_eq!(short_full.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(short_full.into_body(), usize::MAX).await.unwrap(),
            payload
        );

        // Unknown-length source: bytes=0-u64::MAX succeeds, HEAD with Range includes Content-Range.
        let unknown_url = b.register_media(
            "sess-unknown",
            Arc::new(MemMediaHandler {
                data: payload.clone(),
                content_type: "audio/ogg".into(),
                expose_len: false,
            }),
        );
        let max_range = format!("bytes=0-{}", u64::MAX);
        let unk = send(
            Method::GET,
            &format!("{}/b0", path(&unknown_url)),
            Some(&max_range),
        )
        .await;
        assert_eq!(unk.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(unk.headers().get(CONTENT_RANGE).unwrap(), "bytes 0-15/*");
        let unk_head = send(
            Method::HEAD,
            &format!("{}/b0", path(&unknown_url)),
            Some("bytes=0-3"),
        )
        .await;
        assert_eq!(unk_head.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            unk_head.headers().get(CONTENT_RANGE).unwrap(),
            "bytes 0-3/*"
        );
        assert_eq!(unk_head.headers().get(CONTENT_LENGTH).unwrap(), "4");
        // Nothing to state in Content-Range, so the range is ignored.
        let open_head = send(
            Method::HEAD,
            &format!("{}/b0", path(&unknown_url)),
            Some("bytes=4-"),
        )
        .await;
        assert_eq!(open_head.status(), StatusCode::OK);
        assert!(!open_head.headers().contains_key(CONTENT_RANGE));
        let whole = send(Method::GET, &format!("{}/b0", path(&unknown_url)), None).await;
        assert_eq!(
            to_bytes(whole.into_body(), usize::MAX).await.unwrap(),
            payload
        );

        // Premature EOF on a short resource fails the stream instead of truncating as 200 OK.
        let trunc_url = b.register_media(
            "sess-trunc",
            Arc::new(ShortReadHandler {
                data: Bytes::from_static(b"short"),
                step: 16,
                total_len: Some(16),
            }),
        );
        let trunc = send(Method::GET, &format!("{}/b0", path(&trunc_url)), None).await;
        assert!(to_bytes(trunc.into_body(), usize::MAX).await.is_err());

        // stop() clears all remaining media handlers.
        b.stop().await;
        let after_stop = send(Method::GET, &format!("{}/b0", path(&large_url)), None).await;
        assert_eq!(after_stop.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn stalled_connection_is_closed_and_frees_its_slot() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut b, _rx) = bridge().await;
        b.state.limits.max_connections = 1;
        b.state.limits.first_response_timeout = Duration::from_secs(1);
        b.start().await.expect("start");
        let addr = ("127.0.0.1", b.serving_port().unwrap());

        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let answer = || async {
            let mut next = TcpStream::connect(addr).await.unwrap();
            let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            let mut response = Vec::new();
            // A refused connection may fail the write or the read.
            let _ = next.write_all(request).await;
            let _ = next.read_to_end(&mut response).await;
            response
        };
        assert!(answer().await.is_empty(), "the only slot is taken");
        let served = async {
            while !answer().await.starts_with(b"HTTP/1.1 200") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .expect("the stalled connection must release its slot");
        b.stop().await;
    }

    // Needs a second loopback address: connections of the same host have no idle
    // timeout.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn quiet_player_outlives_the_idle_timeout() {
        let (mut b, mut events) = bridge().await;
        b.state.limits.idle_timeout = Duration::from_millis(500);
        b.state.ping_interval = Duration::from_millis(100);
        b.start().await.expect("start");
        let connect_from_other_host = || async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            let bridge = ([127, 0, 0, 1], b.serving_port().unwrap()).into();
            socket.connect(bridge).await.unwrap()
        };
        let mut silent = connect_from_other_host().await;
        let url = format!("ws://127.0.0.1:{}/player", b.serving_port().unwrap());
        let (mut ws, _) = tokio_tungstenite::client_async(url, connect_from_other_host().await)
            .await
            .unwrap();
        ws.send(WsMessage::Text(register_frame().into()))
            .await
            .unwrap();
        let _registered = recv_event(&mut events).await;
        // Answers the pings, as every WebSocket client does.
        tokio::spawn(async move { while ws.next().await.is_some() {} });

        let mut byte = [0];
        let closed = tokio::io::AsyncReadExt::read(&mut silent, &mut byte);
        let closed = tokio::time::timeout(Duration::from_secs(5), closed).await;
        assert!(
            !matches!(closed, Err(_) | Ok(Ok(1..))),
            "the idle timeout ends a silent connection"
        );
        let event = tokio::time::timeout(Duration::from_millis(1500), events.recv()).await;
        assert!(event.is_err(), "quiet player was disconnected");
        b.stop().await;
    }

    #[tokio::test]
    async fn loopback_only_player_allows_loopback_and_rejects_non_loopback() {
        let restricted: HashSet<String> = ["line-out".to_string()].into_iter().collect();
        assert!(!is_loopback_restriction_violated(
            &restricted,
            "line-out",
            true
        ));
        assert!(is_loopback_restriction_violated(
            &restricted,
            "line-out",
            false
        ));
        assert!(!is_loopback_restriction_violated(
            &restricted,
            "other",
            false
        ));
        assert!(is_loopback_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_loopback_ip("127.0.0.2".parse().unwrap()));
        assert!(!is_loopback_ip("::ffff:192.168.1.10".parse().unwrap()));

        let (b, mut events) = bridge().await;
        let b = b.with_loopback_only_players(restricted);
        b.start().await.expect("start");
        let mut ws = connect(&b).await;
        ws.send(WsMessage::Text(register_frame_with_id("line-out").into()))
            .await
            .unwrap();
        let event = recv_event(&mut events).await;
        assert!(matches!(
            event,
            PlayerEvent::Registered { registration, .. } if registration.player_id == "line-out"
        ));
        b.stop().await;
    }

    #[tokio::test]
    async fn handle_socket_rejects_non_loopback_and_invalid_player_token() {
        let (b, mut events) = bridge().await;
        let restricted: HashSet<String> = ["line-out".to_string()].into_iter().collect();
        let tokens: HashMap<String, String> =
            [("line-out".to_string(), "expected-secret-token".to_string())]
                .into_iter()
                .collect();
        let b = b
            .with_loopback_only_players(restricted)
            .with_player_tokens(tokens);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let non_loopback_state = b.state.clone();
        let app = Router::new()
            .route(
                "/non-loopback",
                get(
                    |ws: WebSocketUpgrade,
                     ConnectInfo(peer): ConnectInfo<Peer>,
                     State(state): State<BridgeState>| async move {
                        let slot = Slot::claim(&state.players, peer.addr, 1, 8, 8).unwrap();
                        peer.mark_upgraded();
                        ws.on_upgrade(move |socket| handle_socket(socket, state, slot, false))
                    },
                ),
            )
            .route(
                "/loopback",
                get(
                    |ws: WebSocketUpgrade,
                     ConnectInfo(peer): ConnectInfo<Peer>,
                     State(state): State<BridgeState>| async move {
                        let slot = Slot::claim(&state.players, peer.addr, 1, 8, 8).unwrap();
                        peer.mark_upgraded();
                        ws.on_upgrade(move |socket| handle_socket(socket, state, slot, true))
                    },
                ),
            )
            .with_state(non_loopback_state);
        let server = tokio::spawn(async move {
            let listener = BoundedListener::new(listener, ConnectionLimits::default());
            let service = app.into_make_service_with_connect_info::<Peer>();
            axum::serve(listener, service).await.unwrap();
        });

        let assert_closed = |url: String, frame: String, expected_reason: &'static str| async move {
            let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
            ws.send(WsMessage::Text(frame.into())).await.unwrap();
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let WsMessage::Close(Some(close)) = msg else {
                panic!("expected close frame, got {msg:?}");
            };
            assert_eq!(
                close.code,
                tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Library(
                    CLOSE_CODE_REJECTED
                )
            );
            assert_eq!(close.reason.as_str(), expected_reason);
        };

        assert_closed(
            format!("ws://{addr}/non-loopback"),
            register_frame_with_id("line-out"),
            LOOPBACK_ONLY_PLAYER,
        )
        .await;
        assert_closed(
            format!("ws://{addr}/loopback"),
            register_frame_with_id("line-out"),
            PLAYER_TOKEN_INVALID,
        )
        .await;
        let bad_token_frame = serde_json::json!({
            "type": "register",
            "authToken": "wrong-token",
            "player": { "playerId": "line-out", "name": "Line Out", "capabilities": {} }
        })
        .to_string();
        assert_closed(
            format!("ws://{addr}/loopback"),
            bad_token_frame,
            PLAYER_TOKEN_INVALID,
        )
        .await;
        let unexpected_token_frame = serde_json::json!({
            "type": "register",
            "authToken": "forged-token",
            "player": { "playerId": "unmanaged-tab", "name": "Spoofed", "capabilities": {} }
        })
        .to_string();
        assert_closed(
            format!("ws://{addr}/loopback"),
            unexpected_token_frame,
            PLAYER_TOKEN_INVALID,
        )
        .await;
        assert!(events.try_recv().is_err());

        let valid_token_frame = serde_json::json!({
            "type": "register",
            "authToken": "expected-secret-token",
            "player": { "playerId": "line-out", "name": "Line Out", "capabilities": {} }
        })
        .to_string();
        let (mut ok_ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/loopback"))
            .await
            .unwrap();
        ok_ws
            .send(WsMessage::Text(valid_token_frame.into()))
            .await
            .unwrap();
        let event = recv_event(&mut events).await;
        assert!(matches!(
            event,
            PlayerEvent::Registered { registration, .. } if registration.player_id == "line-out"
        ));
        server.abort();
    }

    #[tokio::test]
    async fn serve_page_blocks_cross_site_query_navigation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (b, _events) = bridge().await;
        b.start().await.expect("start");
        let port = b.serving_port().unwrap();

        async fn status_for(port: u16, path: &str, site: Option<&str>) -> String {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let site_hdr = site
                .map(|s| format!("Sec-Fetch-Site: {s}\r\n"))
                .unwrap_or_default();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{site_hdr}Connection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp)
                .lines()
                .next()
                .unwrap_or_default()
                .to_string()
        }

        for site in ["cross-site", "same-site"] {
            let line = status_for(port, "/?id=line-out", Some(site)).await;
            assert!(line.contains("403"), "site={site} line={line}");
        }
        for (path, site) in [
            ("/?id=line-out", Some("none")),
            ("/?id=line-out", Some("same-origin")),
            ("/?id=line-out", None),
            ("/", Some("cross-site")),
        ] {
            let line = status_for(port, path, site).await;
            assert!(
                line.contains("200"),
                "path={path} site={site:?} line={line}"
            );
        }
        b.stop().await;
    }
}

//! Loopback SSRF-safe reverse proxy so external decoders (`ffmpeg`, `mpv`,
//! subprocess commands) never resolve DNS directly, follow unvalidated HTTP
//! redirects, or fetch restricted playlist/manifest sub-resources.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{
    ACCEPT_RANGES, CONNECTION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use bytes::{Bytes, BytesMut};
use futures_util::stream;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, RwLock, Semaphore};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vibecast_player_api::{normalize_manifest_bytes, xml_within_limits, ManifestKind};

use crate::http::{
    check_url, origin_key, parse_content_range, sanitize_http_headers, send_validated_request,
    with_query, FetchError, OriginKey, ValidatedHttpClient,
};
use crate::net::{constant_time_eq, is_trusted_origin, is_trusted_parsed_origin, GuardedListener};

const MAX_GRANTS: usize = 64;
/// How much of a body is held back while the start of the media is still behind ID3v2 tags.
const MAX_SNIFF_BYTES: usize = 2 * 1024 * 1024;
/// The player bridge accepts manifests of 4 MiB, and they reach this proxy with absolute URLs.
const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
/// Limits the URL of a manifest, its base URLs and each reference in it.
const MAX_URL_BYTES: usize = 8 * 1024;
/// Upper bound on the URL bytes produced while rewriting one manifest. Rewriting turns a
/// short relative reference into a full URL, so the input limit alone does not bound it.
const MAX_REWRITTEN_URL_BYTES: usize = 32 * 1024 * 1024;
/// Most `<` and `=` a DASH manifest may have. The tree that `xot` builds takes some 250 bytes
/// per element and per attribute.
const MAX_XML_MARKUP: usize = 500_000;
/// How many manifests are rewritten at once, over all proxies. Whoever casts a URL can choose
/// the manifest, and rewriting a large one can take over 100 MB.
static MANIFEST_REWRITES: Semaphore = Semaphore::const_new(2);
/// Manifests larger than this wait for one of [`LARGE_MANIFESTS`], which bounds the memory
/// that manifests take before they are rewritten. Real ones are smaller, so nobody can hold
/// them up with slow large ones.
const LARGE_MANIFEST_BYTES: usize = 1024 * 1024;
static LARGE_MANIFESTS: Semaphore = Semaphore::const_new(8);
pub const SNIFF_WINDOW_BYTES: usize = 4096;
const AES_KEY_BYTES: usize = 16;
/// Most that is read of the body of an error.
const MAX_DRAINED_BYTES: u64 = 64 * 1024;
/// Also the size of the optional footer.
const ID3V2_HEADER_BYTES: usize = 10;
const ID3V2_FOOTER_MARKER: &[u8] = b"3DI";
/// If each DASH Representation is one file, `ffmpeg` opens them all at once and keeps them
/// open until it reads the one it plays. Each costs the process two sockets, so a remote
/// manifest could otherwise use up the file descriptors. AirPlay, `mpv` and command sinks
/// have a proxy each; all speakers that the ffmpeg processor prepares audio for share one.
const MAX_PROXY_CONNS: usize = 64;
/// Longer than [`PROXY_READ_TIMEOUT`] and than a slow upstream takes for [`MAX_SNIFF_BYTES`],
/// because the client gets nothing during either.
const PROXY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the proxy waits for an upstream that sends nothing. A client that gives up on
/// a stalled body earlier hides the failure from [`ProxyGrantGuard::take_lost_segments`].
pub const PROXY_READ_TIMEOUT: Duration = Duration::from_secs(30);

const HTTP_SCHEMES: &[&str] = &["http://", "https://"];
const DISALLOWED_URI_SCHEMES: &[&str] = &[
    "file:", "tcp:", "tls:", "crypto:", "concat:", "data:", "subfile:",
];

/// What marks a manifest at the start of a body. Any other XML counts too.
const MANIFEST_PREFIXES: &[&[u8]] = &[
    b"#ext",
    b"# mpv edl",
    b"<?xml",
    b"[playlist]",
    b"[reference]",
    b"[internetshortcut]",
    b"ffconcat",
];

/// What marks a manifest anywhere in the first bytes of a body.
const EMBEDDED_MANIFEST_SIGS: &[&[u8]] = &[
    b"#extm3u",
    b"# mpv edl",
    b"ffconcat",
    b"<mpd",
    b"<asx",
    b"<playlist",
    b"<smil",
];
/// `ffmpeg` finds an SDP session description by this line, also behind binary data. It names
/// the hosts and UDP ports to open.
const SDP_SIG: &[u8] = b"c=in ip";

/// Why the proxy refuses what the upstream sent. Never names a URL, which may be signed, nor
/// contains the text of an XML error, which can quote one.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct ManifestError(Cow<'static, str>);

impl From<&'static str> for ManifestError {
    fn from(reason: &'static str) -> Self {
        Self(reason.into())
    }
}

impl From<String> for ManifestError {
    fn from(reason: String) -> Self {
        Self(reason.into())
    }
}

/// What a client that uses one audio stream does with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioStream {
    /// Plays it while it arrives, so it may be live.
    Played,
    /// Makes a complete file of it.
    Saved,
}

#[derive(Debug, Clone)]
struct StreamGrant {
    url: String,
    initial_origin: Option<OriginKey>,
    headers: HashMap<String, String>,
    segment_query: Option<String>,
    allow_loopback: bool,
    scoped_origins: Vec<(String, u16)>,
    via_trusted_manifest: bool,
    authorized_segment_origins: Arc<std::sync::RwLock<HashSet<OriginKey>>>,
    segments: Arc<Mutex<SegmentHealth>>,
    audio_stream: Arc<OnceLock<AudioStream>>,
    /// A manifest with `type="dynamic"` came. At its end it may turn into a static one.
    was_live: Arc<AtomicBool>,
    refused: Arc<OnceLock<ManifestError>>,
    answered: Arc<OnceLock<Instant>>,
    /// By name, the `EXT-X-DEFINE` lines of the last HLS master playlist: its media playlists
    /// may import these variables.
    hls_variables: Arc<Mutex<HashMap<String, String>>>,
}

/// Hash of the URL and `Range`: byte-range segments share one URL.
type SegmentTarget = u64;
/// Bounds [`RenditionHealth::missing`] for sinks, which never read it.
const MAX_MISSING_SEGMENTS: usize = 1024;

/// Tracks segments a client went without because the proxy could not deliver them.
///
/// `ffmpeg` skips failed HLS/DASH segments and still exits successfully.
#[derive(Debug, Default)]
struct SegmentHealth {
    renditions: HashMap<u64, RenditionHealth>,
    /// The rendition last requested.
    current: Option<u64>,
}

impl SegmentHealth {
    /// Whether the rendition that the client reads has a gap. `ffmpeg` probes all of them,
    /// then reads only the one it plays, so that is the one last requested. If it is so short
    /// that probing read all of it, it can also be any other with as many requests.
    fn has_gap(&self) -> bool {
        let current = self.current.and_then(|id| self.renditions.get(&id));
        let requests = current.map_or(0, |rendition| rendition.requests);
        self.renditions
            .values()
            .any(|rendition| rendition.requests >= requests && rendition.has_gap())
    }
}

#[derive(Debug, Default)]
struct RenditionHealth {
    /// How often the client asked for another segment than before.
    requests: usize,
    last: Option<SegmentTarget>,
    /// Segments requested but not delivered. A request counts from its start.
    missing: HashSet<SegmentTarget>,
    /// The last segment requested, if it may not exist. Only its delivery, or an error that
    /// does not say that it is missing, tells.
    maybe_past_end: Option<SegmentTarget>,
    /// The body of the last segment requested ended early.
    cut: bool,
    /// A segment was asked for again after others, although it had not been delivered before:
    /// the client went on without it.
    skipped: bool,
}

impl RenditionHealth {
    fn add_missing(&mut self, target: SegmentTarget) {
        if self.missing.len() < MAX_MISSING_SEGMENTS {
            self.missing.insert(target);
        }
    }

    fn has_gap(&self) -> bool {
        let may_not_exist = self.maybe_past_end.as_ref();
        self.cut
            || self.skipped
            || self
                .missing
                .iter()
                .any(|target| Some(target) != may_not_exist)
    }
}

/// Name of the parameter of a segment URL with [`Rendition::id`].
const CLOSED_RENDITION: &str = "r";
/// Same, for one that is [`Rendition::open_ended`].
const OPEN_RENDITION: &str = "t";

/// What a segment URL belongs to.
#[derive(Debug, Clone, Copy)]
struct Rendition {
    id: u64,
    /// The number of segments has to be computed from durations. Players commonly ask for
    /// one too many, so the last one may fail.
    open_ended: bool,
}

/// One segment request.
#[derive(Clone)]
struct SegmentRequest {
    health: Arc<Mutex<SegmentHealth>>,
    rendition: Rendition,
    target: SegmentTarget,
}

impl SegmentRequest {
    fn begin(&self) {
        let mut health = self.health.lock().unwrap();
        health.current = Some(self.rendition.id);
        let rendition = health.renditions.entry(self.rendition.id).or_default();
        let may_be_past_end = self.rendition.open_ended
            && (rendition.maybe_past_end == Some(self.target)
                || !rendition.missing.contains(&self.target));
        rendition.maybe_past_end = may_be_past_end.then_some(self.target);
        rendition.cut = false;
        if rendition.last != Some(self.target) {
            rendition.last = Some(self.target);
            rendition.requests += 1;
            rendition.skipped |= rendition.missing.contains(&self.target);
        }
        rendition.add_missing(self.target);
    }

    /// The upstream started to deliver the segment, or has no more of it.
    fn delivered(&self) {
        let mut health = self.health.lock().unwrap();
        let rendition = health.renditions.entry(self.rendition.id).or_default();
        rendition.missing.remove(&self.target);
        rendition
            .maybe_past_end
            .take_if(|target| *target == self.target);
    }

    /// The segment may exist, but was not delivered in full.
    fn failed(&self) {
        let mut health = self.health.lock().unwrap();
        let rendition = health.renditions.entry(self.rendition.id).or_default();
        rendition.add_missing(self.target);
        if rendition.maybe_past_end == Some(self.target) {
            rendition.maybe_past_end = None;
        }
    }

    /// The body of the segment ended early.
    fn cut(&self) {
        self.failed();
        let mut health = self.health.lock().unwrap();
        health.renditions.entry(self.rendition.id).or_default().cut = true;
    }
}

/// Counts the segment as lost if the client goes away before it gets an answer.
struct AwaitedSegment(Option<SegmentRequest>);

impl Drop for AwaitedSegment {
    fn drop(&mut self) {
        if let Some(segment) = &self.0 {
            segment.failed();
        }
    }
}

struct GrantStore {
    grants: HashMap<String, StreamGrant>,
    order: VecDeque<String>,
}

impl GrantStore {
    fn remove(&mut self, stream_id: &str) {
        self.grants.remove(stream_id);
        self.order.retain(|id| id != stream_id);
    }
}

struct ProxyState {
    port: u16,
    token: String,
    client: ValidatedHttpClient,
    store: RwLock<GrantStore>,
}

/// RAII guard unregistering a single grant on drop.
pub struct ProxyGrantGuard {
    proxy: Option<Arc<SsrfSafeProxy>>,
    stream_id: String,
    segments: Arc<Mutex<SegmentHealth>>,
    audio_stream: Arc<OnceLock<AudioStream>>,
    refused: Arc<OnceLock<ManifestError>>,
    answered: Arc<OnceLock<Instant>>,
}

impl ProxyGrantGuard {
    /// Set to the time when an upstream server first answered a GET request of
    /// this grant with a success status.
    #[must_use]
    pub fn answered(&self) -> Arc<OnceLock<Instant>> {
        Arc::clone(&self.answered)
    }

    /// Tell the proxy, before the client gets the URL, that it uses only one audio stream.
    ///
    /// Of each DASH Period, only the first audio Representation is then kept: `ffmpeg` opens
    /// all of them. A Period without declared audio stays whole. A manifest with several
    /// Periods with audio is refused, because `ffmpeg` plays only the longest and reports
    /// success. If the stream is [`AudioStream::Played`], a live one (`type="dynamic"`) is
    /// not: its Periods come and go during playback.
    pub fn single_audio_stream(&self, stream: AudioStream) {
        let _ = self.audio_stream.set(stream);
    }

    /// Why the proxy refused a manifest of this grant, if it did.
    #[must_use]
    pub fn refused(&self) -> Option<ManifestError> {
        self.refused.get().cloned()
    }

    /// Whether, since the last call, the client went without a segment that it needed,
    /// leaving a gap in what it played or wrote. That is so for the rendition that it read
    /// last, and for others that it read as much of. A segment whose number was computed from
    /// durations may be missing at the end. A request still waiting for its response counts,
    /// so ask once the client has finished.
    #[must_use]
    pub fn take_lost_segments(&self) -> bool {
        std::mem::take(&mut *self.segments.lock().unwrap()).has_gap()
    }
}

impl Drop for ProxyGrantGuard {
    fn drop(&mut self) {
        if let Some(proxy) = self.proxy.take() {
            let id = std::mem::take(&mut self.stream_id);
            proxy.unregister_stream(&id);
        }
    }
}

/// Loopback HTTP reverse proxy enforcing `SsrfSafeResolver`, per-hop redirect
/// validation, header scoping, and playlist/manifest URL rewriting.
///
/// A grant's headers go to the origin of its URL. If that is a trusted origin, they also go
/// to the first 64 origins that its own manifests, and those on trusted origins, reference.
/// Trusted origins count only for a grant without `allow_loopback`.
pub struct SsrfSafeProxy {
    state: Arc<ProxyState>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for SsrfSafeProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsrfSafeProxy")
            .field("port", &self.state.port)
            .finish()
    }
}

impl Drop for SsrfSafeProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
}

impl SsrfSafeProxy {
    /// Bind and spawn the loopback proxy on `127.0.0.1:0`.
    pub async fn start() -> std::io::Result<Arc<Self>> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let token = Uuid::new_v4().simple().to_string();
        let client =
            ValidatedHttpClient::new(Some(PROXY_READ_TIMEOUT)).map_err(std::io::Error::other)?;

        let state = Arc::new(ProxyState {
            port,
            token,
            client,
            store: RwLock::new(GrantStore {
                grants: HashMap::new(),
                order: VecDeque::new(),
            }),
        });

        let app = Router::new()
            .route("/p/{token}/{stream_id}/{file}", any(handle_proxy))
            .with_state(Arc::clone(&state));

        let guarded = GuardedListener::new(
            listener,
            MAX_PROXY_CONNS,
            PROXY_IDLE_TIMEOUT,
            // This also ends a request that waits for its response.
            PROXY_IDLE_TIMEOUT,
            None,
            Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let server = axum::serve(guarded, app).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            if let Err(err) = server.await {
                tracing::debug!(%err, "SsrfSafeProxy HTTP server exited");
            }
        });

        Ok(Arc::new(Self {
            state,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            task: Mutex::new(Some(task)),
        }))
    }

    /// TCP port on `127.0.0.1`.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.state.port
    }

    /// Register a playback grant for `url`, returning its RAII guard and proxy URL.
    ///
    /// Every segment, initialization and child-playlist URL that the stream's manifests name
    /// gets the parameters of `segment_query` that it lacks, on any origin. Key URLs do not.
    ///
    /// When `allow_loopback` is `false`, `trusted_origins` apply only if `url` itself
    /// matches one of them; any other stream gets no loopback access. Otherwise they are
    /// ignored.
    ///
    /// The proxy URL does not name `url`, because other users of this machine can read the
    /// arguments of a player. There are at most 64 grants: one more revokes the oldest.
    pub async fn register_guarded(
        self: &Arc<Self>,
        url: &str,
        headers: &HashMap<String, String>,
        segment_query: Option<String>,
        allow_loopback: bool,
        trusted_origins: &[(String, u16)],
    ) -> (ProxyGrantGuard, String) {
        let stream_id = Uuid::new_v4().simple().to_string();
        let initial_origin = url::Url::parse(url.trim()).ok().map(|u| origin_key(&u));
        let clean_headers: HashMap<String, String> =
            sanitize_http_headers(headers).into_iter().collect();
        let is_trusted = !allow_loopback && is_trusted_origin(url, trusted_origins);
        let scoped_origins = if is_trusted {
            trusted_origins.to_vec()
        } else {
            Vec::new()
        };
        let segments = Arc::new(Mutex::new(SegmentHealth::default()));
        let audio_stream = Arc::default();
        let refused = Arc::default();
        let answered = Arc::default();
        let grant = StreamGrant {
            url: url.trim().to_string(),
            initial_origin,
            headers: clean_headers,
            segment_query: segment_query.filter(|s| !s.trim().is_empty()),
            allow_loopback,
            scoped_origins,
            via_trusted_manifest: is_trusted,
            authorized_segment_origins: Arc::new(std::sync::RwLock::new(HashSet::new())),
            segments: Arc::clone(&segments),
            audio_stream: Arc::clone(&audio_stream),
            was_live: Arc::default(),
            refused: Arc::clone(&refused),
            hls_variables: Arc::default(),
            answered: Arc::clone(&answered),
        };

        {
            let mut st = self.state.store.write().await;
            while st.order.len() >= MAX_GRANTS {
                if let Some(evict) = st.order.pop_front() {
                    st.grants.remove(&evict);
                }
            }
            st.order.push_back(stream_id.clone());
            st.grants.insert(stream_id.clone(), grant);
        }

        let proxy_url = format_proxy_url(self.state.port, &self.state.token, &stream_id, url, "");
        (
            ProxyGrantGuard {
                proxy: Some(Arc::clone(self)),
                stream_id,
                segments,
                audio_stream,
                refused,
                answered,
            },
            proxy_url,
        )
    }

    /// Remove a stream grant without blocking: if the store is locked, a spawned task does it.
    fn unregister_stream(&self, stream_id: &str) {
        if stream_id.is_empty() {
            return;
        }
        if let Ok(mut st) = self.state.store.try_write() {
            st.remove(stream_id);
        } else {
            let st_ref = Arc::clone(&self.state);
            let id = stream_id.to_string();
            tokio::spawn(async move {
                st_ref.store.write().await.remove(&id);
            });
        }
    }

    /// Shut down the proxy HTTP server. Connections still open after 2 seconds are cut.
    pub async fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let task = self.task.lock().unwrap().take();
        if let Some(mut t) = task {
            if tokio::time::timeout(Duration::from_secs(2), &mut t)
                .await
                .is_err()
            {
                t.abort();
            }
        }
    }
}

/// The path ends in the target's file extension because `ffmpeg` refuses HLS playlists
/// and segments whose URL lacks a known one. The whole URL ends in `end` instead, because
/// `mpv` reads any text as a playlist if its URL ends in `.m3u8`, even where the proxy
/// sees none. `query` ends in a comma, or is empty for the URL of the grant itself.
fn format_proxy_url(port: u16, token: &str, stream_id: &str, target: &str, query: &str) -> String {
    let extension = url::Url::parse(target.trim())
        .ok()
        .and_then(|u| {
            u.path()
                .rsplit('/')
                .next()?
                .rsplit_once('.')
                .map(|(_, ext)| ext.to_string())
        })
        .filter(|ext| {
            (1..=8).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .map(|ext| format!(".{ext}"))
        .unwrap_or_default();
    format!("http://127.0.0.1:{port}/p/{token}/{stream_id}/media{extension}?{query}end")
}

/// The query of a proxy URL for `target`, for [`parse_query`]. Commas separate the parameters,
/// because `ffmpeg` 7.1 and older lose a DASH `BaseURL` that has a `&`, even an escaped one.
fn target_query(
    rendition: Option<Rendition>,
    representation_id: Option<&str>,
    target: &str,
) -> String {
    let encoded = encode_preserving_dash_vars(target, representation_id);
    let rendition = rendition.map(|r| {
        let name = if r.open_ended {
            OPEN_RENDITION
        } else {
            CLOSED_RENDITION
        };
        format!("{name}={},", r.id)
    });
    format!("{}u={encoded},", rendition.unwrap_or_default())
}

/// The decoded parameters of a proxy URL. A comma in a value is escaped.
fn parse_query(query: &str) -> HashMap<String, String> {
    query
        .split(',')
        .flat_map(|parameter| url::form_urlencoded::parse(parameter.as_bytes()).into_owned())
        .collect()
}

/// Percent-encode a target URL for query parameter `u`. DASH template tokens (see
/// [`is_dash_template_token`]) stay unescaped, so that `ffmpeg` can fill them in before it
/// sends the request. `$RepresentationID$` is filled in here, because `ffmpeg` would not
/// encode the ID; without an ID, it is escaped like any other text.
fn encode_preserving_dash_vars(raw: &str, representation_id: Option<&str>) -> String {
    let mut out = String::with_capacity(raw.len() + 24);
    let mut rest = raw;
    while let Some(start) = rest.find('$') {
        let prefix = &rest[..start];
        out.extend(url::form_urlencoded::byte_serialize(prefix.as_bytes()));
        let after_start = &rest[start + 1..];
        if let Some(end_rel) = after_start.find('$') {
            let inner = &after_start[..end_rel];
            if let Some(id) = representation_id.filter(|_| inner == REPRESENTATION_ID) {
                out.extend(url::form_urlencoded::byte_serialize(id.as_bytes()));
                rest = &after_start[end_rel + 1..];
                continue;
            }
            if is_dash_template_token(inner) {
                out.push('$');
                out.push_str(inner);
                out.push('$');
                rest = &after_start[end_rel + 1..];
                continue;
            }
        }
        out.push_str("%24");
        rest = after_start;
    }
    out.extend(url::form_urlencoded::byte_serialize(rest.as_bytes()));
    out
}

const REPRESENTATION_ID: &str = "RepresentationID";

/// `ffmpeg` prints URLs in its errors, so nothing else may stay unescaped: a quote would
/// end the redaction of the URL early. `ffmpeg` cannot fill in a width of several digits.
fn is_dash_template_token(inner: &str) -> bool {
    let (name, format) = inner.split_once('%').unwrap_or((inner, "01d"));
    let known = matches!(name, "Number" | "Time" | "Bandwidth" | "SubNumber");
    inner.is_empty() || (known && matches!(format.as_bytes(), [b'0', b'0'..=b'9', b'd']))
}

async fn handle_proxy(
    method: Method,
    Path((token, stream_id, _file)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    req_headers: HeaderMap,
    State(state): State<Arc<ProxyState>>,
) -> Response {
    if !constant_time_eq(token.as_bytes(), state.token.as_bytes()) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    let grant = {
        let st = state.store.read().await;
        st.grants.get(&stream_id).cloned()
    };
    let Some(grant) = grant else {
        return (StatusCode::FORBIDDEN, "unknown proxy stream grant").into_response();
    };
    let query = parse_query(query.as_deref().unwrap_or_default());
    let target = query.get("u").unwrap_or(&grant.url);
    if let Err(err) = check_url(target, grant.allow_loopback, &grant.scoped_origins) {
        return (StatusCode::FORBIDDEN, err).into_response();
    }

    let segment = [(CLOSED_RENDITION, false), (OPEN_RENDITION, true)]
        .into_iter()
        .find_map(|(name, open_ended)| {
            let id = query.get(name)?.parse().ok()?;
            Some(Rendition { id, open_ended })
        })
        .map(|rendition| SegmentRequest {
            health: Arc::clone(&grant.segments),
            rendition,
            target: {
                let mut hasher = DefaultHasher::new();
                (target, req_headers.get(RANGE)).hash(&mut hasher);
                hasher.finish()
            },
        });
    if let Some(segment) = &segment {
        segment.begin();
    }
    let mut awaited = AwaitedSegment(segment.clone());
    let response = forward(
        &state,
        &stream_id,
        &grant,
        target,
        req_headers.get(RANGE).and_then(|v| v.to_str().ok()),
        method == Method::HEAD,
        segment.clone(),
    )
    .await;
    awaited.0 = None;
    if let Some(segment) = segment.clone() {
        // Nothing is left to read after an open range that starts at the end.
        let open_range = |range: &HeaderValue| {
            range
                .to_str()
                .ok()
                .is_some_and(|s| parse_open_range_start(s).is_some())
        };
        match response.as_ref().map(Response::status) {
            Ok(status) if status.is_success() => segment.delivered(),
            Ok(StatusCode::RANGE_NOT_SATISFIABLE)
                if req_headers.get(RANGE).is_some_and(open_range) =>
            {
                segment.delivered();
            }
            // These do not say that the segment does not exist.
            Ok(
                StatusCode::REQUEST_TIMEOUT
                | StatusCode::TOO_MANY_REQUESTS
                | StatusCode::RANGE_NOT_SATISFIABLE,
            )
            | Err(ForwardError::Upstream(_)) => segment.failed(),
            // Some servers answer with an HTML page where there is no segment.
            Err(ForwardError::Refused(_)) => {}
            Ok(status) if status.is_server_error() => segment.failed(),
            Ok(_) => {}
        }
    }
    response.unwrap_or_else(|failure| {
        let (status, reason) = match failure {
            ForwardError::Refused(reason) => {
                // Soft-404 HTML pages on past-the-end segments must not suppress MP3 fallback.
                if segment.is_none() {
                    let _ = grant.refused.set(reason.clone());
                }
                (StatusCode::FORBIDDEN, reason.to_string())
            }
            ForwardError::Upstream(reason) => (StatusCode::BAD_GATEWAY, reason),
        };
        tracing::debug!(%status, reason, "media proxy did not pass on a response");
        (status, reason).into_response()
    })
}

/// Why the proxy does not pass on what the upstream sent.
enum ForwardError {
    /// Another try would not help.
    Refused(ManifestError),
    Upstream(String),
}

impl<T: Into<ManifestError>> From<T> for ForwardError {
    fn from(reason: T) -> Self {
        Self::Refused(reason.into())
    }
}

impl From<reqwest::Error> for ForwardError {
    fn from(err: reqwest::Error) -> Self {
        Self::Upstream(format!("reading the upstream: {}", err.without_url()))
    }
}

impl From<DisallowedAfterId3> for ManifestError {
    fn from(_: DisallowedAfterId3) -> Self {
        DISALLOWED_AFTER_ID3.into()
    }
}

/// Fetch `target` for `grant`: rewrite it if it is a manifest, stream it if it is not.
async fn forward(
    state: &Arc<ProxyState>,
    stream_id: &str,
    grant: &StreamGrant,
    target: &str,
    range_hdr: Option<&str>,
    head_only: bool,
    segment: Option<SegmentRequest>,
) -> Result<Response, ForwardError> {
    let origin = url::Url::parse(target.trim())
        .ok()
        .map(|url| origin_key(&url));
    let gets_headers = origin == grant.initial_origin
        || origin.is_some_and(|origin| {
            let authorized = grant.authorized_segment_origins.read().unwrap();
            authorized.contains(&origin)
        });
    let no_headers = HashMap::new();
    let send_headers = if gets_headers {
        &grant.headers
    } else {
        &no_headers
    };
    // Otherwise a remote server could redirect to a service on this host.
    let trusted_origins = if is_trusted_origin(target, &grant.scoped_origins) {
        grant.scoped_origins.as_slice()
    } else {
        &[]
    };
    let fetch = |range| {
        send_validated_request(
            &state.client,
            target,
            send_headers,
            grant.allow_loopback,
            trusted_origins,
            None,
            range,
            head_only,
        )
    };
    // Some servers cut the reply to an open range, or do not say how long the whole is.
    // Segments always need the whole body; non-segment replies are sniffed first so ordinary
    // binary streams avoid an extra round trip and range-less throttling.
    let open_from = range_hdr.map_or(Some(0), parse_open_range_start);
    let asked_for_all = open_from == Some(0);
    let mut refetched = false;
    let mut fetched = fetch(range_hdr).await;
    if segment.is_some() {
        if let Ok(part) = &fetched {
            refetched = asked_for_all
                && range_hdr.is_some()
                && !head_only
                // A segment has to be whole, however long the part is.
                && is_short_part(&part.response, u64::MAX);
            if refetched {
                fetched = fetch(None).await;
            }
        }
    }
    let map_fetch_err = |err| match err {
        FetchError::Refused(reason) => {
            // The refused address was never asked, so this does not say that the segment does
            // not exist.
            if let Some(segment) = &segment {
                segment.failed();
            }
            ForwardError::from(reason)
        }
        err => ForwardError::Upstream(err.to_string()),
    };
    let mut validated = fetched.map_err(map_fetch_err)?;

    let (
        status,
        content_type,
        content_range,
        content_length,
        accept_ranges,
        final_url,
        trusted_manifest_source,
        mut upstream,
        mut sniff_buf,
        mut hit_eof,
        id3_tail_checked,
        id3,
        is_manifest,
    ) = loop {
        let status = validated.response.status();
        let content_type = validated
            .response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let content_range = validated.response.headers().get(CONTENT_RANGE).cloned();
        let content_length = validated.response.headers().get(CONTENT_LENGTH).cloned();
        let accept_ranges = validated.response.headers().get(ACCEPT_RANGES).cloned();
        let accept_ranges =
            accept_ranges.or_else(|| refetched.then(|| HeaderValue::from_static("bytes")));

        if !status.is_success() {
            let mut rest = validated.response;
            if rest
                .content_length()
                .is_some_and(|len| len <= MAX_DRAINED_BYTES)
            {
                // The connection can only be used again once the body has been read.
                tokio::spawn(tokio::time::timeout(Duration::from_secs(5), async move {
                    while let Ok(Some(_)) = rest.chunk().await {}
                }));
            }
            // The body is not passed on, because it could be a manifest: `ffmpeg` reads it
            // unless the status is one that it knows as an error.
            let status = if status.is_client_error() || status.is_server_error() {
                status
            } else {
                StatusCode::BAD_GATEWAY
            };
            let mut resp = status.into_response();
            if let Some(range) = content_range {
                resp.headers_mut().insert(CONTENT_RANGE, range);
            }
            return Ok(resp);
        }
        let hint_manifest = manifest_header_or_ext(&content_type, &validated.final_url);
        let generic_text = is_generic_text_type(&content_type);
        if head_only {
            // `Body::empty` would state a length of 0.
            let mut resp = Response::new(Body::from_stream(stream::empty::<
                Result<Bytes, Infallible>,
            >()));
            *resp.status_mut() = status;
            copy_safe_headers(
                &mut resp,
                &content_type,
                // Rewriting a manifest changes its length.
                content_length.filter(|_| !hint_manifest && !generic_text),
                content_range,
                accept_ranges,
            );
            return Ok(resp);
        }
        let cut = match open_from {
            Some(0) => is_short_part(&validated.response, u64::MAX),
            Some(first) => stops_early(&validated.response, first),
            None => false,
        };
        if segment.is_some() && cut {
            return Err(ForwardError::Upstream(
                "only a part of the segment came".into(),
            ));
        }

        let can_refetch = !refetched
            && asked_for_all
            && range_hdr.is_some()
            && segment.is_none()
            && is_short_part(&validated.response, MAX_MANIFEST_BYTES as u64);
        if can_refetch && hint_manifest {
            refetched = true;
            validated = fetch(None).await.map_err(map_fetch_err)?;
            continue;
        }

        grant.answered.get_or_init(Instant::now);

        let final_url = validated.final_url.clone();
        let trusted_manifest_source = grant.via_trusted_manifest
            && (Some(origin_key(&final_url)) == grant.initial_origin
                || is_trusted_parsed_origin(&final_url, &grant.scoped_origins));
        let declared_len = if status == StatusCode::PARTIAL_CONTENT {
            self::content_range(&validated.response).and_then(|(_, _, total)| total)
        } else {
            validated.response.content_length()
        };
        let mut upstream = validated.response;

        // Buffer the start of the body: the first `SNIFF_WINDOW_BYTES` after any padding or
        // ID3v2 tag, unless the body ends or shows itself to be a manifest before that.
        let mut sniff_buf = BytesMut::new();
        let mut hit_eof = false;
        let mut id3_tail_checked = false;
        // Only a client that asked for part of a file expects a tag to be cut off. Segments with
        // a byte range are files of their own.
        let may_end_in_tag = segment.is_none() && range_hdr.is_some() && open_from.is_none();
        let mut id3 = Id3Tags {
            // A client that has all of the declared length does not see an error after it.
            body_len: declared_len
                .filter(|_| !may_end_in_tag)
                .and_then(|len| len.try_into().ok()),
            ..Default::default()
        };

        while !hit_eof {
            let Some(chunk) = upstream.chunk().await? else {
                hit_eof = true;
                break;
            };
            sniff_buf.extend_from_slice(&chunk);
            if hint_manifest || starts_like_manifest(&sniff_buf) {
                break;
            }
            id3.skip(&sniff_buf, 0).map_err(ManifestError::from)?;
            if sniff_buf.len() > MAX_SNIFF_BYTES {
                break;
            }
            if id3.found {
                if let Some(tail) = id3.tail(&sniff_buf, 0) {
                    if is_disallowed_post_id3(tail) {
                        return Err(DISALLOWED_AFTER_ID3.into());
                    }
                    if !should_continue_sniffing(tail) {
                        id3_tail_checked = true;
                        break;
                    }
                }
                continue;
            }
            if leading_padding(&sniff_buf) >= SNIFF_WINDOW_BYTES {
                return Err("excessive leading whitespace before media header".into());
            }
            if !should_continue_sniffing(&sniff_buf) {
                break;
            }
        }

        let is_manifest = hint_manifest
            || starts_like_manifest(&sniff_buf)
            || is_headerless_m3u(target, &sniff_buf)
            || (generic_text
                // An AES key may consist of printable bytes.
                && sniff_buf.len() != AES_KEY_BYTES
                && looks_text_like(sniff_window(&sniff_buf)));

        if can_refetch && (is_manifest || hit_eof || (id3.found && !id3_tail_checked)) {
            refetched = true;
            validated = fetch(None).await.map_err(map_fetch_err)?;
            continue;
        }

        break (
            status,
            content_type,
            content_range,
            content_length,
            accept_ranges,
            final_url,
            trusted_manifest_source,
            upstream,
            sniff_buf,
            hit_eof,
            id3_tail_checked,
            id3,
            is_manifest,
        );
    };

    // The rest would come with the client's next range request, where the start of a manifest
    // is no longer recognised.
    let whole = format!(
        "bytes 0-{}/{1}",
        sniff_buf.len().wrapping_sub(1),
        sniff_buf.len()
    );
    let may_be_part = status == StatusCode::PARTIAL_CONTENT || content_range.is_some();
    let says_whole = content_range.as_ref().is_some_and(|range| range == &whole);
    if asked_for_all && may_be_part && !says_whole && (hit_eof || content_range.is_none()) {
        return Err(ForwardError::Upstream(
            "upstream range is not the whole body".into(),
        ));
    }
    let may_end_in_tag = segment.is_none() && range_hdr.is_some() && open_from.is_none();

    if hit_eof && !may_end_in_tag && id3.ends_beyond(&sniff_buf, 0) {
        return Err(DISALLOWED_AFTER_ID3.into());
    }

    if !id3.found && !is_manifest && is_disguised_manifest(&sniff_buf) {
        return Err("disguised manifest payload is forbidden".into());
    }
    if asked_for_all && !id3.found && !is_manifest && is_long_text(&sniff_buf) {
        return Err("text that is no known manifest is forbidden".into());
    }

    if is_manifest {
        let mut large = None;
        while !hit_eof {
            if sniff_buf.len() > LARGE_MANIFEST_BYTES && large.is_none() {
                large = LARGE_MANIFESTS.acquire().await.ok();
            }
            match upstream.chunk().await? {
                Some(chunk) if sniff_buf.len() + chunk.len() > MAX_MANIFEST_BYTES => {
                    return Err("manifest exceeds the size limit".into());
                }
                Some(chunk) => sniff_buf.extend_from_slice(&chunk),
                None => hit_eof = true,
            }
        }
        if strip_bom_and_ws(&sniff_buf).is_empty() {
            return Err(ForwardError::Upstream("the manifest is empty".into()));
        }
        let (state, grant) = (Arc::clone(state), grant.clone());
        let stream_id = stream_id.to_string();
        let mut hasher = DefaultHasher::new();
        target.hash(&mut hasher);
        let manifest_id = hasher.finish();
        let permit = MANIFEST_REWRITES.acquire().await;
        // Off the async workers: a large manifest takes long.
        let rewrite = tokio::task::spawn_blocking(move || {
            let _permits = (permit, large);
            // The title of a station may be in another encoding. The client gets this text,
            // not the original bytes.
            let text = String::from_utf8_lossy(strip_bom_and_ws(&sniff_buf));
            if text.len() > MAX_MANIFEST_BYTES {
                return Err("manifest exceeds the size limit".into());
            }
            let ctx = RewriteContext {
                state: &state,
                stream_id: &stream_id,
                grant: &grant,
                trusted_manifest_source,
                manifest_id,
                rendition: Cell::new(None),
                representation_id: RefCell::new(None),
                url_bytes: Cell::new(0),
            };
            rewrite_manifest(&text, &content_type, &final_url, &ctx)
        });
        let (rewritten, content_type) = rewrite.await.map_err(|error| {
            tracing::error!(%error, "rewriting a manifest failed");
            ForwardError::Upstream("rewriting the manifest failed".into())
        })??;
        let bytes = Bytes::from(rewritten);
        let len_hdr = HeaderValue::from_str(&bytes.len().to_string()).ok();
        let mut resp = Response::new(Body::from(bytes));
        *resp.status_mut() = StatusCode::OK;
        copy_safe_headers(&mut resp, content_type, len_hdr, None, None);
        return Ok(resp);
    }

    // Stream buffered prefix + remaining opaque binary audio chunks without RAM buffering.
    // Tags that reach past the sniff limit are skipped in flight, and what follows them is
    // checked before it is passed on.
    let stream_state = BinaryStreamState {
        held: sniff_buf,
        up: (!hit_eof).then_some(upstream),
        pos: 0,
        id3: (id3.found && !hit_eof && !id3_tail_checked).then_some(id3),
        may_end_in_tag,
        segment,
    };
    let body_stream = stream::unfold(stream_state, |mut st| async move {
        loop {
            match st.next_checked() {
                Ok(Some(bytes)) => return Some((Ok::<Bytes, std::io::Error>(bytes), st)),
                Ok(None) => {}
                Err(DisallowedAfterId3) => {
                    st.stop();
                    return Some((Err(std::io::Error::other(DISALLOWED_AFTER_ID3)), st));
                }
            }
            match st.up.as_mut()?.chunk().await {
                Ok(Some(chunk)) if st.id3.is_none() => return Some((Ok(chunk), st)),
                Ok(Some(chunk)) => st.held.extend_from_slice(&chunk),
                Ok(None) => {
                    st.up = None;
                    if let Some(id3) = st.id3.take() {
                        if !st.may_end_in_tag && id3.ends_beyond(&st.held, st.pos) {
                            st.stop();
                            return Some((Err(std::io::Error::other(DISALLOWED_AFTER_ID3)), st));
                        }
                    }
                }
                Err(err) => {
                    st.stop();
                    let err = err.without_url();
                    let err = std::io::Error::other(format!("upstream stream error: {err}"));
                    return Some((Err(err), st));
                }
            }
        }
    });

    let mut resp = Response::new(Body::from_stream(body_stream));
    *resp.status_mut() = status;
    copy_safe_headers(
        &mut resp,
        &content_type,
        content_length,
        content_range,
        accept_ranges,
    );
    Ok(resp)
}

struct BinaryStreamState {
    /// Received but not passed on yet.
    held: BytesMut,
    up: Option<reqwest::Response>,
    /// Position of `held` in the body.
    pos: usize,
    /// Set until what follows the tags has been checked.
    id3: Option<Id3Tags>,
    /// The body may end before its tags do.
    may_end_in_tag: bool,
    segment: Option<SegmentRequest>,
}

impl BinaryStreamState {
    /// Takes the bytes that may be passed on; `None` if more are needed first.
    fn next_checked(&mut self) -> Result<Option<Bytes>, DisallowedAfterId3> {
        let mut len = self.held.len();
        if let Some(id3) = &mut self.id3 {
            id3.skip(&self.held, self.pos)?;
            if id3.end > self.pos {
                len = len.min(id3.end - self.pos);
            } else {
                let Some(tail) = id3.tail(&self.held, self.pos) else {
                    return Ok(None);
                };
                if is_disallowed_post_id3(tail) {
                    return Err(DisallowedAfterId3);
                }
                if should_continue_sniffing(tail) {
                    return Ok(None);
                }
                self.id3 = None;
            }
        }
        self.pos += len;
        Ok((len > 0).then(|| self.held.split_to(len).freeze()))
    }

    /// End the body early.
    fn stop(&mut self) {
        if let Some(segment) = &self.segment {
            segment.cut();
        }
        self.held.clear();
        self.up = None;
        self.id3 = None;
    }
}

const DISALLOWED_AFTER_ID3: &str = "disallowed manifest after ID3v2 header";

struct DisallowedAfterId3;

/// Skips the ID3v2 tags a body starts with, as `ffmpeg` does before it reads the format.
#[derive(Default)]
struct Id3Tags {
    /// Where the body ends, if that is known and the tags have to end before it.
    body_len: Option<usize>,
    found: bool,
    /// Position in the body behind the tags seen so far, without a footer that is due.
    end: usize,
    /// The last tag declares a footer.
    footer_due: bool,
}

impl Id3Tags {
    /// Skips the tags in `buf`, which starts at `pos` in the body.
    ///
    /// Fails if a tag declares a footer that is not there, or is longer than the body. What
    /// `ffmpeg` then skips depends on the tag, so it could start to read elsewhere than this
    /// does.
    fn skip(&mut self, buf: &[u8], pos: usize) -> Result<(), DisallowedAfterId3> {
        while let Some(rest) = buf.get(self.end - pos..) {
            if self.footer_due {
                if rest.len() < ID3V2_FOOTER_MARKER.len() {
                    break;
                }
                if !rest.starts_with(ID3V2_FOOTER_MARKER) {
                    return Err(DisallowedAfterId3);
                }
                self.end = self.end.saturating_add(ID3V2_HEADER_BYTES);
                self.footer_due = false;
            } else if let Some(size) = id3v2_tag_size(rest) {
                self.found = true;
                self.end = self.end.saturating_add(ID3V2_HEADER_BYTES + size);
                self.footer_due = rest[5] & 0x10 != 0;
            } else {
                break;
            }
        }
        let footer = if self.footer_due {
            ID3V2_HEADER_BYTES
        } else {
            0
        };
        if self
            .body_len
            .is_some_and(|len| self.end.saturating_add(footer) > len)
        {
            return Err(DisallowedAfterId3);
        }
        Ok(())
    }

    /// Whether the tags claim to be longer than the body that ends with `buf`. `ffmpeg`
    /// may then read the content of a tag as media.
    fn ends_beyond(&self, buf: &[u8], pos: usize) -> bool {
        self.found && self.tail(buf, pos).is_none()
    }

    /// The part of `buf` behind the tags, once it is reached.
    fn tail<'a>(&self, buf: &'a [u8], pos: usize) -> Option<&'a [u8]> {
        if self.footer_due {
            return None;
        }
        buf.get(self.end - pos..)
    }
}

/// Parse the starting offset of an open-ended `Range: bytes=<start>-` header
/// (case-insensitive unit, strict ASCII digits, trimmed whitespace).
fn parse_open_range_start(range: &str) -> Option<u64> {
    let trimmed = range.trim();
    let prefix = trimmed.get(..6)?;
    if !prefix.eq_ignore_ascii_case("bytes=") {
        return None;
    }
    let start = trimmed[6..].trim().strip_suffix('-')?.trim();
    if start.is_empty() || !start.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    start.parse().ok()
}

/// First and last position and total length in the `Content-Range` of a reply. The total is
/// `None` if the server does not know it.
fn content_range(response: &reqwest::Response) -> Option<(u64, u64, Option<u64>)> {
    parse_content_range(response.headers().get(CONTENT_RANGE)?.to_str().ok()?)
}

/// Whether the reply to a request for the whole resource is, or may be, only a part of it,
/// and at most `max_len` bytes long. A short part could be a cut manifest, or end before the
/// start of the media has been checked.
fn is_short_part(response: &reqwest::Response, max_len: u64) -> bool {
    if response.headers().get(CONTENT_RANGE).is_none() {
        return response.status() == StatusCode::PARTIAL_CONTENT;
    }
    response.status().is_success()
        && content_range(response).is_none_or(|(first, last, total)| {
            let len = last.saturating_add(1);
            first != 0 || (len <= max_len && total != Some(len))
        })
}

/// Whether the reply to a request for everything from position `first` on starts elsewhere or
/// ends before the end (including when total length is unknown `*`).
fn stops_early(response: &reqwest::Response, first: u64) -> bool {
    response.status() == StatusCode::PARTIAL_CONTENT
        && content_range(response).is_none_or(|(start, last, total)| {
            start != first || total.is_none_or(|total| last.saturating_add(1) < total)
        })
}

/// Size of the ID3v2 tag `bytes` starts with, without its header and footer.
fn id3v2_tag_size(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < ID3V2_HEADER_BYTES || &bytes[..3] != b"ID3" {
        return None;
    }
    if bytes[3] == 0xFF || bytes[4] == 0xFF {
        return None;
    }
    if (bytes[6] | bytes[7] | bytes[8] | bytes[9]) & 0x80 != 0 {
        return None;
    }
    Some(
        ((bytes[6] as usize) << 21)
            | ((bytes[7] as usize) << 14)
            | ((bytes[8] as usize) << 7)
            | (bytes[9] as usize),
    )
}

fn prefix_matches_ci(body: &[u8], pat: &[u8]) -> bool {
    body.len() >= pat.len() && body[..pat.len()].eq_ignore_ascii_case(pat)
}

fn could_prefix_match_ci(body: &[u8], pat: &[u8]) -> bool {
    let n = body.len().min(pat.len());
    body[..n].eq_ignore_ascii_case(&pat[..n])
}

fn contains_embedded_manifest_sig(bytes: &[u8]) -> bool {
    let window = sniff_window(bytes);
    let contains = |sig: &[u8]| {
        window
            .windows(sig.len())
            .any(|w| w.eq_ignore_ascii_case(sig))
    };
    // Compressed or encrypted media contains any four bytes now and then.
    contains(SDP_SIG)
        || (looks_text_like(window) && EMBEDDED_MANIFEST_SIGS.iter().any(|sig| contains(sig)))
}

fn is_c_hspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | 0x0B | 0x0C)
}

fn is_c_space(b: u8) -> bool {
    is_c_hspace(b) || matches!(b, b'\r' | b'\n')
}

fn trim_start_c_hspace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if is_c_hspace(b) {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn trim_end_ascii_control(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_last() {
        if b.is_ascii_control() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn looks_text_like(bytes: &[u8]) -> bool {
    !bytes
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !is_c_space(b)))
}

fn has_cue_file_directive_bytes(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == b'\n' || b == b'\r').any(|line| {
        let trimmed = trim_start_c_hspace(line);
        if !prefix_matches_ci(trimmed, b"file") {
            return false;
        }
        let rest = &trimmed[4..];
        if !rest.first().copied().is_some_and(is_c_hspace) {
            return false;
        }
        let arg = trim_start_c_hspace(rest);
        if matches!(arg.first(), Some(b'"' | b'\'')) {
            return true;
        }
        if HTTP_SCHEMES
            .iter()
            .chain(DISALLOWED_URI_SCHEMES.iter())
            .any(|scheme| prefix_matches_ci(arg, scheme.as_bytes()))
        {
            return true;
        }
        let mut words = arg.split(|&b| is_c_space(b)).filter(|w| !w.is_empty());
        if words.next().is_some() {
            if let Some(last) = words.next_back() {
                let norm = trim_end_ascii_control(last);
                return [
                    b"wave".as_slice(),
                    b"mp3".as_slice(),
                    b"aiff".as_slice(),
                    b"binary".as_slice(),
                    b"motorola".as_slice(),
                ]
                .iter()
                .any(|fmt| norm.eq_ignore_ascii_case(fmt));
            }
        }
        false
    })
}

const CUE_KEYWORDS: &[&[u8]] = &[
    b"rem",
    b"file",
    b"title",
    b"performer",
    b"catalog",
    b"cdtextfile",
    b"songwriter",
    b"track",
    b"flags",
    b"index",
    b"isrc",
    b"pregap",
    b"postgap",
    b"message",
];

fn starts_like_cue_header(bytes: &[u8]) -> bool {
    let body = strip_bom_and_ws(bytes);
    let head = &body[..body.len().min(64)];
    let Some(tok_end) = head
        .iter()
        .position(|&b| is_c_space(b) || b.is_ascii_control())
    else {
        return false;
    };
    let tok = &head[..tok_end];
    CUE_KEYWORDS.iter().any(|kw| tok.eq_ignore_ascii_case(kw))
}

fn looks_like_cue_sheet(bytes: &[u8]) -> bool {
    // A player reads a cue sheet from its first line on. Media files may embed one.
    starts_like_cue_header(bytes) && has_cue_file_directive_bytes(sniff_window(bytes))
}

/// `mpv` takes any text for an M3U playlist if the URL it opened ends like one. That is the
/// requested URL, not the one after redirects.
fn is_headerless_m3u(requested_url: &str, bytes: &[u8]) -> bool {
    let url = requested_url.trim().to_ascii_lowercase();
    (url.ends_with(".m3u") || url.ends_with(".m3u8")) && looks_text_like(sniff_window(bytes))
}

/// The sniff window of a UTF-16 body: `0xFF` stands for anything above U+00FF, a space for
/// each further byte order mark. `None` without a leading byte order mark, because nothing
/// reads such a body as text.
fn utf16_window(bytes: &[u8]) -> Option<Vec<u8>> {
    let unit = match bytes.get(..2)? {
        [0xFF, 0xFE] => u16::from_le_bytes,
        [0xFE, 0xFF] => u16::from_be_bytes,
        _ => return None,
    };
    let units = bytes[2..].chunks_exact(2).take(SNIFF_WINDOW_BYTES);
    Some(
        units
            .map(|pair| match unit([pair[0], pair[1]]) {
                0xFEFF => b' ',
                unit => u8::try_from(unit).unwrap_or(0xFF),
            })
            .collect(),
    )
}

fn is_disguised_manifest(bytes: &[u8]) -> bool {
    // `mpv` reads playlists in UTF-16 too.
    utf16_window(bytes).is_some_and(|text| starts_like_manifest(&text) || is_disguised_text(&text))
        || is_disguised_text(bytes)
}

fn is_disguised_text(bytes: &[u8]) -> bool {
    contains_embedded_manifest_sig(bytes)
        || looks_like_cue_sheet(bytes)
        || (bytes.len() >= SNIFF_WINDOW_BYTES
            && (leading_padding(bytes) >= SNIFF_WINDOW_BYTES
                || starts_like_cue_header(bytes)
                || could_be_manifest_prefix(bytes)))
}

/// Whether a body starts with a full window of text. No media does, but `ffmpeg` could find
/// the lines of an SDP session description far behind it. HLS subtitles are the exception:
/// `ffmpeg` recognises them by their first word.
fn is_long_text(bytes: &[u8]) -> bool {
    let window = sniff_window(bytes);
    window.len() == SNIFF_WINDOW_BYTES && looks_text_like(window) && !window.starts_with(b"WEBVTT")
}

fn is_disallowed_post_id3(tail: &[u8]) -> bool {
    starts_like_manifest(tail) || is_disguised_manifest(tail)
}

/// Whether what `bytes` is may still depend on the bytes after it: a manifest can follow
/// other data.
fn should_continue_sniffing(bytes: &[u8]) -> bool {
    if let Some(text) = utf16_window(bytes) {
        return text.len() < SNIFF_WINDOW_BYTES;
    }
    sniff_window(bytes).len() < SNIFF_WINDOW_BYTES && leading_padding(bytes) < SNIFF_WINDOW_BYTES
}

fn copy_safe_headers(
    resp: &mut Response,
    content_type: &str,
    content_length: Option<HeaderValue>,
    content_range: Option<HeaderValue>,
    accept_ranges: Option<HeaderValue>,
) {
    let hdrs = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        hdrs.insert(CONTENT_TYPE, v);
    }
    if let Some(v) = content_length {
        hdrs.insert(CONTENT_LENGTH, v);
    }
    if let Some(v) = content_range {
        hdrs.insert(CONTENT_RANGE, v);
    }
    if let Some(v) = accept_ranges {
        hdrs.insert(ACCEPT_RANGES, v);
    }
    hdrs.insert(CONNECTION, HeaderValue::from_static("close"));
}

/// Whether the content type or the URL's extension names a playlist or manifest.
#[must_use]
pub fn manifest_header_or_ext(content_type: &str, final_url: &url::Url) -> bool {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("mpegurl")
        || ct.contains("dash")
        || ct.contains("scpls")
        || ct.contains("xspf")
        || ct.contains("x-ms-wax")
        || ct.contains("x-ms-wvx")
        || ct.contains("cue")
    {
        return true;
    }
    let path = final_url.path().to_ascii_lowercase();
    path.ends_with(".m3u8")
        || path.ends_with(".m3u")
        || path.ends_with(".mpd")
        || path.ends_with(".pls")
        || path.ends_with(".xspf")
        || path.ends_with(".cue")
}

/// Types servers use for playlists but also, as a default, for files they do not know,
/// so the body has to look like text too.
fn is_generic_text_type(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ["text/plain", "text/xml", "application/xml"]
        .iter()
        .any(|generic| ct.contains(generic))
}

/// Strip leading UTF-8 BOM (`EF BB BF`) sequences and ASCII whitespace from raw bytes.
fn strip_bom_and_ws(mut bytes: &[u8]) -> &[u8] {
    loop {
        while let Some((&b, rest)) = bytes.split_first() {
            if is_c_space(b) {
                bytes = rest;
            } else {
                break;
            }
        }
        if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// The bytes that decide what `bytes` is. Padding does not count towards the window, or
/// it could end the window in the middle of a manifest's first tag.
fn sniff_window(bytes: &[u8]) -> &[u8] {
    let body = strip_bom_and_ws(bytes);
    &body[..body.len().min(SNIFF_WINDOW_BYTES)]
}

fn leading_padding(bytes: &[u8]) -> usize {
    bytes.len() - strip_bom_and_ws(bytes).len()
}

/// Everything that marks a manifest at the start of a body.
fn manifest_starts() -> impl Iterator<Item = &'static [u8]> {
    let schemes = HTTP_SCHEMES.iter().chain(DISALLOWED_URI_SCHEMES);
    MANIFEST_PREFIXES
        .iter()
        .copied()
        .chain(schemes.map(|scheme| scheme.as_bytes()))
}

pub fn could_be_manifest_prefix(bytes: &[u8]) -> bool {
    let body = strip_bom_and_ws(bytes);
    if body.is_empty() || body == [0xEF] || body == [0xEF, 0xBB] {
        // Only a BOM (maybe split across chunks) or whitespace so far: a manifest may follow.
        return bytes.len() < SNIFF_WINDOW_BYTES;
    }
    manifest_starts().any(|pat| could_prefix_match_ci(body, pat))
        || (body.starts_with(b"<") && body.len() <= AES_KEY_BYTES)
}

pub fn starts_like_manifest(bytes: &[u8]) -> bool {
    let body = strip_bom_and_ws(bytes);
    if body.is_empty() {
        return false;
    }
    manifest_starts().any(|pat| prefix_matches_ci(body, pat)) || looks_like_xml(body)
}

/// Any XML has to be treated as a manifest, because `ffmpeg` finds an `<MPD` element far
/// beyond the sniff window. A real manifest is longer than a 16-byte AES key, and an XML
/// parser refuses control bytes in UTF-8, the only encoding possible without the `<?xml`
/// declaration in [`MANIFEST_PREFIXES`]: that tells XML from binary data that begins
/// with `<`, such as a key or a file read from the middle.
fn looks_like_xml(body: &[u8]) -> bool {
    body.starts_with(b"<")
        && (body.len() > AES_KEY_BYTES || body.starts_with(b"<?"))
        && looks_text_like(sniff_window(body))
}

/// What every URL rewritten in one manifest shares.
struct RewriteContext<'a> {
    state: &'a ProxyState,
    stream_id: &'a str,
    grant: &'a StreamGrant,
    trusted_manifest_source: bool,
    /// Same for every load of this manifest URL.
    manifest_id: u64,
    /// Set while the URLs being rewritten are segments of one rendition.
    rendition: Cell<Option<Rendition>>,
    /// The `id` of the DASH Representation whose URLs are being rewritten.
    representation_id: RefCell<Option<Rc<str>>>,
    /// URL bytes produced so far.
    url_bytes: Cell<usize>,
}

impl RewriteContext<'_> {
    /// Count `bytes` towards [`MAX_REWRITTEN_URL_BYTES`].
    fn charge(&self, bytes: usize) -> Result<(), ManifestError> {
        let total = self.url_bytes.get().saturating_add(bytes);
        if total > MAX_REWRITTEN_URL_BYTES {
            return Err("manifest references too many URLs".into());
        }
        self.url_bytes.set(total);
        Ok(())
    }
}

fn rewrite_sub_url(
    raw_ref: &str,
    base_url: &url::Url,
    ctx: &RewriteContext<'_>,
    segment_query: Option<&str>,
) -> Result<String, ManifestError> {
    let candidate = raw_ref.trim();
    if candidate.is_empty() {
        return Err("empty sub-resource URI in manifest".into());
    }
    if DISALLOWED_URI_SCHEMES
        .iter()
        .any(|scheme| prefix_matches_ci(candidate.as_bytes(), scheme.as_bytes()))
    {
        return Err("disallowed manifest URI scheme".into());
    }
    let mut joined = base_url
        .join(candidate)
        .map_err(|_| "invalid manifest URI")?;
    if let Some(extra) = segment_query {
        joined = with_query(joined, extra);
    }
    check_url_length(&joined)?;
    let abs = joined.to_string();
    let trusted_origins = if ctx.trusted_manifest_source {
        ctx.grant.scoped_origins.as_slice()
    } else {
        &[]
    };
    check_url(&abs, ctx.grant.allow_loopback, trusted_origins)?;
    if ctx.trusted_manifest_source {
        let mut set = ctx.grant.authorized_segment_origins.write().unwrap();
        if set.len() < 64 {
            set.insert(origin_key(&joined));
        }
    }
    let representation_id = ctx.representation_id.borrow().clone();
    if let Some(id) = &representation_id {
        ctx.charge(id.len() * abs.matches(REPRESENTATION_ID).count())?;
    }
    let query = target_query(ctx.rendition.get(), representation_id.as_deref(), &abs);
    let proxied = format_proxy_url(
        ctx.state.port,
        &ctx.state.token,
        ctx.stream_id,
        &abs,
        &query,
    );
    ctx.charge(proxied.len())?;
    Ok(proxied)
}

/// Every reference copies the URL it is resolved against, so a long one makes rewriting
/// quadratic. This proxy would refuse a longer request, too.
fn check_url_length(url: &url::Url) -> Result<(), ManifestError> {
    if url.as_str().len() > MAX_URL_BYTES {
        return Err("a URL of the manifest is too long".into());
    }
    Ok(())
}

/// Rewrite `text`, whose leading BOM and whitespace are already stripped. Also returns the
/// content type of the result. The upstream's may name another format, and `mpv` would then
/// read lines as URLs that were left alone. `ffmpeg` needs one that names HLS, unless the
/// URL has a known file extension.
fn rewrite_manifest(
    text: &str,
    content_type: &str,
    base_url: &url::Url,
    ctx: &RewriteContext<'_>,
) -> Result<(String, &'static str), ManifestError> {
    check_control_characters(text)?;
    check_url_length(base_url)?;
    let lower_head: String = text
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    let ct_lower = content_type.to_ascii_lowercase();
    let path_lower = base_url.path().to_ascii_lowercase();
    if lower_head.contains("ffconcat")
        || lower_head.contains("# mpv edl")
        || lower_head.starts_with("[reference]")
        || lower_head.starts_with("[internetshortcut]")
        || ct_lower.contains("cue")
        || path_lower.ends_with(".cue")
        || (starts_like_cue_header(text.as_bytes())
            && has_cue_file_directive_bytes(text.as_bytes()))
    {
        return Err("ffconcat/EDL/CUE/shortcut manifests are forbidden".into());
    }
    // Without this line players read another format, whatever the upstream calls it. With it,
    // some servers call the list `application/pls+xml`.
    let first_line = text.split(['\r', '\n']).next().unwrap_or_default();
    if first_line.trim_end().eq_ignore_ascii_case("[playlist]") {
        return Ok((rewrite_pls(text, base_url, ctx)?, "audio/x-scpls"));
    }
    // `ffmpeg` knows neither the `<Pattern>` shorthand in a DASH timeline nor HLS variables.
    // The `refresh_url` in the result is not needed: a client loads this same URL again.
    let normalized = |text: &str, kind| {
        let normalized = normalize_manifest_bytes(text.as_bytes(), base_url.as_str(), kind);
        String::from_utf8_lossy(&normalized.body).into_owned()
    };
    if text.starts_with('<') {
        let has_pattern = |text: &str| text.contains("<Pattern") || text.contains(":Pattern");
        let text = if has_pattern(text) {
            check_xml_size(text)?;
            let text = normalized(text, ManifestKind::Dash);
            if has_pattern(&text) {
                return Err("unsupported pattern in a DASH timeline".into());
            }
            Cow::Owned(text)
        } else {
            Cow::Borrowed(text)
        };
        return Ok((
            rewrite_dash_xml(&text, base_url, ctx)?,
            "application/dash+xml",
        ));
    }
    let text = if text.contains("#EXT-X-DEFINE:") {
        let imported = import_hls_variables(text, ctx)?;
        let text = normalized(&imported, ManifestKind::Hls);
        if text == imported {
            let mut referenced = HashSet::new();
            let mut rest = imported.as_str();
            while let Some(start) = rest.find("{$") {
                let after_open = &rest[start + 2..];
                let Some((before_close, after)) = after_open.split_once('}') else {
                    break;
                };
                let name = before_close
                    .rsplit_once("{$")
                    .map_or(before_close, |(_, tail)| tail);
                referenced.insert(name);
                rest = after;
            }
            let has_unresolved_def = !referenced.is_empty()
                && hls_definitions(&imported, "NAME")
                    .any(|(name, line)| line.contains("VALUE=\"") && referenced.contains(name));
            let has_resolvable_qp = base_url.query().is_some_and(|q| {
                let q = q.replace('+', "%2B");
                let mut first_values = HashMap::new();
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    first_values.entry(k).or_insert(v);
                }
                hls_definitions(&imported, "QUERYPARAM").any(|(name, _)| {
                    first_values
                        .get(name)
                        .is_some_and(|v| !v.contains(['"', '\r', '\n']))
                })
            });
            if has_unresolved_def || has_resolvable_qp {
                return Err("HLS manifest exceeds rewriting limits".into());
            }
        }
        // A variable can take its value from the query of the URL, where `%00` stands for NUL.
        check_control_characters(&text)?;
        if text.contains("#EXT-X-STREAM-INF:") {
            let defined =
                hls_definitions(&text, "NAME").map(|(name, line)| (name.into(), line.into()));
            *ctx.grant.hls_variables.lock().unwrap() = defined.collect();
        }
        Cow::Owned(text)
    } else {
        Cow::Borrowed(text)
    };
    Ok((
        rewrite_m3u_lines(&text, base_url, ctx)?,
        "application/vnd.apple.mpegurl",
    ))
}

/// `ffmpeg` ends a line at NUL, so a URL behind one would escape rewriting.
fn check_control_characters(text: &str) -> Result<(), ManifestError> {
    let allowed = |b: u8| !b.is_ascii_control() || matches!(b, b'\t' | b'\n' | b'\r');
    if text.bytes().all(allowed) {
        Ok(())
    } else {
        Err("control character in manifest".into())
    }
}

/// The `EXT-X-DEFINE` lines with `attribute`, each after the value of that attribute.
fn hls_definitions<'a>(
    text: &'a str,
    attribute: &'a str,
) -> impl Iterator<Item = (&'a str, &'a str)> {
    text.lines().filter_map(move |line| {
        let (_, rest) = line.strip_prefix("#EXT-X-DEFINE:")?.split_once(attribute)?;
        let (name, _) = rest.strip_prefix("=\"")?.split_once('"')?;
        Some((name, line))
    })
}

/// Replace the `EXT-X-DEFINE` lines that import a variable with those of the master playlist.
fn import_hls_variables(text: &str, ctx: &RewriteContext<'_>) -> Result<String, ManifestError> {
    let defined = ctx.grant.hls_variables.lock().unwrap();
    let mut out = Vec::new();
    for line in text.lines() {
        let import = hls_definitions(line, "IMPORT").next();
        let definition = import.and_then(|(name, _)| defined.get(name));
        if let Some(definition) = definition {
            ctx.charge(definition.len())?;
        }
        out.push(definition.map_or(line, String::as_str));
    }
    Ok(out.join("\n"))
}

fn rewrite_m3u_lines(
    text: &str,
    base_url: &url::Url,
    ctx: &RewriteContext<'_>,
) -> Result<String, ManifestError> {
    let query = ctx.grant.segment_query.as_deref();
    let normalized = text.replace('\r', "\n");
    if text.contains("#EXTINF") {
        ctx.rendition.set(Some(Rendition {
            id: ctx.manifest_id,
            open_ended: false,
        }));
    }
    let mut out = Vec::new();
    if normalized.lines().next().map(str::trim_end) != Some("#EXTM3U") {
        // Without this line, `mpv` recognises a playlist only by a content type or URL
        // that the proxy does not pass on.
        out.push("#EXTM3U".to_string());
    }
    for line in normalized.lines() {
        let t = line.trim_start_matches('\u{FEFF}').trim();
        if t.is_empty() {
            continue;
        }
        let lower_line = t.to_ascii_lowercase();
        if lower_line.starts_with("ffconcat") || lower_line.starts_with("# mpv edl") {
            return Err("ffconcat/EDL directive is forbidden".into());
        }
        if lower_line.starts_with("#ext-x-") {
            out.push(rewrite_hls_uri_attrs(t, base_url, ctx)?);
        } else if lower_line.starts_with("#ext") {
            // These have no attributes. A title may contain anything.
            out.push(t.to_string());
        } else if !t.starts_with('#') {
            out.push(rewrite_sub_url(t, base_url, ctx, query)?);
        }
    }
    put_default_audio_first(&mut out);
    put_best_variant_first(&mut out);
    Ok(out.join("\n"))
}

/// If there are default audio renditions, move the others to the end: callers of `ffmpeg` take
/// the first audio stream, and a default without a `URI` is part of the variant streams.
fn put_default_audio_first(lines: &mut [String]) {
    let is_audio = |line: &String| line.starts_with("#EXT-X-MEDIA:") && line.contains("TYPE=AUDIO");
    let is_default = |line: &String| line.contains("DEFAULT=YES");
    if lines.iter().any(|line| is_audio(line) && is_default(line)) {
        // The sort is stable.
        lines.sort_by_key(|line| is_audio(line) && !is_default(line));
    }
}

/// Sort the variants of an audio-only master playlist by falling bandwidth: callers of
/// `ffmpeg` take the first audio stream.
fn put_best_variant_first(lines: &mut [String]) {
    const TAG: &str = "#EXT-X-STREAM-INF:";
    let at: Vec<usize> = (0..lines.len().saturating_sub(1))
        .filter(|&i| lines[i].starts_with(TAG) && !lines[i + 1].starts_with('#'))
        .collect();
    if at.iter().any(|&i| lines[i].contains("RESOLUTION=")) {
        return;
    }
    let mut variants: Vec<_> = at
        .iter()
        .map(|&i| (lines[i].clone(), lines[i + 1].clone()))
        .collect();
    variants.sort_by_key(|(tag, _)| {
        let bandwidth = tag[TAG.len()..]
            .split(',')
            .find_map(|attribute| attribute.trim().strip_prefix("BANDWIDTH="));
        Reverse(bandwidth.and_then(|value| value.parse::<u64>().ok()))
    });
    for (i, (tag, url)) in at.into_iter().zip(variants) {
        lines[i] = tag;
        lines[i + 1] = url;
    }
}

fn rewrite_hls_uri_attrs(
    line: &str,
    base_url: &url::Url,
    ctx: &RewriteContext<'_>,
) -> Result<String, ManifestError> {
    let mut out = String::with_capacity(line.len());
    let mut idx = 0;
    let lower = line.to_ascii_lowercase();
    // Key URLs belong to a key server, not to the CDN the query authorizes.
    let query = if lower.starts_with("#ext-x-key") || lower.starts_with("#ext-x-session") {
        None
    } else {
        ctx.grant.segment_query.as_deref()
    };
    while idx < line.len() {
        let Some(rel) = lower[idx..].find("uri=") else {
            out.push_str(&line[idx..]);
            break;
        };
        let match_pos = idx + rel;
        // Require a delimiter before `uri=`, so that `X-ASSET-URI=` is left alone.
        // `ffmpeg` also starts a new attribute right after a closing quote.
        let boundary_ok = match_pos == 0
            || matches!(
                line.as_bytes()[match_pos - 1],
                b':' | b',' | b'"' | b' ' | b'\t'
            );
        if !boundary_ok {
            out.push_str(&line[idx..match_pos + 4]);
            idx = match_pos + 4;
            continue;
        }
        out.push_str(&line[idx..match_pos + 4]);
        let after = &line[match_pos + 4..];
        let Some(after_q) = after.strip_prefix('"') else {
            return Err("unquoted or single-quoted URI attribute in HLS manifest".into());
        };
        let Some(end_q) = after_q.find('"') else {
            return Err("unterminated URI attribute in HLS manifest".into());
        };
        let raw_uri = &after_q[..end_q];
        out.push('"');
        if !raw_uri.trim().is_empty() {
            out.push_str(&rewrite_sub_url(raw_uri, base_url, ctx, query)?);
        }
        out.push('"');
        idx = match_pos + 4 + 1 + end_q + 1;
    }
    Ok(out)
}

/// Keeps only PLS keys: a player that takes the list for M3U would open any other line as a
/// URL.
fn rewrite_pls(
    text: &str,
    base_url: &url::Url,
    ctx: &RewriteContext<'_>,
) -> Result<String, ManifestError> {
    let query = ctx.grant.segment_query.as_deref();
    let normalized = text.replace('\r', "\n");
    let mut out = Vec::new();
    for line in normalized.lines() {
        let t = line.trim_start_matches('\u{FEFF}').trim();
        if t.eq_ignore_ascii_case("[playlist]") {
            out.push(t.to_string());
        } else if let Some((k, v)) = t.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let name = key.trim_end_matches(|c: char| c.is_ascii_digit());
            if name == "file" && !v.trim().is_empty() {
                let proxied = rewrite_sub_url(v, base_url, ctx, query)?;
                out.push(format!("{k}={proxied}"));
            } else if matches!(name, "title" | "length" | "numberofentries" | "version") {
                out.push(t.to_string());
            }
        }
    }
    Ok(out.join("\n"))
}

/// Whether an untrusted DASH manifest is small and flat enough to be parsed into a tree.
#[must_use]
pub fn dash_xml_within_limits(xml: &str) -> bool {
    xml.matches(['<', '=']).count() <= MAX_XML_MARKUP && xml_within_limits(xml)
}

fn check_xml_size(xml: &str) -> Result<(), ManifestError> {
    if !dash_xml_within_limits(xml) {
        return Err("DASH XML is malformed or exceeds the limits".into());
    }
    Ok(())
}

fn rewrite_dash_xml(
    xml: &str,
    base_url: &url::Url,
    ctx: &RewriteContext<'_>,
) -> Result<String, ManifestError> {
    check_xml_size(xml)?;
    let mut xot = xot::Xot::new();
    let root = xot.parse(xml).map_err(|_| "invalid DASH XML")?;

    // Refuse any root but `<MPD>` (XSPF `<playlist>`, ASX `<asx>`, `<smil>`): the code below
    // would not rewrite their URLs.
    let doc_el = xot
        .document_element(root)
        .map_err(|_| "missing XML root element")?;
    let root_name = xot.local_name_str(
        xot.element(doc_el)
            .ok_or("missing root XML element")?
            .name(),
    );
    if !root_name.eq_ignore_ascii_case("MPD") {
        return Err("unsupported XML playlist root element".into());
    }

    put_preferred_first(&mut xot, doc_el).map_err(|_| "reordering DASH XML")?;
    let query = ctx.grant.segment_query.as_deref();
    // Children share what they inherit: a copy each would multiply one long URL by the
    // number of elements.
    let mut stack = vec![(
        doc_el,
        Rc::new(base_url.clone()),
        Rc::new(TemplateUrls::new()),
        ctx.manifest_id,
        true,
        None,
    )];
    if let Some(&use_of_audio) = ctx.grant.audio_stream.get() {
        let is_live = attribute(&xot, doc_el, "type") == Some("dynamic");
        let was_live = ctx.grant.was_live.fetch_or(is_live, Ordering::Relaxed);
        let may_be_live = use_of_audio == AudioStream::Played;
        let periods = children_named(&xot, doc_el, "period").into_iter();
        let periods = periods
            .filter(|&period| may_have_audio(&xot, period))
            .count();
        if periods > 1 && !(may_be_live && (is_live || was_live)) {
            return Err("DASH manifest with several Periods".into());
        }
        keep_first_audio(&mut xot, doc_el).map_err(|_| "trimming DASH XML")?;
    }
    let mut representations: u64 = 0;
    while let Some((
        node,
        parent_base,
        mut template_urls,
        mut rendition,
        mut open_ended,
        mut representation_id,
    )) = stack.pop()
    {
        let name = element_local_name(&xot, node);
        if matches!(name.as_str(), "period" | "adaptationset" | "representation") {
            open_ended = has_open_ended_template(&xot, node).unwrap_or(open_ended);
        }
        // Each Representation resolves an inherited template against its own BaseURL, which
        // absolute proxy URLs on the shared template cannot express: give it its own copy.
        match name.as_str() {
            "period" | "adaptationset" => {
                template_urls = collect_template_urls(&xot, node, &template_urls, ctx)?;
            }
            "representation" => {
                representations += 1;
                rendition = ctx.manifest_id.wrapping_add(representations);
                representation_id = attribute(&xot, node, "id").map(Rc::<str>::from);
                inherit_template_urls(&mut xot, node, &template_urls, ctx)?;
            }
            _ => {}
        }
        ctx.rendition.set(Some(Rendition {
            id: rendition,
            open_ended: open_ended && name == "segmenttemplate",
        }));
        ctx.representation_id.replace(representation_id.clone());

        let mut effective_base = Rc::clone(&parent_base);
        let children: Vec<xot::Node> = xot.children(node).collect();

        for &child in &children {
            if element_local_name(&xot, child) == "baseurl" {
                let raw = collect_element_text(&xot, child);
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    if let Ok(joined) = parent_base.join(trimmed) {
                        check_url_length(&joined)?;
                        ctx.charge(joined.as_str().len())?;
                        effective_base = Rc::new(joined);
                    }
                }
                break;
            }
        }

        for child in children {
            if xot.element(child).is_some() {
                let child_base = if element_local_name(&xot, child) == "baseurl" {
                    Rc::clone(&parent_base)
                } else {
                    Rc::clone(&effective_base)
                };
                stack.push((
                    child,
                    child_base,
                    Rc::clone(&template_urls),
                    rendition,
                    open_ended,
                    representation_id.clone(),
                ));
            }
        }

        if matches!(name.as_str(), "baseurl" | "location") {
            if xot.children(node).any(|child| xot.element(child).is_some()) {
                // `ffmpeg` reads the nested text as the URL.
                return Err("markup inside a manifest URL element".into());
            }
            let query = query.filter(|_| name == "baseurl");
            let raw = collect_element_text(&xot, node);
            if !raw.trim().is_empty() {
                let proxied = rewrite_sub_url(&raw, &parent_base, ctx, query)?;
                replace_element_text(&mut xot, node, &proxied).map_err(|_| "changing DASH XML")?;
            }
        }

        let attr_updates: Vec<(xot::NameId, String, bool)> = xot
            .attributes(node)
            .iter()
            .filter_map(|(name_id, raw_val)| {
                let lname = xot.local_name_str(name_id).to_ascii_lowercase();
                if matches!(
                    lname.as_str(),
                    "initialization" | "media" | "sourceurl" | "href"
                ) && !raw_val.trim().is_empty()
                    && raw_val.trim() != RESOLVE_TO_ZERO
                {
                    Some((name_id, raw_val.to_string(), lname != "href"))
                } else {
                    None
                }
            })
            .collect();
        for (key, raw_val, is_media) in attr_updates {
            let query = query.filter(|_| is_media);
            let proxied = rewrite_sub_url(&raw_val, &effective_base, ctx, query)?;
            xot.attributes_mut(node).insert(key, proxied);
        }
    }

    // A player that takes the result for M3U would open a text line as a URL.
    let xml = xot
        .to_string(root)
        .map_err(|_| "serializing rewritten DASH XML")?;
    Ok(xml.replace(['\r', '\n'], " "))
}

/// An `xlink:href` that stands for "leave this element out" and names nothing to fetch.
const RESOLVE_TO_ZERO: &str = "urn:mpeg:dash:resolve-to-zero:2013";

/// Put the AdaptationSets with the `main` role and the Representations with the highest
/// bandwidth first: `ffmpeg` ignores both, and its callers take the first audio stream.
fn put_preferred_first(xot: &mut xot::Xot, mpd: xot::Node) -> Result<(), xot::Error> {
    // Otherwise each move joins the text before and after the element by copying it.
    xot.set_text_consolidation(false);
    for period in children_named(xot, mpd, "period") {
        sort_children(xot, period, "adaptationset", |xot, set| {
            !children_named(xot, set, "role")
                .into_iter()
                .any(|role| attribute(xot, role, "value").is_some_and(|value| value == "main"))
        })?;
        for set in children_named(xot, period, "adaptationset") {
            sort_children(xot, set, "representation", |xot, representation| {
                let bandwidth = attribute(xot, representation, "bandwidth");
                Reverse(bandwidth.and_then(|value| value.trim().parse::<u64>().ok()))
            })?;
        }
    }
    Ok(())
}

/// The kinds of media that an AdaptationSet or Representation, or a component of it, declares.
fn media_types(xot: &xot::Xot, node: xot::Node) -> Vec<&str> {
    let mut nodes = children_named(xot, node, "contentcomponent");
    nodes.push(node);
    let types = nodes.into_iter().flat_map(|node| {
        let names = ["contentType", "mimeType"];
        names
            .into_iter()
            .filter_map(move |name| attribute(xot, node, name))
    });
    types.collect()
}

fn is_audio(xot: &xot::Xot, node: xot::Node) -> bool {
    let types = media_types(xot, node);
    types
        .iter()
        .any(|kind| prefix_matches_ci(kind.as_bytes(), b"audio"))
}

/// Whether a Period declares audio, or has media that it does not declare the type of.
fn may_have_audio(xot: &xot::Xot, period: xot::Node) -> bool {
    children_named(xot, period, "adaptationset")
        .into_iter()
        .any(|set| {
            let representations = children_named(xot, set, "representation");
            let untyped = |&node: &xot::Node| media_types(xot, node).is_empty();
            is_audio(xot, set)
                || representations.iter().any(|&node| is_audio(xot, node))
                || (untyped(&set) && representations.iter().all(untyped))
        })
}

/// Remove every Representation but the first one of audio, if there is one.
fn keep_first_audio(xot: &mut xot::Xot, mpd: xot::Node) -> Result<(), xot::Error> {
    for period in children_named(xot, mpd, "period") {
        let sets = children_named(xot, period, "adaptationset");
        let first = sets.iter().find_map(|&set| {
            // Once per set: this reads all its children.
            let audio_set = is_audio(xot, set);
            children_named(xot, set, "representation")
                .into_iter()
                .find(|&representation| audio_set || is_audio(xot, representation))
                .map(|representation| (set, representation))
        });
        let Some((first_set, first_representation)) = first else {
            continue;
        };
        for set in sets {
            if set != first_set {
                xot.remove(set)?;
            }
        }
        for representation in children_named(xot, first_set, "representation") {
            if representation != first_representation {
                xot.remove(representation)?;
            }
        }
    }
    Ok(())
}

/// Stable sort of the children of `parent` called `name`. If it changes anything, they move
/// behind the other children.
fn sort_children<K: Ord>(
    xot: &mut xot::Xot,
    parent: xot::Node,
    name: &str,
    key: impl Fn(&xot::Xot, xot::Node) -> K,
) -> Result<(), xot::Error> {
    let nodes = children_named(xot, parent, name);
    let mut sorted = nodes.clone();
    sorted.sort_by_cached_key(|&node| key(xot, node));
    if sorted != nodes {
        for node in sorted {
            xot.detach(node)?;
            xot.append(parent, node)?;
        }
    }
    Ok(())
}

/// The children called `name`, given in lower case.
fn children_named(xot: &xot::Xot, parent: xot::Node, name: &str) -> Vec<xot::Node> {
    xot.children(parent)
        .filter(|&child| element_local_name(xot, child) == name)
        .collect()
}

/// Unlike element names, `ffmpeg` compares these exactly.
fn attribute<'a>(xot: &'a xot::Xot, node: xot::Node, name: &str) -> Option<&'a str> {
    xot.attributes(node)
        .iter()
        .find(|(id, _)| xot.name_ns_str(*id) == (name, ""))
        .map(|(_, value)| value.as_str())
}

/// Raw `SegmentTemplate` URL attributes inherited from enclosing elements.
type TemplateUrls = Vec<(xot::NameId, String)>;

/// Local name in lower case: `ffmpeg` ignores the case of element names.
fn element_local_name(xot: &xot::Xot, node: xot::Node) -> String {
    xot.element(node)
        .map(|el| xot.local_name_str(el.name()).to_ascii_lowercase())
        .unwrap_or_default()
}

fn segment_template_child(xot: &xot::Xot, node: xot::Node) -> Option<xot::Node> {
    xot.children(node)
        .find(|&child| element_local_name(xot, child) == "segmenttemplate")
}

/// Whether the number of segments of `node`'s own `SegmentTemplate` follows from durations.
/// `None` if it does not say.
fn has_open_ended_template(xot: &xot::Xot, node: xot::Node) -> Option<bool> {
    let template = segment_template_child(xot, node)?;
    let timeline = xot
        .children(template)
        .find(|&child| element_local_name(xot, child) == "segmenttimeline");
    match timeline {
        // A negative repeat count means "until the next entry", or for the last one "until the
        // end of the Period".
        Some(timeline) => {
            let last = children_named(xot, timeline, "s").pop();
            let repeat = last.and_then(|entry| attribute(xot, entry, "r"));
            Some(repeat.is_some_and(|repeat| repeat.trim().starts_with('-')))
        }
        None => attribute(xot, template, "duration").map(|_| true),
    }
}

/// `inherited`, overridden by what `node`'s own `SegmentTemplate` sets.
fn collect_template_urls(
    xot: &xot::Xot,
    node: xot::Node,
    inherited: &Rc<TemplateUrls>,
    ctx: &RewriteContext<'_>,
) -> Result<Rc<TemplateUrls>, ManifestError> {
    let Some(template) = segment_template_child(xot, node) else {
        return Ok(Rc::clone(inherited));
    };
    let mut urls = TemplateUrls::clone(inherited);
    for (name, value) in xot.attributes(template).iter() {
        if matches!(xot.name_ns_str(name), ("media" | "initialization", "")) {
            urls.retain(|(known, _)| *known != name);
            urls.push((name, value.to_string()));
        }
    }
    ctx.charge(urls.iter().map(|(_, url)| url.len()).sum())?;
    Ok(Rc::new(urls))
}

/// Copy the inherited URLs `representation`'s own `SegmentTemplate` does not set onto it,
/// adding that element if it is missing. Other attributes stay inherited.
fn inherit_template_urls(
    xot: &mut xot::Xot,
    representation: xot::Node,
    urls: &TemplateUrls,
    ctx: &RewriteContext<'_>,
) -> Result<(), ManifestError> {
    if urls.is_empty() {
        return Ok(());
    }
    let template = match segment_template_child(xot, representation) {
        Some(existing) => existing,
        None => {
            let namespace = xot
                .element(representation)
                .map(|el| xot.namespace_for_name(el.name()))
                .ok_or("Representation is not an element")?;
            let name = xot.add_name_ns("SegmentTemplate", namespace);
            let created = xot.new_element(name);
            xot.append(representation, created)
                .map_err(|_| "adding SegmentTemplate")?;
            created
        }
    };
    for (name, value) in urls {
        if xot.attributes(template).get(*name).is_none() {
            ctx.charge(value.len())?;
            xot.attributes_mut(template).insert(*name, value.clone());
        }
    }
    Ok(())
}

fn collect_element_text(xot: &xot::Xot, node: xot::Node) -> String {
    let mut out = String::new();
    for child in xot.children(node) {
        if let Some(t) = xot.text_str(child) {
            out.push_str(t);
        }
    }
    out
}

fn replace_element_text(
    xot: &mut xot::Xot,
    node: xot::Node,
    new_text: &str,
) -> Result<(), xot::Error> {
    let children: Vec<_> = xot.children(node).collect();
    for child in children {
        if xot.text(child).is_some() {
            xot.remove(child)?;
        }
    }
    let text = xot.new_text(new_text);
    xot.append(node, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn proxy_blocks_ssrf_redirects_rewrites_playlists_and_preserves_segment_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path_line = req.lines().next().unwrap_or("");
                    if path_line.contains("/split-bom-evil") {
                        // Send a BOM split over two chunks, 80 spaces and an HLS playlist as audio/mpeg.
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let pad = " ".repeat(80);
                        let mut p2 = Vec::from([0xEF, 0xBB, 0xBF]);
                        p2.extend_from_slice(pad.as_bytes());
                        for part in [
                            &p2[..2],
                            &p2[2..],
                            b"#",
                            b"EXTM3U\n#EXT-X-KEY:METHOD=AES-128,uri=\"tcp://127.0.0.1:8011\"\n",
                        ] {
                            let c = format!("{:x}\r\n", part.len());
                            let _ = sock.write_all(c.as_bytes()).await;
                            let _ = sock.write_all(part).await;
                            let _ = sock.write_all(b"\r\n").await;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                        return;
                    }
                    if path_line.contains("/chunk-split-mpd") {
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        for part in [
                            &b"X<m"[..],
                            &b"pd xmlns=\"urn:mpeg:dash:schema:mpd:2011\"><BaseURL>http://169.254.169.254/</BaseURL></mpd>"[..],
                        ] {
                            let c = format!("{:x}\r\n", part.len());
                            let _ = sock.write_all(c.as_bytes()).await;
                            let _ = sock.write_all(part).await;
                            let _ = sock.write_all(b"\r\n").await;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                        return;
                    }
                    if path_line.contains("/near-2mb-id3-split") {
                        // ID3v2 tag ending at 2_097_150 bytes (just below MAX_SNIFF_BYTES)
                        // followed by chunk-split b"<m" + b"pd...".
                        let tag_payload_len: usize = 2_097_140;
                        let mut id3 = vec![
                            b'I',
                            b'D',
                            b'3',
                            0x03,
                            0x00,
                            0x00,
                            ((tag_payload_len >> 21) & 0x7f) as u8,
                            ((tag_payload_len >> 14) & 0x7f) as u8,
                            ((tag_payload_len >> 7) & 0x7f) as u8,
                            (tag_payload_len & 0x7f) as u8,
                        ];
                        id3.resize(10 + tag_payload_len, 0x00);
                        id3.extend_from_slice(b"<m");
                        let tail2 = b"pd xmlns=\"urn:mpeg:dash:schema:mpd:2011\"><BaseURL>http://169.254.169.254/</BaseURL></mpd>";
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            id3.len() + tail2.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&id3).await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let _ = sock.write_all(tail2).await;
                        return;
                    }
                    let resp = if path_line.contains("/id3-evil") {
                        let payload = b"#EXTM3U\nhttp://169.254.169.254/latest/meta-data/\n";
                        let mut id3 =
                            vec![b'I', b'D', b'3', 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
                        id3.extend_from_slice(payload);
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            id3.len()
                        );
                        let _ = sock.write_all(resp_head.as_bytes()).await;
                        let _ = sock.write_all(&id3).await;
                        return;
                    } else if path_line.contains("/ws-pad-mpd") {
                        let body = format!(
                            "{}<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"><BaseURL>http://169.254.169.254/</BaseURL></MPD>",
                            " ".repeat(4500)
                        );
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path_line.contains("/comment-mpd") {
                        let body = "<!-- innocently padded comment --><MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"><BaseURL>http://169.254.169.254/</BaseURL></MPD>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path_line.contains("/edl-evil") {
                        let body = "# mpv EDL v0\nhttp://169.254.169.254/secret\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path_line.contains("/headerless-m3u")
                        || path_line.contains("/padded-shortcut")
                        || path_line.contains("/fake-id3")
                    {
                        let body = if path_line.contains("/headerless-m3u") {
                            "a.mp3\nhttp://169.254.169.254/secret\n".to_string()
                        } else if path_line.contains("/fake-id3") {
                            "ID3 aaaaaaaaaaa.mp3\nhttp://169.254.169.254/secret\n".to_string()
                        } else {
                            " ".repeat(SNIFF_WINDOW_BYTES - 6)
                                + "[InternetShortcut]\nURL=http://169.254.169.254/secret\n"
                        };
                        // Two writes, so the first chunk ends inside the signature.
                        let (first, rest) = body.split_at(body.len().min(SNIFF_WINDOW_BYTES));
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{first}",
                            body.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        let _ = sock.write_all(rest.as_bytes()).await;
                        return;
                    } else if path_line.contains("/url-shortcut")
                        || path_line.contains("/asf-reference")
                    {
                        let body = if path_line.contains("/url-shortcut") {
                            "[InternetShortcut]\nURL=http://169.254.169.254/secret\n"
                        } else {
                            "[Reference]\nRef1=http://169.254.169.254/secret\n"
                        };
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path_line.contains("/dash/manifest.mpd") {
                        let body = "<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"><Period><AdaptationSet><Representation><BaseURL>audio/</BaseURL><SegmentTemplate media=\"$Number$.m4s\" initialization=\"init.mp4\"/></Representation></AdaptationSet></Period></MPD>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dash+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path_line.contains("/redir") {
                        "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if path_line.contains("/evil-xspf") {
                        let body = "<?xml version=\"1.0\"?><playlist version=\"1\"><trackList><track><location>http://169.254.169.254/secret</location></track></trackList></playlist>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path_line.contains("/evil-playlist") {
                        let body = "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"tcp://127.0.0.1:8011\"\n/seg1.aac\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path_line.contains("/good.m3u8") {
                        let body = "#EXTM3U\n/seg1.ts\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path_line.contains("/seg1.ts") {
                        if req
                            .to_ascii_lowercase()
                            .contains("x-stream-auth: secret-tok")
                        {
                            "HTTP/1.1 200 OK\r\nContent-Type: video/mp2t\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".to_string()
                        } else {
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        }
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: audio/aac\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDATA".to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let proxy = SsrfSafeProxy::start().await.unwrap();
        let client = reqwest::Client::new();

        // 1. Untrusted grant (allow_loopback=false) targeting loopback fails closed.
        let (_g1, blocked_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/evil-playlist", up_addr.port()),
                &HashMap::new(),
                None,
                false,
                &[],
            )
            .await;
        assert_eq!(
            client.get(&blocked_url).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        // 2. Trusted-origin grant blocks redirects, disguised split-chunk/BOM playlists, and XSPF XML.
        let trusted = vec![("127.0.0.1".to_string(), up_addr.port())];
        let (_g2, redir_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/redir", up_addr.port()),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        assert_eq!(
            client.get(&redir_url).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let (_g3, evil_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/evil-playlist", up_addr.port()),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        assert_eq!(
            client.get(&evil_url).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let (_g3b, split_bom_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/split-bom-evil", up_addr.port()),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        assert_eq!(
            client.get(&split_bom_url).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let (_g3c, evil_xspf_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/evil-xspf", up_addr.port()),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        assert_eq!(
            client.get(&evil_xspf_url).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        for evil_path in [
            "/id3-evil",
            "/ws-pad-mpd",
            "/comment-mpd",
            "/edl-evil",
            "/url-shortcut",
            "/asf-reference",
            "/headerless-m3u?x=.m3u8",
            "/headerless-m3u?x=.M3U",
            "/padded-shortcut",
            "/fake-id3?x=.m3u8",
            "/chunk-split-mpd",
        ] {
            let (_g_ev, ev_url) = proxy
                .register_guarded(
                    &format!("http://127.0.0.1:{}{}", up_addr.port(), evil_path),
                    &HashMap::new(),
                    None,
                    false,
                    &trusted,
                )
                .await;
            assert_eq!(
                client.get(&ev_url).send().await.unwrap().status(),
                StatusCode::FORBIDDEN,
                "disguised payload at {evil_path} must be blocked"
            );
        }

        // Other text is no playlist to mpv: an HLS key, or WebVTT subtitles.
        let (_g_text, text_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/headerless-m3u", up_addr.port()),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        assert_eq!(
            client.get(&text_url).send().await.unwrap().status(),
            StatusCode::OK
        );

        // Near-2MiB ID3v2 with split post-ID3 tail must abort stream before delivering `<mpd` bytes.
        let (_g_id3, near_id3_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/near-2mb-id3-split", up_addr.port()),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        let id3_resp = client.get(&near_id3_url).send().await.unwrap();
        let id3_body_res = id3_resp.bytes().await;
        assert!(
            id3_body_res.is_err()
                || !String::from_utf8_lossy(id3_body_res.as_ref().unwrap())
                    .contains("169.254.169.254"),
            "post-ID3v2 split MPD must be aborted before reaching client"
        );

        // Relative <BaseURL> must not double paths (audio/audio/).
        let (_g_dash, dash_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/dash/manifest.mpd", up_addr.port()),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        let dash_res = client.get(&dash_url).send().await.unwrap();
        assert_eq!(dash_res.status(), StatusCode::OK);
        let dash_xml = dash_res.text().await.unwrap();
        assert!(
            !dash_xml.contains("audio%2Faudio") && !dash_xml.contains("audio/audio"),
            "relative BaseURL must not double path: {dash_xml}"
        );
        assert!(
            dash_xml.contains("audio%2F$Number$.m4s") || dash_xml.contains("audio/$Number$.m4s"),
            "SegmentTemplate media must resolve under BaseURL: {dash_xml}"
        );

        // 3. Trusted manifest authorizes custom stream headers for its segment URLs & preserves segment_query.
        let mut hdrs = HashMap::new();
        hdrs.insert("X-Stream-Auth".into(), "secret-tok".into());
        let (_g4, good_m3u8) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/good.m3u8", up_addr.port()),
                &hdrs,
                Some("tok=abc".into()),
                false,
                &trusted,
            )
            .await;
        let res4 = client.get(&good_m3u8).send().await.unwrap();
        assert_eq!(res4.status(), StatusCode::OK);
        let text4 = res4.text().await.unwrap();
        assert!(text4.contains(&format!("http://127.0.0.1:{}/p/", proxy.port())));
        assert!(text4.contains("tok%3Dabc") || text4.contains("tok=abc"));
        let seg_line = text4.lines().find(|l| l.starts_with("http://")).unwrap();
        let seg_res = client.get(seg_line).send().await.unwrap();
        assert_eq!(seg_res.status(), StatusCode::OK);
        assert_eq!(seg_res.text().await.unwrap(), "OK");

        // 4. Block CUE sheets disguised as audio/mpeg or text/plain (including multi-space, \v/\f, control bytes on FILE, >4 KiB REM/MESSAGE padding, and NUL in REM).
        let padded_rem = "REM pad\n".repeat(700);
        let padded_rem_vtab = "REM\x0bpad\n".repeat(700);
        let padded_msg = "MESSAGE hi\n".repeat(700);
        let cue_bodies = [
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nPERFORMER \"Evil\"\nFILE \"http://169.254.169.254/secret\" WAVE\n  TRACK 01 AUDIO\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-cue\r\nConnection: close\r\n\r\nFILE \"http://169.254.169.254/secret\" WAVE\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE  \"http://169.254.169.254/secret\" WAVE\n  TRACK 01 AUDIO\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE\t\t\"http://169.254.169.254/secret\" WAVE\n  TRACK 01 AUDIO\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE\x0b\"http://169.254.169.254/secret\" WAVE\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE\x0c\"http://169.254.169.254/secret\" WAVE\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\n\x0cFILE \"http://169.254.169.254/secret\" WAVE\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE \"http://169.254.169.254/secret\" WAVE\x01\nTRACK 01 AUDIO\nINDEX 01 00:00:00\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE \"http://169.254.169.254/secret\"\x00\nTRACK 01 AUDIO\nINDEX 01 00:00:00\n".to_string(),
            format!("HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\n{padded_rem}FILE \"http://169.254.169.254/secret\" WAVE\nTRACK 01 AUDIO\n"),
            format!("HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\n{padded_rem_vtab}FILE \"http://169.254.169.254/secret\" WAVE\nTRACK 01 AUDIO\n"),
            format!("HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\n{padded_msg}FILE \"http://169.254.169.254/secret\" WAVE\nTRACK 01 AUDIO\n"),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nREM pad\x00\nFILE \"http://169.254.169.254/secret\" WAVE\nTRACK 01 AUDIO\n".to_string(),
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{padded_rem}FILE \"http://169.254.169.254/secret\" WAVE\nTRACK 01 AUDIO\n"),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE http://169.254.169.254/secret\nTRACK 01 AUDIO\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE tls://169.254.169.254/secret\nTRACK 01 AUDIO\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE crypto:foo\nTRACK 01 AUDIO\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nFILE track01.bin WAVE\nTRACK 01 AUDIO\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\ntls://169.254.169.254/secret\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\ncrypto:http://169.254.169.254/secret\n".to_string(),
        ];
        let cue_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cue_addr = cue_srv.local_addr().unwrap();
        let cue_handle = tokio::spawn(async move {
            for body in cue_bodies {
                if let Ok((mut s, _)) = cue_srv.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                    let _ = tokio::io::AsyncWriteExt::write_all(&mut s, body.as_bytes()).await;
                }
            }
        });
        let cue_trusted = vec![("127.0.0.1".to_string(), cue_addr.port())];
        for path in [
            "/fake.mp3",
            "/evil.cue",
            "/spaces.mp3",
            "/tabs.mp3",
            "/vtab.mp3",
            "/ff.mp3",
            "/leading-ff.mp3",
            "/ctrl-byte-cue.mp3",
            "/nul-on-file.mp3",
            "/rem-padded.mp3",
            "/rem-vtab-padded.mp3",
            "/msg-padded.mp3",
            "/nul-rem.mp3",
            "/rem-padded.txt",
            "/unquoted-http.mp3",
            "/unquoted-tls.mp3",
            "/unquoted-crypto.mp3",
            "/unquoted-wave.mp3",
            "/direct-tls.mp3",
            "/direct-crypto.mp3",
        ] {
            let (_gcue, cue_proxy_url) = proxy
                .register_guarded(
                    &format!("http://127.0.0.1:{}{path}", cue_addr.port()),
                    &HashMap::new(),
                    None,
                    false,
                    &cue_trusted,
                )
                .await;
            let cue_resp = client.get(&cue_proxy_url).send().await.unwrap();
            assert_eq!(
                cue_resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for {path}"
            );
        }
        cue_handle.abort();

        // 5. Chunked post-ID3v2 CUE sniffing (both small ID3v2 header and deferred >2 MiB ID3v2 header).
        let id3_chunked_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let id3_addr = id3_chunked_srv.local_addr().unwrap();
        let id3_handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            // Connection 1: small ID3v2 tag (16 bytes payload), then split REM + FILE across chunks.
            if let Ok((mut s, _)) = id3_chunked_srv.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let mut hdr = Vec::from(
                    &b"HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\n"[..],
                );
                hdr.extend_from_slice(&[b'I', b'D', b'3', 4, 0, 0, 0, 0, 0, 16]);
                hdr.extend_from_slice(&[0u8; 16]);
                hdr.extend_from_slice(b"REM pad\n");
                let _ = s.write_all(&hdr).await;
                let _ = s.flush().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = s
                    .write_all(b"FILE \"http://169.254.169.254/secret\" WAVE\n")
                    .await;
            }
            // Connection 2: deferred >2 MiB ID3v2 tag, then split REM + FILE across chunks.
            if let Ok((mut s, _)) = id3_chunked_srv.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let tag_size: usize = 2 * 1024 * 1024 + 16;
                let sync = [
                    ((tag_size >> 21) & 0x7F) as u8,
                    ((tag_size >> 14) & 0x7F) as u8,
                    ((tag_size >> 7) & 0x7F) as u8,
                    (tag_size & 0x7F) as u8,
                ];
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = s.write_all(&[b'I', b'D', b'3', 4, 0, 0]).await;
                let _ = s.write_all(&sync).await;
                let pad = vec![b'A'; 64 * 1024];
                let mut rem = tag_size;
                while rem > 0 {
                    let take = rem.min(pad.len());
                    if s.write_all(&pad[..take]).await.is_err() {
                        return;
                    }
                    rem -= take;
                }
                let _ = s.write_all(b"REM pad\n").await;
                let _ = s.flush().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = s
                    .write_all(b"FILE \"http://169.254.169.254/secret\" WAVE\n")
                    .await;
            }
            // Connection 3: chunk-split CUE header ending with NUL (`REM\x00` then `\nFILE ...`).
            if let Ok((mut s, _)) = id3_chunked_srv.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\nREM\x00",
                    )
                    .await;
                let _ = s.flush().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = s
                    .write_all(b"\nFILE \"http://169.254.169.254/secret\" WAVE\nTRACK 01 AUDIO\n")
                    .await;
            }
        });
        let id3_trusted = vec![("127.0.0.1".to_string(), id3_addr.port())];
        let (_g_id3_small, small_id3_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/small-id3-cue.mp3", id3_addr.port()),
                &HashMap::new(),
                None,
                false,
                &id3_trusted,
            )
            .await;
        let small_id3_resp = client.get(&small_id3_url).send().await.unwrap();
        assert_eq!(small_id3_resp.status(), StatusCode::FORBIDDEN);

        let (_g_id3_big, big_id3_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/big-id3-cue.mp3", id3_addr.port()),
                &HashMap::new(),
                None,
                false,
                &id3_trusted,
            )
            .await;
        let big_id3_resp = client.get(&big_id3_url).send().await.unwrap();
        assert_eq!(big_id3_resp.status(), StatusCode::OK);
        assert!(
            big_id3_resp.bytes().await.is_err(),
            "deferred >2 MiB ID3v2 post-tag CUE sheet must abort stream"
        );

        let (_g_split_nul, split_nul_url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{}/split-nul-cue.mp3", id3_addr.port()),
                &HashMap::new(),
                None,
                false,
                &id3_trusted,
            )
            .await;
        let split_nul_resp = client.get(&split_nul_url).send().await.unwrap();
        assert_eq!(split_nul_resp.status(), StatusCode::FORBIDDEN);
        id3_handle.abort();

        proxy.shutdown().await;
        server.abort();
    }

    /// Serve `routes` (path with an optional query, content type, body; an empty type answers
    /// 503) and proxy the first one, granting `segment_query` and the server as a trusted origin.
    async fn proxied(
        routes: Vec<(&'static str, &'static str, Vec<u8>)>,
        segment_query: Option<&str>,
    ) -> (Arc<SsrfSafeProxy>, ProxyGrantGuard, String) {
        let first = routes[0].0;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().fallback(move |uri: axum::http::Uri| {
            let found = routes
                .iter()
                .find(|(path, ..)| path.split('?').next() == Some(uri.path()))
                .cloned();
            async move {
                match found {
                    Some((_, "", _)) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    Some(("/chunked", ct, body)) => {
                        let chunks = stream::iter([Ok::<_, std::io::Error>(body)]);
                        ([(CONTENT_TYPE, ct)], Body::from_stream(chunks)).into_response()
                    }
                    Some((_, ct, body)) => ([(CONTENT_TYPE, ct)], body).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let (guard, url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{port}{first}"),
                &HashMap::new(),
                segment_query.map(str::to_string),
                false,
                &[("127.0.0.1".to_string(), port)],
            )
            .await;
        (proxy, guard, url)
    }

    async fn serve(app: Router) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        port
    }

    /// Proxy `url`, which may be on this host, like everything it names.
    async fn register(proxy: &Arc<SsrfSafeProxy>, url: &str) -> (ProxyGrantGuard, String) {
        let headers = HashMap::new();
        proxy.register_guarded(url, &headers, None, true, &[]).await
    }

    /// The URLs in a playlist.
    fn listed(body: Vec<u8>) -> Vec<String> {
        let text = String::from_utf8(body).unwrap();
        let urls = text.lines().filter(|line| line.starts_with("http"));
        urls.map(str::to_string).collect()
    }

    #[tokio::test]
    async fn headers_go_to_other_origins_only_if_a_trusted_manifest_names_them() {
        let echo = || {
            Router::new().fallback(|headers: HeaderMap| async move {
                let body = format!("auth: {:?}", headers.get("x-auth"));
                ([(CONTENT_TYPE, "video/mp2t")], body)
            })
        };
        let other = serve(echo()).await;
        let list =
            format!("#EXTM3U\n#EXTINF:1,\nhttp://127.0.0.1:{other}/b.ts\n#EXTINF:1,\na.ts\n");
        let list = echo().route("/m.m3u8", any(|| async { list }));
        let port = serve(list).await;
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let headers = HashMap::from([("X-Auth".to_string(), "secret".to_string())]);
        let origins = [
            ("127.0.0.1".to_string(), port),
            ("127.0.0.1".to_string(), other),
        ];
        for trusted in [true, false] {
            let origins = if trusted { &origins[..] } else { &[] };
            let url = format!("http://127.0.0.1:{port}/m.m3u8");
            let (_guard, url) = proxy
                .register_guarded(&url, &headers, None, !trusted, origins)
                .await;
            let mut answers = Vec::new();
            for segment in listed(fetch(&url).await.1) {
                let answer = String::from_utf8(fetch(&segment).await.1).unwrap();
                answers.push(answer.contains("secret"));
            }
            assert_eq!(answers, [trusted, true]);
        }
    }

    #[tokio::test]
    async fn only_trusted_manifests_reach_trusted_origins() {
        let port = serve(Router::new().fallback(|| async { "x" })).await;
        let origins = vec![("127.0.0.1".to_string(), port)];
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let url = format!("http://127.0.0.1:{port}/m.m3u8");
        let (guard, _) = proxy
            .register_guarded(&url, &HashMap::new(), None, false, &origins)
            .await;
        let grant = proxy.state.store.read().await.grants[&guard.stream_id].clone();
        let list = format!("#EXTM3U\nhttp://127.0.0.1:{port}/a\n");
        for (trusted_manifest_source, expected) in [(true, true), (false, false)] {
            let ctx = RewriteContext {
                state: &proxy.state,
                stream_id: &guard.stream_id,
                grant: &grant,
                trusted_manifest_source,
                manifest_id: 0,
                rendition: Cell::new(None),
                representation_id: RefCell::new(None),
                url_bytes: Cell::new(0),
            };
            let base = url::Url::parse("https://cdn.example/m.m3u8").unwrap();
            assert_eq!(rewrite_manifest(&list, "", &base, &ctx).is_ok(), expected);
        }
    }

    #[tokio::test]
    async fn the_oldest_grant_is_revoked_when_there_are_too_many() {
        let port = serve(Router::new().fallback(|| async { vec![0u8; 8] })).await;
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let mut grants = Vec::new();
        for _ in 0..=MAX_GRANTS {
            grants.push(register(&proxy, &format!("http://127.0.0.1:{port}/a")).await);
        }
        assert_eq!(fetch(&grants[0].1).await.0, StatusCode::FORBIDDEN);
        assert_eq!(fetch(&grants[1].1).await.0, StatusCode::OK);
        assert_eq!(fetch(&grants[MAX_GRANTS].1).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn overlong_urls_are_refused() {
        let port = serve(Router::new().fallback(|uri: axum::http::Uri| async move {
            let segment = uri.query().unwrap_or("a").to_string();
            let segment = if uri.path() == "/long" {
                "b".repeat(9000)
            } else {
                segment
            };
            format!("#EXTM3U\n{segment}\n")
        }))
        .await;
        let proxy = SsrfSafeProxy::start().await.unwrap();
        for (path, status) in [
            ("/short".to_string(), StatusCode::OK),
            ("/long".to_string(), StatusCode::FORBIDDEN),
            (format!("/{}", "c".repeat(9000)), StatusCode::FORBIDDEN),
        ] {
            let url = format!("http://127.0.0.1:{port}{path}");
            let (_guard, url) = register(&proxy, &url).await;
            assert_eq!(fetch(&url).await.0, status, "{:.20}", path);
        }
    }

    #[tokio::test]
    async fn harmless_oddities_do_not_refuse_a_manifest() {
        const HLS: &str = "application/vnd.apple.mpegurl";
        for (path, mime, body, urls) in [
            (
                "/title.m3u8",
                HLS,
                "#EXTM3U\n\n# see uri=x\n#EXTINF:5,see uri=x\na.ts\n",
                1,
            ),
            (
                "/key.m3u8",
                HLS,
                "#EXTM3U\n#EXT-X-KEY:METHOD=NONE,URI=\"\"\n#EXTINF:5,\na.ts\n",
                1,
            ),
            (
                "/list.pls",
                "audio/x-scpls",
                "[playlist]\nFile1=a.mp3\nFile2=\n",
                1,
            ),
            (
                "/typed",
                "application/xml",
                "#EXTM3U\n#EXTINF:5,\na.ts\n",
                1,
            ),
            (
                "/zero.mpd",
                "application/dash+xml",
                "<MPD xmlns:xlink=\"http://www.w3.org/1999/xlink\"><Period \
                 xlink:href=\"urn:mpeg:dash:resolve-to-zero:2013\"/><BaseURL>a/</BaseURL></MPD>",
                1,
            ),
        ] {
            let routes = vec![(path, mime, body.as_bytes().to_vec())];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            let (status, body) = fetch(&url).await;
            let body = String::from_utf8(body).unwrap();
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert_eq!(
                body.matches("http://127.0.0.1:").count(),
                urls,
                "{path}: {body}"
            );
            assert!(!body.contains("# see") && !body.contains("\n\n"), "{body}");
            assert_eq!(
                body.contains("\n#EXTINF:5,see uri=x\n"),
                path == "/title.m3u8"
            );
        }
    }

    #[tokio::test]
    async fn bodies_that_are_no_usable_manifest_are_not_passed_on() {
        let text = |start: &str| {
            let mut body = start.as_bytes().to_vec();
            body.extend(b"s=some line\n".repeat(1000));
            body.extend(b"c=IN IP4 127.0.0.1\n");
            body
        };
        let pattern = "<MPD><Period><AdaptationSet><SegmentTemplate><SegmentTimeline>\
                       <Pattern id=\"1\"/></SegmentTimeline></SegmentTemplate>\
                       </AdaptationSet></Period></MPD>";
        for (path, mime, body, status) in [
            (
                "/session",
                "audio/mpeg",
                text("v=0\n"),
                StatusCode::FORBIDDEN,
            ),
            (
                "/captions",
                "application/octet-stream",
                text("WEBVTT\n"),
                StatusCode::OK,
            ),
            ("/empty", "text/plain", Vec::new(), StatusCode::BAD_GATEWAY),
            (
                "/empty.m3u8",
                "audio/mpegurl",
                b"\n".to_vec(),
                StatusCode::BAD_GATEWAY,
            ),
            (
                "/p.mpd",
                "application/dash+xml",
                pattern.into(),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (_proxy, _guard, url) = proxied(vec![(path, mime, body)], None).await;
            assert_eq!(fetch(&url).await.0, status, "{path}");
        }
    }

    #[tokio::test]
    async fn the_best_variant_comes_first_if_there_is_no_picture() {
        for (resolution, order) in [("", ["c", "b", "a"]), (",RESOLUTION=1x1", ["a", "b", "c"])] {
            let mut master = "#EXTM3U\n".to_string();
            for (name, bandwidth) in [("a", 64), ("b", 96), ("c", 128)] {
                master += &format!(
                    "#EXT-X-STREAM-INF:AVERAGE-BANDWIDTH=999,BANDWIDTH={bandwidth}{resolution}\n\
                     {name}{bandwidth}.m3u8\n"
                );
            }
            let routes = vec![("/m.m3u8", "audio/mpegurl", master.into_bytes())];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            let body = String::from_utf8(fetch(&url).await.1).unwrap();
            let lines: Vec<_> = body.lines().skip(1).collect();
            for (pair, name) in lines.chunks(2).zip(order) {
                let target = pair[1].split("%2F").last().unwrap();
                assert!(target.starts_with(name), "{body}");
                let bandwidth = target[1..].split('.').next().unwrap();
                assert!(
                    pair[0].contains(&format!(",BANDWIDTH={bandwidth}")),
                    "{body}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_number_template_keeps_its_query() {
        let mpd =
            "<MPD><Period><AdaptationSet><SegmentTemplate media=\"s$Number$.m4s?a=1&amp;b=2\"/>\
                   <Representation/></AdaptationSet></Period></MPD>";
        let routes = vec![("/m.mpd", "application/dash+xml", mpd.into())];
        let (_proxy, _guard, url) = proxied(routes, Some("sig=x")).await;
        let body = String::from_utf8(fetch(&url).await.1).unwrap();
        assert!(
            body.contains("%2Fs$Number$.m4s%3Fa%3D1%26b%3D2%26sig%3Dx,end"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn head_and_errors_say_only_what_holds_for_the_client() {
        let app = Router::new().fallback(|uri: axum::http::Uri| async move {
            match uri.path() {
                "/m.m3u8" => "#EXTM3U\na.ts\n".into_response(),
                "/a.mp3" => vec![0; 10].into_response(),
                _ => {
                    let status = StatusCode::RANGE_NOT_SATISFIABLE;
                    (status, [(CONTENT_RANGE, "bytes */10")], "secret").into_response()
                }
            }
        });
        let port = serve(app).await;
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let client = reqwest::Client::new();
        for (path, status, length, range) in [
            ("/m.m3u8", 200, None, None),
            ("/a.mp3", 200, Some("10"), None),
            ("/end", 416, Some("0"), Some("bytes */10")),
        ] {
            let (_guard, url) = register(&proxy, &format!("http://127.0.0.1:{port}{path}")).await;
            let reply = client.head(&url).send().await.unwrap();
            let header = |name| {
                reply
                    .headers()
                    .get(name)
                    .map(|value| value.to_str().unwrap())
            };
            assert_eq!(reply.status(), status, "{path}");
            assert_eq!(header(CONTENT_RANGE), range, "{path}");
            if path != "/end" {
                assert_eq!(header(CONTENT_LENGTH), length, "{path}");
            }
            if path == "/end" {
                let reply = client.get(&url).send().await.unwrap();
                assert_eq!(reply.headers()[CONTENT_RANGE], "bytes */10");
                assert_eq!(reply.text().await.unwrap(), "");
            }
        }
    }

    #[tokio::test]
    async fn a_segment_that_is_not_delivered_to_its_end_is_lost() {
        let app = Router::new().fallback(|uri: axum::http::Uri| async move {
            let part = |range: &'static str| {
                let range = [(CONTENT_RANGE, range)];
                (StatusCode::PARTIAL_CONTENT, range, vec![0; 100]).into_response()
            };
            match uri.path() {
                "/m.m3u8" => {
                    let list = "#EXTM3U\n#EXTINF:1,\nrest\n#EXTINF:1,\nshort\n#EXTINF:1,\n\
                                elsewhere\n#EXTINF:1,\nunknown\n#EXTINF:1,\nend\n";
                    list.into_response()
                }
                "/rest" => part("bytes 100-199/200"),
                "/short" => part("bytes 100-199/300"),
                "/elsewhere" => part("bytes 0-99/200"),
                "/unknown" => (StatusCode::PARTIAL_CONTENT, vec![0; 100]).into_response(),
                _ => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
            }
        });
        let port = serve(app).await;
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let (guard, url) = register(&proxy, &format!("http://127.0.0.1:{port}/m.m3u8")).await;
        let segments = listed(fetch(&url).await.1);
        for (segment, range, lost) in [
            (0, "bytes=100-", false),
            (1, "bytes=100-", true),
            (2, "bytes=100-", true),
            (3, "bytes=0-", true),
            // Nothing is left behind the end, but a segment with a range of its own has to exist.
            (4, "bytes=100-", false),
            (4, "bytes=100-199", true),
        ] {
            let request = reqwest::Client::new()
                .get(&segments[segment])
                .header(RANGE, range);
            let _ = request.send().await.unwrap().bytes().await;
            assert_eq!(guard.take_lost_segments(), lost, "{segment} {range}");
        }
    }

    #[test]
    fn gaps_found_while_probing_count_if_the_rendition_may_be_the_one_played() {
        let lost = |requests: &[(u64, SegmentTarget, bool)]| {
            let health = Arc::new(Mutex::new(SegmentHealth::default()));
            for &(id, target, delivered) in requests {
                let request = SegmentRequest {
                    health: Arc::clone(&health),
                    rendition: Rendition {
                        id,
                        open_ended: false,
                    },
                    target,
                };
                request.begin();
                if delivered {
                    request.delivered();
                } else {
                    request.failed();
                }
            }
            let lost = health.lock().unwrap().has_gap();
            lost
        };
        // The first of two short renditions was read whole while probing.
        assert!(lost(&[
            (1, 10, false),
            (1, 11, true),
            (2, 20, true),
            (2, 21, true)
        ]));
        // The client went on with the second one.
        assert!(!lost(&[(1, 10, false), (2, 20, true), (2, 21, true)]));
        // The playlist names segment 10 twice. It came only the second time.
        assert!(lost(&[(1, 10, false), (1, 11, true), (1, 10, true)]));
        assert!(!lost(&[(1, 10, false), (1, 10, true), (1, 11, true)]));
    }

    async fn fetch(url: &str) -> (StatusCode, Vec<u8>) {
        let resp = reqwest::get(url).await.unwrap();
        (resp.status(), resp.bytes().await.unwrap().to_vec())
    }

    /// The upstream URLs named by the proxy URLs in a rewritten manifest.
    fn targets(manifest: &[u8]) -> Vec<url::Url> {
        String::from_utf8_lossy(manifest)
            .split(['"', '\n', '<', '>'])
            .filter_map(|part| url::Url::parse(part).ok())
            .filter_map(|u| parse_query(u.query()?).remove("u"))
            .map(|target| url::Url::parse(&target).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn mpd_hidden_from_the_sniffer_or_the_rewriter_is_not_passed_through() {
        let restricted = "http://169.254.169.254/x.m4a";
        let padded = format!(
            "<?x {}?><MPD><BaseURL>{restricted}</BaseURL></MPD>",
            "a".repeat(5000)
        );
        let nested = format!("<MPD><BaseURL><x>{restricted}</x></BaseURL></MPD>");
        let shifted = format!(
            "<?xml version=\"1.0\" encoding=\"ISO-2022-JP\"?><!--\x1b(B{}--><MPD><BaseURL>{restricted}</BaseURL></MPD>",
            "a".repeat(5000)
        );
        for (path, content_type, body) in [
            ("/padded", "application/octet-stream", padded),
            ("/shifted", "application/octet-stream", shifted),
            ("/nested.mpd", "application/dash+xml", nested),
        ] {
            let (_proxy, _guard, url) =
                proxied(vec![(path, content_type, body.into_bytes())], None).await;
            assert_eq!(fetch(&url).await.0, StatusCode::FORBIDDEN, "{path}");
        }
    }

    #[tokio::test]
    async fn inherited_segment_template_resolves_against_each_representation() {
        let mpd = r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"><Period><AdaptationSet>
            <SegmentTemplate media="$Number$.m4s" initialization="init.mp4" timescale="1"/>
            <Representation id="a"><BaseURL>lo/</BaseURL></Representation>
            <Representation id="b"><BaseURL>hi/</BaseURL><SegmentTemplate media="own.m4s"/></Representation>
            </AdaptationSet></Period></MPD>"#;
        let (_proxy, _guard, url) =
            proxied(vec![("/d/m.mpd", "application/dash+xml", mpd.into())], None).await;
        let (status, body) = fetch(&url).await;
        assert_eq!(status, StatusCode::OK);

        let mut xot = xot::Xot::new();
        let root = xot.parse(std::str::from_utf8(&body).unwrap()).unwrap();
        let mut seen = Vec::new();
        for node in xot.descendants(root).collect::<Vec<_>>() {
            if element_local_name(&xot, node) != "representation" {
                continue;
            }
            let template = segment_template_child(&xot, node).unwrap();
            for (_, value) in xot.attributes(template).iter() {
                seen.push(targets(value.as_bytes())[0].path().to_string());
            }
        }
        seen.sort();
        assert_eq!(
            seen,
            [
                "/d/hi/init.mp4",
                "/d/hi/own.m4s",
                "/d/lo/$Number$.m4s",
                "/d/lo/init.mp4"
            ]
        );
    }

    #[tokio::test]
    async fn manifest_rewriting_has_a_bounded_output() {
        let path: &str = format!("/{}/list.m3u8", "d".repeat(2000)).leak();
        for (head, line) in [
            ("#EXTM3U", "a"),
            ("#EXTM3U", "#EXT-X-MAP:URI=\"a\""),
            ("[playlist]", "File1=a"),
        ] {
            let body = format!("{head}\n{}", format!("{line}\n").repeat(20_000)).into_bytes();
            let routes = vec![(path, "application/vnd.apple.mpegurl", body)];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            assert_eq!(fetch(&url).await.0, StatusCode::FORBIDDEN, "{line}");
        }
    }

    #[tokio::test]
    async fn text_plain_is_a_manifest_only_if_it_reads_as_text() {
        let audio = [&[0xFF, 0xF1, 0x50, 0x80, 0x01, 0x00], &[0xAB; 9000][..]].concat();
        let routes = vec![("/a.aac", "text/plain", audio.clone())];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        assert_eq!(fetch(&url).await, (StatusCode::OK, audio));

        let routes = vec![(
            "/list",
            "text/plain; charset=utf-8",
            b"segment-one-of-two.ts\n".to_vec(),
        )];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        assert_eq!(
            targets(&fetch(&url).await.1)[0].path(),
            "/segment-one-of-two.ts"
        );
    }

    #[tokio::test]
    async fn segment_query_skips_key_urls_and_proxy_urls_keep_the_extension() {
        let playlist = "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"k.bin\"\n\
            #EXT-X-MAP:URI=\"init.mp4\"\nseg.ts?a=1\n";
        let (_proxy, _guard, url) = proxied(
            vec![("/m.m3u8", "application/vnd.apple.mpegurl", playlist.into())],
            Some("tok=1"),
        )
        .await;
        // Its arguments are visible to every user of this machine.
        assert!(url.ends_with("/media.m3u8?end"), "{url}");
        let (_, body) = fetch(&url).await;
        let queries: Vec<_> = targets(&body)
            .iter()
            .map(|u| u.query().map(str::to_string))
            .collect();
        assert_eq!(
            queries,
            [
                None,
                Some("tok=1".to_string()),
                Some("a=1&tok=1".to_string())
            ]
        );
        assert!(String::from_utf8(body).unwrap().contains("/media.ts?u="));
    }

    #[tokio::test]
    async fn a_failed_segment_is_lost_unless_it_may_be_past_the_end() {
        let playlist = b"#EXTM3U\n#EXTINF:1,\ngone.ts\n#EXTINF:1,\ngood.ts\n#EXTINF:1,\nbad.ts\n\
              #EXTINF:1,\npage.ts\n"
            .to_vec();
        let (_proxy, guard, url) = proxied(
            vec![
                ("/m.m3u8", "application/vnd.apple.mpegurl", playlist),
                ("/bad.ts", "", Vec::new()),
                (
                    "/page.ts",
                    "text/html",
                    b"<html><p>Not found</html>".to_vec(),
                ),
                ("/good.ts", "video/mp2t", vec![0x47, 0, 1, 2]),
            ],
            None,
        )
        .await;
        let manifest = String::from_utf8(fetch(&url).await.1).unwrap();
        let segments: Vec<&str> = manifest.lines().filter(|l| l.starts_with("http")).collect();
        let ranged = |url: &str, range: &'static str| {
            let request = reqwest::Client::new().get(url).header(RANGE, range);
            async move { request.send().await.unwrap().bytes().await.unwrap() }
        };
        ranged(segments[0], "bytes=0-9").await;
        ranged(segments[0], "bytes=10-19").await;
        assert!(guard.take_lost_segments(), "byte-range segments");
        for (order, listed, open_ended) in [
            (&[1, 2][..], true, true),
            (&[1, 0], true, false),
            (&[0, 0], true, false),
            (&[0, 1], true, true),
            (&[1, 1], false, false),
        ] {
            for (parameter, lost) in [("?r=", listed), ("?t=", open_ended)] {
                for &index in order {
                    fetch(&segments[index].replace("?r=", parameter)).await;
                }
                assert_eq!(guard.take_lost_segments(), lost, "{parameter} {order:?}");
            }
        }
        // An HTML page in place of the segment after the last one.
        for (parameter, lost) in [("?r=", true), ("?t=", false)] {
            fetch(&segments[1].replace("?r=", parameter)).await;
            fetch(&segments[3].replace("?r=", parameter)).await;
            assert_eq!(guard.take_lost_segments(), lost, "{parameter}");
        }
        // A label of more than 63 characters cannot be looked up.
        let (path, _) = segments[1].split_once('?').unwrap();
        let target = format!("http://{}.test/x.ts", "a".repeat(64));
        fetch(&format!("{path}?t=1,u={target},end")).await;
        assert!(guard.take_lost_segments(), "failed lookup");
        assert!(!guard.take_lost_segments());
    }

    #[tokio::test]
    async fn a_long_playlist_from_the_player_bridge_is_accepted() {
        let segment = format!("#EXTINF:6.0,\nhttps://cdn.example/{}.ts\n", "a".repeat(110));
        for (count, status) in [(14_400, StatusCode::OK), (80_000, StatusCode::FORBIDDEN)] {
            let playlist = format!("#EXTM3U\n{}", segment.repeat(count)).into_bytes();
            let routes = vec![("/long.m3u8", "application/vnd.apple.mpegurl", playlist)];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            assert_eq!(fetch(&url).await.0, status, "{count} segments");
        }
    }

    #[tokio::test]
    async fn the_preferred_audio_comes_first() {
        let set = |id: &str, role: &str| {
            format!(
                "<AdaptationSet><Representation id=\"{id}1\" bandwidth=\"64000\"/>\
                 <Representation id=\"{id}2\" bandwidth=\"128000\"/>{role}</AdaptationSet>"
            )
        };
        let alternate = set("b", "<Role value=\"alternate\"/>");
        let mpd = format!(
            "<MPD><Period>{}{alternate}{}</Period></MPD>",
            set("a", ""),
            set("c", "<Role value=\"main\"/>")
        );
        let media = |name: &str, default: &str| {
            format!("#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"g\",NAME=\"{name}\",DEFAULT={default}\n")
        };
        let master = format!(
            "#EXTM3U\n{}{}{}#EXT-X-STREAM-INF:BANDWIDTH=1,AUDIO=\"g\"\nv.m3u8\n",
            media("a", "NO"),
            media("b", "NO"),
            media("c", "YES")
        );
        let hls = "application/vnd.apple.mpegurl";
        for (path, content_type, body, marker, order) in [
            (
                "/m.mpd",
                "application/dash+xml",
                mpd,
                " id=\"",
                "c2 c1 a2 a1 b2 b1",
            ),
            ("/m.m3u8", hls, master, "NAME=\"", "c a b"),
        ] {
            let routes = vec![(path, content_type, body.into_bytes())];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            let rewritten = String::from_utf8(fetch(&url).await.1).unwrap();
            let names: Vec<_> = rewritten
                .split(marker)
                .skip(1)
                .map(|rest| rest.split('"').next().unwrap())
                .collect();
            assert_eq!(names.join(" "), order, "{rewritten}");
            if path == "/m.m3u8" {
                // A default without a `URI` is in the variant stream, so that comes first too.
                assert!(rewritten.find("v.m3u8") < rewritten.find("NAME=\"a\""));
            }
        }
    }

    #[tokio::test]
    async fn a_manifest_with_several_periods_is_refused_on_request() {
        let media = "<Period><AdaptationSet/></Period>";
        for (periods, status) in [
            (media.to_string(), StatusCode::OK),
            (format!("<Period/>{media}"), StatusCode::OK),
            (format!("{media}{media}"), StatusCode::FORBIDDEN),
        ] {
            let body = format!("<MPD>{periods}</MPD>").into_bytes();
            let routes = vec![("/m.mpd", "application/dash+xml", body)];
            let (_proxy, guard, url) = proxied(routes, None).await;
            assert_eq!(fetch(&url).await.0, StatusCode::OK, "{periods}");
            guard.single_audio_stream(AudioStream::Saved);
            assert_eq!(fetch(&url).await.0, status, "{periods}");
            let reason = guard.refused().map(|reason| reason.to_string());
            let expected =
                (status != StatusCode::OK).then_some("DASH manifest with several Periods");
            assert_eq!(reason.as_deref(), expected);
        }
    }

    #[tokio::test]
    async fn a_live_manifest_may_have_several_periods_even_at_its_end() {
        let live = Arc::new(AtomicBool::new(true));
        let is_live = Arc::clone(&live);
        let app = Router::new().fallback(move || {
            let kind = if is_live.load(Ordering::Relaxed) {
                "dynamic"
            } else {
                "static"
            };
            let audio = "<Period><AdaptationSet contentType=\"audio\"/></Period>";
            let body = format!("<MPD type=\"{kind}\">{audio}{audio}</MPD>");
            async { ([(CONTENT_TYPE, "application/dash+xml")], body) }
        });
        let port = serve(app).await;
        let proxy = SsrfSafeProxy::start().await.unwrap();
        for (stream, starts_live, statuses) in [
            (AudioStream::Played, true, [200, 200]),
            (AudioStream::Played, false, [403, 403]),
            (AudioStream::Saved, true, [403, 403]),
        ] {
            let (guard, url) = register(&proxy, &format!("http://127.0.0.1:{port}/m")).await;
            guard.single_audio_stream(stream);
            for (is_live, status) in [starts_live, false].into_iter().zip(statuses) {
                live.store(is_live, Ordering::Relaxed);
                assert_eq!(fetch(&url).await.0, status, "{stream:?} {starts_live}");
            }
        }
    }

    #[tokio::test]
    async fn audio_is_recognised_wherever_it_is_declared() {
        let video =
            "<AdaptationSet contentType=\"video\"><Representation id=\"v\"/></AdaptationSet>";
        for audio in [
            "<AdaptationSet><Representation id=\"a\" mimeType=\"audio/mp4\"/>\
             <Representation id=\"b\" mimeType=\"audio/mp4\"/></AdaptationSet>",
            "<AdaptationSet contentType=\"Audio\"><Representation id=\"a\"/></AdaptationSet>",
            "<AdaptationSet><ContentComponent contentType=\"audio\"/>\
             <Representation id=\"a\"/><Representation id=\"b\"/></AdaptationSet>",
        ] {
            // The Period without audio does not count.
            let mpd = format!("<MPD><Period>{video}</Period><Period>{video}{audio}</Period></MPD>");
            let routes = vec![("/m.mpd", "application/dash+xml", mpd.into_bytes())];
            let (_proxy, guard, url) = proxied(routes, None).await;
            guard.single_audio_stream(AudioStream::Saved);
            let rewritten = String::from_utf8(fetch(&url).await.1).unwrap();
            assert_eq!(rewritten.matches("id=\"v\"").count(), 1, "{rewritten}");
            assert_eq!(rewritten.matches("id=\"a\"").count(), 1, "{rewritten}");
            assert!(!rewritten.contains("id=\"b\""), "{rewritten}");
        }
    }

    #[tokio::test]
    async fn only_the_first_audio_representation_is_kept_on_request() {
        let set = |kind: &str, ids: [&str; 2]| {
            format!(
                "<AdaptationSet mimeType=\"{kind}/mp4\"><Representation id=\"{}\"/>\
                 <Representation id=\"{}\"/></AdaptationSet>",
                ids[0], ids[1]
            )
        };
        let video = set("video", ["v1", "v2"]);
        let audio = set("audio", ["a1", "a2"]) + &set("audio", ["b1", "b2"]);
        for (sets, kept) in [
            (format!("{video}{audio}"), vec!["a1"]),
            (video.clone(), vec!["v1", "v2"]),
        ] {
            let body = format!("<MPD><Period>{sets}</Period></MPD>").into_bytes();
            let routes = vec![("/m.mpd", "application/dash+xml", body)];
            let (_proxy, guard, url) = proxied(routes, None).await;
            guard.single_audio_stream(AudioStream::Saved);
            let rewritten = String::from_utf8(fetch(&url).await.1).unwrap();
            let ids: Vec<_> = rewritten
                .split(" id=\"")
                .skip(1)
                .map(|rest| rest.split('"').next().unwrap())
                .collect();
            assert_eq!(ids, kept, "{rewritten}");
        }
    }

    #[tokio::test]
    async fn gaps_in_a_rendition_the_client_dropped_do_not_count() {
        let (_proxy, guard, url) = proxied(
            vec![
                (
                    "/m.m3u8",
                    "application/vnd.apple.mpegurl",
                    b"#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=3\n/gone?v=1\n\
                      #EXT-X-STREAM-INF:BANDWIDTH=2\n/a.m3u8\n\
                      #EXT-X-STREAM-INF:BANDWIDTH=1\n/b.m3u8\n"
                        .to_vec(),
                ),
                (
                    "/a.m3u8",
                    "application/vnd.apple.mpegurl",
                    b"#EXTM3U\n#EXTINF:1,\nbad.ts\n#EXTINF:1,\na.ts\n".to_vec(),
                ),
                (
                    "/b.m3u8",
                    "application/vnd.apple.mpegurl",
                    b"#EXTM3U\n#EXTINF:1,\nb.ts\n#EXTINF:1,\nb.ts?2\n#EXTINF:1,\nb.ts?3\n".to_vec(),
                ),
                (
                    "/bad.ts",
                    "text/html",
                    b"<html><body>gone</body></html>".to_vec(),
                ),
                ("/a.ts", "video/mp2t", vec![0x47, 0, 1, 2]),
                ("/b.ts", "video/mp2t", vec![0x47, 0, 1, 2]),
            ],
            None,
        )
        .await;
        let urls = |body: Vec<u8>| -> Vec<String> {
            String::from_utf8(body)
                .unwrap()
                .lines()
                .filter(|l| l.starts_with("http"))
                .map(str::to_string)
                .collect()
        };
        let variants = urls(fetch(&url).await.1);
        assert_eq!(fetch(&variants[0]).await.0, StatusCode::NOT_FOUND);
        let a = urls(fetch(&variants[1]).await.1);
        let b = urls(fetch(&variants[2]).await.1);
        for segment in [&a[0], &a[1], &b[0], &b[1], &b[2]] {
            fetch(segment).await;
        }
        assert!(!guard.take_lost_segments());
        for segment in [&b[0], &a[0], &a[1]] {
            fetch(segment).await;
        }
        assert!(guard.take_lost_segments());
    }

    #[tokio::test]
    async fn dash_rewriting_does_not_multiply_long_urls() {
        let long = "x".repeat(1024 * 1024);
        let template = format!(
            "<AdaptationSet><SegmentTemplate media=\"{}\"/>",
            &long[..8000]
        );
        let siblings = "<a/>".repeat(100_000);
        let blank = format!("<SegmentTemplate media=\"{}\"/>", " ".repeat(1024 * 1024));
        let representations = "<Representation/>".repeat(40);
        let bases = "<a><BaseURL>b/</BaseURL></a>".repeat(5000);
        for (name, body, status) in [
            (
                "template",
                format!("<MPD>{template}{siblings}</AdaptationSet></MPD>"),
                StatusCode::OK,
            ),
            (
                "base",
                format!("<MPD><BaseURL>{long}</BaseURL></MPD>"),
                StatusCode::FORBIDDEN,
            ),
            (
                "representations",
                format!("<MPD><Period>{blank}{representations}</Period></MPD>"),
                StatusCode::FORBIDDEN,
            ),
            (
                "bases",
                format!("<MPD><BaseURL>{}/</BaseURL>{bases}</MPD>", &long[..8000]),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let routes = vec![("/m.mpd", "application/dash+xml", body.into_bytes())];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            assert_eq!(fetch(&url).await.0, status, "{name}");
        }
    }

    #[tokio::test]
    async fn padding_cannot_end_the_sniff_window_inside_a_manifest_tag() {
        let mpd = "<!--aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa--><MPD><BaseURL><x/></BaseURL></MPD>";
        for (padding, visible) in [(4093, 3), (4080, 16), (4096, 0), (5000, 2)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = sock.read(&mut [0u8; 2048]).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nConnection: close\r\n\r\n{}{}",
                    " ".repeat(padding),
                    &mpd[..visible]
                );
                let _ = sock.write_all(head.as_bytes()).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = sock.write_all(&mpd.as_bytes()[visible..]).await;
            });
            let proxy = SsrfSafeProxy::start().await.unwrap();
            let (_guard, url) = proxy
                .register_guarded(
                    &format!("http://127.0.0.1:{port}/a"),
                    &HashMap::new(),
                    None,
                    true,
                    &[],
                )
                .await;
            let (status, body) = fetch(&url).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{padding}+{visible}: {}",
                body.len()
            );
        }
    }

    #[tokio::test]
    async fn rewritten_mpd_does_not_keep_an_encoding_the_rewriter_ignored() {
        // Decoded as UTF-7, the text would contain a second BaseURL.
        let body = "<?xml version=\"1.0\" encoding=\"UTF-7\"?><MPD>+ADw-BaseURL+AD4-</MPD>";
        let routes = vec![("/m.mpd", "application/dash+xml", body.into())];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        let (_, body) = fetch(&url).await;
        assert!(!String::from_utf8(body).unwrap().contains("encoding"));
    }

    #[tokio::test]
    async fn hls_urls_ffmpeg_would_find_are_rewritten_or_refused() {
        let evil = "http://169.254.169.254/x";
        for body in [
            format!("#EXTM3U\n#EXTINF:1,\n#x\0{evil}\n"),
            format!("#EXTM3U\n#EXT-X-MAP:BYTERANGE=\"1@0\"URI=\"{evil}\"\n"),
            format!("#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,\x0BURI=\"{evil}\"\n"),
            format!("#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,\x0CURI=\"{evil}\"\n"),
        ] {
            let routes = vec![(
                "/m.m3u8",
                "application/vnd.apple.mpegurl",
                body.clone().into_bytes(),
            )];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            assert_eq!(fetch(&url).await.0, StatusCode::FORBIDDEN, "{body:?}");
        }
    }

    #[tokio::test]
    async fn keys_and_media_that_resemble_a_manifest_are_passed_through() {
        let audio = [b"<", &[0x00, 0xAB, 0x7F][..], &[0xAB; 9000][..]].concat();
        let segment = [&[0x47, 0x00][..], b"<mPD#EXTM3U", &[0xAB; 9000][..]].concat();
        let flac = b"fLaC\0\0\0\x22CUESHEET=TITLE \"x\"\r\nFILE \"album.wav\" WAVE\r\n".to_vec();
        for (content_type, body) in [
            ("application/octet-stream", b"<abcdefghijklmno".to_vec()),
            ("application/octet-stream", audio),
            ("video/mp2t", segment),
            ("text/plain", b"0123456789abcdef".to_vec()),
            ("audio/flac", flac),
        ] {
            let routes = vec![("/k", content_type, body.clone())];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            assert_eq!(fetch(&url).await, (StatusCode::OK, body));
        }
    }

    #[tokio::test]
    async fn the_body_of_an_error_is_not_passed_on() {
        for (upstream, expected) in [(700, 502), (404, 404), (503, 503)] {
            let status = StatusCode::from_u16(upstream).unwrap();
            let app = Router::new().fallback(move || async move { (status, "<MPD></MPD>") });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move { axum::serve(listener, app).await });

            let proxy = SsrfSafeProxy::start().await.unwrap();
            let target = format!("http://127.0.0.1:{port}/a.mpd");
            let (_guard, url) = proxy
                .register_guarded(&target, &HashMap::new(), None, true, &[])
                .await;
            let (status, body) = fetch(&url).await;
            assert_eq!((status.as_u16(), body.len()), (expected, 0));
        }
    }

    #[tokio::test]
    async fn playlists_only_mpv_reads_cannot_bypass_the_proxy() {
        let target = "http://127.0.0.1:1/x";
        for body in [
            format!("[Reference]\nRef1={target}\n"),
            format!("[InternetShortcut]\nURL={target}\n"),
        ] {
            for content_type in ["audio/mpeg", "audio/x-scpls"] {
                let routes = vec![("/a", content_type, body.clone().into_bytes())];
                let (_proxy, _guard, url) = proxied(routes, None).await;
                assert_eq!(fetch(&url).await.0, StatusCode::FORBIDDEN, "{body}");
            }
        }

        let playlist: Vec<u16> = format!("\u{FEFF}\n#EXTM3U\n{target}\n")
            .encode_utf16()
            .collect();
        for bytes in [u16::to_le_bytes, u16::to_be_bytes] {
            let body: Vec<u8> = playlist.iter().flat_map(|&unit| bytes(unit)).collect();
            assert!((1..18).all(|len| should_continue_sniffing(&body[..len])));
            let routes = vec![("/a", "audio/mpeg", body)];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            assert_eq!(fetch(&url).await.0, StatusCode::FORBIDDEN);
        }

        let body = format!("#EXTM3U\n{target}\n").into_bytes();
        let (_proxy, _guard, url) = proxied(vec![("/a", "audio/x-scpls", body)], None).await;
        assert_eq!(fetch(&url).await.0, StatusCode::FORBIDDEN);

        // `mpv` would read the second line as an entry of an M3U playlist.
        for (body, expected) in [
            (format!("[playlist]\r{target}\rFile1=a\r"), "audio/x-scpls"),
            (format!("<MPD>\n{target}\n</MPD>"), "application/dash+xml"),
        ] {
            let routes = vec![("/a", "audio/x-mpegurl", body.into_bytes())];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            let response = reqwest::get(&url).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[CONTENT_TYPE], expected);
        }

        // `mpv` takes the extension from the end of the whole URL.
        let routes = vec![("/a.m3u8", "audio/x-mpegurl", b"song".to_vec())];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        assert!(!url.rsplit('.').next().unwrap().ends_with("m3u8"), "{url}");
        let body = String::from_utf8(fetch(&url).await.1).unwrap();
        let (header, entry) = body.split_once('\n').unwrap();
        assert_eq!(header, "#EXTM3U");
        assert!(
            entry.contains("/media?u=") && entry.ends_with(",end"),
            "{entry}"
        );
    }

    /// Serves a two-segment playlist. The body of `broken.ts` breaks off once `gate` opens.
    async fn segment_server(gate: Arc<tokio::sync::Notify>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let gate = Arc::clone(&gate);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap();
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body: &[u8] = if request.contains(".m3u8") {
                        b"#EXTM3U\n#EXTINF:1,\nbroken.ts\n#EXTINF:1,\nok.ts\n"
                    } else {
                        &[0; 3 * SNIFF_WINDOW_BYTES]
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    sock.write_all(head.as_bytes()).await.unwrap();
                    if request.contains("broken") {
                        sock.write_all(&body[..2 * SNIFF_WINDOW_BYTES])
                            .await
                            .unwrap();
                        gate.notified().await;
                    } else {
                        sock.write_all(body).await.unwrap();
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn a_segment_that_breaks_off_is_lost_whenever_that_happens() {
        for prefetch in [false, true] {
            let gate = Arc::new(tokio::sync::Notify::new());
            let port = segment_server(Arc::clone(&gate)).await;
            let proxy = SsrfSafeProxy::start().await.unwrap();
            let (guard, url) = proxy
                .register_guarded(
                    &format!("http://127.0.0.1:{port}/m.m3u8"),
                    &HashMap::new(),
                    None,
                    true,
                    &[],
                )
                .await;
            let manifest = String::from_utf8(fetch(&url).await.1).unwrap();
            let segments: Vec<&str> = manifest.lines().filter(|l| l.starts_with("http")).collect();
            let broken = reqwest::get(segments[0]).await.unwrap();
            if prefetch {
                fetch(segments[1]).await;
            }
            gate.notify_one();
            assert!(broken.bytes().await.is_err());
            assert!(guard.take_lost_segments(), "prefetch: {prefetch}");
        }
    }

    #[tokio::test]
    async fn manifest_behind_several_id3_tags_is_refused() {
        let tag = |size: usize| {
            let mut tag = b"ID3\x03\x01\x01".to_vec();
            tag.extend([21, 14, 7, 0].map(|shift| (size >> shift) as u8 & 0x7F));
            tag.resize(10 + size, b'a');
            tag
        };
        let mpd = b"<MPD><BaseURL>http://169.254.169.254/x</BaseURL></MPD>";
        for sizes in [&[0, 5000][..], &[0, 3_000_000], &[3_000_000, 5000]] {
            let mut body: Vec<u8> = sizes.iter().flat_map(|&size| tag(size)).collect();
            body.extend(mpd);
            let routes = vec![("/a", "application/octet-stream", body)];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            let refused = match reqwest::get(&url).await.unwrap() {
                resp if resp.status() == StatusCode::FORBIDDEN => true,
                resp => resp.bytes().await.is_err(),
            };
            assert!(refused, "{sizes:?}");
        }
        // The tag declares a footer: `ffmpeg` may start to read before or after the ten
        // bytes in its place.
        let padded_mpd = |junk: &[u8]| {
            let comment = [b"<!--aaaaaa", &[b'a'; 5000][..], b"-->"].concat();
            [junk, &comment, mpd].concat()
        };
        let footer = b"3DI\x04\x00\x10\x00\x00\x00\x14";
        for (version, tail) in [
            (3, padded_mpd(b"")),
            (4, padded_mpd(b"")),
            (4, padded_mpd(b"\x00123456789")),
            (4, padded_mpd(footer)),
            // Another tag in place of the footer.
            (4, [&tag(mpd.len())[..10], mpd].concat()),
        ] {
            for size in [20, 3_000_000] {
                let mut body = tag(size);
                (body[3], body[5]) = (version, 0x10);
                body.extend(&tail);
                let routes = vec![("/a", "application/octet-stream", body)];
                let (_proxy, _guard, url) = proxied(routes, None).await;
                let refused = match reqwest::get(&url).await.unwrap() {
                    resp if resp.status() == StatusCode::FORBIDDEN => true,
                    resp => resp.bytes().await.is_err(),
                };
                assert!(refused, "v{version}, {size}, {:?}", &tail[..10]);
            }
        }
        let mut with_footer = tag(300);
        (with_footer[3], with_footer[5]) = (4, 0x10);
        with_footer.extend(footer);
        for tags in [
            [tag(100), tag(200)].concat(),
            [tag(3_000_000), tag(200), with_footer.clone()].concat(),
            [with_footer, tag(3_000_000)].concat(),
        ] {
            let audio = [&tags[..], &[0xFF, 0xFB, 0x90, 0x00]].concat();
            let routes = vec![("/a", "audio/mpeg", audio.clone())];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            assert!(fetch(&url).await == (StatusCode::OK, audio));
        }
    }

    #[tokio::test]
    async fn a_body_that_ends_inside_its_id3_tag_is_refused() {
        let mpd = b"<MPD><BaseURL>http://169.254.169.254/x</BaseURL></MPD>";
        for (path, size, padding) in [
            ("/a", [0, 0, 0x7F, 0x7F], 0),
            ("/a", [0x7F; 4], 0),
            ("/a", [0x7F; 4], 3_000_000),
            ("/chunked", [0x7F; 4], 0),
            ("/chunked", [0x7F; 4], 3_000_000),
        ] {
            let body = [b"ID3\x05\x01\x01", &size[..], mpd, &vec![b' '; padding]].concat();
            let routes = vec![(path, "application/octet-stream", body)];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            let refused = match reqwest::get(&url).await.unwrap() {
                resp if resp.status() == StatusCode::FORBIDDEN => true,
                resp => resp.bytes().await.is_err(),
            };
            assert!(refused, "{path} {size:?} {padding}");

            // The end of the body fits the tag, but not the footer it declares.
            let len = mpd.len() + padding;
            let size = [21, 14, 7, 0].map(|shift| (len >> shift) as u8 & 0x7F);
            let body = [b"ID3\x04\x00\x10", &size[..], mpd, &vec![b' '; padding]].concat();
            let routes = vec![(path, "application/octet-stream", body)];
            let (_proxy, _guard, footer_url) = proxied(routes, None).await;
            let refused = match reqwest::get(&footer_url).await.unwrap() {
                resp if resp.status() == StatusCode::FORBIDDEN => true,
                resp => resp.bytes().await.is_err(),
            };
            assert!(refused, "{path} {padding}, footer");

            // A client that asks for the start of a file gets it, but not as a segment.
            for (segment, status) in [("", StatusCode::OK), ("&r=1", StatusCode::FORBIDDEN)] {
                if padding > 0 {
                    continue;
                }
                let resp = reqwest::Client::new()
                    .get(format!("{url}{segment}"))
                    .header(RANGE, "bytes=0-99")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), status, "{size:?} {segment}");
            }
        }
    }

    #[test]
    fn a_lost_segment_is_cleared_only_by_a_retry_that_works() {
        let health = Arc::new(Mutex::new(SegmentHealth::default()));
        let guard = ProxyGrantGuard {
            proxy: None,
            stream_id: String::new(),
            segments: Arc::clone(&health),
            audio_stream: Arc::default(),
            refused: Arc::default(),
            answered: Arc::default(),
        };
        let request = |target| SegmentRequest {
            health: Arc::clone(&health),
            rendition: Rendition {
                id: 1,
                open_ended: true,
            },
            target,
        };
        request(1).begin();
        request(1).failed();
        request(1).begin();
        assert!(guard.take_lost_segments(), "the retry failed");

        request(1).begin();
        request(1).failed();
        request(1).begin();
        request(1).delivered();
        request(2).begin();
        assert!(!guard.take_lost_segments(), "nothing follows segment 2");

        for target in 0..5000 {
            request(target).begin();
        }
        let kept = health.lock().unwrap().renditions[&1].missing.len();
        assert_eq!(kept, MAX_MISSING_SEGMENTS);
        assert!(guard.take_lost_segments());
    }

    #[tokio::test]
    async fn only_duration_based_dash_segments_may_be_past_the_end() {
        for (segments, parameter) in [
            (
                r#"<SegmentTemplate duration="1" media="$Number$.m4s"/>"#,
                "?t=",
            ),
            (
                r#"<SegmentTemplate media="$Time$.m4s"><SegmentTimeline><S d="1" r="-1"/></SegmentTimeline></SegmentTemplate>"#,
                "?t=",
            ),
            (
                r#"<SegmentTemplate media="$Time$.m4s"><SegmentTimeline>
<S d="1" r="3"/>
</SegmentTimeline></SegmentTemplate>"#,
                "?r=",
            ),
            (
                r#"<SegmentList><SegmentURL media="1.m4s"/></SegmentList>"#,
                "?r=",
            ),
        ] {
            let mpd = format!(
                "<MPD><Period><AdaptationSet><SegmentTemplate media=\"a\"><SegmentTimeline/>\
                 </SegmentTemplate></AdaptationSet><AdaptationSet><Representation>{segments}\
                 </Representation></AdaptationSet></Period></MPD>"
            );
            let routes = vec![("/m.mpd", "application/dash+xml", mpd.into())];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            let body = String::from_utf8(fetch(&url).await.1).unwrap();
            assert!(body.contains(&format!("/media.m4s{parameter}")), "{body}");
        }
    }

    #[tokio::test]
    async fn a_segment_the_client_gives_up_on_is_lost() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            // Never answers.
            let mut open = Vec::new();
            loop {
                open.push(listener.accept().await.unwrap());
            }
        });
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let (guard, url) = proxy
            .register_guarded(
                &format!("http://127.0.0.1:{port}/a.ts"),
                &HashMap::new(),
                None,
                true,
                &[],
            )
            .await;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(300))
            .build()
            .unwrap();
        // Also the last one of a rendition that may ask for one too many.
        for rendition in ["r=1", "t=1"] {
            let segment = url.replace("?end", &format!("?{rendition},end"));
            assert!(client.get(segment).send().await.is_err());
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(guard.take_lost_segments(), "{rendition}");
        }
    }

    #[tokio::test]
    async fn xml_that_is_slow_to_parse_is_refused() {
        let nested = [
            "<MPD>",
            &"<a>".repeat(30_000),
            &"</a>".repeat(30_000),
            "</MPD>",
        ]
        .concat();
        let mut wide = b"<MPD".to_vec();
        for i in 0..60_000 {
            wide.extend(format!(" a{i}=''").bytes());
        }
        wide.extend(b"/>");
        for body in [nested.into_bytes(), wide] {
            let (_proxy, _guard, url) =
                proxied(vec![("/m.mpd", "application/dash+xml", body)], None).await;
            // Quadratic work takes minutes. Other tests share the two rewriting slots.
            let fetched = tokio::time::timeout(Duration::from_secs(30), fetch(&url)).await;
            assert_eq!(fetched.unwrap().0, StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn an_xml_error_does_not_quote_a_signed_url() {
        for url in ["http://h/a?x=1&sig=MARKER", "http://h/a?x=1&sig=MARKER;"] {
            let mpd = format!("<MPD><BaseURL>{url}</BaseURL></MPD>").into_bytes();
            let routes = vec![("/m.mpd", "application/dash+xml", mpd)];
            let (_proxy, guard, url) = proxied(routes, None).await;
            let (status, body) = fetch(&url).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(!String::from_utf8(body).unwrap().contains("MARKER"));
            assert!(!guard.refused().unwrap().to_string().contains("MARKER"));
        }
    }

    #[tokio::test]
    async fn finding_the_audio_in_a_large_manifest_is_fast() {
        let video = "<Representation/>".repeat(400_000);
        let mpd = format!(
            "<MPD><Period><AdaptationSet mimeType=\"video/mp4\">{video}</AdaptationSet></Period></MPD>"
        );
        let routes = vec![("/m.mpd", "application/dash+xml", mpd.into_bytes())];
        let (_proxy, guard, url) = proxied(routes, None).await;
        guard.single_audio_stream(AudioStream::Saved);
        // Quadratic work takes hours.
        let fetched = tokio::time::timeout(Duration::from_secs(60), fetch(&url)).await;
        assert!(fetched.is_ok());
    }

    #[tokio::test]
    async fn reordering_a_large_manifest_is_fast() {
        let mut mpd = format!("<MPD><Period><AdaptationSet>{}", " ".repeat(4_000_000));
        mpd.push_str(&"<Representation/>\n".repeat(150_000));
        mpd.push_str("<Representation bandwidth=\"1\"/></AdaptationSet></Period></MPD>");
        let routes = vec![("/m.mpd", "application/dash+xml", mpd.into_bytes())];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        let fetched = tokio::time::timeout(Duration::from_secs(30), fetch(&url)).await;
        assert_eq!(fetched.unwrap().0, StatusCode::OK);
    }

    #[tokio::test]
    async fn many_unread_representations_do_not_block_the_next_request() {
        let routes = vec![("/a.mp4", "audio/mp4", vec![1; 4 * 1024 * 1024])];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        let mut unread = Vec::new();
        for _ in 0..40 {
            let response = tokio::time::timeout(Duration::from_secs(5), reqwest::get(&url)).await;
            let response = response.expect("a free connection").unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            unread.push(response);
        }
    }

    #[tokio::test]
    async fn representation_ids_are_filled_in() {
        let mpd = r#"<MPD><Period><AdaptationSet>
            <SegmentTemplate media="$RepresentationID$/$Number$.m4s"/>
            <Representation id="ec+3&amp;x"/><Representation id="b"/>
            </AdaptationSet></Period></MPD>"#;
        let routes = vec![("/m.mpd", "application/dash+xml", mpd.into())];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        let rewritten = String::from_utf8(fetch(&url).await.1).unwrap();
        let paths: Vec<_> = targets(rewritten.replace("&amp;", "&").as_bytes())
            .iter()
            .map(|target| target.path().to_string())
            .collect();
        assert!(paths.contains(&"/ec+3&x/$Number$.m4s".into()), "{paths:?}");
        assert!(paths.contains(&"/b/$Number$.m4s".into()), "{paths:?}");
    }

    #[test]
    fn only_real_template_tokens_stay_unescaped() {
        let token = "$$ $RepresentationID$ $Number%05d$ $Time$";
        assert_eq!(
            encode_preserving_dash_vars(token, Some("a+b %2F&'$Number$")),
            "$$+a%2Bb+%252F%26%27%24Number%24+$Number%05d$+$Time$"
        );
        for fake in [
            "$Number%'$",
            "$Time%0\"d$",
            "$Number%5d$",
            "$Foo$",
            "$Number%0x$",
            "$Number%0d$",
            "$Number%010d$",
            "$RepresentationID$",
        ] {
            let encoded = encode_preserving_dash_vars(fake, None);
            assert!(encoded.starts_with("%24"), "{encoded}");
            assert!(!encoded.contains(['\'', '"']), "{encoded}");
        }
    }

    #[tokio::test]
    async fn a_base_url_is_rewritten_without_ampersands() {
        let mpd = "<MPD><Period><AdaptationSet mimeType=\"audio/mp4\"><Representation id=\"1\">\
            <BaseURL>a,b.mp4?x=1&amp;y=2,3</BaseURL></Representation></AdaptationSet></Period></MPD>";
        let routes = vec![
            ("/m.mpd", "application/dash+xml", mpd.into()),
            ("/a,b.mp4", "audio/mp4", b"audio".to_vec()),
        ];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        let manifest = fetch(&url).await.1;
        assert!(!manifest.contains(&b'&'));
        let target = targets(&manifest).remove(0);
        assert_eq!(target.path(), "/a,b.mp4");
        assert_eq!(target.query(), Some("x=1&y=2,3"));
        let manifest = String::from_utf8(manifest).unwrap();
        let base = manifest
            .split(['<', '>'])
            .find(|part| part.starts_with("http"))
            .unwrap();
        assert_eq!(fetch(base).await, (StatusCode::OK, b"audio".to_vec()));
    }

    #[test]
    fn proxy_urls_escape_everything_but_real_dash_tokens() {
        assert_eq!(
            encode_preserving_dash_vars("$Number%05d$-$RepresentationID$", Some("a+b&c")),
            "$Number%05d$-a%2Bb%26c"
        );
        let encoded = encode_preserving_dash_vars("http://h/a#$Number%';reboot;'$", None);
        assert!(!encoded.contains(['\'', ';', '$']), "{encoded}");
    }

    #[tokio::test]
    async fn a_segment_is_whole_although_the_upstream_cuts_open_ranges() {
        const LEN: usize = 2 * MAX_SNIFF_BYTES;
        const PART: usize = LEN - 1000;
        let app = Router::new().fallback(|uri: axum::http::Uri, headers: HeaderMap| async move {
            if uri.path() == "/m.m3u8" {
                "#EXTM3U\n#EXTINF:1,\na.ts\n".into_response()
            } else if headers.contains_key(RANGE) {
                let range = format!("bytes 0-{}/{LEN}", PART - 1);
                (
                    StatusCode::PARTIAL_CONTENT,
                    [(CONTENT_RANGE, range)],
                    vec![0; PART],
                )
                    .into_response()
            } else {
                vec![0; LEN].into_response()
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let playlist = format!("http://127.0.0.1:{port}/m.m3u8");
        let (_guard, url) = proxy
            .register_guarded(&playlist, &HashMap::new(), None, true, &[])
            .await;
        let list = String::from_utf8(fetch(&url).await.1).unwrap();
        let segment = list.lines().find(|line| line.starts_with("http")).unwrap();
        let request = reqwest::Client::new()
            .get(segment)
            .header(RANGE, "bytes=0-");
        let body = request.send().await.unwrap().bytes().await.unwrap();
        assert_eq!(body.len(), LEN);
    }

    #[tokio::test]
    async fn a_playlist_is_whole_although_the_upstream_cuts_open_ranges() {
        const LEN: usize = MAX_SNIFF_BYTES + 1000;
        let app = Router::new().fallback(|headers: HeaderMap| async move {
            let mut list = format!("#EXTM3U\n#{}\n", "x".repeat(LEN));
            list.push_str("#EXTINF:1,\na.ts\n#EXT-X-ENDLIST\n");
            let mime = (CONTENT_TYPE, "audio/mpegurl".to_string());
            if headers.contains_key(RANGE) {
                let range = format!("bytes 0-{}/{}", LEN - 1, list.len());
                list.truncate(LEN);
                (
                    StatusCode::PARTIAL_CONTENT,
                    [mime, (CONTENT_RANGE, range)],
                    list,
                )
                    .into_response()
            } else {
                ([mime], list).into_response()
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let playlist = format!("http://127.0.0.1:{port}/m.m3u8");
        let (_guard, url) = proxy
            .register_guarded(&playlist, &HashMap::new(), None, true, &[])
            .await;
        let request = reqwest::Client::new().get(&url).header(RANGE, "bytes=0-");
        let list = request.send().await.unwrap().text().await.unwrap();
        assert!(list.ends_with("#EXT-X-ENDLIST\n") || list.ends_with("#EXT-X-ENDLIST"));
    }

    #[tokio::test]
    async fn hls_variables_and_dash_patterns_are_filled_in() {
        let list = "#EXTM3U\n#EXT-X-DEFINE:NAME=\"cdn\",VALUE=\"/p\"\n#EXTINF:1,\n{$cdn}/a.ts\n";
        let (_proxy, _guard, url) = proxied(
            vec![
                ("/m.m3u8", "application/vnd.apple.mpegurl", list.into()),
                ("/p/a.ts", "video/mp2t", b"segment".to_vec()),
            ],
            None,
        )
        .await;
        let list = String::from_utf8(fetch(&url).await.1).unwrap();
        let segment = list.lines().find(|line| line.starts_with("http")).unwrap();
        assert_eq!(fetch(segment).await.1, b"segment");

        let master = "#EXTM3U\n#EXT-X-DEFINE:NAME=\"cdn\",VALUE=\"/p\"\n\
            #EXT-X-STREAM-INF:BANDWIDTH=1\nmedia.m3u8\n";
        let media = "#EXTM3U\n#EXT-X-DEFINE:IMPORT=\"cdn\"\n#EXTINF:1,\n{$cdn}/a.ts\n";
        let (_proxy, _guard, url) = proxied(
            vec![
                ("/m.m3u8", "application/vnd.apple.mpegurl", master.into()),
                ("/media.m3u8", "application/vnd.apple.mpegurl", media.into()),
                ("/p/a.ts", "video/mp2t", b"segment".to_vec()),
            ],
            None,
        )
        .await;
        let mut body = fetch(&url).await.1;
        for _ in 0..2 {
            let list = String::from_utf8(body).unwrap();
            let next = list.lines().find(|line| line.starts_with("http")).unwrap();
            body = fetch(next).await.1;
        }
        assert_eq!(body, b"segment");

        // The value of this variable has a NUL and a URL behind it.
        let list = "#EXTM3U\n#EXT-X-DEFINE:QUERYPARAM=\"x\"\n#EXTINF:1,\na.ts\n";
        let route = "/m.m3u8?x=%00http://192.168.1.1/";
        let routes = vec![(route, "application/vnd.apple.mpegurl", list.into())];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        assert_eq!(fetch(&url).await.0, StatusCode::FORBIDDEN);

        let mpd = "<MPD><Period><AdaptationSet><SegmentTemplate media=\"$Number$.m4s\">\
            <SegmentTimeline><Pattern t=\"0\" r=\"2\"><S d=\"1\"/></Pattern></SegmentTimeline>\
            </SegmentTemplate><Representation id=\"a\"/></AdaptationSet></Period></MPD>";
        let routes = vec![("/m.mpd", "application/dash+xml", mpd.into())];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        let (status, mpd) = fetch(&url).await;
        assert_eq!(status, StatusCode::OK);
        let mpd = String::from_utf8(mpd).unwrap();
        assert_eq!(mpd.matches("<S ").count() % 3, 0, "{mpd}");
        assert!(mpd.contains("<S ") && !mpd.contains("Pattern"), "{mpd}");
    }

    #[tokio::test]
    async fn a_playlist_with_a_latin1_title_is_rewritten() {
        for (path, mime, body) in [
            (
                "/l.pls",
                "audio/x-scpls",
                &b"[playlist]\nFile1=a.mp3\nTitle1=K\xF6ln\n"[..],
            ),
            (
                "/l.m3u",
                "audio/mpegurl",
                b"#EXTM3U\n#EXTINF:1,K\xF6ln\na.mp3\n",
            ),
        ] {
            let (_proxy, _guard, url) = proxied(vec![(path, mime, body.to_vec())], None).await;
            let (status, body) = fetch(&url).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            let list = String::from_utf8(body).unwrap();
            assert!(
                list.contains("K\u{FFFD}ln") && list.contains("http://127.0.0.1"),
                "{list}"
            );
        }
    }

    #[tokio::test]
    async fn a_manifest_with_too_many_elements_is_refused() {
        for (element, count, status) in [
            ("<a/>", 1000, StatusCode::OK),
            ("<a/>", MAX_XML_MARKUP + 1, StatusCode::FORBIDDEN),
            (
                "<a b='' c='' d=''/>",
                MAX_XML_MARKUP / 3,
                StatusCode::FORBIDDEN,
            ),
        ] {
            let mpd = format!("<MPD>{}</MPD>", element.repeat(count)).into_bytes();
            let routes = vec![("/m.mpd", "application/dash+xml", mpd)];
            let (_proxy, _guard, url) = proxied(routes, None).await;
            assert_eq!(fetch(&url).await.0, status, "{element} {count}");
        }
    }

    #[tokio::test]
    async fn segment_urls_have_the_extension_that_a_query_hides() {
        let segments = [
            ("s1.ts?token=a.b", "/media.ts"),
            ("s1.ts", "/media.ts"),
            ("list.m3u8?t=1", "/media.m3u8"),
            ("s1?t=1", "/media"),
            ("get.php?f=s1.ts", "/media.php"),
        ];
        let body = segments
            .map(|(uri, _)| format!("#EXTINF:1,\n{uri}\n"))
            .concat();
        let list = format!("#EXTM3U\n{body}").into_bytes();
        let routes = vec![("/a.b/l.m3u8", "application/vnd.apple.mpegurl", list)];
        let (_proxy, _guard, url) = proxied(routes, None).await;
        let rewritten = fetch(&url).await.1;
        let rewritten = String::from_utf8(rewritten).unwrap();
        let urls: Vec<_> = rewritten
            .lines()
            .filter(|l| l.starts_with("http"))
            .collect();
        assert_eq!(urls.len(), segments.len());
        for ((uri, end), url) in segments.into_iter().zip(urls) {
            let path = url.split_once('?').unwrap().0;
            assert!(path.ends_with(end), "{uri}: {url}");
        }
    }

    #[test]
    fn utf16_playlists_are_disguised_manifests() {
        let encode = |bom: [u8; 2], text: &str| {
            let mut out = bom.to_vec();
            for unit in text.encode_utf16() {
                out.extend(match bom {
                    [0xFF, 0xFE] => unit.to_le_bytes(),
                    _ => unit.to_be_bytes(),
                });
            }
            out
        };
        for bom in [[0xFF, 0xFE], [0xFE, 0xFF]] {
            for text in [
                "[InternetShortcut]\nURL=http://169.254.169.254/\n",
                " \n#EXTM3U\nhttp://169.254.169.254/\n",
                "\u{FEFF}[InternetShortcut]\nURL=http://169.254.169.254/\n",
            ] {
                let body = encode(bom, text);
                assert!(is_disguised_manifest(&body), "{text:?}");
                assert!(is_disallowed_post_id3(&body), "{text:?}");
            }
            for padding in [SNIFF_WINDOW_BYTES, SNIFF_WINDOW_BYTES / 2 - 8] {
                let padded = " ".repeat(padding) + "[InternetShortcut]\nURL=x\n";
                assert!(is_disguised_manifest(&encode(bom, &padded)), "{padding}");
            }
        }
        // The sync word of an MPEG Layer I frame looks like the mark.
        let frame = [0xFF, 0xFE, 0x90, 0x04, 0x00, 0x12, 0x88, 0x01];
        assert!(!is_disguised_manifest(&frame));
    }

    #[tokio::test]
    async fn playlists_the_proxy_cannot_check_never_reach_the_player_unrewritten() {
        const BAD: &str = "http://169.254.169.254/secret";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let m3u = format!("#EXTM3U\n{BAD}\n").into_bytes();
                let audio = b"\xFF\xFB\x90\x00\x01\x02\x80\x81".to_vec();
                let ranged = req.to_ascii_lowercase().contains("\r\nrange:");
                let (head, body) = match req.split(['/', ' ']).nth(2).unwrap_or("") {
                    "odd-status" => ("700 X\r\nContent-Type: audio/mpeg", m3u),
                    "split" => (
                        "206 P\r\nContent-Type: audio/mpeg\r\nContent-Range: bytes 0-1/5000",
                        b"#E".to_vec(),
                    ),
                    "odd-split" => (
                        "206 P\r\nContent-Type: audio/mpeg\r\nContent-Range: bytes 0-1/5000/2",
                        b"#E".to_vec(),
                    ),
                    "whole-range" => (
                        "206 P\r\nContent-Type: audio/mpeg\r\nContent-Range: bytes 0-3/4",
                        b"text".to_vec(),
                    ),
                    "xml-as-m3u" => (
                        "200 OK\r\nContent-Type: audio/mpegurl",
                        format!("<MPD>\n<Title>\n{BAD}\n</Title>\n</MPD>").into_bytes(),
                    ),
                    "instruction" => (
                        "200 OK\r\nContent-Type: audio/mpeg",
                        format!(
                            "<?a {}?><MPD><BaseURL>{BAD}</BaseURL></MPD>",
                            "a".repeat(5000)
                        )
                        .into_bytes(),
                    ),
                    "m3u-as-pls" => ("200 OK\r\nContent-Type: audio/x-scpls", m3u),
                    "pls-as-m3u" => (
                        "200 OK\r\nContent-Type: audio/mpegurl",
                        format!("[playlist]\n{BAD}\n{BAD}?a=b\nFile1=ok.mp3\nTitle1=t\n")
                            .into_bytes(),
                    ),
                    "pls" => (
                        "200 OK\r\nContent-Type: application/pls+xml",
                        b"[playlist]\nFile1=ok.mp3\nTitle1=t\n".to_vec(),
                    ),
                    "plain-list" => (
                        "200 OK\r\nContent-Type: text/plain",
                        format!("a.mp3\n{BAD}\n").into_bytes(),
                    ),
                    "sdp" => (
                        "200 OK\r\nContent-Type: audio/mpeg",
                        b"v=0\r\nc=IN IP4 169.254.169.254\r\nm=audio 5004 RTP/AVP 0\r\n".to_vec(),
                    ),
                    "flac-with-cue" => (
                        "200 OK\r\nContent-Type: audio/flac",
                        b"fLaC\x00\x00CUESHEET=REM x\r\nFILE \"a.flac\" WAVE\r\n".to_vec(),
                    ),
                    "capped" if ranged => (
                        "206 P\r\nContent-Type: audio/mpeg\r\nContent-Range: bytes 0-1/8",
                        audio[..2].to_vec(),
                    ),
                    "unknown-total" if ranged => (
                        "206 P\r\nContent-Type: audio/mpeg\r\nContent-Range: bytes 0-7/*",
                        audio,
                    ),
                    "capped" | "unknown-total" => ("200 OK\r\nContent-Type: audio/mpeg", audio),
                    "late-sdp" => (
                        "200 OK\r\nContent-Type: audio/mpeg",
                        b"\x00\x01\x02\x03\nc=IN IP4 169.254.169.254\r\n".to_vec(),
                    ),
                    "plain-key" => (
                        "200 OK\r\nContent-Type: text/plain",
                        b"0123456789abcdef".to_vec(),
                    ),
                    "plain-audio" => ("200 OK\r\nContent-Type: text/plain", audio),
                    _ => (
                        "206 P\r\nContent-Type: audio/mpeg\r\nContent-Range: bytes 0-7/5000",
                        b"abcdefgh".to_vec(),
                    ),
                };
                let head = format!(
                    "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                // In two chunks: the first must not settle what the body is.
                let (first, rest) = body.split_at(body.len().min(4));
                let _ = sock.write_all(first).await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = sock.write_all(rest).await;
            }
        });
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let trusted = vec![("127.0.0.1".to_string(), addr.port())];
        let client = reqwest::Client::new();
        for (path, range, ok) in [
            ("odd-status", None, false),
            ("split", None, false),
            ("split", Some("bytes=0-"), false),
            ("odd-split", Some("bytes=0-"), false),
            ("whole-range", Some("bytes=0-"), true),
            ("xml-as-m3u", None, true),
            ("instruction", None, false),
            ("m3u-as-pls", None, false),
            ("pls-as-m3u", None, true),
            ("pls", None, true),
            ("plain-list", None, false),
            ("plain-audio", None, true),
            ("sdp", None, false),
            ("late-sdp", None, false),
            ("capped", Some("bytes=0-"), true),
            ("unknown-total", Some("bytes=0-"), true),
            ("flac-with-cue", None, true),
            ("plain-key", None, true),
            ("short-range", Some("bytes=0-7"), true),
        ] {
            let url = format!("http://{addr}/{path}");
            let (_grant, url) = proxy
                .register_guarded(&url, &HashMap::new(), None, false, &trusted)
                .await;
            let mut request = client.get(&url);
            if let Some(range) = range {
                request = request.header(RANGE, range);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status().is_success(), ok, "{path} {range:?}");
            let body = response.bytes().await.unwrap();
            let body = String::from_utf8_lossy(&body);
            // As part of a line it is no playlist entry.
            assert!(
                !body.lines().any(|line| line.trim().starts_with(BAD)),
                "{path} {range:?}: {body}"
            );
            if path == "plain-key" {
                assert_eq!(body, "0123456789abcdef");
            }
            if path.starts_with("pls") {
                assert!(
                    body.contains("ok.mp3") && body.contains("Title1=t"),
                    "{body}"
                );
            }
        }
        server.abort();
    }

    #[test]
    fn a_signature_cut_off_by_the_sniff_window_is_refused() {
        assert!(starts_like_manifest(b"<?a b?><MPD/>"));
        assert!(!starts_like_manifest(b"<?\x00\x01"));

        let mut body = vec![b' '; SNIFF_WINDOW_BYTES - 6];
        body.extend(b"[Inter");
        assert!(is_disguised_manifest(&body));
        assert!(is_disallowed_post_id3(&body));
        body.truncate(SNIFF_WINDOW_BYTES - 6);
        body.extend(b"\xFF\xFB\x90\x00\x01\x02");
        assert!(!is_disguised_manifest(&body));
    }

    #[test]
    fn xml_within_limits_rejects_excessive_attributes_and_depth() {
        let attrs = (0..300)
            .map(|i| format!(r#"a{i}="v""#))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!xml_within_limits(&format!("<MPD {attrs}/>")));

        let mut deep = String::new();
        for _ in 0..300 {
            deep.push_str("<a>");
        }
        for _ in 0..300 {
            deep.push_str("</a>");
        }
        assert!(!xml_within_limits(&deep));
        assert!(xml_within_limits("<MPD><Period/></MPD>"));
    }

    #[tokio::test]
    async fn large_partial_binary_reply_is_not_refetched() {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/song.mp3",
            any(move || {
                let hits_srv = Arc::clone(&hits_srv);
                async move {
                    hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut body = vec![0xFFu8, 0xFB, 0x90, 0x00];
                    body.resize(16 * 1024, 0x11);
                    let mut resp = Response::new(Body::from(body));
                    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                    resp.headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static("audio/mpeg"));
                    resp.headers_mut().insert(
                        CONTENT_RANGE,
                        HeaderValue::from_static("bytes 0-16383/1048576"),
                    );
                    resp
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let trusted = vec![("127.0.0.1".into(), addr.port())];
        let (_grant, url) = proxy
            .register_guarded(
                &format!("http://{addr}/song.mp3"),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        let resp = reqwest::Client::new()
            .get(&url)
            .header(RANGE, "bytes=0-")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        let bytes = resp.bytes().await.unwrap();
        assert_eq!(bytes.len(), 16 * 1024);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        server.abort();
    }

    #[test]
    fn parse_open_range_start_is_case_insensitive_and_strict() {
        assert_eq!(parse_open_range_start("bytes=0-"), Some(0));
        assert_eq!(parse_open_range_start("BYTES=42- "), Some(42));
        assert_eq!(parse_open_range_start("bytes=+0-"), None);
        assert_eq!(parse_open_range_start("bytes=0-10"), None);
    }

    #[tokio::test]
    async fn stops_early_rejects_unknown_total_and_soft_404_segment_does_not_latch_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/seg.ts",
                any(|| async {
                    let mut resp = Response::new(Body::from(vec![0u8; 100]));
                    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                    resp.headers_mut()
                        .insert(CONTENT_RANGE, HeaderValue::from_static("bytes 100-199/*"));
                    resp
                }),
            )
            .route(
                "/soft404.ts",
                any(|| async {
                    (
                        [(CONTENT_TYPE, "text/html")],
                        "x".repeat(SNIFF_WINDOW_BYTES + 16),
                    )
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = reqwest::Client::new();
        let partial = client
            .get(format!("http://{addr}/seg.ts"))
            .send()
            .await
            .unwrap();
        assert!(stops_early(&partial, 100));

        let proxy = SsrfSafeProxy::start().await.unwrap();
        let trusted = vec![("127.0.0.1".into(), addr.port())];
        let (grant, base_url) = proxy
            .register_guarded(
                &format!("http://{addr}/manifest.m3u8"),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        // Fetch a segment URL ending with soft-404 HTML; grant.refused must stay clear.
        let prefix = base_url.rsplit_once('/').unwrap().0;
        let seg_url = format!("{prefix}/soft404.ts?u=http%3A%2F%2F{addr}%2Fsoft404.ts&t=1&r=1");
        let resp = client.get(&seg_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(grant.refused().is_none());
    }

    #[tokio::test]
    async fn hls_define_budget_exhaustion_is_rejected() {
        let val = "a".repeat(7000);
        let mut playlist = format!("#EXTM3U\n#EXT-X-DEFINE:NAME=\"cdn\",VALUE=\"{val}\"\n");
        for _ in 0..4900 {
            playlist.push_str("#EXTINF:1,\n{$cdn}a\n");
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = playlist.clone();
        let app = Router::new().route(
            "/p.m3u8",
            any(move || {
                let body = body.clone();
                async move { ([(CONTENT_TYPE, "application/vnd.apple.mpegurl")], body) }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await });
        let proxy = SsrfSafeProxy::start().await.unwrap();
        let trusted = vec![("127.0.0.1".into(), addr.port())];
        let (_grant, url) = proxy
            .register_guarded(
                &format!("http://{addr}/p.m3u8"),
                &HashMap::new(),
                None,
                false,
                &trusted,
            )
            .await;
        let resp = reqwest::get(&url).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}

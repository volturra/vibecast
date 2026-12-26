//! Loopback SSRF-safe reverse proxy so external decoders (`ffmpeg`, `mpv`,
//! subprocess commands) never resolve DNS directly, follow unvalidated HTTP
//! redirects, or fetch restricted playlist/manifest sub-resources.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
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
use bytes::Bytes;
use futures_util::stream;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, RwLock};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::http::{origin_key, sanitize_http_headers, send_validated_request, ProbeMode};
use crate::net::{constant_time_eq, is_trusted_origin, is_trusted_parsed_origin, GuardedListener};

type OriginKey = (String, Option<String>, Option<u16>);

const MAX_GRANTS: usize = 64;
const MAX_PLAYLIST_BYTES: usize = 2 * 1024 * 1024;
const SNIFF_WINDOW_BYTES: usize = 4096;
const MAX_PROXY_CONNS: usize = 32;
const MAX_XML_DEPTH: usize = 256;
const MAX_XML_ATTRIBUTES_IN_SCOPE: usize = 256;
const XML_NAMESPACE_WEIGHT: usize = 8;
/// How long a connection may go without progress before the proxy closes it. A
/// player that reads at playback speed looks idle until it has drained about a
/// third of the socket's send buffer (up to 4 MiB): 3 minutes at 64 kbps.
const PROXY_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(60);
const PROXY_READ_TIMEOUT: Duration = Duration::from_secs(30);

const HTTP_SCHEMES: &[&str] = &["http://", "https://"];
const DISALLOWED_URI_SCHEMES: &[&str] = &[
    "file:", "tcp:", "tls:", "crypto:", "concat:", "data:", "subfile:",
];

/// What marks a manifest, at the start of a body or anywhere in its first bytes.
const MANIFEST_SIGS: &[&[u8]] = &[
    b"#extm3u",
    b"# mpv edl",
    b"ffconcat",
    b"<mpd",
    b"<asx",
    b"<playlist",
    b"<smil",
];

/// What marks a manifest only at the start of a body.
const MANIFEST_PREFIXES: &[&[u8]] = &[
    b"#ext",
    b"<?xml",
    b"<!--",
    b"<!doctype",
    b"[playlist]",
    b"[internetshortcut]",
    b"[reference]",
];

/// FFmpeg finds an SDP session description by this line. It names the hosts and
/// UDP ports to open.
const SDP_SIG: &[u8] = b"c=in ip";

/// Everything that a manifest, or a text that players read as one, starts with.
fn manifest_prefixes() -> impl Iterator<Item = &'static [u8]> {
    let schemes = HTTP_SCHEMES.iter().chain(DISALLOWED_URI_SCHEMES);
    let sigs = MANIFEST_SIGS.iter().chain(MANIFEST_PREFIXES);
    sigs.copied().chain(schemes.map(|s| s.as_bytes()))
}

#[derive(Debug, Clone)]
struct StreamGrant {
    initial_origin: Option<OriginKey>,
    headers: HashMap<String, String>,
    segment_query: Option<String>,
    allow_loopback: bool,
    scoped_origins: Vec<(String, u16)>,
    via_trusted_manifest: bool,
    authorized_segment_origins: Arc<std::sync::RwLock<HashSet<OriginKey>>>,
    answered: Arc<OnceLock<Instant>>,
}

struct GrantStore {
    grants: HashMap<String, StreamGrant>,
    order: VecDeque<String>,
}

struct ProxyState {
    port: u16,
    token: String,
    store: RwLock<GrantStore>,
}

/// RAII guard unregistering a single grant on drop.
pub struct ProxyGrantGuard {
    proxy: Option<Arc<SsrfSafeProxy>>,
    stream_id: String,
    answered: Arc<OnceLock<Instant>>,
}

impl ProxyGrantGuard {
    /// Set to the time when an upstream server first answered a GET request of
    /// this grant with a success status.
    #[must_use]
    pub fn answered(&self) -> Arc<OnceLock<Instant>> {
        Arc::clone(&self.answered)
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
/// validation, same-origin header scoping, and playlist/manifest URL rewriting.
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

        let state = Arc::new(ProxyState {
            port,
            token,
            store: RwLock::new(GrantStore {
                grants: HashMap::new(),
                order: VecDeque::new(),
            }),
        });

        let app = Router::new()
            .route("/p/{token}/{stream_id}", any(handle_proxy))
            .with_state(Arc::clone(&state));

        let guarded = GuardedListener::new(
            listener,
            MAX_PROXY_CONNS,
            PROXY_IDLE_TIMEOUT,
            PROXY_HEADER_TIMEOUT,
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

    /// Register a playback grant for `url`, returning `(stream_id, proxy_url)`.
    ///
    /// When `allow_loopback` is `false`, `trusted_origins` are scoped strictly
    /// when `url` itself matches `trusted_origins`; external streams get zero
    /// loopback access.
    pub async fn register_stream(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
        segment_query: Option<String>,
        allow_loopback: bool,
        trusted_origins: &[(String, u16)],
    ) -> (String, String) {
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
        let grant = StreamGrant {
            initial_origin,
            headers: clean_headers,
            segment_query: segment_query.filter(|s| !s.trim().is_empty()),
            allow_loopback,
            scoped_origins,
            via_trusted_manifest: is_trusted,
            authorized_segment_origins: Arc::new(std::sync::RwLock::new(HashSet::new())),
            answered: Arc::default(),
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

        let proxy_url = format_proxy_url(self.state.port, &self.state.token, &stream_id, url);
        (stream_id, proxy_url)
    }

    /// Wrap [`Self::register_stream`] in an RAII [`ProxyGrantGuard`].
    pub async fn register_guarded(
        self: &Arc<Self>,
        url: &str,
        headers: &HashMap<String, String>,
        segment_query: Option<String>,
        allow_loopback: bool,
        trusted_origins: &[(String, u16)],
    ) -> (ProxyGrantGuard, String) {
        let (stream_id, proxy_url) = self
            .register_stream(url, headers, segment_query, allow_loopback, trusted_origins)
            .await;
        let answered = {
            let st = self.state.store.read().await;
            let grant = st.grants.get(&stream_id);
            grant.map(|g| Arc::clone(&g.answered)).unwrap_or_default()
        };
        (
            ProxyGrantGuard {
                proxy: Some(Arc::clone(self)),
                stream_id,
                answered,
            },
            proxy_url,
        )
    }

    /// Remove a stream grant once playback ends (non-blocking best effort).
    pub fn unregister_stream(&self, stream_id: &str) {
        if stream_id.is_empty() {
            return;
        }
        if let Ok(mut st) = self.state.store.try_write() {
            st.grants.remove(stream_id);
            st.order.retain(|id| id != stream_id);
        } else {
            let st_ref = Arc::clone(&self.state);
            let id = stream_id.to_string();
            tokio::spawn(async move {
                let mut st = st_ref.store.write().await;
                st.grants.remove(&id);
                st.order.retain(|x| x != &id);
            });
        }
    }

    /// Gracefully shut down the proxy HTTP server.
    pub async fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let task = self.task.lock().unwrap().take();
        if let Some(t) = task {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
    }
}

fn format_proxy_url(port: u16, token: &str, stream_id: &str, target: &str) -> String {
    let encoded = encode_preserving_dash_vars(target);
    format!("http://127.0.0.1:{port}/p/{token}/{stream_id}?u={encoded}")
}

/// Percent-encode a target URL for query parameter `u`, leaving DASH template
/// tokens (see [`is_dash_template_token`]) unescaped so `ffmpeg` substitutes them
/// before requesting `127.0.0.1`.
fn encode_preserving_dash_vars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 24);
    let mut rest = raw;
    while let Some(start) = rest.find('$') {
        let prefix = &rest[..start];
        out.extend(url::form_urlencoded::byte_serialize(prefix.as_bytes()));
        let after_start = &rest[start + 1..];
        if let Some(end_rel) = after_start.find('$') {
            let inner = &after_start[..end_rel];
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

/// Undo [`encode_preserving_dash_vars`]. `ffmpeg` puts a representation id into the
/// URL as it is, so `&` and `+` in the query belong to the target.
fn target_from_query(query: &str) -> Option<String> {
    let mut encoded = query.strip_prefix("u=")?;
    // The suffix that `rewrite_sub_url` adds.
    if let Some((target, ext)) = encoded.rsplit_once("&x=") {
        if SEGMENT_EXTENSIONS.contains(&ext) {
            encoded = target;
        }
    }
    let pair = format!("u={}", encoded.replace('&', "%26").replace('+', "%2B"));
    let (_, target) = url::form_urlencoded::parse(pair.as_bytes()).next()?;
    Some(target.into_owned())
}

/// Whether `inner` is a DASH template token without its `$` signs. An empty one
/// (`$$`) stands for a `$`.
fn is_dash_template_token(inner: &str) -> bool {
    let (name, format) = inner.split_once('%').unwrap_or((inner, "0d"));
    // Only a real width (`%04d`) may follow the name: the rest of the token
    // stays unescaped in a URL that players get on their command line.
    let digits = format.strip_prefix('0').and_then(|f| f.strip_suffix('d'));
    inner.is_empty()
        || (matches!(
            name,
            "RepresentationID" | "Number" | "Time" | "Bandwidth" | "SubNumber"
        ) && digits.is_some_and(|d| d.bytes().all(|b| b.is_ascii_digit())))
}

async fn handle_proxy(
    method: Method,
    Path((token, stream_id)): Path<(String, String)>,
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
    let Some(target) = query.as_deref().and_then(target_from_query) else {
        return (StatusCode::BAD_REQUEST, "missing target URL").into_response();
    };

    let grant = {
        let st = state.store.read().await;
        st.grants.get(&stream_id).cloned()
    };
    let Some(grant) = grant else {
        return (StatusCode::FORBIDDEN, "unknown proxy stream grant").into_response();
    };

    if let Err(err) = validate_target_for_grant(&target, &grant) {
        return (StatusCode::FORBIDDEN, err).into_response();
    }

    let send_headers = match url::Url::parse(target.trim()) {
        Ok(u) => {
            let ok = origin_key(&u);
            let allowed_for_headers = Some(ok.clone()) == grant.initial_origin
                || grant
                    .authorized_segment_origins
                    .read()
                    .unwrap()
                    .contains(&ok);
            if allowed_for_headers {
                grant.headers.clone()
            } else {
                HashMap::new()
            }
        }
        _ => HashMap::new(),
    };
    let range_hdr = req_headers.get(RANGE).and_then(|v| v.to_str().ok());
    let head_only = method == Method::HEAD;

    let fetch = |range| {
        send_validated_request(
            &target,
            &send_headers,
            grant.allow_loopback,
            &grant.scoped_origins,
            PROXY_READ_TIMEOUT,
            ProbeMode::StreamGet {
                allow_non_2xx: true,
            },
            range,
            head_only,
        )
    };
    // Some servers cut the reply to an open range, or do not say how long the
    // whole is. Sniff first; refetch without a range only if it looks like a
    // manifest or ends before the sniff window completes.
    let asked_for_all = range_hdr.is_none_or(|range| range.trim() == "bytes=0-");
    let mut refetched = false;
    let mut validated = match fetch(range_hdr).await {
        Ok(v) => v,
        Err(err) => return (StatusCode::BAD_GATEWAY, err).into_response(),
    };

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
        hit_eof,
        deferred_id3_check_at,
        hint_manifest,
        is_manifest,
    ) = loop {
        let can_refetch = !refetched
            && asked_for_all
            && range_hdr.is_some()
            && !head_only
            && validated.response.status().is_success()
            && is_short_part(validated.response.headers());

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
        let accept_ranges = accept_ranges.or_else(|| {
            (refetched && status.is_success()).then(|| HeaderValue::from_static("bytes"))
        });

        if head_only || !status.is_success() {
            // An error body is not checked, and players may read it as media.
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = status;
            copy_safe_headers(
                &mut resp,
                &content_type,
                content_length.filter(|_| head_only),
                content_range,
                accept_ranges,
            );
            return resp;
        }
        grant.answered.get_or_init(Instant::now);

        let final_url = validated.final_url.clone();
        let trusted_manifest_source = grant.via_trusted_manifest
            && (Some(origin_key(&final_url)) == grant.initial_origin
                || is_trusted_parsed_origin(&final_url, &grant.scoped_origins));
        let hint_manifest = manifest_header_or_ext(&content_type, &final_url);

        if can_refetch && hint_manifest {
            refetched = true;
            validated = match fetch(None).await {
                Ok(v) => v,
                Err(err) => return (StatusCode::BAD_GATEWAY, err).into_response(),
            };
            continue;
        }

        let mut upstream = validated.response;

        // Buffer the start of the body: the first `SNIFF_WINDOW_BYTES`, after any ID3v2
        // tag, unless the body ends or shows itself to be a manifest before that. Text
        // that only some players read as a playlist (CUE sheets, UTF-16, headerless
        // lists) is recognised in the whole window.
        let mut sniff_buf: Vec<u8> = Vec::new();
        let mut hit_eof = false;
        let mut deferred_id3_check_at: Option<usize> = None;

        while !hit_eof {
            match upstream.chunk().await {
                Ok(Some(c)) => {
                    if sniff_buf.len().saturating_add(c.len()) > MAX_PLAYLIST_BYTES {
                        if hint_manifest || starts_like_manifest(&sniff_buf) {
                            return (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "manifest exceeds 2 MiB limit",
                            )
                                .into_response();
                        }
                        sniff_buf.extend_from_slice(&c);
                        if let Some(id3_end) = id3v2_tag_len(&sniff_buf) {
                            if sniff_buf.len() < id3_end.saturating_add(SNIFF_WINDOW_BYTES) {
                                deferred_id3_check_at = Some(id3_end);
                            }
                        }
                        break;
                    }
                    sniff_buf.extend_from_slice(&c);
                    if hint_manifest || starts_like_manifest(&sniff_buf) {
                        break;
                    }
                    if let Some(id3_end) = id3v2_tag_len(&sniff_buf) {
                        if id3_end.saturating_add(SNIFF_WINDOW_BYTES) > MAX_PLAYLIST_BYTES {
                            deferred_id3_check_at = Some(id3_end);
                            break;
                        }
                        if sniff_buf.len() < id3_end {
                            continue;
                        }
                        let tail = &sniff_buf[id3_end..];
                        if is_disallowed_post_id3(tail) {
                            return (
                                StatusCode::FORBIDDEN,
                                "disallowed manifest after ID3v2 header",
                            )
                                .into_response();
                        }
                        if tail.len() >= SNIFF_WINDOW_BYTES {
                            break;
                        }
                        continue;
                    }
                    if sniff_buf.len() >= SNIFF_WINDOW_BYTES {
                        if strip_bom_and_ws(&sniff_buf).is_empty() {
                            return (
                                StatusCode::FORBIDDEN,
                                "excessive leading whitespace before media header",
                            )
                                .into_response();
                        }
                        break;
                    }
                }
                Ok(None) => {
                    hit_eof = true;
                    break;
                }
                Err(err) => {
                    return (StatusCode::BAD_GATEWAY, format!("upstream read: {err}"))
                        .into_response();
                }
            }
        }

        let is_manifest = hint_manifest
            || starts_like_manifest(&sniff_buf)
            || is_headerless_m3u(&target, &content_type, &sniff_buf);

        if can_refetch && (is_manifest || hit_eof || deferred_id3_check_at.is_some()) {
            refetched = true;
            validated = match fetch(None).await {
                Ok(v) => v,
                Err(err) => return (StatusCode::BAD_GATEWAY, err).into_response(),
            };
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
            deferred_id3_check_at,
            hint_manifest,
            is_manifest,
        );
    };

    if deferred_id3_check_at.is_none() {
        if let Some(id3_end) = id3v2_tag_len(&sniff_buf) {
            if id3_end <= sniff_buf.len() && is_disallowed_post_id3(&sniff_buf[id3_end..]) {
                return (
                    StatusCode::FORBIDDEN,
                    "disallowed manifest after ID3v2 header",
                )
                    .into_response();
            }
        } else if !hint_manifest
            && !starts_like_manifest(&sniff_buf)
            && is_disguised_manifest(&sniff_buf)
        {
            return (
                StatusCode::FORBIDDEN,
                "disguised manifest payload is forbidden",
            )
                .into_response();
        }
    }

    // The rest would come with the player's next range request, where the start
    // of a playlist is no longer recognised.
    let whole = (!sniff_buf.is_empty())
        .then(|| format!("bytes 0-{}/{1}", sniff_buf.len() - 1, sniff_buf.len()));
    if asked_for_all
        && hit_eof
        && content_range
            .as_ref()
            .is_some_and(|range| whole.as_deref() != Some(range.to_str().unwrap_or("")))
    {
        return (
            StatusCode::BAD_GATEWAY,
            "upstream range is not the whole body",
        )
            .into_response();
    }

    if is_manifest {
        if sniff_buf.len() > MAX_PLAYLIST_BYTES {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "manifest exceeds 2 MiB limit",
            )
                .into_response();
        }
        // The sniff above may already have reached EOF; otherwise drain the rest.
        if !hit_eof {
            loop {
                match upstream.chunk().await {
                    Ok(Some(c)) => {
                        if sniff_buf.len().saturating_add(c.len()) > MAX_PLAYLIST_BYTES {
                            return (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "manifest exceeds 2 MiB limit",
                            )
                                .into_response();
                        }
                        sniff_buf.extend_from_slice(&c);
                    }
                    Ok(None) => break,
                    Err(err) => {
                        return (StatusCode::BAD_GATEWAY, format!("manifest read: {err}"))
                            .into_response();
                    }
                }
            }
        }
        let Ok(text) = std::str::from_utf8(&sniff_buf) else {
            return (StatusCode::BAD_GATEWAY, "non-UTF-8 manifest").into_response();
        };
        let rewritten = match rewrite_manifest(
            text,
            &content_type,
            &final_url,
            &state,
            &stream_id,
            &grant,
            trusted_manifest_source,
        ) {
            Ok(s) => s,
            Err(err) => return (StatusCode::FORBIDDEN, err).into_response(),
        };
        let bytes = Bytes::from(rewritten);
        let len_hdr = HeaderValue::from_str(&bytes.len().to_string()).ok();
        let mut resp = Response::new(Body::from(bytes));
        *resp.status_mut() = StatusCode::OK;
        copy_safe_headers(&mut resp, &content_type, len_hdr, None, None);
        return resp;
    }

    // Stream buffered prefix + remaining opaque binary audio chunks without RAM buffering.
    // If a huge (> 2 MiB) ID3v2 tag is present, inspect the post-ID3v2 window in flight before
    // yielding byte `id3_end` so manifest smuggling cannot bypass bounded sniffing.
    let first_chunk = (!sniff_buf.is_empty()).then(|| Bytes::from(sniff_buf));
    let up_opt = (!hit_eof).then_some(upstream);
    let stream_state = BinaryStreamState {
        first: first_chunk,
        up: up_opt,
        pos: 0,
        inspect_at: deferred_id3_check_at,
        post_id3_buf: Vec::new(),
    };
    let body_stream = stream::unfold(stream_state, |mut st| async move {
        let mut raw = if let Some(chunk) = st.first.take() {
            chunk
        } else {
            let mut up = st.up.take()?;
            match up.chunk().await {
                Ok(Some(chunk)) => {
                    st.up = Some(up);
                    chunk
                }
                Ok(None) => return None,
                Err(err) => {
                    return Some((
                        Err(std::io::Error::other(format!(
                            "upstream stream error: {err}"
                        ))),
                        st,
                    ));
                }
            }
        };

        let Some(inspect_at) = st.inspect_at else {
            st.pos = st.pos.saturating_add(raw.len());
            return Some((Ok::<Bytes, std::io::Error>(raw), st));
        };

        let end_pos = st.pos.saturating_add(raw.len());
        if end_pos <= inspect_at {
            st.pos = end_pos;
            return Some((Ok(raw), st));
        }

        let split_idx = inspect_at.saturating_sub(st.pos);
        let head = if split_idx > 0 {
            Some(raw.split_to(split_idx))
        } else {
            None
        };
        st.pos = inspect_at;
        st.post_id3_buf.extend_from_slice(&raw);

        while !is_disallowed_post_id3(&st.post_id3_buf)
            && st.post_id3_buf.len() < SNIFF_WINDOW_BYTES
        {
            let Some(mut up) = st.up.take() else {
                break;
            };
            match up.chunk().await {
                Ok(Some(next)) => {
                    st.up = Some(up);
                    st.post_id3_buf.extend_from_slice(&next);
                }
                Ok(None) => break,
                Err(err) => {
                    st.post_id3_buf.clear();
                    return Some((
                        Err(std::io::Error::other(format!(
                            "upstream stream error: {err}"
                        ))),
                        st,
                    ));
                }
            }
        }

        if is_disallowed_post_id3(&st.post_id3_buf) {
            st.up = None;
            st.post_id3_buf.clear();
            return Some((
                Err(std::io::Error::other(
                    "disallowed manifest after ID3v2 header",
                )),
                st,
            ));
        }

        st.inspect_at = None;
        let tail = Bytes::from(std::mem::take(&mut st.post_id3_buf));
        st.pos = st.pos.saturating_add(tail.len());
        match head {
            Some(h) if !h.is_empty() => {
                st.first = (!tail.is_empty()).then_some(tail);
                Some((Ok(h), st))
            }
            _ => Some((Ok(tail), st)),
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
    resp
}

struct BinaryStreamState {
    first: Option<Bytes>,
    up: Option<reqwest::Response>,
    pos: usize,
    inspect_at: Option<usize>,
    post_id3_buf: Vec<u8>,
}

fn id3v2_tag_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 10 || &bytes[..3] != b"ID3" {
        return None;
    }
    if bytes[3] == 0xFF || bytes[4] == 0xFF {
        return None;
    }
    if (bytes[6] | bytes[7] | bytes[8] | bytes[9]) & 0x80 != 0 {
        return None;
    }
    let size = ((bytes[6] as usize) << 21)
        | ((bytes[7] as usize) << 14)
        | ((bytes[8] as usize) << 7)
        | (bytes[9] as usize);
    let footer = if bytes[5] & 0x10 != 0 { 10 } else { 0 };
    10usize.checked_add(size)?.checked_add(footer)
}

/// Whether the reply is a part of the resource, or may be, that is so short that
/// it could end before the start of the media has been checked.
fn is_short_part(headers: &HeaderMap) -> bool {
    let range = headers.get(CONTENT_RANGE).and_then(|v| v.to_str().ok());
    range.is_some_and(|range| {
        let last_and_total = range
            .strip_prefix("bytes 0-")
            .and_then(|r| r.split_once('/'));
        last_and_total.is_none_or(|(last, total)| {
            let len = last
                .parse::<usize>()
                .map_or(0, |last| last.saturating_add(1));
            len <= MAX_PLAYLIST_BYTES && total.parse() != Ok(len)
        })
    })
}

fn prefix_matches_ci(body: &[u8], pat: &[u8]) -> bool {
    body.len() >= pat.len() && body[..pat.len()].eq_ignore_ascii_case(pat)
}

fn could_prefix_match_ci(body: &[u8], pat: &[u8]) -> bool {
    let n = body.len().min(pat.len());
    body[..n].eq_ignore_ascii_case(&pat[..n])
}

fn contains_embedded_manifest_sig(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(SNIFF_WINDOW_BYTES)];
    MANIFEST_SIGS.iter().chain([&SDP_SIG]).any(|sig| {
        window
            .windows(sig.len())
            .any(|w| w.eq_ignore_ascii_case(sig))
    })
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

/// Audio can hold a cue sheet in its tags. mpv reads a body as a cue sheet only
/// if it starts like one.
fn looks_like_cue_sheet(bytes: &[u8]) -> bool {
    starts_like_cue_header(bytes) && has_cue_file_directive_bytes(strip_bom_and_ws(bytes))
}

/// mpv takes any text for an M3U playlist if the URL it opened ends like one,
/// which is the requested URL, not the one after redirects. A `text/plain` body
/// counts too, if it looks like text: servers use that type for playlists, but
/// also for audio they do not recognise.
fn is_headerless_m3u(requested_url: &str, content_type: &str, bytes: &[u8]) -> bool {
    let url = requested_url.to_ascii_lowercase();
    (url.ends_with(".m3u")
        || url.ends_with(".m3u8")
        // An HLS key is 16 bytes, and all of them may be printable.
        || (bytes.len() != 16 && content_type.to_ascii_lowercase().contains("text/plain")))
        && looks_text_like(&bytes[..bytes.len().min(SNIFF_WINDOW_BYTES)])
}

/// The start of a body's text (up to [`SNIFF_WINDOW_BYTES`]), if it begins with
/// a UTF-16 byte order mark. mpv reads playlists in this encoding too.
fn utf16_text(bytes: &[u8]) -> Option<Vec<u8>> {
    let unit = match bytes.get(..2)? {
        [0xFF, 0xFE] => u16::from_le_bytes,
        [0xFE, 0xFF] => u16::from_be_bytes,
        _ => return None,
    };
    let units: Vec<u16> = bytes[2..bytes.len().min(SNIFF_WINDOW_BYTES)]
        .chunks_exact(2)
        .map(|pair| unit([pair[0], pair[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units).into_bytes())
}

fn is_utf16_manifest(bytes: &[u8]) -> bool {
    utf16_text(bytes).is_some_and(|text| {
        starts_like_manifest(&text)
            || is_disguised_manifest(&text)
            || (bytes.len() >= SNIFF_WINDOW_BYTES && could_be_manifest_prefix(&text))
    })
}

fn is_disguised_manifest(bytes: &[u8]) -> bool {
    is_utf16_manifest(bytes)
        || contains_embedded_manifest_sig(bytes)
        || looks_like_cue_sheet(&bytes[..bytes.len().min(SNIFF_WINDOW_BYTES)])
        || (bytes.len() >= SNIFF_WINDOW_BYTES
            && (strip_bom_and_ws(bytes).is_empty()
                || starts_like_cue_header(bytes)
                || could_be_manifest_prefix(bytes)))
}

fn is_disallowed_post_id3(tail: &[u8]) -> bool {
    starts_like_manifest(tail) || is_disguised_manifest(tail)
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

fn validate_target_for_grant(target: &str, grant: &StreamGrant) -> Result<(), String> {
    if !grant.allow_loopback && is_trusted_origin(target, &grant.scoped_origins) {
        return Ok(());
    }
    vibecast_sdk::validate_outbound_url(target.trim(), grant.allow_loopback)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn manifest_header_or_ext(content_type: &str, final_url: &url::Url) -> bool {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("mpegurl")
        || ct.contains("dash+xml")
        || ct.contains("scpls")
        || ct.contains("xspf")
        || ct.contains("x-ms-wax")
        || ct.contains("x-ms-wvx")
        || ct.contains("cue")
        || ct.contains("text/xml")
        || ct.contains("application/xml")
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

fn could_be_manifest_prefix(bytes: &[u8]) -> bool {
    let body = strip_bom_and_ws(bytes);
    if body.is_empty() || body == [0xEF] || body == [0xEF, 0xBB] {
        // Still only BOM (possibly split across chunks) / whitespace so far: could be padded manifest.
        return bytes.len() < SNIFF_WINDOW_BYTES;
    }
    manifest_prefixes().any(|pat| could_prefix_match_ci(body, pat))
}

fn starts_like_manifest(bytes: &[u8]) -> bool {
    let body = strip_bom_and_ws(bytes);
    if body.is_empty() {
        return false;
    }
    manifest_prefixes().any(|pat| prefix_matches_ci(body, pat))
        // Any other XML processing instruction. Binary audio can start with
        // these two bytes too.
        || (body.starts_with(b"<?")
            && looks_text_like(&body[..body.len().min(SNIFF_WINDOW_BYTES)]))
}

/// Media extensions that FFmpeg accepts for HLS segments. No playlist ones: mpv
/// reads any text as a playlist if the URL ends in `.m3u` or `.m3u8`.
const SEGMENT_EXTENSIONS: &[&str] = &[
    ".ts", ".m4s", ".mp4", ".m4a", ".m4v", ".cmfa", ".cmfv", ".aac", ".ac3", ".ec3", ".mp3", ".vtt",
];

fn rewrite_sub_url(
    raw_ref: &str,
    base_url: &url::Url,
    state: &ProxyState,
    stream_id: &str,
    grant: &StreamGrant,
    trusted_manifest_source: bool,
) -> Result<String, String> {
    let candidate = raw_ref.trim();
    if candidate.is_empty() {
        return Err("empty sub-resource URI in manifest".into());
    }
    if DISALLOWED_URI_SCHEMES
        .iter()
        .any(|scheme| prefix_matches_ci(candidate.as_bytes(), scheme.as_bytes()))
    {
        return Err(format!("disallowed manifest URI scheme: {candidate}"));
    }
    let mut joined = base_url
        .join(candidate)
        .map_err(|e| format!("invalid manifest URI {candidate:?}: {e}"))?;
    if let Some(ref extra_q) = grant.segment_query {
        let extra = extra_q
            .trim()
            .trim_start_matches('?')
            .trim_start_matches('&');
        if !extra.is_empty() {
            let merged = match joined.query() {
                Some(q) if !q.is_empty() => format!("{q}&{extra}"),
                _ => extra.to_string(),
            };
            joined.set_query(Some(&merged));
        }
    }
    let abs = joined.to_string();
    validate_target_for_grant(&abs, grant)?;
    if trusted_manifest_source {
        let mut set = grant.authorized_segment_origins.write().unwrap();
        if set.len() < 64 {
            set.insert(origin_key(&joined));
        }
    }
    let mut proxied = format_proxy_url(state.port, &state.token, stream_id, &abs);
    // FFmpeg refuses an HLS segment unless its URL ends in a known extension,
    // which a query (`seg.ts?token=x`) hides.
    if joined.query().is_some() {
        let path = joined.path().to_ascii_lowercase();
        if let Some(ext) = SEGMENT_EXTENSIONS.iter().find(|ext| path.ends_with(**ext)) {
            proxied.push_str("&x=");
            proxied.push_str(ext);
        }
    }
    Ok(proxied)
}

fn rewrite_manifest(
    text: &str,
    content_type: &str,
    base_url: &url::Url,
    state: &ProxyState,
    stream_id: &str,
    grant: &StreamGrant,
    trusted_manifest_source: bool,
) -> Result<String, String> {
    let trimmed = text.trim_start_matches('\u{FEFF}').trim_start();
    let lower_head: String = trimmed
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    let ct_lower = content_type.to_ascii_lowercase();
    let path_lower = base_url.path().to_ascii_lowercase();
    if lower_head.contains("ffconcat")
        || lower_head.contains("# mpv edl")
        || lower_head.contains("[internetshortcut]")
        || lower_head.contains("[reference]")
        || ct_lower.contains("cue")
        || path_lower.ends_with(".cue")
        || looks_like_cue_sheet(trimmed.as_bytes())
    {
        return Err("ffconcat/EDL/CUE/shortcut manifests are forbidden".into());
    }
    // Before the XML types: servers label these `application/pls+xml`.
    if lower_head.starts_with("[playlist]") {
        return rewrite_pls(
            trimmed,
            base_url,
            state,
            stream_id,
            grant,
            trusted_manifest_source,
        );
    }
    if lower_head.starts_with('<')
        || ct_lower.contains("dash+xml")
        || ct_lower.contains("xspf")
        || ct_lower.contains("xml")
    {
        return rewrite_dash_xml(
            trimmed,
            base_url,
            state,
            stream_id,
            grant,
            trusted_manifest_source,
        );
    }
    rewrite_m3u_lines(
        trimmed,
        base_url,
        state,
        stream_id,
        grant,
        trusted_manifest_source,
    )
}

fn rewrite_m3u_lines(
    text: &str,
    base_url: &url::Url,
    state: &ProxyState,
    stream_id: &str,
    grant: &StreamGrant,
    trusted_manifest_source: bool,
) -> Result<String, String> {
    let normalized = text.replace('\r', "\n");
    let mut out = Vec::new();
    for line in normalized.lines() {
        let t = line.trim_start_matches('\u{FEFF}').trim();
        if t.is_empty() {
            out.push(String::new());
            continue;
        }
        let lower_line = t.to_ascii_lowercase();
        if lower_line.starts_with("ffconcat") || lower_line.starts_with("# mpv edl") {
            return Err("ffconcat/EDL directive is forbidden".into());
        }
        if t.starts_with('#') {
            out.push(rewrite_hls_uri_attrs(
                t,
                base_url,
                state,
                stream_id,
                grant,
                trusted_manifest_source,
            )?);
        } else {
            out.push(rewrite_sub_url(
                t,
                base_url,
                state,
                stream_id,
                grant,
                trusted_manifest_source,
            )?);
        }
    }
    Ok(out.join("\n"))
}

fn rewrite_hls_uri_attrs(
    line: &str,
    base_url: &url::Url,
    state: &ProxyState,
    stream_id: &str,
    grant: &StreamGrant,
    trusted_manifest_source: bool,
) -> Result<String, String> {
    let mut out = String::with_capacity(line.len());
    let mut idx = 0;
    let lower = line.to_ascii_lowercase();
    while idx < line.len() {
        let Some(rel) = lower[idx..].find("uri=") else {
            out.push_str(&line[idx..]);
            break;
        };
        let match_pos = idx + rel;
        // Require delimiter before `uri=` so attributes like `security=...` aren't split.
        let boundary_ok =
            match_pos == 0 || matches!(line.as_bytes()[match_pos - 1], b':' | b',' | b' ' | b'\t');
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
        let proxied = rewrite_sub_url(
            raw_uri,
            base_url,
            state,
            stream_id,
            grant,
            trusted_manifest_source,
        )?;
        out.push('"');
        out.push_str(&proxied);
        out.push('"');
        idx = match_pos + 4 + 1 + end_q + 1;
    }
    Ok(out)
}

/// Keeps only PLS keys: a player that takes the list for M3U would open any
/// other line as a URL.
fn rewrite_pls(
    text: &str,
    base_url: &url::Url,
    state: &ProxyState,
    stream_id: &str,
    grant: &StreamGrant,
    trusted_manifest_source: bool,
) -> Result<String, String> {
    let normalized = text.replace('\r', "\n");
    let mut out = Vec::new();
    for line in normalized.lines() {
        let t = line.trim_start_matches('\u{FEFF}').trim();
        if t.eq_ignore_ascii_case("[playlist]") {
            out.push(t.to_string());
        } else if let Some((k, v)) = t.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let name = key.trim_end_matches(|c: char| c.is_ascii_digit());
            if name == "file" {
                let proxied = rewrite_sub_url(
                    v,
                    base_url,
                    state,
                    stream_id,
                    grant,
                    trusted_manifest_source,
                )?;
                out.push(format!("{k}={proxied}"));
            } else if matches!(name, "title" | "length" | "numberofentries" | "version") {
                out.push(t.to_string());
            }
        }
    }
    Ok(out.join("\n"))
}

fn xml_within_limits(xml: &str) -> bool {
    let mut open = Vec::new();
    let mut in_scope = 0usize;
    for token in xmlparser::Tokenizer::from(xml) {
        match token {
            Ok(xmlparser::Token::ElementStart { .. }) => open.push(0usize),
            Ok(xmlparser::Token::Attribute { prefix, local, .. }) => {
                let namespace = prefix == "xmlns" || (prefix.is_empty() && local == "xmlns");
                let weight = if namespace { XML_NAMESPACE_WEIGHT } else { 1 };
                in_scope += weight;
                if let Some(count) = open.last_mut() {
                    *count += weight;
                }
            }
            Ok(xmlparser::Token::ElementEnd {
                end: xmlparser::ElementEnd::Close(..) | xmlparser::ElementEnd::Empty,
                ..
            }) => in_scope -= open.pop().unwrap_or(0),
            Ok(_) => {}
            Err(_) => return false,
        }
        if open.len() > MAX_XML_DEPTH || in_scope > MAX_XML_ATTRIBUTES_IN_SCOPE {
            return false;
        }
    }
    true
}

fn rewrite_dash_xml(
    xml: &str,
    base_url: &url::Url,
    state: &ProxyState,
    stream_id: &str,
    grant: &StreamGrant,
    trusted_manifest_source: bool,
) -> Result<String, String> {
    if !xml_within_limits(xml) {
        return Err("DASH XML exceeds complexity limits".into());
    }
    let mut xot = xot::Xot::new();
    let root = xot
        .parse(xml)
        .map_err(|e| format!("invalid DASH XML: {e}"))?;

    // Reject non-MPD XML playlists (such as XSPF `<playlist>` / ASX `<asx>` / `<smil>`) fail-closed
    // so unrecognized element/attribute URIs cannot bypass proxy rewriting.
    let doc_el = xot
        .document_element(root)
        .map_err(|e| format!("missing XML root element: {e}"))?;
    let root_name = xot.local_name_str(
        xot.element(doc_el)
            .ok_or_else(|| "missing root XML element".to_string())?
            .name(),
    );
    if !root_name.eq_ignore_ascii_case("MPD") {
        return Err(format!(
            "unsupported XML playlist root element <{root_name}>"
        ));
    }

    let mut stack: Vec<(xot::Node, url::Url)> = vec![(doc_el, base_url.clone())];
    while let Some((node, parent_base)) = stack.pop() {
        let mut effective_base = parent_base.clone();
        let children: Vec<xot::Node> = xot.children(node).collect();

        for &child in &children {
            if let Some(el) = xot.element(child) {
                if xot
                    .local_name_str(el.name())
                    .eq_ignore_ascii_case("BaseURL")
                {
                    let raw = collect_element_text(&xot, child);
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        if let Ok(joined) = parent_base.join(trimmed) {
                            effective_base = joined;
                        }
                    }
                    break;
                }
            }
        }

        for child in children {
            if let Some(el) = xot.element(child) {
                let child_base = if xot
                    .local_name_str(el.name())
                    .eq_ignore_ascii_case("BaseURL")
                {
                    parent_base.clone()
                } else {
                    effective_base.clone()
                };
                stack.push((child, child_base));
            }
        }

        if let Some(el) = xot.element(node) {
            let name = xot.local_name_str(el.name());
            if name.eq_ignore_ascii_case("BaseURL") || name.eq_ignore_ascii_case("Location") {
                let raw = collect_element_text(&xot, node);
                if !raw.trim().is_empty() {
                    let proxied = rewrite_sub_url(
                        &raw,
                        &parent_base,
                        state,
                        stream_id,
                        grant,
                        trusted_manifest_source,
                    )?;
                    replace_element_text(&mut xot, node, &proxied);
                }
            }
        }

        let attr_updates: Vec<(xot::NameId, String)> = xot
            .attributes(node)
            .iter()
            .filter_map(|(name_id, raw_val)| {
                let lname = xot.local_name_str(name_id);
                if matches!(
                    lname.to_ascii_lowercase().as_str(),
                    "initialization" | "media" | "sourceurl" | "href"
                ) && !raw_val.trim().is_empty()
                {
                    Some((name_id, raw_val.to_string()))
                } else {
                    None
                }
            })
            .collect();
        for (key, raw_val) in attr_updates {
            let proxied = rewrite_sub_url(
                &raw_val,
                &effective_base,
                state,
                stream_id,
                grant,
                trusted_manifest_source,
            )?;
            xot.attributes_mut(node).insert(key, proxied);
        }
    }

    // A player that takes the result for M3U would open a text line as a URL.
    xot.to_string(root)
        .map(|xml| xml.replace(['\r', '\n'], " "))
        .map_err(|e| format!("serializing rewritten DASH XML: {e}"))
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

fn replace_element_text(xot: &mut xot::Xot, node: xot::Node, new_text: &str) {
    let children: Vec<_> = xot.children(node).collect();
    for c in children {
        if xot.text(c).is_some() {
            let _ = xot.remove(c);
        }
    }
    let txt = xot.new_text(new_text);
    let _ = xot.append(node, txt);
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
                        // Send 1-byte chunked BOM + whitespace > 64B + HLS playlist under audio/mpeg!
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
                        // ID3v2 tag ending at 2_097_150 bytes (< MAX_PLAYLIST_BYTES, within SNIFF_WINDOW)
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
            StatusCode::BAD_GATEWAY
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

    #[test]
    fn proxy_urls_escape_everything_but_real_dash_tokens() {
        assert_eq!(
            encode_preserving_dash_vars("$Number%05d$-$RepresentationID$"),
            "$Number%05d$-$RepresentationID$"
        );
        let encoded = encode_preserving_dash_vars("http://h/a#$Number%';reboot;'$");
        assert!(!encoded.contains(['\'', ';', '$']), "{encoded}");
    }

    #[test]
    fn segment_urls_end_in_the_extension_that_a_query_hides() {
        let state = ProxyState {
            port: 1,
            token: "t".into(),
            store: RwLock::new(GrantStore {
                grants: HashMap::new(),
                order: VecDeque::new(),
            }),
        };
        let grant = StreamGrant {
            initial_origin: None,
            headers: HashMap::new(),
            segment_query: None,
            allow_loopback: true,
            scoped_origins: Vec::new(),
            via_trusted_manifest: false,
            authorized_segment_origins: Arc::default(),
            answered: Arc::default(),
        };
        let base = url::Url::parse("http://127.0.0.1/a.b/l.m3u8").unwrap();
        for (uri, end) in [
            ("s1.ts?token=a.b", "%3Ftoken%3Da.b&x=.ts"),
            ("$Number$.m4s?t=1", "$Number$.m4s%3Ft%3D1&x=.m4s"),
            ("s1.ts", "s1.ts"),
            ("list.m3u8?t=1", "%3Ft%3D1"),
            ("s1?t=1", "%3Ft%3D1"),
            ("get.php?f=s1.ts", "f%3Ds1.ts"),
        ] {
            let url = rewrite_sub_url(uri, &base, &state, "g", &grant, false).unwrap();
            assert!(url.ends_with(end), "{uri}: {url}");
            // Players replace a token by the value as it is written in the MPD.
            let id = "a+b&c=1";
            let query = url.split_once('?').unwrap().1.replace("$Number$", id);
            let target = base.join(&uri.replace("$Number$", id)).unwrap();
            assert_eq!(target_from_query(&query).as_deref(), Some(target.as_str()));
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
}

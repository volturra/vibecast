//! Session-scoped DRM-license, manifest, and byte-source media proxy handler.
//!
//! Handles the proxied license/manifest requests and the stream-URL rewriting.
//! Registered with the player bridge under the session id, it runs inside the
//! bridge's HTTP handler tasks (not the hub actor), so its upstream fetches
//! never block message routing.
//!
//! License requests are dispatched to the app session's `resolve_license`,
//! which by default forwards them via [`DefaultLicenseForwarder`]; apps like
//! Prime Video override it for custom DRM handling.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use http::{HeaderMap, HeaderName, HeaderValue};
use vibecast_player_api::headers::{
    filter_upstream_headers, filter_upstream_response_headers, HOP_BY_HOP_REQUEST_HEADERS,
};
use vibecast_player_api::{
    append_segment_query, default_manifest_content_type, infer_manifest_kind,
    manifest_route_suffix, normalize_manifest_bytes, proxy_hls_children, DrmPayload,
    DrmSystem as WireDrmSystem, LicenseHandler, LicenseRequest as WireLicenseRequest,
    LicenseResponse as WireLicenseResponse, ManifestHandler, ManifestKind, ManifestProxyRequest,
    ManifestProxyResponse, MediaHandler, MediaProxyMeta, MediaProxyRequest, MediaProxyResponse,
    PlaybackMediaPayload, PlaybackStreamPayload, ProxyResult, RouteId,
};
use vibecast_sdk::{
    base_mime, build_hardened_http_client, read_body_bounded, validate_outbound_url, AppContext,
    AppSession, DrmSystem, LicenseForwarder, LicenseRequest, LicenseResponse,
    LicenseRoute as SdkLicenseRoute, MediaByteError, MediaByteSource, PlaybackMedia,
    PlaybackStream, StreamSource,
};

const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_LICENSE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_PROXY_REDIRECTS: usize = 5;
const MAX_HLS_CHILDREN: usize = 4096;
const PROXY_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// A resolved DRM license target.
pub(crate) struct LicenseRoute {
    pub system: DrmSystem,
    pub upstream_url: String,
    pub headers: HeaderMap,
}

/// Where a proxied manifest's bytes come from.
pub(crate) enum ManifestSource {
    /// Fetch (and normalize) the manifest from this upstream URL.
    Upstream(String),
    /// Serve these app-generated manifest bytes verbatim (already absolute).
    Inline(Vec<u8>),
}

#[derive(Default)]
pub(crate) struct ChildRegistry {
    list: Vec<String>,
    index_by_uri: HashMap<String, usize>,
}

/// A resolved manifest target.
pub(crate) struct ManifestRoute {
    pub kind: ManifestKind,
    pub content_type: String,
    pub source: ManifestSource,
    /// Query appended to every segment URL in the manifest (CDN auth tokens).
    pub segment_query: Option<String>,
    /// App-required headers for the upstream fetch; they override the player's.
    pub request_headers: HeaderMap,
    /// Upstream URLs of the HLS child playlists this route has rewritten to
    /// `?child={index}` (only when `segment_query` is set).
    pub children: Mutex<ChildRegistry>,
}

impl ManifestRoute {
    /// Apply `segment_query` to a normalized manifest body: HLS master
    /// playlists get their children routed back through `route_file`, media
    /// manifests get the query on every segment URL.
    fn tokenize(&self, body: Vec<u8>, route_file: &str) -> Vec<u8> {
        let Some(query) = &self.segment_query else {
            return body;
        };
        if self.kind == ManifestKind::Hls {
            if let Some(master) =
                proxy_hls_children(&body, route_file, query, |uri| self.child(uri))
            {
                return master;
            }
        }
        append_segment_query(&body, self.kind, query)
    }

    /// The index of child playlist `uri`, registering it on first sight ($O(1)$).
    /// Returns `usize::MAX` if the child playlist registry is full.
    fn child(&self, uri: &str) -> usize {
        let mut children = self.children.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&idx) = children.index_by_uri.get(uri) {
            return idx;
        }
        if children.list.len() >= MAX_HLS_CHILDREN {
            return usize::MAX;
        }
        let idx = children.list.len();
        let owned = uri.to_string();
        children.list.push(owned.clone());
        children.index_by_uri.insert(owned, idx);
        idx
    }
}

pub(crate) fn build_proxy_http_client(
    user_agent: Option<&str>,
    allow_loopback: bool,
) -> Option<reqwest::Client> {
    match build_hardened_http_client(
        user_agent,
        allow_loopback,
        MAX_PROXY_REDIRECTS,
        PROXY_REQUEST_TIMEOUT,
    ) {
        Ok(client) => Some(client),
        Err(error) => {
            tracing::error!(%error, "failed to construct hardened session proxy HTTP client; proxy requests will fail closed");
            None
        }
    }
}

fn resolve_manifest_content_type(raw: Option<&str>, route: &ManifestRoute) -> String {
    if let Some(raw) = raw {
        return sanitize_manifest_content_type(raw);
    }
    if route.content_type.is_empty() {
        default_manifest_content_type(route.kind).to_string()
    } else {
        sanitize_manifest_content_type(&route.content_type)
    }
}

fn sanitize_manifest_content_type(raw: &str) -> String {
    let base = base_mime(raw).to_ascii_lowercase();
    match base.as_str() {
        "application/dash+xml"
        | "application/vnd.apple.mpegurl"
        | "application/x-mpegurl"
        | "audio/mpegurl"
        | "audio/x-mpegurl"
        | "video/mp2t"
        | "application/octet-stream"
        | "text/plain" => raw.to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

/// A resolved raw media byte-source target.
pub(crate) struct MediaRoute {
    pub content_type: String,
    pub source: Arc<dyn MediaByteSource>,
}

/// Session-scoped proxy handler backing the bridge's license/manifest/media routes.
pub(crate) struct SessionProxy {
    app: Arc<dyn AppSession>,
    ctx: AppContext,
    outbound_http: Option<reqwest::Client>,
    allow_loopback: bool,
    license_routes: HashMap<RouteId, LicenseRoute>,
    manifest_routes: HashMap<RouteId, ManifestRoute>,
    media_routes: HashMap<RouteId, MediaRoute>,
}

impl SessionProxy {
    #[cfg(test)]
    pub(crate) fn new(
        app: Arc<dyn AppSession>,
        ctx: AppContext,
        manifest_routes: HashMap<RouteId, ManifestRoute>,
        license_routes: HashMap<RouteId, LicenseRoute>,
    ) -> Self {
        let outbound_http = build_proxy_http_client(Some(&ctx.receiver.user_agent), false);
        Self::with_client(
            app,
            ctx,
            outbound_http,
            false,
            manifest_routes,
            license_routes,
            HashMap::new(),
        )
    }

    pub(crate) fn with_client(
        app: Arc<dyn AppSession>,
        ctx: AppContext,
        outbound_http: Option<reqwest::Client>,
        allow_loopback: bool,
        manifest_routes: HashMap<RouteId, ManifestRoute>,
        license_routes: HashMap<RouteId, LicenseRoute>,
        media_routes: HashMap<RouteId, MediaRoute>,
    ) -> Self {
        Self {
            app,
            ctx,
            outbound_http,
            allow_loopback,
            license_routes,
            manifest_routes,
            media_routes,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        app: Arc<dyn AppSession>,
        ctx: AppContext,
        manifest_routes: HashMap<RouteId, ManifestRoute>,
        license_routes: HashMap<RouteId, LicenseRoute>,
    ) -> Self {
        let outbound_http = build_proxy_http_client(Some(&ctx.receiver.user_agent), true);
        Self::with_client(
            app,
            ctx,
            outbound_http,
            true,
            manifest_routes,
            license_routes,
            HashMap::new(),
        )
    }
}

#[async_trait]
impl LicenseHandler for SessionProxy {
    async fn handle_license(
        &self,
        request: WireLicenseRequest,
    ) -> ProxyResult<WireLicenseResponse> {
        let Some(route_id) = request.route_id else {
            return Ok(error_license(400, "missing license route"));
        };
        let Some(route) = self.license_routes.get(&route_id) else {
            return Ok(error_license(404, "unknown license route"));
        };

        let req_bytes = request.body.len();
        let upstream_url = route.upstream_url.clone();
        if let Err(reason) = validate_outbound_url(&upstream_url, self.allow_loopback) {
            tracing::warn!(reason, route = %upstream_url, "blocked restricted license target");
            return Ok(error_license(502, "license target is not permitted"));
        }
        let Some(http) = self.outbound_http.clone() else {
            return Ok(error_license(502, "hardened HTTP client unavailable"));
        };
        let system = route.system;
        let sdk_request = LicenseRequest {
            session_id: request.session_id.clone(),
            body: request.body,
            content_type: request.content_type,
            route_id: Some(route_id.to_string()),
            headers: request.headers,
        };
        let sdk_route = SdkLicenseRoute {
            route_id: route_id.to_string(),
            system,
            upstream_url: upstream_url.clone(),
            headers: route.headers.clone(),
        };
        let forwarder = DefaultLicenseForwarder {
            http,
            allow_loopback: self.allow_loopback,
        };
        tracing::info!(
            session_id = %request.session_id,
            req_bytes,
            ?system,
            upstream = %upstream_url,
            "license request forwarding"
        );
        let started = tokio::time::Instant::now();
        let response = self
            .app
            .resolve_license(&self.ctx, sdk_request, sdk_route, &forwarder)
            .await;
        match &response {
            LicenseResponse { status, body, .. } if *status >= 200 && *status < 300 => {
                tracing::info!(
                    session_id = %request.session_id,
                    status = *status,
                    resp_bytes = body.len(),
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "license response"
                );
            }
            LicenseResponse { status, body, .. } => {
                tracing::warn!(
                    session_id = %request.session_id,
                    status = *status,
                    resp_bytes = body.len(),
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "license response non-2xx"
                );
            }
        }
        Ok(WireLicenseResponse {
            body: response.body,
            content_type: response.content_type,
            status: response.status,
        })
    }
}

#[async_trait]
impl ManifestHandler for SessionProxy {
    async fn handle_manifest(
        &self,
        request: ManifestProxyRequest,
    ) -> ProxyResult<ManifestProxyResponse> {
        let Some(route) = self.manifest_routes.get(&request.route_id) else {
            return Ok(error_manifest(404, "unknown manifest route"));
        };

        let is_head = request.method == http::Method::HEAD;
        let route_file = format!("{}{}", request.route_id, manifest_route_suffix(route.kind));

        let child_url = match request.child {
            Some(index) => {
                let children = route
                    .children
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                match children.list.get(index) {
                    Some(url) => Some(url.clone()),
                    None => return Ok(error_manifest(404, "unknown child playlist")),
                }
            }
            None => None,
        };

        // An app-generated manifest is served as-is (segment URLs are already
        // absolute, so no normalization or upstream fetch is needed).
        let upstream_url = match (&child_url, &route.source) {
            (Some(url), _) => url,
            (None, ManifestSource::Inline(body)) => {
                let content_type = resolve_manifest_content_type(None, route);
                return Ok(ManifestProxyResponse {
                    body: if is_head {
                        Vec::new()
                    } else {
                        route.tokenize(body.clone(), &route_file)
                    },
                    content_type,
                    status: 200,
                    headers: HeaderMap::new(),
                });
            }
            (None, ManifestSource::Upstream(url)) => url,
        };

        let mut headers = filter_upstream_headers(&request.headers);
        for (name, value) in &route.request_headers {
            headers.insert(name.clone(), value.clone());
        }
        if let Err(reason) = validate_outbound_url(upstream_url, self.allow_loopback) {
            tracing::warn!(reason, route = %upstream_url, "blocked restricted manifest target");
            return Ok(error_manifest(502, "manifest target is not permitted"));
        }
        let Some(http) = self.outbound_http.as_ref() else {
            return Ok(error_manifest(502, "hardened HTTP client unavailable"));
        };
        let method = if is_head {
            reqwest::Method::HEAD
        } else {
            reqwest::Method::GET
        };

        let builder = http.request(method, upstream_url).headers(headers);
        let response = match builder.send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(%error, route = %upstream_url, "manifest fetch failed");
                return Ok(error_manifest(502, "manifest request failed"));
            }
        };

        let status = response.status().as_u16();
        let upstream_ct = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        let mut content_type = resolve_manifest_content_type(upstream_ct, route);
        let response_headers = filter_upstream_response_headers(response.headers());

        if is_head {
            return Ok(ManifestProxyResponse {
                body: Vec::new(),
                content_type,
                status,
                headers: response_headers,
            });
        }

        let mut body = match read_body_bounded(response, MAX_MANIFEST_BYTES).await {
            Ok(bytes) => bytes,
            Err(reason) => {
                tracing::warn!(route = %upstream_url, reason, "manifest response read rejected");
                return Ok(error_manifest(502, "manifest request failed"));
            }
        };
        if status < 400 {
            let (normalized, resolved_content_type) =
                normalize_manifest_bytes(&body, upstream_url, Some(&content_type));
            body = route.tokenize(normalized, &route_file);
            content_type = sanitize_manifest_content_type(&resolved_content_type);
        }

        Ok(ManifestProxyResponse {
            body,
            content_type,
            status,
            headers: response_headers,
        })
    }
}

fn media_content_type(raw: &str) -> String {
    if raw.is_empty() {
        "application/octet-stream".to_string()
    } else {
        raw.to_string()
    }
}

#[async_trait]
impl MediaHandler for SessionProxy {
    async fn media_meta(&self, route_id: RouteId) -> Option<MediaProxyMeta> {
        self.media_routes
            .get(&route_id)
            .map(|route| MediaProxyMeta {
                content_type: media_content_type(&route.content_type),
                total_len: route.source.len(),
            })
    }

    async fn handle_media(&self, request: MediaProxyRequest) -> ProxyResult<MediaProxyResponse> {
        let Some(route) = self.media_routes.get(&request.route_id) else {
            return Ok(error_media(404, "unknown media route"));
        };
        let content_type = media_content_type(&route.content_type);
        let total_len = route.source.len();
        if request.method == http::Method::HEAD {
            return Ok(MediaProxyResponse {
                body: bytes::Bytes::new(),
                content_type,
                total_len,
                status: 200,
                headers: HeaderMap::new(),
            });
        }
        match route
            .source
            .read_range(request.start, request.end_exclusive)
            .await
        {
            Ok(body) => Ok(MediaProxyResponse {
                body,
                content_type,
                total_len,
                status: 200,
                headers: HeaderMap::new(),
            }),
            Err(MediaByteError::InvalidRange) => Ok(MediaProxyResponse {
                body: bytes::Bytes::new(),
                content_type: "text/plain".to_string(),
                total_len,
                status: 416,
                headers: HeaderMap::new(),
            }),
            Err(error) => {
                tracing::warn!(%error, route = %request.route_id, "media byte source read failed");
                Ok(error_media(502, "media source read failed"))
            }
        }
    }
}

/// The default license behavior: merge headers and POST to the upstream URL.
struct DefaultLicenseForwarder {
    http: reqwest::Client,
    allow_loopback: bool,
}

impl DefaultLicenseForwarder {
    async fn post(
        &self,
        request: &LicenseRequest,
        route: &SdkLicenseRoute,
    ) -> Result<LicenseResponse, String> {
        validate_outbound_url(&route.upstream_url, self.allow_loopback).map_err(str::to_string)?;
        // Route headers take precedence; add non-hop-by-hop request headers that
        // the route did not already set.
        let mut headers = route.headers.clone();
        for (name, value) in &request.headers {
            if HOP_BY_HOP_REQUEST_HEADERS.contains(&name.as_str()) {
                continue;
            }
            if !headers.contains_key(name) {
                headers.append(name.clone(), value.clone());
            }
        }
        if let Ok(content_type) = HeaderValue::from_str(&request.content_type) {
            if !request.content_type.is_empty() {
                headers.insert(http::header::CONTENT_TYPE, content_type);
            }
        }

        let response = self
            .http
            .post(&route.upstream_url)
            .headers(headers)
            .body(request.body.clone())
            .send()
            .await
            .map_err(|err| err.to_string())?;
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let body = read_body_bounded(response, MAX_LICENSE_RESPONSE_BYTES).await?;
        Ok(LicenseResponse {
            body,
            content_type,
            status,
        })
    }
}

#[async_trait]
impl LicenseForwarder for DefaultLicenseForwarder {
    async fn forward(&self, request: LicenseRequest, route: SdkLicenseRoute) -> LicenseResponse {
        match self.post(&request, &route).await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(%error, route = %route.upstream_url, "license forward failed");
                LicenseResponse {
                    body: b"app license resolution failed".to_vec(),
                    content_type: "application/octet-stream".to_string(),
                    status: 502,
                }
            }
        }
    }
}

fn error_license(status: u16, message: &str) -> WireLicenseResponse {
    WireLicenseResponse {
        body: message.as_bytes().to_vec(),
        content_type: "application/octet-stream".to_string(),
        status,
    }
}

fn error_manifest(status: u16, message: &str) -> ManifestProxyResponse {
    ManifestProxyResponse {
        body: message.as_bytes().to_vec(),
        content_type: "text/plain".to_string(),
        status,
        headers: HeaderMap::new(),
    }
}

fn error_media(status: u16, message: &str) -> MediaProxyResponse {
    MediaProxyResponse {
        body: bytes::Bytes::copy_from_slice(message.as_bytes()),
        content_type: "text/plain".to_string(),
        total_len: None,
        status,
        headers: HeaderMap::new(),
    }
}

/// Convert an app's string-keyed header config into a validated [`HeaderMap`],
/// silently dropping any entries with invalid header names or values.
fn header_map(map: &HashMap<String, String>) -> HeaderMap {
    let mut headers = HeaderMap::with_capacity(map.len());
    for (name, value) in map {
        if let (Ok(name), Ok(value)) = (
            HeaderName::try_from(name.as_str()),
            HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    }
    headers
}

/// The manifest kind to proxy this stream as, or `None` when it is not a
/// manifest (a plain [`StreamSource::Url`] with an unknown kind — e.g. a
/// progressive MP4 — reaches the player directly). Inline manifests are always
/// proxied, classified by their `content_type`.
///
/// `collect_routes` and `rewrite_streams` must agree on this so the registered
/// routes and the rewritten URLs line up.
fn manifest_kind_for(stream: &PlaybackStream) -> Option<ManifestKind> {
    match &stream.source {
        StreamSource::Url(url) => {
            let kind = infer_manifest_kind(Some(&stream.content_type), url);
            (kind != ManifestKind::Unknown).then_some(kind)
        }
        StreamSource::InlineManifest(_) => {
            Some(infer_manifest_kind(Some(&stream.content_type), ""))
        }
        StreamSource::ByteSource(_) => None,
    }
}

/// Collect proxy route maps from the resolved media streams.
pub(crate) fn collect_routes(
    media: &PlaybackMedia,
) -> (
    HashMap<RouteId, ManifestRoute>,
    HashMap<RouteId, LicenseRoute>,
    HashMap<RouteId, MediaRoute>,
) {
    let mut manifest_routes = HashMap::new();
    let mut license_routes = HashMap::new();
    let mut media_routes = HashMap::new();
    for (index, stream) in media.streams.iter().enumerate() {
        if let StreamSource::ByteSource(source) = &stream.source {
            media_routes.insert(
                RouteId::media(index),
                MediaRoute {
                    content_type: stream.content_type.clone(),
                    source: Arc::clone(source),
                },
            );
        }
        if let Some(kind) = manifest_kind_for(stream) {
            let source = match &stream.source {
                StreamSource::Url(url) => ManifestSource::Upstream(url.clone()),
                StreamSource::InlineManifest(body) => {
                    ManifestSource::Inline(body.clone().into_bytes())
                }
                StreamSource::ByteSource(_) => {
                    unreachable!("manifest_kind_for excludes ByteSource")
                }
            };
            manifest_routes.insert(
                RouteId::manifest(index),
                ManifestRoute {
                    kind,
                    content_type: stream.content_type.clone(),
                    source,
                    segment_query: stream.segment_query.clone(),
                    request_headers: header_map(&stream.request_headers),
                    children: Mutex::default(),
                },
            );
        }
        if let Some(drm) = &stream.drm {
            license_routes.insert(
                RouteId::license(index),
                LicenseRoute {
                    system: drm.system,
                    upstream_url: drm.license_url.clone(),
                    headers: header_map(&drm.headers),
                },
            );
        }
    }
    (manifest_routes, license_routes, media_routes)
}

/// Rewrite stream URLs to point at the bridge proxy routes.
///
/// Appends `media_session_id` to each manifest and media proxy URL as a cache-buster
/// (`?v=...`). Without it, two LOADs against the same session produce identical
/// proxy URLs (`/manifest/{session}/m0.mpd`, `/media/{session}/b0`), and players
/// (browser Shaka, Kodi InputStream) serve the first stream's cached response for
/// every subsequent stream switch. Bumping the version per load makes each load a
/// distinct resource so the stream is always re-fetched.
pub(crate) fn rewrite_streams(
    media: &mut PlaybackMedia,
    manifest_base: Option<&str>,
    license_base: Option<&str>,
    media_base: Option<&str>,
    media_session_id: i64,
) {
    for (index, stream) in media.streams.iter_mut().enumerate() {
        if let (StreamSource::ByteSource(_), Some(base)) = (&stream.source, media_base) {
            stream.source = StreamSource::Url(format!(
                "{base}/{route}?v={media_session_id}",
                route = RouteId::media(index),
            ));
        } else if let (Some(kind), Some(base)) = (manifest_kind_for(stream), manifest_base) {
            stream.source = StreamSource::Url(format!(
                "{base}/{route}{}?v={media_session_id}",
                manifest_route_suffix(kind),
                route = RouteId::manifest(index),
            ));
        }
        if let Some(drm) = &mut stream.drm {
            if let Some(base) = license_base {
                drm.license_url = format!("{base}?route={}", RouteId::license(index));
                drm.headers = HashMap::new();
            }
        }
    }
}

/// Convert SDK media into the bridge's player wire payload.
pub(crate) fn to_payload(media: &PlaybackMedia) -> PlaybackMediaPayload {
    PlaybackMediaPayload {
        streams: media
            .streams
            .iter()
            .map(|stream| PlaybackStreamPayload {
                // Proxied streams are rewritten to `Url` before this point; an
                // inline manifest or byte source that reached here unrewritten
                // (no proxy base) has no player-facing URL, so it is dropped to
                // an empty string.
                url: match &stream.source {
                    StreamSource::Url(url) => url.clone(),
                    StreamSource::InlineManifest(_) | StreamSource::ByteSource(_) => String::new(),
                },
                content_type: stream.content_type.clone(),
                drm: stream.drm.as_ref().map(|drm| DrmPayload {
                    system: match drm.system {
                        DrmSystem::Widevine => WireDrmSystem::Widevine,
                        DrmSystem::PlayReady => WireDrmSystem::PlayReady,
                        DrmSystem::ClearKey => WireDrmSystem::ClearKey,
                        DrmSystem::FairPlay => WireDrmSystem::FairPlay,
                    },
                    license_url: drm.license_url.clone(),
                    headers: drm.headers.clone(),
                    server_certificate: drm.server_certificate.clone(),
                    audio_robustness: drm.audio_robustness.clone(),
                }),
                headers: stream.request_headers.clone(),
            })
            .collect(),
        stream_type: media.stream_type,
        title: media.title.clone(),
        subtitle: media.subtitle.clone(),
        images: media.images.clone(),
        duration: media.duration,
        autoplay: media.autoplay,
        start_time: media.start_time,
        playback_rate: media.playback_rate,
        custom_data: media
            .custom_data
            .clone()
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use vibecast_player_api::ManifestHandler;
    use vibecast_sdk::{
        LoadRequest, MediaResolveError, NoopSenderChannel, ReceiverContext, StreamType,
    };

    /// A session whose media resolution the manifest proxy never invokes.
    struct UnreachableSession;

    #[async_trait]
    impl AppSession for UnreachableSession {
        async fn resolve_media(
            &self,
            _ctx: &AppContext,
            _request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            unreachable!("the manifest proxy never resolves media")
        }
    }

    fn test_context() -> AppContext {
        AppContext::new(
            "sess",
            "transport",
            "APP",
            reqwest::Client::new(),
            ReceiverContext::new("vibecast", "Model", "dev", PathBuf::new()),
            Arc::new(NoopSenderChannel),
        )
    }

    fn inline_media() -> PlaybackMedia {
        PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::inline_manifest(
                "<MPD>body</MPD>",
                "application/dash+xml",
            )],
            StreamType::Buffered,
        )
    }

    #[test]
    fn inline_stream_registers_inline_manifest_route() {
        let (manifest_routes, license_routes, media_routes) = collect_routes(&inline_media());
        assert!(license_routes.is_empty());
        assert!(media_routes.is_empty());
        let route = manifest_routes
            .get(&RouteId::manifest(0))
            .expect("inline stream should register a manifest route");
        assert!(matches!(route.kind, ManifestKind::Dash));
        assert!(
            matches!(&route.source, ManifestSource::Inline(body) if body == b"<MPD>body</MPD>")
        );
    }

    #[test]
    fn rewrite_and_payload_expose_the_proxy_url_for_inline() {
        let mut media = inline_media();
        rewrite_streams(
            &mut media,
            Some("http://proxy/manifest/sess"),
            None,
            None,
            7,
        );
        assert_eq!(
            media.streams[0].source.as_url(),
            Some("http://proxy/manifest/sess/m0.mpd?v=7")
        );
        assert_eq!(
            to_payload(&media).streams[0].url,
            "http://proxy/manifest/sess/m0.mpd?v=7"
        );
    }

    #[test]
    fn stream_request_headers_reach_route_and_player_payload() {
        let mut media = PlaybackMedia::new(
            "sess",
            vec![
                PlaybackStream::url("https://cdn.example/stream.mpd", "application/dash+xml")
                    .with_request_header("User-Agent", "Agent/1"),
            ],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        assert_eq!(
            manifest_routes[&RouteId::manifest(0)].request_headers["user-agent"],
            "Agent/1"
        );
        rewrite_streams(
            &mut media,
            Some("http://proxy/manifest/sess"),
            None,
            None,
            1,
        );
        assert_eq!(
            to_payload(&media).streams[0].headers,
            HashMap::from([("User-Agent".to_string(), "Agent/1".to_string())])
        );
    }

    #[tokio::test]
    async fn upstream_manifest_fetch_uses_app_request_headers_over_the_players() {
        use wiremock::matchers::{header, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header("user-agent", "Agent/1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/dash+xml")
                    .set_body_string("<MPD/>"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/stream.mpd", server.uri()),
                "application/dash+xml",
            )
            .with_request_header("User-Agent", "Agent/1")],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        let mut player_headers = HeaderMap::new();
        player_headers.insert(
            http::header::USER_AGENT,
            HeaderValue::from_static("Kodi/21"),
        );

        let response = proxy
            .handle_manifest(ManifestProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::manifest(0),
                method: http::Method::GET,
                headers: player_headers,
                child: None,
            })
            .await
            .unwrap();
        assert_eq!(response.status, 200);
    }

    #[tokio::test]
    async fn hls_segment_query_reaches_child_playlist_segments() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/master.m3u8"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nvideo/hi.m3u8\n"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/video/hi.m3u8"))
            .and(query_param("t", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://key\"\n\
                 #EXTINF:4.0,\ns1.m4s\n",
            ))
            .expect(1)
            .mount(&server)
            .await;

        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/master.m3u8", server.uri()),
                "application/vnd.apple.mpegurl",
            )
            .with_segment_query("t=1")],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        let request = |child| ManifestProxyRequest {
            session_id: "sess".into(),
            route_id: RouteId::manifest(0),
            method: http::Method::GET,
            headers: HeaderMap::new(),
            child,
        };

        let master = proxy.handle_manifest(request(None)).await.unwrap();
        let master = String::from_utf8(master.body).unwrap();
        assert!(master.contains("\nm0.m3u8?child=0\n"), "{master}");

        let child = proxy.handle_manifest(request(Some(0))).await.unwrap();
        let child = String::from_utf8(child.body).unwrap();
        assert!(
            child.contains(&format!("{}/video/s1.m4s?t=1\n", server.uri())),
            "{child}"
        );
        assert!(child.contains(r#"URI="skd://key""#), "{child}");

        let unknown = proxy.handle_manifest(request(Some(9))).await.unwrap();
        assert_eq!(unknown.status, 404);
    }

    #[tokio::test]
    async fn inline_manifest_segments_get_the_segment_query() {
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::inline_manifest(
                "<MPD><SegmentTemplate media=\"https://cdn.example/$Number$.m4s\"/></MPD>",
                "application/dash+xml",
            )
            .with_segment_query("t=1")],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::new(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        let response = proxy
            .handle_manifest(ManifestProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::manifest(0),
                method: http::Method::GET,
                headers: HeaderMap::new(),
                child: None,
            })
            .await
            .unwrap();
        let body = String::from_utf8(response.body).unwrap();
        assert!(body.contains("$Number$.m4s?t=1"), "{body}");
    }

    #[tokio::test]
    async fn handle_manifest_serves_inline_body_without_upstream_fetch() {
        let ctx = test_context();
        let mut manifest_routes = HashMap::new();
        manifest_routes.insert(
            RouteId::manifest(0),
            ManifestRoute {
                kind: ManifestKind::Dash,
                content_type: "application/dash+xml".to_string(),
                source: ManifestSource::Inline(b"<MPD>inline</MPD>".to_vec()),
                segment_query: None,
                request_headers: HeaderMap::new(),
                children: Mutex::default(),
            },
        );
        let proxy = SessionProxy::new(
            Arc::new(UnreachableSession),
            ctx,
            manifest_routes,
            HashMap::new(),
        );

        let get = proxy
            .handle_manifest(ManifestProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::manifest(0),
                method: http::Method::GET,
                headers: HeaderMap::new(),
                child: None,
            })
            .await
            .unwrap();
        assert_eq!(get.status, 200);
        assert_eq!(get.content_type, "application/dash+xml");
        assert_eq!(get.body, b"<MPD>inline</MPD>");

        let head = proxy
            .handle_manifest(ManifestProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::manifest(0),
                method: http::Method::HEAD,
                headers: HeaderMap::new(),
                child: None,
            })
            .await
            .unwrap();
        assert!(head.body.is_empty());
        assert_eq!(head.content_type, "application/dash+xml");
    }

    #[test]
    fn dns_filter_rejects_loopback_link_local_and_empty_sets() {
        use std::net::SocketAddr;
        let public: SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert_eq!(
            vibecast_sdk::filter_resolved_addrs([public], false).unwrap(),
            vec![public]
        );
        assert!(
            vibecast_sdk::filter_resolved_addrs(std::iter::empty::<SocketAddr>(), false).is_err()
        );

        for restricted in [
            "127.0.0.1:80",
            "169.254.169.254:80",
            "100.100.100.200:80",
            "255.255.255.255:80",
            "0.0.0.0:80",
            "[::1]:80",
            "[fe80::1]:80",
            "[fd00:ec2::254]:80",
            "[::ffff:127.0.0.1]:80",
        ] {
            let addr: SocketAddr = restricted.parse().unwrap();
            assert!(
                vibecast_sdk::filter_resolved_addrs([public, addr], false).is_err(),
                "expected DNS filter to reject {restricted}"
            );
        }
    }

    #[tokio::test]
    async fn production_manifest_proxy_blocks_loopback_and_redirects_to_restricted_ips() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/redirect.mpd"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hop1"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/hop2", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hop2"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/hop3", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hop3"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/hop4", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hop4"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/hop5", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hop5"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/hop6", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hop6"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/html.mpd"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(b"<MPD/>", "text/html; charset=utf-8"),
            )
            .mount(&server)
            .await;

        let req = ManifestProxyRequest {
            session_id: "sess".into(),
            route_id: RouteId::manifest(0),
            method: http::Method::GET,
            headers: HeaderMap::new(),
            child: None,
        };

        // Production SessionProxy::new (allow_loopback = false) blocks direct loopback up front.
        let direct_media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/redirect.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        let (direct_routes, _, _) = collect_routes(&direct_media);
        let prod_proxy = SessionProxy::new(
            Arc::new(UnreachableSession),
            test_context(),
            direct_routes,
            HashMap::new(),
        );
        let direct_resp = prod_proxy.handle_manifest(req.clone()).await.unwrap();
        assert_eq!(direct_resp.status, 502);

        // Production license proxy also blocks loopback/restricted targets.
        let lic_routes = HashMap::from([(
            RouteId::license(0),
            LicenseRoute {
                system: DrmSystem::ClearKey,
                upstream_url: format!("{}/license", server.uri()),
                headers: HeaderMap::new(),
            },
        )]);
        let lic_proxy = SessionProxy::new(
            Arc::new(UnreachableSession),
            test_context(),
            HashMap::new(),
            lic_routes,
        );
        let lic_resp = lic_proxy
            .handle_license(WireLicenseRequest {
                session_id: "sess".into(),
                body: b"q".to_vec(),
                content_type: "application/octet-stream".into(),
                route_id: Some(RouteId::license(0)),
                headers: HeaderMap::new(),
            })
            .await
            .unwrap();
        assert_eq!(lic_resp.status, 502);

        // Even with loopback allowed in test, a 302 redirect to link-local metadata must be blocked.
        let (redir_routes, _, _) = collect_routes(&direct_media);
        let redir_proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            redir_routes,
            HashMap::new(),
        );
        let redir_resp = redir_proxy.handle_manifest(req.clone()).await.unwrap();
        assert_eq!(redir_resp.status, 502);

        // Redirect exhaustion (> 5 hops) must fail closed (502), never returning raw 302 Location.
        let loop_media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/hop1", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        let (loop_routes, _, _) = collect_routes(&loop_media);
        let loop_proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            loop_routes,
            HashMap::new(),
        );
        let loop_resp = loop_proxy.handle_manifest(req.clone()).await.unwrap();
        assert_eq!(loop_resp.status, 502);

        // Upstream text/html Content-Type must be sanitized on the same-origin bridge.
        let html_media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/html.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        let (html_routes, _, _) = collect_routes(&html_media);
        let html_proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            html_routes,
            HashMap::new(),
        );
        let html_resp = html_proxy.handle_manifest(req).await.unwrap();
        assert_eq!(html_resp.status, 200);
        assert_eq!(html_resp.content_type, "application/octet-stream");

        // Inline manifests also sanitize Content-Type, and ChildRegistry bounds growth.
        let inline_media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::inline_manifest(
                "#EXTM3U\n#EXT-X-VERSION:3\n",
                "text/html; charset=utf-8",
            )],
            StreamType::Buffered,
        );
        let (inline_routes, _, _) = collect_routes(&inline_media);
        let inline_proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            inline_routes,
            HashMap::new(),
        );
        let inline_resp = inline_proxy
            .handle_manifest(ManifestProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::manifest(0),
                method: http::Method::GET,
                headers: HeaderMap::new(),
                child: None,
            })
            .await
            .unwrap();
        assert_eq!(inline_resp.status, 200);
        assert_eq!(inline_resp.content_type, "application/octet-stream");

        let cap_route = ManifestRoute {
            kind: ManifestKind::Hls,
            content_type: "application/vnd.apple.mpegurl".into(),
            source: ManifestSource::Inline(Vec::new()),
            segment_query: None,
            request_headers: HeaderMap::new(),
            children: Mutex::default(),
        };
        for i in 0..MAX_HLS_CHILDREN {
            assert_eq!(cap_route.child(&format!("https://cdn.example/{i}.m3u8")), i);
        }
        assert_eq!(
            cap_route.child("https://cdn.example/overflow.m3u8"),
            usize::MAX
        );
    }

    #[derive(Debug)]
    struct MemByteSource(bytes::Bytes);

    #[async_trait]
    impl MediaByteSource for MemByteSource {
        fn len(&self) -> Option<u64> {
            Some(self.0.len() as u64)
        }

        async fn read_range(
            &self,
            start: u64,
            end_exclusive: Option<u64>,
        ) -> Result<bytes::Bytes, MediaByteError> {
            let start = usize::try_from(start).map_err(|_| MediaByteError::InvalidRange)?;
            if start > self.0.len() {
                return Err(MediaByteError::InvalidRange);
            }
            let end = match end_exclusive {
                Some(end) => usize::try_from(end)
                    .map_err(|_| MediaByteError::InvalidRange)?
                    .min(self.0.len()),
                None => self.0.len(),
            };
            Ok(self.0.slice(start..end))
        }
    }

    #[tokio::test]
    async fn byte_source_collects_rewrites_and_serves_ranges() {
        let source: Arc<dyn MediaByteSource> =
            Arc::new(MemByteSource(bytes::Bytes::from_static(b"0123456789")));
        let mut media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::byte_source(source, "audio/ogg")],
            StreamType::Buffered,
        );
        let (manifest_routes, license_routes, media_routes) = collect_routes(&media);
        assert!(manifest_routes.is_empty());
        assert!(license_routes.is_empty());
        assert!(media_routes.contains_key(&RouteId::media(0)));

        // Unrewritten byte source produces empty URL rather than panicking.
        assert_eq!(to_payload(&media).streams[0].url, "");

        rewrite_streams(&mut media, None, None, Some("http://proxy/media/sess"), 42);
        assert_eq!(
            media.streams[0].source.as_url(),
            Some("http://proxy/media/sess/b0?v=42")
        );
        assert_eq!(
            to_payload(&media).streams[0].url,
            "http://proxy/media/sess/b0?v=42"
        );

        let proxy = SessionProxy::with_client(
            Arc::new(UnreachableSession),
            test_context(),
            None,
            false,
            manifest_routes,
            license_routes,
            media_routes,
        );
        let meta = proxy.media_meta(RouteId::media(0)).await.unwrap();
        assert_eq!(meta.content_type, "audio/ogg");
        assert_eq!(meta.total_len, Some(10));
        assert!(proxy.media_meta(RouteId::media(1)).await.is_none());

        let resp = proxy
            .handle_media(MediaProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::media(0),
                method: http::Method::GET,
                headers: HeaderMap::new(),
                start: 2,
                end_exclusive: Some(6),
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, bytes::Bytes::from_static(b"2345"));
    }
}

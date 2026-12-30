//! Session-scoped DRM-license, manifest, and byte-source media proxy handler.
//!
//! Handles the proxied license/manifest requests and the stream-URL rewriting.
//! Registered with the player bridge under a key per load, it runs inside the
//! bridge's HTTP handler tasks (not the hub actor), so its upstream fetches
//! never block message routing.
//!
//! License requests are dispatched to the app session's `resolve_license`,
//! which by default forwards them via [`DefaultLicenseForwarder`]; apps like
//! Prime Video override it for custom DRM handling.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use http::{HeaderMap, HeaderName, HeaderValue};
use tokio::sync::Semaphore;
use vibecast_player_api::headers::{
    connection_header_tokens, filter_upstream_headers, filter_upstream_response_headers,
    HOP_BY_HOP_REQUEST_HEADERS,
};
use vibecast_player_api::{
    append_segment_query, default_manifest_content_type, infer_manifest_kind,
    manifest_route_suffix, normalize_dash_with_query, normalize_manifest_bytes, proxy_hls_children,
    with_missing_query, DrmPayload, DrmSystem as WireDrmSystem, LicenseHandler,
    LicenseRequest as WireLicenseRequest, LicenseResponse as WireLicenseResponse, ManifestHandler,
    ManifestKind, ManifestProxyRequest, ManifestProxyResponse, MediaHandler, MediaProxyMeta,
    MediaProxyRequest, MediaProxyResponse, PlaybackMediaPayload, PlaybackStreamPayload,
    ProxyResult, RouteId,
};
use vibecast_sdk::{
    base_mime, build_hardened_http_client, build_same_host_http_client, infer_container,
    read_body_bounded, validate_outbound_url, AppContext, AppSession, DrmSystem, LicenseForwarder,
    LicenseRequest, LicenseResponse, LicenseRoute as SdkLicenseRoute, MediaByteError,
    MediaByteSource, PlaybackMedia, PlaybackStream, StreamSource,
};

use crate::coordinator::non_empty;

const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_LICENSE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_PROXY_REDIRECTS: usize = 5;
const MAX_HLS_CHILDREN: usize = 4096;
const PROXY_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// How many manifests the proxy rewrites at once, over all receivers. Each load
/// rewrites one at a time, so that a session cannot take every place. A sender can
/// choose the manifest, and rewriting one of [`MAX_MANIFEST_BYTES`] can take more
/// than 100 MB, so waiting is better than running out of memory.
static MANIFEST_REWRITES: Semaphore = Semaphore::const_new(2);

/// The proxy refuses a request that carries this header, and sends it with its own
/// manifest and default license requests. A sender can make a route's upstream URL
/// name a route of this bridge, which would otherwise call itself without end. A
/// license request that an app sends itself does not carry it.
const PROXY_MARKER: HeaderName = HeaderName::from_static("x-vibecast-proxy");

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
    /// Serve these app-generated manifest bytes, whose URLs are already absolute,
    /// with only `segment_query` applied.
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
    /// Parameters (CDN auth tokens) that the proxy adds to the segment, HLS child
    /// playlist and refresh URLs of the manifest, unless a URL already has them.
    pub segment_query: Option<String>,
    /// App-required headers for the upstream fetch; they override the player's.
    pub request_headers: HeaderMap,
    /// Upstream URLs of the HLS child playlists this route has rewritten to
    /// `?child={index}` (only when `segment_query` or `request_headers` is set).
    pub children: Mutex<ChildRegistry>,
    /// Where the last DASH manifest with a `<Location>` said to refresh from. A
    /// manifest without one keeps it; a 4xx answer other than 408 and 429, or
    /// [`MAX_REFRESH_FAILURES`], clears it.
    pub refresh_url: Mutex<RefreshUrl>,
}

#[derive(Default)]
pub(crate) struct RefreshUrl {
    /// `None` refreshes from the route's own source.
    url: Option<String>,
    /// `GET`s of the route's own manifest started since the last one that
    /// succeeded. A player that gives up waiting cancels its fetch, so failures
    /// cannot be counted as they end.
    unanswered: u32,
}

/// How many fetches of a refresh URL may fail in a row before the route starts
/// over from its own source, which may open a different session. After a 4xx answer
/// other than 408 and 429 it starts over at once.
const MAX_REFRESH_FAILURES: u32 = 3;

impl ManifestRoute {
    fn has_credentials(&self) -> bool {
        self.segment_query.is_some() || !self.request_headers.is_empty()
    }

    fn needs_rewrite(&self) -> bool {
        self.segment_query.is_some()
            || (self.kind == ManifestKind::Hls && !self.request_headers.is_empty())
    }

    /// Rewrite the URLs of a normalized manifest body as `segment_query` and
    /// `request_headers` require. With either, an HLS master playlist gets its
    /// children routed back through `route_file` (refusing cross-origin URIs
    /// and HTTPS-to-HTTP downgrades). With `segment_query`, any other manifest
    /// gets it on every segment URL.
    fn rewrite_urls(&self, body: Vec<u8>, route_file: &str, base_url: Option<&str>) -> Vec<u8> {
        let query = self.segment_query.as_deref();
        if self.kind == ManifestKind::Hls && self.has_credentials() {
            if let Some(master) = proxy_hls_children(&body, route_file, query, |uri| {
                if let Some(base) = base_url {
                    if !is_safe_followup_url(base, uri, self.has_credentials()) {
                        tracing::warn!(
                            target = %redact_url(uri),
                            "not proxying cross-origin or downgraded HLS child playlist"
                        );
                        return None;
                    }
                }
                self.child(uri)
            }) {
                return master;
            }
        }
        match query {
            Some(query) => append_segment_query(&body, self.kind, query),
            None => body,
        }
    }

    fn refresh_url(&self) -> MutexGuard<'_, RefreshUrl> {
        self.refresh_url
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The URL for the next fetch, or `None` for the route's own source. A `HEAD`
    /// does not count: its success proves nothing about the manifest.
    fn next_refresh_url(&self, is_head: bool) -> Option<String> {
        let mut refresh = self.refresh_url();
        if refresh.unanswered >= MAX_REFRESH_FAILURES {
            *refresh = RefreshUrl::default();
        }
        refresh.unanswered += u32::from(!is_head);
        refresh.url.clone()
    }

    /// The index of child playlist `uri`, registering it on first sight.
    /// Returns `None` if the registry is full.
    fn child(&self, uri: &str) -> Option<usize> {
        let mut children = self.children.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&idx) = children.index_by_uri.get(uri) {
            return Some(idx);
        }
        if children.list.len() >= MAX_HLS_CHILDREN {
            tracing::debug!(
                limit = MAX_HLS_CHILDREN,
                "too many HLS child playlists; leaving one unproxied"
            );
            return None;
        }
        let idx = children.list.len();
        let owned = uri.to_string();
        children.list.push(owned.clone());
        children.index_by_uri.insert(owned, idx);
        Some(idx)
    }
}

/// Whether `to` may receive a follow-up request derived from `from` (rejecting
/// HTTPS-to-HTTP downgrades and, when `require_same_origin`, cross-origin targets).
/// Parses each URL once.
fn is_safe_followup_url(from: &str, to: &str, require_same_origin: bool) -> bool {
    let (Ok(from), Ok(to)) = (reqwest::Url::parse(from), reqwest::Url::parse(to)) else {
        return false;
    };
    if from.scheme() == "https" && to.scheme() == "http" {
        return false;
    }
    !require_same_origin || from.origin() == to.origin()
}

/// The length of the `http(s)://` prefix of `text`, in any case and with any
/// number of slashes, which URL parsers accept too.
pub(crate) fn http_scheme_len(text: &str) -> Option<usize> {
    ["http:", "https:"].iter().find_map(|scheme| {
        text.get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
            .then(|| text.len() - text[scheme.len()..].trim_start_matches(['/', '\\']).len())
    })
}

/// `url` cut to scheme and host, for logging: media, manifest and license URLs
/// often carry access tokens. A value that is not an `http(s)` URL, such as an
/// opaque content id, is treated as text (see [`redact_urls`]).
pub(crate) fn redact_url(url: &str) -> String {
    let url = url.trim();
    let Some(scheme_len) = http_scheme_len(url) else {
        // A malformed URL can carry a token too.
        return redact_urls(url.split('?').next().unwrap_or_default());
    };
    let (scheme, rest) = url.split_at(scheme_len);
    let host_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let host = &rest[..host_end];
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let cut = if host_end < rest.len() { "/..." } else { "" };
    format!("{scheme}{host}{cut}")
}

/// `text` with every `http(s)` URL in it cut to scheme and host, for logging
/// error messages. A URL ends at whitespace, `"`, `<` or `>`, which cannot
/// appear in a valid one; use [`redact_url`] for a value that is itself a URL
/// from outside.
pub(crate) fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.char_indices().find_map(|(at, c)| {
        (matches!(c, 'h' | 'H') && http_scheme_len(&rest[at..]).is_some()).then_some(at)
    }) {
        let (before, url) = rest.split_at(start);
        let end = url
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>'))
            .unwrap_or(url.len());
        out.push_str(before);
        out.push_str(&redact_url(&url[..end]));
        rest = &url[end..];
    }
    out.push_str(rest);
    out
}

/// The hub's SSRF-hardened HTTP clients.
#[derive(Clone)]
pub(crate) struct HardenedClients {
    /// For manifests and the media pipeline.
    pub outbound: reqwest::Client,
    /// For licenses and credentialed manifest fetches. The app's headers may hold a
    /// token, which must not follow a redirect to another host.
    same_origin: reqwest::Client,
}

pub(crate) fn build_hardened_clients(
    user_agent: &str,
    allow_loopback: bool,
) -> Option<HardenedClients> {
    let build = |build: fn(_, _, _, _) -> _| {
        build(
            Some(user_agent),
            allow_loopback,
            MAX_PROXY_REDIRECTS,
            PROXY_REQUEST_TIMEOUT,
        )
    };
    build(build_hardened_http_client)
        .and_then(|outbound| {
            let same_origin = build(build_same_host_http_client)?;
            Ok(HardenedClients {
                outbound,
                same_origin,
            })
        })
        .inspect_err(|error: &reqwest::Error| {
            tracing::error!(%error, "failed to construct hardened HTTP clients; proxy requests and loads will fail closed");
        })
        .ok()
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

/// `raw` without its parameters if it is an allowed MIME type, else
/// `application/octet-stream`. A browser reads
/// `text/plain;, text/html` as HTML, so nothing after the type may pass.
fn sanitize_manifest_content_type(raw: &str) -> String {
    let base = base_mime(raw).to_ascii_lowercase();
    let is_allowed = matches!(infer_container(&base), Some("dash" | "hls"))
        || matches!(base.as_str(), "video/mp2t" | "text/plain");
    if is_allowed {
        base
    } else {
        "application/octet-stream".to_string()
    }
}

/// Players ignore a license's type, but a browser opening the license URL would
/// run HTML, XML (SVG, XHTML) or a script as part of the bridge's origin.
fn sanitize_license_content_type(raw: String) -> String {
    let base = base_mime(&raw).to_ascii_lowercase();
    let active = base.starts_with("text/") && base != "text/plain"
        || ["html", "xml", "script"]
            .iter()
            .any(|kind| base.contains(kind));
    if active {
        "application/octet-stream".to_string()
    } else {
        raw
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
    http: Option<HardenedClients>,
    allow_loopback: bool,
    /// The one place this load has among [`MANIFEST_REWRITES`].
    rewrites: Arc<Semaphore>,
    license_routes: HashMap<RouteId, LicenseRoute>,
    manifest_routes: HashMap<RouteId, Arc<ManifestRoute>>,
    media_routes: HashMap<RouteId, MediaRoute>,
}

impl SessionProxy {
    #[cfg(test)]
    pub(crate) fn for_test_without_loopback(
        app: Arc<dyn AppSession>,
        ctx: AppContext,
        manifest_routes: HashMap<RouteId, ManifestRoute>,
        license_routes: HashMap<RouteId, LicenseRoute>,
    ) -> Self {
        let http = build_hardened_clients(&ctx.receiver.user_agent, false);
        Self::with_client(
            app,
            ctx,
            http,
            false,
            manifest_routes,
            license_routes,
            HashMap::new(),
        )
    }

    pub(crate) fn with_client(
        app: Arc<dyn AppSession>,
        ctx: AppContext,
        http: Option<HardenedClients>,
        allow_loopback: bool,
        manifest_routes: HashMap<RouteId, ManifestRoute>,
        license_routes: HashMap<RouteId, LicenseRoute>,
        media_routes: HashMap<RouteId, MediaRoute>,
    ) -> Self {
        Self {
            app,
            ctx,
            http,
            allow_loopback,
            rewrites: Arc::new(Semaphore::new(1)),
            license_routes,
            manifest_routes: manifest_routes
                .into_iter()
                .map(|(id, route)| (id, Arc::new(route)))
                .collect(),
            media_routes,
        }
    }

    /// Run `rewrite` off the async workers, once the load and the process have a
    /// place for it. The sender can choose the manifest, and parsing a large one
    /// would hold up everything else on a worker. `None` if it panicked.
    async fn rewrite_manifest<T: Send + 'static>(
        &self,
        route: &Arc<ManifestRoute>,
        rewrite: impl FnOnce(&ManifestRoute) -> T + Send + 'static,
    ) -> Option<T> {
        let route = Arc::clone(route);
        let place = Arc::clone(&self.rewrites).acquire_owned().await;
        let permit = MANIFEST_REWRITES.acquire().await;
        tokio::task::spawn_blocking(move || {
            // A request that ends early leaves its rewrite running.
            let _places = (place, permit);
            rewrite(&route)
        })
        .await
        .inspect_err(|_| tracing::error!("manifest rewrite panicked"))
        .ok()
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        app: Arc<dyn AppSession>,
        ctx: AppContext,
        manifest_routes: HashMap<RouteId, ManifestRoute>,
        license_routes: HashMap<RouteId, LicenseRoute>,
    ) -> Self {
        let http = build_hardened_clients(&ctx.receiver.user_agent, true);
        Self::with_client(
            app,
            ctx,
            http,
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

        if request.headers.contains_key(PROXY_MARKER) {
            tracing::warn!(route = %route_id, "license route refers to a license route");
            return Ok(error_license(508, "license proxy loop"));
        }

        let req_bytes = request.body.len();
        let upstream_url = route.upstream_url.clone();
        if let Err(reason) = validate_outbound_url(&upstream_url, self.allow_loopback) {
            tracing::warn!(reason, route = %redact_url(&upstream_url), "blocked restricted license target");
            return Ok(error_license(502, "license target is not permitted"));
        }
        let Some(http) = self.http.as_ref().map(|http| http.same_origin.clone()) else {
            return Ok(error_license(502, "hardened HTTP client unavailable"));
        };
        let system = route.system;
        let sdk_request = LicenseRequest {
            // The request names the load's proxy key.
            session_id: self.ctx.session_id.clone(),
            body: request.body,
            content_type: request.content_type,
            route_id: Some(route_id.to_string()),
            headers: filter_upstream_headers(&request.headers),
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
            session_id = %self.ctx.session_id,
            req_bytes,
            ?system,
            upstream = %redact_url(&upstream_url),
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
                    session_id = %self.ctx.session_id,
                    status = *status,
                    resp_bytes = body.len(),
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "license response"
                );
            }
            LicenseResponse { status, body, .. } => {
                tracing::warn!(
                    session_id = %self.ctx.session_id,
                    status = *status,
                    resp_bytes = body.len(),
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "license response non-2xx"
                );
            }
        }
        Ok(WireLicenseResponse {
            body: response.body,
            content_type: sanitize_license_content_type(response.content_type),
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

        if request.headers.contains_key(PROXY_MARKER) {
            tracing::warn!(route = %request.route_id, "manifest route refers to a manifest route");
            return Ok(error_manifest(508, "manifest proxy loop"));
        }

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

        // An app-generated manifest needs no upstream fetch or normalization: its
        // URLs are already absolute.
        let upstream_url = match (&child_url, &route.source) {
            (Some(url), _) => url.clone(),
            (None, ManifestSource::Inline(body)) => {
                let content_type = resolve_manifest_content_type(None, route);
                let body = if is_head {
                    Vec::new()
                } else if !route.needs_rewrite() {
                    body.clone()
                } else {
                    let body = body.clone();
                    let rewritten = self
                        .rewrite_manifest(route, move |route| {
                            route.rewrite_urls(body, &route_file, None)
                        })
                        .await;
                    let Some(body) = rewritten else {
                        return Ok(error_manifest(502, "manifest request failed"));
                    };
                    body
                };
                return Ok(ManifestProxyResponse {
                    body,
                    content_type,
                    status: 200,
                    headers: HeaderMap::new(),
                });
            }
            (None, ManifestSource::Upstream(url)) => route
                .next_refresh_url(is_head)
                .unwrap_or_else(|| url.clone()),
        };

        let mut headers = filter_upstream_headers(&request.headers);
        for (name, value) in &route.request_headers {
            headers.insert(name.clone(), value.clone());
        }
        headers.insert(PROXY_MARKER, HeaderValue::from_static("1"));
        if let Err(reason) = validate_outbound_url(&upstream_url, self.allow_loopback) {
            tracing::warn!(reason, route = %redact_url(&upstream_url), "blocked restricted manifest target");
            return Ok(error_manifest(502, "manifest target is not permitted"));
        }
        let Some(http) = self.http.as_ref().map(|http| {
            if route.has_credentials() {
                &http.same_origin
            } else {
                &http.outbound
            }
        }) else {
            return Ok(error_manifest(502, "hardened HTTP client unavailable"));
        };
        let method = if is_head {
            reqwest::Method::HEAD
        } else {
            reqwest::Method::GET
        };

        let builder = http.request(method, &upstream_url).headers(headers);
        let response = match builder.send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(
                    error = %error.without_url(),
                    route = %redact_url(&upstream_url),
                    "manifest fetch failed"
                );
                return Ok(error_manifest(502, "manifest request failed"));
            }
        };

        let status = response.status().as_u16();
        // Relative references resolve against the URL after any redirects.
        let final_url = response.url().to_string();
        let upstream_ct = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        let content_type = resolve_manifest_content_type(upstream_ct, route);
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
                tracing::warn!(
                    route = %redact_url(&upstream_url),
                    reason = %redact_urls(&reason),
                    "manifest response read rejected"
                );
                return Ok(error_manifest(502, "manifest request failed"));
            }
        };
        if status < 400 {
            let base_url = final_url.clone();
            let rewritten = self
                .rewrite_manifest(route, move |route| match &route.segment_query {
                    Some(query) if route.kind == ManifestKind::Dash => {
                        normalize_dash_with_query(&body, &base_url, query)
                    }
                    _ => {
                        let mut normalized = normalize_manifest_bytes(&body, &base_url, route.kind);
                        normalized.body =
                            route.rewrite_urls(normalized.body, &route_file, Some(&base_url));
                        normalized
                    }
                })
                .await;
            let Some(normalized) = rewritten else {
                return Ok(error_manifest(502, "manifest request failed"));
            };
            body = normalized.body;
            let mut refresh = route.refresh_url();
            refresh.unanswered = 0;
            if let Some(url) = normalized.refresh_url {
                if !is_safe_followup_url(&final_url, &url, route.has_credentials()) {
                    tracing::warn!(
                        route = %redact_url(&url),
                        "ignoring cross-origin or downgraded manifest location"
                    );
                    refresh.url = None;
                } else {
                    // The CDN authorizes refreshes by the same token as segments.
                    let url = match &route.segment_query {
                        Some(query) => with_missing_query(&url, query),
                        None => url,
                    };
                    refresh.url = match validate_outbound_url(&url, self.allow_loopback) {
                        Ok(_) => Some(url),
                        Err(reason) => {
                            tracing::warn!(reason, route = %redact_url(&url), "ignoring restricted manifest location");
                            None
                        }
                    };
                }
            }
        } else if (400..500).contains(&status) && !matches!(status, 408 | 429) {
            // The refresh URL is gone (e.g. an expired session), so the next
            // refresh starts over from the original URL.
            *route.refresh_url() = RefreshUrl::default();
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
            }),
            Err(MediaByteError::InvalidRange) => Ok(MediaProxyResponse {
                body: bytes::Bytes::new(),
                content_type: "text/plain".to_string(),
                total_len,
                status: 416,
            }),
            Err(error) => {
                tracing::warn!(
                    error = %redact_urls(&error.to_string()),
                    route = %request.route_id,
                    "media byte source read failed"
                );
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
        // Route headers take precedence over the player's, except Content-Type:
        // that describes the body, which is the request's. Strip hop-by-hop
        // headers (and any header listed in Connection) from both sources.
        let mut headers = route.headers.clone();
        let conn_tokens = connection_header_tokens(&headers);
        for name in HOP_BY_HOP_REQUEST_HEADERS
            .iter()
            .filter_map(|n| HeaderName::from_bytes(n.as_bytes()).ok())
            .chain(conn_tokens)
        {
            headers.remove(name);
        }
        let filtered_request_headers = filter_upstream_headers(&request.headers);
        for (name, value) in &filtered_request_headers {
            if !headers.contains_key(name) {
                headers.append(name.clone(), value.clone());
            }
        }
        if let Ok(content_type) = HeaderValue::from_str(&request.content_type) {
            if !request.content_type.is_empty() {
                headers.insert(http::header::CONTENT_TYPE, content_type);
            }
        }
        headers.insert(PROXY_MARKER, HeaderValue::from_static("1"));

        let response = self
            .http
            .post(&route.upstream_url)
            .headers(headers)
            .body(request.body.clone())
            .send()
            .await
            .map_err(|err| err.without_url().to_string())?;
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
                tracing::warn!(
                    error = %redact_urls(&error),
                    route = %redact_url(&route.upstream_url),
                    "license forward failed"
                );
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
    }
}

/// Convert an app's string-keyed header config into a validated [`HeaderMap`],
/// dropping any entries with invalid header names or values.
fn header_map(map: &HashMap<String, String>) -> HeaderMap {
    let mut headers = HeaderMap::with_capacity(map.len());
    for (name, value) in map {
        if let (Ok(name), Ok(value)) = (
            HeaderName::try_from(name.as_str()),
            HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        } else {
            // Never the value: it may be a token.
            tracing::warn!(name = %name.escape_debug(), "dropping an invalid header set by the app");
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
pub(crate) fn manifest_kind_for(stream: &PlaybackStream) -> Option<ManifestKind> {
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
                    refresh_url: Mutex::default(),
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
/// (`?v=...`). Players (browser Shaka, Kodi InputStream) serve a URL they know from
/// their cache, so two LOADs must never share one. The hub's bases already differ
/// per load; the version keeps this true for bases that do not.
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

/// The content type for the player, which chooses its parser by it. A manifest
/// gets its kind's default: `url` can name a manifest whose content type does
/// not, and Shaka knows only some of the aliases.
fn player_content_type(stream: &PlaybackStream, url: &str) -> String {
    match infer_manifest_kind(None, url) {
        ManifestKind::Unknown => stream.content_type.clone(),
        kind => default_manifest_content_type(kind).to_string(),
    }
}

/// Convert SDK media into the bridge's player wire payload.
pub(crate) fn to_payload(media: &PlaybackMedia) -> PlaybackMediaPayload {
    PlaybackMediaPayload {
        streams: media
            .streams
            .iter()
            .map(|stream| {
                // Proxied streams are rewritten to `Url` before this point; an
                // inline manifest or byte source that reached here unrewritten
                // (no proxy base) has no player-facing URL, so it is dropped to
                // an empty string.
                let url = match &stream.source {
                    StreamSource::Url(url) => url.clone(),
                    StreamSource::InlineManifest(_) | StreamSource::ByteSource(_) => String::new(),
                };
                (stream, url)
            })
            .map(|(stream, url)| PlaybackStreamPayload {
                content_type: player_content_type(stream, &url),
                url,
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
        artist: non_empty(media.artist.as_deref()),
        album_name: non_empty(media.album_name.as_deref()),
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
    use vibecast_player_api::headers::filter_upstream_headers;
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

    #[test]
    fn redact_urls_keeps_only_scheme_and_host() {
        for (text, expected) in [
            (
                "https://cdn.example/a.mpd?token=s3cret",
                "https://cdn.example/...",
            ),
            (
                "https://user:pw@cdn.example:8443/a",
                "https://cdn.example:8443/...",
            ),
            (
                "https://cdn.example?token=s3cret",
                "https://cdn.example/...",
            ),
            ("HTTPS://cdn.example/s3cret", "HTTPS://cdn.example/..."),
            ("https://cdn.example", "https://cdn.example"),
            (
                "GET (https://a.example/it's?t=1) then \"http://b.example/y\" failed",
                "GET (https://a.example/... then \"http://b.example/...\" failed",
            ),
            ("no url h\u{e9}re", "no url h\u{e9}re"),
        ] {
            assert_eq!(redact_urls(text), expected);
        }
        // A sender's content id need not be a valid URL.
        assert_eq!(
            redact_url("https://cdn.example/It's \"here\".mp4?token=abc"),
            "https://cdn.example/..."
        );
        assert_eq!(
            redact_url("https:/cdn.example/a?token=abc"),
            "https:/cdn.example/..."
        );
        assert_eq!(redact_url("spotify:track:1"), "spotify:track:1");
        assert_eq!(redact_url("/license?token=abc"), "/license");
    }

    #[tokio::test]
    async fn redirected_manifest_resolves_against_its_final_url() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(path("/start.m3u8"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/final/index"))
            .mount(&server)
            .await;
        // A generic content type must not stop the manifest being normalized.
        Mock::given(path("/final/index"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain")
                    .set_body_string("#EXTM3U\n#EXTINF:4.0,\ns1.m4s\n"),
            )
            .mount(&server)
            .await;

        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/start.m3u8", server.uri()),
                "application/vnd.apple.mpegurl",
            )],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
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
        assert!(
            body.contains(&format!("{}/final/s1.m4s", server.uri())),
            "{body}"
        );
    }

    #[tokio::test]
    async fn browser_cookies_and_encodings_stay_out_of_upstream_requests() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<MPD/>"))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("license"))
            .mount(&server)
            .await;

        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/stream.mpd", server.uri()),
                "application/dash+xml",
            )
            .with_drm(vibecast_sdk::DrmInfo::new(
                vibecast_sdk::DrmSystem::Widevine,
                format!("{}/license", server.uri()),
            ))],
            StreamType::Live,
        );
        let (manifest_routes, license_routes, _) = collect_routes(&media);
        let license_route = license_routes.keys().next().cloned();
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            license_routes,
        );
        let mut headers = HeaderMap::new();
        headers.insert(http::header::COOKIE, HeaderValue::from_static("sid=1"));
        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, zstd"),
        );
        // The bridge filters every request before it reaches the proxy.
        let headers = filter_upstream_headers(&headers);
        proxy
            .handle_manifest(ManifestProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::manifest(0),
                method: http::Method::GET,
                headers: headers.clone(),
                child: None,
            })
            .await
            .unwrap();
        proxy
            .handle_license(WireLicenseRequest {
                session_id: "sess".into(),
                route_id: license_route,
                body: b"challenge".to_vec(),
                content_type: "application/octet-stream".into(),
                headers,
            })
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert!(!request.headers.contains_key("cookie"));
            let encodings = request.headers.get("accept-encoding");
            assert!(
                encodings.is_none_or(|value| !value.to_str().unwrap().contains("zstd")),
                "{encodings:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_app_license_token_does_not_follow_a_redirect_to_another_host() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Another port counts as another host.
        let (server, other) = (MockServer::start().await, MockServer::start().await);
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", other.uri()))
            .mount(&server)
            .await;
        let route = LicenseRoute {
            system: DrmSystem::Widevine,
            upstream_url: server.uri(),
            headers: HeaderMap::from_iter([(
                HeaderName::from_static("x-auth-token"),
                HeaderValue::from_static("secret"),
            )]),
        };
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            HashMap::new(),
            HashMap::from([(RouteId::license(0), route)]),
        );
        let request = WireLicenseRequest {
            session_id: "sess-1".into(),
            body: b"challenge".to_vec(),
            content_type: "application/octet-stream".into(),
            route_id: Some(RouteId::license(0)),
            headers: HeaderMap::new(),
        };
        let response = proxy.handle_license(request).await.unwrap();
        assert_eq!(response.status, 502);
        assert!(other.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn a_license_type_that_browsers_run_is_not_passed_on() {
        for active in ["text/html; charset=utf-8", "text/xml", "image/svg+xml"] {
            let sanitized = sanitize_license_content_type(active.into());
            assert_eq!(sanitized, "application/octet-stream", "{active}");
        }
        for inert in ["application/json", "application/x-protobuf", "text/plain"] {
            assert_eq!(sanitize_license_content_type(inert.into()), inert);
        }
    }

    #[test]
    fn every_type_proxied_as_hls_is_served_as_hls() {
        for content_type in [
            "application/vnd.apple.mpegurl",
            "application/x-mpegurl",
            "application/mpegurl",
            "audio/mpegurl",
            "audio/x-mpegurl",
        ] {
            assert_eq!(
                infer_manifest_kind(Some(content_type), ""),
                ManifestKind::Hls
            );
            assert_eq!(sanitize_manifest_content_type(content_type), content_type);
        }
    }

    #[tokio::test]
    async fn a_manifest_route_that_fetches_a_manifest_route_is_refused() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Stands in for the bridge's own manifest route.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<MPD/>"))
            .expect(1)
            .mount(&server)
            .await;
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/manifest/sess/m0.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        let request = |headers| ManifestProxyRequest {
            session_id: "sess".into(),
            route_id: RouteId::manifest(0),
            method: http::Method::GET,
            headers,
            child: None,
        };

        let from_player = proxy.handle_manifest(request(HeaderMap::new())).await;
        assert_eq!(from_player.unwrap().status, 200);

        let own_request = server.received_requests().await.unwrap().remove(0);
        // The bridge filters every request before it reaches the proxy.
        let bridged = filter_upstream_headers(&own_request.headers);
        let looped = proxy.handle_manifest(request(bridged)).await;
        assert_eq!(looped.unwrap().status, 508);
    }

    #[tokio::test]
    async fn a_license_route_that_calls_a_license_route_is_refused() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Stands in for the bridge's own license route.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("license"))
            .expect(1)
            .mount(&server)
            .await;
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            HashMap::new(),
            HashMap::from([(
                RouteId::license(0),
                LicenseRoute {
                    system: DrmSystem::Widevine,
                    upstream_url: format!("{}/license/sess?route=r0", server.uri()),
                    headers: HeaderMap::new(),
                },
            )]),
        );
        let request = |headers| WireLicenseRequest {
            session_id: "sess".into(),
            body: b"challenge".to_vec(),
            content_type: "application/octet-stream".into(),
            route_id: Some(RouteId::license(0)),
            headers,
        };

        let from_player = proxy.handle_license(request(HeaderMap::new())).await;
        assert_eq!(from_player.unwrap().status, 200);

        let own_request = server.received_requests().await.unwrap().remove(0);
        // The bridge filters every request before it reaches the proxy.
        let bridged = filter_upstream_headers(&own_request.headers);
        let looped = proxy.handle_license(request(bridged)).await;
        assert_eq!(looped.unwrap().status, 508);
    }

    #[tokio::test]
    async fn manifest_rewrites_wait_for_their_turn() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<MPD/>"))
            .mount(&server)
            .await;
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/a.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        let request = proxy.handle_manifest(ManifestProxyRequest {
            session_id: "sess".into(),
            route_id: RouteId::manifest(0),
            method: http::Method::GET,
            headers: HeaderMap::new(),
            child: None,
        });
        tokio::pin!(request);

        let others = MANIFEST_REWRITES.acquire_many(2).await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(300), &mut request).await;
        assert!(early.is_err(), "two rewrites already run");
        drop(others);
        assert_eq!(request.await.unwrap().status, 200);
    }

    #[test]
    fn a_manifest_named_by_its_url_reaches_the_player_with_a_manifest_type() {
        let mut media = PlaybackMedia::new(
            "sess",
            vec![
                PlaybackStream::url("https://cdn.example/a.m3u8", "application/octet-stream"),
                PlaybackStream::url("https://cdn.example/a.mpd", "video/mp4"),
                PlaybackStream::url("https://cdn.example/a.m3u8", "audio/mpegurl"),
                PlaybackStream::url(
                    "https://cdn.example/a",
                    "application/dash+xml; charset=utf-8",
                ),
                PlaybackStream::url("https://cdn.example/a.mp4", "video/mp4"),
            ],
            StreamType::Buffered,
        );
        rewrite_streams(&mut media, Some("http://b/manifest/sess"), None, None, 1);
        let types: Vec<_> = to_payload(&media)
            .streams
            .into_iter()
            .map(|stream| stream.content_type)
            .collect();
        assert_eq!(
            types,
            [
                "application/vnd.apple.mpegurl",
                "application/dash+xml",
                "application/vnd.apple.mpegurl",
                "application/dash+xml",
                "video/mp4"
            ]
        );
    }

    #[tokio::test]
    async fn redirected_manifest_of_unrecognized_type_resolves_against_the_final_url() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/entry/master"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/edge/b/master"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/edge/b/master"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("#EXTM3U\n#EXTINF:4,\ns1.ts\n", "text/plain"),
            )
            .mount(&server)
            .await;

        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/entry/master", server.uri()),
                "application/vnd.apple.mpegurl",
            )],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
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
        let text = String::from_utf8(response.body).unwrap();
        assert!(
            text.contains(&format!("{}/edge/b/s1.ts", server.uri())),
            "{text}"
        );
    }

    #[tokio::test]
    async fn dash_refreshes_follow_location_until_it_is_gone() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let entry = r#"<MPD id="entry"><Location>/session.mpd</Location></MPD>"#;
        let session = r#"<MPD id="session"/>"#;
        // Each mock answers in turn until its count is used up; then wiremock 404s.
        for (from, status, body, times) in [
            ("/entry.mpd", 200, entry, 5),
            ("/session.mpd", 200, session, 1),
            ("/session.mpd", 503, "", 1),
            ("/session.mpd", 429, "", 1),
            ("/session.mpd", 200, session, 1),
        ] {
            Mock::given(method("GET"))
                .and(path(from))
                .respond_with(
                    ResponseTemplate::new(status).set_body_raw(body, "application/dash+xml"),
                )
                .up_to_n_times(times)
                .mount(&server)
                .await;
        }
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/entry.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        let mut seen = Vec::new();
        for _ in 0..7 {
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
            let text = String::from_utf8(response.body).unwrap();
            assert!(!text.contains("Location"), "{text}");
            seen.push(match response.status {
                200 if text.contains("entry") => "entry",
                200 => "session",
                429 | 503 => "transient",
                _ => "gone",
            });
        }
        assert_eq!(
            seen,
            [
                "entry",
                "session",
                "transient",
                "transient",
                "session",
                "gone",
                "entry"
            ]
        );
    }

    #[tokio::test]
    async fn a_refresh_host_that_stays_down_is_abandoned() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Closes every connection. The port stays taken, so that no other test's
        // server can answer on it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let down = format!("http://{}/s.mpd", listener.local_addr().unwrap());
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/entry.mpd"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                format!("<MPD><Location>{down}</Location></MPD>"),
                "application/dash+xml",
            ))
            .mount(&server)
            .await;
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/entry.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        let mut statuses = Vec::new();
        for _ in 0..5 {
            // A HEAD does not bring the return to the source forward.
            for method in [http::Method::GET, http::Method::HEAD] {
                let counted = method == http::Method::GET;
                let response = proxy
                    .handle_manifest(ManifestProxyRequest {
                        session_id: "sess".into(),
                        route_id: RouteId::manifest(0),
                        method,
                        headers: HeaderMap::new(),
                        child: None,
                    })
                    .await
                    .unwrap();
                if counted {
                    statuses.push(response.status);
                }
            }
        }
        assert_eq!(statuses, [200, 502, 502, 502, 200]);
    }

    #[tokio::test]
    async fn a_refresh_host_that_hangs_is_abandoned_when_the_player_gives_up() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Connections succeed, but nothing ever answers them.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hangs = format!("http://{}/s.mpd", silent.local_addr().unwrap());
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/entry.mpd"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                format!("<MPD><Location>{hangs}</Location></MPD>"),
                "application/dash+xml",
            ))
            .mount(&server)
            .await;
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/entry.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        for answered in [true, false, false, false, true] {
            let fetch = proxy.handle_manifest(ManifestProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::manifest(0),
                method: http::Method::GET,
                headers: HeaderMap::new(),
                child: None,
            });
            // The player's own timeout, shorter than the proxy's.
            let limit = if answered { 30 } else { 1 };
            let result = tokio::time::timeout(Duration::from_secs(limit), fetch).await;
            assert_eq!(result.is_ok(), answered);
        }
    }

    #[tokio::test]
    async fn a_refresh_url_at_a_restricted_address_is_ignored() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let mpd = "<MPD><Location>http://169.254.169.254/s.mpd</Location></MPD>";
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(mpd, "application/dash+xml"))
            .expect(3)
            .mount(&server)
            .await;
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/entry.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        for _ in 0..3 {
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
            assert_eq!(response.status, 200);
        }
    }

    #[tokio::test]
    async fn one_load_rewrites_one_manifest_at_a_time() {
        let proxy = |segment_query: Option<&str>| {
            let mut stream = PlaybackStream::inline_manifest("<MPD/>", "application/dash+xml");
            if let Some(query) = segment_query {
                stream = stream.with_segment_query(query);
            }
            let media = PlaybackMedia::new("sess", vec![stream], StreamType::Live);
            SessionProxy::for_test(
                Arc::new(UnreachableSession),
                test_context(),
                collect_routes(&media).0,
                HashMap::new(),
            )
        };
        let request = || ManifestProxyRequest {
            session_id: "sess".into(),
            route_id: RouteId::manifest(0),
            method: http::Method::GET,
            headers: HeaderMap::new(),
            child: None,
        };
        let (busy, other, plain) = (proxy(Some("t=1")), proxy(Some("t=1")), proxy(None));
        let _running = busy.rewrites.acquire().await.unwrap();
        let _plain_running = plain.rewrites.acquire().await.unwrap();
        // Another test can hold the shared places, so the wait below proves less.
        assert_eq!(busy.rewrites.available_permits(), 0);
        let waits = busy.handle_manifest(request());
        let early = tokio::time::timeout(Duration::from_millis(300), waits).await;
        assert!(early.is_err());
        assert_eq!(other.handle_manifest(request()).await.unwrap().status, 200);
        // Inline manifest with nothing to rewrite bypasses the rewrite semaphore.
        let instant =
            tokio::time::timeout(Duration::from_millis(200), plain.handle_manifest(request()))
                .await;
        assert_eq!(instant.unwrap().unwrap().status, 200);
    }

    #[tokio::test]
    async fn dash_location_refreshes_carry_the_segment_query() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        for (from, body) in [
            ("/entry.mpd", "<MPD><Location>/session.mpd</Location></MPD>"),
            ("/session.mpd", r#"<MPD id="session"/>"#),
        ] {
            Mock::given(method("GET"))
                .and(path(from))
                .and(query_param("tok", "1"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/dash+xml"))
                .mount(&server)
                .await;
        }
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/entry.mpd?tok=1", server.uri()),
                "application/dash+xml",
            )
            .with_segment_query("tok=1")],
            StreamType::Live,
        );
        let (manifest_routes, _, _) = collect_routes(&media);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            manifest_routes,
            HashMap::new(),
        );
        for expected in ["<MPD", "session"] {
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
            assert_eq!(response.status, 200);
            let text = String::from_utf8(response.body).unwrap();
            assert!(text.contains(expected), "{text}");
        }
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
    async fn hls_child_playlists_are_fetched_with_the_stream_headers() {
        use wiremock::matchers::{header, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        for (file, body) in [
            (
                "/master.m3u8",
                "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nhi.m3u8\n",
            ),
            ("/hi.m3u8", "#EXTM3U\n#EXTINF:4.0,\ns1.m4s\n"),
        ] {
            Mock::given(path(file))
                .and(header("x-auth", "a"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        let media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/master.m3u8", server.uri()),
                "application/vnd.apple.mpegurl",
            )
            .with_request_header("X-Auth", "a")],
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
            child.contains(&format!("\n{}/s1.m4s\n", server.uri())),
            "{child}"
        );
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
        let proxy = SessionProxy::for_test_without_loopback(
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
                refresh_url: Mutex::default(),
            },
        );
        let proxy = SessionProxy::for_test_without_loopback(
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
        // One redirect more than the limit allows.
        let last_hop = MAX_PROXY_REDIRECTS + 2;
        for hop in 1..last_hop {
            let next = format!("{}/hop{}", server.uri(), hop + 1);
            Mock::given(method("GET"))
                .and(path(format!("/hop{hop}")))
                .respond_with(ResponseTemplate::new(302).insert_header("location", next))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path(format!("/hop{last_hop}")))
            .respond_with(
                // Reached only if the redirect limit is not enforced.
                ResponseTemplate::new(200).set_body_raw(b"<MPD/>", "application/dash+xml"),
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

        // With allow_loopback = false, as in production, a direct loopback URL is blocked up front.
        let direct_media = PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/redirect.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        // `/html.mpd` would answer 200, so only the up-front check can refuse it.
        let (direct_routes, _, _) = collect_routes(&PlaybackMedia::new(
            "sess",
            vec![PlaybackStream::url(
                format!("{}/html.mpd", server.uri()),
                "application/dash+xml",
            )],
            StreamType::Buffered,
        ));
        let prod_proxy = SessionProxy::for_test_without_loopback(
            Arc::new(UnreachableSession),
            test_context(),
            direct_routes,
            HashMap::new(),
        );
        let direct_resp = prod_proxy.handle_manifest(req.clone()).await.unwrap();
        assert_eq!(direct_resp.status, 502);
        assert!(server.received_requests().await.unwrap().is_empty());

        // Production license proxy also blocks loopback/restricted targets.
        let lic_routes = HashMap::from([(
            RouteId::license(0),
            LicenseRoute {
                system: DrmSystem::ClearKey,
                upstream_url: format!("{}/license", server.uri()),
                headers: HeaderMap::new(),
            },
        )]);
        let lic_proxy = SessionProxy::for_test_without_loopback(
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
        // The redirect policy refuses it, not a failed connection.
        let client =
            vibecast_sdk::build_hardened_http_client(None, true, 5, Duration::from_secs(5))
                .unwrap();
        let error = client
            .get(format!("{}/redirect.mpd", server.uri()))
            .send()
            .await
            .unwrap_err();
        assert!(error.is_redirect(), "{error:?}");

        // Redirect exhaustion must fail closed (502), never returning raw 302 Location.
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

        assert_eq!(
            sanitize_manifest_content_type("text/plain;, text/html"),
            "text/plain"
        );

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
            refresh_url: Mutex::default(),
        };
        for i in 0..MAX_HLS_CHILDREN {
            let child = cap_route.child(&format!("https://cdn.example/{i}.m3u8"));
            assert_eq!(child, Some(i));
        }
        assert_eq!(cap_route.child("https://cdn.example/overflow.m3u8"), None);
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
                headers: HeaderMap::new(),
                start: 2,
                end_exclusive: Some(6),
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, bytes::Bytes::from_static(b"2345"));
    }

    #[tokio::test]
    async fn cross_origin_dash_location_and_hls_children_do_not_receive_credentials() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let origin = MockServer::start().await;
        let other = MockServer::start().await;
        let other_location = format!("{}/stolen.mpd", other.uri());
        let other_child = format!("{}/child.m3u8", other.uri());

        Mock::given(method("GET"))
            .and(path("/entry.mpd"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("<MPD><Location>{other_location}</Location></MPD>")),
            )
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/stolen.mpd"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<MPD/>"))
            .expect(0)
            .mount(&other)
            .await;
        Mock::given(method("GET"))
            .and(path("/redirect.mpd"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("location", other_location.as_str()),
            )
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/master.m3u8"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100\n{other_child}\n"
            )))
            .mount(&origin)
            .await;

        let streams = vec![
            PlaybackStream::url(
                format!("{}/entry.mpd", origin.uri()),
                "application/dash+xml",
            )
            .with_segment_query("tok=secret")
            .with_request_header("Authorization", "Bearer secret"),
            PlaybackStream::url(
                format!("{}/redirect.mpd", origin.uri()),
                "application/dash+xml",
            )
            .with_request_header("Authorization", "Bearer secret"),
            PlaybackStream::url(
                format!("{}/master.m3u8", origin.uri()),
                "application/vnd.apple.mpegurl",
            )
            .with_segment_query("tok=secret")
            .with_request_header("Authorization", "Bearer secret"),
        ];
        let media = PlaybackMedia::new("sess", streams, StreamType::Live);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            collect_routes(&media).0,
            HashMap::new(),
        );
        let req = |idx: usize| ManifestProxyRequest {
            session_id: "sess".into(),
            route_id: RouteId::manifest(idx),
            method: http::Method::GET,
            headers: HeaderMap::new(),
            child: None,
        };

        // First DASH fetch ignores cross-origin <Location>; second fetch stays on origin.
        assert_eq!(proxy.handle_manifest(req(0)).await.unwrap().status, 200);
        assert_eq!(proxy.handle_manifest(req(0)).await.unwrap().status, 200);
        // Cross-origin 302 on a route with request_headers fails closed.
        assert_eq!(proxy.handle_manifest(req(1)).await.unwrap().status, 502);
        // Cross-origin HLS child URI is not rewritten to ?child=0 and does not receive tok=secret.
        let master = proxy.handle_manifest(req(2)).await.unwrap();
        assert_eq!(master.status, 200);
        let master_text = String::from_utf8(master.body).unwrap();
        assert!(!master_text.contains("?child="));
        assert!(!master_text.contains("tok=secret"));
        assert!(master_text.contains(&other_child));
    }

    #[tokio::test]
    async fn session_proxy_filters_request_and_response_headers_itself() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/m.mpd"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("set-cookie", "s=secret")
                    .insert_header("retry-after", "3")
                    .set_body_string("<MPD/>"),
            )
            .mount(&server)
            .await;

        let stream = PlaybackStream::url(format!("{}/m.mpd", server.uri()), "application/dash+xml");
        let media = PlaybackMedia::new("sess", vec![stream], StreamType::Live);
        let proxy = SessionProxy::for_test(
            Arc::new(UnreachableSession),
            test_context(),
            collect_routes(&media).0,
            HashMap::new(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("cookie", HeaderValue::from_static("player=secret"));
        headers.insert("authorization", HeaderValue::from_static("Bearer nope"));
        let resp = proxy
            .handle_manifest(ManifestProxyRequest {
                session_id: "sess".into(),
                route_id: RouteId::manifest(0),
                method: http::Method::GET,
                headers,
                child: None,
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert!(!resp.headers.contains_key("set-cookie"));
        assert_eq!(resp.headers["retry-after"], "3");
        let received = server.received_requests().await.unwrap();
        assert!(!received[0].headers.contains_key("cookie"));
        assert!(!received[0].headers.contains_key("authorization"));
    }

    #[test]
    fn to_payload_carries_the_artist_and_album() {
        let mut media = PlaybackMedia::new("s", Vec::new(), StreamType::Buffered);
        media.artist = Some("Artist".into());
        media.album_name = Some("Album".into());
        let payload = serde_json::to_value(to_payload(&media)).unwrap();
        assert_eq!(payload["artist"], "Artist");
        assert_eq!(payload["albumName"], "Album");
    }

    #[tokio::test]
    async fn default_license_forwarder_strips_hop_by_hop_headers() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/lic"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
            .mount(&server)
            .await;

        let forwarder = DefaultLicenseForwarder {
            http: reqwest::Client::new(),
            allow_loopback: true,
        };
        let mut route_headers = HeaderMap::new();
        route_headers.insert("authorization", HeaderValue::from_static("Bearer route"));
        route_headers.insert("connection", HeaderValue::from_static("x-route-hop"));
        route_headers.insert("x-route-hop", HeaderValue::from_static("drop"));
        route_headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        let mut req_headers = HeaderMap::new();
        req_headers.insert("cookie", HeaderValue::from_static("player=secret"));
        req_headers.insert("x-custom", HeaderValue::from_static("keep"));
        req_headers.insert("proxy-authorization", HeaderValue::from_static("drop"));

        let resp = forwarder
            .post(
                &LicenseRequest {
                    session_id: "s".into(),
                    route_id: Some("0".into()),
                    body: b"req".to_vec(),
                    content_type: "application/octet-stream".into(),
                    headers: req_headers,
                },
                &SdkLicenseRoute {
                    route_id: "0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: format!("{}/lic", server.uri()),
                    headers: route_headers,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        let received = server.received_requests().await.unwrap();
        let headers = &received[0].headers;
        assert_eq!(headers["authorization"], "Bearer route");
        assert_eq!(headers["x-custom"], "keep");
        assert!(!headers.contains_key("cookie"));
        assert!(!headers.contains_key("x-route-hop"));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("proxy-authorization"));
    }
}

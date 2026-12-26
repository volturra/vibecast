//! DRM license, manifest, and byte-source media proxy contracts.
//!
//! The bridge exposes `POST /license/{session}`,
//! `GET/HEAD /manifest/{session}/{route}`, and
//! `GET/HEAD /media/{token}/{route}` routes. It delegates resolution to
//! session-scoped handlers that the receiver hub registers. Requests and
//! responses carry validated [`HeaderMap`]s and typed [`RouteId`] selectors.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use http::HeaderMap;

/// Error raised by a proxy handler. The bridge answers it with HTTP 500, or cuts
/// the body short if it is already streaming a media response. For a failed
/// upstream request a handler returns a response with an error status instead.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The handler could not fulfil the request for an internal reason.
    #[error("proxy handler failed: {0}")]
    Internal(String),
}

/// Result alias for proxy handler methods.
pub type ProxyResult<T> = Result<T, ProxyError>;

/// Which proxied resource a [`RouteId`] addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteKind {
    /// A DASH/HLS manifest route (serialized as `m{index}`).
    Manifest,
    /// A DRM license route (serialized as `r{index}`).
    License,
    /// A raw media byte-source route (serialized as `b{index}`).
    Media,
}

/// A parsed proxy-route selector: a resource kind plus the stream index it
/// applies to. The hub builds it for the proxy URLs, and the bridge parses it from
/// a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteId {
    kind: RouteKind,
    index: usize,
}

impl RouteId {
    /// A manifest route for the stream at `index`.
    #[must_use]
    pub const fn manifest(index: usize) -> Self {
        Self {
            kind: RouteKind::Manifest,
            index,
        }
    }

    /// A license route for the stream at `index`.
    #[must_use]
    pub const fn license(index: usize) -> Self {
        Self {
            kind: RouteKind::License,
            index,
        }
    }

    /// A media byte-source route for the stream at `index`.
    #[must_use]
    pub const fn media(index: usize) -> Self {
        Self {
            kind: RouteKind::Media,
            index,
        }
    }

    /// The resource kind this route addresses.
    #[must_use]
    pub const fn kind(self) -> RouteKind {
        self.kind
    }

    /// The stream index this route applies to.
    #[must_use]
    pub const fn index(self) -> usize {
        self.index
    }
}

impl fmt::Display for RouteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = match self.kind {
            RouteKind::Manifest => 'm',
            RouteKind::License => 'r',
            RouteKind::Media => 'b',
        };
        write!(f, "{prefix}{}", self.index)
    }
}

/// The route selector could not be parsed from its wire string.
#[derive(Debug, thiserror::Error)]
#[error("invalid route id {0:?}")]
pub struct RouteIdParseError(String);

impl FromStr for RouteId {
    type Err = RouteIdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();
        let kind = match chars.next() {
            Some('m') => RouteKind::Manifest,
            Some('r') => RouteKind::License,
            Some('b') => RouteKind::Media,
            _ => return Err(RouteIdParseError(s.to_string())),
        };
        let index: usize = chars
            .as_str()
            .parse()
            .map_err(|_| RouteIdParseError(s.to_string()))?;
        Ok(Self { kind, index })
    }
}

/// A DRM license request forwarded from the player.
#[derive(Debug, Clone)]
pub struct LicenseRequest {
    /// The key its handler is registered under; see [`ProxyRegistrar`].
    pub session_id: String,
    /// Raw license challenge body.
    pub body: Vec<u8>,
    /// Request content type.
    pub content_type: String,
    /// Route selector (`?route=...`), identifying which stream's DRM applies.
    pub route_id: Option<RouteId>,
    /// Filtered request headers.
    pub headers: HeaderMap,
}

/// A DRM license response returned to the player.
#[derive(Debug, Clone)]
pub struct LicenseResponse {
    /// Raw license body.
    pub body: Vec<u8>,
    /// Response content type. The bridge serves anything but JSON as
    /// `application/octet-stream`.
    pub content_type: String,
    /// HTTP status.
    pub status: u16,
}

impl LicenseResponse {
    /// A 200 response with the default `application/octet-stream` type.
    #[must_use]
    pub fn ok(body: Vec<u8>) -> Self {
        Self {
            body,
            content_type: "application/octet-stream".into(),
            status: 200,
        }
    }
}

/// A manifest request received by the proxy route.
#[derive(Debug, Clone)]
pub struct ManifestProxyRequest {
    /// The key its handler is registered under; see [`ProxyRegistrar`].
    pub session_id: String,
    /// Route selector (parsed from the `{route}` path segment).
    pub route_id: RouteId,
    /// HTTP method (`GET` or `HEAD`).
    pub method: http::Method,
    /// Filtered request headers.
    pub headers: HeaderMap,
    /// Index of an HLS child playlist the route previously emitted
    /// (`?child={index}`), or `None` for the route's own manifest.
    pub child: Option<usize>,
}

/// A manifest response returned by the handler.
#[derive(Debug, Clone)]
pub struct ManifestProxyResponse {
    /// Response body (already normalized).
    pub body: Vec<u8>,
    /// Content type to serve.
    pub content_type: String,
    /// HTTP status.
    pub status: u16,
    /// The upstream's response headers. The bridge relays only those that
    /// [`filter_upstream_response_headers`](crate::headers::filter_upstream_response_headers)
    /// keeps.
    pub headers: HeaderMap,
}

/// Session-scoped DRM license resolver.
#[async_trait]
pub trait LicenseHandler: Send + Sync {
    /// Resolve one proxied license request.
    async fn handle_license(&self, request: LicenseRequest) -> ProxyResult<LicenseResponse>;
}

/// Metadata describing a proxied byte-source media route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaProxyMeta {
    /// MIME type to advertise in `Content-Type`.
    pub content_type: String,
    /// Total byte length if known.
    pub total_len: Option<u64>,
}

/// A byte-range media request received by the `/media/{token}/{route}` proxy
/// route. The bridge answers `HEAD` from [`MediaHandler::media_meta`] instead.
#[derive(Debug, Clone)]
pub struct MediaProxyRequest {
    /// The key its handler is registered under; see [`ProxyRegistrar`].
    pub session_id: String,
    /// Route selector (parsed from the `{route}` path segment).
    pub route_id: RouteId,
    /// Filtered request headers.
    pub headers: HeaderMap,
    /// Start byte offset (inclusive).
    pub start: u64,
    /// Exclusive end byte offset, if bounded.
    pub end_exclusive: Option<u64>,
}

/// A byte-range media response returned by a [`MediaHandler`].
#[derive(Debug, Clone)]
pub struct MediaProxyResponse {
    /// Slice bytes for `[start, end_exclusive)` (or optional diagnostic body on
    /// non-416 error responses, forwarded verbatim by the bridge).
    pub body: bytes::Bytes,
    /// Content type to serve.
    pub content_type: String,
    /// Total length of the underlying media resource, if known.
    pub total_len: Option<u64>,
    /// HTTP status. To a request with a range the bridge answers `206`, or this
    /// status if it is an error (`>= 400`). To one without it answers `200` before
    /// it calls the handler, so an error status cuts the body short.
    pub status: u16,
}

/// Session-scoped manifest resolver.
#[async_trait]
pub trait ManifestHandler: Send + Sync {
    /// Resolve one proxied manifest request.
    async fn handle_manifest(
        &self,
        request: ManifestProxyRequest,
    ) -> ProxyResult<ManifestProxyResponse>;
}

/// Session-scoped raw media byte-source resolver.
#[async_trait]
pub trait MediaHandler: Send + Sync {
    /// Return metadata for `route_id`, or `None` if unknown.
    async fn media_meta(&self, route_id: RouteId) -> Option<MediaProxyMeta>;

    /// Serve a byte-range request for `route_id`.
    async fn handle_media(&self, request: MediaProxyRequest) -> ProxyResult<MediaProxyResponse>;
}

/// Registration seam for a player's session-scoped proxy routes.
///
/// The receiver hub registers per-session license/manifest/media handlers
/// through this trait and receives back the proxy URLs to advertise in the
/// media payload, so the hub never depends on a concrete player implementation.
///
/// `session_id` is an opaque key here, in the requests and in the license and
/// manifest URLs. The hub uses a new one for every load, so it is not the Cast
/// session id that a [`PlayerCommand`](crate::PlayerCommand) names.
pub trait ProxyRegistrar: Send + Sync {
    /// Register a session license handler; returns its proxy base URL. Append
    /// `?route={RouteId::license(index)}` to select a stream's license route.
    fn register_license(&self, session_id: &str, handler: Arc<dyn LicenseHandler>) -> String;
    /// Unregister a session license handler.
    fn unregister_license(&self, session_id: &str);
    /// Register a session manifest handler; returns its proxy URL prefix.
    fn register_manifest(&self, session_id: &str, handler: Arc<dyn ManifestHandler>) -> String;
    /// Unregister a session manifest handler.
    fn unregister_manifest(&self, session_id: &str);
    /// Register a session raw media byte-source handler; returns its proxy URL
    /// prefix. Whoever knows the URL can read the media, so it must have a random
    /// token in place of `session_id`, and only the player may get it.
    fn register_media(&self, session_id: &str, handler: Arc<dyn MediaHandler>) -> String;
    /// Unregister a session raw media byte-source handler.
    fn unregister_media(&self, session_id: &str);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_id_roundtrips_through_its_wire_string() {
        assert_eq!("m0".parse::<RouteId>().unwrap(), RouteId::manifest(0));
        assert_eq!("r7".parse::<RouteId>().unwrap(), RouteId::license(7));
        assert_eq!("b4".parse::<RouteId>().unwrap(), RouteId::media(4));
        assert_eq!(RouteId::manifest(3).to_string(), "m3");
        assert_eq!(RouteId::license(12).to_string(), "r12");
        assert_eq!(RouteId::media(9).to_string(), "b9");
    }

    #[test]
    fn route_id_rejects_malformed_selectors() {
        assert!("x1".parse::<RouteId>().is_err());
        assert!("m".parse::<RouteId>().is_err());
        assert!("b".parse::<RouteId>().is_err());
        assert!("mabc".parse::<RouteId>().is_err());
        assert!("b-1".parse::<RouteId>().is_err());
        assert!("".parse::<RouteId>().is_err());
    }
}

//! Owned data types exchanged between apps and the coordinator.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use serde_json::Value;
use vibecast_messages::{IdleReason, MediaImage, PlayerState, StreamType};

/// Maximum accepted playback rate multiplier shared across the hub and apps
/// (matches `MAX_PLAYBACK_RATE` in `crates/vibecast-bridge/assets/player.js`).
pub const MAX_PLAYBACK_RATE: f64 = 4.0;

/// Return `true` if `rate` is a finite playback rate multiplier in (0.0, [`MAX_PLAYBACK_RATE`]].
#[must_use]
pub fn is_valid_playback_rate(rate: f64) -> bool {
    rate.is_finite() && rate > 0.0 && rate <= MAX_PLAYBACK_RATE
}

/// Supported DRM key systems.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrmSystem {
    /// Google Widevine (`com.widevine.alpha`).
    Widevine,
    /// Microsoft PlayReady (`com.microsoft.playready`).
    PlayReady,
    /// W3C ClearKey (`org.w3.clearkey`).
    ClearKey,
    /// Apple FairPlay Streaming (`com.apple.fps`).
    FairPlay,
}

/// DRM configuration for a protected stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmInfo {
    /// Key system.
    pub system: DrmSystem,
    /// License acquisition URL.
    pub license_url: String,
    /// Extra headers required for license acquisition.
    pub headers: std::collections::HashMap<String, String>,
    /// Optional base64-encoded DRM server certificate (e.g. Widevine service cert).
    pub server_certificate: Option<String>,
    /// Optional audio robustness preference list (e.g. `["HW_SECURE_CRYPTO", "SW_SECURE_CRYPTO"]`).
    pub audio_robustness: Vec<String>,
}

impl DrmInfo {
    /// Build DRM info with no extra headers.
    #[must_use]
    pub fn new(system: DrmSystem, license_url: impl Into<String>) -> Self {
        Self {
            system,
            license_url: license_url.into(),
            headers: std::collections::HashMap::new(),
            server_certificate: None,
            audio_robustness: Vec::new(),
        }
    }

    /// Attach a base64-encoded DRM server certificate.
    #[must_use]
    pub fn with_server_certificate(mut self, cert: impl Into<String>) -> Self {
        self.server_certificate = Some(cert.into());
        self
    }

    /// Attach audio robustness preferences (ordered from strongest to fallback).
    #[must_use]
    pub fn with_audio_robustness(mut self, levels: Vec<String>) -> Self {
        self.audio_robustness = levels;
        self
    }
}

/// Error returned by a [`MediaByteSource`] read.
#[derive(Debug, thiserror::Error)]
pub enum MediaByteError {
    /// The requested byte range is invalid. A read at or past EOF is not: see
    /// [`MediaByteSource::read_range`].
    #[error("invalid or out-of-range byte request")]
    InvalidRange,
    /// The byte source is temporarily or permanently unavailable.
    #[error("media byte source unavailable: {0}")]
    Unavailable(String),
    /// Reading bytes from the source failed.
    #[error("media byte source read failed: {0}")]
    Read(String),
}

/// Object-safe async source of media bytes supporting random-access range reads.
///
/// Apps whose audio/video bytes come from an encrypted or non-HTTP backend
/// (for example a Connect session rather than a direct CDN URL) wrap it in a
/// [`StreamSource::ByteSource`]. The receiver exposes it over the local player
/// bridge (`/media/{session}/{route}`) with HTTP byte-range support, or feeds
/// it through a media processor for remote-pull sinks.
#[async_trait]
pub trait MediaByteSource: fmt::Debug + Send + Sync {
    /// Total byte length of the media resource, if known.
    fn len(&self) -> Option<u64>;

    /// Whether the resource is known to contain zero bytes.
    fn is_empty(&self) -> bool {
        self.len() == Some(0)
    }

    /// Read bytes in the half-open interval `[start, end_exclusive)`.
    ///
    /// When `end_exclusive` is `None`, read from `start` through the end of the
    /// source. Callers that need bounded memory supply an explicit
    /// `end_exclusive`.
    ///
    /// Implementor contract:
    /// - Return at most `end_exclusive - start` bytes when `end_exclusive` is
    ///   `Some`. Callers treat more as an error: the HTTP bridge answers a
    ///   ranged `GET` with `502` and cuts off the body of any other, and
    ///   `vibecast-processor-ffmpeg` fails with `ProcessingFailed`.
    /// - Short reads are allowed: ranged HTTP `GET` returns a single shorter
    ///   `206 Partial Content` for the bytes read, while non-ranged HTTP `GET`
    ///   and `vibecast-processor-ffmpeg` loop until `len()` or EOF.
    /// - At or past EOF, return `Ok(Bytes::new())`, especially for unknown-length
    ///   sources: `Err(MediaByteError::InvalidRange)` answers a ranged `GET` with
    ///   `416` and breaks off any other read.
    /// - Returning `Ok(Bytes::new())` before an advertised `len()` is
    ///   treated as an unexpected EOF.
    async fn read_range(
        &self,
        start: u64,
        end_exclusive: Option<u64>,
    ) -> Result<Bytes, MediaByteError>;
}

/// Where a stream's manifest/media bytes come from.
///
/// Most apps point at a [`Url`](StreamSource::Url). Apps that construct a
/// manifest themselves (e.g. YouTube synthesizing a DASH MPD from adaptive formats) return an
/// [`InlineManifest`](StreamSource::InlineManifest) body, which the bridge
/// serves from the session manifest route, changed only as
/// [`segment_query`](PlaybackStream::segment_query) and
/// [`request_headers`](PlaybackStream::request_headers) need — so any player (browser
/// Shaka, Kodi InputStream Adaptive, …) consumes it as an ordinary proxied
/// manifest URL. Segment/media URLs inside an inline manifest must be absolute.
///
/// Apps that produce raw media bytes in-process return a
/// [`ByteSource`](StreamSource::ByteSource), which the receiver mounts on the
/// bridge's HTTP range relay (`/media/{session}/{route}`).
#[derive(Debug, Clone)]
pub enum StreamSource {
    /// A DASH/HLS manifest URL, which the proxy fetches and normalizes, or a
    /// progressive media URL, which the player fetches directly. The receiver
    /// drops a stream whose URL fails
    /// [`validate_outbound_url`](crate::validate_outbound_url) or, for a
    /// progressive URL, [`validate_outbound_dns`](crate::validate_outbound_dns),
    /// and rejects media with no stream left. The player looks the host up again
    /// and follows redirects itself, so this does not bind where it connects.
    Url(String),
    /// Serve this app-generated manifest body directly. The `content_type`
    /// on the owning [`PlaybackStream`] selects the manifest kind.
    InlineManifest(String),
    /// Serve raw media bytes from an in-process async byte source.
    ByteSource(Arc<dyn MediaByteSource>),
}

impl PartialEq for StreamSource {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Url(a), Self::Url(b)) => a == b,
            (Self::InlineManifest(a), Self::InlineManifest(b)) => a == b,
            (Self::ByteSource(a), Self::ByteSource(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for StreamSource {}

impl StreamSource {
    /// The fetch URL if this is a [`Url`](StreamSource::Url) source.
    #[must_use]
    pub fn as_url(&self) -> Option<&str> {
        match self {
            StreamSource::Url(url) => Some(url),
            StreamSource::InlineManifest(_) | StreamSource::ByteSource(_) => None,
        }
    }
}

/// A single playable stream candidate with optional DRM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybackStream {
    /// Where the stream's manifest/media bytes come from.
    pub source: StreamSource,
    /// MIME type. Empty if unknown: the player detects it.
    pub content_type: String,
    /// DRM configuration, if the stream is protected.
    pub drm: Option<DrmInfo>,
    /// Parameters (`name=value[&...]`, already URL-encoded) the manifest proxy
    /// adds to the segment, initialization, HLS child playlist and DASH refresh
    /// URLs of the manifest, for CDNs that authorize each request with a token
    /// parameter. A URL keeps its own value of a parameter it already has.
    pub segment_query: Option<String>,
    /// HTTP headers required on the stream's manifest and media requests (e.g.
    /// a `User-Agent` a CDN token is bound to). The manifest proxy sends them
    /// upstream, and they are forwarded to the player for its segment requests.
    /// The bundled browser player ignores them. Where the CDN takes a query
    /// token, use `segment_query` for a manifest and the URL itself for a
    /// progressive file.
    pub request_headers: std::collections::HashMap<String, String>,
}

impl PlaybackStream {
    /// A clear stream at `url` (see [`StreamSource::Url`]).
    #[must_use]
    pub fn url(url: impl Into<String>, content_type: impl Into<String>) -> Self {
        Self {
            source: StreamSource::Url(url.into()),
            content_type: content_type.into(),
            drm: None,
            segment_query: None,
            request_headers: std::collections::HashMap::new(),
        }
    }

    /// A clear stream served from an app-generated manifest `body`.
    #[must_use]
    pub fn inline_manifest(body: impl Into<String>, content_type: impl Into<String>) -> Self {
        Self {
            source: StreamSource::InlineManifest(body.into()),
            content_type: content_type.into(),
            drm: None,
            segment_query: None,
            request_headers: std::collections::HashMap::new(),
        }
    }

    /// A clear stream served from an in-process async byte `source`.
    #[must_use]
    pub fn byte_source(source: Arc<dyn MediaByteSource>, content_type: impl Into<String>) -> Self {
        Self {
            source: StreamSource::ByteSource(source),
            content_type: content_type.into(),
            drm: None,
            segment_query: None,
            request_headers: std::collections::HashMap::new(),
        }
    }

    /// Attach DRM configuration to this stream.
    #[must_use]
    pub fn with_drm(mut self, drm: DrmInfo) -> Self {
        self.drm = Some(drm);
        self
    }

    /// Add the parameters of `query` to the URLs of the proxied manifest that lack
    /// them (see [`segment_query`](Self::segment_query)).
    #[must_use]
    pub fn with_segment_query(mut self, query: impl Into<String>) -> Self {
        self.segment_query = Some(query.into());
        self
    }

    /// Require `name: value` on the stream's manifest and media requests (see
    /// [`request_headers`](Self::request_headers)).
    #[must_use]
    pub fn with_request_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.request_headers.insert(name.into(), value.into());
        self
    }
}

/// Canonical media description returned by an app's `resolve_media`.
#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackMedia {
    /// Session id from the [`AppContext`](crate::AppContext). While the media
    /// passes the pipeline, the receiver replaces it with a key for this load.
    pub session_id: String,
    /// Stream candidates in preference order.
    pub streams: Vec<PlaybackStream>,
    /// On-demand vs live.
    pub stream_type: StreamType,
    /// Content identifier from the LOAD request or app-resolved metadata
    /// (for example YouTube `videoDetails.videoId` / Lounge `video_id`).
    pub content_id: Option<String>,
    /// Display title.
    pub title: Option<String>,
    /// Display subtitle.
    pub subtitle: Option<String>,
    /// Track artist (music).
    pub artist: Option<String>,
    /// Album artist (music).
    pub album_artist: Option<String>,
    /// Album name (music).
    pub album_name: Option<String>,
    /// Track number (music).
    pub track_number: Option<u32>,
    /// Disc number (music).
    pub disc_number: Option<u32>,
    /// Poster / artwork images. The receiver drops those whose URL is not
    /// permitted, and all after the first few.
    pub images: Vec<MediaImage>,
    /// Duration in seconds, if known.
    pub duration: Option<f64>,
    /// Whether playback starts automatically.
    pub autoplay: bool,
    /// Resume position in seconds. 0 starts at the beginning, or at the live
    /// edge of a live stream.
    pub start_time: f64,
    /// Optional initial playback rate multiplier.
    ///
    /// When [`PlayerCapabilities::playback_rate`](crate::PlayerCapabilities::playback_rate)
    /// is `false`, the hub ignores this field and uses `1.0`. Otherwise an in-flight
    /// `SET_PLAYBACK_RATE` overrides this field; failing that, the hub uses a value in
    /// `(0.0,` [`MAX_PLAYBACK_RATE`]`]`, falling back to a valid
    /// `LoadRequest::playback_rate`, or to `1.0` when neither is valid.
    pub playback_rate: Option<f64>,
    /// App-specific data echoed to senders (`None` = omit). Any device on the
    /// network can read it, so it is no place for credentials.
    pub custom_data: Option<Value>,
}

impl PlaybackMedia {
    /// Build media with the common defaults (autoplay, no metadata).
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        streams: Vec<PlaybackStream>,
        stream_type: StreamType,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            streams,
            stream_type,
            content_id: None,
            title: None,
            subtitle: None,
            artist: None,
            album_artist: None,
            album_name: None,
            track_number: None,
            disc_number: None,
            images: Vec::new(),
            duration: None,
            autoplay: true,
            start_time: 0.0,
            playback_rate: None,
            custom_data: None,
        }
    }
}

/// Canonical playback state reported to apps via `on_playback_update`.
#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackState {
    /// Content identifier copied from the hub's current media when this update
    /// is emitted (`None` if no media is loaded or its id is empty or
    /// whitespace-only; media without an explicit id falls back to the id of the
    /// sender's `LOAD`, then to the URL the player streams, without its query).
    /// A player whose reports do not name their load can make this reflect a
    /// newly started `LOAD` when an older report arrives late.
    pub content_id: Option<String>,
    /// Playback state.
    pub player_state: PlayerState,
    /// Current position in seconds.
    pub current_time: f64,
    /// Total duration in seconds, if known.
    pub duration: Option<f64>,
    /// Reason for entering IDLE, if applicable.
    pub idle_reason: Option<IdleReason>,
    /// Current playback rate multiplier (0.0 when not actively playing).
    pub playback_rate: f64,
    /// Whether the receiver has just dropped this media, after a `STOP` or a
    /// failed load, and now holds none. It keeps media that ended by itself or
    /// was stopped at the player. The ending of media that such a load had
    /// interrupted comes just before, with this `false` and at position 0.
    pub media_dropped: bool,
}

/// The receiver's output volume, reported to apps via `on_volume_update`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VolumeState {
    /// Level in `[0.0, 1.0]`.
    pub level: f64,
    /// Whether the output is muted.
    pub muted: bool,
}

/// Credentials supplied with a `LAUNCH` request.
#[derive(Debug, Clone, Default)]
pub struct LaunchCredentials {
    /// Opaque credentials blob.
    pub credentials: Option<String>,
    /// Credentials type discriminator.
    pub credentials_type: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct MemorySource(Bytes);

    #[async_trait]
    impl MediaByteSource for MemorySource {
        fn len(&self) -> Option<u64> {
            Some(self.0.len() as u64)
        }

        async fn read_range(
            &self,
            start: u64,
            end_exclusive: Option<u64>,
        ) -> Result<Bytes, MediaByteError> {
            let start = usize::try_from(start).map_err(|_| MediaByteError::InvalidRange)?;
            let end = match end_exclusive {
                Some(end) => usize::try_from(end)
                    .map_err(|_| MediaByteError::InvalidRange)?
                    .min(self.0.len()),
                None => self.0.len(),
            };
            let start = start.min(self.0.len());
            if end < start {
                return Err(MediaByteError::InvalidRange);
            }
            Ok(self.0.slice(start..end))
        }
    }

    #[tokio::test]
    async fn byte_source_stream_supports_clone_ptr_eq_and_no_url() {
        let a: Arc<dyn MediaByteSource> = Arc::new(MemorySource(Bytes::from_static(b"abcdef")));
        let b: Arc<dyn MediaByteSource> = Arc::new(MemorySource(Bytes::from_static(b"abcdef")));

        let stream_a = PlaybackStream::byte_source(Arc::clone(&a), "audio/ogg");
        let stream_a_clone = stream_a.clone();
        let stream_b = PlaybackStream::byte_source(b, "audio/ogg");

        assert_eq!(stream_a, stream_a_clone);
        assert_ne!(stream_a, stream_b);
        assert_eq!(stream_a.source.as_url(), None);
        assert!(!a.is_empty());
        assert_eq!(a.len(), Some(6));
        assert_eq!(
            a.read_range(2, Some(5)).await.unwrap(),
            Bytes::from_static(b"cde")
        );
        assert!(a.read_range(9, Some(12)).await.unwrap().is_empty());
    }

    #[test]
    fn parse_byte_range_enforces_strict_rfc_bounds() {
        use crate::parse_byte_range;
        assert_eq!(parse_byte_range("bytes=2-5", Some(16)), Some((2, Some(6))));
        assert_eq!(
            parse_byte_range("BYTES= 2 - ", Some(16)),
            Some((2, Some(16)))
        );
        assert_eq!(parse_byte_range("bytes=-4", Some(16)), Some((12, Some(16))));
        assert_eq!(
            parse_byte_range("bytes=0-100", Some(16)),
            Some((0, Some(16)))
        );
        assert_eq!(
            parse_byte_range(&format!("bytes=0-{}", u64::MAX), None),
            Some((0, None))
        );
        for bad in [
            "",
            "bytes=",
            "bytes=+0-3",
            "bytes=-+4",
            "bytes=-0",
            "bytes=5-2",
            "bytes=0-1,3-4",
            "bytes=16-20",
            "items=0-1",
        ] {
            assert!(
                parse_byte_range(bad, Some(16)).is_none(),
                "accepted {bad:?}"
            );
        }
        assert!(parse_byte_range("bytes=-4", None).is_none());
        assert!(parse_byte_range("bytes=0-0", Some(0)).is_none());
    }
}

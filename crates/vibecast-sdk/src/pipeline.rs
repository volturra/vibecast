//! Media processing pipeline: negotiates and adapts resolved streams for a sink.
//!
//! Apps (`AppProvider`) resolve a Cast `LOAD` into canonical [`PlaybackMedia`]
//! independent of output hardware. Before handing that media to the transport
//! proxy and the active sink, the receiver runtime runs it through a
//! configurable [`MediaPipeline`] composed of [`MediaProcessor`] stages — for
//! example custom remux/transcode stages followed by [`ProfileNegotiator`].

use std::sync::Arc;

use async_trait::async_trait;

use crate::{MediaResolveError, PlaybackMedia, PlaybackStream, PlayerCapabilities};

/// Context supplied to each [`MediaProcessor`] stage.
#[derive(Debug, Clone)]
pub struct ProcessingContext {
    /// Identifies this load of a Cast session: every load has its own, so what a
    /// processor keeps under it belongs to that load's media.
    pub session_id: String,
    /// Active Cast application id (for example `"CC1AD845"` or `"233637DE"`).
    pub app_id: String,
    /// Capabilities declared by the target sink.
    pub capabilities: PlayerCapabilities,
    /// Shared HTTP client for processors that probe/rewrite upstream resources.
    pub http: reqwest::Client,
}

impl ProcessingContext {
    /// Build a processing context for tests. Its HTTP client has no SSRF checks,
    /// unlike the one the receiver supplies.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        app_id: impl Into<String>,
        capabilities: PlayerCapabilities,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            app_id: app_id.into(),
            capabilities,
            http: reqwest::Client::new(),
        }
    }
}

/// Failure raised by a [`MediaProcessor`] stage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MediaProcessError {
    /// None of the resolved streams can be adapted for the target sink.
    #[error("media incompatible with sink: {0}")]
    IncompatibleMedia(String),
    /// A processing stage (for example remuxing or transcoding) failed.
    #[error("media processing failed: {0}")]
    ProcessingFailed(String),
    /// The media's origin could not deliver it.
    #[error("media source failed: {0}")]
    Upstream(MediaResolveError),
}

impl From<MediaProcessError> for MediaResolveError {
    fn from(error: MediaProcessError) -> Self {
        match error {
            MediaProcessError::IncompatibleMedia(msg) => MediaResolveError::invalid_request(msg),
            MediaProcessError::ProcessingFailed(msg) => MediaResolveError::internal(msg),
            MediaProcessError::Upstream(error) => error,
        }
    }
}

/// One pluggable stage transforming or filtering resolved [`PlaybackMedia`] for
/// a sink (negotiation, header enrichment, remuxing, transcoding, etc.).
#[async_trait]
pub trait MediaProcessor: Send + Sync + std::fmt::Debug {
    /// Short identifier used in diagnostics.
    fn name(&self) -> &'static str;

    /// Inspect or transform `media` for `ctx`.
    async fn process(
        &self,
        ctx: &ProcessingContext,
        media: PlaybackMedia,
    ) -> Result<PlaybackMedia, MediaProcessError>;

    /// Optional teardown hook; the hub calls it with
    /// [`ProcessingContext::session_id`] once that load's media ends, fails, is
    /// stopped, or is replaced. While a new load is prepared, the media before
    /// it still plays, so its call comes later.
    async fn on_session_stop(&self, _session_id: &str) {}
}

/// Ordered sequence of [`MediaProcessor`] stages run before handing media to a sink.
#[derive(Clone, Default, Debug)]
pub struct MediaPipeline {
    processors: Vec<Arc<dyn MediaProcessor>>,
}

impl MediaPipeline {
    /// Build a pipeline from an explicit list of stages.
    #[must_use]
    pub fn new(processors: Vec<Arc<dyn MediaProcessor>>) -> Self {
        Self { processors }
    }

    /// Build a pipeline that runs the `custom` stages, then [`ProfileNegotiator`].
    ///
    /// Custom stages run first so format/transcode adapters see all source
    /// streams. [`ProfileNegotiator`] then filters the final streams for an
    /// audio-only sink and ranks them.
    #[must_use]
    pub fn with_default_negotiator(mut custom: Vec<Arc<dyn MediaProcessor>>) -> Self {
        custom.push(Arc::new(ProfileNegotiator));
        Self::new(custom)
    }

    /// Build a pipeline that runs only [`ProfileNegotiator`].
    #[must_use]
    pub fn with_default_processors() -> Self {
        Self::new(vec![Arc::new(ProfileNegotiator)])
    }

    /// Append a processor stage to the end of the pipeline.
    #[must_use]
    pub fn with_processor(mut self, processor: Arc<dyn MediaProcessor>) -> Self {
        self.processors.push(processor);
        self
    }

    /// Configured stages in execution order.
    #[must_use]
    pub fn processors(&self) -> &[Arc<dyn MediaProcessor>] {
        &self.processors
    }

    /// Execute every stage in order, short-circuiting on error.
    pub async fn run(
        &self,
        ctx: &ProcessingContext,
        mut media: PlaybackMedia,
    ) -> Result<PlaybackMedia, MediaProcessError> {
        for processor in &self.processors {
            tracing::trace!(
                processor = processor.name(),
                load_key = %ctx.session_id,
                "running media processor"
            );
            media = processor.process(ctx, media).await?;
        }
        Ok(media)
    }

    /// Notify every stage that the load named `session_id` is over.
    pub async fn notify_session_stop(&self, session_id: &str) {
        for processor in &self.processors {
            processor.on_session_stop(session_id).await;
        }
    }
}

/// Extract the trimmed MIME essence (`type/subtype`) without allocating.
#[must_use]
pub fn base_mime(content_type: &str) -> &str {
    content_type.split(';').next().unwrap_or("").trim()
}

/// Whether a MIME `Content-Type` denotes an audio stream.
#[must_use]
pub fn is_audio_mime(content_type: &str) -> bool {
    let base = base_mime(content_type);
    starts_with_ascii_ignore_case(base, "audio/") || base.eq_ignore_ascii_case("application/ogg")
}

/// Whether a MIME `Content-Type` names Opus. It looks for `opus` anywhere in the
/// type, so it finds both `audio/opus` and a codec parameter.
#[must_use]
pub fn is_opus_mime(content_type: &str) -> bool {
    content_type.to_ascii_lowercase().contains("opus")
}

/// Whether a MIME `Content-Type` is `video/*`.
#[must_use]
pub fn is_video_mime(content_type: &str) -> bool {
    starts_with_ascii_ignore_case(base_mime(content_type), "video/")
}

fn starts_with_ascii_ignore_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Canonical DASH manifest MIME type.
pub const DASH_CONTENT_TYPE: &str = "application/dash+xml";
/// Canonical HLS manifest MIME type.
pub const HLS_CONTENT_TYPE: &str = "application/vnd.apple.mpegurl";
/// Legacy HLS manifest MIME type accepted by Cast players and CDNs.
pub const HLS_LEGACY_CONTENT_TYPE: &str = "application/x-mpegURL";
/// Canonical MP3 audio MIME type.
pub const MP3_CONTENT_TYPE: &str = "audio/mpeg";

/// Trim `value` and return it if non-empty.
#[must_use]
pub fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Map a lowercase file extension (without leading `.`) to a MIME type.
#[must_use]
pub fn mime_from_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "mp3" => Some(MP3_CONTENT_TYPE),
        "wav" => Some("audio/wav"),
        "flac" => Some("audio/flac"),
        "m4a" | "m4b" => Some("audio/mp4"),
        "aac" => Some("audio/aac"),
        "ogg" | "oga" => Some("audio/ogg"),
        "opus" => Some("audio/ogg; codecs=opus"),
        "mp4" | "m4v" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "m3u8" => Some(HLS_CONTENT_TYPE),
        "mpd" => Some(DASH_CONTENT_TYPE),
        _ => None,
    }
}

/// The MIME type that the path of an absolute URL names by its extension: `.mpd`,
/// `.m3u8` or `.mp3`. Any other gives `None`.
#[must_use]
pub fn mime_from_url_path(url: &str) -> Option<&'static str> {
    let path = reqwest::Url::parse(url).ok()?.path().to_ascii_lowercase();
    match path.rsplit_once('.')?.1 {
        "mpd" => Some(DASH_CONTENT_TYPE),
        "m3u8" => Some(HLS_LEGACY_CONTENT_TYPE),
        "mp3" => Some(MP3_CONTENT_TYPE),
        _ => None,
    }
}

/// Infer a short container/manifest token from a MIME `Content-Type`.
#[must_use]
pub fn infer_container(content_type: &str) -> Option<&'static str> {
    let base = base_mime(content_type);
    match base.to_ascii_lowercase().as_str() {
        "audio/mpeg" | "audio/mp3" => Some("mp3"),
        "audio/mp4" | "video/mp4" | "audio/m4a" | "audio/x-m4a" | "audio/m4b" | "audio/x-m4b" => {
            Some("mp4")
        }
        // Raw ADTS frames, not an MP4 file.
        "audio/aac" | "audio/aacp" | "audio/x-aac" | "audio/vnd.dlna.adts" => Some("aac"),
        "audio/flac" | "audio/x-flac" => Some("flac"),
        "audio/ogg" | "application/ogg" | "audio/opus" => Some("ogg"),
        "audio/wav" | "audio/x-wav" | "audio/wave" | "audio/vnd.wave" => Some("wav"),
        "audio/webm" | "video/webm" => Some("webm"),
        "application/dash+xml" => Some("dash"),
        "application/vnd.apple.mpegurl"
        | "application/x-mpegurl"
        | "application/mpegurl"
        | "audio/mpegurl"
        | "audio/x-mpegurl" => Some("hls"),
        _ => None,
    }
}

/// Return `"dash"` or `"hls"` when `content_type` or `url_or_path` identifies an
/// adaptive manifest, matching the proxy's classification rules.
#[must_use]
pub fn infer_manifest_token(content_type: Option<&str>, url_or_path: &str) -> Option<&'static str> {
    let path = reqwest::Url::parse(url_or_path)
        .map(|parsed| parsed.path().to_owned())
        .unwrap_or_else(|_| url_or_path.to_owned());
    vibecast_net::infer_manifest_token(content_type, &path)
}

/// Whether the receiver proxies `stream` as a manifest. It goes by the path of a
/// URL too, because some apps give a playlist an audio type.
fn is_manifest(stream: &PlaybackStream) -> bool {
    let url = stream.source.as_url().unwrap_or("");
    infer_manifest_token(Some(&stream.content_type), url).is_some()
}

/// Default negotiation stage: matches candidate streams to [`PlayerCapabilities`].
///
/// - For audio-only sinks (`is_audio_only()`), filters out pure `video/*`
///   streams and streams whose DRM system the sink lacks, rejects media with
///   no other stream, and ranks `audio/*` streams ahead of adaptive manifests
///   (by type or URL path), and those ahead of all other types.
/// - When [`PlayerCapabilities::has_container_preferences`] is true, puts
///   matching containers first within each tier and otherwise keeps the app's
///   order.
#[derive(Debug, Default)]
pub struct ProfileNegotiator;

#[async_trait]
impl MediaProcessor for ProfileNegotiator {
    fn name(&self) -> &'static str {
        "profile-negotiator"
    }

    async fn process(
        &self,
        ctx: &ProcessingContext,
        mut media: PlaybackMedia,
    ) -> Result<PlaybackMedia, MediaProcessError> {
        if media.streams.is_empty() {
            return Err(MediaProcessError::IncompatibleMedia(
                "no playable streams resolved".into(),
            ));
        }

        let audio_only = ctx.capabilities.is_audio_only();
        if audio_only {
            // Audio sinks play the first stream and try no other.
            media.streams.retain(|stream| {
                !is_video_mime(&stream.content_type)
                    && stream
                        .drm
                        .as_ref()
                        .is_none_or(|drm| ctx.capabilities.supports_drm(drm.system))
            });
            if media.streams.is_empty() {
                return Err(MediaProcessError::IncompatibleMedia(
                    "audio-only sink cannot play video-only or protected media".into(),
                ));
            }
        }

        let has_containers = ctx.capabilities.has_container_preferences();
        media.streams.sort_by_key(|stream| {
            let audio_tier = if !audio_only {
                0_u8
            } else if is_manifest(stream) {
                1_u8
            } else if is_audio_mime(&stream.content_type) {
                0_u8
            } else {
                2_u8
            };
            let container_tier = if !has_containers {
                0_u8
            } else {
                let supported = infer_container(&stream.content_type)
                    .is_some_and(|c| ctx.capabilities.supports_container(c));
                u8::from(!supported)
            };
            (audio_tier, container_tier)
        });

        Ok(media)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_comes_from_the_url_path() {
        for (url, expected) in [
            ("https://x/a.m3u8", Some("application/x-mpegURL")),
            ("https://x/a.MPD?next=b.m3u8", Some("application/dash+xml")),
            ("https://x/a.mp3", Some("audio/mpeg")),
            ("https://x/clip.mp4?next=a.m3u8", None),
            ("https://x.mpd/clip", None),
        ] {
            assert_eq!(mime_from_url_path(url), expected, "{url}");
        }
    }
    use crate::{SinkKind, StreamType};

    fn test_ctx(capabilities: PlayerCapabilities) -> ProcessingContext {
        ProcessingContext::new("load-1", "app-1", capabilities)
    }

    #[test]
    fn base_mime_and_classification_handle_parameters_without_allocation() {
        assert_eq!(base_mime(" Audio/MPEG ; charset=utf-8 "), "Audio/MPEG");
        assert!(is_audio_mime("audio/mp4; codecs=\"mp4a.40.2\""));
        assert!(!is_video_mime("audio/mp4; codecs=\"mp4a.40.2\""));
        assert!(is_video_mime("video/webm; codecs=vp9"));
        assert_eq!(infer_container("audio/m4a; codecs=aac"), Some("mp4"));
        assert_eq!(infer_container("audio/m4b"), Some("mp4"));
        assert_eq!(infer_container("audio/x-m4b"), Some("mp4"));
        assert_eq!(infer_container("audio/opus"), Some("ogg"));
        assert_eq!(infer_container("audio/aac"), Some("aac"));
        assert_eq!(infer_container("audio/aacp"), Some("aac"));
        assert_eq!(infer_container("audio/x-aac"), Some("aac"));
        assert_eq!(infer_container("audio/vnd.dlna.adts"), Some("aac"));
        assert_eq!(infer_container("audio/x-mpegurl"), Some("hls"));
        assert_eq!(infer_container("application/mpegurl"), Some("hls"));
    }

    #[tokio::test]
    async fn profile_negotiator_composite_sort_and_audio_only_rejection() {
        let audio_caps = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            video_codecs: Vec::new(),
            containers: vec!["mp4".into(), "dash".into()],
            ..PlayerCapabilities::default()
        };
        let negotiator = ProfileNegotiator;
        let ctx = test_ctx(audio_caps);

        let mixed = PlaybackMedia::new(
            "sess-1",
            vec![
                PlaybackStream::url("https://93.184.216.34/video.mp4", "video/mp4"),
                PlaybackStream::url("https://93.184.216.34/stream.mpd", "application/dash+xml"),
                PlaybackStream::url("https://93.184.216.34/a.m3u8", "audio/x-mpegurl"),
                PlaybackStream::url("https://93.184.216.34/b.m3u8", "audio/mpeg"),
                PlaybackStream::url("https://93.184.216.34/audio.mp3", "audio/mpeg"),
                PlaybackStream::url("https://93.184.216.34/audio.m4a", "audio/m4a"),
            ],
            StreamType::Buffered,
        );
        let negotiated = negotiator.process(&ctx, mixed).await.unwrap();
        let files: Vec<&str> = negotiated
            .streams
            .iter()
            .map(|s| s.source.as_url().unwrap().rsplit('/').next().unwrap())
            .collect();
        // Native audio before manifests, and a supported container before others.
        assert_eq!(
            files,
            ["audio.m4a", "audio.mp3", "stream.mpd", "a.m3u8", "b.m3u8"]
        );

        let video_only = PlaybackMedia::new(
            "sess-1",
            vec![PlaybackStream::url(
                "https://93.184.216.34/video.mp4",
                "video/mp4",
            )],
            StreamType::Buffered,
        );
        assert!(matches!(
            negotiator.process(&ctx, video_only).await,
            Err(MediaProcessError::IncompatibleMedia(_))
        ));

        let empty = PlaybackMedia::new("sess-1", Vec::new(), StreamType::Buffered);
        assert!(matches!(
            negotiator.process(&ctx, empty).await,
            Err(MediaProcessError::IncompatibleMedia(_))
        ));
    }

    #[tokio::test]
    async fn a_video_sink_keeps_every_stream_in_the_order_of_the_app() {
        use crate::{DrmInfo, DrmSystem};
        let drm = DrmInfo::new(DrmSystem::Widevine, "https://93.184.216.34/wv");
        let streams = vec![
            PlaybackStream::url("https://93.184.216.34/a.mpd", "application/dash+xml")
                .with_drm(drm),
            PlaybackStream::url("https://93.184.216.34/b.mp3", "audio/mpeg"),
            PlaybackStream::url("https://93.184.216.34/c.mp4", "video/mp4"),
        ];
        let media = PlaybackMedia::new("sess-1", streams.clone(), StreamType::Buffered);
        let ctx = test_ctx(PlayerCapabilities::default());
        let negotiated = ProfileNegotiator.process(&ctx, media).await.unwrap();
        assert_eq!(negotiated.streams, streams);
    }

    #[tokio::test]
    async fn audio_only_sinks_get_no_stream_they_cannot_decrypt() {
        use crate::{DrmCapability, DrmInfo, DrmSystem};
        let clear = PlaybackStream::url("https://93.184.216.34/clear.mpd", "application/dash+xml");
        let encrypted =
            PlaybackStream::url("https://93.184.216.34/enc.mpd", "application/dash+xml").with_drm(
                DrmInfo::new(DrmSystem::ClearKey, "https://93.184.216.34/ck"),
            );
        let media = |streams| PlaybackMedia::new("sess-1", streams, StreamType::Buffered);
        let mut caps = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            ..PlayerCapabilities::default()
        };

        let both = media(vec![encrypted.clone(), clear.clone()]);
        let negotiated = ProfileNegotiator
            .process(&test_ctx(caps.clone()), both)
            .await
            .unwrap();
        assert_eq!(negotiated.streams, [clear]);
        let only_encrypted = media(vec![encrypted.clone()]);
        assert!(matches!(
            ProfileNegotiator
                .process(&test_ctx(caps.clone()), only_encrypted.clone())
                .await,
            Err(MediaProcessError::IncompatibleMedia(_))
        ));

        caps.drm = vec![DrmCapability::new(DrmSystem::ClearKey, None)];
        let negotiated = ProfileNegotiator
            .process(&test_ctx(caps), only_encrypted)
            .await
            .unwrap();
        assert_eq!(negotiated.streams, [encrypted]);
    }
}

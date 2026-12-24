//! Media processing pipeline: negotiates and adapts resolved streams for a sink.
//!
//! Apps (`AppProvider`) resolve a Cast `LOAD` into canonical [`PlaybackMedia`]
//! independent of output hardware. Before handing that media to the transport
//! proxy and the active sink, the receiver runtime runs it through a
//! configurable [`MediaPipeline`] composed of [`MediaProcessor`] stages — for
//! example custom remux/transcode stages followed by [`ProfileNegotiator`].

use std::sync::Arc;

use async_trait::async_trait;

use crate::{MediaResolveError, PlaybackMedia, PlayerCapabilities};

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
    /// Build a processing context with a default HTTP client.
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
}

impl From<MediaProcessError> for MediaResolveError {
    fn from(error: MediaProcessError) -> Self {
        match error {
            MediaProcessError::IncompatibleMedia(msg) => MediaResolveError::invalid_request(msg),
            MediaProcessError::ProcessingFailed(msg) => MediaResolveError::internal(msg),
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

    /// Build a pipeline pre-populated with custom stages followed by [`ProfileNegotiator`].
    ///
    /// Custom stages run first so format/transcode adapters see all source
    /// streams, and [`ProfileNegotiator`] validates and ranks the final streams
    /// against the target sink's capabilities before proxy registration.
    #[must_use]
    pub fn with_default_negotiator(mut custom: Vec<Arc<dyn MediaProcessor>>) -> Self {
        custom.push(Arc::new(ProfileNegotiator));
        Self::new(custom)
    }

    /// Build a pipeline pre-populated with [`ProfileNegotiator`].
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
                session_id = %ctx.session_id,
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

/// Whether a MIME `Content-Type` denotes a pure video stream container.
#[must_use]
pub fn is_video_mime(content_type: &str) -> bool {
    starts_with_ascii_ignore_case(base_mime(content_type), "video/")
}

fn starts_with_ascii_ignore_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// The MIME type that the path of an absolute URL names by its extension: `.mpd`,
/// `.m3u8` or `.mp3`. Any other gives `None`.
#[must_use]
pub fn mime_from_url_path(url: &str) -> Option<&'static str> {
    let path = reqwest::Url::parse(url).ok()?.path().to_ascii_lowercase();
    match path.rsplit_once('.')?.1 {
        "mpd" => Some("application/dash+xml"),
        "m3u8" => Some("application/x-mpegURL"),
        "mp3" => Some("audio/mpeg"),
        _ => None,
    }
}

/// Infer a short container/manifest token from a MIME `Content-Type`.
#[must_use]
pub fn infer_container(content_type: &str) -> Option<&'static str> {
    let base = base_mime(content_type);
    match base.to_ascii_lowercase().as_str() {
        "audio/mpeg" | "audio/mp3" => Some("mp3"),
        "audio/mp4" | "video/mp4" | "audio/aac" | "audio/m4a" | "audio/x-m4a" => Some("mp4"),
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

/// Default negotiation stage: matches candidate streams to [`PlayerCapabilities`].
///
/// - For audio-only sinks (`is_audio_only()`), filters out pure `video/*`
///   streams, rejects media containing only pure `video/*` streams, and
///   ranks `audio/*` streams ahead of adaptive manifests.
/// - When [`PlayerCapabilities::has_container_preferences`] is true, promotes
///   matching containers first within each tier in a single stable sort.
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
            media
                .streams
                .retain(|stream| !is_video_mime(&stream.content_type));
            if media.streams.is_empty() {
                return Err(MediaProcessError::IncompatibleMedia(
                    "audio-only sink cannot play video-only media".into(),
                ));
            }
        }

        let has_containers = ctx.capabilities.has_container_preferences();
        media.streams.sort_by_key(|stream| {
            let audio_tier = if !audio_only || is_audio_mime(&stream.content_type) {
                0_u8
            } else if matches!(infer_container(&stream.content_type), Some("dash" | "hls")) {
                1_u8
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
    use crate::{
        capabilities::Resolution, NoopSenderChannel, PlaybackStream, ReceiverContext, SinkKind,
        StreamType,
    };

    fn test_ctx(capabilities: PlayerCapabilities) -> ProcessingContext {
        ProcessingContext {
            session_id: "sess-1".into(),
            app_id: "app-1".into(),
            capabilities,
            http: reqwest::Client::new(),
        }
    }

    #[test]
    fn base_mime_and_classification_handle_parameters_without_allocation() {
        assert_eq!(base_mime(" Audio/MPEG ; charset=utf-8 "), "Audio/MPEG");
        assert!(is_audio_mime("audio/mp4; codecs=\"mp4a.40.2\""));
        assert!(!is_video_mime("audio/mp4; codecs=\"mp4a.40.2\""));
        assert!(is_video_mime("video/webm; codecs=vp9"));
        assert_eq!(infer_container("audio/m4a; codecs=aac"), Some("mp4"));
        assert_eq!(infer_container("audio/opus"), Some("ogg"));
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
                PlaybackStream::url("https://93.184.216.34/audio.mp3", "audio/mpeg"),
                PlaybackStream::url("https://93.184.216.34/audio.m4a", "audio/m4a"),
            ],
            StreamType::Buffered,
        );
        let negotiated = negotiator.process(&ctx, mixed).await.unwrap();
        let types: Vec<&str> = negotiated
            .streams
            .iter()
            .map(|s| s.content_type.as_str())
            .collect();
        // Native audio before dash, and supported container ("mp4") before unsupported ("mp3").
        assert_eq!(
            types,
            vec!["audio/m4a", "audio/mpeg", "application/dash+xml"]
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

        let video_caps = PlayerCapabilities {
            max_resolution: Resolution::new(1920, 1080),
            ..PlayerCapabilities::default()
        };
        let _ = ReceiverContext::new("n", "m", "d", std::path::PathBuf::new());
        let _ = NoopSenderChannel;
        assert!(video_caps.supports_video());
    }
}

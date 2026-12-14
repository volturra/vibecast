//! Media processing pipeline: negotiates and adapts resolved streams for a sink.
//!
//! Apps (`AppProvider`) resolve a Cast `LOAD` into canonical [`PlaybackMedia`]
//! independent of output hardware. Before handing that media to the transport
//! proxy and the active sink, [`DeviceHub`](crate::DeviceHub) runs it through a
//! configurable [`MediaPipeline`] composed of [`MediaProcessor`] stages — for
//! example [`ProfileNegotiator`] (built-in) or optional remux/transcode stages.

use std::sync::Arc;

use async_trait::async_trait;
use vibecast_sdk::{MediaResolveError, PlaybackMedia, PlaybackStream, PlayerCapabilities};

/// Context supplied to each [`MediaProcessor`] stage.
#[derive(Debug, Clone)]
pub struct ProcessingContext {
    /// Owning Cast session id.
    pub session_id: String,
    /// Active Cast application id (for example `"CC1AD845"` or `"233637DE"`).
    pub app_id: String,
    /// Capabilities declared by the target sink.
    pub capabilities: PlayerCapabilities,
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

    /// Build a pipeline pre-populated with the built-in stages ([`ProfileNegotiator`]).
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
}

/// Default negotiation stage: matches candidate streams to [`PlayerCapabilities`].
///
/// - For audio-only sinks (`is_audio_only()`), promotes direct `audio/*` streams
///   ahead of video/adaptive streams, and filters out pure `video/*` streams when
///   at least one `audio/*` stream is available.
/// - When [`PlayerCapabilities::containers`] is non-empty, promotes streams whose
///   inferred container is supported ahead of others while preserving order within
///   each tier.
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

        if ctx.capabilities.is_audio_only() {
            let has_audio_stream = media.streams.iter().any(is_audio_stream);
            if has_audio_stream {
                media.streams.retain(|stream| !is_video_only_stream(stream));
                media
                    .streams
                    .sort_by_key(|stream| u8::from(!is_audio_stream(stream)));
            }
        }

        if !ctx.capabilities.containers.is_empty() {
            media.streams.sort_by_key(|stream| {
                let supported = infer_container(&stream.content_type)
                    .is_some_and(|container| ctx.capabilities.supports_container(container));
                u8::from(!supported)
            });
        }

        Ok(media)
    }
}

fn is_audio_stream(stream: &PlaybackStream) -> bool {
    let mime = base_mime(&stream.content_type);
    mime.starts_with("audio/")
}

fn is_video_only_stream(stream: &PlaybackStream) -> bool {
    let mime = base_mime(&stream.content_type);
    mime.starts_with("video/")
}

fn base_mime(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Infer a short container/manifest token from a MIME `Content-Type`.
#[must_use]
pub fn infer_container(content_type: &str) -> Option<&'static str> {
    match base_mime(content_type).as_str() {
        "audio/mpeg" | "audio/mp3" => Some("mp3"),
        "audio/mp4" | "video/mp4" | "audio/aac" => Some("mp4"),
        "audio/flac" | "audio/x-flac" => Some("flac"),
        "audio/ogg" | "application/ogg" => Some("ogg"),
        "audio/wav" | "audio/x-wav" | "audio/wave" | "audio/vnd.wave" => Some("wav"),
        "audio/webm" | "video/webm" => Some("webm"),
        "application/dash+xml" => Some("dash"),
        "application/vnd.apple.mpegurl" | "application/x-mpegurl" => Some("hls"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vibecast_sdk::{PlaybackStream, SinkKind, StreamType};

    fn ctx(capabilities: PlayerCapabilities) -> ProcessingContext {
        ProcessingContext {
            session_id: "sess-1".into(),
            app_id: "CC1AD845".into(),
            capabilities,
        }
    }

    #[tokio::test]
    async fn audio_sink_promotes_audio_and_filters_pure_video() {
        let caps = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            video_codecs: Vec::new(),
            ..PlayerCapabilities::default()
        };
        let media = PlaybackMedia::new(
            "sess-1",
            vec![
                PlaybackStream::url("https://cdn.test/video.mp4", "video/mp4"),
                PlaybackStream::url("https://cdn.test/stream.mpd", "application/dash+xml"),
                PlaybackStream::url("https://cdn.test/audio.m4a", "audio/mp4"),
                PlaybackStream::url("https://cdn.test/audio.mp3", "audio/mpeg"),
            ],
            StreamType::Buffered,
        );

        let negotiated = MediaPipeline::with_default_processors()
            .run(&ctx(caps), media)
            .await
            .unwrap();

        let urls: Vec<_> = negotiated
            .streams
            .iter()
            .filter_map(|s| s.source.as_url())
            .collect();
        assert_eq!(
            urls,
            vec![
                "https://cdn.test/audio.m4a",
                "https://cdn.test/audio.mp3",
                "https://cdn.test/stream.mpd",
            ]
        );
    }

    #[tokio::test]
    async fn container_preference_ranks_supported_streams_first() {
        let caps = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            video_codecs: Vec::new(),
            containers: vec!["mp3".into(), "flac".into()],
            ..PlayerCapabilities::default()
        };
        let media = PlaybackMedia::new(
            "sess-1",
            vec![
                PlaybackStream::url("https://cdn.test/track.m4a", "audio/mp4"),
                PlaybackStream::url("https://cdn.test/track.flac", "audio/flac"),
                PlaybackStream::url("https://cdn.test/track.mp3", "audio/mpeg"),
            ],
            StreamType::Buffered,
        );

        let negotiated = MediaPipeline::with_default_processors()
            .run(&ctx(caps), media)
            .await
            .unwrap();
        let types: Vec<_> = negotiated
            .streams
            .iter()
            .map(|s| s.content_type.as_str())
            .collect();
        assert_eq!(types, vec!["audio/flac", "audio/mpeg", "audio/mp4"]);
    }

    #[tokio::test]
    async fn video_sink_keeps_video_streams_intact() {
        let caps = PlayerCapabilities::default();
        let media = PlaybackMedia::new(
            "sess-1",
            vec![
                PlaybackStream::url("https://cdn.test/video.mp4", "video/mp4"),
                PlaybackStream::url("https://cdn.test/audio.m4a", "audio/mp4"),
            ],
            StreamType::Buffered,
        );

        let negotiated = MediaPipeline::with_default_processors()
            .run(&ctx(caps), media)
            .await
            .unwrap();
        assert_eq!(negotiated.streams.len(), 2);
        assert_eq!(negotiated.streams[0].content_type, "video/mp4");
    }

    #[derive(Debug)]
    struct PrefixTitleProcessor;

    #[async_trait]
    impl MediaProcessor for PrefixTitleProcessor {
        fn name(&self) -> &'static str {
            "prefix-title"
        }

        async fn process(
            &self,
            _ctx: &ProcessingContext,
            mut media: PlaybackMedia,
        ) -> Result<PlaybackMedia, MediaProcessError> {
            media.title = Some(format!("[processed] {}", media.title.unwrap_or_default()));
            Ok(media)
        }
    }

    #[derive(Debug)]
    struct RejectingProcessor;

    #[async_trait]
    impl MediaProcessor for RejectingProcessor {
        fn name(&self) -> &'static str {
            "reject"
        }

        async fn process(
            &self,
            _ctx: &ProcessingContext,
            _media: PlaybackMedia,
        ) -> Result<PlaybackMedia, MediaProcessError> {
            Err(MediaProcessError::IncompatibleMedia("transcode disabled".into()))
        }
    }

    #[tokio::test]
    async fn pipeline_chains_processors_and_propagates_errors() {
        let media = PlaybackMedia {
            title: Some("Song".into()),
            ..PlaybackMedia::new(
                "sess-1",
                vec![PlaybackStream::url("https://cdn.test/song.mp3", "audio/mpeg")],
                StreamType::Buffered,
            )
        };
        let pipeline =
            MediaPipeline::with_default_processors().with_processor(Arc::new(PrefixTitleProcessor));
        let out = pipeline
            .run(&ctx(PlayerCapabilities::default()), media.clone())
            .await
            .unwrap();
        assert_eq!(out.title.as_deref(), Some("[processed] Song"));

        let failing = pipeline.with_processor(Arc::new(RejectingProcessor));
        let err = failing
            .run(&ctx(PlayerCapabilities::default()), media)
            .await
            .unwrap_err();
        assert!(matches!(err, MediaProcessError::IncompatibleMedia(_)));
    }
}

//! Google Default Media Receiver (`CC1AD845`) source provider.
//!
//! Resolves direct HTTP(S) audio and video URLs sent by generic Cast senders
//! (Home Assistant, Chrome, Pocket Casts, Jellyfin, etc.) into canonical
//! [`PlaybackMedia`] for negotiation by the core [`MediaPipeline`].

#![forbid(unsafe_code)]

use std::sync::Arc;

use async_trait::async_trait;
use url::Url;
use vibecast_sdk::{
    normalize_stream_type, AppContext, AppManifest, AppProvider, AppSession, LaunchCredentials,
    LaunchError, LoadRequest, MediaResolveError, PlaybackMedia, PlaybackStream,
};

const APP_ID: &str = "CC1AD845";

/// Built-in Cast Default Media Receiver (`CC1AD845`).
#[derive(Debug, Default)]
pub struct DefaultMedia;

impl DefaultMedia {
    /// Construct a [`DefaultMedia`] provider.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AppProvider for DefaultMedia {
    fn manifest(&self) -> AppManifest {
        AppManifest::without_settings("default_media", &[APP_ID], "Default Media Receiver")
    }

    async fn launch(
        &self,
        _ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        Ok(Arc::new(DefaultMediaSession))
    }
}

struct DefaultMediaSession;

#[async_trait]
impl AppSession for DefaultMediaSession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let raw_url = request
            .media
            .content_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| request.media.content_id.trim());

        if raw_url.is_empty() {
            return Err(MediaResolveError::invalid_request(
                "LOAD missing contentId and contentUrl",
            ));
        }

        let parsed = Url::parse(raw_url).map_err(|err| {
            MediaResolveError::invalid_request(format!("invalid media URL `{raw_url}`: {err}"))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(MediaResolveError::invalid_request(format!(
                "unsupported media URL scheme `{}` (expected http or https)",
                parsed.scheme()
            )));
        }

        let content_type = if request.media.content_type.trim().is_empty() {
            "application/octet-stream".to_string()
        } else {
            request.media.content_type.trim().to_string()
        };

        let mut media = PlaybackMedia::new(
            ctx.session_id.clone(),
            vec![PlaybackStream::url(parsed.to_string(), content_type)],
            normalize_stream_type(request.media.stream_type),
        );
        media.content_id = if request.media.content_id.trim().is_empty() {
            Some(parsed.to_string())
        } else {
            Some(request.media.content_id.clone())
        };
        media.duration = request.media.duration;
        media.autoplay = request.autoplay;
        media.start_time = request.current_time;
        media.custom_data = request.media.custom_data.clone();
        if let Some(meta) = &request.media.metadata {
            media.title = meta.title.clone();
            media.subtitle = meta.subtitle.clone();
            media.images = meta.images.clone();
        }
        Ok(media)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vibecast_sdk::{MediaInfo, MediaMetadata, NoopSenderChannel, ReceiverContext, StreamType};

    fn test_ctx() -> AppContext {
        AppContext::new(
            "sess-default",
            "sess-default",
            APP_ID,
            reqwest::Client::new(),
            ReceiverContext {
                friendly_name: "Speaker".into(),
                device_model: "Cast Audio".into(),
                device_id: "dev-1".into(),
                data_dir: std::env::temp_dir(),
                user_agent: String::new(),
                cast_device_capabilities: String::new(),
                capabilities: Default::default(),
            },
            Arc::new(NoopSenderChannel),
        )
    }

    #[tokio::test]
    async fn resolves_valid_http_audio_url_with_metadata() {
        let app = DefaultMedia::new();
        assert_eq!(app.manifest().app_ids, &["CC1AD845"]);
        let ctx = test_ctx();
        let session = app.launch(&ctx, LaunchCredentials::default()).await.unwrap();

        let request = LoadRequest {
            request_id: 1,
            media: MediaInfo {
                content_id: "https://media.example/track.wav".into(),
                content_type: "audio/wav".into(),
                stream_type: StreamType::None,
                metadata: Some(MediaMetadata {
                    title: Some("Track 1".into()),
                    subtitle: Some("Artist".into()),
                    ..MediaMetadata::default()
                }),
                duration: Some(12.5),
                custom_data: None,
                content_url: None,
                media_category: None,
                start_absolute_time: None,
                is_live_media: None,
            },
            autoplay: true,
            current_time: 1.5,
            custom_data: None,
        };

        let resolved = session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(resolved.streams.len(), 1);
        assert_eq!(
            resolved.streams[0].source.as_url(),
            Some("https://media.example/track.wav")
        );
        assert_eq!(resolved.streams[0].content_type, "audio/wav");
        assert_eq!(resolved.stream_type, StreamType::Buffered);
        assert_eq!(resolved.title.as_deref(), Some("Track 1"));
        assert_eq!(resolved.subtitle.as_deref(), Some("Artist"));
        assert_eq!(resolved.duration, Some(12.5));
        assert_eq!(resolved.start_time, 1.5);
    }

    #[tokio::test]
    async fn rejects_empty_or_non_http_urls() {
        let ctx = test_ctx();
        let session = DefaultMedia::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        for bad in ["", "file:///etc/passwd", "javascript:alert(1)"] {
            let req = LoadRequest {
                request_id: 2,
                media: MediaInfo {
                    content_id: bad.into(),
                    content_type: "audio/mpeg".into(),
                    stream_type: StreamType::Buffered,
                    metadata: None,
                    duration: None,
                    custom_data: None,
                    content_url: None,
                    media_category: None,
                    start_absolute_time: None,
                    is_live_media: None,
                },
                autoplay: true,
                current_time: 0.0,
                custom_data: None,
            };
            assert!(session.resolve_media(&ctx, &req).await.is_err());
        }
    }
}

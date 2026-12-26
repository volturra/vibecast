//! Google Default Media Receiver (`CC1AD845`) source provider.
//!
//! Resolves direct HTTP(S) audio and video URLs sent by generic Cast senders
//! (Home Assistant, Chrome, Pocket Casts, Jellyfin, etc.) into canonical
//! [`PlaybackMedia`] for negotiation by the SDK's `MediaPipeline`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use async_trait::async_trait;
use vibecast_sdk::{
    base_mime, infer_container, infer_manifest_token, normalize_stream_type, validate_outbound_url,
    AppContext, AppManifest, AppProvider, AppSession, LaunchCredentials, LaunchError, LoadRequest,
    MediaResolveError, PlaybackMedia, PlaybackStream,
};

const APP_ID: &str = "CC1AD845";

/// Built-in Cast Default Media Receiver (`CC1AD845`).
#[derive(Debug, Default)]
pub struct DefaultMedia {
    allow_loopback: bool,
}

impl DefaultMedia {
    /// Construct a [`DefaultMedia`] provider that blocks loopback, unspecified,
    /// link-local, ULA, CGNAT, broadcast, multicast, and credential-bearing
    /// URLs.
    #[must_use]
    pub fn new() -> Self {
        Self {
            allow_loopback: false,
        }
    }

    /// Construct a [`DefaultMedia`] provider that permits loopback URLs. The
    /// receiver must permit them too (`allow_loopback_proxy`).
    #[must_use]
    pub fn allowing_loopback() -> Self {
        Self {
            allow_loopback: true,
        }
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
        Ok(Arc::new(DefaultMediaSession {
            allow_loopback: self.allow_loopback,
        }))
    }
}

struct DefaultMediaSession {
    allow_loopback: bool,
}

/// An `.opus` file is Ogg. Browsers do not play `audio/opus`, the type of the
/// bare codec.
const OGG_OPUS: &str = "audio/ogg; codecs=opus";

/// The type to give the player for media a sender calls `given`. Empty if it is
/// unknown, so the player detects it.
fn content_type_for(given: &str, path: &str) -> String {
    let inferred = infer_mime_from_path(path);
    let base = base_mime(given).to_ascii_lowercase();
    // Senders also send "music" or a generic type.
    if !base.contains('/') || base.ends_with("/octet-stream") || base.ends_with("/*") {
        return inferred.unwrap_or_default().to_string();
    }
    // The receiver proxies a playlist URL as a playlist whatever its type says.
    let is_playlist = |mime: &str| infer_manifest_token(Some(mime), "").is_some();
    if let Some(playlist) = inferred.filter(|mime| is_playlist(mime) && !is_playlist(&base)) {
        return playlist.to_string();
    }
    // Senders often call an `.opus` file just Ogg, which hides the codec.
    let names_no_codec =
        infer_container(&base) == Some("ogg") && !given.to_ascii_lowercase().contains("codecs");
    if base == "audio/opus" && inferred == Some("video/webm") {
        return "audio/webm; codecs=opus".to_string();
    }
    if base == "audio/opus" || (inferred == Some(OGG_OPUS) && names_no_codec) {
        return OGG_OPUS.to_string();
    }
    given.to_string()
}

fn infer_mime_from_path(path: &str) -> Option<&'static str> {
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|file| file.rsplit_once('.'))
        .map(|(_, ext)| ext.to_ascii_lowercase())?;
    match ext.as_str() {
        "mp3" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "flac" => Some("audio/flac"),
        "m4a" => Some("audio/mp4"),
        "aac" => Some("audio/aac"),
        "ogg" | "oga" => Some("audio/ogg"),
        "opus" => Some(OGG_OPUS),
        "mp4" | "m4v" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "m3u8" => Some("application/vnd.apple.mpegurl"),
        "mpd" => Some("application/dash+xml"),
        _ => None,
    }
}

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

        // The receiver also checks where the host name leads.
        let url = validate_outbound_url(raw_url, self.allow_loopback)
            .map_err(MediaResolveError::invalid_request)?;

        let content_type = content_type_for(request.media.content_type.trim(), url.path());

        let mut media = PlaybackMedia::new(
            ctx.session_id.clone(),
            vec![PlaybackStream::url(url.clone(), content_type)],
            normalize_stream_type(request.media.stream_type),
        );
        let requested_id = request.media.content_id.trim();
        media.content_id = if requested_id.is_empty() || requested_id == raw_url {
            // Every sender sees the id, and the query may hold an access token.
            let mut id = url;
            id.set_query(None);
            id.set_fragment(None);
            Some(id.into())
        } else if requested_id.contains("://") {
            let id = requested_id
                .split(['?', '#'])
                .next()
                .unwrap_or(requested_id);
            Some(id.to_string())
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
            media.artist = meta.artist.clone();
            media.album_artist = meta.album_artist.clone();
            media.album_name = meta.album_name.clone();
            media.track_number = meta.track_number;
            media.disc_number = meta.disc_number;
            media.images = meta.images.clone();
        }
        Ok(media)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vibecast_sdk::{
        MediaImage, MediaInfo, MediaMetadata, NoopSenderChannel, ReceiverContext, StreamType,
    };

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
                cloud_device_id: "dev-1".into(),
                data_dir: std::env::temp_dir(),
                user_agent: String::new(),
                cast_device_capabilities: String::new(),
                capabilities: Default::default(),
            },
            Arc::new(NoopSenderChannel),
        )
    }

    fn req_with(content_id: &str, content_type: &str, images: Vec<MediaImage>) -> LoadRequest {
        LoadRequest {
            request_id: 2,
            media: MediaInfo {
                content_id: content_id.into(),
                content_type: content_type.into(),
                stream_type: StreamType::Buffered,
                metadata: if images.is_empty() {
                    None
                } else {
                    Some(MediaMetadata {
                        images,
                        ..MediaMetadata::default()
                    })
                },
                duration: None,
                custom_data: None,
                content_url: None,
                media_category: None,
                start_absolute_time: None,
                is_live_media: None,
            },
            autoplay: true,
            current_time: 0.0,
            playback_rate: None,
            custom_data: None,
        }
    }

    #[tokio::test]
    async fn resolves_valid_http_audio_url_with_metadata() {
        let app = DefaultMedia::new();
        assert_eq!(app.manifest().app_ids, &["CC1AD845"]);
        let ctx = test_ctx();
        let session = app
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        let request = LoadRequest {
            request_id: 1,
            media: MediaInfo {
                content_id: "https://93.184.216.34/track.wav".into(),
                content_type: "audio/wav".into(),
                stream_type: StreamType::None,
                metadata: Some(MediaMetadata {
                    metadata_type: 3,
                    title: Some("Track 1".into()),
                    subtitle: Some("Artist".into()),
                    artist: Some("Artist".into()),
                    album_artist: Some("Album Artist".into()),
                    album_name: Some("Album Name".into()),
                    track_number: Some(2),
                    disc_number: Some(1),
                    images: vec![MediaImage {
                        url: "https://93.184.216.34/cover.jpg".into(),
                        height: None,
                        width: None,
                    }],
                    ..MediaMetadata::default()
                }),
                duration: Some(12.5),
                custom_data: Some("data".into()),
                content_url: None,
                media_category: None,
                start_absolute_time: None,
                is_live_media: None,
            },
            autoplay: false,
            current_time: 1.5,
            playback_rate: None,
            custom_data: None,
        };

        let resolved = session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(resolved.streams.len(), 1);
        assert_eq!(
            resolved.streams[0].source.as_url(),
            Some("https://93.184.216.34/track.wav")
        );
        assert_eq!(resolved.streams[0].content_type, "audio/wav");
        assert_eq!(resolved.stream_type, StreamType::Buffered);
        assert_eq!(resolved.title.as_deref(), Some("Track 1"));
        assert_eq!(resolved.subtitle.as_deref(), Some("Artist"));
        assert_eq!(resolved.artist.as_deref(), Some("Artist"));
        assert_eq!(resolved.album_artist.as_deref(), Some("Album Artist"));
        assert_eq!(resolved.album_name.as_deref(), Some("Album Name"));
        assert_eq!(resolved.track_number, Some(2));
        assert_eq!(resolved.disc_number, Some(1));
        assert_eq!(resolved.duration, Some(12.5));
        assert_eq!(resolved.start_time, 1.5);
        assert!(!resolved.autoplay);
        assert_eq!(resolved.custom_data, request.media.custom_data);
        assert_eq!(resolved.images.len(), 1);
        assert_eq!(resolved.images[0].url, "https://93.184.216.34/cover.jpg");
    }

    #[tokio::test]
    async fn the_content_type_is_kept_inferred_or_left_empty() {
        let ctx = test_ctx();
        let session = DefaultMedia::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();
        for (path, given, expected) in [
            ("radio.mp3", "music", "audio/mpeg"),
            ("radio.mp3", "Application/Octet-Stream", "audio/mpeg"),
            ("radio.mp3", "audio/*", "audio/mpeg"),
            ("song.opus", "", "audio/ogg; codecs=opus"),
            ("song.opus", "audio/ogg", "audio/ogg; codecs=opus"),
            (
                "song.opus",
                "audio/ogg; Codecs=vorbis",
                "audio/ogg; Codecs=vorbis",
            ),
            ("song.ogg", "audio/ogg", "audio/ogg"),
            ("stream", "", ""),
            ("stream", "audio/opus", "audio/ogg; codecs=opus"),
            ("song.webm", "audio/opus", "audio/webm; codecs=opus"),
            ("stream", "audio/aacp", "audio/aacp"),
            ("show.m3u8", "audio/mpeg", "application/vnd.apple.mpegurl"),
            ("show.m3u8", "audio/x-mpegurl", "audio/x-mpegurl"),
            (
                "radio.mp3",
                "audio/ogg; codecs=opus",
                "audio/ogg; codecs=opus",
            ),
        ] {
            let request = req_with(&format!("https://93.184.216.34/{path}"), given, Vec::new());
            let media = session.resolve_media(&ctx, &request).await.unwrap();
            assert_eq!(media.streams[0].content_type, expected, "{path} {given}");
        }
    }

    #[tokio::test]
    async fn rejects_ssrf_credentials_and_infers_mime_from_extension() {
        let ctx = test_ctx();
        let session = DefaultMedia::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        for bad in [
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://127.0.0.1:8011/identity",
            "http://localhost/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://255.255.255.255/broadcast.mp3",
            "http://[::1]/local",
            "http://[::ffff:127.0.0.1]/mapped",
            "https://user:pass@93.184.216.34/audio.mp3",
        ] {
            let req = req_with(bad, "audio/mpeg", Vec::new());
            assert!(
                session.resolve_media(&ctx, &req).await.is_err(),
                "should reject {bad}"
            );
        }

        let inferred = session
            .resolve_media(
                &ctx,
                &req_with("https://93.184.216.34/podcast.mp3?token=1", "", Vec::new()),
            )
            .await
            .unwrap();
        assert_eq!(inferred.streams[0].content_type, "audio/mpeg");

        // `contentUrl` wins, and its token stays out of the id all senders see.
        let mut request = req_with("", "", Vec::new());
        request.media.content_url = Some("https://93.184.216.34/a.mp3?token=1#t".into());
        for (content_id, expected) in [
            ("", "https://93.184.216.34/a.mp3"),
            ("ep-1", "ep-1"),
            (
                "https://93.184.216.34/other.mp3?token=secret#frag",
                "https://93.184.216.34/other.mp3",
            ),
        ] {
            request.media.content_id = content_id.into();
            let media = session.resolve_media(&ctx, &request).await.unwrap();
            assert_eq!(
                media.streams[0].source.as_url(),
                request.media.content_url.as_deref()
            );
            assert_eq!(media.content_id.as_deref(), Some(expected));
        }

        // A signed URL passed in `contentId` without `contentUrl` strips query and fragment.
        let signed = "https://93.184.216.34/track.mp3?token=secret#frag";
        let media = session
            .resolve_media(&ctx, &req_with(signed, "audio/mpeg", Vec::new()))
            .await
            .unwrap();
        assert_eq!(media.streams[0].source.as_url(), Some(signed));
        assert_eq!(
            media.content_id.as_deref(),
            Some("https://93.184.216.34/track.mp3")
        );

        // Non-standard DASH MIME types are preserved on `.m3u8` URLs, matching the proxy.
        assert_eq!(
            content_type_for("application/x-dash+xml", "/stream.m3u8"),
            "application/x-dash+xml"
        );

        let loopback_session = DefaultMedia::allowing_loopback()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();
        assert!(loopback_session
            .resolve_media(
                &ctx,
                &req_with("http://127.0.0.1:8080/test.wav", "", Vec::new()),
            )
            .await
            .is_ok());
    }
}

//! Audiobookshelf Custom Receiver (`FD1F76C5`) source provider.
//!
//! Audiobookshelf's Cast receiver is a thin CAF wrapper over standard
//! `urn:x-cast:com.google.cast.media` playback plus a custom idle-backdrop
//! channel (`urn:x-cast:com.audiobookshelf.cast` carrying `{ "covers": [...] }`).
//! Senders load direct HTTP(S) audio or HLS stream URLs — typically via
//! `LOAD.queueData.items` with `queueType: "AUDIOBOOK"` and `metadataType: 5`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use vibecast_sdk::{
    resolve_direct_media, AppContext, AppManifest, AppProvider, AppSession, LaunchCredentials,
    LaunchError, LoadRequest, MediaResolveError, MessageDisposition, PlaybackMedia,
};

/// Cast application ID for the Audiobookshelf Custom Receiver.
pub const AUDIOBOOKSHELF_APP_ID: &str = "FD1F76C5";
/// Stable app key used in settings and per-app data directories.
pub const AUDIOBOOKSHELF_APP_KEY: &str = "audiobookshelf";
/// Human-readable app name advertised to senders.
pub const AUDIOBOOKSHELF_DISPLAY_NAME: &str = "Audiobookshelf";
/// Custom namespace used by Audiobookshelf senders for idle backdrop covers.
pub const AUDIOBOOKSHELF_NAMESPACE: &str = "urn:x-cast:com.audiobookshelf.cast";

const ICON_URL: &str = "https://lh3.googleusercontent.com/XE0ZXTLx4GgfrV6BAqgmHekEl2X6E-sIHHa1cBhAQotzzh6RLnHFJDzdUznLBaVfiK2tsptR_upwoARg";

/// Built-in Audiobookshelf Cast receiver (`FD1F76C5`).
#[derive(Debug, Default)]
pub struct Audiobookshelf {
    allow_loopback: bool,
}

impl Audiobookshelf {
    /// Construct an [`Audiobookshelf`] provider that blocks loopback,
    /// unspecified, link-local, ULA, CGNAT, broadcast, multicast, and
    /// credential-bearing URLs while allowing public and RFC1918 LAN servers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            allow_loopback: false,
        }
    }

    /// Construct an [`Audiobookshelf`] provider that permits loopback URLs.
    /// The receiver must permit them too (`allow_loopback_proxy`).
    #[must_use]
    pub fn allowing_loopback() -> Self {
        Self {
            allow_loopback: true,
        }
    }
}

#[async_trait]
impl AppProvider for Audiobookshelf {
    fn manifest(&self) -> AppManifest {
        AppManifest::without_settings(
            AUDIOBOOKSHELF_APP_KEY,
            &[AUDIOBOOKSHELF_APP_ID],
            AUDIOBOOKSHELF_DISPLAY_NAME,
        )
        .with_icon_url(ICON_URL)
        .with_namespaces(&[AUDIOBOOKSHELF_NAMESPACE])
    }

    async fn launch(
        &self,
        _ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        Ok(Arc::new(AudiobookshelfSession {
            allow_loopback: self.allow_loopback,
        }))
    }
}

struct AudiobookshelfSession {
    allow_loopback: bool,
}

#[async_trait]
impl AppSession for AudiobookshelfSession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        resolve_direct_media(ctx, request, self.allow_loopback)
    }

    async fn on_message(
        &self,
        _ctx: &AppContext,
        namespace: &str,
        _data: &Value,
    ) -> MessageDisposition {
        if namespace == AUDIOBOOKSHELF_NAMESPACE {
            // The custom receiver only uses this channel for idle backdrop
            // cover rotation (`{ "covers": [...] }`) and sends no reply.
            MessageDisposition::Handled
        } else {
            MessageDisposition::Unhandled
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use vibecast_sdk::{NoopSenderChannel, ReceiverContext, StreamType};

    fn test_ctx() -> AppContext {
        AppContext::new(
            "sess-abs",
            "sess-abs",
            AUDIOBOOKSHELF_APP_ID,
            reqwest::Client::new(),
            ReceiverContext {
                friendly_name: "Living Room".into(),
                device_model: "Chromecast".into(),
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

    #[test]
    fn manifest_declares_audiobookshelf_identity_and_namespace() {
        let manifest = Audiobookshelf::new().manifest();
        assert_eq!(manifest.app_key, "audiobookshelf");
        assert_eq!(manifest.app_ids, &["FD1F76C5"]);
        assert_eq!(manifest.display_name, "Audiobookshelf");
        assert_eq!(manifest.icon_url, Some(ICON_URL));
        assert_eq!(manifest.namespaces, &["urn:x-cast:com.audiobookshelf.cast"]);
    }

    #[tokio::test]
    async fn resolves_audiobookshelf_queue_load_capture_payload() {
        let ctx = test_ctx();
        let session = Audiobookshelf::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        let request: LoadRequest = serde_json::from_value(json!({
            "autoplay": true,
            "currentTime": 26.206,
            "playbackRate": 1,
            "queueData": {
                "items": [{
                    "autoplay": true,
                    "media": {
                        "contentId": "https://books.example/public/session/s1/track/1",
                        "contentType": "audio/mp4",
                        "contentUrl": "https://books.example/public/session/s1/track/1",
                        "duration": null,
                        "metadata": {
                            "chapterTitle": "Chapter 1.m4b",
                            "images": [{
                                "height": 0,
                                "url": "https://books.example/api/items/item-1/cover",
                                "width": 0
                            }],
                            "metadataType": 5,
                            "title": "Sample Audiobook"
                        },
                        "streamType": "BUFFERED"
                    },
                    "playbackDuration": 17546.186,
                    "preloadTime": 0
                }],
                "queueType": "AUDIOBOOK",
                "repeatMode": "REPEAT_OFF",
                "shuffle": false,
                "startIndex": 0,
                "startTime": 26.206
            },
            "requestId": 435140001
        }))
        .unwrap();

        let media = session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(media.streams.len(), 1);
        assert_eq!(
            media.streams[0].source.as_url(),
            Some("https://books.example/public/session/s1/track/1")
        );
        assert_eq!(media.streams[0].content_type, "audio/mp4");
        assert_eq!(media.stream_type, StreamType::Buffered);
        assert_eq!(media.title.as_deref(), Some("Sample Audiobook"));
        assert_eq!(media.subtitle.as_deref(), Some("Chapter 1.m4b"));
        assert_eq!(media.duration, Some(17546.186));
        assert_eq!(media.start_time, 26.206);
        assert!(media.autoplay);
        assert_eq!(media.images.len(), 1);
        assert_eq!(
            media.images[0].url,
            "https://books.example/api/items/item-1/cover"
        );
    }

    #[tokio::test]
    async fn handles_custom_backdrop_namespace_and_ignores_others() {
        let ctx = test_ctx();
        let session = Audiobookshelf::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        let covers = json!({ "covers": ["https://books.example/cover.jpg"] });
        assert_eq!(
            session
                .on_message(&ctx, AUDIOBOOKSHELF_NAMESPACE, &covers)
                .await,
            MessageDisposition::Handled
        );
        assert_eq!(
            session
                .on_message(&ctx, "urn:x-cast:other.namespace", &covers)
                .await,
            MessageDisposition::Unhandled
        );
    }

    #[tokio::test]
    async fn normalizes_m4b_hls_opus_and_allows_lan_urls() {
        let ctx = test_ctx();
        let session = Audiobookshelf::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        for (url, given, expected) in [
            (
                "http://192.168.1.50:13378/public/session/s1/track/1",
                "audio/x-m4b",
                "audio/mp4",
            ),
            (
                "http://10.0.0.5:13378/book.m4b",
                "application/octet-stream",
                "audio/mp4",
            ),
            (
                "https://books.example/hls/stream.m3u8",
                "audio/mpeg",
                "application/vnd.apple.mpegurl",
            ),
            (
                "https://books.example/book.opus",
                "audio/ogg",
                "audio/ogg; codecs=opus",
            ),
        ] {
            let request: LoadRequest = serde_json::from_value(json!({
                "requestId": 1,
                "media": {
                    "contentId": url,
                    "contentType": given,
                    "streamType": "BUFFERED"
                }
            }))
            .unwrap();
            let media = session.resolve_media(&ctx, &request).await.unwrap();
            assert_eq!(media.streams[0].content_type, expected, "{url} {given}");
        }
    }

    #[tokio::test]
    async fn enforces_ssrf_and_loopback_policy() {
        let ctx = test_ctx();
        let session = Audiobookshelf::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        for bad in [
            "",
            "file:///etc/passwd",
            "http://127.0.0.1:13378/public/session/s1/track/1",
            "http://localhost:13378/track/1",
            "http://169.254.169.254/latest/meta-data/",
            "https://user:pass@books.example/track/1",
        ] {
            let request: LoadRequest = serde_json::from_value(json!({
                "requestId": 1,
                "media": { "contentId": bad, "contentType": "audio/mp4" }
            }))
            .unwrap();
            assert!(
                session.resolve_media(&ctx, &request).await.is_err(),
                "should reject {bad}"
            );
        }

        let loopback = Audiobookshelf::allowing_loopback()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();
        let req: LoadRequest = serde_json::from_value(json!({
            "requestId": 2,
            "media": {
                "contentId": "http://127.0.0.1:13378/public/session/s1/track/1",
                "contentType": "audio/mp4"
            }
        }))
        .unwrap();
        assert!(loopback.resolve_media(&ctx, &req).await.is_ok());
    }
}

//! Bundled SVT Play app.

#![forbid(unsafe_code)]

mod api;
mod models;

use std::sync::Arc;

use async_trait::async_trait;
use url::Url;
use vibecast_sdk::{
    normalize_stream_type, AppContext, AppManifest, AppProvider, AppSession, LaunchCredentials,
    LaunchError, LoadRequest, MediaMetadata, MediaResolveCode, MediaResolveError, PlaybackMedia,
    PlaybackStream,
};

use crate::api::{SvtError, SvtPlayApi, SvtResolvedStream};

const APP_IDS: &[&str] = &["95370A1C"];
const ICON_URL: &str = "https://lh3.googleusercontent.com/K3wumlt002dZrHoe4uKKdW-zMRLXdiPdgT1SRP90dnmMvLqsR-zaA3v-360EEIWLL5-SzJVt65XfqlgENw";

/// SVT Play app provider.
#[derive(Debug, Default)]
pub struct SvtPlay;

impl SvtPlay {
    /// Construct the provider.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AppProvider for SvtPlay {
    fn manifest(&self) -> AppManifest {
        AppManifest::without_settings("svtplay", APP_IDS, "SVT Play").with_icon_url(ICON_URL)
    }

    async fn launch(
        &self,
        ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        let client = ctx
            .build_hardened_http_client(false, 10)
            .map_err(|err| LaunchError::with_source("failed to build SVT Play HTTP client", err))?;
        Ok(Arc::new(SvtSession {
            api: SvtPlayApi::new(client),
        }))
    }
}

/// A running SVT Play session that owns its API client.
struct SvtSession {
    api: SvtPlayApi,
}

#[async_trait]
impl AppSession for SvtSession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let media = &request.media;
        let svt_id = extract_svt_id(&media.content_id);
        if svt_id.is_empty() {
            return Err(MediaResolveError::invalid_request("INVALID_CONTENT_ID"));
        }
        tracing::info!(
            session_id = %ctx.session_id,
            svt_id = %svt_id,
            "resolving svt stream"
        );

        let resolved = self
            .api
            .resolve_media(&svt_id, media.custom_data.as_ref())
            .await
            .map_err(map_svt_error)?;

        let streams: Vec<PlaybackStream> = resolved
            .streams
            .into_iter()
            .map(|stream: SvtResolvedStream| PlaybackStream {
                drm: stream.drm,
                ..PlaybackStream::url(stream.url, stream.content_type)
            })
            .collect();
        tracing::info!(
            session_id = %ctx.session_id,
            svt_id = %svt_id,
            streams = streams.len(),
            "svt stream resolved"
        );

        let metadata = media.metadata.as_ref();
        let stream_type = normalize_stream_type(media.stream_type);
        Ok(PlaybackMedia {
            title: resolved.title.or_else(|| metadata_title(metadata)),
            subtitle: resolved.subtitle.or_else(|| metadata_subtitle(metadata)),
            images: metadata.map(|m| m.images.clone()).unwrap_or_default(),
            duration: resolved.duration.or(media.duration),
            autoplay: request.autoplay,
            start_time: request.current_time,
            playback_rate: None,
            custom_data: Some(resolved.custom_data),
            ..PlaybackMedia::new(ctx.session_id.clone(), streams, stream_type)
        })
    }
}

/// The video id, or an empty string if there is none. Never other text: the id
/// is logged and becomes a path segment, and a URL may hold a token.
fn extract_svt_id(content_id: &str) -> String {
    let id = svt_id_candidate(content_id);
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if id.chars().all(is_id) {
        id
    } else {
        String::new()
    }
}

fn svt_id_candidate(content_id: &str) -> String {
    let stripped = content_id.trim();
    if !stripped.contains("://") {
        return stripped.to_string();
    }
    let path = match Url::parse(stripped) {
        Ok(url) => url.path().trim_end_matches('/').to_string(),
        Err(_) => return String::new(),
    };
    if let Some(index) = path.find("/video/") {
        let tail = &path[index + "/video/".len()..];
        return tail.split('/').next().unwrap_or(tail).to_string();
    }
    if let Some((_, tail)) = path.rsplit_once('/') {
        return tail.to_string();
    }
    String::new()
}

fn metadata_title(metadata: Option<&MediaMetadata>) -> Option<String> {
    metadata.and_then(|m| m.title.clone())
}

fn metadata_subtitle(metadata: Option<&MediaMetadata>) -> Option<String> {
    metadata.and_then(|m| m.subtitle.clone())
}

fn map_svt_error(error: SvtError) -> MediaResolveError {
    match error {
        SvtError::NoDashReference => MediaResolveError::content_unavailable("NO_DASH_REFERENCE"),
        SvtError::Http(error) => {
            let mut mapped = MediaResolveError::from(error);
            mapped.detail_code = Some("SVT_RESOLVE_EXCEPTION".to_string());
            mapped
        }
        error @ (SvtError::Body(_) | SvtError::Json(_) | SvtError::Stalled) => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, "SVT_RESOLVE_EXCEPTION")
                .with_message(error.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::time::Duration;

    use serde_json::json;
    use url::Url;
    use vibecast_sdk::{DrmSystem, MediaImage, MediaInfo, ReceiverContext, StreamType};
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use crate::api::{SvtApiConfig, SvtPlayApi};

    use super::*;

    fn context() -> AppContext {
        AppContext::new(
            "sess-1",
            "pid-1",
            "95370A1C",
            reqwest::Client::new(),
            ReceiverContext::new(
                "Living Room",
                "Chromecast",
                "receiver-device-id",
                PathBuf::from("/tmp/vibecast-tests/apps/svtplay"),
            ),
            std::sync::Arc::new(vibecast_sdk::NoopSenderChannel),
        )
    }

    fn session(server: &MockServer) -> SvtSession {
        let config = SvtApiConfig {
            video_base: format!("{}/video", server.uri()),
            ditto_endpoint: format!("{}/ditto", server.uri()),
        };
        SvtSession {
            api: SvtPlayApi::with_config(reqwest::Client::new(), config),
        }
    }

    fn load(content_id: &str, media_custom_data: Option<serde_json::Value>) -> LoadRequest {
        LoadRequest {
            request_id: 1,
            media: MediaInfo {
                content_id: content_id.into(),
                content_type: "video/mp4".into(),
                stream_type: StreamType::Buffered,
                metadata: None,
                duration: None,
                custom_data: media_custom_data,
                content_url: None,
                media_category: None,
                start_absolute_time: None,
                is_live_media: None,
            },
            autoplay: true,
            current_time: 12.5,
            playback_rate: None,
            custom_data: Some(json!({"topLevelShouldBeIgnored": true})),
        }
    }

    #[test]
    fn extracts_svt_id_from_plain_and_url_forms() {
        assert_eq!(extract_svt_id("egWnL16"), "egWnL16");
        assert_eq!(
            extract_svt_id("https://video.svt.se/video/eXv13pb"),
            "eXv13pb"
        );
        assert_eq!(extract_svt_id("https://www.svtplay.se/foo/bar"), "bar");
        assert_eq!(
            extract_svt_id("https://www.svtplay.se/video/egWnL16/hundarna/1-nu-kor-vi"),
            "egWnL16"
        );
        // The id is logged, so a URL without one must not stand in for it.
        for url in [
            "https://www.svtplay.se/?token=secret",
            "https://[bad/x?token=secret",
            "www.svtplay.se/video/x?token=secret",
            "..",
        ] {
            assert_eq!(extract_svt_id(url), "", "{url}");
        }
    }

    #[test]
    fn app_manifest() {
        let manifest = SvtPlay::new().manifest();
        assert_eq!(manifest.app_key, "svtplay");
        assert_eq!(manifest.app_ids, APP_IDS);
        assert_eq!(manifest.display_name, "SVT Play");
        assert_eq!(manifest.icon_url, Some(ICON_URL));
        assert!(manifest.namespaces.is_empty());
        assert!(manifest.settings.settings().is_empty());
    }

    fn video_payload(base: &str) -> serde_json::Value {
        let dash = |name: &str| {
            json!({
                "format": "dash-full",
                "url": format!("{base}/vod/{name}.mpd"),
                "resolve": format!("{base}/resolve/{name}"),
            })
        };
        json!({
            "svtId": "egWnL16",
            "programTitle": "Hundarna",
            "episodeTitle": "1. Nu kor vi!",
            "contentDuration": 2489,
            "videoReferences": [dash("default")],
            "variants": {
                "default": {"videoReferences": [dash("default")]},
                "audioDescribed": {"videoReferences": [dash("audio")]},
                "signInterpreted": {"videoReferences": [dash("sign")]},
            }
        })
    }

    /// Answers ditto / resolve / manifest requests for the plain (no-DRM) case.
    struct Router {
        base: String,
    }

    impl Respond for Router {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let path = request.url.path();
            let base = &self.base;
            if path.starts_with("/video/egWnL16") {
                return ResponseTemplate::new(200).set_body_json(video_payload(base));
            }
            if path.contains("/resolve/default") {
                return ResponseTemplate::new(200)
                    .set_body_json(json!({"location": format!("{base}/manifest/default.mpd")}));
            }
            if path.contains("/resolve/sign") {
                return ResponseTemplate::new(200)
                    .set_body_json(json!({"location": format!("{base}/manifest/sign.mpd")}));
            }
            if path.contains("/resolve/audio") {
                return ResponseTemplate::new(200)
                    .set_body_json(json!({"location": format!("{base}/manifest/audio.mpd")}));
            }
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/dash+xml")
                .set_body_string("<MPD><Period><AdaptationSet /></Period></MPD>")
        }
    }

    #[tokio::test]
    async fn resolves_manifest_with_alt_variants_and_ditto_params() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(Router { base: server.uri() })
            .mount(&server)
            .await;

        let session = session(&server);
        let cover = MediaImage {
            url: "https://93.184.216.34/cover.jpg".into(),
            height: None,
            width: None,
        };
        let mut request = load(
            "egWnL16",
            Some(json!({
                "client": "svt-play",
                "videoTrackPreference": {"kind": "Original"}
            })),
        );
        request.media.metadata = Some(MediaMetadata {
            images: vec![cover.clone()],
            ..MediaMetadata::default()
        });
        let media = session
            .resolve_media(&context(), &request)
            .await
            .expect("resolve should succeed");

        assert_eq!(media.streams.len(), 2);
        assert_eq!(media.images, [cover]);

        let ditto = Url::parse(media.streams[0].source.as_url().unwrap()).unwrap();
        let params: HashMap<String, String> = ditto.query_pairs().into_owned().collect();
        let manifest = |name: &str| format!("{}/manifest/{name}.mpd", server.uri());
        assert_eq!(params.get("manifestUrl"), Some(&manifest("default")));
        assert_eq!(
            params.get("manifestUrlSignLanguage"),
            Some(&manifest("sign"))
        );
        assert_eq!(
            params.get("manifestUrlAudioDescription"),
            Some(&manifest("audio"))
        );
        assert_eq!(
            params.get("preferredVideoTrack").map(String::as_str),
            Some("original")
        );
        assert_eq!(
            params.get("platform").map(String::as_str),
            Some("chromecast;cc-androidtv")
        );
        assert_eq!(
            params.get("includeAudioCodecs").map(String::as_str),
            Some("mp4a.40.2")
        );
        assert_eq!(params.get("b").map(String::as_str), Some("-6334"));

        assert_eq!(
            media.streams[1].source.as_url(),
            Some(manifest("default").as_str())
        );
        assert_eq!(media.title.as_deref(), Some("Hundarna"));
        assert_eq!(media.subtitle.as_deref(), Some("1. Nu kor vi!"));
        assert_eq!(media.duration, Some(2489.0));
        assert_eq!(media.start_time, 12.5);
        let custom = media.custom_data.unwrap();
        assert_eq!(custom["videoTrackPreference"], json!({"kind": "Original"}));
        assert!(custom.get("topLevelShouldBeIgnored").is_none());
    }

    /// Answers requests for the DRM case: ditto + primary are ClearKey, the
    /// hbbtv fallback is unencrypted.
    struct DrmRouter {
        base: String,
    }

    impl Respond for DrmRouter {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let path = request.url.path();
            let base = &self.base;
            let clearkey = concat!(
                "<MPD><Period><AdaptationSet><ContentProtection ",
                "schemeIdUri=\"urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e\">",
                "<dashif:Laurl xmlns:dashif=\"https://dashif.org/guidelines/clearKey\">",
                "https://license.example.com/clearkey</dashif:Laurl>",
                "</ContentProtection></AdaptationSet></Period></MPD>"
            );
            if path.starts_with("/video/cryptAsset") {
                let dash = |name: &str, fmt: &str| json!({"format": fmt, "url": format!("{base}/vod/{name}.mpd"), "resolve": format!("{base}/resolve/{name}")});
                return ResponseTemplate::new(200).set_body_json(json!({
                    "svtId": "cryptAsset",
                    "programTitle": "Encrypted Test",
                    "contentDuration": 111,
                    "videoReferences": [dash("crypt", "dash-full"), dash("hbbtv", "dash-hbbtv-avc")],
                    "variants": {"default": {"videoReferences": [dash("crypt", "dash-full"), dash("hbbtv", "dash-hbbtv-avc")]}}
                }));
            }
            if path.contains("/resolve/crypt") {
                return ResponseTemplate::new(200)
                    .set_body_json(json!({"location": format!("{base}/manifest/crypt.mpd")}));
            }
            if path.contains("/resolve/hbbtv") {
                return ResponseTemplate::new(200)
                    .set_body_json(json!({"location": format!("{base}/manifest/hbbtv.mpd")}));
            }
            if path.contains("/manifest/hbbtv.mpd") {
                return ResponseTemplate::new(200)
                    .insert_header("content-type", "application/dash+xml")
                    .set_body_string("<MPD><Period><AdaptationSet /></Period></MPD>");
            }
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/dash+xml")
                .set_body_string(clearkey)
        }
    }

    #[tokio::test]
    async fn detects_clearkey_and_includes_unencrypted_fallback() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(DrmRouter { base: server.uri() })
            .mount(&server)
            .await;

        let session = session(&server);
        let media = session
            .resolve_media(&context(), &load("cryptAsset", None))
            .await
            .expect("resolve should succeed");

        // Ditto and the primary are encrypted, the fallback is not.
        let encrypted: Vec<bool> = media.streams.iter().map(|s| s.drm.is_some()).collect();
        assert_eq!(encrypted, [true, true, false]);

        let clearkey = media
            .streams
            .iter()
            .find(|stream| stream.drm.is_some())
            .unwrap();
        let drm = clearkey.drm.as_ref().unwrap();
        assert_eq!(drm.system, DrmSystem::ClearKey);
        assert_eq!(drm.license_url, "https://license.example.com/clearkey");
    }

    #[tokio::test]
    async fn a_stream_without_its_license_url_goes_last() {
        let server = MockServer::start().await;
        let protected = r#"<MPD><ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/></MPD>"#;
        Mock::given(path_regex("^/(ditto|manifest/main)"))
            .respond_with(ResponseTemplate::new(200).set_body_string(protected))
            .mount(&server)
            .await;
        let refs = json!([
            reference(&server, "main", "dash-full"),
            reference(&server, "hbbtv", "dash-hbbtv-avc"),
        ]);
        serve_asset(&server, refs, json!({}), &[]).await;
        let media = session(&server)
            .resolve_media(&context(), &load("asset", None))
            .await
            .unwrap();
        assert_eq!(media.streams.len(), 3);
        let first = media.streams[0].source.as_url().unwrap();
        assert!(first.ends_with("/manifest/hbbtv.mpd"), "{first}");
    }

    #[tokio::test]
    async fn invalid_content_id_is_rejected() {
        let server = MockServer::start().await;
        let session = session(&server);
        let result = session.resolve_media(&context(), &load("   ", None)).await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().reason(), "INVALID_REQUEST");
    }

    /// Serve `default_refs` for `/video/asset`, `{base}/manifest/<name>.mpd` for
    /// `/resolve/<name>`, and answer the paths in `failing` with their status, or
    /// not at all for [`STALL`].
    async fn serve_asset(
        server: &MockServer,
        default_refs: serde_json::Value,
        variants: serde_json::Value,
        failing: &'static [(&'static str, u16)],
    ) {
        let base = server.uri();
        let mut video = json!({"svtId": "asset", "videoReferences": default_refs});
        video["variants"] = variants;
        Mock::given(method("GET"))
            .respond_with(move |request: &Request| {
                let path = request.url.path();
                if let Some((_, status)) = failing.iter().find(|(p, _)| path.starts_with(p)) {
                    return match *status {
                        STALL => ResponseTemplate::new(200).set_delay(Duration::from_secs(60)),
                        status => ResponseTemplate::new(status),
                    };
                }
                if path == "/video/asset" {
                    return ResponseTemplate::new(200).set_body_json(&video);
                }
                if let Some(name) = path.strip_prefix("/resolve/") {
                    return ResponseTemplate::new(200)
                        .set_body_json(json!({"location": format!("{base}/manifest/{name}.mpd")}));
                }
                ResponseTemplate::new(200).set_body_string("<MPD/>")
            })
            .mount(server)
            .await;
    }

    const STALL: u16 = 0;

    fn reference(server: &MockServer, name: &str, format: &str) -> serde_json::Value {
        let base = server.uri();
        json!({
            "format": format,
            "url": format!("{base}/vod/{name}.mpd"),
            "resolve": format!("{base}/resolve/{name}"),
        })
    }

    #[tokio::test]
    async fn failed_optional_references_do_not_fail_the_load() {
        let server = MockServer::start().await;
        let refs = json!([
            reference(&server, "main", "dash-full"),
            reference(&server, "hbbtv", "dash-hbbtv-avc"),
        ]);
        let variants = json!({
            "signInterpreted": {"videoReferences": [reference(&server, "sign", "dash-full")]},
            "audioDescribed": {"videoReferences": [reference(&server, "audio", "dash-full")]},
        });
        let failing = &[
            ("/resolve/hbbtv", 404),
            ("/resolve/sign", 503),
            ("/resolve/audio", 404),
        ];
        serve_asset(&server, refs, variants, failing).await;

        let media = session(&server)
            .resolve_media(&context(), &load("asset", None))
            .await
            .expect("the main programme is playable");
        let urls: Vec<_> = media
            .streams
            .iter()
            .map(|s| s.source.as_url().unwrap())
            .collect();
        assert_eq!(urls.len(), 2, "{urls:?}");
        assert!(urls[0].contains("/ditto?") && !urls[0].contains("manifestUrlSign"));
        assert_eq!(urls[1], format!("{}/manifest/main.mpd", server.uri()));
    }

    #[tokio::test]
    async fn a_resolved_fallback_plays_when_the_primary_does_not_resolve() {
        let server = MockServer::start().await;
        let refs = json!([
            reference(&server, "main", "dash-full"),
            reference(&server, "hbbtv", "dash-hbbtv-avc"),
        ]);
        serve_asset(&server, refs, json!({}), &[("/resolve/main", 503)]).await;
        let media = session(&server)
            .resolve_media(&context(), &load("asset", None))
            .await
            .expect("the fallback is playable");
        let last = media.streams.last().unwrap().source.as_url().unwrap();
        assert!(last.ends_with("/manifest/hbbtv.mpd"), "{last}");
    }

    #[tokio::test]
    async fn stalled_requests_do_not_hold_up_a_playable_programme() {
        let server = MockServer::start().await;
        let refs = json!([
            reference(&server, "main", "dash-full"),
            reference(&server, "hbbtv", "dash-hbbtv-avc"),
        ]);
        let variants = json!({
            "signInterpreted": {"videoReferences": [reference(&server, "sign", "dash-full")]},
        });
        let stalled = &[("/resolve/sign", STALL), ("/manifest/hbbtv", STALL)];
        serve_asset(&server, refs, variants, stalled).await;
        let session = session(&server);
        let (context, request) = (context(), load("asset", None));
        let media = tokio::time::timeout(
            Duration::from_secs(20),
            session.resolve_media(&context, &request),
        )
        .await
        .expect("waited for a stalled server")
        .unwrap();
        assert_eq!(media.streams.len(), 2);
    }

    #[tokio::test]
    async fn unreachable_manifests_are_not_offered_as_clear_streams() {
        let server = MockServer::start().await;
        let refs = json!([
            reference(&server, "main", "dash-full"),
            reference(&server, "hbbtv", "dash-hbbtv-avc"),
        ]);
        let failing = &[("/ditto", 503), ("/manifest/main", 503)];
        serve_asset(&server, refs, json!({}), failing).await;
        let media = session(&server)
            .resolve_media(&context(), &load("asset", None))
            .await
            .unwrap();
        assert_eq!(media.streams.len(), 1);
        assert!(media.streams[0]
            .source
            .as_url()
            .unwrap()
            .ends_with("/hbbtv.mpd"));

        let blocked = MockServer::start().await;
        let refs = json!([reference(&blocked, "main", "dash-full")]);
        serve_asset(
            &blocked,
            refs,
            json!({}),
            &[("/ditto", 403), ("/manifest", 403)],
        )
        .await;
        let error = session(&blocked)
            .resolve_media(&context(), &load("asset", None))
            .await
            .unwrap_err();
        assert_eq!(error.reason(), "ACCESS_DENIED");
    }
}

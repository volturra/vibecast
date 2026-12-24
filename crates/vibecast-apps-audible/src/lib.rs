//! Bundled Audible Cast application (`25456794`).
//!
//! Audible's Android sender uses standard `urn:x-cast:com.google.cast.media`
//! `LOAD` requests with `MediaInfo.customData` carrying `asin`,
//! `access_token` (optional; the service decides what needs it), `marketplace`,
//! `loading_type`, `artists`, and `title`. The session resolves playback
//! streams via `POST /1.0/content/{asin}/licenserequest` and exchanges Widevine
//! license challenges via `POST /1.0/content/{asin}/drmlicense`.

#![forbid(unsafe_code)]

mod api;
mod models;

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;
use url::Url;
use vibecast_sdk::{
    mime_from_url_path, normalize_stream_type, validate_outbound_parsed_url, AppContext,
    AppManifest, AppProvider, AppSession, DrmInfo, DrmSystem, LaunchCredentials, LaunchError,
    LicenseForwarder, LicenseRequest, LicenseResponse, LicenseRoute, LoadRequest, MediaResolveCode,
    MediaResolveError, PlaybackMedia, PlaybackStream,
};

use crate::api::{content_endpoint_url, is_valid_access_token, AudibleApi, AudibleError};
use crate::models::{
    is_sample_loading_type, resolve_marketplace_base, validate_asin, ContentLicense,
    ContentLicenseRequest, LoadCustomData, SupportedMediaFeatures,
};

/// Cast application ID from `AudiblePlayerCastOptionsProvider`.
pub const AUDIBLE_APP_ID: &str = "25456794";
/// Stable app key used in settings and per-app data directories.
pub const AUDIBLE_APP_KEY: &str = "audible";
/// Human-readable app name advertised to senders.
pub const AUDIBLE_DISPLAY_NAME: &str = "Audible";

const APP_IDS: &[&str] = &[AUDIBLE_APP_ID];
const RESPONSE_GROUPS: &str = "content_reference,chapter_info,last_position_heard,narration_speed";
const AAC_LC: &str = "mp4a.40.2";
const XHE_AAC: &str = "mp4a.40.42";
const DASH_CONTENT_TYPE: &str = "application/dash+xml";
const HLS_CONTENT_TYPE: &str = "application/x-mpegURL";
const MPEG_CONTENT_TYPE: &str = "audio/mpeg";

/// Audible Cast app provider.
#[derive(Debug, Default)]
pub struct AudibleApp {
    api_base_override: Option<String>,
}

impl AudibleApp {
    /// Construct the provider targeting Audible's production marketplace hosts.
    #[must_use]
    pub fn new() -> Self {
        Self {
            api_base_override: None,
        }
    }

    /// Construct the provider with a fixed API base URL (used in tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_api_base(api_base: impl Into<String>) -> Self {
        Self {
            api_base_override: Some(api_base.into()),
        }
    }
}

#[async_trait]
impl AppProvider for AudibleApp {
    fn manifest(&self) -> AppManifest {
        AppManifest::without_settings(AUDIBLE_APP_KEY, APP_IDS, AUDIBLE_DISPLAY_NAME)
    }

    async fn launch(
        &self,
        ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        let allow_loopback = self.api_base_override.is_some();
        let http = ctx
            .build_hardened_http_client(allow_loopback, 0)
            .map_err(|err| LaunchError::with_source("failed to build Audible HTTP client", err))?;
        Ok(Arc::new(AudibleSession {
            api: AudibleApi::new(http),
            api_base_override: self.api_base_override.clone(),
            state: Mutex::new(AudibleSessionState::default()),
        }))
    }
}

/// Active Widevine license exchange context bound to the current stream.
struct ActiveLicense {
    license_url: String,
    access_token: Option<String>,
    license_id: Option<String>,
}

impl std::fmt::Debug for ActiveLicense {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveLicense")
            .field("license_url", &self.license_url)
            .field(
                "access_token",
                &self.access_token.as_deref().map(|_| "[REDACTED]"),
            )
            .field("has_license_id", &self.license_id.is_some())
            .finish()
    }
}

#[derive(Debug, Default)]
struct AudibleSessionState {
    active_license: Option<ActiveLicense>,
    /// The one before it: the old title plays on until the hub swaps the media.
    previous_license: Option<ActiveLicense>,
    stopped: bool,
}

/// A running Audible session owning its API client and active license context.
struct AudibleSession {
    api: AudibleApi,
    api_base_override: Option<String>,
    state: Mutex<AudibleSessionState>,
}

#[async_trait]
impl AppSession for AudibleSession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let custom = parse_custom_data(request.media.custom_data.as_ref())?;
        let asin = extract_asin(&custom, &request.media.content_id)
            .ok_or_else(|| MediaResolveError::invalid_request("INVALID_ASIN"))?;
        let api_base = match self.api_base_override.as_deref() {
            Some(base) => base,
            None => resolve_marketplace_base(custom.marketplace.as_deref())
                .ok_or_else(|| MediaResolveError::invalid_request("UNSUPPORTED_MARKETPLACE"))?,
        };
        let access_token = custom
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        if access_token.is_some_and(|token| !is_valid_access_token(token)) {
            return Err(MediaResolveError::invalid_request("INVALID_ACCESS_TOKEN"));
        }
        let is_sample = is_sample_loading_type(custom.loading_type.as_deref());
        let supports_widevine = ctx.receiver.capabilities.supports_drm(DrmSystem::Widevine);

        let mut drm_types = Vec::with_capacity(4);
        if supports_widevine {
            drm_types.push("Widevine");
        }
        drm_types.extend(["Hls", "Dash", "Mpeg"]);

        let mut codecs = vec![AAC_LC];
        let player_codecs = &ctx.receiver.capabilities.audio_codecs;
        if player_codecs.iter().any(|codec| {
            [XHE_AAC, "xhe-aac"]
                .iter()
                .any(|name| codec.eq_ignore_ascii_case(name))
        }) {
            codecs.push(XHE_AAC);
        }

        tracing::info!(
            session_id = %ctx.session_id,
            asin = %asin,
            is_sample,
            supports_widevine,
            has_token = access_token.is_some(),
            "resolving Audible content license"
        );

        let license_request = ContentLicenseRequest {
            consumption_type: "Streaming",
            response_groups: RESPONSE_GROUPS,
            supported_media_features: SupportedMediaFeatures {
                drm_types,
                codecs,
                chapter_titles_type: "Flat",
                previews: is_sample,
                catalog_samples: is_sample,
            },
            use_adaptive_bit_rate: true,
        };

        let response = self
            .api
            .request_content_license(api_base, &asin, access_token, &license_request)
            .await
            .map_err(map_audible_error)?;

        let license = response
            .content_license
            .ok_or_else(|| MediaResolveError::content_unavailable("MISSING_CONTENT_LICENSE"))?;

        check_status_code(license.status_code.as_deref())?;

        let (stream, active_license) =
            build_stream(api_base, &asin, access_token, &license, supports_widevine)?;

        {
            let mut state = self.state.lock().await;
            if !state.stopped {
                state.previous_license =
                    std::mem::replace(&mut state.active_license, active_license);
            }
        }

        let metadata = request.media.metadata.as_ref();
        let duration = license
            .content_metadata
            .as_ref()
            .and_then(|meta| meta.chapter_info.as_ref())
            .and_then(|info| info.duration_secs())
            .or_else(|| request.media.duration.filter(|d| d.is_finite() && *d > 0.0));
        let start_time = if request.current_time.is_finite() && request.current_time >= 0.0 {
            request.current_time
        } else {
            0.0
        };

        Ok(PlaybackMedia {
            session_id: ctx.session_id.clone(),
            streams: vec![stream],
            stream_type: normalize_stream_type(request.media.stream_type),
            content_id: Some(asin),
            title: non_empty(metadata.and_then(|m| m.title.as_deref()))
                .or_else(|| non_empty(custom.title.as_deref())),
            subtitle: non_empty(metadata.and_then(|m| m.subtitle.as_deref())),
            artist: non_empty(metadata.and_then(|m| m.artist.as_deref()))
                .or_else(|| non_empty(custom.artists.as_deref())),
            album_artist: non_empty(metadata.and_then(|m| m.album_artist.as_deref())),
            album_name: non_empty(metadata.and_then(|m| m.album_name.as_deref())),
            track_number: metadata.and_then(|m| m.track_number),
            disc_number: metadata.and_then(|m| m.disc_number),
            images: metadata.map(|m| m.images.clone()).unwrap_or_default(),
            duration,
            autoplay: request.autoplay,
            start_time,
            custom_data: None,
        })
    }

    async fn resolve_license(
        &self,
        _ctx: &AppContext,
        request: LicenseRequest,
        route: LicenseRoute,
        _forward: &dyn LicenseForwarder,
    ) -> LicenseResponse {
        let state = self.state.lock().await;
        let active = [&state.active_license, &state.previous_license]
            .into_iter()
            .flatten()
            .find(|active| active.license_url == route.upstream_url)
            .map(|active| (active.access_token.clone(), active.license_id.clone()));
        drop(state);
        let Some((access_token, license_id)) = active else {
            return LicenseResponse::error(409, "license session unavailable");
        };
        if route.system != DrmSystem::Widevine {
            return LicenseResponse::error(400, "unsupported DRM system");
        }
        match self
            .api
            .request_drm_license(
                &route.upstream_url,
                access_token.as_deref(),
                license_id.as_deref(),
                &request.body,
            )
            .await
        {
            Ok(license_bytes) => LicenseResponse::ok(license_bytes),
            Err(error) => {
                tracing::warn!(
                    status = ?error.status(),
                    "Audible Widevine license request failed"
                );
                let status = error
                    .status()
                    .filter(|s| (400..=599).contains(s))
                    .unwrap_or(502);
                LicenseResponse::error(status, "license request failed")
            }
        }
    }

    async fn on_stop(&self, _ctx: &AppContext) {
        let mut state = self.state.lock().await;
        state.stopped = true;
        state.active_license = None;
        state.previous_license = None;
    }
}

fn parse_custom_data(raw: Option<&serde_json::Value>) -> Result<LoadCustomData, MediaResolveError> {
    match raw {
        None | Some(serde_json::Value::Null) => Ok(LoadCustomData::default()),
        Some(value) => serde_json::from_value::<LoadCustomData>(value.clone())
            .map_err(|_| MediaResolveError::invalid_request("INVALID_CUSTOM_DATA")),
    }
}

fn extract_asin(custom: &LoadCustomData, content_id: &str) -> Option<String> {
    if let Some(raw) = custom
        .asin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        // An explicit `custom_data.asin` must be valid; never fall back past a malformed one.
        return validate_asin(raw);
    }
    validate_asin(content_id)
}

fn check_status_code(status_code: Option<&str>) -> Result<(), MediaResolveError> {
    match status_code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("granted" | "degraded") => Ok(()),
        Some("denied") => Err(MediaResolveError::new(
            MediaResolveCode::AccessDenied,
            "LICENSE_DENIED",
        )),
        Some("error") => Err(MediaResolveError::new(
            MediaResolveCode::UpstreamFailure,
            "LICENSE_ERROR",
        )),
        Some(_) => Err(MediaResolveError::new(
            MediaResolveCode::ContentUnavailable,
            "LICENSE_UNAVAILABLE",
        )),
    }
}

fn build_stream(
    api_base: &str,
    asin: &str,
    access_token: Option<&str>,
    license: &ContentLicense,
    supports_widevine: bool,
) -> Result<(PlaybackStream, Option<ActiveLicense>), MediaResolveError> {
    let drm_type = license
        .drm_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    match drm_type.as_deref() {
        Some("widevine") => {
            if !supports_widevine {
                return Err(MediaResolveError::content_unavailable(
                    "WIDEVINE_UNSUPPORTED",
                ));
            }
            let media_url = extract_stream_url(license, false)?;
            let drm_license_url = content_endpoint_url(api_base, asin, "drmlicense")
                .map_err(map_audible_error)?
                .to_string();
            let stream = stream(media_url, DASH_CONTENT_TYPE)
                .with_drm(DrmInfo::new(DrmSystem::Widevine, drm_license_url.clone()));
            let active = ActiveLicense {
                license_url: drm_license_url,
                access_token: access_token.map(str::to_string),
                license_id: non_empty(license.license_id.as_deref()),
            };
            Ok((stream, Some(active)))
        }
        Some("hls") => Ok((
            stream(extract_stream_url(license, false)?, HLS_CONTENT_TYPE),
            None,
        )),
        Some("dash") => Ok((
            stream(extract_stream_url(license, false)?, DASH_CONTENT_TYPE),
            None,
        )),
        Some("mpeg") => Ok((
            stream(extract_stream_url(license, true)?, MPEG_CONTENT_TYPE),
            None,
        )),
        None => Ok((
            stream(extract_stream_url(license, false)?, MPEG_CONTENT_TYPE),
            None,
        )),
        Some(_) => Err(MediaResolveError::content_unavailable(
            "UNSUPPORTED_DRM_TYPE",
        )),
    }
}

/// A stream typed by its URL path, or else as `labelled`: which of the license's
/// URLs is used can make it another kind of file than the grant says.
fn stream(url: String, labelled: &str) -> PlaybackStream {
    let content_type = mime_from_url_path(&url).unwrap_or(labelled);
    PlaybackStream::url(url.clone(), content_type)
}

fn extract_stream_url(
    license: &ContentLicense,
    prefer_offline_url: bool,
) -> Result<String, MediaResolveError> {
    let license_response = non_empty(license.license_response.as_deref());
    let offline_url = license
        .content_metadata
        .as_ref()
        .and_then(|meta| meta.content_url.as_ref())
        .and_then(|url| non_empty(url.offline_url.as_deref()));

    // For `DrmType.MPEG`, Audible's APK (`Lw05;->a`) reads `offline_url` as the
    // media URI while `license_response` may hold a base64 voucher string.
    let ordered = if prefer_offline_url {
        [offline_url, license_response]
    } else {
        [license_response, offline_url]
    };

    let mut saw_candidate = false;
    for candidate in ordered.into_iter().flatten() {
        saw_candidate = true;
        if let Ok(parsed) = Url::parse(&candidate) {
            if validate_outbound_parsed_url(&parsed, false).is_ok() {
                return Ok(parsed.to_string());
            }
        }
    }
    let detail = if saw_candidate {
        "INVALID_STREAM_URL"
    } else {
        "MISSING_STREAM_URL"
    };
    Err(MediaResolveError::content_unavailable(detail))
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn map_audible_error(error: AudibleError) -> MediaResolveError {
    match error {
        AudibleError::Status(status) => MediaResolveError::from_http_status(status, None),
        AudibleError::Http(_) => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, "HTTP_ERROR")
        }
        AudibleError::BodyRead => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, "RESPONSE_READ_ERROR")
        }
        AudibleError::Decode => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, "DECODE_ERROR")
        }
        AudibleError::InvalidUrl => MediaResolveError::invalid_request("INVALID_URL"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde_json::json;
    use vibecast_sdk::{
        DrmCapability, DrmSecurityLevel, HeaderMap, MediaImage, MediaInfo, MediaMetadata,
        PlayerCapabilities, ReceiverContext, StreamSource, StreamType,
    };
    use wiremock::matchers::{body_json, header, header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn context(with_widevine: bool) -> AppContext {
        let mut receiver = ReceiverContext::new(
            "Living Room",
            "Chromecast",
            "receiver-device-id",
            PathBuf::from("/tmp/vibecast-tests/apps/audible"),
        );
        receiver.capabilities = if with_widevine {
            PlayerCapabilities {
                drm: vec![DrmCapability::new(
                    DrmSystem::Widevine,
                    Some(DrmSecurityLevel::L3),
                )],
                audio_codecs: vec!["aac".into(), "xHE-AAC".into()],
                ..PlayerCapabilities::default()
            }
        } else {
            PlayerCapabilities::default()
        };
        AppContext::new(
            "sess-1",
            "pid-1",
            AUDIBLE_APP_ID,
            reqwest::Client::new(),
            receiver,
            Arc::new(vibecast_sdk::NoopSenderChannel),
        )
    }

    async fn launch_session(server: &MockServer, ctx: &AppContext) -> Arc<dyn AppSession> {
        let app = AudibleApp::with_api_base(server.uri());
        app.launch(ctx, LaunchCredentials::default())
            .await
            .expect("launch should succeed")
    }

    fn load_request(
        content_id: &str,
        custom_data: Option<serde_json::Value>,
        metadata: Option<MediaMetadata>,
    ) -> LoadRequest {
        LoadRequest {
            request_id: 1,
            media: MediaInfo {
                content_id: content_id.into(),
                content_type: "audio/mpeg".into(),
                stream_type: StreamType::Buffered,
                metadata,
                duration: None,
                custom_data,
                content_url: None,
                media_category: None,
                start_absolute_time: None,
                is_live_media: None,
            },
            autoplay: true,
            current_time: 42.5,
            custom_data: None,
        }
    }

    struct RecordingForwarder {
        called: AtomicBool,
    }

    #[async_trait]
    impl LicenseForwarder for RecordingForwarder {
        async fn forward(&self, _request: LicenseRequest, _route: LicenseRoute) -> LicenseResponse {
            self.called.store(true, Ordering::SeqCst);
            LicenseResponse::ok(b"forwarded".to_vec())
        }
    }

    #[test]
    fn manifest_matches_audible_identity_and_has_no_custom_namespaces() {
        let manifest = AudibleApp::new().manifest();
        assert_eq!(manifest.app_key, "audible");
        assert_eq!(manifest.app_ids, &["25456794"]);
        assert_eq!(manifest.display_name, "Audible");
        assert!(manifest.namespaces.is_empty());
        assert!(manifest.settings.settings().is_empty());
    }

    #[test]
    fn marketplace_mapping_allowlists_known_values_and_rejects_hostile_input() {
        assert_eq!(
            resolve_marketplace_base(None),
            Some("https://api.audible.com/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("   ")),
            Some("https://api.audible.com/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AF2M0KC94RCEA")),
            Some("https://api.audible.com/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A2I9A3Q2GNFNGQ")),
            Some("https://api.audible.co.uk/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AN7V1F1VY261K")),
            Some("https://api.audible.de/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A2728XDNODOQ8T")),
            Some("https://api.audible.fr/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AN7EY7DTAW63G")),
            Some("https://api.audible.com.au/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("a1qap3mou4173j")),
            Some("https://api.audible.co.jp/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A2N7FU2W2BU2ZC")),
            Some("https://api.audible.it/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AJO3FBRUE6J4S")),
            Some("https://api.audible.in/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A2CQZ5RBY40XE")),
            Some("https://api.audible.ca/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("ALMIKO4SZCSAR")),
            Some("https://api.audible.es/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A10J1VAYUDTYRN")),
            Some("https://api.audible.com.br/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("co.uk")),
            Some("https://api.audible.co.uk/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AUDIBLE_DE")),
            Some("https://api.audible.de/1.0")
        );

        for hostile in [
            "evil.example.com",
            "127.0.0.1:8080",
            "com@evil.example",
            "de/../../admin",
            "http://169.254.169.254",
            "unknown",
        ] {
            assert_eq!(
                resolve_marketplace_base(Some(hostile)),
                None,
                "expected {hostile:?} to be rejected"
            );
        }
    }

    #[test]
    fn asin_validation_rejects_traversal_and_injection() {
        assert_eq!(validate_asin("B08G9PRS1K").as_deref(), Some("B08G9PRS1K"));
        assert_eq!(validate_asin(" 012345678X ").as_deref(), Some("012345678X"));
        assert_eq!(validate_asin("pod_123-abc").as_deref(), Some("pod_123-abc"));
        for bad in [
            "",
            "   ",
            "..",
            "../secret",
            "B08/foo",
            "B08?token=x",
            "B08#frag",
            "B08%2Ffoo",
            "B08\nfoo",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert_eq!(validate_asin(bad), None, "expected {bad:?} to be rejected");
        }
    }

    #[test]
    fn debug_redacts_access_token_and_challenge() {
        let custom = LoadCustomData {
            asin: Some("B08G9PRS1K".into()),
            access_token: Some("super-secret-token".into()),
            marketplace: Some("AF2M0KC94RCEA".into()),
            loading_type: Some("Streaming".into()),
            artists: Some("Narrator".into()),
            title: Some("Book".into()),
        };
        let dbg = format!("{custom:?}");
        assert!(!dbg.contains("super-secret-token"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");

        let drm_req = crate::models::DrmLicenseRequest {
            consumption_type: "Streaming",
            drm_type: "Widevine",
            license_challenge: "secret-challenge-b64".into(),
            license_id: Some("lic-1"),
        };
        let drm_dbg = format!("{drm_req:?}");
        assert!(!drm_dbg.contains("secret-challenge-b64"), "{drm_dbg}");
        assert!(drm_dbg.contains("[REDACTED]"), "{drm_dbg}");

        let license_resp = crate::models::AclsDrmLicenseResponse {
            license: Some("secret-license-b64".into()),
        };
        assert!(!format!("{license_resp:?}").contains("secret-license-b64"));

        let content_resp = crate::models::ContentLicense {
            license_response: Some("https://secret.example/voucher".into()),
            license_id: Some("secret-license-id".into()),
            content_metadata: Some(crate::models::ContentMetadata {
                chapter_info: None,
                content_url: Some(crate::models::ContentUrl {
                    offline_url: Some("https://secret-cdn.example/signed-offline.mp3".into()),
                }),
            }),
            ..Default::default()
        };
        let content_dbg = format!("{content_resp:?}");
        assert!(!content_dbg.contains("secret.example"), "{content_dbg}");
        assert!(!content_dbg.contains("secret-license-id"), "{content_dbg}");
        assert!(!content_dbg.contains("secret-cdn.example"), "{content_dbg}");
        assert!(
            content_dbg.contains("has_offline_url: true"),
            "{content_dbg}"
        );

        let active = ActiveLicense {
            license_url: "https://api.audible.com/1.0/content/B08G9PRS1K/drmlicense".into(),
            access_token: Some("secret-active-token".into()),
            license_id: Some("secret-active-license-id".into()),
        };
        let active_dbg = format!("{active:?}");
        assert!(!active_dbg.contains("secret-active-token"), "{active_dbg}");
        assert!(
            !active_dbg.contains("secret-active-license-id"),
            "{active_dbg}"
        );
        assert!(active_dbg.contains("[REDACTED]"), "{active_dbg}");
        assert!(active_dbg.contains("has_license_id: true"), "{active_dbg}");
    }

    #[tokio::test]
    async fn resolves_anonymous_sample_with_music_metadata() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B08G9PRS1K/licenserequest"))
            .and(body_json(json!({
                "consumption_type": "Streaming",
                "response_groups": RESPONSE_GROUPS,
                "supported_media_features": {
                    "drm_types": ["Hls", "Dash", "Mpeg"],
                    "codecs": ["mp4a.40.2"],
                    "chapter_titles_type": "Flat",
                    "previews": true,
                    "catalog_samples": true
                },
                "use_adaptive_bit_rate": true
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response_type": "CatalogSample",
                    "license_response": "https://cdn.example/sample.mp3",
                    "content_metadata": {
                        "chapter_info": { "runtime_length_ms": 180500.0 }
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let metadata = MediaMetadata {
            metadata_type: 3,
            title: Some("Project Hail Mary".into()),
            subtitle: Some("Sample Chapter".into()),
            artist: Some("Andy Weir".into()),
            album_artist: Some("Ray Porter".into()),
            album_name: Some("Audible Studios".into()),
            track_number: Some(1),
            disc_number: Some(1),
            images: vec![MediaImage {
                url: "https://cdn.example/cover.jpg".into(),
                width: Some(500),
                height: Some(500),
            }],
            ..Default::default()
        };
        let req = load_request(
            "https://cdn.example/fallback",
            Some(json!({
                "asin": "B08G9PRS1K",
                "loading_type": "Sample",
                "artists": "Ignored Fallback Artist"
            })),
            Some(metadata),
        );

        let media = session
            .resolve_media(&ctx, &req)
            .await
            .expect("sample resolve should succeed");

        assert_eq!(media.content_id.as_deref(), Some("B08G9PRS1K"));
        assert_eq!(media.title.as_deref(), Some("Project Hail Mary"));
        assert_eq!(media.subtitle.as_deref(), Some("Sample Chapter"));
        assert_eq!(media.artist.as_deref(), Some("Andy Weir"));
        assert_eq!(media.album_artist.as_deref(), Some("Ray Porter"));
        assert_eq!(media.album_name.as_deref(), Some("Audible Studios"));
        assert_eq!(media.track_number, Some(1));
        assert_eq!(media.disc_number, Some(1));
        assert_eq!(media.images.len(), 1);
        assert_eq!(media.duration, Some(180.5));
        assert_eq!(media.start_time, 42.5);
        assert_eq!(
            media.streams[0].source,
            StreamSource::Url("https://cdn.example/sample.mp3".into())
        );
        assert_eq!(media.streams[0].content_type, "audio/mpeg");
        assert!(media.streams[0].drm.is_none());

        let requests = server.received_requests().await.unwrap();
        assert!(requests[0].headers.get("authorization").is_none());
    }

    #[tokio::test]
    async fn resolves_widevine_media_and_proxies_license_challenge() {
        let server = MockServer::start().await;
        let raw_challenge = b"widevine-challenge-bytes";
        let raw_license = b"widevine-license-bytes";

        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/licenserequest"))
            .and(header("authorization", "Bearer tok-xyz"))
            .and(body_json(json!({
                "consumption_type": "Streaming",
                "response_groups": RESPONSE_GROUPS,
                "supported_media_features": {
                    "drm_types": ["Widevine", "Hls", "Dash", "Mpeg"],
                    "codecs": ["mp4a.40.2", "mp4a.40.42"],
                    "chapter_titles_type": "Flat",
                    "previews": false,
                    "catalog_samples": false
                },
                "use_adaptive_bit_rate": true
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "license_id": "lic-42",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd",
                    "content_metadata": {
                        "chapter_info": { "runtime_length_sec": 36000.0 }
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/drmlicense"))
            .and(header("authorization", "Bearer tok-xyz"))
            .and(body_json(json!({
                "consumption_type": "Streaming",
                "drm_type": "Widevine",
                "licenseChallenge": STANDARD.encode(raw_challenge),
                "license_id": "lic-42"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "license": STANDARD.encode(raw_license)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let req = load_request(
            "B09ABC1234",
            Some(json!({
                "access_token": "tok-xyz",
                "marketplace": "AF2M0KC94RCEA",
                "loading_type": "Streaming",
                "artists": "Ray Porter",
                "title": "Dune"
            })),
            None,
        );

        let media = session
            .resolve_media(&ctx, &req)
            .await
            .expect("Widevine resolve should succeed");
        assert_eq!(media.content_id.as_deref(), Some("B09ABC1234"));
        assert_eq!(media.title.as_deref(), Some("Dune"));
        assert_eq!(media.artist.as_deref(), Some("Ray Porter"));
        assert_eq!(media.duration, Some(36000.0));
        assert_eq!(media.streams[0].content_type, "application/dash+xml");
        let drm = media.streams[0].drm.as_ref().expect("drm info expected");
        assert_eq!(drm.system, DrmSystem::Widevine);
        assert_eq!(
            drm.license_url,
            format!("{}/content/B09ABC1234/drmlicense", server.uri())
        );

        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let license_resp = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: raw_challenge.to_vec(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: drm.license_url.clone(),
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;

        assert!(!forwarder.called.load(Ordering::SeqCst));
        assert_eq!(license_resp.status, 200);
        assert_eq!(license_resp.body, raw_license);

        // Unrelated route fails closed with 409 instead of forwarding raw challenge bytes.
        let other = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: vec![1, 2, 3],
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r1".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r1".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: "https://other.example/license".into(),
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert!(!forwarder.called.load(Ordering::SeqCst));
        assert_eq!(other.status, 409);
        assert_eq!(other.body, b"license session unavailable");
    }

    #[tokio::test]
    async fn rejects_widevine_response_when_sink_lacks_widevine() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted"
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(&ctx, &load_request("B09ABC1234", None, None))
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
        assert_eq!(err.detail_code.as_deref(), Some("WIDEVINE_UNSUPPORTED"));
    }

    #[tokio::test]
    async fn rejects_hostile_marketplace_without_network_call() {
        let ctx = context(true);
        let session = AudibleApp::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();
        let req = load_request(
            "B09ABC1234",
            Some(json!({ "marketplace": "attacker.example.com" })),
            None,
        );
        let err = session.resolve_media(&ctx, &req).await.unwrap_err();
        assert_eq!(err.code, MediaResolveCode::InvalidRequest);
        assert_eq!(err.detail_code.as_deref(), Some("UNSUPPORTED_MARKETPLACE"));
    }

    #[tokio::test]
    async fn rejects_invalid_asin_without_fallback_to_content_id() {
        let server = MockServer::start().await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(
                &ctx,
                &load_request("B09ABC1234", Some(json!({ "asin": "../evil" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::InvalidRequest);
        assert_eq!(err.detail_code.as_deref(), Some("INVALID_ASIN"));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn maps_upstream_errors_and_malformed_json_without_leaking_secrets() {
        for (status, expected_code) in [
            (401, MediaResolveCode::AuthRequired),
            (403, MediaResolveCode::AccessDenied),
            (500, MediaResolveCode::UpstreamFailure),
        ] {
            let server = MockServer::start().await;
            let secret = "do-not-leak-token-value";
            Mock::given(method("POST"))
                .and(path("/content/B09ABC1234/licenserequest"))
                .and(header_exists("authorization"))
                .respond_with(
                    ResponseTemplate::new(status).set_body_string(format!("bad body {secret}")),
                )
                .mount(&server)
                .await;
            let ctx = context(true);
            let session = launch_session(&server, &ctx).await;
            let err = session
                .resolve_media(
                    &ctx,
                    &load_request("B09ABC1234", Some(json!({ "access_token": secret })), None),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, expected_code, "status {status}");
            assert!(!err.to_string().contains(secret));
        }

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json-secret"))
            .mount(&server)
            .await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(&ctx, &load_request("B09ABC1234", None, None))
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(err.detail_code.as_deref(), Some("DECODE_ERROR"));
        assert!(!err.to_string().contains("not-json-secret"));
    }

    #[tokio::test]
    async fn license_exchange_clears_on_stop_and_redacts_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/drmlicense"))
            .respond_with(ResponseTemplate::new(403).set_body_string("secret-server-error"))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let media = session
            .resolve_media(
                &ctx,
                &load_request("B09ABC1234", Some(json!({ "access_token": "tok" })), None),
            )
            .await
            .unwrap();
        let license_url = media.streams[0].drm.as_ref().unwrap().license_url.clone();

        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let failed = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: b"challenge".to_vec(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: license_url.clone(),
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert_eq!(failed.status, 403);
        assert_eq!(failed.body, b"license request failed");

        session.on_stop(&ctx).await;
        let stopped_resp = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: b"challenge".to_vec(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: license_url,
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert!(!forwarder.called.load(Ordering::SeqCst));
        assert_eq!(stopped_resp.status, 409);
        assert_eq!(stopped_resp.body, b"license session unavailable");
    }

    #[tokio::test]
    async fn title_being_replaced_can_still_fetch_its_license() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path_regex("/licenserequest$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path_regex("/drmlicense$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"license": "bGlj"})))
            .mount(&server)
            .await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let mut first_url = None;
        for (asin, status) in [
            ("B09ABC1234", 200),
            ("B09ABC1235", 200),
            ("B09ABC1236", 409),
        ] {
            let media = session
                .resolve_media(&ctx, &load_request(asin, None, None))
                .await
                .unwrap();
            let url = media.streams[0].drm.as_ref().unwrap().license_url.clone();
            let license = LicenseRequest {
                session_id: "sess-1".into(),
                body: b"challenge".to_vec(),
                content_type: "application/octet-stream".into(),
                route_id: Some("r0".into()),
                headers: HeaderMap::new(),
            };
            let route = LicenseRoute {
                route_id: "r0".into(),
                system: DrmSystem::Widevine,
                upstream_url: first_url.get_or_insert(url).clone(),
                headers: HeaderMap::new(),
            };
            let response = session
                .resolve_license(&ctx, license, route, &forwarder)
                .await;
            assert_eq!(response.status, status, "the first title, after {asin}");
        }
    }

    #[tokio::test]
    async fn mpeg_prefers_offline_url_over_voucher_license_response() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09MPEG000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "base64-voucher-not-a-url",
                    "content_metadata": {
                        "content_url": {
                            "offline_url": "https://cdn.example/sample.mp3"
                        }
                    }
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let media = session
            .resolve_media(&ctx, &load_request("B09MPEG000", None, None))
            .await
            .expect("Mpeg should resolve offline_url");
        assert_eq!(
            media.streams[0].source,
            StreamSource::Url("https://cdn.example/sample.mp3".into())
        );
        assert_eq!(media.streams[0].content_type, "audio/mpeg");
    }

    #[tokio::test]
    async fn failed_subsequent_load_preserves_active_license_context() {
        let server = MockServer::start().await;
        let raw_license = b"still-valid-license";
        Mock::given(method("POST"))
            .and(path("/content/B09FIRST00/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/first.mpd"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09FIRST00/drmlicense"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "license": STANDARD.encode(raw_license)
            })))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let first = session
            .resolve_media(
                &ctx,
                &load_request("B09FIRST00", Some(json!({ "access_token": "tok" })), None),
            )
            .await
            .unwrap();
        let license_url = first.streams[0].drm.as_ref().unwrap().license_url.clone();

        // Failing second load must not clear the first stream's active license.
        let err = session
            .resolve_media(&ctx, &load_request("../invalid", None, None))
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::InvalidRequest);

        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let renewed = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: b"challenge".to_vec(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: license_url,
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert!(!forwarder.called.load(Ordering::SeqCst));
        assert_eq!(renewed.status, 200);
        assert_eq!(renewed.body, raw_license);
    }

    #[tokio::test]
    async fn dedicated_http_client_does_not_share_cookies_or_follow_redirects() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09COOKIE1/licenserequest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("set-cookie", "session=secret-cookie; Path=/")
                    .set_body_json(json!({
                        "content_license": {
                            "drm_type": "Mpeg",
                            "status_code": "Granted",
                            "license_response": "https://cdn.example/one.mp3"
                        }
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09COOKIE2/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/two.mp3"
                        }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09REDIR00/licenserequest"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/redirect-target", server.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = context(false);
        // Like the shared client in production.
        ctx.http = reqwest::Client::builder()
            .cookie_store(true)
            .build()
            .unwrap();
        let session = launch_session(&server, &ctx).await;
        session
            .resolve_media(
                &ctx,
                &load_request("B09COOKIE1", Some(json!({ "access_token": "tok" })), None),
            )
            .await
            .unwrap();
        session
            .resolve_media(&ctx, &load_request("B09COOKIE2", None, None))
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        assert!(reqs[1].headers.get("cookie").is_none());

        let redir_err = session
            .resolve_media(&ctx, &load_request("B09REDIR00", None, None))
            .await
            .unwrap_err();
        assert_eq!(redir_err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn rejects_adrm_and_denied_licenses() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09ADRM000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Adrm",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.aax"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09DENIED0/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Denied"
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(&ctx, &load_request("B09ADRM000", None, None))
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
        assert_eq!(err.detail_code.as_deref(), Some("UNSUPPORTED_DRM_TYPE"));

        let err = session
            .resolve_media(&ctx, &load_request("B09DENIED0", None, None))
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::AccessDenied);
        assert_eq!(err.detail_code.as_deref(), Some("LICENSE_DENIED"));
    }

    #[tokio::test]
    async fn rejects_oversized_license_response_body() {
        let server = MockServer::start().await;
        let oversized = vec![b'a'; crate::api::MAX_RESPONSE_BYTES + 64];
        Mock::given(method("POST"))
            .and(path("/content/B09BIG0000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(oversized))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(&ctx, &load_request("B09BIG0000", None, None))
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(err.detail_code.as_deref(), Some("RESPONSE_READ_ERROR"));
    }

    #[tokio::test]
    async fn propagates_context_user_agent_and_http_timeout() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09UA00000/licenserequest"))
            .and(header("user-agent", "CustomCastUA/1.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/ua.mp3"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09SLOW000/licenserequest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(1_000))
                    .set_body_json(json!({
                        "content_license": {
                            "drm_type": "Mpeg",
                            "status_code": "Granted",
                            "license_response": "https://cdn.example/slow.mp3"
                        }
                    })),
            )
            .mount(&server)
            .await;

        let mut ua_ctx = context(false);
        ua_ctx.receiver.user_agent = "CustomCastUA/1.0".into();
        let ua_session = launch_session(&server, &ua_ctx).await;

        ua_session
            .resolve_media(&ua_ctx, &load_request("B09UA00000", None, None))
            .await
            .expect("custom user-agent should be sent");

        let timeout_ctx = context(false).with_http_timeout(std::time::Duration::from_millis(150));
        let timeout_session = launch_session(&server, &timeout_ctx).await;

        let err = timeout_session
            .resolve_media(&timeout_ctx, &load_request("B09SLOW000", None, None))
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(err.detail_code.as_deref(), Some("HTTP_ERROR"));
    }

    #[tokio::test]
    async fn rejects_invalid_access_token_header_bytes_without_network_call() {
        assert!(!is_valid_access_token(""));
        let server = MockServer::start().await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        for bad_token in [
            "bad\r\ntoken",
            "tok\nen",
            "bad\ttoken",
            "bad token",
            "non-ascii-\u{00e9}",
        ] {
            let err = session
                .resolve_media(
                    &ctx,
                    &load_request(
                        "B09TOK0000",
                        Some(json!({ "access_token": bad_token })),
                        None,
                    ),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, MediaResolveCode::InvalidRequest);
            assert_eq!(err.detail_code.as_deref(), Some("INVALID_ACCESS_TOKEN"));
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ignores_non_positive_sender_duration_and_rejects_ssrf_stream_urls() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09DUR0000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mp3"
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        for bad_dur in [0.0, -10.0, f64::NAN, f64::INFINITY] {
            let mut req = load_request("B09DUR0000", None, None);
            req.media.duration = Some(bad_dur);
            let media = session.resolve_media(&ctx, &req).await.unwrap();
            assert_eq!(media.duration, None);
        }

        for bad_url in [
            "http://127.0.0.1/internal.mp3",
            "https://user:pass@cdn.example/book.mp3",
        ] {
            let license = ContentLicense {
                drm_type: Some("Mpeg".into()),
                license_response: Some(bad_url.into()),
                ..Default::default()
            };
            let err = extract_stream_url(&license, false).unwrap_err();
            assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
            assert_eq!(err.detail_code.as_deref(), Some("INVALID_STREAM_URL"));
        }
    }

    #[tokio::test]
    async fn covers_status_code_drm_type_custom_data_and_license_error_branches() {
        // parse_custom_data malformed payload
        let err = parse_custom_data(Some(&json!({ "asin": 12345 }))).unwrap_err();
        assert_eq!(err.code, MediaResolveCode::InvalidRequest);
        assert_eq!(err.detail_code.as_deref(), Some("INVALID_CUSTOM_DATA"));

        // check_status_code: Degraded, empty/whitespace -> Ok; Error -> UpstreamFailure; unknown -> ContentUnavailable
        assert!(check_status_code(Some("Degraded")).is_ok());
        assert!(check_status_code(Some("")).is_ok());
        assert!(check_status_code(Some("   ")).is_ok());
        let err = check_status_code(Some("Error")).unwrap_err();
        assert_eq!(err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(err.detail_code.as_deref(), Some("LICENSE_ERROR"));
        let err = check_status_code(Some("Revoked")).unwrap_err();
        assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
        assert_eq!(err.detail_code.as_deref(), Some("LICENSE_UNAVAILABLE"));

        // build_stream: Hls, Dash, None/empty inference, PlayReady rejection
        let make_license = |drm: Option<&str>, url: &str| ContentLicense {
            drm_type: drm.map(str::to_string),
            license_response: Some(url.into()),
            ..Default::default()
        };
        let (hls, active) = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(Some("Hls"), "https://cdn.example/book.m3u8"),
            false,
        )
        .unwrap();
        assert_eq!(hls.content_type, HLS_CONTENT_TYPE);
        assert!(active.is_none());

        let (dash, active) = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(Some("Dash"), "https://cdn.example/book.mpd"),
            false,
        )
        .unwrap();
        assert_eq!(dash.content_type, DASH_CONTENT_TYPE);
        assert!(active.is_none());

        // The path of an `offline_url` may name another type than the label.
        for (drm, url, expected) in [
            ("Hls", "https://cdn.example/book.mp3", MPEG_CONTENT_TYPE),
            (
                "Widevine",
                "https://cdn.example/book.mp3",
                MPEG_CONTENT_TYPE,
            ),
            ("Mpeg", "https://cdn.example/book.m3u8", HLS_CONTENT_TYPE),
        ] {
            let (other, _) = build_stream(
                "https://api.audible.com/1.0",
                "B09TEST000",
                None,
                &make_license(Some(drm), url),
                true,
            )
            .unwrap();
            assert_eq!(other.content_type, expected, "{drm}");
        }

        let (inferred_hls, _) = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(Some("   "), "https://cdn.example/stream.m3u8"),
            false,
        )
        .unwrap();
        assert_eq!(inferred_hls.content_type, HLS_CONTENT_TYPE);

        let (inferred_dash, _) = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(None, "https://cdn.example/stream.mpd"),
            false,
        )
        .unwrap();
        assert_eq!(inferred_dash.content_type, DASH_CONTENT_TYPE);

        let err = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(Some("PlayReady"), "https://cdn.example/stream.mpd"),
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
        assert_eq!(err.detail_code.as_deref(), Some("UNSUPPORTED_DRM_TYPE"));

        // resolve_license: non-Widevine route (400), invalid/empty base64 (502), 3xx without Location (502)
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09LIC0000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd"
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let media = session
            .resolve_media(&ctx, &load_request("B09LIC0000", None, None))
            .await
            .unwrap();
        let license_url = media.streams[0].drm.as_ref().unwrap().license_url.clone();
        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let make_req = || LicenseRequest {
            session_id: "sess-1".into(),
            body: b"challenge".to_vec(),
            content_type: "application/octet-stream".into(),
            route_id: Some("r0".into()),
            headers: HeaderMap::new(),
        };

        let non_wv = session
            .resolve_license(
                &ctx,
                make_req(),
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::PlayReady,
                    upstream_url: license_url.clone(),
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert_eq!(non_wv.status, 400);

        for bad_resp in [
            ResponseTemplate::new(200).set_body_json(json!({ "license": "not!!valid!!b64" })),
            ResponseTemplate::new(200).set_body_json(json!({ "license": "   " })),
            ResponseTemplate::new(302),
        ] {
            let err_server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/content/B09LICERR0/licenserequest"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "drm_type": "Widevine",
                        "status_code": "Granted",
                        "license_response": "https://cdn.example/book.mpd"
                    }
                })))
                .mount(&err_server)
                .await;
            Mock::given(method("POST"))
                .and(path("/content/B09LICERR0/drmlicense"))
                .respond_with(bad_resp)
                .mount(&err_server)
                .await;
            let err_session = launch_session(&err_server, &ctx).await;
            let m = err_session
                .resolve_media(&ctx, &load_request("B09LICERR0", None, None))
                .await
                .unwrap();
            let url = m.streams[0].drm.as_ref().unwrap().license_url.clone();
            let resp = err_session
                .resolve_license(
                    &ctx,
                    make_req(),
                    LicenseRoute {
                        route_id: "r0".into(),
                        system: DrmSystem::Widevine,
                        upstream_url: url,
                        headers: HeaderMap::new(),
                    },
                    &forwarder,
                )
                .await;
            assert_eq!(resp.status, 502);
        }
    }
}

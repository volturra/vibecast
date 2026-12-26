//! Async HTTP client for Amazon Prime Video Cast APIs.
//!
//! Request and response shapes mirror Amazon's `ATVGCastReceiver` web
//! receiver. PRS requests post `globalParameters` next to the one URLs
//! section this receiver consumes; business errors travel inside the JSON
//! body (`globalError` or a section-level `error`); license endpoints split
//! per content kind (`drm-vod`, `drm`, `drm-linear`).

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use url::{form_urlencoded, Url};
use uuid::Uuid;
use vibecast_sdk::{read_body_bounded, StreamType};

use crate::models::{
    non_empty, AuthRegisterResponse, AuthTokenResponse, LiveLinearPlaybackResourcesResponse,
    LivePlaybackResourcesResponse, LivePlaybackUrlsSection, PlayerChromeResourcesResponse,
    PrimeServiceError, RefreshedEnvelopeResponse, SessionizationPayload,
    VodPlaybackResourcesResponse, WidevineLicenseResponse,
};

pub const API_DEVICE_TYPE_ID: &str = "A2Y2Z7THWOTN8I";

/// Device profile mirrored from the GCast receiver's fixed identity strings.
const APP_NAME: &str = "ATVWeb";
const DEVICE_MODEL: &str = "SHIELD Android TV";
const FIRMWARE_VERSION: &str = "1.56.500000";
const PLAYER_BUNDLE_VERSION: &str = "ATVGCastReceiver-1.0.7440.0";
const API_FIRMWARE_VERSION: &str = "1";
const API_VERSION: &str = "1";
/// Upper bound on the size of a response, which is held in memory.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const ORIGIN: &str = "https://cloudfront.xp-assets.aiv-cdn.net";
const REFERER: &str = "https://cloudfront.xp-assets.aiv-cdn.net/";

/// Amazon's receiver pins this tier for live and linear titles on every
/// device; the player's own limit goes in `displayResolution`, codecs, and HDCP.
const LIVE_MAX_VIDEO_RESOLUTION: &str = "2160p";

/// Amazon's default "terminator" affinity route for Chrome-class receivers;
/// the web receiver resolves this from its startup config.
pub const DEFAULT_PLAYBACK_BASE_URL: &str = "https://aby4wfamebrp.api.amazonvideo.com";

// Marketplace ids and their auth endpoints, as selected by the receiver.
pub const MARKETPLACE_DE: &str = "A1PA6795UKMFR9";
pub const MARKETPLACE_JP: &str = "A1VC38T7YXB528";
pub const MARKETPLACE_UK: &str = "A1F83G8C2ARO7P";
pub const MARKETPLACE_US: &str = "ATVPDKIKX0DER";
pub const MARKETPLACE_ROE_EU: &str = "A3K6Y4MI8GDYMT";
pub const MARKETPLACE_ROW_FE: &str = "A15PK738MTQHSO";
pub const MARKETPLACE_ROW_NA: &str = "ART4WZ8MWBX2Y";
const AUTH_US: &str = "https://api.amazon.com";
const AUTH_UK: &str = "https://api.amazon.co.uk";
const AUTH_DE: &str = "https://api.amazon.de";
const AUTH_JP: &str = "https://api.amazon.co.jp";

/// Auth endpoint for a marketplace, mirroring the receiver's
/// `Endpoint.getEndpointForMarketplace` (unknown marketplaces default to the
/// UK/ROW endpoint).
#[must_use]
pub fn auth_base_url_for(marketplace_id: &str) -> &'static str {
    match marketplace_id {
        MARKETPLACE_US | MARKETPLACE_ROW_NA => AUTH_US,
        MARKETPLACE_DE => AUTH_DE,
        MARKETPLACE_JP | MARKETPLACE_ROW_FE => AUTH_JP,
        _ => AUTH_UK,
    }
}

/// Whether the GASC flavor of the playback APIs serves a marketplace. Classic
/// marketplaces (US, UK, DE, JP) use the non-GASC flavor.
#[must_use]
pub fn gasc_enabled(marketplace_id: &str) -> bool {
    !matches!(
        marketplace_id,
        MARKETPLACE_US | MARKETPLACE_UK | MARKETPLACE_DE | MARKETPLACE_JP
    )
}

/// The Prime pipeline that serves a title. It selects the PRS API, the PRS
/// request shape, and the Widevine license endpoint, mirroring the receiver's
/// `selectPrsV2Api`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    /// On-demand: `GetVodPlaybackResources`, `/playback/drm-vod/…`.
    Vod,
    /// Live events: `GetLivePlaybackResources`, `/playback/drm/…`.
    Live,
    /// Linear channels and stations: `GetLiveLinearPlaybackResources`,
    /// `/playback/drm-linear/…`.
    Linear,
}

impl ContentKind {
    /// Classify a load the way the receiver does: a `LINEAR` envelope forces
    /// the linear pipeline; otherwise a `LiveStreaming` material type or a
    /// `LIVE` Cast stream type (all that older senders set) selects live, and
    /// everything else is VOD.
    #[must_use]
    pub fn classify(
        video_material_type: Option<&str>,
        playback_resource_type: Option<&str>,
        stream_type: StreamType,
    ) -> Self {
        if playback_resource_type == Some("LINEAR") {
            Self::Linear
        } else if video_material_type == Some("LiveStreaming") || stream_type == StreamType::Live {
            Self::Live
        } else {
            Self::Vod
        }
    }

    /// The PRS target a `PlaybackEnvelope.WrongApi.Use*` error code demands,
    /// if any.
    #[must_use]
    pub fn from_wrong_api_code(code: &str) -> Option<Self> {
        match code {
            "PlaybackEnvelope.WrongApi.UseVod" => Some(Self::Vod),
            "PlaybackEnvelope.WrongApi.UseLive" => Some(Self::Live),
            "PlaybackEnvelope.WrongApi.UseLiveLinear" => Some(Self::Linear),
            _ => None,
        }
    }
}

/// Endpoint and device-capability configuration for the Prime API client.
#[derive(Debug, Clone)]
pub struct PrimeApiConfig {
    /// Auth endpoint override; `None` derives the endpoint from the
    /// marketplace of each call (the receiver behavior).
    pub auth_base_url: Option<String>,
    /// Playback (PRS/DRM/TAGS) base URL.
    pub playback_base_url: String,
    pub display_width: u32,
    pub display_height: u32,
    pub hdcp_level: String,
    pub max_video_resolution: String,
    pub supported_codecs: Vec<String>,
    pub dynamic_range_formats: Vec<String>,
    pub supported_frame_rates: Vec<String>,
}

/// Errors raised while calling Prime APIs. Their text is logged and returned
/// to senders, so it never quotes a request URL, a raw response body, or the
/// free text of a service error.
#[derive(Debug, thiserror::Error)]
pub enum PrimeError {
    #[error("prime register returned no refresh token")]
    NoRefreshToken,
    #[error("prime token exchange returned no actor token")]
    NoActorToken,
    #[error("prime playback response had no manifest URLs")]
    NoPlaybackUrls,
    #[error("prime envelope refresh returned no envelope")]
    NoPlaybackEnvelope,
    #[error("prime envelope refresh was refused")]
    EnvelopeUnavailable,
    #[error("prime license response missing license")]
    NoWidevineLicense,
    #[error("{0}")]
    Http(reqwest::Error),
    /// A response body was too large or could not be read. The reason has no
    /// URL.
    #[error("Prime response body could not be read: {0}")]
    BodyRead(String),
    /// The body did not have the expected shape. The `serde_json` error is
    /// dropped because it quotes the offending value, which can be a token.
    #[error("prime response could not be decoded")]
    Decode,
    #[error("HTTP {0}")]
    HttpStatus(u16),
    /// A service-level error carried inside a response body (`globalError`,
    /// a section `error`, or a 4xx/5xx error envelope): the code callers match on,
    /// e.g. `PlaybackEnvelope.WrongApi.UseLiveLinear` or
    /// `PlaybackEnvelope.Expired`.
    #[error("service error {code}")]
    Service {
        /// The HTTP status, when the error came in a 4xx/5xx response.
        status: Option<u16>,
        code: String,
    },
}

impl PrimeError {
    /// The pipeline a wrong-pipeline error says serves the title.
    #[must_use]
    pub fn demanded_kind(&self) -> Option<ContentKind> {
        match self {
            Self::Service { code, .. } => ContentKind::from_wrong_api_code(code),
            _ => None,
        }
    }

    /// Whether the service rejected the playback envelope itself.
    #[must_use]
    pub fn rejects_envelope(&self) -> bool {
        matches!(self, Self::Service { code, .. }
            if code == "PlaybackEnvelope.Expired" || code == "PlaybackEnvelope.Invalid")
    }

    /// Whether the service rejected the actor access token.
    #[must_use]
    pub fn rejects_token(&self) -> bool {
        matches!(
            self,
            Self::HttpStatus(401)
                | Self::Service {
                    status: Some(401),
                    ..
                }
        )
    }
}

impl From<reqwest::Error> for PrimeError {
    fn from(error: reqwest::Error) -> Self {
        // The URL carries device and title ids.
        Self::Http(error.without_url())
    }
}

/// The error for a service error object, with code `unknown` if it has none.
fn service_error(error: &PrimeServiceError) -> PrimeError {
    PrimeError::Service {
        status: None,
        code: error.code.clone().unwrap_or_else(|| "unknown".to_owned()),
    }
}

/// Tokens returned by an actor token exchange or refresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimeAuthTokens {
    pub actor_access_token: String,
    pub actor_refresh_token: Option<String>,
    /// Epoch milliseconds when the actor access token expires, if reported.
    pub actor_access_token_expires_at: Option<i64>,
}

/// Refreshed playback envelope fields for one title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimeEnvelopeData {
    pub playback_envelope: String,
    pub correlation_id: Option<String>,
    /// Epoch milliseconds when the envelope expires, if reported.
    pub expires_at: Option<i64>,
}

/// Human-readable metadata for one Prime title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimeCatalogMetadata {
    pub title: Option<String>,
    pub subtitle: Option<String>,
}

/// Normalized playback-resource response, shared by all content kinds.
#[derive(Debug, Clone, Default)]
pub struct PrimePlaybackResources {
    pub session_handoff_token: Option<String>,
    pub default_url_set_id: Option<String>,
    pub url_sets: Vec<crate::models::PlaybackUrlSetPayload>,
}

/// Inputs for one PRS playback-resources request.
pub struct PlaybackResourcesParams<'a> {
    /// The pipeline that serves the title.
    pub kind: ContentKind,
    pub token: &'a str,
    pub device_id: &'a str,
    pub marketplace_id: &'a str,
    pub title_id: &'a str,
    pub playback_envelope: &'a str,
    pub locale: &'a str,
    /// Watch session id, sent with live/linear requests.
    pub user_watch_session_id: &'a str,
}

/// Inputs for one Prime Widevine license request.
pub struct WidevineLicenseParams<'a> {
    pub token: &'a str,
    pub device_id: &'a str,
    pub marketplace_id: &'a str,
    pub title_id: &'a str,
    pub playback_envelope: &'a str,
    pub session_handoff_token: Option<&'a str>,
    pub challenge: &'a [u8],
    pub locale: &'a str,
    pub kind: ContentKind,
}

/// Minimal Prime Video API client.
#[derive(Clone)]
pub struct PrimeVideoApi {
    client: reqwest::Client,
    config: PrimeApiConfig,
}

impl PrimeVideoApi {
    /// Build a Prime API client.
    #[must_use]
    pub fn new(client: reqwest::Client, config: PrimeApiConfig) -> Self {
        Self { client, config }
    }

    /// Build the Widevine license endpoint URL for one title.
    #[must_use]
    pub fn widevine_license_url(
        &self,
        kind: ContentKind,
        device_id: &str,
        marketplace_id: &str,
        title_id: &str,
        locale: &str,
    ) -> String {
        let path = match kind {
            ContentKind::Vod => "/playback/drm-vod/GetWidevineLicense",
            ContentKind::Live => "/playback/drm/GetWidevineLicense",
            ContentKind::Linear => "/playback/drm-linear/GetWidevineLicense",
        };
        build_url(
            &self.config.playback_base_url,
            path,
            &self
                .base_query(device_id, marketplace_id, locale)
                .into_iter()
                .chain([("titleId", title_id.to_string())])
                .collect::<Vec<_>>(),
        )
    }

    /// Register the device with a sender-provided link code at the auth
    /// endpoint of `marketplace_id`, and return the account refresh token.
    pub async fn register_device(
        &self,
        link_code: &str,
        device_id: &str,
        marketplace_id: &str,
    ) -> Result<String, PrimeError> {
        let url = format!("{}/auth/register", self.auth_base(marketplace_id));
        let payload = json!({
            "registration_data": {
                "device_serial": device_id,
                "os_version": "Android",
                "app_name": APP_NAME,
                "app_version": "1.0",
                "device_model": "Generic GCast",
                "device_name": format!("GCast:{API_DEVICE_TYPE_ID}.{device_id}"),
                "device_type": API_DEVICE_TYPE_ID,
                "domain": "Device",
                "software_version": "1.0",
            },
            "auth_data": {"code": link_code},
            "requested_token_type": ["bearer"],
            "scopes": ["aiv:full"],
        });
        let register: AuthRegisterResponse = self
            .post_json(&url, &payload, None, "application/json")
            .await?;
        register
            .response
            .and_then(|r| r.success)
            .and_then(|s| s.tokens)
            .and_then(|t| t.bearer)
            .map(|b| b.refresh_token)
            .filter(|token| !token.is_empty())
            .ok_or(PrimeError::NoRefreshToken)
    }

    /// Exchange an account refresh token for an actor access token.
    pub async fn exchange_actor_token(
        &self,
        actor_id: &str,
        account_refresh_token: &str,
        marketplace_id: &str,
    ) -> Result<PrimeAuthTokens, PrimeError> {
        let url = format!("{}/auth/token", self.auth_base(marketplace_id));
        let payload = json!({
            "actor_id": actor_id,
            "app_name": APP_NAME,
            "requested_token_type": "actor_access_token",
            "source_token_type": "refresh_token",
            "source_device_tokens": [{
                "account_refresh_token": {"token": account_refresh_token},
                "device_type": API_DEVICE_TYPE_ID,
            }],
        });
        self.actor_tokens(&url, &payload).await
    }

    /// Refresh an actor access token with its refresh token, as the receiver
    /// does hourly.
    pub async fn refresh_actor_token(
        &self,
        account_refresh_token: &str,
        actor_refresh_token: &str,
        marketplace_id: &str,
    ) -> Result<PrimeAuthTokens, PrimeError> {
        let url = format!("{}/auth/token", self.auth_base(marketplace_id));
        let payload = json!({
            "app_name": APP_NAME,
            "requested_token_type": "actor_access_token",
            "source_token_type": "refresh_token",
            "source_token": actor_refresh_token,
            "source_device_tokens": [{
                "account_refresh_token": {"token": account_refresh_token},
                "device_type": API_DEVICE_TYPE_ID,
                "actor_refresh_token": {"token": actor_refresh_token},
            }],
        });
        self.actor_tokens(&url, &payload).await
    }

    /// Refresh a playback envelope using the sender's correlation id.
    pub async fn refresh_playback_envelope(
        &self,
        token: &str,
        device_id: &str,
        marketplace_id: &str,
        title_id: &str,
        correlation_id: &str,
    ) -> Result<PrimeEnvelopeData, PrimeError> {
        let url = build_url(
            &self.config.playback_base_url,
            "/playback/tags/getRefreshedPlaybackEnvelope",
            &self
                .base_query(device_id, marketplace_id, "")
                .into_iter()
                .chain([("version", API_VERSION.to_string())])
                .collect::<Vec<_>>(),
        );
        let payload = json!({
            "deviceId": device_id,
            "deviceTypeId": API_DEVICE_TYPE_ID,
            "identifiers": {title_id: correlation_id},
            "geoToken": Value::Null,
            "identityContext": Value::Null,
        });
        let refreshed: RefreshedEnvelopeResponse = self
            .post_json(&url, &payload, Some(token), "text/plain")
            .await?;
        let item = refreshed
            .response
            .get(title_id)
            .ok_or(PrimeError::NoPlaybackEnvelope)?;
        if item.refresh_playback_envelope_unavailable_reason.is_some() {
            return Err(PrimeError::EnvelopeUnavailable);
        }
        let experience = item
            .playback_experience
            .as_ref()
            .ok_or(PrimeError::NoPlaybackEnvelope)?;
        let playback_envelope = experience
            .playback_envelope
            .clone()
            .filter(|envelope| !envelope.is_empty())
            .ok_or(PrimeError::NoPlaybackEnvelope)?;
        Ok(PrimeEnvelopeData {
            playback_envelope,
            correlation_id: experience.correlation_id.clone(),
            expires_at: experience.expiry_time.map(expires_at_ms),
        })
    }

    /// Resolve a title to DASH URL sets and sessionization data through the
    /// PRS pipeline that serves its content kind.
    pub async fn get_playback_resources(
        &self,
        params: PlaybackResourcesParams<'_>,
    ) -> Result<PrimePlaybackResources, PrimeError> {
        let PlaybackResourcesParams {
            kind,
            token,
            device_id,
            marketplace_id,
            title_id,
            playback_envelope,
            locale,
            user_watch_session_id,
        } = params;
        let (path, payload) = match kind {
            ContentKind::Vod => (
                "/playback/prs/GetVodPlaybackResources",
                self.vod_request(title_id, playback_envelope),
            ),
            ContentKind::Live => (
                "/playback/prs/GetLivePlaybackResources",
                self.live_request(kind, title_id, playback_envelope, user_watch_session_id),
            ),
            ContentKind::Linear => (
                "/playback/prs/GetLiveLinearPlaybackResources",
                self.live_request(kind, title_id, playback_envelope, user_watch_session_id),
            ),
        };
        let url = build_url(
            &self.config.playback_base_url,
            path,
            &self
                .base_query(device_id, marketplace_id, locale)
                .into_iter()
                .chain([("titleId", title_id.to_string())])
                .collect::<Vec<_>>(),
        );

        match kind {
            ContentKind::Vod => {
                let response: VodPlaybackResourcesResponse = self
                    .post_json(&url, &payload, Some(token), "text/plain")
                    .await?;
                vod_resources(response)
            }
            ContentKind::Live => {
                let response: LivePlaybackResourcesResponse = self
                    .post_json(&url, &payload, Some(token), "text/plain")
                    .await?;
                live_resources(
                    response.global_error.as_ref(),
                    response.live_playback_urls.as_ref(),
                    response.sessionization.as_ref(),
                )
            }
            ContentKind::Linear => {
                let response: LiveLinearPlaybackResourcesResponse = self
                    .post_json(&url, &payload, Some(token), "text/plain")
                    .await?;
                live_resources(
                    response.global_error.as_ref(),
                    response.live_linear_playback_urls.as_ref(),
                    response.sessionization.as_ref(),
                )
            }
        }
    }

    /// Fetch display metadata for a Prime title.
    pub async fn get_catalog_metadata(
        &self,
        token: &str,
        device_id: &str,
        marketplace_id: &str,
        title_id: &str,
        locale: &str,
    ) -> Result<Option<PrimeCatalogMetadata>, PrimeError> {
        let url = build_url(
            &self.config.playback_base_url,
            "/cdp/lumina/playerChromeResources/v1",
            &self
                .base_query(device_id, marketplace_id, locale)
                .into_iter()
                .chain([
                    ("desiredResources", "catalogMetadataV2".to_string()),
                    ("entityId", title_id.to_string()),
                    ("widgetScheme", "pvplayer-web-v2".to_string()),
                ])
                .collect::<Vec<_>>(),
        );
        let parsed: PlayerChromeResourcesResponse = self.get_json(&url, token).await?;
        let Some(catalog) = parsed
            .resources
            .and_then(|r| r.catalog_metadata_v2)
            .and_then(|section| section.catalog)
        else {
            return Ok(None);
        };

        let title = non_empty(catalog.event_title).or_else(|| non_empty(catalog.title));
        let subtitle = non_empty(catalog.series_title);
        if title.is_none() && subtitle.is_none() {
            return Ok(None);
        }
        Ok(Some(PrimeCatalogMetadata { title, subtitle }))
    }

    /// Resolve one Widevine license challenge through Prime's DRM endpoint
    /// for the title's content kind.
    pub async fn get_widevine_license(
        &self,
        params: WidevineLicenseParams<'_>,
    ) -> Result<Vec<u8>, PrimeError> {
        let url = self.widevine_license_url(
            params.kind,
            params.device_id,
            params.marketplace_id,
            params.title_id,
            params.locale,
        );
        let mut payload = json!({
            "includeHdcpTestKey": true,
            "playbackEnvelope": params.playback_envelope,
            "licenseChallenge": BASE64.encode(params.challenge),
        });
        if let (Some(token), Some(object)) = (params.session_handoff_token, payload.as_object_mut())
        {
            object.insert(
                "sessionHandoffToken".to_string(),
                Value::String(token.to_string()),
            );
        }

        let parsed: WidevineLicenseResponse = self
            .post_json(&url, &payload, Some(params.token), "text/plain")
            .await?;
        if let Some(error) = parsed.global_error.as_ref().map(service_error) {
            return Err(error);
        }
        let license = parsed
            .widevine_license
            .map(|payload| payload.license)
            .filter(|license| !license.is_empty())
            .ok_or(PrimeError::NoWidevineLicense)?;
        decode_b64(&license).map_err(|_| PrimeError::NoWidevineLicense)
    }

    /// Append Prime's receiver identity query to a manifest URL, as the web
    /// receiver does for every manifest request.
    #[must_use]
    pub fn manifest_query(&self, url: &str) -> String {
        let Ok(mut parsed) = Url::parse(url) else {
            return url.to_string();
        };
        let existing: HashSet<String> = parsed
            .query_pairs()
            .map(|(key, _)| key.into_owned())
            .collect();
        {
            let mut pairs = parsed.query_pairs_mut();
            for (key, value) in device_query_params() {
                if !existing.contains(key) {
                    pairs.append_pair(key, value);
                }
            }
        }
        parsed.to_string()
    }

    /// The receiver identity query for segment requests, appended by the
    /// manifest proxy to every media URL a manifest references.
    #[must_use]
    pub fn segment_query(&self) -> String {
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(device_query_params())
            .finish()
    }

    fn auth_base(&self, marketplace_id: &str) -> String {
        self.config
            .auth_base_url
            .clone()
            .unwrap_or_else(|| auth_base_url_for(marketplace_id).to_owned())
    }

    /// Base query parameters shared by every playback-side call.
    fn base_query(
        &self,
        device_id: &str,
        marketplace_id: &str,
        locale: &str,
    ) -> Vec<(&'static str, String)> {
        let mut query = vec![
            ("deviceID", device_id.to_string()),
            ("deviceTypeID", API_DEVICE_TYPE_ID.to_string()),
            ("gascEnabled", gasc_enabled(marketplace_id).to_string()),
            ("marketplaceID", marketplace_id.to_string()),
            ("firmware", API_FIRMWARE_VERSION.to_string()),
            ("nerid", new_nerid()),
        ];
        if !locale.is_empty() {
            query.push(("uxLocale", locale.to_string()));
        }
        query
    }

    async fn actor_tokens(
        &self,
        url: &str,
        payload: &Value,
    ) -> Result<PrimeAuthTokens, PrimeError> {
        let tokens: AuthTokenResponse = self
            .post_json(url, payload, None, "application/json")
            .await?;
        let device_token = tokens
            .device_tokens
            .into_iter()
            .next()
            .ok_or(PrimeError::NoActorToken)?;
        let access = device_token
            .actor_access_token
            .ok_or(PrimeError::NoActorToken)?;
        let actor_access_token = non_empty(Some(access.token)).ok_or(PrimeError::NoActorToken)?;
        let actor_refresh_token = device_token
            .actor_refresh_token
            .and_then(|t| non_empty(Some(t.token)));

        Ok(PrimeAuthTokens {
            actor_access_token,
            actor_refresh_token,
            actor_access_token_expires_at: access.expires_in.map(|secs| expires_at_ms(secs as f64)),
        })
    }

    fn vod_request(&self, title_id: &str, playback_envelope: &str) -> Value {
        json!({
            "globalParameters": self.global_parameters(playback_envelope, None),
            "playbackDataRequest": {},
            "vodPlaybackUrlsRequest": {
                "device": {
                    "hdcpLevel": self.config.hdcp_level,
                    "maxVideoResolution": self.config.max_video_resolution,
                    "supportedStreamingTechnologies": ["DASH"],
                    "streamingTechnologies": {"DASH": self.dash_capabilities(true)},
                    "displayWidth": self.config.display_width,
                    "displayHeight": self.config.display_height,
                },
                "ads": minimal_ads(),
                "playbackCustomizations": {},
                "playbackSettingsRequest": self.playback_settings(title_id),
            },
        })
    }

    /// The request of both live pipelines.
    fn live_request(
        &self,
        kind: ContentKind,
        title_id: &str,
        playback_envelope: &str,
        user_watch_session_id: &str,
    ) -> Value {
        let mut device = json!({
            "firmwareVersion": FIRMWARE_VERSION,
            "hdcpLevel": self.config.hdcp_level,
            "playableLiveManifestTypes": playable_live_manifest_types(),
            "maxVideoResolution": LIVE_MAX_VIDEO_RESOLUTION,
            "operatingSystem": "Android",
            "supportedStreamingTechnologies": ["DASH"],
            "streamingTechnologies": {"DASH": self.dash_capabilities(false)},
        });
        let section = if kind == ContentKind::Linear {
            "liveLinearPlaybackUrlsRequest"
        } else {
            device["liveManifestTypes"] = json!(["Live"]);
            "livePlaybackUrlsRequest"
        };
        json!({
            "globalParameters": self.global_parameters(playback_envelope, Some(user_watch_session_id)),
            "playbackDataRequest": {},
            section: {
                "device": device,
                "ads": minimal_ads(),
                "playbackCustomizations": {},
                "playbackSettingsRequest": self.playback_settings(title_id),
            },
        })
    }

    fn global_parameters(
        &self,
        playback_envelope: &str,
        user_watch_session_id: Option<&str>,
    ) -> Value {
        let mut value = json!({
            "deviceCapabilityFamily": "WebPlayer",
            "playbackEnvelope": playback_envelope,
            "capabilityDiscriminators": {
                "operatingSystem": {"name": "Android", "version": "11.0"},
                "deviceModel": {"name": DEVICE_MODEL, "version": "UNKNOWN"},
                "middleware": {"name": "Chrome", "version": "92.0.4515.0"},
                "nativeApplication": {"name": "CAF Receiver SDK", "version": "3.0.0137"},
                "firmware": {"name": "UNKNOWN", "version": FIRMWARE_VERSION},
                "hfrControlMode": "Legacy",
                "displayResolution": {
                    "height": self.config.display_height,
                    "width": self.config.display_width,
                },
            },
        });
        if let (Some(id), Some(object)) = (user_watch_session_id, value.as_object_mut()) {
            object.insert(
                "sessionTrackingMode".to_string(),
                Value::String("WITH_SESSION_HANDOFF".to_string()),
            );
            object.insert(
                "userWatchSessionId".to_string(),
                Value::String(id.to_string()),
            );
        }
        value
    }

    /// DASH capabilities for the streaming-technology block of a device
    /// descriptor. VOD additionally allows subtitles as separate streams in
    /// the manifest and declares that trickplay is not in it.
    fn dash_capabilities(&self, vod: bool) -> Value {
        let mut value = json!({
            "bitrateAdaptations": ["CBR", "CVBR"],
            "codecs": self.config.supported_codecs,
            "drmKeyScheme": "DualKey",
            "drmType": "Widevine",
            "dynamicRangeFormats": self.config.dynamic_range_formats,
            "edgeDeliveryAuthorizationSchemes": ["PVExchangeV1", "Transparent"],
            "fragmentRepresentations": ["ByteOffsetRange", "SeparateFile"],
            "frameRates": self.config.supported_frame_rates,
        });
        if vod {
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "stitchType".to_string(),
                    Value::String("MultiPeriod".to_string()),
                );
                object.insert(
                    "segmentInfoType".to_string(),
                    Value::String("Base".to_string()),
                );
                object.insert(
                    "timedTextRepresentations".to_string(),
                    json!(["NotInManifestNorStream", "SeparateStreamInManifest"]),
                );
                object.insert(
                    "trickplayRepresentations".to_string(),
                    json!(["NotInManifestNorStream"]),
                );
                object.insert(
                    "variableAspectRatio".to_string(),
                    Value::String("unsupported".to_string()),
                );
            }
        }
        value
    }

    fn playback_settings(&self, title_id: &str) -> Value {
        json!({
            "deviceModel": DEVICE_MODEL,
            "operatingSystemName": "Android",
            "firmware": FIRMWARE_VERSION,
            "playerType": "xp",
            "responseFormatVersion": "1.0.0",
            "titleId": title_id,
        })
    }

    async fn get_json<T>(&self, url: &str, token: &str) -> Result<T, PrimeError>
    where
        T: DeserializeOwned,
    {
        let response = self
            .headers(self.client.get(url), Some(token), None)
            .send()
            .await?;
        parse_json(response).await
    }

    async fn post_json<T>(
        &self,
        url: &str,
        payload: &Value,
        token: Option<&str>,
        content_type: &str,
    ) -> Result<T, PrimeError>
    where
        T: DeserializeOwned,
    {
        let builder = self.headers(self.client.post(url), token, Some(content_type));
        let response = builder.body(payload.to_string()).send().await?;
        parse_json(response).await
    }

    fn headers(
        &self,
        builder: reqwest::RequestBuilder,
        token: Option<&str>,
        content_type: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let mut builder = builder
            .header("Accept", "*/*")
            .header("Accept-Language", "en-US")
            .header("Origin", ORIGIN)
            .header("Referer", REFERER);
        if let Some(content_type) = content_type {
            builder = builder.header("Content-Type", content_type);
        }
        if let Some(token) = token.filter(|token| !token.is_empty()) {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        builder
    }
}

/// The ad-context object real receivers send when the sender provides no ad
/// parameters: constant fields, no ad machinery.
fn minimal_ads() -> Value {
    json!({"mainContentResumeOffsetHintMillis": 0, "playerContractVersion": 1})
}

/// Which live manifest types this receiver can play. vibecast reports no DAI
/// and no embedded-trickplay support, so the service serves plain live
/// manifests without ad stitching.
fn playable_live_manifest_types() -> Value {
    json!({
        "Live": {
            "daiSettings": {
                "supportsDai": "notSupported",
                "supportedDaiFeatures": {"supportsEmbeddedTrickplay": "notSupported"},
            },
            "embeddedTrickplaySettings": {"supportsEmbeddedTrickplay": "notSupported"},
        }
    })
}

/// The receiver identity query parameters Prime's CDN expects on manifest
/// and segment requests.
fn device_query_params() -> [(&'static str, &'static str); 3] {
    [
        ("amznDtid", API_DEVICE_TYPE_ID),
        ("amznPN", "xp"),
        ("amznPV", PLAYER_BUNDLE_VERSION),
    ]
}

/// An error of the whole response comes before one of its URLs section.
fn check_errors(
    global: Option<&PrimeServiceError>,
    section: Option<&PrimeServiceError>,
) -> Result<(), PrimeError> {
    match global.or(section) {
        Some(error) => Err(service_error(error)),
        None => Ok(()),
    }
}

fn vod_resources(
    response: VodPlaybackResourcesResponse,
) -> Result<PrimePlaybackResources, PrimeError> {
    let section = response.vod_playback_urls.unwrap_or_default();
    check_errors(response.global_error.as_ref(), section.error.as_ref())?;
    let playback_urls = section
        .result
        .and_then(|result| result.playback_urls)
        .ok_or(PrimeError::NoPlaybackUrls)?;
    Ok(PrimePlaybackResources {
        session_handoff_token: response
            .sessionization
            .and_then(|session| session.session_handoff_token),
        default_url_set_id: playback_urls.default_url_set_id,
        url_sets: playback_urls.url_sets,
    })
}

/// Shared shape of the live and live-linear URLs sections.
fn live_resources(
    global_error: Option<&PrimeServiceError>,
    section: Option<&LivePlaybackUrlsSection>,
    sessionization: Option<&SessionizationPayload>,
) -> Result<PrimePlaybackResources, PrimeError> {
    check_errors(
        global_error,
        section.and_then(|section| section.error.as_ref()),
    )?;
    let result = section
        .and_then(|section| section.result.as_ref())
        .ok_or(PrimeError::NoPlaybackUrls)?;
    let url_sets: Vec<crate::models::PlaybackUrlSetPayload> = result
        .url_sets
        .iter()
        .filter_map(|url_set| {
            let url = url_set.urls.as_ref()?.manifest.as_ref()?.url.clone()?;
            Some(crate::models::PlaybackUrlSetPayload {
                url_set_id: url_set.url_set_id.clone(),
                url: Some(url),
            })
        })
        .collect();
    if url_sets.is_empty() {
        return Err(PrimeError::NoPlaybackUrls);
    }
    Ok(PrimePlaybackResources {
        session_handoff_token: sessionization
            .and_then(|session| session.session_handoff_token.clone()),
        default_url_set_id: result.default_url_set_id.clone(),
        url_sets,
    })
}

async fn parse_json<T>(response: reqwest::Response) -> Result<T, PrimeError>
where
    T: DeserializeOwned,
{
    let status = response.status();
    let body = read_body_bounded(response, MAX_RESPONSE_BYTES)
        .await
        .map_err(PrimeError::BodyRead)?;
    if status.as_u16() >= 400 {
        let status = status.as_u16();
        return Err(
            service_error_from_body(status, &body).unwrap_or(PrimeError::HttpStatus(status))
        );
    }
    serde_json::from_slice(&body).map_err(|_| PrimeError::Decode)
}

/// Extract a service error from the body of a 4xx or 5xx response, trying the
/// shapes Prime's APIs use: `{"error": {…}}`, `{"globalError": {…}}`, and the
/// CDP envelope `{"message": {"statusCode": "ERROR", "body": {…}}}`.
fn service_error_from_body(status: u16, body: &[u8]) -> Option<PrimeError> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let error_at = |value: &Value| -> Option<PrimeError> {
        let code = value.get("code")?.as_str()?;
        Some(PrimeError::Service {
            status: Some(status),
            code: code.to_owned(),
        })
    };
    value
        .get("error")
        .and_then(error_at)
        .or_else(|| error_at(value.get("globalError")?))
        .or_else(|| error_at(value.get("message")?.get("body")?))
}

fn build_url(base: &str, path: &str, query: &[(&str, String)]) -> String {
    let encoded = query
        .iter()
        .fold(
            form_urlencoded::Serializer::new(String::new()),
            |mut serializer, (key, value)| {
                serializer.append_pair(key, value);
                serializer
            },
        )
        .finish();
    format!("{base}{path}?{encoded}")
}

fn new_nerid() -> String {
    let uuid = Uuid::new_v4().simple().to_string();
    format!("vibecast{}", &uuid[..16])
}

/// The epoch milliseconds `secs` seconds from now, saturating.
fn expires_at_ms(secs: f64) -> i64 {
    now_ms().saturating_add((secs * 1000.0) as i64)
}

/// Current wall-clock time in epoch milliseconds.
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn decode_b64(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let mut padded = value.to_string();
    let missing = (4 - padded.len() % 4) % 4;
    padded.extend(std::iter::repeat_n('=', missing));
    BASE64.decode(padded)
}

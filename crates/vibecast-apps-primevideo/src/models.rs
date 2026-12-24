//! Serde models for Prime Video custom namespace and API payloads.

use serde::{Deserialize, Serialize};

// -- Cast custom namespace: outbound (receiver -> sender) --------------------

/// Outbound Prime Video custom-namespace messages, tagged by `type`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum PrimeResponse {
    /// Reply to an `AmIRegistered` query.
    #[serde(rename = "AmIRegisteredResponse")]
    AmIRegistered {
        /// Omitted when the device is registered; also set for a query without
        /// a device id.
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<XpErrorPayload>,
    },
    /// Acknowledges an `ApplySettings` message.
    #[serde(rename = "ApplySettingsResponse")]
    ApplySettings {
        /// Error, omitted when the settings were applied.
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<XpErrorPayload>,
    },
    /// Acknowledges a `Preload` message.
    #[serde(rename = "PreloadResponse")]
    Preload {
        /// Error, omitted when the preload was accepted.
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<XpErrorPayload>,
    },
    /// Acknowledges a `Register` message.
    #[serde(rename = "RegisterResponse")]
    Register {
        /// Error, omitted when registration succeeded or the sender brought no
        /// link code or actor id, so that no new account was registered.
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<XpErrorPayload>,
    },
}

/// Prime's uniform wire error object (the receiver SDK's `XpError` shape).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XpErrorPayload {
    /// Machine-readable error code.
    pub code: String,
    /// Error name, e.g. `InvalidRequest`.
    pub internal_name: String,
    /// Human-readable description.
    pub message: String,
    /// Whether the error is fatal to the session.
    pub is_fatal: bool,
}

impl XpErrorPayload {
    /// Build a non-fatal error payload.
    #[must_use]
    pub fn new(code: &str, internal_name: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            internal_name: internal_name.to_owned(),
            message: message.into(),
            is_fatal: false,
        }
    }
}

// -- Cast custom namespace: inbound (sender -> receiver) ---------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum PrimeMessage {
    #[serde(rename = "Register")]
    Register(RegisterMessage),
    #[serde(rename = "AmIRegistered")]
    AmIRegistered(AmIRegisteredMessage),
    #[serde(rename = "ApplySettings")]
    ApplySettings(ApplySettingsMessage),
    #[serde(rename = "Preload")]
    Preload(PreloadMessage),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterMessage {
    #[serde(default)]
    pub marketplace_id: Option<String>,
    #[serde(default)]
    pub actor_id: Option<String>,
    #[serde(default)]
    pub pre_authorized_link_code: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmIRegisteredMessage {
    #[serde(default)]
    pub device_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplySettingsMessage {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub settings: Option<serde_json::Value>,
}

/// The trimmed value, unless it is blank.
pub(crate) fn non_empty(value: Option<String>) -> Option<String> {
    let trimmed = value?.trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// A sender-provided playback envelope: the opaque envelope string plus the
/// correlation id Prime's TAGS service needs to refresh it and the content
/// classification the sender derived when minting it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloadEnvelope {
    #[serde(default)]
    pub envelope: String,
    #[serde(default)]
    pub correlation_id: Option<String>,
    /// `VOD`, `LIVE`, or `LINEAR`. Only `LINEAR` selects a pipeline (the
    /// live-linear API); see `ContentKind::classify`.
    #[serde(default)]
    pub playback_resource_type: Option<String>,
}

impl PreloadEnvelope {
    /// The envelope with blank optional fields removed, or `None` when the
    /// envelope itself is blank.
    pub fn normalized(self) -> Option<Self> {
        Some(Self {
            envelope: non_empty(Some(self.envelope))?,
            correlation_id: non_empty(self.correlation_id),
            playback_resource_type: non_empty(self.playback_resource_type),
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloadMessage {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub content_id: Option<String>,
    #[serde(default)]
    pub playback_envelope: Option<PreloadEnvelope>,
}

// -- API responses -----------------------------------------------------------

/// A Prime service error object in a 200 response: the `globalError` of a
/// playback or license response, or one section's `error`. `code` carries the wire code
/// callers match on (e.g. `PlaybackEnvelope.WrongApi.UseLiveLinear`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PrimeServiceError {
    #[serde(default)]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthRegisterBearerToken {
    #[serde(default)]
    pub refresh_token: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthRegisterTokens {
    #[serde(default)]
    pub bearer: Option<AuthRegisterBearerToken>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthRegisterSuccess {
    #[serde(default)]
    pub tokens: Option<AuthRegisterTokens>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthRegisterResponseContainer {
    #[serde(default)]
    pub success: Option<AuthRegisterSuccess>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthRegisterResponse {
    #[serde(default)]
    pub response: Option<AuthRegisterResponseContainer>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TokenValue {
    #[serde(default)]
    pub token: String,
    /// Seconds until the token expires.
    #[serde(default)]
    pub expires_in: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthTokenDeviceToken {
    #[serde(default)]
    pub actor_access_token: Option<TokenValue>,
    #[serde(default)]
    pub actor_refresh_token: Option<TokenValue>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthTokenResponse {
    #[serde(default)]
    pub device_tokens: Vec<AuthTokenDeviceToken>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshedPlaybackExperience {
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub playback_envelope: Option<String>,
    /// Seconds until the refreshed envelope expires.
    #[serde(default)]
    pub expiry_time: Option<f64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshedEnvelopeItem {
    /// TAGS refusal reason when the envelope cannot be refreshed.
    #[serde(default)]
    pub refresh_playback_envelope_unavailable_reason: Option<String>,
    #[serde(default)]
    pub playback_experience: Option<RefreshedPlaybackExperience>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RefreshedEnvelopeResponse {
    #[serde(default)]
    pub response: std::collections::HashMap<String, RefreshedEnvelopeItem>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybackUrlSetPayload {
    pub url_set_id: String,
    /// A set without one is skipped.
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybackUrlsPayload {
    #[serde(default)]
    pub default_url_set_id: Option<String>,
    pub url_sets: Vec<PlaybackUrlSetPayload>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VodPlaybackUrlsResult {
    #[serde(default)]
    pub playback_urls: Option<PlaybackUrlsPayload>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VodPlaybackUrlsSection {
    #[serde(default)]
    pub error: Option<PrimeServiceError>,
    #[serde(default)]
    pub result: Option<VodPlaybackUrlsResult>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionizationPayload {
    #[serde(default)]
    pub session_handoff_token: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VodPlaybackResourcesResponse {
    #[serde(default)]
    pub global_error: Option<PrimeServiceError>,
    #[serde(default)]
    pub sessionization: Option<SessionizationPayload>,
    #[serde(default)]
    pub vod_playback_urls: Option<VodPlaybackUrlsSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LiveManifestPayload {
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LiveUrlsPayload {
    #[serde(default)]
    pub manifest: Option<LiveManifestPayload>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LivePlaybackUrlSetPayload {
    pub url_set_id: String,
    #[serde(default)]
    pub urls: Option<LiveUrlsPayload>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LivePlaybackUrlsResult {
    #[serde(default)]
    pub default_url_set_id: Option<String>,
    pub url_sets: Vec<LivePlaybackUrlSetPayload>,
}

/// One URLs section of a live or live-linear PRS response.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LivePlaybackUrlsSection {
    #[serde(default)]
    pub error: Option<PrimeServiceError>,
    #[serde(default)]
    pub result: Option<LivePlaybackUrlsResult>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LivePlaybackResourcesResponse {
    #[serde(default)]
    pub global_error: Option<PrimeServiceError>,
    #[serde(default)]
    pub sessionization: Option<SessionizationPayload>,
    #[serde(default)]
    pub live_playback_urls: Option<LivePlaybackUrlsSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveLinearPlaybackResourcesResponse {
    #[serde(default)]
    pub global_error: Option<PrimeServiceError>,
    #[serde(default)]
    pub sessionization: Option<SessionizationPayload>,
    #[serde(default)]
    pub live_linear_playback_urls: Option<LivePlaybackUrlsSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogMetadataPayload {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub event_title: Option<String>,
    #[serde(default)]
    pub series_title: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CatalogMetadataSection {
    #[serde(default)]
    pub catalog: Option<CatalogMetadataPayload>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayerChromeResourcesPayload {
    #[serde(default)]
    pub catalog_metadata_v2: Option<CatalogMetadataSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PlayerChromeResourcesResponse {
    #[serde(default)]
    pub resources: Option<PlayerChromeResourcesPayload>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WidevineLicensePayload {
    #[serde(default)]
    pub license: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WidevineLicenseResponse {
    #[serde(default)]
    pub global_error: Option<PrimeServiceError>,
    #[serde(default)]
    pub widevine_license: Option<WidevineLicensePayload>,
}

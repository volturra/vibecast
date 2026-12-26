//! Async HTTP client for the Viaplay API.
//!
//! Handles authentication flows (persistent login, token login, device-code
//! authorization) and stream resolution.  Login state lives in the cookie jar
//! of the supplied `reqwest::Client`.

use std::collections::HashMap;
use std::time::Duration;

use reqwest::Url;
use serde::de::DeserializeOwned;
use vibecast_sdk::{
    read_body_bounded, validate_outbound_url, StreamType, DASH_CONTENT_TYPE,
    HLS_LEGACY_CONTENT_TYPE as HLS_CONTENT_TYPE,
};

use crate::models::{
    LicenseLink, ViaplayAuthorizedPollResponse, ViaplayDeviceAuthResponse, ViaplaySessionResponse,
    ViaplayStreamResponse,
};

const ORIGIN: &str = "https://viaplay-chromecast.viaplay.com";
const REFERER: &str = "https://viaplay-chromecast.viaplay.com/";
/// Sent with every request, mimicking a real Chromecast.
const HEADERS: &[(&str, &str)] = &[
    ("Accept", "*/*"),
    ("Accept-Language", "en-US"),
    ("Origin", ORIGIN),
    ("Referer", REFERER),
];
const DEFAULT_DEVICE_CODE_FALLBACK: &str =
    "https://login.viaplay.com/api/device/code{?deviceKey,deviceId}";

/// Registrable domains Viaplay serves its login and content APIs from. Login
/// requests carry credentials, so neither they nor their redirects may leave
/// these domains.
const VIAPLAY_DOMAINS: &[&str] = &[
    "viaplay.com",
    "viaplay.se",
    "viaplay.no",
    "viaplay.dk",
    "viaplay.fi",
    "viaplay.is",
    "viaplay.ee",
    "viaplay.lv",
    "viaplay.lt",
    "viaplay.pl",
    "viaplay.nl",
    "viaplay.co.uk",
];

/// Maximum redirect hops followed for one request.
const MAX_REDIRECTS: usize = 10;
/// Lower bound on the time limit for one request, redirects included.
const MIN_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Upper bound on response bodies read from Viaplay.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors raised while talking to Viaplay.
///
/// Messages never include request URLs (which can carry login tokens) or
/// response bodies.
#[derive(Debug, thiserror::Error)]
pub enum ViaplayError {
    /// The stream response contained no usable manifest URL.
    #[error("no stream URL found in API response")]
    NoStreamUrl,
    /// The content root has not been set.
    #[error("content root not set")]
    NoContentRoot,
    /// The device authorization response had no user code.
    #[error("no userCode in device authorization response")]
    NoDeviceCode,
    /// A URL is malformed, not plain `http(s)`, or points at a restricted
    /// address, or a login URL points outside Viaplay.
    #[error("URL is not allowed")]
    UntrustedUrl,
    /// A request was redirected too many times.
    #[error("too many redirects")]
    TooManyRedirects,
    /// A request and its redirects took too long.
    #[error("Viaplay request timed out")]
    TimedOut,
    /// An upstream HTTP request failed.
    #[error("Viaplay request failed: {0}")]
    Http(#[source] reqwest::Error),
    /// The response body exceeded limits or failed while reading.
    #[error("Viaplay response could not be read")]
    BodyRead,
    /// The response body could not be decoded.
    #[error("Viaplay response could not be decoded")]
    Decode,
    /// A Viaplay host answered 401, after any redirects.
    #[error("Viaplay refused the login")]
    LoginRefused,
    /// An upstream HTTP endpoint returned a non-OK status.
    #[error("Viaplay returned HTTP {0}")]
    HttpStatus(u16),
}

impl From<reqwest::Error> for ViaplayError {
    fn from(error: reqwest::Error) -> Self {
        ViaplayError::Http(error.without_url())
    }
}

fn is_transient_status(status: u16) -> bool {
    status == 429 || status >= 500
}

impl ViaplayError {
    /// Whether the same request may well succeed when repeated.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Http(_) | Self::BodyRead | Self::TimedOut => true,
            Self::HttpStatus(status) => is_transient_status(*status),
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Data types returned by the API
// ---------------------------------------------------------------------------

/// Authenticated user information.
#[derive(Debug, Clone)]
pub struct ViaplayUser {
    pub user_id: String,
    pub first_name: String,
    pub last_name: String,
}

/// Result of a content-root session check.
#[derive(Debug, Clone, Default)]
pub struct SessionCheckResult {
    pub user: Option<ViaplayUser>,
    pub persistent_login_url: Option<String>,
    pub token_login_url: Option<String>,
    pub device_auth_url: Option<String>,
}

/// Device-code authorization data. Not `Debug`: it holds a token.
#[derive(Clone)]
pub struct DeviceAuthInfo {
    pub user_code: String,
    pub device_token: String,
    pub activate_url: String,
    pub authorized_url: String,
}

/// A stream URL and its MIME type (empty when unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamLink {
    pub url: String,
    pub content_type: String,
}

/// Resolved stream information.
#[derive(Debug, Clone)]
pub struct StreamInfo {
    pub primary: StreamLink,
    pub stream_type: Option<StreamType>,
    pub duration: Option<f64>,
    pub title: Option<String>,
    pub drm_license_url: Option<String>,
    pub fallbacks: Vec<StreamLink>,
}

/// Parameters extracted from the sender's `SETUP_INFO` message.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SetupParams {
    pub content_root: String,
    pub country_code: String,
    pub profile_id: String,
    pub user_id: String,
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Endpoint configuration (overridable for tests).
#[derive(Debug, Clone)]
pub struct ViaplayApiConfig {
    pub device_code_fallback: String,
    /// Accept loopback hosts (tests only).
    pub allow_loopback: bool,
}

impl Default for ViaplayApiConfig {
    fn default() -> Self {
        Self {
            device_code_fallback: DEFAULT_DEVICE_CODE_FALLBACK.to_string(),
            allow_loopback: false,
        }
    }
}

// ---------------------------------------------------------------------------
// ViaplayApi
// ---------------------------------------------------------------------------

/// Async HTTP client for the Viaplay API.
#[derive(Clone)]
pub struct ViaplayApi {
    client: reqwest::Client,
    device_id: String,
    user_agent: String,
    /// Time limit for one request, redirects included.
    request_timeout: Duration,
    config: ViaplayApiConfig,
}

impl ViaplayApi {
    /// Build a client with the production endpoints. `client` must not follow
    /// redirects: this type follows them itself, to check every hop.
    /// `hop_timeout` is the client's own timeout, for one hop; a whole request gets
    /// that or [`MIN_REQUEST_TIMEOUT`], whichever is longer.
    #[must_use]
    pub fn new(
        client: reqwest::Client,
        device_id: String,
        user_agent: String,
        hop_timeout: Duration,
    ) -> Self {
        Self {
            client,
            device_id,
            user_agent,
            request_timeout: hop_timeout.max(MIN_REQUEST_TIMEOUT),
            config: ViaplayApiConfig::default(),
        }
    }

    /// Build a client with custom endpoints (used in tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_config(
        client: reqwest::Client,
        device_id: String,
        user_agent: String,
        config: ViaplayApiConfig,
    ) -> Self {
        Self {
            client,
            device_id,
            user_agent,
            request_timeout: MIN_REQUEST_TIMEOUT,
            config,
        }
    }

    /// The headers the player's license requests need.
    pub fn request_headers(&self) -> HashMap<String, String> {
        HEADERS
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    fn template_vars(&self, params: &SetupParams) -> HashMap<String, stduritemplate::Value> {
        let mut vars: HashMap<String, stduritemplate::Value> = HashMap::new();
        let s = |v: &str| stduritemplate::Value::String(v.to_string());
        vars.insert("deviceId".into(), s(&self.device_id));
        vars.insert(
            "deviceKey".into(),
            s(&format!("chromecastgoogletv4k-{}", params.country_code)),
        );
        vars.insert("deviceType".into(), s("chromecast"));
        vars.insert("deviceName".into(), s("chromecast-receiver-v3"));
        vars.insert("userAgent".into(), s(&self.user_agent));
        vars.insert("profileId".into(), s(&params.profile_id));
        vars.insert("cse".into(), s("true"));
        vars
    }

    fn expand(
        &self,
        template: &str,
        params: &SetupParams,
        extra: Option<&HashMap<String, String>>,
    ) -> String {
        let mut vars = self.template_vars(params);
        if let Some(extra) = extra {
            for (k, v) in extra {
                vars.insert(k.clone(), stduritemplate::Value::String(v.clone()));
            }
        }
        stduritemplate::expand(template, &vars).unwrap_or_else(|_| {
            tracing::warn!("malformed viaplay URL template; using it as is");
            template.to_string()
        })
    }

    /// GET a URL. Any HTTP status is a success; callers check it.
    async fn get(&self, url: &str) -> Result<ApiResponse, ViaplayError> {
        self.follow(url, false).await
    }

    /// [`Self::get`] for login steps, which only ever go to Viaplay hosts.
    async fn get_login(&self, url: &str) -> Result<ApiResponse, ViaplayError> {
        self.follow(url, true).await
    }

    async fn follow(&self, url: &str, login: bool) -> Result<ApiResponse, ViaplayError> {
        tokio::time::timeout(self.request_timeout, self.follow_hops(url, login))
            .await
            .unwrap_or(Err(ViaplayError::TimedOut))
    }

    /// Follows redirects itself (the client does not) to check every hop.
    async fn follow_hops(&self, url: &str, login: bool) -> Result<ApiResponse, ViaplayError> {
        let mut url = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let target = self.checked_target(&url, login)?;
            let mut request = self.client.get(target.clone());
            for (name, value) in HEADERS {
                request = request.header(*name, *value);
            }
            let response = request.send().await?;
            let status = response.status();
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|location| target.join(location).ok());
            if let (true, Some(location)) = (status.is_redirection(), location) {
                url = location.to_string();
                continue;
            }
            let body = read_body_bounded(response, MAX_RESPONSE_BYTES)
                .await
                .map_err(|_| ViaplayError::BodyRead)?;
            return Ok(ApiResponse {
                status: status.as_u16(),
                from_login_host: self.is_login_host(&target),
                body,
            });
        }
        Err(ViaplayError::TooManyRedirects)
    }

    /// The URL to request for `url`, if it is allowed. The client's resolver
    /// never sees IP-literal hosts, so they are checked here.
    fn checked_target(&self, url: &str, login: bool) -> Result<Url, ViaplayError> {
        let mut target = validate_outbound_url(url, self.config.allow_loopback)
            .map_err(|_| ViaplayError::UntrustedUrl)?;
        if is_viaplay_host(&target) && target.scheme() == "http" {
            // The login cookies go along, so never in clear text.
            target
                .set_scheme("https")
                .map_err(|()| ViaplayError::UntrustedUrl)?;
        }
        if login && !self.is_login_host(&target) {
            return Err(ViaplayError::UntrustedUrl);
        }
        Ok(target)
    }

    /// Whether login requests may go to the host of `url`.
    fn is_login_host(&self, url: &Url) -> bool {
        let test_server = self.config.allow_loopback && url.host_str() == Some("127.0.0.1");
        is_viaplay_host(url) || test_server
    }

    // -- authentication methods ----------------------------------------------

    /// Check current session by fetching the content root.
    pub async fn check_session(
        &self,
        params: &SetupParams,
    ) -> Result<SessionCheckResult, ViaplayError> {
        if params.content_root.is_empty() {
            return Err(ViaplayError::NoContentRoot);
        }

        let mut url_template = format!("{}/{{deviceKey}}", params.content_root);
        if !params.profile_id.is_empty() {
            url_template.push_str("?profileId={profileId}");
        }

        let url = self.expand(&url_template, params, None);
        let response = self.get_login(&url).await?;
        // An error status may still carry login links; without a usable body
        // the caller falls back to device authorization.
        let resp: ViaplaySessionResponse = if response.status == 200 {
            response.json()?
        } else if is_transient_status(response.status) {
            // An outage or rate limit says nothing about the login.
            return Err(ViaplayError::HttpStatus(response.status));
        } else {
            tracing::debug!(status = response.status, "session check returned non-200");
            response.json().unwrap_or_default()
        };

        let user = resp.user.map(|u| ViaplayUser {
            user_id: u.user_id,
            first_name: u.first_name,
            last_name: u.last_name,
        });

        let links = resp.links.unwrap_or_default();
        Ok(SessionCheckResult {
            user,
            persistent_login_url: links.persistent_login.map(|l| l.href),
            token_login_url: links.token_login.map(|l| l.href),
            device_auth_url: links.device_authorization.map(|l| l.href),
        })
    }

    /// Attempt persistent login at the given URL.  Returns `true` on success.
    pub async fn persistent_login(
        &self,
        url: &str,
        params: &SetupParams,
    ) -> Result<bool, ViaplayError> {
        let expanded = self.expand(url, params, None);
        let status = self.get_login(&expanded).await?.status;
        if status == 200 {
            tracing::info!("persistent login succeeded");
            return Ok(true);
        }
        tracing::debug!(status, "persistent login failed");
        Ok(false)
    }

    /// Attempt token login.  Returns `true` on success.
    pub async fn token_login(
        &self,
        url_template: &str,
        access_token: &str,
        params: &SetupParams,
    ) -> Result<bool, ViaplayError> {
        let mut extra = HashMap::new();
        extra.insert("accessToken".to_string(), access_token.to_string());
        let url = self.expand(url_template, params, Some(&extra));
        let status = self.get_login(&url).await?.status;
        if status == 200 {
            tracing::info!("token login succeeded");
            return Ok(true);
        }
        tracing::debug!(status, "token login failed");
        Ok(false)
    }

    /// Request a device authorization code.
    pub async fn get_device_authorization(
        &self,
        params: &SetupParams,
        root_result: &SessionCheckResult,
    ) -> Result<DeviceAuthInfo, ViaplayError> {
        let auth_url = root_result
            .device_auth_url
            .as_deref()
            .unwrap_or(&self.config.device_code_fallback);

        let url = self.expand(auth_url, params, None);
        let resp: ViaplayDeviceAuthResponse = self.get_login(&url).await?.ok()?.json()?;
        if resp.user_code.is_empty() {
            return Err(ViaplayError::NoDeviceCode);
        }

        let links = resp.links.unwrap_or_default();
        let mut extra = HashMap::new();
        extra.insert("userCode".to_string(), resp.user_code.clone());

        let activate_url = if let Some(link) = &links.activate {
            self.expand(&link.href, params, Some(&extra))
        } else if !resp.verification_url.is_empty() {
            resp.verification_url.clone()
        } else {
            String::new()
        };

        let authorized_url = links.authorized.map(|l| l.href).unwrap_or_default();

        tracing::info!("device auth code issued");
        Ok(DeviceAuthInfo {
            user_code: resp.user_code,
            device_token: resp.device_token,
            activate_url,
            authorized_url,
        })
    }

    /// Poll the authorized endpoint.  Returns `true` when the code is activated.
    pub async fn poll_authorized(
        &self,
        auth_info: &DeviceAuthInfo,
        params: &SetupParams,
    ) -> Result<bool, ViaplayError> {
        let mut extra = HashMap::new();
        extra.insert("deviceToken".to_string(), auth_info.device_token.clone());
        extra.insert("userCode".to_string(), auth_info.user_code.clone());

        let url = self.expand(&auth_info.authorized_url, params, Some(&extra));
        let response = self.get_login(&url).await?;
        let status = response.status;

        if status == 200 {
            // The status alone reports activation; the login link is optional.
            let resp: ViaplayAuthorizedPollResponse = response.json().unwrap_or_default();
            if let Some(link) = resp.links.and_then(|l| l.persistent_login) {
                if let Err(error) = self.persistent_login(&link.href, params).await {
                    tracing::warn!(%error, "persistent login after activation failed");
                }
            }
            return Ok(true);
        }
        if status == 403 {
            return Ok(false); // not yet activated
        }
        tracing::debug!(status, "poll authorized returned unexpected status");
        Ok(false)
    }

    // -- stream resolution ---------------------------------------------------

    /// Whether a stream URL from a service response may reach the player: `http`
    /// or `https`, without credentials, and not a restricted address. Does not
    /// resolve host names: the player resolves them itself.
    pub fn is_playable(&self, url: &str) -> bool {
        validate_outbound_url(url, self.config.allow_loopback).is_ok()
    }

    /// Resolve a play URL to a streaming manifest.
    pub async fn fetch_stream(
        &self,
        play_url: &str,
        params: &SetupParams,
    ) -> Result<StreamInfo, ViaplayError> {
        let resolved_url = self.expand(play_url, params, None);
        let resp: ViaplayStreamResponse = {
            let response = self.get(&resolved_url).await?;
            if response.status == 401 && response.from_login_host {
                return Err(ViaplayError::LoginRefused);
            }
            response.ok()?.json()?
        };

        Ok(StreamInfo {
            primary: primary_link(&resp).ok_or(ViaplayError::NoStreamUrl)?,
            stream_type: resolve_stream_type(&resp, play_url),
            duration: normalize_duration(resp.duration),
            title: resp
                .product
                .as_ref()
                .map(|p| p.content.title.clone())
                .filter(|t| !t.is_empty()),
            drm_license_url: license_link(&resp).map(|link| {
                if link.templated {
                    self.expand(&link.href, params, None)
                } else {
                    link.href.clone()
                }
            }),
            fallbacks: fallback_links(&resp),
        })
    }
}

fn is_viaplay_host(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        VIAPLAY_DOMAINS.iter().any(|domain| {
            host.strip_suffix(domain)
                .is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))
        })
    })
}

/// A bounded HTTP response whose status the caller has yet to check.
struct ApiResponse {
    status: u16,
    from_login_host: bool,
    body: Vec<u8>,
}

impl ApiResponse {
    fn ok(self) -> Result<Self, ViaplayError> {
        if self.status == 200 {
            Ok(self)
        } else {
            Err(ViaplayError::HttpStatus(self.status))
        }
    }

    fn json<T: DeserializeOwned>(&self) -> Result<T, ViaplayError> {
        serde_json::from_slice(&self.body).map_err(|_| ViaplayError::Decode)
    }
}

/// The MIME type for a `streamingFormat` value (`"HLS"`, else DASH).
fn content_type_for_format(format: &str) -> &'static str {
    if format.eq_ignore_ascii_case("HLS") {
        HLS_CONTENT_TYPE
    } else {
        DASH_CONTENT_TYPE
    }
}

/// The first non-empty stream link, in Viaplay's order of preference.
fn primary_link(resp: &ViaplayStreamResponse) -> Option<StreamLink> {
    let format = resp.streaming_format.as_deref().unwrap_or("");
    let link = |url: &str, content_type: &str| {
        (!url.is_empty()).then(|| StreamLink {
            url: url.to_string(),
            content_type: content_type.to_string(),
        })
    };
    let direct = |url: Option<&str>, content_type: Option<&str>| {
        let content_type = content_type.filter(|s| !s.is_empty());
        link(
            url?,
            content_type.unwrap_or(content_type_for_format(format)),
        )
    };
    let media = resp.embedded.as_ref().and_then(|e| e.media.as_ref());
    let links = resp.links.as_ref();

    media
        .and_then(|m| direct(m.content_url.as_deref(), m.content_type.as_deref()))
        .or_else(|| direct(resp.content_url.as_deref(), resp.content_type.as_deref()))
        .or_else(|| {
            let playlist = links?.encrypted_playlist.as_ref()?;
            let format = Some(playlist.streaming_format.as_str())
                .filter(|f| !f.is_empty())
                .unwrap_or(format);
            link(&playlist.href, content_type_for_format(format))
        })
        .or_else(|| {
            link(
                &links?.playlist.as_ref()?.href,
                content_type_for_format(format),
            )
        })
        .or_else(|| link(&links?.stream.as_ref()?.href, ""))
}

fn resolve_stream_type(resp: &ViaplayStreamResponse, play_url: &str) -> Option<StreamType> {
    if let Some(product) = &resp.product {
        if !product.stream_type.is_empty() {
            let raw = product.stream_type.to_uppercase();
            if raw == "LIVE" {
                return Some(StreamType::Live);
            }
            if raw == "VOD" || raw == "BUFFERED" {
                return Some(StreamType::Buffered);
            }
        }
    }

    let lowered = play_url.to_lowercase();
    if lowered.contains("bymediaguid") || lowered.contains("play-live.") {
        return Some(StreamType::Live);
    }
    if lowered.contains("byguid") {
        return Some(StreamType::Buffered);
    }

    None
}

/// A duration in seconds. Viaplay may send milliseconds without saying so:
/// nothing it offers lasts ten hours, so larger values are taken as such.
fn normalize_duration(raw: f64) -> Option<f64> {
    if raw <= 0.0 {
        return None;
    }
    if raw >= 36_000.0 {
        return Some(raw / 1000.0);
    }
    Some(raw)
}

fn license_link(resp: &ViaplayStreamResponse) -> Option<&LicenseLink> {
    let links = resp.links.as_ref()?;
    links
        .widevine_license
        .as_ref()
        .or(links.license_link.as_ref())
}

fn fallback_links(resp: &ViaplayStreamResponse) -> Vec<StreamLink> {
    resp.links
        .iter()
        .flat_map(|links| &links.fallback_media)
        .map(|fallback| StreamLink {
            url: fallback.href.clone(),
            content_type: content_type_for_format(
                fallback.streaming_format.as_deref().unwrap_or_default(),
            )
            .to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api() -> ViaplayApi {
        ViaplayApi::new(
            reqwest::Client::new(),
            "device".into(),
            "agent".into(),
            Duration::ZERO,
        )
    }

    #[test]
    fn viaplay_hosts_get_https_and_logins_go_nowhere_else() {
        let api = api();
        for (url, target) in [
            ("https://viaplay.se/x", "https://viaplay.se/x"),
            (
                "http://content.viaplay.com/x?y=1",
                "https://content.viaplay.com/x?y=1",
            ),
        ] {
            for login in [true, false] {
                let checked = api.checked_target(url, login).unwrap();
                assert_eq!(checked.as_str(), target);
            }
        }
        for denied in [
            "https://cdn.example/x",
            "https://evilviaplay.se/x",
            "https://viaplay.se.evil.example/x",
            "https://viaplay.se@evil.example/x",
            "https://127.0.0.1/x",
        ] {
            assert!(api.checked_target(denied, true).is_err(), "{denied}");
        }
    }

    #[test]
    fn long_durations_are_milliseconds() {
        for (raw, seconds) in [
            (0.0, None),
            (7_200.0, Some(7_200.0)),
            (90_000.0, Some(90.0)),
            (5_400_000.0, Some(5_400.0)),
        ] {
            assert_eq!(normalize_duration(raw), seconds, "{raw}");
        }
    }

    #[test]
    fn fallback_with_a_null_format_is_dash() {
        let resp = serde_json::from_str(
            r#"{"_links": {"viaplay:fallbackMedia": [
                {"href": "https://cdn/b", "streamingFormat": null}
            ]}}"#,
        )
        .unwrap();
        assert_eq!(fallback_links(&resp)[0].content_type, DASH_CONTENT_TYPE);
    }

    #[test]
    fn direct_url_without_a_type_uses_the_streaming_format() {
        let resp = serde_json::from_str(
            r#"{"contentUrl": "https://cdn/main", "streamingFormat": "HLS", "duration": null}"#,
        )
        .unwrap();
        assert_eq!(primary_link(&resp).unwrap().content_type, HLS_CONTENT_TYPE);
    }

    #[tokio::test]
    async fn request_errors_do_not_reveal_the_url() {
        let server = wiremock::MockServer::start().await;
        let url = format!("{}/x?deviceToken=hush", server.uri());
        let not_found = reqwest::get(url).await.unwrap().error_for_status();
        let error = ViaplayError::from(not_found.unwrap_err());
        assert!(!format!("{error} {error:?}").contains("hush"));
    }

    #[tokio::test]
    async fn restricted_play_urls_are_refused() {
        for url in [
            "http://127.0.0.1:9/x",
            "http://169.254.169.254/x",
            "file:///x",
        ] {
            let result = api().fetch_stream(url, &SetupParams::default()).await;
            assert!(matches!(result, Err(ViaplayError::UntrustedUrl)), "{url}");
        }
    }

    #[tokio::test]
    async fn endless_and_slow_responses_are_given_up() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/loop"))
            .respond_with(wiremock::ResponseTemplate::new(302).insert_header("location", "/loop"))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path("/slow"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_delay(Duration::from_secs(20)))
            .mount(&server)
            .await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let config = ViaplayApiConfig {
            allow_loopback: true,
            ..Default::default()
        };
        let mut api = ViaplayApi::with_config(client, "device".into(), "agent".into(), config);
        let looped = api.get(&format!("{}/loop", server.uri())).await;
        assert!(matches!(looped, Err(ViaplayError::TooManyRedirects)));
        api.request_timeout = Duration::from_millis(100);
        let slow = api.get(&format!("{}/slow", server.uri())).await;
        assert!(matches!(slow, Err(ViaplayError::TimedOut)));
    }

    #[tokio::test]
    async fn login_redirects_may_not_leave_viaplay() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(
                wiremock::ResponseTemplate::new(302)
                    .insert_header("Location", "https://evil.invalid/collect"),
            )
            .mount(&server)
            .await;
        let api = ViaplayApi::with_config(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            "device".into(),
            "agent".into(),
            ViaplayApiConfig {
                allow_loopback: true,
                ..Default::default()
            },
        );
        let result = api
            .token_login(&server.uri(), "launch-token", &SetupParams::default())
            .await;
        // Refused before connecting: a failed connection would be `Http`.
        assert!(matches!(result, Err(ViaplayError::UntrustedUrl)));
    }

    #[tokio::test]
    async fn session_check_treats_429_as_transient_error() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(429))
            .mount(&server)
            .await;
        let api = ViaplayApi::with_config(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            "device".into(),
            "agent".into(),
            ViaplayApiConfig {
                allow_loopback: true,
                ..Default::default()
            },
        );
        let params = SetupParams {
            content_root: server.uri(),
            country_code: "se".into(),
            ..Default::default()
        };
        let error = api.check_session(&params).await.unwrap_err();
        assert!(matches!(error, ViaplayError::HttpStatus(429)));
        assert!(error.is_transient());
    }
}

//! Async HTTP client for Audible's Content License, Widevine DRM, last-position-heard (LPH), and stats APIs.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use reqwest::header::{HeaderValue, ACCEPT, ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use serde::de::DeserializeOwned;
use url::Url;
use vibecast_sdk::read_body_bounded;

use crate::models::{
    AclsDrmLicenseResponse, ContentLicenseRequest, ContentLicenseResponse, DrmLicenseRequest,
    LastPositionRequest, StatsEventsRequest, CAST_CLIENT_ID,
};

/// Upper bound on JSON responses read from Audible's license endpoints.
pub(crate) const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// HTTP header carrying the Audible access token on Cast receiver requests when present.
pub(crate) const ACCESS_TOKEN_HEADER: &str = "x-amz-access-token";

/// Errors raised by the Audible API client.
///
/// Error messages never include access tokens, DRM challenges, license
/// responses, or raw upstream response bodies.
#[derive(Debug, thiserror::Error)]
pub enum AudibleError {
    /// An upstream request failed at the transport layer.
    #[error("Audible request failed")]
    Http(#[source] reqwest::Error),
    /// An upstream request returned a non-success HTTP status.
    #[error("Audible returned HTTP {0}")]
    Status(u16),
    /// The response body exceeded limits or failed while reading.
    #[error("Audible response could not be read")]
    BodyRead,
    /// The response body or base64 license payload could not be decoded.
    #[error("Audible response could not be decoded")]
    Decode,
    /// A URL could not be constructed or validated.
    #[error("invalid Audible URL")]
    InvalidUrl,
}

impl From<reqwest::Error> for AudibleError {
    fn from(error: reqwest::Error) -> Self {
        match error.status() {
            Some(status) => AudibleError::Status(status.as_u16()),
            // Drop the URL so no query parameters or sensitive paths leak.
            None => AudibleError::Http(error.without_url()),
        }
    }
}

impl AudibleError {
    /// The upstream HTTP status code, if known.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            AudibleError::Status(status) => Some(*status),
            AudibleError::Http(_)
            | AudibleError::BodyRead
            | AudibleError::Decode
            | AudibleError::InvalidUrl => None,
        }
    }
}

/// Whether `token` can be safely encoded into an HTTP `x-amz-access-token`
/// header value (non-empty graphic ASCII `0x21..=0x7E` only: rejects empty
/// strings, control characters including HTAB/CRLF, whitespace, and non-ASCII
/// bytes).
#[must_use]
pub fn is_valid_access_token(token: &str) -> bool {
    !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_graphic())
        && HeaderValue::from_str(token).is_ok()
}

/// Async client for Audible's Cast web receiver endpoints.
pub struct AudibleApi {
    client: reqwest::Client,
}

impl AudibleApi {
    /// Construct a new API client using `client`.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }

    /// Call `POST {api_base}/content/{asin}/licenserequest`.
    pub async fn request_content_license(
        &self,
        api_base: &str,
        asin: &str,
        access_token: Option<&str>,
        body: &ContentLicenseRequest<'_>,
    ) -> Result<ContentLicenseResponse, AudibleError> {
        let url = content_endpoint_url(api_base, asin, "licenserequest")?;
        self.send_json(reqwest::Method::POST, url, access_token, false, body)
            .await
    }

    /// Call `POST {license_url}` (`.../content/{asin}/drmlicense`) to exchange
    /// a raw Widevine challenge for the decoded license bytes.
    pub async fn request_drm_license(
        &self,
        license_url: &str,
        access_token: Option<&str>,
        challenge: &[u8],
    ) -> Result<Vec<u8>, AudibleError> {
        let url = parse_http_url(license_url)?;
        let body = DrmLicenseRequest {
            consumption_type: "Streaming",
            drm_type: "Widevine",
            license_challenge: STANDARD.encode(challenge),
        };
        let response: AclsDrmLicenseResponse = self
            .send_json(reqwest::Method::POST, url, access_token, true, &body)
            .await?;
        let encoded = response
            .license
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(AudibleError::Decode)?;
        STANDARD.decode(encoded).map_err(|_| AudibleError::Decode)
    }

    /// Call `PUT {api_base}/lastpositions/{asin}`.
    pub async fn update_last_position(
        &self,
        api_base: &str,
        asin: &str,
        access_token: Option<&str>,
        body: &LastPositionRequest<'_>,
    ) -> Result<(), AudibleError> {
        let url = endpoint_url(api_base, &["lastpositions", asin])?;
        self.send_json_no_body(reqwest::Method::PUT, url, access_token, body)
            .await
    }

    /// Call `PUT {api_base}/stats/events`.
    pub async fn put_stats_events(
        &self,
        api_base: &str,
        access_token: Option<&str>,
        body: &StatsEventsRequest<'_>,
    ) -> Result<(), AudibleError> {
        let url = endpoint_url(api_base, &["stats", "events"])?;
        self.send_json_no_body(reqwest::Method::PUT, url, access_token, body)
            .await
    }

    fn build_json_request<B>(
        &self,
        method: reqwest::Method,
        url: Url,
        access_token: Option<&str>,
        is_drm_license: bool,
        body: &B,
    ) -> reqwest::RequestBuilder
    where
        B: serde::Serialize + ?Sized,
    {
        let mut request = self
            .client
            .request(method, url)
            .header(ACCEPT, "application/json")
            .header(ACCEPT_LANGUAGE, "en-US")
            .header(CONTENT_TYPE, "application/json")
            .json(body);
        if is_drm_license {
            request = request
                .header("Client-ID", CAST_CLIENT_ID)
                .header(CACHE_CONTROL, "no-cache")
                .header(PRAGMA, "no-cache");
        }
        if let Some(token) = access_token.map(str::trim).filter(|t| !t.is_empty()) {
            if let Ok(mut value) = HeaderValue::from_str(token) {
                value.set_sensitive(true);
                request = request.header(ACCESS_TOKEN_HEADER, value);
            }
        }
        request
    }

    async fn send_checked<B>(
        &self,
        method: reqwest::Method,
        url: Url,
        access_token: Option<&str>,
        is_drm_license: bool,
        body: &B,
    ) -> Result<reqwest::Response, AudibleError>
    where
        B: serde::Serialize + ?Sized,
    {
        let response = self
            .build_json_request(method, url, access_token, is_drm_license, body)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(AudibleError::Status(status.as_u16()));
        }
        Ok(response)
    }

    async fn send_json<T, B>(
        &self,
        method: reqwest::Method,
        url: Url,
        access_token: Option<&str>,
        is_drm_license: bool,
        body: &B,
    ) -> Result<T, AudibleError>
    where
        T: DeserializeOwned,
        B: serde::Serialize + ?Sized,
    {
        let response = self
            .send_checked(method, url, access_token, is_drm_license, body)
            .await?;
        let bytes = read_body_bounded(response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|_| AudibleError::BodyRead)?;
        serde_json::from_slice(&bytes).map_err(|_| AudibleError::Decode)
    }

    async fn send_json_no_body<B>(
        &self,
        method: reqwest::Method,
        url: Url,
        access_token: Option<&str>,
        body: &B,
    ) -> Result<(), AudibleError>
    where
        B: serde::Serialize + ?Sized,
    {
        let response = self
            .send_checked(method, url, access_token, false, body)
            .await?;
        // Drain small 2xx bodies so HTTP/1.1 connections return to the pool and
        // HTTP/2 streams close cleanly instead of resetting.
        let _ = read_body_bounded(response, 64 * 1024).await;
        Ok(())
    }
}

fn parse_http_url(raw: &str) -> Result<Url, AudibleError> {
    let url = Url::parse(raw).map_err(|_| AudibleError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(AudibleError::InvalidUrl);
    }
    Ok(url)
}

/// Build `{api_base}/{segments...}` using `Url::path_segments_mut().extend`.
///
/// Note: `extend` normalizes `.` and `..` dot-segments rather than
/// percent-encoding them; callers must validate untrusted path segments first.
pub fn endpoint_url(api_base: &str, segments: &[&str]) -> Result<Url, AudibleError> {
    let mut url = parse_http_url(api_base)?;
    url.path_segments_mut()
        .map_err(|()| AudibleError::InvalidUrl)?
        .pop_if_empty()
        .extend(segments);
    Ok(url)
}

/// Build `{api_base}/content/{asin}/{suffix}` with `asin` safely encoded as a
/// single path segment.
pub fn content_endpoint_url(api_base: &str, asin: &str, suffix: &str) -> Result<Url, AudibleError> {
    endpoint_url(api_base, &["content", asin, suffix])
}

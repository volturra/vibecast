//! Async HTTP client for Audible's Content License and Widevine DRM APIs.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use reqwest::header::{HeaderValue, ACCEPT, CONTENT_TYPE};
use serde::de::DeserializeOwned;
use url::Url;
use vibecast_sdk::read_body_bounded;

use crate::models::{
    AclsDrmLicenseResponse, ContentLicenseRequest, ContentLicenseResponse, DrmLicenseRequest,
};

/// Upper bound on JSON responses read from Audible's license endpoints.
pub(crate) const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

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

/// Whether `token` can be safely encoded into an HTTP `Authorization: Bearer`
/// header value (non-empty graphic ASCII `0x21..=0x7E` only: rejects empty
/// strings, control characters including HTAB/CRLF, whitespace, and non-ASCII
/// bytes).
#[must_use]
pub fn is_valid_access_token(token: &str) -> bool {
    !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_graphic())
        && HeaderValue::from_str(&format!("Bearer {token}")).is_ok()
}

/// Async client for Audible's Content License and Widevine DRM endpoints.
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
        self.post_json(url, access_token, body).await
    }

    /// Call `POST {license_url}` (`.../content/{asin}/drmlicense`) to exchange
    /// a raw Widevine challenge for the decoded license bytes.
    pub async fn request_drm_license(
        &self,
        license_url: &str,
        access_token: Option<&str>,
        license_id: Option<&str>,
        challenge: &[u8],
    ) -> Result<Vec<u8>, AudibleError> {
        let url = Url::parse(license_url).map_err(|_| AudibleError::InvalidUrl)?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(AudibleError::InvalidUrl);
        }
        let body = DrmLicenseRequest {
            consumption_type: "Streaming",
            drm_type: "Widevine",
            license_challenge: STANDARD.encode(challenge),
            license_id,
        };
        let response: AclsDrmLicenseResponse = self.post_json(url, access_token, &body).await?;
        let encoded = response
            .license
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(AudibleError::Decode)?;
        STANDARD.decode(encoded).map_err(|_| AudibleError::Decode)
    }

    async fn post_json<T, B>(
        &self,
        url: Url,
        access_token: Option<&str>,
        body: &B,
    ) -> Result<T, AudibleError>
    where
        T: DeserializeOwned,
        B: serde::Serialize + ?Sized,
    {
        let mut request = self
            .client
            .post(url)
            .header(ACCEPT, "application/json")
            .header("Accept-Charset", "utf-8")
            .header(CONTENT_TYPE, "application/json")
            .json(body);
        if let Some(token) = access_token.map(str::trim).filter(|t| !t.is_empty()) {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(AudibleError::Status(status.as_u16()));
        }
        let bytes = read_body_bounded(response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|_| AudibleError::BodyRead)?;
        serde_json::from_slice(&bytes).map_err(|_| AudibleError::Decode)
    }
}

/// Build `{api_base}/content/{asin}/{suffix}` with `asin` safely encoded as a
/// single path segment.
pub fn content_endpoint_url(api_base: &str, asin: &str, suffix: &str) -> Result<Url, AudibleError> {
    let mut url = Url::parse(api_base).map_err(|_| AudibleError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(AudibleError::InvalidUrl);
    }
    url.path_segments_mut()
        .map_err(|()| AudibleError::InvalidUrl)?
        .pop_if_empty()
        .extend(["content", asin, suffix]);
    Ok(url)
}

//! Audible Cast `customData` and Content License API models.
//!
//! Request/response field names mirror Audible's Android app (`classes*.dex`):
//! - Cast sender `customData` (`Lvpb.w0` / `La80.invoke`): `asin`,
//!   `access_token`, `marketplace`, `loading_type`, `artists`, `title`.
//! - `POST /1.0/content/{asin}/licenserequest` (`ContentLicenseRequest` /
//!   `ContentLicenseResponse`).
//! - `POST /1.0/content/{asin}/drmlicense` (`DrmLicenseRequest` /
//!   `AclsDrmLicenseResponse`).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Default Audible API base URL (US marketplace).
pub const DEFAULT_API_BASE: &str = "https://api.audible.com/1.0";

/// Maximum accepted ASIN / content identifier length.
const MAX_ASIN_LEN: usize = 32;

/// AndroidX Media3 Cast `MediaInfo.customData` payload sent by Audible.
#[derive(Clone, Default, Deserialize)]
pub struct LoadCustomData {
    #[serde(default)]
    pub asin: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub marketplace: Option<String>,
    #[serde(default)]
    pub loading_type: Option<String>,
    #[serde(default)]
    pub artists: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

impl fmt::Debug for LoadCustomData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadCustomData")
            .field("asin", &self.asin)
            .field(
                "access_token",
                &self.access_token.as_deref().map(|_| "[REDACTED]"),
            )
            .field("marketplace", &self.marketplace)
            .field("loading_type", &self.loading_type)
            .field("artists", &self.artists)
            .field("title", &self.title)
            .finish()
    }
}

/// Validate and trim an Audible ASIN / content identifier.
///
/// Accept only ASCII alphanumerics, `-`, and `_` (up to 32 bytes) to prevent
/// path traversal, query injection, and control characters in
/// `/content/{asin}/...` paths.
#[must_use]
pub fn validate_asin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ASIN_LEN {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Map a sender-supplied `marketplace` identifier to a static Audible API base
/// URL.
///
/// Accepts the obfuscated marketplace IDs emitted by Audible's Android sender
/// (`Marketplace.getProductionObfuscatedMarketplaceId`), enum names
/// (`AUDIBLE_US`), country codes (`US`), and known TLDs (`co.uk`). Returns
/// `Some(DEFAULT_API_BASE)` (`https://api.audible.com/1.0`) when `marketplace`
/// is `None` or whitespace-only, and `None` for any unrecognized non-empty
/// value. Never interpolates raw sender input into a URL host.
#[must_use]
pub fn resolve_marketplace_base(marketplace: Option<&str>) -> Option<&'static str> {
    let Some(raw) = marketplace.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(DEFAULT_API_BASE);
    };
    match raw.to_ascii_lowercase().as_str() {
        "af2m0kc94rcea" | "audible_us" | "us" | "com" => Some(DEFAULT_API_BASE),
        "a2i9a3q2gnfngq" | "audible_uk" | "uk" | "gb" | "co.uk" => {
            Some("https://api.audible.co.uk/1.0")
        }
        "an7v1f1vy261k" | "audible_de" | "de" => Some("https://api.audible.de/1.0"),
        "a2728xdnodoq8t" | "audible_fr" | "fr" => Some("https://api.audible.fr/1.0"),
        "an7ey7dtaw63g" | "audible_au" | "au" | "com.au" => Some("https://api.audible.com.au/1.0"),
        "a1qap3mou4173j" | "audible_jp" | "jp" | "co.jp" => Some("https://api.audible.co.jp/1.0"),
        "a2n7fu2w2bu2zc" | "audible_it" | "it" => Some("https://api.audible.it/1.0"),
        "ajo3fbrue6j4s" | "audible_in" | "in" => Some("https://api.audible.in/1.0"),
        "a2cqz5rby40xe" | "audible_ca" | "ca" => Some("https://api.audible.ca/1.0"),
        "almiko4szcsar" | "audible_es" | "es" => Some("https://api.audible.es/1.0"),
        "a10j1vayudtyrn" | "audible_br" | "br" | "com.br" => Some("https://api.audible.com.br/1.0"),
        _ => None,
    }
}

/// Whether `loading_type` represents a preview or catalog sample.
#[must_use]
pub fn is_sample_loading_type(loading_type: Option<&str>) -> bool {
    loading_type.map(str::trim).is_some_and(|value| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "sample" | "catalog_sample" | "catalogsample" | "preview"
        )
    })
}

/// `POST /1.0/content/{asin}/licenserequest` request body.
#[derive(Debug, Clone, Serialize)]
pub struct ContentLicenseRequest<'a> {
    pub consumption_type: &'a str,
    pub response_groups: &'a str,
    pub supported_media_features: SupportedMediaFeatures,
    pub use_adaptive_bit_rate: bool,
}

/// `supported_media_features` inside [`ContentLicenseRequest`].
#[derive(Debug, Clone, Serialize)]
pub struct SupportedMediaFeatures {
    pub drm_types: Vec<&'static str>,
    pub codecs: Vec<&'static str>,
    pub chapter_titles_type: &'static str,
    pub previews: bool,
    pub catalog_samples: bool,
}

/// `POST /1.0/content/{asin}/licenserequest` response wrapper.
#[derive(Clone, Default, Deserialize)]
pub struct ContentLicenseResponse {
    #[serde(default)]
    pub content_license: Option<ContentLicense>,
}

impl fmt::Debug for ContentLicenseResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentLicenseResponse")
            .field("has_content_license", &self.content_license.is_some())
            .finish()
    }
}

/// `content_license` object returned by `/1.0/content/{asin}/licenserequest`.
#[derive(Clone, Default, Deserialize)]
pub struct ContentLicense {
    #[serde(default)]
    pub drm_type: Option<String>,
    #[serde(default)]
    pub license_id: Option<String>,
    #[serde(default)]
    pub license_response: Option<String>,
    #[serde(default)]
    pub license_response_type: Option<String>,
    #[serde(default)]
    pub status_code: Option<String>,
    #[serde(default)]
    pub content_metadata: Option<ContentMetadata>,
}

impl fmt::Debug for ContentLicense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentLicense")
            .field("drm_type", &self.drm_type)
            .field("has_license_id", &self.license_id.is_some())
            .field("has_license_response", &self.license_response.is_some())
            .field("license_response_type", &self.license_response_type)
            .field("status_code", &self.status_code)
            .field("content_metadata", &self.content_metadata)
            .finish()
    }
}

/// `content_metadata` section inside [`ContentLicense`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ContentMetadata {
    #[serde(default)]
    pub chapter_info: Option<ChapterInfo>,
    #[serde(default)]
    pub content_url: Option<ContentUrl>,
}

/// `chapter_info` section inside [`ContentMetadata`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ChapterInfo {
    #[serde(default)]
    pub runtime_length_sec: Option<f64>,
    #[serde(default)]
    pub runtime_length_ms: Option<f64>,
}

impl ChapterInfo {
    /// Total duration in seconds, preferring `runtime_length_ms`.
    #[must_use]
    pub fn duration_secs(&self) -> Option<f64> {
        self.runtime_length_ms
            .filter(|ms| ms.is_finite() && *ms > 0.0)
            .map(|ms| ms / 1000.0)
            .or_else(|| {
                self.runtime_length_sec
                    .filter(|sec| sec.is_finite() && *sec > 0.0)
            })
    }
}

/// `content_url` section inside [`ContentMetadata`].
#[derive(Clone, Default, Deserialize)]
pub struct ContentUrl {
    #[serde(default)]
    pub offline_url: Option<String>,
}

impl fmt::Debug for ContentUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentUrl")
            .field("has_offline_url", &self.offline_url.is_some())
            .finish()
    }
}

/// `POST /1.0/content/{asin}/drmlicense` request body.
#[derive(Serialize)]
pub struct DrmLicenseRequest<'a> {
    pub consumption_type: &'a str,
    pub drm_type: &'a str,
    #[serde(rename = "licenseChallenge")]
    pub license_challenge: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_id: Option<&'a str>,
}

impl fmt::Debug for DrmLicenseRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DrmLicenseRequest")
            .field("consumption_type", &self.consumption_type)
            .field("drm_type", &self.drm_type)
            .field("license_challenge", &"[REDACTED]")
            .field("has_license_id", &self.license_id.is_some())
            .finish()
    }
}

/// `POST /1.0/content/{asin}/drmlicense` response body (`AclsDrmLicenseResponse`).
#[derive(Clone, Default, Deserialize)]
pub struct AclsDrmLicenseResponse {
    #[serde(default)]
    pub license: Option<String>,
}

impl fmt::Debug for AclsDrmLicenseResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclsDrmLicenseResponse")
            .field("has_license", &self.license.is_some())
            .finish()
    }
}

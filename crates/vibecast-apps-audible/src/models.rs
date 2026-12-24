//! Audible Cast `customData`, Content License, DRM, last-position-heard (LPH), and stats API models.
//!
//! Request/response field names mirror Audible's Google Cast web receiver
//! (`dist/app.js`, app ID `25456794`) and live Chromecast capture traffic:
//! - Cast sender `customData`: `asin`, `access_token`, `marketplace`,
//!   `loading_type`, `artists`, `title`, `narration_speed`.
//! - `POST /1.0/content/{asin}/licenserequest` (`ContentLicenseRequest` /
//!   `ContentLicenseResponse`).
//! - `POST /1.0/content/{asin}/drmlicense` (`DrmLicenseRequest` /
//!   `AclsDrmLicenseResponse`).
//! - `PUT /1.0/lastpositions/{asin}` (`LastPositionRequest`).
//! - `PUT /1.0/stats/events` (`StatsEventsRequest` / `StatsEvent`).

use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Default Audible API base URL (US marketplace).
pub const DEFAULT_API_BASE: &str = "https://api.audible.com/1.0";
/// Default Audible US obfuscated marketplace ID.
pub const DEFAULT_MARKETPLACE_ID: &str = "AF2M0KC94RCEA";
/// `Client-ID` header value sent by Audible's Cast web receiver on `/drmlicense`.
pub const CAST_CLIENT_ID: &str = "AudibleWebGoogleCastReceiver";
/// `device_type_id` sent in Audible Cast listening stats events.
pub const STATS_DEVICE_TYPE_ID: &str = "A10KISP2GWF0E4";
/// `secondary_device_type_id` sent in Audible Cast listening stats events.
pub const STATS_SECONDARY_DEVICE_TYPE_ID: &str = "GoogleCast";
/// `store` sent in Audible Cast listening stats events.
pub const STATS_STORE: &str = "Audible";

/// Maximum accepted ASIN / content identifier length.
const MAX_ASIN_LEN: usize = 32;
/// Maximum chapter title Unicode scalar values shown before appending `"..."`.
pub const MAX_CHAPTER_TITLE_CHARS: usize = 45;

/// Deserialize an optional positive finite `f64` from a JSON number or string, returning `None` for non-positive, non-finite, or unparseable values.
fn deserialize_opt_f64<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    let parsed = match opt {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    Ok(parsed.filter(|v| v.is_finite() && *v > 0.0))
}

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
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub narration_speed: Option<f64>,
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
            .field("narration_speed", &self.narration_speed)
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

/// Map a sender-supplied `marketplace` identifier to a static
/// `(marketplace_id, api_base)` pair.
///
/// Accepts the obfuscated marketplace IDs emitted by Audible's Android sender,
/// enum names (`AUDIBLE_US`), country codes (`US`), and known TLDs (`co.uk`).
/// Defaults to `(DEFAULT_MARKETPLACE_ID, DEFAULT_API_BASE)` when `marketplace`
/// is `None` or whitespace-only, and returns `None` for any unrecognized
/// non-empty value. Never interpolates raw sender input into a URL host.
#[must_use]
pub fn resolve_marketplace(marketplace: Option<&str>) -> Option<(&'static str, &'static str)> {
    let Some(raw) = marketplace.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some((DEFAULT_MARKETPLACE_ID, DEFAULT_API_BASE));
    };
    match raw.to_ascii_lowercase().as_str() {
        "af2m0kc94rcea" | "audible_us" | "us" | "com" => {
            Some((DEFAULT_MARKETPLACE_ID, DEFAULT_API_BASE))
        }
        "a2i9a3q2gnfngq" | "audible_uk" | "uk" | "gb" | "co.uk" => {
            Some(("A2I9A3Q2GNFNGQ", "https://api.audible.co.uk/1.0"))
        }
        "an7v1f1vy261k" | "audible_de" | "de" => {
            Some(("AN7V1F1VY261K", "https://api.audible.de/1.0"))
        }
        "a2728xdnodoq8t" | "audible_fr" | "fr" => {
            Some(("A2728XDNODOQ8T", "https://api.audible.fr/1.0"))
        }
        "an7ey7dtaw63g" | "audible_au" | "au" | "com.au" => {
            Some(("AN7EY7DTAW63G", "https://api.audible.com.au/1.0"))
        }
        "a1qap3mou4173j" | "audible_jp" | "jp" | "co.jp" => {
            Some(("A1QAP3MOU4173J", "https://api.audible.co.jp/1.0"))
        }
        "a2n7fu2w2bu2zc" | "audible_it" | "it" => {
            Some(("A2N7FU2W2BU2ZC", "https://api.audible.it/1.0"))
        }
        "ajo3fbrue6j4s" | "audible_in" | "in" => {
            Some(("AJO3FBRUE6J4S", "https://api.audible.in/1.0"))
        }
        "a2cqz5rby40xe" | "audible_ca" | "ca" => {
            Some(("A2CQZ5RBY40XE", "https://api.audible.ca/1.0"))
        }
        "almiko4szcsar" | "audible_es" | "es" => {
            Some(("ALMIKO4SZCSAR", "https://api.audible.es/1.0"))
        }
        "a10j1vayudtyrn" | "audible_br" | "br" | "com.br" => {
            Some(("A10J1VAYUDTYRN", "https://api.audible.com.br/1.0"))
        }
        _ => None,
    }
}

/// Whether `loading_type` is the exact `"CATALOG_SAMPLE"` bypass marker used by
/// Audible's Cast web receiver (`dist/app.js`).
#[must_use]
pub fn is_catalog_sample_loading_type(loading_type: Option<&str>) -> bool {
    loading_type == Some("CATALOG_SAMPLE")
}

/// `POST /1.0/content/{asin}/licenserequest` request body matching Audible's
/// Cast web receiver (omits `"Widevine"` from `supported_drm_types` when
/// the receiver does not advertise Widevine).
#[derive(Debug, Clone, Serialize)]
pub struct ContentLicenseRequest<'a> {
    pub supported_drm_types: Vec<&'static str>,
    pub response_groups: &'a str,
    pub chapter_titles_type: &'static str,
    pub supported_media_features: SupportedMediaFeatures,
    pub consumption_type: &'a str,
}

/// `supported_media_features` inside [`ContentLicenseRequest`].
#[derive(Debug, Clone, Serialize)]
pub struct SupportedMediaFeatures {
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
    pub certificate: Option<String>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub playback_info: Option<PlaybackInfo>,
    #[serde(default)]
    pub content_metadata: Option<ContentMetadata>,
}

impl ContentLicense {
    /// Extract the content version string from `content_metadata.content_reference.version`.
    #[must_use]
    pub fn version_hint(&self) -> String {
        self.content_metadata
            .as_ref()
            .and_then(|m| m.content_reference.as_ref())
            .and_then(|r| r.version.clone())
            .unwrap_or_default()
    }
}

impl fmt::Debug for ContentLicense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentLicense")
            .field("drm_type", &self.drm_type)
            .field("has_license_id", &self.license_id.is_some())
            .field("has_license_response", &self.license_response.is_some())
            .field("license_response_type", &self.license_response_type)
            .field("status_code", &self.status_code)
            .field("has_certificate", &self.certificate.is_some())
            .field("has_acr", &self.acr.is_some())
            .field("playback_info", &self.playback_info)
            .field("content_metadata", &self.content_metadata)
            .finish()
    }
}

/// `playback_info` section inside [`ContentLicense`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PlaybackInfo {
    #[serde(default)]
    pub narration_speed: Option<NarrationSpeed>,
}

/// `narration_speed` object inside [`PlaybackInfo`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct NarrationSpeed {
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub value: Option<f64>,
}

/// `content_metadata` section inside [`ContentLicense`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ContentMetadata {
    #[serde(default)]
    pub chapter_info: Option<ChapterInfo>,
    #[serde(default)]
    pub content_reference: Option<ContentReference>,
    #[serde(default)]
    pub content_url: Option<ContentUrl>,
}

/// `content_reference` section inside [`ContentMetadata`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ContentReference {
    #[serde(default)]
    pub version: Option<String>,
}

/// `chapter_info` section inside [`ContentMetadata`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ChapterInfo {
    #[serde(default)]
    pub runtime_length_sec: Option<f64>,
    #[serde(default)]
    pub runtime_length_ms: Option<f64>,
    #[serde(default)]
    pub chapters: Vec<RawChapter>,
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

    /// Total duration in milliseconds, preferring `runtime_length_sec * 1000`
    /// to match Audible's Cast web receiver (`length_of_book`).
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        self.runtime_length_sec
            .filter(|sec| sec.is_finite() && *sec > 0.0)
            .map(|sec| sec * 1000.0)
            .or_else(|| {
                self.runtime_length_ms
                    .filter(|ms| ms.is_finite() && *ms > 0.0)
            })
            .map(|ms| ms.floor() as u64)
            .unwrap_or(0)
    }
}

/// Raw chapter entry returned in `content_metadata.chapter_info.chapters`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawChapter {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub start_offset_ms: u64,
    #[serde(default)]
    pub length_ms: u64,
}

/// Normalized chapter interval mirroring `receiverHelper.convertToChapters`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chapter {
    pub title: String,
    pub start_ms: u64,
    pub end_ms: u64,
}

/// Convert raw API chapters into normalized `[start_ms, end_ms]` intervals.
#[must_use]
pub fn convert_chapters(raw: Vec<RawChapter>) -> Vec<Chapter> {
    raw.into_iter()
        .map(|c| Chapter {
            title: c.title,
            start_ms: c.start_offset_ms,
            end_ms: c.start_offset_ms.saturating_add(c.length_ms),
        })
        .collect()
}

/// Find the chapter index containing `position_ms` using binary search.
///
/// Returns `None` for an empty list (or a position falling in a gap between
/// non-contiguous chapters), `Some(0)` for a single-chapter list, and
/// `Some(chapters.len() - 1)` when `position_ms` is at or past the final
/// chapter's `end_ms`. Uses upper-exclusive `hi = mid` narrowing rather than
/// `receiverHelper.findChapterIndex`'s `hi = mid - 1`.
#[must_use]
pub fn find_chapter_index(chapters: &[Chapter], position_ms: u64) -> Option<usize> {
    if chapters.is_empty() {
        return None;
    }
    if chapters.len() == 1 {
        return Some(0);
    }
    let last = chapters.len() - 1;
    if chapters[last].end_ms <= position_ms {
        return Some(last);
    }
    let mut lo = 0usize;
    let mut hi = chapters.len();
    while hi > lo {
        let mid = (lo + hi) / 2;
        let ch = &chapters[mid];
        if position_ms >= ch.start_ms && position_ms <= ch.end_ms {
            return Some(mid);
        }
        if mid > 0
            && position_ms >= chapters[mid - 1].start_ms
            && position_ms <= chapters[mid - 1].end_ms
        {
            return Some(mid - 1);
        }
        if mid < last
            && position_ms >= chapters[mid + 1].start_ms
            && position_ms <= chapters[mid + 1].end_ms
        {
            return Some(mid + 1);
        }
        if position_ms > ch.end_ms {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    None
}

/// If `title` exceeds [`MAX_CHAPTER_TITLE_CHARS`] Unicode scalar values, return
/// the first [`MAX_CHAPTER_TITLE_CHARS`] scalar values followed by `"..."`;
/// otherwise return `title` unchanged.
#[must_use]
pub fn format_chapter_title(title: &str) -> String {
    if title.chars().count() > MAX_CHAPTER_TITLE_CHARS {
        let prefix: String = title.chars().take(MAX_CHAPTER_TITLE_CHARS).collect();
        format!("{prefix}...")
    } else {
        title.to_string()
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
///
/// Matches Audible's Cast web receiver verbatim (omits `license_id`).
#[derive(Serialize)]
pub struct DrmLicenseRequest<'a> {
    pub consumption_type: &'a str,
    pub drm_type: &'a str,
    #[serde(rename = "licenseChallenge")]
    pub license_challenge: String,
}

impl fmt::Debug for DrmLicenseRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DrmLicenseRequest")
            .field("consumption_type", &self.consumption_type)
            .field("drm_type", &self.drm_type)
            .field("license_challenge", &"[REDACTED]")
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

/// `PUT /1.0/lastpositions/{asin}` request body.
#[derive(Clone, Serialize)]
pub struct LastPositionRequest<'a> {
    pub acr: &'a str,
    pub asin: &'a str,
    pub version: &'a str,
    pub position_ms: u64,
}

impl fmt::Debug for LastPositionRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LastPositionRequest")
            .field("has_acr", &!self.acr.is_empty())
            .field("asin", &self.asin)
            .field("version", &self.version)
            .field("position_ms", &self.position_ms)
            .finish()
    }
}

/// Single event inside `PUT /1.0/stats/events`.
#[derive(Clone, Serialize)]
pub struct StatsEvent<'a> {
    pub asin: &'a str,
    pub event_start_position: u64,
    pub event_timestamp: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_end_timestamp: Option<&'a str>,
    pub event_type: &'a str,
    pub length_of_book: u64,
    pub license_id: &'a str,
    pub local_timezone: &'a str,
    pub narration_speed: f64,
    pub store: &'a str,
    pub device_type_id: &'a str,
    pub secondary_device_type_id: &'a str,
    pub audio_type: &'a str,
}

impl fmt::Debug for StatsEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatsEvent")
            .field("asin", &self.asin)
            .field("event_type", &self.event_type)
            .field("event_start_position", &self.event_start_position)
            .field(
                "has_event_end_timestamp",
                &self.event_end_timestamp.is_some(),
            )
            .field("has_license_id", &!self.license_id.is_empty())
            .field("narration_speed", &self.narration_speed)
            .field("audio_type", &self.audio_type)
            .finish()
    }
}

/// `PUT /1.0/stats/events` request body.
#[derive(Debug, Clone, Serialize)]
pub struct StatsEventsRequest<'a> {
    pub stats: Vec<StatsEvent<'a>>,
    pub device_type_id: &'a str,
    pub marketplace: &'a str,
}

/// Format a `std::time::SystemTime` as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`); pre-epoch times clamp to `1970-01-01T00:00:00.000Z`.
#[must_use]
pub fn format_utc_iso8601(time: std::time::SystemTime) -> String {
    let duration = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = duration.as_secs();
    let millis = duration.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, m, d) = vibecast_sdk::civil_from_days(days);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Extract a plausible IANA timezone name (e.g. `"America/New_York"`) from a
/// `TZ` value or `/etc/timezone` contents.
pub(crate) fn parse_iana_timezone(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix(':').unwrap_or(raw.trim());
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed == "UTC" {
        return Some("UTC".to_string());
    }
    if !trimmed.contains('/') {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
        && !trimmed.starts_with('/')
        && !trimmed.contains("..")
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Extract an IANA timezone name from a `/usr/share/zoneinfo/...` symlink path.
pub(crate) fn extract_zoneinfo_name(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let idx = text.find("zoneinfo/")?;
    parse_iana_timezone(&text[idx + "zoneinfo/".len()..])
}

/// Detect the host's IANA timezone name using stdlib only, falling back to `"UTC"`.
#[must_use]
pub fn detect_local_timezone() -> &'static str {
    static LOCAL_TZ: OnceLock<String> = OnceLock::new();
    LOCAL_TZ.get_or_init(|| {
        if let Ok(tz) = std::env::var("TZ") {
            if let Some(parsed) = parse_iana_timezone(&tz) {
                return parsed;
            }
        }
        if let Ok(target) = std::fs::read_link("/etc/localtime") {
            if let Some(parsed) = extract_zoneinfo_name(&target) {
                return parsed;
            }
        }
        if let Ok(contents) = std::fs::read_to_string("/etc/timezone") {
            if let Some(parsed) = parse_iana_timezone(&contents) {
                return parsed;
            }
        }
        "UTC".to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn chapter_helpers_cover_boundaries_gaps_and_utf8() {
        assert_eq!(find_chapter_index(&[], 0), None);
        let one = convert_chapters(vec![RawChapter {
            title: "Only".into(),
            start_offset_ms: 100,
            length_ms: 500,
        }]);
        assert_eq!(find_chapter_index(&one, 0), Some(0));
        assert_eq!(find_chapter_index(&one, 9999), Some(0));

        let gapped = convert_chapters(vec![
            RawChapter {
                title: "A".into(),
                start_offset_ms: 0,
                length_ms: 1000,
            },
            RawChapter {
                title: "B".into(),
                start_offset_ms: 2000,
                length_ms: 1000,
            },
        ]);
        assert_eq!(find_chapter_index(&gapped, 0), Some(0));
        assert_eq!(find_chapter_index(&gapped, 1000), Some(0));
        assert_eq!(find_chapter_index(&gapped, 1500), None);
        assert_eq!(find_chapter_index(&gapped, 2000), Some(1));
        assert_eq!(find_chapter_index(&gapped, 5000), Some(1));

        let exact_45 = "é".repeat(45);
        assert_eq!(format_chapter_title(&exact_45), exact_45);
        let over_45 = "é".repeat(46);
        assert_eq!(format_chapter_title(&over_45), format!("{exact_45}..."));
    }

    #[test]
    fn format_utc_iso8601_and_timezone_helpers() {
        assert_eq!(format_utc_iso8601(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_utc_iso8601(
                UNIX_EPOCH + Duration::from_secs(19_782 * 86_400) + Duration::from_millis(45)
            ),
            "2024-02-29T00:00:00.045Z"
        );
        assert_eq!(
            parse_iana_timezone(":America/New_York").as_deref(),
            Some("America/New_York")
        );
        assert_eq!(parse_iana_timezone("UTC").as_deref(), Some("UTC"));
        assert_eq!(parse_iana_timezone("../etc/passwd"), None);
        assert_eq!(
            extract_zoneinfo_name(Path::new("/usr/share/zoneinfo/Europe/Stockholm")).as_deref(),
            Some("Europe/Stockholm")
        );
    }

    #[test]
    fn deserialize_opt_f64_ignores_non_numeric_values() {
        for raw in [
            serde_json::json!({ "narration_speed": true }),
            serde_json::json!({ "narration_speed": {} }),
            serde_json::json!({ "narration_speed": [] }),
            serde_json::json!({ "narration_speed": -1.5 }),
            serde_json::json!({ "narration_speed": "bad" }),
        ] {
            let parsed: LoadCustomData = serde_json::from_value(raw).unwrap();
            assert_eq!(parsed.narration_speed, None);
        }
        let ok: LoadCustomData =
            serde_json::from_value(serde_json::json!({ "narration_speed": "1.5" })).unwrap();
        assert_eq!(ok.narration_speed, Some(1.5));
    }

    #[test]
    fn resolve_marketplace_returns_expected_ids_for_all_11() {
        let expected = [
            ("AUDIBLE_US", "AF2M0KC94RCEA", "https://api.audible.com/1.0"),
            (
                "AUDIBLE_UK",
                "A2I9A3Q2GNFNGQ",
                "https://api.audible.co.uk/1.0",
            ),
            ("AUDIBLE_DE", "AN7V1F1VY261K", "https://api.audible.de/1.0"),
            ("AUDIBLE_FR", "A2728XDNODOQ8T", "https://api.audible.fr/1.0"),
            (
                "AUDIBLE_AU",
                "AN7EY7DTAW63G",
                "https://api.audible.com.au/1.0",
            ),
            (
                "AUDIBLE_JP",
                "A1QAP3MOU4173J",
                "https://api.audible.co.jp/1.0",
            ),
            ("AUDIBLE_IT", "A2N7FU2W2BU2ZC", "https://api.audible.it/1.0"),
            ("AUDIBLE_IN", "AJO3FBRUE6J4S", "https://api.audible.in/1.0"),
            ("AUDIBLE_CA", "A2CQZ5RBY40XE", "https://api.audible.ca/1.0"),
            ("AUDIBLE_ES", "ALMIKO4SZCSAR", "https://api.audible.es/1.0"),
            (
                "AUDIBLE_BR",
                "A10J1VAYUDTYRN",
                "https://api.audible.com.br/1.0",
            ),
        ];
        for (code, id, base) in expected {
            assert_eq!(resolve_marketplace(Some(code)), Some((id, base)));
        }
        assert_eq!(resolve_marketplace(Some("invalid")), None);
    }
}

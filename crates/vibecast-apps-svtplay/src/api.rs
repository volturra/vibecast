//! Async HTTP client that resolves SVT Play media manifests.

use std::collections::HashSet;
use std::future::Future;
use std::sync::LazyLock;
use std::time::Duration;

use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};
use tokio::time::{timeout_at, Instant};
use url::form_urlencoded;
use vibecast_sdk::{try_read_body_bounded, BodyError, DrmInfo, DrmSystem};

use crate::models::{SvtResolveResponse, SvtVideoReference, SvtVideoResponse};

const ORIGIN: &str = "https://www.svtstatic.se";
const REFERER: &str = "https://www.svtstatic.se/";
const DEFAULT_VIDEO_BASE: &str = "https://video.svt.se/video";
const DEFAULT_DITTO_ENDPOINT: &str = "https://api.svt.se/ditto/api/v3/manifest";
const PLATFORM: &str = "chromecast;cc-androidtv";
const AUDIO_CODECS: &str = "mp4a.40.2";
const VIDEO_CODECS: &str = "hvc1.2.4.L123.90,hvc1.1.6.L123.90,avc1.64002a,avc1.640029,avc1.640020,avc1.64001f,avc1.4d401f,avc1.42c01f,avc1.42c015";
const BUILD_PARAM: &str = "-6334";
const DASH_MIME_TYPE: &str = "application/dash+xml";
const CLEARKEY_SCHEME_URI: &str = "urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e";
const WIDEVINE_SCHEME_URI: &str = "urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed";

/// Largest API reply or manifest accepted from SVT.
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// How long the other requests may still take once the programme can play.
const GRACE: Duration = Duration::from_secs(2);
/// The same while the preferred request is one of them. A less preferred one may
/// need no request at all, so its success does not show that the first is slow.
const PREFERRED_GRACE: Duration = Duration::from_secs(5);

/// A start or end tag of a `ContentProtection` element.
static CONTENT_PROTECTION_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<(/?)(?:[\w.-]+:)?ContentProtection\b([^<>]*)>").unwrap());
/// A license URL element (`dashif:Laurl`, `ms:laurl`) and the text in it.
static LAURL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<(?:[\w.-]+:)?laurl\b([^<>]*)>([^<]*)").unwrap());
static LAURL_ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:licenseUrl|href)="([^"]+)""#).unwrap());

/// Errors raised while resolving SVT media.
#[derive(Debug, thiserror::Error)]
pub enum SvtError {
    /// No usable DASH reference was found.
    #[error("no DASH reference")]
    NoDashReference,
    /// An upstream HTTP request failed.
    #[error("request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// An upstream reply could not be read.
    #[error(transparent)]
    Body(#[from] BodyError),
    /// An upstream reply was not the expected JSON. The message leaves out the
    /// parser's, which can quote a URL with a token.
    #[error("unexpected reply at line {}, column {}", .0.line(), .0.column())]
    Json(#[from] serde_json::Error),
    /// An upstream had not answered when the programme could already play, or when
    /// every request that could make it play had failed.
    #[error("no answer in time")]
    Stalled,
}

/// Endpoint configuration (overridable for tests).
#[derive(Debug, Clone)]
pub struct SvtApiConfig {
    /// Base URL for `GET {video_base}/{svt_id}`.
    pub video_base: String,
    /// Ditto manifest endpoint.
    pub ditto_endpoint: String,
}

impl Default for SvtApiConfig {
    fn default() -> Self {
        Self {
            video_base: DEFAULT_VIDEO_BASE.to_string(),
            ditto_endpoint: DEFAULT_DITTO_ENDPOINT.to_string(),
        }
    }
}

/// A single resolved stream candidate.
#[derive(Debug, Clone)]
pub struct SvtResolvedStream {
    /// Stream URL.
    pub url: String,
    /// MIME type.
    pub content_type: String,
    /// Detected DRM, if any.
    pub drm: Option<DrmInfo>,
}

/// Resolved playback payload for one SVT content item.
#[derive(Debug, Clone)]
pub struct SvtResolvedMedia {
    /// Stream candidates in preference order.
    pub streams: Vec<SvtResolvedStream>,
    /// Program title.
    pub title: Option<String>,
    /// Episode title.
    pub subtitle: Option<String>,
    /// Content duration.
    pub duration: Option<f64>,
    /// Echoed custom data. Gets a `response` summary unless it has that key.
    pub custom_data: Value,
}

/// Minimal SVT Play API client.
pub struct SvtPlayApi {
    client: reqwest::Client,
    config: SvtApiConfig,
}

impl SvtPlayApi {
    /// Build a client with the production endpoints.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            config: SvtApiConfig::default(),
        }
    }

    /// Build a client with custom endpoints (used in tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_config(client: reqwest::Client, config: SvtApiConfig) -> Self {
        Self { client, config }
    }

    fn request(&self, url: &str) -> reqwest::RequestBuilder {
        self.client
            .get(url)
            .header("Accept", "*/*")
            .header("Accept-Language", "en-US")
            .header("Origin", ORIGIN)
            .header("Referer", REFERER)
    }

    async fn get_body(&self, url: &str) -> Result<Vec<u8>, SvtError> {
        let response = self.request(url).send().await;
        // The errors are logged, and the URL may hold a token.
        let response = response
            .and_then(reqwest::Response::error_for_status)
            .map_err(reqwest::Error::without_url)?;
        Ok(try_read_body_bounded(response, MAX_BODY_BYTES).await?)
    }

    async fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<T, SvtError> {
        Ok(serde_json::from_slice(&self.get_body(url).await?)?)
    }

    async fn fetch_video(&self, svt_id: &str) -> Result<SvtVideoResponse, SvtError> {
        self.get_json(&format!("{}/{svt_id}", self.config.video_base))
            .await
    }

    /// Resolve one SVT content id into ordered stream candidates. `svt_id` is not
    /// escaped: pass only characters that are safe in a URL path segment.
    pub async fn resolve_media(
        &self,
        svt_id: &str,
        media_custom_data: Option<&Value>,
    ) -> Result<SvtResolvedMedia, SvtError> {
        let video = self.fetch_video(svt_id).await?;

        let reference_pool = match video.variants.get("default").and_then(Option::as_ref) {
            Some(default) if !default.video_references.is_empty() => &default.video_references,
            _ => &video.video_references,
        };

        let primary_ref = pick_dash_reference(reference_pool)
            .or_else(|| pick_dash_reference(&video.video_references))
            .cloned()
            .ok_or(SvtError::NoDashReference)?;
        let sign_ref = variant_dash_reference(&video, "signInterpreted");
        let audio_ref = variant_dash_reference(&video, "audioDescribed");
        let mut playable = pick_dash_fallback_references(reference_pool);
        playable.retain(|reference| *reference != primary_ref);
        playable.insert(0, primary_ref);

        // Any of the playable references is enough to play the programme.
        let optional = [sign_ref.as_ref(), audio_ref.as_ref()];
        let mut resolved = settle(
            playable.iter().map(Some).chain(optional),
            playable.len(),
            |reference| async move {
                match reference {
                    Some(reference) => self.resolve_reference(reference).await.map(Some),
                    None => Ok(None),
                }
            },
        )
        .await;
        let optional = resolved.split_off(playable.len());
        let mut optional = optional.into_iter().map(|url| url.unwrap_or(None));
        let (sign_manifest, audio_manifest) =
            (optional.next().flatten(), optional.next().flatten());
        let mut failure = None;
        let mut playable_urls = resolved.into_iter().filter_map(|url| match url {
            Ok(url) => url,
            Err(error) => {
                failure.get_or_insert(error);
                None
            }
        });
        let primary_manifest = playable_urls.next();
        let fallback_manifests: Vec<String> = playable_urls.collect();
        let Some(primary_manifest) = primary_manifest else {
            return Err(failure.unwrap_or(SvtError::NoDashReference));
        };

        // Scope the (non-Send) serializer so it is dropped before any await.
        let ditto_url = {
            let mut query = form_urlencoded::Serializer::new(String::new());
            query.append_pair("manifestUrl", &primary_manifest);
            query.append_pair("platform", PLATFORM);
            query.append_pair("includeAudioCodecs", AUDIO_CODECS);
            query.append_pair("includeVideoCodecs", VIDEO_CODECS);
            if let Some(sign) = &sign_manifest {
                query.append_pair("manifestUrlSignLanguage", sign);
            }
            if let Some(audio) = &audio_manifest {
                query.append_pair("manifestUrlAudioDescription", audio);
            }
            if let Some(track) = preferred_video_track(media_custom_data) {
                if sign_manifest.is_some() || audio_manifest.is_some() {
                    query.append_pair("preferredVideoTrack", &track);
                }
            }
            query.append_pair("b", BUILD_PARAM);
            format!("{}?{}", self.config.ditto_endpoint, query.finish())
        };

        let mut urls = vec![ditto_url, primary_manifest];
        urls.extend(fallback_manifests);
        let mut seen = HashSet::new();
        urls.retain(|url| seen.insert(url.clone()));
        let manifests = settle(&urls, urls.len(), |url| self.get_body(url)).await;

        let mut streams: Vec<SvtResolvedStream> = Vec::new();
        // Encrypted without a license URL: a player can hardly play these.
        let mut unlicensed = Vec::new();
        let mut failure = None;
        for (index, (url, manifest)) in urls.into_iter().zip(manifests).enumerate() {
            match manifest {
                Ok(manifest) => {
                    let protection = Protection::of(&String::from_utf8_lossy(&manifest));
                    let stream = SvtResolvedStream {
                        url,
                        content_type: DASH_MIME_TYPE.to_string(),
                        drm: protection.drm,
                    };
                    if protection.lacks_license {
                        unlicensed.push(stream);
                    } else {
                        streams.push(stream);
                    }
                }
                // The primary manifest's own error says more than ditto's.
                Err(error) if failure.is_none() || index == 1 => failure = Some(error),
                Err(_) => {}
            }
        }
        streams.append(&mut unlicensed);
        if let (true, Some(error)) = (streams.is_empty(), failure) {
            return Err(error);
        }

        let mut custom = media_custom_data
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_else(Map::new);
        custom.entry("response".to_string()).or_insert_with(|| {
            json!({
                "svtId": video.svt_id,
                "programTitle": video.program_title,
                "episodeTitle": video.episode_title,
                "contentDuration": video.content_duration,
            })
        });

        Ok(SvtResolvedMedia {
            streams,
            title: video.program_title,
            subtitle: video.episode_title,
            duration: video.content_duration,
            custom_data: Value::Object(custom),
        })
    }

    async fn resolve_reference(&self, reference: &SvtVideoReference) -> Result<String, SvtError> {
        let url = match &reference.resolve {
            Some(resolve_url) => {
                let resolved: SvtResolveResponse = self.get_json(resolve_url).await?;
                resolved.location
            }
            None => reference.url.clone(),
        };
        if url.is_empty() {
            return Err(SvtError::NoDashReference);
        }
        Ok(url)
    }
}

/// Run `request` for every input at once and return the results in input order.
///
/// Once one of the first `playable` requests has succeeded, the others get only
/// [`GRACE`] to finish ([`PREFERRED_GRACE`] while the first of all is among them),
/// so a stalled server does not hold up a programme that can already play. It also
/// returns once all of the first `playable` have failed.
async fn settle<I, T, F: Future<Output = Result<T, SvtError>>>(
    inputs: impl IntoIterator<Item = I>,
    playable: usize,
    request: impl Fn(I) -> F,
) -> Vec<Result<T, SvtError>> {
    let mut pending: FuturesUnordered<_> = inputs
        .into_iter()
        .map(&request)
        .enumerate()
        .map(|(index, request)| async move { (index, request.await) })
        .collect();
    let mut results: Vec<_> = (0..pending.len()).map(|_| Err(SvtError::Stalled)).collect();
    let mut deadline = None;
    let mut playable_left = playable;
    while playable_left > 0 || deadline.is_some() {
        let next = match deadline {
            None => pending.next().await,
            Some(deadline) => timeout_at(deadline, pending.next()).await.unwrap_or(None),
        };
        let Some((index, result)) = next else { break };
        if index < playable {
            playable_left -= 1;
        }
        results[index] = result;
        if results[..playable].iter().any(Result::is_ok) {
            let preferred_is_done = !matches!(results[0], Err(SvtError::Stalled));
            let grace = if preferred_is_done {
                GRACE
            } else {
                PREFERRED_GRACE
            };
            let latest = Instant::now() + grace;
            deadline = Some(deadline.map_or(latest, |deadline: Instant| deadline.min(latest)));
        }
    }
    for error in results.iter().filter_map(|result| result.as_ref().err()) {
        tracing::warn!(%error, "skipping an unavailable SVT manifest");
    }
    results
}

/// What a manifest says about its encryption.
struct Protection {
    /// The DRM system with a license URL of its own, ClearKey first.
    drm: Option<DrmInfo>,
    /// It is protected by ClearKey or Widevine, but names no license URL.
    lacks_license: bool,
}

impl Protection {
    fn of(manifest: &str) -> Self {
        let mut clearkey = None;
        let mut widevine = None;
        let mut is_protected = false;
        let mut tags = CONTENT_PROTECTION_TAG_RE.captures_iter(manifest).peekable();
        while let Some(tag) = tags.next() {
            let attributes = tag[2].to_ascii_lowercase();
            let license_url = if attributes.contains(CLEARKEY_SCHEME_URI) {
                &mut clearkey
            } else if attributes.contains(WIDEVINE_SCHEME_URI) {
                &mut widevine
            } else {
                continue;
            };
            is_protected = true;
            if license_url.is_none() && !attributes.ends_with('/') {
                let start = tag.get(0).map_or(0, |tag| tag.end());
                let end = tags.peek().and_then(|next| next.get(0));
                let end = end.map_or(manifest.len(), |next| next.start());
                *license_url = extract_license_url(&manifest[start..end]);
            }
        }
        let clearkey = clearkey.map(|url| DrmInfo::new(DrmSystem::ClearKey, url));
        let drm = clearkey.or(widevine.map(|url| DrmInfo::new(DrmSystem::Widevine, url)));
        Self {
            lacks_license: is_protected && drm.is_none(),
            drm,
        }
    }
}

fn variant_dash_reference(video: &SvtVideoResponse, name: &str) -> Option<SvtVideoReference> {
    let variant = video.variants.get(name).and_then(Option::as_ref)?;
    pick_dash_reference(&variant.video_references).cloned()
}

fn pick_dash_reference(references: &[SvtVideoReference]) -> Option<&SvtVideoReference> {
    if let Some(reference) = references
        .iter()
        .find(|reference| reference.format.as_deref() == Some("dash-full"))
    {
        return Some(reference);
    }
    if let Some(reference) = references.iter().find(|reference| {
        reference
            .format
            .as_deref()
            .is_some_and(|f| f.starts_with("dash"))
    }) {
        return Some(reference);
    }
    references
        .iter()
        .find(|reference| reference.url.ends_with(".mpd"))
}

fn pick_dash_fallback_references(references: &[SvtVideoReference]) -> Vec<SvtVideoReference> {
    let mut fallbacks: Vec<SvtVideoReference> = Vec::new();
    for format_name in ["dash-hbbtv-avc", "dash-avc", "dash"] {
        if let Some(reference) = references
            .iter()
            .find(|reference| reference.format.as_deref() == Some(format_name))
        {
            if !fallbacks.contains(reference) {
                fallbacks.push(reference.clone());
            }
        }
    }
    fallbacks
}

/// The license URL in the first `Laurl` element that has one, as its text or as an
/// attribute.
fn extract_license_url(protection: &str) -> Option<String> {
    LAURL_RE.captures_iter(protection).find_map(|element| {
        let text = element.get(2).map_or("", |text| text.as_str()).trim();
        let url = if text.is_empty() {
            LAURL_ATTR_RE
                .captures(element.get(1)?.as_str())?
                .get(1)?
                .as_str()
                .trim()
        } else {
            text
        };
        (!url.is_empty()).then(|| xml_unescape(url))
    })
}

/// Decode the predefined XML entities and the numeric references for `'`. `&amp;` goes
/// last, so nothing decodes twice.
fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn preferred_video_track(media_custom_data: Option<&Value>) -> Option<String> {
    let object = media_custom_data?.as_object()?;
    let preference = object.get("videoTrackPreference")?.as_object()?;
    let kind = preference.get("kind")?.as_str()?;
    if kind.trim().to_lowercase() == "original" {
        Some("original".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn drm_of(manifest: &str) -> Option<DrmInfo> {
        Protection::of(manifest).drm
    }

    #[test]
    fn extracts_dashif_clearkey_license_url() {
        let manifest = concat!(
            "<MPD><Period><AdaptationSet><ContentProtection ",
            "schemeIdUri=\"urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e\">",
            "<dashif:Laurl xmlns:dashif=\"https://dashif.org/guidelines/clearKey\">",
            "https://license.example.com/clearkey</dashif:Laurl>",
            "</ContentProtection></AdaptationSet></Period></MPD>"
        );
        assert_eq!(
            extract_license_url(manifest).as_deref(),
            Some("https://license.example.com/clearkey")
        );
    }

    #[test]
    fn no_license_url_when_absent() {
        assert_eq!(extract_license_url("<MPD><Period/></MPD>"), None);
    }

    #[test]
    fn drm_uses_its_own_license_url_with_entities_decoded() {
        let widevine = |inner: &str| {
            format!(
                r#"<ContentProtection schemeIdUri="urn:uuid:EDEF8BA9-79D6-4ACE-A3C8-27DCD51D21ED">{inner}</ContentProtection>"#
            )
        };
        let clearkey = r#"<cenc:ContentProtection schemeIdUri="urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e"><dashif:Laurl>https://ck.example/k?id=1&amp;token=x</dashif:Laurl></cenc:ContentProtection>"#;
        let laurl = "<dashif:Laurl>https://wv.example/l</dashif:Laurl>";
        let common =
            r#"<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cenc"/>"#;

        let drm = drm_of(&format!("{common}{}{clearkey}", widevine(laurl))).unwrap();
        assert_eq!(drm.system, DrmSystem::ClearKey);
        assert_eq!(drm.license_url, "https://ck.example/k?id=1&token=x");

        let drm = drm_of(&format!("{common}{}", widevine(laurl))).unwrap();
        assert_eq!(drm.system, DrmSystem::Widevine);
        assert_eq!(drm.license_url, "https://wv.example/l");

        // A PlayReady URL is no Widevine license server.
        let playready = r#"<ContentProtection schemeIdUri="urn:uuid:9a04f079-9840-4286-ab92-e65be0885f95"><ms:laurl licenseUrl="https://pr.example/r"/></ContentProtection>"#;
        let unlicensed = Protection::of(&format!("{}{playready}", widevine("")));
        assert_eq!(unlicensed.drm, None);
        assert!(unlicensed.lacks_license);
        assert!(!Protection::of(common).lacks_license);

        // The URL may be an attribute, of an element with any prefix.
        let attribute = r#"<x:laurl licenseUrl="https://wv.example/a?b=1&amp;c=2"/>"#;
        let drm = drm_of(&widevine(attribute)).unwrap();
        assert_eq!(drm.license_url, "https://wv.example/a?b=1&c=2");
    }

    #[test]
    fn an_unexpected_reply_is_not_quoted_in_the_error() {
        let reply = r#""https://svt.example/a.mpd?token=secret""#;
        let error = serde_json::from_str::<SvtResolveResponse>(reply).unwrap_err();
        assert!(!SvtError::from(error).to_string().contains("secret"));
    }

    #[test]
    fn preferred_video_track_only_for_original() {
        assert_eq!(
            preferred_video_track(Some(&json!({"videoTrackPreference": {"kind": "Original"}}))),
            Some("original".to_string())
        );
        assert_eq!(
            preferred_video_track(Some(&json!({"videoTrackPreference": {"kind": "dubbed"}}))),
            None
        );
        assert_eq!(preferred_video_track(None), None);
    }

    #[test]
    fn picks_dash_full_reference_first() {
        let references = vec![
            SvtVideoReference {
                url: "https://x/a.mpd".into(),
                resolve: None,
                format: Some("dash-avc".into()),
            },
            SvtVideoReference {
                url: "https://x/b.mpd".into(),
                resolve: None,
                format: Some("dash-full".into()),
            },
        ];
        assert_eq!(
            pick_dash_reference(&references).unwrap().url,
            "https://x/b.mpd"
        );
    }
}

//! Resolves YouTube videos to metadata and a DASH manifest of their adaptive
//! streams.

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use prost::Message as _;
use serde::de::{IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;
use vibecast_sdk::{
    validate_outbound_url, ChoiceOption, MediaImage, PlaybackMedia, PlaybackStream,
    PlayerCapabilities, SettingKey, SettingsSnapshot, StreamType,
};

use crate::challenge::ChallengeError;
use crate::error::ResolveError;
use crate::player::{
    read_body, EncodedUrl, LoadedPlayer, PlayerCache, TvSession, CLIENT_NAME, CLIENT_NAME_HEADER,
    CLIENT_VERSION, DEVICE_MAKE, DEVICE_MODEL, OS_NAME, OS_VERSION, USER_AGENT,
};

/// The `Origin` header the TV app sends with player requests.
const ORIGIN: &str = "https://www.youtube.com";

pub(crate) const PREFERRED_VIDEO_CODEC_KEY: SettingKey<String> =
    SettingKey::new("preferred_video_codec");

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum PreferredVideoCodec {
    #[default]
    Auto,
    Av1,
    Vp9,
    H264,
}

impl PreferredVideoCodec {
    /// Each choice with its setting value and label.
    const CHOICES: [(Self, &'static str, &'static str); 4] = [
        (Self::Auto, "auto", "Automatic"),
        (Self::Av1, "av1", "AV1"),
        (Self::Vp9, "vp9", "VP9"),
        (Self::H264, "h264", "H.264"),
    ];

    pub(crate) fn choices() -> Vec<ChoiceOption> {
        Self::CHOICES
            .iter()
            .map(|(_, value, label)| ChoiceOption::new(*value, *label))
            .collect()
    }

    pub(crate) fn from_snapshot(snapshot: &SettingsSnapshot) -> Self {
        snapshot
            .get(PREFERRED_VIDEO_CODEC_KEY)
            .ok()
            .flatten()
            .as_deref()
            .map(Self::parse)
            .unwrap_or_default()
    }

    fn parse(value: &str) -> Self {
        Self::CHOICES
            .iter()
            .find(|(_, choice, _)| *choice == value)
            .map(|(codec, ..)| *codec)
            .unwrap_or_default()
    }
}

/// Resolves as the YouTube TV app does. Its stream URLs download in full
/// without a GVS PO token once their signature and `n` challenges are solved
/// with the player JavaScript. Clients that skip the player JavaScript, such
/// as VISIONOS or IOS, are served URLs that googlevideo cuts off with 403
/// after about the first minute once YouTube puts them in its PO-token
/// experiment (`fexp` 52227522).
#[derive(Clone)]
pub(crate) struct Resolver {
    /// Cookieless HTTP client so cookies returned on a vouched response cannot
    /// be sent on anonymous or cross-player resolves.
    http: reqwest::Client,
    /// The player API.
    endpoint: String,
    players: Arc<PlayerCache>,
}

impl Resolver {
    pub(crate) fn new(http: reqwest::Client, players: Arc<PlayerCache>) -> Self {
        Self {
            http,
            endpoint: "https://www.youtube.com/youtubei/v1/player?prettyPrint=false".to_owned(),
            players,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_endpoints(http: reqwest::Client, base: &str) -> Self {
        Self {
            http,
            endpoint: format!("{base}/youtubei/v1/player?prettyPrint=false"),
            players: Arc::new(PlayerCache::with_endpoints(
                crate::player::tests::endpoints(base),
            )),
        }
    }

    /// Starts loading the player JavaScript so the first resolve does not
    /// wait for all of it.
    pub(crate) fn prewarm(&self) {
        let resolver = self.clone();
        tokio::spawn(async move {
            if let Err(error) = resolver.players.session(&resolver.http).await {
                tracing::debug!(%error, "could not prewarm the YouTube player");
            }
        });
    }

    pub(crate) async fn resolve(
        &self,
        video_id: &str,
        start_time: f64,
        capabilities: &PlayerCapabilities,
        preferred_video_codec: PreferredVideoCodec,
        credential: Option<&str>,
    ) -> Result<PlaybackMedia, ResolveError> {
        let session = self.players.session(&self.http).await?;
        let play = |response| {
            play(
                response,
                &session.player,
                video_id,
                start_time,
                capabilities,
                preferred_video_codec,
            )
        };
        let mut vouched_error = None;
        if let Some(credential) = credential {
            if let Some(response) = self.vouched(video_id, &session, credential).await {
                match play(response).await {
                    Err(
                        error @ (ResolveError::NoCompatibleStream
                        | ResolveError::Challenge(ChallengeError::Unsolved)),
                    ) => {
                        tracing::debug!(%error, "the response to the sender's credential has no usable streams; resolving anonymously");
                        vouched_error = Some(error);
                    }
                    result => return result,
                }
            }
        }
        let response = self.anonymous(video_id, &session).await?;
        if response.playability_status.status != "OK" {
            // YouTube called the video playable for the account that cast it,
            // so what was wrong with that response says more than this refusal.
            return Err(vouched_error.unwrap_or_else(|| {
                let status = response.playability_status;
                ResolveError::Unplayable(status.reason.unwrap_or(status.status))
            }));
        }

        play(response).await
    }

    /// The player response for the account that cast the video, vouched for
    /// by the sender's credential transfer token, as a real receiver plays a
    /// Lounge cast: account entitlements such as Premium's ad-free playback
    /// apply. `None` when the request fails, YouTube does not make the video
    /// playable that way, or the response is for another video. The caller
    /// resolves anonymously then, and also when the response has no usable
    /// streams.
    async fn vouched(
        &self,
        video_id: &str,
        session: &TvSession,
        credential: &str,
    ) -> Option<PlayerResponse> {
        // Neither the token nor the request body is logged: the token is a
        // credential.
        match self
            .player(
                video_id,
                session,
                session.visitor_data.as_deref(),
                Some(credential),
            )
            .await
        {
            Ok(response) if response.playability_status.status == "OK" => Some(response),
            Ok(response) => {
                tracing::debug!(
                    status = %response.playability_status.status,
                    "the sender's credential did not make the video playable; resolving anonymously"
                );
                None
            }
            Err(error) => {
                tracing::debug!(%error, "the request with the sender's credential failed; resolving anonymously");
                None
            }
        }
    }

    async fn anonymous(
        &self,
        video_id: &str,
        session: &TvSession,
    ) -> Result<PlayerResponse, ResolveError> {
        let mut response = self
            .player(video_id, session, session.visitor_data.as_deref(), None)
            .await?;
        // A bot-checked response hands out a visitor identity of its own;
        // retrying with it, when it differs from the TV page's, passes the check.
        if response.playability_status.status == "LOGIN_REQUIRED" {
            if let Some(visitor_data) = response
                .response_context
                .as_ref()
                .and_then(|context| context.visitor_data.clone())
                .filter(|issued| Some(issued.as_str()) != session.visitor_data.as_deref())
            {
                response = self
                    .player(video_id, session, Some(&visitor_data), None)
                    .await?;
                if response.playability_status.status != "LOGIN_REQUIRED" {
                    self.players
                        .keep_visitor(session.visitor_data.as_deref(), &visitor_data)
                        .await;
                }
            }
        }
        Ok(response)
    }

    async fn player(
        &self,
        video_id: &str,
        session: &TvSession,
        visitor_data: Option<&str>,
        credential: Option<&str>,
    ) -> Result<PlayerResponse, ResolveError> {
        let mut request = self
            .http
            .post(&self.endpoint)
            .header("User-Agent", USER_AGENT)
            .header("Origin", ORIGIN)
            .header("X-YouTube-Client-Name", CLIENT_NAME_HEADER)
            .header("X-YouTube-Client-Version", CLIENT_VERSION);
        if let Some(visitor_data) = visitor_data {
            request = request.header("X-Goog-Visitor-Id", visitor_data);
        }
        let mut request = request
            .json(&PlayerRequest::new(
                video_id,
                visitor_data,
                credential,
                session.player.signature_timestamp,
            ))
            .build()?;
        // The body can hold the sender's credential. reqwest does not follow a
        // redirect that would send a wrapped body on to another address.
        if let Some(body) = request.body_mut().take() {
            *request.body_mut() = Some(reqwest::Body::wrap(body));
        }
        let response = self.http.execute(request).await?.error_for_status()?;
        let body = read_body(response, MAX_RESPONSE_BYTES).await?;
        let response: PlayerResponse = serde_json::from_slice(&body)
            .map_err(|_| ResolveError::Protocol("unrecognized player response"))?;
        if response.playability_status.status == "OK" && response.is_for_another_video(video_id) {
            return Err(ResolveError::Protocol(
                "the player response is for another video",
            ));
        }
        Ok(response)
    }
}

/// Turns a playable response into media, once its streams are available.
async fn play(
    mut response: PlayerResponse,
    player: &LoadedPlayer,
    video_id: &str,
    start_time: f64,
    capabilities: &PlayerCapabilities,
    preferred_video_codec: PreferredVideoCodec,
) -> Result<PlaybackMedia, ResolveError> {
    tracing::debug!(
        ad_placements = !response.ad_placements.is_empty() || !response.ad_slots.is_empty(),
        "YouTube player response"
    );
    let available_at = tokio::time::Instant::now() + preroll_wait(&response);
    let failure = decode_stream_urls(&mut response, player, capabilities).await?;
    let media = playback_media(
        response,
        video_id,
        start_time,
        capabilities,
        preferred_video_codec,
    )
    .map_err(|error| match (error, failure) {
        // Streams are missing because their challenges failed.
        (ResolveError::NoCompatibleStream, Some(failure)) => failure.into(),
        (error, _) => error,
    })?;
    let wait = available_at.saturating_duration_since(tokio::time::Instant::now());
    if !wait.is_zero() {
        tracing::debug!(
            wait_ms = wait.as_millis() as u64,
            "waiting out YouTube's pre-roll ad before playback"
        );
        tokio::time::sleep_until(available_at).await;
    }
    Ok(media)
}

/// How long googlevideo withholds the content after the player response.
/// When YouTube schedules a pre-roll ad for the TV client, the stream URLs
/// answer 403 until a real TV would have shown the ad: its skip offset, or
/// the whole ad when it cannot be skipped. yt-dlp detects the same ads.
/// `adPlacements` and `adSlots` are two encodings of the ad schedule; unlike
/// yt-dlp, which adds them, this takes the longer of the two, so an ad both
/// describe is not waited out twice.
fn preroll_wait(response: &PlayerResponse) -> Duration {
    let placements = response
        .ad_placements
        .iter()
        .filter(|placement| {
            placement.pointer("/adPlacementRenderer/config/adPlacementConfig/kind")
                == Some(&serde_json::Value::from("AD_PLACEMENT_KIND_START"))
        })
        .filter_map(|placement| {
            placement.pointer("/adPlacementRenderer/renderer/instreamVideoAdRenderer")
        });
    let slots = response
        .ad_slots
        .iter()
        .filter(|slot| {
            slot.pointer("/adSlotRenderer/adSlotMetadata/triggerEvent")
                == Some(&serde_json::Value::from(
                    "SLOT_TRIGGER_EVENT_BEFORE_CONTENT",
                ))
        })
        .filter_map(|slot| {
            slot.pointer(
                "/adSlotRenderer/fulfillmentContent/fulfilledLayout/\
                 playerBytesAdLayoutRenderer/renderingContent",
            )
        })
        .flat_map(|content| {
            let sequence = content
                .pointer("/playerBytesSequentialLayoutRenderer/sequentialLayouts")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|layout| {
                    layout.pointer(
                        "/playerBytesAdLayoutRenderer/renderingContent/instreamVideoAdRenderer",
                    )
                });
            content
                .get("instreamVideoAdRenderer")
                .into_iter()
                .chain(sequence)
        });
    total_wait(placements).max(total_wait(slots))
}

/// The time a run of pre-roll ads holds back the content.
fn total_wait<'a>(ads: impl Iterator<Item = &'a serde_json::Value>) -> Duration {
    ads.filter_map(|ad| {
        if let Some(skip_ms) = ad
            .get("skipOffsetMilliseconds")
            .and_then(serde_json::Value::as_f64)
        {
            return Some(skip_ms / 1000.0);
        }
        let player_vars = ad.get("playerVars")?.as_str()?;
        url::form_urlencoded::parse(player_vars.as_bytes())
            .filter(|(key, _)| key == "length_seconds")
            .last()
            .and_then(|(_, value)| value.parse::<f64>().ok())
    })
    .filter(|secs| secs.is_finite() && *secs > 0.0)
    .map(|secs| Duration::from_secs_f64(secs.min(MAX_PREROLL_WAIT_SECS)))
    .sum::<Duration>()
    .min(Duration::from_secs_f64(MAX_PREROLL_WAIT_SECS))
}

/// Caps the pre-roll wait so a malformed response cannot stall a resolve.
const MAX_PREROLL_WAIT_SECS: f64 = 120.0;

/// Replaces the URL of each adaptive format the player could be given with its
/// decoded form: the signature cipher applied and the `n` challenge solved.
/// Formats that cannot be decoded lose their URL and drop out of the manifest;
/// returns why challenges failed, if any did. When formats carry URLs but none
/// decodes, the resolve fails with [`ResolveError::Challenge`].
async fn decode_stream_urls(
    response: &mut PlayerResponse,
    player: &LoadedPlayer,
    capabilities: &PlayerCapabilities,
) -> Result<Option<ChallengeError>, ResolveError> {
    let Some(streaming_data) = response.streaming_data.as_mut() else {
        return Ok(None);
    };
    let formats = &mut streaming_data.adaptive_formats;
    let encoded = formats
        .iter()
        .map(|format| {
            if !format.is_playable_on(capabilities) {
                return None;
            }
            EncodedUrl::parse(format.url.as_deref(), format.signature_cipher.as_deref())
        })
        .collect();
    let decoded = player.decode(encoded).await?;
    for (format, url) in formats.iter_mut().zip(decoded.urls) {
        format.url = url;
        format.signature_cipher = None;
    }
    Ok(decoded.failure)
}

#[derive(Serialize)]
struct PlayerRequest<'a> {
    #[serde(rename = "videoId")]
    video_id: &'a str,
    context: RequestContext<'a>,
    #[serde(rename = "playbackContext")]
    playback_context: PlaybackContext,
    #[serde(rename = "contentCheckOk")]
    content_check_ok: bool,
    #[serde(rename = "racyCheckOk")]
    racy_check_ok: bool,
}

impl<'a> PlayerRequest<'a> {
    fn new(
        video_id: &'a str,
        visitor_data: Option<&'a str>,
        credential: Option<&'a str>,
        signature_timestamp: u32,
    ) -> Self {
        Self {
            video_id,
            context: RequestContext {
                user: credential.map(|token| UserContext {
                    credential_transfer_tokens: [CredentialTransferToken {
                        scope: "VIDEO",
                        token,
                    }],
                }),
                client: ClientContext {
                    client_name: CLIENT_NAME,
                    client_version: CLIENT_VERSION,
                    user_agent: USER_AGENT,
                    hl: "en",
                    gl: "US",
                    device_make: DEVICE_MAKE,
                    device_model: DEVICE_MODEL,
                    os_name: OS_NAME,
                    os_version: OS_VERSION,
                    visitor_data,
                },
            },
            playback_context: PlaybackContext {
                content_playback_context: ContentPlaybackContext {
                    html5_preference: "HTML5_PREF_WANTS",
                    signature_timestamp,
                },
            },
            content_check_ok: true,
            racy_check_ok: true,
        }
    }
}

#[derive(Serialize)]
struct PlaybackContext {
    #[serde(rename = "contentPlaybackContext")]
    content_playback_context: ContentPlaybackContext,
}

/// `signatureTimestamp` names the player version whose challenge functions
/// the returned stream URLs expect.
#[derive(Serialize)]
struct ContentPlaybackContext {
    #[serde(rename = "html5Preference")]
    html5_preference: &'static str,
    #[serde(rename = "signatureTimestamp")]
    signature_timestamp: u32,
}

/// With `user`, the request is vouched for by the sender's credential transfer
/// token (`ctt`), as a real receiver sends it for a Lounge cast. Without it
/// the request is anonymous. (An earlier VISIONOS client got account-bound
/// URLs that 403 after a minute. That was not re-measured for this client, and
/// the fallback to an anonymous resolve does not cover it.)
#[derive(Serialize)]
struct RequestContext<'a> {
    client: ClientContext<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<UserContext<'a>>,
}

#[derive(Serialize)]
struct UserContext<'a> {
    #[serde(rename = "credentialTransferTokens")]
    credential_transfer_tokens: [CredentialTransferToken<'a>; 1],
}

#[derive(Serialize)]
struct CredentialTransferToken<'a> {
    scope: &'static str,
    token: &'a str,
}

#[derive(Serialize)]
struct ClientContext<'a> {
    #[serde(rename = "clientName")]
    client_name: &'static str,
    #[serde(rename = "clientVersion")]
    client_version: &'static str,
    #[serde(rename = "userAgent")]
    user_agent: &'static str,
    hl: &'static str,
    gl: &'static str,
    #[serde(rename = "deviceMake")]
    device_make: &'static str,
    #[serde(rename = "deviceModel")]
    device_model: &'static str,
    #[serde(rename = "osName")]
    os_name: &'static str,
    #[serde(rename = "osVersion")]
    os_version: &'static str,
    #[serde(rename = "visitorData", skip_serializing_if = "Option::is_none")]
    visitor_data: Option<&'a str>,
}

/// A larger player response is refused. Even one that lists formats for many
/// dubbed audio tracks is a fraction of this.
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Far more formats, captions or ads than a video has.
const MAX_LIST_LEN: usize = 2000;

/// Reads a JSON array but keeps only its first [`MAX_LIST_LEN`] elements. A
/// parsed format takes over a hundred times the memory of an empty JSON
/// object, so the size of the body alone does not bound that of its contents.
fn capped_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Capped<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Capped<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a list")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut list = Vec::new();
            while list.len() < MAX_LIST_LEN {
                match seq.next_element()? {
                    Some(element) => list.push(element),
                    None => return Ok(list),
                }
            }
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(list)
        }
    }

    deserializer.deserialize_seq(Capped(PhantomData))
}

#[derive(Debug, Deserialize)]
struct PlayerResponse {
    #[serde(rename = "responseContext")]
    response_context: Option<ResponseContext>,
    #[serde(rename = "playabilityStatus", default)]
    playability_status: PlayabilityStatus,
    #[serde(rename = "streamingData")]
    streaming_data: Option<StreamingData>,
    #[serde(rename = "videoDetails")]
    video_details: Option<VideoDetails>,
    captions: Option<Captions>,
    #[serde(rename = "adPlacements", default, deserialize_with = "capped_list")]
    ad_placements: Vec<serde_json::Value>,
    #[serde(rename = "adSlots", default, deserialize_with = "capped_list")]
    ad_slots: Vec<serde_json::Value>,
}

impl PlayerResponse {
    /// Whether the response names a video, and not `video_id`.
    fn is_for_another_video(&self, video_id: &str) -> bool {
        self.video_details
            .as_ref()
            .and_then(|details| details.video_id.as_deref())
            .map(str::trim)
            .is_some_and(|id| !id.is_empty() && id != video_id)
    }
}

#[derive(Debug, Deserialize)]
struct ResponseContext {
    #[serde(rename = "visitorData")]
    visitor_data: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PlayabilityStatus {
    #[serde(default)]
    status: String,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StreamingData {
    #[serde(rename = "adaptiveFormats", default, deserialize_with = "capped_list")]
    adaptive_formats: Vec<AdaptiveFormat>,
}

/// One adaptive (video-only or audio-only) rendition: a stream URL plus byte
/// ranges, which a DASH `SegmentBase` manifest needs. The URL
/// comes as `url` or, signature still scrambled, as `signatureCipher`; either
/// way it is decoded with the player JavaScript before use.
#[derive(Debug, Deserialize)]
struct AdaptiveFormat {
    itag: Option<u32>,
    #[serde(rename = "mimeType", default)]
    mime_type: String,
    url: Option<String>,
    #[serde(rename = "signatureCipher")]
    signature_cipher: Option<String>,
    bitrate: Option<u64>,
    width: Option<u32>,
    height: Option<u32>,
    fps: Option<u32>,
    #[serde(rename = "initRange")]
    init_range: Option<ByteRange>,
    #[serde(rename = "indexRange")]
    index_range: Option<ByteRange>,
    #[serde(rename = "audioSampleRate")]
    audio_sample_rate: Option<String>,
    #[serde(rename = "audioChannels")]
    audio_channels: Option<u32>,
    #[serde(rename = "audioTrack")]
    audio_track: Option<AudioTrack>,
    #[serde(rename = "isDrc", default)]
    is_drc: bool,
    xtags: Option<String>,
    #[serde(rename = "colorInfo", default)]
    color_info: ColorInfo,
    #[serde(rename = "approxDurationMs")]
    approx_duration_ms: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AudioTrack {
    #[serde(rename = "audioIsDefault", default)]
    audio_is_default: bool,
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(default)]
    id: String,
}

#[derive(Debug, Deserialize)]
struct Captions {
    #[serde(rename = "playerCaptionsTracklistRenderer")]
    tracklist: Option<CaptionTracklist>,
}

#[derive(Debug, Deserialize)]
struct CaptionTracklist {
    #[serde(rename = "captionTracks", default, deserialize_with = "capped_list")]
    caption_tracks: Vec<CaptionTrack>,
}

#[derive(Debug, Deserialize)]
struct CaptionTrack {
    #[serde(rename = "baseUrl", default)]
    base_url: String,
    #[serde(rename = "languageCode", default)]
    language_code: String,
    #[serde(rename = "vssId", default)]
    vss_id: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    name: Text,
}

#[derive(Debug, Default, Deserialize)]
struct Text {
    #[serde(rename = "simpleText")]
    simple_text: Option<String>,
    #[serde(default)]
    runs: Vec<TextRun>,
}

impl Text {
    fn value(&self) -> String {
        self.simple_text.clone().unwrap_or_else(|| {
            self.runs
                .iter()
                .map(|run| run.text.as_str())
                .collect::<String>()
        })
    }
}

#[derive(Debug, Deserialize)]
struct TextRun {
    #[serde(default)]
    text: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct FormatXTags {
    #[prost(message, repeated, tag = "1")]
    values: Vec<XTag>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct XTag {
    #[prost(string, optional, tag = "1")]
    key: Option<String>,
    #[prost(string, optional, tag = "2")]
    value: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ByteRange {
    #[serde(default)]
    start: String,
    #[serde(default)]
    end: String,
}

impl ByteRange {
    fn parse(&self) -> Option<(u64, u64)> {
        Some((self.start.parse().ok()?, self.end.parse().ok()?))
    }
}

#[derive(Debug, Default, Deserialize)]
struct ColorInfo {
    #[serde(default)]
    primaries: String,
    #[serde(rename = "transferCharacteristics", default)]
    transfer: String,
    #[serde(rename = "matrixCoefficients", default)]
    matrix: String,
}

#[derive(Debug, Deserialize)]
struct VideoDetails {
    #[serde(rename = "videoId")]
    video_id: Option<String>,
    title: Option<String>,
    author: Option<String>,
    #[serde(rename = "lengthSeconds")]
    length_seconds: Option<String>,
    thumbnail: Option<ThumbnailList>,
}

#[derive(Debug, Deserialize)]
struct ThumbnailList {
    #[serde(default, deserialize_with = "capped_list")]
    thumbnails: Vec<Thumbnail>,
}

#[derive(Debug, Deserialize)]
struct Thumbnail {
    #[serde(default)]
    url: String,
    width: Option<u32>,
    height: Option<u32>,
}

fn playback_media(
    response: PlayerResponse,
    video_id: &str,
    start_time: f64,
    capabilities: &PlayerCapabilities,
    preferred_video_codec: PreferredVideoCodec,
) -> Result<PlaybackMedia, ResolveError> {
    let PlayerResponse {
        streaming_data,
        video_details: details,
        captions,
        ..
    } = response;
    let formats = streaming_data
        .ok_or(ResolveError::NoCompatibleStream)?
        .adaptive_formats;
    let caption_tracks = captions
        .and_then(|captions| captions.tracklist)
        .map(|tracklist| tracklist.caption_tracks)
        .unwrap_or_default();

    let video_length = details
        .as_ref()
        .and_then(|details| details.length_seconds.as_deref()?.parse::<f64>().ok())
        .filter(|secs| secs.is_finite() && *secs > 0.0);
    let (manifest, duration) = build_dash_manifest(
        &formats,
        &caption_tracks,
        capabilities,
        preferred_video_codec,
        video_length,
    )?;

    let images = details
        .as_ref()
        .and_then(|details| details.thumbnail.as_ref())
        .and_then(|list| {
            list.thumbnails
                .iter()
                .filter(|thumbnail| !thumbnail.url.is_empty())
                .max_by_key(|thumbnail| thumbnail.width.unwrap_or_default())
        })
        .map(|thumbnail| {
            vec![MediaImage {
                url: thumbnail.url.clone(),
                width: thumbnail.width,
                height: thumbnail.height,
            }]
        })
        .unwrap_or_default();

    let author = details.as_ref().and_then(|details| details.author.clone());
    Ok(PlaybackMedia {
        session_id: String::new(),
        streams: vec![PlaybackStream::inline_manifest(
            manifest,
            "application/dash+xml",
        )],
        stream_type: StreamType::Buffered,
        content_id: Some(video_id.to_string()),
        title: details.as_ref().and_then(|details| details.title.clone()),
        subtitle: author.clone(),
        artist: author,
        album_artist: None,
        album_name: None,
        track_number: None,
        disc_number: None,
        images,
        duration,
        autoplay: true,
        start_time: start_time.max(0.0),
        playback_rate: None,
        custom_data: None,
    })
}

/// A video codec family we can package into DASH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VideoCodec {
    Av1,
    Vp9,
    H264,
}

impl VideoCodec {
    /// The neutral capability token a player advertises.
    fn token(self) -> &'static str {
        match self {
            VideoCodec::Av1 => "av1",
            VideoCodec::Vp9 => "vp9",
            VideoCodec::H264 => "h264",
        }
    }

    fn from_codecs(codecs: &str) -> Option<Self> {
        if codecs.starts_with("av01") {
            Some(VideoCodec::Av1)
        } else if codecs.starts_with("vp9") || codecs.starts_with("vp09") {
            Some(VideoCodec::Vp9)
        } else if codecs.starts_with("avc1") {
            Some(VideoCodec::H264)
        } else {
            None
        }
    }
}

/// An audio codec family we can package into DASH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioCodec {
    Opus,
    Aac,
}

impl AudioCodec {
    fn token(self) -> &'static str {
        match self {
            AudioCodec::Opus => "opus",
            AudioCodec::Aac => "aac",
        }
    }

    fn from_codecs(codecs: &str) -> Option<Self> {
        if codecs.starts_with("opus") {
            Some(AudioCodec::Opus)
        } else if codecs.starts_with("mp4a") {
            Some(AudioCodec::Aac)
        } else {
            None
        }
    }
}

/// What a DASH `Representation` of either kind needs.
struct Stream<'a> {
    itag: u32,
    url: &'a str,
    codecs: &'a str,
    container: &'a str,
    bitrate: u64,
    init: (u64, u64),
    index: (u64, u64),
    duration: Option<f64>,
}

impl<'a> Stream<'a> {
    fn from_format(format: &'a AdaptiveFormat) -> Option<Self> {
        Some(Self {
            itag: format.itag?,
            url: format.url.as_deref()?,
            codecs: codecs_of(&format.mime_type)?,
            container: vibecast_sdk::base_mime(&format.mime_type),
            bitrate: format.bitrate.unwrap_or_default(),
            init: format.init_range.as_ref()?.parse()?,
            index: format.index_range.as_ref()?.parse()?,
            duration: parse_duration_ms(format.approx_duration_ms.as_deref()),
        })
    }
}

/// A validated video rendition ready to package as a DASH `Representation`.
struct VideoRep<'a> {
    stream: Stream<'a>,
    family: VideoCodec,
    hdr: bool,
    width: Option<u32>,
    height: Option<u32>,
    fps: Option<u32>,
    color: &'a ColorInfo,
}

fn parse_duration_ms(ms: Option<&str>) -> Option<f64> {
    ms?.trim()
        .parse::<f64>()
        .ok()
        .map(|millis| millis / 1000.0)
        .filter(|secs| secs.is_finite() && *secs > 0.0)
}

impl AdaptiveFormat {
    /// Its video codec, if it is a video format in one we can package.
    fn video_codec(&self) -> Option<VideoCodec> {
        vibecast_sdk::is_video_mime(&self.mime_type)
            .then(|| codecs_of(&self.mime_type))
            .flatten()
            .and_then(VideoCodec::from_codecs)
    }

    /// Its audio codec, if it is an audio format in one we can package.
    fn audio_codec(&self) -> Option<AudioCodec> {
        vibecast_sdk::is_audio_mime(&self.mime_type)
            .then(|| codecs_of(&self.mime_type))
            .flatten()
            .and_then(AudioCodec::from_codecs)
    }

    /// Whether the manifest for this player may include the format.
    fn is_playable_on(&self, capabilities: &PlayerCapabilities) -> bool {
        if let Some(codec) = self.audio_codec() {
            return capabilities.supports_audio_codec(codec.token())
                || needs_transcoding(capabilities);
        }
        !capabilities.is_audio_only()
            && self
                .video_codec()
                .is_some_and(|codec| capabilities.supports_video_codec(codec.token()))
            && self.within_resolution(capabilities)
            && self.within_frame_rate(capabilities)
            && hdr_token(&self.color_info)
                .is_none_or(|token| lists_token(&capabilities.hdr_formats, token))
    }

    /// Compares long side with long side and short with short, so a portrait
    /// video is capped like the same video in landscape.
    fn within_resolution(&self, capabilities: &PlayerCapabilities) -> bool {
        let sides = |a: u32, b: u32| (a.max(b), a.min(b));
        let (long, short) = sides(
            self.width.unwrap_or_default(),
            self.height.unwrap_or_default(),
        );
        let max = capabilities.max_resolution;
        let (max_long, max_short) = sides(max.width, max.height);
        long <= max_long && short <= max_short
    }

    /// The highest advertised frame rate is the cap: a player that lists 24, 30
    /// and 60 also plays 25 or 50.
    fn within_frame_rate(&self, capabilities: &PlayerCapabilities) -> bool {
        let max = capabilities.frame_rates.iter().max();
        max.is_none_or(|max| self.fps.unwrap_or_default() <= *max)
    }
}

/// Whether a player's capability list has `token`, compared as the SDK
/// compares codecs.
fn lists_token(list: &[String], token: &str) -> bool {
    list.iter()
        .any(|entry| entry.trim().eq_ignore_ascii_case(token))
}

/// An audio sink that decodes neither codec gets one all the same: a media
/// processor may transcode it (docs/architecture-plugins.md).
fn needs_transcoding(capabilities: &PlayerCapabilities) -> bool {
    capabilities.is_audio_only()
        && ![AudioCodec::Opus, AudioCodec::Aac]
            .iter()
            .any(|codec| capabilities.supports_audio_codec(codec.token()))
}

impl<'a> VideoRep<'a> {
    fn from_format(format: &'a AdaptiveFormat) -> Option<Self> {
        Some(Self {
            stream: Stream::from_format(format)?,
            family: format.video_codec()?,
            hdr: hdr_token(&format.color_info).is_some(),
            width: format.width,
            height: format.height,
            fps: format.fps,
            color: &format.color_info,
        })
    }

    fn pixels(&self) -> u64 {
        u64::from(self.width.unwrap_or_default()) * u64::from(self.height.unwrap_or_default())
    }
}

/// A validated audio rendition ready to package as a DASH `Representation`.
struct AudioRep<'a> {
    stream: Stream<'a>,
    codec: AudioCodec,
    sample_rate: Option<u32>,
    channels: u32,
    track_id: &'a str,
    language: String,
    label: String,
    kind: AudioKind,
    is_default: bool,
    /// Names the processing that sets it apart from the track's normal sound;
    /// empty for that one.
    variant: &'static str,
}

impl<'a> AudioRep<'a> {
    fn from_format(format: &'a AdaptiveFormat) -> Option<Self> {
        let tags = decode_xtags(format.xtags.as_deref());
        let track = format.audio_track.as_ref();
        let track_id = track
            .map(|track| track.id.as_str())
            .filter(|id| !id.is_empty())
            .unwrap_or("und");
        let language = tag_value(&tags, "lang")
            .and_then(normalize_language)
            .or_else(|| normalize_language(track_id.split('.').next().unwrap_or("")))
            .unwrap_or_else(|| "und".to_string());
        let kind = tag_value(&tags, "acont")
            .map(AudioKind::from_tag)
            .filter(|kind| *kind != AudioKind::Unspecified)
            .or_else(|| track.map(|track| AudioKind::from_label(&track.display_name)))
            .unwrap_or(AudioKind::Unspecified);
        let mut label = track
            .map(|track| track.display_name.trim())
            .unwrap_or("")
            .to_string();
        if label.is_empty() {
            label = language.clone();
        }
        let voice_boost = tag_value(&tags, "vb") == Some("1");
        let variant = match (format.is_drc, voice_boost) {
            (false, false) => "",
            (true, false) => " (DRC)",
            (false, true) => " (Voice boost)",
            (true, true) => " (DRC, voice boost)",
        };
        label.push_str(variant);

        Some(Self {
            stream: Stream::from_format(format)?,
            codec: format.audio_codec()?,
            sample_rate: format
                .audio_sample_rate
                .as_deref()
                .and_then(|rate| rate.parse().ok()),
            channels: format.audio_channels.unwrap_or(2),
            track_id,
            language,
            label,
            kind,
            is_default: track.is_some_and(|track| track.audio_is_default),
            variant,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioKind {
    Original,
    Dubbed,
    AutoDubbed,
    Descriptive,
    Secondary,
    Unspecified,
}

impl AudioKind {
    fn from_tag(value: &str) -> Self {
        match value {
            "original" => Self::Original,
            "dubbed" => Self::Dubbed,
            "dubbed-auto" => Self::AutoDubbed,
            "descriptive" => Self::Descriptive,
            "secondary" => Self::Secondary,
            _ => Self::Unspecified,
        }
    }

    fn from_label(value: &str) -> Self {
        let value = value.to_ascii_lowercase();
        if value.contains("audio description") || value.contains("descriptive") {
            Self::Descriptive
        } else if value.contains("auto-dubbed") || value.contains("auto dubbed") {
            Self::AutoDubbed
        } else if value.contains("dubbed") {
            Self::Dubbed
        } else if value.contains("original") {
            Self::Original
        } else {
            Self::Unspecified
        }
    }
}

struct AudioGroup<'a> {
    track_id: &'a str,
    language: String,
    label: String,
    kind: AudioKind,
    is_default: bool,
    variant: &'static str,
    reps: Vec<&'a AudioRep<'a>>,
}

fn decode_xtags(value: Option<&str>) -> Vec<XTag> {
    let Some(value) = value else {
        return Vec::new();
    };
    let decoded_value = Url::parse(&format!("https://invalid/?xtags={value}"))
        .ok()
        .and_then(|url| {
            url.query_pairs()
                .find(|(key, _)| key == "xtags")
                .map(|(_, value)| value.into_owned())
        })
        .unwrap_or_else(|| value.to_string());
    let bytes = URL_SAFE_NO_PAD
        .decode(decoded_value.as_bytes())
        .or_else(|_| URL_SAFE.decode(decoded_value.as_bytes()));
    bytes
        .ok()
        .and_then(|bytes| FormatXTags::decode(bytes.as_slice()).ok())
        .map(|tags| tags.values)
        .unwrap_or_default()
}

fn tag_value<'a>(tags: &'a [XTag], key: &str) -> Option<&'a str> {
    tags.iter()
        .find(|tag| tag.key.as_deref() == Some(key))
        .and_then(|tag| tag.value.as_deref())
}

fn normalize_language(value: &str) -> Option<String> {
    let value = value.trim().replace('_', "-");
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return None;
    }
    Some(value)
}

fn codecs_of(mime: &str) -> Option<&str> {
    let start = mime.find("codecs=\"")? + "codecs=\"".len();
    let rest = &mime[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// The neutral HDR capability token for a rendition's transfer function, or
/// `None` for SDR.
fn hdr_token(color: &ColorInfo) -> Option<&'static str> {
    match cicp_transfer(color)? {
        CICP_PQ => Some("hdr10"),
        CICP_HLG => Some("hlg"),
        _ => None,
    }
}

/// Select renditions from what the player advertises and the preferred video
/// codec, and package them into a static on-demand DASH manifest. Returns the
/// manifest plus the media duration: the longest selected video rendition, or
/// for an audio-only sink the longest of all formats; `video_length` when those
/// state none.
fn build_dash_manifest(
    formats: &[AdaptiveFormat],
    caption_tracks: &[CaptionTrack],
    capabilities: &PlayerCapabilities,
    preferred_video_codec: PreferredVideoCodec,
    video_length: Option<f64>,
) -> Result<(String, Option<f64>), ResolveError> {
    let playable = || {
        formats
            .iter()
            .filter(|format| format.is_playable_on(capabilities))
    };
    let mut video_reps: Vec<&VideoRep> = Vec::new();
    let videos: Vec<VideoRep>;
    if !capabilities.is_audio_only() {
        videos = playable().filter_map(VideoRep::from_format).collect();

        let preference = match preferred_video_codec {
            PreferredVideoCodec::Auto | PreferredVideoCodec::Av1 => {
                [VideoCodec::Av1, VideoCodec::Vp9, VideoCodec::H264]
            }
            PreferredVideoCodec::Vp9 => [VideoCodec::Vp9, VideoCodec::Av1, VideoCodec::H264],
            PreferredVideoCodec::H264 => [VideoCodec::H264, VideoCodec::Av1, VideoCodec::Vp9],
        };
        // The renditions of one family to package: HDR ones if there are any,
        // never mixed with SDR in one AdaptationSet.
        let select = |codec: VideoCodec| -> Vec<&VideoRep> {
            let family = || videos.iter().filter(move |rep| rep.family == codec);
            let use_hdr = family().any(|rep| rep.hdr);
            family().filter(|rep| rep.hdr == use_hdr).collect()
        };
        let mut families = preference.into_iter().filter_map(|codec| {
            let reps = select(codec);
            let reach = reps.iter().map(|rep| rep.pixels()).max()?;
            let hdr = reps[0].hdr;
            Some((reps, (reach, hdr)))
        });
        // With no codec asked for, the family that reaches the highest
        // resolution wins, then one in HDR.
        (video_reps, _) = if preferred_video_codec == PreferredVideoCodec::Auto {
            families.reduce(|best, next| if next.1 > best.1 { next } else { best })
        } else {
            families.next()
        }
        .ok_or(ResolveError::NoCompatibleStream)?;
        // Keep only the first rendition's container: an AdaptationSet has one
        // `mimeType`.
        if let Some(&first) = video_reps.first() {
            video_reps.retain(|rep| rep.stream.container == first.stream.container);
        }
        video_reps.sort_by_key(|rep| rep.stream.bitrate);
    }

    // Keep each logical YouTube audio track separate. Codec selection happens
    // per track so a language available only as AAC is not hidden by another
    // language that also offers Opus.
    let audio_all: Vec<AudioRep> = playable().filter_map(AudioRep::from_format).collect();
    let mut audio_groups: Vec<AudioGroup<'_>> = Vec::new();
    for rep in &audio_all {
        let existing = audio_groups.iter_mut().find(|group| {
            group.track_id == rep.track_id && group.kind == rep.kind && group.variant == rep.variant
        });
        if let Some(group) = existing {
            group.is_default |= rep.is_default;
            group.reps.push(rep);
        } else {
            audio_groups.push(AudioGroup {
                track_id: rep.track_id,
                language: rep.language.clone(),
                label: rep.label.clone(),
                kind: rep.kind,
                is_default: rep.is_default,
                variant: rep.variant,
                reps: vec![rep],
            });
        }
    }
    let preferred_codec = if needs_transcoding(capabilities) {
        AudioCodec::Aac
    } else {
        AudioCodec::Opus
    };
    for group in &mut audio_groups {
        if group.reps.iter().any(|rep| rep.codec == preferred_codec) {
            group.reps.retain(|rep| rep.codec == preferred_codec);
        }
        let container = group.reps[0].stream.container;
        group.reps.retain(|rep| rep.stream.container == container);
        group.reps.sort_by_key(|rep| rep.stream.bitrate);
    }
    // Audio that was listed for this player but came without a usable URL is
    // a broken response: neither a silent video nor, when it was the default
    // track, one to play in another language.
    let audio_lost = playable()
        .filter(|format| format.url.is_none() && format.audio_codec().is_some())
        .any(|format| {
            let default = format
                .audio_track
                .as_ref()
                .is_some_and(|track| track.audio_is_default);
            audio_groups.is_empty()
                || (default && !audio_groups.iter().any(|group| group.is_default))
        });
    if audio_lost || (audio_groups.is_empty() && video_reps.is_empty()) {
        return Err(ResolveError::NoCompatibleStream);
    }
    if audio_groups.is_empty()
        && formats
            .iter()
            .any(|format| vibecast_sdk::is_audio_mime(&format.mime_type))
    {
        tracing::warn!("the player supports none of the video's audio codecs; playing it silently");
    }
    let main_audio = audio_groups
        .iter()
        .position(|group| group.is_default && group.variant.is_empty())
        .or_else(|| audio_groups.iter().position(|group| group.is_default))
        .or_else(|| {
            audio_groups
                .iter()
                .position(|group| group.kind == AudioKind::Original && group.variant.is_empty())
        })
        .or_else(|| {
            audio_groups
                .iter()
                .position(|group| group.variant.is_empty())
        })
        .or_else(|| (!audio_groups.is_empty()).then_some(0));
    let caption_tracks = if lists_token(&capabilities.subtitle_formats, "vtt") {
        caption_tracks
    } else {
        &[]
    };

    let duration = if !video_reps.is_empty() {
        video_reps
            .iter()
            .filter_map(|rep| rep.stream.duration)
            .reduce(f64::max)
    } else {
        audio_groups
            .iter()
            .flat_map(|group| &group.reps)
            .filter_map(|rep| rep.stream.duration)
            .chain(
                formats
                    .iter()
                    .filter_map(|format| parse_duration_ms(format.approx_duration_ms.as_deref())),
            )
            .reduce(f64::max)
    }
    .or(video_length);

    Ok((
        render_mpd(
            &video_reps,
            &audio_groups,
            main_audio,
            caption_tracks,
            duration,
        ),
        duration,
    ))
}

/// CICP code points of the two HDR transfer functions.
const CICP_PQ: u8 = 16;
const CICP_HLG: u8 = 18;

/// The CICP transfer characteristics of a rendition's `colorInfo`.
fn cicp_transfer(color: &ColorInfo) -> Option<u8> {
    match color.transfer.as_str() {
        "COLOR_TRANSFER_CHARACTERISTICS_SMPTEST2084" => Some(CICP_PQ),
        "COLOR_TRANSFER_CHARACTERISTICS_ARIB_STD_B67" => Some(CICP_HLG),
        "COLOR_TRANSFER_CHARACTERISTICS_BT709" => Some(1),
        _ => None,
    }
}

/// CICP colour-signaling integers (ISO/IEC 23001-8) for a rendition's
/// `colorInfo`, or `None` when any component is unrecognized.
fn cicp(color: &ColorInfo) -> Option<(u8, u8, u8)> {
    let primaries = match color.primaries.as_str() {
        "COLOR_PRIMARIES_BT2020" => 9,
        "COLOR_PRIMARIES_BT709" => 1,
        _ => return None,
    };
    let transfer = cicp_transfer(color)?;
    let matrix = match color.matrix.as_str() {
        "COLOR_MATRIX_COEFFICIENTS_BT2020_NCL" => 9,
        "COLOR_MATRIX_COEFFICIENTS_BT709" => 1,
        _ => return None,
    };
    Some((primaries, transfer, matrix))
}

/// Escapes text for XML and drops the characters XML 1.0 does not allow.
fn xml_escape(text: &str) -> String {
    let allowed =
        |c: &char| matches!(c, '\t' | '\n' | '\r' | ' '..='\u{fffd}' | '\u{10000}'..='\u{10ffff}');
    text.chars()
        .filter(allowed)
        .collect::<String>()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn xml_escape_attr(text: &str) -> String {
    xml_escape(text)
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Writes a `Representation`. `attributes` and `children` are the already
/// escaped XML that only a video or only an audio one has; `id` must be unique
/// in the manifest.
fn write_representation(
    out: &mut String,
    id: &str,
    stream: &Stream<'_>,
    attributes: &str,
    children: &str,
) {
    use std::fmt::Write as _;

    let _ = writeln!(
        out,
        "<Representation id=\"{id}\" codecs=\"{}\" bandwidth=\"{}\"{attributes}>",
        xml_escape_attr(stream.codecs),
        stream.bitrate
    );
    out.push_str(children);
    let _ = writeln!(out, "<BaseURL>{}</BaseURL>", xml_escape(stream.url));
    let _ = writeln!(
        out,
        "<SegmentBase indexRange=\"{}-{}\"><Initialization range=\"{}-{}\"/></SegmentBase>",
        stream.index.0, stream.index.1, stream.init.0, stream.init.1
    );
    out.push_str("</Representation>\n");
}

fn render_mpd(
    video_reps: &[&VideoRep],
    audio_groups: &[AudioGroup<'_>],
    main_audio: Option<usize>,
    caption_tracks: &[CaptionTrack],
    duration: Option<f64>,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\" \
profiles=\"urn:mpeg:dash:profile:full:2011\" type=\"static\" minBufferTime=\"PT1.5S\"",
    );
    // Left out when unknown: a zero would declare an empty presentation.
    if let Some(duration) = duration {
        let _ = write!(out, " mediaPresentationDuration=\"PT{duration:.3}S\"");
    }
    out.push_str(">\n");
    out.push_str("<Period>\n");

    if !video_reps.is_empty() {
        let _ = writeln!(
            out,
            "<AdaptationSet id=\"video\" contentType=\"video\" mimeType=\"{}\" \
subsegmentAlignment=\"true\" startWithSAP=\"1\">",
            xml_escape_attr(video_reps[0].stream.container)
        );
        out.push_str("<Role schemeIdUri=\"urn:mpeg:dash:role:2011\" value=\"main\"/>\n");
        if video_reps[0].hdr {
            if let Some((primaries, transfer, matrix)) = cicp(video_reps[0].color) {
                let _ = writeln!(
                    out,
                    "<SupplementalProperty schemeIdUri=\"urn:mpeg:mpegB:cicp:ColourPrimaries\" value=\"{primaries}\"/>"
                );
                let _ = writeln!(
                    out,
                    "<SupplementalProperty schemeIdUri=\"urn:mpeg:mpegB:cicp:TransferCharacteristics\" value=\"{transfer}\"/>"
                );
                let _ = writeln!(
                    out,
                    "<SupplementalProperty schemeIdUri=\"urn:mpeg:mpegB:cicp:MatrixCoefficients\" value=\"{matrix}\"/>"
                );
            }
        }
        for (position, rep) in video_reps.iter().enumerate() {
            let mut attributes = String::new();
            if let Some(width) = rep.width {
                let _ = write!(attributes, " width=\"{width}\"");
            }
            if let Some(height) = rep.height {
                let _ = write!(attributes, " height=\"{height}\"");
            }
            if let Some(fps) = rep.fps {
                let _ = write!(attributes, " frameRate=\"{fps}\"");
            }
            let id = format!("video-{position}-{}", rep.stream.itag);
            write_representation(&mut out, &id, &rep.stream, &attributes, "");
        }
        out.push_str("</AdaptationSet>\n");
    }

    for (index, group) in audio_groups.iter().enumerate() {
        let first = group.reps[0];
        let _ = writeln!(
            out,
            "<AdaptationSet id=\"audio-{index}\" contentType=\"audio\" mimeType=\"{}\" lang=\"{}\" startWithSAP=\"1\">",
            xml_escape_attr(first.stream.container),
            xml_escape_attr(&group.language),
        );
        let _ = writeln!(out, "<Label>{}</Label>", xml_escape(&group.label));
        let role = if main_audio == Some(index) {
            "main"
        } else {
            match group.kind {
                AudioKind::Dubbed | AudioKind::AutoDubbed => "dub",
                _ => "alternate",
            }
        };
        let _ = writeln!(
            out,
            "<Role schemeIdUri=\"urn:mpeg:dash:role:2011\" value=\"{role}\"/>"
        );
        if group.kind == AudioKind::Descriptive {
            out.push_str(
                "<Accessibility schemeIdUri=\"urn:tva:metadata:cs:AudioPurposeCS:2007\" value=\"1\"/>\n",
            );
        }
        for (position, rep) in group.reps.iter().enumerate() {
            let rate = rep
                .sample_rate
                .map(|rate| format!(" audioSamplingRate=\"{rate}\""))
                .unwrap_or_default();
            let channels = format!(
                "<AudioChannelConfiguration \
schemeIdUri=\"urn:mpeg:dash:23003:3:audio_channel_configuration:2011\" value=\"{}\"/>\n",
                rep.channels
            );
            let id = format!("audio-{index}-{position}-{}", rep.stream.itag);
            write_representation(&mut out, &id, &rep.stream, &rate, &channels);
        }
        out.push_str("</AdaptationSet>\n");
    }

    for (index, track) in caption_tracks.iter().enumerate() {
        let Ok(mut url) = validate_outbound_url(&track.base_url, false) else {
            continue;
        };
        let query: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(key, _)| key != "fmt")
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        url.query_pairs_mut()
            .clear()
            .extend_pairs(query)
            .append_pair("fmt", "vtt");
        let language = normalize_language(&track.language_code).unwrap_or_else(|| "und".into());
        let label = track.name.value();
        let role = if track.kind == "asr" {
            "caption"
        } else {
            "subtitle"
        };
        let _ = writeln!(
            out,
            "<AdaptationSet id=\"text-{index}\" contentType=\"text\" mimeType=\"text/vtt\" lang=\"{}\">",
            xml_escape_attr(&language),
        );
        let _ = writeln!(
            out,
            "<Label>{}</Label>",
            xml_escape(if label.is_empty() { &language } else { &label })
        );
        let _ = writeln!(
            out,
            "<Role schemeIdUri=\"urn:mpeg:dash:role:2011\" value=\"{role}\"/>"
        );
        let _ = writeln!(
            out,
            "<Representation id=\"text-{index}-{}\" bandwidth=\"256\" mimeType=\"text/vtt\">",
            xml_escape_attr(&track.vss_id)
        );
        let _ = writeln!(out, "<BaseURL>{}</BaseURL>", xml_escape(url.as_str()));
        out.push_str("</Representation>\n</AdaptationSet>\n");
    }

    out.push_str("</Period>\n</MPD>\n");
    out
}

pub(crate) fn extract_video_id(content_id: &str) -> Option<String> {
    let candidate = content_id.trim();
    if valid_video_id(candidate) {
        return Some(candidate.to_string());
    }

    let url = Url::parse(candidate).ok()?;
    let host = url.host_str()?.trim_start_matches("www.");
    let id = if host == "youtu.be" {
        url.path_segments()?.next().map(str::to_string)
    } else if matches!(host, "youtube.com" | "m.youtube.com" | "music.youtube.com") {
        if url.path() == "/watch" {
            url.query_pairs()
                .find_map(|(key, value)| (key == "v").then(|| value.into_owned()))
                .as_deref()
                .map(str::to_string)
        } else {
            let mut segments = url.path_segments()?;
            match segments.next() {
                Some("embed" | "shorts" | "live") => segments.next().map(str::to_string),
                _ => None,
            }
        }
    } else {
        None
    }?;

    valid_video_id(&id).then_some(id)
}

pub(crate) fn valid_video_id(value: &str) -> bool {
    value.len() == 11
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::tests::SYNTHETIC_PLAYER;
    use wiremock::matchers::{body_partial_json, header, header_regex, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::player::tests::{tv_page, tv_page_mock, PLAYER_PATH};

    fn player_js_mock(response: ResponseTemplate) -> Mock {
        crate::player::tests::player_js_mock(PLAYER_PATH, response)
    }

    /// Serves the TV page and the synthetic player JavaScript, each expected
    /// to be fetched exactly once.
    async fn mount_tv(server: &MockServer, visitor_data: Option<&str>) {
        tv_page_mock(visitor_data).expect(1).mount(server).await;
        player_js_mock(ResponseTemplate::new(200).set_body_string(SYNTHETIC_PLAYER))
            .expect(1)
            .mount(server)
            .await;
    }

    /// Answers player requests with one Opus stream, plus `extra` fields.
    async fn mount_playable(server: &MockServer, extra: serde_json::Value) {
        let mut response = serde_json::json!({
            "playabilityStatus": {"status": "OK"},
            "streamingData": {"adaptiveFormats": [{
                "itag": 251, "mimeType": "audio/webm; codecs=\"opus\"",
                "url": "https://media.example/opus?itag=251&n=xyz",
                "bitrate": 130000,
                "initRange": {"start": "0", "end": "258"},
                "indexRange": {"start": "259", "end": "629"},
                "audioSampleRate": "48000", "audioChannels": 2
            }]}
        });
        response
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Mock::given(method("POST"))
            .and(path("/youtubei/v1/player"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(server)
            .await;
    }

    fn audio_sink(codecs: &[&str]) -> PlayerCapabilities {
        let mut capabilities = caps(&[], codecs, &[], (0, 0));
        capabilities.sink_kind = vibecast_sdk::SinkKind::Audio;
        capabilities
    }

    fn audio_caps() -> PlayerCapabilities {
        audio_sink(&["opus"])
    }

    /// The manifest's AdaptationSet that contains `text`.
    fn adaptation_set<'a>(mpd: &'a str, text: &str) -> &'a str {
        mpd.split("<AdaptationSet")
            .find(|set| set.contains(text))
            .unwrap_or_else(|| panic!("no {text} in {mpd}"))
    }

    async fn resolve_audio(resolver: &Resolver) -> Result<PlaybackMedia, ResolveError> {
        resolver
            .resolve(
                "dQw4w9WgXcQ",
                0.0,
                &audio_caps(),
                PreferredVideoCodec::Auto,
                None,
            )
            .await
    }

    #[test]
    fn extracts_supported_video_id_forms() {
        for value in [
            "dQw4w9WgXcQ",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42",
            "https://youtu.be/dQw4w9WgXcQ?si=test",
            "https://youtube.com/shorts/dQw4w9WgXcQ",
            "https://youtube.com/embed/dQw4w9WgXcQ",
            "https://music.youtube.com/watch?v=dQw4w9WgXcQ&list=RDAMVM",
        ] {
            assert_eq!(extract_video_id(value).as_deref(), Some("dQw4w9WgXcQ"));
        }
        assert_eq!(extract_video_id("https://example.com/dQw4w9WgXcQ"), None);
        assert_eq!(extract_video_id("too-short"), None);
    }

    use vibecast_sdk::{Resolution, StreamSource};

    /// A representative `adaptiveFormats` array: AV1/VP9/H.264 SDR ladders, a
    /// VP9 HDR (BT.2020/PQ) rendition, plus Opus and AAC audio.
    fn adaptive_formats() -> serde_json::Value {
        serde_json::json!([
            {
                "itag": 401, "mimeType": "video/mp4; codecs=\"av01.0.12M.08\"",
                "url": "https://media.example/av1-2160", "bitrate": 17000000,
                "width": 3840, "height": 2160, "fps": 25,
                "initRange": {"start": "0", "end": "700"},
                "indexRange": {"start": "701", "end": "1188"},
                "colorInfo": {"primaries": "COLOR_PRIMARIES_BT709",
                    "transferCharacteristics": "COLOR_TRANSFER_CHARACTERISTICS_BT709",
                    "matrixCoefficients": "COLOR_MATRIX_COEFFICIENTS_BT709"},
                "approxDurationMs": "213040"
            },
            {
                "itag": 313, "mimeType": "video/webm; codecs=\"vp9\"",
                "url": "https://media.example/vp9-2160", "bitrate": 18000000,
                "width": 3840, "height": 2160, "fps": 25,
                "initRange": {"start": "0", "end": "220"},
                "indexRange": {"start": "221", "end": "893"},
                "colorInfo": {"transferCharacteristics": "COLOR_TRANSFER_CHARACTERISTICS_BT709"},
                "approxDurationMs": "213040"
            },
            {
                "itag": 248, "mimeType": "video/webm; codecs=\"vp9\"",
                "url": "https://media.example/vp9-1080", "bitrate": 3000000,
                "width": 1920, "height": 1080, "fps": 25,
                "initRange": {"start": "0", "end": "219"},
                "indexRange": {"start": "220", "end": "889"},
                "approxDurationMs": "213040"
            },
            {
                "itag": 337, "mimeType": "video/webm; codecs=\"vp09.02.51.10.01.09.16.09.00\"",
                "url": "https://media.example/vp9-hdr-2160", "bitrate": 20000000,
                "width": 3840, "height": 2160, "fps": 25,
                "initRange": {"start": "0", "end": "221"},
                "indexRange": {"start": "222", "end": "900"},
                "colorInfo": {"primaries": "COLOR_PRIMARIES_BT2020",
                    "transferCharacteristics": "COLOR_TRANSFER_CHARACTERISTICS_SMPTEST2084",
                    "matrixCoefficients": "COLOR_MATRIX_COEFFICIENTS_BT2020_NCL"},
                "approxDurationMs": "213040"
            },
            {
                "itag": 137, "mimeType": "video/mp4; codecs=\"avc1.640028\"",
                "url": "https://media.example/avc-1080", "bitrate": 4000000,
                "width": 1920, "height": 1080, "fps": 25,
                "initRange": {"start": "0", "end": "741"},
                "indexRange": {"start": "742", "end": "1229"},
                "approxDurationMs": "213040"
            },
            {
                "itag": 136, "mimeType": "video/mp4; codecs=\"avc1.4d401f\"",
                "url": "https://media.example/avc-720", "bitrate": 2000000,
                "width": 1280, "height": 720, "fps": 25,
                "initRange": {"start": "0", "end": "740"},
                "indexRange": {"start": "741", "end": "1200"},
                "approxDurationMs": "213040"
            },
            {
                "itag": 251, "mimeType": "audio/webm; codecs=\"opus\"",
                "url": "https://media.example/opus", "bitrate": 130000,
                "initRange": {"start": "0", "end": "258"},
                "indexRange": {"start": "259", "end": "629"},
                "audioSampleRate": "48000", "audioChannels": 2
            },
            {
                "itag": 140, "mimeType": "audio/mp4; codecs=\"mp4a.40.2\"",
                "url": "https://media.example/aac", "bitrate": 128000,
                "initRange": {"start": "0", "end": "722"},
                "indexRange": {"start": "723", "end": "1018"},
                "audioSampleRate": "44100", "audioChannels": 2
            }
        ])
    }

    fn formats() -> Vec<AdaptiveFormat> {
        serde_json::from_value(adaptive_formats()).unwrap()
    }

    fn encoded_xtags(values: &[(&str, &str)]) -> String {
        URL_SAFE_NO_PAD.encode(
            FormatXTags {
                values: values
                    .iter()
                    .map(|(key, value)| XTag {
                        key: Some((*key).to_string()),
                        value: Some((*value).to_string()),
                    })
                    .collect(),
            }
            .encode_to_vec(),
        )
    }

    fn multilingual_formats() -> Vec<AdaptiveFormat> {
        serde_json::from_value(serde_json::json!([
            {
                "itag": 137, "mimeType": "video/mp4; codecs=\"avc1.640028\"",
                "url": "https://media.example/video-1080", "bitrate": 4000000,
                "width": 1920, "height": 1080, "fps": 30,
                "initRange": {"start": "0", "end": "700"},
                "indexRange": {"start": "701", "end": "1200"},
                "approxDurationMs": "10000"
            },
            {
                "itag": 136, "mimeType": "video/mp4; codecs=\"avc1.4d401f\"",
                "url": "https://media.example/video-720", "bitrate": 2000000,
                "width": 1280, "height": 720, "fps": 30,
                "initRange": {"start": "0", "end": "700"},
                "indexRange": {"start": "701", "end": "1200"},
                "approxDurationMs": "10000"
            },
            {
                "itag": 251, "mimeType": "audio/webm; codecs=\"opus\"",
                "url": "https://media.example/en-opus-high", "bitrate": 130000,
                "initRange": {"start": "0", "end": "258"},
                "indexRange": {"start": "259", "end": "629"},
                "audioSampleRate": "48000", "audioChannels": 2,
                "audioTrack": {"id": "en.4", "displayName": "English (Original)",
                    "audioIsDefault": true},
                "xtags": encoded_xtags(&[("lang", "en"), ("acont", "original")])
            },
            {
                "itag": 250, "mimeType": "audio/webm; codecs=\"opus\"",
                "url": "https://media.example/en-opus-low", "bitrate": 70000,
                "initRange": {"start": "0", "end": "258"},
                "indexRange": {"start": "259", "end": "629"},
                "audioSampleRate": "48000", "audioChannels": 2,
                "audioTrack": {"id": "en.4", "displayName": "English (Original)",
                    "audioIsDefault": true},
                "xtags": encoded_xtags(&[("lang", "en"), ("acont", "original")])
            },
            {
                "itag": 140, "mimeType": "audio/mp4; codecs=\"mp4a.40.2\"",
                "url": "https://media.example/en-aac", "bitrate": 128000,
                "initRange": {"start": "0", "end": "722"},
                "indexRange": {"start": "723", "end": "1018"},
                "audioSampleRate": "44100", "audioChannels": 2,
                "audioTrack": {"id": "en.4", "displayName": "English (Original)",
                    "audioIsDefault": true},
                "xtags": encoded_xtags(&[("lang", "en"), ("acont", "original")])
            },
            {
                "itag": 140, "mimeType": "audio/mp4; codecs=\"mp4a.40.2\"",
                "url": "https://media.example/es-aac", "bitrate": 128000,
                "initRange": {"start": "0", "end": "722"},
                "indexRange": {"start": "723", "end": "1018"},
                "audioSampleRate": "44100", "audioChannels": 2,
                "audioTrack": {"id": "es.3", "displayName": "Spanish (Dubbed)"},
                "xtags": encoded_xtags(&[("lang", "es"), ("acont", "dubbed")])
            },
            {
                "itag": 140, "mimeType": "audio/mp4; codecs=\"mp4a.40.2\"",
                "url": "https://media.example/en-description", "bitrate": 128000,
                "initRange": {"start": "0", "end": "722"},
                "indexRange": {"start": "723", "end": "1018"},
                "audioSampleRate": "44100", "audioChannels": 2,
                "audioTrack": {"id": "en.5", "displayName": "English description"},
                "xtags": encoded_xtags(&[("lang", "en"), ("acont", "descriptive")])
            },
            {
                "itag": 250, "mimeType": "audio/webm; codecs=\"opus\"",
                "url": "https://media.example/en-drc", "bitrate": 70000,
                "initRange": {"start": "0", "end": "258"},
                "indexRange": {"start": "259", "end": "629"},
                "audioSampleRate": "48000", "audioChannels": 2, "isDrc": true,
                "audioTrack": {"id": "en.4", "displayName": "English (Original)"},
                "xtags": encoded_xtags(&[("lang", "en"), ("acont", "original")])
            }
        ]))
        .unwrap()
    }

    fn caption_tracks() -> Vec<CaptionTrack> {
        serde_json::from_value(serde_json::json!([
            {
                "baseUrl": "https://subs.example/en?sig=a&fmt=json3",
                "languageCode": "en", "vssId": ".en",
                "name": {"simpleText": "English"}
            },
            {
                "baseUrl": "https://subs.example/sv?sig=b",
                "languageCode": "sv", "vssId": "a.sv", "kind": "asr",
                "name": {"runs": [{"text": "Swedish"}, {"text": " (auto-generated)"}]}
            }
        ]))
        .unwrap()
    }

    fn caps(video: &[&str], audio: &[&str], hdr: &[&str], max: (u32, u32)) -> PlayerCapabilities {
        PlayerCapabilities {
            video_codecs: video.iter().map(|s| s.to_string()).collect(),
            audio_codecs: audio.iter().map(|s| s.to_string()).collect(),
            hdr_formats: hdr.iter().map(|s| s.to_string()).collect(),
            max_resolution: Resolution::new(max.0, max.1),
            ..PlayerCapabilities::default()
        }
    }

    fn build(caps: &PlayerCapabilities) -> String {
        build_with_preference(caps, PreferredVideoCodec::Auto)
    }

    fn build_with_preference(
        caps: &PlayerCapabilities,
        preferred_video_codec: PreferredVideoCodec,
    ) -> String {
        build_dash_manifest(&formats(), &[], caps, preferred_video_codec, None)
            .unwrap()
            .0
    }

    #[test]
    fn prefers_av1_then_opus_when_advertised() {
        let mpd = build(&caps(
            &["av1", "vp9", "h264"],
            &["opus", "aac"],
            &[],
            (3840, 2160),
        ));
        assert!(mpd.contains("codecs=\"av01.0.12M.08\""));
        assert!(mpd.contains("mimeType=\"video/mp4\""));
        // The audio set is Opus, not AAC.
        assert!(mpd.contains("codecs=\"opus\""));
        assert!(!mpd.contains("mp4a.40.2"));
        // Other video families are excluded.
        assert!(!mpd.contains("vp9"));
        assert!(!mpd.contains("avc1"));
    }

    #[test]
    fn prefers_vp9_over_h264_when_no_av1() {
        let mpd = build(&caps(&["vp9", "h264"], &["aac"], &[], (3840, 2160)));
        assert!(mpd.contains("codecs=\"vp9\""));
        assert!(mpd.contains("mimeType=\"video/webm\""));
        assert!(mpd.contains("codecs=\"mp4a.40.2\""));
        assert!(!mpd.contains("av01"));
        assert!(!mpd.contains("avc1"));
    }

    #[test]
    fn honors_vp9_and_h264_preferences() {
        let capabilities = caps(&["av1", "vp9", "h264"], &["aac"], &[], (3840, 2160));

        let vp9 = build_with_preference(&capabilities, PreferredVideoCodec::Vp9);
        assert!(vp9.contains("codecs=\"vp9\""));
        assert!(!vp9.contains("av01"));
        assert!(!vp9.contains("avc1"));

        let h264 = build_with_preference(&capabilities, PreferredVideoCodec::H264);
        assert!(h264.contains("codecs=\"avc1.640028\""));
        assert!(!h264.contains("av01"));
        assert!(!h264.contains("vp9"));
    }

    #[test]
    fn unavailable_preference_falls_back_in_declared_order() {
        let capabilities = caps(&["av1", "h264"], &["aac"], &[], (3840, 2160));
        let mpd = build_with_preference(&capabilities, PreferredVideoCodec::Vp9);

        assert!(mpd.contains("codecs=\"av01.0.12M.08\""));
        assert!(!mpd.contains("avc1"));
    }

    #[test]
    fn preferred_family_with_only_incompatible_hdr_falls_back() {
        let mut formats = formats();
        formats.retain(|format| !matches!(format.itag, Some(313 | 248)));

        for hdr_formats in [&[][..], &["hlg"][..]] {
            let mpd = build_dash_manifest(
                &formats,
                &[],
                &caps(&["vp9", "av1", "h264"], &["aac"], hdr_formats, (3840, 2160)),
                PreferredVideoCodec::Vp9,
                None,
            )
            .unwrap()
            .0;

            assert!(mpd.contains("codecs=\"av01.0.12M.08\""));
            assert!(!mpd.contains("vp09.02.51.10.01.09.16.09.00"));
            assert!(!mpd.contains("avc1"));
        }
    }

    #[test]
    fn parses_codec_preferences_with_auto_fallback() {
        assert_eq!(
            PreferredVideoCodec::parse("auto"),
            PreferredVideoCodec::Auto
        );
        assert_eq!(PreferredVideoCodec::parse("av1"), PreferredVideoCodec::Av1);
        assert_eq!(PreferredVideoCodec::parse("vp9"), PreferredVideoCodec::Vp9);
        assert_eq!(
            PreferredVideoCodec::parse("h264"),
            PreferredVideoCodec::H264
        );
        assert_eq!(
            PreferredVideoCodec::parse("unexpected"),
            PreferredVideoCodec::Auto
        );
    }

    #[test]
    fn default_capabilities_pick_h264_and_cap_resolution() {
        // Default caps: h264/hevc, aac, SDR, 1080p.
        let mpd = build(&PlayerCapabilities::default());
        assert!(mpd.contains("codecs=\"avc1.640028\"")); // 1080p avc
        assert!(mpd.contains("codecs=\"avc1.4d401f\"")); // 720p avc
        assert!(mpd.contains("codecs=\"mp4a.40.2\""));
        // No UHD/other families, no HDR.
        assert!(!mpd.contains("av01"));
        assert!(!mpd.contains("vp9"));
        assert!(!mpd.contains("SupplementalProperty"));
    }

    #[test]
    fn resolution_cap_excludes_higher_renditions() {
        let mpd = build(&caps(&["h264"], &["aac"], &[], (1280, 720)));
        assert!(mpd.contains("https://media.example/avc-720"));
        assert!(!mpd.contains("avc-1080"));
    }

    #[test]
    fn hdr_selected_only_when_advertised_with_cicp() {
        let mpd = build(&caps(&["vp9"], &["opus"], &["hdr10"], (3840, 2160)));
        // The HDR (profile-2) rendition is chosen; SDR VP9 is excluded.
        assert!(mpd.contains("vp09.02.51.10.01.09.16.09.00"));
        assert!(mpd.contains("https://media.example/vp9-hdr-2160"));
        assert!(!mpd.contains("vp9-2160"));
        // PQ transfer characteristics signaled via CICP (value 16).
        assert!(mpd.contains("urn:mpeg:mpegB:cicp:TransferCharacteristics\" value=\"16\""));
        assert!(mpd.contains("urn:mpeg:mpegB:cicp:ColourPrimaries\" value=\"9\""));
    }

    #[test]
    fn sdr_selected_when_hdr_not_advertised() {
        let mpd = build(&caps(&["vp9"], &["opus"], &[], (3840, 2160)));
        assert!(mpd.contains("https://media.example/vp9-2160"));
        assert!(!mpd.contains("vp9-hdr-2160"));
        assert!(!mpd.contains("SupplementalProperty"));
    }

    #[test]
    fn unsupported_video_codec_yields_no_compatible_stream() {
        let result = build_dash_manifest(
            &formats(),
            &[],
            &caps(&["hevc"], &["aac"], &[], (3840, 2160)),
            PreferredVideoCodec::Auto,
            None,
        );
        assert!(matches!(result, Err(ResolveError::NoCompatibleStream)));
    }

    /// A format with the given itag, codecs and size; its URL names the codecs
    /// and size.
    fn video_format(itag: u32, codecs: &str, width: u32, height: u32) -> serde_json::Value {
        serde_json::json!({
            "itag": itag, "mimeType": format!("video/mp4; codecs=\"{codecs}\""),
            "url": format!("https://media.example/{codecs}-{width}x{height}"),
            "bitrate": u64::from(width) * u64::from(height),
            "width": width, "height": height, "fps": 30,
            "initRange": {"start": "0", "end": "700"},
            "indexRange": {"start": "701", "end": "1200"}
        })
    }

    fn build_from(
        formats: serde_json::Value,
        capabilities: &PlayerCapabilities,
        preference: PreferredVideoCodec,
    ) -> String {
        let formats: Vec<AdaptiveFormat> = serde_json::from_value(formats).unwrap();
        build_dash_manifest(&formats, &[], capabilities, preference, None)
            .unwrap()
            .0
    }

    #[test]
    fn portrait_and_landscape_are_capped_alike() {
        let portrait = serde_json::json!([
            video_format(137, "avc1.640028", 1080, 1920),
            video_format(136, "avc1.4d401f", 720, 1280),
            video_format(400, "avc1.640033", 1440, 2560),
        ]);
        let mpd = build_from(
            portrait,
            &caps(&["h264"], &["aac"], &[], (1920, 1080)),
            PreferredVideoCodec::Auto,
        );
        assert!(mpd.contains("1080x1920"));
        assert!(mpd.contains("720x1280"));
        assert!(!mpd.contains("1440x2560"));

        // A phone held upright reports a portrait screen.
        let landscape = serde_json::json!([
            video_format(134, "avc1.4d401e", 640, 360),
            video_format(136, "avc1.4d401f", 1280, 720),
        ]);
        let mpd = build_from(
            landscape,
            &caps(&["h264"], &["aac"], &[], (390, 844)),
            PreferredVideoCodec::Auto,
        );
        assert!(mpd.contains("640x360"));
        assert!(!mpd.contains("1280x720"));
    }

    #[test]
    fn automatic_codec_choice_prefers_the_higher_resolution() {
        let formats = serde_json::json!([
            video_format(399, "av01.0.08M.08", 1920, 1080),
            video_format(313, "vp9", 3840, 2160),
            video_format(248, "vp9", 1920, 1080),
        ]);
        let build = |max, preference| {
            build_from(
                formats.clone(),
                &caps(&["av1", "vp9"], &["aac"], &[], max),
                preference,
            )
        };
        assert!(build((3840, 2160), PreferredVideoCodec::Auto).contains("vp9-3840x2160"));
        // On a tie the family order decides.
        assert!(build((1920, 1080), PreferredVideoCodec::Auto).contains("av01"));
        // An explicit choice stands, whatever it reaches.
        assert!(build((3840, 2160), PreferredVideoCodec::Av1).contains("av01"));
    }

    #[test]
    fn automatic_codec_choice_prefers_hdr_at_the_same_resolution() {
        // The fixture has 2160p in SDR AV1, SDR VP9 and HDR VP9.
        let capabilities = |hdr| caps(&["av1", "vp9"], &["opus"], hdr, (3840, 2160));
        assert!(build(&capabilities(&["hdr10"])).contains("https://media.example/vp9-hdr-2160"));
        assert!(build(&capabilities(&[])).contains("https://media.example/av1-2160"));
    }

    #[test]
    fn a_video_whose_audio_lost_its_urls_is_not_played_silently() {
        let build = |audio: Option<serde_json::Value>| {
            let mut formats = vec![video_format(136, "avc1.4d401f", 1280, 720)];
            formats.extend(audio);
            let formats: Vec<AdaptiveFormat> =
                serde_json::from_value(serde_json::Value::from(formats)).unwrap();
            build_dash_manifest(
                &formats,
                &[],
                &caps(&["h264"], &["aac"], &[], (1920, 1080)),
                PreferredVideoCodec::Auto,
                None,
            )
        };
        let audio = serde_json::json!({
            "itag": 140, "mimeType": "audio/mp4; codecs=\"mp4a.40.2\"",
            "initRange": {"start": "0", "end": "722"},
            "indexRange": {"start": "723", "end": "1018"}
        });
        assert!(matches!(
            build(Some(audio)),
            Err(ResolveError::NoCompatibleStream)
        ));
        // A video that never had audio plays.
        assert!(build(None).is_ok());
    }

    #[test]
    fn automatic_codec_choice_counts_only_the_renditions_it_would_package() {
        let mut hdr = video_format(335, "vp09.02.41.10", 1920, 1080);
        hdr["colorInfo"] = serde_json::json!({
            "transferCharacteristics": "COLOR_TRANSFER_CHARACTERISTICS_SMPTEST2084"
        });
        let formats = serde_json::json!([
            video_format(400, "av01.0.12M.08", 2560, 1440),
            video_format(313, "vp9", 3840, 2160),
            hdr
        ]);
        // VP9 would be HDR here, and that stops at 1080p.
        let mpd = build_from(
            formats,
            &caps(&["av1", "vp9"], &["aac"], &["hdr10"], (3840, 2160)),
            PreferredVideoCodec::Auto,
        );
        assert!(mpd.contains("2560x1440"));
        assert!(!mpd.contains("vp09"));
    }

    #[test]
    fn a_malformed_mime_type_only_drops_its_format() {
        let mut bad = video_format(1, "avc1.640028", 640, 360);
        bad["mimeType"] = "vide\u{f6}o/mp4; codecs=\"avc1\"".into();
        let mut worse = bad.clone();
        // Byte 6, the length of `video/`, falls inside the `\u{e9}`.
        worse["mimeType"] = "video\u{e9}/mp4".into();
        let mpd = build_from(
            serde_json::json!([bad, worse, video_format(136, "avc1.4d401f", 1280, 720)]),
            &caps(&["h264"], &["aac"], &[], (1920, 1080)),
            PreferredVideoCodec::Auto,
        );
        assert!(mpd.contains("1280x720"));
        assert!(!mpd.contains("640x360"));
    }

    #[test]
    fn a_drc_track_listed_first_is_not_the_main_track() {
        let audio = |url: &str, drc: bool| {
            serde_json::json!({
                "itag": 251, "mimeType": "audio/webm; codecs=\"opus\"",
                "url": url, "bitrate": 130000, "isDrc": drc,
                "initRange": {"start": "0", "end": "258"},
                "indexRange": {"start": "259", "end": "629"}
            })
        };
        let mpd = build_from(
            serde_json::json!([
                audio("https://media.example/drc", true),
                audio("https://media.example/normal", false)
            ]),
            &audio_caps(),
            PreferredVideoCodec::Auto,
        );
        let main = adaptation_set(&mpd, "value=\"main\"");
        assert!(main.contains("https://media.example/normal"), "{main}");
    }

    #[test]
    fn the_manifest_duration_falls_back_to_the_video_length() {
        let build = |details: serde_json::Value| {
            let response = serde_json::from_value(serde_json::json!({
                "streamingData": {"adaptiveFormats": [
                    video_format(136, "avc1.4d401f", 1280, 720)
                ]},
                "videoDetails": details,
            }))
            .unwrap();
            let media = playback_media(
                response,
                "dQw4w9WgXcQ",
                0.0,
                &PlayerCapabilities::default(),
                PreferredVideoCodec::Auto,
            )
            .unwrap();
            let StreamSource::InlineManifest(manifest) = &media.streams[0].source else {
                panic!("expected an inline manifest");
            };
            (manifest.clone(), media.duration)
        };
        let (mpd, duration) = build(serde_json::json!({"lengthSeconds": "213"}));
        assert_eq!(duration, Some(213.0));
        assert!(mpd.contains("mediaPresentationDuration=\"PT213.000S\""));

        for unknown in [
            serde_json::json!({}),
            serde_json::json!({"lengthSeconds": "0"}),
        ] {
            let (mpd, duration) = build(unknown);
            assert_eq!(duration, None);
            assert!(!mpd.contains("mediaPresentationDuration"));
        }
    }

    #[test]
    fn response_text_cannot_break_out_of_the_manifest() {
        let mut video = video_format(136, "avc1\u{1}<&'", 1280, 720);
        video["mimeType"] = "video/x\"y<; codecs=\"avc1'&<\u{1}\"".into();
        video["url"] = "https://media.example/v".into();
        let mut audio = opus_format(Some("https://media.example/a"));
        audio["audioSampleRate"] = "48000\"/><evil".into();
        audio["audioTrack"] = serde_json::json!({"id": "en.4", "displayName": "a\u{0}b\u{ffff}c<"});
        // A byte range that is not two numbers drops its format.
        let mut broken = opus_format(Some("https://media.example/broken"));
        broken["indexRange"] = serde_json::json!({"start": "0\"", "end": "5"});
        let mut partial = opus_format(Some("https://media.example/partial"));
        partial["initRange"] = serde_json::json!({"start": "0"});
        let mpd = build_from(
            serde_json::json!([video, audio, broken, partial]),
            &caps(&["h264"], &["opus"], &[], (1920, 1080)),
            PreferredVideoCodec::Auto,
        );
        assert!(mpd.contains("mimeType=\"video/x&quot;y&lt;\""), "{mpd}");
        assert!(mpd.contains("codecs=\"avc1&apos;&amp;&lt;\""), "{mpd}");
        assert!(mpd.contains("<Label>abc&lt;</Label>"), "{mpd}");
        assert!(!mpd.contains("evil"), "{mpd}");
        assert!(!mpd.contains("broken") && !mpd.contains("partial"), "{mpd}");
    }

    #[test]
    fn representation_ids_are_unique() {
        let mpd = build_dash_manifest(
            &multilingual_formats(),
            &[],
            &caps(&["h264"], &["aac"], &[], (1920, 1080)),
            PreferredVideoCodec::Auto,
            None,
        )
        .unwrap()
        .0;
        let ids: Vec<&str> = mpd
            .split("<Representation id=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .collect();
        let unique: std::collections::HashSet<_> = ids.iter().collect();
        assert!(ids.len() > 3);
        assert_eq!(unique.len(), ids.len(), "{ids:?}");
    }

    #[test]
    fn a_voice_boosted_rendition_is_a_track_of_its_own() {
        let mut boosted = opus_format(Some("https://media.example/boosted"));
        boosted["xtags"] = encoded_xtags(&[("vb", "1")]).into();
        let normal = opus_format(Some("https://media.example/normal"));
        let mpd = build_from(
            serde_json::json!([boosted, normal]),
            &audio_caps(),
            PreferredVideoCodec::Auto,
        );
        let main = adaptation_set(&mpd, "value=\"main\"");
        assert!(main.contains("https://media.example/normal"), "{mpd}");
        assert!(!main.contains("https://media.example/boosted"), "{mpd}");
        assert!(adaptation_set(&mpd, "(Voice boost)").contains("https://media.example/boosted"));
    }

    #[test]
    fn the_frame_rate_is_capped_at_what_the_player_advertises() {
        let mut fast = video_format(299, "avc1.64002a", 1920, 1080);
        fast["fps"] = 60.into();
        let formats = serde_json::json!([fast, video_format(136, "avc1.4d401f", 1280, 720)]);
        let build = |rates: &[u32]| {
            let mut capabilities = caps(&["h264"], &["aac"], &[], (1920, 1080));
            capabilities.frame_rates = rates.to_vec();
            build_from(formats.clone(), &capabilities, PreferredVideoCodec::Auto)
        };
        assert!(!build(&[24, 30]).contains("1920x1080"));
        assert!(build(&[24, 60]).contains("1920x1080"));
        // Nothing advertised, nothing to go by.
        assert!(build(&[]).contains("1920x1080"));
    }

    #[test]
    fn capability_tokens_match_in_any_case() {
        let mpd = build(&caps(&["vp9"], &["opus"], &["HDR10"], (3840, 2160)));
        assert!(mpd.contains("https://media.example/vp9-hdr-2160"));

        let mut capabilities = caps(&["h264"], &["aac"], &[], (1920, 1080));
        capabilities.subtitle_formats = vec!["VTT".into()];
        let (mpd, _) = build_dash_manifest(
            &formats(),
            &caption_tracks(),
            &capabilities,
            PreferredVideoCodec::Auto,
            None,
        )
        .unwrap();
        assert!(mpd.contains("contentType=\"text\""));
    }

    #[test]
    fn hlg_is_selected_and_signaled() {
        let mut hlg = video_format(337, "vp09.02.51.10", 3840, 2160);
        hlg["colorInfo"] = serde_json::json!({
            "primaries": "COLOR_PRIMARIES_BT2020",
            "transferCharacteristics": "COLOR_TRANSFER_CHARACTERISTICS_ARIB_STD_B67",
            "matrixCoefficients": "COLOR_MATRIX_COEFFICIENTS_BT2020_NCL"
        });
        let formats = serde_json::json!([hlg, video_format(313, "vp9", 3840, 2160)]);
        let build = |hdr: &[&str]| {
            let capabilities = caps(&["vp9"], &["opus"], hdr, (3840, 2160));
            build_from(formats.clone(), &capabilities, PreferredVideoCodec::Auto)
        };
        let mpd = build(&["hlg"]);
        assert!(mpd.contains("codecs=\"vp09.02.51.10\"") && !mpd.contains("codecs=\"vp9\""));
        assert!(mpd.contains("TransferCharacteristics\" value=\"18\""));
        assert!(!build(&["hdr10"]).contains("vp09"));
    }

    #[test]
    fn audio_tracks_without_xtags_are_told_apart_by_id_and_name() {
        let track = |id: &str, name: &str| {
            let mut format = opus_format(Some("https://media.example/a"));
            format["audioTrack"] = serde_json::json!({"id": id, "displayName": name});
            format
        };
        let mpd = build_from(
            serde_json::json!([
                track("en_US.4", "English (Original)"),
                track("es.3", "Spanish (Dubbed)"),
                track("fr.10", "French (auto-dubbed)"),
                track("en.5", "English audio description"),
            ]),
            &audio_caps(),
            PreferredVideoCodec::Auto,
        );
        for (name, lang, role) in [
            ("English (Original)", "en-US", "main"),
            ("Spanish (Dubbed)", "es", "dub"),
            ("French (auto-dubbed)", "fr", "dub"),
            ("English audio description", "en", "alternate"),
        ] {
            let set = adaptation_set(&mpd, &format!("<Label>{name}</Label>"));
            assert!(set.contains(&format!("lang=\"{lang}\"")), "{set}");
            assert!(set.contains(&format!("value=\"{role}\"")), "{set}");
            assert_eq!(set.contains("AudioPurposeCS"), role == "alternate", "{set}");
        }
    }

    #[test]
    fn another_language_does_not_stand_in_for_a_lost_default_track() {
        let track = |id: &str, default: bool, url: Option<&str>| {
            let mut format = opus_format(url);
            format["audioTrack"] = serde_json::json!({"id": id, "audioIsDefault": default});
            format
        };
        let build = |default_url| {
            let formats = serde_json::json!([
                track("en.4", true, default_url),
                track("es.3", false, Some("https://media.example/es")),
            ]);
            build_dash_manifest(
                &serde_json::from_value::<Vec<AdaptiveFormat>>(formats).unwrap(),
                &[],
                &audio_caps(),
                PreferredVideoCodec::Auto,
                None,
            )
        };
        assert!(build(Some("https://media.example/en")).is_ok());
        assert!(matches!(build(None), Err(ResolveError::NoCompatibleStream)));
    }

    #[test]
    fn an_incomplete_caption_or_thumbnail_does_not_fail_the_response() {
        let response: PlayerResponse = serde_json::from_value(serde_json::json!({
            "streamingData": {"adaptiveFormats": [video_format(136, "avc1.4d401f", 1280, 720)]},
            "videoDetails": {"thumbnail": {"thumbnails": [
                {"url": "https://img.example/a.jpg", "width": 100}, {"width": 200}
            ]}},
            "captions": {"playerCaptionsTracklistRenderer": {"captionTracks": [
                {"languageCode": "en"},
                {"baseUrl": "file:///etc/passwd", "languageCode": "de"},
                {"baseUrl": "https://subs.example/sv", "languageCode": "sv"}
            ]}}
        }))
        .unwrap();
        let capabilities = PlayerCapabilities {
            subtitle_formats: vec!["vtt".into()],
            ..PlayerCapabilities::default()
        };
        let media = playback_media(
            response,
            "dQw4w9WgXcQ",
            0.0,
            &capabilities,
            PreferredVideoCodec::Auto,
        )
        .unwrap();
        assert_eq!(media.images[0].url, "https://img.example/a.jpg");
        let StreamSource::InlineManifest(mpd) = &media.streams[0].source else {
            panic!("expected an inline manifest");
        };
        assert_eq!(mpd.matches("contentType=\"text\"").count(), 1, "{mpd}");
        assert!(mpd.contains("https://subs.example/sv?fmt=vtt"), "{mpd}");
    }

    #[test]
    fn overlong_lists_are_cut_short() {
        let json = format!(
            r#"{{"adaptiveFormats": [{}{{}}]}}"#,
            "{},".repeat(MAX_LIST_LEN)
        );
        let data: StreamingData = serde_json::from_str(&json).unwrap();
        assert_eq!(data.adaptive_formats.len(), MAX_LIST_LEN);
    }

    #[test]
    fn baseurl_is_xml_escaped() {
        let raw = serde_json::json!([{
            "itag": 137, "mimeType": "video/mp4; codecs=\"avc1.640028\"",
            "url": "https://media.example/v?a=1&b=2", "bitrate": 4000000,
            "width": 1920, "height": 1080, "fps": 25,
            "initRange": {"start": "0", "end": "741"},
            "indexRange": {"start": "742", "end": "1229"},
            "approxDurationMs": "1000"
        }]);
        let formats: Vec<AdaptiveFormat> = serde_json::from_value(raw).unwrap();
        let mpd = build_dash_manifest(
            &formats,
            &[],
            &caps(&["h264"], &["aac"], &[], (1920, 1080)),
            PreferredVideoCodec::Auto,
            None,
        )
        .unwrap()
        .0;
        assert!(mpd.contains("<BaseURL>https://media.example/v?a=1&amp;b=2</BaseURL>"));
        assert!(!mpd.contains("a=1&b=2"));
    }

    #[test]
    fn segment_base_carries_byte_ranges() {
        let mpd = build(&caps(&["vp9"], &["opus"], &[], (1920, 1080)));
        assert!(mpd.contains("<SegmentBase indexRange=\"220-889\">"));
        assert!(mpd.contains("<Initialization range=\"0-219\"/>"));
        assert!(mpd.contains("frameRate=\"25\""));
        assert!(mpd.contains("mediaPresentationDuration=\"PT213.040S\""));
    }

    #[test]
    fn renders_separate_standard_audio_tracks_and_codec_fallbacks() {
        let mpd = build_dash_manifest(
            &multilingual_formats(),
            &[],
            &caps(&["h264"], &["opus", "aac"], &[], (1920, 1080)),
            PreferredVideoCodec::Auto,
            None,
        )
        .unwrap()
        .0;

        let original = adaptation_set(&mpd, "<Label>English (Original)</Label>");
        assert!(original.contains("lang=\"en\""));
        assert!(original.contains("value=\"main\""));
        assert!(mpd.contains("https://media.example/en-opus-high"));
        assert!(mpd.contains("https://media.example/en-opus-low"));
        assert!(!mpd.contains("https://media.example/en-aac"));

        assert!(mpd.contains("<Label>Spanish (Dubbed)</Label>"));
        assert!(mpd.contains("lang=\"es\""));
        assert!(mpd.contains("value=\"dub\""));
        assert!(mpd.contains("https://media.example/es-aac"));

        assert!(mpd.contains("<Label>English description</Label>"));
        assert!(mpd.contains("urn:tva:metadata:cs:AudioPurposeCS:2007"));
        assert!(mpd.contains("<Label>English (Original) (DRC)</Label>"));

        assert!(!mpd.contains(" name="));
        assert!(!mpd.contains(" default="));
        assert!(!mpd.contains(" original="));
        assert!(!mpd.contains(" impaired="));
    }

    #[test]
    fn renders_labeled_vtt_caption_adaptation_sets() {
        let mut capabilities = caps(&["h264"], &["aac"], &[], (1920, 1080));
        capabilities.subtitle_formats = vec!["vtt".into()];
        let mpd = build_dash_manifest(
            &multilingual_formats(),
            &caption_tracks(),
            &capabilities,
            PreferredVideoCodec::Auto,
            None,
        )
        .unwrap()
        .0;

        assert!(mpd.contains("contentType=\"text\" mimeType=\"text/vtt\" lang=\"en\""));
        assert!(mpd.contains("<Label>English</Label>"));
        assert!(mpd.contains("value=\"subtitle\""));
        assert!(mpd.contains("https://subs.example/en?sig=a&amp;fmt=vtt"));
        assert!(mpd.contains("lang=\"sv\""));
        assert!(mpd.contains("<Label>Swedish (auto-generated)</Label>"));
        assert!(mpd.contains("value=\"caption\""));
    }

    #[test]
    fn omits_captions_when_the_player_does_not_advertise_vtt() {
        let mpd = build_dash_manifest(
            &multilingual_formats(),
            &caption_tracks(),
            &caps(&["h264"], &["aac"], &[], (1920, 1080)),
            PreferredVideoCodec::Auto,
            None,
        )
        .unwrap()
        .0;

        assert!(!mpd.contains("contentType=\"text\""));
    }

    #[test]
    fn audio_only_sink_builds_audio_dash_manifest_without_video_set() {
        let audio_caps = audio_sink(&["opus", "aac"]);
        let (mpd, duration) = build_dash_manifest(
            &formats(),
            &[],
            &audio_caps,
            PreferredVideoCodec::Auto,
            None,
        )
        .unwrap();

        assert!(!mpd.contains("contentType=\"video\""));
        assert!(mpd.contains("contentType=\"audio\""));
        assert!(mpd.contains("codecs=\"opus\""));
        assert!(duration.is_some());

        let (multi_mpd, _) = build_dash_manifest(
            &multilingual_formats(),
            &caption_tracks(),
            &audio_caps,
            PreferredVideoCodec::Auto,
            None,
        )
        .unwrap();
        assert!(!multi_mpd.contains("contentType=\"video\""));
        assert!(multi_mpd.contains("https://media.example/en-opus-high"));

        // A sink that decodes one codec never gets the other.
        let mut aac_only = formats();
        aac_only.retain(|format| format.mime_type.contains("mp4a"));
        assert!(!aac_only.is_empty());
        assert!(matches!(
            build_dash_manifest(
                &aac_only,
                &[],
                &caps(&[], &["opus"], &[], (0, 0)),
                PreferredVideoCodec::Auto,
                None
            ),
            Err(ResolveError::NoCompatibleStream)
        ));

        // A sink that decodes neither codec gets AAC, for a processor to
        // transcode.
        let transcoding_sink = caps(&[], &["flac", "mp3"], &[], (0, 0));
        let mpd = build(&transcoding_sink);
        assert!(mpd.contains("codecs=\"mp4a.40.2\""), "{mpd}");
        assert!(!mpd.contains("codecs=\"opus\""), "{mpd}");

        // It gets Opus when there is no AAC.
        let mut opus_only = formats();
        opus_only.retain(|format| !format.mime_type.contains("mp4a"));
        let mpd = build_dash_manifest(
            &opus_only,
            &[],
            &transcoding_sink,
            PreferredVideoCodec::Auto,
            None,
        );
        assert!(mpd.unwrap().0.contains("codecs=\"opus\""));

        // A video player is not behind such a processor.
        let mpd = build(&caps(&["h264"], &["flac"], &[], (1920, 1080)));
        assert!(!mpd.contains("contentType=\"audio\""), "{mpd}");
    }

    #[tokio::test]
    async fn resolve_returns_inline_dash_manifest() {
        let server = MockServer::start().await;
        mount_tv(&server, None).await;
        Mock::given(method("POST"))
            .and(path("/youtubei/v1/player"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "OK"},
                "streamingData": {"adaptiveFormats": adaptive_formats()},
                "videoDetails": {
                    "videoId": "dQw4w9WgXcQ",
                    "title": "Example",
                    "author": "Channel",
                    "thumbnail": {"thumbnails": [{
                        "url": "https://img.example/large.jpg", "width": 1280, "height": 720
                    }]}
                },
                "captions": {
                    "playerCaptionsTracklistRenderer": {
                        "captionTracks": [{
                            "baseUrl": "https://subs.example/en?sig=test",
                            "languageCode": "en", "vssId": ".en",
                            "name": {"simpleText": "English"}
                        }]
                    }
                }
            })))
            .mount(&server)
            .await;

        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        let mut capabilities = caps(&["av1", "vp9", "h264"], &["opus", "aac"], &[], (3840, 2160));
        capabilities.subtitle_formats = vec!["vtt".into()];
        let media = resolver
            .resolve(
                "dQw4w9WgXcQ",
                12.5,
                &capabilities,
                PreferredVideoCodec::Vp9,
                None,
            )
            .await
            .unwrap();

        assert_eq!(media.streams.len(), 1);
        assert_eq!(media.streams[0].content_type, "application/dash+xml");
        let StreamSource::InlineManifest(manifest) = &media.streams[0].source else {
            panic!("expected an inline manifest");
        };
        assert!(manifest.starts_with("<?xml"));
        assert!(manifest.contains("<MPD"));
        assert!(manifest.contains("codecs=\"vp9\""));
        assert!(!manifest.contains("av01"));
        assert!(manifest.contains("<Label>English</Label>"));
        assert_eq!(media.title.as_deref(), Some("Example"));
        assert_eq!(media.subtitle.as_deref(), Some("Channel"));
        assert_eq!(media.artist.as_deref(), Some("Channel"));
        assert!((media.duration.unwrap() - 213.04).abs() < 0.001);
        assert_eq!(media.start_time, 12.5);
    }

    #[tokio::test]
    async fn resolve_surfaces_bot_detection_as_unplayable() {
        // If the bot check persists (no visitor identity to retry with), resolve
        // must report an unplayable error carrying the reason rather than a
        // compatible stream.
        let server = MockServer::start().await;
        mount_tv(&server, None).await;
        Mock::given(method("POST"))
            .and(path("/youtubei/v1/player"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {
                    "status": "LOGIN_REQUIRED",
                    "reason": "Sign in to confirm you\u{2019}re not a bot"
                }
            })))
            .mount(&server)
            .await;

        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        let error = resolver
            .resolve(
                "dQw4w9WgXcQ",
                0.0,
                &PlayerCapabilities::default(),
                PreferredVideoCodec::Auto,
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, ResolveError::Unplayable(reason) if reason.contains("bot")));
    }

    #[tokio::test]
    async fn resolve_retries_a_bot_check_with_the_issued_visitor_identity() {
        let server = MockServer::start().await;
        mount_tv(&server, Some("visitor-tv")).await;
        Mock::given(method("POST"))
            .and(path("/youtubei/v1/player"))
            .and(header("X-Goog-Visitor-Id", "visitor-1"))
            .and(body_partial_json(serde_json::json!({
                "context": {"client": {"visitorData": "visitor-1"}}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "OK"},
                "streamingData": {"adaptiveFormats": adaptive_formats()}
            })))
            .with_priority(1)
            .expect(2)
            .mount(&server)
            .await;
        // Checked once: the identity that passed is used from then on.
        Mock::given(method("POST"))
            .and(path("/youtubei/v1/player"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "responseContext": {"visitorData": "visitor-1"},
                "playabilityStatus": {
                    "status": "LOGIN_REQUIRED",
                    "reason": "Sign in to confirm you\u{2019}re not a bot"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        for _ in 0..2 {
            resolve_audio(&resolver).await.unwrap();
        }
    }

    #[tokio::test]
    async fn resolve_requests_as_the_tv_client_and_decodes_stream_urls() {
        let server = MockServer::start().await;
        mount_tv(&server, Some("visitor-tv")).await;
        Mock::given(method("POST"))
            .and(path("/youtubei/v1/player"))
            .and(header_regex("User-Agent", "SMART-TV; Linux; Tizen"))
            .and(header("X-YouTube-Client-Name", "7"))
            .and(header("X-Goog-Visitor-Id", "visitor-tv"))
            .and(body_partial_json(serde_json::json!({
                "videoId": "dQw4w9WgXcQ",
                "context": {"client": {
                    "clientName": "TVHTML5",
                    "clientVersion": CLIENT_VERSION,
                    "deviceMake": "Samsung",
                    "visitorData": "visitor-tv"
                }},
                "playbackContext": {"contentPlaybackContext": {"signatureTimestamp": 20802001}}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "OK"},
                "streamingData": {"adaptiveFormats": [
                    {
                        "itag": 251, "mimeType": "audio/webm; codecs=\"opus\"",
                        "signatureCipher": "s=abcdef&sp=sig&url=https%3A%2F%2Fmedia.example%2Fopus%3Fitag%3D251%26n%3Dxyz",
                        "bitrate": 130000,
                        "initRange": {"start": "0", "end": "258"},
                        "indexRange": {"start": "259", "end": "629"},
                        "audioSampleRate": "48000", "audioChannels": 2
                    },
                    {
                        "itag": 250, "mimeType": "audio/webm; codecs=\"opus\"",
                        "url": "https://media.example/opus-low?itag=250&n=xyz",
                        "bitrate": 70000,
                        "initRange": {"start": "0", "end": "258"},
                        "indexRange": {"start": "259", "end": "629"},
                        "audioSampleRate": "48000", "audioChannels": 2
                    },
                    {
                        "itag": 249, "mimeType": "audio/webm; codecs=\"opus\"",
                        "bitrate": 50000,
                        "initRange": {"start": "0", "end": "258"},
                        "indexRange": {"start": "259", "end": "629"}
                    }
                ]}
            })))
            .expect(2)
            .mount(&server)
            .await;

        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        // The second resolve reuses the cached TV config and player: the
        // mocks expect a single fetch of each.
        for _ in 0..2 {
            let media = resolve_audio(&resolver).await.unwrap();
            let StreamSource::InlineManifest(manifest) = &media.streams[0].source else {
                panic!("expected an inline manifest");
            };
            assert!(
                manifest.contains("https://media.example/opus?itag=251&amp;n=zyx_3&amp;sig=aedcbf")
            );
            assert!(manifest.contains("https://media.example/opus-low?itag=250&amp;n=zyx_3"));
            // A format with neither URL nor cipher (SABR-only) is left out.
            assert!(!manifest.contains("-249\""));
            // Wrapping the body so that it cannot be resent must not cost the
            // request its `Content-Length`.
            let request = player_requests(&server).await.remove(0);
            assert!(request.headers.contains_key("content-length"));
        }
    }

    #[tokio::test]
    async fn resolve_reports_a_tv_page_without_a_player() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/tv"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<html></html>"))
            .mount(&server)
            .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        let error = resolver
            .resolve(
                "dQw4w9WgXcQ",
                0.0,
                &PlayerCapabilities::default(),
                PreferredVideoCodec::Auto,
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, ResolveError::Protocol(_)), "{error:?}");
    }

    #[tokio::test]
    async fn a_failed_first_config_fetch_is_shared_by_the_resolves_waiting_on_it() {
        let server = MockServer::start().await;
        // Each resolve queued behind a slow failing fetch must not start its
        // own: one fetch, and the failure stands for the retry window.
        Mock::given(method("GET"))
            .and(path("/tv"))
            .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_millis(200)))
            .expect(1)
            .mount(&server)
            .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        let (first, second) = tokio::join!(resolve_audio(&resolver), resolve_audio(&resolver));
        for result in [first, second, resolve_audio(&resolver).await] {
            assert!(
                matches!(
                    result,
                    Err(ResolveError::ConfigUnavailable { transient: true })
                ),
                "{result:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_slow_config_refresh_does_not_hold_up_resolves() {
        let server = MockServer::start().await;
        tv_page_mock(None)
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/tv"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(tv_page(None))
                    .set_delay(Duration::from_secs(30)),
            )
            .with_priority(2)
            .mount(&server)
            .await;
        player_js_mock(ResponseTemplate::new(200).set_body_string(SYNTHETIC_PLAYER))
            .mount(&server)
            .await;
        mount_playable(&server, serde_json::json!({})).await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        resolve_audio(&resolver).await.unwrap();
        resolver.players.expire_config().await;
        tokio::time::timeout(Duration::from_secs(5), resolve_audio(&resolver))
            .await
            .expect("the refresh held up the resolve")
            .unwrap();
    }

    /// The `credentialTransferTokens` a recorded player request carried.
    fn sent_credentials(request: &wiremock::Request) -> Option<serde_json::Value> {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        body.pointer("/context/user/credentialTransferTokens")
            .cloned()
    }

    async fn player_requests(server: &MockServer) -> Vec<wiremock::Request> {
        server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.url.path() == "/youtubei/v1/player")
            .collect()
    }

    #[tokio::test]
    async fn a_lounge_cast_is_vouched_for_by_the_senders_credential() {
        let server = MockServer::start().await;
        mount_tv(&server, None).await;
        mount_playable(&server, serde_json::json!({})).await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        resolver
            .resolve(
                "dQw4w9WgXcQ",
                0.0,
                &audio_caps(),
                PreferredVideoCodec::Auto,
                Some("sender-ctt"),
            )
            .await
            .unwrap();
        let requests = player_requests(&server).await;
        assert_eq!(requests.len(), 1);
        assert_eq!(
            sent_credentials(&requests[0]),
            Some(serde_json::json!([{"scope": "VIDEO", "token": "sender-ctt"}]))
        );
    }

    #[tokio::test]
    async fn a_resolve_without_a_credential_is_anonymous() {
        let server = MockServer::start().await;
        mount_tv(&server, None).await;
        mount_playable(&server, serde_json::json!({})).await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        resolve_audio(&resolver).await.unwrap();
        let requests = player_requests(&server).await;
        assert_eq!(requests.len(), 1);
        assert_eq!(sent_credentials(&requests[0]), None);
    }

    #[tokio::test]
    async fn an_unusable_vouched_response_falls_back_to_anonymous() {
        for vouched in [
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "LOGIN_REQUIRED", "reason": "Sign in"}
            })),
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "UNPLAYABLE"}
            })),
            ResponseTemplate::new(500),
            // Playable, but SABR-only: formats with no URLs.
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "OK"},
                "streamingData": {"adaptiveFormats": [{
                    "itag": 251, "mimeType": "audio/webm; codecs=\"opus\"",
                    "initRange": {"start": "0", "end": "258"},
                    "indexRange": {"start": "259", "end": "629"}
                }]}
            })),
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "OK"}
            })),
            // Playable, but not the video that was asked for.
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "OK"},
                "videoDetails": {"videoId": "jNQXAC9IVRw"},
                "streamingData": {"adaptiveFormats": adaptive_formats()}
            })),
        ] {
            let server = MockServer::start().await;
            mount_tv(&server, None).await;
            Mock::given(method("POST"))
                .and(path("/youtubei/v1/player"))
                .and(wiremock::matchers::body_partial_json(serde_json::json!({
                    "context": {"user": {"credentialTransferTokens": [{"token": "sender-ctt"}]}}
                })))
                .respond_with(vouched)
                .with_priority(1)
                .expect(1)
                .mount(&server)
                .await;
            mount_playable(&server, serde_json::json!({})).await;
            let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

            resolver
                .resolve(
                    "dQw4w9WgXcQ",
                    0.0,
                    &audio_caps(),
                    PreferredVideoCodec::Auto,
                    Some("sender-ctt"),
                )
                .await
                .unwrap();
            let requests = player_requests(&server).await;
            assert_eq!(requests.len(), 2);
            assert_eq!(sent_credentials(&requests[1]), None);
        }
    }

    /// Serves [`SYNTHETIC_PLAYER`] changed to throw on the challenge "bad" and
    /// to run into the time limit on "slow".
    async fn mount_picky_player(server: &MockServer) {
        tv_page_mock(None).mount(server).await;
        player_js_mock(ResponseTemplate::new(200).set_body_string(
            crate::challenge::tests::player_with_n_prelude(
                "if (value === \"bad\") throw 1; if (value === \"slow\") for (;;) {}",
            ),
        ))
        .mount(server)
        .await;
    }

    /// Answers player requests that carry the sender's credential.
    async fn mount_vouched(server: &MockServer, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path("/youtubei/v1/player"))
            .and(body_partial_json(serde_json::json!({
                "context": {"user": {"credentialTransferTokens": [{"token": "sender-ctt"}]}}
            })))
            .respond_with(response)
            .with_priority(1)
            .mount(server)
            .await;
    }

    async fn resolve_vouched(resolver: &Resolver) -> Result<PlaybackMedia, ResolveError> {
        resolver
            .resolve(
                "dQw4w9WgXcQ",
                0.0,
                &audio_caps(),
                PreferredVideoCodec::Auto,
                Some("sender-ctt"),
            )
            .await
    }

    fn opus_format(url: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "itag": 251, "mimeType": "audio/webm; codecs=\"opus\"",
            "url": url, "bitrate": 130000,
            "initRange": {"start": "0", "end": "258"},
            "indexRange": {"start": "259", "end": "629"}
        })
    }

    fn playable_response(formats: serde_json::Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "playabilityStatus": {"status": "OK"},
            "streamingData": {"adaptiveFormats": formats}
        }))
    }

    #[tokio::test]
    async fn a_vouched_response_with_unsolvable_urls_falls_back_to_anonymous() {
        let server = MockServer::start().await;
        mount_picky_player(&server).await;
        let bad = opus_format(Some("https://media.example/a?n=bad"));
        mount_vouched(&server, playable_response(serde_json::json!([bad]))).await;
        mount_playable(&server, serde_json::json!({})).await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        resolve_vouched(&resolver).await.unwrap();
    }

    #[tokio::test]
    async fn an_anonymous_refusal_does_not_hide_what_was_wrong_with_the_vouched_response() {
        let server = MockServer::start().await;
        mount_tv(&server, None).await;
        let sabr_only = playable_response(serde_json::json!([opus_format(None)]));
        mount_vouched(&server, sabr_only).await;
        Mock::given(method("POST"))
            .and(path("/youtubei/v1/player"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "LOGIN_REQUIRED", "reason": "Private video"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        assert!(matches!(
            resolve_vouched(&resolver).await,
            Err(ResolveError::NoCompatibleStream)
        ));
    }

    #[tokio::test]
    async fn lost_audio_is_blamed_on_the_challenge_that_lost_it() {
        let server = MockServer::start().await;
        mount_picky_player(&server).await;
        // Only the video URL decodes.
        let formats = serde_json::json!([
            video_format(136, "avc1.4d401f", 1280, 720),
            opus_format(Some("https://media.example/a?n=bad")),
        ]);
        Mock::given(method("POST"))
            .respond_with(playable_response(formats))
            .mount(&server)
            .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        let result = resolver
            .resolve(
                "dQw4w9WgXcQ",
                0.0,
                &caps(&["h264"], &["opus"], &[], (1920, 1080)),
                PreferredVideoCodec::Auto,
                None,
            )
            .await;
        assert!(
            matches!(
                result,
                Err(ResolveError::Challenge(ChallengeError::Unsolved))
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn formats_the_player_cannot_play_are_not_decoded() {
        let server = MockServer::start().await;
        mount_picky_player(&server).await;
        // Solving the video's challenge would take the full time limit.
        let mut video = video_format(136, "avc1.4d401f", 1280, 720);
        video["url"] = "https://media.example/v?n=slow".into();
        let formats = serde_json::json!([video, opus_format(Some("https://media.example/a?n=x"))]);
        Mock::given(method("POST"))
            .respond_with(playable_response(formats))
            .mount(&server)
            .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        resolver.players.session(&resolver.http).await.unwrap();
        let started = std::time::Instant::now();
        resolve_audio(&resolver).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_redirect_does_not_carry_the_credential_elsewhere() {
        let elsewhere = MockServer::start().await;
        for status in [301, 302, 303, 307, 308] {
            let server = MockServer::start().await;
            mount_tv(&server, None).await;
            let location = format!("{}/youtubei/v1/player", elsewhere.uri());
            mount_vouched(
                &server,
                ResponseTemplate::new(status).insert_header("Location", location.as_str()),
            )
            .await;
            mount_playable(&server, serde_json::json!({})).await;
            let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
            resolve_vouched(&resolver).await.unwrap();
        }
        for request in elsewhere.received_requests().await.unwrap() {
            assert!(request.body.is_empty(), "{} redirect", request.method);
        }
    }

    #[tokio::test]
    async fn a_response_for_another_video_is_refused() {
        for (id, plays) in [("dQw4w9WgXcQ", true), (" ", true), ("jNQXAC9IVRw", false)] {
            let server = MockServer::start().await;
            mount_tv(&server, None).await;
            mount_playable(
                &server,
                serde_json::json!({"videoDetails": {"videoId": id}}),
            )
            .await;
            let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

            match resolve_audio(&resolver).await {
                Ok(media) => {
                    assert!(plays, "{id:?}");
                    assert_eq!(media.content_id.as_deref(), Some("dQw4w9WgXcQ"));
                }
                Err(ResolveError::Protocol(_)) => assert!(!plays, "{id:?}"),
                Err(error) => panic!("{id:?}: {error}"),
            }
        }
    }

    #[test]
    fn a_challenge_error_names_its_cause() {
        // A time limit, a memory cap and a changed player each need a
        // different fix; the logged text must tell them apart.
        let message = ResolveError::from(ChallengeError::Timeout).to_string();
        assert!(message.contains("time limit"), "{message}");
        let message = ResolveError::from(ChallengeError::MissingFunction {
            kind: "n",
            reason: "no solutions".into(),
        })
        .to_string();
        assert!(message.contains("no working n challenge"), "{message}");
        let message =
            ResolveError::from(ChallengeError::Engine("out of memory".into())).to_string();
        assert!(message.contains("out of memory"), "{message}");
    }

    #[tokio::test]
    async fn an_oversized_player_download_is_refused() {
        let server = MockServer::start().await;
        tv_page_mock(None).mount(&server).await;
        player_js_mock(ResponseTemplate::new(200).set_body_string(format!(
            "{SYNTHETIC_PLAYER}{}",
            " ".repeat(32 * 1024 * 1024)
        )))
        .expect(1)
        .mount(&server)
        .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        assert!(matches!(
            resolve_audio(&resolver).await,
            Err(ResolveError::PlayerUnavailable { transient: false })
        ));
    }

    #[tokio::test]
    async fn an_oversized_player_response_is_refused() {
        let server = MockServer::start().await;
        mount_tv(&server, None).await;
        mount_playable(
            &server,
            serde_json::json!({"padding": " ".repeat(32 * 1024 * 1024)}),
        )
        .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        assert!(matches!(
            resolve_audio(&resolver).await,
            Err(ResolveError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn vouched_response_cookies_are_not_sent_on_anonymous_requests() {
        let server = MockServer::start().await;
        mount_tv(&server, None).await;
        let bad = opus_format(Some("https://media.example/a?n=bad"));
        mount_vouched(
            &server,
            ResponseTemplate::new(200)
                .insert_header("Set-Cookie", "SID=sender-secret; Path=/; HttpOnly")
                .set_body_json(serde_json::json!({
                    "playabilityStatus": {"status": "OK"},
                    "streamingData": {"adaptiveFormats": [bad]}
                })),
        )
        .await;
        mount_playable(&server, serde_json::json!({})).await;
        // Exercise the real hardened client helper (loopback enabled for WireMock).
        let http = vibecast_sdk::build_hardened_http_client(
            None,
            true,
            10,
            std::time::Duration::from_secs(10),
        )
        .unwrap();
        let resolver = Resolver::with_endpoints(http, &server.uri());
        // Fails over from vouched to anonymous inside resolve().
        let _ = resolve_vouched(&resolver).await;
        // Also run a separate anonymous resolve on the same client.
        resolve_audio(&resolver).await.unwrap();
        let requests = player_requests(&server).await;
        assert!(requests.len() >= 2, "expected vouched + anonymous requests");
        for request in &requests[1..] {
            assert!(
                !request.headers.contains_key("cookie"),
                "anonymous request carried cookies from vouched response"
            );
        }
    }

    #[tokio::test]
    async fn resolve_waits_out_a_pre_roll_ad() {
        let server = MockServer::start().await;
        mount_tv(&server, None).await;
        mount_playable(
            &server,
            serde_json::json!({"adPlacements": [{"adPlacementRenderer": {
                "config": {"adPlacementConfig": {"kind": "AD_PLACEMENT_KIND_START"}},
                "renderer": {"instreamVideoAdRenderer": {"skipOffsetMilliseconds": 400}}
            }}]}),
        )
        .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        resolver.players.session(&resolver.http).await.unwrap();

        let started = std::time::Instant::now();
        resolve_audio(&resolver).await.unwrap();
        assert!(started.elapsed() >= Duration::from_millis(400));
    }

    #[tokio::test]
    async fn a_failed_config_refresh_keeps_the_cached_player() {
        let server = MockServer::start().await;
        tv_page_mock(None)
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        // After the first fetch the TV page is down; with the backoff, the
        // refresh is attempted once.
        Mock::given(method("GET"))
            .and(path("/tv"))
            .respond_with(ResponseTemplate::new(503))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        player_js_mock(ResponseTemplate::new(200).set_body_string(SYNTHETIC_PLAYER))
            .expect(1)
            .mount(&server)
            .await;
        mount_playable(&server, serde_json::json!({})).await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        resolve_audio(&resolver).await.unwrap();
        resolver.players.expire_config().await;
        resolve_audio(&resolver).await.unwrap();
        // The refresh runs in the background: let it fail before resolving
        // again inside its backoff.
        tokio::time::timeout(Duration::from_secs(10), resolver.players.config_fetched())
            .await
            .expect("the refresh never ended");
        resolve_audio(&resolver).await.unwrap();
    }

    #[tokio::test]
    async fn a_player_that_fails_to_load_is_not_reloaded_by_every_resolve() {
        let server = MockServer::start().await;
        tv_page_mock(None).mount(&server).await;
        // Has a signature timestamp but none of the challenge functions.
        player_js_mock(
            ResponseTemplate::new(200)
                .set_body_string("var player = {signatureTimestamp: 20802}; var other = 1;"),
        )
        .expect(1)
        .mount(&server)
        .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        for _ in 0..2 {
            assert!(matches!(
                resolve_audio(&resolver).await,
                Err(ResolveError::PlayerUnavailable { transient: false })
            ));
        }
    }

    #[tokio::test]
    async fn an_abandoned_resolve_still_caches_its_player() {
        let server = MockServer::start().await;
        tv_page_mock(None).expect(1).mount(&server).await;
        player_js_mock(
            ResponseTemplate::new(200)
                .set_body_string(SYNTHETIC_PLAYER)
                .set_delay(Duration::from_millis(300)),
        )
        .expect(1)
        .mount(&server)
        .await;
        mount_playable(&server, serde_json::json!({})).await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());

        // A resolve is dropped when the sender picks another video or stops:
        // here, once it has asked for the player.
        let asked_for_player = async {
            loop {
                let requests = server.received_requests().await.unwrap();
                if requests
                    .iter()
                    .any(|request| request.url.path() == PLAYER_PATH)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            result = resolve_audio(&resolver) => panic!("not abandoned: {result:?}"),
            () = asked_for_player => {}
        }
        resolve_audio(&resolver).await.unwrap();
    }

    fn preroll(response: serde_json::Value) -> Duration {
        preroll_wait(&serde_json::from_value(response).unwrap())
    }

    #[test]
    fn waits_out_pre_roll_ads_like_a_tv() {
        let placement = |kind: &str, ad: serde_json::Value| {
            serde_json::json!({"adPlacementRenderer": {
                "config": {"adPlacementConfig": {"kind": kind}},
                "renderer": {"instreamVideoAdRenderer": ad}
            }})
        };
        // Skippable: until the skip button would appear.
        let skippable = placement(
            "AD_PLACEMENT_KIND_START",
            serde_json::json!({"skipOffsetMilliseconds": 5000, "playerVars": "length_seconds=15"}),
        );
        // Unskippable: the whole ad.
        let unskippable = placement(
            "AD_PLACEMENT_KIND_START",
            serde_json::json!({"playerVars": "video_id=x&length_seconds=6"}),
        );
        let mid_roll = placement(
            "AD_PLACEMENT_KIND_MILLISECONDS",
            serde_json::json!({"playerVars": "length_seconds=30"}),
        );
        assert_eq!(preroll(serde_json::json!({})), Duration::ZERO);
        assert_eq!(
            preroll(serde_json::json!({"adPlacements": [skippable, mid_roll]})),
            Duration::from_secs(5)
        );
        assert_eq!(
            preroll(serde_json::json!({"adPlacements": [unskippable]})),
            Duration::from_secs(6)
        );

        let slot = serde_json::json!({"adSlotRenderer": {
            "adSlotMetadata": {"triggerEvent": "SLOT_TRIGGER_EVENT_BEFORE_CONTENT"},
            "fulfillmentContent": {"fulfilledLayout": {"playerBytesAdLayoutRenderer": {
                "renderingContent": {"playerBytesSequentialLayoutRenderer": {"sequentialLayouts": [
                    {"playerBytesAdLayoutRenderer": {"renderingContent": {
                        "instreamVideoAdRenderer": {"playerVars": "length_seconds=4"}}}},
                    {"playerBytesAdLayoutRenderer": {"renderingContent": {
                        "instreamVideoAdRenderer": {"skipOffsetMilliseconds": 2500}}}}
                ]}}
            }}}
        }});
        assert_eq!(
            preroll(serde_json::json!({"adSlots": [slot]})),
            Duration::from_millis(6500)
        );
        // A slot's ad may also come without a sequence around it; a slot shown
        // later does not hold back the content.
        let direct = |trigger: &str| {
            serde_json::json!({"adSlotRenderer": {
                "adSlotMetadata": {"triggerEvent": trigger},
                "fulfillmentContent": {"fulfilledLayout": {"playerBytesAdLayoutRenderer": {
                    "renderingContent": {
                        "instreamVideoAdRenderer": {"skipOffsetMilliseconds": 3000}}
                }}}
            }})
        };
        assert_eq!(
            preroll(serde_json::json!({"adSlots": [
                direct("SLOT_TRIGGER_EVENT_BEFORE_CONTENT"),
                direct("SLOT_TRIGGER_EVENT_AFTER_CONTENT")
            ]})),
            Duration::from_secs(3)
        );
        // The same schedule in both encodings is waited out once.
        let skippable_again = placement(
            "AD_PLACEMENT_KIND_START",
            serde_json::json!({"skipOffsetMilliseconds": 5000}),
        );
        assert_eq!(
            preroll(serde_json::json!({"adPlacements": [skippable_again], "adSlots": [slot]})),
            Duration::from_millis(6500)
        );

        // A bogus duration cannot stall a resolve indefinitely.
        let endless = placement(
            "AD_PLACEMENT_KIND_START",
            serde_json::json!({"playerVars": "length_seconds=99999"}),
        );
        assert_eq!(
            preroll(serde_json::json!({"adPlacements": [endless]})),
            Duration::from_secs_f64(MAX_PREROLL_WAIT_SECS)
        );
    }

    /// Live check against YouTube: every audio URL must download in full,
    /// including URLs in the experiment (`fexp` 52227522) that, after about a
    /// minute, cuts off clients that skip the player JavaScript. Prints no
    /// URLs: per-URL itag, status and byte counts, then totals.
    /// `VIBECAST_LIVE_VIDEOS` (comma-separated) and `VIBECAST_LIVE_ROUNDS`
    /// override the defaults.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "talks to YouTube and downloads media"]
    async fn live_audio_urls_download_in_full() {
        let videos = std::env::var("VIBECAST_LIVE_VIDEOS")
            .unwrap_or_else(|_| "EivQ8dpCphM,dQw4w9WgXcQ,jNQXAC9IVRw".to_owned());
        let rounds: usize = std::env::var("VIBECAST_LIVE_ROUNDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(10);
        let http = reqwest::Client::new();
        let resolver = Resolver::new(http.clone(), Arc::default());
        let audio_caps = audio_sink(&["opus", "aac"]);

        let (mut resolves, mut urls, mut full, mut flagged, mut flagged_full) = (0, 0, 0, 0, 0);
        for round in 0..rounds {
            for video in videos.split(',') {
                let started = std::time::Instant::now();
                let media = resolver
                    .resolve(video, 0.0, &audio_caps, PreferredVideoCodec::Auto, None)
                    .await
                    .unwrap_or_else(|error| panic!("{video}: {error}"));
                resolves += 1;
                let StreamSource::InlineManifest(manifest) = &media.streams[0].source else {
                    panic!("expected an inline manifest");
                };
                let resolve_ms = started.elapsed().as_millis();
                for base in manifest.split("<BaseURL>").skip(1) {
                    let url = base
                        .split("</BaseURL>")
                        .next()
                        .unwrap()
                        .replace("&amp;", "&");
                    let parsed = Url::parse(&url).unwrap();
                    let query = |key: &str| {
                        parsed
                            .query_pairs()
                            .find(|(name, _)| name == key)
                            .map(|(_, value)| value.into_owned())
                    };
                    let length: u64 = query("clen").unwrap().parse().unwrap();
                    let in_experiment = query("fexp")
                        .is_some_and(|fexp| fexp.split(',').any(|flag| flag == "52227522"));
                    // A cut-off URL may refuse only requests past its first
                    // minute, like a player's later segment requests, so also
                    // fetch the tail.
                    let tail = length.saturating_sub(64 * 1024);
                    let tail_status = http
                        .get(&url)
                        .header("Range", format!("bytes={tail}-{}", length - 1))
                        .send()
                        .await
                        .unwrap_or_else(|error| panic!("{video}: {}", error.without_url()))
                        .status()
                        .as_u16();
                    let mut response = http
                        .get(&url)
                        .header("Range", format!("bytes=0-{}", length - 1))
                        .send()
                        .await
                        // The error's URL is signed: keep it out of the output.
                        .unwrap_or_else(|error| panic!("{video}: {}", error.without_url()));
                    let status = response.status().as_u16();
                    let mut received = 0u64;
                    while let Ok(Some(chunk)) = response.chunk().await {
                        received += chunk.len() as u64;
                    }
                    let complete = tail_status == 206 && status == 206 && received == length;
                    urls += 1;
                    full += u32::from(complete);
                    flagged += u32::from(in_experiment);
                    flagged_full += u32::from(in_experiment && complete);
                    eprintln!(
                        "round {round} {video} itag={} fexp52227522={in_experiment} \
                         tail_status={tail_status} status={status} bytes={received}/{length} \
                         resolve_ms={resolve_ms}",
                        query("itag").unwrap_or_default()
                    );
                }
            }
        }
        eprintln!(
            "resolves={resolves} audio_urls={urls} full={full} \
             in_experiment={flagged} in_experiment_full={flagged_full}"
        );
        assert!(urls > 0, "the manifests had no audio URLs");
        assert_eq!(full, urls);
    }
}

//! YouTube video metadata and progressive-stream resolution.

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use vibecast_sdk::{
    MediaImage, PlaybackMedia, PlaybackStream, PlayerCapabilities, SettingKey, SettingsSnapshot,
    StreamType,
};

use crate::challenge::ChallengeError;
use crate::player::{
    EncodedUrl, LoadedPlayer, PlayerCache, PlayerEndpoints, TvSession, CLIENT_NAME,
    CLIENT_NAME_HEADER, CLIENT_VERSION, DEVICE_MAKE, DEVICE_MODEL, OS_NAME, OS_VERSION, USER_AGENT,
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
        match value {
            "av1" => Self::Av1,
            "vp9" => Self::Vp9,
            "h264" => Self::H264,
            _ => Self::Auto,
        }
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
    http: reqwest::Client,
    endpoints: Endpoints,
    players: Arc<PlayerCache>,
}

#[derive(Clone)]
struct Endpoints {
    player: String,
    player_js: PlayerEndpoints,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            player: "https://www.youtube.com/youtubei/v1/player".to_string(),
            player_js: PlayerEndpoints::default(),
        }
    }
}

impl Resolver {
    pub(crate) fn new(http: reqwest::Client, players: Arc<PlayerCache>) -> Self {
        Self {
            http,
            endpoints: Endpoints::default(),
            players,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_endpoints(http: reqwest::Client, base: &str) -> Self {
        Self {
            http,
            endpoints: Endpoints {
                player: format!("{base}/youtubei/v1/player"),
                player_js: PlayerEndpoints {
                    tv_page: format!("{base}/tv"),
                    origin: base.to_owned(),
                },
            },
            players: Arc::default(),
        }
    }

    /// Starts loading the player JavaScript so the first resolve does not
    /// wait for all of it.
    pub(crate) fn prewarm(&self) {
        let resolver = self.clone();
        tokio::spawn(async move {
            if let Err(error) = resolver
                .players
                .session(&resolver.http, &resolver.endpoints.player_js)
                .await
            {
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
        let session = self
            .players
            .session(&self.http, &self.endpoints.player_js)
            .await?;
        let vouched = match credential {
            Some(credential) => self.vouched(video_id, &session, credential).await,
            None => None,
        };
        let used_credential = vouched.is_some();
        let mut response = match vouched {
            Some(response) => response,
            None => self.anonymous(video_id, &session).await?,
        };

        if response.playability_status.status != "OK" {
            return Err(ResolveError::Unplayable(
                response
                    .playability_status
                    .reason
                    .unwrap_or(response.playability_status.status),
            ));
        }

        tracing::debug!(
            used_credential,
            ad_placements = !response.ad_placements.is_empty() || !response.ad_slots.is_empty(),
            "YouTube player response"
        );
        let available_at = tokio::time::Instant::now() + preroll_wait(&response);
        decode_stream_urls(&mut response, &session.player).await?;
        let media = playback_media(
            response,
            video_id,
            start_time,
            capabilities,
            preferred_video_codec,
        )?;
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

    /// The player response for the account that cast the video, vouched for
    /// by the sender's credential transfer token, as a real receiver plays a
    /// Lounge cast: account entitlements such as Premium's ad-free playback
    /// apply. `None` when YouTube does not make the video playable that way;
    /// the caller then resolves anonymously.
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
        let mut player_url = Url::parse(&self.endpoints.player)
            .map_err(|_| ResolveError::Protocol("invalid player endpoint"))?;
        player_url
            .query_pairs_mut()
            .append_pair("prettyPrint", "false");
        let mut request = self
            .http
            .post(player_url)
            .header("User-Agent", USER_AGENT)
            .header("Origin", ORIGIN)
            .header("X-YouTube-Client-Name", CLIENT_NAME_HEADER)
            .header("X-YouTube-Client-Version", CLIENT_VERSION);
        if let Some(visitor_data) = visitor_data {
            request = request.header("X-Goog-Visitor-Id", visitor_data);
        }
        Ok(request
            .json(&PlayerRequest::new(
                video_id,
                visitor_data,
                credential,
                session.player.signature_timestamp,
            ))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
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

/// Replaces each adaptive format's URL with its decoded form: the signature
/// cipher applied and the `n` challenge solved. Formats that cannot be
/// decoded lose their URL and drop out of the manifest; when formats carry
/// URLs but none decodes, the resolve fails with [`ResolveError::Challenge`].
async fn decode_stream_urls(
    response: &mut PlayerResponse,
    player: &LoadedPlayer,
) -> Result<(), ResolveError> {
    let Some(streaming_data) = response.streaming_data.as_mut() else {
        return Ok(());
    };
    let formats = &mut streaming_data.adaptive_formats;
    let encoded = formats
        .iter()
        .map(|format| EncodedUrl::parse(format.url.as_deref(), format.signature_cipher.as_deref()))
        .collect();
    let decoded = player.decode(encoded).await?;
    for (format, url) in formats.iter_mut().zip(decoded) {
        format.url = url;
        format.signature_cipher = None;
    }
    Ok(())
}

#[derive(Debug, Error)]
pub(crate) enum ResolveError {
    #[error("YouTube HTTP request failed")]
    Http(#[from] reqwest::Error),
    #[error("YouTube protocol error: {0}")]
    Protocol(&'static str),
    #[error("video is unavailable: {0}")]
    Unplayable(String),
    #[error("no compatible video stream is available")]
    NoCompatibleStream,
    // Per-challenge errors, which can quote a challenge, never get here:
    // `LoadedPlayer::solve_all` only counts them.
    #[error("could not solve the YouTube player challenges: {0}")]
    Challenge(#[from] ChallengeError),
    /// `transient`: a network or server failure, timeout or rate limit,
    /// retried soon.
    #[error("the YouTube player failed to load recently; try again later")]
    PlayerUnavailable { transient: bool },
    /// `transient`: a network or server failure, timeout or rate limit,
    /// retried soon.
    #[error("the YouTube TV config could not be fetched recently; try again later")]
    ConfigUnavailable { transient: bool },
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
/// URLs that 403 after a minute; that was not re-measured for this client,
/// which is why an anonymous resolve remains the fallback.)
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
    #[serde(rename = "adPlacements", default)]
    ad_placements: Vec<serde_json::Value>,
    #[serde(rename = "adSlots", default)]
    ad_slots: Vec<serde_json::Value>,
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
    #[serde(rename = "adaptiveFormats", default)]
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
    #[serde(rename = "captionTracks", default)]
    caption_tracks: Vec<CaptionTrack>,
}

#[derive(Debug, Deserialize)]
struct CaptionTrack {
    #[serde(rename = "baseUrl")]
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
    start: String,
    end: String,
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
    #[serde(default)]
    thumbnails: Vec<Thumbnail>,
}

#[derive(Debug, Deserialize)]
struct Thumbnail {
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

    let (manifest, stream_duration) = build_dash_manifest(
        &formats,
        &caption_tracks,
        capabilities,
        preferred_video_codec,
    )?;

    let duration = stream_duration.or_else(|| {
        details
            .as_ref()?
            .length_seconds
            .as_deref()?
            .parse::<f64>()
            .ok()
    });
    let images = details
        .as_ref()
        .and_then(|details| details.thumbnail.as_ref())
        .and_then(|list| {
            list.thumbnails
                .iter()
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
        content_id: details
            .as_ref()
            .and_then(|details| details.video_id.as_deref())
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .or_else(|| Some(video_id.to_string())),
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

/// A video codec family we can package into DASH, ordered by preference.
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

/// An audio codec family we can package into DASH, ordered by preference.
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

/// A validated video rendition ready to package as a DASH `Representation`.
struct VideoRep<'a> {
    itag: u32,
    url: &'a str,
    codecs: &'a str,
    container: &'a str,
    family: VideoCodec,
    hdr: Option<&'static str>,
    bitrate: u64,
    width: Option<u32>,
    height: Option<u32>,
    fps: Option<u32>,
    init: &'a ByteRange,
    index: &'a ByteRange,
    color: &'a ColorInfo,
    approx_duration_ms: Option<&'a str>,
}

fn parse_duration_ms(ms: Option<&str>) -> Option<f64> {
    ms?.trim()
        .parse::<f64>()
        .ok()
        .map(|millis| millis / 1000.0)
        .filter(|secs| secs.is_finite() && *secs >= 0.0)
}

fn container_if_prefix<'a>(mime_type: &'a str, prefix: &str) -> Option<&'a str> {
    let container = vibecast_sdk::base_mime(mime_type);
    (container.len() >= prefix.len() && container[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then_some(container)
}

impl<'a> VideoRep<'a> {
    fn from_format(format: &'a AdaptiveFormat) -> Option<Self> {
        let container = container_if_prefix(&format.mime_type, "video/")?;
        let codecs = codecs_of(&format.mime_type)?;
        Some(Self {
            itag: format.itag?,
            url: format.url.as_deref()?,
            codecs,
            container,
            family: VideoCodec::from_codecs(codecs)?,
            hdr: hdr_token(&format.color_info),
            bitrate: format.bitrate.unwrap_or_default(),
            width: format.width,
            height: format.height,
            fps: format.fps,
            init: format.init_range.as_ref()?,
            index: format.index_range.as_ref()?,
            color: &format.color_info,
            approx_duration_ms: format.approx_duration_ms.as_deref(),
        })
    }

    fn within_resolution(&self, capabilities: &PlayerCapabilities) -> bool {
        self.width.unwrap_or_default() <= capabilities.max_resolution.width
            && self.height.unwrap_or_default() <= capabilities.max_resolution.height
    }

    fn hdr_advertised(&self, capabilities: &PlayerCapabilities) -> bool {
        self.hdr
            .is_some_and(|token| capabilities.hdr_formats.iter().any(|f| f == token))
    }

    fn duration_secs(&self) -> Option<f64> {
        parse_duration_ms(self.approx_duration_ms)
    }
}

/// A validated audio rendition ready to package as a DASH `Representation`.
struct AudioRep<'a> {
    itag: u32,
    url: &'a str,
    codecs: &'a str,
    container: &'a str,
    codec: AudioCodec,
    bitrate: u64,
    sample_rate: Option<&'a str>,
    channels: u32,
    init: &'a ByteRange,
    index: &'a ByteRange,
    track_id: &'a str,
    language: String,
    label: String,
    kind: AudioKind,
    is_default: bool,
    is_drc: bool,
    approx_duration_ms: Option<&'a str>,
}

impl<'a> AudioRep<'a> {
    fn from_format(format: &'a AdaptiveFormat) -> Option<Self> {
        let container = container_if_prefix(&format.mime_type, "audio/")?;
        let codecs = codecs_of(&format.mime_type)?;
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
        if format.is_drc {
            label.push_str(" (DRC)");
        }

        Some(Self {
            itag: format.itag?,
            url: format.url.as_deref()?,
            codecs,
            container,
            codec: AudioCodec::from_codecs(codecs)?,
            bitrate: format.bitrate.unwrap_or_default(),
            sample_rate: format.audio_sample_rate.as_deref(),
            channels: format.audio_channels.unwrap_or(2),
            init: format.init_range.as_ref()?,
            index: format.index_range.as_ref()?,
            track_id,
            language,
            label,
            kind,
            is_default: track.is_some_and(|track| track.audio_is_default),
            is_drc: format.is_drc,
            approx_duration_ms: format.approx_duration_ms.as_deref(),
        })
    }

    fn duration_secs(&self) -> Option<f64> {
        parse_duration_ms(self.approx_duration_ms)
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
    is_drc: bool,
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
    match color.transfer.as_str() {
        "COLOR_TRANSFER_CHARACTERISTICS_SMPTEST2084" => Some("hdr10"),
        "COLOR_TRANSFER_CHARACTERISTICS_ARIB_STD_B67" => Some("hlg"),
        _ => None,
    }
}

/// Select renditions purely from what the player advertises and package them
/// into a static on-demand DASH manifest. Returns the manifest plus the media
/// duration derived from the selected video renditions.
fn build_dash_manifest(
    formats: &[AdaptiveFormat],
    caption_tracks: &[CaptionTrack],
    capabilities: &PlayerCapabilities,
    preferred_video_codec: PreferredVideoCodec,
) -> Result<(String, Option<f64>), ResolveError> {
    let mut video_reps: Vec<&VideoRep> = Vec::new();
    let videos: Vec<VideoRep>;
    if !capabilities.is_audio_only() {
        videos = formats
            .iter()
            .filter_map(VideoRep::from_format)
            .filter(|rep| rep.within_resolution(capabilities))
            .collect();

        let preference = match preferred_video_codec {
            PreferredVideoCodec::Auto | PreferredVideoCodec::Av1 => {
                [VideoCodec::Av1, VideoCodec::Vp9, VideoCodec::H264]
            }
            PreferredVideoCodec::Vp9 => [VideoCodec::Vp9, VideoCodec::Av1, VideoCodec::H264],
            PreferredVideoCodec::H264 => [VideoCodec::H264, VideoCodec::Av1, VideoCodec::Vp9],
        };
        let family = preference
            .into_iter()
            .find(|codec| {
                capabilities.supports_video_codec(codec.token())
                    && videos.iter().any(|rep| {
                        rep.family == *codec
                            && (rep.hdr.is_none() || rep.hdr_advertised(capabilities))
                    })
            })
            .ok_or(ResolveError::NoCompatibleStream)?;

        // Use HDR only when the player advertises a matching format; never mix HDR
        // and SDR renditions in one AdaptationSet.
        let use_hdr = capabilities.supports_hdr()
            && videos
                .iter()
                .any(|rep| rep.family == family && rep.hdr_advertised(capabilities));
        video_reps = videos
            .iter()
            .filter(|rep| {
                rep.family == family
                    && if use_hdr {
                        rep.hdr_advertised(capabilities)
                    } else {
                        rep.hdr.is_none()
                    }
            })
            .collect();
        // A family is single-container in practice; stay defensive so one
        // AdaptationSet holds a single container.
        if let Some(&first) = video_reps.first() {
            video_reps.retain(|rep| rep.container == first.container);
        }
        video_reps.sort_by_key(|rep| rep.bitrate);
        if video_reps.is_empty() {
            return Err(ResolveError::NoCompatibleStream);
        }
    }

    // Keep each logical YouTube audio track separate. Codec selection happens
    // per track so a language available only as AAC is not hidden by another
    // language that also offers Opus.
    let audio_all: Vec<AudioRep> = formats.iter().filter_map(AudioRep::from_format).collect();
    let mut audio_groups: Vec<AudioGroup<'_>> = Vec::new();
    for rep in &audio_all {
        let existing = audio_groups.iter_mut().find(|group| {
            group.track_id == rep.track_id && group.kind == rep.kind && group.is_drc == rep.is_drc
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
                is_drc: rep.is_drc,
                reps: vec![rep],
            });
        }
    }
    for group in &mut audio_groups {
        let selected_codec = [AudioCodec::Opus, AudioCodec::Aac]
            .into_iter()
            .find(|codec| {
                capabilities.supports_audio_codec(codec.token())
                    && group.reps.iter().any(|rep| rep.codec == *codec)
            });
        match selected_codec {
            Some(codec) => group.reps.retain(|rep| rep.codec == codec),
            None => group.reps.clear(),
        }
        if let Some(container) = group.reps.first().map(|rep| rep.container) {
            group.reps.retain(|rep| rep.container == container);
        }
        group.reps.sort_by_key(|rep| rep.bitrate);
    }
    audio_groups.retain(|group| !group.reps.is_empty());
    if video_reps.is_empty() && audio_groups.is_empty() {
        return Err(ResolveError::NoCompatibleStream);
    }
    let main_audio = audio_groups
        .iter()
        .position(|group| group.is_default && !group.is_drc)
        .or_else(|| audio_groups.iter().position(|group| group.is_default))
        .or_else(|| {
            audio_groups
                .iter()
                .position(|group| group.kind == AudioKind::Original && !group.is_drc)
        })
        .or_else(|| (!audio_groups.is_empty()).then_some(0));
    let caption_tracks = if capabilities
        .subtitle_formats
        .iter()
        .any(|format| format == "vtt")
    {
        caption_tracks
    } else {
        &[]
    };

    let duration = if !video_reps.is_empty() {
        video_reps
            .iter()
            .filter_map(|rep| rep.duration_secs())
            .reduce(f64::max)
    } else {
        audio_groups
            .iter()
            .flat_map(|group| &group.reps)
            .filter_map(|rep| rep.duration_secs())
            .chain(
                formats
                    .iter()
                    .filter_map(|format| parse_duration_ms(format.approx_duration_ms.as_deref())),
            )
            .reduce(f64::max)
    };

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

/// CICP colour-signaling integers (ISO/IEC 23001-8) for a rendition's
/// `colorInfo`, or `None` when any component is unrecognized.
fn cicp(color: &ColorInfo) -> Option<(u8, u8, u8)> {
    let primaries = match color.primaries.as_str() {
        "COLOR_PRIMARIES_BT2020" => 9,
        "COLOR_PRIMARIES_BT709" => 1,
        _ => return None,
    };
    let transfer = match color.transfer.as_str() {
        "COLOR_TRANSFER_CHARACTERISTICS_SMPTEST2084" => 16,
        "COLOR_TRANSFER_CHARACTERISTICS_ARIB_STD_B67" => 18,
        "COLOR_TRANSFER_CHARACTERISTICS_BT709" => 1,
        _ => return None,
    };
    let matrix = match color.matrix.as_str() {
        "COLOR_MATRIX_COEFFICIENTS_BT2020_NCL" => 9,
        "COLOR_MATRIX_COEFFICIENTS_BT709" => 1,
        _ => return None,
    };
    Some((primaries, transfer, matrix))
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn xml_escape_attr(text: &str) -> String {
    xml_escape(text)
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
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
    let _ = writeln!(
        out,
        "<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\" \
profiles=\"urn:mpeg:dash:profile:full:2011\" type=\"static\" \
minBufferTime=\"PT1.5S\" mediaPresentationDuration=\"PT{:.3}S\">",
        duration.unwrap_or(0.0)
    );
    out.push_str("<Period>\n");

    if !video_reps.is_empty() {
        let _ = writeln!(
            out,
            "<AdaptationSet id=\"video\" contentType=\"video\" mimeType=\"{}\" \
subsegmentAlignment=\"true\" startWithSAP=\"1\">",
            video_reps[0].container
        );
        out.push_str("<Role schemeIdUri=\"urn:mpeg:dash:role:2011\" value=\"main\"/>\n");
        if video_reps[0].hdr.is_some() {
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
        for rep in video_reps {
            let mut tag = format!(
                "<Representation id=\"{}\" codecs=\"{}\" bandwidth=\"{}\"",
                rep.itag, rep.codecs, rep.bitrate
            );
            if let Some(width) = rep.width {
                let _ = write!(tag, " width=\"{width}\"");
            }
            if let Some(height) = rep.height {
                let _ = write!(tag, " height=\"{height}\"");
            }
            if let Some(fps) = rep.fps {
                let _ = write!(tag, " frameRate=\"{fps}\"");
            }
            let _ = writeln!(out, "{tag}>");
            let _ = writeln!(out, "<BaseURL>{}</BaseURL>", xml_escape(rep.url));
            let _ = writeln!(
                out,
                "<SegmentBase indexRange=\"{}-{}\"><Initialization range=\"{}-{}\"/></SegmentBase>",
                rep.index.start, rep.index.end, rep.init.start, rep.init.end
            );
            out.push_str("</Representation>\n");
        }
        out.push_str("</AdaptationSet>\n");
    }

    for (index, group) in audio_groups.iter().enumerate() {
        let first = group.reps[0];
        let _ = writeln!(
            out,
            "<AdaptationSet id=\"audio-{index}\" contentType=\"audio\" mimeType=\"{}\" lang=\"{}\" startWithSAP=\"1\">",
            first.container,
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
        for rep in &group.reps {
            let mut tag = format!(
                "<Representation id=\"{}\" codecs=\"{}\" bandwidth=\"{}\"",
                rep.itag, rep.codecs, rep.bitrate
            );
            if let Some(rate) = rep.sample_rate {
                let _ = write!(tag, " audioSamplingRate=\"{rate}\"");
            }
            let _ = writeln!(out, "{tag}>");
            let _ = writeln!(
                out,
                "<AudioChannelConfiguration \
schemeIdUri=\"urn:mpeg:dash:23003:3:audio_channel_configuration:2011\" value=\"{}\"/>",
                rep.channels
            );
            let _ = writeln!(out, "<BaseURL>{}</BaseURL>", xml_escape(rep.url));
            let _ = writeln!(
                out,
                "<SegmentBase indexRange=\"{}-{}\"><Initialization range=\"{}-{}\"/></SegmentBase>",
                rep.index.start, rep.index.end, rep.init.start, rep.init.end
            );
            out.push_str("</Representation>\n");
        }
        out.push_str("</AdaptationSet>\n");
    }

    for (index, track) in caption_tracks.iter().enumerate() {
        let Ok(mut url) = Url::parse(&track.base_url) else {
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

    use crate::player::tests::{tv_page, PLAYER_PATH};

    fn tv_page_mock(visitor_data: Option<&str>) -> Mock {
        Mock::given(method("GET"))
            .and(path("/tv"))
            .and(header_regex("User-Agent", "SMART-TV; Linux; Tizen"))
            .respond_with(ResponseTemplate::new(200).set_body_string(tv_page(visitor_data)))
    }

    fn player_js_mock(response: ResponseTemplate) -> Mock {
        Mock::given(method("GET"))
            .and(path(PLAYER_PATH))
            .respond_with(response)
    }

    #[test]
    fn playback_media_falls_back_to_requested_video_id() {
        let make_response = |video_details: serde_json::Value| -> PlayerResponse {
            serde_json::from_value(serde_json::json!({
                "playabilityStatus": {"status": "OK"},
                "streamingData": {"adaptiveFormats": [{
                    "itag": 251,
                    "mimeType": "audio/webm; codecs=\"opus\"",
                    "url": "https://media.example/opus?itag=251",
                    "bitrate": 130000,
                    "initRange": {"start": "0", "end": "258"},
                    "indexRange": {"start": "259", "end": "629"},
                    "approxDurationMs": "120000"
                }]},
                "videoDetails": video_details,
            }))
            .unwrap()
        };

        let absent = playback_media(
            make_response(serde_json::json!({"title": "No ID"})),
            "fallback-id",
            0.0,
            &audio_caps(),
            PreferredVideoCodec::Auto,
        )
        .unwrap();
        assert_eq!(absent.content_id.as_deref(), Some("fallback-id"));

        for bad in ["", "   \t\n"] {
            let empty = playback_media(
                make_response(serde_json::json!({"videoId": bad})),
                "fallback-id",
                0.0,
                &audio_caps(),
                PreferredVideoCodec::Auto,
            )
            .unwrap();
            assert_eq!(empty.content_id.as_deref(), Some("fallback-id"), "{bad:?}");
        }

        let present = playback_media(
            make_response(serde_json::json!({"videoId": "  explicit-id  "})),
            "fallback-id",
            0.0,
            &audio_caps(),
            PreferredVideoCodec::Auto,
        )
        .unwrap();
        assert_eq!(present.content_id.as_deref(), Some("explicit-id"));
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

    fn audio_caps() -> PlayerCapabilities {
        let mut capabilities = caps(&[], &["opus"], &[], (0, 0));
        capabilities.sink_kind = vibecast_sdk::SinkKind::Audio;
        capabilities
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
        build_dash_manifest(&formats(), &[], caps, preferred_video_codec)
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
        );
        assert!(matches!(result, Err(ResolveError::NoCompatibleStream)));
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
        )
        .unwrap()
        .0;

        assert!(mpd.contains("<Label>English (Original)</Label>"));
        assert!(mpd.contains("lang=\"en\""));
        assert!(mpd.contains("value=\"main\""));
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
        )
        .unwrap()
        .0;

        assert!(!mpd.contains("contentType=\"text\""));
    }

    #[test]
    fn audio_only_sink_builds_audio_dash_manifest_without_video_set() {
        let mut audio_caps = caps(&[], &["opus", "aac"], &[], (0, 0));
        audio_caps.sink_kind = vibecast_sdk::SinkKind::Audio;
        let (mpd, duration) =
            build_dash_manifest(&formats(), &[], &audio_caps, PreferredVideoCodec::Auto).unwrap();

        assert!(!mpd.contains("contentType=\"video\""));
        assert!(mpd.contains("contentType=\"audio\""));
        assert!(mpd.contains("codecs=\"opus\""));
        assert!(duration.is_some());

        let (multi_mpd, _) = build_dash_manifest(
            &multilingual_formats(),
            &caption_tracks(),
            &audio_caps,
            PreferredVideoCodec::Auto,
        )
        .unwrap();
        assert!(!multi_mpd.contains("contentType=\"video\""));
        assert!(multi_mpd.contains("https://media.example/en-opus-high"));

        let incompatible_audio = caps(&[], &["flac"], &[], (0, 0));
        assert!(matches!(
            build_dash_manifest(
                &multilingual_formats(),
                &[],
                &incompatible_audio,
                PreferredVideoCodec::Auto,
            ),
            Err(ResolveError::NoCompatibleStream)
        ));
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
            .expect(1)
            .mount(&server)
            .await;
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
        let capabilities = caps(&["vp9"], &["opus"], &[], (1920, 1080));
        resolver
            .resolve(
                "dQw4w9WgXcQ",
                0.0,
                &capabilities,
                PreferredVideoCodec::Auto,
                None,
            )
            .await
            .unwrap();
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
        let mut audio_caps = caps(&[], &["opus"], &[], (0, 0));
        audio_caps.sink_kind = vibecast_sdk::SinkKind::Audio;
        // The second resolve reuses the cached TV config and player: the
        // mocks expect a single fetch of each.
        for _ in 0..2 {
            let media = resolver
                .resolve(
                    "dQw4w9WgXcQ",
                    0.0,
                    &audio_caps,
                    PreferredVideoCodec::Auto,
                    None,
                )
                .await
                .unwrap();
            let StreamSource::InlineManifest(manifest) = &media.streams[0].source else {
                panic!("expected an inline manifest");
            };
            assert!(
                manifest.contains("https://media.example/opus?itag=251&amp;n=zyx_3&amp;sig=aedcbf")
            );
            assert!(manifest.contains("https://media.example/opus-low?itag=250&amp;n=zyx_3"));
            // A format with neither URL nor cipher (SABR-only) is left out.
            assert!(!manifest.contains("id=\"249\""));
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
    async fn an_unplayable_vouched_response_falls_back_to_anonymous() {
        for vouched in [
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "LOGIN_REQUIRED", "reason": "Sign in"}
            })),
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "playabilityStatus": {"status": "UNPLAYABLE"}
            })),
            ResponseTemplate::new(500),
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

    #[test]
    fn a_challenge_error_names_its_cause() {
        // A time limit, a memory cap and a changed player each need a
        // different fix; the logged text must tell them apart.
        let message = ResolveError::from(ChallengeError::Timeout).to_string();
        assert!(message.contains("time limit"), "{message}");
        let message = ResolveError::from(ChallengeError::MissingFunction("n")).to_string();
        assert!(message.contains("no working n challenge"), "{message}");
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
        resolver
            .players
            .session(&resolver.http, &resolver.endpoints.player_js)
            .await
            .unwrap();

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
        while server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == "/tv")
            .count()
            < 2
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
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

        // A resolve is dropped when the sender picks another video or stops.
        let abandoned = tokio::time::timeout(Duration::from_millis(50), resolve_audio(&resolver));
        assert!(abandoned.await.is_err());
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
    /// including URLs in the experiment (`fexp` 52227522) that cuts
    /// undecoded clients off after about a minute. Prints no URLs: per-URL
    /// itag, status and byte counts, then totals.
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
        let mut audio_caps = caps(&[], &["opus", "aac"], &[], (0, 0));
        audio_caps.sink_kind = vibecast_sdk::SinkKind::Audio;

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

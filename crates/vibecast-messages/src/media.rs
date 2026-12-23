//! Media namespace messages (`urn:x-cast:com.google.cast.media`).
//!
//! Inbound: GET_STATUS, LOAD, PLAY, PAUSE, SEEK, STOP, SET_VOLUME, QUEUE_*.
//! Outbound: MEDIA_STATUS, LOAD_FAILED, INVALID_REQUEST, INVALID_PLAYER_STATE, QUEUE_ITEM_IDS, QUEUE_ITEMS.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::{IdleReason, MediaInfo, PlayerState, Volume, VolumeUpdate};

/// `MediaStatus.supportedMediaCommands` bitmask values. LOAD/PLAY/STOP/
/// GET_STATUS are always implicitly supported and never appear in the mask.
pub mod media_command {
    /// Pause is supported.
    pub const PAUSE: i64 = 1;
    /// Seek is supported.
    pub const SEEK: i64 = 2;
    /// Stream volume change is supported.
    pub const STREAM_VOLUME: i64 = 4;
    /// Stream mute is supported.
    pub const STREAM_MUTE: i64 = 8;
    /// Playback rate change (`SET_PLAYBACK_RATE`) is supported.
    pub const PLAYBACK_RATE: i64 = 1 << 13;

    /// Commands offered while IDLE (no PAUSE — nothing to pause).
    pub const IDLE: i64 = SEEK | STREAM_VOLUME;
    /// Base commands offered during active playback. Receivers OR in
    /// capability-gated bits such as [`PLAYBACK_RATE`].
    pub const ACTIVE: i64 = PAUSE | SEEK | STREAM_VOLUME | STREAM_MUTE;
}

/// Queue repeat mode in MEDIA_STATUS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepeatMode {
    /// No repeat.
    #[serde(rename = "REPEAT_OFF")]
    RepeatOff,
    /// Repeat the whole queue.
    #[serde(rename = "REPEAT_ALL")]
    RepeatAll,
    /// Repeat the current item.
    #[serde(rename = "REPEAT_SINGLE")]
    RepeatSingle,
    /// Repeat all and shuffle.
    #[serde(rename = "REPEAT_ALL_AND_SHUFFLE")]
    RepeatAllAndShuffle,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLoadQueueItem {
    media: MediaInfo,
    #[serde(default)]
    autoplay: Option<bool>,
    #[serde(default)]
    start_time: Option<f64>,
    #[serde(default)]
    custom_data: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLoadRequest {
    request_id: i64,
    #[serde(default)]
    media: Option<MediaInfo>,
    #[serde(default)]
    queue_data: Option<Value>,
    #[serde(default)]
    autoplay: Option<bool>,
    #[serde(default)]
    current_time: Option<f64>,
    #[serde(default)]
    playback_rate: Option<f64>,
    #[serde(default)]
    custom_data: Option<Value>,
}

// --- Inbound (sender -> receiver) -----------------------------------------

/// GET_STATUS request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaGetStatusRequest {
    /// Request id.
    pub request_id: i64,
    /// Optional media session filter.
    #[serde(default)]
    pub media_session_id: Option<i64>,
}

/// LOAD request (app-facing — resolved by the active app's session).
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "RawLoadRequest")]
pub struct LoadRequest {
    /// Request id.
    pub request_id: i64,
    /// Media descriptor to load.
    pub media: MediaInfo,
    /// Whether playback starts automatically.
    pub autoplay: bool,
    /// Resume position in seconds.
    pub current_time: f64,
    /// Initial playback speed multiplier, if provided by the sender (forwarded
    /// unvalidated when the player supports variable playback rate, or cleared
    /// to `None` by the hub otherwise; callers must enforce
    /// `(0.0, MAX_PLAYBACK_RATE]`).
    pub playback_rate: Option<f64>,
    /// Top-level `LOAD.customData` (distinct from `media.customData`); on
    /// `queueData`-only loads without top-level `customData`, falls back to
    /// `queueData.items[startIndex].customData`.
    pub custom_data: Option<Value>,
}

impl TryFrom<RawLoadRequest> for LoadRequest {
    type Error = &'static str;

    fn try_from(raw: RawLoadRequest) -> Result<Self, Self::Error> {
        let queue_start_time = raw
            .queue_data
            .as_ref()
            .and_then(|q| q.get("startTime"))
            .and_then(Value::as_f64);
        let (media, current_time, autoplay, custom_data) = if let Some(media) = raw.media {
            let current_time = raw.current_time.or(queue_start_time).unwrap_or(0.0);
            let autoplay = raw.autoplay.unwrap_or(true);
            (media, current_time, autoplay, raw.custom_data)
        } else {
            let queue = raw
                .queue_data
                .as_ref()
                .and_then(Value::as_object)
                .ok_or("LOAD request missing both media and queueData")?;
            let idx = match queue.get("startIndex") {
                None | Some(Value::Null) => 0usize,
                Some(v) => v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or("LOAD queueData has invalid startIndex")?,
            };
            let items = queue
                .get("items")
                .and_then(Value::as_array)
                .ok_or("LOAD queueData missing item at startIndex")?;
            let item_val = items
                .get(idx)
                .cloned()
                .ok_or("LOAD queueData missing item at startIndex")?;
            let item: RawLoadQueueItem =
                serde_json::from_value(item_val).map_err(|_| "LOAD queueData item is invalid")?;
            let current_time = raw
                .current_time
                .or(item.start_time)
                .or(queue_start_time)
                .unwrap_or(0.0);
            let autoplay = raw.autoplay.or(item.autoplay).unwrap_or(true);
            let custom_data = raw.custom_data.or(item.custom_data);
            (item.media, current_time, autoplay, custom_data)
        };
        Ok(Self {
            request_id: raw.request_id,
            media,
            autoplay,
            current_time,
            playback_rate: raw.playback_rate,
            custom_data,
        })
    }
}

/// PLAY request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayRequest {
    /// Request id.
    pub request_id: i64,
    /// Media session id.
    pub media_session_id: i64,
}

/// PAUSE request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PauseRequest {
    /// Request id.
    pub request_id: i64,
    /// Media session id.
    pub media_session_id: i64,
}

/// SEEK request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeekRequest {
    /// Request id.
    pub request_id: i64,
    /// Media session id.
    pub media_session_id: i64,
    /// Target position in seconds.
    pub current_time: f64,
    /// Optional resume state.
    #[serde(default)]
    pub resume_state: Option<String>,
}

/// Media STOP request (distinct from the receiver STOP).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaStopRequest {
    /// Request id.
    pub request_id: i64,
    /// Media session id.
    pub media_session_id: i64,
}

/// Media SET_VOLUME request (partial volume update).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaSetVolumeRequest {
    /// Request id.
    pub request_id: i64,
    /// Media session id.
    pub media_session_id: i64,
    /// Volume fields to apply.
    pub volume: VolumeUpdate,
}

/// SET_PLAYBACK_RATE request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetPlaybackRateRequest {
    /// Request id.
    pub request_id: i64,
    /// Optional media session id (may be omitted for pre-`LOAD` requests,
    /// during an in-flight `LOAD`, or while idle after `STOP`/`Idle(Finished)`).
    #[serde(default)]
    pub media_session_id: Option<i64>,
    /// Target playback speed multiplier.
    pub playback_rate: f64,
    /// App-specific custom data.
    #[serde(default)]
    pub custom_data: Option<Value>,
}

/// QUEUE_LOAD request (accepted but not queued — single-item playback only).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueLoadRequest {
    /// Request id.
    pub request_id: i64,
}

/// QUEUE_GET_ITEM_IDS request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueGetItemIdsRequest {
    /// Request id.
    pub request_id: i64,
    /// Optional media session filter.
    #[serde(default)]
    pub media_session_id: Option<i64>,
}

/// QUEUE_GET_ITEMS request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueGetItemsRequest {
    /// Request id.
    pub request_id: i64,
    /// Optional media session filter.
    #[serde(default)]
    pub media_session_id: Option<i64>,
    /// Queue item ids to fetch.
    pub item_ids: Vec<i64>,
}

/// QUEUE_UPDATE request.
///
/// Under single-item playback, the receiver seeks to `current_time.max(0.0)`
/// when `current_time` is finite, `jump.unwrap_or(0)` is `0`, and the session
/// has non-idle media (`player_state != Idle`), broadcasting `MEDIA_STATUS`
/// with `request_id`. Otherwise, it replies to the requesting sender with the
/// session's current `MEDIA_STATUS` carrying `request_id` (empty `status` when
/// idle with no media and no idle reason). The receiver ignores unknown
/// sessions.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueUpdateRequest {
    /// Request id.
    pub request_id: i64,
    /// Media session id.
    pub media_session_id: i64,
    /// Target queue item id, if specified.
    #[serde(default)]
    pub current_item_id: Option<i64>,
    /// Target position in seconds, if specified.
    #[serde(default)]
    pub current_time: Option<f64>,
    /// Relative item jump offset (e.g. `1` next, `-1` previous).
    #[serde(default)]
    pub jump: Option<i64>,
    /// Queue repeat mode update, if specified.
    #[serde(default)]
    pub repeat_mode: Option<RepeatMode>,
    /// Queue sequence number (accepted on the wire, not checked under single-item playback).
    #[serde(default)]
    pub sequence_number: Option<i64>,
    /// App-specific custom data.
    #[serde(default)]
    pub custom_data: Option<Value>,
}

/// Discriminated union of inbound media namespace requests.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MediaRequest {
    /// GET_STATUS.
    GetStatus(MediaGetStatusRequest),
    /// LOAD.
    Load(Box<LoadRequest>),
    /// PLAY.
    Play(PlayRequest),
    /// PAUSE.
    Pause(PauseRequest),
    /// SEEK.
    Seek(SeekRequest),
    /// STOP.
    Stop(MediaStopRequest),
    /// SET_VOLUME.
    SetVolume(MediaSetVolumeRequest),
    /// SET_PLAYBACK_RATE.
    SetPlaybackRate(SetPlaybackRateRequest),
    /// QUEUE_LOAD.
    QueueLoad(QueueLoadRequest),
    /// QUEUE_GET_ITEM_IDS.
    QueueGetItemIds(QueueGetItemIdsRequest),
    /// QUEUE_GET_ITEMS.
    QueueGetItems(QueueGetItemsRequest),
    /// QUEUE_UPDATE.
    QueueUpdate(QueueUpdateRequest),
}

impl MediaRequest {
    /// The request id carried by any variant.
    #[must_use]
    pub fn request_id(&self) -> i64 {
        match self {
            MediaRequest::GetStatus(r) => r.request_id,
            MediaRequest::Load(r) => r.request_id,
            MediaRequest::Play(r) => r.request_id,
            MediaRequest::Pause(r) => r.request_id,
            MediaRequest::Seek(r) => r.request_id,
            MediaRequest::Stop(r) => r.request_id,
            MediaRequest::SetVolume(r) => r.request_id,
            MediaRequest::SetPlaybackRate(r) => r.request_id,
            MediaRequest::QueueLoad(r) => r.request_id,
            MediaRequest::QueueGetItemIds(r) => r.request_id,
            MediaRequest::QueueGetItems(r) => r.request_id,
            MediaRequest::QueueUpdate(r) => r.request_id,
        }
    }
}

// --- Sub-models -----------------------------------------------------------

/// Extended status shown during loading (player_state = "LOADING").
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtendedStatus {
    /// Extended player state (e.g. "LOADING").
    pub player_state: String,
    /// Media being prepared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaInfo>,
    /// Media session id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_session_id: Option<i64>,
}

/// A single media-session status entry within a MEDIA_STATUS response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaStatus {
    /// Media session id.
    pub media_session_id: i64,
    /// Current media (omitted while IDLE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaInfo>,
    /// Playback state.
    #[serde(default)]
    pub player_state: PlayerState,
    /// Current position in seconds.
    #[serde(default)]
    pub current_time: f64,
    /// Supported command bitmask.
    #[serde(default)]
    pub supported_media_commands: i64,
    /// Current volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<Volume>,
    /// Idle reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_reason: Option<IdleReason>,
    /// App-specific data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_data: Option<Value>,
    /// Playback rate (active speed while `PLAYING` or during `LOADING`
    /// extended status; `0.0` otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playback_rate: Option<f64>,
    /// Current queue item id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_item_id: Option<i64>,
    /// Queue repeat mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_mode: Option<RepeatMode>,
    /// Extended (loading) status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_status: Option<ExtendedStatus>,
}

// --- Outbound (receiver -> sender) ----------------------------------------

/// MEDIA_STATUS response/broadcast.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaStatusResponse {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Request id (0 for broadcasts).
    pub request_id: i64,
    /// Status entries (empty when there is no active media).
    pub status: Vec<MediaStatus>,
}

impl MediaStatusResponse {
    /// Build a MEDIA_STATUS response.
    #[must_use]
    pub fn new(request_id: i64, status: Vec<MediaStatus>) -> Self {
        Self {
            kind: "MEDIA_STATUS",
            request_id,
            status,
        }
    }
}

/// LOAD_FAILED response.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadFailedResponse {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Request id.
    pub request_id: i64,
    /// Failure reason code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Numeric Google Cast `MediaError.DetailedErrorCode` value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detailed_error_code: Option<i32>,
}

impl LoadFailedResponse {
    /// Build a LOAD_FAILED response.
    #[must_use]
    pub fn new(request_id: i64, reason: impl Into<String>) -> Self {
        Self {
            kind: "LOAD_FAILED",
            request_id,
            reason: Some(reason.into()),
            detailed_error_code: None,
        }
    }

    /// Attach a numeric Google Cast `detailedErrorCode`.
    #[must_use]
    pub fn with_detailed_error_code(mut self, code: Option<i32>) -> Self {
        self.detailed_error_code = code;
        self
    }
}

/// LOAD_CANCELLED response: another load or a stop ended this one first.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadCancelledResponse {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Request id.
    pub request_id: i64,
}

impl LoadCancelledResponse {
    /// Build a LOAD_CANCELLED response.
    #[must_use]
    pub fn new(request_id: i64) -> Self {
        Self {
            kind: "LOAD_CANCELLED",
            request_id,
        }
    }
}

/// INVALID_REQUEST response for the media namespace.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaInvalidRequestResponse {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Request id.
    pub request_id: i64,
    /// Failure reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl MediaInvalidRequestResponse {
    /// Build an INVALID_REQUEST response.
    #[must_use]
    pub fn new(request_id: i64, reason: impl Into<String>) -> Self {
        Self {
            kind: "INVALID_REQUEST",
            request_id,
            reason: Some(reason.into()),
        }
    }
}

/// A queue item returned in QUEUE_ITEMS responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueItem {
    /// Queue item id.
    pub item_id: i64,
    /// Media descriptor for this item.
    pub media: MediaInfo,
    /// Whether playback starts automatically.
    pub autoplay: bool,
    /// Start position in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<f64>,
}

/// INVALID_PLAYER_STATE response for the media namespace.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaInvalidPlayerStateResponse {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Request id.
    pub request_id: i64,
    /// Failure reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl MediaInvalidPlayerStateResponse {
    /// Build an INVALID_PLAYER_STATE response.
    #[must_use]
    pub fn new(request_id: i64, reason: impl Into<String>) -> Self {
        Self {
            kind: "INVALID_PLAYER_STATE",
            request_id,
            reason: Some(reason.into()),
        }
    }
}

/// QUEUE_ITEM_IDS response.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueItemIdsResponse {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Request id.
    pub request_id: i64,
    /// Item ids.
    pub item_ids: Vec<i64>,
    /// Sequence number.
    pub sequence_number: i64,
}

impl QueueItemIdsResponse {
    /// Build a QUEUE_ITEM_IDS response.
    #[must_use]
    pub fn new(request_id: i64, item_ids: Vec<i64>) -> Self {
        Self {
            kind: "QUEUE_ITEM_IDS",
            request_id,
            item_ids,
            sequence_number: 0,
        }
    }
}

/// QUEUE_ITEMS response.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueItemsResponse {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Request id.
    pub request_id: i64,
    /// Queue items matching the requested ids.
    pub items: Vec<QueueItem>,
}

impl QueueItemsResponse {
    /// Build a QUEUE_ITEMS response.
    #[must_use]
    pub fn new(request_id: i64, items: Vec<QueueItem>) -> Self {
        Self {
            kind: "QUEUE_ITEMS",
            request_id,
            items,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_load_request_via_union() {
        let request: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 8,
            "media": {"contentId": "egWnL16", "contentType": "video/mp4"},
            "autoplay": true,
            "currentTime": 12.5
        }))
        .unwrap();
        match request {
            MediaRequest::Load(load) => {
                assert_eq!(load.request_id, 8);
                assert_eq!(load.media.content_id, "egWnL16");
                assert_eq!(load.current_time, 12.5);
                assert!(load.autoplay);
            }
            _ => panic!("expected LOAD"),
        }
    }

    #[test]
    fn parses_seek_and_reports_request_id() {
        let request: MediaRequest = serde_json::from_value(json!({
            "type": "SEEK", "requestId": 3, "mediaSessionId": 1, "currentTime": 42.0
        }))
        .unwrap();
        assert_eq!(request.request_id(), 3);
        assert!(matches!(request, MediaRequest::Seek(_)));
    }

    #[test]
    fn unknown_media_type_fails_to_parse() {
        let result: Result<MediaRequest, _> =
            serde_json::from_value(json!({"type": "BOGUS", "requestId": 1}));
        assert!(result.is_err());
    }

    #[test]
    fn media_status_serializes_camel_case_and_omits_none() {
        let status = MediaStatus {
            media_session_id: 2,
            media: None,
            player_state: PlayerState::Playing,
            current_time: 10.0,
            supported_media_commands: media_command::ACTIVE,
            volume: None,
            idle_reason: None,
            custom_data: None,
            playback_rate: Some(1.0),
            current_item_id: Some(1),
            repeat_mode: Some(RepeatMode::RepeatOff),
            extended_status: None,
        };
        let value = serde_json::to_value(MediaStatusResponse::new(5, vec![status])).unwrap();
        assert_eq!(value["type"], "MEDIA_STATUS");
        assert_eq!(value["requestId"], 5);
        assert_eq!(value["status"][0]["playerState"], "PLAYING");
        assert_eq!(
            value["status"][0]["supportedMediaCommands"],
            media_command::ACTIVE
        );
        assert_eq!(media_command::ACTIVE, 15);
        assert_eq!(media_command::PLAYBACK_RATE, 8192);
        assert_eq!(value["status"][0]["repeatMode"], "REPEAT_OFF");
        assert!(value["status"][0].get("media").is_none());
    }

    #[test]
    fn parses_queue_data_only_load_request_with_playback_rate() {
        let request: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 646110001,
            "autoplay": true,
            "currentTime": 417.848,
            "playbackRate": 1.5,
            "queueData": {
                "items": [{
                    "autoplay": true,
                    "media": {
                        "contentId": "1705009050",
                        "contentType": "audio/mpeg",
                        "duration": null,
                        "metadata": {
                            "images": [{"height": 0, "url": "", "width": 0}],
                            "metadataType": 5,
                            "title": ""
                        },
                        "streamType": "BUFFERED"
                    },
                    "preloadTime": 0
                }],
                "repeatMode": "REPEAT_OFF",
                "shuffle": false,
                "startIndex": 0,
                "startTime": 417.848
            }
        }))
        .unwrap();
        match request {
            MediaRequest::Load(load) => {
                assert_eq!(load.request_id, 646110001);
                assert_eq!(load.media.content_id, "1705009050");
                assert_eq!(load.media.duration, None);
                assert_eq!(load.media.metadata.as_ref().unwrap().metadata_type, 5);
                assert!(load.autoplay);
                assert_eq!(load.current_time, 417.848);
                assert_eq!(load.playback_rate, Some(1.5));
                assert_eq!(load.custom_data, None);
            }
            _ => panic!("expected LOAD"),
        }
    }

    #[test]
    fn parses_queue_data_fallbacks_and_start_index() {
        let request: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 10,
            "queueData": {
                "startIndex": 1,
                "startTime": 90.0,
                "items": [
                    {
                        "media": {"contentId": "first", "contentType": "audio/mpeg"}
                    },
                    {
                        "autoplay": false,
                        "startTime": 42.5,
                        "customData": {"origin": "item"},
                        "media": {"contentId": "second", "contentType": "audio/mpeg"}
                    }
                ]
            }
        }))
        .unwrap();
        match request {
            MediaRequest::Load(load) => {
                assert_eq!(load.media.content_id, "second");
                assert!(!load.autoplay);
                assert_eq!(load.current_time, 42.5);
                assert_eq!(load.custom_data, Some(json!({"origin": "item"})));
                assert_eq!(load.playback_rate, None);
            }
            _ => panic!("expected LOAD"),
        }

        let queue_start: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 11,
            "queueData": {
                "startTime": 77.0,
                "items": [
                    {"media": {"contentId": "only", "contentType": "audio/mpeg"}}
                ]
            }
        }))
        .unwrap();
        match queue_start {
            MediaRequest::Load(load) => {
                assert_eq!(load.media.content_id, "only");
                assert!(load.autoplay);
                assert_eq!(load.current_time, 77.0);
            }
            _ => panic!("expected LOAD"),
        }
    }

    #[test]
    fn rejects_invalid_load_requests() {
        for payload in [
            json!({"type": "LOAD", "requestId": 1}),
            json!({"type": "LOAD", "requestId": 2, "queueData": {"items": []}}),
            json!({
                "type": "LOAD",
                "requestId": 3,
                "queueData": {
                    "startIndex": 2,
                    "items": [{"media": {"contentId": "a", "contentType": "audio/mpeg"}}]
                }
            }),
            json!({
                "type": "LOAD",
                "requestId": 4,
                "queueData": {
                    "startIndex": -1,
                    "items": [{"media": {"contentId": "a", "contentType": "audio/mpeg"}}]
                }
            }),
            json!({
                "type": "LOAD",
                "requestId": 5,
                "queueData": {
                    "startIndex": "bad",
                    "items": [{"media": {"contentId": "a", "contentType": "audio/mpeg"}}]
                }
            }),
            json!({
                "type": "LOAD",
                "requestId": 6,
                "queueData": {"items": null}
            }),
        ] {
            let result: Result<MediaRequest, _> = serde_json::from_value(payload);
            assert!(result.is_err());
        }
    }

    #[test]
    fn tolerates_malformed_unused_queue_data() {
        let null_items: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 20,
            "media": {"contentId": "top", "contentType": "audio/mpeg"},
            "queueData": {"items": null, "startTime": 12.0}
        }))
        .unwrap();
        match null_items {
            MediaRequest::Load(load) => {
                assert_eq!(load.media.content_id, "top");
                assert_eq!(load.current_time, 12.0);
            }
            _ => panic!("expected LOAD"),
        }

        let neg_index: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 21,
            "media": {"contentId": "top2", "contentType": "audio/mpeg"},
            "queueData": {"startIndex": -1, "items": [{"itemId": 1}]}
        }))
        .unwrap();
        match neg_index {
            MediaRequest::Load(load) => {
                assert_eq!(load.media.content_id, "top2");
                assert_eq!(load.current_time, 0.0);
            }
            _ => panic!("expected LOAD"),
        }

        let sparse_queue: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 22,
            "queueData": {
                "startIndex": 1,
                "items": [
                    {"itemId": 99},
                    {"media": {"contentId": "selected", "contentType": "audio/mpeg"}}
                ]
            }
        }))
        .unwrap();
        match sparse_queue {
            MediaRequest::Load(load) => {
                assert_eq!(load.media.content_id, "selected");
            }
            _ => panic!("expected LOAD"),
        }
    }

    #[test]
    fn parses_queue_update_variants_and_reports_request_id() {
        let next: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_UPDATE",
            "requestId": 11,
            "mediaSessionId": 2,
            "jump": 1,
            "sequenceNumber": 42
        }))
        .unwrap();
        assert_eq!(next.request_id(), 11);
        match next {
            MediaRequest::QueueUpdate(r) => {
                assert_eq!(r.media_session_id, 2);
                assert_eq!(r.jump, Some(1));
                assert_eq!(r.sequence_number, Some(42));
                assert_eq!(r.current_time, None);
                assert_eq!(r.current_item_id, None);
                assert_eq!(r.repeat_mode, None);
                assert_eq!(r.custom_data, None);
            }
            _ => panic!("expected QUEUE_UPDATE"),
        }

        let prev: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_UPDATE",
            "requestId": 12,
            "mediaSessionId": 2,
            "jump": -1
        }))
        .unwrap();
        assert_eq!(prev.request_id(), 12);
        match prev {
            MediaRequest::QueueUpdate(r) => {
                assert_eq!(r.jump, Some(-1));
                assert_eq!(r.sequence_number, None);
            }
            _ => panic!("expected QUEUE_UPDATE"),
        }

        let seek: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_UPDATE",
            "requestId": 13,
            "mediaSessionId": 2,
            "currentTime": 27.5,
            "currentItemId": 1,
            "repeatMode": "REPEAT_OFF",
            "sequenceNumber": 7,
            "customData": {"source": "remote"}
        }))
        .unwrap();
        assert_eq!(seek.request_id(), 13);
        match seek {
            MediaRequest::QueueUpdate(r) => {
                assert_eq!(r.current_time, Some(27.5));
                assert_eq!(r.current_item_id, Some(1));
                assert_eq!(r.jump, None);
                assert_eq!(r.repeat_mode, Some(RepeatMode::RepeatOff));
                assert_eq!(r.sequence_number, Some(7));
                assert_eq!(r.custom_data, Some(json!({"source": "remote"})));
            }
            _ => panic!("expected QUEUE_UPDATE"),
        }
    }

    #[test]
    fn load_failed_serializes() {
        let value = serde_json::to_value(LoadFailedResponse::new(7, "AUTH_REQUIRED")).unwrap();
        assert_eq!(value["type"], "LOAD_FAILED");
        assert_eq!(value["requestId"], 7);
        assert_eq!(value["reason"], "AUTH_REQUIRED");
        assert!(value.get("detailedErrorCode").is_none());

        let with_code = serde_json::to_value(
            LoadFailedResponse::new(8, "UPSTREAM_FAILURE").with_detailed_error_code(Some(103)),
        )
        .unwrap();
        assert_eq!(with_code["type"], "LOAD_FAILED");
        assert_eq!(with_code["requestId"], 8);
        assert_eq!(with_code["reason"], "UPSTREAM_FAILURE");
        assert_eq!(with_code["detailedErrorCode"], 103);
    }

    #[test]
    fn parses_queue_get_items_request_via_union() {
        let request: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_GET_ITEMS",
            "requestId": 12,
            "mediaSessionId": 3,
            "itemIds": [1, 4]
        }))
        .unwrap();
        assert_eq!(request.request_id(), 12);
        match request {
            MediaRequest::QueueGetItems(r) => {
                assert_eq!(r.media_session_id, Some(3));
                assert_eq!(r.item_ids, vec![1, 4]);
            }
            _ => panic!("expected QUEUE_GET_ITEMS"),
        }
    }

    #[test]
    fn queue_items_response_serializes_and_round_trips_item() {
        let media: MediaInfo = serde_json::from_value(json!({
            "contentId": "vid-1",
            "contentType": "video/mp4"
        }))
        .unwrap();
        let item = QueueItem {
            item_id: 1,
            media: media.clone(),
            autoplay: true,
            start_time: None,
        };
        let value = serde_json::to_value(QueueItemsResponse::new(15, vec![item])).unwrap();
        assert_eq!(value["type"], "QUEUE_ITEMS");
        assert_eq!(value["requestId"], 15);
        assert_eq!(value["items"][0]["itemId"], 1);
        assert_eq!(value["items"][0]["media"]["contentId"], "vid-1");
        assert_eq!(value["items"][0]["autoplay"], true);
        assert!(value["items"][0].get("startTime").is_none());

        let parsed: QueueItem = serde_json::from_value(value["items"][0].clone()).unwrap();
        assert_eq!(parsed.item_id, 1);
        assert_eq!(parsed.media.content_id, "vid-1");
        assert!(parsed.autoplay);
        assert_eq!(parsed.start_time, None);

        let with_start = QueueItem {
            item_id: 2,
            media,
            autoplay: false,
            start_time: Some(30.5),
        };
        let with_start_json = serde_json::to_value(&with_start).unwrap();
        assert_eq!(with_start_json["startTime"], 30.5);
        let parsed_start: QueueItem = serde_json::from_value(with_start_json).unwrap();
        assert_eq!(parsed_start.start_time, Some(30.5));
        assert!(!parsed_start.autoplay);
    }

    #[test]
    fn invalid_player_state_serializes() {
        let value =
            serde_json::to_value(MediaInvalidPlayerStateResponse::new(9, "No media loaded"))
                .unwrap();
        assert_eq!(value["type"], "INVALID_PLAYER_STATE");
        assert_eq!(value["requestId"], 9);
        assert_eq!(value["reason"], "No media loaded");
    }
}

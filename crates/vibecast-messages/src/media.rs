//! Media namespace messages (`urn:x-cast:com.google.cast.media`).
//!
//! Inbound: GET_STATUS, LOAD, PLAY, PAUSE, SEEK, STOP, SET_VOLUME, QUEUE_LOAD, QUEUE_GET_ITEM_IDS,
//! QUEUE_GET_ITEMS, QUEUE_UPDATE.
//! Outbound: MEDIA_STATUS, LOAD_FAILED, INVALID_REQUEST, INVALID_PLAYER_STATE, QUEUE_ITEM_IDS, QUEUE_ITEMS.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::{IdleReason, MediaInfo, PlayerState, Volume, VolumeUpdate};
use crate::util::{known_or_none, null_as_default};

/// Maximum number of queue items accepted in a `LOAD.queueData` or `QUEUE_LOAD`.
pub const MAX_QUEUE_ITEMS: usize = 1000;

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
    /// Skip to the next queue item (`QUEUE_UPDATE` with positive `jump`) is supported.
    pub const QUEUE_NEXT: i64 = 1 << 6;
    /// Skip to the previous queue item (`QUEUE_UPDATE` with negative `jump`) is supported.
    pub const QUEUE_PREV: i64 = 1 << 7;
    /// Playback rate change (`SET_PLAYBACK_RATE`) is supported.
    pub const PLAYBACK_RATE: i64 = 1 << 13;

    /// Commands offered while IDLE (no PAUSE — nothing to pause).
    pub const IDLE: i64 = SEEK | STREAM_VOLUME;
    /// Base commands offered during active playback. Receivers OR in
    /// capability-gated ([`PLAYBACK_RATE`]) and queue-state-gated
    /// ([`QUEUE_NEXT`], [`QUEUE_PREV`]) bits dynamically.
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

/// A flag that only a JSON `false` clears. VLC 3 sends `"autoplay":"false"` as a
/// string, expects playback to start and sends no PLAY after the load.
fn is_set(flag: Value) -> bool {
    flag != Value::Bool(false)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLoadQueueItem {
    media: MediaInfo,
    #[serde(default)]
    autoplay: Option<Value>,
    #[serde(default)]
    start_time: Option<f64>,
    #[serde(default)]
    playback_duration: Option<f64>,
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
    autoplay: Option<Value>,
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
    /// Media session id. Not applied: the reply always covers the current session.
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

/// One parsed item from a Cast `LOAD.queueData` or `QUEUE_LOAD` queue.
#[derive(Debug, Clone)]
pub struct LoadQueueItem {
    /// Media descriptor for this item.
    pub media: MediaInfo,
    /// Whether playback starts automatically when this item becomes active.
    pub autoplay: bool,
    /// Start position in seconds for this item, if specified.
    pub start_time: Option<f64>,
    /// Optional per-item custom data.
    pub custom_data: Option<Value>,
}

/// Parsed queue attached to a `LOAD` or `QUEUE_LOAD` request.
#[derive(Debug, Clone)]
pub struct LoadQueue {
    /// Queue items in playback order (non-empty, bounded by [`MAX_QUEUE_ITEMS`]).
    pub items: Vec<LoadQueueItem>,
    /// Index into `items` of the initial active item.
    pub start_index: usize,
    /// Queue repeat mode (defaults to [`RepeatMode::RepeatOff`]).
    pub repeat_mode: RepeatMode,
    /// Optional top-level `customData` from the `LOAD` or `QUEUE_LOAD` request, shared across all items.
    pub custom_data: Option<Value>,
}

/// Inbound `LOAD` or `QUEUE_LOAD` request carrying the initial app-facing
/// [`LoadRequest`] plus any parsed [`LoadQueue`].
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "RawLoadRequest")]
pub struct InboundLoadRequest {
    /// Initial item to resolve and play.
    pub load: LoadRequest,
    /// Parsed queue when the request supplied valid `queueData.items` (on `LOAD`)
    /// or `items` (on `QUEUE_LOAD`).
    pub queue: Option<LoadQueue>,
}

fn parse_start_index(raw: Option<&Value>, err: &'static str) -> Result<usize, &'static str> {
    match raw {
        None | Some(Value::Null) => Ok(0),
        Some(v) => v.as_u64().and_then(|n| usize::try_from(n).ok()).ok_or(err),
    }
}

fn build_queue_item(mut raw: RawLoadQueueItem) -> LoadQueueItem {
    if raw.media.duration.is_none() {
        raw.media.duration = raw
            .playback_duration
            .filter(|duration| duration.is_finite() && *duration > 0.0);
    }
    let autoplay = raw.autoplay.is_none_or(is_set);
    let start_time = raw.start_time.filter(|t| t.is_finite() && *t >= 0.0);
    LoadQueueItem {
        media: raw.media,
        autoplay,
        start_time,
        custom_data: raw.custom_data,
    }
}

fn parse_queue_items(
    items: &[Value],
    idx: usize,
    repeat_mode: RepeatMode,
    custom_data: Option<Value>,
    is_queue_load: bool,
) -> Result<(LoadQueue, Option<Value>), &'static str> {
    if items.len() > MAX_QUEUE_ITEMS {
        return Err(if is_queue_load {
            "QUEUE_LOAD exceeds maximum item count"
        } else {
            "LOAD queueData exceeds maximum item count"
        });
    }
    let selected_val = items.get(idx).ok_or(if is_queue_load {
        "QUEUE_LOAD missing item at startIndex"
    } else {
        "LOAD queueData missing item at startIndex"
    })?;
    let selected_raw = RawLoadQueueItem::deserialize(selected_val).map_err(|_| {
        if is_queue_load {
            "QUEUE_LOAD item is invalid"
        } else {
            "LOAD queueData item is invalid"
        }
    })?;
    let selected_autoplay = selected_raw.autoplay.clone();
    let mut selected_item = Some(build_queue_item(selected_raw));

    let mut parsed = Vec::with_capacity(items.len());
    let mut start_index = 0;
    for (i, val) in items.iter().enumerate() {
        if i == idx {
            start_index = parsed.len();
            if let Some(item) = selected_item.take() {
                parsed.push(item);
            }
        } else if let Ok(raw) = RawLoadQueueItem::deserialize(val) {
            parsed.push(build_queue_item(raw));
        }
    }
    Ok((
        LoadQueue {
            items: parsed,
            start_index,
            repeat_mode,
            custom_data,
        },
        selected_autoplay,
    ))
}

fn parse_load_queue_data(
    queue_data: Option<&Value>,
    custom_data: Option<&Value>,
) -> Result<(LoadQueue, Option<Value>), &'static str> {
    let queue_obj = queue_data
        .and_then(Value::as_object)
        .ok_or("LOAD request missing both media and queueData")?;
    let idx = parse_start_index(
        queue_obj.get("startIndex"),
        "LOAD queueData has invalid startIndex",
    )?;
    let items = queue_obj
        .get("items")
        .and_then(Value::as_array)
        .ok_or("LOAD queueData missing item at startIndex")?;
    let repeat_mode = queue_obj
        .get("repeatMode")
        .and_then(|v| RepeatMode::deserialize(v).ok())
        .unwrap_or(RepeatMode::RepeatOff);
    parse_queue_items(items, idx, repeat_mode, custom_data.cloned(), false)
}

fn build_initial_load(
    request_id: i64,
    queue: &LoadQueue,
    autoplay: bool,
    current_time: f64,
    playback_rate: Option<f64>,
) -> LoadRequest {
    let selected = &queue.items[queue.start_index];
    let custom_data = queue
        .custom_data
        .clone()
        .or_else(|| selected.custom_data.clone());
    LoadRequest {
        request_id,
        media: selected.media.clone(),
        autoplay,
        current_time,
        playback_rate,
        custom_data,
    }
}

impl TryFrom<RawLoadRequest> for InboundLoadRequest {
    type Error = &'static str;

    fn try_from(raw: RawLoadRequest) -> Result<Self, Self::Error> {
        let queue_start_time = raw
            .queue_data
            .as_ref()
            .and_then(|q| q.get("startTime"))
            .and_then(Value::as_f64);
        if let Some(media) = raw.media {
            let current_time = raw.current_time.or(queue_start_time).unwrap_or(0.0);
            let autoplay = raw.autoplay.is_none_or(is_set);
            let queue = raw
                .queue_data
                .as_ref()
                .and_then(|qd| parse_load_queue_data(Some(qd), raw.custom_data.as_ref()).ok())
                .map(|(queue, _)| queue);
            return Ok(Self {
                load: LoadRequest {
                    request_id: raw.request_id,
                    media,
                    autoplay,
                    current_time,
                    playback_rate: raw.playback_rate,
                    custom_data: raw.custom_data,
                },
                queue,
            });
        }
        let (queue, selected_autoplay) =
            parse_load_queue_data(raw.queue_data.as_ref(), raw.custom_data.as_ref())?;
        let selected = &queue.items[queue.start_index];
        let current_time = raw
            .current_time
            .or(selected.start_time)
            .or(queue_start_time)
            .unwrap_or(0.0);
        let autoplay = raw
            .autoplay
            .filter(|v| !v.is_null())
            .or(selected_autoplay)
            .is_none_or(is_set);
        let load = build_initial_load(
            raw.request_id,
            &queue,
            autoplay,
            current_time,
            raw.playback_rate,
        );
        Ok(Self {
            load,
            queue: Some(queue),
        })
    }
}

impl TryFrom<RawLoadRequest> for LoadRequest {
    type Error = &'static str;

    fn try_from(raw: RawLoadRequest) -> Result<Self, Self::Error> {
        InboundLoadRequest::try_from(raw).map(|req| req.load)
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

/// SEEK request. One with neither `current_time` nor `resume_state` is refused.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeekRequest {
    /// Request id.
    pub request_id: i64,
    /// Media session id.
    pub media_session_id: i64,
    /// Target position in seconds. Without it, only `resume_state` applies.
    #[serde(default)]
    pub current_time: Option<f64>,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawQueueLoadRequest {
    request_id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    items: Vec<Value>,
    #[serde(default)]
    start_index: Option<Value>,
    #[serde(default, deserialize_with = "known_or_none")]
    repeat_mode: Option<RepeatMode>,
    #[serde(default)]
    current_time: Option<f64>,
    #[serde(default)]
    playback_rate: Option<f64>,
    #[serde(default)]
    custom_data: Option<Value>,
}

/// QUEUE_LOAD request. An empty `items` list leaves playback unchanged and
/// replies with the current `MEDIA_STATUS`; non-empty `items` load the queue.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "RawQueueLoadRequest")]
pub struct QueueLoadRequest {
    /// Request id.
    pub request_id: i64,
    /// Parsed queue load when `items` is non-empty.
    pub load: Option<Box<InboundLoadRequest>>,
}

impl TryFrom<RawQueueLoadRequest> for QueueLoadRequest {
    type Error = &'static str;

    fn try_from(raw: RawQueueLoadRequest) -> Result<Self, Self::Error> {
        if raw.items.is_empty() {
            return Ok(Self {
                request_id: raw.request_id,
                load: None,
            });
        }
        let idx = parse_start_index(
            raw.start_index.as_ref(),
            "QUEUE_LOAD has invalid startIndex",
        )?;
        let (queue, _selected_autoplay) = parse_queue_items(
            &raw.items,
            idx,
            raw.repeat_mode.unwrap_or(RepeatMode::RepeatOff),
            raw.custom_data,
            true,
        )?;
        let selected = &queue.items[queue.start_index];
        let current_time = raw.current_time.or(selected.start_time).unwrap_or(0.0);
        let load = build_initial_load(
            raw.request_id,
            &queue,
            selected.autoplay,
            current_time,
            raw.playback_rate,
        );
        Ok(Self {
            request_id: raw.request_id,
            load: Some(Box::new(InboundLoadRequest {
                load,
                queue: Some(queue),
            })),
        })
    }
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
/// Supports jumping to another queue item (`current_item_id` or `jump`),
/// updating `repeat_mode`, and seeking via `current_time`. Out-of-bounds jumps
/// or no-op updates reply with the current `MEDIA_STATUS` carrying `request_id`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueUpdateRequest {
    /// Request id.
    pub request_id: i64,
    /// Media session id.
    pub media_session_id: i64,
    /// Target queue item id to jump to, if specified.
    #[serde(default)]
    pub current_item_id: Option<i64>,
    /// Target position in seconds, if specified.
    #[serde(default)]
    pub current_time: Option<f64>,
    /// Relative item jump offset (e.g. `1` next, `-1` previous).
    #[serde(default)]
    pub jump: Option<i64>,
    /// Updated queue repeat mode, if specified.
    #[serde(default, deserialize_with = "known_or_none")]
    pub repeat_mode: Option<RepeatMode>,
}

/// Discriminated union of inbound media namespace requests.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MediaRequest {
    /// GET_STATUS.
    GetStatus(MediaGetStatusRequest),
    /// LOAD.
    Load(Box<InboundLoadRequest>),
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
    /// Current media (omitted while IDLE, except in the loading status).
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
            MediaRequest::Load(inbound) => {
                assert!(inbound.queue.is_none());
                let load = &inbound.load;
                assert_eq!(load.request_id, 8);
                assert_eq!(load.media.content_id, "egWnL16");
                assert_eq!(load.current_time, 12.5);
                assert!(load.autoplay);
            }
            _ => panic!("expected LOAD"),
        }
    }

    #[test]
    fn parses_seek_with_its_request_id() {
        let request: MediaRequest = serde_json::from_value(json!({
            "type": "SEEK", "requestId": 3, "mediaSessionId": 1, "currentTime": 42.0
        }))
        .unwrap();
        assert!(matches!(request, MediaRequest::Seek(r) if r.request_id == 3));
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
            MediaRequest::Load(inbound) => {
                let load = &inbound.load;
                assert_eq!(load.request_id, 646110001);
                assert_eq!(load.media.content_id, "1705009050");
                assert_eq!(load.media.duration, None);
                assert_eq!(load.media.metadata.as_ref().unwrap().metadata_type, 5);
                assert!(load.autoplay);
                assert_eq!(load.current_time, 417.848);
                assert_eq!(load.playback_rate, Some(1.5));
                assert_eq!(load.custom_data, None);
                let queue = inbound.queue.as_ref().unwrap();
                assert_eq!(queue.items.len(), 1);
                assert_eq!(queue.start_index, 0);
                assert_eq!(queue.repeat_mode, RepeatMode::RepeatOff);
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
            MediaRequest::Load(inbound) => {
                let load = &inbound.load;
                assert_eq!(load.media.content_id, "second");
                assert!(!load.autoplay);
                assert_eq!(load.current_time, 42.5);
                assert_eq!(load.custom_data, Some(json!({"origin": "item"})));
                assert_eq!(load.playback_rate, None);
                let queue = inbound.queue.as_ref().unwrap();
                assert_eq!(queue.items.len(), 2);
                assert_eq!(queue.start_index, 1);
                assert_eq!(queue.items[0].media.content_id, "first");
                assert_eq!(queue.items[1].media.content_id, "second");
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
            MediaRequest::Load(inbound) => {
                let load = &inbound.load;
                assert_eq!(load.media.content_id, "only");
                assert!(load.autoplay);
                assert_eq!(load.current_time, 77.0);
                assert_eq!(inbound.queue.as_ref().unwrap().items.len(), 1);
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
            MediaRequest::Load(inbound) => {
                assert!(inbound.queue.is_none());
                assert_eq!(inbound.load.media.content_id, "top");
                assert_eq!(inbound.load.current_time, 12.0);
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
            MediaRequest::Load(inbound) => {
                assert!(inbound.queue.is_none());
                assert_eq!(inbound.load.media.content_id, "top2");
                assert_eq!(inbound.load.current_time, 0.0);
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
            MediaRequest::Load(inbound) => {
                assert_eq!(inbound.load.media.content_id, "selected");
                let queue = inbound.queue.as_ref().unwrap();
                assert_eq!(queue.items.len(), 1);
                assert_eq!(queue.start_index, 0);
            }
            _ => panic!("expected LOAD"),
        }
    }

    #[test]
    fn parses_queue_update_variants() {
        let next: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_UPDATE",
            "requestId": 11,
            "mediaSessionId": 2,
            "jump": 1,
            "sequenceNumber": 42
        }))
        .unwrap();
        match next {
            MediaRequest::QueueUpdate(r) => {
                assert_eq!(r.media_session_id, 2);
                assert_eq!(r.jump, Some(1));
                assert_eq!(r.request_id, 11);
                assert_eq!(r.current_time, None);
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
        match prev {
            MediaRequest::QueueUpdate(r) => {
                assert_eq!(r.request_id, 12);
                assert_eq!(r.jump, Some(-1));
            }
            _ => panic!("expected QUEUE_UPDATE"),
        }

        let seek: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_UPDATE",
            "requestId": 13,
            "mediaSessionId": 2,
            "currentTime": 27.5,
            "currentItemId": 1,
            "repeatMode": "REPEAT_SOMETHING_NEW",
            "sequenceNumber": 7,
            "customData": {"source": "remote"}
        }))
        .unwrap();
        match seek {
            MediaRequest::QueueUpdate(r) => {
                assert_eq!(r.current_time, Some(27.5));
                assert_eq!(r.request_id, 13);
                assert_eq!(r.jump, None);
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
        match request {
            MediaRequest::QueueGetItems(r) => {
                assert_eq!(r.request_id, 12);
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

    #[test]
    fn parses_queue_load_empty_and_multi_item() {
        let empty: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_LOAD",
            "requestId": 1,
            "items": []
        }))
        .unwrap();
        match empty {
            MediaRequest::QueueLoad(q) => {
                assert_eq!(q.request_id, 1);
                assert!(q.load.is_none());
            }
            _ => panic!("expected QUEUE_LOAD"),
        }

        let null_items: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_LOAD",
            "requestId": 11,
            "items": null
        }))
        .unwrap();
        match null_items {
            MediaRequest::QueueLoad(q) => {
                assert_eq!(q.request_id, 11);
                assert!(q.load.is_none());
            }
            _ => panic!("expected QUEUE_LOAD"),
        }

        let multi: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_LOAD",
            "requestId": 2,
            "startIndex": 1,
            "repeatMode": "REPEAT_ALL",
            "items": [
                {"media": {"contentId": "track-1", "contentType": "audio/mpeg"}},
                {
                    "media": {"contentId": "track-2", "contentType": "audio/mpeg"},
                    "startTime": 15.0,
                    "playbackDuration": 300.0
                }
            ]
        }))
        .unwrap();
        match multi {
            MediaRequest::QueueLoad(q) => {
                assert_eq!(q.request_id, 2);
                let inbound = q.load.expect("non-empty QUEUE_LOAD must parse");
                assert_eq!(inbound.load.media.content_id, "track-2");
                assert_eq!(inbound.load.media.duration, Some(300.0));
                assert_eq!(inbound.load.current_time, 15.0);
                let queue = inbound.queue.unwrap();
                assert_eq!(queue.items.len(), 2);
                assert_eq!(queue.start_index, 1);
                assert_eq!(queue.repeat_mode, RepeatMode::RepeatAll);
            }
            _ => panic!("expected QUEUE_LOAD"),
        }
    }

    #[test]
    fn rejects_queue_exceeding_max_items() {
        let items: Vec<Value> = (0..=MAX_QUEUE_ITEMS)
            .map(|i| json!({"media": {"contentId": format!("t-{i}"), "contentType": "audio/mpeg"}}))
            .collect();
        let res: Result<MediaRequest, _> = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 1,
            "queueData": {"items": items.clone()}
        }));
        assert!(res.is_err());

        let qload_overflow: Result<MediaRequest, _> = serde_json::from_value(json!({
            "type": "QUEUE_LOAD",
            "requestId": 2,
            "items": items
        }));
        assert!(qload_overflow.is_err());

        let qload_neg_idx: Result<MediaRequest, _> = serde_json::from_value(json!({
            "type": "QUEUE_LOAD",
            "requestId": 3,
            "startIndex": -1,
            "items": [{"media": {"contentId": "t-0", "contentType": "audio/mpeg"}}]
        }));
        assert!(qload_neg_idx.is_err());

        let qload_oob_idx: Result<MediaRequest, _> = serde_json::from_value(json!({
            "type": "QUEUE_LOAD",
            "requestId": 4,
            "startIndex": 5,
            "items": [{"media": {"contentId": "t-0", "contentType": "audio/mpeg"}}]
        }));
        assert!(qload_oob_idx.is_err());
    }

    #[test]
    fn parses_queue_update_current_item_id_and_repeat_mode() {
        let req: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_UPDATE",
            "requestId": 30,
            "mediaSessionId": 4,
            "currentItemId": 2,
            "currentTime": 10.5,
            "repeatMode": "REPEAT_SINGLE"
        }))
        .unwrap();
        match req {
            MediaRequest::QueueUpdate(r) => {
                assert_eq!(r.current_item_id, Some(2));
                assert_eq!(r.current_time, Some(10.5));
                assert_eq!(r.repeat_mode, Some(RepeatMode::RepeatSingle));
            }
            _ => panic!("expected QUEUE_UPDATE"),
        }

        // Unknown repeatMode is ignored rather than failing deserialization.
        let unknown: MediaRequest = serde_json::from_value(json!({
            "type": "QUEUE_UPDATE",
            "requestId": 31,
            "mediaSessionId": 4,
            "repeatMode": "FUTURE_MODE"
        }))
        .unwrap();
        match unknown {
            MediaRequest::QueueUpdate(r) => assert_eq!(r.repeat_mode, None),
            _ => panic!("expected QUEUE_UPDATE"),
        }
    }

    #[test]
    fn load_autoplay_does_not_stick_to_queue_entry_and_custom_data_propagates_to_all_items() {
        let req: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 40,
            "autoplay": false,
            "customData": {"tenant": "abc"},
            "queueData": {
                "startIndex": 0,
                "repeatMode": "REPEAT_ALL",
                "items": [
                    {"media": {"contentId": "a", "contentType": "audio/mp4"}},
                    {"media": {"contentId": "b", "contentType": "audio/mp4"}}
                ]
            }
        }))
        .unwrap();
        match req {
            MediaRequest::Load(inbound) => {
                // Initial load respects top-level autoplay: false, but queue entry keeps its own default true.
                assert!(!inbound.load.autoplay);
                assert_eq!(inbound.load.custom_data, Some(json!({"tenant": "abc"})));
                let queue = inbound.queue.unwrap();
                assert!(queue.items[0].autoplay);
                assert!(queue.items[1].autoplay);
                // Top-level customData is stored once on LoadQueue, not duplicated per item.
                assert_eq!(queue.custom_data, Some(json!({"tenant": "abc"})));
                assert_eq!(queue.items[0].custom_data, None);
                assert_eq!(queue.items[1].custom_data, None);
            }
            _ => panic!("expected LOAD"),
        }
    }

    #[test]
    fn load_with_both_media_and_valid_queue_data_preserves_queue() {
        let req: MediaRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 41,
            "media": {"contentId": "a", "contentType": "audio/mp4"},
            "customData": {"tenant": "both"},
            "queueData": {
                "startIndex": 0,
                "repeatMode": "REPEAT_ALL",
                "items": [
                    {"media": {"contentId": "a", "contentType": "audio/mp4"}},
                    {"media": {"contentId": "b", "contentType": "audio/mp4"}}
                ]
            }
        }))
        .unwrap();
        match req {
            MediaRequest::Load(inbound) => {
                assert_eq!(inbound.load.media.content_id, "a");
                let queue = inbound.queue.expect("valid queueData must be preserved");
                assert_eq!(queue.items.len(), 2);
                assert_eq!(queue.repeat_mode, RepeatMode::RepeatAll);
                assert_eq!(queue.custom_data, Some(json!({"tenant": "both"})));
            }
            _ => panic!("expected LOAD"),
        }
    }
}

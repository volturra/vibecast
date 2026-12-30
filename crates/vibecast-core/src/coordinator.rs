//! Per-session playback state and MEDIA_STATUS construction.
//!
//! This module owns only the serialized playback state and the status builders.
//! The surrounding IO (sending to senders, driving the player, registering
//! proxies) lives in the hub, which owns the transport registry.

use std::collections::HashSet;

use serde_json::Value;
use vibecast_messages::{
    media_command, ExtendedStatus, LoadQueue, LoadQueueItem, LoadRequest, MediaCategory, MediaInfo,
    MediaMetadata, MediaStatus, MediaStatusResponse, PlayerState, QueueItem, RepeatMode,
    StreamType, Volume,
};
use vibecast_sdk::PlaybackMedia;

use crate::proxy::{http_scheme_len, manifest_kind_for};

const LOADING_PLAYER_STATE: &str = "LOADING";
const METADATA_TYPE_GENERIC: u8 = 0;
const METADATA_TYPE_MUSIC_TRACK: u8 = 3;
/// Queue item id reported for single-item playback.
const SINGLE_ITEM_ID: i64 = 1;

/// Strip userinfo, query, and fragment from URL-shaped identifiers so signed
/// tokens and credentials never leak to other LAN senders via status or queue
/// responses.
pub(crate) fn sanitize_public_content_id(content_id: &str, content_url: Option<&str>) -> String {
    let raw = if content_id.trim().is_empty() {
        content_url.unwrap_or_default().trim()
    } else {
        content_id.trim()
    };
    let scheme_len = http_scheme_len(raw).or_else(|| {
        if raw.starts_with("//") {
            Some(2)
        } else {
            raw.find("://").and_then(|i| {
                let mut bytes = raw[..i].bytes();
                let first = bytes.next()?;
                (first.is_ascii_alphabetic()
                    && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
                .then_some(i + 3)
            })
        }
    });
    if let Some(scheme_len) = scheme_len {
        let (scheme, rest) = raw.split_at(scheme_len);
        let before_query = rest.split(['?', '#']).next().unwrap_or_default();
        let auth_end = before_query.find(['/', '\\']).unwrap_or(before_query.len());
        let (authority, path) = before_query.split_at(auth_end);
        let host = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        format!("{scheme}{host}{path}")
    } else if content_id.trim().is_empty() {
        String::new()
    } else if let Some((before_query, _)) = content_id.split_once(['?', '#']) {
        before_query.to_string()
    } else {
        content_id.to_string()
    }
}

/// Produce a status-safe projection of an inbound queue item's `MediaInfo` for
/// `QUEUE_GET_ITEMS` (never exposes `content_url`, `custom_data`, or URL query tokens).
fn sanitize_queue_media_info(media: &MediaInfo) -> MediaInfo {
    MediaInfo {
        content_id: sanitize_public_content_id(&media.content_id, media.content_url.as_deref()),
        content_type: media.content_type.clone(),
        stream_type: media.stream_type,
        metadata: media.metadata.clone(),
        duration: media.duration,
        custom_data: None,
        content_url: None,
        media_category: media.media_category,
        start_absolute_time: media.start_absolute_time,
        is_live_media: media.is_live_media,
    }
}

/// One entry in a session's active playback queue.
///
/// Keeps the immutable inbound `source_media` for `AppSession::resolve_media`
/// on replay or jump-back; `QUEUE_GET_ITEMS` sanitizes it on demand.
#[derive(Debug, Clone)]
pub(crate) struct QueueEntry {
    pub item_id: i64,
    pub source_media: MediaInfo,
    pub autoplay: bool,
    pub start_time: Option<f64>,
    pub custom_data: Option<Value>,
}

/// Ordered queue state for a session.
#[derive(Debug, Clone)]
struct MediaQueue {
    items: Vec<QueueEntry>,
    current_index: usize,
    repeat_mode: RepeatMode,
    /// Top-level `customData` from the `LOAD`/`QUEUE_LOAD` request, stored once
    /// and applied when resolving any item from this queue.
    custom_data: Option<Value>,
}

/// Serialized playback state for one app session.
pub(crate) struct Coordinator {
    pub media_session_id: i64,
    pub player_state: PlayerState,
    pub current_time: f64,
    pub playback_rate: f64,
    pub idle_reason: Option<vibecast_messages::IdleReason>,
    pub current_media: Option<MediaInfo>,
    queue: Option<MediaQueue>,
    /// Original unsanitized item from a single-item sender `LOAD`, preserved so
    /// enabling repeat via `QUEUE_UPDATE` replays the real source instead of
    /// the status-sanitized `current_media`.
    single_item_source: Option<LoadQueueItem>,
    /// Whether a sender-announced `LOAD` is currently resolving or running the
    /// pipeline, or was superseded by an app load that is still doing so.
    pub loading: bool,
    /// The load id of the last `PlayerCommand::Load`, `None` before the first
    /// one and after a `PlayerCommand::Stop` (see `DeviceHub::stop_player`).
    pub player_load: Option<u64>,
    pub volume: Volume,
    pub supports_playback_rate: bool,
}

impl Coordinator {
    pub(crate) fn new(volume: Volume, supports_playback_rate: bool) -> Self {
        Self {
            media_session_id: 1,
            player_state: PlayerState::Idle,
            current_time: 0.0,
            playback_rate: 1.0,
            idle_reason: None,
            current_media: None,
            queue: None,
            single_item_source: None,
            loading: false,
            player_load: None,
            volume,
            supports_playback_rate,
        }
    }

    /// Replace the session's playback queue from a `LOAD` or `QUEUE_LOAD`.
    /// When `queue` is `None`, records `single_source` so single-item repeat
    /// can re-resolve the original inbound request.
    pub(crate) fn set_queue(
        &mut self,
        queue: Option<LoadQueue>,
        single_source: Option<LoadQueueItem>,
    ) {
        self.queue = queue
            .filter(|q| !q.items.is_empty() && q.start_index < q.items.len())
            .map(|q| MediaQueue {
                items: q
                    .items
                    .into_iter()
                    .enumerate()
                    .map(|(i, item)| QueueEntry {
                        item_id: (i as i64) + 1,
                        source_media: item.media,
                        autoplay: item.autoplay,
                        start_time: item.start_time,
                        custom_data: item.custom_data,
                    })
                    .collect(),
                current_index: q.start_index,
                repeat_mode: q.repeat_mode,
                custom_data: q.custom_data,
            });
        self.single_item_source = if self.queue.is_none() {
            single_source
        } else {
            None
        };
    }

    /// Clear any active queue state (multi-item or promoted single-item) and
    /// `single_item_source` (e.g. on `STOP` or app-initiated load).
    pub(crate) fn clear_queue(&mut self) {
        self.queue = None;
        self.single_item_source = None;
    }

    /// Active queue item id (`SINGLE_ITEM_ID` for single-item playback).
    pub(crate) fn current_item_id(&self) -> i64 {
        self.queue
            .as_ref()
            .and_then(|q| q.items.get(q.current_index))
            .map_or(SINGLE_ITEM_ID, |entry| entry.item_id)
    }

    /// Active queue index (`0` for single-item playback).
    pub(crate) fn current_index(&self) -> usize {
        self.queue.as_ref().map_or(0, |q| q.current_index)
    }

    /// Active queue repeat mode (`RepeatOff` when no queue is set).
    pub(crate) fn repeat_mode(&self) -> RepeatMode {
        self.queue
            .as_ref()
            .map_or(RepeatMode::RepeatOff, |q| q.repeat_mode)
    }

    /// Update the active repeat mode. Returns `true` if it changed.
    pub(crate) fn set_repeat_mode(&mut self, mode: RepeatMode) -> bool {
        if let Some(q) = self.queue.as_mut() {
            if q.repeat_mode == mode {
                return false;
            }
            q.repeat_mode = mode;
            return true;
        }
        if mode == RepeatMode::RepeatOff {
            return false;
        }
        let Some(source) = self.single_item_source.take() else {
            return false;
        };
        self.queue = Some(MediaQueue {
            items: vec![QueueEntry {
                item_id: SINGLE_ITEM_ID,
                source_media: source.media,
                autoplay: true,
                start_time: source.start_time,
                custom_data: source.custom_data,
            }],
            current_index: 0,
            repeat_mode: mode,
            custom_data: None,
        });
        true
    }

    /// Whether there is a next item reachable via `QUEUE_UPDATE { jump: 1 }`.
    pub(crate) fn has_next(&self) -> bool {
        let current = self.current_index();
        self.resolve_jump_from(current, 1)
            .is_some_and(|idx| idx != current)
    }

    /// Whether there is a previous item reachable via `QUEUE_UPDATE { jump: -1 }`.
    pub(crate) fn has_prev(&self) -> bool {
        let current = self.current_index();
        self.resolve_jump_from(current, -1)
            .is_some_and(|idx| idx != current)
    }

    /// Next queue index to auto-advance to when the active item finishes.
    pub(crate) fn next_auto_advance_index(&self) -> Option<usize> {
        let q = self.queue.as_ref()?;
        if q.items.is_empty() {
            return None;
        }
        match q.repeat_mode {
            RepeatMode::RepeatOff => {
                (q.current_index + 1 < q.items.len()).then_some(q.current_index + 1)
            }
            RepeatMode::RepeatSingle => Some(q.current_index),
            RepeatMode::RepeatAll | RepeatMode::RepeatAllAndShuffle => {
                Some((q.current_index + 1) % q.items.len())
            }
        }
    }

    /// Resolve a relative `QUEUE_UPDATE` jump (`delta != 0`) from `base_index`
    /// to a queue index, returning `None` when out of bounds.
    pub(crate) fn resolve_jump_from(&self, base_index: usize, delta: i64) -> Option<usize> {
        let q = self.queue.as_ref()?;
        let len = q.items.len();
        if len == 0 || base_index >= len || delta == 0 {
            return None;
        }
        let target = i128::from(base_index as u64) + i128::from(delta);
        match q.repeat_mode {
            RepeatMode::RepeatAll | RepeatMode::RepeatAllAndShuffle if len > 1 => {
                Some(target.rem_euclid(len as i128) as usize)
            }
            _ => {
                if target >= 0 && target < len as i128 {
                    Some(target as usize)
                } else {
                    None
                }
            }
        }
    }

    /// Find the queue index for an explicit `currentItemId`.
    pub(crate) fn find_item_index(&self, item_id: i64) -> Option<usize> {
        if let Some(q) = self.queue.as_ref() {
            return q.items.iter().position(|entry| entry.item_id == item_id);
        }
        (self.current_media.is_some() && item_id == SINGLE_ITEM_ID).then_some(0)
    }

    /// Move the active cursor to `index` and return a clone of that queue entry
    /// with any queue-level `customData` applied.
    pub(crate) fn select_index(&mut self, index: usize) -> Option<QueueEntry> {
        let q = self.queue.as_mut()?;
        let mut entry = q.items.get(index)?.clone();
        q.current_index = index;
        if let Some(top) = &q.custom_data {
            entry.custom_data = Some(top.clone());
        }
        Some(entry)
    }

    /// Transition to a terminal IDLE state.
    pub(crate) fn set_idle(&mut self, idle_reason: Option<vibecast_messages::IdleReason>) {
        self.player_state = PlayerState::Idle;
        self.current_time = 0.0;
        self.idle_reason = idle_reason;
    }

    /// Whether media is playing, paused or buffering.
    pub(crate) fn is_active(&self) -> bool {
        self.current_media.is_some() && self.player_state != PlayerState::Idle
    }

    /// Update the active media's metadata title. Returns `true` if it changed.
    ///
    /// Returns `false` while `player_state == PlayerState::Idle` because idle
    /// `MEDIA_STATUS` responses omit `media`.
    pub(crate) fn update_title(&mut self, title: String) -> bool {
        if self.player_state == PlayerState::Idle {
            return false;
        }
        let Some(media) = self.current_media.as_mut() else {
            return false;
        };
        let meta = media.metadata.get_or_insert_with(MediaMetadata::default);
        if meta.title.as_deref() == Some(title.as_str()) {
            return false;
        }
        meta.title = Some(title);
        true
    }

    /// Reported playback rate (`self.playback_rate` while playing, else `0.0`).
    pub(crate) fn effective_playback_rate(&self) -> f64 {
        if self.player_state == PlayerState::Playing {
            self.playback_rate
        } else {
            0.0
        }
    }

    /// The id of the current media, if it has one.
    pub(crate) fn content_id(&self) -> Option<String> {
        self.current_media
            .as_ref()
            .map(|m| m.content_id.trim())
            .filter(|id| !id.is_empty())
            .map(str::to_string)
    }

    /// Whether active or loading media matches the optional `media_session_id` filter.
    fn queue_visible(&self, media_session_id: Option<i64>) -> bool {
        !(self.player_state == PlayerState::Idle && !self.loading)
            && !media_session_id.is_some_and(|id| id != self.media_session_id)
            && (self.queue.is_some() || self.current_media.is_some())
    }

    /// Queue item ids for the active media, optionally filtered by `media_session_id`.
    pub(crate) fn queue_item_ids(&self, media_session_id: Option<i64>) -> Vec<i64> {
        if !self.queue_visible(media_session_id) {
            return Vec::new();
        }
        if let Some(q) = self.queue.as_ref() {
            q.items.iter().map(|entry| entry.item_id).collect()
        } else {
            vec![SINGLE_ITEM_ID]
        }
    }

    /// Queue items matching `item_ids` for the active media, optionally filtered by
    /// `media_session_id`.
    pub(crate) fn queue_items(
        &self,
        media_session_id: Option<i64>,
        item_ids: &[i64],
    ) -> Vec<QueueItem> {
        if !self.queue_visible(media_session_id) {
            return Vec::new();
        }
        if let Some(q) = self.queue.as_ref() {
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for &id in item_ids {
                let Some(idx) = id.checked_sub(1).and_then(|n| usize::try_from(n).ok()) else {
                    continue;
                };
                let Some(entry) = q.items.get(idx).filter(|entry| entry.item_id == id) else {
                    continue;
                };
                if !seen.insert(id) {
                    continue;
                }
                let media = if idx == q.current_index {
                    self.current_media
                        .as_ref()
                        .map(sanitize_queue_media_info)
                        .unwrap_or_else(|| sanitize_queue_media_info(&entry.source_media))
                } else {
                    sanitize_queue_media_info(&entry.source_media)
                };
                out.push(QueueItem {
                    item_id: entry.item_id,
                    media,
                    autoplay: entry.autoplay,
                    start_time: entry.start_time,
                });
            }
            return out;
        }
        if !item_ids.contains(&SINGLE_ITEM_ID) {
            return Vec::new();
        }
        self.current_media
            .as_ref()
            .map(|media| {
                vec![QueueItem {
                    item_id: SINGLE_ITEM_ID,
                    media: sanitize_queue_media_info(media),
                    autoplay: true,
                    start_time: None,
                }]
            })
            .unwrap_or_default()
    }

    /// Build the current MEDIA_STATUS response (LOADING while a sender's `LOAD`
    /// resolves, an empty status when idle with no media and no idle reason).
    pub(crate) fn status_response(&self, request_id: i64) -> MediaStatusResponse {
        MediaStatusResponse::new(
            request_id,
            self.media_status()
                .map(|status| vec![status])
                .unwrap_or_default(),
        )
    }

    fn media_status(&self) -> Option<MediaStatus> {
        if let Some(media) = self.current_media.as_ref().filter(|_| self.loading) {
            return Some(self.loading_status(media));
        }
        if self.current_media.is_none() && self.idle_reason.is_none() {
            return None;
        }
        let is_idle = self.player_state == PlayerState::Idle;
        let is_active = matches!(
            self.player_state,
            PlayerState::Playing | PlayerState::Paused | PlayerState::Buffering
        );
        let mut commands = if is_active {
            media_command::ACTIVE
        } else {
            media_command::IDLE
        };
        if is_active && self.supports_playback_rate {
            commands |= media_command::PLAYBACK_RATE;
        }
        if is_active && self.has_next() {
            commands |= media_command::QUEUE_NEXT;
        }
        if is_active && self.has_prev() {
            commands |= media_command::QUEUE_PREV;
        }
        let playback_rate = self.effective_playback_rate();
        Some(MediaStatus {
            media_session_id: self.media_session_id,
            media: if is_idle {
                None
            } else {
                self.current_media.clone()
            },
            player_state: self.player_state,
            current_time: self.current_time,
            supported_media_commands: commands,
            volume: Some(self.volume.clone()),
            idle_reason: self.idle_reason,
            custom_data: None,
            playback_rate: Some(playback_rate),
            current_item_id: Some(self.current_item_id()),
            repeat_mode: if is_active {
                Some(self.repeat_mode())
            } else {
                None
            },
            extended_status: None,
        })
    }

    /// Build an IDLE + LOADING extended status for `media`, once resolved.
    pub(crate) fn loading_response(
        &self,
        request_id: i64,
        media: &MediaInfo,
    ) -> MediaStatusResponse {
        MediaStatusResponse::new(request_id, vec![self.loading_status(media)])
    }

    fn loading_status(&self, media: &MediaInfo) -> MediaStatus {
        MediaStatus {
            media_session_id: self.media_session_id,
            media: Some(media.clone()),
            player_state: PlayerState::Idle,
            current_time: 0.0,
            supported_media_commands: media_command::IDLE,
            volume: Some(self.volume.clone()),
            idle_reason: None,
            custom_data: None,
            playback_rate: Some(self.playback_rate),
            current_item_id: Some(self.current_item_id()),
            repeat_mode: Some(self.repeat_mode()),
            extended_status: Some(ExtendedStatus {
                player_state: LOADING_PLAYER_STATE.to_string(),
                // The app's data can be large, and `status.media` has it already.
                media: Some(MediaInfo {
                    custom_data: None,
                    ..media.clone()
                }),
                media_session_id: Some(self.media_session_id),
            }),
        }
    }
}

fn category_for_media(
    explicit: Option<MediaCategory>,
    content_type: &str,
    audio_sink: bool,
) -> MediaCategory {
    if let Some(cat) = explicit {
        return cat;
    }
    if vibecast_sdk::is_audio_mime(content_type)
        || (audio_sink && !vibecast_sdk::is_video_mime(content_type))
    {
        MediaCategory::Audio
    } else {
        MediaCategory::Video
    }
}

/// Build a minimal `MediaInfo` from the original LOAD request for the initial
/// LOADING broadcast (before the app resolves streams).
pub(crate) fn loading_media_info(request: &LoadRequest, audio_sink: bool) -> MediaInfo {
    let content_type = if request.media.content_type.trim().is_empty() {
        if audio_sink || request.media.media_category == Some(MediaCategory::Audio) {
            "audio/*".to_string()
        } else {
            "video/*".to_string()
        }
    } else {
        request.media.content_type.clone()
    };
    let category = category_for_media(request.media.media_category, &content_type, audio_sink);
    MediaInfo {
        content_id: sanitize_public_content_id(
            &request.media.content_id,
            request.media.content_url.as_deref(),
        ),
        content_type,
        stream_type: StreamType::None,
        metadata: request.media.metadata.clone(),
        duration: Some(0.0),
        custom_data: None,
        content_url: None,
        media_category: Some(category),
        start_absolute_time: None,
        is_live_media: None,
    }
}

/// Build a fully resolved `MediaInfo` from app-resolved media. `category` is
/// the one the sender's LOAD named, if any.
pub(crate) fn media_info(
    media: &PlaybackMedia,
    category: Option<MediaCategory>,
    audio_sink: bool,
) -> MediaInfo {
    let primary = media.streams.first();
    let artist = non_empty(media.artist.as_deref());
    let album_artist = non_empty(media.album_artist.as_deref());
    let album_name = non_empty(media.album_name.as_deref());
    let has_music_metadata = artist.is_some()
        || album_artist.is_some()
        || album_name.is_some()
        || media.track_number.is_some()
        || media.disc_number.is_some();
    let metadata = if media.title.is_some()
        || media.subtitle.is_some()
        || has_music_metadata
        || !media.images.is_empty()
    {
        Some(MediaMetadata {
            metadata_type: if has_music_metadata {
                METADATA_TYPE_MUSIC_TRACK
            } else {
                METADATA_TYPE_GENERIC
            },
            title: media.title.clone(),
            subtitle: media.subtitle.clone(),
            artist,
            album_artist,
            album_name,
            track_number: media.track_number,
            disc_number: media.disc_number,
            images: media.images.clone(),
            ..MediaMetadata::default()
        })
    } else {
        None
    };
    let raw_content_id = media
        .content_id
        .as_deref()
        .or_else(|| primary.and_then(|stream| stream.source.as_url()))
        .unwrap_or_default();
    let content_id = sanitize_public_content_id(raw_content_id, None);
    let is_live = media.stream_type == StreamType::Live;
    let content_type = primary
        .map(|stream| stream.content_type.clone())
        .unwrap_or_default();
    let media_category = category_for_media(category, &content_type, audio_sink);
    MediaInfo {
        content_id,
        content_type,
        stream_type: media.stream_type,
        metadata,
        duration: media.duration,
        custom_data: media.custom_data.clone().filter(is_non_empty_object),
        // A manifest's URL is the bridge's by now. Any other is upstream's own
        // and may be signed, so it stays between the hub and the player.
        content_url: primary
            .filter(|stream| manifest_kind_for(stream).is_some())
            .and_then(|stream| stream.source.as_url())
            .map(str::to_string),
        media_category: Some(media_category),
        start_absolute_time: None,
        is_live_media: if is_live { Some(true) } else { None },
    }
}

fn is_non_empty_object(value: &Value) -> bool {
    !matches!(value, Value::Object(map) if map.is_empty())
}

pub(crate) use vibecast_sdk::non_empty;

#[cfg(test)]
mod tests {
    use super::*;
    use vibecast_sdk::PlaybackStream;

    #[test]
    fn media_info_emits_music_track_metadata_type_and_fields() {
        let mut media = PlaybackMedia::new(
            "sess-music",
            vec![PlaybackStream::url(
                "https://cdn.example/track.mp3",
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        media.title = Some("Song".into());
        media.artist = Some("Artist".into());
        media.album_artist = Some("Album Artist".into());
        media.album_name = Some("Album".into());
        media.track_number = Some(4);
        media.disc_number = Some(1);

        let info = media_info(&media, None, true);
        let meta = info
            .metadata
            .as_ref()
            .expect("music metadata should be populated");
        assert_eq!(meta.metadata_type, 3);
        assert_eq!(meta.title.as_deref(), Some("Song"));
        assert_eq!(meta.artist.as_deref(), Some("Artist"));
        assert_eq!(meta.album_artist.as_deref(), Some("Album Artist"));
        assert_eq!(meta.album_name.as_deref(), Some("Album"));
        assert_eq!(meta.track_number, Some(4));
        assert_eq!(meta.disc_number, Some(1));

        let mut coordinator = Coordinator::new(Volume::default(), false);
        coordinator.player_state = PlayerState::Playing;
        coordinator.current_media = Some(info);
        let status = serde_json::to_value(coordinator.status_response(7)).unwrap();
        let wire_meta = &status["status"][0]["media"]["metadata"];
        assert_eq!(wire_meta["metadataType"], 3);
        assert_eq!(wire_meta["artist"], "Artist");
        assert_eq!(wire_meta["albumArtist"], "Album Artist");
        assert_eq!(wire_meta["albumName"], "Album");
        assert_eq!(wire_meta["trackNumber"], 4);
        assert_eq!(wire_meta["discNumber"], 1);
    }

    #[test]
    fn media_info_builds_metadata_for_music_field_only_and_keeps_generic_zero() {
        let mut music_only = PlaybackMedia::new(
            "sess-album-only",
            vec![PlaybackStream::url(
                "https://cdn.example/track.mp3",
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        music_only.album_name = Some("Solo Album".into());
        let music_meta = media_info(&music_only, None, true)
            .metadata
            .expect("album_name alone should create metadata");
        assert_eq!(music_meta.metadata_type, 3);
        assert_eq!(music_meta.album_name.as_deref(), Some("Solo Album"));

        let mut generic = PlaybackMedia::new(
            "sess-generic",
            vec![PlaybackStream::url(
                "https://cdn.example/video.mp4",
                "video/mp4",
            )],
            StreamType::Buffered,
        );
        generic.title = Some("Movie".into());
        generic.subtitle = Some("Tagline".into());
        let generic_meta = media_info(&generic, None, false)
            .metadata
            .expect("title/subtitle should create metadata");
        assert_eq!(generic_meta.metadata_type, 0);
        assert_eq!(generic_meta.artist, None);
    }

    #[test]
    fn a_signed_media_url_stays_out_of_the_status() {
        let info = |url, content_type| {
            let stream = PlaybackStream::url(url, content_type);
            let media = PlaybackMedia::new("s", vec![stream], StreamType::Buffered);
            media_info(&media, None, true)
        };
        let direct = info("https://cdn.example/a.mp3?token=secret", "audio/mpeg");
        assert_eq!(direct.content_url, None);
        assert_eq!(direct.content_id, "https://cdn.example/a.mp3");
        // A manifest URL is the bridge's own by this point.
        let proxied = info("http://bridge/m0.mpd?v=1", "application/dash+xml");
        assert_eq!(
            proxied.content_url.as_deref(),
            Some("http://bridge/m0.mpd?v=1")
        );
    }

    #[test]
    fn media_info_ignores_blank_music_strings() {
        let mut blank_with_title = PlaybackMedia::new(
            "sess-blank-music",
            vec![PlaybackStream::url(
                "https://cdn.example/podcast.mp3",
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        blank_with_title.title = Some("Podcast".into());
        blank_with_title.artist = Some("".into());
        blank_with_title.album_artist = Some("   ".into());
        blank_with_title.album_name = Some("\t".into());
        let meta = media_info(&blank_with_title, None, true)
            .metadata
            .expect("title should still emit metadata");
        assert_eq!(meta.metadata_type, 0);
        assert_eq!(meta.artist, None);
        assert_eq!(meta.album_artist, None);
        assert_eq!(meta.album_name, None);

        let mut blank_only = PlaybackMedia::new(
            "sess-blank-only",
            vec![PlaybackStream::url(
                "https://cdn.example/audio.mp3",
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        blank_only.artist = Some("".into());
        assert!(media_info(&blank_only, None, true).metadata.is_none());
    }

    #[test]
    fn coordinator_tracks_playback_rate_and_title_updates() {
        let mut coord = Coordinator::new(Volume::default(), true);
        assert!(!coord.update_title("Ch 1".into()));

        let media = PlaybackMedia::new(
            "sess-rate",
            vec![PlaybackStream::url(
                "https://cdn.example/book.mpd",
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        coord.current_media = Some(media_info(&media, None, true));
        coord.playback_rate = 1.5;
        coord.player_state = PlayerState::Playing;
        let status = coord.status_response(1);
        assert_eq!(status.status[0].playback_rate, Some(1.5));

        coord.player_state = PlayerState::Paused;
        let paused = coord.status_response(2);
        assert_eq!(paused.status[0].playback_rate, Some(0.0));

        assert!(coord.update_title("Chapter One".into()));
        assert!(!coord.update_title("Chapter One".into()));
        assert_eq!(
            coord
                .current_media
                .as_ref()
                .and_then(|m| m.metadata.as_ref())
                .and_then(|m| m.title.as_deref()),
            Some("Chapter One")
        );
    }

    #[test]
    fn sanitize_public_content_id_handles_case_userinfo_and_slash_variants() {
        assert_eq!(
            sanitize_public_content_id("https://user:pass@example.com/a/b?token=1#f", None),
            "https://example.com/a/b"
        );
        assert_eq!(
            sanitize_public_content_id("HTTPS:/user:pass@example.com/a?token=1", None),
            "HTTPS:/example.com/a"
        );
        assert_eq!(
            sanitize_public_content_id(r"https:\\user:pass@example.com\a?token=1", None),
            r"https:\\example.com\a"
        );
        assert_eq!(
            sanitize_public_content_id("", Some("http://u:p@example.com/x?sig=2")),
            "http://example.com/x"
        );
        assert_eq!(
            sanitize_public_content_id("rtsp://user:pass@example.com/live?token=1", None),
            "rtsp://example.com/live"
        );
        assert_eq!(
            sanitize_public_content_id("//user:pass@example.com/live?token=1", None),
            "//example.com/live"
        );
        assert_eq!(
            sanitize_public_content_id("/stream?token=SECRET&next=https://cdn.example/a", None),
            "/stream"
        );
        assert_eq!(
            sanitize_public_content_id("item-1?sig=SECRET&cb=http://example.com", None),
            "item-1"
        );
        assert_eq!(
            sanitize_public_content_id("", Some("/rel?token=SECRET&next=https://cdn.example/a")),
            ""
        );
        assert_eq!(
            sanitize_public_content_id("opaque-id-1", None),
            "opaque-id-1"
        );
    }
}

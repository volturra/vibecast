//! Per-session playback state and MEDIA_STATUS construction.
//!
//! This module owns only the serialized playback state and the status builders.
//! The surrounding IO (sending to senders, driving the player, registering
//! proxies) lives in the hub, which owns the transport registry.

use serde_json::Value;
use vibecast_messages::{
    media_command, ExtendedStatus, LoadRequest, MediaCategory, MediaInfo, MediaMetadata,
    MediaStatus, MediaStatusResponse, PlayerState, QueueItem, RepeatMode, StreamType, Volume,
};
use vibecast_sdk::PlaybackMedia;

use crate::proxy::manifest_kind_for;

const LOADING_PLAYER_STATE: &str = "LOADING";
const METADATA_TYPE_GENERIC: u8 = 0;
const METADATA_TYPE_MUSIC_TRACK: u8 = 3;
/// Queue item id reported for single-item playback.
const SINGLE_ITEM_ID: i64 = 1;

/// Serialized playback state for one app session.
pub(crate) struct Coordinator {
    pub media_session_id: i64,
    pub player_state: PlayerState,
    pub current_time: f64,
    pub playback_rate: f64,
    pub idle_reason: Option<vibecast_messages::IdleReason>,
    pub current_media: Option<MediaInfo>,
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
            loading: false,
            player_load: None,
            volume,
            supports_playback_rate,
        }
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

    /// Active or loading single-item media matching the optional
    /// `media_session_id` filter.
    fn active_queue_media(&self, media_session_id: Option<i64>) -> Option<&MediaInfo> {
        if (self.player_state == PlayerState::Idle && !self.loading)
            || media_session_id.is_some_and(|id| id != self.media_session_id)
        {
            return None;
        }
        self.current_media.as_ref()
    }

    /// Queue item ids for the active media, optionally filtered by `media_session_id`.
    pub(crate) fn queue_item_ids(&self, media_session_id: Option<i64>) -> Vec<i64> {
        if self.active_queue_media(media_session_id).is_some() {
            vec![SINGLE_ITEM_ID]
        } else {
            Vec::new()
        }
    }

    /// Queue items matching `item_ids` for the active media, optionally filtered by
    /// `media_session_id`.
    pub(crate) fn queue_items(
        &self,
        media_session_id: Option<i64>,
        item_ids: &[i64],
    ) -> Vec<QueueItem> {
        if !item_ids.contains(&SINGLE_ITEM_ID) {
            return Vec::new();
        }
        self.active_queue_media(media_session_id)
            .map(|media| {
                vec![QueueItem {
                    item_id: SINGLE_ITEM_ID,
                    media: media.clone(),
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
            current_item_id: Some(SINGLE_ITEM_ID),
            repeat_mode: if is_active {
                Some(RepeatMode::RepeatOff)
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
            current_item_id: Some(SINGLE_ITEM_ID),
            repeat_mode: Some(RepeatMode::RepeatOff),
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
        content_id: request.media.content_id.clone(),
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
    let content_id = media
        .content_id
        .clone()
        .or_else(|| {
            primary
                .and_then(|stream| stream.source.as_url())
                .and_then(|url| url.split(['?', '#']).next())
                .map(str::to_string)
        })
        .unwrap_or_default();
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

pub(crate) fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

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
}

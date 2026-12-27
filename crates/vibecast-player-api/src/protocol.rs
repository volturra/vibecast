//! WebSocket wire protocol between the bridge and external players.
//!
//! [`ServerMessage`] frames flow bridge → player and [`ClientMessage`] frames
//! player → bridge. Each frame is a JSON object with a `type` and camelCase field
//! names.
//!
//! A client that sends an `Origin` header when it opens `/player`, as browsers and
//! some WebSocket libraries do, must address the bridge by IP address, as
//! `localhost`, by a `.local` name or by its configured bind host. The bridge
//! refuses other names, because a web page could make them point at it.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use vibecast_messages::{IdleReason, MediaImage, PlayerState, StreamType};
use vibecast_settings::SettingValue;

/// Supported DRM key systems (EME key-system identifiers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DrmSystem {
    /// Google Widevine.
    #[serde(rename = "com.widevine.alpha")]
    Widevine,
    /// Microsoft PlayReady.
    #[serde(rename = "com.microsoft.playready")]
    PlayReady,
    /// W3C ClearKey.
    #[serde(rename = "org.w3.clearkey")]
    ClearKey,
    /// Apple FairPlay Streaming.
    #[serde(rename = "com.apple.fps")]
    FairPlay,
}

/// DRM configuration attached to a stream on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrmPayload {
    /// Key system.
    pub system: DrmSystem,
    /// License acquisition URL (rewritten to the bridge proxy by the coordinator).
    /// Its host may be wrong for the player: see [`PlaybackStreamPayload::url`].
    pub license_url: String,
    /// Extra headers the player should attach to license requests. Empty when the
    /// license URL is a bridge URL: the proxy adds the headers itself.
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Optional base64-encoded DRM server certificate (e.g. Widevine service cert).
    ///
    /// Used by the browser Shaka player. The Kodi add-on forwards it via
    /// `inputstream.adaptive.drm` on InputStream Adaptive >= 22.1.5 (Kodi 22+)
    /// and via `inputstream.adaptive.drm_legacy` plus
    /// `inputstream.adaptive.server_certificate` on Kodi 21.x.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_certificate: Option<String>,
    /// Optional audio robustness preference list (e.g. `["HW_SECURE_CRYPTO", "SW_SECURE_CRYPTO"]`).
    ///
    /// Applied by the browser Shaka player via EME; other players may ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audio_robustness: Vec<String>,
}

/// One playable stream candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybackStreamPayload {
    /// Manifest / media URL.
    ///
    /// Bridge URLs name the bridge's bind host, or loopback when it binds all
    /// interfaces:
    /// - `/manifest/` and `/license/` are followed by a key starting with the
    ///   session id.
    /// - `/media/` is followed by a random 32-character lowercase hex token and
    ///   `/b{index}` (not the session id). The token is a secret between bridge
    ///   and player.
    ///
    /// A player on another machine must replace their host and port with those it
    /// opened `/player` with, and use `http` (`https` if it opened `/player` with
    /// `wss`).
    pub url: String,
    /// MIME type.
    pub content_type: String,
    /// DRM configuration, if the stream is protected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drm: Option<DrmPayload>,
    /// HTTP headers the player must send on the stream's media (segment)
    /// requests. The manifest is fetched through the proxy, which applies them.
    /// The browser player cannot override `User-Agent`, so it omits that one.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub headers: HashMap<String, String>,
}

/// Media description carried by a `load` command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybackMediaPayload {
    /// Stream candidates in preference order.
    #[serde(default)]
    pub streams: Vec<PlaybackStreamPayload>,
    /// On-demand vs live.
    pub stream_type: StreamType,
    /// Display title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Display subtitle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    /// Track artist (music).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artist: Option<String>,
    /// Album name (music).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_name: Option<String>,
    /// Poster / artwork images.
    #[serde(default)]
    pub images: Vec<MediaImage>,
    /// Duration in seconds, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<f64>,
    /// Whether playback starts automatically.
    #[serde(default = "default_true")]
    pub autoplay: bool,
    /// Resume position in seconds.
    #[serde(default)]
    pub start_time: f64,
    /// Optional initial playback rate multiplier (`None` or values outside `(0.0, 4.0]` default to `1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playback_rate: Option<f64>,
    /// App-specific opaque data.
    #[serde(default = "empty_object")]
    pub custom_data: Value,
}

impl Default for PlaybackMediaPayload {
    fn default() -> Self {
        Self {
            streams: Vec::new(),
            stream_type: StreamType::default(),
            title: None,
            subtitle: None,
            artist: None,
            album_name: None,
            images: Vec::new(),
            duration: None,
            autoplay: true,
            start_time: 0.0,
            playback_rate: None,
            custom_data: empty_object(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

/// A command sent from the bridge to players.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
#[allow(clippy::large_enum_variant)] // queues of commands are short, so the size doesn't matter
pub enum PlayerCommand {
    /// Load and prepare media.
    Load {
        /// Owning session id.
        session_id: String,
        /// Identifies this load within its session (ids start again at 1 in the
        /// next one, so 0 is never used). The player echoes it in the state and
        /// error reports about this media.
        load_id: u64,
        /// Media to load.
        media: PlaybackMediaPayload,
    },
    /// Resume playback.
    Play {
        /// Owning session id.
        session_id: String,
    },
    /// Pause playback.
    Pause {
        /// Owning session id.
        session_id: String,
    },
    /// Seek to a position (seconds).
    Seek {
        /// Owning session id.
        session_id: String,
        /// Target position in seconds.
        position: f64,
    },
    /// Stop playback and tear down.
    Stop {
        /// Owning session id.
        session_id: String,
    },
    /// Update player volume.
    Volume {
        /// Owning session id.
        session_id: String,
        /// Level in `[0.0, 1.0]`.
        level: f64,
        /// Mute state.
        muted: bool,
    },
    /// Update playback rate multiplier.
    PlaybackRate {
        /// Owning session id.
        session_id: String,
        /// Finite playback rate multiplier in `(0.0, 4.0]`.
        rate: f64,
    },
    /// Update active display title (e.g. dynamic chapter title updates).
    UpdateTitle {
        /// Owning session id.
        session_id: String,
        /// New display title.
        title: String,
    },
}

impl PlayerCommand {
    /// The session this command targets.
    #[must_use]
    pub fn session_id(&self) -> &str {
        match self {
            PlayerCommand::Load { session_id, .. }
            | PlayerCommand::Play { session_id }
            | PlayerCommand::Pause { session_id }
            | PlayerCommand::Seek { session_id, .. }
            | PlayerCommand::Stop { session_id }
            | PlayerCommand::Volume { session_id, .. }
            | PlayerCommand::PlaybackRate { session_id, .. }
            | PlayerCommand::UpdateTitle { session_id, .. } => session_id,
        }
    }
}

/// What a player reports about its playback to its own receiver. On the wire it is
/// the [`ClientMessage`] variant of the same name.
#[derive(Debug, Clone, PartialEq)]
pub enum PlayerReport {
    /// Player state update.
    State {
        /// Owning session id.
        session_id: String,
        /// Current playback state.
        player_state: PlayerState,
        /// Current position in seconds.
        current_time: f64,
        /// Total duration in seconds, if known.
        duration: Option<f64>,
        /// Reason for entering IDLE, if applicable.
        idle_reason: Option<IdleReason>,
        /// The load this report is about. Without it the receiver cannot tell a
        /// late report about replaced media from one about its replacement.
        load_id: Option<u64>,
    },
    /// Playback of this load failed for good. The receiver releases the load's
    /// proxies and answers with [`PlayerCommand::Stop`].
    Error {
        /// Owning session id.
        session_id: String,
        /// Error code.
        code: String,
        /// Human-readable message.
        message: String,
        /// The load this error is about; see [`Self::State`].
        load_id: Option<u64>,
    },
    /// The player's actual output volume (e.g. read back from the device or
    /// changed on it out-of-band).
    ///
    /// Optional. If a player never sends it, the receiver reports the last
    /// level a sender set (initially the configured volume) and forwards only
    /// media-level volume changes, not receiver-level SET_VOLUME (phone volume
    /// keys, device volume slider), to the player.
    ///
    /// A player that sends it may report its current output level at connect
    /// (`session_id: None`, before any session exists), must report its
    /// starting level for each session, and after applying a
    /// [`PlayerCommand::Volume`] must report the level it reached, even if it
    /// equals the commanded one (only the latest command needs confirming):
    /// the receiver holds disagreeing reports for a few seconds after a
    /// command and takes that report as the confirmation.
    Volume {
        /// Owning session id, or `None` for a device-level report (e.g.
        /// initial output level read at sink connect).
        session_id: Option<String>,
        /// Level in `[0.0, 1.0]`.
        level: f64,
        /// Mute state.
        muted: bool,
    },
}

/// WebSocket close code sent to a player whose id belongs to a newer connection or
/// to an in-process sink. Reconnecting would evict the newer connection in turn, or
/// be refused.
pub const CLOSE_CODE_SUPERSEDED: u16 = 4001;

/// WebSocket close code sent when a registration is rejected by loopback or
/// authentication-token policy. Clients should not reconnect automatically.
pub const CLOSE_CODE_REJECTED: u16 = 4003;

/// Maximum byte length for registration identifiers (`player_id`).
pub const MAX_PLAYER_ID_LEN: usize = 128;
/// Maximum byte length for display fields (`name`, `model`).
pub const MAX_PLAYER_LABEL_LEN: usize = 200;
/// Maximum items in each capability token list.
pub const MAX_CAPABILITY_LIST_LEN: usize = 64;
/// Maximum byte length for a single capability token string.
pub const MAX_CAPABILITY_TOKEN_LEN: usize = 128;

fn has_control_chars(value: &str) -> bool {
    value.chars().any(char::is_control)
}

/// A [`PlayerRegistration`] breaks a rule of [`normalize_and_validate_registration`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidRegistration(pub &'static str);

fn clean_token_list(list: &mut Vec<String>, err: &'static str) -> Result<(), InvalidRegistration> {
    if list.len() > MAX_CAPABILITY_LIST_LEN {
        return Err(InvalidRegistration(err));
    }
    let mut cleaned = Vec::with_capacity(list.len());
    for raw in list.drain(..) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_CAPABILITY_TOKEN_LEN || has_control_chars(trimmed) {
            return Err(InvalidRegistration(err));
        }
        cleaned.push(trimmed.to_ascii_lowercase());
    }
    *list = cleaned;
    Ok(())
}

fn normalize_required_field(
    value: &mut String,
    max_len: usize,
    err: &'static str,
) -> Result<(), InvalidRegistration> {
    let trimmed = value.trim().to_owned();
    if trimmed.is_empty() || trimmed.len() > max_len || has_control_chars(&trimmed) {
        return Err(InvalidRegistration(err));
    }
    *value = trimmed;
    Ok(())
}

fn normalize_optional_field(
    slot: &mut Option<String>,
    max_len: usize,
    err: &'static str,
) -> Result<(), InvalidRegistration> {
    if let Some(raw) = slot.take() {
        let trimmed = raw.trim();
        if trimmed.len() > max_len || has_control_chars(trimmed) {
            return Err(InvalidRegistration(err));
        }
        if !trimmed.is_empty() {
            *slot = Some(trimmed.to_owned());
        }
    }
    Ok(())
}

/// Trim the texts of a [`PlayerRegistration`], drop blank optional ones, and check
/// the rest: `player_id`, `name` and each DRM `system` must not be blank, no text may
/// hold a control character, and the `MAX_*` limits of this module apply.
///
/// Codec, container, HDR and subtitle tokens become lower case, `h265` becomes
/// `hevc`, and `avc` becomes `h264`.
pub fn normalize_and_validate_registration(
    reg: &mut PlayerRegistration,
) -> Result<(), InvalidRegistration> {
    normalize_required_field(&mut reg.player_id, MAX_PLAYER_ID_LEN, "invalid player_id")?;
    normalize_required_field(&mut reg.name, MAX_PLAYER_LABEL_LEN, "invalid player name")?;
    normalize_optional_field(&mut reg.model, MAX_PLAYER_LABEL_LEN, "invalid player model")?;
    normalize_optional_field(
        &mut reg.capabilities.platform,
        MAX_CAPABILITY_TOKEN_LEN,
        "invalid capabilities.platform",
    )?;
    normalize_optional_field(
        &mut reg.capabilities.hdcp_level,
        MAX_CAPABILITY_TOKEN_LEN,
        "invalid capabilities.hdcpLevel",
    )?;
    if reg.capabilities.drm.len() > MAX_CAPABILITY_LIST_LEN {
        return Err(InvalidRegistration("invalid capabilities.drm"));
    }
    for drm in &mut reg.capabilities.drm {
        normalize_required_field(
            &mut drm.system,
            MAX_CAPABILITY_TOKEN_LEN,
            "invalid capabilities.drm.system",
        )?;
        normalize_optional_field(
            &mut drm.security_level,
            MAX_CAPABILITY_TOKEN_LEN,
            "invalid capabilities.drm.securityLevel",
        )?;
    }
    if reg.capabilities.frame_rates.len() > MAX_CAPABILITY_LIST_LEN {
        return Err(InvalidRegistration("invalid capabilities.frameRates"));
    }
    clean_token_list(&mut reg.capabilities.video_codecs, "invalid videoCodecs")?;
    for codec in &mut reg.capabilities.video_codecs {
        match codec.as_str() {
            "h265" => *codec = "hevc".to_owned(),
            "avc" => *codec = "h264".to_owned(),
            _ => {}
        }
    }
    clean_token_list(&mut reg.capabilities.audio_codecs, "invalid audioCodecs")?;
    clean_token_list(&mut reg.capabilities.containers, "invalid containers")?;
    clean_token_list(&mut reg.capabilities.hdr_formats, "invalid hdrFormats")?;
    clean_token_list(
        &mut reg.capabilities.subtitle_formats,
        "invalid subtitleFormats",
    )?;
    Ok(())
}

/// High-level output sink class declared during `/player` registration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SinkKindPayload {
    /// Video + audio sink (default).
    #[default]
    Video,
    /// Audio-only speaker sink.
    Audio,
}

/// Player identity and capabilities supplied by the mandatory registration frame.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayerRegistration {
    pub player_id: String,
    pub name: String,
    #[serde(default)]
    pub kind: SinkKindPayload,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub capabilities: PlayerCapabilitiesPayload,
}

/// Complete capability profile sent by a player.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PlayerCapabilitiesPayload {
    pub platform: Option<String>,
    pub drm: Vec<DrmCapabilityPayload>,
    pub video_codecs: Vec<String>,
    pub audio_codecs: Vec<String>,
    pub containers: Vec<String>,
    pub max_resolution: Option<ResolutionPayload>,
    pub hdr_formats: Vec<String>,
    pub frame_rates: Vec<u32>,
    pub subtitle_formats: Vec<String>,
    pub hdcp_level: Option<String>,
    pub playback_rate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrmCapabilityPayload {
    pub system: String,
    #[serde(default)]
    pub security_level: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct ResolutionPayload {
    pub width: u32,
    pub height: u32,
}

/// One app setting as rendered by generic player clients.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingPayload {
    pub key: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub kind: String,
    pub default: SettingValue,
    pub value: SettingValue,
    pub writable: bool,
    /// Smallest value an `integer` or `number` setting accepts, if it has a limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<SettingValue>,
    /// Largest value an `integer` or `number` setting accepts, if it has a limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<SettingValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<SettingOptionPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingOptionPayload {
    pub value: String,
    pub label: String,
}

/// Effective settings for one app and player.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsPayload {
    pub app_key: String,
    pub display_name: String,
    pub revision: u64,
    pub settings: Vec<SettingPayload>,
}

/// Every frame accepted from a connected player.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all_fields = "camelCase")]
pub enum ClientMessage {
    #[serde(rename = "register")]
    Register {
        player: Box<PlayerRegistration>,
        /// Optional per-launch secret binding a managed player to its `player_id`.
        #[serde(default)]
        auth_token: Option<String>,
    },
    #[serde(rename = "state")]
    State {
        session_id: String,
        player_state: PlayerState,
        #[serde(default)]
        current_time: f64,
        #[serde(default)]
        duration: Option<f64>,
        #[serde(default)]
        idle_reason: Option<IdleReason>,
        #[serde(default)]
        load_id: Option<u64>,
    },
    #[serde(rename = "error")]
    Error {
        session_id: String,
        code: String,
        message: String,
        #[serde(default)]
        load_id: Option<u64>,
    },
    #[serde(rename = "volume")]
    Volume {
        #[serde(default)]
        session_id: Option<String>,
        level: f64,
        muted: bool,
    },
    #[serde(rename = "settingsUpdate")]
    SettingsUpdate {
        request_id: String,
        app_key: String,
        expected_revision: u64,
        changes: BTreeMap<String, Option<SettingValue>>,
    },
    /// Carries nothing. A client that cannot see WebSocket pings (a browser page)
    /// sends it so that writing to a dead connection fails and closes the socket.
    #[serde(rename = "ping")]
    Ping,
}

impl std::fmt::Debug for ClientMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Register { player, auth_token } => f
                .debug_struct("Register")
                .field("player", player)
                .field("has_auth_token", &auth_token.is_some())
                .finish(),
            Self::State {
                session_id,
                player_state,
                current_time,
                duration,
                idle_reason,
                load_id,
            } => f
                .debug_struct("State")
                .field("session_id", session_id)
                .field("player_state", player_state)
                .field("current_time", current_time)
                .field("duration", duration)
                .field("idle_reason", idle_reason)
                .field("load_id", load_id)
                .finish(),
            Self::Error {
                session_id,
                code,
                message,
                load_id,
            } => f
                .debug_struct("Error")
                .field("session_id", session_id)
                .field("code", code)
                .field("message", message)
                .field("load_id", load_id)
                .finish(),
            Self::Volume {
                session_id,
                level,
                muted,
            } => f
                .debug_struct("Volume")
                .field("session_id", session_id)
                .field("level", level)
                .field("muted", muted)
                .finish(),
            Self::SettingsUpdate {
                request_id,
                app_key,
                expected_revision,
                changes,
            } => f
                .debug_struct("SettingsUpdate")
                .field("request_id", request_id)
                .field("app_key", app_key)
                .field("expected_revision", expected_revision)
                .field("changes", changes)
                .finish(),
            Self::Ping => f.write_str("Ping"),
        }
    }
}

impl ClientMessage {
    pub fn into_report(self) -> Option<PlayerReport> {
        match self {
            Self::State {
                session_id,
                player_state,
                current_time,
                duration,
                idle_reason,
                load_id,
            } => Some(PlayerReport::State {
                session_id,
                player_state,
                current_time,
                duration,
                idle_reason,
                load_id,
            }),
            Self::Error {
                session_id,
                code,
                message,
                load_id,
            } => Some(PlayerReport::Error {
                session_id,
                code,
                message,
                load_id,
            }),
            Self::Volume {
                session_id,
                level,
                muted,
            } => Some(PlayerReport::Volume {
                session_id,
                level,
                muted,
            }),
            Self::Register { .. } | Self::SettingsUpdate { .. } | Self::Ping => None,
        }
    }
}

/// Every frame sent from the server to a player.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum ServerMessage {
    Playback(PlayerCommand),
    SettingsSnapshot(SettingsSnapshotMessage),
    SettingsUpdateResult(SettingsUpdateResultMessage),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsSnapshotMessage {
    #[serde(rename = "type")]
    message_type: &'static str,
    pub apps: Vec<AppSettingsPayload>,
}

impl SettingsSnapshotMessage {
    pub fn new(apps: Vec<AppSettingsPayload>) -> Self {
        Self {
            message_type: "settingsSnapshot",
            apps,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsUpdateResultMessage {
    #[serde(rename = "type")]
    message_type: &'static str,
    pub request_id: String,
    pub status: SettingsUpdateStatus,
    pub app: AppSettingsPayload,
}

impl SettingsUpdateResultMessage {
    pub fn new(request_id: String, status: SettingsUpdateStatus, app: AppSettingsPayload) -> Self {
        Self {
            message_type: "settingsUpdateResult",
            request_id,
            status,
            app,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SettingsUpdateStatus {
    Applied,
    Conflict,
    Rejected,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn load_command_serializes_camel_case_with_type_tag() {
        let command = PlayerCommand::Load {
            load_id: 1,
            session_id: "s1".into(),
            media: PlaybackMediaPayload {
                streams: vec![PlaybackStreamPayload {
                    url: "https://example.com/manifest.mpd".into(),
                    content_type: "application/dash+xml".into(),
                    drm: None,
                    headers: HashMap::new(),
                }],
                stream_type: StreamType::Buffered,
                ..Default::default()
            },
        };
        let value = serde_json::to_value(&command).unwrap();
        assert_eq!(value["type"], "load");
        assert_eq!(value["sessionId"], "s1");
        assert_eq!(value["loadId"], 1);
        assert_eq!(value["media"]["streamType"], "BUFFERED");
        assert_eq!(
            value["media"]["streams"][0]["url"],
            "https://example.com/manifest.mpd"
        );
        assert_eq!(value["media"]["autoplay"], true);
        assert_eq!(value["media"]["startTime"], 0.0);
        // drm and headers omitted when absent
        assert!(value["media"]["streams"][0].get("drm").is_none());
        assert!(value["media"]["streams"][0].get("headers").is_none());
    }

    #[test]
    fn stream_headers_are_serialized_for_players() {
        let stream = PlaybackStreamPayload {
            url: "https://example.com/manifest.mpd".into(),
            content_type: "application/dash+xml".into(),
            drm: None,
            headers: HashMap::from([("User-Agent".to_string(), "Agent/1".to_string())]),
        };
        let value = serde_json::to_value(&stream).unwrap();
        assert_eq!(value["headers"], json!({"User-Agent": "Agent/1"}));
    }

    #[test]
    fn drm_payload_uses_key_system_identifiers() {
        let value = serde_json::to_value(DrmPayload {
            system: DrmSystem::Widevine,
            license_url: "https://lic".into(),
            headers: HashMap::new(),
            server_certificate: Some("Y2VydA==".into()),
            audio_robustness: vec!["HW_SECURE_CRYPTO".into(), "SW_SECURE_CRYPTO".into()],
        })
        .unwrap();
        assert_eq!(value["system"], "com.widevine.alpha");
        assert_eq!(value["licenseUrl"], "https://lic");
        assert_eq!(value["serverCertificate"], "Y2VydA==");
        assert_eq!(
            value["audioRobustness"],
            json!(["HW_SECURE_CRYPTO", "SW_SECURE_CRYPTO"])
        );

        let rate = serde_json::to_value(PlayerCommand::PlaybackRate {
            session_id: "s1".into(),
            rate: 1.5,
        })
        .unwrap();
        assert_eq!(
            rate,
            json!({"type": "playbackrate", "sessionId": "s1", "rate": 1.5})
        );
    }

    #[test]
    fn state_report_parses_camel_case() {
        let message: ClientMessage = serde_json::from_value(json!({
            "type": "state",
            "sessionId": "s1",
            "playerState": "PLAYING",
            "currentTime": 21.5,
            "loadId": 3
        }))
        .unwrap();
        assert_eq!(
            message.into_report(),
            Some(PlayerReport::State {
                session_id: "s1".into(),
                player_state: PlayerState::Playing,
                current_time: 21.5,
                duration: None,
                idle_reason: None,
                load_id: Some(3),
            })
        );
    }

    #[test]
    fn error_report_parses() {
        let message: ClientMessage = serde_json::from_value(json!({
            "type": "error",
            "sessionId": "s1",
            "code": "LOAD_FAILED",
            "message": "boom"
        }))
        .unwrap();
        assert_eq!(
            message.into_report(),
            Some(PlayerReport::Error {
                session_id: "s1".into(),
                code: "LOAD_FAILED".into(),
                message: "boom".into(),
                load_id: None,
            })
        );
    }

    #[test]
    fn a_ping_frame_parses_and_reports_nothing() {
        let message: ClientMessage = serde_json::from_value(json!({ "type": "ping" })).unwrap();
        assert_eq!(message.into_report(), None);
    }

    #[test]
    fn registration_uses_nested_player_envelope() {
        let message: ClientMessage = serde_json::from_value(json!({
            "type": "register",
            "player": {
                "playerId": "p1",
                "name": "Kodi",
                "capabilities": { "videoCodecs": ["h264"] }
            }
        }))
        .unwrap();
        let ClientMessage::Register { player, auth_token } = message else {
            panic!("expected registration");
        };
        assert_eq!(auth_token, None);
        assert_eq!(player.player_id, "p1");
        assert_eq!(player.kind, SinkKindPayload::Video);
        assert_eq!(player.model, None);
        assert_eq!(player.capabilities.video_codecs, ["h264"]);

        let audio_msg: ClientMessage = serde_json::from_value(json!({
            "type": "register",
            "player": {
                "playerId": "a1",
                "name": "Kitchen",
                "kind": "audio",
                "model": "Cast Audio",
                "capabilities": {
                    "audioCodecs": ["aac", "mp3"],
                    "containers": ["mp4", "mp3"]
                }
            }
        }))
        .unwrap();
        let ClientMessage::Register {
            player: audio,
            auth_token,
        } = audio_msg
        else {
            panic!("expected audio registration");
        };
        assert_eq!(auth_token, None);
        assert_eq!(audio.kind, SinkKindPayload::Audio);
        assert_eq!(audio.model.as_deref(), Some("Cast Audio"));
        assert_eq!(audio.capabilities.containers, ["mp4", "mp3"]);

        let token_msg: ClientMessage = serde_json::from_value(json!({
            "type": "register",
            "authToken": "abc123",
            "player": {
                "playerId": "b1",
                "name": "Browser",
                "capabilities": {}
            }
        }))
        .unwrap();
        let ClientMessage::Register { auth_token, .. } = token_msg else {
            panic!("expected token registration");
        };
        assert_eq!(auth_token.as_deref(), Some("abc123"));
    }

    #[test]
    fn volume_frame_becomes_volume_report() {
        let message: ClientMessage = serde_json::from_value(json!({
            "type": "volume",
            "sessionId": "s1",
            "level": 0.35,
            "muted": true
        }))
        .unwrap();
        assert_eq!(
            message.into_report(),
            Some(PlayerReport::Volume {
                session_id: Some("s1".into()),
                level: 0.35,
                muted: true,
            })
        );

        let device_level: ClientMessage = serde_json::from_value(json!({
            "type": "volume",
            "level": 0.25,
            "muted": false
        }))
        .unwrap();
        assert_eq!(
            device_level.into_report(),
            Some(PlayerReport::Volume {
                session_id: None,
                level: 0.25,
                muted: false,
            })
        );
    }

    #[test]
    fn settings_update_supports_set_and_reset() {
        let message: ClientMessage = serde_json::from_value(json!({
            "type": "settingsUpdate",
            "requestId": "r1",
            "appKey": "youtube",
            "expectedRevision": 2,
            "changes": { "codec": "vp9", "other": null }
        }))
        .unwrap();
        let ClientMessage::SettingsUpdate { changes, .. } = message else {
            panic!("expected settings update");
        };
        assert_eq!(changes["codec"], Some(SettingValue::String("vp9".into())));
        assert_eq!(changes["other"], None);
    }

    #[test]
    fn registration_validator_trims_and_rejects_bad_inputs() {
        let mut reg = PlayerRegistration {
            player_id: "  kitchen  ".into(),
            name: "  Kitchen Speaker  ".into(),
            kind: SinkKindPayload::Audio,
            model: Some("   ".into()),
            capabilities: PlayerCapabilitiesPayload {
                containers: vec![" mp3 ".into(), "".into(), "flac".into()],
                video_codecs: vec!["H265".into(), "avc".into(), "av1".into()],
                ..PlayerCapabilitiesPayload::default()
            },
        };
        normalize_and_validate_registration(&mut reg).unwrap();
        assert_eq!(reg.player_id, "kitchen");
        assert_eq!(reg.name, "Kitchen Speaker");
        assert_eq!(reg.model, None);
        assert_eq!(reg.capabilities.containers, ["mp3", "flac"]);
        assert_eq!(reg.capabilities.video_codecs, ["hevc", "h264", "av1"]);

        let mut blank_id = reg.clone();
        blank_id.player_id = "   ".into();
        assert!(normalize_and_validate_registration(&mut blank_id).is_err());

        let mut ctrl_name = reg.clone();
        ctrl_name.name = "bad\nname".into();
        assert!(normalize_and_validate_registration(&mut ctrl_name).is_err());

        let mut huge_containers = reg;
        huge_containers.capabilities.containers = vec!["mp3".into(); MAX_CAPABILITY_LIST_LEN + 1];
        assert!(normalize_and_validate_registration(&mut huge_containers).is_err());
    }

    #[test]
    fn update_title_command_serializes_lowercase_tag() {
        let cmd = PlayerCommand::UpdateTitle {
            session_id: "sess-1".into(),
            title: "Chapter 2".into(),
        };
        assert_eq!(cmd.session_id(), "sess-1");
        let value = serde_json::to_value(&cmd).unwrap();
        assert_eq!(
            value,
            json!({
                "type": "updatetitle",
                "sessionId": "sess-1",
                "title": "Chapter 2",
            })
        );
    }

    #[test]
    fn capabilities_payload_parses_playback_rate_and_defaults_false() {
        let omitted: PlayerCapabilitiesPayload = serde_json::from_value(json!({})).unwrap();
        assert!(!omitted.playback_rate);

        let enabled: PlayerCapabilitiesPayload =
            serde_json::from_value(json!({"playbackRate": true})).unwrap();
        assert!(enabled.playback_rate);
    }

    #[test]
    fn client_message_debug_redacts_auth_token() {
        let msg: ClientMessage = serde_json::from_value(json!({
            "type": "register",
            "authToken": "super-secret-token-value",
            "player": {
                "playerId": "line-out",
                "name": "Line Out",
                "capabilities": {}
            }
        }))
        .unwrap();
        let dbg = format!("{msg:?}");
        assert!(!dbg.contains("super-secret-token-value"), "{dbg}");
        assert!(dbg.contains("has_auth_token: true"), "{dbg}");
    }
}

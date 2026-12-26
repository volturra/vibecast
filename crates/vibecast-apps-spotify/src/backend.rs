//! Pluggable Spotify Connect backend seam.
//!
//! These traits decouple the Cast handshake adapter (`CC32E753` /
//! `urn:x-cast:com.spotify.chromecast.secure.v1`) from any specific Spotify
//! Connect implementation. The workspace
//! depends on neither `librespot` nor `rsa`.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::mpsc;
use vibecast_sdk::{
    MediaByteSource, MediaImage, PlaybackMedia, PlaybackState, PlaybackStream, ReceiverContext,
    StreamType, VolumeState,
};

/// Typed errors surfaced by a [`SpotifyConnectBackend`].
#[derive(Debug, thiserror::Error)]
pub enum SpotifyConnectError {
    /// No Connect backend is configured in this build.
    #[error("Spotify Connect backend is not configured")]
    Unconfigured,
    /// User credential exchange or login failed.
    #[error("Spotify authentication failed: {0}")]
    AuthFailed(String),
    /// Playback transfer to this receiver failed.
    #[error("Spotify transfer failed: {0}")]
    TransferFailed(String),
    /// General backend session error.
    #[error("Spotify session error: {0}")]
    Session(String),
}

/// The `status` of a success; no error code may equal it.
pub(crate) const STATUS_OK: u32 = 101;

impl SpotifyConnectError {
    /// Numeric `spotifyError` code returned on the Cast wire protocol.
    #[must_use]
    pub const fn wire_code(&self) -> u32 {
        match self {
            Self::Unconfigured => 601,
            Self::AuthFailed(_) => 201,
            Self::TransferFailed(_) => 501,
            Self::Session(_) => 103,
        }
    }

    /// Safe human-readable error message (never echoes credentials).
    #[must_use]
    pub fn wire_message(&self) -> &str {
        match self {
            Self::Unconfigured => "Connect backend not configured",
            Self::AuthFailed(_) => "authentication failed",
            Self::TransferFailed(_) => "transfer failed",
            Self::Session(_) => "session error",
        }
    }
}

/// Device metadata returned to senders in `getInfoResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpotifyConnectInfo {
    /// Stable Connect device identifier.
    pub device_id: String,
    /// Human-readable device name shown in Spotify Connect.
    pub remote_name: String,
    /// Base64-encoded Diffie-Hellman public key supplied by the Connect backend.
    pub public_key: String,
    /// Spotify client id supplied by the Connect backend.
    pub client_id: String,
    /// Token type advertised to senders (typically `"default"`).
    pub token_type: String,
    /// Requested OAuth scope (typically `"streaming"`).
    pub scope: String,
    /// Display brand string.
    pub brand_display_name: String,
    /// Display model string.
    pub model_display_name: String,
    /// Connect device type (`"CAST_VIDEO"`, `"SPEAKER"`, etc.).
    pub device_type: String,
    /// Connect library version string.
    pub library_version: String,
    /// Zeroconf/Cast protocol version string.
    pub version: String,
    /// Credential resolver version string.
    pub resolver_version: String,
    /// Spotify product identifier.
    pub product_id: u32,
    /// Availability string (`""` or `"UNAVAILABLE"`, etc.).
    pub availability: String,
    /// Group status string (typically `"NONE"`).
    pub group_status: String,
    /// Whether the device API represents a speaker group.
    pub device_api_is_group: bool,
    /// Status code (typically `101` for OK).
    pub status: u32,
    /// Status text (typically `"OK"`).
    pub status_string: String,
    /// Spotify error code (`0` for no error).
    pub spotify_error: u32,
}

impl SpotifyConnectInfo {
    /// Build baseline device metadata from the receiver context.
    #[must_use]
    pub fn from_receiver(receiver: &ReceiverContext) -> Self {
        let device_type = if receiver.capabilities.is_audio_only() {
            "SPEAKER"
        } else {
            "CAST_VIDEO"
        };
        Self {
            device_id: receiver.device_id.clone(),
            remote_name: receiver.friendly_name.clone(),
            public_key: String::new(),
            client_id: String::new(),
            token_type: "default".to_string(),
            scope: "streaming".to_string(),
            brand_display_name: "vibecast".to_string(),
            model_display_name: receiver.device_model.clone(),
            device_type: device_type.to_string(),
            library_version: "2.9.0".to_string(),
            version: "2.9.0".to_string(),
            resolver_version: "1".to_string(),
            product_id: 0,
            availability: String::new(),
            group_status: "NONE".to_string(),
            device_api_is_group: false,
            status: STATUS_OK,
            status_string: "OK".to_string(),
            spotify_error: 0,
        }
    }
}

/// Decoded `addUser` payload handed to [`SpotifyConnectBackend::add_user`].
///
/// The custom [`fmt::Debug`] implementation omits `user_name`,
/// `hashed_user_name`, and `blob` values so they do not appear in debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct SpotifyAddUserRequest {
    /// Plaintext username, if supplied by the sender.
    pub user_name: Option<String>,
    /// Hashed username, if supplied by the sender.
    pub hashed_user_name: Option<String>,
    /// Encrypted credential blob.
    pub blob: Option<String>,
    /// Token type discriminator (`"default"`, `"authorization_code"`, etc.).
    pub token_type: Option<String>,
    /// Interaction IDs echoed in the protocol response.
    pub interaction_ids: Vec<String>,
}

impl fmt::Debug for SpotifyAddUserRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpotifyAddUserRequest")
            .field("has_user_name", &self.user_name.is_some())
            .field("has_hashed_user_name", &self.hashed_user_name.is_some())
            .field("has_blob", &self.blob.is_some())
            .field("token_type", &self.token_type)
            .field("interaction_ids_len", &self.interaction_ids.len())
            .finish()
    }
}

/// A track emitted by a Connect backend for playback on the receiver.
#[derive(Debug, Clone)]
pub struct SpotifyTrack {
    /// Optional Spotify URI (`spotify:track:...`).
    pub uri: Option<String>,
    /// Decoded or container-framed audio bytes exposed via HTTP range relay.
    pub source: Arc<dyn MediaByteSource>,
    /// MIME type of the byte source (e.g. `"audio/ogg"`, `"audio/mpeg"`).
    pub content_type: String,
    /// Track title.
    pub title: Option<String>,
    /// Primary artist name.
    pub artist: Option<String>,
    /// Album artist name.
    pub album_artist: Option<String>,
    /// Album name.
    pub album_name: Option<String>,
    /// Track/album artwork images.
    pub images: Vec<MediaImage>,
    /// Track duration in seconds, if known.
    pub duration: Option<f64>,
    /// Initial playback position in seconds.
    pub start_time: f64,
    /// Whether playback should start immediately.
    pub autoplay: bool,
}

impl SpotifyTrack {
    /// Convert this track into a [`PlaybackMedia`] backed by `StreamSource::ByteSource`.
    #[must_use]
    pub fn into_playback_media(self, session_id: &str) -> PlaybackMedia {
        let mut media = PlaybackMedia::new(
            session_id,
            vec![PlaybackStream::byte_source(self.source, self.content_type)],
            StreamType::Buffered,
        );
        media.content_id = self.uri;
        media.title = self.title;
        media.artist = self.artist;
        media.album_artist = self.album_artist;
        media.album_name = self.album_name;
        media.images = self.images;
        media.duration = self.duration;
        media.start_time = self.start_time;
        media.autoplay = self.autoplay;
        media
    }
}

/// Events pushed from a Connect backend into the receiver's playback controller.
#[derive(Debug, Clone)]
pub enum SpotifyBackendEvent {
    /// Load and optionally begin playing a track.
    Load(Box<SpotifyTrack>),
    /// Resume playback.
    Play,
    /// Pause playback.
    Pause,
    /// Seek to the given position in seconds.
    Seek(f64),
    /// Stop playback and clear media.
    Stop,
    /// Update output volume (`level` in `0.0..=1.0`) and mute flag.
    SetVolume { level: f64, muted: bool },
}

/// Active authenticated Connect session created by [`SpotifyConnectBackend::add_user`].
#[async_trait]
pub trait SpotifyConnectSession: Send + Sync {
    /// Mirror canonical receiver playback state back to Connect.
    async fn on_playback_update(&self, _state: PlaybackState) {}

    /// Mirror the receiver output volume back to Connect: once after login, if
    /// it is known, then with the latest level after changes. The next call
    /// waits for this one.
    async fn on_volume_update(&self, _volume: VolumeState) {}

    /// Tear down this Connect session. Called when a new login replaces it, when
    /// the app session stops, or when login finishes after the app session has
    /// stopped.
    ///
    /// By then the receiver no longer reads this session's events. When a new
    /// login takes over, the receiver leaves the media playing: a backend that
    /// wants it stopped sends [`SpotifyBackendEvent::Stop`] on the new session's channel.
    async fn on_stop(&self) {}
}

/// Pluggable backend implementing Spotify Connect login, key exchange, and streaming.
#[async_trait]
pub trait SpotifyConnectBackend: Send + Sync {
    /// Whether this backend can authenticate users and should advertise the
    /// `_CC32E753._sub._googlecast._tcp.local.` mDNS subtype.
    fn has_backend(&self) -> bool {
        true
    }

    /// Return metadata to advertise in `getInfoResponse`.
    fn info(&self, receiver: &ReceiverContext) -> SpotifyConnectInfo;

    /// Authenticate/transfer playback for an `addUser` request to `receiver`.
    /// One backend serves every receiver.
    ///
    /// Implementations push playback and volume events on `events` and return
    /// an active [`SpotifyConnectSession`] to receive receiver state mirrors.
    /// Nothing reads `events` (capacity 32) until this method returns. Dropping
    /// `events` stops event delivery without stopping the session. A new login
    /// stops the previous session only after this method returns.
    ///
    /// The receiver drops the returned future if a newer `addUser` or a session
    /// stop supersedes it. No [`SpotifyConnectSession::on_stop`] follows in
    /// that case, so release anything acquired so far on drop.
    async fn add_user(
        &self,
        receiver: &ReceiverContext,
        request: SpotifyAddUserRequest,
        events: mpsc::Sender<SpotifyBackendEvent>,
    ) -> Result<Arc<dyn SpotifyConnectSession>, SpotifyConnectError>;
}

/// Default backend used when no Connect implementation is wired into the build.
#[derive(Debug, Default)]
pub struct UnconfiguredConnectBackend;

#[async_trait]
impl SpotifyConnectBackend for UnconfiguredConnectBackend {
    fn has_backend(&self) -> bool {
        false
    }

    fn info(&self, receiver: &ReceiverContext) -> SpotifyConnectInfo {
        let mut info = SpotifyConnectInfo::from_receiver(receiver);
        info.availability = "UNAVAILABLE".to_string();
        info
    }

    async fn add_user(
        &self,
        _receiver: &ReceiverContext,
        _request: SpotifyAddUserRequest,
        _events: mpsc::Sender<SpotifyBackendEvent>,
    ) -> Result<Arc<dyn SpotifyConnectSession>, SpotifyConnectError> {
        Err(SpotifyConnectError::Unconfigured)
    }
}

//! App-author SDK for vibecast.
//!
//! Implement [`AppProvider`] (a factory) and [`AppSession`] (an owned,
//! per-launch session) to add a Cast app. `launch` returns a shared session
//! that *owns* its state for the session's lifetime; the runtime holds it
//! behind an [`Arc`] so callbacks can run off the routing task.
//!
//! App crates depend ONLY on this crate — no transport, TLS, or bridge types
//! leak in. The Cast protocol types apps need ([`LoadRequest`], [`MediaInfo`],
//! [`PlayerState`], etc.) are re-exported here so an app's entire dependency on
//! vibecast is this one crate.
//!
//! # Writing an app
//!
//! 1. Implement [`AppProvider`] — return an [`AppManifest`] declaring the Cast
//!    app ids, display metadata, custom namespaces, stable app key, and typed
//!    settings schema.
//! 2. Implement [`AppSession::resolve_media`] — translate a Cast `LOAD` request
//!    (the `content_id` in [`LoadRequest`]) into a [`PlaybackMedia`] describing
//!    the playable streams and DRM info. Failures map to typed
//!    [`MediaResolveError`] codes (sent back to the sender as `LOAD_FAILED`).
//! 3. Optionally override the other [`AppSession`] callbacks:
//!    - [`AppSession::on_message`] for custom-namespace messages (declared via
//!      [`AppManifest::namespaces`]).
//!    - [`AppSession::resolve_license`] to transform DRM challenges and responses
//!      inside the license proxy (e.g. Prime Video's custom flow). The default
//!      forwards unchanged.
//!    - [`AppSession::on_playback_update`] to react to canonical playback state
//!      (e.g. broadcast progress on a custom namespace).
//!    - [`AppSession::on_volume_update`] to react to volume changes.
//!    - [`AppSession::on_sender_connected`] / [`AppSession::on_stop`] for
//!      lifecycle hooks.
//! 4. Register the provider in `vibecast-platform` (`build_app_providers` or `PlatformInputs::extra_apps`).
//!
//! `vibecast-apps-svtplay` is the reference app — model new apps on it.
//!
//! # Minimal skeleton
//!
//! ```no_run
//! use std::sync::Arc;
//! use async_trait::async_trait;
//! use vibecast_sdk::{
//!     AppContext, AppManifest, AppProvider, AppSession, LaunchCredentials,
//!     LaunchError, LoadRequest, MediaResolveError, PlaybackMedia,
//! };
//!
//! pub struct MyApp;
//!
//! #[async_trait]
//! impl AppProvider for MyApp {
//!     fn manifest(&self) -> AppManifest {
//!         AppManifest::without_settings("myapp", &["DEADBEEF"], "My App")
//!     }
//!
//!     async fn launch(
//!         &self,
//!         _ctx: &AppContext,
//!         _credentials: LaunchCredentials,
//!     ) -> Result<Arc<dyn AppSession>, LaunchError> {
//!         Ok(Arc::new(MySession))
//!     }
//! }
//!
//! pub struct MySession;
//!
//! #[async_trait]
//! impl AppSession for MySession {
//!     async fn resolve_media(
//!         &self,
//!         _ctx: &AppContext,
//!         request: &LoadRequest,
//!     ) -> Result<PlaybackMedia, MediaResolveError> {
//!         // resolve request.media.content_id into streams + DRM, then:
//!         # unreachable!()
//!     }
//! }
//! ```
//!
//! Generate the full API docs with `cargo doc -p vibecast-sdk --open`.

#![forbid(unsafe_code)]

mod capabilities;
mod context;
mod error;
mod license;
pub mod net;
pub mod pipeline;
mod quality;
mod refresh;
mod types;

pub use capabilities::{
    DrmCapability, DrmSecurityLevel, Platform, PlayerCapabilities, Resolution, SinkKind,
};
pub use context::{
    AppContext, NoopSenderChannel, PlaybackController, ReceiverContext, SenderChannel,
    VOLUME_SETTLE,
};
pub use error::{LaunchError, MediaResolveCode, MediaResolveError};
pub use license::{LicenseForwarder, LicenseRequest, LicenseResponse, LicenseRoute};
pub use net::{
    build_hardened_http_client, build_same_host_http_client, check_outbound_dns,
    filter_resolved_addrs, format_url_host, hardened_client_builder, is_loopback_host_str,
    is_loopback_ip, is_restricted_ip, is_wildcard_host_str, parse_ascii_u64, parse_byte_range,
    read_body_bounded, try_read_body_bounded, validate_outbound_dns, validate_outbound_parsed_url,
    validate_outbound_url, with_missing_query, BodyError, OutboundDnsError, SsrfSafeResolver,
};
pub use pipeline::{
    base_mime, infer_container, infer_manifest_token, is_audio_mime, is_opus_mime, is_video_mime,
    mime_from_extension, mime_from_url_path, non_empty, MediaPipeline, MediaProcessError,
    MediaProcessor, ProcessingContext, ProfileNegotiator, DASH_CONTENT_TYPE, HLS_CONTENT_TYPE,
    HLS_LEGACY_CONTENT_TYPE, MP3_CONTENT_TYPE,
};
pub use quality::StreamQuality;
pub use refresh::{BoxFuture, Refreshable, EARLY_REFRESH_TIMEOUT};
pub use types::{
    is_valid_playback_rate, DrmInfo, DrmSystem, LaunchCredentials, MediaByteError, MediaByteSource,
    PlaybackMedia, PlaybackState, PlaybackStream, StreamSource, VolumeState, MAX_PLAYBACK_RATE,
};
pub use vibecast_net::{
    civil_from_days, constant_time_eq, resolve_loopback_host, strip_host_brackets,
};

// Re-export the Cast protocol types apps need so they depend on this crate only.
pub use vibecast_messages::{
    null_as_default, IdleReason, LoadRequest, MediaImage, MediaInfo, MediaMetadata, PlayerState,
    StreamType,
};

// Re-export the HTTP header types used in the license proxy API so app crates
// depend only on this crate.
pub use http::{HeaderMap, HeaderName, HeaderValue};

// Re-export the typed app-facing settings surface so app crates continue to
// depend only on this SDK.
pub use vibecast_settings::{
    AppSettingsReader, AppSettingsSchema, CatalogError, ChoiceOption, SettingDescriptor,
    SettingKey, SettingScope, SettingType, SettingValue, SettingValueKind, SettingsSnapshot,
    SnapshotTypeError, ValueValidationError,
};

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;

/// Outcome of an app custom-namespace message handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageDisposition {
    /// The app consumed the message.
    Handled,
    /// The app did not handle the message.
    Unhandled,
}

/// Static app identity and its typed settings schema.
#[derive(Clone, Debug, PartialEq)]
pub struct AppManifest {
    /// Stable key used for settings and per-app data directories.
    pub app_key: &'static str,
    /// Cast application ids this app handles.
    pub app_ids: &'static [&'static str],
    /// Human-readable name shown in receiver status.
    pub display_name: &'static str,
    /// Icon URL advertised in receiver status.
    pub icon_url: Option<&'static str>,
    /// Custom namespaces (besides media) this app handles.
    pub namespaces: &'static [&'static str],
    /// Optional Cast app-id subtypes to advertise via mDNS (`_<ID>._sub._googlecast._tcp.local.`).
    /// Empty by default because standard Cast senders discover apps over CastV2.
    pub mdns_subtypes: &'static [&'static str],
    /// Validated settings exposed by this app.
    pub settings: AppSettingsSchema,
}

impl AppManifest {
    /// Build a manifest around an already validated settings schema.
    ///
    /// # Panics
    ///
    /// If `app_key` is not the app id of `settings`.
    #[must_use]
    pub fn new(
        app_key: &'static str,
        app_ids: &'static [&'static str],
        display_name: &'static str,
        settings: AppSettingsSchema,
    ) -> Self {
        assert_eq!(
            app_key,
            settings.app_id(),
            "app manifest key must match its settings schema"
        );
        Self {
            app_key,
            app_ids,
            display_name,
            icon_url: None,
            namespaces: &[],
            mdns_subtypes: &[],
            settings,
        }
    }

    /// Build a manifest for an app with no configurable settings.
    ///
    /// # Panics
    ///
    /// If `app_key` or `display_name` is empty.
    #[must_use]
    pub fn without_settings(
        app_key: &'static str,
        app_ids: &'static [&'static str],
        display_name: &'static str,
    ) -> Self {
        let settings = AppSettingsSchema::with_display_name(app_key, display_name, Vec::new())
            .expect("static app manifest must have a valid key and display name");
        Self::new(app_key, app_ids, display_name, settings)
    }

    /// Attach an icon URL to the manifest.
    #[must_use]
    pub fn with_icon_url(mut self, icon_url: &'static str) -> Self {
        self.icon_url = Some(icon_url);
        self
    }

    /// Declare the custom namespaces handled by the app.
    #[must_use]
    pub fn with_namespaces(mut self, namespaces: &'static [&'static str]) -> Self {
        self.namespaces = namespaces;
        self
    }

    /// Opt into advertising Cast app-ID mDNS subtypes (`_<ID>._sub._googlecast._tcp.local.`).
    #[must_use]
    pub fn with_mdns_subtypes(mut self, subtypes: &'static [&'static str]) -> Self {
        self.mdns_subtypes = subtypes;
        self
    }
}

/// A Cast app: a factory that launches owned [`AppSession`]s.
#[async_trait]
pub trait AppProvider: Send + Sync {
    /// Return this app's identity, protocol declarations, and settings schema.
    fn manifest(&self) -> AppManifest;

    /// Launch a session for one of the manifest's Cast application ids.
    ///
    /// `ctx` cannot reach any sender: its [`send_custom`](AppContext::send_custom)
    /// and [`broadcast_custom`](AppContext::broadcast_custom) drop the message,
    /// even from a clone kept in the session. Send with the context given to each
    /// session callback.
    ///
    /// The receiver handles nothing else until this returns, so return
    /// promptly: leave network work to the session's callbacks. Do not await a
    /// [`PlaybackController`] call here: the receiver cannot take the command,
    /// and once its queue is full the call never returns.
    ///
    /// The returned session is shared: the runtime keeps it behind an [`Arc`]
    /// so per-sender callbacks can run outside the routing task.
    async fn launch(
        &self,
        ctx: &AppContext,
        credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError>;
}

/// An owned, running app session.
#[async_trait]
pub trait AppSession: Send + Sync {
    /// Translate a Cast `LOAD` request into canonical playback media.
    ///
    /// Runs beside the other callbacks, starting once the app has handled the
    /// messages that arrived before the `LOAD`, or after 3 seconds. When
    /// another load or a stop supersedes it, the hub drops its future at an
    /// `.await`; the hub starts the call for a newer `LOAD` after that.
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError>;

    /// Handle a custom-namespace message (namespaces other than media).
    /// Messages and [`on_sender_connected`](Self::on_sender_connected) calls
    /// are dropped while hundreds of callbacks are already waiting.
    /// [`on_sender_disconnected`](Self::on_sender_disconnected) and
    /// [`on_playback_rate_changed`](Self::on_playback_rate_changed) replace
    /// the newest waiting call of the same kind instead (see their docs).
    async fn on_message(
        &self,
        _ctx: &AppContext,
        _namespace: &str,
        _data: &Value,
    ) -> MessageDisposition {
        MessageDisposition::Unhandled
    }

    /// Called when a sender connects to this app transport.
    async fn on_sender_connected(&self, _ctx: &AppContext, _sender_id: &str) {}

    /// Called when the last sender disconnects from this app transport. When the
    /// callback queue is full, the hub replaces the newest waiting disconnect
    /// (or appends it if none is waiting).
    async fn on_sender_disconnected(&self, _ctx: &AppContext, _sender_id: &str) {}

    /// Called when a sender issues `SET_PLAYBACK_RATE` with a finite rate in
    /// (0.0, [`MAX_PLAYBACK_RATE`]].
    ///
    /// The hub rejects invalid rates before calling this method. During active
    /// playback this runs after session validation, including when a `LOAD` is
    /// in flight (in which case it is also delivered when that `LOAD` resolves
    /// or fails). While idle with a `LOAD` in flight, the hub keeps only the
    /// latest rate and delivers it when that `LOAD` resolves or fails (carrying
    /// it across a superseding `LOAD` unless that `LOAD` is app-initiated or
    /// sets its own `playbackRate`, in which case it is flushed immediately,
    /// and discarding it on `STOP`). Pre-`LOAD`
    /// and idle requests run in order, and the next `LOAD` waits up to 3
    /// seconds for pending callbacks before calling `resolve_media`. When the
    /// callback queue is full, the hub replaces the newest waiting
    /// `PlaybackRateChanged` (or appends it if none is waiting); replacing
    /// drops the older job's wait ticket so it does not stall later `LOAD`s.
    async fn on_playback_rate_changed(&self, _ctx: &AppContext, _rate: f64) {}

    /// Resolve a proxied DRM license request. The default forwards it unchanged;
    /// override to transform the challenge/response (e.g. Prime Video).
    async fn resolve_license(
        &self,
        _ctx: &AppContext,
        request: LicenseRequest,
        route: LicenseRoute,
        forward: &dyn LicenseForwarder,
    ) -> LicenseResponse {
        forward.forward(request, route).await
    }

    /// Called when canonical playback state changes. An app busy in another
    /// callback may skip updates in between: it hears the latest state, and
    /// the hub keeps updates that report an ending (`idle_reason`) unless
    /// hundreds of callbacks are already waiting. While a load is resolving or in the
    /// media pipeline it hears nothing, not even that the old media ended. If a
    /// sender's load then fails or is stopped, it hears of both endings, that of
    /// the old media first. The
    /// hub's first update about the new media is `Buffering` at its start
    /// position, which a seek received in the meantime moves. A busy app may
    /// skip that one too, so do not wait for it without a time limit.
    async fn on_playback_update(&self, _ctx: &AppContext, _state: PlaybackState) {}

    /// Called with the receiver's output volume once a player has reported its
    /// level or been sent a volume command (at session start if that already
    /// happened), then after each change that reaches the output. The hub keeps
    /// only the latest level, so an app busy in another callback misses
    /// intermediate levels. May run out of order with the session's other
    /// callbacks.
    async fn on_volume_update(&self, _ctx: &AppContext, _volume: VolumeState) {}

    /// Called when the session ends. The hub may already have told senders that
    /// the session closed, so they may ignore messages broadcast from here.
    async fn on_stop(&self, _ctx: &AppContext) {}
}

/// Normalize an app stream type to Cast media semantics (`NONE` -> `BUFFERED`).
#[must_use]
pub fn normalize_stream_type(stream_type: StreamType) -> StreamType {
    match stream_type {
        StreamType::None => StreamType::Buffered,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_none_is_buffered() {
        assert_eq!(
            normalize_stream_type(StreamType::None),
            StreamType::Buffered
        );
    }

    #[test]
    fn normalize_passes_through_buffered_and_live() {
        assert_eq!(
            normalize_stream_type(StreamType::Buffered),
            StreamType::Buffered
        );
        assert_eq!(normalize_stream_type(StreamType::Live), StreamType::Live);
    }

    #[test]
    fn manifest_without_settings_uses_app_identity_for_empty_schema() {
        let manifest = AppManifest::without_settings("example", &["DEADBEEF"], "Example")
            .with_icon_url("https://example.com/icon.png")
            .with_namespaces(&["urn:x-cast:example"]);

        assert_eq!(manifest.app_key, "example");
        assert_eq!(manifest.app_ids, &["DEADBEEF"]);
        assert_eq!(manifest.display_name, "Example");
        assert_eq!(manifest.icon_url, Some("https://example.com/icon.png"));
        assert_eq!(manifest.namespaces, &["urn:x-cast:example"]);
        assert_eq!(manifest.settings.app_id(), "example");
        assert_eq!(manifest.settings.display_name(), "Example");
        assert!(manifest.settings.settings().is_empty());
    }

    #[test]
    #[should_panic(expected = "app manifest key must match its settings schema")]
    fn manifest_rejects_a_mismatched_settings_schema() {
        let settings = AppSettingsSchema::new("other", Vec::new()).unwrap();
        let _ = AppManifest::new("example", &["DEADBEEF"], "Example", settings);
    }
}

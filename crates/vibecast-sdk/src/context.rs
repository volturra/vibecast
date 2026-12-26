//! Per-session app context and the custom-message sender seam.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;

use crate::capabilities::PlayerCapabilities;
use crate::types::PlaybackMedia;
use crate::AppSettingsReader;

/// Sends custom-namespace messages on behalf of an app callback.
///
/// The coordinator supplies a per-callback implementation that writes directly
/// to the relevant sender connection(s), so it never routes back through the
/// hub mailbox that is awaiting the callback.
#[async_trait]
pub trait SenderChannel: Send + Sync {
    /// Send to the sender that triggered the callback. Without one, as in
    /// [`AppSession::on_playback_update`](crate::AppSession::on_playback_update),
    /// this broadcasts.
    async fn send_custom(&self, namespace: &str, data: Value);
    /// Broadcast to all senders subscribed to this transport.
    async fn broadcast_custom(&self, namespace: &str, data: Value);
    /// The connection and id of the sender this is bound to, if any.
    fn sender(&self) -> Option<(u64, &str)> {
        None
    }
}

/// A no-op channel for contexts without a live transport, such as tests.
pub struct NoopSenderChannel;

#[async_trait]
impl SenderChannel for NoopSenderChannel {
    async fn send_custom(&self, _namespace: &str, _data: Value) {}
    async fn broadcast_custom(&self, _namespace: &str, _data: Value) {}
}

/// How long the receiver waits for the player to confirm a volume command. Until
/// then it holds back reports of other levels.
pub const VOLUME_SETTLE: std::time::Duration = std::time::Duration::from_secs(3);

/// Drives playback when an app receives commands outside the Cast media
/// namespace, as YouTube does through its Lounge connection.
#[async_trait]
pub trait PlaybackController: Send + Sync {
    /// Replace the current media and start loading it.
    ///
    /// Until the new media reaches the player, [`play`](Self::play),
    /// [`pause`](Self::pause) and [`seek`](Self::seek) set how it will start
    /// (see `seek` for the exception).
    async fn load(&self, media: PlaybackMedia);
    /// [`Self::load`], unless a sender's `LOAD` is newer than this controller;
    /// [`Self::stop_current`] has the rule. The default always loads.
    ///
    /// Whether or not this loads the media, a [`seek`](Self::seek) that the same
    /// callback makes afterwards applies to the current media.
    async fn replace_current(&self, media: PlaybackMedia) {
        self.load(media).await;
    }
    /// Resume playback.
    async fn play(&self);
    /// Pause playback.
    async fn pause(&self);
    /// Seek to a position in seconds.
    ///
    /// Awaited inside [`AppSession::on_playback_update`](crate::AppSession::on_playback_update),
    /// this is about the media of that update and does nothing if other media was
    /// loaded since, unless that callback itself called [`load`](Self::load) or
    /// [`replace_current`](Self::replace_current) first. From anywhere else, such as
    /// a task the callback spawned, it applies to the current media.
    async fn seek(&self, position: f64);
    /// Stop playback and clear the current media.
    async fn stop(&self);
    /// [`Self::stop`], unless a sender's `LOAD` reached the hub after it made the
    /// callback this controller came from. A `LOAD` that failed or was given up
    /// before its media was ready for the player does not count. Media the app
    /// loaded itself is stopped.
    ///
    /// A controller from
    /// [`AppSession::resolve_media`](crate::AppSession::resolve_media) knows of
    /// the `LOAD` being resolved. For a command sent outside a callback, use the
    /// controller of the newest `LOAD` that the app took into account when it
    /// decided on the command. With a controller from a later `LOAD`, the command
    /// would end that `LOAD`.
    ///
    /// The default stops whatever is current.
    async fn stop_current(&self) {
        self.stop().await;
    }
    /// Set the receiver output volume (`level` in `0.0..=1.0`) and mute state.
    async fn set_volume(&self, _level: f64, _muted: bool) {}
    /// Update the active media metadata title (e.g. chapter title updates).
    ///
    /// Does nothing while other media is being loaded, while idle, or with a
    /// controller from a callback about earlier media. A controller from the
    /// launch is about whatever plays.
    async fn update_title(&self, _title: String) {}
}

struct NoopPlaybackController;

#[async_trait]
impl PlaybackController for NoopPlaybackController {
    async fn load(&self, _media: PlaybackMedia) {}
    async fn play(&self) {}
    async fn pause(&self) {}
    async fn seek(&self, _position: f64) {}
    async fn stop(&self) {}
}

/// Receiver metadata made available to app sessions.
#[derive(Debug, Clone)]
pub struct ReceiverContext {
    /// Receiver friendly name.
    pub friendly_name: String,
    /// Device model string.
    pub device_model: String,
    /// Stable device id.
    pub device_id: String,
    /// The Cast cloud form of `device_id`, as advertised to senders.
    pub cloud_device_id: String,
    /// Data directory of this app, shared by its sessions on every player.
    pub data_dir: PathBuf,
    /// User-agent header apps should send.
    pub user_agent: String,
    /// Cast device-capabilities header value.
    pub cast_device_capabilities: String,
    /// Capabilities of the player bound to this receiver.
    pub capabilities: PlayerCapabilities,
}

impl ReceiverContext {
    /// Build a receiver context with default capabilities and empty header
    /// hints. `cloud_device_id` defaults to `device_id`.
    #[must_use]
    pub fn new(
        friendly_name: impl Into<String>,
        device_model: impl Into<String>,
        device_id: impl Into<String>,
        data_dir: PathBuf,
    ) -> Self {
        let device_id = device_id.into();
        Self {
            friendly_name: friendly_name.into(),
            device_model: device_model.into(),
            cloud_device_id: device_id.clone(),
            device_id,
            data_dir,
            user_agent: String::new(),
            cast_device_capabilities: String::new(),
            capabilities: PlayerCapabilities::default(),
        }
    }
}

/// Context passed to app callbacks for one session.
#[derive(Clone)]
pub struct AppContext {
    /// Session id.
    pub session_id: String,
    /// Transport id for the session.
    pub transport_id: String,
    /// Launched Cast app id.
    pub app_id: String,
    /// HTTP client for app API calls. All apps on this player share its
    /// in-memory cookie jar. It persists while the player is away unless evicted
    /// after more than 256 players connect. It has no SSRF checks: for a
    /// sender-supplied URL use [`build_hardened_http_client`](Self::build_hardened_http_client).
    pub http: reqwest::Client,
    /// Receiver metadata.
    pub receiver: ReceiverContext,
    /// Live effective settings for this app and player. Until
    /// [`with_settings`](Self::with_settings), an empty snapshot whose app id is the
    /// Cast app id; a live one has the manifest's `app_key`.
    pub settings: AppSettingsReader,
    http_timeout: std::time::Duration,
    sender: Arc<dyn SenderChannel>,
    connection_id: Option<u64>,
    playback: Arc<dyn PlaybackController>,
}

impl AppContext {
    /// Default outbound HTTP timeout used when [`Self::with_http_timeout`] is
    /// not called.
    pub const DEFAULT_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

    /// Build a context bound to the given custom-message sender channel.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        transport_id: impl Into<String>,
        app_id: impl Into<String>,
        http: reqwest::Client,
        receiver: ReceiverContext,
        sender: Arc<dyn SenderChannel>,
    ) -> Self {
        let app_id = app_id.into();
        Self {
            session_id: session_id.into(),
            transport_id: transport_id.into(),
            settings: vibecast_settings::SettingsService::empty_reader(app_id.clone()),
            app_id,
            http,
            receiver,
            http_timeout: Self::DEFAULT_HTTP_TIMEOUT,
            sender,
            connection_id: None,
            playback: Arc::new(NoopPlaybackController),
        }
    }

    /// Configure the outbound HTTP timeout propagated to hardened per-session
    /// HTTP clients created via [`Self::build_hardened_http_client`].
    #[must_use]
    pub fn with_http_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Outbound HTTP timeout configured for this receiver.
    #[must_use]
    pub fn http_timeout(&self) -> std::time::Duration {
        self.http_timeout
    }

    /// Construct a dedicated hardened HTTP client (no shared cookie jar, SSRF
    /// DNS/redirect protection) inheriting this receiver's configured
    /// `user_agent` and `http_timeout`. Check the first URL of each request with
    /// [`validate_outbound_url`](crate::validate_outbound_url).
    pub fn build_hardened_http_client(
        &self,
        allow_loopback: bool,
        max_redirects: usize,
    ) -> Result<reqwest::Client, reqwest::Error> {
        crate::build_hardened_http_client(
            Some(self.receiver.user_agent.as_str()),
            allow_loopback,
            max_redirects,
            self.http_timeout,
        )
    }

    /// Bind this context to another custom-message sender channel.
    #[must_use]
    pub fn with_sender(mut self, sender: Arc<dyn SenderChannel>) -> Self {
        self.sender = sender;
        self
    }

    /// Whether both contexts are bound to the same sender.
    #[must_use]
    pub fn same_sender(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.sender, &other.sender)
            || (self.sender.sender().is_some() && self.sender.sender() == other.sender.sender())
    }

    /// Whether both contexts share the same underlying sender connection.
    #[must_use]
    pub fn same_connection(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.sender, &other.sender)
            || matches!(
                (self.sender.sender(), other.sender.sender()),
                (Some((a, _)), Some((b, _))) if a == b
            )
    }

    /// Record the connection of the sender this callback is for.
    #[must_use]
    pub fn with_connection_id(mut self, connection_id: Option<u64>) -> Self {
        self.connection_id = connection_id;
        self
    }

    /// The connection of the sender this callback is for, so that an app can
    /// tell apart sender devices that share its session. A device that
    /// reconnects gets a new id. `None` if no sender caused the callback.
    ///
    /// An id does not mean that [`send_custom`](Self::send_custom) reaches only
    /// that sender: in `resolve_media` it broadcasts, and in `launch` it sends
    /// nothing.
    #[must_use]
    pub fn connection_id(&self) -> Option<u64> {
        self.connection_id
    }

    /// Bind this context to the app's live effective settings.
    #[must_use]
    pub fn with_settings(mut self, settings: AppSettingsReader) -> Self {
        self.settings = settings;
        self
    }

    /// Bind this context to a live playback controller.
    #[must_use]
    pub fn with_playback_controller(mut self, playback: Arc<dyn PlaybackController>) -> Self {
        self.playback = playback;
        self
    }

    /// Clone the controller used for app-driven playback commands.
    #[must_use]
    pub fn playback_controller(&self) -> Arc<dyn PlaybackController> {
        self.playback.clone()
    }

    /// Send a custom-namespace message to the sender associated with this
    /// callback (broadcasts if there is no bound sender). Does nothing on the
    /// context given to [`AppProvider::launch`](crate::AppProvider::launch).
    ///
    /// Accepts any [`Serialize`] value, so apps can pass a typed message struct
    /// or a `serde_json::Value`. If serialization fails, logs an error and sends
    /// nothing.
    pub async fn send_custom<T: Serialize>(&self, namespace: &str, message: T) {
        match serde_json::to_value(&message) {
            Ok(value) => self.sender.send_custom(namespace, value).await,
            Err(error) => {
                tracing::error!(%error, namespace, "failed to serialize outbound app message");
            }
        }
    }

    /// Broadcast a custom-namespace message to all senders on this transport.
    /// Does nothing on the context given to
    /// [`AppProvider::launch`](crate::AppProvider::launch).
    ///
    /// Accepts any [`Serialize`] value; see [`send_custom`](Self::send_custom).
    pub async fn broadcast_custom<T: Serialize>(&self, namespace: &str, message: T) {
        match serde_json::to_value(&message) {
            Ok(value) => self.sender.broadcast_custom(namespace, value).await,
            Err(error) => {
                tracing::error!(%error, namespace, "failed to serialize outbound app message");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use serde_json::{json, Value};
    use std::sync::Mutex;

    #[derive(Default)]
    struct CapturingChannel {
        sent: Mutex<Vec<(String, Value)>>,
        broadcast: Mutex<Vec<(String, Value)>>,
    }

    #[async_trait]
    impl SenderChannel for CapturingChannel {
        async fn send_custom(&self, namespace: &str, data: Value) {
            self.sent
                .lock()
                .expect("sent not poisoned")
                .push((namespace.to_string(), data));
        }
        async fn broadcast_custom(&self, namespace: &str, data: Value) {
            self.broadcast
                .lock()
                .expect("broadcast not poisoned")
                .push((namespace.to_string(), data));
        }
    }

    fn ctx(channel: Arc<CapturingChannel>) -> AppContext {
        AppContext::new(
            "s1",
            "t1",
            "APP",
            reqwest::Client::new(),
            ReceiverContext::new("vibecast", "Model", "device-1", PathBuf::new()),
            channel,
        )
    }

    #[derive(Serialize)]
    struct StatusMsg {
        status: &'static str,
        progress: f64,
    }

    #[tokio::test]
    async fn send_custom_forwards_typed_payload_as_json() {
        let channel = Arc::new(CapturingChannel::default());
        let ctx = ctx(channel.clone());
        ctx.send_custom(
            "urn:test:status",
            StatusMsg {
                status: "PLAYING",
                progress: 0.5,
            },
        )
        .await;
        let sent = channel.sent.lock().expect("sent not poisoned");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "urn:test:status");
        assert_eq!(sent[0].1, json!({"status":"PLAYING","progress":0.5}));
    }

    #[tokio::test]
    async fn broadcast_custom_forwards_typed_payload_as_json() {
        let channel = Arc::new(CapturingChannel::default());
        let ctx = ctx(channel.clone());
        ctx.broadcast_custom(
            "urn:test:broadcast",
            StatusMsg {
                status: "IDLE",
                progress: 1.0,
            },
        )
        .await;
        let broadcast = channel.broadcast.lock().expect("broadcast not poisoned");
        assert_eq!(broadcast.len(), 1);
        assert_eq!(broadcast[0].0, "urn:test:broadcast");
        assert_eq!(broadcast[0].1, json!({"status":"IDLE","progress":1.0}));
        assert!(channel.sent.lock().expect("sent not poisoned").is_empty());
    }

    #[test]
    fn new_context_has_cloneable_empty_settings() {
        let ctx = ctx(Arc::new(CapturingChannel::default()));
        let cloned = ctx.clone();

        assert_eq!(ctx.settings.snapshot().app_id(), "APP");
        assert_eq!(ctx.settings.snapshot().revision(), 0);
        assert!(ctx.settings.snapshot().values().is_empty());
        assert_eq!(cloned.settings.snapshot(), ctx.settings.snapshot());
    }
}

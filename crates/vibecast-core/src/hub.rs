//! The device hub: a single-task actor owning the transport registry,
//! subscriptions, receiver-0 platform state, and all app sessions.
//!
//! The hub task is a fast state machine: it owns all routing state and mutates
//! it without locks. Anything that can block — `resolve_media` and every app
//! callback (`on_message`, `on_sender_connected`, `on_playback_update`,
//! `on_stop`) — runs off the mailbox. `resolve_media` is spawned and its result
//! fed back internally; the other callbacks run on a per-session ordered task,
//! so a slow app never stalls Cast routing.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;

use vibecast_cast::{namespace as ns, ConnectionHandle, SendStatus, ServerEvent};
use vibecast_messages::{
    extract_request_id, ApplicationStatus, CastNamespace, CloseMessage, ConnectionMessage,
    DeviceInfoResponse, GetDeviceInfoRequest, IdleReason, InvalidRequestResponse,
    LaunchErrorResponse, LaunchRequest, LoadFailedResponse, LoadRequest,
    MediaInvalidPlayerStateResponse, MediaInvalidRequestResponse, MediaRequest,
    MultizoneGetStatusRequest, MultizoneStatusResponse, PlayerState, QueueItemIdsResponse,
    QueueItemsResponse, ReceiverRequest, ReceiverStatus, ReceiverStatusResponse, SetupRequest,
    SetupResponse, Volume,
};
use vibecast_player_api::{Player, PlayerCommand, PlayerReport};
use vibecast_proto::CastMessage;
use vibecast_sdk::{
    is_valid_playback_rate, AppContext, AppSession, LaunchCredentials, MediaResolveCode,
    MediaResolveError, MessageDisposition, NoopSenderChannel, PlaybackController, PlaybackMedia,
    PlaybackState, PlayerCapabilities, ReceiverContext, SenderChannel, StreamSource, VolumeState,
};
use vibecast_settings::PlayerSettings;

use crate::coordinator::{loading_media_info, media_info, Coordinator};
use crate::identity::DeviceIdentity;
use crate::pipeline::{MediaPipeline, ProcessingContext};
use crate::proxy::{
    build_proxy_http_client, collect_routes, rewrite_streams, to_payload, SessionProxy,
};
use crate::registry::AppRegistry;
use vibecast_player_api::ProxyRegistrar;

const RECEIVER_0: &str = "receiver-0";
/// Maximum distinct virtual senders (`source_id`s) accepted from one Cast
/// connection on a single transport, bounding per-connection status fanout.
pub(crate) const MAX_SENDERS_PER_CONN_TRANSPORT: usize = 32;
/// A volume report within this of the current level, with the same mute
/// state, is an echo and is not broadcast. It is also the tolerance at which
/// a report confirms a pending volume command.
const VOLUME_EPSILON: f64 = 1e-3;
/// How long after a volume command the hub holds back player volume reports
/// that disagree with it. Such a report may have been in flight when the
/// command went out, so the hub keeps only the latest one and applies it when
/// the window ends, unless a report confirming the command arrives first.
/// Players confirm a command by reporting the level they reached (see
/// `PlayerReport::Volume`); the audio sinks read the output back right after
/// each write. If a write plus read takes longer than this, the held report
/// is broadcast when the window ends and the late confirmation corrects it.
pub(crate) const VOLUME_SETTLE: std::time::Duration = std::time::Duration::from_secs(3);

/// A per-callback [`SenderChannel`] that writes custom-namespace app messages
/// directly to the relevant connection(s), never through the hub mailbox (which
/// is what awaits the app callback).
struct HubSender {
    transport_id: String,
    bound: Option<(ConnectionHandle, String)>,
    subscribers: Vec<ConnectionHandle>,
}

#[async_trait]
impl SenderChannel for HubSender {
    async fn send_custom(&self, namespace: &str, data: Value) {
        match &self.bound {
            Some((handle, sender_id)) => {
                let _ = handle
                    .send_json(&self.transport_id, sender_id, namespace, &data)
                    .await;
            }
            None => self.broadcast_custom(namespace, data).await,
        }
    }

    async fn broadcast_custom(&self, namespace: &str, data: Value) {
        for handle in &self.subscribers {
            let _ = handle
                .send_json(&self.transport_id, "*", namespace, &data)
                .await;
        }
    }
}

/// Routes app-driven playback back through the hub's canonical media state
/// machine instead of letting an app talk directly to a concrete player.
struct HubPlaybackController {
    tx: mpsc::Sender<HubEvent>,
    session_id: String,
    media_session_id: Option<i64>,
}

#[async_trait]
impl PlaybackController for HubPlaybackController {
    async fn load(&self, media: PlaybackMedia) {
        let _ = self
            .tx
            .send(HubEvent::AppPlayback(AppPlaybackEvent {
                session_id: self.session_id.clone(),
                command: AppPlaybackCommand::Load(Box::new(media)),
            }))
            .await;
    }

    async fn play(&self) {
        self.send(AppPlaybackCommand::Play).await;
    }

    async fn pause(&self) {
        self.send(AppPlaybackCommand::Pause).await;
    }

    async fn seek(&self, position: f64) {
        self.send(AppPlaybackCommand::Seek(position)).await;
    }

    async fn stop(&self) {
        self.send(AppPlaybackCommand::Stop).await;
    }

    async fn set_volume(&self, level: f64, muted: bool) {
        self.send(AppPlaybackCommand::SetVolume { level, muted })
            .await;
    }

    async fn update_title(&self, title: String) {
        self.send(AppPlaybackCommand::UpdateTitle {
            title,
            expected_media_session_id: self.media_session_id,
        })
        .await;
    }
}

impl HubPlaybackController {
    async fn send(&self, command: AppPlaybackCommand) {
        let _ = self
            .tx
            .send(HubEvent::AppPlayback(AppPlaybackEvent {
                session_id: self.session_id.clone(),
                command,
            }))
            .await;
    }
}

/// An event driving the hub actor. Internal to the crate: external callers use
/// [`DeviceHubHandle`], so the internal `MediaResolved` feedback variant is
/// never part of the public API.
enum HubEvent {
    /// A transport event from the Cast TLS server.
    Server(ServerEvent),
    /// A player report from the player bridge.
    Report(PlayerReport),
    /// The result of an app's `resolve_media` (internal feedback).
    MediaResolved(MediaResolved),
    /// Playback initiated by an app-specific control channel.
    AppPlayback(AppPlaybackEvent),
    /// Result of running `MediaPipeline` off-mailbox for an app-initiated load.
    AppPlaybackProcessed {
        session_id: String,
        generation: u64,
        result: Result<PlaybackMedia, MediaResolveError>,
    },
    /// The settle window of the volume command with this generation ended.
    VolumeSettled(u64),
    /// Stop all app sessions cleanly, then acknowledge (graceful shutdown).
    Shutdown(tokio::sync::oneshot::Sender<()>),
}

/// A volume command waiting for the player to confirm it; see [`VOLUME_SETTLE`].
struct VolumeSettle {
    generation: u64,
    /// The latest disagreeing report, applied when the window ends.
    held: Option<(f64, bool)>,
}

struct AppPlaybackEvent {
    session_id: String,
    command: AppPlaybackCommand,
}

enum AppPlaybackCommand {
    Load(Box<PlaybackMedia>),
    Play,
    Pause,
    Seek(f64),
    Stop,
    SetVolume {
        level: f64,
        muted: bool,
    },
    UpdateTitle {
        title: String,
        expected_media_session_id: Option<i64>,
    },
}

/// The (spawned) result of resolving & processing media for one LOAD request.
struct MediaResolved {
    session_id: String,
    generation: u64,
    request_id: i64,
    connection_id: u64,
    sender_id: String,
    load_playback_rate: Option<f64>,
    result: Result<PlaybackMedia, MediaResolveError>,
}

/// The device hub has shut down and no longer accepts events.
#[derive(Debug, thiserror::Error)]
#[error("device hub is closed")]
pub struct HubClosed;

/// A cheap, cloneable handle for feeding the [`DeviceHub`] typed events.
///
/// This is the only way external code drives the hub, so internal scheduling
/// details (media-resolution feedback, per-session jobs) stay private.
#[derive(Clone)]
pub struct DeviceHubHandle {
    tx: mpsc::Sender<HubEvent>,
}

impl DeviceHubHandle {
    /// Deliver a Cast transport event (connect, message, disconnect).
    ///
    /// # Errors
    /// Returns [`HubClosed`] if the hub has stopped.
    pub async fn send_server_event(&self, event: ServerEvent) -> Result<(), HubClosed> {
        self.tx
            .send(HubEvent::Server(event))
            .await
            .map_err(|_| HubClosed)
    }

    /// Deliver a player player report.
    ///
    /// # Errors
    /// Returns [`HubClosed`] if the hub has stopped.
    pub async fn send_player_report(&self, report: PlayerReport) -> Result<(), HubClosed> {
        self.tx
            .send(HubEvent::Report(report))
            .await
            .map_err(|_| HubClosed)
    }

    /// Stop all app sessions cleanly and wait for the hub to acknowledge.
    ///
    /// Returns once teardown completes or the hub has already stopped.
    pub async fn shutdown(&self) {
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        if self.tx.send(HubEvent::Shutdown(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }
}

/// A unit of app-callback work run on a session's dedicated, ordered task so a
/// slow app (HTTP auth, token exchange, ...) never blocks the hub mailbox. Jobs
/// for one session run in the order the hub enqueues them.
enum AppJob {
    /// A sender connected to the app transport.
    SenderConnected { ctx: AppContext, sender_id: String },
    /// The last subscriber disconnected from the app transport.
    SenderDisconnected { ctx: AppContext, sender_id: String },
    /// A sender sent `SET_PLAYBACK_RATE` (including before `LOAD`).
    PlaybackRateChanged {
        ctx: AppContext,
        rate: f64,
        rate_done: Option<(u64, Arc<watch::Sender<u64>>)>,
    },
    /// A custom-namespace message arrived.
    Message {
        ctx: AppContext,
        namespace: String,
        data: Value,
    },
    /// Canonical playback state changed.
    PlaybackUpdate {
        ctx: AppContext,
        state: PlaybackState,
    },
    /// The session is being torn down (final job).
    Stop { ctx: AppContext },
}

/// The latest device volume for one app session, with the context to deliver
/// it in. Volume is state, so only the newest value is kept: the hub replaces
/// it without waiting, and a busy app hears just the latest level when free.
type VolumeSlot = Option<(AppContext, VolumeState)>;

/// Drive one app session's callbacks off the hub mailbox: queued jobs in
/// order, and the latest volume whenever no job is waiting.
async fn run_app_session(
    app: Arc<dyn AppSession>,
    mut jobs: mpsc::Receiver<AppJob>,
    mut volume: watch::Receiver<VolumeSlot>,
) {
    loop {
        let job = tokio::select! {
            biased;
            job = jobs.recv() => job,
            Ok(()) = volume.changed() => {
                let latest = volume.borrow_and_update().clone();
                if let Some((ctx, volume)) = latest {
                    app.on_volume_update(&ctx, volume).await;
                }
                continue;
            }
        };
        let Some(job) = job else { break };
        match job {
            AppJob::SenderConnected { ctx, sender_id } => {
                app.on_sender_connected(&ctx, &sender_id).await;
            }
            AppJob::SenderDisconnected { ctx, sender_id } => {
                app.on_sender_disconnected(&ctx, &sender_id).await;
            }
            AppJob::PlaybackRateChanged {
                ctx,
                rate,
                rate_done,
            } => {
                app.on_playback_rate_changed(&ctx, rate).await;
                if let Some((seq, tx)) = rate_done {
                    tx.send_if_modified(|cur| {
                        if seq > *cur {
                            *cur = seq;
                            true
                        } else {
                            false
                        }
                    });
                }
            }
            AppJob::Message {
                ctx,
                namespace,
                data,
            } => {
                if app.on_message(&ctx, &namespace, &data).await == MessageDisposition::Unhandled {
                    tracing::debug!(namespace = %namespace, "app left message unhandled");
                }
            }
            AppJob::PlaybackUpdate { ctx, state } => app.on_playback_update(&ctx, state).await,
            AppJob::Stop { ctx } => {
                app.on_stop(&ctx).await;
                break;
            }
        }
    }
}

/// A running app session registered as a Cast transport (id == transport id).
struct Session {
    app_id: String,
    app_key: String,
    display_name: String,
    icon_url: Option<String>,
    status_text: String,
    namespaces: Vec<String>,
    app: Arc<dyn AppSession>,
    ctx: AppContext,
    coordinator: Coordinator,
    /// Monotonic generation to drop stale async `resolve`/`pipeline` completions.
    media_generation: u64,
    /// Serializes `MediaPipeline::run` and `MediaProcessor::on_session_stop` for this session.
    pipeline_lock: Arc<AsyncMutex<()>>,
    /// In-flight async resolve/pipeline task for this session.
    pipeline_task: Option<JoinHandle<()>>,
    /// Whether a sender-announced `LOAD` is currently resolving or running the pipeline.
    media_load_in_flight: bool,
    /// Rate requested via `SET_PLAYBACK_RATE` while a `LOAD` is resolving/running pipeline.
    pending_load_rate: Option<f64>,
    /// Active media content id interrupted by an in-flight replacement `LOAD`.
    interrupted_content_id: Option<String>,
    /// Whether `MediaPipeline::run` has been entered for the current playback lifecycle.
    pipeline_entered: Arc<AtomicBool>,
    /// Completion signal for the most recently queued async `on_session_stop` notification.
    last_pipeline_stop: Option<watch::Receiver<bool>>,
    /// Ordered mailbox for this session's app callbacks other than volume
    /// (run off the hub task).
    jobs: mpsc::Sender<AppJob>,
    /// Monotonic sequence number of the latest pre-`LOAD` `SET_PLAYBACK_RATE` job.
    rate_seq: u64,
    /// Updated by `run_app_session` after each pre-`LOAD` `on_playback_rate_changed`.
    rate_done_tx: Arc<watch::Sender<u64>>,
    /// Cloned into spawned `media_load` tasks so superseding `LOAD`s still wait.
    rate_done_rx: watch::Receiver<u64>,
    /// Latest device volume for the app; replaced without waiting.
    volume_slot: watch::Sender<VolumeSlot>,
    /// The player has sent at least one volume report for this session, so
    /// it reports its real level and receiver-level volume steps may be sent
    /// to it.
    volume_reported: bool,
}

/// Construction parameters for the hub.
pub struct HubConfig {
    /// Device identity.
    pub identity: DeviceIdentity,
    /// App registry.
    pub registry: AppRegistry,
    /// Player commands sink (the player bridge).
    pub player: Arc<dyn Player>,
    /// Session proxy registration (the player bridge).
    pub proxy: Arc<dyn ProxyRegistrar>,
    /// Shared HTTP client for apps and the license/manifest proxy.
    pub http: reqwest::Client,
    /// Base data directory.
    pub data_dir: PathBuf,
    /// Initial receiver volume.
    pub volume: Volume,
    /// User-Agent placed in each app session's `ReceiverContext`.
    pub user_agent: String,
    /// `CAST-DEVICE-CAPABILITIES` header value for app sessions.
    pub cast_device_capabilities: String,
    /// Capabilities of the player bound to this receiver.
    pub capabilities: PlayerCapabilities,
    /// Media processing / profile-negotiation pipeline run before playback.
    pub pipeline: MediaPipeline,
    /// Live settings scoped to the player bound to this receiver.
    pub player_settings: PlayerSettings,
}

/// The device hub actor.
pub struct DeviceHub {
    identity: DeviceIdentity,
    registry: AppRegistry,
    player: Arc<dyn Player>,
    proxy: Arc<dyn ProxyRegistrar>,
    http: reqwest::Client,
    http_timeout: std::time::Duration,
    proxy_http: Option<reqwest::Client>,
    pipeline_http: reqwest::Client,
    allow_loopback_proxy: bool,
    data_dir: PathBuf,
    volume: Volume,
    /// The level the output last reported or was sent, `None` until either
    /// happens. Apps hear only this: [`Self::volume`] can also hold the
    /// configured default or a sender level that never reached the output.
    output_volume: Option<(f64, bool)>,
    user_agent: String,
    cast_device_capabilities: String,
    capabilities: PlayerCapabilities,
    pipeline: MediaPipeline,
    pipeline_stops: JoinSet<()>,
    player_settings: PlayerSettings,
    connections: HashMap<u64, ConnectionHandle>,
    /// `(connection, sender, transport id)` for every virtual connection. A
    /// sender often uses one id for receiver-0 and an app transport at once.
    subscriptions: HashSet<(u64, String, String)>,
    /// session id (== transport id) -> session.
    sessions: HashMap<String, Session>,
    volume_settle: Option<VolumeSettle>,
    volume_generation: u64,
    self_tx: mpsc::Sender<HubEvent>,
    events: Option<mpsc::Receiver<HubEvent>>,
}

impl DeviceHub {
    /// Build a hub. Feed it with [`handle`](Self::handle) and drive it with
    /// [`run`](Self::run).
    #[must_use]
    pub fn new(config: HubConfig) -> Self {
        let (tx, rx) = mpsc::channel(128);
        let proxy_http = build_proxy_http_client(Some(&config.user_agent), false);
        let pipeline_http = build_pipeline_http_client(&config.user_agent, false, &config.http);
        Self {
            identity: config.identity,
            registry: config.registry,
            player: config.player,
            proxy: config.proxy,
            http: config.http,
            http_timeout: AppContext::DEFAULT_HTTP_TIMEOUT,
            proxy_http,
            pipeline_http,
            allow_loopback_proxy: false,
            data_dir: config.data_dir,
            volume: config.volume,
            output_volume: None,
            user_agent: config.user_agent,
            cast_device_capabilities: config.cast_device_capabilities,
            capabilities: config.capabilities,
            pipeline: config.pipeline,
            pipeline_stops: JoinSet::new(),
            player_settings: config.player_settings,
            connections: HashMap::new(),
            subscriptions: HashSet::new(),
            sessions: HashMap::new(),
            volume_settle: None,
            volume_generation: 0,
            self_tx: tx,
            events: Some(rx),
        }
    }

    /// Enable or disable loopback targets for proxy and media-pipeline HTTP clients.
    #[must_use]
    pub fn with_loopback_proxy(mut self, allow: bool) -> Self {
        self.allow_loopback_proxy = allow;
        self.proxy_http = build_proxy_http_client(Some(&self.user_agent), allow);
        self.pipeline_http = build_pipeline_http_client(&self.user_agent, allow, &self.http);
        self
    }

    /// Configure the outbound HTTP timeout propagated to app contexts.
    #[must_use]
    pub fn with_http_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// A handle for feeding the hub Cast transport events and player reports.
    #[must_use]
    pub fn handle(&self) -> DeviceHubHandle {
        DeviceHubHandle {
            tx: self.self_tx.clone(),
        }
    }

    /// Run the hub until it is shut down or the event channel closes.
    ///
    /// A [`DeviceHubHandle::shutdown`] tears down every session and then stops
    /// the loop, so the task completes and can be awaited during shutdown.
    pub async fn run(mut self) {
        let mut events = self.events.take().expect("run called once");
        while let Some(event) = events.recv().await {
            let stop = matches!(event, HubEvent::Shutdown(_));
            self.dispatch(event).await;
            if stop {
                break;
            }
        }
    }

    async fn dispatch(&mut self, event: HubEvent) {
        match event {
            HubEvent::Server(ServerEvent::Connected(handle)) => {
                self.connections.insert(handle.id(), handle);
            }
            HubEvent::Server(ServerEvent::Disconnected { id, .. }) => {
                self.connections.remove(&id);
                self.remove_connection_subscriptions(id).await;
            }
            HubEvent::Server(ServerEvent::Message { handle, message }) => {
                self.on_message(&handle, message).await;
            }
            HubEvent::Report(report) => self.on_report(report).await,
            HubEvent::MediaResolved(resolved) => self.on_media_resolved(resolved).await,
            HubEvent::AppPlayback(event) => self.on_app_playback(event).await,
            HubEvent::AppPlaybackProcessed {
                session_id,
                generation,
                result,
            } => {
                self.on_app_playback_processed(session_id, generation, result)
                    .await;
            }
            HubEvent::VolumeSettled(generation) => {
                if self
                    .volume_settle
                    .as_ref()
                    .is_some_and(|settle| settle.generation == generation)
                {
                    match self.volume_settle.take().and_then(|s| s.held) {
                        Some((level, muted)) => {
                            tracing::debug!(
                                generation,
                                level,
                                muted,
                                "volume settle ended unconfirmed; adopting the held player report"
                            );
                            self.adopt_reported_volume(level, muted).await;
                        }
                        None => {
                            tracing::debug!(generation, "volume settle ended with no player report")
                        }
                    }
                }
            }
            HubEvent::Shutdown(ack) => {
                for session_id in self.sessions.keys().cloned().collect::<Vec<_>>() {
                    self.stop_session(&session_id).await;
                }
                while self.pipeline_stops.join_next().await.is_some() {}
                let _ = ack.send(());
            }
        }
    }

    async fn on_message(&mut self, handle: &ConnectionHandle, message: CastMessage) {
        let destination = message.destination_id.clone();
        if destination == RECEIVER_0 {
            self.handle_platform(handle, message).await;
        } else if self.sessions.contains_key(&destination) {
            self.handle_session_message(handle, message).await;
        } else {
            let is_close = message.namespace == ns::CONNECTION
                && parse_payload(&message)
                    .and_then(|payload| serde_json::from_value::<ConnectionMessage>(payload).ok())
                    .is_some_and(|msg| matches!(msg, ConnectionMessage::Close(_)));
            if is_close {
                tracing::debug!(dest = %destination, "CLOSE for unknown transport");
                return;
            }
            tracing::debug!(dest = %destination, "message for unknown transport; sending CLOSE");
            let close = CloseMessage::new();
            self.send_to(
                handle.id(),
                &destination,
                &message.source_id,
                ns::CONNECTION,
                &close,
            )
            .await;
        }
    }

    // -- receiver-0 platform ------------------------------------------------

    async fn handle_platform(&mut self, handle: &ConnectionHandle, message: CastMessage) {
        let Some(payload) = parse_payload(&message) else {
            return;
        };
        let conn_id = handle.id();
        let source = message.source_id.clone();
        match message.namespace.as_str() {
            ns::CONNECTION => match serde_json::from_value::<ConnectionMessage>(payload) {
                Ok(ConnectionMessage::Connect(_)) => {
                    self.subscribe(conn_id, source, RECEIVER_0.to_string());
                }
                _ => {
                    self.subscriptions
                        .remove(&(conn_id, source, RECEIVER_0.to_string()));
                }
            },
            ns::RECEIVER => self.handle_receiver(conn_id, &source, payload).await,
            ns::DISCOVERY => {
                if let Ok(request) = serde_json::from_value::<GetDeviceInfoRequest>(payload) {
                    let response = DeviceInfoResponse::with_video_support(
                        request.request_id,
                        self.identity.device_id.clone(),
                        self.identity.device_model.clone(),
                        self.identity.friendly_name.clone(),
                        !self.capabilities.is_audio_only(),
                    );
                    self.send_to(conn_id, RECEIVER_0, &source, ns::DISCOVERY, &response)
                        .await;
                }
            }
            ns::MULTIZONE => {
                if let Ok(request) = serde_json::from_value::<MultizoneGetStatusRequest>(payload) {
                    let response = MultizoneStatusResponse::empty(request.request_id);
                    self.send_to(conn_id, RECEIVER_0, &source, ns::MULTIZONE, &response)
                        .await;
                }
            }
            ns::SETUP => {
                if let Ok(request) = serde_json::from_value::<SetupRequest>(payload) {
                    let response = SetupResponse::ok(
                        request.request_id,
                        self.identity.friendly_name.clone(),
                        self.identity.ssdp_udn.clone(),
                    );
                    self.send_to(conn_id, RECEIVER_0, &source, ns::SETUP, &response)
                        .await;
                }
            }
            other => tracing::warn!(namespace = %other, "unhandled platform namespace"),
        }
    }

    async fn handle_receiver(&mut self, conn_id: u64, source: &str, payload: serde_json::Value) {
        let request = match serde_json::from_value::<ReceiverRequest>(payload.clone()) {
            Ok(request) => request,
            Err(_) => {
                let response = InvalidRequestResponse::new(
                    extract_request_id(&payload),
                    "Invalid receiver request",
                );
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response)
                    .await;
                return;
            }
        };

        match request {
            ReceiverRequest::GetStatus(r) => {
                let response = self.receiver_status(r.request_id);
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response)
                    .await;
            }
            ReceiverRequest::GetAppAvailability(r) => {
                let registry = &self.registry;
                let response = vibecast_messages::AppAvailabilityResponse::new(
                    r.request_id,
                    &r.app_id,
                    |id| registry.get(id).is_some(),
                );
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response)
                    .await;
            }
            ReceiverRequest::Launch(r) => self.handle_launch(conn_id, source, r).await,
            ReceiverRequest::Stop(r) => {
                if let Some(id) = r.session_id.as_deref().filter(|s| !s.is_empty()) {
                    self.stop_session(id).await;
                } else {
                    for id in self.sessions.keys().cloned().collect::<Vec<_>>() {
                        self.stop_session(&id).await;
                    }
                }
                self.broadcast_with_request_id(
                    RECEIVER_0,
                    ns::RECEIVER,
                    Some((conn_id, source)),
                    r.request_id,
                    |hub, request_id| hub.receiver_status(request_id),
                )
                .await;
            }
            ReceiverRequest::SetVolume(r) => {
                tracing::debug!(
                    sender = %source,
                    request_id = r.request_id,
                    update = ?r.volume,
                    "receiver SET_VOLUME"
                );
                let mut volume = self.volume.clone();
                volume.apply_update(&r.volume);
                self.set_device_volume(volume, r.request_id, None, Some((conn_id, source)))
                    .await;
                let targets: Vec<String> = self
                    .sessions
                    .iter()
                    .filter(|(_, session)| {
                        session.volume_reported && session.coordinator.current_media.is_some()
                    })
                    .map(|(session_id, _)| session_id.clone())
                    .collect();
                if targets.is_empty() && !self.sessions.is_empty() {
                    tracing::debug!(
                        "volume not sent to the player: no session with media has reported its level yet"
                    );
                }
                self.command_player_volume(targets).await;
            }
        }
    }

    async fn handle_launch(&mut self, conn_id: u64, source: &str, request: LaunchRequest) {
        tracing::info!(
            app_id = %request.app_id,
            request_id = request.request_id,
            "LAUNCH request"
        );
        let Some(registered) = self.registry.get(&request.app_id) else {
            tracing::warn!(app_id = %request.app_id, "LAUNCH_ERROR: app not registered");
            let response =
                LaunchErrorResponse::new(request.request_id, "Application not available");
            self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response)
                .await;
            return;
        };
        let manifest = &registered.manifest;
        let settings = match self.player_settings.reader(manifest.app_key).await {
            Ok(settings) => settings,
            Err(error) => {
                tracing::warn!(
                    %error,
                    app_id = %request.app_id,
                    app_key = %manifest.app_key,
                    "LAUNCH_ERROR: app settings unavailable"
                );
                let response =
                    LaunchErrorResponse::new(request.request_id, "Application launch failed");
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response)
                    .await;
                return;
            }
        };

        // Like a Chromecast, re-launching the running app joins it instead of
        // restarting it, so a reconnecting sender resumes the same session.
        if self
            .sessions
            .values()
            .any(|session| session.app_id == request.app_id)
        {
            tracing::info!(app_id = %request.app_id, "app already running; joining session");
            self.broadcast_with_request_id(
                RECEIVER_0,
                ns::RECEIVER,
                Some((conn_id, source)),
                request.request_id,
                |hub, request_id| hub.receiver_status(request_id),
            )
            .await;
            return;
        }

        // LAUNCH replaces the current app: stop existing sessions first.
        for session_id in self.sessions.keys().cloned().collect::<Vec<_>>() {
            self.stop_session(&session_id).await;
        }

        let session_id = Uuid::new_v4().to_string();
        let (credentials, credentials_type) = request.resolved_credentials();
        let app_key = manifest.app_key;
        let data_dir = self.data_dir.join("apps").join(app_key);
        if let Err(error) = tokio::fs::create_dir_all(&data_dir).await {
            tracing::warn!(?data_dir, %error, "failed to create app data directory");
        }

        // The stored session context carries only data + a no-op sender; the
        // hub builds a fresh, sender-bound context per callback that can send.
        let ctx = AppContext::new(
            session_id.clone(),
            session_id.clone(),
            request.app_id.clone(),
            self.http.clone(),
            ReceiverContext {
                friendly_name: self.identity.friendly_name.clone(),
                device_model: self.identity.device_model.clone(),
                device_id: self.identity.device_id.clone(),
                data_dir,
                user_agent: self.user_agent.clone(),
                cast_device_capabilities: self.cast_device_capabilities.clone(),
                capabilities: self.capabilities.clone(),
            },
            Arc::new(NoopSenderChannel),
        )
        .with_settings(settings)
        .with_http_timeout(self.http_timeout)
        .with_playback_controller(Arc::new(HubPlaybackController {
            tx: self.self_tx.clone(),
            session_id: session_id.clone(),
            media_session_id: None,
        }));

        let app: Arc<dyn AppSession> = match registered
            .provider
            .launch(
                &ctx,
                LaunchCredentials {
                    credentials,
                    credentials_type,
                },
            )
            .await
        {
            Ok(session) => {
                tracing::info!(
                    app_id = %request.app_id,
                    app_key = %app_key,
                    session_id = %session_id,
                    "app launched"
                );
                session
            }
            Err(error) => {
                tracing::warn!(%error, app_id = %request.app_id, "app launch failed");
                let response =
                    LaunchErrorResponse::new(request.request_id, "Application launch failed");
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response)
                    .await;
                return;
            }
        };

        let mut namespaces: Vec<String> = manifest
            .namespaces
            .iter()
            .filter(|name| **name != ns::MEDIA)
            .map(|name| (*name).to_string())
            .collect();
        namespaces.sort();
        namespaces.push(ns::MEDIA.to_string());

        // Per-session callback task: app callbacks run here, off the hub
        // mailbox. Queued jobs block the hub only once 32 are waiting; volume
        // never blocks it (see `VolumeSlot`).
        let (jobs_tx, jobs_rx) = mpsc::channel(32);
        let (volume_slot, volume_rx) = watch::channel(None);
        let (rate_done_tx, rate_done_rx) = watch::channel(0u64);
        tokio::spawn(run_app_session(app.clone(), jobs_rx, volume_rx));

        let session = Session {
            app_id: request.app_id.clone(),
            app_key: app_key.to_string(),
            display_name: manifest.display_name.to_string(),
            icon_url: manifest.icon_url.map(str::to_string),
            status_text: manifest.display_name.to_string(),
            namespaces,
            app,
            ctx,
            coordinator: Coordinator::new(self.volume.clone(), self.capabilities.playback_rate),
            media_generation: 0,
            pipeline_lock: Arc::new(AsyncMutex::new(())),
            pipeline_task: None,
            media_load_in_flight: false,
            pending_load_rate: None,
            interrupted_content_id: None,
            pipeline_entered: Arc::new(AtomicBool::new(false)),
            last_pipeline_stop: None,
            jobs: jobs_tx,
            rate_seq: 0,
            rate_done_tx: Arc::new(rate_done_tx),
            rate_done_rx,
            volume_slot,
            volume_reported: false,
        };
        self.sessions.insert(session_id.clone(), session);
        self.notify_app_volume(&session_id);

        self.broadcast_with_request_id(
            RECEIVER_0,
            ns::RECEIVER,
            Some((conn_id, source)),
            request.request_id,
            |hub, request_id| hub.receiver_status(request_id),
        )
        .await;
    }

    async fn stop_session(&mut self, session_id: &str) {
        let Some(mut session) = self.sessions.remove(session_id) else {
            return;
        };
        tracing::info!(session_id = %session_id, app_key = %session.app_key, "stopping session");
        if session.coordinator.playback_media.is_some() {
            self.player
                .send(PlayerCommand::Stop {
                    session_id: session_id.to_string(),
                })
                .await;
        }
        self.unregister_proxies(session_id);
        // Build the teardown context while this session's subscribers are still
        // registered, so on_stop can broadcast a final message. Enqueue it as the
        // session's final job; dropping `session` then closes its task once the
        // job has drained.
        let ctx = self.callback_context(&session, None);
        let _ = session.jobs.send(AppJob::Stop { ctx }).await;
        schedule_pipeline_stop_parts(
            &self.pipeline,
            &mut self.pipeline_stops,
            session_id,
            session.pipeline_lock.clone(),
            &mut session.pipeline_task,
            &session.pipeline_entered,
            &mut session.last_pipeline_stop,
        );
        let mut subscribers: Vec<(u64, String)> = self
            .subscriptions
            .iter()
            .filter(|(_, _, transport)| transport == session_id)
            .map(|(conn_id, sender, _)| (*conn_id, sender.clone()))
            .collect();
        subscribers.sort();
        let close = CloseMessage::new();
        for (conn_id, sender) in subscribers {
            self.send_to(conn_id, session_id, &sender, ns::CONNECTION, &close)
                .await;
        }
        self.subscriptions
            .retain(|(_, _, transport)| transport != session_id);
    }

    fn schedule_pipeline_stop(&mut self, session_id: &str) {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        schedule_pipeline_stop_parts(
            &self.pipeline,
            &mut self.pipeline_stops,
            session_id,
            session.pipeline_lock.clone(),
            &mut session.pipeline_task,
            &session.pipeline_entered,
            &mut session.last_pipeline_stop,
        );
    }

    fn receiver_status(&self, request_id: i64) -> ReceiverStatusResponse {
        let applications: Vec<ApplicationStatus> = self
            .sessions
            .iter()
            .map(|(session_id, session)| {
                let sender_connected = self
                    .subscriptions
                    .iter()
                    .any(|(_, _, transport)| transport == session_id);
                ApplicationStatus {
                    app_id: session.app_id.clone(),
                    display_name: session.display_name.clone(),
                    session_id: session_id.clone(),
                    transport_id: session_id.clone(),
                    status_text: session.status_text.clone(),
                    namespaces: session
                        .namespaces
                        .iter()
                        .map(|name| CastNamespace { name: name.clone() })
                        .collect(),
                    is_idle_screen: false,
                    app_type: Some("WEB".to_string()),
                    icon_url: session.icon_url.clone(),
                    launched_from_cloud: Some(false),
                    sender_connected: Some(sender_connected),
                    universal_app_id: Some(session.app_id.clone()),
                }
            })
            .collect();
        ReceiverStatusResponse::new(
            request_id,
            ReceiverStatus {
                applications,
                volume: self.volume.clone(),
                is_active_input: Some(true),
                is_stand_by: Some(false),
            },
        )
    }

    // -- app session transports --------------------------------------------

    async fn handle_session_message(&mut self, handle: &ConnectionHandle, message: CastMessage) {
        let Some(payload) = parse_payload(&message) else {
            return;
        };
        let conn_id = handle.id();
        let transport = message.destination_id.clone();
        let source = message.source_id.clone();

        match message.namespace.as_str() {
            ns::CONNECTION => match serde_json::from_value::<ConnectionMessage>(payload) {
                Ok(ConnectionMessage::Connect(_)) => {
                    if !self.subscribe(conn_id, source.clone(), transport.clone()) {
                        return;
                    }
                    let (ctx, response, jobs) = match self.sessions.get(&transport) {
                        Some(session) => {
                            // Logs which sender drives each Cast app id; Android
                            // sender ids are `<package>-<n>`.
                            tracing::info!(
                                app_id = %session.app_id,
                                app_key = %session.app_key,
                                sender = %source,
                                "sender joined app session"
                            );
                            (
                                self.callback_context(session, Some((conn_id, source.clone()))),
                                session.coordinator.status_response(0),
                                session.jobs.clone(),
                            )
                        }
                        None => return,
                    };
                    self.send_to(conn_id, &transport, &source, ns::MEDIA, &response)
                        .await;
                    let _ = jobs
                        .send(AppJob::SenderConnected {
                            ctx,
                            sender_id: source,
                        })
                        .await;
                }
                Ok(ConnectionMessage::Close(_)) => {
                    if self
                        .subscriptions
                        .remove(&(conn_id, source.clone(), transport.clone()))
                    {
                        self.notify_departed_transports(vec![(source, transport)])
                            .await;
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        conn_id,
                        transport = %transport,
                        error = %err,
                        "ignoring malformed connection frame"
                    );
                }
            },
            ns::MEDIA => {
                self.handle_media(conn_id, &transport, &source, payload)
                    .await
            }
            other => {
                let (ctx, jobs) = match self.sessions.get(&transport) {
                    Some(session) => (
                        self.callback_context(session, Some((conn_id, source.clone()))),
                        session.jobs.clone(),
                    ),
                    None => return,
                };
                let _ = jobs
                    .send(AppJob::Message {
                        ctx,
                        namespace: other.to_string(),
                        data: payload,
                    })
                    .await;
            }
        }
    }

    async fn handle_media(
        &mut self,
        conn_id: u64,
        transport: &str,
        source: &str,
        payload: serde_json::Value,
    ) {
        let request = match serde_json::from_value::<MediaRequest>(payload.clone()) {
            Ok(request) => request,
            Err(_) => {
                let response = MediaInvalidRequestResponse::new(
                    extract_request_id(&payload),
                    "Invalid media request",
                );
                self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                    .await;
                return;
            }
        };

        match request {
            MediaRequest::Load(load) => self.media_load(conn_id, transport, source, load).await,
            MediaRequest::Play(r) => {
                if !self
                    .validate_media_session(
                        conn_id,
                        transport,
                        source,
                        r.request_id,
                        r.media_session_id,
                        false,
                    )
                    .await
                {
                    return;
                }
                tracing::debug!(session_id = %transport, request_id = r.request_id, "PLAY");
                self.play(transport, Some((conn_id, source)), r.request_id)
                    .await;
            }
            MediaRequest::Pause(r) => {
                if !self
                    .validate_media_session(
                        conn_id,
                        transport,
                        source,
                        r.request_id,
                        r.media_session_id,
                        false,
                    )
                    .await
                {
                    return;
                }
                tracing::debug!(session_id = %transport, request_id = r.request_id, "PAUSE");
                self.pause(transport, Some((conn_id, source)), r.request_id)
                    .await;
            }
            MediaRequest::Seek(r) => {
                if !self
                    .validate_media_session(
                        conn_id,
                        transport,
                        source,
                        r.request_id,
                        r.media_session_id,
                        false,
                    )
                    .await
                {
                    return;
                }
                let position = r.current_time;
                tracing::debug!(
                    session_id = %transport,
                    request_id = r.request_id,
                    position,
                    resume_state = ?r.resume_state,
                    "SEEK"
                );
                self.seek(
                    transport,
                    Some((conn_id, source)),
                    r.request_id,
                    position,
                    r.resume_state.as_deref(),
                )
                .await;
            }
            MediaRequest::Stop(r) => {
                if !self
                    .validate_media_session(
                        conn_id,
                        transport,
                        source,
                        r.request_id,
                        r.media_session_id,
                        true,
                    )
                    .await
                {
                    return;
                }
                tracing::debug!(session_id = %transport, request_id = r.request_id, "STOP");
                self.stop_playback(transport, Some((conn_id, source)), r.request_id)
                    .await;
            }
            MediaRequest::SetVolume(r) => {
                if !self
                    .validate_media_session(
                        conn_id,
                        transport,
                        source,
                        r.request_id,
                        r.media_session_id,
                        false,
                    )
                    .await
                {
                    return;
                }
                tracing::debug!(
                    session_id = %transport,
                    sender = %source,
                    request_id = r.request_id,
                    update = ?r.volume,
                    "media SET_VOLUME"
                );
                let mut volume = match self.sessions.get(transport) {
                    Some(session) => session.coordinator.volume.clone(),
                    None => return,
                };
                volume.apply_update(&r.volume);
                self.set_device_volume(
                    volume,
                    0,
                    Some((transport, r.request_id)),
                    Some((conn_id, source)),
                )
                .await;
                self.command_player_volume(vec![transport.to_string()])
                    .await;
                self.notify_app(transport).await;
            }
            MediaRequest::SetPlaybackRate(r) => {
                if !self.capabilities.playback_rate {
                    let response = MediaInvalidRequestResponse::new(r.request_id, "NOT_SUPPORTED");
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                        .await;
                    return;
                }
                if !is_valid_playback_rate(r.playback_rate) {
                    let response =
                        MediaInvalidRequestResponse::new(r.request_id, "Invalid playback rate");
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                        .await;
                    return;
                }
                tracing::debug!(
                    session_id = %transport,
                    request_id = r.request_id,
                    rate = r.playback_rate,
                    "SET_PLAYBACK_RATE"
                );
                let (is_active, is_loading) = match self.sessions.get(transport) {
                    Some(session) => {
                        let has_current = session.coordinator.current_media.is_some();
                        let active =
                            has_current && session.coordinator.player_state != PlayerState::Idle;
                        let loading = has_current && !active && session.media_load_in_flight;
                        (active, loading)
                    }
                    None => return,
                };
                if is_active {
                    let Some(media_session_id) = r.media_session_id else {
                        let response = MediaInvalidRequestResponse::new(
                            r.request_id,
                            "INVALID_MEDIA_SESSION_ID",
                        );
                        self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                            .await;
                        return;
                    };
                    if !self
                        .validate_media_session(
                            conn_id,
                            transport,
                            source,
                            r.request_id,
                            media_session_id,
                            false,
                        )
                        .await
                    {
                        return;
                    }
                    let response = match self.sessions.get_mut(transport) {
                        Some(session) => {
                            session.coordinator.playback_rate = r.playback_rate;
                            session.coordinator.status_response(0)
                        }
                        None => return,
                    };
                    self.send_playback_rate_job(
                        transport,
                        Some((conn_id, source.to_string())),
                        r.playback_rate,
                        None,
                    )
                    .await;
                    self.player
                        .send(PlayerCommand::PlaybackRate {
                            session_id: transport.to_string(),
                            rate: r.playback_rate,
                        })
                        .await;
                    self.broadcast_with_request_id(
                        transport,
                        ns::MEDIA,
                        Some((conn_id, source)),
                        r.request_id,
                        |_, id| {
                            let mut msg = response.clone();
                            msg.request_id = id;
                            msg
                        },
                    )
                    .await;
                    self.notify_app(transport).await;
                } else if is_loading {
                    if let Some(media_session_id) = r.media_session_id {
                        if !self
                            .validate_media_session(
                                conn_id,
                                transport,
                                source,
                                r.request_id,
                                media_session_id,
                                true,
                            )
                            .await
                        {
                            return;
                        }
                    }
                    let response = match self.sessions.get_mut(transport) {
                        Some(session) => {
                            session.pending_load_rate = Some(r.playback_rate);
                            session.coordinator.status_response(r.request_id)
                        }
                        None => return,
                    };
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                        .await;
                } else {
                    let response = match self.sessions.get(transport) {
                        Some(session) => session.coordinator.status_response(r.request_id),
                        None => return,
                    };
                    self.dispatch_preload_playback_rate(
                        transport,
                        Some((conn_id, source.to_string())),
                        r.playback_rate,
                    )
                    .await;
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                        .await;
                }
            }
            MediaRequest::GetStatus(r) => {
                if let Some(session) = self.sessions.get(transport) {
                    let response = session.coordinator.status_response(r.request_id);
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                        .await;
                }
            }
            MediaRequest::QueueGetItemIds(r) => {
                let item_ids = self
                    .sessions
                    .get(transport)
                    .map(|session| {
                        session
                            .coordinator
                            .queue_item_ids(r.media_session_id, session.media_load_in_flight)
                    })
                    .unwrap_or_default();
                let response = QueueItemIdsResponse::new(r.request_id, item_ids);
                self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                    .await;
            }
            MediaRequest::QueueGetItems(r) => {
                let items = self
                    .sessions
                    .get(transport)
                    .map(|session| {
                        session.coordinator.queue_items(
                            r.media_session_id,
                            &r.item_ids,
                            session.media_load_in_flight,
                        )
                    })
                    .unwrap_or_default();
                let response = QueueItemsResponse::new(r.request_id, items);
                self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                    .await;
            }
            MediaRequest::QueueLoad(r) => {
                let response =
                    vibecast_messages::MediaStatusResponse::new(r.request_id, Vec::new());
                self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                    .await;
            }
            MediaRequest::QueueUpdate(r) => {
                let Some(session) = self.sessions.get(transport) else {
                    return;
                };
                let has_media = session.coordinator.current_media.is_some()
                    && session.coordinator.player_state != PlayerState::Idle;
                let jump = r.jump.unwrap_or(0);
                tracing::debug!(
                    session_id = %transport,
                    request_id = r.request_id,
                    jump,
                    has_media,
                    has_current_time = r.current_time.is_some(),
                    "QUEUE_UPDATE"
                );
                if let Some(pos) = r
                    .current_time
                    .filter(|pos| pos.is_finite() && jump == 0 && has_media)
                {
                    self.seek(
                        transport,
                        Some((conn_id, source)),
                        r.request_id,
                        pos.max(0.0),
                        None,
                    )
                    .await;
                } else {
                    let response = session.coordinator.status_response(r.request_id);
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                        .await;
                }
            }
        }
    }

    async fn validate_media_session(
        &mut self,
        conn_id: u64,
        transport: &str,
        source: &str,
        request_id: i64,
        media_session_id: i64,
        allow_loading: bool,
    ) -> bool {
        let Some(session) = self.sessions.get(transport) else {
            return false;
        };
        let has_active_media = session.coordinator.current_media.is_some()
            && (session.coordinator.player_state != PlayerState::Idle
                || (allow_loading && session.media_load_in_flight));
        if !has_active_media {
            let response = MediaInvalidPlayerStateResponse::new(request_id, "No media loaded");
            self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                .await;
            return false;
        }
        if media_session_id != session.coordinator.media_session_id {
            let response = MediaInvalidRequestResponse::new(request_id, "INVALID_MEDIA_SESSION_ID");
            self.send_to(conn_id, transport, source, ns::MEDIA, &response)
                .await;
            return false;
        }
        true
    }

    /// Apply a coordinator mutation and broadcast the resulting status. The
    /// caller then drives the player and notifies the app.
    async fn transition(
        &mut self,
        transport: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
        mutate: impl FnOnce(&mut Coordinator),
    ) {
        let response = match self.sessions.get_mut(transport) {
            Some(session) => {
                mutate(&mut session.coordinator);
                session.coordinator.status_response(0)
            }
            None => return,
        };
        self.broadcast_with_request_id(transport, ns::MEDIA, requester, request_id, |_, id| {
            let mut response = response.clone();
            response.request_id = id;
            response
        })
        .await;
    }

    async fn play(&mut self, session_id: &str, requester: Option<(u64, &str)>, request_id: i64) {
        self.transition(session_id, requester, request_id, |coordinator| {
            coordinator.player_state = PlayerState::Playing;
            coordinator.idle_reason = None;
        })
        .await;
        self.player
            .send(PlayerCommand::Play {
                session_id: session_id.to_string(),
            })
            .await;
        self.notify_app(session_id).await;
    }

    async fn pause(&mut self, session_id: &str, requester: Option<(u64, &str)>, request_id: i64) {
        self.transition(session_id, requester, request_id, |coordinator| {
            coordinator.player_state = PlayerState::Paused;
            coordinator.idle_reason = None;
        })
        .await;
        self.player
            .send(PlayerCommand::Pause {
                session_id: session_id.to_string(),
            })
            .await;
        self.notify_app(session_id).await;
    }

    async fn seek(
        &mut self,
        session_id: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
        position: f64,
        resume_state: Option<&str>,
    ) {
        let target_state = match resume_state {
            Some("PLAYBACK_START") => Some(PlayerState::Playing),
            Some("PLAYBACK_PAUSE") => Some(PlayerState::Paused),
            // PLAYBACK_UNCHANGED, omitted, and unknown values are seek-only.
            _ => None,
        };
        self.transition(session_id, requester, request_id, |coordinator| {
            coordinator.current_time = position;
            coordinator.idle_reason = None;
            if let Some(state) = target_state {
                coordinator.player_state = state;
            }
        })
        .await;
        self.player
            .send(PlayerCommand::Seek {
                session_id: session_id.to_string(),
                position,
            })
            .await;
        match target_state {
            Some(PlayerState::Playing) => {
                self.player
                    .send(PlayerCommand::Play {
                        session_id: session_id.to_string(),
                    })
                    .await;
            }
            Some(PlayerState::Paused) => {
                self.player
                    .send(PlayerCommand::Pause {
                        session_id: session_id.to_string(),
                    })
                    .await;
            }
            _ => {}
        }
        self.notify_app(session_id).await;
    }

    async fn stop_playback(
        &mut self,
        session_id: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
    ) {
        let (interrupted, current) = match self.sessions.get_mut(session_id) {
            Some(session) => {
                session.media_generation = session.media_generation.wrapping_add(1);
                if let Some(handle) = session.pipeline_task.take() {
                    handle.abort();
                }
                session.media_load_in_flight = false;
                session.pending_load_rate = None;
                let current = current_content_id(&session.coordinator);
                (session.interrupted_content_id.take(), current)
            }
            None => (None, None),
        };
        self.transition(session_id, requester, request_id, |coordinator| {
            coordinator.set_idle(Some(IdleReason::Cancelled));
        })
        .await;
        self.player
            .send(PlayerCommand::Stop {
                session_id: session_id.to_string(),
            })
            .await;
        // Notify the app while `current_media.content_id` is still populated so
        // listeners can ignore a queued `Idle(Cancelled)` after a newer `LOAD`.
        self.notify_app(session_id).await;
        self.notify_interrupted_media(session_id, interrupted, current)
            .await;
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.coordinator.clear_media();
        }
        self.unregister_proxies(session_id);
        self.schedule_pipeline_stop(session_id);
    }

    fn is_current_generation(&self, session_id: &str, generation: u64) -> bool {
        self.sessions
            .get(session_id)
            .is_some_and(|session| session.media_generation == generation)
    }

    #[allow(clippy::type_complexity)]
    fn prepare_pipeline_context(
        &mut self,
        session_id: &str,
    ) -> Option<(
        ProcessingContext,
        u64,
        Arc<AsyncMutex<()>>,
        Arc<AtomicBool>,
        Option<watch::Receiver<bool>>,
    )> {
        let capabilities = self.capabilities.clone();
        let http = self.pipeline_http.clone();
        let session = self.sessions.get_mut(session_id)?;
        session.media_generation = session.media_generation.wrapping_add(1);
        if let Some(prev_task) = session.pipeline_task.take() {
            prev_task.abort();
        }
        let proc_ctx = ProcessingContext {
            session_id: session_id.to_string(),
            app_id: session.app_id.clone(),
            capabilities,
            http,
        };
        Some((
            proc_ctx,
            session.media_generation,
            session.pipeline_lock.clone(),
            session.pipeline_entered.clone(),
            session.last_pipeline_stop.clone(),
        ))
    }

    async fn media_load(
        &mut self,
        conn_id: u64,
        transport: &str,
        source: &str,
        mut load: Box<LoadRequest>,
    ) {
        tracing::info!(
            session_id = %transport,
            request_id = load.request_id,
            content_id = %load.media.content_id,
            stream_type = ?load.media.stream_type,
            "LOAD"
        );
        // Phase 1: broadcast IDLE + LOADING with the request's media info.
        if !self.capabilities.playback_rate {
            load.playback_rate = None;
        }
        let load_playback_rate = load.playback_rate.filter(|r| is_valid_playback_rate(*r));
        let loading = loading_media_info(&load, self.capabilities.is_audio_only());
        let response = match self.sessions.get_mut(transport) {
            Some(session) => {
                let coordinator = &mut session.coordinator;
                if !session.media_load_in_flight {
                    session.interrupted_content_id = (coordinator.player_state
                        != PlayerState::Idle)
                        .then(|| current_content_id(coordinator))
                        .flatten();
                }
                coordinator.media_session_id += 1;
                coordinator.current_media = Some(loading.clone());
                coordinator.player_state = PlayerState::Idle;
                coordinator.idle_reason = None;
                coordinator.current_time = 0.0;
                coordinator.playback_rate = load_playback_rate.unwrap_or(1.0);
                session.media_load_in_flight = true;
                session.pending_load_rate = None;
                coordinator.loading_response(0, &loading)
            }
            None => return,
        };
        self.broadcast_with_request_id(
            transport,
            ns::MEDIA,
            Some((conn_id, source)),
            load.request_id,
            |_, id| {
                let mut response = response.clone();
                response.request_id = id;
                response
            },
        )
        .await;

        // Phase 2: resolve media and run `MediaPipeline` off the hub mailbox.
        let (app, ctx, target_rate_seq, mut rate_done_rx) = match self.sessions.get(transport) {
            Some(session) => (
                session.app.clone(),
                self.callback_context(session, None),
                session.rate_seq,
                session.rate_done_rx.clone(),
            ),
            None => return,
        };
        let Some((proc_ctx, generation, pipeline_lock, pipeline_entered, wait_prev_stop)) =
            self.prepare_pipeline_context(transport)
        else {
            return;
        };
        let pipeline = self.pipeline.clone();
        let self_tx = self.self_tx.clone();
        let session_id = transport.to_string();
        let sender_id = source.to_string();
        let request_id = load.request_id;
        let handle = tokio::spawn(async move {
            if target_rate_seq > *rate_done_rx.borrow() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    rate_done_rx.wait_for(|cur| *cur >= target_rate_seq),
                )
                .await;
            }
            let result = match app.resolve_media(&ctx, &load).await {
                Ok(media) if media.streams.is_empty() => {
                    Err(MediaResolveError::internal("INVALID_APP_MEDIA"))
                }
                Ok(media) => {
                    run_pipeline_stage(
                        &pipeline,
                        &proc_ctx,
                        &pipeline_lock,
                        &pipeline_entered,
                        wait_prev_stop,
                        media,
                    )
                    .await
                }
                Err(err) => Err(err),
            };
            let _ = self_tx
                .send(HubEvent::MediaResolved(MediaResolved {
                    session_id,
                    generation,
                    request_id,
                    connection_id: conn_id,
                    sender_id,
                    load_playback_rate,
                    result,
                }))
                .await;
        });
        if let Some(session) = self.sessions.get_mut(transport) {
            session.pipeline_task = Some(handle);
            session.media_load_in_flight = true;
        } else {
            handle.abort();
        }
    }

    async fn on_media_resolved(&mut self, resolved: MediaResolved) {
        let MediaResolved {
            session_id,
            generation,
            request_id,
            connection_id,
            sender_id,
            load_playback_rate,
            result,
        } = resolved;
        if !self.is_current_generation(&session_id, generation) {
            tracing::debug!(session_id = %session_id, "media resolved for stopped/superseded session; dropping");
            return;
        }
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.pipeline_task = None;
            session.media_load_in_flight = false;
        }

        let media = match result {
            Ok(media) => media,
            Err(failure) => {
                self.fail_load(&session_id, connection_id, &sender_id, request_id, &failure)
                    .await;
                return;
            }
        };

        self.start_resolved_media(
            &session_id,
            Some((connection_id, &sender_id)),
            request_id,
            load_playback_rate,
            media,
        )
        .await;
    }

    async fn on_app_playback(&mut self, event: AppPlaybackEvent) {
        let AppPlaybackEvent {
            session_id,
            command,
        } = event;
        if !self.sessions.contains_key(&session_id) {
            tracing::debug!(%session_id, "app playback command for stopped session; dropping");
            return;
        }

        match command {
            AppPlaybackCommand::Load(media) if media.streams.is_empty() => {
                tracing::warn!(%session_id, "app tried to load media without streams");
            }
            AppPlaybackCommand::Load(media) => {
                let Some((proc_ctx, generation, pipeline_lock, pipeline_entered, wait_prev_stop)) =
                    self.prepare_pipeline_context(&session_id)
                else {
                    return;
                };
                let pipeline = self.pipeline.clone();
                let self_tx = self.self_tx.clone();
                let task_session_id = session_id.clone();
                let handle = tokio::spawn(async move {
                    let result = run_pipeline_stage(
                        &pipeline,
                        &proc_ctx,
                        &pipeline_lock,
                        &pipeline_entered,
                        wait_prev_stop,
                        *media,
                    )
                    .await;
                    let _ = self_tx
                        .send(HubEvent::AppPlaybackProcessed {
                            session_id: task_session_id,
                            generation,
                            result,
                        })
                        .await;
                });
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.pipeline_task = Some(handle);
                    session.media_load_in_flight = false;
                    session.pending_load_rate = None;
                } else {
                    handle.abort();
                }
            }
            AppPlaybackCommand::Play => self.play(&session_id, None, 0).await,
            AppPlaybackCommand::Pause => self.pause(&session_id, None, 0).await,
            AppPlaybackCommand::Seek(position) => {
                self.seek(&session_id, None, 0, position, None).await
            }
            AppPlaybackCommand::Stop => {
                tracing::debug!(session_id = %session_id, "app requested STOP");
                self.stop_playback(&session_id, None, 0).await;
            }
            AppPlaybackCommand::SetVolume { level, muted } => {
                if !level.is_finite() {
                    return;
                }
                let clamped = level.clamp(0.0, 1.0);
                let mut volume = self.volume.clone();
                volume.level = if clamped == 0.0 { 0.0 } else { clamped };
                volume.muted = muted;
                self.set_device_volume(volume, 0, None, None).await;
                if self
                    .sessions
                    .get(&session_id)
                    .is_some_and(|session| session.coordinator.playback_media.is_some())
                {
                    self.command_player_volume(vec![session_id]).await;
                }
            }
            AppPlaybackCommand::UpdateTitle {
                title,
                expected_media_session_id,
            } => {
                let response = match self.sessions.get_mut(&session_id) {
                    Some(session) => {
                        if expected_media_session_id
                            .is_some_and(|id| id != session.coordinator.media_session_id)
                        {
                            return;
                        }
                        if session.coordinator.update_title(title.clone()) {
                            session.coordinator.status_response(0)
                        } else {
                            return;
                        }
                    }
                    None => return,
                };
                self.player
                    .send(PlayerCommand::UpdateTitle {
                        session_id: session_id.clone(),
                        title,
                    })
                    .await;
                self.broadcast(&session_id, ns::MEDIA, &response).await;
            }
        }
    }

    async fn on_app_playback_processed(
        &mut self,
        session_id: String,
        generation: u64,
        result: Result<PlaybackMedia, MediaResolveError>,
    ) {
        if !self.is_current_generation(&session_id, generation) {
            tracing::debug!(%session_id, "app playback processed for stopped/superseded load; dropping");
            return;
        }
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.pipeline_task = None;
            session.media_load_in_flight = false;
        }
        match result {
            Ok(media) => {
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.coordinator.media_session_id += 1;
                }
                self.start_resolved_media(&session_id, None, 0, None, media)
                    .await;
            }
            Err(error) => {
                tracing::warn!(%session_id, reason = %error.reason(), "app playback rejected by pipeline");
                self.fail_to_idle(&session_id, None, 0).await;
            }
        }
    }

    async fn start_resolved_media(
        &mut self,
        session_id: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
        load_playback_rate: Option<f64>,
        mut media: PlaybackMedia,
    ) {
        media.session_id = session_id.to_string();
        let media_session_id = self
            .sessions
            .get(session_id)
            .map(|session| session.coordinator.media_session_id)
            .unwrap_or(0);
        let byte_sourced = media
            .streams
            .first()
            .is_some_and(|stream| matches!(stream.source, StreamSource::ByteSource(_)));
        let mut media = self.attach_proxies(session_id, media_session_id, media);
        let audio_sink = self.capabilities.is_audio_only();

        tracing::info!(
            session_id = %session_id,
            request_id,
            streams = media.streams.len(),
            stream_type = ?media.stream_type,
            "media resolved"
        );

        let pending_load_rate = self
            .sessions
            .get_mut(session_id)
            .and_then(|session| session.pending_load_rate.take());
        let effective_rate = if self.capabilities.playback_rate {
            pending_load_rate
                .filter(|r| is_valid_playback_rate(*r))
                .or_else(|| media.playback_rate.filter(|r| is_valid_playback_rate(*r)))
                .or(load_playback_rate)
                .unwrap_or(1.0)
        } else {
            1.0
        };
        media.playback_rate = Some(effective_rate);

        // Phase 3 + 4: broadcast resolved LOADING, then BUFFERING, then load.
        let (loading, buffering) = match self.sessions.get_mut(session_id) {
            Some(session) => {
                session.interrupted_content_id = None;
                let coordinator = &mut session.coordinator;
                let mut info = media_info(&media, audio_sink);
                if byte_sourced {
                    // The proxy URL is the only credential for the raw bytes;
                    // status goes to every sender, so keep it player-only.
                    info.content_url = None;
                    info.content_id = media.content_id.clone().unwrap_or_default();
                }
                coordinator.playback_media = Some(media.clone());
                coordinator.current_media = Some(info.clone());
                coordinator.current_time = media.start_time;
                coordinator.playback_rate = effective_rate;
                let loading = coordinator.loading_response(0, &info);
                coordinator.player_state = PlayerState::Buffering;
                coordinator.idle_reason = None;
                let buffering = coordinator.status_response(0);
                (loading, buffering)
            }
            None => return,
        };
        self.broadcast_with_request_id(session_id, ns::MEDIA, requester, request_id, |_, id| {
            let mut response = loading.clone();
            response.request_id = id;
            response
        })
        .await;
        self.broadcast_with_request_id(session_id, ns::MEDIA, requester, request_id, |_, id| {
            let mut response = buffering.clone();
            response.request_id = id;
            response
        })
        .await;

        self.player
            .send(PlayerCommand::Load {
                session_id: session_id.to_string(),
                media: to_payload(&media),
            })
            .await;
        if let Some(rate) = pending_load_rate {
            self.send_playback_rate_job(
                session_id,
                requester.map(|(c, s)| (c, s.to_string())),
                rate,
                None,
            )
            .await;
        }
        self.notify_app(session_id).await;
    }

    fn attach_proxies(
        &self,
        session_id: &str,
        media_session_id: i64,
        mut media: PlaybackMedia,
    ) -> PlaybackMedia {
        // Clear any proxy handlers from a superseded load before attaching the new set.
        self.unregister_proxies(session_id);
        let (manifest_routes, license_routes, media_routes) = collect_routes(&media);
        let has_manifest = !manifest_routes.is_empty();
        let has_license = !license_routes.is_empty();
        let has_media = !media_routes.is_empty();
        if !has_manifest && !has_license && !has_media {
            return media;
        }
        let Some(session) = self.sessions.get(session_id) else {
            return media;
        };
        let proxy = Arc::new(SessionProxy::with_client(
            session.app.clone(),
            self.callback_context(session, None),
            self.proxy_http.clone(),
            self.allow_loopback_proxy,
            manifest_routes,
            license_routes,
            media_routes,
        ));
        let manifest_base =
            has_manifest.then(|| self.proxy.register_manifest(session_id, proxy.clone()));
        let license_base =
            has_license.then(|| self.proxy.register_license(session_id, proxy.clone()));
        let media_base = has_media.then(|| self.proxy.register_media(session_id, proxy.clone()));
        rewrite_streams(
            &mut media,
            manifest_base.as_deref(),
            license_base.as_deref(),
            media_base.as_deref(),
            media_session_id,
        );
        media
    }

    async fn fail_to_idle(
        &mut self,
        session_id: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
    ) {
        let Some((status, pending_load_rate, interrupted, current)) =
            self.sessions.get_mut(session_id).map(|session| {
                session.media_load_in_flight = false;
                let pending_load_rate = session.pending_load_rate.take();
                let interrupted = session.interrupted_content_id.take();
                let current = current_content_id(&session.coordinator);
                let coordinator = &mut session.coordinator;
                coordinator.set_idle(Some(IdleReason::Error));
                (
                    coordinator.status_response(0),
                    pending_load_rate,
                    interrupted,
                    current,
                )
            })
        else {
            return;
        };
        // Notify the app while `current_media.content_id` is still populated so
        // listeners can clear any state committed for the failed `LOAD`.
        self.notify_app(session_id).await;
        self.notify_interrupted_media(session_id, interrupted, current)
            .await;
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.coordinator.clear_media();
        }
        self.unregister_proxies(session_id);
        self.schedule_pipeline_stop(session_id);
        self.broadcast_with_request_id(session_id, ns::MEDIA, requester, request_id, |_, id| {
            let mut response = status.clone();
            response.request_id = id;
            response
        })
        .await;
        if let Some(rate) = pending_load_rate {
            self.dispatch_preload_playback_rate(
                session_id,
                requester.map(|(c, s)| (c, s.to_string())),
                rate,
            )
            .await;
        }
    }

    async fn fail_load(
        &mut self,
        session_id: &str,
        conn_id: u64,
        sender_id: &str,
        request_id: i64,
        failure: &MediaResolveError,
    ) {
        tracing::warn!(
            session = %session_id,
            reason = %failure.reason(),
            detail = ?failure.detail_code,
            retryable = failure.retryable,
            "load failed"
        );
        let failed = LoadFailedResponse::new(request_id, failure.reason())
            .with_detailed_error_code(Some(detailed_error_code(failure.code)));
        self.send_to(conn_id, session_id, sender_id, ns::MEDIA, &failed)
            .await;
        self.fail_to_idle(session_id, Some((conn_id, sender_id)), request_id)
            .await;
    }

    // -- player reports ---------------------------------------------------

    async fn on_report(&mut self, report: PlayerReport) {
        match report {
            PlayerReport::State {
                session_id,
                player_state,
                current_time,
                duration,
                idle_reason,
            } => {
                if !self.sessions.contains_key(&session_id) {
                    return;
                }
                tracing::debug!(
                    session_id = %session_id,
                    state = ?player_state,
                    current_time,
                    ?duration,
                    ?idle_reason,
                    "player report"
                );
                self.apply_state(
                    &session_id,
                    player_state,
                    current_time,
                    duration,
                    idle_reason,
                )
                .await;
            }
            PlayerReport::Volume {
                session_id,
                level,
                muted,
            } => {
                if let Some(ref sid) = session_id {
                    if !self.sessions.contains_key(sid) {
                        return;
                    }
                }
                if !level.is_finite() {
                    return;
                }
                let level = level.clamp(0.0, 1.0);
                if let Some(ref sid) = session_id {
                    if let Some(session) = self.sessions.get_mut(sid) {
                        session.volume_reported = true;
                    }
                }
                if self.volume_settle.is_some() {
                    if self.volume_matches(level, muted) {
                        // The player confirmed the command.
                        tracing::debug!(
                            ?session_id,
                            level,
                            muted,
                            "player confirmed volume command"
                        );
                        self.volume_settle = None;
                        self.set_output_volume();
                    } else if let Some(settle) = self.volume_settle.as_mut() {
                        tracing::debug!(
                            ?session_id,
                            level,
                            muted,
                            commanded_level = self.volume.level,
                            commanded_muted = self.volume.muted,
                            "player volume report disagrees with the pending command; holding it"
                        );
                        settle.held = Some((level, muted));
                    }
                    return;
                }
                tracing::debug!(?session_id, level, muted, "player volume report");
                self.adopt_reported_volume(level, muted).await;
            }
            PlayerReport::Error {
                session_id,
                code,
                message,
            } => {
                let (current_time, duration) = match self.sessions.get(&session_id) {
                    Some(session) => (
                        session.coordinator.current_time,
                        session
                            .coordinator
                            .current_media
                            .as_ref()
                            .and_then(|m| m.duration),
                    ),
                    None => return,
                };
                tracing::warn!(session = %session_id, %code, %message, "player error");
                self.apply_state(
                    &session_id,
                    PlayerState::Idle,
                    current_time,
                    duration,
                    Some(IdleReason::Error),
                )
                .await;
            }
        }
    }

    /// Adopt `volume` as the device volume and tell every sender. Apps hear
    /// it only once it reaches the output (see [`Self::set_output_volume`]).
    ///
    /// Volume model: a per-player receiver drives exactly one output, so there
    /// is a single device volume. Receiver-level and media-level SET_VOLUME
    /// both set it, and player volume reports overwrite it with the output's
    /// real level. While a volume command's settle window is open, the hub
    /// holds reports (see [`VOLUME_SETTLE`]). Every session's media volume
    /// mirrors it, so RECEIVER_STATUS and MEDIA_STATUS never disagree.
    ///
    /// Broadcasts RECEIVER_STATUS with `receiver_request_id` (only to
    /// `requester`, `0` to other senders), then MEDIA_STATUS for every session
    /// with media plus the `media_request` session: that session carries its
    /// request id for `requester` (`0` for other senders), and other sessions
    /// carry `0`.
    async fn set_device_volume(
        &mut self,
        mut volume: Volume,
        receiver_request_id: i64,
        media_request: Option<(&str, i64)>,
        requester: Option<(u64, &str)>,
    ) {
        volume.level = if volume.level.is_finite() {
            volume.level.clamp(0.0, 1.0)
        } else {
            self.volume.level
        };
        let changed = !self.volume_matches(volume.level, volume.muted);
        tracing::debug!(
            from_level = self.volume.level,
            from_muted = self.volume.muted,
            level = volume.level,
            muted = volume.muted,
            changed,
            "device volume set"
        );
        self.volume = volume;
        for session in self.sessions.values_mut() {
            session.coordinator.volume = self.volume.clone();
        }

        tracing::debug!(
            level = self.volume.level,
            muted = self.volume.muted,
            request_id = receiver_request_id,
            connections = self.subscriber_handles(RECEIVER_0).len(),
            "broadcasting receiver volume"
        );
        self.broadcast_with_request_id(
            RECEIVER_0,
            ns::RECEIVER,
            requester,
            receiver_request_id,
            |hub, request_id| hub.receiver_status(request_id),
        )
        .await;

        let media_statuses: Vec<_> = self
            .sessions
            .iter()
            .filter_map(|(session_id, session)| {
                let (req, request_id) = match media_request {
                    Some((transport, request_id)) if transport == session_id => {
                        (requester, request_id)
                    }
                    _ if session.coordinator.current_media.is_none() => return None,
                    _ => (None, 0),
                };
                Some((
                    session_id.clone(),
                    req,
                    request_id,
                    session.coordinator.status_response(0),
                ))
            })
            .collect();
        for (session_id, req, request_id, response) in media_statuses {
            self.broadcast_with_request_id(&session_id, ns::MEDIA, req, request_id, |_, id| {
                let mut response = response.clone();
                response.request_id = id;
                response
            })
            .await;
        }
    }

    fn volume_matches(&self, level: f64, muted: bool) -> bool {
        (level - self.volume.level).abs() < VOLUME_EPSILON && muted == self.volume.muted
    }

    /// Adopt a level the player reported, unless it only echoes the current one.
    async fn adopt_reported_volume(&mut self, level: f64, muted: bool) {
        if !self.volume_matches(level, muted) {
            let mut volume = self.volume.clone();
            volume.level = level;
            volume.muted = muted;
            self.set_device_volume(volume, 0, None, None).await;
        }
        self.set_output_volume();
    }

    /// Push the device volume to the player for `targets` (each per-player
    /// receiver has one player; commands are session-scoped), then, if any
    /// player was commanded, hold back disagreeing reports for
    /// [`VOLUME_SETTLE`].
    ///
    /// Callers pick `targets`: a receiver SET_VOLUME (phone volume keys or the
    /// device volume slider) passes sessions with media whose player has
    /// reported its volume (until a report the hub's level may be the
    /// configured default, and key steps computed from it would jump the
    /// output, e.g. 30% to 95%; slider moves share the same receiver message,
    /// so they are held too); a media SET_VOLUME passes its own session; an app
    /// `set_volume` passes its own session once `PlayerCommand::Load` has
    /// started (`playback_media.is_some()`).
    async fn command_player_volume(&mut self, targets: Vec<String>) {
        let (level, muted) = (self.volume.level, self.volume.muted);
        if targets.is_empty() {
            return;
        }
        for session_id in targets {
            tracing::debug!(session_id = %session_id, level, muted, "volume command to player");
            self.player
                .send(PlayerCommand::Volume {
                    session_id,
                    level,
                    muted,
                })
                .await;
        }
        self.volume_generation += 1;
        let generation = self.volume_generation;
        self.volume_settle = Some(VolumeSettle {
            generation,
            held: None,
        });
        // The output was sent this level, so count it as the output's level
        // even for outputs that never read their volume back (e.g. AirPlay);
        // a later report overwrites it. A sink may still drop the command
        // (fixed volume, or before its LOAD read the output level).
        self.set_output_volume();
        let tx = self.self_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(VOLUME_SETTLE).await;
            let _ = tx.send(HubEvent::VolumeSettled(generation)).await;
        });
    }

    async fn apply_state(
        &mut self,
        session_id: &str,
        player_state: PlayerState,
        current_time: f64,
        duration: Option<f64>,
        idle_reason: Option<IdleReason>,
    ) {
        let (response, should_stop_pipeline) = match self.sessions.get_mut(session_id) {
            Some(session) => {
                // Ignore stale player reports from a previous stream while a
                // sender-initiated replacement LOAD is in flight so we neither
                // abort the replacement task nor stamp the replacement media's
                // content_id onto the old stream's position/state.
                if session.media_load_in_flight {
                    tracing::debug!(
                        session_id = %session_id,
                        state = ?player_state,
                        ?idle_reason,
                        current_time,
                        "ignoring player state report while replacement load is in flight"
                    );
                    return;
                }
                let pipeline_in_flight = session.pipeline_task.is_some();
                let coordinator = &mut session.coordinator;
                let stopped_from_active = player_state == PlayerState::Idle
                    && !pipeline_in_flight
                    && (coordinator.player_state != PlayerState::Idle
                        || idle_reason == Some(IdleReason::Error));
                if coordinator.player_state != player_state
                    || coordinator.idle_reason != idle_reason
                {
                    tracing::debug!(
                        session_id = %session_id,
                        from = ?coordinator.player_state,
                        to = ?player_state,
                        ?idle_reason,
                        current_time,
                        stops_pipeline = stopped_from_active,
                        "player state transition"
                    );
                }
                coordinator.player_state = player_state;
                coordinator.current_time = current_time;
                coordinator.idle_reason = idle_reason;
                if let Some(duration) = duration {
                    if let Some(media) = &mut coordinator.current_media {
                        media.duration = Some(duration);
                    }
                    if let Some(media) = &mut coordinator.playback_media {
                        media.duration = Some(duration);
                    }
                }
                (coordinator.status_response(0), stopped_from_active)
            }
            None => return,
        };
        if should_stop_pipeline {
            self.unregister_proxies(session_id);
            self.schedule_pipeline_stop(session_id);
        }
        self.broadcast(session_id, ns::MEDIA, &response).await;
        self.notify_app(session_id).await;
    }

    // -- helpers ------------------------------------------------------------

    /// Current connection handles subscribed to a transport (for broadcasts).
    fn subscriber_handles(&self, transport: &str) -> Vec<ConnectionHandle> {
        let connection_ids: HashSet<u64> = self
            .subscriptions
            .iter()
            .filter(|(_, _, target)| target.as_str() == transport)
            .map(|(conn, _, _)| *conn)
            .collect();
        connection_ids
            .iter()
            .filter_map(|id| self.connections.get(id).cloned())
            .collect()
    }

    /// Build a per-callback app context whose custom-message sender writes to
    /// the bound sender (if any) or broadcasts to the transport's subscribers.
    fn callback_context(&self, session: &Session, bound: Option<(u64, String)>) -> AppContext {
        let transport_id = session.ctx.transport_id.clone();
        let subscribers = self.subscriber_handles(&transport_id);
        let bound = bound.and_then(|(conn_id, sender_id)| {
            self.connections
                .get(&conn_id)
                .map(|handle| (handle.clone(), sender_id))
        });
        let sender = Arc::new(HubSender {
            transport_id: transport_id.clone(),
            bound,
            subscribers,
        });
        AppContext::new(
            session.ctx.session_id.clone(),
            transport_id,
            session.ctx.app_id.clone(),
            session.ctx.http.clone(),
            session.ctx.receiver.clone(),
            sender,
        )
        .with_settings(session.ctx.settings.clone())
        .with_http_timeout(session.ctx.http_timeout())
        .with_playback_controller(Arc::new(HubPlaybackController {
            tx: self.self_tx.clone(),
            session_id: session.ctx.session_id.clone(),
            media_session_id: Some(session.coordinator.media_session_id),
        }))
    }

    async fn notify_app(&self, session_id: &str) {
        let (jobs, ctx, state) = match self.sessions.get(session_id) {
            Some(session) => {
                let coordinator = &session.coordinator;
                let state = PlaybackState {
                    content_id: current_content_id(coordinator),
                    player_state: coordinator.player_state,
                    current_time: coordinator.current_time,
                    duration: coordinator.current_media.as_ref().and_then(|m| m.duration),
                    idle_reason: coordinator.idle_reason,
                    playback_rate: coordinator.effective_playback_rate(),
                };
                (
                    session.jobs.clone(),
                    self.callback_context(session, None),
                    state,
                )
            }
            None => return,
        };
        let _ = jobs.send(AppJob::PlaybackUpdate { ctx, state }).await;
    }

    /// [`Self::volume`] reached the output: a player reported or confirmed
    /// it, or was sent it. Tell every app if it differs from the level last
    /// sent to them (or none was sent).
    fn set_output_volume(&mut self) {
        let (level, muted) = (self.volume.level, self.volume.muted);
        let heard = self
            .output_volume
            .is_some_and(|(heard_level, heard_muted)| {
                (heard_level - level).abs() < VOLUME_EPSILON && heard_muted == muted
            });
        if !heard {
            self.output_volume = Some((level, muted));
            self.notify_all_app_volumes();
        }
    }

    /// Tell every session's app the output volume.
    fn notify_all_app_volumes(&self) {
        for session_id in self.sessions.keys() {
            self.notify_app_volume(session_id);
        }
    }

    /// Tell `session_id`'s app the output volume, once there is one (see
    /// [`Self::output_volume`]): the device volume may be the configured
    /// default or a sender level the output never got, and an app such as the
    /// YouTube remote would show it as the real level. Never waits: the value
    /// replaces any level the app has not heard yet.
    fn notify_app_volume(&self, session_id: &str) {
        let Some((level, muted)) = self.output_volume else {
            return;
        };
        let Some(session) = self.sessions.get(session_id) else {
            return;
        };
        let volume = VolumeState { level, muted };
        let ctx = self.callback_context(session, None);
        session.volume_slot.send_replace(Some((ctx, volume)));
    }

    fn unregister_proxies(&self, session_id: &str) {
        self.proxy.unregister_manifest(session_id);
        self.proxy.unregister_license(session_id);
        self.proxy.unregister_media(session_id);
    }

    async fn send_playback_rate_job(
        &self,
        session_id: &str,
        requester: Option<(u64, String)>,
        rate: f64,
        rate_done: Option<(u64, Arc<watch::Sender<u64>>)>,
    ) -> bool {
        let (ctx, jobs) = match self.sessions.get(session_id) {
            Some(session) => (
                self.callback_context(session, requester),
                session.jobs.clone(),
            ),
            None => return false,
        };
        if jobs
            .send(AppJob::PlaybackRateChanged {
                ctx,
                rate,
                rate_done,
            })
            .await
            .is_ok()
        {
            true
        } else {
            tracing::warn!(
                session_id = %session_id,
                rate,
                "dropped SET_PLAYBACK_RATE because app job channel is closed"
            );
            false
        }
    }

    async fn notify_interrupted_media(
        &self,
        session_id: &str,
        interrupted: Option<String>,
        current: Option<String>,
    ) {
        let Some(prev_cid) = interrupted else {
            return;
        };
        if current.as_deref() == Some(prev_cid.as_str()) {
            return;
        }
        let Some(session) = self.sessions.get(session_id) else {
            return;
        };
        let ctx = self.callback_context(session, None);
        let state = PlaybackState {
            content_id: Some(prev_cid),
            player_state: PlayerState::Idle,
            current_time: 0.0,
            duration: None,
            idle_reason: Some(IdleReason::Cancelled),
            playback_rate: 0.0,
        };
        let _ = session
            .jobs
            .send(AppJob::PlaybackUpdate { ctx, state })
            .await;
    }

    async fn dispatch_preload_playback_rate(
        &mut self,
        transport: &str,
        requester: Option<(u64, String)>,
        rate: f64,
    ) {
        let (next_seq, rate_done_tx) = match self.sessions.get(transport) {
            Some(session) => (
                session.rate_seq.wrapping_add(1),
                session.rate_done_tx.clone(),
            ),
            None => return,
        };
        if self
            .send_playback_rate_job(transport, requester, rate, Some((next_seq, rate_done_tx)))
            .await
        {
            if let Some(session) = self.sessions.get_mut(transport) {
                session.rate_seq = next_seq;
            }
        }
    }

    async fn notify_departed_transports(&mut self, departed: Vec<(String, String)>) {
        let mut notified_transports = HashSet::new();
        for (sender_id, transport) in departed {
            if !notified_transports.insert(transport.clone()) {
                continue;
            }
            if self.subscriptions.iter().any(|(_, _, t)| t == &transport) {
                continue;
            }
            if let Some(session) = self.sessions.get(&transport) {
                let ctx = self.callback_context(session, None);
                let _ = session
                    .jobs
                    .send(AppJob::SenderDisconnected { ctx, sender_id })
                    .await;
            }
        }
    }

    async fn remove_connection_subscriptions(&mut self, conn_id: u64) {
        let departed: Vec<(String, String)> = self
            .subscriptions
            .iter()
            .filter(|(conn, _, _)| *conn == conn_id)
            .map(|(_, sender, transport)| (sender.clone(), transport.clone()))
            .collect();
        self.subscriptions.retain(|(conn, _, _)| *conn != conn_id);
        self.notify_departed_transports(departed).await;
    }

    async fn drop_connection(&mut self, conn_id: u64) {
        if let Some(handle) = self.connections.remove(&conn_id) {
            handle.disconnect();
        }
        self.remove_connection_subscriptions(conn_id).await;
    }

    async fn send_to<T: Serialize>(
        &mut self,
        conn_id: u64,
        source: &str,
        dest: &str,
        namespace: &str,
        message: &T,
    ) {
        let Some(handle) = self.connections.get(&conn_id) else {
            return;
        };
        let Ok(value) = serde_json::to_value(message) else {
            tracing::warn!(conn_id, dest = %dest, namespace = %namespace, "failed to serialize outbound message");
            return;
        };
        match handle.try_send_json(source, dest, namespace, &value) {
            SendStatus::Sent => {}
            SendStatus::Full => {
                tracing::warn!(
                    conn_id,
                    dest = %dest,
                    namespace = %namespace,
                    "disconnecting slow peer (outbound queue full)"
                );
                self.drop_connection(conn_id).await;
            }
            SendStatus::Closed => {
                self.drop_connection(conn_id).await;
            }
            SendStatus::SerializeFailed => {
                tracing::warn!(
                    conn_id,
                    dest = %dest,
                    namespace = %namespace,
                    "failed to serialize outbound message"
                );
            }
        }
    }

    async fn broadcast<T: Serialize>(&mut self, transport: &str, namespace: &str, message: &T) {
        let Ok(value) = serde_json::to_value(message) else {
            tracing::warn!(transport = %transport, namespace = %namespace, "failed to serialize broadcast message");
            return;
        };
        let mut drop_ids = Vec::new();
        for handle in self.subscriber_handles(transport) {
            match handle.try_send_json(transport, "*", namespace, &value) {
                SendStatus::Sent => {}
                SendStatus::Full => {
                    tracing::warn!(
                        conn_id = handle.id(),
                        transport = %transport,
                        namespace = %namespace,
                        "disconnecting slow peer (outbound queue full)"
                    );
                    drop_ids.push(handle.id());
                }
                SendStatus::Closed => {
                    drop_ids.push(handle.id());
                }
                SendStatus::SerializeFailed => {
                    tracing::warn!(
                        conn_id = handle.id(),
                        transport = %transport,
                        namespace = %namespace,
                        "failed to serialize broadcast message"
                    );
                }
            }
        }
        for conn_id in drop_ids {
            self.drop_connection(conn_id).await;
        }
    }

    /// Register a virtual connection `(conn_id, source, transport)`. Returns
    /// `false` if `conn_id` already has [`MAX_SENDERS_PER_CONN_TRANSPORT`]
    /// distinct senders subscribed to `transport`.
    fn subscribe(&mut self, conn_id: u64, source: String, transport: String) -> bool {
        let key = (conn_id, source, transport);
        if self.subscriptions.contains(&key) {
            return true;
        }
        let count = self
            .subscriptions
            .iter()
            .filter(|(c, _, t)| *c == key.0 && *t == key.2)
            .count();
        if count >= MAX_SENDERS_PER_CONN_TRANSPORT {
            tracing::warn!(
                conn_id = key.0,
                transport = %key.2,
                limit = MAX_SENDERS_PER_CONN_TRANSPORT,
                "subscription cap reached; ignoring CONNECT"
            );
            return false;
        }
        self.subscriptions.insert(key);
        true
    }

    /// Broadcast a status message on `transport`, echoing `request_id` only to
    /// `requester` and sending `0` to all other subscribers. If `requester` is
    /// not yet subscribed to `transport`, it still receives the correlated
    /// reply directly. Other connections receive a single wildcard (`"*"`)
    /// frame per connection; sibling senders sharing `requester`'s connection
    /// are addressed individually (bounded by
    /// [`MAX_SENDERS_PER_CONN_TRANSPORT`]).
    async fn broadcast_with_request_id<T: Serialize>(
        &mut self,
        transport: &str,
        namespace: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
        build: impl Fn(&Self, i64) -> T,
    ) {
        let Some((req_conn, req_sender)) = requester.filter(|_| request_id != 0) else {
            let msg = build(self, 0);
            self.broadcast(transport, namespace, &msg).await;
            return;
        };

        let req_payload = self
            .connections
            .contains_key(&req_conn)
            .then(|| serde_json::to_value(build(self, request_id)).ok())
            .flatten();
        let other_payload = serde_json::to_value(build(self, 0)).ok();

        let mut drop_ids = Vec::new();
        let mut try_send =
            |handle: &ConnectionHandle, dest: &str, value: &serde_json::Value| -> bool {
                match handle.try_send_json(transport, dest, namespace, value) {
                    SendStatus::Sent => true,
                    SendStatus::Full => {
                        tracing::warn!(
                            conn_id = handle.id(),
                            transport = %transport,
                            namespace = %namespace,
                            "disconnecting slow peer (outbound queue full)"
                        );
                        drop_ids.push(handle.id());
                        false
                    }
                    SendStatus::Closed => {
                        drop_ids.push(handle.id());
                        false
                    }
                    SendStatus::SerializeFailed => {
                        tracing::warn!(
                            conn_id = handle.id(),
                            transport = %transport,
                            namespace = %namespace,
                            "failed to serialize broadcast message"
                        );
                        true
                    }
                }
            };

        let req_handle = self.connections.get(&req_conn);
        let mut same_conn_others: Vec<&str> = Vec::new();
        let mut other_conns: HashSet<u64> = HashSet::new();
        for (conn_id, sender, target) in &self.subscriptions {
            if target != transport || (*conn_id == req_conn && sender == req_sender) {
                continue;
            }
            if *conn_id == req_conn {
                if req_handle.is_some() {
                    same_conn_others.push(sender.as_str());
                }
            } else if self.connections.contains_key(conn_id) {
                other_conns.insert(*conn_id);
            }
        }

        let mut req_ok = req_handle.is_some();
        if let (Some(handle), Some(value)) = (req_handle, req_payload.as_ref()) {
            req_ok = try_send(handle, req_sender, value);
        }
        if let Some(value) = other_payload.as_ref() {
            if req_ok {
                if let Some(handle) = req_handle {
                    for sender in same_conn_others {
                        if !try_send(handle, sender, value) {
                            break;
                        }
                    }
                }
            }
            for conn_id in other_conns {
                if let Some(handle) = self.connections.get(&conn_id) {
                    try_send(handle, "*", value);
                }
            }
        }

        for conn_id in drop_ids {
            self.drop_connection(conn_id).await;
        }
    }
}

fn build_pipeline_http_client(
    user_agent: &str,
    allow_loopback: bool,
    fallback: &reqwest::Client,
) -> reqwest::Client {
    build_proxy_http_client(Some(user_agent), allow_loopback).unwrap_or_else(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap_or_else(|_| fallback.clone())
    })
}

fn schedule_pipeline_stop_parts(
    pipeline: &MediaPipeline,
    pipeline_stops: &mut JoinSet<()>,
    session_id: &str,
    pipeline_lock: Arc<AsyncMutex<()>>,
    pipeline_task: &mut Option<JoinHandle<()>>,
    pipeline_entered: &AtomicBool,
    last_pipeline_stop: &mut Option<watch::Receiver<bool>>,
) {
    while pipeline_stops.try_join_next().is_some() {}
    if let Some(handle) = pipeline_task.take() {
        handle.abort();
    }
    if pipeline_entered.swap(false, Ordering::AcqRel) {
        let pipeline = pipeline.clone();
        let session_id = session_id.to_string();
        let (done_tx, done_rx) = watch::channel(false);
        let prev_stop = last_pipeline_stop.replace(done_rx);
        pipeline_stops.spawn(async move {
            if let Some(mut prev) = prev_stop {
                let _ = prev.wait_for(|done| *done).await;
            }
            let _guard = pipeline_lock.lock().await;
            pipeline.notify_session_stop(&session_id).await;
            let _ = done_tx.send(true);
        });
    }
}

async fn run_pipeline_stage(
    pipeline: &MediaPipeline,
    proc_ctx: &ProcessingContext,
    pipeline_lock: &AsyncMutex<()>,
    pipeline_entered: &AtomicBool,
    wait_prev_stop: Option<watch::Receiver<bool>>,
    mut media: PlaybackMedia,
) -> Result<PlaybackMedia, MediaResolveError> {
    if let Some(mut prev) = wait_prev_stop {
        let _ = prev.wait_for(|done| *done).await;
    }
    let _guard = pipeline_lock.lock().await;
    if pipeline_entered.swap(false, Ordering::AcqRel) {
        pipeline.notify_session_stop(&proc_ctx.session_id).await;
    }
    pipeline_entered.store(true, Ordering::Release);
    media.session_id = proc_ctx.session_id.clone();
    match pipeline.run(proc_ctx, media).await {
        Ok(processed) if processed.streams.is_empty() => Err(MediaResolveError::invalid_request(
            "media processing produced no playable streams",
        )),
        Ok(processed) => Ok(processed),
        Err(err) => Err(MediaResolveError::from(err)),
    }
}

/// Map a canonical [`MediaResolveCode`] to a standard Google Cast
/// `MediaError.DetailedErrorCode` integer for `LOAD_FAILED`.
fn detailed_error_code(code: MediaResolveCode) -> i32 {
    match code {
        // MEDIA_NETWORK
        MediaResolveCode::UpstreamFailure => 103,
        // MEDIA_SRC_NOT_SUPPORTED
        MediaResolveCode::PlayerFailure => 104,
        // LOAD_FAILED
        MediaResolveCode::InvalidRequest | MediaResolveCode::ContentUnavailable => 905,
        // APP
        MediaResolveCode::AuthRequired
        | MediaResolveCode::AccessDenied
        | MediaResolveCode::MissingContext => 900,
        // GENERIC
        MediaResolveCode::InternalError => 999,
    }
}

fn current_content_id(coordinator: &Coordinator) -> Option<String> {
    coordinator
        .current_media
        .as_ref()
        .map(|m| m.content_id.trim())
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}

fn parse_payload(message: &CastMessage) -> Option<serde_json::Value> {
    let text = message.payload_utf8.as_deref()?;
    serde_json::from_str(text).ok()
}

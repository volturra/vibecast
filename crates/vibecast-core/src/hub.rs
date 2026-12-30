//! The device hub: a single-task actor owning the transport registry,
//! subscriptions, receiver-0 platform state, and all app sessions.
//!
//! The hub task is a fast state machine: it owns all routing state and mutates
//! it without locks. `resolve_media` and every app callback (`on_message`,
//! `on_sender_connected`, `on_sender_disconnected`, `on_playback_rate_changed`,
//! `on_playback_update`, `on_volume_update`, `on_stop`) run off the mailbox. `resolve_media` is spawned and its result fed back
//! internally; the other callbacks run on a per-session ordered task that the
//! hub never waits for, so a slow callback never stalls Cast routing. Player
//! commands likewise go through a queue ([`PlayerOutbox`]).
//!
//! The exception is `AppProvider::launch`: the hub awaits it, so a provider
//! must return promptly and do its network work in a later callback.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use futures_util::{future::join_all, FutureExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use uuid::Uuid;

use vibecast_cast::{
    message::build_string, namespace as ns, ConnectionHandle, SendStatus, ServerEvent,
};
use vibecast_messages::{
    extract_request_id, ApplicationStatus, CastNamespace, CloseMessage, ConnectionMessage,
    DeviceInfoResponse, GetDeviceInfoRequest, IdleReason, InboundLoadRequest,
    InvalidRequestResponse, LaunchErrorResponse, LaunchRequest, LoadCancelledResponse,
    LoadFailedResponse, LoadQueueItem, LoadRequest, MediaCategory, MediaInvalidPlayerStateResponse,
    MediaRequest, MediaStatusResponse, MultizoneGetStatusRequest, MultizoneStatusResponse,
    PlayerState, QueueItemIdsResponse, QueueItemsResponse, QueueUpdateRequest, ReceiverRequest,
    ReceiverStatus, ReceiverStatusResponse, SetPlaybackRateRequest, SetupRequest, SetupResponse,
    Volume,
};
use vibecast_player_api::{Player, PlayerCommand, PlayerReport};
use vibecast_proto::CastMessage;
use vibecast_sdk::{
    is_valid_playback_rate, AppContext, AppSession, LaunchCredentials, MediaResolveCode,
    MediaResolveError, MessageDisposition, NoopSenderChannel, PlaybackController, PlaybackMedia,
    PlaybackState, PlayerCapabilities, ReceiverContext, SenderChannel, StreamSource, VolumeState,
};
use vibecast_settings::PlayerSettings;

use crate::coordinator::{loading_media_info, media_info, sanitize_public_content_id, Coordinator};
use crate::identity::DeviceIdentity;
use crate::jobs::{AppJob, MessageTicket};
use crate::media_urls::check_media_urls;
use crate::outbox::PlayerOutbox;
use crate::pipeline::{MediaPipeline, ProcessingContext};
use crate::proxy::{
    build_hardened_clients, collect_routes, redact_url, redact_urls, rewrite_streams, to_payload,
    HardenedClients, SessionProxy,
};
use crate::queue::Queue;
use crate::registry::AppRegistry;
use vibecast_player_api::ProxyRegistrar;

const RECEIVER_0: &str = vibecast_cast::PLATFORM_RECEIVER_ID;
/// Limit for a status that goes to the virtual senders of one connection one by one.
/// Above it, those that did not ask for it get a single wildcard frame. A LOAD sends
/// three statuses in quick succession, which must fit into the outbound queue.
const MAX_SIBLING_BYTES: usize = vibecast_cast::MAX_QUEUED_BYTES / 4;
/// How long an app's message waits for room in a sender's outbound queue.
const APP_SEND_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// Maximum distinct virtual senders (`source_id`s) accepted from one Cast
/// connection on a single transport, bounding per-connection status fanout.
pub(crate) const MAX_SENDERS_PER_CONN_TRANSPORT: usize = 32;
/// A volume report within this of the current level, with the same mute
/// state, is an echo and is not broadcast.
const VOLUME_EPSILON: f64 = 1e-3;
/// A report within this of a pending volume command confirms it: a player with
/// whole-percent steps reports 0.337 as 0.34.
const VOLUME_CONFIRM_TOLERANCE: f64 = 0.005 + VOLUME_EPSILON;
/// How long a `LOAD` waits until the app has handled the messages and playback
/// rates before it. A slow handler must not hold up playback for longer.
const LOAD_MESSAGE_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
/// How long after a volume command the hub holds back player volume reports
/// that disagree with it. Such a report may have been in flight when the
/// command went out, so the hub keeps only the latest one and applies it when
/// the window ends, unless a report confirming the command or another volume
/// change comes first.
/// Players confirm a command by reporting the level they reached (see
/// `PlayerReport::Volume`); the audio sinks read the output back right after
/// each write. If a write plus read takes longer than this, the held report
/// is broadcast when the window ends and the late confirmation corrects it.
pub(crate) use vibecast_sdk::VOLUME_SETTLE;
/// How long shutdown waits for media-pipeline stops, for app sessions to finish
/// `on_stop` and for the player to take its last commands before it gives up on
/// them.
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

tokio::task_local! {
    /// The load whose state the running `on_playback_update` was given, until
    /// that callback asks for another load. A seek it makes is about that media.
    static UPDATED_LOAD: Cell<Option<u64>>;
}

/// The [`SenderChannel`] of one app context. It writes custom-namespace app
/// messages directly to the bound sender, or to every current subscriber, never
/// through the hub mailbox.
struct HubSender {
    transport_id: String,
    bound: Option<(ConnectionHandle, String)>,
    /// The transport's current subscribers; an app may keep its context long
    /// after the callback, while senders come and go.
    subscribers: watch::Receiver<Vec<ConnectionHandle>>,
}

impl HubSender {
    /// Send `json`, waiting a moment for room, as an app may send more at once
    /// than the outbound queue holds. A peer that makes none is disconnected, so
    /// that it cannot hold up the app's callbacks for long.
    async fn deliver(&self, handle: &ConnectionHandle, dest: &str, namespace: &str, json: &str) {
        let message = build_string(&self.transport_id, dest, namespace, json.to_owned());
        let sent = tokio::time::timeout(APP_SEND_WAIT, handle.send(message)).await;
        if sent.is_err() {
            tracing::warn!(conn_id = handle.id(), "disconnecting slow peer of an app");
            handle.disconnect();
        }
    }
}

#[async_trait]
impl SenderChannel for HubSender {
    async fn send_custom(&self, namespace: &str, data: Value) {
        match &self.bound {
            Some((handle, sender_id)) => {
                self.deliver(handle, sender_id, namespace, &data.to_string())
                    .await;
            }
            None => self.broadcast_custom(namespace, data).await,
        }
    }

    async fn broadcast_custom(&self, namespace: &str, data: Value) {
        let json = data.to_string();
        let subscribers = self.subscribers.borrow().clone();
        // Together, so one that does not read cannot keep it from the others.
        let sends = subscribers
            .iter()
            .map(|handle| self.deliver(handle, "*", namespace, &json));
        join_all(sends).await;
    }

    fn sender(&self) -> Option<(u64, &str)> {
        let (handle, sender_id) = self.bound.as_ref()?;
        Some((handle.id(), sender_id))
    }
}

/// Routes app-driven playback back through the hub's canonical media state
/// machine instead of letting an app talk directly to a concrete player.
struct HubPlaybackController {
    tx: mpsc::Sender<HubEvent>,
    session_id: String,
    /// The load to be resolved, for a `resolve_media` controller, else the
    /// latest one when this controller was made.
    load_id: u64,
}

#[async_trait]
impl PlaybackController for HubPlaybackController {
    async fn load(&self, media: PlaybackMedia) {
        self.send_load(media, None).await;
    }

    async fn replace_current(&self, media: PlaybackMedia) {
        self.send_load(media, Some(self.load_id)).await;
    }

    async fn play(&self) {
        self.control(AppControl::Play).await;
    }

    async fn pause(&self) {
        self.control(AppControl::Pause).await;
    }

    async fn seek(&self, position: f64) {
        self.control(AppControl::Seek(position)).await;
    }

    async fn stop(&self) {
        self.send(AppPlaybackCommand::Stop { newest_known: None })
            .await;
    }

    async fn stop_current(&self) {
        let newest_known = Some(self.load_id);
        self.send(AppPlaybackCommand::Stop { newest_known }).await;
    }

    async fn set_volume(&self, level: f64, muted: bool) {
        self.send(AppPlaybackCommand::SetVolume { level, muted })
            .await;
    }

    async fn update_title(&self, title: String) {
        // A controller older than every load may be one the app keeps, so its
        // title is about whatever plays.
        let about = Some(self.load_id).filter(|load_id| *load_id > 0);
        self.send(AppPlaybackCommand::UpdateTitle { title, about })
            .await;
    }
}

impl HubPlaybackController {
    async fn send_load(&self, media: PlaybackMedia, newest_known: Option<u64>) {
        let _ = UPDATED_LOAD.try_with(|load| load.set(None));
        let media = Box::new(media);
        self.send(AppPlaybackCommand::Load {
            media,
            newest_known,
        })
        .await;
    }

    async fn control(&self, control: AppControl) {
        let about = UPDATED_LOAD.try_with(Cell::get).ok().flatten();
        self.send(AppPlaybackCommand::Control { control, about })
            .await;
    }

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
    /// The result of resolving and processing a load's media (internal feedback).
    MediaResolved(MediaResolved),
    /// Playback initiated by an app-specific control channel.
    AppPlayback(AppPlaybackEvent),
    /// Stop all app sessions cleanly, then acknowledge (graceful shutdown).
    Shutdown(tokio::sync::oneshot::Sender<()>),
}

/// A volume command waiting for the player to confirm it; see [`VOLUME_SETTLE`].
struct VolumeSettle {
    ends_at: Instant,
    /// The latest disagreeing report, applied when the window ends.
    held: Option<(f64, bool)>,
}

struct AppPlaybackEvent {
    session_id: String,
    command: AppPlaybackCommand,
}

enum AppPlaybackCommand {
    Load {
        media: Box<PlaybackMedia>,
        /// See [`DeviceHub::has_newer_sender_load`].
        newest_known: Option<u64>,
    },
    Control {
        control: AppControl,
        /// The load this answers a playback update about, if it does.
        about: Option<u64>,
    },
    Stop {
        /// See [`DeviceHub::has_newer_sender_load`].
        newest_known: Option<u64>,
    },
    SetVolume {
        level: f64,
        muted: bool,
    },
    UpdateTitle {
        title: String,
        /// The load whose title this is, if the app's controller tells.
        about: Option<u64>,
    },
}

/// An app's command for the media it is playing or loading.
enum AppControl {
    Play,
    Pause,
    Seek(f64),
}

/// The (spawned) result of resolving & processing media for one load.
struct MediaResolved {
    session_id: String,
    load_id: u64,
    result: Result<PlaybackMedia, MediaResolveError>,
}

/// The sender LOAD request behind a load.
struct SenderLoad {
    /// Requesting sender `(connection_id, sender_id)`, or `None` for automatic
    /// queue transitions (auto-advance on `IdleReason::Finished`).
    requester: Option<(u64, String)>,
    request_id: i64,
    /// The category the request named, if any.
    media_category: Option<MediaCategory>,
    /// The valid playback rate the request named, if any.
    playback_rate: Option<f64>,
}

/// A load whose media is being resolved or processed.
struct PendingLoad {
    run: PipelineRun,
    /// Answered when the load ends; `None` for an app's own load.
    sender: Option<SenderLoad>,
}

/// One load's pass through the [`MediaPipeline`]. What the processors keep for
/// it (e.g. relay files) lives until [`DeviceHub::end_run`].
struct PipelineRun {
    key: String,
    /// Whether the pipeline ran, so that there may be something to release.
    entered: Arc<AtomicBool>,
    task: JoinHandle<()>,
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

    /// Deliver a player report.
    ///
    /// # Errors
    /// Returns [`HubClosed`] if the hub has stopped.
    pub async fn send_player_report(&self, report: PlayerReport) -> Result<(), HubClosed> {
        self.tx
            .send(HubEvent::Report(report))
            .await
            .map_err(|_| HubClosed)
    }

    /// Stop all app sessions and wait for the hub to acknowledge.
    ///
    /// Waits up to a few seconds for every media-pipeline stop, every app's
    /// `on_stop` and the player's last commands.
    /// Returns at once if the hub has already stopped.
    pub async fn shutdown(&self) {
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        if self.tx.send(HubEvent::Shutdown(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }
}

/// The latest device volume for one app session, with the context to deliver
/// it in. Volume is state, so only the newest value is kept: the hub replaces
/// it without waiting, and a busy app hears just the latest level when free.
type VolumeSlot = Option<(AppContext, VolumeState)>;

/// Drive one app session's callbacks off the hub mailbox: queued jobs in
/// order, and the latest volume whenever no job is waiting.
async fn run_app_session(
    app: Arc<dyn AppSession>,
    jobs: Arc<Queue<AppJob>>,
    mut volume: watch::Receiver<VolumeSlot>,
) {
    loop {
        let job = tokio::select! {
            biased;
            job = jobs.next() => job,
            changed = volume.changed() => match changed {
                Ok(()) => {
                    let latest = volume.borrow_and_update().clone();
                    if let Some((ctx, volume)) = latest {
                        app.on_volume_update(&ctx, volume).await;
                    }
                    continue;
                }
                // The hub dropped the session; its last job may have been
                // queued just before that.
                Err(_) => match jobs.try_next() {
                    Some(job) => job,
                    None => break,
                },
            },
        };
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
                ticket: _ticket,
            } => app.on_playback_rate_changed(&ctx, rate).await,
            AppJob::Message {
                ctx,
                namespace,
                data,
                ticket: _ticket,
            } => {
                if app.on_message(&ctx, &namespace, &data).await == MessageDisposition::Unhandled {
                    tracing::debug!(namespace = %namespace, "app left message unhandled");
                }
            }
            AppJob::PlaybackUpdate {
                ctx,
                state,
                load_id,
            } => {
                UPDATED_LOAD
                    .scope(
                        Cell::new(Some(load_id)),
                        app.on_playback_update(&ctx, state),
                    )
                    .await;
            }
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
    namespaces: Vec<String>,
    app: Arc<dyn AppSession>,
    ctx: AppContext,
    coordinator: Coordinator,
    /// The id of the latest load, counting up. Players get it as the `loadId`
    /// they echo in reports.
    load_id: u64,
    /// The load being resolved or processed; its id is `load_id`.
    pending_load: Option<PendingLoad>,
    /// The id of the latest sender LOAD whose media was ready for the player.
    played_sender_load: Option<u64>,
    /// Held while a LOAD's `resolve_media` runs. An aborted one can go on up to
    /// its next `.await`; its successor waits, so the app sees LOADs in order.
    resolving: Arc<tokio::sync::Mutex<()>>,
    /// Play, pause and playback rate commands, and an app's seeks, that arrived
    /// since `pending_load` started.
    held_controls: HeldControls,
    /// The media that was playing when the pending sender LOAD, or the first of
    /// several in a row, took its place. The app hears of its end only if no
    /// load succeeds.
    interrupted_content_id: Option<String>,
    /// The pipeline run of the media the player was given.
    loaded_run: Option<PipelineRun>,
    /// What this session's proxies are registered under: one key per load, so
    /// that a late request for replaced media cannot reach its successor.
    proxy_key: Option<String>,
    /// Ordered mailbox for this session's app callbacks other than volume
    /// (run off the hub task).
    jobs: Arc<Queue<AppJob>>,
    /// How many messages and playback rates arrived for the app, and how many of
    /// them are done (see [`MessageTicket`]).
    messages_received: u64,
    messages_done: watch::Sender<u64>,
    /// Connections subscribed to this session's transport, shared with every
    /// [`HubSender`]; see [`DeviceHub::refresh_subscribers`].
    subscribers: watch::Sender<Vec<ConnectionHandle>>,
    /// Latest device volume for the app; replaced without waiting.
    volume_slot: watch::Sender<VolumeSlot>,
    /// The player has sent at least one volume report for this session, so
    /// it reports its real level and receiver-level volume steps may be sent
    /// to it.
    volume_reported: bool,
    /// When the volume was changed while the player held no media. Players may
    /// ignore it then, so it is sent right after the next Load instead, unless
    /// the output's level changes after [`VOLUME_SETTLE`].
    volume_held: Option<Instant>,
}

impl Session {
    fn next_load_id(&self) -> u64 {
        self.load_id + 1
    }

    fn take_message_ticket(&mut self) -> MessageTicket {
        self.messages_received += 1;
        MessageTicket(self.messages_done.clone())
    }
}

/// Play, pause and playback rate commands, and an app's seeks, that arrive while a
/// load is in the pipeline. The media being loaded starts the way they ask.
#[derive(Default)]
struct HeldControls {
    playing: Option<bool>,
    position: Option<f64>,
    /// The app hears of it when the load ends, bound to the requesting sender.
    rate: Option<(f64, Option<(ConnectionHandle, String)>)>,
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
    /// HTTP client handed to apps. The license/manifest proxy and the media
    /// pipeline use their own hardened clients instead.
    pub http: reqwest::Client,
    /// Base data directory.
    pub data_dir: PathBuf,
    /// Initial receiver volume.
    pub volume: Volume,
    /// User-Agent for apps (in `ReceiverContext`) and for the hub's own proxy
    /// and pipeline requests.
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
    /// Every command for `player` goes through here.
    outbox: PlayerOutbox,
    proxy: Arc<dyn ProxyRegistrar>,
    http: reqwest::Client,
    http_timeout: std::time::Duration,
    /// The hardened clients of the proxies and the media pipeline, built by
    /// [`run`](Self::run). `None` if that failed: proxy requests and loads then
    /// fail.
    hardened_http: Option<HardenedClients>,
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
    /// The per-session callback tasks ([`run_app_session`]).
    app_tasks: JoinSet<()>,
    player_settings: PlayerSettings,
    connections: HashMap<u64, ConnectionHandle>,
    /// `(connection, sender, transport id)` for every virtual connection. A
    /// sender often uses one id for receiver-0 and an app transport at once.
    subscriptions: HashSet<(u64, String, String)>,
    /// session id (== transport id) -> session.
    sessions: HashMap<String, Session>,
    volume_settle: Option<VolumeSettle>,
    self_tx: mpsc::Sender<HubEvent>,
    events: Option<mpsc::Receiver<HubEvent>>,
}

impl DeviceHub {
    /// Build a hub. Feed it with [`handle`](Self::handle) and drive it with
    /// [`run`](Self::run).
    #[must_use]
    pub fn new(config: HubConfig) -> Self {
        let (tx, rx) = mpsc::channel(128);
        Self {
            identity: config.identity,
            registry: config.registry,
            player: config.player,
            proxy: config.proxy,
            http: config.http,
            http_timeout: AppContext::DEFAULT_HTTP_TIMEOUT,
            hardened_http: None,
            allow_loopback_proxy: false,
            data_dir: config.data_dir,
            volume: config.volume,
            output_volume: None,
            user_agent: config.user_agent,
            cast_device_capabilities: config.cast_device_capabilities,
            capabilities: config.capabilities,
            pipeline: config.pipeline,
            pipeline_stops: JoinSet::new(),
            app_tasks: JoinSet::new(),
            player_settings: config.player_settings,
            connections: HashMap::new(),
            subscriptions: HashSet::new(),
            sessions: HashMap::new(),
            outbox: PlayerOutbox::default(),
            volume_settle: None,
            self_tx: tx,
            events: Some(rx),
        }
    }

    /// Allow loopback targets in the stream and artwork URLs that apps return, and
    /// for the proxy and media-pipeline HTTP clients.
    #[must_use]
    pub fn with_loopback_proxy(mut self, allow: bool) -> Self {
        self.allow_loopback_proxy = allow;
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

    /// Run the hub until [`DeviceHubHandle::shutdown`], which tears down every
    /// session and then stops the loop, so the task completes and can be
    /// awaited. Dropping every handle does not stop the hub.
    pub async fn run(mut self) {
        let mut events = self.events.take().expect("run called once");
        self.hardened_http = build_hardened_clients(&self.user_agent, self.allow_loopback_proxy);
        // Dropped, and so cancelled, when the hub stops.
        let mut delivery = JoinSet::new();
        delivery.spawn(self.outbox.clone().deliver(self.player.clone()));
        loop {
            let settle_ends = self.volume_settle.as_ref().map(|settle| settle.ends_at);
            let event = tokio::select! {
                // A confirmation that arrived in time is taken first.
                biased;
                event = events.recv() => event,
                () = tokio::time::sleep_until(settle_ends.unwrap_or_else(Instant::now)),
                    if settle_ends.is_some() =>
                {
                    self.settle_volume().await;
                    continue;
                }
            };
            let Some(event) = event else { break };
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
                self.drop_connection(id);
            }
            HubEvent::Server(ServerEvent::Message { handle, message }) => {
                self.on_message(&handle, message).await;
            }
            HubEvent::Report(report) => self.on_report(report).await,
            HubEvent::MediaResolved(resolved) => self.on_media_resolved(resolved).await,
            HubEvent::AppPlayback(event) => self.on_app_playback(event).await,
            HubEvent::Shutdown(ack) => {
                for session_id in self.sessions.keys().cloned().collect::<Vec<_>>() {
                    self.stop_session(&session_id).await;
                }
                let pipeline_stops =
                    async { while self.pipeline_stops.join_next().await.is_some() {} };
                let app_stops = async { while self.app_tasks.join_next().await.is_some() {} };
                let stops = async { tokio::join!(pipeline_stops, app_stops, self.outbox.flush()) };
                if tokio::time::timeout(STOP_GRACE, stops).await.is_err() {
                    tracing::warn!(
                        "media processing, apps or the player did not stop in time; giving up on them"
                    );
                }
                let _ = ack.send(());
            }
        }
    }

    /// The settle window ended without a confirmation.
    async fn settle_volume(&mut self) {
        if let Some((level, muted)) = self.volume_settle.take().and_then(|s| s.held) {
            tracing::debug!(
                level,
                muted,
                "volume settle ended unconfirmed; adopting the held player report"
            );
            self.adopt_reported_volume(level, muted).await;
        }
    }

    async fn on_message(&mut self, handle: &ConnectionHandle, message: CastMessage) {
        let destination = message.destination_id.clone();
        if destination == RECEIVER_0 {
            self.handle_platform(handle, message).await;
        } else if self.sessions.contains_key(&destination) {
            self.handle_session_message(handle, message).await;
        } else if destination == "*" {
            // Not for one endpoint, so there is no transport to report as closed.
            tracing::debug!(namespace = ?message.namespace, "ignoring message to every endpoint");
        } else {
            let is_close = message.namespace == ns::CONNECTION
                && parse_payload(&message)
                    .and_then(|payload| serde_json::from_value::<ConnectionMessage>(payload).ok())
                    .is_some_and(|msg| matches!(msg, ConnectionMessage::Close));
            if is_close {
                tracing::debug!(dest = ?destination, "CLOSE for unknown transport");
                return;
            }
            tracing::debug!(dest = ?destination, "message for unknown transport; sending CLOSE");
            let close = CloseMessage::new();
            self.send_to(
                handle.id(),
                &destination,
                &message.source_id,
                ns::CONNECTION,
                &close,
            );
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
                Ok(ConnectionMessage::Connect) => {
                    self.subscribe(conn_id, source, RECEIVER_0.to_string());
                }
                Ok(ConnectionMessage::Close) => {
                    self.unsubscribe(|(conn, sender, transport)| {
                        *conn == conn_id && *sender == source && transport == RECEIVER_0
                    });
                }
                Err(error) => tracing::debug!(%error, "ignoring invalid connection message"),
            },
            ns::RECEIVER => self.handle_receiver(conn_id, &source, payload).await,
            ns::DISCOVERY => {
                if let Ok(request) = serde_json::from_value::<GetDeviceInfoRequest>(payload) {
                    let response = DeviceInfoResponse::with_video_support(
                        request.request_id,
                        // As in the mDNS `id`, and as a real device sends it.
                        self.identity.device_id.replace('-', ""),
                        self.identity.device_model.clone(),
                        self.identity.friendly_name.clone(),
                        !self.capabilities.is_audio_only(),
                    );
                    self.send_to(conn_id, RECEIVER_0, &source, ns::DISCOVERY, &response);
                }
            }
            ns::MULTIZONE => {
                if let Ok(request) = serde_json::from_value::<MultizoneGetStatusRequest>(payload) {
                    let response = MultizoneStatusResponse::empty(request.request_id);
                    self.send_to(conn_id, RECEIVER_0, &source, ns::MULTIZONE, &response);
                }
            }
            ns::SETUP => {
                let request_id = extract_request_id(&payload);
                if let Ok(SetupRequest::EurekaInfo) = serde_json::from_value(payload) {
                    let response = SetupResponse::ok(
                        request_id,
                        self.identity.friendly_name.clone(),
                        self.identity.ssdp_udn.clone(),
                    );
                    self.send_to(conn_id, RECEIVER_0, &source, ns::SETUP, &response);
                }
            }
            // At debug: a sender chooses the name and how many it sends.
            other => tracing::debug!(namespace = ?other, "unhandled platform namespace"),
        }
    }

    async fn handle_receiver(&mut self, conn_id: u64, source: &str, payload: serde_json::Value) {
        let request = match ReceiverRequest::deserialize(&payload) {
            Ok(request) => request,
            Err(_) => {
                let response = InvalidRequestResponse::new(
                    extract_request_id(&payload),
                    "Invalid receiver request",
                );
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response);
                return;
            }
        };

        match request {
            ReceiverRequest::GetStatus(r) => {
                let response = self.receiver_status(r.request_id);
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response);
            }
            ReceiverRequest::GetAppAvailability(r) => {
                let registry = &self.registry;
                let response = vibecast_messages::AppAvailabilityResponse::new(
                    r.request_id,
                    &r.app_id,
                    |id| registry.get(id).is_some(),
                );
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response);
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
                    .filter(|(_, session)| session.volume_reported)
                    .map(|(session_id, _)| session_id.clone())
                    .collect();
                if targets.is_empty() && !self.sessions.is_empty() {
                    tracing::debug!(
                        "volume not sent to the player: no session has reported its level yet"
                    );
                }
                self.command_player_volume(targets);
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
            self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response);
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
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response);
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
        let replaces_app = !self.sessions.is_empty();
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

        // This context cannot send: no sender can have joined yet. Callbacks get
        // copies that can (see `callback_context`).
        let ctx = AppContext::new(
            session_id.clone(),
            session_id.clone(),
            request.app_id.clone(),
            self.http.clone(),
            ReceiverContext {
                friendly_name: self.identity.friendly_name.clone(),
                device_model: self.identity.device_model.clone(),
                device_id: self.identity.device_id.clone(),
                cloud_device_id: self.identity.cloud_device_id.clone(),
                data_dir,
                user_agent: self.user_agent.clone(),
                cast_device_capabilities: self.cast_device_capabilities.clone(),
                capabilities: self.capabilities.clone(),
            },
            Arc::new(NoopSenderChannel),
        )
        .with_connection_id(Some(conn_id))
        .with_settings(settings)
        .with_http_timeout(self.http_timeout)
        .with_playback_controller(self.playback_controller(&session_id, 0));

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
                self.send_to(conn_id, RECEIVER_0, source, ns::RECEIVER, &response);
                if replaces_app {
                    // The app that was running is gone.
                    let status = self.receiver_status(0);
                    self.broadcast(RECEIVER_0, ns::RECEIVER, &status);
                }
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
        // mailbox. Neither its jobs nor its volume ever block the hub.
        let jobs = Arc::new(Queue::default());
        let (volume_slot, volume_rx) = watch::channel(None);
        while self.app_tasks.try_join_next().is_some() {}
        self.app_tasks
            .spawn(run_app_session(app.clone(), jobs.clone(), volume_rx));

        let session = Session {
            app_id: request.app_id.clone(),
            app_key: app_key.to_string(),
            display_name: manifest.display_name.to_string(),
            icon_url: manifest.icon_url.map(str::to_string),
            namespaces,
            app,
            ctx,
            coordinator: Coordinator::new(self.volume.clone(), self.capabilities.playback_rate),
            load_id: 0,
            pending_load: None,
            played_sender_load: None,
            resolving: Arc::default(),
            held_controls: HeldControls::default(),
            interrupted_content_id: None,
            loaded_run: None,
            proxy_key: None,
            jobs,
            messages_received: 0,
            messages_done: watch::channel(0).0,
            subscribers: watch::channel(Vec::new()).0,
            volume_slot,
            volume_reported: false,
            volume_held: None,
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
        self.cancel_load(session_id).await;
        self.release_media(session_id);
        let Some(session) = self.sessions.get(session_id) else {
            return;
        };
        tracing::info!(session_id = %session_id, app_key = %session.app_key, "stopping session");
        if session.coordinator.player_load.is_some() {
            self.stop_player(session_id);
        }
        let Some(session) = self.sessions.remove(session_id) else {
            return;
        };
        // The context keeps the subscribers of this moment, so on_stop can still
        // broadcast. Its messages may arrive after the CLOSE sent below. This is
        // the last job: the session's callback task ends after it.
        let ctx = self.callback_context(&session, None);
        session.jobs.push(AppJob::Stop { ctx });
        let mut subscribers: Vec<(u64, String)> = self
            .subscriptions
            .iter()
            .filter(|(_, _, transport)| transport == session_id)
            .map(|(conn_id, sender, _)| (*conn_id, sender.clone()))
            .collect();
        subscribers.sort();
        let close = CloseMessage::new();
        for (conn_id, sender) in subscribers {
            self.send_to(conn_id, session_id, &sender, ns::CONNECTION, &close);
        }
        self.unsubscribe(|(_, _, transport)| transport == session_id);
    }

    /// Give up the load being prepared, if any, and tell its sender. The media
    /// the player holds stays.
    async fn cancel_load(&mut self, session_id: &str) {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        let Some(load) = session.pending_load.take() else {
            return;
        };
        self.end_run(load.run);
        if let Some(sender) = load.sender {
            if let Some((connection_id, sender_id)) = sender.requester {
                let cancelled = LoadCancelledResponse::new(sender.request_id);
                self.send_to(connection_id, session_id, &sender_id, ns::MEDIA, &cancelled);
            }
        }
    }

    /// Release the proxies and the pipeline run of the media the player was
    /// given.
    fn release_media(&mut self, session_id: &str) {
        self.unregister_proxies(session_id);
        self.end_loaded_run(session_id);
    }

    fn end_loaded_run(&mut self, session_id: &str) {
        let session = self.sessions.get_mut(session_id);
        if let Some(run) = session.and_then(|session| session.loaded_run.take()) {
            self.end_run(run);
        }
    }

    /// End a pipeline run, off the hub task: cancel it if it is still going,
    /// then have the processors release what they keep for it.
    fn end_run(&mut self, run: PipelineRun) {
        while self.pipeline_stops.try_join_next().is_some() {}
        let pipeline = self.pipeline.clone();
        run.task.abort();
        self.pipeline_stops.spawn(async move {
            let _ = run.task.await;
            if run.entered.load(Ordering::Acquire) {
                pipeline.notify_session_stop(&run.key).await;
            }
        });
    }

    /// Tell the player to stop the media it was given.
    fn stop_player(&mut self, session_id: &str) {
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.coordinator.player_load = None;
        }
        self.outbox.send(PlayerCommand::Stop {
            session_id: session_id.to_string(),
        });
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
                    status_text: session.display_name.clone(),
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
                Ok(ConnectionMessage::Connect) => {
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
                                self.callback_context(
                                    session,
                                    Some((handle.clone(), source.clone())),
                                ),
                                session.coordinator.status_response(0),
                                session.jobs.clone(),
                            )
                        }
                        None => return,
                    };
                    self.send_to(conn_id, &transport, &source, ns::MEDIA, &response);
                    jobs.push(AppJob::SenderConnected {
                        ctx,
                        sender_id: source,
                    });
                }
                Ok(ConnectionMessage::Close) => {
                    let closed = (conn_id, source, transport);
                    self.unsubscribe(|subscription| *subscription == closed);
                }
                Err(error) => tracing::debug!(%error, "ignoring invalid connection message"),
            },
            ns::MEDIA => {
                self.handle_media(conn_id, &transport, &source, payload)
                    .await
            }
            other => {
                let Some(ticket) = self
                    .sessions
                    .get_mut(&transport)
                    .map(Session::take_message_ticket)
                else {
                    return;
                };
                let Some(session) = self.sessions.get(&transport) else {
                    return;
                };
                let ctx = self.callback_context(session, Some((handle.clone(), source.clone())));
                let jobs = session.jobs.clone();
                jobs.push(AppJob::Message {
                    ctx,
                    namespace: other.to_string(),
                    data: payload,
                    ticket,
                });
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
        let request = match MediaRequest::deserialize(&payload) {
            Ok(request) => request,
            Err(_) => {
                let response = InvalidRequestResponse::new(
                    extract_request_id(&payload),
                    "Invalid media request",
                );
                self.send_to(conn_id, transport, source, ns::MEDIA, &response);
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
                    ?position,
                    resume_state = ?r.resume_state,
                    "SEEK"
                );
                // Without a position a live stream would seek to its live edge,
                // which no player reports.
                if position.is_none() && r.resume_state.is_none() {
                    let response = InvalidRequestResponse::new(
                        r.request_id,
                        "SEEK needs currentTime or resumeState",
                    );
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response);
                    return;
                }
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
                self.command_player_volume(vec![transport.to_string()]);
            }
            MediaRequest::SetPlaybackRate(r) => {
                self.set_playback_rate(conn_id, transport, source, r).await;
            }
            MediaRequest::GetStatus(vibecast_messages::MediaGetStatusRequest {
                request_id,
                ..
            }) => {
                if let Some(session) = self.sessions.get(transport) {
                    let response = session.coordinator.status_response(request_id);
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response);
                }
            }
            MediaRequest::QueueLoad(q) => {
                if let Some(inbound) = q.load {
                    self.media_load(conn_id, transport, source, inbound).await;
                } else if let Some(session) = self.sessions.get(transport) {
                    let response = session.coordinator.status_response(q.request_id);
                    self.send_to(conn_id, transport, source, ns::MEDIA, &response);
                }
            }
            MediaRequest::QueueGetItemIds(r) => {
                let item_ids = self
                    .sessions
                    .get(transport)
                    .map(|session| session.coordinator.queue_item_ids(r.media_session_id))
                    .unwrap_or_default();
                let response = QueueItemIdsResponse::new(r.request_id, item_ids);
                self.send_to(conn_id, transport, source, ns::MEDIA, &response);
            }
            MediaRequest::QueueGetItems(r) => {
                let items = self
                    .sessions
                    .get(transport)
                    .map(|session| {
                        session
                            .coordinator
                            .queue_items(r.media_session_id, &r.item_ids)
                    })
                    .unwrap_or_default();
                let response = QueueItemsResponse::new(r.request_id, items);
                self.send_to(conn_id, transport, source, ns::MEDIA, &response);
            }
            MediaRequest::QueueUpdate(r) => {
                self.queue_update(conn_id, transport, source, r).await;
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
        let coordinator = &session.coordinator;
        if !coordinator.is_active() && !(allow_loading && coordinator.loading) {
            let response = MediaInvalidPlayerStateResponse::new(request_id, "No media loaded");
            self.send_to(conn_id, transport, source, ns::MEDIA, &response);
            return false;
        }
        if media_session_id != session.coordinator.media_session_id {
            let response = InvalidRequestResponse::new(request_id, "INVALID_MEDIA_SESSION_ID");
            self.send_to(conn_id, transport, source, ns::MEDIA, &response);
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
        let Some(session) = self.sessions.get_mut(transport) else {
            return;
        };
        mutate(&mut session.coordinator);
        let response = session.coordinator.status_response(0);
        self.broadcast_media_status(transport, requester, request_id, response)
            .await;
    }

    /// Broadcast a MEDIA_STATUS; see [`Self::broadcast_with_request_id`].
    async fn broadcast_media_status(
        &mut self,
        transport: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
        response: MediaStatusResponse,
    ) {
        self.broadcast_with_request_id(transport, ns::MEDIA, requester, request_id, |_, id| {
            let mut response = response.clone();
            response.request_id = id;
            response
        })
        .await;
    }

    /// Make a load being prepared, if any, start playing or paused.
    fn hold_playing(&mut self, session_id: &str, playing: bool) {
        if let Some(session) = self.sessions.get_mut(session_id) {
            if session.pending_load.is_some() {
                session.held_controls.playing = Some(playing);
            }
        }
    }

    /// Apply a sender's playback rate to the active media, or keep it for the one
    /// being loaded. With neither, only the app is told, for a later LOAD.
    async fn set_playback_rate(
        &mut self,
        conn_id: u64,
        transport: &str,
        source: &str,
        request: SetPlaybackRateRequest,
    ) {
        let SetPlaybackRateRequest {
            request_id,
            media_session_id,
            playback_rate: rate,
            ..
        } = request;
        let Some(session) = self.sessions.get(transport) else {
            return;
        };
        let active = session.coordinator.is_active();
        let loading = session.coordinator.loading;
        let refusal = if !self.capabilities.playback_rate {
            Some("NOT_SUPPORTED")
        } else if !is_valid_playback_rate(rate) {
            Some("Invalid playback rate")
        } else if active && media_session_id.is_none() {
            Some("INVALID_MEDIA_SESSION_ID")
        } else {
            None
        };
        if let Some(reason) = refusal {
            let response = InvalidRequestResponse::new(request_id, reason);
            self.send_to(conn_id, transport, source, ns::MEDIA, &response);
            return;
        }
        // While idle there is no media session that the id could name.
        if let Some(id) = media_session_id.filter(|_| active || loading) {
            if !self
                .validate_media_session(conn_id, transport, source, request_id, id, true)
                .await
            {
                return;
            }
        }
        tracing::debug!(session_id = %transport, request_id, rate, "SET_PLAYBACK_RATE");
        let bound = self
            .connections
            .get(&conn_id)
            .cloned()
            .map(|handle| (handle, source.to_string()));
        let mut held = false;
        if let Some(session) = self.sessions.get_mut(transport) {
            if session.pending_load.is_some() {
                session.held_controls.rate = Some((rate, bound.clone()));
                held = true;
                if !active {
                    // The reply describes the media being loaded.
                    session.coordinator.playback_rate = rate;
                }
            }
        }
        if !active {
            if !held {
                self.notify_app_rate(transport, rate, bound);
            }
            if let Some(session) = self.sessions.get(transport) {
                let response = session.coordinator.status_response(request_id);
                self.send_to(conn_id, transport, source, ns::MEDIA, &response);
            }
            return;
        }
        let requester = Some((conn_id, source));
        self.transition(transport, requester, request_id, |coordinator| {
            coordinator.playback_rate = rate;
        })
        .await;
        self.outbox.send(PlayerCommand::PlaybackRate {
            session_id: transport.to_string(),
            rate,
        });
        // Also if it is held: the load may never get to deliver it.
        self.notify_app_rate(transport, rate, bound);
        self.notify_app(transport);
    }

    async fn play(&mut self, session_id: &str, requester: Option<(u64, &str)>, request_id: i64) {
        self.hold_playing(session_id, true);
        self.transition(session_id, requester, request_id, |coordinator| {
            coordinator.player_state = PlayerState::Playing;
            coordinator.idle_reason = None;
        })
        .await;
        self.outbox.send(PlayerCommand::Play {
            session_id: session_id.to_string(),
        });
        self.notify_app(session_id);
    }

    async fn pause(&mut self, session_id: &str, requester: Option<(u64, &str)>, request_id: i64) {
        self.hold_playing(session_id, false);
        self.transition(session_id, requester, request_id, |coordinator| {
            coordinator.player_state = PlayerState::Paused;
            coordinator.idle_reason = None;
        })
        .await;
        self.outbox.send(PlayerCommand::Pause {
            session_id: session_id.to_string(),
        });
        self.notify_app(session_id);
    }

    async fn seek(
        &mut self,
        session_id: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
        position: Option<f64>,
        resume_state: Option<&str>,
    ) {
        let target_state = match resume_state {
            Some("PLAYBACK_START") => Some(PlayerState::Playing),
            Some("PLAYBACK_PAUSE") => Some(PlayerState::Paused),
            // PLAYBACK_UNCHANGED, omitted, and unknown values are seek-only.
            _ => None,
        };
        let position = position.map(|position| position.max(0.0));
        self.transition(session_id, requester, request_id, |coordinator| {
            if let Some(position) = position {
                coordinator.current_time = position;
            }
            coordinator.idle_reason = None;
            if let Some(state) = target_state {
                coordinator.player_state = state;
            }
        })
        .await;
        if let Some(position) = position {
            self.outbox.send(PlayerCommand::Seek {
                session_id: session_id.to_string(),
                position,
            });
        }
        match target_state {
            Some(PlayerState::Playing) => {
                self.hold_playing(session_id, true);
                self.outbox.send(PlayerCommand::Play {
                    session_id: session_id.to_string(),
                });
            }
            Some(PlayerState::Paused) => {
                self.hold_playing(session_id, false);
                self.outbox.send(PlayerCommand::Pause {
                    session_id: session_id.to_string(),
                });
            }
            _ => {}
        }
        self.notify_app(session_id);
    }

    async fn stop_playback(
        &mut self,
        session_id: &str,
        requester: Option<(u64, &str)>,
        request_id: i64,
    ) {
        self.cancel_load(session_id).await;
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.held_controls = HeldControls::default();
        }
        self.transition(session_id, requester, request_id, |coordinator| {
            coordinator.loading = false;
            coordinator.set_idle(Some(IdleReason::Cancelled));
        })
        .await;
        self.stop_player(session_id);
        self.release_media(session_id);
        self.drop_media(session_id);
    }

    /// Forget the media that was stopped or failed to load, after telling the app
    /// which one it was, and before that of the media its LOAD had interrupted.
    fn drop_media(&mut self, session_id: &str) {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        let interrupted = session.interrupted_content_id.take();
        let current = session.coordinator.content_id();
        if let Some(content_id) = interrupted.filter(|id| Some(id) != current.as_ref()) {
            self.push_playback_update(
                session_id,
                PlaybackState {
                    content_id: Some(content_id),
                    player_state: PlayerState::Idle,
                    current_time: 0.0,
                    duration: None,
                    idle_reason: Some(IdleReason::Cancelled),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            );
        }
        if let Some(session) = self.sessions.get(session_id) {
            let mut state = playback_state(&session.coordinator);
            state.media_dropped = true;
            self.push_playback_update(session_id, state);
        }
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.coordinator.current_media = None;
            session.coordinator.clear_queue();
        }
    }

    /// Start preparing a load in place of any other: `resolve` its media, then
    /// run the pipeline, off the hub mailbox. The result comes back as
    /// [`HubEvent::MediaResolved`].
    async fn start_load(
        &mut self,
        session_id: &str,
        sender: Option<SenderLoad>,
        resolve: impl Future<Output = Result<PlaybackMedia, MediaResolveError>> + Send + 'static,
    ) {
        self.cancel_load(session_id).await;
        let carried_rate = self.sessions.get_mut(session_id).and_then(|session| {
            if session.coordinator.is_active() {
                None
            } else {
                session.held_controls.rate.take()
            }
        });
        let flush_rate = sender.as_ref().is_none_or(|s| s.playback_rate.is_some());
        let preserved_rate = match carried_rate {
            Some((rate, bound)) if flush_rate => {
                self.notify_app_rate(session_id, rate, bound);
                None
            }
            other => other,
        };
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        session.load_id = session.next_load_id();
        session.held_controls = HeldControls {
            rate: preserved_rate,
            ..HeldControls::default()
        };
        let load_id = session.load_id;
        let key = load_key(session_id, load_id);
        let entered = Arc::new(AtomicBool::new(false));
        let context = self.hardened_http.clone().map(|http| ProcessingContext {
            session_id: key.clone(),
            app_id: session.app_id.clone(),
            capabilities: self.capabilities.clone(),
            http: http.outbound,
        });
        let pipeline = self.pipeline.clone();
        let allow_loopback = self.allow_loopback_proxy;
        let tx = self.self_tx.clone();
        let session_id = session_id.to_string();
        let has_entered = entered.clone();
        let task = tokio::spawn(async move {
            let prepare = async {
                let mut media = resolve.await?;
                check_media_urls(&mut media, allow_loopback).await?;
                let context = context
                    .ok_or_else(|| MediaResolveError::internal("HTTP_CLIENT_UNAVAILABLE"))?;
                has_entered.store(true, Ordering::Release);
                run_pipeline(&pipeline, &context, media).await
            };
            // An app or processor that panics must not leave the load pending.
            let result = AssertUnwindSafe(prepare)
                .catch_unwind()
                .await
                .unwrap_or_else(|_| Err(MediaResolveError::internal("LOAD_PANICKED")));
            let _ = tx
                .send(HubEvent::MediaResolved(MediaResolved {
                    session_id,
                    load_id,
                    result,
                }))
                .await;
        });
        session.pending_load = Some(PendingLoad {
            run: PipelineRun { key, entered, task },
            sender,
        });
    }

    async fn queue_update(
        &mut self,
        conn_id: u64,
        transport: &str,
        source: &str,
        r: QueueUpdateRequest,
    ) {
        let Some(session) = self.sessions.get(transport) else {
            return;
        };
        let has_media = session.coordinator.is_active();
        let is_loading = session.coordinator.loading;
        let jump = r.jump.unwrap_or(0);
        let current_index = session.coordinator.current_index();
        tracing::debug!(
            session_id = %transport,
            request_id = r.request_id,
            jump,
            current_item_id = ?r.current_item_id,
            repeat_mode = ?r.repeat_mode,
            has_media,
            has_current_time = r.current_time.is_some(),
            "QUEUE_UPDATE"
        );

        if !has_media && !is_loading {
            let response = session.coordinator.status_response(r.request_id);
            self.send_to(conn_id, transport, source, ns::MEDIA, &response);
            return;
        }

        let needs_session_check = r.current_item_id.is_some()
            || r.repeat_mode.is_some()
            || (r.current_time.is_some_and(f64::is_finite) && jump == 0 && has_media)
            || (jump != 0
                && session
                    .coordinator
                    .resolve_jump_from(current_index, jump)
                    .is_some());
        if needs_session_check
            && !self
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

        // Validate currentItemId before mutating repeatMode so an invalid item
        // id leaves session state untouched.
        let base_index = if let Some(item_id) = r.current_item_id {
            let Some(session) = self.sessions.get(transport) else {
                return;
            };
            let Some(idx) = session.coordinator.find_item_index(item_id) else {
                let response = InvalidRequestResponse::new(r.request_id, "INVALID_ITEM_ID");
                self.send_to(conn_id, transport, source, ns::MEDIA, &response);
                return;
            };
            idx
        } else {
            current_index
        };

        // Apply repeatMode before resolving jump so a combined request uses the
        // updated repeat mode.
        let mut repeat_changed = false;
        if let Some(mode) = r.repeat_mode {
            if let Some(session) = self.sessions.get_mut(transport) {
                repeat_changed = session.coordinator.set_repeat_mode(mode);
            }
        }

        let resolved_target = if jump != 0 {
            self.sessions
                .get(transport)
                .and_then(|session| session.coordinator.resolve_jump_from(base_index, jump))
        } else {
            Some(base_index)
        };
        let target_index = resolved_target.filter(|&idx| idx != current_index);

        if let Some(target_idx) = target_index {
            let override_time = r
                .current_time
                .filter(|pos| pos.is_finite())
                .map(|pos| pos.max(0.0));
            self.load_queue_entry(
                transport,
                Some((conn_id, source.to_string())),
                r.request_id,
                target_idx,
                override_time,
            )
            .await;
            return;
        }

        if let Some(pos) = r
            .current_time
            .filter(|pos| pos.is_finite() && resolved_target == Some(current_index) && has_media)
        {
            let requester = Some((conn_id, source));
            self.seek(transport, requester, r.request_id, Some(pos), None)
                .await;
            return;
        }

        if repeat_changed {
            let requester = Some((conn_id, source));
            if let Some(response) = self
                .sessions
                .get(transport)
                .map(|session| session.coordinator.status_response(0))
            {
                self.broadcast_media_status(transport, requester, r.request_id, response)
                    .await;
            }
            return;
        }

        if let Some(session) = self.sessions.get(transport) {
            let response = session.coordinator.status_response(r.request_id);
            self.send_to(conn_id, transport, source, ns::MEDIA, &response);
        }
    }

    async fn load_queue_entry(
        &mut self,
        session_id: &str,
        requester: Option<(u64, String)>,
        request_id: i64,
        target_index: usize,
        override_start_time: Option<f64>,
    ) {
        self.cancel_load(session_id).await;
        let (entry, playback_rate) = match self.sessions.get_mut(session_id) {
            Some(session) => {
                if !session.coordinator.loading {
                    session.interrupted_content_id = session
                        .coordinator
                        .is_active()
                        .then(|| session.coordinator.content_id())
                        .flatten();
                }
                let rate = self
                    .capabilities
                    .playback_rate
                    .then_some(session.coordinator.playback_rate)
                    .filter(|r| is_valid_playback_rate(*r));
                let Some(entry) = session.coordinator.select_index(target_index) else {
                    return;
                };
                (entry, rate)
            }
            None => return,
        };

        let start_time = override_start_time
            .or(entry.start_time)
            .unwrap_or(0.0)
            .max(0.0);
        let load = LoadRequest {
            request_id,
            media: entry.source_media,
            autoplay: entry.autoplay,
            current_time: start_time,
            playback_rate,
            custom_data: entry.custom_data,
        };
        tracing::info!(
            session_id = %session_id,
            request_id,
            target_index,
            item_id = entry.item_id,
            content_id = %redact_url(&load.media.content_id),
            "queue transition"
        );

        let loading = loading_media_info(&load, self.capabilities.is_audio_only());
        let req_ref = requester.as_ref().map(|(id, src)| (*id, src.as_str()));
        self.transition(session_id, req_ref, request_id, |coordinator| {
            coordinator.current_media = Some(loading);
            coordinator.player_state = PlayerState::Idle;
            coordinator.idle_reason = None;
            coordinator.current_time = 0.0;
            coordinator.loading = true;
        })
        .await;

        self.start_sender_resolve(session_id, requester, load, playback_rate)
            .await;
    }

    /// Phase 2 of sender-initiated `LOAD` / queue transition: resolve media and
    /// run `MediaPipeline` off the hub mailbox.
    async fn start_sender_resolve(
        &mut self,
        session_id: &str,
        requester: Option<(u64, String)>,
        load: LoadRequest,
        playback_rate: Option<f64>,
    ) {
        let Some(session) = self.sessions.get(session_id) else {
            return;
        };
        let app = session.app.clone();
        let resolving = session.resolving.clone();
        let received = session.messages_received;
        let mut messages_done = session.messages_done.subscribe();
        let conn_id = requester.as_ref().map(|(id, _)| *id);
        let ctx = self
            .callback_context(session, None)
            .with_connection_id(conn_id)
            .with_playback_controller(self.playback_controller(session_id, session.next_load_id()));
        let sender = SenderLoad {
            requester,
            request_id: load.request_id,
            media_category: load.media.media_category,
            playback_rate,
        };
        self.start_load(session_id, Some(sender), async move {
            // The load may build on what the sender told the app just before.
            let earlier = messages_done.wait_for(|done| *done >= received);
            let _ = tokio::time::timeout(LOAD_MESSAGE_WAIT, earlier).await;
            let _resolving = resolving.lock().await;
            let mut media = app.resolve_media(&ctx, &load).await?;
            if media.streams.is_empty() {
                return Err(MediaResolveError::internal("INVALID_APP_MEDIA"));
            }
            let requested = load.media.content_id.trim();
            if media.content_id.is_none() && !requested.is_empty() {
                media.content_id = Some(requested.to_string());
            }
            Ok(media)
        })
        .await;
    }

    async fn media_load(
        &mut self,
        conn_id: u64,
        transport: &str,
        source: &str,
        inbound: Box<InboundLoadRequest>,
    ) {
        let InboundLoadRequest { mut load, queue } = *inbound;
        if !self.capabilities.playback_rate {
            load.playback_rate = None;
        }
        let playback_rate = load
            .playback_rate
            .filter(|rate| is_valid_playback_rate(*rate));
        tracing::info!(
            session_id = %transport,
            request_id = load.request_id,
            content_id = %redact_url(&load.media.content_id),
            stream_type = ?load.media.stream_type,
            queue_len = queue.as_ref().map_or(1, |q| q.items.len()),
            "LOAD"
        );
        // The load this one replaces is answered before it is announced.
        self.cancel_load(transport).await;
        if let Some(session) = self.sessions.get_mut(transport) {
            // A LOAD in a row with another one interrupts nothing new.
            if !session.coordinator.loading {
                session.interrupted_content_id = session
                    .coordinator
                    .is_active()
                    .then(|| session.coordinator.content_id())
                    .flatten();
            }
        }

        // Phase 1: broadcast IDLE + LOADING with the request's media info.
        let single_source = queue.is_none().then(|| LoadQueueItem {
            media: load.media.clone(),
            autoplay: true,
            start_time: None,
            custom_data: load.custom_data.clone(),
        });
        let loading = loading_media_info(&load, self.capabilities.is_audio_only());
        let requester = Some((conn_id, source));
        self.transition(transport, requester, load.request_id, |coordinator| {
            coordinator.media_session_id += 1;
            coordinator.set_queue(queue, single_source);
            coordinator.current_media = Some(loading);
            coordinator.player_state = PlayerState::Idle;
            coordinator.idle_reason = None;
            coordinator.current_time = 0.0;
            coordinator.playback_rate = playback_rate.unwrap_or(1.0);
            coordinator.loading = true;
        })
        .await;

        self.start_sender_resolve(
            transport,
            Some((conn_id, source.to_string())),
            load,
            playback_rate,
        )
        .await;
    }

    async fn on_media_resolved(&mut self, resolved: MediaResolved) {
        let MediaResolved {
            session_id,
            load_id,
            result,
        } = resolved;
        let current = self
            .sessions
            .get_mut(&session_id)
            .filter(|session| session.load_id == load_id)
            .and_then(|session| Some((session.pending_load.take()?, session)));
        let Some((PendingLoad { run, sender }, session)) = current else {
            tracing::debug!(%session_id, load_id, "media resolved for a cancelled load; dropping");
            return;
        };
        session.coordinator.loading = false;
        match result {
            Ok(media) => {
                if sender.is_none() {
                    session.coordinator.media_session_id += 1;
                    session.coordinator.clear_queue();
                } else {
                    session.played_sender_load = Some(load_id);
                }
                self.start_resolved_media(&session_id, load_id, run, sender, media)
                    .await;
            }
            Err(failure) => {
                self.end_run(run);
                self.fail_load(&session_id, sender, &failure).await;
            }
        }
    }

    /// Whether a sender LOAD newer than `newest_known`, the newest load the app
    /// knew of when it decided on a command, is pending or got to the player. The
    /// command is then older than that LOAD, though it arrived later. A LOAD that
    /// ended while pending does not count: the app may never hear of it. Commands
    /// without `newest_known` apply to whatever is current.
    fn has_newer_sender_load(&self, session_id: &str, newest_known: Option<u64>) -> bool {
        let (Some(session), Some(known)) = (self.sessions.get(session_id), newest_known) else {
            return false;
        };
        let pending = session.pending_load.as_ref();
        let newest = if pending.is_some_and(|load| load.sender.is_some()) {
            Some(session.load_id)
        } else {
            session.played_sender_load
        };
        newest.is_some_and(|newest| newest > known)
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
            AppPlaybackCommand::Load { newest_known, .. }
            | AppPlaybackCommand::Stop { newest_known }
                if self.has_newer_sender_load(&session_id, newest_known) =>
            {
                tracing::debug!(%session_id, "dropping an app command older than a sender's LOAD");
            }
            AppPlaybackCommand::Load { media, .. } if media.streams.is_empty() => {
                tracing::warn!(%session_id, "app tried to load media without streams");
            }
            AppPlaybackCommand::Load { media, .. } => {
                self.start_load(&session_id, None, async move { Ok(*media) })
                    .await;
            }
            AppPlaybackCommand::Control { control, about } => {
                self.app_control(&session_id, control, about).await;
            }
            AppPlaybackCommand::Stop { .. } => {
                tracing::debug!(session_id = %session_id, "app requested STOP");
                self.stop_playback(&session_id, None, 0).await;
            }
            AppPlaybackCommand::SetVolume { level, muted } => {
                if !level.is_finite() {
                    return;
                }
                let mut volume = self.volume.clone();
                volume.level = level;
                volume.muted = muted;
                self.set_device_volume(volume, 0, None, None).await;
                self.command_player_volume(vec![session_id]);
            }
            AppPlaybackCommand::UpdateTitle { title, about } => {
                self.update_title(&session_id, title, about).await;
            }
        }
    }

    /// Show an app's new title for the active media. While a load is being
    /// prepared, the title is about media on its way out.
    async fn update_title(&mut self, session_id: &str, title: String, about: Option<u64>) {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        if session.pending_load.is_some() || about.is_some_and(|load_id| load_id != session.load_id)
        {
            tracing::debug!(%session_id, "dropping a title for media that was replaced");
            return;
        }
        if !session.coordinator.update_title(title.clone()) {
            return;
        }
        let response = session.coordinator.status_response(0);
        self.outbox.send(PlayerCommand::UpdateTitle {
            session_id: session_id.to_string(),
            title,
        });
        self.broadcast(session_id, ns::MEDIA, &response);
    }

    /// Apply an app's play, pause or seek. While a load is being prepared it is
    /// held for that load.
    async fn app_control(&mut self, session_id: &str, control: AppControl, about: Option<u64>) {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        let control = match control {
            AppControl::Seek(position) if !position.is_finite() => return,
            AppControl::Seek(_) if about.is_some_and(|load_id| load_id != session.load_id) => {
                tracing::debug!(%session_id, "dropping an app seek in media that was replaced");
                return;
            }
            AppControl::Seek(position) => AppControl::Seek(position.max(0.0)),
            control => control,
        };
        if session.pending_load.is_some() {
            match control {
                AppControl::Play => self.hold_playing(session_id, true),
                AppControl::Pause => self.hold_playing(session_id, false),
                AppControl::Seek(position) => session.held_controls.position = Some(position),
            }
            return;
        }
        if session.coordinator.is_active() {
            match control {
                AppControl::Play => self.play(session_id, None, 0).await,
                AppControl::Pause => self.pause(session_id, None, 0).await,
                AppControl::Seek(position) => {
                    self.seek(session_id, None, 0, Some(position), None).await;
                }
            }
        } else if session.coordinator.player_load.is_some() {
            // Some players can replay media that ended. Whether this one does is
            // known only from its next report, so nothing is announced here.
            let session_id = session_id.to_string();
            match control {
                AppControl::Play => self.outbox.send(PlayerCommand::Play { session_id }),
                AppControl::Pause => {}
                AppControl::Seek(position) => self.outbox.send(PlayerCommand::Seek {
                    session_id,
                    position,
                }),
            }
        }
    }

    async fn start_resolved_media(
        &mut self,
        session_id: &str,
        load_id: u64,
        run: PipelineRun,
        sender: Option<SenderLoad>,
        mut media: PlaybackMedia,
    ) {
        media.session_id = session_id.to_string();
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        if let Some(playing) = session.held_controls.playing {
            media.autoplay = playing;
        }
        if let Some(position) = session.held_controls.position {
            media.start_time = position;
        }
        // An app may copy a negative position from its sender.
        media.start_time = media.start_time.max(0.0);
        let held_rate = session.held_controls.rate.take();
        let playback_rate = if self.capabilities.playback_rate {
            held_rate
                .as_ref()
                .map(|(rate, _)| *rate)
                .or(media
                    .playback_rate
                    .filter(|rate| is_valid_playback_rate(*rate)))
                .or(sender.as_ref().and_then(|sender| sender.playback_rate))
                .unwrap_or(1.0)
        } else {
            1.0
        };
        media.playback_rate = Some(playback_rate);
        let byte_sourced = media
            .streams
            .first()
            .is_some_and(|stream| matches!(stream.source, StreamSource::ByteSource(_)));
        let media = self.attach_proxies(session_id, load_id, media);
        let audio_sink = self.capabilities.is_audio_only();
        let requester = sender.as_ref().and_then(|sender| {
            sender
                .requester
                .as_ref()
                .map(|(id, src)| (*id, src.as_str()))
        });
        let request_id = sender.as_ref().map_or(0, |sender| sender.request_id);
        let media_category = sender.as_ref().and_then(|sender| sender.media_category);

        tracing::info!(
            session_id = %session_id,
            request_id,
            streams = media.streams.len(),
            stream_type = ?media.stream_type,
            "media resolved"
        );

        // Phase 3 + 4: broadcast resolved LOADING, then BUFFERING, then load.
        let (loading, buffering) = match self.sessions.get_mut(session_id) {
            Some(session) => {
                let coordinator = &mut session.coordinator;
                let mut info = media_info(&media, media_category, audio_sink);
                if byte_sourced {
                    // The proxy URL is the only credential for the raw bytes;
                    // status goes to every sender, so keep it player-only.
                    info.content_url = None;
                    info.content_id = media
                        .content_id
                        .as_deref()
                        .map(|id| sanitize_public_content_id(id, None))
                        .unwrap_or_default();
                }
                coordinator.player_load = Some(load_id);
                coordinator.current_media = Some(info.clone());
                coordinator.current_time = media.start_time;
                coordinator.playback_rate = playback_rate;
                let loading = coordinator.loading_response(0, &info);
                coordinator.player_state = PlayerState::Buffering;
                coordinator.idle_reason = None;
                (loading, coordinator.status_response(0))
            }
            None => return,
        };
        self.broadcast_media_status(session_id, requester, request_id, loading)
            .await;
        self.broadcast_media_status(session_id, requester, request_id, buffering)
            .await;

        self.outbox.send(PlayerCommand::Load {
            session_id: session_id.to_string(),
            load_id,
            media: to_payload(&media),
        });
        // Only now is the media this replaces no longer needed.
        self.end_loaded_run(session_id);
        let volume_held = self.sessions.get_mut(session_id).is_some_and(|session| {
            session.loaded_run = Some(run);
            // The app moved on to the new media when it resolved it.
            session.interrupted_content_id = None;
            session.volume_held.take().is_some()
        });
        if volume_held {
            self.command_player_volume(vec![session_id.to_string()]);
        }
        if let Some((rate, bound)) = held_rate {
            self.notify_app_rate(session_id, rate, bound);
        }
        self.notify_app(session_id);
    }

    fn attach_proxies(
        &mut self,
        session_id: &str,
        load_id: u64,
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
            self.hardened_http.clone(),
            self.allow_loopback_proxy,
            manifest_routes,
            license_routes,
            media_routes,
        ));
        let key = load_key(session_id, load_id);
        let manifest_base = has_manifest.then(|| self.proxy.register_manifest(&key, proxy.clone()));
        let license_base = has_license.then(|| self.proxy.register_license(&key, proxy.clone()));
        let media_base = has_media.then(|| self.proxy.register_media(&key, proxy));
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.proxy_key = Some(key);
        }
        rewrite_streams(
            &mut media,
            manifest_base.as_deref(),
            license_base.as_deref(),
            media_base.as_deref(),
            load_id as i64,
        );
        media
    }

    /// End a load whose media could not be prepared: answer its sender, stop
    /// the media it was to replace and go idle.
    async fn fail_load(
        &mut self,
        session_id: &str,
        sender: Option<SenderLoad>,
        failure: &MediaResolveError,
    ) {
        tracing::warn!(
            session = %session_id,
            from_app = sender.is_none(),
            reason = %redact_urls(failure.reason()),
            detail = ?failure.detail_code.as_deref().map(redact_urls),
            retryable = failure.retryable,
            "load failed"
        );
        let mut request_id = 0;
        if let Some(sender) = &sender {
            request_id = sender.request_id;
            if let Some((connection_id, sender_id)) = &sender.requester {
                let failed = LoadFailedResponse::new(request_id, failure.reason())
                    .with_detailed_error_code(Some(detailed_error_code(failure.code)));
                self.send_to(*connection_id, session_id, sender_id, ns::MEDIA, &failed);
            }
        }
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        // The player still holds the media this load was to replace.
        let held_rate = session.held_controls.rate.take();
        if session.coordinator.player_load.is_some() {
            self.stop_player(session_id);
        }
        self.release_media(session_id);
        let requester = sender.as_ref().and_then(|sender| {
            sender
                .requester
                .as_ref()
                .map(|(id, src)| (*id, src.as_str()))
        });
        self.transition(session_id, requester, request_id, |coordinator| {
            coordinator.set_idle(Some(IdleReason::Error));
        })
        .await;
        self.drop_media(session_id);
        if let Some((rate, bound)) = held_rate {
            self.notify_app_rate(session_id, rate, bound);
        }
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
                load_id,
            } => {
                if !self.report_is_current(&session_id, load_id) {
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
                        if let Some(since) = session.volume_held {
                            if since.elapsed() < VOLUME_SETTLE {
                                // May be older than the level its player gets
                                // after the next Load.
                                return;
                            }
                            // Changed on the device since.
                            session.volume_held = None;
                        }
                    }
                }
                if self.volume_settle.is_some() {
                    let tolerance = VOLUME_CONFIRM_TOLERANCE;
                    if same_volume((level, muted), self.device_level(), tolerance) {
                        tracing::debug!(
                            ?session_id,
                            level,
                            muted,
                            "player confirmed volume command"
                        );
                        self.volume_settle = None;
                        self.adopt_reported_volume(level, muted).await;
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
                load_id,
            } => {
                if !self.report_is_current(&session_id, load_id) {
                    return;
                }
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
                tracing::warn!(
                    session = %session_id,
                    code = %redact_urls(&code),
                    message = %redact_urls(&message),
                    "player error"
                );
                self.apply_state(
                    &session_id,
                    PlayerState::Idle,
                    current_time,
                    duration,
                    Some(IdleReason::Error),
                )
                .await;
                // The load is over, so the player must not carry on with it.
                self.stop_player(&session_id);
            }
        }
    }

    /// Whether a player state or error report describes the media this session
    /// is showing. It does not after a Stop, while a sender's LOAD is replacing
    /// that media, or when the report names an earlier load. A player that
    /// names no load is trusted.
    fn report_is_current(&self, session_id: &str, load_id: Option<u64>) -> bool {
        let current = self.sessions.get(session_id).is_some_and(|session| {
            !session.coordinator.loading
                && session
                    .coordinator
                    .player_load
                    .is_some_and(|loaded| load_id.is_none_or(|id| id == loaded))
        });
        if !current {
            tracing::debug!(%session_id, ?load_id, "ignoring stale player report");
        }
        current
    }

    /// Adopt `volume` as the device volume and tell every sender. Apps hear
    /// it only once it reaches the output (see [`Self::set_output_volume`]).
    ///
    /// Volume model: a per-player receiver drives exactly one output, so there
    /// is a single device volume. Receiver-level and media-level SET_VOLUME
    /// both set it, and player volume reports overwrite it with the output's
    /// real level. There are two exceptions: while a volume command's settle
    /// window is open the hub holds reports (see [`VOLUME_SETTLE`]), and for as
    /// long after a change made while the player holds no media it ignores that
    /// session's reports (see `Session::volume_held`). Every session's media volume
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
            volume.level.clamp(0.0, 1.0) + 0.0 // -0.0 becomes 0.0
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
            self.broadcast_media_status(&session_id, req, request_id, response)
                .await;
        }
    }

    fn volume_matches(&self, level: f64, muted: bool) -> bool {
        same_volume((level, muted), self.device_level(), VOLUME_EPSILON)
    }

    fn device_level(&self) -> (f64, bool) {
        (self.volume.level, self.volume.muted)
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
    /// [`VOLUME_SETTLE`]. A session whose player holds no media (none loaded, or
    /// stopped) gets it after its next Load, provided its player has reported its
    /// volume. Media that ended by itself still counts as held by the player.
    ///
    /// Receiver SET_VOLUME targets only sessions whose player has reported its
    /// volume. Before that report the hub may hold only the configured default,
    /// and a volume-key step from it would jump the output (e.g. 30% to 95%).
    fn command_player_volume(&mut self, mut targets: Vec<String>) {
        let (level, muted) = (self.volume.level, self.volume.muted);
        if let Some(settle) = self.volume_settle.as_mut() {
            settle.held = None; // it answered an older command
        }
        targets.retain(|session_id| {
            let Some(session) = self.sessions.get_mut(session_id) else {
                return false;
            };
            let has_media = session.coordinator.player_load.is_some();
            session.volume_held = (!has_media && session.volume_reported).then(Instant::now);
            has_media
        });
        if targets.is_empty() {
            return;
        }
        for session_id in targets {
            tracing::debug!(session_id = %session_id, level, muted, "volume command to player");
            self.outbox.send(PlayerCommand::Volume {
                session_id,
                level,
                muted,
            });
        }
        self.volume_settle = Some(VolumeSettle {
            ends_at: Instant::now() + VOLUME_SETTLE,
            held: None,
        });
        // The output was sent this level, so count it as the output's level
        // even for outputs that never read their volume back; a later report
        // overwrites it. A fixed-volume output still ignores the command.
        self.set_output_volume();
    }

    async fn apply_state(
        &mut self,
        session_id: &str,
        player_state: PlayerState,
        current_time: f64,
        duration: Option<f64>,
        idle_reason: Option<IdleReason>,
    ) {
        if player_state == PlayerState::Idle && idle_reason == Some(IdleReason::Finished) {
            let next_index = self
                .sessions
                .get(session_id)
                .filter(|session| session.pending_load.is_none())
                .and_then(|session| session.coordinator.next_auto_advance_index());
            if let Some(next_idx) = next_index {
                // Record the finished state and notify the app so it learns the
                // completed item finished (and is not recorded as interrupted),
                // without broadcasting IDLE(FINISHED) to Cast senders.
                if let Some(session) = self.sessions.get_mut(session_id) {
                    let coordinator = &mut session.coordinator;
                    coordinator.player_state = PlayerState::Idle;
                    coordinator.current_time = current_time;
                    coordinator.idle_reason = Some(IdleReason::Finished);
                    if let Some(duration) = duration {
                        if let Some(media) = &mut coordinator.current_media {
                            media.duration = Some(duration);
                        }
                    }
                }
                self.notify_app(session_id);
                self.end_loaded_run(session_id);
                self.load_queue_entry(session_id, None, 0, next_idx, None)
                    .await;
                return;
            }
        }
        let response = match self.sessions.get_mut(session_id) {
            Some(session) => {
                let coordinator = &mut session.coordinator;
                if coordinator.player_state != player_state
                    || coordinator.idle_reason != idle_reason
                {
                    tracing::debug!(
                        session_id = %session_id,
                        from = ?coordinator.player_state,
                        to = ?player_state,
                        ?idle_reason,
                        current_time,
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
                }
                coordinator.status_response(0)
            }
            None => return,
        };
        // A load being prepared is not affected: it has its own run.
        if player_state == PlayerState::Idle {
            self.end_loaded_run(session_id);
            // Media that finished may be played again, through its proxies.
            if idle_reason != Some(IdleReason::Finished) {
                self.unregister_proxies(session_id);
            }
        }
        self.broadcast(session_id, ns::MEDIA, &response);
        self.notify_app(session_id);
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

    /// Remove every subscription that `matches`, and tell the app of each session
    /// that has none left.
    fn unsubscribe(&mut self, matches: impl Fn(&(u64, String, String)) -> bool) {
        let mut departed = HashMap::new();
        self.subscriptions.retain(|subscription| {
            let departs = matches(subscription);
            if departs {
                let (_, sender, transport) = subscription;
                departed.insert(transport.clone(), sender.clone());
            }
            !departs
        });
        self.refresh_subscribers();
        for (transport, sender_id) in departed {
            let Some(session) = self.sessions.get(&transport) else {
                continue;
            };
            if self.subscriptions.iter().any(|(_, _, t)| *t == transport) {
                continue;
            }
            let ctx = self.callback_context(session, None);
            session
                .jobs
                .push(AppJob::SenderDisconnected { ctx, sender_id });
        }
    }

    /// Give every session's [`HubSender`]s the current subscribers. Only
    /// [`Self::subscribe`] and [`Self::unsubscribe`] change them.
    fn refresh_subscribers(&self) {
        for (session_id, session) in &self.sessions {
            session
                .subscribers
                .send_replace(self.subscriber_handles(session_id));
        }
    }

    fn playback_controller(&self, session_id: &str, load_id: u64) -> Arc<dyn PlaybackController> {
        Arc::new(HubPlaybackController {
            tx: self.self_tx.clone(),
            session_id: session_id.to_string(),
            load_id,
        })
    }

    /// Build a per-callback app context whose custom-message sender writes to
    /// the bound sender (if any) or broadcasts to the transport's subscribers.
    fn callback_context(
        &self,
        session: &Session,
        bound: Option<(ConnectionHandle, String)>,
    ) -> AppContext {
        let controller = self.playback_controller(&session.ctx.session_id, session.load_id);
        session
            .ctx
            .clone()
            .with_playback_controller(controller)
            .with_connection_id(bound.as_ref().map(|(handle, _)| handle.id()))
            .with_sender(Arc::new(HubSender {
                transport_id: session.ctx.transport_id.clone(),
                bound,
                subscribers: session.subscribers.subscribe(),
            }))
    }

    /// Queue the current playback state for the app. Not while a load is being
    /// prepared: the app has moved on to that media, and could take the old
    /// media's state for the new one's and, say, seek in response.
    fn notify_app(&self, session_id: &str) {
        let Some(session) = self.sessions.get(session_id) else {
            return;
        };
        if session.pending_load.is_none() {
            self.push_playback_update(session_id, playback_state(&session.coordinator));
        }
    }

    fn push_playback_update(&self, session_id: &str, state: PlaybackState) {
        if let Some(session) = self.sessions.get(session_id) {
            session.jobs.push(AppJob::PlaybackUpdate {
                ctx: self.callback_context(session, None),
                state,
                load_id: session.load_id,
            });
        }
    }

    /// Queue a sender's playback rate for the app. A later LOAD waits for it, like
    /// for a message.
    fn notify_app_rate(
        &mut self,
        session_id: &str,
        rate: f64,
        bound: Option<(ConnectionHandle, String)>,
    ) {
        let Some(ticket) = self
            .sessions
            .get_mut(session_id)
            .map(Session::take_message_ticket)
        else {
            return;
        };
        if let Some(session) = self.sessions.get(session_id) {
            session.jobs.push(AppJob::PlaybackRateChanged {
                ctx: self.callback_context(session, bound),
                rate,
                ticket,
            });
        }
    }

    /// [`Self::volume`] reached the output: a player reported or confirmed
    /// it, or was sent it. Tell every app if it differs from the level last
    /// sent to them (or none was sent).
    fn set_output_volume(&mut self) {
        let output = self.device_level();
        let heard = self
            .output_volume
            .is_some_and(|heard| same_volume(heard, output, VOLUME_EPSILON));
        if !heard {
            self.output_volume = Some(output);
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

    fn unregister_proxies(&mut self, session_id: &str) {
        let session = self.sessions.get_mut(session_id);
        if let Some(key) = session.and_then(|session| session.proxy_key.take()) {
            self.proxy.unregister_manifest(&key);
            self.proxy.unregister_license(&key);
            self.proxy.unregister_media(&key);
        }
    }

    fn drop_connection(&mut self, conn_id: u64) {
        if let Some(handle) = self.connections.remove(&conn_id) {
            handle.disconnect();
        }
        self.unsubscribe(|(conn, _, _)| *conn == conn_id);
    }

    fn send_to<T: Serialize>(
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
        let Some(json) = to_json(source, namespace, message) else {
            return;
        };
        if !try_send(handle, source, dest, namespace, &json) {
            self.drop_connection(conn_id);
        }
    }

    fn broadcast<T: Serialize>(&mut self, transport: &str, namespace: &str, message: &T) {
        let Some(json) = to_json(transport, namespace, message) else {
            return;
        };
        for handle in self.subscriber_handles(transport) {
            if !try_send(&handle, transport, "*", namespace, &json) {
                self.drop_connection(handle.id());
            }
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
        self.refresh_subscribers();
        true
    }

    /// Broadcast a status message on `transport`, echoing `request_id` only to
    /// `requester` and sending `0` to all other subscribers. If `requester` is
    /// not yet subscribed to `transport`, it still receives the correlated
    /// reply directly. Other connections receive a single wildcard (`"*"`)
    /// frame per connection; sibling senders sharing `requester`'s connection
    /// are addressed individually (bounded by
    /// [`MAX_SENDERS_PER_CONN_TRANSPORT`]) up to [`MAX_SIBLING_BYTES`].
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
            self.broadcast(transport, namespace, &msg);
            return;
        };

        let req_payload = self
            .connections
            .contains_key(&req_conn)
            .then(|| to_json(transport, namespace, &build(self, request_id)))
            .flatten();
        let other_payload = to_json(transport, namespace, &build(self, 0));

        let mut drop_ids = Vec::new();
        let mut try_send = |handle: &ConnectionHandle, dest: &str, json: &str| -> bool {
            let open = try_send(handle, transport, dest, namespace, json);
            if !open {
                drop_ids.push(handle.id());
            }
            open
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
                    if !same_conn_others.is_empty()
                        && (same_conn_others.len() + 1) * value.len() > MAX_SIBLING_BYTES
                    {
                        same_conn_others = vec!["*"];
                    }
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
            self.drop_connection(conn_id);
        }
    }
}

fn playback_state(coordinator: &Coordinator) -> PlaybackState {
    PlaybackState {
        content_id: coordinator.content_id(),
        player_state: coordinator.player_state,
        current_time: coordinator.current_time,
        duration: coordinator.current_media.as_ref().and_then(|m| m.duration),
        idle_reason: coordinator.idle_reason,
        playback_rate: coordinator.effective_playback_rate(),
        media_dropped: false,
    }
}

fn same_volume(a: (f64, bool), b: (f64, bool), tolerance: f64) -> bool {
    (a.0 - b.0).abs() < tolerance && a.1 == b.1
}

/// Names one load of one session towards the media pipeline and the proxies.
fn load_key(session_id: &str, load_id: u64) -> String {
    format!("{session_id}-{load_id}")
}

fn to_json<T: Serialize>(source: &str, namespace: &str, message: &T) -> Option<String> {
    serde_json::to_string(message)
        .inspect_err(|error| {
            tracing::warn!(%error, ?source, %namespace, "failed to serialize outbound message");
        })
        .ok()
}

/// Send without waiting. Returns `false` when the connection must be dropped:
/// it is closed, or its peer reads too slowly.
fn try_send(
    handle: &ConnectionHandle,
    source: &str,
    dest: &str,
    namespace: &str,
    json: &str,
) -> bool {
    match handle.try_send_json(source, dest, namespace, json) {
        // The handle has logged a message that is too large.
        SendStatus::Sent | SendStatus::TooLarge => true,
        SendStatus::Full => {
            tracing::warn!(
                conn_id = handle.id(),
                ?source,
                %namespace,
                "disconnecting slow peer (outbound queue full)"
            );
            false
        }
        SendStatus::Closed => false,
    }
}

async fn run_pipeline(
    pipeline: &MediaPipeline,
    context: &ProcessingContext,
    mut media: PlaybackMedia,
) -> Result<PlaybackMedia, MediaResolveError> {
    media.session_id = context.session_id.clone();
    let processed = pipeline.run(context, media).await?;
    if processed.streams.is_empty() {
        return Err(MediaResolveError::invalid_request(
            "media processing produced no playable streams",
        ));
    }
    Ok(processed)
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

fn parse_payload(message: &CastMessage) -> Option<serde_json::Value> {
    let text = message.payload_utf8.as_deref()?;
    serde_json::from_str(text).ok()
}

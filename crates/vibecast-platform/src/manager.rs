//! The per-player orchestrator.
//!
//! The [`PlayerManager`] consumes [`PlayerEvent`]s from the shared player bridge
//! and, for each player that registers, spins up a dedicated Cast receiver with
//! its own identity (`<name> [vibecast]`), stable installation-scoped device id,
//! dynamically-assigned ports, and the player's reported capabilities. When a
//! player disconnects its receiver is torn down (ephemeral lifecycle). The
//! manager also owns the single certificate-rotation loop, hot-swapping every
//! live receiver on rotation.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use vibecast_bridge::{PlayerBridge, PlayerEvent, PlayerRegistration, MAX_WS_CONNECTIONS};
use vibecast_cast::AuthMaterial;
use vibecast_core::{AppRegistry, DeviceIdentity, MediaPipeline};
use vibecast_discovery::{DeviceCapabilities, EurekaIdentity};
use vibecast_messages::Volume;
use vibecast_player_api::protocol::MAX_PLAYER_LABEL_LEN;
use vibecast_player_api::{Player, PlayerCapabilitiesPayload, PlayerReport, SinkKindPayload};
use vibecast_receiver::{
    spawn as spawn_receiver, ReceiverParams, RunningReceiver as ReceiverInstance,
};
use vibecast_sdk::{
    DrmCapability, DrmSecurityLevel, DrmSystem, Platform, PlayerCapabilities, Resolution, SinkKind,
};
use vibecast_security::{
    server_config_for_bundle, CertResolver, CertificateBundle, SecurityError,
    ROTATE_BEFORE_EXPIRY_SECS,
};
use vibecast_settings::PlayerSettings;

use crate::{
    detect_local_ip, error_chain, CastDeviceCapabilities, IdentityProvider, PlatformError,
};

/// `CertificateStore` replaces a certificate this long before it expires, so checks
/// must be closer together than that.
const MAX_ROTATION_POLL_SECS: f64 = ROTATE_BEFORE_EXPIRY_SECS as f64 / 2.0;
/// How many cookie jars are kept before those of absent players are dropped.
const MAX_COOKIE_JARS: usize = 256;

const CANCELLED: &str = "registration superseded or disconnected during startup";

/// Limit for receivers of WebSocket players that are starting, live or stopping. The
/// bridge limits open sockets to as many, but a client can close its socket and open
/// another long before the receiver of the first is gone.
const MAX_WS_RECEIVERS: usize = MAX_WS_CONNECTIONS;

/// Facts about a player's receiver, reported to a frontend that owns discovery
/// (e.g. Android `NsdManager`) so it can advertise the service per player.
pub struct PlayerStarted {
    /// The player's stable id (from its registration).
    pub player_id: String,
    /// The advertised friendly name (`<reported name> [vibecast]`).
    pub name: String,
    /// mDNS service instance label.
    pub instance_name: String,
    /// CastV2 TLS port bound for this player's receiver.
    pub cast_port: u16,
    /// Eureka HTTP port bound for this player's receiver.
    pub eureka_http_port: u16,
    /// Cast TXT record key/value pairs.
    pub txt: Vec<(String, String)>,
    /// App-ID labels to register as DNS-SD subtypes (`_<label>._sub`).
    pub mdns_subtypes: Vec<String>,
}

/// Per-player lifecycle callbacks for a frontend that owns discovery
/// registration. Desktop advertises from Rust and can ignore these.
///
/// They run on the loop that serves all players, so return quickly.
pub trait PlayerObserver: Send + Sync {
    /// A player's receiver started and (unless Rust advertises) needs registering.
    fn on_player_started(&self, _started: PlayerStarted) {}
    /// A player's receiver stopped and should be unregistered.
    fn on_player_stopped(&self, _player_id: &str) {}
    /// A failure after startup that the server survives: a player's receiver did
    /// not start, or certificate rotation failed (each cause is reported once until
    /// rotation works again, at most eight).
    fn on_error(&self, _message: &str) {}
}

/// Optional hook that wraps a WebSocket player's command sink and report
/// stream before its Cast receiver starts (e.g. external volume mirroring).
///
/// Methods run on the player manager loop that serves all players, so return
/// quickly and do not block.
pub trait PlayerDecorator: Send + Sync {
    /// Optionally decorate a newly accepted WebSocket player's command sink and
    /// report stream.
    ///
    /// Called only for accepted WebSocket registrations (never for in-process
    /// sinks or stale/superseded registrations). If the player reconnects,
    /// `decorate` is called for the new registration before the old receiver
    /// finishes retiring.
    fn decorate(
        &self,
        registration: &PlayerRegistration,
        player: Arc<dyn Player>,
        reports: mpsc::Receiver<PlayerReport>,
    ) -> (Arc<dyn Player>, mpsc::Receiver<PlayerReport>);

    /// Called after a WebSocket player's receiver finishes retiring or its
    /// spawn fails, when no active receiver, pending spawn, or retiring
    /// receiver remains for `player_id`.
    ///
    /// Treat unknown ids as no-ops (for example, if `decorate` ignored
    /// `player_id` and stored no state for it).
    fn on_player_disconnected(&self, _player_id: &str) {}
}

/// Eureka identity fields shared across every per-player receiver.
pub(crate) struct EurekaConfig {
    pub manufacturer: String,
    pub locale: String,
    pub country_code: String,
    pub build_version: String,
    pub build_revision: String,
    pub capabilities: DeviceCapabilities,
}

/// Everything the manager needs to compose per-player receivers.
pub(crate) struct ManagerConfig {
    pub bridge: Arc<PlayerBridge>,
    pub registry: AppRegistry,
    pub installation_id: uuid::Uuid,
    pub http_timeout: Duration,
    pub data_dir: PathBuf,
    pub model: String,
    pub volume: Volume,
    pub user_agent: String,
    pub cast_device_capabilities: CastDeviceCapabilities,
    pub pipeline: MediaPipeline,
    pub resolver: Arc<CertResolver>,
    pub identity_provider: Arc<dyn IdentityProvider>,
    /// Device-auth CRLs newer than the one in the bundle.
    pub crl_updates: mpsc::Receiver<Vec<u8>>,
    pub bind_host: String,
    /// Reported LAN IP; `None` detects it for each new receiver.
    pub local_ip: Option<String>,
    pub eureka: EurekaConfig,
    pub advertise_mdns: bool,
    pub allow_loopback_proxy: bool,
    pub cert_rotation_poll: f64,
    pub observer: Option<Arc<dyn PlayerObserver>>,
    pub player_decorator: Option<Arc<dyn PlayerDecorator>>,
}

/// Lifecycle control requests from in-process [`crate::SinkHandle`]s.
pub(crate) enum InProcControl {
    Register {
        registration: Box<PlayerRegistration>,
        player: Arc<dyn Player>,
        reports: mpsc::Receiver<PlayerReport>,
        settings: PlayerSettings,
        epoch: u64,
        ws_watermark: u64,
        ack: oneshot::Sender<Result<(), crate::PlatformError>>,
    },
    Disconnect {
        player_id: String,
        epoch: u64,
        ack: Option<oneshot::Sender<()>>,
    },
}

/// A live per-player receiver tagged with the epoch of the connection that
/// spawned it. The epoch lets a stale/duplicate connection's `Disconnected`
/// (two browser tabs, or an overlapping reconnect) be ignored so it can't tear
/// down the newer receiver that replaced it.
struct TrackedReceiver {
    epoch: u64,
    inproc: bool,
    receiver: SlottedReceiver,
}

/// A receiver and its share of [`MAX_WS_RECEIVERS`], which in-process sinks do not
/// need. The share is returned once the receiver has shut down.
struct SlottedReceiver {
    instance: ReceiverInstance,
    _slot: Option<OwnedSemaphorePermit>,
}

struct RetireResult {
    player_id: String,
    epoch: u64,
    release_inproc: bool,
    notify_observer: bool,
    acks: Vec<oneshot::Sender<()>>,
    done_tx: Option<watch::Sender<bool>>,
}

/// Coordinates cancellation of a queued spawn against entering `spawn_receiver`
/// so superseded waiting spawns exit immediately without chaining on `player_barrier`.
const SPAWN_WAITING: u8 = 0;
const SPAWN_STARTING: u8 = 1;
const SPAWN_CANCELLED: u8 = 2;

struct PendingSpawn {
    spawn_id: u64,
    epoch: u64,
    is_inproc: bool,
    cancel: CancellationToken,
    start_state: Arc<AtomicU8>,
    prev_barrier: Option<watch::Receiver<bool>>,
    disconnect_acks: Vec<oneshot::Sender<()>>,
    done_tx: Option<watch::Sender<bool>>,
}

struct SpawnOutcome {
    player_id: String,
    spawn_id: u64,
    epoch: u64,
    is_inproc: bool,
    friendly_name: String,
    bundle_generation: u64,
    inproc_ack: Option<oneshot::Sender<Result<(), PlatformError>>>,
    result: Result<SlottedReceiver, PlatformError>,
}

/// Sends its result when dropped, so also after a panic.
struct RetirePanicGuard {
    tx: mpsc::UnboundedSender<RetireResult>,
    result: Option<RetireResult>,
}

impl Drop for RetirePanicGuard {
    fn drop(&mut self) {
        if let Some(res) = self.result.take() {
            let _ = self.tx.send(res);
        }
    }
}

/// Sends its outcome when dropped, so also after a panic.
struct SpawnPanicGuard {
    tx: mpsc::UnboundedSender<SpawnOutcome>,
    outcome: Option<SpawnOutcome>,
}

impl Drop for SpawnPanicGuard {
    fn drop(&mut self) {
        if let Some(outcome) = self.outcome.take() {
            let _ = self.tx.send(outcome);
        }
    }
}

type RefreshOutput = Result<Option<CertificateBundle>, PlatformError>;

/// The time between rotation checks for the configured seconds.
fn rotation_poll(configured_secs: f64) -> Duration {
    if !configured_secs.is_finite() || configured_secs < 1.0 {
        tracing::warn!(
            configured_secs,
            default_secs = 60.0,
            "invalid network.cert_rotation_poll; using default"
        );
        return Duration::from_secs(60);
    }
    if configured_secs > MAX_ROTATION_POLL_SECS {
        tracing::warn!(
            configured_secs,
            max_secs = MAX_ROTATION_POLL_SECS,
            "clamping network.cert_rotation_poll to its maximum"
        );
    }
    Duration::from_secs_f64(configured_secs.min(MAX_ROTATION_POLL_SECS))
}
const MAX_REPORTED_FAILURES: usize = 8;

struct RotationState {
    retry_backoff_secs: Option<u64>,
    retry_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    refresh_task: Option<JoinHandle<RefreshOutput>>,
    refresh_queued: bool,
    /// The failures reported since rotation last worked.
    reported: Vec<String>,
}

impl RotationState {
    fn new() -> Self {
        Self {
            retry_backoff_secs: None,
            retry_sleep: None,
            refresh_task: None,
            refresh_queued: false,
            reported: Vec::new(),
        }
    }

    fn arm_backoff(&mut self) {
        let next = self
            .retry_backoff_secs
            .map_or(1, |prev| prev.saturating_mul(2).min(30));
        self.retry_backoff_secs = Some(next);
        self.retry_sleep = Some(Box::pin(tokio::time::sleep(Duration::from_secs(next))));
    }

    fn clear_backoff(&mut self) {
        self.retry_backoff_secs = None;
        self.retry_sleep = None;
        self.reported.clear();
    }

    fn spawn_refresh(&mut self, manager: &PlayerManager) {
        let provider = manager.config.identity_provider.clone();
        self.refresh_task = Some(tokio::spawn(async move { provider.refresh().await }));
    }

    fn apply_or_retry(&mut self, manager: &mut PlayerManager, bundle: CertificateBundle) {
        match manager.apply_rotated_bundle(&bundle) {
            Ok(()) => self.clear_backoff(),
            Err(error) => {
                manager.pending_rotation = Some(bundle);
                self.retry_later(manager, "applying the rotated certificate failed", &error);
            }
        }
    }

    fn retry_later(
        &mut self,
        manager: &PlayerManager,
        what: &str,
        error: &(dyn std::error::Error + 'static),
    ) {
        let failure = format!("{what}: {}", error_chain(error));
        // A persistent error repeats until restart, so report each distinct message
        // once, capped at `MAX_REPORTED_FAILURES`.
        if self.reported.len() >= MAX_REPORTED_FAILURES || self.reported.contains(&failure) {
            tracing::debug!("{failure}");
        } else {
            tracing::error!("{failure}");
            manager.report_error(&failure);
            self.reported.push(failure);
        }
        self.arm_backoff();
    }

    /// A sender's challenge showed that the identity may be out of date. Senders can
    /// cause this at will, so it must not cut a backoff short.
    fn on_notice(&mut self, manager: &mut PlayerManager) {
        if self.retry_sleep.is_none() {
            self.trigger(manager, true);
        } else if self.refresh_task.is_some() {
            // It may have read the old identity already.
            self.refresh_queued = true;
        }
    }

    fn trigger(&mut self, manager: &mut PlayerManager, queue_if_busy: bool) {
        if let Some(bundle) = manager.pending_rotation.take() {
            self.apply_or_retry(manager, bundle);
        }
        // Always refresh even when an older bundle failed to apply so newer
        // valid bundles from the provider can supersede a broken pending bundle.
        if self.refresh_task.is_none() {
            self.spawn_refresh(manager);
        } else if queue_if_busy {
            self.refresh_queued = true;
        }
    }

    fn on_refresh_done(
        &mut self,
        manager: &mut PlayerManager,
        res: Result<RefreshOutput, tokio::task::JoinError>,
    ) {
        self.refresh_task = None;
        match res {
            Ok(Ok(Some(bundle))) => {
                manager.pending_rotation = None;
                self.apply_or_retry(manager, bundle);
            }
            Ok(Ok(None)) => {
                if manager.pending_rotation.is_none() {
                    self.clear_backoff();
                }
            }
            Ok(Err(error)) => {
                self.retry_later(manager, "certificate rotation check failed", &error);
            }
            Err(join_err) => {
                self.retry_later(manager, "certificate rotation task failed", &join_err);
            }
        }
        if std::mem::take(&mut self.refresh_queued) && self.retry_sleep.is_none() {
            self.spawn_refresh(manager);
        }
    }
}

pub(crate) struct PlayerManager {
    config: ManagerConfig,
    bundle: CertificateBundle,
    latest_tls_config: Option<Arc<ServerConfig>>,
    bundle_generation: u64,
    fetched_crl: Option<Vec<u8>>,
    pending_rotation: Option<CertificateBundle>,
    receivers: HashMap<String, TrackedReceiver>,
    pending_spawns: HashMap<String, PendingSpawn>,
    superseded_spawns: HashMap<u64, PendingSpawn>,
    active_spawns: usize,
    ws_slots: Arc<Semaphore>,
    next_spawn_id: u64,
    last_ws_epoch: HashMap<String, u64>,
    /// In-process sink ids waiting for `events` to drain before forgetting `last_ws_epoch`.
    deferred_forget: HashSet<String>,
    /// Player ids that received `PlayerDecorator::decorate` and still await `on_player_disconnected`.
    decorated_players: HashSet<String>,
    /// App sign-in cookies per player id, kept across reconnects.
    cookie_jars: HashMap<String, Arc<reqwest::cookie::Jar>>,
    retiring_players: HashMap<String, usize>,
    player_barrier: HashMap<String, watch::Receiver<bool>>,
    retire_tx: mpsc::UnboundedSender<RetireResult>,
    retire_rx: mpsc::UnboundedReceiver<RetireResult>,
    spawn_tx: mpsc::UnboundedSender<SpawnOutcome>,
    spawn_rx: mpsc::UnboundedReceiver<SpawnOutcome>,
}

impl PlayerManager {
    pub(crate) fn new(config: ManagerConfig, bundle: CertificateBundle) -> Self {
        let latest_tls_config = server_config_for_bundle(&bundle).ok().map(Arc::new);
        let (retire_tx, retire_rx) = mpsc::unbounded_channel();
        let (spawn_tx, spawn_rx) = mpsc::unbounded_channel();
        Self {
            config,
            bundle,
            latest_tls_config,
            bundle_generation: 0,
            fetched_crl: None,
            pending_rotation: None,
            receivers: HashMap::new(),
            pending_spawns: HashMap::new(),
            superseded_spawns: HashMap::new(),
            active_spawns: 0,
            ws_slots: Arc::new(Semaphore::new(MAX_WS_RECEIVERS)),
            next_spawn_id: 1,
            last_ws_epoch: HashMap::new(),
            deferred_forget: HashSet::new(),
            decorated_players: HashSet::new(),
            cookie_jars: HashMap::new(),
            retiring_players: HashMap::new(),
            player_barrier: HashMap::new(),
            retire_tx,
            retire_rx,
            spawn_tx,
            spawn_rx,
        }
    }

    fn report_error(&self, message: &str) {
        if let Some(observer) = &self.config.observer {
            observer.on_error(message);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_retire_instance(
        &mut self,
        player_id: String,
        epoch: u64,
        release_inproc: bool,
        notify_observer: bool,
        acks: Vec<oneshot::Sender<()>>,
        wait_prev: Option<watch::Receiver<bool>>,
        reuse_done_tx: Option<watch::Sender<bool>>,
        receiver: SlottedReceiver,
    ) {
        let done_tx = match reuse_done_tx {
            Some(tx) => tx,
            None => {
                let (tx, rx) = watch::channel(false);
                self.player_barrier.insert(player_id.clone(), rx);
                tx
            }
        };
        *self.retiring_players.entry(player_id.clone()).or_default() += 1;
        let tx = self.retire_tx.clone();
        tokio::spawn(async move {
            let guard = RetirePanicGuard {
                tx,
                result: Some(RetireResult {
                    player_id,
                    epoch,
                    release_inproc,
                    notify_observer,
                    acks,
                    done_tx: Some(done_tx),
                }),
            };
            wait_done(wait_prev).await;
            receiver.instance.shutdown().await;
            drop(receiver._slot);
            drop(guard);
        });
    }

    fn spawn_retire(
        &mut self,
        player_id: String,
        tracked: TrackedReceiver,
        ack: Option<oneshot::Sender<()>>,
    ) {
        let wait_prev = self.player_barrier.get(&player_id).cloned();
        let acks = ack.into_iter().collect();
        self.spawn_retire_instance(
            player_id,
            tracked.epoch,
            tracked.inproc,
            true,
            acks,
            wait_prev,
            None,
            tracked.receiver,
        );
    }

    /// Run the manager loop until `shutdown` is cancelled, then tear down all
    /// receivers.
    pub(crate) async fn run(
        mut self,
        mut events: mpsc::Receiver<PlayerEvent>,
        mut inproc: mpsc::UnboundedReceiver<InProcControl>,
        shutdown: CancellationToken,
    ) {
        let period = rotation_poll(self.config.cert_rotation_poll);
        let mut ticker = tokio::time::interval(period);
        ticker.tick().await; // consume the immediate first tick
        let rotation_notify = self.config.identity_provider.rotation_notify();
        let mut rot = RotationState::new();
        let mut inproc_open = true;

        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    rot.trigger(&mut self, false);
                }
                () = wait_rotation(rotation_notify.as_deref()) => {
                    rot.on_notice(&mut self);
                }
                () = wait_retry(rot.retry_sleep.as_mut()), if rot.retry_sleep.is_some() => {
                    rot.retry_sleep = None;
                    rot.trigger(&mut self, false);
                }
                refresh_res = wait_refresh(rot.refresh_task.as_mut()), if rot.refresh_task.is_some() => {
                    rot.on_refresh_done(&mut self, refresh_res);
                }
                Some(crl) = self.config.crl_updates.recv() => {
                    self.apply_fetched_crl(crl);
                }
                Some(res) = self.retire_rx.recv() => {
                    self.on_retired(res, !events.is_empty());
                }
                Some(outcome) = self.spawn_rx.recv() => {
                    self.on_spawn_done(outcome, !events.is_empty());
                }
                event = events.recv() => match event {
                    Some(PlayerEvent::Registered {
                        registration,
                        player,
                        reports,
                        settings,
                        epoch,
                    }) => {
                        self.start_registration(
                            false,
                            epoch,
                            0,
                            *registration,
                            player,
                            reports,
                            settings,
                            None,
                        );
                    }
                    Some(PlayerEvent::Disconnected { player_id, epoch }) => {
                        self.on_disconnected(&player_id, epoch, None);
                    }
                    None => break,
                },
                ctrl = inproc.recv(), if inproc_open => match ctrl {
                    Some(InProcControl::Register {
                        registration,
                        player,
                        reports,
                        settings,
                        epoch,
                        ws_watermark,
                        ack,
                    }) => {
                        if ack.is_closed() {
                            self.config.bridge.release_inproc_player(&registration.player_id, epoch);
                            continue;
                        }
                        self.start_registration(
                            true,
                            epoch,
                            ws_watermark,
                            *registration,
                            player,
                            reports,
                            settings,
                            Some(ack),
                        );
                    }
                    Some(InProcControl::Disconnect {
                        player_id,
                        epoch,
                        ack,
                    }) => {
                        self.on_disconnected(&player_id, epoch, ack);
                    }
                    None => {
                        inproc_open = false;
                    }
                },
            }
            if events.is_empty() && !self.deferred_forget.is_empty() {
                let ids: Vec<String> = self.deferred_forget.drain().collect();
                for id in ids {
                    self.forget_player_if_idle(&id);
                }
            }
        }

        if let Some(task) = rot.refresh_task.take() {
            task.abort();
        }
        for spawn in self
            .pending_spawns
            .values()
            .chain(self.superseded_spawns.values())
        {
            spawn.cancel.cancel();
        }
        // Together with those already stopping: `RunningReceiver::shutdown` allows
        // little more time than one receiver may take.
        for (player_id, tracked) in std::mem::take(&mut self.receivers) {
            self.spawn_retire(player_id, tracked, None);
        }
        while self.active_spawns > 0 || !self.retiring_players.is_empty() {
            tokio::select! {
                Some(mut outcome) = self.spawn_rx.recv() => {
                    if let Some(ack) = outcome.inproc_ack.take() {
                        let _ = ack.send(Err(PlatformError::Stopped));
                    }
                    self.on_spawn_done(outcome, false);
                }
                Some(res) = self.retire_rx.recv() => {
                    self.on_retired(res, !events.is_empty());
                }
            }
        }
    }

    fn can_accept_registration(
        receivers: &HashMap<String, TrackedReceiver>,
        pending_spawns: &HashMap<String, PendingSpawn>,
        last_ws_epoch: &HashMap<String, u64>,
        player_id: &str,
        is_inproc: bool,
        epoch: u64,
    ) -> bool {
        if receivers
            .get(player_id)
            .is_some_and(|t| t.inproc || t.epoch >= epoch)
        {
            return false;
        }
        if pending_spawns
            .get(player_id)
            .is_some_and(|p| !p.cancel.is_cancelled() && (p.is_inproc || p.epoch >= epoch))
        {
            return false;
        }
        if is_inproc {
            return true;
        }
        last_ws_epoch
            .get(player_id)
            .is_none_or(|&prev| epoch > prev)
    }

    #[allow(clippy::too_many_arguments)]
    fn start_registration(
        &mut self,
        is_inproc: bool,
        epoch: u64,
        ws_watermark: u64,
        registration: PlayerRegistration,
        player: Arc<dyn Player>,
        reports: mpsc::Receiver<PlayerReport>,
        settings: PlayerSettings,
        inproc_ack: Option<oneshot::Sender<Result<(), PlatformError>>>,
    ) {
        let player_id = registration.player_id.clone();

        if !Self::can_accept_registration(
            &self.receivers,
            &self.pending_spawns,
            &self.last_ws_epoch,
            &player_id,
            is_inproc,
            epoch,
        ) {
            tracing::warn!(
                player_id = %player_id,
                is_inproc,
                epoch,
                "ignoring stale or superseded player registration"
            );
            if is_inproc {
                self.config.bridge.release_inproc_player(&player_id, epoch);
            }
            if let Some(ack) = inproc_ack {
                let _ = ack.send(Err(PlatformError::InvalidRegistration(
                    "registration superseded by newer or in-process sink",
                )));
            }
            return;
        }
        if is_inproc {
            self.last_ws_epoch
                .entry(player_id.clone())
                .and_modify(|prev| *prev = (*prev).max(ws_watermark))
                .or_insert(ws_watermark);
        } else {
            self.last_ws_epoch.insert(player_id.clone(), epoch);
        }

        // If replacing an in-flight spawn for the same player, supersede it. If it
        // has not entered `spawn_receiver`, inherit its `prev_barrier` so cancelled
        // waiting spawns never build a serial chain on `player_barrier`.
        let mut inherited_barrier = None;
        if let Some(old) = self.pending_spawns.remove(&player_id) {
            old.cancel.cancel();
            if old
                .start_state
                .compare_exchange(
                    SPAWN_WAITING,
                    SPAWN_CANCELLED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                inherited_barrier = Some(old.prev_barrier.clone());
            }
            self.superseded_spawns.insert(old.spawn_id, old);
        }

        // Reconnect / duplicate WS id: retire the previous live receiver
        // asynchronously without stalling unrelated players on the mailbox.
        if let Some(existing) = self.receivers.remove(&player_id) {
            self.spawn_retire(player_id.clone(), existing, None);
            inherited_barrier = None;
        }

        let wait_prev =
            inherited_barrier.unwrap_or_else(|| self.player_barrier.get(&player_id).cloned());
        let (done_tx, done_rx) = watch::channel(false);
        self.player_barrier.insert(player_id.clone(), done_rx);

        let spawn_id = self.next_spawn_id;
        self.next_spawn_id = self.next_spawn_id.wrapping_add(1);
        self.active_spawns += 1;
        let cancel = CancellationToken::new();
        let start_state = Arc::new(AtomicU8::new(SPAWN_WAITING));
        self.pending_spawns.insert(
            player_id.clone(),
            PendingSpawn {
                spawn_id,
                epoch,
                is_inproc,
                cancel: cancel.clone(),
                start_state: start_state.clone(),
                prev_barrier: wait_prev.clone(),
                disconnect_acks: Vec::new(),
                done_tx: Some(done_tx),
            },
        );

        let device_id = player_device_id(&self.config.installation_id, &player_id);
        let friendly_name = friendly_name(&registration.name);
        let (player, reports) = match (!is_inproc)
            .then_some(self.config.player_decorator.as_ref())
            .flatten()
        {
            Some(decorator) => {
                self.decorated_players.insert(player_id.clone());
                decorator.decorate(&registration, player, reports)
            }
            None => (player, reports),
        };
        let capabilities = player_capabilities(registration.kind, registration.capabilities);
        let supports_video = capabilities.supports_video();
        let model = registration
            .model
            .unwrap_or_else(|| self.config.model.clone());
        let eureka_identity =
            self.eureka_identity(&friendly_name, &model, &device_id, supports_video);
        let mut header_caps = self.config.cast_device_capabilities.clone();
        header_caps.display_supported = supports_video;
        let cast_device_capabilities = header_caps.header_value();
        let bundle_generation = self.bundle_generation;

        let jar = self.cookie_jar(&player_id);
        let http = crate::build_http_client(&self.config.user_agent, self.config.http_timeout, jar);

        let params = http.map(|http| ReceiverParams {
            identity: DeviceIdentity::new(friendly_name.clone(), model, device_id),
            eureka_identity,
            registry: self.config.registry.clone(),
            player,
            proxy: self.config.bridge.clone(),
            reports,
            http,
            http_timeout: self.config.http_timeout,
            data_dir: self.config.data_dir.clone(),
            allow_loopback_proxy: self.config.allow_loopback_proxy,
            volume: self.config.volume.clone(),
            user_agent: self.config.user_agent.clone(),
            cast_device_capabilities,
            capabilities,
            pipeline: self.config.pipeline.clone(),
            player_settings: settings,
            resolver: self.config.resolver.clone(),
            bundle: self.bundle.clone(),
            crl: self.crl(),
            signer: self.config.identity_provider.signer(),
            bind_host: self.config.bind_host.clone(),
            // Dynamic ports: each per-player receiver binds OS-assigned ports.
            cast_port: 0,
            eureka_http_port: 0,
            eureka_https_port: 0,
            advertise_mdns: self.config.advertise_mdns,
        });

        let spawn_tx = self.spawn_tx.clone();
        let ws_slots = (!is_inproc).then(|| self.ws_slots.clone());
        tokio::spawn(async move {
            let mut guard = SpawnPanicGuard {
                tx: spawn_tx,
                outcome: Some(SpawnOutcome {
                    player_id,
                    spawn_id,
                    epoch,
                    is_inproc,
                    friendly_name,
                    bundle_generation,
                    inproc_ack,
                    result: Err(PlatformError::StartAborted),
                }),
            };
            let may_start = async {
                wait_done(wait_prev.clone()).await;
                match ws_slots {
                    Some(slots) => slots.acquire_owned().await.ok(),
                    None => None,
                }
            };
            let slot = tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                slot = may_start => Some(slot),
            };
            let committed = slot.is_some()
                && start_state
                    .compare_exchange(
                        SPAWN_WAITING,
                        SPAWN_STARTING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok();
            let result = if committed {
                match params {
                    Ok(params) => spawn_receiver(params)
                        .await
                        .map(|instance| SlottedReceiver {
                            instance,
                            _slot: slot.flatten(),
                        })
                        .map_err(PlatformError::from),
                    Err(error) => Err(error),
                }
            } else {
                drop(params);
                drop(slot);
                Err(PlatformError::InvalidRegistration(CANCELLED))
            };
            if let Some(outcome) = guard.outcome.as_mut() {
                outcome.result = result;
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn cleanup_failed_spawn(
        &mut self,
        player_id: &str,
        epoch: u64,
        is_inproc: bool,
        error: PlatformError,
        inproc_ack: Option<oneshot::Sender<Result<(), PlatformError>>>,
        disconnect_acks: Vec<oneshot::Sender<()>>,
        done_tx: Option<watch::Sender<bool>>,
        defer_inproc_forget: bool,
    ) {
        if is_inproc {
            self.config.bridge.release_inproc_player(player_id, epoch);
        }
        if let Some(ack) = inproc_ack {
            let _ = ack.send(Err(error));
        }
        for ack in disconnect_acks {
            let _ = ack.send(());
        }
        if let Some(tx) = done_tx {
            let _ = tx.send(true);
        }
        self.notify_decorator_if_disconnected(player_id);
        self.forget_or_defer(player_id, is_inproc, defer_inproc_forget);
    }

    fn notify_decorator_if_disconnected(&mut self, player_id: &str) {
        if !self.receivers.contains_key(player_id)
            && !self.pending_spawns.contains_key(player_id)
            && !self.retiring_players.contains_key(player_id)
            && self.decorated_players.remove(player_id)
        {
            if let Some(decorator) = &self.config.player_decorator {
                decorator.on_player_disconnected(player_id);
            }
        }
    }

    fn forget_or_defer(&mut self, player_id: &str, is_inproc: bool, defer_inproc_forget: bool) {
        if is_inproc && defer_inproc_forget {
            // Keep `last_ws_epoch` until queued WebSocket events drain so a
            // pre-watermark `Registered` event cannot revive after sink release.
            self.deferred_forget.insert(player_id.to_string());
        } else {
            self.forget_player_if_idle(player_id);
        }
    }

    fn on_retired(&mut self, res: RetireResult, defer_inproc_forget: bool) {
        let player_id = res.player_id.clone();
        let release_inproc = res.release_inproc;
        finish_retire(
            &self.config.bridge,
            self.config.observer.as_ref(),
            &mut self.retiring_players,
            res,
        );
        self.notify_decorator_if_disconnected(&player_id);
        self.forget_or_defer(&player_id, release_inproc, defer_inproc_forget);
    }

    /// Drop the bookkeeping of a player that has no receiver, so that clients
    /// cannot grow it by making up ids.
    ///
    /// A `Registered` event older than the forgotten epoch may still arrive. It is
    /// safe to accept: its own `Disconnected` follows it.
    fn forget_player_if_idle(&mut self, player_id: &str) {
        if !self.receivers.contains_key(player_id)
            && !self.pending_spawns.contains_key(player_id)
            && !self.retiring_players.contains_key(player_id)
            && self
                .player_barrier
                .get(player_id)
                .is_none_or(|done| *done.borrow())
        {
            self.player_barrier.remove(player_id);
            self.last_ws_epoch.remove(player_id);
        }
    }

    fn on_spawn_done(&mut self, outcome: SpawnOutcome, defer_inproc_forget: bool) {
        self.active_spawns = self.active_spawns.saturating_sub(1);
        let SpawnOutcome {
            player_id,
            spawn_id,
            epoch,
            is_inproc,
            friendly_name,
            bundle_generation,
            inproc_ack,
            result,
        } = outcome;

        let entry = match self.pending_spawns.get(&player_id) {
            Some(entry) if entry.spawn_id == spawn_id => self.pending_spawns.remove(&player_id),
            _ => self.superseded_spawns.remove(&spawn_id),
        };
        let (was_cancelled, disconnect_acks, mut done_tx) = match entry {
            Some(mut e) => (
                e.cancel.is_cancelled(),
                std::mem::take(&mut e.disconnect_acks),
                e.done_tx.take(),
            ),
            None => (true, Vec::new(), None),
        };

        if was_cancelled {
            match result {
                Ok(receiver) => {
                    if let Some(ack) = inproc_ack {
                        let _ = ack.send(Err(PlatformError::InvalidRegistration(CANCELLED)));
                    }
                    self.spawn_retire_instance(
                        player_id,
                        epoch,
                        is_inproc,
                        false,
                        disconnect_acks,
                        None,
                        done_tx.take(),
                        receiver,
                    );
                }
                Err(error) => {
                    self.cleanup_failed_spawn(
                        &player_id,
                        epoch,
                        is_inproc,
                        error,
                        inproc_ack,
                        disconnect_acks,
                        done_tx,
                        defer_inproc_forget,
                    );
                }
            }
            return;
        }

        let receiver = match result {
            Ok(receiver) => receiver,
            Err(error) => {
                let cause = error_chain(&error);
                tracing::error!(player_id = %player_id, name = %friendly_name, error = %cause, "failed to start receiver for player");
                self.report_error(&format!("{friendly_name} could not start: {cause}"));
                self.cleanup_failed_spawn(
                    &player_id,
                    epoch,
                    is_inproc,
                    error,
                    inproc_ack,
                    disconnect_acks,
                    done_tx,
                    defer_inproc_forget,
                );
                return;
            }
        };

        // Sync any certificate or CRL change that happened while spawn was in flight.
        if bundle_generation != self.bundle_generation {
            self.push_auth(&receiver.instance);
        }

        tracing::info!(
            player_id = %player_id,
            name = %friendly_name,
            cast_port = receiver.instance.cast_port,
            eureka_http_port = receiver.instance.eureka_http_port,
            instance = %receiver.instance.instance_name,
            "started receiver for player"
        );

        if let Some(observer) = &self.config.observer {
            observer.on_player_started(PlayerStarted {
                player_id: player_id.clone(),
                name: friendly_name,
                instance_name: receiver.instance.instance_name.clone(),
                cast_port: receiver.instance.cast_port,
                eureka_http_port: receiver.instance.eureka_http_port,
                txt: receiver.instance.txt.clone(),
                mdns_subtypes: receiver.instance.mdns_subtypes.clone(),
            });
        }

        self.receivers.insert(
            player_id.clone(),
            TrackedReceiver {
                epoch,
                inproc: is_inproc,
                receiver,
            },
        );
        if let Some(tx) = done_tx {
            let _ = tx.send(true);
        }
        if let Some(ack) = inproc_ack {
            if ack.send(Ok(())).is_err() {
                // Caller cancelled right as registration finished: roll back immediately.
                self.on_disconnected(&player_id, epoch, None);
            }
        }
    }

    fn on_disconnected(&mut self, player_id: &str, epoch: u64, ack: Option<oneshot::Sender<()>>) {
        if let Some(pending) = self.pending_spawns.get_mut(player_id) {
            if !pending.cancel.is_cancelled() && pending.epoch == epoch {
                pending.cancel.cancel();
                let prev = if pending
                    .start_state
                    .compare_exchange(
                        SPAWN_WAITING,
                        SPAWN_CANCELLED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    pending.prev_barrier.clone()
                } else {
                    None
                };
                if let Some(tx) = ack {
                    pending.disconnect_acks.push(tx);
                }
                if let Some(prev) = prev {
                    self.player_barrier.insert(player_id.to_string(), prev);
                }
                return;
            }
        }
        // A stale/duplicate connection's disconnect must not tear down a newer
        // receiver that already replaced it: only remove when the epoch matches
        // the currently-tracked connection.
        if self.receivers.get(player_id).map(|t| t.epoch) != Some(epoch) {
            self.config.bridge.release_inproc_player(player_id, epoch);
            if let Some(tx) = ack {
                let _ = tx.send(());
            }
            return;
        }
        if let Some(tracked) = self.receivers.remove(player_id) {
            tracing::info!(player_id = %player_id, "stopping receiver for player");
            self.spawn_retire(player_id.to_string(), tracked, ack);
        }
    }

    fn apply_rotated_bundle(&mut self, rotated: &CertificateBundle) -> Result<(), SecurityError> {
        let tls_config = Arc::new(server_config_for_bundle(rotated)?);
        self.config.resolver.update(rotated)?;
        // New receivers registered after this point use the rotated bundle.
        self.bundle = rotated.clone();
        self.latest_tls_config = Some(tls_config);
        self.push_auth_to_all();
        tracing::info!("applied new certificate or CRL");
        Ok(())
    }

    fn apply_fetched_crl(&mut self, crl: Vec<u8>) {
        let changed = self.crl().as_ref() != Some(&crl);
        self.fetched_crl = Some(crl);
        if changed {
            self.push_auth_to_all();
        }
    }

    fn crl(&self) -> Option<Vec<u8>> {
        self.fetched_crl.clone().or_else(|| self.bundle.crl.clone())
    }

    /// Give every live receiver the current auth material. Those still starting get
    /// it in [`on_spawn_done`](Self::on_spawn_done), which sees the new generation.
    fn push_auth_to_all(&mut self) {
        self.bundle_generation = self.bundle_generation.wrapping_add(1);
        for tracked in self.receivers.values() {
            self.push_auth(&tracked.receiver.instance);
        }
    }

    fn push_auth(&self, receiver: &ReceiverInstance) {
        // `None` only if the initial bundle is unusable, and then none can start.
        if let Some(tls_config) = &self.latest_tls_config {
            receiver.rotation_handle().update_auth_prevalidated(
                Arc::clone(tls_config),
                AuthMaterial {
                    bundle: self.bundle.clone(),
                    crl: self.crl(),
                    signer: self.config.identity_provider.signer(),
                },
            );
        }
    }

    /// The app cookies of `player_id`. Another player may be signed in to another
    /// account, and a reconnect must not sign this one out.
    fn cookie_jar(&mut self, player_id: &str) -> Arc<reqwest::cookie::Jar> {
        if self.cookie_jars.len() >= MAX_COOKIE_JARS && !self.cookie_jars.contains_key(player_id) {
            // A player chooses its id, so forget those that are gone.
            self.cookie_jars.retain(|_, jar| Arc::strong_count(jar) > 1);
        }
        let jar = self.cookie_jars.entry(player_id.to_string()).or_default();
        jar.clone()
    }

    fn eureka_identity(
        &self,
        friendly_name: &str,
        model: &str,
        device_id: &str,
        supports_video: bool,
    ) -> EurekaIdentity {
        let mut identity = EurekaIdentity::new(
            friendly_name.to_string(),
            model.to_string(),
            device_id.to_string(),
            self.config
                .local_ip
                .clone()
                .unwrap_or_else(|| detect_local_ip(&self.config.bind_host)),
        );
        identity.manufacturer = self.config.eureka.manufacturer.clone();
        identity.locale = self.config.eureka.locale.clone();
        identity.country_code = self.config.eureka.country_code.clone();
        identity.build_version = self.config.eureka.build_version.clone();
        identity.build_revision = self.config.eureka.build_revision.clone();
        let mut eureka_caps = self.config.eureka.capabilities.clone();
        eureka_caps.display_supported = supports_video;
        identity.capabilities = Some(eureka_caps);
        identity
    }
}

/// The advertised name. TXT records take [`MAX_PLAYER_LABEL_LEN`] bytes of it, which
/// must include the marker.
fn friendly_name(reported: &str) -> String {
    const MARKER: &str = " [vibecast]";
    let mut end = reported.len().min(MAX_PLAYER_LABEL_LEN - MARKER.len());
    while !reported.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{MARKER}", reported[..end].trim_end())
}

fn player_capabilities(
    kind: SinkKindPayload,
    payload: PlayerCapabilitiesPayload,
) -> PlayerCapabilities {
    let default = PlayerCapabilities::default();
    let sink_kind = match kind {
        SinkKindPayload::Video => SinkKind::Video,
        SinkKindPayload::Audio => SinkKind::Audio,
    };
    let (video_codecs, max_resolution, hdr_formats, frame_rates) = match sink_kind {
        SinkKind::Audio => (Vec::new(), Resolution::new(0, 0), Vec::new(), Vec::new()),
        SinkKind::Video => (
            non_empty_or(payload.video_codecs, default.video_codecs),
            payload
                .max_resolution
                .map_or(default.max_resolution, |resolution| {
                    Resolution::new(resolution.width, resolution.height)
                }),
            payload.hdr_formats,
            non_empty_or(payload.frame_rates, default.frame_rates),
        ),
    };
    PlayerCapabilities {
        sink_kind,
        platform: payload.platform.map_or(default.platform, parse_platform),
        drm: payload
            .drm
            .into_iter()
            .filter_map(|drm| {
                let system = match drm.system.as_str() {
                    "com.widevine.alpha" => DrmSystem::Widevine,
                    "com.microsoft.playready" => DrmSystem::PlayReady,
                    "org.w3.clearkey" => DrmSystem::ClearKey,
                    "com.apple.fps" | "com.apple.fps.1_0" => DrmSystem::FairPlay,
                    system => {
                        tracing::debug!(system, "ignoring an unknown DRM system");
                        return None;
                    }
                };
                let security_level = drm.security_level.as_deref().and_then(|level| match level {
                    "L1" => Some(DrmSecurityLevel::L1),
                    "L2" => Some(DrmSecurityLevel::L2),
                    "L3" => Some(DrmSecurityLevel::L3),
                    _ => None,
                });
                Some(DrmCapability::new(system, security_level))
            })
            .collect(),
        video_codecs,
        audio_codecs: non_empty_or(payload.audio_codecs, default.audio_codecs),
        containers: payload.containers,
        max_resolution,
        hdr_formats,
        frame_rates,
        subtitle_formats: payload.subtitle_formats,
        hdcp_level: payload.hdcp_level,
        playback_rate: payload.playback_rate,
    }
}

fn parse_platform(raw: String) -> Platform {
    match raw.as_str() {
        "android" => Platform::Android,
        "linux" => Platform::Linux,
        "macos" => Platform::MacOs,
        "windows" => Platform::Windows,
        "browser" => Platform::Browser,
        _ => Platform::Other(raw),
    }
}

fn non_empty_or<T>(value: Vec<T>, fallback: Vec<T>) -> Vec<T> {
    if value.is_empty() {
        fallback
    } else {
        value
    }
}

/// Wait for the player's previous receiver to be gone.
async fn wait_done(previous: Option<watch::Receiver<bool>>) {
    if let Some(mut previous) = previous {
        let _ = previous.wait_for(|done| *done).await;
    }
}

async fn wait_rotation(notify: Option<&tokio::sync::Notify>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

async fn wait_retry(sleep: Option<&mut Pin<Box<tokio::time::Sleep>>>) {
    match sleep {
        Some(delay) => delay.await,
        None => std::future::pending().await,
    }
}

async fn wait_refresh(
    task: Option<&mut JoinHandle<RefreshOutput>>,
) -> Result<RefreshOutput, tokio::task::JoinError> {
    match task {
        Some(handle) => handle.await,
        None => std::future::pending().await,
    }
}

fn finish_retire(
    bridge: &PlayerBridge,
    observer: Option<&Arc<dyn PlayerObserver>>,
    retiring_players: &mut HashMap<String, usize>,
    res: RetireResult,
) {
    if let Some(count) = retiring_players.get_mut(&res.player_id) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            retiring_players.remove(&res.player_id);
        }
    }
    if res.release_inproc {
        bridge.release_inproc_player(&res.player_id, res.epoch);
    }
    if res.notify_observer {
        if let Some(observer) = observer {
            observer.on_player_stopped(&res.player_id);
        }
    }
    for tx in res.acks {
        let _ = tx.send(());
    }
    if let Some(tx) = res.done_tx {
        let _ = tx.send(true);
    }
}

fn player_device_id(installation_id: &uuid::Uuid, player_id: &str) -> String {
    uuid::Uuid::new_v5(installation_id, player_id.as_bytes()).to_string()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::future::Future;
    use vibecast_player_api::{DrmCapabilityPayload, ResolutionPayload};

    #[test]
    fn rotation_checks_run_more_often_than_certificates_need() {
        let hour = Duration::from_secs(3600);
        assert_eq!(rotation_poll(86_400.0), hour / 2);
        assert_eq!(rotation_poll(300.0), Duration::from_secs(300));
        for invalid in [0.0, -5.0, f64::NAN, f64::INFINITY] {
            assert_eq!(rotation_poll(invalid), Duration::from_secs(60));
        }
    }

    #[test]
    fn player_device_ids_are_stable_and_installation_scoped() {
        let installation_a = uuid::Uuid::parse_str("8ae23d30-9c4a-4f7b-a0ca-e775e40472bb").unwrap();
        let installation_b = uuid::Uuid::parse_str("af67ff60-6f9b-4338-bfe2-ae77f13fe615").unwrap();

        let first = player_device_id(&installation_a, "browser-deadbeef");
        assert_eq!(first, player_device_id(&installation_a, "browser-deadbeef"));
        assert_ne!(first, player_device_id(&installation_a, "kodi-deadbeef"));
        assert_ne!(first, player_device_id(&installation_b, "browser-deadbeef"));

        let parsed = uuid::Uuid::parse_str(&first).unwrap();
        assert_eq!(parsed.get_version(), Some(uuid::Version::Sha1));
        assert_eq!(parsed.to_string(), first);
    }

    #[test]
    fn capability_payload_uses_bridge_mapping_and_fallbacks() {
        let capabilities = player_capabilities(
            SinkKindPayload::Video,
            PlayerCapabilitiesPayload {
                platform: Some("android".to_owned()),
                drm: vec![
                    DrmCapabilityPayload {
                        system: "com.widevine.alpha".to_owned(),
                        security_level: Some("L1".to_owned()),
                    },
                    DrmCapabilityPayload {
                        system: "unknown".to_owned(),
                        security_level: None,
                    },
                ],
                max_resolution: Some(ResolutionPayload {
                    width: 3840,
                    height: 2160,
                }),
                playback_rate: true,
                ..PlayerCapabilitiesPayload::default()
            },
        );

        assert_eq!(capabilities.sink_kind, SinkKind::Video);
        assert!(capabilities.supports_video());
        assert!(capabilities.playback_rate);
        assert_eq!(capabilities.platform, Platform::Android);
        assert_eq!(capabilities.drm.len(), 1);
        assert_eq!(
            capabilities.drm_level(DrmSystem::Widevine),
            Some(DrmSecurityLevel::L1)
        );
        assert_eq!(capabilities.video_codecs, ["h264", "hevc"]);
        assert_eq!(capabilities.audio_codecs, ["aac"]);
        assert_eq!(capabilities.max_resolution, Resolution::new(3840, 2160));
        assert_eq!(capabilities.frame_rates, [24, 25, 30, 50, 60]);
    }

    #[test]
    fn registration_epoch_policy_rejects_stale_and_ws_over_inproc() {
        let receivers = HashMap::new();
        let pending_spawns = HashMap::new();
        let mut last_ws_epoch = HashMap::new();

        // WS epoch 10 accepted initially.
        assert!(PlayerManager::can_accept_registration(
            &receivers,
            &pending_spawns,
            &last_ws_epoch,
            "p1",
            false,
            10
        ));
        // Claiming in-process watermark 15 rejects older WS epoch 14 even without live receiver.
        last_ws_epoch.insert("p1".to_string(), 15);
        assert!(!PlayerManager::can_accept_registration(
            &receivers,
            &pending_spawns,
            &last_ws_epoch,
            "p1",
            false,
            14
        ));
        // Newer WS epoch 16 after inproc disconnect is allowed.
        assert!(PlayerManager::can_accept_registration(
            &receivers,
            &pending_spawns,
            &last_ws_epoch,
            "p1",
            false,
            16
        ));
        // After fallback release or clean close, new in-process epoch succeeds.
        assert!(PlayerManager::can_accept_registration(
            &receivers,
            &pending_spawns,
            &last_ws_epoch,
            "p1",
            true,
            1 << 62
        ));
    }

    #[tokio::test]
    async fn retry_backoff_doubles_and_caps_at_thirty_seconds() {
        let mut rotation = RotationState::new();
        for expected in [1_u64, 2, 4, 8, 16, 30, 30] {
            rotation.arm_backoff();
            assert_eq!(rotation.retry_backoff_secs, Some(expected));
            assert!(rotation.retry_sleep.is_some());
        }
        rotation.clear_backoff();
        assert_eq!(rotation.retry_backoff_secs, None);
        assert!(rotation.retry_sleep.is_none());
    }

    #[test]
    fn audio_sink_keeps_video_codecs_empty_and_disables_video_flag() {
        let audio = player_capabilities(
            SinkKindPayload::Audio,
            PlayerCapabilitiesPayload {
                audio_codecs: vec!["flac".into(), "mp3".into()],
                containers: vec!["flac".into(), "mp3".into()],
                ..PlayerCapabilitiesPayload::default()
            },
        );
        assert_eq!(audio.sink_kind, SinkKind::Audio);
        assert!(audio.is_audio_only());
        assert!(!audio.supports_video());
        assert!(audio.video_codecs.is_empty());
        assert_eq!(audio.audio_codecs, ["flac", "mp3"]);
        assert_eq!(audio.containers, ["flac", "mp3"]);
    }

    #[tokio::test]
    async fn retire_panic_guard_delivers_cleanup_and_wakes_waiters_on_drop() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (done_tx, mut done_rx) = watch::channel(false);
        let (ack_tx, mut ack_rx) = oneshot::channel();
        let mut retiring_players = HashMap::from([("p1".to_string(), 1)]);

        let guard = RetirePanicGuard {
            tx,
            result: Some(RetireResult {
                player_id: "p1".to_string(),
                epoch: 9,
                release_inproc: false,
                notify_observer: true,
                acks: vec![ack_tx],
                done_tx: Some(done_tx),
            }),
        };
        drop(guard);

        let res = rx.try_recv().unwrap();
        let (btx, _brx) = mpsc::channel(1);
        let settings = vibecast_settings::SettingsService::new(
            vibecast_settings::SettingsCatalog::default(),
            Arc::new(vibecast_settings::MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        let bridge = PlayerBridge::new("127.0.0.1", 0, btx, settings);
        finish_retire(&bridge, None, &mut retiring_players, res);
        assert!(!retiring_players.contains_key("p1"));
        assert!(done_rx.wait_for(|done| *done).await.is_ok());
        assert!(ack_rx.try_recv().is_ok());
    }

    /// Manages its CRL, notifies, and fails the first of its counted refreshes.
    #[derive(Debug, Default)]
    pub(crate) struct CountingProvider {
        refreshes: std::sync::atomic::AtomicUsize,
        notify: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl IdentityProvider for CountingProvider {
        fn active_bundle(&self) -> CertificateBundle {
            valid_test_bundle()
        }
        fn signer(&self) -> Option<Arc<dyn vibecast_cast::DeviceAuthSigner>> {
            None
        }
        fn rotation_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
            Some(self.notify.clone())
        }
        fn manages_crl(&self) -> bool {
            true
        }
        async fn refresh(&self) -> Result<Option<CertificateBundle>, PlatformError> {
            match self
                .refreshes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            {
                0 => Err(PlatformError::AuthProvider("not yet".into())),
                _ => Ok(None),
            }
        }
    }

    #[tokio::test]
    async fn the_loop_refreshes_on_a_notice_and_again_after_a_failure() {
        let provider = Arc::new(CountingProvider::default());
        let manager = test_manager(&valid_test_bundle(), provider.clone(), None).await;
        let (_events, events) = mpsc::channel(1);
        let (_inproc, inproc) = mpsc::unbounded_channel();
        let shutdown = CancellationToken::new();
        let running = tokio::spawn(manager.run(events, inproc, shutdown.clone()));
        let reach = |count| {
            let provider = provider.clone();
            soon(async move {
                while provider.refreshes.load(std::sync::atomic::Ordering::SeqCst) < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        // The notice starts one that fails, and the backoff starts the next.
        provider.notify.notify_one();
        reach(2).await;
        provider.notify.notify_one();
        reach(3).await;
        shutdown.cancel();
        soon(running).await.unwrap();
    }

    #[tokio::test]
    async fn the_loop_refreshes_at_each_poll() {
        let provider = Arc::new(CountingProvider::default());
        let mut manager = test_manager(&valid_test_bundle(), provider.clone(), None).await;
        manager.config.cert_rotation_poll = 1.0;
        let (_events, events) = mpsc::channel(1);
        let (_inproc, inproc) = mpsc::unbounded_channel();
        let shutdown = CancellationToken::new();
        let running = tokio::spawn(manager.run(events, inproc, shutdown.clone()));
        soon(async {
            while provider.refreshes.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        shutdown.cancel();
        soon(running).await.unwrap();
    }

    #[derive(Debug)]
    struct RecoveryMockProvider {
        next_bundle: std::sync::Mutex<Option<CertificateBundle>>,
    }

    #[async_trait::async_trait]
    impl IdentityProvider for RecoveryMockProvider {
        fn active_bundle(&self) -> CertificateBundle {
            let mut bundle = valid_test_bundle();
            // So that a server under test does not fetch one at once.
            bundle.crl = Some(b"embedded".to_vec());
            bundle
        }
        fn signer(&self) -> Option<Arc<dyn vibecast_cast::DeviceAuthSigner>> {
            None
        }
        fn rotation_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
            None
        }
        async fn refresh(&self) -> Result<Option<CertificateBundle>, PlatformError> {
            Ok(self.next_bundle.lock().unwrap().take())
        }
    }

    fn valid_test_bundle() -> CertificateBundle {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let key_pem = cert.signing_key.serialize_pem().into_bytes();
        let mut bundle = CertificateBundle::from_tls_pem(cert_pem, key_pem, None).unwrap();
        bundle.device_cert_der = bundle.peer_cert_der.clone();
        bundle
    }

    async fn test_manager(
        bundle: &CertificateBundle,
        identity_provider: Arc<dyn IdentityProvider>,
        observer: Option<Arc<dyn PlayerObserver>>,
    ) -> PlayerManager {
        let resolver = CertResolver::new(bundle).unwrap();
        let (btx, _brx) = mpsc::channel(1);
        let settings = vibecast_settings::SettingsService::new(
            vibecast_settings::SettingsCatalog::default(),
            Arc::new(vibecast_settings::MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        let bridge = Arc::new(PlayerBridge::new("127.0.0.1", 0, btx, settings));
        PlayerManager::new(
            ManagerConfig {
                bridge,
                registry: AppRegistry::new(Vec::new()).unwrap(),
                installation_id: uuid::Uuid::new_v4(),
                http_timeout: Duration::from_secs(15),
                data_dir: std::env::temp_dir(),
                model: "Test".into(),
                volume: Volume::default(),
                user_agent: "test".into(),
                cast_device_capabilities: CastDeviceCapabilities::default(),
                pipeline: MediaPipeline::default(),
                resolver,
                identity_provider,
                crl_updates: mpsc::channel(1).1,
                bind_host: "127.0.0.1".into(),
                local_ip: Some("127.0.0.1".into()),
                eureka: EurekaConfig {
                    manufacturer: "Test".into(),
                    locale: "en".into(),
                    country_code: "US".into(),
                    build_version: "1".into(),
                    build_revision: "1".into(),
                    capabilities: DeviceCapabilities::default(),
                },
                advertise_mdns: false,
                allow_loopback_proxy: false,
                cert_rotation_poll: 60.0,
                observer,
                player_decorator: None,
            },
            bundle.clone(),
        )
    }

    /// Records the callbacks in the order they come.
    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<String>>);

    impl Recorder {
        fn calls(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
        fn count(&self, prefix: &str) -> usize {
            let calls = self.calls();
            calls.iter().filter(|call| call.starts_with(prefix)).count()
        }
    }

    impl PlayerObserver for Recorder {
        fn on_player_started(&self, started: PlayerStarted) {
            let call = format!("started {}", started.player_id);
            self.0.lock().unwrap().push(call);
        }
        fn on_player_stopped(&self, player_id: &str) {
            self.0.lock().unwrap().push(format!("stopped {player_id}"));
        }
        fn on_error(&self, message: &str) {
            self.0.lock().unwrap().push(format!("error {message}"));
        }
    }

    pub(crate) struct NoPlayer;

    #[async_trait::async_trait]
    impl Player for NoPlayer {
        async fn send(&self, _command: vibecast_player_api::PlayerCommand) {}
    }

    pub(crate) fn no_rotation() -> Arc<dyn IdentityProvider> {
        Arc::new(RecoveryMockProvider {
            next_bundle: std::sync::Mutex::new(None),
        })
    }

    async fn registered(player_id: &str, epoch: u64) -> PlayerEvent {
        let settings = vibecast_settings::SettingsService::new(
            vibecast_settings::SettingsCatalog::default(),
            Arc::new(vibecast_settings::MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        PlayerEvent::Registered {
            registration: Box::new(PlayerRegistration {
                player_id: player_id.into(),
                name: player_id.into(),
                kind: SinkKindPayload::default(),
                model: None,
                capabilities: PlayerCapabilitiesPayload::default(),
            }),
            player: Arc::new(NoPlayer),
            // The sender may go: a player without reports is a valid one.
            reports: mpsc::channel(1).1,
            settings: settings.player(player_id.to_string()).unwrap(),
            epoch,
        }
    }

    fn disconnected(player_id: &str, epoch: u64) -> PlayerEvent {
        PlayerEvent::Disconnected {
            player_id: player_id.into(),
            epoch,
        }
    }

    fn register(manager: &mut PlayerManager, event: PlayerEvent) {
        start(manager, event, None);
    }

    /// Register a WebSocket player or, with `ack`, an in-process sink.
    fn start(
        manager: &mut PlayerManager,
        event: PlayerEvent,
        ack: Option<oneshot::Sender<Result<(), PlatformError>>>,
    ) {
        let PlayerEvent::Registered {
            registration,
            player,
            reports,
            settings,
            epoch,
        } = event
        else {
            panic!("not a registration");
        };
        manager.start_registration(
            ack.is_some(),
            epoch,
            0,
            *registration,
            player,
            reports,
            settings,
            ack,
        );
    }

    #[tokio::test]
    async fn a_player_keeps_its_cookies_across_reconnects_and_shares_them_with_none() {
        let mut manager = test_manager(&valid_test_bundle(), no_rotation(), None).await;
        let jar = manager.cookie_jar("a");
        assert!(Arc::ptr_eq(&jar, &manager.cookie_jar("a")));
        assert!(!Arc::ptr_eq(&jar, &manager.cookie_jar("b")));

        for i in 0..MAX_COOKIE_JARS {
            manager.cookie_jar(&format!("gone-{i}"));
        }
        assert!(manager.cookie_jars.len() < MAX_COOKIE_JARS);
        assert!(Arc::ptr_eq(&jar, &manager.cookie_jar("a")));
    }

    async fn soon<T>(what: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(20), what)
            .await
            .expect("must not hang")
    }

    #[tokio::test]
    async fn a_cancelled_start_opens_no_receiver_and_leaves_no_trace() {
        let bundle = valid_test_bundle();
        let mut manager = test_manager(&bundle, no_rotation(), None).await;
        // As if as many other receivers were live.
        let others = manager
            .ws_slots
            .clone()
            .acquire_many_owned(MAX_WS_RECEIVERS as u32)
            .await
            .unwrap();
        for epoch in 1..=20 {
            register(&mut manager, registered("p1", epoch).await);
        }
        manager.on_disconnected("p1", 20, None);
        for _ in 0..20 {
            let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
            assert!(outcome.result.is_err());
            manager.on_spawn_done(outcome, false);
        }
        assert_eq!(manager.active_spawns, 0);
        assert!(manager.pending_spawns.is_empty());
        assert!(manager.superseded_spawns.is_empty());
        assert!(manager.last_ws_epoch.is_empty());
        assert!(manager.player_barrier.is_empty());

        // A receiver holds its slot until it is gone.
        drop(others);
        register(&mut manager, registered("p2", 21).await);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.on_spawn_done(outcome, false);
        assert_eq!(manager.ws_slots.available_permits(), MAX_WS_RECEIVERS - 1);
        manager.on_disconnected("p2", 21, None);
        let retired = soon(manager.retire_rx.recv()).await.unwrap();
        manager.on_retired(retired, false);
        assert_eq!(manager.ws_slots.available_permits(), MAX_WS_RECEIVERS);
        assert!(manager.last_ws_epoch.is_empty());
        assert!(manager.player_barrier.is_empty());
    }

    #[tokio::test]
    async fn deferred_inproc_forget_keeps_ws_watermark_and_superseded_waiting_spawn_exits_fast() {
        let mut manager = test_manager(&valid_test_bundle(), no_rotation(), None).await;
        // Simulate an in-process retirement while WS events are still queued.
        manager.last_ws_epoch.insert("p1".into(), 6);
        let res = RetireResult {
            player_id: "p1".into(),
            epoch: 10,
            release_inproc: true,
            notify_observer: false,
            acks: Vec::new(),
            done_tx: None,
        };
        manager.on_retired(res, true);
        assert_eq!(manager.last_ws_epoch.get("p1"), Some(&6));
        assert!(manager.deferred_forget.contains("p1"));
        assert!(!PlayerManager::can_accept_registration(
            &manager.receivers,
            &manager.pending_spawns,
            &manager.last_ws_epoch,
            "p1",
            false,
            5,
        ));
        manager.deferred_forget.clear();
        manager.forget_player_if_idle("p1");
        assert!(manager.last_ws_epoch.is_empty());

        // A superseded waiting spawn exits immediately without waiting for `player_barrier`.
        let (blocker_tx, blocker_rx) = watch::channel(false);
        manager.player_barrier.insert("p2".into(), blocker_rx);
        register(&mut manager, registered("p2", 1).await);
        register(&mut manager, registered("p2", 2).await);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        assert_eq!(outcome.epoch, 1);
        assert!(matches!(
            outcome.result,
            Err(PlatformError::InvalidRegistration(CANCELLED))
        ));
        // Clean up blocker so the second spawn can finish.
        let _ = blocker_tx.send(true);
        manager.on_spawn_done(outcome, false);
        let outcome2 = soon(manager.spawn_rx.recv()).await.unwrap();
        assert_eq!(outcome2.epoch, 2);
        manager.on_spawn_done(outcome2, false);
        manager.on_disconnected("p2", 2, None);
        let retired = soon(manager.retire_rx.recv()).await.unwrap();
        manager.on_retired(retired, false);

        // Failed/cancelled in-process spawn also defers forgetting `last_ws_epoch`.
        manager.last_ws_epoch.insert("p3".into(), 6);
        manager.cleanup_failed_spawn(
            "p3",
            11,
            true,
            PlatformError::StartAborted,
            None,
            Vec::new(),
            None,
            true,
        );
        assert_eq!(manager.last_ws_epoch.get("p3"), Some(&6));
        assert!(manager.deferred_forget.contains("p3"));
        manager.deferred_forget.clear();
        manager.forget_player_if_idle("p3");
        assert!(manager.last_ws_epoch.is_empty());
    }

    #[tokio::test]
    async fn players_get_a_receiver_each_until_they_leave_or_the_server_stops() {
        let recorder = Arc::new(Recorder::default());
        let manager =
            test_manager(&valid_test_bundle(), no_rotation(), Some(recorder.clone())).await;
        let (events_tx, events_rx) = mpsc::channel(8);
        let (_inproc_tx, inproc_rx) = mpsc::unbounded_channel();
        let stop = CancellationToken::new();
        let running = tokio::spawn(manager.run(events_rx, inproc_rx, stop.clone()));
        let reached = |prefix: &'static str, count| {
            let recorder = recorder.clone();
            soon(async move {
                while recorder.count(prefix) < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        for (player_id, epoch) in [("a", 1), ("b", 2), ("c", 3)] {
            let event = registered(player_id, epoch).await;
            events_tx.send(event).await.unwrap();
        }
        reached("started", 3).await;
        events_tx.send(disconnected("a", 1)).await.unwrap();
        reached("stopped a", 1).await;
        assert_eq!(recorder.count("stopped"), 1);
        stop.cancel();
        soon(running).await.unwrap();
        assert_eq!(recorder.count("stopped"), 3);
        assert_eq!(recorder.count("error"), 0);
    }

    #[tokio::test]
    async fn a_reconnect_stops_the_old_receiver_before_it_starts_the_new_one() {
        let recorder = Arc::new(Recorder::default());
        let manager =
            test_manager(&valid_test_bundle(), no_rotation(), Some(recorder.clone())).await;
        let (events_tx, events_rx) = mpsc::channel(8);
        let (_inproc_tx, inproc_rx) = mpsc::unbounded_channel();
        let stop = CancellationToken::new();
        let running = tokio::spawn(manager.run(events_rx, inproc_rx, stop.clone()));
        let calls = |count| {
            let recorder = recorder.clone();
            soon(async move {
                while recorder.calls().len() < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                recorder.calls()
            })
        };
        events_tx.send(registered("a", 1).await).await.unwrap();
        let mut expected = vec!["started a"];
        assert_eq!(calls(1).await, expected);
        // Several times, as a wrong order would show only when the new start is faster.
        for epoch in 2..7 {
            events_tx.send(registered("a", epoch).await).await.unwrap();
            expected.extend(["stopped a", "started a"]);
            assert_eq!(calls(expected.len()).await, expected);
        }
        stop.cancel();
        soon(running).await.unwrap();
    }

    #[tokio::test]
    async fn a_late_disconnect_spares_the_receiver_of_a_newer_connection() {
        let mut manager = test_manager(&valid_test_bundle(), no_rotation(), None).await;
        register(&mut manager, registered("a", 2).await);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.on_spawn_done(outcome, false);
        manager.on_disconnected("a", 1, None);
        assert!(manager.receivers.contains_key("a"));
        manager.on_disconnected("a", 2, None);
        assert!(!manager.receivers.contains_key("a"));
    }

    #[tokio::test]
    async fn a_shutdown_ends_starts_in_flight_and_tells_their_callers() {
        let recorder = Arc::new(Recorder::default());
        let mut manager =
            test_manager(&valid_test_bundle(), no_rotation(), Some(recorder.clone())).await;
        // Both starts wait for the receiver before them, so they are still in flight.
        let (previous, wait_for_previous) = watch::channel(false);
        for player_id in ["socket", "sink"] {
            let barrier = wait_for_previous.clone();
            manager.player_barrier.insert(player_id.into(), barrier);
        }
        register(&mut manager, registered("socket", 1).await);
        let (ack_tx, ack_rx) = oneshot::channel();
        start(&mut manager, registered("sink", 2).await, Some(ack_tx));
        let (_events_tx, events_rx) = mpsc::channel(1);
        let (_inproc_tx, inproc_rx) = mpsc::unbounded_channel();
        let stop = CancellationToken::new();
        let cancelled = manager.pending_spawns["sink"].cancel.clone();
        let running = tokio::spawn(manager.run(events_rx, inproc_rx, stop.clone()));
        stop.cancel();
        soon(cancelled.cancelled()).await;
        previous.send(true).unwrap();
        soon(running).await.unwrap();
        assert!(matches!(ack_rx.await.unwrap(), Err(PlatformError::Stopped)));
        assert!(recorder.calls().is_empty());
    }

    #[tokio::test]
    async fn an_in_process_sink_keeps_its_id_from_websocket_players() {
        let mut manager = test_manager(&valid_test_bundle(), no_rotation(), None).await;
        let (ack_tx, ack_rx) = oneshot::channel();
        start(&mut manager, registered("p1", 7).await, Some(ack_tx));
        // While it starts, and when it is live.
        register(&mut manager, registered("p1", 100).await);
        assert_eq!(manager.active_spawns, 1);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.on_spawn_done(outcome, false);
        ack_rx.await.unwrap().unwrap();
        register(&mut manager, registered("p1", 101).await);
        assert_eq!(manager.active_spawns, 0);
        assert_eq!(manager.receivers["p1"].epoch, 7);
        // In-process sinks are the embedder's own and take no slot.
        assert_eq!(manager.ws_slots.available_permits(), MAX_WS_RECEIVERS);
    }

    #[tokio::test]
    async fn a_receiver_that_cannot_start_is_reported_with_its_cause() {
        let recorder = Arc::new(Recorder::default());
        let mut manager =
            test_manager(&valid_test_bundle(), no_rotation(), Some(recorder.clone())).await;
        manager.config.bind_host = "192.0.2.1".into(); // reserved: no host has it
        register(&mut manager, registered("p1", 1).await);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        let cause = {
            let error = outcome.result.as_ref().err().unwrap();
            std::error::Error::source(error).unwrap().to_string()
        };
        manager.on_spawn_done(outcome, false);
        let calls = recorder.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].starts_with("error p1"), "{calls:?}");
        assert!(calls[0].contains(&cause), "{calls:?} lacks {cause}");
    }

    #[tokio::test]
    async fn failing_rotation_is_reported_once_until_it_works_again() {
        let initial = valid_test_bundle();
        let recorder = Arc::new(Recorder::default());
        let mut manager = test_manager(&initial, no_rotation(), Some(recorder.clone())).await;
        let mut bad = initial.clone();
        bad.peer_key_pem = b"invalid key".to_vec();
        let mut rotation = RotationState::new();
        rotation.apply_or_retry(&mut manager, bad.clone());
        rotation.apply_or_retry(&mut manager, bad.clone());
        assert_eq!(recorder.count("error"), 1);
        // Another cause is news.
        let unreachable = || Ok(Err(PlatformError::AuthProvider("unreachable".into())));
        rotation.on_refresh_done(&mut manager, unreachable());
        assert_eq!(recorder.count("error"), 2);
        // Causes that alternate are not.
        rotation.apply_or_retry(&mut manager, bad.clone());
        rotation.on_refresh_done(&mut manager, unreachable());
        assert_eq!(recorder.count("error"), 2);
        rotation.apply_or_retry(&mut manager, initial);
        rotation.apply_or_retry(&mut manager, bad);
        assert_eq!(recorder.count("error"), 3);
    }

    #[tokio::test]
    async fn a_notice_waits_for_the_backoff_but_is_not_lost() {
        let mut manager = test_manager(&valid_test_bundle(), no_rotation(), None).await;
        let mut rotation = RotationState::new();
        rotation.arm_backoff();
        rotation.on_notice(&mut manager);
        assert!(rotation.refresh_task.is_none());
        // A check that began before the notice may have missed the news.
        rotation.spawn_refresh(&manager);
        rotation.on_notice(&mut manager);
        rotation.on_refresh_done(&mut manager, Ok(Ok(None)));
        assert!(rotation.refresh_task.is_some());
    }

    #[tokio::test]
    async fn an_injected_ip_is_reported_and_otherwise_the_bind_host_decides() {
        let mut manager = test_manager(&valid_test_bundle(), no_rotation(), None).await;
        let reported = |manager: &PlayerManager| {
            let identity = manager.eureka_identity("name", "model", "id", true);
            identity.ip_address
        };
        manager.config.bind_host = "127.0.0.2".into();
        manager.config.local_ip = Some("10.42.0.7".into());
        assert_eq!(reported(&manager), "10.42.0.7");
        manager.config.local_ip = None;
        assert_eq!(reported(&manager), "127.0.0.2");
    }

    #[tokio::test]
    async fn a_fetched_crl_replaces_the_one_in_every_bundle() {
        let mut bundle = valid_test_bundle();
        bundle.crl = Some(b"embedded".to_vec());
        let mut manager = test_manager(&bundle, no_rotation(), None).await;
        assert_eq!(manager.crl().as_deref(), Some(&b"embedded"[..]));
        // It outlives the bundle even if it is the same.
        manager.apply_fetched_crl(b"embedded".to_vec());
        manager.apply_rotated_bundle(&valid_test_bundle()).unwrap();
        assert_eq!(manager.crl().as_deref(), Some(&b"embedded"[..]));
        let generation = manager.bundle_generation;
        for newer in [b"first".to_vec(), b"second".to_vec()] {
            manager.apply_fetched_crl(newer.clone());
            assert_eq!(manager.crl(), Some(newer));
        }
        // Receivers that were starting must see that they missed it.
        assert_ne!(manager.bundle_generation, generation);
        manager.apply_rotated_bundle(&bundle).unwrap();
        assert_eq!(manager.crl().as_deref(), Some(&b"second"[..]));
    }

    /// The certificate that a receiver shows to senders.
    async fn served_certificate(port: u16) -> Vec<u8> {
        #[derive(Debug)]
        struct TrustAll;
        use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        impl rustls::client::danger::ServerCertVerifier for TrustAll {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        let task = tokio::task::spawn_blocking(move || {
            crate::install_default_crypto_provider();
            let config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TrustAll))
                .with_no_client_auth();
            let name = "localhost".try_into().unwrap();
            let mut tls = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            while tls.is_handshaking() {
                tls.complete_io(&mut socket).unwrap();
            }
            tls.peer_certificates().unwrap()[0].to_vec()
        });
        soon(task).await.unwrap()
    }

    #[tokio::test]
    async fn a_rotated_certificate_reaches_live_and_starting_receivers() {
        let initial = valid_test_bundle();
        let rotated = valid_test_bundle();
        let mut manager = test_manager(&initial, no_rotation(), None).await;
        register(&mut manager, registered("live", 1).await);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.on_spawn_done(outcome, false);
        let live = manager.receivers["live"].receiver.instance.cast_port;
        assert_eq!(served_certificate(live).await, initial.peer_cert_der);

        register(&mut manager, registered("starting", 2).await);
        let started = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.apply_rotated_bundle(&rotated).unwrap();
        manager.on_spawn_done(started, false);
        let starting = manager.receivers["starting"].receiver.instance.cast_port;
        for port in [live, starting] {
            assert_eq!(served_certificate(port).await, rotated.peer_cert_der);
        }
    }

    #[test]
    fn a_long_name_keeps_the_marker_within_the_txt_limit() {
        assert_eq!(friendly_name("Hall"), "Hall [vibecast]");
        let long = friendly_name(&"\u{e5}".repeat(100));
        assert!(long.ends_with(" [vibecast]"));
        assert!(long.len() <= MAX_PLAYER_LABEL_LEN);
    }

    #[tokio::test]
    async fn rotation_state_trigger_polls_refresh_past_broken_pending_bundle() {
        let initial = valid_test_bundle();
        let replacement = valid_test_bundle();
        let provider = Arc::new(RecoveryMockProvider {
            next_bundle: std::sync::Mutex::new(Some(replacement.clone())),
        });
        let mut manager = test_manager(&initial, provider, None).await;
        // Poison pending_rotation with invalid TLS material that cannot apply.
        let mut bad = initial;
        bad.peer_key_pem = b"invalid key".to_vec();
        manager.pending_rotation = Some(bad);

        let mut rot = RotationState::new();
        rot.trigger(&mut manager, false);
        assert!(rot.refresh_task.is_some());
        let res = rot.refresh_task.take().unwrap().await;
        rot.on_refresh_done(&mut manager, res);

        assert!(manager.pending_rotation.is_none());
        assert!(rot.retry_backoff_secs.is_none());
        assert!(rot.retry_sleep.is_none());
        assert_eq!(manager.bundle.peer_cert_der, replacement.peer_cert_der);
    }

    #[tokio::test]
    async fn player_decorator_runs_only_for_accepted_websocket_registrations() {
        use std::sync::atomic::AtomicUsize;

        struct CountingDecorator {
            decorated: Arc<AtomicUsize>,
            disconnected: Arc<std::sync::Mutex<Vec<String>>>,
        }
        impl PlayerDecorator for CountingDecorator {
            fn decorate(
                &self,
                _registration: &PlayerRegistration,
                player: Arc<dyn Player>,
                reports: mpsc::Receiver<PlayerReport>,
            ) -> (Arc<dyn Player>, mpsc::Receiver<PlayerReport>) {
                self.decorated.fetch_add(1, Ordering::Relaxed);
                (player, reports)
            }

            fn on_player_disconnected(&self, player_id: &str) {
                self.disconnected
                    .lock()
                    .unwrap()
                    .push(player_id.to_string());
            }
        }

        let initial = valid_test_bundle();
        let calls = Arc::new(AtomicUsize::new(0));
        let disconnected = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut manager = test_manager(&initial, no_rotation(), None).await;
        manager.config.player_decorator = Some(Arc::new(CountingDecorator {
            decorated: Arc::clone(&calls),
            disconnected: Arc::clone(&disconnected),
        }));

        // Accepted WebSocket registration -> decorated once.
        register(&mut manager, registered("ws-1", 5).await);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.on_spawn_done(outcome, false);

        // Stale WebSocket registration -> rejected before decorating.
        register(&mut manager, registered("ws-1", 4).await);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Disconnect retires the live receiver and notifies the decorator once.
        manager.on_disconnected("ws-1", 5, None);
        let retired = soon(manager.retire_rx.recv()).await.unwrap();
        manager.on_retired(retired, false);
        assert_eq!(*disconnected.lock().unwrap(), vec!["ws-1".to_string()]);

        // In-process registration -> never decorated or notified on disconnect.
        let (ack_tx, _ack_rx) = oneshot::channel();
        let (_rtx, rrx) = mpsc::channel(1);
        let settings = vibecast_settings::SettingsService::new(
            vibecast_settings::SettingsCatalog::default(),
            Arc::new(vibecast_settings::MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        manager.start_registration(
            true,
            1 << 62,
            5,
            PlayerRegistration {
                player_id: "inproc-1".into(),
                name: "InProc".into(),
                kind: SinkKindPayload::Audio,
                model: None,
                capabilities: PlayerCapabilitiesPayload::default(),
            },
            Arc::new(NoPlayer),
            rrx,
            settings.player("inproc-1".to_string()).unwrap(),
            Some(ack_tx),
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.on_spawn_done(outcome, false);
        manager.on_disconnected("inproc-1", 1 << 62, None);
        let retired = soon(manager.retire_rx.recv()).await.unwrap();
        manager.on_retired(retired, false);
        assert_eq!(*disconnected.lock().unwrap(), vec!["ws-1".to_string()]);

        // When an in-process sink replaces a decorated WebSocket player and later
        // disconnects, the manager still calls `on_player_disconnected` once for the WS player.
        register(&mut manager, registered("ws-2", 6).await);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.on_spawn_done(outcome, false);
        let (ack_tx2, _ack_rx2) = oneshot::channel();
        let (_rtx2, rrx2) = mpsc::channel(1);
        manager.start_registration(
            true,
            (1 << 62) + 1,
            6,
            PlayerRegistration {
                player_id: "ws-2".into(),
                name: "InProcReplace".into(),
                kind: SinkKindPayload::Audio,
                model: None,
                capabilities: PlayerCapabilitiesPayload::default(),
            },
            Arc::new(NoPlayer),
            rrx2,
            settings.player("ws-2".to_string()).unwrap(),
            Some(ack_tx2),
        );
        let retired_ws = soon(manager.retire_rx.recv()).await.unwrap();
        manager.on_retired(retired_ws, false);
        let outcome = soon(manager.spawn_rx.recv()).await.unwrap();
        manager.on_spawn_done(outcome, false);
        assert_eq!(*disconnected.lock().unwrap(), vec!["ws-1".to_string()]);
        manager.on_disconnected("ws-2", (1 << 62) + 1, None);
        let retired_inproc = soon(manager.retire_rx.recv()).await.unwrap();
        manager.on_retired(retired_inproc, false);
        assert_eq!(
            *disconnected.lock().unwrap(),
            vec!["ws-1".to_string(), "ws-2".to_string()]
        );
    }
}

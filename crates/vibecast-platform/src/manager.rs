//! The per-player orchestrator.
//!
//! The [`PlayerManager`] consumes [`PlayerEvent`]s from the shared player bridge
//! and, for each player that registers, spins up a dedicated Cast receiver with
//! its own identity (`<name> [vibecast]`), stable installation-scoped device id,
//! dynamically-assigned ports, and the player's reported capabilities. When a
//! player disconnects its receiver is torn down (ephemeral lifecycle). The
//! manager also owns the single certificate-rotation loop, hot-swapping every
//! live receiver on rotation.

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use vibecast_bridge::{PlayerBridge, PlayerEvent, PlayerRegistration};
use vibecast_cast::AuthMaterial;
use vibecast_core::{AppRegistry, DeviceIdentity, MediaPipeline};
use vibecast_discovery::{DeviceCapabilities, EurekaIdentity};
use vibecast_messages::Volume;
use vibecast_player_api::{Player, PlayerCapabilitiesPayload, PlayerReport, SinkKindPayload};
use vibecast_receiver::{
    spawn as spawn_receiver, ReceiverParams, RunningReceiver as ReceiverInstance,
};
use vibecast_sdk::{
    DrmCapability, DrmSecurityLevel, DrmSystem, Platform, PlayerCapabilities, Resolution, SinkKind,
};
use vibecast_security::{
    server_config_for_bundle, CertResolver, CertificateBundle, ROTATE_BEFORE_EXPIRY_SECS,
};
use vibecast_settings::PlayerSettings;

use crate::{CastDeviceCapabilities, IdentityProvider, PlatformError};

/// `CertificateStore` replaces a certificate this long before it expires, so checks
/// must be closer together than that.
const MAX_ROTATION_POLL_SECS: f64 = ROTATE_BEFORE_EXPIRY_SECS as f64 / 2.0;
/// How many cookie jars are kept before those of absent players are dropped.
const MAX_COOKIE_JARS: usize = 256;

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
pub trait PlayerObserver: Send + Sync {
    /// A player's receiver started and (unless Rust advertises) needs registering.
    fn on_player_started(&self, _started: PlayerStarted) {}
    /// A player's receiver stopped and should be unregistered.
    fn on_player_stopped(&self, _player_id: &str) {}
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
    pub crl: Option<Vec<u8>>,
    pub bind_host: String,
    pub local_ip: String,
    pub eureka: EurekaConfig,
    pub advertise_mdns: bool,
    pub allow_loopback_proxy: bool,
    pub cert_rotation_poll: f64,
    pub observer: Option<Arc<dyn PlayerObserver>>,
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
    receiver: ReceiverInstance,
}

struct RetireResult {
    player_id: String,
    epoch: u64,
    release_inproc: bool,
    notify_observer: bool,
    acks: Vec<oneshot::Sender<()>>,
    done_tx: Option<watch::Sender<bool>>,
}

struct PendingSpawn {
    spawn_id: u64,
    epoch: u64,
    is_inproc: bool,
    cancelled: bool,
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
    result: Result<ReceiverInstance, PlatformError>,
}

struct RetirePanicGuard {
    tx: mpsc::UnboundedSender<RetireResult>,
    result: Option<RetireResult>,
}

impl Drop for RetirePanicGuard {
    fn drop(&mut self) {
        if let Some(res) = self.result.take() {
            let fallback_done = res.done_tx.clone();
            if self.tx.send(res).is_err() {
                if let Some(tx) = fallback_done {
                    let _ = tx.send(true);
                }
            }
        }
    }
}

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

struct RotationState {
    retry_backoff_secs: Option<u64>,
    retry_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    refresh_task: Option<JoinHandle<RefreshOutput>>,
    refresh_queued: bool,
}

impl RotationState {
    fn new() -> Self {
        Self {
            retry_backoff_secs: None,
            retry_sleep: None,
            refresh_task: None,
            refresh_queued: false,
        }
    }

    fn spawn_refresh(&mut self, manager: &PlayerManager) {
        let provider = manager.config.identity_provider.clone();
        self.refresh_task = Some(tokio::spawn(async move { provider.refresh().await }));
    }

    fn apply_or_retry(&mut self, manager: &mut PlayerManager, bundle: CertificateBundle) {
        if manager.apply_rotated_bundle(&bundle) {
            PlayerManager::clear_retry_backoff(&mut self.retry_backoff_secs, &mut self.retry_sleep);
        } else {
            manager.pending_rotation = Some(bundle);
            PlayerManager::arm_retry_backoff(&mut self.retry_backoff_secs, &mut self.retry_sleep);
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
                    PlayerManager::clear_retry_backoff(
                        &mut self.retry_backoff_secs,
                        &mut self.retry_sleep,
                    );
                }
            }
            Ok(Err(error)) => {
                tracing::error!(%error, "certificate rotation check failed");
                PlayerManager::arm_retry_backoff(
                    &mut self.retry_backoff_secs,
                    &mut self.retry_sleep,
                );
            }
            Err(join_err) => {
                tracing::error!(%join_err, "certificate rotation task failed");
                PlayerManager::arm_retry_backoff(
                    &mut self.retry_backoff_secs,
                    &mut self.retry_sleep,
                );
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
    current_crl: Option<Vec<u8>>,
    provider_manages_crl: bool,
    pending_rotation: Option<CertificateBundle>,
    receivers: HashMap<String, TrackedReceiver>,
    pending_spawns: HashMap<String, PendingSpawn>,
    superseded_spawns: HashMap<u64, PendingSpawn>,
    active_spawns: usize,
    next_spawn_id: u64,
    last_ws_epoch: HashMap<String, u64>,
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
        let current_crl = config.crl.clone();
        let provider_manages_crl = config.identity_provider.manages_crl();
        let latest_tls_config = server_config_for_bundle(&bundle).ok().map(Arc::new);
        let (retire_tx, retire_rx) = mpsc::unbounded_channel();
        let (spawn_tx, spawn_rx) = mpsc::unbounded_channel();
        Self {
            config,
            bundle,
            latest_tls_config,
            bundle_generation: 0,
            current_crl,
            provider_manages_crl,
            pending_rotation: None,
            receivers: HashMap::new(),
            pending_spawns: HashMap::new(),
            superseded_spawns: HashMap::new(),
            active_spawns: 0,
            next_spawn_id: 1,
            last_ws_epoch: HashMap::new(),
            cookie_jars: HashMap::new(),
            retiring_players: HashMap::new(),
            player_barrier: HashMap::new(),
            retire_tx,
            retire_rx,
            spawn_tx,
            spawn_rx,
        }
    }

    fn arm_retry_backoff(
        retry_backoff_secs: &mut Option<u64>,
        retry_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    ) {
        let next = retry_backoff_secs
            .map(|prev| (prev.saturating_mul(2)).min(30))
            .unwrap_or(1);
        *retry_backoff_secs = Some(next);
        *retry_sleep = Some(Box::pin(tokio::time::sleep(Duration::from_secs(next))));
    }

    fn clear_retry_backoff(
        retry_backoff_secs: &mut Option<u64>,
        retry_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    ) {
        *retry_backoff_secs = None;
        *retry_sleep = None;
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
        receiver: ReceiverInstance,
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
            let mut guard = RetirePanicGuard {
                tx: tx.clone(),
                result: Some(RetireResult {
                    player_id,
                    epoch,
                    release_inproc,
                    notify_observer,
                    acks,
                    done_tx: Some(done_tx),
                }),
            };
            if let Some(mut prev) = wait_prev {
                let _ = prev.wait_for(|done| *done).await;
            }
            receiver.shutdown().await;
            if let Some(res) = guard.result.take() {
                let _ = tx.send(res);
            }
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
                    rot.trigger(&mut self, true);
                }
                () = wait_retry(rot.retry_sleep.as_mut()), if rot.retry_sleep.is_some() => {
                    rot.retry_sleep = None;
                    rot.trigger(&mut self, false);
                }
                refresh_res = wait_refresh(rot.refresh_task.as_mut()), if rot.refresh_task.is_some() => {
                    rot.on_refresh_done(&mut self, refresh_res);
                }
                Some(res) = self.retire_rx.recv() => {
                    finish_retire(
                        &self.config.bridge,
                        self.config.observer.as_ref(),
                        &mut self.retiring_players,
                        res,
                    );
                }
                Some(outcome) = self.spawn_rx.recv() => {
                    self.on_spawn_done(outcome);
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
        }

        if let Some(task) = rot.refresh_task.take() {
            task.abort();
        }
        while self.active_spawns > 0 || !self.retiring_players.is_empty() {
            tokio::select! {
                Some(mut outcome) = self.spawn_rx.recv(), if self.active_spawns > 0 => {
                    if let Some(entry) = self.pending_spawns.get_mut(&outcome.player_id) {
                        if entry.spawn_id == outcome.spawn_id {
                            entry.cancelled = true;
                        }
                    }
                    if let Some(entry) = self.superseded_spawns.get_mut(&outcome.spawn_id) {
                        entry.cancelled = true;
                    }
                    if let Some(ack) = outcome.inproc_ack.take() {
                        let _ = ack.send(Err(PlatformError::InvalidRegistration(
                            "receiver orchestrator stopped",
                        )));
                    }
                    self.on_spawn_done(outcome);
                }
                Some(res) = self.retire_rx.recv(), if !self.retiring_players.is_empty() => {
                    finish_retire(
                        &self.config.bridge,
                        self.config.observer.as_ref(),
                        &mut self.retiring_players,
                        res,
                    );
                }
                else => break,
            }
        }

        let mut shutting_down = JoinSet::new();
        for (player_id, tracked) in self.receivers.drain() {
            let bridge = self.config.bridge.clone();
            shutting_down.spawn(async move {
                tracked.receiver.shutdown().await;
                if tracked.inproc {
                    bridge.release_inproc_player(&player_id, tracked.epoch);
                }
                player_id
            });
        }
        while let Some(res) = shutting_down.join_next().await {
            match res {
                Ok(player_id) => {
                    if let Some(observer) = &self.config.observer {
                        observer.on_player_stopped(&player_id);
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "receiver shutdown task failed");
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
            .is_some_and(|p| !p.cancelled && (p.is_inproc || p.epoch >= epoch))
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

        // If replacing an in-flight spawn for the same player, supersede it
        // cleanly while preserving its completion barrier and disconnect acks.
        if let Some(mut old) = self.pending_spawns.remove(&player_id) {
            old.cancelled = true;
            self.superseded_spawns.insert(old.spawn_id, old);
        }

        // Reconnect / duplicate WS id: retire the previous live receiver
        // asynchronously without stalling unrelated players on the mailbox.
        if let Some(existing) = self.receivers.remove(&player_id) {
            self.spawn_retire(player_id.clone(), existing, None);
        }

        let wait_prev = self.player_barrier.get(&player_id).cloned();
        let (done_tx, done_rx) = watch::channel(false);
        self.player_barrier.insert(player_id.clone(), done_rx);

        let spawn_id = self.next_spawn_id;
        self.next_spawn_id = self.next_spawn_id.wrapping_add(1);
        self.active_spawns += 1;
        self.pending_spawns.insert(
            player_id.clone(),
            PendingSpawn {
                spawn_id,
                epoch,
                is_inproc,
                cancelled: false,
                disconnect_acks: Vec::new(),
                done_tx: Some(done_tx),
            },
        );

        let device_id = player_device_id(&self.config.installation_id, &player_id);
        let friendly_name = format!("{} [vibecast]", registration.name);
        let capabilities = player_capabilities(registration.kind, registration.capabilities);
        let supports_video = capabilities.supports_video();
        let model = registration
            .model
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| self.config.model.clone());
        let eureka_identity =
            self.eureka_identity(&friendly_name, &model, &device_id, supports_video);
        let mut header_caps = self.config.cast_device_capabilities.clone();
        header_caps.display_supported = supports_video;
        let cast_device_capabilities = header_caps.header_value();
        let bundle_generation = self.bundle_generation;

        let jar = self.cookie_jar(&player_id);
        let timeout = self.config.http_timeout;
        let http = crate::build_http_client(&self.config.user_agent, timeout, jar.clone())
            .or_else(|error| {
                tracing::warn!(%error, "apps on this player send no user agent");
                crate::build_http_client("", timeout, jar)
            })
            .unwrap_or_default();
        let params = ReceiverParams {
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
            crl: self.current_crl.clone(),
            signer: self.config.identity_provider.signer(),
            bind_host: self.config.bind_host.clone(),
            // Dynamic ports: each per-player receiver binds OS-assigned ports.
            cast_port: 0,
            eureka_http_port: 0,
            eureka_https_port: 0,
            advertise_mdns: self.config.advertise_mdns,
        };

        let spawn_tx = self.spawn_tx.clone();
        tokio::spawn(async move {
            let mut guard = SpawnPanicGuard {
                tx: spawn_tx.clone(),
                outcome: Some(SpawnOutcome {
                    player_id,
                    spawn_id,
                    epoch,
                    is_inproc,
                    friendly_name,
                    bundle_generation,
                    inproc_ack,
                    result: Err(PlatformError::InvalidRegistration(
                        "receiver startup task aborted",
                    )),
                }),
            };
            if let Some(mut prev) = wait_prev {
                let _ = prev.wait_for(|done| *done).await;
            }
            let result = spawn_receiver(params).await.map_err(PlatformError::from);
            if let Some(outcome) = guard.outcome.as_mut() {
                outcome.result = result;
            }
            if let Some(outcome) = guard.outcome.take() {
                let _ = spawn_tx.send(outcome);
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn cleanup_failed_spawn(
        &self,
        player_id: &str,
        epoch: u64,
        is_inproc: bool,
        error: PlatformError,
        inproc_ack: Option<oneshot::Sender<Result<(), PlatformError>>>,
        disconnect_acks: Vec<oneshot::Sender<()>>,
        done_tx: Option<watch::Sender<bool>>,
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
    }

    fn on_spawn_done(&mut self, outcome: SpawnOutcome) {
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
                e.cancelled,
                std::mem::take(&mut e.disconnect_acks),
                e.done_tx.take(),
            ),
            None => (true, Vec::new(), None),
        };

        if was_cancelled {
            match result {
                Ok(receiver) => {
                    if let Some(ack) = inproc_ack {
                        let _ = ack.send(Err(PlatformError::InvalidRegistration(
                            "registration superseded or disconnected during startup",
                        )));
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
                    );
                }
            }
            return;
        }

        let receiver = match result {
            Ok(receiver) => receiver,
            Err(error) => {
                tracing::error!(player_id = %player_id, %error, "failed to start receiver for player");
                self.cleanup_failed_spawn(
                    &player_id,
                    epoch,
                    is_inproc,
                    error,
                    inproc_ack,
                    disconnect_acks,
                    done_tx,
                );
                return;
            }
        };

        // Sync any certificate rotation that happened while spawn was in flight.
        if bundle_generation != self.bundle_generation {
            let auth = AuthMaterial {
                bundle: self.bundle.clone(),
                crl: self.current_crl.clone(),
                signer: self.config.identity_provider.signer(),
            };
            // Every rotation sets this before it advances `bundle_generation`.
            if let Some(tls_config) = &self.latest_tls_config {
                receiver
                    .rotation_handle()
                    .update_auth_prevalidated(Arc::clone(tls_config), auth);
            }
        }

        tracing::info!(
            player_id = %player_id,
            name = %friendly_name,
            cast_port = receiver.cast_port,
            eureka_http_port = receiver.eureka_http_port,
            instance = %receiver.instance_name,
            "started receiver for player"
        );

        if let Some(observer) = &self.config.observer {
            observer.on_player_started(PlayerStarted {
                player_id: player_id.clone(),
                name: friendly_name,
                instance_name: receiver.instance_name.clone(),
                cast_port: receiver.cast_port,
                eureka_http_port: receiver.eureka_http_port,
                txt: receiver.txt.clone(),
                mdns_subtypes: receiver.mdns_subtypes.clone(),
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
            if !pending.cancelled && pending.epoch == epoch {
                pending.cancelled = true;
                if let Some(tx) = ack {
                    pending.disconnect_acks.push(tx);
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

    fn apply_rotated_bundle(&mut self, rotated: &CertificateBundle) -> bool {
        let tls_config = match server_config_for_bundle(rotated) {
            Ok(config) => Arc::new(config),
            Err(error) => {
                tracing::error!(%error, "failed to validate rotated TLS config");
                return false;
            }
        };
        if let Err(error) = self.config.resolver.update(rotated) {
            tracing::error!(%error, "failed to hot-swap TLS certificate");
            return false;
        }
        // New receivers registered after this point use the rotated bundle & CRL.
        self.bundle = rotated.clone();
        self.latest_tls_config = Some(Arc::clone(&tls_config));
        self.bundle_generation = self.bundle_generation.wrapping_add(1);
        self.current_crl = if self.provider_manages_crl {
            rotated.crl.clone()
        } else {
            rotated.crl.clone().or_else(|| self.current_crl.take())
        };
        let signer = self.config.identity_provider.signer();
        for tracked in self.receivers.values() {
            tracked.receiver.rotation_handle().update_auth_prevalidated(
                Arc::clone(&tls_config),
                AuthMaterial {
                    bundle: rotated.clone(),
                    crl: self.current_crl.clone(),
                    signer: signer.clone(),
                },
            );
        }
        tracing::info!("rotated active certificate (TLS + device-auth)");
        true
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
            self.config.local_ip.clone(),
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
                    _ => return None,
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
mod tests {
    use super::*;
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
        let mut secs = None;
        let mut sleep = None;
        for expected in [1_u64, 2, 4, 8, 16, 30, 30] {
            PlayerManager::arm_retry_backoff(&mut secs, &mut sleep);
            assert_eq!(secs, Some(expected));
            assert!(sleep.is_some());
        }
        PlayerManager::clear_retry_backoff(&mut secs, &mut sleep);
        assert_eq!(secs, None);
        assert!(sleep.is_none());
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

    #[derive(Debug)]
    struct RecoveryMockProvider {
        next_bundle: std::sync::Mutex<Option<CertificateBundle>>,
    }

    #[async_trait::async_trait]
    impl IdentityProvider for RecoveryMockProvider {
        fn active_bundle(&self) -> CertificateBundle {
            unreachable!()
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

    #[tokio::test]
    async fn rotation_state_trigger_polls_refresh_past_broken_pending_bundle() {
        let initial = valid_test_bundle();
        let replacement = valid_test_bundle();
        let provider = Arc::new(RecoveryMockProvider {
            next_bundle: std::sync::Mutex::new(Some(replacement.clone())),
        });
        let resolver = CertResolver::new(&initial).unwrap();
        let (btx, _brx) = mpsc::channel(1);
        let settings = vibecast_settings::SettingsService::new(
            vibecast_settings::SettingsCatalog::default(),
            Arc::new(vibecast_settings::MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        let bridge = Arc::new(PlayerBridge::new("127.0.0.1", 0, btx, settings));
        let mut manager = PlayerManager::new(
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
                identity_provider: provider,
                crl: None,
                bind_host: "127.0.0.1".into(),
                local_ip: "127.0.0.1".into(),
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
                observer: None,
            },
            initial.clone(),
        );
        // A player keeps its sign-in cookies across reconnects and shares them
        // with no other player.
        let jar = manager.cookie_jar("a");
        assert!(Arc::ptr_eq(&jar, &manager.cookie_jar("a")));
        assert!(!Arc::ptr_eq(&jar, &manager.cookie_jar("b")));

        for i in 0..MAX_COOKIE_JARS {
            manager.cookie_jar(&format!("gone-{i}"));
        }
        assert!(manager.cookie_jars.len() < MAX_COOKIE_JARS);
        assert!(Arc::ptr_eq(&jar, &manager.cookie_jar("a")));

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
}

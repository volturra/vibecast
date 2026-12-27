//! Shared receiver compose/run orchestration.
//!
//! Every platform binding — the desktop `vibecast-cli` binary, the
//! `vibecast-ffi` cdylib (Android/iOS) and `vibecast-audio-daemon` — starts the
//! same portable core with [`run`]: load certificates, register apps, build the
//! HTTP client, and start the shared player bridge and the orchestrator. The
//! orchestrator then runs one Cast receiver (`vibecast-receiver`: device hub, CastV2
//! TLS server, eureka endpoints and optional mDNS) per registered player.
//!
//! Each binding keeps only its platform-specific parts: argument/settings
//! sourcing, the async runtime, the tracing sink, and *discovery advertisement*:
//! desktop asks for mDNS with [`PlatformInputs::advertise_mdns`], and Android
//! gives the facts from the [`PlayerObserver`] to `NsdManager`.

#![forbid(unsafe_code)]

mod auth;
mod config;
mod manager;
mod overrides;

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use vibecast_apps_audible::AudibleApp;
use vibecast_apps_dazn::Dazn;
use vibecast_apps_default_media::DefaultMedia;
use vibecast_apps_primevideo::PrimeVideo;
use vibecast_apps_spotify::SpotifyApp;
use vibecast_apps_svtplay::SvtPlay;
use vibecast_apps_tv4play::Tv4Play;
use vibecast_apps_viaplay::Viaplay;
use vibecast_apps_youtube::YouTube;
use vibecast_bridge::PlayerBridge;
use vibecast_core::{AppRegistry, RegistryError};
use vibecast_discovery::DiscoveryError;
use vibecast_messages::Volume;
use vibecast_player_api::{
    normalize_and_validate_registration, Player, PlayerRegistration, PlayerReport,
};
use vibecast_receiver::ReceiverError;
use vibecast_sdk::{read_body_bounded, AppProvider};
use vibecast_security::{CertResolver, CertificateBundle, CertificateStore, SecurityError};
use vibecast_settings::{
    CatalogError, PersistedAppSettings, PersistedSettings, PersistenceError, SettingValue,
    SettingsCatalog, SettingsPersistence, SettingsService, SettingsServiceError,
};

use manager::{EurekaConfig, InProcControl, ManagerConfig, PlayerManager};

pub use auth::{
    ExternalAuthConfig, ExternalIdentityProvider, IdentityProvider, ManifestIdentityProvider,
};
pub use config::{
    describe_toml_error, AuthConfig, AuthProviderKind, CastConfig, CastDeviceCapabilities, Config,
    ConfigError, DeviceConfig, NetworkConfig, VolumeConfig,
};
pub use manager::{PlayerDecorator, PlayerObserver, PlayerStarted};
pub use overrides::{default_data_dir, ConfigOverrides};
pub use vibecast_core::{
    base_mime, infer_container, is_audio_mime, is_video_mime, MediaPipeline, MediaProcessError,
    MediaProcessor, ProcessingContext, ProfileNegotiator,
};
pub use vibecast_sdk::format_url_host;

const LOCK_FILE: &str = "server.lock";
const INSTALLATION_ID_FILE: &str = "installation_id";
const SETTINGS_FILE: &str = "settings.json";
const SETTINGS_VERSION: u32 = 1;

/// An older file of a settings save is a leftover for certain.
const STALE_TEMP_AGE: Duration = Duration::from_secs(60);
/// How long a binding that shuts its runtime down waits for leftover blocking work, such
/// as a file write.
pub const BLOCKING_GRACE: Duration = Duration::from_secs(1);

/// Run `fut` on a new Tokio runtime, then wait at most [`BLOCKING_GRACE`] for
/// leftover blocking work. A DNS lookup cannot be cancelled, and dropping the
/// runtime would wait for it.
pub fn block_on_bounded<T>(fut: impl std::future::Future<Output = T>) -> std::io::Result<T> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(fut);
    runtime.shutdown_timeout(BLOCKING_GRACE);
    Ok(result)
}
/// A CRL is valid for a limited time only.
const CRL_REFRESH: Duration = Duration::from_secs(24 * 3600);
const FIRST_CRL_RETRY: Duration = Duration::from_secs(60);
const MAX_CRL_RETRY: Duration = Duration::from_secs(3600);
/// The CRL is some 10 KiB.
const MAX_CRL_BYTES: usize = 1024 * 1024;

/// Google endpoint for the Cast device CRL (opaque protobuf blob).
const CRL_URL: &str = "https://clients3.google.com/cast/chromecast/device/crl";

/// Policy and decoration bundle for host-managed WebSocket players (such as
/// a local headless browser sink connecting back over `/player`).
#[derive(Clone, Default)]
pub struct ManagedPlayers {
    /// Player ids restricted to loopback `/player` WebSocket connections.
    pub loopback_only: HashSet<String>,
    /// Per-launch authentication tokens required when registering the given
    /// `player_id` over `/player` WebSocket (never logged).
    ///
    /// Any unlisted `player_id` that supplies an unexpected `authToken` is also
    /// rejected.
    pub tokens: std::collections::HashMap<String, String>,
    /// Optional hook that wraps accepted WebSocket players' command sink and
    /// report stream before their Cast receiver starts (e.g. external volume
    /// mirroring).
    pub decorator: Option<Arc<dyn PlayerDecorator>>,
}

impl ManagedPlayers {
    /// Register a loopback-only managed player with a required launch token.
    pub fn register_token(&mut self, player_id: impl Into<String>, token: impl Into<String>) {
        let player_id = player_id.into();
        self.loopback_only.insert(player_id.clone());
        self.tokens.insert(player_id, token.into());
    }
}

impl std::fmt::Debug for ManagedPlayers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedPlayers")
            .field("loopback_only", &self.loopback_only.len())
            .field("tokens", &self.tokens.len())
            .field("has_decorator", &self.decorator.is_some())
            .finish()
    }
}

/// Platform-supplied inputs that the shared compose logic cannot derive on its own.
#[derive(Clone, Default)]
pub struct PlatformInputs {
    /// Directory holding receiver state: `installation_id`, `settings.json` and app
    /// data. Give each server its own: two on one directory overwrite each other's
    /// app settings.
    pub data_dir: PathBuf,
    /// Absolute path to the certificate manifest. Not read with external auth or an
    /// `auth_provider`.
    pub certs_path: PathBuf,
    /// Advertise each per-player receiver over mDNS from Rust. Needs the `mdns` cargo
    /// feature; without it, this has no effect. Desktop sets `true`; Android sets
    /// `false` and registers via `NsdManager` per player, consuming the facts delivered to
    /// [`PlayerObserver::on_player_started`].
    pub advertise_mdns: bool,
    /// LAN IP of the receiver. Eureka reports it as `ip_address` when the sender's
    /// connection does not tell a better one. For `None`, [`detect_local_ip`] uses a
    /// concrete bind host, else the routed interface, a desktop heuristic. Frontends that
    /// resolve their own LAN address (e.g. Android, from the first site-local IPv4 of its
    /// `NetworkInterface`s) should supply it.
    pub local_ip: Option<String>,
    /// Optional explicit identity/device-auth provider overriding `config.auth`.
    pub auth_provider: Option<Arc<dyn IdentityProvider>>,
    /// Additional source (`AppProvider`) plugins beyond the compiled-in set. One
    /// replaces every built-in provider that has its app key or any of its app ids.
    pub extra_apps: Vec<Arc<dyn AppProvider>>,
    /// Additional [`MediaProcessor`] stages executed before the built-in
    /// `ProfileNegotiator` stage.
    pub media_processors: Vec<Arc<dyn MediaProcessor>>,
    /// Allow loopback targets in media: the stream and artwork URLs that apps
    /// return, and proxy/pipeline HTTP fetches (disabled by default).
    pub allow_loopback_proxy: bool,
    /// Policies and lifecycle decoration for host-managed WebSocket players.
    pub managed_players: ManagedPlayers,
}

impl std::fmt::Debug for PlatformInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlatformInputs")
            .field("data_dir", &self.data_dir)
            .field("certs_path", &self.certs_path)
            .field("advertise_mdns", &self.advertise_mdns)
            .field("local_ip", &self.local_ip)
            .field("has_auth_provider", &self.auth_provider.is_some())
            .field("extra_apps", &self.extra_apps.len())
            .field("media_processors", &self.media_processors.len())
            .field("allow_loopback_proxy", &self.allow_loopback_proxy)
            .field("managed_players", &self.managed_players)
            .finish()
    }
}

/// Errors assembling or starting the receiver.
#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    /// Reading persistent receiver state failed.
    #[error("reading receiver state {path}")]
    StateRead {
        /// State file path.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// Persistent receiver state was invalid.
    #[error("invalid installation id in {path}")]
    InvalidInstallationId {
        /// State file path.
        path: PathBuf,
        /// UUID parse error.
        #[source]
        source: uuid::Error,
    },
    /// Persisting receiver state failed.
    #[error("writing receiver state {path}")]
    StateWrite {
        /// State file path.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// Loading the certificate manifest failed.
    #[error("loading certificate manifest {path}")]
    Manifest {
        /// Manifest path, resolved against the data dir.
        path: PathBuf,
        /// Underlying certificate error.
        #[source]
        source: SecurityError,
    },
    /// Building the TLS config, or reading certificate material that was rotated or came
    /// from an external identity provider, failed.
    #[error("certificate/TLS setup failed")]
    Certs(#[from] SecurityError),
    /// The settings for the external identity/auth provider are invalid.
    #[error("auth configuration error: {0}")]
    AuthConfig(String),
    /// Querying the external identity/auth provider, or reading its key or token
    /// file, failed.
    #[error("auth provider error: {0}")]
    AuthProvider(String),
    /// A registration was invalid, or lost its player id to another one.
    #[error("invalid player registration: {0}")]
    InvalidRegistration(&'static str),
    /// Building the app registry failed (e.g. a duplicate app id).
    #[error("building app registry")]
    Registry(#[from] RegistryError),
    /// Building the app settings catalog failed.
    #[error("building app settings catalog")]
    SettingsCatalog(#[from] CatalogError),
    /// Loading or validating persistent app settings failed.
    #[error("loading app settings")]
    Settings(#[from] SettingsServiceError),
    /// Building the eureka discovery server or starting mDNS failed.
    #[error("discovery setup failed")]
    Discovery(#[from] DiscoveryError),
    /// Building an HTTP client failed.
    #[error("building HTTP client")]
    HttpClient(#[source] reqwest::Error),
    /// The server is stopping or has stopped.
    #[error("receiver is shutting down")]
    Stopped,
    /// The task that starts a player's receiver ended early.
    #[error("receiver startup task aborted")]
    StartAborted,
    /// Binding a listening socket failed.
    #[error("binding {what} on port {port}")]
    Bind {
        /// Which listener failed to bind.
        what: &'static str,
        /// The port that could not be bound.
        port: u16,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// A blocking platform setup or persistence task failed unexpectedly.
    #[error("blocking platform task failed")]
    BlockingTask(#[from] tokio::task::JoinError),
}

impl From<ReceiverError> for PlatformError {
    fn from(error: ReceiverError) -> Self {
        match error {
            ReceiverError::Certs(source) => PlatformError::Certs(source),
            ReceiverError::Discovery(source) => PlatformError::Discovery(source),
            ReceiverError::Bind { what, port, source } => {
                PlatformError::Bind { what, port, source }
            }
            ReceiverError::MdnsTask(source) => PlatformError::BlockingTask(source),
        }
    }
}

struct ShutdownState {
    shutdown: CancellationToken,
    manager: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    bridge: Arc<PlayerBridge>,
    data_dir_lock: tokio::sync::Mutex<Option<std::fs::File>>,
    done: tokio::sync::OnceCell<()>,
}

/// A running vibecast server: the shared player bridge plus the per-player
/// orchestrator. No Cast device exists until a player registers; each registered
/// player gets its own receiver.
///
/// Dropping it leaves the server running with no way to stop it: call
/// [`shutdown`](Self::shutdown).
#[derive(Clone)]
pub struct RunningReceiver {
    shutdown_state: Arc<ShutdownState>,
    bridge: Arc<PlayerBridge>,
    inproc_tx: mpsc::UnboundedSender<InProcControl>,
    settings: SettingsService,
    next_inproc_epoch: Arc<AtomicU64>,
    /// Player-bridge port actually serving (players connect here to register).
    pub player_port: u16,
    /// Best-effort LAN IP at the start. Without [`PlatformInputs::local_ip`], each new
    /// receiver detects its own. Senders receive the address they connected to
    /// when the connection provides a usable one.
    pub local_ip: String,
}

/// Registration guard for an in-process sink registered via
/// [`RunningReceiver::register_sink`].
///
/// Unregisters automatically on drop if [`Self::unregister`] was not called.
pub struct SinkHandle {
    player_id: String,
    epoch: u64,
    inproc_tx: mpsc::UnboundedSender<InProcControl>,
    bridge: Arc<PlayerBridge>,
    disarmed: bool,
}

fn release_inproc_slot(
    inproc_tx: Option<&mpsc::UnboundedSender<InProcControl>>,
    bridge: &PlayerBridge,
    player_id: &str,
    epoch: u64,
) {
    if let Some(tx) = inproc_tx {
        if tx
            .send(InProcControl::Disconnect {
                player_id: player_id.to_string(),
                epoch,
                ack: None,
            })
            .is_ok()
        {
            return;
        }
    }
    bridge.release_inproc_player(player_id, epoch);
}

struct PendingSinkClaim<'a> {
    player_id: &'a str,
    epoch: u64,
    inproc_tx: &'a mpsc::UnboundedSender<InProcControl>,
    bridge: &'a PlayerBridge,
    disarmed: bool,
    sent_register: bool,
}

impl Drop for PendingSinkClaim<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        release_inproc_slot(
            self.sent_register.then_some(self.inproc_tx),
            self.bridge,
            self.player_id,
            self.epoch,
        );
    }
}

impl SinkHandle {
    /// Unregister this in-process sink and await teardown of its Cast receiver.
    pub async fn unregister(mut self) {
        self.disarmed = true;
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        if self
            .inproc_tx
            .send(InProcControl::Disconnect {
                player_id: self.player_id.clone(),
                epoch: self.epoch,
                ack: Some(ack_tx),
            })
            .is_ok()
            && ack_rx.await.is_ok()
        {
            return;
        }
        self.bridge
            .release_inproc_player(&self.player_id, self.epoch);
    }
}

impl Drop for SinkHandle {
    fn drop(&mut self) {
        if !self.disarmed {
            release_inproc_slot(
                Some(&self.inproc_tx),
                &self.bridge,
                &self.player_id,
                self.epoch,
            );
        }
    }
}

impl RunningReceiver {
    /// Register an in-process [`Player`] sink directly without opening a
    /// WebSocket connection to `/player`. Returns once its Cast receiver runs or has
    /// failed to start. It replaces a WebSocket player with the same id.
    pub async fn register_sink(
        &self,
        mut registration: PlayerRegistration,
        player: Arc<dyn Player>,
        reports: mpsc::Receiver<PlayerReport>,
    ) -> Result<SinkHandle, PlatformError> {
        if self.shutdown_state.shutdown.is_cancelled() {
            return Err(PlatformError::Stopped);
        }
        normalize_and_validate_registration(&mut registration)
            .map_err(|error| PlatformError::InvalidRegistration(error.0))?;
        let player_id = registration.player_id.clone();
        let settings = self.settings.player(player_id.clone())?;
        let epoch = self.next_inproc_epoch.fetch_add(1, Ordering::Relaxed);
        let Some(ws_watermark) = self.bridge.claim_inproc_player(&player_id, epoch) else {
            return Err(PlatformError::InvalidRegistration(
                "player_id is already owned by an active in-process sink",
            ));
        };

        let mut claim = PendingSinkClaim {
            player_id: &player_id,
            epoch,
            inproc_tx: &self.inproc_tx,
            bridge: &self.bridge,
            disarmed: false,
            sent_register: false,
        };

        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        if self
            .inproc_tx
            .send(InProcControl::Register {
                registration: Box::new(registration),
                player,
                reports,
                settings,
                epoch,
                ws_watermark,
                ack: ack_tx,
            })
            .is_err()
        {
            return Err(PlatformError::Stopped);
        }
        claim.sent_register = true;

        match ack_rx.await {
            Ok(Ok(())) => {
                claim.disarmed = true;
                let sink_player_id = claim.player_id.to_owned();
                drop(claim);
                Ok(SinkHandle {
                    player_id: sink_player_id,
                    epoch,
                    inproc_tx: self.inproc_tx.clone(),
                    bridge: self.bridge.clone(),
                    disarmed: false,
                })
            }
            Ok(Err(err)) => {
                claim.sent_register = false;
                Err(err)
            }
            Err(_) => {
                claim.sent_register = false;
                Err(PlatformError::Stopped)
            }
        }
    }

    /// Cooperatively tear everything down: cancel the orchestrator (which stops
    /// every per-player receiver), then stop the shared bridge.
    ///
    /// Safe for concurrent calls across [`RunningReceiver`] clones: every caller
    /// awaits the same single-shot teardown sequence.
    pub async fn shutdown(self) {
        self.shutdown_state
            .done
            .get_or_init(|| async {
                self.shutdown_state.shutdown.cancel();
                let mut manager = self.shutdown_state.manager.lock().await;
                // Taken out only when done: if this caller is cancelled, the next one
                // goes on waiting.
                if let Some(handle) = manager.as_mut() {
                    if tokio::time::timeout(Duration::from_secs(15), &mut *handle)
                        .await
                        .is_err()
                    {
                        tracing::warn!("orchestrator did not stop within 15s; aborting it");
                        handle.abort();
                        let _ = handle.await;
                    }
                }
                *manager = None;
                // `stop` has a shorter limit of its own; this one is a backstop.
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), self.shutdown_state.bridge.stop())
                        .await;
                // Release `server.lock` only after both the orchestrator and bridge stop.
                drop(self.shutdown_state.data_dir_lock.lock().await.take());
            })
            .await;
    }
}

/// Start the vibecast server against injected platform inputs.
///
/// Returns once the shared player bridge is listening and the orchestrator is
/// running. Players then register over the bridge and each is given its own Cast
/// receiver; `observer` hears when each one starts and stops.
pub async fn run(
    config: Config,
    inputs: PlatformInputs,
    observer: Option<Arc<dyn PlayerObserver>>,
) -> Result<RunningReceiver, PlatformError> {
    let PlatformInputs {
        data_dir,
        certs_path,
        advertise_mdns,
        local_ip,
        auth_provider,
        extra_apps,
        media_processors,
        allow_loopback_proxy,
        managed_players,
    } = inputs;
    let ManagedPlayers {
        loopback_only: loopback_only_players,
        tokens: player_tokens,
        decorator: player_decorator,
    } = managed_players;

    let model = config.device.model.clone();
    let bind_host = config.network.bind_host.clone();
    let dir_for_init = data_dir.clone();
    let (installation_id, data_dir_lock) = tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&dir_for_init).map_err(|source| PlatformError::StateWrite {
            path: dir_for_init.clone(),
            source,
        })?;
        let lock = lock_data_dir(&dir_for_init);
        let id = load_or_create_installation_id(&dir_for_init)?;
        Ok::<_, PlatformError>((id, lock))
    })
    .await??;

    // --- HTTP client for the CRL (each player's apps get their own) ---
    let http_timeout = resolve_http_timeout(&config);
    let http = build_http_client(&config.cast.user_agent, http_timeout, Default::default())?;

    // --- certificates / identity provider (shared across every per-player receiver) ---
    let identity_provider =
        build_identity_provider(&config, &data_dir, &certs_path, auth_provider).await?;
    let bundle = identity_provider.active_bundle();
    let resolver = CertResolver::new(&bundle)?;

    // --- apps (extra_apps can override built-in providers by app_key or app_id) ---
    let registry = AppRegistry::new(merge_app_providers(
        build_app_providers(allow_loopback_proxy),
        extra_apps,
    ))?;
    tracing::info!(
        apps = ?registry
            .all()
            .iter()
            .map(|app| {
                let manifest = &app.manifest;
                (manifest.app_key, manifest.display_name, manifest.app_ids)
            })
            .collect::<Vec<_>>(),
        "registered app providers"
    );
    let catalog = SettingsCatalog::new(
        registry
            .all()
            .iter()
            .map(|app| app.manifest.settings.clone())
            .collect(),
    )?;
    let settings = SettingsService::new(
        catalog,
        Arc::new(FileSettingsPersistence::new(data_dir.join(SETTINGS_FILE))),
    )
    .await?;

    // --- shared player bridge (registration + proxy hosting) ---
    let (events_tx, events_rx) = mpsc::channel(64);
    let (inproc_tx, inproc_rx) = mpsc::unbounded_channel();
    let bridge = Arc::new(
        PlayerBridge::new(
            bind_host.clone(),
            config.network.player_port,
            events_tx,
            settings.clone(),
        )
        .with_loopback_only_players(loopback_only_players)
        .with_player_tokens(player_tokens),
    );
    bridge.start().await.map_err(|source| PlatformError::Bind {
        what: "player bridge",
        port: config.network.player_port,
        source,
    })?;
    let player_port = bridge.serving_port().unwrap_or(config.network.player_port);

    // Google's current CRL replaces the one in the bundle, which ages, unless the
    // identity provider looks after it.
    let (crl_tx, crl_updates) = mpsc::channel(1);
    if let Some(delay) = first_crl_fetch(identity_provider.as_ref(), &bundle) {
        tokio::spawn(async move {
            let first = tokio::time::Instant::now() + delay;
            let refresh = refresh_crl(&http, CRL_URL, first, FIRST_CRL_RETRY, CRL_REFRESH, &crl_tx);
            tokio::select! {
                () = crl_tx.closed() => {}
                () = refresh => {}
            }
        });
    }

    let pipeline = MediaPipeline::with_default_negotiator(media_processors);

    // --- per-player orchestrator ---
    let manager_config = ManagerConfig {
        bridge: bridge.clone(),
        registry,
        installation_id,
        http_timeout,
        data_dir,
        model,
        volume: initial_volume(&config),
        user_agent: config.cast.user_agent.clone(),
        cast_device_capabilities: config.cast.device_capabilities,
        pipeline,
        resolver,
        identity_provider,
        crl_updates,
        bind_host: bind_host.clone(),
        local_ip: local_ip.clone(),
        eureka: EurekaConfig {
            manufacturer: config.device.manufacturer.clone(),
            locale: config.device.locale.clone(),
            country_code: config.device.country_code.clone(),
            build_version: config.cast.build_version.clone(),
            build_revision: config.cast.build_revision.clone(),
            capabilities: config.device.capabilities.clone(),
        },
        advertise_mdns,
        allow_loopback_proxy,
        cert_rotation_poll: config.network.cert_rotation_poll,
        observer,
        player_decorator,
    };
    let shutdown = CancellationToken::new();
    let manager = PlayerManager::new(manager_config, bundle);
    let manager_done = manager.run(events_rx, inproc_rx, shutdown.clone());
    let manager_task = tokio::spawn(manager_done);
    let shutdown_state = Arc::new(ShutdownState {
        shutdown,
        manager: tokio::sync::Mutex::new(Some(manager_task)),
        bridge: bridge.clone(),
        data_dir_lock: tokio::sync::Mutex::new(data_dir_lock),
        done: tokio::sync::OnceCell::new(),
    });

    Ok(RunningReceiver {
        shutdown_state,
        bridge,
        inproc_tx,
        settings,
        next_inproc_epoch: Arc::new(AtomicU64::new(1 << 62)),
        player_port,
        local_ip: local_ip.unwrap_or_else(|| detect_local_ip(&bind_host)),
    })
}

async fn build_identity_provider(
    config: &Config,
    data_dir: &Path,
    certs_path: &Path,
    auth_provider: Option<Arc<dyn IdentityProvider>>,
) -> Result<Arc<dyn IdentityProvider>, PlatformError> {
    if let Some(provider) = auth_provider {
        return Ok(provider);
    }
    match config.auth.provider {
        AuthProviderKind::Manifest => {
            if config.auth.has_external_fields() {
                tracing::warn!("the external auth settings need `auth.provider = \"external\"`");
            }
            auth::warn_if_permissive_secret_file(certs_path, "certificate manifest").await;
            let manifest_path = certs_path.to_path_buf();
            let store = tokio::task::spawn_blocking(move || {
                CertificateStore::from_manifest_path(&manifest_path).map_err(|source| {
                    PlatformError::Manifest {
                        path: manifest_path,
                        source,
                    }
                })
            })
            .await??;
            Ok(Arc::new(ManifestIdentityProvider::new(store)))
        }
        AuthProviderKind::External => {
            let url = config.auth.url.clone().ok_or_else(|| {
                PlatformError::AuthConfig(
                    "external auth provider requires `auth.url` (`--auth-url`)".into(),
                )
            })?;
            let tls_key = config
                .auth
                .tls_key
                .as_deref()
                .map(|raw| resolve_data_path(data_dir, raw, "auth.tls_key"))
                .transpose()?;
            let token_file = config
                .auth
                .token_file
                .as_deref()
                .map(|raw| resolve_data_path(data_dir, raw, "auth.token_file"))
                .transpose()?;
            Ok(Arc::new(
                ExternalIdentityProvider::connect(ExternalAuthConfig {
                    url,
                    tls_key,
                    token_file,
                    bearer_token: None,
                    allow_cert_mismatch: config.auth.allow_cert_mismatch,
                })
                .await?,
            ))
        }
    }
}

fn merge_app_providers(
    builtins: Vec<Arc<dyn AppProvider>>,
    extra: Vec<Arc<dyn AppProvider>>,
) -> Vec<Arc<dyn AppProvider>> {
    if extra.is_empty() {
        return builtins;
    }
    let extra_manifests: Vec<_> = extra.iter().map(|p| p.manifest()).collect();
    let mut merged: Vec<Arc<dyn AppProvider>> = builtins
        .into_iter()
        .filter(|builtin| {
            let bm = builtin.manifest();
            !extra_manifests.iter().any(|em| {
                em.app_key == bm.app_key || em.app_ids.iter().any(|id| bm.app_ids.contains(id))
            })
        })
        .collect();
    merged.extend(extra);
    merged
}

/// Resolve a `Path` against `data_dir` when relative.
#[must_use]
pub fn resolve_path(data_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        data_dir.join(path)
    }
}

fn resolve_data_path(data_dir: &Path, raw: &str, field: &str) -> Result<PathBuf, PlatformError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PlatformError::AuthConfig(format!(
            "`{field}` must not be empty"
        )));
    }
    Ok(resolve_path(data_dir, Path::new(trimmed)))
}

/// Claim `data_dir` for the life of the returned file. A second server may run on it,
/// for example with the same certificates, but each one saves its own copy of all
/// settings, so warn.
fn lock_data_dir(data_dir: &Path) -> Option<std::fs::File> {
    let path = data_dir.join(LOCK_FILE);
    #[cfg(unix)]
    let file = match rustix::fs::open(
        &path,
        rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => std::fs::File::from(fd),
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "cannot create the lock file");
            return None;
        }
    };
    #[cfg(not(unix))]
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "cannot create the lock file");
            return None;
        }
    };
    #[cfg(unix)]
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(rustix::io::Errno::WOULDBLOCK) => {
            tracing::warn!(
                data_dir = %data_dir.display(),
                "another server uses this data dir; the two overwrite each other's app \
                 settings, so give each its own"
            );
            return None;
        }
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "cannot lock the data dir");
            return None;
        }
    }
    let pattern = settings_temp_name("*");
    let (prefix, suffix) = pattern.split_once('*').expect("the name holds the id");
    // A crash during a save leaves its file. A recent one may belong to a server that
    // runs without the lock.
    for entry in std::fs::read_dir(data_dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let is_temp = name.starts_with(prefix) && name.ends_with(suffix);
        let age = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .map(|modified| modified.elapsed().unwrap_or_default());
        if is_temp && age.is_ok_and(|age| age > STALE_TEMP_AGE) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Some(file)
}

/// The name of the file that a settings save writes first.
fn settings_temp_name(id: &str) -> String {
    format!(".{SETTINGS_FILE}.{id}.tmp")
}

fn load_or_create_installation_id(data_dir: &Path) -> Result<uuid::Uuid, PlatformError> {
    let path = data_dir.join(INSTALLATION_ID_FILE);
    match std::fs::read_to_string(&path) {
        // The creator that wins the `create_new` race makes the file visible
        // before its UUID write lands: an empty file may be mid-creation. Wait
        // out that window exactly like an AlreadyExists loser.
        Ok(value) if is_blank(&value) => read_concurrently_created_installation_id(&path),
        Ok(value) => parse_installation_id(&path, &value),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_installation_id(&path),
        Err(source) => Err(PlatformError::StateRead { path, source }),
    }
}

/// Whether nothing was written. A power loss can leave NULs in place of the text.
fn is_blank(value: &str) -> bool {
    value.trim_matches('\0').trim().is_empty()
}

fn parse_installation_id(path: &Path, value: &str) -> Result<uuid::Uuid, PlatformError> {
    uuid::Uuid::parse_str(value.trim()).map_err(|source| PlatformError::InvalidInstallationId {
        path: path.to_path_buf(),
        source,
    })
}

fn create_installation_id(path: &Path) -> Result<uuid::Uuid, PlatformError> {
    let id = uuid::Uuid::new_v4();
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => {
            let written = file
                .write_all(id.to_string().as_bytes())
                .and_then(|()| file.sync_all());
            if let Err(source) = written {
                // Not an id for the next start to read.
                let _ = std::fs::remove_file(path);
                return Err(PlatformError::StateWrite {
                    path: path.to_path_buf(),
                    source,
                });
            }
            Ok(id)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            read_concurrently_created_installation_id(path)
        }
        Err(source) => Err(PlatformError::StateWrite {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn read_concurrently_created_installation_id(path: &Path) -> Result<uuid::Uuid, PlatformError> {
    // The winning process creates the file before writing its UUID. Wait up to 2 s
    // for that write: a loaded machine can deschedule the winner in between.
    for _ in 0..100 {
        let value = match std::fs::read_to_string(path) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return create_installation_id(path);
            }
            Err(source) => {
                return Err(PlatformError::StateRead {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        if let Ok(id) = uuid::Uuid::parse_str(value.trim()) {
            return Ok(id);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // Re-open and lock in place instead of unlinking so concurrent waiters never
    // delete a freshly written valid id or diverge on separate UUIDs.
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return create_installation_id(path);
        }
        Err(source) => {
            return Err(PlatformError::StateRead {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    #[cfg(unix)]
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).map_err(|source| {
        PlatformError::StateWrite {
            path: path.to_path_buf(),
            source: source.into(),
        }
    })?;
    use std::io::{Read as _, Seek as _, SeekFrom};
    file.seek(SeekFrom::Start(0))
        .map_err(|source| PlatformError::StateRead {
            path: path.to_path_buf(),
            source,
        })?;
    let mut value = String::new();
    file.read_to_string(&mut value)
        .map_err(|source| PlatformError::StateRead {
            path: path.to_path_buf(),
            source,
        })?;
    if is_blank(&value) {
        let id = uuid::Uuid::new_v4();
        file.set_len(0)
            .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()))
            .and_then(|()| file.write_all(id.to_string().as_bytes()))
            .and_then(|()| file.sync_all())
            .map_err(|source| PlatformError::StateWrite {
                path: path.to_path_buf(),
                source,
            })?;
        return Ok(id);
    }
    parse_installation_id(path, &value)
}

/// Install the process-default rustls crypto provider (aws-lc-rs). Does nothing if
/// one is already installed. Each binding calls this once at startup.
pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// The compiled-in app providers. `allow_loopback` lets the default media app accept
/// loopback URLs; it must match the hub's policy.
fn build_app_providers(allow_loopback: bool) -> Vec<Arc<dyn AppProvider>> {
    let default_media = if allow_loopback {
        DefaultMedia::allowing_loopback()
    } else {
        DefaultMedia::new()
    };
    vec![
        Arc::new(SvtPlay::new()),
        Arc::new(Tv4Play::new()),
        Arc::new(Viaplay::new()),
        Arc::new(PrimeVideo::new()),
        Arc::new(SpotifyApp::default()),
        Arc::new(YouTube::new()),
        Arc::new(Dazn::new()),
        Arc::new(AudibleApp::default()),
        Arc::new(default_media),
    ]
}

#[derive(Debug)]
struct FileSettingsPersistence {
    path: PathBuf,
}

impl FileSettingsPersistence {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn load_file(&self) -> Result<PersistedSettings, FileSettingsError> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PersistedSettings::default())
            }
            Err(source) => {
                return Err(FileSettingsError::Read {
                    path: self.path.clone(),
                    source,
                })
            }
        };
        let file: SettingsFile =
            serde_json::from_slice(&bytes).map_err(|source| FileSettingsError::Parse {
                path: self.path.clone(),
                line: source.line(),
                column: source.column(),
            })?;
        if file.version != SETTINGS_VERSION {
            return Err(FileSettingsError::UnsupportedVersion {
                path: self.path.clone(),
                version: file.version,
            });
        }
        Ok(file.into())
    }

    fn save_file(&self, settings: &PersistedSettings) -> Result<(), FileSettingsError> {
        let mut bytes = serde_json::to_vec_pretty(&SettingsFile::from(settings.clone()))
            .map_err(FileSettingsError::Serialize)?;
        bytes.push(b'\n');

        let temp_path = self
            .path
            .with_file_name(settings_temp_name(&uuid::Uuid::new_v4().to_string()));
        let result = self.write_temp_and_replace(&temp_path, &bytes);
        if result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        result
    }

    fn write_temp_and_replace(
        &self,
        temp_path: &Path,
        bytes: &[u8],
    ) -> Result<(), FileSettingsError> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temp_path)
            .map_err(|source| FileSettingsError::Write {
                path: self.path.clone(),
                source,
            })?;
        file.write_all(bytes)
            .map_err(|source| FileSettingsError::Write {
                path: self.path.clone(),
                source,
            })?;
        file.sync_all().map_err(|source| FileSettingsError::Write {
            path: self.path.clone(),
            source,
        })?;
        std::fs::rename(temp_path, &self.path).map_err(|source| FileSettingsError::Write {
            path: self.path.clone(),
            source,
        })?;
        if let Some(parent) = self.path.parent() {
            // The new file is in place, so this is no failed save. Not every file
            // system can sync a directory.
            let synced = std::fs::File::open(parent).and_then(|directory| directory.sync_all());
            if let Err(error) = synced {
                tracing::warn!(%error, "a power loss may undo the latest settings change");
            }
        }
        Ok(())
    }
}

#[async_trait]
impl SettingsPersistence for FileSettingsPersistence {
    async fn load(&self) -> Result<PersistedSettings, PersistenceError> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            FileSettingsPersistence::new(path)
                .load_file()
                .map_err(|error| Box::new(error) as PersistenceError)
        })
        .await
        .map_err(|error| Box::new(error) as PersistenceError)?
    }

    async fn save(&self, settings: &PersistedSettings) -> Result<(), PersistenceError> {
        let path = self.path.clone();
        let settings = settings.clone();
        tokio::task::spawn_blocking(move || {
            FileSettingsPersistence::new(path)
                .save_file(&settings)
                .map_err(|error| Box::new(error) as PersistenceError)
        })
        .await
        .map_err(|error| Box::new(error) as PersistenceError)?
    }
}

#[derive(Debug, thiserror::Error)]
enum FileSettingsError {
    #[error("reading settings file {path}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    // Without the text of the JSON error, which can quote a value.
    #[error("settings file {path} is invalid at line {line}, column {column}")]
    Parse {
        path: PathBuf,
        line: usize,
        column: usize,
    },
    #[error("unsupported settings file version {version} in {path}")]
    UnsupportedVersion { path: PathBuf, version: u32 },
    #[error("serializing settings file")]
    Serialize(#[source] serde_json::Error),
    #[error("writing settings file {path}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettingsFile {
    version: u32,
    revision: u64,
    apps: BTreeMap<String, SettingsFileApp>,
    players: BTreeMap<String, BTreeMap<String, SettingsFileApp>>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettingsFileApp {
    revision: u64,
    values: BTreeMap<String, SettingValue>,
}

impl From<PersistedSettings> for SettingsFile {
    fn from(settings: PersistedSettings) -> Self {
        Self {
            version: SETTINGS_VERSION,
            revision: settings.revision,
            apps: settings
                .apps
                .into_iter()
                .map(|(app, settings)| (app, settings.into()))
                .collect(),
            players: settings
                .players
                .into_iter()
                .map(|(player, apps)| {
                    (
                        player,
                        apps.into_iter()
                            .map(|(app, settings)| (app, settings.into()))
                            .collect(),
                    )
                })
                .collect(),
        }
    }
}

impl From<SettingsFile> for PersistedSettings {
    fn from(file: SettingsFile) -> Self {
        Self {
            revision: file.revision,
            apps: file
                .apps
                .into_iter()
                .map(|(app, settings)| (app, settings.into()))
                .collect(),
            players: file
                .players
                .into_iter()
                .map(|(player, apps)| {
                    (
                        player,
                        apps.into_iter()
                            .map(|(app, settings)| (app, settings.into()))
                            .collect(),
                    )
                })
                .collect(),
        }
    }
}

impl From<PersistedAppSettings> for SettingsFileApp {
    fn from(settings: PersistedAppSettings) -> Self {
        Self {
            revision: settings.revision,
            values: settings.values,
        }
    }
}

impl From<SettingsFileApp> for PersistedAppSettings {
    fn from(settings: SettingsFileApp) -> Self {
        Self {
            revision: settings.revision,
            values: settings.values,
        }
    }
}

fn initial_volume(config: &Config) -> Volume {
    let defaults = VolumeConfig::default();
    Volume {
        level: unit_interval_or("volume.level", config.volume.level, defaults.level),
        muted: config.volume.muted,
        control_type: Some("attenuation".to_string()),
        step_interval: Some(unit_interval_or(
            "volume.step_interval",
            config.volume.step_interval,
            defaults.step_interval,
        )),
    }
}

fn unit_interval_or(key: &str, configured: f64, default: f64) -> f64 {
    if (0.0..=1.0).contains(&configured) {
        return configured;
    }
    tracing::warn!(
        configured,
        default,
        "{key} is outside 0.0 to 1.0; using default"
    );
    default
}

const MAX_HTTP_TIMEOUT_SECS: f64 = 86_400.0;

fn resolve_http_timeout(config: &Config) -> Duration {
    let raw = config.network.http_timeout;
    let timeout_secs = if raw.is_finite() && raw >= 0.001 {
        if raw > MAX_HTTP_TIMEOUT_SECS {
            tracing::warn!(
                configured_secs = raw,
                max_secs = MAX_HTTP_TIMEOUT_SECS,
                "clamping network.http_timeout to 24h maximum"
            );
            MAX_HTTP_TIMEOUT_SECS
        } else {
            raw
        }
    } else {
        let default = vibecast_sdk::AppContext::DEFAULT_HTTP_TIMEOUT;
        tracing::warn!(
            configured_secs = raw,
            default_secs = default.as_secs_f64(),
            "invalid network.http_timeout; using default"
        );
        return default;
    };
    Duration::from_secs_f64(timeout_secs)
}

/// Build an app HTTP client that keeps its cookies in `jar`.
fn build_http_client(
    user_agent: &str,
    timeout: Duration,
    jar: Arc<reqwest::cookie::Jar>,
) -> Result<reqwest::Client, PlatformError> {
    reqwest::Client::builder()
        .user_agent(user_agent)
        .cookie_provider(jar)
        // Request URLs can carry tokens, which a redirect must not pass on.
        .referer(false)
        .timeout(timeout)
        .build()
        .map_err(PlatformError::HttpClient)
}

/// How long to delay the first CRL fetch, or `None` if `provider` manages the CRL.
fn first_crl_fetch(
    provider: &dyn IdentityProvider,
    bundle: &CertificateBundle,
) -> Option<Duration> {
    // An embedded CRL serves for now, so its replacement need not slow the start.
    let delay = bundle
        .crl
        .as_ref()
        .map_or(Duration::ZERO, |_| FIRST_CRL_RETRY);
    (!provider.manages_crl()).then_some(delay)
}

/// Send the current CRL to `updates`, at `first` and after each `period`.
async fn refresh_crl(
    http: &reqwest::Client,
    url: &str,
    first: tokio::time::Instant,
    first_retry: Duration,
    period: Duration,
    updates: &mpsc::Sender<Vec<u8>>,
) {
    tokio::time::sleep_until(first).await;
    while updates
        .send(resolve_crl(http, url, first_retry).await)
        .await
        .is_ok()
    {
        tokio::time::sleep(period).await;
    }
}

/// Fetch the device-auth CRL from `url`, trying again until it works. Failure is
/// not fatal: most senders authenticate without a CRL.
async fn resolve_crl(http: &reqwest::Client, url: &str, first_retry: Duration) -> Vec<u8> {
    let mut retry = first_retry;
    loop {
        match fetch_crl(http, url).await {
            Ok(crl) => {
                tracing::info!(bytes = crl.len(), "fetched Cast CRL");
                return crl;
            }
            Err(error) => tracing::warn!(
                error,
                retry_secs = retry.as_secs(),
                "CRL fetch failed; trying again later"
            ),
        }
        tokio::time::sleep(retry).await;
        retry = (retry * 2).min(MAX_CRL_RETRY);
    }
}

/// Allow this process more open files than the usual default of 1024, or 256 on
/// macOS: under attack, each listener of each receiver holds up to
/// `vibecast_net::MAX_CONNECTIONS`, and the eureka ones a copy of each.
#[cfg(unix)]
pub fn raise_open_file_limit() {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

    // macOS accepts no more than this by default.
    const WANTED: u64 = 10_240;
    let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
    let wanted = maximum.map_or(WANTED, |max| max.min(WANTED));
    if current.is_some_and(|current| current < wanted) {
        let limit = Rlimit {
            current: Some(wanted),
            maximum,
        };
        if let Err(error) = setrlimit(Resource::Nofile, limit) {
            tracing::warn!(%error, "could not raise the open file limit");
        }
    }
}

async fn fetch_crl(http: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let response = http
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|error| error_chain(&error))?;
    let crl = read_body_bounded(response, MAX_CRL_BYTES).await?;
    // It would replace a usable one.
    if crl.is_empty() {
        return Err("empty reply".into());
    }
    Ok(crl)
}

/// Directives for a tracing `EnvFilter`: `spec`, or `info` if it is missing or blank.
///
/// Below `info`, two dependencies log cookies and player frames, whose URLs can carry
/// tokens. A plain level therefore leaves them at `info`; `spec` can still name them.
#[must_use]
pub fn log_directives(spec: Option<&str>) -> String {
    let spec = spec
        .filter(|spec| !spec.trim().is_empty())
        .unwrap_or("info");
    let verbose = spec.split(',').any(|directive| {
        let level = directive.trim().parse::<tracing::Level>();
        level.is_ok_and(|level| level > tracing::Level::INFO)
    });
    if verbose {
        format!("tungstenite=info,cookie_store=info,{spec}")
    } else {
        spec.to_owned()
    }
}

/// Render an error and its full `source()` chain into one readable line.
#[must_use]
pub fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        // Some errors already end with the text of their cause.
        if !message.ends_with(&cause_text) {
            message.push_str(": ");
            message.push_str(&cause_text);
        }
        source = cause.source();
    }
    message
}

/// Best-effort LAN IP: use an explicit bind IP if given, 127.0.0.1 for a loopback
/// host name, else the address the kernel would route to the internet (sends no packets).
/// Without a route that is 127.0.0.1, which senders cannot reach.
pub fn detect_local_ip(bind_host: &str) -> String {
    if vibecast_sdk::is_loopback_host_str(bind_host) && bind_host.parse::<IpAddr>().is_err() {
        return "127.0.0.1".to_string();
    }
    if !vibecast_sdk::is_wildcard_host_str(bind_host) {
        if let Ok(ip) = bind_host.parse::<IpAddr>() {
            return ip.to_string();
        }
    }
    UdpSocket::bind(("0.0.0.0", 0))
        .and_then(|socket| {
            socket.connect(("8.8.8.8", 80))?;
            socket.local_addr()
        })
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_providers_are_registered() {
        let providers = build_app_providers(false);
        let keys: Vec<&str> = providers.iter().map(|app| app.manifest().app_key).collect();
        assert!(keys.contains(&"svtplay"));
        assert!(keys.contains(&"tv4play"));
        assert!(keys.contains(&"viaplay"));
        assert!(keys.contains(&"primevideo"));
        assert!(keys.contains(&"youtube"));
        assert!(keys.contains(&"dazn"));
        assert!(keys.contains(&"audible"));
        assert!(keys.contains(&"default_media"));
    }

    #[tokio::test]
    async fn default_media_follows_the_loopback_policy_of_the_receiver() {
        let request: vibecast_sdk::LoadRequest = serde_json::from_value(serde_json::json!({
            "requestId": 1,
            "media": { "contentId": "http://127.0.0.1:8123/tts.mp3", "contentType": "audio/mpeg" },
        }))
        .unwrap();
        for allow_loopback in [false, true] {
            let registry = AppRegistry::new(build_app_providers(allow_loopback)).unwrap();
            let app = registry.get("CC1AD845").unwrap();
            let ctx = vibecast_sdk::AppContext::new(
                "s",
                "s",
                "CC1AD845",
                reqwest::Client::new(),
                vibecast_sdk::ReceiverContext::new("Hall", "Cast Audio", "d", PathBuf::new()),
                Arc::new(vibecast_sdk::NoopSenderChannel),
            );
            let session = app
                .provider
                .launch(&ctx, vibecast_sdk::LaunchCredentials::default())
                .await
                .unwrap();
            let resolved = session.resolve_media(&ctx, &request).await;
            assert_eq!(resolved.is_ok(), allow_loopback);
        }
    }

    #[tokio::test]
    async fn settings_file_is_missing_by_default_strict_and_reconciled() {
        let data_dir = temp_data_dir("settings-file-strict");
        let path = data_dir.join(SETTINGS_FILE);
        let persistence = Arc::new(FileSettingsPersistence::new(path.clone()));

        SettingsService::new(SettingsCatalog::default(), persistence.clone())
            .await
            .unwrap();

        for invalid in [
            "not json",
            r#"{"version":2,"revision":0,"apps":{},"players":{}}"#,
            r#"{"version":1,"revision":0,"apps":{},"players":{},"unknown":true}"#,
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(matches!(
                SettingsService::new(SettingsCatalog::default(), persistence.clone()).await,
                Err(SettingsServiceError::Persistence(_))
            ));
        }

        std::fs::write(
            &path,
            r#"{"version":1,"revision":0,"apps":{"unknown":{"revision":0,"values":{}}},"players":{}}"#,
        )
        .unwrap();
        SettingsService::new(SettingsCatalog::default(), persistence)
            .await
            .unwrap();
        let normalized: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(normalized["apps"], serde_json::json!({}));

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[tokio::test]
    async fn settings_file_save_replaces_with_synced_versioned_json() {
        let data_dir = temp_data_dir("settings-file-save");
        let path = data_dir.join(SETTINGS_FILE);
        let persistence = FileSettingsPersistence::new(path.clone());
        let settings = PersistedSettings {
            revision: 4,
            ..PersistedSettings::default()
        };

        persistence.save(&settings).await.unwrap();
        assert_eq!(persistence.load().await.unwrap(), settings);
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(json["version"], SETTINGS_VERSION);

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[tokio::test]
    async fn a_redirect_does_not_pass_on_the_url_before_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/first?token=secret", server.local_addr().unwrap());
        let client = build_http_client("", Duration::from_secs(5), Arc::default()).unwrap();
        let request = tokio::spawn(client.get(url).send());
        let mut received = String::new();
        for reply in ["302 Found\r\nLocation: /second", "200 OK"] {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut buffer = [0; 4096];
            let length = stream.read(&mut buffer).await.unwrap();
            received = String::from_utf8_lossy(&buffer[..length]).into_owned();
            let reply =
                format!("HTTP/1.1 {reply}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
        assert!(request.await.unwrap().unwrap().status().is_success());
        assert!(received.starts_with("GET /second "), "{received}");
        assert!(!received.contains("secret"), "{received}");
    }

    #[tokio::test]
    async fn clients_with_the_same_jar_share_their_cookies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", server.local_addr().unwrap());
        let jar = Arc::<reqwest::cookie::Jar>::default();
        let mut received = String::new();
        for _ in 0..2 {
            let client = build_http_client("", Duration::from_secs(5), jar.clone()).unwrap();
            let request = tokio::spawn(client.get(&url).send());
            let (mut stream, _) = server.accept().await.unwrap();
            let mut buffer = [0; 4096];
            let length = stream.read(&mut buffer).await.unwrap();
            received = String::from_utf8_lossy(&buffer[..length]).to_ascii_lowercase();
            let reply = b"HTTP/1.1 200 OK\r\nSet-Cookie: signed-in=yes\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(reply).await.unwrap();
            assert!(request.await.unwrap().unwrap().status().is_success());
        }
        assert!(received.contains("cookie: signed-in=yes"), "{received}");
    }

    fn temp_data_dir(label: &str) -> PathBuf {
        let data_dir = std::env::temp_dir().join(format!(
            "vibecast-platform-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&data_dir).unwrap();
        data_dir
    }

    #[test]
    fn installation_id_is_created_and_reused() {
        let data_dir = temp_data_dir("installation-id");

        let first = load_or_create_installation_id(&data_dir).unwrap();
        let second = load_or_create_installation_id(&data_dir).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            std::fs::read_to_string(data_dir.join(INSTALLATION_ID_FILE)).unwrap(),
            first.to_string()
        );

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn invalid_installation_id_is_rejected() {
        let data_dir = temp_data_dir("invalid-installation-id");
        std::fs::write(data_dir.join(INSTALLATION_ID_FILE), "not-a-uuid").unwrap();

        assert!(matches!(
            load_or_create_installation_id(&data_dir),
            Err(PlatformError::InvalidInstallationId { .. })
        ));

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn concurrent_installation_id_creation_selects_one_id() {
        let data_dir = temp_data_dir("concurrent-installation-id");
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let data_dir = data_dir.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    load_or_create_installation_id(&data_dir).unwrap()
                })
            })
            .collect();
        let ids: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        assert_eq!(ids[0], ids[1]);
        assert_eq!(ids[0], load_or_create_installation_id(&data_dir).unwrap());
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn empty_in_progress_installation_id_waits_for_the_write() {
        let data_dir = temp_data_dir("installation-id-in-progress");
        let path = data_dir.join(INSTALLATION_ID_FILE);
        // Reproduce the winning creator's publication window: the file exists,
        // but its UUID write has not landed yet.
        std::fs::write(&path, b"").unwrap();
        let id = uuid::Uuid::new_v4();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            std::fs::write(&path, id.to_string()).unwrap();
            id
        });
        // The reader must not treat the mid-write empty file as corrupt.
        assert_eq!(
            load_or_create_installation_id(&data_dir).unwrap(),
            writer.join().unwrap()
        );

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn an_abandoned_empty_installation_id_is_replaced() {
        let data_dir = temp_data_dir("installation-id-abandoned");
        for left_over in ["", "\0\0\0\0"] {
            std::fs::write(data_dir.join(INSTALLATION_ID_FILE), left_over).unwrap();
            let id = load_or_create_installation_id(&data_dir).unwrap();
            assert_eq!(load_or_create_installation_id(&data_dir).unwrap(), id);
        }
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn http_timeouts_have_a_usable_range() {
        let resolved = |secs| {
            let mut config = Config::default();
            config.network.http_timeout = secs;
            resolve_http_timeout(&config)
        };
        assert_eq!(resolved(2.5), Duration::from_millis(2500));
        assert_eq!(resolved(1e9), Duration::from_secs(86_400));
        for invalid in [0.0, -1.0, 1e-10, f64::NAN] {
            let default = vibecast_sdk::AppContext::DEFAULT_HTTP_TIMEOUT;
            assert_eq!(resolved(invalid), default);
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_one_server_holds_the_data_dir() {
        let data_dir = temp_data_dir("lock");
        let leftover = data_dir.join(settings_temp_name("crash"));
        let file = std::fs::File::create(&leftover).unwrap();
        let old = std::time::SystemTime::now() - 2 * STALE_TEMP_AGE;
        file.set_modified(old).unwrap();
        let recent = data_dir.join(settings_temp_name("saving"));
        std::fs::write(&recent, "{").unwrap();
        std::fs::write(data_dir.join(SETTINGS_FILE), "{}").unwrap();
        let first = lock_data_dir(&data_dir);
        assert!(first.is_some());
        assert!(!leftover.exists());
        assert!(recent.exists());
        assert!(data_dir.join(SETTINGS_FILE).exists());
        assert!(lock_data_dir(&data_dir).is_none());
        drop(first);
        assert!(lock_data_dir(&data_dir).is_some());
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[tokio::test]
    async fn an_in_process_sink_owns_its_id_until_it_unregisters() {
        use crate::manager::tests::{no_rotation, NoPlayer};
        let data_dir = temp_data_dir("sinks");
        let mut config = Config::default();
        config.network.bind_host = "127.0.0.1".into();
        config.network.player_port = 0;
        let inputs = PlatformInputs {
            data_dir: data_dir.clone(),
            auth_provider: Some(no_rotation()),
            ..PlatformInputs::default()
        };
        let server = run(config, inputs, None).await.unwrap();
        let register = || {
            let registration = PlayerRegistration {
                player_id: "sink".into(),
                name: "Sink".into(),
                kind: Default::default(),
                model: None,
                capabilities: Default::default(),
            };
            server.register_sink(registration, Arc::new(NoPlayer), mpsc::channel(1).1)
        };
        let sink = register().await.unwrap();
        assert!(matches!(
            register().await,
            Err(PlatformError::InvalidRegistration(_))
        ));
        sink.unregister().await;
        // A caller that gives up gives the id back too.
        tokio::select! {
            biased;
            _ = register() => panic!("registered at the first poll"),
            () = std::future::ready(()) => {}
        }
        let again = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match register().await {
                    Ok(sink) => break sink,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            }
        });
        let _sink = again.await.expect("the id is free again");
        server.clone().shutdown().await;
        assert!(matches!(register().await, Err(PlatformError::Stopped)));
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn out_of_range_volume_settings_fall_back_to_the_defaults() {
        let volume = |level, step_interval| {
            let mut config = Config::default();
            config.volume.level = level;
            config.volume.step_interval = step_interval;
            let volume = initial_volume(&config);
            (volume.level, volume.step_interval.unwrap())
        };
        let defaults = VolumeConfig::default();
        assert_eq!(volume(0.25, 0.1), (0.25, 0.1));
        for bad in [-0.1, 1.5, f64::NAN, f64::INFINITY] {
            assert_eq!(volume(bad, bad), (defaults.level, defaults.step_interval));
        }
    }

    #[tokio::test]
    async fn an_unreadable_certificate_manifest_is_named_in_the_error() {
        let data_dir = temp_data_dir("missing-manifest");
        let certs_path = data_dir.join("absent.json");
        let inputs = PlatformInputs {
            data_dir: data_dir.clone(),
            certs_path: certs_path.clone(),
            advertise_mdns: false,
            local_ip: None,
            auth_provider: None,
            extra_apps: Vec::new(),
            media_processors: Vec::new(),
            allow_loopback_proxy: false,
            managed_players: ManagedPlayers::default(),
        };
        let error = run(Config::default(), inputs, None).await.err().unwrap();
        assert!(matches!(&error, PlatformError::Manifest { path, .. } if *path == certs_path));
        assert!(error_chain(&error).contains("absent.json"));
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[tokio::test]
    async fn the_crl_fetch_is_retried_and_refuses_an_endless_or_empty_body() {
        let hits = Arc::new(AtomicU64::new(0));
        let counted = hits.clone();
        let app = axum::Router::new().route(
            "/crl",
            axum::routing::get(move || {
                let hit = counted.fetch_add(1, Ordering::Relaxed);
                async move {
                    match hit {
                        0 => Err(axum::http::StatusCode::SERVICE_UNAVAILABLE),
                        1 => Ok(vec![0; MAX_CRL_BYTES + 1]),
                        2 => Ok(Vec::new()),
                        _ => Ok(b"crl".to_vec()),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/crl", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let (updates, mut crls) = mpsc::channel(1);
        let http = reqwest::Client::new();
        let short = Duration::from_millis(1);
        let now = tokio::time::Instant::now();
        tokio::select! {
            () = refresh_crl(&http, &url, now, short, short, &updates) => panic!("ended"),
            () = async {
                assert_eq!(crls.recv().await.unwrap(), b"crl");
                assert!(hits.load(Ordering::Relaxed) >= 4);
                // And again after the period.
                assert_eq!(crls.recv().await.unwrap(), b"crl");
            } => {}
        }
        server.abort();
    }

    #[test]
    fn a_provider_that_manages_its_crl_gets_no_other() {
        use crate::manager::tests::{no_rotation, CountingProvider};
        let mut bundle = no_rotation().active_bundle();
        assert!(first_crl_fetch(&CountingProvider::default(), &bundle).is_none());
        let other = no_rotation();
        let embedded = first_crl_fetch(other.as_ref(), &bundle).unwrap();
        assert!(embedded > Duration::ZERO);
        bundle.crl = None;
        assert_eq!(
            first_crl_fetch(other.as_ref(), &bundle),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn explicit_bind_ip_is_used_as_local_ip() {
        assert_eq!(detect_local_ip("192.168.1.50"), "192.168.1.50");
        assert_eq!(detect_local_ip("localhost"), "127.0.0.1");
    }

    #[test]
    fn wildcard_bind_resolves_to_a_valid_ip() {
        let ip = detect_local_ip("0.0.0.0");
        assert!(ip.parse::<IpAddr>().is_ok(), "not an IP: {ip}");
    }

    #[test]
    fn resolve_data_path_rejects_empty_and_resolves_relative() {
        let base = Path::new("/tmp/vc-data");
        assert!(resolve_data_path(base, "   ", "auth.tls_key").is_err());
        assert_eq!(
            resolve_data_path(base, "key.pem", "auth.tls_key").unwrap(),
            PathBuf::from("/tmp/vc-data/key.pem")
        );
        assert_eq!(
            resolve_data_path(base, "/abs/key.pem", "auth.tls_key").unwrap(),
            PathBuf::from("/abs/key.pem")
        );
    }

    #[test]
    fn extra_apps_override_builtin_by_key_or_app_id() {
        struct OverrideDefault;
        #[async_trait]
        impl AppProvider for OverrideDefault {
            fn manifest(&self) -> vibecast_sdk::AppManifest {
                vibecast_sdk::AppManifest::without_settings(
                    "custom_default",
                    &["CC1AD845"],
                    "Custom Default",
                )
            }
            async fn launch(
                &self,
                _ctx: &vibecast_sdk::AppContext,
                _credentials: vibecast_sdk::LaunchCredentials,
            ) -> Result<Arc<dyn vibecast_sdk::AppSession>, vibecast_sdk::LaunchError> {
                unreachable!()
            }
        }

        let merged =
            merge_app_providers(build_app_providers(false), vec![Arc::new(OverrideDefault)]);
        let registry = AppRegistry::new(merged).unwrap();
        let entry = registry.get("CC1AD845").unwrap();
        assert_eq!(entry.manifest.app_key, "custom_default");
        assert_eq!(entry.manifest.display_name, "Custom Default");
    }

    #[test]
    fn youtube_music_app_id_launches_the_youtube_provider() {
        let registry = AppRegistry::new(build_app_providers(false)).unwrap();
        for app_id in ["233637DE", "2DB7CC49"] {
            assert_eq!(registry.get(app_id).unwrap().manifest.app_key, "youtube");
        }
    }

    #[tokio::test]
    async fn dropping_many_sink_handles_dispatches_all_disconnects_and_fallback_releases() {
        let (events_tx, _events_rx) = mpsc::channel(4);
        let (inproc_tx, mut inproc_rx) = mpsc::unbounded_channel();
        let settings = SettingsService::new(
            SettingsCatalog::default(),
            Arc::new(vibecast_settings::MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        let bridge = Arc::new(PlayerBridge::new("127.0.0.1", 0, events_tx, settings));

        // Dropping many handles synchronously must not lose any Disconnect command.
        let mut handles = Vec::new();
        for i in 0..40_u64 {
            let id = format!("inproc-{i}");
            assert!(bridge.claim_inproc_player(&id, i + 1).is_some());
            handles.push(SinkHandle {
                player_id: id,
                epoch: i + 1,
                inproc_tx: inproc_tx.clone(),
                bridge: bridge.clone(),
                disarmed: false,
            });
        }
        drop(handles);
        for i in 0..40_u64 {
            match inproc_rx.recv().await.unwrap() {
                InProcControl::Disconnect {
                    player_id,
                    epoch,
                    ack,
                } => {
                    assert_eq!(player_id, format!("inproc-{i}"));
                    assert_eq!(epoch, i + 1);
                    assert!(ack.is_none());
                }
                InProcControl::Register { .. } => panic!("expected Disconnect on Drop"),
            }
        }

        // Once the manager stops (inproc_rx closed), SinkHandle drop falls back to releasing bridge ownership directly.
        drop(inproc_rx);
        assert!(bridge.claim_inproc_player("fallback-id", 7).is_some());
        let fallback = SinkHandle {
            player_id: "fallback-id".into(),
            epoch: 7,
            inproc_tx,
            bridge: bridge.clone(),
            disarmed: false,
        };
        drop(fallback);
        // The id is free again.
        assert!(bridge.claim_inproc_player("fallback-id", 8).is_some());
    }

    #[test]
    fn spotify_app_is_registered_in_builtin_providers() {
        let registry =
            AppRegistry::new(build_app_providers(false)).expect("valid builtin registry");
        let app = registry
            .get("CC32E753")
            .expect("Spotify app CC32E753 must be registered");
        assert_eq!(app.manifest.app_key, "spotify");
        assert_eq!(app.manifest.display_name, "Spotify");
        // Unconfigured built-in backend must not advertise _CC32E753._sub over mDNS.
        assert!(app.manifest.mdns_subtypes.is_empty());
        assert!(registry.mdns_subtypes().is_empty());
    }

    #[test]
    fn audible_app_is_registered_in_builtin_providers() {
        let registry =
            AppRegistry::new(build_app_providers(false)).expect("valid builtin registry");
        let app = registry
            .get("25456794")
            .expect("Audible app 25456794 must be registered");
        assert_eq!(app.manifest.app_key, "audible");
        assert_eq!(app.manifest.display_name, "Audible");
        assert!(app.manifest.namespaces.is_empty());
    }

    #[test]
    fn concurrent_blank_installation_id_recovery_agrees_on_one_id() {
        let dir = std::env::temp_dir().join(format!(
            "vibecast-blank-id-concurrent-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(INSTALLATION_ID_FILE), "").unwrap();
        let path_a = dir.clone();
        let path_b = dir.clone();
        let a = std::thread::spawn(move || load_or_create_installation_id(&path_a));
        let b = std::thread::spawn(move || load_or_create_installation_id(&path_b));
        let id_a = a.join().unwrap().unwrap();
        let id_b = b.join().unwrap().unwrap();
        assert_eq!(id_a, id_b);
        let persisted = std::fs::read_to_string(dir.join(INSTALLATION_ID_FILE)).unwrap();
        assert_eq!(persisted.trim(), id_a.to_string());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blank_installation_id_removed_during_wait_is_recreated() {
        let dir = std::env::temp_dir().join(format!(
            "vibecast-blank-id-removed-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let id_path = dir.join(INSTALLATION_ID_FILE);
        std::fs::write(&id_path, "").unwrap();
        let remover_path = id_path.clone();
        let remover = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let _ = std::fs::remove_file(remover_path);
        });
        let id = load_or_create_installation_id(&dir).unwrap();
        remover.join().unwrap();
        let persisted = std::fs::read_to_string(&id_path).unwrap();
        assert_eq!(persisted.trim(), id.to_string());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn lock_data_dir_refuses_symlinks_without_truncating_target() {
        let dir = std::env::temp_dir().join(format!("vibecast-lock-sym-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victim.txt");
        std::fs::write(&target, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(LOCK_FILE)).unwrap();
        assert!(lock_data_dir(&dir).is_none());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep-me");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Shared receiver compose/run orchestration.
//!
//! Every platform binding — the desktop [`vibecast-cli`] binary and the
//! `vibecast-ffi` cdylib (Android/iOS) — assembles the same portable core the
//! same way: load certificates, register apps, build the HTTP client, start
//! the player bridge, the device hub, the CastV2 TLS server, and the eureka
//! HTTP/HTTPS endpoints, then supervise them under one cancellation token.
//!
//! That composition lives here so the two bindings never drift. What stays in
//! each binding is only what is genuinely platform-specific: argument/settings
//! sourcing, the async runtime, the tracing sink, and *discovery advertisement*
//! (mDNS on desktop via [`CastAdvertisement`](vibecast_discovery::CastAdvertisement),
//! `NsdManager` on Android — hence [`PlatformInputs::advertise_mdns`] and the
//! [`PlayerObserver`] hook).
//!
//! [`vibecast-cli`]: ../vibecast_cli/index.html

#![forbid(unsafe_code)]

mod auth;
mod config;
mod manager;

use std::collections::BTreeMap;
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
use vibecast_sdk::AppProvider;
use vibecast_security::{CertResolver, CertificateStore, SecurityError};
use vibecast_settings::{
    CatalogError, PersistedAppSettings, PersistedSettings, PersistenceError, SettingValue,
    SettingsCatalog, SettingsPersistence, SettingsService, SettingsServiceError,
};

use manager::{EurekaConfig, InProcControl, ManagerConfig, PlayerManager};

pub use auth::{
    ExternalAuthConfig, ExternalIdentityProvider, IdentityProvider, ManifestIdentityProvider,
};
pub use config::{
    AuthConfig, AuthProviderKind, CastConfig, CastDeviceCapabilities, Config, ConfigError,
    DeviceConfig, NetworkConfig, VolumeConfig,
};
pub use manager::{PlayerObserver, PlayerStarted};
pub use vibecast_core::{
    base_mime, infer_container, is_audio_mime, is_video_mime, MediaPipeline, MediaProcessError,
    MediaProcessor, ProcessingContext, ProfileNegotiator,
};
pub use vibecast_sdk::format_url_host;

const INSTALLATION_ID_FILE: &str = "installation_id";
const SETTINGS_FILE: &str = "settings.json";
const SETTINGS_VERSION: u32 = 1;

/// Google endpoint for the Cast device CRL (opaque protobuf blob).
const CRL_URL: &str = "https://clients3.google.com/cast/chromecast/device/crl";

/// Platform-supplied inputs that the shared compose logic cannot derive on its
/// own: where state lives, which certificate manifest to load, and whether each
/// per-player receiver advertises over mDNS from Rust.
#[derive(Clone)]
pub struct PlatformInputs {
    /// Directory holding receiver state (hub scratch, app data).
    pub data_dir: PathBuf,
    /// Absolute path to the certificate manifest.
    pub certs_path: PathBuf,
    /// Advertise each per-player receiver over mDNS from Rust. Desktop sets
    /// `true`; Android sets `false` and registers via `NsdManager` per player,
    /// consuming the facts delivered to [`PlayerObserver::on_player_started`].
    pub advertise_mdns: bool,
    /// LAN IP of the receiver. Eureka reports it as `ip_address` when the sender's
    /// connection does not tell a better one. `None` derives it from the routed
    /// interface via [`detect_local_ip`], a desktop heuristic. Frontends that resolve
    /// their own LAN address (e.g. Android, from the first site-local IPv4 of its
    /// `NetworkInterface`s) should supply it.
    pub local_ip: Option<String>,
    /// Optional explicit identity/device-auth provider overriding `config.auth`.
    pub auth_provider: Option<Arc<dyn IdentityProvider>>,
    /// Additional source (`AppProvider`) plugins beyond the compiled-in set.
    pub extra_apps: Vec<Arc<dyn AppProvider>>,
    /// Additional [`MediaProcessor`] stages executed before the built-in
    /// `ProfileNegotiator` stage.
    pub media_processors: Vec<Arc<dyn MediaProcessor>>,
    /// Allow loopback targets in media: the stream and artwork URLs that apps
    /// return, and proxy/pipeline HTTP fetches (disabled by default).
    pub allow_loopback_proxy: bool,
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
            .finish()
    }
}

impl Default for PlatformInputs {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::new(),
            certs_path: PathBuf::new(),
            advertise_mdns: false,
            local_ip: None,
            auth_provider: None,
            extra_apps: Vec::new(),
            media_processors: Vec::new(),
            allow_loopback_proxy: false,
        }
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
    /// Loading certificate material or building the TLS config failed.
    #[error("certificate/TLS setup failed")]
    Certs(#[from] SecurityError),
    /// Configuring or querying the external identity/auth provider failed.
    #[error("auth provider error: {0}")]
    AuthProvider(String),
    /// In-process sink registration failed validation.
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
    /// Building the eureka discovery server failed.
    #[error("discovery setup failed")]
    Discovery(#[from] DiscoveryError),
    /// The derived `CAST-DEVICE-CAPABILITIES` header value was invalid.
    #[error("invalid CAST-DEVICE-CAPABILITIES header")]
    InvalidHeader(#[from] reqwest::header::InvalidHeaderValue),
    /// Building an HTTP client failed.
    #[error("building HTTP client")]
    HttpClient(#[source] reqwest::Error),
    /// Starting the player bridge failed.
    #[error("starting player bridge")]
    BridgeStart(#[source] std::io::Error),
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
    done: tokio::sync::OnceCell<()>,
}

/// A running vibecast server: the shared player bridge plus the per-player
/// orchestrator. No Cast device exists until a player registers; each registered
/// player gets its own receiver (see the per-player orchestrator, `PlayerManager`).
#[derive(Clone)]
pub struct RunningReceiver {
    shutdown_state: Arc<ShutdownState>,
    bridge: Arc<PlayerBridge>,
    inproc_tx: mpsc::UnboundedSender<InProcControl>,
    settings: SettingsService,
    next_inproc_epoch: Arc<AtomicU64>,
    /// Player-bridge port actually serving (players connect here to register).
    pub player_port: u16,
    /// Best-effort LAN IP, found at the start. Senders are told the address they used
    /// instead, where the connection has a usable one.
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
    /// WebSocket connection to `/player`.
    pub async fn register_sink(
        &self,
        mut registration: PlayerRegistration,
        player: Arc<dyn Player>,
        reports: mpsc::Receiver<PlayerReport>,
    ) -> Result<SinkHandle, PlatformError> {
        if self.shutdown_state.shutdown.is_cancelled() {
            return Err(PlatformError::BridgeStart(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "receiver is shutting down",
            )));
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
            return Err(PlatformError::BridgeStart(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "receiver orchestrator stopped",
            )));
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
                Err(PlatformError::BridgeStart(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "receiver orchestrator stopped",
                )))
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
                if let Some(mut handle) = manager.take() {
                    if tokio::time::timeout(Duration::from_secs(15), &mut handle)
                        .await
                        .is_err()
                    {
                        tracing::warn!("orchestrator did not stop within 15s; aborting it");
                        handle.abort();
                        let _ = handle.await;
                    }
                }
                // Bound: the bridge's graceful shutdown awaits in-flight connections, and
                // a long-lived `/player` WebSocket would otherwise never drain.
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), self.shutdown_state.bridge.stop())
                        .await;
            })
            .await;
    }
}

/// Start the vibecast server against injected platform inputs.
///
/// Returns once the shared player bridge is listening and the orchestrator is
/// running. Players then register over the bridge and each is given its own Cast
/// receiver; per-player lifecycle is surfaced through `observer`.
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
    } = inputs;

    let model = config.device.model.clone();
    let bind_host = config.network.bind_host.clone();
    let local_ip = local_ip.unwrap_or_else(|| detect_local_ip(&bind_host));
    let dir_for_init = data_dir.clone();
    let installation_id = tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&dir_for_init).map_err(|source| PlatformError::StateWrite {
            path: dir_for_init.clone(),
            source,
        })?;
        load_or_create_installation_id(&dir_for_init)
    })
    .await??;

    // --- HTTP client for startup requests (each player's apps get their own) ---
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

    // Device-auth CRL: prefer the bundle's embedded CRL, else fetch from Google
    // when using an identity provider that does not manage its own CRL.
    let crl = if identity_provider.manages_crl() {
        bundle.crl.clone()
    } else {
        resolve_crl(&http, bundle.crl.clone()).await
    };

    // --- shared player bridge (registration + proxy hosting) ---
    let (events_tx, events_rx) = mpsc::channel(64);
    let (inproc_tx, inproc_rx) = mpsc::unbounded_channel();
    let bridge = Arc::new(PlayerBridge::new(
        bind_host.clone(),
        config.network.player_port,
        events_tx,
        settings.clone(),
    ));
    bridge.start().await.map_err(PlatformError::BridgeStart)?;
    let player_port = bridge.serving_port().unwrap_or(config.network.player_port);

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
        crl,
        bind_host,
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
    };
    let shutdown = CancellationToken::new();
    let manager = PlayerManager::new(manager_config, bundle);
    let manager_task = tokio::spawn(manager.run(events_rx, inproc_rx, shutdown.clone()));
    let shutdown_state = Arc::new(ShutdownState {
        shutdown,
        manager: tokio::sync::Mutex::new(Some(manager_task)),
        bridge: bridge.clone(),
        done: tokio::sync::OnceCell::new(),
    });

    Ok(RunningReceiver {
        shutdown_state,
        bridge,
        inproc_tx,
        settings,
        next_inproc_epoch: Arc::new(AtomicU64::new(1 << 62)),
        player_port,
        local_ip,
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
            let manifest_path = certs_path.to_path_buf();
            let store = tokio::task::spawn_blocking(move || {
                CertificateStore::from_manifest_path(&manifest_path)
            })
            .await??;
            Ok(Arc::new(ManifestIdentityProvider::new(store)))
        }
        AuthProviderKind::External => {
            let url = config.auth.url.clone().ok_or_else(|| {
                PlatformError::AuthProvider(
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
        return Err(PlatformError::AuthProvider(format!(
            "`{field}` must not be empty"
        )));
    }
    Ok(resolve_path(data_dir, Path::new(trimmed)))
}

fn load_or_create_installation_id(data_dir: &Path) -> Result<uuid::Uuid, PlatformError> {
    let path = data_dir.join(INSTALLATION_ID_FILE);
    match std::fs::read_to_string(&path) {
        // The creator that wins the `create_new` race makes the file visible
        // before its UUID write lands: an empty file is mid-creation, not
        // corrupt. Wait out that window exactly like an AlreadyExists loser.
        Ok(value) if value.trim().is_empty() => read_concurrently_created_installation_id(&path),
        Ok(value) => parse_installation_id(&path, &value),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_installation_id(&path),
        Err(source) => Err(PlatformError::StateRead { path, source }),
    }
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
            file.write_all(id.to_string().as_bytes())
                .map_err(|source| PlatformError::StateWrite {
                    path: path.to_path_buf(),
                    source,
                })?;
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
    // The winning process creates the file before writing its UUID. Give that
    // short window time to close rather than treating an empty file as corrupt.
    // The budget is generous: under heavy CI-runner load the winner can be
    // descheduled between create and write for far longer than a fast machine.
    for _ in 0..100 {
        let value = std::fs::read_to_string(path).map_err(|source| PlatformError::StateRead {
            path: path.to_path_buf(),
            source,
        })?;
        if let Ok(id) = uuid::Uuid::parse_str(value.trim()) {
            return Ok(id);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let value = std::fs::read_to_string(path).map_err(|source| PlatformError::StateRead {
        path: path.to_path_buf(),
        source,
    })?;
    parse_installation_id(path, &value)
}

/// Install the process-default rustls crypto provider (aws-lc-rs). Idempotent —
/// harmless if one is already installed. Each binding calls this once at startup.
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
                source,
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
            .with_file_name(format!(".{SETTINGS_FILE}.{}.tmp", uuid::Uuid::new_v4()));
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
            std::fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|source| FileSettingsError::Write {
                    path: self.path.clone(),
                    source,
                })?;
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
    #[error("parsing settings file {path}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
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
    Volume {
        level: config.volume.level,
        muted: config.volume.muted,
        control_type: Some("attenuation".to_string()),
        step_interval: Some(config.volume.step_interval),
    }
}

const MAX_HTTP_TIMEOUT_SECS: f64 = 86_400.0;

fn resolve_http_timeout(config: &Config) -> Duration {
    let raw = config.network.http_timeout;
    let timeout_secs = if raw.is_finite() && raw > 0.0 {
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

/// Resolve the device-auth CRL: prefer the manifest's, else fetch from Google.
/// A fetch failure is non-fatal — most senders authenticate without a CRL.
async fn resolve_crl(http: &reqwest::Client, manifest_crl: Option<Vec<u8>>) -> Option<Vec<u8>> {
    if let Some(crl) = manifest_crl {
        tracing::info!(bytes = crl.len(), "using CRL from manifest");
        return Some(crl);
    }
    match fetch_crl(http).await {
        Ok(crl) => {
            tracing::info!(bytes = crl.len(), "fetched Cast CRL");
            Some(crl)
        }
        Err(error) => {
            tracing::warn!(%error, "CRL fetch failed; continuing without a CRL");
            None
        }
    }
}

async fn fetch_crl(http: &reqwest::Client) -> Result<Vec<u8>, reqwest::Error> {
    let response = http.get(CRL_URL).send().await?.error_for_status()?;
    Ok(response.bytes().await?.to_vec())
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

/// Best-effort LAN IP: use an explicit bind IP if given, else the address the
/// kernel would route to the internet (no packets are actually sent).
pub fn detect_local_ip(bind_host: &str) -> String {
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
        let data_dir = std::env::temp_dir().join(format!(
            "vibecast-platform-installation-id-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&data_dir).unwrap();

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
        let data_dir = std::env::temp_dir().join(format!(
            "vibecast-platform-invalid-installation-id-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&data_dir).unwrap();
        std::fs::write(data_dir.join(INSTALLATION_ID_FILE), "not-a-uuid").unwrap();

        assert!(matches!(
            load_or_create_installation_id(&data_dir),
            Err(PlatformError::InvalidInstallationId { .. })
        ));

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn concurrent_installation_id_creation_selects_one_id() {
        let data_dir = std::env::temp_dir().join(format!(
            "vibecast-platform-concurrent-installation-id-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&data_dir).unwrap();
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
    fn explicit_bind_ip_is_used_as_local_ip() {
        assert_eq!(detect_local_ip("192.168.1.50"), "192.168.1.50");
    }

    #[test]
    fn wildcard_bind_resolves_to_a_valid_ip() {
        let ip = detect_local_ip("0.0.0.0");
        assert!(ip.parse::<IpAddr>().is_ok(), "not an IP: {ip}");
    }

    #[test]
    fn injected_local_ip_is_used_verbatim_else_heuristic() {
        // Mirrors how `run` resolves the reported IP from `PlatformInputs`.
        fn resolve(local_ip: Option<String>, bind_host: &str) -> String {
            local_ip.unwrap_or_else(|| detect_local_ip(bind_host))
        }

        // A frontend-supplied address is used as-is (even one the routing
        // heuristic would never pick), so a multi-interface host reports it.
        assert_eq!(
            resolve(Some("10.42.0.7".to_string()), "0.0.0.0"),
            "10.42.0.7"
        );

        // `None` falls back to the heuristic, which yields a valid IP.
        let fallback = resolve(None, "0.0.0.0");
        assert!(fallback.parse::<IpAddr>().is_ok(), "not an IP: {fallback}");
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

        // Dropping > 32 handles synchronously must not lose any Disconnect command.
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
        // After fallback release, claiming with epoch >= 8 is no longer blocked or stale.
        assert!(bridge.claim_inproc_player("fallback-id", 6).is_some());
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
}

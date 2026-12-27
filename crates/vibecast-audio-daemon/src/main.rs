//! `vibecast-audio-daemon` — audio receiver daemon.
//!
//! Wires [`vibecast_platform::run`] together with
//! [`vibecast_processor_ffmpeg::FfmpegAudioProcessor`] and configured audio
//! sinks (`sonos`, `dlna`, `airplay`, `mpv`, `command`, `browser`), plus a `discover` CLI
//! subcommand that emits `[[sinks]]` TOML entries.

#![forbid(unsafe_code)]

mod config;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;
use vibecast_platform::{
    AuthProviderKind, ConfigOverrides, ManagedPlayers, PlatformInputs, PlayerDecorator,
    RunningReceiver, SinkHandle,
};
use vibecast_player_api::protocol::MAX_PLAYER_LABEL_LEN;
use vibecast_player_api::{Player, PlayerRegistration, PlayerReport};
use vibecast_processor_ffmpeg::FfmpegAudioProcessor;
use vibecast_sdk::MediaProcessor;
use vibecast_sinks_audio::{
    default_profile_dir, discover_airplay, discover_dlna, discover_sonos, validate_target_host,
    wrap_player_with_volume_mirror, AirPlayOptions, AirPlaySink, AirPlayTarget, AudioBackend,
    BackendVolumeTarget, BrowserSupervisor, CommandSink, DiscoveredAirPlayDevice,
    DiscoveredDlnaDevice, DiscoveredSonosDevice, DlnaSink, MpvSink, PulseVolumeTarget, SinkDriver,
    SinkError, SonosSink, VolumeTarget,
};

use crate::config::{
    browser_bridge_host, resolve_secret, AudioDaemonConfig, SinkEntry, VolumeMirrorConfig,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum AuthProviderArg {
    Manifest,
    External,
}

impl From<AuthProviderArg> for AuthProviderKind {
    fn from(value: AuthProviderArg) -> Self {
        match value {
            AuthProviderArg::Manifest => Self::Manifest,
            AuthProviderArg::External => Self::External,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DiscoverKind {
    All,
    Sonos,
    Dlna,
    Airplay,
}

#[derive(Debug, Parser)]
#[command(
    name = "vibecast-audio-daemon",
    about = "Native Google Cast audio receiver host daemon and speaker discovery tool"
)]
struct Args {
    /// Path to TOML configuration file (overrides `config.audio.toml` / `config.toml`).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Data directory holding configuration, certificates, and receiver state
    /// (default: `$HOME/.vibecast`).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Certificate manifest path (overrides `[device].certs`; relative paths
    /// resolve from the data dir).
    #[arg(long, global = true)]
    certs: Option<PathBuf>,

    /// Override `[device].model`, reported for external players that send no
    /// model of their own. Sinks use the `model` in their `[[sinks]]` entry.
    #[arg(long, global = true)]
    model: Option<String>,

    /// Override `[network].bind_host`.
    #[arg(long, global = true)]
    bind_host: Option<String>,

    /// Override `[network].player_port`.
    #[arg(long, global = true)]
    player_port: Option<u16>,

    /// Cast device-auth / TLS identity provider (`manifest` or `external`).
    #[arg(long, global = true, value_enum)]
    auth_provider: Option<AuthProviderArg>,

    /// Loopback HTTP base URL when using `--auth-provider external`.
    #[arg(long, global = true)]
    auth_url: Option<String>,

    /// PEM private key path when using `--auth-provider external` (relative
    /// paths resolve from the data dir).
    #[arg(long, global = true)]
    auth_tls_key: Option<String>,

    /// Bearer token file path when using `--auth-provider external` (relative
    /// paths resolve from the data dir).
    #[arg(long, global = true)]
    auth_token_file: Option<String>,

    /// Allow signing even when local TLS peer cert differs from signer's cert.
    #[arg(long, global = true)]
    auth_allow_cert_mismatch: bool,

    /// Do not advertise receivers over mDNS.
    #[arg(long, global = true)]
    no_mdns: bool,

    /// Log level (`trace|debug|info|warn|error`); overrides `RUST_LOG`.
    #[arg(long, global = true)]
    log_level: Option<String>,

    #[command(subcommand)]
    command: Option<Subcmd>,
}

#[derive(Debug, Subcommand)]
enum Subcmd {
    /// Discover Sonos, DLNA, and AirPlay speakers on the local network.
    Discover(DiscoverArgs),
}

#[derive(Debug, Parser)]
struct DiscoverArgs {
    /// Which discovery protocol(s) to run.
    #[arg(long, value_enum, default_value_t = DiscoverKind::All)]
    kind: DiscoverKind,

    /// Discovery window in seconds (clamped to 0.5–30).
    #[arg(long, default_value_t = 4.0)]
    timeout: f64,

    /// Include AirPlay bridge-generated targets (`aircast` / `airupnp`).
    #[arg(long)]
    include_virtual: bool,

    /// Output machine-readable JSON instead of `[[sinks]]` TOML snippets.
    #[arg(long)]
    json: bool,
}

#[async_trait]
trait ManagedSink: Send + Sync {
    async fn shutdown_driver(&self);
}

#[async_trait]
impl<B: AudioBackend + 'static> ManagedSink for SinkDriver<B> {
    async fn shutdown_driver(&self) {
        SinkDriver::shutdown(self).await;
    }
}

struct ManagedBrowser(Mutex<Option<BrowserSupervisor>>);

#[async_trait]
impl ManagedSink for ManagedBrowser {
    async fn shutdown_driver(&self) {
        if let Some(supervisor) = self.0.lock().await.take() {
            supervisor.shutdown().await;
        }
    }
}

struct SerializedVolumeTarget {
    inner: Arc<dyn VolumeTarget>,
    lock: Mutex<()>,
}

#[async_trait]
impl VolumeTarget for SerializedVolumeTarget {
    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        let _guard = self.lock.lock().await;
        self.inner.read_volume().await
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
        let _guard = self.lock.lock().await;
        self.inner.set_volume(level, muted).await
    }

    fn subscribe_changes(&self) -> Option<mpsc::Receiver<()>> {
        self.inner.subscribe_changes()
    }
}

/// [`PlayerDecorator`] attaching external volume mirroring to configured
/// `browser` sinks.
///
/// Call from within a Tokio runtime (`decorate` spawns the mirror worker task).
struct VolumeMirrorDecorator {
    targets: HashMap<String, Arc<dyn VolumeTarget>>,
    active_cancels: std::sync::Mutex<HashMap<String, watch::Sender<bool>>>,
}

impl PlayerDecorator for VolumeMirrorDecorator {
    fn decorate(
        &self,
        registration: &PlayerRegistration,
        player: Arc<dyn Player>,
        reports: mpsc::Receiver<PlayerReport>,
    ) -> (Arc<dyn Player>, mpsc::Receiver<PlayerReport>) {
        let Some(target) = self.targets.get(&registration.player_id) else {
            return (player, reports);
        };
        let (cancel_tx, cancel_rx) = watch::channel(false);
        if let Some(prev) = self
            .active_cancels
            .lock()
            .unwrap()
            .insert(registration.player_id.clone(), cancel_tx)
        {
            let _ = prev.send(true);
        }
        wrap_player_with_volume_mirror(Arc::clone(target), player, reports, Some(cancel_rx))
    }

    fn on_player_disconnected(&self, player_id: &str) {
        if let Some(cancel_tx) = self.active_cancels.lock().unwrap().remove(player_id) {
            let _ = cancel_tx.send(true);
        }
    }
}

fn resolve_browser_profile_dir(
    data_dir: &Path,
    user_data_dir: Option<&str>,
    player_id: &str,
) -> PathBuf {
    match user_data_dir {
        Some(raw) => vibecast_platform::resolve_path(data_dir, Path::new(raw.trim())),
        None => default_profile_dir(data_dir, player_id),
    }
}

fn record_registration_result(
    res: anyhow::Result<RegisteredSink>,
    registered: &mut Vec<RegisteredSink>,
    failed: &mut Option<anyhow::Error>,
) {
    match res {
        Ok(sink) => {
            tracing::info!(sink_id = %sink.id, "registered audio sink");
            registered.push(sink);
        }
        Err(err) => {
            if let Some(earlier) = failed.replace(err) {
                tracing::error!("{earlier:#}");
            }
        }
    }
}

struct RegisteredSink {
    id: String,
    handle: Option<SinkHandle>,
    driver: Arc<dyn ManagedSink>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_tracing(args.log_level.as_deref());
    vibecast_platform::install_default_crypto_provider();
    #[cfg(unix)]
    vibecast_platform::raise_open_file_limit();

    vibecast_platform::block_on_bounded(async {
        match args.command {
            Some(Subcmd::Discover(ref disc)) => run_discover(disc).await,
            None => run_daemon(&args).await,
        }
    })
    .context("starting the runtime")?
}

#[must_use]
fn clamp_discovery_timeout(raw: f64) -> Duration {
    let secs = if raw.is_finite() {
        raw.clamp(0.5, 30.0)
    } else {
        4.0
    };
    Duration::from_secs_f64(secs)
}

/// The devices found, or none and a note in `failed`.
fn found_or_note<T>(
    kind: &str,
    res: Result<Vec<T>, SinkError>,
    failed: &mut Vec<String>,
) -> Vec<T> {
    res.unwrap_or_else(|err| {
        failed.push(format!("{kind}: {err}"));
        Vec::new()
    })
}

async fn run_discover(disc: &DiscoverArgs) -> anyhow::Result<()> {
    let duration = clamp_discovery_timeout(disc.timeout);

    let wanted = |kind| disc.kind == DiscoverKind::All || disc.kind == kind;
    let kinds = [
        DiscoverKind::Sonos,
        DiscoverKind::Dlna,
        DiscoverKind::Airplay,
    ];
    let requested = kinds.into_iter().filter(|kind| wanted(*kind)).count();
    let (sonos_res, dlna_res, airplay_res) = tokio::join!(
        async {
            if wanted(DiscoverKind::Sonos) {
                discover_sonos(duration).await
            } else {
                Ok(Vec::new())
            }
        },
        async {
            if wanted(DiscoverKind::Dlna) {
                discover_dlna(duration).await
            } else {
                Ok(Vec::new())
            }
        },
        async {
            if wanted(DiscoverKind::Airplay) {
                discover_airplay(duration, disc.include_virtual).await
            } else {
                Ok(Vec::new())
            }
        },
    );

    let mut failed = Vec::new();
    let sonos_devs = found_or_note("Sonos", sonos_res, &mut failed);
    let dlna_devs = found_or_note("DLNA", dlna_res, &mut failed);
    let airplay_devs = found_or_note("AirPlay", airplay_res, &mut failed);
    if failed.len() == requested {
        anyhow::bail!("discovery failed: {}", failed.join("; "));
    }
    for err in failed {
        tracing::warn!("discovery failed: {err}");
    }

    if disc.json {
        let payload = serde_json::json!({
            "sonos": sonos_devs,
            "dlna": dlna_devs,
            "airplay": airplay_devs,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let rendered = render_discovery_toml(&sonos_devs, &dlna_devs, &airplay_devs);
        if rendered.trim().is_empty() {
            println!("# No speakers discovered.");
        } else {
            print!("{rendered}");
        }
    }
    Ok(())
}

fn apply_cli_overrides(args: &Args, config: &mut vibecast_platform::Config) -> anyhow::Result<()> {
    let overrides = args.overrides();
    let has_external = overrides.has_external_auth();
    overrides.apply(config);
    anyhow::ensure!(
        !has_external || config.auth.provider == AuthProviderKind::External,
        "--auth-url, --auth-tls-key, --auth-token-file and --auth-allow-cert-mismatch \
         need --auth-provider external"
    );
    Ok(())
}

async fn run_daemon(args: &Args) -> anyhow::Result<()> {
    let data_dir = args
        .data_dir
        .clone()
        .or_else(vibecast_platform::default_data_dir)
        .context("HOME is not set; pass --data-dir")?;
    tokio::fs::create_dir_all(&data_dir)
        .await
        .with_context(|| format!("creating data dir {}", data_dir.display()))?;

    let cfg = AudioDaemonConfig::load_async(args.config.as_deref(), &data_dir).await?;

    let mut platform_cfg = cfg.to_platform_config();
    apply_cli_overrides(args, &mut platform_cfg)?;
    let bind_host = platform_cfg.network.bind_host.clone();
    cfg.validate_with_bind_host(&bind_host)?;
    let has_browser_sink = cfg
        .sinks
        .iter()
        .any(|s| s.enabled() && matches!(s, SinkEntry::Browser { .. }));
    let browser_host = if has_browser_sink {
        Some(browser_bridge_host(&bind_host)?)
    } else {
        None
    };

    let mut managed_players = ManagedPlayers::default();
    let mut mirror_targets: HashMap<String, Arc<dyn VolumeTarget>> = HashMap::new();
    let mut seen_profile_dirs: HashSet<PathBuf> = HashSet::new();
    for entry in &cfg.sinks {
        if !entry.enabled() {
            continue;
        }
        if let SinkEntry::Browser {
            id,
            user_data_dir,
            pulse_sink,
            volume,
            ..
        } = entry
        {
            let player_id = id.trim().to_string();
            let profile_dir =
                resolve_browser_profile_dir(&data_dir, user_data_dir.as_deref(), &player_id);
            let abs_profile = config::normalize_lexical_path(
                &std::path::absolute(&profile_dir).unwrap_or(profile_dir),
            );
            if !seen_profile_dirs.insert(abs_profile.clone()) {
                anyhow::bail!(
                    "browser sink {id:?}: resolved `user_data_dir` {} is already used by another browser sink",
                    abs_profile.display()
                );
            }
            let token = vibecast_sinks_audio::generate_auth_token();
            managed_players.register_token(player_id.clone(), token);
            if let Some(vol_cfg) = volume {
                let target: Arc<dyn VolumeTarget> = match vol_cfg {
                    VolumeMirrorConfig::Sonos { host } => Arc::new(BackendVolumeTarget(Arc::new(
                        SonosSink::new(host).map_err(|e| {
                            anyhow::anyhow!("browser sink {id:?} volume sonos: {e}")
                        })?,
                    ))),
                    VolumeMirrorConfig::Dlna { description_url } => Arc::new(BackendVolumeTarget(
                        Arc::new(DlnaSink::new_volume_only(description_url).map_err(|e| {
                            anyhow::anyhow!("browser sink {id:?} volume dlna: {e}")
                        })?),
                    )),
                    VolumeMirrorConfig::Pulse { sink, pactl_bin } => {
                        let target_sink = VolumeMirrorConfig::resolve_pulse_sink(
                            sink.as_deref(),
                            pulse_sink.as_deref(),
                        );
                        Arc::new(PulseVolumeTarget::new(pactl_bin, target_sink).map_err(|e| {
                            anyhow::anyhow!("browser sink {id:?} volume pulse: {e}")
                        })?)
                    }
                };
                mirror_targets.insert(
                    player_id,
                    Arc::new(SerializedVolumeTarget {
                        inner: target,
                        lock: Mutex::new(()),
                    }),
                );
            }
        }
    }
    managed_players.decorator = (!mirror_targets.is_empty()).then(|| {
        Arc::new(VolumeMirrorDecorator {
            targets: mirror_targets,
            active_cancels: std::sync::Mutex::new(HashMap::new()),
        }) as Arc<dyn PlayerDecorator>
    });
    let player_tokens = managed_players.tokens.clone();

    let certs_raw = args
        .certs
        .as_deref()
        .unwrap_or_else(|| Path::new(&platform_cfg.device.certs));
    let certs_path = vibecast_platform::resolve_path(&data_dir, certs_raw);

    let processor: Option<Arc<FfmpegAudioProcessor>> = if cfg.processor.enabled {
        let proc = FfmpegAudioProcessor::start(cfg.processor.to_ffmpeg_config())
            .await
            .map_err(|e| anyhow::anyhow!("starting ffmpeg audio processor relay: {e}"))?;
        Some(Arc::new(proc))
    } else {
        None
    };

    let mut media_processors: Vec<Arc<dyn MediaProcessor>> = Vec::new();
    if let Some(ref proc) = processor {
        media_processors.push(Arc::clone(proc) as Arc<dyn MediaProcessor>);
    }

    let inputs = PlatformInputs {
        data_dir: data_dir.clone(),
        certs_path,
        advertise_mdns: !args.no_mdns,
        local_ip: None,
        media_processors,
        // The receiver checks media URLs before the processor sees them.
        allow_loopback_proxy: cfg.processor.allows_loopback(),
        managed_players,
        ..PlatformInputs::default()
    };

    let receiver = vibecast_platform::run(platform_cfg, inputs, None)
        .await
        .context("starting vibecast platform receiver")?;

    // Share the routed LAN IP discovered by vibecast-platform with MediaRelayServer
    // when `[processor].bind_host` was wildcarded and `[processor].public_host` unset.
    if let Some(ref proc) = processor {
        let local = specific_host(&receiver.local_ip);
        if let Some(local) = local.filter(|ip| !vibecast_sdk::is_loopback_host_str(ip)) {
            proc.relay().set_public_host_if_auto(local.to_string());
        }
    }

    let mut trusted_origins: Vec<(String, u16)> = vec![
        ("127.0.0.1".into(), receiver.player_port),
        ("::1".into(), receiver.player_port),
        ("localhost".into(), receiver.player_port),
    ];
    for host in [&receiver.local_ip, &bind_host] {
        if let Some(host) = specific_host(host) {
            trusted_origins.push((host.to_string(), receiver.player_port));
        }
    }
    if let Some(ref proc) = processor {
        let (relay_host, relay_port) = proc.relay().public_origin();
        trusted_origins.push((relay_host, relay_port));
        trusted_origins.push(("127.0.0.1".into(), relay_port));
        trusted_origins.push(("::1".into(), relay_port));
        trusted_origins.push(("localhost".into(), relay_port));
    }

    // From here on sinks may start players, which only the teardown ends, so a
    // signal that arrives during registration must wait for it.
    let mut signals = ShutdownSignals::install()?;

    // Register concurrently: a speaker that is offline takes seconds to probe
    // and must not hold up the others, nor a shutdown.
    let loopback = cfg.processor.allows_loopback();
    let mut registered = Vec::new();
    let mut failed = None;
    let mut registering = FuturesUnordered::new();
    for entry in &cfg.sinks {
        if !entry.enabled() {
            tracing::info!(sink_id = %entry.id(), "skipping disabled sink");
            continue;
        }
        let (receiver, data_dir, origins, browser_host) = (
            &receiver,
            &data_dir,
            &trusted_origins,
            browser_host.as_deref(),
        );
        let fut = register_configured_sink(
            receiver,
            entry,
            data_dir,
            origins,
            loopback,
            browser_host,
            player_tokens.get(entry.id().trim()).map(String::as_str),
        );
        if matches!(entry, SinkEntry::Browser { .. }) {
            // Start browser sinks directly so every started `BrowserSupervisor`
            // is owned by `registered` and awaited by `teardown_daemon` even if
            // a signal interrupts probing.
            let res = fut.await;
            let stop_on_err = res.is_err();
            record_registration_result(res, &mut registered, &mut failed);
            if stop_on_err {
                break;
            }
        } else {
            registering.push(fut);
        }
    }
    let mut stopped = false;
    if failed.is_none() {
        loop {
            tokio::select! {
                biased;
                () = signals.recv() => {
                    stopped = true;
                    break;
                }
                res = registering.next() => match res {
                    Some(res) => record_registration_result(res, &mut registered, &mut failed),
                    None => break,
                },
            }
        }
    }
    drop(registering);
    if stopped || failed.is_some() {
        teardown_daemon(registered, receiver, processor).await;
        return failed.map_or(Ok(()), Err);
    }

    let url_host = vibecast_platform::format_url_host(&receiver.local_ip);
    tracing::info!(
        ip = %receiver.local_ip,
        sinks = registered.len(),
        bridge = format_args!("ws://{}:{}/player", url_host, receiver.player_port),
        "vibecast-audio-daemon started"
    );
    if registered.is_empty() {
        tracing::warn!(
            "no [[sinks]] enabled; external players may still connect to /player, or run `vibecast-audio-daemon discover`"
        );
    }

    signals.recv().await;
    tracing::info!("shutdown signal received; tearing down sinks");
    teardown_daemon(registered, receiver, processor).await;
    Ok(())
}

/// `host` unless it is empty or stands for every address.
fn specific_host(host: &str) -> Option<&str> {
    let host = host.trim();
    (!matches!(host, "" | "0.0.0.0" | "::")).then_some(host)
}

async fn teardown_daemon(
    registered: Vec<RegisteredSink>,
    receiver: RunningReceiver,
    processor: Option<Arc<FfmpegAudioProcessor>>,
) {
    let mut set = JoinSet::new();
    for r in registered {
        set.spawn(async move {
            if let Some(handle) = r.handle {
                handle.unregister().await;
            }
            r.driver.shutdown_driver().await;
        });
    }
    while set.join_next().await.is_some() {}
    receiver.shutdown().await;
    if let Some(proc) = processor {
        proc.shutdown().await;
    }
}

async fn register_configured_sink(
    receiver: &RunningReceiver,
    entry: &SinkEntry,
    data_dir: &Path,
    trusted_origins: &[(String, u16)],
    allow_loopback: bool,
    browser_host: Option<&str>,
    browser_auth_token: Option<&str>,
) -> anyhow::Result<RegisteredSink> {
    match entry {
        SinkEntry::Mpv {
            id,
            name,
            model,
            mpv_bin,
            extra_args,
            ..
        } => {
            let reg = MpvSink::registration(id, name, model.clone());
            let backend = Arc::new(
                MpvSink::new(mpv_bin)
                    .with_extra_args(extra_args.clone())
                    .with_allow_loopback(allow_loopback)
                    .with_allowed_loopback_origins(trusted_origins.to_vec()),
            );
            spawn_and_register(receiver, id, reg, backend).await
        }
        SinkEntry::Command {
            id,
            name,
            model,
            command,
            ..
        } => {
            let reg = CommandSink::registration(id, name, model.clone());
            let backend = Arc::new(
                CommandSink::new(command)
                    .map_err(|e| anyhow::anyhow!("command sink {id:?}: {e}"))?
                    .with_allow_loopback(allow_loopback)
                    .with_allowed_loopback_origins(trusted_origins.to_vec()),
            );
            spawn_and_register(receiver, id, reg, backend).await
        }
        SinkEntry::Sonos {
            id,
            name,
            model,
            host,
            ..
        } => {
            let reg = SonosSink::registration(id, name, model.clone());
            let backend = Arc::new(
                SonosSink::new(host).map_err(|e| anyhow::anyhow!("sonos sink {id:?}: {e}"))?,
            );
            spawn_and_register(receiver, id, reg, backend).await
        }
        SinkEntry::Dlna {
            id,
            name,
            model,
            description_url,
            ..
        } => {
            let backend = Arc::new(
                DlnaSink::new(description_url)
                    .map_err(|e| anyhow::anyhow!("dlna sink {id:?}: {e}"))?,
            );
            let reg = backend.registration(id, name, model.clone()).await;
            spawn_and_register(receiver, id, reg, backend).await
        }
        SinkEntry::Airplay {
            id,
            name,
            model,
            host,
            port,
            protocol,
            device_id,
            txt,
            credentials,
            credentials_file,
            legacy_secret,
            legacy_secret_file,
            password,
            password_file,
            interface,
            cliairplay_bin,
            ffmpeg_bin,
            latency_ms,
            persistent_stream,
            ..
        } => {
            let [credentials, legacy_secret, password] = resolve_secret_fields(
                id,
                data_dir,
                [
                    (
                        "credentials",
                        credentials.as_deref(),
                        credentials_file.as_deref(),
                    ),
                    (
                        "legacy_secret",
                        legacy_secret.as_deref(),
                        legacy_secret_file.as_deref(),
                    ),
                    ("password", password.as_deref(), password_file.as_deref()),
                ],
            )
            .await?;

            let target = AirPlayTarget {
                host: host.trim().to_string(),
                port: *port,
                protocol: *protocol,
                device_id: device_id.clone().unwrap_or_else(|| id.clone()),
                name: name.clone(),
                credentials,
                legacy_secret,
                password,
                interface: interface.clone(),
                txt: txt.clone(),
            };
            let mut options = AirPlayOptions {
                cliairplay_bin: cliairplay_bin.clone(),
                ffmpeg_bin: ffmpeg_bin.clone(),
                allow_loopback,
                allowed_loopback_origins: trusted_origins.to_vec(),
                ..AirPlayOptions::default()
            };
            if let Some(ms) = latency_ms {
                options.latency_ms = *ms;
            }
            if let Some(persist) = persistent_stream {
                options.persistent = *persist;
            }
            let backend = Arc::new(AirPlaySink::new(target, options));
            let reg = AirPlaySink::registration(id, name, model.clone());
            spawn_and_register(receiver, id, reg, backend).await
        }
        SinkEntry::Browser {
            id, user_data_dir, ..
        } => {
            let host = browser_host.context("missing loopback bridge host for browser sink")?;
            let profile_dir =
                resolve_browser_profile_dir(data_dir, user_data_dir.as_deref(), id.trim());
            let browser_cfg = entry
                .to_browser_config(
                    host.to_string(),
                    receiver.player_port,
                    profile_dir,
                    browser_auth_token.map(ToOwned::to_owned),
                )
                .expect("browser sink variant");
            let supervisor = BrowserSupervisor::start(browser_cfg)
                .await
                .map_err(|e| anyhow::anyhow!("browser sink {id:?}: {e}"))?;
            Ok(RegisteredSink {
                id: id.clone(),
                handle: None,
                driver: Arc::new(ManagedBrowser(Mutex::new(Some(supervisor)))),
            })
        }
    }
}

async fn resolve_secret_fields<const N: usize>(
    id: &str,
    data_dir: &Path,
    items: [(&str, Option<&str>, Option<&str>); N],
) -> anyhow::Result<[Option<String>; N]> {
    let mut out = std::array::from_fn(|_| None);
    for (idx, (field, inline, file)) in items.into_iter().enumerate() {
        out[idx] = resolve_secret(id, field, inline, file, data_dir).await?;
    }
    Ok(out)
}

async fn spawn_and_register<B: AudioBackend + 'static>(
    receiver: &RunningReceiver,
    id: &str,
    registration: vibecast_player_api::PlayerRegistration,
    backend: Arc<B>,
) -> anyhow::Result<RegisteredSink> {
    let (tx, rx) = mpsc::channel(32);
    let driver = Arc::new(SinkDriver::start(backend, tx).await);
    match receiver
        .register_sink(registration, Arc::clone(&driver) as Arc<dyn Player>, rx)
        .await
    {
        Ok(handle) => Ok(RegisteredSink {
            id: id.to_string(),
            handle: Some(handle),
            driver: driver as Arc<dyn ManagedSink>,
        }),
        Err(err) => {
            driver.shutdown().await;
            Err(err).with_context(|| format!("registering audio sink {id:?}"))
        }
    }
}

/// SIGINT, SIGTERM and a terminal hangup, kept from [`Self::install`] on until
/// [`Self::recv`].
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    /// `None` when SIGHUP is ignored (`nohup`): the daemon must then outlive
    /// its terminal, and a handler would undo that.
    hangup: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignals {
    fn install() -> anyhow::Result<Self> {
        use std::io::IsTerminal;
        use tokio::signal::unix::{signal, SignalKind};
        let proc_status = std::fs::read_to_string("/proc/self/status").ok();
        let on_terminal = std::io::stdout().is_terminal() || std::io::stderr().is_terminal();
        Ok(Self {
            interrupt: signal(SignalKind::interrupt()).context("installing SIGINT handler")?,
            terminate: signal(SignalKind::terminate()).context("installing SIGTERM handler")?,
            hangup: (!hangup_ignored(proc_status.as_deref(), on_terminal))
                .then(|| signal(SignalKind::hangup()))
                .transpose()
                .context("installing SIGHUP handler")?,
        })
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
            _ = async { self.hangup.as_mut().unwrap().recv().await }, if self.hangup.is_some() => {}
        }
    }
}

/// Whether this process was started with SIGHUP ignored: `proc_status` says so
/// on Linux. Elsewhere it counts as ignored when no output is a terminal, which
/// is how `nohup` starts a program. A daemon that runs in a terminal with both
/// outputs redirected cannot be told from that, and is not torn down either.
fn hangup_ignored(proc_status: Option<&str>, on_terminal: bool) -> bool {
    proc_status
        .and_then(|status| {
            let mask = status.lines().find_map(|l| l.strip_prefix("SigIgn:"))?;
            u64::from_str_radix(mask.trim(), 16).ok()
        })
        .map_or(!on_terminal, |ignored| ignored & 1 == 1) // SIGHUP is signal 1
}

impl Args {
    fn overrides(&self) -> ConfigOverrides {
        ConfigOverrides {
            model: self.model.clone(),
            bind_host: self.bind_host.clone(),
            player_port: self.player_port,
            auth_provider: self.auth_provider.map(Into::into),
            auth_url: self.auth_url.clone(),
            auth_tls_key: self.auth_tls_key.clone(),
            auth_token_file: self.auth_token_file.clone(),
            auth_allow_cert_mismatch: self.auth_allow_cert_mismatch,
        }
    }
}

fn next_unique_id(prefix: &str, name: &str, fallback: &str, used: &mut HashSet<String>) -> String {
    let slug = slugify(name);
    let base = if slug.is_empty() {
        fallback.to_string()
    } else {
        format!("{prefix}-{slug}")
    };
    if used.insert(base.clone()) {
        return base;
    }
    for n in 2usize.. {
        let candidate = format!("{base}-{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!()
}

/// Fit a device-supplied label into what [`AudioDaemonConfig::validate_with_bind_host`] accepts.
fn clean_label(raw: &str) -> String {
    vibecast_sinks_audio::sanitize_label(raw, MAX_PLAYER_LABEL_LEN)
}

fn push_sink_header(out: &mut String, kind: &str, id: &str, name: &str, model: Option<&str>) {
    let name = clean_label(name);
    let name = if name.is_empty() { id } else { &name };
    let model = model.map(clean_label).filter(|m| !m.is_empty());
    out.push_str("[[sinks]]\n");
    out.push_str(&format!("type = {}\n", toml_quote(kind)));
    out.push_str(&format!("id = {}\n", toml_quote(id)));
    out.push_str(&format!("name = {}\n", toml_quote(name)));
    if let Some(m) = model {
        out.push_str(&format!("model = {}\n", toml_quote(&m)));
    }
}

/// Format discovered devices as `[[sinks]]` TOML entries with unique `id`s.
#[must_use]
pub fn render_discovery_toml(
    sonos: &[DiscoveredSonosDevice],
    dlna: &[DiscoveredDlnaDevice],
    airplay: &[DiscoveredAirPlayDevice],
) -> String {
    let mut out = String::new();
    let mut used = HashSet::new();
    for dev in sonos {
        if let Err(err) = validate_target_host(&dev.host) {
            tracing::warn!(%err, name = %dev.name, "skipping Sonos speaker with an unusable address");
            continue;
        }
        let id = next_unique_id("sonos", &dev.name, "sonos-speaker", &mut used);
        push_sink_header(&mut out, "sonos", &id, &dev.name, dev.model_name.as_deref());
        out.push_str(&format!("host = {}\n\n", toml_quote(&dev.host)));
    }
    for dev in dlna {
        if let Err(err) = vibecast_sdk::validate_outbound_url(&dev.description_url, false) {
            tracing::warn!(%err, name = %dev.name, "skipping DLNA renderer with an unusable address");
            continue;
        }
        let id = next_unique_id("dlna", &dev.name, "dlna-renderer", &mut used);
        push_sink_header(&mut out, "dlna", &id, &dev.name, dev.model_name.as_deref());
        out.push_str(&format!(
            "description_url = {}\n\n",
            toml_quote(&dev.description_url)
        ));
    }
    for dev in airplay {
        if let Ok(target) = dev.to_target() {
            let id = next_unique_id("airplay", &dev.name, "airplay-speaker", &mut used);
            push_sink_header(&mut out, "airplay", &id, &dev.name, None);
            out.push_str(&format!("host = {}\n", toml_quote(&target.host)));
            out.push_str(&format!("port = {}\n", target.port));
            out.push_str(&format!(
                "protocol = {}\n",
                toml_quote(target.protocol.as_str())
            ));
            out.push_str(&format!("device_id = {}\n", toml_quote(&target.device_id)));
            if !target.txt.is_empty() {
                let records: Vec<String> = target
                    .txt
                    .iter()
                    .map(|(key, value)| format!("{} = {}", toml_quote(key), toml_quote(value)))
                    .collect();
                out.push_str(&format!("txt = {{ {} }}\n", records.join(", ")));
            }
            out.push('\n');
        }
    }
    out
}

/// Leaves room for the prefix and number of an id within `MAX_PLAYER_ID_LEN`.
const MAX_SLUG_BYTES: usize = 80;

fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = true;
    for ch in raw.chars() {
        if out.len() >= MAX_SLUG_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn toml_quote(s: &str) -> String {
    let quoted = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    let mut out = String::with_capacity(quoted.len());
    for ch in quoted.chars() {
        // JSON leaves these as they are. Terminals act on them, and TOML does not
        // allow the first.
        if ch.is_control() {
            out.push_str(&format!("\\u{:04x}", u32::from(ch)));
        } else {
            out.push(ch);
        }
    }
    out
}

fn init_tracing(log_level: Option<&str>) {
    let env = std::env::var("RUST_LOG").ok();
    let spec = log_level.or(env.as_deref());
    let (filter, error) = match EnvFilter::try_new(vibecast_platform::log_directives(spec)) {
        Ok(filter) => (filter, None),
        Err(error) => (
            EnvFilter::new(vibecast_platform::log_directives(None)),
            Some(error),
        ),
    };
    // `discover` prints its result on stdout, so logs must not go there.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        // Reporting a failed log write would panic once the terminal is gone.
        .log_internal_errors(false)
        .init();
    if let Some(error) = error {
        let source = if log_level.is_some() {
            "--log-level"
        } else {
            "RUST_LOG"
        };
        tracing::warn!(%error, source, "ignoring invalid log filter");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use vibecast_sinks_audio::AirPlayService;

    #[test]
    fn renders_valid_unique_toml_for_discovered_devices_and_clamps_nan_timeout() {
        assert_eq!(clamp_discovery_timeout(f64::NAN), Duration::from_secs(4));
        assert_eq!(
            clamp_discovery_timeout(f64::INFINITY),
            Duration::from_secs(4)
        );
        assert_eq!(clamp_discovery_timeout(0.1), Duration::from_millis(500));

        let sonos = vec![
            DiscoveredSonosDevice {
                host: "192.168.1.41".into(),
                name: "Office".into(),
                room_name: Some("Office".into()),
                model_name: Some("Sonos Era 100".into()),
                udn: "uuid:RINCON_1".into(),
            },
            DiscoveredSonosDevice {
                host: "192.168.1.43".into(),
                name: "Office".into(),
                room_name: Some("Office".into()),
                model_name: Some("Sonos Move".into()),
                udn: "uuid:RINCON_2".into(),
            },
        ];
        let dlna = vec![DiscoveredDlnaDevice {
            device_id: "uuid:DLNA_1".into(),
            name: "Living Room AVR".into(),
            description_url: "http://192.168.1.42:49152/desc.xml".into(),
            model_name: Some("WiiM Pro".into()),
            manufacturer: Some("WiiM".into()),
        }];
        let airplay = vec![DiscoveredAirPlayDevice {
            device_id: "AA:BB:CC:DD:EE:FF".into(),
            name: "Bedroom \"HomePod\"".into(),
            raop: None,
            airplay: Some(AirPlayService {
                service_type: "_airplay._tcp.local.".into(),
                instance: "Bedroom._airplay._tcp.local.".into(),
                host: "bedroom.local".into(),
                address: "192.168.1.50".into(),
                port: 7000,
                properties: BTreeMap::from([("am".into(), "Audio\"5,1".into())]),
            }),
        }];

        let rendered = render_discovery_toml(&sonos, &dlna, &airplay);
        let parsed: AudioDaemonConfig =
            toml::from_str(&rendered).expect("rendered TOML parses cleanly");
        assert_eq!(parsed.sinks.len(), 4);
        assert_eq!(parsed.sinks[0].id(), "sonos-office");
        assert_eq!(parsed.sinks[1].id(), "sonos-office-2");
        let SinkEntry::Airplay { txt, .. } = &parsed.sinks[3] else {
            panic!("the last sink is the AirPlay one");
        };
        assert_eq!(txt["am"], "Audio\"5,1");
        parsed.validate().unwrap();
    }

    #[test]
    fn long_names_of_devices_give_a_valid_config() {
        let xml = format!(
            "<device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>\
             <friendlyName>{0}</friendlyName><modelName>{0}</modelName></device>",
            "x".repeat(300)
        );
        let url = "http://192.168.1.42/desc.xml";
        let device = vibecast_sinks_audio::parse_dlna_renderer(&xml, url).unwrap();
        let rendered = render_discovery_toml(&[], &[device.clone(), device], &[]);
        let parsed: AudioDaemonConfig = toml::from_str(&rendered).unwrap();
        parsed.validate().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_terminal_hangup_starts_the_shutdown() {
        let mut signals = ShutdownSignals::install().unwrap();
        if signals.hangup.is_none() {
            return; // the test run itself ignores SIGHUP
        }
        let pid = std::process::id().to_string();
        std::process::Command::new("kill")
            .args(["-HUP", &pid])
            .status()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), signals.recv())
            .await
            .expect("SIGHUP is a shutdown signal");
    }

    #[cfg(unix)]
    #[test]
    fn a_hangup_is_left_alone_only_when_it_is_ignored() {
        let status = |mask: &str| format!("Name:\tx\nSigIgn:\t{mask}\nSigCgt:\t0\n");
        assert!(hangup_ignored(Some(&status("0000000000001001")), true));
        assert!(!hangup_ignored(Some(&status("0000000000001000")), false));
        assert!(!hangup_ignored(None, true));
        assert!(hangup_ignored(None, false));
    }

    #[test]
    fn discovered_labels_always_make_a_valid_config() {
        let device = |name: String, model: &str| DiscoveredSonosDevice {
            name,
            model_name: Some(model.to_string()),
            host: "192.168.1.50".into(),
            room_name: None,
            udn: String::new(),
        };
        let toml = render_discovery_toml(
            &[
                device("a".repeat(300), "One\nTwo\u{85}"),
                device("\u{1F50A}".repeat(80), &"m".repeat(300)),
                device("\n".into(), "\t"),
            ],
            &[],
            &[],
        );
        let parsed: AudioDaemonConfig = toml::from_str(&toml).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.sinks.len(), 3);
    }

    #[test]
    fn devices_the_daemon_would_reject_are_not_printed() {
        let sonos = |host: &str| DiscoveredSonosDevice {
            name: "S".into(),
            model_name: None,
            host: host.into(),
            room_name: None,
            udn: String::new(),
        };
        let dlna = |host: &str| DiscoveredDlnaDevice {
            name: "D".into(),
            description_url: format!("http://{host}/desc.xml"),
            model_name: None,
            device_id: "d".into(),
            manufacturer: None,
        };
        let toml = render_discovery_toml(
            &[sonos("169.254.3.4"), sonos("192.168.1.50")],
            &[dlna("169.254.3.4"), dlna("192.168.1.51")],
            &[],
        );
        let parsed: AudioDaemonConfig = toml::from_str(&toml).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.sinks.len(), 2);
    }

    #[test]
    fn quoted_values_hold_no_raw_control_characters() {
        let raw = "a\u{1b}\u{7f}\u{9b}31m\u{e5}\"";
        let quoted = toml_quote(raw);
        assert!(!quoted.chars().any(char::is_control), "{quoted:?}");
        let parsed: BTreeMap<String, String> = toml::from_str(&format!("v = {quoted}")).unwrap();
        assert_eq!(parsed["v"], raw);
    }

    #[test]
    fn a_stuck_blocking_call_does_not_hold_up_the_exit() {
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        let started = std::time::Instant::now();
        vibecast_platform::block_on_bounded(async {
            let (running, runs) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = running.send(());
                let _ = stuck.recv_timeout(Duration::from_secs(30));
            });
            runs.await.unwrap();
        })
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(20));
        drop(release);
    }

    #[test]
    fn external_auth_flags_require_external_provider() {
        let mut cfg = AudioDaemonConfig::default().to_platform_config();
        let args = Args::try_parse_from([
            "vibecast-audio-daemon",
            "--auth-url",
            "http://127.0.0.1:8011",
        ])
        .unwrap();
        let err = apply_cli_overrides(&args, &mut cfg).unwrap_err();
        assert!(
            err.to_string().contains("--auth-provider external"),
            "{err}"
        );

        let mut cfg_ok = AudioDaemonConfig::default().to_platform_config();
        let args_ok = Args::try_parse_from([
            "vibecast-audio-daemon",
            "--auth-provider",
            "external",
            "--auth-url",
            "http://127.0.0.1:8011",
        ])
        .unwrap();
        apply_cli_overrides(&args_ok, &mut cfg_ok).unwrap();
        assert_eq!(cfg_ok.auth.provider, AuthProviderKind::External);
        assert_eq!(cfg_ok.auth.url.as_deref(), Some("http://127.0.0.1:8011"));

        let mut cfg_toml = AudioDaemonConfig::default().to_platform_config();
        cfg_toml.auth.provider = AuthProviderKind::External;
        apply_cli_overrides(&args, &mut cfg_toml).unwrap();
        assert_eq!(cfg_toml.auth.url.as_deref(), Some("http://127.0.0.1:8011"));
    }

    #[tokio::test]
    async fn volume_mirror_decorator_passes_through_cancels_and_disconnects() {
        struct NoopPlayer;
        #[async_trait]
        impl Player for NoopPlayer {
            async fn send(&self, _command: vibecast_player_api::PlayerCommand) {}
        }

        struct FixedTarget;
        #[async_trait]
        impl VolumeTarget for FixedTarget {
            async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
                Ok(Some((0.4, false)))
            }
            async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
                Ok(())
            }
        }

        let mut targets: HashMap<String, Arc<dyn VolumeTarget>> = HashMap::new();
        targets.insert("b1".into(), Arc::new(FixedTarget));
        let decorator = VolumeMirrorDecorator {
            targets,
            active_cancels: std::sync::Mutex::new(HashMap::new()),
        };

        // Untargeted player passes its report channel straight through.
        let (tx_other, rx_other) = mpsc::channel(4);
        let reg_other = PlayerRegistration {
            player_id: "other".into(),
            name: "Other".into(),
            kind: vibecast_player_api::SinkKindPayload::Audio,
            model: None,
            capabilities: vibecast_player_api::PlayerCapabilitiesPayload::default(),
        };
        let (_p, mut out_other) = decorator.decorate(&reg_other, Arc::new(NoopPlayer), rx_other);
        tx_other
            .send(PlayerReport::Volume {
                session_id: None,
                level: 0.9,
                muted: false,
            })
            .await
            .unwrap();
        assert_eq!(
            out_other.recv().await.unwrap(),
            PlayerReport::Volume {
                session_id: None,
                level: 0.9,
                muted: false,
            }
        );

        // Targeted player gets mirrored; re-decorating cancels the first worker.
        let reg_b1 = PlayerRegistration {
            player_id: "b1".into(),
            name: "Browser".into(),
            kind: vibecast_player_api::SinkKindPayload::Audio,
            model: None,
            capabilities: vibecast_player_api::PlayerCapabilitiesPayload::default(),
        };
        let (_tx1, rx1) = mpsc::channel(4);
        let (_p1, mut out1) = decorator.decorate(&reg_b1, Arc::new(NoopPlayer), rx1);
        let (_tx2, rx2) = mpsc::channel(4);
        let (_p2, mut out2) = decorator.decorate(&reg_b1, Arc::new(NoopPlayer), rx2);

        let closed1 = tokio::time::timeout(Duration::from_secs(2), async {
            while out1.recv().await.is_some() {}
        })
        .await;
        assert!(closed1.is_ok(), "re-decorate should cancel previous worker");

        // Disconnect removes and cancels the active worker.
        decorator.on_player_disconnected("b1");
        let closed2 = tokio::time::timeout(Duration::from_secs(2), async {
            while out2.recv().await.is_some() {}
        })
        .await;
        assert!(closed2.is_ok(), "disconnect should cancel active worker");
        assert!(decorator.active_cancels.lock().unwrap().is_empty());
    }

    #[test]
    fn resolve_browser_profile_dir_matches_relative_and_default_paths() {
        let data_dir = Path::new("/tmp/vibecast-data");
        assert_eq!(
            resolve_browser_profile_dir(data_dir, Some("browser/custom"), "b1"),
            data_dir.join("browser/custom")
        );
        assert_eq!(
            resolve_browser_profile_dir(data_dir, None, "b1"),
            default_profile_dir(data_dir, "b1")
        );
    }
}

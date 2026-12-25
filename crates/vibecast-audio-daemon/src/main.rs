//! `vibecast-audio-daemon` — single-binary Rust audio receiver daemon.
//!
//! Wires [`vibecast_platform::run`] together with
//! [`vibecast_processor_ffmpeg::FfmpegAudioProcessor`] and configured audio
//! sinks (`sonos`, `dlna`, `airplay`, `mpv`, `command`), plus a `discover` CLI
//! subcommand that emits ready-to-paste `[[sinks]]` TOML entries.

#![forbid(unsafe_code)]

mod config;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;
use vibecast_platform::{AuthProviderKind, PlatformInputs, RunningReceiver, SinkHandle};
use vibecast_player_api::Player;
use vibecast_processor_ffmpeg::FfmpegAudioProcessor;
use vibecast_sdk::MediaProcessor;
use vibecast_sinks_audio::{
    discover_airplay, discover_dlna, discover_sonos, AirPlayOptions, AirPlaySink, AirPlayTarget,
    AudioBackend, CommandSink, DiscoveredAirPlayDevice, DiscoveredDlnaDevice,
    DiscoveredSonosDevice, DlnaSink, MpvSink, SinkDriver, SonosSink,
};

use crate::config::{resolve_secret, AudioDaemonConfig, SinkEntry};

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

    /// Certificate manifest path (overrides `[device].certs`).
    #[arg(long, global = true)]
    certs: Option<PathBuf>,

    /// Override configured device model reported to Cast senders.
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

    /// PEM private key path when using `--auth-provider external`.
    #[arg(long, global = true)]
    auth_tls_key: Option<PathBuf>,

    /// Bearer token file path when using `--auth-provider external`.
    #[arg(long, global = true)]
    auth_token_file: Option<PathBuf>,

    /// Allow signing even when local TLS peer cert differs from signer's cert.
    #[arg(long, global = true)]
    auth_allow_cert_mismatch: bool,

    /// Disable Rust mDNS Cast advertisement.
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

    /// Discovery window in seconds.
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

struct RegisteredSink {
    id: String,
    handle: SinkHandle,
    driver: Arc<dyn ManagedSink>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_tracing(args.log_level.as_deref());
    vibecast_platform::install_default_crypto_provider();
    #[cfg(unix)]
    vibecast_platform::raise_open_file_limit();

    match args.command {
        Some(Subcmd::Discover(ref disc)) => run_discover(disc).await,
        None => run_daemon(&args).await,
    }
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

async fn run_discover(disc: &DiscoverArgs) -> anyhow::Result<()> {
    let duration = clamp_discovery_timeout(disc.timeout);

    let sonos = match disc.kind {
        DiscoverKind::All | DiscoverKind::Sonos => Some(discover_sonos(duration)),
        _ => None,
    };
    let dlna = match disc.kind {
        DiscoverKind::All | DiscoverKind::Dlna => Some(discover_dlna(duration)),
        _ => None,
    };
    let airplay = match disc.kind {
        DiscoverKind::All | DiscoverKind::Airplay => {
            Some(discover_airplay(duration, disc.include_virtual))
        }
        _ => None,
    };

    let (sonos_res, dlna_res, airplay_res) = tokio::join!(
        async {
            match sonos {
                Some(f) => f.await,
                None => Ok(Vec::new()),
            }
        },
        async {
            match dlna {
                Some(f) => f.await,
                None => Ok(Vec::new()),
            }
        },
        async {
            match airplay {
                Some(f) => f.await,
                None => Ok(Vec::new()),
            }
        },
    );

    let sonos_devs = match sonos_res {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(%err, "Sonos SSDP discovery failed");
            Vec::new()
        }
    };
    let dlna_devs = match dlna_res {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(%err, "DLNA SSDP discovery failed");
            Vec::new()
        }
    };
    let airplay_devs = match airplay_res {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(%err, "AirPlay mDNS discovery failed");
            Vec::new()
        }
    };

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

async fn run_daemon(args: &Args) -> anyhow::Result<()> {
    let data_dir = args.data_dir.clone().unwrap_or_else(default_data_dir);
    tokio::fs::create_dir_all(&data_dir)
        .await
        .with_context(|| format!("creating data dir {}", data_dir.display()))?;

    let mut cfg = AudioDaemonConfig::load_async(args.config.as_deref(), &data_dir).await?;
    apply_cli_overrides(args, &mut cfg)?;
    cfg.validate()?;

    let platform_cfg = cfg.to_platform_config();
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
        ..PlatformInputs::default()
    };

    let receiver = vibecast_platform::run(platform_cfg, inputs, None)
        .await
        .context("starting vibecast platform receiver")?;

    // Share the routed LAN IP discovered by vibecast-platform with MediaRelayServer
    // when `[processor].bind_host` was wildcarded and `[processor].public_host` unset.
    if let Some(ref proc) = processor {
        let local = receiver.local_ip.trim();
        if !local.is_empty()
            && local != "0.0.0.0"
            && local != "::"
            && !vibecast_sdk::is_loopback_host_str(local)
        {
            proc.relay().set_public_host_if_auto(local.to_string());
        }
    }

    let mut trusted_origins: Vec<(String, u16)> = vec![
        ("127.0.0.1".into(), receiver.player_port),
        ("::1".into(), receiver.player_port),
        ("localhost".into(), receiver.player_port),
    ];
    if !receiver.local_ip.trim().is_empty()
        && receiver.local_ip != "0.0.0.0"
        && receiver.local_ip != "::"
    {
        trusted_origins.push((receiver.local_ip.clone(), receiver.player_port));
    }
    if let Some(ref proc) = processor {
        let (relay_host, relay_port) = proc.relay().public_origin();
        trusted_origins.push((relay_host, relay_port));
        trusted_origins.push(("127.0.0.1".into(), relay_port));
        trusted_origins.push(("::1".into(), relay_port));
        trusted_origins.push(("localhost".into(), relay_port));
    }

    let mut registered = Vec::new();
    for entry in &cfg.sinks {
        if !entry.enabled() {
            tracing::info!(sink_id = %entry.id(), "skipping disabled sink");
            continue;
        }
        match register_configured_sink(
            &receiver,
            entry,
            &data_dir,
            &trusted_origins,
            cfg.processor.allows_loopback(),
        )
        .await
        {
            Ok(reg) => {
                tracing::info!(sink_id = %reg.id, name = %entry.name(), "registered audio sink");
                registered.push(reg);
            }
            Err(err) => {
                teardown_daemon(registered, receiver, processor).await;
                return Err(err);
            }
        }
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
            "no [[sinks]] configured; external players may still connect to /player, or run `vibecast-audio-daemon discover`"
        );
    }

    wait_for_shutdown_signal().await?;
    tracing::info!("shutdown signal received; tearing down sinks");
    teardown_daemon(registered, receiver, processor).await;
    Ok(())
}

async fn teardown_daemon(
    registered: Vec<RegisteredSink>,
    receiver: RunningReceiver,
    processor: Option<Arc<FfmpegAudioProcessor>>,
) {
    let mut set = JoinSet::new();
    for r in registered {
        set.spawn(async move {
            r.handle.unregister().await;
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
            let resolved = resolve_secret_fields(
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
                credentials: resolved[0].clone(),
                legacy_secret: resolved[1].clone(),
                password: resolved[2].clone(),
                interface: interface.clone(),
                ..AirPlayTarget::default()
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
            handle,
            driver: driver as Arc<dyn ManagedSink>,
        }),
        Err(err) => {
            driver.shutdown().await;
            Err(err).with_context(|| format!("registering audio sink {id:?}"))
        }
    }
}

async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.context("waiting for SIGINT")?;
            }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.context("waiting for Ctrl-C")
    }
}

fn apply_cli_overrides(args: &Args, cfg: &mut AudioDaemonConfig) -> anyhow::Result<()> {
    if let Some(model) = args.model.clone() {
        cfg.device.model = model;
    }
    if let Some(bind_host) = args.bind_host.clone() {
        cfg.network.bind_host = bind_host;
    }
    if let Some(player_port) = args.player_port {
        cfg.network.player_port = player_port;
    }
    if let Some(provider) = args.auth_provider {
        cfg.auth.provider = provider.into();
    }
    if let Some(url) = args.auth_url.clone() {
        cfg.auth.url = Some(url);
    }
    if let Some(tls_key) = args.auth_tls_key.as_ref() {
        let utf8 = tls_key
            .to_str()
            .context("--auth-tls-key must be valid UTF-8")?;
        cfg.auth.tls_key = Some(utf8.to_owned());
    }
    if let Some(token_file) = args.auth_token_file.as_ref() {
        let utf8 = token_file
            .to_str()
            .context("--auth-token-file must be valid UTF-8")?;
        cfg.auth.token_file = Some(utf8.to_owned());
    }
    if args.auth_allow_cert_mismatch {
        cfg.auth.allow_cert_mismatch = true;
    }
    let cli_auth = vibecast_platform::AuthConfig {
        provider: vibecast_platform::AuthProviderKind::Manifest,
        url: args.auth_url.clone(),
        tls_key: cfg
            .auth
            .tls_key
            .clone()
            .filter(|_| args.auth_tls_key.is_some()),
        token_file: cfg
            .auth
            .token_file
            .clone()
            .filter(|_| args.auth_token_file.is_some()),
        allow_cert_mismatch: args.auth_allow_cert_mismatch,
    };
    anyhow::ensure!(
        !cli_auth.has_external_fields()
            || cfg.auth.provider == vibecast_platform::AuthProviderKind::External,
        "--auth-url, --auth-tls-key, --auth-token-file and --auth-allow-cert-mismatch \
         need --auth-provider external"
    );
    Ok(())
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

fn push_sink_header(out: &mut String, kind: &str, id: &str, name: &str, model: Option<&str>) {
    out.push_str("[[sinks]]\n");
    out.push_str(&format!("type = {}\n", toml_quote(kind)));
    out.push_str(&format!("id = {}\n", toml_quote(id)));
    out.push_str(&format!("name = {}\n", toml_quote(name)));
    if let Some(m) = model {
        out.push_str(&format!("model = {}\n", toml_quote(m)));
    }
}

/// Format discovered devices as copy-pasteable `[[sinks]]` TOML entries with
/// guaranteed-unique `id`s.
#[must_use]
pub fn render_discovery_toml(
    sonos: &[DiscoveredSonosDevice],
    dlna: &[DiscoveredDlnaDevice],
    airplay: &[DiscoveredAirPlayDevice],
) -> String {
    let mut out = String::new();
    let mut used = HashSet::new();
    for dev in sonos {
        let id = next_unique_id("sonos", &dev.name, "sonos-speaker", &mut used);
        push_sink_header(&mut out, "sonos", &id, &dev.name, dev.model_name.as_deref());
        out.push_str(&format!("host = {}\n\n", toml_quote(&dev.host)));
    }
    for dev in dlna {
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
            out.push_str(&format!(
                "device_id = {}\n\n",
                toml_quote(&target.device_id)
            ));
        }
    }
    out
}

fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = true;
    for ch in raw.chars() {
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
    serde_json::to_string(s)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace('\x7f', "\\u007f")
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
    tracing_subscriber::fmt().with_env_filter(filter).init();
    if let Some(error) = error {
        let source = if log_level.is_some() {
            "--log-level"
        } else {
            "RUST_LOG"
        };
        tracing::warn!(%error, source, "ignoring invalid log filter");
    }
}

fn default_data_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".vibecast"))
        .unwrap_or_else(|| PathBuf::from(".vibecast"))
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
                properties: BTreeMap::new(),
            }),
        }];

        let rendered = render_discovery_toml(&sonos, &dlna, &airplay);
        let parsed: AudioDaemonConfig =
            toml::from_str(&rendered).expect("rendered TOML parses cleanly");
        assert_eq!(parsed.sinks.len(), 4);
        assert_eq!(parsed.sinks[0].id(), "sonos-office");
        assert_eq!(parsed.sinks[1].id(), "sonos-office-2");
        parsed.validate().unwrap();
    }
}

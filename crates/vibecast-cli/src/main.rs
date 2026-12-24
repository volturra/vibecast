//! vibecast receiver binary.
//!
//! The desktop platform binding. It sources settings (TOML + CLI overrides),
//! resolves the data dir and certificate path, then hands the shared
//! [`vibecast_platform`] compose logic a fully-typed config and runs until
//! Ctrl-C. Players register over the bridge and each is given its own Cast
//! receiver (advertised over mDNS from Rust). All assembly lives in
//! `vibecast-platform`, shared verbatim with the Android/iOS FFI binding.

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, ValueEnum};
use tracing_subscriber::EnvFilter;

use vibecast_platform::{AuthProviderKind, Config, PlatformInputs};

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

/// Command-line arguments. Flags override matching `config.toml` values.
#[derive(Debug, Parser)]
#[command(name = "vibecast", about = "A native Google Cast receiver")]
struct Args {
    /// Certificate manifest path (overrides `[device].certs`; relative paths
    /// resolve from the data dir).
    #[arg(long, global = true)]
    certs: Option<PathBuf>,

    /// Data directory holding `config.toml` and receiver state
    /// (default: `$HOME/.vibecast`).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Override the configured device model (reported by every player's receiver).
    #[arg(long, global = true)]
    model: Option<String>,

    /// Override the configured bind host.
    #[arg(long, global = true)]
    bind_host: Option<String>,

    /// Override the player-bridge port (players connect here to register).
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
    auth_tls_key: Option<PathBuf>,

    /// Bearer token file path when using `--auth-provider external` (relative
    /// paths resolve from the data dir).
    #[arg(long, global = true)]
    auth_token_file: Option<PathBuf>,

    /// Allow signing even when local TLS peer cert differs from signer's cert.
    #[arg(long, global = true)]
    auth_allow_cert_mismatch: bool,

    /// Log level (`trace|debug|info|warn|error`); overrides `RUST_LOG`.
    #[arg(long, global = true)]
    log_level: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_tracing(args.log_level.as_deref());
    vibecast_platform::install_default_crypto_provider();
    #[cfg(unix)]
    vibecast_platform::raise_open_file_limit();

    run(args).await
}

async fn run(args: Args) -> anyhow::Result<()> {
    let data_dir = args.data_dir.clone().unwrap_or_else(default_data_dir);
    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("creating data dir {}", data_dir.display()))?;

    let mut config = Config::load(&data_dir)?;

    // CLI flags override config.
    apply_cli_overrides(&args, &mut config)?;

    let certs_path = resolve_certs_path(&args, &config, &data_dir);

    let inputs = PlatformInputs {
        data_dir,
        certs_path,
        advertise_mdns: true,
        // Desktop derives the reported LAN IP from the routed interface.
        local_ip: None,
        ..PlatformInputs::default()
    };

    let receiver = vibecast_platform::run(config, inputs, None)
        .await
        .context("starting receiver")?;

    let url_host = vibecast_platform::format_url_host(&receiver.local_ip);
    tracing::info!(
        ip = %receiver.local_ip,
        register = format_args!("ws://{}:{}/player", url_host, receiver.player_port),
        web = format_args!("http://{}:{}/", url_host, receiver.player_port),
        "vibecast server started; waiting for players to register"
    );

    tokio::signal::ctrl_c()
        .await
        .context("waiting for shutdown signal")?;
    tracing::info!("shutting down");
    receiver.shutdown().await;
    Ok(())
}

fn apply_cli_overrides(args: &Args, config: &mut Config) -> anyhow::Result<()> {
    if let Some(model) = args.model.clone() {
        config.device.model = model;
    }
    if let Some(bind_host) = args.bind_host.clone() {
        config.network.bind_host = bind_host;
    }
    if let Some(player_port) = args.player_port {
        config.network.player_port = player_port;
    }
    if let Some(provider) = args.auth_provider {
        config.auth.provider = provider.into();
    }
    if let Some(url) = args.auth_url.clone() {
        config.auth.url = Some(url);
    }
    if let Some(tls_key) = args.auth_tls_key.as_ref() {
        let utf8 = tls_key
            .to_str()
            .context("--auth-tls-key must be valid UTF-8")?;
        config.auth.tls_key = Some(utf8.to_owned());
    }
    if let Some(token_file) = args.auth_token_file.as_ref() {
        let utf8 = token_file
            .to_str()
            .context("--auth-token-file must be valid UTF-8")?;
        config.auth.token_file = Some(utf8.to_owned());
    }
    if args.auth_allow_cert_mismatch {
        config.auth.allow_cert_mismatch = true;
    }
    Ok(())
}

fn resolve_certs_path(args: &Args, config: &Config, data_dir: &std::path::Path) -> PathBuf {
    let raw = args
        .certs
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new(&config.device.certs));
    vibecast_platform::resolve_path(data_dir, raw)
}

fn init_tracing(log_level: Option<&str>) {
    let filter = match log_level {
        Some(level) => EnvFilter::new(level),
        None => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    };
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn default_data_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".vibecast"))
        .unwrap_or_else(|| PathBuf::from(".vibecast"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optional_overrides() {
        let args =
            Args::try_parse_from(["vibecast", "--certs", "/certs.json", "--model", "Nest Hub"])
                .unwrap();
        assert_eq!(args.certs, Some(PathBuf::from("/certs.json")));
        assert_eq!(args.model.as_deref(), Some("Nest Hub"));
        assert_eq!(args.bind_host, None);
    }

    #[test]
    fn no_args_is_valid() {
        let args = Args::try_parse_from(["vibecast"]).unwrap();
        assert_eq!(args.certs, None);
        assert_eq!(args.model, None);
    }

    #[test]
    fn certs_path_falls_back_to_config_relative_to_data_dir() {
        let args = Args::try_parse_from(["vibecast"]).unwrap();
        let config = Config::default();
        let path = resolve_certs_path(&args, &config, std::path::Path::new("/data"));
        assert_eq!(path, PathBuf::from("/data/certs.json"));

        let rel_args = Args::try_parse_from(["vibecast", "--certs", "custom/certs.json"]).unwrap();
        assert_eq!(
            resolve_certs_path(&rel_args, &config, std::path::Path::new("/data")),
            PathBuf::from("/data/custom/certs.json")
        );
    }

    #[test]
    fn external_auth_flags_override_config() {
        let args = Args::try_parse_from([
            "vibecast",
            "--auth-provider",
            "external",
            "--auth-url",
            "http://127.0.0.1:18130",
            "--auth-tls-key",
            "/tmp/key.pem",
            "--auth-token-file",
            "/tmp/signer.token",
            "--auth-allow-cert-mismatch",
        ])
        .unwrap();
        let mut config = Config::default();
        apply_cli_overrides(&args, &mut config).unwrap();
        assert_eq!(config.auth.provider, AuthProviderKind::External);
        assert_eq!(config.auth.url.as_deref(), Some("http://127.0.0.1:18130"));
        assert_eq!(config.auth.tls_key.as_deref(), Some("/tmp/key.pem"));
        assert_eq!(config.auth.token_file.as_deref(), Some("/tmp/signer.token"));
        assert!(config.auth.allow_cert_mismatch);
    }
}

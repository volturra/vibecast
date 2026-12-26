//! vibecast receiver binary.
//!
//! The desktop platform binding. It sources settings (TOML + CLI overrides),
//! resolves the data dir and certificate path, then hands the shared
//! [`vibecast_platform`] compose logic a [`Config`] and runs until
//! Ctrl-C or SIGTERM. Players register over the bridge and each is given its own Cast
//! receiver (advertised over mDNS from Rust). All assembly lives in
//! `vibecast-platform`, shared verbatim with the Android/iOS FFI binding.

use std::future::Future;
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

    /// Override the configured default device model, for players that do not report
    /// their own.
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
    log_level: Option<tracing::Level>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_tracing(args.log_level);
    vibecast_platform::install_default_crypto_provider();
    #[cfg(unix)]
    vibecast_platform::raise_open_file_limit();

    block_on_bounded(run(args))
}

/// Run `fut` to completion, then wait at most [`vibecast_platform::BLOCKING_GRACE`] for
/// leftover blocking work. A DNS lookup cannot be cancelled, and dropping the runtime
/// would wait for it.
fn block_on_bounded<T>(fut: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    let runtime = tokio::runtime::Runtime::new().context("starting the runtime")?;
    let result = runtime.block_on(fut);
    runtime.shutdown_timeout(vibecast_platform::BLOCKING_GRACE);
    result
}

async fn run(args: Args) -> anyhow::Result<()> {
    let data_dir = args.data_dir.clone().unwrap_or_else(default_data_dir);

    let mut config = Config::load(&data_dir)?;

    // CLI flags override config.
    apply_cli_overrides(&args, &mut config)?;

    if args.certs.is_some() && config.auth.provider == AuthProviderKind::External {
        tracing::warn!("--certs has no effect with the external auth provider");
    }
    let certs_path = resolve_certs_path(&args, &config, &data_dir);

    let inputs = PlatformInputs {
        data_dir,
        certs_path,
        advertise_mdns: true,
        // Desktop derives the reported LAN IP from the routed interface.
        local_ip: None,
        ..PlatformInputs::default()
    };

    let mut signals = ShutdownSignals::install()?;
    let receiver = tokio::select! {
        receiver = vibecast_platform::run(config, inputs, None) => {
            receiver.context("starting receiver")?
        }
        // No player can have a receiver yet, so nothing needs a teardown.
        signal = signals.recv() => return signal,
    };

    let url_host = vibecast_platform::format_url_host(&receiver.local_ip);
    tracing::info!(
        ip = %receiver.local_ip,
        register = format_args!("ws://{}:{}/player", url_host, receiver.player_port),
        web = format_args!("http://{}:{}/", url_host, receiver.player_port),
        "vibecast server started; waiting for players to register"
    );

    signals.recv().await?;
    tracing::info!("shutting down");
    tokio::select! {
        () = receiver.shutdown() => Ok(()),
        // A second signal ends the wait.
        _ = signals.recv() => anyhow::bail!("stopped before the shutdown was complete"),
    }
}

/// Ctrl-C and, on Unix, SIGTERM: service managers and `docker stop` send that.
struct ShutdownSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    fn install() -> anyhow::Result<Self> {
        #[cfg(unix)]
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self {
            #[cfg(unix)]
            interrupt: signal(SignalKind::interrupt()).context("installing SIGINT handler")?,
            #[cfg(unix)]
            terminate: signal(SignalKind::terminate()).context("installing SIGTERM handler")?,
        })
    }

    async fn recv(&mut self) -> anyhow::Result<()> {
        #[cfg(unix)]
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c()
            .await
            .context("waiting for Ctrl-C")?;
        Ok(())
    }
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
    let cli_auth = vibecast_platform::AuthConfig {
        provider: AuthProviderKind::Manifest,
        url: args.auth_url.clone(),
        tls_key: config
            .auth
            .tls_key
            .clone()
            .filter(|_| args.auth_tls_key.is_some()),
        token_file: config
            .auth
            .token_file
            .clone()
            .filter(|_| args.auth_token_file.is_some()),
        allow_cert_mismatch: args.auth_allow_cert_mismatch,
    };
    anyhow::ensure!(
        !cli_auth.has_external_fields() || config.auth.provider == AuthProviderKind::External,
        "--auth-url, --auth-tls-key, --auth-token-file and --auth-allow-cert-mismatch \
         need --auth-provider external"
    );
    Ok(())
}

fn resolve_certs_path(args: &Args, config: &Config, data_dir: &std::path::Path) -> PathBuf {
    let raw = args
        .certs
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new(&config.device.certs));
    vibecast_platform::resolve_path(data_dir, raw)
}

fn init_tracing(log_level: Option<tracing::Level>) {
    let env = std::env::var("RUST_LOG").ok();
    let spec = log_level.map(|level| level.as_str()).or(env.as_deref());
    let (filter, error) = match EnvFilter::try_new(vibecast_platform::log_directives(spec)) {
        Ok(filter) => (filter, None),
        Err(error) => (
            EnvFilter::new(vibecast_platform::log_directives(None)),
            Some(error),
        ),
    };
    tracing_subscriber::fmt().with_env_filter(filter).init();
    if let Some(error) = error {
        tracing::warn!(%error, "ignoring RUST_LOG");
    }
}

fn default_data_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".vibecast"))
        .unwrap_or_else(|| PathBuf::from(".vibecast"))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_plain_level_leaves_dependencies_that_log_secrets_at_info() {
        let enabled = |spec: Option<&str>| {
            let filter = EnvFilter::new(vibecast_platform::log_directives(spec));
            let subscriber = tracing_subscriber::fmt().with_env_filter(filter).finish();
            tracing::subscriber::with_default(subscriber, || {
                (
                    tracing::enabled!(target: "vibecast_core::hub", tracing::Level::TRACE),
                    tracing::enabled!(target: "tungstenite::protocol", tracing::Level::TRACE),
                    tracing::enabled!(target: "cookie_store::cookie_store", tracing::Level::DEBUG),
                )
            })
        };
        assert_eq!(enabled(Some("trace")), (true, false, false));
        assert_eq!(
            enabled(Some("trace,tungstenite=trace")),
            (true, true, false)
        );
        assert_eq!(enabled(Some(" ")), (false, false, false));
        // A quieter level is not raised.
        assert_eq!(vibecast_platform::log_directives(Some("error")), "error");
    }

    #[test]
    fn a_stuck_blocking_call_does_not_hold_up_the_exit() {
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        let started = std::time::Instant::now();
        block_on_bounded(async {
            let (running, runs) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = running.send(());
                let _ = stuck.recv_timeout(Duration::from_secs(30));
            });
            runs.await?;
            Ok(())
        })
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(20));
        drop(release);
    }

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
    fn external_auth_flags_need_the_external_provider() {
        let args = Args::try_parse_from(["vibecast", "--auth-url", "http://127.0.0.1:1"]).unwrap();
        assert!(apply_cli_overrides(&args, &mut Config::default()).is_err());
        let mut external = Config::default();
        external.auth.provider = AuthProviderKind::External;
        apply_cli_overrides(&args, &mut external).unwrap();

        // Overriding a config file that has `[auth] url = ...` back to manifest stays allowed.
        let manifest_args =
            Args::try_parse_from(["vibecast", "--auth-provider", "manifest"]).unwrap();
        let mut from_toml = Config::default();
        from_toml.auth.provider = AuthProviderKind::External;
        from_toml.auth.url = Some("http://127.0.0.1:8011".to_string());
        apply_cli_overrides(&manifest_args, &mut from_toml).unwrap();
        assert_eq!(from_toml.auth.provider, AuthProviderKind::Manifest);
    }

    #[test]
    fn device_and_network_flags_override_config() {
        let flags = "vibecast --model TV --bind-host 127.0.0.1 --player-port 9010";
        let args = Args::try_parse_from(flags.split(' ')).unwrap();
        let mut config = Config::default();
        apply_cli_overrides(&args, &mut config).unwrap();
        assert_eq!(config.device.model, "TV");
        assert_eq!(config.network.bind_host, "127.0.0.1");
        assert_eq!(config.network.player_port, 9010);
    }

    #[test]
    fn log_level_accepts_only_levels() {
        let parse = |level| Args::try_parse_from(["vibecast", "--log-level", level]);
        assert_eq!(
            parse("debug").unwrap().log_level,
            Some(tracing::Level::DEBUG)
        );
        assert!(parse("verbose").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_ends_the_wait() {
        let mut signals = ShutdownSignals::install().unwrap();
        let status = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        tokio::time::timeout(std::time::Duration::from_secs(5), signals.recv())
            .await
            .expect("SIGTERM ends the wait")
            .unwrap();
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

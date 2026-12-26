//! `vibecast-signer` — native Rust Cast V2 donor signing bridge binary.

#![forbid(unsafe_code)]

use std::error::Error;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use vibecast_net::is_loopback_ip;
use vibecast_signer::config::{current_signer_env, resolve_settings, CliArgs, RunMode};
use vibecast_signer::donor::{
    fetch_donor_tls_cert_der, sync_cert_pem_from_donor, RemoteDonorSigner,
};
use vibecast_signer::error::SignerError;
use vibecast_signer::http::{
    create_router, serve_http, spawn_cert_poller, CertSync, HttpAppConfig,
};
use vibecast_signer::keys::{bootstrap_adb_key, load_or_create_token_file, write_cert_pem_atomic};
use vibecast_signer::selftest::run_self_test;

/// How long open connections may finish after a shutdown signal.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// How long leftover blocking work, such as a file write, may run after `run` returns.
const BLOCKING_GRACE: Duration = Duration::from_secs(1);

/// Why the process stops; printed on stderr.
#[derive(Debug, thiserror::Error)]
enum RunError {
    #[error("{0}")]
    Usage(String),
    #[error(transparent)]
    Signer(#[from] SignerError),
    #[error("{context}: {source}")]
    Context {
        context: String,
        source: Box<dyn Error + Send + Sync>,
    },
}

/// For `map_err`: say what failed.
fn context<E: Into<Box<dyn Error + Send + Sync>>>(
    context: impl Into<String>,
) -> impl FnOnce(E) -> RunError {
    let context = context.into();
    move |source| RunError::Context {
        context,
        source: source.into(),
    }
}

/// For `ok_or_else`: a required option is missing.
fn usage(message: &str) -> impl FnOnce() -> RunError + '_ {
    move || RunError::Usage(message.to_owned())
}

fn main() -> ExitCode {
    match block_on_bounded(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Run `fut` to completion, then wait at most [`BLOCKING_GRACE`] for leftover blocking
/// work. A DNS lookup cannot be cancelled, and dropping the runtime would wait for it.
fn block_on_bounded<T>(
    fut: impl std::future::Future<Output = Result<T, RunError>>,
) -> Result<T, RunError> {
    let runtime = tokio::runtime::Runtime::new().map_err(context("starting the runtime"))?;
    let res = runtime.block_on(fut);
    runtime.shutdown_timeout(BLOCKING_GRACE);
    res
}

fn print_report(report: &impl serde::Serialize) -> Result<(), RunError> {
    let json = serde_json::to_string_pretty(report).map_err(context("printing the report"))?;
    println!("{json}");
    Ok(())
}

async fn run() -> Result<(), RunError> {
    let args = CliArgs::parse();
    init_tracing(args.log_level.as_deref())?;
    let settings = resolve_settings(&args, &current_signer_env()?, None)?;
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let timeout = Duration::try_from_secs_f64(settings.timeout)
        .map_err(context("invalid --timeout duration"))?;

    match settings.mode {
        RunMode::BootstrapAdbKey => {
            let key_out = settings
                .key_out
                .as_deref()
                .ok_or_else(usage("--bootstrap-adb-key requires --key-out"))?;
            let cert_sync_target = match settings.cert_out.as_deref() {
                Some(cert_out) => Some((
                    cert_out,
                    settings.donor_host.as_deref().ok_or_else(usage(
                        "--cert-out with --bootstrap-adb-key requires --donor-host",
                    ))?,
                )),
                None => None,
            };
            // Fetched first, so that a key from the wrong device never replaces a good one.
            let cert = match cert_sync_target {
                Some((cert_out, donor_host)) => Some((
                    cert_out,
                    fetch_donor_tls_cert_der(donor_host, settings.donor_port, timeout)
                        .await
                        .map_err(context("bootstrap failed"))?,
                )),
                None => None,
            };
            let key_report = bootstrap_adb_key(
                key_out,
                settings.adb_serial.as_deref(),
                cert.as_ref().map(|(_, der)| der.as_slice()),
            )
            .await
            .map_err(context("bootstrap failed"))?;
            let mut report = serde_json::json!({ "key": key_report });
            if let Some((cert_out, cert_der)) = cert {
                report["cert"] = write_cert_pem_atomic(&cert_der, cert_out, Some(key_out))
                    .map(|cert_report| serde_json::json!(cert_report))
                    .map_err(context("--key-out was written, but --cert-out failed"))?;
            }
            print_report(&report)
        }
        RunMode::SyncTls => {
            let donor_host = settings
                .donor_host
                .as_deref()
                .ok_or_else(usage("--donor-host is required for --sync-tls"))?;
            let cert_out = settings
                .cert_out
                .as_deref()
                .ok_or_else(usage("--sync-tls requires --cert-out"))?;
            let key_path = settings.key_path.or(settings.sync_key_path);
            if key_path.is_none() {
                warn_unpinned();
            }
            let report = sync_cert_pem_from_donor(
                donor_host,
                settings.donor_port,
                cert_out,
                key_path.as_deref(),
                timeout,
            )
            .await
            .map_err(context("sync-tls failed"))?;
            print_report(&report)
        }
        RunMode::SelfTest => {
            let donor_host = settings
                .donor_host
                .as_deref()
                .ok_or_else(usage("--donor-host is required for --self-test"))?;
            let report = run_self_test(
                donor_host,
                settings.donor_port,
                timeout,
                settings.sync_key_path,
            )
            .await
            .map_err(context("self-test failed"))?;
            print_report(&report)
        }
        RunMode::Serve => {
            let donor_host = settings
                .donor_host
                .as_deref()
                .ok_or_else(usage("--donor-host is required for --serve"))?;

            let syncs_cert = settings.sync_cert_path.is_some();
            let is_pinned = settings.sync_key_path.is_some();
            let cert_sync = Arc::new(CertSync::new(
                settings.sync_cert_path,
                settings.sync_key_path,
            ));
            if syncs_cert {
                if !is_pinned {
                    warn_unpinned();
                }
                cert_sync
                    .key_spki_sha256()
                    .map_err(context("invalid --sync-key-path"))?;
            }

            let auth_token = match settings.token_file.as_deref() {
                Some(path) => Some(
                    load_or_create_token_file(path)
                        .map_err(context("failed to initialize token file"))?,
                ),
                None => {
                    tracing::warn!(
                        "--token-file not configured; serving loopback HTTP without bearer authentication"
                    );
                    None
                }
            };

            let signer = Arc::new(RemoteDonorSigner::new(
                donor_host,
                settings.donor_port,
                timeout,
            ));

            let poll_interval = Duration::try_from_secs_f64(settings.cert_poll_seconds)
                .map_err(context("invalid --cert-poll-seconds duration"))?;

            let app = create_router(Arc::new(HttpAppConfig {
                signer: Arc::clone(&signer),
                auth_token,
                cert_sync: Arc::clone(&cert_sync),
            }));

            let bind_host = settings.listen_host.as_str();
            let resolved_addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((bind_host, settings.listen_port))
                    .await
                    .map_err(context(format!(
                        "resolving {bind_host}:{}",
                        settings.listen_port
                    )))?
                    .collect();
            if resolved_addrs.is_empty()
                || resolved_addrs.iter().any(|addr| !is_loopback_ip(addr.ip()))
            {
                return Err(RunError::Usage(format!(
                    "refusing to bind {bind_host}:{}: must resolve exclusively to loopback addresses",
                    settings.listen_port
                )));
            }
            let listener = TcpListener::bind(resolved_addrs.as_slice())
                .await
                .map_err(context(format!(
                    "binding {bind_host}:{}",
                    settings.listen_port
                )))?;
            let listener = listener
                .into_std()
                .map_err(context("preparing the listener"))?;
            let bound = listener
                .local_addr()
                .map_err(context("preparing the listener"))?;
            if !is_loopback_ip(bound.ip()) {
                return Err(RunError::Usage(format!(
                    "refusing to serve on non-loopback address {bound}"
                )));
            }
            tracing::info!(
                listen = %bound,
                donor = format_args!("{donor_host}:{}", settings.donor_port),
                "vibecast-signer listening"
            );

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            // An unreachable donor must not keep the signer from starting, so the first
            // sync runs while it already serves. Only an unusable certificate in the
            // first fetch ends the poller, and then the signer, with an error.
            let mut poller = syncs_cert
                .then(|| spawn_cert_poller(signer, poll_interval, cert_sync, shutdown_rx));

            let handle = axum_server::Handle::new();
            let server = serve_http(listener, app, handle.clone());
            tokio::spawn({
                let shutdown_tx = shutdown_tx.clone();
                let handle = handle.clone();
                async move {
                    if let Err(err) = wait_for_shutdown_signal().await {
                        tracing::warn!(%err, "shutdown signal handler error");
                    }
                    let _ = shutdown_tx.send(true);
                    // A stalled client or donor must not keep the process alive.
                    handle.graceful_shutdown(Some(SHUTDOWN_GRACE));
                }
            });
            let serve_res = tokio::select! {
                res = server => res,
                poller_err = async {
                    match poller.as_mut() {
                        Some(poller) => match poller.await {
                            Ok(Err(err)) => context("initial donor TLS cert sync failed")(err),
                            Err(join_err) => RunError::Signer(SignerError::Donor(format!(
                                "cert poller task failed: {join_err}"
                            ))),
                            Ok(Ok(())) => std::future::pending().await,
                        },
                        None => std::future::pending().await,
                    }
                } => return Err(poller_err),
            };
            let cut_off = handle.connection_count();
            if cut_off > 0 {
                tracing::warn!(
                    cut_off,
                    "closed connections that outlived the shutdown grace period"
                );
            }

            let _ = shutdown_tx.send(true);
            if let Some(poller) = poller {
                // A certificate write stuck on a hung mount must not hold up the exit.
                match tokio::time::timeout(BLOCKING_GRACE, poller).await {
                    Ok(Err(join_err)) => tracing::warn!(%join_err, "cert poller task failed"),
                    Ok(Ok(Err(err))) => tracing::warn!(%err, "cert poller stopped with error"),
                    Ok(Ok(Ok(()))) => {}
                    Err(_) => tracing::warn!("cert poller did not stop in time"),
                }
            }
            serve_res.map_err(context("HTTP server error"))
        }
    }
}

fn warn_unpinned() {
    tracing::warn!(
        "no --sync-key-path: the donor certificate is synced without checking which device sent it"
    );
}

fn is_log_level_name(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "trace" | "debug" | "info" | "warn" | "error" | "off"
    )
}

fn find_top_level_eq(dir: &str) -> Result<Option<usize>, ()> {
    let mut bracket_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut found: Option<usize> = None;
    for (idx, ch) in dir.char_indices() {
        match ch {
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.checked_sub(1).ok_or(())?,
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.checked_sub(1).ok_or(())?,
            '=' if bracket_depth == 0 && brace_depth == 0 => {
                if found.is_some() {
                    return Err(());
                }
                found = Some(idx);
            }
            _ => {}
        }
    }
    if bracket_depth != 0 || brace_depth != 0 {
        return Err(());
    }
    Ok(found)
}

fn build_env_filter(
    log_level: Option<&str>,
    rust_log: Option<&str>,
) -> Result<EnvFilter, RunError> {
    let invalid = |level: &str| RunError::Usage(format!("invalid --log-level value: {level:?}"));
    match log_level {
        Some(level) => {
            let trimmed = level.trim();
            if trimmed.is_empty() {
                return Err(RunError::Usage(
                    "invalid --log-level value: must not be empty or whitespace".into(),
                ));
            }
            let mut normalized = Vec::new();
            for raw_dir in trimmed.split(',') {
                let dir = raw_dir.trim();
                if dir.is_empty() {
                    return Err(invalid(level));
                }
                let eq_pos = find_top_level_eq(dir).map_err(|()| invalid(level))?;
                if let Some(idx) = eq_pos {
                    let target = dir[..idx].trim();
                    let lvl = dir[idx + 1..].trim();
                    if target.is_empty() || lvl.is_empty() {
                        return Err(invalid(level));
                    }
                    if !target.contains(['[', ']']) && !is_log_level_name(lvl) {
                        return Err(invalid(level));
                    }
                    normalized.push(format!("{target}={lvl}"));
                } else {
                    if !dir.contains(['[', ']']) && !is_log_level_name(dir) {
                        return Err(invalid(level));
                    }
                    normalized.push(dir.to_string());
                }
            }
            let canonical = normalized.join(",");
            EnvFilter::try_new(&canonical)
                .map_err(context(format!("invalid --log-level value: {level:?}")))
        }
        None => {
            let default = EnvFilter::new("info");
            let Some(rust_log) = rust_log.map(str::trim).filter(|v| !v.is_empty()) else {
                return Ok(default);
            };
            Ok(EnvFilter::try_new(rust_log).unwrap_or_else(|err| {
                // Logging is not set up yet.
                eprintln!("Warning: ignoring invalid RUST_LOG, using \"info\": {err}");
                default
            }))
        }
    }
}

fn init_tracing(log_level: Option<&str>) -> Result<(), RunError> {
    let rust_log = std::env::var("RUST_LOG").ok();
    let filter = build_env_filter(log_level, rust_log.as_deref())?;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        // stdout carries the JSON report of the one-shot modes.
        .with_writer(std::io::stderr)
        .try_init();
    Ok(())
}

async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => { res?; }
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_does_not_wait_for_a_stuck_blocking_call() {
        let start = std::time::Instant::now();
        block_on_bounded(async {
            // Stands in for a DNS lookup whose resolver never answers.
            tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(8)));
            Ok(())
        })
        .unwrap();
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn build_env_filter_accepts_valid_and_rejects_invalid_log_levels() {
        assert!(build_env_filter(Some("debug"), None).is_ok());
        assert!(build_env_filter(Some("INFO"), None).is_ok());
        assert!(build_env_filter(Some("off"), None).is_ok());
        assert!(build_env_filter(Some("vibecast_signer=trace,warn"), None).is_ok());
        assert!(build_env_filter(Some("vibecast_signer=debug , warn"), None).is_ok());
        assert!(build_env_filter(Some("hyper[request{method=GET}]=debug"), None).is_ok());
        assert!(build_env_filter(Some("[req{id=1}]=info"), None).is_ok());
        // Verify spaced global directive is normalized so it is not misparsed as a TRACE target.
        let spaced = build_env_filter(Some("vibecast_signer=debug, warn"), None).unwrap();
        assert_eq!(spaced.to_string(), "vibecast_signer=debug,warn");

        for bad in [
            "",
            "   ",
            "bogus",
            ",",
            ",,,",
            "bogus,",
            ",info",
            "warn,debg",
            "bogus=",
            "=info",
            "vibecast_signer=bogus",
            "vibecast_signer=debug=trace",
            "[unclosed=debug",
            "===",
        ] {
            assert!(
                build_env_filter(Some(bad), None).is_err(),
                "expected reject --log-level={bad:?}"
            );
        }
    }
    #[test]
    fn build_env_filter_falls_back_to_info_for_an_unusable_rust_log() {
        for (rust_log, expected) in [
            (None, "info"),
            (Some(""), "info"),
            (Some("  "), "info"),
            (Some("vibecast_signer=bogus"), "info"),
            (Some("vibecast_signer=debug"), "vibecast_signer=debug"),
        ] {
            let filter = build_env_filter(None, rust_log).unwrap();
            assert_eq!(filter.to_string(), expected, "RUST_LOG={rust_log:?}");
        }
        let filter = build_env_filter(Some("warn"), Some("debug")).unwrap();
        assert_eq!(filter.to_string(), "warn");
    }
}

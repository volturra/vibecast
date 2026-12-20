//! `vibecast-signer` — native Rust Cast V2 donor signing bridge binary.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use vibecast_net::is_loopback_ip;
use vibecast_signer::config::{current_signer_env, resolve_settings, CliArgs, RunMode};
use vibecast_signer::donor::{sync_cert_pem_from_donor, RemoteDonorSigner};
use vibecast_signer::http::{create_router, spawn_cert_poller, CertSyncCoord, HttpAppConfig};
use vibecast_signer::keys::{
    bootstrap_adb_key, load_or_create_token_file, DEFAULT_CAST_SHELL_CONF_PATH,
};
use vibecast_signer::selftest::run_self_test;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();
    let settings = resolve_settings(&args, &current_signer_env()?, None)?;
    init_tracing(settings.log_level.as_deref())?;
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let timeout =
        Duration::try_from_secs_f64(settings.timeout).context("invalid --timeout duration")?;

    match settings.mode {
        RunMode::BootstrapAdbKey => {
            let key_out = settings
                .key_out
                .as_deref()
                .context("--bootstrap-adb-key requires --key-out")?;
            let cert_sync_target = match settings.cert_out.as_deref() {
                Some(cert_out) => Some((
                    cert_out,
                    settings
                        .donor_host
                        .as_deref()
                        .context("--cert-out with --bootstrap-adb-key requires --donor-host")?,
                )),
                None => None,
            };
            let key_report = bootstrap_adb_key(
                key_out,
                settings.adb_serial.as_deref(),
                DEFAULT_CAST_SHELL_CONF_PATH,
            )
            .await
            .context("bootstrap failed")?;
            let mut report = serde_json::json!({ "key": key_report });
            if let Some((cert_out, donor_host)) = cert_sync_target {
                let cert_report = sync_cert_pem_from_donor(
                    donor_host,
                    settings.donor_port,
                    cert_out,
                    Some(key_out),
                    timeout,
                )
                .await
                .context("bootstrap failed")?;
                report["cert"] = serde_json::to_value(cert_report)?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        RunMode::SyncTls => {
            let donor_host = settings
                .donor_host
                .as_deref()
                .context("--donor-host is required for --sync-tls")?;
            let cert_out = settings
                .cert_out
                .as_deref()
                .context("--sync-tls requires --cert-out")?;
            let report = sync_cert_pem_from_donor(
                donor_host,
                settings.donor_port,
                cert_out,
                settings.key_path.as_deref(),
                timeout,
            )
            .await
            .context("sync-tls failed")?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        RunMode::SelfTest => {
            let donor_host = settings
                .donor_host
                .as_deref()
                .context("--donor-host is required for --self-test")?;
            let report = run_self_test(donor_host, settings.donor_port, timeout)
                .await
                .context("self-test failed")?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        RunMode::Serve => {
            let donor_host = settings
                .donor_host
                .as_deref()
                .context("--donor-host is required for --serve")?;

            if let Some(sync_cert_path) = settings.sync_cert_path.as_deref() {
                let report = sync_cert_pem_from_donor(
                    donor_host,
                    settings.donor_port,
                    sync_cert_path,
                    settings.sync_key_path.as_deref(),
                    timeout,
                )
                .await
                .context("initial donor TLS cert sync failed")?;
                tracing::info!(
                    cert_path = %report.cert_path,
                    sha256 = %report.tls_cert_sha256,
                    updated = report.updated,
                    "synced donor TLS certificate"
                );
            }

            let auth_token = match settings.token_file.as_deref() {
                Some(path) => Some(
                    load_or_create_token_file(path).context("failed to initialize token file")?,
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

            let cert_sync = Arc::new(CertSyncCoord::default());
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let poller_handle = if let Some(sync_cert_path) = settings.sync_cert_path.clone() {
                if settings.cert_poll_seconds > 0.0 {
                    let poll_interval = Duration::try_from_secs_f64(settings.cert_poll_seconds)
                        .context("invalid --cert-poll-seconds duration")?;
                    Some(spawn_cert_poller(
                        Arc::clone(&signer),
                        sync_cert_path,
                        settings.sync_key_path.clone(),
                        poll_interval,
                        Arc::clone(&cert_sync),
                        shutdown_rx,
                    ))
                } else {
                    None
                }
            } else {
                None
            };

            let app = create_router(Arc::new(HttpAppConfig {
                signer,
                sync_cert_path: settings.sync_cert_path,
                sync_key_path: settings.sync_key_path,
                auth_token,
                cert_sync,
            }));

            let bind_host = settings.listen_host.as_str();
            let resolved_addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((bind_host, settings.listen_port))
                    .await
                    .with_context(|| format!("resolving {bind_host}:{}", settings.listen_port))?
                    .collect();
            if resolved_addrs.is_empty()
                || resolved_addrs.iter().any(|addr| !is_loopback_ip(addr.ip()))
            {
                bail!(
                    "refusing to bind {bind_host}:{}: must resolve exclusively to loopback addresses",
                    settings.listen_port
                );
            }
            let listener = TcpListener::bind(resolved_addrs.as_slice())
                .await
                .with_context(|| format!("binding {bind_host}:{}", settings.listen_port))?;
            let bound = listener.local_addr()?;
            if !is_loopback_ip(bound.ip()) {
                bail!("refusing to serve on non-loopback address {bound}");
            }
            tracing::info!(
                listen = %bound,
                donor = format_args!("{donor_host}:{}", settings.donor_port),
                "vibecast-signer listening"
            );

            let serve_res = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    if let Err(err) = wait_for_shutdown_signal().await {
                        tracing::warn!(%err, "shutdown signal handler error");
                    }
                    let _ = shutdown_tx.send(true);
                })
                .await;

            if let Some(handle) = poller_handle {
                if let Err(err) = handle.await {
                    tracing::warn!(%err, "cert poller task failed during shutdown");
                }
            }
            if let Err(err) = serve_res {
                bail!("HTTP server error: {err}");
            }
            Ok(())
        }
    }
}

fn build_env_filter(log_level: Option<&str>) -> anyhow::Result<EnvFilter> {
    match log_level {
        Some(level) => {
            let trimmed = level.trim();
            if trimmed.is_empty() {
                bail!("invalid --log-level value: must not be empty or whitespace");
            }
            EnvFilter::try_new(trimmed)
                .with_context(|| format!("invalid --log-level value: {level:?}"))
        }
        None => Ok(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))),
    }
}

fn init_tracing(log_level: Option<&str>) -> anyhow::Result<()> {
    let filter = build_env_filter(log_level)?;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
    Ok(())
}

async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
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
    fn build_env_filter_accepts_valid_and_rejects_invalid_log_levels() {
        assert!(build_env_filter(Some("debug")).is_ok());
        assert!(build_env_filter(Some("vibecast_signer=trace,warn")).is_ok());
        assert!(build_env_filter(Some("")).is_err());
        assert!(build_env_filter(Some("   ")).is_err());
        assert!(build_env_filter(Some("vibecast_signer=bogus")).is_err());
        assert!(build_env_filter(Some("===")).is_err());
    }
}

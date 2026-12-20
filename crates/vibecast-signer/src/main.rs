//! `vibecast-signer` — native Rust Cast V2 donor signing bridge binary.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use vibecast_signer::config::{current_signer_env, resolve_settings, CliArgs, RunMode};
use vibecast_signer::donor::{sync_cert_pem_from_donor, RemoteDonorSigner};
use vibecast_signer::http::{create_router, spawn_cert_poller, HttpAppConfig};
use vibecast_signer::keys::{
    bootstrap_adb_key, load_or_create_token_file, DEFAULT_CAST_SHELL_CONF_PATH,
};
use vibecast_signer::selftest::run_self_test;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();
    let settings = resolve_settings(&args, &current_signer_env(), None)?;
    init_tracing(settings.log_level.as_deref());
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let timeout = Duration::from_secs_f64(settings.timeout);

    match settings.mode {
        RunMode::BootstrapAdbKey => {
            let key_out = settings
                .key_out
                .as_deref()
                .context("--bootstrap-adb-key requires --key-out")?;
            let key_report = bootstrap_adb_key(
                key_out,
                settings.adb_serial.as_deref(),
                DEFAULT_CAST_SHELL_CONF_PATH,
            )
            .await
            .context("bootstrap failed")?;
            let mut report = serde_json::json!({ "key": key_report });
            if let Some(cert_out) = settings.cert_out.as_deref() {
                let donor_host = settings
                    .donor_host
                    .as_deref()
                    .context("--cert-out with --bootstrap-adb-key requires --donor-host")?;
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
                None => None,
            };

            let signer = Arc::new(RemoteDonorSigner::new(
                donor_host,
                settings.donor_port,
                timeout,
            ));

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let poller_handle = if let Some(sync_cert_path) = settings.sync_cert_path.clone() {
                if settings.cert_poll_seconds > 0.0 {
                    Some(spawn_cert_poller(
                        Arc::clone(&signer),
                        sync_cert_path,
                        settings.sync_key_path.clone(),
                        Duration::from_secs_f64(settings.cert_poll_seconds),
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
            }));

            let bind_host = settings.listen_host.as_str();
            let listener = TcpListener::bind((bind_host, settings.listen_port))
                .await
                .with_context(|| format!("binding {bind_host}:{}", settings.listen_port))?;
            let bound = listener.local_addr()?;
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
                let _ = handle.await;
            }
            if let Err(err) = serve_res {
                bail!("HTTP server error: {err}");
            }
            Ok(())
        }
    }
}

fn init_tracing(log_level: Option<&str>) {
    let filter = match log_level {
        Some(level) => EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info")),
        None => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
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

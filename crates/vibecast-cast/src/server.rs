//! TLS listener that accepts Cast senders and spawns per-connection tasks.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use vibecast_security::{server_config_for_bundle, SecurityError};

use crate::connection::{run_connection, AuthMaterial, ServerEvent};

/// Maximum concurrent CastV2 client connections accepted per receiver.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Bound TLS handshake wait so slowloris TCP peers cannot pin slots.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

type ServerSnapshot = (Arc<ServerConfig>, Arc<AuthMaterial>);

/// Accepts TLS connections on a listener and drives each as a Cast connection.
///
/// Device-auth material and its matching TLS `ServerConfig` are held behind a
/// single [`ArcSwap`], so certificate rotation swaps TLS and DeviceAuth
/// atomically for future connections without cross-rotation skew.
pub struct CastServer {
    snapshot: Arc<ArcSwap<ServerSnapshot>>,
    events: mpsc::Sender<ServerEvent>,
    next_id: AtomicU64,
    conn_permits: Arc<Semaphore>,
}

fn try_paired_server_config(auth: &AuthMaterial) -> Result<Arc<ServerConfig>, SecurityError> {
    server_config_for_bundle(&auth.bundle).map(Arc::new)
}

impl CastServer {
    /// Create a server from a rustls config, initial auth material, and an
    /// event sink that receives connection lifecycle and inbound messages.
    #[must_use]
    pub fn new(
        config: ServerConfig,
        auth: AuthMaterial,
        events: mpsc::Sender<ServerEvent>,
    ) -> Self {
        let fallback_config = Arc::new(config);
        let tls_config = if auth.bundle.peer_key_pem.is_empty()
            || auth.bundle.peer_cert_der.is_empty()
        {
            fallback_config
        } else {
            match try_paired_server_config(&auth) {
                Ok(paired) => paired,
                Err(error) => {
                    tracing::warn!(%error, "failed to build paired TLS config on CastServer::new; falling back to provided ServerConfig");
                    fallback_config
                }
            }
        };
        Self {
            snapshot: Arc::new(ArcSwap::from_pointee((tls_config, Arc::new(auth)))),
            events,
            next_id: AtomicU64::new(1),
            conn_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
        }
    }

    /// Atomically replace the TLS config and device-auth material for future connections.
    ///
    /// Returns an error without mutating active state if `auth`'s TLS bundle is invalid
    /// (preserving atomic TLS + DeviceAuth pairing instead of falling back to an old config).
    pub fn try_update_auth(&self, auth: AuthMaterial) -> Result<(), SecurityError> {
        let tls_config = try_paired_server_config(&auth)?;
        self.try_update_auth_with_config(tls_config, auth);
        Ok(())
    }

    /// Atomically install a pre-validated paired `ServerConfig` and `AuthMaterial`.
    pub fn try_update_auth_with_config(&self, tls_config: Arc<ServerConfig>, auth: AuthMaterial) {
        self.snapshot.store(Arc::new((tls_config, Arc::new(auth))));
    }

    /// Atomically replace the TLS config and device-auth material for future connections.
    pub fn update_auth(&self, auth: AuthMaterial) {
        if let Err(error) = self.try_update_auth(auth) {
            tracing::error!(%error, "rejected invalid certificate bundle on CastServer update_auth; retaining active paired snapshot");
        }
    }

    /// Accept connections until the listener errors (e.g. is closed).
    ///
    /// Each accepted connection is handled in its own task; a slow or failed
    /// TLS handshake never blocks the accept loop. Dropping this future (e.g.
    /// to shut the receiver down) also closes every connection it accepted.
    pub async fn serve(&self, listener: TcpListener) -> std::io::Result<()> {
        let mut connections = JoinSet::new();
        loop {
            while connections.try_join_next().is_some() {}
            let Ok(permit) = self.conn_permits.clone().acquire_owned().await else {
                return Ok(());
            };
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    drop(permit);
                    connections.detach_all();
                    return Err(error);
                }
            };
            let snapshot = self.snapshot.load_full();
            let (tls_config, auth) = (Arc::clone(&snapshot.0), Arc::clone(&snapshot.1));
            let events = self.events.clone();
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let peer: Arc<str> = Arc::from(peer.to_string());

            connections.spawn(async move {
                let _permit = permit;
                let acceptor = TlsAcceptor::from(tls_config);
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(tls)) => run_connection(tls, id, peer, auth, events).await,
                    Ok(Err(err)) => {
                        tracing::warn!(peer = %peer, error = %err, "TLS handshake failed")
                    }
                    Err(_) => tracing::warn!(peer = %peer, "TLS handshake timed out"),
                }
            });
        }
    }
}

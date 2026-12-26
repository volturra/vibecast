//! TLS listener that accepts Cast senders and spawns per-connection tasks.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio_rustls::TlsAcceptor;
use vibecast_net::{admit, Admission, OpenConnection, MAX_CONNECTIONS};
use vibecast_security::{server_config_for_bundle, SecurityError};

use crate::connection::{run_connection_inner, AuthMaterial, ServerEvent};

/// Longest a peer may hold a connection slot without completing the handshake.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause after a failed `accept`, so a persistent error such as descriptor
/// exhaustion does not spin the accept loop.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);
/// How long connections may flush queued messages once [`CastServer::serve`] is
/// dropped.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

type ServerSnapshot = (Arc<ServerConfig>, Arc<AuthMaterial>);

/// Accepts TLS connections on a listener and drives each as a Cast connection.
///
/// Device-auth material and its matching TLS `ServerConfig` are held behind a
/// single [`ArcSwap`], so certificate rotation swaps TLS and DeviceAuth
/// atomically for future connections.
pub struct CastServer {
    snapshot: Arc<ArcSwap<ServerSnapshot>>,
    events: mpsc::Sender<ServerEvent>,
    next_id: AtomicU64,
    conn_permits: Arc<Semaphore>,
}

impl CastServer {
    /// Create a server from initial auth material, whose bundle also supplies the
    /// TLS certificate, and an event sink that receives connection lifecycle and
    /// inbound messages.
    ///
    /// Certificates rotate only through [`Self::update_auth`].
    pub fn new(
        auth: AuthMaterial,
        events: mpsc::Sender<ServerEvent>,
    ) -> Result<Self, SecurityError> {
        let tls_config = Arc::new(server_config_for_bundle(&auth.bundle)?);
        Ok(Self {
            snapshot: Arc::new(ArcSwap::from_pointee((tls_config, Arc::new(auth)))),
            events,
            next_id: AtomicU64::new(1),
            conn_permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    /// Atomically replace the TLS config and device-auth material for future
    /// connections. `tls_config` must be built from `auth.bundle`.
    pub fn update_auth(&self, tls_config: Arc<ServerConfig>, auth: AuthMaterial) {
        self.snapshot.store(Arc::new((tls_config, Arc::new(auth))));
    }

    /// Accept connections until this future is dropped, which also closes the
    /// connections it accepted; [`closed`](Self::closed) waits for their end.
    /// The accept loop logs and retries failed accepts. Call this for one listener only: all
    /// connections of a server share its slots.
    ///
    /// Each accepted connection is handled in its own task and holds a slot, TLS
    /// handshake included. [`admit`] decides who gets one, so a host that holds
    /// many cannot lock new senders out. One with about as many addresses as
    /// there are slots can still displace other senders.
    pub async fn serve(&self, listener: TcpListener) {
        // Dropped with this future, which tells every connection to finish.
        let (_serving, stopped) = watch::channel(());
        // Oldest first.
        let mut open: Vec<Slot> = Vec::new();
        let mut accept_failing = false;
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Retries follow quickly, so only the first failure in a row warns.
                    if !std::mem::replace(&mut accept_failing, true) {
                        tracing::warn!(%error, "failed to accept a Cast connection; retrying");
                    }
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                    continue;
                }
            };
            accept_failing = false;
            // Replies are small and separate, so do not hold one back for an ACK.
            let _ = stream.set_nodelay(true);
            open.retain(|slot| !slot.evict.is_closed());
            let peers: Vec<OpenConnection> = open.iter().map(Slot::peer).collect();
            match admit(&peers, peer.ip()) {
                Admission::Accept => {}
                Admission::Refuse => {
                    tracing::debug!(peer = %peer, "refusing connection: too many from this address");
                    continue;
                }
                Admission::Replace(victim) => {
                    let slot = open.remove(victim);
                    tracing::debug!(ip = %slot.ip, "every connection slot is taken; closing one");
                    let _ = slot.evict.send(());
                }
            }
            let Ok(permit) = self.conn_permits.clone().acquire_owned().await else {
                return;
            };
            let (evict, evicted) = oneshot::channel();
            let established = Arc::new(AtomicBool::new(false));
            let announced = Arc::new(AtomicBool::new(false));
            open.push(Slot {
                ip: peer.ip(),
                established: Arc::clone(&established),
                evict,
            });
            let snapshot = self.snapshot.load_full();
            let (tls_config, auth) = (Arc::clone(&snapshot.0), Arc::clone(&snapshot.1));
            let events = self.events.clone();
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let peer: Arc<str> = Arc::from(peer.to_string());

            let mut stopped = stopped.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let disconnected = ServerEvent::Disconnected {
                    id,
                    peer: Arc::clone(&peer),
                };
                let connection_events = events.clone();
                let announced_in_conn = Arc::clone(&announced);
                let connection = async move {
                    let acceptor = TlsAcceptor::from(tls_config);
                    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    {
                        Ok(Ok(tls)) => {
                            established.store(true, Ordering::Relaxed);
                            run_connection_inner(
                                tls,
                                id,
                                peer,
                                auth,
                                connection_events,
                                Some(&announced_in_conn),
                            )
                            .await;
                        }
                        Ok(Err(err)) => {
                            tracing::debug!(peer = %peer, error = %err, "TLS handshake failed")
                        }
                        Err(_) => tracing::debug!(peer = %peer, "TLS handshake timed out"),
                    }
                };
                let mut connection = Box::pin(connection);
                tokio::select! {
                    biased;
                    () = &mut connection => {}
                    Ok(()) = evicted => {
                        drop(connection);
                        // Release the slot before notifying so a full `events` channel cannot
                        // stall the accept loop. Only peers whose `Connected` event was
                        // actually delivered need `Disconnected`; while `events` is full no
                        // new `Connected` can succeed, bounding parked tasks to MAX_CONNECTIONS.
                        drop(_permit);
                        if announced.load(Ordering::Acquire) {
                            tokio::select! {
                                _ = events.send(disconnected) => {}
                                _ = stopped.changed() => {}
                            }
                        }
                    }
                    // `serve` was dropped; `changed` errors once `_serving` is gone.
                    _ = stopped.changed() => {
                        let _ = tokio::time::timeout(SHUTDOWN_GRACE, &mut connection).await;
                    }
                }
            });
        }
    }

    /// Wait until every connection has ended. Call it once [`serve`](Self::serve)
    /// was dropped: connections then have a second to write what is queued.
    pub async fn closed(&self) {
        let _ = self.conn_permits.acquire_many(MAX_CONNECTIONS as u32).await;
    }
}

/// An accepted connection as the accept loop sees it.
struct Slot {
    ip: IpAddr,
    /// Set once the TLS handshake is complete.
    established: Arc<AtomicBool>,
    /// Sending on this ends the connection. Closed once it has ended.
    evict: oneshot::Sender<()>,
}

impl Slot {
    fn peer(&self) -> OpenConnection {
        OpenConnection {
            ip: self.ip,
            established: self.established.load(Ordering::Relaxed),
        }
    }
}

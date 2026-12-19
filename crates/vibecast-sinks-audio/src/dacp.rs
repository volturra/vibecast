//! Authenticated loopback/LAN HTTP DACP remote-control server and mDNS
//! `_dacp._tcp.local.` advertisement for AirPlay receivers (parity with `dacp.py`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use mdns_sd::{ServiceDaemon, ServiceInfo};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uuid::Uuid;
use vibecast_audio_common::{
    constant_time_eq, local_address_for, normalize_ip, parse_ip_ignoring_zone, strip_host_brackets,
    GuardedListener,
};

/// Incoming DACP callbacks forwarded into `AirPlaySink`.
#[derive(Debug, Clone, PartialEq)]
pub enum DacpAction {
    Control(&'static str),
    Volume { level: f64, muted: bool },
}

pub type DacpCallback = Arc<dyn Fn(DacpAction) + Send + Sync>;

#[derive(Clone, Copy)]
struct DacpPeerAddr(SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, GuardedListener>>
    for DacpPeerAddr
{
    fn connect_info(target: axum::serve::IncomingStream<'_, GuardedListener>) -> Self {
        Self(*target.remote_addr())
    }
}

struct DacpState {
    peers: Vec<IpAddr>,
    active_remote: String,
    callback: DacpCallback,
}

/// Ephemeral DACP HTTP server + mDNS advertisement paired with a single
/// `cliairplay` instance via `--dacp` and `--activeremote`.
pub struct DacpServer {
    active_remote: String,
    mdns_fullname: String,
    mdns: Mutex<Option<ServiceDaemon>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for DacpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DacpServer")
            .field("mdns_fullname", &self.mdns_fullname)
            .finish()
    }
}

impl Drop for DacpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
        if let Some(daemon) = self.mdns.lock().unwrap().take() {
            let fullname = self.mdns_fullname.clone();
            std::thread::spawn(move || {
                let _ = daemon.unregister(&fullname);
                let _ = daemon.shutdown();
            });
        }
    }
}

impl DacpServer {
    /// Start the DACP server routed toward `(target_host, target_port)` and
    /// advertise `iTunes_Ctrl_<dacp_id>._dacp._tcp.local.`.
    pub async fn start(
        dacp_id: impl Into<String>,
        target_host: &str,
        target_port: u16,
        callback: DacpCallback,
    ) -> Result<Self, String> {
        let dacp_id = dacp_id.into();
        let peer_ips = resolve_peer_ips(target_host, target_port).await?;
        let trimmed_target = target_host.trim();
        let peer_fallback = peer_ips[0].to_string();
        let local_ip = (if parse_ip_ignoring_zone(trimmed_target).is_some() {
            local_address_for(trimmed_target)
        } else {
            local_address_for(&peer_fallback)
        })
        .unwrap_or_else(|_| match peer_ips[0] {
            IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        });

        // Non-zero CSPRNG 32-bit decimal token.
        let raw_rand = (Uuid::new_v4().as_u128() as u32).max(1);
        let active_remote = raw_rand.to_string();

        let state = Arc::new(DacpState {
            peers: peer_ips.clone(),
            active_remote: active_remote.clone(),
            callback,
        });
        let router = Router::new()
            .route("/ctrl-int/1/{command}", get(handle_dacp))
            .with_state(state);

        let listener = TcpListener::bind(SocketAddr::new(local_ip, 0))
            .await
            .map_err(|e| format!("failed binding DACP listener: {e}"))?;
        let bound_port = listener
            .local_addr()
            .map_err(|e| format!("failed reading DACP local port: {e}"))?
            .port();
        tracing::debug!(dacp_port = bound_port, local_ip = %local_ip, "DACP HTTP server listening");

        let instance = format!("iTunes_Ctrl_{dacp_id}");
        let host_label = format!(
            "cast-dacp-{}.local.",
            dacp_id
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect::<String>()
                .to_ascii_lowercase()
        );
        let txt = [
            ("txtvers", "1"),
            ("Ver", "131075"),
            ("DbId", dacp_id.as_str()),
            ("OSsi", "0x1F5"),
        ];
        let info = ServiceInfo::new(
            "_dacp._tcp.local.",
            &instance,
            &host_label,
            local_ip,
            bound_port,
            &txt[..],
        )
        .map_err(|e| format!("failed building DACP mDNS ServiceInfo: {e}"))?;
        let fullname = info.get_fullname().to_string();

        let mdns = tokio::task::spawn_blocking(move || -> Result<ServiceDaemon, String> {
            let mdns =
                ServiceDaemon::new().map_err(|e| format!("failed starting mDNS daemon: {e}"))?;
            if let Err(err) = mdns.register(info) {
                let _ = mdns.shutdown();
                return Err(format!("DACP mDNS advertisement failed: {err}"));
            }
            Ok(mdns)
        })
        .await
        .map_err(|e| format!("DACP mDNS setup task failed: {e}"))??;

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let guarded = GuardedListener::new(
            listener,
            16,
            Duration::from_secs(10),
            Duration::from_secs(5),
            Some(Duration::from_secs(30)),
            Some(peer_ips),
        );
        let task = tokio::spawn(async move {
            let svc = router.into_make_service_with_connect_info::<DacpPeerAddr>();
            let server = axum::serve(guarded, svc).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            if let Err(err) = server.await {
                tracing::debug!(%err, "DACP HTTP server exited");
            }
        });

        Ok(Self {
            active_remote,
            mdns_fullname: fullname,
            mdns: Mutex::new(Some(mdns)),
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            task: Mutex::new(Some(task)),
        })
    }

    /// Random decimal `Active-Remote` authentication token expected in headers.
    #[must_use]
    pub fn active_remote(&self) -> &str {
        &self.active_remote
    }

    /// Shut down mDNS advertisement and HTTP server cleanly.
    pub async fn close(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let task = self.task.lock().unwrap().take();
        if let Some(t) = task {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        let mdns = self.mdns.lock().unwrap().take();
        let fullname = self.mdns_fullname.clone();
        if let Some(daemon) = mdns {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = daemon.unregister(&fullname);
                let _ = daemon.shutdown();
            })
            .await;
        }
    }
}

async fn resolve_peer_ips(host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
    if let Some(ip) = parse_ip_ignoring_zone(host) {
        return Ok(vec![normalize_ip(ip)]);
    }
    let bare = strip_host_brackets(host);
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|e| format!("failed resolving AirPlay peer {host}: {e}"))?
        .collect();
    let ips: Vec<IpAddr> = addrs.into_iter().map(|s| normalize_ip(s.ip())).collect();
    if ips.is_empty() {
        return Err(format!("AirPlay peer {host} resolved to no addresses"));
    }
    Ok(ips)
}

async fn handle_dacp(
    ConnectInfo(DacpPeerAddr(addr)): ConnectInfo<DacpPeerAddr>,
    Path(command): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    State(state): State<Arc<DacpState>>,
) -> impl IntoResponse {
    if !state.peers.contains(&normalize_ip(addr.ip())) {
        return StatusCode::FORBIDDEN;
    }
    let provided = headers
        .get("Active-Remote")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), state.active_remote.as_bytes()) {
        return StatusCode::FORBIDDEN;
    }

    match command.as_str() {
        "play" => (state.callback)(DacpAction::Control("play")),
        "pause" => (state.callback)(DacpAction::Control("pause")),
        "playpause" => (state.callback)(DacpAction::Control("toggle_play_pause")),
        "stop" => (state.callback)(DacpAction::Control("stop")),
        "nextitem" => (state.callback)(DacpAction::Control("next")),
        "previtem" => (state.callback)(DacpAction::Control("previous")),
        "mutetoggle" => (state.callback)(DacpAction::Control("mutetoggle")),
        "volumeup" => (state.callback)(DacpAction::Control("volumeup")),
        "volumedown" => (state.callback)(DacpAction::Control("volumedown")),
        "setproperty" => {
            if let Some(raw_db) = query.get("dmcp.device-volume") {
                let Ok(db) = raw_db.parse::<f64>() else {
                    return StatusCode::BAD_REQUEST;
                };
                if !db.is_finite() {
                    return StatusCode::BAD_REQUEST;
                }
                if (db - (-144.0)).abs() < 1e-6 {
                    (state.callback)(DacpAction::Volume {
                        level: 0.0,
                        muted: true,
                    });
                } else if (-30.0..=0.0).contains(&db) {
                    (state.callback)(DacpAction::Volume {
                        level: ((db + 30.0) / 30.0).clamp(0.0, 1.0),
                        muted: false,
                    });
                } else {
                    return StatusCode::BAD_REQUEST;
                }
            } else if let Some(raw_pct) = query.get("dmcp.volume") {
                let Ok(pct) = raw_pct.parse::<f64>() else {
                    return StatusCode::BAD_REQUEST;
                };
                if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                    return StatusCode::BAD_REQUEST;
                }
                (state.callback)(DacpAction::Volume {
                    level: pct / 100.0,
                    muted: false,
                });
            }
        }
        _ => return StatusCode::NOT_FOUND,
    }
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dacp_auth_volume_and_control_mapping() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&received);
        let server = DacpServer::start(
            "1A2B3C4D5E6F7788",
            "127.0.0.1",
            7000,
            Arc::new(move |action| {
                rec_clone.lock().unwrap().push(action);
            }),
        )
        .await;
        if let Ok(srv) = server {
            let token = srv.active_remote().to_string();
            assert!(!token.is_empty());
            srv.close().await;
        }

        let rec2 = Arc::clone(&received);
        let st = Arc::new(DacpState {
            peers: vec!["127.0.0.1".parse().unwrap()],
            active_remote: "424242".into(),
            callback: Arc::new(move |action| {
                rec2.lock().unwrap().push(action);
            }),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer_ips = st.peers.clone();
        let app = Router::new()
            .route("/ctrl-int/1/{command}", get(handle_dacp))
            .with_state(st);
        let guarded = GuardedListener::new(
            listener,
            16,
            Duration::from_secs(10),
            Duration::from_secs(5),
            Some(Duration::from_secs(30)),
            Some(peer_ips),
        );
        let h = tokio::spawn(async move {
            let _ = axum::serve(
                guarded,
                app.into_make_service_with_connect_info::<DacpPeerAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let bad = client
            .get(format!("http://127.0.0.1:{port}/ctrl-int/1/pause"))
            .header("Active-Remote", "wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), 403);

        let ok = client
            .get(format!("http://127.0.0.1:{port}/ctrl-int/1/pause"))
            .header("Active-Remote", "424242")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 204);

        let vol = client
            .get(format!(
                "http://127.0.0.1:{port}/ctrl-int/1/setproperty?dmcp.device-volume=-15"
            ))
            .header("Active-Remote", "424242")
            .send()
            .await
            .unwrap();
        assert_eq!(vol.status(), 204);

        let bad_vol = client
            .get(format!(
                "http://127.0.0.1:{port}/ctrl-int/1/setproperty?dmcp.volume=150"
            ))
            .header("Active-Remote", "424242")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_vol.status(), 400);

        h.abort();
        let got = received.lock().unwrap();
        assert_eq!(
            got.as_slice(),
            &[
                DacpAction::Control("pause"),
                DacpAction::Volume {
                    level: 0.5,
                    muted: false
                }
            ]
        );
    }
}

//! Generic Cast receiver composition.
//!
//! [`spawn`] assembles and supervises **one** Cast receiver instance — the
//! device hub, the CastV2 TLS server, the eureka HTTP/HTTPS endpoints, and the
//! mDNS advertisement — bound to a single [`Player`] and app [`AppRegistry`].
//! It does not depend on any app set, the player bridge, or vibecast branding:
//! the caller injects the identity, ports, certificate
//! material, app registry, player command sink, and proxy registrar.
//!
//! Multiple receivers can be spawned on one host (each with its own identity and
//! ports). The caller owns certificate rotation, because all receivers share the
//! active certificate. Each receiver exposes a [`RotationHandle`] so one external
//! loop can hot-swap every receiver's device-auth material.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use vibecast_cast::{AuthMaterial, CastServer, DeviceAuthSigner};
use vibecast_core::{
    AppRegistry, DeviceHub, DeviceHubHandle, DeviceIdentity, HubClosed, HubConfig, MediaPipeline,
};
use vibecast_discovery::{
    cloud_device_id, CastAdvertisement, DiscoveryError, EurekaIdentity, EurekaServer,
    DEFAULT_AUDIO_CAPS, DEFAULT_VIDEO_CAPS,
};
use vibecast_messages::Volume;
use vibecast_player_api::{Player, PlayerReport, ProxyRegistrar};
use vibecast_sdk::PlayerCapabilities;
use vibecast_security::{server_config, CertResolver, CertificateBundle, SecurityError};
use vibecast_settings::PlayerSettings;

/// Limit for the hub's own shutdown. The hub gives apps, the media pipeline and
/// the player less than this to finish, so running into it means that the hub is
/// stuck, e.g. in an app's `launch`.
const HUB_STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// Limit for the supervised tasks to end once cancelled.
const TASK_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Everything needed to compose one receiver instance.
pub struct ReceiverParams {
    /// Cast device identity (friendly name, model, device id).
    pub identity: DeviceIdentity,
    /// Eureka `/setup/eureka_info` identity.
    pub eureka_identity: EurekaIdentity,
    /// App registry (which Cast apps this receiver serves).
    pub registry: AppRegistry,
    /// Player command sink for this receiver.
    pub player: Arc<dyn Player>,
    /// Session proxy registrar for this receiver.
    pub proxy: Arc<dyn ProxyRegistrar>,
    /// Reports from this receiver's player (state, volume and errors).
    pub reports: mpsc::Receiver<PlayerReport>,
    /// HTTP client for the apps. Its cookies are shared by everything that uses it.
    pub http: reqwest::Client,
    /// Outbound HTTP request timeout propagated to app contexts.
    pub http_timeout: std::time::Duration,
    /// Base data directory.
    pub data_dir: PathBuf,
    /// Allow loopback targets in the stream and artwork URLs that apps return, and
    /// for the media proxy and the media pipeline.
    pub allow_loopback_proxy: bool,
    /// Initial receiver volume.
    pub volume: Volume,
    /// User-Agent for app sessions.
    pub user_agent: String,
    /// `CAST-DEVICE-CAPABILITIES` header value for app sessions.
    pub cast_device_capabilities: String,
    /// Capabilities of the player bound to this receiver.
    pub capabilities: PlayerCapabilities,
    /// Media processing pipeline run before player load.
    pub pipeline: MediaPipeline,
    /// Live settings scoped to the player bound to this receiver.
    pub player_settings: PlayerSettings,
    /// Shared TLS cert resolver (rotation updates this once for all receivers).
    pub resolver: Arc<CertResolver>,
    /// Active certificate bundle: the CastV2 TLS certificate, the device-auth
    /// material and the eureka `public_key`.
    pub bundle: CertificateBundle,
    /// Device-auth CRL. Without one, the CRL in `bundle` is used, if any.
    pub crl: Option<Vec<u8>>,
    /// Optional dynamic device-auth signer overriding static bundle signatures.
    pub signer: Option<Arc<dyn DeviceAuthSigner>>,
    /// Host to bind listeners on.
    pub bind_host: String,
    /// CastV2 TLS port (`0` binds an OS-assigned port).
    pub cast_port: u16,
    /// Eureka HTTP port (`0` binds an OS-assigned port).
    pub eureka_http_port: u16,
    /// Eureka HTTPS port (`0` binds an OS-assigned port).
    pub eureka_https_port: u16,
    /// Advertise over mDNS from Rust (desktop `true`; frontend-owned discovery `false`).
    pub advertise_mdns: bool,
}

/// Errors composing or starting a receiver.
#[derive(Debug, thiserror::Error)]
pub enum ReceiverError {
    /// Building the TLS server config failed.
    #[error("certificate/TLS setup failed")]
    Certs(#[from] SecurityError),
    /// Building the eureka server or starting mDNS failed.
    #[error("discovery setup failed")]
    Discovery(#[from] DiscoveryError),
    /// Binding a listening socket failed.
    #[error("binding {what} on port {port}")]
    Bind {
        /// Which listener failed to bind.
        what: &'static str,
        /// The requested port.
        port: u16,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// The mDNS responder task failed unexpectedly during startup.
    #[error("mDNS startup task failed")]
    MdnsTask(#[from] tokio::task::JoinError),
}

/// The optional live mDNS responder advertising this receiver.
///
/// The responder exists only when this build both compiles the `mdns` feature
/// and was asked to advertise from Rust; otherwise a frontend that owns
/// discovery registers the reported instance/TXT itself.
struct Advertiser {
    #[cfg(feature = "mdns")]
    responder: Option<vibecast_discovery::MdnsResponder>,
}

impl Advertiser {
    /// Stop advertising on a blocking thread, since stopping waits for the mDNS
    /// daemons.
    async fn stop(&mut self) {
        #[cfg(feature = "mdns")]
        if let Some(mut responder) = self.responder.take() {
            let _ = tokio::task::spawn_blocking(move || {
                responder.stop();
            })
            .await;
        }
    }
}

/// A cloneable handle for pushing certificate-rotation updates into a
/// running receiver from an external rotation loop.
#[derive(Clone)]
pub struct RotationHandle {
    cast_server: Arc<CastServer>,
    eureka: Arc<EurekaServer>,
}

impl RotationHandle {
    /// Hot-swap the device-auth material, the CastV2 TLS config and the Eureka
    /// `public_key` for future requests. `tls_config` must be built from
    /// `auth.bundle`; receivers can share it.
    ///
    /// Eureka HTTPS serves from the shared [`CertResolver`], which this does not
    /// touch: call [`CertResolver::update`] first.
    pub fn update_auth_prevalidated(
        &self,
        tls_config: Arc<rustls::ServerConfig>,
        auth: AuthMaterial,
    ) {
        if let Err(error) = self.eureka.update_certificate(&auth.bundle) {
            tracing::warn!(%error, "failed to update eureka public key on rotation");
        }
        self.cast_server.update_auth(tls_config, auth);
    }
}

/// A running receiver instance and the discovery facts a frontend needs.
///
/// Dropping it leaves the receiver running; end it with
/// [`shutdown`](Self::shutdown).
pub struct RunningReceiver {
    shutdown: CancellationToken,
    tasks: TaskTracker,
    hub_handle: DeviceHubHandle,
    cast_server: Arc<CastServer>,
    eureka: Arc<EurekaServer>,
    advertiser: Advertiser,
    /// CastV2 TLS port actually bound.
    pub cast_port: u16,
    /// Eureka HTTP port actually bound.
    pub eureka_http_port: u16,
    /// Eureka HTTPS port actually bound.
    pub eureka_https_port: u16,
    /// mDNS service instance label, for frontend-owned registration.
    pub instance_name: String,
    /// Cast TXT record key/value pairs, for frontend-owned registration.
    pub txt: Vec<(String, String)>,
    /// App-ID labels to register as DNS-SD subtypes (`_<label>._sub`), for
    /// frontend-owned registration.
    pub mdns_subtypes: Vec<String>,
}

impl RunningReceiver {
    /// A handle for applying certificate-rotation updates to this receiver.
    #[must_use]
    pub fn rotation_handle(&self) -> RotationHandle {
        RotationHandle {
            cast_server: self.cast_server.clone(),
            eureka: self.eureka.clone(),
        }
    }

    /// Cooperatively tear this receiver down: stop advertising, stop app
    /// sessions cleanly, then cancel and await the supervised tasks. The last
    /// two steps are given up on after five seconds each.
    pub async fn shutdown(mut self) {
        self.advertiser.stop().await;
        if tokio::time::timeout(HUB_STOP_TIMEOUT, self.hub_handle.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("device hub did not stop its sessions in time; giving up on it");
        }
        self.shutdown.cancel();
        self.tasks.close();
        if tokio::time::timeout(TASK_STOP_TIMEOUT, self.tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!("receiver background tasks did not stop in time; giving up on them");
        }
    }
}

/// Assemble and start one receiver instance. Returns once every listener is
/// bound and, if `advertise_mdns` is set and this build has the `mdns` feature,
/// advertising has started.
pub async fn spawn(params: ReceiverParams) -> Result<RunningReceiver, ReceiverError> {
    let ReceiverParams {
        mut identity,
        eureka_identity,
        registry,
        player,
        proxy,
        reports,
        http,
        http_timeout,
        data_dir,
        allow_loopback_proxy,
        volume,
        user_agent,
        cast_device_capabilities,
        capabilities,
        pipeline,
        player_settings,
        resolver,
        bundle,
        crl,
        signer,
        bind_host,
        cast_port,
        eureka_http_port,
        eureka_https_port,
        advertise_mdns,
    } = params;

    identity.cloud_device_id = cloud_device_id(&identity.device_id);
    // Advertisement identity strings, captured before `identity` moves into the hub.
    let adv_name = identity.friendly_name.clone();
    let adv_model = identity.device_model.clone();
    let adv_id = identity.device_id.clone();
    let adv_caps = if capabilities.supports_video() {
        DEFAULT_VIDEO_CAPS
    } else {
        DEFAULT_AUDIO_CAPS
    };
    let adv_subtypes = registry.mdns_subtypes();

    // The CastV2 server builds its TLS config from the same bundle as device auth.
    let (events_tx, events_rx) = mpsc::channel(64);
    let auth = AuthMaterial {
        bundle: bundle.clone(),
        crl,
        signer,
    };
    let cast_server = Arc::new(CastServer::new(auth, events_tx)?);
    // Backed by the shared resolver, so a rotation reaches it too.
    let eureka_tls = server_config(resolver)?;

    // Bind all listeners up front (before spawning tasks). A `0` port binds an
    // OS-assigned port, read back so the advertisement announces the real port.
    let cast_listener = TcpListener::bind((bind_host.as_str(), cast_port))
        .await
        .map_err(|source| ReceiverError::Bind {
            what: "cast",
            port: cast_port,
            source,
        })?;
    let cast_port = local_port(cast_listener.local_addr(), cast_port);

    let eureka = Arc::new(EurekaServer::new(&bundle, eureka_identity)?);
    let eureka_http_listener = TcpListener::bind((bind_host.as_str(), eureka_http_port))
        .await
        .map_err(|source| ReceiverError::Bind {
            what: "eureka http",
            port: eureka_http_port,
            source,
        })?;
    let eureka_http_port = local_port(eureka_http_listener.local_addr(), eureka_http_port);
    let eureka_https_listener =
        std::net::TcpListener::bind((bind_host.as_str(), eureka_https_port)).map_err(|source| {
            ReceiverError::Bind {
                what: "eureka https",
                port: eureka_https_port,
                source,
            }
        })?;
    let eureka_https_port = local_port(eureka_https_listener.local_addr(), eureka_https_port);

    // Start mDNS advertising (offloading synchronous registration to a blocking
    // thread) before spawning background server/hub tasks so an mDNS failure
    // drops the bound listeners and leaves no task running.
    #[cfg_attr(not(feature = "mdns"), allow(unused_mut))]
    let mut advertisement = CastAdvertisement::new(&adv_name, &adv_model, &adv_id, cast_port)
        .with_capabilities(adv_caps)
        .with_subtypes(adv_subtypes);
    #[cfg(feature = "mdns")]
    if let Some(ip) = cast_listener.local_addr().ok().map(|addr| addr.ip()) {
        advertisement = advertisement.with_bind_ip(ip);
    }
    let instance_name = advertisement.instance().to_string();
    let txt = txt_pairs(&advertisement);
    let mdns_subtypes = advertisement.subtypes().to_vec();
    #[cfg(feature = "mdns")]
    let responder = if advertise_mdns {
        Some(
            tokio::task::spawn_blocking(move || {
                vibecast_discovery::MdnsResponder::start(&advertisement)
            })
            .await??,
        )
    } else {
        let _ = advertisement;
        None
    };
    #[cfg(not(feature = "mdns"))]
    if advertise_mdns {
        tracing::warn!(
            "advertise_mdns is set but the `mdns` feature is not compiled in; \
             relying on frontend-owned discovery"
        );
    }

    // Device hub.
    let hub = DeviceHub::new(HubConfig {
        identity,
        registry,
        player,
        proxy,
        http,
        data_dir,
        volume,
        user_agent,
        cast_device_capabilities,
        capabilities,
        pipeline,
        player_settings,
    })
    .with_loopback_proxy(allow_loopback_proxy)
    .with_http_timeout(http_timeout);
    let hub_handle = hub.handle();

    let shutdown = CancellationToken::new();
    let tasks = TaskTracker::new();

    // Player reports -> hub.
    {
        let hub_handle = hub_handle.clone();
        tasks.spawn(forward(shutdown.clone(), reports, move |report| {
            let hub_handle = hub_handle.clone();
            async move { hub_handle.send_player_report(report).await }
        }));
    }

    // CastV2 connection events -> hub.
    {
        let hub_handle = hub_handle.clone();
        tasks.spawn(forward(shutdown.clone(), events_rx, move |event| {
            let hub_handle = hub_handle.clone();
            async move { hub_handle.send_server_event(event).await }
        }));
    }

    // The hub itself.
    {
        // `RunningReceiver::shutdown` stops the hub through its mailbox first;
        // this ends one that did not get to that in time.
        let shutdown = shutdown.clone();
        tasks.spawn(async move {
            tokio::select! {
                () = hub.run() => {}
                () = shutdown.cancelled() => {}
            }
        });
    }

    // CastV2 TLS server.
    {
        let cast_server = cast_server.clone();
        let shutdown = shutdown.clone();
        tasks.spawn(async move {
            tokio::select! {
                () = shutdown.cancelled() => {}
                () = cast_server.serve(cast_listener) => {}
            }
            // The connections write what is queued, such as the CLOSE messages.
            cast_server.closed().await;
        });
    }

    // Eureka HTTP + HTTPS.
    {
        let eureka = eureka.clone();
        let shutdown = shutdown.clone();
        tasks.spawn(async move {
            tokio::select! {
                () = shutdown.cancelled() => {}
                result = eureka.serve_http(eureka_http_listener) => {
                    if let Err(error) = result {
                        tracing::error!(%error, "eureka http stopped");
                    }
                }
            }
        });
    }
    {
        let eureka = eureka.clone();
        let shutdown = shutdown.clone();
        tasks.spawn(async move {
            tokio::select! {
                () = shutdown.cancelled() => {}
                result = eureka.serve_https(eureka_https_listener, eureka_tls) => {
                    if let Err(error) = result {
                        tracing::error!(%error, "eureka https stopped");
                    }
                }
            }
        });
    }

    let advertiser = Advertiser {
        #[cfg(feature = "mdns")]
        responder,
    };

    Ok(RunningReceiver {
        shutdown,
        tasks,
        hub_handle,
        cast_server,
        eureka,
        advertiser,
        cast_port,
        eureka_http_port,
        eureka_https_port,
        instance_name,
        txt,
        mdns_subtypes,
    })
}

/// The port of a bound listener, given its `local_addr`.
fn local_port(addr: std::io::Result<SocketAddr>, fallback: u16) -> u16 {
    addr.map_or(fallback, |addr| addr.port())
}

/// Pass every item of `from` to the hub until shutdown or until the hub is gone.
async fn forward<T, F>(
    shutdown: CancellationToken,
    mut from: mpsc::Receiver<T>,
    to_hub: impl Fn(T) -> F,
) where
    F: std::future::Future<Output = Result<(), HubClosed>>,
{
    let forwarding = async {
        while let Some(item) = from.recv().await {
            if to_hub(item).await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        () = shutdown.cancelled() => {}
        () = forwarding => {}
    }
}

/// The advertised Cast TXT record as owned key/value pairs.
fn txt_pairs(advertisement: &CastAdvertisement) -> Vec<(String, String)> {
    advertisement
        .txt()
        .pairs()
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use vibecast_player_api::{LicenseHandler, ManifestHandler, MediaHandler, PlayerCommand};
    use vibecast_settings::{MemorySettingsPersistence, SettingsCatalog, SettingsService};

    use super::*;

    struct NoPlayer;

    #[async_trait::async_trait]
    impl Player for NoPlayer {
        async fn send(&self, _command: PlayerCommand) {}
    }

    struct NoProxy;

    impl ProxyRegistrar for NoProxy {
        fn register_license(&self, _: &str, _: Arc<dyn LicenseHandler>) -> String {
            String::new()
        }
        fn unregister_license(&self, _: &str) {}
        fn register_manifest(&self, _: &str, _: Arc<dyn ManifestHandler>) -> String {
            String::new()
        }
        fn unregister_manifest(&self, _: &str) {}
        fn register_media(&self, _: &str, _: Arc<dyn MediaHandler>) -> String {
            String::new()
        }
        fn unregister_media(&self, _: &str) {}
    }

    /// Params for a receiver on OS-assigned loopback ports, and the sender side
    /// of its player reports.
    async fn params() -> (ReceiverParams, mpsc::Sender<PlayerReport>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut bundle = CertificateBundle::from_tls_pem(
            cert.cert.pem().into_bytes(),
            cert.signing_key.serialize_pem().into_bytes(),
            None,
        )
        .unwrap();
        bundle.device_cert_der = bundle.peer_cert_der.clone();
        let settings = SettingsService::new(
            SettingsCatalog::default(),
            Arc::new(MemorySettingsPersistence::default()),
        )
        .await
        .unwrap();
        let (reports_tx, reports) = mpsc::channel(1);
        let name = "Living Room".to_string();
        let params = ReceiverParams {
            identity: DeviceIdentity::new(name.clone(), "Chromecast".into(), "dev-1".into()),
            eureka_identity: EurekaIdentity::new(
                name,
                "Chromecast".into(),
                "udn-1".into(),
                "127.0.0.1".into(),
            ),
            registry: AppRegistry::new(Vec::new()).unwrap(),
            player: Arc::new(NoPlayer),
            proxy: Arc::new(NoProxy),
            reports,
            http: reqwest::Client::new(),
            http_timeout: Duration::from_secs(1),
            data_dir: std::env::temp_dir(),
            allow_loopback_proxy: false,
            volume: Volume::default(),
            user_agent: String::new(),
            cast_device_capabilities: String::new(),
            capabilities: PlayerCapabilities::default(),
            pipeline: MediaPipeline::with_default_processors(),
            player_settings: settings.player("player-1").unwrap(),
            resolver: CertResolver::new(&bundle).unwrap(),
            bundle,
            crl: None,
            signer: None,
            bind_host: "127.0.0.1".into(),
            cast_port: 0,
            eureka_http_port: 0,
            eureka_https_port: 0,
            advertise_mdns: false,
        };
        (params, reports_tx)
    }

    async fn eureka_info(port: u16) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream
            .write_all(b"GET /setup/eureka_info HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn a_receiver_serves_on_the_ports_it_reports_until_shutdown() {
        let (params, reports) = params().await;
        let receiver = spawn(params).await.unwrap();
        let ports = [
            receiver.cast_port,
            receiver.eureka_http_port,
            receiver.eureka_https_port,
        ];
        assert!(ports.iter().all(|port| *port != 0), "{ports:?}");
        for port in ports {
            TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        }
        let info = eureka_info(receiver.eureka_http_port).await;
        assert!(info.contains("Living Room"), "{info}");
        let name = receiver.txt.iter().find(|(key, _)| key == "fn");
        assert_eq!(name.map(|(_, value)| value.as_str()), Some("Living Room"));

        receiver.shutdown().await;
        for port in ports {
            assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
        }
        // Nothing takes reports any more, so the player's side can tell.
        assert!(reports.is_closed());
    }

    #[tokio::test]
    async fn a_taken_port_fails_the_start_and_frees_the_others() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = taken.local_addr().unwrap().port();
        let (mut params, _reports) = params().await;
        // Bound last, after the CastV2 and eureka HTTP listeners.
        params.eureka_https_port = port;
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        params.cast_port = free.local_addr().unwrap().port();
        let cast_port = params.cast_port;
        drop(free);

        match spawn(params).await {
            Err(ReceiverError::Bind { what, port: at, .. }) => {
                assert_eq!((what, at), ("eureka https", port));
            }
            Err(error) => panic!("unexpected error: {error}"),
            Ok(_) => panic!("started on a taken port"),
        }
        TcpListener::bind(("127.0.0.1", cast_port)).await.unwrap();
    }

    /// The certificate that a TLS server on `port` presents.
    async fn tls_certificate(port: u16) -> Vec<u8> {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .tls_info(true)
            .build()
            .unwrap();
        let url = format!("https://127.0.0.1:{port}/setup/eureka_info");
        let response = client.get(url).send().await.unwrap();
        let info = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .unwrap();
        info.peer_certificate().unwrap().to_vec()
    }

    #[tokio::test]
    async fn a_rotation_reaches_eureka() {
        let (first, _reports) = params().await;
        let (second, _) = params().await;
        let resolver = Arc::clone(&first.resolver);
        let (old, new) = (first.bundle.clone(), second.bundle);
        let receiver = spawn(first).await.unwrap();
        let (http, https) = (receiver.eureka_http_port, receiver.eureka_https_port);
        let before = eureka_info(http).await;
        assert_eq!(tls_certificate(https).await, old.peer_cert_der);

        resolver.update(&new).unwrap();
        let tls_config = vibecast_security::server_config_for_bundle(&new).unwrap();
        let auth = AuthMaterial {
            bundle: new.clone(),
            crl: None,
            signer: None,
        };
        receiver
            .rotation_handle()
            .update_auth_prevalidated(Arc::new(tls_config), auth);

        let public_key = |info: &str| {
            let (_, rest) = info.split_once(r#""public_key":""#).unwrap();
            rest.split_once('"').unwrap().0.to_string()
        };
        assert_ne!(public_key(&eureka_info(http).await), public_key(&before));
        assert_eq!(tls_certificate(https).await, new.peer_cert_der);
        receiver.shutdown().await;
    }

    #[test]
    fn device_info_and_mdns_agree_on_the_capabilities() {
        use vibecast_discovery::{CAP_VIDEO_OUT, DEFAULT_AUDIO_CAPS, DEFAULT_VIDEO_CAPS};
        use vibecast_messages::DeviceInfoResponse;

        for (video, mdns) in [(true, DEFAULT_VIDEO_CAPS), (false, DEFAULT_AUDIO_CAPS)] {
            let empty = String::new;
            let info = DeviceInfoResponse::with_video_support(1, empty(), empty(), empty(), video);
            let bits = u32::try_from(info.device_capabilities).unwrap();
            assert_eq!(bits & !mdns, 0, "every bit is in the mDNS value too");
            assert_eq!(bits & CAP_VIDEO_OUT, mdns & CAP_VIDEO_OUT);
        }
    }
}

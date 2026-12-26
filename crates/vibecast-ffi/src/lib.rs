//! Platform-neutral UniFFI facade over the vibecast receiver.
//!
//! This is the sibling of `vibecast-cli`: same role (compose the portable
//! cores via [`vibecast_platform`] and own the lifecycle), different output —
//! a `cdylib` with UniFFI-generated Kotlin/Swift/... bindings instead of a
//! `main()`. The facade ([`ServerConfig`], [`ReceiverHandle`],
//! [`ReceiverObserver`], [`ReceiverError`], and the log mirror
//! [`LogSink`]/[`LogLevel`]) is identical for every frontend; each frontend
//! supplies an observer and its own discovery registration,
//! foreground/lifecycle handling, storage paths, and permissions.
//!
//! Threading model: Rust owns one multi-threaded Tokio runtime for the handle's
//! lifetime. `start`/`stop` are **blocking** (the frontend calls them off its
//! main thread) and `block_on` the async bootstrap/teardown. No `async fn`
//! crosses the FFI, because of UniFFI #2576 and JNA-async edge cases.
//! Foreign observer callbacks fire from Tokio worker threads; JNA attaches
//! those threads to the JVM when it invokes the callback.
//!
//! `#![forbid(unsafe_code)]` is not applied here because
//! `uniffi::setup_scaffolding!()` emits `unsafe extern "C"` scaffolding. No
//! hand-written `unsafe` appears in this file; `#![deny(unsafe_code)]` below still
//! forbids that (UniFFI's generated code carries its own `#[allow(unsafe_code)]`).
#![deny(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex, Once};

use vibecast_platform::{
    error_chain, Config, PlatformError, PlatformInputs, PlayerObserver, PlayerStarted,
    RunningReceiver,
};

mod log_fanout;

pub use log_fanout::{LogLevel, LogSink};

uniffi::setup_scaffolding!();

/// Receiver configuration supplied by the native frontend. Fields not present
/// here (manufacturer, locale, volume, timeouts) use the portable
/// Chromecast-like defaults from [`vibecast_platform::Config`].
///
/// Per-player Cast identities and their CastV2/eureka ports are assigned
/// dynamically as players register — they are not configured here.
#[derive(uniffi::Record)]
pub struct ServerConfig {
    /// Data directory (e.g. `Context.filesDir.absolutePath`).
    pub data_dir: String,
    /// Absolute path of the certificate manifest (provisioned into the data dir).
    /// Not read by `start_with_external_auth`.
    pub certs_path: String,
    /// Default device model, for players that do not report their own.
    pub model: String,
    /// Host/interface to bind (e.g. `0.0.0.0`).
    pub bind_host: String,
    /// Player-bridge port where players connect to register (e.g. 8010).
    pub player_port: u16,
    /// LAN IP of the receiver, which eureka reports as `ip_address` when the
    /// sender's connection does not tell a better one. Supply the frontend's LAN
    /// address (Android: a site-local IPv4 from `NetworkInterface` enumeration,
    /// Ethernet and Wi-Fi first); `None` falls back to a concrete `bind_host`, else
    /// the routed-interface heuristic.
    pub local_ip: Option<String>,
}

/// Optional external HTTP identity/signing bridge configuration for FFI callers.
#[derive(uniffi::Record)]
pub struct ExternalAuthConfig {
    /// Loopback HTTP base URL (e.g. `http://127.0.0.1:8011`).
    pub url: String,
    /// Local PEM private-key file path (relative paths resolve from `data_dir`).
    /// Required unless the bridge sends `tls_key_pem`; accepting that needs `token_file`.
    pub tls_key: Option<String>,
    /// Optional bearer token file path (relative paths resolve from `data_dir`).
    pub token_file: Option<String>,
    /// Allow signing even when local TLS peer cert differs from signer's cert.
    pub allow_cert_mismatch: bool,
}

/// A single Cast TXT record entry, mirrored into the frontend's discovery
/// registration (Android `NsdServiceInfo.setAttribute`, iOS TXT record, ...).
#[derive(uniffi::Record)]
pub struct TxtEntry {
    /// TXT key (on-wire short name, e.g. `md`, `fn`, `cd`).
    pub key: String,
    /// TXT value.
    pub value: String,
}

/// Discovery facts for one newly started per-player receiver.
#[derive(uniffi::Record)]
pub struct PlayerStartedInfo {
    /// Stable player lifecycle key.
    pub player_id: String,
    /// Advertised friendly name.
    pub name: String,
    /// DNS-SD service instance name.
    pub instance_name: String,
    /// CastV2 TLS port.
    pub cast_port: u16,
    /// Eureka HTTP port.
    pub eureka_http_port: u16,
    /// Cast TXT record entries.
    pub txt: Vec<TxtEntry>,
    /// App-ID labels to register as DNS-SD subtypes (`_<label>._sub`).
    pub mdns_subtypes: Vec<String>,
}

/// Errors starting the receiver, surfaced as typed exceptions to the frontend.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ReceiverError {
    /// The receiver is already started.
    #[error("receiver already running")]
    AlreadyRunning,
    /// A listening socket could not be bound (port in use / not permitted).
    #[error("failed to bind port {port}")]
    BindFailed {
        /// The port that could not be bound.
        port: u16,
    },
    /// Certificate material, TLS setup or the external identity bridge failed.
    // Field is `reason`, not `message`: UniFFI maps error variants to Throwable
    // subclasses in Kotlin, where a `message` field collides with Throwable.message.
    #[error("certificate/TLS error: {reason}")]
    Certs {
        /// Human-readable cause chain.
        reason: String,
    },
    /// The supplied configuration was invalid.
    #[error("configuration error: {reason}")]
    Config {
        /// Human-readable cause chain.
        reason: String,
    },
    /// Any other startup failure.
    #[error("receiver error: {reason}")]
    Other {
        /// Human-readable cause chain.
        reason: String,
    },
}

/// Error that a foreign callback may raise. The Rust side continues: it logs an
/// observer's error, and unregisters a [`LogSink`] that keeps failing.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CallbackError {
    /// The foreign observer implementation failed.
    #[error("observer callback failed: {reason}")]
    Failed {
        /// Failure detail.
        reason: String,
    },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for CallbackError {
    /// Without this, UniFFI panics when a callback throws an undeclared exception.
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed {
            reason: error.reason,
        }
    }
}

/// Rust → native events. The frontend implements this to register each player's
/// Cast receiver over discovery (Android `NsdManager`) and drive its
/// UI/service state.
///
/// The player callbacks are per player: one physical player (browser / Kodi) that
/// registers over the bridge becomes one advertised Cast device.
///
/// Callbacks run on the receiver's own threads and hold up its work, so they must
/// return quickly. `ReceiverHandle::stop` and `start` behave differently inside
/// one; see there. Release the handle only outside callbacks, and call `stop`
/// first; dropping the handle waits at most 1 s for an in-flight callback.
#[uniffi::export(with_foreign)]
pub trait ReceiverObserver: Send + Sync {
    /// A player registered and its receiver bound ports; register `cast_port` and
    /// `txt` for discovery under `instance_name`, which is unique. `name` is for
    /// display (already suffixed `... [vibecast]`).
    fn on_player_started(&self, started: PlayerStartedInfo) -> Result<(), CallbackError>;
    /// A player disconnected; unregister its receiver from discovery.
    fn on_player_stopped(&self, player_id: String) -> Result<(), CallbackError>;
    /// A player's receiver did not start, or certificate rotation failed (each
    /// cause is reported once until rotation works again, at most eight). The server keeps
    /// running. The failure is in the log too.
    fn on_error(&self, message: String) -> Result<(), CallbackError>;
}

/// Adapts a foreign [`ReceiverObserver`] to the platform [`PlayerObserver`].
struct ForeignObserver {
    inner: Arc<dyn ReceiverObserver>,
}

impl PlayerObserver for ForeignObserver {
    fn on_player_started(&self, started: PlayerStarted) {
        let started = PlayerStartedInfo {
            player_id: started.player_id,
            name: started.name,
            instance_name: started.instance_name,
            cast_port: started.cast_port,
            eureka_http_port: started.eureka_http_port,
            txt: to_txt_entries(started.txt),
            mdns_subtypes: started.mdns_subtypes,
        };
        if let Err(error) = self.inner.on_player_started(started) {
            tracing::warn!(%error, "observer.on_player_started failed");
        }
    }

    fn on_player_stopped(&self, player_id: &str) {
        if let Err(error) = self.inner.on_player_stopped(player_id.to_string()) {
            tracing::warn!(%error, "observer.on_player_stopped failed");
        }
    }

    fn on_error(&self, message: &str) {
        if let Err(error) = self.inner.on_error(message.to_string()) {
            tracing::warn!(%error, "observer.on_error failed");
        }
    }
}

/// A runtime whose drop waits at most [`vibecast_platform::BLOCKING_GRACE`] for what
/// still runs on its threads. A DNS lookup cannot be cancelled, and dropping a plain
/// runtime would wait for it.
struct BoundedRuntime(Option<tokio::runtime::Runtime>);

impl std::ops::Deref for BoundedRuntime {
    type Target = tokio::runtime::Runtime;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("taken only on drop")
    }
}

impl Drop for BoundedRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_timeout(vibecast_platform::BLOCKING_GRACE);
        }
    }
}

/// Handle to a receiver instance. Owns the Tokio runtime and the running
/// receiver; `destroy()` (generated) releases it.
#[derive(uniffi::Object)]
pub struct ReceiverHandle {
    runtime: BoundedRuntime,
    running: Mutex<Option<RunningReceiver>>,
    /// The sink that this handle registered last.
    log_sink: Mutex<Option<Arc<dyn LogSink>>>,
}

#[uniffi::export]
impl ReceiverHandle {
    /// Create a handle: init the platform log layer + rustls provider once, raise
    /// the open file limit of the process, then build the owned multi-threaded
    /// Tokio runtime.
    #[uniffi::constructor]
    fn new() -> Arc<Self> {
        init_logging();
        vibecast_platform::install_default_crypto_provider();
        #[cfg(unix)]
        vibecast_platform::raise_open_file_limit();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("vibecast-rt")
            .build()
            .expect("failed to build Tokio runtime");
        Arc::new(Self {
            runtime: BoundedRuntime(Some(runtime)),
            running: Mutex::new(None),
            log_sink: Mutex::new(None),
        })
    }

    /// Start the receiver (blocking). It runs once this returns without an error;
    /// `observer` then hears of each player. Fails inside an observer callback.
    fn start(
        &self,
        config: ServerConfig,
        observer: Arc<dyn ReceiverObserver>,
    ) -> Result<(), ReceiverError> {
        let (platform_config, inputs) = build_config(config);
        self.start_inner(platform_config, inputs, observer)
    }

    /// Start the receiver using an external loopback HTTP identity/signing bridge.
    fn start_with_external_auth(
        &self,
        config: ServerConfig,
        external_auth: ExternalAuthConfig,
        observer: Arc<dyn ReceiverObserver>,
    ) -> Result<(), ReceiverError> {
        let (platform_config, inputs) = build_config_with_external_auth(config, external_auth);
        self.start_inner(platform_config, inputs, observer)
    }

    /// Stop the server (blocking). This stops every per-player receiver and calls
    /// `on_player_stopped` for each. A no-op if not running.
    ///
    /// From here on `is_running` is false, but the port is free only once this
    /// returns, so do not call `start` on another thread before. (`is_running` in
    /// turn waits for a `start` in progress.)
    ///
    /// Inside an observer callback, `stop` returns immediately and schedules
    /// shutdown after the callback returns; ports stay in use until shutdown
    /// finishes. Dropping the handle during that window (outside any callback)
    /// aborts the pending shutdown.
    fn stop(&self) {
        let running = self.running.lock().expect("running mutex poisoned").take();
        if let Some(running) = running {
            if tokio::runtime::Handle::try_current().is_ok() {
                self.runtime.spawn(running.shutdown());
            } else {
                self.runtime.block_on(running.shutdown());
            }
        }
    }

    /// Whether the receiver is currently running.
    fn is_running(&self) -> bool {
        self.running
            .lock()
            .expect("running mutex poisoned")
            .is_some()
    }

    /// Register the sink receiving mirrored log lines, or `None` to
    /// unregister (the default). The sink receives the same formatted lines
    /// the platform log receives (logcat on Android), one call per event, on
    /// the fan-out dispatcher thread; the fan-out truncates each event after 8 KiB. Without a
    /// sink, the fan-out drops events; if the sink cannot keep up, it drops the
    /// oldest events. At most one sink is active per process: a later call
    /// replaces the previous one, and a sink that keeps failing is unregistered.
    /// `None`, and releasing the handle, unregister only the sink of this handle.
    fn set_log_sink(&self, sink: Option<Arc<dyn LogSink>>) {
        let mut own = self.log_sink.lock().expect("log sink mutex poisoned");
        let displaced = match &sink {
            Some(_) => log_fanout::set_sink(sink.clone()),
            None => {
                if let Some(own) = own.as_ref() {
                    log_fanout::remove_sink(own);
                }
                None
            }
        };
        let replaced = std::mem::replace(&mut *own, sink);
        // Not under the lock: this may run foreign code.
        drop(own);
        drop((displaced, replaced));
    }
}

impl Drop for ReceiverHandle {
    fn drop(&mut self) {
        self.set_log_sink(None);
    }
}

impl ReceiverHandle {
    fn start_inner(
        &self,
        platform_config: Config,
        inputs: PlatformInputs,
        observer: Arc<dyn ReceiverObserver>,
    ) -> Result<(), ReceiverError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(ReceiverError::Other {
                reason: "start must not be called from an observer callback".to_owned(),
            });
        }
        let mut current = self.running.lock().expect("running mutex poisoned");
        if current.is_some() {
            return Err(ReceiverError::AlreadyRunning);
        }

        // Forward per-player lifecycle to the foreign observer.
        let player_observer: Arc<dyn PlayerObserver> =
            Arc::new(ForeignObserver { inner: observer });

        let running = self.runtime.block_on(vibecast_platform::run(
            platform_config,
            inputs,
            Some(player_observer),
        ))?;

        *current = Some(running);
        Ok(())
    }
}

/// Map a [`ServerConfig`] onto the shared [`Config`] + [`PlatformInputs`].
fn build_config(config: ServerConfig) -> (Config, PlatformInputs) {
    let mut platform_config = Config::default();
    platform_config.device.model = config.model;
    platform_config.network.bind_host = config.bind_host;
    platform_config.network.player_port = config.player_port;

    let inputs = PlatformInputs {
        data_dir: PathBuf::from(config.data_dir),
        certs_path: PathBuf::from(config.certs_path),
        // Android/iOS advertise each player's receiver via the native discovery
        // API using the per-player facts from `on_player_started` — never via
        // mDNS from Rust.
        advertise_mdns: false,
        local_ip: config
            .local_ip
            .map(|ip| ip.trim().to_owned())
            .filter(|ip| !ip.is_empty()),
        ..PlatformInputs::default()
    };
    (platform_config, inputs)
}

fn build_config_with_external_auth(
    config: ServerConfig,
    external_auth: ExternalAuthConfig,
) -> (Config, PlatformInputs) {
    let (mut platform_config, inputs) = build_config(config);
    platform_config.auth.provider = vibecast_platform::AuthProviderKind::External;
    platform_config.auth.url = Some(external_auth.url);
    platform_config.auth.tls_key = external_auth.tls_key.filter(|s| !s.trim().is_empty());
    platform_config.auth.token_file = external_auth.token_file.filter(|s| !s.trim().is_empty());
    platform_config.auth.allow_cert_mismatch = external_auth.allow_cert_mismatch;
    (platform_config, inputs)
}

fn to_txt_entries(pairs: Vec<(String, String)>) -> Vec<TxtEntry> {
    pairs
        .into_iter()
        .map(|(key, value)| TxtEntry { key, value })
        .collect()
}

impl From<PlatformError> for ReceiverError {
    fn from(error: PlatformError) -> Self {
        let message = error_chain(&error);
        match error {
            // Any other cause, such as an unusable `bind_host`, is not about the port.
            PlatformError::Bind { port, source, .. }
                if matches!(
                    source.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                ReceiverError::BindFailed { port }
            }
            PlatformError::Bind { .. } => ReceiverError::Config { reason: message },
            PlatformError::Certs(_)
            | PlatformError::Manifest { .. }
            | PlatformError::AuthProvider(_) => ReceiverError::Certs { reason: message },
            PlatformError::AuthConfig(_)
            | PlatformError::Registry(_)
            | PlatformError::SettingsCatalog(_)
            | PlatformError::Settings(_)
            | PlatformError::InvalidRegistration(_) => ReceiverError::Config { reason: message },
            PlatformError::Discovery(_)
            | PlatformError::HttpClient(_)
            | PlatformError::Stopped
            | PlatformError::StartAborted
            | PlatformError::StateRead { .. }
            | PlatformError::InvalidInstallationId { .. }
            | PlatformError::StateWrite { .. }
            | PlatformError::BlockingTask(_) => ReceiverError::Other { reason: message },
        }
    }
}

static LOG_INIT: Once = Once::new();

/// Initialize the tracing sink once: logcat on Android, `fmt` elsewhere.
fn init_logging() {
    LOG_INIT.call_once(|| {
        #[cfg(target_os = "android")]
        {
            use tracing_logcat::{LogcatMakeWriter, LogcatTag};
            use tracing_subscriber::fmt::format::Format;

            if let Ok(writer) = LogcatMakeWriter::new(LogcatTag::Fixed("vibecast".to_owned())) {
                let _ = tracing_subscriber::fmt()
                    .event_format(Format::default().with_level(true).without_time())
                    // Tee every formatted line into the fan-out queue for the
                    // foreign LogSink (see `set_log_sink`); logcat stays the
                    // primary sink with identical output.
                    .with_writer(log_fanout::FanoutMakeWriter(writer))
                    .with_ansi(false)
                    .try_init();
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            use tracing_subscriber::EnvFilter;
            let spec = std::env::var("RUST_LOG").ok();
            let filter = EnvFilter::try_new(vibecast_platform::log_directives(spec.as_deref()))
                .unwrap_or_else(|error| {
                    eprintln!("ignoring RUST_LOG: {error}");
                    EnvFilter::new(vibecast_platform::log_directives(None))
                });
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                // Tee every formatted line into the fan-out queue for the
                // foreign LogSink (see `set_log_sink`); stderr stays the
                // primary sink with identical output.
                .with_writer(log_fanout::FanoutMakeWriter(std::io::stderr))
                .with_ansi(false)
                .try_init();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> ServerConfig {
        ServerConfig {
            data_dir: "/tmp/vibecast-ffi-test".to_owned(),
            certs_path: "/tmp/vibecast-ffi-test/certs.json".to_owned(),
            model: "Chromecast".to_owned(),
            bind_host: "127.0.0.1".to_owned(),
            player_port: 9010,
            local_ip: None,
        }
    }

    #[test]
    fn build_config_maps_fields_and_forces_no_mdns() {
        let (config, inputs) = build_config(base_config());
        assert_eq!(config.device.model, "Chromecast");
        assert_eq!(config.network.player_port, 9010);
        assert_eq!(config.network.bind_host, "127.0.0.1");
        assert!(!inputs.advertise_mdns);
        assert_eq!(inputs.local_ip, None);
        assert_eq!(inputs.data_dir, PathBuf::from("/tmp/vibecast-ffi-test"));
        assert_eq!(
            inputs.certs_path,
            PathBuf::from("/tmp/vibecast-ffi-test/certs.json")
        );
    }

    #[test]
    fn build_config_threads_local_ip_and_treats_blank_as_absent() {
        let mut sc = base_config();
        sc.local_ip = Some(" 192.168.1.42 ".to_owned());
        let (_, inputs) = build_config(sc);
        assert_eq!(inputs.local_ip.as_deref(), Some("192.168.1.42"));

        let mut sc = base_config();
        sc.local_ip = Some("   ".to_owned());
        let (_, inputs) = build_config(sc);
        assert_eq!(inputs.local_ip, None);
    }

    struct Silent;

    impl ReceiverObserver for Silent {
        fn on_player_started(&self, _: PlayerStartedInfo) -> Result<(), CallbackError> {
            Ok(())
        }
        fn on_player_stopped(&self, _: String) -> Result<(), CallbackError> {
            Ok(())
        }
        fn on_error(&self, _: String) -> Result<(), CallbackError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct Recorder {
        started: Mutex<Vec<PlayerStartedInfo>>,
        calls: Mutex<Vec<String>>,
    }

    impl ReceiverObserver for Recorder {
        fn on_player_started(&self, started: PlayerStartedInfo) -> Result<(), CallbackError> {
            self.started.lock().unwrap().push(started);
            Ok(())
        }
        fn on_player_stopped(&self, player_id: String) -> Result<(), CallbackError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("stopped {player_id}"));
            Err(CallbackError::Failed {
                reason: "test observer".to_owned(),
            })
        }
        fn on_error(&self, message: String) -> Result<(), CallbackError> {
            self.calls.lock().unwrap().push(format!("error {message}"));
            Ok(())
        }
    }

    #[test]
    fn a_started_player_reaches_the_frontend_with_all_its_discovery_facts() {
        let recorder = Arc::new(Recorder::default());
        let observer = ForeignObserver {
            inner: recorder.clone(),
        };
        observer.on_player_started(PlayerStarted {
            player_id: "id".to_owned(),
            name: "TV [vibecast]".to_owned(),
            instance_name: "TV-1".to_owned(),
            cast_port: 1,
            eureka_http_port: 2,
            txt: vec![("fn".to_owned(), "TV".to_owned())],
            mdns_subtypes: vec!["CC32E753".to_owned()],
        });

        let started = recorder.started.lock().unwrap().pop().expect("one call");
        assert_eq!(started.player_id, "id");
        assert_eq!(started.name, "TV [vibecast]");
        assert_eq!(started.instance_name, "TV-1");
        assert_eq!((started.cast_port, started.eureka_http_port), (1, 2));
        assert_eq!(started.txt.len(), 1);
        assert_eq!(started.txt[0].key, "fn");
        assert_eq!(started.txt[0].value, "TV");
        assert_eq!(started.mdns_subtypes, ["CC32E753"]);
    }

    #[test]
    fn stops_and_errors_reach_the_frontend_and_its_failures_are_not_fatal() {
        let _guard = log_fanout::tests::TEST_LOCK.lock().unwrap();
        let recorder = Arc::new(Recorder::default());
        let observer = ForeignObserver {
            inner: recorder.clone(),
        };
        observer.on_player_stopped("id");
        observer.on_error("no port");
        assert_eq!(
            *recorder.calls.lock().unwrap(),
            ["stopped id", "error no port"]
        );
    }

    fn test_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("vibecast-ffi-{label}-{}", std::process::id()))
    }

    /// A server config with a usable certificate, on `player_port`.
    fn startable(label: &str, player_port: u16) -> ServerConfig {
        let dir = test_dir(label);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let pem = cert.cert.pem();
        let manifest = serde_json::json!({
            "cpu": pem,
            "ica": pem,
            "crl": "Y3Js",
            "certs": [{
                "pu": pem,
                "pr": cert.signing_key.serialize_pem(),
                "sig_sha1": "c2ln",
                "sig_sha256": "c2ln",
            }],
        });
        let certs_path = dir.join("certs.json");
        std::fs::write(&certs_path, manifest.to_string()).unwrap();
        ServerConfig {
            data_dir: dir.display().to_string(),
            certs_path: certs_path.display().to_string(),
            player_port,
            ..base_config()
        }
    }

    struct TempTestDirs(&'static [&'static str]);

    impl Drop for TempTestDirs {
        fn drop(&mut self) {
            for label in self.0 {
                let _ = std::fs::remove_dir_all(test_dir(label));
            }
        }
    }

    #[test]
    fn start_errors_tell_a_taken_port_from_bad_settings() {
        let _dirs = TempTestDirs(&["taken", "host", "auth", "certs"]);
        let _guard = log_fanout::tests::TEST_LOCK.lock().unwrap();
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let receiver = ReceiverHandle::new();
        let error = receiver
            .start(startable("taken", port), Arc::new(Silent))
            .unwrap_err();
        assert!(
            matches!(error, ReceiverError::BindFailed { port: p } if p == port),
            "{error:?}"
        );
        // A host that is not this device's is no port problem.
        let mut config = startable("host", 0);
        config.bind_host = "192.0.2.1".into();
        let error = receiver.start(config, Arc::new(Silent)).unwrap_err();
        assert!(matches!(error, ReceiverError::Config { .. }), "{error:?}");
        // Refused before any request, as it is not a loopback address.
        let auth = ExternalAuthConfig {
            url: "http://192.0.2.1/".into(),
            tls_key: None,
            token_file: None,
            allow_cert_mismatch: false,
        };
        let error = receiver
            .start_with_external_auth(startable("auth", 0), auth, Arc::new(Silent))
            .unwrap_err();
        assert!(matches!(error, ReceiverError::Config { .. }), "{error:?}");
        let mut config = startable("certs", 0);
        config.certs_path = "/nonexistent/certs.json".into();
        let error = receiver.start(config, Arc::new(Silent)).unwrap_err();
        assert!(matches!(error, ReceiverError::Certs { .. }), "{error:?}");
    }

    #[test]
    fn a_registering_player_is_reported_to_the_observer_of_a_running_receiver() {
        use std::io::Write;

        let _dirs = TempTestDirs(&["wired", "wired-2"]);

        let _guard = log_fanout::tests::TEST_LOCK.lock().unwrap();
        let receiver = ReceiverHandle::new();
        let recorder = Arc::new(Recorder::default());
        let port = loop {
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = free.local_addr().unwrap().port();
            drop(free);
            match receiver.start(startable("wired", port), recorder.clone()) {
                // Another process took the port in between.
                Err(ReceiverError::BindFailed { .. }) => {}
                result => break result.map(|()| port).unwrap(),
            }
        };
        let again = receiver.start(startable("wired-2", 0), Arc::new(Silent));
        assert!(matches!(again, Err(ReceiverError::AlreadyRunning)));

        // A WebSocket upgrade, then the registration in one text frame with a zero mask.
        let mut player = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            player,
            "GET /player HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .unwrap();
        let register = r#"{"type":"register","player":{"playerId":"wired","name":"TV"}}"#;
        let mut frame = vec![
            0x81,
            0x80 | u8::try_from(register.len()).unwrap(),
            0,
            0,
            0,
            0,
        ];
        frame.extend_from_slice(register.as_bytes());
        player.write_all(&frame).unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let started = loop {
            if let Some(started) = recorder.started.lock().unwrap().pop() {
                break started;
            }
            assert!(std::time::Instant::now() < deadline, "no player reported");
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(started.name, "TV [vibecast]");
        receiver.stop();
    }

    #[test]
    fn stop_and_start_inside_a_callback_neither_panic_nor_lose_the_server() {
        let _dirs = TempTestDirs(&["reentrant", "reentrant-2", "reentrant-3"]);
        let _guard = log_fanout::tests::TEST_LOCK.lock().unwrap();
        let receiver = ReceiverHandle::new();
        receiver
            .start(startable("reentrant", 0), Arc::new(Silent))
            .unwrap();
        // Callbacks run on the runtime's threads.
        receiver.runtime.block_on(async {
            let again = receiver.start(startable("reentrant-2", 0), Arc::new(Silent));
            assert!(matches!(again, Err(ReceiverError::Other { .. })));
            assert!(receiver.is_running());
            receiver.stop();
        });
        assert!(!receiver.is_running());
        receiver
            .start(startable("reentrant-3", 0), Arc::new(Silent))
            .unwrap();
        receiver.stop();
    }

    #[test]
    fn a_stuck_blocking_call_does_not_hold_up_the_release() {
        let receiver = ReceiverHandle::new();
        let (running, runs) = std::sync::mpsc::channel();
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        receiver.runtime.spawn_blocking(move || {
            let _ = running.send(());
            let _ = stuck.recv_timeout(std::time::Duration::from_secs(30));
        });
        runs.recv().unwrap();
        let started = std::time::Instant::now();
        drop(receiver);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        drop(release);
    }

    #[test]
    fn an_undeclared_foreign_exception_becomes_a_callback_error() {
        let error: CallbackError =
            uniffi::UnexpectedUniFFICallbackError::new("IllegalStateException").into();
        assert!(error.to_string().contains("IllegalStateException"));
    }

    #[test]
    fn build_config_with_external_auth_populates_auth_fields() {
        let (config, _) = build_config_with_external_auth(
            base_config(),
            ExternalAuthConfig {
                url: "http://127.0.0.1:8011".into(),
                tls_key: Some("key.pem".into()),
                token_file: Some("signer.token".into()),
                allow_cert_mismatch: true,
            },
        );
        assert_eq!(
            config.auth.provider,
            vibecast_platform::AuthProviderKind::External
        );
        assert_eq!(config.auth.url.as_deref(), Some("http://127.0.0.1:8011"));
        assert_eq!(config.auth.tls_key.as_deref(), Some("key.pem"));
        assert_eq!(config.auth.token_file.as_deref(), Some("signer.token"));
        assert!(config.auth.allow_cert_mismatch);
    }

    #[test]
    fn blank_external_auth_paths_count_as_absent() {
        let (config, _) = build_config_with_external_auth(
            base_config(),
            ExternalAuthConfig {
                url: "http://127.0.0.1:8011".into(),
                tls_key: Some(" ".into()),
                token_file: Some(String::new()),
                allow_cert_mismatch: false,
            },
        );
        assert_eq!(config.auth.tls_key, None);
        assert_eq!(config.auth.token_file, None);
    }
}

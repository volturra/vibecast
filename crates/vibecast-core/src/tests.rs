//! End-to-end tests: a real Cast connection + hub driving a fake app,
//! fake player, and fake proxy registrar over an in-memory duplex stream.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::DuplexStream;
use tokio::sync::mpsc;
use tokio_util::codec::Framed;

use vibecast_cast::{message, namespace as ns, run_connection, AuthMaterial, ServerEvent};
use vibecast_messages::{PlayerState, Volume};
use vibecast_player_api::{
    LicenseHandler, ManifestHandler, MediaHandler, Player, PlayerCommand, PlayerReport,
};
use vibecast_proto::CastCodec;
use vibecast_sdk::{
    AppContext, AppManifest, AppProvider, AppSession, AppSettingsSchema, LaunchCredentials,
    LaunchError, LoadRequest, MediaResolveCode, MediaResolveError, PlaybackController,
    PlaybackMedia, PlaybackStream, PlayerCapabilities, ReceiverContext, SettingDescriptor,
    SettingKey, SettingScope, StreamType, VolumeState,
};
use vibecast_security::CertificateBundle;
use vibecast_settings::{
    MemorySettingsPersistence, PlayerSettings, SettingsCatalog, SettingsService,
};

use crate::{
    AppRegistry, DeviceHub, DeviceHubHandle, DeviceIdentity, HubConfig, MediaPipeline,
    MediaProcessError, MediaProcessor, ProcessingContext, ProxyRegistrar,
};

// -- fakes -----------------------------------------------------------------

#[derive(Default)]
struct FakePlayer {
    commands: Mutex<Vec<PlayerCommand>>,
    /// Set to stop taking commands, like a player whose connection stalled.
    stalled: AtomicBool,
}

#[async_trait]
impl Player for FakePlayer {
    async fn send(&self, command: PlayerCommand) {
        if self.stalled.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.commands.lock().unwrap().push(command);
    }
}

impl FakePlayer {
    fn commands(&self) -> Vec<PlayerCommand> {
        self.commands.lock().unwrap().clone()
    }
}

#[derive(Default)]
struct FakeProxy {
    events: Mutex<Vec<String>>,
}

impl ProxyRegistrar for FakeProxy {
    fn register_license(&self, session_id: &str, _handler: Arc<dyn LicenseHandler>) -> String {
        self.events
            .lock()
            .unwrap()
            .push(format!("+license:{session_id}"));
        format!("http://proxy/license/{session_id}")
    }
    fn unregister_license(&self, session_id: &str) {
        self.events
            .lock()
            .unwrap()
            .push(format!("-license:{session_id}"));
    }
    fn register_manifest(&self, session_id: &str, _handler: Arc<dyn ManifestHandler>) -> String {
        self.events
            .lock()
            .unwrap()
            .push(format!("+manifest:{session_id}"));
        format!("http://proxy/manifest/{session_id}")
    }
    fn unregister_manifest(&self, session_id: &str) {
        self.events
            .lock()
            .unwrap()
            .push(format!("-manifest:{session_id}"));
    }
    fn register_media(&self, session_id: &str, _handler: Arc<dyn MediaHandler>) -> String {
        self.events
            .lock()
            .unwrap()
            .push(format!("+media:{session_id}"));
        format!("http://proxy/media/{session_id}")
    }
    fn unregister_media(&self, session_id: &str) {
        self.events
            .lock()
            .unwrap()
            .push(format!("-media:{session_id}"));
    }
}

const FAKE_SETTING: SettingKey<String> = SettingKey::new("playerValue");

type SharedPlayback = Arc<Mutex<Option<Arc<dyn PlaybackController>>>>;

struct FakeApp {
    launched_setting: Arc<Mutex<Option<String>>>,
    /// The controller given to the latest launch or `resolve_media`, for playback
    /// the app starts outside its callbacks.
    playback: SharedPlayback,
    volumes: mpsc::UnboundedSender<VolumeState>,
    playback_updates: mpsc::UnboundedSender<vibecast_sdk::PlaybackState>,
    hold: Arc<tokio::sync::Notify>,
    stopped: Arc<AtomicBool>,
}

fn fake_manifest() -> AppManifest {
    let settings = AppSettingsSchema::with_display_name(
        "fake",
        "Fake App",
        vec![SettingDescriptor::String {
            key: FAKE_SETTING.as_str().to_string(),
            label: "Player value".to_string(),
            description: None,
            scope: SettingScope::AppPlayer,
            default: "default".to_string(),
            min_length: None,
            max_length: None,
        }],
    )
    .expect("fake settings schema");
    AppManifest::new("fake", &["APP1", "APP2"], "Fake App", settings)
        .with_icon_url("https://example.test/fake.png")
        .with_namespaces(&[FAKE_NS])
}

#[async_trait]
impl AppProvider for FakeApp {
    fn manifest(&self) -> AppManifest {
        fake_manifest()
    }

    async fn launch(
        &self,
        ctx: &AppContext,
        credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        if credentials.credentials.as_deref() == Some("fail") {
            return Err(LaunchError::new("no such user"));
        }
        *self.playback.lock().unwrap() = Some(ctx.playback_controller());
        *self.launched_setting.lock().unwrap() = ctx
            .settings
            .snapshot()
            .get(FAKE_SETTING)
            .expect("fake setting has string type");
        Ok(Arc::new(FakeSession {
            volumes: self.volumes.clone(),
            playback_updates: self.playback_updates.clone(),
            hold: self.hold.clone(),
            stopped: self.stopped.clone(),
            playback: self.playback.clone(),
            messages: AtomicUsize::new(0),
        }))
    }
}

const FAKE_NS: &str = "urn:x-cast:test.fake";

struct FakeSession {
    /// Each volume the app is called with, in order.
    volumes: mpsc::UnboundedSender<VolumeState>,
    /// Each playback update the app is called with, in order.
    playback_updates: mpsc::UnboundedSender<vibecast_sdk::PlaybackState>,
    /// An `APP_HOLD` message blocks the app's callback until this is notified.
    hold: Arc<tokio::sync::Notify>,
    /// Set once `on_stop` has finished.
    stopped: Arc<AtomicBool>,
    /// See [`FakeApp::playback`].
    playback: SharedPlayback,
    /// How many messages the app has handled.
    messages: AtomicUsize,
}

#[async_trait]
impl AppSession for FakeSession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        match request.media.content_id.as_str() {
            "fail" => return Err(MediaResolveError::content_unavailable("NO_CONTENT")),
            "fail-upstream" => {
                return Err(MediaResolveError::new(
                    MediaResolveCode::UpstreamFailure,
                    "UPSTREAM_503",
                ));
            }
            "fail-internal" => return Err(MediaResolveError::internal("BOOM")),
            // An app that hands the sender's URLs on unchecked.
            url if url.contains("://") => {
                let streams = vec![PlaybackStream::url(url, "video/mp4")];
                let mut media = PlaybackMedia::new("", streams, StreamType::Buffered);
                let metadata = request.media.metadata.clone().unwrap_or_default();
                media.images = metadata.images;
                media.artist = metadata.artist;
                media.album_name = metadata.album_name;
                media.start_time = request.current_time;
                return Ok(media);
            }
            _ => {}
        }
        if request.media.content_id == "blocks" {
            // Busy: a cancelled task still runs up to its next `.await`.
            self.hold.notify_one();
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        *self.playback.lock().unwrap() = Some(ctx.playback_controller());
        if request.media.content_id == "slow" {
            self.hold.notified().await;
        }
        assert_ne!(request.media.content_id, "panic", "a broken app");
        let mut media = PlaybackMedia::new(
            ctx.session_id.clone(),
            vec![PlaybackStream::url(
                "https://cdn.example/manifest.mpd",
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        if request.media.content_id == "stops-itself" {
            let (hold, controller) = (self.hold.clone(), ctx.playback_controller());
            tokio::spawn(async move {
                hold.notified().await;
                controller.stop_current().await;
            });
        }
        media.content_id =
            (request.media.content_id != "no-id").then(|| request.media.content_id.clone());
        media.title = Some("Fake Title".into());
        media.duration = Some(120.0);
        media.start_time = request.current_time;
        media.custom_data = request.media.custom_data.clone();
        if request.media.content_id == "messages" {
            media.title = Some(self.messages.load(Ordering::SeqCst).to_string());
        }
        if request.media.content_id == "connection" {
            media.title = Some(format!("{:?}", ctx.connection_id()));
        }
        Ok(media)
    }

    async fn on_playback_update(&self, ctx: &AppContext, state: vibecast_sdk::PlaybackState) {
        let seeks_late = state.content_id.as_deref() == Some("late-seek");
        let _ = self.playback_updates.send(state);
        if seeks_late {
            // E.g. a sponsor skip that looks its target up first.
            self.hold.notified().await;
            ctx.playback_controller().seek(55.0).await;
        }
    }

    async fn on_volume_update(&self, _ctx: &AppContext, volume: VolumeState) {
        let _ = self.volumes.send(volume);
    }

    async fn on_playback_rate_changed(&self, ctx: &AppContext, rate: f64) {
        let heard = serde_json::json!({"type": "RATE", "rate": rate});
        ctx.broadcast_custom(FAKE_NS, heard).await;
    }

    async fn on_message(
        &self,
        ctx: &AppContext,
        namespace: &str,
        data: &Value,
    ) -> vibecast_sdk::MessageDisposition {
        if namespace == FAKE_NS {
            match data.get("type").and_then(Value::as_str) {
                Some("PUSH_MEDIA") => {
                    let mut media = PlaybackMedia::new(
                        ctx.session_id.clone(),
                        vec![PlaybackStream::url(
                            "https://93.184.216.34/video.mp4",
                            "video/mp4",
                        )],
                        StreamType::Buffered,
                    );
                    media.title = Some("App-driven media".into());
                    media.start_time = 7.0;
                    ctx.playback_controller().load(media).await;
                }
                Some("APP_PLAY") => ctx.playback_controller().play().await,
                Some("APP_PAUSE") => ctx.playback_controller().pause().await,
                Some("APP_SEEK") => ctx.playback_controller().seek(33.0).await,
                Some("APP_TITLE") => {
                    let title = format!("Title {}", self.messages.load(Ordering::SeqCst));
                    ctx.playback_controller().update_title(title).await;
                }
                Some("APP_STOP") => ctx.playback_controller().stop().await,
                Some("APP_STOP_CURRENT") => ctx.playback_controller().stop_current().await,
                Some("APP_REPLACE_CURRENT") => {
                    ctx.playback_controller().replace_current(app_media()).await;
                }
                Some("APP_SET_VOLUME") => {
                    let level = data.get("level").and_then(Value::as_f64).unwrap_or(0.0);
                    let muted = data.get("muted").and_then(Value::as_bool).unwrap_or(false);
                    ctx.playback_controller().set_volume(level, muted).await;
                }
                // A slow callback, e.g. one waiting on the network.
                Some("APP_HOLD") => self.hold.notified().await,
                Some("APP_BROADCAST_OFTEN") => {
                    for index in 0..100 {
                        let message = serde_json::json!({"type": "OFTEN", "index": index});
                        let send = ctx.broadcast_custom(namespace, message);
                        let limit = std::time::Duration::from_millis(10);
                        let _ = tokio::time::timeout(limit, send).await;
                    }
                }
                Some("GET_CLOUD_ID") => {
                    let id = ctx.receiver.cloud_device_id.clone();
                    let reply = serde_json::json!({"type": "CLOUD_ID", "id": id});
                    ctx.send_custom(namespace, reply).await;
                }
                Some("APP_HOLD_THEN_BROADCAST") => {
                    self.hold.notified().await;
                    ctx.broadcast_custom(namespace, serde_json::json!({"type": "LATE"}))
                        .await;
                }
                message_type => {
                    ctx.send_custom(
                        namespace,
                        serde_json::json!({
                            "type": "PONG",
                            "echo": message_type,
                            "connection": ctx.connection_id(),
                        }),
                    )
                    .await;
                }
            }
            self.messages.fetch_add(1, Ordering::SeqCst);
            vibecast_sdk::MessageDisposition::Handled
        } else {
            vibecast_sdk::MessageDisposition::Unhandled
        }
    }

    async fn on_stop(&self, _ctx: &AppContext) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        self.stopped.store(true, Ordering::SeqCst);
    }
}

// -- harness ---------------------------------------------------------------

fn dummy_auth() -> AuthMaterial {
    AuthMaterial {
        bundle: CertificateBundle {
            peer_cert_pem: Vec::new(),
            peer_key_pem: Vec::new(),
            peer_cert_der: vec![1],
            device_cert_der: vec![1],
            intermediate_certs_der: Vec::new(),
            signature_sha1: Vec::new(),
            signature_sha256: Vec::new(),
            not_valid_before: 0,
            not_valid_after: i64::MAX,
            crl: None,
        },
        crl: None,
        signer: None,
    }
}

struct Harness {
    client: Framed<DuplexStream, CastCodec>,
    hub: DeviceHubHandle,
    player: Arc<FakePlayer>,
    proxy: Arc<FakeProxy>,
    launched_setting: Arc<Mutex<Option<String>>>,
    app_playback: SharedPlayback,
    app_volumes: mpsc::UnboundedReceiver<VolumeState>,
    app_playback_updates: mpsc::UnboundedReceiver<vibecast_sdk::PlaybackState>,
    app_hold: Arc<tokio::sync::Notify>,
    app_stopped: Arc<AtomicBool>,
}

fn attenuation_volume() -> Volume {
    Volume {
        level: 1.0,
        muted: false,
        control_type: Some("attenuation".into()),
        step_interval: Some(0.05),
    }
}

async fn setup() -> Harness {
    let catalog = SettingsCatalog::new(vec![fake_manifest().settings]).expect("settings catalog");
    let service = SettingsService::new(catalog, Arc::new(MemorySettingsPersistence::default()))
        .await
        .expect("settings service");
    let player_settings = service.player("player-1").expect("player settings");
    let revision = player_settings
        .reader("fake")
        .await
        .expect("fake settings reader")
        .snapshot()
        .revision();
    player_settings
        .compare_and_set_value(
            "fake",
            revision,
            FAKE_SETTING,
            "player override".to_string(),
        )
        .await
        .expect("player setting update");
    setup_with_player_settings(player_settings).await
}

async fn setup_with_player_settings(player_settings: PlayerSettings) -> Harness {
    setup_harness(
        PlayerCapabilities::default(),
        MediaPipeline::with_default_processors(),
        player_settings,
    )
    .await
}

async fn setup_harness(
    capabilities: PlayerCapabilities,
    pipeline: MediaPipeline,
    player_settings: PlayerSettings,
) -> Harness {
    let (server_end, client_end) = tokio::io::duplex(64 * 1024);
    let (events_tx, mut events_rx) = mpsc::channel::<ServerEvent>(32);
    tokio::spawn(run_connection(
        server_end,
        1,
        Arc::from("peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));

    let player = Arc::new(FakePlayer::default());
    let proxy = Arc::new(FakeProxy::default());
    let launched_setting = Arc::new(Mutex::new(None));
    let app_playback = SharedPlayback::default();
    let (volumes, app_volumes) = mpsc::unbounded_channel();
    let (playback_updates, app_playback_updates) = mpsc::unbounded_channel();
    let app_hold = Arc::new(tokio::sync::Notify::new());
    let app_stopped = Arc::new(AtomicBool::new(false));
    let hub = DeviceHub::new(HubConfig {
        identity: DeviceIdentity {
            cloud_device_id: "cloud-1".into(),
            ..DeviceIdentity::new("Living Room".into(), "Chromecast".into(), "dev-1".into())
        },
        registry: AppRegistry::new(vec![Arc::new(FakeApp {
            launched_setting: launched_setting.clone(),
            playback: app_playback.clone(),
            volumes,
            playback_updates,
            hold: app_hold.clone(),
            stopped: app_stopped.clone(),
        })])
        .expect("registry"),
        player: player.clone(),
        proxy: proxy.clone(),
        http: reqwest::Client::new(),
        data_dir: std::env::temp_dir().join("vibecast-core-tests"),
        volume: attenuation_volume(),
        user_agent: String::new(),
        cast_device_capabilities: String::new(),
        capabilities,
        pipeline,
        player_settings,
    });
    let hub_handle = hub.handle();
    {
        let hub_handle = hub_handle.clone();
        tokio::spawn(async move {
            while let Some(event) = events_rx.recv().await {
                if hub_handle.send_server_event(event).await.is_err() {
                    break;
                }
            }
        });
    }
    tokio::spawn(hub.run());

    Harness {
        client: Framed::new(client_end, CastCodec),
        hub: hub_handle,
        player,
        proxy,
        launched_setting,
        app_playback,
        app_volumes,
        app_playback_updates,
        app_hold,
        app_stopped,
    }
}

async fn send(
    client: &mut Framed<DuplexStream, CastCodec>,
    namespace: &str,
    dest: &str,
    json: &str,
) {
    client
        .send(message::build_string(
            "sender-1",
            dest,
            namespace,
            json.to_string(),
        ))
        .await
        .unwrap();
}

async fn next_json(client: &mut Framed<DuplexStream, CastCodec>) -> Value {
    let message = client.next().await.unwrap().unwrap();
    serde_json::from_str(message.payload_utf8.as_deref().unwrap()).unwrap()
}

async fn launch(client: &mut Framed<DuplexStream, CastCodec>) -> String {
    send(
        client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":1,"appId":"APP1"}"#,
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    let app = &status["status"]["applications"][0];
    assert_eq!(app["appId"], "APP1");
    assert_eq!(app["displayName"], "Fake App");
    assert_eq!(app["iconUrl"], "https://example.test/fake.png");
    assert_eq!(
        app["namespaces"],
        serde_json::json!([
            {"name": FAKE_NS},
            {"name": ns::MEDIA},
        ])
    );
    app["transportId"].as_str().unwrap().to_string()
}

// -- tests -----------------------------------------------------------------

#[tokio::test]
async fn launch_injects_player_scoped_settings() {
    let mut harness = setup().await;
    launch(&mut harness.client).await;

    assert_eq!(
        harness.launched_setting.lock().unwrap().as_deref(),
        Some("player override")
    );
}

#[tokio::test]
async fn unavailable_app_settings_return_launch_error() {
    let service = SettingsService::new(
        SettingsCatalog::default(),
        Arc::new(MemorySettingsPersistence::default()),
    )
    .await
    .expect("settings service");
    let player_settings = service.player("player-1").expect("player settings");
    let mut harness = setup_with_player_settings(player_settings).await;

    send(
        &mut harness.client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        &mut harness.client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":7,"appId":"APP1"}"#,
    )
    .await;

    let response = next_json(&mut harness.client).await;
    assert_eq!(response["type"], "LAUNCH_ERROR");
    assert_eq!(response["requestId"], 7);
}

#[tokio::test]
async fn launch_load_and_play_end_to_end() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;

    // Subscribe to the app transport; the hub replies with the current (empty) status.
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let connect_status = next_json(client).await;
    assert_eq!(connect_status["type"], "MEDIA_STATUS");
    assert_eq!(connect_status["status"], serde_json::json!([]));

    // LOAD -> IDLE/LOADING, then resolved LOADING, then BUFFERING.
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"abc","contentType":"video/mp4"}}"#,
    )
    .await;

    let loading = next_json(client).await;
    assert_eq!(loading["status"][0]["playerState"], "IDLE");
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );

    let resolved_loading = next_json(client).await;
    assert_eq!(
        resolved_loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );

    let buffering = next_json(client).await;
    assert_eq!(buffering["status"][0]["playerState"], "BUFFERING");
    // The DASH stream URL was rewritten to the manifest proxy.
    let content_url = buffering["status"][0]["media"]["contentUrl"]
        .as_str()
        .unwrap();
    assert!(content_url.contains("/manifest/"), "url = {content_url}");
    assert_eq!(
        buffering["status"][0]["media"]["metadata"]["title"],
        "Fake Title"
    );

    // PLAY -> PLAYING.
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"PLAY","requestId":3,"mediaSessionId":2}"#,
    )
    .await;
    let playing = next_json(client).await;
    assert_eq!(playing["status"][0]["playerState"], "PLAYING");
    assert_eq!(
        playing["status"][0]["supportedMediaCommands"],
        vibecast_messages::media_command::ACTIVE
    );

    // The player received Load then Play; the manifest proxy was registered.
    let commands = harness.player.commands();
    assert!(matches!(commands.first(), Some(PlayerCommand::Load { .. })));
    assert!(matches!(commands.last(), Some(PlayerCommand::Play { .. })));
    if let Some(PlayerCommand::Load { media, .. }) = commands.first() {
        assert!(media.streams[0].url.contains("/manifest/"));
    }
    assert!(harness
        .proxy
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.starts_with("+manifest:")));
}

#[tokio::test]
async fn load_failure_sends_load_failed() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":9,"media":{"contentId":"fail","contentType":"video/mp4"}}"#,
    )
    .await;

    // IDLE/LOADING broadcast, then LOAD_FAILED to the sender, then an ERROR status.
    let loading = next_json(client).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );

    let failed = next_json(client).await;
    assert_eq!(failed["type"], "LOAD_FAILED");
    assert_eq!(failed["requestId"], 9);
    assert_eq!(failed["reason"], "CONTENT_UNAVAILABLE");
    assert_eq!(failed["detailedErrorCode"], 905);

    let idle = next_json(client).await;
    assert_eq!(idle["type"], "MEDIA_STATUS");
    assert_eq!(idle["status"][0]["idleReason"], "ERROR");
}

#[tokio::test]
async fn the_player_gets_checked_artwork_and_music_metadata() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await;
    let load = serde_json::json!({
        "type": "LOAD",
        "requestId": 9,
        "currentTime": -5,
        "media": {
            "contentId": "https://93.184.216.34/a.mp4",
            "contentType": "video/mp4",
            "metadata": {
                "metadataType": 3,
                "artist": "Artist",
                "albumName": " ",
                "images": [
                    {"url": "smb://attacker/share/x.jpg"},
                    {"url": "https://93.184.216.34/cover.jpg"},
                ],
            },
        },
    });
    send(client, ns::MEDIA, &transport, &load.to_string()).await;
    let _loading = next_json(client).await;
    let _buffering = next_json(client).await;

    let player = harness.player.clone();
    wait_until(|| !player.commands().is_empty()).await;
    let commands = player.commands();
    let PlayerCommand::Load { media, .. } = &commands[0] else {
        panic!("expected a load, got {commands:?}");
    };
    assert_eq!(media.start_time, 0.0);
    assert_eq!(media.artist.as_deref(), Some("Artist"));
    assert_eq!(media.album_name, None);
    let images: Vec<_> = media.images.iter().map(|i| i.url.as_str()).collect();
    assert_eq!(images, ["https://93.184.216.34/cover.jpg"]);
}

#[tokio::test]
async fn load_failure_maps_detailed_error_code() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    for (request_id, content_id, expected_reason, expected_code) in [
        (10, "fail-upstream", "UPSTREAM_FAILURE", 103),
        (11, "fail-internal", "INTERNAL_ERROR", 999),
        (12, "http://127.0.0.1:8080/admin", "INVALID_REQUEST", 905),
    ] {
        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"LOAD","requestId":{request_id},"media":{{"contentId":"{content_id}","contentType":"video/mp4"}}}}"#
            ),
        )
        .await;

        let _loading = next_json(client).await;
        let failed = next_json(client).await;
        assert_eq!(failed["type"], "LOAD_FAILED");
        assert_eq!(failed["requestId"], request_id);
        assert_eq!(failed["reason"], expected_reason);
        assert_eq!(failed["detailedErrorCode"], expected_code);

        let idle = next_json(client).await;
        assert_eq!(idle["type"], "MEDIA_STATUS");
        assert_eq!(idle["status"][0]["idleReason"], "ERROR");
    }
}

#[tokio::test]
async fn primary_player_report_broadcasts_status() {
    let mut harness = setup().await;
    let transport = {
        let client = &mut harness.client;
        let transport = launch(client).await;
        send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
        let _ = next_json(client).await; // connect status
                                         // LOAD so there is media to report against, then drain its 3 statuses.
        send(
            client,
            ns::MEDIA,
            &transport,
            r#"{"type":"LOAD","requestId":2,"media":{"contentId":"abc"}}"#,
        )
        .await;
        for _ in 0..3 {
            let _ = next_json(client).await;
        }
        transport
    };

    // A player state report from the player bridge.
    harness
        .hub
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Playing,
            current_time: 33.5,
            duration: Some(120.0),
            idle_reason: None,
        })
        .await
        .unwrap();

    let status = next_json(&mut harness.client).await;
    assert_eq!(status["type"], "MEDIA_STATUS");
    assert_eq!(status["status"][0]["playerState"], "PLAYING");
    assert_eq!(status["status"][0]["currentTime"], 33.5);
}

#[tokio::test]
async fn receiver_status_lists_running_app() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    // A sender subscribing to the app transport marks the app sender-connected.
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"GET_STATUS","requestId":5}"#,
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], 5);
    assert_eq!(status["status"]["applications"][0]["appId"], "APP1");
    assert_eq!(status["status"]["applications"][0]["senderConnected"], true);
}

#[tokio::test]
async fn relaunching_running_app_joins_existing_session() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;

    // A restarted sender re-sends LAUNCH for the running app: it must rejoin
    // the same session rather than tear it down.
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":2,"appId":"APP1"}"#,
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], 2);
    let apps = status["status"]["applications"].as_array().unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0]["transportId"], transport.as_str());

    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status
    send(client, FAKE_NS, &transport, r#"{"type":"PING"}"#).await;
    assert_eq!(next_json(client).await["type"], "PONG");
}

#[tokio::test]
async fn custom_namespace_message_is_handled_and_replies() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    // A message on the app's custom namespace reaches on_message, which replies
    // to the sender via ctx.send_custom.
    send(client, FAKE_NS, &transport, r#"{"type":"PING"}"#).await;
    let reply = next_json(client).await;
    assert_eq!(reply["type"], "PONG");
    assert_eq!(reply["echo"], "PING");
}

/// A load must see what the sender told the app before it.
#[tokio::test]
async fn a_load_waits_until_the_app_has_handled_earlier_messages() {
    let mut h = setup().await;
    let transport = launch(&mut h.client).await;
    let connect = r#"{"type":"CONNECT"}"#;
    send(&mut h.client, ns::CONNECTION, &transport, connect).await;
    send(&mut h.client, FAKE_NS, &transport, r#"{"type":"APP_HOLD"}"#).await;
    let load = r#"{"type":"LOAD","requestId":3,"media":{"contentId":"messages"}}"#;
    send(&mut h.client, ns::MEDIA, &transport, load).await;
    // Time for the load to be resolved too early.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    h.app_hold.notify_one();
    loop {
        let status = next_json(&mut h.client).await;
        let title = &status["status"][0]["media"]["metadata"]["title"];
        if title.is_string() {
            assert_eq!(*title, "1");
            break;
        }
    }
}

/// A message handler that hangs must not keep the sender from playing.
#[tokio::test]
async fn a_load_stops_waiting_for_a_stuck_message() {
    let mut h = setup().await;
    let transport = launch(&mut h.client).await;
    let connect = r#"{"type":"CONNECT"}"#;
    send(&mut h.client, ns::CONNECTION, &transport, connect).await;
    send(&mut h.client, FAKE_NS, &transport, r#"{"type":"APP_HOLD"}"#).await;
    let load = r#"{"type":"LOAD","requestId":3,"media":{"contentId":"messages"}}"#;
    send(&mut h.client, ns::MEDIA, &transport, load).await;
    let loaded = async {
        loop {
            let status = next_json(&mut h.client).await;
            let title = &status["status"][0]["media"]["metadata"]["title"];
            if title.is_string() {
                break title.clone();
            }
        }
    };
    let title = tokio::time::timeout(std::time::Duration::from_secs(10), loaded)
        .await
        .expect("the load must go on without the handler");
    assert_eq!(title, "0");
}

/// Apps tell senders apart by the connection their message or load came from.
#[tokio::test]
async fn apps_learn_the_connection_of_messages_and_loads() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status
    send(client, FAKE_NS, &transport, r#"{"type":"PING"}"#).await;
    let connection = next_json(client).await["connection"].as_u64();
    assert!(connection.is_some());

    let load = r#"{"type":"LOAD","requestId":3,"media":{"contentId":"connection"}}"#;
    send(client, ns::MEDIA, &transport, load).await;
    loop {
        let status = next_json(client).await;
        let title = &status["status"][0]["media"]["metadata"]["title"];
        if title.is_string() {
            assert_eq!(*title, format!("{connection:?}"));
            break;
        }
    }
}

#[tokio::test]
async fn app_driven_playback_uses_canonical_media_path() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await;

    send(client, FAKE_NS, &transport, r#"{"type":"PUSH_MEDIA"}"#).await;
    let loading = next_json(client).await;
    let buffering = next_json(client).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );
    assert_eq!(loading["status"][0]["mediaSessionId"], 2);
    assert_eq!(buffering["status"][0]["playerState"], "BUFFERING");
    assert_eq!(buffering["status"][0]["currentTime"], 7.0);

    send(client, FAKE_NS, &transport, r#"{"type":"APP_PAUSE"}"#).await;
    assert_eq!(
        next_json(client).await["status"][0]["playerState"],
        "PAUSED"
    );
    send(client, FAKE_NS, &transport, r#"{"type":"APP_SEEK"}"#).await;
    assert_eq!(next_json(client).await["status"][0]["currentTime"], 33.0);
    send(client, FAKE_NS, &transport, r#"{"type":"APP_PLAY"}"#).await;
    assert_eq!(
        next_json(client).await["status"][0]["playerState"],
        "PLAYING"
    );
    send(client, FAKE_NS, &transport, r#"{"type":"APP_STOP"}"#).await;
    let stopped = next_json(client).await;
    assert_eq!(stopped["status"][0]["playerState"], "IDLE");
    assert_eq!(stopped["status"][0]["idleReason"], "CANCELLED");

    let commands = harness.player.commands();
    assert!(matches!(commands[0], PlayerCommand::Load { .. }));
    assert!(matches!(commands[1], PlayerCommand::Pause { .. }));
    assert!(matches!(
        commands[2],
        PlayerCommand::Seek { position: 33.0, .. }
    ));
    assert!(matches!(commands[3], PlayerCommand::Play { .. }));
    assert!(matches!(commands[4], PlayerCommand::Stop { .. }));
}

#[tokio::test]
async fn app_set_volume_updates_device_volume_and_clamps() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;

    // Normal app-driven volume update broadcasts RECEIVER_STATUS + MEDIA_STATUS
    // and forwards PlayerCommand::Volume.
    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"APP_SET_VOLUME","level":0.35,"muted":true}"#,
    )
    .await;
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["requestId"], 0);
    assert_eq!(receiver["status"]["volume"]["level"], 0.35);
    assert_eq!(receiver["status"]["volume"]["muted"], true);
    assert_eq!(receiver["status"]["volume"]["controlType"], "attenuation");
    assert_eq!(receiver["status"]["volume"]["stepInterval"], 0.05);
    let media = next_json(&mut harness.client).await;
    assert_eq!(media["type"], "MEDIA_STATUS");
    assert_eq!(media["status"][0]["volume"]["level"], 0.35);
    assert_eq!(media["status"][0]["volume"]["muted"], true);

    hub_barrier(&mut harness.client, 10).await;
    assert_eq!(
        volume_commands(&harness.player),
        vec![(transport.clone(), 0.35, true)]
    );

    // Out-of-range values clamp to 0.0..=1.0.
    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"APP_SET_VOLUME","level":1.8,"muted":false}"#,
    )
    .await;
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["status"]["volume"]["level"], 1.0);
    assert_eq!(receiver["status"]["volume"]["muted"], false);
    let media = next_json(&mut harness.client).await;
    assert_eq!(media["status"][0]["volume"]["level"], 1.0);

    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"APP_SET_VOLUME","level":-0.4,"muted":false}"#,
    )
    .await;
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["status"]["volume"]["level"], 0.0);
    let media = next_json(&mut harness.client).await;
    assert_eq!(media["status"][0]["volume"]["level"], 0.0);

    hub_barrier(&mut harness.client, 11).await;
    assert_eq!(
        volume_commands(&harness.player),
        vec![
            (transport.clone(), 0.35, true),
            (transport.clone(), 1.0, false),
            (transport.clone(), 0.0, false),
        ]
    );
}

#[tokio::test]
async fn app_set_volume_ignores_non_finite_level() {
    struct CaptureController {
        controller: Arc<tokio::sync::Mutex<Option<Arc<dyn vibecast_sdk::PlaybackController>>>>,
    }

    #[async_trait]
    impl AppProvider for CaptureController {
        fn manifest(&self) -> AppManifest {
            fake_manifest()
        }

        async fn launch(
            &self,
            ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            *self.controller.lock().await = Some(ctx.playback_controller());
            Ok(Arc::new(FakeSession {
                volumes: mpsc::unbounded_channel().0,
                playback_updates: mpsc::unbounded_channel().0,
                hold: Arc::new(tokio::sync::Notify::new()),
                stopped: Arc::default(),
                playback: SharedPlayback::default(),
                messages: AtomicUsize::new(0),
            }))
        }
    }

    let controller_slot = Arc::new(tokio::sync::Mutex::new(None));
    let (server_end, client_end) = tokio::io::duplex(64 * 1024);
    let (events_tx, mut events_rx) = mpsc::channel::<ServerEvent>(32);
    tokio::spawn(run_connection(
        server_end,
        1,
        Arc::from("peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let player = Arc::new(FakePlayer::default());
    let catalog = SettingsCatalog::new(vec![fake_manifest().settings]).expect("settings catalog");
    let service = SettingsService::new(catalog, Arc::new(MemorySettingsPersistence::default()))
        .await
        .expect("settings service");
    let player_settings = service.player("player-1").expect("player settings");
    let hub = DeviceHub::new(HubConfig {
        identity: DeviceIdentity::new("Living Room".into(), "Chromecast".into(), "dev-1".into()),
        registry: AppRegistry::new(vec![Arc::new(CaptureController {
            controller: controller_slot.clone(),
        })])
        .expect("registry"),
        player: player.clone(),
        proxy: Arc::new(FakeProxy::default()),
        http: reqwest::Client::new(),
        data_dir: std::env::temp_dir().join("vibecast-core-tests"),
        volume: attenuation_volume(),
        user_agent: String::new(),
        cast_device_capabilities: String::new(),
        capabilities: PlayerCapabilities::default(),
        pipeline: MediaPipeline::with_default_processors(),
        player_settings,
    });
    let hub_handle = hub.handle();
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if hub_handle.send_server_event(event).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(hub.run());

    let mut client = Framed::new(client_end, CastCodec);
    let _transport = launch_and_load(&mut client).await;
    let controller = controller_slot
        .lock()
        .await
        .clone()
        .expect("controller captured");

    controller.set_volume(f64::NAN, true).await;
    controller.set_volume(f64::INFINITY, true).await;
    controller.set_volume(f64::NEG_INFINITY, true).await;

    let status = hub_barrier(&mut client, 20).await;
    assert_eq!(status["status"]["volume"]["level"], 1.0);
    assert_eq!(status["status"]["volume"]["muted"], false);
    assert!(volume_commands(&player).is_empty());
}

#[tokio::test]
async fn app_set_volume_before_load_updates_receiver_without_commanding_player() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;

    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"APP_SET_VOLUME","level":0.4,"muted":false}"#,
    )
    .await;
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["status"]["volume"]["level"], 0.4);
    assert_eq!(receiver["status"]["volume"]["muted"], false);

    hub_barrier(&mut harness.client, 21).await;
    assert!(volume_commands(&harness.player).is_empty());

    // Phase 1 of LOAD: current_media is already Some while resolve_media is in
    // flight, but the player has no media yet, so PlayerCommand::Volume must
    // still not be sent.
    send(
        &mut harness.client,
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut harness.client).await; // connect status
    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":22,"media":{"contentId":"slow"}}"#,
    )
    .await;
    let loading = next_json(&mut harness.client).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );
    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"APP_SET_VOLUME","level":0.6,"muted":false}"#,
    )
    .await;
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["status"]["volume"]["level"], 0.6);
    let media = next_json(&mut harness.client).await;
    assert_eq!(media["type"], "MEDIA_STATUS");
    assert_eq!(media["status"][0]["volume"]["level"], 0.6);
    // The volume status still shows the load, and so does an explicit query.
    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"GET_STATUS","requestId":24}"#,
    )
    .await;
    for status in [media, next_json(&mut harness.client).await] {
        let status = &status["status"][0];
        assert_eq!(status["extendedStatus"]["playerState"], "LOADING");
        assert_eq!(status["media"]["contentId"], "slow");
    }
    hub_barrier(&mut harness.client, 23).await;
    assert!(volume_commands(&harness.player).is_empty());
    harness.app_hold.notify_one();
}

/// An app session whose `resolve_license` reverses the challenge instead of
/// forwarding (proving the override is used, no network involved).
struct LicenseSession;

#[async_trait]
impl AppSession for LicenseSession {
    async fn resolve_media(
        &self,
        _ctx: &AppContext,
        _request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        Err(MediaResolveError::internal("UNUSED"))
    }

    async fn resolve_license(
        &self,
        _ctx: &AppContext,
        request: vibecast_sdk::LicenseRequest,
        _route: vibecast_sdk::LicenseRoute,
        _forward: &dyn vibecast_sdk::LicenseForwarder,
    ) -> vibecast_sdk::LicenseResponse {
        let mut body = request.body;
        body.reverse();
        vibecast_sdk::LicenseResponse {
            body,
            content_type: "application/xprotobuf".into(),
            status: 200,
        }
    }
}

#[tokio::test]
async fn app_resolve_license_override_is_used() {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use vibecast_player_api::{LicenseHandler, LicenseRequest as WireLicenseRequest, RouteId};

    use crate::proxy::{LicenseRoute, SessionProxy};

    let app: Arc<dyn AppSession> = Arc::new(LicenseSession);
    let ctx = AppContext::new(
        "s",
        "s",
        "APP1",
        reqwest::Client::new(),
        ReceiverContext::new("Living Room", "Chromecast", "dev-1", PathBuf::from("/tmp")),
        Arc::new(vibecast_sdk::NoopSenderChannel),
    );
    let license_routes = HashMap::from([(
        RouteId::license(0),
        LicenseRoute {
            system: vibecast_sdk::DrmSystem::ClearKey,
            upstream_url: "https://unused.example/license".into(),
            headers: http::HeaderMap::new(),
        },
    )]);
    let proxy = SessionProxy::for_test_without_loopback(app, ctx, HashMap::new(), license_routes);

    let request = WireLicenseRequest {
        session_id: "s".into(),
        body: b"abc".to_vec(),
        content_type: "application/octet-stream".into(),
        route_id: Some(RouteId::license(0)),
        headers: http::HeaderMap::new(),
    };
    let response = proxy.handle_license(request).await.unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"cba");
    assert_eq!(response.content_type, "application/xprotobuf");
}

#[tokio::test]
async fn platform_get_device_info() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    send(
        client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        client,
        ns::DISCOVERY,
        "receiver-0",
        r#"{"type":"GET_DEVICE_INFO","requestId":3}"#,
    )
    .await;
    let reply = next_json(client).await;
    assert_eq!(reply["type"], "DEVICE_INFO");
    assert_eq!(reply["friendlyName"], "Living Room");
    assert_eq!(reply["deviceId"], "dev1");
}

#[tokio::test]
async fn a_message_to_every_endpoint_gets_no_close() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    send(
        client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(client, FAKE_NS, "*", r#"{"type":"PING"}"#).await;
    send(client, FAKE_NS, "gone", r#"{"type":"PING"}"#).await;
    let reply = client.next().await.unwrap().unwrap();
    assert_eq!(
        reply.source_id, "gone",
        "only the unknown transport is closed"
    );
}

/// The LOADING status repeats the media, but must fit into one message. It and the
/// BUFFERING status that follows at once must fit into the queue of the connection,
/// however many senders share it.
#[tokio::test]
async fn a_load_with_large_custom_data_reaches_every_sender_of_the_connection() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    for sender in ["sender-1", "b", "c", "d", "e", "f", "g"] {
        let connect = r#"{"type":"CONNECT"}"#.to_string();
        let connect = message::build_string(sender, &transport, ns::CONNECTION, connect);
        client.send(connect).await.unwrap();
        assert_eq!(next_json(client).await["type"], "MEDIA_STATUS");
    }

    let load = serde_json::json!({"type": "LOAD", "requestId": 2, "media": {
        "contentId": "abc",
        "contentType": "video/mp4",
        "customData": "x".repeat(40 * 1024),
    }});
    send(client, ns::MEDIA, &transport, &load.to_string()).await;
    // The app repeats the data in the media that it resolves.
    let mut to = Vec::new();
    loop {
        let message = client.next().await.unwrap().unwrap();
        let json: Value = serde_json::from_str(message.payload_utf8.as_deref().unwrap()).unwrap();
        let status = &json["status"][0];
        if status["playerState"] == "BUFFERING" {
            break;
        }
        assert_eq!(status["extendedStatus"]["playerState"], "LOADING");
        if status["media"]["customData"].is_string() {
            to.push(message.destination_id);
        }
    }
    assert_eq!(to, ["sender-1", "*"]);
}

#[tokio::test]
async fn platform_setup_returns_eureka_info() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    send(
        client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        client,
        ns::SETUP,
        "receiver-0",
        r#"{"type":"eureka_info","requestId":8}"#,
    )
    .await;
    let reply = next_json(client).await;
    assert_eq!(reply["type"], "eureka_info");
    assert_eq!(reply["response_code"], 200);
    assert_eq!(reply["data"]["device_info"]["ssdp_udn"], "dev-1");
}

#[tokio::test]
async fn platform_app_availability_reports_registered_apps_only() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    send(
        client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"GET_APP_AVAILABILITY","requestId":4,"appId":["APP1","UNKNOWN1"]}"#,
    )
    .await;
    let reply = next_json(client).await;
    assert_eq!(reply["type"], "GET_APP_AVAILABILITY");
    assert_eq!(reply["availability"]["APP1"], "APP_AVAILABLE");
    assert_eq!(reply["availability"]["UNKNOWN1"], "APP_UNAVAILABLE");
}

#[tokio::test]
async fn platform_set_volume_broadcasts_receiver_status() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    send(
        client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":6,"volume":{"level":0.5}}"#,
    )
    .await;
    let reply = next_json(client).await;
    assert_eq!(reply["type"], "RECEIVER_STATUS");
    assert_eq!(reply["status"]["volume"]["level"], 0.5);
    // muted was omitted, so it stays at its prior value.
    assert_eq!(reply["status"]["volume"]["muted"], false);
}

/// Launch, subscribe to the app transport and LOAD media, draining every
/// status those steps broadcast.
///
/// The app channel uses its own sender id, as some senders do; others use one
/// id for both.
async fn launch_and_load(client: &mut Framed<DuplexStream, CastCodec>) -> String {
    let transport = launch(client).await;
    client
        .send(message::build_string(
            "sender-app",
            &transport,
            ns::CONNECTION,
            r#"{"type":"CONNECT"}"#.to_string(),
        ))
        .await
        .unwrap();
    let _ = next_json(client).await; // connect status
    send_as(
        client,
        "sender-app",
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"abc"}}"#,
    )
    .await;
    for _ in 0..3 {
        let _ = next_json(client).await;
    }
    transport
}

/// Round-trip a GET_STATUS so every earlier hub event has been processed.
async fn hub_barrier(client: &mut Framed<DuplexStream, CastCodec>, request_id: i64) -> Value {
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        &format!(r#"{{"type":"GET_STATUS","requestId":{request_id}}}"#),
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], request_id);
    status
}

/// Like [`hub_barrier`], with the current media status.
async fn media_barrier(
    client: &mut Framed<DuplexStream, CastCodec>,
    transport: &str,
    request_id: i64,
) -> Value {
    let request = format!(r#"{{"type":"GET_STATUS","requestId":{request_id}}}"#);
    send(client, ns::MEDIA, transport, &request).await;
    let status = next_json(client).await;
    assert_eq!(status["requestId"], request_id);
    status
}

fn volume_commands(player: &FakePlayer) -> Vec<(String, f64, bool)> {
    player
        .commands()
        .into_iter()
        .filter_map(|command| match command {
            PlayerCommand::Volume {
                session_id,
                level,
                muted,
            } => Some((session_id, level, muted)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn receiver_set_volume_reaches_player_and_media_status() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch_and_load(client).await;
    // The player reports its starting level (here equal to the hub's).
    report_volume(&harness, &transport, 1.0).await;
    let client = &mut harness.client;

    // Phone hardware volume keys send a receiver-namespace SET_VOLUME.
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":6,"volume":{"level":0.3}}"#,
    )
    .await;
    let receiver = next_json(client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["requestId"], 6);
    assert_eq!(receiver["status"]["volume"]["level"], 0.3);
    let media = next_json(client).await;
    assert_eq!(media["type"], "MEDIA_STATUS");
    assert_eq!(media["status"][0]["volume"]["level"], 0.3);

    hub_barrier(client, 7).await;
    assert_eq!(
        volume_commands(&harness.player),
        vec![(transport, 0.3, false)]
    );
}

async fn next_app_volume(harness: &mut Harness) -> VolumeState {
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        harness.app_volumes.recv(),
    )
    .await
    .expect("app volume update")
    .expect("app volume channel open")
}

// Paused time passes only once every task is idle, so a wait proves silence.
#[tokio::test(start_paused = true)]
async fn app_hears_the_device_volume_once_the_player_reports_it() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let at = |level: f64, muted: bool| VolumeState { level, muted };
    let nothing_heard = |harness: &mut Harness, why: &str| {
        assert!(harness.app_volumes.try_recv().is_err(), "{why}");
    };
    // The configured default is not the output's level: the app hears
    // nothing at launch, nor a sender level that never reached the output.
    send(
        &mut harness.client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":2,"volume":{"level":0.95}}"#,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    nothing_heard(
        &mut harness,
        "a level before any player report reached the app",
    );

    // The player's real level (e.g. read back from a Sonos).
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some(transport),
            level: 0.42,
            muted: false,
        })
        .await
        .unwrap();
    assert_eq!(next_app_volume(&mut harness).await, at(0.42, false));

    // Phone volume keys or the volume slider.
    send(
        &mut harness.client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":2,"volume":{"level":0.3}}"#,
    )
    .await;
    assert_eq!(next_app_volume(&mut harness).await, at(0.3, false));

    // Re-sending the same level is not a change; the app next hears the mute.
    send(
        &mut harness.client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":3,"volume":{"level":0.3}}"#,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    nothing_heard(&mut harness, "an unchanged level reached the app");
    send(
        &mut harness.client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":4,"volume":{"muted":true}}"#,
    )
    .await;
    assert_eq!(next_app_volume(&mut harness).await, at(0.3, true));
}

// Paused time passes only once every task is idle, so a wait proves silence.
#[tokio::test(start_paused = true)]
async fn app_hears_only_levels_that_reach_the_output() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some(transport.clone()),
            level: 0.42,
            muted: false,
        })
        .await
        .unwrap();
    assert_eq!(next_app_volume(&mut harness).await.level, 0.42);

    // A relaunched app hears the output's level at launch.
    let client = &mut harness.client;
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        &format!(r#"{{"type":"STOP","requestId":19,"sessionId":"{transport}"}}"#),
    )
    .await;
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":20,"appId":"APP1"}"#,
    )
    .await;
    assert_eq!(next_app_volume(&mut harness).await.level, 0.42);

    // With no media, volume keys change the device volume senders see, but
    // the output never gets it, so the app does not hear it.
    let client = &mut harness.client;
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":21,"volume":{"level":0.9}}"#,
    )
    .await;
    loop {
        let status = next_json(client).await;
        if status["type"] == "RECEIVER_STATUS" && status["requestId"] == 21 {
            assert_eq!(status["status"]["volume"]["level"], 0.9);
            break;
        }
    }
    assert!(volume_commands(&harness.player).is_empty());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let heard = harness.app_volumes.try_recv();
    assert!(heard.is_err(), "a level the output never got: {heard:?}");
}

#[tokio::test]
async fn a_first_player_report_at_the_default_level_still_reaches_the_app() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;
    // The output happens to sit at the configured default: no change, but
    // it is the first real level the app hears.
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some(transport),
            level: 1.0,
            muted: false,
        })
        .await
        .unwrap();
    assert_eq!(
        next_app_volume(&mut harness).await,
        VolumeState {
            level: 1.0,
            muted: false
        }
    );
}

// Paused time passes only once every task is idle, so a wait proves silence.
#[tokio::test(start_paused = true)]
async fn app_hears_a_volume_sent_to_an_output_that_never_reports_it() {
    // The fake player never reports its volume.
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_VOLUME","requestId":8,"mediaSessionId":2,"volume":{"level":0.3}}"#,
    )
    .await;
    // The output was set to 0.3, so that is its level.
    assert_eq!(
        next_app_volume(&mut harness).await,
        VolumeState {
            level: 0.3,
            muted: false
        }
    );
    // A report that predates the command is held until the settle ends.
    let _ = next_json(&mut harness.client).await; // RECEIVER_STATUS
    let _ = next_json(&mut harness.client).await; // MEDIA_STATUS
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some(transport),
            level: 0.6,
            muted: false,
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let early = harness.app_volumes.try_recv();
    assert!(early.is_err(), "a held report reached the app: {early:?}");
}

#[tokio::test]
async fn volume_burst_while_the_app_is_busy_never_stalls_the_hub() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some(transport.clone()),
            level: 1.0,
            muted: false,
        })
        .await
        .unwrap();
    assert_eq!(next_app_volume(&mut harness).await.level, 1.0);
    let client = &mut harness.client;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    // The app is stuck in a slow callback while a sender drags the volume
    // slider: 40 changes, which must collapse to the latest level.
    send(client, FAKE_NS, &transport, r#"{"type":"APP_HOLD"}"#).await;
    send(
        client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    for step in 1..=40 {
        let level = f64::from(step) / 100.0;
        send(
            client,
            ns::RECEIVER,
            "receiver-0",
            &format!(r#"{{"type":"SET_VOLUME","requestId":{step},"volume":{{"level":{level}}}}}"#),
        )
        .await;
        // The hub keeps answering every change.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let status = next_json(client).await;
                if status["type"] == "RECEIVER_STATUS" && status["requestId"] == step {
                    assert_eq!(status["status"]["volume"]["level"], level);
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("hub stalled at step {step}"));
    }

    // Once the callback returns, the app catches up to the latest level.
    harness.app_hold.notify_one();
    loop {
        if next_app_volume(&mut harness).await.level == 0.4 {
            break;
        }
    }
}

#[tokio::test]
async fn media_set_volume_updates_receiver_status() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch_and_load(client).await;

    send_as(
        client,
        "sender-app",
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_VOLUME","requestId":8,"mediaSessionId":2,"volume":{"muted":true}}"#,
    )
    .await;
    let receiver = next_json(client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["status"]["volume"]["muted"], true);
    let media = next_json(client).await;
    assert_eq!(media["type"], "MEDIA_STATUS");
    assert_eq!(media["requestId"], 8);
    assert_eq!(media["status"][0]["volume"]["muted"], true);

    let status = hub_barrier(client, 9).await;
    assert_eq!(status["status"]["volume"]["muted"], true);
    assert_eq!(
        volume_commands(&harness.player),
        vec![(transport, 1.0, true)]
    );
}

#[tokio::test]
async fn player_volume_report_updates_senders_without_echoing_to_player() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;

    // The output's real volume (e.g. read back from a Sonos) differs from the
    // configured initial volume.
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some(transport.clone()),
            level: 0.42,
            muted: false,
        })
        .await
        .unwrap();
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["requestId"], 0);
    assert_eq!(receiver["status"]["volume"]["level"], 0.42);
    // Other volume fields (control type) are preserved.
    assert_eq!(receiver["status"]["volume"]["controlType"], "attenuation");
    let media = next_json(&mut harness.client).await;
    assert_eq!(media["type"], "MEDIA_STATUS");
    assert_eq!(media["status"][0]["volume"]["level"], 0.42);

    // Repeating the same level is an echo: nothing is broadcast, so the next
    // message is the barrier's own reply.
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some(transport),
            level: 0.42,
            muted: false,
        })
        .await
        .unwrap();
    let status = hub_barrier(&mut harness.client, 11).await;
    assert_eq!(status["status"]["volume"]["level"], 0.42);
    // A report is never bounced back to the player as a command.
    assert!(volume_commands(&harness.player).is_empty());
}

/// Real senders (e.g. YouTube Music) use one sender id for both receiver-0
/// and the app transport. Joining the app must not drop the receiver-0
/// subscription, or the sender never hears the output's volume.
#[tokio::test]
async fn a_sender_joined_to_the_app_with_its_receiver_id_still_hears_receiver_status() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;
    send(
        &mut harness.client,
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut harness.client).await; // connect status
    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"abc"}}"#,
    )
    .await;
    for _ in 0..3 {
        let _ = next_json(&mut harness.client).await;
    }

    report_volume(&harness, &transport, 0.42).await;
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["status"]["volume"]["level"], 0.42);
    let media = next_json(&mut harness.client).await;
    assert_eq!(media["type"], "MEDIA_STATUS");
    assert_eq!(media["status"][0]["volume"]["level"], 0.42);

    // Leaving the app keeps the receiver-0 subscription.
    send(
        &mut harness.client,
        ns::CONNECTION,
        &transport,
        r#"{"type":"CLOSE"}"#,
    )
    .await;
    report_volume(&harness, &transport, 0.3).await;
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["status"]["volume"]["level"], 0.3);
}

#[tokio::test]
async fn device_volume_report_before_launch_seeds_receiver_status_and_app_volume() {
    let mut harness = setup().await;
    // Connect the sender on receiver-0 before any app launches and wait until
    // the hub has processed CONNECT before sending the player report directly.
    send(
        &mut harness.client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let initial = hub_barrier(&mut harness.client, 99).await;
    assert_eq!(initial["status"]["volume"]["level"], 1.0);

    // A connect-time read from an audio sink reports the real output level
    // with no session yet.
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: None,
            level: 0.25,
            muted: false,
        })
        .await
        .unwrap();
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["requestId"], 0);
    assert_eq!(receiver["status"]["volume"]["level"], 0.25);
    assert_eq!(receiver["status"]["volume"]["controlType"], "attenuation");

    // Launching an app immediately tells it the real output volume before any LOAD.
    send(
        &mut harness.client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":1,"appId":"APP1"}"#,
    )
    .await;
    let status = next_json(&mut harness.client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["status"]["volume"]["level"], 0.25);
    assert_eq!(
        next_app_volume(&mut harness).await,
        VolumeState {
            level: 0.25,
            muted: false,
        }
    );

    // Receiver SET_VOLUME before LOAD still does not forward to the player.
    send(
        &mut harness.client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":2,"volume":{"level":0.3}}"#,
    )
    .await;
    let _ = next_json(&mut harness.client).await;
    hub_barrier(&mut harness.client, 3).await;
    assert!(volume_commands(&harness.player).is_empty());
}

#[tokio::test]
async fn device_volume_report_at_default_level_before_launch_still_reaches_app() {
    let mut harness = setup().await;
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: None,
            level: 1.0,
            muted: false,
        })
        .await
        .unwrap();
    launch(&mut harness.client).await;
    assert_eq!(
        next_app_volume(&mut harness).await,
        VolumeState {
            level: 1.0,
            muted: false,
        }
    );
}

#[tokio::test]
async fn player_volume_report_for_unknown_session_is_ignored() {
    let mut harness = setup().await;
    launch_and_load(&mut harness.client).await;
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some("not-a-session".into()),
            level: 0.1,
            muted: true,
        })
        .await
        .unwrap();
    let status = hub_barrier(&mut harness.client, 12).await;
    assert_eq!(status["status"]["volume"]["level"], 1.0);
    assert_eq!(status["status"]["volume"]["muted"], false);
}

#[tokio::test]
async fn receiver_set_volume_before_load_is_not_sent_to_player() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    launch(client).await;

    // Until a LOAD the hub only knows the configured default (1.0), not the
    // output's real level, so a volume-key press must not drive the output
    // to a level derived from it.
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":6,"volume":{"level":0.95}}"#,
    )
    .await;
    let receiver = next_json(client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["status"]["volume"]["level"], 0.95);

    hub_barrier(client, 7).await;
    assert!(volume_commands(&harness.player).is_empty());
}

#[tokio::test]
async fn receiver_set_volume_waits_for_player_volume_report() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;

    // A player that never reports its volume (here at 30%): the hub's
    // level is still the configured default, so a volume-key step computed
    // from it must not reach the output.
    set_receiver_volume(&mut harness.client, 0.95).await;
    hub_barrier(&mut harness.client, 7).await;
    assert!(volume_commands(&harness.player).is_empty());

    // Once the player has reported its level, volume keys drive it.
    report_volume(&harness, &transport, 0.3).await;
    assert_eq!(
        next_json(&mut harness.client).await["type"],
        "RECEIVER_STATUS"
    );
    assert_eq!(next_json(&mut harness.client).await["type"], "MEDIA_STATUS");
    set_receiver_volume(&mut harness.client, 0.25).await;
    hub_barrier(&mut harness.client, 8).await;
    assert_eq!(
        volume_commands(&harness.player),
        vec![(transport, 0.25, false)]
    );
}

/// Send a receiver SET_VOLUME and drain the RECEIVER_STATUS and MEDIA_STATUS
/// it broadcasts.
async fn set_receiver_volume(client: &mut Framed<DuplexStream, CastCodec>, level: f64) {
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        &format!(r#"{{"type":"SET_VOLUME","requestId":6,"volume":{{"level":{level}}}}}"#),
    )
    .await;
    assert_eq!(next_json(client).await["type"], "RECEIVER_STATUS");
    assert_eq!(next_json(client).await["type"], "MEDIA_STATUS");
}

async fn report_volume(harness: &Harness, session_id: &str, level: f64) {
    harness
        .hub
        .send_player_report(PlayerReport::Volume {
            session_id: Some(session_id.to_string()),
            level,
            muted: false,
        })
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn stale_volume_report_after_set_volume_does_not_bounce_senders() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    report_volume(&harness, &transport, 1.0).await;
    set_receiver_volume(&mut harness.client, 0.8).await;

    // A read-back of the old level that was in flight when the command went
    // out, then the player's confirmation of the command.
    report_volume(&harness, &transport, 0.4).await;
    report_volume(&harness, &transport, 0.8).await;
    // Nothing is broadcast: the barrier's reply is the next message.
    let status = hub_barrier(&mut harness.client, 10).await;
    assert_eq!(status["status"]["volume"]["level"], 0.8);

    // The stale level is not applied when the settle window ends either.
    tokio::time::sleep(crate::hub::VOLUME_SETTLE + std::time::Duration::from_secs(1)).await;
    let status = hub_barrier(&mut harness.client, 11).await;
    assert_eq!(status["status"]["volume"]["level"], 0.8);
}

#[tokio::test(start_paused = true)]
async fn unconfirmed_volume_command_takes_reported_level_after_settle() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    report_volume(&harness, &transport, 1.0).await;
    set_receiver_volume(&mut harness.client, 0.8).await;

    // The write failed: the player keeps reporting its real level.
    report_volume(&harness, &transport, 0.5).await;
    let status = hub_barrier(&mut harness.client, 10).await;
    assert_eq!(status["status"]["volume"]["level"], 0.8);

    tokio::time::sleep(crate::hub::VOLUME_SETTLE + std::time::Duration::from_secs(1)).await;
    let receiver = next_json(&mut harness.client).await;
    assert_eq!(receiver["type"], "RECEIVER_STATUS");
    assert_eq!(receiver["requestId"], 0);
    assert_eq!(receiver["status"]["volume"]["level"], 0.5);
    let media = next_json(&mut harness.client).await;
    assert_eq!(media["type"], "MEDIA_STATUS");
    assert_eq!(media["status"][0]["volume"]["level"], 0.5);
}

#[tokio::test(start_paused = true)]
async fn reports_of_an_older_command_do_not_undo_a_volume_set_after_a_stop() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    report_volume(&harness, &transport, 1.0).await;
    set_receiver_volume(&mut harness.client, 0.537).await;
    // The level before that command, so it does not confirm it.
    report_volume(&harness, &transport, 0.6).await;
    let client = &mut harness.client;
    let stop = r#"{"type":"STOP","requestId":7,"mediaSessionId":2}"#;
    send_as(client, "sender-app", ns::MEDIA, &transport, stop).await;
    assert_eq!(next_json(client).await["requestId"], 7);
    let volume = r#"{"type":"SET_VOLUME","requestId":8,"volume":{"level":0.2}}"#;
    send(client, ns::RECEIVER, "receiver-0", volume).await;
    assert_eq!(next_json(client).await["requestId"], 8);
    report_volume(&harness, &transport, 0.6).await;
    let client = &mut harness.client;

    tokio::time::sleep(crate::hub::VOLUME_SETTLE + std::time::Duration::from_secs(1)).await;
    let status = hub_barrier(client, 9).await;
    assert_eq!(status["status"]["volume"]["level"], 0.2);
}

#[derive(Debug)]
struct TestRewriteProcessor;

#[async_trait]
impl MediaProcessor for TestRewriteProcessor {
    fn name(&self) -> &'static str {
        "test-rewrite"
    }

    async fn process(
        &self,
        _ctx: &ProcessingContext,
        mut media: vibecast_sdk::PlaybackMedia,
    ) -> Result<vibecast_sdk::PlaybackMedia, MediaProcessError> {
        media.streams[0].source =
            vibecast_sdk::StreamSource::Url("https://93.184.216.34/transcoded.mp3".into());
        media.streams[0].content_type = "audio/mpeg".into();
        Ok(media)
    }
}

#[derive(Debug)]
struct TestRejectProcessor;

#[async_trait]
impl MediaProcessor for TestRejectProcessor {
    fn name(&self) -> &'static str {
        "test-reject"
    }

    async fn process(
        &self,
        _ctx: &ProcessingContext,
        _media: vibecast_sdk::PlaybackMedia,
    ) -> Result<vibecast_sdk::PlaybackMedia, MediaProcessError> {
        Err(MediaProcessError::IncompatibleMedia(
            "unsupported sink".into(),
        ))
    }
}

#[derive(Debug)]
struct EmptyStreamsProcessor;

#[async_trait]
impl MediaProcessor for EmptyStreamsProcessor {
    fn name(&self) -> &'static str {
        "strip-all"
    }

    async fn process(
        &self,
        _ctx: &ProcessingContext,
        mut media: vibecast_sdk::PlaybackMedia,
    ) -> Result<vibecast_sdk::PlaybackMedia, MediaProcessError> {
        media.streams.clear();
        Ok(media)
    }
}

async fn setup_with_pipeline(capabilities: PlayerCapabilities, pipeline: MediaPipeline) -> Harness {
    let catalog = SettingsCatalog::new(vec![fake_manifest().settings]).unwrap();
    let service = SettingsService::new(catalog, Arc::new(MemorySettingsPersistence::default()))
        .await
        .unwrap();
    let player_settings = service.player("player-pipe").unwrap();
    setup_harness(capabilities, pipeline, player_settings).await
}

#[tokio::test]
async fn hub_runs_media_pipeline_before_player_load_and_maps_errors() {
    let harness = setup_with_pipeline(
        PlayerCapabilities::default(),
        MediaPipeline::with_default_processors().with_processor(Arc::new(TestRewriteProcessor)),
    )
    .await;
    let mut client = harness.client;
    let player = harness.player;
    let transport_id = launch(&mut client).await;
    send(
        &mut client,
        ns::CONNECTION,
        &transport_id,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut client).await;
    send(
        &mut client,
        ns::MEDIA,
        &transport_id,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"ok","contentType":"video/mp4"}}"#,
    )
    .await;
    let _loading = next_json(&mut client).await;
    let buffering = next_json(&mut client).await;
    assert_eq!(buffering["status"][0]["media"]["mediaCategory"], "AUDIO");
    match player.commands().last().unwrap() {
        PlayerCommand::Load { media, .. } => {
            assert_eq!(media.streams[0].url, "https://93.184.216.34/transcoded.mp3");
            assert_eq!(media.streams[0].content_type, "audio/mpeg");
        }
        other => panic!("expected Load, got {other:?}"),
    }

    // Pipeline error maps cleanly to LOAD_FAILED.
    let harness2 = setup_with_pipeline(
        PlayerCapabilities::default(),
        MediaPipeline::new(vec![Arc::new(TestRejectProcessor)]),
    )
    .await;
    let mut client2 = harness2.client;
    let t2 = launch(&mut client2).await;
    send(&mut client2, ns::CONNECTION, &t2, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(&mut client2).await;
    send(
        &mut client2,
        ns::MEDIA,
        &t2,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"ok","contentType":"video/mp4"}}"#,
    )
    .await;
    let _loading2 = next_json(&mut client2).await;
    let err_msg = next_json(&mut client2).await;
    assert_eq!(err_msg["type"], "LOAD_FAILED");

    // Empty stream list produced by a processor also maps to LOAD_FAILED without Load command.
    let harness3 = setup_with_pipeline(
        PlayerCapabilities::default(),
        MediaPipeline::new(vec![Arc::new(EmptyStreamsProcessor)]),
    )
    .await;
    let mut client3 = harness3.client;
    let player3 = harness3.player;
    let t3 = launch(&mut client3).await;
    send(&mut client3, ns::CONNECTION, &t3, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(&mut client3).await;
    send(
        &mut client3,
        ns::MEDIA,
        &t3,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"ok","contentType":"audio/mpeg"}}"#,
    )
    .await;
    let _loading3 = next_json(&mut client3).await;
    let err3 = next_json(&mut client3).await;
    assert_eq!(err3["type"], "LOAD_FAILED");
    assert!(player3.commands().is_empty());
}

#[tokio::test]
async fn audio_sink_device_info_clears_video_out_and_loading_uses_audio_category() {
    let mut audio_caps = PlayerCapabilities {
        sink_kind: vibecast_sdk::SinkKind::Audio,
        ..PlayerCapabilities::default()
    };
    audio_caps.video_codecs.clear();
    let harness = setup_with_pipeline(audio_caps, MediaPipeline::with_default_processors()).await;
    let mut client = harness.client;

    send(
        &mut client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        &mut client,
        ns::DISCOVERY,
        "receiver-0",
        r#"{"type":"GET_DEVICE_INFO","requestId":9}"#,
    )
    .await;
    let info = next_json(&mut client).await;
    assert_eq!(info["type"], "DEVICE_INFO");
    assert_eq!(info["deviceCapabilities"], 4100);

    let transport_id = launch(&mut client).await;
    send(
        &mut client,
        ns::CONNECTION,
        &transport_id,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut client).await;
    send(
        &mut client,
        ns::MEDIA,
        &transport_id,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"ok","contentType":"audio/wav"}}"#,
    )
    .await;
    let loading = next_json(&mut client).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["media"]["mediaCategory"],
        "AUDIO"
    );
}

#[derive(Debug)]
struct StopTrackingProcessor {
    stops: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl vibecast_sdk::MediaProcessor for StopTrackingProcessor {
    fn name(&self) -> &'static str {
        "stop-tracker"
    }

    async fn process(
        &self,
        _ctx: &vibecast_sdk::ProcessingContext,
        media: PlaybackMedia,
    ) -> Result<PlaybackMedia, vibecast_sdk::MediaProcessError> {
        Ok(media)
    }

    async fn on_session_stop(&self, session_id: &str) {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        self.stops.lock().unwrap().push(session_id.to_string());
    }
}

#[tokio::test]
async fn hub_notifies_pipeline_on_idle_and_drains_on_shutdown() {
    let stops = Arc::new(Mutex::new(Vec::new()));
    let harness = setup_with_pipeline(
        PlayerCapabilities::default(),
        MediaPipeline::new(vec![Arc::new(StopTrackingProcessor {
            stops: stops.clone(),
        })]),
    )
    .await;
    let mut client = harness.client;
    let hub = harness.hub;
    let transport_id = launch(&mut client).await;
    send(
        &mut client,
        ns::CONNECTION,
        &transport_id,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut client).await;
    send(
        &mut client,
        ns::MEDIA,
        &transport_id,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"ok","contentType":"audio/wav"}}"#,
    )
    .await;
    for _ in 0..3 {
        let _ = next_json(&mut client).await;
    }

    // Natural transition to Idle must invoke on_session_stop and shutdown must wait for it.
    hub.send_player_report(PlayerReport::State {
        load_id: None,
        session_id: transport_id.clone(),
        player_state: vibecast_sdk::PlayerState::Idle,
        current_time: 0.0,
        duration: None,
        idle_reason: Some(vibecast_messages::IdleReason::Finished),
    })
    .await
    .unwrap();
    let _idle = next_json(&mut client).await;
    wait_until(|| stops.lock().unwrap().len() == 1).await;

    // Shutdown ends the run of media that is still loaded, and waits for that.
    let load =
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"ok","contentType":"audio/wav"}}"#;
    send(&mut client, ns::MEDIA, &transport_id, load).await;
    for _ in 0..3 {
        let _ = next_json(&mut client).await;
    }
    hub.shutdown().await;
    let load_keys = [1, 2].map(|load_id| format!("{transport_id}-{load_id}"));
    assert_eq!(*stops.lock().unwrap(), load_keys);
}

#[derive(Debug)]
struct ResolveErrorOnSecondLoadApp {
    count: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl AppSession for ResolveErrorOnSecondLoadApp {
    async fn resolve_media(
        &self,
        _ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let idx = self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if idx == 0 {
            let mut media = PlaybackMedia::new(
                "s",
                vec![PlaybackStream::url(
                    "http://93.184.216.34/a.mp3",
                    "audio/mpeg",
                )],
                StreamType::Buffered,
            );
            media.duration = Some(10.0);
            Ok(media)
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let _ = request;
            Err(MediaResolveError::invalid_request("bad second load"))
        }
    }
}

#[tokio::test]
async fn stale_error_does_not_abort_inflight_load_and_pipeline_stops_keep_order() {
    let stops = Arc::new(Mutex::new(Vec::new()));
    let app_id = "APP1";
    struct FixedProvider(Arc<ResolveErrorOnSecondLoadApp>);
    #[async_trait]
    impl AppProvider for FixedProvider {
        fn manifest(&self) -> AppManifest {
            fake_manifest()
        }
        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let app_impl = Arc::new(ResolveErrorOnSecondLoadApp {
        count: std::sync::atomic::AtomicUsize::new(0),
    });
    let registry = AppRegistry::new(vec![Arc::new(FixedProvider(app_impl))]).unwrap();
    let player = Arc::new(FakePlayer::default());

    #[derive(Default)]
    struct NoopProxy;
    impl ProxyRegistrar for NoopProxy {
        fn register_license(&self, _session_id: &str, _handler: Arc<dyn LicenseHandler>) -> String {
            String::new()
        }
        fn unregister_license(&self, _session_id: &str) {}
        fn register_manifest(
            &self,
            _session_id: &str,
            _handler: Arc<dyn ManifestHandler>,
        ) -> String {
            String::new()
        }
        fn unregister_manifest(&self, _session_id: &str) {}
        fn register_media(&self, _session_id: &str, _handler: Arc<dyn MediaHandler>) -> String {
            String::new()
        }
        fn unregister_media(&self, _session_id: &str) {}
    }

    let settings = SettingsService::new(
        SettingsCatalog::new(vec![fake_manifest().settings]).unwrap(),
        Arc::new(MemorySettingsPersistence::default()),
    )
    .await
    .unwrap();
    let dir = std::env::temp_dir().join(format!("vibecast-hub-race-{}", uuid::Uuid::new_v4()));
    let hub = DeviceHub::new(HubConfig {
        identity: DeviceIdentity::new("Test".into(), "Model".into(), "dev-1".into()),
        registry,
        player,
        proxy: Arc::new(NoopProxy),
        http: reqwest::Client::new(),
        data_dir: dir.clone(),
        volume: attenuation_volume(),
        user_agent: "vibecast-test".into(),
        cast_device_capabilities: "{}".into(),
        capabilities: PlayerCapabilities::default(),
        pipeline: MediaPipeline::new(vec![Arc::new(StopTrackingProcessor {
            stops: stops.clone(),
        })]),
        player_settings: settings.player("p1").unwrap(),
    });
    let handle = hub.handle();
    let hub_task = tokio::spawn(hub.run());

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let (srv_ev_tx, mut srv_ev_rx) = mpsc::channel(32);
    let fwd_handle = handle.clone();
    tokio::spawn(async move {
        while let Some(ev) = srv_ev_rx.recv().await {
            let _ = fwd_handle.send_server_event(ev).await;
        }
    });
    tokio::spawn(run_connection(
        server_io,
        1,
        Arc::from("peer"),
        Arc::new(dummy_auth()),
        srv_ev_tx,
    ));
    let mut client = Framed::new(client_io, CastCodec);
    send(
        &mut client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let launch_req = serde_json::json!({"type":"LAUNCH","requestId":1,"appId":app_id}).to_string();
    send(&mut client, ns::RECEIVER, "receiver-0", &launch_req).await;
    let status = next_json(&mut client).await;
    let transport_id = status["status"]["applications"][0]["transportId"]
        .as_str()
        .unwrap()
        .to_string();
    send(
        &mut client,
        ns::CONNECTION,
        &transport_id,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut client).await;

    // First load succeeds and runs pipeline.
    send(
        &mut client,
        ns::MEDIA,
        &transport_id,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"1"}}"#,
    )
    .await;
    for state in ["IDLE", "IDLE", "BUFFERING"] {
        assert_eq!(
            next_json(&mut client).await["status"][0]["playerState"],
            state
        );
    }

    // Start second load (takes 60ms to resolve); send a stale Idle/Error from stream #1 immediately.
    send(
        &mut client,
        ns::MEDIA,
        &transport_id,
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"2"}}"#,
    )
    .await;
    let loading = next_json(&mut client).await;
    assert_eq!(loading["requestId"], 3);
    handle
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport_id.clone(),
            player_state: PlayerState::Idle,
            current_time: 0.0,
            duration: None,
            idle_reason: Some(vibecast_messages::IdleReason::Error),
        })
        .await
        .unwrap();

    // Wait for second load to complete with LOAD_FAILED -> fail_to_idle (single stop, not twice).
    let mut got_load_failed = false;
    for _ in 0..4 {
        let msg = next_json(&mut client).await;
        if msg["type"] == "LOAD_FAILED" {
            got_load_failed = true;
            break;
        }
    }
    assert!(
        got_load_failed,
        "expected LOAD_FAILED after stale Idle/Error"
    );
    let _idle2 = next_json(&mut client).await;

    handle.shutdown().await;
    let _ = hub_task.await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stops.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn receiver_stop_without_or_with_empty_session_id_stops_running_app() {
    let mut harness = setup().await;
    let client = &mut harness.client;

    // Launch app and STOP without sessionId.
    let _transport1 = launch(client).await;
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"STOP","requestId":10}"#,
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], 10);
    assert_eq!(status["status"]["applications"], serde_json::json!([]));

    // Re-launch app and STOP with empty sessionId.
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":11,"appId":"APP1"}"#,
    )
    .await;
    let launched = next_json(client).await;
    assert_eq!(
        launched["status"]["applications"].as_array().unwrap().len(),
        1
    );

    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"STOP","requestId":12,"sessionId":""}"#,
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], 12);
    assert_eq!(status["status"]["applications"], serde_json::json!([]));

    // Re-launch app and STOP with null sessionId.
    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":13,"appId":"APP1"}"#,
    )
    .await;
    let launched = next_json(client).await;
    assert_eq!(
        launched["status"]["applications"].as_array().unwrap().len(),
        1
    );

    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"STOP","requestId":14,"sessionId":null}"#,
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], 14);
    assert_eq!(status["status"]["applications"], serde_json::json!([]));
}

async fn connect_client(
    hub_handle: &DeviceHubHandle,
    conn_id: u64,
) -> Framed<DuplexStream, CastCodec> {
    let (server_end, client_end) = tokio::io::duplex(64 * 1024);
    let (events_tx, mut events_rx) = mpsc::channel::<ServerEvent>(32);
    let fwd = hub_handle.clone();
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if fwd.send_server_event(event).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(run_connection(
        server_end,
        conn_id,
        Arc::from("peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    Framed::new(client_end, CastCodec)
}

async fn send_as(
    client: &mut Framed<DuplexStream, CastCodec>,
    source: &str,
    namespace: &str,
    dest: &str,
    json: &str,
) {
    client
        .send(message::build_string(
            source,
            dest,
            namespace,
            json.to_string(),
        ))
        .await
        .unwrap();
}

async fn next_json_with_dest(client: &mut Framed<DuplexStream, CastCodec>) -> (String, Value) {
    let message = tokio::time::timeout(std::time::Duration::from_secs(5), client.next())
        .await
        .expect("timed out waiting for Cast message")
        .unwrap()
        .unwrap();
    let payload = serde_json::from_str(message.payload_utf8.as_deref().unwrap()).unwrap();
    (message.destination_id, payload)
}

#[tokio::test]
async fn status_broadcasts_echo_request_id_only_to_requesting_sender() {
    let harness = setup().await;
    let mut client_a = harness.client;
    let mut client_b = connect_client(&harness.hub, 2).await;

    // Both clients subscribe to receiver-0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send_as(
        &mut client_b,
        "sender-b",
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    // Barrier ensures the hub processes client_b's CONNECT before client_a's LAUNCH.
    send_as(
        &mut client_b,
        "sender-b",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"GET_STATUS","requestId":100}"#,
    )
    .await;
    let b_init = next_json(&mut client_b).await;
    assert_eq!(b_init["type"], "RECEIVER_STATUS");
    assert_eq!(b_init["requestId"], 100);

    // 1. LAUNCH (fresh) -> A gets 42, B gets 0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":42,"appId":"APP1"}"#,
    )
    .await;
    let a_launch = next_json(&mut client_a).await;
    let b_launch = next_json(&mut client_b).await;
    assert_eq!(a_launch["type"], "RECEIVER_STATUS");
    assert_eq!(a_launch["requestId"], 42);
    assert_eq!(b_launch["type"], "RECEIVER_STATUS");
    assert_eq!(b_launch["requestId"], 0);
    let transport = a_launch["status"]["applications"][0]["transportId"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. LAUNCH (already running join) -> A gets 46, B gets 0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":46,"appId":"APP1"}"#,
    )
    .await;
    let a_relaunch = next_json(&mut client_a).await;
    let b_relaunch = next_json(&mut client_b).await;
    assert_eq!(a_relaunch["type"], "RECEIVER_STATUS");
    assert_eq!(a_relaunch["requestId"], 46);
    assert_eq!(b_relaunch["type"], "RECEIVER_STATUS");
    assert_eq!(b_relaunch["requestId"], 0);

    // Both subscribe to the app transport.
    send_as(
        &mut client_a,
        "sender-a",
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    assert_eq!(next_json(&mut client_a).await["type"], "MEDIA_STATUS");
    send_as(
        &mut client_b,
        "sender-b",
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    assert_eq!(next_json(&mut client_b).await["type"], "MEDIA_STATUS");

    // 3. LOAD -> all 3 phases (IDLE/LOADING, resolved LOADING, BUFFERING): A gets 47, B gets 0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":47,"media":{"contentId":"abc","contentType":"video/mp4"}}"#,
    )
    .await;
    for phase in ["loading", "resolved-loading", "buffering"] {
        let a_msg = next_json(&mut client_a).await;
        let b_msg = next_json(&mut client_b).await;
        assert_eq!(a_msg["type"], "MEDIA_STATUS", "{phase}");
        assert_eq!(a_msg["requestId"], 47, "{phase}");
        assert_eq!(b_msg["type"], "MEDIA_STATUS", "{phase}");
        assert_eq!(b_msg["requestId"], 0, "{phase}");
    }

    // 4. Receiver SET_VOLUME -> RECEIVER_STATUS: A gets 43, B gets 0; MEDIA_STATUS: both get 0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"SET_VOLUME","requestId":43,"volume":{"level":0.5}}"#,
    )
    .await;
    let a_recv_vol = next_json(&mut client_a).await;
    let b_recv_vol = next_json(&mut client_b).await;
    assert_eq!(a_recv_vol["type"], "RECEIVER_STATUS");
    assert_eq!(a_recv_vol["requestId"], 43);
    assert_eq!(b_recv_vol["type"], "RECEIVER_STATUS");
    assert_eq!(b_recv_vol["requestId"], 0);
    let a_media_vol = next_json(&mut client_a).await;
    let b_media_vol = next_json(&mut client_b).await;
    assert_eq!(a_media_vol["type"], "MEDIA_STATUS");
    assert_eq!(a_media_vol["requestId"], 0);
    assert_eq!(b_media_vol["type"], "MEDIA_STATUS");
    assert_eq!(b_media_vol["requestId"], 0);

    // 5. Media SET_VOLUME -> RECEIVER_STATUS: both get 0; MEDIA_STATUS: A gets 48, B gets 0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_VOLUME","requestId":48,"mediaSessionId":2,"volume":{"muted":true}}"#,
    )
    .await;
    let a_rvol = next_json(&mut client_a).await;
    let b_rvol = next_json(&mut client_b).await;
    assert_eq!(a_rvol["type"], "RECEIVER_STATUS");
    assert_eq!(a_rvol["requestId"], 0);
    assert_eq!(b_rvol["type"], "RECEIVER_STATUS");
    assert_eq!(b_rvol["requestId"], 0);
    let a_mvol = next_json(&mut client_a).await;
    let b_mvol = next_json(&mut client_b).await;
    assert_eq!(a_mvol["type"], "MEDIA_STATUS");
    assert_eq!(a_mvol["requestId"], 48);
    assert_eq!(b_mvol["type"], "MEDIA_STATUS");
    assert_eq!(b_mvol["requestId"], 0);

    // 6. PAUSE, PLAY, SEEK, media STOP -> A gets its requestId, B gets 0.
    for (req_id, body, expected_state) in [
        (
            44,
            r#"{"type":"PAUSE","requestId":44,"mediaSessionId":2}"#,
            "PAUSED",
        ),
        (
            49,
            r#"{"type":"PLAY","requestId":49,"mediaSessionId":2}"#,
            "PLAYING",
        ),
        (
            50,
            r#"{"type":"SEEK","requestId":50,"mediaSessionId":2,"currentTime":12.0}"#,
            "PLAYING",
        ),
        (
            51,
            r#"{"type":"STOP","requestId":51,"mediaSessionId":2}"#,
            "IDLE",
        ),
    ] {
        send_as(&mut client_a, "sender-a", ns::MEDIA, &transport, body).await;
        let a_msg = next_json(&mut client_a).await;
        let b_msg = next_json(&mut client_b).await;
        assert_eq!(a_msg["type"], "MEDIA_STATUS");
        assert_eq!(a_msg["requestId"], req_id);
        assert_eq!(a_msg["status"][0]["playerState"], expected_state);
        assert_eq!(b_msg["type"], "MEDIA_STATUS");
        assert_eq!(b_msg["requestId"], 0);
        assert_eq!(b_msg["status"][0]["playerState"], expected_state);
    }

    // 7. Failed LOAD -> fail_to_idle IDLE/ERROR status: A gets 52, B gets 0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":52,"media":{"contentId":"fail","contentType":"video/mp4"}}"#,
    )
    .await;
    let a_loading = next_json(&mut client_a).await;
    let b_loading = next_json(&mut client_b).await;
    assert_eq!(a_loading["requestId"], 52);
    assert_eq!(b_loading["requestId"], 0);
    let a_failed = next_json(&mut client_a).await;
    assert_eq!(a_failed["type"], "LOAD_FAILED");
    assert_eq!(a_failed["requestId"], 52);
    let a_err = next_json(&mut client_a).await;
    let b_err = next_json(&mut client_b).await;
    assert_eq!(a_err["type"], "MEDIA_STATUS");
    assert_eq!(a_err["requestId"], 52);
    assert_eq!(b_err["type"], "MEDIA_STATUS");
    assert_eq!(b_err["requestId"], 0);

    // 8. Receiver STOP -> the hub sends tp.connection CLOSE to both app subscribers
    //    before RECEIVER_STATUS; A gets requestId 45, B gets 0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::RECEIVER,
        "receiver-0",
        &format!(r#"{{"type":"STOP","requestId":45,"sessionId":"{transport}"}}"#),
    )
    .await;
    let a_close = next_json(&mut client_a).await;
    let b_close = next_json(&mut client_b).await;
    assert_eq!(a_close["type"], "CLOSE");
    assert_eq!(b_close["type"], "CLOSE");
    let a_stop = next_json(&mut client_a).await;
    let b_stop = next_json(&mut client_b).await;
    assert_eq!(a_stop["type"], "RECEIVER_STATUS");
    assert_eq!(a_stop["requestId"], 45);
    assert_eq!(b_stop["type"], "RECEIVER_STATUS");
    assert_eq!(b_stop["requestId"], 0);

    harness.hub.shutdown().await;
}

#[tokio::test]
async fn queue_get_item_ids_and_items_match_current_item_id_across_loads() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    // While idle with no media, both queue queries return empty arrays.
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_GET_ITEM_IDS","requestId":10}"#,
    )
    .await;
    let idle_ids = next_json(client).await;
    assert_eq!(idle_ids["type"], "QUEUE_ITEM_IDS");
    assert_eq!(idle_ids["requestId"], 10);
    assert_eq!(idle_ids["itemIds"], serde_json::json!([]));

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_GET_ITEMS","requestId":11,"itemIds":[1]}"#,
    )
    .await;
    let idle_items = next_json(client).await;
    assert_eq!(idle_items["type"], "QUEUE_ITEMS");
    assert_eq!(idle_items["requestId"], 11);
    assert_eq!(idle_items["items"], serde_json::json!([]));

    // Load multiple times so mediaSessionId increments (2, then 3).
    for (idx, expected_session_id) in [(0, 2), (1, 3)] {
        let base_req = 20 + idx * 10;
        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"LOAD","requestId":{base_req},"media":{{"contentId":"item-{idx}","contentType":"video/mp4"}}}}"#
            ),
        )
        .await;
        let _loading = next_json(client).await;
        let _resolved_loading = next_json(client).await;
        let buffering = next_json(client).await;
        assert_eq!(
            buffering["status"][0]["mediaSessionId"],
            expected_session_id
        );
        let current_item_id = buffering["status"][0]["currentItemId"].as_i64().unwrap();
        assert_eq!(current_item_id, 1);

        // QUEUE_GET_ITEM_IDS must match currentItemId, not mediaSessionId.
        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"QUEUE_GET_ITEM_IDS","requestId":{}}}"#,
                base_req + 1
            ),
        )
        .await;
        let ids_resp = next_json(client).await;
        assert_eq!(ids_resp["type"], "QUEUE_ITEM_IDS");
        assert_eq!(ids_resp["requestId"], base_req + 1);
        assert_eq!(ids_resp["itemIds"], serde_json::json!([current_item_id]));

        // QUEUE_GET_ITEMS returns the matching item for currentItemId.
        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"QUEUE_GET_ITEMS","requestId":{},"itemIds":[{current_item_id},99]}}"#,
                base_req + 2
            ),
        )
        .await;
        let items_resp = next_json(client).await;
        assert_eq!(items_resp["type"], "QUEUE_ITEMS");
        assert_eq!(items_resp["requestId"], base_req + 2);
        let items = items_resp["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["itemId"], current_item_id);
        assert_eq!(items[0]["autoplay"], true);
        assert!(items[0].get("startTime").is_none());
        assert_eq!(items[0]["media"]["metadata"]["title"], "Fake Title");

        // Unknown item ids yield an empty list.
        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"QUEUE_GET_ITEMS","requestId":{},"itemIds":[{expected_session_id},99]}}"#,
                base_req + 3
            ),
        )
        .await;
        let unknown_resp = next_json(client).await;
        assert_eq!(unknown_resp["type"], "QUEUE_ITEMS");
        assert_eq!(unknown_resp["requestId"], base_req + 3);
        assert_eq!(unknown_resp["items"], serde_json::json!([]));

        // A stale/mismatched mediaSessionId returns empty for both queue queries.
        let stale_session_id = expected_session_id - 1;
        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"QUEUE_GET_ITEM_IDS","requestId":{},"mediaSessionId":{stale_session_id}}}"#,
                base_req + 4
            ),
        )
        .await;
        let stale_ids = next_json(client).await;
        assert_eq!(stale_ids["type"], "QUEUE_ITEM_IDS");
        assert_eq!(stale_ids["requestId"], base_req + 4);
        assert_eq!(stale_ids["itemIds"], serde_json::json!([]));

        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"QUEUE_GET_ITEMS","requestId":{},"mediaSessionId":{stale_session_id},"itemIds":[{current_item_id}]}}"#,
                base_req + 5
            ),
        )
        .await;
        let stale_items = next_json(client).await;
        assert_eq!(stale_items["type"], "QUEUE_ITEMS");
        assert_eq!(stale_items["requestId"], base_req + 5);
        assert_eq!(stale_items["items"], serde_json::json!([]));

        // Matching mediaSessionId returns the active item.
        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"QUEUE_GET_ITEMS","requestId":{},"mediaSessionId":{expected_session_id},"itemIds":[{current_item_id}]}}"#,
                base_req + 6
            ),
        )
        .await;
        let matched_items = next_json(client).await;
        assert_eq!(matched_items["type"], "QUEUE_ITEMS");
        assert_eq!(matched_items["requestId"], base_req + 6);
        assert_eq!(matched_items["items"].as_array().unwrap().len(), 1);
        assert_eq!(matched_items["items"][0]["itemId"], current_item_id);
    }
}

#[tokio::test]
async fn queue_update_jump_returns_status_and_current_time_seeks() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    // LOAD and drain the 3 initial status messages (LOADING, resolved LOADING, BUFFERING).
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"abc","contentType":"video/mp4"}}"#,
    )
    .await;
    for _ in 0..3 {
        let _ = next_json(client).await;
    }

    // jump: 1 returns current MEDIA_STATUS with echoed requestId (not INVALID_REQUEST).
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_UPDATE","requestId":10,"mediaSessionId":2,"jump":1}"#,
    )
    .await;
    let next_status = next_json(client).await;
    assert_eq!(next_status["type"], "MEDIA_STATUS");
    assert_eq!(next_status["requestId"], 10);
    assert_eq!(next_status["status"][0]["mediaSessionId"], 2);

    // jump: -1 returns current MEDIA_STATUS with echoed requestId (not INVALID_REQUEST).
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_UPDATE","requestId":11,"mediaSessionId":2,"jump":-1}"#,
    )
    .await;
    let prev_status = next_json(client).await;
    assert_eq!(prev_status["type"], "MEDIA_STATUS");
    assert_eq!(prev_status["requestId"], 11);
    assert_eq!(prev_status["status"][0]["mediaSessionId"], 2);

    // Neither jump should trigger a player seek.
    assert!(!harness
        .player
        .commands()
        .iter()
        .any(|cmd| matches!(cmd, PlayerCommand::Seek { .. })));

    // currentTime without jump seeks and emits PlayerCommand::Seek.
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_UPDATE","requestId":12,"mediaSessionId":2,"currentTime":45.5}"#,
    )
    .await;
    let seek_status = next_json(client).await;
    assert_eq!(seek_status["type"], "MEDIA_STATUS");
    assert_eq!(seek_status["requestId"], 12);
    assert_eq!(seek_status["status"][0]["currentTime"], 45.5);
    assert!(harness
        .player
        .commands()
        .iter()
        .any(|cmd| matches!(cmd, PlayerCommand::Seek { position, .. } if *position == 45.5)));

    // Negative currentTime clamps to 0.0.
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_UPDATE","requestId":13,"mediaSessionId":2,"currentTime":-5.0}"#,
    )
    .await;
    let clamped_status = next_json(client).await;
    assert_eq!(clamped_status["type"], "MEDIA_STATUS");
    assert_eq!(clamped_status["requestId"], 13);
    assert_eq!(clamped_status["status"][0]["currentTime"], 0.0);
    assert!(harness
        .player
        .commands()
        .iter()
        .any(|cmd| matches!(cmd, PlayerCommand::Seek { position, .. } if *position == 0.0)));
}

#[tokio::test]
async fn queue_update_current_time_without_media_returns_empty_status() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_UPDATE","requestId":20,"mediaSessionId":1,"currentTime":15.0}"#,
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "MEDIA_STATUS");
    assert_eq!(status["requestId"], 20);
    assert_eq!(status["status"], serde_json::json!([]));
    assert!(harness.player.commands().is_empty());
}

#[tokio::test]
async fn media_commands_without_loaded_media_return_invalid_player_state() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status

    let cases = [
        (10, r#"{"type":"PLAY","requestId":10,"mediaSessionId":1}"#),
        (11, r#"{"type":"PAUSE","requestId":11,"mediaSessionId":1}"#),
        (
            12,
            r#"{"type":"SEEK","requestId":12,"mediaSessionId":1,"currentTime":15.0}"#,
        ),
        (13, r#"{"type":"STOP","requestId":13,"mediaSessionId":1}"#),
        (
            14,
            r#"{"type":"SET_VOLUME","requestId":14,"mediaSessionId":1,"volume":{"level":0.2,"muted":true}}"#,
        ),
    ];

    for (request_id, payload) in cases {
        send(client, ns::MEDIA, &transport, payload).await;
        let msg = client.next().await.unwrap().unwrap();
        assert_eq!(msg.destination_id, "sender-1");
        let reply: Value = serde_json::from_str(msg.payload_utf8.as_deref().unwrap()).unwrap();
        assert_eq!(reply["type"], "INVALID_PLAYER_STATE");
        assert_eq!(reply["requestId"], request_id);
        assert_eq!(reply["reason"], "No media loaded");
    }

    let receiver = hub_barrier(client, 15).await;
    assert_eq!(receiver["status"]["volume"]["level"], 1.0);
    assert_eq!(receiver["status"]["volume"]["muted"], false);
    assert!(harness.player.commands().is_empty());
}

#[tokio::test]
async fn queue_update_current_time_while_idle_with_media_does_not_seek() {
    let mut harness = setup().await;
    let transport = {
        let client = &mut harness.client;
        let transport = launch(client).await;
        send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
        let _ = next_json(client).await; // connect status
        send(
            client,
            ns::MEDIA,
            &transport,
            r#"{"type":"LOAD","requestId":2,"media":{"contentId":"abc","contentType":"video/mp4"}}"#,
        )
        .await;
        for _ in 0..3 {
            let _ = next_json(client).await;
        }
        transport
    };

    // Player reports Idle/Finished; apply_state retains current_media.
    harness
        .hub
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 120.0,
            duration: Some(120.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
        })
        .await
        .unwrap();
    let finished = next_json(&mut harness.client).await;
    assert_eq!(finished["status"][0]["playerState"], "IDLE");
    assert_eq!(finished["status"][0]["idleReason"], "FINISHED");

    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_UPDATE","requestId":21,"mediaSessionId":2,"currentTime":30.0}"#,
    )
    .await;
    let reply = next_json(&mut harness.client).await;
    assert_eq!(reply["type"], "MEDIA_STATUS");
    assert_eq!(reply["requestId"], 21);
    assert_eq!(reply["status"][0]["playerState"], "IDLE");
    assert_eq!(reply["status"][0]["idleReason"], "FINISHED");
    assert_eq!(reply["status"][0]["currentTime"], 120.0);
    assert!(!harness
        .player
        .commands()
        .iter()
        .any(|cmd| matches!(cmd, PlayerCommand::Seek { .. })));
}

#[tokio::test]
async fn media_commands_with_wrong_session_id_return_invalid_request() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch_and_load(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let loaded = next_json(client).await;
    let active_session_id = loaded["status"][0]["mediaSessionId"].as_i64().unwrap();
    assert_eq!(active_session_id, 2);
    let initial_state = loaded["status"][0]["playerState"]
        .as_str()
        .unwrap()
        .to_string();
    let initial_time = loaded["status"][0]["currentTime"].as_f64().unwrap();

    let stale_id = active_session_id - 1;
    let cases = [
        (
            20,
            format!(r#"{{"type":"PLAY","requestId":20,"mediaSessionId":{stale_id}}}"#),
        ),
        (
            21,
            format!(r#"{{"type":"PAUSE","requestId":21,"mediaSessionId":{stale_id}}}"#),
        ),
        (
            22,
            format!(
                r#"{{"type":"SEEK","requestId":22,"mediaSessionId":{stale_id},"currentTime":45.0}}"#
            ),
        ),
        (
            23,
            format!(r#"{{"type":"STOP","requestId":23,"mediaSessionId":{stale_id}}}"#),
        ),
        (
            24,
            format!(
                r#"{{"type":"SET_VOLUME","requestId":24,"mediaSessionId":{stale_id},"volume":{{"level":0.2,"muted":true}}}}"#
            ),
        ),
    ];

    for (request_id, payload) in cases {
        send(client, ns::MEDIA, &transport, &payload).await;
        let msg = client.next().await.unwrap().unwrap();
        assert_eq!(msg.destination_id, "sender-1");
        let reply: Value = serde_json::from_str(msg.payload_utf8.as_deref().unwrap()).unwrap();
        assert_eq!(reply["type"], "INVALID_REQUEST");
        assert_eq!(reply["requestId"], request_id);
        assert_eq!(reply["reason"], "INVALID_MEDIA_SESSION_ID");
    }

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"GET_STATUS","requestId":25}"#,
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "MEDIA_STATUS");
    assert_eq!(status["requestId"], 25);
    assert_eq!(status["status"][0]["mediaSessionId"], active_session_id);
    assert_eq!(status["status"][0]["playerState"], initial_state);
    assert_eq!(status["status"][0]["currentTime"], initial_time);
    assert_eq!(status["status"][0]["volume"]["level"], 1.0);
    assert_eq!(status["status"][0]["volume"]["muted"], false);

    let commands = harness.player.commands();
    assert_eq!(commands.len(), 1);
    assert!(matches!(commands[0], PlayerCommand::Load { .. }));
}

#[tokio::test]
async fn media_seek_honors_resume_state() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch_and_load(client).await;
    send_as(
        client,
        "sender-app",
        ns::MEDIA,
        &transport,
        r#"{"type":"GET_STATUS","requestId":29}"#,
    )
    .await;
    let loaded = next_json(client).await;
    let media_session_id = loaded["status"][0]["mediaSessionId"].as_i64().unwrap();

    // PLAYBACK_START seeks and transitions to Playing.
    send_as(
        client,
        "sender-app",
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"SEEK","requestId":30,"mediaSessionId":{media_session_id},"currentTime":25.0,"resumeState":"PLAYBACK_START"}}"#
        ),
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "MEDIA_STATUS");
    assert_eq!(status["requestId"], 30);
    assert_eq!(status["status"][0]["currentTime"], 25.0);
    assert_eq!(status["status"][0]["playerState"], "PLAYING");

    // PLAYBACK_PAUSE seeks and transitions to Paused.
    send_as(
        client,
        "sender-app",
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"SEEK","requestId":31,"mediaSessionId":{media_session_id},"currentTime":50.0,"resumeState":"PLAYBACK_PAUSE"}}"#
        ),
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["type"], "MEDIA_STATUS");
    assert_eq!(status["requestId"], 31);
    assert_eq!(status["status"][0]["currentTime"], 50.0);
    assert_eq!(status["status"][0]["playerState"], "PAUSED");

    // Omitted resumeState seeks without changing state.
    send_as(
        client,
        "sender-app",
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"SEEK","requestId":32,"mediaSessionId":{media_session_id},"currentTime":60.0}}"#
        ),
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["requestId"], 32);
    assert_eq!(status["status"][0]["currentTime"], 60.0);
    assert_eq!(status["status"][0]["playerState"], "PAUSED");

    // PLAYBACK_UNCHANGED seeks without changing state.
    send_as(
        client,
        "sender-app",
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"SEEK","requestId":33,"mediaSessionId":{media_session_id},"currentTime":70.0,"resumeState":"PLAYBACK_UNCHANGED"}}"#
        ),
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["requestId"], 33);
    assert_eq!(status["status"][0]["currentTime"], 70.0);
    assert_eq!(status["status"][0]["playerState"], "PAUSED");

    // Unknown resumeState seeks without changing state.
    send_as(
        client,
        "sender-app",
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"SEEK","requestId":34,"mediaSessionId":{media_session_id},"currentTime":80.0,"resumeState":"UNKNOWN_STATE"}}"#
        ),
    )
    .await;
    let status = next_json(client).await;
    assert_eq!(status["requestId"], 34);
    assert_eq!(status["status"][0]["currentTime"], 80.0);
    assert_eq!(status["status"][0]["playerState"], "PAUSED");

    let commands = harness.player.commands();
    assert_eq!(commands.len(), 8);
    assert!(matches!(commands[0], PlayerCommand::Load { .. }));
    assert!(matches!(
        commands[1],
        PlayerCommand::Seek { position: 25.0, .. }
    ));
    assert!(matches!(commands[2], PlayerCommand::Play { .. }));
    assert!(matches!(
        commands[3],
        PlayerCommand::Seek { position: 50.0, .. }
    ));
    assert!(matches!(commands[4], PlayerCommand::Pause { .. }));
    assert!(matches!(
        commands[5],
        PlayerCommand::Seek { position: 60.0, .. }
    ));
    assert!(matches!(
        commands[6],
        PlayerCommand::Seek { position: 70.0, .. }
    ));
    assert!(matches!(
        commands[7],
        PlayerCommand::Seek { position: 80.0, .. }
    ));
}

#[tokio::test]
async fn media_commands_after_finished_or_error_return_invalid_player_state() {
    for idle_reason in [
        vibecast_messages::IdleReason::Finished,
        vibecast_messages::IdleReason::Error,
    ] {
        let mut harness = setup().await;
        let transport = launch_and_load(&mut harness.client).await;
        let client = &mut harness.client;
        send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
        let loaded = next_json(client).await;
        let media_session_id = loaded["status"][0]["mediaSessionId"].as_i64().unwrap();

        harness
            .hub
            .send_player_report(PlayerReport::State {
                load_id: None,
                session_id: transport.clone(),
                player_state: PlayerState::Idle,
                current_time: 120.0,
                duration: Some(120.0),
                idle_reason: Some(idle_reason),
            })
            .await
            .unwrap();
        let idle = next_json(&mut harness.client).await;
        assert_eq!(idle["status"][0]["playerState"], "IDLE");

        let client = &mut harness.client;
        let cases = [
            (
                40,
                format!(r#"{{"type":"PLAY","requestId":40,"mediaSessionId":{media_session_id}}}"#),
            ),
            (
                41,
                format!(r#"{{"type":"PAUSE","requestId":41,"mediaSessionId":{media_session_id}}}"#),
            ),
            (
                42,
                format!(
                    r#"{{"type":"SEEK","requestId":42,"mediaSessionId":{media_session_id},"currentTime":10.0}}"#
                ),
            ),
            (
                43,
                format!(r#"{{"type":"STOP","requestId":43,"mediaSessionId":{media_session_id}}}"#),
            ),
            (
                44,
                format!(
                    r#"{{"type":"SET_VOLUME","requestId":44,"mediaSessionId":{media_session_id},"volume":{{"level":0.2}}}}"#
                ),
            ),
        ];
        for (request_id, payload) in cases {
            send(client, ns::MEDIA, &transport, &payload).await;
            let msg = client.next().await.unwrap().unwrap();
            assert_eq!(msg.destination_id, "sender-1");
            let reply: Value = serde_json::from_str(msg.payload_utf8.as_deref().unwrap()).unwrap();
            assert_eq!(reply["type"], "INVALID_PLAYER_STATE");
            assert_eq!(reply["requestId"], request_id);
            assert_eq!(reply["reason"], "No media loaded");
        }

        let status = hub_barrier(client, 45).await;
        assert_eq!(status["status"]["volume"]["level"], 1.0);
        assert_eq!(harness.player.commands().len(), 1);
    }
}

#[derive(Debug)]
struct GatedResolveApp {
    gate: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl AppSession for GatedResolveApp {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        self.gate.notified().await;
        let mut media = PlaybackMedia::new(
            ctx.session_id.clone(),
            vec![PlaybackStream::url(
                "https://93.184.216.34/video.mp4",
                "video/mp4",
            )],
            StreamType::Buffered,
        );
        media.start_time = request.current_time;
        Ok(media)
    }
}

#[derive(Debug)]
struct GatedPipelineProcessor {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl MediaProcessor for GatedPipelineProcessor {
    fn name(&self) -> &'static str {
        "gated"
    }

    async fn process(
        &self,
        _ctx: &ProcessingContext,
        media: PlaybackMedia,
    ) -> Result<PlaybackMedia, MediaProcessError> {
        self.started.notify_one();
        self.release.notified().await;
        Ok(media)
    }
}

#[tokio::test]
async fn media_load_phase1_rejects_playback_commands_but_allows_stop() {
    struct GatedProvider(Arc<GatedResolveApp>);
    #[async_trait]
    impl AppProvider for GatedProvider {
        fn manifest(&self) -> AppManifest {
            fake_manifest()
        }
        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let gate = Arc::new(tokio::sync::Notify::new());
    let catalog = SettingsCatalog::new(vec![fake_manifest().settings]).unwrap();
    let service = SettingsService::new(catalog, Arc::new(MemorySettingsPersistence::default()))
        .await
        .unwrap();
    let (server_end, client_end) = tokio::io::duplex(64 * 1024);
    let (events_tx, mut events_rx) = mpsc::channel::<ServerEvent>(32);
    tokio::spawn(run_connection(
        server_end,
        1,
        Arc::from("peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let player = Arc::new(FakePlayer::default());
    let hub = DeviceHub::new(HubConfig {
        identity: DeviceIdentity::new("Living Room".into(), "Chromecast".into(), "dev-1".into()),
        registry: AppRegistry::new(vec![Arc::new(GatedProvider(Arc::new(GatedResolveApp {
            gate: gate.clone(),
        })))])
        .unwrap(),
        player: player.clone(),
        proxy: Arc::new(FakeProxy::default()),
        http: reqwest::Client::new(),
        data_dir: std::env::temp_dir().join("vibecast-core-tests-loading"),
        volume: attenuation_volume(),
        user_agent: String::new(),
        cast_device_capabilities: String::new(),
        capabilities: PlayerCapabilities::default(),
        pipeline: MediaPipeline::with_default_processors(),
        player_settings: service.player("player-1").unwrap(),
    });
    let hub_handle = hub.handle();
    let hub_handle_for_stale = hub_handle.clone();
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if hub_handle.send_server_event(event).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(hub.run());

    let mut client = Framed::new(client_end, CastCodec);
    let transport = launch(&mut client).await;
    send(
        &mut client,
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut client).await;

    send(
        &mut client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":50,"media":{"contentId":"gated","contentType":"video/mp4"}}"#,
    )
    .await;
    let loading = next_json(&mut client).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );
    let media_session_id = loading["status"][0]["mediaSessionId"].as_i64().unwrap();

    for (request_id, payload) in [
        (
            51,
            format!(r#"{{"type":"PLAY","requestId":51,"mediaSessionId":{media_session_id}}}"#),
        ),
        (
            52,
            format!(r#"{{"type":"PAUSE","requestId":52,"mediaSessionId":{media_session_id}}}"#),
        ),
        (
            53,
            format!(
                r#"{{"type":"SEEK","requestId":53,"mediaSessionId":{media_session_id},"currentTime":12.0}}"#
            ),
        ),
        (
            54,
            format!(
                r#"{{"type":"SET_VOLUME","requestId":54,"mediaSessionId":{media_session_id},"volume":{{"level":0.4}}}}"#
            ),
        ),
    ] {
        send(&mut client, ns::MEDIA, &transport, &payload).await;
        let reply = next_json(&mut client).await;
        assert_eq!(reply["type"], "INVALID_PLAYER_STATE");
        assert_eq!(reply["requestId"], request_id);
        assert_eq!(reply["reason"], "No media loaded");
    }

    assert!(player.commands().is_empty());

    // A stale Idle/Error report from an earlier stream is ignored; STOP still cancels the load.
    hub_handle_for_stale
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 0.0,
            duration: None,
            idle_reason: Some(vibecast_messages::IdleReason::Error),
        })
        .await
        .unwrap();

    // STOP cancels the in-flight load.
    send(
        &mut client,
        ns::MEDIA,
        &transport,
        &format!(r#"{{"type":"STOP","requestId":55,"mediaSessionId":{media_session_id}}}"#),
    )
    .await;
    let cancelled = next_json(&mut client).await;
    assert_eq!(cancelled["type"], "LOAD_CANCELLED");
    assert_eq!(cancelled["requestId"], 50);
    let stopped = next_json(&mut client).await;
    assert_eq!(stopped["type"], "MEDIA_STATUS");
    assert_eq!(stopped["requestId"], 55);
    assert_eq!(stopped["status"][0]["playerState"], "IDLE");
    assert_eq!(stopped["status"][0]["idleReason"], "CANCELLED");

    // The load does not come back once its media could be resolved.
    gate.notify_one();
    hub_barrier(&mut client, 56).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    hub_barrier(&mut client, 57).await;
    assert_eq!(player.commands().len(), 1);
    assert!(matches!(player.commands()[0], PlayerCommand::Stop { .. }));
}

#[tokio::test]
async fn app_load_keeps_active_media_session_id_until_pipeline_completes() {
    let (mut harness, transport, _, started, release) = setup_gated().await;

    // First load completes to establish active session id 2.
    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":60,"media":{"contentId":"first","contentType":"video/mp4"}}"#,
    )
    .await;
    let _loading1 = next_json(&mut harness.client).await;
    started.notified().await;
    release.notify_one();
    let _resolved_loading1 = next_json(&mut harness.client).await;
    let buffering1 = next_json(&mut harness.client).await;
    assert_eq!(buffering1["status"][0]["mediaSessionId"], 2);

    // Start an app-driven replacement load and pause while its pipeline is in flight.
    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"PUSH_MEDIA"}"#,
    )
    .await;
    started.notified().await;

    // Commands targeting the announced mediaSessionId 2 must still succeed.
    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"PAUSE","requestId":61,"mediaSessionId":2}"#,
    )
    .await;
    let paused = next_json(&mut harness.client).await;
    assert_eq!(paused["type"], "MEDIA_STATUS");
    assert_eq!(paused["requestId"], 61);
    assert_eq!(paused["status"][0]["mediaSessionId"], 2);
    assert_eq!(paused["status"][0]["playerState"], "PAUSED");

    // Releasing the replacement load bumps mediaSessionId to 3.
    release.notify_one();
    let loading2 = next_json(&mut harness.client).await;
    assert_eq!(loading2["status"][0]["mediaSessionId"], 3);
    let buffering2 = next_json(&mut harness.client).await;
    assert_eq!(buffering2["status"][0]["mediaSessionId"], 3);

    // After natural finish, an unannounced app load must not make old STOP succeed.
    harness
        .hub
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 120.0,
            duration: Some(120.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
        })
        .await
        .unwrap();
    let finished = next_json(&mut harness.client).await;
    assert_eq!(finished["status"][0]["playerState"], "IDLE");

    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"PUSH_MEDIA"}"#,
    )
    .await;
    started.notified().await;

    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"STOP","requestId":62,"mediaSessionId":3}"#,
    )
    .await;
    let rejected = next_json(&mut harness.client).await;
    assert_eq!(rejected["type"], "INVALID_PLAYER_STATE");
    assert_eq!(rejected["requestId"], 62);
    assert_eq!(rejected["reason"], "No media loaded");

    release.notify_one();
    let loading3 = next_json(&mut harness.client).await;
    assert_eq!(loading3["status"][0]["mediaSessionId"], 4);
    let buffering3 = next_json(&mut harness.client).await;
    assert_eq!(buffering3["status"][0]["mediaSessionId"], 4);
}

/// Send an app message and wait until the hub has processed what the app did.
async fn app_command(harness: &mut Harness, transport: &str, kind: &str, request_id: i64) {
    let client = &mut harness.client;
    for kind in [kind, "SYNC"] {
        send(
            client,
            FAKE_NS,
            transport,
            &format!(r#"{{"type":"{kind}"}}"#),
        )
        .await;
    }
    assert_eq!(next_json(client).await["type"], "PONG");
    hub_barrier(client, request_id).await;
}

#[tokio::test]
async fn app_controls_during_a_load_apply_to_the_media_being_loaded() {
    let (mut harness, transport, _, started, release) = setup_gated().await;

    app_command(&mut harness, &transport, "PUSH_MEDIA", 70).await;
    started.notified().await;
    app_command(&mut harness, &transport, "APP_PAUSE", 71).await;
    app_command(&mut harness, &transport, "APP_SEEK", 72).await;
    release.notify_one();
    let _loading = next_json(&mut harness.client).await;
    let buffering = next_json(&mut harness.client).await;
    assert_eq!(buffering["status"][0]["currentTime"], 33.0);
    hub_barrier(&mut harness.client, 73).await;
    let commands = harness.player.commands();
    let [PlayerCommand::Load { media, .. }] = commands.as_slice() else {
        panic!("expected only a load, got {commands:?}");
    };
    assert!(!media.autoplay);
    assert_eq!(media.start_time, 33.0);

    // They do not carry over to the next load, and the app does not hear about
    // the old media while that load is in the pipeline.
    app_command(&mut harness, &transport, "PUSH_MEDIA", 74).await;
    started.notified().await;
    while harness.app_playback_updates.try_recv().is_ok() {}
    harness
        .hub
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Playing,
            current_time: 45.0,
            duration: None,
            idle_reason: None,
        })
        .await
        .unwrap();
    let old = next_json(&mut harness.client).await;
    assert_eq!(old["status"][0]["currentTime"], 45.0);
    // A sender's pause reaches the old media at once and holds for the new one.
    let pause = format!(
        r#"{{"type":"PAUSE","requestId":75,"mediaSessionId":{}}}"#,
        old["status"][0]["mediaSessionId"]
    );
    send(&mut harness.client, ns::MEDIA, &transport, &pause).await;
    let paused = next_json(&mut harness.client).await;
    assert_eq!(paused["status"][0]["playerState"], "PAUSED");
    release.notify_one();
    let heard = harness.app_playback_updates.recv().await.unwrap();
    assert_eq!(heard.player_state, PlayerState::Buffering);
    let _loading = next_json(&mut harness.client).await;
    let buffering = next_json(&mut harness.client).await;
    assert_eq!(buffering["status"][0]["currentTime"], 7.0);
    hub_barrier(&mut harness.client, 76).await;
    let commands = harness.player.commands();
    let [_, PlayerCommand::Pause { .. }, PlayerCommand::Load { media, .. }] = commands.as_slice()
    else {
        panic!("expected a pause and a load, got {commands:?}");
    };
    assert!(!media.autoplay);
}

#[tokio::test]
async fn a_rate_set_while_an_app_load_is_prepared_applies_to_both_media() {
    let (started, release) = (Arc::default(), Arc::default());
    let gate = GatedPipelineProcessor {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    };
    let capabilities = PlayerCapabilities {
        playback_rate: true,
        ..PlayerCapabilities::default()
    };
    let pipeline = MediaPipeline::new(vec![Arc::new(gate)]);
    let mut harness = setup_with_pipeline(capabilities, pipeline).await;
    let transport = launch(&mut harness.client).await;
    send(
        &mut harness.client,
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut harness.client).await;
    app_command(&mut harness, &transport, "PUSH_MEDIA", 70).await;
    started.notified().await;
    release.notify_one();
    media_state(&mut harness.client, "BUFFERING").await;

    app_command(&mut harness, &transport, "PUSH_MEDIA", 71).await;
    started.notified().await;
    let status = media_barrier(&mut harness.client, &transport, 72).await;
    let id = &status["status"][0]["mediaSessionId"];
    let rate = format!(
        r#"{{"type":"SET_PLAYBACK_RATE","requestId":73,"mediaSessionId":{id},"playbackRate":1.5}}"#
    );
    send(&mut harness.client, ns::MEDIA, &transport, &rate).await;
    assert_eq!(next_json(&mut harness.client).await["requestId"], 73);
    // The app hears of it now, in case that load never plays.
    assert_eq!(next_json(&mut harness.client).await["rate"], 1.5);
    release.notify_one();
    media_state(&mut harness.client, "BUFFERING").await;
    assert_eq!(next_json(&mut harness.client).await["rate"], 1.5);
    hub_barrier(&mut harness.client, 74).await;
    let commands = harness.player.commands();
    let [.., PlayerCommand::PlaybackRate { rate, .. }, PlayerCommand::Load { media, .. }] =
        commands.as_slice()
    else {
        panic!("expected a rate and a load, got {commands:?}");
    };
    assert_eq!((*rate, media.playback_rate), (1.5, Some(1.5)));
}

#[tokio::test]
async fn an_app_title_reaches_only_the_media_it_is_about() {
    let (mut harness, transport, playback, started, release) = setup_gated().await;
    app_command(&mut harness, &transport, "PUSH_MEDIA", 70).await;
    started.notified().await;
    release.notify_one();
    media_state(&mut harness.client, "BUFFERING").await;
    let title = |status: &Value| status["status"][0]["media"]["metadata"]["title"].clone();

    // A controller from the launch is about whatever plays.
    playback.update_title("From the launch".into()).await;
    let status = next_json(&mut harness.client).await;
    assert_eq!(title(&status), "From the launch");

    // Other media is on its way, so nobody gets to see a title of this one.
    app_command(&mut harness, &transport, "PUSH_MEDIA", 71).await;
    started.notified().await;
    app_command(&mut harness, &transport, "APP_TITLE", 72).await;
    playback.update_title("Too late".into()).await;
    let status = media_barrier(&mut harness.client, &transport, 73).await;
    assert_eq!(title(&status), "From the launch");
}

#[tokio::test]
async fn the_app_learns_which_media_a_stop_or_a_failed_load_ended() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    use vibecast_messages::IdleReason::{Cancelled, Error};

    // The media that was playing ended first. The hub keeps no media.
    let load = r#"{"type":"LOAD","requestId":10,"media":{"contentId":"fail"}}"#;
    send(&mut harness.client, ns::MEDIA, &transport, load).await;
    let expected = [
        ("abc".into(), Cancelled, false),
        ("fail".into(), Error, true),
    ];
    assert_eq!(endings(&mut harness).await, expected);

    let load = r#"{"type":"LOAD","requestId":12,"media":{"contentId":"next"}}"#;
    send(&mut harness.client, ns::MEDIA, &transport, load).await;
    let stop = r#"{"type":"STOP","requestId":13,"mediaSessionId":4}"#;
    wait_until(|| load_ids(&harness.player).contains(&3)).await;
    send(&mut harness.client, ns::MEDIA, &transport, stop).await;
    assert_eq!(
        endings(&mut harness).await,
        [("next".into(), Cancelled, true)]
    );
}

/// The endings the app hears of, up to the one after which the hub has no media.
async fn endings(harness: &mut Harness) -> Vec<(String, vibecast_messages::IdleReason, bool)> {
    let mut endings = Vec::new();
    while !endings.last().is_some_and(|(_, _, dropped)| *dropped) {
        let updates = harness.app_playback_updates.recv();
        let deadline = std::time::Duration::from_secs(3);
        let state = tokio::time::timeout(deadline, updates).await;
        let state = state.expect("an update").expect("a running app");
        if let (Some(id), Some(reason)) = (state.content_id, state.idle_reason) {
            endings.push((id, reason, state.media_dropped));
        }
    }
    endings
}

/// Read messages until a media status reports `state`.
async fn media_state(client: &mut Framed<DuplexStream, CastCodec>, state: &str) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while next_json(client).await["status"][0]["playerState"] != state {}
    })
    .await
    .unwrap_or_else(|_| panic!("never reported {state}"));
}

#[tokio::test]
async fn app_stop_current_spares_a_load_received_after_its_message() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let client = &mut harness.client;

    // The app reaches the stop only after the hub has accepted another LOAD.
    send(client, FAKE_NS, &transport, r#"{"type":"APP_HOLD"}"#).await;
    send(
        client,
        FAKE_NS,
        &transport,
        r#"{"type":"APP_STOP_CURRENT"}"#,
    )
    .await;
    let load = r#"{"type":"LOAD","requestId":3,"media":{"contentId":"next"}}"#;
    send(client, ns::MEDIA, &transport, load).await;
    media_state(client, "BUFFERING").await;
    harness.app_hold.notify_one();
    send(client, FAKE_NS, &transport, r#"{"type":"PING"}"#).await;
    while next_json(client).await["type"] != "PONG" {}
    hub_barrier(client, 4).await;
    let stopped = |player: &FakePlayer| {
        let commands = player.commands();
        commands
            .iter()
            .filter(|c| matches!(c, PlayerCommand::Stop { .. }))
            .count()
    };
    assert_eq!(stopped(&harness.player), 0);

    // With nothing newer, it stops the media.
    send(
        client,
        FAKE_NS,
        &transport,
        r#"{"type":"APP_STOP_CURRENT"}"#,
    )
    .await;
    media_state(client, "IDLE").await;
    hub_barrier(client, 5).await;
    assert_eq!(stopped(&harness.player), 1);

    // A controller from `resolve_media` stops the media of that LOAD.
    let load = r#"{"type":"LOAD","requestId":6,"media":{"contentId":"stops-itself"}}"#;
    send(client, ns::MEDIA, &transport, load).await;
    media_state(client, "BUFFERING").await;
    harness.app_hold.notify_one();
    media_state(client, "IDLE").await;
    hub_barrier(client, 7).await;
    assert_eq!(stopped(&harness.player), 2);
}

fn app_media() -> PlaybackMedia {
    let stream = PlaybackStream::url("https://93.184.216.34/app.mp4", "video/mp4");
    PlaybackMedia::new("", vec![stream], StreamType::Buffered)
}

/// A harness whose loads wait in the pipeline: each notifies the first `Notify`
/// there and goes on after the second. Also returns the transport and the
/// controller from the app's launch, which knows of no sender LOAD.
async fn setup_gated() -> (
    Harness,
    String,
    Arc<dyn PlaybackController>,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
) {
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let mut harness = setup_with_pipeline(
        PlayerCapabilities::default(),
        MediaPipeline::new(vec![Arc::new(GatedPipelineProcessor {
            started: started.clone(),
            release: release.clone(),
        })]),
    )
    .await;
    let transport = launch(&mut harness.client).await;
    let client = &mut harness.client;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await;
    let playback = harness.app_playback.lock().unwrap().clone().unwrap();
    (harness, transport, playback, started, release)
}

/// Send a LOAD and return the `mediaSessionId` announced for it.
async fn sender_load(harness: &mut Harness, transport: &str, request_id: i64) -> Value {
    let load =
        format!(r#"{{"type":"LOAD","requestId":{request_id},"media":{{"contentId":"abc"}}}}"#);
    send(&mut harness.client, ns::MEDIA, transport, &load).await;
    let loading = next_json(&mut harness.client).await;
    assert_eq!(loading["requestId"], request_id);
    loading["status"][0]["mediaSessionId"].clone()
}

#[tokio::test]
async fn an_app_stop_ends_its_own_load_but_not_a_newer_sender_load() {
    let (mut harness, transport, playback, started, release) = setup_gated().await;
    playback.replace_current(app_media()).await;
    started.notified().await;
    playback.stop_current().await;
    media_state(&mut harness.client, "IDLE").await;

    sender_load(&mut harness, &transport, 10).await;
    started.notified().await;
    playback.stop_current().await;
    // A LOAD_CANCELLED would come before this status.
    hub_barrier(&mut harness.client, 11).await;
    release.notify_one();
    media_state(&mut harness.client, "BUFFERING").await;

    // Nor does it once that LOAD plays.
    playback.stop_current().await;
    hub_barrier(&mut harness.client, 12).await;
    assert_eq!(load_ids(&harness.player), [2]);
}

#[tokio::test]
async fn an_app_load_does_not_replace_a_newer_sender_load() {
    let (mut harness, transport, playback, started, release) = setup_gated().await;
    sender_load(&mut harness, &transport, 10).await;
    started.notified().await;
    playback.replace_current(app_media()).await;
    hub_barrier(&mut harness.client, 11).await;
    release.notify_one();
    media_state(&mut harness.client, "BUFFERING").await;
    // Nor once that LOAD plays: the app's media would reach the pipeline.
    playback.replace_current(app_media()).await;
    hub_barrier(&mut harness.client, 12).await;
    let entered = tokio::time::timeout(std::time::Duration::from_millis(50), started.notified());
    assert!(entered.await.is_err());
    assert_eq!(load_ids(&harness.player), [1]);
}

#[tokio::test]
async fn an_app_that_knows_of_the_sender_load_can_stop_or_replace_it() {
    let (mut harness, transport, _, started, _release) = setup_gated().await;
    for (kind, request_id) in [("APP_STOP_CURRENT", 10), ("APP_REPLACE_CURRENT", 20)] {
        sender_load(&mut harness, &transport, request_id).await;
        started.notified().await;
        let command = format!(r#"{{"type":"{kind}"}}"#);
        send(&mut harness.client, FAKE_NS, &transport, &command).await;
        let cancelled = next_json(&mut harness.client).await;
        assert_eq!(cancelled["type"], "LOAD_CANCELLED", "{kind}");
        assert_eq!(cancelled["requestId"], request_id);
        if kind == "APP_STOP_CURRENT" {
            let _stopped = next_json(&mut harness.client).await;
        }
    }
    started.notified().await;
}

#[tokio::test]
async fn a_plain_app_load_or_stop_ends_any_sender_load() {
    let (mut harness, transport, playback, started, _release) = setup_gated().await;
    for request_id in [10, 20] {
        sender_load(&mut harness, &transport, request_id).await;
        started.notified().await;
        if request_id == 10 {
            playback.stop().await;
        } else {
            playback.load(app_media()).await;
        }
        let cancelled = next_json(&mut harness.client).await;
        assert_eq!(cancelled["type"], "LOAD_CANCELLED");
        assert_eq!(cancelled["requestId"], request_id);
        if request_id == 10 {
            let _stopped = next_json(&mut harness.client).await;
        }
    }
    started.notified().await;
}

/// An app may never hear of such a LOAD: its `resolve_media` can be dropped
/// before it runs.
#[tokio::test]
async fn a_sender_load_that_ended_early_does_not_hold_up_the_app() {
    let (mut harness, transport, playback, _started, release) = setup_gated().await;
    let media_session_id = sender_load(&mut harness, &transport, 10).await;
    let stop = format!(r#"{{"type":"STOP","requestId":11,"mediaSessionId":{media_session_id}}}"#);
    send(&mut harness.client, ns::MEDIA, &transport, &stop).await;
    assert_eq!(
        next_json(&mut harness.client).await["type"],
        "LOAD_CANCELLED"
    );
    assert_eq!(next_json(&mut harness.client).await["requestId"], 11);
    playback.replace_current(app_media()).await;
    // Only the app's load can go on to the player.
    release.notify_one();
    media_state(&mut harness.client, "BUFFERING").await;
    assert_eq!(load_ids(&harness.player), [2]);

    let load = r#"{"type":"LOAD","requestId":13,"media":{"contentId":"fail"}}"#;
    send(&mut harness.client, ns::MEDIA, &transport, load).await;
    while next_json(&mut harness.client).await["type"] != "LOAD_FAILED" {}
    let _idle = next_json(&mut harness.client).await;
    playback.stop_current().await;
    media_state(&mut harness.client, "IDLE").await;
}

/// Otherwise the app could take the replaced LOAD for the newest, and the hub
/// would drop its commands from then on.
#[tokio::test(flavor = "multi_thread")]
async fn a_load_is_resolved_only_after_the_replaced_one_has_ended() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let client = &mut harness.client;
    let load = r#"{"type":"LOAD","requestId":3,"media":{"contentId":"blocks"}}"#;
    send(client, ns::MEDIA, &transport, load).await;
    harness.app_hold.notified().await;
    let load = r#"{"type":"LOAD","requestId":4,"media":{"contentId":"next"}}"#;
    send(client, ns::MEDIA, &transport, load).await;
    media_state(client, "BUFFERING").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let playback = harness.app_playback.lock().unwrap().clone().unwrap();
    playback.stop_current().await;
    media_state(client, "IDLE").await;
}

#[tokio::test]
async fn app_controls_after_the_media_ended_announce_nothing() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    harness
        .hub
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 120.0,
            duration: Some(120.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
        })
        .await
        .unwrap();
    let finished = next_json(&mut harness.client).await;
    assert_eq!(finished["status"][0]["idleReason"], "FINISHED");

    for (kind, request_id) in [("APP_PLAY", 80), ("APP_PAUSE", 81), ("APP_SEEK", 82)] {
        app_command(&mut harness, &transport, kind, request_id).await;
    }
    // A player that can replay the media gets the chance to, and reports it.
    assert!(matches!(
        harness.player.commands().as_slice(),
        [
            PlayerCommand::Load { .. },
            PlayerCommand::Play { .. },
            PlayerCommand::Seek { position: 33.0, .. }
        ]
    ));
}

#[tokio::test]
async fn queue_load_leaves_the_current_media_in_its_reply() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch_and_load(client).await;
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_LOAD","requestId":90,"items":[]}"#,
    )
    .await;
    let reply = next_json(client).await;
    assert_eq!(reply["requestId"], 90);
    assert_eq!(reply["status"][0]["mediaSessionId"], 2);
    assert_eq!(reply["status"][0]["playerState"], "BUFFERING");
}

#[tokio::test]
async fn a_player_error_ends_the_load_for_good() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    harness
        .hub
        .send_player_report(PlayerReport::Error {
            session_id: transport.clone(),
            code: "BOOM".into(),
            message: "failed".into(),
            load_id: None,
        })
        .await
        .unwrap();
    let failed = next_json(&mut harness.client).await;
    assert_eq!(failed["status"][0]["idleReason"], "ERROR");

    // Its proxies are released, so it must not come back to life.
    harness
        .hub
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Paused,
            current_time: 1.0,
            duration: None,
            idle_reason: None,
        })
        .await
        .unwrap();
    hub_barrier(&mut harness.client, 91).await;

    // Nor does a volume change reach the media that is gone.
    report_volume(&harness, &transport, 1.0).await;
    set_receiver_volume(&mut harness.client, 0.9).await;
    let message = r#"{"type":"APP_SET_VOLUME","level":0.8,"muted":false}"#;
    send(&mut harness.client, FAKE_NS, &transport, message).await;
    assert_eq!(
        next_json(&mut harness.client).await["type"],
        "RECEIVER_STATUS"
    );
    assert_eq!(next_json(&mut harness.client).await["type"], "MEDIA_STATUS");
    hub_barrier(&mut harness.client, 92).await;
    assert!(matches!(
        harness.player.commands().as_slice(),
        [PlayerCommand::Load { .. }, PlayerCommand::Stop { .. }]
    ));
}

#[tokio::test]
async fn stop_session_sends_close_to_app_subscribers_before_receiver_status() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;

    // Subscribe a dedicated app sender id so receiver-0 stays subscribed under sender-1.
    client
        .send(message::build_string(
            "sender-app",
            &transport,
            ns::CONNECTION,
            r#"{"type":"CONNECT"}"#.to_string(),
        ))
        .await
        .unwrap();
    let _ = next_json(client).await; // connect status

    send(
        client,
        ns::RECEIVER,
        "receiver-0",
        &format!(r#"{{"type":"STOP","requestId":15,"sessionId":"{transport}"}}"#),
    )
    .await;

    let close_msg = client.next().await.unwrap().unwrap();
    assert_eq!(close_msg.namespace, ns::CONNECTION);
    assert_eq!(close_msg.source_id, transport);
    assert_eq!(close_msg.destination_id, "sender-app");
    let close_json: Value =
        serde_json::from_str(close_msg.payload_utf8.as_deref().unwrap()).unwrap();
    assert_eq!(close_json, serde_json::json!({"type": "CLOSE"}));

    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], 15);
    assert_eq!(status["status"]["applications"], serde_json::json!([]));
}

#[tokio::test]
async fn unknown_transport_replies_with_close_except_for_close() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    send(
        client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;

    // Non-CLOSE message on an unknown transport receives CLOSE from that transport.
    send(
        client,
        ns::MEDIA,
        "ghost-transport",
        r#"{"type":"GET_STATUS","requestId":1}"#,
    )
    .await;
    let reply = client.next().await.unwrap().unwrap();
    assert_eq!(reply.namespace, ns::CONNECTION);
    assert_eq!(reply.source_id, "ghost-transport");
    assert_eq!(reply.destination_id, "sender-1");
    let reply_json: Value = serde_json::from_str(reply.payload_utf8.as_deref().unwrap()).unwrap();
    assert_eq!(reply_json, serde_json::json!({"type": "CLOSE"}));

    // Sending CLOSE to an unknown transport must NOT reply with CLOSE (no loop).
    send(
        client,
        ns::CONNECTION,
        "ghost-transport",
        r#"{"type":"CLOSE"}"#,
    )
    .await;
    // Barrier reply must arrive directly with no intervening CLOSE frame.
    let status = hub_barrier(client, 22).await;
    assert_eq!(status["requestId"], 22);
}

#[tokio::test]
async fn seek_without_a_position_applies_only_the_resume_state() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch_and_load(client).await;
    let request = |id: i64, media_session_id: i64, resume: &str| {
        format!(r#"{{"type":"SEEK","requestId":{id},"mediaSessionId":{media_session_id}{resume}}}"#)
    };
    let get_status = r#"{"type":"GET_STATUS","requestId":1}"#;
    send_as(client, "sender-app", ns::MEDIA, &transport, get_status).await;
    let before = next_json(client).await["status"][0].clone();
    let media_session_id = before["mediaSessionId"].as_i64().unwrap();

    let paused = request(2, media_session_id, r#","resumeState":"PLAYBACK_PAUSE""#);
    send_as(client, "sender-app", ns::MEDIA, &transport, &paused).await;
    let status = next_json(client).await;
    assert_eq!(status["requestId"], 2);
    assert_eq!(status["status"][0]["playerState"], "PAUSED");
    assert_eq!(status["status"][0]["currentTime"], before["currentTime"]);

    let bare = request(3, media_session_id, "");
    send_as(client, "sender-app", ns::MEDIA, &transport, &bare).await;
    let reply = next_json(client).await;
    assert_eq!(reply["type"], "INVALID_REQUEST");
    assert_eq!(reply["requestId"], 3);

    let commands = harness.player.commands();
    assert!(matches!(commands.last(), Some(PlayerCommand::Pause { .. })));
    assert!(!commands
        .iter()
        .any(|command| matches!(command, PlayerCommand::Seek { .. })));
}

#[tokio::test]
async fn app_replies_to_a_peer_that_stops_reading_do_not_stall_hub() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;

    // The peer never CONNECTs, so no broadcast ever finds its queue full.
    let (stalled_server, stalled_client) = tokio::io::duplex(1024);
    let (events_tx, mut events_rx) = mpsc::channel::<ServerEvent>(32);
    tokio::spawn(run_connection(
        stalled_server,
        2,
        Arc::from("stalled-peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let hub = harness.hub.clone();
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if hub.send_server_event(event).await.is_err() {
                break;
            }
        }
    });
    let mut stalled = Framed::new(stalled_client, CastCodec);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let echo = message::build_string("s", &transport, FAKE_NS, r#"{"type":"ECHO"}"#.into());
        while stalled.send(echo.clone()).await.is_ok() {}
    })
    .await
    .expect("a peer that never reads must be disconnected");

    let barrier = hub_barrier(&mut harness.client, 40);
    tokio::time::timeout(std::time::Duration::from_secs(2), barrier)
        .await
        .expect("hub stalled");
}

#[tokio::test]
async fn stalled_peer_close_paths_do_not_stall_hub() {
    let mut harness = setup().await;
    let healthy = &mut harness.client;
    let transport = launch(healthy).await;

    // 1. Unknown-transport flood from a non-reading peer fills its 64-slot queue
    //    and triggers disconnect instead of stalling DeviceHub.
    let (stalled_server, stalled_client) = tokio::io::duplex(1024);
    let (events_tx, mut events_rx) = mpsc::channel::<ServerEvent>(128);
    tokio::spawn(run_connection(
        stalled_server,
        2,
        Arc::from("stalled-peer-1"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let (disc1_tx, disc1_rx) = tokio::sync::oneshot::channel();
    let hub_handle = harness.hub.clone();
    tokio::spawn(async move {
        let mut disc_tx = Some(disc1_tx);
        while let Some(event) = events_rx.recv().await {
            let is_disc = matches!(event, ServerEvent::Disconnected { id: 2, .. });
            if hub_handle.send_server_event(event).await.is_err() {
                break;
            }
            if is_disc {
                if let Some(tx) = disc_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
    });
    let mut stalled = Framed::new(stalled_client, CastCodec);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        for i in 0..80 {
            if stalled
                .send(message::build_string(
                    &format!("stalled-src-{i}"),
                    "ghost-transport",
                    ns::MEDIA,
                    r#"{"type":"GET_STATUS","requestId":1}"#.to_string(),
                ))
                .await
                .is_err()
            {
                break;
            }
        }
        disc1_rx.await.expect("disconnected signal");
    })
    .await
    .expect("unknown-transport flood must disconnect slow peer without stalling hub");
    tokio::time::timeout(std::time::Duration::from_secs(2), hub_barrier(healthy, 30))
        .await
        .expect("unknown-transport CLOSE flood stalled hub");

    // 2. Subscribe MAX_SENDERS_PER_CONN_TRANSPORT (32) distinct source_ids on the
    //    active session plus receiver-0 on a second peer, draining the CONNECT
    //    MEDIA_STATUS replies. Then stop reading, pre-fill part of its 64-slot
    //    outbound queue with GET_STATUS replies (<64 so the peer stays alive),
    //    and send STOP from the healthy peer: stop_session's 32 CLOSE frames must
    //    overflow the queue and disconnect the slow peer without stalling the hub
    //    or RECEIVER_STATUS.
    let (stalled_server2, stalled_client2) = tokio::io::duplex(1024);
    let (events_tx2, mut events_rx2) = mpsc::channel::<ServerEvent>(128);
    tokio::spawn(run_connection(
        stalled_server2,
        3,
        Arc::from("stalled-peer-2"),
        Arc::new(dummy_auth()),
        events_tx2,
    ));
    let (disc2_tx, disc2_rx) = tokio::sync::oneshot::channel();
    let hub_handle = harness.hub.clone();
    tokio::spawn(async move {
        let mut disc_tx = Some(disc2_tx);
        while let Some(event) = events_rx2.recv().await {
            let is_disc = matches!(event, ServerEvent::Disconnected { id: 3, .. });
            if hub_handle.send_server_event(event).await.is_err() {
                break;
            }
            if is_disc {
                if let Some(tx) = disc_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
    });
    let mut stalled2 = Framed::new(stalled_client2, CastCodec);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        stalled2
            .send(message::build_string(
                "stalled-r0",
                "receiver-0",
                ns::CONNECTION,
                r#"{"type":"CONNECT"}"#.to_string(),
            ))
            .await
            .unwrap();
        for i in 0..crate::hub::MAX_SENDERS_PER_CONN_TRANSPORT {
            stalled2
                .send(message::build_string(
                    &format!("stalled-app-{i}"),
                    &transport,
                    ns::CONNECTION,
                    r#"{"type":"CONNECT"}"#.to_string(),
                ))
                .await
                .unwrap();
            let ack = next_json(&mut stalled2).await;
            assert_eq!(ack["type"], "MEDIA_STATUS");
        }
        // Stop reading and queue 40 GET_STATUS replies (fits in the 64-slot
        // outbound queue on its own, but leaves <32 slots free for the 32 CLOSE
        // frames emitted by stop_session).
        for i in 0..40 {
            stalled2
                .send(message::build_string(
                    "stalled-r0",
                    "receiver-0",
                    ns::RECEIVER,
                    format!(r#"{{"type":"GET_STATUS","requestId":{}}}"#, 100 + i),
                ))
                .await
                .unwrap();
        }
    })
    .await
    .expect("subscribing second peer timed out");
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), hub_barrier(healthy, 31))
        .await
        .expect("pre-filling stalled peer timed out");

    // Issue STOP from healthy while stalled2 is still not reading.
    send(
        healthy,
        ns::RECEIVER,
        "receiver-0",
        &format!(r#"{{"type":"STOP","requestId":32,"sessionId":"{transport}"}}"#),
    )
    .await;
    let status = tokio::time::timeout(std::time::Duration::from_secs(2), next_json(healthy))
        .await
        .expect("STOP with stalled subscriber stalled hub");
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], 32);
    assert_eq!(status["status"]["applications"], serde_json::json!([]));
    tokio::time::timeout(std::time::Duration::from_secs(2), disc2_rx)
        .await
        .expect("stop_session overflow must disconnect slow peer")
        .expect("disconnected signal");
}

#[tokio::test]
async fn launch_without_receiver_connect_still_replies_to_requester_with_request_id() {
    let harness = setup().await;
    let mut client_a = harness.client;
    let mut client_b = connect_client(&harness.hub, 2).await;

    // Only client_b subscribes to receiver-0; client_a does NOT send CONNECT.
    send_as(
        &mut client_b,
        "sender-b",
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send_as(
        &mut client_b,
        "sender-b",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"GET_STATUS","requestId":101}"#,
    )
    .await;
    let b_init = next_json(&mut client_b).await;
    assert_eq!(b_init["requestId"], 101);

    send_as(
        &mut client_a,
        "sender-a",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":77,"appId":"APP1"}"#,
    )
    .await;
    let (a_dest, a_msg) = next_json_with_dest(&mut client_a).await;
    let (b_dest, b_msg) = next_json_with_dest(&mut client_b).await;
    assert_eq!(a_dest, "sender-a");
    assert_eq!(a_msg["type"], "RECEIVER_STATUS");
    assert_eq!(a_msg["requestId"], 77);
    assert_eq!(b_dest, "*");
    assert_eq!(b_msg["type"], "RECEIVER_STATUS");
    assert_eq!(b_msg["requestId"], 0);

    harness.hub.shutdown().await;
}

#[tokio::test]
async fn two_senders_on_same_connection_receive_distinct_request_ids() {
    let harness = setup().await;
    let mut client = harness.client;

    send_as(
        &mut client,
        "sender-1",
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send_as(
        &mut client,
        "sender-2",
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send_as(
        &mut client,
        "sender-1",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":88,"appId":"APP1"}"#,
    )
    .await;

    let (d1, m1) = next_json_with_dest(&mut client).await;
    let (d2, m2) = next_json_with_dest(&mut client).await;
    assert_eq!(d1, "sender-1");
    assert_eq!(m1["type"], "RECEIVER_STATUS");
    assert_eq!(m1["requestId"], 88);
    assert_eq!(d2, "sender-2");
    assert_eq!(m2["type"], "RECEIVER_STATUS");
    assert_eq!(m2["requestId"], 0);

    harness.hub.shutdown().await;
}

#[tokio::test]
async fn other_connections_deduplicated_and_subscriptions_capped_per_connection() {
    let harness = setup().await;
    let mut client_a = harness.client;
    let mut client_b = connect_client(&harness.hub, 2).await;

    // Register more distinct sender IDs on client_b than the per-connection cap allows.
    for i in 0..(crate::hub::MAX_SENDERS_PER_CONN_TRANSPORT + 8) {
        send_as(
            &mut client_b,
            &format!("b-{i}"),
            ns::CONNECTION,
            "receiver-0",
            r#"{"type":"CONNECT"}"#,
        )
        .await;
    }
    // Re-connecting an existing sender ID stays accepted.
    send_as(
        &mut client_b,
        "b-0",
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    // Barrier ensures the hub processes all CONNECTs from client_b before LAUNCH.
    send_as(
        &mut client_b,
        "b-0",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"GET_STATUS","requestId":102}"#,
    )
    .await;
    let b_init = next_json(&mut client_b).await;
    assert_eq!(b_init["requestId"], 102);

    // Client A sends LAUNCH: client_b receives a single wildcard frame with requestId 0.
    send_as(
        &mut client_a,
        "sender-a",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":91,"appId":"APP1"}"#,
    )
    .await;
    let (a_dest, a_msg) = next_json_with_dest(&mut client_a).await;
    let (b_dest, b_msg) = next_json_with_dest(&mut client_b).await;
    assert_eq!(a_dest, "sender-a");
    assert_eq!(a_msg["requestId"], 91);
    assert_eq!(b_dest, "*");
    assert_eq!(b_msg["requestId"], 0);

    // A second request from client_a proves no extra fanout frames were queued on client_b.
    send_as(
        &mut client_a,
        "sender-a",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":92,"appId":"APP1"}"#,
    )
    .await;
    let (a_dest2, a_msg2) = next_json_with_dest(&mut client_a).await;
    let (b_dest2, b_msg2) = next_json_with_dest(&mut client_b).await;
    assert_eq!(a_dest2, "sender-a");
    assert_eq!(a_msg2["requestId"], 92);
    assert_eq!(b_dest2, "*");
    assert_eq!(b_msg2["requestId"], 0);

    // When client_b itself sends LAUNCH from b-0, sibling fanout is capped to MAX - 1.
    send_as(
        &mut client_b,
        "b-0",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":93,"appId":"APP1"}"#,
    )
    .await;
    let mut b_count = 0usize;
    let mut saw_correlated = false;
    for _ in 0..crate::hub::MAX_SENDERS_PER_CONN_TRANSPORT {
        let (dest, msg) = next_json_with_dest(&mut client_b).await;
        assert_eq!(msg["type"], "RECEIVER_STATUS");
        if dest == "b-0" {
            assert_eq!(msg["requestId"], 93);
            saw_correlated = true;
        } else {
            assert_eq!(msg["requestId"], 0);
        }
        b_count += 1;
    }
    assert!(saw_correlated);
    assert_eq!(b_count, crate::hub::MAX_SENDERS_PER_CONN_TRANSPORT);

    // Barrier proves no overflow frames beyond the cap were sent to client_b.
    send_as(
        &mut client_b,
        "b-0",
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"GET_STATUS","requestId":103}"#,
    )
    .await;
    let (_, b_after) = next_json_with_dest(&mut client_b).await;
    assert_eq!(b_after["requestId"], 103);

    harness.hub.shutdown().await;
}

#[tokio::test]
async fn hub_forwards_content_id_in_playback_updates() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;

    send(
        &mut harness.client,
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"vid-123","contentType":"application/dash+xml"}}"#,
    )
    .await;

    let first = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        harness.app_playback_updates.recv(),
    )
    .await
    .expect("playback update")
    .expect("channel open");
    assert_eq!(first.content_id.as_deref(), Some("vid-123"));

    harness
        .hub
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Playing,
            current_time: 1.5,
            duration: Some(120.0),
            idle_reason: None,
        })
        .await
        .unwrap();
    let second = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        harness.app_playback_updates.recv(),
    )
    .await
    .expect("playing update")
    .expect("channel open");
    assert_eq!(second.content_id.as_deref(), Some("vid-123"));
    assert_eq!(second.player_state, PlayerState::Playing);

    for (request_id, raw_id) in [(3, ""), (4, "   ")] {
        send(
            &mut harness.client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"LOAD","requestId":{request_id},"media":{{"contentId":"{raw_id}","contentType":"application/dash+xml"}}}}"#
            ),
        )
        .await;
        // Loading over an existing track replaces it; wait for the new track's Buffering update.
        let update = loop {
            let candidate = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                harness.app_playback_updates.recv(),
            )
            .await
            .expect("empty content_id update")
            .expect("channel open");
            if candidate.player_state == PlayerState::Buffering {
                break candidate;
            }
        };
        assert_eq!(update.content_id, None, "raw_id={raw_id:?}");
    }

    send(
        &mut harness.client,
        ns::MEDIA,
        &transport,
        r#"{"type":"STOP","requestId":5,"mediaSessionId":4}"#,
    )
    .await;
    let stopped = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        harness.app_playback_updates.recv(),
    )
    .await
    .expect("stopped update")
    .expect("channel open");
    assert_eq!(stopped.content_id, None);
    assert_eq!(stopped.player_state, PlayerState::Idle);
    assert_eq!(
        stopped.idle_reason,
        Some(vibecast_messages::IdleReason::Cancelled)
    );

    harness.hub.shutdown().await;
}

#[tokio::test]
async fn hub_registers_rewrites_and_unregisters_byte_source_media_proxy() {
    #[derive(Debug)]
    struct TestBytes(bytes::Bytes);

    #[async_trait]
    impl vibecast_sdk::MediaByteSource for TestBytes {
        fn len(&self) -> Option<u64> {
            Some(self.0.len() as u64)
        }

        async fn read_range(
            &self,
            start: u64,
            end_exclusive: Option<u64>,
        ) -> Result<bytes::Bytes, vibecast_sdk::MediaByteError> {
            let start = start as usize;
            let end = end_exclusive
                .map(|e| (e as usize).min(self.0.len()))
                .unwrap_or(self.0.len());
            Ok(self.0.slice(start..end))
        }
    }

    struct ByteSourceApp {
        load_count: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl AppSession for ByteSourceApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            _request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            let n = self
                .load_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n != 1 {
                let source: Arc<dyn vibecast_sdk::MediaByteSource> =
                    Arc::new(TestBytes(bytes::Bytes::from_static(b"hello-audio")));
                // `MediaInfo` names the URL of a manifest.
                let content_type = ["audio/ogg", "application/dash+xml"][n / 2];
                let mut media = PlaybackMedia::new(
                    &ctx.session_id,
                    vec![vibecast_sdk::PlaybackStream::byte_source(
                        source,
                        content_type,
                    )],
                    StreamType::Buffered,
                );
                media.content_id = (n == 2).then(|| "own-id".to_string());
                Ok(media)
            } else {
                Ok(PlaybackMedia::new(
                    &ctx.session_id,
                    vec![vibecast_sdk::PlaybackStream::url(
                        "https://93.184.216.34/next.mp3",
                        "audio/mpeg",
                    )],
                    StreamType::Buffered,
                ))
            }
        }
    }

    struct Provider(Arc<ByteSourceApp>);
    #[async_trait]
    impl AppProvider for Provider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("bytes", &["BYTESAPP"], "Bytes")
        }
        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let app = Arc::new(ByteSourceApp {
        load_count: std::sync::atomic::AtomicUsize::new(0),
    });
    let registry = AppRegistry::new(vec![Arc::new(Provider(app))]).unwrap();
    let player = Arc::new(FakePlayer::default());
    let proxy = Arc::new(FakeProxy::default());
    let settings = SettingsService::new(
        SettingsCatalog::new(vec![
            AppManifest::without_settings("bytes", &["BYTESAPP"], "Bytes").settings,
        ])
        .unwrap(),
        Arc::new(MemorySettingsPersistence::default()),
    )
    .await
    .unwrap();
    let dir = std::env::temp_dir().join(format!("vibecast-hub-bytes-{}", uuid::Uuid::new_v4()));
    let hub = DeviceHub::new(HubConfig {
        identity: DeviceIdentity::new("Test".into(), "Model".into(), "dev-bytes".into()),
        registry,
        player: player.clone(),
        proxy: proxy.clone(),
        http: reqwest::Client::new(),
        data_dir: dir.clone(),
        volume: attenuation_volume(),
        user_agent: "test".into(),
        cast_device_capabilities: "0".into(),
        capabilities: PlayerCapabilities::default(),
        pipeline: MediaPipeline::with_default_negotiator(Vec::new()),
        player_settings: settings.player("p1").unwrap(),
    });
    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    let (events_tx, mut events_rx) = mpsc::channel(64);
    tokio::spawn(run_connection(
        server_end,
        1,
        Arc::from("peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let handle = hub.handle();
    let forward_handle = handle.clone();
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if forward_handle.send_server_event(event).await.is_err() {
                break;
            }
        }
    });
    let hub_task = tokio::spawn(hub.run());
    let mut client = Framed::new(client_end, CastCodec);

    send(
        &mut client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":1,"appId":"BYTESAPP"}"#,
    )
    .await;
    let status = next_json(&mut client).await;
    let transport_id = status["status"]["applications"][0]["transportId"]
        .as_str()
        .unwrap()
        .to_string();

    send(
        &mut client,
        ns::CONNECTION,
        &transport_id,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        &mut client,
        ns::MEDIA,
        &transport_id,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"track-1","streamType":"BUFFERED"}}"#,
    )
    .await;

    // Wait for player Load with rewritten /media/... URL.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut first_url = None;
    while tokio::time::Instant::now() < deadline {
        if let Some(PlayerCommand::Load { media, .. }) = player.commands().first() {
            first_url = Some(media.streams[0].url.clone());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let first_url = first_url.expect("expected player Load for ByteSource");
    assert!(first_url.contains("/media/"), "got {first_url}");
    assert!(first_url.contains("/b0?v="), "got {first_url}");

    // Senders are told about the media, but never its proxy URL.
    loop {
        let message = next_json(&mut client).await;
        assert!(
            !message.to_string().contains("/media/"),
            "proxy URL sent to a sender: {message}"
        );
        if message["status"][0]["playerState"] == "BUFFERING" {
            break;
        }
    }
    assert!(proxy
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|e| e.starts_with("+media:")));

    // Superseding LOAD with a direct URL must unregister the old media handler.
    let events_before = proxy.events.lock().unwrap().len();
    send(
        &mut client,
        ns::MEDIA,
        &transport_id,
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"track-2","streamType":"BUFFERED"}}"#,
    )
    .await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if player
            .commands()
            .iter()
            .filter(|c| matches!(c, PlayerCommand::Load { .. }))
            .count()
            >= 2
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let new_events = proxy.events.lock().unwrap()[events_before..].to_vec();
    assert!(
        new_events.iter().any(|e| e.starts_with("-media:")),
        "superseding load should unregister media proxy, got {new_events:?}"
    );

    send(
        &mut client,
        ns::MEDIA,
        &transport_id,
        r#"{"type":"LOAD","requestId":4,"media":{"contentId":"track-3","streamType":"BUFFERED"}}"#,
    )
    .await;
    loop {
        let next = tokio::time::timeout(std::time::Duration::from_secs(3), next_json(&mut client));
        let message = next.await.expect("a status with the app's own content id");
        assert!(
            !message.to_string().contains("/media/"),
            "proxy URL sent to a sender: {message}"
        );
        let status = &message["status"][0];
        if status["playerState"] == "BUFFERING" && status["media"]["contentId"] == "own-id" {
            assert!(status["media"].get("contentUrl").is_none(), "{message}");
            break;
        }
    }

    handle.shutdown().await;
    let _ = hub_task.await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn hub_propagates_configured_http_timeout_to_launch_and_callbacks() {
    struct TimeoutCapturingApp {
        launch_timeout: Arc<Mutex<Option<std::time::Duration>>>,
        resolve_timeout: Arc<Mutex<Option<std::time::Duration>>>,
    }

    struct TimeoutCapturingSession {
        resolve_timeout: Arc<Mutex<Option<std::time::Duration>>>,
    }

    #[async_trait]
    impl AppProvider for TimeoutCapturingApp {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("timeout-test", &["TIMEOUT_APP"], "Timeout Test")
        }

        async fn launch(
            &self,
            ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            *self.launch_timeout.lock().unwrap() = Some(ctx.http_timeout());
            Ok(Arc::new(TimeoutCapturingSession {
                resolve_timeout: self.resolve_timeout.clone(),
            }))
        }
    }

    #[async_trait]
    impl AppSession for TimeoutCapturingSession {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            _request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            *self.resolve_timeout.lock().unwrap() = Some(ctx.http_timeout());
            Err(MediaResolveError::invalid_request("DONE"))
        }
    }

    let launch_timeout = Arc::new(Mutex::new(None));
    let resolve_timeout = Arc::new(Mutex::new(None));
    let expected = std::time::Duration::from_secs(42);

    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    let (events_tx, mut events_rx) = mpsc::channel(64);
    tokio::spawn(vibecast_cast::run_connection(
        server_end,
        1,
        Arc::from("peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));

    let provider: Arc<dyn AppProvider> = Arc::new(TimeoutCapturingApp {
        launch_timeout: launch_timeout.clone(),
        resolve_timeout: resolve_timeout.clone(),
    });
    let settings = SettingsService::new(
        SettingsCatalog::new(vec![provider.manifest().settings]).expect("catalog"),
        Arc::new(MemorySettingsPersistence::default()),
    )
    .await
    .expect("settings");
    let player_settings = settings.player("player-timeout").expect("player settings");

    let hub = DeviceHub::new(HubConfig {
        identity: DeviceIdentity::new("Living Room".into(), "Chromecast".into(), "dev-t".into()),
        registry: AppRegistry::new(vec![provider]).expect("registry"),
        player: Arc::new(FakePlayer::default()),
        proxy: Arc::new(FakeProxy::default()),
        http: reqwest::Client::new(),
        data_dir: std::env::temp_dir().join("vibecast-core-timeout-test"),
        volume: attenuation_volume(),
        user_agent: String::new(),
        cast_device_capabilities: String::new(),
        capabilities: PlayerCapabilities::default(),
        pipeline: MediaPipeline::default(),
        player_settings,
    })
    .with_http_timeout(expected);
    let handle = hub.handle();
    let forward_handle = handle.clone();
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if forward_handle.send_server_event(event).await.is_err() {
                break;
            }
        }
    });
    let hub_task = tokio::spawn(hub.run());

    let mut client = Framed::new(client_end, CastCodec);
    send(
        &mut client,
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        &mut client,
        ns::RECEIVER,
        "receiver-0",
        r#"{"type":"LAUNCH","requestId":1,"appId":"TIMEOUT_APP"}"#,
    )
    .await;
    let status = next_json(&mut client).await;
    let transport = status["status"]["applications"][0]["transportId"]
        .as_str()
        .expect("transportId")
        .to_string();

    send(
        &mut client,
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut client).await; // initial MEDIA_STATUS
    send(
        &mut client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"x","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    let mut saw_load_failed = false;
    for _ in 0..4 {
        let msg = next_json(&mut client).await;
        if msg["type"] == "LOAD_FAILED" {
            saw_load_failed = true;
            break;
        }
    }
    assert!(saw_load_failed, "expected LOAD_FAILED after resolve_media");

    assert_eq!(*launch_timeout.lock().unwrap(), Some(expected));
    assert_eq!(*resolve_timeout.lock().unwrap(), Some(expected));

    handle.shutdown().await;
    let _ = hub_task.await;
}

/// The ids of every load the player was given, oldest first.
async fn wait_until(mut done: impl FnMut() -> bool) {
    let deadline = std::time::Duration::from_secs(3);
    tokio::time::timeout(deadline, async {
        while !done() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition not met in time");
}

fn load_ids(player: &FakePlayer) -> Vec<u64> {
    player
        .commands()
        .into_iter()
        .filter_map(|command| match command {
            PlayerCommand::Load { load_id, .. } => Some(load_id),
            _ => None,
        })
        .collect()
}

async fn report_state(
    hub: &DeviceHubHandle,
    session_id: &str,
    load_id: u64,
    player_state: PlayerState,
    current_time: f64,
) {
    let idle_reason =
        (player_state == PlayerState::Idle).then_some(vibecast_messages::IdleReason::Finished);
    hub.send_player_report(PlayerReport::State {
        session_id: session_id.to_string(),
        player_state,
        current_time,
        duration: None,
        idle_reason,
        load_id: Some(load_id),
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_replacement_load_stops_the_media_it_was_to_replace() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"fail"}}"#,
    )
    .await;
    while next_json(&mut harness.client).await["type"] != "LOAD_FAILED" {}
    let idle = next_json(&mut harness.client).await;
    assert_eq!(idle["status"][0]["playerState"], "IDLE");
    hub_barrier(&mut harness.client, 90).await;

    let commands = harness.player.commands();
    assert!(
        matches!(commands.last(), Some(PlayerCommand::Stop { session_id }) if *session_id == transport),
        "{commands:?}"
    );
}

#[tokio::test]
async fn reports_about_replaced_media_do_not_touch_its_replacement() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let first = load_ids(&harness.player)[0];

    // While the replacement resolves, the old media is still playing.
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"slow"}}"#,
    )
    .await;
    let loading = next_json(&mut harness.client).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );
    report_state(&harness.hub, &transport, first, PlayerState::Playing, 61.0).await;
    // A status broadcast would arrive ahead of the barrier's reply.
    hub_barrier(&mut harness.client, 90).await;

    harness.app_hold.notify_one();
    loop {
        let status = next_json(&mut harness.client).await;
        if status["status"][0]["playerState"] == "BUFFERING" {
            break;
        }
    }
    let second = *load_ids(&harness.player).last().unwrap();
    assert_ne!(first, second);

    // The old media's end arrives late: the new media keeps its proxies.
    let proxy_events = harness.proxy.events.lock().unwrap().len();
    report_state(&harness.hub, &transport, first, PlayerState::Idle, 120.0).await;
    hub_barrier(&mut harness.client, 91).await;
    assert_eq!(harness.proxy.events.lock().unwrap().len(), proxy_events);

    report_state(&harness.hub, &transport, second, PlayerState::Playing, 1.5).await;
    let playing = next_json(&mut harness.client).await;
    assert_eq!(playing["status"][0]["playerState"], "PLAYING");
    assert_eq!(playing["status"][0]["currentTime"], 1.5);
}

#[tokio::test]
async fn sender_messages_to_a_stuck_app_never_stall_the_hub() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let client = &mut harness.client;
    send(client, FAKE_NS, &transport, r#"{"type":"APP_HOLD"}"#).await;
    // More than the app's job queue holds.
    for _ in 0..=crate::jobs::MAX_QUEUED_APP_JOBS {
        send(client, FAKE_NS, &transport, r#"{"type":"APP_PLAY"}"#).await;
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), hub_barrier(client, 90))
        .await
        .expect("the hub answers while the app is stuck");
}

#[tokio::test]
async fn app_broadcasts_reach_senders_that_joined_after_its_callback_began() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;
    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"APP_HOLD_THEN_BROADCAST"}"#,
    )
    .await;
    hub_barrier(&mut harness.client, 90).await;

    let mut late = connect_client(&harness.hub, 2).await;
    send(
        &mut late,
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let status = next_json(&mut late).await;
    assert_eq!(status["type"], "MEDIA_STATUS");

    harness.app_hold.notify_one();
    let (_, message) = next_json_with_dest(&mut late).await;
    assert_eq!(message["type"], "LATE");
}

#[tokio::test]
async fn app_broadcasts_do_not_wait_for_a_sender_that_does_not_read() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;
    let (stalled_server, stalled_client) = tokio::io::duplex(1024);
    let (events_tx, mut events_rx) = mpsc::channel::<ServerEvent>(32);
    let hub = harness.hub.clone();
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            let _ = hub.send_server_event(event).await;
        }
    });
    tokio::spawn(run_connection(
        stalled_server,
        2,
        Arc::from("stalled"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let mut stalled = Framed::new(stalled_client, CastCodec);
    let mut reading = connect_client(&harness.hub, 3).await;
    for client in [&mut stalled, &mut reading] {
        let connect = r#"{"type":"CONNECT"}"#;
        send(client, ns::CONNECTION, &transport, connect).await;
        assert_eq!(next_json(client).await["type"], "MEDIA_STATUS");
    }

    let request = r#"{"type":"APP_BROADCAST_OFTEN"}"#;
    send(&mut reading, FAKE_NS, &transport, request).await;
    for index in 0..100 {
        let (_, message) = next_json_with_dest(&mut reading).await;
        assert_eq!(message["index"], index);
    }
}

#[tokio::test]
async fn apps_get_the_cloud_device_id() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;
    let request = r#"{"type":"GET_CLOUD_ID"}"#;
    send(&mut harness.client, FAKE_NS, &transport, request).await;
    assert_eq!(next_json(&mut harness.client).await["id"], "cloud-1");
}

/// Apps tell reports about new media from late ones by this.
#[tokio::test]
async fn the_first_update_about_new_media_is_at_its_start() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    while harness.app_playback_updates.try_recv().is_ok() {}
    let client = &mut harness.client;
    let load = r#"{"type":"LOAD","requestId":3,"currentTime":5,"media":{"contentId":"slow"}}"#;
    send_as(client, "sender-app", ns::MEDIA, &transport, load).await;
    assert_eq!(next_json(client).await["requestId"], 3);
    let playback = harness.app_playback.lock().unwrap().clone().unwrap();
    playback.seek(60.0).await;
    hub_barrier(client, 90).await;
    harness.app_hold.notify_one();
    loop {
        let heard = harness.app_playback_updates.recv().await.unwrap();
        if heard.content_id.as_deref() == Some("slow") {
            assert_eq!(heard.player_state, vibecast_sdk::PlayerState::Buffering);
            assert_eq!(heard.current_time, 60.0);
            break;
        }
    }
}

#[tokio::test]
async fn shutdown_waits_for_the_app_to_stop() {
    let mut harness = setup().await;
    launch(&mut harness.client).await;
    harness.hub.shutdown().await;
    assert!(harness.app_stopped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn the_senders_media_category_survives_resolution() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await;
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"abc","mediaCategory":"AUDIO"}}"#,
    )
    .await;
    for _ in 0..3 {
        let status = next_json(client).await;
        assert_eq!(status["status"][0]["media"]["mediaCategory"], "AUDIO");
    }
}

#[tokio::test]
async fn queue_update_for_another_media_session_does_not_seek() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        r#"{"type":"QUEUE_UPDATE","requestId":12,"mediaSessionId":99,"currentTime":45.5}"#,
    )
    .await;
    let reply = next_json(&mut harness.client).await;
    assert_eq!(reply["type"], "INVALID_REQUEST");
    assert_eq!(reply["requestId"], 12);
    assert!(!harness
        .player
        .commands()
        .iter()
        .any(|command| matches!(command, PlayerCommand::Seek { .. })));
}

#[tokio::test]
async fn a_player_that_takes_no_commands_never_stalls_the_hub() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    harness.player.stalled.store(true, Ordering::SeqCst);
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        r#"{"type":"SEEK","requestId":3,"mediaSessionId":2,"currentTime":10.0}"#,
    )
    .await;
    // The status goes out before the command; the barrier needs the hub free.
    let _ = next_json(&mut harness.client).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        hub_barrier(&mut harness.client, 90),
    )
    .await
    .expect("the hub answers while the player is stalled");
    // Shutdown gives up on the player instead of hanging.
    tokio::time::timeout(std::time::Duration::from_secs(10), harness.hub.shutdown())
        .await
        .expect("shutdown is bounded");
}

#[tokio::test]
async fn shutdown_delivers_the_stop_to_the_player() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    harness.hub.shutdown().await;
    assert!(matches!(
        harness.player.commands().last(),
        Some(PlayerCommand::Stop { session_id }) if *session_id == transport
    ));
}

#[tokio::test]
async fn media_without_an_id_is_shown_under_the_id_the_sender_loaded() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await; // connect status
    let load = r#"{"type":"LOAD","requestId":2,"media":{"contentId":"no-id"}}"#;
    send(client, ns::MEDIA, &transport, load).await;
    // LOADING, resolved LOADING, BUFFERING.
    for _ in 0..3 {
        let status = next_json(client).await;
        assert_eq!(status["status"][0]["media"]["contentId"], "no-id");
    }
}

#[tokio::test]
async fn a_reply_to_a_dropped_sender_reaches_nobody_else() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;
    let connect = r#"{"type":"CONNECT"}"#;
    send(&mut harness.client, ns::CONNECTION, &transport, connect).await;
    let _ = next_json(&mut harness.client).await; // connect status

    // A second sender whose message is still queued when the hub drops it.
    let (server_end, client_end) = tokio::io::duplex(64 * 1024);
    let (events_tx, mut events) = mpsc::channel::<ServerEvent>(32);
    tokio::spawn(run_connection(
        server_end,
        2,
        Arc::from("peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let mut dropped = Framed::new(client_end, CastCodec);
    send(&mut dropped, FAKE_NS, &transport, r#"{"type":"PING"}"#).await;
    let connected = events.recv().await.unwrap();
    let message = events.recv().await.unwrap();
    drop(dropped);
    let disconnected = events.recv().await.unwrap();
    assert!(matches!(disconnected, ServerEvent::Disconnected { .. }));
    for event in [connected, disconnected, message] {
        harness.hub.send_server_event(event).await.unwrap();
    }

    // The app's reply to it would come before the reply to this one.
    send(
        &mut harness.client,
        FAKE_NS,
        &transport,
        r#"{"type":"MINE"}"#,
    )
    .await;
    let reply = next_json(&mut harness.client).await;
    assert_eq!(reply["echo"], "MINE");
}

#[tokio::test]
async fn a_volume_set_while_the_player_has_no_media_follows_the_next_load() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    report_volume(&harness, &transport, 1.0).await;
    let stop = r#"{"type":"STOP","requestId":3,"mediaSessionId":2}"#;
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        stop,
    )
    .await;
    assert_eq!(next_json(&mut harness.client).await["requestId"], 3);
    let load = r#"{"type":"LOAD","requestId":4,"media":{"contentId":"slow"}}"#;
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        load,
    )
    .await;
    assert_eq!(next_json(&mut harness.client).await["requestId"], 4);

    set_receiver_volume(&mut harness.client, 0.4).await;
    hub_barrier(&mut harness.client, 5).await;
    // A browser or Kodi would ignore it now.
    assert!(volume_commands(&harness.player).is_empty());

    harness.app_hold.notify_one();
    assert_eq!(
        next_json(&mut harness.client).await["status"][0]["volume"]["level"],
        0.4
    );
    let _ = next_json(&mut harness.client).await; // BUFFERING
    hub_barrier(&mut harness.client, 6).await;
    let commands = harness.player.commands();
    assert!(
        matches!(
            commands.as_slice(),
            [
                PlayerCommand::Load { .. },
                PlayerCommand::Stop { .. },
                PlayerCommand::Load { .. },
                PlayerCommand::Volume { level: 0.4, .. },
            ]
        ),
        "{commands:?}"
    );

    // After media that ended by itself, the player applies it at once. Repeating
    // it after the next Load could undo a change made on the device since.
    let load_id = *load_ids(&harness.player).last().unwrap();
    report_state(&harness.hub, &transport, load_id, PlayerState::Idle, 9.0).await;
    let _ = next_json(&mut harness.client).await; // MEDIA_STATUS
    set_receiver_volume(&mut harness.client, 0.3).await;
    let load = r#"{"type":"LOAD","requestId":7,"media":{"contentId":"next"}}"#;
    let client = &mut harness.client;
    send_as(client, "sender-app", ns::MEDIA, &transport, load).await;
    for _ in 0..3 {
        let _ = next_json(client).await;
    }
    hub_barrier(client, 8).await;
    let commands = harness.player.commands();
    assert!(
        matches!(
            commands[commands.len() - 2..],
            [
                PlayerCommand::Volume { level: 0.3, .. },
                PlayerCommand::Load { .. },
            ]
        ),
        "{commands:?}"
    );
}

fn proxy_events(harness: &Harness) -> Vec<String> {
    harness.proxy.events.lock().unwrap().clone()
}

async fn report_error(harness: &Harness, session_id: &str) {
    let report = PlayerReport::Error {
        session_id: session_id.to_string(),
        code: "BOOM".into(),
        message: "failed".into(),
        load_id: None,
    };
    harness.hub.send_player_report(report).await.unwrap();
}

#[tokio::test]
async fn proxies_last_until_the_media_fails_or_is_replaced_but_not_until_it_ends() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let first = format!("manifest:{transport}-1");
    assert_eq!(proxy_events(&harness), [format!("+{first}")]);

    // Media that ended may be replayed, which fetches its manifest again.
    report_state(&harness.hub, &transport, 1, PlayerState::Idle, 120.0).await;
    let ended = next_json(&mut harness.client).await;
    assert_eq!(ended["status"][0]["idleReason"], "FINISHED");
    assert_eq!(proxy_events(&harness).len(), 1);

    // Each load has its own key, so a late request cannot reach another's.
    let load = r#"{"type":"LOAD","requestId":3,"media":{"contentId":"next"}}"#;
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        load,
    )
    .await;
    for _ in 0..3 {
        let _ = next_json(&mut harness.client).await;
    }
    let events = proxy_events(&harness);
    assert_eq!(events[1], format!("-{first}"));
    assert_eq!(events.last(), Some(&format!("+manifest:{transport}-2")));

    report_error(&harness, &transport).await;
    let failed = next_json(&mut harness.client).await;
    assert_eq!(failed["status"][0]["idleReason"], "ERROR");
    assert!(proxy_events(&harness).contains(&format!("-manifest:{transport}-2")));
}

#[tokio::test]
async fn an_app_load_keeps_what_the_playing_media_needs_until_it_is_ready() {
    let stops = Arc::new(Mutex::new(Vec::new()));
    let (started, release) = (Arc::default(), Arc::default());
    let gate = GatedPipelineProcessor {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    };
    let tracker = StopTrackingProcessor {
        stops: stops.clone(),
    };
    let mut harness = setup_with_pipeline(
        PlayerCapabilities::default(),
        MediaPipeline::new(vec![Arc::new(tracker), Arc::new(gate)]),
    )
    .await;
    let transport = launch(&mut harness.client).await;
    release.notify_one();
    app_command(&mut harness, &transport, "PUSH_MEDIA", 70).await;
    wait_until(|| load_ids(&harness.player) == [1]).await;
    started.notified().await;

    // The processors still serve the first media while the second is processed.
    app_command(&mut harness, &transport, "PUSH_MEDIA", 71).await;
    started.notified().await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(stops.lock().unwrap().is_empty());

    // A third load ends the second one, which had entered the pipeline.
    app_command(&mut harness, &transport, "PUSH_MEDIA", 72).await;
    started.notified().await;
    wait_until(|| *stops.lock().unwrap() == [format!("{transport}-2")]).await;

    release.notify_one();
    wait_until(|| load_ids(&harness.player) == [1, 3]).await;
    wait_until(|| *stops.lock().unwrap() == [2, 1].map(|id| format!("{transport}-{id}"))).await;
}

#[tokio::test]
async fn a_superseded_sender_load_is_answered_with_load_cancelled() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let client = &mut harness.client;
    for (request_id, content_id) in [(3, "slow"), (4, "next")] {
        let load = format!(
            r#"{{"type":"LOAD","requestId":{request_id},"media":{{"contentId":"{content_id}"}}}}"#
        );
        send_as(client, "sender-app", ns::MEDIA, &transport, &load).await;
    }
    assert_eq!(next_json(client).await["requestId"], 3);
    assert_eq!(
        next_json(client).await,
        serde_json::json!({"type": "LOAD_CANCELLED", "requestId": 3})
    );
    let loading = next_json(client).await;
    assert_eq!(loading["type"], "MEDIA_STATUS");
    assert_eq!(loading["requestId"], 4);
}

#[tokio::test]
async fn an_app_that_panics_while_resolving_fails_the_load() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let client = &mut harness.client;
    let load = r#"{"type":"LOAD","requestId":3,"media":{"contentId":"panic"}}"#;
    send_as(client, "sender-app", ns::MEDIA, &transport, load).await;
    assert_eq!(next_json(client).await["requestId"], 3);
    let failed = next_json(client).await;
    assert_eq!(failed["type"], "LOAD_FAILED");
    assert_eq!(failed["requestId"], 3);
}

#[tokio::test]
async fn an_app_seek_meant_for_replaced_media_does_not_move_its_replacement() {
    let mut harness = setup().await;
    let transport = launch(&mut harness.client).await;
    let playback = harness.app_playback.lock().unwrap().clone().unwrap();
    let media = |content_id: &str| {
        let stream = PlaybackStream::url("https://93.184.216.34/a.mp4", "video/mp4");
        let mut media = PlaybackMedia::new("", vec![stream], StreamType::Buffered);
        media.content_id = Some(content_id.to_string());
        media
    };
    playback.load(media("late-seek")).await;
    let heard = harness.app_playback_updates.recv().await.unwrap();
    assert_eq!(heard.content_id.as_deref(), Some("late-seek"));

    // The app moves on while its callback about the first media still runs.
    playback.load(media("next")).await;
    wait_until(|| load_ids(&harness.player) == [1, 2]).await;
    harness.app_hold.notify_one();
    let heard = harness.app_playback_updates.recv().await.unwrap();
    assert_eq!(heard.content_id.as_deref(), Some("next"));
    hub_barrier(&mut harness.client, 90).await;
    assert_eq!(harness.player.commands().len(), 2);

    // A seek outside such a callback is about the current media.
    playback.seek(12.0).await;
    hub_barrier(&mut harness.client, 91).await;
    let commands = harness.player.commands();
    assert!(
        matches!(commands.last(), Some(PlayerCommand::Seek { position, session_id })
            if *position == 12.0 && *session_id == transport),
        "{commands:?}"
    );
}

#[tokio::test]
async fn a_negative_seek_goes_to_the_start() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let client = &mut harness.client;
    let seek = r#"{"type":"SEEK","requestId":3,"mediaSessionId":2,"currentTime":-4.0}"#;
    send_as(client, "sender-app", ns::MEDIA, &transport, seek).await;
    let status = next_json(client).await;
    assert_eq!(status["requestId"], 3);
    assert_eq!(status["status"][0]["currentTime"], 0.0);
    hub_barrier(client, 4).await;
    let commands = harness.player.commands();
    assert!(
        matches!(
            commands.last(),
            Some(PlayerCommand::Seek { position: 0.0, .. })
        ),
        "{commands:?}"
    );
}

#[tokio::test]
async fn an_invalid_connect_does_not_close_the_connection() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    let client = &mut harness.client;
    let connect = r#"{"type":"CONNECT_AGAIN"}"#;
    send(client, ns::CONNECTION, "receiver-0", connect).await;
    send_as(client, "sender-app", ns::CONNECTION, &transport, connect).await;
    hub_barrier(client, 10).await;
    // Both subscriptions still get the broadcasts.
    report_volume(&harness, &transport, 0.3).await;
    let client = &mut harness.client;
    assert_eq!(next_json(client).await["type"], "RECEIVER_STATUS");
    assert_eq!(next_json(client).await["type"], "MEDIA_STATUS");
}

#[tokio::test]
async fn a_failed_launch_tells_every_sender_that_the_old_app_is_gone() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    launch(client).await;
    let connect = r#"{"type":"CONNECT"}"#;
    send_as(client, "sender-2", ns::CONNECTION, "receiver-0", connect).await;
    let launch = r#"{"type":"LAUNCH","requestId":5,"appId":"APP2","credentials":"fail"}"#;
    send_as(client, "sender-2", ns::RECEIVER, "receiver-0", launch).await;
    let error = next_json(client).await;
    assert_eq!(error["type"], "LAUNCH_ERROR");
    assert_eq!(error["requestId"], 5);
    let status = next_json(client).await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["status"]["applications"], serde_json::json!([]));
}

#[tokio::test(start_paused = true)]
async fn a_player_with_whole_percent_steps_confirms_a_volume() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    report_volume(&harness, &transport, 1.0).await;
    set_receiver_volume(&mut harness.client, 0.337).await;
    let commanded = tokio::time::Instant::now();
    report_volume(&harness, &transport, 0.34).await;
    let confirmed = next_json(&mut harness.client).await;
    assert_eq!(confirmed["status"]["volume"]["level"], 0.34);
    assert!(commanded.elapsed() < crate::hub::VOLUME_SETTLE);
    assert_eq!(next_json(&mut harness.client).await["type"], "MEDIA_STATUS");

    // Confirmed, so a change on the device shows at once.
    report_volume(&harness, &transport, 0.7).await;
    let changed = next_json(&mut harness.client).await;
    assert_eq!(changed["status"]["volume"]["level"], 0.7);
}

#[tokio::test(start_paused = true)]
async fn a_change_on_the_device_beats_an_older_volume_waiting_for_a_load() {
    let mut harness = setup().await;
    let transport = launch_and_load(&mut harness.client).await;
    report_volume(&harness, &transport, 1.0).await;
    let client = &mut harness.client;
    let stop = r#"{"type":"STOP","requestId":7,"mediaSessionId":2}"#;
    send_as(client, "sender-app", ns::MEDIA, &transport, stop).await;
    assert_eq!(next_json(client).await["requestId"], 7);
    let volume = r#"{"type":"SET_VOLUME","requestId":8,"volume":{"level":0.2}}"#;
    send(client, ns::RECEIVER, "receiver-0", volume).await;
    assert_eq!(next_json(client).await["requestId"], 8);

    tokio::time::sleep(crate::hub::VOLUME_SETTLE).await;
    report_volume(&harness, &transport, 0.6).await;
    let changed = next_json(&mut harness.client).await;
    assert_eq!(changed["status"]["volume"]["level"], 0.6);

    let load = r#"{"type":"LOAD","requestId":9,"media":{"contentId":"next"}}"#;
    send_as(
        &mut harness.client,
        "sender-app",
        ns::MEDIA,
        &transport,
        load,
    )
    .await;
    for _ in 0..3 {
        let _ = next_json(&mut harness.client).await;
    }
    hub_barrier(&mut harness.client, 10).await;
    assert!(volume_commands(&harness.player).is_empty());
}

struct TestHubHarness {
    handle: DeviceHubHandle,
    hub_task: tokio::task::JoinHandle<()>,
    player: Arc<FakePlayer>,
}

impl TestHubHarness {
    async fn spawn(
        provider: Arc<dyn AppProvider>,
        device_id: &str,
        data_dir_suffix: &str,
        num_clients: usize,
    ) -> (Self, Vec<Framed<DuplexStream, CastCodec>>) {
        Self::spawn_with_capabilities(
            provider,
            device_id,
            data_dir_suffix,
            num_clients,
            PlayerCapabilities::default(),
        )
        .await
    }

    async fn spawn_with_capabilities(
        provider: Arc<dyn AppProvider>,
        device_id: &str,
        data_dir_suffix: &str,
        num_clients: usize,
        capabilities: PlayerCapabilities,
    ) -> (Self, Vec<Framed<DuplexStream, CastCodec>>) {
        Self::spawn_with_capabilities_and_pipeline(
            provider,
            device_id,
            data_dir_suffix,
            num_clients,
            capabilities,
            MediaPipeline::default(),
        )
        .await
    }

    async fn spawn_with_capabilities_and_pipeline(
        provider: Arc<dyn AppProvider>,
        device_id: &str,
        data_dir_suffix: &str,
        num_clients: usize,
        capabilities: PlayerCapabilities,
        pipeline: MediaPipeline,
    ) -> (Self, Vec<Framed<DuplexStream, CastCodec>>) {
        let player = Arc::new(FakePlayer::default());
        let settings = SettingsService::new(
            SettingsCatalog::new(vec![provider.manifest().settings]).expect("catalog"),
            Arc::new(MemorySettingsPersistence::default()),
        )
        .await
        .expect("settings");
        let player_settings = settings
            .player(format!("player-{data_dir_suffix}"))
            .expect("player settings");

        let (events_tx, mut events_rx) = mpsc::channel(64);
        let mut clients = Vec::with_capacity(num_clients);
        for id in 1..=num_clients {
            let (client_end, server_end) = tokio::io::duplex(64 * 1024);
            tokio::spawn(run_connection(
                server_end,
                id as u64,
                Arc::from("peer"),
                Arc::new(dummy_auth()),
                events_tx.clone(),
            ));
            clients.push(Framed::new(client_end, CastCodec));
        }
        drop(events_tx);

        let hub = DeviceHub::new(HubConfig {
            identity: DeviceIdentity::new(
                "Living Room".into(),
                "Chromecast".into(),
                device_id.into(),
            ),
            registry: AppRegistry::new(vec![provider]).expect("registry"),
            player: player.clone(),
            proxy: Arc::new(FakeProxy::default()),
            http: reqwest::Client::new(),
            data_dir: std::env::temp_dir().join(format!("vibecast-{data_dir_suffix}-test")),
            volume: attenuation_volume(),
            user_agent: String::new(),
            cast_device_capabilities: String::new(),
            capabilities,
            pipeline,
            player_settings,
        });
        let handle = hub.handle();
        let forward = handle.clone();
        tokio::spawn(async move {
            while let Some(event) = events_rx.recv().await {
                if forward.send_server_event(event).await.is_err() {
                    break;
                }
            }
        });
        let hub_task = tokio::spawn(hub.run());
        (
            Self {
                handle,
                hub_task,
                player,
            },
            clients,
        )
    }

    async fn shutdown(self) {
        self.handle.shutdown().await;
        let _ = self.hub_task.await;
    }
}

async fn connect_and_launch(
    clients: &mut [Framed<DuplexStream, CastCodec>],
    app_id: &str,
) -> String {
    send(
        &mut clients[0],
        ns::CONNECTION,
        "receiver-0",
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    send(
        &mut clients[0],
        ns::RECEIVER,
        "receiver-0",
        &format!(r#"{{"type":"LAUNCH","requestId":1,"appId":"{app_id}"}}"#),
    )
    .await;
    let status = next_json(&mut clients[0]).await;
    let transport = status["status"]["applications"][0]["transportId"]
        .as_str()
        .expect("transportId")
        .to_string();
    for client in clients.iter_mut() {
        send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
        let _ = next_json(client).await; // initial MEDIA_STATUS
    }
    transport
}

#[tokio::test]
async fn set_playback_rate_validates_session_orders_preload_and_defaults_invalid_load_rate() {
    struct RateApp {
        rate_entered: Arc<tokio::sync::Notify>,
        release_rate: Arc<tokio::sync::Notify>,
        seen_rates: Arc<Mutex<Vec<f64>>>,
        observed_preload: Arc<Mutex<std::collections::HashMap<String, Option<f64>>>>,
    }

    #[async_trait]
    impl AppSession for RateApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            let latest = self.seen_rates.lock().unwrap().last().copied();
            self.observed_preload
                .lock()
                .unwrap()
                .insert(request.media.content_id.clone(), latest);
            Ok(PlaybackMedia {
                session_id: ctx.session_id.clone(),
                streams: vec![PlaybackStream::url(
                    "https://93.184.216.34/book.mp3".to_string(),
                    "audio/mpeg".to_string(),
                )],
                stream_type: StreamType::Buffered,
                content_id: Some(request.media.content_id.clone()),
                title: Some("Book".to_string()),
                subtitle: None,
                artist: None,
                album_artist: None,
                album_name: None,
                track_number: None,
                disc_number: None,
                images: vec![],
                duration: Some(300.0),
                autoplay: true,
                start_time: 0.0,
                playback_rate: Some(9.0),
                custom_data: None,
            })
        }

        async fn on_playback_rate_changed(&self, _ctx: &AppContext, rate: f64) {
            self.rate_entered.notify_one();
            self.release_rate.notified().await;
            self.seen_rates.lock().unwrap().push(rate);
        }
    }

    struct RateProvider(Arc<RateApp>);

    #[async_trait]
    impl AppProvider for RateProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("rate-app", &["RATE_APP"], "Rate App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let app = Arc::new(RateApp {
        rate_entered: Arc::new(tokio::sync::Notify::new()),
        release_rate: Arc::new(tokio::sync::Notify::new()),
        seen_rates: Arc::new(Mutex::new(Vec::new())),
        observed_preload: Arc::new(Mutex::new(std::collections::HashMap::new())),
    });
    let provider: Arc<dyn AppProvider> = Arc::new(RateProvider(app.clone()));
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        provider,
        "dev-r",
        "rate",
        1,
        PlayerCapabilities {
            playback_rate: true,
            ..PlayerCapabilities::default()
        },
    )
    .await;
    let transport = connect_and_launch(&mut clients, "RATE_APP").await;
    let client = &mut clients[0];

    // Pre-LOAD SET_PLAYBACK_RATE omitting mediaSessionId must run BEFORE resolve_media,
    // even when LOAD #2 immediately supersedes LOAD #1.
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":2,"playbackRate":1.75}"#,
    )
    .await;
    app.rate_entered.notified().await;
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"book-1","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":30,"media":{"contentId":"book-2","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    // Wait until LOAD #2 has broadcast its Phase-1 LOADING frame so both LOAD tasks
    // are queued behind `rate_done_rx` before releasing on_playback_rate_changed.
    for _ in 0..8 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS"
            && msg["requestId"] == 30
            && msg["status"][0]["extendedStatus"]["playerState"] == "LOADING"
        {
            break;
        }
    }
    app.release_rate.notify_one();

    let mut media_session_id = None;
    for _ in 0..8 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" {
            if let Some(id) = msg["status"][0]["mediaSessionId"].as_i64() {
                media_session_id = Some(id);
                if msg["status"][0]["playerState"] == "BUFFERING" {
                    break;
                }
            }
        }
    }
    let msid = media_session_id.expect("mediaSessionId");
    {
        let observed = app.observed_preload.lock().unwrap();
        assert_eq!(observed.get("book-2"), Some(&Some(1.75)));
        if let Some(book1_rate) = observed.get("book-1") {
            assert_eq!(*book1_rate, Some(1.75));
        }
    }

    // PlayerCommand::Load must fall back to the default rate (1.0), not 9.0.
    let loaded_rate = harness
        .player
        .commands()
        .into_iter()
        .find_map(|cmd| match cmd {
            PlayerCommand::Load { media, .. } => media.playback_rate,
            _ => None,
        });
    assert_eq!(loaded_rate, Some(1.0));

    // Stale mediaSessionId on active media must return INVALID_MEDIA_SESSION_ID
    // and must NOT invoke on_playback_rate_changed.
    let stale_id = msid + 99;
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"SET_PLAYBACK_RATE","requestId":4,"mediaSessionId":{stale_id},"playbackRate":2.5}}"#
        ),
    )
    .await;
    let err_msg = next_json(client).await;
    assert_eq!(err_msg["type"], "INVALID_REQUEST");
    assert_eq!(err_msg["reason"], "INVALID_MEDIA_SESSION_ID");
    assert_eq!(*app.seen_rates.lock().unwrap(), vec![1.75]);

    harness.shutdown().await;
}

#[tokio::test]
async fn set_playback_rate_in_flight_load_finished_stale_ticks_title_and_multi_sender_disconnect() {
    type UpdateLog = Arc<Mutex<Vec<(Option<String>, PlayerState, f64)>>>;

    struct LifecycleApp {
        load_b_entered: Arc<tokio::sync::Notify>,
        release_load_b: Arc<tokio::sync::Notify>,
        seen_updates: UpdateLog,
        disconnected_senders: Arc<Mutex<Vec<String>>>,
        seen_rates: Arc<Mutex<Vec<f64>>>,
        book_a_ctx: Arc<Mutex<Option<AppContext>>>,
    }

    #[async_trait]
    impl AppSession for LifecycleApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            if request.media.content_id == "book-b" {
                self.load_b_entered.notify_one();
                self.release_load_b.notified().await;
            }
            Ok(PlaybackMedia {
                session_id: ctx.session_id.clone(),
                streams: vec![PlaybackStream::url(
                    format!("https://93.184.216.34/{}.mp3", request.media.content_id),
                    "audio/mpeg".to_string(),
                )],
                stream_type: StreamType::Buffered,
                content_id: Some(request.media.content_id.clone()),
                title: Some(format!("Title {}", request.media.content_id)),
                subtitle: None,
                artist: None,
                album_artist: None,
                album_name: None,
                track_number: None,
                disc_number: None,
                images: vec![],
                duration: Some(300.0),
                autoplay: true,
                start_time: 0.0,
                playback_rate: Some(1.0),
                custom_data: None,
            })
        }

        async fn on_playback_update(&self, ctx: &AppContext, state: vibecast_sdk::PlaybackState) {
            if state.content_id.as_deref() == Some("book-a")
                && state.player_state == PlayerState::Playing
            {
                *self.book_a_ctx.lock().unwrap() = Some(ctx.clone());
            }
            self.seen_updates.lock().unwrap().push((
                state.content_id,
                state.player_state,
                state.current_time,
            ));
        }

        async fn on_playback_rate_changed(&self, _ctx: &AppContext, rate: f64) {
            self.seen_rates.lock().unwrap().push(rate);
        }

        async fn on_sender_disconnected(&self, _ctx: &AppContext, sender_id: &str) {
            self.disconnected_senders
                .lock()
                .unwrap()
                .push(sender_id.to_string());
        }
    }

    struct LifecycleProvider(Arc<LifecycleApp>);

    #[async_trait]
    impl AppProvider for LifecycleProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("lc-app", &["LC_APP"], "Lifecycle App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let app = Arc::new(LifecycleApp {
        load_b_entered: Arc::new(tokio::sync::Notify::new()),
        release_load_b: Arc::new(tokio::sync::Notify::new()),
        seen_updates: Arc::new(Mutex::new(Vec::new())),
        disconnected_senders: Arc::new(Mutex::new(Vec::new())),
        seen_rates: Arc::new(Mutex::new(Vec::new())),
        book_a_ctx: Arc::new(Mutex::new(None)),
    });
    let provider: Arc<dyn AppProvider> = Arc::new(LifecycleProvider(app.clone()));
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        provider,
        "dev-lc",
        "lc",
        2,
        PlayerCapabilities {
            playback_rate: true,
            ..PlayerCapabilities::default()
        },
    )
    .await;
    let transport = connect_and_launch(&mut clients, "LC_APP").await;
    let [client1, client2] = clients.as_mut_slice() else {
        unreachable!()
    };

    // Load book-a and report Playing so book_a_ctx is captured.
    send(
        client1,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"book-a","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    for _ in 0..4 {
        let msg = next_json(client1).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["playerState"] == "BUFFERING" {
            break;
        }
    }
    harness
        .handle
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Playing,
            current_time: 120.0,
            duration: Some(300.0),
            idle_reason: None,
        })
        .await
        .unwrap();
    let _ = next_json(client1).await;
    for _ in 0..20 {
        if app.book_a_ctx.lock().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let book_a_ctx = app.book_a_ctx.lock().unwrap().clone().expect("book_a_ctx");

    // Closing client1 while client2 remains connected must NOT invoke on_sender_disconnected.
    send(client1, ns::CONNECTION, &transport, r#"{"type":"CLOSE"}"#).await;
    // Use a synchronous GET_STATUS round-trip on client2 to fence the hub loop (no fixed sleep).
    send(
        client2,
        ns::MEDIA,
        &transport,
        r#"{"type":"GET_STATUS","requestId":99}"#,
    )
    .await;
    loop {
        let msg = next_json(client2).await;
        if msg["type"] == "MEDIA_STATUS" && msg["requestId"] == 99 {
            break;
        }
    }
    assert!(app.disconnected_senders.lock().unwrap().is_empty());

    // Start LOAD book-b and pause inside resolve_media.
    send(
        client2,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"book-b","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    app.load_b_entered.notified().await;

    // Stale Playing report from book-a during LOAD book-b must be ignored.
    harness
        .handle
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Playing,
            current_time: 500.0,
            duration: Some(300.0),
            idle_reason: None,
        })
        .await
        .unwrap();

    // SET_PLAYBACK_RATE during in-flight LOAD book-b must succeed and override Load rate.
    send(
        client2,
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":4,"playbackRate":1.5}"#,
    )
    .await;
    // Wait for MEDIA_STATUS ack (skipping any prior MEDIA_STATUS frames from LOAD).
    let mut got_rate_ack = false;
    for _ in 0..8 {
        let msg = next_json(client2).await;
        if msg["type"] == "MEDIA_STATUS" && msg["requestId"] == 4 {
            assert_eq!(msg["status"][0]["playbackRate"], 1.5);
            got_rate_ack = true;
            break;
        }
        assert_ne!(
            msg["type"], "INVALID_REQUEST",
            "in-flight LOAD SET_PLAYBACK_RATE failed: {msg}"
        );
        assert_ne!(
            msg["type"], "INVALID_PLAYER_STATE",
            "in-flight LOAD SET_PLAYBACK_RATE failed: {msg}"
        );
    }
    assert!(got_rate_ack);

    app.release_load_b.notify_one();
    for _ in 0..8 {
        let msg = next_json(client2).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["playerState"] == "BUFFERING" {
            let title = msg["status"][0]["media"]["metadata"]["title"].as_str();
            assert_eq!(title, Some("Title book-b"));
            break;
        }
    }
    // Stale update_title from book-a AFTER book-b entered BUFFERING must NOT overwrite book-b's title.
    book_a_ctx
        .playback_controller()
        .update_title("Stale Book A Chapter".to_string())
        .await;
    send(
        client2,
        ns::MEDIA,
        &transport,
        r#"{"type":"GET_STATUS","requestId":100}"#,
    )
    .await;
    loop {
        let msg = next_json(client2).await;
        if msg["type"] == "MEDIA_STATUS" && msg["requestId"] == 100 {
            assert_eq!(
                msg["status"][0]["media"]["metadata"]["title"].as_str(),
                Some("Title book-b")
            );
            break;
        }
    }

    let book_b_rate = harness
        .player
        .commands()
        .into_iter()
        .filter_map(|cmd| match cmd {
            PlayerCommand::Load { media, .. } if media.title.as_deref() == Some("Title book-b") => {
                media.playback_rate
            }
            _ => None,
        })
        .next_back();
    assert_eq!(book_b_rate, Some(1.5));
    assert!(
        !app.seen_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(id, _, t)| id.as_deref() == Some("book-b") && (*t - 500.0).abs() < 0.01),
        "stale book-a tick leaked into book-b"
    );

    // After Idle(Finished), SET_PLAYBACK_RATE omitting mediaSessionId must succeed.
    harness
        .handle
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 300.0,
            duration: Some(300.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
        })
        .await
        .unwrap();
    send(
        client2,
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":5,"playbackRate":2.0}"#,
    )
    .await;
    let mut got_post_finish_ack = false;
    for _ in 0..8 {
        let msg = next_json(client2).await;
        if msg["type"] == "MEDIA_STATUS" && msg["requestId"] == 5 {
            got_post_finish_ack = true;
            break;
        }
        assert_ne!(
            msg["type"], "INVALID_REQUEST",
            "post-Finished failed: {msg}"
        );
        assert_ne!(
            msg["type"], "INVALID_PLAYER_STATE",
            "post-Finished failed: {msg}"
        );
    }
    assert!(got_post_finish_ack);
    for _ in 0..20 {
        if *app.seen_rates.lock().unwrap() == vec![1.5, 2.0] {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(*app.seen_rates.lock().unwrap(), vec![1.5, 2.0]);

    // Closing the final subscriber (client2) MUST invoke on_sender_disconnected once.
    send(client2, ns::CONNECTION, &transport, r#"{"type":"CLOSE"}"#).await;
    for _ in 0..20 {
        if !app.disconnected_senders.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(app.disconnected_senders.lock().unwrap().len(), 1);

    harness.shutdown().await;
}

#[tokio::test]
async fn failed_load_delivers_pending_load_rate_and_idle_error_content_id() {
    struct FailingLoadApp {
        load_entered: Arc<tokio::sync::Notify>,
        release_load: Arc<tokio::sync::Notify>,
        seen_rates: Arc<Mutex<Vec<f64>>>,
        seen_errors: Arc<Mutex<Vec<Option<String>>>>,
    }

    #[async_trait]
    impl AppSession for FailingLoadApp {
        async fn resolve_media(
            &self,
            _ctx: &AppContext,
            request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            self.load_entered.notify_one();
            self.release_load.notified().await;
            Err(MediaResolveError::content_unavailable(format!(
                "FAIL_{}",
                request.media.content_id
            )))
        }

        async fn on_playback_rate_changed(&self, _ctx: &AppContext, rate: f64) {
            self.seen_rates.lock().unwrap().push(rate);
        }

        async fn on_playback_update(&self, _ctx: &AppContext, state: vibecast_sdk::PlaybackState) {
            if state.player_state == PlayerState::Idle
                && state.idle_reason == Some(vibecast_messages::IdleReason::Error)
            {
                self.seen_errors.lock().unwrap().push(state.content_id);
            }
        }
    }

    struct FailProvider(Arc<FailingLoadApp>);
    #[async_trait]
    impl AppProvider for FailProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("fail-app", &["FAIL_APP"], "Fail App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let app = Arc::new(FailingLoadApp {
        load_entered: Arc::new(tokio::sync::Notify::new()),
        release_load: Arc::new(tokio::sync::Notify::new()),
        seen_rates: Arc::new(Mutex::new(Vec::new())),
        seen_errors: Arc::new(Mutex::new(Vec::new())),
    });
    let provider: Arc<dyn AppProvider> = Arc::new(FailProvider(app.clone()));
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        provider,
        "dev-f",
        "fail-load-rate",
        1,
        PlayerCapabilities {
            playback_rate: true,
            ..PlayerCapabilities::default()
        },
    )
    .await;
    let transport = connect_and_launch(&mut clients, "FAIL_APP").await;
    let client = &mut clients[0];

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"fail-book","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    app.load_entered.notified().await;
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":3,"playbackRate":1.5}"#,
    )
    .await;
    for _ in 0..6 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" && msg["requestId"] == 3 {
            break;
        }
    }
    app.release_load.notify_one();
    for _ in 0..6 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["idleReason"] == "ERROR" {
            break;
        }
    }
    for _ in 0..20 {
        if !app.seen_rates.lock().unwrap().is_empty() && !app.seen_errors.lock().unwrap().is_empty()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(*app.seen_rates.lock().unwrap(), vec![1.5]);
    assert_eq!(
        *app.seen_errors.lock().unwrap(),
        vec![Some("fail-book".to_string())]
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn drop_connection_on_closed_client_notifies_sender_disconnected() {
    struct DisconnectApp {
        disconnected: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl AppSession for DisconnectApp {
        async fn resolve_media(
            &self,
            _ctx: &AppContext,
            _request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            Err(MediaResolveError::content_unavailable("UNUSED"))
        }

        async fn on_sender_disconnected(&self, _ctx: &AppContext, sender_id: &str) {
            self.disconnected
                .lock()
                .unwrap()
                .push(sender_id.to_string());
        }
    }

    struct DisconnectProvider(Arc<DisconnectApp>);
    #[async_trait]
    impl AppProvider for DisconnectProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("disc-app", &["DISC_APP"], "Disc App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let app = Arc::new(DisconnectApp {
        disconnected: Arc::new(Mutex::new(Vec::new())),
    });
    let provider: Arc<dyn AppProvider> = Arc::new(DisconnectProvider(app.clone()));
    let (harness, mut clients) = TestHubHarness::spawn(provider, "dev-d", "drop-conn", 1).await;
    let transport = connect_and_launch(&mut clients, "DISC_APP").await;

    // Close the client socket and immediately trigger a hub broadcast so drop_connection
    // runs on SendStatus::Closed before ServerEvent::Disconnected.
    clients.clear();
    harness
        .handle
        .send_player_report(PlayerReport::Volume {
            session_id: Some(transport),
            level: 0.9,
            muted: false,
        })
        .await
        .unwrap();

    for _ in 0..40 {
        if !app.disconnected.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(app.disconnected.lock().unwrap().len(), 1);

    harness.shutdown().await;
}

#[tokio::test]
async fn active_playback_rate_update_title_stop_interrupted_and_eof_disconnect() {
    type IdleUpdates = Arc<Mutex<Vec<(Option<String>, Option<vibecast_messages::IdleReason>)>>>;
    struct ActiveApp {
        seen_rates: Arc<Mutex<Vec<f64>>>,
        playing_ctx: Arc<Mutex<Option<AppContext>>>,
        idle_updates: IdleUpdates,
        disconnected: Arc<Mutex<Vec<String>>>,
        fail_next: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait]
    impl AppSession for ActiveApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            if self.fail_next.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(MediaResolveError::content_unavailable("INTERRUPTED_LOAD"));
            }
            Ok(PlaybackMedia {
                session_id: ctx.session_id.clone(),
                streams: vec![PlaybackStream::url(
                    format!("https://93.184.216.34/{}.mp3", request.media.content_id),
                    "audio/mpeg".to_string(),
                )],
                stream_type: StreamType::Buffered,
                content_id: Some(request.media.content_id.clone()),
                title: Some(format!("Initial {}", request.media.content_id)),
                subtitle: None,
                artist: None,
                album_artist: None,
                album_name: None,
                track_number: None,
                disc_number: None,
                images: vec![],
                duration: Some(300.0),
                autoplay: true,
                start_time: 0.0,
                playback_rate: Some(1.0),
                custom_data: None,
            })
        }

        async fn on_playback_rate_changed(&self, _ctx: &AppContext, rate: f64) {
            self.seen_rates.lock().unwrap().push(rate);
        }

        async fn on_playback_update(&self, ctx: &AppContext, state: vibecast_sdk::PlaybackState) {
            if state.player_state == PlayerState::Playing {
                *self.playing_ctx.lock().unwrap() = Some(ctx.clone());
            }
            if state.player_state == PlayerState::Idle {
                self.idle_updates
                    .lock()
                    .unwrap()
                    .push((state.content_id, state.idle_reason));
            }
        }

        async fn on_sender_disconnected(&self, _ctx: &AppContext, sender_id: &str) {
            self.disconnected
                .lock()
                .unwrap()
                .push(sender_id.to_string());
        }
    }

    struct ActiveProvider(Arc<ActiveApp>);
    #[async_trait]
    impl AppProvider for ActiveProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("active-app", &["ACTIVE_APP"], "Active App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let app = Arc::new(ActiveApp {
        seen_rates: Arc::new(Mutex::new(Vec::new())),
        playing_ctx: Arc::new(Mutex::new(None)),
        idle_updates: Arc::new(Mutex::new(Vec::new())),
        disconnected: Arc::new(Mutex::new(Vec::new())),
        fail_next: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    });
    let provider: Arc<dyn AppProvider> = Arc::new(ActiveProvider(app.clone()));
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        provider,
        "dev-act",
        "active-rate",
        1,
        PlayerCapabilities {
            playback_rate: true,
            ..PlayerCapabilities::default()
        },
    )
    .await;
    let transport = connect_and_launch(&mut clients, "ACTIVE_APP").await;
    let client = &mut clients[0];

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":1,"media":{"contentId":"book-1","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    let mut msid = None;
    for _ in 0..6 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["playerState"] == "BUFFERING" {
            msid = msg["status"][0]["mediaSessionId"].as_i64();
            break;
        }
    }
    let msid = msid.expect("mediaSessionId");

    harness
        .handle
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Playing,
            current_time: 10.0,
            duration: Some(300.0),
            idle_reason: None,
        })
        .await
        .unwrap();
    let _ = next_json(client).await;
    for _ in 0..20 {
        if app.playing_ctx.lock().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let playing_ctx = app
        .playing_ctx
        .lock()
        .unwrap()
        .clone()
        .expect("playing_ctx");

    // Invalid rates rejected with INVALID_REQUEST.
    for (req_id, bad_rate) in [(2, 0.0), (3, 5.0)] {
        send(
            client,
            ns::MEDIA,
            &transport,
            &format!(
                r#"{{"type":"SET_PLAYBACK_RATE","requestId":{req_id},"mediaSessionId":{msid},"playbackRate":{bad_rate}}}"#
            ),
        )
        .await;
        let err = next_json(client).await;
        assert_eq!(err["type"], "INVALID_REQUEST");
    }

    // Missing mediaSessionId on active media rejected with INVALID_MEDIA_SESSION_ID.
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":4,"playbackRate":1.5}"#,
    )
    .await;
    let err = next_json(client).await;
    assert_eq!(err["type"], "INVALID_REQUEST");
    assert_eq!(err["reason"], "INVALID_MEDIA_SESSION_ID");

    // Valid active-media SET_PLAYBACK_RATE updates hub, player, and app.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"SET_PLAYBACK_RATE","requestId":5,"mediaSessionId":{msid},"playbackRate":1.25}}"#
        ),
    )
    .await;
    let ok = next_json(client).await;
    assert_eq!(ok["type"], "MEDIA_STATUS");
    assert_eq!(ok["requestId"], 5);
    assert_eq!(ok["status"][0]["playbackRate"].as_f64(), Some(1.25));
    assert!(harness.player.commands().iter().any(|cmd| matches!(
        cmd,
        PlayerCommand::PlaybackRate { session_id, rate }
            if session_id == &transport && (*rate - 1.25).abs() < f64::EPSILON
    )));

    // Happy-path UpdateTitle broadcasts MEDIA_STATUS and forwards PlayerCommand::UpdateTitle.
    playing_ctx
        .playback_controller()
        .update_title("Chapter 2".to_string())
        .await;
    let title_msg = next_json(client).await;
    assert_eq!(title_msg["type"], "MEDIA_STATUS");
    assert_eq!(
        title_msg["status"][0]["media"]["metadata"]["title"].as_str(),
        Some("Chapter 2")
    );
    assert!(harness.player.commands().iter().any(|cmd| matches!(
        cmd,
        PlayerCommand::UpdateTitle { session_id, title }
            if session_id == &transport && title == "Chapter 2"
    )));

    // Failed replacement LOAD emits Idle(Error) for book-2 AND Idle(Cancelled) for interrupted book-1.
    app.fail_next
        .store(true, std::sync::atomic::Ordering::SeqCst);
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":6,"media":{"contentId":"book-2","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    for _ in 0..8 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["idleReason"] == "ERROR" {
            break;
        }
    }
    for _ in 0..20 {
        if app.idle_updates.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    {
        let updates = app.idle_updates.lock().unwrap();
        assert!(
            updates.contains(&(
                Some("book-2".to_string()),
                Some(vibecast_messages::IdleReason::Error)
            )),
            "expected Idle(Error) for book-2, got {updates:?}"
        );
        assert!(
            updates.contains(&(
                Some("book-1".to_string()),
                Some(vibecast_messages::IdleReason::Cancelled)
            )),
            "expected Idle(Cancelled) for interrupted book-1, got {updates:?}"
        );
    }

    // Sender-initiated STOP on active media emits Idle(Cancelled) with content_id.
    app.fail_next
        .store(false, std::sync::atomic::Ordering::SeqCst);
    app.idle_updates.lock().unwrap().clear();
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":7,"media":{"contentId":"book-3","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    let mut msid3 = None;
    for _ in 0..6 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["playerState"] == "BUFFERING" {
            msid3 = msg["status"][0]["mediaSessionId"].as_i64();
            break;
        }
    }
    let msid3 = msid3.expect("mediaSessionId for book-3");
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(r#"{{"type":"STOP","requestId":8,"mediaSessionId":{msid3}}}"#),
    )
    .await;
    let _ = next_json(client).await;
    for _ in 0..20 {
        if !app.idle_updates.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        *app.idle_updates.lock().unwrap(),
        vec![(
            Some("book-3".to_string()),
            Some(vibecast_messages::IdleReason::Cancelled)
        )]
    );
    assert_eq!(*app.seen_rates.lock().unwrap(), vec![1.25]);

    // Raw socket EOF (ServerEvent::Disconnected) notifies on_sender_disconnected.
    clients.clear();
    for _ in 0..40 {
        if !app.disconnected.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(app.disconnected.lock().unwrap().len(), 1);

    harness.shutdown().await;
}

#[tokio::test]
async fn queue_data_only_load_applies_playback_rate_and_serves_queue_queries_while_loading() {
    use tokio::sync::Notify;

    struct GatedApp {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl AppSession for GatedApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(PlaybackMedia {
                session_id: ctx.session_id.clone(),
                streams: vec![PlaybackStream::url(
                    format!("https://93.184.216.34/{}.mp3", request.media.content_id),
                    "audio/mpeg".to_string(),
                )],
                stream_type: StreamType::Buffered,
                content_id: Some(request.media.content_id.clone()),
                title: Some("Chapter 1".to_string()),
                subtitle: None,
                artist: None,
                album_artist: None,
                album_name: None,
                track_number: None,
                disc_number: None,
                images: vec![],
                duration: Some(300.0),
                autoplay: request.autoplay,
                start_time: request.current_time,
                playback_rate: None,
                custom_data: None,
            })
        }
    }

    struct GatedProvider(Arc<GatedApp>);
    #[async_trait]
    impl AppProvider for GatedProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("gated-app", &["GATED_APP"], "Gated App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let provider: Arc<dyn AppProvider> = Arc::new(GatedProvider(Arc::new(GatedApp {
        entered: entered.clone(),
        release: release.clone(),
    })));
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        provider,
        "dev-q",
        "queue-load",
        1,
        PlayerCapabilities {
            playback_rate: true,
            ..PlayerCapabilities::default()
        },
    )
    .await;
    let transport = connect_and_launch(&mut clients, "GATED_APP").await;
    let client = &mut clients[0];

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "LOAD",
            "requestId": 100,
            "autoplay": true,
            "currentTime": 417.848,
            "playbackRate": 1.5,
            "queueData": {
                "items": [{
                    "autoplay": true,
                    "media": {
                        "contentId": "1705009050",
                        "contentType": "audio/mpeg",
                        "duration": null,
                        "metadata": {"metadataType": 5, "title": "", "images": [{"url": "", "width": 0, "height": 0}]},
                        "streamType": "BUFFERED"
                    },
                    "preloadTime": 0
                }],
                "repeatMode": "REPEAT_OFF",
                "shuffle": false,
                "startIndex": 0,
                "startTime": 417.848
            }
        }"#,
    )
    .await;

    let loading = next_json(client).await;
    assert_eq!(loading["type"], "MEDIA_STATUS");
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );
    assert_eq!(loading["status"][0]["playbackRate"], 1.5);
    let msid = loading["status"][0]["mediaSessionId"]
        .as_i64()
        .expect("loading mediaSessionId");

    entered.notified().await;

    // While still in LOADING (playerState == IDLE), queue queries succeed for the active msid.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(r#"{{"type":"QUEUE_GET_ITEM_IDS","requestId":101,"mediaSessionId":{msid}}}"#),
    )
    .await;
    let ids = next_json(client).await;
    assert_eq!(ids["type"], "QUEUE_ITEM_IDS");
    assert_eq!(ids["requestId"], 101);
    assert_eq!(ids["itemIds"], serde_json::json!([1]));

    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_GET_ITEMS","requestId":102,"mediaSessionId":{msid},"itemIds":[1]}}"#
        ),
    )
    .await;
    let items = next_json(client).await;
    assert_eq!(items["type"], "QUEUE_ITEMS");
    assert_eq!(items["requestId"], 102);
    assert_eq!(items["items"][0]["itemId"], 1);
    assert_eq!(items["items"][0]["media"]["contentId"], "1705009050");

    // Wrong mediaSessionId returns empty results even while LOADING.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_GET_ITEM_IDS","requestId":103,"mediaSessionId":{}}}"#,
            msid + 99
        ),
    )
    .await;
    let wrong_ids = next_json(client).await;
    assert_eq!(wrong_ids["type"], "QUEUE_ITEM_IDS");
    assert_eq!(wrong_ids["itemIds"], serde_json::json!([]));

    release.notify_one();

    let mut buffering = None;
    for _ in 0..4 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["playerState"] == "BUFFERING" {
            buffering = Some(msg);
            break;
        }
    }
    let buffering = buffering.expect("BUFFERING status");
    assert_eq!(
        buffering["status"][0]["supportedMediaCommands"],
        vibecast_messages::media_command::ACTIVE | vibecast_messages::media_command::PLAYBACK_RATE
    );
    assert_eq!(buffering["status"][0]["playbackRate"], 0.0);

    harness
        .handle
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Playing,
            current_time: 417.848,
            duration: Some(300.0),
            idle_reason: None,
        })
        .await
        .unwrap();
    let playing = next_json(client).await;
    assert_eq!(playing["type"], "MEDIA_STATUS");
    assert_eq!(playing["status"][0]["playerState"], "PLAYING");
    assert_eq!(playing["status"][0]["playbackRate"], 1.5);

    let commands = harness.player.commands();
    let load_cmd = commands
        .iter()
        .find_map(|cmd| match cmd {
            PlayerCommand::Load { media, .. } => Some(media),
            _ => None,
        })
        .expect("PlayerCommand::Load");
    assert_eq!(load_cmd.playback_rate, Some(1.5));

    harness.shutdown().await;
}

#[tokio::test]
async fn load_playback_rate_ignored_when_capability_false() {
    struct NoRateApp;

    #[async_trait]
    impl AppSession for NoRateApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            assert_eq!(request.playback_rate, None);
            Ok(PlaybackMedia {
                session_id: ctx.session_id.clone(),
                streams: vec![PlaybackStream::url(
                    format!("https://93.184.216.34/{}.mp3", request.media.content_id),
                    "audio/mpeg".to_string(),
                )],
                stream_type: StreamType::Buffered,
                content_id: Some(request.media.content_id.clone()),
                title: Some("Track".to_string()),
                subtitle: None,
                artist: None,
                album_artist: None,
                album_name: None,
                track_number: None,
                disc_number: None,
                images: vec![],
                duration: Some(120.0),
                autoplay: true,
                start_time: 0.0,
                playback_rate: Some(1.75),
                custom_data: None,
            })
        }
    }

    struct NoRateProvider;
    #[async_trait]
    impl AppProvider for NoRateProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("no-rate-app", &["NO_RATE_APP"], "No Rate App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(Arc::new(NoRateApp))
        }
    }

    let (harness, mut clients) =
        TestHubHarness::spawn(Arc::new(NoRateProvider), "dev-nr", "no-rate", 1).await;
    let transport = connect_and_launch(&mut clients, "NO_RATE_APP").await;
    let client = &mut clients[0];

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":199,"playbackRate":1.5}"#,
    )
    .await;
    let preload_err = next_json(client).await;
    assert_eq!(preload_err["type"], "INVALID_REQUEST");
    assert_eq!(preload_err["reason"], "NOT_SUPPORTED");
    assert_eq!(preload_err["requestId"], 199);

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "LOAD",
            "requestId": 200,
            "playbackRate": 1.5,
            "media": {"contentId": "t1", "contentType": "audio/mpeg", "streamType": "BUFFERED"}
        }"#,
    )
    .await;

    let loading = next_json(client).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );
    assert_eq!(loading["status"][0]["playbackRate"], 1.0);
    assert_eq!(
        loading["status"][0]["supportedMediaCommands"],
        vibecast_messages::media_command::IDLE
    );

    let mut buffering = None;
    for _ in 0..4 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["playerState"] == "BUFFERING" {
            buffering = Some(msg);
            break;
        }
    }
    let buffering = buffering.expect("BUFFERING status");
    let media_session_id = buffering["status"][0]["mediaSessionId"]
        .as_i64()
        .expect("mediaSessionId");
    assert_eq!(
        buffering["status"][0]["supportedMediaCommands"],
        vibecast_messages::media_command::ACTIVE
    );

    harness
        .handle
        .send_player_report(PlayerReport::State {
            load_id: None,
            session_id: transport.clone(),
            player_state: PlayerState::Playing,
            current_time: 1.0,
            duration: Some(120.0),
            idle_reason: None,
        })
        .await
        .unwrap();
    let playing = next_json(client).await;
    assert_eq!(playing["status"][0]["playbackRate"], 1.0);

    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"SET_PLAYBACK_RATE","requestId":201,"mediaSessionId":{media_session_id},"playbackRate":1.5}}"#
        ),
    )
    .await;
    let active_err = next_json(client).await;
    assert_eq!(active_err["type"], "INVALID_REQUEST");
    assert_eq!(active_err["reason"], "NOT_SUPPORTED");
    assert_eq!(active_err["requestId"], 201);

    let commands = harness.player.commands();
    let load_cmd = commands
        .iter()
        .find_map(|cmd| match cmd {
            PlayerCommand::Load { media, .. } => Some(media),
            _ => None,
        })
        .expect("PlayerCommand::Load");
    assert_eq!(load_cmd.playback_rate, Some(1.0));
    assert!(commands
        .iter()
        .all(|cmd| !matches!(cmd, PlayerCommand::PlaybackRate { .. })));

    harness.shutdown().await;
}

#[tokio::test]
async fn app_playback_load_clears_stale_pending_load_rate() {
    struct SupersedeApp {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        controller: Arc<Mutex<Option<Arc<dyn vibecast_sdk::PlaybackController>>>>,
    }

    #[async_trait]
    impl AppSession for SupersedeApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            *self.controller.lock().unwrap() = Some(ctx.playback_controller());
            self.entered.notify_one();
            self.release.notified().await;
            Ok(PlaybackMedia {
                session_id: ctx.session_id.clone(),
                streams: vec![PlaybackStream::url(
                    format!("https://93.184.216.34/{}.mp3", request.media.content_id),
                    "audio/mpeg".to_string(),
                )],
                stream_type: StreamType::Buffered,
                content_id: Some(request.media.content_id.clone()),
                title: Some("Load 1".to_string()),
                subtitle: None,
                artist: None,
                album_artist: None,
                album_name: None,
                track_number: None,
                disc_number: None,
                images: vec![],
                duration: Some(120.0),
                autoplay: true,
                start_time: 0.0,
                playback_rate: None,
                custom_data: None,
            })
        }
    }

    struct SupersedeProvider(Arc<SupersedeApp>);
    #[async_trait]
    impl AppProvider for SupersedeProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("supersede-app", &["SUPERSEDE_APP"], "Supersede App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let controller = Arc::new(Mutex::new(None));
    let provider: Arc<dyn AppProvider> = Arc::new(SupersedeProvider(Arc::new(SupersedeApp {
        entered: entered.clone(),
        release: release.clone(),
        controller: controller.clone(),
    })));
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        provider,
        "dev-sup",
        "supersede-rate",
        1,
        PlayerCapabilities {
            playback_rate: true,
            ..PlayerCapabilities::default()
        },
    )
    .await;
    let transport = connect_and_launch(&mut clients, "SUPERSEDE_APP").await;
    let client = &mut clients[0];

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "LOAD",
            "requestId": 300,
            "playbackRate": 1.0,
            "media": {"contentId": "load-1", "contentType": "audio/mpeg", "streamType": "BUFFERED"}
        }"#,
    )
    .await;
    entered.notified().await;
    let loading = next_json(client).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":301,"playbackRate":2.0}"#,
    )
    .await;
    let rate_ack = next_json(client).await;
    assert_eq!(rate_ack["requestId"], 301);

    let media2 = PlaybackMedia {
        session_id: transport.clone(),
        streams: vec![PlaybackStream::url(
            "https://93.184.216.34/load-2.mp3".to_string(),
            "audio/mpeg".to_string(),
        )],
        stream_type: StreamType::Buffered,
        content_id: Some("load-2".to_string()),
        title: Some("Load 2".to_string()),
        subtitle: None,
        artist: None,
        album_artist: None,
        album_name: None,
        track_number: None,
        disc_number: None,
        images: vec![],
        duration: Some(120.0),
        autoplay: true,
        start_time: 0.0,
        playback_rate: Some(1.25),
        custom_data: None,
    };
    let playback = controller.lock().unwrap().clone().expect("playback handle");
    playback.load(media2).await;

    let mut buffering = None;
    for _ in 0..4 {
        let msg = next_json(client).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["playerState"] == "BUFFERING" {
            buffering = Some(msg);
            break;
        }
    }
    assert!(buffering.is_some(), "expected BUFFERING for load-2");

    let load_cmd = harness
        .player
        .commands()
        .into_iter()
        .find_map(|cmd| match cmd {
            PlayerCommand::Load { media, .. } => Some(media),
            _ => None,
        })
        .expect("PlayerCommand::Load");
    assert_eq!(load_cmd.title.as_deref(), Some("Load 2"));
    assert_eq!(load_cmd.playback_rate, Some(1.25));

    release.notify_one();
    harness.shutdown().await;
}

#[tokio::test]
async fn shutdown_flushes_player_stop_even_when_on_stop_hangs() {
    struct HangingStopApp;

    #[async_trait]
    impl AppSession for HangingStopApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            _request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            let mut media = PlaybackMedia::new(
                ctx.session_id.clone(),
                vec![PlaybackStream::url(
                    "https://93.184.216.34/video.mp4".to_string(),
                    "video/mp4".to_string(),
                )],
                StreamType::Buffered,
            );
            media.content_id = Some("vid-1".to_string());
            media.title = Some("Video".to_string());
            media.duration = Some(60.0);
            Ok(media)
        }

        async fn on_stop(&self, _ctx: &AppContext) {
            std::future::pending::<()>().await;
        }
    }

    struct HangingStopProvider;

    #[async_trait]
    impl AppProvider for HangingStopProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("hang-app", &["HANG_APP"], "Hang App")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(Arc::new(HangingStopApp))
        }
    }

    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        Arc::new(HangingStopProvider),
        "dev-hang",
        "hang",
        1,
        PlayerCapabilities::default(),
    )
    .await;
    let transport = connect_and_launch(&mut clients, "HANG_APP").await;
    send(
        &mut clients[0],
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":2,"media":{"contentId":"vid-1","streamType":"BUFFERED","contentType":"video/mp4"}}"#,
    )
    .await;
    wait_until(|| {
        harness
            .player
            .commands()
            .iter()
            .any(|cmd| matches!(cmd, PlayerCommand::Load { .. }))
    })
    .await;
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        harness.handle.shutdown(),
    )
    .await
    .expect("shutdown stays bounded");
    assert!(
        harness.player.commands().iter().any(
            |cmd| matches!(cmd, PlayerCommand::Stop { session_id } if *session_id == transport)
        ),
        "expected Stop command to be flushed despite hanging on_stop"
    );
}

#[tokio::test]
async fn dropped_preload_playback_rate_does_not_stall_later_loads() {
    struct FloodableRateApp {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        blocked: AtomicBool,
        resolved: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl AppSession for FloodableRateApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            _request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            self.resolved.notify_one();
            let mut media = PlaybackMedia::new(
                ctx.session_id.clone(),
                vec![PlaybackStream::url(
                    "https://93.184.216.34/book.mp3".to_string(),
                    "audio/mpeg".to_string(),
                )],
                StreamType::Buffered,
            );
            media.content_id = Some("book-1".to_string());
            media.title = Some("Book".to_string());
            media.duration = Some(60.0);
            Ok(media)
        }

        async fn on_message(
            &self,
            _ctx: &AppContext,
            _namespace: &str,
            _data: &Value,
        ) -> vibecast_sdk::MessageDisposition {
            if self.blocked.swap(false, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            vibecast_sdk::MessageDisposition::Handled
        }
    }

    struct FloodableRateProvider(Arc<FloodableRateApp>);

    #[async_trait]
    impl AppProvider for FloodableRateProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("flood-app", &["FLOOD_APP"], "Flood App")
                .with_namespaces(&["urn:x-cast:test.flood"])
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let app = Arc::new(FloodableRateApp {
        entered: Arc::new(tokio::sync::Notify::new()),
        release: Arc::new(tokio::sync::Notify::new()),
        blocked: AtomicBool::new(true),
        resolved: Arc::new(tokio::sync::Notify::new()),
    });
    let (_harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        Arc::new(FloodableRateProvider(app.clone())),
        "dev-flood",
        "flood",
        1,
        PlayerCapabilities {
            playback_rate: true,
            ..PlayerCapabilities::default()
        },
    )
    .await;
    let transport = connect_and_launch(&mut clients, "FLOOD_APP").await;
    let client = &mut clients[0];

    // Block the session's job worker inside the first message.
    send(client, "urn:x-cast:test.flood", &transport, r#"{"n":0}"#).await;
    app.entered.notified().await;

    // Fill the app job queue to capacity so the preload SET_PLAYBACK_RATE is dropped.
    for i in 1..=(crate::jobs::MAX_QUEUED_APP_JOBS + 2) {
        send(
            client,
            "urn:x-cast:test.flood",
            &transport,
            &format!(r#"{{"n":{i}}}"#),
        )
        .await;
    }
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":2,"playbackRate":1.5}"#,
    )
    .await;
    assert_eq!(next_json(client).await["type"], "MEDIA_STATUS");
    hub_barrier(client, 91).await;

    // Unblock and drain the queue, then confirm LOAD resolves without the 2s rate wait.
    app.release.notify_one();
    let started = std::time::Instant::now();
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"book-1","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    tokio::time::timeout(
        std::time::Duration::from_millis(800),
        app.resolved.notified(),
    )
    .await
    .expect("LOAD must not stall waiting on a dropped preload SET_PLAYBACK_RATE");
    assert!(started.elapsed() < std::time::Duration::from_millis(800));
}

#[tokio::test]
async fn superseding_idle_load_preserves_held_rate_and_sender_binding() {
    struct RateBindApp {
        seen: std::sync::Mutex<Vec<(f64, Option<u64>)>>,
        seen_notify: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl AppSession for RateBindApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            _request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            Ok(PlaybackMedia::new(
                ctx.session_id.clone(),
                vec![PlaybackStream::url(
                    "https://93.184.216.34/audio.mp3",
                    "audio/mpeg",
                )],
                StreamType::Buffered,
            ))
        }

        async fn on_playback_rate_changed(&self, ctx: &AppContext, rate: f64) {
            self.seen.lock().unwrap().push((rate, ctx.connection_id()));
            ctx.send_custom(
                "urn:x-cast:test.rate",
                serde_json::json!({"type": "RATE_REPLY", "rate": rate}),
            )
            .await;
            self.seen_notify.notify_one();
        }
    }

    struct RateBindProvider(Arc<RateBindApp>);

    #[async_trait]
    impl AppProvider for RateBindProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("rate-bind", &["RATE_BIND"], "Rate Bind")
                .with_namespaces(&["urn:x-cast:test.rate"])
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let (started, release) = (Arc::default(), Arc::default());
    let gate = GatedPipelineProcessor {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    };
    let app = Arc::new(RateBindApp {
        seen: std::sync::Mutex::new(Vec::new()),
        seen_notify: Arc::new(tokio::sync::Notify::new()),
    });
    let pipeline = MediaPipeline::new(vec![Arc::new(gate)]);
    let capabilities = PlayerCapabilities {
        playback_rate: true,
        ..PlayerCapabilities::default()
    };
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities_and_pipeline(
        Arc::new(RateBindProvider(app.clone())),
        "dev-rate-bind",
        "rate-bind",
        2,
        capabilities,
        pipeline,
    )
    .await;
    let transport = connect_and_launch(&mut clients, "RATE_BIND").await;
    send(
        &mut clients[1],
        ns::CONNECTION,
        &transport,
        r#"{"type":"CONNECT"}"#,
    )
    .await;
    let _ = next_json(&mut clients[1]).await;

    // Start Load 1 while idle and pause it in the pipeline.
    send(
        &mut clients[0],
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":1,"media":{"contentId":"first","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    started.notified().await;
    let loading = next_json(&mut clients[0]).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );

    // Sender 0 sets playback rate while Load 1 is pending.
    send(
        &mut clients[0],
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":2,"playbackRate":1.5}"#,
    )
    .await;
    let reply = next_json(&mut clients[0]).await;
    assert_eq!(reply["requestId"], 2);
    assert_eq!(reply["status"][0]["playbackRate"], 1.5);

    // Load 2 supersedes Load 1 before Load 1 finishes.
    send(
        &mut clients[0],
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":3,"media":{"contentId":"second","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    let cancelled = next_json(&mut clients[0]).await;
    assert_eq!(cancelled["type"], "LOAD_CANCELLED");
    assert_eq!(cancelled["requestId"], 1);
    started.notified().await;
    release.notify_one();

    app.seen_notify.notified().await;
    let seen = app.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, 1.5);
    assert!(seen[0].1.is_some());

    // Reply goes only to sender 0 (the requester), not sender 1.
    let mut got_rate_reply = false;
    while let Ok(msg) = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        next_json(&mut clients[0]),
    )
    .await
    {
        if msg["type"] == "RATE_REPLY" {
            got_rate_reply = true;
            assert_eq!(msg["rate"], 1.5);
            break;
        }
    }
    assert!(got_rate_reply, "sender 0 must receive RATE_REPLY");
    while let Ok(msg) = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        next_json(&mut clients[1]),
    )
    .await
    {
        assert_ne!(
            msg["type"], "RATE_REPLY",
            "sender 1 must not receive RATE_REPLY"
        );
    }

    hub_barrier(&mut clients[0], 99).await;
    let commands = harness.player.commands();
    let Some(PlayerCommand::Load { media, .. }) = commands
        .iter()
        .rev()
        .find(|c| matches!(c, PlayerCommand::Load { .. }))
    else {
        panic!("expected Load command, got {commands:?}");
    };
    assert_eq!(media.playback_rate, Some(1.5));
}

#[tokio::test]
async fn stop_discards_held_rate_from_idle_pending_load() {
    struct NoRateApp {
        seen_rates: std::sync::Mutex<Vec<f64>>,
    }

    #[async_trait]
    impl AppSession for NoRateApp {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            _request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            Ok(PlaybackMedia::new(
                ctx.session_id.clone(),
                vec![PlaybackStream::url(
                    "https://93.184.216.34/audio.mp3",
                    "audio/mpeg",
                )],
                StreamType::Buffered,
            ))
        }

        async fn on_playback_rate_changed(&self, _ctx: &AppContext, rate: f64) {
            self.seen_rates.lock().unwrap().push(rate);
        }
    }

    struct NoRateProvider(Arc<NoRateApp>);

    #[async_trait]
    impl AppProvider for NoRateProvider {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("no-rate", &["NO_RATE"], "No Rate")
        }

        async fn launch(
            &self,
            _ctx: &AppContext,
            _credentials: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(self.0.clone())
        }
    }

    let (started, release) = (Arc::default(), Arc::default());
    let gate = GatedPipelineProcessor {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    };
    let app = Arc::new(NoRateApp {
        seen_rates: std::sync::Mutex::new(Vec::new()),
    });
    let pipeline = MediaPipeline::new(vec![Arc::new(gate)]);
    let capabilities = PlayerCapabilities {
        playback_rate: true,
        ..PlayerCapabilities::default()
    };
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities_and_pipeline(
        Arc::new(NoRateProvider(app.clone())),
        "dev-stop-rate",
        "stop-rate",
        1,
        capabilities,
        pipeline,
    )
    .await;
    let transport = connect_and_launch(&mut clients, "NO_RATE").await;

    send(
        &mut clients[0],
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":1,"media":{"contentId":"first","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    started.notified().await;
    let loading = next_json(&mut clients[0]).await;
    assert_eq!(
        loading["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );

    send(
        &mut clients[0],
        ns::MEDIA,
        &transport,
        r#"{"type":"SET_PLAYBACK_RATE","requestId":2,"playbackRate":1.5}"#,
    )
    .await;
    assert_eq!(next_json(&mut clients[0]).await["requestId"], 2);

    let media_session_id = &loading["status"][0]["mediaSessionId"];
    let stop = format!(r#"{{"type":"STOP","requestId":3,"mediaSessionId":{media_session_id}}}"#);
    send(&mut clients[0], ns::MEDIA, &transport, &stop).await;
    loop {
        let msg = next_json(&mut clients[0]).await;
        if msg["requestId"] == 3 {
            assert_eq!(msg["type"], "MEDIA_STATUS");
            assert_eq!(msg["status"][0]["idleReason"], "CANCELLED");
            break;
        }
    }

    send(
        &mut clients[0],
        ns::MEDIA,
        &transport,
        r#"{"type":"LOAD","requestId":4,"media":{"contentId":"second","streamType":"BUFFERED","contentType":"audio/mpeg"}}"#,
    )
    .await;
    started.notified().await;
    release.notify_one();
    loop {
        let msg = next_json(&mut clients[0]).await;
        if msg["type"] == "MEDIA_STATUS" && msg["status"][0]["playerState"] == "BUFFERING" {
            break;
        }
    }
    hub_barrier(&mut clients[0], 99).await;
    assert!(app.seen_rates.lock().unwrap().is_empty());
    let commands = harness.player.commands();
    let Some(PlayerCommand::Load { media, .. }) = commands
        .iter()
        .rev()
        .find(|c| matches!(c, PlayerCommand::Load { .. }))
    else {
        panic!("expected Load command, got {commands:?}");
    };
    assert_eq!(media.playback_rate, Some(1.0));
}

#[tokio::test]
async fn multi_item_queue_auto_advances_preserving_media_session_id_and_playback_rate() {
    let (volumes_tx, _volumes_rx) = mpsc::unbounded_channel();
    let (updates_tx, _updates_rx) = mpsc::unbounded_channel();
    let provider: Arc<dyn AppProvider> = Arc::new(FakeApp {
        launched_setting: Arc::new(Mutex::new(None)),
        playback: Arc::new(Mutex::new(None)),
        volumes: volumes_tx,
        playback_updates: updates_tx,
        hold: Arc::new(tokio::sync::Notify::new()),
        stopped: Arc::new(AtomicBool::new(false)),
    });
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        provider,
        "dev-queue",
        "multi-queue",
        1,
        PlayerCapabilities {
            playback_rate: true,
            ..PlayerCapabilities::default()
        },
    )
    .await;
    let transport = connect_and_launch(&mut clients, "APP1").await;
    let client = &mut clients[0];

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "LOAD",
            "requestId": 100,
            "autoplay": true,
            "currentTime": 12.0,
            "playbackRate": 1.5,
            "queueData": {
                "queueType": "AUDIOBOOK",
                "repeatMode": "REPEAT_OFF",
                "startIndex": 0,
                "items": [
                    {"media": {"contentId": "track-1", "contentType": "audio/mp4", "streamType": "BUFFERED"}},
                    {"media": {"contentId": "track-2", "contentType": "audio/mp4", "streamType": "BUFFERED"}},
                    {"media": {"contentId": "track-3", "contentType": "audio/mp4", "streamType": "BUFFERED"}}
                ]
            }
        }"#,
    )
    .await;

    let _loading1 = next_json(client).await;
    let _resolved1 = next_json(client).await;
    let buffering1 = next_json(client).await;
    assert_eq!(buffering1["status"][0]["playerState"], "BUFFERING");
    let msid = buffering1["status"][0]["mediaSessionId"].as_i64().unwrap();
    assert_eq!(buffering1["status"][0]["currentItemId"], 1);
    assert_eq!(buffering1["status"][0]["media"]["contentId"], "track-1");
    let cmds1 = buffering1["status"][0]["supportedMediaCommands"]
        .as_i64()
        .unwrap();
    assert_ne!(cmds1 & vibecast_messages::media_command::QUEUE_NEXT, 0);
    assert_eq!(cmds1 & vibecast_messages::media_command::QUEUE_PREV, 0);

    // QUEUE_GET_ITEM_IDS returns all 3 items; QUEUE_GET_ITEMS deduplicates requested ids.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(r#"{{"type":"QUEUE_GET_ITEM_IDS","requestId":101,"mediaSessionId":{msid}}}"#),
    )
    .await;
    let ids = next_json(client).await;
    assert_eq!(ids["type"], "QUEUE_ITEM_IDS");
    assert_eq!(ids["itemIds"], serde_json::json!([1, 2, 3]));

    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_GET_ITEMS","requestId":102,"mediaSessionId":{msid},"itemIds":[2,2,3,99]}}"#
        ),
    )
    .await;
    let items = next_json(client).await;
    assert_eq!(items["type"], "QUEUE_ITEMS");
    assert_eq!(items["items"].as_array().unwrap().len(), 2);
    assert_eq!(items["items"][0]["itemId"], 2);
    assert_eq!(items["items"][0]["media"]["contentId"], "track-2");
    assert_eq!(items["items"][1]["itemId"], 3);

    // Finish track 1 -> auto-advances to track 2 without emitting IDLE(FINISHED).
    let load1_id = harness
        .player
        .commands()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            PlayerCommand::Load { load_id, .. } => Some(load_id),
            _ => None,
        })
        .unwrap();
    harness
        .handle
        .send_player_report(PlayerReport::State {
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 100.0,
            duration: Some(100.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
            load_id: Some(load1_id),
        })
        .await
        .unwrap();

    let loading2 = next_json(client).await;
    assert_eq!(
        loading2["status"][0]["extendedStatus"]["playerState"],
        "LOADING"
    );
    assert_eq!(loading2["status"][0]["mediaSessionId"], msid);
    assert_eq!(loading2["status"][0]["currentItemId"], 2);
    let _resolved2 = next_json(client).await;
    let buffering2 = next_json(client).await;
    assert_eq!(buffering2["status"][0]["playerState"], "BUFFERING");
    assert_eq!(buffering2["status"][0]["mediaSessionId"], msid);
    assert_eq!(buffering2["status"][0]["currentItemId"], 2);
    assert_eq!(buffering2["status"][0]["media"]["contentId"], "track-2");
    let cmds2 = buffering2["status"][0]["supportedMediaCommands"]
        .as_i64()
        .unwrap();
    assert_ne!(cmds2 & vibecast_messages::media_command::QUEUE_NEXT, 0);
    assert_ne!(cmds2 & vibecast_messages::media_command::QUEUE_PREV, 0);

    let (load2_id, load2_media) = harness
        .player
        .commands()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            PlayerCommand::Load { load_id, media, .. } => Some((load_id, media)),
            _ => None,
        })
        .unwrap();
    assert_eq!(load2_media.playback_rate, Some(1.5));

    // Finish track 2 -> auto-advances to track 3.
    harness
        .handle
        .send_player_report(PlayerReport::State {
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 100.0,
            duration: Some(100.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
            load_id: Some(load2_id),
        })
        .await
        .unwrap();
    let _loading3 = next_json(client).await;
    let _resolved3 = next_json(client).await;
    let buffering3 = next_json(client).await;
    assert_eq!(buffering3["status"][0]["mediaSessionId"], msid);
    assert_eq!(buffering3["status"][0]["currentItemId"], 3);
    assert_eq!(buffering3["status"][0]["media"]["contentId"], "track-3");
    let cmds3 = buffering3["status"][0]["supportedMediaCommands"]
        .as_i64()
        .unwrap();
    assert_eq!(cmds3 & vibecast_messages::media_command::QUEUE_NEXT, 0);
    assert_ne!(cmds3 & vibecast_messages::media_command::QUEUE_PREV, 0);

    // Finish track 3 -> end of queue -> emits IDLE(FINISHED).
    let load3_id = harness
        .player
        .commands()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            PlayerCommand::Load { load_id, .. } => Some(load_id),
            _ => None,
        })
        .unwrap();
    harness
        .handle
        .send_player_report(PlayerReport::State {
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 100.0,
            duration: Some(100.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
            load_id: Some(load3_id),
        })
        .await
        .unwrap();
    let finished = next_json(client).await;
    assert_eq!(finished["status"][0]["playerState"], "IDLE");
    assert_eq!(finished["status"][0]["idleReason"], "FINISHED");

    harness.shutdown().await;
}

#[tokio::test]
async fn queue_update_jumps_by_item_id_offset_and_repeat_all_wrap() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await;

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "LOAD",
            "requestId": 1,
            "queueData": {
                "items": [
                    {"media": {"contentId": "part-1", "contentType": "audio/mp4"}},
                    {"media": {"contentId": "part-2", "contentType": "audio/mp4"}},
                    {"media": {"contentId": "part-3", "contentType": "audio/mp4"}}
                ]
            }
        }"#,
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let buf1 = next_json(client).await;
    let msid = buf1["status"][0]["mediaSessionId"].as_i64().unwrap();
    assert_eq!(buf1["status"][0]["currentItemId"], 1);

    // Jump directly to item 3 at 45s.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_UPDATE","requestId":2,"mediaSessionId":{msid},"currentItemId":3,"currentTime":45.0}}"#
        ),
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let buf3 = next_json(client).await;
    assert_eq!(buf3["requestId"], 2);
    assert_eq!(buf3["status"][0]["mediaSessionId"], msid);
    assert_eq!(buf3["status"][0]["currentItemId"], 3);
    assert_eq!(buf3["status"][0]["media"]["contentId"], "part-3");
    assert_eq!(buf3["status"][0]["currentTime"], 45.0);

    // Unknown currentItemId returns INVALID_REQUEST and must NOT mutate repeatMode.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_UPDATE","requestId":3,"mediaSessionId":{msid},"repeatMode":"REPEAT_SINGLE","currentItemId":99}}"#
        ),
    )
    .await;
    let invalid = next_json(client).await;
    assert_eq!(invalid["type"], "INVALID_REQUEST");
    assert_eq!(invalid["requestId"], 3);
    assert_eq!(invalid["reason"], "INVALID_ITEM_ID");

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{"type":"GET_STATUS","requestId":30}"#,
    )
    .await;
    let unchanged = next_json(client).await;
    assert_eq!(unchanged["status"][0]["repeatMode"], "REPEAT_OFF");

    // Relative jump -2 goes from item 3 to item 1.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(r#"{{"type":"QUEUE_UPDATE","requestId":4,"mediaSessionId":{msid},"jump":-2}}"#),
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let back1 = next_json(client).await;
    assert_eq!(back1["status"][0]["currentItemId"], 1);
    assert_eq!(back1["status"][0]["media"]["contentId"], "part-1");

    // Enable REPEAT_ALL, then jump -1 wraps to item 3.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_UPDATE","requestId":5,"mediaSessionId":{msid},"repeatMode":"REPEAT_ALL"}}"#
        ),
    )
    .await;
    let repeat_status = next_json(client).await;
    assert_eq!(repeat_status["requestId"], 5);
    assert_eq!(repeat_status["status"][0]["repeatMode"], "REPEAT_ALL");
    let cmds = repeat_status["status"][0]["supportedMediaCommands"]
        .as_i64()
        .unwrap();
    assert_ne!(cmds & vibecast_messages::media_command::QUEUE_PREV, 0);

    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(r#"{{"type":"QUEUE_UPDATE","requestId":6,"mediaSessionId":{msid},"jump":-1}}"#),
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let wrapped = next_json(client).await;
    assert_eq!(wrapped["status"][0]["currentItemId"], 3);
    assert_eq!(wrapped["status"][0]["media"]["contentId"], "part-3");

    // Mismatched mediaSessionId on QUEUE_UPDATE is rejected without mutating repeatMode or item.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_UPDATE","requestId":7,"mediaSessionId":{},"currentItemId":1,"repeatMode":"REPEAT_OFF","jump":1}}"#,
            msid + 99
        ),
    )
    .await;
    let bad_sess = next_json(client).await;
    assert_eq!(bad_sess["type"], "INVALID_REQUEST");
    assert_eq!(bad_sess["reason"], "INVALID_MEDIA_SESSION_ID");

    // Combined currentItemId + jump landing back on the current item (3) still applies currentTime seek.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_UPDATE","requestId":8,"mediaSessionId":{msid},"currentItemId":2,"jump":1,"currentTime":42.0}}"#
        ),
    )
    .await;
    let seek_status = next_json(client).await;
    assert_eq!(seek_status["requestId"], 8);
    assert!(
        harness.player.commands().iter().any(
            |c| matches!(c, PlayerCommand::Seek { position, .. } if (*position - 42.0).abs() < 0.01)
        ),
        "expected Seek to 42.0 when currentItemId + jump lands on current item"
    );

    // REPEAT_ALL auto-advance on last item (item 3) wraps back to item 1.
    let load_id_3 = harness
        .player
        .commands()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            PlayerCommand::Load { load_id, .. } => Some(load_id),
            _ => None,
        })
        .unwrap();
    harness
        .hub
        .send_player_report(PlayerReport::State {
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 100.0,
            duration: Some(100.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
            load_id: Some(load_id_3),
        })
        .await
        .unwrap();
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let auto_wrapped = next_json(client).await;
    assert_eq!(auto_wrapped["status"][0]["currentItemId"], 1);
    assert_eq!(auto_wrapped["status"][0]["media"]["contentId"], "part-1");
    assert_eq!(auto_wrapped["status"][0]["mediaSessionId"], msid);

    harness.hub.shutdown().await;
}

#[tokio::test]
async fn queue_load_with_items_and_repeat_single_replays_current_item() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await;

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "QUEUE_LOAD",
            "requestId": 10,
            "startIndex": 1,
            "repeatMode": "REPEAT_SINGLE",
            "items": [
                {"media": {"contentId": "a", "contentType": "audio/mpeg"}},
                {"media": {"contentId": "b", "contentType": "audio/mpeg"}}
            ]
        }"#,
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let buf = next_json(client).await;
    let msid = buf["status"][0]["mediaSessionId"].as_i64().unwrap();
    assert_eq!(buf["status"][0]["currentItemId"], 2);
    assert_eq!(buf["status"][0]["repeatMode"], "REPEAT_SINGLE");
    assert_eq!(buf["status"][0]["media"]["contentId"], "b");

    let load_id = harness
        .player
        .commands()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            PlayerCommand::Load { load_id, .. } => Some(load_id),
            _ => None,
        })
        .unwrap();
    harness
        .hub
        .send_player_report(PlayerReport::State {
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 60.0,
            duration: Some(60.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
            load_id: Some(load_id),
        })
        .await
        .unwrap();
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let replayed = next_json(client).await;
    assert_eq!(replayed["status"][0]["mediaSessionId"], msid);
    assert_eq!(replayed["status"][0]["currentItemId"], 2);
    assert_eq!(replayed["status"][0]["media"]["contentId"], "b");

    harness.hub.shutdown().await;
}

#[tokio::test]
async fn queue_items_sanitizes_secrets_while_replay_and_jump_preserve_source_media() {
    type SeenMedia = Arc<
        Mutex<
            Vec<(
                Option<String>,
                Option<serde_json::Value>,
                Option<serde_json::Value>,
            )>,
        >,
    >;
    struct UrlRequiredApp {
        seen_urls: SeenMedia,
    }
    struct UrlRequiredSession {
        seen_urls: SeenMedia,
    }
    #[async_trait]
    impl AppProvider for UrlRequiredApp {
        fn manifest(&self) -> AppManifest {
            AppManifest::without_settings("urlreq", &["URLREQ"], "URL Req")
        }
        async fn launch(
            &self,
            _ctx: &AppContext,
            _creds: LaunchCredentials,
        ) -> Result<Arc<dyn AppSession>, LaunchError> {
            Ok(Arc::new(UrlRequiredSession {
                seen_urls: self.seen_urls.clone(),
            }))
        }
    }
    #[async_trait]
    impl AppSession for UrlRequiredSession {
        async fn resolve_media(
            &self,
            ctx: &AppContext,
            request: &LoadRequest,
        ) -> Result<PlaybackMedia, MediaResolveError> {
            let url = request
                .media
                .content_url
                .clone()
                .ok_or_else(|| MediaResolveError::invalid_request("MISSING_CONTENT_URL"))?;
            self.seen_urls.lock().unwrap().push((
                Some(url.clone()),
                request.media.custom_data.clone(),
                request.custom_data.clone(),
            ));
            Ok(PlaybackMedia {
                content_id: Some(request.media.content_id.clone()),
                autoplay: request.autoplay,
                start_time: request.current_time,
                custom_data: request.media.custom_data.clone(),
                ..PlaybackMedia::new(
                    ctx.session_id.clone(),
                    vec![PlaybackStream::url(url, "audio/mp4")],
                    StreamType::Buffered,
                )
            })
        }
    }

    let seen: SeenMedia = Arc::new(Mutex::new(Vec::new()));
    let provider: Arc<dyn AppProvider> = Arc::new(UrlRequiredApp {
        seen_urls: seen.clone(),
    });
    let (harness, mut clients) = TestHubHarness::spawn_with_capabilities(
        provider,
        "dev-sec-q",
        "sec-queue",
        1,
        PlayerCapabilities::default(),
    )
    .await;
    let transport = connect_and_launch(&mut clients, "URLREQ").await;
    let client = &mut clients[0];

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "LOAD",
            "requestId": 1,
            "customData": {"tenant": "shared"},
            "queueData": {
                "repeatMode": "REPEAT_OFF",
                "items": [
                    {
                        "media": {
                            "contentId": "https://user:pass@93.184.216.34/track/1?token=secret1",
                            "contentUrl": "https://93.184.216.34/track/1?token=secret1",
                            "contentType": "audio/mp4",
                            "customData": {"auth": "cred1"}
                        }
                    },
                    {
                        "media": {
                            "contentId": "HTTPS://user:pass@93.184.216.34/track/2?token=secret2#frag",
                            "contentUrl": "HTTPS://93.184.216.34/track/2?token=secret2#frag",
                            "contentType": "audio/mp4",
                            "customData": {"auth": "cred2"}
                        }
                    }
                ]
            }
        }"#,
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let buf1 = next_json(client).await;
    let msid = buf1["status"][0]["mediaSessionId"].as_i64().unwrap();

    // MEDIA_STATUS and QUEUE_GET_ITEMS must NOT leak contentUrl, customData, userinfo,
    // or query tokens on either the active item (item 1) or unresolved item 2.
    assert_eq!(
        buf1["status"][0]["media"]["contentId"],
        "https://93.184.216.34/track/1"
    );
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_GET_ITEMS","requestId":2,"mediaSessionId":{msid},"itemIds":[1,2]}}"#
        ),
    )
    .await;
    let qitems = next_json(client).await;
    assert_eq!(qitems["type"], "QUEUE_ITEMS");
    assert!(qitems["items"][0]["media"].get("contentUrl").is_none());
    assert!(qitems["items"][0]["media"].get("customData").is_none());
    assert_eq!(
        qitems["items"][0]["media"]["contentId"],
        "https://93.184.216.34/track/1"
    );
    assert!(qitems["items"][1]["media"].get("contentUrl").is_none());
    assert!(qitems["items"][1]["media"].get("customData").is_none());
    assert_eq!(
        qitems["items"][1]["media"]["contentId"],
        "HTTPS://93.184.216.34/track/2"
    );

    // Combined repeatMode + jump: from item 1 with REPEAT_OFF, setting REPEAT_ALL + jump -1 wraps to item 2.
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_UPDATE","requestId":3,"mediaSessionId":{msid},"repeatMode":"REPEAT_ALL","jump":-1}}"#
        ),
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let buf2 = next_json(client).await;
    assert_eq!(buf2["status"][0]["currentItemId"], 2);
    assert_eq!(buf2["status"][0]["repeatMode"], "REPEAT_ALL");

    // Combined currentItemId + jump: base item 2 + jump -1 jumps back to item 1,
    // and item 1 STILL has its original contentUrl + customData!
    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_UPDATE","requestId":4,"mediaSessionId":{msid},"currentItemId":2,"jump":-1}}"#
        ),
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let buf1_again = next_json(client).await;
    assert_eq!(buf1_again["status"][0]["currentItemId"], 1);

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    assert_eq!(
        recorded[0],
        (
            Some("https://93.184.216.34/track/1?token=secret1".into()),
            Some(serde_json::json!({"auth": "cred1"})),
            Some(serde_json::json!({"tenant": "shared"}))
        )
    );
    assert_eq!(
        recorded[1],
        (
            Some("HTTPS://93.184.216.34/track/2?token=secret2#frag".into()),
            Some(serde_json::json!({"auth": "cred2"})),
            Some(serde_json::json!({"tenant": "shared"}))
        )
    );
    assert_eq!(
        recorded[2],
        (
            Some("https://93.184.216.34/track/1?token=secret1".into()),
            Some(serde_json::json!({"auth": "cred1"})),
            Some(serde_json::json!({"tenant": "shared"}))
        )
    );

    // Single-item LOAD promoted to REPEAT_SINGLE also replays with original contentUrl + customData.
    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "LOAD",
            "requestId": 5,
            "media": {
                "contentId": "single-1",
                "contentUrl": "https://93.184.216.34/single.mp4?token=single",
                "contentType": "audio/mp4",
                "customData": {"auth": "single-cred"}
            }
        }"#,
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let single_buf = next_json(client).await;
    let single_msid = single_buf["status"][0]["mediaSessionId"].as_i64().unwrap();

    send(
        client,
        ns::MEDIA,
        &transport,
        &format!(
            r#"{{"type":"QUEUE_UPDATE","requestId":6,"mediaSessionId":{single_msid},"repeatMode":"REPEAT_SINGLE"}}"#
        ),
    )
    .await;
    let _ = next_json(client).await;

    let single_load_id = harness
        .player
        .commands()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            PlayerCommand::Load { load_id, .. } => Some(load_id),
            _ => None,
        })
        .unwrap();
    harness
        .handle
        .send_player_report(PlayerReport::State {
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 10.0,
            duration: Some(10.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
            load_id: Some(single_load_id),
        })
        .await
        .unwrap();
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let single_replay = next_json(client).await;
    assert_eq!(single_replay["status"][0]["mediaSessionId"], single_msid);
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        &(
            Some("https://93.184.216.34/single.mp4?token=single".into()),
            Some(serde_json::json!({"auth": "single-cred"})),
            None
        )
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn auto_advance_notifies_app_of_finished_and_never_reports_cancelled_on_next_failure() {
    let mut harness = setup().await;
    let client = &mut harness.client;
    let transport = launch(client).await;
    send(client, ns::CONNECTION, &transport, r#"{"type":"CONNECT"}"#).await;
    let _ = next_json(client).await;

    send(
        client,
        ns::MEDIA,
        &transport,
        r#"{
            "type": "LOAD",
            "requestId": 1,
            "queueData": {
                "items": [
                    {"media": {"contentId": "ok-track", "contentType": "audio/mp4"}},
                    {"media": {"contentId": "fail", "contentType": "audio/mp4"}}
                ]
            }
        }"#,
    )
    .await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;
    let _ = next_json(client).await;

    let load1_id = harness
        .player
        .commands()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            PlayerCommand::Load { load_id, .. } => Some(load_id),
            _ => None,
        })
        .unwrap();
    harness
        .hub
        .send_player_report(PlayerReport::State {
            session_id: transport.clone(),
            player_state: PlayerState::Idle,
            current_time: 50.0,
            duration: Some(50.0),
            idle_reason: Some(vibecast_messages::IdleReason::Finished),
            load_id: Some(load1_id),
        })
        .await
        .unwrap();

    // Item 2 ("fail") fails to resolve -> emits LOADING then IDLE(ERROR).
    let _loading2 = next_json(client).await;
    let failed2 = next_json(client).await;
    assert_eq!(failed2["status"][0]["playerState"], "IDLE");
    assert_eq!(failed2["status"][0]["idleReason"], "ERROR");

    harness.hub.shutdown().await;

    let mut updates = Vec::new();
    while let Ok(u) = harness.app_playback_updates.try_recv() {
        updates.push(u);
    }
    assert!(
        updates.iter().any(|u| {
            u.content_id.as_deref() == Some("ok-track")
                && u.idle_reason == Some(vibecast_messages::IdleReason::Finished)
        }),
        "app must observe Idle(Finished) for ok-track; got {updates:?}"
    );
    assert!(
        !updates.iter().any(|u| {
            u.content_id.as_deref() == Some("ok-track")
                && u.idle_reason == Some(vibecast_messages::IdleReason::Cancelled)
        }),
        "completed ok-track must not be reported as Cancelled; got {updates:?}"
    );
}

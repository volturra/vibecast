//! Bundled Spotify Cast application (`CC32E753`).
//!
//! Implements the Spotify Cast JSON handshake on
//! `urn:x-cast:com.spotify.chromecast.secure.v1` and delegates Spotify
//! Connect authentication and audio streaming to a pluggable
//! [`SpotifyConnectBackend`]. By default [`UnconfiguredConnectBackend`] is used
//! so the receiver pulls in neither `librespot` nor `rsa`.

#![forbid(unsafe_code)]

mod backend;
mod protocol;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;
use vibecast_sdk::{
    AppContext, AppManifest, AppProvider, AppSession, LaunchCredentials, LaunchError, LoadRequest,
    MediaResolveCode, MediaResolveError, MessageDisposition, PlaybackController, PlaybackMedia,
    PlaybackState, VolumeState,
};

pub use backend::{
    SpotifyAddUserRequest, SpotifyBackendEvent, SpotifyConnectBackend, SpotifyConnectError,
    SpotifyConnectInfo, SpotifyConnectSession, SpotifyTrack, UnconfiguredConnectBackend,
};
pub use protocol::{SPOTIFY_APP_ID, SPOTIFY_APP_KEY, SPOTIFY_DISPLAY_NAME, SPOTIFY_NAMESPACE};

/// Spotify Cast application provider.
pub struct SpotifyApp {
    backend: Arc<dyn SpotifyConnectBackend>,
}

impl std::fmt::Debug for SpotifyApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpotifyApp").finish_non_exhaustive()
    }
}

impl Default for SpotifyApp {
    fn default() -> Self {
        Self::new()
    }
}

impl SpotifyApp {
    /// Construct a provider using the default [`UnconfiguredConnectBackend`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            backend: Arc::new(UnconfiguredConnectBackend),
        }
    }

    /// Construct a provider wired to a custom [`SpotifyConnectBackend`].
    #[must_use]
    pub fn with_backend(backend: Arc<dyn SpotifyConnectBackend>) -> Self {
        Self { backend }
    }
}

#[async_trait]
impl AppProvider for SpotifyApp {
    fn manifest(&self) -> AppManifest {
        let manifest =
            AppManifest::without_settings(SPOTIFY_APP_KEY, &[SPOTIFY_APP_ID], SPOTIFY_DISPLAY_NAME)
                .with_namespaces(&[SPOTIFY_NAMESPACE]);
        if self.backend.has_backend() {
            manifest.with_mdns_subtypes(&[SPOTIFY_APP_ID])
        } else {
            manifest
        }
    }

    async fn launch(
        &self,
        _ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        Ok(Arc::new(SpotifySession {
            connect: Arc::new(Connect {
                backend: Arc::clone(&self.backend),
                active: Mutex::new(None),
                volume: Mutex::new(None),
                stopped: AtomicBool::new(false),
            }),
            login: Mutex::new(None),
        }))
    }
}

struct ActiveConnectSession {
    session: Arc<dyn SpotifyConnectSession>,
    cancel_tx: watch::Sender<bool>,
    volume_tx: watch::Sender<Option<VolumeState>>,
    pump_task: JoinHandle<()>,
    volume_task: JoinHandle<()>,
}

struct SpotifySession {
    connect: Arc<Connect>,
    /// The latest `addUser`, which runs on its own task so that a slow login
    /// never blocks the session's other callbacks.
    login: Mutex<Option<Login>>,
}

struct Login {
    cancel_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Login {
    async fn cancel(self) {
        let _ = self.cancel_tx.send(true);
        let _ = self.task.await;
    }
}

impl SpotifySession {
    /// Start logging in `req`, superseding a login still in progress.
    async fn start_login(&self, ctx: &AppContext, req: SpotifyAddUserRequest) {
        let mut login = self.login.lock().await;
        let previous = login.take();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let connect = Arc::clone(&self.connect);
        let ctx = ctx.clone();
        let task = tokio::spawn(async move {
            if let Some(previous) = previous {
                previous.cancel().await;
            }
            connect.handle_add_user(&ctx, req, cancel_rx).await;
        });
        *login = Some(Login { cancel_tx, task });
    }
}

/// The Connect side of a session, shared with its login task.
struct Connect {
    backend: Arc<dyn SpotifyConnectBackend>,
    active: Mutex<Option<ActiveConnectSession>>,
    /// The latest output volume, for Connect sessions that start after it.
    volume: Mutex<Option<VolumeState>>,
    stopped: AtomicBool,
}

impl Connect {
    async fn shutdown_active(active: ActiveConnectSession) {
        let _ = active.cancel_tx.send(true);
        let _ = active.pump_task.await;
        let _ = active.volume_task.await;
        active.session.on_stop().await;
    }

    async fn active_session(&self) -> Option<Arc<dyn SpotifyConnectSession>> {
        let active = self.active.lock().await;
        active.as_ref().map(|active| Arc::clone(&active.session))
    }

    /// `cancel_rx` interrupts only the backend login: once a Connect session
    /// exists it must be either installed or stopped.
    async fn handle_add_user(
        &self,
        ctx: &AppContext,
        req: SpotifyAddUserRequest,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let interaction_ids = req.interaction_ids.clone();
        let (event_tx, event_rx) = mpsc::channel(32);
        let result = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&cancelled| cancelled) => {
                Err(SpotifyConnectError::Session("login superseded".into()))
            }
            result = self.backend.add_user(&ctx.receiver, req, event_tx) => result,
        };
        match result {
            Ok(connect_session) => {
                // Stop any previously active session BEFORE spawning the new
                // pump so two backend pumps can never interleave commands.
                let previous = {
                    let mut guard = self.active.lock().await;
                    if self.stopped.load(Ordering::SeqCst) {
                        drop(guard);
                        connect_session.on_stop().await;
                        return;
                    }
                    guard.take()
                };
                if let Some(old) = previous {
                    Self::shutdown_active(old).await;
                }

                let (cancel_tx, cancel_rx) = watch::channel(false);
                let volume_cancel_rx = cancel_rx.clone();
                let session_id = ctx.session_id.clone();
                let playback = ctx.playback_controller();
                {
                    let mut guard = self.active.lock().await;
                    if self.stopped.load(Ordering::SeqCst) {
                        drop(guard);
                        connect_session.on_stop().await;
                        return;
                    }
                    // Lock order matches `SpotifySession::on_volume_update`: `active` then `volume`.
                    // Seed the channel atomically so the initial level is delivered once, never
                    // duplicated or reordered, without holding either lock across `.await`.
                    let initial_volume = *self.volume.lock().await;
                    let (volume_tx, volume_rx) = watch::channel(initial_volume);
                    let pump_task = tokio::spawn(pump_backend_events(
                        session_id, event_rx, playback, cancel_rx,
                    ));
                    let volume_task = tokio::spawn(pump_volume_updates(
                        Arc::clone(&connect_session),
                        volume_rx,
                        volume_cancel_rx,
                    ));
                    *guard = Some(ActiveConnectSession {
                        session: Arc::clone(&connect_session),
                        cancel_tx,
                        volume_tx,
                        pump_task,
                        volume_task,
                    });
                }
                if self.stopped.load(Ordering::SeqCst) {
                    return;
                }
                ctx.send_custom(
                    SPOTIFY_NAMESPACE,
                    protocol::add_user_response(&interaction_ids),
                )
                .await;
                ctx.send_custom(
                    SPOTIFY_NAMESPACE,
                    protocol::transfer_success(&interaction_ids),
                )
                .await;
            }
            Err(error @ SpotifyConnectError::TransferFailed(_)) => {
                if self.stopped.load(Ordering::SeqCst) {
                    return;
                }
                tracing::warn!(code = error.wire_code(), "Spotify Connect transfer failed");
                ctx.send_custom(
                    SPOTIFY_NAMESPACE,
                    protocol::add_user_response(&interaction_ids),
                )
                .await;
                ctx.send_custom(
                    SPOTIFY_NAMESPACE,
                    protocol::transfer_error(&error, &interaction_ids),
                )
                .await;
            }
            Err(error) => {
                if self.stopped.load(Ordering::SeqCst) {
                    return;
                }
                tracing::warn!(code = error.wire_code(), "Spotify Connect addUser failed");
                ctx.send_custom(
                    SPOTIFY_NAMESPACE,
                    protocol::add_user_error(&error, &interaction_ids),
                )
                .await;
            }
        }
    }
}

async fn pump_backend_events(
    session_id: String,
    mut event_rx: mpsc::Receiver<SpotifyBackendEvent>,
    playback: Arc<dyn PlaybackController>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    // Cancellation also interrupts a playback command in progress: it can be
    // waiting on a full hub mailbox while the hub waits on this session.
    tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|&stopped| stopped) => {}
        () = async {
            while let Some(event) = event_rx.recv().await {
                apply_backend_event(&session_id, event, playback.as_ref()).await;
            }
        } => {}
    }
}

async fn pump_volume_updates(
    session: Arc<dyn SpotifyConnectSession>,
    mut volume_rx: watch::Receiver<Option<VolumeState>>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|&stopped| stopped) => {}
        () = async {
            let initial = *volume_rx.borrow_and_update();
            if let Some(initial) = initial {
                session.on_volume_update(initial).await;
            }
            while volume_rx.changed().await.is_ok() {
                let volume = *volume_rx.borrow_and_update();
                if let Some(volume) = volume {
                    session.on_volume_update(volume).await;
                }
            }
        } => {}
    }
}

async fn apply_backend_event(
    session_id: &str,
    event: SpotifyBackendEvent,
    playback: &dyn PlaybackController,
) {
    match event {
        SpotifyBackendEvent::Load(track) => {
            playback.load(track.into_playback_media(session_id)).await;
        }
        SpotifyBackendEvent::Play => playback.play().await,
        SpotifyBackendEvent::Pause => playback.pause().await,
        SpotifyBackendEvent::Seek(position) => playback.seek(position).await,
        SpotifyBackendEvent::Stop => playback.stop().await,
        SpotifyBackendEvent::SetVolume { level, muted } => {
            playback.set_volume(level.clamp(0.0, 1.0), muted).await;
        }
    }
}

#[async_trait]
impl AppSession for SpotifySession {
    async fn resolve_media(
        &self,
        _ctx: &AppContext,
        _request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        Err(MediaResolveError::new(
            MediaResolveCode::InvalidRequest,
            "Spotify playback is driven through Spotify Connect",
        ))
    }

    async fn on_message(
        &self,
        ctx: &AppContext,
        namespace: &str,
        data: &Value,
    ) -> MessageDisposition {
        if namespace != SPOTIFY_NAMESPACE {
            return MessageDisposition::Unhandled;
        }
        match protocol::parse_inbound(data) {
            Ok(protocol::InboundMessage::GetInfo { interaction_ids }) => {
                let info = self.connect.backend.info(&ctx.receiver);
                ctx.send_custom(
                    SPOTIFY_NAMESPACE,
                    protocol::get_info_response(&info, &interaction_ids),
                )
                .await;
                MessageDisposition::Handled
            }
            Ok(protocol::InboundMessage::AddUser(request)) => {
                self.start_login(ctx, request).await;
                MessageDisposition::Handled
            }
            Ok(protocol::InboundMessage::Unknown { message_type }) => {
                tracing::debug!(message_type, "ignoring unhandled Spotify Cast message type");
                MessageDisposition::Unhandled
            }
            Err(protocol::ParseError::InvalidAddUserPayload) => {
                tracing::warn!("rejected malformed Spotify addUser payload");
                let ids = protocol::extract_interaction_ids(
                    data.get("payload").and_then(Value::as_object),
                );
                ctx.send_custom(SPOTIFY_NAMESPACE, protocol::invalid_add_user_error(&ids))
                    .await;
                MessageDisposition::Handled
            }
            Err(protocol::ParseError::InvalidEnvelope) => {
                tracing::warn!("rejected malformed Spotify Cast message envelope");
                MessageDisposition::Handled
            }
        }
    }

    async fn on_playback_update(&self, _ctx: &AppContext, state: PlaybackState) {
        if let Some(session) = self.connect.active_session().await {
            session.on_playback_update(state).await;
        }
    }

    async fn on_volume_update(&self, _ctx: &AppContext, volume: VolumeState) {
        // Lock order matches `Connect::handle_add_user`: `active` then `volume`.
        let active = self.connect.active.lock().await;
        *self.connect.volume.lock().await = Some(volume);
        if let Some(active) = active.as_ref() {
            let _ = active.volume_tx.send_replace(Some(volume));
        }
    }

    async fn on_stop(&self, _ctx: &AppContext) {
        self.connect.stopped.store(true, Ordering::SeqCst);
        if let Some(login) = self.login.lock().await.take() {
            login.cancel().await;
        }
        let active = self.connect.active.lock().await.take();
        if let Some(active) = active {
            Connect::shutdown_active(active).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use bytes::Bytes;
    use serde_json::json;
    use vibecast_sdk::{
        MediaByteError, MediaByteSource, MediaImage, NoopSenderChannel, PlayerState,
        ReceiverContext, SenderChannel, StreamSource,
    };

    use super::*;

    #[derive(Default)]
    struct CapturingSender {
        sent: Mutex<Vec<(String, Value)>>,
    }

    #[async_trait]
    impl SenderChannel for CapturingSender {
        async fn send_custom(&self, namespace: &str, data: Value) {
            self.sent.lock().await.push((namespace.to_string(), data));
        }

        async fn broadcast_custom(&self, namespace: &str, data: Value) {
            self.sent.lock().await.push((namespace.to_string(), data));
        }
    }

    #[derive(Default)]
    struct CapturingPlayback {
        loads: Mutex<Vec<PlaybackMedia>>,
        ops: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl PlaybackController for CapturingPlayback {
        async fn load(&self, media: PlaybackMedia) {
            self.loads.lock().await.push(media);
            self.ops.lock().await.push("load".into());
        }
        async fn play(&self) {
            self.ops.lock().await.push("play".into());
        }
        async fn pause(&self) {
            self.ops.lock().await.push("pause".into());
        }
        async fn seek(&self, position: f64) {
            self.ops.lock().await.push(format!("seek:{position}"));
        }
        async fn stop(&self) {
            self.ops.lock().await.push("stop".into());
        }
        async fn set_volume(&self, level: f64, muted: bool) {
            self.ops.lock().await.push(format!("vol:{level}:{muted}"));
        }
    }

    #[derive(Debug)]
    struct StaticBytes(Bytes);

    #[async_trait]
    impl MediaByteSource for StaticBytes {
        fn len(&self) -> Option<u64> {
            Some(self.0.len() as u64)
        }
        async fn read_range(
            &self,
            start: u64,
            end_exclusive: Option<u64>,
        ) -> Result<Bytes, MediaByteError> {
            let s = start as usize;
            let e = end_exclusive
                .map(|x| (x as usize).min(self.0.len()))
                .unwrap_or(self.0.len());
            Ok(self.0.slice(s..e))
        }
    }

    struct MockConnectSession {
        playback_updates: Mutex<Vec<PlaybackState>>,
        volume_updates: Mutex<Vec<VolumeState>>,
        volume_notify: tokio::sync::Notify,
        volume_gate: Option<Arc<tokio::sync::Semaphore>>,
        volume_entered: tokio::sync::Semaphore,
        stopped: AtomicBool,
        /// How long `on_stop` takes.
        stop_takes: Duration,
    }

    #[async_trait]
    impl SpotifyConnectSession for MockConnectSession {
        async fn on_playback_update(&self, state: PlaybackState) {
            self.playback_updates.lock().await.push(state);
        }
        async fn on_volume_update(&self, volume: VolumeState) {
            self.volume_entered.add_permits(1);
            if let Some(gate) = &self.volume_gate {
                gate.acquire().await.unwrap().forget();
            }
            self.volume_updates.lock().await.push(volume);
            self.volume_notify.notify_waiters();
        }
        async fn on_stop(&self) {
            tokio::time::sleep(self.stop_takes).await;
            self.stopped.store(true, Ordering::SeqCst);
        }
    }

    async fn wait_for_volume(session: &MockConnectSession, count: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while session.volume_updates.lock().await.len() < count {
                session.volume_notify.notified().await;
            }
        })
        .await
        .expect("expected volume updates were not delivered");
    }

    struct MockBackend {
        session: Arc<MockConnectSession>,
        events_out: Mutex<Option<mpsc::Sender<SpotifyBackendEvent>>>,
        fail_with: Mutex<Option<SpotifyConnectError>>,
        last_request: Mutex<Option<SpotifyAddUserRequest>>,
    }

    #[async_trait]
    impl SpotifyConnectBackend for MockBackend {
        fn info(&self, receiver: &ReceiverContext) -> SpotifyConnectInfo {
            let mut info = SpotifyConnectInfo::from_receiver(receiver);
            info.public_key = "BASE64PUBKEY".into();
            info.client_id = "CLIENTID123".into();
            info
        }

        async fn add_user(
            &self,
            receiver: &ReceiverContext,
            request: SpotifyAddUserRequest,
            events: mpsc::Sender<SpotifyBackendEvent>,
        ) -> Result<Arc<dyn SpotifyConnectSession>, SpotifyConnectError> {
            assert_eq!(receiver.device_id, "device-abc");
            *self.last_request.lock().await = Some(request);
            if let Some(err) = self.fail_with.lock().await.take() {
                return Err(err);
            }
            *self.events_out.lock().await = Some(events);
            Ok(Arc::clone(&self.session) as Arc<dyn SpotifyConnectSession>)
        }
    }

    impl CapturingSender {
        /// Wait for `count` messages: `addUser` replies come from a login task.
        async fn wait_for(&self, count: usize) {
            tokio::time::timeout(Duration::from_secs(2), async {
                while self.sent.lock().await.len() < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("expected messages were not sent");
        }
    }

    fn mock_session() -> Arc<MockConnectSession> {
        Arc::new(MockConnectSession {
            playback_updates: Mutex::default(),
            volume_updates: Mutex::default(),
            volume_notify: tokio::sync::Notify::new(),
            volume_gate: None,
            volume_entered: tokio::sync::Semaphore::new(0),
            stopped: AtomicBool::new(false),
            stop_takes: Duration::ZERO,
        })
    }

    fn add_user(id: &str) -> Value {
        json!({"type": "addUser", "payload": {"blob": "b", "interactionIDs": [id]}})
    }

    /// Hands out the queued sessions in order; `None` is a login that hangs.
    struct ScriptedBackend {
        queue: Mutex<std::collections::VecDeque<Option<Arc<MockConnectSession>>>>,
        entered_tx: Mutex<std::collections::VecDeque<tokio::sync::oneshot::Sender<()>>>,
    }

    #[async_trait]
    impl SpotifyConnectBackend for ScriptedBackend {
        fn info(&self, receiver: &ReceiverContext) -> SpotifyConnectInfo {
            SpotifyConnectInfo::from_receiver(receiver)
        }

        async fn add_user(
            &self,
            _receiver: &ReceiverContext,
            _request: SpotifyAddUserRequest,
            _events: mpsc::Sender<SpotifyBackendEvent>,
        ) -> Result<Arc<dyn SpotifyConnectSession>, SpotifyConnectError> {
            let next = self.queue.lock().await.pop_front().flatten();
            if let Some(tx) = self.entered_tx.lock().await.pop_front() {
                let _ = tx.send(());
            }
            match next {
                Some(session) => Ok(session),
                None => std::future::pending().await,
            }
        }
    }

    async fn launch_scripted(
        script: Vec<Option<Arc<MockConnectSession>>>,
    ) -> (Arc<dyn AppSession>, AppContext, Arc<CapturingSender>) {
        let (session, ctx, sender, _) = launch_scripted_with_signals(script, Vec::new()).await;
        (session, ctx, sender)
    }

    async fn launch_scripted_with_signals(
        script: Vec<Option<Arc<MockConnectSession>>>,
        entered_tx: Vec<tokio::sync::oneshot::Sender<()>>,
    ) -> (
        Arc<dyn AppSession>,
        AppContext,
        Arc<CapturingSender>,
        Arc<ScriptedBackend>,
    ) {
        let backend = Arc::new(ScriptedBackend {
            queue: Mutex::new(script.into()),
            entered_tx: Mutex::new(entered_tx.into()),
        });
        let app = SpotifyApp::with_backend(backend.clone());
        let sender = Arc::new(CapturingSender::default());
        let ctx = make_ctx(sender.clone(), Arc::new(CapturingPlayback::default()));
        let session = app
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();
        (session, ctx, sender, backend)
    }

    const PROMPT: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn hanging_login_blocks_neither_other_callbacks_nor_stop() {
        let first = mock_session();
        let (entered_a_tx, _entered_a_rx) = tokio::sync::oneshot::channel();
        let (entered_b_tx, entered_b_rx) = tokio::sync::oneshot::channel();
        let (session, ctx, sender, _) = launch_scripted_with_signals(
            vec![Some(first.clone()), None],
            vec![entered_a_tx, entered_b_tx],
        )
        .await;
        session
            .on_message(&ctx, SPOTIFY_NAMESPACE, &add_user("a"))
            .await;
        sender.wait_for(2).await;

        tokio::time::timeout(PROMPT, async {
            session
                .on_message(&ctx, SPOTIFY_NAMESPACE, &add_user("b"))
                .await;
            entered_b_rx.await.unwrap();
            session.on_stop(&ctx).await;
        })
        .await
        .expect("a hanging login must not block callbacks");
        assert!(first.stopped.load(Ordering::SeqCst));
        assert_eq!(
            sender.sent.lock().await.len(),
            2,
            "on_stop cancellation must not emit addUserError"
        );
    }

    #[tokio::test]
    async fn new_login_supersedes_a_hanging_one_and_replaces_the_active_session() {
        let (first, second) = (mock_session(), mock_session());
        let (entered_a_tx, _entered_a_rx) = tokio::sync::oneshot::channel();
        let (entered_b_tx, entered_b_rx) = tokio::sync::oneshot::channel();
        let (session, ctx, sender, _) = launch_scripted_with_signals(
            vec![Some(first.clone()), None, Some(second.clone())],
            vec![entered_a_tx, entered_b_tx],
        )
        .await;
        session
            .on_message(&ctx, SPOTIFY_NAMESPACE, &add_user("a"))
            .await;
        sender.wait_for(2).await;
        tokio::time::timeout(PROMPT, async {
            session
                .on_message(&ctx, SPOTIFY_NAMESPACE, &add_user("b"))
                .await;
            entered_b_rx.await.unwrap();
            session
                .on_message(&ctx, SPOTIFY_NAMESPACE, &add_user("c"))
                .await;
        })
        .await
        .expect("logins must not block callbacks");
        sender.wait_for(5).await;

        let sent = sender.sent.lock().await;
        assert_eq!(sent[2].1["type"], "addUserError");
        assert_eq!(sent[2].1["payload"]["interactionIDs"], json!(["b"]));
        assert_eq!(sent[4].1["type"], "transferSuccess");
        assert_eq!(sent[4].1["payload"]["interactionIDs"], json!(["c"]));
        assert!(first.stopped.load(Ordering::SeqCst));
        assert!(!second.stopped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn login_that_finishes_while_the_app_stops_is_stopped_too() {
        let slow = Arc::new(MockConnectSession {
            playback_updates: Mutex::default(),
            volume_updates: Mutex::default(),
            volume_notify: tokio::sync::Notify::new(),
            volume_gate: None,
            volume_entered: tokio::sync::Semaphore::new(0),
            stopped: AtomicBool::new(false),
            stop_takes: Duration::from_millis(200),
        });
        let second = mock_session();
        let (entered_a_tx, _entered_a_rx) = tokio::sync::oneshot::channel();
        let (entered_b_tx, entered_b_rx) = tokio::sync::oneshot::channel();
        let (session, ctx, sender, _) = launch_scripted_with_signals(
            vec![Some(slow.clone()), Some(second.clone())],
            vec![entered_a_tx, entered_b_tx],
        )
        .await;
        for id in ["a", "b"] {
            session
                .on_message(&ctx, SPOTIFY_NAMESPACE, &add_user(id))
                .await;
            sender.wait_for(2).await;
        }
        entered_b_rx.await.unwrap();
        session.on_stop(&ctx).await;
        assert!(slow.stopped.load(Ordering::SeqCst));
        assert!(second.stopped.load(Ordering::SeqCst));
        assert_eq!(sender.sent.lock().await.len(), 2);
    }

    #[tokio::test]
    async fn errors_never_carry_the_ok_status() {
        for error in [
            SpotifyConnectError::Unconfigured,
            SpotifyConnectError::AuthFailed(String::new()),
            SpotifyConnectError::TransferFailed(String::new()),
            SpotifyConnectError::Session(String::new()),
        ] {
            assert_ne!(error.wire_code(), backend::STATUS_OK, "{error}");
        }
        let (entered_first_tx, entered_first_rx) = tokio::sync::oneshot::channel();
        let (entered_second_tx, entered_second_rx) = tokio::sync::oneshot::channel();
        let (session, ctx, sender, _) = launch_scripted_with_signals(
            vec![None, None],
            vec![entered_first_tx, entered_second_tx],
        )
        .await;
        let first = json!({"type": "addUser", "payload": {"blob": "b"}});
        session.on_message(&ctx, SPOTIFY_NAMESPACE, &first).await;
        entered_first_rx.await.unwrap();
        session.on_message(&ctx, SPOTIFY_NAMESPACE, &first).await;
        entered_second_rx.await.unwrap();
        let malformed = json!({"type": "addUser", "payload": "text"});
        session
            .on_message(&ctx, SPOTIFY_NAMESPACE, &malformed)
            .await;
        sender.wait_for(2).await;
        let sent = sender.sent.lock().await;
        assert_eq!(sent.len(), 2, "one superseded login, one malformed payload");
        for (_, message) in sent.iter() {
            assert_eq!(message["type"], "addUserError");
            assert_ne!(message["payload"]["status"], backend::STATUS_OK);
        }
    }

    #[tokio::test]
    async fn new_connect_session_is_told_the_volume_known_before_it() {
        let connect = mock_session();
        let (session, ctx, sender) = launch_scripted(vec![Some(connect.clone())]).await;
        let volume = VolumeState {
            level: 0.3,
            muted: false,
        };
        session.on_volume_update(&ctx, volume).await;
        session
            .on_message(&ctx, SPOTIFY_NAMESPACE, &add_user("a"))
            .await;
        sender.wait_for(2).await;
        wait_for_volume(&connect, 1).await;
        assert_eq!(*connect.volume_updates.lock().await, vec![volume]);
    }

    #[tokio::test]
    async fn slow_volume_callback_blocks_neither_login_replies_nor_session_callbacks() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let connect = Arc::new(MockConnectSession {
            playback_updates: Mutex::default(),
            volume_updates: Mutex::default(),
            volume_notify: tokio::sync::Notify::new(),
            volume_gate: Some(gate.clone()),
            volume_entered: tokio::sync::Semaphore::new(0),
            stopped: AtomicBool::new(false),
            stop_takes: Duration::ZERO,
        });
        let (session, ctx, sender) = launch_scripted(vec![Some(connect.clone())]).await;
        let v1 = VolumeState {
            level: 0.3,
            muted: false,
        };
        let v2 = VolumeState {
            level: 0.8,
            muted: true,
        };
        session.on_volume_update(&ctx, v1).await;
        tokio::time::timeout(PROMPT, async {
            session
                .on_message(&ctx, SPOTIFY_NAMESPACE, &add_user("a"))
                .await;
            sender.wait_for(2).await;
            connect.volume_entered.acquire().await.unwrap().forget();
            session.on_volume_update(&ctx, v2).await;
            session
                .on_message(&ctx, SPOTIFY_NAMESPACE, &json!({"type": "getInfo"}))
                .await;
            sender.wait_for(3).await;
        })
        .await
        .expect("slow backend on_volume_update must not stall login or callbacks");
        gate.add_permits(2);
        wait_for_volume(&connect, 2).await;
        assert_eq!(*connect.volume_updates.lock().await, vec![v1, v2]);
    }

    #[tokio::test]
    async fn shutdown_stops_event_pump_before_on_stop_starts() {
        struct OrderedSession {
            pump_done: Arc<AtomicBool>,
            saw_pump_done: Arc<AtomicBool>,
        }
        #[async_trait]
        impl SpotifyConnectSession for OrderedSession {
            async fn on_stop(&self) {
                self.saw_pump_done
                    .store(self.pump_done.load(Ordering::SeqCst), Ordering::SeqCst);
            }
        }
        struct DropWatchPlayback(Arc<AtomicBool>);
        impl Drop for DropWatchPlayback {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        #[async_trait]
        impl PlaybackController for DropWatchPlayback {
            async fn load(&self, _media: PlaybackMedia) {}
            async fn play(&self) {
                std::future::pending().await
            }
            async fn pause(&self) {}
            async fn seek(&self, _position: f64) {}
            async fn stop(&self) {}
        }
        let pump_done = Arc::new(AtomicBool::new(false));
        let saw_pump_done = Arc::new(AtomicBool::new(false));
        let (event_tx, event_rx) = mpsc::channel(4);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (volume_tx, volume_rx) = watch::channel(None);
        event_tx.send(SpotifyBackendEvent::Play).await.unwrap();
        let session = Arc::new(OrderedSession {
            pump_done: pump_done.clone(),
            saw_pump_done: saw_pump_done.clone(),
        });
        let playback = Arc::new(DropWatchPlayback(pump_done.clone()));
        let pump_task = tokio::spawn(pump_backend_events(
            "s".into(),
            event_rx,
            playback,
            cancel_rx.clone(),
        ));
        let volume_task = tokio::spawn(pump_volume_updates(session.clone(), volume_rx, cancel_rx));
        while event_tx.capacity() < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Connect::shutdown_active(ActiveConnectSession {
            session,
            cancel_tx,
            volume_tx,
            pump_task,
            volume_task,
        })
        .await;
        assert!(saw_pump_done.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn cancelling_the_pump_interrupts_a_blocked_playback_command() {
        struct BlockedPlayback;
        #[async_trait]
        impl PlaybackController for BlockedPlayback {
            async fn load(&self, _media: PlaybackMedia) {}
            async fn play(&self) {
                std::future::pending().await
            }
            async fn pause(&self) {}
            async fn seek(&self, _position: f64) {}
            async fn stop(&self) {}
        }
        let (event_tx, event_rx) = mpsc::channel(8);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        event_tx.send(SpotifyBackendEvent::Play).await.unwrap();
        let pump = tokio::spawn(pump_backend_events(
            "s".into(),
            event_rx,
            Arc::new(BlockedPlayback),
            cancel_rx,
        ));
        // The event leaves the channel once the pump is inside `play`.
        while event_tx.capacity() < 8 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cancel_tx.send(true).unwrap();
        tokio::time::timeout(PROMPT, pump)
            .await
            .expect("cancel must interrupt the blocked command")
            .unwrap();
    }

    fn make_ctx(
        sender: Arc<dyn SenderChannel>,
        playback: Arc<dyn PlaybackController>,
    ) -> AppContext {
        let mut receiver =
            ReceiverContext::new("Living Room", "Vibecast Box", "device-abc", PathBuf::new());
        receiver.user_agent = "vibecast-test".into();
        AppContext::new(
            "sess-sp",
            "tr-sp",
            SPOTIFY_APP_ID,
            Default::default(),
            receiver,
            sender,
        )
        .with_playback_controller(playback)
    }

    #[tokio::test]
    async fn manifest_declares_app_id_namespace_and_conditional_mdns_subtype() {
        let unconfigured = SpotifyApp::default().manifest();
        assert_eq!(unconfigured.app_key, "spotify");
        assert_eq!(unconfigured.app_ids, &["CC32E753"]);
        assert_eq!(unconfigured.display_name, "Spotify");
        assert_eq!(unconfigured.namespaces, &[SPOTIFY_NAMESPACE]);
        assert!(unconfigured.mdns_subtypes.is_empty());

        let mock_backend = Arc::new(MockBackend {
            session: mock_session(),
            events_out: Mutex::new(None),
            fail_with: Mutex::new(None),
            last_request: Mutex::new(None),
        });
        let configured = SpotifyApp::with_backend(mock_backend).manifest();
        assert_eq!(configured.mdns_subtypes, &["CC32E753"]);
    }

    #[tokio::test]
    async fn cancelled_pump_stops_before_draining_buffered_events() {
        let playback = Arc::new(CapturingPlayback::default());
        let (event_tx, event_rx) = mpsc::channel(8);
        let (cancel_tx, cancel_rx) = watch::channel(true);
        let _ = cancel_tx;
        event_tx.send(SpotifyBackendEvent::Play).await.unwrap();
        event_tx.send(SpotifyBackendEvent::Pause).await.unwrap();
        pump_backend_events("s".into(), event_rx, playback.clone(), cancel_rx).await;
        assert!(playback.ops.lock().await.is_empty());
    }

    #[tokio::test]
    async fn get_info_and_unconfigured_add_user_return_protocol_envelopes() {
        let app = SpotifyApp::default();
        let sender = Arc::new(CapturingSender::default());
        let ctx = make_ctx(sender.clone(), Arc::new(CapturingPlayback::default()));
        let session = app
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        let disp = session
            .on_message(
                &ctx,
                SPOTIFY_NAMESPACE,
                &json!({"type": "getInfo", "payload": {"interactionIDs": ["id-1"]}}),
            )
            .await;
        assert_eq!(disp, MessageDisposition::Handled);

        let disp = session
            .on_message(
                &ctx,
                SPOTIFY_NAMESPACE,
                &json!({
                    "type": "addUser",
                    "payload": {
                        "userName": "secret-user",
                        "hashedUserName": "secret-hash",
                        "blob": "super-secret-blob",
                        "tokenType": "default",
                        "interactionIDs": ["id-2"]
                    }
                }),
            )
            .await;
        assert_eq!(disp, MessageDisposition::Handled);

        sender.wait_for(2).await;
        let sent = sender.sent.lock().await;
        assert_eq!(sent.len(), 2);

        let info = &sent[0].1;
        assert_eq!(sent[0].0, SPOTIFY_NAMESPACE);
        assert_eq!(info["type"], "getInfoResponse");
        assert_eq!(info["payload"]["deviceID"], "device-abc");
        assert_eq!(info["payload"]["remoteName"], "Living Room");
        assert_eq!(info["payload"]["modelDisplayName"], "Vibecast Box");
        assert_eq!(info["payload"]["deviceAPI_isGroup"], false);
        assert_eq!(info["payload"]["status"], 101);
        assert_eq!(info["payload"]["spotifyError"], 0);
        assert_eq!(info["payload"]["interactionIDs"], json!(["id-1"]));
        for field in [
            "publicKey",
            "clientID",
            "tokenType",
            "scope",
            "brandDisplayName",
            "deviceType",
            "libraryVersion",
            "version",
            "resolverVersion",
            "productID",
            "availability",
            "groupStatus",
            "statusString",
        ] {
            assert!(info["payload"].get(field).is_some(), "missing {field}");
        }

        let err_msg = &sent[1].1;
        assert_eq!(err_msg["type"], "addUserError");
        assert_eq!(err_msg["payload"]["spotifyError"], 601);
        assert_eq!(err_msg["payload"]["interactionIDs"], json!(["id-2"]));
        let serialized = serde_json::to_string(err_msg).unwrap();
        assert!(!serialized.contains("super-secret-blob"));
        assert!(!serialized.contains("secret-user"));
        assert!(!serialized.contains("secret-hash"));
    }

    #[tokio::test]
    async fn debug_format_redacts_add_user_credentials() {
        let req = SpotifyAddUserRequest {
            user_name: Some("alice-secret".into()),
            hashed_user_name: Some("hash-secret".into()),
            blob: Some("blob-secret".into()),
            token_type: Some("default".into()),
            interaction_ids: vec!["i1".into()],
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("alice-secret"));
        assert!(!dbg.contains("hash-secret"));
        assert!(!dbg.contains("blob-secret"));
        assert!(dbg.contains("has_blob: true"));
    }

    #[tokio::test]
    async fn malformed_and_foreign_messages_are_handled_safely() {
        let app = SpotifyApp::default();
        let sender = Arc::new(CapturingSender::default());
        let ctx = make_ctx(sender.clone(), Arc::new(CapturingPlayback::default()));
        let session = app
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        assert_eq!(
            session
                .on_message(&ctx, "urn:x-cast:other", &json!({"type": "getInfo"}))
                .await,
            MessageDisposition::Unhandled
        );
        assert_eq!(
            session
                .on_message(&ctx, SPOTIFY_NAMESPACE, &json!({"payload": {}}))
                .await,
            MessageDisposition::Handled
        );
        assert_eq!(
            session
                .on_message(
                    &ctx,
                    SPOTIFY_NAMESPACE,
                    &json!({"type": "addUser", "payload": {"interactionIDs": ["bad-1"]}})
                )
                .await,
            MessageDisposition::Handled
        );
        let sent = sender.sent.lock().await;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1["type"], "addUserError");
        assert_eq!(sent[0].1["payload"]["interactionIDs"], json!(["bad-1"]));
    }

    #[tokio::test]
    async fn mock_backend_add_user_streams_track_and_mirrors_state_and_stop() {
        let connect_session = mock_session();
        let backend = Arc::new(MockBackend {
            session: connect_session.clone(),
            events_out: Mutex::new(None),
            fail_with: Mutex::new(None),
            last_request: Mutex::new(None),
        });
        let app = SpotifyApp::with_backend(backend.clone());
        let sender = Arc::new(CapturingSender::default());
        let playback = Arc::new(CapturingPlayback::default());
        let ctx = make_ctx(sender.clone(), playback.clone());
        let session = app
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();

        session
            .on_message(
                &ctx,
                SPOTIFY_NAMESPACE,
                &json!({
                    "type": "addUser",
                    "payload": {
                        "userName": "u",
                        "blob": "b",
                        "tokenType": "default",
                        "interactionIDs": ["tx-1"]
                    }
                }),
            )
            .await;

        sender.wait_for(2).await;
        {
            let sent = sender.sent.lock().await;
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0].1["type"], "addUserResponse");
            assert_eq!(sent[0].1["payload"]["interactionIDs"], json!(["tx-1"]));
            assert_eq!(sent[1].1["type"], "transferSuccess");
            assert_eq!(sent[1].1["payload"]["interactionIDs"], json!(["tx-1"]));
        }

        // Push playback and volume events from the backend.
        let events_tx = backend.events_out.lock().await.clone().unwrap();
        let bytes: Arc<dyn MediaByteSource> = Arc::new(StaticBytes(Bytes::from_static(b"oggdata")));
        events_tx
            .send(SpotifyBackendEvent::Load(Box::new(SpotifyTrack {
                uri: Some("spotify:track:123".into()),
                source: bytes.clone(),
                content_type: "audio/ogg".into(),
                title: Some("Song".into()),
                artist: Some("Artist".into()),
                album_artist: Some("Album Artist".into()),
                album_name: Some("Album".into()),
                images: vec![MediaImage {
                    url: "https://img.example/cover.jpg".into(),
                    width: None,
                    height: None,
                }],
                duration: Some(180.0),
                start_time: 5.0,
                autoplay: true,
            })))
            .await
            .unwrap();
        events_tx.send(SpotifyBackendEvent::Play).await.unwrap();
        events_tx.send(SpotifyBackendEvent::Pause).await.unwrap();
        events_tx
            .send(SpotifyBackendEvent::Seek(42.0))
            .await
            .unwrap();
        events_tx
            .send(SpotifyBackendEvent::SetVolume {
                level: 1.5,
                muted: false,
            })
            .await
            .unwrap();
        events_tx.send(SpotifyBackendEvent::Stop).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if playback.ops.lock().await.len() == 6 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        {
            let loads = playback.loads.lock().await;
            assert_eq!(loads.len(), 1);
            let media = &loads[0];
            assert_eq!(media.content_id.as_deref(), Some("spotify:track:123"));
            assert_eq!(media.title.as_deref(), Some("Song"));
            assert_eq!(media.artist.as_deref(), Some("Artist"));
            assert_eq!(media.album_name.as_deref(), Some("Album"));
            assert_eq!(media.duration, Some(180.0));
            assert_eq!(media.start_time, 5.0);
            assert_eq!(media.images.len(), 1);
            assert!(
                matches!(&media.streams[0].source, StreamSource::ByteSource(s) if Arc::ptr_eq(s, &bytes))
            );
        }
        assert_eq!(
            *playback.ops.lock().await,
            vec!["load", "play", "pause", "seek:42", "vol:1:false", "stop"]
        );

        // Mirror playback/volume back to backend session.
        let pb_state = PlaybackState {
            player_state: PlayerState::Playing,
            current_time: 12.0,
            duration: Some(180.0),
            idle_reason: None,
            content_id: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        let vol_state = VolumeState {
            level: 0.7,
            muted: true,
        };
        session.on_playback_update(&ctx, pb_state.clone()).await;
        session.on_volume_update(&ctx, vol_state).await;
        wait_for_volume(&connect_session, 1).await;
        assert_eq!(
            *connect_session.playback_updates.lock().await,
            vec![pb_state]
        );
        assert_eq!(
            *connect_session.volume_updates.lock().await,
            vec![vol_state]
        );

        // Transfer error emits addUserResponse + transferError.
        *backend.fail_with.lock().await = Some(SpotifyConnectError::TransferFailed("busy".into()));
        session
            .on_message(
                &ctx,
                SPOTIFY_NAMESPACE,
                &json!({
                    "type": "addUser",
                    "payload": {"blob": "b2", "interactionIDs": ["tx-2"]}
                }),
            )
            .await;
        sender.wait_for(4).await;
        let sent = sender.sent.lock().await;
        assert_eq!(sent[2].1["type"], "addUserResponse");
        assert_eq!(sent[3].1["type"], "transferError");
        assert_eq!(sent[3].1["payload"]["interactionIDs"], json!(["tx-2"]));
        drop(sent);

        // Stop tears down active Connect session.
        session.on_stop(&ctx).await;
        assert!(connect_session.stopped.load(Ordering::SeqCst));

        // Verify resolve_media is cleanly rejected.
        let ctx_noop = make_ctx(
            Arc::new(NoopSenderChannel),
            Arc::new(CapturingPlayback::default()),
        );
        let dummy_req: LoadRequest = serde_json::from_value(
            json!({"type": "LOAD", "requestId": 1, "media": {"contentId": "x"}}),
        )
        .unwrap();
        assert!(session.resolve_media(&ctx_noop, &dummy_req).await.is_err());
    }
}

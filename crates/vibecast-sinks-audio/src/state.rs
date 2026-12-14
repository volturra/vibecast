//! Shared sink state machine, worker driver, and safe volume policy.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{PlaybackMediaPayload, Player, PlayerCommand, PlayerReport};

/// Protocol-neutral metadata forwarded to concrete audio backends on `Load`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SinkMetadata {
    pub title: String,
    pub artist: String,
    pub album: String,
    pub artwork_url: String,
    pub duration: Option<f64>,
}

impl SinkMetadata {
    /// Extract display metadata from a bridge [`PlaybackMediaPayload`].
    #[must_use]
    pub fn from_payload(media: &PlaybackMediaPayload) -> Self {
        let title = media.title.clone().unwrap_or_default();
        let artist = media
            .custom_data
            .get("artist")
            .and_then(|v| v.as_str())
            .or_else(|| media.subtitle.as_deref())
            .unwrap_or("")
            .to_string();
        let album = media
            .custom_data
            .get("albumName")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let artwork_url = media
            .images
            .first()
            .map(|img| img.url.clone())
            .unwrap_or_default();
        Self {
            title,
            artist,
            album,
            artwork_url,
            duration: media.duration,
        }
    }
}

/// Snapshot reported asynchronously back into [`SinkDriver`].
#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackSnapshot {
    pub state: PlayerState,
    pub current_time: f64,
    pub duration: Option<f64>,
    pub idle_reason: Option<IdleReason>,
}

impl Default for PlaybackSnapshot {
    fn default() -> Self {
        Self {
            state: PlayerState::Idle,
            current_time: 0.0,
            duration: None,
            idle_reason: None,
        }
    }
}

/// Callback sink passed to backends so hardware/decoder transitions emit
/// immediately into `vibecast-core::DeviceHub`.
pub type StatusCallback = Arc<dyn Fn(PlaybackSnapshot) + Send + Sync>;

/// Abstract async audio output backend wrapped by [`SinkDriver`].
#[async_trait]
pub trait AudioBackend: Send + Sync {
    /// Install an immediate status-change callback (invoked off the backend hot path).
    async fn set_status_callback(&self, cb: StatusCallback);

    /// Read live output `(level, muted)`, or `Ok(None)` if unreadable.
    async fn read_volume(&self) -> Result<Option<(f64, bool)>, String> {
        Ok(None)
    }

    /// Write output volume `level` (`0.0..=1.0`) and `muted` state.
    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), String>;

    /// Initialize safe session volume before starting playback (matching
    /// `cast_audio_lab/backend.py::NullAudioBackend.initialize_volume`).
    async fn initialize_volume(&self) -> Result<(), String> {
        let current = tokio::time::timeout(Duration::from_secs(10), self.read_volume())
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten();
        let valid = current
            .is_some_and(|(level, muted)| level.is_finite() && level > 0.0 && level <= 1.0 && !muted);
        if !valid {
            self.set_volume(0.25, false).await?;
        }
        Ok(())
    }

    /// Load and optionally start playing `url`.
    async fn load(
        &self,
        url: &str,
        content_type: &str,
        headers: &HashMap<String, String>,
        autoplay: bool,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), String>;

    /// Resume playback.
    async fn play(&self) -> Result<(), String>;

    /// Pause playback.
    async fn pause(&self) -> Result<(), String>;

    /// Seek to `position` seconds.
    async fn seek(&self, position: f64) -> Result<(), String>;

    /// Stop active track playback cleanly.
    async fn stop(&self) -> Result<(), String>;

    /// Tear down all background tasks and external processes permanently.
    async fn shutdown(&self);

    /// Return the backend's current playback state snapshot.
    fn status(&self) -> PlaybackSnapshot;
}

#[derive(Default)]
struct DriverSession {
    active_session_id: Option<String>,
    volume_session_id: Option<String>,
    metadata: SinkMetadata,
}

/// Bridges [`AudioBackend`] implementations to `vibecast`'s non-blocking
/// [`Player`] command sink + [`PlayerReport`] feedback channel.
pub struct SinkDriver<B: AudioBackend + 'static> {
    backend: Arc<B>,
    cmd_tx: mpsc::Sender<PlayerCommand>,
    session: Arc<Mutex<DriverSession>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl<B: AudioBackend + 'static> std::fmt::Debug for SinkDriver<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkDriver").finish()
    }
}

impl<B: AudioBackend + 'static> SinkDriver<B> {
    /// Start a worker loop and 1s periodic status reporter for `backend`.
    pub async fn start(backend: Arc<B>, reports: mpsc::Sender<PlayerReport>) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<PlayerCommand>(32);
        let session = Arc::new(Mutex::new(DriverSession::default()));

        let cb_reports = reports.clone();
        let cb_session = Arc::clone(&session);
        backend
            .set_status_callback(Arc::new(move |snap| {
                let maybe_id = cb_session.lock().unwrap().active_session_id.clone();
                if let Some(session_id) = maybe_id {
                    let _ = cb_reports.try_send(PlayerReport::State {
                        session_id,
                        player_state: snap.state,
                        current_time: snap.current_time.max(0.0),
                        duration: snap.duration,
                        idle_reason: snap.idle_reason,
                    });
                }
            }))
            .await;

        let worker_backend = Arc::clone(&backend);
        let worker_reports = reports.clone();
        let worker_session = Arc::clone(&session);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.tick().await;
            loop {
                tokio::select! {
                    cmd = cmd_rx.recv() => {
                        let Some(command) = cmd else {
                            break;
                        };
                        handle_command(&worker_backend, &worker_reports, &worker_session, command).await;
                    }
                    _ = ticker.tick() => {
                        let maybe_id = worker_session.lock().unwrap().active_session_id.clone();
                        if let Some(session_id) = maybe_id {
                            let snap = worker_backend.status();
                            if snap.state != PlayerState::Idle {
                                let _ = worker_reports.try_send(PlayerReport::State {
                                    session_id,
                                    player_state: snap.state,
                                    current_time: snap.current_time.max(0.0),
                                    duration: snap.duration,
                                    idle_reason: snap.idle_reason,
                                });
                            }
                        }
                    }
                }
            }
        });

        Self {
            backend,
            cmd_tx,
            session,
            worker: Mutex::new(Some(handle)),
        }
    }

    /// Borrow the underlying backend.
    #[must_use]
    pub fn backend(&self) -> &Arc<B> {
        &self.backend
    }

    /// Stop the worker task and shut down the backend cleanly.
    pub async fn shutdown(&self) {
        self.session.lock().unwrap().active_session_id = None;
        let worker = self.worker.lock().unwrap().take();
        if let Some(handle) = worker {
            handle.abort();
            let _ = handle.await;
        }
        self.backend.shutdown().await;
    }
}

#[async_trait]
impl<B: AudioBackend + 'static> Player for SinkDriver<B> {
    async fn send(&self, command: PlayerCommand) {
        if self.cmd_tx.send(command).await.is_err() {
            tracing::debug!("audio sink worker closed; dropping command");
        }
    }
}

async fn handle_command<B: AudioBackend>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session: &Arc<Mutex<DriverSession>>,
    command: PlayerCommand,
) {
    match command {
        PlayerCommand::Load { session_id, media } => {
            let Some(stream) = media.streams.first().cloned() else {
                emit_error(reports, &session_id, "LOAD_ERROR", "load missing playable stream").await;
                return;
            };
            if stream.url.trim().is_empty() {
                emit_error(reports, &session_id, "LOAD_ERROR", "stream URL is empty").await;
                return;
            }
            let metadata = SinkMetadata::from_payload(&media);
            let start_time = if media.start_time.is_finite() {
                media.start_time.max(0.0)
            } else {
                0.0
            };
            let need_vol_init = {
                let mut guard = session.lock().unwrap();
                guard.active_session_id = Some(session_id.clone());
                guard.metadata = metadata.clone();
                guard.volume_session_id.as_deref() != Some(&session_id)
            };
            let _ = reports
                .send(PlayerReport::State {
                    session_id: session_id.clone(),
                    player_state: PlayerState::Buffering,
                    current_time: start_time,
                    duration: metadata.duration,
                    idle_reason: None,
                })
                .await;

            if need_vol_init {
                if let Err(err) = backend.initialize_volume().await {
                    tracing::warn!(%err, session_id = %session_id, "volume initialization failed");
                    session.lock().unwrap().active_session_id = None;
                    let _ = backend.stop().await;
                    emit_error(reports, &session_id, "VOLUME_INIT_FAILED", &err).await;
                    return;
                }
                session.lock().unwrap().volume_session_id = Some(session_id.clone());
            }

            if let Err(err) = backend
                .load(
                    &stream.url,
                    &stream.content_type,
                    &stream.headers,
                    media.autoplay,
                    start_time,
                    metadata,
                )
                .await
            {
                tracing::warn!(%err, session_id = %session_id, "audio backend load failed");
                session.lock().unwrap().active_session_id = None;
                let _ = backend.stop().await;
                emit_error(reports, &session_id, "PLAYBACK_COMMAND_FAILED", &err).await;
                return;
            }
            report_backend_status(backend, reports, &session_id, session).await;
        }
        PlayerCommand::Play { session_id } => {
            if session.lock().unwrap().active_session_id.as_deref() != Some(&session_id) {
                return;
            }
            if let Err(err) = backend.play().await {
                emit_error(reports, &session_id, "PLAYBACK_COMMAND_FAILED", &err).await;
            } else {
                report_backend_status(backend, reports, &session_id, session).await;
            }
        }
        PlayerCommand::Pause { session_id } => {
            if session.lock().unwrap().active_session_id.as_deref() != Some(&session_id) {
                return;
            }
            if let Err(err) = backend.pause().await {
                emit_error(reports, &session_id, "PLAYBACK_COMMAND_FAILED", &err).await;
            } else {
                report_backend_status(backend, reports, &session_id, session).await;
            }
        }
        PlayerCommand::Seek {
            session_id,
            position,
        } => {
            if session.lock().unwrap().active_session_id.as_deref() != Some(&session_id) {
                return;
            }
            let pos = if position.is_finite() {
                position.max(0.0)
            } else {
                0.0
            };
            if let Err(err) = backend.seek(pos).await {
                emit_error(reports, &session_id, "PLAYBACK_COMMAND_FAILED", &err).await;
            } else {
                report_backend_status(backend, reports, &session_id, session).await;
            }
        }
        PlayerCommand::Stop { session_id } => {
            if session.lock().unwrap().active_session_id.as_deref() != Some(&session_id) {
                return;
            }
            {
                let mut guard = session.lock().unwrap();
                guard.active_session_id = None;
                if guard.volume_session_id.as_deref() == Some(&session_id) {
                    guard.volume_session_id = None;
                }
            }
            if let Err(err) = backend.stop().await {
                tracing::warn!(%err, session_id = %session_id, "backend stop reported error");
            }
            let snap = backend.status();
            let _ = reports
                .send(PlayerReport::State {
                    session_id,
                    player_state: PlayerState::Idle,
                    current_time: snap.current_time.max(0.0),
                    duration: snap.duration,
                    idle_reason: Some(IdleReason::Cancelled),
                })
                .await;
        }
        PlayerCommand::Volume {
            session_id,
            level,
            muted,
        } => {
            let clamped = if level.is_finite() {
                level.clamp(0.0, 1.0)
            } else {
                0.25
            };
            if let Err(err) = backend.set_volume(clamped, muted).await {
                emit_error(reports, &session_id, "VOLUME_FAILED", &err).await;
                return;
            }
            session.lock().unwrap().volume_session_id = Some(session_id);
        }
    }
}

async fn report_backend_status<B: AudioBackend>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session_id: &str,
    session: &Arc<Mutex<DriverSession>>,
) {
    if session.lock().unwrap().active_session_id.as_deref() != Some(session_id) {
        return;
    }
    let snap = backend.status();
    let _ = reports
        .send(PlayerReport::State {
            session_id: session_id.to_string(),
            player_state: snap.state,
            current_time: snap.current_time.max(0.0),
            duration: snap.duration,
            idle_reason: snap.idle_reason,
        })
        .await;
}

async fn emit_error(reports: &mpsc::Sender<PlayerReport>, session_id: &str, code: &str, msg: &str) {
    let _ = reports
        .send(PlayerReport::Error {
            session_id: session_id.to_string(),
            code: code.to_string(),
            message: msg.to_string(),
        })
        .await;
}

/// Monotonic position helper used by backends without native decoder time polling.
#[derive(Debug, Clone)]
pub struct WallclockPosition {
    anchor: f64,
    changed_at: Instant,
    playing: bool,
}

impl Default for WallclockPosition {
    fn default() -> Self {
        Self {
            anchor: 0.0,
            changed_at: Instant::now(),
            playing: false,
        }
    }
}

impl WallclockPosition {
    pub fn reset(&mut self, pos: f64, playing: bool) {
        self.anchor = pos.max(0.0);
        self.changed_at = Instant::now();
        self.playing = playing;
    }

    pub fn set_playing(&mut self, playing: bool) {
        let cur = self.current();
        self.reset(cur, playing);
    }

    #[must_use]
    pub fn current(&self) -> f64 {
        if self.playing {
            self.anchor + self.changed_at.elapsed().as_secs_f64()
        } else {
            self.anchor
        }
    }
}

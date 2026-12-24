//! mpv JSON IPC audio backend.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload};

use vibecast_audio_common::{strip_proxy_env, PROXIED_PROTOCOLS};

use crate::process::PlayerProcess;
use crate::state::{
    AudioBackend, PlaybackSnapshot, SinkError, SinkMetadata, SinkProxySlot, StatusCallback,
};

const IPC_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const IPC_CONNECT_ATTEMPTS: usize = 100;
const IPC_CONNECT_STEP: Duration = Duration::from_millis(50);

struct AcceptedLoad {
    /// `None` on mpv versions that do not name the entry in their reply.
    entry_id: Option<i64>,
}

struct MpvState {
    playback: PlaybackSnapshot,
    url: Option<String>,
    headers: HashMap<String, String>,
    /// Where the current load started playing.
    start: f64,
    /// The length the receiver gave for the track. mpv's own may be a guess
    /// from the bitrate, so it is reported (unless the stream is live) but not
    /// kept here.
    duration: Option<f64>,
    live: bool,
    volume: f64,
    muted: bool,
    autoplay: bool,
    paused_for_cache: bool,
    loading: bool,
    seeking: bool,
    /// Whether mpv has begun the latest seek, rather than only accepted it.
    seek_begun: bool,
    /// Counts loads and seeks, so that a check on an older seek can tell.
    seek_serial: u64,
    /// The position before the first seek that mpv has not begun.
    seek_from: f64,
    /// From the moment a LOAD has its proxied URL until its `loadfile` counts
    /// as unanswered.
    preparing_load: bool,
    closing: bool,
    entry_id: Option<i64>,
    replaced_entry_id: Option<i64>,
    /// `loadfile`s mpv has not answered yet.
    unanswered_loads: u32,
    /// The newest `loadfile` mpv accepted, until it starts. mpv may drop an
    /// accepted file for a newer one without ever starting it.
    accepted_load: Option<AcceptedLoad>,
    /// Set once the load turns out to be a playlist: how its latest entry
    /// ended. The playlist is over when mpv goes idle.
    playlist_end: Option<IdleReason>,
    callback: Option<StatusCallback>,
}

impl Default for MpvState {
    fn default() -> Self {
        Self {
            playback: PlaybackSnapshot::default(),
            url: None,
            headers: HashMap::new(),
            start: 0.0,
            duration: None,
            live: false,
            volume: crate::state::DEFAULT_VOLUME,
            muted: false,
            autoplay: true,
            paused_for_cache: false,
            loading: false,
            seeking: false,
            seek_begun: false,
            seek_serial: 0,
            seek_from: 0.0,
            preparing_load: false,
            closing: false,
            entry_id: None,
            replaced_entry_id: None,
            unanswered_loads: 0,
            accepted_load: None,
            playlist_end: None,
            callback: None,
        }
    }
}

impl MpvState {
    /// Whether events may still be about a file that a newer `loadfile` replaces.
    fn awaiting_load(&self) -> bool {
        self.preparing_load || self.unanswered_loads > 0 || self.accepted_load.is_some()
    }

    fn entry_started(&mut self, entry_id: Option<i64>) {
        let older = |load: &AcceptedLoad| entry_id.zip(load.entry_id).is_some_and(|(e, l)| e < l);
        if self.accepted_load.as_ref().is_some_and(|load| !older(load)) {
            self.accepted_load = None;
            self.playlist_end = None;
        }
        self.entry_id = entry_id;
    }

    fn end(&mut self, reason: IdleReason) {
        if reason == IdleReason::Finished {
            if let Some(dur) = self.duration {
                self.playback.current_time = dur.max(0.0);
            }
        }
        self.loading = false;
        self.seeking = false;
        self.paused_for_cache = false;
        self.playback.state = PlayerState::Idle;
        self.playback.idle_reason = Some(reason);
    }

    fn active_player_state(&self) -> PlayerState {
        if !self.autoplay {
            PlayerState::Paused
        } else if self.loading || self.seeking || self.paused_for_cache {
            PlayerState::Buffering
        } else {
            PlayerState::Playing
        }
    }
}

struct MpvRuntime {
    child: Option<PlayerProcess>,
    writer: Option<OwnedWriteHalf>,
    reader_task: Option<JoinHandle<()>>,
    temp_dir: Option<TempDir>,
    serial: u64,
    /// Set once the observers are registered. A start cancelled before that
    /// leaves an mpv that must not be reused.
    ready: bool,
}

/// Clears `preparing_load` on every exit, including cancellation.
struct PreparingLoadGuard<'a>(&'a Mutex<MpvState>);

impl Drop for PreparingLoadGuard<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().preparing_load = false;
    }
}

#[derive(Debug, thiserror::Error)]
enum IpcError {
    /// mpv answered with an error.
    #[error("mpv command failed: {0}")]
    Refused(String),
    #[error("mpv IPC write/flush failed: {0}")]
    Write(#[from] std::io::Error),
    #[error("mpv IPC command timed out")]
    TimedOut,
    #[error("mpv IPC is disconnected")]
    Disconnected,
}

impl From<IpcError> for SinkError {
    fn from(err: IpcError) -> Self {
        Self::Failed(err.to_string())
    }
}

struct PendingRequest {
    reply: oneshot::Sender<Result<Value, IpcError>>,
    /// A `loadfile`, counted in `unanswered_loads`.
    starts_file: bool,
}

/// In-flight mpv IPC requests, keyed by request id.
type PendingMap = Arc<Mutex<HashMap<u64, PendingRequest>>>;

/// How long mpv has to begin a seek that it accepted.
const SEEK_BEGIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Long-lived idle `mpv` audio player driven over its Unix-domain JSON IPC
/// socket.
pub struct MpvSink {
    mpv_bin: String,
    extra_args: Vec<String>,
    allow_loopback: bool,
    allowed_loopback_origins: Vec<(String, u16)>,
    proxy: SinkProxySlot,
    op_lock: AsyncMutex<()>,
    state: Arc<Mutex<MpvState>>,
    runtime: Arc<AsyncMutex<MpvRuntime>>,
    pending: PendingMap,
}

impl MpvSink {
    /// Construct a new [`MpvSink`] using the given `mpv` executable name/path.
    #[must_use]
    pub fn new(mpv_bin: impl Into<String>) -> Self {
        Self {
            mpv_bin: mpv_bin.into(),
            extra_args: Vec::new(),
            allow_loopback: false,
            allowed_loopback_origins: Vec::new(),
            proxy: SinkProxySlot::default(),
            op_lock: AsyncMutex::new(()),
            state: Arc::new(Mutex::new(MpvState::default())),
            runtime: Arc::new(AsyncMutex::new(MpvRuntime {
                child: None,
                writer: None,
                reader_task: None,
                temp_dir: None,
                serial: 0,
                ready: false,
            })),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Add mpv flags. They come before the built-in ones, which win on
    /// conflict. A bare `"--"` is dropped. Every load also sets `http-proxy`.
    #[must_use]
    pub fn with_extra_args(mut self, args: Vec<String>) -> Self {
        self.extra_args = args;
        self
    }

    /// Control whether `load()` permits loopback media URLs (disabled by default).
    #[must_use]
    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Explicitly allow specific local loopback/relay `(host, port)` origins
    /// (such as `PlayerBridge` `/manifest` proxy or `MediaRelayServer`) while
    /// keeping unrelated loopback services blocked.
    #[must_use]
    pub fn with_allowed_loopback_origins(mut self, origins: Vec<(String, u16)>) -> Self {
        self.allowed_loopback_origins = origins;
        self
    }

    /// Recommended [`PlayerRegistration`] payload for an `mpv` audio sink.
    #[must_use]
    pub fn registration(
        player_id: impl Into<String>,
        name: impl Into<String>,
        model: Option<String>,
    ) -> PlayerRegistration {
        PlayerRegistration {
            player_id: player_id.into(),
            name: name.into(),
            kind: SinkKindPayload::Audio,
            model: model.or_else(|| Some("mpv Audio".into())),
            capabilities: PlayerCapabilitiesPayload {
                platform: Some("linux".into()),
                audio_codecs: vec![
                    "opus".into(),
                    "aac".into(),
                    "flac".into(),
                    "mp3".into(),
                    "vorbis".into(),
                ],
                ..PlayerCapabilitiesPayload::default()
            },
        }
    }

    fn emit_status(&self) {
        let (snap, cb) = {
            let st = self.state.lock().unwrap();
            (st.playback.clone(), st.callback.clone())
        };
        if let Some(cb) = cb {
            cb(snap);
        }
    }

    fn mpv_command_args(&self, vol: f64, socket_arg: &str) -> Vec<String> {
        let clamped_vol = crate::state::clamp_volume(vol);
        let mut args: Vec<String> = self
            .extra_args
            .iter()
            .filter(|a| a.as_str() != "--")
            .cloned()
            .collect();
        args.extend([
            "--idle=yes".to_string(),
            "--no-video".to_string(),
            "--audio-display=no".to_string(),
            "--ytdl=no".to_string(),
            "--load-unsafe-playlists=no".to_string(),
            // The user's mpv.conf still applies (audio device and so on), but
            // a track must end when it ends.
            "--keep-open=no".to_string(),
            "--loop-file=no".to_string(),
            "--loop-playlist=no".to_string(),
            "--autoload-files=no".to_string(),
            // Without this, `rtsp://` playlist entries connect directly over the
            // allowed `tcp`. RTSP over HTTPS needs `tls`, which is not allowed.
            format!(
                r#"--demuxer-lavf-o=protocol_whitelist="{PROXIED_PROTOCOLS}",rtsp_transport=https"#
            ),
            r#"--stream-lavf-o=protocol_whitelist="http,tcp""#.to_string(),
            "--no-terminal".to_string(),
            format!("--volume={}", clamped_vol * 100.0),
            socket_arg.to_string(),
        ]);
        args
    }

    async fn ensure_started(&self) -> Result<(), SinkError> {
        {
            let mut rt = self.runtime.lock().await;
            let writer_ok = rt.writer.is_some();
            let reader_ok = rt.reader_task.as_ref().is_some_and(|t| !t.is_finished());
            let child_ok = rt
                .child
                .as_mut()
                .is_none_or(|c| c.try_wait().ok().flatten().is_none());
            if rt.ready && writer_ok && reader_ok && child_ok {
                return Ok(());
            }
        }
        self.dispose_runtime().await;
        self.fail_lost_track();
        if let Err(err) = self.spawn_ipc().await {
            self.dispose_runtime().await;
            return Err(SinkError::OutputUnavailable(err.to_string()));
        }
        Ok(())
    }

    /// Report a track that ended with its mpv process, unless a LOAD is
    /// replacing it.
    fn fail_lost_track(&self) {
        {
            let mut st = self.state.lock().unwrap();
            if st.preparing_load || st.playback.state == PlayerState::Idle {
                return;
            }
            st.end(IdleReason::Error);
        }
        self.emit_status();
    }

    async fn spawn_ipc(&self) -> Result<(), SinkError> {
        let (vol, muted) = {
            let st = self.state.lock().unwrap();
            (st.volume, st.muted)
        };
        let temp_dir = tokio::task::spawn_blocking(|| {
            // Whoever can write to the socket in it controls mpv.
            tempfile::Builder::new()
                .prefix("vibecast-mpv-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
        })
        .await
        .map_err(|e| format!("failed spawning mpv temp dir task: {e}"))?
        .map_err(|e| format!("failed creating mpv temp dir: {e}"))?;
        let socket_path = temp_dir.path().join("ipc");
        let socket_arg = format!("--input-ipc-server={}", socket_path.display());

        let mut cmd = Command::new(&self.mpv_bin);
        strip_proxy_env(&mut cmd);
        cmd.args(self.mpv_command_args(vol, &socket_arg))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = PlayerProcess::spawn(&mut cmd)
            .map_err(|e| format!("failed spawning {}: {e}", self.mpv_bin))?;

        let mut stream = None;
        for _ in 0..IPC_CONNECT_ATTEMPTS {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("mpv exited during startup: {status}").into());
            }
            match UnixStream::connect(&socket_path).await {
                Ok(connected) => {
                    stream = Some(connected);
                    break;
                }
                Err(_) => tokio::time::sleep(IPC_CONNECT_STEP).await,
            }
        }
        let Some(stream) = stream else {
            child.kill().await;
            return Err("mpv IPC did not start".into());
        };

        let (read_half, write_half) = stream.into_split();
        {
            let mut st = self.state.lock().unwrap();
            st.closing = false;
            st.entry_id = None;
            st.replaced_entry_id = None;
            st.unanswered_loads = 0;
            st.accepted_load = None;
            st.playlist_end = None;
            st.paused_for_cache = false;
        }

        let reader_task = spawn_reader(read_half, &self.state, &self.pending);

        {
            let mut rt = self.runtime.lock().await;
            rt.child = Some(child);
            rt.writer = Some(write_half);
            rt.reader_task = Some(reader_task);
            rt.temp_dir = Some(temp_dir);
        }

        let observed = [
            "time-pos",
            "pause",
            "volume",
            "mute",
            "paused-for-cache",
            "duration",
        ];
        for (i, prop) in observed.into_iter().enumerate() {
            self.send_ipc(&[json!("observe_property"), json!(i + 1), json!(prop)])
                .await?;
        }
        self.send_ipc(&[json!("set_property"), json!("volume"), json!(vol * 100.0)])
            .await?;
        self.send_ipc(&[json!("set_property"), json!("mute"), json!(muted)])
            .await?;
        self.runtime.lock().await.ready = true;
        Ok(())
    }

    async fn send_ipc(&self, args: &[Value]) -> Result<Value, IpcError> {
        self.send_ipc_inner(json!(args), false).await
    }

    /// Send a command, given as a list or, with named arguments, as an object.
    async fn send_ipc_inner(&self, command: Value, starts_file: bool) -> Result<Value, IpcError> {
        let (rx, id) = {
            let mut rt = self.runtime.lock().await;
            // Put back only after a complete write: a caller cancelled halfway
            // through a line would otherwise spoil the next command.
            let mut writer = rt.writer.take().ok_or(IpcError::Disconnected)?;
            rt.serial = rt.serial.wrapping_add(1);
            let id = rt.serial;
            let (reply, rx) = oneshot::channel();
            self.pending
                .lock()
                .unwrap()
                .insert(id, PendingRequest { reply, starts_file });
            let payload = json!({"command": command, "request_id": id}).to_string() + "\n";

            if starts_file {
                let mut st = self.state.lock().unwrap();
                st.unanswered_loads = st.unanswered_loads.saturating_add(1);
                st.preparing_load = false;
            }

            let write_fut = async {
                writer.write_all(payload.as_bytes()).await?;
                writer.flush().await
            };
            match tokio::time::timeout(IPC_COMMAND_TIMEOUT, write_fut).await {
                Ok(Ok(())) => {
                    rt.writer = Some(writer);
                    (rx, id)
                }
                Ok(Err(err)) => {
                    self.forget_request(id);
                    return Err(err.into());
                }
                Err(_) => {
                    self.forget_request(id);
                    return Err(IpcError::TimedOut);
                }
            }
        };

        match tokio::time::timeout(IPC_COMMAND_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(IpcError::Disconnected),
            Err(_) => {
                self.forget_request(id);
                Err(IpcError::TimedOut)
            }
        }
    }

    /// Give up on a request mpv did not answer.
    fn forget_request(&self, id: u64) {
        let request = self.pending.lock().unwrap().remove(&id);
        if request.is_some_and(|request| request.starts_file) {
            uncount_load(&self.state);
        }
    }

    async fn dispose_runtime(&self) {
        self.state.lock().unwrap().closing = true;
        let (child, writer, reader_task, temp_dir) = {
            let mut rt = self.runtime.lock().await;
            rt.ready = false;
            (
                rt.child.take(),
                rt.writer.take(),
                rt.reader_task.take(),
                rt.temp_dir.take(),
            )
        };
        fail_waiters(&self.pending);
        drop(writer);
        if let Some(reader) = reader_task {
            reader.abort();
            let _ = reader.await;
        }
        if let Some(mut child) = child {
            child.kill().await;
        }
        if let Some(dir) = temp_dir {
            let _ = tokio::task::spawn_blocking(move || drop(dir)).await;
        }
    }

    /// Validate `url` and register a proxy grant without replacing the active grant
    /// or mutating playback state, so callers can run DNS resolution outside `op_lock`.
    async fn resolve_proxied(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> Result<(vibecast_audio_common::ProxyGrantGuard, String), SinkError> {
        self.proxy
            .resolve_url(
                url,
                headers,
                self.allow_loopback,
                &self.allowed_loopback_origins,
            )
            .await
            .map_err(Into::into)
    }

    /// Load `proxied_url`, which stands for `url`. The caller holds `op_lock`.
    async fn load_inner(
        &self,
        url: &str,
        proxied_url: &str,
        headers: &HashMap<String, String>,
        autoplay: bool,
        start_time: f64,
        (duration, live): (Option<f64>, bool),
    ) -> Result<(), SinkError> {
        self.state.lock().unwrap().preparing_load = true;
        let _guard = PreparingLoadGuard(&self.state);
        self.ensure_started()
            .await
            .map_err(|err| self.fail_load(err))?;

        let clamped_start = crate::state::clamp_non_negative(start_time);
        {
            let mut st = self.state.lock().unwrap();
            st.autoplay = autoplay;
            st.paused_for_cache = false;
            st.loading = true;
            st.seeking = true;
            st.seek_begun = false;
            st.seek_serial += 1;
            st.seek_from = clamped_start;
            st.start = clamped_start;
            st.replaced_entry_id = st.entry_id;
            st.entry_id = None;
            st.url = Some(url.trim().to_string());
            st.headers = headers.clone();
            st.duration = duration;
            st.live = live;
            st.playback = PlaybackSnapshot {
                state: PlayerState::Buffering,
                current_time: clamped_start,
                duration,
                idle_reason: None,
            };
        }
        self.emit_status();

        let failed = |err: IpcError| self.fail_load(err.into());
        let http_proxy = crate::state::player_http_proxy(proxied_url)
            .map_err(|err| self.fail_load(err.into()))?;
        for (property, value) in [
            ("http-proxy", json!(http_proxy)),
            ("pause", json!(!autoplay)),
        ] {
            self.send_ipc(&[json!("set_property"), json!(property), value])
                .await
                .map_err(failed)?;
        }

        // By name: mpv 0.38 added a position before the options.
        let load = json!({
            "name": "loadfile",
            "url": proxied_url,
            "flags": "replace",
            "options": {"start": format!("{clamped_start:.3}")},
        });
        self.send_ipc_inner(load, true).await.map_err(failed)?;
        Ok(())
    }

    /// End the load that failed with `err`.
    fn fail_load(&self, err: SinkError) -> SinkError {
        self.proxy.clear_grant();
        {
            let mut st = self.state.lock().unwrap();
            st.url = None;
            st.headers.clear();
            st.end(IdleReason::Error);
        }
        self.emit_status();
        err
    }
}

/// Handle what mpv sends until it closes the connection, which also ends the
/// track.
fn spawn_reader(
    read_half: OwnedReadHalf,
    state: &Arc<Mutex<MpvState>>,
    pending: &PendingMap,
) -> JoinHandle<()> {
    let state = Arc::clone(state);
    let pending = Arc::clone(pending);
    tokio::spawn(async move {
        let mut lines = BufReader::new(read_half).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            dispatch_ipc_line(&line, &state, &pending);
        }
        fail_waiters(&pending);
        let (snap, cb) = {
            let mut st = state.lock().unwrap();
            if st.closing || st.preparing_load || st.playback.state == PlayerState::Idle {
                return;
            }
            st.end(IdleReason::Error);
            (st.playback.clone(), st.callback.clone())
        };
        if let Some(cb) = cb {
            cb(snap);
        }
    })
}

fn uncount_load(state_ref: &Mutex<MpvState>) {
    let mut st = state_ref.lock().unwrap();
    st.unanswered_loads = st.unanswered_loads.saturating_sub(1);
}

fn fail_waiters(pending: &Mutex<HashMap<u64, PendingRequest>>) {
    let requests: Vec<_> = pending.lock().unwrap().drain().map(|(_, r)| r).collect();
    for request in requests {
        let _ = request.reply.send(Err(IpcError::Disconnected));
    }
}

fn dispatch_ipc_line(line: &str, state_ref: &Arc<Mutex<MpvState>>, pending_ref: &PendingMap) {
    let Ok(msg) = serde_json::from_str::<Value>(line) else {
        tracing::debug!("ignoring non-JSON mpv IPC line");
        return;
    };
    if let Some(req_id) = msg.get("request_id").and_then(|v| v.as_u64()) {
        let request = pending_ref.lock().unwrap().remove(&req_id);
        if let Some(request) = request {
            let err_str = msg.get("error").and_then(|v| v.as_str()).unwrap_or("");
            // Uncounted here, not by the waiter: a cancelled LOAD no longer waits.
            if request.starts_file {
                uncount_load(state_ref);
            }
            if err_str == "success" {
                let data = msg.get("data").cloned().unwrap_or(Value::Null);
                if request.starts_file {
                    let entry_id = data.get("playlist_entry_id").and_then(Value::as_i64);
                    state_ref.lock().unwrap().accepted_load = Some(AcceptedLoad { entry_id });
                }
                let _ = request.reply.send(Ok(data));
            } else {
                let refused = IpcError::Refused(err_str.to_string());
                let _ = request.reply.send(Err(refused));
            }
        }
    }
    handle_mpv_event(state_ref, &msg);
}

fn handle_mpv_event(state_ref: &Arc<Mutex<MpvState>>, msg: &Value) {
    let Some(event) = msg.get("event").and_then(|v| v.as_str()) else {
        return;
    };
    let mut emit: Option<(PlaybackSnapshot, Option<StatusCallback>)> = None;
    {
        let mut st = state_ref.lock().unwrap();
        match event {
            "start-file" => {
                st.entry_started(msg.get("playlist_entry_id").and_then(|v| v.as_i64()));
            }
            "property-change" => {
                let Some(name) = msg.get("name").and_then(|v| v.as_str()) else {
                    return;
                };
                let data = &msg["data"];
                if data.is_null() {
                    return;
                }
                if (st.loading || st.seeking)
                    && matches!(name, "time-pos" | "pause" | "paused-for-cache")
                {
                    if let Some(b) = data.as_bool() {
                        if st.playback.state != PlayerState::Idle {
                            // Not reported yet, but the state that follows
                            // must match a pause made in mpv itself.
                            match name {
                                "pause" => st.autoplay = !b,
                                _ => st.paused_for_cache = b,
                            }
                        }
                    }
                    return;
                }
                match name {
                    "time-pos" => {
                        if let Some(pos) = data.as_f64().filter(|p| p.is_finite()) {
                            st.playback.current_time = pos.max(0.0);
                            return;
                        }
                    }
                    "duration"
                        if st.duration.is_none()
                            && !st.live
                            && st.playback.state != PlayerState::Idle =>
                    {
                        // In a playlist it is the length of the entry only.
                        if st.awaiting_load() || st.playlist_end.is_some() {
                            return;
                        }
                        st.playback.duration = data.as_f64().filter(|d| d.is_finite() && *d > 0.0);
                        // Not reported at once: it can change many times a second.
                        return;
                    }
                    "volume" => {
                        if let Some(v) = data.as_f64().filter(|v| v.is_finite()) {
                            st.volume = (v / 100.0).clamp(0.0, 1.0);
                            return;
                        }
                    }
                    "mute" => {
                        if let Some(m) = data.as_bool() {
                            st.muted = m;
                            return;
                        }
                    }
                    "pause" if st.playback.state != PlayerState::Idle => {
                        if let Some(p) = data.as_bool() {
                            st.autoplay = !p;
                            st.playback.state = st.active_player_state();
                            emit = Some((st.playback.clone(), st.callback.clone()));
                        }
                    }
                    "paused-for-cache" if st.playback.state != PlayerState::Idle => {
                        if let Some(b) = data.as_bool() {
                            st.paused_for_cache = b;
                            st.playback.state = st.active_player_state();
                            emit = Some((st.playback.clone(), st.callback.clone()));
                        }
                    }
                    _ => {}
                }
            }
            "file-loaded" => {
                if (!st.loading && st.playback.state == PlayerState::Idle)
                    || st.awaiting_load()
                    || (st.entry_id.is_some() && st.entry_id == st.replaced_entry_id)
                {
                    return;
                }
                st.loading = false;
                st.seeking = false;
                st.playback.state = st.active_player_state();
                st.playback.idle_reason = None;
                emit = Some((st.playback.clone(), st.callback.clone()));
            }
            "idle" => {
                let Some(reason) = st.playlist_end else {
                    return;
                };
                if st.awaiting_load()
                    || st.entry_id.is_none()
                    || st.entry_id == st.replaced_entry_id
                    || st.playback.state == PlayerState::Idle
                {
                    return;
                }
                st.end(reason);
                emit = Some((st.playback.clone(), st.callback.clone()));
            }
            "seek" => st.seek_begun = true,
            "playback-restart" => {
                if st.loading {
                    return;
                }
                st.seeking = false;
                if st.playback.state != PlayerState::Idle {
                    st.playback.state = st.active_player_state();
                    emit = Some((st.playback.clone(), st.callback.clone()));
                }
            }
            "end-file" => {
                let reason = msg.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                let entry = msg.get("playlist_entry_id").and_then(|v| v.as_i64());
                if st.awaiting_load() {
                    return;
                }
                if entry.is_some()
                    && (entry == st.replaced_entry_id
                        || (st.entry_id.is_some() && entry != st.entry_id))
                {
                    return;
                }
                if st.loading && reason == "eof" && entry.is_none() {
                    return;
                }
                let is_playlist = reason == "redirect" && entry.is_some();
                let end = match reason {
                    // mpv says "eof" for a broken connection too. In a playlist
                    // the position is within the entry, and after a seek that
                    // has not begun it is only the target.
                    "eof"
                        if st.playlist_end.is_none()
                            && (st.loading || !st.seeking || st.seek_begun)
                            && crate::state::ended_early(
                                st.playback.current_time,
                                st.start,
                                st.duration,
                            ) =>
                    {
                        IdleReason::Error
                    }
                    "eof" => IdleReason::Finished,
                    // Stopped or skipped in mpv itself, e.g. by desktop media
                    // controls.
                    "stop" => IdleReason::Cancelled,
                    "error" => IdleReason::Error,
                    // An empty playlist never plays anything.
                    _ if is_playlist => IdleReason::Error,
                    _ => return,
                };
                if (is_playlist || st.playlist_end.is_some())
                    && st.playback.state != PlayerState::Idle
                {
                    // Either another entry starts next or mpv goes idle.
                    st.playlist_end = Some(end);
                    st.loading = true;
                    st.playback.state = st.active_player_state();
                } else {
                    st.end(end);
                }
                emit = Some((st.playback.clone(), st.callback.clone()));
            }
            _ => {}
        }
    }
    if let Some((snap, Some(cb))) = emit {
        cb(snap);
    }
}

#[async_trait]
impl AudioBackend for MpvSink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.state.lock().unwrap().callback = Some(cb);
    }

    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        {
            let rt = self.runtime.lock().await;
            let reading = rt.reader_task.as_ref().is_some_and(|t| !t.is_finished());
            if rt.writer.is_none() || !reading {
                // The next mpv starts at the level the last one had.
                let st = self.state.lock().unwrap();
                return Ok((rt.serial > 0).then_some((st.volume, st.muted)));
            }
        }
        let volume = self
            .send_ipc(&[json!("get_property"), json!("volume")])
            .await?;
        let muted = self
            .send_ipc(&[json!("get_property"), json!("mute")])
            .await?;
        let percent = volume.as_f64().filter(|v| v.is_finite());
        Ok(percent
            .zip(muted.as_bool())
            .map(|(percent, muted)| ((percent / 100.0).clamp(0.0, 1.0), muted)))
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_started().await?;
        let clamped = crate::state::clamp_volume(level);
        // A failed write leaves mpv running: the track may still be playing.
        self.send_ipc(&[
            json!("set_property"),
            json!("volume"),
            json!(clamped * 100.0),
        ])
        .await?;
        self.send_ipc(&[json!("set_property"), json!("mute"), json!(muted)])
            .await?;
        let mut st = self.state.lock().unwrap();
        st.volume = clamped;
        st.muted = muted;
        Ok(())
    }

    async fn load(
        &self,
        url: &str,
        _content_type: &str,
        headers: &HashMap<String, String>,
        autoplay: bool,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), SinkError> {
        // Resolve without the lock so volume changes do not wait for DNS, then
        // commit the grant or fail state under `op_lock`.
        let resolved = self.resolve_proxied(url, headers).await;
        let _guard = self.op_lock.lock().await;
        let (grant, proxied) = resolved.map_err(|err| self.fail_load(err))?;
        self.proxy.install_grant(grant);
        let length = (metadata.duration, metadata.live);
        self.load_inner(url, &proxied, headers, autoplay, start_time, length)
            .await
    }

    async fn play(&self) -> Result<(), SinkError> {
        let _guard = self.op_lock.lock().await;
        if self.state.lock().unwrap().playback.state == PlayerState::Idle {
            return Ok(());
        }
        self.send_ipc(&[json!("set_property"), json!("pause"), json!(false)])
            .await?;
        {
            let mut st = self.state.lock().unwrap();
            if st.playback.state == PlayerState::Idle {
                return Ok(()); // the track ended meanwhile
            }
            st.autoplay = true;
            st.playback.state = st.active_player_state();
        }
        self.emit_status();
        Ok(())
    }

    async fn pause(&self) -> Result<(), SinkError> {
        let _guard = self.op_lock.lock().await;
        if self.state.lock().unwrap().playback.state == PlayerState::Idle {
            return Ok(());
        }
        self.send_ipc(&[json!("set_property"), json!("pause"), json!(true)])
            .await?;
        {
            let mut st = self.state.lock().unwrap();
            if st.playback.state == PlayerState::Idle {
                return Ok(()); // the track ended meanwhile
            }
            st.autoplay = false;
            st.playback.state = PlayerState::Paused;
        }
        self.emit_status();
        Ok(())
    }

    async fn seek(&self, position: f64) -> Result<(), SinkError> {
        let _guard = self.op_lock.lock().await;
        let clamped = crate::state::clamp_non_negative(position);
        let (url_info, serial) = {
            let mut st = self.state.lock().unwrap();
            if st.playback.state == PlayerState::Idle {
                return Ok(());
            }
            if !st.seeking || st.seek_begun {
                st.seek_from = st.playback.current_time;
            }
            st.seek_serial += 1;
            st.seeking = true;
            st.seek_begun = false;
            st.playback.current_time = clamped;
            st.playback.state = st.active_player_state();
            (
                st.url.clone().map(|u| (u, st.headers.clone())),
                st.seek_serial,
            )
        };
        self.emit_status();

        match self
            .send_ipc(&[json!("seek"), json!(clamped), json!("absolute+exact")])
            .await
        {
            Ok(_) => {
                // mpv accepts a seek before trying it. If the stream cannot
                // seek there, it plays on and sends no `seek` event. Checked in
                // the background, so that the next command need not wait.
                let state = Arc::clone(&self.state);
                tokio::spawn(async move {
                    tokio::time::sleep(SEEK_BEGIN_TIMEOUT).await;
                    let (snap, cb) = {
                        let mut st = state.lock().unwrap();
                        if st.seek_serial != serial
                            || !st.seeking
                            || st.seek_begun
                            || st.loading
                            || st.playback.state == PlayerState::Idle
                        {
                            return;
                        }
                        tracing::debug!("mpv cannot seek there; playback continues");
                        st.seeking = false;
                        st.playback.current_time = st.seek_from;
                        st.playback.state = st.active_player_state();
                        (st.playback.clone(), st.callback.clone())
                    };
                    if let Some(cb) = cb {
                        cb(snap);
                    }
                });
                Ok(())
            }
            Err(err @ IpcError::Refused(_)) => {
                // Demuxer rejected in-place seek: reopen with explicit start offset.
                let fallback = {
                    let mut st = self.state.lock().unwrap();
                    st.seeking = false;
                    if st.playback.state == PlayerState::Idle {
                        // The track ended first; reloading it would restart it.
                        return Ok(());
                    }
                    if url_info.is_none() {
                        st.playback.current_time = st.seek_from;
                    }
                    url_info
                };
                let Some((url, headers)) = fallback else {
                    return Err(err.into());
                };
                // Release `op_lock` across DNS resolution so volume changes and
                // stops do not stall behind a slow lookup.
                drop(_guard);
                let resolved = self.resolve_proxied(&url, &headers).await;
                let _guard = self.op_lock.lock().await;
                // Re-read playback flags after reacquiring `op_lock` so interleaved
                // `play()`/`pause()` calls are preserved on reload.
                let (autoplay, length) = {
                    let st = self.state.lock().unwrap();
                    if st.seek_serial != serial || st.playback.state == PlayerState::Idle {
                        return Ok(());
                    }
                    (st.autoplay, (st.duration, st.live))
                };
                let (grant, proxied) = resolved.map_err(|err| self.fail_load(err))?;
                self.proxy.install_grant(grant);
                self.load_inner(&url, &proxied, &headers, autoplay, clamped, length)
                    .await
            }
            Err(err) => {
                let mut st = self.state.lock().unwrap();
                st.seeking = false;
                st.playback.current_time = st.seek_from;
                if st.playback.state != PlayerState::Idle {
                    st.playback.state = st.active_player_state();
                }
                Err(err.into())
            }
        }
    }

    async fn stop(&self) -> Result<(), SinkError> {
        let _guard = self.op_lock.lock().await;
        self.proxy.clear_grant();
        {
            let mut st = self.state.lock().unwrap();
            st.loading = false;
            st.seeking = false;
            st.unanswered_loads = 0;
            st.accepted_load = None;
            st.playlist_end = None;
            st.replaced_entry_id = st.entry_id;
        }
        let running = {
            let rt = self.runtime.lock().await;
            rt.writer.is_some() || rt.child.is_some()
        };
        if running {
            if let Err(err) = self.send_ipc(&[json!("stop")]).await {
                tracing::debug!(%err, "mpv IPC stop failed; disposing runtime");
                self.dispose_runtime().await;
            }
        }
        {
            let mut st = self.state.lock().unwrap();
            st.paused_for_cache = false;
            st.url = None;
            st.headers.clear();
            st.playback.state = PlayerState::Idle;
            st.playback.current_time = 0.0;
            st.playback.idle_reason = Some(IdleReason::Cancelled);
        }
        self.emit_status();
        Ok(())
    }

    async fn shutdown(&self) {
        self.dispose_runtime().await;
        self.proxy.shutdown().await;
    }

    fn status(&self) -> PlaybackSnapshot {
        self.state.lock().unwrap().playback.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_events_drive_buffering_playing_paused_and_eof_states() {
        let state = Arc::new(Mutex::new(MpvState {
            loading: true,
            autoplay: true,
            duration: Some(120.0),
            entry_id: Some(7),
            ..MpvState::default()
        }));
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let (tx, rx) = oneshot::channel();
        pending.lock().unwrap().insert(
            1u64,
            PendingRequest {
                reply: tx,
                starts_file: false,
            },
        );

        dispatch_ipc_line(r#"{"request_id":1,"error":"success"}"#, &state, &pending);
        assert!(rx.blocking_recv().unwrap().is_ok());

        dispatch_ipc_line(r#"{"event":"file-loaded"}"#, &state, &pending);
        assert_eq!(state.lock().unwrap().playback.state, PlayerState::Playing);

        dispatch_ipc_line(
            r#"{"event":"property-change","name":"paused-for-cache","data":true}"#,
            &state,
            &pending,
        );
        assert_eq!(state.lock().unwrap().playback.state, PlayerState::Buffering);

        dispatch_ipc_line(
            r#"{"event":"property-change","name":"paused-for-cache","data":false}"#,
            &state,
            &pending,
        );
        dispatch_ipc_line(
            r#"{"event":"property-change","name":"time-pos","data":119.5}"#,
            &state,
            &pending,
        );
        assert_eq!(state.lock().unwrap().playback.current_time, 119.5);

        dispatch_ipc_line(
            r#"{"event":"end-file","reason":"eof","playlist_entry_id":7}"#,
            &state,
            &pending,
        );
        let st = state.lock().unwrap();
        assert_eq!(st.playback.state, PlayerState::Idle);
        assert_eq!(st.playback.idle_reason, Some(IdleReason::Finished));
        assert_eq!(st.playback.current_time, 120.0);
    }

    #[tokio::test]
    async fn send_ipc_roundtrips_over_unix_socket() {
        let temp = tempfile::tempdir().unwrap();
        let sock_path = temp.path().join("mpv.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let req: Value = serde_json::from_str(&line).unwrap();
                let req_id = req["request_id"].as_u64().unwrap();
                let resp = json!({"request_id": req_id, "error": "success", "data": 99});
                w.write_all((resp.to_string() + "\n").as_bytes())
                    .await
                    .unwrap();
                w.flush().await.unwrap();
            }
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (read_half, write_half) = stream.into_split();
        let sink = MpvSink::new("mpv");
        let reader_task = spawn_reader(read_half, &sink.state, &sink.pending);
        {
            let mut rt = sink.runtime.lock().await;
            rt.writer = Some(write_half);
            rt.reader_task = Some(reader_task);
            rt.temp_dir = Some(temp);
            rt.ready = true;
        }

        let res = sink
            .send_ipc(&[json!("get_property"), json!("volume")])
            .await;
        assert_eq!(res.unwrap(), json!(99));

        // Events are ignored while a newer load has not started,
        // and dangerous URLs are rejected.
        assert!(sink
            .load(
                "file:///etc/passwd",
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata::default()
            )
            .await
            .is_err());

        {
            let mut st = sink.state.lock().unwrap();
            st.loading = true;
            st.accepted_load = Some(AcceptedLoad { entry_id: Some(2) });
            st.playback.state = PlayerState::Buffering;
        }
        handle_mpv_event(&sink.state, &json!({"event": "file-loaded"}));
        assert_eq!(sink.status().state, PlayerState::Buffering);
        handle_mpv_event(
            &sink.state,
            &json!({"event": "start-file", "playlist_entry_id": 2}),
        );
        handle_mpv_event(&sink.state, &json!({"event": "file-loaded"}));
        assert_eq!(sink.status().state, PlayerState::Playing);

        // A failed load leaves an unanswered one counted; a stop forgets it.
        sink.state.lock().unwrap().unanswered_loads = 1;
        sink.fail_load("boom".into());
        assert!(sink.state.lock().unwrap().awaiting_load());
        let _ = sink.stop().await;
        assert!(!sink.state.lock().unwrap().awaiting_load());

        sink.dispose_runtime().await;
        server.abort();
    }

    #[tokio::test]
    async fn allowed_loopback_origins_scopes_local_proxy_access() {
        let sink = MpvSink::new("nonexistent-mpv-bin")
            .with_allowed_loopback_origins(vec![("127.0.0.1".into(), 8010)]);
        // Unrelated loopback port (e.g. signer :8011) is rejected before spawning mpv.
        let blocked = sink
            .load(
                "http://127.0.0.1:8011/cert",
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata::default(),
            )
            .await
            .unwrap_err();
        assert!(
            blocked.to_string().contains("not permitted")
                || blocked.to_string().contains("loopback")
                || blocked.to_string().contains("restricted"),
            "unexpected error: {blocked}"
        );

        // Trusted origin (:8010) passes URL validation and only fails at spawning nonexistent mpv.
        let allowed = sink
            .load(
                "http://127.0.0.1:8010/manifest/1.mpd",
                "application/dash+xml",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata::default(),
            )
            .await
            .unwrap_err();
        assert!(
            allowed
                .to_string()
                .contains("failed spawning nonexistent-mpv-bin"),
            "trusted origin should reach spawn step, got: {allowed}"
        );
    }

    #[tokio::test]
    async fn load_early_errors_reset_buffering_to_idle_error() {
        let sink = MpvSink::new("nonexistent-mpv-bin")
            .with_allowed_loopback_origins(vec![("127.0.0.1".into(), 8010)]);

        // Simulate Buffering state prior to seek()'s fallback loading again.
        {
            let mut st = sink.state.lock().unwrap();
            st.playback.state = PlayerState::Buffering;
            st.loading = true;
            st.seeking = true;
        }
        // Failure during prepare_url resets Buffering -> Idle(Error).
        assert!(sink
            .load(
                "http://127.0.0.1:8011/forbidden",
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata::default(),
            )
            .await
            .is_err());
        let snap1 = sink.status();
        assert_eq!(snap1.state, PlayerState::Idle);
        assert_eq!(snap1.idle_reason, Some(IdleReason::Error));

        // Failure during ensure_started also resets Buffering -> Idle(Error).
        {
            let mut st = sink.state.lock().unwrap();
            st.playback.state = PlayerState::Buffering;
            st.loading = true;
            st.seeking = true;
        }
        assert!(sink
            .load(
                "http://127.0.0.1:8010/track.mp3",
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata::default(),
            )
            .await
            .is_err());
        let snap2 = sink.status();
        assert_eq!(snap2.state, PlayerState::Idle);
        assert_eq!(snap2.idle_reason, Some(IdleReason::Error));
    }

    #[test]
    fn mpv_command_args_allows_hls_dash_and_hardens_lavf_protocols() {
        let sink = MpvSink::new("mpv").with_extra_args(vec![
            "--ao=null".into(),
            "--demuxer-lavf-o=reconnect=1".into(),
            "--".into(),
        ]);
        let args = sink.mpv_command_args(0.5, "--input-ipc-server=/tmp/sock");
        assert!(!args.iter().any(|a| a.contains("access-references=no")));
        assert!(!args.iter().any(|a| a.starts_with("--playlist-exts")));
        assert!(!args.iter().any(|a| a == "--"));
        // A user's mpv.conf must not keep a finished track open.
        assert!(args.iter().any(|a| a == "--keep-open=no"));
        assert!(args.iter().any(|a| a == "--loop-file=no"));
        assert!(args.iter().any(|a| a == "--ao=null"));
        assert!(args.iter().any(|a| a == "--load-unsafe-playlists=no"));
        assert!(args.iter().any(|a| a == "--autoload-files=no"));
        assert!(args.iter().any(|a| a == "--volume=50"));
        assert_eq!(
            args.last().map(String::as_str),
            Some("--input-ipc-server=/tmp/sock")
        );

        // Hardening options must come AFTER extra_args so operator flags cannot drop protocol_whitelist.
        let extra_idx = args
            .iter()
            .position(|a| a == "--demuxer-lavf-o=reconnect=1")
            .unwrap();
        let wl_idx = args
            .iter()
            .position(|a| {
                a == r#"--demuxer-lavf-o=protocol_whitelist="http,tcp,crypto",rtsp_transport=https"#
            })
            .unwrap();
        let swl_idx = args
            .iter()
            .position(|a| a == r#"--stream-lavf-o=protocol_whitelist="http,tcp""#)
            .unwrap();
        assert!(wl_idx > extra_idx && swl_idx > extra_idx);

        // Even when allow_loopback=true, SinkProxySlot wraps streams through SsrfSafeProxy so hardening holds.
        let lb_args = MpvSink::new("mpv")
            .with_allow_loopback(true)
            .mpv_command_args(2.0, "--input-ipc-server=/tmp/sock");
        assert!(lb_args.iter().any(|a| a == "--volume=100"));
        assert!(lb_args
            .iter()
            .any(|a| a.starts_with(r#"--demuxer-lavf-o=protocol_whitelist="http,tcp,crypto","#)));
        assert!(lb_args
            .iter()
            .any(|a| a == r#"--stream-lavf-o=protocol_whitelist="http,tcp""#));
    }

    /// A sink wired to a fake mpv that answers each command with the lines
    /// `reply` returns for it.
    async fn sink_with_fake_mpv(
        reply: impl Fn(&Value) -> (&'static str, Vec<Value>) + Send + 'static,
    ) -> MpvSink {
        let (ours, theirs) = UnixStream::pair().unwrap();
        tokio::spawn(async move {
            let (r, mut w) = theirs.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let req: Value = serde_json::from_str(&line).unwrap();
                let (error, events) = reply(&req["command"]);
                for event in events {
                    w.write_all(format!("{event}\n").as_bytes()).await.unwrap();
                }
                let resp = json!({"request_id": req["request_id"], "error": error});
                w.write_all(format!("{resp}\n").as_bytes()).await.unwrap();
            }
        });
        let (read_half, write_half) = ours.into_split();
        let sink = MpvSink::new("nonexistent-mpv-bin").with_allow_loopback(true);
        let reader_task = spawn_reader(read_half, &sink.state, &sink.pending);
        {
            let mut rt = sink.runtime.lock().await;
            rt.writer = Some(write_half);
            rt.reader_task = Some(reader_task);
            rt.ready = true;
        }
        {
            let mut st = sink.state.lock().unwrap();
            st.playback.state = PlayerState::Playing;
            st.url = Some("http://127.0.0.1:9999/a.mp3".into());
        }
        sink
    }

    #[tokio::test]
    async fn a_rejected_volume_write_leaves_mpv_playing() {
        let sink = sink_with_fake_mpv(|_| ("error accessing property", vec![])).await;
        assert!(sink.set_volume(0.5, false).await.is_err());
        assert_eq!(sink.status().state, PlayerState::Playing);
        assert!(sink.runtime.lock().await.writer.is_some(), "mpv was killed");
    }

    #[tokio::test]
    async fn a_track_lost_with_its_mpv_is_reported_as_an_error() {
        let sink = sink_with_fake_mpv(|_| ("success", vec![])).await;
        sink.runtime.lock().await.writer = None;
        assert!(sink.set_volume(0.5, false).await.is_err());
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Idle);
        assert_eq!(snap.idle_reason, Some(IdleReason::Error));
    }

    #[tokio::test]
    async fn an_mpv_whose_start_was_cancelled_is_not_reused() {
        let sink = sink_with_fake_mpv(|_| ("success", vec![])).await;
        assert!(sink.ensure_started().await.is_ok());
        // What a start cancelled between its observers leaves behind.
        sink.runtime.lock().await.ready = false;
        let err = sink.ensure_started().await.unwrap_err();
        assert!(err.to_string().contains("failed spawning"), "{err}");
    }

    #[tokio::test]
    async fn a_refused_loadfile_nobody_waits_for_is_not_counted_as_starting() {
        let sink = sink_with_fake_mpv(|_| ("invalid parameter", vec![])).await;
        {
            let args = [json!("loadfile"), json!("u")];
            let send = sink.send_ipc_inner(json!(args), true);
            tokio::pin!(send);
            // Send the command, then drop the future before its reply is read.
            assert!(futures_poll_once(send.as_mut()).await.is_none());
        }
        assert_eq!(sink.state.lock().unwrap().unanswered_loads, 1);
        for _ in 0..100 {
            if sink.state.lock().unwrap().unanswered_loads == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the refused loadfile is still counted");
    }

    async fn futures_poll_once<F: std::future::Future>(
        mut fut: std::pin::Pin<&mut F>,
    ) -> Option<F::Output> {
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(match fut.as_mut().poll(cx) {
                std::task::Poll::Ready(out) => Some(out),
                std::task::Poll::Pending => None,
            })
        })
        .await
    }

    #[tokio::test]
    async fn a_seek_after_the_track_ended_does_not_restart_it() {
        let sink = sink_with_fake_mpv(|cmd| match cmd[0].as_str() {
            Some("seek") => (
                "error running command",
                vec![json!({"event": "end-file", "reason": "eof"})],
            ),
            Some("loadfile") => panic!("the finished track was reloaded"),
            _ => ("success", vec![]),
        })
        .await;
        sink.seek(5.0).await.unwrap();
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Idle);
        assert_eq!(snap.idle_reason, Some(IdleReason::Finished));
    }

    #[tokio::test]
    async fn a_pause_or_play_that_meets_the_end_of_the_track_keeps_it_finished() {
        let ended = || vec![json!({"event": "end-file", "reason": "eof"})];
        let sink = sink_with_fake_mpv(move |_| ("success", ended())).await;
        sink.pause().await.unwrap();
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Finished));
        assert_eq!(sink.status().state, PlayerState::Idle);

        sink.state.lock().unwrap().playback.state = PlayerState::Paused;
        sink.play().await.unwrap();
        assert_eq!(sink.status().state, PlayerState::Idle);
    }

    fn feed(sink: &MpvSink, lines: &[Value]) {
        for line in lines {
            dispatch_ipc_line(&line.to_string(), &sink.state, &sink.pending);
        }
    }

    fn accept_loadfile(sink: &MpvSink, request_id: u64, entry_id: i64) {
        let (reply, _) = oneshot::channel();
        let request = PendingRequest {
            reply,
            starts_file: true,
        };
        sink.pending.lock().unwrap().insert(request_id, request);
        {
            let mut st = sink.state.lock().unwrap();
            st.unanswered_loads += 1;
            st.loading = true;
            st.playback.state = PlayerState::Buffering;
        }
        feed(
            sink,
            &[json!({"request_id": request_id, "error": "success",
                     "data": {"playlist_entry_id": entry_id}})],
        );
    }

    #[test]
    fn an_eof_far_from_the_end_of_the_track_is_an_error() {
        // mpv 0.41 reports "eof" when the connection breaks at 40 of 180 s.
        // A seek that mpv has not begun has set the position to its target.
        for (position, seek, reason, reported) in [
            (40.0, None, IdleReason::Error, 40.0),
            (179.0, None, IdleReason::Finished, 180.0),
            (0.0, Some(false), IdleReason::Finished, 180.0),
            (0.0, Some(true), IdleReason::Error, 0.0),
        ] {
            let sink = MpvSink::new("mpv");
            accept_loadfile(&sink, 1, 1);
            sink.state.lock().unwrap().duration = Some(180.0);
            feed(
                &sink,
                &[
                    json!({"event": "start-file", "playlist_entry_id": 1}),
                    json!({"event": "file-loaded"}),
                    json!({"event": "property-change", "name": "time-pos", "data": position}),
                ],
            );
            if let Some(begun) = seek {
                let mut st = sink.state.lock().unwrap();
                st.seeking = true;
                st.seek_begun = begun;
            }
            feed(
                &sink,
                &[json!({"event": "end-file", "reason": "eof", "playlist_entry_id": 1})],
            );
            let end = sink.status();
            assert_eq!(end.idle_reason, Some(reason), "{position} {seek:?}");
            assert_eq!(end.current_time, reported);
        }
    }

    #[test]
    fn a_pause_made_in_mpv_during_a_load_or_seek_is_kept() {
        let sink = MpvSink::new("mpv");
        accept_loadfile(&sink, 1, 1);
        feed(
            &sink,
            &[
                json!({"event": "start-file", "playlist_entry_id": 1}),
                json!({"event": "property-change", "name": "pause", "data": true}),
                json!({"event": "file-loaded"}),
            ],
        );
        assert_eq!(sink.status().state, PlayerState::Paused);
        sink.state.lock().unwrap().seeking = true;
        feed(
            &sink,
            &[
                json!({"event": "property-change", "name": "pause", "data": false}),
                json!({"event": "playback-restart"}),
            ],
        );
        assert_eq!(sink.status().state, PlayerState::Playing);
    }

    #[test]
    fn a_load_replaced_before_it_started_does_not_block_the_next_one() {
        // As seen with mpv 0.41: two quick reloads while a file is opening.
        let sink = MpvSink::new("mpv");
        accept_loadfile(&sink, 1, 1);
        feed(
            &sink,
            &[json!({"event": "start-file", "playlist_entry_id": 1})],
        );
        accept_loadfile(&sink, 2, 2);
        accept_loadfile(&sink, 3, 3);
        feed(
            &sink,
            &[
                json!({"event": "end-file", "reason": "stop", "playlist_entry_id": 1}),
                json!({"event": "start-file", "playlist_entry_id": 3}),
                json!({"event": "file-loaded"}),
            ],
        );
        assert_eq!(sink.status().state, PlayerState::Playing);
        feed(
            &sink,
            &[
                json!({"event": "end-file", "reason": "eof", "playlist_entry_id": 3}),
                json!({"event": "idle"}),
            ],
        );
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Finished));
    }

    #[tokio::test]
    async fn a_replaced_file_that_fails_while_the_next_one_is_prepared_does_not_end_it() {
        let commands = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&commands);
        let sink = sink_with_fake_mpv(move |command| {
            seen.lock().unwrap().push(command.clone());
            let replaced_fails = vec![
                json!({"event": "start-file", "playlist_entry_id": 2}),
                json!({"event": "end-file", "reason": "error", "playlist_entry_id": 2}),
            ];
            let is_first = command[1] == "http-proxy";
            ("success", if is_first { replaced_fails } else { vec![] })
        })
        .await;
        {
            let mut st = sink.state.lock().unwrap();
            st.entry_id = Some(1);
            st.accepted_load = Some(AcceptedLoad { entry_id: Some(2) });
        }
        let url = "http://127.0.0.1:9999/c.mp3";
        let (headers, metadata) = (HashMap::new(), SinkMetadata::default());
        sink.load(url, "audio/mpeg", &headers, true, 0.0, metadata)
            .await
            .unwrap();
        feed(
            &sink,
            &[
                json!({"event": "start-file", "playlist_entry_id": 3}),
                json!({"event": "file-loaded"}),
            ],
        );
        assert_eq!(sink.status().state, PlayerState::Playing);

        // Events that follow the reply to a `loadfile` are about the new file.
        sink.state.lock().unwrap().preparing_load = true;
        let request = [json!("loadfile"), json!("x")];
        sink.send_ipc_inner(json!(request), true).await.unwrap();
        assert!(!sink.state.lock().unwrap().preparing_load);

        // mpv sends every request to the proxy that serves the track.
        let commands = commands.lock().unwrap();
        let mut commands = commands.iter();
        let proxy = commands.find(|c| c[1] == "http-proxy").unwrap()[2].as_str();
        let track = commands.find(|c| c["name"] == "loadfile").unwrap()["url"].as_str();
        let (proxy, track) = (proxy.unwrap(), track.unwrap());
        assert!(track.starts_with(&format!("{proxy}/p/")), "{proxy} {track}");
    }

    #[test]
    fn a_playlist_ends_with_its_last_entry() {
        let sink = MpvSink::new("mpv");
        accept_loadfile(&sink, 1, 1);
        feed(
            &sink,
            &[
                json!({"event": "start-file", "playlist_entry_id": 1}),
                json!({"event": "end-file", "reason": "redirect", "playlist_entry_id": 1,
                       "playlist_insert_id": 2, "playlist_insert_num_entries": 2}),
                json!({"event": "start-file", "playlist_entry_id": 2}),
                json!({"event": "end-file", "reason": "error", "playlist_entry_id": 2}),
            ],
        );
        assert_eq!(sink.status().state, PlayerState::Buffering);
        feed(
            &sink,
            &[
                json!({"event": "start-file", "playlist_entry_id": 3}),
                json!({"event": "file-loaded"}),
            ],
        );
        assert_eq!(sink.status().state, PlayerState::Playing);
        feed(
            &sink,
            &[
                json!({"event": "end-file", "reason": "eof", "playlist_entry_id": 3}),
                json!({"event": "idle"}),
            ],
        );
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Finished));
    }

    /// The `/proc` file of the player whose pid the wrapper prints.
    #[cfg(target_os = "linux")]
    async fn read_pid_file(child: &mut PlayerProcess) -> String {
        let mut line = String::new();
        BufReader::new(child.stdout().unwrap())
            .read_line(&mut line)
            .await
            .unwrap();
        format!("/proc/{}/cmdline", line.trim())
    }

    #[cfg(target_os = "linux")]
    fn is_sleeping(player: &str) -> bool {
        std::fs::read_to_string(player).is_ok_and(|c| c.contains("sleep"))
    }

    #[cfg(target_os = "linux")]
    async fn assert_ended(player: &str) {
        for _ in 0..200 {
            if !is_sleeping(player) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the wrapper's player is still running");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_wrapper_scripts_mpv_ends_with_the_runtime() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 300 & echo $!; wait"])
            .stdout(Stdio::piped());
        let mut child = PlayerProcess::spawn(&mut cmd).unwrap();
        let player = read_pid_file(&mut child).await;
        // `/proc/PID/cmdline` is empty for a moment while `sleep` starts.
        crate::upnp::tests::wait_until("the player", || is_sleeping(&player)).await;
        let sink = MpvSink::new("mpv");
        sink.runtime.lock().await.child = Some(child);
        sink.shutdown().await;
        assert_ended(&player).await;
    }

    #[test]
    fn an_empty_playlist_is_an_error() {
        let sink = MpvSink::new("mpv");
        accept_loadfile(&sink, 1, 1);
        feed(
            &sink,
            &[
                json!({"event": "start-file", "playlist_entry_id": 1}),
                json!({"event": "end-file", "reason": "redirect", "playlist_entry_id": 1}),
                json!({"event": "idle"}),
            ],
        );
        assert_eq!(sink.status().state, PlayerState::Idle);
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_player_left_by_an_exited_wrapper_is_ended() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 300 & echo $!"])
            .stdout(Stdio::piped());
        let mut child = PlayerProcess::spawn(&mut cmd).unwrap();
        let player = read_pid_file(&mut child).await;
        while child.try_wait().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_ended(&player).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_seek_mpv_accepts_but_cannot_do_keeps_the_real_position() {
        let sink = sink_with_fake_mpv(|_| ("success", vec![])).await;
        sink.state.lock().unwrap().playback.current_time = 7.0;
        sink.seek(300.0).await.unwrap();
        assert_eq!(sink.status().state, PlayerState::Buffering);
        // Only the last seek is judged, by the position before the first.
        tokio::time::sleep(SEEK_BEGIN_TIMEOUT / 2).await;
        sink.seek(400.0).await.unwrap();
        tokio::time::sleep(SEEK_BEGIN_TIMEOUT * 3 / 4).await;
        assert_eq!(sink.status().current_time, 400.0);
        tokio::time::sleep(SEEK_BEGIN_TIMEOUT / 2).await;
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Playing);
        assert_eq!(snap.current_time, 7.0);

        let sink = sink_with_fake_mpv(|_| ("success", vec![json!({"event": "seek"})])).await;
        sink.seek(300.0).await.unwrap();
        tokio::time::sleep(SEEK_BEGIN_TIMEOUT * 2).await;
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Buffering);
        assert_eq!(snap.current_time, 300.0);
    }

    #[test]
    fn a_track_stopped_in_mpv_itself_is_reported() {
        let sink = MpvSink::new("mpv");
        accept_loadfile(&sink, 1, 1);
        feed(
            &sink,
            &[
                json!({"event": "start-file", "playlist_entry_id": 1}),
                json!({"event": "file-loaded"}),
                json!({"event": "end-file", "reason": "stop", "playlist_entry_id": 1}),
            ],
        );
        assert_eq!(sink.status().state, PlayerState::Idle);
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Cancelled));

        // In a playlist, a skip in either direction ends the entry like that
        // too, but another one starts.
        accept_loadfile(&sink, 2, 2);
        feed(
            &sink,
            &[
                json!({"event": "start-file", "playlist_entry_id": 2}),
                json!({"event": "end-file", "reason": "redirect", "playlist_entry_id": 2,
                    "playlist_insert_num_entries": 2}),
            ],
        );
        for entry in [3, 4, 3] {
            feed(
                &sink,
                &[
                    json!({"event": "start-file", "playlist_entry_id": entry}),
                    json!({"event": "file-loaded"}),
                ],
            );
            assert_eq!(sink.status().state, PlayerState::Playing);
            feed(
                &sink,
                &[json!({"event": "end-file", "reason": "stop", "playlist_entry_id": entry})],
            );
            assert_eq!(sink.status().state, PlayerState::Buffering);
        }
        feed(&sink, &[json!({"event": "idle"})]);
        assert_eq!(sink.status().state, PlayerState::Idle);
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Cancelled));
    }

    #[tokio::test]
    async fn loads_name_the_file_and_its_options_and_keep_the_original_url() {
        let commands = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&commands);
        let sink = sink_with_fake_mpv(move |command| {
            seen.lock().unwrap().push(command.clone());
            ("success", vec![])
        })
        .await;
        let (url, metadata) = ("http://127.0.0.1:9999/a.mp3", SinkMetadata::default());
        sink.load(url, "audio/mpeg", &HashMap::new(), true, 5.0, metadata)
            .await
            .unwrap();
        let load = commands.lock().unwrap().last().cloned().unwrap();
        assert_eq!(load["name"], "loadfile");
        assert_eq!(load["options"], json!({"start": "5.000"}));
        assert_ne!(load["url"], url);
        // A seek may have to load it again.
        assert_eq!(sink.state.lock().unwrap().url.as_deref(), Some(url));
    }

    #[tokio::test]
    async fn a_track_ends_when_mpv_closes_the_connection() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let sink = MpvSink::new("mpv");
        sink.state.lock().unwrap().playback.state = PlayerState::Playing;
        let reader = spawn_reader(ours.into_split().0, &sink.state, &sink.pending);
        let (reply, answer) = oneshot::channel();
        let request = PendingRequest {
            reply,
            starts_file: false,
        };
        sink.pending.lock().unwrap().insert(1, request);
        drop(theirs);
        reader.await.unwrap();
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
        assert!(matches!(answer.await, Ok(Err(IpcError::Disconnected))));
    }

    #[tokio::test]
    async fn a_command_cancelled_while_it_is_written_ends_the_connection() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let sink = MpvSink::new("mpv");
        sink.runtime.lock().await.writer = Some(ours.into_split().1);
        // More than the socket buffers hold, and mpv does not read.
        let long = json!("x".repeat(8 << 20));
        let send = sink.send_ipc(std::slice::from_ref(&long));
        let cancelled = tokio::time::timeout(Duration::from_millis(100), send).await;
        assert!(cancelled.is_err());
        // Another line would follow half of this one.
        assert!(sink.runtime.lock().await.writer.is_none());
    }

    #[test]
    fn the_length_mpv_finds_is_reported_if_the_receiver_gave_none() {
        let found = json!({"event": "property-change", "name": "duration", "data": 61.5});
        for (given, live, reported) in [
            (None, false, Some(61.5)),
            (Some(60.0), false, Some(60.0)),
            (None, true, None),
        ] {
            let sink = MpvSink::new("mpv");
            accept_loadfile(&sink, 1, 1);
            {
                let mut st = sink.state.lock().unwrap();
                st.duration = given;
                st.playback.duration = given;
                st.live = live;
            }
            // Of the file before it.
            feed(&sink, std::slice::from_ref(&found));
            assert_eq!(sink.status().duration, given);
            feed(
                &sink,
                &[
                    json!({"event": "start-file", "playlist_entry_id": 1}),
                    json!({"event": "file-loaded"}),
                ],
            );
            let calls = Arc::new(Mutex::new(0));
            let counter = Arc::clone(&calls);
            sink.state.lock().unwrap().callback =
                Some(Arc::new(move |_| *counter.lock().unwrap() += 1));
            feed(&sink, std::slice::from_ref(&found));
            assert_eq!(
                *calls.lock().unwrap(),
                0,
                "every report goes to all senders"
            );
            assert_eq!(sink.status().duration, reported);
        }
    }

    #[tokio::test]
    async fn the_level_is_kept_while_no_mpv_runs() {
        let sink = MpvSink::new("nonexistent-mpv-bin");
        assert_eq!(sink.read_volume().await, Ok(None), "none has run yet");

        let sink = sink_with_fake_mpv(|_| ("success", vec![])).await;
        sink.set_volume(0.6, false).await.unwrap();
        sink.dispose_runtime().await;
        assert_eq!(sink.read_volume().await, Ok(Some((0.6, false))));
    }
}

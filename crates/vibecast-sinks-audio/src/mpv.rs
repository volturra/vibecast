//! mpv JSON IPC audio backend (parity with `MpvAudioBackend`).

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{
    PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload,
};

use crate::state::{AudioBackend, PlaybackSnapshot, SinkMetadata, StatusCallback};

const IPC_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const IPC_CONNECT_ATTEMPTS: usize = 100;
const IPC_CONNECT_STEP: Duration = Duration::from_millis(50);

struct MpvState {
    playback: PlaybackSnapshot,
    url: Option<String>,
    content_type: String,
    duration: Option<f64>,
    volume: f64,
    muted: bool,
    autoplay: bool,
    paused_for_cache: bool,
    loading: bool,
    seeking: bool,
    preparing_load: bool,
    closing: bool,
    entry_id: Option<i64>,
    replaced_entry_id: Option<i64>,
    callback: Option<StatusCallback>,
}

impl Default for MpvState {
    fn default() -> Self {
        Self {
            playback: PlaybackSnapshot::default(),
            url: None,
            content_type: "audio/mpeg".to_string(),
            duration: None,
            volume: 0.25,
            muted: false,
            autoplay: true,
            paused_for_cache: false,
            loading: false,
            seeking: false,
            preparing_load: false,
            closing: false,
            entry_id: None,
            replaced_entry_id: None,
            callback: None,
        }
    }
}

impl MpvState {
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
    child: Option<Child>,
    writer: Option<OwnedWriteHalf>,
    reader_task: Option<JoinHandle<()>>,
    temp_dir: Option<TempDir>,
    serial: u64,
}

/// Long-lived idle `mpv` audio player driven over its Unix-domain JSON IPC
/// socket (matches `cast_audio_lab/mpv_backend.py`).
pub struct MpvSink {
    mpv_bin: String,
    extra_args: Vec<String>,
    op_lock: AsyncMutex<()>,
    state: Arc<Mutex<MpvState>>,
    runtime: Arc<AsyncMutex<MpvRuntime>>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>,
}

impl MpvSink {
    /// Construct a new [`MpvSink`] using the given `mpv` executable name/path.
    #[must_use]
    pub fn new(mpv_bin: impl Into<String>) -> Self {
        Self {
            mpv_bin: mpv_bin.into(),
            extra_args: Vec::new(),
            op_lock: AsyncMutex::new(()),
            state: Arc::new(Mutex::new(MpvState::default())),
            runtime: Arc::new(AsyncMutex::new(MpvRuntime {
                child: None,
                writer: None,
                reader_task: None,
                temp_dir: None,
                serial: 0,
            })),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Construct with additional flags appended before `--input-ipc-server`.
    #[must_use]
    pub fn with_extra_args(mut self, args: Vec<String>) -> Self {
        self.extra_args = args;
        self
    }

    /// Recommended [`PlayerRegistration`] payload for an `mpv` audio sink.
    #[must_use]
    pub fn registration(player_id: impl Into<String>, name: impl Into<String>) -> PlayerRegistration {
        PlayerRegistration {
            player_id: player_id.into(),
            name: name.into(),
            kind: SinkKindPayload::Audio,
            model: Some("mpv Audio".into()),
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

    async fn ensure_started(&self) -> Result<(), String> {
        {
            let rt = self.runtime.lock().await;
            if rt.writer.is_some() {
                return Ok(());
            }
        }
        self.dispose_runtime().await;
        if let Err(err) = self.spawn_ipc().await {
            self.dispose_runtime().await;
            return Err(err);
        }
        Ok(())
    }

    async fn spawn_ipc(&self) -> Result<(), String> {
        let (vol, muted) = {
            let st = self.state.lock().unwrap();
            (st.volume, st.muted)
        };
        let temp_dir = tempfile::Builder::new()
            .prefix("vibecast-mpv-")
            .tempdir()
            .map_err(|e| format!("failed creating mpv temp dir: {e}"))?;
        let socket_path = temp_dir.path().join("ipc");
        let socket_arg = format!("--input-ipc-server={}", socket_path.display());

        let mut cmd = Command::new(&self.mpv_bin);
        cmd.args([
            "--idle=yes",
            "--no-video",
            "--audio-display=no",
            "--ytdl=no",
            "--no-terminal",
            &format!("--volume={}", vol * 100.0),
        ]);
        if !self.extra_args.is_empty() {
            cmd.args(&self.extra_args);
        }
        cmd.arg(&socket_arg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed spawning {}: {e}", self.mpv_bin))?;

        let mut stream = None;
        for _ in 0..IPC_CONNECT_ATTEMPTS {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("mpv exited during startup: {status}"));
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
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err("mpv IPC did not start".to_string());
        };

        let (read_half, write_half) = stream.into_split();
        {
            let mut st = self.state.lock().unwrap();
            st.closing = false;
        }

        let state_ref = Arc::clone(&self.state);
        let pending_ref = Arc::clone(&self.pending);
        let reader_task = tokio::spawn(async move {
            let mut lines = BufReader::new(read_half).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                dispatch_ipc_line(&line, &state_ref, &pending_ref);
            }

            // Reader EOF: fail any waiters and transition active state to Error.
            let waiters: Vec<_> = pending_ref
                .lock()
                .unwrap()
                .drain()
                .map(|(_, tx)| tx)
                .collect();
            for tx in waiters {
                let _ = tx.send(Err("mpv IPC disconnected".to_string()));
            }
            let maybe_emit = {
                let mut st = state_ref.lock().unwrap();
                if !st.closing && !st.preparing_load {
                    st.loading = false;
                    st.seeking = false;
                    st.paused_for_cache = false;
                    if st.playback.state != PlayerState::Idle {
                        st.playback.state = PlayerState::Idle;
                        st.playback.idle_reason = Some(IdleReason::Error);
                        Some((st.playback.clone(), st.callback.clone()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some((snap, Some(cb))) = maybe_emit {
                cb(snap);
            }
        });

        {
            let mut rt = self.runtime.lock().await;
            rt.child = Some(child);
            rt.writer = Some(write_half);
            rt.reader_task = Some(reader_task);
            rt.temp_dir = Some(temp_dir);
        }

        for (i, prop) in ["time-pos", "pause", "volume", "mute", "paused-for-cache"]
            .into_iter()
            .enumerate()
        {
            self.send_ipc(&[json!("observe_property"), json!(i + 1), json!(prop)])
                .await?;
        }
        self.send_ipc(&[json!("set_property"), json!("volume"), json!(vol * 100.0)])
            .await?;
        self.send_ipc(&[json!("set_property"), json!("mute"), json!(muted)])
            .await?;
        Ok(())
    }

    async fn send_ipc(&self, args: &[Value]) -> Result<Value, String> {
        let (rx, id) = {
            let mut rt = self.runtime.lock().await;
            if rt.writer.is_none() {
                return Err("mpv IPC is disconnected".to_string());
            }
            rt.serial = rt.serial.wrapping_add(1);
            let id = rt.serial;
            let writer = rt.writer.as_mut().expect("writer checked above");
            let (tx, rx) = oneshot::channel();
            self.pending.lock().unwrap().insert(id, tx);
            let payload = json!({"command": args, "request_id": id}).to_string() + "\n";
            if let Err(err) = writer.write_all(payload.as_bytes()).await {
                self.pending.lock().unwrap().remove(&id);
                return Err(format!("mpv IPC write failed: {err}"));
            }
            if let Err(err) = writer.flush().await {
                self.pending.lock().unwrap().remove(&id);
                return Err(format!("mpv IPC flush failed: {err}"));
            }
            (rx, id)
        };

        match tokio::time::timeout(IPC_COMMAND_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err("mpv IPC response channel dropped".to_string()),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                Err("mpv IPC command timed out".to_string())
            }
        }
    }

    async fn dispose_runtime(&self) {
        self.state.lock().unwrap().closing = true;
        let (child, writer, reader_task, temp_dir) = {
            let mut rt = self.runtime.lock().await;
            (
                rt.child.take(),
                rt.writer.take(),
                rt.reader_task.take(),
                rt.temp_dir.take(),
            )
        };
        let waiters: Vec<_> = self
            .pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, tx)| tx)
            .collect();
        for tx in waiters {
            let _ = tx.send(Err("mpv IPC disconnected".to_string()));
        }
        drop(writer);
        if let Some(reader) = reader_task {
            reader.abort();
            let _ = reader.await;
        }
        if let Some(mut child) = child {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        drop(temp_dir);
        let mut st = self.state.lock().unwrap();
        st.entry_id = None;
        st.replaced_entry_id = None;
        st.paused_for_cache = false;
        st.closing = false;
    }

    async fn load_inner(
        &self,
        url: &str,
        content_type: &str,
        autoplay: bool,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), String> {
        {
            self.state.lock().unwrap().preparing_load = true;
        }
        let started_res = self.ensure_started().await;
        {
            self.state.lock().unwrap().preparing_load = false;
        }
        started_res?;

        let clamped_start = start_time.max(0.0);
        {
            let mut st = self.state.lock().unwrap();
            st.autoplay = autoplay;
            st.paused_for_cache = false;
            st.loading = true;
            st.seeking = true;
            st.replaced_entry_id = st.entry_id;
            st.url = Some(url.to_string());
            st.content_type = content_type.to_string();
            st.duration = metadata.duration;
            st.playback = PlaybackSnapshot {
                state: PlayerState::Buffering,
                current_time: clamped_start,
                duration: metadata.duration,
                idle_reason: None,
            };
        }
        self.emit_status();

        if let Err(err) = self
            .send_ipc(&[json!("set_property"), json!("pause"), json!(!autoplay)])
            .await
        {
            return self.fail_load(err);
        }

        let mut options = serde_json::Map::new();
        options.insert("start".to_string(), json!(format!("{clamped_start:.3}")));
        let options_val = Value::Object(options);

        match self
            .send_ipc(&[
                json!("loadfile"),
                json!(url),
                json!("replace"),
                json!(-1),
                options_val.clone(),
            ])
            .await
        {
            Ok(_) => Ok(()),
            Err(err) if err == "mpv command failed: invalid parameter" => {
                // mpv < 0.38 omits insertion index parameter.
                if let Err(e2) = self
                    .send_ipc(&[json!("loadfile"), json!(url), json!("replace"), options_val])
                    .await
                {
                    return self.fail_load(e2);
                }
                Ok(())
            }
            Err(err) => self.fail_load(err),
        }
    }

    fn fail_load(&self, err: String) -> Result<(), String> {
        {
            let mut st = self.state.lock().unwrap();
            st.loading = false;
            st.seeking = false;
            st.paused_for_cache = false;
            st.playback.state = PlayerState::Idle;
            st.playback.idle_reason = Some(IdleReason::Error);
        }
        self.emit_status();
        Err(err)
    }
}

fn dispatch_ipc_line(
    line: &str,
    state_ref: &Arc<Mutex<MpvState>>,
    pending_ref: &Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>,
) {
    let Ok(msg) = serde_json::from_str::<Value>(line) else {
        tracing::debug!("ignoring non-JSON mpv IPC line");
        return;
    };
    if let Some(req_id) = msg.get("request_id").and_then(|v| v.as_u64()) {
        if let Some(tx) = pending_ref.lock().unwrap().remove(&req_id) {
            let err_str = msg.get("error").and_then(|v| v.as_str()).unwrap_or("");
            if err_str == "success" {
                let _ = tx.send(Ok(msg.get("data").cloned().unwrap_or(Value::Null)));
            } else {
                let _ = tx.send(Err(format!("mpv command failed: {err_str}")));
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
                st.entry_id = msg.get("playlist_entry_id").and_then(|v| v.as_i64());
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
                    if name == "paused-for-cache" {
                        if let Some(b) = data.as_bool() {
                            if st.playback.state != PlayerState::Idle {
                                st.paused_for_cache = b;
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
                if entry.is_some()
                    && (entry == st.replaced_entry_id
                        || (st.entry_id.is_some() && entry != st.entry_id))
                {
                    return;
                }
                if st.loading && reason == "eof" && entry.is_none() {
                    return;
                }
                if reason != "eof" && reason != "error" {
                    return;
                }
                st.loading = false;
                st.seeking = false;
                st.paused_for_cache = false;
                if reason == "eof" {
                    if let Some(dur) = st.duration {
                        st.playback.current_time = dur.max(0.0);
                    }
                }
                st.playback.state = PlayerState::Idle;
                st.playback.idle_reason = Some(if reason == "eof" {
                    IdleReason::Finished
                } else {
                    IdleReason::Error
                });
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

    async fn read_volume(&self) -> Result<Option<(f64, bool)>, String> {
        {
            let rt = self.runtime.lock().await;
            if rt.writer.is_none() {
                return Ok(None);
            }
        }
        let vol = self
            .send_ipc(&[json!("get_property"), json!("volume")])
            .await?
            .as_f64()
            .unwrap_or(25.0);
        let muted = self
            .send_ipc(&[json!("get_property"), json!("mute")])
            .await?
            .as_bool()
            .unwrap_or(false);
        Ok(Some(((vol / 100.0).clamp(0.0, 1.0), muted)))
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        self.ensure_started().await?;
        let clamped = level.clamp(0.0, 1.0);
        self.send_ipc(&[json!("set_property"), json!("volume"), json!(clamped * 100.0)])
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
        content_type: &str,
        _headers: &HashMap<String, String>,
        autoplay: bool,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        self.load_inner(url, content_type, autoplay, start_time, metadata)
            .await
    }

    async fn play(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        if self.state.lock().unwrap().playback.state == PlayerState::Idle {
            return Ok(());
        }
        self.send_ipc(&[json!("set_property"), json!("pause"), json!(false)])
            .await?;
        {
            let mut st = self.state.lock().unwrap();
            st.autoplay = true;
            st.playback.state = st.active_player_state();
        }
        self.emit_status();
        Ok(())
    }

    async fn pause(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        if self.state.lock().unwrap().playback.state == PlayerState::Idle {
            return Ok(());
        }
        self.send_ipc(&[json!("set_property"), json!("pause"), json!(true)])
            .await?;
        {
            let mut st = self.state.lock().unwrap();
            st.autoplay = false;
            st.playback.state = PlayerState::Paused;
        }
        self.emit_status();
        Ok(())
    }

    async fn seek(&self, position: f64) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        let clamped = position.max(0.0);
        let (prev_pos, url_info, autoplay, duration) = {
            let mut st = self.state.lock().unwrap();
            let prev = st.playback.current_time;
            st.seeking = true;
            st.playback.current_time = clamped;
            st.playback.state = st.active_player_state();
            (
                prev,
                st.url.clone().map(|u| (u, st.content_type.clone())),
                st.autoplay,
                st.duration,
            )
        };
        self.emit_status();

        match self
            .send_ipc(&[json!("seek"), json!(clamped), json!("absolute+exact")])
            .await
        {
            Ok(_) => Ok(()),
            Err(err) if err.starts_with("mpv command failed:") => {
                // Demuxer rejected in-place seek: reopen with explicit start offset.
                let fallback = {
                    let mut st = self.state.lock().unwrap();
                    st.seeking = false;
                    if url_info.is_none() {
                        st.playback.current_time = prev_pos;
                    }
                    url_info
                };
                let Some((url, ct)) = fallback else {
                    return Err(err);
                };
                self.load_inner(
                    &url,
                    &ct,
                    autoplay,
                    clamped,
                    SinkMetadata {
                        duration,
                        ..SinkMetadata::default()
                    },
                )
                .await
            }
            Err(err) => {
                let mut st = self.state.lock().unwrap();
                st.seeking = false;
                st.playback.current_time = prev_pos;
                if st.playback.state != PlayerState::Idle {
                    st.playback.state = st.active_player_state();
                }
                Err(err)
            }
        }
    }

    async fn stop(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        {
            let mut st = self.state.lock().unwrap();
            st.loading = false;
            st.seeking = false;
            st.replaced_entry_id = st.entry_id;
        }
        let has_writer = self.runtime.lock().await.writer.is_some();
        if has_writer {
            if let Err(err) = self.send_ipc(&[json!("stop")]).await {
                tracing::debug!(%err, "mpv IPC stop failed; disposing runtime");
                self.dispose_runtime().await;
            }
        }
        {
            let mut st = self.state.lock().unwrap();
            st.paused_for_cache = false;
            st.playback.state = PlayerState::Idle;
            st.playback.current_time = 0.0;
            st.playback.idle_reason = Some(IdleReason::Cancelled);
        }
        self.emit_status();
        Ok(())
    }

    async fn shutdown(&self) {
        self.dispose_runtime().await;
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
        pending.lock().unwrap().insert(1u64, tx);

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
            r#"{"event":"property-change","name":"time-pos","data":42.5}"#,
            &state,
            &pending,
        );
        assert_eq!(state.lock().unwrap().playback.current_time, 42.5);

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
        let state_ref = Arc::clone(&sink.state);
        let pending_ref = Arc::clone(&sink.pending);
        let reader_task = tokio::spawn(async move {
            let mut lines = BufReader::new(read_half).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                dispatch_ipc_line(&line, &state_ref, &pending_ref);
            }
        });
        {
            let mut rt = sink.runtime.lock().await;
            rt.writer = Some(write_half);
            rt.reader_task = Some(reader_task);
            rt.temp_dir = Some(temp);
        }

        let res = sink.send_ipc(&[json!("get_property"), json!("volume")]).await;
        assert_eq!(res.unwrap(), json!(99));
        sink.dispose_runtime().await;
        server.abort();
    }
}

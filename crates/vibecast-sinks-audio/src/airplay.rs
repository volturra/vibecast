//! AirPlay output sink built on `cliairplay` + `ffmpeg` PCM pipe + `DacpServer`
//! (parity with `cast_audio_lab/airplay.py`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use regex::Regex;
use tempfile::TempDir;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{
    PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload,
};
use vibecast_processor_ffmpeg::prepare_square_artwork;

use crate::dacp::{DacpAction, DacpServer};
use crate::state::{AudioBackend, PlaybackSnapshot, SinkMetadata, StatusCallback, WallclockPosition};

const PCM_BYTES_PER_SECOND: f64 = 176_400.0; // 44100 * 2 * 2 (s16le stereo)
const MAX_LINE_BYTES: usize = 65_536;
const PCM_CHUNK_BYTES: usize = 64 * 1024;
const AUDIO_READY_TIMEOUT: Duration = Duration::from_secs(30);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
const PIPE_OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// Wire protocol passed to `--protocol`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AirPlayProtocol {
    #[default]
    Auto,
    Raop,
    #[serde(rename = "airplay2")]
    AirPlay2,
    #[serde(rename = "airplay2-compat")]
    AirPlay2Compat,
}

impl AirPlayProtocol {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Raop => "raop",
            Self::AirPlay2 => "airplay2",
            Self::AirPlay2Compat => "airplay2-compat",
        }
    }
}

/// Target descriptor for an AirPlay / RAOP receiver (secrets redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct AirPlayTarget {
    pub host: String,
    pub port: u16,
    pub protocol: AirPlayProtocol,
    pub device_id: String,
    pub name: String,
    pub credentials: Option<String>,
    pub legacy_secret: Option<String>,
    pub password: Option<String>,
    pub interface: Option<String>,
    pub txt: BTreeMap<String, String>,
}

impl Default for AirPlayTarget {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 7000,
            protocol: AirPlayProtocol::Auto,
            device_id: String::new(),
            name: String::new(),
            credentials: None,
            legacy_secret: None,
            password: None,
            interface: None,
            txt: BTreeMap::new(),
        }
    }
}

impl std::fmt::Debug for AirPlayTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AirPlayTarget")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("device_id", &self.device_id)
            .field("name", &self.name)
            .field("has_credentials", &self.credentials.is_some())
            .field("has_legacy_secret", &self.legacy_secret.is_some())
            .field("has_password", &self.password.is_some())
            .field("interface", &self.interface)
            .field("txt_keys", &self.txt.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Derive the 16-char uppercase hex DACP DbId for RAOP, or stripped tail for AirPlay 2.
#[must_use]
pub fn dacp_identity(target: &AirPlayTarget) -> String {
    let cleaned: String = target
        .device_id
        .chars()
        .filter(|&c| c != ':' && c != '-')
        .collect();
    if cleaned.is_empty() {
        return "1A2B3D4EA1B2C3D4".to_string();
    }
    let tail: String = if cleaned.len() > 16 {
        cleaned[cleaned.len() - 16..].to_string()
    } else {
        cleaned
    };
    if target.protocol == AirPlayProtocol::Raop && tail.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(val) = u64::from_str_radix(&tail, 16) {
            return format!("{val:016X}");
        }
    }
    tail
}

/// Exact `cliairplay` command argv (matching `airplay.py::cliairplay_argv`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn cliairplay_argv(
    executable: &str,
    target: &AirPlayTarget,
    cmdpipe: &Path,
    latency_ms: u32,
    sample_rate: u32,
    channels: u32,
    volume: f64,
    muted: bool,
    active_remote: Option<&str>,
) -> Vec<String> {
    let clamped_lat = latency_ms.clamp(100, 3000);
    let vol_int = if muted {
        0u32
    } else {
        (volume.clamp(0.0, 1.0) * 100.0).round() as u32
    };
    let mut args = vec![
        executable.to_string(),
        "--protocol".into(),
        target.protocol.as_str().into(),
        "--port".into(),
        target.port.to_string(),
        "--volume".into(),
        vol_int.to_string(),
        "--latency".into(),
        clamped_lat.to_string(),
        "--samplerate".into(),
        sample_rate.to_string(),
        "--bitdepth".into(),
        "16".into(),
        "--channels".into(),
        channels.to_string(),
        "--cmdpipe".into(),
        cmdpipe.to_string_lossy().into_owned(),
    ];
    if !target.device_id.is_empty() {
        args.push("--dacp".into());
        args.push(dacp_identity(target));
    }
    if let Some(ar) = active_remote {
        args.push("--activeremote".into());
        args.push(ar.to_string());
    }
    if let Some(auth) = &target.credentials {
        if !auth.is_empty() {
            args.push("--auth".into());
            args.push(auth.clone());
        }
    }
    if let Some(secret) = &target.legacy_secret {
        if !secret.is_empty() {
            args.push("--secret".into());
            args.push(secret.clone());
        }
    }
    if let Some(pw) = &target.password {
        if !pw.is_empty() {
            args.push("--password".into());
            args.push(pw.clone());
        }
    }
    if let Some(iface) = &target.interface {
        if !iface.is_empty() {
            args.push("--if".into());
            args.push(iface.clone());
        }
    }
    if !target.name.is_empty() {
        args.push("--name".into());
        args.push(target.name.clone());
    }
    for key in ["et", "md", "am", "pk", "pw", "cn"] {
        if let Some(val) = target.txt.get(key) {
            args.push(format!("--{key}"));
            args.push(val.clone());
        }
    }
    if !target.txt.is_empty() {
        let joined = target
            .txt
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");
        args.push("--txt".into());
        args.push(joined);
    }
    args.push(target.host.clone());
    args
}

/// Exact `ffmpeg` PCM pipe argv (`s16le`, `44100` Hz, `2` ch).
#[must_use]
pub fn ffmpeg_pcm_argv(
    ffmpeg: &str,
    url: &str,
    start_time: f64,
    sample_rate: u32,
    channels: u32,
) -> Vec<String> {
    let mut args = vec![
        ffmpeg.to_string(),
        "-hide_banner".into(),
        "-loglevel".into(),
        "warning".into(),
        "-nostdin".into(),
    ];
    if start_time > 0.0 && start_time.is_finite() {
        args.push("-ss".into());
        args.push(format!("{start_time:.3}"));
    }
    args.extend([
        "-i".into(),
        url.to_string(),
        "-map".into(),
        "0:a:0".into(),
        "-vn".into(),
        "-sn".into(),
        "-dn".into(),
        "-ac".into(),
        channels.to_string(),
        "-ar".into(),
        sample_rate.to_string(),
        "-c:a".into(),
        "pcm_s16le".into(),
        "-f".into(),
        "s16le".into(),
        "pipe:1".into(),
    ]);
    args
}

/// Structured child output record parsed from `[STATUS] ...` or `[EVENT] ...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildEventLine {
    pub kind: String,
    pub name: String,
    pub values: BTreeMap<String, String>,
}

/// Parse one `[STATUS]` or `[EVENT]` line emitted by `cliairplay`.
#[must_use]
pub fn parse_cliairplay_line(line: &str) -> Option<ChildEventLine> {
    let trimmed = line.trim();
    let (kind, rest) = if let Some(body) = trimmed.strip_prefix("[STATUS]") {
        ("status".to_string(), body.trim())
    } else if let Some(body) = trimmed.strip_prefix("[EVENT]") {
        ("event".to_string(), body.trim())
    } else {
        return None;
    };
    let mut values = BTreeMap::new();
    let mut positional = Vec::new();
    for tok in rest.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            values.insert(k.to_string(), v.to_string());
        } else {
            positional.push(tok.to_string());
        }
    }
    let name = if !positional.is_empty() {
        positional.join(" ")
    } else {
        values.keys().next().cloned().unwrap_or_default()
    };
    Some(ChildEventLine { kind, name, values })
}

struct SharedState {
    playback: PlaybackSnapshot,
    pos: WallclockPosition,
    metadata: SinkMetadata,
    url: Option<String>,
    content_type: String,
    track_start: f64,
    autoplay: bool,
    volume: f64,
    muted: bool,
    route_protocol: AirPlayProtocol,
    start_lead_ms: u64,
    decoded_bytes: u64,
    input_finished: bool,
    decode_failed: bool,
    transport_failed: bool,
    audio_ready: bool,
    start_pending: bool,
    track_started: bool,
    flushed: bool,
    callback: Option<StatusCallback>,
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            playback: PlaybackSnapshot::default(),
            pos: WallclockPosition::default(),
            metadata: SinkMetadata::default(),
            url: None,
            content_type: "audio/mpeg".into(),
            track_start: 0.0,
            autoplay: true,
            volume: 0.25,
            muted: false,
            route_protocol: AirPlayProtocol::Auto,
            start_lead_ms: 2250,
            decoded_bytes: 0,
            input_finished: false,
            decode_failed: false,
            transport_failed: false,
            audio_ready: false,
            start_pending: false,
            track_started: false,
            flushed: false,
            callback: None,
        }
    }
}

struct PipelineRuntime {
    temp_dir: Option<TempDir>,
    cli: Option<Child>,
    cli_stdin: Option<ChildStdin>,
    cmd_pipe: Option<tokio::fs::File>,
    dacp: Option<DacpServer>,
    reader_tasks: Vec<JoinHandle<()>>,
    track_task: Option<JoinHandle<()>>,
    progress_task: Option<JoinHandle<()>>,
    artwork_task: Option<JoinHandle<()>>,
}

/// Configuration options for [`AirPlaySink`].
#[derive(Debug, Clone)]
pub struct AirPlayOptions {
    pub cliairplay_bin: String,
    pub ffmpeg_bin: String,
    pub latency_ms: u32,
    pub persistent: bool,
}

impl Default for AirPlayOptions {
    fn default() -> Self {
        Self {
            cliairplay_bin: "cliairplay".into(),
            ffmpeg_bin: "ffmpeg".into(),
            latency_ms: 600,
            persistent: true,
        }
    }
}

/// AirPlay 2 / RAOP audio backend driving `cliairplay` + `ffmpeg` PCM + `DacpServer`.
pub struct AirPlaySink {
    target: AirPlayTarget,
    options: AirPlayOptions,
    op_lock: AsyncMutex<()>,
    cmd_lock: AsyncMutex<()>,
    state: Arc<Mutex<SharedState>>,
    rt: Arc<AsyncMutex<PipelineRuntime>>,
    pcm_notify: Arc<Notify>,
    flushed_notify: Arc<Notify>,
}

impl AirPlaySink {
    #[must_use]
    pub fn new(target: AirPlayTarget, options: AirPlayOptions) -> Self {
        Self {
            options,
            target,
            op_lock: AsyncMutex::new(()),
            cmd_lock: AsyncMutex::new(()),
            state: Arc::new(Mutex::new(SharedState::default())),
            rt: Arc::new(AsyncMutex::new(PipelineRuntime {
                temp_dir: None,
                cli: None,
                cli_stdin: None,
                cmd_pipe: None,
                dacp: None,
                reader_tasks: Vec::new(),
                track_task: None,
                progress_task: None,
                artwork_task: None,
            })),
            pcm_notify: Arc::new(Notify::new()),
            flushed_notify: Arc::new(Notify::new()),
        }
    }

    /// Recommended [`PlayerRegistration`] payload for an AirPlay speaker.
    #[must_use]
    pub fn registration(player_id: impl Into<String>, name: impl Into<String>) -> PlayerRegistration {
        PlayerRegistration {
            player_id: player_id.into(),
            name: name.into(),
            kind: SinkKindPayload::Audio,
            model: Some("AirPlay Receiver".into()),
            capabilities: PlayerCapabilitiesPayload {
                platform: Some("airplay".into()),
                audio_codecs: vec![
                    "opus".into(),
                    "aac".into(),
                    "flac".into(),
                    "alac".into(),
                    "mp3".into(),
                    "vorbis".into(),
                ],
                ..PlayerCapabilitiesPayload::default()
            },
        }
    }

    fn emit(&self, snap: PlaybackSnapshot) {
        let cb = self.state.lock().unwrap().callback.clone();
        if let Some(cb) = cb {
            cb(snap);
        }
    }

    async fn send_pipe_cmd(&self, payload: &str) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        let mut rt = self.rt.lock().await;
        let Some(pipe) = rt.cmd_pipe.as_mut() else {
            return Err("AirPlay command pipe is closed".into());
        };
        let bytes = payload.as_bytes();
        tokio::time::timeout(FLUSH_TIMEOUT, pipe.write_all(bytes))
            .await
            .map_err(|_| "AirPlay command pipe write timed out".to_string())?
            .map_err(|e| format!("AirPlay command pipe write failed: {e}"))?;
        let _ = pipe.flush().await;
        Ok(())
    }

    async fn send_metadata(&self, metadata: &SinkMetadata, pos: f64) -> Result<(), String> {
        let sanitize = |s: &str| s.replace(['\r', '\n'], " ");
        let mut msg = format!(
            "TITLE={}\nARTIST={}\nALBUM={}\nITEMID=\n",
            sanitize(&metadata.title),
            sanitize(&metadata.artist),
            sanitize(&metadata.album),
        );
        if let Some(dur) = metadata.duration.filter(|d| d.is_finite()) {
            msg.push_str(&format!("DURATION={:.3}\n", dur.max(0.0)));
        }
        msg.push_str(&format!("PROGRESS={}\nACTION=SENDMETA\n", pos.max(0.0).floor() as u64));
        self.send_pipe_cmd(&msg).await
    }

    async fn send_progress(&self) {
        let (ok, pos, dur) = {
            let st = self.state.lock().unwrap();
            let ok = st.audio_ready
                && matches!(st.playback.state, PlayerState::Playing | PlayerState::Paused);
            (ok, st.pos.current(), st.metadata.duration.unwrap_or(0.0))
        };
        if !ok {
            return;
        }
        let msg = format!(
            "DURATION={}\nPROGRESS={}\n",
            dur.max(0.0).floor() as u64,
            pos.max(0.0).floor() as u64,
        );
        let _ = self.send_pipe_cmd(&msg).await;
    }

    async fn stop_track_only(&self) {
        let (t, a, p) = {
            let mut rt = self.rt.lock().await;
            (
                rt.track_task.take(),
                rt.artwork_task.take(),
                rt.progress_task.take(),
            )
        };
        for handle in [a, p, t].into_iter().flatten() {
            handle.abort();
            let _ = handle.await;
        }
        let mut st = self.state.lock().unwrap();
        st.audio_ready = false;
        st.start_pending = false;
        st.track_started = false;
        st.decoded_bytes = 0;
        st.input_finished = false;
        st.decode_failed = false;
    }

    async fn stop_pipeline(&self) {
        self.stop_track_only().await;
        let _ = self.send_pipe_cmd("ACTION=STOP\n").await;
        let (cli, stdin, pipe, dacp, readers, temp_dir) = {
            let mut rt = self.rt.lock().await;
            (
                rt.cli.take(),
                rt.cli_stdin.take(),
                rt.cmd_pipe.take(),
                rt.dacp.take(),
                std::mem::take(&mut rt.reader_tasks),
                rt.temp_dir.take(),
            )
        };
        drop(stdin);
        drop(pipe);
        for h in readers {
            h.abort();
            let _ = h.await;
        }
        if let Some(mut child) = cli {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        if let Some(d) = dacp {
            d.close().await;
        }
        drop(temp_dir);
    }

    async fn start_pipeline(&self) -> Result<(), String> {
        self.stop_pipeline().await;
        let temp_dir = tempfile::Builder::new()
            .prefix("vibecast-airplay-")
            .tempdir()
            .map_err(|e| format!("failed creating AirPlay temp dir: {e}"))?;
        let cmdpipe_path = temp_dir.path().join("commands");

        // Create POSIX named pipe with mode 0600 (no unsafe libc needed).
        let mkfifo_status = Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&cmdpipe_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map_err(|e| format!("failed creating command FIFO: {e}"))?;
        if !mkfifo_status.success() {
            return Err("mkfifo failed for AirPlay command pipe".into());
        }

        // Start DACP server best-effort (5s timeout).
        let state_cb = Arc::clone(&self.state);
        let dacp = tokio::time::timeout(
            Duration::from_secs(5),
            DacpServer::start(
                dacp_identity(&self.target),
                &self.target.host,
                self.target.port,
                Arc::new(move |action| handle_dacp_action(&state_cb, action)),
            ),
        )
        .await
        .ok()
        .and_then(|r| match r {
            Ok(srv) => Some(srv),
            Err(err) => {
                tracing::warn!(%err, "starting DACP server failed; continuing without DACP");
                None
            }
        });

        let (vol, muted) = {
            let st = self.state.lock().unwrap();
            (st.volume, st.muted)
        };
        let argv = cliairplay_argv(
            &self.options.cliairplay_bin,
            &self.target,
            &cmdpipe_path,
            self.options.latency_ms,
            44100,
            2,
            vol,
            muted,
            dacp.as_ref().map(|d| d.active_remote()),
        );

        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed spawning cliairplay {}: {e}", argv[0]))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let mut readers = Vec::new();
        if let Some(stdout) = stdout {
            let st_ref = Arc::clone(&self.state);
            let pcm_n = Arc::clone(&self.pcm_notify);
            let flush_n = Arc::clone(&self.flushed_notify);
            let persist = self.options.persistent;
            readers.push(tokio::spawn(async move {
                read_cliairplay_output(stdout, st_ref, pcm_n, flush_n, persist).await;
            }));
        }
        if let Some(stderr) = stderr {
            let st_ref = Arc::clone(&self.state);
            let pcm_n = Arc::clone(&self.pcm_notify);
            let flush_n = Arc::clone(&self.flushed_notify);
            let persist = self.options.persistent;
            readers.push(tokio::spawn(async move {
                read_cliairplay_output(stderr, st_ref, pcm_n, flush_n, persist).await;
            }));
        }

        // Poll opening write end of FIFO (cliairplay opens read end during startup).
        let open_res = tokio::time::timeout(PIPE_OPEN_TIMEOUT, async {
            loop {
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(format!("cliairplay exited during startup: {status}"));
                }
                match OpenOptions::new().write(true).open(&cmdpipe_path).await {
                    Ok(f) => return Ok(f),
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        })
        .await;

        let cmd_pipe = match open_res {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                for h in readers {
                    h.abort();
                }
                if let Some(d) = dacp {
                    d.close().await;
                }
                return Err(e);
            }
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                for h in readers {
                    h.abort();
                }
                if let Some(d) = dacp {
                    d.close().await;
                }
                return Err("cliairplay did not open command FIFO within 5s".into());
            }
        };

        {
            let mut st = self.state.lock().unwrap();
            st.transport_failed = false;
            st.route_protocol = self.target.protocol;
        }

        let mut rt = self.rt.lock().await;
        rt.temp_dir = Some(temp_dir);
        rt.cli = Some(child);
        rt.cli_stdin = stdin;
        rt.cmd_pipe = Some(cmd_pipe);
        rt.dacp = dacp;
        rt.reader_tasks = readers;
        Ok(())
    }

    async fn prepare_transport(&self) -> Result<(), String> {
        let can_reuse = self.options.persistent && {
            let st = self.state.lock().unwrap();
            !st.transport_failed && st.playback.idle_reason != Some(IdleReason::Error)
        };
        if can_reuse {
            let mut has_live = false;
            {
                let mut rt = self.rt.lock().await;
                if let Some(cli) = rt.cli.as_mut() {
                    if cli.try_wait().ok().flatten().is_none() && rt.cli_stdin.is_some() {
                        has_live = true;
                    }
                }
            }
            if has_live {
                self.stop_track_only().await;
                self.state.lock().unwrap().flushed = false;
                if self.send_pipe_cmd("ACTION=FLUSH\n").await.is_ok() {
                    let flushed_ok = tokio::time::timeout(FLUSH_TIMEOUT, async {
                        loop {
                            if self.state.lock().unwrap().flushed {
                                return Ok(());
                            }
                            if self.state.lock().unwrap().transport_failed {
                                return Err("AirPlay transport failed during flush".to_string());
                            }
                            self.flushed_notify.notified().await;
                        }
                    })
                    .await;
                    if matches!(flushed_ok, Ok(Ok(()))) {
                        return Ok(());
                    }
                }
            }
        }
        self.start_pipeline().await
    }
}

fn handle_dacp_action(state_ref: &Arc<Mutex<SharedState>>, action: DacpAction) {
    let maybe_emit = {
        let mut st = state_ref.lock().unwrap();
        match action {
            DacpAction::Volume { level, muted } => {
                st.volume = level.clamp(0.0, 1.0);
                st.muted = muted;
                Some((st.playback.clone(), st.callback.clone()))
            }
            DacpAction::Control("play") => {
                st.autoplay = true;
                st.pos.set_playing(true);
                st.playback.state = PlayerState::Playing;
                Some((st.playback.clone(), st.callback.clone()))
            }
            DacpAction::Control("pause") => {
                st.autoplay = false;
                st.pos.set_playing(false);
                st.playback.state = PlayerState::Paused;
                Some((st.playback.clone(), st.callback.clone()))
            }
            DacpAction::Control("toggle_play_pause") => {
                let is_playing = st.playback.state == PlayerState::Playing
                    || (st.playback.state == PlayerState::Buffering && st.autoplay);
                if is_playing {
                    st.autoplay = false;
                    st.pos.set_playing(false);
                    st.playback.state = PlayerState::Paused;
                } else {
                    st.autoplay = true;
                    st.pos.set_playing(true);
                    st.playback.state = PlayerState::Playing;
                }
                Some((st.playback.clone(), st.callback.clone()))
            }
            DacpAction::Control("stop") => {
                st.pos.reset(0.0, false);
                st.playback.state = PlayerState::Idle;
                st.playback.idle_reason = Some(IdleReason::Cancelled);
                Some((st.playback.clone(), st.callback.clone()))
            }
            _ => None,
        }
    };
    if let Some((snap, Some(cb))) = maybe_emit {
        cb(snap);
    }
}

async fn read_cliairplay_output<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    state_ref: Arc<Mutex<SharedState>>,
    pcm_notify: Arc<Notify>,
    flushed_notify: Arc<Notify>,
    persistent: bool,
) {
    let latency_re = Regex::new(r"player latency is (\d{1,5}) ms").unwrap();
    let mut buf = BufReader::new(reader);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let Ok(n) = buf.read_until(b'\n', &mut raw).await else {
            break;
        };
        if n == 0 {
            break;
        }
        if raw.len() > MAX_LINE_BYTES {
            continue;
        }
        let line = String::from_utf8_lossy(&raw);
        if let Some(ev) = parse_cliairplay_line(&line) {
            let mut emit: Option<(PlaybackSnapshot, Option<StatusCallback>)> = None;
            {
                let mut st = state_ref.lock().unwrap();
                match (ev.kind.as_str(), ev.name.as_str()) {
                    ("status", "route") => {
                        if let Some(proto) = ev.values.get("protocol") {
                            st.route_protocol = match proto.as_str() {
                                "raop" => AirPlayProtocol::Raop,
                                "airplay2" => AirPlayProtocol::AirPlay2,
                                "airplay2-compat" => AirPlayProtocol::AirPlay2Compat,
                                _ => AirPlayProtocol::Auto,
                            };
                        }
                    }
                    ("status", "error") => {
                        st.transport_failed = true;
                        st.pos.set_playing(false);
                        st.playback.state = PlayerState::Idle;
                        st.playback.idle_reason = Some(IdleReason::Error);
                        emit = Some((st.playback.clone(), st.callback.clone()));
                        pcm_notify.notify_waiters();
                        flushed_notify.notify_waiters();
                    }
                    ("status", "flushed") => {
                        st.flushed = true;
                        flushed_notify.notify_waiters();
                    }
                    ("status", "audio") => {
                        st.audio_ready = true;
                        pcm_notify.notify_waiters();
                    }
                    ("status", "started") if st.start_pending => {
                        st.start_pending = false;
                        st.track_started = true;
                        st.playback.state = if st.autoplay {
                            PlayerState::Playing
                        } else {
                            PlayerState::Paused
                        };
                        let auto = st.autoplay;
                        st.pos.set_playing(auto);
                        emit = Some((st.playback.clone(), st.callback.clone()));
                    }
                    ("status", "playing") => {
                        if let Some(elapsed) = ev
                            .values
                            .get("elapsed_ms")
                            .and_then(|s| s.parse::<f64>().ok())
                            .map(|ms| ms / 1000.0)
                            .filter(|s| s.is_finite() && *s >= 0.0)
                        {
                            let decoded_s = st.decoded_bytes as f64 / PCM_BYTES_PER_SECOND;
                            if persistent
                                && st.track_started
                                && st.input_finished
                                && st.autoplay
                                && matches!(
                                    st.playback.state,
                                    PlayerState::Playing | PlayerState::Buffering
                                )
                                && elapsed >= decoded_s
                            {
                                let end_pos = st.track_start + decoded_s;
                                st.pos.reset(end_pos, false);
                                st.playback.current_time = end_pos;
                                st.playback.state = PlayerState::Idle;
                                st.playback.idle_reason = Some(IdleReason::Finished);
                                emit = Some((st.playback.clone(), st.callback.clone()));
                            }
                        }
                    }
                    ("status", "eof") if !persistent && st.input_finished => {
                        if matches!(
                            st.playback.state,
                            PlayerState::Playing | PlayerState::Paused | PlayerState::Buffering
                        ) {
                            let decoded_s = st.decoded_bytes as f64 / PCM_BYTES_PER_SECOND;
                            let end_pos = st.track_start + decoded_s;
                            st.pos.reset(end_pos, false);
                            st.playback.current_time = end_pos;
                            st.playback.state = PlayerState::Idle;
                            st.playback.idle_reason = Some(IdleReason::Finished);
                            emit = Some((st.playback.clone(), st.callback.clone()));
                        }
                    }
                    _ => {}
                }
            }
            if let Some((snap, Some(cb))) = emit {
                cb(snap);
            }
        } else if let Some(caps) = latency_re.captures(&line) {
            if let Some(ms) = caps.get(1).and_then(|m| m.as_str().parse::<u64>().ok()) {
                if (100..=10_000).contains(&ms) {
                    self_set_lead(&state_ref, ms);
                }
            }
        }
    }
}

fn self_set_lead(state_ref: &Arc<Mutex<SharedState>>, ms: u64) {
    state_ref.lock().unwrap().start_lead_ms = ms;
}

#[async_trait]
impl AudioBackend for AirPlaySink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.state.lock().unwrap().callback = Some(cb);
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), String> {
        let clamped = level.clamp(0.0, 1.0);
        {
            let mut st = self.state.lock().unwrap();
            st.volume = clamped;
            st.muted = muted;
        }
        let pct = if muted {
            0u32
        } else {
            (clamped * 100.0).round() as u32
        };
        if self.rt.lock().await.cmd_pipe.is_some() {
            self.send_pipe_cmd(&format!("VOLUME={pct}\n")).await?;
        }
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
        self.prepare_transport().await?;

        let clamped_start = start_time.max(0.0);
        {
            let mut st = self.state.lock().unwrap();
            st.url = Some(url.to_string());
            st.content_type = content_type.to_string();
            st.track_start = clamped_start;
            st.autoplay = autoplay;
            st.metadata = metadata.clone();
            st.decoded_bytes = 0;
            st.input_finished = false;
            st.decode_failed = false;
            st.audio_ready = false;
            st.start_pending = true;
            st.track_started = false;
            st.pos.reset(clamped_start, false);
            st.playback = PlaybackSnapshot {
                state: PlayerState::Buffering,
                current_time: clamped_start,
                duration: metadata.duration,
                idle_reason: None,
            };
        }
        self.emit(self.status());

        let _ = self.send_metadata(&metadata, clamped_start).await;

        let ffmpeg_args = ffmpeg_pcm_argv(&self.options.ffmpeg_bin, url, clamped_start, 44100, 2);
        let mut cmd = Command::new(&ffmpeg_args[0]);
        cmd.args(&ffmpeg_args[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut decoder = cmd
            .spawn()
            .map_err(|e| format!("failed spawning ffmpeg PCM decoder: {e}"))?;
        let mut dec_stdout = decoder
            .stdout
            .take()
            .ok_or_else(|| "ffmpeg stdout missing".to_string())?;

        let rt_ref = Arc::clone(&self.rt);
        let st_ref = Arc::clone(&self.state);
        let pcm_n = Arc::clone(&self.pcm_notify);
        let persistent = self.options.persistent;

        let pump_handle = tokio::spawn(async move {
            let mut buf = vec![0u8; PCM_CHUNK_BYTES];
            loop {
                match dec_stdout.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let write_res = {
                            let mut rt = rt_ref.lock().await;
                            match rt.cli_stdin.as_mut() {
                                Some(sin) => sin.write_all(&buf[..n]).await,
                                None => break,
                            }
                        };
                        if write_res.is_err() {
                            break;
                        }
                        st_ref.lock().unwrap().decoded_bytes += n as u64;
                    }
                    Err(_) => break,
                }
            }
            let status = decoder.wait().await;
            let (decoded_s, expected, cb) = {
                let mut st = st_ref.lock().unwrap();
                let decoded_s = st.decoded_bytes as f64 / PCM_BYTES_PER_SECOND;
                let exp = st.metadata.duration.unwrap_or(0.0) - st.track_start;
                let truncated = exp.is_finite() && exp > 3.0 && decoded_s < exp - 3.0;
                if status.is_err() || status.is_ok_and(|s| !s.success()) || truncated || st.decoded_bytes == 0 {
                    st.decode_failed = true;
                    st.playback.state = PlayerState::Idle;
                    st.playback.idle_reason = Some(IdleReason::Error);
                    pcm_n.notify_waiters();
                    (decoded_s, exp, Some((st.playback.clone(), st.callback.clone())))
                } else {
                    st.input_finished = true;
                    pcm_n.notify_waiters();
                    (decoded_s, exp, None)
                }
            };
            let _ = (decoded_s, expected);
            if let Some((snap, Some(cb))) = cb {
                cb(snap);
            } else if persistent {
                // Feed quiet silence tail until elapsed_ms overtakes decoded audio.
                let silence = vec![0u8; 4096];
                loop {
                    let keep = {
                        let st = st_ref.lock().unwrap();
                        st.input_finished
                            && matches!(
                                st.playback.state,
                                PlayerState::Playing | PlayerState::Paused | PlayerState::Buffering
                            )
                    };
                    if !keep {
                        break;
                    }
                    let wrote = {
                        let mut rt = rt_ref.lock().await;
                        match rt.cli_stdin.as_mut() {
                            Some(sin) => sin.write_all(&silence).await.is_ok(),
                            None => false,
                        }
                    };
                    if !wrote {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            } else {
                let mut rt = rt_ref.lock().await;
                drop(rt.cli_stdin.take());
            }
        });
        self.rt.lock().await.track_task = Some(pump_handle);

        // Wait up to 30s for `[STATUS] audio`.
        let ready = tokio::time::timeout(AUDIO_READY_TIMEOUT, async {
            loop {
                {
                    let st = self.state.lock().unwrap();
                    if st.audio_ready {
                        return Ok(());
                    }
                    if st.transport_failed || st.decode_failed {
                        return Err("AirPlay stream failed before audio became ready".to_string());
                    }
                }
                self.pcm_notify.notified().await;
            }
        })
        .await;
        match ready {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err("timed out waiting for AirPlay audio readiness".into()),
        }

        let start_ms = {
            let st = self.state.lock().unwrap();
            if st.route_protocol == AirPlayProtocol::Raop {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                now_ms + st.start_lead_ms + 100
            } else {
                0
            }
        };
        self.send_pipe_cmd(&format!("START_UNIX_MS={start_ms}\nACTION=START\n"))
            .await?;

        // Best-effort cover artwork delivery (never fails track start).
        if !metadata.artwork_url.is_empty() {
            let art_url = metadata.artwork_url.clone();
            let ffmpeg = self.options.ffmpeg_bin.clone();
            let cover_path = {
                let rt = self.rt.lock().await;
                rt.temp_dir.as_ref().map(|d| d.path().join("cover.jpg"))
            };
            if let Some(cover_path) = cover_path {
                let st_for_art = Arc::clone(&self.state);
                let _ = st_for_art;
                let rt_for_art = Arc::clone(&self.rt);
                let art_handle = tokio::spawn(async move {
                    if let Ok(true) = prepare_square_artwork(&art_url, &cover_path, &ffmpeg).await {
                        let line = format!("ARTWORK={}\n", cover_path.to_string_lossy());
                        let mut rt = rt_for_art.lock().await;
                        if let Some(pipe) = rt.cmd_pipe.as_mut() {
                            let _ = pipe.write_all(line.as_bytes()).await;
                            let _ = pipe.flush().await;
                        }
                    }
                });
                self.rt.lock().await.artwork_task = Some(art_handle);
            }
        }

        Ok(())
    }

    async fn play(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        self.send_pipe_cmd("ACTION=PLAY\n").await?;
        {
            let mut st = self.state.lock().unwrap();
            st.autoplay = true;
            st.pos.set_playing(true);
            st.playback.state = PlayerState::Playing;
        }
        self.emit(self.status());
        self.send_progress().await;
        Ok(())
    }

    async fn pause(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        self.send_pipe_cmd("ACTION=PAUSE\n").await?;
        {
            let mut st = self.state.lock().unwrap();
            st.autoplay = false;
            st.pos.set_playing(false);
            st.playback.state = PlayerState::Paused;
        }
        self.emit(self.status());
        self.send_progress().await;
        Ok(())
    }

    async fn seek(&self, position: f64) -> Result<(), String> {
        let (url, ct, meta, autoplay) = {
            let st = self.state.lock().unwrap();
            let Some(url) = st.url.clone() else {
                return Ok(());
            };
            (url, st.content_type.clone(), st.metadata.clone(), st.autoplay)
        };
        self.load(&url, &ct, &HashMap::new(), autoplay, position.max(0.0), meta)
            .await
    }

    async fn stop(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        self.stop_track_only().await;
        if self.options.persistent {
            let _ = self.send_pipe_cmd("ACTION=FLUSH\n").await;
        } else {
            self.stop_pipeline().await;
        }
        {
            let mut st = self.state.lock().unwrap();
            st.pos.reset(0.0, false);
            st.playback.state = PlayerState::Idle;
            st.playback.current_time = 0.0;
            st.playback.idle_reason = Some(IdleReason::Cancelled);
        }
        self.emit(self.status());
        Ok(())
    }

    async fn shutdown(&self) {
        let _guard = self.op_lock.lock().await;
        self.stop_pipeline().await;
    }

    fn status(&self) -> PlaybackSnapshot {
        let st = self.state.lock().unwrap();
        let mut s = st.playback.clone();
        s.current_time = st.pos.current();
        s
    }
}

/// Normalize paths cleanly in tests too (`PathBuf` imported).
pub fn _temp_cover_path(dir: &Path) -> PathBuf {
    dir.join("cover.jpg")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dacp_identity_matches_python_rules() {
        let raop = AirPlayTarget {
            protocol: AirPlayProtocol::Raop,
            device_id: "aa:bb:cc:dd:ee:ff".into(),
            ..Default::default()
        };
        assert_eq!(dacp_identity(&raop), "0000AABBCCDDEEFF");

        let ap2 = AirPlayTarget {
            protocol: AirPlayProtocol::AirPlay2,
            device_id: "aa:bb:cc:dd:ee:ff".into(),
            ..Default::default()
        };
        assert_eq!(dacp_identity(&ap2), "aabbccddeeff");
    }

    #[test]
    fn builds_exact_cliairplay_and_ffmpeg_argv() {
        let mut txt = BTreeMap::new();
        txt.insert("am".into(), "AppleTV6,2".into());
        txt.insert("et".into(), "0,1".into());
        let target = AirPlayTarget {
            host: "192.168.1.25".into(),
            port: 7000,
            protocol: AirPlayProtocol::Raop,
            device_id: "11:22:33:44:55:66".into(),
            name: "Bedroom".into(),
            txt,
            ..Default::default()
        };
        let argv = cliairplay_argv(
            "cliairplay",
            &target,
            Path::new("/tmp/cmd"),
            600,
            44100,
            2,
            0.5,
            false,
            Some("9988"),
        );
        assert!(argv.windows(2).any(|w| w == ["--et", "0,1"]));
        assert!(argv.windows(2).any(|w| w == ["--am", "AppleTV6,2"]));
        assert!(argv.windows(2).any(|w| w == ["--txt", "am=AppleTV6,2 et=0,1"]));
        assert_eq!(argv.last().unwrap(), "192.168.1.25");

        let ff = ffmpeg_pcm_argv("ffmpeg", "http://x/a.mp3", 12.5, 44100, 2);
        assert!(ff.windows(2).any(|w| w == ["-ss", "12.500"]));
        assert!(ff.windows(2).any(|w| w == ["pcm_s16le", "-f"]));
    }

    #[test]
    fn parses_cliairplay_status_and_event_lines() {
        let st = parse_cliairplay_line("[STATUS] playing elapsed_ms=12340 route=airplay2").unwrap();
        assert_eq!(st.kind, "status");
        assert_eq!(st.name, "playing");
        assert_eq!(st.values.get("elapsed_ms").unwrap(), "12340");

        let ev = parse_cliairplay_line("[EVENT] remote command=pause").unwrap();
        assert_eq!(ev.kind, "event");
        assert_eq!(ev.name, "remote");
        assert_eq!(ev.values.get("command").unwrap(), "pause");
    }
}

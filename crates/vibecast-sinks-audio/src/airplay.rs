//! AirPlay output sink built on `cliairplay` + `ffmpeg` PCM pipe + `DacpServer`
//! (parity with `cast_audio_lab/airplay.py`).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use regex::Regex;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload};
use vibecast_audio_common::{
    collect_stderr, drain_capped, format_ffmpeg_headers, prepare_square_artwork_with_policy,
    strip_proxy_env,
};

use crate::dacp::{DacpAction, DacpServer};
use crate::state::{
    AudioBackend, PlaybackSnapshot, SinkMetadata, SinkProxySlot, StatusCallback, WallclockPosition,
};

static LATENCY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"player latency is (\d{1,5}) ms").unwrap());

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
            .finish()
    }
}

/// Derive the 16-char uppercase hex DACP DbId for RAOP, or stripped tail for AirPlay 2.
/// Safe against multi-byte UTF-8 characters.
#[must_use]
pub fn dacp_identity(target: &AirPlayTarget) -> String {
    let cleaned: String = target
        .device_id
        .chars()
        .filter(|&c| c != ':' && c != '-' && !c.is_control())
        .collect();
    if cleaned.is_empty() {
        return "1A2B3D4EA1B2C3D4".to_string();
    }
    let char_count = cleaned.chars().count();
    let tail: String = if char_count > 16 {
        cleaned.chars().skip(char_count - 16).collect()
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

fn sanitize_txt_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .collect()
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
            let clean = val
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>();
            if !clean.is_empty() {
                args.push(format!("--{key}"));
                args.push(clean);
            }
        }
    }
    if !target.txt.is_empty() {
        let joined = target
            .txt
            .iter()
            .filter_map(|(k, v)| {
                let ck = sanitize_txt_token(k);
                let cv = sanitize_txt_token(v);
                (!ck.is_empty() && !ck.contains('=')).then(|| format!("{ck}={cv}"))
            })
            .collect::<Vec<_>>()
            .join(" ");
        if !joined.is_empty() {
            args.push("--txt".into());
            args.push(joined);
        }
    }
    // Terminate options cleanly so positional target.host cannot act as a flag.
    args.push("--".into());
    args.push(target.host.trim().to_string());
    args
}

/// Exact `ffmpeg` PCM pipe command argv with optional sanitized HTTP headers.
#[must_use]
pub fn ffmpeg_pcm_argv_with_headers(
    executable: &str,
    url: &str,
    headers: &HashMap<String, String>,
    start_time: f64,
    sample_rate: u32,
    channels: u32,
) -> Vec<String> {
    let mut args = vec![
        executable.to_string(),
        "-hide_banner".into(),
        "-loglevel".into(),
        "warning".into(),
        "-nostdin".into(),
        "-protocol_whitelist".into(),
        "http,tcp".into(),
        "-rw_timeout".into(),
        "15000000".into(),
    ];
    if let Some(blob) = format_ffmpeg_headers(headers) {
        args.push("-headers".into());
        args.push(blob);
    }
    if start_time.is_finite() && start_time > 0.0 {
        args.push("-ss".into());
        args.push(format!("{start_time:.3}"));
    }
    args.extend([
        "-i".into(),
        url.into(),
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
    headers: HashMap<String, String>,
    track_start: f64,
    autoplay: bool,
    volume: f64,
    muted: bool,
    route_protocol: AirPlayProtocol,
    start_lead_ms: u64,
    decoded_bytes: u64,
    pcm_wrote_bytes: u64,
    input_finished: bool,
    decode_failed: bool,
    transport_failed: bool,
    audio_ready: bool,
    start_pending: bool,
    track_started: bool,
    flushed: bool,
    native_elapsed: Option<f64>,
    native_advanced_at: Option<Instant>,
    input_starved: bool,
    load_gen: u64,
    callback: Option<StatusCallback>,
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            playback: PlaybackSnapshot::default(),
            pos: WallclockPosition::default(),
            metadata: SinkMetadata::default(),
            url: None,
            content_type: "audio/mpeg".to_string(),
            headers: HashMap::new(),
            track_start: 0.0,
            autoplay: true,
            volume: 0.25,
            muted: false,
            route_protocol: AirPlayProtocol::Auto,
            start_lead_ms: 0,
            decoded_bytes: 0,
            pcm_wrote_bytes: 0,
            input_finished: false,
            decode_failed: false,
            transport_failed: false,
            audio_ready: false,
            start_pending: false,
            track_started: false,
            flushed: false,
            native_elapsed: None,
            native_advanced_at: None,
            input_starved: false,
            load_gen: 0,
            callback: None,
        }
    }
}

struct PipelineRuntime {
    temp_dir: Option<TempDir>,
    cli: Option<Child>,
    dacp: Option<DacpServer>,
    dacp_task: Option<JoinHandle<()>>,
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
    pub allow_loopback: bool,
    pub allowed_loopback_origins: Vec<(String, u16)>,
}

impl Default for AirPlayOptions {
    fn default() -> Self {
        Self {
            cliairplay_bin: "cliairplay".into(),
            ffmpeg_bin: "ffmpeg".into(),
            latency_ms: 600,
            persistent: true,
            allow_loopback: false,
            allowed_loopback_origins: Vec::new(),
        }
    }
}

/// AirPlay 2 / RAOP audio backend driving `cliairplay` + `ffmpeg` PCM + `DacpServer`.
pub struct AirPlaySink {
    target: AirPlayTarget,
    options: AirPlayOptions,
    proxy: SinkProxySlot,
    op_lock: AsyncMutex<()>,
    cmd_lock: Arc<AsyncMutex<()>>,
    cli_stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    cmd_pipe: Arc<AsyncMutex<Option<tokio::fs::File>>>,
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
            proxy: SinkProxySlot::default(),
            op_lock: AsyncMutex::new(()),
            cmd_lock: Arc::new(AsyncMutex::new(())),
            cli_stdin: Arc::new(AsyncMutex::new(None)),
            cmd_pipe: Arc::new(AsyncMutex::new(None)),
            state: Arc::new(Mutex::new(SharedState::default())),
            rt: Arc::new(AsyncMutex::new(PipelineRuntime {
                temp_dir: None,
                cli: None,
                dacp: None,
                dacp_task: None,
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
    pub fn registration(
        player_id: impl Into<String>,
        name: impl Into<String>,
        model: Option<String>,
    ) -> PlayerRegistration {
        PlayerRegistration {
            player_id: player_id.into(),
            name: name.into(),
            kind: SinkKindPayload::Audio,
            model: model.or_else(|| Some("AirPlay Receiver".into())),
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
        send_pipe_cmd_on(&self.cmd_lock, &self.cmd_pipe, payload).await
    }

    async fn send_metadata(&self, metadata: &SinkMetadata, pos: f64) -> Result<(), String> {
        let sanitize = |s: &str| s.replace(['\r', '\n', '\0'], " ");
        let mut msg = format!(
            "TITLE={}\nARTIST={}\nALBUM={}\nITEMID=\n",
            sanitize(&metadata.title),
            sanitize(&metadata.artist),
            sanitize(&metadata.album),
        );
        if let Some(dur) = metadata.duration.filter(|d| d.is_finite() && *d > 0.0) {
            msg.push_str(&format!("DURATION={:.3}\n", dur.max(0.0)));
        }
        msg.push_str(&format!(
            "PROGRESS={}\nACTION=SENDMETA\n",
            pos.max(0.0).floor() as u64
        ));
        self.send_pipe_cmd(&msg).await
    }

    async fn stop_track_only(&self) {
        stop_track_tasks(&self.rt).await;
        let mut st = self.state.lock().unwrap();
        reset_track_state(&mut st);
    }

    async fn abort_failed_load(&self, my_gen: u64) {
        self.stop_track_only().await;
        self.proxy.clear_grant();
        let snap = {
            let mut st = self.state.lock().unwrap();
            if st.load_gen != my_gen {
                return;
            }
            st.pos.set_playing(false);
            st.playback.state = PlayerState::Idle;
            st.playback.idle_reason = Some(IdleReason::Error);
            st.playback.clone()
        };
        self.emit(snap);
    }

    async fn stop_pipeline(&self) {
        self.stop_track_only().await;
        let _ = self.send_pipe_cmd("ACTION=STOP\n").await;
        drop(self.cli_stdin.lock().await.take());
        drop(self.cmd_pipe.lock().await.take());

        let (cli, dacp, dacp_task, readers, temp_dir) = {
            let mut rt = self.rt.lock().await;
            (
                rt.cli.take(),
                rt.dacp.take(),
                rt.dacp_task.take(),
                std::mem::take(&mut rt.reader_tasks),
                rt.temp_dir.take(),
            )
        };
        if let Some(t) = dacp_task {
            t.abort();
            let _ = t.await;
        }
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
        if let Some(dir) = temp_dir {
            let _ = tokio::task::spawn_blocking(move || drop(dir)).await;
        }
        self.proxy.shutdown().await;
    }

    async fn start_pipeline(&self) -> Result<(), String> {
        self.stop_pipeline().await;
        let clean_host = vibecast_audio_common::validate_target_host(&self.target.host)?;

        let temp_dir = tokio::task::spawn_blocking(|| {
            tempfile::Builder::new()
                .prefix("vibecast-airplay-")
                .tempdir()
        })
        .await
        .map_err(|e| format!("failed spawning tempdir: {e}"))?
        .map_err(|e| format!("failed creating AirPlay temp dir: {e}"))?;
        let cmdpipe_path = temp_dir.path().join("commands");

        // Create POSIX named pipe with mode 0600 without unsafe libc.
        let mkfifo_status = Command::new("mkfifo")
            .args(["-m", "600", "--"])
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

        // Start DACP server best-effort (5s timeout) and wire action dispatcher.
        let (dacp_tx, mut dacp_rx) = mpsc::unbounded_channel::<DacpAction>();
        let dacp = match tokio::time::timeout(
            Duration::from_secs(5),
            DacpServer::start(
                dacp_identity(&self.target),
                &clean_host,
                self.target.port,
                Arc::new(move |action| {
                    let _ = dacp_tx.send(action);
                }),
            ),
        )
        .await
        {
            Ok(Ok(srv)) => Some(srv),
            Ok(Err(err)) => {
                tracing::warn!(%err, "starting DACP server failed; continuing without DACP");
                None
            }
            Err(_) => {
                tracing::warn!("starting DACP server timed out after 5s; continuing without DACP");
                None
            }
        };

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
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                if let Some(d) = dacp {
                    d.close().await;
                }
                return Err(format!("failed spawning cliairplay {}: {e}", argv[0]));
            }
        };
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let mut readers = Vec::new();
        if let Some(out) = stdout {
            readers.push(spawn_cliairplay_reader(
                out,
                Arc::clone(&self.state),
                Arc::clone(&self.pcm_notify),
                Arc::clone(&self.flushed_notify),
                self.options.persistent,
            ));
        }
        if let Some(err) = stderr {
            readers.push(spawn_cliairplay_reader(
                err,
                Arc::clone(&self.state),
                Arc::clone(&self.pcm_notify),
                Arc::clone(&self.flushed_notify),
                self.options.persistent,
            ));
        }

        // Open write end of FIFO cleanly without blocking indefinitely on child hang.
        let cmd_pipe = match open_cmd_fifo(&cmdpipe_path, &mut child).await {
            Ok(f) => f,
            Err(err) => {
                cleanup_failed_start(child, readers, dacp, Some(temp_dir)).await;
                return Err(err);
            }
        };

        // Spawn DACP dispatcher task driving real pipe & volume actions.
        let st_d = Arc::clone(&self.state);
        let cmd_lock_d = Arc::clone(&self.cmd_lock);
        let cmd_pipe_d = Arc::clone(&self.cmd_pipe);
        let pcm_n_d = Arc::clone(&self.pcm_notify);
        let rt_d = Arc::clone(&self.rt);
        let persist_d = self.options.persistent;
        let dacp_task = tokio::spawn(async move {
            while let Some(action) = dacp_rx.recv().await {
                dispatch_dacp_action(
                    action,
                    &st_d,
                    &cmd_lock_d,
                    &cmd_pipe_d,
                    &pcm_n_d,
                    &rt_d,
                    persist_d,
                )
                .await;
            }
        });

        {
            let mut st = self.state.lock().unwrap();
            st.transport_failed = false;
            st.route_protocol = self.target.protocol;
        }

        *self.cli_stdin.lock().await = stdin;
        *self.cmd_pipe.lock().await = Some(cmd_pipe);
        let mut rt = self.rt.lock().await;
        rt.temp_dir = Some(temp_dir);
        rt.cli = Some(child);
        rt.dacp = dacp;
        rt.dacp_task = Some(dacp_task);
        rt.reader_tasks = readers;
        Ok(())
    }

    async fn prepare_transport(&self) -> Result<(), String> {
        let can_reuse = self.options.persistent && {
            let st = self.state.lock().unwrap();
            !st.transport_failed && st.playback.idle_reason != Some(IdleReason::Error)
        };
        if can_reuse {
            let has_cli = {
                let mut rt = self.rt.lock().await;
                rt.cli
                    .as_mut()
                    .is_some_and(|c| c.try_wait().ok().flatten().is_none())
            };
            let has_stdin = self.cli_stdin.lock().await.is_some();
            if has_cli && has_stdin {
                let had_wrote = self.state.lock().unwrap().pcm_wrote_bytes > 0;
                self.stop_track_only().await;
                self.state.lock().unwrap().flushed = false;
                if self.send_pipe_cmd("ACTION=FLUSH\n").await.is_ok() {
                    let flushed_ok = wait_notified_timeout(
                        &self.flushed_notify,
                        FLUSH_TIMEOUT,
                        || {
                            let st = self.state.lock().unwrap();
                            if st.flushed {
                                Some(Ok(()))
                            } else if st.transport_failed {
                                Some(Err("AirPlay transport failed during flush".to_string()))
                            } else {
                                None
                            }
                        },
                    )
                    .await;
                    if flushed_ok.is_ok() {
                        if had_wrote {
                            let _ = self.send_pipe_cmd("ACTION=FLUSH\n").await;
                        }
                        return Ok(());
                    }
                }
            }
        }
        self.start_pipeline().await
    }
}

fn spawn_cliairplay_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    reader: R,
    st: Arc<Mutex<SharedState>>,
    pcm_n: Arc<Notify>,
    flush_n: Arc<Notify>,
    persistent: bool,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        read_cliairplay_output(reader, st, pcm_n, flush_n, persistent).await;
    })
}

async fn send_pipe_cmd_on(
    cmd_lock: &AsyncMutex<()>,
    cmd_pipe: &AsyncMutex<Option<tokio::fs::File>>,
    payload: &str,
) -> Result<(), String> {
    let _guard = cmd_lock.lock().await;
    let mut guard = cmd_pipe.lock().await;
    let Some(pipe) = guard.as_mut() else {
        return Err("AirPlay command pipe is closed".into());
    };
    let bytes = payload.as_bytes();
    tokio::time::timeout(FLUSH_TIMEOUT, pipe.write_all(bytes))
        .await
        .map_err(|_| "AirPlay command pipe write timed out".to_string())?
        .map_err(|e| format!("AirPlay command pipe write failed: {e}"))?;
    let _ = tokio::time::timeout(FLUSH_TIMEOUT, pipe.flush()).await;
    Ok(())
}

async fn cleanup_failed_start(
    mut child: Child,
    readers: Vec<JoinHandle<()>>,
    dacp: Option<DacpServer>,
    temp_dir: Option<TempDir>,
) {
    let _ = child.kill().await;
    let _ = child.wait().await;
    for r in readers {
        r.abort();
        let _ = r.await;
    }
    if let Some(d) = dacp {
        d.close().await;
    }
    if let Some(dir) = temp_dir {
        let _ = tokio::task::spawn_blocking(move || drop(dir)).await;
    }
}

async fn open_cmd_fifo(cmdpipe_path: &Path, child: &mut Child) -> Result<tokio::fs::File, String> {
    let deadline = Instant::now() + PIPE_OPEN_TIMEOUT;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("cliairplay exited during startup: {status}"));
        }
        if let Ok(file) = try_open_fifo_nonblock(cmdpipe_path) {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            return Err("cliairplay did not open command FIFO within 5s".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn try_open_fifo_nonblock(path: &Path) -> std::io::Result<tokio::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    opts.custom_flags(0o4000);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    opts.custom_flags(0x0080);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    opts.custom_flags(0x4000);
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    opts.custom_flags(0x0004);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    return Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "non-blocking FIFO open is unsupported on this target",
    ));
    let std_file = opts.open(path)?;
    Ok(tokio::fs::File::from_std(std_file))
}

async fn wait_notified_timeout<T>(
    notify: &Notify,
    dur: Duration,
    mut check: impl FnMut() -> Option<Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(dur, async {
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(res) = check() {
                return res;
            }
            notified.await;
        }
    })
    .await
    .map_err(|_| "timed out waiting for AirPlay readiness".to_string())?
}

async fn stop_track_tasks(rt: &AsyncMutex<PipelineRuntime>) {
    let (t, a, p) = {
        let mut rt_g = rt.lock().await;
        (
            rt_g.track_task.take(),
            rt_g.artwork_task.take(),
            rt_g.progress_task.take(),
        )
    };
    for h in [a, p, t].into_iter().flatten() {
        h.abort();
        let _ = h.await;
    }
}

fn reset_track_state(st: &mut SharedState) {
    st.audio_ready = false;
    st.start_pending = false;
    st.track_started = false;
    st.decoded_bytes = 0;
    st.pcm_wrote_bytes = 0;
    st.input_finished = false;
    st.decode_failed = false;
    st.native_elapsed = None;
    st.native_advanced_at = None;
    st.input_starved = false;
}

fn apply_play_pause_state(state_ref: &Arc<Mutex<SharedState>>, playing: bool) {
    let emit = {
        let mut st = state_ref.lock().unwrap();
        if st.playback.state == PlayerState::Idle {
            return;
        }
        st.autoplay = playing;
        st.pos.set_playing(playing);
        st.playback.state = if playing {
            PlayerState::Playing
        } else {
            PlayerState::Paused
        };
        (st.playback.clone(), st.callback.clone())
    };
    if let (snap, Some(cb)) = emit {
        cb(snap);
    }
}

async fn dispatch_dacp_action(
    action: DacpAction,
    state_ref: &Arc<Mutex<SharedState>>,
    cmd_lock: &AsyncMutex<()>,
    cmd_pipe: &AsyncMutex<Option<tokio::fs::File>>,
    pcm_notify: &Arc<Notify>,
    rt: &AsyncMutex<PipelineRuntime>,
    persistent: bool,
) {
    match action {
        DacpAction::Volume { level, muted } => {
            let mut st = state_ref.lock().unwrap();
            st.volume = level.clamp(0.0, 1.0);
            st.muted = muted;
        }
        DacpAction::Control("volumeup") | DacpAction::Control("volumedown") => {
            let pct = {
                let mut st = state_ref.lock().unwrap();
                let delta = if matches!(action, DacpAction::Control("volumeup")) {
                    0.05
                } else {
                    -0.05
                };
                st.volume = (st.volume + delta).clamp(0.0, 1.0);
                st.muted = false;
                (st.volume * 100.0).round() as u32
            };
            let _ = send_pipe_cmd_on(cmd_lock, cmd_pipe, &format!("VOLUME={pct}\n")).await;
        }
        DacpAction::Control("mutetoggle") => {
            let pct = {
                let mut st = state_ref.lock().unwrap();
                st.muted = !st.muted;
                if st.muted {
                    0
                } else {
                    (st.volume * 100.0).round() as u32
                }
            };
            let _ = send_pipe_cmd_on(cmd_lock, cmd_pipe, &format!("VOLUME={pct}\n")).await;
        }
        DacpAction::Control("play") => {
            if state_ref.lock().unwrap().playback.state == PlayerState::Idle {
                return;
            }
            if send_pipe_cmd_on(cmd_lock, cmd_pipe, "ACTION=PLAY\n")
                .await
                .is_ok()
            {
                apply_play_pause_state(state_ref, true);
            }
        }
        DacpAction::Control("pause") => {
            if state_ref.lock().unwrap().playback.state == PlayerState::Idle {
                return;
            }
            if send_pipe_cmd_on(cmd_lock, cmd_pipe, "ACTION=PAUSE\n")
                .await
                .is_ok()
            {
                apply_play_pause_state(state_ref, false);
            }
        }
        DacpAction::Control("toggle_play_pause") => {
            let currently_playing = {
                let st = state_ref.lock().unwrap();
                if st.playback.state == PlayerState::Idle {
                    return;
                }
                st.playback.state == PlayerState::Playing
                    || (st.playback.state == PlayerState::Buffering && st.autoplay)
            };
            let cmd = if currently_playing {
                "ACTION=PAUSE\n"
            } else {
                "ACTION=PLAY\n"
            };
            if send_pipe_cmd_on(cmd_lock, cmd_pipe, cmd).await.is_ok() {
                apply_play_pause_state(state_ref, !currently_playing);
            }
        }
        DacpAction::Control("stop") => {
            {
                let mut st = state_ref.lock().unwrap();
                st.load_gen = st.load_gen.wrapping_add(1);
                reset_track_state(&mut st);
                st.pos.reset(0.0, false);
                st.playback.state = PlayerState::Idle;
                st.playback.current_time = 0.0;
                st.playback.idle_reason = Some(IdleReason::Cancelled);
            }
            pcm_notify.notify_waiters();
            stop_track_tasks(rt).await;
            let cmd = if persistent {
                "ACTION=FLUSH\n"
            } else {
                "ACTION=STOP\n"
            };
            let _ = send_pipe_cmd_on(cmd_lock, cmd_pipe, cmd).await;
            let emit = {
                let st = state_ref.lock().unwrap();
                (st.playback.clone(), st.callback.clone())
            };
            if let (snap, Some(cb)) = emit {
                cb(snap);
            }
        }
        _ => {}
    }
}

async fn read_cliairplay_output<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    state_ref: Arc<Mutex<SharedState>>,
    pcm_notify: Arc<Notify>,
    flushed_notify: Arc<Notify>,
    persistent: bool,
) {
    let mut chunk = [0u8; 4096];
    let mut raw = Vec::new();
    let mut discarding_oversize = false;

    loop {
        let Ok(n) = reader.read(&mut chunk).await else {
            break;
        };
        if n == 0 {
            break;
        }
        for &byte in &chunk[..n] {
            if byte == b'\n' {
                if !discarding_oversize && !raw.is_empty() {
                    let line = String::from_utf8_lossy(&raw);
                    process_cliairplay_line(
                        &line,
                        &state_ref,
                        &pcm_notify,
                        &flushed_notify,
                        persistent,
                    );
                }
                raw.clear();
                discarding_oversize = false;
            } else if !discarding_oversize {
                if raw.len() >= MAX_LINE_BYTES {
                    raw.clear();
                    discarding_oversize = true;
                } else {
                    raw.push(byte);
                }
            }
        }
    }

    // Wake any waiter blocked in `load()` if cliairplay exits unexpectedly.
    {
        let mut st = state_ref.lock().unwrap();
        st.transport_failed = true;
    }
    pcm_notify.notify_waiters();
    flushed_notify.notify_waiters();
}

fn process_cliairplay_line(
    line: &str,
    state_ref: &Arc<Mutex<SharedState>>,
    pcm_notify: &Arc<Notify>,
    flushed_notify: &Arc<Notify>,
    persistent: bool,
) {
    if let Some(ev) = parse_cliairplay_line(line) {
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
                    let auto = st.autoplay;
                    st.playback.state = if auto {
                        PlayerState::Playing
                    } else {
                        PlayerState::Paused
                    };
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
                        } else if observe_native_progress(&mut st, elapsed, decoded_s) {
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
    } else if let Some(caps) = LATENCY_RE.captures(line) {
        if let Some(ms) = caps.get(1).and_then(|m| m.as_str().parse::<u64>().ok()) {
            if (100..=10_000).contains(&ms) {
                set_lead_ms(state_ref, ms);
            }
        }
    }
}

fn observe_native_progress(st: &mut SharedState, elapsed: f64, decoded_s: f64) -> bool {
    if !st.track_started
        || !st.autoplay
        || !matches!(
            st.playback.state,
            PlayerState::Playing | PlayerState::Buffering
        )
        || elapsed > decoded_s + 0.05
    {
        st.native_elapsed = None;
        st.native_advanced_at = None;
        st.input_starved = false;
        return false;
    }

    let now = Instant::now();
    match st.native_elapsed {
        None => {
            st.native_elapsed = Some(elapsed);
            st.native_advanced_at = Some(now);
            false
        }
        Some(prev) if (elapsed - prev).abs() > 1e-6 => {
            st.native_elapsed = Some(elapsed);
            st.native_advanced_at = Some(now);
            if st.input_starved && elapsed > prev {
                st.input_starved = false;
                let next_pos = (st.track_start + elapsed.min(decoded_s)).max(st.pos.current());
                st.pos.reset(next_pos, true);
                st.playback.current_time = next_pos;
                st.playback.state = PlayerState::Playing;
                return true;
            }
            false
        }
        Some(_) => {
            let runway = (decoded_s - elapsed).max(0.0);
            if !st.input_finished
                && !st.input_starved
                && st.playback.state == PlayerState::Playing
                && st
                    .native_advanced_at
                    .is_some_and(|at| at.elapsed().as_secs_f64() >= runway + 2.0)
            {
                st.input_starved = true;
                let starved_pos = st.track_start + decoded_s;
                st.pos.reset(starved_pos, false);
                st.playback.current_time = starved_pos;
                st.playback.state = PlayerState::Buffering;
                return true;
            }
            false
        }
    }
}

fn set_lead_ms(state_ref: &Arc<Mutex<SharedState>>, ms: u64) {
    state_ref.lock().unwrap().start_lead_ms = ms;
}

#[async_trait]
impl AudioBackend for AirPlaySink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.state.lock().unwrap().callback = Some(cb);
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), String> {
        let clamped = crate::state::clamp_volume(level);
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
        if self.cmd_pipe.lock().await.is_some() {
            self.send_pipe_cmd(&format!("VOLUME={pct}\n")).await?;
        }
        Ok(())
    }

    async fn load(
        &self,
        url: &str,
        content_type: &str,
        headers: &HashMap<String, String>,
        autoplay: bool,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), String> {
        let (resolved_url, effective_headers) = self
            .proxy
            .prepare_url(
                url,
                headers,
                self.options.allow_loopback,
                &self.options.allowed_loopback_origins,
            )
            .await?;

        let _guard = self.op_lock.lock().await;
        if let Err(err) = self.prepare_transport().await {
            self.proxy.clear_grant();
            return Err(err);
        }

        let clamped_start = crate::state::clamp_non_negative(start_time);
        let my_gen = {
            let mut st = self.state.lock().unwrap();
            st.load_gen = st.load_gen.wrapping_add(1);
            st.url = Some(url.trim().to_string());
            st.content_type = content_type.to_string();
            st.headers = headers.clone();
            st.track_start = clamped_start;
            st.autoplay = autoplay;
            st.metadata = metadata.clone();
            st.decoded_bytes = 0;
            st.pcm_wrote_bytes = 0;
            st.input_finished = false;
            st.decode_failed = false;
            st.audio_ready = false;
            st.start_pending = true;
            st.track_started = false;
            st.native_elapsed = None;
            st.native_advanced_at = None;
            st.input_starved = false;
            st.pos.reset(clamped_start, false);
            st.playback = PlaybackSnapshot {
                state: PlayerState::Buffering,
                current_time: clamped_start,
                duration: metadata.duration,
                idle_reason: None,
            };
            st.load_gen
        };
        self.emit(self.status());

        let _ = self.send_metadata(&metadata, clamped_start).await;

        let ffmpeg_args = ffmpeg_pcm_argv_with_headers(
            &self.options.ffmpeg_bin,
            &resolved_url,
            &effective_headers,
            clamped_start,
            44100,
            2,
        );
        let mut cmd = Command::new(&ffmpeg_args[0]);
        strip_proxy_env(&mut cmd);
        cmd.args(&ffmpeg_args[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut decoder = match cmd.spawn() {
            Ok(d) => d,
            Err(e) => {
                self.abort_failed_load(my_gen).await;
                return Err(format!("failed spawning ffmpeg PCM decoder: {e}"));
            }
        };
        let Some(mut dec_stdout) = decoder.stdout.take() else {
            let _ = decoder.kill().await;
            let _ = decoder.wait().await;
            self.abort_failed_load(my_gen).await;
            return Err("ffmpeg stdout missing".to_string());
        };
        let dec_stderr_task = decoder.stderr.take().map(|se| tokio::spawn(drain_capped(se, 8192)));

        let stdin_ref = Arc::clone(&self.cli_stdin);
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
                            let mut sin_guard = stdin_ref.lock().await;
                            match sin_guard.as_mut() {
                                Some(sin) => sin.write_all(&buf[..n]).await,
                                None => break,
                            }
                        };
                        if write_res.is_err() {
                            break;
                        }
                        let mut st = st_ref.lock().unwrap();
                        st.decoded_bytes += n as u64;
                        st.pcm_wrote_bytes += n as u64;
                    }
                    Err(_) => break,
                }
            }
            let status = decoder.wait().await;
            let stderr_tail = collect_stderr(dec_stderr_task).await;
            let cb = {
                let mut st = st_ref.lock().unwrap();
                let failed_status = status.is_err() || status.is_ok_and(|s| !s.success());
                // Only treat empty PCM at start_time == 0.0 as decode failure; clean seek >= duration
                // finishes legitimately.
                let empty_at_start = st.decoded_bytes == 0 && st.track_start <= 0.0;
                if failed_status || empty_at_start {
                    if !stderr_tail.is_empty() {
                        tracing::warn!(stderr = %stderr_tail, "ffmpeg AirPlay PCM decoder failed");
                    }
                    st.decode_failed = true;
                    st.pos.set_playing(false);
                    st.playback.state = PlayerState::Idle;
                    st.playback.idle_reason = Some(IdleReason::Error);
                    pcm_n.notify_waiters();
                    Some((st.playback.clone(), st.callback.clone()))
                } else {
                    st.input_finished = true;
                    pcm_n.notify_waiters();
                    None
                }
            };
            if let Some((snap, Some(cb))) = cb {
                cb(snap);
            } else if persistent {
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
                        let mut sin_guard = stdin_ref.lock().await;
                        match sin_guard.as_mut() {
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
                drop(stdin_ref.lock().await.take());
            }
        });
        self.rt.lock().await.track_task = Some(pump_handle);

        // Wait up to 30s for `[STATUS] audio`, exiting promptly on failure, seek-past-EOF,
        // or a DACP stop (`load_gen` change).
        let ready = wait_notified_timeout(&self.pcm_notify, AUDIO_READY_TIMEOUT, || {
            let st = self.state.lock().unwrap();
            if st.load_gen != my_gen {
                Some(Err("AirPlay track stopped before readiness".to_string()))
            } else if st.decode_failed {
                Some(Err("ffmpeg PCM decode failed".to_string()))
            } else if st.transport_failed {
                Some(Err("AirPlay stream failed before audio became ready".to_string()))
            } else if st.audio_ready {
                Some(Ok(true))
            } else if st.input_finished && st.decoded_bytes == 0 {
                Some(Ok(false))
            } else {
                None
            }
        })
        .await;

        let audio_ready = match ready {
            Ok(v) => v,
            Err(err) => {
                self.abort_failed_load(my_gen).await;
                return Err(err);
            }
        };

        if !audio_ready {
            self.stop_track_only().await;
            self.proxy.clear_grant();
            let emit = {
                let mut st = self.state.lock().unwrap();
                if st.load_gen == my_gen {
                    st.pos.reset(clamped_start, false);
                    st.playback.state = PlayerState::Idle;
                    st.playback.idle_reason = Some(IdleReason::Finished);
                    Some(st.playback.clone())
                } else {
                    None
                }
            };
            if let Some(snap) = emit {
                self.emit(snap);
            }
            return Ok(());
        }

        let start_ms = {
            let st = self.state.lock().unwrap();
            if st.load_gen != my_gen {
                drop(st);
                self.proxy.clear_grant();
                return Err("AirPlay track stopped before start".to_string());
            }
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
        let mut start_cmd = format!("START_UNIX_MS={start_ms}\nACTION=START\n");
        if !autoplay {
            start_cmd.push_str("ACTION=PAUSE\n");
        }
        if let Err(err) = self.send_pipe_cmd(&start_cmd).await {
            self.abort_failed_load(my_gen).await;
            return Err(err);
        }

        // Spawn periodic progress updates for AirPlay displays.
        let prog_st = Arc::clone(&self.state);
        let prog_lock = Arc::clone(&self.cmd_lock);
        let prog_pipe = Arc::clone(&self.cmd_pipe);
        let progress_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let (ok, pos, dur) = {
                    let st = prog_st.lock().unwrap();
                    let ok = st.audio_ready
                        && matches!(st.playback.state, PlayerState::Playing | PlayerState::Paused);
                    (ok, st.pos.current(), st.metadata.duration.unwrap_or(0.0))
                };
                if !ok {
                    continue;
                }
                let msg = format!(
                    "DURATION={}\nPROGRESS={}\n",
                    dur.max(0.0).floor() as u64,
                    pos.max(0.0).floor() as u64,
                );
                let _ = send_pipe_cmd_on(&prog_lock, &prog_pipe, &msg).await;
            }
        });
        self.rt.lock().await.progress_task = Some(progress_handle);

        // Best-effort cover artwork delivery (never fails track start, uses shared cmd_pipe lock).
        if !metadata.artwork_url.is_empty() {
            let art_url = metadata.artwork_url.clone();
            let ffmpeg = self.options.ffmpeg_bin.clone();
            let allow_loopback = self.options.allow_loopback;
            let cover_path = {
                let rt = self.rt.lock().await;
                rt.temp_dir.as_ref().map(|d| d.path().join("cover.jpg"))
            };
            if let Some(cover_path) = cover_path {
                let cmd_lock = Arc::clone(&self.cmd_lock);
                let cmd_pipe = Arc::clone(&self.cmd_pipe);
                let art_handle = tokio::spawn(async move {
                    if let Ok(true) = prepare_square_artwork_with_policy(
                        &art_url,
                        &cover_path,
                        &ffmpeg,
                        allow_loopback,
                    )
                    .await
                    {
                        let line = format!("ARTWORK={}\n", cover_path.to_string_lossy());
                        let _ = send_pipe_cmd_on(&cmd_lock, &cmd_pipe, &line).await;
                    }
                });
                self.rt.lock().await.artwork_task = Some(art_handle);
            }
        }

        Ok(())
    }

    async fn play(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        if self.state.lock().unwrap().playback.state == PlayerState::Idle {
            return Ok(());
        }
        self.send_pipe_cmd("ACTION=PLAY\n").await?;
        apply_play_pause_state(&self.state, true);
        Ok(())
    }

    async fn pause(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        if self.state.lock().unwrap().playback.state == PlayerState::Idle {
            return Ok(());
        }
        self.send_pipe_cmd("ACTION=PAUSE\n").await?;
        apply_play_pause_state(&self.state, false);
        Ok(())
    }

    async fn seek(&self, position: f64) -> Result<(), String> {
        let (url, ct, headers, meta, autoplay) = {
            let st = self.state.lock().unwrap();
            if st.playback.state == PlayerState::Idle {
                return Ok(());
            }
            let Some(url) = st.url.clone() else {
                return Ok(());
            };
            (
                url,
                st.content_type.clone(),
                st.headers.clone(),
                st.metadata.clone(),
                st.autoplay,
            )
        };
        let pos = crate::state::clamp_non_negative(position);
        self.load(&url, &ct, &headers, autoplay, pos, meta).await
    }

    async fn stop(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        {
            let mut st = self.state.lock().unwrap();
            st.load_gen = st.load_gen.wrapping_add(1);
        }
        self.proxy.clear_grant();
        self.stop_track_only().await;
        if self.options.persistent {
            let _ = self.send_pipe_cmd("ACTION=FLUSH\n").await;
        } else {
            self.stop_pipeline().await;
        }
        {
            let mut st = self.state.lock().unwrap();
            st.url = None;
            st.headers.clear();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dacp_identity_matches_python_rules_and_utf8_safe() {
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

        // Regression test: multi-byte UTF-8 > 16 bytes must not panic.
        let utf8 = AirPlayTarget {
            protocol: AirPlayProtocol::Auto,
            device_id: "🔊Küche-speaker-123456".into(),
            ..Default::default()
        };
        assert_eq!(dacp_identity(&utf8).chars().count(), 16);
    }

    #[test]
    fn builds_exact_cliairplay_and_ffmpeg_argv() {
        let mut txt = BTreeMap::new();
        txt.insert("am".into(), "AppleTV6,2".into());
        txt.insert("et".into(), "0,1".into());
        txt.insert("fn".into(), "Living Room\nEvil".into());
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
        assert!(argv
            .windows(2)
            .any(|w| w == ["--txt", "am=AppleTV6,2 et=0,1 fn=Living_RoomEvil"]));
        let len = argv.len();
        assert_eq!(&argv[len - 2..], &["--", "192.168.1.25"]);

        let mut hdrs = HashMap::new();
        hdrs.insert("Referer".into(), "https://cdn.example/".into());
        let ff = ffmpeg_pcm_argv_with_headers("ffmpeg", "http://x/a.mp3", &hdrs, 12.5, 44100, 2);
        assert!(ff.windows(2).any(|w| w == ["-ss", "12.500"]));
        assert!(ff.windows(2).any(|w| w == ["-protocol_whitelist", "http,tcp"]));
        let wl_pos = ff.iter().position(|a| a == "-protocol_whitelist").unwrap();
        assert!(!ff[wl_pos + 1].contains("https") && !ff[wl_pos + 1].contains("file"));
        assert!(ff.windows(2).any(|w| w == ["-headers", "Referer: https://cdn.example/\r\n"]));
    }

    #[test]
    fn parses_cliairplay_status_and_event_lines_and_native_progress() {
        let st = parse_cliairplay_line("[STATUS] playing elapsed_ms=12340 route=airplay2").unwrap();
        assert_eq!(st.kind, "status");
        assert_eq!(st.name, "playing");
        assert_eq!(st.values.get("elapsed_ms").unwrap(), "12340");

        let ev = parse_cliairplay_line("[EVENT] remote command=pause").unwrap();
        assert_eq!(ev.kind, "event");
        assert_eq!(ev.name, "remote");
        assert_eq!(ev.values.get("command").unwrap(), "pause");

        let state = Arc::new(Mutex::new(SharedState {
            start_pending: true,
            autoplay: false,
            ..SharedState::default()
        }));
        let pcm_n = Arc::new(Notify::new());
        let flush_n = Arc::new(Notify::new());
        process_cliairplay_line("[STATUS] started", &state, &pcm_n, &flush_n, true);
        assert_eq!(state.lock().unwrap().playback.state, PlayerState::Paused);
        process_cliairplay_line(
            "player latency is 450 ms",
            &state,
            &pcm_n,
            &flush_n,
            true,
        );
        assert_eq!(state.lock().unwrap().playback.state, PlayerState::Paused);
    }

    #[tokio::test]
    async fn airplay_sink_rejects_untrusted_loopback_and_allows_trusted_origin() {
        let mut opts = AirPlayOptions::default();
        opts.ffmpeg_bin = "nonexistent-ffmpeg-bin".into();
        opts.allowed_loopback_origins = vec![("127.0.0.1".into(), 8010)];
        // Arbitrary loopback service (:8011) is rejected before touching transport.
        let sink = AirPlaySink::new(AirPlayTarget::default(), opts);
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
            blocked.contains("not permitted")
                || blocked.contains("loopback")
                || blocked.contains("restricted"),
            "unexpected error: {blocked}"
        );
        assert!(crate::state::is_trusted_loopback_origin(
            "http://127.0.0.1:8010/manifest/1.mpd",
            &[("127.0.0.1".into(), 8010)],
        ));
    }
}

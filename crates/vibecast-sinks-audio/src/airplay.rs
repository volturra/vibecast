//! AirPlay output sink built on `cliairplay` + `ffmpeg` PCM pipe + `DacpServer`.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use regex::Regex;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::process::{ChildStdin, Command};
use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use vibecast_audio_common::{
    collect_stderr, confine_http, drain_tail_capped, format_ffmpeg_headers,
    prepare_square_artwork_with_policy, strip_host_brackets, strip_proxy_env,
    AUDIO_STREAM_DEMUXERS, PROXIED_PROTOCOLS,
};
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload};

use crate::dacp::{DacpAction, DacpServer};
use crate::process::PlayerProcess;
use crate::state::{
    truncated, AudioBackend, PlaybackSnapshot, SinkError, SinkMetadata, SinkProxySlot,
    StatusCallback, WallclockPosition,
};

static LATENCY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"player latency is (\d{1,5}) ms").unwrap());

const PCM_SAMPLE_RATE: u32 = 44_100;
const PCM_CHANNELS: u32 = 2;
const PCM_BYTES_PER_SECOND: f64 = (PCM_SAMPLE_RATE * PCM_CHANNELS * 2) as f64; // s16le
/// The most of a title, artist or album that is sent to cliairplay.
const MAX_METADATA_BYTES: usize = 512;
const MAX_LINE_BYTES: usize = 65_536;
const PCM_CHUNK_BYTES: usize = 64 * 1024;
/// Enough for the last error to fit in after many reconnect warnings.
const DECODER_STDERR_BYTES: usize = 64 * 1024;
const AUDIO_READY_TIMEOUT: Duration = Duration::from_secs(30);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
const FLUSH_SETTLE_TIME: Duration = Duration::from_millis(300);
const PIPE_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const DACP_START_TIMEOUT: Duration = Duration::from_secs(5);
/// How many DACP commands from the speaker may wait. More of them push out the oldest.
const DACP_QUEUE: usize = 32;
/// How long cliairplay may take to close the speaker session after `ACTION=STOP`.
const CLI_STOP_TIMEOUT: Duration = Duration::from_secs(1);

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

impl AirPlayProtocol {
    /// The protocol that [`Self::as_str`] names `name`.
    fn from_name(name: &str) -> Option<Self> {
        [Self::Auto, Self::Raop, Self::AirPlay2, Self::AirPlay2Compat]
            .into_iter()
            .find(|protocol| protocol.as_str() == name)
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

/// Derive the DACP id from `device_id` without its separators: zero-padded
/// uppercase hex for a hex RAOP id, a hash if it is longer than 16 characters
/// (so that ids that end alike stay distinct), else unchanged. An empty id
/// gives a fixed one.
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
    if cleaned.chars().count() > 16 {
        // FNV-1a.
        let hash = cleaned
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
            });
        return format!("{hash:016X}");
    }
    if target.protocol == AirPlayProtocol::Raop && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(val) = u64::from_str_radix(&cleaned, 16) {
            return format!("{val:016X}");
        }
    }
    cleaned
}

fn sanitize_txt_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .collect()
}

/// Build the `cliairplay` argv. Clamps `latency_ms` to `100..=3000`; `muted` sends
/// volume 0. Text from the speaker never starts with `-`, so it cannot act as an option.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn cliairplay_argv(
    executable: &str,
    target: &AirPlayTarget,
    cmdpipe: &Path,
    latency_ms: u32,
    volume: f64,
    muted: bool,
    active_remote: Option<&str>,
) -> Vec<String> {
    let clamped_lat = latency_ms.clamp(100, 3000);
    let mut args = vec![
        executable.to_string(),
        "--protocol".into(),
        target.protocol.as_str().into(),
        "--port".into(),
        target.port.to_string(),
        "--volume".into(),
        volume_pct(volume.clamp(0.0, 1.0), muted).to_string(),
        "--latency".into(),
        clamped_lat.to_string(),
        "--samplerate".into(),
        PCM_SAMPLE_RATE.to_string(),
        "--bitdepth".into(),
        "16".into(),
        "--channels".into(),
        PCM_CHANNELS.to_string(),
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
    let name = target.name.trim_start_matches(['-', ' ']);
    if !name.is_empty() {
        args.push("--name".into());
        args.push(name.to_string());
    }
    for key in ["et", "md", "am", "pk", "pw", "cn"] {
        if let Some(val) = target.txt.get(key) {
            let clean = val.chars().filter(|c| !c.is_control()).collect::<String>();
            if !clean.is_empty() && !clean.starts_with('-') {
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
        if !joined.is_empty() && !joined.starts_with('-') {
            args.push("--txt".into());
            args.push(joined);
        }
    }
    // End options so positional target.host cannot act as a flag.
    args.push("--".into());
    args.push(strip_host_brackets(&target.host).to_string());
    args
}

/// Build the `ffmpeg` argv that decodes `url` from `start_time` to s16le PCM on stdout.
/// Sends `headers` after sanitizing them. `ffmpeg` reconnects where the stream was cut:
/// a server may drop the connection while a pause keeps it from being read.
#[must_use]
pub fn ffmpeg_pcm_argv_with_headers(
    executable: &str,
    url: &str,
    headers: &HashMap<String, String>,
    start_time: f64,
) -> Vec<String> {
    let mut args = vec![
        executable.to_string(),
        "-hide_banner".into(),
        "-loglevel".into(),
        "warning".into(),
        "-nostdin".into(),
        "-protocol_whitelist".into(),
        PROXIED_PROTOCOLS.into(),
        // Without this, `rtsp://` entries open directly over allowed `tcp`.
        "-format_whitelist".into(),
        AUDIO_STREAM_DEMUXERS.into(),
        "-rw_timeout".into(),
        "15000000".into(),
        "-reconnect".into(),
        "1".into(),
        "-reconnect_delay_max".into(),
        "5".into(),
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
        PCM_CHANNELS.to_string(),
        "-ar".into(),
        PCM_SAMPLE_RATE.to_string(),
        "-c:a".into(),
        "pcm_s16le".into(),
        "-f".into(),
        "s16le".into(),
        "pipe:1".into(),
    ]);
    args
}

/// Structured child output record parsed from `[STATUS] <name> <key>=<value>...`. Other
/// words, such as those of an error message, are left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildEventLine {
    pub name: String,
    pub values: BTreeMap<String, String>,
}

/// Parse one `[STATUS]` line emitted by `cliairplay`.
#[must_use]
pub fn parse_cliairplay_line(line: &str) -> Option<ChildEventLine> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("[STATUS]")?;
    let mut values = BTreeMap::new();
    let mut name = None;
    for tok in rest.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            values.insert(k.to_string(), v.to_string());
        } else if name.is_none() {
            name = Some(tok.to_string());
        }
    }
    let name = name.or_else(|| values.keys().next().cloned());
    let name = name.unwrap_or_default();
    Some(ChildEventLine { name, values })
}

struct SharedState {
    playback: PlaybackSnapshot,
    pos: WallclockPosition,
    metadata: SinkMetadata,
    url: Option<String>,
    headers: HashMap<String, String>,
    track_start: f64,
    autoplay: bool,
    volume: f64,
    muted: bool,
    route_protocol: AirPlayProtocol,
    start_lead_ms: u64,
    decoded_bytes: u64,
    input_finished: bool,
    /// The decoder lost its input before the end of the stream.
    input_cut_short: bool,
    decode_failed: bool,
    transport_failed: bool,
    audio_ready: bool,
    start_pending: bool,
    start_cmd_sent: bool,
    track_started: bool,
    /// How many flushes sent to cliairplay we still expect a report for.
    unanswered_flushes: u32,
    native_elapsed: Option<f64>,
    native_advanced_at: Option<Instant>,
    input_starved: bool,
    /// The artwork URL that the running pipeline's `cover.jpg` was made from.
    cover_url: Option<String>,
    load_gen: u64,
    /// Bumped when a cliairplay is started or being stopped, so that the output
    /// of an older one is ignored.
    pipeline_gen: u64,
    closed: bool,
    callback: Option<StatusCallback>,
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            playback: PlaybackSnapshot::default(),
            pos: WallclockPosition::default(),
            metadata: SinkMetadata::default(),
            url: None,
            headers: HashMap::new(),
            track_start: 0.0,
            autoplay: true,
            volume: crate::state::DEFAULT_VOLUME,
            muted: false,
            route_protocol: AirPlayProtocol::Auto,
            start_lead_ms: 0,
            decoded_bytes: 0,
            input_finished: false,
            input_cut_short: false,
            decode_failed: false,
            transport_failed: false,
            audio_ready: false,
            start_pending: false,
            start_cmd_sent: false,
            track_started: false,
            unanswered_flushes: 0,
            native_elapsed: None,
            native_advanced_at: None,
            input_starved: false,
            cover_url: None,
            load_gen: 0,
            pipeline_gen: 0,
            closed: false,
            callback: None,
        }
    }
}

struct PipelineRuntime {
    temp_dir: Option<TempDir>,
    cli: Option<PlayerProcess>,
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
    /// Passed to cliairplay as `--latency`, clamped to `100..=3000`.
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

/// The parts of the sink that its tasks also need.
#[derive(Clone)]
struct AirPlayControlCtx {
    state: Arc<Mutex<SharedState>>,
    cmd_lock: Arc<AsyncMutex<()>>,
    cmd_pipe: Arc<AsyncMutex<Option<pipe::Sender>>>,
    cli_stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    op_lock: Arc<AsyncMutex<()>>,
    pcm_notify: Arc<Notify>,
    flushed_notify: Arc<Notify>,
    rt: Arc<AsyncMutex<PipelineRuntime>>,
    proxy: Arc<SinkProxySlot>,
    persistent: bool,
}

/// AirPlay 2 / RAOP audio backend driving `cliairplay` + `ffmpeg` PCM + `DacpServer`.
pub struct AirPlaySink {
    target: AirPlayTarget,
    options: AirPlayOptions,
    ctx: AirPlayControlCtx,
}

impl AirPlaySink {
    #[must_use]
    pub fn new(target: AirPlayTarget, options: AirPlayOptions) -> Self {
        let ctx = AirPlayControlCtx {
            state: Arc::new(Mutex::new(SharedState::default())),
            cmd_lock: Arc::new(AsyncMutex::new(())),
            cmd_pipe: Arc::new(AsyncMutex::new(None)),
            cli_stdin: Arc::new(AsyncMutex::new(None)),
            op_lock: Arc::new(AsyncMutex::new(())),
            pcm_notify: Arc::new(Notify::new()),
            flushed_notify: Arc::new(Notify::new()),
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
            proxy: Arc::new(SinkProxySlot::default()),
            persistent: options.persistent,
        };
        Self {
            target,
            options,
            ctx,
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
        let cb = self.ctx.state.lock().unwrap().callback.clone();
        if let Some(cb) = cb {
            cb(snap);
        }
    }

    async fn send_pipe_cmd(&self, payload: &str) -> Result<(), SinkError> {
        send_pipe_cmd_on(&self.ctx.cmd_lock, &self.ctx.cmd_pipe, payload).await
    }

    async fn send_metadata(&self, metadata: &SinkMetadata, pos: f64) -> Result<(), SinkError> {
        let sanitize = |s: &str| truncated(s, MAX_METADATA_BYTES).replace(['\r', '\n', '\0'], " ");
        let mut msg = format!(
            "TITLE={}\nARTIST={}\nALBUM={}\nITEMID=\n",
            sanitize(&metadata.title),
            sanitize(&metadata.artist),
            sanitize(&metadata.album),
        );
        msg.push_str(&progress_cmd(metadata.duration, pos));
        msg.push_str("ACTION=SENDMETA\n");
        self.send_pipe_cmd(&msg).await
    }

    async fn stop_track_only(&self) {
        stop_track_only_if_gen(&self.ctx, None).await;
    }

    fn reset_error_state(&self, expected_gen: Option<u64>) {
        let snap = {
            let mut st = self.ctx.state.lock().unwrap();
            if expected_gen.is_some_and(|g| st.load_gen != g) {
                return;
            }
            if !mark_error_state(&mut st) {
                return;
            }
            st.playback.clone()
        };
        self.emit(snap);
    }

    async fn abort_failed_load(&self, my_gen: u64) {
        if self.ctx.state.lock().unwrap().load_gen != my_gen {
            return;
        }
        if self.ctx.persistent && !self.ctx.state.lock().unwrap().transport_failed {
            self.stop_track_only().await;
        } else {
            self.stop_pipeline().await;
        }
        self.ctx.proxy.clear_grant();
        self.reset_error_state(Some(my_gen));
    }

    async fn stop_pipeline(&self) {
        stop_pipeline_if_gen(&self.ctx, true, None).await;
    }

    async fn start_pipeline(&self) -> Result<(), SinkError> {
        self.stop_pipeline().await;
        let clean_host = vibecast_audio_common::validate_target_host(&self.target.host)
            .map_err(|e| e.to_string())?;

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
        let mut mkfifo = Command::new("mkfifo");
        mkfifo
            .args(["-m", "600", "--"])
            .arg(&cmdpipe_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mkfifo_status = tokio::time::timeout(PIPE_OPEN_TIMEOUT, mkfifo.status())
            .await
            .map_err(|_| "mkfifo timed out for AirPlay command pipe".to_string())?
            .map_err(|e| format!("failed creating command FIFO: {e}"))?;
        if !mkfifo_status.success() {
            return Err("mkfifo failed for AirPlay command pipe".into());
        }

        // Without a DACP server, only the speaker's own controls are missing.
        let (dacp_tx, dacp_rx) = broadcast::channel::<DacpAction>(DACP_QUEUE);
        let dacp = match tokio::time::timeout(
            DACP_START_TIMEOUT,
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
                tracing::warn!(timeout = ?DACP_START_TIMEOUT,
                    "starting DACP server timed out; continuing without DACP");
                None
            }
        };

        let (vol, muted, pipeline_gen) = {
            let mut st = self.ctx.state.lock().unwrap();
            st.transport_failed = false;
            st.route_protocol = self.target.protocol;
            st.unanswered_flushes = 0;
            st.pipeline_gen += 1;
            (st.volume, st.muted, st.pipeline_gen)
        };
        let argv = cliairplay_argv(
            &self.options.cliairplay_bin,
            &self.target,
            &cmdpipe_path,
            self.options.latency_ms,
            vol,
            muted,
            dacp.as_ref().map(|d| d.active_remote()),
        );

        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match PlayerProcess::spawn(&mut cmd) {
            Ok(c) => c,
            Err(e) => {
                if let Some(d) = dacp {
                    d.close().await;
                }
                return Err(format!("failed spawning cliairplay {}: {e}", argv[0]).into());
            }
        };
        let stdin = child.stdin();
        let stdout = child.stdout();
        let stderr = child.stderr();

        let output = CliOutput {
            ctx: self.ctx.clone(),
            pipeline_gen,
            open_streams: Arc::new(AtomicUsize::new(2)),
        };
        let mut readers = Vec::new();
        if let Some(out) = stdout {
            readers.push(tokio::spawn(read_cliairplay_output(out, output.clone())));
        }
        if let Some(err) = stderr {
            readers.push(tokio::spawn(read_cliairplay_output(err, output)));
        }

        // Open the FIFO's write end; fail after PIPE_OPEN_TIMEOUT if the child never opens it.
        let cmd_pipe = match open_cmd_fifo(&cmdpipe_path, &mut child).await {
            Ok(f) => f,
            Err(err) => {
                cleanup_failed_start(child, readers, dacp, temp_dir).await;
                return Err(err);
            }
        };

        *self.ctx.cli_stdin.lock().await = stdin;
        *self.ctx.cmd_pipe.lock().await = Some(cmd_pipe);
        // A level set while cliairplay was starting never reached it; resend
        // the current level if it differs from argv. `change_volume` holds the
        // command lock until the level is stored, so this read is the newest.
        {
            let _cmd_guard = self.ctx.cmd_lock.lock().await;
            let current = {
                let st = self.ctx.state.lock().unwrap();
                (st.volume, st.muted)
            };
            if current != (vol, muted) {
                let cmd = format!("VOLUME={}\n", volume_pct(current.0, current.1));
                if let Err(err) = write_pipe_cmd_locked(&self.ctx.cmd_pipe, &cmd).await {
                    tracing::warn!(%err, "resending AirPlay volume after start failed");
                }
            }
        }
        let mut rt = self.ctx.rt.lock().await;
        rt.temp_dir = Some(temp_dir);
        self.ctx.state.lock().unwrap().cover_url = None;
        rt.cli = Some(child);
        rt.dacp = dacp;
        // Only now: a Stop from the speaker needs the whole pipeline.
        rt.dacp_task = Some(tokio::spawn(run_dacp_actions(dacp_rx, self.ctx.clone())));
        rt.reader_tasks = readers;
        Ok(())
    }

    async fn prepare_url(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> Result<String, SinkError> {
        let origins = &self.options.allowed_loopback_origins;
        let proxy = &self.ctx.proxy;
        let url = proxy
            .prepare_url(url, headers, self.options.allow_loopback, origins)
            .await?;
        proxy.first_audio_only();
        Ok(url)
    }

    /// Returns whether the cliairplay of an earlier track goes on.
    async fn prepare_transport(&self) -> Result<bool, SinkError> {
        let can_reuse = self.ctx.persistent && {
            let st = self.ctx.state.lock().unwrap();
            !st.transport_failed && st.playback.idle_reason != Some(IdleReason::Error)
        };
        if can_reuse {
            let had_pcm = self.ctx.state.lock().unwrap().decoded_bytes > 0;
            // First: a pump blocked on a cliairplay that does not read holds `cli_stdin`.
            self.stop_track_only().await;
            let has_cli = {
                let mut rt = self.ctx.rt.lock().await;
                rt.cli
                    .as_mut()
                    .is_some_and(|c| c.try_wait().ok().flatten().is_none())
            };
            let has_stdin = self.ctx.cli_stdin.lock().await.is_some();
            if has_cli && has_stdin {
                let mut flushed = flush(&self.ctx).await;
                if flushed.is_ok() && had_pcm {
                    flushed = match send_flush(&self.ctx, None).await {
                        Ok(_) => settle_flushes(&self.ctx).await,
                        Err(err) => Err(err),
                    };
                }
                if flushed.is_ok() {
                    return Ok(true);
                }
            }
        }
        self.start_pipeline().await?;
        Ok(false)
    }
}

/// The commands that tell the position and the duration. An unknown duration is sent as
/// 0, or a reused cliairplay may keep that of the track before.
fn progress_cmd(duration: Option<f64>, pos: f64) -> String {
    let duration = duration.filter(|d| d.is_finite()).unwrap_or(0.0).max(0.0);
    let position = pos.max(0.0).floor() as u64;
    format!("DURATION={duration:.3}\nPROGRESS={position}\n")
}

/// Write `payload` to the command pipe. Closes the pipe if that fails: a command that was
/// written in part would garble the next one.
async fn write_pipe_cmd_locked(
    cmd_pipe: &AsyncMutex<Option<pipe::Sender>>,
    payload: &str,
) -> Result<(), SinkError> {
    let mut guard = cmd_pipe.lock().await;
    let Some(pipe) = guard.as_mut() else {
        return Err("AirPlay command pipe is closed".into());
    };
    let write = tokio::time::timeout(FLUSH_TIMEOUT, pipe.write_all(payload.as_bytes()));
    let result = match write.await {
        Ok(result) => result.map_err(|e| format!("AirPlay command pipe write failed: {e}").into()),
        Err(_) => Err("AirPlay command pipe write timed out".into()),
    };
    if let Err(err) = &result {
        tracing::warn!(%err, "closing the AirPlay command pipe");
        *guard = None;
    }
    result
}

/// Set the volume to what `change` makes of the current level and mute state,
/// and send it to a running cliairplay. A later start uses the stored level.
async fn change_volume(
    ctx: &AirPlayControlCtx,
    change: impl FnOnce(f64, bool) -> (f64, bool),
) -> Result<(), SinkError> {
    let _cmd_guard = ctx.cmd_lock.lock().await;
    let (level, muted, running, sounding) = {
        let st = ctx.state.lock().unwrap();
        let (level, muted) = change(st.volume, st.muted);
        let idle = st.playback.state == PlayerState::Idle;
        let running = !st.transport_failed || !idle;
        let sounding = st.track_started && !idle;
        (level.clamp(0.0, 1.0), muted, running, sounding)
    };
    let has_pipe = ctx.cmd_pipe.lock().await.is_some();
    if sounding && !has_pipe {
        // It was closed after a failed write.
        return Err("AirPlay command pipe is closed".into());
    }
    if running && has_pipe {
        let cmd = format!("VOLUME={}\n", volume_pct(level, muted));
        if let Err(err) = write_pipe_cmd_locked(&ctx.cmd_pipe, &cmd).await {
            ctx.state.lock().unwrap().transport_failed = true;
            return Err(err);
        }
    }
    let mut st = ctx.state.lock().unwrap();
    st.volume = level;
    st.muted = muted;
    Ok(())
}

/// The `VOLUME=` percentage cliairplay takes for `level` (0.0-1.0); 0 when `muted`.
fn volume_pct(level: f64, muted: bool) -> u32 {
    if muted {
        0
    } else {
        (level * 100.0).round() as u32
    }
}

async fn send_pipe_cmd_on(
    cmd_lock: &AsyncMutex<()>,
    cmd_pipe: &AsyncMutex<Option<pipe::Sender>>,
    payload: &str,
) -> Result<(), SinkError> {
    let _guard = cmd_lock.lock().await;
    write_pipe_cmd_locked(cmd_pipe, payload).await
}

async fn cleanup_failed_start(
    mut child: PlayerProcess,
    readers: Vec<JoinHandle<()>>,
    dacp: Option<DacpServer>,
    temp_dir: TempDir,
) {
    child.kill().await;
    for r in readers {
        r.abort();
        let _ = r.await;
    }
    if let Some(d) = dacp {
        d.close().await;
    }
    let _ = tokio::task::spawn_blocking(move || drop(temp_dir)).await;
}

async fn open_cmd_fifo(
    cmdpipe_path: &Path,
    child: &mut PlayerProcess,
) -> Result<pipe::Sender, SinkError> {
    let deadline = Instant::now() + PIPE_OPEN_TIMEOUT;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("cliairplay exited during startup: {status}").into());
        }
        // Fails while the child has not opened its end.
        match pipe::OpenOptions::new().open_sender(cmdpipe_path) {
            Ok(pipe) => return Ok(pipe),
            Err(err) if Instant::now() >= deadline => {
                return Err(format!(
                    "cliairplay did not open command FIFO within {PIPE_OPEN_TIMEOUT:?}: {err}"
                )
                .into());
            }
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_notified_timeout<T>(
    notify: &Notify,
    dur: Duration,
    mut check: impl FnMut() -> Option<Result<T, SinkError>>,
) -> Result<T, SinkError> {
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

fn mark_error_state(st: &mut SharedState) -> bool {
    let changed = st.playback.state != PlayerState::Idle
        || st.playback.idle_reason != Some(IdleReason::Error)
        || st.url.is_some()
        || !st.headers.is_empty();
    st.url = None;
    st.headers.clear();
    st.start_pending = false;
    st.pos.set_playing(false);
    st.playback.current_time = st.pos.current();
    st.playback.state = PlayerState::Idle;
    st.playback.idle_reason = Some(IdleReason::Error);
    changed
}

/// End a track whose decoded audio has all been played.
fn end_track(st: &mut SharedState) {
    st.url = None;
    st.headers.clear();
    let end = st.track_start + st.decoded_bytes as f64 / PCM_BYTES_PER_SECOND;
    st.pos.reset(end, false);
    st.playback.current_time = end;
    st.playback.state = PlayerState::Idle;
    st.playback.idle_reason = Some(if st.input_cut_short {
        IdleReason::Error
    } else {
        IdleReason::Finished
    });
}

/// Record that cliairplay no longer works, and end the track that it was given.
/// While a load or seek flushes it, it has none: that load then starts a new one.
fn transport_lost(st: &mut SharedState) -> Option<(PlaybackSnapshot, Option<StatusCallback>)> {
    st.transport_failed = true;
    if st.playback.state == PlayerState::Idle || !(st.start_pending || st.track_started) {
        return None;
    }
    tracing::warn!("cliairplay failed during playback");
    mark_error_state(st);
    Some((st.playback.clone(), st.callback.clone()))
}

fn reset_track_state(st: &mut SharedState) {
    st.audio_ready = false;
    st.start_pending = false;
    st.start_cmd_sent = false;
    st.track_started = false;
    st.decoded_bytes = 0;
    st.input_finished = false;
    st.input_cut_short = false;
    st.decode_failed = false;
    st.native_elapsed = None;
    st.native_advanced_at = None;
    st.input_starved = false;
}

fn apply_play_pause_state(state_ref: &Arc<Mutex<SharedState>>, playing: bool, expected_gen: u64) {
    let emit = {
        let mut st = state_ref.lock().unwrap();
        if st.closed
            || st.playback.state == PlayerState::Idle
            || st.load_gen != expected_gen
            || !st.start_cmd_sent
        {
            return;
        }
        st.autoplay = playing;
        // Until audio sounds (again), the clock stands still; a status line starts it.
        let sounding = st.track_started && !st.input_starved;
        st.pos.set_playing(playing && sounding);
        st.playback.state = match (playing, sounding) {
            (true, true) => PlayerState::Playing,
            (true, false) => PlayerState::Buffering,
            (false, _) => PlayerState::Paused,
        };
        (st.playback.clone(), st.callback.clone())
    };
    if let (snap, Some(cb)) = emit {
        cb(snap);
    }
}

async fn execute_play_pause_on(
    target_playing: Option<bool>,
    state_ref: &Arc<Mutex<SharedState>>,
    cmd_lock: &AsyncMutex<()>,
    cmd_pipe: &AsyncMutex<Option<pipe::Sender>>,
) -> Result<(), SinkError> {
    let _cmd_guard = cmd_lock.lock().await;
    let (resolved_playing, play_gen) = {
        let mut st = state_ref.lock().unwrap();
        if st.closed || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        let next = target_playing.unwrap_or_else(|| {
            let playing = st.playback.state == PlayerState::Playing && st.start_cmd_sent;
            let starting = st.playback.state == PlayerState::Buffering || !st.start_cmd_sent;
            !(playing || (starting && st.autoplay))
        });
        if !st.start_cmd_sent {
            st.autoplay = next;
            return Ok(());
        }
        (next, st.load_gen)
    };
    let cmd = if resolved_playing {
        "ACTION=PLAY\n"
    } else {
        "ACTION=PAUSE\n"
    };
    write_pipe_cmd_locked(cmd_pipe, cmd).await?;
    apply_play_pause_state(state_ref, resolved_playing, play_gen);
    Ok(())
}

fn is_gen_active(state: &Arc<Mutex<SharedState>>, expected_gen: Option<u64>) -> bool {
    state.lock().unwrap().is_gen_active(expected_gen)
}

impl SharedState {
    fn is_gen_active(&self, expected_gen: Option<u64>) -> bool {
        expected_gen.is_none_or(|g| !self.closed && self.load_gen == g)
    }

    /// The result of a load that is no longer the current one: `Ok` if a stop, from the
    /// sender or at the speaker, ended it.
    fn superseded_load(&self, step: &str) -> Result<(), SinkError> {
        if !self.closed
            && self.playback.state == PlayerState::Idle
            && self.playback.idle_reason == Some(IdleReason::Cancelled)
        {
            return Ok(());
        }
        Err(format!("AirPlay track stopped before {step}").into())
    }
}

fn mark_cancelled_state(st: &mut SharedState) -> (PlaybackSnapshot, Option<StatusCallback>) {
    st.url = None;
    st.headers.clear();
    reset_track_state(st);
    st.pos.reset(0.0, false);
    st.playback.state = PlayerState::Idle;
    st.playback.current_time = 0.0;
    st.playback.idle_reason = Some(IdleReason::Cancelled);
    (st.playback.clone(), st.callback.clone())
}

async fn stop_track_only_if_gen(ctx: &AirPlayControlCtx, expected_gen: Option<u64>) {
    let (t, a, p) = {
        let mut rt_g = ctx.rt.lock().await;
        if !is_gen_active(&ctx.state, expected_gen) {
            return;
        }
        (
            rt_g.track_task.take(),
            rt_g.artwork_task.take(),
            rt_g.progress_task.take(),
        )
    };
    let tasks = [a, p, t].map(crate::state::AbortOnDrop);
    for mut h in tasks {
        let Some(h) = h.0.as_mut() else { continue };
        h.abort();
        let _ = h.await;
    }
    let mut st = ctx.state.lock().unwrap();
    if st.is_gen_active(expected_gen) {
        reset_track_state(&mut st);
    }
}

async fn stop_pipeline_if_gen(
    ctx: &AirPlayControlCtx,
    abort_dacp_task: bool,
    expected_gen: Option<u64>,
) {
    stop_track_only_if_gen(ctx, expected_gen).await;
    let stop_sent = {
        let _cmd_guard = ctx.cmd_lock.lock().await;
        {
            let mut st = ctx.state.lock().unwrap();
            if !st.is_gen_active(expected_gen) {
                return;
            }
            st.pipeline_gen += 1;
            st.transport_failed = true;
        }
        write_pipe_cmd_locked(&ctx.cmd_pipe, "ACTION=STOP\n")
            .await
            .is_ok()
    };

    let (cli_stdin, cmd_pipe, cli, dacp, dacp_task, readers, temp_dir) = {
        let mut cli_stdin_g = ctx.cli_stdin.lock().await;
        let mut cmd_pipe_g = ctx.cmd_pipe.lock().await;
        let mut rt = ctx.rt.lock().await;
        if !is_gen_active(&ctx.state, expected_gen) {
            return;
        }
        (
            cli_stdin_g.take(),
            cmd_pipe_g.take(),
            rt.cli.take(),
            rt.dacp.take(),
            if abort_dacp_task {
                rt.dacp_task.take()
            } else {
                None
            },
            std::mem::take(&mut rt.reader_tasks),
            rt.temp_dir.take(),
        )
    };
    drop(cli_stdin);
    drop(cmd_pipe);
    if let Some(t) = dacp_task {
        t.abort();
        let _ = t.await;
    }
    if let Some(mut child) = cli {
        if stop_sent {
            let _ = tokio::time::timeout(CLI_STOP_TIMEOUT, child.finish()).await;
        }
        child.kill().await;
    }
    for h in readers {
        h.abort();
        let _ = h.await;
    }
    if let Some(d) = dacp {
        d.close().await;
    }
    if let Some(dir) = temp_dir {
        let _ = tokio::task::spawn_blocking(move || drop(dir)).await;
    }
    let st = ctx.state.lock().unwrap();
    if st.is_gen_active(expected_gen) {
        ctx.proxy.clear_grant();
    }
}

/// Let cliairplay discard the audio that it has buffered. Returns how many flushes it has
/// not reported now, or 0 without sending one if `expected_gen` is superseded.
async fn send_flush(ctx: &AirPlayControlCtx, expected_gen: Option<u64>) -> Result<u32, SinkError> {
    let _cmd_guard = ctx.cmd_lock.lock().await;
    let unanswered = {
        let mut st = ctx.state.lock().unwrap();
        if !st.is_gen_active(expected_gen) {
            return Ok(0);
        }
        st.unanswered_flushes += 1;
        st.unanswered_flushes
    };
    write_pipe_cmd_locked(&ctx.cmd_pipe, "ACTION=FLUSH\n").await?;
    Ok(unanswered)
}

/// Flush cliairplay and wait for its report: an error if none arrives in [`FLUSH_TIMEOUT`].
/// A report does not say which flush it answers, so wait up to [`FLUSH_SETTLE_TIME`] more
/// for any others.
async fn flush(ctx: &AirPlayControlCtx) -> Result<(), SinkError> {
    let sent = send_flush(ctx, None).await?;
    wait_notified_timeout(&ctx.flushed_notify, FLUSH_TIMEOUT, || {
        let st = ctx.state.lock().unwrap();
        if st.unanswered_flushes < sent {
            Some(Ok(()))
        } else if st.transport_failed {
            Some(Err("AirPlay transport failed during flush".into()))
        } else {
            None
        }
    })
    .await?;
    settle_flushes(ctx).await
}

/// Wait up to [`FLUSH_SETTLE_TIME`] for the flushes that are not reported yet. cliairplay
/// may answer several with one report, so only a cliairplay that has failed is an error.
async fn settle_flushes(ctx: &AirPlayControlCtx) -> Result<(), SinkError> {
    let _ = wait_notified_timeout(&ctx.flushed_notify, FLUSH_SETTLE_TIME, || {
        let st = ctx.state.lock().unwrap();
        (st.unanswered_flushes == 0 || st.transport_failed).then_some(Ok(()))
    })
    .await;
    let mut st = ctx.state.lock().unwrap();
    st.unanswered_flushes = 0;
    if st.transport_failed {
        return Err("AirPlay transport failed during flush".into());
    }
    Ok(())
}

async fn stop_playback_on(ctx: &AirPlayControlCtx, abort_dacp_task: bool) {
    let (stop_gen, emit) = {
        let mut st = ctx.state.lock().unwrap();
        if st.closed {
            return;
        }
        st.load_gen = st.load_gen.wrapping_add(1);
        let emit = mark_cancelled_state(&mut st);
        ctx.proxy.clear_grant();
        (st.load_gen, emit)
    };
    ctx.pcm_notify.notify_waiters();
    if ctx.persistent {
        stop_track_only_if_gen(ctx, Some(stop_gen)).await;
        if send_flush(ctx, Some(stop_gen)).await.is_err() {
            // It would play what it has buffered.
            stop_pipeline_if_gen(ctx, abort_dacp_task, Some(stop_gen)).await;
        }
    } else if is_gen_active(&ctx.state, Some(stop_gen)) {
        stop_pipeline_if_gen(ctx, abort_dacp_task, Some(stop_gen)).await;
    }
    if !is_gen_active(&ctx.state, Some(stop_gen)) {
        return;
    }
    if let (snap, Some(cb)) = emit {
        cb(snap);
    }
}

/// Run the speaker's DACP commands one at a time, until the server has ended.
async fn run_dacp_actions(mut actions: broadcast::Receiver<DacpAction>, ctx: AirPlayControlCtx) {
    loop {
        match actions.recv().await {
            Ok(action) => dispatch_dacp_action(action, &ctx).await,
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(skipped, "too many commands from the AirPlay speaker");
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

async fn dispatch_dacp_action(action: DacpAction, ctx: &AirPlayControlCtx) {
    let play_pause =
        |target| execute_play_pause_on(target, &ctx.state, &ctx.cmd_lock, &ctx.cmd_pipe);
    let result = match action {
        // The speaker has applied these two itself.
        DacpAction::SetVolume(level) => {
            let _cmd_guard = ctx.cmd_lock.lock().await;
            let mut st = ctx.state.lock().unwrap();
            st.volume = level.clamp(0.0, 1.0);
            st.muted = false;
            Ok(())
        }
        DacpAction::Mute => {
            let _cmd_guard = ctx.cmd_lock.lock().await;
            ctx.state.lock().unwrap().muted = true;
            Ok(())
        }
        DacpAction::VolumeUp => change_volume(ctx, |level, _| (level + 0.05, false)).await,
        DacpAction::VolumeDown => change_volume(ctx, |level, _| (level - 0.05, false)).await,
        DacpAction::MuteToggle => change_volume(ctx, |level, muted| (level, !muted)).await,
        DacpAction::Play => play_pause(Some(true)).await,
        DacpAction::Pause => play_pause(Some(false)).await,
        DacpAction::PlayPause => play_pause(None).await,
        DacpAction::Stop => {
            stop_playback_on(ctx, false).await;
            Ok(())
        }
    };
    if let Err(err) = result {
        tracing::warn!(%err, "command from the AirPlay speaker failed");
    }
}

/// Where the lines of one cliairplay's stdout and stderr go.
#[derive(Clone)]
struct CliOutput {
    ctx: AirPlayControlCtx,
    pipeline_gen: u64,
    /// How many of the two streams are still open.
    open_streams: Arc<AtomicUsize>,
}

impl CliOutput {
    fn is_current(&self) -> bool {
        self.ctx.state.lock().unwrap().pipeline_gen == self.pipeline_gen
    }

    /// cliairplay is gone: wake waiters, and end a track that was playing.
    fn exited(&self) {
        let (emit, load_gen) = {
            let mut st = self.ctx.state.lock().unwrap();
            if st.pipeline_gen != self.pipeline_gen {
                return;
            }
            (transport_lost(&mut st), st.load_gen)
        };
        self.ctx.pcm_notify.notify_waiters();
        self.ctx.flushed_notify.notify_waiters();
        let Some((snap, cb)) = emit else { return };
        if let Some(cb) = cb {
            cb(snap);
        }
        self.tear_down(load_gen);
    }

    /// Stop what is left of the pipeline after it lost the track of load `load_gen`:
    /// that session has ended, so no STOP from a sender would reach it. In a task of its
    /// own, because this stops the readers too.
    fn tear_down(&self, load_gen: u64) {
        let (ctx, pipeline_gen) = (self.ctx.clone(), self.pipeline_gen);
        tokio::spawn(async move {
            // No load replaces the pipeline while this is held.
            let _guard = ctx.op_lock.lock().await;
            if ctx.state.lock().unwrap().pipeline_gen == pipeline_gen {
                stop_pipeline_if_gen(&ctx, true, Some(load_gen)).await;
            }
        });
    }
}

async fn read_cliairplay_output<R: tokio::io::AsyncRead + Unpin>(mut reader: R, output: CliOutput) {
    let mut chunk = [0u8; 4096];
    let mut raw = Vec::new();
    let mut discarding_oversize = false;

    while let Ok(n) = reader.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        for &byte in &chunk[..n] {
            if byte == b'\n' {
                if !discarding_oversize && !raw.is_empty() && output.is_current() {
                    let line = String::from_utf8_lossy(&raw);
                    let lost = process_cliairplay_line(
                        &line,
                        &output.ctx.state,
                        &output.ctx.pcm_notify,
                        &output.ctx.flushed_notify,
                        output.ctx.persistent,
                    );
                    if let Some(load_gen) = lost {
                        output.tear_down(load_gen);
                    }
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

    // Only once both streams have ended has every status line been handled.
    if output.open_streams.fetch_sub(1, Ordering::SeqCst) == 1 {
        output.exited();
    }
}

/// Handle one output line. Returns the load whose track ended because cliairplay failed.
fn process_cliairplay_line(
    line: &str,
    state_ref: &Arc<Mutex<SharedState>>,
    pcm_notify: &Arc<Notify>,
    flushed_notify: &Arc<Notify>,
    persistent: bool,
) -> Option<u64> {
    let mut lost = None;
    if let Some(ev) = parse_cliairplay_line(line) {
        let mut emit: Option<(PlaybackSnapshot, Option<StatusCallback>)> = None;
        {
            let mut st = state_ref.lock().unwrap();
            match ev.name.as_str() {
                "route" => {
                    if let Some(proto) = ev.values.get("protocol") {
                        st.route_protocol =
                            AirPlayProtocol::from_name(proto).unwrap_or(AirPlayProtocol::Auto);
                    }
                }
                "error" => {
                    if !st.transport_failed {
                        // Its text may hold a secret from the arguments.
                        tracing::warn!("cliairplay reported an error");
                    }
                    emit = transport_lost(&mut st);
                    lost = emit.is_some().then_some(st.load_gen);
                    pcm_notify.notify_waiters();
                    flushed_notify.notify_waiters();
                }
                "flushed" => {
                    st.unanswered_flushes = st.unanswered_flushes.saturating_sub(1);
                    flushed_notify.notify_waiters();
                }
                "audio" => {
                    st.audio_ready = true;
                    pcm_notify.notify_waiters();
                }
                "started" if st.start_pending => {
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
                "playing" => {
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
                            end_track(&mut st);
                            emit = Some((st.playback.clone(), st.callback.clone()));
                        } else if observe_native_progress(&mut st, elapsed, decoded_s) {
                            emit = Some((st.playback.clone(), st.callback.clone()));
                        }
                    }
                }
                "eof" if !persistent && st.input_finished => {
                    if matches!(
                        st.playback.state,
                        PlayerState::Playing | PlayerState::Paused | PlayerState::Buffering
                    ) {
                        end_track(&mut st);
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
                state_ref.lock().unwrap().start_lead_ms = ms;
            }
        }
    }
    lost
}

fn observe_native_progress(st: &mut SharedState, elapsed: f64, decoded_s: f64) -> bool {
    if !st.track_started
        || !st.autoplay
        || !matches!(
            st.playback.state,
            PlayerState::Playing | PlayerState::Buffering
        )
    {
        st.native_elapsed = None;
        st.native_advanced_at = None;
        st.input_starved = false;
        return false;
    }
    if elapsed > decoded_s + 0.05 {
        // From before a flush: it tells nothing about this input.
        st.native_elapsed = None;
        st.native_advanced_at = None;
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

/// Whether ffmpeg lost its input for good, which it reports only in `stderr`: it exits
/// with success. Versions before 6 name just the input, which `drain_tail_capped` replaces
/// by `<url>`, and the error; their warnings begin in the same way.
fn lost_input(stderr: &str) -> bool {
    const ERRORS: [&str; 3] = [
        "Input/output error",
        "Connection reset by peer",
        "timed out",
    ];
    stderr.lines().any(|line| {
        line.contains("Error during demuxing")
            || (line.starts_with("<url>") && ERRORS.iter().any(|e| line.trim_end().ends_with(e)))
    })
}

impl AirPlaySink {
    fn spawn_pcm_pump(
        &self,
        my_gen: u64,
        mut decoder: PlayerProcess,
        mut dec_stdout: tokio::process::ChildStdout,
        dec_stderr_task: Option<JoinHandle<String>>,
    ) -> JoinHandle<()> {
        let stdin_ref = Arc::clone(&self.ctx.cli_stdin);
        let st_ref = Arc::clone(&self.ctx.state);
        let pcm_n = Arc::clone(&self.ctx.pcm_notify);
        let persistent = self.ctx.persistent;

        tokio::spawn(async move {
            let mut buf = vec![0u8; PCM_CHUNK_BYTES];
            // Whether the decoder's output was read to its end.
            let mut complete = false;
            let mut write_failed = false;
            loop {
                let n = match dec_stdout.read(&mut buf).await {
                    Ok(0) => {
                        complete = true;
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => break,
                };
                {
                    let st = st_ref.lock().unwrap();
                    if !st.is_gen_active(Some(my_gen)) {
                        break;
                    }
                }
                let write_res = {
                    let mut sin_guard = stdin_ref.lock().await;
                    match sin_guard.as_mut() {
                        Some(sin) => sin.write_all(&buf[..n]).await,
                        None => break,
                    }
                };
                if write_res.is_err() {
                    write_failed = true;
                    break;
                }
                let mut st = st_ref.lock().unwrap();
                if st.load_gen != my_gen {
                    break;
                }
                st.decoded_bytes += n as u64;
            }
            if !complete {
                // It would wait for ever to write output that nobody reads.
                decoder.kill_group();
            }
            let status = decoder.finish().await;
            let stderr_text = collect_stderr(dec_stderr_task).await;
            // The last lines tell why it ended.
            let mut lines: Vec<&str> = stderr_text.lines().rev().take(20).collect();
            lines.reverse();
            let stderr_tail = without_urls(&lines.join("\n")).into_owned();
            let cb = {
                let mut st = st_ref.lock().unwrap();
                if st.load_gen != my_gen {
                    None
                } else {
                    st.transport_failed |= write_failed;
                    let failed_status = !complete || !status.is_ok_and(|s| s.success());
                    let cut_short = lost_input(&stderr_text);
                    // A clean seek past the end gives no PCM and finishes legitimately.
                    let no_audio = st.decoded_bytes == 0 && (st.track_start <= 0.0 || cut_short);
                    if failed_status || no_audio {
                        if complete && !stderr_tail.is_empty() {
                            tracing::warn!(stderr = %stderr_tail, "ffmpeg AirPlay PCM decoder failed");
                        }
                        st.decode_failed = !write_failed;
                        let snap = mark_error_state(&mut st).then(|| st.playback.clone());
                        pcm_n.notify_waiters();
                        snap.map(|s| (s, st.callback.clone()))
                    } else {
                        st.input_finished = true;
                        st.input_cut_short = cut_short;
                        if st.input_cut_short {
                            tracing::warn!(stderr = %stderr_tail, "AirPlay stream was cut short");
                        }
                        pcm_n.notify_waiters();
                        None
                    }
                }
            };
            let failed = cb.is_some();
            if let Some((snap, Some(cb))) = cb {
                cb(snap);
            }
            if persistent && !failed {
                let silence = vec![0u8; 4096];
                loop {
                    let keep = {
                        let st = st_ref.lock().unwrap();
                        !st.closed
                            && st.load_gen == my_gen
                            && st.input_finished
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
            } else if !persistent && st_ref.lock().unwrap().load_gen == my_gen {
                // Lets cliairplay play what it has and leave the speaker.
                drop(stdin_ref.lock().await.take());
            }
        })
    }

    async fn wait_for_audio_ready(&self, my_gen: u64) -> Result<bool, SinkError> {
        wait_notified_timeout(&self.ctx.pcm_notify, AUDIO_READY_TIMEOUT, || {
            let st = self.ctx.state.lock().unwrap();
            if !st.is_gen_active(Some(my_gen)) {
                Some(Err("AirPlay track stopped before readiness".into()))
            } else if st.decode_failed {
                Some(Err("ffmpeg PCM decode failed".into()))
            } else if st.transport_failed {
                Some(Err("cliairplay failed before audio became ready".into()))
            } else if st.audio_ready {
                Some(Ok(true))
            } else if st.input_finished && st.decoded_bytes == 0 {
                Some(Ok(false))
            } else {
                None
            }
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn load_with_lock(
        &self,
        op_guard: tokio::sync::MutexGuard<'_, ()>,
        url: &str,
        headers: &HashMap<String, String>,
        autoplay: Option<bool>,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), SinkError> {
        let my_gen = {
            let mut st = self.ctx.state.lock().unwrap();
            if st.closed {
                return Err("AirPlay sink is shut down".into());
            }
            st.load_gen = st.load_gen.wrapping_add(1);
            st.load_gen
        };
        self.ctx.pcm_notify.notify_waiters();

        let reused = match self.prepare_transport().await {
            Ok(reused) => reused,
            Err(err) => {
                self.ctx.proxy.clear_grant();
                self.reset_error_state(Some(my_gen));
                return Err(SinkError::OutputUnavailable(err.to_string()));
            }
        };
        // A new cliairplay may still work after one that was reused.
        let output_failed = |err: SinkError| match reused {
            true => err,
            false => SinkError::OutputUnavailable(err.to_string()),
        };
        let resolved_url = match self.prepare_url(url, headers).await {
            Ok(res) => res,
            Err(err) => {
                self.ctx.proxy.clear_grant();
                if !self.ctx.persistent {
                    self.stop_pipeline().await;
                }
                self.reset_error_state(Some(my_gen));
                return Err(err);
            }
        };

        let clamped_start = crate::state::clamp_non_negative(start_time);
        {
            let mut st = self.ctx.state.lock().unwrap();
            if !st.is_gen_active(Some(my_gen)) {
                self.ctx.proxy.clear_grant();
                return st.superseded_load("readiness");
            }
            st.url = Some(url.trim().to_string());
            st.headers = headers.clone();
            st.track_start = clamped_start;
            // A seek keeps what the speaker's own controls set meanwhile.
            st.autoplay = autoplay.unwrap_or(st.autoplay);
            st.metadata = metadata.clone();
            reset_track_state(&mut st);
            st.start_pending = true;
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
        let old_cover = {
            let mut st = self.ctx.state.lock().unwrap();
            st.cover_url.take_if(|url| *url != metadata.artwork_url)
        };
        if old_cover.is_some() {
            // Else a reused cliairplay may keep it, also if there is no new one to send.
            let _ = self.send_pipe_cmd("ARTWORK=\nACTION=SENDMETA\n").await;
        }

        {
            let st = self.ctx.state.lock().unwrap();
            if !st.is_gen_active(Some(my_gen)) {
                return st.superseded_load("launch");
            }
        }

        let ffmpeg_args = ffmpeg_pcm_argv_with_headers(
            &self.options.ffmpeg_bin,
            &resolved_url,
            &HashMap::new(),
            clamped_start,
        );
        let mut cmd = Command::new(&ffmpeg_args[0]);
        strip_proxy_env(&mut cmd);
        // A playlist entry that the proxy could not rewrite then still goes to
        // the proxy, which refuses it, instead of straight to its host.
        confine_http(&mut cmd, &resolved_url);
        cmd.args(&ffmpeg_args[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut decoder = match PlayerProcess::spawn(&mut cmd) {
            Ok(d) => d,
            Err(e) => {
                self.abort_failed_load(my_gen).await;
                return Err(SinkError::OutputUnavailable(format!(
                    "failed spawning ffmpeg PCM decoder: {e}"
                )));
            }
        };
        let Some(dec_stdout) = decoder.stdout() else {
            decoder.kill().await;
            self.abort_failed_load(my_gen).await;
            return Err("ffmpeg stdout missing".into());
        };
        let dec_stderr_task = decoder
            .stderr()
            .map(|se| tokio::spawn(drain_tail_capped(se, DECODER_STDERR_BYTES)));

        let pump_handle = self.spawn_pcm_pump(my_gen, decoder, dec_stdout, dec_stderr_task);
        let mut pump_guard = crate::state::AbortOnDrop(Some(pump_handle));
        {
            let mut rt = self.ctx.rt.lock().await;
            let st = self.ctx.state.lock().unwrap();
            if !st.is_gen_active(Some(my_gen)) {
                return st.superseded_load("launch");
            }
            rt.track_task = pump_guard.0.take();
        }

        // Release op_lock while awaiting `[STATUS] audio` (up to 30s) so concurrent
        // `stop()`/`shutdown()` calls do not block behind a slow or stalled stream.
        drop(op_guard);
        let ready = self.wait_for_audio_ready(my_gen).await;
        let _guard = self.ctx.op_lock.lock().await;
        {
            let st = self.ctx.state.lock().unwrap();
            if !st.is_gen_active(Some(my_gen)) {
                return st.superseded_load("readiness");
            }
        }

        let audio_ready = match ready {
            Ok(v) => v,
            Err(err) => {
                let cli_failed = {
                    let mut st = self.ctx.state.lock().unwrap();
                    let cli_failed = !st.decode_failed && st.transport_failed;
                    // Unless the stream was at fault, do not reuse this cliairplay.
                    st.transport_failed |= !st.decode_failed;
                    cli_failed
                };
                self.abort_failed_load(my_gen).await;
                return Err(if cli_failed { output_failed(err) } else { err });
            }
        };

        if !audio_ready {
            self.stop_track_only().await;
            self.ctx.proxy.clear_grant();
            let emit = {
                let mut st = self.ctx.state.lock().unwrap();
                if st.load_gen == my_gen {
                    end_track(&mut st);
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

        let write_res = {
            let _cmd_guard = self.ctx.cmd_lock.lock().await;
            let (start_ms, effective_autoplay) = {
                let mut st = self.ctx.state.lock().unwrap();
                if !st.is_gen_active(Some(my_gen)) {
                    return st.superseded_load("start");
                }
                let lead = if st.route_protocol == AirPlayProtocol::Raop {
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    now_ms + st.start_lead_ms + 100
                } else {
                    0
                };
                st.start_cmd_sent = true;
                (lead, st.autoplay)
            };
            let mut start_cmd = format!("START_UNIX_MS={start_ms}\nACTION=START\n");
            if !effective_autoplay {
                start_cmd.push_str("ACTION=PAUSE\n");
            }
            write_pipe_cmd_locked(&self.ctx.cmd_pipe, &start_cmd).await
        };
        if let Err(err) = write_res {
            self.ctx.state.lock().unwrap().transport_failed = true;
            self.abort_failed_load(my_gen).await;
            return Err(output_failed(err));
        }

        // Spawn periodic progress updates for AirPlay displays.
        let prog_st = Arc::clone(&self.ctx.state);
        let prog_lock = Arc::clone(&self.ctx.cmd_lock);
        let prog_pipe = Arc::clone(&self.ctx.cmd_pipe);
        let progress_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let (ok, pos, dur) = {
                    let st = prog_st.lock().unwrap();
                    let ended = st.track_started && st.playback.state == PlayerState::Idle;
                    if st.load_gen != my_gen || ended {
                        break;
                    }
                    let ok = st.audio_ready
                        && matches!(
                            st.playback.state,
                            PlayerState::Playing | PlayerState::Paused
                        );
                    (ok, st.pos.current(), st.metadata.duration)
                };
                if !ok {
                    continue;
                }
                let _ = send_pipe_cmd_on(&prog_lock, &prog_pipe, &progress_cmd(dur, pos)).await;
            }
        });
        let mut progress_guard = crate::state::AbortOnDrop(Some(progress_handle));
        {
            let mut rt = self.ctx.rt.lock().await;
            let st = self.ctx.state.lock().unwrap();
            if !st.is_gen_active(Some(my_gen)) {
                return st.superseded_load("start");
            }
            rt.progress_task = progress_guard.0.take();
        }

        // Send the cover in the background: a failure does not fail the load.
        if !metadata.artwork_url.is_empty() {
            let art_url = metadata.artwork_url.clone();
            let ffmpeg = self.options.ffmpeg_bin.clone();
            let allow_loopback = self.options.allow_loopback;
            let cover_path = {
                let rt = self.ctx.rt.lock().await;
                rt.temp_dir.as_ref().map(|d| d.path().join("cover.jpg"))
            };
            if let Some(cover_path) = cover_path {
                let cmd_lock = Arc::clone(&self.ctx.cmd_lock);
                let cmd_pipe = Arc::clone(&self.ctx.cmd_pipe);
                let art_st = Arc::clone(&self.ctx.state);
                // A seek loads the same track: its cover is there already.
                let known = self.ctx.state.lock().unwrap().cover_url.is_some();
                let art_handle = tokio::spawn(async move {
                    let ready = known
                        || prepare_square_artwork_with_policy(
                            &art_url,
                            &cover_path,
                            &ffmpeg,
                            allow_loopback,
                        )
                        .await;
                    if ready {
                        let active = {
                            let mut st = art_st.lock().unwrap();
                            let active = st.is_gen_active(Some(my_gen));
                            if active {
                                st.cover_url = Some(art_url);
                            }
                            active
                        };
                        if active {
                            let line = format!("ARTWORK={}\n", cover_path.to_string_lossy());
                            let _ = send_pipe_cmd_on(&cmd_lock, &cmd_pipe, &line).await;
                        }
                    }
                });
                let mut art_guard = crate::state::AbortOnDrop(Some(art_handle));
                let mut rt = self.ctx.rt.lock().await;
                let st = self.ctx.state.lock().unwrap();
                if !st.is_gen_active(Some(my_gen)) {
                    return st.superseded_load("start");
                }
                rt.artwork_task = art_guard.0.take();
            }
        }

        Ok(())
    }

    async fn set_play_state(&self, playing: bool) -> Result<(), SinkError> {
        let _guard = self.ctx.op_lock.lock().await;
        execute_play_pause_on(
            Some(playing),
            &self.ctx.state,
            &self.ctx.cmd_lock,
            &self.ctx.cmd_pipe,
        )
        .await
    }
}

#[async_trait]
impl AudioBackend for AirPlaySink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.ctx.state.lock().unwrap().callback = Some(cb);
    }

    /// The speaker cannot be asked: this is the level last set here or by the
    /// speaker's own controls, or the one the stream will start at.
    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        let st = self.ctx.state.lock().unwrap();
        Ok(Some((st.volume, st.muted)))
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
        let clamped = crate::state::clamp_volume(level);
        change_volume(&self.ctx, |_, _| (clamped, muted)).await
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
        crate::state::validate_sink_media_url_with_origins(
            url,
            self.options.allow_loopback,
            &self.options.allowed_loopback_origins,
        )?;
        let guard = self.ctx.op_lock.lock().await;
        self.load_with_lock(guard, url, headers, Some(autoplay), start_time, metadata)
            .await
    }

    async fn play(&self) -> Result<(), SinkError> {
        self.set_play_state(true).await
    }

    async fn pause(&self) -> Result<(), SinkError> {
        self.set_play_state(false).await
    }

    async fn seek(&self, position: f64) -> Result<(), SinkError> {
        let guard = self.ctx.op_lock.lock().await;
        let (url, headers, meta) = {
            let st = self.ctx.state.lock().unwrap();
            if st.closed || st.playback.state == PlayerState::Idle {
                return Ok(());
            }
            let Some(url) = st.url.clone() else {
                return Ok(());
            };
            (url, st.headers.clone(), st.metadata.clone())
        };
        let pos = crate::state::clamp_non_negative(position);
        self.load_with_lock(guard, &url, &headers, None, pos, meta)
            .await
    }

    async fn stop(&self) -> Result<(), SinkError> {
        {
            let mut st = self.ctx.state.lock().unwrap();
            if st.closed {
                return Ok(());
            }
            st.load_gen = st.load_gen.wrapping_add(1);
        }
        self.ctx.pcm_notify.notify_waiters();
        let _guard = self.ctx.op_lock.lock().await;
        stop_playback_on(&self.ctx, true).await;
        Ok(())
    }

    async fn shutdown(&self) {
        {
            let mut st = self.ctx.state.lock().unwrap();
            st.closed = true;
            st.load_gen = st.load_gen.wrapping_add(1);
        }
        self.ctx.pcm_notify.notify_waiters();
        let _guard = self.ctx.op_lock.lock().await;
        self.stop_pipeline().await;
        self.ctx.proxy.shutdown().await;
    }

    fn status(&self) -> PlaybackSnapshot {
        let st = self.ctx.state.lock().unwrap();
        let mut s = st.playback.clone();
        s.current_time = st.pos.current();
        s
    }
}

/// ffmpeg names its input in errors, and that URL can hold a proxy token or a
/// signature.
fn without_urls(text: &str) -> std::borrow::Cow<'_, str> {
    static URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)https?://\S+").unwrap());
    URL.replace_all(text, "<url>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffmpeg_errors_are_logged_without_urls() {
        let stderr = "Error opening input file http://127.0.0.1:9/p/t/s?u=http%3A%2F%2F\
                      127.0.0.1%3A8010%2Fmedia%2F0a0b%2Fb0%3Fv%3D1.\nConnection refused";
        assert_eq!(
            without_urls(stderr),
            "Error opening input file <url>\nConnection refused"
        );
    }

    #[test]
    fn dacp_identity_pads_raop_ids_and_hashes_long_ones() {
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

        let mdns = |name: &str| {
            dacp_identity(&AirPlayTarget {
                device_id: format!("mdns:{name}._airplay._tcp.local."),
                ..Default::default()
            })
        };
        assert_ne!(mdns("kitchen"), mdns("office"));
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

        let hostile = AirPlayTarget {
            name: "--auth".into(),
            txt: BTreeMap::from([("am".into(), "--if".into()), ("-x".into(), "1".into())]),
            ..target
        };
        let path = Path::new("/tmp/cmd");
        let argv = cliairplay_argv("cliairplay", &hostile, path, 600, 0.5, false, None);
        assert!(argv.windows(2).any(|w| w == ["--name", "auth"]));
        assert!(!argv
            .iter()
            .any(|a| a == "--if" || a == "--am" || a.starts_with("-x")));

        let mut hdrs = HashMap::new();
        hdrs.insert("Referer".into(), "https://cdn.example/".into());
        let ff = ffmpeg_pcm_argv_with_headers("ffmpeg", "http://x/a.mp3", &hdrs, 12.5);
        assert!(ff.windows(2).any(|w| w == ["-ss", "12.500"]));
        assert!(ff
            .windows(2)
            .any(|w| w == ["-protocol_whitelist", "http,tcp,crypto"]));
        assert!(ff
            .windows(2)
            .any(|w| w == ["-format_whitelist", AUDIO_STREAM_DEMUXERS]));
        let fwl_pos = ff.iter().position(|a| a == "-format_whitelist").unwrap();
        assert!(!ff[fwl_pos + 1].contains("rtsp") && !ff[fwl_pos + 1].contains("ffconcat"));
        assert!(ff.windows(2).any(|w| w == ["-reconnect", "1"]));
        let wl_pos = ff.iter().position(|a| a == "-protocol_whitelist").unwrap();
        assert!(!ff[wl_pos + 1].contains("https") && !ff[wl_pos + 1].contains("file"));
        assert!(ff
            .windows(2)
            .any(|w| w == ["-headers", "Referer: https://cdn.example/\r\n"]));
    }

    #[test]
    fn parses_cliairplay_status_lines_and_native_progress() {
        let st = parse_cliairplay_line("[STATUS] playing elapsed_ms=12340 route=airplay2").unwrap();
        assert_eq!(st.name, "playing");
        assert_eq!(st.values.get("elapsed_ms").unwrap(), "12340");

        for protocol in ["raop", "airplay2", "airplay2-compat", "auto"] {
            assert_eq!(
                AirPlayProtocol::from_name(protocol).unwrap().as_str(),
                protocol
            );
        }

        let state = Arc::new(Mutex::new(SharedState {
            start_pending: true,
            autoplay: false,
            ..SharedState::default()
        }));
        let pcm_n = Arc::new(Notify::new());
        let flush_n = Arc::new(Notify::new());
        process_cliairplay_line("[STATUS] started", &state, &pcm_n, &flush_n, true);
        assert_eq!(state.lock().unwrap().playback.state, PlayerState::Paused);
        process_cliairplay_line("player latency is 450 ms", &state, &pcm_n, &flush_n, true);
        assert_eq!(state.lock().unwrap().start_lead_ms, 450);

        // A persistent track ends once cliairplay has played all that was decoded.
        {
            let mut st = state.lock().unwrap();
            st.autoplay = true;
            st.input_finished = true;
            st.decoded_bytes = 2 * PCM_BYTES_PER_SECOND as u64;
            st.playback.state = PlayerState::Playing;
        }
        let playing = |ms| {
            let line = format!("[STATUS] playing elapsed_ms={ms}");
            process_cliairplay_line(&line, &state, &pcm_n, &flush_n, true);
            state.lock().unwrap().playback.clone()
        };
        assert_eq!(playing(1900).state, PlayerState::Playing);
        let end = playing(2000);
        assert_eq!(end.idle_reason, Some(IdleReason::Finished));
        assert_eq!(end.current_time, 2.0);
    }

    #[tokio::test]
    async fn airplay_sink_rejects_untrusted_loopback_and_allows_trusted_origin() {
        let opts = AirPlayOptions {
            cliairplay_bin: "nonexistent-cliairplay-bin".into(),
            ffmpeg_bin: "nonexistent-ffmpeg-bin".into(),
            allowed_loopback_origins: vec![("127.0.0.1".into(), 8010)],
            ..AirPlayOptions::default()
        };
        // Arbitrary loopback service (:8011) is rejected before touching transport.
        let target = AirPlayTarget {
            host: "192.168.1.50".into(),
            ..Default::default()
        };
        let sink = AirPlaySink::new(target, opts);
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
        // Trusted origin (:8010) passes URL policy, reaches pipeline launch, and clears url/headers on error.
        let mut stale_hdrs = HashMap::new();
        stale_hdrs.insert("Authorization".into(), "Bearer secret-prev".into());
        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.url = Some("http://192.168.1.99/old.mp3".into());
            st.headers = stale_hdrs.clone();
        }
        let allowed_err = sink
            .load(
                "http://127.0.0.1:8010/manifest/1.mpd",
                "audio/mpeg",
                &stale_hdrs,
                true,
                0.0,
                SinkMetadata::default(),
            )
            .await
            .unwrap_err();
        assert!(
            allowed_err
                .to_string()
                .contains("failed spawning cliairplay"),
            "trusted origin should pass validation and reach cliairplay spawn: {allowed_err}"
        );
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Idle);
        assert_eq!(snap.idle_reason, Some(IdleReason::Error));
        {
            let st = sink.ctx.state.lock().unwrap();
            assert!(st.url.is_none());
            assert!(st.headers.is_empty());
        }
    }

    #[tokio::test]
    async fn stop_during_readiness_wait_does_not_block_on_op_lock() {
        use std::os::unix::fs::PermissionsExt;

        let script_dir = tempfile::tempdir().unwrap();
        let cli_script = script_dir.path().join("mock-cli.sh");
        let ff_script = script_dir.path().join("mock-ff.sh");
        // Minimal mock cliairplay: opens --cmdpipe and drains stdin/pipe without emitting `[STATUS] audio`.
        std::fs::write(
            &cli_script,
            "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--cmdpipe\" ]; then pipe=\"$2\"; shift 2; else shift; fi\ndone\n[ -n \"$pipe\" ] && cat \"$pipe\" >/dev/null &\nwait\n",
        )
        .unwrap();
        std::fs::write(&ff_script, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&cli_script, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ff_script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let opts = AirPlayOptions {
            persistent: true,
            allow_loopback: true,
            cliairplay_bin: cli_script.to_string_lossy().into_owned(),
            ffmpeg_bin: ff_script.to_string_lossy().into_owned(),
            ..AirPlayOptions::default()
        };
        let target = AirPlayTarget {
            host: "192.168.1.50".into(),
            ..Default::default()
        };
        let sink = Arc::new(AirPlaySink::new(target, opts));

        let sink_load = Arc::clone(&sink);
        let load_task = tokio::spawn(async move {
            sink_load
                .load(
                    "http://192.168.1.50/a.mp3",
                    "audio/mpeg",
                    &HashMap::new(),
                    true,
                    0.0,
                    SinkMetadata::default(),
                )
                .await
        });

        // Wait until load_with_lock reaches Buffering + track_task stored (meaning op_lock has been dropped
        // and wait_for_audio_ready is now parked waiting on `[STATUS] audio`).
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if sink.status().state == PlayerState::Buffering
                && sink.ctx.rt.lock().await.track_task.is_some()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "load() never entered readiness wait: {:?}",
                sink.status()
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let stop_res = tokio::time::timeout(Duration::from_secs(1), sink.stop()).await;
        assert!(
            stop_res.is_ok(),
            "stop() stalled instead of waking wait_for_audio_ready"
        );
        tokio::time::timeout(Duration::from_secs(1), load_task)
            .await
            .expect("load_task did not exit promptly after stop()")
            .unwrap()
            .unwrap();
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Cancelled));

        sink.shutdown().await;
    }

    #[tokio::test]
    async fn airplay_proxy_survives_stop_pipeline_and_shuts_down_with_backend() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nhello-airplay",
                        )
                        .await;
                }
            }
        });

        let opts = AirPlayOptions {
            allow_loopback: false,
            allowed_loopback_origins: vec![("127.0.0.1".into(), mock_port)],
            ..AirPlayOptions::default()
        };
        let sink = AirPlaySink::new(AirPlayTarget::default(), opts);

        let resolved1 = sink
            .ctx
            .proxy
            .prepare_url(
                &format!("http://127.0.0.1:{mock_port}/a.mp3"),
                &HashMap::new(),
                false,
                &sink.options.allowed_loopback_origins,
            )
            .await
            .unwrap();
        let resp1 = reqwest::get(&resolved1).await.unwrap();
        assert_eq!(resp1.status(), reqwest::StatusCode::OK);
        assert_eq!(resp1.bytes().await.unwrap().as_ref(), b"hello-airplay");

        // Pipeline teardown between tracks must clear grants without stopping the proxy server.
        sink.stop_pipeline().await;
        let stale_resp = reqwest::get(&resolved1).await.unwrap();
        assert_eq!(stale_resp.status(), reqwest::StatusCode::FORBIDDEN);
        let resolved2 = sink
            .ctx
            .proxy
            .prepare_url(
                &format!("http://127.0.0.1:{mock_port}/b.mp3"),
                &HashMap::new(),
                false,
                &sink.options.allowed_loopback_origins,
            )
            .await
            .unwrap();
        let resp2 = reqwest::get(&resolved2).await.unwrap();
        assert_eq!(resp2.status(), reqwest::StatusCode::OK);
        assert_eq!(resp2.bytes().await.unwrap().as_ref(), b"hello-airplay");

        // Backend shutdown tears down the proxy listener and rejects later loads.
        sink.shutdown().await;
        assert!(reqwest::get(&resolved2).await.is_err());
        let post_shutdown = sink
            .load(
                &format!("http://127.0.0.1:{mock_port}/c.mp3"),
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata::default(),
            )
            .await
            .unwrap_err();
        assert!(
            post_shutdown.to_string().contains("shut down"),
            "{post_shutdown}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn play_and_pause_defer_before_start_cmd_and_send_after_start_cmd() {
        let (writer, mut commands) = pipe::pipe().unwrap();

        let sink = AirPlaySink::new(AirPlayTarget::default(), AirPlayOptions::default());
        *sink.ctx.cmd_pipe.lock().await = Some(writer);
        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.playback.state = PlayerState::Buffering;
            st.autoplay = true;
            st.start_pending = true;
            st.start_cmd_sent = false;
        }

        // Before load_with_lock sends ACTION=START, pause() must defer by updating autoplay without writing to pipe.
        sink.pause().await.unwrap();
        assert!(!sink.ctx.state.lock().unwrap().autoplay);
        assert!(read_commands(&mut commands).await.is_empty());

        // Once load_with_lock writes ACTION=START (start_cmd_sent == true), even before [STATUS] started,
        // pause() and play() must write ACTION=PAUSE / ACTION=PLAY to the pipe.
        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.autoplay = true;
            st.start_cmd_sent = true;
            st.playback.state = PlayerState::Buffering;
        }
        sink.pause().await.unwrap();
        {
            let st = sink.ctx.state.lock().unwrap();
            assert!(!st.autoplay);
            assert_eq!(st.playback.state, PlayerState::Paused);
        }
        sink.play().await.unwrap();
        {
            let st = sink.ctx.state.lock().unwrap();
            assert!(st.autoplay);
            assert_eq!(st.playback.state, PlayerState::Buffering);
        }
        assert_eq!(
            read_commands(&mut commands).await,
            "ACTION=PAUSE\nACTION=PLAY\n"
        );

        sink.shutdown().await;
    }

    #[tokio::test]
    async fn dacp_control_play_pause_and_stop_clear_proxy_grant_and_state() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
            }
        });

        let opts = AirPlayOptions {
            persistent: false,
            allow_loopback: false,
            allowed_loopback_origins: vec![("127.0.0.1".into(), port)],
            ..AirPlayOptions::default()
        };
        let sink = AirPlaySink::new(AirPlayTarget::default(), opts);

        let (writer, mut commands) = pipe::pipe().unwrap();
        *sink.ctx.cmd_pipe.lock().await = Some(writer);

        let mut hdrs = HashMap::new();
        hdrs.insert("Authorization".into(), "Bearer secret".into());
        let proxy_url = sink
            .ctx
            .proxy
            .prepare_url(
                &format!("http://127.0.0.1:{port}/track.mp3"),
                &hdrs,
                false,
                &sink.options.allowed_loopback_origins,
            )
            .await
            .unwrap();
        assert_eq!(
            reqwest::get(&proxy_url).await.unwrap().status(),
            reqwest::StatusCode::OK
        );

        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.url = Some(format!("http://127.0.0.1:{port}/track.mp3"));
            st.headers = hdrs;
            st.playback.state = PlayerState::Buffering;
            st.autoplay = true;
            st.start_pending = true;
            st.start_cmd_sent = false;
        }

        // Toggle before start_cmd_sent defers via autoplay without writing to cmd_pipe.
        let ctx = &sink.ctx;
        dispatch_dacp_action(DacpAction::PlayPause, ctx).await;
        assert!(!sink.ctx.state.lock().unwrap().autoplay);
        assert!(read_commands(&mut commands).await.is_empty());

        // Play / pause after start_cmd_sent writes pipe commands even while start_pending.
        sink.ctx.state.lock().unwrap().start_cmd_sent = true;
        dispatch_dacp_action(DacpAction::Play, ctx).await;
        assert_eq!(sink.status().state, PlayerState::Buffering);
        dispatch_dacp_action(DacpAction::Pause, ctx).await;
        assert_eq!(sink.status().state, PlayerState::Paused);

        // DACP stop in !persistent mode clears state/grant, tears down cmd_pipe, and sends ACTION=STOP.
        dispatch_dacp_action(DacpAction::Stop, ctx).await;
        {
            let st = sink.ctx.state.lock().unwrap();
            assert!(st.url.is_none());
            assert!(st.headers.is_empty());
            assert_eq!(st.playback.state, PlayerState::Idle);
            assert_eq!(st.playback.idle_reason, Some(IdleReason::Cancelled));
        }
        assert!(sink.ctx.cmd_pipe.lock().await.is_none());
        assert_eq!(
            read_commands(&mut commands).await,
            "ACTION=PLAY\nACTION=PAUSE\nACTION=STOP\n"
        );
        assert_eq!(
            reqwest::get(&proxy_url).await.unwrap().status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // DACP stop when st.closed == true is a no-op and must not overwrite playback state.
        sink.ctx.state.lock().unwrap().closed = true;
        sink.ctx.state.lock().unwrap().playback.idle_reason = Some(IdleReason::Error);
        dispatch_dacp_action(DacpAction::Stop, ctx).await;
        assert_eq!(
            sink.ctx.state.lock().unwrap().playback.idle_reason,
            Some(IdleReason::Error)
        );

        sink.shutdown().await;
        server.abort();
    }

    #[tokio::test]
    async fn volume_reads_back_the_level_it_was_set_to() {
        let sink = AirPlaySink::new(AirPlayTarget::default(), AirPlayOptions::default());
        sink.initialize_volume().await.unwrap();
        assert_eq!(sink.read_volume().await, Ok(Some((0.25, false))));
        sink.set_volume(0.6, true).await.unwrap();
        assert_eq!(sink.read_volume().await, Ok(Some((0.6, true))));
    }

    #[tokio::test]
    async fn a_volume_set_while_cliairplay_starts_is_sent_once_its_pipe_opens() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let spawned = dir.path().join("spawned");
        let pipe_go = dir.path().join("pipe.go");
        let cmd_log = dir.path().join("cmds.log");
        let mock_cli = dir.path().join("mock-cli.sh");
        let mock_ff = dir.path().join("mock-ff.sh");
        // Mock cliairplay: signals it has started, then waits for the test
        // before opening --cmdpipe, logging every command it reads.
        let cli_script = format!(
            "#!/bin/sh\ncmd=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--cmdpipe\" ]; then cmd=\"$2\"; shift 2; else shift; fi\ndone\ncat >/dev/null &\ntouch \"{spawned}\"\nwhile [ ! -f \"{pipe_go}\" ]; do sleep 0.01; done\nwhile IFS= read -r line; do\n  echo \"$line\" >> \"{cmd_log}\"\ndone < \"$cmd\"\n",
            spawned = spawned.display(),
            pipe_go = pipe_go.display(),
            cmd_log = cmd_log.display(),
        );
        std::fs::write(&mock_cli, cli_script).unwrap();
        let ff_log = dir.path().join("ff.log");
        let ff_script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$http_proxy\" \"$@\" > '{}'\nhead -c 65536 /dev/zero\nsleep 30\n",
            ff_log.display()
        );
        std::fs::write(&mock_ff, ff_script).unwrap();
        std::fs::set_permissions(&mock_cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_ff, std::fs::Permissions::from_mode(0o755)).unwrap();

        let opts = AirPlayOptions {
            cliairplay_bin: mock_cli.to_string_lossy().into_owned(),
            ffmpeg_bin: mock_ff.to_string_lossy().into_owned(),
            allow_loopback: true,
            ..Default::default()
        };
        let target = AirPlayTarget {
            host: "192.168.1.50".into(),
            ..Default::default()
        };
        let sink = Arc::new(AirPlaySink::new(target, opts));
        let sink_load = Arc::clone(&sink);
        let load_task = tokio::spawn(async move {
            sink_load
                .load(
                    "http://127.0.0.1:9/dummy.mp3",
                    "audio/mpeg",
                    &HashMap::new(),
                    true,
                    0.0,
                    SinkMetadata::default(),
                )
                .await
        });

        // cliairplay is running with the old level in its argv, and its
        // command pipe is not open yet: this level has nowhere to go.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !spawned.exists() {
            assert!(Instant::now() < deadline, "mock cliairplay never started");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        sink.set_volume(0.8, false).await.unwrap();
        std::fs::write(&pipe_go, b"1").unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let cmds = std::fs::read_to_string(&cmd_log).unwrap_or_default();
            if cmds.contains("VOLUME=80\n") {
                break;
            }
            assert!(Instant::now() < deadline, "expected VOLUME=80 in {cmds:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // `ffmpeg` is given the server of its input as its HTTP proxy.
        let deadline = Instant::now() + Duration::from_secs(5);
        let log = loop {
            let log = std::fs::read_to_string(&ff_log).unwrap_or_default();
            // Its last argument.
            if log.ends_with("pipe:1\n") {
                break log;
            }
            assert!(Instant::now() < deadline, "unexpected arguments: {log:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let (proxy, args) = log.split_once('\n').unwrap();
        assert!(proxy.starts_with("http://127.0.0.1:"), "{log}");
        assert!(args.contains(&format!("{proxy}/")), "{log}");

        load_task.abort();
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn load_with_lock_re_reads_autoplay_and_allows_play_before_started_status() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let audio_go = dir.path().join("audio.go");
        let started_go = dir.path().join("started.go");
        let cmd_log = dir.path().join("cmds.log");
        let mock_cli = dir.path().join("mock-cli.sh");
        let mock_ff = dir.path().join("mock-ff.sh");

        let cli_script = format!(
            "#!/bin/sh\nset -e\ncmd=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--cmdpipe\" ]; then cmd=\"$2\"; shift 2; else shift; fi\ndone\necho \"[STATUS] route protocol=airplay2\"\ncat >/dev/null &\npcm_pid=$!\n{{\n  while [ ! -f \"{audio_go}\" ]; do sleep 0.01; done\n  echo \"[STATUS] audio\"\n}} &\nwhile IFS= read -r line; do\n  echo \"$line\" >> \"{cmd_log}\"\n  if [ \"$line\" = \"ACTION=START\" ]; then\n    {{\n      while [ ! -f \"{started_go}\" ]; do sleep 0.01; done\n      echo \"[STATUS] started\"\n    }} &\n  fi\ndone < \"$cmd\"\nwait $pcm_pid 2>/dev/null || true\n",
            audio_go = audio_go.display(),
            started_go = started_go.display(),
            cmd_log = cmd_log.display(),
        );
        let ff_script = "#!/bin/sh\nhead -c 65536 /dev/zero\nsleep 30\n";
        std::fs::write(&mock_cli, cli_script).unwrap();
        std::fs::write(&mock_ff, ff_script).unwrap();
        std::fs::set_permissions(&mock_cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_ff, std::fs::Permissions::from_mode(0o755)).unwrap();

        let opts = AirPlayOptions {
            cliairplay_bin: mock_cli.to_string_lossy().into_owned(),
            ffmpeg_bin: mock_ff.to_string_lossy().into_owned(),
            allow_loopback: true,
            ..Default::default()
        };
        let target = AirPlayTarget {
            host: "192.168.1.50".into(),
            ..Default::default()
        };
        let sink = Arc::new(AirPlaySink::new(target, opts));
        let sink_load = Arc::clone(&sink);
        let load_task = tokio::spawn(async move {
            sink_load
                .load(
                    "http://127.0.0.1:9/dummy.mp3",
                    "audio/mpeg",
                    &HashMap::new(),
                    true,
                    0.0,
                    SinkMetadata::default(),
                )
                .await
        });

        // Wait until load_with_lock has entered wait_for_audio_ready (op_lock released, !start_cmd_sent).
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let ready = {
                let st = sink.ctx.state.lock().unwrap();
                st.playback.state == PlayerState::Buffering && !st.start_cmd_sent
            };
            let has_task = sink.ctx.rt.lock().await.track_task.is_some();
            if ready && has_task {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for Buffering state"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Calling pause() before ACTION=START must mutate st.autoplay without writing ACTION=PAUSE yet.
        sink.pause().await.unwrap();
        assert!(!sink.ctx.state.lock().unwrap().autoplay);
        let pre_start_cmds = std::fs::read_to_string(&cmd_log).unwrap_or_default();
        assert!(!pre_start_cmds.contains("ACTION=PAUSE"), "{pre_start_cmds}");

        // Release [STATUS] audio and wait for load_with_lock to send ACTION=START and complete.
        std::fs::write(&audio_go, b"1").unwrap();
        tokio::time::timeout(Duration::from_secs(5), load_task)
            .await
            .expect("load_task timed out after audio ready")
            .unwrap()
            .unwrap();

        let start_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let start_cmds = std::fs::read_to_string(&cmd_log).unwrap_or_default();
            if start_cmds.contains("ACTION=START\nACTION=PAUSE\n") {
                break;
            }
            assert!(
                Instant::now() < start_deadline,
                "expected ACTION=START+PAUSE in {start_cmds}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Before [STATUS] started arrives (start_pending == true), play() must write ACTION=PLAY.
        assert!(sink.ctx.state.lock().unwrap().start_pending);
        assert!(sink.ctx.state.lock().unwrap().start_cmd_sent);
        sink.play().await.unwrap();
        let play_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let cmds = std::fs::read_to_string(&cmd_log).unwrap_or_default();
            if cmds.contains("ACTION=PLAY\n") {
                break;
            }
            assert!(
                Instant::now() < play_deadline,
                "expected ACTION=PLAY in {cmds}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        std::fs::write(&started_go, b"1").unwrap();
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn stop_playback_on_does_not_clobber_superseding_load_gen() {
        let (writer, mut commands) = pipe::pipe().unwrap();

        let sink = Arc::new(AirPlaySink::new(
            AirPlayTarget::default(),
            AirPlayOptions::default(),
        ));
        *sink.ctx.cmd_pipe.lock().await = Some(writer);
        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.load_gen = 1;
            st.url = Some("http://example.com/old.mp3".into());
            st.playback.state = PlayerState::Playing;
        }

        // Hold rt lock so stop_playback_on suspends before stop_track_only_if_gen.
        let rt_guard = sink.ctx.rt.lock().await;
        let sink_stop = Arc::clone(&sink);
        let stop_task = tokio::spawn(async move {
            stop_playback_on(&sink_stop.ctx, false).await;
        });

        // Wait until stop_playback_on applies its initial load_gen bump & mark_cancelled_state.
        let deadline = Instant::now() + Duration::from_secs(2);
        while sink.ctx.state.lock().unwrap().load_gen < 2 {
            assert!(
                Instant::now() < deadline,
                "stop_playback_on did not advance load_gen"
            );
            tokio::task::yield_now().await;
        }

        // Simulate a superseding load advancing load_gen and populating new track state.
        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.load_gen = st.load_gen.wrapping_add(1);
            st.url = Some("http://example.com/new.mp3".into());
            st.playback.state = PlayerState::Buffering;
            st.start_pending = true;
        }
        drop(rt_guard);

        tokio::time::timeout(Duration::from_secs(2), stop_task)
            .await
            .expect("stop_task timed out")
            .unwrap();

        {
            let st = sink.ctx.state.lock().unwrap();
            assert_eq!(st.url.as_deref(), Some("http://example.com/new.mp3"));
            assert_eq!(st.playback.state, PlayerState::Buffering);
            assert!(st.start_pending);
        }
        assert!(read_commands(&mut commands).await.is_empty());

        sink.shutdown().await;
    }

    #[tokio::test]
    async fn stop_playback_on_non_persistent_does_not_clobber_superseding_pipeline_or_grant() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",
                    )
                    .await;
            }
        });

        let (writer, mut commands) = pipe::pipe().unwrap();
        let pipeline_dir = tempfile::tempdir().unwrap();
        let pipeline_dir_path = pipeline_dir.path().to_path_buf();

        let opts = AirPlayOptions {
            persistent: false,
            allow_loopback: false,
            allowed_loopback_origins: vec![("127.0.0.1".into(), port)],
            ..AirPlayOptions::default()
        };
        let sink = Arc::new(AirPlaySink::new(AirPlayTarget::default(), opts));
        *sink.ctx.cmd_pipe.lock().await = Some(writer);
        sink.ctx.rt.lock().await.temp_dir = Some(pipeline_dir);
        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.load_gen = 1;
            st.url = Some(format!("http://127.0.0.1:{port}/old.mp3"));
            st.playback.state = PlayerState::Playing;
        }

        // Hold rt lock so !persistent stop_playback_on suspends inside stop_pipeline_if_gen.
        let rt_guard = sink.ctx.rt.lock().await;
        let sink_stop = Arc::clone(&sink);
        let stop_task = tokio::spawn(async move {
            stop_playback_on(&sink_stop.ctx, false).await;
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        while sink.ctx.state.lock().unwrap().load_gen < 2 {
            assert!(
                Instant::now() < deadline,
                "stop_playback_on did not advance load_gen"
            );
            tokio::task::yield_now().await;
        }

        // Simulate a superseding load advancing load_gen and creating a new proxy grant.
        let new_proxy_url = sink
            .ctx
            .proxy
            .prepare_url(
                &format!("http://127.0.0.1:{port}/new.mp3"),
                &HashMap::new(),
                false,
                &sink.options.allowed_loopback_origins,
            )
            .await
            .unwrap();
        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.load_gen = st.load_gen.wrapping_add(1);
            st.url = Some(format!("http://127.0.0.1:{port}/new.mp3"));
            st.playback.state = PlayerState::Buffering;
            st.start_pending = true;
        }
        drop(rt_guard);

        tokio::time::timeout(Duration::from_secs(2), stop_task)
            .await
            .expect("stop_task timed out")
            .unwrap();

        assert!(sink.ctx.cmd_pipe.lock().await.is_some());
        assert!(sink.ctx.rt.lock().await.temp_dir.is_some());
        assert!(pipeline_dir_path.exists());
        assert!(read_commands(&mut commands).await.is_empty());
        let grant_resp = reqwest::get(&new_proxy_url).await.unwrap();
        assert_eq!(grant_resp.status(), reqwest::StatusCode::OK);

        sink.shutdown().await;
        srv.abort();
    }

    /// What was written to the command pipe since the last call.
    async fn read_commands(commands: &mut pipe::Receiver) -> String {
        let mut buf = vec![0; 4096];
        let wait = Duration::from_millis(50);
        let n = tokio::time::timeout(wait, commands.read(&mut buf)).await;
        buf.truncate(n.map_or(0, |n| n.unwrap()));
        String::from_utf8(buf).unwrap()
    }

    /// A sink whose decoder never stops writing and whose cliairplay reads one
    /// byte of audio, then runs the shell script `cli` with the command pipe
    /// open as descriptor 3.
    fn mock_sink(dir: &Path, cli: &str) -> Arc<AirPlaySink> {
        mock_sink_with(dir, cli, true)
    }

    fn mock_sink_with(dir: &Path, cli: &str, persistent: bool) -> Arc<AirPlaySink> {
        let find_pipe = "while [ $# -gt 0 ]; do [ \"$1\" = --cmdpipe ] && cmd=\"$2\"; shift; done";
        let options = AirPlayOptions {
            cliairplay_bin: write_script(
                dir,
                "cli.sh",
                &format!("{find_pipe}\nexec 3< \"$cmd\"\nhead -c 1 >/dev/null\n{cli}"),
            ),
            ffmpeg_bin: write_script(dir, "ff.sh", "exec cat /dev/zero"),
            allow_loopback: true,
            persistent,
            ..Default::default()
        };
        let target = AirPlayTarget {
            host: "192.168.1.50".into(),
            ..Default::default()
        };
        Arc::new(AirPlaySink::new(target, options))
    }

    async fn wait_for_end(sink: &AirPlaySink) {
        let idle = || sink.status().state == PlayerState::Idle;
        crate::upnp::tests::wait_until("the end", idle).await;
    }

    async fn load_dummy(sink: &AirPlaySink) -> Result<(), SinkError> {
        let headers = HashMap::new();
        let load = sink.load(
            "http://127.0.0.1:9/dummy.mp3",
            "audio/mpeg",
            &headers,
            true,
            0.0,
            SinkMetadata::default(),
        );
        tokio::time::timeout(Duration::from_secs(10), load)
            .await
            .expect("load hangs")
    }

    #[tokio::test]
    async fn load_works_while_cliairplay_reads_no_audio() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
while IFS= read -r line; do
  case "$line" in
    ACTION=START) echo "[STATUS] started" ;;
    ACTION=FLUSH) echo "[STATUS] flushed"; (sleep 0.3; echo "[STATUS] audio") & ;;
  esac
done <&3"#;
        let sink = mock_sink(dir.path(), cli);
        load_dummy(&sink).await.unwrap();
        // Let the pump fill the pipe and block on it.
        tokio::time::sleep(Duration::from_millis(300)).await;
        load_dummy(&sink).await.unwrap();
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn cliairplay_exiting_mid_track_ends_playback_with_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
while IFS= read -r line; do
  [ "$line" = ACTION=START ] && echo "[STATUS] started" && sleep 0.3 && exit 1
done <&3"#;
        let sink = mock_sink(dir.path(), cli);
        load_dummy(&sink).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while sink.status().state != PlayerState::Idle {
            assert!(Instant::now() < deadline, "{:?}", sink.status());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_pause_at_the_speaker_during_a_seek_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
while IFS= read -r line; do
  case "$line" in
    ACTION=START) echo "[STATUS] started" ;;
    ACTION=FLUSH) sleep 0.4; echo "[STATUS] flushed"; (sleep 0.2; echo "[STATUS] audio") & ;;
  esac
done <&3"#;
        let sink = mock_sink(dir.path(), cli);
        load_dummy(&sink).await.unwrap();
        let sink_seek = Arc::clone(&sink);
        let seek = tokio::spawn(async move { sink_seek.seek(30.0).await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        dispatch_dacp_action(DacpAction::PlayPause, &sink.ctx).await;
        seek.await.unwrap().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while sink.status().state == PlayerState::Buffering && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(sink.status().state, PlayerState::Paused);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_stop_at_the_speaker_during_a_load_is_not_a_load_error() {
        let dir = tempfile::tempdir().unwrap();
        let sink = mock_sink(dir.path(), "exec sleep 30");
        let sink_stop = Arc::clone(&sink);
        let stop = tokio::spawn(async move {
            while !sink_stop.ctx.state.lock().unwrap().start_pending {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            dispatch_dacp_action(DacpAction::Stop, &sink_stop.ctx).await;
        });
        load_dummy(&sink).await.unwrap();
        stop.await.unwrap();
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Cancelled));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_stream_that_is_cut_short_ends_with_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
while IFS= read -r line; do
  [ "$line" = ACTION=START ] && echo "[STATUS] started" && sleep 0.3 \
    && echo "[STATUS] playing elapsed_ms=2000"
done <&3"#;
        for (stderr, reason) in [
            ("", IdleReason::Finished),
            (
                "http://127.0.0.1:9/a: corrupt input packet in stream 0",
                IdleReason::Finished,
            ),
            (
                "http://127.0.0.1:9/a: Input/output error",
                IdleReason::Error,
            ),
            (
                "[in#0/mp3 @ 0x5] Error during demuxing: Input/output error",
                IdleReason::Error,
            ),
        ] {
            let sink = mock_sink(dir.path(), cli);
            // Like ffmpeg, which succeeds even after its input broke off.
            let body = format!("#!/bin/sh\nhead -c 17640 /dev/zero\necho '{stderr}' >&2\n");
            std::fs::write(dir.path().join("ff.sh"), body).unwrap();
            load_dummy(&sink).await.unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while sink.status().state != PlayerState::Idle {
                assert!(Instant::now() < deadline, "{:?}", sink.status());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(sink.status().idle_reason, Some(reason));
            sink.shutdown().await;
        }
    }

    #[tokio::test]
    async fn a_seek_whose_stream_breaks_off_before_any_audio_fails() {
        let dir = tempfile::tempdir().unwrap();
        let sink = mock_sink(dir.path(), "exec sleep 30");
        let body = "#!/bin/sh\necho 'Error during demuxing: Input/output error' >&2\n";
        std::fs::write(dir.path().join("ff.sh"), body).unwrap();
        let url = "http://127.0.0.1:9/dummy.mp3";
        let (headers, meta) = (HashMap::new(), SinkMetadata::default());
        let load = sink.load(url, "audio/mpeg", &headers, true, 120.0, meta);
        let result = tokio::time::timeout(Duration::from_secs(10), load).await;
        assert!(result.unwrap().is_err());
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_transport_that_takes_no_commands_is_not_reused() {
        let dir = tempfile::tempdir().unwrap();
        // Closes the command pipe but lives on.
        let cli = "exec 3<&-\necho \"[STATUS] audio\"\nexec sleep 30";
        let sink = mock_sink(dir.path(), cli);
        assert!(load_dummy(&sink).await.is_err());
        sink.stop().await.unwrap();
        assert!(sink.ctx.state.lock().unwrap().transport_failed);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_failed_pipe_write_is_an_error() {
        let (ours, reader) = pipe::pipe().unwrap();
        drop(reader);
        let pipe = AsyncMutex::new(Some(ours));
        // A child that another test forks holds a copy of the reader until its exec.
        let deadline = Instant::now() + Duration::from_secs(5);
        while write_pipe_cmd_locked(&pipe, "ACTION=PLAY\n").await.is_ok() {
            assert!(Instant::now() < deadline, "writes go on without a reader");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn volume_is_stored_under_the_command_lock_and_mute_keeps_the_level() {
        let sink = Arc::new(AirPlaySink::new(
            AirPlayTarget::default(),
            AirPlayOptions::default(),
        ));
        sink.set_volume(0.6, false).await.unwrap();
        // As while cliairplay starts and the current level is sent to it.
        let starting = sink.ctx.cmd_lock.lock().await;
        let sink_set = Arc::clone(&sink);
        let set = tokio::spawn(async move { sink_set.set_volume(0.8, false).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sink.read_volume().await, Ok(Some((0.6, false))));
        drop(starting);
        set.await.unwrap().unwrap();

        dispatch_dacp_action(DacpAction::Mute, &sink.ctx).await;
        assert_eq!(sink.read_volume().await, Ok(Some((0.8, true))));
        dispatch_dacp_action(DacpAction::MuteToggle, &sink.ctx).await;
        assert_eq!(sink.read_volume().await, Ok(Some((0.8, false))));
    }

    #[tokio::test]
    async fn cliairplay_exiting_during_a_seek_does_not_end_playback() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
while IFS= read -r line; do
  case "$line" in
    ACTION=START) echo "[STATUS] started" ;;
    ACTION=FLUSH) exit 1 ;;
  esac
done <&3"#;
        let sink = mock_sink(dir.path(), cli);
        load_dummy(&sink).await.unwrap();
        let ended = Arc::new(Mutex::new(false));
        let ended_cb = Arc::clone(&ended);
        sink.set_status_callback(Arc::new(move |snap| {
            *ended_cb.lock().unwrap() |= snap.state == PlayerState::Idle;
        }))
        .await;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sink.ctx.state.lock().unwrap().track_started {
            assert!(Instant::now() < deadline, "the track never started");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::timeout(Duration::from_secs(10), sink.seek(5.0))
            .await
            .expect("seek hangs")
            .unwrap();
        assert!(!*ended.lock().unwrap());
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn an_error_line_mid_track_stops_a_cliairplay_that_lives_on() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"exec 4<&0
echo "[STATUS] audio"
while IFS= read -r line; do
  [ "$line" = ACTION=START ] && echo "[STATUS] started" && sleep 0.3 \
    && echo "[STATUS] error speaker gone" && exec cat <&4 >/dev/null
done <&3"#;
        let sink = mock_sink(dir.path(), cli);
        load_dummy(&sink).await.unwrap();
        wait_for_end(&sink).await;
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
        let deadline = Instant::now() + Duration::from_secs(8);
        while {
            let rt = sink.ctx.rt.lock().await;
            rt.cli.is_some() || rt.track_task.is_some()
        } {
            assert!(Instant::now() < deadline, "the pipeline lives on");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The next load starts a new one.
        load_dummy(&sink).await.unwrap();
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_session_per_track_ends_with_the_track_or_its_decoder() {
        let dir = tempfile::tempdir().unwrap();
        // Ends once its audio input is closed.
        let cli = r#"echo "[STATUS] audio"
cat >/dev/null
echo "[STATUS] eof"
exec sleep 30"#;
        for (exit, reason) in [(0, IdleReason::Finished), (1, IdleReason::Error)] {
            let sink = mock_sink_with(dir.path(), cli, false);
            let body = format!("#!/bin/sh\nhead -c 17640 /dev/zero\nsleep 1\nexit {exit}\n");
            std::fs::write(dir.path().join("ff.sh"), body).unwrap();
            load_dummy(&sink).await.unwrap();
            wait_for_end(&sink).await;
            assert_eq!(sink.status().idle_reason, Some(reason));
            let deadline = Instant::now() + Duration::from_secs(5);
            while sink.ctx.cli_stdin.lock().await.is_some() {
                assert!(Instant::now() < deadline, "the audio input stays open");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            sink.shutdown().await;
        }
    }

    #[tokio::test]
    async fn raop_starts_later_than_now_by_its_latency() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("start");
        let cli = format!(
            r#"echo "[STATUS] route protocol=raop"
echo "player latency is 450 ms"
echo "[STATUS] audio"
while IFS= read -r line; do
  case "$line" in START_UNIX_MS=*) echo "$line" > "{}" ;; esac
done <&3"#,
            log.display()
        );
        let sink = mock_sink(dir.path(), &cli);
        let now_ms = || {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            now.as_millis() as u64
        };
        let before = now_ms();
        load_dummy(&sink).await.unwrap();
        let after = now_ms();
        let written = || std::fs::read_to_string(&log).is_ok_and(|s| s.ends_with('\n'));
        crate::upnp::tests::wait_until("the start time", written).await;
        let line = std::fs::read_to_string(&log).unwrap();
        let start: u64 = line.trim()["START_UNIX_MS=".len()..].parse().unwrap();
        assert!((before + 550..=after + 550).contains(&start));
        sink.shutdown().await;
    }

    #[test]
    fn a_stalled_input_buffers_until_audio_sounds_again() {
        let long_ago = Instant::now().checked_sub(Duration::from_secs(5));
        let mut st = SharedState {
            track_started: true,
            start_cmd_sent: true,
            decoded_bytes: 10 * PCM_BYTES_PER_SECOND as u64,
            native_elapsed: Some(10.0),
            native_advanced_at: long_ago,
            ..SharedState::default()
        };
        st.playback.state = PlayerState::Playing;
        assert!(observe_native_progress(&mut st, 10.0, 10.0));
        assert_eq!(st.playback.state, PlayerState::Buffering);

        // Play does not start the clock while nothing sounds.
        let state = Arc::new(Mutex::new(st));
        apply_play_pause_state(&state, true, 0);
        let mut st = state.lock().unwrap();
        assert_eq!(st.playback.state, PlayerState::Buffering);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(st.pos.current(), 10.0);

        // An answer past the decoded audio does not end the stall for good.
        assert!(!observe_native_progress(&mut st, 10.2, 10.0));
        st.decoded_bytes *= 2;
        assert!(!observe_native_progress(&mut st, 10.3, 20.0));
        assert!(observe_native_progress(&mut st, 10.4, 20.0));
        assert_eq!(st.playback.state, PlayerState::Playing);
        assert!(st.pos.current() < 11.0);
    }

    #[tokio::test]
    async fn a_command_that_the_pipe_takes_only_in_part_closes_it() {
        let (ours, _reader) = pipe::pipe().unwrap();
        let pipe = AsyncMutex::new(Some(ours));
        let long = "x".repeat(1 << 20);
        assert!(write_pipe_cmd_locked(&pipe, &long).await.is_err());
        assert!(pipe.lock().await.is_none());
    }

    #[tokio::test]
    async fn long_metadata_is_cut() {
        let (writer, mut commands) = pipe::pipe().unwrap();
        let sink = AirPlaySink::new(AirPlayTarget::default(), AirPlayOptions::default());
        *sink.ctx.cmd_pipe.lock().await = Some(writer);
        let metadata = SinkMetadata {
            title: "\u{4e00}".repeat(5000),
            duration: Some(180.7),
            ..SinkMetadata::default()
        };
        sink.send_metadata(&metadata, 0.0).await.unwrap();
        let sent = read_commands(&mut commands).await;
        assert!(sent.lines().next().unwrap().len() <= "TITLE=".len() + MAX_METADATA_BYTES);
        assert!(sent.ends_with("DURATION=180.700\nPROGRESS=0\nACTION=SENDMETA\n"));
        // A stream without a duration replaces the one of the track before.
        assert!(progress_cmd(None, 0.0).starts_with("DURATION=0.000\n"));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_new_track_clears_the_cover_of_the_one_before() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let cli = format!(
            r#"echo "[STATUS] audio"
while IFS= read -r line; do
  echo "$line" >> "{}"
  case "$line" in
    ACTION=START) echo "[STATUS] started" ;;
    ACTION=FLUSH) echo "[STATUS] flushed"; (sleep 0.3; echo "[STATUS] audio") & ;;
  esac
done <&3"#,
            log.display()
        );
        let sink = mock_sink(dir.path(), &cli);
        load_dummy(&sink).await.unwrap();
        sink.ctx.state.lock().unwrap().cover_url = Some("http://192.168.1.10/old.jpg".into());
        // Its artwork cannot be fetched.
        let metadata = SinkMetadata {
            artwork_url: "http://127.0.0.1:9/new.jpg".into(),
            ..SinkMetadata::default()
        };
        let url = "http://127.0.0.1:9/dummy.mp3";
        let headers = HashMap::new();
        let load = sink.load(url, "audio/mpeg", &headers, true, 0.0, metadata);
        load.await.unwrap();
        let cleared = || {
            let log = std::fs::read_to_string(&log).unwrap_or_default();
            log.lines().any(|line| line == "ARTWORK=")
        };
        crate::upnp::tests::wait_until("an empty ARTWORK", cleared).await;
        assert!(sink.ctx.state.lock().unwrap().cover_url.is_none());
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_level_that_a_playing_track_cannot_get_is_an_error() {
        let sink = AirPlaySink::new(AirPlayTarget::default(), AirPlayOptions::default());
        {
            let mut st = sink.ctx.state.lock().unwrap();
            st.track_started = true;
            st.playback.state = PlayerState::Playing;
        }
        assert!(sink.set_volume(0.6, false).await.is_err());
        // Without a track, the next start uses the level.
        sink.ctx.state.lock().unwrap().playback.state = PlayerState::Idle;
        sink.set_volume(0.6, false).await.unwrap();
        assert_eq!(sink.read_volume().await, Ok(Some((0.6, false))));
    }

    /// Write `body` as an executable shell script into `dir`.
    fn write_script(dir: &Path, name: &str, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn read_pid(path: &Path) -> u32 {
        let pid = std::fs::read_to_string(path).unwrap();
        pid.trim().parse().unwrap()
    }

    #[tokio::test]
    async fn shutdown_ends_what_the_wrapper_scripts_started() {
        let dir = tempfile::tempdir().unwrap();
        let (cli_pid, dec_pid) = (dir.path().join("cli.pid"), dir.path().join("dec.pid"));
        let cli = format!(
            r#"echo $$ > "{}"; sleep 60 >/dev/null 2>&1 &
echo "[STATUS] audio"
while IFS= read -r line; do
  [ "$line" = ACTION=START ] && echo "[STATUS] started"
  [ "$line" = ACTION=STOP ] && exit
done <&3"#,
            cli_pid.display()
        );
        let mut sink = mock_sink(dir.path(), &cli);
        // Its child writes the audio.
        let decoder = format!("echo $$ > \"{}\"; cat /dev/zero; true", dec_pid.display());
        Arc::get_mut(&mut sink).unwrap().options.ffmpeg_bin =
            write_script(dir.path(), "dec.sh", &decoder);
        load_dummy(&sink).await.unwrap();
        let groups = [read_pid(&cli_pid), read_pid(&dec_pid)];
        assert!(groups.iter().all(|pid| crate::process::group_exists(*pid)));
        sink.shutdown().await;
        let gone = || !groups.iter().any(|pid| crate::process::group_exists(*pid));
        crate::upnp::tests::wait_until("the end of both groups", gone).await;
    }

    #[tokio::test]
    async fn the_decoder_gets_the_loopback_proxy_only() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("env");
        let mut sink = mock_sink(dir.path(), "echo '[STATUS] audio'; exec cat <&3 >/dev/null");
        let decoder = format!("env > \"{}\"; exec cat /dev/zero", env.display());
        Arc::get_mut(&mut sink).unwrap().options.ffmpeg_bin =
            write_script(dir.path(), "dec.sh", &decoder);
        load_dummy(&sink).await.unwrap();
        let env = std::fs::read_to_string(env).unwrap();
        let proxies: Vec<&str> = env
            .lines()
            .filter(|line| line.to_ascii_lowercase().contains("_proxy="))
            .collect();
        assert_eq!(proxies.len(), 1, "{proxies:?}");
        assert!(proxies[0].starts_with("http_proxy=http://127.0.0.1:"));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_program_that_cannot_run_makes_the_output_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let missing = "/nonexistent/program".to_string();
        let mut sink = mock_sink(dir.path(), "echo '[STATUS] audio'; exec cat <&3 >/dev/null");
        let options = &mut Arc::get_mut(&mut sink).unwrap().options;
        let ffmpeg = std::mem::replace(&mut options.ffmpeg_bin, missing.clone());
        let err = load_dummy(&sink).await.unwrap_err();
        assert!(matches!(err, SinkError::OutputUnavailable(_)), "{err:?}");
        let options = &mut Arc::get_mut(&mut sink).unwrap().options;
        (options.ffmpeg_bin, options.cliairplay_bin) = (ffmpeg, missing);
        sink.stop_pipeline().await;
        let err = load_dummy(&sink).await.unwrap_err();
        assert!(matches!(err, SinkError::OutputUnavailable(_)), "{err:?}");
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn stop_ends_a_cliairplay_that_cannot_be_told_to_discard_its_audio() {
        let dir = tempfile::tempdir().unwrap();
        let sink = mock_sink(dir.path(), "echo '[STATUS] audio'; exec cat <&3 >/dev/null");
        load_dummy(&sink).await.unwrap();
        sink.stop().await.unwrap();
        assert!(sink.ctx.rt.lock().await.cli.is_some());
        *sink.ctx.cmd_pipe.lock().await = None;
        sink.stop().await.unwrap();
        assert!(sink.ctx.rt.lock().await.cli.is_none());
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_load_that_never_gets_ready_leaves_no_cliairplay() {
        let dir = tempfile::tempdir().unwrap();
        let cli = "echo '[STATUS] error refused'; exec cat <&3 >/dev/null";
        let sink = mock_sink(dir.path(), cli);
        let err = load_dummy(&sink).await.unwrap_err();
        assert!(matches!(err, SinkError::OutputUnavailable(_)), "{err:?}");
        assert!(sink.ctx.rt.lock().await.cli.is_none());
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_cliairplay_that_takes_no_audio_or_no_start_makes_the_output_unavailable() {
        for cli in [
            // It closes its audio input and reports nothing.
            "exec 0<&-; exec sleep 30",
            "exec 3<&-; echo '[STATUS] audio'; exec cat >/dev/null",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sink = mock_sink(dir.path(), cli);
            let err = load_dummy(&sink).await.unwrap_err();
            assert!(
                matches!(err, SinkError::OutputUnavailable(_)),
                "{cli}: {err:?}"
            );
            assert!(sink.ctx.rt.lock().await.cli.is_none(), "{cli}");
            sink.shutdown().await;
        }
    }

    #[tokio::test]
    async fn after_a_reused_cliairplay_fails_another_stream_may_play() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
while IFS= read -r line; do
  case "$line" in
    ACTION=START) echo "[STATUS] started" ;;
    ACTION=FLUSH)
      echo "[STATUS] flushed"
      [ -n "$late" ] || { late=1; (sleep 1; echo "[STATUS] error speaker gone") & } ;;
  esac
done <&3"#;
        let sink = mock_sink(dir.path(), cli);
        load_dummy(&sink).await.unwrap();
        let err = load_dummy(&sink).await.unwrap_err();
        assert!(matches!(err, SinkError::Failed(_)), "{err:?}");
        load_dummy(&sink).await.unwrap();
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_flush_waits_only_a_moment_for_the_reports_of_earlier_ones() {
        let sink = AirPlaySink::new(AirPlayTarget::default(), AirPlayOptions::default());
        let (writer, _commands) = pipe::pipe().unwrap();
        *sink.ctx.cmd_pipe.lock().await = Some(writer);
        send_flush(&sink.ctx, None).await.unwrap();
        let ctx = sink.ctx.clone();
        let load = tokio::spawn(async move { flush(&ctx).await });
        let sent = || sink.ctx.state.lock().unwrap().unanswered_flushes == 2;
        crate::upnp::tests::wait_until("the second flush", sent).await;
        let ctx = &sink.ctx;
        let (state, pcm, flushed) = (&ctx.state, &ctx.pcm_notify, &ctx.flushed_notify);
        let reported = Instant::now();
        process_cliairplay_line("[STATUS] flushed", state, pcm, flushed, true);
        // It may be the answer to the first one.
        load.await.unwrap().unwrap();
        let waited = reported.elapsed();
        assert!(
            waited >= FLUSH_SETTLE_TIME && waited < FLUSH_TIMEOUT,
            "{waited:?}"
        );
        assert_eq!(state.lock().unwrap().unanswered_flushes, 0);
    }

    #[tokio::test]
    async fn a_cliairplay_that_fails_while_flushes_settle_is_not_reused() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
while IFS= read -r line; do
  case "$line" in
    ACTION=START) echo "[STATUS] started" ;;
    ACTION=FLUSH) printf '[STATUS] flushed\n[STATUS] error speaker gone\n' ;;
  esac
done <&3"#;
        let sink = mock_sink(dir.path(), cli);
        load_dummy(&sink).await.unwrap();
        load_dummy(&sink).await.unwrap();
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn too_many_commands_from_the_speaker_keep_the_newest() {
        let sink = AirPlaySink::new(AirPlayTarget::default(), AirPlayOptions::default());
        let (tx, rx) = broadcast::channel(DACP_QUEUE);
        for _ in 0..DACP_QUEUE * 2 {
            tx.send(DacpAction::Mute).unwrap();
        }
        tx.send(DacpAction::SetVolume(0.7)).unwrap();
        drop(tx);
        run_dacp_actions(rx, sink.ctx.clone()).await;
        assert_eq!(sink.read_volume().await, Ok(Some((0.7, false))));
    }

    #[tokio::test]
    async fn progress_updates_end_with_the_track() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
while IFS= read -r line; do
  [ "$line" = ACTION=START ] && echo "[STATUS] started"
done <&3"#;
        let sink = mock_sink(dir.path(), cli);
        load_dummy(&sink).await.unwrap();
        let started = || sink.ctx.state.lock().unwrap().track_started;
        crate::upnp::tests::wait_until("the start", started).await;
        let updates = sink.ctx.rt.lock().await.progress_task.take().unwrap();
        end_track(&mut sink.ctx.state.lock().unwrap());
        let ended = tokio::time::timeout(Duration::from_secs(3), updates).await;
        ended.expect("the updates go on").unwrap();
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn cut_short_error_past_64kib_stderr_is_still_reported() {
        let dir = tempfile::tempdir().unwrap();
        let cli = r#"echo "[STATUS] audio"
cat >/dev/null
echo "[STATUS] eof"
exec sleep 30"#;
        let sink = mock_sink_with(dir.path(), cli, false);
        let warn_prefix = "reconnect warning line http://cdn.example/a?sig=12345\n".repeat(1500);
        assert!(warn_prefix.len() > DECODER_STDERR_BYTES);
        let pad_path = dir.path().join("warn.txt");
        std::fs::write(&pad_path, warn_prefix).unwrap();
        std::fs::write(
            dir.path().join("ff.sh"),
            format!(
                "#!/bin/sh\nhead -c 17640 /dev/zero\ncat '{}' >&2\necho 'Error during demuxing: Input/output error' >&2\nexit 0\n",
                pad_path.display()
            ),
        )
        .unwrap();
        load_dummy(&sink).await.unwrap();
        wait_for_end(&sink).await;
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_manifest_with_several_periods_is_refused_unless_live() {
        let app = axum::Router::new().fallback(|uri: axum::http::Uri| async move {
            let period = "<Period><AdaptationSet mimeType=\"audio/mp4\"><Representation id=\"a\">\
                <BaseURL>a.mp4</BaseURL></Representation></AdaptationSet></Period>";
            let periods = if uri.path() == "/one.mpd" { 1 } else { 2 };
            let kind = if uri.path() == "/live.mpd" {
                "dynamic"
            } else {
                "static"
            };
            let mpd = format!("<MPD type=\"{kind}\">{}</MPD>", period.repeat(periods));
            ([("content-type", "application/dash+xml")], mpd)
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let opts = AirPlayOptions {
            allow_loopback: true,
            ..AirPlayOptions::default()
        };
        let sink = AirPlaySink::new(AirPlayTarget::default(), opts);
        for (path, ok) in [("one.mpd", true), ("two.mpd", false), ("live.mpd", true)] {
            let url = format!("http://127.0.0.1:{port}/{path}");
            let url = sink.prepare_url(&url, &HashMap::new()).await.unwrap();
            let status = reqwest::get(&url).await.unwrap().status();
            assert_eq!(status.is_success(), ok, "{path}");
        }
        sink.shutdown().await;
    }
}

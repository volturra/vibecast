//! External volume mirroring for browser players (`fixedVolume=1`).
//!
//! Intercepts [`PlayerCommand::Volume`] from a Cast receiver and forwards it to
//! a [`VolumeTarget`] (for example a Sonos/DLNA `RenderingControl:1` speaker or
//! `pactl`), while suppressing the browser's own [`PlayerReport::Volume`]
//! messages and reporting the external target's polled/confirmed level instead.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use vibecast_player_api::{Player, PlayerCommand, PlayerReport};

use crate::state::{
    abort_task, clamp_volume, validate_clean_field, wait_watch_true, AbortOnDrop, AudioBackend,
    SinkError, VolumeBatch, VolumeWrite, VOLUME_POLL_TICKS, VOLUME_READ_TIMEOUT,
    VOLUME_REPORT_EPSILON, VOLUME_WRITE_TIMEOUT,
};

const MAX_PACTL_STDOUT_BYTES: usize = 64 * 1024;
const MAX_PACTL_STDERR_BYTES: usize = 4 * 1024;
const MAX_PACTL_SUBSCRIBE_LINE_BYTES: usize = 4 * 1024;
const SUBSCRIBE_THROTTLE: Duration = Duration::from_millis(50);
const EVENT_CHANNEL_CAPACITY: usize = 64;
const REPORT_CHANNEL_CAPACITY: usize = 64;

/// Control-plane external volume/mute target (never touches audio bytes).
#[async_trait]
pub trait VolumeTarget: Send + Sync {
    /// Read the target's current normalized `(level, muted)`, or `Ok(None)` if
    /// unreadable right now.
    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError>;

    /// Set the target's normalized `level` (`0.0..=1.0`) and `muted` state.
    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError>;

    /// Optional event stream notifying the mirror worker when external volume
    /// may have changed (for example via `pactl subscribe`). When `None`, or
    /// after a returned `Some(rx)` closes, the worker polls every
    /// `VOLUME_POLL_TICKS` seconds.
    fn subscribe_changes(&self) -> Option<mpsc::Receiver<()>> {
        None
    }
}

/// Adapts any [`AudioBackend`] (such as [`crate::SonosSink`] or
/// [`crate::DlnaSink`]) into a [`VolumeTarget`].
pub struct BackendVolumeTarget<B: AudioBackend>(pub Arc<B>);

#[async_trait]
impl<B: AudioBackend + 'static> VolumeTarget for BackendVolumeTarget<B> {
    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        self.0.read_volume().await
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
        self.0.set_volume(level, muted).await
    }
}

/// Volume/mute target backed by `pactl` (PulseAudio / PipeWire-Pulse).
#[derive(Debug, Clone)]
pub struct PulseVolumeTarget {
    pactl_bin: String,
    sink: String,
}

async fn read_bounded_drain<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(buf.len());
        if remaining > 0 {
            buf.extend_from_slice(&chunk[..n.min(remaining)]);
        }
    }
    Ok(buf)
}

impl PulseVolumeTarget {
    /// Validate and construct a `pactl`-backed volume target.
    pub fn new(pactl_bin: impl Into<String>, sink: impl Into<String>) -> Result<Self, SinkError> {
        let pactl_bin = validate_clean_field("pulse volume target: pactl_bin", &pactl_bin.into())?;
        let sink = validate_clean_field("pulse volume target: sink", &sink.into())?;
        if sink.starts_with('-') {
            return Err("pulse volume target: sink must not start with '-'".into());
        }
        Ok(Self { pactl_bin, sink })
    }

    async fn run_pactl(&self, args: &[&str], timeout: Duration) -> Result<String, SinkError> {
        let mut cmd = Command::new(&self.pactl_bin);
        cmd.args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed executing {}: {err}", self.pactl_bin))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SinkError::Failed("missing pactl stdout pipe".into()))?;
        let stderr = child.stderr.take();

        let read_fut = async {
            let stdout_fut = read_bounded_drain(stdout, MAX_PACTL_STDOUT_BYTES);
            let stderr_fut = async {
                match stderr {
                    Some(err) => read_bounded_drain(err, MAX_PACTL_STDERR_BYTES)
                        .await
                        .unwrap_or_default(),
                    None => Vec::new(),
                }
            };
            let (out_res, err_buf) = tokio::join!(stdout_fut, stderr_fut);
            let buf = out_res
                .map_err(|err| SinkError::Failed(format!("reading pactl output failed: {err}")))?;
            let status = child
                .wait()
                .await
                .map_err(|err| SinkError::Failed(format!("waiting for pactl failed: {err}")))?;
            if !status.success() {
                let raw_err = String::from_utf8_lossy(&err_buf);
                let redacted = vibecast_audio_common::redact_urls(raw_err.trim());
                let sanitized: String = redacted
                    .chars()
                    .filter_map(|c| {
                        if matches!(c, '\r' | '\n' | '\t') {
                            Some(' ')
                        } else if c.is_control() {
                            None
                        } else {
                            Some(c)
                        }
                    })
                    .collect();
                let excerpt = sanitized.trim();
                if excerpt.is_empty() {
                    return Err(SinkError::Failed(format!(
                        "pactl exited with status {status}"
                    )));
                }
                return Err(SinkError::Failed(format!(
                    "pactl exited with status {status}: {excerpt}"
                )));
            }
            Ok(String::from_utf8_lossy(&buf).into_owned())
        };

        tokio::time::timeout(timeout, read_fut)
            .await
            .map_err(|_| SinkError::Failed("pactl command timed out".into()))?
    }
}

fn matches_pactl_subscribe_line(line: &str, sink: &str) -> bool {
    let Some(rest) = line.split_once("on sink #").map(|(_, tail)| tail) else {
        return false;
    };
    if !sink.is_empty() && sink.bytes().all(|b| b.is_ascii_digit()) {
        rest.strip_prefix(sink)
            .is_some_and(|after| !after.bytes().next().is_some_and(|b| b.is_ascii_digit()))
    } else {
        true
    }
}

async fn pump_pactl_subscribe<R: tokio::io::AsyncRead + Unpin>(
    mut stdout: R,
    sink: String,
    tx: mpsc::Sender<()>,
    throttle: Duration,
) {
    let mut chunk = [0u8; 4096];
    let mut line_buf = crate::state::BoundedLineBuffer::dropping(MAX_PACTL_SUBSCRIBE_LINE_BYTES);
    let mut cooldown_until: Option<tokio::time::Instant> = None;
    let mut pending_timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;

    let handle_line =
        |line_bytes: &[u8],
         cooldown_until: &mut Option<tokio::time::Instant>,
         pending_timer: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>| {
            if line_bytes.is_empty() {
                return;
            }
            let text = String::from_utf8_lossy(line_bytes);
            if !matches_pactl_subscribe_line(&text, &sink) {
                return;
            }
            let now = tokio::time::Instant::now();
            if cooldown_until.is_none_or(|until| now >= until) {
                let _ = tx.try_send(());
                *cooldown_until = Some(now + throttle);
                *pending_timer = None;
            } else if pending_timer.is_none() {
                let until = cooldown_until.unwrap_or(now + throttle);
                *pending_timer = Some(Box::pin(tokio::time::sleep_until(until)));
            }
        };

    loop {
        tokio::select! {
            biased;
            () = tx.closed() => break,
            () = async {
                if let Some(timer) = pending_timer.as_mut() {
                    timer.as_mut().await;
                }
            }, if pending_timer.is_some() => {
                pending_timer = None;
                cooldown_until = Some(tokio::time::Instant::now() + throttle);
                let _ = tx.try_send(());
            }
            read = stdout.read(&mut chunk) => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    line_buf.push_chunk(&chunk[..n], true, |line| {
                        handle_line(line, &mut cooldown_until, &mut pending_timer);
                    });
                }
            },
        }
    }
    line_buf.finish(|line| {
        handle_line(line, &mut cooldown_until, &mut pending_timer);
    });
    if pending_timer.is_some() {
        let _ = tx.try_send(());
    }
}

#[async_trait]
impl VolumeTarget for PulseVolumeTarget {
    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        let vol_args = ["get-sink-volume", &self.sink];
        let mute_args = ["get-sink-mute", &self.sink];
        let (vol_out, mute_out) = tokio::try_join!(
            self.run_pactl(&vol_args, VOLUME_READ_TIMEOUT),
            self.run_pactl(&mute_args, VOLUME_READ_TIMEOUT),
        )?;
        let Some(level) = parse_pactl_volume(&vol_out) else {
            return Ok(None);
        };
        let Some(muted) = parse_pactl_mute(&mute_out) else {
            return Ok(None);
        };
        Ok(Some((level, muted)))
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
        let clamped = clamp_volume(level);
        let pct = format!("{}%", (clamped * 100.0).round() as u32);
        let mute_arg = if muted { "1" } else { "0" };
        // Bound each sequential call to half the outer write budget so a slow
        // `set-sink-volume` does not starve `set-sink-mute` into an outer timeout.
        let per_call = VOLUME_WRITE_TIMEOUT / 2;
        self.run_pactl(&["set-sink-volume", &self.sink, &pct], per_call)
            .await?;
        self.run_pactl(&["set-sink-mute", &self.sink, mute_arg], per_call)
            .await?;
        Ok(())
    }

    fn subscribe_changes(&self) -> Option<mpsc::Receiver<()>> {
        let (tx, rx) = mpsc::channel(8);
        let bin = self.pactl_bin.clone();
        let sink = self.sink.clone();
        tokio::spawn(async move {
            let mut cmd = Command::new(&bin);
            cmd.arg("subscribe")
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let Ok(mut child) = cmd.spawn() else {
                return;
            };
            let Some(stdout) = child.stdout.take() else {
                return;
            };
            pump_pactl_subscribe(stdout, sink, tx, SUBSCRIBE_THROTTLE).await;
        });
        Some(rx)
    }
}

/// Parse the first `<digits>%` volume percentage from `pactl get-sink-volume`,
/// normalized to `0.0..=1.0` and clamped.
#[must_use]
pub fn parse_pactl_volume(output: &str) -> Option<f64> {
    for token in output.split(|c: char| c.is_whitespace() || c == '/' || c == ',') {
        if let Some(raw_pct) = token.strip_suffix('%') {
            if !raw_pct.is_empty() && raw_pct.bytes().all(|b| b.is_ascii_digit()) {
                let pct: f64 = raw_pct.parse().ok()?;
                return Some((pct / 100.0).clamp(0.0, 1.0));
            }
        }
    }
    None
}

/// Parse `Mute:` / `mute:` from `pactl get-sink-mute`, accepting
/// `yes`/`true`/`1` as muted and `no`/`false`/`0` as unmuted
/// (case-insensitive).
#[must_use]
pub fn parse_pactl_mute(output: &str) -> Option<bool> {
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("Mute:")
            .or_else(|| trimmed.strip_prefix("mute:"))
        else {
            continue;
        };
        match rest.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" => return Some(true),
            "no" | "false" | "0" => return Some(false),
            _ => return None,
        }
    }
    None
}

enum MirrorEvent {
    SetVolume {
        session_id: String,
        level: f64,
        muted: bool,
    },
    SessionLoaded(String),
    SessionStopped(String),
}

enum TaskResult {
    InitialRead(Option<(f64, bool)>),
    SessionRead {
        session_id: String,
        gen: u64,
        volume: Option<(f64, bool)>,
    },
    PollRead {
        session_id: String,
        gen: u64,
        volume: Option<(f64, bool)>,
    },
    WriteFinished {
        session_id: String,
        gen: u64,
    },
    WriteConfirmed {
        session_id: String,
        gen: u64,
        confirmed: Option<(f64, bool)>,
    },
}

struct WriteFinishedGuard {
    task_id: u64,
    session_id: String,
    gen: u64,
    tx: mpsc::UnboundedSender<(u64, TaskResult)>,
}

impl Drop for WriteFinishedGuard {
    fn drop(&mut self) {
        let _ = self.tx.send((
            self.task_id,
            TaskResult::WriteFinished {
                session_id: std::mem::take(&mut self.session_id),
                gen: self.gen,
            },
        ));
    }
}

/// Player wrapper that redirects [`PlayerCommand::Volume`] to a [`VolumeTarget`]
/// while forwarding all other commands to the inner browser player.
struct ExternalVolumePlayer {
    inner: Arc<dyn Player>,
    events_tx: mpsc::Sender<MirrorEvent>,
}

#[async_trait]
impl Player for ExternalVolumePlayer {
    async fn send(&self, command: PlayerCommand) {
        match command {
            PlayerCommand::Volume {
                session_id,
                level,
                muted,
            } => {
                let _ = self
                    .events_tx
                    .send(MirrorEvent::SetVolume {
                        session_id,
                        level: clamp_volume(level),
                        muted,
                    })
                    .await;
            }
            PlayerCommand::Load { ref session_id, .. } => {
                let _ = self
                    .events_tx
                    .send(MirrorEvent::SessionLoaded(session_id.clone()))
                    .await;
                self.inner.send(command).await;
            }
            PlayerCommand::Stop { ref session_id } => {
                let _ = self
                    .events_tx
                    .send(MirrorEvent::SessionStopped(session_id.clone()))
                    .await;
                self.inner.send(command).await;
            }
            other => {
                self.inner.send(other).await;
            }
        }
    }
}

fn volume_differs(prev: Option<(f64, bool)>, next: (f64, bool)) -> bool {
    match prev {
        None => true,
        Some((p_level, p_muted)) => {
            p_muted != next.1 || (p_level - next.0).abs() >= VOLUME_REPORT_EPSILON
        }
    }
}

async fn read_target_volume(target: &Arc<dyn VolumeTarget>) -> Option<(f64, bool)> {
    match tokio::time::timeout(VOLUME_READ_TIMEOUT, target.read_volume()).await {
        Ok(Ok(Some((level, muted)))) if level.is_finite() => Some((clamp_volume(level), muted)),
        Ok(Ok(None)) => None,
        Ok(Ok(Some(_))) => None,
        Ok(Err(err)) => {
            tracing::debug!(%err, "external volume read failed");
            None
        }
        Err(_) => {
            tracing::debug!("external volume read timed out");
            None
        }
    }
}

fn spawn_read_task<F>(
    target: &Arc<dyn VolumeTarget>,
    results_tx: &mpsc::UnboundedSender<(u64, TaskResult)>,
    poll_task: &mut AbortOnDrop,
    poll_seq: &mut u64,
    build: F,
) where
    F: FnOnce(Option<(f64, bool)>) -> TaskResult + Send + 'static,
{
    abort_task(&mut poll_task.0);
    *poll_seq = poll_seq.wrapping_add(1);
    let task_id = *poll_seq;
    let target = Arc::clone(target);
    let results_tx = results_tx.clone();
    poll_task.0 = Some(tokio::spawn(async move {
        let volume = read_target_volume(&target).await;
        let _ = results_tx.send((task_id, build(volume)));
    }));
}

fn spawn_session_read(
    target: &Arc<dyn VolumeTarget>,
    results_tx: &mpsc::UnboundedSender<(u64, TaskResult)>,
    poll_task: &mut AbortOnDrop,
    poll_seq: &mut u64,
    session_id: String,
    gen: u64,
) {
    spawn_read_task(target, results_tx, poll_task, poll_seq, move |volume| {
        TaskResult::SessionRead {
            session_id,
            gen,
            volume,
        }
    });
}

fn try_emit_volume(
    outer_reports_tx: &mpsc::Sender<PlayerReport>,
    last_reported: &mut Option<(f64, bool)>,
    pending_volume: &mut Option<PlayerReport>,
    session_id: Option<String>,
    volume: (f64, bool),
) -> bool {
    let report = PlayerReport::Volume {
        session_id,
        level: volume.0,
        muted: volume.1,
    };
    *last_reported = Some(volume);
    match outer_reports_tx.try_send(report) {
        Ok(()) => {
            *pending_volume = None;
            true
        }
        Err(mpsc::error::TrySendError::Full(unsent)) => {
            // Coalesce to the newest volume report so a full channel never blocks
            // `cancel` or command events.
            *pending_volume = Some(unsent);
            true
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

struct WriteState {
    task: AbortOnDrop,
    seq: u64,
    batch: VolumeBatch,
    confirm_covers_refresh: Option<u64>,
    refresh_pending: bool,
}

impl WriteState {
    fn new() -> Self {
        Self {
            task: AbortOnDrop(None),
            seq: 0,
            batch: VolumeBatch::default(),
            confirm_covers_refresh: None,
            refresh_pending: false,
        }
    }

    fn start_write(
        &mut self,
        target: &Arc<dyn VolumeTarget>,
        results_tx: &mpsc::UnboundedSender<(u64, TaskResult)>,
        write: VolumeWrite,
        now: tokio::time::Instant,
    ) {
        if self.confirm_covers_refresh.take().is_some() {
            self.refresh_pending = true;
        }
        // Any still-running task here can only be a stale confirmation read-back.
        abort_task(&mut self.task.0);
        self.seq = self.seq.wrapping_add(1);
        let task_id = self.seq;
        let target = Arc::clone(target);
        let results_tx = results_tx.clone();
        let session_id = write.session_id.clone();
        let (level, muted, gen) = (write.level, write.muted, write.gen);
        let finished = WriteFinishedGuard {
            task_id,
            session_id: session_id.clone(),
            gen,
            tx: results_tx.clone(),
        };
        self.batch.write_started(write, now);
        self.task.0 = Some(tokio::spawn(async move {
            match tokio::time::timeout(VOLUME_WRITE_TIMEOUT, target.set_volume(level, muted)).await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => tracing::warn!(%err, "external volume set failed"),
                Err(_) => tracing::warn!("external volume set timed out"),
            }
            // Enqueue `TaskResult::WriteFinished` so the worker releases `batch.writing`
            // before running the confirmation read-back.
            drop(finished);
            let confirmed = read_target_volume(&target).await;
            let _ = results_tx.send((
                task_id,
                TaskResult::WriteConfirmed {
                    session_id,
                    gen,
                    confirmed,
                },
            ));
        }));
    }
}

/// Wrap an inner [`Player`] and its [`PlayerReport`] stream with external
/// volume mirroring driven by `target`.
///
/// Drops browser [`PlayerReport::Volume`] frames, redirects incoming
/// [`PlayerCommand::Volume`] frames to `target` (never sending them to
/// `inner_player`), and emits polled or confirmed external levels on the
/// returned report channel. When `cancel` is `Some`, the worker also exits as
/// soon as it transitions to `true` (or its sender is dropped).
#[must_use]
pub fn wrap_player_with_volume_mirror(
    target: Arc<dyn VolumeTarget>,
    inner_player: Arc<dyn Player>,
    inner_reports: mpsc::Receiver<PlayerReport>,
    cancel: Option<watch::Receiver<bool>>,
) -> (Arc<dyn Player>, mpsc::Receiver<PlayerReport>) {
    let (events_tx, events_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
    let (outer_reports_tx, outer_reports_rx) = mpsc::channel(REPORT_CHANNEL_CAPACITY);
    tokio::spawn(run_mirror_worker(
        target,
        events_rx,
        inner_reports,
        outer_reports_tx,
        cancel,
    ));
    let player: Arc<dyn Player> = Arc::new(ExternalVolumePlayer {
        inner: inner_player,
        events_tx,
    });
    (player, outer_reports_rx)
}

fn matches_active_session(active: Option<&str>, session_id: &str) -> bool {
    active == Some(session_id)
}

async fn run_mirror_worker(
    target: Arc<dyn VolumeTarget>,
    mut events_rx: mpsc::Receiver<MirrorEvent>,
    mut inner_reports: mpsc::Receiver<PlayerReport>,
    outer_reports_tx: mpsc::Sender<PlayerReport>,
    mut cancel: Option<watch::Receiver<bool>>,
) {
    let (results_tx, mut results_rx) = mpsc::unbounded_channel();
    let mut write_state = WriteState::new();
    let mut poll_task = AbortOnDrop(None);
    let mut poll_seq: u64 = 0;
    let mut active_session: Option<String> = None;
    let mut last_reported: Option<(f64, bool)> = None;
    let mut pending_report: Option<PlayerReport> = None;
    let mut pending_volume: Option<PlayerReport> = None;
    let mut session_gen: u64 = 0;
    let mut write_gen: u64 = 0;

    // Initial connect read (session_id: None).
    spawn_read_task(
        &target,
        &results_tx,
        &mut poll_task,
        &mut poll_seq,
        TaskResult::InitialRead,
    );

    let mut changes_rx = target.subscribe_changes();
    let poll_interval = Duration::from_secs(u64::from(VOLUME_POLL_TICKS));
    let mut poll_ticker =
        tokio::time::interval_at(tokio::time::Instant::now() + poll_interval, poll_interval);
    poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let maybe_poll = |target: &Arc<dyn VolumeTarget>,
                      results_tx: &mpsc::UnboundedSender<(u64, TaskResult)>,
                      poll_task: &mut AbortOnDrop,
                      poll_seq: &mut u64,
                      write_state: &WriteState,
                      active_session: &Option<String>,
                      session_gen: u64|
     -> bool {
        let Some(sid) = active_session.clone() else {
            return true;
        };
        if write_state.batch.is_busy()
            || write_state
                .task
                .0
                .as_ref()
                .is_some_and(|t| !t.is_finished())
            || poll_task.0.as_ref().is_some_and(|t| !t.is_finished())
        {
            return false;
        }
        spawn_read_task(target, results_tx, poll_task, poll_seq, move |volume| {
            TaskResult::PollRead {
                session_id: sid,
                gen: session_gen,
                volume,
            }
        });
        true
    };

    loop {
        let batch_deadline = write_state.batch.deadline();
        let has_pending = pending_report.is_some() || pending_volume.is_some();
        tokio::select! {
            biased;
            () = async {
                if let Some(rx) = cancel.as_mut() {
                    wait_watch_true(rx).await;
                }
            }, if cancel.is_some() => break,
            () = outer_reports_tx.closed() => break,
            permit = outer_reports_tx.reserve(), if has_pending => match permit {
                Ok(permit) => {
                    if let Some(report) = pending_report.take().or_else(|| pending_volume.take()) {
                        permit.send(report);
                    }
                }
                Err(_) => break,
            },
            report = inner_reports.recv(), if pending_report.is_none() => match report {
                Some(PlayerReport::Volume { .. }) => {}
                Some(other) => {
                    match outer_reports_tx.try_send(other) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(unsent)) => {
                            pending_report = Some(unsent);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                None => break,
            },
            event = events_rx.recv() => match event {
                None => break,
                Some(MirrorEvent::SessionLoaded(sid)) => {
                    session_gen = session_gen.wrapping_add(1);
                    if active_session.as_deref() != Some(sid.as_str()) {
                        let _ = write_state.batch.reset_for_session();
                        pending_volume = None;
                    }
                    write_state.refresh_pending = false;
                    write_state.confirm_covers_refresh = None;
                    active_session = Some(sid.clone());
                    last_reported = None;
                    if !write_state.batch.is_busy() {
                        // Drop any superseded confirmation read-back so it cannot hold a
                        // serialized target lock across the new session's initial read.
                        abort_task(&mut write_state.task.0);
                    }
                    spawn_session_read(
                        &target,
                        &results_tx,
                        &mut poll_task,
                        &mut poll_seq,
                        sid,
                        session_gen,
                    );
                }
                Some(MirrorEvent::SessionStopped(sid)) => {
                    if active_session.as_deref() == Some(&sid) {
                        session_gen = session_gen.wrapping_add(1);
                        active_session = None;
                        last_reported = None;
                        pending_volume = None;
                        write_state.refresh_pending = false;
                        write_state.confirm_covers_refresh = None;
                        let _ = write_state.batch.reset_for_session();
                        abort_task(&mut poll_task.0);
                        if !write_state.batch.is_busy() {
                            abort_task(&mut write_state.task.0);
                        }
                    }
                }
                Some(MirrorEvent::SetVolume { session_id, level, muted }) => {
                    if !matches_active_session(active_session.as_deref(), &session_id) {
                        continue;
                    }
                    write_gen = write_gen.wrapping_add(1);
                    last_reported = None;
                    abort_task(&mut poll_task.0);
                    let now = tokio::time::Instant::now();
                    if let Some(write) = write_state.batch.accept(
                        VolumeWrite::new(session_id, level, muted, write_gen),
                        now,
                    ) {
                        write_state.start_write(&target, &results_tx, write, now);
                    }
                }
            },
            () = async {
                let deadline = batch_deadline.unwrap();
                tokio::time::sleep_until(deadline).await;
            }, if batch_deadline.is_some() => {
                let now = tokio::time::Instant::now();
                if let Some(write) = write_state.batch.take_due(now) {
                    if matches_active_session(active_session.as_deref(), &write.session_id) {
                        write_state.start_write(&target, &results_tx, write, now);
                    }
                }
            },
            Some((task_id, result)) = results_rx.recv() => {
                // Clear the task handle on its terminal result so `maybe_poll` does not
                // race `JoinHandle::is_finished()` on a multi-threaded runtime.
                match &result {
                    TaskResult::InitialRead(_)
                    | TaskResult::SessionRead { .. }
                    | TaskResult::PollRead { .. } => {
                        if task_id == poll_seq {
                            poll_task.0 = None;
                        }
                    }
                    TaskResult::WriteConfirmed { .. } => {
                        if task_id == write_state.seq {
                            write_state.task.0 = None;
                        }
                    }
                    TaskResult::WriteFinished { .. } => {}
                }
                match result {
                    TaskResult::InitialRead(Some(volume)) => {
                        if active_session.is_none()
                            && session_gen == 0
                            && write_gen == 0
                            && !write_state.batch.is_busy()
                            && !try_emit_volume(
                                &outer_reports_tx,
                                &mut last_reported,
                                &mut pending_volume,
                                None,
                                volume,
                            )
                        {
                            break;
                        }
                    }
                    TaskResult::InitialRead(None) => {}
                    TaskResult::SessionRead { session_id, gen, volume: Some(volume) } => {
                        if gen == session_gen
                            && active_session.as_deref() == Some(session_id.as_str())
                            && !write_state.batch.is_busy()
                            && !try_emit_volume(
                                &outer_reports_tx,
                                &mut last_reported,
                                &mut pending_volume,
                                Some(session_id),
                                volume,
                            )
                        {
                            break;
                        }
                    }
                    TaskResult::SessionRead { .. } => {}
                    TaskResult::PollRead { session_id, gen, volume: Some(volume) } => {
                        if gen == session_gen
                            && active_session.as_deref() == Some(session_id.as_str())
                            && !write_state.batch.is_busy()
                            && volume_differs(last_reported, volume)
                            && !try_emit_volume(
                                &outer_reports_tx,
                                &mut last_reported,
                                &mut pending_volume,
                                Some(session_id),
                                volume,
                            )
                        {
                            break;
                        }
                    }
                    TaskResult::PollRead { .. } => {}
                    TaskResult::WriteFinished { session_id, gen } => {
                        write_state.batch.write_finished(gen);
                        if let Some(next) = write_state.batch.take_pending() {
                            if matches_active_session(active_session.as_deref(), &next.session_id) {
                                let now = tokio::time::Instant::now();
                                write_state.start_write(&target, &results_tx, next, now);
                            } else {
                                write_state.confirm_covers_refresh = None;
                            }
                        } else if gen == write_gen
                            && active_session.as_deref() == Some(session_id.as_str())
                        {
                            // Defer clearing `refresh_pending` until this write's confirmation
                            // read-back succeeds so stale writes or failed reads still trigger a
                            // follow-up `PollRead`.
                            if write_state.refresh_pending {
                                write_state.confirm_covers_refresh = Some(gen);
                                write_state.refresh_pending = false;
                            }
                        } else if let Some(new_sid) = active_session.clone() {
                            if last_reported.is_none() && !write_state.batch.is_busy() {
                                abort_task(&mut write_state.task.0);
                                spawn_session_read(
                                    &target,
                                    &results_tx,
                                    &mut poll_task,
                                    &mut poll_seq,
                                    new_sid,
                                    session_gen,
                                );
                            }
                        }
                    }
                    TaskResult::WriteConfirmed {
                        session_id,
                        gen,
                        confirmed,
                    } => {
                        let covered = write_state.confirm_covers_refresh == Some(gen);
                        if covered {
                            write_state.confirm_covers_refresh = None;
                        }
                        let is_current = gen == write_gen
                            && active_session.as_deref() == Some(session_id.as_str())
                            && !write_state.batch.is_busy();
                        match (is_current, confirmed) {
                            (true, Some(volume)) => {
                                if !try_emit_volume(
                                    &outer_reports_tx,
                                    &mut last_reported,
                                    &mut pending_volume,
                                    Some(session_id),
                                    volume,
                                ) {
                                    break;
                                }
                            }
                            _ if covered => {
                                write_state.refresh_pending = true;
                            }
                            _ => {}
                        }
                    }
                }
                if write_state.refresh_pending
                    && maybe_poll(
                        &target,
                        &results_tx,
                        &mut poll_task,
                        &mut poll_seq,
                        &write_state,
                        &active_session,
                        session_gen,
                    )
                {
                    write_state.refresh_pending = false;
                }
            },
            changed = async { changes_rx.as_mut().unwrap().recv().await }, if changes_rx.is_some() => {
                if changed.is_none() {
                    changes_rx = None;
                    continue;
                }
                if !maybe_poll(
                    &target,
                    &results_tx,
                    &mut poll_task,
                    &mut poll_seq,
                    &write_state,
                    &active_session,
                    session_gen,
                ) {
                    write_state.refresh_pending = true;
                }
            },
            _ = poll_ticker.tick(), if changes_rx.is_none() => {
                let _ = maybe_poll(
                    &target,
                    &results_tx,
                    &mut poll_task,
                    &mut poll_seq,
                    &write_state,
                    &active_session,
                    session_gen,
                );
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use vibecast_messages::PlayerState;
    use vibecast_player_api::PlaybackMediaPayload;

    use super::*;

    struct RecordingPlayer {
        commands: Mutex<Vec<PlayerCommand>>,
    }

    #[async_trait]
    impl Player for RecordingPlayer {
        async fn send(&self, command: PlayerCommand) {
            self.commands.lock().unwrap().push(command);
        }
    }

    struct MockVolumeTarget {
        state: Mutex<(f64, bool)>,
        writes: Mutex<Vec<(f64, bool)>>,
        fail_read: bool,
        fail_write: bool,
        serialize: Option<tokio::sync::Mutex<()>>,
        gate_write: Option<usize>,
        write_started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        write_release: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        second_write: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        block_read_after_write: Mutex<bool>,
        read_entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        read_delay: Duration,
        changes_rx: Mutex<Option<mpsc::Receiver<()>>>,
        read_count: std::sync::atomic::AtomicUsize,
        gate_read: Option<usize>,
        read_gate_started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        read_gate_release: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    }

    impl MockVolumeTarget {
        fn new(level: f64, muted: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new((level, muted)),
                writes: Mutex::new(Vec::new()),
                fail_read: false,
                fail_write: false,
                serialize: None,
                gate_write: None,
                write_started: Mutex::new(None),
                write_release: tokio::sync::Mutex::new(None),
                second_write: Mutex::new(None),
                block_read_after_write: Mutex::new(false),
                read_entered: Mutex::new(None),
                read_delay: Duration::ZERO,
                changes_rx: Mutex::new(None),
                read_count: std::sync::atomic::AtomicUsize::new(0),
                gate_read: None,
                read_gate_started: Mutex::new(None),
                read_gate_release: tokio::sync::Mutex::new(None),
            })
        }

        fn failing() -> Arc<Self> {
            Arc::new(Self {
                fail_read: true,
                fail_write: true,
                ..Arc::try_unwrap(Self::new(0.0, false)).ok().unwrap()
            })
        }
    }

    #[async_trait]
    impl VolumeTarget for MockVolumeTarget {
        async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
            let _guard = match &self.serialize {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            if self.fail_read {
                return Err("unreachable".into());
            }
            if *self.block_read_after_write.lock().unwrap() {
                let tx = self.read_entered.lock().unwrap().take();
                if let Some(tx) = tx {
                    let _ = tx.send(());
                    tokio::time::sleep(self.read_delay).await;
                }
            }
            let snapshot = *self.state.lock().unwrap();
            let read_num = self
                .read_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if self.gate_read.is_none_or(|n| n == read_num) {
                let gate_tx = self.read_gate_started.lock().unwrap().take();
                if let Some(tx) = gate_tx {
                    let _ = tx.send(());
                    if let Some(rx) = self.read_gate_release.lock().await.take() {
                        let _ = rx.await;
                    }
                    // When `gate_read` is set, return the pre-gate snapshot so tests can
                    // distinguish the gated read from a follow-up refresh read.
                    if self.gate_read.is_some() {
                        return Ok(Some(snapshot));
                    }
                    return Ok(Some(*self.state.lock().unwrap()));
                }
            }
            Ok(Some(snapshot))
        }

        fn subscribe_changes(&self) -> Option<mpsc::Receiver<()>> {
            self.changes_rx.lock().unwrap().take()
        }

        async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
            let _guard = match &self.serialize {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            if self.fail_write {
                return Err("unreachable".into());
            }
            let write_num = {
                let mut writes = self.writes.lock().unwrap();
                writes.push((level, muted));
                writes.len()
            };
            if self.gate_write == Some(write_num) {
                if let Some(tx) = self.write_started.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.write_release.lock().await.take() {
                    let _ = rx.await;
                }
            }
            if write_num == 1 && self.read_entered.lock().unwrap().is_some() {
                *self.block_read_after_write.lock().unwrap() = true;
            }
            *self.state.lock().unwrap() = (level, muted);
            if write_num == 2 {
                if let Some(tx) = self.second_write.lock().unwrap().take() {
                    let _ = tx.send(());
                }
            }
            Ok(())
        }
    }

    #[test]
    fn parses_pactl_volume_and_mute_outputs() {
        assert_eq!(
            parse_pactl_volume(
                "Volume: front-left: 32768 /  50% / -18.06 dB,   front-right: 32768 /  50% / -18.06 dB"
            ),
            Some(0.5)
        );
        assert_eq!(parse_pactl_volume("mono: 0 / 0% / -inf dB"), Some(0.0));
        assert_eq!(parse_pactl_volume("Volume: front-left: 150%"), Some(1.0));
        assert_eq!(parse_pactl_volume("no percent here"), None);

        assert_eq!(parse_pactl_mute("Mute: yes\n"), Some(true));
        assert_eq!(parse_pactl_mute("Mute: no\n"), Some(false));
        assert_eq!(parse_pactl_mute("mute: YES"), Some(true));
        assert_eq!(parse_pactl_mute("Mute: maybe"), None);
        assert_eq!(parse_pactl_mute("unrelated"), None);
    }

    #[test]
    fn pulse_volume_target_rejects_invalid_sink_or_bin() {
        assert!(PulseVolumeTarget::new("", "@DEFAULT_SINK@").is_err());
        assert!(PulseVolumeTarget::new("pactl\n", "@DEFAULT_SINK@").is_err());
        assert!(PulseVolumeTarget::new("pactl", "").is_err());
        assert!(PulseVolumeTarget::new("pactl", "-bad-flag").is_err());
        assert!(PulseVolumeTarget::new("pactl", "sink\x00name").is_err());
        assert!(PulseVolumeTarget::new("pactl", "@DEFAULT_SINK@").is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pulse_volume_target_runs_fake_pactl_script() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("vol");
        let mute_file = dir.path().join("mute");
        std::fs::write(&state_file, "42").unwrap();
        std::fs::write(&mute_file, "no").unwrap();

        let script = dir.path().join("fake-pactl");
        let body = format!(
            r#"#!/bin/sh
cmd="$1"
sink="$2"
val="$3"
[ "$sink" = "line_out" ] || exit 2
case "$cmd" in
  get-sink-volume)
    pct=$(cat "{state}")
    printf "Volume: front-left: 0 / %s%% / 0.00 dB\n" "$pct"
    ;;
  get-sink-mute)
    printf "Mute: %s\n" "$(cat "{mute}")"
    ;;
  set-sink-volume)
    printf "%s" "${{val%%%}}" > "{state}"
    ;;
  set-sink-mute)
    if [ "$val" = "1" ]; then printf "yes" > "{mute}"; else printf "no" > "{mute}"; fi
    ;;
  *) exit 3 ;;
esac
"#,
            state = state_file.display(),
            mute = mute_file.display(),
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let target = PulseVolumeTarget::new(script.to_str().unwrap(), "line_out").unwrap();
        assert_eq!(target.read_volume().await.unwrap(), Some((0.42, false)));

        target.set_volume(0.736, true).await.unwrap();
        assert_eq!(target.read_volume().await.unwrap(), Some((0.74, true)));
    }

    #[tokio::test]
    async fn mirror_intercepts_volume_drops_browser_reports_and_polls_external() {
        let target = MockVolumeTarget::new(0.35, false);
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (inner_tx, inner_rx) = mpsc::channel(16);

        let (player, mut reports) = wrap_player_with_volume_mirror(
            Arc::clone(&target) as Arc<dyn VolumeTarget>,
            Arc::clone(&inner) as Arc<dyn Player>,
            inner_rx,
            None,
        );

        // Initial connect report (session_id: None).
        let init = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            init,
            PlayerReport::Volume {
                session_id: None,
                level: 0.35,
                muted: false,
            }
        );

        // Suppress browser Volume reports; pass State straight through.
        inner_tx
            .send(PlayerReport::Volume {
                session_id: Some("s1".into()),
                level: 1.0,
                muted: false,
            })
            .await
            .unwrap();
        inner_tx
            .send(PlayerReport::State {
                session_id: "s1".into(),
                player_state: PlayerState::Playing,
                current_time: 1.0,
                duration: Some(10.0),
                idle_reason: None,
                load_id: Some(1),
            })
            .await
            .unwrap();
        let next = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(next, PlayerReport::State { .. }));

        // Load forwards to inner player and emits session-scoped volume read.
        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let load_vol = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            load_vol,
            PlayerReport::Volume {
                session_id: Some("s1".into()),
                level: 0.35,
                muted: false,
            }
        );

        // Batch the burst of Volume commands; never forward them to inner player.
        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.2,
                muted: false,
            })
            .await;
        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.6,
                muted: true,
            })
            .await;
        player
            .send(PlayerCommand::Play {
                session_id: "s1".into(),
            })
            .await;
        player
            .send(PlayerCommand::Pause {
                session_id: "s1".into(),
            })
            .await;
        player
            .send(PlayerCommand::Seek {
                session_id: "s1".into(),
                position: 5.0,
            })
            .await;
        player
            .send(PlayerCommand::PlaybackRate {
                session_id: "s1".into(),
                rate: 1.5,
            })
            .await;
        player
            .send(PlayerCommand::UpdateTitle {
                session_id: "s1".into(),
                title: "Title".into(),
            })
            .await;

        let confirmed = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            confirmed,
            PlayerReport::Volume {
                session_id: Some(ref sid),
                ..
            } if sid == "s1"
        ));
        // Wait for any batched follow-up write to apply using the observed target state.
        tokio::time::timeout(Duration::from_secs(2), async {
            while *target.state.lock().unwrap() != (0.6, true) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("batched target write should reach (0.6, true)");
        let writes = target.writes.lock().unwrap().clone();
        assert_eq!(writes.last(), Some(&(0.6, true)));
        assert!(
            writes.len() <= 2,
            "expected coalesced writes, got {writes:?}"
        );

        let forwarded = inner.commands.lock().unwrap().clone();
        assert!(!forwarded
            .iter()
            .any(|cmd| matches!(cmd, PlayerCommand::Volume { .. })));
        assert_eq!(forwarded.len(), 6);

        // Periodic poll picks up external hardware changes.
        *target.state.lock().unwrap() = (0.8, false);
        let polled = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                match reports.recv().await.unwrap() {
                    PlayerReport::Volume { level, muted, .. }
                        if (level - 0.8).abs() < 1e-6 && !muted =>
                    {
                        break (level, muted);
                    }
                    _ => continue,
                }
            }
        })
        .await
        .expect("polled external volume change");
        assert_eq!(polled, (0.8, false));

        // Closing inner_reports terminates the worker cleanly.
        drop(inner_tx);
        let ended = tokio::time::timeout(Duration::from_secs(2), async {
            while reports.recv().await.is_some() {}
        })
        .await;
        assert!(ended.is_ok());
    }

    #[tokio::test]
    async fn failed_write_with_unreadable_target_emits_no_confirmation() {
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (player, mut reports) = wrap_player_with_volume_mirror(
            MockVolumeTarget::failing(),
            Arc::clone(&inner) as Arc<dyn Player>,
            inner_rx,
            None,
        );

        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.8,
                muted: false,
            })
            .await;

        let report = tokio::time::timeout(Duration::from_millis(400), reports.recv()).await;
        assert!(
            report.is_err(),
            "must not emit fabricated volume confirmation: {report:?}"
        );
    }

    #[tokio::test]
    async fn stale_session_write_done_does_not_poison_new_session() {
        let (write_started_tx, write_started_rx) = tokio::sync::oneshot::channel();
        let (release_write_tx, release_write_rx) = tokio::sync::oneshot::channel();

        let target = Arc::new(MockVolumeTarget {
            gate_write: Some(1),
            write_started: Mutex::new(Some(write_started_tx)),
            write_release: tokio::sync::Mutex::new(Some(release_write_rx)),
            ..Arc::try_unwrap(MockVolumeTarget::new(0.3, false))
                .ok()
                .unwrap()
        });
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (player, mut reports) = wrap_player_with_volume_mirror(
            target,
            Arc::clone(&inner) as Arc<dyn Player>,
            inner_rx,
            None,
        );

        // Drain initial connect report.
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        // Start a slow write for s1, wait until it's in flight, switch to s2, then release s1.
        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.7,
                muted: false,
            })
            .await;
        write_started_rx.await.unwrap();

        player
            .send(PlayerCommand::Load {
                session_id: "s2".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = release_write_tx.send(());

        // s2 must receive a session-scoped volume report, and s1 must not emit after s2 loaded.
        let got = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            got,
            PlayerReport::Volume {
                session_id: Some("s2".into()),
                level: 0.7,
                muted: false,
            }
        );
        // Confirm no trailing stale report for s1 arrives (duplicate s2 reads are fine).
        let deadline = tokio::time::Instant::now() + Duration::from_millis(120);
        while let Ok(Some(report)) = tokio::time::timeout_at(deadline, reports.recv()).await {
            assert!(
                !matches!(
                    report,
                    PlayerReport::Volume {
                        session_id: Some(ref sid),
                        ..
                    } if sid == "s1"
                ),
                "unexpected trailing s1 report after s2 load: {report:?}"
            );
        }
    }

    #[tokio::test]
    async fn cancel_stops_mirror_worker_immediately() {
        let target = MockVolumeTarget::new(0.4, false);
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (_player, mut reports) =
            wrap_player_with_volume_mirror(target, inner, inner_rx, Some(cancel_rx));
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();
        cancel_tx.send(true).unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            while reports.recv().await.is_some() {}
        })
        .await;
        assert!(closed.is_ok());
    }

    #[tokio::test]
    async fn stop_and_session_switch_drop_pending_batched_write() {
        for stop_first in [true, false] {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();

            let target = Arc::new(MockVolumeTarget {
                gate_write: Some(1),
                write_started: Mutex::new(Some(started_tx)),
                write_release: tokio::sync::Mutex::new(Some(release_rx)),
                ..Arc::try_unwrap(MockVolumeTarget::new(0.3, false))
                    .ok()
                    .unwrap()
            });
            let inner = Arc::new(RecordingPlayer {
                commands: Mutex::new(Vec::new()),
            });
            let (_inner_tx, inner_rx) = mpsc::channel(8);
            let (player, mut reports) = wrap_player_with_volume_mirror(
                Arc::clone(&target) as Arc<dyn VolumeTarget>,
                inner,
                inner_rx,
                None,
            );
            let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap();

            player
                .send(PlayerCommand::Load {
                    session_id: "s1".into(),
                    load_id: 1,
                    media: PlaybackMediaPayload::default(),
                })
                .await;
            let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap();

            player
                .send(PlayerCommand::Volume {
                    session_id: "s1".into(),
                    level: 0.5,
                    muted: false,
                })
                .await;
            started_rx.await.unwrap();
            player
                .send(PlayerCommand::Volume {
                    session_id: "s1".into(),
                    level: 0.9,
                    muted: false,
                })
                .await;
            if stop_first {
                player
                    .send(PlayerCommand::Stop {
                        session_id: "s1".into(),
                    })
                    .await;
            }
            player
                .send(PlayerCommand::Load {
                    session_id: "s2".into(),
                    load_id: 1,
                    media: PlaybackMediaPayload::default(),
                })
                .await;
            let _ = release_tx.send(());

            let got = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                got,
                PlayerReport::Volume { session_id: Some(ref sid), .. } if sid == "s2"
            ));
            // Give any errant queued write a short window to run after the worker already handled s2.
            let _ = tokio::time::timeout(Duration::from_millis(80), reports.recv()).await;
            assert_eq!(
                *target.writes.lock().unwrap(),
                vec![(0.5, false)],
                "stop_first={stop_first}"
            );
        }
    }

    #[tokio::test]
    async fn pending_write_dispatches_without_waiting_on_blocked_read_back() {
        let (read_entered_tx, read_entered_rx) = tokio::sync::oneshot::channel();
        let (second_write_tx, second_write_rx) = tokio::sync::oneshot::channel();

        let target = Arc::new(MockVolumeTarget {
            read_entered: Mutex::new(Some(read_entered_tx)),
            second_write: Mutex::new(Some(second_write_tx)),
            read_delay: Duration::from_secs(10),
            ..Arc::try_unwrap(MockVolumeTarget::new(0.4, false))
                .ok()
                .unwrap()
        });
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (player, mut reports) = wrap_player_with_volume_mirror(target, inner, inner_rx, None);
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.5,
                muted: false,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), read_entered_rx)
            .await
            .unwrap()
            .unwrap();

        // Read-back is now sleeping for 10s; a second write must still dispatch promptly.
        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.8,
                muted: false,
            })
            .await;
        let dispatched = tokio::time::timeout(Duration::from_secs(2), second_write_rx).await;
        assert!(
            dispatched.is_ok(),
            "second write blocked behind confirmation read-back"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pulse_volume_target_reads_concurrently_bounds_writes_and_subscribes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("slow-pactl");
        let body = r#"#!/bin/sh
cmd="$1"
case "$cmd" in
  get-sink-volume)
    sleep 0.25
    printf "Volume: front-left: 0 / 50%% / 0.00 dB\n"
    ;;
  get-sink-mute)
    sleep 0.25
    printf "Mute: no\n"
    ;;
  set-sink-volume)
    exit 0
    ;;
  set-sink-mute)
    sleep 4
    echo "mute failed" >&2
    exit 1
    ;;
  subscribe)
    printf "Event 'change' on sink #0\n"
    sleep 0.5
    ;;
  *) exit 3 ;;
esac
"#;
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let target = PulseVolumeTarget::new(script.to_str().unwrap(), "line_out").unwrap();

        let t0 = tokio::time::Instant::now();
        assert_eq!(target.read_volume().await.unwrap(), Some((0.5, false)));
        // Generous margin to avoid flakes on loaded CI runners while still catching 2x0.25s serialization.
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "read_volume took too long: {:?}",
            t0.elapsed()
        );

        let t1 = tokio::time::Instant::now();
        assert!(target.set_volume(0.6, true).await.is_err());
        assert!(
            t1.elapsed() < Duration::from_secs(4),
            "set_volume did not enforce per-call timeout: {:?}",
            t1.elapsed()
        );

        let mut rx = target.subscribe_changes().unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pulse_volume_target_includes_stderr_on_error() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("err-pactl");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf 'sink missing \\033[31mhttps://example.com/secret\\033[0m\\000\\r\\nline2\\n' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let target = PulseVolumeTarget::new(script.to_str().unwrap(), "missing").unwrap();
        let err = target.read_volume().await.unwrap_err().to_string();
        assert!(err.contains("sink missing"), "{err}");
        assert!(err.contains("<url>"), "{err}");
        assert!(!err.contains("secret"), "{err}");
        assert!(!err.chars().any(char::is_control), "{err:?}");
    }

    #[test]
    fn matches_pactl_subscribe_line_filters_numeric_sink_index() {
        assert!(matches_pactl_subscribe_line(
            "Event 'change' on sink #3",
            "3"
        ));
        assert!(!matches_pactl_subscribe_line(
            "Event 'change' on sink #30",
            "3"
        ));
        assert!(!matches_pactl_subscribe_line(
            "Event 'change' on source #3",
            "3"
        ));
        assert!(matches_pactl_subscribe_line(
            "Event 'change' on sink #7",
            "@DEFAULT_SINK@"
        ));
    }

    async fn send_change_and_wait(tx: &mpsc::Sender<()>) {
        // Send twice on a 1-slot channel and wait for capacity after each send so the
        // worker must finish processing the first `changes_rx` arm before we proceed.
        for _ in 0..2 {
            tx.send(()).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while tx.capacity() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn pump_pactl_subscribe_handles_invalid_utf8_overlong_lines_and_throttles_bursts() {
        use tokio::io::AsyncWriteExt;

        fn spawn_pump(
            throttle: Duration,
        ) -> (
            tokio::io::DuplexStream,
            mpsc::Receiver<()>,
            tokio::task::JoinHandle<()>,
        ) {
            let (writer, reader) = tokio::io::duplex(8192);
            let (tx, rx) = mpsc::channel(16);
            let task = tokio::spawn(pump_pactl_subscribe(reader, "1".into(), tx, throttle));
            (writer, rx, task)
        }
        async fn close_and_join(
            writer: tokio::io::DuplexStream,
            task: tokio::task::JoinHandle<()>,
        ) {
            drop(writer);
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap();
        }
        async fn expect_event(rx: &mut mpsc::Receiver<()>) {
            assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .is_some());
        }

        // 1. Invalid UTF-8 and overlong line with a matching prefix emit nothing.
        {
            let (mut writer, mut rx, task) = spawn_pump(Duration::from_millis(50));
            writer.write_all(b"\xff\xfe invalid\n").await.unwrap();
            let mut overlong = b"Event 'change' on sink #1 ".to_vec();
            overlong.resize(MAX_PACTL_SUBSCRIBE_LINE_BYTES + 128, b'x');
            overlong.push(b'\n');
            writer.write_all(&overlong).await.unwrap();
            close_and_join(writer, task).await;
            assert!(rx.recv().await.is_none());
        }

        // 2. Split-chunk matching line emits on leading edge; burst during long cooldown
        //    flushes its pending trailing event on EOF.
        {
            let (mut writer, mut rx, task) = spawn_pump(Duration::from_secs(10));
            writer.write_all(b"Event 'change' ").await.unwrap();
            writer.write_all(b"on sink #1\n").await.unwrap();
            expect_event(&mut rx).await;
            for _ in 0..4 {
                writer
                    .write_all(b"Event 'change' on sink #1\n")
                    .await
                    .unwrap();
            }
            close_and_join(writer, task).await;
            expect_event(&mut rx).await;
            assert!(rx.recv().await.is_none());
        }

        // 3. Single unterminated matching line flushes at EOF.
        {
            let (mut writer, mut rx, task) = spawn_pump(Duration::from_millis(50));
            writer
                .write_all(b"Event 'change' on sink #1")
                .await
                .unwrap();
            close_and_join(writer, task).await;
            expect_event(&mut rx).await;
            assert!(rx.recv().await.is_none());
        }

        // 4. Live trailing-edge throttle timer emits second event before EOF.
        {
            let (mut writer, mut rx, task) = spawn_pump(Duration::from_millis(50));
            for _ in 0..5 {
                writer
                    .write_all(b"Event 'change' on sink #1\n")
                    .await
                    .unwrap();
            }
            expect_event(&mut rx).await;
            expect_event(&mut rx).await;
            close_and_join(writer, task).await;
            assert!(rx.recv().await.is_none());
        }
    }

    #[tokio::test]
    async fn same_session_reload_preserves_pending_batched_write() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (second_tx, second_rx) = tokio::sync::oneshot::channel();

        let target = Arc::new(MockVolumeTarget {
            gate_write: Some(1),
            write_started: Mutex::new(Some(started_tx)),
            write_release: tokio::sync::Mutex::new(Some(release_rx)),
            second_write: Mutex::new(Some(second_tx)),
            ..Arc::try_unwrap(MockVolumeTarget::new(0.3, false))
                .ok()
                .unwrap()
        });
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (player, mut reports) = wrap_player_with_volume_mirror(
            Arc::clone(&target) as Arc<dyn VolumeTarget>,
            inner,
            inner_rx,
            None,
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.5,
                muted: false,
            })
            .await;
        started_rx.await.unwrap();
        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.7,
                muted: false,
            })
            .await;
        // Same-session track advance must preserve the queued 0.7 write.
        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 2,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = release_tx.send(());

        tokio::time::timeout(Duration::from_secs(2), second_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *target.writes.lock().unwrap(),
            vec![(0.5, false), (0.7, false)]
        );
    }

    #[tokio::test]
    async fn session_load_aborts_stale_confirmation_read_back_under_serialized_target() {
        let (read_entered_tx, read_entered_rx) = tokio::sync::oneshot::channel();
        let (changes_tx, changes_rx) = mpsc::channel(1);

        let target = Arc::new(MockVolumeTarget {
            serialize: Some(tokio::sync::Mutex::new(())),
            read_entered: Mutex::new(Some(read_entered_tx)),
            read_delay: Duration::from_secs(10),
            changes_rx: Mutex::new(Some(changes_rx)),
            ..Arc::try_unwrap(MockVolumeTarget::new(0.42, false))
                .ok()
                .unwrap()
        });
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (player, mut reports) = wrap_player_with_volume_mirror(target, inner, inner_rx, None);
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.5,
                muted: false,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), read_entered_rx)
            .await
            .unwrap()
            .unwrap();
        // `results_rx` is biased ahead of `changes_rx`, so once the worker drains this
        // 1-slot notification, `WriteFinished` has deterministically cleared `batch.writing`.
        send_change_and_wait(&changes_tx).await;

        player
            .send(PlayerCommand::Load {
                session_id: "s2".into(),
                load_id: 2,
                media: PlaybackMediaPayload::default(),
            })
            .await;

        let got = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .expect("s2 initial read should not wait for aborted s1 confirmation read-back")
            .unwrap();
        assert!(matches!(
            got,
            PlayerReport::Volume {
                session_id: Some(ref sid),
                level,
                muted: false,
            } if sid == "s2" && (level - 0.5).abs() < 1e-6
        ));
    }

    #[tokio::test]
    async fn stale_session_set_volume_does_not_write_or_clobber_pending_update() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (second_tx, second_rx) = tokio::sync::oneshot::channel();
        let target = Arc::new(MockVolumeTarget {
            gate_write: Some(1),
            write_started: Mutex::new(Some(started_tx)),
            write_release: tokio::sync::Mutex::new(Some(release_rx)),
            second_write: Mutex::new(Some(second_tx)),
            ..Arc::try_unwrap(MockVolumeTarget::new(0.3, false))
                .ok()
                .unwrap()
        });
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (player, mut reports) = wrap_player_with_volume_mirror(
            Arc::clone(&target) as Arc<dyn VolumeTarget>,
            inner,
            inner_rx,
            None,
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        // SetVolume before any Load (active_session == None) must be ignored.
        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.9,
                muted: true,
            })
            .await;

        player
            .send(PlayerCommand::Load {
                session_id: "s2".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        player
            .send(PlayerCommand::Volume {
                session_id: "s2".into(),
                level: 0.5,
                muted: false,
            })
            .await;
        started_rx.await.unwrap();
        player
            .send(PlayerCommand::Volume {
                session_id: "s2".into(),
                level: 0.8,
                muted: false,
            })
            .await;
        // Stale s1 command must neither write nor overwrite s2's pending 0.8 write.
        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.1,
                muted: true,
            })
            .await;
        let _ = release_tx.send(());

        tokio::time::timeout(Duration::from_secs(2), second_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *target.writes.lock().unwrap(),
            vec![(0.5, false), (0.8, false)]
        );
    }

    #[tokio::test]
    async fn backpressured_report_channel_preserves_state_priority_coalesces_volume_and_cancels() {
        let (changes_tx, changes_rx) = mpsc::channel(4);
        let target = Arc::new(MockVolumeTarget {
            changes_rx: Mutex::new(Some(changes_rx)),
            ..Arc::try_unwrap(MockVolumeTarget::new(0.2, false))
                .ok()
                .unwrap()
        });
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (inner_tx, inner_rx) = mpsc::channel(128);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (player, mut reports) = wrap_player_with_volume_mirror(
            Arc::clone(&target) as Arc<dyn VolumeTarget>,
            inner,
            inner_rx,
            Some(cancel_rx),
        );
        // Drain initial report and establish an active session so `subscribe_changes` reads run.
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();
        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();

        // Fill the 64-slot outer report channel without reading.
        for i in 0..REPORT_CHANNEL_CAPACITY {
            inner_tx
                .send(PlayerReport::State {
                    session_id: "s1".into(),
                    player_state: PlayerState::Playing,
                    current_time: i as f64,
                    duration: Some(100.0),
                    idle_reason: None,
                    load_id: Some(1),
                })
                .await
                .unwrap();
        }
        // Queue one non-volume report (held in `pending_report`).
        inner_tx
            .send(PlayerReport::State {
                session_id: "s1".into(),
                player_state: PlayerState::Paused,
                current_time: 999.0,
                duration: Some(100.0),
                idle_reason: None,
                load_id: Some(1),
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while inner_tx.capacity() < 128 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // Queue two volume reads via subscribe_changes while the report channel is full
        // so `0.4` is coalesced and overwritten by `0.7` in `pending_volume`.
        let reads_before = target.read_count.load(std::sync::atomic::Ordering::SeqCst);
        *target.state.lock().unwrap() = (0.4, false);
        changes_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while target.read_count.load(std::sync::atomic::Ordering::SeqCst) < reads_before + 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        *target.state.lock().unwrap() = (0.7, true);
        changes_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while target.read_count.load(std::sync::atomic::Ordering::SeqCst) < reads_before + 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // A third same-value read can only start after read #2's `PollRead(0.7)`
        // finished `try_emit_volume` and cleared `poll_task.0`.
        changes_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while target.read_count.load(std::sync::atomic::Ordering::SeqCst) < reads_before + 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // First drain the 64 buffered Playing states, then verify Paused arrives
        // BEFORE the coalesced latest Volume report (0.7, muted: true).
        for i in 0..REPORT_CHANNEL_CAPACITY {
            let got = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                got,
                PlayerReport::State {
                    player_state: PlayerState::Playing,
                    current_time,
                    ..
                } if (current_time - i as f64).abs() < 1e-6
            ));
        }
        let next = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                next,
                PlayerReport::State {
                    player_state: PlayerState::Paused,
                    current_time,
                    ..
                } if (current_time - 999.0).abs() < 1e-6
            ),
            "pending_report must not be overtaken by pending_volume: {next:?}"
        );
        let vol = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                vol,
                PlayerReport::Volume {
                    session_id: Some(ref sid),
                    level,
                    muted: true,
                } if sid == "s1" && (level - 0.7).abs() < 1e-6
            ),
            "pending_volume must coalesce to latest (0.7, muted: true): {vol:?}"
        );
        assert!(
            reports.try_recv().is_err(),
            "earlier coalesced volume report (0.4) must not be emitted"
        );

        // Fill again and verify `cancel` exits and drops `outer_reports_tx` while all 64
        // slots remain occupied (do NOT drain before observing closure).
        for i in 0..(REPORT_CHANNEL_CAPACITY + 1) {
            inner_tx
                .send(PlayerReport::State {
                    session_id: "s1".into(),
                    player_state: PlayerState::Playing,
                    current_time: i as f64,
                    duration: Some(100.0),
                    idle_reason: None,
                    load_id: Some(1),
                })
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while inner_tx.capacity() < 128 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        cancel_tx.send(true).unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            while !reports.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            closed.is_ok(),
            "cancel must unblock and exit while report channel is still full"
        );
        assert_eq!(reports.len(), REPORT_CHANNEL_CAPACITY);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn subscribe_changes_triggers_read_queues_during_inflight_and_falls_back_to_poll() {
        let (changes_tx, changes_rx) = mpsc::channel(1);
        let (gate_started_tx, gate_started_rx) = tokio::sync::oneshot::channel();
        let (gate_release_tx, gate_release_rx) = tokio::sync::oneshot::channel();

        let target = Arc::new(MockVolumeTarget {
            changes_rx: Mutex::new(Some(changes_rx)),
            // Read #1 is the startup InitialRead (ungated); read #2 is SessionRead for "s1" (gated).
            gate_read: Some(2),
            read_gate_started: Mutex::new(Some(gate_started_tx)),
            read_gate_release: tokio::sync::Mutex::new(Some(gate_release_rx)),
            ..Arc::try_unwrap(MockVolumeTarget::new(0.3, false))
                .ok()
                .unwrap()
        });
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (player, mut reports) = wrap_player_with_volume_mirror(
            Arc::clone(&target) as Arc<dyn VolumeTarget>,
            inner,
            inner_rx,
            None,
        );

        // Drain the ungated startup InitialRead (0.3).
        let init = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            init,
            PlayerReport::Volume {
                session_id: None,
                level,
                muted: false,
            } if (level - 0.3).abs() < 1e-6
        ));

        // Load "s1" and wait until its SessionRead (read #2) is blocked inside the gate.
        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), gate_started_rx)
            .await
            .unwrap()
            .unwrap();

        // Update state and notify while SessionRead is still in flight; the worker must
        // record `refresh_pending` and run a follow-up PollRead after SessionRead returns 0.3.
        *target.state.lock().unwrap() = (0.65, false);
        send_change_and_wait(&changes_tx).await;
        let _ = gate_release_tx.send(());

        let first = tokio::time::timeout(Duration::from_secs(1), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                first,
                PlayerReport::Volume {
                    session_id: Some(ref sid),
                    level,
                    muted: false,
                } if sid == "s1" && (level - 0.3).abs() < 1e-6
            ),
            "gated SessionRead must report pre-change 0.3 first: {first:?}"
        );

        // Queued refresh must emit the post-change 0.65 level promptly without waiting 2 s.
        let got = tokio::time::timeout(Duration::from_secs(1), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                got,
                PlayerReport::Volume {
                    session_id: Some(ref sid),
                    level,
                    muted: false,
                } if sid == "s1" && (level - 0.65).abs() < 1e-6
            ),
            "change event during in-flight SessionRead must trigger follow-up PollRead: {got:?}"
        );

        // Dropping `changes_tx` closes the subscription and re-enables 2 s polling fallback.
        drop(changes_tx);
        *target.state.lock().unwrap() = (0.85, true);
        let polled = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                match reports.recv().await.unwrap() {
                    PlayerReport::Volume {
                        session_id: Some(ref sid),
                        level,
                        muted: true,
                    } if sid == "s1" && (level - 0.85).abs() < 1e-6 => break (level, true),
                    _ => continue,
                }
            }
        })
        .await
        .expect("closing subscribe_changes must fall back to periodic polling");
        assert_eq!(polled, (0.85, true));
    }

    #[tokio::test]
    async fn write_finished_clears_self_inflicted_change_before_confirmation_read() {
        let (changes_tx, changes_rx) = mpsc::channel(1);
        let (write_started_tx, write_started_rx) = tokio::sync::oneshot::channel();
        let (write_release_tx, write_release_rx) = tokio::sync::oneshot::channel();
        let target = Arc::new(MockVolumeTarget {
            changes_rx: Mutex::new(Some(changes_rx)),
            gate_write: Some(1),
            write_started: Mutex::new(Some(write_started_tx)),
            write_release: tokio::sync::Mutex::new(Some(write_release_rx)),
            ..Arc::try_unwrap(MockVolumeTarget::new(0.2, false))
                .ok()
                .unwrap()
        });
        let inner = Arc::new(RecordingPlayer {
            commands: Mutex::new(Vec::new()),
        });
        let (_inner_tx, inner_rx) = mpsc::channel(8);
        let (player, mut reports) = wrap_player_with_volume_mirror(
            Arc::clone(&target) as Arc<dyn VolumeTarget>,
            inner,
            inner_rx,
            None,
        );
        // Drain InitialRead and SessionRead (2 reads total).
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();
        player
            .send(PlayerCommand::Load {
                session_id: "s1".into(),
                load_id: 1,
                media: PlaybackMediaPayload::default(),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();
        let reads_before = target.read_count.load(std::sync::atomic::Ordering::SeqCst);

        player
            .send(PlayerCommand::Volume {
                session_id: "s1".into(),
                level: 0.6,
                muted: false,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), write_started_rx)
            .await
            .unwrap()
            .unwrap();
        // Notify while `set_volume` is still running (self-inflicted pactl event).
        send_change_and_wait(&changes_tx).await;
        let _ = write_release_tx.send(());

        let confirmed = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            confirmed,
            PlayerReport::Volume {
                session_id: Some(ref sid),
                level,
                muted: false,
            } if sid == "s1" && (level - 0.6).abs() < 1e-6
        ));
        // Now emit a single genuine post-write change; total reads must increase by exactly 1
        // (proving the self-inflicted event during `set_volume` triggered no extra PollRead).
        *target.state.lock().unwrap() = (0.75, true);
        changes_tx.send(()).await.unwrap();
        let polled = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            polled,
            PlayerReport::Volume {
                session_id: Some(ref sid),
                level,
                muted: true,
            } if sid == "s1" && (level - 0.75).abs() < 1e-6
        ));
        assert_eq!(
            target.read_count.load(std::sync::atomic::Ordering::SeqCst),
            reads_before + 2,
            "change event during set_volume must not trigger a redundant PollRead"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn confirm_covers_refresh_restores_pending_poll_when_confirmation_fails_or_is_superseded()
    {
        struct FlakyConfirmTarget {
            inner: Arc<MockVolumeTarget>,
            fail_read_num: usize,
            state_on_fail: Option<(f64, bool)>,
        }

        #[async_trait]
        impl VolumeTarget for FlakyConfirmTarget {
            async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
                let n = self
                    .inner
                    .read_count
                    .load(std::sync::atomic::Ordering::SeqCst)
                    + 1;
                if n == self.fail_read_num {
                    if let Some(next_state) = self.state_on_fail {
                        *self.inner.state.lock().unwrap() = next_state;
                    }
                    let _ = self
                        .inner
                        .read_count
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return Err("transient read error".into());
                }
                self.inner.read_volume().await
            }

            async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
                self.inner.set_volume(level, muted).await
            }

            fn subscribe_changes(&self) -> Option<mpsc::Receiver<()>> {
                self.inner.subscribe_changes()
            }
        }

        struct ParkedRefreshFixture {
            player: Arc<dyn Player>,
            reports: mpsc::Receiver<PlayerReport>,
            _inner_tx: mpsc::Sender<PlayerReport>,
            _changes_tx: mpsc::Sender<()>,
            release: tokio::sync::oneshot::Sender<()>,
        }

        async fn setup_with_parked_refresh(
            fail_read_num: usize,
            state_on_fail: Option<(f64, bool)>,
            gate_read: usize,
        ) -> ParkedRefreshFixture {
            let (changes_tx, changes_rx) = mpsc::channel(1);
            let (write_started_tx, write_started_rx) = tokio::sync::oneshot::channel();
            let (write_release_tx, write_release_rx) = tokio::sync::oneshot::channel();
            let (read_gate_started_tx, read_gate_started_rx) = tokio::sync::oneshot::channel();
            let (read_gate_release_tx, read_gate_release_rx) = tokio::sync::oneshot::channel();
            let inner_target = Arc::new(MockVolumeTarget {
                changes_rx: Mutex::new(Some(changes_rx)),
                gate_write: Some(1),
                write_started: Mutex::new(Some(write_started_tx)),
                write_release: tokio::sync::Mutex::new(Some(write_release_rx)),
                gate_read: Some(gate_read),
                read_gate_started: Mutex::new(Some(read_gate_started_tx)),
                read_gate_release: tokio::sync::Mutex::new(Some(read_gate_release_rx)),
                ..Arc::try_unwrap(MockVolumeTarget::new(0.2, false))
                    .ok()
                    .unwrap()
            });
            let target = Arc::new(FlakyConfirmTarget {
                inner: inner_target,
                fail_read_num,
                state_on_fail,
            });
            let inner = Arc::new(RecordingPlayer {
                commands: Mutex::new(Vec::new()),
            });
            let (inner_tx, inner_rx) = mpsc::channel(8);
            let (player, mut reports) = wrap_player_with_volume_mirror(
                target as Arc<dyn VolumeTarget>,
                inner,
                inner_rx,
                None,
            );
            let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap();
            player
                .send(PlayerCommand::Load {
                    session_id: "s1".into(),
                    load_id: 1,
                    media: PlaybackMediaPayload::default(),
                })
                .await;
            let _ = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap();
            player
                .send(PlayerCommand::Volume {
                    session_id: "s1".into(),
                    level: 0.5,
                    muted: false,
                })
                .await;
            tokio::time::timeout(Duration::from_secs(2), write_started_rx)
                .await
                .unwrap()
                .unwrap();
            // Change event during write #1 sets `refresh_pending`, which `WriteFinished` transfers into `confirm_covers_refresh` before confirmation read #3 starts.
            send_change_and_wait(&changes_tx).await;
            let _ = write_release_tx.send(());
            tokio::time::timeout(Duration::from_secs(2), read_gate_started_rx)
                .await
                .unwrap()
                .unwrap();
            ParkedRefreshFixture {
                player,
                reports,
                _inner_tx: inner_tx,
                _changes_tx: changes_tx,
                release: read_gate_release_tx,
            }
        }

        // Subcase 1: confirmation read-back #3 fails -> restores `refresh_pending` -> read #4.
        {
            let ParkedRefreshFixture {
                player: _player,
                mut reports,
                _inner_tx,
                _changes_tx,
                release,
            } = setup_with_parked_refresh(3, Some((0.72, false)), 4).await;
            let _ = release.send(());
            let recovered = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                recovered,
                PlayerReport::Volume {
                    session_id: Some(ref sid),
                    level,
                    muted: false,
                } if sid == "s1" && (level - 0.72).abs() < 1e-6
            ));
        }

        // Subcase 2: newer SetVolume arrives while confirmation read-back #3 is in flight,
        // aborting it; write #2 confirmation read #4 fails (setting state to (0.9, true)),
        // proving restored `refresh_pending` fires follow-up PollRead #5.
        {
            let ParkedRefreshFixture {
                player,
                mut reports,
                _inner_tx,
                _changes_tx,
                mut release,
            } = setup_with_parked_refresh(4, Some((0.9, true)), 3).await;
            // Under `start_paused = true`, `sleep` drains all ready tasks (so `run_mirror_worker`
            // processes `WriteFinished(gen: 1)` and moves `refresh_pending` into
            // `confirm_covers_refresh`) before advancing past `VOLUME_BATCH_QUIET` so write #2
            // dispatches immediately via `start_write_task`.
            tokio::time::sleep(crate::state::VOLUME_BATCH_QUIET + Duration::from_millis(1)).await;
            player
                .send(PlayerCommand::Volume {
                    session_id: "s1".into(),
                    level: 0.55,
                    muted: false,
                })
                .await;
            // Prove write #2 aborted gated confirmation read #3 without letting read #3
            // complete and emit `WriteConfirmed(gen: 1)`.
            tokio::time::timeout(Duration::from_secs(2), release.closed())
                .await
                .expect("write #2 must abort gated confirmation read #3");
            let recovered = tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                recovered,
                PlayerReport::Volume {
                    session_id: Some(ref sid),
                    level,
                    muted: true,
                } if sid == "s1" && (level - 0.9).abs() < 1e-6
            ));
        }
    }
}

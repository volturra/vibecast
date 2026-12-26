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
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use vibecast_player_api::{Player, PlayerCommand, PlayerReport};

use crate::state::{clamp_volume, AudioBackend, SinkError};

const VOLUME_OP_TIMEOUT: Duration = Duration::from_secs(5);
const VOLUME_POLL_INTERVAL: Duration = Duration::from_secs(2);
const VOLUME_BATCH_QUIET: Duration = Duration::from_millis(100);
const VOLUME_BATCH_MAX: Duration = Duration::from_millis(500);
const VOLUME_REPORT_EPSILON: f64 = 1e-6;
const MAX_PACTL_STDOUT_BYTES: usize = 64 * 1024;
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

impl PulseVolumeTarget {
    /// Validate and construct a `pactl`-backed volume target.
    pub fn new(pactl_bin: impl Into<String>, sink: impl Into<String>) -> Result<Self, SinkError> {
        let pactl_bin = pactl_bin.into();
        if pactl_bin.chars().any(char::is_control) {
            return Err(
                "pulse volume target: pactl_bin must be non-empty without control characters"
                    .into(),
            );
        }
        let pactl_bin = pactl_bin.trim().to_string();
        if pactl_bin.is_empty() {
            return Err(
                "pulse volume target: pactl_bin must be non-empty without control characters"
                    .into(),
            );
        }
        let sink = sink.into();
        if sink.chars().any(char::is_control) {
            return Err(
                "pulse volume target: sink must be non-empty without control characters".into(),
            );
        }
        let sink = sink.trim().to_string();
        if sink.is_empty() {
            return Err(
                "pulse volume target: sink must be non-empty without control characters".into(),
            );
        }
        if sink.starts_with('-') {
            return Err("pulse volume target: sink must not start with '-'".into());
        }
        Ok(Self { pactl_bin, sink })
    }

    async fn run_pactl(&self, args: &[&str]) -> Result<String, SinkError> {
        let mut cmd = Command::new(&self.pactl_bin);
        cmd.args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed executing {}: {err}", self.pactl_bin))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| SinkError::Failed("missing pactl stdout pipe".into()))?;

        let read_fut = async {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = stdout.read(&mut chunk).await.map_err(|err| {
                    SinkError::Failed(format!("reading pactl output failed: {err}"))
                })?;
                if n == 0 {
                    break;
                }
                let remaining = MAX_PACTL_STDOUT_BYTES.saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..n.min(remaining)]);
                if buf.len() >= MAX_PACTL_STDOUT_BYTES {
                    break;
                }
            }
            let status = child
                .wait()
                .await
                .map_err(|err| SinkError::Failed(format!("waiting for pactl failed: {err}")))?;
            if !status.success() {
                return Err(SinkError::Failed(format!(
                    "pactl exited with status {status}"
                )));
            }
            Ok(String::from_utf8_lossy(&buf).into_owned())
        };

        tokio::time::timeout(VOLUME_OP_TIMEOUT, read_fut)
            .await
            .map_err(|_| SinkError::Failed("pactl command timed out".into()))?
    }
}

#[async_trait]
impl VolumeTarget for PulseVolumeTarget {
    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        let vol_out = self.run_pactl(&["get-sink-volume", &self.sink]).await?;
        let mute_out = self.run_pactl(&["get-sink-mute", &self.sink]).await?;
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
        self.run_pactl(&["set-sink-volume", &self.sink, &pct])
            .await?;
        self.run_pactl(&["set-sink-mute", &self.sink, mute_arg])
            .await?;
        Ok(())
    }
}

/// Parse the first `<digits>%` volume percentage from `pactl get-sink-volume`.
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

/// Parse `Mute: yes` / `Mute: no` from `pactl get-sink-mute`.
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
    WriteDone {
        session_id: String,
        gen: u64,
        confirmed: (f64, bool),
    },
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

#[derive(Debug, Clone)]
struct PendingWrite {
    session_id: String,
    level: f64,
    muted: bool,
    gen: u64,
}

#[derive(Default)]
struct WriteBatch {
    pending: Option<PendingWrite>,
    last_command: Option<tokio::time::Instant>,
    last_write: Option<tokio::time::Instant>,
    in_flight: Option<u64>,
}

impl WriteBatch {
    fn accept(&mut self, write: PendingWrite, now: tokio::time::Instant) -> Option<PendingWrite> {
        let quiet = self
            .last_command
            .is_none_or(|last| now.duration_since(last) >= VOLUME_BATCH_QUIET);
        self.last_command = Some(now);
        let had_pending = self.pending.is_some();
        let overdue = self
            .last_write
            .is_some_and(|last| now.duration_since(last) >= VOLUME_BATCH_MAX);
        if self.in_flight.is_none() && ((!had_pending && quiet) || overdue) {
            self.pending = None;
            return Some(write);
        }
        self.pending = Some(write);
        None
    }

    fn deadline(&self) -> Option<tokio::time::Instant> {
        if self.in_flight.is_some() {
            return None;
        }
        self.pending.as_ref()?;
        let quiet = self.last_command? + VOLUME_BATCH_QUIET;
        Some(
            self.last_write
                .map_or(quiet, |last| quiet.min(last + VOLUME_BATCH_MAX)),
        )
    }

    fn take_due(&mut self, now: tokio::time::Instant) -> Option<PendingWrite> {
        if self.deadline().is_some_and(|deadline| now >= deadline) {
            self.pending.take()
        } else {
            None
        }
    }

    fn take_pending(&mut self) -> Option<PendingWrite> {
        self.pending.take()
    }

    fn mark_started(&mut self, gen: u64, now: tokio::time::Instant) {
        self.last_write = Some(now);
        self.in_flight = Some(gen);
    }

    fn mark_finished(&mut self, gen: u64) {
        if self.in_flight == Some(gen) {
            self.in_flight = None;
        }
    }

    fn is_busy(&self) -> bool {
        self.in_flight.is_some() || self.pending.is_some()
    }
}

struct MirrorTasks {
    write: Option<JoinHandle<()>>,
    poll: Option<JoinHandle<()>>,
}

impl Drop for MirrorTasks {
    fn drop(&mut self) {
        if let Some(t) = self.write.take() {
            t.abort();
        }
        if let Some(t) = self.poll.take() {
            t.abort();
        }
    }
}

fn abort_task(slot: &mut Option<JoinHandle<()>>) {
    if let Some(task) = slot.take() {
        task.abort();
    }
}

fn volume_differs(prev: Option<(f64, bool)>, next: (f64, bool)) -> bool {
    match prev {
        None => true,
        Some((p_level, p_muted)) => {
            p_muted != next.1 || (p_level - next.0).abs() > VOLUME_REPORT_EPSILON
        }
    }
}

async fn read_target_volume(target: &Arc<dyn VolumeTarget>) -> Option<(f64, bool)> {
    match tokio::time::timeout(VOLUME_OP_TIMEOUT, target.read_volume()).await {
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

fn start_write_task(
    target: &Arc<dyn VolumeTarget>,
    results_tx: &mpsc::UnboundedSender<TaskResult>,
    tasks: &mut MirrorTasks,
    batch: &mut WriteBatch,
    write: PendingWrite,
    now: tokio::time::Instant,
) {
    let target = Arc::clone(target);
    let results_tx = results_tx.clone();
    batch.mark_started(write.gen, now);
    tasks.write = Some(tokio::spawn(async move {
        match tokio::time::timeout(
            VOLUME_OP_TIMEOUT,
            target.set_volume(write.level, write.muted),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::warn!(%err, "external volume set failed"),
            Err(_) => tracing::warn!("external volume set timed out"),
        }
        let confirmed = read_target_volume(&target)
            .await
            .unwrap_or((write.level, write.muted));
        let _ = results_tx.send(TaskResult::WriteDone {
            session_id: write.session_id,
            gen: write.gen,
            confirmed,
        });
    }));
}

/// Wrap an inner [`Player`] and its [`PlayerReport`] stream with external
/// volume mirroring driven by `target`.
///
/// Browser [`PlayerReport::Volume`] frames are dropped, incoming
/// [`PlayerCommand::Volume`] frames are redirected to `target` (never sent to
/// `inner_player`), and polled/confirmed external levels are emitted on the
/// returned report channel.
#[must_use]
pub fn wrap_player_with_volume_mirror(
    target: Arc<dyn VolumeTarget>,
    inner_player: Arc<dyn Player>,
    inner_reports: mpsc::Receiver<PlayerReport>,
) -> (Arc<dyn Player>, mpsc::Receiver<PlayerReport>) {
    let (events_tx, events_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
    let (outer_reports_tx, outer_reports_rx) = mpsc::channel(REPORT_CHANNEL_CAPACITY);
    tokio::spawn(run_mirror_worker(
        target,
        events_rx,
        inner_reports,
        outer_reports_tx,
    ));
    let player: Arc<dyn Player> = Arc::new(ExternalVolumePlayer {
        inner: inner_player,
        events_tx,
    });
    (player, outer_reports_rx)
}

async fn run_mirror_worker(
    target: Arc<dyn VolumeTarget>,
    mut events_rx: mpsc::Receiver<MirrorEvent>,
    mut inner_reports: mpsc::Receiver<PlayerReport>,
    outer_reports_tx: mpsc::Sender<PlayerReport>,
) {
    let (results_tx, mut results_rx) = mpsc::unbounded_channel();
    let mut tasks = MirrorTasks {
        write: None,
        poll: None,
    };
    let mut batch = WriteBatch::default();
    let mut active_session: Option<String> = None;
    let mut last_reported: Option<(f64, bool)> = None;
    let mut session_gen: u64 = 0;
    let mut write_gen: u64 = 0;

    // Initial connect read (session_id: None).
    {
        let target = Arc::clone(&target);
        let results_tx = results_tx.clone();
        tasks.poll = Some(tokio::spawn(async move {
            let volume = read_target_volume(&target).await;
            let _ = results_tx.send(TaskResult::InitialRead(volume));
        }));
    }

    let mut poll_ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + VOLUME_POLL_INTERVAL,
        VOLUME_POLL_INTERVAL,
    );
    poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let batch_deadline = batch.deadline();
        tokio::select! {
            () = outer_reports_tx.closed() => break,
            report = inner_reports.recv() => match report {
                Some(PlayerReport::Volume { .. }) => {}
                Some(other) => {
                    if outer_reports_tx.send(other).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            Some(event) = events_rx.recv() => match event {
                MirrorEvent::SessionLoaded(sid) => {
                    session_gen = session_gen.wrapping_add(1);
                    active_session = Some(sid.clone());
                    last_reported = None;
                    abort_task(&mut tasks.poll);
                    let target = Arc::clone(&target);
                    let results_tx = results_tx.clone();
                    let gen = session_gen;
                    tasks.poll = Some(tokio::spawn(async move {
                        let volume = read_target_volume(&target).await;
                        let _ = results_tx.send(TaskResult::SessionRead {
                            session_id: sid,
                            gen,
                            volume,
                        });
                    }));
                }
                MirrorEvent::SessionStopped(sid) => {
                    if active_session.as_deref() == Some(&sid) {
                        session_gen = session_gen.wrapping_add(1);
                        active_session = None;
                        abort_task(&mut tasks.poll);
                    }
                }
                MirrorEvent::SetVolume { session_id, level, muted } => {
                    write_gen = write_gen.wrapping_add(1);
                    last_reported = None;
                    abort_task(&mut tasks.poll);
                    let now = tokio::time::Instant::now();
                    if let Some(write) = batch.accept(
                        PendingWrite {
                            session_id,
                            level,
                            muted,
                            gen: write_gen,
                        },
                        now,
                    ) {
                        start_write_task(&target, &results_tx, &mut tasks, &mut batch, write, now);
                    }
                }
            },
            () = async {
                let deadline = batch_deadline.unwrap();
                tokio::time::sleep_until(deadline).await;
            }, if batch_deadline.is_some() => {
                let now = tokio::time::Instant::now();
                if let Some(write) = batch.take_due(now) {
                    start_write_task(&target, &results_tx, &mut tasks, &mut batch, write, now);
                }
            },
            Some(result) = results_rx.recv() => match result {
                TaskResult::InitialRead(Some((level, muted))) => {
                    if active_session.is_none() && !batch.is_busy() {
                        last_reported = Some((level, muted));
                        if outer_reports_tx
                            .send(PlayerReport::Volume {
                                session_id: None,
                                level,
                                muted,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                TaskResult::InitialRead(None) => {}
                TaskResult::SessionRead { session_id, gen, volume: Some((level, muted)) } => {
                    if gen == session_gen
                        && active_session.as_deref() == Some(session_id.as_str())
                        && !batch.is_busy()
                    {
                        last_reported = Some((level, muted));
                        if outer_reports_tx
                            .send(PlayerReport::Volume {
                                session_id: Some(session_id),
                                level,
                                muted,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                TaskResult::SessionRead { .. } => {}
                TaskResult::PollRead { session_id, gen, volume: Some((level, muted)) } => {
                    if gen == session_gen
                        && active_session.as_deref() == Some(session_id.as_str())
                        && !batch.is_busy()
                        && volume_differs(last_reported, (level, muted))
                    {
                        last_reported = Some((level, muted));
                        if outer_reports_tx
                            .send(PlayerReport::Volume {
                                session_id: Some(session_id),
                                level,
                                muted,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                TaskResult::PollRead { .. } => {}
                TaskResult::WriteDone { session_id, gen, confirmed } => {
                    tasks.write = None;
                    batch.mark_finished(gen);
                    if let Some(next) = batch.take_pending() {
                        let now = tokio::time::Instant::now();
                        start_write_task(&target, &results_tx, &mut tasks, &mut batch, next, now);
                    } else if gen == write_gen {
                        last_reported = Some(confirmed);
                        if outer_reports_tx
                            .send(PlayerReport::Volume {
                                session_id: Some(session_id),
                                level: confirmed.0,
                                muted: confirmed.1,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            },
            _ = poll_ticker.tick() => {
                let Some(sid) = active_session.clone() else {
                    continue;
                };
                if batch.is_busy() || tasks.poll.as_ref().is_some_and(|t| !t.is_finished()) {
                    continue;
                }
                let target = Arc::clone(&target);
                let results_tx = results_tx.clone();
                let gen = session_gen;
                tasks.poll = Some(tokio::spawn(async move {
                    let volume = read_target_volume(&target).await;
                    let _ = results_tx.send(TaskResult::PollRead {
                        session_id: sid,
                        gen,
                        volume,
                    });
                }));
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
        read_returns_none: Mutex<bool>,
    }

    impl MockVolumeTarget {
        fn new(level: f64, muted: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new((level, muted)),
                writes: Mutex::new(Vec::new()),
                read_returns_none: Mutex::new(false),
            })
        }
    }

    #[async_trait]
    impl VolumeTarget for MockVolumeTarget {
        async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
            if *self.read_returns_none.lock().unwrap() {
                return Ok(None);
            }
            Ok(Some(*self.state.lock().unwrap()))
        }

        async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
            *self.state.lock().unwrap() = (level, muted);
            self.writes.lock().unwrap().push((level, muted));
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

        // Browser Volume report is suppressed; State passes straight through.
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

        // Burst of Volume commands is batched and never reaches inner player.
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
        // Wait for any batched follow-up write to settle.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(*target.state.lock().unwrap(), (0.6, true));
        assert!(target.writes.lock().unwrap().len() <= 2);

        let forwarded = inner.commands.lock().unwrap().clone();
        assert!(!forwarded
            .iter()
            .any(|cmd| matches!(cmd, PlayerCommand::Volume { .. })));
        assert_eq!(forwarded.len(), 6);

        // External hardware change is picked up by the periodic poll.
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
}

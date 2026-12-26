//! Generic subprocess command audio backend.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rustix::process::Signal;
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use vibecast_audio_common::strip_proxy_env;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload};

use crate::process::{group_exists, signal_group, PlayerProcess};
use crate::state::{
    AudioBackend, PlaybackSnapshot, SinkError, SinkMetadata, SinkProxySlot, StatusCallback,
    WallclockPosition,
};

/// How long a paused player can rely on its media connection. Servers drop a
/// connection that is not read.
const PAUSED_CONNECTION_LIFETIME: Duration = Duration::from_secs(30);

/// Split a shell-like command template into argv tokens without invoking a shell,
/// handling single/double quotes and backslash escapes.
pub fn split_argv(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            Some('"') => {
                if c == '"' {
                    quote = None;
                } else if c == '\\' {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            current.push(chars.next().unwrap());
                            continue;
                        }
                    }
                    current.push('\\');
                } else {
                    current.push(c);
                }
            }
            None => {
                if c.is_whitespace() {
                    if in_token {
                        args.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else if c == '\'' || c == '"' {
                    quote = Some(c);
                    in_token = true;
                } else if c == '\\' {
                    let next = chars
                        .next()
                        .ok_or_else(|| "trailing backslash in command template".to_string())?;
                    current.push(next);
                    in_token = true;
                } else {
                    current.push(c);
                    in_token = true;
                }
            }
            Some(_) => unreachable!(),
        }
    }
    if quote.is_some() {
        return Err("unclosed quote in command template".to_string());
    }
    if in_token {
        args.push(current);
    }
    if args.is_empty() {
        return Err("command template must not be empty".to_string());
    }
    Ok(args)
}

#[derive(Default)]
struct CommandInner {
    state: PlaybackSnapshot,
    pos: WallclockPosition,
    current_url: Option<String>,
    current_headers: HashMap<String, String>,
    current_metadata: SinkMetadata,
    pid: Option<u32>,
    /// Set by the proxy once the track's server has answered the command.
    answered: Option<Arc<OnceLock<Instant>>>,
    /// Whether `pos` has taken `answered` into account.
    started: bool,
    paused_at: Option<Instant>,
    generation: u64,
    callback: Option<StatusCallback>,
}

impl CommandInner {
    /// The current state. A command is taken to play from the moment the
    /// track's server has answered it, and to be buffering until then.
    fn snapshot(&mut self) -> PlaybackSnapshot {
        let answered = self.answered.as_ref().and_then(|at| at.get().copied());
        if let (false, Some(at)) = (self.started, answered) {
            self.started = true;
            if self.state.state == PlayerState::Playing {
                self.pos.play_since(at);
            }
        }
        let mut snap = self.state.clone();
        if snap.state == PlayerState::Playing && !self.started {
            snap.state = PlayerState::Buffering;
        }
        let pos = self.pos.current();
        snap.current_time = snap.duration.map_or(pos, |duration| pos.min(duration));
        snap
    }

    fn fail(&mut self) {
        self.pos.reset(0.0, false);
        self.state = PlaybackSnapshot {
            state: PlayerState::Idle,
            current_time: 0.0,
            duration: self.current_metadata.duration,
            idle_reason: Some(IdleReason::Error),
        };
    }
}

/// Subprocess audio backend spawning a command template containing `{url}` (and
/// optionally `{start_time}`: without it, playback always starts at 0 and seeks
/// are ignored). It pauses and resumes with `SIGSTOP`/`SIGCONT`; after a long
/// pause it restarts at the position if there is a `{start_time}`. It runs no
/// shell and has a fixed volume (`supports_volume() == false`).
pub struct CommandSink {
    template: Vec<String>,
    /// Whether the template takes `{start_time}`. Without it every start is at 0.
    can_start_at: bool,
    allow_loopback: bool,
    allowed_loopback_origins: Vec<(String, u16)>,
    proxy: SinkProxySlot,
    op_lock: AsyncMutex<()>,
    inner: Arc<Mutex<CommandInner>>,
    watcher: Mutex<Option<JoinHandle<()>>>,
}

impl CommandSink {
    /// Build a [`CommandSink`] from a command template string (e.g.
    /// `"ffplay -nodisp -autoexit -protocol_whitelist http,tcp,crypto {url}"`).
    pub fn new(command_template: &str) -> Result<Self, String> {
        let template = split_argv(command_template)?;
        if !template.iter().any(|arg| arg.contains("{url}")) {
            return Err("player command must contain a {url} placeholder".to_string());
        }
        Ok(Self {
            can_start_at: template.iter().any(|arg| arg.contains("{start_time}")),
            template,
            allow_loopback: false,
            allowed_loopback_origins: Vec::new(),
            proxy: SinkProxySlot::default(),
            op_lock: AsyncMutex::new(()),
            inner: Arc::new(Mutex::new(CommandInner::default())),
            watcher: Mutex::new(None),
        })
    }

    /// Control whether `load()` permits loopback media URLs (disabled by default).
    #[must_use]
    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Permit explicit trusted loopback proxy/relay origins (e.g. PlayerBridge).
    #[must_use]
    pub fn with_allowed_loopback_origins(mut self, origins: Vec<(String, u16)>) -> Self {
        self.allowed_loopback_origins = origins;
        self
    }

    /// Recommended [`PlayerRegistration`] payload for a generic command sink.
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
            model: model.or_else(|| Some("Command Audio".into())),
            capabilities: PlayerCapabilitiesPayload {
                platform: Some("command".into()),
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

    fn emit(&self, snap: PlaybackSnapshot) {
        let cb = self.inner.lock().unwrap().callback.clone();
        if let Some(cb) = cb {
            cb(snap);
        }
    }

    /// Restart the current track at `position`, unless it has ended.
    async fn restart_at(&self, position: f64, autoplay: bool) -> Result<(), SinkError> {
        let (url, hdrs, meta) = {
            let inner = self.inner.lock().unwrap();
            if inner.state.state == PlayerState::Idle {
                return Ok(());
            }
            let Some(u) = inner.current_url.clone() else {
                return Ok(());
            };
            (
                u,
                inner.current_headers.clone(),
                inner.current_metadata.clone(),
            )
        };
        self.load(&url, "", &hdrs, autoplay, position, meta).await
    }

    /// End the child's process group. If the caller is cancelled, `pid` and the
    /// watcher stay in place, so the next call finishes the job.
    async fn terminate_locked(&self) {
        let pid = self.inner.lock().unwrap().pid;
        if let Some(pid) = pid {
            let _ = signal_group(pid, Signal::CONT);
            let _ = signal_group(pid, Signal::TERM);
            let mut group_alive = true;
            for _ in 0..20 {
                if !group_exists(pid) {
                    group_alive = false;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if group_alive && group_exists(pid) {
                let _ = signal_group(pid, Signal::KILL);
            }
            self.inner.lock().unwrap().pid = None;
        }
        let watcher = self.watcher.lock().unwrap().take();
        if let Some(watcher) = watcher {
            watcher.abort();
            let _ = watcher.await;
        }
    }
}

#[async_trait]
impl AudioBackend for CommandSink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.inner.lock().unwrap().callback = Some(cb);
    }

    fn supports_volume(&self) -> bool {
        false
    }

    async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
        Err("command output has no volume control; use the mpv backend".into())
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
        let (grant, valid_url) = self
            .proxy
            .resolve_url(
                url,
                headers,
                self.allow_loopback,
                &self.allowed_loopback_origins,
            )
            .await?;
        let http_proxy = crate::state::player_http_proxy(&valid_url)?;
        let answered = Some(grant.answered());
        let _guard = self.op_lock.lock().await;
        // Advance generation before terminating the old child so its SIGTERM watcher exit
        // cannot emit a stale Idle(Error) snapshot into SinkDriver.
        let gen_id = {
            let mut inner = self.inner.lock().unwrap();
            inner.generation = inner.generation.wrapping_add(1);
            inner.generation
        };
        self.terminate_locked().await;
        self.proxy.install_grant(grant);

        let clamped_start = if self.can_start_at {
            crate::state::clamp_non_negative(start_time)
        } else {
            0.0
        };
        let start_str = format!("{clamped_start:.3}");
        let argv: Vec<String> = self
            .template
            .iter()
            .map(|tok| {
                tok.replace("{url}", &valid_url)
                    .replace("{start_time}", &start_str)
            })
            .collect();

        let mut cmd = Command::new(&argv[0]);
        strip_proxy_env(&mut cmd);
        cmd.env("http_proxy", http_proxy)
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = match PlayerProcess::spawn(&mut cmd) {
            Ok(child) => child,
            Err(err) => {
                self.proxy.clear_grant();
                self.inner.lock().unwrap().fail();
                return Err(SinkError::OutputUnavailable(format!(
                    "failed spawning command sink {}: {err}",
                    argv[0]
                )));
            }
        };
        let pid = child.id();

        {
            let mut inner = self.inner.lock().unwrap();
            inner.pid = pid;
            inner.current_url = Some(url.trim().to_string());
            inner.current_headers = headers.clone();
            inner.current_metadata = metadata.clone();
            inner.answered = answered;
            inner.started = false;
            inner.pos.reset(clamped_start, false);
            inner.paused_at = None;
            inner.state = PlaybackSnapshot {
                state: PlayerState::Playing,
                current_time: clamped_start,
                duration: metadata.duration,
                idle_reason: None,
            };
        }

        let inner_ref = Arc::clone(&self.inner);
        let watcher = tokio::spawn(async move {
            let status = child.wait().await;
            let maybe_cb = {
                let mut inner = inner_ref.lock().unwrap();
                if inner.generation != gen_id || inner.pid != pid {
                    return;
                }
                inner.pid = None;
                // The command is done: end anything it left running.
                if let Some(pid) = pid {
                    let _ = signal_group(pid, Signal::KILL);
                }
                if matches!(
                    inner.state.state,
                    PlayerState::Playing | PlayerState::Paused | PlayerState::Buffering
                ) {
                    // Some players (`ffplay`) exit with 0 when they cannot
                    // open or decode the track.
                    let position = inner.snapshot().current_time;
                    let finished = status.is_ok_and(|s| s.success())
                        && !crate::state::ended_early(
                            position,
                            clamped_start,
                            inner.current_metadata.duration,
                        );
                    let pos = if finished {
                        inner.current_metadata.duration.unwrap_or(position)
                    } else {
                        position
                    };
                    inner.pos.reset(pos, false);
                    inner.state = PlaybackSnapshot {
                        state: PlayerState::Idle,
                        current_time: pos,
                        duration: inner.current_metadata.duration,
                        idle_reason: Some(if finished {
                            IdleReason::Finished
                        } else {
                            IdleReason::Error
                        }),
                    };
                    Some((inner.state.clone(), inner.callback.clone()))
                } else {
                    None
                }
            };
            if let Some((snap, Some(cb))) = maybe_cb {
                cb(snap);
            }
        });
        *self.watcher.lock().unwrap() = Some(watcher);

        if !autoplay {
            if let Some(pid) = pid {
                if let Err(err) = signal_group(pid, Signal::STOP) {
                    {
                        let mut inner = self.inner.lock().unwrap();
                        inner.generation = inner.generation.wrapping_add(1);
                    }
                    self.terminate_locked().await;
                    self.proxy.clear_grant();
                    self.inner.lock().unwrap().fail();
                    return Err(err.into());
                }
                let mut inner = self.inner.lock().unwrap();
                if inner.pid == Some(pid) {
                    inner.pos.set_playing(false);
                    inner.paused_at = Some(Instant::now());
                    inner.state.state = PlayerState::Paused;
                }
            }
        }
        let snap = self.status();
        self.emit(snap);
        Ok(())
    }

    async fn play(&self) -> Result<(), SinkError> {
        let stale_at = {
            let inner = self.inner.lock().unwrap();
            let paused_for = inner.paused_at.map(|at| at.elapsed());
            (self.can_start_at && paused_for > Some(PAUSED_CONNECTION_LIFETIME))
                .then(|| inner.pos.current())
        };
        if let Some(position) = stale_at {
            return self.restart_at(position, true).await;
        }
        let _guard = self.op_lock.lock().await;
        let pid = self.inner.lock().unwrap().pid;
        if let Some(pid) = pid {
            signal_group(pid, Signal::CONT)?;
            let snap = {
                let mut inner = self.inner.lock().unwrap();
                if inner.pid != Some(pid) {
                    return Ok(()); // the player exited meanwhile
                }
                // First, so that time spent paused does not count.
                inner.snapshot();
                inner.state.state = PlayerState::Playing;
                inner.paused_at = None;
                if inner.started {
                    inner.pos.set_playing(true);
                }
                inner.snapshot()
            };
            self.emit(snap);
        }
        Ok(())
    }

    async fn pause(&self) -> Result<(), SinkError> {
        let _guard = self.op_lock.lock().await;
        let pid = self.inner.lock().unwrap().pid;
        if let Some(pid) = pid {
            signal_group(pid, Signal::STOP)?;
            let snap = {
                let mut inner = self.inner.lock().unwrap();
                if inner.pid != Some(pid) {
                    return Ok(()); // the player exited meanwhile
                }
                // Takes a start that no one has asked about yet into account.
                inner.snapshot();
                inner.pos.set_playing(false);
                inner.paused_at.get_or_insert_with(Instant::now);
                inner.state.state = PlayerState::Paused;
                inner.snapshot()
            };
            self.emit(snap);
        }
        Ok(())
    }

    async fn seek(&self, position: f64) -> Result<(), SinkError> {
        if !self.can_start_at {
            tracing::debug!("ignoring seek: the command template has no {{start_time}}");
            return Ok(());
        }
        let autoplay = self.inner.lock().unwrap().state.state == PlayerState::Playing;
        self.restart_at(position, autoplay).await
    }

    async fn stop(&self) -> Result<(), SinkError> {
        let _guard = self.op_lock.lock().await;
        self.proxy.clear_grant();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.generation = inner.generation.wrapping_add(1);
        }
        self.terminate_locked().await;
        let snap = {
            let mut inner = self.inner.lock().unwrap();
            inner.current_url = None;
            inner.current_headers.clear();
            inner.pos.reset(0.0, false);
            inner.state = PlaybackSnapshot {
                state: PlayerState::Idle,
                current_time: 0.0,
                duration: inner.current_metadata.duration,
                idle_reason: Some(IdleReason::Cancelled),
            };
            inner.state.clone()
        };
        self.emit(snap);
        Ok(())
    }

    async fn shutdown(&self) {
        let _ = self.stop().await;
        self.proxy.shutdown().await;
    }

    fn status(&self) -> PlaybackSnapshot {
        self.inner.lock().unwrap().snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_argv_respects_quotes_and_rejects_broken_templates() {
        assert_eq!(
            split_argv("mpv --no-video --title=\"Song Name\" '{url}'").unwrap(),
            vec!["mpv", "--no-video", "--title=Song Name", "{url}"]
        );
        assert!(split_argv("").is_err());
        assert!(split_argv("mpv 'unterminated").is_err());
        assert!(CommandSink::new("mpv --no-video").is_err());
    }

    #[tokio::test]
    async fn the_command_reaches_http_hosts_only_through_the_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env");
        let template = format!(
            "sh -c 'echo \"$http_proxy $1\" > \"$2.new\"; mv \"$2.new\" \"$2\"' _ {{url}} {}",
            out.display()
        );
        let sink = CommandSink::new(&template)
            .unwrap()
            .with_allow_loopback(true);
        let url = "http://127.0.0.1:9999/a.mp3";
        let (headers, metadata) = (HashMap::new(), SinkMetadata::default());
        sink.load(url, "audio/mpeg", &headers, true, 0.0, metadata)
            .await
            .unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match std::fs::read_to_string(&out) {
                    Ok(text) => break text,
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await
        .unwrap();
        let (proxy, track) = seen.split_once(' ').unwrap();
        assert!(
            proxy.starts_with("http://127.0.0.1:") && track.starts_with(&format!("{proxy}/p/")),
            "{seen}"
        );
    }

    #[tokio::test]
    async fn command_sink_runs_validates_urls_and_reports_fixed_volume() {
        let sink = CommandSink::new("true {url} {start_time}")
            .unwrap()
            .with_allow_loopback(true);
        assert!(!sink.supports_volume());
        sink.initialize_volume().await.unwrap();

        // Rejects dangerous schemes and option injection.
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
        assert!(sink
            .load(
                "-evil",
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata::default()
            )
            .await
            .is_err());

        sink.load(
            "http://127.0.0.1:9999/test.mp3",
            "audio/mpeg",
            &HashMap::new(),
            true,
            0.0,
            SinkMetadata::default(),
        )
        .await
        .unwrap();
        wait_until("exit", || sink.status().state == PlayerState::Idle).await;

        // With allow_loopback=false, arbitrary loopback (:8011) is rejected while trusted origin
        // (:8010) passes validation.
        let scoped = CommandSink::new("true {url} {start_time}")
            .unwrap()
            .with_allowed_loopback_origins(vec![("127.0.0.1".into(), 8010)]);
        assert!(scoped
            .load(
                "http://127.0.0.1:8011/cert",
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata::default(),
            )
            .await
            .is_err());
        let mut hdrs = HashMap::new();
        hdrs.insert("Authorization".into(), "Bearer tok".into());
        scoped
            .load(
                "http://127.0.0.1:8010/manifest/1.mpd",
                "application/dash+xml",
                &hdrs,
                true,
                0.0,
                SinkMetadata::default(),
            )
            .await
            .unwrap();
        // Seeking after loading a trusted origin with allow_loopback=false must preserve
        // canonical URL + headers and re-prepare them instead of re-validating proxy loopback URL.
        scoped.seek(12.5).await.unwrap();
        let inner = scoped.inner.lock().unwrap();
        assert_eq!(
            inner.current_url.as_deref(),
            Some("http://127.0.0.1:8010/manifest/1.mpd")
        );
        assert_eq!(inner.current_headers, hdrs);
    }

    #[tokio::test]
    async fn command_sink_seek_does_not_emit_stale_idle_error() {
        let sink = CommandSink::new("env X={url} T={start_time} sleep 5")
            .unwrap()
            .with_allow_loopback(true);
        let events = Arc::new(Mutex::new(Vec::<PlaybackSnapshot>::new()));
        let events_cb = Arc::clone(&events);
        sink.set_status_callback(Arc::new(move |snap| {
            events_cb.lock().unwrap().push(snap);
        }))
        .await;

        sink.load(
            "http://127.0.0.1:9999/long.mp3",
            "audio/mpeg",
            &HashMap::new(),
            true,
            0.0,
            SinkMetadata::default(),
        )
        .await
        .unwrap();

        sink.seek(10.0).await.unwrap();
        assert!(sink.status().current_time >= 10.0);
        tokio::time::sleep(Duration::from_millis(50)).await;
        sink.stop().await.unwrap();

        let snaps = events.lock().unwrap();
        assert!(
            !snaps
                .iter()
                .any(|s| s.state == PlayerState::Idle && s.idle_reason == Some(IdleReason::Error)),
            "terminating superseded child during seek must never emit Idle(Error): {snaps:?}"
        );
    }

    async fn load_at(sink: &CommandSink, start_time: f64) {
        sink.load(
            "http://127.0.0.1:9999/a.mp3",
            "audio/mpeg",
            &HashMap::new(),
            true,
            start_time,
            SinkMetadata::default(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn template_without_start_time_reports_the_position_it_plays_at() {
        let sink = CommandSink::new("env X={url} sleep 5")
            .unwrap()
            .with_allow_loopback(true);
        load_at(&sink, 60.0).await;
        assert!(sink.status().current_time < 5.0, "playback starts at 0");

        let pid = sink.inner.lock().unwrap().pid;
        sink.seek(100.0).await.unwrap();
        assert!(sink.status().current_time < 5.0, "the seek did not happen");
        assert_eq!(sink.inner.lock().unwrap().pid, pid, "player not restarted");
        sink.stop().await.unwrap();
    }

    /// The scheduler state letter of `pid`, or `None` once it has exited.
    #[cfg(target_os = "linux")]
    fn process_state(pid: &str) -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let state = stat.rsplit_once(") ")?.1.chars().next()?;
        (!matches!(state, 'Z' | 'X')).then_some(state)
    }

    async fn wait_until(what: &str, check: impl Fn() -> bool) {
        for _ in 0..200 {
            if check() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    /// Load a wrapper script that runs its player as a child and then runs
    /// `then`; returns the player's pid.
    #[cfg(target_os = "linux")]
    async fn load_wrapper(then: &str) -> (CommandSink, String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let sink = CommandSink::new(&format!(
            "sh -c 'sleep 30 & echo $! > \"$2\"; {then}' _ {{url}} {}",
            pid_file.display()
        ))
        .unwrap()
        .with_allow_loopback(true);
        load_at(&sink, 0.0).await;
        let read_pid = || std::fs::read_to_string(&pid_file).unwrap_or_default();
        wait_until("player pid", || read_pid().ends_with('\n')).await;
        let player = read_pid().trim().to_string();
        (sink, player, dir)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn pause_and_stop_reach_a_player_started_by_a_wrapper_script() {
        let (sink, player, _dir) = load_wrapper("wait").await;
        sink.pause().await.unwrap();
        wait_until("player paused", || process_state(&player) == Some('T')).await;
        sink.play().await.unwrap();
        wait_until("player resumed", || process_state(&player) == Some('S')).await;
        sink.stop().await.unwrap();
        wait_until("player ended", || process_state(&player).is_none()).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_player_left_behind_by_a_finished_command_is_ended() {
        let (sink, player, _dir) = load_wrapper("exit 0").await;
        wait_until("command finished", || {
            sink.status().idle_reason == Some(IdleReason::Finished)
        })
        .await;
        wait_until("player ended", || process_state(&player).is_none()).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_long_pause_restarts_the_player_at_its_position() {
        let sink = CommandSink::new("sh -c 'exec sleep 300' {url} {start_time}")
            .unwrap()
            .with_allow_loopback(true);
        let url = "http://127.0.0.1:9999/a.mp3";
        let meta = SinkMetadata::default();
        sink.load(url, "audio/mpeg", &HashMap::new(), true, 40.0, meta)
            .await
            .unwrap();
        let first = sink.inner.lock().unwrap().pid;
        sink.pause().await.unwrap();
        sink.play().await.unwrap();
        assert_eq!(sink.inner.lock().unwrap().pid, first);

        sink.pause().await.unwrap();
        sink.inner.lock().unwrap().paused_at =
            Instant::now().checked_sub(PAUSED_CONNECTION_LIFETIME + Duration::from_secs(1));
        // A second PAUSE does not make the connection any younger.
        sink.pause().await.unwrap();
        sink.play().await.unwrap();
        assert_ne!(sink.inner.lock().unwrap().pid, first);
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Buffering);
        assert!((40.0..45.0).contains(&snap.current_time));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_clean_exit_long_before_the_end_of_the_track_is_an_error() {
        // `ffplay` exits with 0 when it cannot open the track.
        for (duration, reason) in [
            (Some(180.0), IdleReason::Error),
            (Some(0.01), IdleReason::Finished),
            (None, IdleReason::Finished),
        ] {
            let sink = CommandSink::new("sh -c 'sleep 0.1' {url}")
                .unwrap()
                .with_allow_loopback(true);
            let metadata = SinkMetadata {
                duration,
                ..Default::default()
            };
            sink.load(
                "http://127.0.0.1:9/x",
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                metadata,
            )
            .await
            .unwrap();
            wait_until("exit", || sink.status().state == PlayerState::Idle).await;
            assert_eq!(sink.status().idle_reason, Some(reason), "{duration:?}");
        }
    }

    #[tokio::test]
    async fn the_position_runs_from_the_first_answer_of_the_server() {
        let sink = CommandSink::new("env X={url} T={start_time} sleep 5")
            .unwrap()
            .with_allow_loopback(true);
        load_at(&sink, 40.0).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Buffering);
        assert_eq!(snap.current_time, 40.0);

        // Answered 3 s ago, but no one has asked for the state since.
        let answered = sink.inner.lock().unwrap().answered.clone().unwrap();
        let at = Instant::now().checked_sub(Duration::from_secs(3)).unwrap();
        answered.set(at).unwrap();
        sink.pause().await.unwrap();
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Paused);
        assert!((43.0..44.0).contains(&snap.current_time), "{snap:?}");
        sink.play().await.unwrap();
        assert_eq!(sink.status().state, PlayerState::Playing);

        // The estimate never runs past the end of the track.
        sink.inner.lock().unwrap().state.duration = Some(41.0);
        assert_eq!(sink.status().current_time, 41.0);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_command_that_cannot_run_ends_the_track_before() {
        let mut sink = CommandSink::new("env X={url} sleep 5")
            .unwrap()
            .with_allow_loopback(true);
        load_at(&sink, 0.0).await;
        sink.template = vec!["nonexistent-player".into(), "{url}".into()];
        let (url, metadata) = ("http://127.0.0.1:9999/b.mp3", SinkMetadata::default());
        let err = sink
            .load(url, "audio/mpeg", &HashMap::new(), true, 0.0, metadata)
            .await
            .unwrap_err();
        assert!(matches!(err, SinkError::OutputUnavailable(_)), "{err:?}");
        assert_eq!(sink.status().state, PlayerState::Idle);
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_load_without_autoplay_starts_the_player_suspended() {
        let sink = CommandSink::new("env X={url} sleep 30")
            .unwrap()
            .with_allow_loopback(true);
        let (url, metadata) = ("http://127.0.0.1:9999/a.mp3", SinkMetadata::default());
        sink.load(url, "audio/mpeg", &HashMap::new(), false, 0.0, metadata)
            .await
            .unwrap();
        assert_eq!(sink.status().state, PlayerState::Paused);
        let pid = sink.inner.lock().unwrap().pid.unwrap().to_string();
        wait_until("player suspended", || process_state(&pid) == Some('T')).await;
        sink.shutdown().await;
        wait_until("player ended", || process_state(&pid).is_none()).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_player_that_ignores_sigterm_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let sink = CommandSink::new(&format!(
            "sh -c 'trap \"\" TERM; touch \"$2\"; while :; do sleep 0.1; done' _ {{url}} {}",
            ready.display()
        ))
        .unwrap()
        .with_allow_loopback(true);
        load_at(&sink, 0.0).await;
        wait_until("trap set", || ready.exists()).await;
        let pid = sink.inner.lock().unwrap().pid.unwrap().to_string();
        sink.stop().await.unwrap();
        wait_until("player killed", || process_state(&pid).is_none()).await;
    }
}

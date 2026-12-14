//! Generic subprocess command audio backend (parity with `CommandAudioBackend`).

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use vibecast_audio_common::strip_proxy_env;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload};

use crate::state::{
    AudioBackend, PlaybackSnapshot, SinkMetadata, SinkProxySlot, StatusCallback, WallclockPosition,
};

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
    current_content_type: String,
    current_headers: HashMap<String, String>,
    current_metadata: SinkMetadata,
    pid: Option<u32>,
    generation: u64,
    callback: Option<StatusCallback>,
}

struct WatcherAbortGuard(Option<JoinHandle<()>>);

impl Drop for WatcherAbortGuard {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

/// Subprocess audio backend spawning a command template containing `{url}` (and
/// optionally `{start_time}`). Matches `cast_audio_lab/backend.py::CommandAudioBackend`:
/// pause/resume via `SIGSTOP`/`SIGCONT`, no shell execution, and fixed-volume
/// (`supports_volume() == false`).
pub struct CommandSink {
    template: Vec<String>,
    allow_loopback: bool,
    allowed_loopback_origins: Vec<(String, u16)>,
    proxy: SinkProxySlot,
    op_lock: AsyncMutex<()>,
    inner: Arc<Mutex<CommandInner>>,
    watcher: Mutex<Option<JoinHandle<()>>>,
}

impl CommandSink {
    /// Build a [`CommandSink`] from a command template string (e.g.
    /// `"mpv --no-video --audio-display=no {url}"`).
    pub fn new(command_template: &str) -> Result<Self, String> {
        let template = split_argv(command_template)?;
        if !template.iter().any(|arg| arg.contains("{url}")) {
            return Err("player command must contain a {url} placeholder".to_string());
        }
        Ok(Self {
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

    async fn send_posix_signal(pid: u32, sig: &str) -> Result<(), String> {
        let status = Command::new("kill")
            .args([sig, &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map_err(|err| format!("failed spawning kill {sig} {pid}: {err}"))?;
        if !status.success() {
            return Err(format!("kill {sig} {pid} failed"));
        }
        Ok(())
    }

    async fn terminate_locked(&self) {
        let mut watcher_guard = WatcherAbortGuard(self.watcher.lock().unwrap().take());
        let pid = self.inner.lock().unwrap().pid;
        if let Some(pid) = pid {
            let _ = Self::send_posix_signal(pid, "-CONT").await;
            let _ = Self::send_posix_signal(pid, "-TERM").await;
            for _ in 0..20 {
                if !Self::pid_exists(pid).await {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if Self::pid_exists(pid).await {
                let _ = Self::send_posix_signal(pid, "-KILL").await;
            }
            let mut inner = self.inner.lock().unwrap();
            if inner.pid == Some(pid) {
                inner.pid = None;
            }
        }
        if let Some(watcher) = watcher_guard.0.take() {
            watcher.abort();
            let _ = watcher.await;
        }
    }

    async fn pid_exists(pid: u32) -> bool {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success())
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

    async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), String> {
        Err("command output has no volume control; use the mpv backend".to_string())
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
        let (valid_url, _) = self
            .proxy
            .prepare_url(url, headers, self.allow_loopback, &self.allowed_loopback_origins)
            .await?;
        let _guard = self.op_lock.lock().await;
        // Advance generation before terminating the old child so its SIGTERM watcher exit
        // cannot emit a stale Idle(Error) snapshot into SinkDriver.
        let gen_id = {
            let mut inner = self.inner.lock().unwrap();
            inner.generation = inner.generation.wrapping_add(1);
            inner.generation
        };
        self.terminate_locked().await;

        let clamped_start = crate::state::clamp_non_negative(start_time);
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
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                self.proxy.clear_grant();
                return Err(format!("failed spawning command sink {}: {err}", argv[0]));
            }
        };
        let pid = child.id();

        {
            let mut inner = self.inner.lock().unwrap();
            inner.pid = pid;
            inner.current_url = Some(url.trim().to_string());
            inner.current_content_type = content_type.to_string();
            inner.current_headers = headers.clone();
            inner.current_metadata = metadata.clone();
            inner.pos.reset(clamped_start, true);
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
                if matches!(
                    inner.state.state,
                    PlayerState::Playing | PlayerState::Paused | PlayerState::Buffering
                ) {
                    let finished = status.is_ok_and(|s| s.success());
                    let pos = if finished {
                        inner
                            .current_metadata
                            .duration
                            .unwrap_or_else(|| inner.pos.current())
                    } else {
                        inner.pos.current()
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
                if let Err(err) = Self::send_posix_signal(pid, "-STOP").await {
                    {
                        let mut inner = self.inner.lock().unwrap();
                        inner.generation = inner.generation.wrapping_add(1);
                    }
                    self.terminate_locked().await;
                    self.proxy.clear_grant();
                    let mut inner = self.inner.lock().unwrap();
                    inner.pos.reset(0.0, false);
                    inner.state = PlaybackSnapshot {
                        state: PlayerState::Idle,
                        current_time: 0.0,
                        duration: inner.current_metadata.duration,
                        idle_reason: Some(IdleReason::Error),
                    };
                    return Err(err);
                }
                let mut inner = self.inner.lock().unwrap();
                inner.pos.set_playing(false);
                inner.state.state = PlayerState::Paused;
            }
        }
        let snap = self.status();
        self.emit(snap);
        Ok(())
    }

    async fn play(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        let pid = self.inner.lock().unwrap().pid;
        if let Some(pid) = pid {
            Self::send_posix_signal(pid, "-CONT").await?;
            let snap = {
                let mut inner = self.inner.lock().unwrap();
                inner.pos.set_playing(true);
                inner.state.state = PlayerState::Playing;
                inner.state.current_time = inner.pos.current();
                inner.state.clone()
            };
            self.emit(snap);
        }
        Ok(())
    }

    async fn pause(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        let pid = self.inner.lock().unwrap().pid;
        if let Some(pid) = pid {
            Self::send_posix_signal(pid, "-STOP").await?;
            let snap = {
                let mut inner = self.inner.lock().unwrap();
                inner.pos.set_playing(false);
                inner.state.state = PlayerState::Paused;
                inner.state.current_time = inner.pos.current();
                inner.state.clone()
            };
            self.emit(snap);
        }
        Ok(())
    }

    async fn seek(&self, position: f64) -> Result<(), String> {
        let (url, ct, hdrs, meta, autoplay) = {
            let inner = self.inner.lock().unwrap();
            if inner.state.state == PlayerState::Idle {
                return Ok(());
            }
            let Some(u) = inner.current_url.clone() else {
                return Ok(());
            };
            let autoplay = inner.state.state == PlayerState::Playing;
            (
                u,
                inner.current_content_type.clone(),
                inner.current_headers.clone(),
                inner.current_metadata.clone(),
                autoplay,
            )
        };
        let pos = crate::state::clamp_non_negative(position);
        self.load(&url, &ct, &hdrs, autoplay, pos, meta).await
    }

    async fn stop(&self) -> Result<(), String> {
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
        let inner = self.inner.lock().unwrap();
        let mut s = inner.state.clone();
        s.current_time = inner.pos.current();
        s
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
        tokio::time::sleep(Duration::from_millis(80)).await;
        let snap = sink.status();
        assert_eq!(snap.state, PlayerState::Idle);

        // With allow_loopback=false, arbitrary loopback (:8011) is rejected while trusted origin
        // (:8010) passes validation cleanly.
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
        // canonical URL + headers and re-prepare cleanly instead of re-validating proxy loopback URL.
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
        let sink = CommandSink::new("env X={url} sleep 5")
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
}

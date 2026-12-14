//! Generic subprocess command audio backend (parity with `CommandAudioBackend`).

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{
    PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload,
};

use crate::state::{AudioBackend, PlaybackSnapshot, SinkMetadata, StatusCallback, WallclockPosition};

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
    current_metadata: SinkMetadata,
    pid: Option<u32>,
    generation: u64,
    callback: Option<StatusCallback>,
}

/// Subprocess audio backend spawning a command template containing `{url}` (and
/// optionally `{start_time}`). Matches `cast_audio_lab/backend.py::CommandAudioBackend`:
/// pause/resume via `SIGSTOP`/`SIGCONT`, no shell execution, and refusing volume
/// initialization because free-form subprocesses cannot verify volume safety.
pub struct CommandSink {
    template: Vec<String>,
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
            op_lock: AsyncMutex::new(()),
            inner: Arc::new(Mutex::new(CommandInner::default())),
            watcher: Mutex::new(None),
        })
    }

    /// Recommended [`PlayerRegistration`] payload for a generic command sink.
    #[must_use]
    pub fn registration(player_id: impl Into<String>, name: impl Into<String>) -> PlayerRegistration {
        PlayerRegistration {
            player_id: player_id.into(),
            name: name.into(),
            kind: SinkKindPayload::Audio,
            model: Some("Command Audio".into()),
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

    async fn send_posix_signal(pid: u32, signal_flag: &str) -> Result<(), String> {
        let status = Command::new("kill")
            .args([signal_flag, &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map_err(|err| format!("failed to invoke kill {signal_flag}: {err}"))?;
        if !status.success() {
            return Err(format!("kill {signal_flag} failed for pid {pid}"));
        }
        Ok(())
    }

    async fn terminate_locked(&self) {
        let prev_watcher = self.watcher.lock().unwrap().take();
        let pid = self.inner.lock().unwrap().pid.take();
        if let Some(pid) = pid {
            let _ = Self::send_posix_signal(pid, "-CONT").await;
            let _ = Self::send_posix_signal(pid, "-TERM").await;
        }
        if let Some(mut watcher) = prev_watcher {
            if tokio::time::timeout(Duration::from_secs(2), &mut watcher)
                .await
                .is_err()
            {
                if let Some(pid) = pid {
                    let _ = Self::send_posix_signal(pid, "-KILL").await;
                }
                watcher.abort();
                let _ = watcher.await;
            }
        }
    }

    fn emit(&self, snap: PlaybackSnapshot) {
        let cb = self.inner.lock().unwrap().callback.clone();
        if let Some(cb) = cb {
            cb(snap);
        }
    }
}

#[async_trait]
impl AudioBackend for CommandSink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.inner.lock().unwrap().callback = Some(cb);
    }

    async fn initialize_volume(&self) -> Result<(), String> {
        Err("command output cannot initialize volume; use the mpv backend".to_string())
    }

    async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), String> {
        Err("command output has no volume control; use the mpv backend".to_string())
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
        self.terminate_locked().await;

        let start_str = format!("{:.3}", start_time.max(0.0));
        let argv: Vec<String> = self
            .template
            .iter()
            .map(|item| {
                item.replace("{start_time}", &start_str)
                    .replace("{url}", url)
            })
            .collect();

        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed spawning command sink {}: {err}", argv[0]))?;
        let pid = child.id();

        let gen_id = {
            let mut inner = self.inner.lock().unwrap();
            inner.generation = inner.generation.wrapping_add(1);
            inner.pid = pid;
            inner.current_url = Some(url.to_string());
            inner.current_content_type = content_type.to_string();
            inner.current_metadata = metadata.clone();
            inner.pos.reset(start_time, true);
            inner.state = PlaybackSnapshot {
                state: PlayerState::Playing,
                current_time: start_time.max(0.0),
                duration: metadata.duration,
                idle_reason: None,
            };
            inner.generation
        };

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
                Self::send_posix_signal(pid, "-STOP").await?;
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
        if !self.template.iter().any(|arg| arg.contains("{start_time}")) {
            return Err("command backend requires {start_time} placeholder for seeking".to_string());
        }
        let (url, ct, meta, playing) = {
            let inner = self.inner.lock().unwrap();
            let Some(url) = inner.current_url.clone() else {
                return Ok(());
            };
            (
                url,
                inner.current_content_type.clone(),
                inner.current_metadata.clone(),
                inner.state.state == PlayerState::Playing,
            )
        };
        self.load(&url, &ct, &HashMap::new(), playing, position.max(0.0), meta)
            .await
    }

    async fn stop(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        self.terminate_locked().await;
        let snap = {
            let mut inner = self.inner.lock().unwrap();
            inner.generation = inner.generation.wrapping_add(1);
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
    async fn command_sink_runs_and_reports_finish() {
        let sink = CommandSink::new("true {url} {start_time}").unwrap();
        assert!(sink.initialize_volume().await.is_err());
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
    }
}

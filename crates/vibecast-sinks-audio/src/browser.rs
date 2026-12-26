//! Managed headless Chromium subprocess supervisor for local audio output.
//!
//! Launches Chromium pointed at the daemon's local loopback player bridge
//! (`http://127.0.0.1:{port}/?id=...&name=...&kind=...&fixedVolume=1`) so
//! Chromium plays strictly to standard local OS audio output (line-out / DAC /
//! HDMI / `PULSE_SINK` / ALSA).

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::process::Signal;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use url::Url;
use vibecast_player_api::SinkKindPayload;

use crate::process::{group_exists, signal_group, PlayerProcess};
use crate::state::SinkError;

const CHROME_CANDIDATES: &[&str] = &[
    "google-chrome-stable",
    "google-chrome",
    "chromium",
    "chromium-browser",
];
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const HEALTHY_UPTIME: Duration = Duration::from_secs(30);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const SHUTDOWN_BACKSTOP: Duration = Duration::from_secs(5);
const MAX_STDERR_LINE_BYTES: usize = 512;

/// Configuration for launching and supervising one headless Chromium browser player.
#[derive(Debug, Clone)]
pub struct BrowserConfig {
    pub player_id: String,
    pub name: String,
    pub model: Option<String>,
    pub kind: SinkKindPayload,
    pub bridge_url: Url,
    pub chrome_bin: Option<String>,
    pub user_data_dir: PathBuf,
    pub pulse_sink: Option<String>,
    pub alsa_device: Option<String>,
    pub extra_args: Vec<String>,
    pub fixed_volume: bool,
}

/// Resolve the Chromium/Chrome executable path.
pub fn resolve_chrome_bin(configured: Option<&str>) -> Result<PathBuf, SinkError> {
    if let Some(raw) = configured {
        if raw.chars().any(char::is_control) {
            return Err(SinkError::OutputUnavailable(
                "browser chrome_bin must be non-empty without control characters".into(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SinkError::OutputUnavailable(
                "browser chrome_bin must be non-empty without control characters".into(),
            ));
        }
        return Ok(PathBuf::from(trimmed));
    }

    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        for candidate in CHROME_CANDIDATES {
            let full = dir.join(candidate);
            if is_executable(&full) {
                return Ok(full);
            }
        }
    }
    Err(SinkError::OutputUnavailable(
        "no Chromium/Chrome executable found on PATH (tried google-chrome-stable, google-chrome, chromium, chromium-browser); set `chrome_bin`".into(),
    ))
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

/// Compute a safe, traversal-proof default Chromium profile directory under
/// `{data_dir}/browser/`.
#[must_use]
pub fn default_profile_dir(data_dir: &Path, player_id: &str) -> PathBuf {
    let prefix: String = player_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let hash = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, player_id.as_bytes()).simple();
    let leaf = if prefix.is_empty() {
        hash.to_string()
    } else {
        format!("{prefix}-{hash}")
    };
    data_dir.join("browser").join(leaf)
}

/// Build the player bridge URL loaded by Chromium with query parameters for
/// identity, sink kind, and optional fixed-volume mode.
pub fn build_player_url(
    bridge_host: &str,
    player_port: u16,
    cfg: &BrowserConfig,
) -> Result<Url, SinkError> {
    let formatted = vibecast_sdk::format_url_host(bridge_host);
    let base = Url::parse(&format!("http://{formatted}:{player_port}/")).map_err(|err| {
        SinkError::OutputUnavailable(format!("invalid browser bridge URL: {err}"))
    })?;
    build_player_url_from_base(&base, cfg)
}

fn build_player_url_from_base(base: &Url, cfg: &BrowserConfig) -> Result<Url, SinkError> {
    let mut url = base.clone();
    url.set_path("/");
    url.set_fragment(None);
    {
        let mut pairs = url.query_pairs_mut();
        pairs.clear();
        pairs.append_pair("id", &cfg.player_id);
        pairs.append_pair("name", &cfg.name);
        let kind = match cfg.kind {
            SinkKindPayload::Audio => "audio",
            SinkKindPayload::Video => "video",
        };
        pairs.append_pair("kind", kind);
        if let Some(ref model) = cfg.model {
            pairs.append_pair("model", model);
        }
        if cfg.fixed_volume {
            pairs.append_pair("fixedVolume", "1");
        }
    }
    Ok(url)
}

/// Build the Chromium command-line arguments for `cfg` pointing at `page_url`.
#[must_use]
pub fn build_chrome_args(cfg: &BrowserConfig, page_url: &Url) -> Vec<String> {
    let mut args = vec![
        "--headless=new".to_string(),
        "--autoplay-policy=no-user-gesture-required".to_string(),
        format!("--user-data-dir={}", cfg.user_data_dir.display()),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-background-timer-throttling".to_string(),
        "--disable-backgrounding-occluded-windows".to_string(),
        "--disable-renderer-backgrounding".to_string(),
        "--disable-sync".to_string(),
        "--disable-translate".to_string(),
        "--disable-features=MediaRouter".to_string(),
        "--disable-gpu".to_string(),
    ];
    if let Some(ref dev) = cfg.alsa_device {
        args.push(format!("--alsa-output-device={dev}"));
    }
    args.extend(cfg.extra_args.iter().cloned());
    args.push(page_url.as_str().to_string());
    args
}

fn ensure_profile_dir(dir: &Path) -> Result<(), SinkError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir).map_err(|err| {
        SinkError::OutputUnavailable(format!(
            "creating browser profile dir {}: {err}",
            dir.display()
        ))
    })?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    Ok(())
}

fn spawn_chrome(
    chrome_bin: &Path,
    cfg: &BrowserConfig,
    args: &[String],
) -> Result<(PlayerProcess, Option<JoinHandle<()>>), SinkError> {
    let mut cmd = Command::new(chrome_bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(ref pulse_sink) = cfg.pulse_sink {
        cmd.env("PULSE_SINK", pulse_sink);
    }
    let mut child = PlayerProcess::spawn(&mut cmd).map_err(|err| {
        SinkError::OutputUnavailable(format!("spawning browser {}: {err}", chrome_bin.display()))
    })?;
    let stderr_task = child.stderr().map(|stderr| {
        let player_id = cfg.player_id.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let capped = crate::state::truncated(&line, MAX_STDERR_LINE_BYTES);
                tracing::debug!(player_id = %player_id, stderr = %capped, "browser stderr");
            }
        })
    });
    Ok((child, stderr_task))
}

async fn graceful_stop(mut child: PlayerProcess) {
    let pid = child.id();
    if let Some(pid) = pid {
        let _ = signal_group(pid, Signal::TERM);
    }
    match tokio::time::timeout(GRACEFUL_STOP_TIMEOUT, child.wait()).await {
        Ok(_) => {
            if let Some(pid) = pid {
                if group_exists(pid) {
                    let _ = signal_group(pid, Signal::KILL);
                }
            }
        }
        Err(_) => child.kill().await,
    }
}

/// Supervises a single managed headless Chromium process with bounded restart
/// backoff and clean process-group shutdown.
pub struct BrowserSupervisor {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl BrowserSupervisor {
    /// Resolve Chromium, create the profile directory, spawn the initial
    /// process synchronously (failing fast on exec error), and start the
    /// supervision loop.
    pub fn start(cfg: BrowserConfig) -> Result<Self, SinkError> {
        let chrome_bin = resolve_chrome_bin(cfg.chrome_bin.as_deref())?;
        ensure_profile_dir(&cfg.user_data_dir)?;
        let page_url = build_player_url_from_base(&cfg.bridge_url, &cfg)?;
        let args = build_chrome_args(&cfg, &page_url);
        let (child, stderr_task) = spawn_chrome(&chrome_bin, &cfg, &args)?;
        tracing::info!(
            player_id = %cfg.player_id,
            bin = %chrome_bin.display(),
            "started managed headless browser"
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(supervise_loop(
            chrome_bin,
            cfg,
            args,
            child,
            stderr_task,
            shutdown_rx,
        ));
        Ok(Self { shutdown_tx, task })
    }

    /// Signal Chromium to stop (SIGTERM → SIGKILL process group) and await
    /// supervisor exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let mut task = self.task;
        if tokio::time::timeout(SHUTDOWN_BACKSTOP, &mut task)
            .await
            .is_err()
        {
            tracing::warn!("browser supervisor did not exit within timeout; aborting");
            task.abort();
            let _ = task.await;
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn supervise_loop(
    chrome_bin: PathBuf,
    cfg: BrowserConfig,
    args: Vec<String>,
    mut child: PlayerProcess,
    mut stderr_task: Option<JoinHandle<()>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff = INITIAL_BACKOFF;
    loop {
        let started = Instant::now();
        let exited = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => {
                graceful_stop(child).await;
                if let Some(t) = stderr_task.take() {
                    t.abort();
                }
                return;
            }
            status = child.finish() => status,
        };
        if let Some(t) = stderr_task.take() {
            t.abort();
        }
        let uptime = started.elapsed();
        if uptime >= HEALTHY_UPTIME {
            backoff = INITIAL_BACKOFF;
        }
        tracing::warn!(
            player_id = %cfg.player_id,
            ?exited,
            uptime_ms = uptime.as_millis() as u64,
            retry_secs = backoff.as_secs(),
            "managed headless browser exited; restarting after backoff"
        );

        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);

        match spawn_chrome(&chrome_bin, &cfg, &args) {
            Ok((next_child, next_stderr)) => {
                child = next_child;
                stderr_task = next_stderr;
            }
            Err(err) => {
                tracing::error!(
                    player_id = %cfg.player_id,
                    %err,
                    retry_secs = backoff.as_secs(),
                    "failed to restart managed headless browser"
                );
                // Re-enter wait loop with a fresh dummy wait by sleeping again
                // until spawn succeeds or shutdown arrives.
                loop {
                    tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown_rx) => return,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    match spawn_chrome(&chrome_bin, &cfg, &args) {
                        Ok((next_child, next_stderr)) => {
                            child = next_child;
                            stderr_task = next_stderr;
                            break;
                        }
                        Err(err) => {
                            tracing::error!(
                                player_id = %cfg.player_id,
                                %err,
                                retry_secs = backoff.as_secs(),
                                "failed to restart managed headless browser"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(dir: &Path) -> BrowserConfig {
        BrowserConfig {
            player_id: "line-out".into(),
            name: "Living Room".into(),
            model: Some("Chromecast Audio".into()),
            kind: SinkKindPayload::Audio,
            bridge_url: Url::parse("http://127.0.0.1:8010/").unwrap(),
            chrome_bin: None,
            user_data_dir: dir.to_path_buf(),
            pulse_sink: Some("dac_out".into()),
            alsa_device: Some("plughw:1,0".into()),
            extra_args: vec!["--mute-audio=false".into()],
            fixed_volume: true,
        }
    }

    #[test]
    fn default_profile_dir_is_traversal_safe_and_unique() {
        let base = Path::new("/tmp/vibecast");
        let a = default_profile_dir(base, "../../etc/passwd");
        let b = default_profile_dir(base, "../etc/passwd");
        assert!(a.starts_with(base.join("browser")));
        assert!(b.starts_with(base.join("browser")));
        assert_ne!(a, b);
        assert!(!a.to_string_lossy().contains(".."));
        assert!(!a.file_name().unwrap().to_string_lossy().contains('/'));
    }

    #[test]
    fn build_player_url_encodes_all_fields() {
        let cfg = BrowserConfig {
            player_id: "id with spaces&more".into(),
            name: "Hi-Fi / Living".into(),
            model: Some("DAC+Box".into()),
            kind: SinkKindPayload::Audio,
            bridge_url: Url::parse("http://127.0.0.1:8010/").unwrap(),
            chrome_bin: None,
            user_data_dir: PathBuf::from("/tmp/p"),
            pulse_sink: None,
            alsa_device: None,
            extra_args: Vec::new(),
            fixed_volume: true,
        };
        let url = build_player_url("127.0.0.1", 8010, &cfg).unwrap();
        let pairs: std::collections::HashMap<String, String> =
            url.query_pairs().into_owned().collect();
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert_eq!(url.port(), Some(8010));
        assert_eq!(url.path(), "/");
        assert_eq!(pairs["id"], "id with spaces&more");
        assert_eq!(pairs["name"], "Hi-Fi / Living");
        assert_eq!(pairs["model"], "DAC+Box");
        assert_eq!(pairs["kind"], "audio");
        assert_eq!(pairs["fixedVolume"], "1");
    }

    #[test]
    fn build_chrome_args_contains_expected_flags_and_url() {
        let dir = Path::new("/tmp/profile");
        let cfg = sample_cfg(dir);
        let url = build_player_url("127.0.0.1", 8010, &cfg).unwrap();
        let args = build_chrome_args(&cfg, &url);
        for flag in [
            "--headless=new",
            "--autoplay-policy=no-user-gesture-required",
            "--user-data-dir=/tmp/profile",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-timer-throttling",
            "--disable-backgrounding-occluded-windows",
            "--disable-renderer-backgrounding",
            "--disable-sync",
            "--disable-translate",
            "--disable-features=MediaRouter",
            "--disable-gpu",
            "--alsa-output-device=plughw:1,0",
            "--mute-audio=false",
        ] {
            assert!(args.iter().any(|a| a == flag), "missing {flag} in {args:?}");
        }
        assert_eq!(args.last().map(String::as_str), Some(url.as_str()));
    }

    #[test]
    fn start_fails_fast_on_missing_binary() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = sample_cfg(dir.path());
        cfg.chrome_bin = Some("/nonexistent/vibecast-missing-chromium".into());
        assert!(BrowserSupervisor::start(cfg).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_passes_env_restarts_after_crash_and_shuts_down_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("prof");
        let log_file = dir.path().join("runs.log");
        let child_pid_file = dir.path().join("child.pid");
        let script = dir.path().join("fake-chrome");

        let body = format!(
            r#"#!/bin/sh
echo "PULSE=$PULSE_SINK ARGS=$*" >> "{log}"
count=$(wc -l < "{log}")
if [ "$count" -eq 1 ]; then
  exit 1
fi
sleep 60 &
echo $! > "{cpid}"
trap 'kill $! 2>/dev/null; exit 0' TERM
wait $!
"#,
            log = log_file.display(),
            cpid = child_pid_file.display(),
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = sample_cfg(&profile);
        cfg.chrome_bin = Some(script.to_str().unwrap().to_string());
        let supervisor = BrowserSupervisor::start(cfg).unwrap();

        // Wait for initial crash + restart (1s backoff).
        let started = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(content) = std::fs::read_to_string(&log_file) {
                    if content.lines().count() >= 2 && child_pid_file.exists() {
                        break content;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("supervisor should restart after crash");

        let mode = std::fs::metadata(&profile).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(started.contains("PULSE=dac_out"), "{started}");
        assert!(started.contains("--headless=new"), "{started}");
        assert!(started.contains("fixedVolume=1"), "{started}");

        let child_pid: i32 = std::fs::read_to_string(&child_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        supervisor.shutdown().await;

        // Verify the background child in the process group was terminated.
        let pid = rustix::process::Pid::from_raw(child_pid).unwrap();
        let gone = tokio::time::timeout(Duration::from_secs(2), async {
            while rustix::process::test_kill_process(pid).is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            gone.is_ok(),
            "child pid {child_pid} still alive after shutdown"
        );
    }
}

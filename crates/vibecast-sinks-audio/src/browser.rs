//! Managed headless Chromium subprocess supervisor for local audio output.
//!
//! Launches Chromium pointed at the daemon's configured loopback player bridge
//! (`http://{bridge_host}:{port}/?id=...&name=...&kind=...[&model=...][&fixedVolume=1]`,
//! with IPv6 hosts bracketed)
//! so Chromium plays strictly to standard local OS audio output (line-out / DAC /
//! HDMI / `PULSE_SINK` / ALSA). When `auth_token` is configured, all parameters
//! including `authToken` are placed in the URL fragment (`#...`) inside a
//! `0o600` bootstrap HTML file in the profile directory so the secret never
//! appears on Chromium's command line or in HTTP requests.

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::process::Signal;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinHandle};
use url::Url;
use vibecast_player_api::SinkKindPayload;

use crate::process::{signal_group, PlayerProcess};
use crate::state::{escape_markup_attr, wait_watch_true, SinkError};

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
#[derive(Clone)]
pub struct BrowserConfig {
    pub player_id: String,
    pub name: String,
    pub model: Option<String>,
    pub kind: SinkKindPayload,
    /// Any loopback host Chromium opens for the local player bridge (such as
    /// `127.0.0.1`, `::1`, `localhost`, or any `127.x.y.z` address).
    pub bridge_host: String,
    /// TCP port served by the local player bridge.
    pub player_port: u16,
    pub chrome_bin: Option<String>,
    pub user_data_dir: PathBuf,
    pub pulse_sink: Option<String>,
    pub alsa_device: Option<String>,
    pub extra_args: Vec<String>,
    pub fixed_volume: bool,
    /// Optional per-launch secret passed via URL fragment (`#authToken=...`).
    pub auth_token: Option<String>,
}

impl std::fmt::Debug for BrowserConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserConfig")
            .field("player_id", &self.player_id)
            .field("name", &self.name)
            .field("model", &self.model)
            .field("kind", &self.kind)
            .field("bridge_host", &self.bridge_host)
            .field("player_port", &self.player_port)
            .field("chrome_bin", &self.chrome_bin)
            .field("user_data_dir", &self.user_data_dir)
            .field("pulse_sink", &self.pulse_sink)
            .field("alsa_device", &self.alsa_device)
            .field("extra_args", &self.extra_args)
            .field("fixed_volume", &self.fixed_volume)
            .field("has_auth_token", &self.auth_token.is_some())
            .finish()
    }
}

fn validate_field(label: &str, raw: &str) -> Result<String, SinkError> {
    crate::state::validate_clean_field(label, raw)
        .map_err(|err| SinkError::OutputUnavailable(err.to_string()))
}

fn validate_auth_token(token: &str) -> Result<(), SinkError> {
    let cleaned = validate_field("browser auth_token", token)?;
    if cleaned != token
        || !cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SinkError::OutputUnavailable(
            "browser auth_token must contain only ASCII alphanumeric, '-', or '_' characters"
                .into(),
        ));
    }
    Ok(())
}

/// Validate a [`BrowserConfig`] before launching Chromium.
pub fn validate_browser_config(cfg: &BrowserConfig) -> Result<(), SinkError> {
    validate_field("browser player_id", &cfg.player_id)?;
    validate_field("browser name", &cfg.name)?;
    if let Some(ref model) = cfg.model {
        validate_field("browser model", model)?;
    }
    if let Some(ref pulse_sink) = cfg.pulse_sink {
        validate_field("browser pulse_sink", pulse_sink)?;
    }
    if let Some(ref alsa_device) = cfg.alsa_device {
        let cleaned = validate_field("browser alsa_device", alsa_device)?;
        if cleaned.starts_with('-') {
            return Err(SinkError::OutputUnavailable(
                "browser alsa_device must not start with '-'".into(),
            ));
        }
    }
    for arg in &cfg.extra_args {
        if crate::state::has_control_chars(arg) {
            return Err(SinkError::OutputUnavailable(
                "browser extra_args must not contain control characters".into(),
            ));
        }
        let flag = arg.split('=').next().unwrap_or(arg.as_str());
        if matches!(flag, "--user-data-dir" | "--headless") {
            return Err(SinkError::OutputUnavailable(format!(
                "browser extra_args must not override {flag}"
            )));
        }
    }
    if let Some(ref token) = cfg.auth_token {
        validate_auth_token(token)?;
    }
    if cfg.player_port == 0 {
        return Err(SinkError::OutputUnavailable(
            "browser player_port must be >= 1".into(),
        ));
    }
    validate_bridge_host(&cfg.bridge_host)?;
    Ok(())
}

fn validate_bridge_host(host: &str) -> Result<(), SinkError> {
    let trimmed = host.trim();
    if !vibecast_sdk::is_loopback_host_str(trimmed) {
        return Err(SinkError::OutputUnavailable(format!(
            "browser bridge_host must be loopback for EME secure context, got {host:?}"
        )));
    }
    Ok(())
}

/// Generate a random per-launch hex authentication token for a managed browser player.
#[must_use]
pub fn generate_auth_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Resolve the Chromium/Chrome executable path.
///
/// When `configured` is `Some(_)`, validate the value for clean input and
/// return it directly without searching `PATH` or checking file existence.
pub fn resolve_chrome_bin(configured: Option<&str>) -> Result<PathBuf, SinkError> {
    let path_var = std::env::var_os("PATH");
    resolve_chrome_bin_in_path(configured, path_var.as_deref())
}

fn resolve_chrome_bin_in_path(
    configured: Option<&str>,
    path_var: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, SinkError> {
    if let Some(raw) = configured {
        let cleaned = validate_field("browser chrome_bin", raw)?;
        return Ok(PathBuf::from(cleaned));
    }

    let path_var = path_var.unwrap_or_default();
    for dir in std::env::split_paths(path_var) {
        // Ignore empty or relative PATH entries so cwd can never shadow Chromium.
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        for candidate in CHROME_CANDIDATES {
            let full = dir.join(candidate);
            if is_executable(&full) {
                return Ok(full);
            }
        }
    }
    Err(SinkError::OutputUnavailable(format!(
        "no Chromium/Chrome executable found on PATH (tried {}); set `chrome_bin`",
        CHROME_CANDIDATES.join(", ")
    )))
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

fn player_id_hash(player_id: &str) -> String {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, player_id.as_bytes())
        .simple()
        .to_string()
}

/// Compute a traversal-proof default Chromium profile directory under
/// `{data_dir}/browser/`.
#[must_use]
pub fn default_profile_dir(data_dir: &Path, player_id: &str) -> PathBuf {
    let prefix: String = player_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let hash = player_id_hash(player_id);
    let leaf = if prefix.is_empty() {
        hash
    } else {
        format!("{prefix}-{hash}")
    };
    data_dir.join("browser").join(leaf)
}

/// Build the player bridge URL loaded by Chromium using `cfg.bridge_host` and
/// `cfg.player_port`.
///
/// Encodes `id`, `name`, `kind`, optional `model`, optional `fixedVolume=1`,
/// and optional `authToken`. When `cfg.auth_token` is `None`, parameters go in
/// the query string. When `cfg.auth_token` is `Some`, validate it and put all
/// parameters in the URL fragment (`#...`), leaving `url.query()` as `None`.
pub fn build_player_url(cfg: &BrowserConfig) -> Result<Url, SinkError> {
    validate_bridge_host(&cfg.bridge_host)?;
    if cfg.player_port == 0 {
        return Err(SinkError::OutputUnavailable(
            "browser player_port must be >= 1".into(),
        ));
    }
    let formatted = vibecast_sdk::format_url_host(cfg.bridge_host.trim());
    let mut url =
        Url::parse(&format!("http://{formatted}:{}/", cfg.player_port)).map_err(|err| {
            SinkError::OutputUnavailable(format!("invalid browser bridge URL: {err}"))
        })?;
    if let Some(ref token) = cfg.auth_token {
        validate_auth_token(token)?;
    }
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    let mut params = url::form_urlencoded::Serializer::new(String::new());
    params.append_pair("id", &cfg.player_id);
    params.append_pair("name", &cfg.name);
    let kind = match cfg.kind {
        SinkKindPayload::Audio => "audio",
        SinkKindPayload::Video => "video",
    };
    params.append_pair("kind", kind);
    if let Some(ref model) = cfg.model {
        params.append_pair("model", model);
    }
    if cfg.fixed_volume {
        params.append_pair("fixedVolume", "1");
    }
    if let Some(ref token) = cfg.auth_token {
        // Put all parameters including `authToken` in the URL fragment so
        // `file://` bootstrap redirects hit `GET /` with no query string and
        // never expose the token to HTTP requests, proxies, or Referer headers.
        params.append_pair("authToken", token);
        let encoded = params.finish();
        url.set_fragment(Some(&encoded));
    } else {
        let encoded = params.finish();
        url.set_query(Some(&encoded));
    }
    Ok(url)
}

fn bootstrap_filename(player_id: &str) -> String {
    format!("vibecast-launch-{}.html", player_id_hash(player_id))
}

fn remove_bootstrap_file(path: &Path) {
    if let Err(err) = std::fs::remove_file(path) {
        if err.kind() != std::io::ErrorKind::NotFound {
            tracing::debug!(path = %path.display(), %err, "failed removing browser bootstrap file");
        }
    }
}

/// Write a `0o600` bootstrap HTML file inside the caller's `0o700` profile
/// directory so Chromium never receives `#authToken=...` on its command line
/// (`/proc/<pid>/cmdline`).
fn write_bootstrap_html(
    profile_dir: &Path,
    player_id: &str,
    target_url: &Url,
) -> Result<(PathBuf, Url), SinkError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let path = profile_dir.join(bootstrap_filename(player_id));
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(SinkError::OutputUnavailable(format!(
                "refusing to overwrite symlinked bootstrap file {}",
                path.display()
            )));
        }
        std::fs::remove_file(&path).map_err(|err| {
            SinkError::OutputUnavailable(format!(
                "removing stale bootstrap file {}: {err}",
                path.display()
            ))
        })?;
    }
    let escaped = escape_markup_attr(target_url.as_str());
    let html = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={escaped}\">\n"
    );
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|err| {
            SinkError::OutputUnavailable(format!(
                "creating bootstrap file {}: {err}",
                path.display()
            ))
        })?;
    file.write_all(html.as_bytes()).map_err(|err| {
        remove_bootstrap_file(&path);
        SinkError::OutputUnavailable(format!("writing bootstrap file {}: {err}", path.display()))
    })?;
    let abs_path = std::path::absolute(&path).map_err(|err| {
        remove_bootstrap_file(&path);
        SinkError::OutputUnavailable(format!(
            "resolving bootstrap path {}: {err}",
            path.display()
        ))
    })?;
    let file_url = Url::from_file_path(&abs_path).map_err(|()| {
        remove_bootstrap_file(&path);
        SinkError::OutputUnavailable(format!(
            "converting bootstrap path {} to file URL",
            abs_path.display()
        ))
    })?;
    Ok((abs_path, file_url))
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

fn strip_trailing_dir_suffix(dir: &Path) -> &Path {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = dir.as_os_str().as_bytes();
    loop {
        if bytes.len() > 1 && bytes.ends_with(b"/") {
            bytes = &bytes[..bytes.len() - 1];
        } else if bytes.len() > 2 && bytes.ends_with(b"/.") {
            bytes = &bytes[..bytes.len() - 2];
        } else if bytes == b"/." {
            bytes = b"/";
        } else {
            break;
        }
    }
    Path::new(std::ffi::OsStr::from_bytes(bytes))
}

fn ensure_profile_dir(dir: &Path) -> Result<(), SinkError> {
    let dir = strip_trailing_dir_suffix(dir);
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(SinkError::OutputUnavailable(format!(
                "refusing symlinked browser profile dir {}",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(SinkError::OutputUnavailable(format!(
                "browser profile path {} is not a directory",
                dir.display()
            )));
        }
    } else {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).map_err(|err| {
            SinkError::OutputUnavailable(format!(
                "creating browser profile dir {}: {err}",
                dir.display()
            ))
        })?;
    }
    let fd = rustix::fs::open(
        dir,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|err| {
        SinkError::OutputUnavailable(format!(
            "refusing browser profile dir {}: {err}",
            dir.display()
        ))
    })?;
    rustix::fs::fchmod(&fd, rustix::fs::Mode::from_raw_mode(0o700)).map_err(|err| {
        SinkError::OutputUnavailable(format!(
            "setting permissions on browser profile dir {}: {err}",
            dir.display()
        ))
    })?;
    Ok(())
}

fn format_stderr_line(line: &str) -> String {
    let redacted = vibecast_audio_common::redact_urls(line);
    crate::state::truncated(&redacted, MAX_STDERR_LINE_BYTES).to_string()
}

/// Drain a child's stderr pipe in bounded buffered chunks so neither invalid
/// UTF-8 nor arbitrarily long lines can stop draining or stall the pipe.
async fn drain_stderr<R: tokio::io::AsyncRead + Unpin>(mut stderr: R, player_id: String) {
    let mut chunk = [0u8; 4096];
    let mut line_buf = crate::state::BoundedLineBuffer::truncating(MAX_STDERR_LINE_BYTES);
    let log_line = |line: &[u8]| {
        let decoded = String::from_utf8_lossy(line);
        let capped = format_stderr_line(&decoded);
        tracing::debug!(player_id = %player_id, stderr = %capped, "browser stderr");
    };
    loop {
        let n = match stderr.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let debug = tracing::enabled!(tracing::Level::DEBUG);
        line_buf.push_chunk(&chunk[..n], debug, log_line);
    }
    if tracing::enabled!(tracing::Level::DEBUG) {
        line_buf.finish(log_line);
    }
}

fn spawn_chrome(
    chrome_bin: &Path,
    cfg: &BrowserConfig,
    args: &[String],
    active_stderr: &std::sync::Arc<std::sync::Mutex<Option<AbortHandle>>>,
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
        let handle = tokio::spawn(drain_stderr(stderr, player_id));
        *active_stderr.lock().unwrap() = Some(handle.abort_handle());
        handle
    });
    Ok((child, stderr_task))
}

async fn graceful_stop(mut child: PlayerProcess) {
    if let Some(pid) = child.id() {
        let _ = signal_group(pid, Signal::TERM);
    }
    if tokio::time::timeout(GRACEFUL_STOP_TIMEOUT, child.finish())
        .await
        .is_err()
    {
        child.kill().await;
    }
}

/// Supervises a single managed headless Chromium process with bounded restart
/// backoff and clean process-group shutdown.
pub struct BrowserSupervisor {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
    active_stderr: std::sync::Arc<std::sync::Mutex<Option<AbortHandle>>>,
    bootstrap_file: Option<PathBuf>,
}

struct BootstrapCleanupGuard {
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    created: std::sync::Arc<std::sync::Mutex<Option<PathBuf>>>,
    armed: bool,
}

impl BootstrapCleanupGuard {
    fn new() -> Self {
        Self {
            cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            created: std::sync::Arc::new(std::sync::Mutex::new(None)),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BootstrapCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancelled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(path) = self.created.lock().unwrap().take() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn_blocking(move || remove_bootstrap_file(&path));
                } else {
                    remove_bootstrap_file(&path);
                }
            }
        }
    }
}

impl BrowserSupervisor {
    /// Resolve Chromium, create the profile directory on a blocking thread,
    /// spawn the initial process (failing fast on exec error), and start the
    /// supervision loop.
    ///
    /// Call from within a Tokio runtime.
    pub async fn start(cfg: BrowserConfig) -> Result<Self, SinkError> {
        Self::start_with_prep_hook(cfg, || {}).await
    }

    async fn start_with_prep_hook(
        cfg: BrowserConfig,
        on_bootstrap_written: impl FnOnce() + Send + 'static,
    ) -> Result<Self, SinkError> {
        validate_browser_config(&cfg)?;
        let mut cleanup_guard = BootstrapCleanupGuard::new();
        let cancelled = std::sync::Arc::clone(&cleanup_guard.cancelled);
        let created = std::sync::Arc::clone(&cleanup_guard.created);
        let prep_cfg = cfg.clone();
        let (chrome_bin, bootstrap_file, launch_url) =
            tokio::task::spawn_blocking(move || -> Result<_, SinkError> {
                let chrome_bin = resolve_chrome_bin(prep_cfg.chrome_bin.as_deref())?;
                if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(SinkError::OutputUnavailable(
                        "browser startup cancelled".into(),
                    ));
                }
                ensure_profile_dir(&prep_cfg.user_data_dir)?;
                let page_url = build_player_url(&prep_cfg)?;
                let (bootstrap_file, launch_url) = if prep_cfg.auth_token.is_some() {
                    if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                        return Err(SinkError::OutputUnavailable(
                            "browser startup cancelled".into(),
                        ));
                    }
                    let (path, file_url) = write_bootstrap_html(
                        &prep_cfg.user_data_dir,
                        &prep_cfg.player_id,
                        &page_url,
                    )?;
                    *created.lock().unwrap() = Some(path.clone());
                    on_bootstrap_written();
                    if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                        if let Some(p) = created.lock().unwrap().take() {
                            remove_bootstrap_file(&p);
                        }
                        return Err(SinkError::OutputUnavailable(
                            "browser startup cancelled".into(),
                        ));
                    }
                    (Some(path), file_url)
                } else {
                    (None, page_url)
                };
                Ok((chrome_bin, bootstrap_file, launch_url))
            })
            .await
            .map_err(|err| {
                SinkError::OutputUnavailable(format!("browser startup task failed: {err}"))
            })??;
        let args = build_chrome_args(&cfg, &launch_url);
        let active_stderr = std::sync::Arc::new(std::sync::Mutex::new(None));
        let (child, stderr_task) = match spawn_chrome(&chrome_bin, &cfg, &args, &active_stderr) {
            Ok(res) => res,
            Err(err) => {
                cleanup_guard.disarm();
                let path = cleanup_guard.created.lock().unwrap().take();
                if let Some(path) = path {
                    let _ = tokio::task::spawn_blocking(move || remove_bootstrap_file(&path)).await;
                }
                return Err(err);
            }
        };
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
            std::sync::Arc::clone(&active_stderr),
            shutdown_rx,
        ));
        cleanup_guard.disarm();
        Ok(Self {
            shutdown_tx,
            task,
            active_stderr,
            bootstrap_file,
        })
    }

    /// Signal Chromium to stop (SIGTERM → SIGKILL process group) and await
    /// supervisor exit.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        let task = &mut self.task;
        if tokio::time::timeout(SHUTDOWN_BACKSTOP, &mut *task)
            .await
            .is_err()
        {
            tracing::warn!("browser supervisor did not exit within timeout; aborting");
            task.abort();
            let _ = task.await;
            if let Some(abort) = self.active_stderr.lock().unwrap().take() {
                abort.abort();
            }
        }
    }
}

impl Drop for BrowserSupervisor {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(path) = self.bootstrap_file.take() {
            remove_bootstrap_file(&path);
        }
    }
}

async fn supervise_loop(
    chrome_bin: PathBuf,
    cfg: BrowserConfig,
    args: Vec<String>,
    mut child: PlayerProcess,
    mut stderr_task: Option<JoinHandle<()>>,
    active_stderr: std::sync::Arc<std::sync::Mutex<Option<AbortHandle>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff = INITIAL_BACKOFF;
    loop {
        let started = Instant::now();
        let exited = tokio::select! {
            biased;
            () = wait_watch_true(&mut shutdown_rx) => {
                graceful_stop(child).await;
                if let Some(t) = stderr_task.take() {
                    t.abort();
                }
                *active_stderr.lock().unwrap() = None;
                return;
            }
            status = child.finish() => status,
        };
        if let Some(t) = stderr_task.take() {
            t.abort();
        }
        *active_stderr.lock().unwrap() = None;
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

        loop {
            tokio::select! {
                biased;
                () = wait_watch_true(&mut shutdown_rx) => return,
                () = tokio::time::sleep(backoff) => {}
            }
            match spawn_chrome(&chrome_bin, &cfg, &args, &active_stderr) {
                Ok((next_child, next_stderr)) => {
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    child = next_child;
                    stderr_task = next_stderr;
                    break;
                }
                Err(err) => {
                    backoff = (backoff * 2).min(MAX_BACKOFF);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(dir: &Path) -> BrowserConfig {
        BrowserConfig {
            player_id: "line-out".into(),
            name: "Living Room".into(),
            model: Some("Chromecast Audio".into()),
            kind: SinkKindPayload::Audio,
            bridge_host: "127.0.0.1".into(),
            player_port: 8010,
            chrome_bin: None,
            user_data_dir: dir.to_path_buf(),
            pulse_sink: Some("dac_out".into()),
            alsa_device: Some("plughw:1,0".into()),
            extra_args: vec!["--mute-audio=false".into()],
            fixed_volume: true,
            auth_token: None,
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
        let mut cfg = BrowserConfig {
            player_id: "id with spaces&more".into(),
            name: "Hi-Fi / Living".into(),
            model: Some("DAC+Box".into()),
            kind: SinkKindPayload::Audio,
            bridge_host: "127.0.0.1".into(),
            player_port: 8010,
            chrome_bin: None,
            user_data_dir: PathBuf::from("/tmp/p"),
            pulse_sink: None,
            alsa_device: None,
            extra_args: Vec::new(),
            fixed_volume: true,
            auth_token: Some("tok_abc-123".into()),
        };
        let url = build_player_url(&cfg).unwrap();
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert_eq!(url.port(), Some(8010));
        assert_eq!(url.path(), "/");
        assert_eq!(url.query(), None);
        let frag_pairs: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(url.fragment().unwrap().as_bytes())
                .into_owned()
                .collect();
        assert_eq!(frag_pairs["id"], "id with spaces&more");
        assert_eq!(frag_pairs["name"], "Hi-Fi / Living");
        assert_eq!(frag_pairs["model"], "DAC+Box");
        assert_eq!(frag_pairs["kind"], "audio");
        assert_eq!(frag_pairs["fixedVolume"], "1");
        assert_eq!(frag_pairs["authToken"], "tok_abc-123");

        cfg.auth_token = None;
        let query_url = build_player_url(&cfg).unwrap();
        let pairs: std::collections::HashMap<String, String> =
            query_url.query_pairs().into_owned().collect();
        assert_eq!(pairs["id"], "id with spaces&more");
        assert_eq!(pairs["fixedVolume"], "1");
        assert_eq!(query_url.fragment(), None);

        cfg.auth_token = Some("bad&token".into());
        assert!(build_player_url(&cfg).is_err());
    }

    #[test]
    fn browser_config_validation_rejects_invalid_inputs_and_redacts_token_in_debug() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = sample_cfg(dir.path());
        cfg.auth_token = Some("super-secret-token".into());
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("has_auth_token: true"), "{dbg}");
        assert!(!dbg.contains("super-secret-token"), "{dbg}");
        assert!(validate_browser_config(&cfg).is_ok());

        let mut non_loopback = sample_cfg(dir.path());
        non_loopback.bridge_host = "192.168.1.10".into();
        assert!(validate_browser_config(&non_loopback).is_err());

        let mut zero_port = sample_cfg(dir.path());
        zero_port.player_port = 0;
        assert!(validate_browser_config(&zero_port).is_err());

        let mut bad_alsa = sample_cfg(dir.path());
        bad_alsa.alsa_device = Some("-evil".into());
        assert!(validate_browser_config(&bad_alsa).is_err());

        let mut bad_pulse = sample_cfg(dir.path());
        bad_pulse.pulse_sink = Some("sink\n".into());
        assert!(validate_browser_config(&bad_pulse).is_err());

        let mut bad_arg = sample_cfg(dir.path());
        bad_arg.extra_args = vec!["--flag\n".into()];
        assert!(validate_browser_config(&bad_arg).is_err());

        for override_arg in [
            "--user-data-dir=/tmp/evil",
            "--user-data-dir",
            "--headless=old",
            "--headless",
        ] {
            let mut override_cfg = sample_cfg(dir.path());
            override_cfg.extra_args = vec![override_arg.into()];
            assert!(
                validate_browser_config(&override_cfg).is_err(),
                "{override_arg} must be rejected"
            );
        }

        let mut bad_tok = sample_cfg(dir.path());
        bad_tok.auth_token = Some("bad&token".into());
        assert!(validate_browser_config(&bad_tok).is_err());

        let mut ws_tok = sample_cfg(dir.path());
        ws_tok.auth_token = Some(" tok ".into());
        assert!(validate_browser_config(&ws_tok).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bootstrap_html_keeps_auth_token_out_of_argv_and_is_removed_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("prof");
        let log_file = dir.path().join("argv.log");
        let script = dir.path().join("fake-chrome");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{}\"\nsleep 60\n",
                log_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = sample_cfg(&profile);
        cfg.chrome_bin = Some(script.to_str().unwrap().to_string());
        cfg.auth_token = Some("secret-argv-token-123".into());
        let filename = bootstrap_filename(&cfg.player_id);
        let supervisor = BrowserSupervisor::start(cfg).await.unwrap();

        let bootstrap_path = profile.join(&filename);
        let mode = std::fs::metadata(&bootstrap_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let html = std::fs::read_to_string(&bootstrap_path).unwrap();
        assert!(html.contains("authToken=secret-argv-token-123"), "{html}");
        assert!(html.contains("http://127.0.0.1:8010/#"), "{html}");

        let argv = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(s) = std::fs::read_to_string(&log_file) {
                    if !s.is_empty() {
                        break s;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            !argv.contains("secret-argv-token-123"),
            "token leaked to argv: {argv}"
        );
        assert!(argv.contains(&filename), "{argv}");

        supervisor.shutdown().await;
        assert!(!bootstrap_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_bootstrap_html_accepts_relative_profile_dir() {
        let dir = tempfile::tempdir().unwrap();
        let target = Url::parse("http://127.0.0.1:8010/#id=b1&authToken=tok123").unwrap();
        let cwd = std::env::current_dir().unwrap();
        let rel_dir = dir
            .path()
            .strip_prefix(&cwd)
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let mut up = PathBuf::new();
                for _ in cwd.components().skip(1) {
                    up.push("..");
                }
                up.push(dir.path().strip_prefix("/").unwrap());
                up
            });
        assert!(rel_dir.is_relative());
        let (path, file_url) = write_bootstrap_html(&rel_dir, "b1", &target).unwrap();
        assert!(path.is_absolute());
        assert_eq!(file_url.scheme(), "file");
        assert!(file_url.path().ends_with(&bootstrap_filename("b1")));
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn write_bootstrap_html_isolates_distinct_player_ids() {
        let dir = tempfile::tempdir().unwrap();
        let t1 = Url::parse("http://127.0.0.1:8010/#id=p1&authToken=tok1").unwrap();
        let t2 = Url::parse("http://127.0.0.1:8010/#id=p2&authToken=tok2").unwrap();
        let (p1, _) = write_bootstrap_html(dir.path(), "p1", &t1).unwrap();
        let (p2, _) = write_bootstrap_html(dir.path(), "p2", &t2).unwrap();
        assert_ne!(p1, p2);
        assert!(std::fs::read_to_string(&p1).unwrap().contains("tok1"));
        assert!(std::fs::read_to_string(&p2).unwrap().contains("tok2"));
        let _ = std::fs::remove_file(&p1);
        let _ = std::fs::remove_file(&p2);
    }

    #[test]
    fn format_stderr_line_redacts_urls_and_truncates() {
        let line = format!(
            "Failed fetching https://cdn.example.com/media/secret-token?sig=abcdef {}",
            "x".repeat(600)
        );
        let formatted = format_stderr_line(&line);
        assert!(formatted.contains("<url>"), "{formatted}");
        assert!(!formatted.contains("secret-token"), "{formatted}");
        assert!(!formatted.contains("sig=abcdef"), "{formatted}");
        assert!(
            formatted.len() <= MAX_STDERR_LINE_BYTES + 3,
            "len={}",
            formatted.len()
        );
    }

    #[test]
    fn build_chrome_args_contains_expected_flags_and_url() {
        let dir = Path::new("/tmp/profile");
        let cfg = sample_cfg(dir);
        let url = build_player_url(&cfg).unwrap();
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

    #[tokio::test]
    async fn start_fails_fast_on_missing_binary_and_removes_bootstrap_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = sample_cfg(dir.path());
        cfg.chrome_bin = Some("/nonexistent/vibecast-missing-chromium".into());
        cfg.auth_token = Some("spawn-fail-token".into());
        let bootstrap = dir.path().join(bootstrap_filename(&cfg.player_id));
        assert!(BrowserSupervisor::start(cfg).await.is_err());
        assert!(!bootstrap.exists());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_profile_dir_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(ensure_profile_dir(&link).is_err());
        let link_with_slash = PathBuf::from(format!("{}/", link.display()));
        assert!(ensure_profile_dir(&link_with_slash).is_err());
        for suffix in ["/.", "/./", "/.//./"] {
            let suffixed = PathBuf::from(format!("{}{suffix}", link.display()));
            assert!(
                ensure_profile_dir(&suffixed).is_err(),
                "expected refusal for {}",
                suffixed.display()
            );
        }
    }

    async fn wait_removed(path: &Path, msg: &str) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while path.exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(msg);
    }

    #[tokio::test]
    async fn browser_supervisor_start_cleans_up_bootstrap_on_drop_and_spawn_error() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = BrowserConfig {
            player_id: "cancel-test".into(),
            name: "Cancel Test".into(),
            model: None,
            kind: SinkKindPayload::Audio,
            bridge_host: "127.0.0.1".into(),
            player_port: 8010,
            chrome_bin: Some(
                dir.path()
                    .join("definitely-missing-chrome")
                    .display()
                    .to_string(),
            ),
            user_data_dir: dir.path().join("profile"),
            pulse_sink: None,
            alsa_device: None,
            extra_args: Vec::new(),
            fixed_volume: false,
            auth_token: Some("a".repeat(32)),
        };
        assert!(BrowserSupervisor::start(cfg.clone()).await.is_err());
        let expected = cfg.user_data_dir.join(bootstrap_filename(&cfg.player_id));
        assert!(
            !expected.exists(),
            "bootstrap file must already be removed when start() returns Err"
        );

        // Synchronize with `spawn_blocking` after the bootstrap file is written, then abort
        // `start_with_prep_hook` so `BootstrapCleanupGuard::drop` runs while the file exists.
        let cancel_cfg = BrowserConfig {
            player_id: "cancel-drop-test".into(),
            user_data_dir: dir.path().join("profile-cancel"),
            ..cfg
        };
        let cancel_expected = cancel_cfg
            .user_data_dir
            .join(bootstrap_filename(&cancel_cfg.player_id));
        let check_path = cancel_expected.clone();
        let (written_tx, written_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let handle = tokio::spawn(BrowserSupervisor::start_with_prep_hook(
            cancel_cfg.clone(),
            move || {
                assert!(
                    check_path.exists(),
                    "bootstrap file must exist before start is aborted"
                );
                let _ = written_tx.send(());
                let _ = release_rx.recv();
            },
        ));
        tokio::time::timeout(Duration::from_secs(2), written_rx)
            .await
            .unwrap()
            .unwrap();
        handle.abort();
        let _ = handle.await;
        let _ = release_tx.send(());
        wait_removed(
            &cancel_expected,
            "bootstrap file removed after aborted start future",
        )
        .await;
        assert!(
            std::fs::read_dir(&cancel_cfg.user_data_dir)
                .unwrap()
                .filter_map(Result::ok)
                .all(|e| !e
                    .file_name()
                    .to_string_lossy()
                    .starts_with("vibecast-launch-")),
            "no vibecast-launch-*.html file may remain in profile dir"
        );
    }

    #[tokio::test]
    async fn bootstrap_cleanup_guard_removes_file_when_dropped_armed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bootstrap.html");
        std::fs::write(&file, "test").unwrap();
        let guard = BootstrapCleanupGuard::new();
        *guard.created.lock().unwrap() = Some(file.clone());
        drop(guard);
        wait_removed(
            &file,
            "guard drop removes bootstrap file via spawn_blocking",
        )
        .await;

        std::fs::write(&file, "keep").unwrap();
        let mut guard = BootstrapCleanupGuard::new();
        *guard.created.lock().unwrap() = Some(file.clone());
        guard.disarm();
        drop(guard);
        assert!(file.exists());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_chrome_bin_finds_absolute_path_entry_and_skips_relative_entries() {
        let cwd = std::env::current_dir().unwrap();
        let rel_dir = tempfile::tempdir().unwrap();
        let abs_dir = tempfile::tempdir().unwrap();
        for dir in [rel_dir.path(), abs_dir.path()] {
            let bin = dir.join("chromium");
            std::fs::write(&bin, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let rel_path = rel_dir
            .path()
            .strip_prefix(&cwd)
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let mut up = PathBuf::new();
                for _ in cwd.components().skip(1) {
                    up.push("..");
                }
                up.push(rel_dir.path().strip_prefix("/").unwrap());
                up
            });
        assert!(rel_path.is_relative());

        let joined =
            std::env::join_paths([Path::new(""), rel_path.as_path(), abs_dir.path()]).unwrap();
        let found = resolve_chrome_bin_in_path(None, Some(&joined));
        assert_eq!(found.unwrap(), abs_dir.path().join("chromium"));
    }

    #[tokio::test]
    async fn drain_stderr_continues_past_invalid_utf8_and_long_lines() {
        let mut data = vec![0xFF, 0xFE, b' ', b'b', b'a', b'd', b'\n'];
        data.extend(std::iter::repeat_n(b'a', MAX_STDERR_LINE_BYTES * 4));
        data.extend_from_slice(b"\ntrailing");
        let total_len = data.len() as u64;
        let mut cursor = std::io::Cursor::new(data);
        drain_stderr(&mut cursor, "p1".into()).await;
        assert_eq!(cursor.position(), total_len);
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
        let supervisor = BrowserSupervisor::start(cfg).await.unwrap();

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

    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_supervisor_removes_bootstrap_file() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("prof");
        let script = dir.path().join("fake-chrome");
        std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = sample_cfg(&profile);
        cfg.chrome_bin = Some(script.to_str().unwrap().to_string());
        cfg.auth_token = Some("drop-cleanup-token".into());
        let filename = bootstrap_filename(&cfg.player_id);
        let bootstrap_path = profile.join(filename);
        let supervisor = BrowserSupervisor::start(cfg).await.unwrap();
        assert!(bootstrap_path.exists());
        drop(supervisor);
        assert!(!bootstrap_path.exists());
    }
}

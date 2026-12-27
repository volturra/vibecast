//! Shared sink state machine, worker driver, URL/header validation, and volume policy.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use vibecast_audio_common::{is_trusted_origin, ProxyGrantGuard, SsrfSafeProxy};
pub use vibecast_audio_common::{normalize_ip, sanitize_http_headers, validate_target_host};
use vibecast_messages::{IdleReason, PlayerState, StreamType};
use vibecast_player_api::{PlaybackMediaPayload, Player, PlayerCommand, PlayerReport};

/// Check whether `raw_url` targets an explicitly allowed local origin (e.g.
/// `PlayerBridge` `/manifest` proxy or `MediaRelayServer`).
#[must_use]
pub fn is_trusted_loopback_origin(
    raw_url: &str,
    allowed_loopback_origins: &[(String, u16)],
) -> bool {
    is_trusted_origin(raw_url, allowed_loopback_origins)
}

/// Why a sink could not carry out a command.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SinkError {
    /// The output or its player cannot run or fails, so no stream would play.
    #[error("{0}")]
    OutputUnavailable(String),
    /// Anything else. After a failed LOAD, another stream may still play.
    #[error("{0}")]
    Failed(String),
}

impl From<String> for SinkError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

impl From<&str> for SinkError {
    fn from(message: &str) -> Self {
        Self::Failed(message.to_string())
    }
}

/// Validate a playback media URL before handing it to an external player/sink,
/// optionally permitting specific trusted local proxy/relay origins while keeping
/// other loopback services blocked when `allow_loopback == false`.
pub fn validate_sink_media_url_with_origins(
    url: &str,
    allow_loopback: bool,
    allowed_loopback_origins: &[(String, u16)],
) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("stream URL is empty".to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("stream URL contains control characters".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("stream URL must not start with '-'".to_string());
    }
    if !allow_loopback && is_trusted_loopback_origin(trimmed, allowed_loopback_origins) {
        let parsed = url::Url::parse(trimmed).map_err(|_| "invalid media URL".to_string())?;
        return Ok(parsed.into());
    }
    let parsed = vibecast_sdk::validate_outbound_url(trimmed, allow_loopback)
        .map_err(|reason| reason.to_string())?;
    Ok(parsed.into())
}

/// The safe level an output starts at if its own level is unknown or unusable.
pub(crate) const DEFAULT_VOLUME: f64 = 0.25;

/// Clamp normalized volume into `[0.0, 1.0]`, falling back to [`DEFAULT_VOLUME`]
/// when non-finite.
#[must_use]
pub(crate) fn clamp_volume(level: f64) -> f64 {
    if level.is_finite() {
        level.clamp(0.0, 1.0)
    } else {
        DEFAULT_VOLUME
    }
}

/// Clamp playback timestamp/position to finite non-negative seconds (`>= 0.0`).
#[must_use]
pub(crate) fn clamp_non_negative(val: f64) -> f64 {
    if val.is_finite() {
        val.max(0.0)
    } else {
        0.0
    }
}

/// Whether `raw` contains any Unicode control character.
#[must_use]
pub fn has_control_chars(raw: &str) -> bool {
    raw.chars().any(char::is_control)
}

/// Escape text or attribute values for XML/HTML markup. Drops U+FFFE, U+FFFF,
/// and all control characters except tab, LF, and CR.
#[must_use]
pub(crate) fn escape_markup_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\u{fffe}' | '\u{ffff}' => {}
            c if c.is_control() && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// Bounded raw-byte line buffer for async pipe readers so neither invalid UTF-8
/// nor arbitrarily long lines can exhaust memory or stall draining.
pub(crate) struct BoundedLineBuffer {
    buf: Vec<u8>,
    max_bytes: usize,
    drop_on_overflow: bool,
    overflowing: bool,
}

impl BoundedLineBuffer {
    /// Keep up to `max_bytes` per line and emit the truncated prefix on `\n` or EOF.
    pub(crate) fn truncating(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_bytes.min(512)),
            max_bytes,
            drop_on_overflow: false,
            overflowing: false,
        }
    }

    /// Clear the buffer on overflow and skip the entire overlong line on `\n` or EOF.
    pub(crate) fn dropping(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_bytes.min(256)),
            max_bytes,
            drop_on_overflow: true,
            overflowing: false,
        }
    }

    /// Feed a chunk of raw bytes, invoking `on_line` for each completed non-empty line.
    ///
    /// When `capture` is `false`, discard bytes until the next newline without
    /// buffering or invoking `on_line`.
    pub(crate) fn push_chunk(
        &mut self,
        bytes: &[u8],
        capture: bool,
        mut on_line: impl FnMut(&[u8]),
    ) {
        for &b in bytes {
            if b == b'\n' {
                if capture && !self.buf.is_empty() {
                    on_line(&self.buf);
                }
                self.buf.clear();
                self.overflowing = false;
            } else if capture && !self.overflowing {
                if self.buf.len() < self.max_bytes {
                    self.buf.push(b);
                } else {
                    self.overflowing = true;
                    if self.drop_on_overflow {
                        self.buf.clear();
                    }
                }
            }
        }
    }

    /// Flush any unterminated trailing line at EOF.
    pub(crate) fn finish(self, mut on_line: impl FnMut(&[u8])) {
        if !self.buf.is_empty() {
            on_line(&self.buf);
        }
    }
}

/// Reject control characters on the raw input, trim, and reject empty strings.
pub fn validate_clean_field(field: &str, raw: &str) -> Result<String, SinkError> {
    if has_control_chars(raw) {
        return Err(SinkError::Failed(format!(
            "{field} must be non-empty without control characters"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SinkError::Failed(format!(
            "{field} must be non-empty without control characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a playback media URL before handing it to an external player/sink.
pub fn validate_sink_media_url(url: &str, allow_loopback: bool) -> Result<String, String> {
    validate_sink_media_url_with_origins(url, allow_loopback, &[])
}

/// The HTTP proxy setting for a player that opens `proxied_url`. A playlist
/// entry the proxy could not rewrite (one in an archive, say) then still goes
/// to the proxy, which refuses it, instead of straight to its host.
pub(crate) fn player_http_proxy(proxied_url: &str) -> Result<String, String> {
    vibecast_audio_common::http_proxy_for(proxied_url).ok_or_else(|| "invalid proxy URL".into())
}

/// Shared lazy [`SsrfSafeProxy`] + single active grant holder for local
/// child-process audio backends (`MpvSink`, `CommandSink`, `AirPlaySink`).
#[derive(Default)]
pub struct SinkProxySlot {
    proxy: AsyncMutex<Option<Arc<SsrfSafeProxy>>>,
    active_grant: Mutex<Option<ProxyGrantGuard>>,
}

impl SinkProxySlot {
    /// Drop the currently active proxy grant (invoked on stop/failed load).
    pub fn clear_grant(&self) {
        let _ = self.active_grant.lock().unwrap().take();
    }

    /// See [`ProxyGrantGuard::single_audio_stream`].
    pub(crate) fn first_audio_only(&self) {
        if let Some(grant) = self.active_grant.lock().unwrap().as_ref() {
            grant.single_audio_stream(vibecast_audio_common::AudioStream::Played);
        }
    }

    /// Drop any active grant, then shut down the proxy server.
    pub async fn shutdown(&self) {
        self.clear_grant();
        if let Some(proxy) = self.proxy.lock().await.take() {
            proxy.shutdown().await;
        }
    }

    /// Validate `url` and register it behind the loopback `SsrfSafeProxy` without
    /// replacing the slot's active grant yet. Pair with [`Self::install_grant`]
    /// under the backend's `op_lock` so overlapping or failing loads cannot revoke
    /// an active track's grant.
    pub(crate) async fn resolve_url(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
        allow_loopback: bool,
        allowed_loopback_origins: &[(String, u16)],
    ) -> Result<(ProxyGrantGuard, String), String> {
        let valid_url =
            validate_sink_media_url_with_origins(url, allow_loopback, allowed_loopback_origins)?;
        if !is_trusted_loopback_origin(&valid_url, allowed_loopback_origins) {
            let parsed =
                url::Url::parse(&valid_url).map_err(|_| "invalid media URL".to_string())?;
            vibecast_sdk::validate_outbound_dns(&parsed, allow_loopback)
                .await
                .map_err(|reason| reason.to_string())?;
        }
        let proxy = {
            let mut guard = self.proxy.lock().await;
            if let Some(ref existing) = *guard {
                Arc::clone(existing)
            } else {
                let started = SsrfSafeProxy::start()
                    .await
                    .map_err(|e| format!("failed starting local SSRF-safe proxy: {e}"))?;
                *guard = Some(Arc::clone(&started));
                started
            }
        };
        Ok(proxy
            .register_guarded(
                &valid_url,
                headers,
                None,
                allow_loopback,
                allowed_loopback_origins,
            )
            .await)
    }

    /// Replace the slot's active grant, revoking any previous grant.
    pub(crate) fn install_grant(&self, grant: ProxyGrantGuard) {
        *self.active_grant.lock().unwrap() = Some(grant);
    }

    /// Validate `url` and bind it behind the loopback `SsrfSafeProxy` so child
    /// players cannot perform unpinned DNS lookups, follow unvalidated redirects,
    /// leak auth headers cross-origin, or resolve SSRF playlists (including when
    /// `allow_loopback == true`).
    pub async fn prepare_url(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
        allow_loopback: bool,
        allowed_loopback_origins: &[(String, u16)],
    ) -> Result<String, String> {
        let (grant_guard, proxy_url) = self
            .resolve_url(url, headers, allow_loopback, allowed_loopback_origins)
            .await?;
        self.install_grant(grant_guard);
        Ok(proxy_url)
    }
}

/// As much of `text` as fits into `max_bytes`.
/// Trim `raw`, replace control characters with spaces, and truncate to at most `max_bytes`
/// UTF-8 bytes without trailing whitespace.
#[must_use]
pub fn sanitize_label(raw: &str, max_bytes: usize) -> String {
    let printable: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncated(printable.trim(), max_bytes)
        .trim_end()
        .to_string()
}

pub(crate) fn truncated(text: &str, max_bytes: usize) -> &str {
    let end = text
        .char_indices()
        .map(|(start, c)| start + c.len_utf8())
        .take_while(|&end| end <= max_bytes)
        .last()
        .unwrap_or(0);
    &text[..end]
}

/// Protocol-neutral metadata forwarded to concrete audio backends on `Load`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SinkMetadata {
    pub title: String,
    pub artist: String,
    pub album: String,
    pub artwork_url: String,
    pub duration: Option<f64>,
    /// A live stream, which has no length even if a player finds one.
    pub live: bool,
}

impl SinkMetadata {
    /// Extract display metadata from a bridge [`PlaybackMediaPayload`].
    #[must_use]
    pub fn from_payload(media: &PlaybackMediaPayload) -> Self {
        let title = media.title.clone().unwrap_or_default();
        let custom = |key| {
            let value = media.custom_data.get(key).and_then(|v| v.as_str());
            value.filter(|text| !text.trim().is_empty())
        };
        let artist = (media.artist.as_deref())
            .or_else(|| custom("artist"))
            .or(media.subtitle.as_deref())
            .unwrap_or("")
            .to_string();
        let album = (media.album_name.as_deref())
            .or_else(|| custom("albumName"))
            .unwrap_or("")
            .to_string();
        let artwork_url = media
            .images
            .first()
            .map(|img| img.url.clone())
            .unwrap_or_default();
        let duration = media.duration.filter(|d| d.is_finite() && *d > 0.0);
        Self {
            title,
            artist,
            album,
            artwork_url,
            duration,
            live: media.stream_type == StreamType::Live,
        }
    }
}

/// Snapshot reported asynchronously back into [`SinkDriver`].
#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackSnapshot {
    pub state: PlayerState,
    pub current_time: f64,
    pub duration: Option<f64>,
    pub idle_reason: Option<IdleReason>,
}

impl Default for PlaybackSnapshot {
    fn default() -> Self {
        Self {
            state: PlayerState::Idle,
            current_time: 0.0,
            duration: None,
            idle_reason: None,
        }
    }
}

/// Callback through which a backend tells its [`SinkDriver`] about state
/// changes. The driver decides which of them to report to the receiver.
pub type StatusCallback = Arc<dyn Fn(PlaybackSnapshot) + Send + Sync>;

/// Abstract async audio output backend wrapped by [`SinkDriver`].
#[async_trait]
pub trait AudioBackend: Send + Sync {
    /// Install the callback that the backend calls on each status change. It
    /// must not block.
    async fn set_status_callback(&self, cb: StatusCallback);

    /// Whether this backend manages Cast volume (`CommandSink` returns `false`).
    fn supports_volume(&self) -> bool {
        true
    }

    /// Read live output `(level, muted)`, or `Ok(None)` if unreadable for now.
    /// A device found to have no volume control reports `FIXED_VOLUME`, so
    /// senders are not left showing a level it does not have.
    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        Ok(None)
    }

    /// Write output volume `level` (`0.0..=1.0`) and `muted` state.
    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError>;

    /// Set the starting volume before playback: keep a valid unmuted level and
    /// return it, else set 25% and return `None`.
    async fn initialize_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        default_initialize_volume(self).await
    }

    /// Load and optionally start playing `url`.
    async fn load(
        &self,
        url: &str,
        content_type: &str,
        headers: &HashMap<String, String>,
        autoplay: bool,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), SinkError>;

    /// Resume playback.
    async fn play(&self) -> Result<(), SinkError>;

    /// Pause playback.
    async fn pause(&self) -> Result<(), SinkError>;

    /// Seek to `position` seconds.
    async fn seek(&self, position: f64) -> Result<(), SinkError>;

    /// Stop the active track.
    async fn stop(&self) -> Result<(), SinkError>;

    /// Tear down all background tasks and external processes permanently.
    async fn shutdown(&self);

    /// Return the backend's current playback state snapshot.
    fn status(&self) -> PlaybackSnapshot;
}

/// Timeout for reading the renderer's current volume during `initialize_volume`.
pub(crate) const INIT_VOLUME_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether an initial volume reading is usable without applying [`DEFAULT_VOLUME`].
pub(crate) fn is_valid_initial_volume((level, muted): (f64, bool)) -> bool {
    level.is_finite() && level > 0.0 && level <= 1.0 && !muted
}

/// Wait until a `watch::Receiver<bool>` observes `true` (or its sender closes).
pub(crate) async fn wait_watch_true(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Shared default for [`AudioBackend::initialize_volume`] (`read_volume` with
/// `INIT_VOLUME_TIMEOUT`, and `DEFAULT_VOLUME` unmuted when invalid/muted).
pub async fn default_initialize_volume<B: AudioBackend + ?Sized>(
    backend: &B,
) -> Result<Option<(f64, bool)>, SinkError> {
    if !backend.supports_volume() {
        return Ok(None);
    }
    let current = tokio::time::timeout(INIT_VOLUME_TIMEOUT, backend.read_volume())
        .await
        .ok()
        .and_then(|r| r.ok())
        .flatten();
    let valid = current.filter(|&v| is_valid_initial_volume(v));
    if valid.is_none() {
        backend.set_volume(DEFAULT_VOLUME, false).await?;
    }
    Ok(valid)
}

/// How often (in 1 s status ticks) the driver reads the output volume back
/// while a session is active, to pick up changes made on the device itself.
pub(crate) const VOLUME_POLL_TICKS: u32 = 2;
/// After this many status ticks (seconds) of playing, a failure of the stream
/// is reported. Before that, the next stream is tried.
const STARTED_TICKS: u32 = 5;
/// Upper bound on one volume read-back, so a hung device never stalls polling.
pub(crate) const VOLUME_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on one volume write. The driver holds newer levels while a
/// write is in flight, so a hung device must not hold them forever.
pub(crate) const VOLUME_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Read-back levels closer than this to the last reported level are not
/// changes (absorbs float noise between two reads of the same device level).
pub(crate) const VOLUME_REPORT_EPSILON: f64 = 1e-6;

/// The level reported for a backend without volume control: it never
/// attenuates.
pub(crate) const FIXED_VOLUME: (f64, bool) = (1.0, false);
/// How many times a failed stop is retried, and the pause before each retry.
const STOP_RETRIES: u32 = 3;
const STOP_RETRY_DELAY: Duration = Duration::from_secs(1);

/// During a burst of volume commands, write the newest level once no command
/// has arrived for this long, or after [`VOLUME_BATCH_MAX`] since the last
/// write, whichever comes first. A command after a quiet spell is written at
/// once. While a write is in flight, the newest level also waits for that
/// write to finish.
pub(crate) const VOLUME_BATCH_QUIET: Duration = Duration::from_millis(100);
/// Longest a waiting volume command is held after the previous write, so a
/// long drag still moves the output. While a write is in flight, the newest
/// level instead waits for it to finish, at most [`VOLUME_WRITE_TIMEOUT`].
const VOLUME_BATCH_MAX: Duration = Duration::from_millis(500);

/// An accepted volume command waiting to be written to the output.
#[derive(Debug)]
pub(crate) struct VolumeWrite {
    pub(crate) session_id: String,
    pub(crate) level: f64,
    pub(crate) muted: bool,
    /// `DriverSession::volume_gen` after this command was accepted.
    pub(crate) gen: u64,
    /// How many commands this write stands for (it carries the newest level).
    pub(crate) batched: u32,
}

impl VolumeWrite {
    /// One volume command, accepted at `gen`.
    pub(crate) fn new(session_id: String, level: f64, muted: bool, gen: u64) -> Self {
        Self {
            session_id,
            level,
            muted,
            gen,
            batched: 1,
        }
    }
}

/// Batches bursts of volume commands into fewer output writes; see
/// [`VOLUME_BATCH_QUIET`] and [`VOLUME_BATCH_MAX`]. Cast volume commands carry
/// absolute levels, so a batch writes only the newest one. A write the output
/// is still applying is never cancelled for a newer one: the newer one waits.
#[derive(Default)]
pub(crate) struct VolumeBatch {
    pending: Option<VolumeWrite>,
    last_command: Option<tokio::time::Instant>,
    last_write: Option<tokio::time::Instant>,
    /// The write the output is still applying, if any.
    writing: Option<VolumeWrite>,
}

impl VolumeBatch {
    /// Take a command that arrived at `now`. Returns the write to start now:
    /// this command after a quiet spell, or the newest level once
    /// [`VOLUME_BATCH_MAX`] has passed since the last write. Otherwise holds
    /// it in place of any waiting command, and always while a write is in
    /// flight.
    pub(crate) fn accept(
        &mut self,
        write: VolumeWrite,
        now: tokio::time::Instant,
    ) -> Option<VolumeWrite> {
        let quiet = self
            .last_command
            .is_none_or(|last| now.duration_since(last) >= VOLUME_BATCH_QUIET);
        self.last_command = Some(now);
        let held = self.pending.take().map_or(0, |pending| pending.batched);
        let write = VolumeWrite {
            batched: held + write.batched,
            ..write
        };
        let overdue = self
            .last_write
            .is_some_and(|last| now.duration_since(last) >= VOLUME_BATCH_MAX);
        if self.writing.is_none() && ((held == 0 && quiet) || overdue) {
            return Some(write);
        }
        self.pending = Some(write);
        None
    }

    /// When the waiting command is due, if one is waiting and no write is in
    /// flight.
    pub(crate) fn deadline(&self) -> Option<tokio::time::Instant> {
        if self.writing.is_some() {
            return None;
        }
        self.pending.as_ref()?;
        let quiet = self.last_command? + VOLUME_BATCH_QUIET;
        Some(
            self.last_write
                .map_or(quiet, |last| quiet.min(last + VOLUME_BATCH_MAX)),
        )
    }

    /// The waiting command, if it is due at `now`.
    pub(crate) fn take_due(&mut self, now: tokio::time::Instant) -> Option<VolumeWrite> {
        if self.deadline().is_some_and(|deadline| now >= deadline) {
            self.pending.take()
        } else {
            None
        }
    }

    /// The waiting command, regardless of its deadline.
    pub(crate) fn take_pending(&mut self) -> Option<VolumeWrite> {
        self.pending.take()
    }

    /// Drop any waiting command and reset quiet/max-wait timers when a session
    /// stops or switches, while keeping any in-flight `writing` guard tracked
    /// until its task finishes.
    pub(crate) fn reset_for_session(&mut self) -> Option<VolumeWrite> {
        self.last_command = None;
        self.last_write = None;
        self.pending.take()
    }

    /// The output started applying `write` at `now`.
    pub(crate) fn write_started(&mut self, write: VolumeWrite, now: tokio::time::Instant) {
        self.last_write = Some(now);
        self.writing = Some(write);
    }

    /// The write accepted at `gen` finished (applied, failed or timed out) or
    /// its task was cancelled.
    pub(crate) fn write_finished(&mut self, gen: u64) {
        if self.writing.as_ref().is_some_and(|write| write.gen == gen) {
            self.writing = None;
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.writing.is_some() || self.pending.is_some()
    }

    /// The newest level for `session_id` that is waiting or in flight.
    fn newest_level(&self, session_id: &str) -> Option<(f64, bool)> {
        self.pending
            .iter()
            .chain(&self.writing)
            .find(|write| write.session_id == session_id)
            .map(|write| (write.level, write.muted))
    }
}

/// Sends a volume write's `gen` to the worker when dropped: once the write
/// task has set the output volume, or when the task is cancelled first.
struct WriteDone {
    gen: u64,
    tx: mpsc::UnboundedSender<u64>,
}

impl Drop for WriteDone {
    fn drop(&mut self) {
        let _ = self.tx.send(self.gen);
    }
}

/// The volume writes of one driver: the batch, the write task in flight, and
/// the channel its tasks report back on.
struct VolumeWriter {
    batch: VolumeBatch,
    task: Option<JoinHandle<()>>,
    done_tx: mpsc::UnboundedSender<u64>,
}

impl VolumeWriter {
    /// Write `write` to the output, then confirm it with a read-back. Drops
    /// it if it is no longer current (see
    /// [`DriverSession::volume_write_current`]). The task in flight is only
    /// ever a read-back here: the batch holds new writes until the output has
    /// applied the previous one.
    async fn start<B: AudioBackend + 'static>(
        &mut self,
        backend: &Arc<B>,
        reports: &mpsc::Sender<PlayerReport>,
        session: &Arc<Mutex<DriverSession>>,
        write: VolumeWrite,
        now: tokio::time::Instant,
    ) {
        if !session
            .lock()
            .unwrap()
            .volume_write_current(&write.session_id, write.gen)
        {
            tracing::debug!(
                session_id = %write.session_id,
                level = write.level,
                gen = write.gen,
                "dropping stale volume write"
            );
            return;
        }
        tracing::debug!(
            session_id = %write.session_id,
            level = write.level,
            muted = write.muted,
            gen = write.gen,
            batched = write.batched,
            "volume write started"
        );
        abort_and_join(&mut self.task).await;
        let b_ref = Arc::clone(backend);
        let r_ref = reports.clone();
        let s_ref = Arc::clone(session);
        let session_id = write.session_id.clone();
        let (level, muted, gen) = (write.level, write.muted, write.gen);
        let done = WriteDone {
            gen,
            tx: self.done_tx.clone(),
        };
        self.task = Some(tokio::spawn(async move {
            write_output_volume(&b_ref, &session_id, level, muted, gen).await;
            drop(done);
            // Confirm the command with the level the output reached.
            read_and_report_volume(&b_ref, &r_ref, &s_ref, Some(&session_id), gen).await;
        }));
        self.batch.write_started(write, now);
    }

    /// Forget the batch and cancel the write task, as the output's volume is
    /// read again. Returns the newest level for `session_id` that was waiting
    /// or in flight.
    fn reset(&mut self, session_id: &str) -> Option<(f64, bool)> {
        let newest = self.batch.newest_level(session_id);
        self.batch = VolumeBatch::default();
        abort_task(&mut self.task);
        newest
    }
}

#[derive(Default)]
struct DriverSession {
    active_session_id: Option<String>,
    volume_session_id: Option<String>,
    /// The session whose LOAD finished its volume step: initialize, attempt a
    /// read-back report, then apply `pending_volume`. Volume commands for that
    /// session go straight to the output. Those for the newest LOAD's session
    /// wait in `pending_volume`; the driver drops any other: the receiver's
    /// level may still be the configured default, and applying a level derived
    /// from that could jump the output (e.g. a speaker at 20% to 95%).
    volume_ready_session: Option<String>,
    /// The session of the newest LOAD that had a stream. `pending_volume`
    /// belongs to it.
    load_session_id: Option<String>,
    /// The latest volume command for `load_session_id` that arrived before its LOAD
    /// finished the volume step. That LOAD applies it, or the session's next one if it
    /// is stopped or fails first. Only absolute sets reach the driver this early: the
    /// receiver holds volume-key steps until this driver has reported a level.
    pending_volume: Option<(f64, bool)>,
    /// Bumped on every accepted volume command. The driver discards any
    /// read-back scheduled before the bump instead of reporting the
    /// superseded level.
    volume_gen: u64,
    /// The output volume last reported to the receiver; the driver drops
    /// read-backs within `VOLUME_REPORT_EPSILON` of it. Every LOAD and every
    /// accepted volume command clears it, so the next read-back reports the
    /// real level even if the receiver's level has moved meanwhile.
    known_volume: Option<(f64, bool)>,
    preparing_load: bool,
    load_gen: u64,
    /// The receiver's id for the latest LOAD, echoed in reports about it.
    load_id: Option<u64>,
    /// The latest LOAD with only the streams not tried yet, and with the
    /// PLAY, PAUSE and SEEK commands since then applied. `None` once the
    /// current stream has played for `STARTED_TICKS`.
    untried: Option<PlaybackMediaPayload>,
    playing_ticks: u32,
    load_notify: Arc<Notify>,
}

impl DriverSession {
    /// Whether `snap` says that the current stream failed at its start and
    /// there is another one to try.
    fn should_try_next_stream(&self, snap: &PlaybackSnapshot) -> bool {
        !self.preparing_load
            && self.active_session_id.is_some()
            && snap.state == PlayerState::Idle
            && snap.idle_reason == Some(IdleReason::Error)
            && self.untried.as_ref().is_some_and(|m| !m.streams.is_empty())
    }

    fn count_playing_tick(&mut self) {
        self.playing_ticks += 1;
        if self.playing_ticks >= STARTED_TICKS {
            self.untried = None;
        }
    }

    /// The LOAD for the next stream, if one should be tried after `snap`.
    fn next_stream_load(&mut self, snap: &PlaybackSnapshot) -> Option<PlayerCommand> {
        if !self.should_try_next_stream(snap) {
            return None;
        }
        Some(PlayerCommand::Load {
            session_id: self.active_session_id.clone()?,
            load_id: self.load_id?,
            media: self.untried.take()?,
        })
    }

    fn matches_ready_gen(&self, session_id: &str, cmd_gen: u64) -> bool {
        self.active_session_id.as_deref() == Some(session_id)
            && self.load_gen == cmd_gen
            && !self.preparing_load
    }

    /// Whether the track of load `gen` ended with no STOP or LOAD since.
    fn ended_in_gen(&self, gen: u64) -> bool {
        self.active_session_id.is_none() && self.load_gen == gen
    }

    fn clear_if_ready_gen(&mut self, session_id: &str, cmd_gen: u64) -> bool {
        if self.matches_ready_gen(session_id, cmd_gen) {
            self.active_session_id = None;
            true
        } else {
            false
        }
    }

    /// Whether volume commands for `session_id` go to the output: its LOAD
    /// finished the volume step (see `volume_ready_session`).
    fn volume_ready_for(&self, session_id: &str) -> bool {
        self.volume_ready_session.as_deref() == Some(session_id)
    }

    /// Whether a volume write accepted for `session_id` at `gen` should still
    /// reach the output: the session is still volume-ready (no LOAD has
    /// started reading the output level again since) and no newer volume
    /// command was accepted.
    fn volume_write_current(&self, session_id: &str, gen: u64) -> bool {
        self.volume_ready_for(session_id) && self.volume_gen == gen
    }
}

/// The worker loop's own state, which [`handle_command`] and the loop's
/// timers update.
struct WorkerState<B: AudioBackend + 'static> {
    backend: Arc<B>,
    reports: mpsc::Sender<PlayerReport>,
    session: Arc<Mutex<DriverSession>>,
    ctrl_queue: Arc<Mutex<CtrlQueue>>,
    load_task: Option<JoinHandle<()>>,
    ctrl_task: Option<JoinHandle<()>>,
    vol_poll_task: Option<JoinHandle<()>>,
    volume: VolumeWriter,
}

impl<B: AudioBackend + 'static> Drop for WorkerState<B> {
    /// A worker aborted at shutdown must not leave tasks behind that could
    /// start a player again.
    fn drop(&mut self) {
        for task in [
            &mut self.load_task,
            &mut self.ctrl_task,
            &mut self.vol_poll_task,
            &mut self.volume.task,
        ] {
            abort_task(task);
        }
    }
}

fn is_running(task: &Option<JoinHandle<()>>) -> bool {
    task.as_ref().is_some_and(|t| !t.is_finished())
}

/// Bridges [`AudioBackend`] implementations to `vibecast`'s non-blocking
/// [`Player`] command sink + [`PlayerReport`] feedback channel.
pub struct SinkDriver<B: AudioBackend + 'static> {
    backend: Arc<B>,
    cmd_tx: mpsc::Sender<PlayerCommand>,
    session: Arc<Mutex<DriverSession>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl<B: AudioBackend + 'static> std::fmt::Debug for SinkDriver<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkDriver").finish()
    }
}

pub(crate) struct AbortOnDrop(pub(crate) Option<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

async fn abort_and_join(task: &mut Option<JoinHandle<()>>) {
    if let Some(t) = task.take() {
        t.abort();
        let _ = t.await;
    }
}

impl<B: AudioBackend + 'static> SinkDriver<B> {
    /// Start a worker loop and 1s periodic status reporter for `backend`.
    pub async fn start(backend: Arc<B>, reports: mpsc::Sender<PlayerReport>) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<PlayerCommand>(32);
        let (cb_tx, mut cb_rx) = mpsc::unbounded_channel::<PlaybackSnapshot>();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let session = Arc::new(Mutex::new(DriverSession::default()));

        backend
            .set_status_callback(Arc::new(move |snap| {
                let _ = cb_tx.send(snap);
            }))
            .await;

        let (vol_done_tx, mut vol_done_rx) = mpsc::unbounded_channel::<u64>();
        let mut w = WorkerState {
            backend: Arc::clone(&backend),
            reports,
            session: Arc::clone(&session),
            ctrl_queue: Arc::new(Mutex::new(CtrlQueue::default())),
            load_task: None,
            ctrl_task: None,
            vol_poll_task: None,
            volume: VolumeWriter {
                batch: VolumeBatch::default(),
                task: None,
                done_tx: vol_done_tx,
            },
        };
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.tick().await;
            let mut ticks: u32 = 0;
            let mut cb_open = true;
            let b_ref = Arc::clone(&w.backend);
            let r_ref = w.reports.clone();
            let s_ref = Arc::clone(&w.session);
            w.vol_poll_task = Some(tokio::spawn(async move {
                read_and_report_volume(&b_ref, &r_ref, &s_ref, None, 0).await;
            }));
            loop {
                let batch_deadline = w.volume.batch.deadline();
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    cmd = cmd_rx.recv() => {
                        let Some(command) = cmd else {
                            break;
                        };
                        handle_command(&mut w, command).await;
                    }
                    () = tokio::time::sleep_until(
                        batch_deadline.unwrap_or_else(tokio::time::Instant::now),
                    ), if batch_deadline.is_some() => {
                        let now = tokio::time::Instant::now();
                        if let Some(write) = w.volume.batch.take_due(now) {
                            w.volume.start(&w.backend, &w.reports, &w.session, write, now).await;
                        }
                    }
                    Some(gen) = vol_done_rx.recv() => {
                        w.volume.batch.write_finished(gen);
                    }
                    cb = cb_rx.recv(), if cb_open => {
                        let Some(snap) = cb else {
                            cb_open = false;
                            continue;
                        };
                        if snap.state == PlayerState::Idle
                            && w.backend.status().state != PlayerState::Idle
                        {
                            // A seek restarted the output after it went idle.
                            continue;
                        }
                        if try_next_stream(&mut w, &snap).await {
                            continue;
                        }
                        let commands_done = w.ctrl_queue.lock().unwrap().is_idle();
                        let emit_session = {
                            let mut guard = w.session.lock().unwrap();
                            if guard.preparing_load {
                                None
                            } else if let Some(session_id) = guard.active_session_id.clone() {
                                if snap.state == PlayerState::Idle {
                                    guard.active_session_id = None;
                                }
                                // The player may have been paused in its own
                                // window; the next stream must start like that.
                                // While commands wait, the last of them decides,
                                // also over a report from before it. Buffering
                                // says nothing: a paused speaker reports it too.
                                let current = w.backend.status().state == snap.state;
                                if let Some(untried) = guard.untried.as_mut() {
                                    if commands_done && current {
                                        match snap.state {
                                            PlayerState::Playing => untried.autoplay = true,
                                            PlayerState::Paused => untried.autoplay = false,
                                            _ => {}
                                        }
                                    }
                                }
                                Some((session_id, guard.load_id))
                            } else {
                                None
                            }
                        };
                        if let Some((session_id, load_id)) = emit_session {
                            tracing::debug!(
                                session_id = %session_id,
                                state = ?snap.state,
                                idle_reason = ?snap.idle_reason,
                                current_time = snap.current_time,
                                "audio output state changed"
                            );
                            send_state_report(&w.reports, session_id, load_id, snap).await;
                        }
                    }
                    _ = ticker.tick() => {
                        ticks = ticks.wrapping_add(1);
                        if ticks.is_multiple_of(VOLUME_POLL_TICKS) {
                            maybe_poll_volume(
                                &w.backend,
                                &w.reports,
                                &w.session,
                                &w.volume.task,
                                w.volume.batch.has_pending(),
                                &mut w.vol_poll_task,
                            );
                        }
                        let (session_id, load_id, load_gen) = {
                            let guard = w.session.lock().unwrap();
                            let ready = guard.active_session_id.clone();
                            let ready = ready.filter(|_| !guard.preparing_load);
                            (ready, guard.load_id, guard.load_gen)
                        };
                        if let Some(session_id) = session_id {
                            let snap = w.backend.status();
                            if try_next_stream(&mut w, &snap).await {
                                continue;
                            }
                            let current = {
                                let mut guard = w.session.lock().unwrap();
                                if snap.state == PlayerState::Playing {
                                    guard.count_playing_tick();
                                }
                                snap.state != PlayerState::Idle
                                    || guard.clear_if_ready_gen(&session_id, load_gen)
                            };
                            if current {
                                send_state_report(&w.reports, session_id, load_id, snap).await;
                            }
                        }
                    }
                }
            }
            abort_ctrl_queue(&w.ctrl_queue, &mut w.ctrl_task).await;
            abort_and_join(&mut w.load_task).await;
            abort_and_join(&mut w.volume.task).await;
            abort_and_join(&mut w.vol_poll_task).await;
        });

        Self {
            backend,
            cmd_tx,
            session,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            worker: Mutex::new(Some(handle)),
        }
    }

    /// Stop the worker and its in-flight tasks, then shut down the backend.
    pub async fn shutdown(&self) {
        {
            let mut guard = self.session.lock().unwrap();
            guard.load_gen = guard.load_gen.wrapping_add(1);
            guard.active_session_id = None;
            guard.preparing_load = false;
        }
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let worker = self.worker.lock().unwrap().take();
        if let Some(mut handle) = worker {
            if tokio::time::timeout(Duration::from_secs(3), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
        self.backend.shutdown().await;
    }
}

#[async_trait]
impl<B: AudioBackend + 'static> Player for SinkDriver<B> {
    async fn send(&self, command: PlayerCommand) {
        if self.cmd_tx.send(command).await.is_err() {
            tracing::debug!("audio sink worker closed; dropping command");
        }
    }
}

async fn fail_load_task<B: AudioBackend + 'static>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session: &Arc<Mutex<DriverSession>>,
    session_id: &str,
    my_gen: u64,
    code: &str,
    err: &str,
) {
    let (should_emit, notify, load_id) = {
        let mut guard = session.lock().unwrap();
        let load_id = guard.load_id;
        if guard.load_gen == my_gen {
            guard.active_session_id = None;
            guard.preparing_load = false;
            (true, Some(Arc::clone(&guard.load_notify)), load_id)
        } else {
            (false, None, load_id)
        }
    };
    if let Some(n) = notify {
        n.notify_waiters();
    }
    if should_emit {
        emit_error(reports, session_id, load_id, code, err).await;
        stop_output(backend, session_id).await;
    }
}

/// Stop the output after a failure, trying again if the stop fails too: its
/// session has ended, so no STOP from a sender would reach the output.
async fn stop_output<B: AudioBackend>(backend: &Arc<B>, session_id: &str) {
    if let Err(err) = backend.stop().await {
        tracing::warn!(%err, session_id = %session_id, "backend stop failed");
        retry_stop(backend, session_id).await;
    }
}

async fn retry_stop<B: AudioBackend>(backend: &Arc<B>, session_id: &str) {
    for _ in 0..STOP_RETRIES {
        tokio::time::sleep(STOP_RETRY_DELAY).await;
        match backend.stop().await {
            Ok(()) => return,
            Err(err) => {
                tracing::warn!(%err, session_id = %session_id, "backend stop retry failed");
            }
        }
    }
}

/// Load the next stream if `snap` shows that the current one failed to start.
async fn try_next_stream<B: AudioBackend + 'static>(
    w: &mut WorkerState<B>,
    snap: &PlaybackSnapshot,
) -> bool {
    let next = w.session.lock().unwrap().next_stream_load(snap);
    let Some(load) = next else {
        return false;
    };
    tracing::warn!("stream failed to start; trying the next one");
    handle_command(w, load).await;
    true
}

async fn handle_command<B: AudioBackend + 'static>(w: &mut WorkerState<B>, command: PlayerCommand) {
    let WorkerState {
        backend,
        reports,
        session,
        ctrl_queue,
        load_task,
        ctrl_task,
        vol_poll_task,
        volume,
    } = w;
    match command {
        PlayerCommand::Load {
            session_id,
            load_id,
            mut media,
        } => {
            abort_ctrl_queue(ctrl_queue, ctrl_task).await;
            abort_and_join(load_task).await;
            abort_and_join(vol_poll_task).await;
            media.streams.retain(|s| !s.url.trim().is_empty());
            if media.streams.is_empty() {
                let notify = {
                    let mut guard = session.lock().unwrap();
                    guard.load_gen = guard.load_gen.wrapping_add(1);
                    guard.active_session_id = None;
                    guard.preparing_load = false;
                    Arc::clone(&guard.load_notify)
                };
                notify.notify_waiters();
                let msg = "load missing playable stream";
                emit_error(reports, &session_id, Some(load_id), "LOAD_ERROR", msg).await;
                let b_ref = Arc::clone(backend);
                *load_task = Some(tokio::spawn(async move {
                    stop_output(&b_ref, &session_id).await;
                }));
                return;
            }
            let metadata = SinkMetadata::from_payload(&media);
            let start_time = clamp_non_negative(media.start_time);
            let autoplay = media.autoplay;
            let mut untried = media;
            let mut stream = untried.streams.remove(0);
            let (my_gen, need_vol_init, vol_gen) = {
                let mut guard = session.lock().unwrap();
                guard.load_gen = guard.load_gen.wrapping_add(1);
                guard.load_id = Some(load_id);
                guard.untried = Some(untried);
                guard.playing_ticks = 0;
                // Re-report the output level: the receiver may have changed
                // its level while no media was loaded.
                guard.known_volume = None;
                let mut carried = None;
                if guard.volume_session_id.as_deref() != Some(&session_id) {
                    guard.volume_ready_session = None;
                    // A later LOAD for the session that had the volume must
                    // read the output level again too.
                    guard.volume_session_id = None;
                    carried = volume.reset(&session_id);
                }
                if guard.load_session_id.as_deref() != Some(&session_id) {
                    guard.pending_volume = None;
                }
                guard.load_session_id = Some(session_id.clone());
                guard.active_session_id = Some(session_id.clone());
                guard.preparing_load = true;
                let need_vol = backend.supports_volume()
                    && guard.volume_session_id.as_deref() != Some(&session_id);
                if !backend.supports_volume() {
                    guard.volume_session_id = Some(session_id.clone());
                }
                let vol_gen = guard.volume_gen;
                if carried.is_some() {
                    guard.pending_volume = carried;
                }
                if guard.pending_volume.is_some() {
                    // This session's last level (a LOAD after a STOP or a
                    // failed LOAD, or one that replaces a LOAD) had not
                    // reached the output yet.
                    // The sender already shows it, so apply it once the
                    // starting level is read, like a volume command that
                    // arrives during the LOAD.
                    guard.volume_gen = guard.volume_gen.wrapping_add(1);
                }
                (guard.load_gen, need_vol, vol_gen)
            };

            let _ = reports
                .send(PlayerReport::State {
                    session_id: session_id.clone(),
                    player_state: PlayerState::Buffering,
                    current_time: start_time,
                    duration: metadata.duration,
                    idle_reason: None,
                    load_id: Some(load_id),
                })
                .await;

            if !backend.supports_volume() {
                read_and_report_volume(backend, reports, session, Some(&session_id), vol_gen).await;
            }

            let b_ref = Arc::clone(backend);
            let r_ref = reports.clone();
            let s_ref = Arc::clone(session);
            *load_task = Some(tokio::spawn(async move {
                if need_vol_init {
                    let kept = match b_ref.initialize_volume().await {
                        Ok(kept) => kept,
                        Err(err) => {
                            tracing::warn!(%err, session_id = %session_id, "volume initialization failed");
                            fail_load_task(
                                &b_ref,
                                &r_ref,
                                &s_ref,
                                &session_id,
                                my_gen,
                                "VOLUME_INIT_FAILED",
                                &err.to_string(),
                            )
                            .await;
                            return;
                        }
                    };
                    // Tell the sender the output's real starting volume.
                    let id = Some(&*session_id);
                    match kept {
                        Some(volume) => report_volume(&r_ref, &s_ref, id, vol_gen, volume).await,
                        None => read_and_report_volume(&b_ref, &r_ref, &s_ref, id, vol_gen).await,
                    }
                    // One write only: the rest of a slider drag must not hold
                    // up the start.
                    settle_volume(&b_ref, &r_ref, &s_ref, &session_id, my_gen, 1).await;
                }

                if s_ref.lock().unwrap().load_gen != my_gen {
                    return;
                }

                while let Err(err) = b_ref
                    .load(
                        &stream.url,
                        &stream.content_type,
                        &stream.headers,
                        autoplay,
                        start_time,
                        metadata.clone(),
                    )
                    .await
                {
                    tracing::warn!(%err, session_id = %session_id, "audio backend load failed");
                    let next = {
                        let mut guard = s_ref.lock().unwrap();
                        let current = guard.load_gen == my_gen;
                        let other_may_play = !matches!(err, SinkError::OutputUnavailable(_));
                        let untried = guard.untried.as_mut().filter(|_| current && other_may_play);
                        untried
                            .filter(|m| !m.streams.is_empty())
                            .map(|m| m.streams.remove(0))
                    };
                    if let Some(next) = next {
                        stream = next;
                        continue;
                    }
                    fail_load_task(
                        &b_ref,
                        &r_ref,
                        &s_ref,
                        &session_id,
                        my_gen,
                        "PLAYBACK_COMMAND_FAILED",
                        &err.to_string(),
                    )
                    .await;
                    return;
                }

                let (still_current, notify) = {
                    let mut guard = s_ref.lock().unwrap();
                    if guard.load_gen == my_gen
                        && guard.active_session_id.as_deref() == Some(&session_id)
                    {
                        guard.preparing_load = false;
                        (true, Some(Arc::clone(&guard.load_notify)))
                    } else {
                        (false, None)
                    }
                };
                if let Some(n) = notify {
                    n.notify_waiters();
                }
                if still_current {
                    report_backend_status(&b_ref, &r_ref, &session_id, my_gen, &s_ref).await;
                    if need_vol_init {
                        settle_volume(&b_ref, &r_ref, &s_ref, &session_id, my_gen, u32::MAX).await;
                    }
                }
            }));
        }
        PlayerCommand::Play { session_id } => {
            enqueue_ctrl_op(
                backend,
                reports,
                session,
                ctrl_queue,
                ctrl_task,
                session_id,
                CtrlOp::Play,
            );
        }
        PlayerCommand::Pause { session_id } => {
            enqueue_ctrl_op(
                backend,
                reports,
                session,
                ctrl_queue,
                ctrl_task,
                session_id,
                CtrlOp::Pause,
            );
        }
        PlayerCommand::Seek {
            session_id,
            position,
        } => {
            let pos = clamp_non_negative(position);
            enqueue_ctrl_op(
                backend,
                reports,
                session,
                ctrl_queue,
                ctrl_task,
                session_id,
                CtrlOp::Seek(pos),
            );
        }
        PlayerCommand::Stop { session_id } => {
            let (matches_session, load_id, unapplied_volume, notify) = {
                let mut guard = session.lock().unwrap();
                let load_id = guard.load_id;
                if guard.active_session_id.as_deref() == Some(&session_id) {
                    guard.load_gen = guard.load_gen.wrapping_add(1);
                    guard.active_session_id = None;
                    guard.preparing_load = false;
                    if guard.volume_session_id.as_deref() == Some(&session_id) {
                        guard.volume_session_id = None;
                    }
                    let unapplied = guard.pending_volume.take();
                    (
                        true,
                        load_id,
                        unapplied.map(|level| (level, guard.volume_gen)),
                        Some(Arc::clone(&guard.load_notify)),
                    )
                } else {
                    (false, load_id, None, None)
                }
            };
            if let Some(n) = notify {
                n.notify_waiters();
            }
            if !matches_session {
                return;
            }
            abort_ctrl_queue(ctrl_queue, ctrl_task).await;
            abort_and_join(load_task).await;
            if let Some(((level, muted), gen)) = unapplied_volume {
                // The LOAD had not applied it yet. With no `last_command` it is
                // never due, so it waits for the session's next LOAD.
                volume.batch = VolumeBatch {
                    pending: Some(VolumeWrite::new(session_id.clone(), level, muted, gen)),
                    ..VolumeBatch::default()
                };
            }
            if let Err(err) = backend.stop().await {
                tracing::warn!(%err, session_id = %session_id, "backend stop reported error");
                // The output may still be playing. The next LOAD cancels this.
                let b_ref = Arc::clone(backend);
                let session_id = session_id.clone();
                *load_task = Some(tokio::spawn(async move {
                    retry_stop(&b_ref, &session_id).await;
                }));
            }
            let snap = backend.status();
            send_state_report(
                reports,
                session_id,
                load_id,
                PlaybackSnapshot {
                    state: PlayerState::Idle,
                    idle_reason: Some(IdleReason::Cancelled),
                    ..snap
                },
            )
            .await;
        }
        PlayerCommand::Volume {
            session_id,
            level,
            muted,
        } => {
            if !backend.supports_volume() {
                tracing::debug!(session_id = %session_id, "ignoring volume command on fixed-volume backend");
                let gen = {
                    let mut guard = session.lock().unwrap();
                    guard.volume_session_id = Some(session_id.clone());
                    guard.known_volume = None;
                    guard.volume_gen
                };
                // The receiver already shows the commanded level: correct it.
                read_and_report_volume(backend, reports, session, Some(&session_id), gen).await;
                return;
            }
            let clamped = clamp_volume(level);
            let gen = {
                let mut guard = session.lock().unwrap();
                if !guard.volume_ready_for(&session_id) {
                    let held = volume.batch.pending.as_mut();
                    if guard.load_session_id.as_deref() == Some(&session_id)
                        && (guard.pending_volume.is_some()
                            || (guard.preparing_load
                                && guard.active_session_id.as_deref() == Some(&session_id)))
                    {
                        // The LOAD, or the next one if it failed, applies it
                        // once the starting level is read; discard that read,
                        // it is superseded.
                        guard.pending_volume = Some((clamped, muted));
                        guard.volume_gen = guard.volume_gen.wrapping_add(1);
                        guard.known_volume = None;
                    } else if let Some(held) = held.filter(|held| held.session_id == session_id) {
                        // Kept from a stopped LOAD for the session's next one.
                        (held.level, held.muted) = (clamped, muted);
                    } else {
                        tracing::debug!(session_id = %session_id, "ignoring volume command before the output level was read");
                    }
                    return;
                }
                guard.volume_session_id = Some(session_id.clone());
                guard.volume_gen = guard.volume_gen.wrapping_add(1);
                guard.known_volume = None;
                guard.volume_gen
            };
            let now = tokio::time::Instant::now();
            let write = VolumeWrite::new(session_id, clamped, muted, gen);
            if let Some(write) = volume.batch.accept(write, now) {
                volume.start(backend, reports, session, write, now).await;
            } else if let Some(held) = &volume.batch.pending {
                tracing::debug!(
                    session_id = %held.session_id,
                    level = held.level,
                    muted = held.muted,
                    gen = held.gen,
                    batched = held.batched,
                    "volume command batched"
                );
            }
        }
        PlayerCommand::PlaybackRate { session_id, rate } => {
            tracing::debug!(
                session_id = %session_id,
                rate,
                "ignoring playback rate change on audio sink"
            );
        }
        PlayerCommand::UpdateTitle { session_id, title } => {
            tracing::debug!(
                session_id = %session_id,
                title = %title,
                "ignoring title update on audio sink"
            );
        }
    }
}

/// Apply `pending_volume`, with a read-back to confirm it, until no newer level
/// is waiting or `max_writes` were made. Then accept volume commands for the
/// session, unless a level is still waiting.
async fn settle_volume<B: AudioBackend>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session: &Arc<Mutex<DriverSession>>,
    session_id: &str,
    my_gen: u64,
    max_writes: u32,
) {
    // Both flags are set together: a LOAD that replaces this one before the
    // volume step is done runs the step again.
    let ready = |guard: &mut DriverSession| {
        guard.volume_session_id = Some(session_id.to_string());
        guard.volume_ready_session = Some(session_id.to_string());
    };
    for _ in 0..max_writes {
        let ((level, muted), gen) = {
            let mut guard = session.lock().unwrap();
            if guard.load_gen != my_gen {
                return;
            }
            // It stays pending until written: a STOP or LOAD that cancels the
            // write carries it over.
            let Some(pending) = guard.pending_volume else {
                ready(&mut guard);
                return;
            };
            (pending, guard.volume_gen)
        };
        write_output_volume(backend, session_id, level, muted, gen).await;
        {
            let mut guard = session.lock().unwrap();
            if guard.load_gen == my_gen && guard.volume_gen == gen {
                guard.pending_volume = None;
                ready(&mut guard);
            }
        }
        read_and_report_volume(backend, reports, session, Some(session_id), gen).await;
    }
}

/// Set the output volume. A failure is logged, not returned: a failed volume
/// write is not a playback failure, and the read-back that follows reports
/// the level the output kept (on backends that can read it).
async fn write_output_volume<B: AudioBackend>(
    backend: &Arc<B>,
    session_id: &str,
    level: f64,
    muted: bool,
    gen: u64,
) {
    let started = std::time::Instant::now();
    let written = tokio::time::timeout(VOLUME_WRITE_TIMEOUT, backend.set_volume(level, muted))
        .await
        .unwrap_or_else(|_| Err("volume write timed out".into()));
    tracing::debug!(
        session_id = %session_id,
        level,
        muted,
        gen,
        ok = written.is_ok(),
        elapsed_ms = started.elapsed().as_millis(),
        "volume write finished"
    );
    if let Err(err) = written {
        tracing::warn!(%err, session_id = %session_id, "volume command failed");
    }
}

/// Start a background volume read-back for the active session, unless the
/// backend has no volume control (`supports_volume()` is false), no session
/// is active, one is already running, a volume write is in flight (it reads
/// back itself when done) or waiting in the batch, a load is preparing, or a
/// level waits in `pending_volume`.
fn maybe_poll_volume<B: AudioBackend + 'static>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session: &Arc<Mutex<DriverSession>>,
    vol_task: &Option<JoinHandle<()>>,
    write_pending: bool,
    vol_poll_task: &mut Option<JoinHandle<()>>,
) {
    if !backend.supports_volume()
        || write_pending
        || is_running(vol_task)
        || is_running(vol_poll_task)
    {
        return;
    }
    // Take the generation now, while no write is in flight: a command handled
    // before the spawned task runs must still invalidate its read.
    let (session_id, gen) = {
        let guard = session.lock().unwrap();
        // A LOAD writes `pending_volume` itself, also after it is prepared.
        if guard.preparing_load || guard.pending_volume.is_some() {
            return;
        }
        match guard.active_session_id.clone() {
            Some(session_id) => (session_id, guard.volume_gen),
            None => return,
        }
    };
    let b_ref = Arc::clone(backend);
    let r_ref = reports.clone();
    let s_ref = Arc::clone(session);
    *vol_poll_task = Some(tokio::spawn(async move {
        read_and_report_volume(&b_ref, &r_ref, &s_ref, Some(&session_id), gen).await;
    }));
}

/// Read the output volume and pass it to [`report_volume`].
async fn read_and_report_volume<B: AudioBackend>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session: &Arc<Mutex<DriverSession>>,
    session_id: Option<&str>,
    gen: u64,
) {
    let read = if backend.supports_volume() {
        tokio::time::timeout(VOLUME_READ_TIMEOUT, backend.read_volume()).await
    } else {
        Ok(Ok(Some(FIXED_VOLUME)))
    };
    match read {
        Ok(Ok(Some(volume))) => report_volume(reports, session, session_id, gen, volume).await,
        Ok(Ok(None)) => {}
        Ok(Err(err)) => tracing::debug!(%err, ?session_id, "volume read-back failed"),
        Err(_) => tracing::debug!(?session_id, "volume read-back timed out"),
    }
}

/// Report a volume read from the output unless it matches the last level this
/// driver reported. Discards the read if a volume command arrived after the
/// caller took `gen`, another session took over, or (for an initial connect-time
/// read with `session_id: None`) any load started.
async fn report_volume(
    reports: &mpsc::Sender<PlayerReport>,
    session: &Arc<Mutex<DriverSession>>,
    session_id: Option<&str>,
    gen: u64,
    (level, muted): (f64, bool),
) {
    if !level.is_finite() {
        return;
    }
    let level = level.clamp(0.0, 1.0);
    {
        let mut guard = session.lock().unwrap();
        // A session whose track has ended still takes volume commands, so
        // they are confirmed too.
        let same_session = guard.active_session_id.as_deref() == session_id
            || (guard.active_session_id.is_none()
                && session_id.is_some_and(|id| {
                    guard.volume_ready_for(id) || guard.volume_session_id.as_deref() == Some(id)
                }));
        let stale = guard.volume_gen != gen
            || !same_session
            || (session_id.is_none() && guard.load_gen != 0);
        if stale {
            tracing::debug!(
                ?session_id,
                level,
                muted,
                read_gen = gen,
                current_gen = guard.volume_gen,
                "volume read-back superseded; discarding"
            );
            return;
        }
        if guard.known_volume.is_some_and(|(k_level, k_muted)| {
            k_muted == muted && (k_level - level).abs() < VOLUME_REPORT_EPSILON
        }) {
            return;
        }
        guard.known_volume = Some((level, muted));
    }
    tracing::debug!(?session_id, level, muted, gen, "reporting output volume");
    let _ = reports
        .send(PlayerReport::Volume {
            session_id: session_id.map(str::to_string),
            level,
            muted,
        })
        .await;
}

pub(crate) fn abort_task(task: &mut Option<JoinHandle<()>>) {
    if let Some(t) = task.take() {
        t.abort();
    }
}

async fn send_state_report(
    reports: &mpsc::Sender<PlayerReport>,
    session_id: String,
    load_id: Option<u64>,
    snap: PlaybackSnapshot,
) {
    let _ = reports.send(state_report(session_id, load_id, snap)).await;
}

fn state_report(session_id: String, load_id: Option<u64>, snap: PlaybackSnapshot) -> PlayerReport {
    PlayerReport::State {
        session_id,
        player_state: snap.state,
        current_time: clamp_non_negative(snap.current_time),
        duration: snap.duration,
        idle_reason: snap.idle_reason,
        load_id,
    }
}

const MAX_PENDING_CTRL_OPS: usize = 64;

#[derive(Clone, Copy)]
enum CtrlOp {
    Play,
    Pause,
    Seek(f64),
}

struct CtrlJob {
    session_id: String,
    cmd_gen: u64,
    op: CtrlOp,
}

#[derive(Default)]
struct CtrlQueue {
    jobs: std::collections::VecDeque<CtrlJob>,
    running: bool,
}

impl CtrlQueue {
    fn is_idle(&self) -> bool {
        !self.running && self.jobs.is_empty()
    }
}

async fn abort_ctrl_queue(
    ctrl_queue: &Arc<Mutex<CtrlQueue>>,
    ctrl_task: &mut Option<JoinHandle<()>>,
) {
    {
        let mut q = ctrl_queue.lock().unwrap();
        q.jobs.clear();
        q.running = false;
    }
    abort_and_join(ctrl_task).await;
}

fn enqueue_ctrl_op<B: AudioBackend + 'static>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session: &Arc<Mutex<DriverSession>>,
    ctrl_queue: &Arc<Mutex<CtrlQueue>>,
    ctrl_task: &mut Option<JoinHandle<()>>,
    session_id: String,
    op: CtrlOp,
) {
    let Some(cmd_gen) = current_session_load_gen(session, &session_id) else {
        return;
    };
    if let Some(untried) = session.lock().unwrap().untried.as_mut() {
        match op {
            CtrlOp::Play => untried.autoplay = true,
            CtrlOp::Pause => untried.autoplay = false,
            CtrlOp::Seek(position) => untried.start_time = position,
        }
    }
    let task_finished = ctrl_task.as_ref().is_some_and(JoinHandle::is_finished);
    let should_spawn = {
        let mut q = ctrl_queue.lock().unwrap();
        // Coalesce trailing consecutive seeks for the same track generation so rapid
        // scrubbing does not queue redundant backend work while preserving Seek->Play order.
        let coalesced = match (op, q.jobs.back_mut()) {
            (CtrlOp::Seek(_), Some(last))
                if matches!(last.op, CtrlOp::Seek(_))
                    && last.session_id == session_id
                    && last.cmd_gen == cmd_gen =>
            {
                last.op = op;
                true
            }
            _ => false,
        };
        if !coalesced {
            if q.jobs.len() < MAX_PENDING_CTRL_OPS {
                q.jobs.push_back(CtrlJob {
                    session_id,
                    cmd_gen,
                    op,
                });
            } else {
                tracing::debug!(
                    session_id = %session_id,
                    limit = MAX_PENDING_CTRL_OPS,
                    "dropping audio control command: queue full"
                );
            }
        }
        if !q.running || task_finished {
            q.running = true;
            true
        } else {
            false
        }
    };
    if should_spawn {
        let b_ref = Arc::clone(backend);
        let r_ref = reports.clone();
        let s_ref = Arc::clone(session);
        let q_ref = Arc::clone(ctrl_queue);
        *ctrl_task = Some(tokio::spawn(async move {
            loop {
                let job = {
                    let mut q = q_ref.lock().unwrap();
                    match q.jobs.pop_front() {
                        Some(j) => j,
                        None => {
                            q.running = false;
                            break;
                        }
                    }
                };
                if !await_load_ready(&s_ref, &job.session_id, job.cmd_gen).await {
                    continue;
                }
                let res = match job.op {
                    CtrlOp::Play => b_ref.play().await,
                    CtrlOp::Pause => b_ref.pause().await,
                    CtrlOp::Seek(pos) => b_ref.seek(pos).await,
                };
                if let Err(err) = res {
                    handle_ctrl_command_error(
                        &b_ref,
                        &r_ref,
                        &job.session_id,
                        job.cmd_gen,
                        &s_ref,
                        &err.to_string(),
                    )
                    .await;
                } else {
                    report_backend_status(&b_ref, &r_ref, &job.session_id, job.cmd_gen, &s_ref)
                        .await;
                }
            }
        }));
    }
}

fn current_session_load_gen(session: &Arc<Mutex<DriverSession>>, session_id: &str) -> Option<u64> {
    let guard = session.lock().unwrap();
    (guard.active_session_id.as_deref() == Some(session_id)).then_some(guard.load_gen)
}

async fn await_load_ready(
    session: &Arc<Mutex<DriverSession>>,
    session_id: &str,
    cmd_gen: u64,
) -> bool {
    let notify = Arc::clone(&session.lock().unwrap().load_notify);
    loop {
        // Before the check, so a load that finishes after it is not missed.
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        {
            let guard = session.lock().unwrap();
            if guard.active_session_id.as_deref() != Some(session_id) || guard.load_gen != cmd_gen {
                return false;
            }
            if !guard.preparing_load {
                return true;
            }
        }
        notified.await;
    }
}

async fn handle_ctrl_command_error<B: AudioBackend>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session_id: &str,
    cmd_gen: u64,
    session: &Arc<Mutex<DriverSession>>,
    err: &str,
) {
    let (still_current, ended, load_id) = {
        let mut guard = session.lock().unwrap();
        (
            guard.clear_if_ready_gen(session_id, cmd_gen),
            guard.ended_in_gen(cmd_gen),
            guard.load_id,
        )
    };
    if !still_current {
        if ended {
            // The backend reported the end first. The output may still have
            // the track, and no STOP from a sender would reach it.
            stop_output(backend, session_id).await;
        }
        return;
    }
    emit_error(reports, session_id, load_id, "PLAYBACK_COMMAND_FAILED", err).await;
    stop_output(backend, session_id).await;
}

async fn report_backend_status<B: AudioBackend>(
    backend: &Arc<B>,
    reports: &mpsc::Sender<PlayerReport>,
    session_id: &str,
    cmd_gen: u64,
    session: &Arc<Mutex<DriverSession>>,
) {
    // The check and the send happen under one lock: otherwise the worker could
    // report the end in between, and this older state would follow it.
    let Ok(permit) = reports.reserve().await else {
        return;
    };
    let snap = backend.status();
    let ended = {
        let mut guard = session.lock().unwrap();
        if guard.should_try_next_stream(&snap) {
            // The worker does, on the callback or its next tick.
            return;
        }
        if guard.matches_ready_gen(session_id, cmd_gen) {
            if snap.state == PlayerState::Idle {
                guard.active_session_id = None;
            }
            permit.send(state_report(session_id.to_string(), guard.load_id, snap));
            return;
        }
        drop(permit);
        guard.ended_in_gen(cmd_gen)
    };
    if ended && snap.state != PlayerState::Idle {
        // The track ended while a seek was restarting it. The receiver has
        // been told it ended, so nothing could stop the restarted output.
        stop_output(backend, session_id).await;
    }
}

async fn emit_error(
    reports: &mpsc::Sender<PlayerReport>,
    session_id: &str,
    load_id: Option<u64>,
    code: &str,
    msg: &str,
) {
    let _ = reports
        .send(PlayerReport::Error {
            session_id: session_id.to_string(),
            code: code.to_string(),
            message: msg.to_string(),
            load_id,
        })
        .await;
}

/// Whether a player that ended cleanly at `position` stopped too early: more
/// than 1 s before the end and before half of what was left at `start`. Some
/// players report a broken connection as a normal end.
pub(crate) fn ended_early(position: f64, start: f64, duration: Option<f64>) -> bool {
    duration.is_some_and(|d| d - position > 1.0 && (position - start) * 2.0 < d - start)
}

/// Monotonic position helper used by backends without native decoder time polling.
#[derive(Debug, Clone)]
pub struct WallclockPosition {
    anchor: f64,
    changed_at: Instant,
    playing: bool,
}

impl Default for WallclockPosition {
    fn default() -> Self {
        Self {
            anchor: 0.0,
            changed_at: Instant::now(),
            playing: false,
        }
    }
}

impl WallclockPosition {
    pub fn reset(&mut self, pos: f64, playing: bool) {
        self.anchor = clamp_non_negative(pos);
        self.changed_at = Instant::now();
        self.playing = playing;
    }

    /// Count from the current position on, as if playing since `at`.
    pub(crate) fn play_since(&mut self, at: Instant) {
        self.reset(self.current(), true);
        self.changed_at = at;
    }

    pub fn set_playing(&mut self, playing: bool) {
        let cur = self.current();
        self.reset(cur, playing);
    }

    #[must_use]
    pub fn current(&self) -> f64 {
        if self.playing {
            self.anchor + self.changed_at.elapsed().as_secs_f64()
        } else {
            self.anchor
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vibecast_player_api::PlaybackStreamPayload;

    struct DummyBackend {
        supports_vol: bool,
        load_delay: Duration,
        state: Mutex<PlaybackSnapshot>,
        cb: Mutex<Option<StatusCallback>>,
        loads: Mutex<Vec<(String, bool, f64)>>,
    }

    impl DummyBackend {
        fn new(supports_vol: bool, load_delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                supports_vol,
                load_delay,
                state: Mutex::new(PlaybackSnapshot::default()),
                cb: Mutex::new(None),
                loads: Mutex::new(Vec::new()),
            })
        }

        fn push_cb(&self, snap: PlaybackSnapshot) {
            *self.state.lock().unwrap() = snap.clone();
            if let Some(cb) = self.cb.lock().unwrap().clone() {
                cb(snap);
            }
        }
    }

    #[async_trait]
    impl AudioBackend for DummyBackend {
        async fn set_status_callback(&self, cb: StatusCallback) {
            *self.cb.lock().unwrap() = Some(cb);
        }

        fn supports_volume(&self) -> bool {
            self.supports_vol
        }

        async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
            Err("no volume".into())
        }

        async fn load(
            &self,
            url: &str,
            _ct: &str,
            _h: &HashMap<String, String>,
            autoplay: bool,
            start_time: f64,
            metadata: SinkMetadata,
        ) -> Result<(), SinkError> {
            let load = (url.to_string(), autoplay, start_time);
            self.loads.lock().unwrap().push(load);
            validate_sink_media_url(url, true)?;
            if !self.load_delay.is_zero() {
                tokio::time::sleep(self.load_delay).await;
            }
            *self.state.lock().unwrap() = PlaybackSnapshot {
                state: PlayerState::Playing,
                current_time: start_time,
                duration: metadata.duration,
                idle_reason: None,
            };
            Ok(())
        }

        async fn play(&self) -> Result<(), SinkError> {
            self.state.lock().unwrap().state = PlayerState::Playing;
            Ok(())
        }

        async fn pause(&self) -> Result<(), SinkError> {
            Ok(())
        }

        async fn seek(&self, _position: f64) -> Result<(), SinkError> {
            Ok(())
        }

        async fn stop(&self) -> Result<(), SinkError> {
            *self.state.lock().unwrap() = PlaybackSnapshot {
                state: PlayerState::Idle,
                current_time: 0.0,
                duration: None,
                idle_reason: Some(IdleReason::Cancelled),
            };
            Ok(())
        }

        async fn shutdown(&self) {}

        fn status(&self) -> PlaybackSnapshot {
            self.state.lock().unwrap().clone()
        }
    }

    #[test]
    fn metadata_prefers_the_typed_artist_and_album() {
        let mut media = make_media("https://a.example/x.mp3");
        media.subtitle = Some("Subtitle".into());
        media.custom_data = serde_json::json!({"artist": " "});
        assert_eq!(SinkMetadata::from_payload(&media).artist, "Subtitle");
        media.artist = Some("Artist".into());
        media.album_name = Some("Album".into());
        let metadata = SinkMetadata::from_payload(&media);
        assert_eq!(metadata.artist, "Artist");
        assert_eq!(metadata.album, "Album");
    }

    fn make_media(url: &str) -> PlaybackMediaPayload {
        PlaybackMediaPayload {
            title: None,
            subtitle: None,
            artist: None,
            album_name: None,
            images: Vec::new(),
            duration: Some(120.0),
            stream_type: vibecast_messages::StreamType::Buffered,
            start_time: 0.0,
            autoplay: true,
            playback_rate: None,
            custom_data: serde_json::Value::Object(serde_json::Map::new()),
            streams: vec![PlaybackStreamPayload {
                url: url.into(),
                content_type: "audio/mpeg".into(),
                drm: None,
                headers: HashMap::new(),
            }],
        }
    }

    #[test]
    fn trusted_loopback_origins_permit_bridge_proxy_and_block_arbitrary_localhost_ports() {
        let allowed = vec![("127.0.0.1".to_string(), 8010u16)];
        assert!(validate_sink_media_url_with_origins(
            "http://127.0.0.1:8010/manifest/s1/m0.mpd",
            false,
            &allowed
        )
        .is_ok());
        assert!(validate_sink_media_url_with_origins(
            "http://127.0.0.1:8011/sign",
            false,
            &allowed
        )
        .is_err());
        assert!(validate_sink_media_url_with_origins(
            "http://169.254.169.254/latest/meta-data/",
            false,
            &allowed
        )
        .is_err());
    }

    /// The next report that is not a volume report.
    async fn next_non_volume(rx: &mut mpsc::Receiver<PlayerReport>) -> Option<PlayerReport> {
        loop {
            match rx.recv().await {
                Some(PlayerReport::Volume { .. }) => {}
                report => return report,
            }
        }
    }

    #[tokio::test]
    async fn driver_handles_fixed_volume_slow_load_abort_and_post_idle_guard() {
        let backend = DummyBackend::new(false, Duration::from_secs(5));
        let (tx, mut rx) = mpsc::channel(32);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;

        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        let r1 = next_non_volume(&mut rx).await.unwrap();
        assert!(matches!(
            r1,
            PlayerReport::State {
                player_state: PlayerState::Buffering,
                ..
            }
        ));
        backend.push_cb(PlaybackSnapshot {
            state: PlayerState::Idle,
            current_time: 0.0,
            duration: None,
            idle_reason: Some(IdleReason::Finished),
        });
        driver
            .send(PlayerCommand::Stop {
                session_id: "s1".into(),
            })
            .await;
        let r2 = tokio::time::timeout(Duration::from_millis(500), next_non_volume(&mut rx))
            .await
            .expect("Stop must not block on 5s slow load")
            .unwrap();
        assert!(matches!(
            r2,
            PlayerReport::State {
                session_id,
                player_state: PlayerState::Idle,
                idle_reason: Some(IdleReason::Cancelled),
                ..
            } if session_id == "s1"
        ));

        let fast = DummyBackend::new(false, Duration::ZERO);
        let (tx2, mut rx2) = mpsc::channel(32);
        let driver2 = SinkDriver::start(Arc::clone(&fast), tx2).await;
        driver2
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s2".into(),
                media: make_media("http://192.168.1.50/b.mp3"),
            })
            .await;
        driver2
            .send(PlayerCommand::Volume {
                session_id: "s2".into(),
                level: 0.8,
                muted: false,
            })
            .await;
        let mut saw_playing = false;
        for _ in 0..4 {
            if let Ok(Some(rep)) =
                tokio::time::timeout(Duration::from_millis(200), next_non_volume(&mut rx2)).await
            {
                match rep {
                    PlayerReport::Error { code, .. } => panic!("unexpected error: {code}"),
                    PlayerReport::State {
                        player_state: PlayerState::Playing,
                        ..
                    } => {
                        saw_playing = true;
                        break;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_playing);

        fast.push_cb(PlaybackSnapshot {
            state: PlayerState::Idle,
            current_time: 120.0,
            duration: Some(120.0),
            idle_reason: Some(IdleReason::Finished),
        });
        let r_fin = next_non_volume(&mut rx2).await.unwrap();
        assert!(matches!(
            r_fin,
            PlayerReport::State {
                player_state: PlayerState::Idle,
                idle_reason: Some(IdleReason::Finished),
                ..
            }
        ));
        driver2
            .send(PlayerCommand::Play {
                session_id: "s2".into(),
            })
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(fast.status().state, PlayerState::Idle);

        driver.shutdown().await;
        driver2.shutdown().await;
    }

    #[tokio::test]
    async fn stop_and_shutdown_do_not_block_on_pause_during_slow_load() {
        struct ContendedBackend {
            op_lock: AsyncMutex<()>,
            state: Mutex<PlaybackSnapshot>,
        }

        #[async_trait]
        impl AudioBackend for ContendedBackend {
            async fn set_status_callback(&self, _cb: StatusCallback) {}
            async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
                Ok(())
            }
            async fn load(
                &self,
                _url: &str,
                _ct: &str,
                _h: &HashMap<String, String>,
                _autoplay: bool,
                _start_time: f64,
                _metadata: SinkMetadata,
            ) -> Result<(), SinkError> {
                let _g = self.op_lock.lock().await;
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(())
            }
            async fn play(&self) -> Result<(), SinkError> {
                let _g = self.op_lock.lock().await;
                Ok(())
            }
            async fn pause(&self) -> Result<(), SinkError> {
                // Waits for `op_lock`, which `load` holds.
                let _g = self.op_lock.lock().await;
                Ok(())
            }
            async fn seek(&self, _position: f64) -> Result<(), SinkError> {
                let _g = self.op_lock.lock().await;
                Ok(())
            }
            async fn stop(&self) -> Result<(), SinkError> {
                *self.state.lock().unwrap() = PlaybackSnapshot {
                    state: PlayerState::Idle,
                    current_time: 0.0,
                    duration: None,
                    idle_reason: Some(IdleReason::Cancelled),
                };
                Ok(())
            }
            async fn shutdown(&self) {}
            fn status(&self) -> PlaybackSnapshot {
                self.state.lock().unwrap().clone()
            }
        }

        let backend = Arc::new(ContendedBackend {
            op_lock: AsyncMutex::new(()),
            state: Mutex::new(PlaybackSnapshot::default()),
        });
        let (tx, mut rx) = mpsc::channel(32);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;

        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s-race".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        let _ = rx.recv().await.unwrap();
        // Give load_task a moment to enter `load()` holding `op_lock`.
        tokio::time::sleep(Duration::from_millis(30)).await;
        driver
            .send(PlayerCommand::Pause {
                session_id: "s-race".into(),
            })
            .await;
        driver
            .send(PlayerCommand::Volume {
                session_id: "s-race".into(),
                level: 0.77,
                muted: false,
            })
            .await;
        driver
            .send(PlayerCommand::Stop {
                session_id: "s-race".into(),
            })
            .await;
        let rep = tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .expect("Stop after contended Pause during slow Load must return promptly")
            .unwrap();
        assert!(matches!(
            rep,
            PlayerReport::State {
                player_state: PlayerState::Idle,
                idle_reason: Some(IdleReason::Cancelled),
                ..
            }
        ));
        tokio::time::timeout(Duration::from_millis(500), driver.shutdown())
            .await
            .expect("shutdown must abort in-flight load cleanly");
    }

    #[tokio::test]
    async fn ctrl_command_error_stops_playing_backend_and_terminates_session() {
        struct FailingCtrlBackend {
            state: Mutex<PlaybackSnapshot>,
            stops: Mutex<u32>,
        }

        #[async_trait]
        impl AudioBackend for FailingCtrlBackend {
            async fn set_status_callback(&self, _cb: StatusCallback) {}
            async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
                Ok(())
            }
            async fn load(
                &self,
                _url: &str,
                _ct: &str,
                _h: &HashMap<String, String>,
                _autoplay: bool,
                _start_time: f64,
                _metadata: SinkMetadata,
            ) -> Result<(), SinkError> {
                *self.state.lock().unwrap() = PlaybackSnapshot {
                    state: PlayerState::Playing,
                    current_time: 1.0,
                    duration: Some(60.0),
                    idle_reason: None,
                };
                Ok(())
            }
            async fn play(&self) -> Result<(), SinkError> {
                Err("play failed".into())
            }
            async fn pause(&self) -> Result<(), SinkError> {
                Err("pause failed while playing".into())
            }
            async fn seek(&self, _position: f64) -> Result<(), SinkError> {
                Err("seek failed while playing".into())
            }
            async fn stop(&self) -> Result<(), SinkError> {
                *self.stops.lock().unwrap() += 1;
                *self.state.lock().unwrap() = PlaybackSnapshot {
                    state: PlayerState::Idle,
                    current_time: 0.0,
                    duration: None,
                    idle_reason: Some(IdleReason::Cancelled),
                };
                Ok(())
            }
            async fn shutdown(&self) {}
            fn status(&self) -> PlaybackSnapshot {
                self.state.lock().unwrap().clone()
            }
        }

        let backend = Arc::new(FailingCtrlBackend {
            state: Mutex::new(PlaybackSnapshot::default()),
            stops: Mutex::new(0),
        });
        let (tx, mut rx) = mpsc::channel(32);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;

        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s-ctrl-err".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        // Consume initial Buffering and Playing status reports.
        let _ = rx.recv().await.unwrap();
        let _ = rx.recv().await.unwrap();

        driver
            .send(PlayerCommand::Pause {
                session_id: "s-ctrl-err".into(),
            })
            .await;

        let mut saw_error = false;
        for _ in 0..4 {
            let rep = tokio::time::timeout(Duration::from_millis(500), rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let PlayerReport::Error { code, .. } = rep {
                if code == "PLAYBACK_COMMAND_FAILED" {
                    saw_error = true;
                    break;
                }
            }
        }
        assert!(saw_error);
        tokio::time::timeout(Duration::from_secs(2), async {
            while *backend.stops.lock().unwrap() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the failed command stops the output");
        assert_eq!(backend.status().state, PlayerState::Idle);
        driver.shutdown().await;
    }

    #[tokio::test]
    async fn a_stream_that_fails_to_start_is_followed_by_the_next_one() {
        let backend = DummyBackend::new(false, Duration::ZERO);
        let (tx, mut rx) = mpsc::channel(32);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
        let stream = |url: &str| PlaybackStreamPayload {
            url: url.into(),
            content_type: "audio/mpeg".into(),
            headers: HashMap::new(),
            drm: None,
        };
        let urls = ["file:///refused", "http://h/a", " ", "http://h/b"];
        driver
            .send(PlayerCommand::Load {
                session_id: "s".into(),
                load_id: 7,
                media: PlaybackMediaPayload {
                    streams: urls.map(stream).to_vec(),
                    start_time: 30.0,
                    ..Default::default()
                },
            })
            .await;
        let loads = |n: usize| {
            let backend = Arc::clone(&backend);
            async move {
                tokio::time::timeout(Duration::from_secs(3), async {
                    while backend.loads.lock().unwrap().len() < n {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the next stream is tried");
                backend.loads.lock().unwrap().clone()
            }
        };
        let failed_at = |current_time: f64| PlaybackSnapshot {
            state: PlayerState::Idle,
            current_time,
            duration: None,
            idle_reason: Some(IdleReason::Error),
        };
        let playing = |rep: &PlayerReport| {
            matches!(
                rep,
                PlayerReport::State {
                    player_state: PlayerState::Playing,
                    ..
                }
            )
        };
        // Refused by `load` itself.
        assert_eq!(loads(2).await[1], ("http://h/a".into(), true, 30.0));
        while !playing(&rx.recv().await.unwrap()) {}
        // Fails after `load` returned; a PAUSE sent meanwhile is kept.
        let pause = PlayerCommand::Pause {
            session_id: "s".into(),
        };
        driver.send(pause).await;
        while !playing(&rx.recv().await.unwrap()) {}
        backend.push_cb(failed_at(30.0));
        assert_eq!(loads(3).await[2], ("http://h/b".into(), false, 30.0));
        // The last one is reported.
        while !playing(&rx.recv().await.unwrap()) {}
        backend.push_cb(failed_at(30.0));
        loop {
            match rx.recv().await.unwrap() {
                PlayerReport::State {
                    player_state: PlayerState::Idle,
                    idle_reason,
                    load_id,
                    ..
                } => {
                    assert_eq!((idle_reason, load_id), (Some(IdleReason::Error), Some(7)));
                    break;
                }
                PlayerReport::Error { message, .. } => panic!("reported: {message}"),
                _ => {}
            }
        }
        assert_eq!(backend.loads.lock().unwrap().len(), 3);
        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_fails_later_is_reported() {
        let backend = DummyBackend::new(false, Duration::ZERO);
        let (tx, mut rx) = mpsc::channel(32);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
        let stream = PlaybackStreamPayload {
            url: "http://h/a".into(),
            content_type: "audio/mpeg".into(),
            headers: HashMap::new(),
            drm: None,
        };
        driver
            .send(PlayerCommand::Load {
                session_id: "s".into(),
                load_id: 1,
                media: PlaybackMediaPayload {
                    streams: vec![stream.clone(), stream],
                    start_time: 1800.0,
                    ..Default::default()
                },
            })
            .await;
        let is = |rep: &PlayerReport, want: PlayerState| matches!(rep, PlayerReport::State { player_state, .. } if *player_state == want);
        // The output may ignore the start position, so only the time counts.
        for _ in 0..=STARTED_TICKS {
            while !is(&rx.recv().await.unwrap(), PlayerState::Playing) {}
        }
        backend.push_cb(PlaybackSnapshot {
            state: PlayerState::Idle,
            current_time: 60.0,
            duration: None,
            idle_reason: Some(IdleReason::Error),
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !is(&rx.recv().await.unwrap(), PlayerState::Idle) {}
        })
        .await
        .expect("the failure is reported");
        assert_eq!(backend.loads.lock().unwrap().len(), 1);
        driver.shutdown().await;
    }

    #[tokio::test]
    async fn ctrl_command_queued_during_failing_load_never_invokes_backend() {
        struct DelayedFailLoadBackend {
            state: Mutex<PlaybackSnapshot>,
            ctrl_calls: Mutex<u32>,
        }

        #[async_trait]
        impl AudioBackend for DelayedFailLoadBackend {
            async fn set_status_callback(&self, _cb: StatusCallback) {}
            async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
                Ok(())
            }
            async fn load(
                &self,
                _url: &str,
                _ct: &str,
                _h: &HashMap<String, String>,
                _autoplay: bool,
                _start_time: f64,
                _metadata: SinkMetadata,
            ) -> Result<(), SinkError> {
                tokio::time::sleep(Duration::from_millis(60)).await;
                Err("boom".into())
            }
            async fn play(&self) -> Result<(), SinkError> {
                *self.ctrl_calls.lock().unwrap() += 1;
                Ok(())
            }
            async fn pause(&self) -> Result<(), SinkError> {
                *self.ctrl_calls.lock().unwrap() += 1;
                Ok(())
            }
            async fn seek(&self, _position: f64) -> Result<(), SinkError> {
                *self.ctrl_calls.lock().unwrap() += 1;
                Ok(())
            }
            async fn stop(&self) -> Result<(), SinkError> {
                *self.state.lock().unwrap() = PlaybackSnapshot {
                    state: PlayerState::Idle,
                    current_time: 0.0,
                    duration: None,
                    idle_reason: Some(IdleReason::Cancelled),
                };
                Ok(())
            }
            async fn shutdown(&self) {}
            fn status(&self) -> PlaybackSnapshot {
                self.state.lock().unwrap().clone()
            }
        }

        let backend = Arc::new(DelayedFailLoadBackend {
            state: Mutex::new(PlaybackSnapshot::default()),
            ctrl_calls: Mutex::new(0),
        });
        let (tx, mut rx) = mpsc::channel(32);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;

        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s-race-fail".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        let _ = rx.recv().await.unwrap();
        driver
            .send(PlayerCommand::Seek {
                session_id: "s-race-fail".into(),
                position: 15.0,
            })
            .await;

        let err_rep = tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(err_rep, PlayerReport::Error { .. }));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(*backend.ctrl_calls.lock().unwrap(), 0);
        driver.shutdown().await;
    }

    #[tokio::test]
    async fn seek_followed_immediately_by_play_preserves_seek() {
        struct OrderedBackend {
            events: Mutex<Vec<String>>,
            state: Mutex<PlaybackSnapshot>,
            gate_seek_pos: Mutex<Option<f64>>,
            seek_entered: Notify,
            seek_gate: Notify,
            vol_done: Notify,
        }

        #[async_trait]
        impl AudioBackend for OrderedBackend {
            async fn set_status_callback(&self, _cb: StatusCallback) {}
            async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
                self.vol_done.notify_waiters();
                Ok(())
            }
            async fn load(
                &self,
                _url: &str,
                _ct: &str,
                _h: &HashMap<String, String>,
                _autoplay: bool,
                _start_time: f64,
                _metadata: SinkMetadata,
            ) -> Result<(), SinkError> {
                *self.state.lock().unwrap() = PlaybackSnapshot {
                    state: PlayerState::Paused,
                    current_time: 0.0,
                    duration: Some(30.0),
                    idle_reason: None,
                };
                Ok(())
            }
            async fn play(&self) -> Result<(), SinkError> {
                self.events.lock().unwrap().push("play".into());
                self.state.lock().unwrap().state = PlayerState::Playing;
                Ok(())
            }
            async fn pause(&self) -> Result<(), SinkError> {
                self.events.lock().unwrap().push("pause".into());
                self.state.lock().unwrap().state = PlayerState::Paused;
                Ok(())
            }
            async fn seek(&self, position: f64) -> Result<(), SinkError> {
                let should_gate = self
                    .gate_seek_pos
                    .lock()
                    .unwrap()
                    .is_some_and(|target| (target - position).abs() < f64::EPSILON);
                if should_gate {
                    let notified = self.seek_gate.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    self.seek_entered.notify_one();
                    notified.await;
                }
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("seek:{position:.1}"));
                self.state.lock().unwrap().current_time = position;
                Ok(())
            }
            async fn stop(&self) -> Result<(), SinkError> {
                self.state.lock().unwrap().state = PlayerState::Idle;
                Ok(())
            }
            async fn shutdown(&self) {}
            fn status(&self) -> PlaybackSnapshot {
                self.state.lock().unwrap().clone()
            }
        }

        let backend = Arc::new(OrderedBackend {
            events: Mutex::new(Vec::new()),
            state: Mutex::new(PlaybackSnapshot::default()),
            gate_seek_pos: Mutex::new(Some(10.0)),
            seek_entered: Notify::new(),
            seek_gate: Notify::new(),
            vol_done: Notify::new(),
        });
        let (tx, mut rx) = mpsc::channel(64);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;

        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s-seq".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        // Wait for Buffering + Loaded(Paused).
        let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();

        // Gate Seek(10.0) in-flight so subsequent Seek(15.0/20.0/25.0) + Play all enter CtrlQueue;
        // trailing seeks coalesce into Seek(25.0) while preserving Seek->Play order.
        driver
            .send(PlayerCommand::Seek {
                session_id: "s-seq".into(),
                position: 10.0,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), backend.seek_entered.notified())
            .await
            .expect("Seek(10.0) did not enter backend");

        for pos in [15.0, 20.0, 25.0] {
            driver
                .send(PlayerCommand::Seek {
                    session_id: "s-seq".into(),
                    position: pos,
                })
                .await;
        }
        driver
            .send(PlayerCommand::Play {
                session_id: "s-seq".into(),
            })
            .await;
        let vol_fence = backend.vol_done.notified();
        tokio::pin!(vol_fence);
        vol_fence.as_mut().enable();
        driver
            .send(PlayerCommand::Volume {
                session_id: "s-seq".into(),
                level: 0.4,
                muted: false,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), vol_fence)
            .await
            .expect("volume fence failed before releasing Seek(10.0)");
        backend.seek_gate.notify_waiters();

        for _ in 0..3 {
            let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(
            *backend.events.lock().unwrap(),
            vec![
                "seek:10.0".to_string(),
                "seek:25.0".to_string(),
                "play".to_string(),
            ]
        );

        // Stop cancels pending Play while a prior Seek is in flight.
        backend.events.lock().unwrap().clear();
        *backend.gate_seek_pos.lock().unwrap() = Some(30.0);
        driver
            .send(PlayerCommand::Seek {
                session_id: "s-seq".into(),
                position: 30.0,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), backend.seek_entered.notified())
            .await
            .expect("Seek(30.0) did not enter backend");
        driver
            .send(PlayerCommand::Play {
                session_id: "s-seq".into(),
            })
            .await;
        driver
            .send(PlayerCommand::Stop {
                session_id: "s-seq".into(),
            })
            .await;
        let vol_fence = backend.vol_done.notified();
        tokio::pin!(vol_fence);
        vol_fence.as_mut().enable();
        driver
            .send(PlayerCommand::Volume {
                session_id: "s-seq".into(),
                level: 0.5,
                muted: false,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), vol_fence)
            .await
            .expect("volume fence failed after Stop");
        // A seek that was still waiting would now go on to the queued Play.
        backend.seek_gate.notify_waiters();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !backend.events.lock().unwrap().iter().any(|e| e == "play"),
            "Stop must cancel trailing queued Play: {:?}",
            *backend.events.lock().unwrap()
        );

        // Failing first queued Seek suppresses trailing Play in the same session.
        struct FailSeekBackend {
            events: Mutex<Vec<String>>,
            state: Mutex<PlaybackSnapshot>,
            seek_entered: Notify,
            seek_gate: Notify,
            vol_done: Notify,
        }
        #[async_trait]
        impl AudioBackend for FailSeekBackend {
            async fn set_status_callback(&self, _cb: StatusCallback) {}
            async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
                self.vol_done.notify_waiters();
                Ok(())
            }
            async fn load(
                &self,
                _url: &str,
                _ct: &str,
                _h: &HashMap<String, String>,
                _autoplay: bool,
                _start_time: f64,
                _metadata: SinkMetadata,
            ) -> Result<(), SinkError> {
                *self.state.lock().unwrap() = PlaybackSnapshot {
                    state: PlayerState::Paused,
                    current_time: 0.0,
                    duration: Some(30.0),
                    idle_reason: None,
                };
                Ok(())
            }
            async fn play(&self) -> Result<(), SinkError> {
                self.events.lock().unwrap().push("play".into());
                Ok(())
            }
            async fn pause(&self) -> Result<(), SinkError> {
                Ok(())
            }
            async fn seek(&self, _position: f64) -> Result<(), SinkError> {
                let notified = self.seek_gate.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                self.seek_entered.notify_one();
                notified.await;
                self.events.lock().unwrap().push("seek:err".into());
                Err("seek boom".into())
            }
            async fn stop(&self) -> Result<(), SinkError> {
                self.events.lock().unwrap().push("stop".into());
                self.state.lock().unwrap().state = PlayerState::Idle;
                Ok(())
            }
            async fn shutdown(&self) {}
            fn status(&self) -> PlaybackSnapshot {
                self.state.lock().unwrap().clone()
            }
        }

        let fail_backend = Arc::new(FailSeekBackend {
            events: Mutex::new(Vec::new()),
            state: Mutex::new(PlaybackSnapshot::default()),
            seek_entered: Notify::new(),
            seek_gate: Notify::new(),
            vol_done: Notify::new(),
        });
        let (ftx, mut frx) = mpsc::channel(32);
        let fail_driver = SinkDriver::start(Arc::clone(&fail_backend), ftx).await;
        fail_driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s-fail".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), frx.recv())
            .await
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), frx.recv())
            .await
            .unwrap()
            .unwrap();
        fail_driver
            .send(PlayerCommand::Seek {
                session_id: "s-fail".into(),
                position: 5.0,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), fail_backend.seek_entered.notified())
            .await
            .expect("FailSeekBackend::seek never entered");
        fail_driver
            .send(PlayerCommand::Play {
                session_id: "s-fail".into(),
            })
            .await;
        let fail_vol_fence = fail_backend.vol_done.notified();
        tokio::pin!(fail_vol_fence);
        fail_vol_fence.as_mut().enable();
        fail_driver
            .send(PlayerCommand::Volume {
                session_id: "s-fail".into(),
                level: 0.4,
                muted: false,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), fail_vol_fence)
            .await
            .expect("FailSeekBackend volume fence failed");
        fail_backend.seek_gate.notify_waiters();
        loop {
            match tokio::time::timeout(Duration::from_secs(2), frx.recv()).await {
                Ok(Some(PlayerReport::Error { code, .. })) if code == "PLAYBACK_COMMAND_FAILED" => {
                    break;
                }
                Ok(Some(_)) => continue,
                other => panic!("expected PLAYBACK_COMMAND_FAILED report, got {other:?}"),
            }
        }
        fail_driver.shutdown().await;
        assert_eq!(
            *fail_backend.events.lock().unwrap(),
            vec!["seek:err".to_string(), "stop".to_string()]
        );

        driver.shutdown().await;
    }

    #[tokio::test]
    async fn ctrl_queue_drops_commands_beyond_max_pending_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct BoundedBackend {
            play_pause_count: AtomicUsize,
            state: Mutex<PlaybackSnapshot>,
            seek_entered: Notify,
            seek_gate: Notify,
            vol_done: Notify,
        }
        #[async_trait]
        impl AudioBackend for BoundedBackend {
            async fn set_status_callback(&self, _cb: StatusCallback) {}
            async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
                self.vol_done.notify_waiters();
                Ok(())
            }
            async fn load(
                &self,
                _url: &str,
                _ct: &str,
                _h: &HashMap<String, String>,
                _autoplay: bool,
                _start_time: f64,
                _metadata: SinkMetadata,
            ) -> Result<(), SinkError> {
                *self.state.lock().unwrap() = PlaybackSnapshot {
                    state: PlayerState::Paused,
                    current_time: 0.0,
                    duration: Some(30.0),
                    idle_reason: None,
                };
                Ok(())
            }
            async fn play(&self) -> Result<(), SinkError> {
                self.play_pause_count.fetch_add(1, Ordering::SeqCst);
                self.state.lock().unwrap().state = PlayerState::Playing;
                Ok(())
            }
            async fn pause(&self) -> Result<(), SinkError> {
                self.play_pause_count.fetch_add(1, Ordering::SeqCst);
                self.state.lock().unwrap().state = PlayerState::Paused;
                Ok(())
            }
            async fn seek(&self, position: f64) -> Result<(), SinkError> {
                let notified = self.seek_gate.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                self.seek_entered.notify_one();
                notified.await;
                self.state.lock().unwrap().current_time = position;
                Ok(())
            }
            async fn stop(&self) -> Result<(), SinkError> {
                self.state.lock().unwrap().state = PlayerState::Idle;
                Ok(())
            }
            async fn shutdown(&self) {}
            fn status(&self) -> PlaybackSnapshot {
                self.state.lock().unwrap().clone()
            }
        }

        let backend = Arc::new(BoundedBackend {
            play_pause_count: AtomicUsize::new(0),
            state: Mutex::new(PlaybackSnapshot::default()),
            seek_entered: Notify::new(),
            seek_gate: Notify::new(),
            vol_done: Notify::new(),
        });
        let (tx, mut rx) = mpsc::channel(256);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;

        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s-cap".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        // Consume Buffering + Loaded(Paused).
        for _ in 0..2 {
            let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
        }

        // Hold ctrl_task inside Seek(1.0) while overflowing CtrlQueue past MAX_PENDING_CTRL_OPS.
        driver
            .send(PlayerCommand::Seek {
                session_id: "s-cap".into(),
                position: 1.0,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), backend.seek_entered.notified())
            .await
            .expect("initial seek never entered backend");

        for i in 0..(MAX_PENDING_CTRL_OPS + 8) {
            let cmd = if i % 2 == 0 {
                PlayerCommand::Play {
                    session_id: "s-cap".into(),
                }
            } else {
                PlayerCommand::Pause {
                    session_id: "s-cap".into(),
                }
            };
            driver.send(cmd).await;
        }
        let vol_fence = backend.vol_done.notified();
        tokio::pin!(vol_fence);
        vol_fence.as_mut().enable();
        driver
            .send(PlayerCommand::Volume {
                session_id: "s-cap".into(),
                level: 0.4,
                muted: false,
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), vol_fence)
            .await
            .expect("volume fence failed before releasing seek");
        backend.seek_gate.notify_waiters();

        // Expect 1 report for Seek(1.0) + MAX_PENDING_CTRL_OPS reports (8 overflow ops dropped).
        let mut drained = 0usize;
        while drained < MAX_PENDING_CTRL_OPS + 1 {
            match tokio::time::timeout(Duration::from_secs(3), rx.recv()).await {
                Ok(Some(PlayerReport::State { .. })) => drained += 1,
                other => {
                    panic!("unexpected report while draining capped queue ({drained}): {other:?}")
                }
            }
        }
        driver.shutdown().await;
        assert_eq!(
            backend.play_pause_count.load(Ordering::SeqCst),
            MAX_PENDING_CTRL_OPS
        );
    }

    #[tokio::test]
    async fn proxy_slot_prepare_url_proxies_even_when_allow_loopback_true() {
        use tokio::io::AsyncWriteExt;

        // Must arrive as it is, although parts look like a DASH token.
        const TARGET: &str = "/stream$Number$.m3u8?sig=a+b%2Bc&$Time$=1";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let m3u = "#EXTM3U\n#EXTINF:5,\nhttp://169.254.169.254/latest/meta-data/\n";
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let status = match buf.starts_with(format!("GET {TARGET} ").as_bytes()) {
                    true => "200 OK",
                    false => "404 Not Found",
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/vnd.apple.mpegurl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    m3u.len(),
                    m3u
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let slot = SinkProxySlot::default();
        let raw_url = format!("http://127.0.0.1:{port}{TARGET}");
        let mut hdrs = HashMap::new();
        hdrs.insert("Authorization".into(), "Bearer secret-token".into());

        let proxied_url = slot.prepare_url(&raw_url, &hdrs, true, &[]).await.unwrap();
        assert_ne!(proxied_url, raw_url);
        assert!(proxied_url.starts_with("http://127.0.0.1:") && proxied_url.contains("/p/"));

        let res = reqwest::get(&proxied_url).await.unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);

        slot.shutdown().await;
        server.abort();
    }

    /// Backend with a readable device volume that tests can change behind the
    /// driver's back, hold mid-read, or make refuse or stall writes.
    #[derive(Default)]
    struct VolumeBackend {
        volume: Mutex<(f64, bool)>,
        fixed_volume: bool,
        hold_reads: std::sync::atomic::AtomicBool,
        read_started: Notify,
        release_read: Notify,
        fail_sets: std::sync::atomic::AtomicBool,
        stall_sets: std::sync::atomic::AtomicBool,
        /// Makes `initialize_volume` wait for `release_read`, then fail.
        fail_init: std::sync::atomic::AtomicBool,
        reads: std::sync::atomic::AtomicUsize,
        sets: Mutex<Vec<(f64, bool)>>,
        state: Mutex<PlaybackSnapshot>,
    }

    impl VolumeBackend {
        fn with_volume(level: f64) -> Arc<Self> {
            let backend = Self::default();
            *backend.volume.lock().unwrap() = (level, false);
            Arc::new(backend)
        }
    }

    #[async_trait]
    impl AudioBackend for VolumeBackend {
        async fn set_status_callback(&self, _cb: StatusCallback) {}
        fn supports_volume(&self) -> bool {
            !self.fixed_volume
        }
        async fn initialize_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
            if self.fail_init.load(std::sync::atomic::Ordering::SeqCst) {
                let release = self.release_read.notified();
                self.read_started.notify_one();
                release.await;
                return Err("no answer".into());
            }
            Ok(None)
        }
        async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Snapshot first: a held read returns the level from when it
            // started, like a device response that is already in flight.
            let current = *self.volume.lock().unwrap();
            // Register before checking the flag, so a release that lands
            // between the check and the await is not missed.
            let release = self.release_read.notified();
            tokio::pin!(release);
            release.as_mut().enable();
            if self.hold_reads.load(std::sync::atomic::Ordering::SeqCst) {
                self.read_started.notify_one();
                release.await;
            }
            Ok(Some(current))
        }
        async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
            self.sets.lock().unwrap().push((level, muted));
            if self.stall_sets.load(std::sync::atomic::Ordering::SeqCst) {
                // A device that never answers.
                std::future::pending::<()>().await;
            }
            if self.fail_sets.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("device rejected volume".into());
            }
            *self.volume.lock().unwrap() = (level, muted);
            Ok(())
        }
        async fn load(
            &self,
            _url: &str,
            _ct: &str,
            _h: &HashMap<String, String>,
            _autoplay: bool,
            _start_time: f64,
            _metadata: SinkMetadata,
        ) -> Result<(), SinkError> {
            *self.state.lock().unwrap() = PlaybackSnapshot {
                state: PlayerState::Playing,
                ..PlaybackSnapshot::default()
            };
            Ok(())
        }
        async fn play(&self) -> Result<(), SinkError> {
            Ok(())
        }
        async fn pause(&self) -> Result<(), SinkError> {
            Ok(())
        }
        async fn seek(&self, _position: f64) -> Result<(), SinkError> {
            Ok(())
        }
        async fn stop(&self) -> Result<(), SinkError> {
            Ok(())
        }
        async fn shutdown(&self) {}
        fn status(&self) -> PlaybackSnapshot {
            self.state.lock().unwrap().clone()
        }
    }

    /// Collect reports for `window`, returning the volume reports and whether
    /// any error report arrived.
    async fn collect_volume_reports(
        rx: &mut mpsc::Receiver<PlayerReport>,
        window: Duration,
    ) -> (Vec<(f64, bool)>, bool) {
        let deadline = tokio::time::Instant::now() + window;
        let mut volumes = Vec::new();
        let mut errored = false;
        while let Ok(Some(report)) = tokio::time::timeout_at(deadline, rx.recv()).await {
            match report {
                PlayerReport::Volume { level, muted, .. } => volumes.push((level, muted)),
                PlayerReport::Error { .. } => errored = true,
                PlayerReport::State { .. } => {}
            }
        }
        (volumes, errored)
    }

    async fn start_connected(
        backend: &Arc<VolumeBackend>,
    ) -> (SinkDriver<VolumeBackend>, mpsc::Receiver<PlayerReport>) {
        let (tx, mut rx) = mpsc::channel(64);
        let driver = SinkDriver::start(Arc::clone(backend), tx).await;
        let initial = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("connect-time volume report arrives");
        assert!(
            matches!(
                initial,
                Some(PlayerReport::Volume {
                    session_id: None,
                    ..
                })
            ),
            "expected connect-time volume report, got {initial:?}"
        );
        (driver, rx)
    }

    async fn start_playing(
        backend: &Arc<VolumeBackend>,
    ) -> (SinkDriver<VolumeBackend>, mpsc::Receiver<PlayerReport>) {
        let (driver, rx) = start_connected(backend).await;
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        (driver, rx)
    }

    async fn wait_for_set(backend: &VolumeBackend, expected: (f64, bool)) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !backend.sets.lock().unwrap().contains(&expected) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("volume write reached the backend");
    }

    async fn send_volume(driver: &SinkDriver<VolumeBackend>, session_id: &str, level: f64) {
        driver
            .send(PlayerCommand::Volume {
                session_id: session_id.into(),
                level,
                muted: false,
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn driver_reports_starting_and_device_side_volume_changes() {
        let backend = VolumeBackend::with_volume(0.4);
        let (driver, mut rx) = start_playing(&backend).await;

        // The output's real level is reported as playback starts.
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.4, false)]);

        // Someone turns the speaker down on the device itself: the next poll
        // reports it once; unchanged polls report nothing more.
        *backend.volume.lock().unwrap() = (0.15, true);
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(4500)).await;
        assert_eq!(volumes, vec![(0.15, true)]);

        driver.shutdown().await;
    }

    fn volume_write(level: f64) -> VolumeWrite {
        VolumeWrite::new("s1".into(), level, false, 0)
    }

    /// Feed `commands` (arrival ms, level) through a batch, firing its timer
    /// on time as the worker loop does; each write takes `write_ms` on the
    /// output. Returns (write ms, level, batched).
    fn simulate_batch_with(commands: &[(u64, f64)], write_ms: u64) -> Vec<(u64, f64, u32)> {
        let start = tokio::time::Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let ms_of = |instant: tokio::time::Instant| {
            u64::try_from(instant.duration_since(start).as_millis()).unwrap()
        };
        let mut batch = VolumeBatch::default();
        let mut writes = Vec::new();
        let mut write_done: Option<u64> = None;
        let mut next = commands.iter().peekable();
        let mut now = 0;
        // Jump from event to event: a write finishing, a command, or the timer
        // (a timer already due fires at once).
        while let Some(ms) = [
            write_done,
            next.peek().map(|(ms, _)| *ms),
            batch.deadline().map(|deadline| ms_of(deadline).max(now)),
        ]
        .into_iter()
        .flatten()
        .min()
        {
            now = ms;
            let mut start_write = |batch: &mut VolumeBatch, write: Option<VolumeWrite>| {
                if let Some(write) = write {
                    writes.push((ms, write.level, write.batched));
                    batch.write_started(write, at(ms));
                    write_done = Some(ms + write_ms);
                }
            };
            // In the worker's order: a waiting command, a due timer, then a
            // finished write.
            while let Some((_, level)) = next.next_if(|(arrival, _)| *arrival == ms) {
                let write = batch.accept(volume_write(*level), at(ms));
                start_write(&mut batch, write);
            }
            let write = batch.take_due(at(ms));
            start_write(&mut batch, write);
            if write_done == Some(ms) {
                write_done = None;
                batch.write_finished(0);
            }
        }
        writes
    }

    fn simulate_batch(commands: &[(u64, f64)]) -> Vec<(u64, f64, u32)> {
        simulate_batch_with(commands, 0)
    }

    #[test]
    fn a_command_100_ms_after_the_last_is_written_at_once() {
        let writes = simulate_batch(&[(0, 0.2), (100, 0.3)]);
        assert_eq!(writes, vec![(0, 0.2, 1), (100, 0.3, 1)]);
        let writes = simulate_batch(&[(0, 0.2), (99, 0.3)]);
        assert_eq!(writes, vec![(0, 0.2, 1), (199, 0.3, 1)]);
    }

    #[test]
    fn a_slow_write_holds_the_next_level_until_it_finishes() {
        // A slider drag on a speaker that takes 700 ms per write: no write is
        // cancelled, and each next one carries the newest level.
        let commands: Vec<(u64, f64)> = (0..=24)
            .map(|i| (i * 50, f64::from(u32::try_from(i).unwrap()) / 100.0))
            .collect();
        let writes = simulate_batch_with(&commands, 700);
        assert_eq!(writes, vec![(0, 0.0, 1), (700, 0.14, 14), (1400, 0.24, 10)]);
    }

    #[test]
    fn a_command_past_the_cap_is_written_at_once() {
        // The worker was busy and the timer did not fire: the command that
        // arrives past the cap is written with everything held before it.
        let start = tokio::time::Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut batch = VolumeBatch::default();
        let first = batch.accept(volume_write(0.2), at(0)).unwrap();
        batch.write_started(first, at(0));
        batch.write_finished(0);
        assert!(batch.accept(volume_write(0.3), at(50)).is_none());
        let write = batch.accept(volume_write(0.4), at(600)).unwrap();
        assert_eq!((write.level, write.batched), (0.4, 2));
        assert!(!batch.has_pending());
    }

    #[tokio::test]
    async fn a_volume_write_superseded_before_it_starts_is_dropped() {
        let backend = VolumeBackend::with_volume(0.3);
        let (reports, _rx) = mpsc::channel(8);
        let session = Arc::new(Mutex::new(DriverSession {
            active_session_id: Some("s1".into()),
            volume_ready_session: Some("s1".into()),
            volume_gen: 2,
            ..DriverSession::default()
        }));
        let (done_tx, _done_rx) = mpsc::unbounded_channel();
        let mut writer = VolumeWriter {
            batch: VolumeBatch::default(),
            task: None,
            done_tx,
        };
        let stale = VolumeWrite::new("s1".into(), 0.6, false, 1);
        writer
            .start(
                &backend,
                &reports,
                &session,
                stale,
                tokio::time::Instant::now(),
            )
            .await;
        assert!(writer.task.is_none());
        assert!(backend.sets.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn volume_polling_waits_while_a_write_is_batched() {
        let backend = VolumeBackend::with_volume(0.3);
        let (reports, _rx) = mpsc::channel(8);
        let session = Arc::new(Mutex::new(DriverSession {
            active_session_id: Some("s1".into()),
            ..DriverSession::default()
        }));
        let mut poll = None;
        maybe_poll_volume(&backend, &reports, &session, &None, true, &mut poll);
        assert!(poll.is_none());
        maybe_poll_volume(&backend, &reports, &session, &None, false, &mut poll);
        assert!(poll.is_some());
    }

    #[test]
    fn spaced_volume_commands_are_written_at_once() {
        let writes = simulate_batch(&[(0, 0.2), (150, 0.3), (400, 0.5)]);
        assert_eq!(writes, vec![(0, 0.2, 1), (150, 0.3, 1), (400, 0.5, 1)]);
    }

    #[test]
    fn a_volume_burst_writes_the_newest_level_twice_a_second_and_on_release() {
        // A slider drag: one command every 50 ms for 1.2 s (25 commands).
        let commands: Vec<(u64, f64)> = (0..=24)
            .map(|i| (i * 50, f64::from(u32::try_from(i).unwrap()) / 100.0))
            .collect();
        let writes = simulate_batch(&commands);
        assert_eq!(
            writes,
            vec![
                // The first command is written at once...
                (0, 0.0, 1),
                // ...then the newest level at most every 500 ms...
                (500, 0.10, 10),
                (1000, 0.20, 10),
                // ...and the final level 100 ms after the drag stops.
                (1300, 0.24, 4),
            ]
        );
    }

    // Paused clock: the ten commands arrive at the same instant however slow
    // the host is, so the batch never flushes in between.
    #[tokio::test(start_paused = true)]
    async fn rapid_volume_commands_reach_the_output_as_first_and_last_level() {
        let backend = VolumeBackend::with_volume(0.3);
        let (driver, mut rx) = start_playing(&backend).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.3, false)]);

        // Ten volume-key presses in quick succession.
        for step in 1..=10 {
            send_volume(&driver, "s1", 0.3 + f64::from(step) * 0.01).await;
        }
        wait_for_set(&backend, (0.3 + 10.0 * 0.01, false)).await;

        // The output saw two writes, not ten, and the sender is told the
        // final level.
        assert_eq!(
            *backend.sets.lock().unwrap(),
            vec![(0.3 + 0.01, false), (0.3 + 10.0 * 0.01, false)]
        );
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes.last(), Some(&(0.3 + 10.0 * 0.01, false)));

        driver.shutdown().await;
    }

    /// Send two volume commands back to back: the first is written at once,
    /// the second waits in the batch.
    async fn start_volume_burst(driver: &SinkDriver<VolumeBackend>, backend: &VolumeBackend) {
        for level in [0.5, 0.6] {
            send_volume(driver, "s1", level).await;
        }
        wait_for_set(backend, (0.5, false)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_batched_volume_write_is_dropped_when_another_session_loads() {
        let backend = VolumeBackend::with_volume(0.3);
        let (driver, mut rx) = start_playing(&backend).await;
        collect_volume_reports(&mut rx, Duration::from_millis(500)).await;

        start_volume_burst(&driver, &backend).await;
        // Another sender loads before the batch is due: s1's waiting level
        // must not reach s2's output.
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s2".into(),
                media: make_media("http://192.168.1.50/b.mp3"),
            })
            .await;
        collect_volume_reports(&mut rx, Duration::from_secs(1)).await;
        assert_eq!(*backend.sets.lock().unwrap(), vec![(0.5, false)]);

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_batched_volume_write_still_applies_after_stop() {
        let backend = VolumeBackend::with_volume(0.3);
        let (driver, mut rx) = start_playing(&backend).await;
        collect_volume_reports(&mut rx, Duration::from_millis(500)).await;

        start_volume_burst(&driver, &backend).await;
        // The sender already shows 0.6; a STOP does not undo that, just as a
        // volume command sent after the STOP would still apply.
        driver
            .send(PlayerCommand::Stop {
                session_id: "s1".into(),
            })
            .await;
        wait_for_set(&backend, (0.6, false)).await;
        assert_eq!(
            *backend.sets.lock().unwrap(),
            vec![(0.5, false), (0.6, false)]
        );

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_batched_volume_write_applies_when_the_same_session_loads_after_stop() {
        let backend = VolumeBackend::with_volume(0.3);
        let (driver, mut rx) = start_playing(&backend).await;
        collect_volume_reports(&mut rx, Duration::from_millis(500)).await;

        start_volume_burst(&driver, &backend).await;
        // Let 0.5's read-back finish, still well inside the 100 ms window.
        tokio::time::sleep(Duration::from_millis(10)).await;
        // Stop, then play again; the LOAD's read of the output level hangs
        // until the batch would have been due.
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        driver
            .send(PlayerCommand::Stop {
                session_id: "s1".into(),
            })
            .await;
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("the LOAD reads the output level");
        tokio::time::sleep(Duration::from_millis(200)).await;
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        backend.release_read.notify_waiters();

        // The LOAD applies the 0.6 the sender shows once its read is done.
        wait_for_set(&backend, (0.6, false)).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_secs(1)).await;
        assert_eq!(volumes.last(), Some(&(0.6, false)));

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_volume_write_holds_newer_levels_for_at_most_the_write_timeout() {
        let backend = VolumeBackend::with_volume(0.3);
        let (driver, mut rx) = start_playing(&backend).await;
        collect_volume_reports(&mut rx, Duration::from_millis(500)).await;

        // The speaker stops answering volume writes.
        backend
            .stall_sets
            .store(true, std::sync::atomic::Ordering::SeqCst);
        send_volume(&driver, "s1", 0.5).await;
        wait_for_set(&backend, (0.5, false)).await;
        send_volume(&driver, "s1", 0.6).await;
        let reads = backend.reads.load(std::sync::atomic::Ordering::SeqCst);

        // While the write hangs, the newer level waits and no poll reads
        // the output.
        tokio::time::sleep(VOLUME_WRITE_TIMEOUT - Duration::from_secs(1)).await;
        assert_eq!(*backend.sets.lock().unwrap(), vec![(0.5, false)]);
        assert_eq!(
            backend.reads.load(std::sync::atomic::Ordering::SeqCst),
            reads
        );

        // Once the write times out, the newest level goes out.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            *backend.sets.lock().unwrap(),
            vec![(0.5, false), (0.6, false)]
        );

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_volume_drag_moves_the_output_every_half_second() {
        let backend = VolumeBackend::with_volume(0.3);
        let (driver, mut rx) = start_playing(&backend).await;
        collect_volume_reports(&mut rx, Duration::from_millis(500)).await;

        // One command every 50 ms for 700 ms.
        for step in 0..=14 {
            send_volume(&driver, "s1", 0.4 + f64::from(step) * 0.01).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        wait_for_set(&backend, (0.4 + 14.0 * 0.01, false)).await;
        let sets = backend.sets.lock().unwrap().clone();
        assert_eq!(sets.len(), 3, "{sets:?}");
        assert_eq!(sets[0], (0.4, false));
        // The mid-drag write carries a level from around the 500 ms mark.
        assert!((0.49..=0.51).contains(&sets[1].0), "{sets:?}");

        driver.shutdown().await;
    }

    #[tokio::test]
    async fn a_session_that_loads_again_keeps_volume_control() {
        let backend = VolumeBackend::with_volume(0.3);
        let (driver, mut rx) = start_playing(&backend).await;
        collect_volume_reports(&mut rx, Duration::from_millis(500)).await;

        // s2 loads and its volume step hangs on the read; s1 loads again
        // before that read finishes.
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s2".into(),
                media: make_media("http://192.168.1.50/b.mp3"),
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("s2's LOAD reads the output level");
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        backend.release_read.notify_waiters();
        collect_volume_reports(&mut rx, Duration::from_millis(500)).await;

        // s1's volume commands reach the output again.
        send_volume(&driver, "s1", 0.7).await;
        wait_for_set(&backend, (0.7, false)).await;

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn stale_volume_read_does_not_bounce_commanded_level() {
        let backend = VolumeBackend::with_volume(0.4);
        let (driver, mut rx) = start_playing(&backend).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.4, false)]);

        // A poll starts and reads 0.4; before its answer lands the sender
        // commands 0.8, which reaches the device.
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(4), backend.read_started.notified())
            .await
            .expect("driver polls the device volume");
        send_volume(&driver, "s1", 0.8).await;
        wait_for_set(&backend, (0.8, false)).await;
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        backend.release_read.notify_waiters();

        // The stale 0.4 is never reported, so the sender's slider does not
        // bounce back; the driver only confirms the commanded level once.
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(4500)).await;
        assert_eq!(volumes, vec![(0.8, false)]);

        driver.shutdown().await;
    }

    #[tokio::test]
    async fn a_volume_set_during_a_stopped_load_is_applied_by_the_next_load() {
        volume_set_during_a_stopped_load(None).await;
    }

    #[tokio::test]
    async fn a_volume_set_after_the_stop_replaces_the_one_set_before_it() {
        volume_set_during_a_stopped_load(Some(0.4)).await;
    }

    async fn volume_set_during_a_stopped_load(set_after_stop: Option<f64>) {
        let backend = VolumeBackend::with_volume(0.2);
        let (driver, mut rx) = start_connected(&backend).await;
        let load = |load_id| PlayerCommand::Load {
            load_id,
            session_id: "s1".into(),
            media: make_media("http://192.168.1.50/a.mp3"),
        };
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        driver.send(load(1)).await;
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("LOAD reads the starting volume");
        send_volume(&driver, "s1", 0.6).await;
        driver
            .send(PlayerCommand::Stop {
                session_id: "s1".into(),
            })
            .await;
        // Every report names the load it is about.
        loop {
            if let PlayerReport::State {
                player_state,
                load_id,
                ..
            } = rx.recv().await.unwrap()
            {
                assert_eq!(load_id, Some(1));
                if player_state == PlayerState::Idle {
                    break;
                }
            }
        }
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);

        if let Some(level) = set_after_stop {
            send_volume(&driver, "s1", level).await;
        }
        driver.send(load(2)).await;
        wait_for_set(&backend, (set_after_stop.unwrap_or(0.6), false)).await;
        assert_eq!(backend.sets.lock().unwrap().len(), 1);
        assert!(matches!(
            rx.recv().await.unwrap(),
            PlayerReport::State {
                load_id: Some(2),
                ..
            }
        ));

        driver.shutdown().await;
    }

    #[tokio::test]
    async fn volume_set_during_starting_level_read_is_applied_after_it() {
        let backend = VolumeBackend::with_volume(0.2);
        let (driver, mut rx) = start_connected(&backend).await;
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("LOAD reads the starting volume");

        // The sender drags its slider while the speaker's real level (0.2)
        // is still being read: only the latest level counts.
        for level in [0.5, 0.6] {
            send_volume(&driver, "s1", level).await;
        }
        // Let the driver handle the commands while the read is still held.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(backend.sets.lock().unwrap().is_empty());
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        backend.release_read.notify_waiters();

        // The slider level reaches the speaker once the read is done, and the
        // sender is told that level, not the speaker's old one.
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.6, false)]);
        assert_eq!(*backend.sets.lock().unwrap(), vec![(0.6, false)]);

        // Later commands still reach the device.
        send_volume(&driver, "s1", 0.15).await;
        wait_for_set(&backend, (0.15, false)).await;

        driver.shutdown().await;
    }

    #[tokio::test]
    async fn reload_during_starting_volume_read_keeps_volume_control() {
        let backend = VolumeBackend::with_volume(0.2);
        let (driver, mut rx) = start_connected(&backend).await;
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("first LOAD reads the starting volume");

        // The user picks another track before the first read answers.
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/b.mp3"),
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("second LOAD reads the starting volume again");
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        backend.release_read.notify_waiters();
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.2, false)]);

        send_volume(&driver, "s1", 0.15).await;
        wait_for_set(&backend, (0.15, false)).await;

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn volume_command_is_confirmed_right_after_the_write() {
        let backend = VolumeBackend::with_volume(0.4);
        let (driver, mut rx) = start_playing(&backend).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.4, false)]);

        // The confirmation does not wait for the 2 s poll: a slow poll cycle
        // would let the receiver's settle window end first.
        send_volume(&driver, "s1", 0.8).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(300)).await;
        assert_eq!(volumes, vec![(0.8, false)]);

        driver.shutdown().await;
    }

    #[tokio::test]
    async fn same_session_reload_reports_the_output_level_again() {
        let backend = VolumeBackend::with_volume(0.4);
        let (driver, mut rx) = start_playing(&backend).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.4, false)]);

        // The receiver may have moved its level while nothing was loaded; a
        // new LOAD in the same session re-reports the real one.
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/b.mp3"),
            })
            .await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(4500)).await;
        assert_eq!(volumes, vec![(0.4, false)]);

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn volume_commands_are_confirmed_once_then_polls_stay_quiet() {
        let backend = VolumeBackend::with_volume(0.4);
        let (driver, mut rx) = start_playing(&backend).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.4, false)]);

        // The hub may handle the 0.4 report after these commands and show 0.4
        // again. Two quick commands (key repeat) must still end with the
        // driver confirming the level the device really has.
        for level in [0.8, 0.6] {
            send_volume(&driver, "s1", level).await;
        }
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(4500)).await;
        assert_eq!(volumes.last(), Some(&(0.6, false)), "reports: {volumes:?}");
        assert!(!volumes.contains(&(0.4, false)), "reports: {volumes:?}");

        // Once confirmed, unchanged polls report nothing.
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(4500)).await;
        assert_eq!(volumes, Vec::<(f64, bool)>::new());

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn failed_volume_write_keeps_playing_and_reports_real_level() {
        let backend = VolumeBackend::with_volume(0.4);
        let (driver, mut rx) = start_playing(&backend).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.4, false)]);

        backend
            .fail_sets
            .store(true, std::sync::atomic::Ordering::SeqCst);
        send_volume(&driver, "s1", 0.9).await;
        wait_for_set(&backend, (0.9, false)).await;

        // No error report (the hub would idle the session); the driver
        // reports the level the device kept.
        let (volumes, errored) = collect_volume_reports(&mut rx, Duration::from_millis(4500)).await;
        assert!(!errored);
        assert_eq!(volumes, vec![(0.4, false)]);
        assert_eq!(backend.status().state, PlayerState::Playing);

        driver.shutdown().await;
    }

    #[tokio::test]
    async fn driver_reports_initial_volume_at_connect_without_load() {
        let backend = VolumeBackend::with_volume(0.25);
        *backend.volume.lock().unwrap() = (0.25, true);
        let (tx, mut rx) = mpsc::channel(16);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;

        let report = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("initial volume report arrives")
            .expect("report channel open");
        assert_eq!(
            report,
            PlayerReport::Volume {
                session_id: None,
                level: 0.25,
                muted: true,
            }
        );
        driver.shutdown().await;

        // A fixed-volume backend is not read; it reports full volume, and
        // again after each command it cannot apply.
        let fixed = Arc::new(VolumeBackend {
            fixed_volume: true,
            ..VolumeBackend::default()
        });
        let (tx, mut rx) = mpsc::channel(16);
        let driver = SinkDriver::start(Arc::clone(&fixed), tx).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(200)).await;
        assert_eq!(volumes, vec![FIXED_VOLUME]);
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(200)).await;
        assert_eq!(volumes, vec![FIXED_VOLUME]);
        send_volume(&driver, "s1", 0.1).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(200)).await;
        assert_eq!(volumes, vec![FIXED_VOLUME]);
        assert!(fixed.sets.lock().unwrap().is_empty());
        assert_eq!(fixed.reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        driver.shutdown().await;
    }

    #[tokio::test]
    async fn slow_connect_volume_read_does_not_block_start_or_race_load() {
        let backend = VolumeBackend::with_volume(0.2);
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (tx, mut rx) = mpsc::channel(32);

        // Start returns without waiting for the connect-time volume read.
        let driver = tokio::time::timeout(
            Duration::from_millis(200),
            SinkDriver::start(Arc::clone(&backend), tx),
        )
        .await
        .expect("SinkDriver::start does not block on read_volume");
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("connect-time read starts in the background");

        // The speaker volume changes and a LOAD arrives while the connect-time
        // read is still held: the connect read is aborted (without ever being
        // released) and only the session read reports the new level.
        *backend.volume.lock().unwrap() = (0.65, false);
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;

        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        let mut reports = Vec::new();
        while let Ok(Some(report)) = tokio::time::timeout_at(deadline, rx.recv()).await {
            if let PlayerReport::Volume {
                session_id,
                level,
                muted,
            } = report
            {
                reports.push((session_id, level, muted));
            }
        }
        assert_eq!(reports, vec![(Some("s1".to_string()), 0.65, false)]);

        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_volume_command_after_the_track_ended_is_confirmed() {
        let backend = VolumeBackend::with_volume(0.4);
        let (driver, mut rx) = start_playing(&backend).await;
        collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        *backend.state.lock().unwrap() = PlaybackSnapshot {
            idle_reason: Some(IdleReason::Finished),
            ..PlaybackSnapshot::default()
        };
        collect_volume_reports(&mut rx, Duration::from_secs(3)).await;

        // The device refuses the level; the sender must learn it stayed at 0.4.
        backend
            .fail_sets
            .store(true, std::sync::atomic::Ordering::SeqCst);
        send_volume(&driver, "s1", 0.6).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_secs(1)).await;
        assert_eq!(volumes, vec![(0.4, false)]);
        driver.shutdown().await;
    }

    /// Fails its first `failing_stops` stops, and every load with `fail_load` if
    /// it is set. A seek restarts the output even after the track ended.
    #[derive(Default)]
    struct StopBackend {
        failing_stops: usize,
        fail_load: Option<SinkError>,
        loads: std::sync::atomic::AtomicUsize,
        stop_delay: Duration,
        seek_gate: Notify,
        fail_seek: bool,
        stops: std::sync::atomic::AtomicUsize,
        playing: std::sync::atomic::AtomicBool,
        cb: Mutex<Option<StatusCallback>>,
    }

    impl StopBackend {
        fn stops(&self) -> usize {
            self.stops.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn set_playing(&self, playing: bool) {
            self.playing
                .store(playing, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl AudioBackend for StopBackend {
        async fn set_status_callback(&self, cb: StatusCallback) {
            *self.cb.lock().unwrap() = Some(cb);
        }
        async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
            Ok(())
        }
        async fn load(
            &self,
            _url: &str,
            _ct: &str,
            _h: &HashMap<String, String>,
            _autoplay: bool,
            _start_time: f64,
            _metadata: SinkMetadata,
        ) -> Result<(), SinkError> {
            self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(err) = &self.fail_load {
                return Err(err.clone());
            }
            self.set_playing(true);
            Ok(())
        }
        async fn play(&self) -> Result<(), SinkError> {
            Ok(())
        }
        async fn pause(&self) -> Result<(), SinkError> {
            Ok(())
        }
        async fn seek(&self, _position: f64) -> Result<(), SinkError> {
            self.seek_gate.notified().await;
            if self.fail_seek {
                return Err("reload failed".into());
            }
            self.set_playing(true);
            Ok(())
        }
        async fn stop(&self) -> Result<(), SinkError> {
            tokio::time::sleep(self.stop_delay).await;
            let attempt = self.stops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if attempt < self.failing_stops {
                return Err("speaker did not answer".into());
            }
            self.set_playing(false);
            Ok(())
        }
        async fn shutdown(&self) {}
        fn status(&self) -> PlaybackSnapshot {
            let playing = self.playing.load(std::sync::atomic::Ordering::SeqCst);
            PlaybackSnapshot {
                state: if playing {
                    PlayerState::Playing
                } else {
                    PlayerState::Idle
                },
                ..PlaybackSnapshot::default()
            }
        }
    }

    async fn load_s1<B: AudioBackend>(driver: &SinkDriver<B>) {
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media: make_media("http://192.168.1.50/a.mp3"),
            })
            .await;
    }

    async fn wait_for_state(rx: &mut mpsc::Receiver<PlayerReport>, wanted: PlayerState) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(report) = rx.recv().await {
                if matches!(report, PlayerReport::State { player_state, .. } if player_state == wanted)
                {
                    return;
                }
            }
            panic!("reports closed");
        })
        .await
        .expect("state reported");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_stop_is_retried_until_the_output_stops() {
        let backend = Arc::new(StopBackend {
            failing_stops: 2,
            ..StopBackend::default()
        });
        let (tx, mut rx) = mpsc::channel(64);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
        load_s1(&driver).await;
        wait_for_state(&mut rx, PlayerState::Playing).await;
        driver
            .send(PlayerCommand::Stop {
                session_id: "s1".into(),
            })
            .await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(backend.status().state, PlayerState::Idle);
        assert_eq!(backend.stops(), 3);
        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_load_is_reported_before_the_output_is_stopped() {
        let backend = Arc::new(StopBackend {
            fail_load: Some("load failed".into()),
            stop_delay: Duration::from_secs(5),
            ..StopBackend::default()
        });
        let (tx, mut rx) = mpsc::channel(64);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
        load_s1(&driver).await;
        let (_, errored) = collect_volume_reports(&mut rx, Duration::from_secs(1)).await;
        assert!(errored, "the error waited for the stop");
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(backend.stops(), 1);
        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_seek_that_restarts_an_ended_track_is_stopped() {
        let backend = Arc::new(StopBackend::default());
        let (tx, mut rx) = mpsc::channel(64);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
        load_s1(&driver).await;
        wait_for_state(&mut rx, PlayerState::Playing).await;
        driver
            .send(PlayerCommand::Seek {
                session_id: "s1".into(),
                position: 1.0,
            })
            .await;
        // The track ends while the seek is under way.
        backend.set_playing(false);
        wait_for_state(&mut rx, PlayerState::Idle).await;
        backend.seek_gate.notify_one();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(backend.status().state, PlayerState::Idle);
        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_seek_whose_end_was_already_reported_still_stops_the_output() {
        let backend = Arc::new(StopBackend {
            fail_seek: true,
            ..StopBackend::default()
        });
        let (tx, mut rx) = mpsc::channel(64);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
        load_s1(&driver).await;
        wait_for_state(&mut rx, PlayerState::Playing).await;
        driver
            .send(PlayerCommand::Seek {
                session_id: "s1".into(),
                position: 1.0,
            })
            .await;
        backend.set_playing(false);
        wait_for_state(&mut rx, PlayerState::Idle).await;
        assert_eq!(backend.stops(), 0);
        backend.seek_gate.notify_one();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(backend.stops(), 1);
        driver.shutdown().await;
    }

    #[tokio::test]
    async fn a_volume_being_written_by_a_replaced_load_is_applied_by_the_next_one() {
        let backend = VolumeBackend::with_volume(0.2);
        let (driver, mut rx) = start_connected(&backend).await;
        let load = |load_id| PlayerCommand::Load {
            load_id,
            session_id: "s1".into(),
            media: make_media("http://192.168.1.50/a.mp3"),
        };
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        backend
            .stall_sets
            .store(true, std::sync::atomic::Ordering::SeqCst);
        driver.send(load(1)).await;
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("LOAD reads the starting volume");
        send_volume(&driver, "s1", 0.6).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        backend.release_read.notify_waiters();
        wait_for_set(&backend, (0.6, false)).await;

        // The write is still under way when the next track is picked.
        backend
            .stall_sets
            .store(false, std::sync::atomic::Ordering::SeqCst);
        driver.send(load(2)).await;
        let (volumes, _) = collect_volume_reports(&mut rx, Duration::from_millis(500)).await;
        assert_eq!(volumes, vec![(0.6, false)]);
        assert_eq!(*backend.volume.lock().unwrap(), (0.6, false));
        driver.shutdown().await;
    }

    #[test]
    fn metadata_takes_the_artist_and_album_of_the_track() {
        let mut media = make_media("http://192.168.1.50/a.mp3");
        media.subtitle = Some("Subtitle".into());
        assert_eq!(SinkMetadata::from_payload(&media).artist, "Subtitle");
        media.artist = Some("Artist".into());
        media.album_name = Some("Album".into());
        let metadata = SinkMetadata::from_payload(&media);
        assert_eq!((&*metadata.artist, &*metadata.album), ("Artist", "Album"));
    }

    #[tokio::test]
    async fn a_volume_set_during_a_failed_load_is_applied_by_the_next_one() {
        let backend = VolumeBackend::with_volume(0.2);
        let (driver, mut rx) = start_connected(&backend).await;
        let load = |load_id| PlayerCommand::Load {
            load_id,
            session_id: "s1".into(),
            media: make_media("http://192.168.1.50/a.mp3"),
        };
        backend
            .fail_init
            .store(true, std::sync::atomic::Ordering::SeqCst);
        driver.send(load(1)).await;
        tokio::time::timeout(Duration::from_secs(2), backend.read_started.notified())
            .await
            .expect("LOAD initializes the volume");
        send_volume(&driver, "s1", 0.6).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        backend
            .fail_init
            .store(false, std::sync::atomic::Ordering::SeqCst);
        backend.release_read.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !matches!(
                rx.recv().await,
                Some(PlayerReport::Error { code, .. }) if code == "VOLUME_INIT_FAILED"
            ) {}
        })
        .await
        .expect("the LOAD fails");

        send_volume(&driver, "s1", 0.5).await;
        driver.send(load(2)).await;
        wait_for_set(&backend, (0.5, false)).await;
        driver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_output_that_cannot_play_is_not_given_the_next_stream() {
        for (err, loads) in [
            (SinkError::OutputUnavailable("no player".into()), 1),
            (SinkError::Failed("bad stream".into()), 2),
        ] {
            let backend = Arc::new(StopBackend {
                fail_load: Some(err.clone()),
                ..StopBackend::default()
            });
            let (tx, mut rx) = mpsc::channel(64);
            let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
            let mut media = make_media("http://192.168.1.50/a.mp3");
            media.streams.push(media.streams[0].clone());
            driver
                .send(PlayerCommand::Load {
                    load_id: 1,
                    session_id: "s1".into(),
                    media,
                })
                .await;
            let (_, errored) = collect_volume_reports(&mut rx, Duration::from_secs(1)).await;
            assert!(errored);
            let tried = backend.loads.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(tried, loads, "{err:?}");
            driver.shutdown().await;
        }
    }

    #[tokio::test]
    async fn a_load_without_a_playable_stream_is_an_error() {
        for url in [None, Some(" ")] {
            let backend = Arc::new(StopBackend::default());
            let (tx, mut rx) = mpsc::channel(64);
            let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
            let mut media = make_media(url.unwrap_or_default());
            media.streams.truncate(url.iter().len());
            driver
                .send(PlayerCommand::Load {
                    load_id: 1,
                    session_id: "s1".into(),
                    media,
                })
                .await;
            tokio::time::timeout(Duration::from_secs(2), async {
                while !matches!(
                    rx.recv().await.unwrap(),
                    PlayerReport::Error { code, .. } if code == "LOAD_ERROR"
                ) {}
            })
            .await
            .expect("the LOAD is refused");
            driver.shutdown().await;
        }
    }

    #[tokio::test]
    async fn the_next_stream_starts_paused_after_a_pause_in_the_player_itself() {
        let backend = DummyBackend::new(false, Duration::ZERO);
        let (tx, mut rx) = mpsc::channel(32);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
        let mut media = make_media("http://192.168.1.50/a.mp3");
        media.streams.push(media.streams[0].clone());
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media,
            })
            .await;
        wait_for_state(&mut rx, PlayerState::Playing).await;
        backend.push_cb(PlaybackSnapshot {
            state: PlayerState::Paused,
            ..PlaybackSnapshot::default()
        });
        wait_for_state(&mut rx, PlayerState::Paused).await;
        backend.push_cb(PlaybackSnapshot {
            idle_reason: Some(IdleReason::Error),
            ..PlaybackSnapshot::default()
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while backend.loads.lock().unwrap().len() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the next stream is tried");
        assert!(!backend.loads.lock().unwrap()[1].1);
        driver.shutdown().await;
    }

    #[tokio::test]
    async fn a_state_that_waited_for_the_receiver_is_not_reported_after_the_end() {
        let backend = Arc::new(StopBackend::default());
        backend.set_playing(true);
        let (tx, mut rx) = mpsc::channel(1);
        let session = Arc::new(Mutex::new(DriverSession {
            active_session_id: Some("s1".into()),
            ..DriverSession::default()
        }));
        emit_error(&tx, "s1", None, "BUSY", "fills the channel").await;
        let report = report_backend_status(&backend, &tx, "s1", 0, &session);
        tokio::pin!(report);
        let waiting = tokio::time::timeout(Duration::from_millis(50), report.as_mut());
        assert!(waiting.await.is_err());
        // Meanwhile the worker sees the track end.
        session.lock().unwrap().active_session_id = None;
        rx.recv().await.unwrap();
        report.await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_volume_drag_holds_up_the_start_for_one_write_only() {
        let backend = VolumeBackend::with_volume(0.2);
        backend
            .hold_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (tx, _rx) = mpsc::channel(8);
        let session = Arc::new(Mutex::new(DriverSession {
            active_session_id: Some("s1".into()),
            pending_volume: Some((0.5, false)),
            ..DriverSession::default()
        }));
        let settle = settle_volume(&backend, &tx, &session, "s1", 0, 1);
        tokio::pin!(settle);
        let waiting = tokio::time::timeout(Duration::from_millis(50), settle.as_mut());
        assert!(waiting.await.is_err());
        // The slider moves on while 0.5 is read back.
        {
            let mut guard = session.lock().unwrap();
            guard.volume_ready_session = None;
            guard.volume_gen += 1;
            guard.pending_volume = Some((0.6, false));
        }
        backend
            .hold_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        backend.release_read.notify_waiters();
        settle.await;
        assert_eq!(*backend.sets.lock().unwrap(), [(0.5, false)]);
        assert!(!session.lock().unwrap().volume_ready_for("s1"));

        settle_volume(&backend, &tx, &session, "s1", 0, u32::MAX).await;
        assert_eq!(*backend.sets.lock().unwrap(), [(0.5, false), (0.6, false)]);
        assert!(session.lock().unwrap().volume_ready_for("s1"));
    }

    #[tokio::test]
    async fn an_aborted_worker_leaves_no_task_behind() {
        let held = Arc::new(());
        let in_task = Arc::clone(&held);
        let (reports, _rx) = mpsc::channel(1);
        let worker = WorkerState {
            backend: DummyBackend::new(false, Duration::ZERO),
            reports,
            session: Arc::default(),
            ctrl_queue: Arc::default(),
            load_task: Some(tokio::spawn(async move {
                std::future::pending::<()>().await;
                drop(in_task);
            })),
            ctrl_task: None,
            vol_poll_task: None,
            volume: VolumeWriter {
                batch: VolumeBatch::default(),
                task: None,
                done_tx: mpsc::unbounded_channel().0,
            },
        };
        drop(worker);
        tokio::time::timeout(Duration::from_secs(2), async {
            while Arc::strong_count(&held) > 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the load task is aborted");
    }

    #[test]
    fn a_clean_end_in_the_last_second_or_past_half_of_the_rest_is_not_early() {
        for (position, start, duration, early) in [
            (0.0, 0.0, Some(1.0), false),
            (0.0, 0.0, Some(1.1), true),
            (99.0, 98.0, Some(100.0), false),
            (49.0, 0.0, Some(100.0), true),
            (50.0, 0.0, Some(100.0), false),
            (74.0, 50.0, Some(100.0), true),
            (75.0, 50.0, Some(100.0), false),
            (0.0, 0.0, None, false),
        ] {
            let got = ended_early(position, start, duration);
            assert_eq!(got, early, "{position} {start} {duration:?}");
        }
    }

    /// An output still opening its stream: a PLAY makes it `BUFFERING`.
    struct OpeningBackend(Arc<DummyBackend>);

    #[async_trait]
    impl AudioBackend for OpeningBackend {
        async fn set_status_callback(&self, cb: StatusCallback) {
            self.0.set_status_callback(cb).await;
        }
        fn supports_volume(&self) -> bool {
            false
        }
        async fn set_volume(&self, _level: f64, _muted: bool) -> Result<(), SinkError> {
            Ok(())
        }
        async fn load(
            &self,
            url: &str,
            ct: &str,
            headers: &HashMap<String, String>,
            autoplay: bool,
            start_time: f64,
            metadata: SinkMetadata,
        ) -> Result<(), SinkError> {
            self.0
                .load(url, ct, headers, autoplay, start_time, metadata)
                .await
        }
        async fn play(&self) -> Result<(), SinkError> {
            self.0.push_cb(PlaybackSnapshot {
                state: PlayerState::Buffering,
                ..PlaybackSnapshot::default()
            });
            Ok(())
        }
        async fn pause(&self) -> Result<(), SinkError> {
            self.0.push_cb(PlaybackSnapshot {
                state: PlayerState::Paused,
                ..PlaybackSnapshot::default()
            });
            Ok(())
        }
        async fn seek(&self, _position: f64) -> Result<(), SinkError> {
            Ok(())
        }
        async fn stop(&self) -> Result<(), SinkError> {
            Ok(())
        }
        async fn shutdown(&self) {}
        fn status(&self) -> PlaybackSnapshot {
            self.0.status()
        }
    }

    #[tokio::test]
    async fn the_next_stream_follows_the_last_command_sent_during_the_load() {
        for (commands, autoplay) in [([false, true], true), ([true, false], false)] {
            let dummy = DummyBackend::new(false, Duration::from_millis(100));
            let backend = Arc::new(OpeningBackend(Arc::clone(&dummy)));
            let (tx, mut rx) = mpsc::channel(32);
            let driver = SinkDriver::start(backend, tx).await;
            let mut media = make_media("http://192.168.1.50/a.mp3");
            media.streams.push(media.streams[0].clone());
            let session_id = String::from("s1");
            driver
                .send(PlayerCommand::Load {
                    load_id: 1,
                    session_id: session_id.clone(),
                    media,
                })
                .await;
            for play in commands {
                let session_id = session_id.clone();
                let command = if play {
                    PlayerCommand::Play { session_id }
                } else {
                    PlayerCommand::Pause { session_id }
                };
                driver.send(command).await;
            }
            let last = if autoplay {
                [PlayerState::Paused, PlayerState::Buffering]
            } else {
                [PlayerState::Buffering, PlayerState::Paused]
            };
            for state in last {
                wait_for_state(&mut rx, state).await;
            }
            dummy.push_cb(PlaybackSnapshot {
                idle_reason: Some(IdleReason::Error),
                ..PlaybackSnapshot::default()
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                while dummy.loads.lock().unwrap().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the next stream is tried");
            assert_eq!(dummy.loads.lock().unwrap()[1].1, autoplay);
            driver.shutdown().await;
        }
    }

    #[tokio::test]
    async fn the_volume_is_not_polled_while_a_load_still_has_a_level_to_write() {
        let backend = VolumeBackend::with_volume(0.2);
        let (tx, _rx) = mpsc::channel(8);
        for (pending_volume, polls) in [(Some((0.6, false)), false), (None, true)] {
            let session = Arc::new(Mutex::new(DriverSession {
                active_session_id: Some("s1".into()),
                pending_volume,
                ..DriverSession::default()
            }));
            let mut poll = None;
            maybe_poll_volume(&backend, &tx, &session, &None, false, &mut poll);
            assert_eq!(poll.is_some(), polls);
        }
    }

    #[tokio::test]
    async fn the_next_stream_stays_paused_when_a_paused_output_reports_buffering() {
        let backend = DummyBackend::new(false, Duration::ZERO);
        let (tx, mut rx) = mpsc::channel(32);
        let driver = SinkDriver::start(Arc::clone(&backend), tx).await;
        let mut media = make_media("http://192.168.1.50/a.mp3");
        media.autoplay = false;
        media.streams.push(media.streams[0].clone());
        driver
            .send(PlayerCommand::Load {
                load_id: 1,
                session_id: "s1".into(),
                media,
            })
            .await;
        // The driver reports the backend's state once `load` has returned.
        wait_for_state(&mut rx, PlayerState::Playing).await;
        backend.push_cb(PlaybackSnapshot {
            state: PlayerState::Buffering,
            ..PlaybackSnapshot::default()
        });
        wait_for_state(&mut rx, PlayerState::Buffering).await;
        backend.push_cb(PlaybackSnapshot {
            idle_reason: Some(IdleReason::Error),
            ..PlaybackSnapshot::default()
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while backend.loads.lock().unwrap().len() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the next stream is tried");
        assert!(!backend.loads.lock().unwrap()[1].1);
        driver.shutdown().await;
    }

    #[test]
    fn bounded_line_buffer_truncating_and_dropping_modes() {
        let mut trunc = BoundedLineBuffer::truncating(4);
        let mut lines = Vec::new();
        trunc.push_chunk(b"ab", true, |l| lines.push(l.to_vec()));
        trunc.push_chunk(b"cd\nabcdef\n", true, |l| lines.push(l.to_vec()));
        trunc.push_chunk(b"ignored\n", false, |l| lines.push(l.to_vec()));
        trunc.push_chunk(b"tail", true, |l| lines.push(l.to_vec()));
        trunc.finish(|l| lines.push(l.to_vec()));
        assert_eq!(
            lines,
            vec![b"abcd".to_vec(), b"abcd".to_vec(), b"tail".to_vec()]
        );

        let mut drop_buf = BoundedLineBuffer::dropping(4);
        let mut dropped_lines = Vec::new();
        drop_buf.push_chunk(b"abcd\nabcde\n", true, |l| dropped_lines.push(l.to_vec()));
        drop_buf.push_chunk(b"wxy", true, |l| dropped_lines.push(l.to_vec()));
        drop_buf.push_chunk(b"z", true, |l| dropped_lines.push(l.to_vec()));
        drop_buf.finish(|l| dropped_lines.push(l.to_vec()));
        assert_eq!(dropped_lines, vec![b"abcd".to_vec(), b"wxyz".to_vec()]);

        let mut drop_eof = BoundedLineBuffer::dropping(4);
        let mut eof_lines = Vec::new();
        drop_eof.push_chunk(b"12345", true, |l| eof_lines.push(l.to_vec()));
        drop_eof.finish(|l| eof_lines.push(l.to_vec()));
        assert!(eof_lines.is_empty());
    }
}

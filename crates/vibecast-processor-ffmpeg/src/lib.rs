//! Pluggable FFmpeg media-processing stage for audio sinks.
//!
//! Resolves inline DASH manifests for audio sinks, selectively remuxes (`-c:a copy`)
//! or transcodes incompatible / loopback / HTTPS / authenticated audio streams via
//! `ffmpeg` into a bounded temporary file served over [`MediaRelayServer`], and
//! tears down active children on `MediaProcessor::on_session_stop`.

#![forbid(unsafe_code)]

mod dash;
mod relay;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::watch;
use vibecast_audio_common::{send_validated_request, ProbeMode, SsrfSafeProxy};
use vibecast_player_api::{infer_manifest_kind, ManifestKind};
use vibecast_sdk::{
    base_mime, check_outbound_dns, infer_container, is_audio_mime, is_loopback_host_str,
    is_opus_mime, is_video_mime, validate_outbound_url, MediaByteSource, MediaProcessError,
    MediaProcessor, MediaResolveCode, MediaResolveError, OutboundDnsError, Platform, PlaybackMedia,
    PlaybackStream, PlayerCapabilities, ProcessingContext, StreamSource, StreamType,
};

pub use dash::{extract_audio_from_inline_mpd, extract_audio_from_inline_mpd_with_policy};
pub use relay::{local_address_for, normalize_ip, GuardedListener, MediaRelayServer};
pub use vibecast_audio_common::{
    build_artwork_http_client, collect_stderr, confine_http, drain_capped, embedded_bar_inset,
    format_ffmpeg_headers, prepare_square_artwork, prepare_square_artwork_checked,
    prepare_square_artwork_checked_with_client, prepare_square_artwork_with_policy,
    strip_proxy_env, ArtworkHttpClient, ArtworkPrepOutcome, AUDIO_STREAM_DEMUXERS,
};

/// Default platform labels treated as remote-pull targets requiring relay
/// normalization and square artwork preparation.
pub const DEFAULT_REMOTE_PULL_PLATFORMS: &[&str] = &["sonos", "dlna"];

const MAX_STDERR_CAPTURE_BYTES: usize = 64 * 1024;
/// Upper bound on range requests for one relay source download.
const MAX_RANGE_REQUESTS: usize = 256;
/// How long audio that is ready waits for its optional artwork. After that the
/// sink gets the original image URL.
const ARTWORK_GRACE: Duration = Duration::from_secs(3);
/// Chunk size used when draining an in-process [`MediaByteSource`] to disk.
const BYTE_SOURCE_CHUNK_BYTES: u64 = 2 * 1024 * 1024;
/// In-memory buffer size for temp-file writes in `download_validated_audio` and
/// `download_byte_source`.
const BYTE_SOURCE_WRITE_BUFFER_BYTES: usize = 256 * 1024;

/// Output encoding strategy when preparing media via `ffmpeg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioTranscodeProfile {
    /// Remux container with `-c:a copy`.
    Copy {
        mime_type: String,
        muxer: &'static str,
        suffix: &'static str,
    },
    /// Transcode to MP3 192 kbps CBR stereo 44.1 kHz.
    Mp3,
}

impl AudioTranscodeProfile {
    /// Target MIME type served by the relay.
    #[must_use]
    pub fn mime_type(&self) -> &str {
        match self {
            Self::Copy { mime_type, .. } => mime_type,
            Self::Mp3 => "audio/mpeg",
        }
    }

    fn muxer_and_suffix(&self) -> (&'static str, &'static str) {
        match self {
            Self::Copy { muxer, suffix, .. } => (muxer, suffix),
            Self::Mp3 => ("mp3", "mp3"),
        }
    }

    fn is_converted(&self) -> bool {
        matches!(self, Self::Mp3)
    }

    fn codec_args(&self) -> &'static [&'static str] {
        match self {
            Self::Copy { .. } => &["-c:a", "copy"],
            Self::Mp3 => &[
                "-c:a",
                "libmp3lame",
                "-b:a",
                "192k",
                "-ar",
                "44100",
                "-ac",
                "2",
            ],
        }
    }
}

/// Configuration for [`FfmpegAudioProcessor`].
#[derive(Debug, Clone)]
pub struct FfmpegProcessorConfig {
    /// Path or executable name of `ffmpeg` (default `"ffmpeg"`).
    pub ffmpeg_bin: String,
    /// Host/interface the internal HTTP relay listens on (default `"0.0.0.0"`).
    pub bind_host: String,
    /// Optional explicit LAN IP/hostname advertised in relay URLs.
    pub public_host: Option<String>,
    /// Optional fixed relay TCP port (`0` binds an OS-assigned port).
    pub relay_port: u16,
    /// Maximum finite prepared audio file size in bytes (default 64 MiB).
    pub max_media_bytes: u64,
    /// Timeout for `ffmpeg` preparation (default 90s).
    pub prepare_timeout: Duration,
    /// Allow `ffmpeg` preparation from loopback URLs (default `false`).
    pub allow_loopback_sources: bool,
}

impl Default for FfmpegProcessorConfig {
    fn default() -> Self {
        Self {
            ffmpeg_bin: "ffmpeg".to_string(),
            bind_host: "0.0.0.0".to_string(),
            public_host: None,
            relay_port: 0,
            max_media_bytes: 64 * 1024 * 1024,
            prepare_timeout: Duration::from_secs(90),
            allow_loopback_sources: false,
        }
    }
}

/// Demuxers a fetched audio file may use. The bytes are untrusted: a playlist
/// format (DASH, ffconcat, HLS, ...) could make ffmpeg open other local files.
const AUDIO_FILE_DEMUXERS: &str =
    "aac,ac3,aiff,amr,ape,asf,au,caf,eac3,flac,matroska,mov,mp3,mpegts,ogg,tta,w64,wav,wv";

/// The ffmpeg muxer and file suffix for audio that can be stream-copied.
fn copy_format_for(mime: &str) -> Option<(&'static str, &'static str)> {
    match infer_container(mime).filter(|_| is_audio_mime(mime))? {
        "mp3" => Some(("mp3", "mp3")),
        "mp4" => Some(("ipod", "m4a")),
        "flac" => Some(("flac", "flac")),
        "wav" => Some(("wav", "wav")),
        "webm" => Some(("webm", "webm")),
        "ogg" => Some(("ogg", "ogg")),
        _ => None,
    }
}

/// Whether the sink takes audio of type `mime`: its container and, in Ogg or for
/// Opus, the codec, because a sink that takes Ogg may decode only Vorbis or Opus.
fn sink_takes(mime: &str, capabilities: &PlayerCapabilities) -> bool {
    let container = infer_container(mime);
    container.is_some_and(|c| capabilities.supports_container(c))
        && if is_opus_mime(mime) {
            capabilities.supports_audio_codec("opus")
        } else {
            // Without a codec, Ogg is taken for Vorbis.
            let mime = mime.to_ascii_lowercase();
            let is_vorbis = !mime.contains("codecs") || mime.contains("vorbis");
            !(container == Some("ogg") && is_vorbis) || capabilities.supports_audio_codec("vorbis")
        }
}

/// Select `-c:a copy` if the container is copyable and the sink takes it (and, for
/// Opus and Vorbis, the codec), otherwise transcode to MP3. Opus in MP4 is always
/// transcoded, and Ogg that names no codec is taken for Vorbis.
#[must_use]
pub fn select_encoding(
    mime_type: &str,
    capabilities: &PlayerCapabilities,
) -> AudioTranscodeProfile {
    let base = base_mime(mime_type).to_ascii_lowercase();
    if let Some((muxer, suffix)) = copy_format_for(&base) {
        let is_opus = is_opus_mime(mime_type);
        // Few sinks that take Opus and MP4 take Opus in MP4.
        if sink_takes(mime_type, capabilities) && !(is_opus && muxer == "ipod") {
            // The codec tells Opus from Vorbis. The rest of the type is the
            // sender's own text.
            let mime_type = match muxer {
                "mp3" => "audio/mpeg".to_string(),
                _ if is_opus && !is_opus_mime(&base) => format!("{base}; codecs=opus"),
                _ => base,
            };
            return AudioTranscodeProfile::Copy {
                mime_type,
                muxer,
                suffix,
            };
        }
    }
    AudioTranscodeProfile::Mp3
}

fn matches_remote_pull_platforms<S: AsRef<str>>(
    capabilities: &PlayerCapabilities,
    platforms: &[S],
) -> bool {
    matches!(
        &capabilities.platform,
        Platform::Other(label)
            if platforms.iter().any(|p| label.eq_ignore_ascii_case(p.as_ref()))
    )
}

/// Decide whether an audio stream must be prepared and served through
/// [`MediaRelayServer`] before handing it to the sink.
#[must_use]
pub fn needs_relay(
    url: &str,
    content_type: &str,
    has_request_headers: bool,
    capabilities: &PlayerCapabilities,
) -> bool {
    needs_relay_with_platforms(
        url,
        content_type,
        has_request_headers,
        capabilities,
        DEFAULT_REMOTE_PULL_PLATFORMS,
    )
}

fn needs_relay_with_platforms<S: AsRef<str>>(
    url: &str,
    content_type: &str,
    has_request_headers: bool,
    capabilities: &PlayerCapabilities,
    remote_pull_platforms: &[S],
) -> bool {
    let is_remote_pull = matches_remote_pull_platforms(capabilities, remote_pull_platforms);
    let is_dlna = matches!(
        &capabilities.platform,
        Platform::Other(label) if label.eq_ignore_ascii_case("dlna")
    );

    if let Ok(parsed) = url::Url::parse(url) {
        if is_remote_pull {
            if parsed.host_str().is_some_and(is_loopback_host_str) || has_request_headers {
                return true;
            }
            if is_dlna && parsed.scheme() == "https" {
                return true;
            }
        }
    }

    if capabilities.has_container_preferences() {
        return !sink_takes(content_type, capabilities);
    }

    false
}

struct ChildKillGuard {
    child: Option<tokio::process::Child>,
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }
}

pub(crate) struct TempFileCleanup {
    pub(crate) path: Option<PathBuf>,
}

impl TempFileCleanup {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Per-session cancel senders, keyed by session id and tagged with the job id.
type CancelMap = Arc<Mutex<HashMap<String, (u64, watch::Sender<bool>)>>>;

struct CancelGuard {
    map: CancelMap,
    session_id: String,
    job_id: u64,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let mut guard = self.map.lock().unwrap();
        if guard
            .get(&self.session_id)
            .is_some_and(|(id, _)| *id == self.job_id)
        {
            guard.remove(&self.session_id);
        }
    }
}

/// Shared [`MediaProcessor`] handling inline DASH MPDs and bounded `ffmpeg`
/// relay preparation for audio sinks.
pub struct FfmpegAudioProcessor {
    config: FfmpegProcessorConfig,
    relay: Arc<MediaRelayServer>,
    proxy: Arc<SsrfSafeProxy>,
    artwork_client: ArtworkHttpClient,
    remote_pull_platforms: Vec<String>,
    next_job_id: AtomicU64,
    active_cancels: CancelMap,
}

impl std::fmt::Debug for FfmpegAudioProcessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfmpegAudioProcessor")
            .field("ffmpeg_bin", &self.config.ffmpeg_bin)
            .field("relay", &self.relay)
            .finish()
    }
}

impl FfmpegAudioProcessor {
    /// Start the internal [`MediaRelayServer`] and [`SsrfSafeProxy`] and build the processor.
    pub async fn start(config: FfmpegProcessorConfig) -> std::io::Result<Self> {
        let artwork_client = build_artwork_http_client(config.allow_loopback_sources)?;
        let relay = MediaRelayServer::start(
            &config.bind_host,
            config.relay_port,
            config.public_host.clone(),
        )
        .await?;
        let proxy = match SsrfSafeProxy::start().await {
            Ok(p) => p,
            Err(err) => {
                relay.shutdown().await;
                return Err(err);
            }
        };
        Ok(Self {
            config,
            relay: Arc::new(relay),
            proxy,
            artwork_client,
            remote_pull_platforms: DEFAULT_REMOTE_PULL_PLATFORMS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            next_job_id: AtomicU64::new(1),
            active_cancels: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Override platform labels treated as remote-pull targets (defaults to
    /// [`DEFAULT_REMOTE_PULL_PLATFORMS`]).
    #[must_use]
    pub fn with_remote_pull_platforms(
        mut self,
        platforms: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.remote_pull_platforms = platforms.into_iter().map(Into::into).collect();
        self
    }

    fn is_remote_pull(&self, capabilities: &PlayerCapabilities) -> bool {
        matches_remote_pull_platforms(capabilities, &self.remote_pull_platforms)
    }

    /// Borrow the underlying [`MediaRelayServer`].
    #[must_use]
    pub fn relay(&self) -> &MediaRelayServer {
        &self.relay
    }

    /// Shut down active `ffmpeg` jobs, the loopback proxy, and the HTTP relay server.
    pub async fn shutdown(&self) {
        let cancels: Vec<watch::Sender<bool>> = {
            let mut guard = self.active_cancels.lock().unwrap();
            guard.drain().map(|(_, (_, tx))| tx).collect()
        };
        for tx in cancels {
            let _ = tx.send(true);
        }
        self.proxy.shutdown().await;
        self.relay.shutdown().await;
    }

    fn register_session_cancel(&self, session_id: &str) -> (watch::Receiver<bool>, CancelGuard) {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let job_id = self.next_job_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut guard = self.active_cancels.lock().unwrap();
            if let Some((_, prev)) = guard.insert(session_id.to_string(), (job_id, cancel_tx)) {
                let _ = prev.send(true);
            }
        }
        let guard = CancelGuard {
            map: Arc::clone(&self.active_cancels),
            session_id: session_id.to_string(),
            job_id,
        };
        (cancel_rx, guard)
    }

    async fn prepare_via_relay(
        &self,
        ctx: &ProcessingContext,
        cancel_rx: &watch::Receiver<bool>,
        source_url: &str,
        source_mime: &str,
        request_headers: &HashMap<String, String>,
        segment_query: Option<&str>,
    ) -> Result<(String, String), MediaProcessError> {
        let allow_loopback = self.config.allow_loopback_sources;
        let initial_url = validate_outbound_url(source_url, allow_loopback)
            .map_err(|reason| MediaProcessError::IncompatibleMedia(reason.to_string()))?;
        check_outbound_dns(&initial_url, allow_loopback)
            .await
            .map_err(|error| match error {
                OutboundDnsError::Refused(reason) => {
                    MediaProcessError::IncompatibleMedia(reason.into())
                }
                OutboundDnsError::LookupFailed => MediaProcessError::Upstream(error.into()),
            })?;

        let profile = select_encoding(source_mime, &ctx.capabilities);
        let (_, suffix) = profile.muxer_and_suffix();
        let output_path = self.relay.allocate_temp_path(suffix);
        let temp_guard = TempFileCleanup::new(output_path.clone());

        // For non-manifest finite audio streams, pre-fetch via `send_validated_request`
        // and run `ffmpeg` with `-protocol_whitelist file` offline.
        // For manifests/playlists, route through `SsrfSafeProxy` so DNS pinning,
        // redirect validation, header stripping, `segment_query`, and sub-resource
        // playlist rewriting are enforced in Rust and `ffmpeg` only needs `http,tcp`.
        let is_manifest = is_manifest_stream(source_url, source_mime);
        let mut fetched_src_guard = TempFileCleanup { path: None };
        let mut _proxy_grant_guard = None;
        let (ffmpeg_input, use_file_only) = if is_manifest {
            let (grant_guard, proxy_url) = self
                .proxy
                .register_guarded(
                    source_url,
                    request_headers,
                    segment_query.map(str::to_string),
                    allow_loopback,
                    &[],
                )
                .await;
            _proxy_grant_guard = Some(grant_guard);
            (proxy_url, false)
        } else {
            let src_path = self.relay.allocate_temp_path("src");
            // Arm cleanup before download starts so failed/cancelled/aborted downloads never leak.
            fetched_src_guard.path = Some(src_path.clone());
            let max_src_bytes = self
                .config
                .max_media_bytes
                .saturating_mul(2)
                .max(self.config.max_media_bytes);
            download_validated_audio(
                source_url,
                request_headers,
                allow_loopback,
                self.config.prepare_timeout,
                max_src_bytes,
                &src_path,
                cancel_rx,
            )
            .await?;
            let path_str = src_path.to_string_lossy().into_owned();
            (path_str, true)
        };

        if *cancel_rx.borrow() {
            return Err(MediaProcessError::ProcessingFailed(
                "ffmpeg preparation cancelled on session stop".into(),
            ));
        }

        self.run_ffmpeg_and_register(
            ctx,
            cancel_rx,
            profile,
            &ffmpeg_input,
            use_file_only,
            output_path,
            temp_guard,
            fetched_src_guard,
        )
        .await
    }

    async fn prepare_byte_source_via_relay(
        &self,
        ctx: &ProcessingContext,
        cancel_rx: &watch::Receiver<bool>,
        source: Arc<dyn MediaByteSource>,
        source_mime: &str,
    ) -> Result<(String, String), MediaProcessError> {
        let profile = select_encoding(source_mime, &ctx.capabilities);
        let (_, suffix) = profile.muxer_and_suffix();
        let output_path = self.relay.allocate_temp_path(suffix);
        let temp_guard = TempFileCleanup::new(output_path.clone());

        let src_path = self.relay.allocate_temp_path("src");
        let fetched_src_guard = TempFileCleanup::new(src_path.clone());
        let max_src_bytes = self.config.max_media_bytes.saturating_mul(2);

        download_byte_source(
            source,
            self.config.prepare_timeout,
            max_src_bytes,
            &src_path,
            cancel_rx,
        )
        .await?;

        if *cancel_rx.borrow() {
            return Err(MediaProcessError::ProcessingFailed(
                "ffmpeg preparation cancelled on session stop".into(),
            ));
        }

        let path_str = src_path.to_string_lossy().into_owned();
        self.run_ffmpeg_and_register(
            ctx,
            cancel_rx,
            profile,
            &path_str,
            true,
            output_path,
            temp_guard,
            fetched_src_guard,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_ffmpeg_and_register(
        &self,
        ctx: &ProcessingContext,
        cancel_rx: &watch::Receiver<bool>,
        profile: AudioTranscodeProfile,
        ffmpeg_input: &str,
        use_file_only: bool,
        output_path: PathBuf,
        mut temp_guard: TempFileCleanup,
        fetched_src_guard: TempFileCleanup,
    ) -> Result<(String, String), MediaProcessError> {
        let (muxer, _) = profile.muxer_and_suffix();
        let max_bytes_arg = self.config.max_media_bytes.saturating_add(1).to_string();
        let mut cmd = Command::new(&self.config.ffmpeg_bin);
        strip_proxy_env(&mut cmd);
        cmd.args(["-nostdin", "-hide_banner", "-loglevel", "error"]);
        if use_file_only {
            cmd.args(["-protocol_whitelist", "file"]);
            cmd.args(["-format_whitelist", AUDIO_FILE_DEMUXERS]);
        } else {
            // Route any unrewritten plain HTTP reference back to the proxy, and
            // disallow demuxers such as `rtsp` that open raw `tcp`.
            confine_http(&mut cmd, ffmpeg_input);
            cmd.args([
                "-protocol_whitelist",
                "http,tcp",
                "-format_whitelist",
                AUDIO_STREAM_DEMUXERS,
                "-rw_timeout",
                "15000000",
            ]);
        }
        cmd.args(["-i", ffmpeg_input, "-map", "0:a:0", "-vn"]);
        cmd.args(profile.codec_args());
        cmd.args(["-threads", "1", "-fs", &max_bytes_arg, "-f", muxer]);
        if muxer == "ipod" {
            // Write moov before mdat so renderers can play the m4a progressively.
            cmd.args(["-movflags", "+faststart"]);
        }
        cmd.arg(&output_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            MediaProcessError::ProcessingFailed(format!("failed to start ffmpeg: {err}"))
        })?;
        let stderr_task = child.stderr.take().map(|stderr| {
            tokio::spawn(async move { drain_capped(stderr, MAX_STDERR_CAPTURE_BYTES).await })
        });

        let mut child_guard = ChildKillGuard { child: Some(child) };
        let child_ref = child_guard.child.as_mut().expect("child present");

        let wait_fut = tokio::time::timeout(self.config.prepare_timeout, child_ref.wait());
        let mut cancel_watch = cancel_rx.clone();
        let cancel_fut = async {
            let _ = cancel_watch.wait_for(|&stopped| stopped).await;
        };
        tokio::select! {
            wait_res = wait_fut => {
                match wait_res {
                    Err(_) => {
                        if let Some(mut c) = child_guard.child.take() {
                            let _ = c.kill().await;
                            let _ = c.wait().await;
                        }
                        if let Some(t) = stderr_task {
                            t.abort();
                        }
                        return Err(MediaProcessError::ProcessingFailed(
                            "ffmpeg media preparation timed out; live streams require direct playback".into()
                        ));
                    }
                    Ok(status_res) => {
                        let status = status_res.map_err(|err| {
                            MediaProcessError::ProcessingFailed(format!("ffmpeg wait failed: {err}"))
                        })?;
                        let _ = child_guard.child.take();
                        let stderr_msg = collect_stderr(stderr_task).await;
                        if !status.success() {
                            let detail = if stderr_msg.is_empty() {
                                "ffmpeg audio preparation exited with error".into()
                            } else {
                                format!("ffmpeg audio preparation exited with error: {stderr_msg}")
                            };
                            // Given a manifest, ffmpeg fetches the media itself.
                            return Err(if use_file_only {
                                MediaProcessError::ProcessingFailed(detail)
                            } else {
                                source_failed(detail)
                            });
                        }
                    }
                }
            }
            () = cancel_fut => {
                if let Some(mut c) = child_guard.child.take() {
                    let _ = c.kill().await;
                    let _ = c.wait().await;
                }
                if let Some(t) = stderr_task {
                    t.abort();
                }
                return Err(MediaProcessError::ProcessingFailed(
                    "ffmpeg preparation cancelled on session stop".into(),
                ));
            }
        }

        // Source file no longer needed once output is written.
        drop(fetched_src_guard);

        let meta = tokio::fs::metadata(&output_path).await.map_err(|err| {
            MediaProcessError::ProcessingFailed(format!("prepared output missing: {err}"))
        })?;
        let size = meta.len();
        if size == 0 || size > self.config.max_media_bytes {
            return Err(MediaProcessError::ProcessingFailed(
                "prepared audio empty or exceeded size limit".into(),
            ));
        }

        if *cancel_rx.borrow() {
            return Err(MediaProcessError::ProcessingFailed(
                "ffmpeg preparation cancelled on session stop".into(),
            ));
        }

        let mime = profile.mime_type().to_string();
        let registered_path = temp_guard.path.take().expect("path present");
        let relay_url = self
            .relay
            .register_file(
                &ctx.session_id,
                registered_path,
                mime.clone(),
                size,
                profile.is_converted(),
            )
            .await;

        if *cancel_rx.borrow() {
            self.relay.remove_url(&relay_url).await;
            return Err(MediaProcessError::ProcessingFailed(
                "ffmpeg preparation cancelled on session stop".into(),
            ));
        }

        tracing::info!(
            session_id = %ctx.session_id,
            mime = %mime,
            size_bytes = size,
            "prepared audio relay file"
        );
        Ok((relay_url, mime))
    }

    async fn prepare_remote_artwork_if_needed(
        &self,
        ctx: &ProcessingContext,
        cancel_rx: &watch::Receiver<bool>,
        images: &mut Vec<vibecast_sdk::MediaImage>,
    ) -> Option<String> {
        if !self.is_remote_pull(&ctx.capabilities) || *cancel_rx.borrow() {
            return None;
        }
        let raw_url = images
            .first()
            .map(|img| img.url.trim().to_string())
            .filter(|u| !u.is_empty())?;
        let relay_prefix = format!("{}/media/", self.relay.base_url());
        if raw_url.starts_with(&relay_prefix) {
            return None;
        }

        let art_path = self.relay.allocate_temp_path("jpg");
        let mut temp_guard = TempFileCleanup::new(art_path.clone());
        let mut cancel_watch = cancel_rx.clone();
        let prep_fut = prepare_square_artwork_checked_with_client(
            &raw_url,
            &self.artwork_client,
            &art_path,
            &self.config.ffmpeg_bin,
            self.config.allow_loopback_sources,
        );
        let outcome = tokio::select! {
            res = prep_fut => match res {
                Ok(v) => v,
                Err(err) => {
                    tracing::debug!(%err, session_id = %ctx.session_id, "square artwork normalization failed");
                    return None;
                }
            },
            _ = cancel_watch.wait_for(|&stopped| stopped) => {
                return None;
            }
        };
        match outcome {
            ArtworkPrepOutcome::Normalized => {}
            ArtworkPrepOutcome::Rejected => {
                // Fail closed on SSRF, disallowed scheme, or redirect artwork URLs.
                images.clear();
                return None;
            }
            ArtworkPrepOutcome::Skipped => return None,
        }
        if *cancel_rx.borrow() {
            return None;
        }
        let Ok(meta) = tokio::fs::metadata(&art_path).await else {
            return None;
        };
        if meta.len() == 0 {
            return None;
        }
        let registered_path = temp_guard.path.take().expect("path present");
        let relay_art_url = self
            .relay
            .register_file(
                &ctx.session_id,
                registered_path,
                "image/jpeg".to_string(),
                meta.len(),
                false,
            )
            .await;
        if *cancel_rx.borrow() {
            self.relay.remove_url(&relay_art_url).await;
            return None;
        }
        if let Some(first) = images.first_mut() {
            first.url = relay_art_url.clone();
            first.width = None;
            first.height = None;
        }
        Some(relay_art_url)
    }
}

fn is_manifest_stream(url: &str, mime: &str) -> bool {
    infer_manifest_kind(Some(mime), url) != ManifestKind::Unknown
}

fn source_failed(detail: String) -> MediaProcessError {
    MediaProcessError::Upstream(MediaResolveError::new(
        MediaResolveCode::UpstreamFailure,
        detail,
    ))
}

async fn download_validated_audio(
    raw_url: &str,
    headers: &HashMap<String, String>,
    allow_loopback: bool,
    timeout: Duration,
    max_bytes: u64,
    dest_path: &PathBuf,
    cancel_rx: &watch::Receiver<bool>,
) -> Result<(), MediaProcessError> {
    // Drop any caller-supplied Range: we set our own, and reqwest would send both.
    let headers: HashMap<String, String> = headers
        .iter()
        .filter(|(name, _)| !name.trim().eq_ignore_ascii_case("range"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let raw_file = tokio::fs::File::create(dest_path)
        .await
        .map_err(|e| MediaProcessError::ProcessingFailed(format!("creating source temp: {e}")))?;
    let mut file = tokio::io::BufWriter::with_capacity(BYTE_SOURCE_WRITE_BUFFER_BYTES, raw_file);
    let mut total: u64 = 0;
    let mut cancel_watch = cancel_rx.clone();
    // `timeout` bounds the whole download, however many range requests it takes.
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stated_total: Option<u64> = None;
    for _ in 0..MAX_RANGE_REQUESTS {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(source_failed("audio download timed out".into()));
        }
        // googlevideo throttles range-less requests to about twice real time,
        // which can outlast `prepare_timeout`, but serves open ranges at full
        // speed. A server may answer an open range with only part of the file,
        // so request the rest until the bytes received reach the
        // `Content-Range` total. A part whose total is unknown (`*`) is taken as
        // the whole file.
        let range = format!("bytes={total}-");
        let mut resp = send_validated_request(
            raw_url,
            &headers,
            allow_loopback,
            &[],
            remaining,
            ProbeMode::Get {
                allow_non_2xx: true,
            },
            Some(&range),
            false,
        )
        .await
        .map_err(source_failed)?
        .response;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let detail = format!("audio source returned HTTP {status}");
            let error = MediaResolveError::from_http_status(status, Some(detail));
            return Err(MediaProcessError::Upstream(error));
        }
        let expected_total = if resp.status().as_u16() == 206 {
            let (start, full_len) = resp
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range)
                .ok_or_else(|| {
                    source_failed(
                        "audio source sent a partial response without a valid Content-Range".into(),
                    )
                })?;
            if start != total {
                return Err(source_failed(
                    "audio source sent a partial response for the wrong range".into(),
                ));
            }
            if total > 0 && full_len != stated_total {
                return Err(source_failed(
                    "audio source changed length mid-download".into(),
                ));
            }
            stated_total = full_len;
            full_len
        } else if total == 0 {
            // The server ignored the range and sent the whole file.
            None
        } else {
            return Err(source_failed(
                "audio source stopped honouring range requests mid-download".into(),
            ));
        };
        if expected_total.is_some_and(|len| len > max_bytes)
            || resp
                .content_length()
                .is_some_and(|len| total.saturating_add(len) > max_bytes)
        {
            return Err(MediaProcessError::ProcessingFailed(
                "audio source exceeds max_media_bytes limit".into(),
            ));
        }

        let received_before = total;
        loop {
            if *cancel_watch.borrow() {
                return Err(MediaProcessError::ProcessingFailed(
                    "audio download cancelled on session stop".into(),
                ));
            }
            let cancel_fut = async {
                let _ = cancel_watch.wait_for(|&s| s).await;
            };
            let chunk = tokio::select! {
                c = resp.chunk() => {
                    c.map_err(|e| source_failed(format!("reading audio chunk: {}", e.without_url())))?
                }
                () = cancel_fut => {
                    return Err(MediaProcessError::ProcessingFailed(
                        "audio download cancelled on session stop".into(),
                    ));
                }
            };
            let Some(bytes) = chunk else {
                break;
            };
            total = total.saturating_add(bytes.len() as u64);
            if total > max_bytes {
                return Err(MediaProcessError::ProcessingFailed(
                    "audio stream exceeded max_media_bytes limit".into(),
                ));
            }
            file.write_all(&bytes).await.map_err(|e| {
                MediaProcessError::ProcessingFailed(format!("writing temp file: {e}"))
            })?;
        }

        match expected_total {
            Some(len) if total < len => {
                if total == received_before {
                    return Err(source_failed(
                        "audio source sent an empty partial response".into(),
                    ));
                }
            }
            _ => {
                file.flush().await.map_err(|e| {
                    MediaProcessError::ProcessingFailed(format!("flushing temp file: {e}"))
                })?;
                return Ok(());
            }
        }
    }
    Err(source_failed(
        "audio source needed too many range requests".into(),
    ))
}

async fn download_byte_source(
    source: Arc<dyn MediaByteSource>,
    timeout: Duration,
    max_bytes: u64,
    dest_path: &PathBuf,
    cancel_rx: &watch::Receiver<bool>,
) -> Result<(), MediaProcessError> {
    let expected_total = source.len();
    if expected_total.is_some_and(|len| len > max_bytes) {
        return Err(MediaProcessError::ProcessingFailed(
            "audio byte source exceeds max_media_bytes limit".into(),
        ));
    }

    let raw_file = tokio::fs::File::create(dest_path)
        .await
        .map_err(|e| MediaProcessError::ProcessingFailed(format!("creating source temp: {e}")))?;
    let mut file = tokio::io::BufWriter::with_capacity(BYTE_SOURCE_WRITE_BUFFER_BYTES, raw_file);
    let mut total: u64 = 0;
    let mut cancel_watch = cancel_rx.clone();
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        if *cancel_watch.borrow() {
            return Err(MediaProcessError::ProcessingFailed(
                "audio byte source download cancelled on session stop".into(),
            ));
        }
        if expected_total.is_some_and(|len| total >= len) {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(MediaProcessError::ProcessingFailed(
                "audio byte source download timed out".into(),
            ));
        }
        let end_exclusive = match expected_total {
            Some(len) => total.saturating_add(BYTE_SOURCE_CHUNK_BYTES).min(len),
            None => total.saturating_add(BYTE_SOURCE_CHUNK_BYTES),
        };
        let requested_len = end_exclusive.saturating_sub(total);
        if requested_len == 0 {
            break;
        }

        let chunk = tokio::select! {
            res = tokio::time::timeout(remaining, source.read_range(total, Some(end_exclusive))) => {
                match res {
                    Ok(Ok(bytes)) => bytes,
                    Ok(Err(err)) => {
                        return Err(MediaProcessError::ProcessingFailed(format!(
                            "reading audio byte source: {err}"
                        )));
                    }
                    Err(_) => {
                        return Err(MediaProcessError::ProcessingFailed(
                            "audio byte source download timed out".into(),
                        ));
                    }
                }
            }
            () = async { let _ = cancel_watch.wait_for(|&s| s).await; } => {
                return Err(MediaProcessError::ProcessingFailed(
                    "audio byte source download cancelled on session stop".into(),
                ));
            }
        };

        if chunk.is_empty() {
            if expected_total.is_some_and(|len| total < len) {
                return Err(MediaProcessError::ProcessingFailed(
                    "audio byte source ended before advertised length".into(),
                ));
            }
            break;
        }
        if chunk.len() as u64 > requested_len {
            return Err(MediaProcessError::ProcessingFailed(
                "audio byte source returned more bytes than requested".into(),
            ));
        }
        total = total.saturating_add(chunk.len() as u64);
        if total > max_bytes {
            return Err(MediaProcessError::ProcessingFailed(
                "audio byte source exceeded max_media_bytes limit".into(),
            ));
        }
        file.write_all(&chunk).await.map_err(|e| {
            MediaProcessError::ProcessingFailed(format!("writing source temp file: {e}"))
        })?;
    }

    if total == 0 {
        return Err(MediaProcessError::ProcessingFailed(
            "audio byte source was empty".into(),
        ));
    }
    file.flush().await.map_err(|e| {
        MediaProcessError::ProcessingFailed(format!("flushing source temp file: {e}"))
    })?;
    Ok(())
}

/// Parse `Content-Range: bytes <start>-<end>/<total>` into the start offset and
/// the total length (`None` when the server sends `*`).
fn parse_content_range(value: &str) -> Option<(u64, Option<u64>)> {
    let (range, full_len) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start: u64 = start.trim().parse().ok()?;
    let end: u64 = end.trim().parse().ok()?;
    if end < start {
        return None;
    }
    let full_len = match full_len.trim() {
        "*" => None,
        len => Some(len.parse().ok()?),
    };
    Some((start, full_len))
}

fn stream_direct_compatible<S: AsRef<str>>(
    stream: &PlaybackStream,
    capabilities: &PlayerCapabilities,
    remote_pull_platforms: &[S],
) -> bool {
    let StreamSource::Url(ref url) = stream.source else {
        return false;
    };
    if is_video_mime(&stream.content_type) {
        return false;
    }
    if needs_relay_with_platforms(
        url,
        &stream.content_type,
        !stream.request_headers.is_empty(),
        capabilities,
        remote_pull_platforms,
    ) {
        return false;
    }
    true
}

#[async_trait]
impl MediaProcessor for FfmpegAudioProcessor {
    fn name(&self) -> &'static str {
        "ffmpeg-audio"
    }

    async fn process(
        &self,
        ctx: &ProcessingContext,
        mut media: PlaybackMedia,
    ) -> Result<PlaybackMedia, MediaProcessError> {
        if !ctx.capabilities.is_audio_only() {
            return Ok(media);
        }
        if media.streams.is_empty() {
            return Err(MediaProcessError::IncompatibleMedia(
                "media contains no playable streams".into(),
            ));
        }

        let allow_loopback = self.config.allow_loopback_sources;

        // 1. Expand inline DASH MPDs while preserving alternatives, DRM flags, and `segment_query`.
        let mut expanded = Vec::with_capacity(media.streams.len());
        // URLs extracted from an inline DASH manifest (e.g. YouTube googlevideo
        // renditions). Remote-pull sinks never receive clear ones directly: Sonos
        // never starts them, but plays the same audio over LAN HTTP. Step 3 drops
        // them from direct playback; step 4 relays buffered media and rejects live
        // media.
        let mut manifest_extracted = HashSet::new();
        let mut had_audio_or_mpd_video_only = false;
        for stream in media.streams {
            match stream.source {
                StreamSource::InlineManifest(ref xml) => {
                    if let Some((url, mime)) = extract_audio_from_inline_mpd_with_policy(
                        xml,
                        &ctx.capabilities,
                        allow_loopback,
                    ) {
                        manifest_extracted.insert(url.clone());
                        let mut extracted = PlaybackStream::url(url, mime);
                        extracted.drm = stream.drm;
                        extracted.request_headers = stream.request_headers;
                        extracted.segment_query = stream.segment_query;
                        expanded.push(extracted);
                    } else if !ctx.capabilities.has_container_preferences() {
                        // Sinks with unrestricted container preferences (mpv/AirPlay/command)
                        // can consume non-<BaseURL> inline manifests proxied through PlayerBridge.
                        expanded.push(stream);
                    } else {
                        had_audio_or_mpd_video_only = true;
                    }
                }
                _ => expanded.push(stream),
            }
        }

        if expanded.is_empty() {
            return Err(MediaProcessError::IncompatibleMedia(
                if had_audio_or_mpd_video_only {
                    "inline manifest has no extractable HTTP audio rendition".into()
                } else {
                    "media contains no playable streams".into()
                },
            ));
        }

        // 2. Preserve standard ProfileNegotiator rejection for pure video-only media:
        // do not smuggle video/* through audio transcoding when no non-video stream exists.
        if !expanded.iter().any(|s| !is_video_mime(&s.content_type)) {
            media.streams = expanded;
            return Ok(media);
        }

        // 3. If any non-DRM audio stream plays directly without relay, filter out
        // relay-requiring streams (and, for remote-pull sinks, manifest-extracted
        // URLs) so that the sink does not try URLs it cannot play.
        let remote_pull = self.is_remote_pull(&ctx.capabilities);
        let is_live = media.stream_type == StreamType::Live;
        let is_compatible = |s: &PlaybackStream| {
            stream_direct_compatible(s, &ctx.capabilities, &self.remote_pull_platforms)
        };
        // A live stream cannot be relayed, so the sink tries one of unknown type
        // itself. The UPnP sinks announce it as MP3.
        let may_try = |s: &PlaybackStream| {
            is_live
                && s.content_type.is_empty()
                && !matches!(&s.source, StreamSource::Url(url) if is_manifest_stream(url, ""))
                && is_compatible(&PlaybackStream {
                    content_type: "audio/mpeg".into(),
                    ..s.clone()
                })
        };
        let plays_direct = |s: &PlaybackStream| {
            s.drm.is_none()
                && (is_compatible(s) || may_try(s))
                && !(remote_pull
                    && matches!(&s.source, StreamSource::Url(url) if manifest_extracted.contains(url)))
        };
        if expanded.iter().any(plays_direct) {
            expanded.retain(plays_direct);
            media.streams = expanded;
            if self.is_remote_pull(&ctx.capabilities) && !media.images.is_empty() {
                let (cancel_rx, _cancel_guard) = self.register_session_cancel(&ctx.session_id);
                let art_fut =
                    self.prepare_remote_artwork_if_needed(ctx, &cancel_rx, &mut media.images);
                let art_url = tokio::time::timeout(ARTWORK_GRACE, art_fut)
                    .await
                    .unwrap_or_default();
                if *cancel_rx.borrow() {
                    if let Some(url) = art_url {
                        self.relay.remove_url(&url).await;
                    }
                    return Err(MediaProcessError::ProcessingFailed(
                        "media preparation cancelled on session stop".into(),
                    ));
                }
            }
            return Ok(media);
        }

        // 4. Pick first clear (non-DRM), non-video stream for relay preparation.
        let Some(candidate) = expanded
            .iter()
            .find(|s| s.drm.is_none() && !is_video_mime(&s.content_type))
            .cloned()
        else {
            // Only DRM-protected streams remain — leave untouched for ProfileNegotiator.
            media.streams = expanded;
            return Ok(media);
        };

        if media.stream_type == StreamType::Live {
            return Err(MediaProcessError::IncompatibleMedia(
                "live streams require direct playback and cannot use finite relay buffering".into(),
            ));
        }

        if matches!(candidate.source, StreamSource::InlineManifest(_)) {
            media.streams = expanded;
            return Ok(media);
        }
        let (cancel_rx, _cancel_guard) = self.register_session_cancel(&ctx.session_id);
        let (relay_url, relay_mime) = {
            let audio_fut = async {
                match candidate.source {
                    StreamSource::Url(source_url) => {
                        self.prepare_via_relay(
                            ctx,
                            &cancel_rx,
                            &source_url,
                            &candidate.content_type,
                            &candidate.request_headers,
                            candidate.segment_query.as_deref(),
                        )
                        .await
                    }
                    StreamSource::ByteSource(source) => {
                        self.prepare_byte_source_via_relay(
                            ctx,
                            &cancel_rx,
                            source,
                            &candidate.content_type,
                        )
                        .await
                    }
                    StreamSource::InlineManifest(_) => {
                        unreachable!("inline manifests returned above")
                    }
                }
            };
            let art_fut = self.prepare_remote_artwork_if_needed(ctx, &cancel_rx, &mut media.images);
            tokio::pin!(audio_fut);
            tokio::pin!(art_fut);
            let mut audio_done = None;
            let mut art_done: Option<Option<String>> = None;
            let mut art_deadline = tokio::time::Instant::now();
            while audio_done.is_none() || art_done.is_none() {
                tokio::select! {
                    res = &mut audio_fut, if audio_done.is_none() => {
                        match res {
                            Ok(val) => {
                                audio_done = Some(val);
                                art_deadline = tokio::time::Instant::now() + ARTWORK_GRACE;
                            }
                            Err(err) => {
                                if let Some(Some(art_url)) = art_done {
                                    self.relay.remove_url(&art_url).await;
                                }
                                return Err(err);
                            }
                        }
                    }
                    art = &mut art_fut, if art_done.is_none() => {
                        art_done = Some(art);
                    }
                    () = tokio::time::sleep_until(art_deadline), if audio_done.is_some() => {
                        art_done = Some(None);
                    }
                }
            }
            let (url, mime) = audio_done.expect("audio result set");
            if *cancel_rx.borrow() {
                self.relay.remove_url(&url).await;
                if let Some(Some(art_url)) = art_done {
                    self.relay.remove_url(&art_url).await;
                }
                return Err(MediaProcessError::ProcessingFailed(
                    "ffmpeg preparation cancelled on session stop".into(),
                ));
            }
            (url, mime)
        };
        media.streams = vec![PlaybackStream::url(relay_url, relay_mime)];
        Ok(media)
    }

    async fn on_session_stop(&self, session_id: &str) {
        let tx_opt = {
            let mut guard = self.active_cancels.lock().unwrap();
            guard.remove(session_id).map(|(_, tx)| tx)
        };
        if let Some(tx) = tx_opt {
            let _ = tx.send(true);
        }
        self.relay.remove_session(session_id).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vibecast_sdk::{DrmInfo, DrmSystem, SinkKind};

    fn sonos_caps() -> PlayerCapabilities {
        PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            platform: Platform::Other("sonos".to_string()),
            video_codecs: Vec::new(),
            audio_codecs: vec![
                "flac".into(),
                "mp3".into(),
                "aac".into(),
                "alac".into(),
                "wav".into(),
            ],
            containers: ["flac", "mp3", "mp4", "aac", "wav"].map(Into::into).into(),
            ..PlayerCapabilities::default()
        }
    }

    #[test]
    fn extracts_audio_rendition_from_youtube_style_inline_mpd() {
        let mpd = r#"<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">
  <Period>
    <AdaptationSet id="video" contentType="video" mimeType="video/mp4">
      <Representation id="137" codecs="avc1.640028" bandwidth="2000000">
        <BaseURL>https://cdn.example/video.mp4</BaseURL>
      </Representation>
    </AdaptationSet>
    <AdaptationSet id="audio-0" contentType="audio" mimeType="audio/webm" lang="en">
      <Role schemeIdUri="urn:mpeg:dash:role:2011" value="main"/>
      <Representation id="251" codecs="opus" bandwidth="160000">
        <BaseURL>https://cdn.example/opus251.webm</BaseURL>
      </Representation>
    </AdaptationSet>
    <AdaptationSet id="audio-1" contentType="audio" mimeType="audio/mp4" lang="en">
      <Role schemeIdUri="urn:mpeg:dash:role:2011" value="main"/>
      <Representation id="140" codecs="mp4a.40.2" bandwidth="128000">
        <BaseURL>https://cdn.example/aac140.m4a</BaseURL>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;
        let (url, mime) = extract_audio_from_inline_mpd(mpd, &sonos_caps()).unwrap();
        assert_eq!(url, "https://cdn.example/aac140.m4a");
        assert_eq!(mime, "audio/mp4");
    }

    #[test]
    fn relay_policy_and_encoding_selection() {
        let sonos = sonos_caps();
        assert!(!needs_relay(
            "http://radio.example/stream.mp3",
            "audio/mpeg",
            false,
            &sonos
        ));
        assert!(needs_relay(
            "http://127.0.0.1:8010/x.mp3",
            "audio/mpeg",
            false,
            &sonos
        ));
        assert!(needs_relay(
            "https://cdn.example/audio.webm",
            "audio/webm",
            false,
            &sonos
        ));
        assert!(needs_relay(
            "https://cdn.example/song.m4a",
            "audio/mp4",
            true,
            &sonos
        ));
        // Its loopback proxy adds the headers.
        let command = PlayerCapabilities {
            platform: Platform::Other("command".into()),
            ..sonos.clone()
        };
        assert!(!needs_relay(
            "https://cdn.example/song.m4a",
            "audio/mp4",
            true,
            &command
        ));

        assert!(matches!(
            select_encoding("audio/mpeg", &sonos),
            AudioTranscodeProfile::Copy { muxer: "mp3", .. }
        ));
        assert!(matches!(
            select_encoding("audio/mp3", &sonos),
            AudioTranscodeProfile::Copy { muxer: "mp3", .. }
        ));
        assert_eq!(
            select_encoding("audio/webm", &sonos),
            AudioTranscodeProfile::Mp3
        );
    }

    #[tokio::test]
    async fn process_preserves_direct_fallback_drm_and_rejects_live_capture() {
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let ctx = ProcessingContext {
            session_id: "s1".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };

        // Direct fallback clear MP3 present alongside webm -> keeps only direct-compatible stream without relaying.
        let mut media = PlaybackMedia::new(
            "s1",
            vec![
                PlaybackStream::url("http://cdn.example/a.webm", "audio/webm"),
                PlaybackStream::url("http://cdn.example/a.mp3", "audio/mpeg"),
            ],
            StreamType::Buffered,
        );
        let res = proc.process(&ctx, media.clone()).await.unwrap();
        assert_eq!(res.streams.len(), 1);
        assert_eq!(res.streams[0].content_type, "audio/mpeg");

        // DRM stream alone must never be stripped or passed to ffmpeg.
        let mut drm_stream = PlaybackStream::url("http://cdn.example/enc.webm", "audio/webm");
        drm_stream.drm = Some(DrmInfo {
            system: DrmSystem::Widevine,
            license_url: "https://lic.example/".into(),
            headers: HashMap::new(),
            server_certificate: None,
            audio_robustness: Vec::new(),
        });
        let drm_res = proc
            .process(
                &ctx,
                PlaybackMedia::new("s1", vec![drm_stream], StreamType::Buffered),
            )
            .await
            .unwrap();
        assert!(drm_res.streams[0].drm.is_some());

        // Live incompatible stream is rejected cleanly instead of capturing 64 MiB.
        media.streams = vec![PlaybackStream::url(
            "https://cdn.example/live.webm",
            "audio/webm",
        )];
        media.stream_type = StreamType::Live;
        assert!(matches!(
            proc.process(&ctx, media).await,
            Err(MediaProcessError::IncompatibleMedia(_))
        ));

        // A live stream of unknown type goes to the sink, unless it is a playlist.
        for (url, direct) in [
            ("http://cdn.example/radio", true),
            ("http://cdn.example/radio.m3u8", false),
        ] {
            let live =
                PlaybackMedia::new("s1", vec![PlaybackStream::url(url, "")], StreamType::Live);
            assert_eq!(proc.process(&ctx, live).await.is_ok(), direct, "{url}");
        }

        // Video-only passes through unchanged for ProfileNegotiator rejection.
        let video_only = PlaybackMedia::new(
            "s1",
            vec![PlaybackStream::url(
                "https://cdn.example/v.webm",
                "video/webm",
            )],
            StreamType::Buffered,
        );
        let v_res = proc.process(&ctx, video_only).await.unwrap();
        assert_eq!(v_res.streams.len(), 1);

        proc.shutdown().await;
    }

    #[test]
    fn header_formatter_rejects_control_chars_and_colons() {
        let mut map = HashMap::new();
        map.insert("Referer".into(), "https://example.com/".into());
        map.insert("Evil\r\nHeader".into(), "x".into());
        map.insert("Bad".into(), "val\r\nX-Injected: 1".into());
        let formatted = format_ffmpeg_headers(&map).unwrap();
        assert_eq!(formatted, "Referer: https://example.com/\r\n");
    }

    #[tokio::test]
    async fn relay_server_serves_ranges_head_dlna_headers_and_cleans_up() {
        let relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        let path = relay.allocate_temp_path("mp3");
        tokio::fs::write(&path, b"0123456789abcdef").await.unwrap();
        let url = relay
            .register_file("sess-1", path.clone(), "audio/mpeg".into(), 16, true)
            .await;

        let client = reqwest::Client::new();
        let head = client.head(&url).send().await.unwrap();
        assert_eq!(head.status(), 200);
        assert_eq!(head.headers().get("content-length").unwrap(), "16");
        assert!(head
            .headers()
            .get("contentFeatures.dlna.org")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("DLNA.ORG_PN=MP3;DLNA.ORG_OP=01;DLNA.ORG_CI=1"));

        let range = client
            .get(&url)
            .header("range", "bytes=4-7")
            .send()
            .await
            .unwrap();
        assert_eq!(range.status(), 206);
        assert_eq!(
            range.headers().get("content-range").unwrap(),
            "bytes 4-7/16"
        );
        assert_eq!(range.bytes().await.unwrap().as_ref(), b"4567");

        let bad_range = client
            .get(&url)
            .header("range", "bytes=50-60")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_range.status(), 416);

        relay.remove_session("sess-1").await;
        assert!(!path.exists());
        let missing = client.get(&url).send().await.unwrap();
        assert_eq!(missing.status(), 404);
        let missing_head = client.head(&url).send().await.unwrap();
        assert_eq!(missing_head.status(), 404);

        relay.shutdown().await;
    }

    #[test]
    fn embedded_bar_inset_detects_symmetric_dark_bars_only() {
        let side = 64;
        let mut img = vec![200u8; side * side];
        for row in 0..6 {
            img[row * side..(row + 1) * side].fill(5);
            let b = side - 1 - row;
            img[b * side..(b + 1) * side].fill(5);
        }
        assert_eq!(embedded_bar_inset(&img, side), 6);

        let mut asym = vec![200u8; side * side];
        for row in 0..10 {
            asym[row * side..(row + 1) * side].fill(0);
        }
        assert_eq!(embedded_bar_inset(&asym, side), 0);
    }

    #[tokio::test]
    async fn download_validated_audio_cleans_src_temp_on_failure_and_cancellation() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Serve 1 request that advertises a larger Content-Length than max_bytes.
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
            // Serve a second request that streams partial body and waits for cancellation.
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\nabcd")
                    .await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            max_media_bytes: 128,
            prepare_timeout: Duration::from_secs(3),
            ..FfmpegProcessorConfig::default()
        })
        .await
        .unwrap();

        let ctx = ProcessingContext {
            session_id: "cleanup-test".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };
        let media = PlaybackMedia::new(
            "s-clean",
            vec![PlaybackStream::url(
                format!("http://127.0.0.1:{}/big.opus", addr.port()),
                "audio/webm",
            )],
            StreamType::Buffered,
        );
        let err = proc.process(&ctx, media).await.unwrap_err();
        assert!(matches!(err, MediaProcessError::ProcessingFailed(_)));

        let temp_dir = proc
            .relay()
            .allocate_temp_path("chk")
            .parent()
            .unwrap()
            .to_path_buf();
        let remaining: Vec<_> = std::fs::read_dir(&temp_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext == "src" || ext == "mp3")
            })
            .collect();
        assert!(remaining.is_empty(), "temp files leaked: {remaining:?}");

        // Cancellation path also leaves zero .src files.
        let src_path = proc.relay().allocate_temp_path("src");
        let (tx, rx) = watch::channel(false);
        let cancel_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = tx.send(true);
        });
        let dl_res = {
            let mut guard = TempFileCleanup {
                path: Some(src_path.clone()),
            };
            let res = download_validated_audio(
                &format!("http://127.0.0.1:{}/slow.opus", addr.port()),
                &HashMap::new(),
                true,
                Duration::from_secs(3),
                1024,
                &src_path,
                &rx,
            )
            .await;
            if res.is_err() {
                drop(guard);
            } else {
                guard.path = None;
            }
            res
        };
        assert!(dl_res.is_err());
        assert!(!src_path.exists());
        let _ = cancel_handle.await;

        proc.shutdown().await;
        server.abort();
    }

    #[tokio::test]
    async fn send_validated_request_blocks_imds_redirect_and_fails_closed() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for resp in [
                "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-0/10\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ] {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let target = format!("http://127.0.0.1:{}/manifest.mpd", addr.port());
        let mode = ProbeMode::Get {
            allow_non_2xx: false,
        };
        assert!(send_validated_request(
            &target,
            &HashMap::new(),
            false,
            &[],
            Duration::from_secs(2),
            mode,
            None,
            false
        )
        .await
        .is_err());
        assert!(send_validated_request(
            &target,
            &HashMap::new(),
            true,
            &[],
            Duration::from_secs(2),
            mode,
            None,
            false
        )
        .await
        .is_err());
        assert!(send_validated_request(
            &target,
            &HashMap::new(),
            true,
            &[],
            Duration::from_secs(2),
            mode,
            None,
            false
        )
        .await
        .is_err());
        assert!(send_validated_request(
            &target,
            &HashMap::new(),
            true,
            &[],
            Duration::from_secs(2),
            mode,
            None,
            false
        )
        .await
        .is_ok());
        assert!(send_validated_request(
            &target,
            &HashMap::new(),
            true,
            &[],
            Duration::from_secs(2),
            mode,
            None,
            false
        )
        .await
        .is_err());

        server.abort();
    }

    #[tokio::test]
    async fn direct_fallback_filtering_inline_manifest_passthrough_and_relay_bind_host() {
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        // Explicit non-wildcard bind_host must not be overwritten by set_public_host_if_auto.
        proc.relay().set_public_host_if_auto("192.168.1.99");
        assert_eq!(proc.relay().public_origin().0, "127.0.0.1");

        // Index 0 needs relay (HTTPS on DLNA) while index 1 is direct-compatible (HTTP MP3):
        // processor filters out index 0 so index 0 cannot shadow index 1 in ProfileNegotiator.
        let dlna_caps = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            platform: vibecast_sdk::Platform::Other("dlna".into()),
            audio_codecs: vec!["mp3".into()],
            containers: vec!["mp3".into()],
            ..PlayerCapabilities::default()
        };
        let ctx_dlna = ProcessingContext {
            session_id: "s-filter".into(),
            app_id: "default-media".into(),
            capabilities: dlna_caps,
            http: reqwest::Client::new(),
        };
        let mixed = PlaybackMedia::new(
            "s-filter",
            vec![
                PlaybackStream::url("https://cdn.example/a.mp3", "audio/mpeg"),
                PlaybackStream::url("http://cdn.example/b.mp3", "audio/mpeg"),
            ],
            StreamType::Buffered,
        );
        let res = proc.process(&ctx_dlna, mixed).await.unwrap();
        assert_eq!(res.streams.len(), 1);
        assert_eq!(
            res.streams[0].source,
            StreamSource::Url("http://cdn.example/b.mp3".into())
        );

        // Unrestricted sink (empty containers) retains SegmentTemplate InlineManifest for PlayerBridge.
        let unrestricted = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            platform: Platform::Other("mpv".into()),
            audio_codecs: vec!["aac".into()],
            containers: Vec::new(),
            ..PlayerCapabilities::default()
        };
        let ctx_open = ProcessingContext {
            session_id: "s-open".into(),
            app_id: "default-media".into(),
            capabilities: unrestricted,
            http: reqwest::Client::new(),
        };
        let mpd_tmpl = PlaybackMedia::new(
            "s-open",
            vec![PlaybackStream::inline_manifest(
                r#"<MPD><Period><AdaptationSet mimeType="audio/mp4"><Representation id="1"><SegmentTemplate media="seg-$Number$.m4s"/></Representation></AdaptationSet></Period></MPD>"#,
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        let res_open = proc.process(&ctx_open, mpd_tmpl).await.unwrap();
        assert_eq!(res_open.streams.len(), 1);
        assert!(matches!(
            res_open.streams[0].source,
            StreamSource::InlineManifest(_)
        ));

        proc.shutdown().await;
    }

    fn minimal_bmp_4x2() -> Vec<u8> {
        let width: u32 = 4;
        let height: u32 = 2;
        let pixel_bytes: u32 = width * 3 * height; // 4px * 3B = 12B/row (4-byte aligned)
        let file_size: u32 = 54 + pixel_bytes;
        let mut out = Vec::with_capacity(file_size as usize);
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&file_size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&54u32.to_le_bytes());
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&24u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&pixel_bytes.to_le_bytes());
        out.extend_from_slice(&2835u32.to_le_bytes());
        out.extend_from_slice(&2835u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for i in 0..(width * height) {
            out.extend_from_slice(&[((i * 40) % 255) as u8, 80, 200]);
        }
        out
    }

    fn minimal_wav_pcm() -> Vec<u8> {
        let samples: u32 = 8820; // 0.2s @ 44100 Hz stereo 16-bit
        let data_bytes: u32 = samples * 4;
        let riff_size: u32 = 36 + data_bytes;
        let mut out = Vec::with_capacity(44 + data_bytes as usize);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&riff_size.to_le_bytes());
        out.extend_from_slice(b"WAVEfmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&44100u32.to_le_bytes());
        out.extend_from_slice(&(44100u32 * 4).to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&data_bytes.to_le_bytes());
        out.resize(44 + data_bytes as usize, 0);
        out
    }

    async fn spawn_test_media_http_server() -> (u16, tokio::task::JoinHandle<()>) {
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::get;

        let app = axum::Router::new()
            .route(
                "/cover.bmp",
                get(|| async {
                    (
                        [(axum::http::header::CONTENT_TYPE, "image/bmp")],
                        minimal_bmp_4x2(),
                    )
                }),
            )
            .route(
                "/redir-art",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(
                            axum::http::header::LOCATION,
                            "http://169.254.169.254/secret.png",
                        )],
                    )
                }),
            )
            .route(
                "/direct.mp3",
                get(|| async {
                    (
                        [(axum::http::header::CONTENT_TYPE, "audio/mpeg")],
                        b"ID3testmp3payload".to_vec(),
                    )
                }),
            )
            .route(
                "/track.wav",
                get(|| async {
                    (
                        [(axum::http::header::CONTENT_TYPE, "audio/wav")],
                        minimal_wav_pcm(),
                    )
                }),
            )
            .route(
                "/auth.wav",
                get(|headers: HeaderMap| async move {
                    if headers.get("x-custom-auth").and_then(|v| v.to_str().ok())
                        != Some("secret-42")
                    {
                        return (StatusCode::FORBIDDEN, Vec::<u8>::new()).into_response();
                    }
                    (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "audio/wav")],
                        minimal_wav_pcm(),
                    )
                        .into_response()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (port, handle)
    }

    #[tokio::test]
    async fn remote_artwork_normalized_on_direct_and_relayed_upnp_streams_and_fails_open() {
        let (port, srv_handle) = spawn_test_media_http_server().await;
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..Default::default()
        })
        .await
        .unwrap();

        let dlna_caps = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            platform: Platform::Other("dlna".into()),
            audio_codecs: vec!["mp3".into()],
            containers: vec!["mp3".into()],
            ..PlayerCapabilities::default()
        };

        // 1. Direct-compatible HTTP MP3 on Sonos still normalizes cover art onto MediaRelayServer.
        let direct_url = "http://198.51.100.10/direct.mp3".to_string();
        let mut media_direct = PlaybackMedia::new(
            "art-direct",
            vec![PlaybackStream::url(direct_url.clone(), "audio/mpeg")],
            StreamType::Buffered,
        );
        media_direct.images = vec![vibecast_sdk::MediaImage {
            url: format!("http://127.0.0.1:{port}/cover.bmp"),
            width: Some(4),
            height: Some(2),
        }];
        let ctx_sonos = ProcessingContext {
            session_id: "sess-art-direct".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };
        let out_direct = proc.process(&ctx_sonos, media_direct).await.unwrap();
        assert_eq!(out_direct.streams[0].source, StreamSource::Url(direct_url));
        assert!(out_direct.images[0]
            .url
            .starts_with(&proc.relay().base_url()));
        assert_eq!(out_direct.images[0].width, None);
        assert_eq!(out_direct.images[0].height, None);
        let art_resp = reqwest::get(&out_direct.images[0].url).await.unwrap();
        assert_eq!(art_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(art_resp.headers()["content-type"], "image/jpeg");
        assert!(art_resp
            .bytes()
            .await
            .unwrap()
            .starts_with(&[0xFF, 0xD8, 0xFF]));

        // 2. Relayed WAV->MP3 on DLNA serves both transcoded audio and normalized JPEG artwork.
        let mut media_relay = PlaybackMedia::new(
            "art-relay",
            vec![PlaybackStream::url(
                format!("http://127.0.0.1:{port}/track.wav"),
                "audio/wav",
            )],
            StreamType::Buffered,
        );
        media_relay.images = vec![vibecast_sdk::MediaImage {
            url: format!("http://127.0.0.1:{port}/cover.bmp"),
            width: None,
            height: None,
        }];
        let ctx_dlna = ProcessingContext {
            session_id: "sess-art-relay".into(),
            app_id: "default-media".into(),
            capabilities: dlna_caps.clone(),
            http: reqwest::Client::new(),
        };
        let out_relay = proc.process(&ctx_dlna, media_relay).await.unwrap();
        let StreamSource::Url(relayed_audio_url) = &out_relay.streams[0].source else {
            panic!("expected relayed url");
        };
        assert!(relayed_audio_url.starts_with(&proc.relay().base_url()));
        assert!(out_relay.images[0]
            .url
            .starts_with(&proc.relay().base_url()));
        let audio_resp = reqwest::get(relayed_audio_url).await.unwrap();
        assert_eq!(audio_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(audio_resp.headers()["content-type"], "audio/mpeg");
        assert!(!audio_resp.bytes().await.unwrap().is_empty());

        // 3. Failing non-SSRF artwork (404) fails open while audio relay still succeeds.
        let missing_art = format!("http://127.0.0.1:{port}/missing.png");
        let mut media_fail_open = PlaybackMedia::new(
            "art-failopen",
            vec![PlaybackStream::url(
                format!("http://127.0.0.1:{port}/track.wav"),
                "audio/wav",
            )],
            StreamType::Buffered,
        );
        media_fail_open.images = vec![vibecast_sdk::MediaImage {
            url: missing_art.clone(),
            width: None,
            height: None,
        }];
        let ctx_fail = ProcessingContext {
            session_id: "sess-art-fail".into(),
            app_id: "default-media".into(),
            capabilities: dlna_caps,
            http: reqwest::Client::new(),
        };
        let out_fail = proc.process(&ctx_fail, media_fail_open).await.unwrap();
        assert_eq!(out_fail.images[0].url, missing_art);
        assert!(matches!(
            &out_fail.streams[0].source,
            StreamSource::Url(u) if u.starts_with(&proc.relay().base_url())
        ));

        // 4. Strip SSRF-rejected and HTTP-redirecting artwork URLs (fail closed) on UPnP streams.
        let mut media_ssrf_art = PlaybackMedia::new(
            "art-ssrf",
            vec![PlaybackStream::url(
                "http://198.51.100.10/direct.mp3".to_string(),
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        media_ssrf_art.images = vec![vibecast_sdk::MediaImage {
            url: "http://169.254.169.254/latest/meta-data/".into(),
            width: None,
            height: None,
        }];
        let out_ssrf = proc.process(&ctx_sonos, media_ssrf_art).await.unwrap();
        assert!(out_ssrf.images.is_empty());

        let mut media_redir_art = PlaybackMedia::new(
            "art-redir",
            vec![PlaybackStream::url(
                "http://198.51.100.10/direct.mp3".to_string(),
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        media_redir_art.images = vec![vibecast_sdk::MediaImage {
            url: format!("http://127.0.0.1:{port}/redir-art"),
            width: None,
            height: None,
        }];
        let out_redir = proc.process(&ctx_sonos, media_redir_art).await.unwrap();
        assert!(out_redir.images.is_empty());

        // 5. Non-UPnP platforms (e.g. mpv) leave artwork untouched and on_session_stop cleans up.
        let mut media_mpv = PlaybackMedia::new(
            "art-mpv",
            vec![PlaybackStream::url(
                format!("http://127.0.0.1:{port}/direct.mp3"),
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        let raw_cover = format!("http://127.0.0.1:{port}/cover.bmp");
        media_mpv.images = vec![vibecast_sdk::MediaImage {
            url: raw_cover.clone(),
            width: None,
            height: None,
        }];
        let ctx_mpv = ProcessingContext {
            session_id: "sess-art-mpv".into(),
            app_id: "default-media".into(),
            capabilities: PlayerCapabilities {
                sink_kind: SinkKind::Audio,
                platform: Platform::Other("mpv".into()),
                audio_codecs: vec!["mp3".into()],
                containers: vec!["mp3".into()],
                ..PlayerCapabilities::default()
            },
            http: reqwest::Client::new(),
        };
        let out_mpv = proc.process(&ctx_mpv, media_mpv).await.unwrap();
        assert_eq!(out_mpv.images[0].url, raw_cover);

        proc.on_session_stop(&ctx_sonos.session_id).await;
        let evicted_art = reqwest::get(&out_direct.images[0].url).await.unwrap();
        assert_eq!(evicted_art.status(), reqwest::StatusCode::NOT_FOUND);

        proc.shutdown().await;
        srv_handle.abort();
    }

    #[tokio::test]
    async fn process_forwards_stream_request_headers_and_relays_unauthenticated() {
        let (port, srv_handle) = spawn_test_media_http_server().await;
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..Default::default()
        })
        .await
        .unwrap();

        let stream = PlaybackStream::url(format!("http://127.0.0.1:{port}/auth.wav"), "audio/wav")
            .with_request_header("X-Custom-Auth", "secret-42");
        let media = PlaybackMedia::new("auth-relay", vec![stream], StreamType::Buffered);
        let ctx = ProcessingContext {
            session_id: "sess-auth".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };

        let out = proc.process(&ctx, media).await.unwrap();
        let StreamSource::Url(relay_url) = &out.streams[0].source else {
            panic!("expected relay URL");
        };
        assert!(relay_url.starts_with(&proc.relay().base_url()));
        let resp = reqwest::get(relay_url).await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.headers()["content-type"], "audio/wav");
        assert!(!resp.bytes().await.unwrap().is_empty());

        proc.shutdown().await;
        srv_handle.abort();
    }

    #[tokio::test]
    async fn remove_url_on_cancelled_job_preserves_superseding_session_relay_files() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("job1.mp3");
        let f2 = dir.path().join("job2.mp3");
        std::fs::write(&f1, b"old-job-bytes").unwrap();
        std::fs::write(&f2, b"new-job-bytes").unwrap();

        let relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        let url1 = relay
            .register_file("same-sess", f1, "audio/mpeg".into(), 13, false)
            .await;
        let url2 = relay
            .register_file("same-sess", f2, "audio/mpeg".into(), 13, false)
            .await;

        // Removing the cancelled job's URL must leave the superseding job's file intact for the session.
        relay.remove_url(&url1).await;
        let r1 = reqwest::get(&url1).await.unwrap();
        assert_eq!(r1.status(), reqwest::StatusCode::NOT_FOUND);
        let r2 = reqwest::get(&url2).await.unwrap();
        assert_eq!(r2.status(), reqwest::StatusCode::OK);
        assert_eq!(r2.bytes().await.unwrap().as_ref(), b"new-job-bytes");

        relay.remove_session("same-sess").await;
        let r2_after = reqwest::get(&url2).await.unwrap();
        assert_eq!(r2_after.status(), reqwest::StatusCode::NOT_FOUND);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_stalled_cover_does_not_hold_back_ready_audio() {
        let (port, srv_handle) = spawn_test_media_http_server().await;
        // Its backlog accepts connections and nothing answers them.
        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cover = format!("http://{}/cover.jpg", stalled.local_addr().unwrap());
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..Default::default()
        })
        .await
        .unwrap();

        let load = |session: &str, url: String, content_type: &str| {
            let mut media = PlaybackMedia::new(
                session,
                vec![PlaybackStream::url(url, content_type)],
                StreamType::Buffered,
            );
            media.images = vec![vibecast_sdk::MediaImage {
                url: cover.clone(),
                width: None,
                height: None,
            }];
            let ctx = ProcessingContext {
                session_id: session.into(),
                app_id: "default-media".into(),
                capabilities: sonos_caps(),
                http: reqwest::Client::new(),
            };
            let proc = &proc;
            async move { proc.process(&ctx, media).await.unwrap() }
        };
        let relayed = format!("http://127.0.0.1:{port}/track.wav");
        let loads = async {
            tokio::join!(
                load("direct", "http://198.51.100.10/a.mp3".into(), "audio/mpeg"),
                load("relayed", relayed, "audio/x-unknown"),
            )
        };
        // The artwork fetch alone gives up only after 8 s.
        let (direct, relayed) = tokio::time::timeout(Duration::from_secs(7), loads)
            .await
            .expect("both loads finish without the cover");
        assert_eq!(direct.images[0].url, cover);
        assert_eq!(relayed.images[0].url, cover);
        assert!(matches!(
            &relayed.streams[0].source,
            StreamSource::Url(url) if url.starts_with(&proc.relay().base_url())
        ));
        srv_handle.abort();
    }

    #[tokio::test]
    async fn process_fails_promptly_and_cleans_artwork_when_relay_fails_with_valid_cover() {
        use axum::http::StatusCode;
        use axum::routing::get;

        let proc = Arc::new(
            FfmpegAudioProcessor::start(FfmpegProcessorConfig {
                bind_host: "127.0.0.1".into(),
                allow_loopback_sources: true,
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let art_gate = Arc::new(tokio::sync::Notify::new());
        let proc_srv = Arc::clone(&proc);
        let art_gate_srv = Arc::clone(&art_gate);
        let app = axum::Router::new()
            .route(
                "/cover.bmp",
                get(|| async {
                    (
                        [(axum::http::header::CONTENT_TYPE, "image/bmp")],
                        minimal_bmp_4x2(),
                    )
                }),
            )
            .route(
                "/hanging-cover.bmp",
                get(move || {
                    let g = Arc::clone(&art_gate_srv);
                    async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), g.notified()).await;
                        (
                            [(axum::http::header::CONTENT_TYPE, "image/bmp")],
                            minimal_bmp_4x2(),
                        )
                    }
                }),
            )
            .route(
                "/slow-missing.ogg",
                get(move || {
                    let p = Arc::clone(&proc_srv);
                    async move {
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                        while tokio::time::Instant::now() < deadline {
                            let registered = std::fs::read_dir(p.relay().temp_root())
                                .map(|d| {
                                    d.filter_map(Result::ok).any(|e| {
                                        e.path().extension().and_then(|s| s.to_str()) == Some("jpg")
                                    })
                                })
                                .unwrap_or(false);
                            if registered {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        StatusCode::NOT_FOUND
                    }
                }),
            )
            .route("/missing.ogg", get(|| async { StatusCode::NOT_FOUND }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ctx = ProcessingContext {
            session_id: "sess-fail-art-clean".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };

        // Case A: Artwork registers first (art_done == Some(Some(_))) before audio fails -> remove_url cleans up.
        let mut media_art_first = PlaybackMedia::new(
            "fail-relay-art-first",
            vec![PlaybackStream::url(
                format!("http://127.0.0.1:{port}/slow-missing.ogg"),
                "audio/ogg",
            )],
            StreamType::Buffered,
        );
        media_art_first.images = vec![vibecast_sdk::MediaImage {
            url: format!("http://127.0.0.1:{port}/cover.bmp"),
            width: None,
            height: None,
        }];
        let err_a = proc.process(&ctx, media_art_first).await.unwrap_err();
        assert!(matches!(err_a, MediaProcessError::Upstream(_)));
        assert_eq!(
            std::fs::read_dir(proc.relay().temp_root()).unwrap().count(),
            0
        );

        // Case B: Audio fails immediately while artwork fetch hangs -> returns promptly without waiting 5s.
        let mut media_audio_first = PlaybackMedia::new(
            "fail-relay-audio-first",
            vec![PlaybackStream::url(
                format!("http://127.0.0.1:{port}/missing.ogg"),
                "audio/ogg",
            )],
            StreamType::Buffered,
        );
        media_audio_first.images = vec![vibecast_sdk::MediaImage {
            url: format!("http://127.0.0.1:{port}/hanging-cover.bmp"),
            width: None,
            height: None,
        }];
        let start = tokio::time::Instant::now();
        let err_b = proc.process(&ctx, media_audio_first).await.unwrap_err();
        assert!(matches!(err_b, MediaProcessError::Upstream(_)));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "process waited on hanging artwork: {:?}",
            start.elapsed()
        );
        art_gate.notify_waiters();
        assert_eq!(
            std::fs::read_dir(proc.relay().temp_root()).unwrap().count(),
            0
        );

        proc.shutdown().await;
        srv_handle.abort();
    }

    #[tokio::test]
    async fn concurrent_process_superseding_same_session_preserves_new_relay_file() {
        use axum::routing::get;

        let entered = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Notify::new());
        let entered_srv = Arc::clone(&entered);
        let gate_srv = Arc::clone(&gate);
        let app = axum::Router::new()
            .route(
                "/gated.wav",
                get(move || {
                    let e = Arc::clone(&entered_srv);
                    let g = Arc::clone(&gate_srv);
                    async move {
                        e.notify_one();
                        let _ = tokio::time::timeout(Duration::from_secs(5), g.notified()).await;
                        (
                            [(axum::http::header::CONTENT_TYPE, "audio/wav")],
                            minimal_wav_pcm(),
                        )
                    }
                }),
            )
            .route(
                "/track.wav",
                get(|| async {
                    (
                        [(axum::http::header::CONTENT_TYPE, "audio/wav")],
                        minimal_wav_pcm(),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let proc = Arc::new(
            FfmpegAudioProcessor::start(FfmpegProcessorConfig {
                bind_host: "127.0.0.1".into(),
                allow_loopback_sources: true,
                ..Default::default()
            })
            .await
            .unwrap(),
        );

        let ctx = ProcessingContext {
            session_id: "sess-race".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };
        let proc1 = Arc::clone(&proc);
        let ctx1 = ctx.clone();
        let job1 = tokio::spawn(async move {
            let media1 = PlaybackMedia::new(
                "job-1",
                vec![PlaybackStream::url(
                    format!("http://127.0.0.1:{port}/gated.wav"),
                    "audio/wav",
                )],
                StreamType::Buffered,
            );
            proc1.process(&ctx1, media1).await
        });

        tokio::time::timeout(Duration::from_secs(3), entered.notified())
            .await
            .expect("job1 never hit gated audio route");

        let media2 = PlaybackMedia::new(
            "job-2",
            vec![PlaybackStream::url(
                format!("http://127.0.0.1:{port}/track.wav"),
                "audio/wav",
            )],
            StreamType::Buffered,
        );
        let out2 = proc.process(&ctx, media2).await.unwrap();
        gate.notify_waiters();

        let err1 = job1.await.unwrap().unwrap_err();
        assert!(matches!(err1, MediaProcessError::ProcessingFailed(_)));

        let StreamSource::Url(relay_url2) = &out2.streams[0].source else {
            panic!("expected relay URL for job 2");
        };
        let resp2 = reqwest::get(relay_url2).await.unwrap();
        assert_eq!(resp2.status(), reqwest::StatusCode::OK);
        assert!(!resp2.bytes().await.unwrap().is_empty());

        proc.shutdown().await;
        srv_handle.abort();
    }

    #[tokio::test]
    async fn loopback_artwork_rejected_when_allow_loopback_sources_false() {
        let (port, srv_handle) = spawn_test_media_http_server().await;
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: false,
            ..Default::default()
        })
        .await
        .unwrap();

        let mut media = PlaybackMedia::new(
            "no-loopback-art",
            vec![PlaybackStream::url(
                "http://198.51.100.10/direct.mp3".to_string(),
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        media.images = vec![vibecast_sdk::MediaImage {
            url: format!("http://127.0.0.1:{port}/cover.bmp"),
            width: None,
            height: None,
        }];
        let ctx = ProcessingContext {
            session_id: "sess-no-loopback-art".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };
        let out = proc.process(&ctx, media).await.unwrap();
        assert!(
            out.images.is_empty(),
            "loopback artwork must fail closed when allow_loopback_sources=false"
        );

        proc.shutdown().await;
        srv_handle.abort();
    }

    #[tokio::test]
    async fn custom_remote_pull_platform_normalizes_artwork_and_cancels_on_stop() {
        use axum::routing::get;

        let art_entered = Arc::new(tokio::sync::Notify::new());
        let art_gate = Arc::new(tokio::sync::Notify::new());
        let art_entered_srv = Arc::clone(&art_entered);
        let art_gate_srv = Arc::clone(&art_gate);
        let app = axum::Router::new()
            .route(
                "/cover.bmp",
                get(|| async {
                    (
                        [(axum::http::header::CONTENT_TYPE, "image/bmp")],
                        minimal_bmp_4x2(),
                    )
                }),
            )
            .route(
                "/gated-cover.bmp",
                get(move || {
                    let e = Arc::clone(&art_entered_srv);
                    let g = Arc::clone(&art_gate_srv);
                    async move {
                        e.notify_one();
                        let _ = tokio::time::timeout(Duration::from_secs(5), g.notified()).await;
                        (
                            [(axum::http::header::CONTENT_TYPE, "image/bmp")],
                            minimal_bmp_4x2(),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let proc = Arc::new(
            FfmpegAudioProcessor::start(FfmpegProcessorConfig {
                bind_host: "127.0.0.1".into(),
                allow_loopback_sources: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .with_remote_pull_platforms(["heos"]),
        );

        let heos_caps = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            platform: Platform::Other("heos".into()),
            audio_codecs: vec!["mp3".into()],
            containers: vec!["mp3".into()],
            ..PlayerCapabilities::default()
        };

        // 1. Custom platform normalizes square cover onto relay for direct MP3.
        let mut media_heos = PlaybackMedia::new(
            "heos-art",
            vec![PlaybackStream::url(
                "http://198.51.100.10/direct.mp3".to_string(),
                "audio/mpeg",
            )],
            StreamType::Buffered,
        );
        media_heos.images = vec![vibecast_sdk::MediaImage {
            url: format!("http://127.0.0.1:{port}/cover.bmp"),
            width: None,
            height: None,
        }];
        let ctx_heos = ProcessingContext {
            session_id: "sess-heos".into(),
            app_id: "default-media".into(),
            capabilities: heos_caps.clone(),
            http: reqwest::Client::new(),
        };
        let out = proc.process(&ctx_heos, media_heos).await.unwrap();
        assert!(out.images[0].url.starts_with(&proc.relay().base_url()));

        // 2. Cancelling via on_session_stop during direct-path artwork prep fails closed cleanly.
        let proc_cancel = Arc::clone(&proc);
        let job = tokio::spawn(async move {
            let mut media_cancel = PlaybackMedia::new(
                "heos-cancel",
                vec![PlaybackStream::url(
                    "http://198.51.100.10/direct.mp3".to_string(),
                    "audio/mpeg",
                )],
                StreamType::Buffered,
            );
            media_cancel.images = vec![vibecast_sdk::MediaImage {
                url: format!("http://127.0.0.1:{port}/gated-cover.bmp"),
                width: None,
                height: None,
            }];
            let ctx_cancel = ProcessingContext {
                session_id: "sess-heos-cancel".into(),
                app_id: "default-media".into(),
                capabilities: heos_caps,
                http: reqwest::Client::new(),
            };
            proc_cancel.process(&ctx_cancel, media_cancel).await
        });
        tokio::time::timeout(Duration::from_secs(3), art_entered.notified())
            .await
            .expect("artwork gate not reached");
        proc.on_session_stop("sess-heos-cancel").await;
        art_gate.notify_waiters();
        let cancel_err = job.await.unwrap().unwrap_err();
        assert!(matches!(cancel_err, MediaProcessError::ProcessingFailed(_)));

        proc.shutdown().await;
        srv_handle.abort();
    }

    /// A one-second fragmented-MP4 AAC file, like YouTube's DASH audio.
    async fn fragmented_m4a() -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("frag.m4a");
        let status = tokio::process::Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "sine=d=1",
            ])
            .args([
                "-c:a",
                "aac",
                "-f",
                "mp4",
                "-movflags",
                "frag_keyframe+empty_moov",
            ])
            .arg(&out)
            .status()
            .await
            .unwrap();
        assert!(status.success());
        tokio::fs::read(&out).await.unwrap()
    }

    /// Serves `body` only to requests that carry a `Range`, so a range-less
    /// download fails fast (googlevideo throttles those instead).
    async fn spawn_range_only_server(body: Vec<u8>) -> (u16, tokio::task::JoinHandle<()>) {
        use axum::http::{header, HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::get;

        let app = axum::Router::new().route(
            "/videoplayback",
            get(move |headers: HeaderMap| {
                let body = body.clone();
                async move {
                    if !headers.contains_key(header::RANGE) {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    let range = format!("bytes 0-{}/{}", body.len() - 1, body.len());
                    (
                        StatusCode::PARTIAL_CONTENT,
                        [
                            (header::CONTENT_TYPE, "audio/mp4".to_string()),
                            (header::CONTENT_RANGE, range),
                        ],
                        body,
                    )
                        .into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (port, handle)
    }

    fn youtube_style_audio_mpd(base_url: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">
  <Period>
    <AdaptationSet id="audio" contentType="audio" mimeType="audio/mp4">
      <Representation id="140" codecs="mp4a.40.2" bandwidth="128000">
        <BaseURL>{base_url}</BaseURL>
        <SegmentBase indexRange="0-1"><Initialization range="0-1"/></SegmentBase>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#
        )
    }

    #[tokio::test]
    async fn relay_fetches_dash_audio_with_a_range_and_serves_a_progressive_m4a() {
        let (port, server) = spawn_range_only_server(fragmented_m4a().await).await;
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let media = PlaybackMedia::new(
            "yt",
            vec![PlaybackStream::inline_manifest(
                youtube_style_audio_mpd(&format!("http://127.0.0.1:{port}/videoplayback?itag=140")),
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        let ctx = ProcessingContext {
            session_id: "sess-yt".into(),
            app_id: "youtube".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };

        let out = proc.process(&ctx, media).await.unwrap();
        let StreamSource::Url(relay_url) = &out.streams[0].source else {
            panic!("expected a relay URL");
        };
        assert!(
            relay_url.starts_with(&proc.relay().base_url()),
            "{relay_url}"
        );
        assert_eq!(out.streams[0].content_type, "audio/mp4");

        // Expect a non-fragmented m4a with moov before mdat.
        let body = reqwest::get(relay_url)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let find = |tag: &[u8]| body.windows(4).position(|w| w == tag);
        assert_eq!(find(b"moof"), None, "still fragmented");
        assert!(
            find(b"moov").unwrap() < find(b"mdat").unwrap(),
            "index not at front"
        );

        proc.shutdown().await;
        server.abort();
    }

    #[tokio::test]
    async fn remote_pull_sinks_never_get_dash_extracted_audio_directly() {
        // `.invalid` never resolves, so relaying this URL fails while passing it
        // through directly would succeed. An error therefore proves process()
        // chose the relay.
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let media = PlaybackMedia::new(
            "yt",
            vec![PlaybackStream::inline_manifest(
                youtube_style_audio_mpd("https://media.invalid/videoplayback?itag=140"),
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        let ctx = ProcessingContext {
            session_id: "sess-sonos".into(),
            app_id: "youtube".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };

        // The relay's outbound DNS check rejects the unresolvable host.
        let result = proc.process(&ctx, media).await;
        assert!(
            matches!(&result, Err(MediaProcessError::Upstream(_))),
            "expected the relay's DNS check to reject the source, got: {:?}",
            result.map(|media| media.streams)
        );
        proc.shutdown().await;
    }

    #[tokio::test]
    async fn other_sinks_still_get_dash_extracted_audio_directly() {
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let media = PlaybackMedia::new(
            "yt",
            vec![PlaybackStream::inline_manifest(
                youtube_style_audio_mpd("https://media.invalid/videoplayback?itag=140"),
                "application/dash+xml",
            )],
            StreamType::Buffered,
        );
        let ctx = ProcessingContext {
            session_id: "sess-mpv".into(),
            app_id: "youtube".into(),
            capabilities: PlayerCapabilities {
                sink_kind: SinkKind::Audio,
                platform: Platform::Other("mpv".to_string()),
                audio_codecs: vec!["aac".into()],
                ..PlayerCapabilities::default()
            },
            http: reqwest::Client::new(),
        };

        let out = proc.process(&ctx, media).await.unwrap();
        assert!(matches!(
            &out.streams[0].source,
            StreamSource::Url(url) if url == "https://media.invalid/videoplayback?itag=140"
        ));
        proc.shutdown().await;
    }

    /// Serves `body` honouring the requested start offset, but at most `cap`
    /// bytes per response, as servers that cap open-ended ranges do.
    async fn spawn_capped_range_server(
        body: Vec<u8>,
        cap: usize,
        delay: Duration,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        use axum::http::{header, HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::get;

        let app = axum::Router::new().route(
            "/capped",
            get(move |headers: HeaderMap| {
                let body = body.clone();
                async move {
                    tokio::time::sleep(delay).await;
                    let start: usize = headers
                        .get(header::RANGE)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.strip_prefix("bytes="))
                        .and_then(|v| v.strip_suffix('-'))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let end = (start + cap).min(body.len());
                    let range = format!("bytes {start}-{}/{}", end - 1, body.len());
                    (
                        StatusCode::PARTIAL_CONTENT,
                        [(header::CONTENT_RANGE, range)],
                        body[start..end].to_vec(),
                    )
                        .into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (port, handle)
    }

    #[tokio::test]
    async fn download_follows_capped_partial_responses_to_the_end() {
        let body: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let (port, server) = spawn_capped_range_server(body.clone(), 3_000, Duration::ZERO).await;
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("src");
        let (_tx, rx) = watch::channel(false);

        download_validated_audio(
            &format!("http://127.0.0.1:{port}/capped"),
            &HashMap::new(),
            true,
            Duration::from_secs(5),
            1 << 20,
            &dest,
            &rx,
        )
        .await
        .unwrap();

        let got = std::fs::read(&dest).unwrap();
        assert_eq!(got.len(), body.len(), "download stopped early");
        assert!(got == body, "downloaded bytes differ from the source");
        server.abort();
    }

    #[tokio::test]
    async fn download_gives_up_when_capped_parts_outlast_the_timeout() {
        // Ten 200 ms parts against a 1 s budget: each part alone fits, all do not.
        let body = vec![7u8; 10_000];
        let (port, server) =
            spawn_capped_range_server(body, 1_000, Duration::from_millis(200)).await;
        let dir = tempfile::tempdir().unwrap();
        let (_tx, rx) = watch::channel(false);

        let started = std::time::Instant::now();
        let result = download_validated_audio(
            &format!("http://127.0.0.1:{port}/capped"),
            &HashMap::new(),
            true,
            Duration::from_secs(1),
            1 << 20,
            &dir.path().join("src"),
            &rx,
        )
        .await;

        assert!(
            matches!(result, Err(MediaProcessError::Upstream(_))),
            "{result:?}"
        );
        // The one deadline covers every part: it fails near 1 s, not after all ten (2 s).
        assert!(
            started.elapsed() < Duration::from_millis(1_800),
            "{:?}",
            started.elapsed()
        );
        server.abort();
    }

    #[derive(Debug)]
    struct TestByteSource {
        data: bytes::Bytes,
        advertise_len: bool,
    }

    #[async_trait]
    impl MediaByteSource for TestByteSource {
        fn len(&self) -> Option<u64> {
            self.advertise_len.then_some(self.data.len() as u64)
        }

        async fn read_range(
            &self,
            start: u64,
            end_exclusive: Option<u64>,
        ) -> Result<bytes::Bytes, vibecast_sdk::MediaByteError> {
            let start = start as usize;
            if start > self.data.len() {
                return Ok(bytes::Bytes::new());
            }
            let end = end_exclusive
                .map(|e| (e as usize).min(self.data.len()))
                .unwrap_or(self.data.len());
            Ok(self.data.slice(start..end))
        }
    }

    #[tokio::test]
    async fn download_byte_source_respects_bounds_and_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let data = bytes::Bytes::from((0..5000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>());
        let source: Arc<dyn MediaByteSource> = Arc::new(TestByteSource {
            data: data.clone(),
            advertise_len: true,
        });
        let dest = dir.path().join("ok.src");
        let (_tx, rx) = watch::channel(false);
        download_byte_source(source.clone(), Duration::from_secs(5), 10_000, &dest, &rx)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), data.as_ref());

        // Rejects oversized source up front.
        let too_big_dest = dir.path().join("big.src");
        let err = download_byte_source(
            source.clone(),
            Duration::from_secs(5),
            100,
            &too_big_dest,
            &rx,
        )
        .await;
        assert!(err.is_err());

        // Rejects cancelled read immediately.
        let (cancel_tx, cancel_rx) = watch::channel(true);
        let _ = cancel_tx;
        let cancel_dest = dir.path().join("cancel.src");
        let err = download_byte_source(
            source,
            Duration::from_secs(5),
            10_000,
            &cancel_dest,
            &cancel_rx,
        )
        .await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn processor_adapts_byte_source_onto_relay_and_cleans_up_on_stop() {
        // Skip gracefully if ffmpeg is not installed in the test environment.
        let ffmpeg_ok = std::process::Command::new("ffmpeg")
            .arg("-version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ffmpeg_ok {
            return;
        }

        // Synthesize a tiny valid WAV buffer using ffmpeg.
        let synth = std::process::Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=0.2",
                "-f",
                "wav",
                "pipe:1",
            ])
            .output()
            .unwrap();
        assert!(synth.status.success());

        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            public_host: Some("127.0.0.1".into()),
            ..FfmpegProcessorConfig::default()
        })
        .await
        .unwrap();

        let source: Arc<dyn MediaByteSource> = Arc::new(TestByteSource {
            data: bytes::Bytes::from(synth.stdout),
            advertise_len: true,
        });
        let media = PlaybackMedia::new(
            "bs-session",
            vec![PlaybackStream::byte_source(source, "audio/wav")],
            StreamType::Buffered,
        );
        let ctx = ProcessingContext {
            session_id: "bs-session".into(),
            app_id: "CC32E753".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };

        let out = proc.process(&ctx, media).await.unwrap();
        let StreamSource::Url(relay_url) = &out.streams[0].source else {
            panic!("expected ByteSource to be rewritten to relay URL");
        };
        assert!(relay_url.starts_with(&proc.relay().base_url()));

        let resp = reqwest::get(relay_url).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert!(!resp.bytes().await.unwrap().is_empty());

        proc.on_session_stop("bs-session").await;
        let after = reqwest::get(relay_url).await.unwrap();
        assert_eq!(after.status(), 404);

        // "Audio" that is really a playlist must not make ffmpeg read other files.
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("private.m4a");
        let synth = std::process::Command::new("ffmpeg")
            .args(["-nostdin", "-loglevel", "error", "-f", "lavfi", "-i"])
            .args(["sine=duration=0.2", "-c:a", "aac"])
            .arg(&secret)
            .status()
            .unwrap();
        assert!(synth.success());
        let mpd = format!(
            r#"<?xml version="1.0"?><MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" profiles="urn:mpeg:dash:profile:isoff-on-demand:2011" mediaPresentationDuration="PT1S"><Period><AdaptationSet mimeType="audio/mp4"><Representation id="1" bandwidth="1000" codecs="mp4a.40.2"><BaseURL>{}</BaseURL></Representation></AdaptationSet></Period></MPD>"#,
            secret.display()
        );
        let disguised = PlaybackMedia::new(
            "disguised",
            vec![PlaybackStream::byte_source(
                Arc::new(TestByteSource {
                    data: mpd.into(),
                    advertise_len: true,
                }),
                "audio/x-foo",
            )],
            StreamType::Buffered,
        );
        let ctx = ProcessingContext {
            session_id: "disguised".into(),
            ..ctx
        };
        assert!(proc.process(&ctx, disguised).await.is_err());

        proc.shutdown().await;
    }

    #[test]
    fn every_mime_of_a_supported_container_is_copied() {
        let caps = PlayerCapabilities {
            containers: vec!["ogg".into(), "wav".into()],
            audio_codecs: vec!["opus".into(), "vorbis".into()],
            ..PlayerCapabilities::default()
        };
        let vorbis_only = PlayerCapabilities {
            audio_codecs: vec!["vorbis".into()],
            ..caps.clone()
        };
        assert!(matches!(
            select_encoding("audio/opus", &vorbis_only),
            AudioTranscodeProfile::Mp3
        ));
        for mime in [
            "audio/opus",
            "application/ogg",
            "audio/wave",
            "audio/vnd.wave",
        ] {
            assert!(
                matches!(
                    select_encoding(mime, &caps),
                    AudioTranscodeProfile::Copy { .. }
                ),
                "{mime} was re-encoded"
            );
        }
        let any = PlayerCapabilities {
            containers: ["ogg", "mp3", "mp4", "aac", "webm"].map(Into::into).into(),
            ..caps
        };
        for (given, announced) in [
            ("audio/ogg; codecs=\"opus\"\r\n", "audio/ogg; codecs=opus"),
            ("audio/opus", "audio/opus"),
            ("audio/mp3", "audio/mpeg"),
        ] {
            assert_eq!(select_encoding(given, &any).mime_type(), announced);
        }
        // Opus in MP4, raw ADTS and video files are not copied into an audio container.
        for mime in [
            "audio/mp4; codecs=opus",
            "audio/aac",
            "video/mp4",
            "video/webm",
        ] {
            assert!(matches!(
                select_encoding(mime, &any),
                AudioTranscodeProfile::Mp3
            ));
        }
    }

    #[tokio::test]
    async fn a_playlist_that_ffmpeg_cannot_fetch_is_an_upstream_failure() {
        // Fails like ffmpeg does when the origin refuses the playlist.
        let processor = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            ffmpeg_bin: "false".into(),
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..FfmpegProcessorConfig::default()
        })
        .await
        .unwrap();
        let stream = PlaybackStream::url("http://127.0.0.1:9/a.m3u8", "application/x-mpegurl");
        let media = PlaybackMedia::new("s", vec![stream], StreamType::Buffered);
        let ctx = ProcessingContext::new("s", "app", sonos_caps());
        let error = processor.process(&ctx, media).await.unwrap_err();
        let error = MediaResolveError::from(error);
        assert_eq!(error.code, MediaResolveCode::UpstreamFailure);
        processor.shutdown().await;
    }

    #[tokio::test]
    async fn an_origin_error_is_reported_as_the_origins() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dest = tempfile::NamedTempFile::new().unwrap();
        let (_cancel, cancel_rx) = watch::channel(false);
        for (status, code) in [
            ("503 Busy", MediaResolveCode::UpstreamFailure),
            ("404 Gone", MediaResolveCode::ContentUnavailable),
            // Without a Content-Range.
            ("206 Partial", MediaResolveCode::UpstreamFailure),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/a.mp3", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _ = socket.read(&mut [0; 4096]).await.unwrap();
                let reply = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n");
                socket.write_all(reply.as_bytes()).await.unwrap();
            });
            let error = download_validated_audio(
                &url,
                &HashMap::new(),
                true,
                Duration::from_secs(5),
                1024,
                &dest.path().to_path_buf(),
                &cancel_rx,
            )
            .await
            .unwrap_err();
            assert_eq!(MediaResolveError::from(error).code, code, "{status}");
        }
    }

    #[test]
    fn a_sink_without_vorbis_never_gets_it() {
        let opus_only = PlayerCapabilities {
            containers: vec!["ogg".into()],
            audio_codecs: vec!["opus".into()],
            ..sonos_caps()
        };
        for vorbis in [
            "audio/ogg",
            "audio/ogg; codecs=vorbis",
            "audio/ogg; Codecs=Vorbis",
        ] {
            assert!(select_encoding(vorbis, &opus_only).is_converted());
            assert!(needs_relay(
                "http://192.168.1.5/a.ogg",
                vorbis,
                false,
                &opus_only
            ));
        }
        assert!(!select_encoding("audio/ogg; codecs=flac", &opus_only).is_converted());
        assert!(!select_encoding("audio/ogg; codecs=opus", &opus_only).is_converted());
    }

    #[test]
    fn a_sink_without_opus_never_gets_opus_directly() {
        let vorbis_only = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            platform: Platform::Other("dlna".into()),
            audio_codecs: vec!["vorbis".into()],
            containers: vec!["ogg".into()],
            ..PlayerCapabilities::default()
        };
        for (mime, takes) in [
            ("audio/ogg", true),
            ("audio/opus", false),
            ("audio/ogg; codecs=\"opus\"", false),
        ] {
            assert_eq!(
                !needs_relay("http://192.168.1.5/a", mime, false, &vorbis_only),
                takes,
                "{mime}"
            );
            assert_eq!(
                !select_encoding(mime, &vorbis_only).is_converted(),
                takes,
                "{mime}"
            );
        }
    }
}

//! Pluggable FFmpeg media-processing stage for audio sinks.
//!
//! Resolves inline DASH manifests for audio sinks, selectively remuxes (`-c:a copy`)
//! or transcodes incompatible / loopback / HTTPS / authenticated audio streams via
//! `ffmpeg` into a bounded temporary file served over [`MediaRelayServer`], and
//! tears down active children on `MediaProcessor::on_session_stop`.

#![forbid(unsafe_code)]

mod dash;
mod relay;

use std::collections::HashMap;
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
use vibecast_sdk::{
    base_mime, infer_container, is_loopback_host_str, is_video_mime, validate_outbound_dns,
    validate_outbound_url, MediaProcessError, MediaProcessor, PlaybackMedia, PlaybackStream,
    Platform, PlayerCapabilities, ProcessingContext, StreamSource, StreamType,
};

pub use dash::{extract_audio_from_inline_mpd, extract_audio_from_inline_mpd_with_policy};
pub use relay::{local_address_for, normalize_ip, GuardedListener, MediaRelayServer};
pub use vibecast_audio_common::{
    collect_stderr, drain_capped, embedded_bar_inset, format_ffmpeg_headers,
    prepare_square_artwork, prepare_square_artwork_with_policy, strip_proxy_env,
};

const MAX_STDERR_CAPTURE_BYTES: usize = 64 * 1024;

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
            Self::Mp3 => &["-c:a", "libmp3lame", "-b:a", "192k", "-ar", "44100", "-ac", "2"],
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

/// Copy-eligible containers matching `cast_audio_lab/dlna_media.py::COPY_FORMATS`.
fn copy_format_for(mime: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match mime {
        "audio/mpeg" | "audio/mp3" => Some(("mp3", "mp3", "mp3")),
        "audio/mp4" | "audio/m4a" | "audio/x-m4a" => Some(("ipod", "m4a", "mp4")),
        "audio/flac" | "audio/x-flac" => Some(("flac", "flac", "flac")),
        "audio/wav" | "audio/x-wav" => Some(("wav", "wav", "wav")),
        "audio/webm" => Some(("webm", "webm", "webm")),
        "audio/ogg" => Some(("ogg", "ogg", "ogg")),
        _ => None,
    }
}

/// Select `-c:a copy` if the container is copyable and accepted by `capabilities`,
/// otherwise transcode to MP3.
#[must_use]
pub fn select_encoding(mime_type: &str, capabilities: &PlayerCapabilities) -> AudioTranscodeProfile {
    let base = base_mime(mime_type).to_ascii_lowercase();
    if let Some((muxer, suffix, container_token)) = copy_format_for(&base) {
        if capabilities.supports_container(container_token) {
            return AudioTranscodeProfile::Copy {
                mime_type: base,
                muxer,
                suffix,
            };
        }
    }
    AudioTranscodeProfile::Mp3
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
    let is_remote_pull = matches!(
        &capabilities.platform,
        Platform::Other(label)
            if label.eq_ignore_ascii_case("sonos") || label.eq_ignore_ascii_case("dlna")
    );
    let is_dlna = matches!(
        &capabilities.platform,
        Platform::Other(label) if label.eq_ignore_ascii_case("dlna")
    );
    let is_command = matches!(
        &capabilities.platform,
        Platform::Other(label) if label.eq_ignore_ascii_case("command")
    );

    if let Ok(parsed) = url::Url::parse(url) {
        if is_remote_pull {
            if parsed.host_str().is_some_and(is_loopback_host_str) || has_request_headers {
                return true;
            }
            if is_dlna && parsed.scheme() == "https" {
                return true;
            }
        } else if is_command && has_request_headers {
            return true;
        }
    }

    if capabilities.has_container_preferences() {
        let base = base_mime(content_type).to_ascii_lowercase();
        let container = infer_container(&base);
        return !container
            .map(|c| capabilities.supports_container(c))
            .unwrap_or(false);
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

struct TempFileCleanup {
    path: Option<PathBuf>,
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct CancelGuard {
    map: Arc<Mutex<HashMap<String, (u64, watch::Sender<bool>)>>>,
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
    next_job_id: AtomicU64,
    active_cancels: Arc<Mutex<HashMap<String, (u64, watch::Sender<bool>)>>>,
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
        let relay =
            MediaRelayServer::start(&config.bind_host, config.relay_port, config.public_host.clone())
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
            next_job_id: AtomicU64::new(1),
            active_cancels: Arc::new(Mutex::new(HashMap::new())),
        })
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

    async fn prepare_via_relay(
        &self,
        ctx: &ProcessingContext,
        source_url: &str,
        source_mime: &str,
        request_headers: &HashMap<String, String>,
        segment_query: Option<&str>,
    ) -> Result<(String, String), MediaProcessError> {
        let allow_loopback = self.config.allow_loopback_sources;
        let initial_url = validate_outbound_url(source_url, allow_loopback)
            .map_err(|reason| MediaProcessError::IncompatibleMedia(reason.to_string()))?;
        validate_outbound_dns(&initial_url, allow_loopback)
            .await
            .map_err(|reason| MediaProcessError::IncompatibleMedia(reason.to_string()))?;

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let job_id = self.next_job_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut guard = self.active_cancels.lock().unwrap();
            if let Some((_, prev)) = guard.insert(ctx.session_id.clone(), (job_id, cancel_tx)) {
                let _ = prev.send(true);
            }
        }
        let _cancel_guard = CancelGuard {
            map: Arc::clone(&self.active_cancels),
            session_id: ctx.session_id.clone(),
            job_id,
        };

        let profile = select_encoding(source_mime, &ctx.capabilities);
        let (muxer, suffix) = profile.muxer_and_suffix();
        let output_path = self.relay.allocate_temp_path(suffix);
        let mut temp_guard = TempFileCleanup {
            path: Some(output_path.clone()),
        };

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
                &cancel_rx,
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

        let max_bytes_arg = self.config.max_media_bytes.saturating_add(1).to_string();
        let mut cmd = Command::new(&self.config.ffmpeg_bin);
        strip_proxy_env(&mut cmd);
        cmd.args(["-nostdin", "-hide_banner", "-loglevel", "error"]);
        if use_file_only {
            cmd.args(["-protocol_whitelist", "file"]);
        } else {
            cmd.args([
                "-protocol_whitelist",
                "http,tcp",
                "-rw_timeout",
                "15000000",
            ]);
        }
        cmd.args(["-i", &ffmpeg_input, "-map", "0:a:0", "-vn"]);
        cmd.args(profile.codec_args());
        cmd.args(["-threads", "1", "-fs", &max_bytes_arg, "-f", muxer]);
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
                            return Err(MediaProcessError::ProcessingFailed(if stderr_msg.is_empty() {
                                "ffmpeg audio preparation exited with error".into()
                            } else {
                                format!("ffmpeg audio preparation exited with error: {stderr_msg}")
                            }));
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
            self.relay.remove_session(&ctx.session_id).await;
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
}

fn is_manifest_stream(url: &str, mime: &str) -> bool {
    if matches!(infer_container(mime), Some("hls" | "dash")) {
        return true;
    }
    if let Ok(parsed) = url::Url::parse(url) {
        let lower_path = parsed.path().to_ascii_lowercase();
        return lower_path.ends_with(".m3u8") || lower_path.ends_with(".mpd");
    }
    false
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
    let mut resp = send_validated_request(
        raw_url,
        headers,
        allow_loopback,
        &[],
        timeout,
        ProbeMode::Get { allow_non_2xx: false },
        None,
        false,
    )
    .await
    .map_err(MediaProcessError::ProcessingFailed)?
    .response;
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            return Err(MediaProcessError::ProcessingFailed(
                "audio source exceeds max_media_bytes limit".into(),
            ));
        }
    }

    let mut file = tokio::fs::File::create(dest_path)
        .await
        .map_err(|e| MediaProcessError::ProcessingFailed(format!("creating source temp: {e}")))?;
    let mut total: u64 = 0;
    let mut cancel_watch = cancel_rx.clone();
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
                c.map_err(|e| MediaProcessError::ProcessingFailed(format!("reading audio chunk: {e}")))?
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
        file.write_all(&bytes)
            .await
            .map_err(|e| MediaProcessError::ProcessingFailed(format!("writing temp file: {e}")))?;
    }
    file.flush()
        .await
        .map_err(|e| MediaProcessError::ProcessingFailed(format!("flushing temp file: {e}")))?;
    Ok(())
}

fn stream_direct_compatible(stream: &PlaybackStream, capabilities: &PlayerCapabilities) -> bool {
    let StreamSource::Url(ref url) = stream.source else {
        return false;
    };
    if is_video_mime(&stream.content_type) {
        return false;
    }
    if needs_relay(
        url,
        &stream.content_type,
        !stream.request_headers.is_empty(),
        capabilities,
    ) {
        return false;
    }
    if capabilities.has_container_preferences() {
        return infer_container(&stream.content_type)
            .is_some_and(|c| capabilities.supports_container(c));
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
        let mut had_audio_or_mpd_video_only = false;
        for stream in media.streams {
            match stream.source {
                StreamSource::InlineManifest(ref xml) => {
                    if let Some((url, mime)) =
                        extract_audio_from_inline_mpd_with_policy(xml, &ctx.capabilities, allow_loopback)
                    {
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
            return Err(MediaProcessError::IncompatibleMedia(if had_audio_or_mpd_video_only {
                "inline manifest has no extractable HTTP audio rendition".into()
            } else {
                "media contains no playable streams".into()
            }));
        }

        // 2. Preserve standard ProfileNegotiator rejection for pure video-only media:
        // do not smuggle video/* through audio transcoding when no non-video stream exists.
        if !expanded.iter().any(|s| !is_video_mime(&s.content_type)) {
            media.streams = expanded;
            return Ok(media);
        }

        // 3. If any non-DRM audio stream plays directly without relay, filter out
        // relay-requiring streams so ProfileNegotiator + SinkDriver.first() never
        // pick an unplayable URL at index 0.
        if expanded
            .iter()
            .any(|s| s.drm.is_none() && stream_direct_compatible(s, &ctx.capabilities))
        {
            expanded.retain(|s| s.drm.is_none() && stream_direct_compatible(s, &ctx.capabilities));
            media.streams = expanded;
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

        let StreamSource::Url(source_url) = candidate.source else {
            media.streams = expanded;
            return Ok(media);
        };
        if !needs_relay(
            &source_url,
            &candidate.content_type,
            !candidate.request_headers.is_empty(),
            &ctx.capabilities,
        ) {
            media.streams = expanded;
            return Ok(media);
        }

        let (relay_url, relay_mime) = self
            .prepare_via_relay(
                ctx,
                &source_url,
                &candidate.content_type,
                &candidate.request_headers,
                candidate.segment_query.as_deref(),
            )
            .await?;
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
            audio_codecs: vec!["flac".into(), "mp3".into(), "aac".into(), "alac".into(), "wav".into()],
            containers: vec!["flac".into(), "mp3".into(), "mp4".into(), "wav".into()],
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
        assert!(!needs_relay("http://radio.example/stream.mp3", "audio/mpeg", false, &sonos));
        assert!(needs_relay("http://127.0.0.1:8010/x.mp3", "audio/mpeg", false, &sonos));
        assert!(needs_relay("https://cdn.example/audio.webm", "audio/webm", false, &sonos));
        assert!(needs_relay("https://cdn.example/song.m4a", "audio/mp4", true, &sonos));

        assert!(matches!(
            select_encoding("audio/mpeg", &sonos),
            AudioTranscodeProfile::Copy { muxer: "mp3", .. }
        ));
        assert!(matches!(
            select_encoding("audio/mp3", &sonos),
            AudioTranscodeProfile::Copy { muxer: "mp3", .. }
        ));
        assert_eq!(select_encoding("audio/webm", &sonos), AudioTranscodeProfile::Mp3);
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
        media.streams = vec![PlaybackStream::url("https://cdn.example/live.webm", "audio/webm")];
        media.stream_type = StreamType::Live;
        assert!(matches!(
            proc.process(&ctx, media).await,
            Err(MediaProcessError::IncompatibleMedia(_))
        ));

        // Video-only passes through unchanged for ProfileNegotiator rejection.
        let video_only = PlaybackMedia::new(
            "s1",
            vec![PlaybackStream::url("https://cdn.example/v.webm", "video/webm")],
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
        assert_eq!(range.headers().get("content-range").unwrap(), "bytes 4-7/16");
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
        assert!(
            send_validated_request(&target, &HashMap::new(), false, &[], Duration::from_secs(2), mode, None, false)
                .await
                .is_err()
        );
        assert!(
            send_validated_request(&target, &HashMap::new(), true, &[], Duration::from_secs(2), mode, None, false)
                .await
                .is_err()
        );
        assert!(
            send_validated_request(&target, &HashMap::new(), true, &[], Duration::from_secs(2), mode, None, false)
                .await
                .is_err()
        );
        assert!(
            send_validated_request(&target, &HashMap::new(), true, &[], Duration::from_secs(2), mode, None, false)
                .await
                .is_ok()
        );
        assert!(
            send_validated_request(&target, &HashMap::new(), true, &[], Duration::from_secs(2), mode, None, false)
                .await
                .is_err()
        );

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
        assert!(matches!(res_open.streams[0].source, StreamSource::InlineManifest(_)));

        proc.shutdown().await;
    }
}

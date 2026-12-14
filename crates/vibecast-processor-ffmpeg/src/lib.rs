//! Pluggable FFmpeg media-processing stage for audio sinks.
//!
//! Resolves inline DASH manifests for audio sinks, selectively remuxes (`-c:a copy`)
//! or transcodes incompatible / loopback / HTTPS / authenticated audio streams via
//! `ffmpeg` into a bounded temporary file served over [`MediaRelayServer`], and
//! tears down active children on `MediaProcessor::on_session_stop`.

#![forbid(unsafe_code)]

mod artwork;
mod dash;
mod relay;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::process::Command;
use tokio::sync::watch;
use vibecast_sdk::{
    base_mime, infer_container, is_loopback_host_str, validate_outbound_url, MediaProcessError,
    MediaProcessor, PlaybackMedia, PlaybackStream, Platform, PlayerCapabilities, ProcessingContext,
    StreamSource,
};

pub use artwork::{embedded_bar_inset, prepare_square_artwork};
pub use dash::extract_audio_from_inline_mpd;
pub use relay::{local_address_for, MediaRelayServer};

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
        "audio/mpeg" => Some(("mp3", "mp3", "mp3")),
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
        Platform::Other(label) if label.eq_ignore_ascii_case("sonos") || label.eq_ignore_ascii_case("dlna")
    );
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

/// Shared [`MediaProcessor`] handling inline DASH MPDs and bounded `ffmpeg`
/// relay preparation for audio sinks.
pub struct FfmpegAudioProcessor {
    config: FfmpegProcessorConfig,
    relay: Arc<MediaRelayServer>,
    active_cancels: Mutex<HashMap<String, watch::Sender<bool>>>,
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
    /// Start the internal [`MediaRelayServer`] and build the processor.
    pub async fn start(config: FfmpegProcessorConfig) -> std::io::Result<Self> {
        let relay =
            MediaRelayServer::start(&config.bind_host, config.relay_port, config.public_host.clone())
                .await?;
        Ok(Self {
            config,
            relay: Arc::new(relay),
            active_cancels: Mutex::new(HashMap::new()),
        })
    }

    /// Borrow the underlying [`MediaRelayServer`].
    #[must_use]
    pub fn relay(&self) -> &MediaRelayServer {
        &self.relay
    }

    /// Shut down active `ffmpeg` jobs and stop the HTTP relay server.
    pub async fn shutdown(&self) {
        let cancels: Vec<watch::Sender<bool>> = {
            let mut guard = self.active_cancels.lock().unwrap();
            guard.drain().map(|(_, tx)| tx).collect()
        };
        for tx in cancels {
            let _ = tx.send(true);
        }
        self.relay.shutdown().await;
    }

    async fn prepare_via_relay(
        &self,
        session_id: &str,
        source_url: &str,
        source_mime: &str,
        request_headers: &HashMap<String, String>,
        capabilities: &PlayerCapabilities,
    ) -> Result<(String, String), MediaProcessError> {
        validate_outbound_url(source_url, self.config.allow_loopback_sources)
            .map_err(|reason| MediaProcessError::IncompatibleMedia(reason.to_string()))?;

        let profile = select_encoding(source_mime, capabilities);
        let (muxer, suffix) = profile.muxer_and_suffix();
        let output_path = self.relay.allocate_temp_path(suffix);
        let mut temp_guard = TempFileCleanup {
            path: Some(output_path.clone()),
        };

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        {
            let mut guard = self.active_cancels.lock().unwrap();
            if let Some(prev) = guard.insert(session_id.to_string(), cancel_tx) {
                let _ = prev.send(true);
            }
        }

        let max_bytes_arg = (self.config.max_media_bytes + 1).to_string();
        let rw_timeout_arg = "15000000".to_string();
        let mut cmd = Command::new(&self.config.ffmpeg_bin);
        cmd.args([
            "-nostdin",
            "-hide_banner",
            "-loglevel",
            "error",
            "-protocol_whitelist",
            "http,https,tcp,tls,crypto",
            "-rw_timeout",
            &rw_timeout_arg,
        ]);
        if !request_headers.is_empty() {
            if let Some(header_blob) = format_ffmpeg_headers(request_headers) {
                cmd.args(["-headers", &header_blob]);
            }
        }
        cmd.args(["-i", source_url, "-map", "0:a:0", "-vn"]);
        cmd.args(profile.codec_args());
        cmd.args(["-threads", "1", "-fs", &max_bytes_arg, "-f", muxer]);
        cmd.arg(&output_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let child = cmd.spawn().map_err(|err| {
            MediaProcessError::ProcessingFailed(format!("failed to start ffmpeg: {err}"))
        })?;
        let mut child_guard = ChildKillGuard { child: Some(child) };
        let child_ref = child_guard.child.as_mut().expect("child present");

        let wait_fut = tokio::time::timeout(self.config.prepare_timeout, child_ref.wait());
        let cancel_fut = async {
            let _ = cancel_rx.wait_for(|&stopped| stopped).await;
        };
        tokio::select! {
            wait_res = wait_fut => {
                let status = wait_res
                    .map_err(|_| MediaProcessError::ProcessingFailed(
                        "ffmpeg media preparation timed out; live streams require direct playback".into()
                    ))?
                    .map_err(|err| MediaProcessError::ProcessingFailed(format!("ffmpeg wait failed: {err}")))?;
                let _ = child_guard.child.take();
                if !status.success() {
                    return Err(MediaProcessError::ProcessingFailed(
                        "ffmpeg audio preparation exited with error".into(),
                    ));
                }
            }
            () = cancel_fut => {
                if let Some(mut c) = child_guard.child.take() {
                    let _ = c.kill().await;
                    let _ = c.wait().await;
                }
                return Err(MediaProcessError::ProcessingFailed(
                    "ffmpeg preparation cancelled on session stop".into(),
                ));
            }
        }

        self.active_cancels.lock().unwrap().remove(session_id);

        let meta = tokio::fs::metadata(&output_path).await.map_err(|err| {
            MediaProcessError::ProcessingFailed(format!("prepared output missing: {err}"))
        })?;
        let size = meta.len();
        if size == 0 || size > self.config.max_media_bytes {
            return Err(MediaProcessError::ProcessingFailed(
                "prepared audio empty or exceeded size limit".into(),
            ));
        }

        let mime = profile.mime_type().to_string();
        let registered_path = temp_guard.path.take().expect("path present");
        let relay_url = self
            .relay
            .register_file(
                session_id,
                registered_path,
                mime.clone(),
                size,
                profile.is_converted(),
            )
            .await;

        tracing::info!(
            session_id = %session_id,
            mime = %mime,
            size_bytes = size,
            "prepared audio relay file"
        );
        Ok((relay_url, mime))
    }
}

fn format_ffmpeg_headers(headers: &HashMap<String, String>) -> Option<String> {
    let mut out = String::new();
    for (k, v) in headers {
        if k.chars().any(|c| c == '\r' || c == '\n' || c == ':')
            || v.chars().any(|c| c == '\r' || c == '\n')
        {
            continue;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    (!out.is_empty()).then_some(out)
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

        // Pick first non-video stream (or fall back to streams[0] for error mapping).
        let mut extracted_from_mpd = None;
        let first = media
            .streams
            .iter()
            .find(|s| !vibecast_sdk::is_video_mime(&s.content_type))
            .or_else(|| media.streams.first())
            .cloned()
            .ok_or_else(|| {
                MediaProcessError::IncompatibleMedia("media contains no playable streams".into())
            })?;

        let (source_url, source_mime, headers) = match first.source {
            StreamSource::Url(url) => (url, first.content_type, first.request_headers),
            StreamSource::InlineManifest(xml) => {
                let (url, mime) = extract_audio_from_inline_mpd(&xml, &ctx.capabilities)
                    .ok_or_else(|| {
                        MediaProcessError::IncompatibleMedia(
                            "inline manifest has no extractable HTTP audio rendition".into(),
                        )
                    })?;
                extracted_from_mpd = Some((url.clone(), mime.clone(), first.request_headers.clone()));
                (url, mime, first.request_headers)
            }
        };

        if !needs_relay(
            &source_url,
            &source_mime,
            !headers.is_empty(),
            &ctx.capabilities,
        ) {
            if let Some((url, mime, req_headers)) = extracted_from_mpd {
                let mut stream = PlaybackStream::url(url, mime);
                stream.request_headers = req_headers;
                media.streams = vec![stream];
            }
            return Ok(media);
        }

        let (relay_url, relay_mime) = self
            .prepare_via_relay(
                &ctx.session_id,
                &source_url,
                &source_mime,
                &headers,
                &ctx.capabilities,
            )
            .await?;
        media.streams = vec![PlaybackStream::url(relay_url, relay_mime)];
        Ok(media)
    }

    async fn on_session_stop(&self, session_id: &str) {
        if let Some(tx) = self.active_cancels.lock().unwrap().remove(session_id) {
            let _ = tx.send(true);
        }
        self.relay.remove_session(session_id).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vibecast_sdk::{Platform, SinkKind};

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
        // Remote HTTP MP3 stays direct on Sonos (live radio safe).
        assert!(!needs_relay("http://radio.example/stream.mp3", "audio/mpeg", false, &sonos));
        // Loopback or webm requires relay on Sonos.
        assert!(needs_relay("http://127.0.0.1:8010/x.mp3", "audio/mpeg", false, &sonos));
        assert!(needs_relay("https://cdn.example/audio.webm", "audio/webm", false, &sonos));
        // Custom headers require relay for Sonos pull.
        assert!(needs_relay("https://cdn.example/song.m4a", "audio/mp4", true, &sonos));

        assert!(matches!(
            select_encoding("audio/mpeg", &sonos),
            AudioTranscodeProfile::Copy { muxer: "mp3", .. }
        ));
        assert_eq!(select_encoding("audio/webm", &sonos), AudioTranscodeProfile::Mp3);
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

        relay.shutdown().await;
    }

    #[test]
    fn embedded_bar_inset_detects_symmetric_dark_bars_only() {
        let side = 64;
        let mut img = vec![200u8; side * side];
        // Add 6 dark rows top and 6 dark rows bottom.
        for row in 0..6 {
            img[row * side..(row + 1) * side].fill(5);
            let b = side - 1 - row;
            img[b * side..(b + 1) * side].fill(5);
        }
        assert_eq!(embedded_bar_inset(&img, side), 6);

        // Asymmetric (10 top vs 0 bottom) must not trigger crop.
        let mut asym = vec![200u8; side * side];
        for row in 0..10 {
            asym[row * side..(row + 1) * side].fill(0);
        }
        assert_eq!(embedded_bar_inset(&asym, side), 0);
    }
}

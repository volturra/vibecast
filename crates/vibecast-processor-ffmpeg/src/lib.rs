//! Pluggable FFmpeg media-processing stage for audio sinks.
//!
//! Resolves inline DASH manifests for audio sinks. Remuxes (`-c:a copy`) or transcodes audio
//! that a sink cannot play itself, via `ffmpeg`, into a bounded temporary file served over
//! [`MediaRelayServer`]: audio in a format it does not list, and for speakers that fetch URLs
//! themselves (Sonos, DLNA) also audio behind request headers or on this host, and for DLNA
//! behind HTTPS. [`MediaProcessor::on_session_stop`] ends active children.

#![forbid(unsafe_code)]

mod dash;
mod relay;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::watch;
use vibecast_audio_common::{
    collect_stderr, confine_http, could_be_manifest_prefix, drain_capped, manifest_header_or_ext,
    origin_key, parse_content_range, send_validated_request, starts_like_manifest, strip_proxy_env,
    with_query, write_square_artwork, ArtworkError, ArtworkHttpClient, AudioStream, FetchError,
    ProxyGrantGuard, SsrfSafeProxy, ValidatedHttpClient, AUDIO_STREAM_DEMUXERS, PROXIED_PROTOCOLS,
    PROXY_READ_TIMEOUT, SNIFF_WINDOW_BYTES,
};
use vibecast_sdk::{
    base_mime, infer_container, is_audio_mime, is_loopback_host_str, is_opus_mime, is_video_mime,
    MediaByteSource, MediaImage, MediaProcessError, MediaProcessor, MediaResolveCode,
    MediaResolveError, Platform, PlaybackMedia, PlaybackStream, PlayerCapabilities,
    ProcessingContext, StreamSource, StreamType,
};

use dash::extract_audio_from_inline_mpd;
pub use relay::MediaRelayServer;

/// Labels of the platforms whose speakers fetch URLs themselves, over the LAN. They need
/// square covers, and the relay for what only this host can fetch.
const REMOTE_PULL_PLATFORMS: &[&str] = &["sonos", "dlna"];

/// Bit rate of converted audio.
const MP3_BITS_PER_SECOND: u64 = 192_000;
/// A sender that states a longer duration probably uses another unit than seconds.
const MAX_PLAUSIBLE_SECONDS: f64 = 24.0 * 60.0 * 60.0;
/// Limit for pictures embedded in audio, some of which `ffmpeg` decodes to learn about them.
use vibecast_audio_common::ARTWORK_MAX_PIXELS as MAX_PICTURE_PIXELS;
const MAX_STDERR_CAPTURE_BYTES: usize = 64 * 1024;
/// Upper bound on range requests for one relay source download.
const MAX_RANGE_REQUESTS: usize = 256;
/// How long audio that is ready waits for its optional artwork. After that the sink gets the
/// original image URL, or none if it is not known yet whether that is permitted.
const ARTWORK_GRACE: Duration = Duration::from_secs(3);
const MAX_KNOWN_COVERS: usize = 8;
/// The image behind a URL may change.
const MAX_COVER_AGE: Duration = Duration::from_secs(60 * 60);
/// Chunk size used when draining an in-process [`MediaByteSource`] to disk.
const BYTE_SOURCE_CHUNK_BYTES: u64 = 2 * 1024 * 1024;
const SOURCE_WRITE_BUFFER_BYTES: usize = 256 * 1024;

/// `ffmpeg` demuxers allowed to open a downloaded file. The list leaves out playlist and
/// manifest formats (`dash`, `hls`, `concat`, ...), which can name other local files to read.
const SOURCE_FORMATS: &str = "aac,ac3,aiff,amr,ape,asf,au,avi,caf,dsf,dts,dtshd,eac3,flac,flv,\
    loas,matroska,mlp,mov,mp3,mpc,mpc8,mpeg,mpegts,ogg,tak,truehd,tta,w64,wav,wv";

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

    fn add_codec_args(&self, cmd: &mut Command) {
        match self {
            Self::Copy { .. } => cmd.args(["-c:a", "copy"]),
            Self::Mp3 => cmd
                .args(["-c:a", "libmp3lame", "-ar", "44100", "-ac", "2"])
                .args(["-b:a", &MP3_BITS_PER_SECOND.to_string()]),
        };
    }
}

/// Configuration for [`FfmpegAudioProcessor`].
#[derive(Debug, Clone)]
pub struct FfmpegProcessorConfig {
    /// Path or executable name of `ffmpeg` (default `"ffmpeg"`).
    pub ffmpeg_bin: String,
    /// Address or host name the internal HTTP relay listens on (default `"0.0.0.0"`).
    pub bind_host: String,
    /// Optional explicit LAN IP/hostname advertised in relay URLs.
    pub public_host: Option<String>,
    /// Optional fixed relay TCP port (`0` binds an OS-assigned port).
    pub relay_port: u16,
    /// Maximum finite prepared audio file size in bytes (default 64 MiB). A source may be
    /// twice as large, and all relay files together may take 8 times as much, or 512 MiB
    /// if that is more.
    pub max_media_bytes: u64,
    /// Limit for the download of a stream, and again for the `ffmpeg` runs that follow it
    /// (default 90s each). If the first stream fails, all others share what is left of one
    /// such period since the start.
    pub prepare_timeout: Duration,
    /// Allow every fetch the processor makes to reach loopback: audio, the URLs its
    /// manifests and redirects name, and cover art (default `false`). A remote server can
    /// then point it at any service on this host.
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

/// The ffmpeg muxer, file suffix and MIME type for audio that can be stream-copied.
fn copy_format_for(mime: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match infer_container(mime).filter(|_| is_audio_mime(mime))? {
        "mp3" => Some(("mp3", "mp3", "audio/mpeg")),
        "mp4" => Some(("ipod", "m4a", "audio/mp4")),
        "flac" => Some(("flac", "flac", "audio/flac")),
        "wav" => Some(("wav", "wav", "audio/wav")),
        "webm" => Some(("webm", "webm", "audio/webm")),
        "ogg" => Some(("ogg", "ogg", "audio/ogg")),
        _ => None,
    }
}

/// Whether the sink takes audio of type `mime`: its container, and the codec if that is Opus,
/// or Vorbis in Ogg, or one in MP4 that `mime` names and few sinks take.
fn sink_takes(mime: &str, capabilities: &PlayerCapabilities) -> bool {
    let container = infer_container(mime);
    if !container.is_some_and(|c| capabilities.supports_container(c)) {
        return false;
    }
    let takes = |codec| capabilities.supports_audio_codec(codec);
    if is_opus_mime(mime) {
        return takes("opus");
    }
    let mime = mime.to_ascii_lowercase();
    match container {
        // Without a codec, Ogg is taken for Vorbis.
        Some("ogg") if !mime.contains("codecs") || mime.contains("vorbis") => takes("vorbis"),
        Some("mp4") => [
            ("ac-3", "ac3"),
            ("ec-3", "eac3"),
            ("alac", "alac"),
            ("flac", "flac"),
        ]
        .iter()
        .all(|(tag, codec)| !mime.contains(tag) || takes(codec)),
        _ => true,
    }
}

/// Select `-c:a copy` if the container is copyable and the sink takes it (and, for
/// Opus, Vorbis, and MP4 codecs `ac-3`, `ec-3`, `alac`, and `flac`, the codec),
/// otherwise transcode to MP3. Opus in MP4 is always transcoded, and Ogg that names
/// no codec is taken for Vorbis.
#[must_use]
pub fn select_encoding(
    mime_type: &str,
    capabilities: &PlayerCapabilities,
) -> AudioTranscodeProfile {
    let base = base_mime(mime_type).to_ascii_lowercase();
    if let Some((muxer, suffix, canonical)) = copy_format_for(&base) {
        let is_opus = is_opus_mime(mime_type);
        // Few sinks that take Opus and MP4 take Opus in MP4.
        if sink_takes(mime_type, capabilities) && !(is_opus && muxer == "ipod") {
            // The codec tells Opus from Vorbis. The rest of the type is the
            // sender's own text.
            let mime_type = match (is_opus, is_opus_mime(&base)) {
                (true, true) => base,
                (true, false) => format!("{canonical}; codecs=opus"),
                _ => canonical.to_string(),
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

fn is_platform(capabilities: &PlayerCapabilities, labels: &[&str]) -> bool {
    matches!(
        &capabilities.platform,
        Platform::Other(label) if labels.iter().any(|known| label.eq_ignore_ascii_case(known))
    )
}

fn is_remote_pull(capabilities: &PlayerCapabilities) -> bool {
    is_platform(capabilities, REMOTE_PULL_PLATFORMS)
}

/// Whether the sink cannot play the stream itself, so that it has to be prepared and served by
/// [`MediaRelayServer`]. A manifest declared with the type of a file is taken for that file only
/// if `is_live`: it cannot be prepared then, and some speakers read playlists.
fn needs_relay(
    stream: &PlaybackStream,
    url: &str,
    caps: &PlayerCapabilities,
    is_live: bool,
) -> bool {
    if is_remote_pull(caps) {
        let Ok(parsed) = url::Url::parse(url) else {
            return true;
        };
        if parsed.host_str().is_some_and(is_loopback_host_str)
            || !stream.request_headers.is_empty()
            || (parsed.scheme() == "https" && is_platform(caps, &["dlna"]))
        {
            return true;
        }
    }
    let mime = &stream.content_type;
    let hidden_manifest = !is_live && is_audio_mime(mime) && is_manifest_stream(url, "");
    caps.has_container_preferences() && (hidden_manifest || !sink_takes(mime, caps))
}

/// Input for one `ffmpeg` run, with the guards that keep it available.
enum FfmpegInput {
    /// A downloaded file, read with no network access.
    File(TempFileCleanup),
    /// A manifest fetched through [`SsrfSafeProxy`].
    Proxied { url: String, grant: ProxyGrantGuard },
}

/// Where `ffmpeg` reports how much audio it has written to `output_path`.
fn progress_path(output_path: &Path) -> PathBuf {
    output_path.with_extension("progress")
}

/// Size of `seconds` of audio in [`AudioTranscodeProfile::Mp3`].
fn mp3_bytes(seconds: f64) -> f64 {
    MP3_BITS_PER_SECOND as f64 * seconds / 8.0
}

/// Whether audio of which `ffmpeg` copied `copied_bytes` may fit into `max_bytes` as MP3.
/// True if `progress` does not tell. `source_bytes` is the size of the whole source.
async fn may_fit_as_mp3(
    copied_bytes: u64,
    source_bytes: u64,
    max_bytes: u64,
    progress: &TempFileCleanup,
) -> bool {
    let report = tokio::fs::read_to_string(progress.path()).await;
    let micros = report
        .unwrap_or_default()
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("out_time_us="))
        .and_then(|value| value.trim().parse::<u64>().ok());
    micros.is_none_or(|micros| {
        // `ffmpeg` stops copying at the size limit, so this may be only a part.
        let parts = source_bytes.max(copied_bytes) as f64 / copied_bytes as f64;
        mp3_bytes(micros as f64 / 1e6) * parts <= max_bytes as f64
    })
}

enum FfmpegError {
    /// `ffmpeg` exited with an error, so another output profile may still work.
    Exited(MediaProcessError),
    Aborted(MediaProcessError),
}

/// Deletes its file when dropped.
pub(crate) struct TempFileCleanup {
    pub(crate) path: Option<PathBuf>,
}

impl TempFileCleanup {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_ref().expect("path present")
    }

    /// Delete the file without blocking an async worker: freeing a large one takes long.
    async fn delete(mut self) {
        if let Some(path) = &self.path {
            let _ = tokio::fs::remove_file(path).await;
        }
        self.path = None;
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A file of the relay, deleted when dropped unless it is [kept](Self::keep).
struct Relayed<'a> {
    relay: &'a MediaRelayServer,
    url: Option<String>,
}

impl Relayed<'_> {
    fn url(&self) -> String {
        self.url.clone().expect("url present")
    }

    fn keep(mut self) {
        self.url = None;
    }
}

impl Drop for Relayed<'_> {
    fn drop(&mut self) {
        if let Some(url) = &self.url {
            drop(self.relay.take_url(url));
        }
    }
}

/// A square cover made from the image at `source_url`.
struct Cover {
    source_url: String,
    made: std::time::Instant,
    jpeg: Vec<u8>,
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
    http: ValidatedHttpClient,
    artwork_client: ArtworkHttpClient,
    /// The covers used last, the newest at the end. The tracks of an album share one, but each
    /// load has a session ID of its own.
    covers: Mutex<VecDeque<Cover>>,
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
        let artwork_client =
            ArtworkHttpClient::new(config.allow_loopback_sources).map_err(std::io::Error::other)?;
        let http = ValidatedHttpClient::new(None).map_err(std::io::Error::other)?;
        let mut relay = MediaRelayServer::start(
            &config.bind_host,
            config.relay_port,
            config.public_host.clone(),
        )
        .await?;
        relay.fit_total_bytes_to(config.max_media_bytes);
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
            http,
            artwork_client,
            covers: Mutex::default(),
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

    /// Prepare the first of `candidates` that works, or only the first if `only_first`.
    /// Returns the error of the first if none works. The others share one period of
    /// `prepare_timeout`, which starts now.
    async fn prepare_first_working(
        &self,
        ctx: &ProcessingContext,
        candidates: Vec<PlaybackStream>,
        duration: Option<f64>,
        only_first: bool,
    ) -> Result<(Relayed<'_>, String), MediaProcessError> {
        let deadline = tokio::time::Instant::now() + self.config.prepare_timeout;
        let mut candidates = candidates.into_iter();
        let first = candidates.next().expect("at least one candidate");
        let first_error = match self.prepare_stream(ctx, first, duration).await {
            Err(err) if !only_first => err,
            result => return result,
        };
        tracing::warn!(error = %first_error, session_id = %ctx.session_id, "stream not prepared");
        for candidate in candidates {
            let prepared = self.prepare_stream(ctx, candidate, duration);
            match tokio::time::timeout_at(deadline, prepared).await {
                Ok(Ok(prepared)) => return Ok(prepared),
                Ok(Err(error)) => {
                    tracing::warn!(%error, session_id = %ctx.session_id, "stream not prepared");
                }
                Err(_) => break,
            }
        }
        Err(first_error)
    }

    async fn prepare_stream(
        &self,
        ctx: &ProcessingContext,
        stream: PlaybackStream,
        duration: Option<f64>,
    ) -> Result<(Relayed<'_>, String), MediaProcessError> {
        let mime = &stream.content_type;
        if select_encoding(mime, &ctx.capabilities).is_converted() {
            mp3_for(&ctx.capabilities)?;
            let seconds = duration.filter(|seconds| *seconds <= MAX_PLAUSIBLE_SECONDS);
            if seconds.map_or(0.0, mp3_bytes) > self.config.max_media_bytes as f64 {
                return Err(MediaProcessError::ProcessingFailed(
                    "audio is too long for the size limit".into(),
                ));
            }
        }
        // Download a plain file first, so `ffmpeg` reads it with no network access.
        // `ffmpeg` has to fetch a manifest's segments itself, so send those requests
        // through `SsrfSafeProxy`, which validates every URL.
        let input = match &stream.source {
            StreamSource::Url(url) if is_manifest_stream(url, mime) => {
                self.proxied_input(url, &stream).await
            }
            StreamSource::Url(url) => {
                match self.download_url(url, &stream.request_headers).await? {
                    Some(source) => FfmpegInput::File(source),
                    None => self.proxied_input(url, &stream).await,
                }
            }
            StreamSource::ByteSource(source) => {
                FfmpegInput::File(self.download_byte_source(source.as_ref()).await?)
            }
            StreamSource::InlineManifest(_) => {
                return Err(MediaProcessError::IncompatibleMedia(
                    "inline manifest cannot be prepared".into(),
                ))
            }
        };
        self.run_ffmpeg_and_register(ctx, mime, input).await
    }

    /// The headers of `stream` go to the origin of `url` only. The player bridge also sends
    /// them to other origins that a manifest names.
    async fn proxied_input(&self, url: &str, stream: &PlaybackStream) -> FfmpegInput {
        let (grant, url) = self
            .proxy
            .register_guarded(
                url,
                &stream.request_headers,
                stream.segment_query.clone(),
                self.config.allow_loopback_sources,
                &[],
            )
            .await;
        grant.single_audio_stream(AudioStream::Saved);
        FfmpegInput::Proxied { url, grant }
    }

    fn allocate_temp_path(&self, suffix: &str) -> Result<PathBuf, MediaProcessError> {
        self.relay
            .allocate_temp_path(suffix)
            .map_err(|e| local_failure("creating temporary file", &e))
    }

    fn max_source_bytes(&self) -> u64 {
        self.config.max_media_bytes.saturating_mul(2)
    }

    async fn download_url(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> Result<Option<TempFileCleanup>, MediaProcessError> {
        let mut file =
            SourceFile::create(self.allocate_temp_path("src")?, self.max_source_bytes())?;
        let allow_loopback = self.config.allow_loopback_sources;
        let download =
            download_validated_audio(&self.http, url, headers, allow_loopback, &mut file);
        // This bounds the whole download, however many range requests it takes.
        let complete = tokio::time::timeout(self.config.prepare_timeout, download)
            .await
            .map_err(|_| source_failed("audio download timed out".into()))??;
        match complete {
            Downloaded::Audio => file.finish().await.map(Some),
            Downloaded::Manifest => Ok(None),
        }
    }

    async fn download_byte_source(
        &self,
        source: &dyn MediaByteSource,
    ) -> Result<TempFileCleanup, MediaProcessError> {
        let mut file =
            SourceFile::create(self.allocate_temp_path("src")?, self.max_source_bytes())?;
        tokio::time::timeout(
            self.config.prepare_timeout,
            copy_byte_source(source, &mut file),
        )
        .await
        .map_err(|_| source_failed("audio byte source download timed out".into()))??;
        file.finish().await
    }

    /// Run `ffmpeg` once, writing at most a little more than `max_bytes` of `input`'s audio to
    /// `output_path` as `profile`. Dropping the future kills it.
    async fn run_ffmpeg(
        &self,
        profile: &AudioTranscodeProfile,
        input: &FfmpegInput,
        output_path: &Path,
        max_bytes: u64,
        deadline: tokio::time::Instant,
    ) -> Result<(), FfmpegError> {
        let (muxer, _) = profile.muxer_and_suffix();
        let mut cmd = Command::new(&self.config.ffmpeg_bin);
        strip_proxy_env(&mut cmd);
        cmd.args(["-nostdin", "-hide_banner", "-loglevel", "error"]);
        match input {
            FfmpegInput::File(source) => {
                cmd.args(["-protocol_whitelist", "file"])
                    .args(["-format_whitelist", SOURCE_FORMATS])
                    .args(["-max_pixels", MAX_PICTURE_PIXELS])
                    .arg("-i")
                    .arg(source.path());
            }
            FfmpegInput::Proxied { url, .. } => {
                confine_http(&mut cmd, url);
                // Outlast the proxy, so that it sees a stalled segment fail and reports it.
                let rw_timeout = PROXY_READ_TIMEOUT + Duration::from_secs(15);
                cmd.args(["-protocol_whitelist", PROXIED_PROTOCOLS])
                    .args(["-format_whitelist", AUDIO_STREAM_DEMUXERS])
                    .args(["-rw_timeout", &rw_timeout.as_micros().to_string()])
                    .args(["-i", url]);
            }
        }
        cmd.args(["-map", "0:a:0", "-vn"]);
        profile.add_codec_args(&mut cmd);
        cmd.args(["-threads", "1", "-f", muxer]);
        cmd.args(["-fs", &max_bytes.saturating_add(1).to_string()]);
        if muxer == "ipod" {
            // Write moov before mdat so renderers can play the m4a progressively.
            cmd.args(["-movflags", "+faststart"]);
        }
        cmd.arg("-progress").arg(progress_path(output_path));
        cmd.arg(output_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let aborted = |what, err| FfmpegError::Aborted(local_failure(what, &err));
        let mut child = cmd.spawn().map_err(|err| aborted("starting ffmpeg", err))?;
        let stderr_task = child
            .stderr
            .take()
            .map(|stderr| tokio::spawn(drain_capped(stderr, MAX_STDERR_CAPTURE_BYTES)));
        let status = tokio::time::timeout_at(deadline, child.wait())
            .await
            .map_err(|_| {
                FfmpegError::Aborted(MediaProcessError::ProcessingFailed(
                    "ffmpeg media preparation timed out".into(),
                ))
            })?
            .map_err(|err| aborted("waiting for ffmpeg", err))?;
        if status.success() {
            return Ok(());
        }
        let stderr = collect_stderr(stderr_task).await;
        let detail = if stderr.is_empty() {
            "ffmpeg audio preparation exited with error".into()
        } else {
            format!("ffmpeg audio preparation exited with error: {stderr}")
        };
        // Given a manifest, ffmpeg fetches the media itself.
        Err(FfmpegError::Exited(match input {
            FfmpegInput::File(_) => MediaProcessError::ProcessingFailed(detail),
            FfmpegInput::Proxied { .. } => source_failed(detail),
        }))
    }

    async fn run_ffmpeg_and_register(
        &self,
        ctx: &ProcessingContext,
        source_mime: &str,
        mut input: FfmpegInput,
    ) -> Result<(Relayed<'_>, String), MediaProcessError> {
        let mut profile = select_encoding(source_mime, &ctx.capabilities);
        let deadline = tokio::time::Instant::now() + self.config.prepare_timeout;
        let max_bytes = self.config.max_media_bytes;
        let (mut output, size) = loop {
            let output =
                TempFileCleanup::new(self.allocate_temp_path(profile.muxer_and_suffix().1)?);
            let progress = TempFileCleanup::new(progress_path(output.path()));
            let copies_manifest =
                matches!(input, FfmpegInput::Proxied { .. }) && !profile.is_converted();
            // A copy that is too large to be served can still be the source of an MP3.
            let run_limit = if copies_manifest {
                self.max_source_bytes()
            } else {
                max_bytes
            };
            let result = self
                .run_ffmpeg(&profile, &input, output.path(), run_limit, deadline)
                .await;
            let size = file_size(output.path()).await;
            if let FfmpegInput::Proxied { grant, .. } = &input {
                let lost_segments = grant.take_lost_segments();
                // Another run would end the same way.
                if let (Err(FfmpegError::Exited(_)), Some(reason)) = (&result, grant.refused()) {
                    return Err(MediaProcessError::IncompatibleMedia(reason.to_string()));
                }
                // `ffmpeg` drops a request in progress when it stops at the size limit.
                let hit_limit = result.is_ok() && size.as_ref().is_ok_and(|size| *size > run_limit);
                if lost_segments && !hit_limit && !matches!(result, Err(FfmpegError::Aborted(_))) {
                    return Err(source_failed(
                        "audio stream is incomplete: some segments failed to download".into(),
                    ));
                }
            }
            match result {
                // The declared type may not name the codec, and only a copy tells it.
                Ok(())
                    if !profile.is_converted()
                        && size.as_ref().is_ok_and(|size| *size <= run_limit)
                        && copied_unlisted_codec(output.path(), &ctx.capabilities).await =>
                {
                    tracing::debug!("the sink does not list the copied codec; transcoding to MP3");
                    profile = mp3_for(&ctx.capabilities)?;
                    if copies_manifest {
                        input = FfmpegInput::File(output);
                    }
                }
                Ok(()) => {
                    let size = size?;
                    if size <= max_bytes
                        || profile.is_converted()
                        || size > run_limit && copies_manifest
                    {
                        break (output, size);
                    }
                    let source_bytes = match &input {
                        FfmpegInput::File(source) => file_size(source.path()).await?,
                        FfmpegInput::Proxied { .. } => size,
                    };
                    if !may_fit_as_mp3(size, source_bytes, max_bytes, &progress).await {
                        break (output, size);
                    }
                    tracing::debug!("copied audio exceeds the size limit; transcoding to MP3");
                    profile = mp3_for(&ctx.capabilities)?;
                    if copies_manifest {
                        input = FfmpegInput::File(output);
                    }
                }
                // The declared type names a container, not its codec, and the source may not
                // even be what it claims, so copying can fail where transcoding works.
                Err(FfmpegError::Exited(err)) if !profile.is_converted() => {
                    tracing::debug!(%err, "copying audio failed; transcoding to MP3");
                    profile = mp3_for(&ctx.capabilities).map_err(|_| err)?;
                }
                Err(FfmpegError::Exited(err) | FfmpegError::Aborted(err)) => return Err(err),
            }
        };

        // Source file no longer needed once output is written.
        if let FfmpegInput::File(source) = input {
            source.delete().await;
        }
        if size == 0 || size > max_bytes {
            return Err(MediaProcessError::ProcessingFailed(
                "prepared audio empty or exceeded size limit".into(),
            ));
        }

        let mime = profile.mime_type().to_string();
        let path = output.path.take().expect("path present");
        let relayed = self.relay_file(ctx, path, &mime, size).await;
        tracing::info!(
            session_id = %ctx.session_id,
            mime = %mime,
            size_bytes = size,
            "prepared audio relay file"
        );
        Ok((relayed, mime))
    }

    async fn relay_file(
        &self,
        ctx: &ProcessingContext,
        path: PathBuf,
        mime: &str,
        size: u64,
    ) -> Relayed<'_> {
        let url = self
            .relay
            .register_file(&ctx.session_id, path, mime.to_string(), size);
        Relayed {
            relay: &self.relay,
            url: Some(url.await),
        }
    }

    /// The image that a speaker needs a square version of.
    fn cover_source(&self, ctx: &ProcessingContext, images: &[MediaImage]) -> Option<String> {
        let url = images.first()?.url.trim();
        let relay_prefix = format!("{}/media/", self.relay.base_url());
        let needed =
            is_remote_pull(&ctx.capabilities) && !url.is_empty() && !url.starts_with(&relay_prefix);
        needed.then(|| url.to_string())
    }

    /// The square version of the image at `source_url`, if it was made before.
    fn known_cover(&self, source_url: &str) -> Option<Vec<u8>> {
        let mut covers = self.covers.lock().unwrap();
        covers.retain(|cover| cover.made.elapsed() < MAX_COVER_AGE);
        let at = covers.iter().position(|c| c.source_url == source_url)?;
        let cover = covers.remove(at)?;
        let jpeg = cover.jpeg.clone();
        covers.push_back(cover);
        Some(jpeg)
    }

    fn remember_cover(&self, source_url: String, jpeg: Vec<u8>) {
        let mut covers = self.covers.lock().unwrap();
        covers.retain(|cover| cover.source_url != source_url);
        if covers.len() >= MAX_KNOWN_COVERS {
            covers.pop_front();
        }
        covers.push_back(Cover {
            source_url,
            made: std::time::Instant::now(),
            jpeg,
        });
    }

    /// Serve a square JPEG of the image at `source_url`. Sets `fetched` once the image is here,
    /// so that its URL is known to be permitted.
    async fn prepare_cover(
        &self,
        ctx: &ProcessingContext,
        source_url: String,
        fetched: &OnceLock<()>,
    ) -> Result<Relayed<'_>, ArtworkError> {
        let failed = |err: std::io::Error| ArtworkError::Failed(err.to_string());
        let path = self.relay.allocate_temp_path("jpg").map_err(failed)?;
        let mut file = TempFileCleanup::new(path);
        let size = if let Some(jpeg) = self.known_cover(&source_url) {
            let _ = fetched.set(());
            tokio::fs::write(file.path(), &jpeg).await.map_err(failed)?;
            jpeg.len()
        } else {
            let image = self.artwork_client.fetch(&source_url).await?;
            let _ = fetched.set(());
            write_square_artwork(&image, file.path(), &self.config.ffmpeg_bin).await?;
            let jpeg = tokio::fs::read(file.path()).await.map_err(failed)?;
            let size = jpeg.len();
            self.remember_cover(source_url, jpeg);
            size
        };
        let path = file.path.take().expect("path present");
        Ok(self.relay_file(ctx, path, "image/jpeg", size as u64).await)
    }

    /// Run `audio`, and prepare the cover among `images` meanwhile. Audio that is ready waits up
    /// to [`ARTWORK_GRACE`] for it.
    async fn with_cover<'a, T>(
        &'a self,
        ctx: &ProcessingContext,
        images: &mut Vec<MediaImage>,
        audio: impl std::future::Future<Output = Result<T, MediaProcessError>>,
    ) -> Result<(T, Option<Relayed<'a>>), MediaProcessError> {
        let Some(source_url) = self.cover_source(ctx, images) else {
            return Ok((audio.await?, None));
        };
        let fetched = OnceLock::new();
        let cover = self.prepare_cover(ctx, source_url, &fetched);
        tokio::pin!(audio, cover);
        let (audio, cover) = tokio::select! {
            audio = &mut audio => {
                (audio?, tokio::time::timeout(ARTWORK_GRACE, cover).await.ok())
            }
            cover = &mut cover => (audio.await?, Some(cover)),
        };
        let session_id = &ctx.session_id;
        match cover {
            Some(Ok(relayed)) => {
                if let Some(image) = images.first_mut() {
                    image.url = relayed.url();
                    image.width = None;
                    image.height = None;
                }
                return Ok((audio, Some(relayed)));
            }
            Some(Err(ArtworkError::Failed(error))) => {
                tracing::debug!(%error, %session_id, "no square cover");
            }
            None if fetched.get().is_some() => {
                tracing::debug!(%session_id, "converting the cover takes too long");
            }
            // The sink must not fetch what this host may not.
            Some(Err(ArtworkError::Rejected)) | None => {
                tracing::debug!(%session_id, "dropping a cover that is refused or slow to come");
                images.clear();
            }
        }
        Ok((audio, None))
    }

    async fn process_audio(
        &self,
        ctx: &ProcessingContext,
        mut media: PlaybackMedia,
        cancel_rx: &watch::Receiver<bool>,
    ) -> Result<PlaybackMedia, MediaProcessError> {
        let allow_loopback = self.config.allow_loopback_sources;

        // 1. Expand inline DASH MPDs while preserving alternatives and DRM flags.
        let mut expanded = Vec::with_capacity(media.streams.len());
        // URLs extracted from an inline DASH manifest (e.g. YouTube googlevideo
        // renditions). Remote-pull sinks never receive clear ones directly: Sonos
        // never starts them, but plays the same audio over LAN HTTP. Step 3 drops
        // them from direct playback; step 4 relays buffered media and rejects live
        // media.
        let mut manifest_extracted = HashSet::new();
        let mut inline_without_audio = false;
        for stream in media.streams {
            match stream.source {
                StreamSource::InlineManifest(ref xml) => {
                    if let Some((url, mime)) =
                        extract_audio_from_inline_mpd(xml, &ctx.capabilities, allow_loopback)
                    {
                        // The query is for what the manifest names, so from here on it is
                        // part of the URL.
                        let url = match (url::Url::parse(&url), &stream.segment_query) {
                            (Ok(parsed), Some(query)) => with_query(parsed, query).into(),
                            _ => url,
                        };
                        manifest_extracted.insert(url.clone());
                        let mut extracted = PlaybackStream::url(url, mime);
                        extracted.drm = stream.drm;
                        extracted.request_headers = stream.request_headers;
                        expanded.push(extracted);
                    } else if !ctx.capabilities.has_container_preferences() {
                        // Sinks with unrestricted container preferences (mpv/AirPlay/command)
                        // can consume non-<BaseURL> inline manifests proxied through PlayerBridge.
                        expanded.push(stream);
                    } else {
                        inline_without_audio = true;
                    }
                }
                _ => expanded.push(stream),
            }
        }

        if expanded.is_empty() {
            return Err(MediaProcessError::IncompatibleMedia(
                if inline_without_audio {
                    "inline manifest has no extractable HTTP audio rendition".into()
                } else {
                    "media contains no playable streams".into()
                },
            ));
        }

        // 2. Leave media with only video streams to `ProfileNegotiator`, which rejects it,
        // instead of transcoding its audio.
        if !expanded.iter().any(|s| !is_video_mime(&s.content_type)) {
            media.streams = expanded;
            return Ok(media);
        }

        // 3. If any stream plays directly, leave out the others, so that the sink does not try
        // what it cannot play: DRM-protected streams, those that need the relay and, for
        // remote-pull sinks, URLs extracted from a manifest.
        let remote_pull = is_remote_pull(&ctx.capabilities);
        let is_live = media.stream_type == StreamType::Live;
        let is_compatible =
            |s: &PlaybackStream| stream_direct_compatible(s, &ctx.capabilities, is_live);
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
                && match &s.source {
                    StreamSource::Url(url) => !(remote_pull && manifest_extracted.contains(url)),
                    // The bridge cuts ranged responses, which not every player copes with, so
                    // a buffered source goes there only if step 4 cannot prepare it.
                    StreamSource::ByteSource(_) => is_live,
                    StreamSource::InlineManifest(_) => false,
                }
        };
        if expanded.iter().any(plays_direct) {
            expanded.retain(plays_direct);
            media.streams = expanded;
            let ((), cover) = self
                .with_cover(ctx, &mut media.images, async { Ok(()) })
                .await?;
            return Self::finish(media, cover, None, cancel_rx);
        }

        // 4. Prepare the first clear (non-DRM), non-video stream that works for the relay.
        let candidates: Vec<PlaybackStream> = expanded
            .iter()
            .filter(|s| s.drm.is_none() && !is_video_mime(&s.content_type))
            .cloned()
            .collect();
        let Some(candidate) = candidates.first() else {
            // Only DRM-protected and video streams remain: leave them for `ProfileNegotiator`.
            media.streams = expanded;
            return Ok(media);
        };

        if matches!(candidate.source, StreamSource::InlineManifest(_)) {
            media.streams = expanded;
            return Ok(media);
        }
        if is_live {
            return Err(MediaProcessError::IncompatibleMedia(
                "live streams require direct playback and cannot use finite relay buffering".into(),
            ));
        }
        let bridge_fallback = (matches!(candidate.source, StreamSource::ByteSource(_))
            && stream_direct_compatible(candidate, &ctx.capabilities, is_live))
        .then(|| candidate.clone());
        let only_first = bridge_fallback.is_some();
        // The hub names a stream without an ID by its URL. That of a byte source, served by the
        // bridge or the relay, is for the player only.
        if matches!(candidate.source, StreamSource::ByteSource(_)) {
            media.content_id.get_or_insert_default();
        }
        let duration = media.duration;
        let audio = async {
            match self
                .prepare_first_working(ctx, candidates, duration, only_first)
                .await
            {
                Ok((audio, mime)) => Ok((Some(audio), mime)),
                Err(err) if only_first => {
                    tracing::warn!(
                        %err,
                        session_id = %ctx.session_id,
                        "byte source not prepared; the player bridge serves it"
                    );
                    Ok((None, String::new()))
                }
                Err(err) => Err(err),
            }
        };
        let ((audio, mime), cover) = self.with_cover(ctx, &mut media.images, audio).await?;
        media.streams = match &audio {
            Some(audio) => vec![PlaybackStream::url(audio.url(), mime)],
            None => bridge_fallback.into_iter().collect(),
        };
        Self::finish(media, cover, audio, cancel_rx)
    }

    /// Hand `media` to the sink, with the files made for it, unless the session has stopped:
    /// then nobody would delete them.
    fn finish(
        media: PlaybackMedia,
        cover: Option<Relayed<'_>>,
        audio: Option<Relayed<'_>>,
        cancel_rx: &watch::Receiver<bool>,
    ) -> Result<PlaybackMedia, MediaProcessError> {
        if *cancel_rx.borrow() {
            return Err(cancelled());
        }
        for file in [cover, audio].into_iter().flatten() {
            file.keep();
        }
        Ok(media)
    }
}

async fn file_size(path: &Path) -> Result<u64, MediaProcessError> {
    let metadata = tokio::fs::metadata(path).await;
    metadata
        .map(|metadata| metadata.len())
        .map_err(|err| local_failure("reading a temporary file", &err))
}

/// Whether the file at `path` is an MP4 whose codec the sink does not list.
async fn copied_unlisted_codec(path: &Path, capabilities: &PlayerCapabilities) -> bool {
    let mut start = Vec::new();
    if let Ok(file) = tokio::fs::File::open(path).await {
        let _ = file.take(64 * 1024).read_to_end(&mut start).await;
    }
    // Only inspect MP4/ISOBMFF files (skip raw AAC, FLAC, Ogg, MP3, WAV, etc.).
    if start.get(4..8) != Some(b"ftyp") {
        return false;
    }
    // The `stsd` box: type, version, number of entries, then the size and type of the first.
    let entry = start.windows(20).find(|bytes| bytes.starts_with(b"stsd"));
    let codec = match entry.map(|entry| &entry[16..]) {
        Some(b"ac-3") => "ac3",
        Some(b"ec-3") => "eac3",
        Some(b"alac") => "alac",
        Some(b"fLaC") => "flac",
        Some(b"Opus") => "opus",
        _ => return false,
    };
    !capabilities.audio_codecs.is_empty() && !capabilities.supports_audio_codec(codec)
}

/// MP3, if the sink takes it.
fn mp3_for(capabilities: &PlayerCapabilities) -> Result<AudioTranscodeProfile, MediaProcessError> {
    if capabilities.supports_container("mp3") {
        return Ok(AudioTranscodeProfile::Mp3);
    }
    Err(MediaProcessError::IncompatibleMedia(
        "the sink takes neither this audio nor MP3".into(),
    ))
}

fn local_failure(what: &str, err: &std::io::Error) -> MediaProcessError {
    MediaProcessError::ProcessingFailed(format!("{what}: {err}"))
}

fn cancelled() -> MediaProcessError {
    MediaProcessError::ProcessingFailed("ffmpeg preparation cancelled on session stop".into())
}

fn source_failed(detail: String) -> MediaProcessError {
    MediaProcessError::Upstream(MediaResolveError::new(
        MediaResolveCode::UpstreamFailure,
        detail,
    ))
}

fn is_manifest_stream(url: &str, mime: &str) -> bool {
    url::Url::parse(url).is_ok_and(|parsed| manifest_header_or_ext(mime, &parsed))
}

/// A source on its way to a temporary file, of which it keeps the size within a limit.
struct SourceFile {
    cleanup: TempFileCleanup,
    file: tokio::io::BufWriter<tokio::fs::File>,
    total: u64,
    max_bytes: u64,
}

impl SourceFile {
    /// Creates the file at once: a task that is aborted in between could otherwise leave it
    /// behind.
    fn create(path: PathBuf, max_bytes: u64) -> Result<Self, MediaProcessError> {
        let cleanup = TempFileCleanup::new(path);
        let file = std::fs::File::create(cleanup.path())
            .map_err(|e| local_failure("creating source temp", &e))?;
        let file = tokio::fs::File::from_std(file);
        Ok(Self {
            cleanup,
            file: tokio::io::BufWriter::with_capacity(SOURCE_WRITE_BUFFER_BYTES, file),
            total: 0,
            max_bytes,
        })
    }

    /// Fail if a source of `total` bytes is too large.
    fn check_size(&self, total: u64) -> Result<(), MediaProcessError> {
        if total > self.max_bytes {
            return Err(MediaProcessError::ProcessingFailed(format!(
                "audio source exceeds the limit of {} bytes",
                self.max_bytes
            )));
        }
        Ok(())
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), MediaProcessError> {
        self.total = self.total.saturating_add(bytes.len() as u64);
        self.check_size(self.total)?;
        let written = self.file.write_all(bytes).await;
        written.map_err(|e| local_failure("writing source temp", &e))
    }

    async fn finish(mut self) -> Result<TempFileCleanup, MediaProcessError> {
        if self.total == 0 {
            return Err(source_failed("audio source was empty".into()));
        }
        let flushed = self.file.flush().await;
        flushed.map_err(|e| local_failure("writing source temp", &e))?;
        Ok(self.cleanup)
    }
}

enum Downloaded {
    Audio,
    /// The source is a manifest, whatever its type and URL say. The file is incomplete.
    Manifest,
}

async fn download_validated_audio(
    http: &ValidatedHttpClient,
    raw_url: &str,
    headers: &HashMap<String, String>,
    allow_loopback: bool,
    file: &mut SourceFile,
) -> Result<Downloaded, MediaProcessError> {
    let no_headers = HashMap::new();
    let mut headers = headers;
    let mut url = raw_url.to_string();
    let mut stated_total: Option<u64> = None;
    let mut ranged = true;
    for _ in 0..MAX_RANGE_REQUESTS {
        // googlevideo throttles range-less requests to about twice real time,
        // which can outlast `prepare_timeout`, but serves open ranges at full
        // speed. A server may answer an open range with only part of the file,
        // so request the rest until the bytes received reach the
        // `Content-Range` total. If a server does not state the total, the end of
        // the file cannot be told, so request it without a range.
        let received_before = file.total;
        let range = ranged.then(|| format!("bytes={received_before}-"));
        let reply = send_validated_request(
            http,
            &url,
            headers,
            allow_loopback,
            &[],
            None,
            range.as_deref(),
            false,
        )
        .await
        .map_err(|err| match err {
            FetchError::Refused(reason) => MediaProcessError::IncompatibleMedia(reason.into()),
            err => source_failed(err.to_string()),
        })?;
        let mut resp = reply.response;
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
                .map(|(start, _end, full_len)| (start, full_len))
                .ok_or_else(|| {
                    source_failed(
                        "audio source sent a partial response without a valid Content-Range".into(),
                    )
                })?;
            if start != received_before {
                return Err(source_failed(
                    "audio source sent a partial response for the wrong range".into(),
                ));
            }
            if received_before == 0 && full_len.is_none() && ranged {
                ranged = false;
                continue;
            }
            let Some(full_len) = full_len else {
                return Err(source_failed(
                    "audio source does not state the length of a partial response".into(),
                ));
            };
            if received_before > 0 && Some(full_len) != stated_total {
                return Err(source_failed(
                    "audio source changed length mid-download".into(),
                ));
            }
            stated_total = Some(full_len);
            Some(full_len)
        } else if received_before == 0 {
            // The whole file.
            None
        } else {
            return Err(source_failed(
                "audio source stopped honouring range requests mid-download".into(),
            ));
        };
        let length = resp.content_length().unwrap_or(0);
        file.check_size(
            expected_total
                .unwrap_or(0)
                .max(received_before.saturating_add(length)),
        )?;

        let is_manifest_start = |buf: &[u8]| {
            if starts_like_manifest(buf) {
                return true;
            }
            vibecast_audio_common::strip_bom_and_ws(buf)
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"<MPD"))
        };

        let mut sniff_buf = Vec::new();
        let mut sniffing = file.total == 0;
        while let Some(bytes) = resp
            .chunk()
            .await
            .map_err(|e| source_failed(format!("reading audio: {}", e.without_url())))?
        {
            if sniffing {
                sniff_buf.extend_from_slice(&bytes);
                if is_manifest_start(&sniff_buf) {
                    return Ok(Downloaded::Manifest);
                }
                if !could_be_manifest_prefix(&sniff_buf) || sniff_buf.len() >= SNIFF_WINDOW_BYTES {
                    file.write(&sniff_buf).await?;
                    sniff_buf.clear();
                    sniffing = false;
                }
            } else {
                file.write(&bytes).await?;
            }
        }
        if !sniff_buf.is_empty() {
            if is_manifest_start(&sniff_buf) {
                return Ok(Downloaded::Manifest);
            }
            file.write(&sniff_buf).await?;
        }

        if expected_total.is_none_or(|len| file.total >= len) {
            return Ok(Downloaded::Audio);
        }
        if file.total == received_before {
            return Err(source_failed(
                "audio source sent an empty partial response".into(),
            ));
        }
        // Do not follow the same redirects again for every part.
        let raw_origin = url::Url::parse(raw_url).ok().map(|url| origin_key(&url));
        if raw_origin != Some(origin_key(&reply.final_url)) {
            headers = &no_headers;
        }
        url = reply.final_url.into();
    }
    Err(source_failed(
        "audio source needed too many range requests".into(),
    ))
}

async fn copy_byte_source(
    source: &dyn MediaByteSource,
    file: &mut SourceFile,
) -> Result<(), MediaProcessError> {
    let expected_total = source.len();
    file.check_size(expected_total.unwrap_or(0))?;
    while expected_total.is_none_or(|len| file.total < len) {
        let end = file.total.saturating_add(BYTE_SOURCE_CHUNK_BYTES);
        let end = end.min(expected_total.unwrap_or(u64::MAX));
        let chunk = source
            .read_range(file.total, Some(end))
            .await
            .map_err(|err| source_failed(format!("reading audio byte source: {err}")))?;
        if chunk.is_empty() {
            if expected_total.is_some() {
                return Err(source_failed(
                    "audio byte source ended before advertised length".into(),
                ));
            }
            break;
        }
        if chunk.len() as u64 > end - file.total {
            return Err(MediaProcessError::ProcessingFailed(
                "audio byte source returned more bytes than requested".into(),
            ));
        }
        file.write(&chunk).await?;
    }
    Ok(())
}

fn stream_direct_compatible(
    stream: &PlaybackStream,
    capabilities: &PlayerCapabilities,
    is_live: bool,
) -> bool {
    !is_video_mime(&stream.content_type)
        && match &stream.source {
            StreamSource::Url(url) => !needs_relay(stream, url, capabilities, is_live),
            // The player bridge serves byte sources to sinks that run on this machine.
            StreamSource::ByteSource(_) => !is_remote_pull(capabilities),
            StreamSource::InlineManifest(_) => false,
        }
}

#[async_trait]
impl MediaProcessor for FfmpegAudioProcessor {
    fn name(&self) -> &'static str {
        "ffmpeg-audio"
    }

    async fn process(
        &self,
        ctx: &ProcessingContext,
        media: PlaybackMedia,
    ) -> Result<PlaybackMedia, MediaProcessError> {
        if !ctx.capabilities.is_audio_only()
            || ctx.capabilities.platform == vibecast_sdk::Platform::Browser
        {
            return Ok(media);
        }
        if media.streams.is_empty() {
            return Err(MediaProcessError::IncompatibleMedia(
                "media contains no playable streams".into(),
            ));
        }

        let (cancel_rx, _cancel_guard) = self.register_session_cancel(&ctx.session_id);
        let mut stopped = cancel_rx.clone();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|&stopped| stopped) => Err(cancelled()),
            result = self.process_audio(ctx, media, &cancel_rx) => result,
        }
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

    /// Whether a buffered stream has to be prepared for the sink.
    fn relay_needed(url: &str, mime: &str, headers: bool, caps: &PlayerCapabilities) -> bool {
        let mut stream = PlaybackStream::url(url, mime);
        if headers {
            stream = stream.with_request_header("X-Auth", "1");
        }
        needs_relay(&stream, url, caps, false)
    }

    fn context(session_id: &str, capabilities: PlayerCapabilities) -> ProcessingContext {
        ProcessingContext::new(session_id, "default-media", capabilities)
    }

    async fn processor(config: FfmpegProcessorConfig) -> FfmpegAudioProcessor {
        let config = FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..config
        };
        FfmpegAudioProcessor::start(config).await.unwrap()
    }

    /// Download `url` as the processor does, of at most 1 MiB.
    async fn download(url: &str) -> Result<Vec<u8>, MediaProcessError> {
        let proc = processor(FfmpegProcessorConfig {
            max_media_bytes: 1 << 19,
            prepare_timeout: Duration::from_secs(1),
            ..Default::default()
        })
        .await;
        let file = proc.download_url(url, &HashMap::new()).await?;
        let bytes = std::fs::read(file.expect("no manifest").path()).unwrap();
        Ok(bytes)
    }

    /// A program that `ffmpeg_bin` can name.
    fn script(dir: &Path, text: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("fake-ffmpeg");
        std::fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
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
        let (url, mime) = extract_audio_from_inline_mpd(mpd, &sonos_caps(), false).unwrap();
        assert_eq!(url, "https://cdn.example/aac140.m4a");
        assert_eq!(mime, "audio/mp4");
    }

    #[test]
    fn relay_policy_and_encoding_selection() {
        let sonos = sonos_caps();
        assert!(!relay_needed(
            "http://radio.example/stream.mp3",
            "audio/mpeg",
            false,
            &sonos
        ));
        assert!(relay_needed(
            "http://127.0.0.1:8010/x.mp3",
            "audio/mpeg",
            false,
            &sonos
        ));
        assert!(relay_needed(
            "https://cdn.example/audio.webm",
            "audio/webm",
            false,
            &sonos
        ));
        assert!(relay_needed(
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
        assert!(!relay_needed(
            "https://cdn.example/song.m4a",
            "audio/mp4",
            true,
            &command
        ));

        // Named by its URL as a playlist.
        let playlist = "http://radio.example/stream.m3u8";
        assert!(relay_needed(playlist, "audio/mpeg", false, &sonos));
        let stream = PlaybackStream::url(playlist, "audio/mpeg");
        assert!(!needs_relay(&stream, playlist, &sonos, true));
        // A codec in MP4 that the sink does not list.
        for (mime, needed) in [
            ("audio/mp4; codecs=\"mp4a.40.2\"", false),
            ("audio/mp4; codecs=\"ec-3\"", true),
        ] {
            assert_eq!(
                relay_needed("http://cdn.example/song.m4a", mime, false, &sonos),
                needed,
                "{mime}"
            );
            assert_eq!(select_encoding(mime, &sonos).is_converted(), needed);
        }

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

    fn temp_root(proc: &FfmpegAudioProcessor) -> PathBuf {
        let path = proc.relay().allocate_temp_path("x").unwrap();
        path.parent().unwrap().to_path_buf()
    }

    #[tokio::test]
    async fn relay_server_serves_ranges_head_dlna_headers_and_cleans_up() {
        let relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        let path = relay.allocate_temp_path("mp3").unwrap();
        tokio::fs::write(&path, b"0123456789abcdef").await.unwrap();
        let url = relay
            .register_file("sess-1", path.clone(), "audio/mpeg".into(), 16)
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
            .contains("DLNA.ORG_PN=MP3;DLNA.ORG_OP=01;DLNA.ORG_CI=0"));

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

    #[tokio::test]
    async fn a_refused_download_leaves_no_file() {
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
            .unwrap()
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

        proc.shutdown().await;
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
        media_direct.images = vec![MediaImage {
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
        media_relay.images = vec![MediaImage {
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
        media_fail_open.images = vec![MediaImage {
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
        media_ssrf_art.images = vec![MediaImage {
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
        media_redir_art.images = vec![MediaImage {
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
        media_mpv.images = vec![MediaImage {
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
            .register_file("same-sess", f1, "audio/mpeg".into(), 13)
            .await;
        let url2 = relay
            .register_file("same-sess", f2, "audio/mpeg".into(), 13)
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
            media.images = vec![MediaImage {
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
        let (direct, relayed) = tokio::time::timeout(ARTWORK_GRACE * 2, loads)
            .await
            .expect("both loads finish without the cover");
        // Nobody knows yet whether the sinks may fetch it.
        assert!(direct.images.is_empty() && relayed.images.is_empty());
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
                            // The pipeline has removed its own directory by then.
                            let names: Vec<_> = std::fs::read_dir(temp_root(&p))
                                .unwrap()
                                .map(|entry| entry.unwrap().path())
                                .collect();
                            let ready = names
                                .iter()
                                .any(|path| path.extension() == Some("jpg".as_ref()));
                            let working = names.iter().any(|path| {
                                let name = path.file_name().unwrap().to_string_lossy();
                                name.starts_with(".artwork-")
                            });
                            if ready && !working {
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
        media_art_first.images = vec![MediaImage {
            url: format!("http://127.0.0.1:{port}/cover.bmp"),
            width: None,
            height: None,
        }];
        let err_a = proc.process(&ctx, media_art_first).await.unwrap_err();
        assert!(matches!(err_a, MediaProcessError::Upstream(_)));
        assert_eq!(std::fs::read_dir(temp_root(&proc)).unwrap().count(), 0);

        // Case B: Audio fails immediately while artwork fetch hangs -> returns promptly without waiting 5s.
        let mut media_audio_first = PlaybackMedia::new(
            "fail-relay-audio-first",
            vec![PlaybackStream::url(
                format!("http://127.0.0.1:{port}/missing.ogg"),
                "audio/ogg",
            )],
            StreamType::Buffered,
        );
        media_audio_first.images = vec![MediaImage {
            url: format!("http://127.0.0.1:{port}/hanging-cover.bmp"),
            width: None,
            height: None,
        }];
        let start = tokio::time::Instant::now();
        let err_b = proc.process(&ctx, media_audio_first).await.unwrap_err();
        assert!(matches!(err_b, MediaProcessError::Upstream(_)));
        assert!(
            start.elapsed() < ARTWORK_GRACE,
            "process waited on hanging artwork: {:?}",
            start.elapsed()
        );
        art_gate.notify_waiters();
        assert_eq!(std::fs::read_dir(temp_root(&proc)).unwrap().count(), 0);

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
        media.images = vec![MediaImage {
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
    async fn a_stop_ends_the_preparation_of_a_cover() {
        use axum::routing::get;

        let art_entered = Arc::new(tokio::sync::Notify::new());
        let art_gate = Arc::new(tokio::sync::Notify::new());
        let art_entered_srv = Arc::clone(&art_entered);
        let art_gate_srv = Arc::clone(&art_gate);
        let app = axum::Router::new().route(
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
            .unwrap(),
        );

        // `on_session_stop` during direct-path artwork preparation makes `process` return an error.
        let proc_cancel = Arc::clone(&proc);
        let job = tokio::spawn(async move {
            let mut media_cancel = PlaybackMedia::new(
                "stopped-cover",
                vec![PlaybackStream::url(
                    "http://198.51.100.10/direct.mp3".to_string(),
                    "audio/mpeg",
                )],
                StreamType::Buffered,
            );
            media_cancel.images = vec![MediaImage {
                url: format!("http://127.0.0.1:{port}/gated-cover.bmp"),
                width: None,
                height: None,
            }];
            let ctx_cancel = ProcessingContext {
                session_id: "sess-stopped-cover".into(),
                app_id: "default-media".into(),
                capabilities: sonos_caps(),
                http: reqwest::Client::new(),
            };
            proc_cancel.process(&ctx_cancel, media_cancel).await
        });
        tokio::time::timeout(Duration::from_secs(3), art_entered.notified())
            .await
            .expect("artwork gate not reached");
        proc.on_session_stop("sess-stopped-cover").await;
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
        let url = format!("http://127.0.0.1:{port}/capped");
        let got = download(&url).await.unwrap();
        assert_eq!(got.len(), body.len(), "download stopped early");
        assert!(got == body, "downloaded bytes differ from the source");
        server.abort();
    }

    #[tokio::test]
    async fn a_part_of_unknown_total_is_not_taken_as_the_whole_file() {
        use axum::http::{header, HeaderMap, StatusCode};
        use axum::response::IntoResponse;

        let app =
            axum::Router::new().fallback(|uri: axum::http::Uri, headers: HeaderMap| async move {
                if headers.contains_key(header::RANGE) || uri.path() == "/always" {
                    let range = [(header::CONTENT_RANGE, "bytes 0-2/*")];
                    (StatusCode::PARTIAL_CONTENT, range, "abc").into_response()
                } else {
                    "abcdef".into_response()
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let result = download(&format!("http://127.0.0.1:{port}/ranged")).await;
        assert_eq!(result.unwrap(), b"abcdef");
        let result = download(&format!("http://127.0.0.1:{port}/always")).await;
        assert!(
            matches!(result, Err(MediaProcessError::Upstream(_))),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn parts_that_do_not_fit_together_are_an_upstream_failure() {
        use axum::http::{header, HeaderMap, StatusCode};
        use axum::response::IntoResponse;

        // The first part is right. `reply` answers the request for the rest.
        let app =
            axum::Router::new().fallback(|uri: axum::http::Uri, headers: HeaderMap| async move {
                let part = |range: &'static str, body: &'static str| {
                    (
                        StatusCode::PARTIAL_CONTENT,
                        [(header::CONTENT_RANGE, range)],
                        body,
                    )
                        .into_response()
                };
                match (headers[header::RANGE].to_str().unwrap(), uri.path()) {
                    ("bytes=0-", _) => part("bytes 0-2/6", "abc"),
                    (_, "/right") => part("bytes 3-5/6", "def"),
                    (_, "/start") => part("bytes 2-5/6", "cdef"),
                    (_, "/length") => part("bytes 3-6/7", "defg"),
                    (_, "/empty") => part("bytes 3-5/6", ""),
                    _ => "abcdef".into_response(),
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let result = download(&format!("http://127.0.0.1:{port}/right")).await;
        assert_eq!(result.unwrap(), b"abcdef");
        for path in ["start", "length", "empty", "no-range"] {
            let result = download(&format!("http://127.0.0.1:{port}/{path}")).await;
            assert!(
                matches!(result, Err(MediaProcessError::Upstream(_))),
                "{path}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn download_gives_up_when_capped_parts_outlast_the_timeout() {
        // Fifty 200 ms parts against a 1 s budget: each part alone fits, all do not.
        let body = vec![7u8; 50_000];
        let (port, server) =
            spawn_capped_range_server(body, 1_000, Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        let result = download(&format!("http://127.0.0.1:{port}/capped")).await;

        assert!(
            matches!(result, Err(MediaProcessError::Upstream(_))),
            "{result:?}"
        );
        // The one deadline covers every part: it fails near 1 s, not after all parts (10 s).
        assert!(
            started.elapsed() < Duration::from_secs(8),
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
    async fn a_byte_source_is_copied_whole_or_refused() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        for (max_media_bytes, fits) in [(2500, true), (2499, false)] {
            for advertise_len in [true, false] {
                let proc = processor(FfmpegProcessorConfig {
                    max_media_bytes,
                    ..Default::default()
                })
                .await;
                let source = TestByteSource {
                    data: data.clone().into(),
                    advertise_len,
                };
                match proc.download_byte_source(&source).await {
                    Ok(file) => assert!(fits && std::fs::read(file.path()).unwrap() == data),
                    Err(err) => assert!(!fits && err.to_string().contains("limit"), "{err}"),
                }
                assert_eq!(std::fs::read_dir(temp_root(&proc)).unwrap().count(), 0);
            }
        }
    }

    /// Whether the process that wrote its ID to `file` has ended.
    async fn has_ended(file: &Path) -> bool {
        let pid = std::fs::read_to_string(file).unwrap();
        let stat = PathBuf::from(format!("/proc/{}/stat", pid.trim()));
        for _ in 0..100 {
            // A killed child stays a zombie until it is reaped.
            if std::fs::read_to_string(&stat).map_or(true, |stat| stat.contains(") Z ")) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    #[derive(Debug)]
    struct StalledSource;

    #[async_trait]
    impl MediaByteSource for StalledSource {
        fn len(&self) -> Option<u64> {
            None
        }

        async fn read_range(
            &self,
            _start: u64,
            _end: Option<u64>,
        ) -> Result<bytes::Bytes, vibecast_sdk::MediaByteError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn a_running_ffmpeg_ends_with_the_session_the_load_or_the_time() {
        for how in ["stop", "drop", "timeout"] {
            let dir = tempfile::tempdir().unwrap();
            let pid = dir.path().join("pid");
            let text = format!(
                "echo $$ > {0}.new; mv {0}.new {0}; exec sleep 60",
                pid.display()
            );
            let seconds = if how == "timeout" { 1 } else { 50 };
            let proc = Arc::new(
                processor(FfmpegProcessorConfig {
                    ffmpeg_bin: script(dir.path(), &text),
                    prepare_timeout: Duration::from_secs(seconds),
                    ..Default::default()
                })
                .await,
            );
            let source = Arc::new(TestByteSource {
                data: minimal_wav_pcm().into(),
                advertise_len: true,
            });
            let stream = PlaybackStream::byte_source(source, "audio/wav");
            let media = PlaybackMedia::new("s", vec![stream], StreamType::Buffered);
            let job = tokio::spawn({
                let proc = Arc::clone(&proc);
                async move { proc.process(&context("s", sonos_caps()), media).await }
            });
            tokio::time::timeout(Duration::from_secs(20), async {
                while !pid.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("ffmpeg was not started");
            match how {
                "stop" => proc.on_session_stop("s").await,
                "drop" => job.abort(),
                _ => {}
            }
            let result = tokio::time::timeout(Duration::from_secs(20), job)
                .await
                .unwrap();
            let expected = match how {
                "stop" => "cancelled",
                "timeout" => "timed out",
                _ => "",
            };
            match result {
                Ok(result) => {
                    let err = result.unwrap_err().to_string();
                    assert!(
                        !expected.is_empty() && err.contains(expected),
                        "{how}: {err}"
                    );
                }
                Err(err) => assert!(how == "drop" && err.is_cancelled(), "{how}: {err}"),
            }
            assert!(has_ended(&pid).await, "{how}: ffmpeg is still running");
            assert_eq!(
                std::fs::read_dir(temp_root(&proc)).unwrap().count(),
                0,
                "{how}"
            );
        }
    }

    #[tokio::test]
    async fn a_stalled_source_ends_with_the_time_or_the_session() {
        // Its backlog accepts connections and nothing answers them.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/a.ogg", silent.local_addr().unwrap());
        for (stream, stop) in [
            (
                PlaybackStream::byte_source(Arc::new(StalledSource), "audio/wav"),
                false,
            ),
            (
                PlaybackStream::byte_source(Arc::new(StalledSource), "audio/wav"),
                true,
            ),
            (PlaybackStream::url(url, "audio/ogg"), true),
        ] {
            let proc = processor(FfmpegProcessorConfig {
                prepare_timeout: Duration::from_secs(if stop { 50 } else { 1 }),
                ..Default::default()
            })
            .await;
            let media = PlaybackMedia::new("s", vec![stream], StreamType::Buffered);
            // The bridge could serve a byte source to this sink, but not after a stop.
            let mut capabilities = sonos_caps();
            if stop {
                capabilities.platform = Platform::Other("mpv".into());
            }
            let ctx = context("s", capabilities);
            let load = proc.process(&ctx, media);
            let stopping = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if stop {
                    proc.on_session_stop("s").await;
                }
            };
            let both = async { tokio::join!(load, stopping).0 };
            let result = tokio::time::timeout(Duration::from_secs(20), both)
                .await
                .unwrap();
            let err = result.unwrap_err().to_string();
            let expected = if stop { "cancelled" } else { "timed out" };
            assert!(err.contains(expected), "{err}");
        }
    }

    #[tokio::test]
    async fn later_streams_share_one_period() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = silent.local_addr().unwrap();
        let streams = (0..6)
            .map(|i| PlaybackStream::url(format!("http://{address}/{i}.ogg"), "audio/ogg"))
            .collect();
        let proc = processor(FfmpegProcessorConfig {
            prepare_timeout: Duration::from_secs(1),
            ..Default::default()
        })
        .await;
        let media = PlaybackMedia::new("s", streams, StreamType::Buffered);
        let started = std::time::Instant::now();
        let result = proc.process(&context("s", sonos_caps()), media).await;
        assert!(
            matches!(result, Err(MediaProcessError::Upstream(_))),
            "{result:?}"
        );
        // One period each would take 6 s.
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn the_tracks_of_an_album_share_one_cover() {
        let requests = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&requests);
        let app = axum::Router::new().fallback(move || {
            counter.fetch_add(1, Ordering::Relaxed);
            async { minimal_bmp_4x2() }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let proc = processor(FfmpegProcessorConfig::default()).await;
        let load = |session: &'static str, cover: &str| {
            let stream = PlaybackStream::url("http://198.51.100.10/a.mp3", "audio/mpeg");
            let mut media = PlaybackMedia::new(session, vec![stream], StreamType::Buffered);
            media.images = vec![MediaImage {
                url: format!("http://{address}/{cover}"),
                width: None,
                height: None,
            }];
            let proc = &proc;
            async move {
                let result = proc.process(&context(session, sonos_caps()), media).await;
                result.unwrap().images[0].url.clone()
            }
        };
        let first = load("load-1", "album").await;
        assert!(first.starts_with(&proc.relay().base_url()));
        let jpeg = |url: String| async move {
            let reply = reqwest::get(url).await.unwrap();
            assert_eq!(reply.status(), 200);
            reply.bytes().await.unwrap()
        };
        let cover = jpeg(first).await;
        // The core stops a load once the next one has replaced it.
        let second = load("load-2", "album").await;
        proc.on_session_stop("load-1").await;
        assert_eq!(jpeg(second).await, cover);
        assert_eq!(requests.load(Ordering::Relaxed), 1);
        const SINGLES: [&str; MAX_KNOWN_COVERS] = ["1", "2", "3", "4", "5", "6", "7", "8"];
        for single in SINGLES {
            load(single, single).await;
        }
        assert_eq!(requests.load(Ordering::Relaxed), 9);
        load("last", "album").await;
        assert_eq!(
            requests.load(Ordering::Relaxed),
            10,
            "only the last ones stay"
        );
    }

    #[tokio::test]
    async fn a_live_inline_manifest_goes_to_sinks_that_read_manifests() {
        let proc = processor(FfmpegProcessorConfig::default()).await;
        for (platform, passed) in [("mpv", true), ("sonos", false)] {
            let mut capabilities = sonos_caps();
            if platform == "mpv" {
                capabilities.platform = Platform::Other("mpv".into());
                capabilities.containers = Vec::new();
            }
            let stream = PlaybackStream::inline_manifest("<MPD/>", "application/dash+xml");
            let media = PlaybackMedia::new("s", vec![stream], StreamType::Live);
            let result = proc.process(&context("s", capabilities), media).await;
            assert_eq!(result.is_ok(), passed, "{platform}: {result:?}");
        }
    }

    #[tokio::test]
    async fn a_byte_source_without_an_id_does_not_get_its_url_as_one() {
        let proc = processor(FfmpegProcessorConfig::default()).await;
        let source = Arc::new(TestByteSource {
            data: minimal_wav_pcm().into(),
            advertise_len: true,
        });
        let stream = PlaybackStream::byte_source(source, "audio/wav");
        let media = PlaybackMedia::new("s", vec![stream], StreamType::Buffered);
        let media = proc
            .process(&context("s", sonos_caps()), media)
            .await
            .unwrap();
        assert!(matches!(media.streams[0].source, StreamSource::Url(_)));
        assert_eq!(media.content_id.as_deref(), Some(""));
    }

    #[tokio::test]
    async fn a_sink_that_does_not_list_mp3_never_gets_it() {
        let proc = processor(FfmpegProcessorConfig::default()).await;
        let capabilities = PlayerCapabilities {
            containers: vec!["flac".into()],
            ..sonos_caps()
        };
        let source = Arc::new(TestByteSource {
            data: minimal_wav_pcm().into(),
            advertise_len: true,
        });
        // The second one is not FLAC, so that it cannot be copied.
        for mime in ["audio/wav", "audio/flac"] {
            let stream = PlaybackStream::byte_source(source.clone(), mime);
            let media = PlaybackMedia::new("s", vec![stream], StreamType::Buffered);
            let result = proc
                .process(&context("s", capabilities.clone()), media)
                .await;
            // WAV is transcoded to FLAC by its muxer or refused, but never becomes MP3.
            assert!(result.is_err(), "{mime}: {result:?}");
        }
    }

    #[tokio::test]
    async fn local_sinks_get_a_byte_source_from_the_bridge_if_it_cannot_be_prepared() {
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            max_media_bytes: 50_000,
            ..Default::default()
        })
        .await
        .unwrap();
        let dir = generate(1, &["a.wav"]).await;
        let short = std::fs::read(dir.path().join("a.wav")).unwrap();
        let dir = generate(1, &["-ar", "8000", "a.wav"]).await;
        let fits = std::fs::read(dir.path().join("a.wav")).unwrap();
        // The relay takes sources of up to twice `max_media_bytes`.
        let long = vec![0; 100_001];
        for (platform, data, stream_type, expected) in [
            ("mpv", &fits, StreamType::Buffered, "relay"),
            ("mpv", &long, StreamType::Buffered, "bridge"),
            (
                "mpv",
                &long[..60_000].to_vec(),
                StreamType::Buffered,
                "bridge",
            ),
            ("mpv", &short, StreamType::Live, "bridge"),
            ("sonos", &long, StreamType::Buffered, "error"),
            ("sonos", &short, StreamType::Live, "error"),
        ] {
            let mut capabilities = sonos_caps();
            if platform != "sonos" {
                capabilities.platform = Platform::Other(platform.into());
                capabilities.containers = Vec::new();
            }
            let ctx = ProcessingContext {
                session_id: "s".into(),
                app_id: "CC32E753".into(),
                capabilities,
                http: reqwest::Client::new(),
            };
            let source = Arc::new(TestByteSource {
                data: data.clone().into(),
                advertise_len: false,
            });
            let stream = PlaybackStream::byte_source(source, "audio/wav");
            let media = PlaybackMedia::new("s", vec![stream], stream_type);
            let outcome = match proc.process(&ctx, media).await {
                Ok(media) => match media.streams[0].source {
                    StreamSource::ByteSource(_) => "bridge",
                    _ => "relay",
                },
                Err(_) => "error",
            };
            assert_eq!(outcome, expected, "{platform}, {} bytes", data.len());
        }
    }

    #[tokio::test]
    async fn ffmpeg_cannot_fetch_what_a_manifest_hides_from_the_proxy() {
        use std::os::unix::fs::PermissionsExt;

        // Stands in for a demuxer that opens a URL the proxy has not seen.
        let hidden = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hidden_url = format!("http://{}/x", hidden.local_addr().unwrap());
        let dir = generate(1, &[HLS, &["list.m3u8"]].concat()).await;
        let bin = dir.path().join("fetching-ffmpeg");
        std::fs::write(
            &bin,
            format!("#!/bin/sh\nexec ffmpeg -nostdin -i {hidden_url} -f null -\n"),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (port, srv) = serve_dir(dir.path()).await;
        let stream = PlaybackStream::url(
            format!("http://127.0.0.1:{port}/list.m3u8"),
            "application/vnd.apple.mpegurl",
        );
        tokio::select! {
            _ = hidden.accept() => panic!("ffmpeg connected to {hidden_url}"),
            (_proc, result) = process_with(stream, 1_000_000, bin.to_str().unwrap()) => {
                assert!(result.is_err());
            }
        }
        srv.abort();
    }

    #[tokio::test]
    async fn processor_adapts_byte_source_onto_relay_and_cleans_up_on_stop() {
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

    /// Run `ffmpeg` with `args` on a sine tone of `seconds` in a new directory that also
    /// holds an HLS key.
    async fn generate(seconds: u32, args: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("key.bin"), b"0123456789abcdef").unwrap();
        std::fs::write(dir.path().join("keyinfo"), "key.bin\nkey.bin\n").unwrap();
        let status = Command::new("ffmpeg")
            .current_dir(dir.path())
            .args(["-nostdin", "-loglevel", "error", "-f", "lavfi", "-i"])
            .arg(format!("sine=d={seconds}"))
            .args(args)
            .status()
            .await
            .unwrap();
        assert!(status.success());
        dir
    }

    /// Serve the files of `dir`, requiring `?sig=S3CRET` on `.ts` segments.
    async fn serve_dir(dir: &Path) -> (u16, tokio::task::JoinHandle<()>) {
        use axum::http::{StatusCode, Uri};
        use axum::response::IntoResponse;

        let dir = dir.to_path_buf();
        let app = axum::Router::new().fallback(move |uri: Uri| {
            let file = std::fs::read(dir.join(uri.path().trim_start_matches('/')));
            async move {
                match file {
                    Ok(_) if uri.path().ends_with(".ts") && uri.query() != Some("sig=S3CRET") => {
                        StatusCode::FORBIDDEN.into_response()
                    }
                    Ok(body) => body.into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (port, handle)
    }

    async fn process_for_sonos(
        stream: PlaybackStream,
    ) -> (
        FfmpegAudioProcessor,
        Result<PlaybackMedia, MediaProcessError>,
    ) {
        process_with_limit(stream, FfmpegProcessorConfig::default().max_media_bytes).await
    }

    async fn process_with_limit(
        stream: PlaybackStream,
        max_media_bytes: u64,
    ) -> (
        FfmpegAudioProcessor,
        Result<PlaybackMedia, MediaProcessError>,
    ) {
        process_with(stream, max_media_bytes, "ffmpeg").await
    }

    async fn process_with(
        stream: PlaybackStream,
        max_media_bytes: u64,
        ffmpeg_bin: &str,
    ) -> (
        FfmpegAudioProcessor,
        Result<PlaybackMedia, MediaProcessError>,
    ) {
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            ffmpeg_bin: ffmpeg_bin.into(),
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            max_media_bytes,
            ..Default::default()
        })
        .await
        .unwrap();
        let ctx = ProcessingContext {
            session_id: "s".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };
        let media = PlaybackMedia::new("s", vec![stream], StreamType::Buffered);
        let result = proc.process(&ctx, media).await;
        (proc, result)
    }

    fn relayed(result: &Result<PlaybackMedia, MediaProcessError>) -> (String, String) {
        let stream = &result.as_ref().unwrap().streams[0];
        let StreamSource::Url(url) = &stream.source else {
            panic!("expected a relay URL");
        };
        (url.clone(), stream.content_type.clone())
    }

    const HLS: &[&str] = &[
        "-c:a",
        "aac",
        "-hls_time",
        "1",
        "-hls_playlist_type",
        "vod",
        "-hls_segment_filename",
        "seg%d.ts",
    ];

    #[tokio::test]
    async fn signed_and_encrypted_hls_is_prepared_but_a_gap_is_an_error() {
        let encrypted = [HLS, &["-hls_key_info_file", "keyinfo", "list.m3u8"]].concat();
        let dir = generate(4, &encrypted).await;
        let (port, srv) = serve_dir(dir.path()).await;
        // Neither the path nor the server's content type says that this is a playlist.
        std::fs::copy(dir.path().join("list.m3u8"), dir.path().join("list")).unwrap();
        let stream = PlaybackStream::url(
            format!("http://127.0.0.1:{port}/list?name=list.m3u8"),
            "application/vnd.apple.mpegurl",
        )
        .with_segment_query("sig=S3CRET");

        let (_proc, result) = process_for_sonos(stream.clone()).await;
        let (url, mime) = relayed(&result);
        assert_eq!(mime, "audio/mpeg");
        // 4 s at 192 kbps.
        let bytes = reqwest::get(url).await.unwrap().bytes().await.unwrap();
        assert!(bytes.len() > 90_000, "only {} bytes", bytes.len());

        let playlist = std::fs::read_to_string(dir.path().join("list.m3u8")).unwrap();
        let last = playlist.lines().rfind(|l| l.ends_with(".ts")).unwrap();
        for segment in ["seg1.ts", last] {
            let (path, hidden) = (dir.path().join(segment), dir.path().join("hidden"));
            std::fs::rename(&path, &hidden).unwrap();
            let (_proc, result) = process_for_sonos(stream.clone()).await;
            let err = result.unwrap_err();
            assert!(err.to_string().contains("incomplete"), "{segment}: {err}");
            assert!(matches!(err, MediaProcessError::Upstream(_)), "{err:?}");
            std::fs::rename(&hidden, &path).unwrap();
        }
        srv.abort();
    }

    #[tokio::test]
    async fn ffmpeg_failure_does_not_name_the_signed_url() {
        let dir = tempfile::tempdir().unwrap();
        let (port, srv) = serve_dir(dir.path()).await;
        let (_proc, result) = process_for_sonos(PlaybackStream::url(
            format!("http://127.0.0.1:{port}/gone.m3u8?sig=S3CRET"),
            "application/vnd.apple.mpegurl",
        ))
        .await;
        let err = result.unwrap_err().to_string();
        assert!(err.contains("exited with error: "), "{err}");
        assert!(!err.contains("S3CRET") && !err.contains("/p/"), "{err}");
        srv.abort();
    }

    #[tokio::test]
    async fn downloaded_manifest_cannot_read_local_files() {
        let dir = generate(1, &["-c:a", "aac", "private.m4a"]).await;
        std::fs::write(
            dir.path().join("song.flac"),
            format!(
                r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" profiles="urn:mpeg:dash:profile:isoff-on-demand:2011" type="static" mediaPresentationDuration="PT1S"><Period><AdaptationSet mimeType="audio/mp4"><Representation id="1" bandwidth="1"><BaseURL>file://{}/private.m4a</BaseURL></Representation></AdaptationSet></Period></MPD>"#,
                dir.path().display()
            ),
        )
        .unwrap();
        let (port, srv) = serve_dir(dir.path()).await;
        let (_proc, result) = process_for_sonos(PlaybackStream::url(
            format!("http://127.0.0.1:{port}/song.flac"),
            "audio/webm",
        ))
        .await;
        let err = result.unwrap_err();
        assert!(
            matches!(err, MediaProcessError::IncompatibleMedia(_)),
            "{err:?}"
        );
        assert!(err.to_string().contains("URI scheme"), "{err}");
        srv.abort();
    }

    #[tokio::test]
    async fn audio_that_cannot_be_copied_is_transcoded() {
        let files = [
            "-c:a", "libopus", "opus.mp4", "-c:a", "ac3", "ac3.mp4", "-c:a", "aac", "aac.mp4",
        ];
        let dir = generate(1, &files).await;
        let (port, srv) = serve_dir(dir.path()).await;
        for (file, expected) in [
            ("opus.mp4", "audio/mpeg"),
            // Fits into the container, but the sink does not list it.
            ("ac3.mp4", "audio/mpeg"),
            ("aac.mp4", "audio/mp4"),
        ] {
            let url = format!("http://127.0.0.1:{port}/{file}");
            // Behind a header, which this sink cannot send.
            let stream = PlaybackStream::url(url, "audio/mp4").with_request_header("X-A", "1");
            let (_proc, result) = process_for_sonos(stream).await;
            assert_eq!(relayed(&result).1, expected, "{file}");
        }
        srv.abort();
    }

    #[tokio::test]
    async fn a_playlist_declared_as_a_file_is_prepared() {
        let dir = generate(2, &[HLS, &["list.m3u8"]].concat()).await;
        std::fs::copy(dir.path().join("list.m3u8"), dir.path().join("list")).unwrap();
        let (port, srv) = serve_dir(dir.path()).await;
        for (name, mime) in [("list.m3u8", "audio/mpeg"), ("list", "audio/ogg")] {
            let url = format!("http://127.0.0.1:{port}/{name}");
            let stream = PlaybackStream::url(url, mime).with_segment_query("sig=S3CRET");
            let (_proc, result) = process_for_sonos(stream).await;
            assert_eq!(relayed(&result).1, "audio/mpeg", "{name}");
        }
        srv.abort();
    }

    #[tokio::test]
    async fn a_copy_cut_at_the_size_limit_is_not_served_as_the_whole_track() {
        // 3.2 MB, of which the copy ends near 2 MB. That much is 0.6 MB as MP3.
        let args = [&["-b:a", "640k", "-c:a", "ac3"], &HLS[2..], &["list.m3u8"]].concat();
        let dir = generate(40, &args).await;
        let (port, _server) = serve_dir(dir.path()).await;
        let url = format!("http://127.0.0.1:{port}/list.m3u8");
        let mut stream = PlaybackStream::url(url, "audio/mp4");
        stream.segment_query = Some("sig=S3CRET".into());
        let (_proc, result) = process_with_limit(stream, 1_000_000).await;
        let err = result.unwrap_err();
        assert!(err.to_string().contains("exceeded size limit"), "{err}");
    }

    #[tokio::test]
    async fn a_large_copy_of_a_manifest_is_transcoded_without_fetching_it_again() {
        let mp3 = [
            &["-b:a", "320k", "-c:a", "libmp3lame"],
            &HLS[2..],
            &["list.m3u8"],
        ]
        .concat();
        let dir = generate(4, &mp3).await;
        let requests = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&requests);
        let root = dir.path().to_path_buf();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            if uri.path() == "/seg0.ts" {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            let file = std::fs::read(root.join(uri.path().trim_start_matches('/'))).unwrap();
            async { file }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list.m3u8", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        // 160 KB copied, 96 KB as converted.
        let stream = PlaybackStream::url(url, "audio/mpeg");
        let (_proc, result) = process_with_limit(stream, 120_000).await;
        let (url, _) = relayed(&result);
        let bytes = reqwest::get(url).await.unwrap().bytes().await.unwrap();
        assert!(
            (90_000..=120_000).contains(&bytes.len()),
            "{} bytes",
            bytes.len()
        );
        assert_eq!(requests.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn audio_extracted_from_a_manifest_keeps_the_segment_query() {
        let dir = generate(1, &["tone.mp3"]).await;
        // The server asks for the query on `.ts` files only.
        std::fs::rename(dir.path().join("tone.mp3"), dir.path().join("tone.ts")).unwrap();
        let (port, srv) = serve_dir(dir.path()).await;
        let mpd = format!(
            "<MPD><Period><AdaptationSet contentType=\"audio\" mimeType=\"audio/mpeg\">\
             <Representation><BaseURL>http://127.0.0.1:{port}/tone.ts</BaseURL></Representation>\
             </AdaptationSet></Period></MPD>"
        );
        let stream = PlaybackStream::inline_manifest(mpd, "application/dash+xml")
            .with_segment_query("sig=S3CRET");
        let (_proc, result) = process_for_sonos(stream).await;
        assert_eq!(relayed(&result).1, "audio/mpeg");
        srv.abort();
    }

    #[tokio::test]
    async fn a_manifest_with_several_periods_is_not_cut_to_one() {
        let dir = generate(1, &["-c:a", "aac", "tone.mp4"]).await;
        let period = |seconds: u32| {
            format!(
                "<Period duration=\"PT{seconds}S\"><AdaptationSet mimeType=\"audio/mp4\">\
                 <Representation id=\"1\" bandwidth=\"1\" codecs=\"mp4a.40.2\">\
                 <BaseURL>tone.mp4</BaseURL></Representation></AdaptationSet></Period>"
            )
        };
        let (port, srv) = serve_dir(dir.path()).await;
        for (name, periods, whole) in [
            ("one.mpd", period(1), true),
            ("two.mpd", period(1) + &period(2), false),
        ] {
            let mpd = format!(
                "<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\" type=\"static\" \
                 profiles=\"urn:mpeg:dash:profile:isoff-on-demand:2011\" \
                 mediaPresentationDuration=\"PT1S\">{periods}</MPD>"
            );
            std::fs::write(dir.path().join(name), mpd).unwrap();
            let url = format!("http://127.0.0.1:{port}/{name}");
            let stream = PlaybackStream::url(url, "application/dash+xml");
            let (_proc, result) = process_for_sonos(stream).await;
            assert_eq!(result.is_ok(), whole, "{name}: {result:?}");
            if let Err(err) = result {
                assert!(err.to_string().contains("several Periods"), "{err}");
            }
        }
        srv.abort();
    }

    #[tokio::test]
    async fn a_single_file_rendition_that_breaks_off_is_an_error() {
        use axum::response::IntoResponse as _;
        use futures_util::StreamExt as _;

        const MASTER: &str = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=2\na.m3u8\n\
             #EXT-X-STREAM-INF:BANDWIDTH=1\nb.m3u8\n";
        let playlist = |id: &str| {
            format!("#EXTM3U\n#EXT-X-TARGETDURATION:20\n#EXTINF:20,\n{id}.ts\n#EXT-X-ENDLIST\n")
        };

        // `ffmpeg` opens both files before it reads the first to its end.
        let dir = generate(20, &["-c:a", "aac", "a.ts"]).await;
        let audio = std::fs::read(dir.path().join("a.ts")).unwrap();
        for (cut, complete) in [(false, true), (true, false)] {
            let audio = audio.clone();
            let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
                let mut audio = audio.clone();
                async move {
                    match uri.path() {
                        "/x.m3u8" => MASTER.into_response(),
                        "/a.m3u8" => playlist("a").into_response(),
                        "/b.m3u8" => playlist("b").into_response(),
                        "/a.ts" if cut => {
                            audio.truncate(audio.len() / 2);
                            let sent = futures_util::stream::iter([Ok(audio)]);
                            let end = futures_util::stream::once(async {
                                tokio::time::sleep(Duration::from_millis(300)).await;
                                Err(std::io::Error::other("cut"))
                            });
                            axum::body::Body::from_stream(sent.chain(end)).into_response()
                        }
                        _ => audio.into_response(),
                    }
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move { axum::serve(listener, app).await });
            let url = format!("http://127.0.0.1:{port}/x.m3u8");
            let stream = PlaybackStream::url(url, "application/vnd.apple.mpegurl");
            let (_proc, result) = process_for_sonos(stream).await;
            assert_eq!(result.is_ok(), complete, "cut {cut}: {result:?}");
            srv.abort();
        }
    }

    #[tokio::test]
    async fn the_next_stream_is_prepared_if_the_first_fails() {
        let dir = generate(1, &["tone.ogg"]).await;
        let (port, srv) = serve_dir(dir.path()).await;
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let ctx = ProcessingContext {
            session_id: "s".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };
        for (files, works) in [
            (["missing.ogg", "tone.ogg"], true),
            (["missing.ogg", "gone.ogg"], false),
        ] {
            let streams = files
                .map(|file| {
                    PlaybackStream::url(format!("http://127.0.0.1:{port}/{file}"), "audio/ogg")
                })
                .to_vec();
            let media = PlaybackMedia::new("s", streams, StreamType::Buffered);
            let result = proc.process(&ctx, media).await;
            assert_eq!(result.is_ok(), works, "{result:?}");
        }
        srv.abort();
    }

    #[tokio::test]
    async fn audio_known_to_be_too_long_is_refused_before_it_is_fetched() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            allow_loopback_sources: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let ctx = ProcessingContext {
            session_id: "s".into(),
            app_id: "default-media".into(),
            capabilities: sonos_caps(),
            http: reqwest::Client::new(),
        };
        let url = format!("http://127.0.0.1:{port}/x.mpd");
        let stream = PlaybackStream::url(url, "application/dash+xml");
        let mut media = PlaybackMedia::new("s", vec![stream], StreamType::Buffered);
        media.duration = Some(3600.0);
        let result = proc.process(&ctx, media.clone()).await;
        assert!(result.unwrap_err().to_string().contains("too long"));
        let request = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(request.is_err(), "nothing was fetched");

        // An hour in milliseconds, and a copy that may be small enough, are tried.
        for (seconds, mime) in [(3_600_000.0, "application/dash+xml"), (3600.0, "audio/mp4")] {
            media.duration = Some(seconds);
            media.streams[0].content_type = mime.into();
            tokio::select! {
                result = proc.process(&ctx, media.clone()) => panic!("{result:?}"),
                request = listener.accept() => assert!(request.is_ok()),
            }
        }
    }

    #[tokio::test]
    async fn a_redirect_to_a_refused_host_is_incompatible_media() {
        let app = axum::Router::new()
            .fallback(|| async { axum::response::Redirect::temporary("http://169.254.169.254/x") });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move { axum::serve(listener, app).await });
        // `ogg` needs the relay on this sink.
        let stream = PlaybackStream::url(format!("http://127.0.0.1:{port}/a.ogg"), "audio/ogg");
        let (_proc, result) = process_for_sonos(stream).await;
        assert!(
            matches!(result, Err(MediaProcessError::IncompatibleMedia(_))),
            "{result:?}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn copied_audio_over_the_size_limit_is_transcoded() {
        let dir = generate(
            2,
            &[
                "tone.wav", "-b:a", "320k", "tone.mp3", "-b:a", "128k", "low.mp3",
            ],
        )
        .await;
        let (port, srv) = serve_dir(dir.path()).await;
        // 176 KB as WAV, 80 KB and 48 KB as MP3. The first type is an alias of `audio/wav`.
        for (file, mime, copied, limit) in [
            ("tone.wav", "audio/vnd.wave", "audio/wav", 120_000),
            ("tone.mp3", "audio/mpeg", "audio/mpeg", 64_000),
        ] {
            let stream = PlaybackStream::url(format!("http://127.0.0.1:{port}/{file}"), mime);
            let (_proc, result) = process_for_sonos(stream.clone()).await;
            assert_eq!(relayed(&result).1, copied);
            let (_proc, result) = process_with_limit(stream, limit).await;
            assert_eq!(relayed(&result).1, "audio/mpeg");
        }

        // These would not fit as MP3 either, so there is no second run.
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.path().join("counting-ffmpeg");
        std::fs::write(
            &bin,
            "#!/bin/sh\necho run >> \"$0.log\"\nexec ffmpeg \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        for (file, limit) in [("low.mp3", 20_000), ("tone.mp3", 45_000)] {
            let url = format!("http://127.0.0.1:{port}/{file}");
            let stream = PlaybackStream::url(url, "audio/mpeg");
            let (_proc, result) = process_with(stream, limit, bin.to_str().unwrap()).await;
            assert!(result.unwrap_err().to_string().contains("size limit"));
        }
        let runs = std::fs::read_to_string(dir.path().join("counting-ffmpeg.log")).unwrap();
        assert_eq!(runs, "run\nrun\n");
        srv.abort();
    }

    #[test]
    fn playlists_are_recognised_like_the_proxy_does() {
        for (url, mime, expected) in [
            ("https://h/live", "application/mpegurl", true),
            ("https://h/a.m3u?x=1", "", true),
            ("https://h/a.mpd", "application/octet-stream", true),
            ("https://h/a.mp3", "audio/mpeg", false),
        ] {
            assert_eq!(is_manifest_stream(url, mime), expected, "{url} {mime}");
        }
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
    async fn a_byte_source_that_fails_is_an_upstream_failure() {
        #[derive(Debug)]
        struct Failing(Option<u64>);
        #[async_trait]
        impl MediaByteSource for Failing {
            fn len(&self) -> Option<u64> {
                self.0
            }
            async fn read_range(
                &self,
                _start: u64,
                _end: Option<u64>,
            ) -> Result<bytes::Bytes, vibecast_sdk::MediaByteError> {
                match self.0 {
                    Some(_) => Ok(bytes::Bytes::new()),
                    None => Err(vibecast_sdk::MediaByteError::Unavailable("gone".into())),
                }
            }
        }
        let proc = processor(FfmpegProcessorConfig::default()).await;
        for len in [None, Some(10)] {
            let result = proc.download_byte_source(&Failing(len)).await.map(drop);
            assert!(
                matches!(result, Err(MediaProcessError::Upstream(_))),
                "{result:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_origin_error_is_reported_as_the_origins() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
            let error = download(&url).await.unwrap_err();
            assert_eq!(MediaResolveError::from(error).code, code, "{status}");
        }
    }

    #[test]
    fn only_remote_pull_sinks_need_a_relay_for_request_headers() {
        for (platform, expected) in [("sonos", true), ("command", false), ("mpv", false)] {
            let caps = PlayerCapabilities {
                platform: Platform::Other(platform.into()),
                containers: Vec::new(),
                ..sonos_caps()
            };
            let relay = relay_needed("https://h/live.m3u8", "application/x-mpegurl", true, &caps);
            assert_eq!(relay, expected, "{platform}");
        }
    }

    #[tokio::test]
    async fn relay_keeps_other_speakers_files_when_large_files_are_allowed() {
        const LARGE: u64 = 300 * 1024 * 1024;
        let proc = FfmpegAudioProcessor::start(FfmpegProcessorConfig {
            bind_host: "127.0.0.1".into(),
            max_media_bytes: LARGE,
            ..Default::default()
        })
        .await
        .unwrap();
        let mut urls = Vec::new();
        for session in ["a", "b"] {
            let path = proc.relay().allocate_temp_path("mp3").unwrap();
            std::fs::write(&path, b"x").unwrap();
            urls.push(
                proc.relay()
                    .register_file(session, path, "audio/mpeg".into(), LARGE)
                    .await,
            );
        }
        let first = reqwest::Client::new().head(&urls[0]).send().await.unwrap();
        assert_eq!(first.status(), 200);
    }

    #[tokio::test]
    async fn relay_closes_the_connection_after_an_error_response() {
        use tokio::io::AsyncReadExt;

        let relay = MediaRelayServer::start("127.0.0.1", 0, None).await.unwrap();
        for path in ["/media/unknown", "/elsewhere"] {
            let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", relay.port()))
                .await
                .unwrap();
            sock.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut seen = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), sock.read_to_end(&mut seen))
                .await
                .expect("connection stayed open")
                .unwrap();
            assert!(seen.starts_with(b"HTTP/1.1 404"), "{path}");
        }
        relay.shutdown().await;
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
            assert!(relay_needed(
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
                !relay_needed("http://192.168.1.5/a", mime, false, &vorbis_only),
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

    #[tokio::test]
    async fn download_validated_audio_detects_split_chunk_manifest() {
        for (path, chunks) in [
            (
                "/stream.mp3",
                vec![&b"#EX"[..], &b"TM3U\n#EXTINF:1,\na.ts\n"[..]],
            ),
            ("/dash.mp3", vec![&b"<M"[..], &b"PD><Period/></MPD>"[..]]),
            ("/short_dash.mp3", vec![&b"<MPD><Period/>"[..]]),
        ] {
            let app = axum::Router::new().route(
                path,
                axum::routing::get(move || async move {
                    let body = chunks
                        .iter()
                        .map(|c| Ok::<_, std::io::Error>(axum::body::Bytes::copy_from_slice(c)))
                        .collect::<Vec<_>>();
                    (
                        [(axum::http::header::CONTENT_TYPE, "audio/mpeg")],
                        axum::body::Body::from_stream(futures_util::stream::iter(body)),
                    )
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await });

            let dir = tempfile::tempdir().unwrap();
            let mut file = SourceFile::create(dir.path().join("src.bin"), 1024 * 1024).unwrap();
            let client = ValidatedHttpClient::new(None).unwrap();
            let result = download_validated_audio(
                &client,
                &format!("http://{addr}{path}"),
                &HashMap::new(),
                true,
                &mut file,
            )
            .await
            .unwrap();
            assert!(matches!(result, Downloaded::Manifest), "{path}");
        }
    }

    #[tokio::test]
    async fn browser_audio_only_bypasses_ffmpeg_processor() {
        let proc = processor(FfmpegProcessorConfig::default()).await;
        let browser_caps = PlayerCapabilities {
            sink_kind: SinkKind::Audio,
            platform: Platform::Browser,
            drm: vec![vibecast_sdk::DrmCapability {
                system: DrmSystem::Widevine,
                security_level: None,
            }],
            audio_codecs: vec!["aac".into(), "opus".into()],
            ..PlayerCapabilities::default()
        };
        let ctx = context("browser-sess", browser_caps);

        let clear = PlaybackStream::url("http://cdn.example/book.m4a", "audio/mp4");
        let mut drm_dash =
            PlaybackStream::url("http://cdn.example/book.mpd", "application/dash+xml");
        drm_dash.drm = Some(DrmInfo {
            system: DrmSystem::Widevine,
            license_url: "https://license.example/wv".into(),
            headers: HashMap::new(),
            server_certificate: None,
            audio_robustness: Vec::new(),
        });
        let byte_source = PlaybackStream::byte_source(
            Arc::new(TestByteSource {
                data: bytes::Bytes::from_static(b"ID3"),
                advertise_len: true,
            }),
            "audio/mpeg",
        );

        let media = PlaybackMedia::new(
            "s-browser",
            vec![clear.clone(), drm_dash.clone(), byte_source],
            StreamType::Buffered,
        );
        let out = proc.process(&ctx, media).await.unwrap();
        assert_eq!(out.streams.len(), 3);
        assert_eq!(out.streams[0].source.as_url(), clear.source.as_url());
        assert_eq!(out.streams[1].source.as_url(), drm_dash.source.as_url());
        assert!(out.streams[1].drm.is_some());
        assert!(matches!(out.streams[2].source, StreamSource::ByteSource(_)));
    }
}

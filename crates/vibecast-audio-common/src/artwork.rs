//! Square JPEG artwork normalization, at most 512x512.

use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::process::Command;
use vibecast_sdk::{check_outbound_dns, validate_outbound_url, SsrfSafeResolver};

use crate::http::{is_refused_address, USER_AGENT};
use crate::process::{collect_stderr, drain_capped, strip_proxy_env};

const MAX_ARTWORK_SIDE: usize = 512;
const MAX_ARTWORK_BYTES: u64 = 1_048_576;
const WORKING_IMAGE_MAX_BYTES: usize = 8 * 1_048_576;
const WORKING_PNG_MAX_BYTES: u64 = 4 * 1_048_576;
const ARTWORK_FETCH_TIMEOUT: Duration = Duration::from_secs(8);
const DECODE_TIMEOUT: Duration = Duration::from_secs(8);
const ENCODE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STDERR_BYTES: usize = 4096;
/// `ffmpeg` image demuxers allowed to open a downloaded cover. The list leaves out
/// playlist-like and vector formats, which can name other files to read.
const ARTWORK_FORMATS: &str = "apng,bmp_pipe,gif,gif_pipe,ico,jpeg_pipe,jpegxl_anim,jpegxl_pipe,\
    mjpeg,mov,png_pipe,tiff_pipe,webp_anim,webp_pipe";
/// Largest cover `ffmpeg` may decode, bounding memory for highly compressed images.
const ARTWORK_MAX_PIXELS: &str = "25000000";
const DARK_LUMA_THRESHOLD: u8 = 12;
const BAR_SAMPLE_SIDE: usize = 64;

/// Why there is no square cover.
#[derive(Debug, thiserror::Error)]
pub enum ArtworkError {
    /// The URL is not permitted, redirects, fails DNS resolution, or times out.
    /// Nobody else should fetch it either.
    #[error("the artwork URL is not permitted or timed out")]
    Rejected,
    /// The image could not be fetched or converted, or exceeded a size limit.
    #[error("{0}")]
    Failed(String),
}

fn failed(err: impl std::fmt::Display) -> ArtworkError {
    ArtworkError::Failed(err.to_string())
}

/// Reusable SSRF-hardened HTTP client for remote artwork fetches.
#[derive(Debug, Clone)]
pub struct ArtworkHttpClient {
    client: reqwest::Client,
    allow_loopback: bool,
}

impl ArtworkHttpClient {
    /// Build a client. It uses no system proxy, follows no redirects, limits each fetch to
    /// 8 seconds, and connects only to permitted addresses. `allow_loopback` decides whether
    /// artwork may be on this host.
    pub fn new(allow_loopback: bool) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .user_agent(USER_AGENT)
            .dns_resolver(Arc::new(SsrfSafeResolver { allow_loopback }))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(ARTWORK_FETCH_TIMEOUT)
            // An idle connection belongs to the async runtime that opened it.
            .pool_max_idle_per_host(0)
            .build()?;
        Ok(Self {
            client,
            allow_loopback,
        })
    }

    /// A client that the whole process shares, because building one is slow.
    fn shared(allow_loopback: bool) -> Result<Self, reqwest::Error> {
        static CLIENTS: [OnceLock<ArtworkHttpClient>; 2] = [OnceLock::new(), OnceLock::new()];
        let shared = &CLIENTS[usize::from(allow_loopback)];
        match shared.get() {
            Some(client) => Ok(client.clone()),
            None => Self::new(allow_loopback).map(|client| shared.get_or_init(|| client).clone()),
        }
    }

    /// Fetch the image at `source`, of at most 8 MiB, within a single 8-second deadline
    /// covering both DNS validation and the HTTP request.
    pub async fn fetch(&self, source: &str) -> Result<Vec<u8>, ArtworkError> {
        let url = validate_outbound_url(source, self.allow_loopback)
            .map_err(|_| ArtworkError::Rejected)?;
        let deadline = tokio::time::Instant::now() + ARTWORK_FETCH_TIMEOUT;
        // The resolver of the client does not tell a failed lookup from other errors.
        // Fail closed on timeout so a remote-pull sink never receives an unvalidated URL.
        tokio::time::timeout_at(deadline, check_outbound_dns(&url, self.allow_loopback))
            .await
            .map_err(|_| ArtworkError::Rejected)?
            .map_err(|_| ArtworkError::Rejected)?;
        self.fetch_from(url, deadline).await
    }

    async fn fetch_from(
        &self,
        url: url::Url,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, ArtworkError> {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ArtworkError::Rejected);
        }
        let response = self
            .client
            .get(url)
            .timeout(remaining)
            .send()
            .await
            .map_err(|err| {
                if is_refused_address(&err) || err.is_timeout() {
                    ArtworkError::Rejected
                } else {
                    failed(err.without_url())
                }
            })?;
        let status = response.status();
        if status.is_redirection() {
            return Err(ArtworkError::Rejected);
        }
        if !status.is_success() {
            return Err(failed(format!("the artwork server returned HTTP {status}")));
        }
        let image = vibecast_sdk::read_body_bounded(response, WORKING_IMAGE_MAX_BYTES).await;
        match image {
            Ok(image) if !image.is_empty() => Ok(image),
            _ => Err(failed("the artwork is empty, too large or incomplete")),
        }
    }
}

/// Fetch an HTTP(S) image and pass it to [`write_square_artwork`]. Returns whether that
/// worked; if not, `output` is unchanged. `allow_loopback` decides whether `source` may be on
/// this host.
pub async fn prepare_square_artwork_with_policy(
    source: &str,
    output: &Path,
    ffmpeg: &str,
    allow_loopback: bool,
) -> bool {
    let prepared = async {
        let image = ArtworkHttpClient::shared(allow_loopback)
            .map_err(failed)?
            .fetch(source)
            .await?;
        write_square_artwork(&image, output, ffmpeg).await
    };
    prepared
        .await
        .inspect_err(|error| tracing::debug!(%error, "no square cover"))
        .is_ok()
}

/// Center-crop `image` to a square of at most 512x512, strip symmetric dark letterbox bars,
/// and atomically write a JPEG of at most 1 MiB to `output`. On an error, `output` is
/// unchanged.
pub async fn write_square_artwork(
    image: &[u8],
    output: &Path,
    ffmpeg: &str,
) -> Result<(), ArtworkError> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let temp_dir = tokio::task::spawn_blocking(move || {
        tempfile::Builder::new()
            .prefix(".artwork-")
            .tempdir_in(parent)
    })
    .await
    .map_err(failed)?
    .map_err(failed)?;

    let result = run_artwork_pipeline(temp_dir.path(), image, output, ffmpeg).await;
    let _ = tokio::task::spawn_blocking(move || drop(temp_dir)).await;
    result
}

async fn run_artwork_pipeline(
    work_dir: &Path,
    image: &[u8],
    output: &Path,
    ffmpeg: &str,
) -> Result<(), ArtworkError> {
    // `ffmpeg` goes by an image extension, such as `.img` or `.jpg`, before the content of a
    // JPEG, and picks `image2`, which is not allowed.
    let input = work_dir.join("input.bin");
    let square = work_dir.join("square.png");
    let probe = work_dir.join("probe.gray");
    let cover = work_dir.join("cover.jpg");
    tokio::fs::write(&input, image).await.map_err(failed)?;

    // Decode the image and crop it to a square. A small grayscale copy shows the bars.
    let crop = format!(
        "crop='min(iw,ih)':'min(iw,ih)',scale='min({MAX_ARTWORK_SIDE},iw)':'min({MAX_ARTWORK_SIDE},ih)':flags=lanczos,setsar=1"
    );
    let small = format!("{crop},scale={BAR_SAMPLE_SIDE}:{BAR_SAMPLE_SIDE}:flags=area");
    let mut decode = ffmpeg_command(ffmpeg);
    decode
        .args(["-format_whitelist", ARTWORK_FORMATS])
        .args(["-max_pixels", ARTWORK_MAX_PIXELS])
        .arg("-i")
        .arg(&input)
        .args(["-an", "-frames:v", "1", "-vf", &crop, "-f", "image2", "-y"])
        .arg(&square)
        .args(["-an", "-frames:v", "1", "-vf", &small])
        .args(["-f", "rawvideo", "-pix_fmt", "gray", "-y"])
        .arg(&probe);
    run_bounded(decode, DECODE_TIMEOUT).await?;
    check_size(&square, WORKING_PNG_MAX_BYTES).await?;

    let pixels = tokio::fs::read(&probe).await.map_err(failed)?;
    let inset = embedded_bar_inset(&pixels, BAR_SAMPLE_SIDE);
    let mut encode = ffmpeg_command(ffmpeg);
    encode.arg("-i").arg(&square).args(["-frames:v", "1"]);
    if inset > 0 {
        let scale = (BAR_SAMPLE_SIDE - 2 * inset) as f64 / BAR_SAMPLE_SIDE as f64;
        let filter = format!("crop=iw*{scale:.6}:ih*{scale:.6},setsar=1");
        encode.args(["-vf", &filter]);
    }
    encode
        .args(["-q:v", "2", "-fs", &MAX_ARTWORK_BYTES.to_string()])
        .args(["-update", "1", "-y"])
        .arg(&cover);
    run_bounded(encode, ENCODE_TIMEOUT).await?;
    check_size(&cover, MAX_ARTWORK_BYTES).await?;
    tokio::fs::rename(&cover, output).await.map_err(failed)
}

async fn check_size(path: &Path, max_bytes: u64) -> Result<(), ArtworkError> {
    let size = tokio::fs::metadata(path).await.map_err(failed)?.len();
    if size == 0 || size > max_bytes {
        return Err(failed("the converted artwork is empty or too large"));
    }
    Ok(())
}

/// An `ffmpeg` that reads and writes only local files.
fn ffmpeg_command(ffmpeg: &str) -> Command {
    let mut cmd = Command::new(ffmpeg);
    strip_proxy_env(&mut cmd);
    cmd.args(["-hide_banner", "-loglevel", "error", "-nostdin"])
        .args(["-protocol_whitelist", "file"]);
    cmd
}

async fn run_bounded(mut cmd: Command, timeout: Duration) -> Result<(), ArtworkError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| failed(format!("starting ffmpeg: {err}")))?;
    let stderr = child.stderr.take();
    let stderr = stderr.map(|stderr| tokio::spawn(drain_capped(stderr, MAX_STDERR_BYTES)));
    let status = tokio::time::timeout(timeout, child.wait())
        .await
        .map_err(|_| failed("converting the artwork timed out"))?
        .map_err(failed)?;
    if status.success() {
        return Ok(());
    }
    let detail = collect_stderr(stderr).await;
    Err(failed(format!("ffmpeg refused the artwork: {detail}")))
}

/// Height in rows of the symmetric dark bars at the top and bottom of a `side x side`
/// grayscale buffer. 0 if there are none to remove: they have at least two rows and at most a
/// quarter of the image each, and differ by one row at most. Also 0 if `pixels` has another
/// size.
fn embedded_bar_inset(pixels: &[u8], side: usize) -> usize {
    let Some(expected_len) = side.checked_mul(side) else {
        return 0;
    };
    if side == 0 || pixels.len() != expected_len {
        return 0;
    }
    let row_is_dark = |row: usize| -> bool {
        let start = row * side;
        pixels[start..start + side]
            .iter()
            .copied()
            .max()
            .unwrap_or(255)
            <= DARK_LUMA_THRESHOLD
    };
    let top = (0..side).take_while(|&r| row_is_dark(r)).count();
    let bottom = (0..side).rev().take_while(|&r| row_is_dark(r)).count();
    let min_bars = top.min(bottom);
    let max_bars = top.max(bottom);
    if min_bars < 2 || max_bars > side / 4 || top.abs_diff(bottom) > 1 {
        return 0;
    }
    min_bars
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_symmetric_dark_bars_are_detected() {
        const SIDE: usize = 64;
        assert_eq!(embedded_bar_inset(&[], usize::MAX), 0);
        for (top, bottom, expected) in [
            (8, 8, 8),
            (8, 9, 8),
            (8, 10, 0),
            (1, 1, 0),
            (17, 17, 0),
            (0, 8, 0),
        ] {
            let mut pixels = vec![200u8; SIDE * SIDE];
            pixels[..top * SIDE].fill(5);
            pixels[(SIDE - bottom) * SIDE..].fill(5);
            assert_eq!(
                embedded_bar_inset(&pixels, SIDE),
                expected,
                "{top} {bottom}"
            );
        }
    }

    #[tokio::test]
    async fn covers_on_hosts_that_are_not_permitted_are_rejected() {
        let client = ArtworkHttpClient::new(false).unwrap();
        // The resolver refuses a label this long without asking a server.
        let unknown = format!("http://{}.example/cover.png", "a".repeat(64));
        for url in ["http://169.254.169.254/latest/meta-data/", &unknown] {
            let result = client.fetch(url).await;
            assert!(matches!(result, Err(ArtworkError::Rejected)), "{url}");
        }
        // A host whose addresses changed after the check.
        let url = url::Url::parse("http://localhost:9/cover.png").unwrap();
        let result = client
            .fetch_from(url, tokio::time::Instant::now() + ARTWORK_FETCH_TIMEOUT)
            .await;
        assert!(matches!(result, Err(ArtworkError::Rejected)), "{result:?}");
    }

    #[tokio::test]
    async fn a_redirect_is_rejected_and_an_error_is_not() {
        use axum::http::{HeaderMap, StatusCode};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .route(
                "/moved",
                axum::routing::get(|| async { (StatusCode::FOUND, [("location", "/cover")]) }),
            )
            .route(
                "/cover",
                axum::routing::get(|headers: HeaderMap| async move {
                    headers["user-agent"].to_str().unwrap().to_owned()
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = ArtworkHttpClient::new(true).unwrap();
        let fetch = |path| {
            let (client, url) = (client.clone(), format!("http://{address}{path}"));
            async move { client.fetch(&url).await }
        };
        assert_eq!(fetch("/cover").await.unwrap(), USER_AGENT.as_bytes());
        assert!(matches!(fetch("/moved").await, Err(ArtworkError::Rejected)));
        assert!(matches!(fetch("/none").await, Err(ArtworkError::Failed(_))));
    }

    async fn ffmpeg(dir: &Path, args: &[&str]) {
        let status = Command::new("ffmpeg")
            .current_dir(dir)
            .args(["-nostdin", "-loglevel", "error", "-f", "lavfi", "-i"])
            .args(args)
            .status()
            .await
            .unwrap();
        assert!(status.success());
    }

    /// Width, height and the brightness of the first pixel of a JPEG.
    async fn first_pixel(image: &Path) -> (u16, u16, u8) {
        let bytes = std::fs::read(image).unwrap();
        // The frame header: marker, length, precision, height, width.
        let header = bytes
            .windows(2)
            .position(|marker| marker == [0xFF, 0xC0])
            .unwrap();
        let number = |at: usize| u16::from_be_bytes([bytes[header + at], bytes[header + at + 1]]);
        let gray = Command::new("ffmpeg")
            .args(["-nostdin", "-loglevel", "error", "-i"])
            .arg(image)
            .args(["-f", "rawvideo", "-pix_fmt", "gray", "pipe:1"])
            .output()
            .await
            .unwrap();
        (number(7), number(5), gray.stdout[0])
    }

    #[tokio::test]
    async fn covers_become_square_and_lose_their_bars() {
        let dir = tempfile::tempdir().unwrap();
        let bars = "color=white:s=640x480,pad=640:640:0:80:black";
        for (source, side) in [
            ("color=white:s=1600x900", 512),
            ("color=white:s=300x200", 200),
            (bars, 384),
        ] {
            ffmpeg(dir.path(), &[source, "-frames:v", "1", "-y", "in.png"]).await;
            let image = std::fs::read(dir.path().join("in.png")).unwrap();
            let out = dir.path().join("cover.jpg");
            write_square_artwork(&image, &out, "ffmpeg").await.unwrap();
            let (width, height, brightness) = first_pixel(&out).await;
            assert_eq!((width, height), (side, side), "{source}");
            assert!(brightness > 200, "{source}: {brightness}");
        }
    }

    #[tokio::test]
    async fn untrusted_cover_cannot_read_local_files_or_decode_huge_images() {
        let dir = tempfile::tempdir().unwrap();
        ffmpeg(dir.path(), &["testsrc=s=64x64:d=1", "local.mp4"]).await;
        let huge = &["color=s=6000x6000", "-frames:v", "1", "huge.png"];
        ffmpeg(dir.path(), huge).await;
        for image in ["ok.png", "ok.jpg", "ok.ico"] {
            ffmpeg(dir.path(), &["testsrc2=s=240x160", "-frames:v", "1", image]).await;
        }
        let read = |name| std::fs::read(dir.path().join(name)).unwrap();
        let local = dir.path().join("local.mp4");
        let mpd = format!(
            r#"<?xml version="1.0"?><MPD xmlns="urn:mpeg:dash:schema:mpd:2011" profiles="urn:mpeg:dash:profile:isoff-on-demand:2011" type="static" mediaPresentationDuration="PT1S"><Period><AdaptationSet mimeType="video/mp4"><Representation id="1" bandwidth="1"><BaseURL>file://{}</BaseURL></Representation></AdaptationSet></Period></MPD>"#,
            local.display()
        );
        let bare = mpd.replace("file://", "");
        for (name, image, expected) in [
            ("mpd", mpd.into_bytes(), false),
            ("mpd without a scheme", bare.into_bytes(), false),
            ("huge", read("huge.png"), false),
            ("png", read("ok.png"), true),
            ("jpeg", read("ok.jpg"), true),
            ("icon", read("ok.ico"), true),
        ] {
            let out = dir.path().join("cover.jpg");
            let result = write_square_artwork(&image, &out, "ffmpeg").await;
            assert_eq!(result.is_ok(), expected, "{name}: {result:?}");
            assert_eq!(out.exists(), expected, "{name}");
            let _ = std::fs::remove_file(out);
        }
    }
}

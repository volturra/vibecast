//! Square 512x512 JPEG artwork normalization matching `cast_audio_lab/artwork.py`.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::process::strip_proxy_env;

const MAX_ARTWORK_SIDE: usize = 512;
const MAX_ARTWORK_BYTES: u64 = 1_048_576;
const WORKING_IMAGE_MAX_BYTES: usize = 8 * 1_048_576;
const WORKING_PNG_MAX_BYTES: u64 = 4 * 1_048_576;
const ARTWORK_FETCH_TIMEOUT: Duration = Duration::from_secs(8);
const BAR_CHECK_TIMEOUT: Duration = Duration::from_secs(4);
const FALLBACK_ENCODE_TIMEOUT: Duration = Duration::from_secs(5);
const DARK_LUMA_THRESHOLD: u8 = 12;
const BAR_SAMPLE_SIDE: usize = 64;

/// Outcome of [`prepare_square_artwork_checked`] distinguishing SSRF/redirect/scheme
/// rejections (fail closed) from transient HTTP/decode failures (eligible to fail open).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtworkPrepOutcome {
    Normalized,
    Skipped,
    Rejected,
}

/// Fetch an HTTP(S) image using an SSRF-hardened HTTP client (`SsrfSafeResolver`,
/// no redirects, bounded size), center-crop to `<= 512x512` square via offline
/// `ffmpeg` (`-protocol_whitelist file`), optionally strip symmetric dark
/// letterbox bars, and write JPEG `<= 1 MiB` atomically to `output`.
pub async fn prepare_square_artwork(
    source: &str,
    output: &Path,
    ffmpeg: &str,
) -> Result<bool, std::io::Error> {
    prepare_square_artwork_with_policy(source, output, ffmpeg, false).await
}

/// Same as [`prepare_square_artwork`], with explicit `allow_loopback` policy
/// (intended only for loopback test harnesses).
pub async fn prepare_square_artwork_with_policy(
    source: &str,
    output: &Path,
    ffmpeg: &str,
    allow_loopback: bool,
) -> Result<bool, std::io::Error> {
    Ok(matches!(
        prepare_square_artwork_checked(source, output, ffmpeg, allow_loopback).await?,
        ArtworkPrepOutcome::Normalized
    ))
}

fn is_ssrf_rejection(err: &reqwest::Error) -> bool {
    if err.is_redirect() {
        return true;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(src) = cur {
        if let Some(io_err) = src.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                return true;
            }
        }
        cur = src.source();
    }
    false
}

struct ArtworkSsrfResolver {
    allow_loopback: bool,
}

impl reqwest::dns::Resolve for ArtworkSsrfResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_loopback = self.allow_loopback;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("artwork DNS lookup failed: {err}"),
                    )) as Box<dyn std::error::Error + Send + Sync>
                })?;
            let safe = vibecast_sdk::filter_resolved_addrs(addrs, allow_loopback)
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: reqwest::dns::Addrs = Box::new(safe.into_iter());
            Ok(iter)
        })
    }
}

/// Reusable SSRF-hardened HTTP client for remote artwork fetches.
#[derive(Debug, Clone)]
pub struct ArtworkHttpClient(reqwest::Client);

/// Build an SSRF-hardened [`ArtworkHttpClient`] for artwork fetches (no system
/// proxies, no HTTP redirects, bounded fetch timeout, and single-lookup SSRF DNS
/// validation failing closed on DNS lookup failure or restricted IPs).
pub fn build_artwork_http_client(
    allow_loopback: bool,
) -> Result<ArtworkHttpClient, std::io::Error> {
    reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(std::sync::Arc::new(ArtworkSsrfResolver { allow_loopback }))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(ARTWORK_FETCH_TIMEOUT)
        .build()
        .map(ArtworkHttpClient)
        .map_err(std::io::Error::other)
}

/// Checked variant of [`prepare_square_artwork_with_policy`] reusing a caller-built
/// hardened [`ArtworkHttpClient`] (from [`build_artwork_http_client`]).
pub async fn prepare_square_artwork_checked_with_client(
    source: &str,
    client: &ArtworkHttpClient,
    output: &Path,
    ffmpeg: &str,
    allow_loopback: bool,
) -> Result<ArtworkPrepOutcome, std::io::Error> {
    if vibecast_sdk::validate_outbound_url(source, allow_loopback).is_err() {
        return Ok(ArtworkPrepOutcome::Rejected);
    }
    prepare_square_artwork_with_client(source, &client.0, output, ffmpeg).await
}

/// Checked variant of [`prepare_square_artwork_with_policy`] that distinguishes
/// SSRF/scheme/redirect rejections ([`ArtworkPrepOutcome::Rejected`]) from
/// transient fetch/decode failures ([`ArtworkPrepOutcome::Skipped`]).
pub async fn prepare_square_artwork_checked(
    source: &str,
    output: &Path,
    ffmpeg: &str,
    allow_loopback: bool,
) -> Result<ArtworkPrepOutcome, std::io::Error> {
    if vibecast_sdk::validate_outbound_url(source, allow_loopback).is_err() {
        return Ok(ArtworkPrepOutcome::Rejected);
    }
    let Ok(client) = build_artwork_http_client(allow_loopback) else {
        return Ok(ArtworkPrepOutcome::Skipped);
    };
    prepare_square_artwork_with_client(source, &client.0, output, ffmpeg).await
}

async fn prepare_square_artwork_with_client(
    source: &str,
    client: &reqwest::Client,
    output: &Path,
    ffmpeg: &str,
) -> Result<ArtworkPrepOutcome, std::io::Error> {
    let resp = match client.get(source).send().await {
        Ok(r) => r,
        Err(err) if is_ssrf_rejection(&err) => return Ok(ArtworkPrepOutcome::Rejected),
        Err(_) => return Ok(ArtworkPrepOutcome::Skipped),
    };
    if resp.status().is_redirection() {
        return Ok(ArtworkPrepOutcome::Rejected);
    }
    if !resp.status().is_success() {
        return Ok(ArtworkPrepOutcome::Skipped);
    }
    let Ok(raw_bytes) = vibecast_sdk::read_body_bounded(resp, WORKING_IMAGE_MAX_BYTES).await else {
        return Ok(ArtworkPrepOutcome::Skipped);
    };
    if raw_bytes.is_empty() {
        return Ok(ArtworkPrepOutcome::Skipped);
    }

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
    .map_err(std::io::Error::other)??;

    let ok = run_artwork_pipeline(temp_dir.path(), &raw_bytes, output, ffmpeg).await?;
    let _ = tokio::task::spawn_blocking(move || drop(temp_dir)).await;
    Ok(if ok {
        ArtworkPrepOutcome::Normalized
    } else {
        ArtworkPrepOutcome::Skipped
    })
}

/// Demuxers a downloaded cover may use. The bytes are untrusted: a playlist
/// format (DASH, ffconcat, ...) could make ffmpeg open other local files.
const IMAGE_DEMUXERS: &str = "image2,jpeg_pipe,jpegxl_pipe,png_pipe,apng,gif,gif_pipe,bmp_pipe,tiff_pipe,webp_pipe,webp_anim,mov";

async fn run_artwork_pipeline(
    work_dir: &Path,
    raw_bytes: &[u8],
    output: &Path,
    ffmpeg: &str,
) -> Result<bool, std::io::Error> {
    let input_img = work_dir.join("input.img");
    let source_png = work_dir.join("source.png");
    let refined_jpg = work_dir.join("refined.jpg");

    tokio::fs::write(&input_img, raw_bytes).await?;

    // Stage 1: Decode local downloaded image, center-crop to square <= 512px.
    let vf_stage1 = format!(
        "crop='min(iw,ih)':'min(iw,ih)',scale='min({MAX_ARTWORK_SIDE},iw)':'min({MAX_ARTWORK_SIDE},ih)':flags=lanczos,setsar=1"
    );
    let input_str = input_img.to_string_lossy().into_owned();
    let png_str = source_png.to_string_lossy().into_owned();
    let ok = run_ffmpeg_bounded(
        ffmpeg,
        &[
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-protocol_whitelist",
            "file",
            "-format_whitelist",
            IMAGE_DEMUXERS,
            "-i",
            &input_str,
            "-an",
            "-frames:v",
            "1",
            "-vf",
            &vf_stage1,
            "-f",
            "image2",
            "-y",
            &png_str,
        ],
        ARTWORK_FETCH_TIMEOUT,
    )
    .await;
    if !ok {
        return Ok(false);
    }
    let Ok(meta) = tokio::fs::metadata(&source_png).await else {
        return Ok(false);
    };
    if meta.len() == 0 || meta.len() > WORKING_PNG_MAX_BYTES {
        return Ok(false);
    }

    // Stage 2: Probe 64x64 grayscale for symmetric dark top/bottom bars.
    let inset = detect_bars_inset(ffmpeg, &source_png).await;
    let jpg_str = refined_jpg.to_string_lossy().into_owned();
    let fs_limit = MAX_ARTWORK_BYTES.to_string();

    let encoded = if inset > 0 {
        let scale = (BAR_SAMPLE_SIDE - 2 * inset) as f64 / BAR_SAMPLE_SIDE as f64;
        let vf_crop = format!("crop=iw*{scale:.6}:ih*{scale:.6},setsar=1");
        encode_square_jpeg(
            ffmpeg,
            &png_str,
            &jpg_str,
            Some(&vf_crop),
            &fs_limit,
            BAR_CHECK_TIMEOUT,
        )
        .await
    } else {
        false
    };

    let ok_jpg = if encoded {
        true
    } else {
        encode_square_jpeg(
            ffmpeg,
            &png_str,
            &jpg_str,
            None,
            &fs_limit,
            FALLBACK_ENCODE_TIMEOUT,
        )
        .await
    };

    if !ok_jpg {
        return Ok(false);
    }
    let Ok(out_meta) = tokio::fs::metadata(&refined_jpg).await else {
        return Ok(false);
    };
    if out_meta.len() == 0 || out_meta.len() > MAX_ARTWORK_BYTES {
        return Ok(false);
    }
    tokio::fs::rename(&refined_jpg, output).await?;
    Ok(true)
}

async fn encode_square_jpeg(
    ffmpeg: &str,
    src_path: &str,
    out_path: &str,
    vf: Option<&str>,
    fs_limit: &str,
    timeout: Duration,
) -> bool {
    let mut args = vec![
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostdin",
        "-protocol_whitelist",
        "file",
        "-i",
        src_path,
        "-frames:v",
        "1",
    ];
    if let Some(filter) = vf {
        args.push("-vf");
        args.push(filter);
    }
    args.extend(["-q:v", "2", "-fs", fs_limit, "-update", "1", "-y", out_path]);
    run_ffmpeg_bounded(ffmpeg, &args, timeout).await
}

async fn run_ffmpeg_bounded(ffmpeg: &str, args: &[&str], timeout: Duration) -> bool {
    let mut cmd = Command::new(ffmpeg);
    strip_proxy_env(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status.success(),
        _ => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            false
        }
    }
}

async fn detect_bars_inset(ffmpeg: &str, source_png: &Path) -> usize {
    let src = source_png.to_string_lossy();
    let vf = format!("scale={BAR_SAMPLE_SIDE}:{BAR_SAMPLE_SIDE}:flags=area");
    let mut cmd = Command::new(ffmpeg);
    strip_proxy_env(&mut cmd);
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostdin",
        "-protocol_whitelist",
        "file",
        "-i",
        &src,
        "-frames:v",
        "1",
        "-vf",
        &vf,
        "-f",
        "rawvideo",
        "-pix_fmt",
        "gray",
        "pipe:1",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .kill_on_drop(true);
    let Ok(child) = cmd.spawn() else {
        return 0;
    };
    let Ok(Ok(output)) = tokio::time::timeout(BAR_CHECK_TIMEOUT, child.wait_with_output()).await
    else {
        return 0;
    };
    if !output.status.success() {
        return 0;
    }
    embedded_bar_inset(&output.stdout, BAR_SAMPLE_SIDE)
}

/// Detect symmetric top/bottom black bars in a `side x side` grayscale buffer.
#[must_use]
pub fn embedded_bar_inset(pixels: &[u8], side: usize) -> usize {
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

    #[tokio::test]
    async fn rejects_ssrf_and_handles_bar_inset_overflow() {
        assert_eq!(embedded_bar_inset(&[], usize::MAX), 0);
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("cover.jpg");
        let ok = prepare_square_artwork("http://169.254.169.254/latest/meta-data/", &out, "ffmpeg")
            .await
            .unwrap();
        assert!(!ok);
        assert!(!out.exists());

        // Simulate DNS rebinding after pre-check: SsrfSafeResolver returns PermissionDenied
        // when `localhost` resolves to loopback with `allow_loopback = false`, which must fail
        // closed as `ArtworkPrepOutcome::Rejected` rather than `Skipped`.
        let ssrf_client = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(vibecast_sdk::SsrfSafeResolver {
                allow_loopback: false,
            }))
            .build()
            .unwrap();
        let outcome = prepare_square_artwork_with_client(
            "http://localhost:9/art.png",
            &ssrf_client,
            &out,
            "ffmpeg",
        )
        .await
        .unwrap();
        assert_eq!(outcome, ArtworkPrepOutcome::Rejected);

        // Unresolvable host via build_artwork_http_client must also fail closed as Rejected.
        let artwork_client = build_artwork_http_client(false).unwrap();
        let dns_err_outcome = prepare_square_artwork_checked_with_client(
            "http://nonexistent.invalid/cover.png",
            &artwork_client,
            &out,
            "ffmpeg",
            false,
        )
        .await
        .unwrap();
        assert_eq!(dns_err_outcome, ArtworkPrepOutcome::Rejected);
    }

    #[tokio::test]
    async fn a_playlist_disguised_as_a_cover_reads_no_local_file() {
        let dir = tempfile::tempdir().unwrap();
        let video = dir.path().join("private.mp4");
        // Skip gracefully if ffmpeg is not installed in the test environment.
        let made = std::process::Command::new("ffmpeg")
            .args(["-nostdin", "-loglevel", "error", "-f", "lavfi", "-i"])
            .args(["testsrc=duration=1:size=64x64", "-c:v", "mpeg4"])
            .arg(&video)
            .status()
            .is_ok_and(|status| status.success());
        if !made {
            return;
        }
        let png = dir.path().join("cover.png");
        let made = std::process::Command::new("ffmpeg")
            .args(["-nostdin", "-loglevel", "error", "-i"])
            .arg(&video)
            .args(["-frames:v", "1"])
            .arg(&png)
            .status()
            .unwrap();
        assert!(made.success());
        let mpd = format!(
            r#"<?xml version="1.0"?><MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" profiles="urn:mpeg:dash:profile:isoff-on-demand:2011" mediaPresentationDuration="PT1S"><Period><AdaptationSet mimeType="video/mp4"><Representation id="1" bandwidth="1000"><BaseURL>{}</BaseURL></Representation></AdaptationSet></Period></MPD>"#,
            video.display()
        );
        for (bytes, accepted) in [(std::fs::read(&png).unwrap(), true), (mpd.into(), false)] {
            let work = tempfile::tempdir().unwrap();
            let out = work.path().join("out.jpg");
            let done = run_artwork_pipeline(work.path(), &bytes, &out, "ffmpeg")
                .await
                .unwrap();
            assert_eq!(done, accepted);
        }
    }
}

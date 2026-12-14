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

/// Checked variant of [`prepare_square_artwork_with_policy`] that distinguishes
/// SSRF/scheme/redirect rejections ([`ArtworkPrepOutcome::Rejected`]) from
/// transient fetch/decode failures ([`ArtworkPrepOutcome::Skipped`]).
pub async fn prepare_square_artwork_checked(
    source: &str,
    output: &Path,
    ffmpeg: &str,
    allow_loopback: bool,
) -> Result<ArtworkPrepOutcome, std::io::Error> {
    let Ok(parsed) = vibecast_sdk::validate_outbound_url(source, allow_loopback) else {
        return Ok(ArtworkPrepOutcome::Rejected);
    };
    if vibecast_sdk::validate_outbound_dns(&parsed, allow_loopback)
        .await
        .is_err()
    {
        return Ok(ArtworkPrepOutcome::Rejected);
    }

    let Ok(client) =
        vibecast_sdk::build_hardened_http_client(None, allow_loopback, 0, ARTWORK_FETCH_TIMEOUT)
    else {
        return Ok(ArtworkPrepOutcome::Skipped);
    };
    let resp = match client.get(source).send().await {
        Ok(r) => r,
        Err(err) if err.is_redirect() => return Ok(ArtworkPrepOutcome::Rejected),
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
    args.extend([
        "-q:v",
        "2",
        "-fs",
        fs_limit,
        "-update",
        "1",
        "-y",
        out_path,
    ]);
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
    }
}

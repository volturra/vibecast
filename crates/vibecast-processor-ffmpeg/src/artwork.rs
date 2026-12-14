//! Square 512x512 JPEG artwork normalization matching `cast_audio_lab/artwork.py`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

const MAX_ARTWORK_SIDE: usize = 512;
const MAX_ARTWORK_BYTES: u64 = 1_048_576;
const WORKING_IMAGE_MAX_BYTES: u64 = 4 * 1_048_576;
const ARTWORK_FETCH_TIMEOUT: Duration = Duration::from_secs(8);
const BAR_CHECK_TIMEOUT: Duration = Duration::from_secs(4);
const FALLBACK_ENCODE_TIMEOUT: Duration = Duration::from_secs(5);
const DARK_LUMA_THRESHOLD: u8 = 12;
const BAR_SAMPLE_SIDE: usize = 64;

struct CleanupGuard {
    paths: Vec<PathBuf>,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Fetch an HTTP(S) image, center-crop to `<= 512x512` square, optionally strip
/// symmetric dark letterbox bars, and write JPEG `<= 1 MiB` atomically to
/// `output`. Returns `Ok(true)` on success, `Ok(false)` when artwork could not
/// be prepared cleanly (leaving any prior `output` untouched).
pub async fn prepare_square_artwork(
    source: &str,
    output: &Path,
    ffmpeg: &str,
) -> Result<bool, std::io::Error> {
    if vibecast_sdk::validate_outbound_url(source, false).is_err() {
        return Ok(false);
    }
    let stem = output
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("artwork");
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let source_png = parent.join(format!(".{stem}.source.png"));
    let refined_jpg = parent.join(format!(".{stem}.refined.jpg"));
    let _cleanup = CleanupGuard {
        paths: vec![source_png.clone(), refined_jpg.clone()],
    };

    // Stage 1: Fetch + square crop + downscale to lossless PNG intermediate.
    let vf_stage1 = format!(
        "crop='min(iw,ih)':'min(iw,ih)',scale='min({MAX_ARTWORK_SIDE},iw)':'min({MAX_ARTWORK_SIDE},ih)':flags=lanczos,setsar=1"
    );
    let ok = run_ffmpeg_bounded(
        ffmpeg,
        &[
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-rw_timeout",
            "5000000",
            "-i",
            source,
            "-an",
            "-frames:v",
            "1",
            "-vf",
            &vf_stage1,
            "-f",
            "image2",
            "-y",
            &source_png.to_string_lossy(),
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
    if meta.len() == 0 || meta.len() > WORKING_IMAGE_MAX_BYTES {
        return Ok(false);
    }

    // Stage 2: Probe 64x64 grayscale for symmetric dark top/bottom bars.
    let inset = detect_bars_inset(ffmpeg, &source_png).await;
    let src_str = source_png.to_string_lossy().into_owned();
    let out_str = refined_jpg.to_string_lossy().into_owned();
    let encoded = if inset > 0 {
        let scale = (BAR_SAMPLE_SIDE - 2 * inset) as f64 / BAR_SAMPLE_SIDE as f64;
        let vf_crop = format!("crop=iw*{scale:.6}:ih*{scale:.6},setsar=1");
        let fs_limit = MAX_ARTWORK_BYTES.to_string();
        run_ffmpeg_bounded(
            ffmpeg,
            &[
                "-hide_banner",
                "-loglevel",
                "error",
                "-nostdin",
                "-i",
                &src_str,
                "-frames:v",
                "1",
                "-vf",
                &vf_crop,
                "-q:v",
                "2",
                "-fs",
                &fs_limit,
                "-update",
                "1",
                "-y",
                &out_str,
            ],
            BAR_CHECK_TIMEOUT,
        )
        .await
    } else {
        false
    };

    let ok_jpg = if encoded {
        true
    } else {
        // Stage 3: Fallback direct JPEG encode.
        let fs_limit = MAX_ARTWORK_BYTES.to_string();
        run_ffmpeg_bounded(
            ffmpeg,
            &[
                "-hide_banner",
                "-loglevel",
                "error",
                "-nostdin",
                "-i",
                &src_str,
                "-frames:v",
                "1",
                "-q:v",
                "2",
                "-fs",
                &fs_limit,
                "-update",
                "1",
                "-y",
                &out_str,
            ],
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

async fn run_ffmpeg_bounded(ffmpeg: &str, args: &[&str], timeout: Duration) -> bool {
    let Ok(mut child) = Command::new(ffmpeg)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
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
    let Ok(child) = Command::new(ffmpeg)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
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
        .kill_on_drop(true)
        .spawn()
    else {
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
    if side == 0 || pixels.len() != side * side {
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

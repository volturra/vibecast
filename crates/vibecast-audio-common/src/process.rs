//! Proxy environment of child processes and bounded async `stderr` draining.

use std::collections::VecDeque;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::task::JoinHandle;

/// Remove proxy environment variables before spawning child processes (`ffmpeg`,
/// `mpv`, `command` sinks) so child fetches cannot bypass SSRF guards.
pub fn strip_proxy_env(cmd: &mut Command) {
    for var in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ] {
        cmd.env_remove(var);
    }
}

/// FFmpeg demuxers allowed for network audio inputs (includes `hls` and `dash`
/// for manifests fetched through [`SsrfSafeProxy`](crate::SsrfSafeProxy), while
/// excluding `rtsp`, `rtp`, `sdp`, and `ffconcat`, which bypass `http_proxy`).
pub const AUDIO_STREAM_DEMUXERS: &str =
    "aac,ac3,aiff,amr,ape,asf,au,caf,dash,eac3,flac,hls,matroska,mov,mp3,mpegts,ogg,tta,w64,wav,wv";

/// Set lowercase `http_proxy` on `cmd` to the origin of `proxied_url` (from
/// [`SsrfSafeProxy`](crate::SsrfSafeProxy)) so plain `http://` requests that `ffmpeg`
/// makes go through the proxy, which refuses URLs it did not issue. Does not set
/// `https_proxy`, so pair this with `-protocol_whitelist` excluding `https` (and
/// `-format_whitelist` excluding demuxers such as `rtsp` that use raw `tcp`).
/// Returns silently without modifying `cmd` if `proxied_url` fails to parse.
/// Call this after [`strip_proxy_env`], which removes `http_proxy`.
pub fn confine_http(cmd: &mut Command, proxied_url: &str) {
    if let Ok(url) = url::Url::parse(proxied_url) {
        cmd.env("http_proxy", url.origin().ascii_serialization());
    }
}

/// Drain a child's `stderr` completely to EOF, so its pipe never blocks the child.
///
/// Returns the first `cap` bytes read, decoded lossily, with every HTTP(S) URL
/// replaced by `<url>`: `ffmpeg` names its input in errors, and media URLs carry
/// signed tokens.
pub async fn drain_capped<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> String {
    let mut captured = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < cap {
                    let take = (cap - captured.len()).min(n);
                    captured.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    redact_urls(String::from_utf8_lossy(&captured).trim())
}

/// Drain a child's `stderr` completely to EOF, keeping the last `cap` bytes read.
///
/// If earlier output was dropped and a newline appears before the end, discards
/// the leading partial line so callers see whole lines (and avoid splitting a
/// URL across the cut boundary). Decodes lossily and replaces HTTP(S) URLs with
/// `<url>`.
pub async fn drain_tail_capped<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> String {
    if cap == 0 {
        let mut buf = [0u8; 4096];
        while matches!(reader.read(&mut buf).await, Ok(n) if n > 0) {}
        return String::new();
    }
    let mut captured = VecDeque::with_capacity(cap.min(4096));
    let mut truncated = false;
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if n >= cap {
                    let had_bytes = !captured.is_empty();
                    captured.clear();
                    captured.extend(&buf[n - cap..n]);
                    truncated = n > cap || had_bytes;
                } else {
                    let overflow = captured.len().saturating_add(n).saturating_sub(cap);
                    if overflow > 0 {
                        captured.drain(..overflow);
                        truncated = true;
                    }
                    captured.extend(&buf[..n]);
                }
            }
        }
    }
    let slice = captured.make_contiguous();
    let slice = if truncated {
        match slice.iter().position(|&b| b == b'\n') {
            Some(nl) if nl + 1 < slice.len() => &slice[nl + 1..],
            _ => slice,
        }
    } else {
        slice
    };
    redact_urls(String::from_utf8_lossy(slice).trim())
}

fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.match_indices("http").map(|(at, _)| at).find(|&at| {
        let url = &rest[at..];
        url.starts_with("http://") || url.starts_with("https://")
    }) {
        out.push_str(&rest[..start]);
        out.push_str("<url>");
        let url = &rest[start..];
        let end = url
            .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"'))
            .unwrap_or(url.len());
        rest = &url[end..];
    }
    out.push_str(rest);
    out
}

/// Collect a spawned [`drain_capped`] task, waiting at most 500 ms and returning an
/// empty string on timeout.
pub async fn collect_stderr(task: Option<JoinHandle<String>>) -> String {
    let Some(t) = task else {
        return String::new();
    };
    tokio::time::timeout(Duration::from_millis(500), t)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confine_http_leaves_no_way_around_the_proxy() {
        let mut cmd = Command::new("ffmpeg");
        cmd.env("no_proxy", "127.0.0.1");
        strip_proxy_env(&mut cmd);
        confine_http(&mut cmd, "http://127.0.0.1:81/proxy/token");
        let envs: Vec<_> = cmd.as_std().get_envs().collect();
        assert!(envs.contains(&("http_proxy".as_ref(), Some("http://127.0.0.1:81".as_ref()))));
        assert!(envs.contains(&("no_proxy".as_ref(), None)));
    }

    #[tokio::test]
    async fn drained_stderr_names_no_urls() {
        let stderr = "Opening 'http://127.0.0.1:1/p/tok/id/media.ts?u=https%3A%2F%2Fcdn%3Fsig%3DS1' for reading\n\
            Error opening input file https://cdn.example/a.m3u8?sig=S2.\nExiting";
        assert_eq!(
            drain_capped(stderr.as_bytes(), 4096).await,
            "Opening '<url>' for reading\nError opening input file <url>\nExiting"
        );
        // A URL cut off by the cap is still hidden.
        assert_eq!(
            drain_capped(&b"at http://h/?sig=S3"[..], 17).await,
            "at <url>"
        );
    }

    #[tokio::test]
    async fn drain_tail_capped_keeps_ending_error_and_drops_partial_line() {
        let mut stderr = "warn http://cdn.example/tok?s=1\n".repeat(40);
        stderr.push_str("Error during demuxing: Input/output error\n");
        let kept = drain_tail_capped(stderr.as_bytes(), 128).await;
        assert!(
            kept.ends_with("Error during demuxing: Input/output error"),
            "{kept:?}"
        );
        assert!(kept.starts_with("warn <url>"), "{kept:?}");
        assert!(!kept.contains("cdn.example"), "{kept:?}");
        assert_eq!(drain_tail_capped(&b"0123456789"[..], 5).await, "56789");
        assert_eq!(drain_tail_capped(&b"ignored"[..], 0).await, "");
    }
}

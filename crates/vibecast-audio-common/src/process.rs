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

/// `-protocol_whitelist` for an `ffmpeg` that reads a URL of
/// [`SsrfSafeProxy`](crate::SsrfSafeProxy). `crypto` decrypts AES-128 HLS segments; it reads
/// them through `http`.
pub const PROXIED_PROTOCOLS: &str = "http,tcp,crypto";

/// FFmpeg demuxers allowed for network audio inputs (includes `hls` and `dash`
/// for manifests fetched through [`SsrfSafeProxy`](crate::SsrfSafeProxy), while
/// excluding `rtsp`, `rtp`, `sdp`, and `ffconcat`, which bypass `http_proxy`).
pub const AUDIO_STREAM_DEMUXERS: &str =
    "aac,ac3,aiff,amr,ape,asf,au,caf,dash,eac3,flac,hls,matroska,mov,mp3,mpegts,ogg,tta,w64,wav,wv";

/// The `http_proxy` value that sends all HTTP requests to the server of `proxied_url`.
#[must_use]
pub fn http_proxy_for(proxied_url: &str) -> Option<String> {
    let url = url::Url::parse(proxied_url).ok()?;
    Some(url.origin().ascii_serialization())
}

/// Make a child process send all its HTTP requests to the server of `proxied_url`, which it
/// got from [`SsrfSafeProxy`](crate::SsrfSafeProxy). The proxy refuses any URL but its own,
/// so a manifest that it could not recognise, for example inside an encrypted segment,
/// cannot make the child fetch another HTTP URL. That holds only if the child honours
/// `http_proxy`, as `ffmpeg` does. HTTPS is not confined: leave it out of the child's
/// protocol whitelist, and pair with `-format_whitelist` using [`AUDIO_STREAM_DEMUXERS`]
/// to exclude demuxers such as `rtsp` that use raw `tcp`. If `proxied_url` does not parse,
/// no HTTP request can succeed.
pub fn confine_http(cmd: &mut Command, proxied_url: &str) {
    strip_proxy_env(cmd);
    let proxy = http_proxy_for(proxied_url);
    cmd.env(
        "http_proxy",
        proxy.as_deref().unwrap_or("http://127.0.0.1:0"),
    );
}

/// Drain a child's `stderr` completely to EOF, so its pipe never blocks the child.
///
/// Returns the first `cap` bytes read, decoded lossily, without anything that could hold a
/// media URL, because those carry signed tokens. `ffmpeg` names its input in errors: every
/// URL that starts with `http://` or `https://` in lower case is replaced by `<url>`. It also
/// quotes manifests, starting in the middle of a URL: lines with `<`, `>`, `"` or `$` are
/// left out, and so is a last line that `cap` cut off.
pub async fn drain_capped<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> String {
    let mut captured = Vec::new();
    let mut cut = false;
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let take = (cap - captured.len()).min(n);
                captured.extend_from_slice(&buf[..take]);
                cut |= take < n;
            }
        }
    }
    let text = String::from_utf8_lossy(&captured);
    sanitize_stderr_lines(&text, cut)
}

/// Drain a child's `stderr` completely to EOF, keeping the last `cap` bytes read.
///
/// If earlier output was dropped and a newline appears before the end, discards
/// the leading partial line so callers see whole lines (and avoid splitting a
/// URL across the cut boundary). If earlier output was dropped and no interior
/// newline remains, returns `""`. Drops lines that may contain mid-URL manifest
/// fragments (`<`, `>`, `"`, `$`), decodes lossily, and replaces HTTP(S) URLs
/// with `<url>`.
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
            _ => return String::new(),
        }
    } else {
        slice
    };
    let text = String::from_utf8_lossy(slice);
    sanitize_stderr_lines(&text, false)
}

fn sanitize_stderr_lines(text: &str, drop_last_line: bool) -> String {
    let mut lines: Vec<&str> = text.split('\n').collect();
    if drop_last_line {
        // Whether there was markup in the rest of the last line is unknown.
        lines.pop();
    }
    // `ffmpeg` quotes a DASH segment template from the middle, naming the `$` it expects.
    lines.retain(|line| !line.contains(['<', '>', '"', '$']));
    redact_urls(lines.join("\n").trim())
}

/// Placeholder substituted for redacted URLs in subprocess logs and errors.
pub const REDACTED_URL: &str = "<url>";

/// Replace every `http://`, `https://`, `ws://`, `wss://`, or `file://` URL
/// (case-insensitive) in `text` with [`REDACTED_URL`].
#[must_use]
pub fn redact_urls(text: &str) -> String {
    const SCHEMES: &[&str] = &["http://", "https://", "ws://", "wss://", "file://"];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let is_scheme = |s: &str| {
        SCHEMES.iter().any(|scheme| {
            s.get(..scheme.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
        })
    };
    let is_scheme_start = |c: char| {
        c.is_ascii()
            && SCHEMES
                .iter()
                .any(|s| s.as_bytes()[0].eq_ignore_ascii_case(&(c as u8)))
    };
    while let Some(start) = rest
        .char_indices()
        .find_map(|(at, c)| (is_scheme_start(c) && is_scheme(&rest[at..])).then_some(at))
    {
        out.push_str(&rest[..start]);
        out.push_str(REDACTED_URL);
        let url = &rest[start..];
        let end = url
            .find(|c: char| c.is_whitespace() || c == '\'')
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
        cmd.env("no_proxy", "127.0.0.1")
            .env("NO_PROXY", "127.0.0.1");
        confine_http(&mut cmd, "http://127.0.0.1:81/proxy/token");
        let envs: Vec<_> = cmd.as_std().get_envs().collect();
        assert!(envs.contains(&("http_proxy".as_ref(), Some("http://127.0.0.1:81".as_ref()))));
        assert!(envs.contains(&("no_proxy".as_ref(), None)));
        assert!(envs.contains(&("NO_PROXY".as_ref(), None)));

        confine_http(&mut cmd, "not a URL");
        let set =
            |(name, value)| name == "http_proxy" && value != Some("http://127.0.0.1:81".as_ref());
        assert!(cmd.as_std().get_envs().any(set));
    }

    #[test]
    fn redact_urls_strips_http_ws_and_file_schemes() {
        let input = "http://a.example/x HTTPS://b.example/y ws://127.0.0.1:8010/player WSS://c.example/s file:///tmp/vibecast-launch.html";
        let got = redact_urls(input);
        assert_eq!(got, "<url> <url> <url> <url> <url>");
    }

    #[tokio::test]
    async fn drained_stderr_names_no_urls() {
        let stderr = "Opening 'http://127.0.0.1:1/p/tok/id/media.ts?u=https%3A%2F%2Fcdn%3Fsig%3DS1' for reading\n\
            Error opening input file https://cdn.example/a.m3u8?sig=S2.\nExiting";
        assert_eq!(
            drain_capped(stderr.as_bytes(), 4096).await,
            "Opening '<url>' for reading\nError opening input file <url>\nExiting"
        );
        // What libxml2 writes about `<X xmlns:q="rel uri"/>` after a segment URL.
        let stderr = "Entity: line 1: namespace warning : xmlns:q: URI rel uri is not absolute\n\
            io%2F$Number$.m4s%3Ftoken%3DS3&amp;end\"/><X xmlns:q=\"rel uri\"\n   ^\n[dash] failed";
        let drained = drain_capped(stderr.as_bytes(), 4096).await;
        assert!(!drained.contains("S3"), "{drained}");
        assert!(drained.ends_with("[dash] failed"), "{drained}");
        let format_tag = "Failed to parse format-tag beginning with %010d$.m4s%3Ftoken%3DS4&end. \
            Expected either a closing '$' character";
        assert_eq!(drain_capped(format_tag.as_bytes(), 4096).await, "");
        // The line of libxml2, cut off by the cap before its markup.
        let cap = stderr.find("&amp;").unwrap();
        let drained = drain_capped(stderr.as_bytes(), cap).await;
        assert!(
            drained.starts_with("Entity") && !drained.contains("S3"),
            "{drained}"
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
        assert_eq!(drain_tail_capped(&b"0123456789"[..], 5).await, "");
        assert_eq!(drain_tail_capped(&b"ignored"[..], 0).await, "");
        let libxml = "io%2F$Number$.m4s%3Ftoken%3DS3&amp;end\"/><X xmlns:q=\"rel uri\"\n\
            Error during demuxing: Input/output error\n";
        let kept = drain_tail_capped(libxml.as_bytes(), 4096).await;
        assert!(!kept.contains("S3"), "{kept:?}");
        assert_eq!(kept, "Error during demuxing: Input/output error");
    }
}

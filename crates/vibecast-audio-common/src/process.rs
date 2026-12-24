//! Subprocess hygiene (`strip_proxy_env`) and bounded async `stderr` draining.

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

/// Drain an `AsyncRead` stream completely to EOF, returning at most `cap` UTF-8
/// lossy bytes so child `stderr` pipes never backpressure/deadlock.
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
    String::from_utf8_lossy(&captured).trim().to_string()
}

/// Collect a spawned [`drain_capped`] task with a short wait budget.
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

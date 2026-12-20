//! Shared SSRF-safe outbound HTTP request helpers, header sanitization, and
//! target-host validation.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue, LOCATION, RANGE};
use vibecast_sdk::net::SsrfSafeResolver;
use vibecast_sdk::{
    build_hardened_http_client, format_url_host, validate_outbound_dns, validate_outbound_url,
};

use crate::net::is_trusted_parsed_origin;

const MAX_REDIRECT_HOPS: usize = 5;

/// Validate and normalize HTTP request headers, filtering out CR/LF/NUL/colon
/// injection attempts.
#[must_use]
pub fn sanitize_http_headers(headers: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut clean = Vec::new();
    for (k, v) in headers {
        let kt = k.trim();
        if kt.is_empty()
            || kt.chars().any(|c| c == ':' || c.is_control())
            || v.chars().any(char::is_control)
        {
            continue;
        }
        clean.push((kt.to_string(), v.clone()));
    }
    clean
}

/// Format sanitized HTTP headers for `ffmpeg -headers`.
#[must_use]
pub fn format_ffmpeg_headers(headers: &HashMap<String, String>) -> Option<String> {
    let clean = sanitize_http_headers(headers);
    if clean.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (k, v) in clean {
        out.push_str(&k);
        out.push_str(": ");
        out.push_str(&v);
        out.push_str("\r\n");
    }
    Some(out)
}

/// Canonical `(scheme, lowercase_host, port)` key used for same-origin header scoping.
#[must_use]
pub fn origin_key(u: &url::Url) -> (String, Option<String>, Option<u16>) {
    (
        u.scheme().to_ascii_lowercase(),
        u.host_str().map(|s| s.to_ascii_lowercase()),
        u.port_or_known_default(),
    )
}

/// Apply raw HTTP headers onto a `reqwest::RequestBuilder`.
pub fn apply_headers(
    mut req: reqwest::RequestBuilder,
    headers: &HashMap<String, String>,
) -> reqwest::RequestBuilder {
    for (k, v) in sanitize_http_headers(headers) {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            req = req.header(name, val);
        }
    }
    req
}

/// HTTP probe / fetch mode for [`send_validated_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMode {
    /// Finite `GET` fetch bounded by `timeout`.
    Get { allow_non_2xx: bool },
    /// Long-lived streaming `GET` using `connect_timeout` (10s) and per-read
    /// `read_timeout` (`timeout`) instead of a total response-body deadline.
    StreamGet { allow_non_2xx: bool },
}

/// Response and validated origin metadata returned by [`send_validated_request`].
pub struct ValidatedHttpResponse {
    pub final_url: url::Url,
    pub initial_origin: (String, Option<String>, Option<u16>),
    pub response: reqwest::Response,
}

/// Execute an HTTP request across up to [`MAX_REDIRECT_HOPS`] redirects using
/// `build_hardened_http_client(..., 0, timeout)` (`SsrfSafeResolver`), validating
/// every hop with `validate_outbound_url` + `validate_outbound_dns` and stripping
/// custom headers on cross-origin redirects.
#[allow(clippy::too_many_arguments)]
pub async fn send_validated_request(
    raw_url: &str,
    headers: &HashMap<String, String>,
    allow_loopback: bool,
    trusted_origins: &[(String, u16)],
    timeout: Duration,
    mode: ProbeMode,
    range_header: Option<&str>,
    head_only: bool,
) -> Result<ValidatedHttpResponse, String> {
    let parse_check = |candidate: &str| -> Result<url::Url, String> {
        let parsed =
            url::Url::parse(candidate.trim()).map_err(|_| "invalid media URL".to_string())?;
        if !allow_loopback && is_trusted_parsed_origin(&parsed, trusted_origins) {
            return Ok(parsed);
        }
        validate_outbound_url(candidate, allow_loopback).map_err(|e| e.to_string())
    };

    let mut current = parse_check(raw_url)?;
    let initial_origin = origin_key(&current);

    for _ in 0..=MAX_REDIRECT_HOPS {
        let hop_allow_loopback =
            allow_loopback || is_trusted_parsed_origin(&current, trusted_origins);
        let client = if matches!(mode, ProbeMode::StreamGet { .. }) {
            reqwest::Client::builder()
                .no_proxy()
                .dns_resolver(Arc::new(SsrfSafeResolver {
                    allow_loopback: hop_allow_loopback,
                }))
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(timeout)
                .build()
                .map_err(|e| format!("streaming http client setup: {e}"))?
        } else {
            build_hardened_http_client(None, hop_allow_loopback, 0, timeout)
                .map_err(|e| format!("http client setup: {e}"))?
        };
        if allow_loopback || !is_trusted_parsed_origin(&current, trusted_origins) {
            validate_outbound_dns(&current, hop_allow_loopback)
                .await
                .map_err(|e| e.to_string())?;
        }

        let same_origin = origin_key(&current) == initial_origin;
        let resp = if head_only {
            let mut req = client.head(current.clone());
            if same_origin {
                req = apply_headers(req, headers);
            }
            req.send()
                .await
                .map_err(|e| format!("http HEAD request failed: {}", e.without_url()))?
        } else {
            match mode {
                ProbeMode::Get { .. } | ProbeMode::StreamGet { .. } => {
                    let mut req = client.get(current.clone());
                    if same_origin {
                        req = apply_headers(req, headers);
                    }
                    if let Some(r) = range_header {
                        if let Ok(val) = HeaderValue::from_str(r) {
                            req = req.header(RANGE, val);
                        }
                    }
                    req.send()
                        .await
                        .map_err(|e| format!("fetching URL failed: {}", e.without_url()))?
                }
            }
        };

        if resp.status().is_redirection() {
            let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) else {
                return Err("redirect missing Location header".into());
            };
            let next = current
                .join(loc)
                .map_err(|_| "invalid redirect URL".to_string())?;
            current = parse_check(next.as_str())?;
            continue;
        }

        let allow_non_2xx = matches!(
            mode,
            ProbeMode::Get {
                allow_non_2xx: true
            } | ProbeMode::StreamGet {
                allow_non_2xx: true
            }
        );
        if !allow_non_2xx && !resp.status().is_success() {
            return Err(format!("upstream URL returned HTTP {}", resp.status()));
        }

        return Ok(ValidatedHttpResponse {
            final_url: current,
            initial_origin,
            response: resp,
        });
    }

    Err("too many HTTP redirects".into())
}

/// Canonical speaker/target host validator rejecting authority injection, leading `-`,
/// path delimiters, custom ports, and SSRF-restricted hosts (shared across sinks and
/// daemon config validation).
pub fn validate_target_host(host: &str) -> Result<String, String> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '?' | '#' | '\\')
        })
    {
        return Err(format!("invalid target host {host:?}"));
    }
    let has_open = trimmed.starts_with('[');
    let has_close = trimmed.ends_with(']');
    if has_open != has_close {
        return Err(format!("invalid IPv6 brackets in target host {host:?}"));
    }
    let bare = if has_open && has_close {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if bare.contains('[') || bare.contains(']') {
        return Err(format!("invalid IPv6 brackets in target host {host:?}"));
    }
    if trimmed.contains(':') && bare.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(format!("target host must not include a port: {host:?}"));
    }
    let formatted = format_url_host(trimmed);
    validate_outbound_url(&format!("http://{formatted}:1400"), false)
        .map_err(|reason| format!("target host {host:?} rejected: {reason}"))?;
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_and_format_headers_rejects_control_chars_and_colons() {
        let mut map = HashMap::new();
        map.insert("Referer".into(), "https://example.com/".into());
        map.insert("Evil\r\nHeader".into(), "x".into());
        map.insert("Bad:Key".into(), "val".into());
        map.insert("Bad".into(), "val\r\nX-Injected: 1".into());
        assert_eq!(
            format_ffmpeg_headers(&map).unwrap(),
            "Referer: https://example.com/\r\n"
        );
    }

    #[test]
    fn validate_target_host_blocks_injection_and_ssrf() {
        assert!(validate_target_host("192.168.1.50").is_ok());
        assert!(validate_target_host("sonos.local").is_ok());
        assert!(validate_target_host("-evil").is_err());
        assert!(validate_target_host("127.0.0.1").is_err());
        assert!(validate_target_host("169.254.169.254").is_err());
        assert!(validate_target_host("speaker@127.0.0.1").is_err());
        assert!(validate_target_host("speaker:8080").is_err());
    }

    #[tokio::test]
    async fn request_errors_do_not_reveal_the_signed_url() {
        // A closed port makes `send()` fail, and reqwest includes the request URL in that error.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let url = format!("http://127.0.0.1:{port}/videoplayback?sig=SECRET123");
        for head_only in [false, true] {
            let Err(err) = send_validated_request(
                &url,
                &HashMap::new(),
                true,
                &[],
                Duration::from_secs(5),
                ProbeMode::Get {
                    allow_non_2xx: false,
                },
                Some("bytes=0-"),
                head_only,
            )
            .await
            else {
                panic!("request to a closed port succeeded");
            };
            assert!(!err.contains("SECRET123"), "error leaks the URL: {err}");
        }
    }
}

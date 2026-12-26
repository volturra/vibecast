//! Outbound URL, DNS, HTTP client, and bounded-body helpers to defend media
//! resolvers and session proxies against Server-Side Request Forgery (SSRF) and
//! unbounded response memory exhaustion.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::{MediaResolveCode, MediaResolveError};
use http::HeaderValue;
use reqwest::Url;
use url::Host;

pub use vibecast_net::{
    format_url_host, is_loopback_host_str, is_loopback_ip, is_restricted_ip, is_wildcard_host_str,
    with_missing_query,
};

/// Parse and validate an untrusted media/manifest URL (`http`/`https`, no
/// embedded credentials, non-restricted host/IP). A host name is not looked up:
/// for that, also call [`check_outbound_dns`].
pub fn validate_outbound_url(raw: &str, allow_loopback: bool) -> Result<Url, &'static str> {
    let parsed = Url::parse(raw).map_err(|_| "invalid media URL")?;
    validate_outbound_parsed_url(&parsed, allow_loopback)?;
    Ok(parsed)
}

/// Validate an already-parsed [`Url`] against SSRF restrictions.
pub fn validate_outbound_parsed_url(
    parsed: &Url,
    allow_loopback: bool,
) -> Result<(), &'static str> {
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("unsupported media URL scheme (expected http or https)");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("media URL must not embed credentials");
    }
    let Some(host) = parsed.host() else {
        return Err("media URL missing host");
    };
    let restricted = match host {
        Host::Domain(domain) => !allow_loopback && is_loopback_host_str(domain),
        Host::Ipv4(ip) => is_restricted_ip(IpAddr::V4(ip), allow_loopback),
        Host::Ipv6(ip) => is_restricted_ip(IpAddr::V6(ip), allow_loopback),
    };
    if restricted {
        return Err("media URL host is not permitted");
    }
    Ok(())
}

/// Filter resolved socket addresses against [`is_restricted_ip`], failing
/// closed when the address set is empty or any resolved address is restricted.
pub fn filter_resolved_addrs<I>(
    addrs: I,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, std::io::Error>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let collected: Vec<SocketAddr> = addrs.into_iter().collect();
    if collected.is_empty()
        || collected
            .iter()
            .any(|addr| is_restricted_ip(addr.ip(), allow_loopback))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "target resolves to a restricted or empty IP address set",
        ));
    }
    Ok(collected)
}

const LOOKUP_FAILED: &str = "media URL DNS lookup failed";

/// Why [`check_outbound_dns`] did not permit a URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OutboundDnsError {
    /// The URL, or an address its host resolves to, is not permitted.
    #[error("{0}")]
    Refused(&'static str),
    /// The host could not be looked up. A retry may succeed.
    #[error("{LOOKUP_FAILED}")]
    LookupFailed,
}

impl From<OutboundDnsError> for MediaResolveError {
    fn from(error: OutboundDnsError) -> Self {
        match error {
            OutboundDnsError::Refused(reason) => Self::invalid_request(reason),
            OutboundDnsError::LookupFailed => {
                Self::new(MediaResolveCode::UpstreamFailure, error.to_string())
            }
        }
    }
}

/// Like [`validate_outbound_dns`], with an error that tells a failed lookup from
/// a forbidden address.
pub async fn check_outbound_dns(
    parsed: &Url,
    allow_loopback: bool,
) -> Result<(), OutboundDnsError> {
    validate_outbound_parsed_url(parsed, allow_loopback).map_err(OutboundDnsError::Refused)?;
    if let Some(Host::Domain(domain)) = parsed.host() {
        let port = parsed.port_or_known_default().unwrap_or(80);
        let addrs = tokio::net::lookup_host((domain, port))
            .await
            .map_err(|_| OutboundDnsError::LookupFailed)?;
        filter_resolved_addrs(addrs, allow_loopback).map_err(|_| {
            OutboundDnsError::Refused("media URL resolves to a restricted IP address")
        })?;
    }
    Ok(())
}

/// Fail-closed DNS validation for a parsed URL's domain host.
///
/// Rejects DNS lookup errors, empty address results, and any resolved address
/// matching [`is_restricted_ip`]. Non-domain hosts (IPv4/IPv6 literals) are
/// validated directly via [`validate_outbound_parsed_url`].
pub async fn validate_outbound_dns(parsed: &Url, allow_loopback: bool) -> Result<(), &'static str> {
    check_outbound_dns(parsed, allow_loopback)
        .await
        .map_err(|error| match error {
            OutboundDnsError::Refused(reason) => reason,
            OutboundDnsError::LookupFailed => LOOKUP_FAILED,
        })
}

/// Parse a non-empty string of ASCII digits as `u64`.
#[must_use]
pub fn parse_ascii_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

/// Parse a single HTTP `Range: bytes=...` header value against an optional
/// known `total_len`.
///
/// Accepts `bytes=START-END`, `bytes=START-`, and `bytes=-SUFFIX` (rejecting
/// non-ASCII-digit characters such as `+`, empty specs, multi-ranges,
/// inverted bounds, zero suffixes, and out-of-range offsets). Returns the
/// half-open interval `(start, end_exclusive)`, where `end_exclusive: None`
/// means open-ended through EOF (including `bytes=START-18446744073709551615`
/// when `total_len` is `None`). A suffix needs a known `total_len`: without one
/// it returns `None`.
pub fn parse_byte_range(raw: &str, total_len: Option<u64>) -> Option<(u64, Option<u64>)> {
    let trimmed = raw.trim();
    let prefix = trimmed.get(..6)?;
    if !prefix.eq_ignore_ascii_case("bytes=") {
        return None;
    }
    let spec = trimmed[6..].trim();
    if spec.is_empty() || spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        let suffix = parse_ascii_u64(end_str)?;
        if suffix == 0 {
            return None;
        }
        let total = total_len?;
        if total == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, Some(total)));
    }

    let start = parse_ascii_u64(start_str)?;
    if total_len == Some(0) || total_len.is_some_and(|total| start >= total) {
        return None;
    }
    if end_str.is_empty() {
        return Some((start, total_len));
    }

    let end = parse_ascii_u64(end_str)?;
    if end < start {
        return None;
    }
    let end_exclusive = match total_len {
        Some(total) => {
            let clamped = end.min(total - 1);
            Some(clamped.checked_add(1)?)
        }
        None => end.checked_add(1),
    };
    Some((start, end_exclusive))
}

/// [`reqwest::dns::Resolve`] implementation that validates every resolved
/// socket address via [`filter_resolved_addrs`] before connecting.
#[derive(Debug, Clone, Copy)]
pub struct SsrfSafeResolver {
    /// Permit loopback targets, for tests or because the operator allows them.
    pub allow_loopback: bool,
}

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_loopback = self.allow_loopback;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
            let safe = filter_resolved_addrs(addrs, allow_loopback)
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: reqwest::dns::Addrs = Box::new(safe.into_iter());
            Ok(iter)
        })
    }
}

/// Construct an outbound HTTP client with SSRF protections: system proxies
/// disabled, [`SsrfSafeResolver`] attached, redirect hops capped and validated
/// via [`validate_outbound_parsed_url`], no shared cookie jar, and a bounded
/// request timeout. Fails closed (`Err`) rather than falling back to defaults.
///
/// The first URL of a request is not checked: pass it through
/// [`validate_outbound_url`] before sending, because an IP-literal host never
/// reaches the resolver.
pub fn build_hardened_http_client(
    user_agent: Option<&str>,
    allow_loopback: bool,
    max_redirects: usize,
    timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    build_client(user_agent, allow_loopback, max_redirects, timeout, false)
}

/// [`build_hardened_http_client`] for requests whose headers must not reach
/// another host: a redirect to a different scheme, host or port fails.
pub fn build_same_host_http_client(
    user_agent: Option<&str>,
    allow_loopback: bool,
    max_redirects: usize,
    timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    build_client(user_agent, allow_loopback, max_redirects, timeout, true)
}

fn build_client(
    user_agent: Option<&str>,
    allow_loopback: bool,
    max_redirects: usize,
    timeout: Duration,
    same_host: bool,
) -> Result<reqwest::Client, reqwest::Error> {
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        let first = attempt.previous().first();
        if same_host && first.is_some_and(|url| url.origin() != attempt.url().origin()) {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "redirect to another host",
            ));
        }
        if let Err(reason) = validate_outbound_parsed_url(attempt.url(), allow_loopback) {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                reason,
            ));
        }
        // `previous` starts with the initial URL, which is no redirect.
        if attempt.previous().len() > max_redirects {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "too many HTTP redirects",
            ));
        }
        attempt.follow()
    });
    hardened_client_builder(user_agent, allow_loopback, timeout)
        .redirect(policy)
        .build()
}

/// The base of [`build_hardened_http_client`], for a client that differs from it,
/// for example by keeping cookies. It follows no redirects: a caller that does must
/// check every hop. The resolver never sees IP-literal hosts, so the caller also
/// validates each URL, with [`validate_outbound_url`].
pub fn hardened_client_builder(
    user_agent: Option<&str>,
    allow_loopback: bool,
    timeout: Duration,
) -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(SsrfSafeResolver { allow_loopback }))
        .redirect(reqwest::redirect::Policy::none())
        // Request URLs can carry tokens, which a redirect must not pass on.
        .referer(false)
        .timeout(timeout);
    if let Some(ua) = user_agent.filter(|ua| !ua.is_empty()) {
        if HeaderValue::from_str(ua).is_ok() {
            builder = builder.user_agent(ua);
        } else {
            tracing::warn!("ignoring invalid User-Agent header value in hardened HTTP client");
        }
    }
    builder
}

/// Why [`try_read_body_bounded`] failed.
#[derive(Debug, thiserror::Error)]
pub enum BodyError {
    /// The body is larger than the given number of bytes.
    #[error("response exceeded {0}-byte limit")]
    TooLarge(usize),
    /// The connection failed or timed out part-way. Carries no URL, which may hold a token.
    #[error("body read failed: {0}")]
    Read(#[source] reqwest::Error),
}

/// [`try_read_body_bounded`] for callers that only report the failure's text.
pub async fn read_body_bounded(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    try_read_body_bounded(response, max_bytes)
        .await
        .map_err(|err| err.to_string())
}

/// Stream a `reqwest::Response` body up to `max_bytes`, failing if either the
/// declared `Content-Length` or accumulated streamed bytes exceed the limit.
pub async fn try_read_body_bounded(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(BodyError::TooLarge(max_bytes));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| BodyError::Read(err.without_url()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BodyError::TooLarge(max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricted_ip_blocks_metadata_cgnat_ula_broadcast_and_loopback() {
        let allowed: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(!is_restricted_ip(allowed, false));
        let lan: IpAddr = "192.168.1.25".parse().unwrap();
        assert!(!is_restricted_ip(lan, false));

        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.254",
            "255.255.255.255",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_restricted_ip(ip, false),
                "expected {blocked} to be restricted"
            );
        }

        assert!(!is_restricted_ip("127.0.0.1".parse().unwrap(), true));
        assert!(!is_restricted_ip("::ffff:127.0.0.1".parse().unwrap(), true));
        assert!(is_restricted_ip("fd00:ec2::254".parse().unwrap(), true));
        assert!(is_restricted_ip("100.100.100.200".parse().unwrap(), true));
    }

    #[test]
    fn outbound_url_and_loopback_host_checks() {
        assert!(is_loopback_host_str("localhost"));
        assert!(is_loopback_host_str("sub.localhost."));
        assert!(is_loopback_host_str("[::1]"));
        assert!(!is_loopback_host_str("[::1]."));
        assert!(is_loopback_host_str("[::ffff:127.0.0.1]"));
        assert!(!is_loopback_host_str("192.168.1.10"));
        assert_eq!(format_url_host("::1"), "[::1]");
        assert_eq!(format_url_host("[::1]"), "[::1]");
        assert_eq!(format_url_host("127.0.0.1"), "127.0.0.1");

        assert!(validate_outbound_url("http://[fd00:ec2::254]/latest", false).is_err());
        assert!(validate_outbound_url("http://100.100.100.200/latest", false).is_err());
        assert!(validate_outbound_url("https://user:pass@93.184.216.34/a.mp4", false).is_err());
        assert!(validate_outbound_url("https://93.184.216.34/a.mp4", false).is_ok());
    }

    #[test]
    fn filter_resolved_addrs_is_fail_closed() {
        let public: SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert!(filter_resolved_addrs(std::iter::empty::<SocketAddr>(), false).is_err());
        assert!(
            filter_resolved_addrs([public, "[fd00:ec2::254]:80".parse().unwrap()], false).is_err()
        );
        assert_eq!(
            filter_resolved_addrs([public], false).unwrap(),
            vec![public]
        );
    }

    /// Serve `/N` as a redirect to `/N-1` and `/0` as a page, `hops` + 1 times.
    async fn redirect_chain(hops: usize) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..=hops {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                let left: usize = head[5..].split(' ').next().unwrap().parse().unwrap();
                let reply = if left == 0 {
                    "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
                } else {
                    format!(
                        "HTTP/1.1 302 Found\r\nlocation: /{}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        left - 1
                    )
                };
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        addr
    }

    #[tokio::test]
    async fn hardened_client_follows_exactly_max_redirects() {
        for (max, hops, ok) in [(0, 0, true), (0, 1, false), (2, 2, true), (2, 3, false)] {
            let addr = redirect_chain(hops).await;
            let client =
                build_hardened_http_client(None, true, max, Duration::from_secs(5)).unwrap();
            let result = client.get(format!("http://{addr}/{hops}")).send().await;
            assert_eq!(result.is_ok(), ok, "max {max}, hops {hops}");
        }
    }

    #[tokio::test]
    async fn allowing_loopback_still_checks_dns() {
        // A label over 63 bytes cannot be looked up, so no resolver is asked.
        let unresolvable = Url::parse(&format!("http://{}.example/", "a".repeat(64))).unwrap();
        assert!(validate_outbound_dns(&unresolvable, true).await.is_err());
        let literal = Url::parse("http://127.0.0.1:1/").unwrap();
        assert!(validate_outbound_dns(&literal, true).await.is_ok());
    }

    /// Answers one connection per reply and returns the requests.
    async fn serve(replies: Vec<String>) -> (SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = tokio::spawn(async move {
            let mut requests = Vec::new();
            for reply in replies {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0; 4096];
                let length = stream.read(&mut buffer).await.unwrap();
                requests.push(String::from_utf8_lossy(&buffer[..length]).into_owned());
                // The client may hang up early.
                let _ = stream.write_all(reply.as_bytes()).await;
            }
            requests
        });
        (address, requests)
    }

    #[tokio::test]
    async fn a_body_is_limited_by_its_declared_and_by_its_received_length() {
        let head = "HTTP/1.1 200 OK\r\nConnection: close\r\n";
        let declared = format!("{head}Content-Length: 6\r\n\r\nabcdef");
        let chunked =
            format!("{head}Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n");
        for reply in [declared, chunked] {
            let (address, _requests) = serve(vec![reply.clone(), reply.clone()]).await;
            let client = build_hardened_http_client(None, true, 0, Duration::from_secs(5)).unwrap();
            let get = || client.get(format!("http://{address}/")).send();
            let body = try_read_body_bounded(get().await.unwrap(), 6)
                .await
                .unwrap();
            assert_eq!(body, b"abcdef", "{reply}");
            assert!(matches!(
                try_read_body_bounded(get().await.unwrap(), 5).await,
                Err(BodyError::TooLarge(5))
            ));
        }
    }

    #[tokio::test]
    async fn redirects_are_checked_and_send_no_referer() {
        let redirect = |to: &str| {
            format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        };
        let client = build_hardened_http_client(None, true, 5, Duration::from_secs(5)).unwrap();
        let (address, _requests) = serve(vec![redirect("http://169.254.169.254/")]).await;
        let refused = client.get(format!("http://{address}/")).send().await;
        assert!(refused.unwrap_err().is_redirect());

        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (address, requests) = serve(vec![redirect("/second"), ok.into()]).await;
        let url = format!("http://{address}/first?token=secret");
        assert!(client.get(url).send().await.unwrap().status().is_success());
        let requests = requests.await.unwrap();
        assert!(requests[1].starts_with("GET /second "), "{requests:?}");
        assert!(!requests[1].contains("secret"), "{requests:?}");
    }
}

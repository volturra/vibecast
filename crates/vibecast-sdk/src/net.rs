//! Outbound URL, DNS, HTTP client, and bounded-body helpers to defend media
//! resolvers and session proxies against Server-Side Request Forgery (SSRF) and
//! unbounded response memory exhaustion.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http::HeaderValue;
use reqwest::Url;
use url::Host;

/// Returns `true` when `ip` targets an unspecified, `0.0.0.0/8` "this"
/// network, broadcast (`255.255.255.255`), link-local/metadata
/// (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`, including Alibaba
/// metadata `100.100.100.200`), IPv6 Unique Local (`fc00::/7`, including AWS
/// IMDSv2 IPv6 `fd00:ec2::254`), multicast, or (unless `allow_loopback`)
/// loopback destination.
#[must_use]
pub fn is_restricted_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let this_network = octets[0] == 0;
            let cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
            v4.is_unspecified()
                || this_network
                || v4.is_broadcast()
                || v4.is_link_local()
                || cgnat
                || v4.is_multicast()
                || (!allow_loopback && v4.is_loopback())
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_restricted_ip(IpAddr::V4(mapped), allow_loopback);
            }
            let seg0 = v6.segments()[0];
            let unicast_link_local = (seg0 & 0xffc0) == 0xfe80;
            let unique_local = (seg0 & 0xfe00) == 0xfc00;
            v6.is_unspecified()
                || unicast_link_local
                || unique_local
                || v6.is_multicast()
                || (!allow_loopback && v6.is_loopback())
        }
    }
}

/// Returns `true` when `ip` is a loopback address (`127.0.0.0/8`, `::1`, or
/// `::ffff:127.0.0.0/8`).
#[must_use]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `true` when a hostname or IP string (with optional bracketed IPv6
/// delimiters or trailing DNS root dot) designates a loopback host (`localhost`,
/// `*.localhost`, `127.0.0.0/8`, `::1`, or `::ffff:127.0.0.0/8`).
#[must_use]
pub fn is_loopback_host_str(raw: &str) -> bool {
    let bare = raw
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") || bare.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

/// Format a host literal for interpolation into `http://{host}:{port}/...`
/// URLs, bracketing IPv6 addresses when unbracketed.
#[must_use]
pub fn format_url_host(host: &str) -> String {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<Ipv6Addr>().is_ok() {
        format!("[{bare}]")
    } else {
        host.to_string()
    }
}

/// Parse and validate an untrusted media/manifest URL (`http`/`https`, no
/// embedded credentials, non-restricted host/IP).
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

/// Fail-closed DNS validation for a parsed URL's domain host.
///
/// Rejects DNS lookup errors, empty address results, and any resolved address
/// matching [`is_restricted_ip`]. Non-domain hosts (IPv4/IPv6 literals) are
/// validated directly via [`validate_outbound_parsed_url`].
pub async fn validate_outbound_dns(parsed: &Url, allow_loopback: bool) -> Result<(), &'static str> {
    validate_outbound_parsed_url(parsed, allow_loopback)?;
    if allow_loopback {
        return Ok(());
    }
    if let Some(Host::Domain(domain)) = parsed.host() {
        let port = parsed.port_or_known_default().unwrap_or(80);
        let addrs = tokio::net::lookup_host((domain, port))
            .await
            .map_err(|_| "media URL DNS lookup failed")?;
        filter_resolved_addrs(addrs, false)
            .map_err(|_| "media URL resolves to a restricted IP address")?;
    }
    Ok(())
}

/// [`reqwest::dns::Resolve`] implementation that validates every resolved
/// socket address via [`filter_resolved_addrs`] before connecting.
#[derive(Debug, Clone, Copy)]
pub struct SsrfSafeResolver {
    /// Permit loopback targets (`true` only in explicit test configurations).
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
pub fn build_hardened_http_client(
    user_agent: Option<&str>,
    allow_loopback: bool,
    max_redirects: usize,
    timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if let Err(reason) = validate_outbound_parsed_url(attempt.url(), allow_loopback) {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                reason,
            ));
        }
        if attempt.previous().len() >= max_redirects {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "too many HTTP redirects",
            ));
        }
        attempt.follow()
    });
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(SsrfSafeResolver { allow_loopback }))
        .redirect(policy)
        .timeout(timeout);
    if let Some(ua) = user_agent.filter(|ua| !ua.is_empty()) {
        if HeaderValue::from_str(ua).is_ok() {
            builder = builder.user_agent(ua);
        } else {
            tracing::warn!("ignoring invalid User-Agent header value in hardened HTTP client");
        }
    }
    builder.build()
}

/// Stream a `reqwest::Response` body up to `max_bytes`, failing if either the
/// declared `Content-Length` or accumulated streamed bytes exceed the limit.
pub async fn read_body_bounded(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(format!("response exceeded {max_bytes}-byte limit"));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format!("body read failed: {err}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response stream exceeded {max_bytes}-byte limit"));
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
        assert!(is_loopback_host_str("[::1]."));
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
}

//! Zero-dependency IP classification, loopback checks, URL host formatting, and
//! calendar date helpers shared across vibecast crates.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv6Addr};

/// Returns `true` when `ip` targets an unspecified, `0.0.0.0/8` "this"
/// network, broadcast (`255.255.255.255`), link-local/metadata
/// (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`, including Alibaba
/// metadata `100.100.100.200`), IPv6 Unique Local (`fc00::/7`, including AWS
/// IMDSv2 IPv6 `fd00:ec2::254`), multicast, or (unless `allow_loopback`)
/// loopback destination. Unwraps IPv4-mapped IPv6 addresses (`::ffff:0:0/96`)
/// and checks them against the IPv4 rules.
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

/// Returns `true` when `host`, as a bind address, stands for every interface.
#[must_use]
pub fn is_wildcard_host_str(host: &str) -> bool {
    matches!(host, "" | "0.0.0.0" | "::")
}

/// Returns `true` when a hostname or IP string (with optional single matching
/// bracket pair around an IPv6 literal, or at most one trailing DNS root dot
/// on a hostname) designates a loopback host (`localhost`, `*.localhost`,
/// `127.0.0.0/8`, `::1`, or `::ffff:127.0.0.0/8`).
///
/// Rejects malformed syntax such as unbalanced or repeated brackets, bracketed
/// non-IPv6 hosts (`[localhost]`, `[127.0.0.1]`), trailing dots on IP literals
/// (`127.0.0.1.`, `[::1].`), repeated trailing dots (`localhost..`), DNS names
/// longer than 253 bytes (excluding an optional single trailing root dot), empty
/// DNS labels (`.localhost`, `foo..localhost`), and invalid RFC 1123 labels.
#[must_use]
pub fn is_loopback_host_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return false;
        };
        return inner
            .parse::<Ipv6Addr>()
            .is_ok_and(|v6| is_loopback_ip(IpAddr::V6(v6)));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_loopback_ip(ip);
    }
    let host = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if host.len() > 253 {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    const SUFFIX: &[u8] = b".localhost";
    if host.len() <= SUFFIX.len()
        || !host.as_bytes()[host.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
    {
        return false;
    }
    let prefix = &host[..host.len() - SUFFIX.len()];
    prefix.split('.').all(is_valid_dns_label)
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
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

/// Convert days since the Unix epoch (`1970-01-01`) to a proleptic Gregorian
/// `(year, month, day)` triple using Howard Hinnant's `civil_from_days`
/// algorithm.
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_ip_classification() {
        for addr in [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:127.0.0.2",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(is_loopback_ip(ip), "expected {addr} to be loopback");
        }

        for addr in [
            "0.0.0.0",
            "192.168.1.10",
            "93.184.216.34",
            "::",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(!is_loopback_ip(ip), "expected {addr} not to be loopback");
        }
    }

    #[test]
    fn loopback_host_str_handles_names_dots_and_brackets() {
        for host in [
            "localhost",
            "LOCALHOST",
            "  localhost  ",
            "localhost.",
            "sub.localhost",
            "sub.localhost.",
            "a-1.b2.localhost",
            "127.0.0.1",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
        ] {
            assert!(
                is_loopback_host_str(host),
                "expected {host:?} to be loopback"
            );
        }

        for host in [
            "",
            "example.com",
            "notlocalhost",
            "192.168.1.10",
            "[fd00::1]",
            "::ffff:192.168.1.10",
            "[::1",
            "::1]",
            "[[::1]]",
            "[localhost]",
            "[127.0.0.1]",
            "[::1].",
            "127.0.0.1.",
            "localhost..",
            ".localhost",
            "..localhost",
            "foo..localhost",
            "foo\n.localhost",
            "-bad.localhost",
            "bad-.localhost",
        ] {
            assert!(
                !is_loopback_host_str(host),
                "expected {host:?} not to be loopback"
            );
        }

        // RFC 1035 total DNS name length: 253 bytes allowed, 254 bytes rejected.
        let label = "a".repeat(60);
        let prefix_254 = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        let host_254 = format!("{prefix_254}.localhost");
        assert_eq!(host_254.len(), 254);
        assert!(!is_loopback_host_str(&host_254));
        let prefix_253 = format!("{label}.{label}.{label}.{}", "b".repeat(60));
        let host_253 = format!("{prefix_253}.localhost");
        assert_eq!(host_253.len(), 253);
        assert!(is_loopback_host_str(&host_253));
        assert!(is_loopback_host_str(&format!("{host_253}.")));
    }

    #[test]
    fn format_url_host_brackets_ipv6_only() {
        assert_eq!(format_url_host("::1"), "[::1]");
        assert_eq!(format_url_host("[::1]"), "[::1]");
        assert_eq!(format_url_host("fe80::1"), "[fe80::1]");
        assert_eq!(format_url_host("127.0.0.1"), "127.0.0.1");
        assert_eq!(format_url_host("localhost"), "localhost");
    }

    #[test]
    fn restricted_ip_blocks_metadata_cgnat_ula_broadcast_and_loopback() {
        for allowed in [
            "93.184.216.34",
            "192.168.1.25",
            "100.63.255.255",
            "100.128.0.0",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_restricted_ip(ip, false),
                "expected {allowed} to be allowed"
            );
        }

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
            "ff02::1",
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
        assert!(!is_restricted_ip("::1".parse().unwrap(), true));
        assert!(!is_restricted_ip("::ffff:127.0.0.1".parse().unwrap(), true));
        assert!(is_restricted_ip("fd00:ec2::254".parse().unwrap(), true));
        assert!(is_restricted_ip("100.100.100.200".parse().unwrap(), true));
    }

    #[test]
    fn civil_from_days_handles_epoch_leap_days_and_pre_epoch() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(20_810), (2026, 12, 23));
    }
}

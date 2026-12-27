//! Zero-dependency IP classification, loopback checks, URL host and query,
//! connection eviction, and calendar date helpers shared across vibecast crates.

#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `true` when `ip` targets an unspecified, `0.0.0.0/8` "this"
/// network, broadcast (`255.255.255.255`), link-local/metadata
/// (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`, including Alibaba
/// metadata `100.100.100.200`), IPv6 Unique Local (`fc00::/7`, including AWS
/// IMDSv2 IPv6 `fd00:ec2::254`), multicast, or (unless `allow_loopback`)
/// loopback destination. Unwraps the IPv4 address in an IPv4-mapped
/// (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`) IPv6 address
/// and checks it against the IPv4 rules.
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
            if let Some(embedded) = embedded_ipv4(v6) {
                return is_restricted_ip(IpAddr::V4(embedded), allow_loopback);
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

/// The IPv4 address that a gateway or the OS delivers packets for `v6` to.
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let bytes = v6.octets();
    let ipv4_at = |i: usize| Ipv4Addr::new(bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]);
    match v6.segments() {
        // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48).
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] | [0x64, 0xff9b, 1, ..] => Some(ipv4_at(12)),
        // 6to4 (2002::/16).
        [0x2002, ..] => Some(ipv4_at(2)),
        // Teredo (2001:0000::/32): client IPv4 is bitwise-inverted in the last 4 bytes.
        [0x2001, 0, ..] => Some(Ipv4Addr::new(
            !bytes[12], !bytes[13], !bytes[14], !bytes[15],
        )),
        // IPv4-translated (::ffff:0:0:0/96).
        [0, 0, 0, 0, 0xffff, 0, _, _] => Some(ipv4_at(12)),
        _ => v6.to_ipv4_mapped(),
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

/// Trim whitespace, then every leading `[` and trailing `]`, paired or not.
#[must_use]
pub fn strip_host_brackets(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// Resolve a bind or bridge host literal to the loopback host a local client should
/// connect to for a secure context, or `None` if it is empty or not wildcard/loopback.
///
/// Maps unbracketed `"::"` to `"::1"` and `"0.0.0.0"` to `"127.0.0.1"`, strips brackets
/// from IPv6 loopback (`"[::1]"`), and normalizes IPv4-mapped loopback
/// (`"::ffff:127.0.0.1"` / `"[::ffff:127.0.0.1]"`) to its IPv4 form.
#[must_use]
pub fn resolve_loopback_host(host: &str) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_wildcard_host_str(trimmed) {
        return Some(if trimmed == "::" {
            "::1".to_string()
        } else {
            "127.0.0.1".to_string()
        });
    }
    if is_loopback_host_str(trimmed) {
        let bare = strip_host_brackets(trimmed);
        if let Some(v4) = bare
            .parse::<Ipv6Addr>()
            .ok()
            .and_then(|v6| v6.to_ipv4_mapped())
        {
            return Some(v4.to_string());
        }
        return Some(bare.to_string());
    }
    None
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

/// Return `"dash"` or `"hls"` when `content_type` or `path` identifies an
/// adaptive manifest, matching the proxy's classification rules.
#[must_use]
pub fn infer_manifest_token(content_type: Option<&str>, path: &str) -> Option<&'static str> {
    let lowered_content_type = content_type.unwrap_or("").to_ascii_lowercase();
    let lowered_path = path.to_ascii_lowercase();

    if lowered_content_type.contains("dash") || lowered_path.ends_with(".mpd") {
        Some("dash")
    } else if lowered_content_type.contains("mpegurl") || lowered_path.ends_with(".m3u8") {
        Some("hls")
    } else {
        None
    }
}

/// Append the parameters of `query` that `url` does not already carry, so a URL
/// the CDN tokenized itself keeps its own token.
#[must_use]
pub fn with_missing_query(url: &str, query: &str) -> String {
    let (path, fragment) = url.split_at(url.find('#').unwrap_or(url.len()));
    let present = path.split_once('?').map_or("", |(_, present)| present);
    let name = |pair: &str| pair.split('=').next().unwrap_or(pair).to_owned();
    let present: Vec<String> = present.split('&').map(name).collect();
    let missing: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !present.contains(&name(pair)))
        .collect();
    if missing.is_empty() {
        return url.to_owned();
    }
    let separator = if path.contains('?') { '&' } else { '?' };
    format!("{path}{separator}{}{fragment}", missing.join("&"))
}

/// Format a host literal for interpolation into `http://{host}:{port}/...`
/// URLs, bracketing IPv6 addresses when unbracketed. An IPv6 zone id (`%eth0`) is
/// dropped: it names an interface of this host, and URLs cannot carry it.
#[must_use]
pub fn format_url_host(host: &str) -> String {
    let host = host.trim();
    let bare = strip_host_brackets(host);
    let address = bare
        .split_once('%')
        .map_or(bare, |(address, _zone)| address);
    if address.parse::<Ipv6Addr>().is_ok() {
        format!("[{address}]")
    } else {
        host.to_string()
    }
}

/// Connections a listener keeps open at once.
pub const MAX_CONNECTIONS: usize = 64;
/// Share of [`MAX_CONNECTIONS`] that one address may hold.
pub const MAX_CONNECTIONS_PER_IP: usize = 16;

/// An open connection, as [`admit`] sees it.
#[derive(Debug, Clone, Copy)]
pub struct OpenConnection {
    /// The peer's address.
    pub ip: IpAddr,
    /// Whether the peer has completed its handshake.
    pub established: bool,
}

/// What a listener does with a new connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Take it.
    Accept,
    /// Close it: its address already holds its share.
    Refuse,
    /// Take it, and close the open connection with this index to make room.
    Replace(usize),
}

/// Decide about a new connection from `ip`, given the `open` ones, oldest first.
///
/// When every slot is taken, a connection of the address that holds the most makes
/// room, so a host with several addresses cannot lock other peers out. Among equals,
/// one without a handshake goes first, then the oldest.
#[must_use]
pub fn admit(open: &[OpenConnection], ip: IpAddr) -> Admission {
    let held = |ip| open.iter().filter(|other| other.ip == ip).count();
    if held(ip) >= MAX_CONNECTIONS_PER_IP {
        return Admission::Refuse;
    }
    if open.len() < MAX_CONNECTIONS {
        return Admission::Accept;
    }
    let victim = (0..open.len())
        .max_by_key(|&i| (held(open[i].ip), !open[i].established, Reverse(i)))
        .unwrap_or_default();
    Admission::Replace(victim)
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

/// Constant-time byte-slice comparison for shared bearer/control tokens.
///
/// Uses `core::hint::black_box` barriers to discourage branch short-circuiting.
/// Callers protecting high-value cryptographic/signing endpoints should prefer
/// `aws_lc_rs::constant_time::verify_slices_are_equal` directly.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_host_brackets_trims_whitespace_and_brackets() {
        assert_eq!(strip_host_brackets("[::1]"), "::1");
        assert_eq!(strip_host_brackets("  [::1]  "), "::1");
        assert_eq!(strip_host_brackets("127.0.0.1"), "127.0.0.1");
        assert_eq!(strip_host_brackets("[[::1]]"), "::1");
    }

    #[test]
    fn a_query_goes_before_a_fragment_and_after_an_existing_query() {
        assert_eq!(
            with_missing_query("https://c/m.mpd#t=1", "a=b"),
            "https://c/m.mpd?a=b#t=1"
        );
        assert_eq!(
            with_missing_query("https://c/m.mpd?x=1", "a=b"),
            "https://c/m.mpd?x=1&a=b"
        );
    }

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
        assert_eq!(format_url_host("fe80::1%eth0"), "[fe80::1]");
        assert_eq!(format_url_host(" 192.168.1.10 "), "192.168.1.10");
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
        for embedded in [
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:7f00:1",
            // Teredo for 127.0.0.1 (~127.0.0.1 = 80.ff.ff.fe).
            "2001:0:4136:e378:8000:63bf:80ff:fffe",
        ] {
            assert!(
                is_restricted_ip(embedded.parse().unwrap(), false),
                "expected {embedded} to be restricted"
            );
        }
        for embedded in [
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "::ffff:0:a9fe:a9fe",
            // Teredo for 169.254.169.254 (~169.254.169.254 = 56.01.56.01).
            "2001:0:4136:e378:8000:63bf:5601:5601",
        ] {
            assert!(
                is_restricted_ip(embedded.parse().unwrap(), true),
                "expected {embedded} to be restricted even with allow_loopback"
            );
        }
        assert!(!is_restricted_ip("64:ff9b::808:808".parse().unwrap(), true));
        assert!(is_restricted_ip("fd00:ec2::254".parse().unwrap(), true));
        assert!(is_restricted_ip("100.100.100.200".parse().unwrap(), true));
    }

    #[test]
    fn a_full_listener_replaces_a_connection_of_the_largest_holder() {
        let [a, b, new]: [IpAddr; 3] =
            ["10.0.0.1", "10.0.0.2", "10.0.0.3"].map(|ip| ip.parse().unwrap());
        let peer = |ip, established| OpenConnection { ip, established };
        // `a` holds as many as `b`, and each of the others holds one.
        let mut open = vec![peer(a, true), peer(b, true), peer(b, false), peer(a, true)];
        assert_eq!(admit(&open, new), Admission::Accept);
        for i in 0..60 {
            open.push(peer(IpAddr::from([10, 0, 1, i]), false));
        }
        assert_eq!(admit(&open, new), Admission::Replace(2), "no handshake yet");
        open[2].established = true;
        assert_eq!(admit(&open, new), Admission::Replace(0), "the oldest");
        open[63].ip = b;
        assert_eq!(admit(&open, new), Admission::Replace(63), "`b` holds more");

        let share = vec![peer(a, true); MAX_CONNECTIONS_PER_IP];
        assert_eq!(admit(&share, a), Admission::Refuse);
        assert_eq!(admit(&share, b), Admission::Accept);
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

    #[test]
    fn constant_time_eq_compares_slices() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"short"));
    }

    #[test]
    fn resolve_loopback_host_normalizes_wildcards_brackets_and_mapped_ipv4() {
        assert_eq!(resolve_loopback_host(""), None);
        assert_eq!(resolve_loopback_host("   "), None);
        assert_eq!(
            resolve_loopback_host("0.0.0.0").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(resolve_loopback_host("::").as_deref(), Some("::1"));
        assert_eq!(resolve_loopback_host("[::]"), None);
        assert_eq!(resolve_loopback_host("[0.0.0.0]"), None);
        assert_eq!(resolve_loopback_host("[::1]").as_deref(), Some("::1"));
        assert_eq!(
            resolve_loopback_host("::ffff:127.0.0.1").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            resolve_loopback_host("[::ffff:127.0.0.2]").as_deref(),
            Some("127.0.0.2")
        );
        assert_eq!(
            resolve_loopback_host("localhost").as_deref(),
            Some("localhost")
        );
        assert_eq!(resolve_loopback_host("192.168.1.5"), None);
    }
}

//! HTTP header filtering for the playback proxy flows.
//!
//! The bridge applies both filters: it drops the headers of the player's own
//! connection from license, manifest and media requests before a handler gets them,
//! and relays only a few of the response headers a manifest handler returns.

use http::header::{HeaderMap, HeaderName};

/// Request headers the proxy strips before forwarding upstream: hop-by-hop, plus
/// `Host` and `Content-Length`.
pub const HOP_BY_HOP_REQUEST_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Request headers that describe the player's connection to the bridge, not the
/// upstream request: the proxy decodes the upstream body itself (so it must
/// offer only the encodings it supports), and browser cookies and passwords
/// belong to whatever else runs on the bridge's host. An app's own credentials
/// and `Origin` come from its route, not from the player. The upstream must not
/// learn the player's page or address. A range counts bytes of the body the
/// player got, which is not the upstream's when the proxy rewrote it.
const PLAYER_ONLY_REQUEST_HEADERS: &[&str] = &[
    "accept-encoding",
    "authorization",
    "cookie",
    "forwarded",
    "if-range",
    "origin",
    "range",
    "referer",
    "via",
    "x-real-ip",
];

/// Prefixes of more headers like [`PLAYER_ONLY_REQUEST_HEADERS`]: what a proxy in
/// front of the bridge says about the player, and what a browser says about its page.
const PLAYER_ONLY_REQUEST_PREFIXES: &[&str] = &["sec-", "x-forwarded-"];

/// The only upstream response headers the manifest proxy relays. A browser
/// applies response headers to the bridge's own origin, where an upstream must
/// not set cookies, clear storage, force HTTPS or ask for a password. Headers
/// that describe the upstream body are wrong for the rewritten one.
const RELAYED_RESPONSE_HEADERS: &[&str] = &["date", "retry-after"];

/// Drop the headers of the player's connection to the bridge from its request
/// before forwarding it upstream: hop-by-hop ones, `Host`, `Content-Length`,
/// `Accept-Encoding`, credentials, ranges, and those that tell who and where the
/// player is.
#[must_use]
pub fn filter_upstream_headers(headers: &HeaderMap) -> HeaderMap {
    let connection_tokens = connection_header_tokens(headers);
    retain(headers, |name| {
        !HOP_BY_HOP_REQUEST_HEADERS.contains(&name.as_str())
            && !PLAYER_ONLY_REQUEST_HEADERS.contains(&name.as_str())
            && !PLAYER_ONLY_REQUEST_PREFIXES
                .iter()
                .any(|prefix| name.as_str().starts_with(prefix))
            && !connection_tokens.contains(name)
    })
}

/// Keep only the upstream response headers the manifest proxy relays.
#[must_use]
pub fn filter_upstream_response_headers(headers: &HeaderMap) -> HeaderMap {
    retain(headers, |name| {
        RELAYED_RESPONSE_HEADERS.contains(&name.as_str())
    })
}

/// Extract the token list named by any `Connection` header.
#[must_use]
pub fn connection_header_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut tokens = Vec::new();
    for value in headers.get_all(http::header::CONNECTION) {
        let Ok(value) = value.to_str() else { continue };
        for token in value.split(',') {
            if let Ok(name) = HeaderName::try_from(token.trim()) {
                tokens.push(name);
            }
        }
    }
    tokens
}

fn retain(headers: &HeaderMap, keep: impl Fn(&HeaderName) -> bool) -> HeaderMap {
    headers
        .iter()
        .filter(|(name, _)| keep(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::HeaderValue;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                HeaderName::try_from(*name).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn drops_hop_by_hop_and_player_only_request_headers() {
        let headers = map(&[
            ("Host", "example.com"),
            ("Content-Length", "10"),
            ("Authorization", "Basic x"),
            ("X-Custom", "keep"),
            ("Accept-Encoding", "gzip, br, zstd"),
            ("Cookie", "other_service=session"),
            ("Cookie", "second=1"),
            ("Range", "bytes=100-"),
            ("If-Range", "\"etag\""),
        ]);
        let filtered = filter_upstream_headers(&headers);
        assert!(!filtered.contains_key("Accept-Encoding"));
        assert!(!filtered.contains_key("Cookie"));
        assert!(!filtered.contains_key("Range"));
        assert!(!filtered.contains_key("If-Range"));
        assert!(!filtered.contains_key("Host"));
        assert!(!filtered.contains_key("Content-Length"));
        assert!(!filtered.contains_key("Authorization"));
        assert_eq!(
            filtered.get("X-Custom").and_then(|v| v.to_str().ok()),
            Some("keep")
        );
    }

    #[test]
    fn the_upstream_does_not_learn_who_and_where_the_player_is() {
        let headers = map(&[
            ("Origin", "http://192.168.1.5:8010"),
            ("Referer", "http://192.168.1.5:8010/"),
            ("Forwarded", "for=192.168.1.9"),
            ("X-Forwarded-For", "192.168.1.9"),
            ("X-Real-IP", "192.168.1.9"),
            ("Via", "1.1 proxy.lan"),
            ("Sec-Fetch-Site", "same-origin"),
            ("SOAPAction", "AcquireLicense"),
            ("User-Agent", "Player/1"),
        ]);
        let filtered = filter_upstream_headers(&headers);
        let mut names: Vec<&str> = filtered.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["soapaction", "user-agent"]);
    }

    #[test]
    fn connection_named_tokens_are_dropped() {
        let headers = map(&[
            ("Connection", "keep-alive, X-Remove-Me"),
            ("X-Remove-Me", "1"),
            ("X-Preserved", "ok"),
        ]);
        let filtered = filter_upstream_headers(&headers);
        assert!(!filtered.contains_key("Connection"));
        assert!(!filtered.contains_key("X-Remove-Me"));
        assert_eq!(
            filtered.get("X-Preserved").and_then(|v| v.to_str().ok()),
            Some("ok")
        );
    }

    #[test]
    fn manifest_proxy_relays_no_header_that_acts_on_the_bridge_origin() {
        let headers = map(&[
            ("Clear-Site-Data", "\"storage\""),
            ("Strict-Transport-Security", "max-age=31536000"),
            ("WWW-Authenticate", "Basic"),
            ("Set-Cookie", "sid=123"),
            ("Content-Type", "text/html"),
            ("Content-Encoding", "gzip"),
            ("Content-Length", "999"),
            ("Content-Range", "bytes 0-9/10"),
            ("Transfer-Encoding", "chunked"),
            ("Date", "Tue, 01 Dec 2026 00:00:00 GMT"),
        ]);
        let filtered = filter_upstream_response_headers(&headers);
        let names: Vec<&str> = filtered.keys().map(HeaderName::as_str).collect();
        assert_eq!(names, ["date"]);
    }
}

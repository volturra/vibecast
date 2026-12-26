//! Shared SSRF-safe outbound HTTP request helpers, header sanitization, and
//! target-host validation.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue, ACCEPT_ENCODING, LOCATION, RANGE};
use vibecast_sdk::net::SsrfSafeResolver;
use vibecast_sdk::{format_url_host, validate_outbound_url, with_missing_query};

use crate::net::is_trusted_parsed_origin;

const MAX_REDIRECT_HOPS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Sent where the stream's own headers do not apply or have no `User-Agent`: some servers
/// refuse requests without one. SHOUTcast answers `Mozilla` with a web page, not the stream.
/// The receiver's `cast.user_agent` setting is for apps and does not reach this crate.
pub(crate) const USER_AGENT: &str = concat!("vibecast/", env!("CARGO_PKG_VERSION"));

/// Trim header names, and drop each header whose name is empty or contains a colon, or
/// whose name or value contains a control character.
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

/// Scheme, host and port of a URL.
pub type OriginKey = (String, Option<String>, Option<u16>);

/// Key of the origin that a stream's headers may go to. Stricter than
/// [`same_origin_url`](crate::same_origin_url), which takes an IPv4 address and its form
/// mapped to IPv6 for the same host.
#[must_use]
pub fn origin_key(u: &url::Url) -> OriginKey {
    (
        u.scheme().to_ascii_lowercase(),
        u.host_str().map(|s| s.to_ascii_lowercase()),
        u.port_or_known_default(),
    )
}

/// Add `headers` to `req`, silently dropping `Range` and any that
/// [`sanitize_http_headers`] or `reqwest` rejects. The caller sets its own `Range`, and
/// `reqwest` would send both.
pub fn apply_headers(
    mut req: reqwest::RequestBuilder,
    headers: &HashMap<String, String>,
) -> reqwest::RequestBuilder {
    for (k, v) in sanitize_http_headers(headers) {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            if name != RANGE {
                req = req.header(name, val);
            }
        }
    }
    req
}

/// SSRF-hardened HTTP client for [`send_validated_request`]. Reuse one instance so
/// requests to the same host share its connections.
///
/// It uses no system proxy, connects to a host name only at addresses that
/// `SsrfSafeResolver` accepts, and never follows a redirect itself. The host of a URL may
/// be an IP address, which no resolver sees: [`send_validated_request`] checks that.
#[derive(Debug, Clone)]
pub struct ValidatedHttpClient {
    public: reqwest::Client,
    loopback: reqwest::Client,
}

impl ValidatedHttpClient {
    /// Build a client. `read_timeout` bounds the wait for response headers and then
    /// for each body read, so it suits long-lived streams.
    pub fn new(read_timeout: Option<Duration>) -> Result<Self, reqwest::Error> {
        let build = |allow_loopback| {
            let mut builder = reqwest::Client::builder()
                .no_proxy()
                .user_agent(USER_AGENT)
                .dns_resolver(Arc::new(SsrfSafeResolver { allow_loopback }))
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(CONNECT_TIMEOUT);
            if let Some(limit) = read_timeout {
                builder = builder.read_timeout(limit);
            }
            builder.build()
        };
        Ok(Self {
            public: build(false)?,
            loopback: build(true)?,
        })
    }
}

/// Error returned by [`send_validated_request`].
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// The URL, the target of a redirect, or an address of its host is not permitted.
    #[error("{0}")]
    Refused(&'static str),
    /// Anything else that kept the response from arriving, a failed lookup and a timeout
    /// included.
    #[error("fetching URL failed: {0}")]
    Http(reqwest::Error),
    #[error("fetching URL timed out")]
    TimedOut,
    #[error("{0}")]
    BadRedirect(&'static str),
}

impl From<reqwest::Error> for FetchError {
    fn from(err: reqwest::Error) -> Self {
        if is_refused_address(&err) {
            Self::Refused("media URL resolves to a restricted IP address")
        } else {
            Self::Http(err.without_url())
        }
    }
}

/// Whether `SsrfSafeResolver` refused the addresses of the host.
pub(crate) fn is_refused_address(err: &reqwest::Error) -> bool {
    let mut cause = std::error::Error::source(err);
    while let Some(err) = cause {
        if err
            .downcast_ref::<std::io::Error>()
            .is_some_and(|err| err.kind() == std::io::ErrorKind::PermissionDenied)
        {
            return true;
        }
        cause = err.source();
    }
    false
}

/// Response returned by [`send_validated_request`] with the URL that produced it.
pub struct ValidatedHttpResponse {
    pub final_url: url::Url,
    pub response: reqwest::Response,
}

/// Parse `raw_url` and check that it may be fetched. An origin in `trusted_origins` always
/// may, unless `allow_loopback`: then they are ignored, because loopback is allowed anyway.
/// The addresses of a host name are not checked here.
pub(crate) fn check_url(
    raw_url: &str,
    allow_loopback: bool,
    trusted_origins: &[(String, u16)],
) -> Result<url::Url, &'static str> {
    let parsed = url::Url::parse(raw_url.trim()).map_err(|_| "invalid media URL")?;
    if !allow_loopback && is_trusted_parsed_origin(&parsed, trusted_origins) {
        return Ok(parsed);
    }
    validate_outbound_url(raw_url.trim(), allow_loopback)
}

type TrustedOrigins<'a> = &'a [(String, u16)];

/// Validate a redirect target against `active_trusted`, dropping trusted origins once
/// a hop leaves them so a later redirect cannot regain loopback privilege.
fn validate_redirect_target<'a>(
    next: &str,
    allow_loopback: bool,
    active_trusted: TrustedOrigins<'a>,
) -> Result<(url::Url, TrustedOrigins<'a>), FetchError> {
    let validated = check_url(next, allow_loopback, active_trusted).map_err(FetchError::Refused)?;
    let next_trusted = if is_trusted_parsed_origin(&validated, active_trusted) {
        active_trusted
    } else {
        &[]
    };
    Ok((validated, next_trusted))
}

/// Send a `GET` (or `HEAD` when `head_only`), following at most 5 redirects.
///
/// Every hop, redirect targets included, must pass `validate_outbound_url`, and its host
/// must resolve only to permitted addresses. An origin in `trusted_origins` skips
/// `validate_outbound_url` and allows loopback DNS resolution, unless `allow_loopback`
/// is already `true` (non-loopback restricted addresses are still checked by
/// `SsrfSafeResolver`): pass trusted origins only when `raw_url` itself is
/// trusted. `headers` go only to hops with the same origin as `raw_url`. `range_header` is
/// the `Range` of every hop; one among `headers` is dropped.
///
/// `timeout` bounds the whole exchange: all hops plus reading the body. `None`
/// leaves only the client's own timeouts. The final status may be any but a redirect.
#[allow(clippy::too_many_arguments)]
pub async fn send_validated_request(
    client: &ValidatedHttpClient,
    raw_url: &str,
    headers: &HashMap<String, String>,
    allow_loopback: bool,
    trusted_origins: &[(String, u16)],
    timeout: Option<Duration>,
    range_header: Option<&str>,
    head_only: bool,
) -> Result<ValidatedHttpResponse, FetchError> {
    let mut active_trusted = trusted_origins;
    let check = |candidate: &str, trusted: &[(String, u16)]| {
        check_url(candidate, allow_loopback, trusted).map_err(FetchError::Refused)
    };
    let deadline = timeout.map(|limit| tokio::time::Instant::now() + limit);
    let mut current = check(raw_url, active_trusted)?;
    let initial_origin = origin_key(&current);

    for _ in 0..=MAX_REDIRECT_HOPS {
        let http = if allow_loopback || is_trusted_parsed_origin(&current, active_trusted) {
            &client.loopback
        } else {
            &client.public
        };
        let mut req = if head_only {
            http.head(current.clone())
        } else {
            http.get(current.clone())
        };
        if origin_key(&current) == initial_origin {
            req = apply_headers(req, headers);
        }
        if let Some(val) = range_header.and_then(|r| HeaderValue::from_str(r).ok()) {
            // The range of a compressed reply would not fit its decompressed body.
            req = req.header(RANGE, val).header(ACCEPT_ENCODING, "identity");
        }
        if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(FetchError::TimedOut);
            }
            req = req.timeout(remaining);
        }
        let resp = req.send().await?;

        if !resp.status().is_redirection() {
            return Ok(ValidatedHttpResponse {
                final_url: current,
                response: resp,
            });
        }
        let Some(loc) = resp.headers().get(LOCATION) else {
            return Err(FetchError::BadRedirect("redirect missing Location header"));
        };
        // Some servers send UTF-8 unescaped, which `to_str` refuses.
        let loc = std::str::from_utf8(loc.as_bytes())
            .map_err(|_| FetchError::BadRedirect("invalid redirect URL"))?;
        let next = current
            .join(loc)
            .map_err(|_| FetchError::BadRedirect("invalid redirect URL"))?;
        let (next_validated, next_trusted) =
            validate_redirect_target(next.as_str(), allow_loopback, active_trusted)?;
        active_trusted = next_trusted;
        current = next_validated;
    }

    Err(FetchError::BadRedirect("too many HTTP redirects"))
}

/// Error returned by [`validate_target_host`].
#[derive(Debug, thiserror::Error)]
pub enum TargetHostError {
    #[error("invalid target host {0:?}")]
    Invalid(String),
    #[error("invalid IPv6 brackets in target host {0:?}")]
    Brackets(String),
    #[error("target host must not include a port: {0:?}")]
    Port(String),
    #[error("target host {host:?} rejected: {reason}")]
    Refused { host: String, reason: &'static str },
}

/// Validate a speaker host and return it trimmed. Rejects a leading `-`, whitespace,
/// control characters, URL delimiters, ports, and hosts `validate_outbound_url` refuses.
pub fn validate_target_host(host: &str) -> Result<String, TargetHostError> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '?' | '#' | '\\')
        })
    {
        return Err(TargetHostError::Invalid(host.to_string()));
    }
    let has_open = trimmed.starts_with('[');
    let has_close = trimmed.ends_with(']');
    if has_open != has_close {
        return Err(TargetHostError::Brackets(host.to_string()));
    }
    let bare = if has_open && has_close {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if bare.contains('[') || bare.contains(']') {
        return Err(TargetHostError::Brackets(host.to_string()));
    }
    if trimmed.contains(':') && bare.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(TargetHostError::Port(host.to_string()));
    }
    let formatted = format_url_host(trimmed);
    validate_outbound_url(&format!("http://{formatted}:1400"), false).map_err(|reason| {
        TargetHostError::Refused {
            host: host.to_string(),
            reason,
        }
    })?;
    Ok(trimmed.to_string())
}

/// Add the parameters that `url` lacks from `extra`, a query string with or without a leading
/// `?` or `&`.
#[must_use]
pub fn with_query(mut url: url::Url, extra: &str) -> url::Url {
    let extra = extra.trim().trim_start_matches('?').trim_start_matches('&');
    let present = url.query().filter(|query| !query.is_empty());
    let present = present.map(|query| format!("?{query}")).unwrap_or_default();
    let merged = with_missing_query(&present, extra);
    if merged != present {
        url.set_query(merged.strip_prefix('?'));
    }
    url
}

/// Parse `Content-Range: bytes <first>-<last>/<total>` into `(first, last, total)`,
/// where `total` is `None` only when the server sends `*`.
#[must_use]
pub fn parse_content_range(value: &str) -> Option<(u64, u64, Option<u64>)> {
    let parse_u64 = |raw: &str| -> Option<u64> {
        let raw = raw.trim();
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        raw.parse().ok()
    };
    let (range, total) = value.trim().strip_prefix("bytes ")?.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    let first = parse_u64(first)?;
    let last = parse_u64(last)?;
    if last < first {
        return None;
    }
    let total = match total.trim() {
        "*" => None,
        len => Some(parse_u64(len)?),
    };
    Some((first, last, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_keeps_its_own_value_of_a_query_parameter() {
        for (url, extra, expected) in [
            (
                "http://h/a?tok=own",
                "tok=new&x=1",
                "http://h/a?tok=own&x=1",
            ),
            ("http://h/a", "?tok=new", "http://h/a?tok=new"),
            ("http://h/a?", "tok=new", "http://h/a?tok=new"),
            ("http://h/a?b", " ", "http://h/a?b"),
        ] {
            let url = url::Url::parse(url).unwrap();
            assert_eq!(with_query(url, extra).as_str(), expected);
        }
    }

    #[tokio::test]
    async fn a_failed_lookup_is_not_a_refusal() {
        // The resolver refuses a label this long without asking a server.
        let unknown = format!("http://{}.example/a", "a".repeat(64));
        for (url, refused) in [(unknown.as_str(), false), ("http://localhost/a", true)] {
            let client = ValidatedHttpClient::new(None).unwrap();
            // `localhost` is refused by name, so ask the resolver of the client.
            let err: FetchError = client.public.get(url).send().await.unwrap_err().into();
            assert_eq!(matches!(err, FetchError::Refused(_)), refused, "{err}");
        }
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
                &ValidatedHttpClient::new(None).unwrap(),
                &url,
                &HashMap::new(),
                true,
                &[],
                Some(Duration::from_secs(5)),
                Some("bytes=0-"),
                head_only,
            )
            .await
            else {
                panic!("request to a closed port succeeded");
            };
            let text = format!("{err} {err:?}");
            assert!(!text.contains("SECRET123"), "error leaks the URL: {text}");
        }
    }

    /// Answer one request per entry of `responses` with that raw response, and
    /// return the raw requests.
    fn serve(responses: Vec<String>) -> (u16, tokio::task::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            for response in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                seen.push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
                sock.write_all(response.as_bytes()).await.unwrap();
            }
            seen
        });
        (port, task)
    }

    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    fn redirect(location: &str) -> String {
        format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    }

    async fn get(
        port: u16,
        headers: &HashMap<String, String>,
        timeout: Duration,
    ) -> Result<ValidatedHttpResponse, FetchError> {
        send_validated_request(
            &ValidatedHttpClient::new(None).unwrap(),
            &format!("http://127.0.0.1:{port}/start"),
            headers,
            true,
            &[],
            Some(timeout),
            None,
            false,
        )
        .await
    }

    #[tokio::test]
    async fn redirects_are_followed_and_credentials_stay_on_the_first_origin() {
        let (other_port, other) = serve(vec![OK.to_string()]);
        let (port, first) = serve(vec![
            redirect("/Für_Elise"),
            redirect(&format!("http://127.0.0.1:{other_port}/cdn")),
        ]);
        let headers = HashMap::from([("X-Auth".to_string(), "secret".to_string())]);
        let ok = get(port, &headers, Duration::from_secs(5)).await.unwrap();
        assert_eq!(ok.final_url.path(), "/cdn");
        assert_eq!(ok.response.text().await.unwrap(), "ok");
        for request in first.await.unwrap() {
            assert!(request.contains("x-auth: secret"), "{request}");
        }
        assert!(!other.await.unwrap()[0].contains("x-auth"));
    }

    #[tokio::test]
    async fn five_redirects_are_followed() {
        for (count, expected) in [(5, true), (6, false)] {
            let mut responses = vec![redirect("/next"); count];
            responses.push(OK.to_string());
            let (port, _server) = serve(responses);
            let result = get(port, &HashMap::new(), Duration::from_secs(5)).await;
            assert_eq!(result.is_ok(), expected, "{count}");
        }
    }

    #[tokio::test]
    async fn redirect_to_a_restricted_host_is_refused_by_policy() {
        let (port, _srv) = serve(vec![redirect("http://169.254.169.254/latest/meta-data/")]);
        let err = get(port, &HashMap::new(), Duration::from_secs(5))
            .await
            .err()
            .unwrap();
        assert!(matches!(err, FetchError::Refused(_)), "{err}");
    }

    #[tokio::test]
    async fn timeout_covers_all_redirect_hops() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = sock.write_all(redirect("/again").as_bytes()).await;
            }
        });
        // Without a common limit, this ends with "too many redirects".
        let err = get(port, &HashMap::new(), Duration::from_millis(450))
            .await
            .err()
            .unwrap();
        assert!(matches!(err, FetchError::Http(_)), "{err}");
        srv.abort();
    }

    #[tokio::test]
    async fn expired_redirect_deadline_returns_timed_out_without_sending_next_hop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let srv = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = sock.write_all(redirect("/next").as_bytes()).await;
            }
        });
        let err = get(port, &HashMap::new(), Duration::from_millis(80))
            .await
            .err()
            .unwrap();
        assert!(
            matches!(err, FetchError::Http(_) | FetchError::TimedOut),
            "{err}"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        srv.abort();
    }

    #[test]
    fn trusted_origins_are_dropped_after_leaving_them() {
        let trusted = [("127.0.0.1".to_string(), 8080)];
        let (hop1, remaining) =
            validate_redirect_target("https://example.com/bounce", false, &trusted).unwrap();
        assert_eq!(hop1.host_str(), Some("example.com"));
        assert!(remaining.is_empty());

        let err = validate_redirect_target("http://127.0.0.1:8080/back", false, remaining)
            .err()
            .unwrap();
        assert!(matches!(err, FetchError::Refused(_)), "{err}");
    }

    #[tokio::test]
    async fn requests_carry_a_user_agent_that_a_stream_can_replace_and_one_range() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/a", listener.local_addr().unwrap());
        let app = axum::Router::new().fallback(|headers: axum::http::HeaderMap| async move {
            assert_eq!(headers.get_all("range").iter().count(), 1);
            assert_eq!(headers["range"], "bytes=0-");
            assert_eq!(headers["accept-encoding"], "identity");
            headers["user-agent"].to_str().unwrap().to_owned()
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = ValidatedHttpClient::new(None).unwrap();
        let own = HashMap::from([
            ("User-Agent".to_string(), "own".to_string()),
            ("Range".to_string(), "bytes=7-".to_string()),
        ]);
        for (headers, expected) in [(HashMap::new(), USER_AGENT), (own, "own")] {
            let sent = send_validated_request(
                &client,
                &url,
                &headers,
                true,
                &[],
                None,
                Some("bytes=0-"),
                false,
            );
            let response = sent.await.unwrap().response;
            assert_eq!(response.text().await.unwrap(), expected);
        }
    }

    #[test]
    fn parse_content_range_rejects_malformed_and_plus_prefixed_values() {
        assert_eq!(
            parse_content_range("bytes 100-199/500"),
            Some((100, 199, Some(500)))
        );
        assert_eq!(parse_content_range("bytes 0-9/*"), Some((0, 9, None)));
        assert_eq!(parse_content_range("bytes 100-199/invalid"), None);
        assert_eq!(parse_content_range("bytes 200-100/500"), None);
        assert_eq!(parse_content_range("bytes +0-9/10"), None);
    }
}

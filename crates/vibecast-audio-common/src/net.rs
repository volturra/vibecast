//! Shared IP/origin normalization, routed local-address detection, and
//! bounded-concurrency / slowloris-hardened `axum::serve::Listener`.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

/// Normalize IPv4-mapped IPv6 addresses into canonical IPv4 form.
#[must_use]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

/// Constant-time byte-slice comparison for shared bearer/control tokens.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Trim whitespace and balanced or outer `[` / `]` brackets from a host string.
#[must_use]
pub fn strip_host_brackets(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// Parse an IP address from a host string, stripping outer brackets and any `%zone` suffix.
#[must_use]
pub fn parse_ip_ignoring_zone(host: &str) -> Option<IpAddr> {
    let bare = strip_host_brackets(host);
    let no_zone = bare.split('%').next().unwrap_or(bare);
    no_zone.parse::<IpAddr>().ok()
}

/// Compare two host strings with bracket stripping, canonical IPv4-mapped IPv6
/// normalization, and ASCII case-insensitive DNS matching.
#[must_use]
pub fn hosts_match_normalized(a: &str, b: &str) -> bool {
    let ab = strip_host_brackets(a);
    let bb = strip_host_brackets(b);
    match (ab.parse::<IpAddr>(), bb.parse::<IpAddr>()) {
        (Ok(ip_a), Ok(ip_b)) => normalize_ip(ip_a) == normalize_ip(ip_b),
        _ => ab.eq_ignore_ascii_case(bb),
    }
}

/// Compare two parsed URLs for identical scheme, canonicalized host, and port.
#[must_use]
pub fn same_origin_url(a: &url::Url, b: &url::Url) -> bool {
    let Some(ha) = a.host_str() else {
        return false;
    };
    let Some(hb) = b.host_str() else {
        return false;
    };
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.port_or_known_default() == b.port_or_known_default()
        && hosts_match_normalized(ha, hb)
}

/// Check whether `raw_url` targets an explicitly allowed local `http://` origin
/// `(host, port)` with no embedded credentials.
#[must_use]
pub fn is_trusted_origin(raw_url: &str, allowed_origins: &[(String, u16)]) -> bool {
    if allowed_origins.is_empty() {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    is_trusted_parsed_origin(&parsed, allowed_origins)
}

/// Variant of [`is_trusted_origin`] operating on an already-parsed [`url::Url`].
#[must_use]
pub fn is_trusted_parsed_origin(parsed: &url::Url, allowed_origins: &[(String, u16)]) -> bool {
    if allowed_origins.is_empty()
        || parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let port = parsed.port_or_known_default().unwrap_or(80);
    allowed_origins
        .iter()
        .any(|(ah, ap)| *ap == port && hosts_match_normalized(host, ah))
}

/// Async stream wrapper enforcing:
/// - a **non-resettable** `header_deadline` until the first response byte begins
///   to be written (defeating 1-byte trickle slowloris attacks);
/// - a **non-resettable** `max_lifetime` total connection ceiling; and
/// - a per-progress `idle_deadline` reset only when actual bytes are read/written.
///
/// It holds an [`OwnedSemaphorePermit`] for bounded open sockets.
pub struct GuardedStream {
    inner: TcpStream,
    idle_deadline: Pin<Box<Sleep>>,
    header_deadline: Pin<Box<Sleep>>,
    lifetime_deadline: Option<Pin<Box<Sleep>>>,
    idle_timeout: Duration,
    responded: bool,
    _permit: OwnedSemaphorePermit,
}

impl GuardedStream {
    fn new(
        inner: TcpStream,
        idle_timeout: Duration,
        header_timeout: Duration,
        max_lifetime: Option<Duration>,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        let now = Instant::now();
        Self {
            inner,
            idle_deadline: Box::pin(tokio::time::sleep_until(now + idle_timeout)),
            header_deadline: Box::pin(tokio::time::sleep_until(now + header_timeout)),
            lifetime_deadline: max_lifetime.map(|d| Box::pin(tokio::time::sleep_until(now + d))),
            idle_timeout,
            responded: false,
            _permit: permit,
        }
    }

    fn reset_idle_deadline(&mut self) {
        self.idle_deadline
            .as_mut()
            .reset(Instant::now() + self.idle_timeout);
    }

    fn check_deadlines(&mut self, cx: &mut Context<'_>) -> Option<std::io::Error> {
        if let Some(ref mut lifetime) = self.lifetime_deadline {
            if lifetime.as_mut().poll(cx).is_ready() {
                return Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HTTP connection max lifetime exceeded",
                ));
            }
        }
        if !self.responded && self.header_deadline.as_mut().poll(cx).is_ready() {
            return Some(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP request header read timeout",
            ));
        }
        if self.idle_deadline.as_mut().poll(cx).is_ready() {
            return Some(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP connection idle timeout",
            ));
        }
        None
    }
}

impl AsyncRead for GuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(err) = self.check_deadlines(cx) {
            return Poll::Ready(Err(err));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        match res {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.reset_idle_deadline();
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Some(err) = self.check_deadlines(cx) {
            return Poll::Ready(Err(err));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.responded = true;
                    self.reset_idle_deadline();
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                if let Some(err) = self.check_deadlines(cx) {
                    return Poll::Ready(Err(err));
                }
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// [`axum::serve::Listener`] wrapper bounding concurrent open sockets, enforcing
/// header/idle/lifetime timeouts, and optionally filtering source IPs on accept.
pub struct GuardedListener {
    listener: TcpListener,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    header_timeout: Duration,
    max_lifetime: Option<Duration>,
    allowed_peers: Option<Vec<IpAddr>>,
}

impl GuardedListener {
    /// Wrap a bound [`TcpListener`]. When `allowed_peers` is `Some`, sockets from
    /// any peer IP not in the normalized list are closed immediately.
    #[must_use]
    pub fn new(
        listener: TcpListener,
        max_connections: usize,
        idle_timeout: Duration,
        header_timeout: Duration,
        max_lifetime: Option<Duration>,
        allowed_peers: Option<Vec<IpAddr>>,
    ) -> Self {
        Self {
            listener,
            semaphore: Arc::new(Semaphore::new(max_connections.max(1))),
            idle_timeout,
            header_timeout,
            max_lifetime,
            allowed_peers: allowed_peers.map(|ps| ps.into_iter().map(normalize_ip).collect()),
        }
    }
}

impl axum::serve::Listener for GuardedListener {
    type Io = GuardedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok(permit) = self.semaphore.clone().acquire_owned().await else {
                std::future::pending::<()>().await;
                unreachable!()
            };
            match self.listener.accept().await {
                Ok((stream, addr)) => {
                    if let Some(ref expected) = self.allowed_peers {
                        let peer = normalize_ip(addr.ip());
                        if !expected.contains(&peer) {
                            drop(stream);
                            drop(permit);
                            continue;
                        }
                    }
                    let _ = stream.set_nodelay(true);
                    return (
                        GuardedStream::new(
                            stream,
                            self.idle_timeout,
                            self.header_timeout,
                            self.max_lifetime,
                            permit,
                        ),
                        addr,
                    );
                }
                Err(err) => {
                    drop(permit);
                    tracing::debug!(%err, "listener accept error; backing off briefly");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// Determine the local IP address routed toward `target_host` using a
/// connectionless UDP socket probe (no packets are transmitted).
pub fn local_address_for(target_host: &str) -> std::io::Result<IpAddr> {
    let trimmed = strip_host_brackets(target_host);
    if trimmed.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target_host must not be empty",
        ));
    }

    // Parse without zone for family/loopback check, keeping `%zone` intact for `connect`.
    if let Some(ip) = parse_ip_ignoring_zone(trimmed) {
        if ip.is_loopback() {
            return Ok(if ip.is_ipv6() {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            });
        }
        let bind_addr: SocketAddr = if ip.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind_addr)?;
        sock.connect((trimmed, 9))?;
        return Ok(sock.local_addr()?.ip());
    }

    if let Ok(sock4) = UdpSocket::bind("0.0.0.0:0") {
        if sock4.connect((trimmed, 9)).is_ok() {
            if let Ok(addr) = sock4.local_addr() {
                return Ok(addr.ip());
            }
        }
    }
    let sock6 = UdpSocket::bind("[::]:0")?;
    sock6.connect((trimmed, 9))?;
    Ok(sock6.local_addr()?.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::Router;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn guarded_listener_drops_trickle_slowloris_on_header_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let guarded = GuardedListener::new(
            listener,
            2,
            Duration::from_secs(5),
            Duration::from_millis(120),
            Some(Duration::from_secs(10)),
            None,
        );
        let srv = tokio::spawn(async move {
            let app = Router::new().route("/ok", get(|| async { "ok" }));
            let _ = axum::serve(guarded, app).await;
        });

        let mut slow = TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET /ok HTTP/1.1\r\n").await.unwrap();
        // Trickle 1 byte every 40ms — idle timeout (5s) would never fire,
        // but non-resettable header_deadline (120ms) closes the socket cleanly.
        tokio::time::sleep(Duration::from_millis(45)).await;
        let _ = slow.write_all(b"X").await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(1), slow.read(&mut buf))
            .await
            .expect("slowloris connection must close cleanly")
            .unwrap_or(0);
        assert_eq!(n, 0, "expected EOF after header timeout");
        srv.abort();
    }

    #[test]
    fn hosts_match_normalized_handles_ipv4_mapped_and_case() {
        assert!(hosts_match_normalized("::ffff:127.0.0.1", "127.0.0.1"));
        assert!(hosts_match_normalized("[::1]", "::1"));
        assert!(hosts_match_normalized("LocalHost", "localhost"));
        assert!(!hosts_match_normalized("127.0.0.1", "127.0.0.2"));
    }
}

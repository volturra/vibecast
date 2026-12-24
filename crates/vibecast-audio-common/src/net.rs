//! IP and origin normalization, routed local-address detection, and an
//! `axum::serve::Listener` that limits open connections and times out slow clients.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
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

/// Trim whitespace, then every leading `[` and trailing `]`, paired or not.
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

/// Same as [`is_trusted_origin`], for a parsed [`url::Url`].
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

/// The start of the HTTP/2 connection preface. No HTTP/1 method is named `PRI`.
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0";

/// Async stream wrapper enforcing:
/// - a **non-resettable** `header_deadline` until the first response byte begins
///   to be written;
/// - a **non-resettable** `max_lifetime` total connection ceiling; and
/// - an `idle_deadline`, reset by every byte written, by every byte read before the
///   first response, and by the first byte read after a write. A keep-alive client
///   therefore has to earn its next response within `idle_timeout` of its request;
///   trickling request bytes does not extend it.
///
/// While a write is blocked because the peer stopped reading, the idle deadline does
/// not apply: that is how a paused player looks. The kernel still drops a peer that
/// is gone.
///
/// HTTP/2 is refused: its peers can demand writes, such as ping replies, without
/// asking for anything, which would keep the idle deadline from ever expiring.
///
/// Dropping it frees its connection slot in the [`GuardedListener`].
pub struct GuardedStream {
    inner: TcpStream,
    idle_deadline: Pin<Box<Sleep>>,
    header_deadline: Pin<Box<Sleep>>,
    lifetime_deadline: Option<Pin<Box<Sleep>>>,
    idle_timeout: Duration,
    responded: bool,
    write_blocked: bool,
    /// Nothing was read since the last write, so what comes next is a new request.
    awaits_request: bool,
    /// How many bytes of [`HTTP2_PREFACE`] the connection began with; `None` once it
    /// is known to be something else.
    http2_prefix: Option<usize>,
    _permit: OwnedSemaphorePermit,
    _peer_slot: Option<PeerSlot>,
}

/// Open connections per peer address.
type PeerCounts = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// Counts one connection of a peer until it is dropped.
struct PeerSlot {
    counts: PeerCounts,
    peer: IpAddr,
}

impl PeerSlot {
    /// `None` if `peer` already has `max` connections.
    fn take(counts: &PeerCounts, peer: IpAddr, max: usize) -> Option<Self> {
        let mut map = counts.lock().unwrap();
        let open = map.entry(peer).or_insert(0);
        if *open >= max {
            return None;
        }
        *open += 1;
        Some(Self {
            counts: Arc::clone(counts),
            peer,
        })
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut map = self.counts.lock().unwrap();
        if let Some(open) = map.get_mut(&self.peer) {
            *open -= 1;
            if *open == 0 {
                map.remove(&self.peer);
            }
        }
    }
}

impl GuardedStream {
    fn new(
        inner: TcpStream,
        idle_timeout: Duration,
        header_timeout: Duration,
        max_lifetime: Option<Duration>,
        permit: OwnedSemaphorePermit,
        peer_slot: Option<PeerSlot>,
    ) -> Self {
        let now = Instant::now();
        Self {
            inner,
            idle_deadline: Box::pin(tokio::time::sleep_until(now + idle_timeout)),
            header_deadline: Box::pin(tokio::time::sleep_until(now + header_timeout)),
            lifetime_deadline: max_lifetime.map(|d| Box::pin(tokio::time::sleep_until(now + d))),
            idle_timeout,
            responded: false,
            write_blocked: false,
            awaits_request: false,
            http2_prefix: Some(0),
            _permit: permit,
            _peer_slot: peer_slot,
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
        if !self.write_blocked && self.idle_deadline.as_mut().poll(cx).is_ready() {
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
                let read = &buf.filled()[before..];
                if (!self.responded || self.awaits_request) && !read.is_empty() {
                    self.awaits_request = false;
                    self.reset_idle_deadline();
                }
                if let Some(seen) = self.http2_prefix {
                    let expected = &HTTP2_PREFACE[seen..];
                    let n = expected.len().min(read.len());
                    self.http2_prefix = (read[..n] == expected[..n]).then_some(seen + n);
                    if self.http2_prefix == Some(HTTP2_PREFACE.len()) {
                        buf.set_filled(before);
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "HTTP/2 is not supported",
                        )));
                    }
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
                self.write_blocked = false;
                if n > 0 {
                    self.responded = true;
                    self.awaits_request = true;
                    self.reset_idle_deadline();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Pending => {
                self.write_blocked = true;
                Poll::Pending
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
    max_per_peer: Option<usize>,
    peer_counts: PeerCounts,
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
            max_per_peer: None,
            peer_counts: PeerCounts::default(),
        }
    }

    /// Close further connections of a peer that has `max` open. Without a `max_lifetime`,
    /// nothing ends a connection whose peer stopped reading a response, so one peer could
    /// hold them all.
    #[must_use]
    pub fn with_max_per_peer(mut self, max: usize) -> Self {
        self.max_per_peer = Some(max);
        self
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
                    let peer = normalize_ip(addr.ip());
                    if let Some(ref expected) = self.allowed_peers {
                        if !expected.contains(&peer) {
                            drop(stream);
                            drop(permit);
                            continue;
                        }
                    }
                    let mut peer_slot = None;
                    if let Some(max) = self.max_per_peer {
                        peer_slot = PeerSlot::take(&self.peer_counts, peer, max);
                        if peer_slot.is_none() {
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
                            peer_slot,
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

/// Determine the local IP address routed toward `target_host` using a connectionless UDP
/// socket, which sends nothing. A host name, unlike an IP address, is looked up first, and
/// that blocks the thread.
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
        // This byte resets the idle deadline, but not the one for the header.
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

    async fn get_ok(address: SocketAddr) -> Option<TcpStream> {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let _ = stream
            .write_all(b"GET /ok HTTP/1.1\r\nhost: h\r\n\r\n")
            .await;
        let mut buf = [0u8; 1024];
        let read = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
        matches!(read, Ok(Ok(n)) if n > 0).then_some(stream)
    }

    #[tokio::test]
    async fn the_listener_limits_peers_connections_and_their_lifetime() {
        let serve = |peers: Option<Vec<IpAddr>>, lifetime| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let long = Duration::from_secs(30);
            let guarded = GuardedListener::new(listener, 1, long, long, lifetime, peers);
            let app = Router::new().route("/ok", get(|| async { "ok" }));
            tokio::spawn(async move { axum::serve(guarded, app).await });
            address
        };
        let other = vec!["192.0.2.1".parse().unwrap()];
        assert!(get_ok(serve(Some(other), None).await).await.is_none());

        let mapped = vec!["::ffff:127.0.0.1".parse().unwrap()];
        let address = serve(Some(mapped), None).await;
        let first = get_ok(address).await;
        assert!(first.is_some());
        assert!(get_ok(address).await.is_none(), "only one may be open");
        drop(first);
        assert!(get_ok(address).await.is_some());

        let lifetime = Some(Duration::from_millis(600));
        let mut stream = get_ok(serve(None, lifetime).await).await.unwrap();
        let mut buf = [0u8; 16];
        let end = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await;
        assert!(matches!(end.unwrap(), Ok(0) | Err(_)), "still open");
    }

    const BIG_BODY: usize = 32 * 1024 * 1024;

    async fn spawn_guarded(idle: Duration) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let guarded = GuardedListener::new(listener, 1, idle, Duration::from_secs(5), None, None);
        let app = Router::new()
            .route("/ok", get(|| async { "ok" }))
            .route("/big", get(|| async { vec![7u8; BIG_BODY] }));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(guarded, app).await;
        });
        (addr, srv)
    }

    #[tokio::test]
    async fn paused_reader_gets_the_rest_of_the_body_after_the_idle_timeout() {
        let (addr, srv) = spawn_guarded(Duration::from_millis(100)).await;
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut body = Vec::new();
        sock.read_to_end(&mut body).await.unwrap();
        assert!(body.len() > BIG_BODY, "body cut off at {}", body.len());
        srv.abort();
    }

    #[tokio::test]
    async fn a_peer_cannot_take_more_than_its_share_of_connections() {
        use axum::serve::Listener as _;
        use tokio::io::AsyncReadExt as _;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let limit = Duration::from_secs(5);
        let mut guarded =
            GuardedListener::new(listener, 3, limit, limit, None, None).with_max_per_peer(2);
        let mut clients = Vec::new();
        for _ in 0..3 {
            clients.push(TcpStream::connect(addr).await.unwrap());
        }
        let (first, _) = guarded.accept().await;
        let (_second, _) = guarded.accept().await;
        let third = tokio::time::timeout(Duration::from_millis(200), guarded.accept()).await;
        assert!(third.is_err());
        assert_eq!(clients[2].read(&mut [0; 1]).await.unwrap(), 0, "closed");

        drop(first);
        let _client = TcpStream::connect(addr).await.unwrap();
        let again = tokio::time::timeout(limit, guarded.accept()).await;
        assert!(again.is_ok());
    }

    #[tokio::test]
    async fn a_late_keep_alive_request_has_the_whole_idle_timeout_for_its_answer() {
        const IDLE: Duration = Duration::from_millis(1000);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let guarded = GuardedListener::new(listener, 1, IDLE, IDLE, None, None);
        let app = Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(IDLE * 6 / 10).await;
                "ok"
            }),
        );
        tokio::spawn(async move { axum::serve(guarded, app).await });
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1024];
        for _ in 0..2 {
            let request = b"GET /slow HTTP/1.1\r\nhost: h\r\n\r\n";
            sock.write_all(request).await.unwrap();
            assert!(sock.read(&mut buf).await.is_ok_and(|n| n > 0));
            tokio::time::sleep(IDLE * 6 / 10).await;
        }
    }

    #[tokio::test]
    async fn trickled_bytes_after_a_response_do_not_hold_the_connection() {
        let (addr, srv) = spawn_guarded(Duration::from_millis(200)).await;
        let sock = TcpStream::connect(addr).await.unwrap();
        let (mut read, mut write) = sock.into_split();
        write
            .write_all(b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\nGET /ok HTTP/1.1\r\nX: ")
            .await
            .unwrap();
        let trickle = tokio::spawn(async move {
            while write.write_all(b"a").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let mut seen = Vec::new();
        let closed =
            tokio::time::timeout(Duration::from_secs(3), read.read_to_end(&mut seen)).await;
        assert!(closed.is_ok(), "trickling client kept its connection");
        assert!(seen.starts_with(b"HTTP/1.1 200"));
        trickle.abort();
        srv.abort();
    }

    #[tokio::test]
    async fn http2_connections_are_refused() {
        use axum::serve::Listener as _;
        use tokio::io::AsyncReadExt as _;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let limit = Duration::from_secs(5);
        let mut guarded = GuardedListener::new(listener, 2, limit, limit, None, None);
        for (parts, accepted) in [
            (["PRI * HT", "TP/2.0\r\n\r\nSM\r\n\r\n"], false),
            (["PRI * HT", "TP/1.1\r\n\r\n"], true),
        ] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let (mut stream, _) = guarded.accept().await;
            let mut seen = Vec::new();
            client.write_all(parts[0].as_bytes()).await.unwrap();
            stream.read_buf(&mut seen).await.unwrap();
            client.write_all(parts[1].as_bytes()).await.unwrap();
            drop(client);
            assert_eq!(stream.read_to_end(&mut seen).await.is_ok(), accepted);
        }
    }

    #[test]
    fn hosts_match_normalized_handles_ipv4_mapped_and_case() {
        assert!(hosts_match_normalized("::ffff:127.0.0.1", "127.0.0.1"));
        assert!(hosts_match_normalized("[::1]", "::1"));
        assert!(hosts_match_normalized("LocalHost", "localhost"));
        assert!(!hosts_match_normalized("127.0.0.1", "127.0.0.2"));
    }
}

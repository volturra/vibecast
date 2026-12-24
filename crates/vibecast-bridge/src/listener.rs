//! TCP listener for the bridge server that bounds the connections it holds open.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, Sleep};

/// Open connections of all clients. The process also needs file descriptors for
/// its Cast receivers and upstream requests; common limits are 1024 on Linux and
/// 256 on macOS.
const MAX_CONNECTIONS: usize = 160;
/// Open connections of one client address, so that one address cannot take them all.
const MAX_CONNECTIONS_PER_PEER: usize = 64;
/// How long a connection may go without moving a byte in either direction. The
/// bridge pings `/player` sockets far more often. A request that waits this long
/// for its answer fails, and a player that stopped reading a media response for
/// this long has to request the rest.
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// How often the log may mention refused connections.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// How much of a limited resource each client address holds; see [`Slot`].
pub(crate) type PeerUsage = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// Unlike `GuardedListener` of `vibecast-audio-common`, which serves one known
/// renderer, it limits each client by itself and sets no deadline for the first
/// byte of an answer: a manifest may have to wait for a slow upstream.
pub(crate) struct BoundedListener {
    listener: TcpListener,
    open: PeerUsage,
    refusal_logged: Option<Instant>,
}

impl BoundedListener {
    pub(crate) fn new(listener: TcpListener) -> Self {
        Self {
            listener,
            open: PeerUsage::default(),
            refusal_logged: None,
        }
    }
}

impl axum::serve::Listener for BoundedListener {
    type Io = Connection<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // axum's own implementation, which also handles errors.
            let (stream, peer) = axum::serve::Listener::accept(&mut self.listener).await;
            // Over a limit, dropping the stream closes the connection.
            let slot = Slot::claim(
                &self.open,
                peer.ip(),
                1,
                MAX_CONNECTIONS_PER_PEER,
                MAX_CONNECTIONS,
            );
            if let Some(slot) = slot {
                // A process on this host closes its connections when it ends, so a
                // silent one is only paused.
                let same_host = stream.local_addr().is_ok_and(|a| a.ip() == peer.ip());
                let idle_timeout = (!same_host).then_some(IDLE_TIMEOUT);
                return (Connection::new(stream, slot, idle_timeout), peer);
            }
            if self
                .refusal_logged
                .is_none_or(|logged| logged.elapsed() >= REFUSAL_LOG_INTERVAL)
            {
                self.refusal_logged = Some(Instant::now());
                tracing::warn!(peer = %peer.ip(), "too many open connections; refusing more");
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// The address of the client that opened a connection.
#[derive(Clone, Copy)]
pub(crate) struct Peer(pub(crate) IpAddr);

impl Connected<IncomingStream<'_, BoundedListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, BoundedListener>) -> Self {
        Self(stream.remote_addr().ip())
    }
}

/// The address that limits count `peer` under. One IPv6 host can use any address of
/// its /64 network, so the devices of such a network count as one client.
pub(crate) fn counted_as(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX)).into(),
        v4 => v4,
    }
}

/// A client's share of a limited resource; dropping it gives the share back.
pub(crate) struct Slot {
    usage: PeerUsage,
    peer: IpAddr,
    amount: usize,
}

impl Slot {
    /// Take `amount` more for `peer`; `None` when that would exceed `max_of_peer`
    /// or, over all clients, `max`.
    pub(crate) fn claim(
        usage: &PeerUsage,
        peer: IpAddr,
        amount: usize,
        max_of_peer: usize,
        max: usize,
    ) -> Option<Self> {
        let peer = counted_as(peer);
        let mut amounts = usage.lock().unwrap();
        let of_peer = amounts.get(&peer).copied().unwrap_or(0);
        if of_peer + amount > max_of_peer || amounts.values().sum::<usize>() + amount > max {
            return None;
        }
        amounts.insert(peer, of_peer + amount);
        Some(Self {
            usage: usage.clone(),
            peer,
            amount,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut amounts = self.usage.lock().unwrap();
        if let Some(amount) = amounts.get_mut(&self.peer) {
            *amount -= self.amount;
            if *amount == 0 {
                amounts.remove(&self.peer);
            }
        }
    }
}

/// A client connection that fails after its idle timeout, if it has one, without
/// progress.
pub(crate) struct Connection<S> {
    stream: S,
    idle: Option<(Duration, Pin<Box<Sleep>>)>,
    _slot: Slot,
}

impl<S> Connection<S> {
    fn new(stream: S, slot: Slot, idle_timeout: Option<Duration>) -> Self {
        Self {
            stream,
            idle: idle_timeout.map(|timeout| (timeout, Box::pin(tokio::time::sleep(timeout)))),
            _slot: slot,
        }
    }

    /// Restart the idle time after progress, or fail a poll that waited too long.
    fn check<T>(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let Some((timeout, idle)) = &mut self.idle else {
            return polled;
        };
        if polled.is_ready() {
            idle.as_mut().reset(Instant::now() + *timeout);
            return polled;
        }
        idle.as_mut()
            .poll(cx)
            .map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Connection<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.check(cx, polled)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Connection<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.check(cx, polled)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.check(cx, polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn claim(open: &PeerUsage, peer: IpAddr) -> Option<Slot> {
        Slot::claim(open, peer, 1, MAX_CONNECTIONS_PER_PEER, MAX_CONNECTIONS)
    }

    #[tokio::test]
    async fn one_peer_cannot_hold_every_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let server = tokio::spawn(async move {
            let _ = axum::serve(BoundedListener::new(listener), app).await;
        });
        let answer = || async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
            let mut answer = String::new();
            // A refused connection may fail the write or the read.
            let _ = stream.write_all(request).await;
            let _ = stream.read_to_string(&mut answer).await;
            answer
        };

        let mut silent = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_PEER {
            silent.push(TcpStream::connect(address).await.unwrap());
        }
        assert_eq!(answer().await, "");

        drop(silent);
        let served = async {
            while !answer().await.ends_with("ok") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .expect("closed connections free their places");
        server.abort();
    }

    #[test]
    fn other_peers_connect_until_the_total_limit() {
        let open = PeerUsage::default();
        let mut slots = Vec::new();
        for host in 0..=u8::MAX {
            let peer = IpAddr::from(Ipv4Addr::new(192, 168, 1, host));
            while let Some(slot) = claim(&open, peer) {
                slots.push(slot);
            }
        }
        assert_eq!(slots.len(), MAX_CONNECTIONS);
        slots.retain(|slot| slot.peer != Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(slots.len(), MAX_CONNECTIONS - MAX_CONNECTIONS_PER_PEER);
        assert!(claim(&open, Ipv4Addr::new(192, 168, 1, 9).into()).is_some());
        drop(slots);
        assert!(open.lock().unwrap().is_empty());
    }

    #[test]
    fn a_host_with_many_ipv6_addresses_counts_once() {
        let open = PeerUsage::default();
        let from = |address: String| claim(&open, address.parse().unwrap());
        let slots: Vec<_> = (0..MAX_CONNECTIONS)
            .filter_map(|i| from(format!("2001:db8:0:1::{i:x}")))
            .collect();
        assert_eq!(slots.len(), MAX_CONNECTIONS_PER_PEER);
        assert!(from("2001:db8:0:2::1".into()).is_some());
        assert!(from("::ffff:192.168.1.10".into()).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_from_the_same_host_may_stay_silent() {
        let mut listener =
            BoundedListener::new(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let address = listener.listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).await.unwrap();
        let (mut connection, _) = axum::serve::Listener::accept(&mut listener).await;
        let silent = tokio::time::timeout(IDLE_TIMEOUT * 2, connection.read_u8()).await;
        assert!(silent.is_err(), "the bridge must keep the connection");
        client.write_all(b"a").await.unwrap();
        assert_eq!(connection.read_u8().await.unwrap(), b'a');
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_ends_only_after_a_silent_period() {
        let open = PeerUsage::default();
        let slot = claim(&open, Ipv4Addr::LOCALHOST.into()).unwrap();
        let (mut client, server) = tokio::io::duplex(8);
        let mut connection = Connection::new(server, slot, Some(IDLE_TIMEOUT));

        for _ in 0..3 {
            let late_write = async {
                tokio::time::sleep(IDLE_TIMEOUT * 2 / 3).await;
                client.write_all(b"a").await.unwrap();
            };
            let (read, ()) = tokio::join!(connection.read_u8(), late_write);
            assert_eq!(read.unwrap(), b'a');
        }
        let read = connection.read_u8().await.unwrap_err();
        assert_eq!(read.kind(), io::ErrorKind::TimedOut);
        // The client does not read, so the write stalls.
        let write = connection.write_all(&[0; 64]).await.unwrap_err();
        assert_eq!(write.kind(), io::ErrorKind::TimedOut);
    }
}

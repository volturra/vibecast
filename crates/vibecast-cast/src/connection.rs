//! Per-sender connection handling.
//!
//! Each connection runs a read loop plus a writer task fed by an mpsc channel
//! (the split-and-channel actor pattern), so the device hub can push messages to
//! a sender concurrently with the read loop. Device-auth and heartbeat are
//! answered locally; every other message is forwarded as a [`ServerEvent`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_util::codec::Framed;

use vibecast_proto::cast_channel::cast_message::ProtocolVersion;
use vibecast_proto::{CastCodec, CastMessage, DeviceAuthMessage, FramingError, MAX_MESSAGE_SIZE};
use vibecast_security::{
    answer_challenge, build_auth_error, parse_challenge, AuthErrorType, CertificateBundle,
};

use crate::error::CastError;
use crate::{message, namespace as ns};

/// Silence after which the receiver sends its own PING. Many senders PING more
/// often than this; the others must answer, as they do to a real device.
const IDLE_PING_AFTER: Duration = Duration::from_secs(10);
/// Silence after which the connection closes. Without it, peers that vanished
/// without a FIN would hold their connection slots forever.
const IDLE_CLOSE_AFTER: Duration = Duration::from_secs(30);
/// Longest one outbound message may take to reach the socket before the peer
/// counts as stalled and is disconnected.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes that may wait for one peer. A peer chooses the size of many replies, so
/// the number of messages alone would not limit the memory it can take.
pub const MAX_QUEUED_BYTES: usize = 8 * MAX_MESSAGE_SIZE;

/// An outbound message with its share of [`MAX_QUEUED_BYTES`].
type Queued = (CastMessage, OwnedSemaphorePermit);

/// The endpoint id of the receiver itself, as opposed to one of its app sessions.
pub const PLATFORM_RECEIVER_ID: &str = "receiver-0";
const PLATFORM_SENDER_ID: &str = "sender-0";

/// Boxed future returned by [`DeviceAuthSigner::sign`].
pub type DeviceAuthFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Vec<u8>, AuthErrorType>> + Send + 'a>,
>;

/// Optional dynamic device-authentication challenge signer.
pub trait DeviceAuthSigner: Send + Sync + std::fmt::Debug {
    /// Answer an encoded `DeviceAuthMessage` challenge for `peer_cert_der`.
    ///
    /// Returns the complete reply: an encoded `DeviceAuthMessage` with `response`
    /// (or `error`) set, sent to the peer verbatim. A bare signature is rejected
    /// and the peer gets an `INTERNAL_ERROR` reply instead.
    ///
    /// The peer's other messages wait for this, so it must end within a few seconds:
    /// nothing here limits its time.
    fn sign(&self, challenge_payload: Vec<u8>, peer_cert_der: Vec<u8>) -> DeviceAuthFuture<'_>;
}

/// Device-auth material captured for the lifetime of a connection.
#[derive(Clone, Debug)]
pub struct AuthMaterial {
    /// The active certificate bundle (device cert, intermediates, signatures).
    pub bundle: CertificateBundle,
    /// Server-level CRL override; when `None`, the bundle's own CRL is used.
    pub crl: Option<Vec<u8>>,
    /// Optional dynamic signer overriding static bundle signatures.
    pub signer: Option<Arc<dyn DeviceAuthSigner>>,
}

/// Result of a non-blocking [`ConnectionHandle::try_send_json`] attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendStatus {
    /// Message was queued for the writer task.
    Sent,
    /// The message exceeds the frame size limit and was dropped.
    TooLarge,
    /// The outbound queue is full, by messages or bytes (peer stalled or lagged).
    Full,
    /// The connection is already closed.
    Closed,
}

/// A cloneable handle for sending messages to one connected sender.
#[derive(Clone, Debug)]
pub struct ConnectionHandle {
    id: u64,
    peer: Arc<str>,
    tx: mpsc::Sender<Queued>,
    queue_bytes: Arc<Semaphore>,
    warned_oversized: Arc<AtomicBool>,
    warned_signer: Arc<AtomicBool>,
    close_tx: watch::Sender<bool>,
}

impl ConnectionHandle {
    /// Stable, unique connection id.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Best-effort peer address, for logging.
    #[must_use]
    pub fn peer(&self) -> &str {
        &self.peer
    }

    /// Send a pre-built message to this sender, waiting for room in its queue.
    pub async fn send(&self, message: CastMessage) -> Result<(), CastError> {
        let size = self.sendable_size(&message).ok_or(CastError::TooLarge)?;
        let bytes = Arc::clone(&self.queue_bytes)
            .acquire_many_owned(size)
            .await
            .map_err(|_| CastError::Closed)?;
        self.tx
            .send((message, bytes))
            .await
            .map_err(|_| CastError::Closed)
    }

    /// The size of `message`, or `None` if it is too large for a frame.
    fn sendable_size(&self, message: &CastMessage) -> Option<u32> {
        let size = message.encoded_len();
        if size <= MAX_MESSAGE_SIZE {
            return u32::try_from(size).ok();
        }
        // A peer can cause any number of these, so only the first one warns.
        if !self.warned_oversized.swap(true, Ordering::Relaxed) {
            tracing::warn!(peer = %self.peer, size, "dropping oversized outbound message");
        }
        None
    }

    /// Enqueue a JSON (STRING) message, given as its text, without waiting if the
    /// outbound queue is full.
    #[must_use]
    pub fn try_send_json(
        &self,
        source_id: &str,
        dest_id: &str,
        namespace: &str,
        json: &str,
    ) -> SendStatus {
        let permit = match self.tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(_)) => return SendStatus::Full,
            Err(mpsc::error::TrySendError::Closed(_)) => return SendStatus::Closed,
        };
        let message = message::build_string(source_id, dest_id, namespace, json.to_owned());
        let Some(size) = self.sendable_size(&message) else {
            return SendStatus::TooLarge;
        };
        let Ok(bytes) = Arc::clone(&self.queue_bytes).try_acquire_many_owned(size) else {
            return SendStatus::Full;
        };
        permit.send((message, bytes));
        SendStatus::Sent
    }

    /// Close this connection now. Messages still queued for the peer are dropped.
    pub fn disconnect(&self) {
        self.close_tx.send_replace(true);
    }

    /// Wait until the writer has written every queued message, or has ended.
    async fn flushed(&self) {
        let all = MAX_QUEUED_BYTES as u32;
        let _ = self.queue_bytes.acquire_many(all).await;
    }

    /// Send a BINARY message.
    pub async fn send_binary(
        &self,
        source_id: &str,
        dest_id: &str,
        namespace: &str,
        data: Vec<u8>,
    ) -> Result<(), CastError> {
        self.send(message::build_binary(source_id, dest_id, namespace, data))
            .await
    }
}

/// Lifecycle and message events emitted by connections to the server consumer.
#[derive(Debug)]
pub enum ServerEvent {
    /// A sender connected (after TLS handshake).
    Connected(ConnectionHandle),
    /// A non-local message was received from a sender.
    Message {
        /// Handle to reply to the originating sender.
        handle: ConnectionHandle,
        /// The received message.
        message: CastMessage,
    },
    /// A sender disconnected.
    Disconnected {
        /// The connection id that closed.
        id: u64,
        /// The peer address that closed.
        peer: Arc<str>,
    },
}

/// Aborts the wrapped task when dropped, so the writer never outlives the reader.
struct AbortGuard(tokio::task::JoinHandle<()>);

impl Drop for AbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Run one connection to completion over `stream`.
///
/// Returns when the peer disconnects, stays silent for 30 seconds, takes more than
/// 10 seconds to accept a message or sends an invalid frame, and after
/// [`ConnectionHandle::disconnect`]. Once nobody receives `events` any more, it
/// writes what is queued and returns.
///
/// Emits [`ServerEvent::Connected`] on entry and [`ServerEvent::Disconnected`] on
/// return. A caller that drops this future instead must report the end itself.
pub async fn run_connection<S>(
    stream: S,
    id: u64,
    peer: Arc<str>,
    auth: Arc<AuthMaterial>,
    events: mpsc::Sender<ServerEvent>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_connection_inner(stream, id, peer, auth, events, None).await;
}

pub(crate) async fn run_connection_inner<S>(
    stream: S,
    id: u64,
    peer: Arc<str>,
    auth: Arc<AuthMaterial>,
    events: mpsc::Sender<ServerEvent>,
    announced: Option<&AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut reader) = Framed::new(stream, CastCodec).split();
    let (tx, mut rx) = mpsc::channel::<Queued>(64);
    let (close_tx, mut close_rx) = watch::channel(false);
    let handle = ConnectionHandle {
        id,
        peer: Arc::clone(&peer),
        tx,
        queue_bytes: Arc::new(Semaphore::new(MAX_QUEUED_BYTES)),
        warned_oversized: Arc::default(),
        warned_signer: Arc::default(),
        close_tx: close_tx.clone(),
    };

    // Writer task: drains outbound messages onto the wire. Aborted on drop.
    let writer_peer = Arc::clone(&peer);
    let _writer = AbortGuard(tokio::spawn(async move {
        while let Some((message, _bytes)) = rx.recv().await {
            match tokio::time::timeout(WRITE_TIMEOUT, sink.send(message)).await {
                Ok(Ok(())) => {}
                // The read loop sees the dead transport itself.
                Ok(Err(error)) => {
                    tracing::debug!(peer = %writer_peer, %error, "write failed");
                    break;
                }
                Err(_) => {
                    tracing::warn!(peer = %writer_peer, "peer stopped reading, closing");
                    close_tx.send_replace(true);
                    break;
                }
            }
        }
    }));

    tracing::info!(peer = %peer, "connection opened");
    if events
        .send(ServerEvent::Connected(handle.clone()))
        .await
        .is_err()
    {
        return;
    }
    if let Some(announced) = announced {
        announced.store(true, Ordering::Release);
    }

    let mut last_received = Instant::now();
    let mut pinged = false;
    let mut flush = false;
    loop {
        let idle_limit = if pinged {
            IDLE_CLOSE_AFTER
        } else {
            IDLE_PING_AFTER
        };
        let next = tokio::select! {
            biased;
            _ = close_rx.wait_for(|closed| *closed) => {
                tracing::debug!(peer = %peer, "connection closed by receiver");
                break;
            }
            () = events.closed() => {
                flush = true;
                break;
            }
            next = reader.next() => next,
            () = tokio::time::sleep_until(last_received + idle_limit) => {
                if pinged {
                    tracing::info!(peer = %peer, "peer went silent, closing");
                    break;
                }
                pinged = true;
                // A full queue means a write is in progress, under its own deadline.
                let _ = handle.try_send_json(
                    PLATFORM_RECEIVER_ID,
                    PLATFORM_SENDER_ID,
                    ns::HEARTBEAT,
                    r#"{"type":"PING"}"#,
                );
                continue;
            }
        };
        match next {
            Some(Ok(message)) => {
                let keep_going = tokio::select! {
                    biased;
                    _ = close_rx.wait_for(|closed| *closed) => {
                        tracing::debug!(peer = %peer, "connection closed by receiver");
                        break;
                    }
                    keep_going = dispatch(message, &auth, &handle, &events) => keep_going,
                };
                if !keep_going {
                    flush = true;
                    break;
                }
                last_received = Instant::now();
                pinged = false;
            }
            Some(Err(FramingError::Io(_))) => break, // transport disconnect
            Some(Err(err)) => {
                tracing::warn!(peer = %peer, error = %err, "framing error, closing");
                break;
            }
            None => break, // clean EOF
        }
    }

    if flush {
        handle.flushed().await;
    }
    tracing::info!(peer = %peer, "connection closed");
    if events
        .send(ServerEvent::Disconnected { id, peer })
        .await
        .is_ok()
    {
        if let Some(announced) = announced {
            announced.store(false, Ordering::Release);
        }
    }
}

/// Route one message. Returns `false` if the connection should shut down, because
/// its writer or the consumer of `events` is gone.
///
/// A peer can repeat any message without limit, so what it causes here is logged
/// at debug level only.
async fn dispatch(
    message: CastMessage,
    auth: &AuthMaterial,
    handle: &ConnectionHandle,
    events: &mpsc::Sender<ServerEvent>,
) -> bool {
    if message.protocol_version != ProtocolVersion::Castv210 as i32 {
        tracing::debug!(
            peer = %handle.peer,
            version = message.protocol_version,
            "unexpected protocol version"
        );
    }

    match message.namespace.as_str() {
        ns::DEVICE_AUTH => {
            tracing::debug!(peer = %handle.peer, "device auth challenge");
            let raw = message.payload_binary.unwrap_or_default();
            let payload = if let Some(signer) = &auth.signer {
                match parse_challenge(&raw, true) {
                    Ok(_) => Some(
                        match signer.sign(raw, auth.bundle.peer_cert_der.clone()).await {
                            Ok(reply) if is_valid_auth_reply(&reply) => reply,
                            Ok(_) => {
                                // A peer can ask any number of times.
                                if !handle.warned_signer.swap(true, Ordering::Relaxed) {
                                    tracing::warn!(peer = %handle.peer, "external signer returned invalid DeviceAuthMessage");
                                }
                                build_auth_error(AuthErrorType::InternalError)
                            }
                            Err(err_type) => build_auth_error(err_type),
                        },
                    ),
                    Err(error) => error.map(build_auth_error),
                }
            } else {
                answer_challenge(&auth.bundle, &raw, auth.crl.as_deref())
            };
            let Some(payload) = payload else {
                tracing::debug!(peer = %handle.peer, "undecodable device auth challenge");
                return true;
            };
            let (source, dest) = (&message.destination_id, &message.source_id);
            let reply = |payload| handle.send_binary(source, dest, ns::DEVICE_AUTH, payload);
            let mut sent = reply(payload).await;
            if matches!(sent, Err(CastError::TooLarge)) {
                // An error tells the peer at once; without a reply it would wait.
                sent = reply(build_auth_error(AuthErrorType::InternalError)).await;
            }
            !matches!(sent, Err(CastError::Closed))
        }
        ns::HEARTBEAT => {
            if is_ping(&message) {
                let pong = message::build_string(
                    &message.destination_id,
                    &message.source_id,
                    ns::HEARTBEAT,
                    r#"{"type":"PONG"}"#.into(),
                );
                return !matches!(handle.send(pong).await, Err(CastError::Closed));
            }
            true
        }
        _ => {
            tracing::debug!(
                peer = %handle.peer,
                ns = %loggable(&message.namespace),
                src = %loggable(&message.source_id),
                dst = %loggable(&message.destination_id),
                r#type = %loggable(message_type(&message)),
                "message"
            );
            events
                .send(ServerEvent::Message {
                    handle: handle.clone(),
                    message,
                })
                .await
                .is_ok()
        }
    }
}

fn is_valid_auth_reply(reply: &[u8]) -> bool {
    if reply.is_empty() {
        return false;
    }
    matches!(
        DeviceAuthMessage::decode(reply),
        Ok(msg) if msg.response.is_some() || msg.error.is_some()
    )
}

fn is_ping(message: &CastMessage) -> bool {
    let payload = message.payload_utf8.as_deref().unwrap_or_default();
    serde_json::from_str::<serde_json::Value>(payload).is_ok_and(|json| json["type"] == "PING")
}

/// The first `"type":"..."` in a STRING payload, for logging only: the JSON is not
/// parsed. Payloads without one give a placeholder in angle brackets.
fn message_type(message: &CastMessage) -> &str {
    let Some(text) = message.payload_utf8.as_deref() else {
        return "<binary>";
    };
    let key = r#""type""#;
    let Some(start) = text.find(key) else {
        return "<no-type>";
    };
    let rest = &text[start + key.len()..];
    // Skip whitespace and a colon.
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(':').unwrap_or(rest).trim_start();
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    match rest.find('"') {
        Some(end) => &rest[..end],
        None => "<malformed>",
    }
}

/// A string from a peer in a form fit for the log: short, and on one line.
fn loggable(text: &str) -> String {
    text.chars()
        .take(100)
        .flat_map(char::escape_debug)
        .collect()
}

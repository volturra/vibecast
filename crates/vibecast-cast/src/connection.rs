//! Per-sender connection handling.
//!
//! Each connection runs a read loop plus a writer task fed by an mpsc channel
//! (the split-and-channel actor pattern), so the device hub can push messages to
//! a sender concurrently with the read loop. Device-auth and heartbeat are
//! answered locally; every other message is forwarded as a [`ServerEvent`].

use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio_util::codec::Framed;

use vibecast_proto::cast_channel::cast_message::{PayloadType, ProtocolVersion};
use vibecast_proto::{
    CastCodec, CastMessage, DeviceAuthMessage, FramingError, HashAlgorithm, SignatureAlgorithm,
};
use vibecast_security::{build_auth_error, build_auth_response, AuthErrorType, CertificateBundle};

use crate::error::CastError;
use crate::{message, namespace as ns};

/// Boxed future returned by [`DeviceAuthSigner::sign`].
pub type DeviceAuthFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Vec<u8>, AuthErrorType>> + Send + 'a>,
>;

/// Optional dynamic device-authentication challenge signer.
pub trait DeviceAuthSigner: Send + Sync + std::fmt::Debug {
    /// Sign an encoded `DeviceAuthMessage` challenge for `peer_cert_der`.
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
    /// The outbound queue is full (peer stalled or lagged).
    Full,
    /// The connection is already closed.
    Closed,
    /// JSON serialization failed.
    SerializeFailed,
}

/// A cloneable handle for sending messages to one connected sender.
#[derive(Clone, Debug)]
pub struct ConnectionHandle {
    id: u64,
    peer: Arc<str>,
    tx: mpsc::Sender<CastMessage>,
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

    /// Send a pre-built message to this sender.
    pub async fn send(&self, message: CastMessage) -> Result<(), CastError> {
        self.tx.send(message).await.map_err(|_| CastError::Closed)
    }

    /// Send a JSON (STRING) message (compact, no whitespace).
    pub async fn send_json(
        &self,
        source_id: &str,
        dest_id: &str,
        namespace: &str,
        data: &serde_json::Value,
    ) -> Result<(), CastError> {
        let payload = serde_json::to_string(data)?;
        self.send(message::build_string(
            source_id, dest_id, namespace, payload,
        ))
        .await
    }

    /// Enqueue a JSON (STRING) message (compact, no whitespace) without waiting
    /// if the outbound queue is full.
    ///
    /// Reserves channel capacity before serializing so a full or closed queue
    /// avoids allocation.
    #[must_use]
    pub fn try_send_json(
        &self,
        source_id: &str,
        dest_id: &str,
        namespace: &str,
        data: &serde_json::Value,
    ) -> SendStatus {
        let permit = match self.tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(_)) => return SendStatus::Full,
            Err(mpsc::error::TrySendError::Closed(_)) => return SendStatus::Closed,
        };
        let Ok(payload) = serde_json::to_string(data) else {
            return SendStatus::SerializeFailed;
        };
        permit.send(message::build_string(
            source_id, dest_id, namespace, payload,
        ));
        SendStatus::Sent
    }

    /// Request that this connection's read and write tasks close cleanly.
    pub fn disconnect(&self) {
        self.close_tx.send_replace(true);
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
/// Returns when the peer disconnects or a fatal framing error occurs. Emits
/// [`ServerEvent::Connected`] on entry and [`ServerEvent::Disconnected`] on exit.
pub async fn run_connection<S>(
    stream: S,
    id: u64,
    peer: Arc<str>,
    auth: Arc<AuthMaterial>,
    events: mpsc::Sender<ServerEvent>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut reader) = Framed::new(stream, CastCodec).split();
    let (tx, mut rx) = mpsc::channel::<CastMessage>(64);
    let (close_tx, mut close_rx) = watch::channel(false);
    let handle = ConnectionHandle {
        id,
        peer: Arc::clone(&peer),
        tx,
        close_tx,
    };

    // Writer task: drains outbound messages onto the wire. Aborted on drop.
    let _writer = AbortGuard(tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if sink.send(message).await.is_err() {
                break;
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

    loop {
        let next = tokio::select! {
            biased;
            _ = close_rx.wait_for(|closed| *closed) => {
                tracing::debug!(peer = %peer, "connection closed by receiver");
                break;
            }
            next = reader.next() => next,
        };
        match next {
            Some(Ok(message)) => {
                let keep_going = tokio::select! {
                    biased;
                    _ = close_rx.wait_for(|closed| *closed) => {
                        tracing::debug!(peer = %peer, "connection closed by receiver");
                        false
                    }
                    keep_going = dispatch(message, &auth, &handle, &events) => keep_going,
                };
                if !keep_going {
                    break;
                }
            }
            Some(Err(FramingError::Io(_))) => break, // transport disconnect
            Some(Err(err)) => {
                tracing::warn!(peer = %peer, error = %err, "framing error, closing");
                break;
            }
            None => break, // clean EOF
        }
    }

    tracing::info!(peer = %peer, "connection closed");
    let _ = events.send(ServerEvent::Disconnected { id, peer }).await;
}

/// Route one message. Returns `false` if the connection should shut down.
async fn dispatch(
    message: CastMessage,
    auth: &AuthMaterial,
    handle: &ConnectionHandle,
    events: &mpsc::Sender<ServerEvent>,
) -> bool {
    if message.protocol_version != ProtocolVersion::Castv210 as i32 {
        tracing::warn!(
            peer = %handle.peer,
            version = message.protocol_version,
            "unexpected protocol version"
        );
    }

    match message.namespace.as_str() {
        ns::DEVICE_AUTH => {
            tracing::debug!(peer = %handle.peer, "device auth challenge");
            let payload = if let Some(signer) = &auth.signer {
                match parse_challenge(&message, true) {
                    Ok(_) => {
                        let raw = message.payload_binary.unwrap_or_default();
                        match signer.sign(raw, auth.bundle.peer_cert_der.clone()).await {
                            Ok(reply) if is_valid_auth_reply(&reply) => reply,
                            Ok(_) => {
                                tracing::warn!(peer = %handle.peer, "external signer returned invalid DeviceAuthMessage");
                                build_auth_error(AuthErrorType::InternalError)
                            }
                            Err(err_type) => build_auth_error(err_type),
                        }
                    }
                    Err(Some(err_type)) => build_auth_error(err_type),
                    Err(None) => return true,
                }
            } else {
                let Some(payload) = device_auth_response(&message, auth) else {
                    return true;
                };
                payload
            };
            handle
                .send_binary(
                    &message.destination_id,
                    &message.source_id,
                    ns::DEVICE_AUTH,
                    payload,
                )
                .await
                .is_ok()
        }
        ns::HEARTBEAT => {
            if is_ping(&message) {
                let pong = serde_json::json!({ "type": "PONG" });
                return handle
                    .send_json(
                        &message.destination_id,
                        &message.source_id,
                        ns::HEARTBEAT,
                        &pong,
                    )
                    .await
                    .is_ok();
            }
            true
        }
        _ => {
            tracing::debug!(
                peer = %handle.peer,
                ns = %message.namespace,
                src = %message.source_id,
                dst = %message.destination_id,
                r#type = %message_type(&message),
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

/// Parse and validate a `DEVICE_AUTH` challenge payload.
///
/// Returns `Err(None)` if the payload cannot be decoded as protobuf or fails
/// `require_challenge`, or `Err(Some(err_type))` for unsupported algorithms.
fn parse_challenge(
    message: &CastMessage,
    require_challenge: bool,
) -> Result<HashAlgorithm, Option<AuthErrorType>> {
    let payload = message.payload_binary.as_deref().unwrap_or(&[]);
    if require_challenge && payload.is_empty() {
        tracing::warn!("rejecting empty device auth challenge");
        return Err(Some(AuthErrorType::InternalError));
    }
    let decoded = match DeviceAuthMessage::decode(payload) {
        Ok(decoded) => decoded,
        Err(_) => {
            tracing::warn!("failed to parse device auth challenge");
            return Err(None);
        }
    };

    // proto2 defaults: hash=SHA1, signature=RSASSA_PKCS1v15 when unset.
    let (requested_hash, requested_sig) = match &decoded.challenge {
        Some(inner) => (
            inner.hash_algorithm.unwrap_or(HashAlgorithm::Sha1 as i32),
            inner
                .signature_algorithm
                .unwrap_or(SignatureAlgorithm::RsassaPkcs1v15 as i32),
        ),
        None if require_challenge => {
            tracing::warn!("rejecting device auth message without challenge field");
            return Err(Some(AuthErrorType::InternalError));
        }
        None => (
            HashAlgorithm::Sha1 as i32,
            SignatureAlgorithm::RsassaPkcs1v15 as i32,
        ),
    };

    if requested_sig != SignatureAlgorithm::RsassaPkcs1v15 as i32 {
        return Err(Some(AuthErrorType::SignatureAlgorithmUnavailable));
    }

    HashAlgorithm::try_from(requested_hash)
        .map_err(|_| Some(AuthErrorType::SignatureAlgorithmUnavailable))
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

/// Build the deviceauth reply for a challenge, or `None` if it can't be parsed.
fn device_auth_response(message: &CastMessage, auth: &AuthMaterial) -> Option<Vec<u8>> {
    match parse_challenge(message, false) {
        Ok(hash) => Some(build_auth_response(&auth.bundle, hash, auth.crl.as_deref())),
        Err(Some(err_type)) => Some(build_auth_error(err_type)),
        Err(None) => None,
    }
}

fn is_ping(message: &CastMessage) -> bool {
    message.payload_type == PayloadType::String as i32
        && message
            .payload_utf8
            .as_deref()
            .is_some_and(|payload| payload.contains("\"PING\""))
}

/// Extract the JSON `"type"` field from a STRING payload, for concise logging.
/// Falls back to `"?"` for binary payloads or non-objects.
fn message_type(message: &CastMessage) -> String {
    let Some(text) = message.payload_utf8.as_deref() else {
        return "<binary>".to_string();
    };
    // Fast path: regex-free scan for `"type":"..."` / `"type": "..."`.
    let key = r#""type""#;
    let Some(start) = text.find(key) else {
        return "<no-type>".to_string();
    };
    let rest = &text[start + key.len()..];
    // Skip whitespace and a colon.
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(':').unwrap_or(rest).trim_start();
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    match rest.find('"') {
        Some(end) => rest[..end].to_string(),
        None => "<malformed>".to_string(),
    }
}

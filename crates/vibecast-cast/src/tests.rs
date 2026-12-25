//! Connection-logic tests over in-memory duplex streams, plus a real TLS roundtrip.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use tokio::sync::mpsc;
use tokio_util::codec::Framed;

use vibecast_proto::{
    AuthChallenge, CastCodec, DeviceAuthMessage, HashAlgorithm, SignatureAlgorithm,
};
use vibecast_security::{AuthErrorType, CertificateBundle};

use crate::{message, namespace as ns};
use crate::{
    AuthMaterial, CastServer, ConnectionHandle, DeviceAuthFuture, DeviceAuthSigner, ServerEvent,
};

fn dummy_bundle() -> CertificateBundle {
    CertificateBundle {
        peer_cert_pem: Vec::new(),
        peer_key_pem: Vec::new(),
        peer_cert_der: vec![1, 2, 3],
        device_cert_der: vec![10, 11, 12],
        intermediate_certs_der: vec![vec![20, 21]],
        signature_sha1: vec![0xA1; 4],
        signature_sha256: vec![0xA2; 4],
        not_valid_before: 0,
        not_valid_after: i64::MAX,
        crl: None,
    }
}

fn dummy_auth() -> AuthMaterial {
    AuthMaterial {
        bundle: dummy_bundle(),
        crl: None,
        signer: None,
    }
}

type DuplexClient = Framed<tokio::io::DuplexStream, CastCodec>;

/// Spawn a connection over a duplex pair; return the client framing, the event
/// receiver, and the connection handle from the Connected event.
async fn connect(
    auth: AuthMaterial,
) -> (DuplexClient, mpsc::Receiver<ServerEvent>, ConnectionHandle) {
    let (server_end, client_end) = tokio::io::duplex(64 * 1024);
    let (events_tx, mut events_rx) = mpsc::channel(16);
    tokio::spawn(crate::run_connection(
        server_end,
        1,
        Arc::from("test-peer"),
        Arc::new(auth),
        events_tx,
    ));
    let client = Framed::new(client_end, CastCodec);
    let handle = match events_rx.recv().await.unwrap() {
        ServerEvent::Connected(handle) => handle,
        other => panic!("expected Connected, got {other:?}"),
    };
    (client, events_rx, handle)
}

fn challenge(hash: HashAlgorithm, sig: SignatureAlgorithm) -> DeviceAuthMessage {
    DeviceAuthMessage {
        challenge: Some(AuthChallenge {
            signature_algorithm: Some(sig as i32),
            sender_nonce: None,
            hash_algorithm: Some(hash as i32),
        }),
        response: None,
        error: None,
    }
}

#[tokio::test]
async fn device_auth_challenge_returns_matching_static_signature() {
    let (mut client, _events, _handle) = connect(dummy_auth()).await;

    let payload =
        challenge(HashAlgorithm::Sha256, SignatureAlgorithm::RsassaPkcs1v15).encode_to_vec();
    client
        .send(message::build_binary(
            "sender-0",
            "receiver-0",
            ns::DEVICE_AUTH,
            payload,
        ))
        .await
        .unwrap();

    let reply = client.next().await.unwrap().unwrap();
    assert_eq!(reply.namespace, ns::DEVICE_AUTH);
    // Source/destination are swapped in the reply.
    assert_eq!(reply.source_id, "receiver-0");
    assert_eq!(reply.destination_id, "sender-0");

    let response = DeviceAuthMessage::decode(reply.payload_binary.as_deref().unwrap())
        .unwrap()
        .response
        .unwrap();
    assert_eq!(response.signature, vec![0xA2; 4]); // SHA-256 signature
    assert_eq!(response.client_auth_certificate, vec![10, 11, 12]);
    assert_eq!(response.hash_algorithm, Some(HashAlgorithm::Sha256 as i32));
}

#[tokio::test]
async fn unsupported_signature_algorithm_returns_auth_error() {
    let (mut client, _events, _handle) = connect(dummy_auth()).await;

    let payload = challenge(HashAlgorithm::Sha1, SignatureAlgorithm::RsassaPss).encode_to_vec();
    client
        .send(message::build_binary("s", "r", ns::DEVICE_AUTH, payload))
        .await
        .unwrap();

    let reply = client.next().await.unwrap().unwrap();
    let message = DeviceAuthMessage::decode(reply.payload_binary.as_deref().unwrap()).unwrap();
    assert!(message.response.is_none());
    assert_eq!(
        message.error.unwrap().error_type,
        AuthErrorType::SignatureAlgorithmUnavailable as i32
    );
}

#[tokio::test]
async fn heartbeat_ping_gets_pong() {
    let (mut client, _events, _handle) = connect(dummy_auth()).await;

    let ping = message::build_string(
        "sender-0",
        "receiver-0",
        ns::HEARTBEAT,
        r#"{"type":"PING"}"#.into(),
    );
    client.send(ping).await.unwrap();

    let reply = client.next().await.unwrap().unwrap();
    assert_eq!(reply.namespace, ns::HEARTBEAT);
    assert_eq!(reply.payload_utf8.as_deref(), Some(r#"{"type":"PONG"}"#));
    assert_eq!(reply.source_id, "receiver-0");
    assert_eq!(reply.destination_id, "sender-0");
}

#[tokio::test]
async fn only_the_type_field_makes_a_ping() {
    let (mut client, _events, handle) = connect(dummy_auth()).await;
    let other = r#"{"type":"PONG","reply":"PING"}"#;
    let other = message::build_string("sender-0", "receiver-0", ns::HEARTBEAT, other.into());
    client.send(other).await.unwrap();
    client
        .send(message::build_string(
            "s",
            "r",
            ns::HEARTBEAT,
            r#"{ "type" : "PING" }"#.into(),
        ))
        .await
        .unwrap();
    let reply = client.next().await.unwrap().unwrap();
    assert_eq!(reply.destination_id, "s", "the first message got no reply");
    drop(handle);
}

#[tokio::test]
async fn non_local_messages_are_forwarded_as_events() {
    let (mut client, mut events, _handle) = connect(dummy_auth()).await;

    let msg = message::build_string(
        "sender-0",
        "receiver-0",
        ns::RECEIVER,
        r#"{"type":"GET_STATUS"}"#.into(),
    );
    client.send(msg).await.unwrap();

    match events.recv().await.unwrap() {
        ServerEvent::Message { message, handle } => {
            assert_eq!(message.namespace, ns::RECEIVER);
            assert_eq!(handle.peer(), "test-peer");
        }
        other => panic!("expected Message, got {other:?}"),
    }
}

#[tokio::test]
async fn dropping_client_emits_disconnected() {
    let (client, mut events, _handle) = connect(dummy_auth()).await;
    drop(client);

    match events.recv().await.unwrap() {
        ServerEvent::Disconnected { id, peer } => {
            assert_eq!(id, 1);
            assert_eq!(&*peer, "test-peer");
        }
        other => panic!("expected Disconnected, got {other:?}"),
    }
}

#[tokio::test]
async fn disconnect_interrupts_dispatch_blocked_on_full_outbound_queue() {
    let (server_end, client_end) = tokio::io::duplex(256);
    let (events_tx, mut events_rx) = mpsc::channel(16);
    tokio::spawn(crate::run_connection(
        server_end,
        7,
        Arc::from("stalled-peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let handle = match events_rx.recv().await.unwrap() {
        ServerEvent::Connected(handle) => handle,
        other => panic!("expected Connected, got {other:?}"),
    };
    let mut client = Framed::new(client_end, CastCodec);

    // The client does not read, so the queue stays full once the writer stalls.
    let send = || handle.try_send_json("receiver-0", "sender-0", ns::RECEIVER, "{}");
    let fill = || async {
        while send() == crate::SendStatus::Sent || {
            tokio::task::yield_now().await;
            send() == crate::SendStatus::Sent
        } {}
    };
    fill().await;

    // Dispatch blocks on the PONG, so it never forwards the message after it.
    let messages = [
        (ns::HEARTBEAT, r#"{"type":"PING"}"#),
        (ns::RECEIVER, r#"{"type":"GET_STATUS"}"#),
    ];
    for (namespace, json) in messages {
        let message = message::build_string("sender-0", "receiver-0", namespace, json.into());
        client.send(message).await.unwrap();
    }
    let forwarded = tokio::time::timeout(Duration::from_millis(100), events_rx.recv()).await;
    assert!(
        forwarded.is_err(),
        "dispatch must be blocked: {forwarded:?}"
    );

    handle.disconnect();
    let event = tokio::time::timeout(std::time::Duration::from_secs(2), events_rx.recv())
        .await
        .expect("disconnect() must interrupt blocked dispatch()")
        .expect("events channel open");
    assert!(
        matches!(event, ServerEvent::Disconnected { id: 7, .. }),
        "expected Disconnected, got {event:?}"
    );
}

async fn next_event(events: &mut mpsc::Receiver<ServerEvent>) -> ServerEvent {
    tokio::time::timeout(Duration::from_secs(120), events.recv())
        .await
        .expect("event before the deadline")
        .expect("events channel open")
}

#[tokio::test(start_paused = true)]
async fn silent_peer_is_pinged_then_disconnected() {
    let (mut client, mut events, _handle) = connect(dummy_auth()).await;
    let start = tokio::time::Instant::now();

    let ping = client.next().await.unwrap().unwrap();
    assert_eq!(ping.namespace, ns::HEARTBEAT);
    assert_eq!(ping.payload_utf8.as_deref(), Some(r#"{"type":"PING"}"#));
    assert_eq!(start.elapsed().as_secs(), 10);

    assert!(matches!(
        next_event(&mut events).await,
        ServerEvent::Disconnected { id: 1, .. }
    ));
    assert_eq!(start.elapsed().as_secs(), 30);
    assert!(client.next().await.is_none(), "socket closed");
}

#[tokio::test(start_paused = true)]
async fn peer_that_only_answers_pings_stays_connected() {
    let (mut client, mut events, _handle) = connect(dummy_auth()).await;

    for _ in 0..10 {
        let ping = client.next().await.unwrap().unwrap();
        assert_eq!(ping.payload_utf8.as_deref(), Some(r#"{"type":"PING"}"#));
        client
            .send(message::build_string(
                &ping.destination_id,
                &ping.source_id,
                ns::HEARTBEAT,
                r#"{"type":"PONG"}"#.into(),
            ))
            .await
            .unwrap();
    }
    assert!(events.try_recv().is_err(), "still connected");
}

#[tokio::test(start_paused = true)]
async fn peer_that_stops_reading_is_disconnected_while_it_keeps_sending() {
    let (server_end, client_end) = tokio::io::duplex(256);
    let (events_tx, mut events) = mpsc::channel(16);
    tokio::spawn(crate::run_connection(
        server_end,
        3,
        Arc::from("stalled-peer"),
        Arc::new(dummy_auth()),
        events_tx,
    ));
    let ServerEvent::Connected(handle) = next_event(&mut events).await else {
        panic!("expected Connected");
    };
    let (mut sink, _unread) = Framed::new(client_end, CastCodec).split();
    let sender = tokio::spawn(async move {
        let pong = r#"{"type":"PONG"}"#;
        let pong = message::build_string("sender-0", "receiver-0", ns::HEARTBEAT, pong.into());
        while sink.send(pong.clone()).await.is_ok() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });

    let big = serde_json::json!({ "data": "x".repeat(512) });
    let _ = handle.try_send_json("receiver-0", "sender-0", ns::RECEIVER, &big.to_string());
    assert!(matches!(
        next_event(&mut events).await,
        ServerEvent::Disconnected { id: 3, .. }
    ));
    sender.abort();
}

#[tokio::test]
async fn oversized_outbound_message_is_dropped_without_closing() {
    let (mut client, _events, handle) = connect(dummy_auth()).await;

    let oversized = serde_json::json!({ "data": "x".repeat(vibecast_proto::MAX_MESSAGE_SIZE) });
    let small = serde_json::json!({ "type": "SMALL" });
    for (value, expected) in [
        (&oversized, crate::SendStatus::TooLarge),
        (&small, crate::SendStatus::Sent),
    ] {
        let json = value.to_string();
        let status = handle.try_send_json("receiver-0", "sender-0", ns::RECEIVER, &json);
        assert_eq!(status, expected);
    }

    let received = client.next().await.unwrap().unwrap();
    assert_eq!(
        received.payload_utf8.as_deref(),
        Some(r#"{"type":"SMALL"}"#)
    );
}

#[tokio::test(start_paused = true)]
async fn replies_waiting_for_a_peer_are_limited_in_bytes() {
    let (_client, _events, handle) = connect(dummy_auth()).await;
    let send = |len: usize| {
        let reply = serde_json::json!({ "data": "x".repeat(len) });
        handle.try_send_json("receiver-0", "sender-0", ns::RECEIVER, &reply.to_string())
    };

    // Messages that no frame can hold take no room in the queue.
    for _ in 0..100 {
        assert_eq!(
            send(vibecast_proto::MAX_MESSAGE_SIZE),
            crate::SendStatus::TooLarge
        );
    }
    // The client does not read, so what is sent stays queued.
    let large = (0..64)
        .take_while(|_| send(60 * 1024) == crate::SendStatus::Sent)
        .count();
    assert_eq!(large, 8, "about 512 KiB may wait");
    assert_eq!(send(10), crate::SendStatus::Sent, "small ones still fit");
}

#[tokio::test(start_paused = true)]
async fn bytes_of_written_replies_can_be_used_again() {
    let (mut client, _events, handle) = connect(dummy_auth()).await;
    let reply = serde_json::json!({ "data": "x".repeat(60 * 1024) });
    let reply = message::build_string("r", "s", ns::RECEIVER, reply.to_string());
    for _ in 0..32 {
        let sent = handle.send(reply.clone());
        let (sent, received) = tokio::join!(sent, client.next());
        sent.unwrap();
        received.unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_send_that_waits_for_room_ends_with_the_connection() {
    let (client, _events, handle) = connect(dummy_auth()).await;
    let large = message::build_string("r", "s", ns::RECEIVER, "x".repeat(60 * 1024));
    let filled = async { while handle.send(large.clone()).await.is_ok() {} };
    // The client does not read, so this waits until the connection closes.
    let close = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(client);
    };
    let both = async { tokio::join!(filled, close) };
    tokio::time::timeout(Duration::from_secs(5), both)
        .await
        .expect("the waiting send ends");
}

#[tokio::test(start_paused = true)]
async fn queued_messages_are_written_when_the_consumer_is_gone() {
    let (mut client, events, handle) = connect(dummy_auth()).await;
    let queued = message::build_string("r", "s", ns::RECEIVER, "x".repeat(60 * 1024));
    for _ in 0..8 {
        handle.send(queued.clone()).await.unwrap();
    }
    drop(events);
    let status = r#"{"type":"GET_STATUS"}"#;
    let message = message::build_string("s", "r", ns::RECEIVER, status.into());
    client.send(message).await.unwrap();

    let mut received = 0;
    while let Some(Ok(_)) = client.next().await {
        received += 1;
    }
    assert_eq!(received, 8);
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_ends_when_the_consumer_is_gone() {
    let (mut client, events, _handle) = connect(dummy_auth()).await;
    let start = tokio::time::Instant::now();
    drop(events);
    assert!(client.next().await.is_none());
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test]
async fn an_auth_reply_that_is_too_large_becomes_an_error() {
    let mut auth = dummy_auth();
    auth.crl = Some(vec![0; vibecast_proto::MAX_MESSAGE_SIZE]);
    let (mut client, _events, _handle) = connect(auth).await;
    let payload = challenge(HashAlgorithm::Sha256, SignatureAlgorithm::RsassaPkcs1v15);
    assert_eq!(
        auth_error(&mut client, payload.encode_to_vec()).await,
        INTERNAL_ERROR
    );
}

const INTERNAL_ERROR: Option<i32> = Some(AuthErrorType::InternalError as i32);

/// Send a challenge payload and return the error of the reply, if it has one.
async fn auth_error(
    client: &mut Framed<tokio::io::DuplexStream, CastCodec>,
    payload: Vec<u8>,
) -> Option<i32> {
    let challenge = message::build_binary("sender-0", "receiver-0", ns::DEVICE_AUTH, payload);
    client.send(challenge).await.unwrap();
    let reply = client.next().await.unwrap().unwrap();
    let reply = DeviceAuthMessage::decode(reply.payload_binary.as_deref().unwrap()).unwrap();
    reply.error.map(|error| error.error_type)
}

// --- TLS roundtrip --------------------------------------------------------

fn real_auth_material() -> (AuthMaterial, Vec<u8>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let certificate = params.self_signed(&key).unwrap();
    let signature_sha256 = vec![0xC2; 6];

    let bundle = CertificateBundle {
        peer_cert_pem: certificate.pem().into_bytes(),
        peer_key_pem: key.serialize_pem().into_bytes(),
        peer_cert_der: certificate.der().to_vec(),
        device_cert_der: vec![10, 11, 12],
        intermediate_certs_der: vec![vec![20, 21]],
        signature_sha1: vec![0xC1; 5],
        signature_sha256: signature_sha256.clone(),
        not_valid_before: 0,
        not_valid_after: i64::MAX,
        crl: None,
    };
    (
        AuthMaterial {
            bundle,
            crl: None,
            signer: None,
        },
        signature_sha256,
    )
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth()
}

#[tokio::test]
async fn tls_handshake_then_device_auth_roundtrip() {
    let (auth, expected_sig) = real_auth_material();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events_rx) = mpsc::channel(16);
    let server = Arc::new(CastServer::new(auth, events_tx).unwrap());
    let serve = {
        let server = server.clone();
        tokio::spawn(async move {
            server.serve(listener).await;
        })
    };

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config()));
    let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(server_name, stream).await.unwrap();
    let mut client = Framed::new(tls, CastCodec);

    assert!(matches!(
        events_rx.recv().await.unwrap(),
        ServerEvent::Connected(_)
    ));

    let payload =
        challenge(HashAlgorithm::Sha256, SignatureAlgorithm::RsassaPkcs1v15).encode_to_vec();
    client
        .send(message::build_binary(
            "sender-0",
            "receiver-0",
            ns::DEVICE_AUTH,
            payload,
        ))
        .await
        .unwrap();

    let reply = client.next().await.unwrap().unwrap();
    let response = DeviceAuthMessage::decode(reply.payload_binary.as_deref().unwrap())
        .unwrap()
        .response
        .unwrap();
    assert_eq!(response.signature, expected_sig);

    serve.abort();
}

#[tokio::test]
async fn cancelling_serve_closes_its_connections() {
    let (auth, _) = real_auth_material();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events_rx) = mpsc::channel(16);
    let server = CastServer::new(auth, events_tx).unwrap();
    let serve = tokio::spawn(async move { server.serve(listener).await });

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config()));
    let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(server_name, stream).await.unwrap();
    let mut client = Framed::new(tls, CastCodec);
    assert!(matches!(
        events_rx.recv().await.unwrap(),
        ServerEvent::Connected(_)
    ));

    serve.abort();
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), client.next())
        .await
        .expect("the connection closes with the server");
    assert!(!matches!(closed, Some(Ok(_))), "{closed:?}");
}

#[derive(Debug)]
struct FakeSigner {
    expected_cert: Vec<u8>,
    reply: Result<Vec<u8>, AuthErrorType>,
}

impl DeviceAuthSigner for FakeSigner {
    fn sign(&self, _challenge_payload: Vec<u8>, peer_cert_der: Vec<u8>) -> DeviceAuthFuture<'_> {
        let expected = self.expected_cert.clone();
        let reply = self.reply.clone();
        Box::pin(async move {
            assert_eq!(peer_cert_der, expected);
            reply
        })
    }
}

#[tokio::test]
async fn custom_signer_overrides_static_bundle_and_maps_errors() {
    let custom_reply = DeviceAuthMessage {
        challenge: None,
        response: Some(vibecast_proto::AuthResponse {
            signature: vec![0xDE, 0xAD],
            client_auth_certificate: vec![9, 9],
            intermediate_certificate: vec![],
            signature_algorithm: Some(SignatureAlgorithm::RsassaPkcs1v15 as i32),
            sender_nonce: Some(vec![1, 2, 3, 4]),
            hash_algorithm: Some(HashAlgorithm::Sha256 as i32),
            crl: None,
        }),
        error: None,
    }
    .encode_to_vec();

    let mut auth_ok = dummy_auth();
    auth_ok.signer = Some(Arc::new(FakeSigner {
        expected_cert: vec![1, 2, 3],
        reply: Ok(custom_reply),
    }));
    let (mut client, _events, _handle) = connect(auth_ok).await;
    let payload =
        challenge(HashAlgorithm::Sha256, SignatureAlgorithm::RsassaPkcs1v15).encode_to_vec();
    client
        .send(message::build_binary(
            "sender-0",
            "receiver-0",
            ns::DEVICE_AUTH,
            payload.clone(),
        ))
        .await
        .unwrap();

    let reply = client.next().await.unwrap().unwrap();
    let decoded = DeviceAuthMessage::decode(reply.payload_binary.as_deref().unwrap()).unwrap();
    let resp = decoded.response.unwrap();
    assert_eq!(resp.signature, vec![0xDE, 0xAD]);
    assert_eq!(resp.sender_nonce, Some(vec![1, 2, 3, 4]));

    let mut auth_err = dummy_auth();
    auth_err.signer = Some(Arc::new(FakeSigner {
        expected_cert: vec![1, 2, 3],
        reply: Err(AuthErrorType::InternalError),
    }));
    let (mut err_client, _events2, _handle2) = connect(auth_err).await;
    err_client
        .send(message::build_binary(
            "sender-0",
            "receiver-0",
            ns::DEVICE_AUTH,
            payload,
        ))
        .await
        .unwrap();
    let err_reply = err_client.next().await.unwrap().unwrap();
    let err_msg = DeviceAuthMessage::decode(err_reply.payload_binary.as_deref().unwrap()).unwrap();
    assert!(err_msg.response.is_none());
    assert_eq!(
        err_msg.error.unwrap().error_type,
        AuthErrorType::InternalError as i32
    );
}

#[tokio::test]
async fn an_external_signer_is_not_asked_without_a_challenge() {
    let mut auth = dummy_auth();
    auth.signer = Some(Arc::new(FakeSigner {
        expected_cert: vec![1, 2, 3],
        // Not an internal error, so that the replies tell who made them.
        reply: Err(AuthErrorType::SignatureAlgorithmUnavailable),
    }));
    let (mut client, _events, _handle) = connect(auth).await;
    let no_challenge = DeviceAuthMessage {
        challenge: None,
        response: None,
        error: Some(vibecast_proto::AuthError { error_type: 0 }),
    };
    for payload in [Vec::new(), no_challenge.encode_to_vec()] {
        assert_eq!(auth_error(&mut client, payload).await, INTERNAL_ERROR);
    }
}

#[tokio::test]
async fn an_invalid_signer_reply_becomes_an_error() {
    // A bare signature, which is not a `DeviceAuthMessage`, and one without content.
    for reply in [vec![0xDE; 256], Vec::new()] {
        let mut auth = dummy_auth();
        auth.signer = Some(Arc::new(FakeSigner {
            expected_cert: vec![1, 2, 3],
            reply: Ok(reply),
        }));
        let (mut client, _events, _handle) = connect(auth).await;
        let payload = challenge(HashAlgorithm::Sha256, SignatureAlgorithm::RsassaPkcs1v15);
        assert_eq!(
            auth_error(&mut client, payload.encode_to_vec()).await,
            INTERNAL_ERROR
        );
    }
}

#[tokio::test]
async fn cast_server_update_auth_swaps_tls_and_device_auth_atomically() {
    let (auth_a, sig_a) = real_auth_material();
    let (mut auth_b, _) = real_auth_material();
    let sig_b = vec![0xD2; 6];
    auth_b.bundle.signature_sha256 = sig_b.clone();
    let cert_a_der = auth_a.bundle.peer_cert_der.clone();
    let cert_b_der = auth_b.bundle.peer_cert_der.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events_rx) = mpsc::channel(16);
    let server = Arc::new(CastServer::new(auth_a, events_tx).unwrap());
    let serve = {
        let server = server.clone();
        tokio::spawn(async move {
            server.serve(listener).await;
        })
    };

    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config()));
    let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();

    // Connection A connects before rotation, rotates server to B mid-session, then verifies DeviceAuth still matches A.
    let stream_a = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls_a = connector
        .connect(server_name.clone(), stream_a)
        .await
        .unwrap();
    let peer_a = tls_a.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec();
    assert_eq!(peer_a, cert_a_der);
    let _ = events_rx.recv().await.unwrap();

    let tls_config = vibecast_security::server_config_for_bundle(&auth_b.bundle).unwrap();
    server.update_auth(Arc::new(tls_config), auth_b);

    let stream_b = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls_b = connector.connect(server_name, stream_b).await.unwrap();
    let peer_b = tls_b.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec();
    assert_eq!(peer_b, cert_b_der);
    let _ = events_rx.recv().await.unwrap();

    let mut client_a = Framed::new(tls_a, CastCodec);
    let payload =
        challenge(HashAlgorithm::Sha256, SignatureAlgorithm::RsassaPkcs1v15).encode_to_vec();
    client_a
        .send(message::build_binary(
            "sender-a",
            "receiver-0",
            ns::DEVICE_AUTH,
            payload.clone(),
        ))
        .await
        .unwrap();
    let reply_a = client_a.next().await.unwrap().unwrap();
    let resp_a = DeviceAuthMessage::decode(reply_a.payload_binary.as_deref().unwrap())
        .unwrap()
        .response
        .unwrap();
    assert_eq!(resp_a.signature, sig_a);

    let mut client_b = Framed::new(tls_b, CastCodec);
    client_b
        .send(message::build_binary(
            "sender-b",
            "receiver-0",
            ns::DEVICE_AUTH,
            payload,
        ))
        .await
        .unwrap();
    let reply_b = client_b.next().await.unwrap().unwrap();
    let resp_b = DeviceAuthMessage::decode(reply_b.payload_binary.as_deref().unwrap())
        .unwrap()
        .response
        .unwrap();
    assert_eq!(resp_b.signature, sig_b);

    serve.abort();
}

/// Serve on `listener` in a task whose abort drops the `serve` future.
fn spawn_server(
    listener: tokio::net::TcpListener,
    events: mpsc::Sender<ServerEvent>,
) -> tokio::task::JoinHandle<()> {
    let (auth, _) = real_auth_material();
    let server = CastServer::new(auth, events).unwrap();
    tokio::spawn(async move { server.serve(listener).await })
}

type TlsClient = Framed<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, CastCodec>;

async fn try_tls_connect(stream: tokio::net::TcpStream) -> std::io::Result<TlsClient> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config()));
    let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(server_name, stream).await?;
    Ok(Framed::new(tls, CastCodec))
}

async fn tls_connect(stream: tokio::net::TcpStream) -> TlsClient {
    try_tls_connect(stream).await.unwrap()
}

#[tokio::test]
async fn dropping_serve_closes_accepted_connections() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events) = mpsc::channel(16);
    let serve = spawn_server(listener, events_tx);
    let mut client = tls_connect(tokio::net::TcpStream::connect(addr).await.unwrap()).await;
    let ServerEvent::Connected(handle) = next_event(&mut events).await else {
        panic!("expected Connected");
    };

    // A message queued at shutdown still reaches the peer before the close.
    let close = r#"{"type":"CLOSE"}"#;
    let _ = handle.try_send_json("receiver-0", "sender-0", ns::CONNECTION, close);
    serve.abort();

    let last = client.next().await.unwrap().unwrap();
    assert_eq!(last.namespace, ns::CONNECTION);
    let end = tokio::time::timeout(Duration::from_secs(5), client.next())
        .await
        .expect("connection must close with its server");
    assert!(!matches!(end, Some(Ok(_))));
}

/// Set in the child process that [`serve_accepts_again_after_running_out_of_descriptors`]
/// runs itself in.
#[cfg(target_os = "linux")]
const FD_LIMITED: &str = "VIBECAST_TEST_FD_LIMITED";

/// Runs in a child process with a low descriptor limit, so exhausting it cannot
/// disturb other tests.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn serve_accepts_again_after_running_out_of_descriptors() {
    if std::env::var_os(FD_LIMITED).is_none() {
        // Its own name, so that a rename cannot leave the child with nothing to run.
        let name = std::thread::current().name().unwrap().to_string();
        let output = std::process::Command::new("sh")
            .args(["-c", r#"ulimit -n 64 && exec "$0" "$@""#])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", &name])
            .env(FD_LIMITED, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events) = mpsc::channel(16);
    let _serve = spawn_server(listener, events_tx);
    let client = tokio::net::TcpSocket::new_v4().unwrap();
    let mut hogs = Vec::new();
    let error = loop {
        match std::fs::File::open("/dev/null") {
            Ok(file) => hogs.push(file),
            Err(error) => break error,
        }
    };
    assert_eq!(error.raw_os_error(), Some(24), "EMFILE");

    // The kernel completes the connection; `accept` has no descriptor for it.
    let stream = client.connect(addr).await.unwrap();
    let handshake = tokio::spawn(tls_connect(stream));
    let starved = tokio::time::timeout(Duration::from_millis(300), events.recv()).await;
    assert!(starved.is_err(), "accept must be failing");

    drop(hogs);
    let _client = tokio::time::timeout(Duration::from_secs(5), handshake)
        .await
        .expect("serve accepts again once descriptors are free")
        .unwrap();
    assert!(matches!(
        next_event(&mut events).await,
        ServerEvent::Connected(_)
    ));
}

#[cfg(target_os = "linux")]
async fn connect_from(ip: &str, addr: std::net::SocketAddr) -> tokio::net::TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(format!("{ip}:0").parse().unwrap()).unwrap();
    socket.connect(addr).await.unwrap()
}

/// Uses further loopback addresses, which only Linux answers for by default.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn several_addresses_cannot_lock_other_senders_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events) = mpsc::channel(256);
    let _serve = spawn_server(listener, events_tx);

    let mut oldest = tls_connect(connect_from("127.0.0.2", addr).await).await;
    let ServerEvent::Connected(oldest_handle) = next_event(&mut events).await else {
        panic!("expected Connected");
    };
    let mut hoard = Vec::new();
    for ip in ["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"] {
        for _ in 0..16 {
            hoard.push(connect_from(ip, addr).await);
        }
    }

    let sender = tls_connect(connect_from("127.0.0.1", addr).await);
    let _sender = tokio::time::timeout(Duration::from_secs(5), sender)
        .await
        .expect("a new sender still gets a slot");

    // An unhandshaked victim never emitted Connected, so it does not emit Disconnected.
    let ping = r#"{"type":"PING"}"#;
    let ping = message::build_string("s", "r", ns::HEARTBEAT, ping.into());
    oldest.send(ping).await.unwrap();
    assert!(oldest.next().await.unwrap().is_ok());
    let ServerEvent::Connected(new_handle) = next_event(&mut events).await else {
        panic!("expected Connected for the new sender");
    };
    assert_ne!(new_handle.id(), oldest_handle.id());
}

#[tokio::test(start_paused = true)]
async fn connections_without_a_handshake_are_limited_per_address_and_in_time() {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, _events) = mpsc::channel(16);
    let _serve = spawn_server(listener, events_tx);

    let start = tokio::time::Instant::now();
    let mut silent = Vec::new();
    for _ in 0..17 {
        silent.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let mut end = [0; 1];
    let refused = silent.pop().unwrap().read(&mut end).await;
    assert!(!matches!(refused, Ok(1..)), "{refused:?}");
    assert_eq!(start.elapsed().as_secs(), 0, "the 17th is refused at once");
    for mut stream in silent {
        let timed_out = stream.read(&mut end).await;
        assert!(!matches!(timed_out, Ok(1..)), "{timed_out:?}");
        assert_eq!(start.elapsed().as_secs(), 10);
    }
}

/// Uses 127.0.0.2 as the second host, which only Linux answers for by default.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_address_cannot_hold_every_connection_slot() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events) = mpsc::channel(256);
    let _serve = spawn_server(listener, events_tx);

    let mut hoard = Vec::new();
    for _ in 0..64 {
        hoard.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let stream = connect_from("127.0.0.2", addr).await;
    let _other = tokio::time::timeout(Duration::from_secs(5), tls_connect(stream))
        .await
        .expect("another host still gets a slot");
    assert!(matches!(
        next_event(&mut events).await,
        ServerEvent::Connected(_)
    ));

    // The first host is served again once its connections end.
    drop(hoard);
    let freed = async {
        while try_tls_connect(tokio::net::TcpStream::connect(addr).await.unwrap())
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), freed)
        .await
        .expect("ended connections free their slots");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn eviction_does_not_stall_when_events_channel_is_full() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, events) = mpsc::channel(1);
    let _serve = spawn_server(listener, events_tx);

    // Fill the 1-slot events channel with an unread Connected event.
    let _first = tls_connect(connect_from("127.0.0.2", addr).await).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while events.capacity() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("events channel fills");

    // Fill the remaining 63 slots across four loopback addresses.
    let mut hoard = Vec::new();
    for (ip, count) in [
        ("127.0.0.2", 15),
        ("127.0.0.3", 16),
        ("127.0.0.4", 16),
        ("127.0.0.5", 16),
    ] {
        for _ in 0..count {
            hoard.push(connect_from(ip, addr).await);
        }
    }

    // Evicting a victim must release its permit without waiting for `events` to drain.
    let sender = tls_connect(connect_from("127.0.0.1", addr).await);
    let _sender = tokio::time::timeout(Duration::from_secs(2), sender)
        .await
        .expect("new sender acquires slot even while events channel is full");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn evicting_an_established_connection_delivers_disconnected_when_events_drains() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Capacity 64: holds all 64 Connected events so `events` is completely full when the 65th arrives.
    let (events_tx, mut events) = mpsc::channel(64);
    let _serve = spawn_server(listener, events_tx);

    let mut established = Vec::with_capacity(64);
    for ip in ["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"] {
        for _ in 0..16 {
            established.push(tls_connect(connect_from(ip, addr).await).await);
        }
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while events.capacity() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("all 64 Connected events fill the channel");

    // A 65th sender evicts one established peer while `events` is full.
    let sender = tls_connect(connect_from("127.0.0.1", addr).await);
    let _sender = tokio::time::timeout(Duration::from_secs(5), sender)
        .await
        .expect("evicting an established peer does not stall TLS accept");

    let mut saw_disconnected = false;
    for _ in 0..65 {
        if matches!(
            next_event(&mut events).await,
            ServerEvent::Disconnected { .. }
        ) {
            saw_disconnected = true;
            break;
        }
    }
    assert!(
        saw_disconnected,
        "evicted established peer must deliver Disconnected once events drains"
    );
}

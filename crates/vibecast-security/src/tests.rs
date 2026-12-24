//! Tests for manifest loading, device-auth message building, rotation, and TLS.

use std::sync::{Arc, Mutex};

use base64::prelude::{Engine, BASE64_STANDARD};
use prost::Message;
use vibecast_proto::DeviceAuthMessage;

use super::*;

/// Generate a self-signed cert with explicit validity. Returns (cert PEM, key PEM, cert DER).
fn cert(cn: &str, nb: (i32, u8, u8), na: (i32, u8, u8)) -> (String, String, Vec<u8>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(nb.0, nb.1, nb.2);
    params.not_after = rcgen::date_time_ymd(na.0, na.1, na.2);
    let certificate = params.self_signed(&key).unwrap();
    (
        certificate.pem(),
        key.serialize_pem(),
        certificate.der().to_vec(),
    )
}

fn unix(y: i32, m: u8, d: u8) -> i64 {
    rcgen::date_time_ymd(y, m, d).unix_timestamp()
}

/// Build manifest JSON. Each cert entry is (peer PEM, key PEM, sig_sha1, sig_sha256).
fn manifest(
    device_pem: &str,
    ica_pem: &str,
    certs: &[(String, String, Vec<u8>, Vec<u8>)],
    crl: Option<Vec<u8>>,
) -> String {
    let certs_json: Vec<_> = certs
        .iter()
        .map(|(pu, pr, s1, s256)| {
            serde_json::json!({
                "pu": pu,
                "pr": pr,
                "sig_sha1": BASE64_STANDARD.encode(s1),
                "sig_sha256": BASE64_STANDARD.encode(s256),
            })
        })
        .collect();
    let mut obj = serde_json::json!({ "cpu": device_pem, "ica": ica_pem, "certs": certs_json });
    if let Some(c) = crl {
        obj["crl"] = serde_json::json!(BASE64_STANDARD.encode(c));
    }
    obj.to_string()
}

#[test]
fn loads_manifest_and_selects_active_bundle() {
    let (dev, _dk, dev_der) = cert("Device", (2000, 1, 1), (2099, 1, 1));
    let (ica, _ik, ica_der) = cert("ICA", (2000, 1, 1), (2099, 1, 1));
    let (pu, pr, pu_der) = cert("Peer", (2000, 1, 1), (2099, 1, 1));

    let json = manifest(
        &dev,
        &ica,
        &[(pu, pr, vec![1; 8], vec![2; 8])],
        Some(vec![9, 9, 9]),
    );
    let store = CertificateStore::from_manifest_str(&json).unwrap();
    let bundle = store.active_bundle();

    assert_eq!(bundle.peer_cert_der, pu_der);
    assert_eq!(bundle.device_cert_der, dev_der);
    assert_eq!(bundle.intermediate_certs_der, vec![ica_der]);
    assert!(bundle.is_valid());
    assert_eq!(bundle.crl.as_deref(), Some(&[9, 9, 9][..]));
}

#[test]
fn auth_response_selects_signature_by_hash_and_honors_crl() {
    let (dev, _dk, dev_der) = cert("Device", (2000, 1, 1), (2099, 1, 1));
    let (ica, _ik, ica_der) = cert("ICA", (2000, 1, 1), (2099, 1, 1));
    let (pu, pr, _pu_der) = cert("Peer", (2000, 1, 1), (2099, 1, 1));
    let sig1 = vec![0xAA; 8];
    let sig256 = vec![0xBB; 8];

    let json = manifest(
        &dev,
        &ica,
        &[(pu, pr, sig1.clone(), sig256.clone())],
        Some(vec![9, 9, 9]),
    );
    let store = CertificateStore::from_manifest_str(&json).unwrap();
    let bundle = store.active_bundle();

    // SHA-1 → sig_sha1, bundle CRL used when no override.
    let resp =
        DeviceAuthMessage::decode(&build_auth_response(bundle, HashAlgorithm::Sha1, None)[..])
            .unwrap()
            .response
            .unwrap();
    assert_eq!(resp.signature, sig1);
    assert_eq!(resp.client_auth_certificate, dev_der);
    assert_eq!(resp.intermediate_certificate, vec![ica_der]);
    assert_eq!(resp.hash_algorithm, Some(HashAlgorithm::Sha1 as i32));
    assert_eq!(
        resp.signature_algorithm,
        Some(SignatureAlgorithm::RsassaPkcs1v15 as i32)
    );
    assert_eq!(resp.crl.as_deref(), Some(&[9, 9, 9][..]));

    // SHA-256 → sig_sha256, explicit CRL overrides bundle CRL.
    let resp = DeviceAuthMessage::decode(
        &build_auth_response(bundle, HashAlgorithm::Sha256, Some(&[7, 7]))[..],
    )
    .unwrap()
    .response
    .unwrap();
    assert_eq!(resp.signature, sig256);
    assert_eq!(resp.hash_algorithm, Some(HashAlgorithm::Sha256 as i32));
    assert_eq!(resp.crl.as_deref(), Some(&[7, 7][..]));
}

#[test]
fn auth_error_message_roundtrips() {
    let bytes = build_auth_error(AuthErrorType::SignatureAlgorithmUnavailable);
    let msg = DeviceAuthMessage::decode(&bytes[..]).unwrap();
    assert!(msg.response.is_none());
    assert_eq!(
        msg.error.unwrap().error_type,
        AuthErrorType::SignatureAlgorithmUnavailable as i32
    );
}

#[test]
fn cert_digest_md5_is_stable_hex() {
    let (dev, _dk, _) = cert("Device", (2000, 1, 1), (2099, 1, 1));
    let (ica, _ik, _) = cert("ICA", (2000, 1, 1), (2099, 1, 1));
    let (pu, pr, _) = cert("Peer", (2000, 1, 1), (2099, 1, 1));
    let json = manifest(&dev, &ica, &[(pu, pr, vec![1], vec![2])], None);
    let store = CertificateStore::from_manifest_str(&json).unwrap();
    let digest = store.active_bundle().cert_digest_md5();
    assert_eq!(digest.len(), 32);
    assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(digest, store.active_bundle().cert_digest_md5());
}

#[test]
fn manifest_without_currently_valid_cert_is_rejected() {
    let (dev, _dk, _) = cert("Device", (2000, 1, 1), (2099, 1, 1));
    let (ica, _ik, _) = cert("ICA", (2000, 1, 1), (2099, 1, 1));
    let (pu, pr, _) = cert("Expired", (2000, 1, 1), (2001, 1, 1));
    let json = manifest(&dev, &ica, &[(pu, pr, vec![1], vec![2])], None);
    assert!(matches!(
        CertificateStore::from_manifest_str(&json),
        Err(SecurityError::NoValidCert)
    ));
}

#[test]
fn rotates_to_next_valid_certificate_when_active_expires() {
    let (dev, _dk, _) = cert("Device", (2000, 1, 1), (2099, 1, 1));
    let (ica, _ik, _) = cert("ICA", (2000, 1, 1), (2099, 1, 1));
    let (pu_a, pr_a, der_a) = cert("A", (2000, 1, 1), (2090, 1, 1));
    let (pu_b, pr_b, der_b) = cert("B", (2090, 1, 1), (2099, 1, 1));

    let json = manifest(
        &dev,
        &ica,
        &[
            (pu_a, pr_a, vec![1], vec![2]),
            (pu_b, pr_b, vec![3], vec![4]),
        ],
        None,
    );
    let mut store = CertificateStore::from_manifest_str(&json).unwrap();

    assert_eq!(store.active_bundle().peer_cert_der, der_a);
    // Still within A's window → no rotation.
    assert!(store.rotate_if_needed(unix(2085, 1, 1)).unwrap().is_none());
    // Past A's expiry → rotate to B.
    let rotated = store.rotate_if_needed(unix(2095, 1, 1)).unwrap().unwrap();
    assert_eq!(rotated.peer_cert_der, der_b);
    assert_eq!(store.active_bundle().peer_cert_der, der_b);
    // The clock is set back to before B's window → A again.
    let rotated = store.rotate_if_needed(unix(2085, 1, 1)).unwrap().unwrap();
    assert_eq!(rotated.peer_cert_der, der_a);
}

#[test]
fn rotates_before_the_active_certificate_expires() {
    let (dev, _dk, _) = cert("Device", (2000, 1, 1), (2099, 1, 1));
    let (ica, _ik, _) = cert("ICA", (2000, 1, 1), (2099, 1, 1));
    let (pu_a, pr_a, der_a) = cert("A", (2000, 1, 1), (2090, 1, 1));
    let (pu_b, pr_b, der_b) = cert("B", (2080, 1, 1), (2099, 1, 1));
    let json = manifest(
        &dev,
        &ica,
        &[
            (pu_a, pr_a, vec![1], vec![2]),
            (pu_b, pr_b, vec![3], vec![4]),
        ],
        None,
    );
    let mut store = CertificateStore::from_manifest_str(&json).unwrap();
    assert_eq!(store.active_bundle().peer_cert_der, der_a);

    let expiry = unix(2090, 1, 1);
    assert!(store.rotate_if_needed(expiry - 7200).unwrap().is_none());
    let rotated = store.rotate_if_needed(expiry - 1800).unwrap().unwrap();
    assert_eq!(rotated.peer_cert_der, der_b);
    assert!(store.rotate_if_needed(expiry - 1700).unwrap().is_none());
}

#[test]
fn an_expiring_certificate_stays_until_a_later_one_is_valid() {
    let (dev, _dk, _) = cert("Device", (2000, 1, 1), (2099, 1, 1));
    let (ica, _ik, _) = cert("ICA", (2000, 1, 1), (2099, 1, 1));
    let (pu_a, pr_a, der_a) = cert("A", (2000, 1, 1), (2090, 1, 1));
    let (pu_b, pr_b, _) = cert("B", (2091, 1, 1), (2099, 1, 1));
    let json = manifest(
        &dev,
        &ica,
        &[
            (pu_a, pr_a, vec![1], vec![2]),
            (pu_b, pr_b, vec![3], vec![4]),
        ],
        None,
    );
    let mut store = CertificateStore::from_manifest_str(&json).unwrap();

    let expiry = unix(2090, 1, 1);
    assert!(store.rotate_if_needed(expiry - 60).unwrap().is_none());
    assert_eq!(store.active_bundle().peer_cert_der, der_a);
    assert!(matches!(
        store.rotate_if_needed(expiry + 60),
        Err(SecurityError::NoValidCert)
    ));
}

#[test]
fn challenges_use_proto2_defaults_and_reject_other_algorithms() {
    let encode = |hash: Option<i32>, signature: Option<i32>| {
        DeviceAuthMessage {
            challenge: Some(vibecast_proto::AuthChallenge {
                signature_algorithm: signature,
                sender_nonce: None,
                hash_algorithm: hash,
            }),
            response: None,
            error: None,
        }
        .encode_to_vec()
    };
    let sha256 = Some(HashAlgorithm::Sha256 as i32);
    let pss = Some(SignatureAlgorithm::RsassaPss as i32);
    let unavailable = Err(Some(AuthErrorType::SignatureAlgorithmUnavailable));
    let internal = Err(Some(AuthErrorType::InternalError));

    for require in [true, false] {
        let parse = |payload: &[u8]| parse_challenge(payload, require);
        assert_eq!(parse(&encode(None, None)), Ok(HashAlgorithm::Sha1));
        assert_eq!(parse(&encode(sha256, None)), Ok(HashAlgorithm::Sha256));
        assert_eq!(parse(&encode(sha256, pss)), unavailable);
        assert_eq!(parse(&encode(Some(99), None)), unavailable);
        assert_eq!(parse(&[0xFF]), Err(None), "not protobuf");
    }
    // Only an external signer needs the challenge itself.
    assert_eq!(parse_challenge(&[], true), internal);
    assert_eq!(parse_challenge(&[], false), Ok(HashAlgorithm::Sha1));
}

#[test]
fn tls_server_config_builds_and_resolver_hot_reloads() {
    let (dev, _dk, _) = cert("Device", (2000, 1, 1), (2099, 1, 1));
    let (ica, _ik, _) = cert("ICA", (2000, 1, 1), (2099, 1, 1));
    let load = |name: &str| {
        let (pu, pr, der) = cert(name, (2000, 1, 1), (2099, 1, 1));
        let json = manifest(&dev, &ica, &[(pu, pr, vec![1], vec![2])], None);
        let store = CertificateStore::from_manifest_str(&json).unwrap();
        (store.active_bundle().clone(), der)
    };
    let (first, first_der) = load("first");
    let (second, second_der) = load("second");

    let resolver = CertResolver::new(&first).unwrap();
    let config = Arc::new(server_config(resolver.clone()).expect("server config builds"));
    assert_eq!(served_certificate(&config), first_der);
    resolver.update(&second).unwrap();
    assert_eq!(served_certificate(&config), second_der);
}

/// The certificate that a TLS client gets from `config`, without a socket.
fn served_certificate(config: &Arc<rustls::ServerConfig>) -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RecordCertificate(Arc::clone(&seen))))
        .with_no_client_auth();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::clone(config)).unwrap();

    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    server.read_tls(&mut wire.as_slice()).unwrap();
    server.process_new_packets().unwrap();
    wire.clear();
    while server.wants_write() {
        server.write_tls(&mut wire).unwrap();
    }
    client.read_tls(&mut wire.as_slice()).unwrap();
    // The recorder rejects every certificate, so this fails after it has seen one.
    client.process_new_packets().unwrap_err();
    let der = seen.lock().unwrap().clone();
    der
}

#[derive(Debug)]
struct RecordCertificate(Arc<Mutex<Vec<u8>>>);

impl rustls::client::danger::ServerCertVerifier for RecordCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = end_entity.to_vec();
        Err(rustls::Error::General("recorded".into()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        unreachable!("the certificate was rejected")
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        unreachable!("the certificate was rejected")
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[test]
fn from_tls_pem_validates_key_match_and_computes_sha256() {
    let (cert_a, key_a, der_a) = cert("A", (2000, 1, 1), (2099, 1, 1));
    let (_cert_b, key_b, _) = cert("B", (2000, 1, 1), (2099, 1, 1));

    let bundle = CertificateBundle::from_tls_pem(
        cert_a.as_bytes().to_vec(),
        key_a.into_bytes(),
        Some(vec![1, 2, 3]),
    )
    .expect("matching cert and key should load");
    assert_eq!(bundle.peer_cert_der, der_a);
    assert_eq!(bundle.crl.as_deref(), Some(&[1, 2, 3][..]));

    let mismatch = CertificateBundle::from_tls_pem(cert_a.into_bytes(), key_b.into_bytes(), None);
    assert!(matches!(mismatch, Err(SecurityError::Tls(_))));
}

#[test]
fn from_tls_pem_rejects_expired_and_selects_certificate_block_from_combined_pem() {
    let (expired_cert, expired_key, _) = cert("Expired", (2000, 1, 1), (2020, 1, 1));
    let expired_err =
        CertificateBundle::from_tls_pem(expired_cert.into_bytes(), expired_key.into_bytes(), None);
    assert!(matches!(expired_err, Err(SecurityError::Cert { .. })));

    let (valid_cert, valid_key, valid_der) = cert("Valid", (2000, 1, 1), (2099, 1, 1));
    let combined = format!("{valid_key}\n{valid_cert}");
    let bundle =
        CertificateBundle::from_tls_pem(combined.into_bytes(), valid_key.into_bytes(), None)
            .expect("combined key+cert PEM should select CERTIFICATE block");
    assert_eq!(bundle.peer_cert_der, valid_der);
}

/// Parsers quote the text they reject: a PEM that lost its newlines is one long
/// line, and a key in the wrong manifest field is a value of the wrong type.
#[test]
fn errors_do_not_contain_the_private_key() {
    let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
    let flattened = key.replace(['\r', '\n'], "");
    let misplaced = serde_json::json!({ "certs": [key] }).to_string();
    let errors = [
        crate::tls::load_private_key(flattened.as_bytes()).unwrap_err(),
        CertificateStore::from_manifest_str(&misplaced).unwrap_err(),
    ];

    let body = &key.lines().nth(1).unwrap()[..16];
    let bytes = format!("{:?}", body.as_bytes());
    let bytes = bytes.trim_matches(['[', ']']);
    for error in errors {
        let text = format!("{error} {error:?}");
        // Without the text in the message, so a failure does not print the key.
        assert!(!text.contains(body), "error text quotes the key");
        assert!(!text.contains(bytes), "error text quotes the key bytes");
    }
}

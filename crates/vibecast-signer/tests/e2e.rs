//! End-to-end tests spinning up a real RSA fake Cast V2 donor receiver and
//! driving `vibecast-signer` directly and through
//! `vibecast_platform::ExternalIdentityProvider`.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::RsaEncoding;
use base64::prelude::{Engine, BASE64_STANDARD};
use futures_util::{SinkExt, StreamExt};
use prost::Message;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair as RcgenKeyPair};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;
use vibecast_platform::{ExternalAuthConfig, ExternalIdentityProvider, IdentityProvider};
use vibecast_proto::cast_channel::cast_message::{PayloadType, ProtocolVersion};
use vibecast_proto::{
    AuthResponse, CastCodec, CastMessage, DeviceAuthMessage, HashAlgorithm, SignatureAlgorithm,
};
use vibecast_security::sha256_hex;
use vibecast_signer::donor::{sync_cert_pem_from_donor, RemoteDonorSigner};
use vibecast_signer::error::SignerError;
use vibecast_signer::http::{create_router, CertSyncCoord, HttpAppConfig};
use vibecast_signer::keys::{encode_pem, load_or_create_token_file};
use vibecast_signer::proto::{
    build_device_auth_challenge, replace_auth_response_crl, verify_device_auth_response,
    DEVICE_AUTH_NAMESPACE,
};
use vibecast_signer::selftest::run_self_test;

struct DonorState {
    tls_cert_der: Vec<u8>,
    tls_key_pkcs8_der: Vec<u8>,
    device_rsa: Arc<RsaKeyPair>,
    device_cert_der: Vec<u8>,
    intermediate_cert_der: Vec<u8>,
    crl: Option<Vec<u8>>,
}

#[derive(Debug)]
struct SwappableResolver(Arc<RwLock<Arc<CertifiedKey>>>);

impl ResolvesServerCert for SwappableResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().unwrap().clone())
    }
}

fn rsa_key_pair_and_rcgen() -> (Arc<RsaKeyPair>, RcgenKeyPair) {
    let rsa_kp = RsaKeyPair::generate(KeySize::Rsa2048).expect("generate RSA-2048");
    let pkcs8 = rsa_kp.as_der().expect("export pkcs8");
    let der = PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());
    let rcgen_kp = RcgenKeyPair::try_from(&der).expect("rcgen from rsa pkcs8");
    (Arc::new(rsa_kp), rcgen_kp)
}

fn make_tls_cert(cn: &str, key: &RcgenKeyPair) -> Vec<u8> {
    let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    params.self_signed(key).unwrap().der().to_vec()
}

fn make_certified_key(cert_der: &[u8], pkcs8_der: &[u8]) -> Arc<CertifiedKey> {
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()));
    let signing_key =
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&priv_key).expect("signing key");
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(cert_der.to_vec())],
        signing_key,
    ))
}

fn make_device_chain() -> (Arc<RsaKeyPair>, Vec<u8>, Vec<u8>) {
    let (_, ica_rcgen) = rsa_key_pair_and_rcgen();
    let mut ica_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ica_params
        .distinguished_name
        .push(DnType::CommonName, "Test Cast ICA");
    ica_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ica_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    ica_params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let ica_cert = ica_params.self_signed(&ica_rcgen).unwrap();
    let ica_issuer = Issuer::from_params(&ica_params, &ica_rcgen);

    let (dev_rsa, dev_rcgen) = rsa_key_pair_and_rcgen();
    let mut dev_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    dev_params
        .distinguished_name
        .push(DnType::CommonName, "Test Donor Device");
    dev_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    dev_params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let dev_cert = dev_params.signed_by(&dev_rcgen, &ica_issuer).unwrap();

    (dev_rsa, dev_cert.der().to_vec(), ica_cert.der().to_vec())
}

fn sign_with_donor(
    rsa_kp: &RsaKeyPair,
    sig_alg: i32,
    hash_alg: i32,
    signed_data: &[u8],
) -> Vec<u8> {
    let padding: &'static dyn RsaEncoding = match (sig_alg, hash_alg) {
        (1, 1) => &aws_lc_rs::signature::RSA_PKCS1_SHA256,
        (2, 1) => &aws_lc_rs::signature::RSA_PSS_SHA256,
        other => panic!("unsupported test signing scheme: {other:?}"),
    };
    let mut sig = vec![0u8; rsa_kp.public_modulus_len()];
    let rng = SystemRandom::new();
    rsa_kp
        .sign(padding, &rng, signed_data, &mut sig)
        .expect("RSA sign");
    sig
}

struct FakeDonor {
    addr: SocketAddr,
    state: Arc<RwLock<DonorState>>,
    resolver: Arc<RwLock<Arc<CertifiedKey>>>,
    shutdown: oneshot::Sender<()>,
}

impl FakeDonor {
    async fn start() -> (Self, Vec<u8>, Vec<u8>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (tls_rsa, tls_rcgen) = rsa_key_pair_and_rcgen();
        let tls_pkcs8 = tls_rsa.as_der().unwrap().as_ref().to_vec();
        let tls_cert_der = make_tls_cert("donor-v1", &tls_rcgen);
        let (dev_rsa, dev_cert_der, ica_cert_der) = make_device_chain();

        let state = Arc::new(RwLock::new(DonorState {
            tls_cert_der: tls_cert_der.clone(),
            tls_key_pkcs8_der: tls_pkcs8.clone(),
            device_rsa: dev_rsa,
            device_cert_der: dev_cert_der,
            intermediate_cert_der: ica_cert_der,
            crl: Some(b"donor-crl-v1".to_vec()),
        }));
        let resolver = Arc::new(RwLock::new(make_certified_key(&tls_cert_der, &tls_pkcs8)));

        let server_cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SwappableResolver(Arc::clone(&resolver))));
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = oneshot::channel::<()>();
        let task_state = Arc::clone(&state);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept = listener.accept() => {
                        let Ok((tcp, _)) = accept else { break };
                        let acceptor = acceptor.clone();
                        let conn_state = Arc::clone(&task_state);
                        tokio::spawn(async move {
                            let Ok(tls) = acceptor.accept(tcp).await else { return };
                            let mut framed = Framed::new(tls, CastCodec);
                            if let Some(Ok(msg)) = framed.next().await {
                                if msg.namespace != DEVICE_AUTH_NAMESPACE {
                                    return;
                                }
                                let req = DeviceAuthMessage::decode(
                                    msg.payload_binary.unwrap_or_default().as_slice(),
                                )
                                .unwrap();
                                let ch = req.challenge.unwrap();
                                let nonce = ch.sender_nonce.unwrap();
                                let sig_alg = ch.signature_algorithm.unwrap_or(SignatureAlgorithm::RsassaPkcs1v15 as i32);
                                let hash_alg = ch.hash_algorithm.unwrap_or(HashAlgorithm::Sha1 as i32);

                                let resp_bytes = {
                                    let st = conn_state.read().unwrap();
                                    let mut data = Vec::with_capacity(nonce.len() + st.tls_cert_der.len());
                                    data.extend_from_slice(&nonce);
                                    data.extend_from_slice(&st.tls_cert_der);
                                    let sig = sign_with_donor(&st.device_rsa, sig_alg, hash_alg, &data);
                                    DeviceAuthMessage {
                                        challenge: None,
                                        response: Some(AuthResponse {
                                            signature: sig,
                                            client_auth_certificate: st.device_cert_der.clone(),
                                            intermediate_certificate: vec![st.intermediate_cert_der.clone()],
                                            signature_algorithm: Some(sig_alg),
                                            sender_nonce: Some(nonce),
                                            hash_algorithm: Some(hash_alg),
                                            crl: st.crl.clone(),
                                        }),
                                        error: None,
                                    }
                                    .encode_to_vec()
                                };

                                let reply = CastMessage {
                                    protocol_version: ProtocolVersion::Castv210 as i32,
                                    source_id: "receiver-0".into(),
                                    destination_id: "sender-0".into(),
                                    namespace: DEVICE_AUTH_NAMESPACE.into(),
                                    payload_type: PayloadType::Binary as i32,
                                    payload_utf8: None,
                                    payload_binary: Some(resp_bytes),
                                };
                                let _ = framed.send(reply).await;
                            }
                        });
                    }
                }
            }
        });

        (
            Self {
                addr,
                state,
                resolver,
                shutdown: tx,
            },
            tls_cert_der,
            tls_pkcs8,
        )
    }

    fn rotate_same_key(&self, cn: &str) -> Vec<u8> {
        let pkcs8 = self.state.read().unwrap().tls_key_pkcs8_der.clone();
        let der = PrivatePkcs8KeyDer::from(pkcs8.clone());
        let rcgen_kp = RcgenKeyPair::try_from(&der).unwrap();
        let new_cert_der = make_tls_cert(cn, &rcgen_kp);
        self.state.write().unwrap().tls_cert_der = new_cert_der.clone();
        *self.resolver.write().unwrap() = make_certified_key(&new_cert_der, &pkcs8);
        new_cert_der
    }

    fn rotate_new_key(&self, cn: &str) -> Vec<u8> {
        let (new_rsa, new_rcgen) = rsa_key_pair_and_rcgen();
        let new_pkcs8 = new_rsa.as_der().unwrap().as_ref().to_vec();
        let new_cert_der = make_tls_cert(cn, &new_rcgen);
        {
            let mut st = self.state.write().unwrap();
            st.tls_cert_der = new_cert_der.clone();
            st.tls_key_pkcs8_der = new_pkcs8.clone();
        }
        *self.resolver.write().unwrap() = make_certified_key(&new_cert_der, &new_pkcs8);
        new_cert_der
    }
}

async fn spawn_signer_http(
    donor_addr: SocketAddr,
    sync_cert_path: Option<std::path::PathBuf>,
    sync_key_path: Option<std::path::PathBuf>,
    auth_token: Option<String>,
) -> (SocketAddr, oneshot::Sender<()>) {
    let signer = Arc::new(RemoteDonorSigner::new(
        donor_addr.ip().to_string(),
        donor_addr.port(),
        Duration::from_secs(5),
    ));
    let app = create_router(Arc::new(HttpAppConfig {
        signer,
        sync_cert_path,
        sync_key_path,
        auth_token,
        cert_sync: Arc::new(CertSyncCoord::default()),
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    (addr, tx)
}

#[tokio::test]
async fn donor_signing_verifies_all_rsa_schemes_and_crl_rewrites() {
    let (donor, tls_cert_der, _) = FakeDonor::start().await;
    let signer = RemoteDonorSigner::new(
        donor.addr.ip().to_string(),
        donor.addr.port(),
        Duration::from_secs(5),
    );
    let nonce = b"0123456789abcdef";

    for (sig_alg, hash_alg) in [(1, 1), (2, 1)] {
        let res = signer
            .sign_nonce(nonce, sig_alg, hash_alg, Some(&sha256_hex(&tls_cert_der)))
            .await
            .expect("sign_nonce should verify");
        assert!(res.summary.sender_nonce_matched);
        assert!(res.summary.signature_verified);
        assert!(res.summary.chain_verified);
        assert!(res.summary.crl_present);
        assert_eq!(res.summary.crl_bytes, b"donor-crl-v1".len());
    }

    // Post-signing CRL strip and override preserve signature + chain.
    let challenge = build_device_auth_challenge(nonce, 1, 1).unwrap();
    let base = signer.sign_challenge(&challenge, None).await.unwrap();
    let stripped = replace_auth_response_crl(&base.device_auth_response, None).unwrap();
    let s1 = verify_device_auth_response(&stripped, nonce, &tls_cert_der).unwrap();
    assert!(s1.signature_verified && s1.chain_verified && !s1.crl_present);

    let replaced =
        replace_auth_response_crl(&base.device_auth_response, Some(b"override-crl")).unwrap();
    let s2 = verify_device_auth_response(&replaced, nonce, &tls_cert_der).unwrap();
    assert!(s2.signature_verified && s2.chain_verified && s2.crl_bytes == 12);

    // Self-test runs end-to-end against fake donor.
    let report = run_self_test(
        &donor.addr.ip().to_string(),
        donor.addr.port(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(report["status"], "ok");
    assert_eq!(report["sequential_ok"], 3);
    assert_eq!(report["concurrent_ok"], 3);
    assert_eq!(report["rotation_detection_ok"], true);
    assert_eq!(report["http_health_ready"], true);
    assert_eq!(report["http_sign_verified"], true);

    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn full_external_identity_provider_rotation_and_key_mismatch() {
    let (donor, cert_v1, tls_pkcs8) = FakeDonor::start().await;
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key.pem");
    let cert_path = dir.path().join("donor.cert.pem");
    let token_path = dir.path().join("signer.token");

    std::fs::write(&key_path, encode_pem("PRIVATE KEY", &tls_pkcs8)).unwrap();
    let token = load_or_create_token_file(&token_path).unwrap();

    // Initial sync matches Key_B.
    let sync = sync_cert_pem_from_donor(
        &donor.addr.ip().to_string(),
        donor.addr.port(),
        &cert_path,
        Some(&key_path),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(sync.updated);
    assert_eq!(sync.tls_cert_sha256, sha256_hex(&cert_v1));

    let (http_addr, http_shutdown) = spawn_signer_http(
        donor.addr,
        Some(cert_path.clone()),
        Some(key_path.clone()),
        Some(token.clone()),
    )
    .await;

    let provider = ExternalIdentityProvider::connect(ExternalAuthConfig {
        url: format!("http://{http_addr}"),
        tls_key: Some(key_path.clone()),
        token_file: Some(token_path),
        bearer_token: None,
        allow_cert_mismatch: false,
    })
    .await
    .expect("ExternalIdentityProvider connects to vibecast-signer");

    let signer = provider.signer().unwrap();
    let challenge = build_device_auth_challenge(b"provider-nonce-1", 1, 1).unwrap();
    let signed = signer
        .sign(challenge.clone(), cert_v1.clone())
        .await
        .unwrap();
    let verified = verify_device_auth_response(&signed, b"provider-nonce-1", &cert_v1).unwrap();
    assert!(verified.signature_verified && verified.chain_verified);

    // Rotate donor TLS cert using the SAME Key_B.
    let cert_v2 = donor.rotate_same_key("donor-v2");
    let notify = provider.rotation_notify().unwrap();
    let rotated_err = signer.sign(challenge.clone(), cert_v1.clone()).await;
    assert!(rotated_err.is_err(), "stale cert must fail with 409");
    // Notification should have been fired by ExternalIdentityProvider on 409.
    tokio::time::timeout(Duration::from_secs(1), notify.notified())
        .await
        .expect("409 triggers rotation_notify");

    // Synced cert file was atomically updated to cert_v2.
    let cert_v2_pem = encode_pem("CERTIFICATE", &cert_v2);
    assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), cert_v2_pem);

    // Refresh loads cert_v2 and signing succeeds again.
    let rotated_bundle = provider.refresh().await.unwrap().expect("bundle rotated");
    assert_eq!(rotated_bundle.peer_cert_der, cert_v2);
    let signed2 = signer.sign(challenge, cert_v2.clone()).await.unwrap();
    let verified2 = verify_device_auth_response(&signed2, b"provider-nonce-1", &cert_v2).unwrap();
    assert!(verified2.signature_verified && verified2.chain_verified);

    // Rotate donor TLS cert to a DIFFERENT key -> /identity, /health, pinned /sign,
    // and non-pinned /sign must ALL return 503 tls_key_mismatch and MUST NOT overwrite cert_path.
    let _cert_v3 = donor.rotate_new_key("donor-wrong-key");
    let client = reqwest::Client::new();

    let id_resp = client
        .get(format!("http://{http_addr}/identity"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(id_resp.status(), 503);
    let id_json: serde_json::Value = id_resp.json().await.unwrap();
    assert_eq!(id_json["error"], "tls_key_mismatch");

    let health_resp = client
        .get(format!("http://{http_addr}/health"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), 503);
    let health_json: serde_json::Value = health_resp.json().await.unwrap();
    assert_eq!(health_json["ready"], false);
    assert_eq!(health_json["error"], "tls_key_mismatch");

    let unpinned_sign_resp = client
        .post(format!("http://{http_addr}/sign"))
        .bearer_auth(&token)
        .json(&json!({
            "nonce_b64": BASE64_STANDARD.encode(b"mismatch-unpinned"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unpinned_sign_resp.status(), 503);
    let unpinned_json: serde_json::Value = unpinned_sign_resp.json().await.unwrap();
    assert_eq!(unpinned_json["error"], "tls_key_mismatch");

    let sign_resp = client
        .post(format!("http://{http_addr}/sign"))
        .bearer_auth(&token)
        .json(&json!({
            "nonce_b64": BASE64_STANDARD.encode(b"mismatch-nonce"),
            "expected_tls_cert_sha256": sha256_hex(&cert_v2),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sign_resp.status(), 503);
    let sign_json: serde_json::Value = sign_resp.json().await.unwrap();
    assert_eq!(sign_json["error"], "tls_key_mismatch");

    // On-disk cert remains cert_v2.
    assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), cert_v2_pem);

    // Also confirm direct sync returns TlsKeyMismatch.
    let direct_err = sync_cert_pem_from_donor(
        &donor.addr.ip().to_string(),
        donor.addr.port(),
        &cert_path,
        Some(&key_path),
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert!(matches!(direct_err, SignerError::TlsKeyMismatch { .. }));

    let _ = http_shutdown.send(());
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn http_security_middleware_and_strict_body_validation() {
    let (donor, tls_cert_der, _) = FakeDonor::start().await;
    let token = "test-bearer-token-12345";
    let (http_addr, http_shutdown) =
        spawn_signer_http(donor.addr, None, None, Some(token.into())).await;
    let base = format!("http://{http_addr}");
    let client = reqwest::Client::new();

    // Missing / wrong bearer token -> 401 with WWW-Authenticate: Bearer.
    let r = client.get(format!("{base}/identity")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(
        r.headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );
    let r = client
        .get(format!("{base}/identity"))
        .bearer_auth("wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Origin header rejected -> 403.
    let r = client
        .get(format!("{base}/identity"))
        .bearer_auth(token)
        .header("Origin", "http://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Non-loopback Host header rejected -> 403.
    let r = client
        .get(format!("{base}/identity"))
        .bearer_auth(token)
        .header("Host", "evil.example:8011")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Strict /sign validation cases -> 400.
    let bad_bodies = [
        json!([]),
        json!({}),
        json!({ "nonce_b64": BASE64_STANDARD.encode(b"n"), "challenge_b64": BASE64_STANDARD.encode(b"c") }),
        json!({ "nonce_b64": BASE64_STANDARD.encode(b"n"), "extra": 1 }),
        json!({ "nonce_b64": BASE64_STANDARD.encode(b"n"), "expected_tls_cert_sha256": "abcd" }),
        json!({ "nonce_b64": BASE64_STANDARD.encode(b"n"), "signature_algorithm": true }),
        json!({ "nonce_b64": BASE64_STANDARD.encode(b"n"), "signature_algorithm": 2, "hash_algorithm": 0 }),
        json!({
            "challenge_b64": BASE64_STANDARD.encode(build_device_auth_challenge(b"n", 1, 1).unwrap()),
            "hash_algorithm": 1
        }),
        json!({ "nonce_b64": "!!!not-base64!!!" }),
    ];
    for body in bad_bodies {
        let r = client
            .post(format!("{base}/sign"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "expected 400 for body {body}");
    }

    // Valid body succeeds.
    let r = client
        .post(format!("{base}/sign"))
        .bearer_auth(token)
        .json(&json!({
            "nonce_b64": BASE64_STANDARD.encode(b"good-nonce"),
            "expected_tls_cert_sha256": sha256_hex(&tls_cert_der),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // Oversized body (> 64 KiB) rejected (413).
    let huge = "x".repeat(70_000);
    let r = client
        .post(format!("{base}/sign"))
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(huge)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);

    let _ = http_shutdown.send(());
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn rejects_algorithm_downgrade_non_ca_and_expired_certs() {
    use vibecast_signer::proto::verify_device_auth_response_for_challenge;

    let (tls_rsa, tls_rcgen) = rsa_key_pair_and_rcgen();
    let _ = tls_rsa;
    let valid_tls_der = make_tls_cert("donor-valid", &tls_rcgen);

    let mut expired_params = CertificateParams::new(vec!["donor-expired".to_string()]).unwrap();
    expired_params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    expired_params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let expired_tls_der = expired_params
        .self_signed(&tls_rcgen)
        .unwrap()
        .der()
        .to_vec();

    // Chain with non-CA intermediate.
    let (_, non_ca_ica_rcgen) = rsa_key_pair_and_rcgen();
    let mut non_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    non_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Not A CA");
    non_ca_params.is_ca = IsCa::NoCa;
    non_ca_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    non_ca_params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let non_ca_ica_cert = non_ca_params.self_signed(&non_ca_ica_rcgen).unwrap();
    let non_ca_issuer = Issuer::from_params(&non_ca_params, &non_ca_ica_rcgen);
    let (dev_rsa, dev_rcgen) = rsa_key_pair_and_rcgen();
    let mut dev_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    dev_params
        .distinguished_name
        .push(DnType::CommonName, "Leaf");
    dev_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    dev_params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let dev_cert = dev_params.signed_by(&dev_rcgen, &non_ca_issuer).unwrap();

    let nonce = b"downgrade-nonce!";
    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(nonce);
    signed_data.extend_from_slice(&valid_tls_der);
    let sig = sign_with_donor(&dev_rsa, 1, 1, &signed_data);
    let payload = DeviceAuthMessage {
        challenge: None,
        response: Some(AuthResponse {
            signature: sig,
            client_auth_certificate: dev_cert.der().to_vec(),
            intermediate_certificate: vec![non_ca_ica_cert.der().to_vec()],
            signature_algorithm: Some(1),
            sender_nonce: Some(nonce.to_vec()),
            hash_algorithm: Some(1),
            crl: None,
        }),
        error: None,
    }
    .encode_to_vec();

    // Non-CA intermediate -> chain_verified == false.
    let s =
        verify_device_auth_response_for_challenge(&payload, nonce, &valid_tls_der, Some((1, 1)))
            .unwrap();
    assert!(s.signature_verified);
    assert!(!s.chain_verified);

    // Algorithm mismatch (requested PSS-SHA256 (2,1), responded PKCS1-SHA256 (1,1)) -> signature_verified == false.
    let s_alg =
        verify_device_auth_response_for_challenge(&payload, nonce, &valid_tls_der, Some((2, 1)))
            .unwrap();
    assert!(!s_alg.signature_verified);

    // Valid CA chain + expired TLS cert -> chain_verified == false.
    let (ca_dev_rsa, ca_dev_der, ca_ica_der) = make_device_chain();
    let mut exp_data = Vec::new();
    exp_data.extend_from_slice(nonce);
    exp_data.extend_from_slice(&expired_tls_der);
    let exp_payload = DeviceAuthMessage {
        challenge: None,
        response: Some(AuthResponse {
            signature: sign_with_donor(&ca_dev_rsa, 1, 1, &exp_data),
            client_auth_certificate: ca_dev_der,
            intermediate_certificate: vec![ca_ica_der],
            signature_algorithm: Some(1),
            sender_nonce: Some(nonce.to_vec()),
            hash_algorithm: Some(1),
            crl: None,
        }),
        error: None,
    }
    .encode_to_vec();
    let s_exp = verify_device_auth_response_for_challenge(
        &exp_payload,
        nonce,
        &expired_tls_der,
        Some((1, 1)),
    )
    .unwrap();
    assert!(s_exp.signature_verified);
    assert!(!s_exp.chain_verified);
}

#[tokio::test]
async fn pinned_sign_without_sync_cert_path_checks_sync_key_on_rotation() {
    let (donor, cert_v1, tls_pkcs8) = FakeDonor::start().await;
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key.pem");
    std::fs::write(&key_path, encode_pem("PRIVATE KEY", &tls_pkcs8)).unwrap();

    // sync_cert_path is intentionally None while sync_key_path is set.
    let (http_addr, http_shutdown) =
        spawn_signer_http(donor.addr, None, Some(key_path), None).await;

    let _cert_v2 = donor.rotate_new_key("donor-rotated-wrong-key");
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{http_addr}/sign"))
        .json(&json!({
            "nonce_b64": BASE64_STANDARD.encode(b"pinned-no-sync-path"),
            "expected_tls_cert_sha256": sha256_hex(&cert_v1),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "tls_key_mismatch");

    let _ = http_shutdown.send(());
    let _ = donor.shutdown.send(());
}

#[test]
fn bootstrap_adb_key_cert_out_requires_donor_host_before_writing_key() {
    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    std::fs::write(&empty_cfg, "").unwrap();
    let key_out = dir.path().join("device.key.pem");
    let cert_out = dir.path().join("donor.cert.pem");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vibecast-signer"))
        .env_remove("CAST_SIGNER_DONOR_HOST")
        .args([
            "--config",
            empty_cfg.to_str().unwrap(),
            "--bootstrap-adb-key",
            "--key-out",
            key_out.to_str().unwrap(),
            "--cert-out",
            cert_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--cert-out with --bootstrap-adb-key requires --donor-host"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !key_out.exists(),
        "key_out must not be written before validation"
    );
}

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
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair as RcgenKeyPair,
    KeyUsagePurpose,
};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;
use vibecast_platform::{ExternalAuthConfig, ExternalIdentityProvider, IdentityProvider};
use vibecast_proto::cast_channel::cast_message::{PayloadType, ProtocolVersion};
use vibecast_proto::{
    AuthChallenge, AuthResponse, CastCodec, CastMessage, DeviceAuthMessage, HashAlgorithm,
    SignatureAlgorithm,
};
use vibecast_security::sha256_hex;
use vibecast_signer::donor::{sync_cert_pem_from_donor, RemoteDonorSigner};
use vibecast_signer::error::SignerError;
use vibecast_signer::http::{
    create_router, serve_http, spawn_cert_poller, CertSync, HttpAppConfig,
};
use vibecast_signer::keys::{
    cert_spki_sha256, encode_pem, load_or_create_token_file, DEFAULT_CAST_SHELL_CONF_PATH,
};
use vibecast_signer::proto::{
    build_device_auth_challenge, verify_device_auth_response,
    verify_device_auth_response_for_challenge, DEVICE_AUTH_NAMESPACE,
};
use vibecast_signer::selftest::run_self_test;

type Tamper = fn(&mut CastMessage);

struct DonorState {
    tls_cert_der: Vec<u8>,
    tls_key_pkcs8_der: Vec<u8>,
    device_rsa: Arc<RsaKeyPair>,
    device_cert_der: Vec<u8>,
    intermediate_cert_der: Vec<u8>,
    crl: Option<Vec<u8>>,
    /// Changes a reply after it was signed.
    tamper: Option<Tamper>,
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

fn make_ca_and_leaf(
    ica_cn: &str,
    leaf_cn: &str,
    is_ca: IsCa,
    key_usages: Vec<KeyUsagePurpose>,
) -> (Arc<RsaKeyPair>, Vec<u8>, Vec<u8>) {
    let (_, ica_rcgen) = rsa_key_pair_and_rcgen();
    let mut ica_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ica_params
        .distinguished_name
        .push(DnType::CommonName, ica_cn);
    ica_params.is_ca = is_ca;
    ica_params.key_usages = key_usages;
    ica_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    ica_params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let ica_cert = ica_params.self_signed(&ica_rcgen).unwrap();
    let ica_issuer = Issuer::from_params(&ica_params, &ica_rcgen);

    let (dev_rsa, dev_rcgen) = rsa_key_pair_and_rcgen();
    let mut dev_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    dev_params
        .distinguished_name
        .push(DnType::CommonName, leaf_cn);
    dev_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    dev_params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let dev_cert = dev_params.signed_by(&dev_rcgen, &ica_issuer).unwrap();

    (dev_rsa, dev_cert.der().to_vec(), ica_cert.der().to_vec())
}

fn make_device_chain() -> (Arc<RsaKeyPair>, Vec<u8>, Vec<u8>) {
    make_ca_and_leaf(
        "Test Cast ICA",
        "Test Donor Device",
        IsCa::Ca(BasicConstraints::Unconstrained),
        Vec::new(),
    )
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
        Self::start_on(0).await
    }

    /// Like [`FakeDonor::start`], on a fixed loopback port (`0` = any).
    async fn start_on(port: u16) -> (Self, Vec<u8>, Vec<u8>) {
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
            tamper: None,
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

        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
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
                                let sender_nonce = ch.sender_nonce;
                                let nonce = sender_nonce.clone().unwrap_or_default();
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
                                            sender_nonce,
                                            hash_algorithm: Some(hash_alg),
                                            crl: st.crl.clone(),
                                        }),
                                        error: None,
                                    }
                                    .encode_to_vec()
                                };

                                let mut reply = CastMessage {
                                    protocol_version: ProtocolVersion::Castv210 as i32,
                                    source_id: "receiver-0".into(),
                                    destination_id: "sender-0".into(),
                                    namespace: DEVICE_AUTH_NAMESPACE.into(),
                                    payload_type: PayloadType::Binary as i32,
                                    payload_utf8: None,
                                    payload_binary: Some(resp_bytes),
                                };
                                let tamper = conn_state.read().unwrap().tamper;
                                if let Some(tamper) = tamper {
                                    tamper(&mut reply);
                                }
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

/// TCP proxy to `donor` that forwards one connection per permit in `gate` and
/// leaves every other accepted connection stalled. The returned semaphore gains
/// one permit per accepted connection.
async fn spawn_gated_donor_proxy(
    donor: SocketAddr,
    gate: Arc<Semaphore>,
) -> (SocketAddr, Arc<Semaphore>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(Semaphore::new(0));
    let accepted_tx = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            accepted_tx.add_permits(1);
            let gate = Arc::clone(&gate);
            tokio::spawn(async move {
                gate.acquire().await.unwrap().forget();
                let mut upstream = tokio::net::TcpStream::connect(donor).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, accepted)
}

type SignerHandle = axum_server::Handle<SocketAddr>;

fn spawn_app(config: HttpAppConfig) -> (SocketAddr, SignerHandle) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = SignerHandle::new();
    let app = create_router(Arc::new(config));
    tokio::spawn(serve_http(listener, app, handle.clone()));
    (addr, handle)
}

fn spawn_signer_http(
    donor_addr: SocketAddr,
    sync_cert_path: Option<std::path::PathBuf>,
    sync_key_path: Option<std::path::PathBuf>,
    auth_token: Option<String>,
) -> (SocketAddr, SignerHandle) {
    spawn_app(HttpAppConfig {
        signer: Arc::new(RemoteDonorSigner::new(
            donor_addr.ip().to_string(),
            donor_addr.port(),
            Duration::from_secs(5),
        )),
        auth_token,
        cert_sync: Arc::new(CertSync::new(sync_cert_path, sync_key_path)),
    })
}

/// Bind a loopback port without listening on it. Another test that starts a process at
/// this moment gives that process a copy of the socket until it runs its program. A
/// copy of a listener would accept connections meant for the signer and then vanish;
/// this one accepts none, and on Linux the signer can bind the port next to it.
fn bind_probe(port: u16) -> std::io::Result<tokio::net::TcpSocket> {
    let probe = tokio::net::TcpSocket::new_v4()?;
    probe.set_reuseaddr(true)?;
    probe.bind(SocketAddr::from(([127, 0, 0, 1], port)))?;
    Ok(probe)
}

/// A free port for a process that cannot be told to pick one itself. It lies below
/// the ports the system assigns, or another socket could get it before that process.
fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    loop {
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let offset = std::process::id().wrapping_mul(97).wrapping_add(next) % 12_000;
        let port = 20_000 + u16::try_from(offset).unwrap();
        if bind_probe(port).is_ok() {
            return port;
        }
    }
}

#[tokio::test]
async fn a_leftover_port_probe_cannot_pass_for_the_signer() {
    let port = free_port();
    // Stands in for the copy in a process that another test is starting.
    let _copy = bind_probe(port).unwrap();
    let connected = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
    assert!(connected.is_err(), "the probe accepted a connection");
    #[cfg(target_os = "linux")]
    TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("the signer can bind while the copy exists");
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

    // Verify (RSASSA_PKCS1v15, SHA1) = (1, 0) via a public-only static RSA-2048
    // vector (no private key stored; aws-lc-rs 1.18 does not expose RSA-SHA1 signing).
    let pkcs1 = SignatureAlgorithm::RsassaPkcs1v15 as i32;
    let sha1 = HashAlgorithm::Sha1 as i32;
    let sha256 = HashAlgorithm::Sha256 as i32;
    let sha1_challenge = build_device_auth_challenge(nonce, pkcs1, sha1).unwrap();
    assert!(!sha1_challenge.is_empty());
    let sha1_tls_der = BASE64_STANDARD
        .decode(concat!(
            "MIICszCCAZugAwIBAgIBAzANBgkqhkiG9w0BAQsFADAcMRowGAYDVQQDDBFkb25vci1zaGExLXZl",
            "Y3RvcjAgFw0yMDAxMDEwMDAwMDBaGA8yMDk5MDEwMTAwMDAwMFowHDEaMBgGA1UEAwwRZG9ub3It",
            "c2hhMS12ZWN0b3IwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC6Vn8RGfaX5UvyMMMB",
            "2EhezTr7Vgd8DsloFnWIBejdd68aG7iueaxBqu11BVdlchWz8QoD9KyPgcSYtJnxwEYB4QH4Nh8k",
            "hhIwJ3UsJ/crijxijOPiopS/OQJKHQMvncRiPEkxsOc5c+evE5o3AD7b7/Wwhv2pnqWLsj066uG9",
            "t17CJ778gUgEGxf50jgJ5VtbUWdlwhIPp1ZO/w+2FbDydtVpzBcN60JMX1Sah/jZQJgghKHmMaQM",
            "h+HC7wnUsZpgFtBHmlL1+P+quYUFTAQak1Pc/H6Be0qKuik5yh6ouoRQGcyjAY1YZfsSuvuwu4pg",
            "caVZ2gpodEg7tW6DuiwPAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAFgBwW8WW3uGg6nkl3wi4HaS",
            "0IXhJsqc9DHuylw1QnMi86kUVe1fSJnTpP0PY+JMUgu/5p+jbYmI/LFHMUGiiBaTzVtR0p7NVKMZ",
            "T74ageb5T0eToIxGnfMcTOpnRvdYhRtxrRrHrFDWpv+K1kLl98/v3moQ9ogd5h8z3Q9qrz7jzq1I",
            "RD7q0i3RfuCYNhIjEtGhPdU+TNdmuPJnezHFIZPUeFhUcgpnLLrj7OdD7RL8BH0/qNg3rg4QLaGY",
            "2PcGIRDHlzCMYNU3SId4D+tGnSs8vl/eVPVrkKrm2gockvhTc1N2bNxQf8ysWDUuLD/9/tdTOdKs",
            "bRNJCtHRDyE2o1Q="
        ))
        .unwrap();
    let sha1_dev_der = BASE64_STANDARD
        .decode(concat!(
            "MIIC2zCCAcOgAwIBAgIBAjANBgkqhkiG9w0BAQsFADAdMRswGQYDVQQDDBJUZXN0IENhc3QgSUNB",
            "IFNIQTEwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMCExHzAdBgNVBAMMFlRlc3Qg",
            "RG9ub3IgRGV2aWNlIFNIQTEwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDIGUQyKVEC",
            "nsyRTq6PBgouu78EhClbGezUZ+3CBAKsd825w5iLMXCxn/GK2v56pewVcN5ek3P4N6rRgziteCyz",
            "peOJ3Vix5wpZt/d1++oRgKNj6FvS2AGOi4CIBbwmCzUFQOLDjWR8c1l56asanQ3qeq3kCKhFReSY",
            "Jrqqp3mnl7la+28WVgD4rehuhIn5g2DQyzyB790nbVfqudkIND88H1MM+uCFrtg01NyltnMZ1FaC",
            "GyYmAoI8wHbIWjELnJPe9HPf1popgJEORH6i9yzO2aC/Sl58/jD+mI/5NjjPEaXgtbX2BTAPynY8",
            "fkEenkbUAfRmmwL4CyU1lYDqolkRAgMBAAGjIDAeMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQD",
            "AgeAMA0GCSqGSIb3DQEBCwUAA4IBAQCtiE9Z2bCJuGxKfJCD7IjSNDB7AUCH0CLrGT0VTXKLlPBk",
            "6m5tQN0K9bbUmehEpHZzyKvSHDgcMpRiPAQZ2lxUN+it0LXTz8ZCHajkv/wXjypHjpVhs+9UtuRq",
            "FBINWZhd+vaYkCEN57QKg2RR+nEwzEvcLHaILCScffRG8hxQ/UbgnEPn6e9OFjqCWdyE3wHZ8FCO",
            "6YyS4VVrxYyoQCdRJEY3UVHFC92Nwq7lH6gIL9TtPLf9R7gtswvblC7sTJSS+9NZgL4+Pp5d1LUI",
            "0IFSS2q3CGryeCQFJinrjoULHCnPKCNAI+wf2fTUqtUBmuQWTvVhMr/BaP30VF+Lp10j"
        ))
        .unwrap();
    let sha1_ica_der = BASE64_STANDARD
        .decode(concat!(
            "MIIC2jCCAcKgAwIBAgIBATANBgkqhkiG9w0BAQsFADAdMRswGQYDVQQDDBJUZXN0IENhc3QgSUNB",
            "IFNIQTEwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMB0xGzAZBgNVBAMMElRlc3Qg",
            "Q2FzdCBJQ0EgU0hBMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAOO+px3QfgaC9AgZ",
            "weC4Ux4cinqrNWFiwLPz+traaZGxulg2PF1DG58VhrhqIgAvTP0XDwyhpKYJrRpXG5CvX+w4+DTN",
            "y/GK24YlgbkN5WWptoU/6qj3mXPtj0QnBEJHGwZIBgO6wG8mHp5/olOITKX82hSl38q+/yQfGqLM",
            "P1+7Y0NndwNuQu7JXRE96sDdAHNcZym7vIZzpvrLJuWaxkV+WyoQQpxydSwNpp+W6oI5TdBPy08N",
            "D8CEzcrOlOwyGxaAVOUpLs8Mgydrj7tNrdvr6OO4Xs2k+H+Vf/ZzjoUblOMf6TBE0/N8avQ2kiKM",
            "Lqv1ZEWi7JHlwnQrst1VXpsCAwEAAaMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC",
            "AgQwDQYJKoZIhvcNAQELBQADggEBAKrLMlRY/rxh1Eh3mKeWAaOBXhiVxTGPB7+i5l8z/qerCP5/",
            "j++Iby4cvHMflwxrtOUyDf7FiznLf53BrF7aSD/lPXKdSC0p+8zp8YHue9kgPLQZEBm8d4uRYZ4N",
            "LSVHKEEV0uPfqmwB7OfS4s5EX4iV0vuJehima7ROE7eNrvKcqjyn+NZBVio12d6w5K8BXdfSXRj4",
            "3db7Q7OCZfy7qUY48RXTCNEqLRZNcbbSptax25M9/dCQSXO+Aiih2Li8EhcDw2L6l2EL8I/KdY4+",
            "b2Li2C/J6gkl0/wtVL/ta0RQK/nyGvVSLTLfg5sBkjawg3BAB+hXoAzRGI9VQWN4S34="
        ))
        .unwrap();
    let sha1_sig = BASE64_STANDARD
        .decode(concat!(
            "nxzNxEY2YIVJ56S/rU2d6ifk4+I+pKqoNwqFzL1CvsHffsFFM7FCY1uq6wjF4qcS157Ntc9svSHX",
            "zRwmWB0pEXmfCyLOHAHdjobojoR2FIHopJCQKRK0N0Y+Ns2PfyBBx/9J6YO889ZKo5SwEt8sBlHH",
            "KhxTc1/xYaf7XKDbm9+qc4FKAzZUjm8B/R6hgkCo6++pCy6yb6PVda9aChyXp7zTE3R+iaVCv6Ot",
            "yp8cdhwszGJSiEDoaXi+NSfHg4Wl6B37RdnlhCinGdIdT4QmYFyI+ic89WHqROlAw9uXPMqRfGD4",
            "6H3BxhjFbsuW4kCcsHAkuOh2pI6nZvPJW+ywoA=="
        ))
        .unwrap();
    let sha1_payload = DeviceAuthMessage {
        challenge: None,
        response: Some(AuthResponse {
            signature: sha1_sig.clone(),
            client_auth_certificate: sha1_dev_der.clone(),
            intermediate_certificate: vec![sha1_ica_der.clone()],
            signature_algorithm: Some(pkcs1),
            sender_nonce: Some(nonce.to_vec()),
            hash_algorithm: Some(sha1),
            crl: Some(b"donor-crl-sha1".to_vec()),
        }),
        error: None,
    }
    .encode_to_vec();
    let s_sha1 = verify_device_auth_response_for_challenge(
        &sha1_payload,
        nonce,
        &sha1_tls_der,
        Some((pkcs1, sha1)),
    )
    .unwrap();
    assert!(s_sha1.sender_nonce_matched);
    assert!(s_sha1.signature_verified);
    assert!(s_sha1.chain_verified);
    assert!(s_sha1.crl_present);
    assert_eq!(s_sha1.crl_bytes, b"donor-crl-sha1".len());
    let s_sha1_mismatch = verify_device_auth_response_for_challenge(
        &sha1_payload,
        nonce,
        &sha1_tls_der,
        Some((pkcs1, sha256)),
    )
    .unwrap();
    assert!(!s_sha1_mismatch.signature_verified);
    let mut bad_sha1_sig = sha1_sig;
    bad_sha1_sig[0] ^= 0xff;
    let bad_sha1_payload = DeviceAuthMessage {
        challenge: None,
        response: Some(AuthResponse {
            signature: bad_sha1_sig,
            client_auth_certificate: sha1_dev_der,
            intermediate_certificate: vec![sha1_ica_der],
            signature_algorithm: Some(pkcs1),
            sender_nonce: Some(nonce.to_vec()),
            hash_algorithm: Some(sha1),
            crl: None,
        }),
        error: None,
    }
    .encode_to_vec();
    let s_sha1_bad = verify_device_auth_response_for_challenge(
        &bad_sha1_payload,
        nonce,
        &sha1_tls_der,
        Some((pkcs1, sha1)),
    )
    .unwrap();
    assert!(!s_sha1_bad.signature_verified);

    // Self-test runs end-to-end against fake donor.
    let report = run_self_test(
        &donor.addr.ip().to_string(),
        donor.addr.port(),
        Duration::from_secs(5),
        None,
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
    );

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

    // Verify all metadata fields returned by 200 GET /identity.
    let client = reqwest::Client::new();
    let id_ok_resp = client
        .get(format!("http://{http_addr}/identity"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(id_ok_resp.status(), 200);
    let id_ok: serde_json::Value = id_ok_resp.json().await.unwrap();
    assert_eq!(id_ok["tls_cert_pem"], encode_pem("CERTIFICATE", &cert_v1));
    assert_eq!(id_ok["tls_cert_sha256"], sha256_hex(&cert_v1));
    assert_eq!(
        id_ok["subject_public_key_sha256"],
        cert_spki_sha256(&cert_v1).unwrap()
    );
    // make_tls_cert pins validity to 2020-01-01..2099-01-01 UTC.
    assert_eq!(id_ok["not_before"], "2020-01-01T00:00:00+00:00");
    assert_eq!(id_ok["not_after"], "2099-01-01T00:00:00+00:00");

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
    // ExternalIdentityProvider fires the notification on 409.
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

    http_shutdown.shutdown();
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn http_security_middleware_and_strict_body_validation() {
    let (donor, tls_cert_der, _) = FakeDonor::start().await;
    let token = "test-bearer-token-12345";
    let (http_addr, http_shutdown) = spawn_signer_http(donor.addr, None, None, Some(token.into()));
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

    // Browser subresource loads omit `Origin` on GET but still say who started
    // them -> 403. A URL typed by the user (`none`) is not cross-site.
    for (site, status) in [("cross-site", 403), ("same-site", 403), ("none", 200)] {
        let r = client
            .get(format!("{base}/identity"))
            .bearer_auth(token)
            .header("Sec-Fetch-Site", site)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status, "Sec-Fetch-Site: {site}");
    }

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

    http_shutdown.shutdown();
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn rejects_algorithm_downgrade_non_ca_and_expired_certs() {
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
    let (dev_rsa, dev_der, non_ca_ica_der) =
        make_ca_and_leaf("Not A CA", "Leaf", IsCa::NoCa, Vec::new());

    let nonce = b"downgrade-nonce!";
    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(nonce);
    signed_data.extend_from_slice(&valid_tls_der);
    let sig = sign_with_donor(&dev_rsa, 1, 1, &signed_data);
    let payload = DeviceAuthMessage {
        challenge: None,
        response: Some(AuthResponse {
            signature: sig,
            client_auth_certificate: dev_der,
            intermediate_certificate: vec![non_ca_ica_der],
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
    let (http_addr, http_shutdown) = spawn_signer_http(donor.addr, None, Some(key_path), None);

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

    http_shutdown.shutdown();
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn non_ascii_bearer_token_authenticates() {
    let (donor, _, _) = FakeDonor::start().await;
    let token = "l\u{f6}senord-123";
    let (http_addr, http_shutdown) = spawn_signer_http(donor.addr, None, None, Some(token.into()));
    let url = format!("http://{http_addr}/identity");
    let client = reqwest::Client::new();
    let ok = client.get(&url).bearer_auth(token).send().await.unwrap();
    assert_eq!(ok.status(), 200);
    let wrong = client
        .get(&url)
        .bearer_auth("l\u{f6}senord-124")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);

    http_shutdown.shutdown();
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn rotated_cert_seen_by_a_slow_sign_replaces_an_earlier_sync() {
    let (donor, cert_v1, _) = FakeDonor::start().await;
    let gate = Arc::new(Semaphore::new(0));
    let (proxy, accepted) = spawn_gated_donor_proxy(donor.addr, Arc::clone(&gate)).await;
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("donor.cert.pem");
    let cert_sync = Arc::new(CertSync::new(Some(cert_path.clone()), None));
    let (http_addr, http_shutdown) = spawn_app(HttpAppConfig {
        signer: Arc::new(RemoteDonorSigner::new(
            proxy.ip().to_string(),
            proxy.port(),
            Duration::from_secs(10),
        )),
        auth_token: None,
        cert_sync: Arc::clone(&cert_sync),
    });

    // The sign request starts first, and stalls before its TLS handshake.
    let pinned = sha256_hex(&cert_v1);
    let sign = tokio::spawn(async move {
        reqwest::Client::new()
            .post(format!("http://{http_addr}/sign"))
            .json(&json!({
                "nonce_b64": BASE64_STANDARD.encode(b"slow-sign"),
                "expected_tls_cert_sha256": pinned,
            }))
            .send()
            .await
            .unwrap()
    });
    let _conn = tokio::time::timeout(Duration::from_secs(5), accepted.acquire())
        .await
        .expect("sign request reached the donor")
        .unwrap();

    // Meanwhile a poll syncs v1, then the donor rotates to v2.
    let direct = RemoteDonorSigner::new(
        donor.addr.ip().to_string(),
        donor.addr.port(),
        Duration::from_secs(5),
    );
    let (_poller_stop, poller_rx) = tokio::sync::watch::channel(false);
    spawn_cert_poller(Arc::new(direct), Duration::ZERO, cert_sync, poller_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&cert_path).unwrap(),
        encode_pem("CERTIFICATE", &cert_v1)
    );
    let cert_v2 = donor.rotate_same_key("donor-v2-slow-sign");
    gate.add_permits(1);

    let resp = sign.await.unwrap();
    assert_eq!(resp.status(), 409);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["cert_synced"], true);
    assert_eq!(
        std::fs::read_to_string(&cert_path).unwrap(),
        encode_pem("CERTIFICATE", &cert_v2)
    );
    http_shutdown.shutdown();
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn rotation_is_reported_even_if_the_cert_file_cannot_be_written() {
    let (donor, cert_v1, tls_pkcs8) = FakeDonor::start().await;
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key.pem");
    std::fs::write(&key_path, encode_pem("PRIVATE KEY", &tls_pkcs8)).unwrap();
    // A directory in place of the file makes every write fail.
    let cert_path = dir.path().join("donor.cert.pem");
    std::fs::create_dir(&cert_path).unwrap();
    let (http_addr, http_shutdown) =
        spawn_signer_http(donor.addr, Some(cert_path), Some(key_path.clone()), None);
    let sign = || {
        reqwest::Client::new()
            .post(format!("http://{http_addr}/sign"))
            .json(&json!({
                "nonce_b64": BASE64_STANDARD.encode(b"unwritable"),
                "expected_tls_cert_sha256": sha256_hex(&cert_v1),
            }))
            .send()
    };
    donor.rotate_same_key("donor-v2-unwritable");

    let resp = sign().await.unwrap();
    assert_eq!(resp.status(), 409);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "tls_cert_rotated");
    assert_eq!(body["cert_synced"], false);

    // The key pin is still enforced on this path.
    let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    std::fs::write(&key_path, other.serialize_pem()).unwrap();
    let resp = sign().await.unwrap();
    assert_eq!(resp.status(), 503);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "tls_key_mismatch");

    http_shutdown.shutdown();
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn signs_a_challenge_without_a_sender_nonce() {
    let (donor, _, _) = FakeDonor::start().await;
    let (http_addr, http_shutdown) = spawn_signer_http(donor.addr, None, None, None);
    let no_nonce = DeviceAuthMessage {
        challenge: Some(AuthChallenge {
            signature_algorithm: None,
            sender_nonce: None,
            // The fake donor cannot sign with SHA1, the default.
            hash_algorithm: Some(HashAlgorithm::Sha256 as i32),
        }),
        response: None,
        error: None,
    }
    .encode_to_vec();
    let resp = reqwest::Client::new()
        .post(format!("http://{http_addr}/sign"))
        .json(&json!({ "challenge_b64": BASE64_STANDARD.encode(no_nonce) }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    http_shutdown.shutdown();
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn donor_replies_that_fail_verification_are_refused() {
    fn edit(msg: &mut CastMessage, change: fn(&mut DeviceAuthMessage)) {
        let payload = msg.payload_binary.take().unwrap();
        let mut auth = DeviceAuthMessage::decode(payload.as_slice()).unwrap();
        change(&mut auth);
        msg.payload_binary = Some(auth.encode_to_vec());
    }
    let (donor, _, _) = FakeDonor::start().await;
    let signer = RemoteDonorSigner::new(
        donor.addr.ip().to_string(),
        donor.addr.port(),
        Duration::from_secs(5),
    );
    let cases: [(Tamper, &str); 5] = [
        (
            |msg| {
                edit(msg, |auth| {
                    auth.response.as_mut().unwrap().sender_nonce = Some(b"other".to_vec());
                });
            },
            "nonce=false sig=true chain=true",
        ),
        (
            |msg| {
                edit(msg, |auth| {
                    auth.response.as_mut().unwrap().sender_nonce = None
                })
            },
            "nonce=false sig=true chain=true",
        ),
        (
            |msg| {
                edit(msg, |auth| {
                    auth.response.as_mut().unwrap().signature[0] ^= 0xff;
                });
            },
            "nonce=true sig=false chain=true",
        ),
        (
            |msg| {
                edit(msg, |auth| {
                    auth.response = None;
                    auth.error = Some(vibecast_proto::AuthError::default());
                });
            },
            "AuthError",
        ),
        (
            |msg| msg.namespace = "urn:x-cast:com.example".into(),
            "non-deviceauth",
        ),
    ];
    for (tamper, expected) in cases {
        donor.state.write().unwrap().tamper = Some(tamper);
        let err = signer
            .sign_nonce(b"tampered-nonce", 1, 1, None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, SignerError::Donor(msg) if msg.contains(expected)),
            "expected {expected:?}, got {err:?}"
        );
    }
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn self_test_fails_if_the_donor_does_not_match_the_sync_key() {
    let (donor, _, tls_pkcs8) = FakeDonor::start().await;
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key.pem");
    let run = || {
        run_self_test(
            "127.0.0.1",
            donor.addr.port(),
            Duration::from_secs(5),
            Some(key_path.clone()),
        )
    };
    std::fs::write(&key_path, encode_pem("PRIVATE KEY", &tls_pkcs8)).unwrap();
    run().await.unwrap();

    let (other_rsa, _) = rsa_key_pair_and_rcgen();
    let other_pkcs8 = other_rsa.as_der().unwrap();
    std::fs::write(&key_path, encode_pem("PRIVATE KEY", other_pkcs8.as_ref())).unwrap();
    let err = run().await.unwrap_err().to_string();
    assert!(err.contains("tls_key_mismatch"), "{err}");
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn self_test_reports_a_donor_failure_during_the_rotation_check() {
    let (donor, _, _) = FakeDonor::start().await;
    // 3 sequential + 3 concurrent + 1 CRL exchange succeed; the donor then hangs.
    let (proxy, _) = spawn_gated_donor_proxy(donor.addr, Arc::new(Semaphore::new(7))).await;
    let err = run_self_test(
        &proxy.ip().to_string(),
        proxy.port(),
        Duration::from_secs(1),
        None,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("timeout"), "donor error was hidden: {err}");
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn bootstrap_adb_key_cert_out_requires_donor_host_before_writing_key() {
    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    std::fs::write(&empty_cfg, "").unwrap();
    let key_out = dir.path().join("device.key.pem");
    let cert_out = dir.path().join("donor.cert.pem");

    let output = isolated_signer_cmd(&empty_cfg)
        .args([
            "--bootstrap-adb-key",
            "--key-out",
            key_out.to_str().unwrap(),
            "--cert-out",
            cert_out.to_str().unwrap(),
        ])
        .output()
        .await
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

#[test]
fn intermediate_ca_key_usage_extension_enforced() {
    let pkcs1 = SignatureAlgorithm::RsassaPkcs1v15 as i32;
    let sha256 = HashAlgorithm::Sha256 as i32;
    let (_, tls_rcgen) = rsa_key_pair_and_rcgen();
    let tls_der = make_tls_cert("donor-ku", &tls_rcgen);
    let nonce = b"key-usage-nonce!";
    let mut signed_data = Vec::with_capacity(nonce.len() + tls_der.len());
    signed_data.extend_from_slice(nonce);
    signed_data.extend_from_slice(&tls_der);

    let make_chain = |key_usages: Vec<KeyUsagePurpose>| {
        let (dev_rsa, dev_der, ica_der) = make_ca_and_leaf(
            "KU Test ICA",
            "KU Test Leaf",
            IsCa::Ca(BasicConstraints::Unconstrained),
            key_usages,
        );

        DeviceAuthMessage {
            challenge: None,
            response: Some(AuthResponse {
                signature: sign_with_donor(&dev_rsa, pkcs1, sha256, &signed_data),
                client_auth_certificate: dev_der,
                intermediate_certificate: vec![ica_der],
                signature_algorithm: Some(pkcs1),
                sender_nonce: Some(nonce.to_vec()),
                hash_algorithm: Some(sha256),
                crl: None,
            }),
            error: None,
        }
        .encode_to_vec()
    };

    // CA=true + KeyUsage(key_cert_sign) -> ACCEPTED.
    let ok_payload = make_chain(vec![KeyUsagePurpose::KeyCertSign]);
    let s_ok = verify_device_auth_response_for_challenge(
        &ok_payload,
        nonce,
        &tls_der,
        Some((pkcs1, sha256)),
    )
    .unwrap();
    assert!(s_ok.signature_verified);
    assert!(s_ok.chain_verified);

    // CA=true + KeyUsage(digital_signature) (missing key_cert_sign) -> REJECTED.
    let bad_payload = make_chain(vec![KeyUsagePurpose::DigitalSignature]);
    let s_bad = verify_device_auth_response_for_challenge(
        &bad_payload,
        nonce,
        &tls_der,
        Some((pkcs1, sha256)),
    )
    .unwrap();
    assert!(s_bad.signature_verified);
    assert!(!s_bad.chain_verified);
}

fn isolated_signer_cmd(empty_cfg: &std::path::Path) -> tokio::process::Command {
    let mut cmd = signer_cmd_without_config();
    cmd.arg("--config").arg(empty_cfg);
    cmd
}

fn signer_cmd_without_config() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_vibecast-signer"));
    for (k, _) in std::env::vars_os() {
        if k.to_str().is_some_and(|s| s.starts_with("CAST_SIGNER_")) {
            cmd.env_remove(k);
        }
    }
    cmd.kill_on_drop(true);
    cmd
}

#[cfg(unix)]
#[tokio::test]
async fn cli_unreachable_default_config_is_not_fatal_and_keeps_stdout_json() {
    let (donor, cert_v1, _) = FakeDonor::start().await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".vibecast")).unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("gone"),
        dir.path().join(".vibecast/signer.toml"),
    )
    .unwrap();

    let out = tokio::time::timeout(
        Duration::from_secs(10),
        signer_cmd_without_config()
            .env("HOME", dir.path())
            .env_remove("RUST_LOG")
            .args(["--sync-tls", "--donor-host", "127.0.0.1", "--donor-port"])
            .arg(donor.addr.port().to_string())
            .arg("--cert-out")
            .arg(dir.path().join("donor.cert.pem"))
            .output(),
    )
    .await
    .expect("sync-tls timed out")
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "sync-tls failed: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["tls_cert_sha256"], sha256_hex(&cert_v1));
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn cli_sync_tls_and_self_test_against_fake_donor() {
    let (donor, cert_v1, tls_pkcs8) = FakeDonor::start().await;
    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    let key_path = dir.path().join("device.key.pem");
    let cert_path = dir.path().join("donor.cert.pem");
    std::fs::write(&empty_cfg, "").unwrap();
    std::fs::write(&key_path, encode_pem("PRIVATE KEY", &tls_pkcs8)).unwrap();

    // --sync-tls with matching --key-path exits 0 and writes cert PEM.
    let out_sync = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .args([
                "--sync-tls",
                "--donor-host",
                "127.0.0.1",
                "--donor-port",
                &donor.addr.port().to_string(),
                "--cert-out",
                cert_path.to_str().unwrap(),
                "--key-path",
                key_path.to_str().unwrap(),
            ])
            .output(),
    )
    .await
    .expect("sync-tls timed out")
    .unwrap();
    assert!(
        out_sync.status.success(),
        "sync-tls failed: {}",
        String::from_utf8_lossy(&out_sync.stderr)
    );
    let sync_json: serde_json::Value = serde_json::from_slice(&out_sync.stdout).unwrap();
    assert_eq!(sync_json["updated"], true);
    assert_eq!(sync_json["tls_cert_sha256"], sha256_hex(&cert_v1));
    let cert_v1_pem = encode_pem("CERTIFICATE", &cert_v1);
    assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), cert_v1_pem);

    // --self-test exits 0 with JSON containing status: "ok".
    let out_selftest = tokio::time::timeout(
        Duration::from_secs(15),
        isolated_signer_cmd(&empty_cfg)
            .args([
                "--self-test",
                "--donor-host",
                "127.0.0.1",
                "--donor-port",
                &donor.addr.port().to_string(),
            ])
            .output(),
    )
    .await
    .expect("self-test timed out")
    .unwrap();
    assert!(
        out_selftest.status.success(),
        "self-test failed: {}",
        String::from_utf8_lossy(&out_selftest.stderr)
    );
    let selftest_json: serde_json::Value = serde_json::from_slice(&out_selftest.stdout).unwrap();
    assert_eq!(selftest_json["status"], "ok");
    assert_eq!(selftest_json["sequential_ok"], 3);
    assert_eq!(selftest_json["concurrent_ok"], 3);
    assert_eq!(selftest_json["rotation_detection_ok"], true);
    assert_eq!(selftest_json["http_health_ready"], true);
    assert_eq!(selftest_json["http_sign_verified"], true);

    // --sync-tls with mismatched key exits non-zero and does NOT overwrite cert_path.
    let _cert_v2 = donor.rotate_new_key("donor-cli-mismatch");
    let out_mismatch = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .args([
                "--sync-tls",
                "--donor-host",
                "127.0.0.1",
                "--donor-port",
                &donor.addr.port().to_string(),
                "--cert-out",
                cert_path.to_str().unwrap(),
                "--key-path",
                key_path.to_str().unwrap(),
            ])
            .output(),
    )
    .await
    .expect("sync-tls mismatch timed out")
    .unwrap();
    assert!(!out_mismatch.status.success());
    assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), cert_v1_pem);

    // Without --key-path, --sync-tls pins with the configured sync_key_path.
    let out_sync_key = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .env("CAST_SIGNER_SYNC_KEY_PATH", &key_path)
            .args([
                "--sync-tls",
                "--donor-host",
                "127.0.0.1",
                "--donor-port",
                &donor.addr.port().to_string(),
                "--cert-out",
                cert_path.to_str().unwrap(),
            ])
            .output(),
    )
    .await
    .expect("sync-tls with sync_key_path timed out")
    .unwrap();
    assert!(!out_sync_key.status.success());
    assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), cert_v1_pem);

    let _ = donor.shutdown.send(());
}

#[cfg(unix)]
#[tokio::test]
async fn cli_serve_health_key_mismatch_and_sigterm_shutdown() {
    let (donor, cert_v1, tls_pkcs8) = FakeDonor::start().await;
    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    let key_path = dir.path().join("device.key.pem");
    let token_path = dir.path().join("signer.token");
    std::fs::write(&empty_cfg, "").unwrap();
    std::fs::write(&key_path, encode_pem("PRIVATE KEY", &tls_pkcs8)).unwrap();
    let token = load_or_create_token_file(&token_path).unwrap();

    let listen_port = free_port();

    let stderr_path = dir.path().join("signer.stderr.log");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let read_stderr = || std::fs::read_to_string(&stderr_path).unwrap_or_default();

    let mut child = isolated_signer_cmd(&empty_cfg)
        .args([
            "--serve",
            "--donor-host",
            "127.0.0.1",
            "--donor-port",
            &donor.addr.port().to_string(),
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            &listen_port.to_string(),
            "--token-file",
            token_path.to_str().unwrap(),
            "--sync-key-path",
            key_path.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file))
        .spawn()
        .unwrap();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let health_url = format!("http://127.0.0.1:{listen_port}/health");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let ready_json = loop {
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "vibecast-signer --serve exited prematurely: {status}\nstderr:\n{}",
                read_stderr()
            );
        }
        match client.get(&health_url).bearer_auth(&token).send().await {
            Ok(resp) if resp.status() == 200 => {
                break resp.json::<serde_json::Value>().await.unwrap()
            }
            _ if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => panic!(
                "timed out waiting for /health 200: {err}\nstderr:\n{}",
                read_stderr()
            ),
            Ok(resp) => panic!(
                "timed out waiting for /health 200, last status: {}\nstderr:\n{}",
                resp.status(),
                read_stderr()
            ),
        }
    };
    assert_eq!(ready_json["ready"], true);
    assert_eq!(ready_json["tls_cert_sha256"], sha256_hex(&cert_v1));

    // Donor rotates to a mismatched key -> /health returns 503.
    let _cert_v2 = donor.rotate_new_key("donor-serve-wrong-key");
    let mismatch_resp = client
        .get(&health_url)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_resp.status(), 503);
    let mismatch_json: serde_json::Value = mismatch_resp.json().await.unwrap();
    assert_eq!(mismatch_json["ready"], false);
    assert_eq!(mismatch_json["error"], "tls_key_mismatch");

    // Clean SIGTERM shutdown exits 0, even while a client stalls mid-request.
    let mut stalled = tokio::net::TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut stalled, b"GET /health HT")
        .await
        .unwrap();
    let pid = child.id().expect("spawned signer has pid");
    let kill_status = tokio::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await
        .unwrap();
    assert!(kill_status.success(), "kill -TERM failed: {kill_status}");
    let exit_status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("signer did not exit promptly after SIGTERM")
        .unwrap();
    assert!(
        exit_status.success(),
        "expected clean exit on SIGTERM, got {exit_status}"
    );

    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn cli_serve_starts_with_donor_down_and_syncs_cert_once_it_is_up() {
    let donor_port = free_port();
    let listen_port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    let cert_path = dir.path().join("donor.cert.pem");
    std::fs::write(&empty_cfg, "").unwrap();

    // Nothing listens on donor_port yet: the first cert sync fails.
    let mut child = isolated_signer_cmd(&empty_cfg)
        .args([
            "--serve",
            "--donor-host",
            "127.0.0.1",
            "--donor-port",
            &donor_port.to_string(),
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            &listen_port.to_string(),
            "--sync-cert-path",
            cert_path.to_str().unwrap(),
            "--cert-poll-seconds",
            "0.1",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    // The signer still comes up and listens.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::net::TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .is_err()
    {
        assert!(
            child.try_wait().unwrap().is_none(),
            "signer exited with the donor down"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "signer never listened"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!cert_path.exists());

    // Once the donor is up, the background poller writes its cert.
    let (donor, cert_v1, _) = FakeDonor::start_on(donor_port).await;
    let want = encode_pem("CERTIFICATE", &cert_v1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(&cert_path).ok().as_deref() != Some(want.as_str()) {
        assert!(child.try_wait().unwrap().is_none(), "signer exited");
        assert!(
            tokio::time::Instant::now() < deadline,
            "cert never synced after the donor came up"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    child.kill().await.unwrap();
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn cli_serve_exits_on_missing_sync_key_even_with_donor_down() {
    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    std::fs::write(&empty_cfg, "").unwrap();

    // Nothing listens on the donor port, and the key file does not exist:
    // the outage is tolerated, the missing key is not.
    let out = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .args([
                "--serve",
                "--donor-host",
                "127.0.0.1",
                "--donor-port",
                &free_port().to_string(),
                "--listen-host",
                "127.0.0.1",
                "--listen-port",
                &free_port().to_string(),
                "--sync-cert-path",
                dir.path().join("donor.cert.pem").to_str().unwrap(),
                "--sync-key-path",
                dir.path().join("missing.key.pem").to_str().unwrap(),
            ])
            .output(),
    )
    .await
    .expect("signer kept running with a missing --sync-key-path")
    .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("failed to load local TLS private key"),
        "unexpected failure: {stderr}"
    );
}

#[tokio::test]
async fn cli_serve_still_exits_on_startup_key_mismatch() {
    let (donor, _cert_v1, _) = FakeDonor::start().await;
    let (other_rsa, _) = rsa_key_pair_and_rcgen();
    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    let key_path = dir.path().join("device.key.pem");
    let cert_path = dir.path().join("donor.cert.pem");
    let listen_port = free_port();
    std::fs::write(&empty_cfg, "").unwrap();
    std::fs::write(
        &key_path,
        encode_pem("PRIVATE KEY", other_rsa.as_der().unwrap().as_ref()),
    )
    .unwrap();

    // The donor is reachable but its TLS key is not ours: a config error, not
    // an outage, so the signer must refuse to start rather than retry forever.
    let out = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .args([
                "--serve",
                "--donor-host",
                "127.0.0.1",
                "--donor-port",
                &donor.addr.port().to_string(),
                "--listen-host",
                "127.0.0.1",
                "--listen-port",
                &listen_port.to_string(),
                "--sync-cert-path",
                cert_path.to_str().unwrap(),
                "--sync-key-path",
                key_path.to_str().unwrap(),
            ])
            .output(),
    )
    .await
    .expect("signer kept running with a mismatched --sync-key-path")
    .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("does not match local key"),
        "unexpected failure: {stderr}"
    );
    assert!(!cert_path.exists());

    let _ = donor.shutdown.send(());
}

#[cfg(unix)]
#[tokio::test]
async fn cli_bootstrap_adb_key_with_fake_adb() {
    use std::os::unix::fs::PermissionsExt;
    use vibecast_signer::keys::key_spki_sha256;

    let (rsa_kp, _) = rsa_key_pair_and_rcgen();
    let pkcs8_der = rsa_kp.as_der().unwrap();
    let expected_pem = encode_pem("PRIVATE KEY", pkcs8_der.as_ref());

    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    let ref_key = dir.path().join("ref.key.pem");
    let key_out = dir.path().join("bootstrapped.key.pem");
    let conf_path = dir.path().join("cast_shell.conf.large");
    let fake_bin = dir.path().join("bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    std::fs::write(&empty_cfg, "").unwrap();
    std::fs::write(&ref_key, &expected_pem).unwrap();
    let expected_spki = key_spki_sha256(&ref_key).unwrap();
    std::fs::write(
        &conf_path,
        json!({ "pkcs8-rsa-private-key": expected_pem }).to_string(),
    )
    .unwrap();

    let expected_remote_cmd = format!("su -c \"cat {DEFAULT_CAST_SHELL_CONF_PATH}\"");
    let escaped_expected_cmd = expected_remote_cmd.replace('\'', "'\\''");
    let escaped_conf = conf_path.to_str().unwrap().replace('\'', "'\\''");
    let fake_adb = fake_bin.join("adb");
    std::fs::write(
        &fake_adb,
        format!(
            "#!/bin/sh\nif [ \"$1\" != \"-s\" ] || [ \"$2\" != \"FAKE123\" ] || [ \"$3\" != \"shell\" ] || [ \"$4\" != '{escaped_expected_cmd}' ]; then\n  echo \"unexpected args: $*\" >&2\n  exit 2\nfi\nif read -r _; then\n  exit 3\nfi\ncat '{escaped_conf}'\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_adb, std::fs::Permissions::from_mode(0o755)).unwrap();

    let new_path = {
        let mut paths = vec![fake_bin];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        std::env::join_paths(paths).unwrap()
    };

    // As in a `while read` loop over serials: `adb` must not consume the rest.
    let serials = dir.path().join("serials.txt");
    std::fs::write(&serials, "NEXT456\n").unwrap();
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .stdin(std::fs::File::open(&serials).unwrap())
            .env("PATH", &new_path)
            .args([
                "--bootstrap-adb-key",
                "--key-out",
                key_out.to_str().unwrap(),
                "--adb-serial",
                "FAKE123",
            ])
            .output(),
    )
    .await
    .expect("bootstrap-adb-key timed out")
    .unwrap();
    assert!(
        output.status.success(),
        "bootstrap-adb-key failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["key"]["key_type"], "RSA");
    assert_eq!(report["key"]["key_bits"], 2048);
    assert_eq!(report["key"]["subject_public_key_sha256"], expected_spki);
    assert_eq!(report["key"]["key_path"], key_out.display().to_string());

    let mode = std::fs::metadata(&key_out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(std::fs::read_to_string(&key_out).unwrap(), expected_pem);
    assert_eq!(key_spki_sha256(&key_out).unwrap(), expected_spki);

    // A key that does not match the donor's certificate must not replace a good one.
    let (donor, donor_cert, donor_pkcs8) = FakeDonor::start().await;
    let good_pem = encode_pem("PRIVATE KEY", &donor_pkcs8);
    std::fs::write(&key_out, &good_pem).unwrap();
    let cert_out = dir.path().join("donor.cert.pem");
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .env("PATH", &new_path)
            .args(["--bootstrap-adb-key", "--adb-serial", "FAKE123"])
            .args(["--donor-host", "127.0.0.1", "--donor-port"])
            .arg(donor.addr.port().to_string())
            .arg("--key-out")
            .arg(&key_out)
            .arg("--cert-out")
            .arg(&cert_out)
            .output(),
    )
    .await
    .expect("bootstrap-adb-key timed out")
    .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not match local key"));
    // Not `assert_eq!`: a failure must not print the key.
    assert!(
        std::fs::read_to_string(&key_out).unwrap() == good_pem,
        "good key was replaced"
    );
    assert!(!cert_out.exists());

    // With the donor's own key, both files are written.
    std::fs::write(
        &conf_path,
        json!({ "pkcs8-rsa-private-key": good_pem }).to_string(),
    )
    .unwrap();
    std::fs::remove_file(&key_out).unwrap();
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .env("PATH", &new_path)
            .args(["--bootstrap-adb-key", "--adb-serial", "FAKE123"])
            .args(["--donor-host", "127.0.0.1", "--donor-port"])
            .arg(donor.addr.port().to_string())
            .arg("--key-out")
            .arg(&key_out)
            .arg("--cert-out")
            .arg(&cert_out)
            .output(),
    )
    .await
    .expect("bootstrap-adb-key timed out")
    .unwrap();
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["cert"]["tls_cert_sha256"], sha256_hex(&donor_cert));
    assert!(std::fs::read_to_string(&key_out).unwrap() == good_pem);
    assert_eq!(
        std::fs::read_to_string(&cert_out).unwrap(),
        encode_pem("CERTIFICATE", &donor_cert)
    );

    // A failing `adb` is reported with its own words.
    std::fs::write(
        &fake_adb,
        "#!/bin/sh\necho 'error: device unauthorized' >&2\nexit 1\n",
    )
    .unwrap();
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        isolated_signer_cmd(&empty_cfg)
            .env("PATH", &new_path)
            .arg("--bootstrap-adb-key")
            .arg("--key-out")
            .arg(&key_out)
            .output(),
    )
    .await
    .expect("bootstrap-adb-key timed out")
    .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("device unauthorized"), "{stderr}");
    let _ = donor.shutdown.send(());
}

#[tokio::test]
async fn cli_serve_survives_clients_that_hold_connections_open() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listen_port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let empty_cfg = dir.path().join("empty.toml");
    std::fs::write(&empty_cfg, "").unwrap();
    let stderr_path = dir.path().join("signer.stderr.log");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let read_stderr = || std::fs::read_to_string(&stderr_path).unwrap_or_default();
    let mut child = isolated_signer_cmd(&empty_cfg)
        .args([
            "--serve",
            "--donor-host",
            "127.0.0.1",
            "--donor-port",
            "1",
            "--listen-port",
            &listen_port.to_string(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file))
        .spawn()
        .unwrap();
    let connect = || tokio::net::TcpStream::connect(("127.0.0.1", listen_port));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while connect().await.is_err() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "signer exited\nstderr:\n{}",
            read_stderr()
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "signer never listened\nstderr:\n{}",
            read_stderr()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // One client never finishes its body, the others never send a request.
    let mut slow_body = connect().await.unwrap();
    slow_body
        .write_all(b"POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9\r\n\r\n{")
        .await
        .unwrap();
    let mut held = vec![slow_body];
    for _ in 0..80 {
        match connect().await {
            Ok(conn) => held.push(conn),
            Err(err) => panic!(
                "{err}; signer exit status: {:?}\nstderr:\n{}",
                child.try_wait(),
                read_stderr()
            ),
        }
    }

    // The signer refuses connections above its cap at once.
    let mut byte = [0u8; 1];
    let last = held.last_mut().unwrap();
    let refused = tokio::time::timeout(Duration::from_secs(2), last.read(&mut byte)).await;
    assert!(
        matches!(refused, Ok(Ok(0) | Err(_))),
        "connection above the cap stayed open"
    );

    // It drops the rest by itself, so it can serve again.
    let mut rest = Vec::new();
    let mut slow_body = held.remove(0);
    let closed = tokio::time::timeout(Duration::from_secs(8), slow_body.read_to_end(&mut rest));
    closed.await.expect("slow request stayed open").unwrap();
    let answer = String::from_utf8_lossy(&rest);
    assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    for conn in &mut held {
        let closed = tokio::time::timeout(Duration::from_secs(8), conn.read_to_end(&mut rest));
        assert!(closed.await.is_ok(), "idle connection stayed open");
    }
    let health = reqwest::get(format!("http://127.0.0.1:{listen_port}/health"))
        .await
        .unwrap();
    assert_eq!(
        health.status(),
        503,
        "donor is down, but the signer answers"
    );
    child.kill().await.unwrap();
}

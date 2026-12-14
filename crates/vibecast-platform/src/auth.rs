//! Pluggable TLS identity and Cast device-authentication providers.
//!
//! [`IdentityProvider`] decouples how `vibecast-platform` sources TLS key/cert
//! material and signs Cast `AuthChallenge` messages from the transport layer:
//! - [`ManifestIdentityProvider`] wraps the default static `certs.json` manifest
//!   via [`CertificateStore`].
//! - [`ExternalIdentityProvider`] talks to a local loopback HTTP bridge exposing
//!   `GET /identity` and `POST /sign`.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::prelude::{Engine, BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use vibecast_cast::{DeviceAuthFuture, DeviceAuthSigner};
use vibecast_security::{AuthErrorType, CertificateBundle, CertificateStore};

use crate::PlatformError;

/// Source of active TLS certificate material and optional dynamic challenge signing.
#[async_trait]
pub trait IdentityProvider: Send + Sync + std::fmt::Debug {
    /// Current active certificate bundle (TLS peer cert/key + fallback device auth).
    fn active_bundle(&self) -> CertificateBundle;

    /// Optional dynamic device-auth signer overriding static bundle signatures.
    fn signer(&self) -> Option<Arc<dyn DeviceAuthSigner>>;

    /// Optional signal fired when an immediate identity refresh is requested
    /// (for example when an external bridge reports certificate rotation).
    fn rotation_notify(&self) -> Option<Arc<Notify>>;

    /// Refresh identity material if needed; returns `Some(new_bundle)` when rotated.
    async fn refresh(&self) -> Result<Option<CertificateBundle>, PlatformError>;
}

/// Default [`IdentityProvider`] backed by a static `certs.json` [`CertificateStore`].
#[derive(Debug)]
pub struct ManifestIdentityProvider {
    store: Mutex<CertificateStore>,
}

impl ManifestIdentityProvider {
    /// Wrap an already-loaded [`CertificateStore`].
    #[must_use]
    pub fn new(store: CertificateStore) -> Self {
        Self {
            store: Mutex::new(store),
        }
    }
}

#[async_trait]
impl IdentityProvider for ManifestIdentityProvider {
    fn active_bundle(&self) -> CertificateBundle {
        self.store
            .lock()
            .expect("certificate store mutex poisoned")
            .active_bundle()
            .clone()
    }

    fn signer(&self) -> Option<Arc<dyn DeviceAuthSigner>> {
        None
    }

    fn rotation_notify(&self) -> Option<Arc<Notify>> {
        None
    }

    async fn refresh(&self) -> Result<Option<CertificateBundle>, PlatformError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut store = self.store.lock().expect("certificate store mutex poisoned");
        Ok(store.rotate_if_needed(now)?.cloned())
    }
}

/// Settings for connecting to an external loopback HTTP identity/signing bridge.
#[derive(Clone)]
pub struct ExternalAuthConfig {
    /// Loopback HTTP base URL (e.g. `http://127.0.0.1:8011`).
    pub url: String,
    /// Optional local PEM private-key file paired with the bridge's TLS cert.
    pub tls_key: Option<PathBuf>,
    /// Optional shared bearer token sent in `Authorization: Bearer ...`.
    pub bearer_token: Option<String>,
    /// Allow signing when the active TLS peer cert differs from the signer's cert.
    pub allow_cert_mismatch: bool,
}

impl std::fmt::Debug for ExternalAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalAuthConfig")
            .field("url", &self.url)
            .field("tls_key", &self.tls_key)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("allow_cert_mismatch", &self.allow_cert_mismatch)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct ExternalIdentityResponse {
    tls_cert_pem: String,
    #[serde(default)]
    tls_key_pem: Option<String>,
    #[serde(default)]
    crl_b64: Option<String>,
}

#[derive(Serialize)]
struct ExternalSignRequest {
    challenge_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_tls_cert_sha256: Option<String>,
}

#[derive(Deserialize)]
struct ExternalSignResponse {
    response_b64: String,
}

/// [`IdentityProvider`] backed by a loopback HTTP bridge (`GET /identity` + `POST /sign`).
pub struct ExternalIdentityProvider {
    http: reqwest::Client,
    base_url: String,
    local_tls_key: Option<PathBuf>,
    bearer_token: Option<String>,
    bundle: RwLock<CertificateBundle>,
    rotation_notify: Arc<Notify>,
    signer: Arc<dyn DeviceAuthSigner>,
}

impl std::fmt::Debug for ExternalIdentityProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalIdentityProvider")
            .field("base_url", &self.base_url)
            .field("has_local_tls_key", &self.local_tls_key.is_some())
            .field("has_bearer_token", &self.bearer_token.is_some())
            .finish_non_exhaustive()
    }
}

impl ExternalIdentityProvider {
    /// Validate `config`, fetch initial identity material from `GET /identity`,
    /// and construct a ready-to-use provider.
    pub async fn connect(
        http: reqwest::Client,
        config: ExternalAuthConfig,
    ) -> Result<Self, PlatformError> {
        let base_url = normalize_loopback_base_url(&config.url)?;
        let initial_bundle = fetch_external_bundle(
            &http,
            &base_url,
            config.tls_key.as_deref(),
            config.bearer_token.as_deref(),
        )
        .await?;
        let rotation_notify = Arc::new(Notify::new());
        let signer: Arc<dyn DeviceAuthSigner> = Arc::new(ExternalHttpSigner {
            http: http.clone(),
            sign_url: format!("{base_url}/sign"),
            bearer_token: config.bearer_token.clone(),
            allow_cert_mismatch: config.allow_cert_mismatch,
            rotation_notify: Arc::clone(&rotation_notify),
        });
        Ok(Self {
            http,
            base_url,
            local_tls_key: config.tls_key,
            bearer_token: config.bearer_token,
            bundle: RwLock::new(initial_bundle),
            rotation_notify,
            signer,
        })
    }
}

#[async_trait]
impl IdentityProvider for ExternalIdentityProvider {
    fn active_bundle(&self) -> CertificateBundle {
        self.bundle
            .read()
            .expect("identity bundle rwlock poisoned")
            .clone()
    }

    fn signer(&self) -> Option<Arc<dyn DeviceAuthSigner>> {
        Some(Arc::clone(&self.signer))
    }

    fn rotation_notify(&self) -> Option<Arc<Notify>> {
        Some(Arc::clone(&self.rotation_notify))
    }

    async fn refresh(&self) -> Result<Option<CertificateBundle>, PlatformError> {
        let next = fetch_external_bundle(
            &self.http,
            &self.base_url,
            self.local_tls_key.as_deref(),
            self.bearer_token.as_deref(),
        )
        .await?;
        let mut guard = self.bundle.write().expect("identity bundle rwlock poisoned");
        if guard.peer_cert_der == next.peer_cert_der && guard.peer_key_pem == next.peer_key_pem {
            return Ok(None);
        }
        *guard = next.clone();
        Ok(Some(next))
    }
}

struct ExternalHttpSigner {
    http: reqwest::Client,
    sign_url: String,
    bearer_token: Option<String>,
    allow_cert_mismatch: bool,
    rotation_notify: Arc<Notify>,
}

impl std::fmt::Debug for ExternalHttpSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalHttpSigner")
            .field("sign_url", &self.sign_url)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("allow_cert_mismatch", &self.allow_cert_mismatch)
            .finish()
    }
}

impl DeviceAuthSigner for ExternalHttpSigner {
    fn sign(&self, challenge_payload: Vec<u8>, peer_cert_der: Vec<u8>) -> DeviceAuthFuture<'_> {
        Box::pin(async move {
            let expected_tls_cert_sha256 = if self.allow_cert_mismatch {
                None
            } else {
                use sha2::{Digest, Sha256};
                Some(hex::encode(Sha256::digest(&peer_cert_der)))
            };
            let request = ExternalSignRequest {
                challenge_b64: BASE64_STANDARD.encode(&challenge_payload),
                expected_tls_cert_sha256,
            };
            let mut req_builder = self
                .http
                .post(&self.sign_url)
                .timeout(Duration::from_secs(5))
                .json(&request);
            if let Some(token) = &self.bearer_token {
                req_builder = req_builder.bearer_auth(token);
            }
            let response = match req_builder.send().await {
                Ok(resp) => resp,
                Err(error) => {
                    tracing::warn!(%error, "external device-auth signer request failed");
                    return Err(AuthErrorType::InternalError);
                }
            };

            let status = response.status();
            if status == reqwest::StatusCode::CONFLICT {
                tracing::warn!("external signer reported certificate rotation (409); scheduling refresh");
                self.rotation_notify.notify_one();
                return Err(AuthErrorType::InternalError);
            }
            if !status.is_success() {
                tracing::warn!(status = %status, "external device-auth signer returned error");
                return Err(AuthErrorType::InternalError);
            }
            let body: ExternalSignResponse = match response.json().await {
                Ok(parsed) => parsed,
                Err(error) => {
                    tracing::warn!(%error, "invalid JSON from external device-auth signer");
                    return Err(AuthErrorType::InternalError);
                }
            };
            BASE64_STANDARD.decode(&body.response_b64).map_err(|error| {
                tracing::warn!(%error, "invalid response_b64 from external device-auth signer");
                AuthErrorType::InternalError
            })
        })
    }
}

fn normalize_loopback_base_url(raw: &str) -> Result<String, PlatformError> {
    let parsed = reqwest::Url::parse(raw)
        .map_err(|err| PlatformError::AuthProvider(format!("invalid auth URL `{raw}`: {err}")))?;
    if parsed.scheme() != "http" {
        return Err(PlatformError::AuthProvider(
            "external auth URL must use http://".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| PlatformError::AuthProvider("external auth URL missing host".into()))?;
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(PlatformError::AuthProvider(
            "external auth URL host must be loopback".into(),
        ));
    }
    Ok(raw.trim_end_matches('/').to_string())
}

async fn fetch_external_bundle(
    http: &reqwest::Client,
    base_url: &str,
    local_tls_key: Option<&std::path::Path>,
    bearer_token: Option<&str>,
) -> Result<CertificateBundle, PlatformError> {
    let url = format!("{base_url}/identity");
    let mut req = http.get(&url).timeout(Duration::from_secs(5));
    if let Some(token) = bearer_token {
        req = req.bearer_auth(token);
    }
    let response = req
        .send()
        .await
        .map_err(|err| PlatformError::AuthProvider(format!("request to `{url}` failed: {err}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(PlatformError::AuthProvider(format!(
            "`{url}` returned HTTP {status}"
        )));
    }
    let body: ExternalIdentityResponse = response.json().await.map_err(|err| {
        PlatformError::AuthProvider(format!("invalid JSON from `{url}`: {err}"))
    })?;

    let key_pem = match local_tls_key {
        Some(path) => std::fs::read(path).map_err(|err| {
            PlatformError::AuthProvider(format!(
                "reading external auth TLS key {}: {err}",
                path.display()
            ))
        })?,
        None => {
            if bearer_token.is_none() {
                return Err(PlatformError::AuthProvider(
                    "receiving `tls_key_pem` over HTTP requires `auth.token_file` (`--auth-token-file`)"
                        .into(),
                ));
            }
            body.tls_key_pem.map(String::into_bytes).ok_or_else(|| {
                PlatformError::AuthProvider(
                    "external auth requires local `tls_key` or `tls_key_pem` from /identity"
                        .into(),
                )
            })?
        }
    };
    let crl = body
        .crl_b64
        .map(|encoded| {
            BASE64_STANDARD.decode(encoded).map_err(|err| {
                PlatformError::AuthProvider(format!("invalid crl_b64 from `{url}`: {err}"))
            })
        })
        .transpose()?;

    Ok(CertificateBundle::from_tls_pem(
        body.tls_cert_pem.into_bytes(),
        key_pem,
        crl,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::State,
        http::{header, HeaderMap, StatusCode},
        routing::{get, post},
        Json, Router,
    };

    fn make_self_signed(cn: &str, key: &rcgen::KeyPair) -> (String, String, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        let cert = params.self_signed(key).unwrap();
        (cert.pem(), key.serialize_pem(), cert.der().to_vec())
    }

    #[test]
    fn validates_loopback_base_urls() {
        assert_eq!(
            normalize_loopback_base_url("http://127.0.0.1:8011/").unwrap(),
            "http://127.0.0.1:8011"
        );
        assert_eq!(
            normalize_loopback_base_url("http://localhost:9000").unwrap(),
            "http://localhost:9000"
        );
        assert_eq!(
            normalize_loopback_base_url("http://[::1]:8011").unwrap(),
            "http://[::1]:8011"
        );
        assert!(normalize_loopback_base_url("https://127.0.0.1:8011").is_err());
        assert!(normalize_loopback_base_url("http://192.168.1.10:8011").is_err());
    }

    #[derive(Clone)]
    struct MockBridgeState {
        active_cert_pem: Arc<RwLock<String>>,
        active_sha256: Arc<RwLock<String>>,
        expected_token: String,
        include_key_pem: bool,
        key_pem: String,
    }

    fn authorized(headers: &HeaderMap, expected: &str) -> bool {
        let Some(val) = headers.get(header::AUTHORIZATION) else {
            return false;
        };
        let Ok(raw) = val.to_str() else {
            return false;
        };
        raw.strip_prefix("Bearer ")
            .is_some_and(|tok| tok == expected)
    }

    async fn get_identity(
        State(state): State<MockBridgeState>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<serde_json::Value>) {
        if !authorized(&headers, &state.expected_token) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "unauthorized" })),
            );
        }
        let pem = state.active_cert_pem.read().unwrap().clone();
        let mut body = serde_json::json!({ "tls_cert_pem": pem });
        if state.include_key_pem {
            body["tls_key_pem"] = serde_json::json!(state.key_pem);
        }
        (StatusCode::OK, Json(body))
    }

    async fn post_sign(
        State(state): State<MockBridgeState>,
        headers: HeaderMap,
        Json(req): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        if !authorized(&headers, &state.expected_token) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "unauthorized" })),
            );
        }
        let active = state.active_sha256.read().unwrap().clone();
        let expected = req
            .get("expected_tls_cert_sha256")
            .and_then(|v| v.as_str());
        if let Some(exp) = expected {
            if exp != active {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({"error": "tls_cert_rotated"})),
                );
            }
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "response_b64": BASE64_STANDARD.encode(b"signed-reply")
            })),
        )
    }

    #[tokio::test]
    async fn external_provider_connects_signs_rotates_and_rejects_mismatched_key() {
        crate::install_default_crypto_provider();
        let key = rcgen::KeyPair::generate().unwrap();
        let (cert1_pem, key_pem, cert1_der) = make_self_signed("cert-1", &key);
        let (cert2_pem, _, cert2_der) = make_self_signed("cert-2", &key);

        let dir = std::env::temp_dir().join(format!("vibecast-auth-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("key.pem");
        std::fs::write(&key_path, &key_pem).unwrap();

        let state = MockBridgeState {
            active_cert_pem: Arc::new(RwLock::new(cert1_pem)),
            active_sha256: Arc::new(RwLock::new(sha2_hex(&cert1_der))),
            expected_token: "secret-bridge-token".into(),
            include_key_pem: false,
            key_pem: key_pem.clone(),
        };
        let app = Router::new()
            .route("/identity", get(get_identity))
            .route("/sign", post(post_sign))
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let http = reqwest::Client::new();

        // Missing or wrong bearer token must be rejected by the bridge.
        let unauth = ExternalIdentityProvider::connect(
            http.clone(),
            ExternalAuthConfig {
                url: format!("http://{addr}"),
                tls_key: Some(key_path.clone()),
                bearer_token: None,
                allow_cert_mismatch: false,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(unauth, PlatformError::AuthProvider(_)));

        // Receiving tls_key_pem without a bearer token must be rejected locally too.
        let key_without_token = ExternalIdentityProvider::connect(
            http.clone(),
            ExternalAuthConfig {
                url: format!("http://{addr}"),
                tls_key: None,
                bearer_token: None,
                allow_cert_mismatch: false,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(key_without_token, PlatformError::AuthProvider(_)));

        let provider = ExternalIdentityProvider::connect(
            http.clone(),
            ExternalAuthConfig {
                url: format!("http://{addr}"),
                tls_key: Some(key_path.clone()),
                bearer_token: Some("secret-bridge-token".into()),
                allow_cert_mismatch: false,
            },
        )
        .await
        .unwrap();

        assert!(!format!("{provider:?}").contains("secret-bridge-token"));

        assert_eq!(provider.active_bundle().peer_cert_der, cert1_der);
        assert!(provider.refresh().await.unwrap().is_none());

        let signer = provider.signer().unwrap();
        let signed = signer
            .sign(b"challenge".to_vec(), cert1_der.clone())
            .await
            .unwrap();
        assert_eq!(signed, b"signed-reply");

        // Rotate cert on mock bridge without updating provider yet.
        *state.active_cert_pem.write().unwrap() = cert2_pem;
        *state.active_sha256.write().unwrap() = sha2_hex(&cert2_der);

        let notify = provider.rotation_notify().unwrap();
        let notified = notify.notified();
        let err = signer
            .sign(b"challenge".to_vec(), cert1_der)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthErrorType::InternalError));
        notified.await;

        let rotated = provider.refresh().await.unwrap().expect("expected rotated bundle");
        assert_eq!(rotated.peer_cert_der, cert2_der);
        assert_eq!(provider.active_bundle().peer_cert_der, cert2_der);

        let signed_after = signer
            .sign(b"challenge".to_vec(), cert2_der)
            .await
            .unwrap();
        assert_eq!(signed_after, b"signed-reply");

        // Mismatched key must be rejected immediately on connect.
        let other_key = rcgen::KeyPair::generate().unwrap();
        let bad_key_path = dir.join("other-key.pem");
        std::fs::write(&bad_key_path, other_key.serialize_pem()).unwrap();
        let err = ExternalIdentityProvider::connect(
            http,
            ExternalAuthConfig {
                url: format!("http://{addr}"),
                tls_key: Some(bad_key_path),
                bearer_token: Some("secret-bridge-token".into()),
                allow_cert_mismatch: false,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PlatformError::Certs(_)));

        server.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn sha2_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(bytes))
    }
}

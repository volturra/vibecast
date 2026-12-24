//! Pluggable TLS identity and Cast device-authentication providers.
//!
//! [`IdentityProvider`] decouples how `vibecast-platform` sources TLS key/cert
//! material and signs Cast `AuthChallenge` messages from the transport layer:
//! - [`ManifestIdentityProvider`] wraps the default static `certs.json` manifest
//!   via [`CertificateStore`].
//! - [`ExternalIdentityProvider`] talks to a local loopback HTTP bridge exposing
//!   `GET /identity` and `POST /sign`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::prelude::{Engine, BASE64_STANDARD};
use reqwest::Url;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use vibecast_cast::{DeviceAuthFuture, DeviceAuthSigner};
use vibecast_sdk::{is_loopback_host_str, is_loopback_ip, read_body_bounded};
use vibecast_security::{
    now_unix, server_config_for_bundle, sha256_hex, AuthErrorType, CertificateBundle,
    CertificateStore, SecurityError,
};

use crate::{error_chain, PlatformError};

const AUTH_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_AUTH_RESPONSE_BYTES: usize = 1024 * 1024;

/// Source of active TLS certificate material and optional dynamic challenge signing.
///
/// Give each server an instance of its own: [`refresh`](Self::refresh) reports a change
/// only once.
#[async_trait]
pub trait IdentityProvider: Send + Sync + std::fmt::Debug {
    /// Current active certificate bundle (TLS peer cert/key, and device-auth
    /// signatures that are used only when [`signer`](Self::signer) returns `None`).
    fn active_bundle(&self) -> CertificateBundle;

    /// Optional dynamic device-auth signer overriding static bundle signatures.
    fn signer(&self) -> Option<Arc<dyn DeviceAuthSigner>>;

    /// Optional signal that requests an identity refresh, for example when an external
    /// bridge reports certificate rotation. While a failed refresh waits for its next
    /// try, at most 30 s, the signal does not start one sooner.
    fn rotation_notify(&self) -> Option<Arc<Notify>>;

    /// Whether this provider manages and updates CRL bytes alongside rotated
    /// certificate bundles (e.g. external identity providers). If not, Google's
    /// current CRL replaces the one in the bundle.
    fn manages_crl(&self) -> bool {
        false
    }

    /// Refresh identity material if needed; returns `Some(new_bundle)` when the
    /// certificate or the CRL changed.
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
        let mut store = self.store.lock().expect("certificate store mutex poisoned");
        Ok(store.rotate_if_needed(now_unix())?.cloned())
    }
}

/// Settings for connecting to an external loopback HTTP identity/signing bridge.
#[derive(Clone)]
pub struct ExternalAuthConfig {
    /// Loopback HTTP base URL (e.g. `http://127.0.0.1:8011`).
    pub url: String,
    /// Local PEM private-key file paired with the bridge's TLS cert. Required unless
    /// the bridge sends `tls_key_pem`; accepting that needs a bearer token.
    pub tls_key: Option<PathBuf>,
    /// Optional path to a bearer token file, re-read before every `/sign` request
    /// and identity refresh.
    pub token_file: Option<PathBuf>,
    /// Optional static shared bearer token sent in `Authorization: Bearer ...`
    /// (used when `token_file` is `None`).
    pub bearer_token: Option<String>,
    /// Allow signing when the active TLS peer cert differs from the signer's cert.
    pub allow_cert_mismatch: bool,
}

impl std::fmt::Debug for ExternalAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalAuthConfig")
            .field("url", &normalize_loopback_base_url(&self.url).ok())
            .field("tls_key", &self.tls_key)
            .field("has_token_file", &self.token_file.is_some())
            .field(
                "has_bearer_token",
                &(self.bearer_token.is_some() || self.token_file.is_some()),
            )
            .field("allow_cert_mismatch", &self.allow_cert_mismatch)
            .finish()
    }
}

/// Not `Debug`: it may hold a private key.
#[derive(Deserialize)]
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

#[derive(Clone)]
struct ExternalAuthClient {
    http: reqwest::Client,
    token_file: Option<PathBuf>,
    bearer_token: Option<String>,
}

impl std::fmt::Debug for ExternalAuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalAuthClient")
            .field("has_token_file", &self.token_file.is_some())
            .field(
                "has_bearer_token",
                &(self.bearer_token.is_some() || self.token_file.is_some()),
            )
            .finish()
    }
}

impl ExternalAuthClient {
    async fn resolve_token(&self) -> Result<Option<String>, PlatformError> {
        resolve_bearer_token(self.bearer_token.as_deref(), self.token_file.as_deref()).await
    }

    fn request(
        &self,
        method: reqwest::Method,
        url: Url,
        token: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let mut builder = self.http.request(method, url);
        if let Some(tok) = token {
            builder = builder.bearer_auth(tok);
        }
        builder
    }
}

/// [`IdentityProvider`] backed by a loopback HTTP bridge (`GET /identity` + `POST /sign`).
pub struct ExternalIdentityProvider {
    auth: ExternalAuthClient,
    base_url: Url,
    local_tls_key: Option<PathBuf>,
    bundle: RwLock<CertificateBundle>,
    rotation_notify: Arc<Notify>,
    signer: Arc<dyn DeviceAuthSigner>,
}

impl std::fmt::Debug for ExternalIdentityProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalIdentityProvider")
            .field("base_url", &self.base_url.as_str())
            .field("has_local_tls_key", &self.local_tls_key.is_some())
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

struct LoopbackOnlyResolver;

impl reqwest::dns::Resolve for LoopbackOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|addr| !is_loopback_ip(addr.ip())) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "external auth target must resolve exclusively to loopback",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn build_loopback_http_client() -> Result<reqwest::Client, PlatformError> {
    reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(LoopbackOnlyResolver))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(AUTH_REQUEST_TIMEOUT)
        .build()
        .map_err(PlatformError::HttpClient)
}

impl ExternalIdentityProvider {
    /// Validate `config` and fetch the first identity from `GET /identity`. Connects to
    /// loopback addresses only, and ignores proxies and redirects.
    pub async fn connect(config: ExternalAuthConfig) -> Result<Self, PlatformError> {
        let http = build_loopback_http_client()?;
        let base_url = normalize_loopback_base_url(&config.url)?;
        if let Some(key_path) = config.tls_key.as_deref() {
            warn_if_permissive_secret_file(key_path, "external auth TLS key").await;
        }
        if let Some(token_path) = config.token_file.as_deref() {
            warn_if_permissive_secret_file(token_path, "external auth token file").await;
        }
        let auth = ExternalAuthClient {
            http,
            token_file: config.token_file,
            bearer_token: config.bearer_token,
        };
        // Validate token_file eagerly so malformed/missing token files fail startup.
        let initial_token = auth.resolve_token().await?;
        let initial_bundle = fetch_external_bundle_with_retry(
            &auth,
            &base_url,
            config.tls_key.as_deref(),
            initial_token.as_deref(),
        )
        .await?;
        let rotation_notify = Arc::new(Notify::new());
        let sign_url = base_url
            .join("sign")
            .map_err(|err| PlatformError::AuthProvider(format!("invalid /sign URL: {err}")))?;
        let signer: Arc<dyn DeviceAuthSigner> = Arc::new(ExternalHttpSigner {
            auth: auth.clone(),
            sign_url,
            allow_cert_mismatch: config.allow_cert_mismatch,
            rotation_notify: Arc::clone(&rotation_notify),
        });
        Ok(Self {
            auth,
            base_url,
            local_tls_key: config.tls_key,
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

    fn manages_crl(&self) -> bool {
        true
    }

    async fn refresh(&self) -> Result<Option<CertificateBundle>, PlatformError> {
        let token = self.auth.resolve_token().await?;
        let next = fetch_external_bundle_with_retry(
            &self.auth,
            &self.base_url,
            self.local_tls_key.as_deref(),
            token.as_deref(),
        )
        .await?;
        let current = self.active_bundle();
        if current.peer_cert_der == next.peer_cert_der
            && current.peer_key_pem == next.peer_key_pem
            && current.crl == next.crl
        {
            return Ok(None);
        }
        // Validate ServerConfig construction before committing the rotated bundle.
        let _ = server_config_for_bundle(&next)?;
        *self
            .bundle
            .write()
            .expect("identity bundle rwlock poisoned") = next.clone();
        Ok(Some(next))
    }
}

struct ExternalHttpSigner {
    auth: ExternalAuthClient,
    sign_url: Url,
    allow_cert_mismatch: bool,
    rotation_notify: Arc<Notify>,
}

impl std::fmt::Debug for ExternalHttpSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalHttpSigner")
            .field("sign_url", &self.sign_url.as_str())
            .field("auth", &self.auth)
            .field("allow_cert_mismatch", &self.allow_cert_mismatch)
            .finish()
    }
}

impl DeviceAuthSigner for ExternalHttpSigner {
    fn sign(&self, challenge_payload: Vec<u8>, peer_cert_der: Vec<u8>) -> DeviceAuthFuture<'_> {
        Box::pin(async move {
            let token = match self.auth.resolve_token().await {
                Ok(tok) => tok,
                Err(error) => {
                    tracing::warn!(%error, "failed reading external auth bearer token");
                    return Err(AuthErrorType::InternalError);
                }
            };
            let expected_tls_cert_sha256 =
                (!self.allow_cert_mismatch).then(|| sha256_hex(&peer_cert_der));
            let request = ExternalSignRequest {
                challenge_b64: BASE64_STANDARD.encode(&challenge_payload),
                expected_tls_cert_sha256,
            };
            let response = match self
                .auth
                .request(
                    reqwest::Method::POST,
                    self.sign_url.clone(),
                    token.as_deref(),
                )
                .json(&request)
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(error) => {
                    let error = error_chain(&error.without_url());
                    tracing::warn!(%error, "external device-auth signer request failed");
                    return Err(AuthErrorType::InternalError);
                }
            };

            let status = response.status();
            if status == reqwest::StatusCode::CONFLICT {
                tracing::warn!(
                    "external signer reported certificate rotation (409); scheduling refresh"
                );
                self.rotation_notify.notify_one();
                return Err(AuthErrorType::InternalError);
            }
            if !status.is_success() {
                tracing::warn!(status = %status, "external device-auth signer returned error");
                return Err(AuthErrorType::InternalError);
            }
            let body: ExternalSignResponse = match read_json_bounded(response).await {
                Ok(parsed) => parsed,
                Err(error) => {
                    tracing::warn!(%error, "invalid JSON from external device-auth signer");
                    return Err(AuthErrorType::InternalError);
                }
            };
            let trimmed_b64 = body.response_b64.trim();
            if trimmed_b64.is_empty() {
                tracing::warn!("empty response_b64 from external device-auth signer");
                return Err(AuthErrorType::InternalError);
            }
            BASE64_STANDARD.decode(trimmed_b64).map_err(|error| {
                tracing::warn!(%error, "invalid response_b64 from external device-auth signer");
                AuthErrorType::InternalError
            })
        })
    }
}

async fn read_json_bounded<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, String> {
    let buf = read_body_bounded(response, MAX_AUTH_RESPONSE_BYTES).await?;
    // The error's own text can quote a value, which may be a key or a signature.
    serde_json::from_slice(&buf).map_err(|e| {
        let (line, column) = (e.line(), e.column());
        format!("syntax error or unexpected value at line {line}, column {column}")
    })
}

async fn read_token_file(path: &Path) -> Result<String, PlatformError> {
    let raw = tokio::fs::read_to_string(path).await.map_err(|err| {
        PlatformError::AuthProvider(format!(
            "reading external auth token file {}: {err}",
            path.display()
        ))
    })?;
    vibecast_security::normalize_bearer_token(
        &raw,
        format_args!("external auth token file {}", path.display()),
    )
    .map_err(|error| PlatformError::AuthProvider(error.to_string()))
}

async fn resolve_bearer_token(
    static_token: Option<&str>,
    token_file: Option<&Path>,
) -> Result<Option<String>, PlatformError> {
    match token_file {
        Some(path) => read_token_file(path).await.map(Some),
        None => static_token
            .map(|token| {
                vibecast_security::normalize_bearer_token(token, "external auth bearer_token")
                    .map_err(|error| PlatformError::AuthProvider(error.to_string()))
            })
            .transpose(),
    }
}

pub(crate) async fn warn_if_permissive_secret_file(path: &Path, label: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = tokio::fs::metadata(path).await {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format_args!("{mode:03o}"),
                    "{label} is accessible to group/others; recommend chmod 0600"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (path, label);
}

fn normalize_loopback_base_url(raw: &str) -> Result<Url, PlatformError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        // Without the URL, which may hold a password.
        .map_err(|err| PlatformError::AuthConfig(format!("invalid auth URL: {err}")))?;
    if parsed.scheme() != "http" {
        return Err(PlatformError::AuthConfig(
            "external auth URL must use http://".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PlatformError::AuthConfig(
            "external auth URL must not contain credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(PlatformError::AuthConfig(
            "external auth URL must not contain a query or fragment".into(),
        ));
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(PlatformError::AuthConfig(
            "external auth URL must not contain a path".into(),
        ));
    }
    let host = parsed
        .host()
        .ok_or_else(|| PlatformError::AuthConfig("external auth URL missing host".into()))?;
    let host_repr = match host {
        url::Host::Domain(domain) => domain.to_string(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => format!("[{ip}]"),
    };
    if !is_loopback_host_str(&host_repr) {
        return Err(PlatformError::AuthConfig(
            "external auth URL host must be loopback".into(),
        ));
    }
    let canonical = match parsed.port() {
        Some(port) => format!("http://{host_repr}:{port}/"),
        None => format!("http://{host_repr}/"),
    };
    Url::parse(&canonical)
        .map_err(|err| PlatformError::AuthConfig(format!("invalid canonical auth URL: {err}")))
}

async fn fetch_external_bundle_with_retry(
    auth: &ExternalAuthClient,
    base_url: &Url,
    local_tls_key: Option<&Path>,
    bearer_token: Option<&str>,
) -> Result<CertificateBundle, PlatformError> {
    match fetch_external_bundle(auth, base_url, local_tls_key, bearer_token).await {
        Ok(bundle) => Ok(bundle),
        Err(PlatformError::Certs(SecurityError::Tls(_))) if local_tls_key.is_some() => {
            // Avoid transient TOCTOU key/cert mismatch during bridge rotation.
            tokio::time::sleep(Duration::from_millis(50)).await;
            fetch_external_bundle(auth, base_url, local_tls_key, bearer_token).await
        }
        Err(err) => Err(err),
    }
}

async fn fetch_external_bundle(
    auth: &ExternalAuthClient,
    base_url: &Url,
    local_tls_key: Option<&Path>,
    bearer_token: Option<&str>,
) -> Result<CertificateBundle, PlatformError> {
    let url = base_url
        .join("identity")
        .map_err(|err| PlatformError::AuthProvider(format!("invalid /identity URL: {err}")))?;
    let response = auth
        .request(reqwest::Method::GET, url.clone(), bearer_token)
        .send()
        .await
        .map_err(|err| {
            let err = error_chain(&err.without_url());
            PlatformError::AuthProvider(format!("request to `{url}` failed: {err}"))
        })?;
    let status = response.status();
    if !status.is_success() {
        return Err(PlatformError::AuthProvider(format!(
            "`{url}` returned HTTP {status}"
        )));
    }
    let body: ExternalIdentityResponse = read_json_bounded(response)
        .await
        .map_err(|err| PlatformError::AuthProvider(format!("invalid JSON from `{url}`: {err}")))?;

    let key_pem = match local_tls_key {
        Some(path) => tokio::fs::read(path).await.map_err(|err| {
            PlatformError::AuthProvider(format!(
                "reading external auth TLS key {}: {err}",
                path.display()
            ))
        })?,
        None => {
            let key = body.tls_key_pem.ok_or_else(|| {
                PlatformError::AuthConfig(
                    "external auth requires `auth.tls_key`, as the bridge sends no `tls_key_pem`"
                        .into(),
                )
            })?;
            if bearer_token.is_none() {
                return Err(PlatformError::AuthConfig(
                    "receiving `tls_key_pem` over HTTP requires a bearer token (`token_file`)"
                        .into(),
                ));
            }
            key.into_bytes()
        }
    };
    let crl = body
        .crl_b64
        .as_deref()
        .map(str::trim)
        .filter(|encoded| !encoded.is_empty())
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
            normalize_loopback_base_url("http://127.0.0.1:8011/")
                .unwrap()
                .as_str(),
            "http://127.0.0.1:8011/"
        );
        assert_eq!(
            normalize_loopback_base_url("  http://localhost:9000  ")
                .unwrap()
                .as_str(),
            "http://localhost:9000/"
        );
        assert_eq!(
            normalize_loopback_base_url("http://[::1]:8011")
                .unwrap()
                .as_str(),
            "http://[::1]:8011/"
        );
        for bad in [
            "https://127.0.0.1:8011",
            "http://192.168.1.10:8011",
            "http://127.0.0.1:8011/?q=1",
            "http://127.0.0.1:8011/#frag",
            "http://user:pass@127.0.0.1:8011",
            "http://127.0.0.1:8011/subpath",
        ] {
            assert!(
                normalize_loopback_base_url(bad).is_err(),
                "expected err for {bad}"
            );
        }
    }

    #[derive(Clone)]
    struct MockBridgeState {
        active_cert_pem: Arc<RwLock<String>>,
        active_sha256: Arc<RwLock<String>>,
        expected_token: Arc<RwLock<String>>,
        crl: Arc<RwLock<Option<Vec<u8>>>>,
        include_key_pem: bool,
        key_pem: String,
    }

    async fn error_for_reply(body: &'static str) -> String {
        let app = Router::new().route("/identity", get(move || async move { body }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let error = ExternalIdentityProvider::connect(ExternalAuthConfig {
            url,
            tls_key: None,
            token_file: None,
            bearer_token: Some("token".into()),
            allow_cert_mismatch: false,
        })
        .await
        .unwrap_err();
        server.abort();
        format!("{error} {error:?}")
    }

    #[tokio::test]
    async fn errors_quote_neither_the_reply_nor_a_password_in_the_url() {
        // A reply encoded twice: one JSON string that holds the object.
        for body in [
            r#""{\"tls_key_pem\":\"hunter2\"}""#,
            r#"{"tls_cert_pem":["hunter2"]}"#,
        ] {
            let shown = error_for_reply(body).await;
            assert!(shown.contains("line 1"), "{shown}");
            assert!(!shown.contains("hunter2"), "{shown}");
        }
        let url = "http://user:hunter2@127.0.0.1:99999";
        let error = normalize_loopback_base_url(url).unwrap_err();
        assert!(!format!("{error:?}").contains("hunter2"));
        let config = ExternalAuthConfig {
            url: url.into(),
            tls_key: None,
            token_file: None,
            bearer_token: None,
            allow_cert_mismatch: false,
        };
        assert!(!format!("{config:?}").contains("hunter2"));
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
        let expected = state.expected_token.read().unwrap().clone();
        if !authorized(&headers, &expected) {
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
        if let Some(crl) = state.crl.read().unwrap().clone() {
            body["crl_b64"] = serde_json::json!(BASE64_STANDARD.encode(crl));
        }
        (StatusCode::OK, Json(body))
    }

    async fn post_sign(
        State(state): State<MockBridgeState>,
        headers: HeaderMap,
        Json(req): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let expected_tok = state.expected_token.read().unwrap().clone();
        if !authorized(&headers, &expected_tok) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "unauthorized" })),
            );
        }
        let active = state.active_sha256.read().unwrap().clone();
        let expected = req.get("expected_tls_cert_sha256").and_then(|v| v.as_str());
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
    async fn a_key_read_during_a_rotation_of_the_bridge_is_tried_again() {
        crate::install_default_crypto_provider();
        let key = rcgen::KeyPair::generate().unwrap();
        let (old_pem, ..) = make_self_signed("old", &rcgen::KeyPair::generate().unwrap());
        let (new_pem, key_pem, new_der) = make_self_signed("new", &key);
        let path = std::env::temp_dir().join(format!("vibecast-key-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, key_pem).unwrap();
        let replies = Arc::new(std::sync::Mutex::new(vec![new_pem, old_pem]));
        let app = Router::new().route(
            "/identity",
            get(move || {
                let pem = replies.lock().unwrap().pop().unwrap();
                async move { Json(serde_json::json!({ "tls_cert_pem": pem })) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let provider = ExternalIdentityProvider::connect(ExternalAuthConfig {
            url,
            tls_key: Some(path.clone()),
            token_file: None,
            bearer_token: None,
            allow_cert_mismatch: false,
        })
        .await
        .unwrap();
        assert_eq!(provider.active_bundle().peer_cert_der, new_der);
        server.abort();
        std::fs::remove_file(path).unwrap();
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
        let token_path = dir.join("signer.token");
        std::fs::write(&token_path, "secret-bridge-token\n").unwrap();

        let state = MockBridgeState {
            active_cert_pem: Arc::new(RwLock::new(cert1_pem)),
            active_sha256: Arc::new(RwLock::new(sha256_hex(&cert1_der))),
            expected_token: Arc::new(RwLock::new("secret-bridge-token".into())),
            crl: Arc::new(RwLock::new(None)),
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

        // Missing or wrong bearer token must be rejected by the bridge.
        let unauth = ExternalIdentityProvider::connect(ExternalAuthConfig {
            url: format!("http://{addr}"),
            tls_key: Some(key_path.clone()),
            token_file: None,
            bearer_token: None,
            allow_cert_mismatch: false,
        })
        .await
        .unwrap_err();
        assert!(matches!(unauth, PlatformError::AuthProvider(_)));

        // Receiving tls_key_pem without a bearer token must be rejected locally too.
        let key_without_token = ExternalIdentityProvider::connect(ExternalAuthConfig {
            url: format!("http://{addr}"),
            tls_key: None,
            token_file: None,
            bearer_token: None,
            allow_cert_mismatch: false,
        })
        .await
        .unwrap_err();
        assert!(matches!(key_without_token, PlatformError::AuthProvider(_)));
        // The mock answers 401 before the key matters, so serve one that does not ask.
        let open = Router::new().route(
            "/identity",
            get(|| async { r#"{"tls_cert_pem":"c","tls_key_pem":"k"}"# }),
        );
        let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_url = format!("http://{}", open_listener.local_addr().unwrap());
        let open_server = tokio::spawn(async move { axum::serve(open_listener, open).await });
        let refused = ExternalIdentityProvider::connect(ExternalAuthConfig {
            url: open_url,
            tls_key: None,
            token_file: None,
            bearer_token: None,
            allow_cert_mismatch: false,
        })
        .await
        .unwrap_err();
        assert!(refused.to_string().contains("requires a bearer token"));
        open_server.abort();

        let provider = ExternalIdentityProvider::connect(ExternalAuthConfig {
            url: format!("http://{addr}"),
            tls_key: Some(key_path.clone()),
            token_file: Some(token_path.clone()),
            bearer_token: None,
            allow_cert_mismatch: false,
        })
        .await
        .unwrap();

        assert!(!format!("{provider:?}").contains("secret-bridge-token"));

        assert_eq!(provider.active_bundle().peer_cert_der, cert1_der);
        assert!(provider.refresh().await.unwrap().is_none());

        // Dynamic token_file rotation must take effect without restart.
        *state.expected_token.write().unwrap() = "rotated-bridge-token".into();
        std::fs::write(&token_path, "rotated-bridge-token").unwrap();
        assert!(provider.refresh().await.unwrap().is_none());

        // CRL-only rotation must propagate from refresh().
        *state.crl.write().unwrap() = Some(vec![9, 8, 7]);
        let crl_rotated = provider.refresh().await.unwrap().unwrap();
        assert_eq!(crl_rotated.crl.as_deref(), Some(&[9, 8, 7][..]));

        let signer = provider.signer().unwrap();
        let signed = signer
            .sign(b"challenge".to_vec(), cert1_der.clone())
            .await
            .unwrap();
        assert_eq!(signed, b"signed-reply");

        // Rotate cert on mock bridge without updating provider yet.
        *state.active_cert_pem.write().unwrap() = cert2_pem;
        *state.active_sha256.write().unwrap() = sha256_hex(&cert2_der);

        let notify = provider.rotation_notify().unwrap();
        let notified = notify.notified();
        let err = signer
            .sign(b"challenge".to_vec(), cert1_der)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthErrorType::InternalError));
        notified.await;

        let rotated = provider
            .refresh()
            .await
            .unwrap()
            .expect("expected rotated bundle");
        assert_eq!(rotated.peer_cert_der, cert2_der);
        assert_eq!(provider.active_bundle().peer_cert_der, cert2_der);

        let signed_after = signer.sign(b"challenge".to_vec(), cert2_der).await.unwrap();
        assert_eq!(signed_after, b"signed-reply");

        // Mismatched key must be rejected immediately on connect.
        let other_key = rcgen::KeyPair::generate().unwrap();
        let bad_key_path = dir.join("other-key.pem");
        std::fs::write(&bad_key_path, other_key.serialize_pem()).unwrap();
        let err = ExternalIdentityProvider::connect(ExternalAuthConfig {
            url: format!("http://{addr}"),
            tls_key: Some(bad_key_path),
            token_file: Some(token_path),
            bearer_token: None,
            allow_cert_mismatch: false,
        })
        .await
        .unwrap_err();
        assert!(matches!(err, PlatformError::Certs(_)));

        server.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }
}

//! Async HTTP client for TV4 Play playback resolution.

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};
use url::{form_urlencoded, Url};
use vibecast_sdk::mime_from_url_path;
use vibecast_sdk::{read_body_bounded, validate_outbound_url};

use crate::models::{Tv4AuthTokenResponse, Tv4GraphqlResponse, Tv4Media, Tv4PlaybackResponse};

const ORIGIN: &str = "https://cast-receiver.a2d.tv";
const REFERER: &str = "https://cast-receiver.a2d.tv/";
const CLIENT_NAME: &str = "nordic-chromecast";
const CLIENT_VERSION: &str = "1.24.0";
const DEFAULT_AUTH_URL: &str = "https://auth.tv4.a2d.tv/v2/auth/token";
const DEFAULT_GRAPHQL_URL: &str = "https://nordic-gateway.tv4.a2d.tv/graphql";
const DEFAULT_PLAYBACK_BASE: &str = "https://playback2.a2d.tv";
const DASH_CONTENT_TYPE: &str = "application/dash+xml";

/// Upper bound on response bodies read from TV4 and Yospace.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// How long a LOAD waits for its optional metadata.
const METADATA_TIMEOUT: Duration = Duration::from_secs(3);

const VIDEO_QUERY: &str = r"
      query Video($id: ID!) {
        media(id: $id) {
          ... on Channel { __typename, title, channelType: type, isDrmProtected, images { main16x9 { source }, poster2x3 { source }, logo { source } } }
          ... on Clip { __typename, title, isDrmProtected, images { main16x9 { source } } }
          ... on Movie { __typename, title, isDrmProtected, images { main16x9 { source }, poster2x3 { source } }, synopsis { medium } }
          ... on SportEvent { __typename, title, isDrmProtected, images { main16x9 { source }, poster2x3 { source } }, synopsis { medium } }
          ... on Episode { __typename, title, extendedTitle, isDrmProtected, images { main16x9 { source } }, synopsis { medium }, series { id, title, images { logo { source }, poster2x3 { source } } } }
        }
      }
";

static YOSPACE_ABSOLUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"https?://[^\s"'<>]+/csm/builder/[^\s"'<>]+?\.mpd(?:\?[^\s"'<>]+)?"#).unwrap()
});
static YOSPACE_RELATIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?P<url>/csm/builder/[^\s"'<>]+?\.mpd(?:\?[^\s"'<>]+)?)"#).unwrap()
});

/// Errors raised while resolving TV4 media.
///
/// Messages never include request URLs or response bodies.
#[derive(Debug, thiserror::Error)]
pub enum Tv4Error {
    /// The playback response contained no usable manifest URL.
    #[error("no manifest URL in TV4 playback response")]
    NoManifestUrl,
    /// A refresh yielded no access token, or there is no login to refresh.
    #[error("no TV4 access token could be obtained")]
    NoAccessToken,
    /// An upstream HTTP request failed.
    #[error("TV4 request failed: {0}")]
    Http(#[source] reqwest::Error),
    /// The Yospace access URL, or the manifest URL it gave, is not allowed, or
    /// the request for it failed.
    #[error("TV4 stream access URL failed")]
    AccessUrl,
    /// The response body exceeded limits or failed while reading.
    #[error("TV4 response could not be read")]
    BodyRead,
    /// The response body could not be decoded.
    #[error("TV4 response could not be decoded")]
    Decode,
}

impl From<reqwest::Error> for Tv4Error {
    fn from(error: reqwest::Error) -> Self {
        Tv4Error::Http(error.without_url())
    }
}

impl Tv4Error {
    /// Whether TV4 rejected the access token.
    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        self.has_status(&[401])
    }

    /// Whether the service refused the refresh token, as opposed to being
    /// temporarily unable to answer.
    #[must_use]
    pub fn is_refresh_refused(&self) -> bool {
        self.has_status(&[400, 401, 403])
    }

    fn has_status(&self, statuses: &[u16]) -> bool {
        matches!(self, Tv4Error::Http(error)
            if error.status().is_some_and(|status| statuses.contains(&status.as_u16())))
    }
}

/// A refreshed TV4 auth token pair. Not `Debug`, so it cannot be logged.
#[derive(Clone)]
pub struct Tv4AuthTokens {
    pub access_token: String,
    pub refresh_token: String,
}

/// The TV4 API resolution result.
pub struct Tv4ResolvedMedia {
    pub manifest_url: String,
    pub content_type: String,
    pub playback: Tv4PlaybackResponse,
    pub metadata: Option<Tv4Media>,
}

/// Endpoint configuration (overridable for tests).
#[derive(Debug, Clone)]
pub struct Tv4ApiConfig {
    pub auth_url: String,
    pub graphql_url: String,
    pub playback_base: String,
    /// Accept loopback access URLs (tests only).
    pub allow_loopback: bool,
}

impl Default for Tv4ApiConfig {
    fn default() -> Self {
        Self {
            auth_url: DEFAULT_AUTH_URL.to_string(),
            graphql_url: DEFAULT_GRAPHQL_URL.to_string(),
            playback_base: DEFAULT_PLAYBACK_BASE.to_string(),
            allow_loopback: false,
        }
    }
}

/// Minimal TV4 Play API client.
#[derive(Clone)]
pub struct Tv4PlayApi {
    /// For requests that carry tokens; must not follow redirects to other hosts.
    client: reqwest::Client,
    /// For URLs that responses name; must refuse restricted addresses.
    url_client: reqwest::Client,
    config: Tv4ApiConfig,
}

impl Tv4PlayApi {
    /// Build a client with the production endpoints.
    #[must_use]
    pub fn new(client: reqwest::Client, url_client: reqwest::Client) -> Self {
        Self {
            client,
            url_client,
            config: Tv4ApiConfig::default(),
        }
    }

    /// Build a client with custom endpoints (used in tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_config(client: reqwest::Client, config: Tv4ApiConfig) -> Self {
        Self {
            url_client: client.clone(),
            client,
            config,
        }
    }

    fn base(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        builder
            .header("Accept", "*/*")
            .header("Accept-Language", "en-US")
            .header("Origin", ORIGIN)
            .header("Referer", REFERER)
            .header("Client-Name", CLIENT_NAME)
    }

    /// Refresh sender-provided TV4 credentials.
    pub async fn refresh_auth(
        &self,
        refresh_token: &str,
        profile_id: Option<&str>,
    ) -> Result<Tv4AuthTokens, Tv4Error> {
        #[derive(Serialize)]
        struct AuthPayload<'a> {
            grant_type: &'a str,
            refresh_token: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            profile_id: Option<&'a str>,
        }

        let payload = AuthPayload {
            grant_type: "refresh_token",
            refresh_token,
            profile_id,
        };
        let response = self
            .base(self.client.post(&self.config.auth_url))
            .json(&payload)
            .send()
            .await?
            .error_for_status()?;
        let token: Tv4AuthTokenResponse = read_json(response).await?;
        if token.access_token.is_empty() {
            return Err(Tv4Error::NoAccessToken);
        }
        let refresh_token = if token.refresh_token.is_empty() {
            refresh_token.to_string()
        } else {
            token.refresh_token
        };
        Ok(Tv4AuthTokens {
            access_token: token.access_token,
            refresh_token,
        })
    }

    async fn fetch_metadata(
        &self,
        asset_id: &str,
        access_token: Option<&str>,
    ) -> Result<Option<Tv4Media>, Tv4Error> {
        let mut builder = self
            .base(self.client.post(&self.config.graphql_url))
            .header("Client-Version", CLIENT_VERSION);
        if let Some(token) = access_token {
            builder = builder.header("Authorization", sensitive_bearer(token));
        }
        let response = builder
            .json(&json!({"query": VIDEO_QUERY, "variables": {"id": asset_id}}))
            .send()
            .await?
            .error_for_status()?;
        let payload: Tv4GraphqlResponse = read_json(response).await?;
        Ok(payload.data.and_then(|data| data.media))
    }

    async fn fetch_playback(
        &self,
        asset_id: &str,
        access_token: Option<&str>,
        custom_data: &Map<String, Value>,
    ) -> Result<Tv4PlaybackResponse, Tv4Error> {
        // Scope the (non-Send) serializer so it is dropped before the await.
        let url = {
            let mut url =
                Url::parse(&self.config.playback_base).map_err(|_| Tv4Error::NoManifestUrl)?;
            // The asset id is the sender's: as a path segment it cannot change
            // which resource this authenticated request asks for.
            url.path_segments_mut()
                .map_err(|()| Tv4Error::NoManifestUrl)?
                .pop_if_empty()
                .extend(["play", asset_id]);
            let mut query = form_urlencoded::Serializer::new(String::new());
            query.append_pair("preview", "false");
            query.append_pair("capabilities", "live-drm-adstitch-2,yospace3");
            query.append_pair("service", "tv4play");
            query.append_pair("drm", "widevine");
            query.append_pair("device", "chromecast");
            query.append_pair("protocol", "dash");
            query.append_pair("browser", "GoogleChrome");
            copy_query_param(&mut query, custom_data, "gdpr", "gdpr_consent");
            copy_query_param(&mut query, custom_data, "ifa", "ifa");
            copy_query_param(&mut query, custom_data, "ifaType", "ifa_type");
            copy_query_param(&mut query, custom_data, "orientation", "orientation");
            url.set_query(Some(&query.finish()));
            url
        };
        let mut builder = self.base(self.client.get(url));
        if let Some(token) = access_token {
            builder = builder.header("x-jwt", sensitive_bearer(token));
        }
        let response = builder.send().await?.error_for_status()?;
        read_json(response).await
    }

    /// Fetch metadata + playback and select the playable manifest.
    pub async fn resolve_media(
        &self,
        asset_id: &str,
        access_token: Option<&str>,
        custom_data: &Map<String, Value>,
    ) -> Result<Tv4ResolvedMedia, Tv4Error> {
        // Metadata is best-effort: it runs alongside the playback request and
        // is dropped if it fails or outlasts METADATA_TIMEOUT.
        let (metadata, (playback, manifest_url)) = tokio::try_join!(
            async {
                let fetch = self.fetch_metadata(asset_id, access_token);
                Ok::<_, Tv4Error>(match tokio::time::timeout(METADATA_TIMEOUT, fetch).await {
                    Ok(Ok(metadata)) => metadata,
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "TV4 metadata unavailable");
                        None
                    }
                    Err(_) => {
                        tracing::warn!("TV4 metadata timed out");
                        None
                    }
                })
            },
            async {
                let playback = self
                    .fetch_playback(asset_id, access_token, custom_data)
                    .await?;
                let manifest_url = self.manifest_url(&playback).await?;
                Ok((playback, manifest_url))
            },
        )?;

        Ok(Tv4ResolvedMedia {
            content_type: mime_from_url_path(&manifest_url)
                .unwrap_or(DASH_CONTENT_TYPE)
                .to_string(),
            manifest_url,
            playback,
            metadata,
        })
    }

    /// Return the Yospace manifest if the response names one and resolution
    /// succeeds; otherwise return the plain manifest.
    async fn manifest_url(&self, playback: &Tv4PlaybackResponse) -> Result<String, Tv4Error> {
        let item = playback.playback_item.as_ref();
        let item = item.ok_or(Tv4Error::NoManifestUrl)?;
        let mut url = item.manifest_url.clone().unwrap_or_default();
        if item.access_url_type.as_deref() == Some("yospace") {
            let access_url = item.access_url.as_deref().unwrap_or_default();
            match self.resolve_yospace_manifest(access_url).await {
                Ok(manifest) => url = manifest,
                Err(error) if url.is_empty() => return Err(error),
                Err(error) => tracing::warn!(%error, "playing TV4 stream without Yospace"),
            }
        }
        validate_outbound_url(&url, self.config.allow_loopback)
            .map(|url| url.to_string())
            .map_err(|_| Tv4Error::NoManifestUrl)
    }

    async fn resolve_yospace_manifest(&self, access_url: &str) -> Result<String, Tv4Error> {
        // The client's resolver never sees IP-literal hosts, so check here too.
        let access_url = validate_outbound_url(access_url, self.config.allow_loopback)
            .map_err(|_| Tv4Error::AccessUrl)?;
        let response = self
            .base(self.url_client.get(access_url))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|error| {
                tracing::warn!(error = %error.without_url(), "TV4 stream access URL failed");
                Tv4Error::AccessUrl
            })?;
        let base_url = response.url().to_string();
        let body = read_body(response).await?;
        let body = String::from_utf8_lossy(&body);
        let manifest =
            extract_yospace_builder_url(&body, &base_url).ok_or(Tv4Error::NoManifestUrl)?;
        validate_outbound_url(&manifest, self.config.allow_loopback)
            .map(|url| url.to_string())
            .map_err(|_| Tv4Error::AccessUrl)
    }
}

async fn read_body(response: reqwest::Response) -> Result<Vec<u8>, Tv4Error> {
    read_body_bounded(response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| Tv4Error::BodyRead)
}

fn sensitive_bearer(token: &str) -> reqwest::header::HeaderValue {
    match reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
        Ok(mut value) => {
            value.set_sensitive(true);
            value
        }
        Err(_) => reqwest::header::HeaderValue::from_static(""),
    }
}

async fn read_json<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, Tv4Error> {
    serde_json::from_slice(&read_body(response).await?).map_err(|_| Tv4Error::Decode)
}

fn copy_query_param(
    query: &mut form_urlencoded::Serializer<'_, String>,
    custom_data: &Map<String, Value>,
    source_key: &str,
    target_key: &str,
) {
    let value = match custom_data.get(source_key) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        _ => None,
    };
    if let Some(value) = value {
        query.append_pair(target_key, &value);
    }
}

fn extract_yospace_builder_url(body: &str, base_url: &str) -> Option<String> {
    let unescaped = html_unescape(body);
    if let Some(matched) = YOSPACE_ABSOLUTE_RE.find(&unescaped) {
        return Some(matched.as_str().to_string());
    }
    let relative = YOSPACE_RELATIVE_RE
        .captures(&unescaped)?
        .name("url")?
        .as_str();
    Some(urljoin(base_url, relative))
}

fn urljoin(base: &str, reference: &str) -> String {
    Url::parse(base)
        .and_then(|base| base.join(reference))
        .map(|url| url.to_string())
        .unwrap_or_else(|_| reference.to_string())
}

/// Minimal HTML entity decode (URLs mostly carry `&amp;`). `&amp;` is decoded
/// last so escaped entities aren't double-decoded.
fn html_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Merge sender customData layers; later layers override earlier ones.
#[must_use]
pub fn merged_custom_data(layers: &[Option<&Value>]) -> Map<String, Value> {
    let mut merged = Map::new();
    for layer in layers {
        if let Some(Value::Object(object)) = layer {
            for (key, value) in object {
                merged.insert(key.clone(), value.clone());
            }
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yospace_relative_url_is_joined_against_base() {
        let body = r#"<Response><MPD href="/csm/builder/proxy.1,proxy.2.mpd?yo.p.si=abc&amp;ss.sig=sig" /></Response>"#;
        let url = extract_yospace_builder_url(body, "https://yospace.example/access").unwrap();
        assert_eq!(
            url,
            "https://yospace.example/csm/builder/proxy.1,proxy.2.mpd?yo.p.si=abc&ss.sig=sig"
        );
    }

    #[test]
    fn sensitive_bearer_marks_header_sensitive() {
        let value = sensitive_bearer("secret-token");
        assert!(value.is_sensitive());
        assert_eq!(value.to_str().unwrap(), "Bearer secret-token");
    }
}

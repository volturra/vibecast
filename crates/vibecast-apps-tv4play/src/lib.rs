//! Bundled TV4 Play app.
//!
//! `Tv4Session` holds its mutable auth/playback state behind a `tokio::Mutex`
//! and broadcasts `Tv4Message` snapshots through
//! `AppContext::broadcast_custom`.

#![forbid(unsafe_code)]

mod api;
mod models;

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Map, Value};
use tokio::sync::{Mutex, OwnedMutexGuard};
use vibecast_sdk::{
    build_same_host_http_client, mime_from_url_path, normalize_stream_type, validate_outbound_dns,
    validate_outbound_url, AppContext, AppManifest, AppProvider, AppSession, DrmInfo, DrmSystem,
    LaunchCredentials, LaunchError, LoadRequest, MediaImage, MediaMetadata, MediaResolveCode,
    MediaResolveError, MessageDisposition, PlaybackMedia, PlaybackState, PlaybackStream,
    StreamSource, StreamType,
};

use crate::api::{merged_custom_data, Tv4AuthTokens, Tv4Error, Tv4PlayApi, Tv4ResolvedMedia};
use crate::models::{
    Tv4AssetMetadata, Tv4Capabilities, Tv4Images, Tv4Media, Tv4Message, Tv4PlaybackItem,
    Tv4PlaybackResponse, Tv4Progress, Tv4SeekableRange,
};

const NS_TV4: &str = "urn:x-cast:avod.chromecast";
const APP_IDS: &[&str] = &["B6470434"];
const ICON_URL: &str = "https://cast-receiver.a2d.tv/images/tv4play/logo.svg";

/// A chain of this many redirects fails a request.
const MAX_REDIRECTS: usize = 5;

/// TV4 Play app provider.
#[derive(Debug, Default)]
pub struct Tv4Play;

impl Tv4Play {
    /// Construct the provider.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AppProvider for Tv4Play {
    fn manifest(&self) -> AppManifest {
        AppManifest::without_settings("tv4play", APP_IDS, "TV4 Play v5")
            .with_icon_url(ICON_URL)
            .with_namespaces(&[NS_TV4])
    }
    async fn launch(
        &self,
        ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        let user_agent = Some(ctx.receiver.user_agent.as_str());
        let clients =
            build_same_host_http_client(user_agent, false, MAX_REDIRECTS, ctx.http_timeout())
                .and_then(|api| Ok((api, ctx.build_hardened_http_client(false, MAX_REDIRECTS)?)));
        let (client, url_client) = clients
            .map_err(|err| LaunchError::with_source("failed to build TV4 HTTP client", err))?;
        Ok(Arc::new(Tv4Session {
            api: Tv4PlayApi::new(client, url_client),
            login: Arc::default(),
            next_login_id: AtomicU64::new(1),
            state: Mutex::new(Tv4State::default()),
            allow_loopback: false,
        }))
    }
}

const MAX_KNOWN_TOKENS: usize = 16;

/// The TV4 login this session uses.
struct Login {
    /// Stable identifier across rotations of the same login chain.
    id: u64,
    /// Its latest refresh tokens, up to [`MAX_KNOWN_TOKENS`]. A refresh rotates
    /// the token, but a sender may still supply an earlier one: its LOAD failed,
    /// or another sender's LOAD did the refresh.
    known: Vec<String>,
    tokens: Tv4AuthTokens,
    profile_id: Option<String>,
}

/// Make `token` the latest of `known`, dropping the one longest unused if there
/// are too many.
fn remember(known: &mut Vec<String>, token: String) {
    known.retain(|earlier| *earlier != token);
    known.push(token);
    if known.len() > MAX_KNOWN_TOKENS {
        known.remove(0);
    }
}

#[derive(Default)]
struct Tv4State {
    asset_id: Option<String>,
    media: Option<PlaybackMedia>,
    playback: Option<Tv4PlaybackResponse>,
    playback_state: Option<PlaybackState>,
}

/// A running TV4 Play session owning its auth + playback state.
struct Tv4Session {
    api: Tv4PlayApi,
    /// The latest login, also for LOADs that supply none. Locked during a
    /// refresh, so an overlapping LOAD waits for its outcome.
    login: Arc<Mutex<Option<Login>>>,
    next_login_id: AtomicU64,
    state: Mutex<Tv4State>,
    /// Permit loopback media URLs (`true` only in tests).
    allow_loopback: bool,
}

#[async_trait]
impl AppSession for Tv4Session {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let asset_id = extract_asset_id(request);
        // Dots, and control characters that a URL drops, would name another path.
        if asset_id.chars().all(|c| c == '.' || c.is_control()) {
            return Err(MediaResolveError::invalid_request("INVALID_CONTENT_ID"));
        }
        if asset_id.contains("://") {
            let media = direct_media(ctx, request, &asset_id, self.allow_loopback).await?;
            // Not a TV4 asset: there is nothing to announce on the namespace.
            *self.state.lock().await = Tv4State::default();
            return Ok(media);
        }

        let mut custom_data = merged_custom_data(&[
            request.custom_data.as_ref(),
            request.media.custom_data.as_ref(),
        ]);
        let refresh_token = optional_string(custom_data.get("refreshToken"));
        let supplied_refresh = refresh_token.is_some();
        let profile_id = optional_string(custom_data.get("profileId"));

        let access_token = optional_string(custom_data.get("accessToken"));

        // A login supplied with this LOAD wins over the session's stored one.
        let mut login_error = None;
        let apply_refresh = |result: Result<(u64, Tv4AuthTokens), Tv4Error>,
                             supplied_refresh: bool,
                             custom_data: &mut Map<String, Value>,
                             login_error: &mut Option<Tv4Error>,
                             fallback: Option<String>,
                             action: &str|
         -> Result<(String, Option<u64>), MediaResolveError> {
            match result {
                Ok((id, tokens)) => {
                    if supplied_refresh {
                        echo_refresh_token(custom_data, &tokens);
                    }
                    Ok((tokens.access_token, Some(id)))
                }
                Err(error) => match fallback {
                    Some(access_token) => {
                        tracing::warn!(%error, "TV4 {action} failed; using the LOAD's access token");
                        *login_error = Some(error);
                        Ok((access_token, None))
                    }
                    None => Err(map_refresh_error(error)),
                },
            }
        };
        let (token, renewable) = if let Some(refresh_token) = refresh_token {
            apply_refresh(
                self.sign_in(refresh_token, profile_id).await,
                true,
                &mut custom_data,
                &mut login_error,
                access_token.clone(),
                "refresh",
            )?
        } else if let Some(access_token) = access_token.clone() {
            (access_token, None)
        } else {
            let login = self.login.lock().await;
            let login = login.as_ref().ok_or_else(|| {
                MediaResolveError::new(MediaResolveCode::AuthRequired, "NOT_AUTHENTICATED")
            })?;
            (login.tokens.access_token.clone(), Some(login.id))
        };

        let mut resolved = self
            .api
            .resolve_media(&asset_id, Some(&token), &custom_data)
            .await;
        if let Some(login_id) = renewable {
            if matches!(&resolved, Err(error) if error.is_unauthorized()) {
                // The access token has expired; renew it once if still on the same login.
                let renewed = self.renew(login_id, &token).await.map(|t| (login_id, t));
                let (token, _) = apply_refresh(
                    renewed,
                    supplied_refresh,
                    &mut custom_data,
                    &mut login_error,
                    access_token,
                    "renewal",
                )?;
                resolved = self
                    .api
                    .resolve_media(&asset_id, Some(&token), &custom_data)
                    .await;
            }
        }
        let resolved = resolved.map_err(|error| match login_error {
            // The fallback token was no good either: report what stopped the login.
            Some(login_error) if error.is_unauthorized() => map_refresh_error(login_error),
            _ => map_tv4_error(error, "TV4_RESOLVE_FAILED"),
        })?;

        custom_data.remove("accessToken");
        let media = playback_media_from_resolved(ctx, request, &resolved, &custom_data, &asset_id);

        {
            let mut state = self.state.lock().await;
            state.asset_id = Some(asset_id);
            state.media = Some(media.clone());
            state.playback = Some(resolved.playback);
            // The previous asset's position says nothing about this one.
            state.playback_state = None;
        }
        self.broadcast_snapshot(ctx).await;
        Ok(media)
    }

    async fn on_message(
        &self,
        _ctx: &AppContext,
        namespace: &str,
        _data: &Value,
    ) -> MessageDisposition {
        if namespace == NS_TV4 {
            MessageDisposition::Handled
        } else {
            MessageDisposition::Unhandled
        }
    }

    async fn on_sender_connected(&self, ctx: &AppContext, _sender_id: &str) {
        let ended = self
            .state
            .lock()
            .await
            .playback_state
            .as_ref()
            .is_some_and(|state| state.idle_reason.is_some());
        if !ended {
            self.broadcast_snapshot(ctx).await;
        }
    }

    async fn on_playback_update(&self, ctx: &AppContext, state: PlaybackState) {
        let progress = {
            let mut guard = self.state.lock().await;
            let Some(media) = &guard.media else {
                return;
            };
            let names_other = state.content_id.is_some() && state.content_id != media.content_id;
            if names_other && !state.media_dropped {
                // A late report about the asset before this one. A stop or a failed
                // load counts whatever it names, as this asset may never have played.
                return;
            }
            let progress = progress(media, Some(&state));
            guard.playback_state = Some(state);
            progress
        };
        ctx.broadcast_custom(NS_TV4, progress).await;
    }
}

impl Tv4Session {
    /// The login id and tokens for the login a LOAD supplies, which becomes the session's.
    async fn sign_in(
        &self,
        supplied: String,
        profile_id: Option<String>,
    ) -> Result<(u64, Tv4AuthTokens), Tv4Error> {
        let mut slot = self.login.clone().lock_owned().await;
        let known = slot
            .as_mut()
            .filter(|login| login.known.contains(&supplied));
        let (login_id, refresh_token, known) = match known {
            Some(login) => {
                remember(&mut login.known, supplied);
                if login.profile_id == profile_id {
                    return Ok((login.id, login.tokens.clone()));
                }
                (
                    login.id,
                    login.tokens.refresh_token.clone(),
                    login.known.clone(),
                )
            }
            None => {
                let id = self.next_login_id.fetch_add(1, Ordering::Relaxed);
                (id, supplied.clone(), vec![supplied])
            }
        };
        let tokens = self
            .refresh(slot, login_id, refresh_token, known, profile_id)
            .await?;
        Ok((login_id, tokens))
    }

    /// Refresh login `login_id` if it is still stored and still holds `failed_access_token`.
    /// If another task already refreshed the same login, return its fresh tokens without
    /// rotating again.
    async fn renew(
        &self,
        login_id: u64,
        failed_access_token: &str,
    ) -> Result<Tv4AuthTokens, Tv4Error> {
        let slot = self.login.clone().lock_owned().await;
        let Some(login) = slot.as_ref().filter(|login| login.id == login_id) else {
            return Err(Tv4Error::NoAccessToken);
        };
        if login.tokens.access_token != failed_access_token {
            return Ok(login.tokens.clone());
        }
        let refresh_token = login.tokens.refresh_token.clone();
        let known = login.known.clone();
        let profile_id = login.profile_id.clone();
        self.refresh(slot, login_id, refresh_token, known, profile_id)
            .await
    }

    /// Exchange `refresh_token` and store the result in `slot`. A failure
    /// leaves the stored login as it was.
    async fn refresh(
        &self,
        mut slot: OwnedMutexGuard<Option<Login>>,
        id: u64,
        refresh_token: String,
        mut known: Vec<String>,
        profile_id: Option<String>,
    ) -> Result<Tv4AuthTokens, Tv4Error> {
        let api = self.api.clone();
        // On its own task: the hub drops a superseded LOAD's future, and losing
        // the response would lose the only copy of the rotated token.
        tokio::spawn(async move {
            let tokens = api
                .refresh_auth(&refresh_token, profile_id.as_deref())
                .await?;
            remember(&mut known, tokens.refresh_token.clone());
            *slot = Some(Login {
                id,
                known,
                tokens: tokens.clone(),
                profile_id,
            });
            Ok(tokens)
        })
        .await
        .unwrap_or_else(|error| {
            tracing::error!(%error, "TV4 refresh task failed");
            Err(Tv4Error::NoAccessToken)
        })
    }

    async fn broadcast_snapshot(&self, ctx: &AppContext) {
        let snapshot = {
            let state = self.state.lock().await;
            match (state.asset_id.clone(), state.media.clone()) {
                (Some(asset_id), Some(media)) => Some((
                    asset_id,
                    media,
                    state.playback.clone(),
                    state.playback_state.clone(),
                )),
                _ => None,
            }
        };
        let Some((asset_id, media, playback, playback_state)) = snapshot else {
            return;
        };
        ctx.broadcast_custom(
            NS_TV4,
            Tv4Message::AssetId {
                value: asset_id.clone(),
            },
        )
        .await;
        ctx.broadcast_custom(
            NS_TV4,
            Tv4Message::AssetMetadata {
                value: asset_metadata(&asset_id, &media, playback.as_ref()),
            },
        )
        .await;
        ctx.broadcast_custom(
            NS_TV4,
            Tv4Message::PlaybackCapabilities {
                value: capabilities(playback.as_ref()),
            },
        )
        .await;
        ctx.broadcast_custom(NS_TV4, progress(&media, playback_state.as_ref()))
            .await;
    }
}

fn progress(media: &PlaybackMedia, playback_state: Option<&PlaybackState>) -> Tv4Message {
    let duration = playback_state
        .and_then(|s| s.duration)
        .or(media.duration)
        .unwrap_or(0.0)
        .max(0.0);
    let current_time = playback_state.map_or(0.0, |s| s.current_time).max(0.0);
    let progress = Tv4Progress {
        current_time,
        position: current_time,
        duration,
        is_in_ad_break: false,
        live_seekable_range: Tv4SeekableRange {
            start: 0.0,
            end: duration,
        },
    };
    if media.stream_type == StreamType::Live {
        Tv4Message::LiveProgressData(progress)
    } else {
        Tv4Message::ProgressData(progress)
    }
}

fn extract_asset_id(request: &LoadRequest) -> String {
    let content_id = request.media.content_id.trim();
    if !content_id.is_empty() {
        return content_id.to_string();
    }
    if let Some(Value::Object(object)) = request.media.custom_data.as_ref() {
        if let Some(Value::String(asset_id)) = object.get("assetId") {
            let trimmed = asset_id.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

fn optional_string(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// Echo the rotated refresh token into `custom_data` only when the LOAD itself
/// supplied `refreshToken`, so the TV4 sender learns the rotated single-use
/// token for its next session. `accessToken` is stripped and tokenless LOADs
/// never receive the stored account's rotated `refreshToken`.
fn echo_refresh_token(custom_data: &mut Map<String, Value>, tokens: &Tv4AuthTokens) {
    let token = Value::String(tokens.refresh_token.clone());
    custom_data.insert("refreshToken".to_string(), token);
}

async fn direct_media(
    ctx: &AppContext,
    request: &LoadRequest,
    content_id: &str,
    allow_loopback: bool,
) -> Result<PlaybackMedia, MediaResolveError> {
    let media = &request.media;
    let url = media.content_url.as_deref().unwrap_or(content_id);
    let parsed =
        validate_outbound_url(url, allow_loopback).map_err(MediaResolveError::invalid_request)?;
    validate_outbound_dns(&parsed, allow_loopback)
        .await
        .map_err(MediaResolveError::invalid_request)?;
    let url = parsed.to_string();
    let content_type = if media.content_type.is_empty() {
        mime_from_url_path(&url).unwrap_or("video/mp4").to_string()
    } else {
        media.content_type.clone()
    };
    let metadata = media.metadata.as_ref();
    let mut custom_data =
        merged_custom_data(&[request.custom_data.as_ref(), media.custom_data.as_ref()]);
    custom_data.remove("accessToken");
    custom_data.remove("refreshToken");
    Ok(PlaybackMedia {
        session_id: ctx.session_id.clone(),
        streams: vec![PlaybackStream {
            source: StreamSource::Url(url),
            content_type,
            drm: None,
            segment_query: None,
            request_headers: Default::default(),
        }],
        stream_type: normalize_stream_type(media.stream_type),
        content_id: Some(content_id.to_string()),
        title: metadata.and_then(|m| m.title.clone()),
        subtitle: metadata.and_then(|m| m.subtitle.clone()),
        artist: None,
        album_artist: None,
        album_name: None,
        track_number: None,
        disc_number: None,
        images: metadata.map(|m| m.images.clone()).unwrap_or_default(),
        duration: media.duration,
        autoplay: request.autoplay,
        start_time: request.current_time,
        playback_rate: None,
        custom_data: Some(Value::Object(custom_data)),
    })
}

fn playback_media_from_resolved(
    ctx: &AppContext,
    request: &LoadRequest,
    resolved: &Tv4ResolvedMedia,
    custom_data: &Map<String, Value>,
    asset_id: &str,
) -> PlaybackMedia {
    let playback = &resolved.playback;
    let item = playback.playback_item.as_ref();
    let playback_metadata = playback.metadata.as_ref();
    let metadata = resolved.metadata.as_ref();

    let duration = playback_metadata
        .and_then(|m| m.duration)
        .or(request.media.duration);

    let mut custom_payload = custom_data.clone();
    custom_payload.insert(
        "mediaType".to_string(),
        Value::String(
            playback_metadata
                .and_then(|m| m.media_type.clone())
                .unwrap_or_default(),
        ),
    );
    if let Some(item) = item {
        custom_payload.insert(
            "subtitles".to_string(),
            serde_json::to_value(&item.subtitles).unwrap_or_default(),
        );
        custom_payload.insert(
            "subs".to_string(),
            serde_json::to_value(&item.subs).unwrap_or_default(),
        );
        custom_payload.insert(
            "thumbnails".to_string(),
            serde_json::to_value(&item.thumbnails).unwrap_or_default(),
        );
    }

    PlaybackMedia {
        session_id: ctx.session_id.clone(),
        streams: vec![PlaybackStream {
            source: StreamSource::Url(resolved.manifest_url.clone()),
            content_type: resolved.content_type.clone(),
            drm: drm_info(item),
            segment_query: None,
            request_headers: Default::default(),
        }],
        stream_type: stream_type(playback),
        content_id: Some(asset_id.to_string()),
        title: title(metadata, playback_metadata.and_then(|m| m.title.clone())),
        subtitle: subtitle(metadata, request.media.metadata.as_ref()),
        artist: None,
        album_artist: None,
        album_name: None,
        track_number: None,
        disc_number: None,
        images: images(metadata, playback_metadata.and_then(|m| m.image.as_deref())),
        duration,
        autoplay: request.autoplay,
        start_time: request.current_time,
        playback_rate: None,
        custom_data: Some(Value::Object(custom_payload)),
    }
}

fn drm_info(item: Option<&Tv4PlaybackItem>) -> Option<DrmInfo> {
    let license = item?.license.as_ref()?;
    let present = |value: &Option<String>| value.clone().filter(|s| !s.is_empty());
    let (Some(server), Some(token)) = (
        present(&license.castlabs_server),
        present(&license.castlabs_token),
    ) else {
        tracing::warn!("TV4 license without a server or token; playing without DRM");
        return None;
    };
    let mut drm = DrmInfo::new(DrmSystem::Widevine, server);
    drm.headers.insert("x-dt-auth-token".to_string(), token);
    Some(drm)
}

fn stream_type(playback: &Tv4PlaybackResponse) -> StreamType {
    if playback.metadata.as_ref().is_some_and(|m| m.is_live) {
        return StreamType::Live;
    }
    if playback
        .playback_item
        .as_ref()
        .and_then(|i| i.state.as_deref())
        == Some("live")
    {
        return StreamType::Live;
    }
    StreamType::Buffered
}

fn title(metadata: Option<&Tv4Media>, fallback: Option<String>) -> Option<String> {
    match metadata {
        Some(media) => media
            .extended_title
            .clone()
            .or_else(|| media.title.clone())
            .or(fallback),
        None => fallback,
    }
}

fn subtitle(metadata: Option<&Tv4Media>, fallback: Option<&MediaMetadata>) -> Option<String> {
    if let Some(media) = metadata {
        if let Some(title) = media.series.as_ref().and_then(|s| s.title.clone()) {
            return Some(title);
        }
        if let Some(medium) = media.synopsis.as_ref().and_then(|s| s.medium.clone()) {
            return Some(medium);
        }
    }
    fallback.and_then(|f| f.subtitle.clone())
}

fn images(metadata: Option<&Tv4Media>, fallback_url: Option<&str>) -> Vec<MediaImage> {
    let mut urls: Vec<String> = Vec::new();
    if let Some(media) = metadata {
        urls.extend(image_urls(media.images.as_ref()));
        if let Some(series) = &media.series {
            urls.extend(image_urls(series.images.as_ref()));
        }
    }
    if let Some(url) = fallback_url {
        urls.push(url.to_string());
    }

    let mut seen = HashSet::new();
    urls.into_iter()
        .filter(|url| !url.is_empty() && seen.insert(url.clone()))
        .map(|url| MediaImage {
            url,
            height: None,
            width: None,
        })
        .collect()
}

fn image_urls(images: Option<&Tv4Images>) -> Vec<String> {
    let Some(images) = images else {
        return Vec::new();
    };
    [&images.main16x9, &images.poster2x3, &images.logo]
        .into_iter()
        .filter_map(|image| image.as_ref().and_then(|i| i.source.clone()))
        .collect()
}

fn asset_metadata(
    asset_id: &str,
    media: &PlaybackMedia,
    playback: Option<&Tv4PlaybackResponse>,
) -> Tv4AssetMetadata {
    let media_type = playback
        .and_then(|p| p.metadata.as_ref())
        .and_then(|m| m.media_type.clone())
        .unwrap_or_default();
    Tv4AssetMetadata {
        id: asset_id.to_string(),
        title: media.title.clone(),
        description: media.subtitle.clone(),
        image: media.images.first().map(|image| image.url.clone()),
        media_type,
        is_live: media.stream_type == StreamType::Live,
    }
}

fn capabilities(playback: Option<&Tv4PlaybackResponse>) -> Tv4Capabilities {
    let capabilities = playback.map(|p| &p.capabilities);
    Tv4Capabilities {
        pause: capabilities.is_none_or(|c| c.pause),
        seek: capabilities.is_none_or(|c| c.seek),
        skip_ads: false,
        stream_switch: capabilities.is_some_and(|c| c.stream_switch),
    }
}

fn map_refresh_error(error: Tv4Error) -> MediaResolveError {
    const DETAIL: &str = "TV4_AUTH_REFRESH_FAILED";
    if error.is_refresh_refused() {
        tracing::warn!(%error, "TV4 login refused");
        return MediaResolveError::new(MediaResolveCode::AuthRequired, DETAIL);
    }
    map_tv4_error(error, DETAIL)
}

fn map_tv4_error(error: Tv4Error, detail: &str) -> MediaResolveError {
    tracing::warn!(%error, detail, "TV4 request failed");
    match error {
        Tv4Error::NoManifestUrl => MediaResolveError::content_unavailable("NO_MANIFEST_URL"),
        Tv4Error::NoAccessToken | Tv4Error::AccessUrl | Tv4Error::BodyRead | Tv4Error::Decode => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, detail)
        }
        Tv4Error::Http(error) => {
            let mut mapped = MediaResolveError::from(error);
            mapped.detail_code = Some(detail.to_string());
            mapped
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex as StdMutex};

    use serde_json::json;
    use vibecast_sdk::{IdleReason, MediaInfo, PlayerState, ReceiverContext, SenderChannel};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use crate::api::{Tv4ApiConfig, Tv4PlayApi};

    use super::*;

    #[derive(Default, Clone)]
    struct RecordingSender {
        messages: Arc<StdMutex<Vec<(String, Value)>>>,
    }

    #[async_trait]
    impl SenderChannel for RecordingSender {
        async fn send_custom(&self, namespace: &str, data: Value) {
            self.messages
                .lock()
                .unwrap()
                .push((namespace.to_string(), data));
        }
        async fn broadcast_custom(&self, namespace: &str, data: Value) {
            self.messages
                .lock()
                .unwrap()
                .push((namespace.to_string(), data));
        }
    }

    fn context(sender: Arc<dyn SenderChannel>) -> AppContext {
        AppContext::new(
            "sess-1",
            "pid-1",
            "B6470434",
            reqwest::Client::new(),
            ReceiverContext::new(
                "Living Room",
                "Chromecast",
                "receiver-device-id",
                PathBuf::from("/tmp/vibecast-tests/apps/tv4play"),
            ),
            sender,
        )
    }

    fn session(server: &MockServer, tokens: Option<Tv4AuthTokens>) -> Tv4Session {
        let config = Tv4ApiConfig {
            auth_url: format!("{}/auth/token", server.uri()),
            graphql_url: format!("{}/graphql", server.uri()),
            playback_base: server.uri(),
            allow_loopback: true,
        };
        Tv4Session {
            api: Tv4PlayApi::with_config(reqwest::Client::new(), config),
            login: Arc::new(Mutex::new(tokens.map(|tokens| Login {
                id: 1,
                known: vec![tokens.refresh_token.clone()],
                tokens,
                profile_id: None,
            }))),
            next_login_id: AtomicU64::new(2),
            state: Mutex::new(Tv4State::default()),
            allow_loopback: true,
        }
    }

    fn load(content_id: &str, custom_data: Option<Value>) -> LoadRequest {
        LoadRequest {
            request_id: 1,
            media: MediaInfo {
                content_id: content_id.into(),
                content_type: String::new(),
                stream_type: StreamType::None,
                metadata: None,
                duration: None,
                custom_data: None,
                content_url: None,
                media_category: None,
                start_absolute_time: None,
                is_live_media: None,
            },
            autoplay: true,
            current_time: 0.0,
            playback_rate: None,
            custom_data,
        }
    }

    fn playback_payload(base: &str, is_live: bool, state: &str, yospace: bool) -> Value {
        let mut item = json!({
            "type": "dash",
            "state": state,
            "manifestUrl": "https://vod.streaming.a2d.tv/original.mpd",
            "license": {
                "castlabsServer": "https://lic.example/wv",
                "castlabsToken": "drm-token-1",
                "type": "widevine",
            },
            "subtitles": [{"type": "vtt", "language": "sv", "url": "https://subs/sv.vtt"}],
            "subs": [],
            "thumbnails": [],
        });
        if yospace {
            item["accessUrl"] = json!(format!("{base}/access"));
            item["accessUrlType"] = json!("yospace");
        }
        json!({
            "id": "asset",
            "metadata": {
                "title": "Playback title",
                "type": if is_live { "channel" } else { "episode" },
                "duration": if is_live { 0 } else { 3019 },
                "isLive": is_live,
                "image": "https://img/fallback.jpg",
            },
            "playbackItem": item,
            "capabilities": {"pause": true, "seek": true, "stream_switch": false},
        })
    }

    #[test]
    fn app_manifest() {
        let manifest = Tv4Play::new().manifest();
        assert_eq!(manifest.app_ids, APP_IDS);
        assert_eq!(manifest.display_name, "TV4 Play v5");
        assert_eq!(manifest.app_key, "tv4play");
        assert_eq!(manifest.icon_url, Some(ICON_URL));
        assert_eq!(manifest.namespaces, &[NS_TV4]);
        assert!(manifest.settings.settings().is_empty());
    }

    struct VodRouter {
        base: String,
    }

    impl Respond for VodRouter {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let path = request.url.path();
            let base = &self.base;
            if path == "/auth/token" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "access-1",
                    "refresh_token": "refresh-2",
                    "expires_in": 10800000,
                }));
            }
            if path == "/graphql" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "data": {"media": {
                        "__typename": "Episode",
                        "title": "Avsnitt 1",
                        "extendedTitle": "Coldwater - Avsnitt 1, Sasong 1",
                        "images": {"main16x9": {"source": "https://img/main.jpg"}},
                        "series": {"title": "Coldwater"},
                    }}
                }));
            }
            if path.starts_with("/play/asset-vod") {
                assert_eq!(
                    request.headers.get("x-jwt").and_then(|v| v.to_str().ok()),
                    Some("Bearer access-1")
                );
                return ResponseTemplate::new(200)
                    .set_body_json(playback_payload(base, false, "vod", true));
            }
            if path == "/access" {
                return ResponseTemplate::new(200).set_body_string(concat!(
                    "<Response><MPD href=\"/csm/builder/proxy.1,proxy.2.mpd",
                    "?yo.p.si=abc&amp;ss.sig=sig\" /></Response>"
                ));
            }
            ResponseTemplate::new(404)
        }
    }

    #[tokio::test]
    async fn resolves_vod_with_auth_refresh_and_yospace() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(VodRouter { base: server.uri() })
            .mount(&server)
            .await;

        let recorder = RecordingSender::default();
        let ctx = context(Arc::new(recorder.clone()));
        let session = session(&server, None);
        let media = session
            .resolve_media(
                &ctx,
                &load(
                    "asset-vod",
                    Some(json!({
                        "refreshToken": "refresh-1",
                        "profileId": "default",
                        "gdpr": "consent-1",
                    })),
                ),
            )
            .await
            .expect("resolve should succeed");

        assert_eq!(media.stream_type, StreamType::Buffered);
        assert_eq!(
            media.streams[0].source.as_url(),
            Some(
                format!(
                    "{}/csm/builder/proxy.1,proxy.2.mpd?yo.p.si=abc&ss.sig=sig",
                    server.uri()
                )
                .as_str()
            )
        );
        assert_eq!(media.streams[0].content_type, "application/dash+xml");
        let drm = media.streams[0].drm.as_ref().unwrap();
        assert_eq!(drm.license_url, "https://lic.example/wv");
        assert_eq!(
            drm.headers.get("x-dt-auth-token").map(String::as_str),
            Some("drm-token-1")
        );
        assert_eq!(
            media.title.as_deref(),
            Some("Coldwater - Avsnitt 1, Sasong 1")
        );
        assert_eq!(media.subtitle.as_deref(), Some("Coldwater"));
        assert_eq!(media.images[0].url, "https://img/main.jpg");
        assert_eq!(media.duration, Some(3019.0));
        let custom = media.custom_data.unwrap();
        assert_eq!(custom["refreshToken"], "refresh-2");
        assert_eq!(custom["mediaType"], "episode");

        let messages = recorder.messages.lock().unwrap();
        let types: Vec<&str> = messages
            .iter()
            .map(|(_, v)| v["type"].as_str().unwrap())
            .collect();
        assert_eq!(
            types,
            [
                "assetId",
                "assetMetadata",
                "playbackCapabilities",
                "progressData"
            ]
        );
    }

    struct LiveRouter {
        base: String,
    }

    impl Respond for LiveRouter {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let path = request.url.path();
            if path == "/graphql" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "data": {"media": {"__typename": "Channel", "title": "TV4",
                        "images": {"logo": {"source": "https://img/logo.svg"}}}}
                }));
            }
            if path.starts_with("/play/live-asset") {
                return ResponseTemplate::new(200)
                    .set_body_json(playback_payload(&self.base, true, "live", false));
            }
            ResponseTemplate::new(404)
        }
    }

    #[tokio::test]
    async fn resolves_live_with_manifest_url_and_preset_token() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(LiveRouter { base: server.uri() })
            .mount(&server)
            .await;

        let session = session(
            &server,
            Some(Tv4AuthTokens {
                access_token: "access-1".into(),
                refresh_token: String::new(),
            }),
        );
        let ctx = context(Arc::new(RecordingSender::default()));
        let media = session
            .resolve_media(&ctx, &load("live-asset", None))
            .await
            .expect("resolve should succeed");

        assert_eq!(media.stream_type, StreamType::Live);
        assert_eq!(
            media.streams[0].source.as_url(),
            Some("https://vod.streaming.a2d.tv/original.mpd")
        );
        assert_eq!(media.content_id.as_deref(), Some("live-asset"));
        assert_eq!(media.title.as_deref(), Some("TV4"));
        assert_eq!(media.duration, Some(0.0));
    }

    #[tokio::test]
    async fn missing_auth_returns_auth_required() {
        let server = MockServer::start().await;
        let session = session(&server, None);
        let ctx = context(Arc::new(RecordingSender::default()));
        let result = session.resolve_media(&ctx, &load("asset-vod", None)).await;
        let error = result.unwrap_err();
        assert_eq!(error.reason(), "AUTH_REQUIRED");
        assert_eq!(error.detail_code.as_deref(), Some("NOT_AUTHENTICATED"));
    }

    #[tokio::test]
    async fn playback_update_broadcasts_progress() {
        let server = MockServer::start().await;
        let session = session(&server, None);
        {
            let mut media = PlaybackMedia::new("sess-1", vec![], StreamType::Buffered);
            media.duration = Some(120.0);
            let mut state = session.state.lock().await;
            state.asset_id = Some("asset-1".into());
            state.media = Some(media);
        }

        let recorder = RecordingSender::default();
        let ctx = context(Arc::new(recorder.clone()));
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: None,
                    player_state: PlayerState::Playing,
                    current_time: 42.0,
                    duration: Some(120.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;

        let messages = recorder.messages.lock().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(
            messages[0].1,
            json!({
                "type": "progressData",
                "currentTime": 42.0,
                "position": 42.0,
                "duration": 120.0,
                "isInAdBreak": false,
                "liveSeekableRange": {"start": 0.0, "end": 120.0},
            })
        );
    }

    /// A TV4 account whose refresh tokens are single-use: `valid` is the only
    /// refresh token accepted, and each refresh rotates it. `access` is the
    /// only access token the playback API accepts.
    #[derive(Clone)]
    struct Account {
        base: String,
        valid: Arc<StdMutex<u32>>,
        access: Arc<StdMutex<String>>,
        slow_metadata: bool,
        refreshes: Arc<StdMutex<u32>>,
        /// The profile id each accepted refresh carried.
        profiles: Arc<StdMutex<Vec<Value>>>,
        /// Answer the Yospace access URL with a manifest on a restricted address.
        restricted_manifest: Arc<StdMutex<bool>>,
        /// Answer refreshes with this status instead.
        outage: Arc<StdMutex<Option<u16>>>,
    }

    impl Account {
        async fn start(slow_metadata: bool) -> (MockServer, Self) {
            let server = MockServer::start().await;
            let account = Self {
                base: server.uri(),
                valid: Arc::new(StdMutex::new(1)),
                access: Arc::new(StdMutex::new("access-1".into())),
                slow_metadata,
                refreshes: Arc::default(),
                profiles: Arc::default(),
                restricted_manifest: Arc::default(),
                outage: Arc::default(),
            };
            Mock::given(wiremock::matchers::any())
                .respond_with(account.clone())
                .mount(&server)
                .await;
            (server, account)
        }
    }

    impl Respond for Account {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let path = request.url.path();
            if path == "/auth/token" {
                *self.refreshes.lock().unwrap() += 1;
                if let Some(status) = *self.outage.lock().unwrap() {
                    return ResponseTemplate::new(status);
                }
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let mut valid = self.valid.lock().unwrap();
                if body["refresh_token"] != format!("refresh-{valid}") {
                    return ResponseTemplate::new(400);
                }
                *valid += 1;
                self.profiles
                    .lock()
                    .unwrap()
                    .push(body["profile_id"].clone());
                let access = format!("access-{valid}");
                *self.access.lock().unwrap() = access.clone();
                // Delayed, so a test can drop a LOAD between rotation and reply.
                return ResponseTemplate::new(200)
                    .set_body_json(json!({
                        "access_token": access,
                        "refresh_token": format!("refresh-{valid}"),
                    }))
                    .set_delay(std::time::Duration::from_millis(50));
            }
            if path == "/graphql" && self.slow_metadata {
                return ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(20));
            }
            if path == "/play/huge" {
                return ResponseTemplate::new(200)
                    .set_body_string(format!("{{}}{}", " ".repeat(5 * 1024 * 1024)));
            }
            if path == "/access" {
                if *self.restricted_manifest.lock().unwrap() {
                    return ResponseTemplate::new(200)
                        .set_body_string("http://169.254.169.254/csm/builder/x.mpd");
                }
                return ResponseTemplate::new(401);
            }
            if path == "/play/missing" {
                return ResponseTemplate::new(404);
            }
            if path.starts_with("/play/") {
                let jwt = request.headers.get("x-jwt").and_then(|v| v.to_str().ok());
                if jwt != Some(&format!("Bearer {}", self.access.lock().unwrap())) {
                    return ResponseTemplate::new(401);
                }
                let yospace = path == "/play/yospace";
                let mut payload = playback_payload(&self.base, false, "vod", yospace);
                payload["capabilities"]["stream_switch"] = json!(true);
                payload["capabilities"]["seek"] = Value::Null;
                return ResponseTemplate::new(200).set_body_json(payload);
            }
            ResponseTemplate::new(404)
        }
    }

    fn quiet_context() -> AppContext {
        context(Arc::new(RecordingSender::default()))
    }

    fn sent(recorder: &RecordingSender, kind: &str) -> Vec<Value> {
        let messages = recorder.messages.lock().unwrap();
        let of_kind = messages.iter().filter(|(_, v)| v["type"] == kind);
        of_kind.map(|(_, v)| v.clone()).collect()
    }

    fn playing(current_time: f64, duration: f64) -> PlaybackState {
        PlaybackState {
            content_id: None,
            player_state: PlayerState::Playing,
            current_time,
            duration: Some(duration),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        }
    }

    #[tokio::test]
    async fn sender_keeps_supplying_its_rotated_refresh_token() {
        let (server, _account) = Account::start(false).await;
        let session = session(&server, None);
        let login = Some(json!({"refreshToken": "refresh-1", "accessToken": "stale"}));

        // The first LOAD consumes refresh-1, then fails to resolve.
        let failed = session
            .resolve_media(&quiet_context(), &load("missing", login.clone()))
            .await;
        assert_eq!(failed.unwrap_err().reason(), "CONTENT_UNAVAILABLE");

        let media = session
            .resolve_media(&quiet_context(), &load("asset", login))
            .await
            .expect("the session continues from the rotated token");
        assert_eq!(media.custom_data.unwrap()["refreshToken"], "refresh-2");

        // One sender moving on to refresh-2 leaves another's refresh-1 usable.
        for token in ["refresh-2", "refresh-1"] {
            let login = Some(json!({"refreshToken": token}));
            session
                .resolve_media(&quiet_context(), &load("asset", login))
                .await
                .expect(token);
        }
    }

    #[tokio::test]
    async fn supplied_token_stays_known_through_many_refreshes() {
        let (server, account) = Account::start(false).await;
        let session = session(&server, None);
        for refresh in 0..=MAX_KNOWN_TOKENS {
            let login = json!({"refreshToken": "refresh-1", "profileId": refresh.to_string()});
            session
                .resolve_media(&quiet_context(), &load("asset", Some(login)))
                .await
                .unwrap_or_else(|error| panic!("refresh {refresh}: {error:?}"));
        }
        let login = session.login.lock().await;
        assert_eq!(login.as_ref().unwrap().known.len(), MAX_KNOWN_TOKENS);
        assert_eq!(account.profiles.lock().unwrap().len(), MAX_KNOWN_TOKENS + 1);
    }

    #[test]
    fn null_capabilities_are_the_default() {
        let playback: Tv4PlaybackResponse =
            serde_json::from_value(json!({"capabilities": null})).unwrap();
        assert!(playback.capabilities.pause);
    }

    #[tokio::test]
    async fn refresh_survives_a_superseded_load() {
        let (server, account) = Account::start(false).await;
        let session = session(&server, None);
        let login = Some(json!({"refreshToken": "refresh-1"}));
        {
            let ctx = quiet_context();
            let request = load("asset", login.clone());
            let mut superseded = session.resolve_media(&ctx, &request);
            // Drive it until the server has rotated the token, then drop it.
            while *account.valid.lock().unwrap() == 1 {
                let _ =
                    tokio::time::timeout(std::time::Duration::from_micros(50), superseded.as_mut())
                        .await;
            }
        }
        for login in [None, login] {
            session
                .resolve_media(&quiet_context(), &load("asset", login))
                .await
                .expect("the rotated token must not be lost");
        }
    }

    #[tokio::test]
    async fn neither_an_outage_nor_another_senders_bad_token_loses_a_login() {
        let (server, account) = Account::start(false).await;
        let session = session(&server, None);
        let mine = load("asset", Some(json!({"refreshToken": "refresh-1"})));
        session
            .resolve_media(&quiet_context(), &mine)
            .await
            .unwrap();

        for status in [429, 503] {
            *account.outage.lock().unwrap() = Some(status);
            *account.access.lock().unwrap() = "a newer one".into();
            let failed = session.resolve_media(&quiet_context(), &mine).await;
            assert!(failed.is_err());
        }
        *account.outage.lock().unwrap() = None;
        let theirs = load("asset", Some(json!({"refreshToken": "junk"})));
        let failed = session.resolve_media(&quiet_context(), &theirs).await;
        assert!(failed.is_err());

        for request in [load("asset", None), mine] {
            session
                .resolve_media(&quiet_context(), &request)
                .await
                .expect("the login must survive");
        }
    }

    #[tokio::test]
    async fn overlapping_loads_share_one_refresh() {
        let (server, account) = Account::start(false).await;
        let session = session(&server, None);
        let ctx = quiet_context();
        let request = load("asset", Some(json!({"refreshToken": "refresh-1"})));
        let mut superseded = session.resolve_media(&ctx, &request);
        while *account.refreshes.lock().unwrap() == 0 {
            let step = std::time::Duration::from_millis(1);
            let _ = tokio::time::timeout(step, superseded.as_mut()).await;
        }
        // Superseded while waiting for the refresh in flight: sends nothing.
        for _ in 0..3 {
            let step = std::time::Duration::from_millis(1);
            let _ = tokio::time::timeout(step, session.resolve_media(&ctx, &request)).await;
        }
        session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(*account.refreshes.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn refused_refresh_token_asks_for_a_new_login() {
        let (server, _account) = Account::start(false).await;
        let request = load("asset", Some(json!({"refreshToken": "expired"})));
        let error = session(&server, None)
            .resolve_media(&quiet_context(), &request)
            .await
            .unwrap_err();
        assert_eq!(error.reason(), "AUTH_REQUIRED");
    }

    #[tokio::test]
    async fn supplied_access_token_serves_when_the_refresh_fails() {
        let (server, account) = Account::start(false).await;
        *account.outage.lock().unwrap() = Some(503);
        let tokens = json!({"refreshToken": "refresh-1", "accessToken": "access-1"});
        let session = session(&server, None);
        session
            .resolve_media(&quiet_context(), &load("asset", Some(tokens)))
            .await
            .expect("the access token is still valid");

        // The same when the stored login is refused and cannot be renewed.
        *account.outage.lock().unwrap() = None;
        let login = json!({"refreshToken": "refresh-1"});
        session
            .resolve_media(&quiet_context(), &load("asset", Some(login)))
            .await
            .unwrap();
        *account.outage.lock().unwrap() = Some(503);
        *account.access.lock().unwrap() = "fresh".into();
        let tokens = json!({"refreshToken": "refresh-1", "accessToken": "fresh"});
        session
            .resolve_media(&quiet_context(), &load("asset", Some(tokens)))
            .await
            .expect("the LOAD's own access token is valid");

        // If neither works, the outage is reported, not a refused login.
        let tokens = json!({"refreshToken": "refresh-1", "accessToken": "stale"});
        let failed = session
            .resolve_media(&quiet_context(), &load("asset", Some(tokens)))
            .await;
        assert_eq!(failed.unwrap_err().reason(), "UPSTREAM_FAILURE");
    }

    #[tokio::test]
    async fn asset_id_cannot_redirect_the_authenticated_request() {
        let (server, _account) = Account::start(false).await;
        for id in ["../secret?x=y#", "a/../../secret", "x?y=1", "..", ".\t."] {
            let request = load(id, Some(json!({"accessToken": "access-1"})));
            let _ = session(&server, None)
                .resolve_media(&quiet_context(), &request)
                .await;
        }
        let requests = server.received_requests().await.unwrap();
        let playback: Vec<_> = requests
            .iter()
            .filter(|request| request.headers.contains_key("x-jwt"))
            .collect();
        assert_eq!(playback.len(), 3);
        for request in playback {
            let segments = request.url.path_segments().unwrap().count();
            assert_eq!(
                (segments, request.url.path().starts_with("/play/")),
                (2, true)
            );
            assert!(request.url.query().unwrap().starts_with("preview=false"));
        }
    }

    #[tokio::test]
    async fn yospace_failure_falls_back_and_its_url_must_be_allowed() {
        let (server, account) = Account::start(false).await;
        let yospace = session(&server, None);
        for restricted_manifest in [false, true] {
            *account.restricted_manifest.lock().unwrap() = restricted_manifest;
            let request = load("yospace", Some(json!({"refreshToken": "refresh-1"})));
            let media = yospace
                .resolve_media(&quiet_context(), &request)
                .await
                .expect("the plain manifest still plays");
            let plain = Some("https://vod.streaming.a2d.tv/original.mpd");
            assert_eq!(media.streams[0].source.as_url(), plain);
        }
        // The 401 came from Yospace, so the TV4 login was not renewed.
        assert_eq!(*account.refreshes.lock().unwrap(), 1);

        let mut strict = session(&server, None);
        strict.api = Tv4PlayApi::with_config(
            reqwest::Client::new(),
            Tv4ApiConfig {
                auth_url: format!("{}/auth/token", server.uri()),
                graphql_url: format!("{}/graphql", server.uri()),
                playback_base: server.uri(),
                allow_loopback: false,
            },
        );
        let request = load("yospace", Some(json!({"refreshToken": "refresh-2"})));
        strict
            .resolve_media(&quiet_context(), &request)
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        let fetched = requests.iter().filter(|r| r.url.path() == "/access");
        assert_eq!(fetched.count(), 2, "a restricted URL must not be fetched");
    }

    #[tokio::test]
    async fn supplied_access_token_wins_over_the_stored_one() {
        let (server, _account) = Account::start(false).await;
        let stored = Tv4AuthTokens {
            access_token: "someone-else".into(),
            refresh_token: String::new(),
        };
        session(&server, Some(stored))
            .resolve_media(
                &quiet_context(),
                &load("asset", Some(json!({"accessToken": "access-1"}))),
            )
            .await
            .expect("the LOAD's own token should be used");
    }

    #[tokio::test]
    async fn expired_stored_access_token_is_renewed_once() {
        let (server, account) = Account::start(false).await;
        let stored = Tv4AuthTokens {
            access_token: "expired".into(),
            refresh_token: "refresh-1".into(),
        };
        let tv4 = session(&server, Some(stored));
        let media = tv4
            .resolve_media(
                &quiet_context(),
                &load("asset", Some(json!({"profileId": "someone-else"}))),
            )
            .await
            .expect("the stored refresh token should renew the session");
        let custom = media.custom_data.unwrap();
        assert!(custom.get("refreshToken").is_none());
        assert!(custom.get("accessToken").is_none());
        // The login's own profile (none here), not the one in this LOAD.
        assert_eq!(*account.profiles.lock().unwrap(), [Value::Null]);
        assert_eq!(*account.refreshes.lock().unwrap(), 1);
        // A follow-up tokenless LOAD reuses the renewed stored token without refreshing again.
        tv4.resolve_media(&quiet_context(), &load("asset", None))
            .await
            .unwrap();
        assert_eq!(*account.refreshes.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn concurrent_401s_on_same_login_refresh_once() {
        let (server, account) = Account::start(false).await;
        let stored = Tv4AuthTokens {
            access_token: "expired".into(),
            refresh_token: "refresh-1".into(),
        };
        let tv4 = session(&server, Some(stored));
        let ctx = quiet_context();
        let req = load("asset", None);
        let (a, b) = tokio::join!(tv4.resolve_media(&ctx, &req), tv4.resolve_media(&ctx, &req),);
        assert!(a.is_ok());
        assert!(b.is_ok());
        assert_eq!(*account.refreshes.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn stale_401_does_not_renew_a_replacement_login() {
        let (server, account) = Account::start(false).await;
        let stored = Tv4AuthTokens {
            access_token: "expired-a".into(),
            refresh_token: "refresh-a".into(),
        };
        let tv4 = session(&server, Some(stored));
        // Replace login A (id=1) with login B (id=2).
        *tv4.login.lock().await = Some(Login {
            id: 2,
            known: vec!["refresh-1".into()],
            tokens: Tv4AuthTokens {
                access_token: "access-1".into(),
                refresh_token: "refresh-1".into(),
            },
            profile_id: Some("profile-b".into()),
        });
        let result = tv4.renew(1, "expired-a").await;
        assert!(matches!(result, Err(Tv4Error::NoAccessToken)));
        assert_eq!(*account.refreshes.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn stalled_metadata_does_not_hold_up_playback() {
        let (server, _account) = Account::start(true).await;
        let started = std::time::Instant::now();
        let media = session(&server, None)
            .resolve_media(
                &quiet_context(),
                &load("asset", Some(json!({"accessToken": "access-1"}))),
            )
            .await
            .expect("metadata is optional");
        assert_eq!(media.title.as_deref(), Some("Playback title"));
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[tokio::test]
    async fn oversized_response_is_rejected() {
        let (server, _account) = Account::start(false).await;
        let error = session(&server, None)
            .resolve_media(
                &quiet_context(),
                &load("huge", Some(json!({"accessToken": "access-1"}))),
            )
            .await
            .unwrap_err();
        assert_eq!(error.reason(), "UPSTREAM_FAILURE");
    }

    #[tokio::test]
    async fn new_asset_starts_from_its_own_progress_and_capabilities() {
        let (server, _account) = Account::start(false).await;
        let session = session(&server, None);
        let previous = load("yospace", Some(json!({"accessToken": "access-1"})));
        session
            .resolve_media(&quiet_context(), &previous)
            .await
            .unwrap();
        session
            .on_playback_update(&quiet_context(), playing(2400.0, 99.0))
            .await;

        let recorder = RecordingSender::default();
        session
            .resolve_media(
                &context(Arc::new(recorder.clone())),
                &load("asset", Some(json!({"accessToken": "access-1"}))),
            )
            .await
            .unwrap();
        let progress = &sent(&recorder, "progressData")[0];
        assert_eq!(progress["currentTime"], 0.0);
        assert_eq!(progress["duration"], 3019.0);
        let capabilities = &sent(&recorder, "playbackCapabilities")[0];
        assert_eq!(capabilities["value"]["stream_switch"], true);
    }

    #[tokio::test]
    async fn late_report_about_another_asset_is_ignored() {
        let (server, _account) = Account::start(false).await;
        let session = session(&server, None);
        let request = load("asset", Some(json!({"accessToken": "access-1"})));
        session
            .resolve_media(&quiet_context(), &request)
            .await
            .unwrap();
        let recorder = RecordingSender::default();
        let ctx = context(Arc::new(recorder.clone()));
        for (id, reports) in [("previous", 0), ("asset", 1)] {
            let state = PlaybackState {
                content_id: Some(id.into()),
                ..playing(9.0, 99.0)
            };
            session.on_playback_update(&ctx, state).await;
            assert_eq!(sent(&recorder, "progressData").len(), reports, "{id}");
        }
    }

    #[tokio::test]
    async fn joining_sender_hears_nothing_about_stopped_or_replaced_assets() {
        let (server, _account) = Account::start(false).await;
        let session = session(&server, None);
        let asset = load("asset", Some(json!({"accessToken": "access-1"})));
        let joined = |recorder: &RecordingSender| context(Arc::new(recorder.clone()));

        session
            .resolve_media(&quiet_context(), &asset)
            .await
            .unwrap();
        let recorder = RecordingSender::default();
        session.on_sender_connected(&joined(&recorder), "s").await;
        assert_eq!(sent(&recorder, "assetId").len(), 1);

        let stopped = PlaybackState {
            player_state: PlayerState::Idle,
            idle_reason: Some(IdleReason::Cancelled),
            ..playing(0.0, 0.0)
        };
        session.on_playback_update(&quiet_context(), stopped).await;
        let recorder = RecordingSender::default();
        session.on_sender_connected(&joined(&recorder), "s").await;
        assert!(sent(&recorder, "assetId").is_empty());

        session
            .resolve_media(&quiet_context(), &asset)
            .await
            .unwrap();
        let direct = load("http://127.0.0.1/clip.mp4", None);
        session
            .resolve_media(&quiet_context(), &direct)
            .await
            .unwrap();
        let recorder = RecordingSender::default();
        session.on_sender_connected(&joined(&recorder), "s").await;
        assert!(sent(&recorder, "assetId").is_empty());
    }

    #[tokio::test]
    async fn a_failed_load_ends_an_asset_that_never_played() {
        let (server, _account) = Account::start(false).await;
        let session = session(&server, None);
        let asset = load("asset", Some(json!({"accessToken": "access-1"})));
        session
            .resolve_media(&quiet_context(), &asset)
            .await
            .unwrap();
        // It was replaced while it was being prepared, by one that failed.
        for (media_dropped, joining_hears) in [(false, 1), (true, 0)] {
            let failed = PlaybackState {
                content_id: Some("another".into()),
                player_state: PlayerState::Idle,
                idle_reason: Some(IdleReason::Error),
                media_dropped,
                ..playing(0.0, 0.0)
            };
            session.on_playback_update(&quiet_context(), failed).await;
            let recorder = RecordingSender::default();
            let joined = context(Arc::new(recorder.clone()));
            session.on_sender_connected(&joined, "s").await;
            assert_eq!(sent(&recorder, "assetId").len(), joining_hears);
        }
    }

    #[tokio::test]
    async fn direct_url_is_validated_and_typed_by_its_media_url() {
        let server = MockServer::start().await;
        let session = session(&server, None);
        let mut request = load(
            "https://tv4.example/asset/1",
            Some(json!({"accessToken": "secret", "refreshToken": "r-secret", "lang": "sv"})),
        );
        request.media.content_url = Some("http://127.0.0.1/master.m3u8".into());
        let media = session
            .resolve_media(&quiet_context(), &request)
            .await
            .unwrap();
        assert_eq!(media.streams[0].content_type, "application/x-mpegURL");
        assert_eq!(media.custom_data, Some(json!({"lang": "sv"})));

        for hostile in ["plugin://addon/?run", "file:///etc/passwd", "smb://host/x"] {
            request.media.content_url = Some(hostile.into());
            let error = session
                .resolve_media(&quiet_context(), &request)
                .await
                .unwrap_err();
            assert_eq!(error.reason(), "INVALID_REQUEST", "{hostile}");
        }
    }
}

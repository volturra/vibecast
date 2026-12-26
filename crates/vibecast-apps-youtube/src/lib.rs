//! Bundled YouTube app using the captured MDX/Lounge control flow.

#![forbid(unsafe_code)]

mod challenge;
mod error;
mod lounge;
mod player;
mod resolver;
mod sponsorblock;

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};
use vibecast_sdk::{
    AppContext, AppManifest, AppProvider, AppSession, AppSettingsReader, AppSettingsSchema,
    LaunchCredentials, LaunchError, LoadRequest, MediaResolveCode, MediaResolveError,
    MessageDisposition, PlaybackController, PlaybackMedia, PlaybackState, SettingDescriptor,
    SettingScope, VolumeState,
};

use error::ResolveError;
use lounge::{
    insert_video, lounge_volume, move_video, next_video_index, playback_channel, remove_video,
    resolve_volume, LoungeCommand, LoungeConnection, LoungeIdentity, PlaybackReceiver,
    PlaybackSender, RemoveOutcome,
};
use player::PlayerCache;
use resolver::{PreferredVideoCodec, Resolver, PREFERRED_VIDEO_CODEC_KEY};
use sponsorblock::SponsorBlock;

/// `233637DE` is YouTube. `2DB7CC49` is YouTube Music. Both use the MDX/Lounge flow.
const APP_IDS: &[&str] = &["233637DE", "2DB7CC49"];
const MDX_NAMESPACE: &str = "urn:x-cast:com.google.youtube.mdx";
const CUSTOM_DATA_NAMESPACE: &str = "urn:x-cast:com.google.cast.customdata";
const ICON_URL: &str = "https://www.gstatic.com/youtube/img/branding/favicon/favicon_144x144.png";

/// YouTube app provider.
#[derive(Debug, Default)]
pub struct YouTube {
    /// Shared by all sessions: loading a player version takes seconds.
    players: Arc<PlayerCache>,
}

impl YouTube {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AppProvider for YouTube {
    fn manifest(&self) -> AppManifest {
        let mut descriptors = vec![SettingDescriptor::Choice {
            key: PREFERRED_VIDEO_CODEC_KEY.as_str().to_owned(),
            label: "Preferred video codec".to_owned(),
            description: Some(
                "Choose which video codec YouTube should prefer when available.".to_owned(),
            ),
            scope: SettingScope::AppPlayer,
            default: "auto".to_owned(),
            choices: PreferredVideoCodec::choices(),
        }];
        descriptors.extend(sponsorblock::setting_descriptors());
        let settings = AppSettingsSchema::with_display_name("youtube", "YouTube", descriptors)
            .expect("static YouTube settings must be valid");
        AppManifest::new("youtube", APP_IDS, "YouTube", settings)
            .with_icon_url(ICON_URL)
            .with_namespaces(&[CUSTOM_DATA_NAMESPACE, MDX_NAMESPACE])
    }

    async fn launch(
        &self,
        ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        let resolver_http = ctx
            .build_hardened_http_client(false, 10)
            .map_err(|e| LaunchError::with_source("failed to build YouTube HTTP client", e))?;
        let resolver = Resolver::new(resolver_http, self.players.clone());
        resolver.prewarm();
        let playback = ctx.playback_controller();
        let capabilities = ctx.receiver.capabilities.clone();
        let sponsorblock = SponsorBlock::new(ctx.http.clone());

        let (command_tx, command_rx) = mpsc::channel(32);
        let (playback_tx, playback_rx) = playback_channel(32);
        let (volume_tx, volume_rx) = watch::channel(None);
        let (identity_tx, identity) = watch::channel(None);
        let (cancel, _) = watch::channel(false);
        tokio::spawn(run_commands(
            command_rx,
            volume_rx.clone(),
            resolver.clone(),
            playback.clone(),
            capabilities,
            ctx.settings.clone(),
            sponsorblock.clone(),
            cancel.subscribe(),
        ));
        tokio::spawn(run_lounge(
            ctx.http.clone(),
            ctx.receiver.clone(),
            ctx.app_id.clone(),
            command_tx,
            playback_rx,
            volume_rx,
            identity_tx,
            cancel.subscribe(),
        ));

        Ok(Arc::new(YouTubeSession {
            resolver: resolver.clone(),
            capabilities: ctx.receiver.capabilities.clone(),
            identity,
            playback_tx,
            volume_tx,
            playback,
            sponsorblock,
            cancel,
        }))
    }
}

struct YouTubeSession {
    resolver: Resolver,
    capabilities: vibecast_sdk::PlayerCapabilities,
    identity: watch::Receiver<Option<LoungeIdentity>>,
    playback_tx: PlaybackSender,
    /// The receiver's output volume, which the Lounge reports to the remote.
    volume_tx: watch::Sender<Option<VolumeState>>,
    playback: Arc<dyn PlaybackController>,
    sponsorblock: SponsorBlock,
    cancel: watch::Sender<bool>,
}

#[async_trait]
impl AppSession for YouTubeSession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let settings = ctx.settings.snapshot();
        let preferred_video_codec = PreferredVideoCodec::from_snapshot(&settings);
        let video_id = resolver::extract_video_id(&request.media.content_id)
            .ok_or_else(|| MediaResolveError::invalid_request("INVALID_YOUTUBE_VIDEO_ID"))?;
        let resolve = self.resolver.resolve(
            &video_id,
            request.current_time,
            &self.capabilities,
            preferred_video_codec,
            // A plain Cast LOAD carries no credential: resolve anonymously.
            None,
        );
        let prepare = self.sponsorblock.prepare(&video_id, &settings);
        let (media, prepared) = tokio::join!(resolve, prepare);
        let mut media = media.map_err(map_resolve_error)?;
        media.autoplay = request.autoplay;
        self.sponsorblock
            .activate(prepared, request.current_time)
            .await;
        Ok(media)
    }

    async fn on_message(
        &self,
        ctx: &AppContext,
        namespace: &str,
        data: &serde_json::Value,
    ) -> MessageDisposition {
        match namespace {
            CUSTOM_DATA_NAMESPACE => {
                if data.get("type").and_then(serde_json::Value::as_str) != Some("CUSTOM_DATA") {
                    return MessageDisposition::Unhandled;
                }
                // Echo an empty `data` object; senders read `type`, `requestId`
                // (defaulting to -1 when absent), and `data`.
                let mut reply = serde_json::json!({
                    "type": "CUSTOM_DATA",
                    "data": {},
                });
                if let Some(request_id) = data.get("requestId").and_then(serde_json::Value::as_i64)
                {
                    reply["requestId"] = request_id.into();
                }
                ctx.send_custom(CUSTOM_DATA_NAMESPACE, reply).await;
                MessageDisposition::Handled
            }
            MDX_NAMESPACE => {
                // The sender asks for the Lounge it should join; mirror the YouTube TV
                // receiver's c2n replies (`mdxSessionStatus` / `loungeToken`).
                let reply: fn(&LoungeIdentity) -> serde_json::Value =
                    match data.get("type").and_then(serde_json::Value::as_str) {
                        Some("getMdxSessionStatus") => mdx_session_status,
                        Some("getLoungeToken") => lounge_token_message,
                        _ => return MessageDisposition::Unhandled,
                    };
                self.reply_with_identity(ctx, reply);
                MessageDisposition::Handled
            }
            _ => MessageDisposition::Unhandled,
        }
    }

    async fn on_sender_connected(&self, ctx: &AppContext, _sender_id: &str) {
        self.reply_with_identity(ctx, mdx_session_status);
    }

    async fn on_playback_update(&self, _ctx: &AppContext, state: PlaybackState) {
        let player_state = state.player_state;
        let current_time = state.current_time;
        self.playback_tx.send(state);
        if let Some(target) = self
            .sponsorblock
            .skip_target(player_state, current_time)
            .await
        {
            self.playback.seek(target).await;
        }
    }

    async fn on_volume_update(&self, _ctx: &AppContext, volume: VolumeState) {
        self.volume_tx.send_replace(Some(volume));
    }

    async fn on_stop(&self, _ctx: &AppContext) {
        let _ = self.cancel.send(true);
    }
}

impl YouTubeSession {
    /// Sends `reply(identity)` on the MDX namespace once the Lounge is paired.
    fn reply_with_identity(
        &self,
        ctx: &AppContext,
        reply: fn(&LoungeIdentity) -> serde_json::Value,
    ) {
        let ctx = ctx.clone();
        let mut identity = self.identity.clone();
        let mut cancel = self.cancel.subscribe();
        tokio::spawn(async move {
            loop {
                let current_identity = { identity.borrow().clone() };
                if let Some(identity) = current_identity {
                    ctx.send_custom(MDX_NAMESPACE, reply(&identity)).await;
                    return;
                }

                tokio::select! {
                    result = identity.changed() => {
                        if result.is_err() {
                            return;
                        }
                    }
                    result = cancel.changed() => {
                        if result.is_err() || *cancel.borrow() {
                            return;
                        }
                    }
                }
            }
        });
    }
}

/// `mdxSessionStatus` as built by the YouTube TV receiver (`_.SIb`).
fn mdx_session_status(identity: &LoungeIdentity) -> serde_json::Value {
    let mut data = serde_json::json!({
        "screenId": identity.screen_id,
        "deviceId": identity.device_id,
        "loungeToken": identity.lounge_token,
    });
    if let Some(interval) = identity.refresh_interval_ms {
        data["loungeTokenRefreshIntervalMs"] = interval.into();
    }
    serde_json::json!({ "type": "mdxSessionStatus", "data": data })
}

/// `loungeToken` as built by the YouTube TV receiver (`_.RIb`).
fn lounge_token_message(identity: &LoungeIdentity) -> serde_json::Value {
    let mut data = serde_json::json!({ "loungeToken": identity.lounge_token });
    if let Some(interval) = identity.refresh_interval_ms {
        data["loungeTokenRefreshIntervalMs"] = interval.into();
    }
    serde_json::json!({ "type": "loungeToken", "data": data })
}

#[allow(clippy::too_many_arguments)]
async fn run_lounge(
    http: reqwest::Client,
    receiver: vibecast_sdk::ReceiverContext,
    app_id: String,
    command_tx: mpsc::Sender<LoungeCommand>,
    playback_rx: PlaybackReceiver,
    volume_rx: watch::Receiver<Option<VolumeState>>,
    identity_tx: watch::Sender<Option<LoungeIdentity>>,
    mut cancel: watch::Receiver<bool>,
) {
    let lounge = loop {
        let establish = LoungeConnection::establish(http.clone(), &receiver, &app_id);
        let result = tokio::select! {
            result = establish => result,
            result = cancel.changed() => {
                if result.is_err() || *cancel.borrow() {
                    return;
                }
                continue;
            }
        };
        match result {
            Ok(lounge) => break lounge,
            Err(error) => tracing::warn!(%error, "YouTube Lounge pairing failed; retrying"),
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
            result = cancel.changed() => {
                if result.is_err() || *cancel.borrow() {
                    return;
                }
            }
        }
    };

    lounge
        .run(command_tx, playback_rx, volume_rx, identity_tx, cancel)
        .await;
}

/// Upper bound on a Lounge `ctt` token length; real YouTube tokens are a few
/// hundred bytes, so `QueueCredential::new` drops oversized values before they
/// reach `/youtubei/v1/player`.
const MAX_CTT_LEN: usize = 4096;

#[derive(Clone)]
struct QueueCredential {
    token: String,
    videos: HashSet<String>,
}

impl QueueCredential {
    fn new(ctt: Option<&str>, videos: &[String]) -> Option<Arc<Self>> {
        if videos.is_empty() {
            return None;
        }
        let token = ctt
            .map(str::trim)
            .filter(|ctt| !ctt.is_empty() && ctt.len() <= MAX_CTT_LEN)?;
        Some(Arc::new(Self {
            token: token.to_owned(),
            videos: videos.iter().cloned().collect(),
        }))
    }
}

#[derive(Clone, Default)]
struct QueueState {
    video_ids: Vec<String>,
    current_index: usize,
    selected: bool,
    list_id: Option<String>,
    next_pending: bool,
    /// The sender's credential transfer token (`ctt`) and the remaining video
    /// IDs from the `setPlaylist` or `setVideo` that supplied it. `QueueState`
    /// retains it across those tracks on queue navigation, prunes IDs removed
    /// by `RemoveVideo` or `UpdatePlaylist`, replaces it on a new `setPlaylist`
    /// or `setVideo`, and clears it on `ClearPlaylist`, an empty queue, a
    /// `list_id` change in `UpdatePlaylist`, or a `setPlaylist`/`setVideo`
    /// without a valid `ctt`.
    credential: Option<Arc<QueueCredential>>,
}

#[derive(Debug, Clone, PartialEq)]
enum QueueAction {
    None,
    Load {
        video_id: String,
        start_time: f64,
        autoplay: bool,
    },
    Stop,
}

impl QueueState {
    fn clear(&mut self) {
        self.video_ids.clear();
        self.current_index = 0;
        self.selected = false;
        self.list_id = None;
        self.next_pending = false;
        self.credential = None;
    }

    fn load_current(&self, start_time: f64, autoplay: bool) -> QueueAction {
        self.video_ids
            .get(self.current_index)
            .cloned()
            .map_or(QueueAction::None, |video_id| QueueAction::Load {
                video_id,
                start_time,
                autoplay,
            })
    }

    /// Applies a queue command, returning the resulting playback action
    /// (load a video, stop, or nothing).
    fn advance(&mut self, command: &LoungeCommand) -> QueueAction {
        match command {
            LoungeCommand::SetPlaylist {
                video_ids,
                current_index,
                current_time,
                list_id,
                ctt,
                autoplay,
                ..
            } => {
                self.video_ids.clone_from(video_ids);
                self.current_index = (*current_index).min(self.video_ids.len().saturating_sub(1));
                self.selected = !self.video_ids.is_empty();
                self.list_id.clone_from(list_id);
                self.next_pending = false;
                self.credential = QueueCredential::new(ctt.as_deref(), &self.video_ids);
                self.load_current(*current_time, *autoplay)
            }
            LoungeCommand::SetVideo {
                video_id,
                current_time,
                list_id,
                ctt,
                autoplay,
                ..
            } => {
                self.video_ids = vec![video_id.clone()];
                self.current_index = 0;
                self.selected = true;
                self.list_id.clone_from(list_id);
                self.next_pending = false;
                self.credential = QueueCredential::new(ctt.as_deref(), &self.video_ids);
                self.load_current(*current_time, *autoplay)
            }
            LoungeCommand::UpdatePlaylist { video_ids, list_id } => {
                if video_ids.is_empty() {
                    self.clear();
                    return QueueAction::None;
                }
                if self.list_id != *list_id {
                    self.credential = None;
                }
                self.video_ids.clone_from(video_ids);
                self.list_id.clone_from(list_id);
                self.prune_credential();
                self.advance_if_next_pending()
            }
            LoungeCommand::AddVideo { video_id } => {
                self.video_ids.push(video_id.clone());
                self.advance_if_next_pending()
            }
            LoungeCommand::InsertVideo {
                video_id,
                index,
                insert_before,
            } => {
                insert_video(
                    &mut self.video_ids,
                    &mut self.current_index,
                    self.selected,
                    video_id.clone(),
                    *index,
                    insert_before.as_deref(),
                );
                self.advance_if_next_pending()
            }
            LoungeCommand::RemoveVideo { video_id, index } => {
                match remove_video(
                    &mut self.video_ids,
                    &mut self.current_index,
                    self.selected,
                    video_id.as_deref(),
                    *index,
                ) {
                    RemoveOutcome::Unchanged => QueueAction::None,
                    RemoveOutcome::Updated => {
                        self.prune_credential();
                        QueueAction::None
                    }
                    RemoveOutcome::LoadCurrent => {
                        self.next_pending = false;
                        self.prune_credential();
                        match self.load_current(0.0, true) {
                            QueueAction::None => {
                                self.credential = None;
                                QueueAction::Stop
                            }
                            action => action,
                        }
                    }
                    RemoveOutcome::Emptied => {
                        self.clear();
                        QueueAction::Stop
                    }
                }
            }
            LoungeCommand::MoveVideo {
                video_id,
                index,
                new_index,
            } => {
                move_video(
                    &mut self.video_ids,
                    &mut self.current_index,
                    self.selected,
                    video_id.as_deref(),
                    *index,
                    *new_index,
                );
                QueueAction::None
            }
            LoungeCommand::ClearPlaylist => {
                self.clear();
                QueueAction::Stop
            }
            LoungeCommand::Next => {
                if let Some(next_idx) =
                    next_video_index(self.selected, self.current_index, self.video_ids.len())
                {
                    self.current_index = next_idx;
                    self.selected = true;
                    self.load_current(0.0, true)
                } else {
                    self.next_pending = true;
                    QueueAction::None
                }
            }
            LoungeCommand::Previous => {
                if self.selected && self.current_index > 0 {
                    self.current_index -= 1;
                    self.next_pending = false;
                    self.load_current(0.0, true)
                } else {
                    QueueAction::None
                }
            }
            _ => QueueAction::None,
        }
    }

    fn advance_if_next_pending(&mut self) -> QueueAction {
        if self.next_pending {
            if let Some(next_idx) =
                next_video_index(self.selected, self.current_index, self.video_ids.len())
            {
                self.current_index = next_idx;
                self.selected = true;
                self.next_pending = false;
                return self.load_current(0.0, true);
            }
        }
        QueueAction::None
    }

    fn prune_credential(&mut self) {
        let Some(cred) = self.credential.as_mut() else {
            return;
        };
        let active: HashSet<&str> = self.video_ids.iter().map(String::as_str).collect();
        if cred.videos.iter().any(|id| !active.contains(id.as_str())) {
            let inner = Arc::make_mut(cred);
            inner.videos.retain(|id| active.contains(id.as_str()));
            if inner.videos.is_empty() {
                self.credential = None;
            }
        }
    }

    /// The sender's credential transfer token (`ctt`) for `video_id`, returned
    /// when `video_id` is still in the active `setPlaylist` or `setVideo`
    /// allowlist, that command supplied a valid `ctt`, and the credential has
    /// not been cleared.
    fn credential(&self, video_id: &str) -> Option<&str> {
        self.credential
            .as_ref()
            .filter(|cred| cred.videos.contains(video_id))
            .map(|cred| cred.token.as_str())
    }
}

const PENDING_VOLUME_TTL: std::time::Duration = std::time::Duration::from_secs(3);

async fn apply_set_volume(
    last_volume: &mut Option<VolumeState>,
    pending_volumes: &mut VecDeque<(VolumeState, tokio::time::Instant)>,
    volume_rx: &mut watch::Receiver<Option<VolumeState>>,
    playback: &Arc<dyn PlaybackController>,
    volume: Option<u8>,
    delta: Option<i16>,
    muted: Option<bool>,
) {
    let now = tokio::time::Instant::now();
    while pending_volumes
        .front()
        .is_some_and(|(_, deadline)| now >= *deadline)
    {
        pending_volumes.pop_front();
    }
    if volume_rx.has_changed().unwrap_or(false) {
        if let Some(latest) = *volume_rx.borrow_and_update() {
            let latest_lounge = lounge_volume(latest);
            if let Some(pos) = pending_volumes
                .iter()
                .position(|(pending, _)| lounge_volume(*pending) == latest_lounge)
            {
                pending_volumes.drain(..=pos);
                if pending_volumes.is_empty() {
                    *last_volume = Some(latest);
                }
            } else {
                // Treat non-matching updates as external changes (e.g. a Cast slider
                // move): `VolumeState` carries no source or sequence id to
                // distinguish them from an in-flight hardware report arriving
                // before the hub processes our command.
                pending_volumes.clear();
                *last_volume = Some(latest);
            }
        }
    }
    if let Some(resolved) = resolve_volume(*last_volume, volume, delta, muted) {
        *last_volume = Some(resolved);
        pending_volumes.push_back((resolved, now + PENDING_VOLUME_TTL));
        playback.set_volume(resolved.level, resolved.muted).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_commands(
    mut commands: mpsc::Receiver<LoungeCommand>,
    mut volume_rx: watch::Receiver<Option<VolumeState>>,
    resolver: Resolver,
    playback: Arc<dyn PlaybackController>,
    capabilities: vibecast_sdk::PlayerCapabilities,
    settings: AppSettingsReader,
    sponsorblock: SponsorBlock,
    mut cancel: watch::Receiver<bool>,
) {
    let mut queue = QueueState::default();
    let mut last_volume = *volume_rx.borrow_and_update();
    let mut pending_volumes = VecDeque::new();
    // Commands that arrived while a video was resolving, in order.
    let mut backlog = VecDeque::new();
    loop {
        let command = if let Some(command) = backlog.pop_front() {
            command
        } else {
            tokio::select! {
            result = cancel.changed() => {
                if result.is_err() || *cancel.borrow() {
                    return;
                }
                continue;
            }
            command = commands.recv() => {
                let Some(command) = command else { return; };
                command
            }
            }
        };

        let load = match command {
            LoungeCommand::Stop => {
                playback.stop().await;
                None
            }
            LoungeCommand::Play => {
                playback.play().await;
                None
            }
            LoungeCommand::Pause => {
                playback.pause().await;
                None
            }
            LoungeCommand::Seek(position) => {
                playback.seek(position).await;
                None
            }
            LoungeCommand::SetVolume {
                volume,
                delta,
                muted,
            } => {
                apply_set_volume(
                    &mut last_volume,
                    &mut pending_volumes,
                    &mut volume_rx,
                    &playback,
                    volume,
                    delta,
                    muted,
                )
                .await;
                None
            }
            command => match queue.advance(&command) {
                QueueAction::None => None,
                QueueAction::Load {
                    video_id,
                    start_time,
                    autoplay,
                } => Some((video_id, start_time, autoplay)),
                QueueAction::Stop => {
                    playback.stop().await;
                    None
                }
            },
        };

        if let Some((video_id, start_time, autoplay)) = load {
            let snapshot = settings.snapshot();
            let preferred_video_codec = PreferredVideoCodec::from_snapshot(&snapshot);
            let resolve = resolver.resolve(
                &video_id,
                start_time,
                &capabilities,
                preferred_video_codec,
                queue.credential(&video_id),
            );
            let prepare = sponsorblock.prepare(&video_id, &snapshot);
            let resolved = async { tokio::join!(resolve, prepare) };
            tokio::pin!(resolved);
            // The queue as the commands that arrive meanwhile will leave it.
            let mut upcoming = queue.clone();
            let mut listening = true;
            // Resolving can wait out a pre-roll ad or a first player load. A
            // command that picks another video or stops playback supersedes
            // it; SetVolume runs immediately; others run, in order, once the
            // resolve ends or is superseded.
            let resolved = loop {
                tokio::select! {
                    resolved = &mut resolved => break Some(resolved),
                    () = cancelled(&mut cancel) => return,
                    command = commands.recv(), if listening => {
                        // A closed channel ends the session once this video
                        // and the commands before it are done.
                        let Some(command) = command else {
                            listening = false;
                            continue;
                        };
                        if let LoungeCommand::SetVolume { volume, delta, muted } = command {
                            apply_set_volume(
                                &mut last_volume,
                                &mut pending_volumes,
                                &mut volume_rx,
                                &playback,
                                volume,
                                delta,
                                muted,
                            )
                            .await;
                            continue;
                        }
                        let supersedes = !matches!(upcoming.advance(&command), QueueAction::None)
                            || matches!(command, LoungeCommand::Stop);
                        backlog.push_back(command);
                        if supersedes {
                            break None;
                        }
                    }
                }
            };
            let Some((media, prepared)) = resolved else {
                continue;
            };
            match media {
                Ok(mut media) => {
                    media.autoplay = autoplay;
                    sponsorblock.activate(prepared, start_time).await;
                    playback.load(media).await;
                }
                Err(error) => {
                    tracing::warn!(%video_id, %error, "failed to resolve YouTube video");
                    playback.stop().await;
                }
            }
        }
    }
}

/// Resolves once the session is cancelled, or its cancel sender is gone.
async fn cancelled(cancel: &mut watch::Receiver<bool>) {
    let _ = cancel.wait_for(|cancelled| *cancelled).await;
}

/// A download the player cache is waiting to retry. After a transient failure
/// it retries soon, so the sender may too.
fn unavailable(detail_code: &str, transient: bool) -> MediaResolveError {
    if transient {
        MediaResolveError::new(MediaResolveCode::UpstreamFailure, detail_code)
    } else {
        MediaResolveError::internal(detail_code)
    }
}

fn map_resolve_error(error: ResolveError) -> MediaResolveError {
    match error {
        ResolveError::Http(error) => error.into(),
        ResolveError::Unplayable(message) => {
            MediaResolveError::content_unavailable("YOUTUBE_UNPLAYABLE").with_message(message)
        }
        ResolveError::NoCompatibleStream => {
            MediaResolveError::content_unavailable("NO_COMPATIBLE_STREAM")
        }
        ResolveError::Challenge(error) => {
            MediaResolveError::internal("YOUTUBE_CHALLENGE").with_message(error.to_string())
        }
        ResolveError::PlayerUnavailable { transient } => {
            unavailable("YOUTUBE_PLAYER_UNAVAILABLE", transient)
        }
        ResolveError::ConfigUnavailable { transient } => {
            unavailable("YOUTUBE_CONFIG_UNAVAILABLE", transient)
        }
        ResolveError::Protocol(message) => {
            MediaResolveError::internal("YOUTUBE_PROTOCOL").with_message(message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use vibecast_sdk::{ChoiceOption, PlayerState};

    #[derive(Default)]
    struct RecordingPlayback {
        operations: Mutex<Vec<String>>,
        loaded_autoplay: Mutex<Vec<bool>>,
        load_notify: tokio::sync::Notify,
    }

    #[async_trait]
    impl PlaybackController for RecordingPlayback {
        async fn load(&self, media: PlaybackMedia) {
            self.loaded_autoplay.lock().unwrap().push(media.autoplay);
            self.operations
                .lock()
                .unwrap()
                .push(format!("load:{}", media.content_id.unwrap_or_default()));
            self.load_notify.notify_waiters();
        }
        async fn play(&self) {
            self.operations.lock().unwrap().push("play".into());
        }
        async fn pause(&self) {
            self.operations.lock().unwrap().push("pause".into());
        }
        async fn seek(&self, position: f64) {
            self.operations
                .lock()
                .unwrap()
                .push(format!("seek:{position}"));
        }
        async fn stop(&self) {
            self.operations.lock().unwrap().push("stop".into());
        }
        async fn set_volume(&self, level: f64, muted: bool) {
            self.operations
                .lock()
                .unwrap()
                .push(format!("volume:{level}:{muted}"));
        }
    }

    #[test]
    fn provider_declares_captured_identity() {
        let manifest = YouTube::new().manifest();
        assert_eq!(manifest.app_key, "youtube");
        assert_eq!(manifest.app_ids, APP_IDS);
        assert_eq!(manifest.display_name, "YouTube");
        assert_eq!(manifest.icon_url, Some(ICON_URL));
        assert!(manifest.namespaces.contains(&MDX_NAMESPACE));
        assert!(manifest.namespaces.contains(&CUSTOM_DATA_NAMESPACE));
        assert_eq!(manifest.settings.settings().len(), 11);
        assert_eq!(
            manifest.settings.settings()[0],
            SettingDescriptor::Choice {
                key: "preferred_video_codec".to_owned(),
                label: "Preferred video codec".to_owned(),
                description: Some(
                    "Choose which video codec YouTube should prefer when available.".to_owned()
                ),
                scope: SettingScope::AppPlayer,
                default: "auto".to_owned(),
                choices: vec![
                    ChoiceOption::new("auto", "Automatic"),
                    ChoiceOption::new("av1", "AV1"),
                    ChoiceOption::new("vp9", "VP9"),
                    ChoiceOption::new("h264", "H.264"),
                ],
            }
        );
        let sponsorblock_settings = &manifest.settings.settings()[1..];
        assert!(matches!(
            &sponsorblock_settings[0],
            SettingDescriptor::Boolean {
                key,
                default: false,
                scope: SettingScope::AppPlayer,
                ..
            } if key == "sponsorblock_enabled"
        ));
        assert!(matches!(
            &sponsorblock_settings[1],
            SettingDescriptor::Boolean {
                key,
                default: true,
                scope: SettingScope::AppPlayer,
                ..
            } if key == "sponsorblock_sponsor"
        ));
        assert!(sponsorblock_settings[2..].iter().all(|setting| matches!(
            setting,
            SettingDescriptor::Boolean {
                default: false,
                scope: SettingScope::AppPlayer,
                ..
            }
        )));
    }

    fn spawn_commands(
        resolver: Resolver,
        playback: Arc<RecordingPlayback>,
    ) -> (
        mpsc::Sender<LoungeCommand>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (_volume_tx, volume_rx) = watch::channel(None);
        let (tx, cancel, worker) = spawn_commands_with_volume(resolver, playback, volume_rx);
        (tx, cancel, worker)
    }

    fn spawn_commands_with_volume(
        resolver: Resolver,
        playback: Arc<RecordingPlayback>,
        volume_rx: watch::Receiver<Option<VolumeState>>,
    ) -> (
        mpsc::Sender<LoungeCommand>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        spawn_commands_with_capabilities(
            resolver,
            playback,
            volume_rx,
            vibecast_sdk::PlayerCapabilities::default(),
        )
    }

    fn spawn_commands_with_capabilities(
        resolver: Resolver,
        playback: Arc<RecordingPlayback>,
        volume_rx: watch::Receiver<Option<VolumeState>>,
        capabilities: vibecast_sdk::PlayerCapabilities,
    ) -> (
        mpsc::Sender<LoungeCommand>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (tx, rx) = mpsc::channel(8);
        let (cancel, cancel_rx) = watch::channel(false);
        let worker = tokio::spawn(run_commands(
            rx,
            volume_rx,
            resolver,
            playback,
            capabilities,
            vibecast_sdk::AppContext::new(
                "session",
                "transport",
                APP_IDS[0],
                reqwest::Client::new(),
                vibecast_sdk::ReceiverContext::new(
                    "YouTube test",
                    "Test",
                    "test-device",
                    std::path::PathBuf::new(),
                ),
                Arc::new(vibecast_sdk::NoopSenderChannel),
            )
            .settings,
            SponsorBlock::new(reqwest::Client::new()),
            cancel_rx,
        ));
        (tx, cancel, worker)
    }

    /// A resolver whose TV page takes far longer than any test runs.
    async fn stalled_resolver() -> (wiremock::MockServer, Resolver) {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/tv"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(600)),
            )
            .mount(&server)
            .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        (server, resolver)
    }

    fn load_action(video_id: &str, start_time: f64) -> QueueAction {
        QueueAction::Load {
            video_id: video_id.to_owned(),
            start_time,
            autoplay: true,
        }
    }

    fn play_video(video_id: &str) -> LoungeCommand {
        LoungeCommand::SetPlaylist {
            video_ids: vec![video_id.to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: true,
        }
    }

    #[test]
    fn a_senders_credential_is_retained_in_queue_and_cleared_on_replace() {
        let mut queue = QueueState::default();
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["first".to_owned(), "second".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: Some("list-1".to_owned()),
            ctt: Some("sender-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("first"), Some("sender-ctt"));
        assert_eq!(queue.credential("second"), Some("sender-ctt"));
        assert_eq!(
            queue.advance(&LoungeCommand::Next),
            load_action("second", 0.0)
        );
        assert_eq!(queue.credential("second"), Some("sender-ctt"));
        assert_eq!(
            queue.advance(&LoungeCommand::Previous),
            load_action("first", 0.0)
        );
        assert_eq!(queue.credential("first"), Some("sender-ctt"));

        // Replacing SetPlaylist with a different non-empty ctt replaces the token and allowlist.
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["third".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: Some("list-1".to_owned()),
            ctt: Some("new-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("first"), None);
        assert_eq!(queue.credential("third"), Some("new-ctt"));

        // AddVideo and InsertVideo do not inherit the sender's ctt.
        queue.advance(&LoungeCommand::AddVideo {
            video_id: "injected".to_owned(),
        });
        queue.advance(&LoungeCommand::InsertVideo {
            video_id: "inserted".to_owned(),
            index: Some(0),
            insert_before: None,
        });
        assert_eq!(queue.credential("injected"), None);
        assert_eq!(queue.credential("inserted"), None);
        assert_eq!(queue.credential("third"), Some("new-ctt"));

        // UpdatePlaylist keeping list_id preserves ctt only for remaining original videos,
        // and prunes IDs dropped from the playlist.
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["third".to_owned(), "fourth".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: Some("list-1".to_owned()),
            ctt: Some("new-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        queue.advance(&LoungeCommand::UpdatePlaylist {
            video_ids: vec!["third".to_owned(), "updated-new".to_owned()],
            list_id: Some("list-1".to_owned()),
        });
        assert_eq!(queue.credential("third"), Some("new-ctt"));
        assert_eq!(queue.credential("fourth"), None);
        assert_eq!(queue.credential("updated-new"), None);

        // UpdatePlaylist dropping every vouched ID clears the credential even with the same list_id.
        queue.advance(&LoungeCommand::UpdatePlaylist {
            video_ids: vec!["updated-new".to_owned()],
            list_id: Some("list-1".to_owned()),
        });
        assert!(queue.credential.is_none());

        // UpdatePlaylist changing list_id (Some -> Some, Some -> None, None -> Some) clears ctt
        // even for overlapping video IDs.
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["third".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: Some("list-1".to_owned()),
            ctt: Some("new-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        queue.advance(&LoungeCommand::UpdatePlaylist {
            video_ids: vec!["third".to_owned()],
            list_id: Some("list-2".to_owned()),
        });
        assert_eq!(queue.credential("third"), None);

        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["third".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: Some("list-1".to_owned()),
            ctt: Some("new-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        queue.advance(&LoungeCommand::UpdatePlaylist {
            video_ids: vec!["third".to_owned()],
            list_id: None,
        });
        assert_eq!(queue.credential("third"), None);

        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["third".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: Some("new-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        queue.advance(&LoungeCommand::UpdatePlaylist {
            video_ids: vec!["third".to_owned()],
            list_id: Some("list-2".to_owned()),
        });
        assert_eq!(queue.credential("third"), None);

        // Replacing with an empty, whitespace-only, or oversized ctt clears the previous token;
        // surrounding whitespace on a valid token is trimmed.
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["first".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: Some("  live-ctt  ".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("first"), Some("live-ctt"));
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["first".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: Some(String::new()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("first"), None);
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["first".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: Some("live-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["first".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: Some("   \t\n ".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("first"), None);
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["first".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: Some("x".repeat(MAX_CTT_LEN + 1)),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("first"), None);

        // SetVideo replaces a live token (Some -> Some, Some -> Some("")).
        queue.advance(&LoungeCommand::SetVideo {
            video_id: "solo".to_owned(),
            current_time: 0.0,
            list_id: None,
            ctt: Some("video-ctt-1".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("solo"), Some("video-ctt-1"));
        queue.advance(&LoungeCommand::SetVideo {
            video_id: "solo-next".to_owned(),
            current_time: 0.0,
            list_id: None,
            ctt: Some("video-ctt-2".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("solo"), None);
        assert_eq!(queue.credential("solo-next"), Some("video-ctt-2"));
        queue.advance(&LoungeCommand::SetVideo {
            video_id: "solo-2".to_owned(),
            current_time: 0.0,
            list_id: None,
            ctt: Some(String::new()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("solo-next"), None);
        assert_eq!(queue.credential("solo-2"), None);

        // An empty SetPlaylist clears any prior live token and never keeps its own.
        queue.advance(&LoungeCommand::SetVideo {
            video_id: "before-empty".to_owned(),
            current_time: 0.0,
            list_id: None,
            ctt: Some("live-before-empty".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("before-empty"), Some("live-before-empty"));
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec![],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: Some("orphan-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("before-empty"), None);
        assert!(queue.credential.is_none());

        // Replacing without a ctt clears any prior token.
        queue.advance(&LoungeCommand::SetVideo {
            video_id: "with-ctt".to_owned(),
            current_time: 0.0,
            list_id: None,
            ctt: Some("old-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("with-ctt"), Some("old-ctt"));
        queue.advance(&play_video("first"));
        assert_eq!(queue.credential("with-ctt"), None);
        assert_eq!(queue.credential("first"), None);
        queue.advance(&LoungeCommand::SetVideo {
            video_id: "with-ctt".to_owned(),
            current_time: 0.0,
            list_id: None,
            ctt: Some("old-ctt".to_owned()),
            player_params: None,
            autoplay: true,
        });
        queue.advance(&LoungeCommand::SetVideo {
            video_id: "without-ctt".to_owned(),
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("with-ctt"), None);
        assert_eq!(queue.credential("without-ctt"), None);

        // UpdatePlaylist with empty video_ids clears ctt and resets queue state.
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["x".to_owned()],
            current_index: 0,
            current_time: 0.0,
            list_id: Some("list-x".to_owned()),
            ctt: Some("ctt-x".to_owned()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.advance(&LoungeCommand::Next), QueueAction::None);
        assert!(queue.next_pending);
        assert_eq!(queue.credential("x"), Some("ctt-x"));
        assert_eq!(
            queue.advance(&LoungeCommand::UpdatePlaylist {
                video_ids: vec![],
                list_id: Some("list-x".to_owned()),
            }),
            QueueAction::None
        );
        assert!(queue.video_ids.is_empty());
        assert_eq!(queue.current_index, 0);
        assert!(!queue.selected);
        assert_eq!(queue.list_id, None);
        assert!(!queue.next_pending);
        assert!(queue.credential.is_none());
        assert_eq!(queue.credential("x"), None);
    }

    #[test]
    fn queue_state_handles_edit_commands() {
        let mut queue = QueueState::default();
        assert_eq!(
            queue.advance(&LoungeCommand::SetVideo {
                video_id: "a".into(),
                current_time: 12.0,
                list_id: Some("list".into()),
                ctt: Some("ctt-a".into()),
                player_params: None,
                autoplay: true,
            }),
            load_action("a", 12.0)
        );
        assert_eq!(queue.credential("a"), Some("ctt-a"));
        assert_eq!(queue.video_ids, ["a"]);

        assert_eq!(
            queue.advance(&LoungeCommand::AddVideo {
                video_id: "b".into(),
            }),
            QueueAction::None
        );
        assert_eq!(queue.video_ids, ["a", "b"]);
        assert_eq!(queue.current_index, 0);

        assert_eq!(
            queue.advance(&LoungeCommand::InsertVideo {
                video_id: "c".into(),
                index: Some(0),
                insert_before: None,
            }),
            QueueAction::None
        );
        assert_eq!(queue.video_ids, ["c", "a", "b"]);
        assert_eq!(queue.current_index, 1);

        assert_eq!(
            queue.advance(&LoungeCommand::MoveVideo {
                video_id: Some("a".into()),
                index: None,
                new_index: 2,
            }),
            QueueAction::None
        );
        assert_eq!(queue.video_ids, ["c", "b", "a"]);
        assert_eq!(queue.current_index, 2);

        // Removing a non-current video adjusts current_index without reloading.
        assert_eq!(
            queue.advance(&LoungeCommand::RemoveVideo {
                video_id: None,
                index: Some(0),
            }),
            QueueAction::None
        );
        assert_eq!(queue.video_ids, ["b", "a"]);
        assert_eq!(queue.current_index, 1);

        // Removing the current video loads the remaining video, prunes `"a"`,
        // and clears `credential` because no vouched IDs remain (`b` came from AddVideo).
        assert_eq!(
            queue.advance(&LoungeCommand::RemoveVideo {
                video_id: Some("a".into()),
                index: None,
            }),
            load_action("b", 0.0)
        );
        assert_eq!(queue.video_ids, ["b"]);
        assert_eq!(queue.current_index, 0);
        assert_eq!(queue.credential("a"), None);
        assert_eq!(queue.credential("b"), None);
        assert!(queue.credential.is_none());

        // Removing the last remaining video stops playback and clears ctt.
        assert_eq!(
            queue.advance(&LoungeCommand::RemoveVideo {
                video_id: Some("b".into()),
                index: None,
            }),
            QueueAction::Stop
        );
        assert!(queue.video_ids.is_empty());
        assert!(queue.credential.is_none());

        // ClearPlaylist clears everything (including ctt) and stops playback.
        queue.advance(&LoungeCommand::SetVideo {
            video_id: "x".into(),
            current_time: 0.0,
            list_id: Some("list".into()),
            ctt: Some("ctt-x".into()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("x"), Some("ctt-x"));
        assert_eq!(
            queue.advance(&LoungeCommand::ClearPlaylist),
            QueueAction::Stop
        );
        assert!(queue.video_ids.is_empty());
        assert_eq!(queue.current_index, 0);
        assert_eq!(queue.list_id, None);
        assert!(queue.credential.is_none());

        // next_pending fulfillment retains ctt only for tracks originating from the
        // sender's SetPlaylist, not for newly injected video IDs.
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["p1".into(), "p2".into()],
            current_index: 1,
            current_time: 0.0,
            list_id: Some("plist".into()),
            ctt: Some("playlist-ctt".into()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(queue.credential("p2"), Some("playlist-ctt"));
        assert_eq!(queue.advance(&LoungeCommand::Next), QueueAction::None);
        assert_eq!(
            queue.advance(&LoungeCommand::UpdatePlaylist {
                video_ids: vec!["p1".into(), "p2".into(), "p1".into()],
                list_id: Some("plist".into()),
            }),
            load_action("p1", 0.0)
        );
        assert_eq!(queue.credential("p1"), Some("playlist-ctt"));
        assert_eq!(queue.advance(&LoungeCommand::Next), QueueAction::None);
        assert_eq!(
            queue.advance(&LoungeCommand::AddVideo {
                video_id: "tok-injected".into(),
            }),
            load_action("tok-injected", 0.0)
        );
        assert_eq!(queue.credential("tok-injected"), None);

        // Removing the current video in a SetPlaylist prunes it while retaining ctt for the next track;
        // removing one copy of a duplicated vouched ID keeps ctt until all copies are removed.
        queue.advance(&LoungeCommand::SetPlaylist {
            video_ids: vec!["p1".into(), "p2".into(), "p2".into()],
            current_index: 0,
            current_time: 0.0,
            list_id: Some("plist".into()),
            ctt: Some("ctt-p".into()),
            player_params: None,
            autoplay: true,
        });
        assert_eq!(
            queue.advance(&LoungeCommand::RemoveVideo {
                video_id: Some("p1".into()),
                index: None,
            }),
            load_action("p2", 0.0)
        );
        assert_eq!(queue.credential("p1"), None);
        assert_eq!(queue.credential("p2"), Some("ctt-p"));
        assert_eq!(
            queue.advance(&LoungeCommand::RemoveVideo {
                video_id: None,
                index: Some(1),
            }),
            QueueAction::None
        );
        assert_eq!(queue.credential("p2"), Some("ctt-p"));
    }

    #[tokio::test]
    async fn set_volume_resolves_against_last_known_volume() {
        let playback = Arc::new(RecordingPlayback::default());
        let (volume_tx, volume_rx) = watch::channel(None);
        let (tx, _cancel, worker) = spawn_commands_with_volume(
            Resolver::new(reqwest::Client::new(), Arc::default()),
            playback.clone(),
            volume_rx,
        );

        // No base volume yet: ignore delta-only and muted-only commands.
        tx.send(LoungeCommand::SetVolume {
            volume: None,
            delta: Some(5),
            muted: None,
        })
        .await
        .unwrap();
        tx.send(LoungeCommand::SetVolume {
            volume: None,
            delta: None,
            muted: Some(true),
        })
        .await
        .unwrap();
        // Absolute volume works without a prior base volume and defaults muted to false.
        tx.send(LoungeCommand::SetVolume {
            volume: Some(40),
            delta: None,
            muted: None,
        })
        .await
        .unwrap();
        // Consecutive delta builds on the resolved 40%.
        tx.send(LoungeCommand::SetVolume {
            volume: None,
            delta: Some(10),
            muted: None,
        })
        .await
        .unwrap();
        // Mute toggle keeps 50%.
        tx.send(LoungeCommand::SetVolume {
            volume: None,
            delta: None,
            muted: Some(true),
        })
        .await
        .unwrap();
        tx.send(LoungeCommand::Pause).await.unwrap();
        drop(tx);
        worker.await.unwrap();

        assert_eq!(
            *playback.operations.lock().unwrap(),
            [
                "volume:0.4:false",
                "volume:0.5:false",
                "volume:0.5:true",
                "pause",
            ]
        );

        // Verify a hub volume update overwrites a previously cached last_volume,
        // while a stale echo of an earlier pending command does not rewind it.
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, _cancel, worker) = spawn_commands_with_volume(
            Resolver::new(reqwest::Client::new(), Arc::default()),
            playback.clone(),
            volume_tx.subscribe(),
        );
        // Seed last_volume = 0.40 and wait until the worker has processed it.
        tx.send(LoungeCommand::SetVolume {
            volume: Some(40),
            delta: None,
            muted: None,
        })
        .await
        .unwrap();
        tx.send(LoungeCommand::SetVolume {
            volume: None,
            delta: Some(5),
            muted: None,
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while playback.operations.lock().unwrap().len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("initial setVolume commands processed");
        // Stale echo of the first command (0.40) must not rewind last_volume (0.45).
        volume_tx.send_replace(Some(VolumeState {
            level: 0.4,
            muted: false,
        }));
        tx.send(LoungeCommand::SetVolume {
            volume: None,
            delta: Some(5),
            muted: None,
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while playback.operations.lock().unwrap().len() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("delta after stale echo processed");
        // External hub update (0.20) supersedes cached 0.50.
        volume_tx.send_replace(Some(VolumeState {
            level: 0.2,
            muted: false,
        }));
        tx.send(LoungeCommand::SetVolume {
            volume: None,
            delta: Some(-5),
            muted: None,
        })
        .await
        .unwrap();
        drop(tx);
        worker.await.unwrap();
        assert_eq!(
            *playback.operations.lock().unwrap(),
            [
                "volume:0.4:false",
                "volume:0.45:false",
                "volume:0.5:false",
                "volume:0.15:false",
            ]
        );
    }

    #[tokio::test]
    async fn set_volume_runs_immediately_while_a_video_is_resolving() {
        let (server, resolver) = stalled_resolver().await;
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, _cancel, worker) = spawn_commands(resolver, playback.clone());

        tx.send(play_video("dQw4w9WgXcQ")).await.unwrap();
        while server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tx.send(LoungeCommand::SetVolume {
            volume: Some(30),
            delta: None,
            muted: Some(false),
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while playback.operations.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("SetVolume executed without waiting for resolve");
        assert_eq!(*playback.operations.lock().unwrap(), ["volume:0.3:false"]);
        tx.send(LoungeCommand::Stop).await.unwrap();
        drop(tx);
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn clear_playlist_supersedes_a_video_still_resolving() {
        let (_server, resolver) = stalled_resolver().await;
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, _cancel, worker) = spawn_commands(resolver, playback.clone());

        tx.send(play_video("dQw4w9WgXcQ")).await.unwrap();
        tx.send(LoungeCommand::ClearPlaylist).await.unwrap();
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(5), worker)
            .await
            .expect("clearPlaylist abandoned the stalled resolve")
            .unwrap();

        assert_eq!(*playback.operations.lock().unwrap(), ["stop"]);
    }

    #[test]
    fn a_download_the_cache_retries_soon_is_reported_as_retryable() {
        for error in [
            ResolveError::PlayerUnavailable { transient: true },
            ResolveError::ConfigUnavailable { transient: true },
        ] {
            assert!(map_resolve_error(error).retryable);
        }
        for error in [
            ResolveError::PlayerUnavailable { transient: false },
            ResolveError::ConfigUnavailable { transient: false },
        ] {
            assert!(!map_resolve_error(error).retryable);
        }
    }

    #[tokio::test]
    async fn lounge_controls_are_forwarded_without_media_resolution() {
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, _cancel, worker) = spawn_commands(
            Resolver::new(reqwest::Client::new(), Arc::default()),
            playback.clone(),
        );

        tx.send(LoungeCommand::Pause).await.unwrap();
        tx.send(LoungeCommand::Seek(42.0)).await.unwrap();
        tx.send(LoungeCommand::Play).await.unwrap();
        tx.send(LoungeCommand::Stop).await.unwrap();
        drop(tx);
        worker.await.unwrap();

        assert_eq!(
            *playback.operations.lock().unwrap(),
            ["pause", "seek:42", "play", "stop"]
        );
    }

    #[tokio::test]
    async fn stop_supersedes_a_video_still_resolving() {
        let (_server, resolver) = stalled_resolver().await;
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, _cancel, worker) = spawn_commands(resolver, playback.clone());

        tx.send(play_video("dQw4w9WgXcQ")).await.unwrap();
        // Pause waits for the video; Stop abandons it, then both run.
        tx.send(LoungeCommand::Pause).await.unwrap();
        tx.send(LoungeCommand::Stop).await.unwrap();
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(5), worker)
            .await
            .expect("the stalled resolve was abandoned")
            .unwrap();

        assert_eq!(*playback.operations.lock().unwrap(), ["pause", "stop"]);
    }

    #[tokio::test]
    async fn a_command_that_picks_no_video_does_not_abandon_the_resolve() {
        // The resolve fails after a moment, which stops playback.
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/tv"))
            .respond_with(
                wiremock::ResponseTemplate::new(500)
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .mount(&server)
            .await;
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), &server.uri());
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, _cancel, worker) = spawn_commands(resolver, playback.clone());

        tx.send(play_video("dQw4w9WgXcQ")).await.unwrap();
        // Already at the first video: Previous moves nowhere.
        tx.send(LoungeCommand::Previous).await.unwrap();
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(5), worker)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(*playback.operations.lock().unwrap(), ["stop"]);
    }

    #[tokio::test]
    async fn ending_the_session_abandons_a_video_still_resolving() {
        let (server, resolver) = stalled_resolver().await;
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, cancel, worker) = spawn_commands(resolver, playback.clone());

        tx.send(play_video("dQw4w9WgXcQ")).await.unwrap();
        // Cancel only once the resolve is under way.
        while server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        cancel.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), worker)
            .await
            .expect("the session ended during the resolve")
            .unwrap();

        assert!(playback.operations.lock().unwrap().is_empty());
    }

    struct RecordingSender(mpsc::UnboundedSender<(String, serde_json::Value)>);

    #[async_trait]
    impl vibecast_sdk::SenderChannel for RecordingSender {
        async fn send_custom(&self, namespace: &str, data: serde_json::Value) {
            let _ = self.0.send((namespace.to_owned(), data));
        }
        async fn broadcast_custom(&self, namespace: &str, data: serde_json::Value) {
            let _ = self.0.send((namespace.to_owned(), data));
        }
    }

    #[tokio::test]
    async fn mdx_requests_are_answered_with_the_lounge_token() {
        let (identity_tx, identity) = watch::channel(None);
        let (playback_tx, _playback_rx) = playback_channel(1);
        let (cancel, _) = watch::channel(false);
        let session = YouTubeSession {
            resolver: Resolver::new(reqwest::Client::new(), Arc::default()),
            capabilities: vibecast_sdk::PlayerCapabilities::default(),
            identity,
            playback_tx,
            volume_tx: watch::channel(None).0,
            playback: Arc::new(RecordingPlayback::default()),
            sponsorblock: SponsorBlock::new(reqwest::Client::new()),
            cancel,
        };
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let ctx = vibecast_sdk::AppContext::new(
            "session",
            "transport",
            APP_IDS[0],
            reqwest::Client::new(),
            vibecast_sdk::ReceiverContext::new(
                "YouTube test",
                "Test",
                "test-device",
                std::path::PathBuf::new(),
            ),
            Arc::new(RecordingSender(sent_tx)),
        );

        // Requests before pairing are answered once the Lounge identity exists.
        let status_request = serde_json::json!({"type": "getMdxSessionStatus"});
        assert_eq!(
            session
                .on_message(&ctx, MDX_NAMESPACE, &status_request)
                .await,
            MessageDisposition::Handled
        );
        identity_tx
            .send(Some(LoungeIdentity {
                screen_id: "screen".into(),
                device_id: "device".into(),
                lounge_token: "token".into(),
                refresh_interval_ms: Some(1_123_200_000),
            }))
            .unwrap();
        assert_eq!(
            sent.recv().await.unwrap(),
            (
                MDX_NAMESPACE.to_owned(),
                serde_json::json!({
                    "type": "mdxSessionStatus",
                    "data": {
                        "screenId": "screen",
                        "deviceId": "device",
                        "loungeToken": "token",
                        "loungeTokenRefreshIntervalMs": 1_123_200_000u64,
                    }
                })
            )
        );

        let token_request = serde_json::json!({"type": "getLoungeToken"});
        session
            .on_message(&ctx, MDX_NAMESPACE, &token_request)
            .await;
        assert_eq!(
            sent.recv().await.unwrap(),
            (
                MDX_NAMESPACE.to_owned(),
                serde_json::json!({
                    "type": "loungeToken",
                    "data": {"loungeToken": "token", "loungeTokenRefreshIntervalMs": 1_123_200_000u64}
                })
            )
        );

        assert_eq!(
            session
                .on_message(&ctx, CUSTOM_DATA_NAMESPACE, &token_request)
                .await,
            MessageDisposition::Unhandled
        );
    }

    #[tokio::test]
    async fn custom_data_requests_are_answered_with_empty_data() {
        let (_identity_tx, identity) = watch::channel(None);
        let (playback_tx, _playback_rx) = playback_channel(1);
        let (cancel, _) = watch::channel(false);
        let session = YouTubeSession {
            resolver: Resolver::new(reqwest::Client::new(), Arc::default()),
            capabilities: vibecast_sdk::PlayerCapabilities::default(),
            identity,
            playback_tx,
            volume_tx: watch::channel(None).0,
            playback: Arc::new(RecordingPlayback::default()),
            sponsorblock: SponsorBlock::new(reqwest::Client::new()),
            cancel,
        };
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let ctx = vibecast_sdk::AppContext::new(
            "session",
            "transport",
            APP_IDS[0],
            reqwest::Client::new(),
            vibecast_sdk::ReceiverContext::new(
                "YouTube test",
                "Test",
                "test-device",
                std::path::PathBuf::new(),
            ),
            Arc::new(RecordingSender(sent_tx)),
        );

        let request = serde_json::json!({"type": "CUSTOM_DATA", "requestId": 7});
        assert_eq!(
            session
                .on_message(&ctx, CUSTOM_DATA_NAMESPACE, &request)
                .await,
            MessageDisposition::Handled
        );
        assert_eq!(
            sent.recv().await.unwrap(),
            (
                CUSTOM_DATA_NAMESPACE.to_owned(),
                serde_json::json!({
                    "type": "CUSTOM_DATA",
                    "requestId": 7,
                    "data": {},
                })
            )
        );

        let without_id = serde_json::json!({"type": "CUSTOM_DATA"});
        assert_eq!(
            session
                .on_message(&ctx, CUSTOM_DATA_NAMESPACE, &without_id)
                .await,
            MessageDisposition::Handled
        );
        assert_eq!(
            sent.recv().await.unwrap(),
            (
                CUSTOM_DATA_NAMESPACE.to_owned(),
                serde_json::json!({
                    "type": "CUSTOM_DATA",
                    "data": {},
                })
            )
        );
    }

    #[tokio::test]
    async fn playback_updates_skip_each_continuous_crossing() {
        let playback = Arc::new(RecordingPlayback::default());
        let sponsorblock = SponsorBlock::new(reqwest::Client::new());
        sponsorblock.activate_for_test(&[(10.0, 20.0)]).await;
        let (_identity_tx, identity) = watch::channel(None);
        let (playback_tx, mut playback_rx) = playback_channel(4);
        let (cancel, _) = watch::channel(false);
        let session = YouTubeSession {
            resolver: Resolver::new(reqwest::Client::new(), Arc::default()),
            capabilities: vibecast_sdk::PlayerCapabilities::default(),
            identity,
            playback_tx,
            volume_tx: watch::channel(None).0,
            playback: playback.clone(),
            sponsorblock,
            cancel,
        };
        let ctx = vibecast_sdk::AppContext::new(
            "session",
            "transport",
            APP_IDS[0],
            reqwest::Client::new(),
            vibecast_sdk::ReceiverContext::new(
                "YouTube test",
                "Test",
                "test-device",
                std::path::PathBuf::new(),
            ),
            Arc::new(vibecast_sdk::NoopSenderChannel),
        );
        let paused = PlaybackState {
            content_id: None,
            player_state: PlayerState::Paused,
            current_time: 12.0,
            duration: Some(100.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };

        session.on_playback_update(&ctx, paused.clone()).await;
        assert!(playback.operations.lock().unwrap().is_empty());
        assert_eq!(playback_rx.try_recv().unwrap(), paused);

        let playing_before = PlaybackState {
            content_id: None,
            player_state: PlayerState::Playing,
            current_time: 9.9,
            duration: Some(100.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        let playing_inside = PlaybackState {
            current_time: 10.1,
            ..playing_before.clone()
        };
        session
            .on_playback_update(&ctx, playing_before.clone())
            .await;
        session
            .on_playback_update(&ctx, playing_inside.clone())
            .await;
        session.on_playback_update(&ctx, playing_before).await;
        session.on_playback_update(&ctx, playing_inside).await;

        assert_eq!(*playback.operations.lock().unwrap(), ["seek:20", "seek:20"]);
    }

    #[test]
    fn queue_state_next_and_previous_retain_credential() {
        let mut queue = QueueState::default();
        assert_eq!(
            queue.advance(&LoungeCommand::SetPlaylist {
                video_ids: vec!["a".into(), "b".into()],
                current_index: 0,
                current_time: 0.0,
                list_id: Some("list".into()),
                ctt: Some("ctt-a".into()),
                player_params: None,
                autoplay: true,
            }),
            load_action("a", 0.0)
        );
        assert_eq!(queue.credential("a"), Some("ctt-a"));
        assert_eq!(queue.credential("b"), Some("ctt-a"));

        assert_eq!(queue.advance(&LoungeCommand::Next), load_action("b", 0.0));
        assert_eq!(queue.current_index, 1);
        assert_eq!(queue.credential("b"), Some("ctt-a"));

        assert_eq!(queue.advance(&LoungeCommand::Next), QueueAction::None);
        assert!(queue.next_pending);
        assert_eq!(queue.credential("a"), Some("ctt-a"));
        assert_eq!(queue.credential("b"), Some("ctt-a"));
        assert_eq!(
            queue.advance(&LoungeCommand::Previous),
            load_action("a", 0.0)
        );
        assert_eq!(queue.current_index, 0);
        assert!(!queue.next_pending);
        assert_eq!(queue.credential("a"), Some("ctt-a"));

        // Appending after Previous must not consume a stale next_pending flag.
        assert_eq!(
            queue.advance(&LoungeCommand::AddVideo {
                video_id: "c".into(),
            }),
            QueueAction::None
        );
        assert_eq!(queue.current_index, 0);
        assert_eq!(queue.credential("c"), None);
    }

    async fn start_youtube_player_server() -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/tv"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(crate::player::tests::tv_page(None)),
            )
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(crate::player::tests::PLAYER_PATH))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(crate::challenge::tests::SYNTHETIC_PLAYER),
            )
            .mount(&server)
            .await;
        server
    }

    fn playable_opus_response() -> serde_json::Value {
        serde_json::json!({
            "playabilityStatus": {"status": "OK"},
            "streamingData": {"adaptiveFormats": [{
                "itag": 251,
                "mimeType": "audio/webm; codecs=\"opus\"",
                "url": "https://media.example/opus?itag=251&n=xyz",
                "bitrate": 130000,
                "initRange": {"start": "0", "end": "258"},
                "indexRange": {"start": "259", "end": "629"},
                "approxDurationMs": "180000"
            }]},
            "videoDetails": {"lengthSeconds": "180"}
        })
    }

    async fn run_playlist_then_next(
        server_uri: &str,
        ctt: Option<&str>,
        initial_autoplay: bool,
    ) -> (Vec<String>, Vec<bool>) {
        let resolver = Resolver::with_endpoints(reqwest::Client::new(), server_uri);
        let playback = Arc::new(RecordingPlayback::default());
        let (_volume_tx, volume_rx) = watch::channel(None);
        let mut capabilities = vibecast_sdk::PlayerCapabilities::default();
        capabilities.audio_codecs.push("opus".into());
        capabilities.sink_kind = vibecast_sdk::SinkKind::Audio;
        let (tx, _cancel, worker) =
            spawn_commands_with_capabilities(resolver, playback.clone(), volume_rx, capabilities);

        let first_loaded = playback.load_notify.notified();
        tokio::pin!(first_loaded);
        first_loaded.as_mut().enable();
        tx.send(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-a".into(), "vid-b".into()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: ctt.map(str::to_owned),
            player_params: None,
            autoplay: initial_autoplay,
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), first_loaded)
            .await
            .expect("first track loaded");
        tx.send(LoungeCommand::Next).await.unwrap();
        drop(tx);

        tokio::time::timeout(std::time::Duration::from_secs(5), worker)
            .await
            .expect("worker finished")
            .unwrap();

        let operations = playback.operations.lock().unwrap().clone();
        let autoplay = playback.loaded_autoplay.lock().unwrap().clone();
        (operations, autoplay)
    }

    async fn recorded_player_requests(server: &wiremock::MockServer) -> Vec<serde_json::Value> {
        server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|req| req.url.path() == "/youtubei/v1/player")
            .map(|req| serde_json::from_slice(&req.body).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn run_commands_loads_next_track_when_next_is_emitted() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(playable_opus_response()),
            )
            .mount(&server)
            .await;

        let (operations, autoplay) = run_playlist_then_next(&server.uri(), None, true).await;
        assert_eq!(operations, ["load:vid-a", "load:vid-b"]);
        assert_eq!(autoplay, [true, true]);
    }

    #[tokio::test]
    async fn run_commands_reuses_credential_on_next_and_falls_back_when_rejected() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/youtubei/v1/player"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "videoId": "vid-b",
                "context": {"user": {"credentialTransferTokens": [{"scope": "VIDEO", "token": "playlist-ctt"}]}}
            })))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"playabilityStatus": {"status": "LOGIN_REQUIRED", "reason": "Sign in"}}),
            ))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(playable_opus_response()),
            )
            .with_priority(2)
            .expect(2)
            .mount(&server)
            .await;

        let (operations, _) =
            run_playlist_then_next(&server.uri(), Some("playlist-ctt"), true).await;
        assert_eq!(operations, ["load:vid-a", "load:vid-b"]);

        let player_requests = recorded_player_requests(&server).await;
        assert_eq!(player_requests.len(), 3);
        let expected_token = serde_json::json!([{"scope": "VIDEO", "token": "playlist-ctt"}]);
        assert_eq!(player_requests[0]["videoId"], "vid-a");
        assert_eq!(
            player_requests[0].pointer("/context/user/credentialTransferTokens"),
            Some(&expected_token)
        );
        assert_eq!(player_requests[1]["videoId"], "vid-b");
        assert_eq!(
            player_requests[1].pointer("/context/user/credentialTransferTokens"),
            Some(&expected_token)
        );
        assert_eq!(player_requests[2]["videoId"], "vid-b");
        assert_eq!(
            player_requests[2].pointer("/context/user/credentialTransferTokens"),
            None
        );
    }

    #[tokio::test]
    async fn run_commands_stops_playback_when_vouched_and_anonymous_both_fail_on_next() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/youtubei/v1/player"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "videoId": "vid-b"
            })))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"playabilityStatus": {"status": "LOGIN_REQUIRED", "reason": "Sign in"}}),
            ))
            .with_priority(1)
            .expect(2)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(playable_opus_response()),
            )
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;

        let (operations, _) =
            run_playlist_then_next(&server.uri(), Some("playlist-ctt"), true).await;
        assert_eq!(operations, ["load:vid-a", "stop"]);

        let player_requests = recorded_player_requests(&server).await;
        assert_eq!(player_requests.len(), 3);
        let expected_token = serde_json::json!([{"scope": "VIDEO", "token": "playlist-ctt"}]);
        assert_eq!(player_requests[0]["videoId"], "vid-a");
        assert_eq!(
            player_requests[0].pointer("/context/user/credentialTransferTokens"),
            Some(&expected_token)
        );
        assert_eq!(player_requests[1]["videoId"], "vid-b");
        assert_eq!(
            player_requests[1].pointer("/context/user/credentialTransferTokens"),
            Some(&expected_token)
        );
        assert_eq!(player_requests[2]["videoId"], "vid-b");
        assert_eq!(
            player_requests[2].pointer("/context/user/credentialTransferTokens"),
            None
        );
    }

    #[test]
    fn queue_state_preserves_autoplay_false_on_initial_load_and_autoplays_navigation() {
        let mut queue = QueueState::default();
        assert_eq!(
            queue.advance(&LoungeCommand::SetPlaylist {
                video_ids: vec!["a".into(), "b".into()],
                current_index: 0,
                current_time: 5.0,
                list_id: None,
                ctt: None,
                player_params: None,
                autoplay: false,
            }),
            QueueAction::Load {
                video_id: "a".into(),
                start_time: 5.0,
                autoplay: false,
            }
        );
        assert_eq!(queue.advance(&LoungeCommand::Next), load_action("b", 0.0));
        assert_eq!(
            queue.advance(&LoungeCommand::Previous),
            load_action("a", 0.0)
        );
        assert_eq!(
            queue.advance(&LoungeCommand::SetVideo {
                video_id: "solo".into(),
                current_time: 2.0,
                list_id: None,
                ctt: None,
                player_params: None,
                autoplay: false,
            }),
            QueueAction::Load {
                video_id: "solo".into(),
                start_time: 2.0,
                autoplay: false,
            }
        );
    }

    #[tokio::test]
    async fn run_commands_propagates_autoplay_false_to_playback_load() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(playable_opus_response()),
            )
            .mount(&server)
            .await;

        let (operations, autoplay) = run_playlist_then_next(&server.uri(), None, false).await;
        assert_eq!(operations, ["load:vid-a", "load:vid-b"]);
        assert_eq!(autoplay, [false, true]);
    }

    #[tokio::test]
    async fn resolve_media_respects_load_request_autoplay_false() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(playable_opus_response()),
            )
            .mount(&server)
            .await;

        let mut capabilities = vibecast_sdk::PlayerCapabilities::default();
        capabilities.audio_codecs.push("opus".into());
        capabilities.sink_kind = vibecast_sdk::SinkKind::Audio;
        let (_identity_tx, identity) = watch::channel(None);
        let (playback_tx, _playback_rx) = playback_channel(1);
        let (volume_tx, _volume_rx) = watch::channel(None);
        let (cancel, _cancel_rx) = watch::channel(false);
        let session = YouTubeSession {
            resolver: Resolver::with_endpoints(reqwest::Client::new(), &server.uri()),
            capabilities,
            identity,
            playback_tx,
            volume_tx,
            playback: Arc::new(RecordingPlayback::default()),
            sponsorblock: SponsorBlock::new(reqwest::Client::new()),
            cancel,
        };
        let (sent_tx, _sent_rx) = mpsc::unbounded_channel();
        let ctx = AppContext::new(
            "session",
            "transport",
            APP_IDS[1],
            reqwest::Client::new(),
            vibecast_sdk::ReceiverContext::new(
                "YouTube test",
                "Test",
                "test-device",
                std::path::PathBuf::new(),
            ),
            Arc::new(RecordingSender(sent_tx)),
        );
        let request: LoadRequest = serde_json::from_value(serde_json::json!({
            "requestId": 1,
            "media": {"contentId": "dQw4w9WgXcQ"},
            "autoplay": false,
            "currentTime": 0.0
        }))
        .unwrap();

        let media = session.resolve_media(&ctx, &request).await.unwrap();
        assert!(!media.autoplay);
    }
}

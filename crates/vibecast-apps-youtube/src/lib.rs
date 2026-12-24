//! Bundled YouTube app using the captured MDX/Lounge control flow.

#![forbid(unsafe_code)]

mod challenge;
mod error;
mod lounge;
mod player;
mod resolver;
mod sponsorblock;

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch, Notify};
use vibecast_sdk::{
    AppContext, AppManifest, AppProvider, AppSession, AppSettingsReader, AppSettingsSchema,
    IdleReason, LaunchCredentials, LaunchError, LoadRequest, MediaResolveCode, MediaResolveError,
    MessageDisposition, PlaybackController, PlaybackMedia, PlaybackState, SettingDescriptor,
    SettingScope, VolumeState, VOLUME_SETTLE,
};

use error::ResolveError;
use lounge::{
    insert_video, lounge_volume, move_video, next_rebind_delay, next_video_index, playback_channel,
    remove_video, replace_videos, resolve_volume, sanitize_content_id_for_log, LoungeCommand,
    LoungeConnection, LoungeIdentity, PlaybackReceiver, PlaybackSender, RemoveOutcome,
    REBIND_DELAY,
};
use player::PlayerCache;
use resolver::{PreferredVideoCodec, Resolver, PREFERRED_VIDEO_CODEC_KEY};
use sponsorblock::{PreparedSegments, SponsorBlock};

/// `233637DE` is YouTube. `2DB7CC49` is YouTube Music. Both use the MDX/Lounge flow.
const APP_IDS: &[&str] = &["233637DE", "2DB7CC49"];
const MDX_NAMESPACE: &str = "urn:x-cast:com.google.youtube.mdx";
const CUSTOM_DATA_NAMESPACE: &str = "urn:x-cast:com.google.cast.customdata";
/// Sender requests waiting for an answer, per namespace.
const MAX_REQUESTS: usize = 32;
/// Maximum queued requests per sender connection, so distinct `source_id`
/// strings on one connection cannot fill [`MAX_REQUESTS`].
const MAX_REQUESTS_PER_CONNECTION: usize = 4;
/// Limit on sending one message; see [`send_in_time`].
const SEND_TIMEOUT: Duration = Duration::from_millis(100);
/// How much further than the clock playback may move between two reports, or
/// how far back, before it counts as a seek. Reports can arrive late, and UPnP
/// speakers correct their position by up to a second, so a seek this short into
/// a SponsorBlock segment counts as playing into it and skips it.
const PLAYBACK_DRIFT_TOLERANCE_SECONDS: f64 = 1.5;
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
        let playback_tx = Arc::new(playback_tx);
        let (volume_tx, volume_rx) = watch::channel(None);
        let (identity_tx, identity) = watch::channel(None);
        let (cancel, _) = watch::channel(false);
        let mdx_requests = Arc::new(MdxRequests::default());
        let custom_data_requests = Arc::new(CustomDataRequests::default());
        let sender_load = SenderLoads::default();
        let selection_lock = Arc::new(tokio::sync::Mutex::new(()));
        tokio::spawn(run_mdx(mdx_requests.clone(), identity, cancel.subscribe()));
        tokio::spawn(run_custom_data(
            custom_data_requests.clone(),
            cancel.subscribe(),
        ));
        tokio::spawn(run_commands(
            command_rx,
            volume_rx.clone(),
            playback_tx.clone(),
            resolver.clone(),
            playback.clone(),
            capabilities,
            ctx.settings.clone(),
            sponsorblock.clone(),
            sender_load.clone(),
            selection_lock.clone(),
            cancel.subscribe(),
        ));
        tokio::spawn(run_lounge(
            ctx.clone(),
            command_tx,
            playback_rx,
            volume_rx,
            identity_tx,
            cancel.subscribe(),
        ));

        Ok(Arc::new(YouTubeSession {
            resolver: resolver.clone(),
            capabilities: ctx.receiver.capabilities.clone(),
            mdx_requests,
            custom_data_requests,
            playback_tx,
            volume_tx,
            playback,
            sponsorblock,
            sender_load,
            selection_lock,
            cancel,
        }))
    }
}

struct YouTubeSession {
    resolver: Resolver,
    capabilities: vibecast_sdk::PlayerCapabilities,
    mdx_requests: Arc<MdxRequests>,
    custom_data_requests: Arc<CustomDataRequests>,
    playback_tx: Arc<PlaybackSender>,
    /// The receiver's output volume, which the Lounge reports to the remote.
    volume_tx: watch::Sender<Option<VolumeState>>,
    playback: Arc<dyn PlaybackController>,
    sponsorblock: SponsorBlock,
    sender_load: SenderLoads,
    selection_lock: Arc<tokio::sync::Mutex<()>>,
    cancel: watch::Sender<bool>,
}

/// Whether playback can have moved by `moved` seconds without a seek, having
/// played for at most `playable` seconds.
fn plausible_progress(moved: f64, playable: f64) -> bool {
    moved >= -PLAYBACK_DRIFT_TOLERANCE_SECONDS
        && moved <= playable + PLAYBACK_DRIFT_TOLERANCE_SECONDS
}

/// How a video that still resolves will start. The remote already shows it, so
/// its Seek, Play and Pause change this: the player would apply them to the
/// previous video.
struct Start {
    time: f64,
    autoplay: bool,
}

impl Start {
    /// Applies a Seek, Play or Pause. Returns false for any other command.
    fn change(&mut self, command: &LoungeCommand) -> bool {
        match command {
            LoungeCommand::Seek(position) => self.time = *position,
            LoungeCommand::Play => self.autoplay = true,
            LoungeCommand::Pause => self.autoplay = false,
            _ => return false,
        }
        true
    }

    /// Makes `media` start like this, and prepares `sponsorblock` and
    /// `playback_tx` for its reports. Call it right before the hub gets the
    /// media.
    async fn apply(
        &self,
        media: &mut PlaybackMedia,
        segments: PreparedSegments,
        sponsorblock: &SponsorBlock,
        playback_tx: &PlaybackSender,
    ) {
        media.start_time = self.time.max(0.0);
        media.autoplay = self.autoplay;
        sponsorblock
            .activate(segments, media.content_id.as_deref(), media.start_time)
            .await;
        playback_tx.expect_start(media.start_time);
    }
}

/// The start of the video that Cast LOAD number `load` is resolving.
struct SenderLoad {
    load: u64,
    start: Start,
}

/// The latest Cast LOAD, until its video resolves or a Lounge selection
/// replaces it.
type SenderLoads = Arc<watch::Sender<Option<SenderLoad>>>;

/// Takes the start of Cast LOAD `load`, unless something replaced it.
fn take_start(loads: &SenderLoads, load: u64) -> Option<Start> {
    let mut taken = None;
    loads.send_if_modified(|latest| {
        taken = latest.take_if(|latest| latest.load == load);
        taken.is_some()
    });
    taken.map(|taken| taken.start)
}

#[derive(Clone, Copy, PartialEq)]
enum MdxReply {
    SessionStatus,
    LoungeToken,
}

struct QueuedRequest<K, V> {
    ctx: AppContext,
    key: K,
    value: V,
}

/// Requests waiting for a reply task, at most one per sender and key, and at
/// most [`MAX_REQUESTS_PER_CONNECTION`] per connection, so one sender (even
/// with distinct `source_id` strings) cannot crowd out others. When full,
/// `push` drops the oldest request.
struct SenderRequests<K, V> {
    waiting: Mutex<VecDeque<QueuedRequest<K, V>>>,
    added: Notify,
}

impl<K, V> Default for SenderRequests<K, V> {
    fn default() -> Self {
        Self {
            waiting: Mutex::new(VecDeque::new()),
            added: Notify::new(),
        }
    }
}

impl<K: PartialEq, V> SenderRequests<K, V> {
    fn push(&self, ctx: AppContext, key: K, value: V, what: &'static str) {
        {
            let mut waiting = self.waiting.lock().unwrap();
            waiting.retain(|other| other.key != key || !other.ctx.same_sender(&ctx));
            let conn_count = waiting
                .iter()
                .filter(|other| other.ctx.same_connection(&ctx))
                .count();
            if conn_count >= MAX_REQUESTS_PER_CONNECTION {
                if let Some(pos) = waiting
                    .iter()
                    .position(|other| other.ctx.same_connection(&ctx))
                {
                    tracing::debug!(what, "dropping the oldest request from the same connection");
                    waiting.remove(pos);
                }
            }
            if waiting.len() >= MAX_REQUESTS {
                tracing::debug!(what, "dropping the oldest queued YouTube request");
                waiting.pop_front();
            }
            waiting.push_back(QueuedRequest { ctx, key, value });
        }
        self.added.notify_one();
    }

    async fn next(&self) -> QueuedRequest<K, V> {
        loop {
            if let Some(request) = self.waiting.lock().unwrap().pop_front() {
                return request;
            }
            self.added.notified().await;
        }
    }
}

type MdxRequests = SenderRequests<MdxReply, ()>;
type CustomDataRequests = SenderRequests<Option<i64>, serde_json::Value>;

/// A Cast LOAD announced to the Lounge. Dropping it tells the Lounge how it
/// ended.
struct AnnouncedLoad<'a> {
    playback_tx: &'a PlaybackSender,
    sender_load: &'a SenderLoads,
    load: u64,
    /// `Cancelled` until it resolves or fails: the hub can abandon it any time.
    failure: Option<IdleReason>,
}

impl Drop for AnnouncedLoad<'_> {
    fn drop(&mut self) {
        take_start(self.sender_load, self.load);
        self.playback_tx.send_load_ended(self.load, self.failure);
    }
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
        let prepared = self.sponsorblock.prepare(&video_id, &settings);
        // The remote shows what the Lounge has selected, so select this video
        // there. Announce it before resolving, so whichever of this and a
        // Lounge selection was requested last wins.
        let load = self.playback_tx.send_loaded_with(
            video_id.clone(),
            request.current_time,
            ctx.playback_controller(),
            |load| {
                self.sender_load.send_replace(Some(SenderLoad {
                    load,
                    start: Start {
                        time: request.current_time,
                        autoplay: request.autoplay,
                    },
                }));
            },
        );
        let mut announced = AnnouncedLoad {
            playback_tx: &self.playback_tx,
            sender_load: &self.sender_load,
            load,
            failure: Some(IdleReason::Cancelled),
        };
        let mut latest = self.sender_load.subscribe();
        let replaced = async {
            let other = |latest: &Option<SenderLoad>| {
                latest.as_ref().is_none_or(|latest| latest.load != load)
            };
            let _ = latest.wait_for(other).await;
        };
        let resolve = self.resolver.resolve(
            &video_id,
            request.current_time,
            &self.capabilities,
            preferred_video_codec,
            // A plain Cast LOAD carries no credential: resolve anonymously.
            None,
        );
        let resolved = tokio::select! {
            biased;
            () = replaced => None,
            resolved = resolve => Some(resolved),
        };
        let Some(resolved) = resolved else {
            drop(prepared);
            // A result would play this video, or fail the media, until the newer
            // selection has resolved. The hub drops this task when that loads,
            // or when playback stops.
            return std::future::pending().await;
        };
        let mut media = resolved.map_err(|error| {
            announced.failure = Some(IdleReason::Error);
            map_resolve_error(error)
        })?;
        let selection_guard = self.selection_lock.lock().await;
        // Later remote commands go to the player.
        let Some(start) = take_start(&self.sender_load, load) else {
            drop(selection_guard);
            drop(prepared);
            return std::future::pending().await;
        };
        start
            .apply(&mut media, prepared, &self.sponsorblock, &self.playback_tx)
            .await;
        announced.failure = None;
        drop(selection_guard);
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
                let request_id = data.get("requestId").and_then(serde_json::Value::as_i64);
                if let Some(request_id) = request_id {
                    reply["requestId"] = request_id.into();
                }
                self.custom_data_requests
                    .push(ctx.clone(), request_id, reply, "CUSTOM_DATA");
                MessageDisposition::Handled
            }
            MDX_NAMESPACE => {
                // The sender asks for the Lounge it should join; mirror the YouTube TV
                // receiver's c2n replies (`mdxSessionStatus` / `loungeToken`).
                let reply = match data.get("type").and_then(serde_json::Value::as_str) {
                    Some("getMdxSessionStatus") => MdxReply::SessionStatus,
                    Some("getLoungeToken") => MdxReply::LoungeToken,
                    _ => return MessageDisposition::Unhandled,
                };
                self.mdx_requests.push(ctx.clone(), reply, (), "MDX");
                MessageDisposition::Handled
            }
            _ => MessageDisposition::Unhandled,
        }
    }

    async fn on_sender_connected(&self, ctx: &AppContext, _sender_id: &str) {
        self.mdx_requests
            .push(ctx.clone(), MdxReply::SessionStatus, (), "MDX");
    }

    async fn on_playback_update(&self, _ctx: &AppContext, mut state: PlaybackState) {
        if state.media_dropped {
            // The remote control treats this as a stop of whatever is selected.
            state.content_id = None;
        }
        if !self.playback_tx.send(&mut state) {
            return;
        }
        if let Some(target) = self.sponsorblock.skip_target(&state).await {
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

/// Limits a send, so a sender that does not read holds up the others only
/// briefly.
async fn send_in_time(what: &'static str, send: impl Future<Output = ()>) {
    if tokio::time::timeout(SEND_TIMEOUT, send).await.is_err() {
        tracing::debug!(what, "a sender did not take a YouTube message in time");
    }
}

/// Sends custom data replies apart from the session's callbacks, which a sender
/// that does not read would otherwise block.
async fn run_custom_data(requests: Arc<CustomDataRequests>, mut cancel: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = cancelled(&mut cancel) => return,
            QueuedRequest { ctx, value: reply, .. } = requests.next() => {
                let send = ctx.send_custom(CUSTOM_DATA_NAMESPACE, reply);
                send_in_time("CUSTOM_DATA", send).await;
            }
        }
    }
}

/// Answers MDX requests once the Lounge is paired. Tells the connected senders
/// when the Lounge moves to another screen, since the one they know is dead; a
/// sender that does not take the message in time has to ask again.
async fn run_mdx(
    requests: Arc<MdxRequests>,
    mut identity: watch::Receiver<Option<LoungeIdentity>>,
    mut cancel: watch::Receiver<bool>,
) {
    // The context of the last request, which can reach every connected sender.
    let mut latest: Option<AppContext> = None;
    let mut screen_id: Option<String> = None;
    loop {
        let current = identity.borrow_and_update().clone();
        if let Some(current) = &current {
            let previous = screen_id.replace(current.screen_id.clone());
            if let (true, Some(ctx)) = (previous.is_some() && previous != screen_id, &latest) {
                let status = mdx_session_status(current);
                let send = ctx.broadcast_custom(MDX_NAMESPACE, status);
                send_in_time("mdxSessionStatus", send).await;
            }
        }
        tokio::select! {
            () = cancelled(&mut cancel) => return,
            result = identity.changed() => {
                if result.is_err() {
                    return;
                }
            }
            QueuedRequest { ctx, key: reply, .. } = requests.next(), if current.is_some() => {
                if let Some(current) = &current {
                    let (what, message) = match reply {
                        MdxReply::SessionStatus => ("mdxSessionStatus", mdx_session_status(current)),
                        MdxReply::LoungeToken => ("loungeToken", lounge_token_message(current)),
                    };
                    send_in_time(what, ctx.send_custom(MDX_NAMESPACE, message)).await;
                }
                latest = Some(ctx);
            }
        }
    }
}

/// `mdxSessionStatus` as the YouTube TV receiver builds it.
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

/// `loungeToken` as the YouTube TV receiver builds it.
fn lounge_token_message(identity: &LoungeIdentity) -> serde_json::Value {
    let mut data = serde_json::json!({ "loungeToken": identity.lounge_token });
    if let Some(interval) = identity.refresh_interval_ms {
        data["loungeTokenRefreshIntervalMs"] = interval.into();
    }
    serde_json::json!({ "type": "loungeToken", "data": data })
}

async fn run_lounge(
    ctx: AppContext,
    command_tx: mpsc::Sender<LoungeCommand>,
    playback_rx: PlaybackReceiver,
    volume_rx: watch::Receiver<Option<VolumeState>>,
    identity_tx: watch::Sender<Option<LoungeIdentity>>,
    mut cancel: watch::Receiver<bool>,
) {
    let establish = async {
        let mut delay = REBIND_DELAY;
        loop {
            match LoungeConnection::establish(ctx.http.clone(), &ctx.receiver, &ctx.app_id).await {
                Ok(lounge) => return lounge,
                Err(error) => tracing::warn!(%error, "YouTube Lounge pairing failed; retrying"),
            }
            tokio::time::sleep(delay).await;
            delay = next_rebind_delay(delay);
        }
    };
    let lounge = tokio::select! {
        lounge = establish => lounge,
        () = cancelled(&mut cancel) => return,
    };

    lounge
        .run(command_tx, playback_rx, volume_rx, identity_tx, cancel)
        .await;
}

/// Upper bound on a Lounge `ctt` token length; real YouTube tokens are a few
/// hundred bytes. `QueueCredential::new` drops longer values, so they never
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

/// The remote's queue. The Lounge and the player ([`run_commands`]) each keep
/// one and apply the same commands to it: the Lounge is ahead by the commands
/// the player has not reached yet.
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
    /// or `setVideo`, and clears it once no video it covers remains, on
    /// `ClearPlaylist`, `LoadedBySender`, a `list_id` change in
    /// `UpdatePlaylist`, or a `setPlaylist`/`setVideo` without a valid `ctt`.
    credential: Option<Arc<QueueCredential>>,
}

/// What a command does to the queue.
#[derive(Debug, Clone, PartialEq)]
enum QueueAction {
    /// Nothing, except that a `Next` may start or stop waiting for a video.
    None,
    /// The queue changed, but not what plays.
    Edited,
    /// This video is selected.
    Load {
        video_id: String,
        start_time: f64,
        autoplay: bool,
    },
    Stop,
}

impl QueueState {
    /// Applies a queue command.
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
                *self = Self {
                    video_ids: video_ids.clone(),
                    list_id: list_id.clone(),
                    credential: QueueCredential::new(ctt.as_deref(), video_ids),
                    ..Self::default()
                };
                self.select(
                    (*current_index).min(video_ids.len().saturating_sub(1)),
                    *current_time,
                    *autoplay,
                )
            }
            LoungeCommand::SetVideo {
                video_id,
                current_time,
                list_id,
                ctt,
                autoplay,
                ..
            } => {
                let video_ids = vec![video_id.clone()];
                *self = Self {
                    list_id: list_id.clone(),
                    credential: QueueCredential::new(ctt.as_deref(), &video_ids),
                    video_ids,
                    ..Self::default()
                };
                self.select(0, *current_time, *autoplay)
            }
            LoungeCommand::LoadedBySender {
                video_id,
                current_time,
                ..
            } => {
                *self = Self {
                    video_ids: vec![video_id.clone()],
                    ..Self::default()
                };
                self.select(0, *current_time, true)
            }
            LoungeCommand::UpdatePlaylist { video_ids, list_id } => {
                replace_videos(
                    &mut self.video_ids,
                    &mut self.current_index,
                    &mut self.selected,
                    video_ids,
                );
                if video_ids.is_empty() {
                    *self = Self::default();
                    return QueueAction::Edited;
                }
                if self.list_id != *list_id {
                    self.credential = None;
                }
                self.list_id.clone_from(list_id);
                self.prune_credential();
                self.play_pending_next()
            }
            LoungeCommand::AddVideo { video_id } => {
                self.video_ids.push(video_id.clone());
                self.play_pending_next()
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
                self.play_pending_next()
            }
            LoungeCommand::RemoveVideo {
                video_id,
                index,
                idle,
            } => {
                let outcome = remove_video(
                    &mut self.video_ids,
                    &mut self.current_index,
                    &mut self.selected,
                    video_id.as_deref(),
                    *index,
                    *idle,
                );
                self.prune_credential();
                match outcome {
                    RemoveOutcome::Unchanged => QueueAction::None,
                    RemoveOutcome::Updated => QueueAction::Edited,
                    RemoveOutcome::LoadCurrent => self.select(self.current_index, 0.0, true),
                    RemoveOutcome::Emptied => self.clear(),
                }
            }
            LoungeCommand::MoveVideo {
                video_id,
                index,
                new_index,
            } => {
                if move_video(
                    &mut self.video_ids,
                    &mut self.current_index,
                    self.selected,
                    video_id.as_deref(),
                    *index,
                    *new_index,
                ) {
                    QueueAction::Edited
                } else {
                    QueueAction::None
                }
            }
            LoungeCommand::ClearPlaylist => self.clear(),
            LoungeCommand::Next => {
                self.next_pending = true;
                match self.play_pending_next() {
                    QueueAction::Edited => QueueAction::None,
                    action => action,
                }
            }
            LoungeCommand::Previous if self.current_index > 0 => {
                self.select(self.current_index - 1, 0.0, true)
            }
            LoungeCommand::Stop => {
                self.next_pending = false;
                QueueAction::Stop
            }
            LoungeCommand::Stopped => {
                self.next_pending = false;
                QueueAction::None
            }
            LoungeCommand::Previous
            | LoungeCommand::SetVolume { .. }
            | LoungeCommand::Play
            | LoungeCommand::Pause
            | LoungeCommand::Seek(_) => QueueAction::None,
        }
    }

    /// Selects the video at `index`, or nothing if the queue is empty.
    fn select(&mut self, index: usize, start_time: f64, autoplay: bool) -> QueueAction {
        let Some(video_id) = self.video_ids.get(index).cloned() else {
            return QueueAction::None;
        };
        self.current_index = index;
        self.selected = true;
        self.next_pending = false;
        QueueAction::Load {
            video_id,
            start_time,
            autoplay,
        }
    }

    fn clear(&mut self) -> QueueAction {
        *self = Self::default();
        QueueAction::Stop
    }

    /// The position `Next` plays, if there is a video.
    fn next_index(&self) -> Option<usize> {
        next_video_index(self.selected, self.current_index, self.video_ids.len())
    }

    /// Follows an edit: plays the video that a `Next` waits for, if it is there
    /// now.
    fn play_pending_next(&mut self) -> QueueAction {
        match self.next_index() {
            Some(index) if self.next_pending => self.select(index, 0.0, true),
            _ => QueueAction::Edited,
        }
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

    /// The sender's credential transfer token (`ctt`) for `video_id`, or `None`
    /// if the current credential does not cover it.
    fn credential(&self, video_id: &str) -> Option<&str> {
        self.credential
            .as_ref()
            .filter(|cred| cred.videos.contains(video_id))
            .map(|cred| cred.token.as_str())
    }
}

/// Applies the remote's volume commands, which can be relative to the current
/// output volume.
struct RemoteVolume {
    playback: Arc<dyn PlaybackController>,
    /// The output volume as the hub reports it.
    reported: watch::Receiver<Option<VolumeState>>,
    last: Option<VolumeState>,
    /// Commands the hub has not confirmed yet, with when to stop waiting.
    pending: VecDeque<(VolumeState, tokio::time::Instant)>,
}

impl RemoteVolume {
    fn new(
        playback: Arc<dyn PlaybackController>,
        mut reported: watch::Receiver<Option<VolumeState>>,
    ) -> Self {
        let last = *reported.borrow_and_update();
        Self {
            playback,
            reported,
            last,
            pending: VecDeque::new(),
        }
    }

    async fn set(&mut self, volume: Option<u8>, delta: Option<i16>, muted: Option<bool>) {
        let now = tokio::time::Instant::now();
        while self
            .pending
            .front()
            .is_some_and(|(_, deadline)| now >= *deadline)
        {
            self.pending.pop_front();
            // The hub never confirmed the last one, so go by what it did report.
            if self.pending.is_empty() {
                self.last = self.reported.borrow().or(self.last);
            }
        }
        if self.reported.has_changed().unwrap_or(false) {
            if let Some(latest) = *self.reported.borrow_and_update() {
                let latest_lounge = lounge_volume(latest);
                if let Some(pos) = self
                    .pending
                    .iter()
                    .position(|(pending, _)| lounge_volume(*pending) == latest_lounge)
                {
                    self.pending.drain(..=pos);
                    if self.pending.is_empty() {
                        self.last = Some(latest);
                    }
                } else {
                    // Treat non-matching updates as external changes (e.g. a Cast
                    // slider move): `VolumeState` carries no source or sequence id
                    // to distinguish them from an in-flight hardware report
                    // arriving before the hub processes our command.
                    self.pending.clear();
                    self.last = Some(latest);
                }
            }
        }
        if let Some(resolved) = resolve_volume(self.last, volume, delta, muted) {
            self.last = Some(resolved);
            self.pending.push_back((resolved, now + VOLUME_SETTLE));
            self.playback
                .set_volume(resolved.level, resolved.muted)
                .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_commands(
    mut commands: mpsc::Receiver<LoungeCommand>,
    volume_rx: watch::Receiver<Option<VolumeState>>,
    playback_tx: Arc<PlaybackSender>,
    resolver: Resolver,
    playback: Arc<dyn PlaybackController>,
    capabilities: vibecast_sdk::PlayerCapabilities,
    settings: AppSettingsReader,
    sponsorblock: SponsorBlock,
    sender_load: SenderLoads,
    selection_lock: Arc<tokio::sync::Mutex<()>>,
    mut cancel: watch::Receiver<bool>,
) {
    // The number of the Cast LOAD that selected the current video, if one did.
    let mut selected_load = None;
    // The number of the last Cast LOAD the Lounge passed on.
    let mut last_load = 0;
    // The controller to load or stop with, or `None` if the Lounge has yet to
    // pass on the latest Cast LOAD: the command is older and would end it. If the
    // hub has a LOAD that is not announced here yet, it drops what this controller
    // sends.
    let current = |last_load| {
        let (load, controller) = playback_tx.latest_load();
        (load <= last_load).then(|| controller.unwrap_or_else(|| playback.clone()))
    };
    let mut queue = QueueState::default();
    let mut remote_volume = RemoteVolume::new(playback.clone(), volume_rx);
    // Commands that arrived while a video was resolving, in order.
    let mut backlog = VecDeque::new();
    // Commands are numbered as received, which is how the Lounge counts them.
    let mut received = 0;
    loop {
        let (number, command) = if let Some(next) = backlog.pop_front() {
            next
        } else {
            tokio::select! {
                () = cancelled(&mut cancel) => return,
                command = commands.recv() => {
                    let Some(command) = command else { return; };
                    received += 1;
                    (received, command)
                }
            }
        };

        let load = match command {
            LoungeCommand::Play | LoungeCommand::Pause | LoungeCommand::Seek(_) => {
                // The Cast LOAD of the current video may still resolve.
                let resolving = sender_load.send_if_modified(|latest| {
                    latest
                        .as_mut()
                        .filter(|latest| Some(latest.load) == selected_load)
                        .is_some_and(|latest| latest.start.change(&command))
                });
                match command {
                    _ if resolving => {}
                    LoungeCommand::Play => playback.play().await,
                    LoungeCommand::Pause => playback.pause().await,
                    LoungeCommand::Seek(position) => {
                        playback_tx.expect_seek(position);
                        playback.seek(position).await;
                    }
                    _ => {}
                }
                None
            }
            LoungeCommand::SetVolume {
                volume,
                delta,
                muted,
            } => {
                remote_volume.set(volume, delta, muted).await;
                None
            }
            // The hub already loads this video; only the queue follows it.
            LoungeCommand::LoadedBySender { load, .. } => {
                selected_load = Some(load);
                last_load = load;
                queue.advance(&command);
                None
            }
            command => match queue.advance(&command) {
                QueueAction::None | QueueAction::Edited => None,
                QueueAction::Load {
                    video_id,
                    start_time,
                    autoplay,
                } => Some((
                    video_id,
                    Start {
                        time: start_time,
                        autoplay,
                    },
                )),
                QueueAction::Stop => {
                    if let Some(controller) = current(last_load) {
                        controller.stop_current().await;
                    }
                    None
                }
            },
        };

        let mut failed = None;
        if let Some((video_id, mut start)) = load {
            // This selection supersedes a Cast LOAD that still resolves.
            if let Some(replaced) = selected_load.take() {
                take_start(&sender_load, replaced);
            }
            let snapshot = settings.snapshot();
            let preferred_video_codec = PreferredVideoCodec::from_snapshot(&snapshot);
            let resolve = resolver.resolve(
                &video_id,
                start.time,
                &capabilities,
                preferred_video_codec,
                queue.credential(&video_id),
            );
            tokio::pin!(resolve);
            let prepared = sponsorblock.prepare(&video_id, &snapshot);
            // A copy of the queue with the commands received during this resolve applied.
            let mut upcoming = queue.clone();
            let mut listening = true;
            // Resolving can wait out a pre-roll ad or a first player load. A
            // command that picks another video or stops playback supersedes
            // it; SetVolume runs immediately; Seek, Play and Pause change how
            // the video starts; other commands run in order once the resolve
            // ends or is superseded. Commands that already wait come first, so
            // a superseded video sends no request.
            let resolved = loop {
                tokio::select! {
                    biased;
                    () = cancelled(&mut cancel) => return,
                    command = commands.recv(), if listening => {
                        // A closed channel ends the session once this video
                        // and the commands before it are done.
                        let Some(command) = command else {
                            listening = false;
                            continue;
                        };
                        received += 1;
                        if start.change(&command) {
                            continue;
                        }
                        if let LoungeCommand::SetVolume { volume, delta, muted } = command {
                            remote_volume.set(volume, delta, muted).await;
                            continue;
                        }
                        let action = upcoming.advance(&command);
                        backlog.push_back((received, command));
                        if matches!(action, QueueAction::Load { .. } | QueueAction::Stop) {
                            break None;
                        }
                    }
                    media = &mut resolve => break Some(media),
                }
            };
            let Some(media) = resolved else {
                continue;
            };
            let Some(controller) = current(last_load) else {
                continue;
            };
            match media {
                Ok(mut media) => {
                    let guard = selection_lock.lock().await;
                    if playback_tx.loads() > last_load {
                        continue;
                    }
                    start
                        .apply(&mut media, prepared, &sponsorblock, &playback_tx)
                        .await;
                    drop(guard);
                    if playback_tx.loads() > last_load {
                        continue;
                    }
                    controller.replace_current(media).await;
                }
                Err(error) => {
                    tracing::warn!(
                        video_id = sanitize_content_id_for_log(&video_id),
                        %error,
                        "failed to resolve YouTube video"
                    );
                    failed = Some(controller);
                }
            }
        }
        if playback_tx.send_commands_done_if_current(number, failed.is_some(), last_load) {
            if let Some(controller) = failed {
                controller.stop_current().await;
            }
        }
    }
}

/// Resolves once the session is cancelled, or its cancel sender is gone.
async fn cancelled(cancel: &mut watch::Receiver<bool>) {
    let _ = cancel.wait_for(|cancelled| *cancelled).await;
}

/// Maps a failed player-cache download to a load error. A `transient` failure
/// is retryable, because the cache retries it soon.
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
    use lounge::PlaybackEvent;
    use std::sync::Mutex;
    use vibecast_sdk::{ChoiceOption, PlayerState};

    #[derive(Default)]
    pub(crate) struct RecordingPlayback {
        operations: Mutex<Vec<String>>,
        loaded: Mutex<Vec<PlaybackMedia>>,
        load_notify: tokio::sync::Notify,
    }

    #[async_trait]
    impl PlaybackController for RecordingPlayback {
        async fn load(&self, _media: PlaybackMedia) {
            panic!("could replace a newer Cast LOAD");
        }
        async fn replace_current(&self, media: PlaybackMedia) {
            self.loaded.lock().unwrap().push(media.clone());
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
            panic!("could end a newer Cast LOAD");
        }
        async fn stop_current(&self) {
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
            Arc::new(playback_channel(8).0),
            resolver,
            playback,
            capabilities,
            sender_context(Arc::new(vibecast_sdk::NoopSenderChannel)).settings,
            SponsorBlock::new(reqwest::Client::new()),
            SenderLoads::default(),
            Arc::default(),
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
            QueueAction::Edited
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
            QueueAction::Edited
        );
        assert_eq!(queue.video_ids, ["a", "b"]);
        assert_eq!(queue.current_index, 0);

        assert_eq!(
            queue.advance(&LoungeCommand::InsertVideo {
                video_id: "c".into(),
                index: Some(0),
                insert_before: None,
            }),
            QueueAction::Edited
        );
        assert_eq!(queue.video_ids, ["c", "a", "b"]);
        assert_eq!(queue.current_index, 1);

        assert_eq!(
            queue.advance(&LoungeCommand::MoveVideo {
                video_id: Some("a".into()),
                index: None,
                new_index: 2,
            }),
            QueueAction::Edited
        );
        assert_eq!(queue.video_ids, ["c", "b", "a"]);
        assert_eq!(queue.current_index, 2);

        // Removing a non-current video adjusts current_index without reloading.
        assert_eq!(
            queue.advance(&LoungeCommand::RemoveVideo {
                video_id: None,
                index: Some(0),
                idle: false,
            }),
            QueueAction::Edited
        );
        assert_eq!(queue.video_ids, ["b", "a"]);
        assert_eq!(queue.current_index, 1);

        // Removing the current video loads the remaining video, prunes `"a"`,
        // and clears `credential` because no vouched IDs remain (`b` came from AddVideo).
        assert_eq!(
            queue.advance(&LoungeCommand::RemoveVideo {
                video_id: Some("a".into()),
                index: None,
                idle: false,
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
                idle: false,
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
                idle: false,
            }),
            load_action("p2", 0.0)
        );
        assert_eq!(queue.credential("p1"), None);
        assert_eq!(queue.credential("p2"), Some("ctt-p"));
        assert_eq!(
            queue.advance(&LoungeCommand::RemoveVideo {
                video_id: None,
                index: Some(1),
                idle: false,
            }),
            QueueAction::Edited
        );
        assert_eq!(queue.credential("p2"), Some("ctt-p"));
    }

    #[tokio::test]
    async fn a_volume_that_never_reached_the_output_is_no_base_for_later_commands() {
        let recording = Arc::new(RecordingPlayback::default());
        let playback: Arc<dyn PlaybackController> = recording.clone();
        let volume = |level| VolumeState {
            level,
            muted: false,
        };
        let now = tokio::time::Instant::now();
        // The output is at 30%, and a command for 50% was never confirmed.
        let (_volume_tx, volume_rx) = watch::channel(Some(volume(0.3)));
        for (deadline, expected) in [
            (now, "volume:0.35:false"),
            (now + VOLUME_SETTLE, "volume:0.55:false"),
        ] {
            let mut remote = RemoteVolume::new(playback.clone(), volume_rx.clone());
            remote.last = Some(volume(0.5));
            remote.pending.push_back((volume(0.5), deadline));
            remote.set(None, Some(5), None).await;
            assert_eq!(
                recording.operations.lock().unwrap().pop().unwrap(),
                expected
            );
        }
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

    fn audio_capabilities() -> vibecast_sdk::PlayerCapabilities {
        let mut capabilities = vibecast_sdk::PlayerCapabilities::default();
        capabilities.audio_codecs.push("opus".into());
        capabilities.sink_kind = vibecast_sdk::SinkKind::Audio;
        capabilities
    }

    #[tokio::test]
    async fn seek_and_pause_during_a_resolve_apply_to_the_new_video() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(300))
                    .set_body_json(playable_opus_response()),
            )
            .mount(&server)
            .await;
        let playback = Arc::new(RecordingPlayback::default());
        let (_volume_tx, volume_rx) = watch::channel(None);
        let (tx, _cancel, worker) = spawn_commands_with_capabilities(
            Resolver::with_endpoints(reqwest::Client::new(), &server.uri()),
            playback.clone(),
            volume_rx,
            audio_capabilities(),
        );

        tx.send(play_video("dQw4w9WgXcQ")).await.unwrap();
        tx.send(LoungeCommand::Seek(60.0)).await.unwrap();
        tx.send(LoungeCommand::Pause).await.unwrap();
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(10), worker)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(*playback.operations.lock().unwrap(), ["load:dQw4w9WgXcQ"]);
        let loaded = playback.loaded.lock().unwrap();
        assert_eq!(loaded[0].start_time, 60.0);
        assert!(!loaded[0].autoplay);
    }

    #[tokio::test]
    async fn a_play_while_a_video_selected_paused_resolves_starts_it() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(playable_opus_response())
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(&server)
            .await;
        for remote in [None, Some(LoungeCommand::Play)] {
            let playback = Arc::new(RecordingPlayback::default());
            let (_volume_tx, volume_rx) = watch::channel(None);
            let (tx, _cancel, worker) = spawn_commands_with_capabilities(
                Resolver::with_endpoints(reqwest::Client::new(), &server.uri()),
                playback.clone(),
                volume_rx,
                audio_capabilities(),
            );
            let starts = remote.is_some();
            let mut select = play_video("dQw4w9WgXcQ");
            if let LoungeCommand::SetPlaylist { autoplay, .. } = &mut select {
                *autoplay = false;
            }
            for command in [Some(select), remote].into_iter().flatten() {
                tx.send(command).await.unwrap();
            }
            drop(tx);
            let limit = Duration::from_secs(10);
            tokio::time::timeout(limit, worker).await.unwrap().unwrap();
            assert_eq!(*playback.operations.lock().unwrap(), ["load:dQw4w9WgXcQ"]);
            assert_eq!(playback.loaded.lock().unwrap()[0].autoplay, starts);
        }
    }

    #[tokio::test]
    async fn the_lounge_hears_which_commands_are_done_and_whether_the_video_failed() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::path("/youtubei/v1/player"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"videoId": "vid-b"}),
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"playabilityStatus": {"status": "ERROR", "reason": "gone"}}),
            ))
            .with_priority(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(playable_opus_response()),
            )
            .mount(&server)
            .await;
        let (tx, commands) = mpsc::channel(8);
        let (playback_tx, mut playback_rx) = playback_channel(8);
        let (_volume_tx, volume_rx) = watch::channel(None);
        let (_cancel, cancel_rx) = watch::channel(false);
        let playback = Arc::new(RecordingPlayback::default());
        for command in [
            play_video("dQw4w9WgXcQ"),
            LoungeCommand::Seek(5.0),
            play_video("vid-b"),
        ] {
            tx.send(command).await.unwrap();
        }
        drop(tx);
        let (_, _, ctx) = load_session(Resolver::new(reqwest::Client::new(), Default::default()));
        run_commands(
            commands,
            volume_rx,
            Arc::new(playback_tx),
            Resolver::with_endpoints(reqwest::Client::new(), &server.uri()),
            playback.clone(),
            audio_capabilities(),
            ctx.settings.clone(),
            SponsorBlock::new(reqwest::Client::new()),
            SenderLoads::default(),
            Arc::default(),
            cancel_rx,
        )
        .await;

        // The second selection superseded the first, whatever its state.
        assert_eq!(*playback.operations.lock().unwrap(), ["stop"]);
        assert_eq!(
            playback_rx.try_recv(),
            Some(PlaybackEvent::CommandsDone {
                count: 3,
                failed: true
            })
        );
        assert_eq!(playback_rx.try_recv(), None);
    }

    #[tokio::test]
    async fn a_cast_load_keeps_its_autoplay_choice() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(playable_opus_response()),
            )
            .mount(&server)
            .await;
        let (session, _playback_rx, ctx) = load_session(Resolver::with_endpoints(
            reqwest::Client::new(),
            &server.uri(),
        ));
        for autoplay in [true, false] {
            let request = LoadRequest {
                autoplay,
                ..cast_load()
            };
            let media = session.resolve_media(&ctx, &request).await.unwrap();
            assert_eq!(media.autoplay, autoplay);
        }
    }

    /// A session whose Cast LOAD of "dQw4w9WgXcQ" takes 300 ms to resolve.
    /// `run_commands` has already been sent that LOAD's announcement. Also
    /// returns the channel for the remote's commands and the playback that
    /// records their effect.
    async fn slow_cast_load() -> (
        wiremock::MockServer,
        YouTubeSession,
        vibecast_sdk::AppContext,
        mpsc::Sender<LoungeCommand>,
        Arc<RecordingPlayback>,
    ) {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(playable_opus_response())
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(&server)
            .await;
        let (session, _, ctx) = load_session(Resolver::with_endpoints(
            reqwest::Client::new(),
            &server.uri(),
        ));
        let playback = Arc::new(RecordingPlayback::default());
        let (commands, command_rx) = mpsc::channel(8);
        tokio::spawn(run_commands(
            command_rx,
            watch::channel(None).1,
            session.playback_tx.clone(),
            Resolver::with_endpoints(reqwest::Client::new(), &server.uri()),
            playback.clone(),
            audio_capabilities(),
            ctx.settings.clone(),
            SponsorBlock::new(reqwest::Client::new()),
            session.sender_load.clone(),
            session.selection_lock.clone(),
            session.cancel.subscribe(),
        ));
        let announced = LoungeCommand::LoadedBySender {
            load: 1,
            video_id: "dQw4w9WgXcQ".into(),
            current_time: 5.0,
        };
        commands.send(announced).await.unwrap();
        (server, session, ctx, commands, playback)
    }

    #[tokio::test]
    async fn seek_and_pause_during_a_cast_load_apply_to_the_new_video() {
        let (_server, session, ctx, commands, playback) = slow_cast_load().await;
        let request = cast_load();
        let remote = async {
            commands.send(LoungeCommand::Seek(60.0)).await.unwrap();
            commands.send(LoungeCommand::Pause).await.unwrap();
        };
        let (media, ()) = tokio::join!(session.resolve_media(&ctx, &request), remote);
        let media = media.unwrap();
        assert_eq!((media.start_time, media.autoplay), (60.0, false));
        // The hub has not started it yet.
        let mut replaced = report_at(PlayerState::Playing, 5.0);
        assert!(!session.playback_tx.send(&mut replaced));
        assert!(playback.operations.lock().unwrap().is_empty());

        // Once it resolved, commands go to the player again.
        commands.send(LoungeCommand::Play).await.unwrap();
        while playback.operations.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_remote_selection_supersedes_a_cast_load_that_still_resolves() {
        let (_server, session, ctx, commands, _) = slow_cast_load().await;
        // The selection goes through the LOAD's own controller, so that the hub
        // knows it is newer.
        let playback = Arc::new(RecordingPlayback::default());
        let ctx = ctx.with_playback_controller(playback.clone());
        let request = cast_load();
        let remote = async {
            let selection = LoungeCommand::SetVideo {
                video_id: "aqz-KE-bpKQ".into(),
                current_time: 0.0,
                list_id: None,
                ctt: None,
                player_params: None,
                autoplay: true,
            };
            commands.send(selection).await.unwrap();
            while playback.operations.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The hub has not started the selection yet.
            let mut replaced = report_at(PlayerState::Playing, 5.0);
            assert!(!session.playback_tx.send(&mut replaced));
            // The Cast LOAD's own resolve has long finished by then.
            tokio::time::sleep(Duration::from_secs(1)).await;
        };
        // Only the selection starts: a result here would play the older video.
        tokio::select! {
            result = session.resolve_media(&ctx, &request) => {
                panic!("the superseded LOAD ended: {:?}", result.map(|media| media.content_id));
            }
            result = tokio::time::timeout(Duration::from_secs(5), remote) => result.unwrap(),
        }
    }

    #[tokio::test]
    async fn a_remote_selection_that_resolves_after_a_newer_cast_load_does_not_start() {
        let (server, session, _ctx, commands, playback) = slow_cast_load().await;
        let announce = || {
            let video_id = "dQw4w9WgXcQ".into();
            session
                .playback_tx
                .send_loaded(video_id, 5.0, playback.clone());
        };
        announce();
        // The second selection fails to resolve.
        for (load, video_id) in [(2, "aqz-KE-bpKQ"), (3, "dQw4w9WgXcQ")] {
            commands.send(play_video(video_id)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            // The Lounge has not passed this LOAD on by the time the
            // selection resolves.
            announce();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(playback.operations.lock().unwrap().is_empty());

            let announced = LoungeCommand::LoadedBySender {
                load,
                video_id: "dQw4w9WgXcQ".into(),
                current_time: 5.0,
            };
            commands.send(announced).await.unwrap();
            server.reset().await;
            wiremock::Mock::given(wiremock::matchers::any())
                .respond_with(
                    wiremock::ResponseTemplate::new(500).set_delay(Duration::from_millis(300)),
                )
                .mount(&server)
                .await;
        }
        assert!(playback.operations.lock().unwrap().is_empty());
    }

    fn report_at(player_state: PlayerState, current_time: f64) -> PlaybackState {
        PlaybackState {
            content_id: Some("dQw4w9WgXcQ".into()),
            player_state,
            current_time,
            duration: None,
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        }
    }

    #[tokio::test]
    async fn reports_about_a_replaced_video_are_not_about_the_next() {
        use PlayerState::{Buffering, Idle, Paused, Playing};
        let (mut session, mut playback_rx, ctx) =
            load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        let playback = Arc::new(RecordingPlayback::default());
        session.playback = playback.clone();
        session
            .sponsorblock
            .activate_for_test("dQw4w9WgXcQ", &[(0.0, 8.0)])
            .await;
        session.playback_tx.send(&mut report_at(Playing, 100.0));
        playback_rx.try_recv().unwrap();

        session.playback_tx.expect_start(0.0);
        for (state, position, expected) in [
            // The old video plays on, and ends, before the hub starts the next.
            (Playing, 101.0, None),
            (Idle, 102.0, None),
            (Buffering, 0.0, Some(0.0)),
            // The player does not have the new video yet, and the hub repeats
            // the position it reported.
            (Buffering, 103.0, Some(0.0)),
            (Playing, 103.0, Some(0.0)),
            (Playing, 0.4, Some(0.4)),
            // The user seeks to where the old video was.
            (Playing, 102.0, Some(102.0)),
        ] {
            session
                .on_playback_update(&ctx, report_at(state, position))
                .await;
            let expected =
                expected.map(|position| PlaybackEvent::Report(report_at(state, position)));
            assert_eq!(playback_rx.try_recv(), expected);
        }
        // The segment at the start was skipped.
        assert_eq!(*playback.operations.lock().unwrap(), ["seek:8"]);

        // The hub can repeat the old duration until the player reports the new
        // one, which counts even before the video plays.
        let lasting = |state, position, duration| PlaybackState {
            duration: Some(duration),
            ..report_at(state, position)
        };
        session
            .playback_tx
            .send(&mut lasting(Playing, 102.0, 212.0));
        playback_rx.try_recv().unwrap();
        session.playback_tx.expect_start(30.0);
        for (state, position, duration, expected) in [
            (Buffering, 30.0, 60.0, 60.0),
            (Paused, 30.0, 212.0, 60.0),
            (Paused, 30.0, 61.0, 61.0),
            (Playing, 30.4, 61.0, 61.0),
        ] {
            session
                .playback_tx
                .send(&mut lasting(state, position, duration));
            let Some(PlaybackEvent::Report(sent)) = playback_rx.try_recv() else {
                panic!("the report at {position} was dropped");
            };
            assert_eq!(sent.duration, Some(expected));
        }

        // Near the start, only a position the new video cannot have reached yet
        // is the old one's.
        session.playback_tx.send(&mut report_at(Playing, 4.0));
        session.playback_tx.expect_start(0.0);
        for (state, position, current) in [
            (Buffering, 0.0, true),
            (Buffering, 4.3, false),
            (Playing, 4.3, false),
            (Playing, 0.1, true),
        ] {
            assert_eq!(
                session.playback_tx.send(&mut report_at(state, position)),
                current
            );
        }
        // A pause where the old video was last seen is not lost.
        session.playback_tx.send(&mut report_at(Playing, 1.6));
        session.playback_tx.expect_start(0.0);
        for (state, position) in [
            (Buffering, 0.0),
            (Playing, 0.0),
            (Playing, 1.0),
            (Paused, 2.0),
        ] {
            assert!(session.playback_tx.send(&mut report_at(state, position)));
        }

        // A load that fails or is stopped is reported without a video.
        session.playback_tx.expect_start(0.0);
        let stopped = PlaybackState {
            content_id: None,
            ..report_at(Idle, 0.0)
        };
        for mut report in [stopped, report_at(Playing, 103.0)] {
            assert!(session.playback_tx.send(&mut report));
        }
    }

    #[tokio::test]
    async fn a_seek_while_the_hub_prepares_a_video_moves_its_start() {
        use PlayerState::{Buffering, Paused, Playing};
        let (tx, _rx) = playback_channel(8);
        let send = |state, position| tx.send(&mut report_at(state, position));
        assert!(send(Playing, 50.0));
        tx.expect_start(0.0);
        assert!(!send(Playing, 50.5), "still about the old video");
        for (state, position) in [(Buffering, 100.0), (Playing, 100.4), (Playing, 160.0)] {
            assert!(send(state, position));
        }

        // The seek went to where the old video was: it is told apart only once
        // no report about that one can still arrive.
        tx.expect_start(0.0);
        assert!(!send(Buffering, 160.0));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        for (state, position) in [(Playing, 161.0), (Paused, 161.0)] {
            assert!(send(state, position));
        }
    }

    #[tokio::test]
    async fn a_position_the_player_had_before_a_video_loaded_is_not_its_own() {
        use PlayerState::{Buffering, Paused, Playing};
        let (tx, _rx) = playback_channel(8);
        // Whether a report has its own position. If not, it gets the start's.
        let send = |state, position| {
            let mut report = report_at(state, position);
            let own = tx.send(&mut report);
            assert!(own || [0.0, 60.0].contains(&report.current_time));
            own
        };
        // The browser player reports 0 until a first video that starts midway
        // has loaded, and the hub repeats that when the remote sends Play.
        tx.expect_start(60.0);
        assert!(send(Buffering, 60.0));
        for state in [Buffering, Playing, Paused] {
            assert!(!send(state, 0.0));
        }
        // It is replaced before it plays. A pause near where it was is the next
        // video's own.
        tx.expect_start(0.0);
        for (state, position, own) in [
            (Buffering, 0.0, true),
            (Buffering, 60.0, false),
            (Playing, 60.0, false),
            (Paused, 61.0, true),
        ] {
            assert_eq!(send(state, position), own, "{state:?} at {position}");
        }
        // Once the player has loaded a video, 0 is where the user went.
        tx.expect_start(60.0);
        for (state, position, own) in [
            (Buffering, 60.0, true),
            (Buffering, 0.0, false),
            (Paused, 60.0, true),
            (Paused, 0.0, true),
            (Buffering, 0.0, true),
        ] {
            assert_eq!(send(state, position), own, "{state:?} at {position}");
        }
        // So it is in a video that started paused, whether the hub reports a seek
        // or the user moves it in the player.
        for first in [Paused, Buffering] {
            tx.expect_start(60.0);
            for (state, position) in [
                (Buffering, 60.0),
                (Paused, 60.0),
                (first, 0.0),
                (Buffering, 0.0),
                (Paused, 0.0),
            ] {
                assert!(send(state, position), "{state:?} at {position}");
            }
        }
        // The remote can seek to where the replaced video was before the hub
        // starts the next one.
        assert!(send(Playing, 100.0));
        tx.expect_start(60.0);
        tx.expect_seek(100.0);
        for state in [Buffering, Paused] {
            assert!(send(state, 100.0), "{state:?}");
        }
    }

    #[tokio::test]
    async fn a_seek_while_the_player_loads_a_paused_start_is_reported() {
        use PlayerState::{Buffering, Paused, Playing};
        let (playback_tx, _rx) = playback_channel(16);
        let playback_tx = Arc::new(playback_tx);
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, rx) = mpsc::channel(8);
        let (_cancel, cancel_rx) = watch::channel(false);
        tokio::spawn(run_commands(
            rx,
            watch::channel(None).1,
            playback_tx.clone(),
            Resolver::new(reqwest::Client::new(), Arc::default()),
            playback.clone(),
            audio_capabilities(),
            sender_context(Arc::new(vibecast_sdk::NoopSenderChannel)).settings,
            SponsorBlock::new(reqwest::Client::new()),
            SenderLoads::default(),
            cancel_rx,
        ));
        let reported = |state, position| {
            let mut report = report_at(state, position);
            playback_tx.send(&mut report);
            report.current_time
        };
        // 100 is where the replaced video was.
        for (seeks, target) in [(1, 0.0), (2, 100.0)] {
            reported(Playing, 99.9);
            reported(Playing, 100.0);
            playback_tx.expect_start(60.0);
            assert_eq!(reported(Buffering, 60.0), 60.0);
            tx.send(LoungeCommand::Seek(target)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while playback.operations.lock().unwrap().len() < seeks {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            for state in [Buffering, Paused, Buffering, Paused] {
                assert_eq!(reported(state, target), target, "{state:?}");
            }
            // What the player had before is still not its own.
            let other = 100.0 - target;
            reported(Playing, 100.0);
            playback_tx.expect_start(60.0);
            reported(Buffering, 60.0);
            playback_tx.expect_seek(target);
            assert_eq!(reported(Buffering, other), target);
            assert_eq!(reported(Playing, other), target);
            assert_eq!(reported(Buffering, other), target);
            assert_eq!(reported(Paused, target), target);
        }
    }

    #[tokio::test]
    async fn the_replaced_video_can_play_on_unreported_until_the_next_starts() {
        use PlayerState::{Buffering, Playing};
        let (tx, _rx) = playback_channel(8);
        assert!(tx.send(&mut report_at(Playing, 100.0)));
        // The hub is silent while a Cast LOAD resolves.
        tokio::time::sleep(Duration::from_secs(1)).await;
        tx.expect_start(0.0);
        assert!(tx.send(&mut report_at(Buffering, 0.0)));
        let mut late = report_at(Buffering, 103.4);
        assert!(!tx.send(&mut late));
        assert_eq!(late.current_time, 0.0);
    }

    fn load_session(
        resolver: Resolver,
    ) -> (YouTubeSession, PlaybackReceiver, vibecast_sdk::AppContext) {
        let (playback_tx, playback_rx) = playback_channel(4);
        let cancel = watch::channel(false).0;
        let session = YouTubeSession {
            resolver,
            capabilities: audio_capabilities(),
            mdx_requests: Arc::default(),
            custom_data_requests: spawn_custom_data(&cancel),
            playback_tx: Arc::new(playback_tx),
            volume_tx: watch::channel(None).0,
            playback: Arc::new(RecordingPlayback::default()),
            sponsorblock: SponsorBlock::new(reqwest::Client::new()),
            sender_load: SenderLoads::default(),
            selection_lock: Arc::default(),
            cancel,
        };
        let ctx = sender_context(Arc::new(vibecast_sdk::NoopSenderChannel));
        (session, playback_rx, ctx)
    }

    fn cast_load() -> LoadRequest {
        serde_json::from_value(serde_json::json!({
            "requestId": 1,
            "media": {"contentId": "dQw4w9WgXcQ", "contentType": "", "streamType": "BUFFERED"},
            "currentTime": 5.0,
        }))
        .unwrap()
    }

    fn cast_load_announced(load: u64) -> Option<PlaybackEvent> {
        Some(PlaybackEvent::Loaded {
            load,
            video_id: "dQw4w9WgXcQ".into(),
            start_time: 5.0,
        })
    }

    fn cast_load_ended(load: u64, failure: Option<IdleReason>) -> Option<PlaybackEvent> {
        Some(PlaybackEvent::LoadEnded { load, failure })
    }

    #[tokio::test]
    async fn launch_starts_the_session_and_stopping_ends_it() {
        // Every request goes to a local proxy that refuses it.
        let refused = reqwest::Proxy::all("http://127.0.0.1:1").unwrap();
        let playback = Arc::new(RecordingPlayback::default());
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let mut ctx = sender_context(Arc::new(RecordingSender(sent_tx)))
            .with_playback_controller(playback.clone());
        ctx.http = reqwest::Client::builder().proxy(refused).build().unwrap();
        let session = YouTube::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();
        let request = serde_json::json!({"type": "CUSTOM_DATA"});
        session
            .on_message(&ctx, CUSTOM_DATA_NAMESPACE, &request)
            .await;
        let reply = tokio::time::timeout(Duration::from_secs(5), sent.recv()).await;
        assert!(reply.expect("the reply was sent").is_some());

        let running = Arc::strong_count(&playback);
        session.on_stop(&ctx).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&playback) >= running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the task that controls playback ended");
    }

    #[tokio::test]
    async fn volume_updates_reach_the_lounge() {
        let (session, _playback_rx, ctx) =
            load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        let volume = VolumeState {
            level: 0.4,
            muted: true,
        };
        session.on_volume_update(&ctx, volume).await;
        assert_eq!(*session.volume_tx.borrow(), Some(volume));
    }

    #[tokio::test]
    async fn a_cast_load_is_announced_to_the_lounge() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(playable_opus_response()),
            )
            .mount(&server)
            .await;
        let (session, mut playback_rx, ctx) = load_session(Resolver::with_endpoints(
            reqwest::Client::new(),
            &server.uri(),
        ));

        session.resolve_media(&ctx, &cast_load()).await.unwrap();

        let active = session.sponsorblock.active_video_id().await;
        assert_eq!(active.as_deref(), Some("dQw4w9WgXcQ"));
        assert_eq!(playback_rx.try_recv(), cast_load_announced(1));
        assert_eq!(playback_rx.try_recv(), cast_load_ended(1, None));

        // Its proxy refuses every connection.
        let refused = reqwest::Proxy::all("http://127.0.0.1:1").unwrap();
        let client = reqwest::Client::builder().proxy(refused).build().unwrap();
        let (session, mut playback_rx, ctx) =
            load_session(Resolver::with_endpoints(client, "http://unreachable.test"));
        assert!(session.resolve_media(&ctx, &cast_load()).await.is_err());
        assert_eq!(playback_rx.try_recv(), cast_load_announced(1));
        assert_eq!(
            playback_rx.try_recv(),
            cast_load_ended(1, Some(IdleReason::Error))
        );
        assert_eq!(playback_rx.try_recv(), None);
    }

    #[tokio::test]
    async fn a_cast_load_is_announced_before_it_resolves_and_withdrawn_if_abandoned() {
        let (_server, resolver) = stalled_resolver().await;
        let (session, mut playback_rx, ctx) = load_session(resolver);
        let request = cast_load();

        let mut abandoned = session.resolve_media(&ctx, &request);
        let short = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(short, &mut abandoned).await.is_err());
        assert_eq!(playback_rx.try_recv(), cast_load_announced(1));

        let mut repeated = session.resolve_media(&ctx, &request);
        assert!(tokio::time::timeout(short, &mut repeated).await.is_err());
        drop(abandoned);
        assert_eq!(playback_rx.try_recv(), cast_load_announced(2));
        assert_eq!(
            playback_rx.try_recv(),
            cast_load_ended(1, Some(IdleReason::Cancelled))
        );

        drop(repeated);
        assert_eq!(
            playback_rx.try_recv(),
            cast_load_ended(2, Some(IdleReason::Cancelled))
        );
    }

    #[tokio::test]
    async fn stop_supersedes_a_video_still_resolving() {
        let (_server, resolver) = stalled_resolver().await;
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, _cancel, worker) = spawn_commands(resolver, playback.clone());

        tx.send(play_video("dQw4w9WgXcQ")).await.unwrap();
        // Pause applies to the video being resolved, which Stop abandons.
        tx.send(LoungeCommand::Pause).await.unwrap();
        tx.send(LoungeCommand::Stop).await.unwrap();
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(5), worker)
            .await
            .expect("the stalled resolve was abandoned")
            .unwrap();

        assert_eq!(*playback.operations.lock().unwrap(), ["stop"]);
    }

    #[tokio::test]
    async fn a_stop_from_before_a_cast_load_does_not_end_it() {
        let (_server, resolver) = stalled_resolver().await;
        let playback = Arc::new(RecordingPlayback::default());
        let playback_tx = Arc::new(playback_channel(8).0);
        let (tx, rx) = mpsc::channel(8);
        let (_cancel, cancelled) = watch::channel(false);
        let ctx = sender_context(Arc::new(vibecast_sdk::NoopSenderChannel));
        // The Lounge sent the stop before it heard of this LOAD.
        let cast = Arc::new(RecordingPlayback::default());
        let load = playback_tx.send_loaded("dQw4w9WgXcQ".into(), 5.0, cast.clone());
        let loaded = LoungeCommand::LoadedBySender {
            load,
            video_id: "dQw4w9WgXcQ".into(),
            current_time: 5.0,
        };
        for command in [
            LoungeCommand::Stop,
            LoungeCommand::Play,
            loaded,
            LoungeCommand::Stop,
        ] {
            tx.send(command).await.unwrap();
        }
        drop(tx);
        run_commands(
            rx,
            watch::channel(None).1,
            playback_tx,
            resolver,
            playback.clone(),
            audio_capabilities(),
            ctx.settings,
            SponsorBlock::new(reqwest::Client::new()),
            SenderLoads::default(),
            Arc::default(),
            cancelled,
        )
        .await;
        assert_eq!(*playback.operations.lock().unwrap(), ["play"]);
        // The hub knows from its controller that this stop is about the LOAD.
        assert_eq!(*cast.operations.lock().unwrap(), ["stop"]);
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

    fn spawn_custom_data(cancel: &watch::Sender<bool>) -> Arc<CustomDataRequests> {
        let requests = Arc::new(CustomDataRequests::default());
        tokio::spawn(run_custom_data(requests.clone(), cancel.subscribe()));
        requests
    }

    fn spawn_mdx(
        identity: watch::Receiver<Option<LoungeIdentity>>,
        cancel: &watch::Sender<bool>,
    ) -> Arc<MdxRequests> {
        let requests = Arc::new(MdxRequests::default());
        tokio::spawn(run_mdx(requests.clone(), identity, cancel.subscribe()));
        requests
    }

    pub(crate) fn sender_context(
        sender: Arc<dyn vibecast_sdk::SenderChannel>,
    ) -> vibecast_sdk::AppContext {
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
            sender,
        )
    }

    fn screen(screen_id: &str) -> Option<LoungeIdentity> {
        Some(LoungeIdentity {
            screen_id: screen_id.into(),
            device_id: "device".into(),
            lounge_token: "token".into(),
            refresh_interval_ms: None,
        })
    }

    #[tokio::test]
    async fn senders_are_told_when_the_lounge_moves_to_another_screen() {
        let (mut session, _playback_rx, _) =
            load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        let (identity_tx, identity) = watch::channel(screen("old"));
        session.mdx_requests = spawn_mdx(identity, &session.cancel);
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let ctx = sender_context(Arc::new(RecordingSender(sent_tx)));

        session.on_sender_connected(&ctx, "sender-0").await;
        assert_eq!(sent.recv().await.unwrap().1["data"]["screenId"], "old");
        // Renewing the token of the same screen is not announced.
        identity_tx.send(screen("old")).unwrap();
        tokio::task::yield_now().await;
        identity_tx.send(screen("new")).unwrap();
        let announced = tokio::time::timeout(Duration::from_secs(5), sent.recv())
            .await
            .expect("the new screen was announced");
        assert_eq!(announced.unwrap().1["data"]["screenId"], "new");
    }

    /// Counts the messages being sent to a sender that never reads.
    #[derive(Default)]
    struct StalledSender(std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl vibecast_sdk::SenderChannel for StalledSender {
        async fn send_custom(&self, _: &str, _: serde_json::Value) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::pending().await
        }
        async fn broadcast_custom(&self, _: &str, _: serde_json::Value) {}
    }

    #[tokio::test(start_paused = true)]
    async fn a_sender_that_does_not_read_cannot_pile_up_replies() {
        let (mut session, _playback_rx, _) =
            load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        let (_identity_tx, identity) = watch::channel(screen("screen"));
        session.mdx_requests = spawn_mdx(identity, &session.cancel);
        let stalled = Arc::new(StalledSender::default());
        let stalled_ctx = sender_context(stalled.clone());
        let started = tokio::time::Instant::now();

        // It must not block the session's callbacks either.
        let custom_data = serde_json::json!({"type": "CUSTOM_DATA"});
        session
            .on_message(&stalled_ctx, CUSTOM_DATA_NAMESPACE, &custom_data)
            .await;
        let request = serde_json::json!({"type": "getMdxSessionStatus"});
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let ctx = sender_context(Arc::new(RecordingSender(sent_tx)));
        session.on_message(&ctx, MDX_NAMESPACE, &request).await;
        for _ in 0..200 {
            session
                .on_message(&stalled_ctx, MDX_NAMESPACE, &request)
                .await;
        }
        assert_eq!(started.elapsed(), Duration::ZERO);
        let answer = tokio::time::timeout(SEND_TIMEOUT * 5, sent.recv()).await;
        assert!(answer.is_ok(), "the other sender is answered");
        tokio::time::sleep(SEND_TIMEOUT * 5).await;
        // One custom data reply and one session status.
        assert_eq!(stalled.0.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn while_unpaired_the_newest_requests_are_kept() {
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let requests = MdxRequests::default();
        for _ in 0..=MAX_REQUESTS {
            let ctx = sender_context(Arc::new(RecordingSender(sent_tx.clone())));
            requests.push(ctx, MdxReply::SessionStatus, (), "MDX");
        }
        let ctx = sender_context(Arc::new(RecordingSender(sent_tx)));
        requests.push(ctx, MdxReply::LoungeToken, (), "MDX");
        assert_eq!(requests.waiting.lock().unwrap().len(), MAX_REQUESTS);

        let (_identity_tx, identity) = watch::channel(screen("screen"));
        let (_cancel, cancelled) = watch::channel(false);
        tokio::spawn(run_mdx(Arc::new(requests), identity, cancelled));
        for index in 0..MAX_REQUESTS {
            let (_, message) = sent.recv().await.unwrap();
            let last = index == MAX_REQUESTS - 1;
            assert_eq!(message["type"] == "loungeToken", last);
        }
    }

    struct ConnSender {
        conn_id: u64,
        sender_id: String,
        tx: mpsc::UnboundedSender<(String, serde_json::Value)>,
    }

    #[async_trait]
    impl vibecast_sdk::SenderChannel for ConnSender {
        async fn send_custom(&self, ns: &str, data: serde_json::Value) {
            let _ = self.tx.send((ns.to_string(), data));
        }
        async fn broadcast_custom(&self, _: &str, _: serde_json::Value) {}
        fn sender(&self) -> Option<(u64, &str)> {
            Some((self.conn_id, &self.sender_id))
        }
    }

    #[tokio::test]
    async fn distinct_source_ids_on_one_connection_cannot_crowd_out_others() {
        let (healthy_tx, mut healthy_rx) = mpsc::unbounded_channel();
        let (stalled_tx, _stalled_rx) = mpsc::unbounded_channel();
        let requests = MdxRequests::default();
        let healthy = sender_context(Arc::new(ConnSender {
            conn_id: 1,
            sender_id: "healthy".into(),
            tx: healthy_tx,
        }));
        requests.push(healthy, MdxReply::SessionStatus, (), "MDX");
        for i in 0..MAX_REQUESTS * 2 {
            let spam = sender_context(Arc::new(ConnSender {
                conn_id: 2,
                sender_id: format!("spoof-{i}"),
                tx: stalled_tx.clone(),
            }));
            requests.push(spam, MdxReply::SessionStatus, (), "MDX");
        }
        assert_eq!(
            requests.waiting.lock().unwrap().len(),
            1 + MAX_REQUESTS_PER_CONNECTION
        );
        let (_identity_tx, identity) = watch::channel(screen("screen"));
        let (_cancel, cancelled) = watch::channel(false);
        tokio::spawn(run_mdx(Arc::new(requests), identity, cancelled));
        let answer = tokio::time::timeout(Duration::from_secs(2), healthy_rx.recv())
            .await
            .expect("healthy sender must still be answered");
        assert_eq!(answer.unwrap().1["type"], "mdxSessionStatus");
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_sender_cannot_starve_healthy_custom_data_replies() {
        let (session, _playback_rx, _) =
            load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        let (healthy_tx, mut healthy_rx) = mpsc::unbounded_channel();
        let healthy = sender_context(Arc::new(ConnSender {
            conn_id: 1,
            sender_id: "healthy".into(),
            tx: healthy_tx,
        }));
        session
            .on_message(
                &healthy,
                CUSTOM_DATA_NAMESPACE,
                &serde_json::json!({"type": "CUSTOM_DATA", "requestId": 7}),
            )
            .await;
        for i in 0..MAX_REQUESTS * 2 {
            let spam = sender_context(Arc::new(StalledConnSender {
                conn_id: 2,
                sender_id: format!("s-{i}"),
            }));
            session
                .on_message(
                    &spam,
                    CUSTOM_DATA_NAMESPACE,
                    &serde_json::json!({"type": "CUSTOM_DATA", "requestId": i}),
                )
                .await;
        }
        let answer = tokio::time::timeout(SEND_TIMEOUT * 5, healthy_rx.recv())
            .await
            .expect("healthy CUSTOM_DATA reply must not be dropped or starved");
        assert_eq!(answer.unwrap().1["requestId"], 7);
    }

    struct StalledConnSender {
        conn_id: u64,
        sender_id: String,
    }

    #[async_trait]
    impl vibecast_sdk::SenderChannel for StalledConnSender {
        async fn send_custom(&self, _: &str, _: serde_json::Value) {
            std::future::pending().await
        }
        async fn broadcast_custom(&self, _: &str, _: serde_json::Value) {}
        fn sender(&self) -> Option<(u64, &str)> {
            Some((self.conn_id, &self.sender_id))
        }
    }

    #[test]
    fn send_loaded_with_populates_sender_load_before_event_is_visible() {
        let (playback_tx, mut playback_rx) = playback_channel(4);
        let sender_load = SenderLoads::default();
        let load = playback_tx.send_loaded_with(
            "vid".into(),
            12.0,
            Arc::new(RecordingPlayback::default()),
            |load| {
                sender_load.send_replace(Some(SenderLoad {
                    load,
                    start: Start {
                        time: 12.0,
                        autoplay: true,
                    },
                }));
            },
        );
        assert_eq!(sender_load.borrow().as_ref().map(|s| s.load), Some(load));
        assert!(matches!(
            playback_rx.try_recv(),
            Some(PlaybackEvent::Loaded { load: got, .. }) if got == load
        ));
    }

    #[test]
    fn send_commands_done_if_current_suppresses_stale_failure() {
        let (playback_tx, mut playback_rx) = playback_channel(4);
        let playback = Arc::new(RecordingPlayback::default());
        assert_eq!(
            playback_tx.send_loaded("vid-a".into(), 0.0, playback.clone()),
            1
        );
        assert_eq!(playback_tx.send_loaded("vid-b".into(), 0.0, playback), 2);
        assert!(!playback_tx.send_commands_done_if_current(5, true, 1));
        assert!(matches!(
            playback_rx.try_recv(),
            Some(PlaybackEvent::Loaded { load: 2, .. })
        ));
        assert!(playback_rx.try_recv().is_none());
        assert!(playback_tx.send_commands_done_if_current(6, true, 2));
        assert!(matches!(
            playback_rx.try_recv(),
            Some(PlaybackEvent::CommandsDone {
                count: 6,
                failed: true
            })
        ));
    }

    #[tokio::test]
    async fn mdx_requests_are_answered_with_the_lounge_token() {
        let (identity_tx, identity) = watch::channel(None);
        let (mut session, _, _) =
            load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        session.mdx_requests = spawn_mdx(identity, &session.cancel);
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let ctx = sender_context(Arc::new(RecordingSender(sent_tx)));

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
        let (session, _, _) = load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let ctx = sender_context(Arc::new(RecordingSender(sent_tx)));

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
    async fn a_stop_that_names_its_video_counts_for_the_selected_one() {
        let (session, mut playback_rx, ctx) =
            load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        // The remote control has already moved on to another video.
        session.playback_tx.expect_start(0.0);
        let mut stopped = report_at(PlayerState::Idle, 0.0);
        stopped.idle_reason = Some(IdleReason::Cancelled);
        session.on_playback_update(&ctx, stopped.clone()).await;
        assert!(playback_rx.try_recv().is_none(), "about the old video");

        stopped.media_dropped = true;
        session.on_playback_update(&ctx, stopped.clone()).await;
        stopped.content_id = None;
        assert_eq!(
            playback_rx.try_recv().unwrap(),
            PlaybackEvent::Report(stopped)
        );
    }

    #[tokio::test]
    async fn playback_updates_skip_each_continuous_crossing() {
        let playback = Arc::new(RecordingPlayback::default());
        let sponsorblock = SponsorBlock::new(reqwest::Client::new());
        sponsorblock
            .activate_for_test("vid-1", &[(10.0, 20.0)])
            .await;
        let (mut session, mut playback_rx, ctx) =
            load_session(Resolver::new(reqwest::Client::new(), Arc::default()));
        session.playback = playback.clone();
        session.sponsorblock = sponsorblock;
        let paused = PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Paused,
            current_time: 12.0,
            duration: Some(100.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };

        session.on_playback_update(&ctx, paused.clone()).await;
        assert!(playback.operations.lock().unwrap().is_empty());
        assert_eq!(
            playback_rx.try_recv().unwrap(),
            PlaybackEvent::Report(paused)
        );

        let playing_before = PlaybackState {
            content_id: Some("vid-1".into()),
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
            QueueAction::Edited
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
        let (tx, _cancel, worker) = spawn_commands_with_capabilities(
            resolver,
            playback.clone(),
            volume_rx,
            audio_capabilities(),
        );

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
        let autoplay = (playback.loaded.lock().unwrap().iter())
            .map(|media| media.autoplay)
            .collect();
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
    async fn quick_next_commands_resolve_only_the_last_video() {
        let server = start_youtube_player_server().await;
        wiremock::Mock::given(wiremock::matchers::path("/youtubei/v1/player"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(playable_opus_response())
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(&server)
            .await;
        let playback = Arc::new(RecordingPlayback::default());
        let (tx, _cancel, worker) = spawn_commands_with_capabilities(
            Resolver::with_endpoints(reqwest::Client::new(), &server.uri()),
            playback.clone(),
            watch::channel(None).1,
            audio_capabilities(),
        );
        // Nothing awaits in between, so all of it waits when the worker starts.
        for command in [
            play_video("vid-a"),
            LoungeCommand::AddVideo {
                video_id: "vid-b".into(),
            },
            LoungeCommand::AddVideo {
                video_id: "vid-c".into(),
            },
            LoungeCommand::Next,
            LoungeCommand::Next,
        ] {
            tx.try_send(command).unwrap();
        }
        while playback.operations.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*playback.operations.lock().unwrap(), ["load:vid-c"]);
        let requests = recorded_player_requests(&server).await;
        assert!(requests.iter().all(|request| request["videoId"] == "vid-c"));

        // An edit while a video resolves applies once that one has started.
        for command in [
            play_video("vid-d"),
            LoungeCommand::AddVideo {
                video_id: "vid-e".into(),
            },
        ] {
            tx.send(command).await.unwrap();
        }
        while playback.operations.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tx.send(LoungeCommand::Next).await.unwrap();
        drop(tx);
        tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *playback.operations.lock().unwrap(),
            ["load:vid-c", "load:vid-d", "load:vid-e"]
        );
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
}

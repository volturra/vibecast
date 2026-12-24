//! Bundled DAZN app.
//!
//! DAZN's Chromecast receiver (`tv.dazn.com/app/chromecast`) never receives a
//! media-namespace `LOAD`: the sender drives everything over `urn:x-cast:DAZN`
//! (`InitSession` with the user's token, then `InitPlayback` with an asset id).
//! The session resolves the asset through DAZN's Playback API and starts it via
//! the app playback controller, mirroring state back as `CurrentStateChanged` /
//! `CurrentTimeChanged`.
//!
//! Stream quality is chosen server-side from the `Capabilities` the receiver
//! reports; by default these follow the bound player's capabilities, and the
//! per-player `stream_quality` setting can force the highest ladder.

#![forbid(unsafe_code)]

mod api;
mod models;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use async_trait::async_trait;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::Value;
use tokio::task::JoinHandle;
use vibecast_sdk::{
    with_missing_query, AppContext, AppManifest, AppProvider, AppSession, AppSettingsSchema,
    BoxFuture, DrmInfo, DrmSecurityLevel, DrmSystem, IdleReason, LaunchCredentials, LaunchError,
    LicenseForwarder, LicenseRequest, LicenseResponse, LicenseRoute, LoadRequest,
    MediaResolveError, MessageDisposition, PlaybackMedia, PlaybackState, PlaybackStream,
    PlayerCapabilities, PlayerState, Refreshable, StreamQuality, StreamType,
};

use crate::api::{token_expires_within, DaznApi, DaznError, PlaybackRequest, QualityParams};
use crate::models::{
    CurrentTime, DaznErrorPayload, DaznMessage, DaznPlayerState, DaznRequest, InitPlayback,
    InitSession, PlaybackDetail, PlaybackResponse, ResumePosition,
};

const NS_DAZN: &str = "urn:x-cast:DAZN";
const APP_IDS: &[&str] = &["E1DE188D"];
const DASH_CONTENT_TYPE: &str = "application/dash+xml";
/// Refresh the access token when it expires within this many seconds (DAZN's
/// receiver refreshes five minutes ahead).
const TOKEN_REFRESH_MARGIN_SECS: u64 = 300;
/// How many senders' sign-ins are kept; the oldest is dropped.
const MAX_SIGN_INS: usize = 16;
const MAX_PACKAGE_NAME_LEN: usize = 24;
/// Longest dash-separated word of a CDN package name that may be logged.
const MAX_PACKAGE_WORD_LEN: usize = 8;
/// The start position for a seek to 0, which a live start takes for "no
/// position".
const MIN_SEEK_SECS: f64 = 0.001;
/// How much further than the time between two player reports an asset can have
/// played.
const REPORT_JITTER_SECS: f64 = 0.5;
/// Everything but the unreserved characters of a URL.
const QUERY_ESCAPES: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
/// DAZN's category for playback failures (`C011_VIDEO_PLAYBACK`).
const ERROR_CATEGORY_PLAYBACK: u32 = 11;
/// DAZN's generic playback notification code (`C10003_PLAYBACK_GENERIC`).
const ERROR_CODE_PLAYBACK_GENERIC: u32 = 10003;

/// Build the Playback API quality parameters for a player.
///
/// Mirrors DAZN's own capability probing: `hevc`/`hdr`/`dd`/`ddp` follow codec
/// and HDR support, `4k` additionally requires a UHD output and hardware
/// (L1) Widevine, and `drmSecLvl=low` is only sent for software Widevine. The
/// highest quality claims every capability and never sends `drmSecLvl`.
fn quality_params(caps: &PlayerCapabilities, quality: StreamQuality) -> QualityParams {
    let highest = quality == StreamQuality::Highest;
    let widevine = caps.drm_level(DrmSystem::Widevine);
    let hardware_drm = matches!(widevine, Some(DrmSecurityLevel::L1));
    let hevc = highest || caps.supports_video_codec("hevc");

    let mut flags = vec!["mta"];
    if hevc {
        flags.push("hevc");
    }
    if highest || hevc && hardware_drm && caps.max_resolution.height >= 2160 {
        flags.push("4k");
    }
    let hdr = |format: &String| format == "hdr10" || format == "hlg";
    if highest || caps.hdr_formats.iter().any(hdr) {
        flags.push("hdr");
    }
    if highest || caps.supports_audio_codec("ac3") {
        flags.push("dd");
    }
    if highest || caps.supports_audio_codec("eac3") {
        flags.push("ddp");
    }
    flags.sort_unstable();

    QualityParams {
        capabilities: flags.join(","),
        drm_security_level: (!highest && matches!(widevine, Some(DrmSecurityLevel::L3)))
            .then_some("low"),
    }
}

/// DAZN app provider.
#[derive(Debug, Default)]
pub struct Dazn;

impl Dazn {
    /// Construct the provider.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AppProvider for Dazn {
    fn manifest(&self) -> AppManifest {
        let settings = AppSettingsSchema::with_display_name(
            "dazn",
            "DAZN",
            vec![StreamQuality::setting(
                "Automatic requests what this player reports it supports. Highest always \
                 requests DAZN's top quality (UHD, HEVC, HDR, Dolby audio); playback may \
                 fail if this player cannot decode it.",
            )],
        )
        .expect("static DAZN settings must be valid");
        AppManifest::new("dazn", APP_IDS, "DAZN", settings).with_namespaces(&[NS_DAZN])
    }

    async fn launch(
        &self,
        ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        let http = http_client(ctx, false)
            .map_err(|error| LaunchError::with_source("failed to build DAZN HTTP client", error))?;
        Ok(Arc::new(DaznSession::new(DaznApi::new(http))))
    }
}

/// The client for DAZN's API. The shared client keeps cookies, which would mix
/// up accounts. Redirects are refused, because they would pass the youth
/// protection PIN on to another host.
fn http_client(ctx: &AppContext, allow_loopback: bool) -> Result<reqwest::Client, reqwest::Error> {
    ctx.build_hardened_http_client(allow_loopback, 0)
}

struct DaznState {
    /// One per sender, the latest `InitSession` last.
    sign_ins: VecDeque<SignIn>,
    /// The last asset handed to the player.
    loaded: Option<LoadedAsset>,
    /// For the streams of `loaded` that use the legacy MPX license flow, one per
    /// license URL.
    mpx: Vec<MpxLicenseContext>,
    /// The state last reported to senders.
    player_state: DaznPlayerState,
}

impl Default for DaznState {
    fn default() -> Self {
        Self {
            sign_ins: VecDeque::new(),
            loaded: None,
            mpx: Vec::new(),
            player_state: DaznPlayerState::Void,
        }
    }
}

impl DaznState {
    fn sign_in(&mut self, connection_id: Option<u64>, init: &InitSession) {
        let own = self
            .sign_ins
            .iter()
            .position(|sign_in| sign_in.connection_id == connection_id);
        let account = init.token().map(|token| {
            // The same token again keeps the account's refreshed one.
            self.sign_ins
                .iter()
                .filter_map(|sign_in| sign_in.account.as_ref())
                .find(|account| account.supplied == token)
                .cloned()
                .unwrap_or_else(|| Arc::new(Account::new(token)))
        });
        let mut sign_in = match own.and_then(|index| self.sign_ins.remove(index)) {
            Some(own) => own,
            // A sender without a token shares the account, guid and language of
            // its device's last sign-in, or else of the latest sender's.
            None if account.is_none() => {
                let device = init.device_guid();
                self.sign_ins
                    .iter()
                    .rfind(|sign_in| {
                        sign_in.account.is_some()
                            && device.is_some()
                            && sign_in.device_guid.as_deref() == device
                    })
                    .or(self.sign_ins.back())
                    .cloned()
                    .unwrap_or_default()
            }
            None => SignIn::default(),
        };
        sign_in.connection_id = connection_id;
        sign_in.account = account.or(sign_in.account);
        if let Some(guid) = init.device_guid() {
            sign_in.device_guid = Some(guid.to_string());
        }
        if let Some(language) = init.language.clone().filter(|l| !l.is_empty()) {
            sign_in.language = Some(language);
        }
        self.sign_ins.push_back(sign_in);
        if self.sign_ins.len() > MAX_SIGN_INS {
            self.sign_ins.pop_front();
        }
    }
}

struct LoadedAsset {
    asset_id: String,
    /// An idle update without content arrived. The asset's next update clears
    /// this.
    stopped: bool,
    /// Its last update said that nothing plays.
    idle: bool,
    /// The player has begun to load it. An error before that is one of the
    /// previous attempt to play the same asset.
    started: bool,
    /// The player reported an error. Only a new start clears this, because an
    /// asset can play on from its buffer after a fatal error.
    failed: bool,
    /// Where and when the last update since the asset went idle left it.
    /// Cleared when it plays on from there.
    ended_at: Option<(f64, Instant)>,
}

impl LoadedAsset {
    fn new(asset_id: &str) -> Self {
        Self {
            asset_id: asset_id.to_string(),
            stopped: false,
            idle: false,
            started: false,
            failed: false,
            ended_at: None,
        }
    }

    /// Whether it is playing, so that asking for it again changes nothing.
    fn is_active(&self) -> bool {
        !self.stopped && !self.failed && self.ended_at.is_none()
    }

    /// Follow a playback update that names this asset.
    fn update(&mut self, state: &PlaybackState, now: Instant) {
        self.stopped = false;
        self.idle = state.player_state == PlayerState::Idle;
        self.started |= !self.idle;
        self.failed |= self.started && state.idle_reason == Some(IdleReason::Error);
        let position = state.current_time;
        // The echo of a sender's `Play` or `Seek` also says that it plays, but
        // stays at the same position or moves faster than the time.
        let plays_on = |(ended_at, since): (f64, Instant)| {
            let advanced = position - ended_at;
            let elapsed = now.saturating_duration_since(since).as_secs_f64();
            state.player_state == PlayerState::Playing
                && advanced > 0.0
                && advanced <= elapsed + REPORT_JITTER_SECS
        };
        self.ended_at = match self.ended_at {
            _ if self.idle => Some((position, now)),
            Some(ended_at) if !plays_on(ended_at) => Some((position, now)),
            _ => None,
        };
    }
}

/// What a sender's `InitSession` messages set.
#[derive(Clone, Default)]
struct SignIn {
    connection_id: Option<u64>,
    account: Option<Arc<Account>>,
    device_guid: Option<String>,
    language: Option<String>,
}

/// The account a sender signed in with. Every start keeps the account it began
/// with, so another sender's `InitSession` never changes its licenses.
struct Account {
    /// The token the sender supplied.
    supplied: String,
    /// The current token, after refreshes.
    token: Arc<Refreshable<String>>,
}

impl Account {
    fn new(token: &str) -> Self {
        Self {
            supplied: token.to_string(),
            token: Refreshable::new(token.to_string()),
        }
    }

    fn token(&self) -> String {
        self.token.current()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What an MPX license request needs from the load it belongs to.
#[derive(Clone)]
struct MpxLicenseContext {
    license_url: String,
    release_pid: String,
    account: Arc<Account>,
    device_guid: String,
}

/// A running DAZN session.
struct DaznSession {
    inner: Arc<SessionInner>,
    /// The most recent `InitPlayback`. It runs in its own task so that
    /// commands sent while DAZN's API is slow still take effect.
    start: tokio::sync::Mutex<Option<PlaybackStart>>,
}

struct PlaybackStart {
    asset_id: String,
    controls: Arc<tokio::sync::Mutex<Option<StartControls>>>,
    task: JoinHandle<()>,
}

/// What a sender asked for while an asset is still being resolved. The start
/// locks and takes it once the asset is resolved, and holds the lock until the
/// load is sent, so that a later command reaches the hub after the load.
#[derive(Default)]
struct StartControls {
    paused: bool,
    position: Option<f64>,
}

/// A command for the asset being started or played.
#[derive(Clone, Copy)]
enum Transport {
    Play,
    Pause,
    Seek(f64),
}

struct SessionInner {
    api: DaznApi,
    state: Mutex<DaznState>,
}

/// The account, device guid, and language a playback start uses.
struct Credentials {
    account: Option<Arc<Account>>,
    device_guid: String,
    language: String,
}

#[async_trait]
impl AppSession for DaznSession {
    async fn resolve_media(
        &self,
        _ctx: &AppContext,
        _request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        // The DAZN sender starts playback with `InitPlayback` on its own
        // namespace, never a media LOAD.
        Err(MediaResolveError::invalid_request("USE_DAZN_NAMESPACE"))
    }

    async fn on_message(
        &self,
        ctx: &AppContext,
        namespace: &str,
        data: &Value,
    ) -> MessageDisposition {
        if namespace != NS_DAZN {
            return MessageDisposition::Unhandled;
        }
        let request = match serde_json::from_value::<DaznRequest>(data.clone()) {
            Ok(request) => request,
            Err(_) => {
                let kind = data.get("type").and_then(Value::as_str).unwrap_or("?");
                // The serde error quotes the offending value, which can be a
                // token or PIN.
                tracing::debug!(kind, "ignoring unrecognised DAZN message");
                return MessageDisposition::Unhandled;
            }
        };

        let playback = ctx.playback_controller();
        match request {
            DaznRequest::InitSession(init) => self.inner.handle_init_session(ctx, init).await,
            DaznRequest::InitPlayback(init) => self.handle_init_playback(ctx, init).await,
            DaznRequest::Play => self.transport(ctx, Transport::Play).await,
            DaznRequest::Pause => self.transport(ctx, Transport::Pause).await,
            DaznRequest::Seek(position) => {
                self.transport(ctx, Transport::Seek(position)).await;
            }
            DaznRequest::KillPlayback => {
                self.unload().await;
                playback.stop().await;
            }
            DaznRequest::Disconnect => {
                self.unload().await;
                playback.stop().await;
                ctx.broadcast_custom(NS_DAZN, DaznMessage::Disconnect(None))
                    .await;
            }
            DaznRequest::SetAudioTrack(_)
            | DaznRequest::SetCaptionTrack(_)
            | DaznRequest::DiagnosticsVisibilityToggle(_) => {}
        }
        MessageDisposition::Handled
    }

    async fn resolve_license(
        &self,
        _ctx: &AppContext,
        request: LicenseRequest,
        route: LicenseRoute,
        forward: &dyn LicenseForwarder,
    ) -> LicenseResponse {
        // Proxy-mode licenses take the raw challenge unchanged.
        let mpx = {
            let state = self.inner.state();
            let mut contexts = state.mpx.iter();
            contexts
                .find(|mpx| mpx.license_url == route.upstream_url)
                .cloned()
        };
        let Some(mpx) = mpx else {
            return forward.forward(request, route).await;
        };
        match self.inner.mpx_license(&mpx, &request.body).await {
            Ok(license) => LicenseResponse::ok(license),
            Err(error) => {
                tracing::warn!(status = ?error.status(), %error, "DAZN MPX license request failed");
                LicenseResponse::error(error.status().unwrap_or(502), "license request failed")
            }
        }
    }

    async fn on_playback_update(&self, ctx: &AppContext, mut state: PlaybackState) {
        if state.media_dropped {
            // A stop also covers an asset that is about to replace this one.
            state.content_id = None;
        }
        let player_state = dazn_state(&state);
        let idle = state.player_state == PlayerState::Idle;
        let mut stopped = false;
        let failed;
        {
            let mut guard = self.inner.state();
            let loaded_id = guard.loaded.as_ref().map(|loaded| loaded.asset_id.as_str());
            if state.content_id.is_some() && state.content_id.as_deref() != loaded_id {
                // Queued before the current asset replaced this one.
                return;
            }
            if let Some(loaded) = &mut guard.loaded {
                if state.content_id.is_some() {
                    loaded.update(&state, Instant::now());
                } else if idle {
                    // A media STOP, or still the previous asset's stop; in
                    // that case the loaded asset's next update undoes this.
                    // An error is this asset's own failure, not a stop.
                    stopped = !loaded.stopped && player_state != DaznPlayerState::Error;
                    loaded.stopped = true;
                }
            }
            failed = player_state == DaznPlayerState::Error
                && guard.player_state != DaznPlayerState::Error;
            guard.player_state = player_state;
        }
        if stopped {
            // Stopping also covers the asset about to replace this one.
            cancel(self.start.lock().await.take()).await;
        }
        if failed {
            ctx.broadcast_custom(NS_DAZN, error_message(None)).await;
        }
        ctx.broadcast_custom(NS_DAZN, DaznMessage::CurrentStateChanged(player_state))
            .await;
        let time = if !idle && state.content_id.is_some() {
            CurrentTime {
                current_display_time: state.current_time.max(0.0).floor() as i64,
                end_display_time: state.duration.unwrap_or(0.0).max(0.0).round() as i64,
                time_offset: 0.0,
            }
        } else {
            CurrentTime {
                current_display_time: 0,
                end_display_time: 0,
                time_offset: 0.0,
            }
        };
        ctx.broadcast_custom(NS_DAZN, DaznMessage::CurrentTimeChanged(time))
            .await;
    }

    async fn on_stop(&self, _ctx: &AppContext) {
        self.unload().await;
    }
}

impl DaznSession {
    fn new(api: DaznApi) -> Self {
        Self {
            inner: Arc::new(SessionInner {
                api,
                state: Mutex::new(DaznState::default()),
            }),
            start: tokio::sync::Mutex::new(None),
        }
    }

    async fn handle_init_playback(&self, ctx: &AppContext, mut init: InitPlayback) {
        // Playback updates carry the trimmed content id.
        init.asset_id = init.asset_id.trim().to_string();
        // DAZN's receiver ignores repeated InitPlayback for the current asset.
        let mut start = self.start.lock().await;
        if start
            .as_ref()
            .is_some_and(|start| !start.task.is_finished() && start.asset_id == init.asset_id)
        {
            return;
        }
        cancel(start.take()).await;
        if self.inner.is_active(&init.asset_id) {
            return;
        }
        let asset_id = init.asset_id.clone();
        let controls = Arc::new(tokio::sync::Mutex::new(Some(StartControls::default())));
        // Read before a later InitSession can change the account.
        let credentials = self.inner.credentials(ctx);
        let inner = self.inner.clone();
        let ctx = ctx.clone();
        let start_controls = controls.clone();
        let task = tokio::spawn(async move {
            inner.play(&ctx, &init, credentials, &start_controls).await;
        });
        *start = Some(PlaybackStart {
            asset_id,
            controls,
            task,
        });
    }

    /// Apply a command to the asset being started, and pass it to the player if
    /// the player has an asset. After an asset ended, failed or was stopped, not
    /// every player can play it again, and the hub would report a state that no
    /// player is in. The sender starts it with `InitPlayback` instead.
    async fn transport(&self, ctx: &AppContext, command: Transport) {
        let command = match command {
            Transport::Seek(position) => Transport::Seek(position.max(MIN_SEEK_SECS)),
            other => other,
        };
        let start = self.start.lock().await;
        if let Some(start) = start.as_ref().filter(|start| !start.task.is_finished()) {
            if let Some(controls) = start.controls.lock().await.as_mut() {
                match command {
                    Transport::Play => controls.paused = false,
                    Transport::Pause => controls.paused = true,
                    // Not meant for the asset that still plays.
                    Transport::Seek(position) => {
                        controls.position = Some(position);
                        return;
                    }
                }
            }
        }
        let has_target = {
            let state = self.inner.state();
            let loaded = state.loaded.as_ref();
            loaded.is_some_and(|loaded| !loaded.stopped && !loaded.idle)
        };
        if !has_target {
            return;
        }
        let playback = ctx.playback_controller();
        match command {
            Transport::Play => playback.play().await,
            Transport::Pause => playback.pause().await,
            Transport::Seek(position) => playback.seek(position).await,
        }
    }

    /// Forget the current asset and any playback still being started.
    async fn unload(&self) {
        cancel(self.start.lock().await.take()).await;
        let mut state = self.inner.state();
        state.loaded = None;
        state.mpx.clear();
    }
}

/// Abort a playback start and wait until it can no longer reach the player.
async fn cancel(start: Option<PlaybackStart>) {
    if let Some(start) = start {
        start.task.abort();
        let _ = start.task.await;
    }
}

impl SessionInner {
    fn state(&self) -> MutexGuard<'_, DaznState> {
        lock(&self.state)
    }

    fn credentials(&self, ctx: &AppContext) -> Credentials {
        let state = self.state();
        let sign_in = state
            .sign_ins
            .iter()
            .find(|sign_in| sign_in.connection_id == ctx.connection_id())
            .or_else(|| state.sign_ins.back())
            .cloned()
            .unwrap_or_default();
        // Another sender may have signed in after one that brought no token.
        let latest_account = || {
            let mut sign_ins = state.sign_ins.iter().rev();
            sign_ins.find_map(|sign_in| sign_in.account.clone())
        };
        Credentials {
            account: sign_in.account.or_else(latest_account),
            device_guid: sign_in
                .device_guid
                .unwrap_or_else(|| ctx.receiver.device_id.clone()),
            language: sign_in.language.unwrap_or_else(|| "en".to_string()),
        }
    }

    fn is_active(&self, asset_id: &str) -> bool {
        self.state()
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.is_active() && loaded.asset_id == asset_id)
    }

    async fn handle_init_session(&self, ctx: &AppContext, init: InitSession) {
        let player_state = {
            let mut state = self.state();
            state.sign_in(ctx.connection_id(), &init);
            // A finished or failed asset is over for a sender that signs in.
            if matches!(
                state.player_state,
                DaznPlayerState::Ended | DaznPlayerState::Error
            ) {
                state.player_state = DaznPlayerState::Void;
            }
            state.player_state
        };
        tracing::info!("DAZN session initialised");
        ctx.broadcast_custom(NS_DAZN, DaznMessage::SessionInitialized(None))
            .await;
        // A sender can join while an asset plays.
        ctx.broadcast_custom(NS_DAZN, DaznMessage::CurrentStateChanged(player_state))
            .await;
    }

    /// Resolve an asset and hand it to the player, or report the failure.
    async fn play(
        self: &Arc<Self>,
        ctx: &AppContext,
        init: &InitPlayback,
        credentials: Credentials,
        controls: &tokio::sync::Mutex<Option<StartControls>>,
    ) {
        match self.start_playback(ctx, init, credentials).await {
            Ok((mut media, mpx)) => {
                let package = media
                    .streams
                    .first()
                    .and_then(|stream| stream.source.as_url())
                    .and_then(cdn_package)
                    .unwrap_or_default()
                    .to_string();
                tracing::info!(stream_type = ?media.stream_type, %package, "DAZN playback resolved");
                let mut controls = controls.lock().await;
                if let Some(StartControls { paused, position }) = controls.take() {
                    media.autoplay = !paused;
                    media.start_time = position.unwrap_or(media.start_time);
                }
                ctx.playback_controller().load(media).await;
                // No await from here on: a cancelled start has either loaded
                // the asset and recorded it, or done neither.
                let mut state = self.state();
                state.loaded = Some(LoadedAsset::new(&init.asset_id));
                state.mpx = mpx;
                // An error of this asset is a new one.
                if state.player_state == DaznPlayerState::Error {
                    state.player_state = DaznPlayerState::Void;
                }
            }
            Err(error) => {
                tracing::warn!(status = ?error.status(), %error, "DAZN playback failed");
                // The previous asset, if any, is still playing.
                let player_state = {
                    let mut state = self.state();
                    if !state.loaded.as_ref().is_some_and(LoadedAsset::is_active) {
                        state.player_state = DaznPlayerState::Error;
                    }
                    state.player_state
                };
                ctx.broadcast_custom(NS_DAZN, error_message(error.status()))
                    .await;
                ctx.broadcast_custom(NS_DAZN, DaznMessage::CurrentStateChanged(player_state))
                    .await;
            }
        }
    }

    async fn start_playback(
        self: &Arc<Self>,
        ctx: &AppContext,
        init: &InitPlayback,
        credentials: Credentials,
    ) -> Result<(PlaybackMedia, Vec<MpxLicenseContext>), DaznError> {
        let Credentials {
            account,
            device_guid,
            language,
        } = credentials;
        let account = account.ok_or(DaznError::Status(401))?;
        let mut token = account.token();

        if token_expires_within(&token, TOKEN_REFRESH_MARGIN_SECS) {
            // The token may still be accepted; the Playback API decides.
            let stale = token.clone();
            let fetch = self.fetch_token(&device_guid);
            account
                .token
                .refresh_early(move |token| *token == stale, fetch)
                .await;
            token = account.token();
        }

        let quality = quality_params(
            &ctx.receiver.capabilities,
            StreamQuality::from_snapshot(&ctx.settings.snapshot()),
        );
        tracing::info!(
            capabilities = %quality.capabilities,
            drm_sec_lvl = quality.drm_security_level.unwrap_or("-"),
            "requesting DAZN playback"
        );
        let audio_language = init
            .audio_track
            .as_ref()
            .and_then(|track| track.language.as_deref())
            .filter(|language| !language.is_empty());
        let request = PlaybackRequest {
            token: &token,
            device_guid: &device_guid,
            asset_id: &init.asset_id,
            language: &language,
            audio_language,
            youth_protection_pin: init.youth_protection_pin.as_deref(),
            quality: &quality,
        };
        let response = match self.api.playback(&request).await {
            Err(error) => {
                let fresh = self
                    .replace_rejected(error, &account, &token, &device_guid)
                    .await?;
                let request = PlaybackRequest {
                    token: &fresh,
                    ..request
                };
                self.api.playback(&request).await?
            }
            Ok(response) => response,
        };

        let (media, mpx) = build_media(&ctx.session_id, init, response)?;
        let mpx = mpx
            .into_iter()
            .map(|(license_url, release_pid)| MpxLicenseContext {
                license_url,
                release_pid,
                account: account.clone(),
                device_guid: device_guid.clone(),
            })
            .collect();
        Ok((media, mpx))
    }

    /// Acquire an MPX license, refreshing the token once if it is rejected.
    async fn mpx_license(
        self: &Arc<Self>,
        mpx: &MpxLicenseContext,
        challenge: &[u8],
    ) -> Result<Vec<u8>, DaznError> {
        let request = |token| {
            self.api
                .mpx_widevine_license(&mpx.license_url, token, &mpx.release_pid, challenge)
        };
        let token = mpx.account.token();
        match request(&token).await {
            Err(error) => {
                let fresh = self
                    .replace_rejected(error, &mpx.account, &token, &mpx.device_guid)
                    .await?;
                request(&fresh).await
            }
            license => license,
        }
    }

    /// A fresh token for repeating a request that failed with `error`. DAZN
    /// repeats a request once after a 401 or 403; any other error is returned.
    async fn replace_rejected(
        &self,
        error: DaznError,
        account: &Account,
        rejected: &str,
        device_guid: &str,
    ) -> Result<String, DaznError> {
        if !error.is_auth() {
            return Err(error);
        }
        self.refresh(account, rejected, device_guid)
            .await
            .ok_or(error)
    }

    /// Replace the account's token, unless it already differs from the `stale`
    /// one. Returns the current token, or `None` if it could not be refreshed.
    async fn refresh(&self, account: &Account, stale: &str, device_guid: &str) -> Option<String> {
        let stale = stale.to_string();
        let fetch = self.fetch_token(device_guid);
        let refreshed = account
            .token
            .refresh(move |token| *token == stale, fetch)
            .await;
        refreshed.then(|| account.token())
    }

    fn fetch_token(
        &self,
        device_guid: &str,
    ) -> impl FnOnce(String) -> BoxFuture<Option<String>> + Send + 'static {
        let (api, device_guid) = (self.api.clone(), device_guid.to_string());
        move |token| {
            Box::pin(async move {
                api.refresh_token(&token, &device_guid)
                    .await
                    .inspect_err(|error| {
                        tracing::warn!(status = ?error.status(), %error, "DAZN token refresh failed");
                    })
                    .ok()
            })
        }
    }
}

/// Build the media with one stream per CDN, and the MPX `(license_url,
/// release_pid)` pairs of the streams that use the legacy license flow.
fn build_media(
    session_id: &str,
    init: &InitPlayback,
    response: PlaybackResponse,
) -> Result<(PlaybackMedia, Vec<(String, String)>), DaznError> {
    let legacy = response
        .license
        .as_ref()
        .and_then(|license| license.mode.as_deref())
        == Some("mpx");
    let mut streams = Vec::new();
    let mut mpx: Vec<(String, String)> = Vec::new();
    let mut unusable = DaznError::MissingField("ManifestUrl");
    for (detail, manifest_url) in ordered_details(&response) {
        let license_url = detail.la_url.as_deref().filter(|url| !url.is_empty());
        if let Some(license_url) = license_url.filter(|_| legacy) {
            let Some(pid) = detail.release_pid.clone().filter(|pid| !pid.is_empty()) else {
                unusable = DaznError::MissingField("ReleasePid");
                continue;
            };
            match mpx.iter().find(|(url, _)| url == license_url) {
                // The license request names only the URL.
                Some((_, known)) if *known != pid => continue,
                Some(_) => {}
                None => mpx.push((license_url.to_string(), pid)),
            }
        }
        streams.push(build_stream(detail, manifest_url, license_url));
    }
    if streams.is_empty() {
        return Err(unusable);
    }

    let live = response.asset.is_live || response.asset.is_linear;
    let mut media = PlaybackMedia::new(
        session_id,
        streams,
        if live {
            StreamType::Live
        } else {
            StreamType::Buffered
        },
    );
    media.content_id = Some(init.asset_id.clone());
    media.title = response.asset.title.clone();
    media.start_time = match &init.resume_position {
        Some(ResumePosition::Seconds(seconds)) if !live && *seconds >= 0.5 => *seconds,
        _ => 0.0,
    };
    Ok((media, mpx))
}

fn build_stream(
    detail: &PlaybackDetail,
    manifest_url: &str,
    license_url: Option<&str>,
) -> PlaybackStream {
    // DAZN's player appends the CDN token to the manifest and every segment
    // request; the CDN rejects untokenised segments with 401.
    let stream = match cdn_token_query(detail) {
        Some(query) => {
            PlaybackStream::url(with_missing_query(manifest_url, &query), DASH_CONTENT_TYPE)
                .with_segment_query(query)
        }
        None => PlaybackStream::url(manifest_url, DASH_CONTENT_TYPE),
    };
    // Some CDN tokens only authorize the User-Agent that called the Playback
    // API, so the manifest and segment requests must present the same one.
    let stream = stream.with_request_header("User-Agent", api::USER_AGENT);
    match license_url {
        Some(url) => stream.with_drm(DrmInfo::new(DrmSystem::Widevine, url)),
        None => stream,
    }
}

/// The playback details that have a manifest URL, in DAZN's CDN precedence
/// order. CDNs that it does not rank come last.
fn ordered_details(response: &PlaybackResponse) -> Vec<(&PlaybackDetail, &str)> {
    let ranking = response
        .playback_precision
        .as_ref()
        .map_or(&[][..], |precision| &precision.cdns);
    let rank = |detail: &PlaybackDetail| {
        let ranked = |cdn: &String| detail.cdn_name.as_ref() == Some(cdn);
        ranking.iter().position(ranked).unwrap_or(ranking.len())
    };
    let mut details: Vec<_> = response
        .playback_details
        .iter()
        .filter_map(|detail| Some((detail, detail.manifest_url.as_deref()?)))
        .filter(|(_, url)| !url.is_empty())
        .collect();
    details.sort_by_key(|(detail, _)| rank(detail));
    details
}

/// The CDN token as an encoded `name=value` query pair.
fn cdn_token_query(detail: &PlaybackDetail) -> Option<String> {
    let token = detail.cdn_token.as_ref()?;
    let name = token.name.as_deref().filter(|name| !name.is_empty())?;
    let value = token.value.as_deref().filter(|value| !value.is_empty())?;
    Some(format!(
        "{}={}",
        utf8_percent_encode(name, QUERY_ESCAPES),
        utf8_percent_encode(value, QUERY_ESCAPES)
    ))
}

fn dazn_state(state: &PlaybackState) -> DaznPlayerState {
    match (state.player_state, state.idle_reason) {
        (PlayerState::Playing, _) => DaznPlayerState::Playing,
        (PlayerState::Paused, _) => DaznPlayerState::Paused,
        (PlayerState::Buffering, _) => DaznPlayerState::Buffering,
        (PlayerState::Idle, Some(IdleReason::Finished)) => DaznPlayerState::Ended,
        (PlayerState::Idle, Some(IdleReason::Error)) => DaznPlayerState::Error,
        (PlayerState::Idle, _) => DaznPlayerState::Void,
    }
}

/// A playback failure, with the HTTP status if a DAZN request caused it.
fn error_message(status: Option<u16>) -> DaznMessage {
    DaznMessage::ErrorOccurred(DaznErrorPayload {
        app_error_category: ERROR_CATEGORY_PLAYBACK,
        app_error_code: ERROR_CODE_PLAYBACK_GENERIC,
        category: ERROR_CATEGORY_PLAYBACK,
        status: status.unwrap_or(0),
    })
}

/// The CDN package directory of a manifest URL (e.g. `hevc-hdr-tv`, `tv25f`),
/// which names the quality ladder DAZN chose. Anything longer, or not made of short
/// lowercase words, may be a token and must not be logged.
fn cdn_package(url: &str) -> Option<&str> {
    let path = url.split('?').next()?;
    let package = path.rsplit('/').nth(1)?;
    let is_word = |word: &str| {
        word.len() <= MAX_PACKAGE_WORD_LEN
            && word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    };
    (package.len() <= MAX_PACKAGE_NAME_LEN && package.split('-').all(is_word)).then_some(package)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use vibecast_sdk::{
        AppSettingsReader, DrmCapability, HeaderMap, PlaybackController, ReceiverContext,
        Resolution, SenderChannel, SettingValue, StreamSource,
    };
    use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::api::{test_jwt, DaznApiConfig};

    use super::*;

    #[derive(Default, Clone)]
    struct RecordingSender {
        messages: Arc<Mutex<Vec<(String, Value)>>>,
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

    #[derive(Debug, PartialEq)]
    enum Command {
        Load(Box<PlaybackMedia>),
        Play,
        Pause,
        Seek(f64),
        Stop,
    }

    #[derive(Default, Clone)]
    struct RecordingPlayback {
        commands: Arc<Mutex<Vec<Command>>>,
    }

    #[async_trait]
    impl PlaybackController for RecordingPlayback {
        async fn load(&self, media: PlaybackMedia) {
            self.commands
                .lock()
                .unwrap()
                .push(Command::Load(Box::new(media)));
        }
        async fn play(&self) {
            self.commands.lock().unwrap().push(Command::Play);
        }
        async fn pause(&self) {
            self.commands.lock().unwrap().push(Command::Pause);
        }
        async fn seek(&self, position: f64) {
            self.commands.lock().unwrap().push(Command::Seek(position));
        }
        async fn stop(&self) {
            self.commands.lock().unwrap().push(Command::Stop);
        }
    }

    struct Harness {
        ctx: AppContext,
        sender: RecordingSender,
        playback: RecordingPlayback,
    }

    impl Harness {
        fn new(capabilities: PlayerCapabilities) -> Self {
            let sender = RecordingSender::default();
            let playback = RecordingPlayback::default();
            let mut receiver = ReceiverContext::new(
                "Living Room",
                "Chromecast",
                "receiver-device-id",
                PathBuf::from("/tmp/vibecast-tests/apps/dazn"),
            );
            receiver.capabilities = capabilities;
            let ctx = AppContext::new(
                "sess-1",
                "pid-1",
                APP_IDS[0],
                reqwest::Client::new(),
                receiver,
                Arc::new(sender.clone()),
            )
            .with_playback_controller(Arc::new(playback.clone()));
            Self {
                ctx,
                sender,
                playback,
            }
        }

        fn messages(&self) -> Vec<Value> {
            self.sender
                .messages
                .lock()
                .unwrap()
                .iter()
                .map(|(_, data)| data.clone())
                .collect()
        }

        fn loaded(&self) -> Vec<PlaybackMedia> {
            self.playback
                .commands
                .lock()
                .unwrap()
                .iter()
                .filter_map(|command| match command {
                    Command::Load(media) => Some((**media).clone()),
                    _ => None,
                })
                .collect()
        }
    }

    fn session(server: &MockServer) -> DaznSession {
        let config = DaznApiConfig {
            playback_url: format!("{}/v5/Playback", server.uri()),
            refresh_url: format!("{}/v5/RefreshAccessToken", server.uri()),
        };
        DaznSession::new(DaznApi::with_config(reqwest::Client::new(), config))
    }

    fn session_token(session: &DaznSession) -> String {
        let state = session.inner.state();
        let sign_in = state.sign_ins.back().unwrap();
        sign_in.account.as_ref().unwrap().token()
    }

    /// Send one message, waiting for a playback start to finish.
    async fn send(session: &DaznSession, harness: &Harness, message: Value) {
        session.on_message(&harness.ctx, NS_DAZN, &message).await;
        settle(session).await;
    }

    fn count_errors(harness: &Harness) -> usize {
        let messages = harness.messages();
        let errors = messages.iter().filter(|m| m["type"] == "ErrorOccured");
        errors.count()
    }

    /// Wait for a playback start in progress.
    async fn settle(session: &DaznSession) {
        let start = session.start.lock().await;
        while start
            .as_ref()
            .is_some_and(|start| !start.task.is_finished())
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    fn update(
        content_id: Option<&str>,
        player_state: PlayerState,
        idle_reason: Option<IdleReason>,
    ) -> PlaybackState {
        PlaybackState {
            content_id: content_id.map(str::to_string),
            player_state,
            current_time: 12.7,
            duration: Some(5400.2),
            idle_reason,
            playback_rate: 1.0,
            media_dropped: false,
        }
    }

    /// The hub's update after a media STOP or a failed load.
    fn dropped(content_id: &str, reason: IdleReason) -> PlaybackState {
        PlaybackState {
            media_dropped: true,
            ..update(Some(content_id), PlayerState::Idle, Some(reason))
        }
    }

    async fn mount_playback(server: &MockServer, asset_id: &str, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .and(query_param("AssetId", asset_id))
            .respond_with(response)
            .mount(server)
            .await;
    }

    fn playable() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(playback_body(false, "proxy"))
    }

    fn fresh_token(marker: &str) -> String {
        test_jwt(&json!({ "exp": 4_102_444_800_u64, "marker": marker, "mpx": "mpx-token" }))
    }

    fn uhd_player() -> PlayerCapabilities {
        PlayerCapabilities {
            drm: vec![DrmCapability::new(
                DrmSystem::Widevine,
                Some(DrmSecurityLevel::L1),
            )],
            video_codecs: vec!["h264".into(), "hevc".into()],
            audio_codecs: vec!["aac".into(), "ac3".into(), "eac3".into()],
            max_resolution: Resolution::new(3840, 2160),
            hdr_formats: vec!["hdr10".into(), "hlg".into()],
            ..PlayerCapabilities::default()
        }
    }

    /// Like the bundled browser player, it reports no DRM security level.
    fn browser_player() -> PlayerCapabilities {
        PlayerCapabilities {
            drm: vec![DrmCapability::new(DrmSystem::Widevine, None)],
            video_codecs: vec!["h264".into()],
            audio_codecs: vec!["aac".into(), "opus".into()],
            max_resolution: Resolution::hd_1080(),
            ..PlayerCapabilities::default()
        }
    }

    fn init_session(token: &str) -> Value {
        json!({
            "type": "InitSession",
            "data": {
                "token": { "source": token },
                "device": { "guid": "device-guid-1", "type": "phone" },
                "platform": "android",
                "language": "de",
                "devMode": { "isDevModeEnabled": false }
            }
        })
    }

    fn init_playback(asset_id: &str, resume: Value) -> Value {
        json!({
            "type": "InitPlayback",
            "data": { "assetId": asset_id, "eventId": "evt", "resumePosition": resume }
        })
    }

    /// A CDN JWT as DAZN issues them in `CdnToken.Value`.
    fn cdn_token() -> String {
        test_jwt(&json!({ "co": true }))
    }

    fn playback_body(live: bool, license_mode: &str) -> Value {
        json!({
            "Asset": { "Id": "asset-1", "Title": "Match", "IsLive": live, "IsLinear": false },
            "PlaybackPrecision": { "Cdns": ["cdn-b", "cdn-a"] },
            "PlaybackDetails": [
                {
                    "CdnName": "cdn-a",
                    "ManifestUrl": "https://a.example/stream.mpd",
                    "LaUrl": "https://lic.example/a",
                    "CdnToken": { "Name": "dazn-token", "Value": "st=1~exp=2~acl=%2F*~hmac=ab" }
                },
                {
                    "CdnName": "cdn-b",
                    "ManifestUrl": "https://b.example/stream.mpd?x=1",
                    "LaUrl": "https://lic.example/wv?releasePid=rp",
                    "ReleasePid": "rp",
                    "CdnToken": { "Name": "dazn-token", "Value": cdn_token() }
                }
            ],
            "License": { "Mode": license_mode }
        })
    }

    #[test]
    fn manifest_declares_namespace_and_quality_setting() {
        let manifest = Dazn::new().manifest();
        assert_eq!(manifest.app_key, "dazn");
        assert_eq!(manifest.app_ids, &["E1DE188D"]);
        assert_eq!(manifest.namespaces, &[NS_DAZN]);
        assert!(manifest
            .settings
            .settings()
            .iter()
            .any(|setting| setting.key() == "stream_quality"));
    }

    #[test]
    fn quality_follows_uhd_player_capabilities() {
        let params = quality_params(&uhd_player(), StreamQuality::Auto);
        assert_eq!(params.capabilities, "4k,dd,ddp,hdr,hevc,mta");
        assert_eq!(params.drm_security_level, None);
    }

    #[test]
    fn quality_is_limited_without_hardware_drm() {
        let params = quality_params(&browser_player(), StreamQuality::Auto);
        assert_eq!(params.capabilities, "mta");
        assert_eq!(params.drm_security_level, None);
    }

    #[test]
    fn uhd_requires_hardware_drm() {
        let mut caps = uhd_player();
        caps.drm = vec![DrmCapability::new(
            DrmSystem::Widevine,
            Some(DrmSecurityLevel::L3),
        )];
        let params = quality_params(&caps, StreamQuality::Auto);
        assert_eq!(params.capabilities, "dd,ddp,hdr,hevc,mta");
        assert_eq!(params.drm_security_level, Some("low"));
    }

    #[test]
    fn highest_setting_overrides_player_capabilities() {
        let params = quality_params(&browser_player(), StreamQuality::Highest);
        assert_eq!(params.capabilities, "4k,dd,ddp,hdr,hevc,mta");
        assert_eq!(params.drm_security_level, None);
    }

    #[test]
    fn parses_sender_messages() {
        let init: DaznRequest = serde_json::from_value(init_session("tok")).unwrap();
        let DaznRequest::InitSession(init) = init else {
            panic!("expected InitSession");
        };
        assert_eq!(init.token(), Some("tok"));
        assert_eq!(init.device_guid(), Some("device-guid-1"));
        let legacy = json!({"device": {"type": "phone"}, "marcoPolo": {"guid": "legacy"}});
        let legacy: InitSession = serde_json::from_value(legacy).unwrap();
        assert_eq!(legacy.device_guid(), Some("legacy"));

        let playback: DaznRequest =
            serde_json::from_value(init_playback("a1", json!("JOIN_LIVE"))).unwrap();
        let DaznRequest::InitPlayback(playback) = playback else {
            panic!("expected InitPlayback");
        };
        assert_eq!(
            playback.resume_position,
            Some(ResumePosition::Named("JOIN_LIVE".into()))
        );

        let seek: DaznRequest =
            serde_json::from_value(json!({"type": "Seek", "data": 42.5})).unwrap();
        assert!(matches!(seek, DaznRequest::Seek(position) if position == 42.5));
        for kind in ["Play", "Pause", "KillPlayback", "Disconnect"] {
            let message = json!({ "type": kind, "data": null });
            assert!(
                serde_json::from_value::<DaznRequest>(message).is_ok(),
                "{kind}"
            );
        }
        let track = json!({"type": "SetAudioTrack", "data": {"id": "1", "language": "en"}});
        assert!(serde_json::from_value::<DaznRequest>(track).is_ok());
    }

    #[test]
    fn serialises_receiver_messages() {
        assert_eq!(
            serde_json::to_value(DaznMessage::CurrentStateChanged(DaznPlayerState::Playing))
                .unwrap(),
            json!({"type": "CurrentStateChanged", "data": "PLAYING"})
        );
        assert_eq!(
            serde_json::to_value(DaznMessage::SessionInitialized(None)).unwrap(),
            json!({"type": "SessionInitialized", "data": null})
        );
        assert_eq!(
            serde_json::to_value(DaznMessage::CurrentTimeChanged(CurrentTime {
                current_display_time: 12,
                end_display_time: 90,
                time_offset: 0.0,
            }))
            .unwrap(),
            json!({
                "type": "CurrentTimeChanged",
                "data": {"currentDisplayTime": 12, "endDisplayTime": 90, "timeOffset": 0.0}
            })
        );
        let error = serde_json::to_value(error_message(Some(403))).unwrap();
        assert_eq!(error["type"], "ErrorOccured");
        assert_eq!(error["data"]["status"], 403);
    }

    #[tokio::test]
    async fn init_session_then_playback_loads_preferred_cdn_with_widevine() {
        let server = MockServer::start().await;
        let token = fresh_token("a");
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .and(header("authorization", format!("Bearer {token}").as_str()))
            .and(header("x-dazn-device", "device-guid-1"))
            .and(query_param("AssetId", "asset-1"))
            .and(query_param("Capabilities", "4k,dd,ddp,hdr,hevc,mta"))
            .and(query_param("DrmType", "WIDEVINE"))
            .and(query_param("Model", "Google TV Streamer"))
            .and(query_param("Platform", "chromecast"))
            // An Android user agent gets DAZN's 720p mobile ladder.
            .and(wiremock::matchers::header_regex(
                "user-agent",
                "^[^(]*\\(X11; Linux[^)]*\\).*CrKey/",
            ))
            .and(query_param("Format", "MPEG-DASH"))
            .and(query_param("LanguageCode", "de"))
            .and(query_param_is_missing("drmSecLvl"))
            .respond_with(ResponseTemplate::new(200).set_body_json(playback_body(false, "proxy")))
            .expect(1)
            .mount(&server)
            .await;

        let session = session(&server);
        let harness = Harness::new(uhd_player());
        assert_eq!(
            session
                .on_message(&harness.ctx, NS_DAZN, &init_session(&token))
                .await,
            MessageDisposition::Handled
        );
        send(&session, &harness, init_playback("asset-1", json!(120.0))).await;

        let messages = harness.messages();
        assert_eq!(messages[0]["type"], "SessionInitialized");
        assert_eq!(
            messages[1],
            json!({"type": "CurrentStateChanged", "data": "VOID"})
        );

        let loaded = harness.loaded();
        assert_eq!(loaded.len(), 1);
        let media = &loaded[0];
        assert_eq!(media.stream_type, StreamType::Buffered);
        assert_eq!(media.start_time, 120.0);
        assert_eq!(media.title.as_deref(), Some("Match"));
        let stream = &media.streams[0];
        let token_query = format!("dazn-token={}", cdn_token());
        assert_eq!(
            stream.source,
            StreamSource::Url(format!("https://b.example/stream.mpd?x=1&{token_query}"))
        );
        assert_eq!(stream.content_type, DASH_CONTENT_TYPE);
        assert_eq!(stream.segment_query.as_deref(), Some(token_query.as_str()));
        assert_eq!(
            stream.request_headers.get("User-Agent").map(String::as_str),
            Some(api::USER_AGENT)
        );
        let drm = stream.drm.as_ref().unwrap();
        assert_eq!(drm.system, DrmSystem::Widevine);
        assert_eq!(drm.license_url, "https://lic.example/wv?releasePid=rp");

        // A repeated InitPlayback for the same asset is ignored.
        send(&session, &harness, init_playback("asset-1", json!(0))).await;
        assert_eq!(harness.loaded().len(), 1);
    }

    fn detail(cdn: &str, token: &str) -> Value {
        json!({
            "CdnName": cdn,
            "ManifestUrl": format!("https://{cdn}.example/stream.mpd"),
            "LaUrl": "https://lic.example/a",
            "CdnToken": { "Name": "dazn-token", "Value": token }
        })
    }

    #[test]
    fn follows_dazn_cdn_precedence_regardless_of_token_type() {
        let response: PlaybackResponse = serde_json::from_value(json!({
            "PlaybackPrecision": { "Cdns": ["dct-ak-live", "dcs-fs-live", "dct-ac-live"] },
            "PlaybackDetails": [
                detail("dct-ac-live", &test_jwt(&json!({ "headers": [] }))),
                detail("dcs-fs-live", &test_jwt(&json!({ "co": true }))),
                detail("dct-ak-live", "st=1~exp=2~acl=%2F*~hmac=ab"),
            ]
        }))
        .unwrap();
        let (chosen, _) = ordered_details(&response)[0];
        assert_eq!(chosen.cdn_name.as_deref(), Some("dct-ak-live"));
    }

    #[test]
    fn cdn_tokens_are_percent_encoded() {
        let response: PlaybackResponse = serde_json::from_value(json!({
            "PlaybackDetails": [detail("dct-ak-live", "st=1~acl=/*~hmac=ab")]
        }))
        .unwrap();
        assert_eq!(
            cdn_token_query(&response.playback_details[0]).as_deref(),
            Some("dazn-token=st%3D1~acl%3D%2F%2A~hmac%3Dab")
        );
    }

    #[tokio::test]
    async fn live_assets_ignore_the_resume_position() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .and(query_param_is_missing("drmSecLvl"))
            .and(query_param("Capabilities", "mta"))
            .respond_with(ResponseTemplate::new(200).set_body_json(playback_body(true, "proxy")))
            .mount(&server)
            .await;

        let session = session(&server);
        let harness = Harness::new(browser_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("live-1", json!(3000))).await;

        let media = &harness.loaded()[0];
        assert_eq!(media.stream_type, StreamType::Live);
        assert_eq!(media.start_time, 0.0);
    }

    #[tokio::test]
    async fn rejected_token_is_refreshed_and_playback_retried_once() {
        let server = MockServer::start().await;
        let stale = fresh_token("stale");
        let fresh = fresh_token("fresh");
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .and(header("authorization", format!("Bearer {stale}").as_str()))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "odata.error": {"code": 10000, "message": {"value": "expired"}}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v5/RefreshAccessToken"))
            .and(header("authorization", format!("Bearer {stale}").as_str()))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"AuthToken": {"Token": fresh}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .and(header("authorization", format!("Bearer {fresh}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(playback_body(false, "proxy")))
            .expect(1)
            .mount(&server)
            .await;

        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&stale)).await;
        send(&session, &harness, init_playback("asset-1", json!(0))).await;

        assert_eq!(harness.loaded().len(), 1);
        assert_eq!(session_token(&session), fresh);
    }

    #[tokio::test]
    async fn expiring_token_is_refreshed_before_playback() {
        let server = MockServer::start().await;
        let expiring = test_jwt(&json!({"exp": 1}));
        let fresh = fresh_token("fresh");
        Mock::given(method("POST"))
            .and(path("/v5/RefreshAccessToken"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"AuthToken": {"Token": fresh}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .and(header("authorization", format!("Bearer {fresh}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(playback_body(false, "proxy")))
            .expect(1)
            .mount(&server)
            .await;

        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&expiring)).await;
        send(&session, &harness, init_playback("asset-1", json!(0))).await;
        assert_eq!(harness.loaded().len(), 1);
    }

    #[tokio::test]
    async fn playback_failure_is_reported_to_the_sender() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v5/RefreshAccessToken"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;

        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("asset-1", json!(0))).await;

        assert!(harness.loaded().is_empty());
        let messages = harness.messages();
        let error = messages
            .iter()
            .find(|message| message["type"] == "ErrorOccured")
            .expect("error reported");
        assert_eq!(error["data"]["status"], 403);
        assert_eq!(
            messages.last().unwrap(),
            &json!({"type": "CurrentStateChanged", "data": "ERROR"})
        );
    }

    #[tokio::test]
    async fn playback_without_session_requires_auth() {
        let server = MockServer::start().await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_playback("asset-1", json!(0))).await;
        assert!(harness.loaded().is_empty());
        assert!(harness
            .messages()
            .iter()
            .any(|message| message["type"] == "ErrorOccured" && message["data"]["status"] == 401));
    }

    #[tokio::test]
    async fn transport_messages_drive_the_playback_controller() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        harness.playback.commands.lock().unwrap().clear();
        for message in [
            json!({"type": "Play", "data": null}),
            json!({"type": "Pause", "data": null}),
            json!({"type": "Seek", "data": 30}),
            json!({"type": "KillPlayback", "data": null}),
        ] {
            assert_eq!(
                session.on_message(&harness.ctx, NS_DAZN, &message).await,
                MessageDisposition::Handled
            );
        }
        assert_eq!(
            *harness.playback.commands.lock().unwrap(),
            vec![
                Command::Play,
                Command::Pause,
                Command::Seek(30.0),
                Command::Stop
            ]
        );
        assert_eq!(
            session
                .on_message(&harness.ctx, "urn:x-cast:other", &json!({}))
                .await,
            MessageDisposition::Unhandled
        );
    }

    #[tokio::test]
    async fn playback_updates_are_mirrored_to_the_sender() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        harness.sender.messages.lock().unwrap().clear();

        for state in [
            update(Some("a"), PlayerState::Playing, None),
            update(Some("a"), PlayerState::Idle, Some(IdleReason::Finished)),
        ] {
            session.on_playback_update(&harness.ctx, state).await;
        }
        assert_eq!(
            harness.messages(),
            vec![
                json!({"type": "CurrentStateChanged", "data": "PLAYING"}),
                json!({
                    "type": "CurrentTimeChanged",
                    "data": {"currentDisplayTime": 12, "endDisplayTime": 5400, "timeOffset": 0.0}
                }),
                json!({"type": "CurrentStateChanged", "data": "ENDED"}),
                json!({
                    "type": "CurrentTimeChanged",
                    "data": {"currentDisplayTime": 0, "endDisplayTime": 0, "timeOffset": 0.0}
                }),
            ]
        );

        // A finished asset can be played again.
        send(&session, &harness, init_playback("a", json!(0))).await;
        assert_eq!(harness.loaded().len(), 2);
    }

    /// The updates the hub sends for a previous asset can arrive after the
    /// next one was loaded.
    #[tokio::test]
    async fn late_updates_from_a_previous_asset_do_not_affect_the_current_one() {
        for late in [
            update(Some("a"), PlayerState::Idle, Some(IdleReason::Finished)),
            dropped("a", IdleReason::Cancelled),
        ] {
            let server = MockServer::start().await;
            mount_playback(&server, "a", playable()).await;
            mount_playback(&server, "b", playable()).await;
            let session = session(&server);
            let harness = Harness::new(uhd_player());
            send(&session, &harness, init_session(&fresh_token("a"))).await;
            send(&session, &harness, init_playback("a", json!(0))).await;
            send(&session, &harness, init_playback("b", json!(0))).await;

            session.on_playback_update(&harness.ctx, late).await;
            session
                .on_playback_update(&harness.ctx, update(Some("b"), PlayerState::Playing, None))
                .await;
            assert!(!harness
                .messages()
                .contains(&json!({"type": "CurrentStateChanged", "data": "ENDED"})));
            assert_eq!(
                harness.messages().last().unwrap()["data"]["currentDisplayTime"],
                12
            );
            send(&session, &harness, init_playback("b", json!(0))).await;
            assert_eq!(harness.loaded().len(), 2);
        }
    }

    /// After a failure or the end, a player can still report the asset paused.
    #[tokio::test]
    async fn an_ended_asset_can_be_started_again_whatever_the_player_reports() {
        for reason in [IdleReason::Finished, IdleReason::Error] {
            let server = MockServer::start().await;
            mount_playback(&server, "a", playable()).await;
            let session = session(&server);
            let harness = Harness::new(uhd_player());
            send(&session, &harness, init_session(&fresh_token("a"))).await;
            send(&session, &harness, init_playback("a", json!(0))).await;
            for state in [
                update(Some("a"), PlayerState::Idle, Some(reason)),
                update(Some("a"), PlayerState::Idle, Some(reason)),
                update(Some("a"), PlayerState::Paused, None),
                // The hub answers a sender's `Play` and `Seek` with these at
                // once.
                update(Some("a"), PlayerState::Playing, None),
                PlaybackState {
                    current_time: 600.0,
                    ..update(Some("a"), PlayerState::Playing, None)
                },
                PlaybackState {
                    current_time: 602.0,
                    ..update(Some("a"), PlayerState::Playing, None)
                },
            ] {
                session.on_playback_update(&harness.ctx, state).await;
            }
            let errors = count_errors(&harness);
            assert_eq!(errors, usize::from(reason == IdleReason::Error));
            send(&session, &harness, init_playback("a", json!(0))).await;
            assert_eq!(harness.loaded().len(), 2);
        }
    }

    /// A finished asset was replayed, or the report still belonged to the
    /// previous asset. A failed one only plays out its buffer.
    #[tokio::test]
    async fn an_asset_that_plays_on_after_it_finished_is_active() {
        for (reason, loads) in [(IdleReason::Finished, 1), (IdleReason::Error, 2)] {
            let server = MockServer::start().await;
            mount_playback(&server, "a", playable()).await;
            let session = session(&server);
            let harness = Harness::new(uhd_player());
            send(&session, &harness, init_session(&fresh_token("a"))).await;
            send(&session, &harness, init_playback("a", json!(0))).await;
            let loading = update(Some("a"), PlayerState::Buffering, None);
            session.on_playback_update(&harness.ctx, loading).await;
            let ended = update(Some("a"), PlayerState::Idle, Some(reason));
            session.on_playback_update(&harness.ctx, ended).await;
            for current_time in [0.0, 0.3] {
                let playing = PlaybackState {
                    current_time,
                    ..update(Some("a"), PlayerState::Playing, None)
                };
                session.on_playback_update(&harness.ctx, playing).await;
            }
            send(&session, &harness, init_playback("a", json!(0))).await;
            assert_eq!(harness.loaded().len(), loads);
        }
    }

    #[tokio::test]
    async fn a_late_error_of_the_previous_attempt_does_not_fail_the_retry() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        let error = update(Some("a"), PlayerState::Idle, Some(IdleReason::Error));
        let playing = |current_time| PlaybackState {
            current_time,
            ..update(Some("a"), PlayerState::Playing, None)
        };
        send(&session, &harness, init_playback("a", json!(0))).await;
        session.on_playback_update(&harness.ctx, playing(5.0)).await;
        session
            .on_playback_update(&harness.ctx, error.clone())
            .await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        session.on_playback_update(&harness.ctx, error).await;
        for current_time in [0.0, 0.3] {
            session
                .on_playback_update(&harness.ctx, playing(current_time))
                .await;
        }
        send(&session, &harness, init_playback("a", json!(0))).await;
        assert_eq!(harness.loaded().len(), 2);
    }

    #[tokio::test]
    async fn a_failing_asset_does_not_cancel_the_next_one() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        let slow = playable().set_delay(Duration::from_millis(100));
        mount_playback(&server, "b", slow).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        session
            .on_message(&harness.ctx, NS_DAZN, &init_playback("b", json!(0)))
            .await;
        let failed = dropped("a", IdleReason::Error);
        session.on_playback_update(&harness.ctx, failed).await;
        assert!(session.start.lock().await.is_some());

        settle(&session).await;
        let failed = update(Some("b"), PlayerState::Idle, Some(IdleReason::Error));
        session.on_playback_update(&harness.ctx, failed).await;
        assert_eq!(count_errors(&harness), 2);
    }

    #[tokio::test]
    async fn a_media_stop_also_cancels_the_asset_being_resolved() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        let slow = playable().set_delay(Duration::from_secs(60));
        mount_playback(&server, "b", slow).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        session
            .on_message(&harness.ctx, NS_DAZN, &init_playback("b", json!(0)))
            .await;
        let stop = dropped("a", IdleReason::Cancelled);
        session.on_playback_update(&harness.ctx, stop.clone()).await;
        assert!(session.start.lock().await.is_none());
        assert_eq!(harness.loaded().len(), 1);

        // Asking again starts it, although the player still confirms the stop.
        session
            .on_message(&harness.ctx, NS_DAZN, &init_playback("a", json!(0)))
            .await;
        session.on_playback_update(&harness.ctx, stop).await;
        settle(&session).await;
        assert_eq!(harness.loaded().len(), 2);
    }

    #[tokio::test]
    async fn a_rejected_token_is_reported_as_such_when_the_refresh_fails_too() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", ResponseTemplate::new(403)).await;
        Mock::given(method("POST"))
            .and(path("/v5/RefreshAccessToken"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        let messages = harness.messages();
        assert_eq!(messages[messages.len() - 2]["data"]["status"], 403);
    }

    #[tokio::test]
    async fn a_failed_switch_keeps_reporting_the_asset_that_still_plays() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        mount_playback(&server, "b", ResponseTemplate::new(500)).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        session
            .on_playback_update(&harness.ctx, update(Some("a"), PlayerState::Paused, None))
            .await;

        send(&session, &harness, init_playback("b", json!(0))).await;
        let messages = harness.messages();
        assert_eq!(messages[messages.len() - 2]["type"], "ErrorOccured");
        assert_eq!(
            messages.last().unwrap(),
            &json!({"type": "CurrentStateChanged", "data": "PAUSED"})
        );
        // A is still current, so asking for it again does not restart it.
        send(&session, &harness, init_playback("a", json!(0))).await;
        assert_eq!(harness.loaded().len(), 1);
    }

    #[tokio::test]
    async fn a_sender_joining_mid_playback_learns_the_current_state() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        session
            .on_playback_update(&harness.ctx, update(Some("a"), PlayerState::Paused, None))
            .await;
        send(&session, &harness, init_session(&fresh_token("b"))).await;
        assert_eq!(
            harness.messages().last().unwrap(),
            &json!({"type": "CurrentStateChanged", "data": "PAUSED"})
        );

        let finished = update(Some("a"), PlayerState::Idle, Some(IdleReason::Finished));
        session.on_playback_update(&harness.ctx, finished).await;
        send(&session, &harness, init_session(&fresh_token("b"))).await;
        assert_eq!(
            harness.messages().last().unwrap(),
            &json!({"type": "CurrentStateChanged", "data": "VOID"})
        );
    }

    #[tokio::test]
    async fn a_cancelled_start_keeps_the_token_its_refresh_obtained() {
        let server = MockServer::start().await;
        let fresh = fresh_token("fresh");
        Mock::given(method("POST"))
            .and(path("/v5/RefreshAccessToken"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"AuthToken": {"Token": fresh}}))
                    .set_delay(Duration::from_millis(200)),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .and(header("authorization", format!("Bearer {fresh}")))
            .respond_with(playable())
            .expect(1)
            .mount(&server)
            .await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        let expiring = test_jwt(&json!({"exp": 1}));
        send(&session, &harness, init_session(&expiring)).await;
        session
            .on_message(&harness.ctx, NS_DAZN, &init_playback("a", json!(0)))
            .await;
        while server.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        send(&session, &harness, init_playback("b", json!(0))).await;
        assert_eq!(harness.loaded().len(), 1);
        assert_eq!(session_token(&session), fresh);

        // The sender still announces its own token, also after another sender
        // signed in; the refreshed one is kept.
        let mut other = Harness::new(uhd_player());
        other.ctx = other.ctx.with_connection_id(Some(2));
        send(&session, &other, init_session(&fresh_token("other"))).await;
        send(&session, &harness, init_session(&expiring)).await;
        assert_eq!(session_token(&session), fresh);
    }

    #[tokio::test]
    async fn commands_take_effect_while_an_asset_is_being_resolved() {
        let server = MockServer::start().await;
        let slow = playable().set_delay(Duration::from_secs(60));
        mount_playback(&server, "slow", slow).await;
        mount_playback(&server, "b", playable()).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        let start_slow = init_playback("slow", json!(0));

        tokio::time::timeout(Duration::from_secs(10), async {
            for command in ["KillPlayback", "Disconnect"] {
                session.on_message(&harness.ctx, NS_DAZN, &start_slow).await;
                send(&session, &harness, json!({"type": command, "data": null})).await;
                assert!(session.start.lock().await.is_none());
            }
            session.on_message(&harness.ctx, NS_DAZN, &start_slow).await;
            session.on_stop(&harness.ctx).await;
            assert!(session.start.lock().await.is_none());
            session.on_message(&harness.ctx, NS_DAZN, &start_slow).await;
            send(&session, &harness, init_playback("b", json!(0))).await;
        })
        .await
        .expect("commands must not wait for the slow asset");
        let loaded: Vec<_> = harness
            .loaded()
            .into_iter()
            .map(|media| media.content_id)
            .collect();
        assert_eq!(loaded, [Some("b".to_string())]);
    }

    #[test]
    fn only_a_short_path_segment_is_taken_as_the_cdn_package() {
        let package = cdn_package("https://cdn.example/a/hevc-hdr-tv/live.mpd?t=1");
        assert_eq!(package, Some("hevc-hdr-tv"));
        let long = "a-".repeat(20);
        for token in [&long, "0f3a9c27be51", "Ab3-x9"] {
            assert_eq!(
                cdn_package(&format!("https://cdn.example/{token}/live.mpd")),
                None
            );
        }
    }

    #[tokio::test]
    async fn launch_starts_a_session_that_a_sender_can_sign_in_to() {
        let harness = Harness::new(uhd_player());
        let credentials = LaunchCredentials::default();
        let session = Dazn::new().launch(&harness.ctx, credentials).await;
        let session = session.unwrap();
        let init = init_session(&fresh_token("a"));
        session.on_message(&harness.ctx, NS_DAZN, &init).await;
        assert_eq!(harness.messages()[0]["type"], "SessionInitialized");
    }

    #[tokio::test]
    async fn the_api_client_keeps_no_cookies_and_refuses_redirects() {
        let server = MockServer::start().await;
        let cookie = ResponseTemplate::new(200).insert_header("set-cookie", "id=a");
        let redirect = ResponseTemplate::new(302).insert_header("location", "/target");
        for (from, response) in [("/cookie", cookie), ("/redirect", redirect)] {
            Mock::given(path(from))
                .respond_with(response)
                .mount(&server)
                .await;
        }
        let http = http_client(&Harness::new(uhd_player()).ctx, true).unwrap();
        for _ in 0..2 {
            let url = format!("{}/cookie", server.uri());
            http.get(url).send().await.unwrap();
        }
        let url = format!("{}/redirect", server.uri());
        assert!(http.get(url).send().await.is_err());
        let requests = server.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| !r.headers.contains_key("cookie")));
        assert!(requests.iter().all(|r| r.url.path() != "/target"));
    }

    #[tokio::test]
    async fn transport_messages_are_ignored_when_nothing_plays_any_more() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        for reason in [
            IdleReason::Finished,
            IdleReason::Error,
            IdleReason::Cancelled,
        ] {
            let session = session(&server);
            let harness = Harness::new(uhd_player());
            send(&session, &harness, init_session(&fresh_token("a"))).await;
            send(&session, &harness, init_playback("a", json!(0))).await;
            let playing = update(Some("a"), PlayerState::Playing, None);
            session
                .on_playback_update(&harness.ctx, playing.clone())
                .await;
            let idle = update(Some("a"), PlayerState::Idle, Some(reason));
            session.on_playback_update(&harness.ctx, idle).await;
            for command in ["Play", "Pause"] {
                send(&session, &harness, json!({"type": command, "data": null})).await;
            }
            assert_eq!(harness.playback.commands.lock().unwrap().len(), 1);
            // The person at the player started it again.
            session.on_playback_update(&harness.ctx, playing).await;
            send(&session, &harness, json!({"type": "Pause", "data": null})).await;
            assert_eq!(harness.playback.commands.lock().unwrap().len(), 2);
        }
    }

    #[test]
    fn every_usable_cdn_becomes_a_stream_in_order_of_precedence() {
        let init: InitPlayback = serde_json::from_value(json!({"assetId": "a"})).unwrap();
        let hosts = |body: Value| -> Vec<String> {
            let response = serde_json::from_value(body).unwrap();
            let (media, _) = build_media("sess-1", &init, response).unwrap();
            let urls = media.streams.iter().map(|s| s.source.as_url().unwrap());
            urls.map(|url| url[8..9].to_string()).collect()
        };
        let mut body = playback_body(false, "mpx");
        // Without a release id there is no license for this one.
        assert_eq!(hosts(body.clone()), ["b"]);
        body["PlaybackDetails"][0]["ReleasePid"] = json!("rp-a");
        assert_eq!(hosts(body.clone()), ["b", "a"]);
        body["PlaybackPrecision"]["Cdns"] = json!(["cdn-x"]);
        assert_eq!(hosts(body.clone()), ["a", "b"]);
        // One license URL cannot stand for two release ids.
        let mut shared = body.clone();
        shared["PlaybackDetails"][1]["LaUrl"] = shared["PlaybackDetails"][0]["LaUrl"].clone();
        assert_eq!(hosts(shared), ["a"]);
        body["PlaybackDetails"][0]["ManifestUrl"] = json!("");
        assert_eq!(hosts(body), ["b"]);
    }

    #[test]
    fn a_resume_position_at_the_very_start_is_the_start() {
        for (resume, start) in [(0.4, 0.0), (0.5, 0.5)] {
            let init = json!({"assetId": "a", "resumePosition": resume});
            let init: InitPlayback = serde_json::from_value(init).unwrap();
            let response = serde_json::from_value(playback_body(false, "proxy")).unwrap();
            let (media, _) = build_media("sess-1", &init, response).unwrap();
            assert_eq!(media.start_time, start);
        }
    }

    #[tokio::test]
    async fn a_disconnect_is_announced_to_all_senders() {
        let server = MockServer::start().await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        let disconnect = json!({"type": "Disconnect", "data": null});
        send(&session, &harness, disconnect).await;
        let messages = harness.messages();
        assert!(messages
            .iter()
            .any(|message| message["type"] == "Disconnect"));
    }

    #[tokio::test]
    async fn the_oldest_sign_ins_are_dropped() {
        let mut state = DaznState::default();
        let init: InitSession = serde_json::from_value(json!({})).unwrap();
        for connection in 0..=MAX_SIGN_INS as u64 {
            state.sign_in(Some(connection), &init);
        }
        assert_eq!(state.sign_ins.len(), MAX_SIGN_INS);
        assert_eq!(state.sign_ins[0].connection_id, Some(1));
    }

    #[tokio::test]
    async fn mpx_license_failures_keep_the_status_of_the_service() {
        for (failure, status) in [
            (ResponseTemplate::new(403), 403),
            (ResponseTemplate::new(200).set_body_string("no json"), 502),
        ] {
            let server = MockServer::start().await;
            let license_url = format!("{}/getWidevineLicense?form=json", server.uri());
            let mut body = playback_body(false, "mpx");
            body["PlaybackDetails"][1]["LaUrl"] = json!(license_url);
            mount_playback(&server, "a", ResponseTemplate::new(200).set_body_json(body)).await;
            Mock::given(method("POST"))
                .and(path("/"))
                .respond_with(failure)
                .mount(&server)
                .await;
            let session = session(&server);
            let harness = Harness::new(uhd_player());
            let token = test_jwt(&json!({"exp": 4_102_444_800_u64, "mpx": "mpx-a"}));
            send(&session, &harness, init_session(&token)).await;
            send(&session, &harness, init_playback("a", json!(0))).await;
            let response = session
                .resolve_license(
                    &harness.ctx,
                    license_request(),
                    license_route(&license_url),
                    &PassThrough,
                )
                .await;
            assert_eq!(response.status, status);
        }
    }

    #[tokio::test]
    async fn a_response_that_is_too_large_is_refused() {
        let server = MockServer::start().await;
        let mut body = playback_body(false, "proxy");
        body["Padding"] = json!("x".repeat(5 * 1024 * 1024));
        mount_playback(&server, "a", ResponseTemplate::new(200).set_body_json(body)).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        assert!(harness.loaded().is_empty());
    }

    /// The hub would report the state they ask for, with nothing to play.
    #[tokio::test]
    async fn transport_messages_without_an_asset_are_ignored() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        let transport = [
            json!({"type": "Play", "data": null}),
            json!({"type": "Pause", "data": null}),
            json!({"type": "Seek", "data": 30}),
        ];
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("missing", json!(0))).await;
        for message in transport.clone() {
            send(&session, &harness, message).await;
        }
        assert!(harness.playback.commands.lock().unwrap().is_empty());

        send(&session, &harness, init_playback("a", json!(0))).await;
        let stop = dropped("a", IdleReason::Cancelled);
        session.on_playback_update(&harness.ctx, stop).await;
        for message in transport {
            send(&session, &harness, message).await;
        }
        assert_eq!(harness.playback.commands.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn transport_messages_apply_to_the_asset_being_resolved() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        let slow = playable().set_delay(Duration::from_millis(300));
        mount_playback(&server, "b", slow.clone()).await;
        mount_playback(&server, "c", slow).await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        for message in [
            init_playback("b", json!(0)),
            json!({"type": "Seek", "data": 30}),
            json!({"type": "Pause", "data": null}),
        ] {
            session.on_message(&harness.ctx, NS_DAZN, &message).await;
        }
        settle(&session).await;
        {
            // The asset that still plays pauses too, but does not seek.
            let commands = harness.playback.commands.lock().unwrap();
            assert!(matches!(
                commands[..],
                [Command::Load(_), Command::Pause, Command::Load(_)]
            ));
        }
        let loaded = harness.loaded();
        assert!(loaded[0].autoplay);
        assert!(!loaded[1].autoplay);
        assert_eq!(loaded[1].start_time, 30.0);

        send(&session, &harness, json!({"type": "Play", "data": null})).await;
        assert_eq!(
            harness.playback.commands.lock().unwrap().last(),
            Some(&Command::Play)
        );

        // A seek to 0 is not the same as no position, which is the live edge.
        for message in [
            init_playback("c", json!(0)),
            json!({"type": "Seek", "data": 0}),
        ] {
            session.on_message(&harness.ctx, NS_DAZN, &message).await;
        }
        settle(&session).await;
        assert!(harness.loaded()[2].start_time > 0.0);
    }

    #[tokio::test]
    async fn each_sender_starts_assets_with_its_own_account() {
        let server = MockServer::start().await;
        for (asset, token, guid, language) in [
            ("a", "a", "guid-a", "de"),
            ("d", "a", "guid-a", "de"),
            ("b", "b", "receiver-device-id", "en"),
            ("c", "b", "receiver-device-id", "en"),
        ] {
            Mock::given(method("GET"))
                .and(path("/v5/Playback"))
                .and(query_param("AssetId", asset))
                .and(query_param("LanguageCode", language))
                .and(header("x-dazn-device", guid))
                .and(header(
                    "authorization",
                    format!("Bearer {}", fresh_token(token)),
                ))
                .respond_with(playable())
                .expect(1)
                .mount(&server)
                .await;
        }
        let session = session(&server);
        let mut harness = Harness::new(uhd_player());
        let context = harness.ctx.clone();
        let bind = |connection| context.clone().with_connection_id(Some(connection));
        let mut sign_in = init_session(&fresh_token("a"));
        sign_in["data"]["device"]["guid"] = json!("guid-a");
        harness.ctx = bind(1);
        send(&session, &harness, sign_in).await;
        harness.ctx = bind(2);
        let token = fresh_token("b");
        let sign_in = json!({"type": "InitSession", "data": {"token": {"source": token}}});
        send(&session, &harness, sign_in).await;
        // The first device reconnects.
        harness.ctx = bind(4);
        let sign_in = json!({"type": "InitSession", "data": {"device": {"guid": "guid-a"}}});
        send(&session, &harness, sign_in).await;
        harness.ctx = bind(2);
        let sign_in = json!({"type": "InitSession", "data": {}});
        send(&session, &harness, sign_in).await;
        // A sender that did not sign in uses the latest account.
        for (connection, asset) in [(1, "a"), (2, "b"), (3, "c"), (4, "d")] {
            harness.ctx = bind(connection);
            send(&session, &harness, init_playback(asset, json!(0))).await;
        }
        assert_eq!(harness.loaded().len(), 4);
    }

    /// The first sender brings no token, and the second one signs in after it.
    #[tokio::test]
    async fn a_sender_without_a_token_uses_an_account_that_signs_in_later() {
        let server = MockServer::start().await;
        mount_playback(&server, "a", playable()).await;
        mount_playback(&server, "b", playable()).await;
        let session = session(&server);
        let mut harness = Harness::new(uhd_player());
        let context = harness.ctx.clone();
        let no_token = json!({"type": "InitSession", "data": {"device": {"guid": "guid-a"}}});
        harness.ctx = context.clone().with_connection_id(Some(1));
        send(&session, &harness, no_token.clone()).await;
        harness.ctx = context.clone().with_connection_id(Some(2));
        send(&session, &harness, init_session(&fresh_token("b"))).await;
        harness.ctx = context.clone().with_connection_id(Some(1));
        send(&session, &harness, init_playback("a", json!(0))).await;
        assert_eq!(harness.loaded().len(), 1);
        // The same after it reconnects.
        harness.ctx = context.with_connection_id(Some(3));
        send(&session, &harness, no_token).await;
        send(&session, &harness, init_playback("b", json!(0))).await;
        assert_eq!(harness.loaded().len(), 2);
    }

    #[tokio::test]
    async fn a_failed_or_stalled_early_refresh_still_tries_the_current_token() {
        for refresh in [
            ResponseTemplate::new(503),
            ResponseTemplate::new(200).set_delay(Duration::from_secs(60)),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v5/RefreshAccessToken"))
                .respond_with(refresh)
                .mount(&server)
                .await;
            mount_playback(&server, "a", playable()).await;
            let session = session(&server);
            let harness = Harness::new(uhd_player());
            let expiring = test_jwt(&json!({"exp": 1}));
            send(&session, &harness, init_session(&expiring)).await;
            let start = init_playback("a", json!(0));
            tokio::time::timeout(
                vibecast_sdk::EARLY_REFRESH_TIMEOUT * 3,
                send(&session, &harness, start),
            )
            .await
            .expect("a start must not wait for the refresh");
            assert_eq!(harness.loaded().len(), 1);
        }
    }

    #[tokio::test]
    async fn concurrent_licenses_share_a_failed_refresh() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v5/RefreshAccessToken"))
            .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_millis(200)))
            .expect(1)
            .mount(&server)
            .await;
        let session = session(&server);
        let account = Arc::new(Account::new("stale"));
        let refresh = || session.inner.refresh(&account, "stale", "device-guid-1");
        assert_eq!(tokio::join!(refresh(), refresh()), (None, None));
    }

    #[tokio::test]
    async fn sender_and_settings_choices_reach_the_playback_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v5/Playback"))
            .and(header("x-age-verification-pin", "1234"))
            .and(query_param("LanguageCode", "de"))
            .and(query_param("MtaLanguageCode", "en"))
            .and(query_param("Capabilities", "4k,dd,ddp,hdr,hevc,mta"))
            .respond_with(playable())
            .expect(1)
            .mount(&server)
            .await;
        let session = session(&server);
        let mut harness = Harness::new(browser_player());
        let highest = SettingValue::String("highest".to_string());
        harness.ctx = harness.ctx.with_settings(AppSettingsReader::fixed(
            "dazn",
            [("stream_quality".to_string(), highest)].into(),
        ));
        send(&session, &harness, init_session(&fresh_token("a"))).await;
        let mut start = init_playback("a", json!(0));
        start["data"]["youthProtectionPin"] = json!("1234");
        start["data"]["audioTrack"] = json!({"language": "en"});
        send(&session, &harness, start).await;
        assert_eq!(harness.loaded().len(), 1);
    }

    struct PassThrough;

    #[async_trait]
    impl LicenseForwarder for PassThrough {
        async fn forward(&self, request: LicenseRequest, route: LicenseRoute) -> LicenseResponse {
            let mut body = b"forwarded:".to_vec();
            body.extend(route.upstream_url.as_bytes());
            body.extend(b":");
            body.extend(request.body);
            LicenseResponse::ok(body)
        }
    }

    fn license_request() -> LicenseRequest {
        LicenseRequest {
            session_id: "sess-1".into(),
            body: vec![1, 2, 3],
            content_type: "application/octet-stream".into(),
            route_id: Some("r0".into()),
            headers: HeaderMap::new(),
        }
    }

    fn license_route(url: &str) -> LicenseRoute {
        LicenseRoute {
            route_id: "r0".into(),
            system: DrmSystem::Widevine,
            upstream_url: url.into(),
            headers: HeaderMap::new(),
        }
    }

    #[tokio::test]
    async fn proxy_mode_licenses_are_forwarded_unchanged() {
        let server = MockServer::start().await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        let response = session
            .resolve_license(
                &harness.ctx,
                license_request(),
                license_route("https://lic.example/a"),
                &PassThrough,
            )
            .await;
        assert_eq!(response.status, 200);
        assert_eq!(
            response.body,
            b"forwarded:https://lic.example/a:\x01\x02\x03"
        );
    }

    #[tokio::test]
    async fn mpx_licenses_use_the_account_that_started_the_asset() {
        let server = MockServer::start().await;
        let license_url = format!("{}/getWidevineLicense?form=json", server.uri());
        let mut body = playback_body(false, "mpx");
        body["PlaybackDetails"][1]["LaUrl"] = json!(license_url);
        mount_playback(&server, "a", ResponseTemplate::new(200).set_body_json(body)).await;
        let token = |mpx: &str| test_jwt(&json!({"exp": 4_102_444_800_u64, "mpx": mpx}));
        Mock::given(method("POST"))
            .and(path("/"))
            .and(query_param("token", "mpx-a"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v5/RefreshAccessToken"))
            .and(header(
                "authorization",
                format!("Bearer {}", token("mpx-a")),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "AuthToken": {"Token": token("mpx-a2")}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/"))
            .and(query_param("token", "mpx-a2"))
            .and(wiremock::matchers::body_json(json!({
                "getWidevineLicense": {"releasePid": "rp", "widevineChallenge": "AQID"}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "getWidevineLicenseResponse": {"license": "BAUG"}
            })))
            .expect(2)
            .mount(&server)
            .await;

        let session = session(&server);
        let harness = Harness::new(uhd_player());
        send(&session, &harness, init_session(&token("mpx-a"))).await;
        send(&session, &harness, init_playback("a", json!(0))).await;
        // Another sender joins with its own account.
        send(&session, &harness, init_session(&token("mpx-b"))).await;

        for _ in 0..2 {
            let response = session
                .resolve_license(
                    &harness.ctx,
                    license_request(),
                    license_route(&license_url),
                    &PassThrough,
                )
                .await;
            assert_eq!(response.status, 200);
            assert_eq!(response.body, vec![4, 5, 6]);
        }
        assert_eq!(session_token(&session), token("mpx-b"));
    }

    #[tokio::test]
    async fn mpx_license_mode_is_recorded_from_the_playback_response() {
        let init = InitPlayback {
            asset_id: "asset-1".into(),
            ..InitPlayback::default()
        };
        let response: PlaybackResponse =
            serde_json::from_value(playback_body(false, "mpx")).unwrap();
        let (_, mpx) = build_media("sess-1", &init, response).unwrap();
        assert_eq!(
            mpx,
            [("https://lic.example/wv?releasePid=rp".into(), "rp".into())]
        );

        let response: PlaybackResponse =
            serde_json::from_value(playback_body(false, "proxy")).unwrap();
        let (_, mpx) = build_media("sess-1", &init, response).unwrap();
        assert!(mpx.is_empty());

        let mut body = playback_body(false, "mpx");
        body["PlaybackDetails"][1]["ReleasePid"] = Value::Null;
        let response: PlaybackResponse = serde_json::from_value(body).unwrap();
        assert!(matches!(
            build_media("sess-1", &init, response),
            Err(DaznError::MissingField("ReleasePid"))
        ));
    }

    #[tokio::test]
    async fn plain_media_loads_are_rejected() {
        let server = MockServer::start().await;
        let session = session(&server);
        let harness = Harness::new(uhd_player());
        let request: LoadRequest = serde_json::from_value(json!({
            "requestId": 1,
            "media": {"contentId": "x", "contentType": "", "streamType": "BUFFERED"}
        }))
        .unwrap();
        let error = session
            .resolve_media(&harness.ctx, &request)
            .await
            .unwrap_err();
        assert_eq!(error.reason(), "INVALID_REQUEST");
    }
}

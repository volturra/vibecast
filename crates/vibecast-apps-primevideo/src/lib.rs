//! Bundled Amazon Prime Video app.
//!
//! The launched `PrimeSession` owns all mutable auth/playback state. Content
//! classification mirrors Amazon's current `ATVGCastReceiver`: titles resolve
//! through one of three pipelines (VOD, live, live-linear) selected from the
//! sender's envelope, its `videoMaterialType`, and the Cast stream type. A load
//! retries once when a Prime `WrongApi` error demands a different pipeline. The
//! SDK license hook runs Prime's custom Widevine flow. Loads and licenses
//! refresh playback envelopes and actor tokens before they expire. A per-player
//! `stream_quality` setting can force Prime's full ladder regardless of what
//! the player reports.

#![forbid(unsafe_code)]

mod api;
mod models;

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Map, Value};
use tokio::sync::{watch, Mutex, Semaphore};
use vibecast_sdk::{
    build_same_host_http_client, AppContext, AppManifest, AppProvider, AppSession,
    AppSettingsSchema, BoxFuture, DrmInfo, DrmSystem, LaunchCredentials, LaunchError,
    LicenseForwarder, LicenseRequest, LicenseResponse, LicenseRoute, LoadRequest, MediaMetadata,
    MediaResolveCode, MediaResolveError, MessageDisposition, PlaybackMedia, PlaybackStream,
    PlayerCapabilities, Refreshable, StreamQuality, StreamType,
};

use crate::api::{
    now_ms, ContentKind, PlaybackResourcesParams, PrimeApiConfig, PrimeCatalogMetadata, PrimeError,
    PrimePlaybackResources, PrimeVideoApi, WidevineLicenseParams, DEFAULT_PLAYBACK_BASE_URL,
    MARKETPLACE_ROE_EU,
};
use crate::models::{
    non_empty, AmIRegisteredMessage, ApplySettingsMessage, PlaybackUrlSetPayload, PreloadEnvelope,
    PreloadMessage, PrimeMessage, PrimeResponse, RegisterMessage, XpErrorPayload,
};

const NS_PRIME: &str = "urn:x-cast:com.amazon.primevideo.cast";
const APP_IDS: &[&str] = &["17608BC8"];
const ICON_URL: &str = "https://lh3.googleusercontent.com/QYGuZRR5YakSPcLFA65pr9BSwrvCpOjcsWiRaMN58t8374iv1HxlRs1mNQm3o0MEq5jmwMtEarN2CLI";
/// Marketplace default when the sender does not announce one (rest-of-EU).
const DEFAULT_MARKETPLACE_ID: &str = MARKETPLACE_ROE_EU;
/// Where a `LOAD` carries its playback envelope in `customData`.
const PLAYBACK_ENVELOPE_KEY: &str = "playbackEnvelope";
const DEVICE_ID_KEY: &str = "deviceId";
const DEFAULT_LOCALE: &str = "en_US";
/// Refresh the actor token when it expires within this many milliseconds.
const TOKEN_REFRESH_MARGIN_MS: i64 = 300_000;
/// Refresh a playback envelope when it expires within this many milliseconds.
const ENVELOPE_REFRESH_MARGIN_MS: i64 = 60_000;

/// The lifetime assumed for a refreshed envelope whose expiry Prime does not
/// send.
const ENVELOPE_DEFAULT_LIFETIME_MS: i64 = 600_000;

/// Build the Prime API config from a player's neutral capabilities.
fn api_config(caps: &PlayerCapabilities) -> PrimeApiConfig {
    PrimeApiConfig {
        auth_base_url: None,
        playback_base_url: DEFAULT_PLAYBACK_BASE_URL.to_string(),
        display_width: caps.max_resolution.width,
        display_height: caps.max_resolution.height,
        hdcp_level: caps.hdcp_level.clone().unwrap_or_else(|| "1.4".to_string()),
        max_video_resolution: amazon_max_resolution(caps.max_resolution.height),
        supported_codecs: amazon_codecs(&caps.video_codecs),
        dynamic_range_formats: amazon_dynamic_range(&caps.hdr_formats),
        supported_frame_rates: amazon_frame_rates(&caps.frame_rates),
    }
}

/// Override the capability fields with Prime's full ladder (the
/// `stream_quality = highest` setting). HDCP and endpoint fields stay as
/// reported: a false HDCP level can lock UHD or break output.
fn with_highest_ladder(mut config: PrimeApiConfig) -> PrimeApiConfig {
    let tokens = |tokens: [&str; 2]| tokens.map(str::to_string);
    config.display_width = 3840;
    config.display_height = 2160;
    config.max_video_resolution = amazon_max_resolution(config.display_height);
    // Keep reported codecs that the ladder lacks (AV1).
    let reported = config.supported_codecs;
    config.supported_codecs = amazon_codecs(&tokens(["hevc", "h264"]));
    for codec in reported {
        if !config.supported_codecs.contains(&codec) {
            config.supported_codecs.push(codec);
        }
    }
    config.dynamic_range_formats = amazon_dynamic_range(&tokens(["hdr10", "dolbyvision"]));
    config.supported_frame_rates = amazon_frame_rates(&[60]);
    config
}

/// Map a maximum output height to Prime's `maxVideoResolution` tier. Amazon's
/// receiver only uses these three, so a 720p player gets `576p`.
fn amazon_max_resolution(height: u32) -> String {
    match height {
        0..=1079 => "576p",
        1080..=2159 => "1080p",
        _ => "2160p",
    }
    .to_string()
}

/// Map neutral video-codec tokens to Prime's V2 codec vocabulary, preserving
/// order.
fn amazon_codecs(video_codecs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for codec in video_codecs {
        let mapped = match codec.as_str() {
            "hevc" => "H265",
            "h264" => "H264",
            "av1" => "AV1",
            _ => continue,
        };
        let mapped = mapped.to_string();
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    if out.is_empty() {
        out.push("H264".to_string());
    }
    out
}

/// Map neutral HDR tokens to Prime's V2 `dynamicRangeFormats`; players with
/// no mappable format report SDR (`None`).
fn amazon_dynamic_range(hdr_formats: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for format in hdr_formats {
        let mapped = match format.as_str() {
            "hdr10" => "HDR10",
            "dolbyvision" => "DolbyVision",
            _ => continue,
        };
        let mapped = mapped.to_string();
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    if out.is_empty() {
        out.push("None".to_string());
    }
    out
}

/// Map available frame rates to Prime's `frameRates` tiers.
fn amazon_frame_rates(frame_rates: &[u32]) -> Vec<String> {
    if frame_rates.iter().any(|fps| *fps > 30) {
        vec!["Standard".to_string(), "High".to_string()]
    } else {
        vec!["Standard".to_string()]
    }
}

/// Prime Video app provider.
#[derive(Debug, Clone, Default)]
pub struct PrimeVideo;

impl PrimeVideo {
    /// Construct the provider.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AppProvider for PrimeVideo {
    fn manifest(&self) -> AppManifest {
        let settings = AppSettingsSchema::with_display_name(
            "primevideo",
            "Prime Video",
            vec![StreamQuality::setting(
                "Automatic requests what this player reports it supports. Highest always \
                 requests Prime's top ladder (UHD, HEVC, HDR10/Dolby Vision, high frame \
                 rates); playback may fail if this player cannot decode it.",
            )],
        )
        .expect("static Prime Video settings must be valid");
        AppManifest::new("primevideo", APP_IDS, "Prime Video", settings)
            .with_icon_url(ICON_URL)
            .with_namespaces(&[NS_PRIME])
    }

    async fn launch(
        &self,
        ctx: &AppContext,
        credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        let mut state = PrimeState::new();
        if let Some(access_token) = non_empty(credentials.credentials) {
            state.store_account(Account {
                device_id: None,
                connection_id: ctx.connection_id(),
                marketplace_id: DEFAULT_MARKETPLACE_ID.to_string(),
                locale: None,
                auth: Arc::new(ActorAuth::new(
                    DEFAULT_MARKETPLACE_ID,
                    ActorTokens {
                        access_token,
                        ..ActorTokens::default()
                    },
                )),
            });
        }
        let http = http_client(ctx, false).map_err(|error| {
            LaunchError::with_source("failed to build Prime Video HTTP client", error)
        })?;
        Ok(Arc::new(PrimeSession::new(
            http,
            api_config(&ctx.receiver.capabilities),
            state,
        )))
    }
}

/// The client for Prime Video's APIs. The shared client keeps cookies, which
/// would mix up accounts. A redirect to another host is refused, because it can
/// take the tokens in the request body along.
fn http_client(ctx: &AppContext, allow_loopback: bool) -> Result<reqwest::Client, reqwest::Error> {
    build_same_host_http_client(
        Some(&ctx.receiver.user_agent),
        allow_loopback,
        MAX_REDIRECTS,
        ctx.http_timeout(),
    )
}

const MAX_REDIRECTS: usize = 5;
/// How long a load waits for registrations in progress.
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a load waits for them when its device already has an account.
const REPEATED_REGISTRATION_TIMEOUT: Duration = Duration::from_secs(3);
/// How many titles keep their sender-provided envelope. Senders preload and
/// load without limit, so the oldest title is dropped beyond this.
const MAX_TITLES: usize = 64;
/// How many resolved loads stay licensable. Only the current one plays, but a
/// superseded load can still have a license request in flight.
const MAX_LOADS: usize = 8;
/// How many registered devices keep their account; the oldest is dropped.
const MAX_ACCOUNTS: usize = 16;
/// How many registrations, and messages waiting for one, can be in progress.
/// Beyond this, the sender gets an error: waiting would stall the receiver.
const MAX_DEVICE_TASKS: usize = 16;
/// The start position some senders (iOS `Date.distantFuture`, 4001-01-01) give
/// a live title to mean "at the live edge".
const LIVE_EDGE_START_TIME: f64 = 64_092_211_200.0;
/// How long a load waits for optional display metadata.
const METADATA_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a load without a title still waits for that metadata once its
/// streams are resolved.
const METADATA_GRACE: Duration = Duration::from_millis(500);

/// The account a sender's device registered with this session.
struct Account {
    /// `None` if the account came with launch credentials or a registration
    /// that names no device, until a device claims it.
    device_id: Option<String>,
    /// The connection that last used it. Only this one can claim it.
    connection_id: Option<u64>,
    /// Marketplace of loads that do not name one.
    marketplace_id: String,
    /// Set by the device's `ApplySettings`.
    locale: Option<String>,
    auth: Arc<ActorAuth>,
}

/// An account's tokens. Every load keeps the `ActorAuth` it was resolved with,
/// so a later `Register` never changes its licenses.
struct ActorAuth {
    /// Marketplace whose auth endpoint issued the tokens.
    marketplace_id: String,
    tokens: Arc<Refreshable<ActorTokens>>,
}

impl ActorAuth {
    fn new(marketplace_id: &str, tokens: ActorTokens) -> Self {
        Self {
            marketplace_id: marketplace_id.to_string(),
            tokens: Refreshable::new(tokens),
        }
    }
}

#[derive(Clone, Default)]
struct ActorTokens {
    access_token: String,
    account_refresh_token: Option<String>,
    actor_refresh_token: Option<String>,
    /// Epoch milliseconds when the access token expires, when known.
    expires_at: Option<i64>,
}

/// A title's playback envelope as the sender supplied it, plus the envelope
/// that is current after refreshes.
struct TitlePlayback {
    /// What the sender supplied; identifies a repeated `Preload` or `LOAD`.
    sender: PreloadEnvelope,
    envelope: Arc<Refreshable<EnvelopeState>>,
    /// Whether the most recent failed envelope refresh hit an auth rejection
    /// (401), shared so concurrent waiters on `envelope` see the same cause.
    envelope_auth_rejected: Arc<AtomicBool>,
    /// Sent with live/linear requests; stable until the sender supplies a
    /// different envelope or correlation id for the title.
    user_watch_session_id: String,
}

#[derive(Clone)]
struct EnvelopeState {
    playback_envelope: String,
    correlation_id: Option<String>,
    /// Epoch milliseconds when the envelope expires. `None` for an envelope from
    /// a sender, which gives no expiry; assumed if a refresh gave none.
    expires_at: Option<i64>,
}

impl TitlePlayback {
    fn new(sender: PreloadEnvelope) -> Self {
        Self {
            envelope: Refreshable::new(EnvelopeState {
                playback_envelope: sender.envelope.clone(),
                correlation_id: sender.correlation_id.clone(),
                expires_at: None,
            }),
            envelope_auth_rejected: Arc::new(AtomicBool::new(false)),
            sender,
            user_watch_session_id: uuid::Uuid::new_v4().to_string(),
        }
    }
}

/// The request parameters of one load.
#[derive(Clone)]
struct LoadIdentity {
    title_id: String,
    device_id: String,
    marketplace_id: String,
    locale: String,
}

/// Everything the license requests of one resolved load need.
struct ResolvedLoad {
    /// The load's license URL. Each load's URL carries its own request id, so
    /// it identifies the load a license route belongs to.
    license_url: String,
    identity: LoadIdentity,
    auth: Arc<ActorAuth>,
    title: Arc<TitlePlayback>,
    kind: ContentKind,
    session_handoff_token: Option<String>,
}

/// A title with a sender-provided envelope.
struct StoredTitle {
    /// The device whose envelope it is, if the sender named one.
    device_id: Option<String>,
    /// The connection that supplied it.
    connection_id: Option<u64>,
    title_id: String,
    playback: Arc<TitlePlayback>,
}

impl StoredTitle {
    fn device_id(&self) -> Option<&str> {
        self.device_id.as_deref()
    }
}

struct PrimeState {
    /// The locale of devices that applied none.
    locale: String,
    /// The marketplace each connection last named in a `Register`, for those
    /// that name none.
    marketplaces: VecDeque<(Option<u64>, String)>,
    /// One per registered device, the latest registration last.
    accounts: VecDeque<Account>,
    /// One per device and title, oldest first.
    titles: VecDeque<StoredTitle>,
    /// Resolved loads, oldest first.
    loads: VecDeque<Arc<ResolvedLoad>>,
}

impl PrimeState {
    fn new() -> Self {
        Self {
            locale: DEFAULT_LOCALE.to_string(),
            marketplaces: VecDeque::new(),
            accounts: VecDeque::new(),
            titles: VecDeque::new(),
            loads: VecDeque::new(),
        }
    }

    /// The account a device registered, or else the one that its connection
    /// brought without naming a device, which then belongs to this device.
    fn account(&mut self, connection_id: Option<u64>, device_id: &str) -> Option<&mut Account> {
        let named = |account: &Account| account.device_id.as_deref() == Some(device_id);
        let unclaimed = |account: &Account| {
            account.device_id.is_none() && account.connection_id == connection_id
        };
        let index = self
            .accounts
            .iter()
            .position(named)
            .or_else(|| self.accounts.iter().position(unclaimed))?;
        let account = self.accounts.get_mut(index)?;
        account.device_id = Some(device_id.to_string());
        account.connection_id = connection_id;
        Some(account)
    }

    /// The account for a load that names no device: the latest one of its
    /// connection, or else the latest one.
    fn unnamed_account(&mut self, connection_id: Option<u64>) -> Option<&mut Account> {
        let index = self
            .accounts
            .iter()
            .rposition(|account| account.connection_id == connection_id)
            .or_else(|| self.accounts.len().checked_sub(1))?;
        self.accounts.get_mut(index)
    }

    /// Store a new account. It replaces the device's previous one, and one its
    /// connection brought without naming a device.
    fn store_account(&mut self, mut account: Account) {
        self.accounts.retain(|stored| match &stored.device_id {
            None => stored.connection_id != account.connection_id,
            id if *id == account.device_id => {
                account.locale.clone_from(&stored.locale);
                false
            }
            Some(_) => true,
        });
        self.accounts.push_back(account);
        if self.accounts.len() > MAX_ACCOUNTS {
            self.accounts.pop_front();
        }
    }

    /// The latest envelope for a title from the asking device or connection, or
    /// else the latest one of a sender that named no device. A load that names
    /// no device can use any of them.
    fn stored_title(
        &self,
        connection_id: Option<u64>,
        device_id: Option<&str>,
        title_id: &str,
    ) -> Option<Arc<TitlePlayback>> {
        self.titles
            .iter()
            .filter(|stored| stored.title_id == title_id)
            .filter(|stored| {
                device_id.is_none() || stored.device_id.is_none() || stored.device_id() == device_id
            })
            .max_by_key(|stored| {
                stored.connection_id == connection_id
                    || device_id.is_some() && stored.device_id() == device_id
            })
            .map(|stored| stored.playback.clone())
    }

    /// Store and return the playback state for an envelope the sender
    /// supplied. The same envelope again keeps the refreshed state.
    fn supply_title(
        &mut self,
        connection_id: Option<u64>,
        device_id: Option<&str>,
        title_id: &str,
        supplied: PreloadEnvelope,
    ) -> Arc<TitlePlayback> {
        let playback = self.supplied_title(connection_id, device_id, title_id, supplied);
        self.titles.retain(|stored| {
            stored.title_id != title_id
                || stored.device_id() != device_id
                || device_id.is_none() && stored.connection_id != connection_id
        });
        self.titles.push_back(StoredTitle {
            device_id: device_id.map(str::to_string),
            connection_id,
            title_id: title_id.to_string(),
            playback: playback.clone(),
        });
        if self.titles.len() > MAX_TITLES {
            self.titles.pop_front();
        }
        playback
    }

    fn supplied_title(
        &self,
        connection_id: Option<u64>,
        device_id: Option<&str>,
        title_id: &str,
        mut supplied: PreloadEnvelope,
    ) -> Arc<TitlePlayback> {
        if let Some(stored) = self
            .stored_title(connection_id, device_id, title_id)
            .filter(|stored| stored.sender.envelope == supplied.envelope)
        {
            // What the sender leaves out this time is unchanged.
            let same = |supplied: &mut Option<String>, stored: &Option<String>| {
                if supplied.is_none() {
                    supplied.clone_from(stored);
                }
                supplied == stored
            };
            let same_type = same(
                &mut supplied.playback_resource_type,
                &stored.sender.playback_resource_type,
            );
            if same(&mut supplied.correlation_id, &stored.sender.correlation_id) {
                if same_type {
                    return stored;
                }
                return Arc::new(TitlePlayback {
                    sender: supplied,
                    envelope: stored.envelope.clone(),
                    envelope_auth_rejected: stored.envelope_auth_rejected.clone(),
                    user_watch_session_id: stored.user_watch_session_id.clone(),
                });
            }
        }
        Arc::new(TitlePlayback::new(supplied))
    }

    fn store_load(&mut self, load: ResolvedLoad) {
        self.loads.push_back(Arc::new(load));
        if self.loads.len() > MAX_LOADS {
            self.loads.pop_front();
        }
    }
}

/// The credentials one request is sent with, and retried with after the service
/// rejects one of them.
struct RequestCredentials<'a> {
    session: &'a PrimeSession,
    auth: &'a ActorAuth,
    title: &'a TitlePlayback,
    identity: &'a LoadIdentity,
    token: String,
    envelope: String,
    token_replaced: bool,
    envelope_replaced: bool,
}

impl<'a> RequestCredentials<'a> {
    async fn new(
        session: &'a PrimeSession,
        auth: &'a ActorAuth,
        title: &'a TitlePlayback,
        identity: &'a LoadIdentity,
        token: String,
    ) -> Self {
        let envelope = session.fresh_envelope(&token, identity, title).await;
        Self {
            session,
            auth,
            title,
            identity,
            token,
            envelope,
            token_replaced: false,
            envelope_replaced: false,
        }
    }

    /// Replace the credential that `error` says was rejected, each at most
    /// once. Returns whether the request is worth another try.
    async fn replace_rejected(&mut self, error: &PrimeError) -> bool {
        if error.rejects_envelope() && !self.envelope_replaced {
            self.envelope_replaced = true;
            // Only refresh the token when the envelope refresh itself hit an auth error.
            return match self.replace_envelope().await {
                EnvelopeRefresh::Replaced => true,
                EnvelopeRefresh::AuthRejected => {
                    self.replace_token().await
                        && matches!(self.replace_envelope().await, EnvelopeRefresh::Replaced)
                }
                EnvelopeRefresh::Failed => false,
            };
        }
        error.rejects_token() && self.replace_token().await
    }

    async fn replace_envelope(&mut self) -> EnvelopeRefresh {
        let rejected = self.envelope.clone();
        let stale = move |envelope: &EnvelopeState| envelope.playback_envelope == rejected;
        let replaced = self
            .session
            .refresh_envelope(&self.token, self.identity, self.title, stale)
            .await;
        self.envelope = self.title.envelope.current().playback_envelope;
        replaced
    }

    async fn replace_token(&mut self) -> bool {
        if std::mem::replace(&mut self.token_replaced, true) {
            return false;
        }
        let rejected = self.token.clone();
        let stale = move |tokens: &ActorTokens| tokens.access_token == rejected;
        let replaced = self.session.refresh_token(self.auth, stale).await;
        self.token = self.auth.tokens.current().access_token;
        replaced
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvelopeRefresh {
    Replaced,
    AuthRejected,
    Failed,
}

/// The device a task runs for, and a channel that closes when it is done.
type DeviceTask = (Option<String>, watch::Receiver<()>);

/// A running Prime Video session owning its auth and title playback state.
struct PrimeSession {
    http: reqwest::Client,
    /// Auto-mode config derived from the bound player's capabilities; host
    /// fields double as test injection points.
    base_config: PrimeApiConfig,
    state: Arc<Mutex<PrimeState>>,
    /// Registrations in progress and the messages waiting for them, by device.
    /// They run in their own tasks, so that a slow auth service holds up only
    /// the device that is registering, or every device if the registration
    /// names none. At most [`MAX_DEVICE_TASKS`].
    device_tasks: Mutex<Vec<DeviceTask>>,
    device_task_slots: Arc<Semaphore>,
}

impl PrimeSession {
    fn new(http: reqwest::Client, base_config: PrimeApiConfig, state: PrimeState) -> Self {
        Self {
            http,
            base_config,
            state: Arc::new(Mutex::new(state)),
            device_tasks: Mutex::default(),
            device_task_slots: Arc::new(Semaphore::new(MAX_DEVICE_TASKS)),
        }
    }

    /// The API client for one resolve, adjusted for the player's quality
    /// setting.
    fn api(&self, quality: StreamQuality) -> PrimeVideoApi {
        let config = match quality {
            StreamQuality::Auto => self.base_config.clone(),
            StreamQuality::Highest => with_highest_ladder(self.base_config.clone()),
        };
        PrimeVideoApi::new(self.http.clone(), config)
    }

    /// The API client for calls that do not depend on the quality setting
    /// (auth, envelopes, licenses, metadata).
    fn base_api(&self) -> PrimeVideoApi {
        PrimeVideoApi::new(self.http.clone(), self.base_config.clone())
    }

    /// The actor access token, refreshed first when it is within its expiry
    /// margin (mirroring the receiver's hourly refresh). A failed or slow
    /// refresh leaves the current token in use.
    async fn access_token(&self, auth: &ActorAuth) -> String {
        let stale = |tokens: &ActorTokens| {
            tokens
                .expires_at
                .is_some_and(|at| at.saturating_sub(now_ms()) <= TOKEN_REFRESH_MARGIN_MS)
        };
        if let Some(fetch) = self.fetch_tokens(auth) {
            auth.tokens.refresh_early(stale, fetch).await;
        }
        auth.tokens.current().access_token
    }

    /// Refresh the account's tokens if they are `stale`; see
    /// [`Refreshable::refresh`].
    async fn refresh_token(
        &self,
        auth: &ActorAuth,
        stale: impl Fn(&ActorTokens) -> bool + Send + 'static,
    ) -> bool {
        match self.fetch_tokens(auth) {
            Some(fetch) => auth.tokens.refresh(stale, fetch).await,
            None => !stale(&auth.tokens.current()),
        }
    }

    /// How to fetch new tokens for the account, unless it came without refresh
    /// tokens.
    fn fetch_tokens(
        &self,
        auth: &ActorAuth,
    ) -> Option<impl FnOnce(ActorTokens) -> BoxFuture<Option<ActorTokens>> + Send + 'static> {
        let current = auth.tokens.current();
        current.account_refresh_token.as_ref()?;
        current.actor_refresh_token.as_ref()?;
        let api = self.base_api();
        let marketplace_id = auth.marketplace_id.clone();
        Some(move |tokens: ActorTokens| -> BoxFuture<_> {
            Box::pin(async move {
                let refreshed = api
                    .refresh_actor_token(
                        tokens.account_refresh_token.as_deref().unwrap_or_default(),
                        tokens.actor_refresh_token.as_deref().unwrap_or_default(),
                        &marketplace_id,
                    )
                    .await
                    .inspect_err(|error| tracing::warn!(%error, "prime token refresh failed"))
                    .ok()?;
                Some(ActorTokens {
                    access_token: refreshed.actor_access_token,
                    account_refresh_token: tokens.account_refresh_token,
                    actor_refresh_token: refreshed
                        .actor_refresh_token
                        .or(tokens.actor_refresh_token),
                    expires_at: refreshed.actor_access_token_expires_at,
                })
            })
        })
    }

    /// The title's envelope, refreshed first when it is close to expiry or its
    /// expiry is unknown. A failed or slow refresh leaves the current envelope
    /// in use.
    async fn fresh_envelope(
        &self,
        token: &str,
        identity: &LoadIdentity,
        title: &TitlePlayback,
    ) -> String {
        let stale = |envelope: &EnvelopeState| {
            envelope
                .expires_at
                .is_none_or(|at| at.saturating_sub(now_ms()) < ENVELOPE_REFRESH_MARGIN_MS)
        };
        if let Some(fetch) = self.fetch_envelope(token, identity, title) {
            title.envelope.refresh_early(stale, fetch).await;
        }
        title.envelope.current().playback_envelope
    }

    /// Refresh the title's envelope if it is `stale`; see
    /// [`Refreshable::refresh`].
    async fn refresh_envelope(
        &self,
        token: &str,
        identity: &LoadIdentity,
        title: &TitlePlayback,
        stale: impl Fn(&EnvelopeState) -> bool + Send + 'static,
    ) -> EnvelopeRefresh {
        match self.fetch_envelope(token, identity, title) {
            Some(fetch) => {
                if title.envelope.refresh(stale, fetch).await {
                    EnvelopeRefresh::Replaced
                } else if title.envelope_auth_rejected.load(Ordering::Acquire) {
                    EnvelopeRefresh::AuthRejected
                } else {
                    EnvelopeRefresh::Failed
                }
            }
            None if !stale(&title.envelope.current()) => EnvelopeRefresh::Replaced,
            None => EnvelopeRefresh::Failed,
        }
    }

    /// How to fetch a new envelope for the title, unless the sender gave no
    /// correlation id.
    fn fetch_envelope(
        &self,
        token: &str,
        identity: &LoadIdentity,
        title: &TitlePlayback,
    ) -> Option<impl FnOnce(EnvelopeState) -> BoxFuture<Option<EnvelopeState>> + Send + 'static>
    {
        title.envelope.current().correlation_id?;
        let api = self.base_api();
        let (token, identity) = (token.to_string(), identity.clone());
        let auth_rejected = title.envelope_auth_rejected.clone();
        Some(move |envelope: EnvelopeState| -> BoxFuture<_> {
            Box::pin(async move {
                let refreshed = api
                    .refresh_playback_envelope(
                        &token,
                        &identity.device_id,
                        &identity.marketplace_id,
                        &identity.title_id,
                        envelope.correlation_id.as_deref().unwrap_or_default(),
                    )
                    .await
                    .inspect_err(|error| {
                        auth_rejected.store(error.rejects_token(), Ordering::Release);
                        tracing::warn!(%error, "prime envelope refresh failed");
                    })
                    .ok()?;
                auth_rejected.store(false, Ordering::Release);
                Some(EnvelopeState {
                    playback_envelope: refreshed.playback_envelope,
                    correlation_id: refreshed.correlation_id.or(envelope.correlation_id),
                    expires_at: refreshed
                        .expires_at
                        .or_else(|| Some(now_ms() + ENVELOPE_DEFAULT_LIFETIME_MS)),
                })
            })
        })
    }

    /// Resolve a title to its stream URLs, returning the pipeline that served
    /// it. Switches pipeline once and replaces rejected credentials once.
    async fn resolve_resources(
        &self,
        api: &PrimeVideoApi,
        mut credentials: RequestCredentials<'_>,
        mut kind: ContentKind,
    ) -> Result<(ContentKind, PrimePlaybackResources), PrimeError> {
        let identity = credentials.identity;
        let mut wrong_api_retried = false;
        loop {
            let error = match api
                .get_playback_resources(PlaybackResourcesParams {
                    kind,
                    token: &credentials.token,
                    device_id: &identity.device_id,
                    marketplace_id: &identity.marketplace_id,
                    title_id: &identity.title_id,
                    playback_envelope: &credentials.envelope,
                    locale: &identity.locale,
                    user_watch_session_id: &credentials.title.user_watch_session_id,
                })
                .await
            {
                Ok(resources) => return Ok((kind, resources)),
                Err(error) => error,
            };
            // Prime tells the receiver which pipeline serves the title when
            // the receiver guessed wrong.
            if let Some(target) = error
                .demanded_kind()
                .filter(|target| !wrong_api_retried && *target != kind)
            {
                tracing::info!(from = ?kind, to = ?target, title_id = %identity.title_id,
                    "prime wrong-api retry");
                kind = target;
                wrong_api_retried = true;
                continue;
            }
            if credentials.replace_rejected(&error).await {
                continue;
            }
            return Err(error);
        }
    }

    /// Fetch the display title and subtitle; best effort within
    /// [`METADATA_TIMEOUT`].
    async fn catalog_metadata(
        &self,
        token: &str,
        identity: &LoadIdentity,
    ) -> Option<PrimeCatalogMetadata> {
        let api = self.base_api();
        let lookup = api.get_catalog_metadata(
            token,
            &identity.device_id,
            &identity.marketplace_id,
            &identity.title_id,
            &identity.locale,
        );
        match tokio::time::timeout(METADATA_TIMEOUT, lookup).await {
            Ok(Ok(catalog)) => catalog,
            Ok(Err(error)) => {
                tracing::debug!(%error, title_id = %identity.title_id,
                    "prime catalog metadata lookup failed");
                None
            }
            Err(_) => {
                tracing::debug!(title_id = %identity.title_id,
                    "prime catalog metadata lookup timed out");
                None
            }
        }
    }
}

#[async_trait]
impl AppSession for PrimeSession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let title_id = request.media.content_id.trim();
        if title_id.is_empty() {
            return Err(MediaResolveError::invalid_request("INVALID_CONTENT_ID"));
        }

        let quality = StreamQuality::from_snapshot(&ctx.settings.snapshot());
        let custom_data = request.custom_data.as_ref();
        let device_id = non_empty(get_string(custom_data, DEVICE_ID_KEY));
        // The load may use the account a registration is still fetching.
        let registrations = {
            let tasks = self.device_tasks.lock().await;
            unfinished_tasks(&tasks, |id| {
                device_id.is_none() || id == device_id.as_deref()
            })
        };
        let registered = wait_for_tasks(registrations);
        let known = {
            let accounts = &self.state.lock().await.accounts;
            let own = |account: &Account| account.device_id == device_id;
            device_id.is_some() && accounts.iter().any(own)
        };
        let patience = if known {
            REPEATED_REGISTRATION_TIMEOUT
        } else {
            REGISTRATION_TIMEOUT
        };
        if tokio::time::timeout(patience, registered).await.is_err() {
            tracing::warn!("prime registration is slow; loading with the known accounts");
        }
        let (auth, title, identity) = {
            let mut state = self.state.lock().await;
            let account = match &device_id {
                Some(device_id) => state.account(ctx.connection_id(), device_id),
                None => state.unnamed_account(ctx.connection_id()),
            }
            .ok_or_else(|| {
                MediaResolveError::new(MediaResolveCode::AuthRequired, "NOT_AUTHENTICATED")
            })?;
            let auth = account.auth.clone();
            let marketplace_id = non_empty(get_string(custom_data, "marketplaceId"))
                .unwrap_or_else(|| account.marketplace_id.clone());
            let locale = account.locale.clone();
            let account_device_id = account.device_id.clone();
            // Stored before the load succeeds, so a retry after a failure
            // continues from an envelope refreshed in the meantime.
            let title = match envelope_from_custom_data(custom_data) {
                Some(envelope) => state.supply_title(
                    ctx.connection_id(),
                    device_id.as_deref(),
                    title_id,
                    envelope,
                ),
                None => state
                    .stored_title(ctx.connection_id(), device_id.as_deref(), title_id)
                    .ok_or_else(|| {
                        MediaResolveError::new(
                            MediaResolveCode::MissingContext,
                            "NO_PLAYBACK_ENVELOPE",
                        )
                    })?,
            };
            let identity = LoadIdentity {
                title_id: title_id.to_string(),
                device_id: device_id
                    .or(account_device_id)
                    .unwrap_or_else(|| ctx.receiver.device_id.clone()),
                marketplace_id,
                locale: locale.unwrap_or_else(|| state.locale.clone()),
            };
            (auth, title, identity)
        };
        let token = self.access_token(&auth).await;

        let api = self.api(quality);
        let kind = ContentKind::classify(
            video_material_type(request).as_deref(),
            title.sender.playback_resource_type.as_deref(),
            request.media.stream_type,
        );
        let metadata = request.media.metadata.as_ref();
        let mut display_title = metadata.and_then(metadata_title);
        let mut subtitle = metadata.and_then(metadata_subtitle);
        // Optional metadata must not hold up streams that are ready.
        let (resolved, streams_ready) = tokio::sync::oneshot::channel::<()>();
        let ((kind, resources), catalog) = tokio::try_join!(
            async {
                let credentials =
                    RequestCredentials::new(self, &auth, &title, &identity, token.clone()).await;
                let resources = self.resolve_resources(&api, credentials, kind).await;
                let _ = resolved.send(());
                resources.map_err(map_prime_error)
            },
            async {
                if display_title.is_some() && subtitle.is_some() {
                    return Ok(None);
                }
                Ok(tokio::select! {
                    catalog = self.catalog_metadata(&token, &identity) => catalog,
                    () = async {
                        let _ = streams_ready.await;
                        if display_title.is_none() {
                            tokio::time::sleep(METADATA_GRACE).await;
                        }
                    } => None,
                })
            },
        )?;
        if let Some(catalog) = catalog {
            display_title = display_title.or(catalog.title);
            subtitle = subtitle.or(catalog.subtitle);
        }

        let ordered_sets = ordered_url_sets(&resources);
        if ordered_sets.is_empty() {
            return Err(MediaResolveError::content_unavailable("NO_STREAM_URL"));
        }

        let license_url = api.widevine_license_url(
            kind,
            &identity.device_id,
            &identity.marketplace_id,
            title_id,
            &identity.locale,
        );
        let drm = DrmInfo::new(DrmSystem::Widevine, license_url.clone());
        let segment_query = api.segment_query();
        let streams: Vec<PlaybackStream> = ordered_sets
            .into_iter()
            .map(|url| {
                PlaybackStream::url(api.manifest_query(&url), "application/dash+xml")
                    .with_drm(drm.clone())
                    .with_segment_query(&segment_query)
            })
            .collect();

        {
            let mut state = self.state.lock().await;
            state.store_load(ResolvedLoad {
                license_url,
                identity,
                auth,
                title,
                kind,
                session_handoff_token: resources.session_handoff_token,
            });
        }

        // Both live pipelines are live streams to the player.
        let stream_type = match kind {
            ContentKind::Vod => StreamType::Buffered,
            ContentKind::Live | ContentKind::Linear => StreamType::Live,
        };
        let mut media = PlaybackMedia::new(&ctx.session_id, streams, stream_type);
        media.content_id = Some(title_id.to_string());
        media.title = display_title;
        media.subtitle = subtitle;
        media.images = metadata.map(|m| m.images.clone()).unwrap_or_default();
        media.duration = positive_duration(request.media.duration);
        media.autoplay = request.autoplay;
        // Players start a live stream at its edge when no position is given.
        // The sentinel is no position in a recording either, which Prime can
        // demand for an event that has ended.
        if request.current_time < LIVE_EDGE_START_TIME {
            media.start_time = request.current_time.max(0.0);
        }
        media.custom_data = Some(public_custom_data(&[
            request.media.custom_data.as_ref(),
            custom_data,
        ]));
        Ok(media)
    }

    async fn on_message(
        &self,
        ctx: &AppContext,
        namespace: &str,
        data: &Value,
    ) -> MessageDisposition {
        if namespace != NS_PRIME {
            return MessageDisposition::Unhandled;
        }
        let Ok(message) = serde_json::from_value::<PrimeMessage>(data.clone()) else {
            return MessageDisposition::Unhandled;
        };

        match message {
            PrimeMessage::Register(message) => self.handle_register(ctx, message).await,
            PrimeMessage::AmIRegistered(message) => {
                self.handle_am_i_registered(ctx, message).await;
            }
            PrimeMessage::ApplySettings(message) => self.handle_apply_settings(ctx, message).await,
            PrimeMessage::Preload(message) => self.handle_preload(ctx, message).await,
        }

        MessageDisposition::Handled
    }

    async fn resolve_license(
        &self,
        _ctx: &AppContext,
        request: LicenseRequest,
        route: LicenseRoute,
        _forward: &dyn LicenseForwarder,
    ) -> LicenseResponse {
        // Each route belongs to one load, so its license uses that load's
        // identity and account whatever other senders have announced since.
        let load = self
            .state
            .lock()
            .await
            .loads
            .iter()
            .find(|load| load.license_url == route.upstream_url)
            .cloned();
        let Some(load) = load else {
            return LicenseResponse::error(409, "unknown load");
        };
        let identity = &load.identity;
        let token = self.access_token(&load.auth).await;
        // License renewals on long live sessions outlive the envelope minted
        // at load time.
        let mut credentials =
            RequestCredentials::new(self, &load.auth, &load.title, identity, token).await;

        let api = self.base_api();
        loop {
            let error = match api
                .get_widevine_license(WidevineLicenseParams {
                    token: &credentials.token,
                    device_id: &identity.device_id,
                    marketplace_id: &identity.marketplace_id,
                    title_id: &identity.title_id,
                    playback_envelope: &credentials.envelope,
                    session_handoff_token: load.session_handoff_token.as_deref(),
                    challenge: &request.body,
                    locale: &identity.locale,
                    kind: load.kind,
                })
                .await
            {
                Ok(body) => return LicenseResponse::ok(body),
                Err(error) => error,
            };
            if credentials.replace_rejected(&error).await {
                continue;
            }
            tracing::warn!(%error, title_id = %identity.title_id, "prime license request failed");
            return LicenseResponse::error(502, "license request failed");
        }
    }
}

impl PrimeSession {
    async fn handle_register(&self, ctx: &AppContext, message: RegisterMessage) {
        // The pre-authorized link flow needs both the sender's link code and
        // its actor id; an empty actor id means the sender is not signed in
        // and no new account is registered (the receiver allows trailer-only
        // playback in that state, which vibecast does not serve).
        let device_id = non_empty(message.device_id);
        let marketplace_id = non_empty(message.marketplace_id);
        let link_flow =
            non_empty(message.pre_authorized_link_code).zip(non_empty(message.actor_id));
        let respond = |error| PrimeResponse::Register { error };
        let state = self.state.clone();
        let connection_id = ctx.connection_id();
        if let Some(marketplace_id) = &marketplace_id {
            let marketplaces = &mut state.lock().await.marketplaces;
            marketplaces.retain(|(connection, _)| *connection != connection_id);
            marketplaces.push_back((connection_id, marketplace_id.clone()));
            if marketplaces.len() > MAX_ACCOUNTS {
                marketplaces.pop_front();
            }
        }

        let Some((link_code, actor_id)) = link_flow else {
            let device = device_id.clone();
            let work = async move {
                let mut state = state.lock().await;
                let account = match &device {
                    Some(device_id) => state.account(connection_id, device_id),
                    None => state
                        .accounts
                        .iter_mut()
                        .rfind(|account| account.connection_id == connection_id),
                };
                if let Some((account, marketplace_id)) = account.zip(marketplace_id) {
                    account.marketplace_id = marketplace_id;
                }
                None
            };
            self.run_for_device(ctx, device_id, false, respond, work)
                .await;
            return;
        };
        let marketplace_id = match marketplace_id {
            Some(marketplace_id) => marketplace_id,
            None => {
                let state = state.lock().await;
                let registered = state
                    .accounts
                    .iter()
                    .find(|account| device_id.is_some() && account.device_id == device_id)
                    .map(|account| &account.marketplace_id);
                let named = || {
                    let mut marketplaces = state.marketplaces.iter();
                    marketplaces
                        .rfind(|(connection, _)| *connection == connection_id)
                        .or(state.marketplaces.back())
                        .map(|(_, marketplace_id)| marketplace_id)
                };
                registered
                    .or_else(named)
                    .map_or(DEFAULT_MARKETPLACE_ID, String::as_str)
                    .to_string()
            }
        };
        let api = self.base_api();
        let device = device_id.clone();
        let receiver_id = ctx.receiver.device_id.clone();
        let work = async move {
            let serial = device.as_ref().unwrap_or(&receiver_id);
            match register(&api, &link_code, &actor_id, serial, &marketplace_id).await {
                Ok(auth) => {
                    state.lock().await.store_account(Account {
                        device_id: device,
                        connection_id,
                        marketplace_id,
                        locale: None,
                        auth: Arc::new(auth),
                    });
                    None
                }
                Err(error) => {
                    tracing::warn!(%error, "prime register flow failed");
                    Some(XpErrorPayload::new(
                        "gcast.register.failure",
                        "RegistrationFailure",
                        error.to_string(),
                    ))
                }
            }
        };
        self.run_for_device(ctx, device_id, true, respond, work)
            .await;
    }

    /// Run what a device's message asks for after the device's earlier
    /// messages, and send its result through `respond`. It runs in its own task
    /// if it is `slow` or has to wait for a registration of the device, or for
    /// one that names no device.
    async fn run_for_device(
        &self,
        ctx: &AppContext,
        device_id: Option<String>,
        slow: bool,
        respond: fn(Option<XpErrorPayload>) -> PrimeResponse,
        work: impl Future<Output = Option<XpErrorPayload>> + Send + 'static,
    ) {
        let mut tasks = self.device_tasks.lock().await;
        tasks.retain(|(_, done)| done.has_changed().is_ok());
        let earlier = unfinished_tasks(&tasks, |id| id == device_id.as_deref());
        if !slow && earlier.is_empty() {
            drop(tasks);
            return ctx.send_custom(NS_PRIME, respond(work.await)).await;
        }
        let Ok(slot) = self.device_task_slots.clone().try_acquire_owned() else {
            tracing::warn!("too many prime registrations in progress; refusing a message");
            drop(tasks);
            let busy = XpErrorPayload::new(
                "gcast.receiver.busy",
                "Busy",
                "Too many registrations are in progress",
            );
            return ctx.send_custom(NS_PRIME, respond(Some(busy))).await;
        };
        let (running, done) = watch::channel(());
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _guards = (slot, running);
            wait_for_tasks(earlier).await;
            ctx.send_custom(NS_PRIME, respond(work.await)).await;
        });
        tasks.push((device_id, done));
    }

    async fn handle_am_i_registered(&self, ctx: &AppContext, message: AmIRegisteredMessage) {
        let device_id = non_empty(message.device_id);
        let (state, device) = (self.state.clone(), device_id.clone());
        let connection_id = ctx.connection_id();
        let work = async move {
            match device {
                None => Some(XpErrorPayload::new(
                    "gcast.sender.invalid_request",
                    "InvalidRequest",
                    "Received an AmIRegistered message without deviceId",
                )),
                Some(device_id) => match state.lock().await.account(connection_id, &device_id) {
                    Some(_) => None,
                    None => Some(XpErrorPayload::new(
                        "NotRegistered",
                        "NotRegistered",
                        format!("deviceId {device_id} is not registered"),
                    )),
                },
            }
        };
        let respond = |error| PrimeResponse::AmIRegistered { error };
        self.run_for_device(ctx, device_id, false, respond, work)
            .await;
    }

    async fn handle_apply_settings(&self, ctx: &AppContext, message: ApplySettingsMessage) {
        let device_id = non_empty(message.device_id);
        let (state, device) = (self.state.clone(), device_id.clone());
        let connection_id = ctx.connection_id();
        let receiver_id = ctx.receiver.device_id.clone();
        let work = async move {
            let mut state = state.lock().await;
            match device {
                None => Some(XpErrorPayload::new(
                    "gcast.sender.invalid_request",
                    "InvalidRequest",
                    "Received an ApplySettings message without deviceId",
                )),
                // Only a registered device (or the receiver's own) may apply
                // settings, mirroring the receiver's sender-context check.
                Some(device_id) => {
                    let locale = extract_locale(message.settings.as_ref());
                    if device_id == receiver_id {
                        state.locale = locale.unwrap_or_else(|| state.locale.clone());
                        None
                    } else if let Some(account) = state.account(connection_id, &device_id) {
                        account.locale = locale.or_else(|| account.locale.take());
                        None
                    } else {
                        Some(XpErrorPayload::new(
                            "gcast.sender.not_registered",
                            "NotRegistered",
                            format!("ApplySettings failed, deviceId {device_id} is not registered"),
                        ))
                    }
                }
            }
        };
        let respond = |error| PrimeResponse::ApplySettings { error };
        self.run_for_device(ctx, device_id, false, respond, work)
            .await;
    }

    async fn handle_preload(&self, ctx: &AppContext, message: PreloadMessage) {
        let envelope = message
            .playback_envelope
            .and_then(PreloadEnvelope::normalized);
        let response = match (non_empty(message.content_id), envelope) {
            (Some(content_id), Some(envelope)) => {
                let device_id = non_empty(message.device_id);
                let mut state = self.state.lock().await;
                state.supply_title(
                    ctx.connection_id(),
                    device_id.as_deref(),
                    &content_id,
                    envelope,
                );
                drop(state);
                PrimeResponse::Preload { error: None }
            }
            _ => PrimeResponse::Preload {
                error: Some(XpErrorPayload::new(
                    "gcast.preload.invalid_request",
                    "InvalidRequest",
                    "Received a Preload message without contentId or playbackEnvelope",
                )),
            },
        };
        ctx.send_custom(NS_PRIME, response).await;
    }
}

/// The tasks of the matching devices, and those that name no device.
fn unfinished_tasks(
    tasks: &[DeviceTask],
    matches: impl Fn(Option<&str>) -> bool,
) -> Vec<watch::Receiver<()>> {
    tasks
        .iter()
        .filter(|(id, _)| id.is_none() || matches(id.as_deref()))
        .map(|(_, done)| done.clone())
        .collect()
}

async fn wait_for_tasks(tasks: Vec<watch::Receiver<()>>) {
    for mut done in tasks {
        while done.changed().await.is_ok() {}
    }
}

/// Register the device with the sender's link code and obtain its tokens.
async fn register(
    api: &PrimeVideoApi,
    link_code: &str,
    actor_id: &str,
    device_id: &str,
    marketplace_id: &str,
) -> Result<ActorAuth, PrimeError> {
    let account_refresh_token = api
        .register_device(link_code, device_id, marketplace_id)
        .await?;
    let exchanged = api
        .exchange_actor_token(actor_id, &account_refresh_token, marketplace_id)
        .await?;
    Ok(ActorAuth::new(
        marketplace_id,
        ActorTokens {
            access_token: exchanged.actor_access_token,
            account_refresh_token: Some(account_refresh_token),
            actor_refresh_token: exchanged.actor_refresh_token,
            expires_at: exchanged.actor_access_token_expires_at,
        },
    ))
}

/// The sender's material classification, carried in `media.customData` by
/// current Prime senders (`Feature`, `Trailer`, `LiveStreaming`, `External`).
fn video_material_type(request: &LoadRequest) -> Option<String> {
    get_string(request.media.custom_data.as_ref(), "videoMaterialType")
        .or_else(|| get_string(request.custom_data.as_ref(), "videoMaterialType"))
}

/// Extract `playbackEnvelope.{envelope, correlationId, playbackResourceType}`
/// from a load request's top-level custom data.
fn envelope_from_custom_data(custom_data: Option<&Value>) -> Option<PreloadEnvelope> {
    let envelope = custom_data?.get(PLAYBACK_ENVELOPE_KEY);
    PreloadEnvelope {
        envelope: get_string(envelope, "envelope")?,
        correlation_id: get_string(envelope, "correlationId"),
        playback_resource_type: get_string(envelope, "playbackResourceType"),
    }
    .normalized()
}

fn get_string(value: Option<&Value>, key: &str) -> Option<String> {
    value
        .and_then(Value::as_object)
        .and_then(|object| object.get(key))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// The distinct manifest URLs, the default URL set's first.
fn ordered_url_sets(resources: &PrimePlaybackResources) -> Vec<String> {
    let is_default = |url_set: &&PlaybackUrlSetPayload| {
        Some(&url_set.url_set_id) == resources.default_url_set_id.as_ref()
    };
    let sets = &resources.url_sets;
    let mut seen = HashSet::new();
    sets.iter()
        .filter(is_default)
        .chain(sets.iter())
        .filter_map(|url_set| url_set.url.clone())
        .filter(|url| !url.is_empty() && seen.insert(url.clone()))
        .collect()
}

fn metadata_title(metadata: &MediaMetadata) -> Option<String> {
    non_empty(metadata.title.clone())
}

fn metadata_subtitle(metadata: &MediaMetadata) -> Option<String> {
    non_empty(metadata.subtitle.clone())
}

fn positive_duration(duration: Option<f64>) -> Option<f64> {
    duration.filter(|duration| *duration > 0.0)
}

/// The load's custom data as echoed in media status, which every connected
/// sender receives. The playback envelope is a credential, and the device id
/// names the account of a load, so they stay out.
fn public_custom_data(items: &[Option<&Value>]) -> Value {
    let mut merged = Map::new();
    for item in items {
        if let Some(Value::Object(object)) = item {
            for (key, value) in object {
                merged.insert(key.clone(), value.clone());
            }
        }
    }
    merged.remove(PLAYBACK_ENVELOPE_KEY);
    merged.remove(DEVICE_ID_KEY);
    Value::Object(merged)
}

fn extract_locale(settings: Option<&Value>) -> Option<String> {
    get_string(settings, "locale").map(|locale| locale.replace('-', "_"))
}

fn map_prime_error(error: PrimeError) -> MediaResolveError {
    let detail = "PRIME_PLAYBACK_RESOURCES";
    match error {
        PrimeError::NoPlaybackUrls => MediaResolveError::content_unavailable("NO_STREAM_URL"),
        PrimeError::Http(error) => {
            let mut mapped = MediaResolveError::from(error);
            mapped.detail_code = Some(detail.to_string());
            mapped
        }
        PrimeError::HttpStatus(status) => {
            MediaResolveError::from_http_status(status, Some(detail.to_string()))
        }
        PrimeError::Service {
            status: Some(status),
            ..
        } => MediaResolveError::from_http_status(status, Some(detail.to_string()))
            .with_message(error.to_string()),
        other => MediaResolveError::new(MediaResolveCode::UpstreamFailure, detail)
            .with_message(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;

    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use serde_json::json;
    use vibecast_sdk::{
        AppSettingsReader, MediaInfo, ReceiverContext, SenderChannel, SettingDescriptor,
        SettingValue,
    };
    use wiremock::matchers::{body_partial_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::api::{
        auth_base_url_for, gasc_enabled, API_DEVICE_TYPE_ID, MARKETPLACE_ROE_EU, MARKETPLACE_US,
    };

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

    fn context(sender: Arc<dyn SenderChannel>, http: reqwest::Client) -> AppContext {
        AppContext::new(
            "sess-1",
            "pid-1",
            "17608BC8",
            http,
            ReceiverContext::new(
                "Living Room",
                "Chromecast",
                "receiver-device-id",
                PathBuf::from("/tmp/vibecast-tests/apps/primevideo"),
            ),
            sender,
        )
    }

    /// A 1080p SDR player with hardware Widevine L1.
    fn test_caps() -> PlayerCapabilities {
        use vibecast_sdk::{DrmCapability, DrmSecurityLevel, Platform, Resolution};
        PlayerCapabilities {
            platform: Platform::Android,
            drm: vec![DrmCapability::new(
                DrmSystem::Widevine,
                Some(DrmSecurityLevel::L1),
            )],
            video_codecs: vec!["hevc".to_string(), "h264".to_string()],
            audio_codecs: vec!["aac".to_string(), "eac3".to_string()],
            max_resolution: Resolution::new(1920, 1080),
            hdr_formats: Vec::new(),
            frame_rates: vec![24, 30, 60],
            subtitle_formats: vec!["ttml".to_string()],
            hdcp_level: Some("2.2".to_string()),
            ..PlayerCapabilities::default()
        }
    }

    fn media(
        content_id: &str,
        stream_type: StreamType,
        metadata: Option<MediaMetadata>,
    ) -> MediaInfo {
        MediaInfo {
            content_id: content_id.to_string(),
            content_type: "video/mp4".to_string(),
            stream_type,
            metadata,
            duration: None,
            custom_data: None,
            content_url: None,
            media_category: None,
            start_absolute_time: None,
            is_live_media: None,
        }
    }

    /// The state after launch credentials brought an account that no device has
    /// claimed yet.
    fn registered_state() -> PrimeState {
        let mut state = PrimeState::new();
        state.store_account(account(None, test_auth("actor-token")));
        state
    }

    fn account(device_id: Option<&str>, auth: Arc<ActorAuth>) -> Account {
        Account {
            device_id: device_id.map(str::to_string),
            connection_id: None,
            marketplace_id: MARKETPLACE_ROE_EU.to_string(),
            locale: None,
            auth,
        }
    }

    /// A registered session whose auth and playback endpoints point at the
    /// mock server.
    fn session(server: &MockServer) -> PrimeSession {
        let config = PrimeApiConfig {
            auth_base_url: Some(server.uri()),
            playback_base_url: server.uri(),
            ..api_config(&test_caps())
        };
        PrimeSession::new(reqwest::Client::new(), config, registered_state())
    }

    fn vod_url_sets() -> Value {
        json!({
            "sessionization": {"sessionHandoffToken": "handoff-1"},
            "vodPlaybackUrls": {"result": {"playbackUrls": {
                "defaultUrlSetId": "dash-main",
                "urlSets": [
                    {"urlSetId": "dash-main", "url": "https://cdn.example.com/main.mpd"},
                    {"urlSetId": "dash-broken"},
                    {"urlSetId": "dash-alt", "url": "https://cdn.example.com/alt.mpd"}
                ]
            }}}
        })
    }

    fn live_url_sets(section: &str) -> Value {
        json!({
            "sessionization": {"sessionHandoffToken": "live-handoff-1"},
            section: {"result": {
                "defaultUrlSetId": "live-main",
                "urlSets": [
                    {"urlSetId": "live-alt", "urls": {"manifest": {"url": "https://cdn.example.com/live-alt.mpd"}}},
                    {"urlSetId": "live-main", "urls": {"manifest": {"url": "https://cdn.example.com/live-main.mpd"}}}
                ]
            }}
        })
    }

    /// A TAGS envelope-refresh response for one title.
    fn tags_response(title_id: &str, envelope: &str, correlation_id: &str) -> Value {
        json!({
            "response": {title_id: {"playbackExperience": {
                "playbackEnvelope": envelope,
                "correlationId": correlation_id,
                "expiryTime": 1_000_000_000.0,
            }}}
        })
    }

    fn global_error(code: &str) -> Value {
        json!({"globalError": {"code": code, "message": "service says no"}})
    }

    /// An account with no refresh tokens.
    fn test_auth(access_token: &str) -> Arc<ActorAuth> {
        refreshable_auth(access_token, None, None)
    }

    fn refreshable_auth(
        access_token: &str,
        refresh_tokens: Option<(&str, &str)>,
        expires_at: Option<i64>,
    ) -> Arc<ActorAuth> {
        Arc::new(ActorAuth::new(
            MARKETPLACE_ROE_EU,
            ActorTokens {
                access_token: access_token.to_string(),
                account_refresh_token: refresh_tokens.map(|(account, _)| account.to_string()),
                actor_refresh_token: refresh_tokens.map(|(_, actor)| actor.to_string()),
                expires_at,
            },
        ))
    }

    /// The access token of the latest registration.
    async fn session_access_token(session: &PrimeSession) -> String {
        let state = session.state.lock().await;
        let account = state.accounts.back().unwrap();
        account.auth.tokens.current().access_token
    }

    async fn stored_title(session: &PrimeSession, title_id: &str) -> Arc<TitlePlayback> {
        session
            .state
            .lock()
            .await
            .stored_title(None, None, title_id)
            .unwrap()
    }

    /// The title's current envelope and correlation id.
    async fn stored_envelope(session: &PrimeSession, title_id: &str) -> (String, Option<String>) {
        let title = stored_title(session, title_id).await;
        let envelope = title.envelope.current();
        (envelope.playback_envelope, envelope.correlation_id)
    }

    fn load_request(
        title_id: &str,
        stream_type: StreamType,
        custom_data: Option<Value>,
    ) -> LoadRequest {
        LoadRequest {
            request_id: 1,
            media: media(title_id, stream_type, None),
            autoplay: true,
            current_time: 0.0,
            playback_rate: None,
            custom_data,
        }
    }

    async fn device_tasks_done(session: &PrimeSession) {
        for (_, done) in session.device_tasks.lock().await.iter_mut() {
            while done.changed().await.is_ok() {}
        }
    }

    /// Send one custom-namespace message and return the replies.
    async fn send(session: &PrimeSession, message: Value) -> Vec<Value> {
        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        session.on_message(&ctx, NS_PRIME, &message).await;
        device_tasks_done(session).await;
        let messages = sender.messages.lock().unwrap();
        messages.iter().map(|(_, data)| data.clone()).collect()
    }

    /// Expected `expires_at` of something that expires `secs` from now.
    fn assert_expires_in(expires_at: Option<i64>, secs: f64) {
        let expected = now_ms() + (secs * 1000.0) as i64;
        assert!((expires_at.unwrap() - expected).abs() < 60_000);
    }

    fn quiet_context() -> AppContext {
        context(Arc::new(RecordingSender::default()), reqwest::Client::new())
    }

    /// The JSON bodies the mock server received on `path`.
    async fn bodies(server: &MockServer, path: &str) -> Vec<Value> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == path)
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .collect()
    }

    // -- capability + classification units ---------------------------------

    #[test]
    fn api_config_auto_follows_player_capabilities() {
        let config = api_config(&test_caps());
        assert_eq!(config.display_width, 1920);
        assert_eq!(config.display_height, 1080);
        assert_eq!(config.hdcp_level, "2.2");
        assert_eq!(config.max_video_resolution, "1080p");
        assert_eq!(config.supported_codecs, vec!["H265", "H264"]);
        assert_eq!(config.dynamic_range_formats, vec!["None"]); // SDR
        assert_eq!(config.supported_frame_rates, vec!["Standard", "High"]); // 60fps
        assert_eq!(config.auth_base_url, None);
    }

    #[test]
    fn highest_quality_requests_the_full_ladder_but_stays_truthful() {
        let config = with_highest_ladder(api_config(&test_caps()));
        assert_eq!(config.display_width, 3840);
        assert_eq!(config.display_height, 2160);
        assert_eq!(config.max_video_resolution, "2160p");
        assert_eq!(
            config.supported_codecs,
            vec!["H265".to_string(), "H264".to_string()]
        );
        assert_eq!(
            config.dynamic_range_formats,
            vec!["HDR10".to_string(), "DolbyVision".to_string()]
        );
        assert_eq!(
            config.supported_frame_rates,
            vec!["Standard".to_string(), "High".to_string()]
        );
        // HDCP stays player-reported: a false level can break output.
        assert_eq!(config.hdcp_level, "2.2");
    }

    #[test]
    fn highest_quality_keeps_av1_for_players_that_report_it() {
        let mut caps = test_caps();
        caps.video_codecs = vec!["h264".to_string(), "av1".to_string()];
        let config = with_highest_ladder(api_config(&caps));
        assert_eq!(config.supported_codecs, ["H265", "H264", "AV1"]);
    }

    #[tokio::test]
    async fn launch_credentials_become_the_account_of_their_connection() {
        let ctx = quiet_context().with_connection_id(Some(7));
        let credentials = LaunchCredentials {
            credentials: Some("launch-token".to_string()),
            ..LaunchCredentials::default()
        };
        let session = PrimeVideo.launch(&ctx, credentials).await.unwrap();
        for (connection, registered) in [(8, false), (7, true)] {
            let sender = RecordingSender::default();
            let ctx = context(Arc::new(sender.clone()), reqwest::Client::new())
                .with_connection_id(Some(connection));
            let query = json!({"type": "AmIRegistered", "deviceId": "phone-1"});
            session.on_message(&ctx, NS_PRIME, &query).await;
            let reply = sender.messages.lock().unwrap()[0].1.clone();
            assert_eq!(reply.get("error").is_none(), registered);
        }
    }

    #[test]
    fn the_oldest_accounts_and_loads_are_dropped() {
        let mut state = PrimeState::new();
        for index in 0..=MAX_ACCOUNTS {
            state.store_account(account(Some(&format!("phone-{index}")), test_auth("token")));
        }
        assert!(state.account(None, "phone-0").is_none());
        assert!(state.account(None, "phone-1").is_some());
        let envelope = PreloadEnvelope {
            envelope: "envelope-v1".to_string(),
            correlation_id: None,
            playback_resource_type: None,
        };
        let title = state.supply_title(None, None, "title", envelope);
        for index in 0..=MAX_LOADS {
            state.store_load(ResolvedLoad {
                license_url: index.to_string(),
                identity: LoadIdentity {
                    title_id: "title".to_string(),
                    device_id: "phone-1".to_string(),
                    marketplace_id: MARKETPLACE_ROE_EU.to_string(),
                    locale: "en_US".to_string(),
                },
                auth: test_auth("token"),
                title: title.clone(),
                kind: ContentKind::Vod,
                session_handoff_token: None,
            });
        }
        assert_eq!(state.loads.len(), MAX_LOADS);
        assert_eq!(state.loads[0].license_url, "1");
    }

    #[test]
    fn capability_mappings_cover_prime_vocabulary() {
        assert_eq!(amazon_max_resolution(480), "576p");
        assert_eq!(amazon_max_resolution(720), "576p");
        assert_eq!(amazon_max_resolution(1080), "1080p");
        assert_eq!(amazon_max_resolution(2160), "2160p");

        assert_eq!(
            amazon_codecs(&["hevc".to_string(), "h264".to_string(), "av1".to_string()]),
            vec!["H265", "H264", "AV1"]
        );
        assert_eq!(amazon_codecs(&["vp9".to_string()]), vec!["H264"]);

        assert_eq!(
            amazon_dynamic_range(&["hdr10".to_string(), "dolbyvision".to_string()]),
            vec!["HDR10", "DolbyVision"]
        );
        // HLG and HDR10+ have no V2 wire label; unmapped players report SDR.
        assert_eq!(amazon_dynamic_range(&["hlg".to_string()]), vec!["None"]);
        assert_eq!(amazon_dynamic_range(&[]), vec!["None"]);

        assert_eq!(amazon_frame_rates(&[24, 30]), vec!["Standard"]);
        assert_eq!(amazon_frame_rates(&[24, 50]), vec!["Standard", "High"]);
    }

    #[test]
    fn content_kind_mirrors_receiver_selection() {
        use vibecast_sdk::StreamType as ST;
        // A LINEAR envelope forces the linear pipeline.
        assert_eq!(
            ContentKind::classify(Some("Feature"), Some("LINEAR"), ST::Buffered),
            ContentKind::Linear
        );
        // Only LINEAR is honored from the envelope; a VOD resource type
        // falls through to the sender's material type, as the receiver does.
        assert_eq!(
            ContentKind::classify(Some("LiveStreaming"), Some("VOD"), ST::Live),
            ContentKind::Live
        );
        // Then the sender's material type.
        assert_eq!(
            ContentKind::classify(Some("LiveStreaming"), None, ST::Buffered),
            ContentKind::Live
        );
        assert_eq!(
            ContentKind::classify(Some("Feature"), None, ST::Buffered),
            ContentKind::Vod
        );
        // Older senders only set the Cast stream type.
        assert_eq!(
            ContentKind::classify(None, None, ST::Live),
            ContentKind::Live
        );
        assert_eq!(
            ContentKind::classify(None, None, ST::Buffered),
            ContentKind::Vod
        );
    }

    #[test]
    fn wrong_api_codes_select_the_retry_pipeline() {
        assert_eq!(
            ContentKind::from_wrong_api_code("PlaybackEnvelope.WrongApi.UseVod"),
            Some(ContentKind::Vod)
        );
        assert_eq!(
            ContentKind::from_wrong_api_code("PlaybackEnvelope.WrongApi.UseLive"),
            Some(ContentKind::Live)
        );
        assert_eq!(
            ContentKind::from_wrong_api_code("PlaybackEnvelope.WrongApi.UseLiveLinear"),
            Some(ContentKind::Linear)
        );
        assert_eq!(
            ContentKind::from_wrong_api_code("PlaybackEnvelope.Expired"),
            None
        );
    }

    #[test]
    fn marketplaces_map_to_auth_hosts_and_gasc_flavors() {
        assert_eq!(auth_base_url_for("ATVPDKIKX0DER"), "https://api.amazon.com");
        assert_eq!(auth_base_url_for(MARKETPLACE_US), "https://api.amazon.com");
        assert_eq!(
            auth_base_url_for("A1F83G8C2ARO7P"),
            "https://api.amazon.co.uk"
        );
        assert_eq!(auth_base_url_for("A1PA6795UKMFR9"), "https://api.amazon.de");
        assert_eq!(
            auth_base_url_for("A1VC38T7YXB528"),
            "https://api.amazon.co.jp"
        );
        // Unknown marketplaces default to the UK/ROW endpoint.
        assert_eq!(
            auth_base_url_for("A9TF976KXB8M2M8"),
            "https://api.amazon.co.uk"
        );

        // Classic marketplaces use the non-GASC API flavor.
        assert!(!gasc_enabled(MARKETPLACE_US));
        assert!(!gasc_enabled("A1F83G8C2ARO7P"));
        assert!(gasc_enabled(MARKETPLACE_ROE_EU));
        assert!(gasc_enabled("ART4WZ8MWBX2Y"));
    }

    // -- provider manifest --------------------------------------------------

    #[test]
    fn provider_manifest_declares_stream_quality_setting() {
        let manifest = PrimeVideo::new().manifest();
        assert_eq!(manifest.app_key, "primevideo");
        assert_eq!(manifest.app_ids, APP_IDS);
        assert_eq!(manifest.display_name, "Prime Video");
        assert_eq!(manifest.icon_url, Some(ICON_URL));
        assert_eq!(manifest.namespaces, &[NS_PRIME]);

        let settings = manifest.settings.settings();
        assert_eq!(settings.len(), 1);
        assert_eq!(settings[0].key(), "stream_quality");
        let SettingDescriptor::Choice { choices, .. } = &settings[0] else {
            panic!("stream quality must be a choice setting");
        };
        assert_eq!(choices.len(), 2);
    }

    // -- namespace messages -------------------------------------------------

    #[tokio::test]
    async fn am_i_registered_returns_not_registered_without_token() {
        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        let session = PrimeSession::new(
            reqwest::Client::new(),
            api_config(&test_caps()),
            PrimeState::new(),
        );

        let disposition = session
            .on_message(
                &ctx,
                NS_PRIME,
                &json!({"type": "AmIRegistered", "deviceId": "cast-device-1"}),
            )
            .await;

        assert_eq!(disposition, MessageDisposition::Handled);
        let messages = sender.messages.lock().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].0, NS_PRIME);
        assert_eq!(messages[0].1["type"], "AmIRegisteredResponse");
        assert_eq!(messages[0].1["error"]["code"], "NotRegistered");
        assert_eq!(messages[0].1["error"]["internalName"], "NotRegistered");
        assert_eq!(
            messages[0].1["error"]["message"],
            "deviceId cast-device-1 is not registered"
        );
        assert_eq!(messages[0].1["error"]["isFatal"], false);
    }

    #[tokio::test]
    async fn am_i_registered_requires_a_device_id() {
        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        let session = PrimeSession::new(
            reqwest::Client::new(),
            api_config(&test_caps()),
            PrimeState::new(),
        );

        let _ = session
            .on_message(&ctx, NS_PRIME, &json!({"type": "AmIRegistered"}))
            .await;

        let messages = sender.messages.lock().unwrap();
        assert_eq!(
            messages[0].1["error"]["code"],
            "gcast.sender.invalid_request"
        );
    }

    #[tokio::test]
    async fn am_i_registered_returns_success_with_token() {
        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        let session = PrimeSession::new(
            reqwest::Client::new(),
            api_config(&test_caps()),
            registered_state(),
        );

        let _ = session
            .on_message(
                &ctx,
                NS_PRIME,
                &json!({"type": "AmIRegistered", "deviceId": "cast-device-1"}),
            )
            .await;

        let messages = sender.messages.lock().unwrap();
        assert_eq!(messages[0].1, json!({"type": "AmIRegisteredResponse"}));
    }

    #[tokio::test]
    async fn apply_settings_updates_locale_for_a_known_device() {
        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        let session = PrimeSession::new(
            reqwest::Client::new(),
            api_config(&test_caps()),
            registered_state(),
        );

        let _ = session
            .on_message(
                &ctx,
                NS_PRIME,
                &json!({
                    "type": "ApplySettings",
                    "deviceId": "phone-1",
                    "settings": {"locale": "sv-SE"},
                }),
            )
            .await;

        let mut state = session.state.lock().await;
        assert_eq!(state.locale, "en_US");
        assert_eq!(
            state.account(None, "phone-1").unwrap().locale.as_deref(),
            Some("sv_SE")
        );
        let messages = sender.messages.lock().unwrap();
        assert_eq!(messages[0].1, json!({"type": "ApplySettingsResponse"}));
    }

    #[tokio::test]
    async fn apply_settings_rejects_an_unknown_device_when_unregistered() {
        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        let session = PrimeSession::new(
            reqwest::Client::new(),
            api_config(&test_caps()),
            PrimeState::new(),
        );

        let _ = session
            .on_message(
                &ctx,
                NS_PRIME,
                &json!({
                    "type": "ApplySettings",
                    "deviceId": "someone-else",
                    "settings": {"locale": "sv-SE"},
                }),
            )
            .await;

        // The locale is untouched and the sender sees the failure.
        assert_eq!(session.state.lock().await.locale, "en_US");
        let messages = sender.messages.lock().unwrap();
        assert_eq!(
            messages[0].1["error"]["code"],
            "gcast.sender.not_registered"
        );
    }

    #[tokio::test]
    async fn preload_without_an_envelope_is_rejected_with_an_error() {
        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        let session = PrimeSession::new(
            reqwest::Client::new(),
            api_config(&test_caps()),
            PrimeState::new(),
        );

        for preload in [
            json!({"type": "Preload", "deviceId": "cast-device-1"}),
            json!({"type": "Preload", "deviceId": "cast-device-1", "playbackEnvelope": {}}),
        ] {
            session.on_message(&ctx, NS_PRIME, &preload).await;
            let (_, reply) = sender.messages.lock().unwrap().pop().expect("a reply");
            assert_eq!(reply["type"], "PreloadResponse");
            assert_eq!(reply["error"]["code"], "gcast.preload.invalid_request");
        }
    }

    #[tokio::test]
    async fn register_flow_stores_tokens() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/register"))
            .and(body_partial_json(json!({
                "registration_data": {"app_name": "ATVWeb", "device_type": API_DEVICE_TYPE_ID},
                "auth_data": {"code": "link-1"},
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(registered_body("account-refresh-1")),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/token"))
            .and(body_partial_json(json!({
                "actor_id": "actor-1",
                "requested_token_type": "actor_access_token",
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "device_tokens": [{
                    "actor_access_token": {"token": "actor-access-1", "expires_in": 3600},
                    "actor_refresh_token": {"token": "actor-refresh-1"},
                }]
            })))
            .mount(&server)
            .await;

        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        let session = session(&server);
        let _ = session
            .on_message(
                &ctx,
                NS_PRIME,
                &json!({
                    "type": "Register",
                    "deviceId": "cast-device-1",
                    "actorId": "actor-1",
                    "marketplaceId": MARKETPLACE_ROE_EU,
                    "preAuthorizedLinkCode": "link-1",
                }),
            )
            .await;
        device_tasks_done(&session).await;

        let auth = session
            .state
            .lock()
            .await
            .accounts
            .back()
            .unwrap()
            .auth
            .clone();
        let tokens = auth.tokens.current();
        assert_eq!(
            tokens.account_refresh_token.as_deref(),
            Some("account-refresh-1")
        );
        assert_eq!(tokens.access_token, "actor-access-1");
        assert_eq!(
            tokens.actor_refresh_token.as_deref(),
            Some("actor-refresh-1")
        );
        assert_expires_in(tokens.expires_at, 3600.0);
        let messages = sender.messages.lock().unwrap();
        assert_eq!(messages[0].1, json!({"type": "RegisterResponse"}));
    }

    #[tokio::test]
    async fn every_device_waits_for_a_registration_that_names_none() {
        let server = MockServer::start().await;
        let session = session(&server);
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        let registration = async move {
            drop(finished.await);
            None
        };
        let respond = |error| PrimeResponse::Register { error };
        session
            .run_for_device(&quiet_context(), None, true, respond, registration)
            .await;
        let served = Arc::new(StdMutex::new(Vec::new()));
        for device in ["cast-device-1", "cast-device-2"] {
            let served = served.clone();
            let work = async move {
                served.lock().unwrap().push(device);
                None
            };
            let device = Some(device.to_string());
            session
                .run_for_device(&quiet_context(), device, false, respond, work)
                .await;
        }
        tokio::task::yield_now().await;
        assert!(served.lock().unwrap().is_empty());
        finish.send(()).unwrap();
        device_tasks_done(&session).await;
        assert_eq!(served.lock().unwrap().len(), 2);
    }

    /// The receiver's own id may apply settings without an account.
    #[tokio::test]
    async fn applying_settings_as_the_receiver_claims_no_account() {
        let server = MockServer::start().await;
        let session = session(&server);
        let receiver = quiet_context().receiver.device_id;
        let settings = json!({"type": "ApplySettings", "deviceId": receiver,
            "settings": {"locale": "sv-SE"}});
        send(&session, settings).await;
        // A sign-in without a link code is a use of the account.
        for (kind, device, registered) in [
            ("Register", "phone-1", true),
            ("AmIRegistered", "phone-2", false),
        ] {
            let reply = send(&session, json!({"type": kind, "deviceId": device})).await;
            assert_eq!(reply[0].get("error").is_none(), registered);
        }
    }

    /// While one device registers, others get answers at once, and what that
    /// device asks waits for the result.
    #[tokio::test]
    async fn a_slow_registration_only_holds_up_its_own_device() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/register"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(300))
                    .set_body_json(registered_body("account")),
            )
            .mount(&server)
            .await;
        mount_json(
            &server,
            "/auth/token",
            200,
            json!({"device_tokens": [{"actor_access_token": {"token": "token-2"}}]}),
        )
        .await;
        let session = session(&server);
        let sender = RecordingSender::default();
        let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
        let query = |device: &str| json!({"type": "AmIRegistered", "deviceId": device});
        for message in [
            json!({"type": "Register", "deviceId": "cast-device-2", "actorId": "actor-2",
                "preAuthorizedLinkCode": "link-2"}),
            query("cast-device-2"),
            query("cast-device-1"),
        ] {
            session.on_message(&ctx, NS_PRIME, &message).await;
        }
        device_tasks_done(&session).await;
        let ok = |kind: &str| json!({ "type": kind });
        let messages = sender.messages.lock().unwrap();
        let sent: Vec<_> = messages.iter().map(|(_, data)| data.clone()).collect();
        assert_eq!(
            sent,
            [
                ok("AmIRegisteredResponse"),
                ok("RegisterResponse"),
                ok("AmIRegisteredResponse"),
            ]
        );
    }

    /// An account that names no device belongs to the first one that uses it.
    #[tokio::test]
    async fn an_unclaimed_account_never_passes_to_a_second_device() {
        let server = MockServer::start().await;
        for (endpoint, body) in [
            ("/auth/register", registered_body("r")),
            (
                "/auth/token",
                json!({"device_tokens": [{"actor_access_token": {"token": "token-1"}}]}),
            ),
            ("/playback/prs/GetVodPlaybackResources", vod_url_sets()),
        ] {
            mount_json(&server, endpoint, 200, body).await;
        }
        let query = |device: &str| json!({"type": "AmIRegistered", "deviceId": device});
        for registers in [None, Some(json!("cast-device-1")), Some(Value::Null)] {
            let session = session(&server);
            let launched = refreshable_auth("launch-token", None, None);
            {
                let mut state = session.state.lock().await;
                state.accounts.clear();
                state.store_account(account(None, launched));
            }
            let request = load_request(
                "amzn1.dv.gti.example",
                StreamType::Buffered,
                Some(json!({"deviceId": " cast-device-1 ",
                    "playbackEnvelope": {"envelope": "envelope-v1"}})),
            );
            let named = registers.as_ref().is_some_and(Value::is_string);
            if let Some(device_id) = registers {
                let message = json!({"type": "Register", "deviceId": device_id,
                    "actorId": "actor-1", "preAuthorizedLinkCode": "link-1"});
                send(&session, message).await;
            }
            if !named {
                let ctx = quiet_context();
                session.resolve_media(&ctx, &request).await.unwrap();
            }
            let reply = send(&session, query("cast-device-2")).await;
            assert_eq!(reply[0]["error"]["code"], "NotRegistered");
            let ctx = quiet_context();
            session.resolve_media(&ctx, &request).await.unwrap();
        }
    }

    #[tokio::test]
    async fn each_device_uses_its_own_locale_and_preloaded_envelope() {
        let server = MockServer::start().await;
        let resources = "/playback/prs/GetVodPlaybackResources";
        mount_json(&server, resources, 200, vod_url_sets()).await;
        let session = session(&server);
        for device in ["phone-1", "phone-2"] {
            let account = account(Some(device), test_auth(device));
            session.state.lock().await.store_account(account);
        }
        // The receiver's locale is for devices that applied none.
        for (device, locale) in [("phone-1", "sv-SE"), ("receiver-device-id", "de-DE")] {
            let settings = json!({"type": "ApplySettings", "deviceId": device,
                "settings": {"locale": locale}});
            send(&session, settings).await;
        }
        // Registering again keeps the locale.
        let again = account(Some("phone-1"), test_auth("phone-1"));
        session.state.lock().await.store_account(again);
        for device in ["phone-1", "phone-2"] {
            let preload = json!({"type": "Preload", "contentId": "title", "deviceId": device,
                "playbackEnvelope": {"envelope": format!("envelope-of-{device}")}});
            send(&session, preload).await;
        }
        for (device, locale) in [("phone-1", "sv_SE"), ("phone-2", "de_DE")] {
            let request = load_request(
                "title",
                StreamType::Buffered,
                Some(json!({ "deviceId": device })),
            );
            session
                .resolve_media(&quiet_context(), &request)
                .await
                .unwrap();
            let requests = server.received_requests().await.unwrap();
            let sent = requests.iter().rfind(|r| r.url.path() == resources);
            let sent = sent.unwrap();
            assert!(sent
                .url
                .query()
                .unwrap()
                .contains(&format!("uxLocale={locale}")));
            let body: Value = sent.body_json().unwrap();
            assert_eq!(
                body["globalParameters"]["playbackEnvelope"],
                format!("envelope-of-{device}")
            );
        }
        let request = load_request(
            "title",
            StreamType::Buffered,
            Some(json!({"deviceId": "phone-1"})),
        );
        // Another device's envelope does not stand in for a missing one.
        let mut state = session.state.lock().await;
        state.titles.pop_front();
        drop(state);
        let error = session.resolve_media(&quiet_context(), &request).await;
        assert_eq!(
            error.unwrap_err().detail_code.as_deref(),
            Some("NO_PLAYBACK_ENVELOPE")
        );
    }

    /// A flood of registrations must not stall the session.
    #[tokio::test]
    async fn device_tasks_are_bounded_without_waiting() {
        let server = MockServer::start().await;
        let session = session(&server);
        for _ in 0..MAX_DEVICE_TASKS {
            start_endless_registration(&session, None).await;
        }
        for message in ["Register", "AmIRegistered", "ApplySettings"] {
            // `send` would wait for the tasks.
            let sender = RecordingSender::default();
            let ctx = context(Arc::new(sender.clone()), reqwest::Client::new());
            let data = json!({"type": message, "deviceId": "phone-1",
                "actorId": "actor-1", "preAuthorizedLinkCode": "link-1"});
            let handled = session.on_message(&ctx, NS_PRIME, &data);
            tokio::time::timeout(Duration::from_secs(5), handled)
                .await
                .expect("a message must not wait for a free slot");
            let reply = sender.messages.lock().unwrap()[0].1.clone();
            assert_eq!(reply["type"], format!("{message}Response"));
            assert_eq!(reply["error"]["code"], "gcast.receiver.busy");
        }
    }

    async fn start_endless_registration(session: &PrimeSession, device: Option<&str>) {
        let respond = |error| PrimeResponse::Register { error };
        let device = device.map(str::to_string);
        session
            .run_for_device(
                &quiet_context(),
                device,
                true,
                respond,
                std::future::pending(),
            )
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_load_does_not_wait_forever_for_a_registration() {
        for (device, limit) in [
            ("phone-1", REPEATED_REGISTRATION_TIMEOUT),
            ("phone-2", REGISTRATION_TIMEOUT),
        ] {
            let mut state = PrimeState::new();
            state.store_account(account(Some("phone-1"), test_auth("token")));
            let session =
                PrimeSession::new(reqwest::Client::new(), api_config(&test_caps()), state);
            start_endless_registration(&session, Some(device)).await;
            let custom_data = Some(json!({"deviceId": device}));
            let request = load_request("title", StreamType::Buffered, custom_data);
            let start = tokio::time::Instant::now();
            let ctx = quiet_context();
            let load = session.resolve_media(&ctx, &request);
            let result = tokio::time::timeout(REGISTRATION_TIMEOUT * 2, load).await;
            assert!(result.expect("the wait must end").is_err());
            assert!(start.elapsed() < limit + Duration::from_secs(1));
        }
    }

    /// Two phones use the same title, one without naming its device.
    #[tokio::test]
    async fn an_envelope_is_preferred_by_its_own_device_or_connection() {
        let mut state = PrimeState::new();
        let mut supply = |connection, device, envelope: &str| {
            let envelope = PreloadEnvelope {
                envelope: envelope.to_string(),
                correlation_id: None,
                playback_resource_type: None,
            };
            state.supply_title(Some(connection), device, "title", envelope);
        };
        supply(1, Some("phone-1"), "named");
        supply(2, None, "unnamed");
        supply(3, None, "latest");
        let stored = |connection, device| {
            let title = state.stored_title(Some(connection), device, "title");
            title.unwrap().envelope.current().playback_envelope
        };
        assert_eq!(stored(1, Some("phone-1")), "named");
        assert_eq!(stored(4, Some("phone-1")), "named");
        assert_eq!(stored(1, None), "named");
        assert_eq!(stored(2, None), "unnamed");
        assert_eq!(stored(4, None), "latest");
        assert_eq!(stored(4, Some("phone-4")), "latest");
    }

    #[tokio::test]
    async fn a_load_waits_for_the_registration_of_its_device() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/register"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(200))
                    .set_body_json(registered_body("account")),
            )
            .mount(&server)
            .await;
        let token = json!({"device_tokens": [{"actor_access_token": {"token": "token-1"}}]});
        mount_json(&server, "/auth/token", 200, token).await;
        let resources = "/playback/prs/GetVodPlaybackResources";
        mount_json(&server, resources, 200, vod_url_sets()).await;
        let session = session(&server);
        session.state.lock().await.accounts.clear();
        let register = json!({"type": "Register", "deviceId": "phone-1", "actorId": "actor-1",
            "preAuthorizedLinkCode": "link-1"});
        session
            .on_message(&quiet_context(), NS_PRIME, &register)
            .await;
        let request = load_request(
            "title",
            StreamType::Buffered,
            Some(json!({"deviceId": "phone-1", "playbackEnvelope": {"envelope": "e"}})),
        );
        let resolved = session.resolve_media(&quiet_context(), &request).await;
        assert!(resolved.is_ok());
    }

    /// An event that has ended is served as a recording, where the sender's
    /// "live edge" is no position.
    #[tokio::test]
    async fn start_positions_are_kept_except_the_live_edge() {
        let server = MockServer::start().await;
        let live = "/playback/prs/GetLivePlaybackResources";
        let ended = global_error("PlaybackEnvelope.WrongApi.UseVod");
        mount_json(&server, live, 200, ended).await;
        let resources = "/playback/prs/GetVodPlaybackResources";
        mount_json(&server, resources, 200, vod_url_sets()).await;
        let session = session(&server);
        for (stream_type, current_time, start_time) in [
            (StreamType::Live, 64092211200.0, 0.0),
            (StreamType::Buffered, 754.5, 754.5),
        ] {
            let mut request = load_request(
                "title",
                stream_type,
                Some(json!({"playbackEnvelope": {"envelope": "e"}})),
            );
            request.current_time = current_time;
            let resolved = session
                .resolve_media(&quiet_context(), &request)
                .await
                .unwrap();
            assert_eq!(resolved.stream_type, StreamType::Buffered);
            assert_eq!(resolved.start_time, start_time);
        }
    }

    #[tokio::test]
    async fn the_pipeline_is_switched_only_once() {
        let server = MockServer::start().await;
        for (pipeline, demanded) in [("Vod", "UseLive"), ("Live", "UseVod")] {
            let error = global_error(&format!("PlaybackEnvelope.WrongApi.{demanded}"));
            let endpoint = format!("/playback/prs/Get{pipeline}PlaybackResources");
            mount_json(&server, &endpoint, 200, error).await;
        }
        let session = session(&server);
        let request = load_request(
            "title",
            StreamType::Buffered,
            Some(json!({"playbackEnvelope": {"envelope": "e"}})),
        );
        let context = quiet_context();
        let load = session.resolve_media(&context, &request);
        let resolved = tokio::time::timeout(Duration::from_secs(10), load).await;
        assert!(resolved.expect("the load must end").is_err());
    }

    /// Launch credentials belong to the connection that launched the app.
    #[tokio::test]
    async fn an_unclaimed_account_is_kept_for_its_own_connection() {
        let mut state = PrimeState::new();
        let mut launched = account(None, test_auth("launched"));
        launched.connection_id = Some(1);
        state.store_account(launched);
        assert!(state.account(Some(2), "phone-2").is_none());
        let mut other = account(Some("phone-2"), test_auth("other"));
        other.connection_id = Some(2);
        state.store_account(other);
        // A load that names no device uses its own connection's account.
        let mut token = |connection| {
            let account = state.unnamed_account(Some(connection)).unwrap();
            account.auth.tokens.current().access_token
        };
        assert_eq!(token(1), "launched");
        assert_eq!(token(2), "other");
        assert_eq!(token(3), "other");
        assert!(state.account(Some(1), "phone-1").is_some());
        // Once claimed, it follows the device to a new connection.
        assert!(state.account(Some(4), "phone-1").is_some());
    }

    #[tokio::test]
    async fn a_registration_without_a_link_code_changes_the_marketplace_of_its_account() {
        for device in [None, Some("cast-device-1")] {
            let server = MockServer::start().await;
            let session = session(&server);
            {
                let mut state = session.state.lock().await;
                state.accounts[0].device_id = device.map(str::to_string);
            }
            let named = json!({"type": "Register", "deviceId": device, "marketplaceId": "other"});
            assert_eq!(send(&session, named).await[0].get("error"), None);
            assert_eq!(
                session.state.lock().await.accounts[0].marketplace_id,
                "other"
            );
        }
    }

    #[tokio::test]
    async fn a_negative_position_starts_a_recording_at_its_beginning() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            "/playback/prs/GetVodPlaybackResources",
            200,
            vod_url_sets(),
        )
        .await;
        let mut request = load_request(
            "amzn1.dv.gti.example",
            StreamType::Buffered,
            Some(json!({"playbackEnvelope": {"envelope": "envelope-v1"}})),
        );
        request.current_time = -5.0;
        let resolved = session(&server)
            .resolve_media(&quiet_context(), &request)
            .await
            .unwrap();
        assert_eq!(resolved.start_time, 0.0);
    }

    #[tokio::test]
    async fn a_registration_without_a_marketplace_uses_the_one_named_before() {
        let server = MockServer::start().await;
        let bearer = registered_body("account");
        mount_json(&server, "/auth/register", 200, bearer).await;
        let token = json!({"device_tokens": [{"actor_access_token": {"token": "token-1"}}]});
        mount_json(&server, "/auth/token", 200, token).await;
        let session = session(&server);
        for (connection, marketplace) in [(None, MARKETPLACE_US), (Some(2), "other")] {
            let named = json!({"type": "Register", "marketplaceId": marketplace});
            let ctx = quiet_context().with_connection_id(connection);
            session.on_message(&ctx, NS_PRIME, &named).await;
        }
        let register = json!({"type": "Register", "deviceId": "phone-1", "actorId": "actor-1",
            "preAuthorizedLinkCode": "link-1"});
        send(&session, register).await;
        let mut state = session.state.lock().await;
        let account = state.account(None, "phone-1").unwrap();
        assert_eq!(account.marketplace_id, MARKETPLACE_US);
    }

    #[tokio::test]
    async fn each_device_uses_the_account_it_registered() {
        let server = MockServer::start().await;
        mount_json(&server, "/auth/register", 200, registered_body("r")).await;
        for token in ["token-1", "token-2"] {
            let actor = token.replace("token", "actor");
            Mock::given(method("POST"))
                .and(path("/auth/token"))
                .and(body_partial_json(json!({"actor_id": actor})))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "device_tokens": [{"actor_access_token": {"token": token}}]
                })))
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetVodPlaybackResources"))
            .respond_with(ResponseTemplate::new(200).set_body_json(vod_url_sets()))
            .mount(&server)
            .await;

        let session = session(&server);
        let register = |n: u8, marketplace: &str| {
            json!({
                "type": "Register",
                "deviceId": format!("cast-device-{n}"),
                "marketplaceId": marketplace,
                "actorId": format!("actor-{n}"),
                "preAuthorizedLinkCode": "link",
            })
        };
        let am_i = |n: u8| json!({"type": "AmIRegistered", "deviceId": format!("cast-device-{n}")});
        let load = |n: u8| {
            load_request(
                "amzn1.dv.gti.example",
                StreamType::Buffered,
                Some(json!({
                    "deviceId": format!("cast-device-{n}"),
                    "playbackEnvelope": {"envelope": "envelope-v1"},
                })),
            )
        };

        // The first device claims the launch credentials' account.
        assert_eq!(send(&session, am_i(1)).await[0].get("error"), None);
        assert_eq!(
            send(&session, am_i(2)).await[0]["error"]["code"],
            "NotRegistered"
        );
        let error = session
            .resolve_media(&quiet_context(), &load(2))
            .await
            .unwrap_err();
        assert_eq!(error.code, MediaResolveCode::AuthRequired);

        send(&session, register(1, MARKETPLACE_ROE_EU)).await;
        send(&session, register(2, MARKETPLACE_US)).await;
        for (n, marketplace) in [(1, MARKETPLACE_ROE_EU), (2, MARKETPLACE_US)] {
            assert_eq!(send(&session, am_i(n)).await[0].get("error"), None);
            session
                .resolve_media(&quiet_context(), &load(n))
                .await
                .unwrap();
            let requests = server.received_requests().await.unwrap();
            let request = requests
                .iter()
                .rfind(|request| request.url.path().ends_with("GetVodPlaybackResources"))
                .unwrap();
            assert_eq!(
                request.headers["authorization"],
                format!("Bearer token-{n}")
            );
            let query: std::collections::HashMap<_, _> =
                request.url.query_pairs().into_owned().collect();
            assert_eq!(query["deviceID"], format!("cast-device-{n}"));
            assert_eq!(query["marketplaceID"], marketplace);
        }
    }

    // -- resolve_media ------------------------------------------------------

    #[tokio::test]
    async fn resolve_media_uses_preload_stream_data() {
        let server = MockServer::start().await;
        fail_envelope_refreshes(&server).await;
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetVodPlaybackResources"))
            .and(body_partial_json(json!({
                "globalParameters": {
                    "deviceCapabilityFamily": "WebPlayer",
                    "playbackEnvelope": "envelope-v1",
                },
                "playbackDataRequest": {},
                "vodPlaybackUrlsRequest": {
                    "device": {
                        "hdcpLevel": "2.2",
                        "maxVideoResolution": "1080p",
                        "streamingTechnologies": {"DASH": {
                            "drmType": "Widevine",
                            "stitchType": "MultiPeriod",
                        }},
                    },
                    "ads": {
                        "mainContentResumeOffsetHintMillis": 0,
                        "playerContractVersion": 1,
                    },
                    "playbackSettingsRequest": {
                        "operatingSystemName": "Android",
                        "titleId": "amzn1.dv.gti.example",
                    },
                },
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(vod_url_sets()))
            .mount(&server)
            .await;

        let session = session(&server);
        let ctx = context(Arc::new(RecordingSender::default()), reqwest::Client::new());
        session
            .preload("amzn1.dv.gti.example", "envelope-v1", Some("corr-1"))
            .await;

        let request = LoadRequest {
            request_id: 1,
            media: MediaInfo {
                duration: Some(120.0),
                metadata: Some(MediaMetadata {
                    title: Some("Episode 1".to_string()),
                    subtitle: Some("Pilot".to_string()),
                    ..MediaMetadata::default()
                }),
                ..media("amzn1.dv.gti.example", StreamType::Buffered, None)
            },
            autoplay: true,
            current_time: 0.0,
            playback_rate: None,
            custom_data: Some(json!({"deviceId": "cast-device-1"})),
        };

        let resolved = session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(resolved.stream_type, StreamType::Buffered);
        assert_eq!(resolved.streams.len(), 2);
        let stream_url = resolved.streams[0].source.as_url().unwrap();
        assert!(stream_url.starts_with("https://cdn.example.com/main.mpd"));
        assert!(stream_url.contains("amznDtid="));
        assert!(stream_url.contains("amznPN=xp"));
        assert!(stream_url.contains("amznPV=ATVGCastReceiver-1.0.7440.0"));
        let segment_query = resolved.streams[0].segment_query.as_deref().unwrap();
        assert!(segment_query.contains("amznDtid="));
        assert!(segment_query.contains("amznPN=xp"));
        let drm = resolved.streams[0].drm.as_ref().unwrap();
        assert_eq!(drm.system, DrmSystem::Widevine);
        assert!(drm
            .license_url
            .contains("/playback/drm-vod/GetWidevineLicense"));
        assert!(drm.license_url.contains("titleId=amzn1.dv.gti.example"));
        assert_eq!(resolved.title.as_deref(), Some("Episode 1"));
        assert_eq!(resolved.subtitle.as_deref(), Some("Pilot"));
        assert_eq!(resolved.duration, Some(120.0));
    }

    #[tokio::test]
    async fn live_titles_use_the_live_pipeline_with_no_dai() {
        let server = MockServer::start().await;
        fail_envelope_refreshes(&server).await;
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetLivePlaybackResources"))
            .and(body_partial_json(json!({
                "globalParameters": {
                    "sessionTrackingMode": "WITH_SESSION_HANDOFF",
                    "playbackEnvelope": "live-envelope-v1",
                    "capabilityDiscriminators": {
                        "displayResolution": {"height": 1080, "width": 1920},
                    },
                },
                "livePlaybackUrlsRequest": {
                    "device": {
                        "hdcpLevel": "2.2",
                        "liveManifestTypes": ["Live"],
                        "maxVideoResolution": "2160p",
                        // The player's own limits.
                        "streamingTechnologies": {"DASH": {
                            "codecs": ["H265", "H264"],
                            "dynamicRangeFormats": ["None"],
                            "frameRates": ["Standard", "High"],
                        }},
                        "playableLiveManifestTypes": {"Live": {
                            "daiSettings": {"supportsDai": "notSupported"},
                        }},
                    },
                    "ads": {"playerContractVersion": 1},
                },
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(live_url_sets("livePlaybackUrls")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/cdp/lumina/playerChromeResources/v1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "resources": {"catalogMetadataV2": {"catalog": {
                    "eventTitle": "Newcastle v Manchester United",
                    "seriesTitle": "Premier League",
                }}}
            })))
            .mount(&server)
            .await;

        let session = session(&server);
        let ctx = context(Arc::new(RecordingSender::default()), reqwest::Client::new());
        let title_id = "amzn1.dv.gti.live-example";
        let request = LoadRequest {
            request_id: 1,
            media: media(
                title_id,
                StreamType::Live,
                Some(MediaMetadata {
                    title: Some(String::new()),
                    subtitle: Some(String::new()),
                    ..MediaMetadata::default()
                }),
            ),
            autoplay: true,
            current_time: 64092211200.0,
            playback_rate: None,
            custom_data: Some(json!({
                "deviceId": "cast-device-live",
                "playbackEnvelope": {"envelope": "live-envelope-v1", "correlationId": "live-corr-1"},
            })),
        };

        let resolved = session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(resolved.stream_type, StreamType::Live);
        assert_eq!(resolved.start_time, 0.0);
        assert!(resolved.streams[0]
            .source
            .as_url()
            .unwrap()
            .starts_with("https://cdn.example.com/live-main.mpd"));
        assert!(resolved.streams[0]
            .drm
            .as_ref()
            .unwrap()
            .license_url
            .contains("/playback/drm/GetWidevineLicense"));
        assert_eq!(
            resolved.title.as_deref(),
            Some("Newcastle v Manchester United")
        );
        assert_eq!(resolved.subtitle.as_deref(), Some("Premier League"));

        // The live session id is stable across loads of the same title.
        let _ = session.resolve_media(&ctx, &request).await.unwrap();
        let session_ids: Vec<_> = bodies(&server, "/playback/prs/GetLivePlaybackResources")
            .await
            .iter()
            .map(|body| body["globalParameters"]["userWatchSessionId"].clone())
            .collect();
        assert_eq!(session_ids.len(), 2);
        assert!(session_ids[0].as_str().is_some_and(|id| !id.is_empty()));
        assert_eq!(session_ids[0], session_ids[1]);
    }

    #[tokio::test]
    async fn linear_envelopes_use_the_live_linear_pipeline() {
        let server = MockServer::start().await;
        fail_envelope_refreshes(&server).await;
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetLiveLinearPlaybackResources"))
            .and(body_partial_json(json!({
                "globalParameters": {
                    "sessionTrackingMode": "WITH_SESSION_HANDOFF",
                    "playbackEnvelope": "linear-envelope-v1",
                },
                "liveLinearPlaybackUrlsRequest": {
                    "device": {
                        "maxVideoResolution": "2160p",
                        "playableLiveManifestTypes": {"Live": {
                            "daiSettings": {"supportsDai": "notSupported"},
                        }},
                    },
                },
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(live_url_sets("liveLinearPlaybackUrls")),
            )
            .mount(&server)
            .await;

        let session = session(&server);
        let ctx = context(Arc::new(RecordingSender::default()), reqwest::Client::new());
        let request = LoadRequest {
            request_id: 1,
            media: media("amzn1.dv.gti.linear-example", StreamType::Buffered, None),
            autoplay: true,
            current_time: 0.0,
            playback_rate: None,
            custom_data: Some(json!({
                "deviceId": "cast-device-live",
                "playbackEnvelope": {
                    "envelope": "linear-envelope-v1",
                    "playbackResourceType": "LINEAR",
                },
            })),
        };

        let resolved = session.resolve_media(&ctx, &request).await.unwrap();
        // A linear channel is a live stream to the player.
        assert_eq!(resolved.stream_type, StreamType::Live);
        assert!(resolved.streams[0]
            .source
            .as_url()
            .unwrap()
            .starts_with("https://cdn.example.com/live-main.mpd"));
        assert!(resolved.streams[0]
            .drm
            .as_ref()
            .unwrap()
            .license_url
            .contains("/playback/drm-linear/GetWidevineLicense"));
    }

    #[tokio::test]
    async fn wrong_api_errors_retry_on_the_demanded_pipeline() {
        let code = "PlaybackEnvelope.WrongApi.UseLiveLinear";
        for body in [
            global_error(code),
            json!({"livePlaybackUrls": {"error": {"code": code}}}),
        ] {
            let server = MockServer::start().await;
            fail_envelope_refreshes(&server).await;
            Mock::given(method("POST"))
                .and(path("/playback/prs/GetLivePlaybackResources"))
                .and(body_partial_json(json!({
                    "globalParameters": {"playbackEnvelope": "sports-envelope-v1"},
                })))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/playback/prs/GetLiveLinearPlaybackResources"))
                .and(body_partial_json(json!({
                    "globalParameters": {
                        "playbackEnvelope": "sports-envelope-v1",
                        "sessionTrackingMode": "WITH_SESSION_HANDOFF",
                    },
                })))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(live_url_sets("liveLinearPlaybackUrls")),
                )
                .mount(&server)
                .await;

            let session = session(&server);
            let ctx = context(Arc::new(RecordingSender::default()), reqwest::Client::new());
            let request = LoadRequest {
                request_id: 1,
                media: media("amzn1.dv.gti.sports", StreamType::Live, None),
                autoplay: true,
                current_time: 0.0,
                playback_rate: None,
                custom_data: Some(json!({
                    "deviceId": "cast-device-live",
                    "playbackEnvelope": {"envelope": "sports-envelope-v1"},
                })),
            };

            let resolved = session.resolve_media(&ctx, &request).await.unwrap();
            assert_eq!(resolved.stream_type, StreamType::Live);
            // The retry flipped the title onto the linear pipeline, which also
            // drives the license endpoint.
            assert!(resolved.streams[0]
                .drm
                .as_ref()
                .unwrap()
                .license_url
                .contains("/playback/drm-linear/GetWidevineLicense"));
        }
    }

    #[tokio::test]
    async fn expired_envelopes_are_refreshed_and_the_request_retried() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/tags/getRefreshedPlaybackEnvelope"))
            .and(body_partial_json(json!({
                "identifiers": {"amzn1.dv.gti.example": "corr-1"},
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(tags_response(
                "amzn1.dv.gti.example",
                "envelope-v2",
                "corr-2",
            )))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/playback/tags/getRefreshedPlaybackEnvelope"))
            .and(body_partial_json(json!({
                "identifiers": {"amzn1.dv.gti.example": "corr-2"},
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(tags_response(
                "amzn1.dv.gti.example",
                "envelope-v3",
                "corr-2",
            )))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetVodPlaybackResources"))
            .and(body_partial_json(json!({
                "globalParameters": {"playbackEnvelope": "envelope-v2"},
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(global_error("PlaybackEnvelope.Expired")),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetVodPlaybackResources"))
            .and(body_partial_json(json!({
                "globalParameters": {"playbackEnvelope": "envelope-v3"},
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(vod_url_sets()))
            .mount(&server)
            .await;

        let session = session(&server);
        let ctx = context(Arc::new(RecordingSender::default()), reqwest::Client::new());
        session
            .preload("amzn1.dv.gti.example", "envelope-v1", Some("corr-1"))
            .await;
        let request = LoadRequest {
            request_id: 1,
            media: media("amzn1.dv.gti.example", StreamType::Buffered, None),
            autoplay: true,
            current_time: 0.0,
            playback_rate: None,
            custom_data: None,
        };

        let resolved = session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(resolved.streams.len(), 2);
        // The refreshed envelope (and its rotated correlation id) stuck.
        assert_eq!(
            stored_envelope(&session, "amzn1.dv.gti.example").await,
            ("envelope-v3".to_string(), Some("corr-2".to_string()))
        );
    }

    #[tokio::test]
    async fn stale_actor_tokens_are_refreshed_before_resolving() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/token"))
            .and(body_partial_json(json!({
                "requested_token_type": "actor_access_token",
                "source_token": "actor-refresh-1",
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "device_tokens": [{
                    "actor_access_token": {"token": "fresh-token", "expires_in": 3600},
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetVodPlaybackResources"))
            .and(header("authorization", "Bearer fresh-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(vod_url_sets()))
            .mount(&server)
            .await;

        let prime_session = session(&server);
        let auth = refreshable_auth(
            "stale-token",
            Some(("account-refresh-1", "actor-refresh-1")),
            Some(now_ms() - 1000),
        );
        prime_session
            .state
            .lock()
            .await
            .store_account(account(None, auth));

        let ctx = context(Arc::new(RecordingSender::default()), reqwest::Client::new());
        let request = LoadRequest {
            request_id: 1,
            media: media("amzn1.dv.gti.example", StreamType::Buffered, None),
            autoplay: true,
            current_time: 0.0,
            playback_rate: None,
            custom_data: Some(json!({
                "playbackEnvelope": {"envelope": "envelope-v1"},
            })),
        };

        prime_session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(session_access_token(&prime_session).await, "fresh-token");
    }

    #[tokio::test]
    async fn a_load_uses_its_own_envelope_over_an_earlier_one() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            "/playback/prs/GetVodPlaybackResources",
            200,
            vod_url_sets(),
        )
        .await;
        let session = session(&server);
        for envelope in ["envelope-v1", "envelope-v2"] {
            let request = load_request(
                "amzn1.dv.gti.example",
                StreamType::Buffered,
                Some(json!({"playbackEnvelope": {"envelope": envelope}})),
            );
            session
                .resolve_media(&quiet_context(), &request)
                .await
                .unwrap();
        }
        let sent: Vec<_> = bodies(&server, "/playback/prs/GetVodPlaybackResources")
            .await
            .iter()
            .map(|body| body["globalParameters"]["playbackEnvelope"].clone())
            .collect();
        assert_eq!(sent, ["envelope-v1", "envelope-v2"]);
    }

    #[tokio::test]
    async fn a_repeated_load_keeps_the_refreshed_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/tags/getRefreshedPlaybackEnvelope"))
            .respond_with(ResponseTemplate::new(200).set_body_json(tags_response(
                "amzn1.dv.gti.example",
                "envelope-v2",
                "corr-2",
            )))
            .expect(1)
            .mount(&server)
            .await;
        mount_json(
            &server,
            "/playback/prs/GetVodPlaybackResources",
            200,
            vod_url_sets(),
        )
        .await;
        let session = session(&server);
        session
            .preload("amzn1.dv.gti.example", "envelope-v1", Some("corr-1"))
            .await;
        let request = load_request(
            "amzn1.dv.gti.example",
            StreamType::Buffered,
            Some(json!({"playbackEnvelope": {"envelope": "envelope-v1"}})),
        );
        for _ in 0..2 {
            session
                .resolve_media(&quiet_context(), &request)
                .await
                .unwrap();
        }
        for body in bodies(&server, "/playback/prs/GetVodPlaybackResources").await {
            assert_eq!(body["globalParameters"]["playbackEnvelope"], "envelope-v2");
        }
    }

    #[tokio::test]
    async fn wrong_api_errors_in_4xx_bodies_also_switch_pipeline() {
        for body in [
            json!({"error": {"code": "PlaybackEnvelope.WrongApi.UseLive"}}),
            global_error("PlaybackEnvelope.WrongApi.UseLive"),
            json!({"message": {"statusCode": "ERROR",
                "body": {"code": "PlaybackEnvelope.WrongApi.UseLive"}}}),
        ] {
            let server = MockServer::start().await;
            mount_json(&server, "/playback/prs/GetVodPlaybackResources", 400, body).await;
            mount_json(
                &server,
                "/playback/prs/GetLivePlaybackResources",
                200,
                live_url_sets("livePlaybackUrls"),
            )
            .await;
            let request = load_request(
                "amzn1.dv.gti.example",
                StreamType::Buffered,
                Some(json!({"playbackEnvelope": {"envelope": "envelope-v1"}})),
            );
            let resolved = session(&server)
                .resolve_media(&quiet_context(), &request)
                .await
                .unwrap();
            assert_eq!(resolved.stream_type, StreamType::Live);
        }
    }

    #[tokio::test]
    async fn auth_failures_keep_their_meaning_whatever_the_body() {
        for body in [
            json!({}),
            json!({"error": {"code": "Denied"}}),
            global_error("Denied"),
        ] {
            let server = MockServer::start().await;
            mount_json(&server, "/playback/prs/GetVodPlaybackResources", 403, body).await;
            let request = load_request(
                "amzn1.dv.gti.example",
                StreamType::Buffered,
                Some(json!({"playbackEnvelope": {"envelope": "envelope-v1"}})),
            );
            let error = session(&server)
                .resolve_media(&quiet_context(), &request)
                .await
                .unwrap_err();
            assert_eq!(error.code, MediaResolveCode::AccessDenied);
        }
    }

    /// The service rotates the correlation id, so a retry cannot refresh with
    /// the sender's original one.
    #[tokio::test]
    async fn a_failed_load_keeps_the_envelope_it_refreshed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/tags/getRefreshedPlaybackEnvelope"))
            .respond_with(ResponseTemplate::new(200).set_body_json(tags_response(
                "amzn1.dv.gti.example",
                "envelope-v2",
                "corr-2",
            )))
            .mount(&server)
            .await;
        mount_json(
            &server,
            "/playback/prs/GetVodPlaybackResources",
            503,
            json!({}),
        )
        .await;
        let request = load_request(
            "amzn1.dv.gti.example",
            StreamType::Buffered,
            Some(json!({"playbackEnvelope":
                {"envelope": "envelope-v1", "correlationId": "corr-1"}})),
        );
        let session = session(&server);
        session
            .resolve_media(&quiet_context(), &request)
            .await
            .unwrap_err();
        assert_eq!(
            stored_envelope(&session, "amzn1.dv.gti.example").await.1,
            Some("corr-2".to_string())
        );
        let title = stored_title(&session, "amzn1.dv.gti.example").await;
        assert_expires_in(title.envelope.current().expires_at, 1_000_000_000.0);
    }

    #[tokio::test]
    async fn the_envelope_and_device_id_are_not_echoed_in_media_custom_data() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            "/playback/prs/GetVodPlaybackResources",
            200,
            vod_url_sets(),
        )
        .await;
        let request = load_request(
            "amzn1.dv.gti.example",
            StreamType::Buffered,
            Some(json!({
                "deviceId": "cast-device-1",
                "playbackEnvelope": {"envelope": "envelope-v1"},
                "clientVersion": "1.2",
            })),
        );
        let resolved = session(&server)
            .resolve_media(&quiet_context(), &request)
            .await
            .unwrap();
        assert_eq!(resolved.custom_data, Some(json!({"clientVersion": "1.2"})));
    }

    #[tokio::test]
    async fn a_stalled_metadata_lookup_does_not_hold_up_playback() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            "/playback/prs/GetVodPlaybackResources",
            200,
            vod_url_sets(),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/cdp/lumina/playerChromeResources/v1"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
            .mount(&server)
            .await;
        let request = load_request(
            "amzn1.dv.gti.example",
            StreamType::Buffered,
            Some(json!({"playbackEnvelope": {"envelope": "envelope-v1"}})),
        );
        let session = session(&server);
        let ctx = quiet_context();
        let resolved = tokio::time::timeout(
            METADATA_TIMEOUT - Duration::from_millis(500),
            session.resolve_media(&ctx, &request),
        )
        .await
        .expect("the load must not wait for the metadata response")
        .unwrap();
        assert_eq!(resolved.title, None);

        // With a title, the load does not wait for metadata.
        let mut request = request;
        request.media.metadata = Some(serde_json::from_value(json!({"title": "Example"})).unwrap());
        // Several attempts, because a busy machine can be as slow as the wait.
        let mut resolved = None;
        for _ in 0..10 {
            let load = session.resolve_media(&ctx, &request);
            if let Ok(media) = tokio::time::timeout(METADATA_GRACE, load).await {
                resolved = Some(media.unwrap());
                break;
            }
        }
        let resolved = resolved.expect("the load must not wait for a subtitle");
        assert_eq!(resolved.title.as_deref(), Some("Example"));
    }

    #[tokio::test]
    async fn a_refresh_in_flight_does_not_undo_a_new_registration() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(200))
                    .set_body_json(json!({
                        "device_tokens": [{"actor_access_token": {"token": "old-refreshed"}}]
                    })),
            )
            .mount(&server)
            .await;
        let session = session(&server);
        let old = refreshable_auth("old", Some(("account", "actor")), Some(0));
        let store = |auth| async {
            let mut state = session.state.lock().await;
            state.store_account(account(Some("cast-device-1"), auth));
        };
        store(old.clone()).await;
        let (token, ()) = tokio::join!(session.access_token(&old), store(test_auth("new")));
        assert_eq!(token, "old-refreshed");
        assert_eq!(session_access_token(&session).await, "new");
    }

    #[tokio::test]
    async fn a_rejected_token_is_refreshed_for_loads_and_licenses() {
        let server = MockServer::start().await;
        for path_name in [
            "/playback/prs/GetVodPlaybackResources",
            "/playback/drm-vod/GetWidevineLicense",
        ] {
            Mock::given(method("POST"))
                .and(path(path_name))
                .and(header("authorization", "Bearer revoked"))
                .respond_with(ResponseTemplate::new(401))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetVodPlaybackResources"))
            .and(header("authorization", "Bearer fresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(vod_url_sets()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/playback/drm-vod/GetWidevineLicense"))
            .and(header("authorization", "Bearer fresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(license_body(b"license")))
            .mount(&server)
            .await;
        mount_json(
            &server,
            "/auth/token",
            200,
            json!({"device_tokens": [{"actor_access_token": {"token": "fresh"}}]}),
        )
        .await;

        let revoked = || refreshable_auth("revoked", Some(("account", "actor")), None);
        let (session, license_url) = licensed_session(&server, ContentKind::Vod).await;
        // The load being licensed and the next load use separate accounts, so
        // each has to recover on its own.
        {
            let mut state = session.state.lock().await;
            let load = state.loads.pop_back().unwrap();
            state.store_load(ResolvedLoad {
                license_url: license_url.clone(),
                identity: load.identity.clone(),
                auth: revoked(),
                title: load.title.clone(),
                kind: ContentKind::Vod,
                session_handoff_token: None,
            });
            state.store_account(account(None, revoked()));
        }
        assert_eq!(
            resolve_license_for(&session, &license_url).await.status,
            200
        );
        let request = load_request(LICENSED_TITLE, StreamType::Buffered, None);
        session
            .resolve_media(&quiet_context(), &request)
            .await
            .unwrap();
    }

    /// A `LOAD` can add what the `Preload` of the same envelope left out.
    #[tokio::test]
    async fn completing_an_envelope_keeps_what_was_refreshed() {
        let mut state = PrimeState::new();
        let envelope = |resource_type: Option<&str>| PreloadEnvelope {
            envelope: "envelope-v1".to_string(),
            correlation_id: Some("corr-1".to_string()),
            playback_resource_type: resource_type.map(str::to_string),
        };
        let preloaded = state.supply_title(None, None, "title", envelope(None));
        let refreshed = |envelope| async move {
            Some(EnvelopeState {
                playback_envelope: "envelope-v2".to_string(),
                ..envelope
            })
        };
        assert!(preloaded.envelope.refresh(|_| true, refreshed).await);
        let loaded = state.supply_title(None, None, "title", envelope(Some("LINEAR")));
        assert_eq!(
            loaded.sender.playback_resource_type.as_deref(),
            Some("LINEAR")
        );
        assert_eq!(loaded.envelope.current().playback_envelope, "envelope-v2");
    }

    #[tokio::test]
    async fn the_stream_quality_setting_reaches_the_request() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            "/playback/prs/GetVodPlaybackResources",
            200,
            vod_url_sets(),
        )
        .await;
        let request = load_request(
            "amzn1.dv.gti.example",
            StreamType::Buffered,
            Some(json!({"playbackEnvelope": {"envelope": "envelope-v1"}})),
        );
        let session = session(&server);
        for (value, resolution) in [("auto", "1080p"), ("highest", "2160p")] {
            let value = SettingValue::String(value.to_string());
            let ctx = quiet_context().with_settings(AppSettingsReader::fixed(
                "primevideo",
                [("stream_quality".to_string(), value)].into(),
            ));
            session.resolve_media(&ctx, &request).await.unwrap();
            let sent = bodies(&server, "/playback/prs/GetVodPlaybackResources").await;
            assert_eq!(
                sent.last().unwrap()["vodPlaybackUrlsRequest"]["device"]["maxVideoResolution"],
                resolution
            );
        }
    }

    /// The hub aborts a load that a newer one replaces. The service has rotated
    /// the correlation id by then, so the refresh result must not be lost.
    #[tokio::test]
    async fn a_cancelled_load_keeps_the_envelope_being_refreshed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/tags/getRefreshedPlaybackEnvelope"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(200))
                    .set_body_json(tags_response(
                        "amzn1.dv.gti.example",
                        "envelope-v2",
                        "corr-2",
                    )),
            )
            .mount(&server)
            .await;
        let session = session(&server);
        let request = load_request(
            "amzn1.dv.gti.example",
            StreamType::Buffered,
            Some(json!({"playbackEnvelope":
                {"envelope": "envelope-v1", "correlationId": "corr-1"}})),
        );
        let ctx = quiet_context();
        let cancelled = tokio::time::timeout(
            Duration::from_millis(50),
            session.resolve_media(&ctx, &request),
        );
        assert!(cancelled.await.is_err());

        tokio::time::timeout(Duration::from_secs(10), async {
            while stored_envelope(&session, "amzn1.dv.gti.example").await.0 != "envelope-v2" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the refresh must finish without the load");
    }

    #[tokio::test]
    async fn a_stalled_early_refresh_does_not_hold_up_playback() {
        let server = MockServer::start().await;
        for refresh in ["/auth/token", "/playback/tags/getRefreshedPlaybackEnvelope"] {
            Mock::given(method("POST"))
                .and(path(refresh))
                .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
                .expect(1)
                .mount(&server)
                .await;
        }
        mount_json(
            &server,
            "/playback/prs/GetVodPlaybackResources",
            200,
            vod_url_sets(),
        )
        .await;
        let request = load_request(
            "amzn1.dv.gti.example",
            StreamType::Buffered,
            Some(json!({"playbackEnvelope":
                {"envelope": "envelope-v1", "correlationId": "corr-1"}})),
        );
        let session = session(&server);
        let expiring = refreshable_auth("token", Some(("account", "actor")), Some(now_ms()));
        session
            .state
            .lock()
            .await
            .store_account(account(None, expiring));
        let ctx = quiet_context();
        let resolved = session.resolve_media(&ctx, &request);
        tokio::time::timeout(vibecast_sdk::EARLY_REFRESH_TIMEOUT * 3, resolved)
            .await
            .expect("playback must not wait for the refresh")
            .unwrap();
    }

    #[tokio::test]
    async fn a_token_that_is_rejected_again_after_a_refresh_fails_the_load() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/prs/GetVodPlaybackResources"))
            .respond_with(ResponseTemplate::new(401))
            .expect(2)
            .mount(&server)
            .await;
        let token = json!({"device_tokens": [{"actor_access_token": {"token": "fresh"}}]});
        Mock::given(method("POST"))
            .and(path("/auth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token))
            .expect(1)
            .mount(&server)
            .await;
        let session = session(&server);
        let revoked = refreshable_auth("revoked", Some(("account", "actor")), None);
        let stored = account(None, revoked);
        session.state.lock().await.store_account(stored);
        session.preload("title", "envelope-v1", None).await;
        let request = load_request("title", StreamType::Buffered, None);
        let ctx = quiet_context();
        let load = session.resolve_media(&ctx, &request);
        let result = tokio::time::timeout(Duration::from_secs(5), load).await;
        assert!(result.expect("the load must not retry forever").is_err());
    }

    /// Without an accepted token the envelope cannot be refreshed either.
    #[tokio::test]
    async fn an_envelope_and_a_token_that_are_both_rejected_are_both_refreshed() {
        for code in ["PlaybackEnvelope.Expired", "PlaybackEnvelope.Invalid"] {
            let server = MockServer::start().await;
            let tags = "/playback/tags/getRefreshedPlaybackEnvelope";
            let refreshed = tags_response("title", "envelope-v2", "corr-1");
            Mock::given(method("POST"))
                .and(path(tags))
                .and(header("authorization", "Bearer fresh"))
                .respond_with(ResponseTemplate::new(200).set_body_json(refreshed))
                .mount(&server)
                .await;
            mount_json(&server, tags, 401, json!({})).await;
            let token = json!({"device_tokens": [{"actor_access_token": {"token": "fresh"}}]});
            mount_json(&server, "/auth/token", 200, token).await;
            let vod = "/playback/prs/GetVodPlaybackResources";
            let accepted = json!({"globalParameters": {"playbackEnvelope": "envelope-v2"}});
            Mock::given(method("POST"))
                .and(path(vod))
                .and(body_partial_json(accepted))
                .respond_with(ResponseTemplate::new(200).set_body_json(vod_url_sets()))
                .mount(&server)
                .await;
            mount_json(&server, vod, 200, global_error(code)).await;

            let session = session(&server);
            let revoked = refreshable_auth("revoked", Some(("account", "actor")), None);
            session
                .state
                .lock()
                .await
                .store_account(account(None, revoked));
            session
                .preload("title", "envelope-v1", Some("corr-1"))
                .await;
            let request = load_request("title", StreamType::Buffered, None);
            let resolved = session.resolve_media(&quiet_context(), &request).await;
            assert_eq!(resolved.unwrap().streams.len(), 2);
        }
    }

    #[tokio::test]
    async fn the_api_client_keeps_no_cookies_and_stays_on_its_host() {
        let server = MockServer::start().await;
        let other = MockServer::start().await;
        let cookie = ResponseTemplate::new(200).insert_header("set-cookie", "id=a");
        let away = format!("{}/target", other.uri());
        let redirect = ResponseTemplate::new(307).insert_header("location", away.as_str());
        for (from, response) in [("/cookie", cookie), ("/redirect", redirect)] {
            Mock::given(path(from))
                .respond_with(response)
                .mount(&server)
                .await;
        }
        let http = http_client(&quiet_context(), true).unwrap();
        for _ in 0..2 {
            let url = format!("{}/cookie", server.uri());
            http.get(url).send().await.unwrap();
        }
        let url = format!("{}/redirect", server.uri());
        assert!(http.post(url).body("secret").send().await.is_err());
        let requests = server.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| !r.headers.contains_key("cookie")));
        assert!(other.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_envelope_that_is_rejected_again_after_a_refresh_fails_the_load() {
        let server = MockServer::start().await;
        let vod = "/playback/prs/GetVodPlaybackResources";
        let rejected = global_error("PlaybackEnvelope.Expired");
        mount_json(&server, vod, 200, rejected).await;
        let tags = tags_response("title", "envelope-v2", "corr-1");
        mount_json(
            &server,
            "/playback/tags/getRefreshedPlaybackEnvelope",
            200,
            tags,
        )
        .await;
        let session = session(&server);
        session
            .preload("title", "envelope-v1", Some("corr-1"))
            .await;
        let request = load_request("title", StreamType::Buffered, None);
        let ctx = quiet_context();
        let load = session.resolve_media(&ctx, &request);
        let result = tokio::time::timeout(Duration::from_secs(5), load).await;
        assert!(result.expect("the load must not retry forever").is_err());
    }

    /// A refreshed envelope is not refreshed again only because the service
    /// does not say when it expires.
    #[tokio::test]
    async fn an_envelope_of_unknown_expiry_is_refreshed_once() {
        let server = MockServer::start().await;
        let mut tags = tags_response("title", "envelope-v2", "corr-1");
        tags["response"]["title"]["playbackExperience"]
            .as_object_mut()
            .unwrap()
            .remove("expiryTime");
        let vod = "/playback/prs/GetVodPlaybackResources";
        mount_json(&server, vod, 200, vod_url_sets()).await;
        mount_json(
            &server,
            "/playback/tags/getRefreshedPlaybackEnvelope",
            200,
            tags,
        )
        .await;
        let session = session(&server);
        session
            .preload("title", "envelope-v1", Some("corr-1"))
            .await;
        let request = load_request("title", StreamType::Buffered, None);
        for _ in 0..2 {
            let ctx = quiet_context();
            session.resolve_media(&ctx, &request).await.unwrap();
        }
        let requests = server.received_requests().await.unwrap();
        let refreshes = requests
            .iter()
            .filter(|r| r.url.path() == "/playback/tags/getRefreshedPlaybackEnvelope");
        assert_eq!(refreshes.count(), 1);
    }

    #[tokio::test]
    async fn a_response_that_is_too_large_is_refused() {
        let server = MockServer::start().await;
        let padding = "x".repeat(5 * 1024 * 1024);
        let mut body = vod_url_sets();
        body["padding"] = json!(padding);
        let vod = "/playback/prs/GetVodPlaybackResources";
        mount_json(&server, vod, 200, body).await;
        let session = session(&server);
        session.preload("title", "envelope-v1", None).await;
        let request = load_request("title", StreamType::Buffered, None);
        let result = session.resolve_media(&quiet_context(), &request).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn preloaded_titles_are_bounded() {
        let server = MockServer::start().await;
        let session = session(&server);
        for index in 0..=MAX_TITLES {
            session
                .preload(&format!("title-{index}"), "envelope-v1", None)
                .await;
        }
        let state = session.state.lock().await;
        assert_eq!(state.titles.len(), MAX_TITLES);
        assert!(state.stored_title(None, None, "title-0").is_none());
        assert!(state.stored_title(None, None, "title-1").is_some());
    }

    // -- resolve_license ----------------------------------------------------

    const LICENSED_TITLE: &str = "amzn1.dv.gti.example";

    /// A session with one resolved load, and that load's license URL.
    async fn licensed_session(server: &MockServer, kind: ContentKind) -> (PrimeSession, String) {
        licensed_session_with(server, kind, None, Some(now_ms() + 3_600_000)).await
    }

    async fn licensed_session_with(
        server: &MockServer,
        kind: ContentKind,
        correlation_id: Option<&str>,
        envelope_expires_at: Option<i64>,
    ) -> (PrimeSession, String) {
        let prime_session = session(server);
        let license_url = prime_session.base_api().widevine_license_url(
            kind,
            "cast-device-1",
            MARKETPLACE_ROE_EU,
            LICENSED_TITLE,
            "en_US",
        );
        let envelope = PreloadEnvelope {
            envelope: "envelope-v1".to_string(),
            correlation_id: correlation_id.map(str::to_string),
            playback_resource_type: None,
        };
        {
            let mut state = prime_session.state.lock().await;
            let title = state.supply_title(None, None, LICENSED_TITLE, envelope);
            let refreshed = move |envelope| async move {
                Some(EnvelopeState {
                    expires_at: envelope_expires_at,
                    ..envelope
                })
            };
            assert!(title.envelope.refresh(|_| true, refreshed).await);
            let auth = state.accounts.back().unwrap().auth.clone();
            state.store_load(ResolvedLoad {
                license_url: license_url.clone(),
                identity: LoadIdentity {
                    title_id: LICENSED_TITLE.to_string(),
                    device_id: "cast-device-1".to_string(),
                    marketplace_id: MARKETPLACE_ROE_EU.to_string(),
                    locale: "en_US".to_string(),
                },
                auth,
                title,
                kind,
                session_handoff_token: Some("handoff-1".to_string()),
            });
        }
        (prime_session, license_url)
    }

    async fn resolve_license_for(session: &PrimeSession, license_url: &str) -> LicenseResponse {
        session
            .resolve_license(
                &quiet_context(),
                LicenseRequest {
                    session_id: "sess-1".to_string(),
                    body: b"abc".to_vec(),
                    content_type: "application/octet-stream".to_string(),
                    route_id: Some("r0".to_string()),
                    headers: vibecast_sdk::HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".to_string(),
                    system: DrmSystem::Widevine,
                    upstream_url: license_url.to_string(),
                    headers: vibecast_sdk::HeaderMap::new(),
                },
                &NoopForwarder,
            )
            .await
    }

    fn license_body(license: &[u8]) -> Value {
        json!({"widevineLicense": {"license": BASE64.encode(license)}})
    }

    /// The `/auth/register` response with the account's refresh token.
    fn registered_body(refresh_token: &str) -> Value {
        json!({"response": {"success": {"tokens": {"bearer": {"refresh_token": refresh_token}}}}})
    }

    async fn fail_envelope_refreshes(server: &MockServer) {
        let endpoint = "/playback/tags/getRefreshedPlaybackEnvelope";
        mount_json(server, endpoint, 500, json!({})).await;
    }

    async fn mount_json(server: &MockServer, endpoint: &str, status: u16, body: Value) {
        Mock::given(method("POST"))
            .and(path(endpoint))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_resolved_load_can_be_licensed_with_the_url_it_returned() {
        let server = MockServer::start().await;
        let vod = "/playback/prs/GetVodPlaybackResources";
        mount_json(&server, vod, 200, vod_url_sets()).await;
        Mock::given(method("POST"))
            .and(path("/playback/drm-vod/GetWidevineLicense"))
            .and(body_partial_json(
                json!({"sessionHandoffToken": "handoff-1"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "widevineLicense": {"license": BASE64.encode(b"license-bytes")}
            })))
            .mount(&server)
            .await;
        let session = session(&server);
        session.preload("title", "envelope-v1", None).await;
        let request = load_request("title", StreamType::Buffered, None);
        let media = session.resolve_media(&quiet_context(), &request).await;
        let drm = media.unwrap().streams[0].drm.clone().unwrap();
        let response = resolve_license_for(&session, &drm.license_url).await;
        assert_eq!(response.body, b"license-bytes");
    }

    #[tokio::test]
    async fn the_oldest_marketplace_is_dropped() {
        let server = MockServer::start().await;
        let session = session(&server);
        for connection in 0..=MAX_ACCOUNTS as u64 {
            let ctx = quiet_context().with_connection_id(Some(connection));
            let register = json!({"type": "Register", "marketplaceId": MARKETPLACE_ROE_EU});
            session.on_message(&ctx, NS_PRIME, &register).await;
        }
        let state = session.state.lock().await;
        assert_eq!(state.marketplaces.len(), MAX_ACCOUNTS);
        assert_eq!(state.marketplaces[0].0, Some(1));
    }

    #[tokio::test]
    async fn resolve_license_uses_prime_api() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/drm-vod/GetWidevineLicense"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "widevineLicense": {"license": BASE64.encode(b"license-bytes")}
            })))
            .mount(&server)
            .await;

        let (session, license_url) = licensed_session(&server, ContentKind::Vod).await;
        let response = resolve_license_for(&session, &license_url).await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"license-bytes");
    }

    #[tokio::test]
    async fn resolve_license_live_uses_live_license_mode() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/drm/GetWidevineLicense"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "widevineLicense": {"license": BASE64.encode(b"live-license-bytes")}
            })))
            .mount(&server)
            .await;

        let (session, license_url) = licensed_session(&server, ContentKind::Live).await;
        let response = resolve_license_for(&session, &license_url).await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"live-license-bytes");
    }

    #[tokio::test]
    async fn resolve_license_linear_uses_linear_license_mode() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/drm-linear/GetWidevineLicense"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "widevineLicense": {"license": BASE64.encode(b"linear-license-bytes")}
            })))
            .mount(&server)
            .await;

        let (session, license_url) = licensed_session(&server, ContentKind::Linear).await;
        let response = resolve_license_for(&session, &license_url).await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"linear-license-bytes");
    }

    #[tokio::test]
    async fn stale_envelopes_are_refreshed_before_licensing() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/tags/getRefreshedPlaybackEnvelope"))
            .respond_with(ResponseTemplate::new(200).set_body_json(tags_response(
                "amzn1.dv.gti.example",
                "envelope-fresh",
                "corr-1",
            )))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/playback/drm-vod/GetWidevineLicense"))
            .and(body_partial_json(json!({
                "playbackEnvelope": "envelope-fresh",
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "widevineLicense": {"license": BASE64.encode(b"license-bytes")}
            })))
            .mount(&server)
            .await;

        let (session, license_url) = licensed_session_with(
            &server,
            ContentKind::Vod,
            Some("corr-1"),
            Some(now_ms() - 1000),
        )
        .await;

        let response = resolve_license_for(&session, &license_url).await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"license-bytes");
        // The refreshed envelope is persisted for later renewals.
        assert_eq!(
            stored_envelope(&session, LICENSED_TITLE).await.0,
            "envelope-fresh"
        );
    }

    struct NoopForwarder;

    #[async_trait]
    impl LicenseForwarder for NoopForwarder {
        async fn forward(&self, _request: LicenseRequest, _route: LicenseRoute) -> LicenseResponse {
            LicenseResponse {
                body: Vec::new(),
                content_type: "application/octet-stream".to_string(),
                status: 500,
            }
        }
    }

    #[tokio::test]
    async fn license_requests_carry_the_challenge_and_the_loads_credentials() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/drm/GetWidevineLicense"))
            .and(header("authorization", "Bearer actor-token"))
            .and(query_param("deviceID", "cast-device-1"))
            .and(query_param("marketplaceID", MARKETPLACE_ROE_EU))
            .and(body_partial_json(json!({
                "playbackEnvelope": "envelope-v1",
                "licenseChallenge": BASE64.encode(b"abc"),
                "sessionHandoffToken": "handoff-1",
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(license_body(b"license")))
            .mount(&server)
            .await;
        mount_json(&server, "/auth/register", 200, registered_body("other")).await;
        mount_json(
            &server,
            "/auth/token",
            200,
            json!({"device_tokens": [{"actor_access_token": {"token": "other-token"}}]}),
        )
        .await;

        let (session, license_url) = licensed_session(&server, ContentKind::Live).await;
        assert_eq!(
            resolve_license_for(&session, &license_url).await.status,
            200
        );

        // Another sender's messages do not change the playing load's identity,
        // pipeline, or handoff token.
        for message in [
            json!({
                "type": "Register",
                "deviceId": "cast-device-2",
                "marketplaceId": MARKETPLACE_US,
                "actorId": "actor-2",
                "preAuthorizedLinkCode": "link-2",
            }),
            json!({
                "type": "Preload",
                "contentId": LICENSED_TITLE,
                "playbackEnvelope": {"envelope": "envelope-other"},
            }),
        ] {
            assert_eq!(send(&session, message).await[0].get("error"), None);
        }
        assert_eq!(session_access_token(&session).await, "other-token");
        assert_eq!(
            resolve_license_for(&session, &license_url).await.status,
            200
        );
        assert_eq!(
            resolve_license_for(&session, "https://example.com/other")
                .await
                .status,
            409
        );
    }

    #[tokio::test]
    async fn envelopes_rejected_by_the_license_service_are_replaced_for_later_renewals() {
        // The `globalError` body arrives with either status.
        for status in [200, 400] {
            let server = MockServer::start().await;
            mount_json(
                &server,
                "/playback/tags/getRefreshedPlaybackEnvelope",
                200,
                tags_response(LICENSED_TITLE, "envelope-v2", "corr-2"),
            )
            .await;
            Mock::given(method("POST"))
                .and(path("/playback/drm-vod/GetWidevineLicense"))
                .and(body_partial_json(
                    json!({"playbackEnvelope": "envelope-v2"}),
                ))
                .respond_with(ResponseTemplate::new(200).set_body_json(license_body(b"license")))
                .mount(&server)
                .await;
            mount_json(
                &server,
                "/playback/drm-vod/GetWidevineLicense",
                status,
                global_error("PlaybackEnvelope.Expired"),
            )
            .await;

            let (session, license_url) = licensed_session_with(
                &server,
                ContentKind::Vod,
                Some("corr-1"),
                Some(now_ms() + 3_600_000),
            )
            .await;
            for _ in 0..2 {
                assert_eq!(
                    resolve_license_for(&session, &license_url).await.body,
                    b"license"
                );
            }
            let sent: Vec<_> = bodies(&server, "/playback/drm-vod/GetWidevineLicense")
                .await
                .iter()
                .map(|body| body["playbackEnvelope"].clone())
                .collect();
            assert_eq!(sent, ["envelope-v1", "envelope-v2", "envelope-v2"]);
            assert_eq!(
                stored_envelope(&session, LICENSED_TITLE).await,
                ("envelope-v2".to_string(), Some("corr-2".to_string()))
            );
        }
    }

    #[tokio::test]
    async fn concurrent_renewals_share_one_envelope_refresh() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/tags/getRefreshedPlaybackEnvelope"))
            .respond_with(ResponseTemplate::new(200).set_body_json(tags_response(
                LICENSED_TITLE,
                "envelope-v2",
                "corr-2",
            )))
            .expect(1)
            .mount(&server)
            .await;
        mount_json(
            &server,
            "/playback/drm-vod/GetWidevineLicense",
            200,
            license_body(b"license"),
        )
        .await;

        let (session, license_url) =
            licensed_session_with(&server, ContentKind::Vod, Some("corr-1"), None).await;
        let (first, second) = tokio::join!(
            resolve_license_for(&session, &license_url),
            resolve_license_for(&session, &license_url),
        );
        assert_eq!((first.status, second.status), (200, 200));
    }

    /// With the refresh endpoint stalled, a second renewal must not wait out
    /// its own attempt after waiting for the first one's.
    #[tokio::test]
    async fn concurrent_renewals_share_a_failed_envelope_refresh() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/playback/tags/getRefreshedPlaybackEnvelope"))
            .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_millis(200)))
            .expect(1)
            .mount(&server)
            .await;
        mount_json(
            &server,
            "/playback/drm-vod/GetWidevineLicense",
            200,
            license_body(b"license"),
        )
        .await;

        let (session, license_url) =
            licensed_session_with(&server, ContentKind::Vod, Some("corr-1"), None).await;
        let (first, second) = tokio::join!(
            resolve_license_for(&session, &license_url),
            resolve_license_for(&session, &license_url),
        );
        assert_eq!((first.status, second.status), (200, 200));
    }

    // -- error text ---------------------------------------------------------

    #[tokio::test]
    async fn registration_failures_reach_the_sender_without_the_response_body() {
        // A token as a bare string is a shape error whose serde message
        // quotes the value.
        for (status, body) in [
            (
                200,
                json!({"device_tokens": [{"actor_access_token": "secret-token"}]}),
            ),
            (400, json!({"detail": "secret-token"})),
            (
                400,
                json!({"error": {"code": "Denied", "message": "secret-token"}}),
            ),
        ] {
            let server = MockServer::start().await;
            mount_json(&server, "/auth/register", 200, registered_body("r")).await;
            mount_json(&server, "/auth/token", status, body).await;

            let session = session(&server);
            let replies = send(
                &session,
                json!({
                    "type": "Register",
                    "deviceId": "cast-device-1",
                    "actorId": "actor-1",
                    "preAuthorizedLinkCode": "link-1",
                }),
            )
            .await;
            assert_eq!(replies[0]["error"]["code"], "gcast.register.failure");
            assert!(!replies[0].to_string().contains("secret-token"));
            // The earlier account stays registered.
            assert_eq!(session_access_token(&session).await, "actor-token");
        }
    }

    // -- helpers ------------------------------------------------------------

    impl PrimeSession {
        /// Preload an envelope through the custom namespace.
        async fn preload(&self, content_id: &str, envelope: &str, correlation_id: Option<&str>) {
            let replies = send(
                self,
                json!({
                    "type": "Preload",
                    "contentId": content_id,
                    "playbackEnvelope": {
                        "envelope": envelope,
                        "correlationId": correlation_id,
                    },
                }),
            )
            .await;
            assert_eq!(replies, [json!({"type": "PreloadResponse"})]);
        }
    }

    #[test]
    fn the_default_url_set_comes_first_without_duplicates() {
        let url_set = |id: &str, url: &str| PlaybackUrlSetPayload {
            url_set_id: id.to_string(),
            url: Some(url.to_string()),
        };
        let resources = PrimePlaybackResources {
            default_url_set_id: Some("main".to_string()),
            url_sets: vec![
                url_set("x", "u1"),
                url_set("a", "u2"),
                url_set("empty", ""),
                url_set("main", "u2"),
            ],
            ..PrimePlaybackResources::default()
        };
        assert_eq!(ordered_url_sets(&resources), ["u2", "u1"]);
    }

    #[tokio::test]
    async fn envelope_refresh_non_auth_failure_does_not_refresh_token() {
        for correlation_id in [Some("corr-1"), None] {
            let server = MockServer::start().await;
            let tags = "/playback/tags/getRefreshedPlaybackEnvelope";
            mount_json(&server, tags, 500, json!({})).await;
            let token = json!({"device_tokens": [{"actor_access_token": {"token": "fresh"}}]});
            mount_json(&server, "/auth/token", 200, token).await;
            let vod = "/playback/prs/GetVodPlaybackResources";
            mount_json(&server, vod, 200, global_error("PlaybackEnvelope.Expired")).await;

            let session = session(&server);
            let auth = refreshable_auth("still-valid", Some(("account", "actor")), None);
            session
                .state
                .lock()
                .await
                .store_account(account(None, auth));
            session
                .preload("title", "envelope-v1", correlation_id)
                .await;
            let request = load_request("title", StreamType::Buffered, None);
            assert!(session
                .resolve_media(&quiet_context(), &request)
                .await
                .is_err());

            let requests = server.received_requests().await.unwrap();
            assert!(
                requests.iter().all(|r| r.url.path() != "/auth/token"),
                "must not rotate token when correlation_id={correlation_id:?}"
            );
            if correlation_id.is_none() {
                assert!(requests.iter().all(|r| r.url.path() != tags));
            }
        }
    }

    #[tokio::test]
    async fn concurrent_envelope_and_token_rejection_recovers_both_callers() {
        let server = MockServer::start().await;
        let tags = "/playback/tags/getRefreshedPlaybackEnvelope";
        let refreshed = tags_response("title", "envelope-v2", "corr-1");
        Mock::given(method("POST"))
            .and(path(tags))
            .and(header("authorization", "Bearer fresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(refreshed))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(tags))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(json!({}))
                    .set_delay(Duration::from_millis(80)),
            )
            .mount(&server)
            .await;
        let token = json!({"device_tokens": [{"actor_access_token": {"token": "fresh"}}]});
        mount_json(&server, "/auth/token", 200, token).await;
        let vod = "/playback/prs/GetVodPlaybackResources";
        let accepted = json!({"globalParameters": {"playbackEnvelope": "envelope-v2"}});
        Mock::given(method("POST"))
            .and(path(vod))
            .and(body_partial_json(accepted))
            .respond_with(ResponseTemplate::new(200).set_body_json(vod_url_sets()))
            .mount(&server)
            .await;
        mount_json(&server, vod, 200, global_error("PlaybackEnvelope.Expired")).await;

        let session = session(&server);
        let revoked = refreshable_auth("revoked", Some(("account", "actor")), None);
        session
            .state
            .lock()
            .await
            .store_account(account(None, revoked));
        session
            .preload("title", "envelope-v1", Some("corr-1"))
            .await;
        let request = load_request("title", StreamType::Buffered, None);
        let (ctx_a, ctx_b) = (quiet_context(), quiet_context());
        let (a, b) = tokio::join!(
            session.resolve_media(&ctx_a, &request),
            session.resolve_media(&ctx_b, &request),
        );
        assert_eq!(a.unwrap().streams.len(), 2);
        assert_eq!(b.unwrap().streams.len(), 2);
    }

    #[test]
    fn helper_normalizes_locale() {
        assert_eq!(
            extract_locale(Some(&json!({"locale": "sv-SE"}))).as_deref(),
            Some("sv_SE")
        );
    }
}

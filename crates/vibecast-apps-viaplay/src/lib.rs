//! Bundled Viaplay app.
//!
//! `ViaplaySession` holds its mutable auth / playback state behind a
//! `tokio::Mutex`. The auth flow, device-code polling included, runs on
//! cancellable tasks owned by a [`TaskTracker`]; session teardown cancels them
//! and waits for them to end.

#![forbid(unsafe_code)]

mod api;
mod models;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::{watch, Mutex, MutexGuard, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use vibecast_sdk::{
    hardened_client_builder, normalize_stream_type, AppContext, AppManifest, AppProvider,
    AppSession, DrmInfo, DrmSystem, LaunchCredentials, LaunchError, LoadRequest, MediaResolveCode,
    MediaResolveError, MessageDisposition, PlaybackMedia, PlaybackState, PlaybackStream,
    PlayerState, StreamType,
};

use crate::api::{
    DeviceAuthInfo, SessionCheckResult, SetupParams, ViaplayApi, ViaplayError, ViaplayUser,
};
use crate::models::{
    AudioTrackState, SetupInfo, SubtitleState, UserProfile, ViaplayReceiverState, ViaplayRequest,
    ViaplayResponse,
};

const NS_VIAPLAY: &str = "urn:x-cast:tv.viaplay.chromecast";
const APP_IDS: &[&str] = &["6313CF39"];
const ICON_URL: &str = "https://lh3.googleusercontent.com/qXqoFPVkEZBwm7f1Yo8_7Xjv8wVeqbBeI-HfbD_KHjt0aOJf5dP_kbyQKMB1stIc0HIywc__C_Qq2CKjsg";

/// Players whose logins are kept.
const MAX_CLIENTS: usize = 64;
/// Total tries for one sign-in, the first included, when Viaplay fails to answer
/// properly.
const SIGN_IN_ATTEMPTS: u32 = 3;
/// Session checks that may name another user once a poll reports the device code
/// as activated.
const MAX_ACTIVATION_CHECKS: u32 = 3;
const SIGN_IN_RETRY_DELAY: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

/// Viaplay app provider.
#[derive(Debug, Default)]
pub struct Viaplay {
    /// One HTTP client, and so one login cookie jar, per receiver device. A
    /// login survives relaunches on that player and never reaches another.
    clients: Mutex<HashMap<String, reqwest::Client>>,
}

impl Viaplay {
    /// Construct the provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    async fn client_for(&self, ctx: &AppContext) -> Result<reqwest::Client, LaunchError> {
        let mut clients = self.clients.lock().await;
        if let Some(client) = clients.get(&ctx.receiver.device_id) {
            return Ok(client.clone());
        }
        // `ViaplayApi` follows redirects, checking each hop.
        let user_agent = Some(ctx.receiver.user_agent.as_str());
        let client = hardened_client_builder(user_agent, false, ctx.http_timeout())
            .cookie_store(true)
            .build()
            .map_err(|err| LaunchError::with_source("failed to build Viaplay HTTP client", err))?;
        if clients.len() >= MAX_CLIENTS {
            // Players come and go under new ids; any one of them signs in anew.
            let evicted = clients.keys().next().cloned();
            evicted.and_then(|id| clients.remove(&id));
        }
        clients.insert(ctx.receiver.device_id.clone(), client.clone());
        Ok(client)
    }
}

#[async_trait]
impl AppProvider for Viaplay {
    fn manifest(&self) -> AppManifest {
        AppManifest::without_settings("viaplay", APP_IDS, "Viaplay")
            .with_icon_url(ICON_URL)
            .with_namespaces(&[NS_VIAPLAY])
    }
    async fn launch(
        &self,
        ctx: &AppContext,
        credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        Ok(Arc::new(ViaplaySession {
            api: ViaplayApi::new(
                self.client_for(ctx).await?,
                ctx.receiver.device_id.clone(),
                ctx.receiver.user_agent.clone(),
                ctx.http_timeout(),
            ),
            state: Arc::new(Mutex::new(ViaplayState {
                credentials_token: credentials.credentials,
                subtitle_enabled: Some(Value::Bool(true)),
                ..Default::default()
            })),
            auth_settled: Arc::new(watch::Sender::new(false)),
            auth_check: Arc::new(Semaphore::new(1)),
            cancel: Mutex::new(CancellationToken::new()),
            tasks: TaskTracker::new(),
            auth_timeout: Duration::from_secs(30),
            code_lifetime: Duration::from_secs(300),
        }))
    }
}

// ---------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ViaplayState {
    authenticated: bool,
    /// The device code the user has yet to activate, if any.
    pending_auth: Option<PendingAuth>,
    /// Who the sender last said it is signed in as.
    identity: SetupParams,
    user_display_name: String,
    receiver_name: String,
    receiver_language_code: String,
    credentials_token: Option<String>,
    current_product_url: Option<String>,
    subtitle_active_language_code: Option<String>,
    subtitle_enabled: Option<Value>,
    audio_active_track: Option<String>,
    stream_type: StreamType,
    playback_state: Option<PlaybackState>,
}

/// What a sender needs to show the device activation prompt.
#[derive(Clone)]
struct PendingAuth {
    activate_url: String,
    user_code: String,
}

impl ViaplayState {
    fn is_casting(&self) -> bool {
        self.playback_state.as_ref().is_some_and(|state| {
            matches!(
                state.player_state,
                PlayerState::Playing | PlayerState::Paused | PlayerState::Buffering
            )
        })
    }

    fn status(&self) -> &'static str {
        if self.is_casting() {
            "CASTING"
        } else if self.pending_auth.is_some() {
            "AUTHORIZATION_REQUIRED"
        } else {
            "IDLE"
        }
    }

    fn receiver_state(&self) -> ViaplayReceiverState {
        let non_empty = |s: &String| (!s.is_empty()).then(|| s.clone());
        let pending = self.pending_auth.as_ref();
        ViaplayReceiverState {
            status: self.status().to_string(),
            is_scrubbable: true,
            pne_in_progress: false,
            user_id: non_empty(&self.identity.user_id),
            user_profile: non_empty(&self.identity.profile_id).map(|id| UserProfile {
                id: Some(id),
                ..Default::default()
            }),
            user_display_name: non_empty(&self.user_display_name),
            country_code: self.identity.country_code.clone(),
            receiver_name: self.receiver_name.clone(),
            receiver_language_code: self.receiver_language_code.clone(),
            current_product_url: self.current_product_url.clone(),
            authorization_url: pending.and_then(|p| non_empty(&p.activate_url)),
            user_code: pending.and_then(|p| non_empty(&p.user_code)),
            subtitles: SubtitleState {
                active_language_code: self.subtitle_active_language_code.clone(),
                available_language_codes: Vec::new(),
                enabled: self.subtitle_enabled.clone(),
            },
            audio_tracks: AudioTrackState {
                active_audio_track: self.audio_active_track.clone(),
                available_audio_tracks: Vec::new(),
            },
            intro: json!({}),
            recap: json!({}),
            tracking_debug: false,
            feature_flags: json!({}),
        }
    }

    fn session_ok(&self) -> ViaplayResponse {
        let receiver_state = self.receiver_state();
        ViaplayResponse::SessionOk {
            user_id: receiver_state.user_id.clone(),
            profile_id: (!self.identity.profile_id.is_empty())
                .then(|| self.identity.profile_id.clone()),
            user_display_name: receiver_state.user_display_name.clone(),
            receiver_state,
        }
    }

    /// The activation prompt, while a device code is pending.
    fn authorization_required(&self) -> Option<ViaplayResponse> {
        let receiver_state = self.receiver_state();
        self.pending_auth
            .as_ref()
            .map(|_| ViaplayResponse::AuthorizationRequired {
                authorization_url: receiver_state.authorization_url.clone(),
                receiver_state,
            })
    }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// A running Viaplay session owning its auth + playback state.
struct ViaplaySession {
    api: ViaplayApi,
    state: Arc<Mutex<ViaplayState>>,
    /// Set once the sign-in has succeeded, failed, or outlasted its device code.
    /// Only the wake-up signal for `resolve_media`: `state.authenticated` holds
    /// the outcome. Changed under the state lock.
    auth_settled: Arc<watch::Sender<bool>>,
    /// Admits one `AUTHORIZATION_DONE` session check at a time.
    auth_check: Arc<Semaphore>,
    cancel: Mutex<CancellationToken>,
    /// Owns the spawned auth tasks so teardown can stop them deterministically.
    tasks: TaskTracker,
    /// How long `resolve_media` waits for authentication before failing.
    auth_timeout: Duration,
    /// How long the user has to activate a device code.
    code_lifetime: Duration,
}

#[async_trait]
impl AppSession for ViaplaySession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let custom_data = request
            .custom_data
            .as_ref()
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();

        let params = self.wait_for_sign_in(ctx).await?;

        let play_url = get_string(&custom_data, "playUrl")
            .or_else(|| get_string(&custom_data, "contentUrl"))
            .unwrap_or_default();
        if play_url.is_empty() {
            return Err(MediaResolveError::invalid_request("NO_PLAY_URL"));
        }
        tracing::info!(
            session_id = %ctx.session_id,
            "fetching viaplay stream"
        );

        let mut stream_info = self.api.fetch_stream(&play_url, &params).await;
        // A refusal for a user who has been replaced since says nothing about
        // the new one. Check identity while holding both locks in `start_sign_in_if`.
        if matches!(stream_info, Err(ViaplayError::LoginRefused))
            && self
                .start_sign_in_if(ctx, |state| state.identity == params, |_| {})
                .await
        {
            // The login has expired: sign in again, and prompt if that takes a
            // new device code.
            tracing::info!(session_id = %ctx.session_id, "viaplay login refused; signing in again");
            let params = self.wait_for_sign_in(ctx).await?;
            stream_info = self.api.fetch_stream(&play_url, &params).await;
        }
        let stream_info = stream_info.map_err(|e| map_viaplay_error(e, "VIAPLAY_STREAM_FETCH"))?;

        let resolved_stream_type =
            normalize_stream_type(stream_info.stream_type.unwrap_or(request.media.stream_type));

        let duration = stream_info.duration.or(request.media.duration);

        let metadata = request.media.metadata.as_ref();
        let title = stream_info
            .title
            .clone()
            .or_else(|| metadata.and_then(|m| m.title.clone()));
        let subtitle = metadata.and_then(|m| m.subtitle.clone());
        let images = metadata.map(|m| m.images.clone()).unwrap_or_default();

        let drm = stream_info.drm_license_url.as_ref().map(|license_url| {
            let mut drm = DrmInfo::new(DrmSystem::Widevine, license_url.clone());
            drm.headers = self.api.request_headers();
            drm
        });

        let mut streams = Vec::new();
        let mut seen_urls: HashSet<&str> = HashSet::new();
        let mut refused = 0;
        for link in std::iter::once(&stream_info.primary).chain(&stream_info.fallbacks) {
            // Some players open non-manifest URLs as is, so other schemes could
            // reach their add-ons or files.
            if !self.api.is_playable(&link.url) {
                refused += 1;
                continue;
            }
            if seen_urls.insert(link.url.as_str()) {
                let mut stream = PlaybackStream::url(&link.url, &link.content_type);
                stream.drm = drm.clone();
                streams.push(stream);
            }
        }

        if refused > 0 {
            tracing::warn!(session_id = %ctx.session_id, refused, "skipped stream URLs");
        }
        if streams.is_empty() {
            return Err(MediaResolveError::content_unavailable("NO_STREAM_URL"));
        }

        {
            let mut state = self.state.lock().await;
            state.stream_type = resolved_stream_type;
            state.current_product_url = [
                "templatedproducturl",
                "templatedProductUrl",
                "producturl",
                "productUrl",
            ]
            .iter()
            .find_map(|key| get_string(&custom_data, key))
            .map(without_url_credentials);
            state.subtitle_active_language_code = get_string(&custom_data, "subtitleLanguageCode");
            state.audio_active_track = get_string(&custom_data, "audioTrackLanguageCode");
            if let Some(v) = custom_data.get("subtitleActive") {
                if v.is_boolean() || v.is_object() {
                    state.subtitle_enabled = Some(v.clone());
                }
            }
        }

        tracing::info!(
            session_id = %ctx.session_id,
            stream_type = ?resolved_stream_type,
            duration = ?duration,
            has_drm = stream_info.drm_license_url.is_some(),
            streams = streams.len(),
            "viaplay stream resolved"
        );

        Ok(PlaybackMedia {
            session_id: ctx.session_id.clone(),
            streams,
            stream_type: resolved_stream_type,
            content_id: Some(request.media.content_id.clone()),
            title,
            subtitle,
            artist: None,
            album_artist: None,
            album_name: None,
            track_number: None,
            disc_number: None,
            images,
            duration,
            autoplay: request.autoplay,
            start_time: request.current_time,
            playback_rate: None,
            custom_data: Some(without_credentials(Value::Object(custom_data))),
        })
    }

    async fn on_message(
        &self,
        ctx: &AppContext,
        namespace: &str,
        data: &Value,
    ) -> MessageDisposition {
        if namespace != NS_VIAPLAY {
            return MessageDisposition::Unhandled;
        }

        let request: ViaplayRequest = match serde_json::from_value(data.clone()) {
            Ok(r) => r,
            Err(_) => return MessageDisposition::Unhandled,
        };

        match request {
            ViaplayRequest::SetupInfo(info) => self.handle_setup_info(ctx, info).await,
            ViaplayRequest::AuthorizationDone { success } => {
                if !success {
                    return MessageDisposition::Handled;
                }
                // One check at a time. Polling, where the service offers it,
                // catches an activation that a check in flight just missed.
                let Ok(permit) = self.auth_check.clone().try_acquire_owned() else {
                    return MessageDisposition::Handled;
                };
                let auth = self.auth_task(ctx, self.cancel.lock().await.clone());
                self.spawn_auth(auth, |auth| async move {
                    let _permit = permit;
                    auth.complete_device_auth().await;
                });
            }
            ViaplayRequest::GotoIdle {} => {
                ctx.playback_controller().stop_current().await;
                // Only broadcast when already idle; if casting, wait for the hub's
                // `on_playback_update` so a stale dropped `stop_current` cannot
                // report IDLE while a newer load keeps playing.
                let receiver_state = {
                    let state = self.state.lock().await;
                    (!state.is_casting()).then(|| state.receiver_state())
                };
                if let Some(receiver_state) = receiver_state {
                    ctx.broadcast_custom(
                        NS_VIAPLAY,
                        ViaplayResponse::ReceiverState { receiver_state },
                    )
                    .await;
                }
            }
        }

        MessageDisposition::Handled
    }

    async fn on_sender_connected(&self, ctx: &AppContext, _sender_id: &str) {
        let (receiver_state, prompt) = {
            let state = self.state.lock().await;
            (state.receiver_state(), state.authorization_required())
        };
        if let Some(prompt) = prompt {
            ctx.send_custom(NS_VIAPLAY, prompt).await;
        }
        ctx.broadcast_custom(
            NS_VIAPLAY,
            ViaplayResponse::ReceiverState { receiver_state },
        )
        .await;
    }

    async fn on_playback_update(&self, ctx: &AppContext, state: PlaybackState) {
        let (receiver_state, posdur) = {
            let mut guard = self.state.lock().await;
            guard.playback_state = Some(state.clone());
            let receiver_state = guard.receiver_state();
            let posdur = guard
                .is_casting()
                .then(|| posdur(&state, guard.stream_type, &receiver_state))
                .flatten();
            (receiver_state, posdur)
        };
        ctx.broadcast_custom(
            NS_VIAPLAY,
            ViaplayResponse::ReceiverState { receiver_state },
        )
        .await;
        if let Some(posdur) = posdur {
            ctx.broadcast_custom(NS_VIAPLAY, posdur).await;
        }
    }

    async fn on_stop(&self, _ctx: &AppContext) {
        // Every auth task races its whole body against this token, so none
        // keeps running (or broadcasting) past teardown.
        {
            let cancel = self.cancel.lock().await;
            cancel.cancel();
            self.tasks.close();
        }
        self.tasks.wait().await;
    }
}

impl ViaplaySession {
    /// Wait up to `auth_timeout` for the sign-in, and return who is signed in.
    async fn wait_for_sign_in(&self, ctx: &AppContext) -> Result<SetupParams, MediaResolveError> {
        let started = tokio::time::Instant::now();
        if !self.state.lock().await.authenticated {
            let mut settled = self.auth_settled.subscribe();
            let _ = tokio::time::timeout(self.auth_timeout, settled.wait_for(|v| *v)).await;
        }
        let state = self.state.lock().await;
        tracing::info!(
            session_id = %ctx.session_id,
            authenticated = state.authenticated,
            waited_ms = started.elapsed().as_millis() as u64,
            "auth wait finished"
        );
        if !state.authenticated {
            return Err(MediaResolveError::new(
                MediaResolveCode::AuthRequired,
                "NOT_AUTHENTICATED",
            ));
        }
        Ok(state.identity.clone())
    }

    fn auth_task(&self, ctx: &AppContext, cancel: CancellationToken) -> AuthTask {
        AuthTask {
            api: self.api.clone(),
            state: self.state.clone(),
            settled: self.auth_settled.clone(),
            ctx: ctx.clone(),
            code_lifetime: self.code_lifetime,
            cancel,
        }
    }

    /// Run `work` on its own task until it ends or the attempt is cancelled.
    fn spawn_auth<F>(&self, auth: AuthTask, work: impl FnOnce(AuthTask) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let cancel = auth.cancel.clone();
        let work = work(auth);
        self.tasks.spawn(async move {
            if cancel.run_until_cancelled(work).await.is_none() {
                tracing::debug!("viaplay auth task cancelled");
            }
        });
    }

    /// Sign in the identity that `identify` leaves in the state, in place of any
    /// attempt in progress.
    async fn start_sign_in(&self, ctx: &AppContext, identify: impl FnOnce(&mut ViaplayState)) {
        self.start_sign_in_if(ctx, |_| true, identify).await;
    }

    /// Sign in if `guard` holds while locking both `self.cancel` and `self.state`.
    async fn start_sign_in_if(
        &self,
        ctx: &AppContext,
        guard: impl FnOnce(&ViaplayState) -> bool,
        identify: impl FnOnce(&mut ViaplayState),
    ) -> bool {
        // Cancel the previous attempt before replacing the identity: tasks
        // check their token under the state lock, so none can sign in the new
        // user on the old one's result.
        // Hold the lock throughout, so that no other attempt or stop can interleave.
        let mut current = self.cancel.lock().await;
        if self.tasks.is_closed() {
            // The session has stopped.
            return false;
        }
        let credentials_token = {
            let mut state = self.state.lock().await;
            if !guard(&state) {
                return false;
            }
            current.cancel();
            *current = CancellationToken::new();
            identify(&mut state);
            state.authenticated = false;
            state.pending_auth = None;
            state.user_display_name.clear();
            self.auth_settled.send_replace(false);
            state.credentials_token.clone()
        };
        self.spawn_auth(self.auth_task(ctx, current.clone()), |auth| async move {
            auth.run(credentials_token).await;
        });
        true
    }

    async fn handle_setup_info(&self, ctx: &AppContext, info: SetupInfo) {
        let identity = SetupParams {
            content_root: info.content_root,
            country_code: info.country_code,
            profile_id: info.profile_id,
            user_id: info.user_id,
        };
        let reply = {
            let mut state = self.state.lock().await;
            if !info.receiver_name.is_empty() {
                state.receiver_name = info.receiver_name;
            }
            state.receiver_language_code = info
                .receiver_language_code
                .unwrap_or_else(|| "en".to_string());

            let same = !identity.content_root.is_empty() && state.identity == identity;
            let under_way = state.authenticated || !*self.auth_settled.borrow();
            (same && under_way).then(|| {
                if state.authenticated {
                    Some(state.session_ok())
                } else {
                    state.authorization_required()
                }
            })
        };
        if let Some(reply) = reply {
            // Another sender of the same user, or the same one again. Starting
            // over would void a device code the user may be entering.
            if let Some(reply) = reply {
                ctx.send_custom(NS_VIAPLAY, reply).await;
            }
            return;
        }
        self.start_sign_in(ctx, |state| state.identity = identity)
            .await;
    }
}

// ---------------------------------------------------------------------------
// Auth flow (runs in a spawned task)
// ---------------------------------------------------------------------------

/// One attempt to sign in the identity in the state. `cancel` fires once another
/// attempt replaces it or the session stops, and ends its tasks.
struct AuthTask {
    api: ViaplayApi,
    state: Arc<Mutex<ViaplayState>>,
    settled: Arc<watch::Sender<bool>>,
    ctx: AppContext,
    code_lifetime: Duration,
    cancel: CancellationToken,
}

impl AuthTask {
    /// Lock the state, unless this attempt has been superseded or stopped.
    async fn current_state(&self) -> Option<MutexGuard<'_, ViaplayState>> {
        let state = self.state.lock().await;
        (!self.cancel.is_cancelled()).then_some(state)
    }

    async fn run(&self, credentials_token: Option<String>) {
        let token = credentials_token.unwrap_or_default();
        let mut attempts = 1;
        while let Err(error) = self.sign_in(&token).await {
            if error.is_transient() && attempts < SIGN_IN_ATTEMPTS {
                tracing::warn!(%error, "viaplay sign-in failed; trying again");
                attempts += 1;
                tokio::time::sleep(SIGN_IN_RETRY_DELAY).await;
                continue;
            }
            tracing::error!(%error, "viaplay sign-in failed");
            self.give_up().await;
            return;
        }
    }

    /// End an attempt that did not sign in: release waiting LOADs and tell the
    /// senders that no device code is pending.
    async fn give_up(&self) {
        let receiver_state = {
            let Some(mut state) = self.current_state().await else {
                return;
            };
            if state.authenticated {
                return;
            }
            state.pending_auth = None;
            self.settled.send_replace(true);
            state.receiver_state()
        };
        self.broadcast(ViaplayResponse::ReceiverState { receiver_state })
            .await;
    }

    async fn sign_in(&self, token: &str) -> Result<(), ViaplayError> {
        let params = self.state.lock().await.identity.clone();
        let result = self.api.check_session(&params).await?;

        // Strategy 1: session cookie already valid.
        if self.finish(&result).await {
            return Ok(());
        }

        // Strategy 2: persistent login.
        if let Some(url) = &result.persistent_login_url {
            if logged_in(self.api.persistent_login(url, &params).await)
                && self.finish(&self.api.check_session(&params).await?).await
            {
                return Ok(());
            }
        }

        // Strategy 3: token login.
        if let Some(url) = &result.token_login_url {
            if !token.is_empty()
                && logged_in(self.api.token_login(url, token, &params).await)
                && self.finish(&self.api.check_session(&params).await?).await
            {
                return Ok(());
            }
        }

        // Strategy 4: device-code authorization.
        let auth_info = self.api.get_device_authorization(&params, &result).await?;
        self.prompt_for_activation(&auth_info).await;
        self.poll_for_authorization(&auth_info, &params).await;
        Ok(())
    }

    /// Mark the session authenticated and announce it, if `result` names the
    /// user this attempt is for.
    async fn finish(&self, result: &SessionCheckResult) -> bool {
        let Some(user) = &result.user else {
            return false;
        };
        let session_ok = {
            let Some(mut state) = self.current_state().await else {
                return false;
            };
            if user.user_id != state.identity.user_id {
                return false;
            }
            if state.authenticated {
                return true;
            }
            state.authenticated = true;
            state.pending_auth = None;
            state.user_display_name = display_name(user);
            self.settled.send_replace(true);

            state.session_ok()
        };
        tracing::info!("authenticated");
        self.broadcast(session_ok).await;
        true
    }

    async fn prompt_for_activation(&self, auth_info: &DeviceAuthInfo) {
        let (prompt, receiver_state) = {
            let Some(mut state) = self.current_state().await else {
                return;
            };
            if state.authenticated {
                // An earlier code was activated while this one was requested.
                return;
            }
            state.pending_auth = Some(PendingAuth {
                activate_url: auth_info.activate_url.clone(),
                user_code: auth_info.user_code.clone(),
            });
            (state.authorization_required(), state.receiver_state())
        };
        if let Some(prompt) = prompt {
            self.broadcast(prompt).await;
        }
        self.broadcast(ViaplayResponse::ReceiverState { receiver_state })
            .await;
    }

    async fn poll_for_authorization(&self, auth_info: &DeviceAuthInfo, params: &SetupParams) {
        let interval = Duration::from_secs(3);
        let start = tokio::time::Instant::now();
        let mut mismatches = 0;

        while start.elapsed() < self.code_lifetime {
            tokio::time::sleep(interval).await;
            if self.state.lock().await.authenticated {
                return;
            }
            if auth_info.authorized_url.is_empty() {
                // Nothing to poll: only AUTHORIZATION_DONE can complete this.
                continue;
            }
            match self.api.poll_authorized(auth_info, params).await {
                Ok(true) => {
                    if self.complete_device_auth().await {
                        mismatches += 1;
                    }
                    if mismatches == MAX_ACTIVATION_CHECKS {
                        // Another account activated the code, or an earlier login
                        // is still in effect.
                        break;
                    }
                }
                Ok(false) => {}
                Err(error) => tracing::debug!(%error, "poll authorized error"),
            }
        }

        tracing::warn!("viaplay device code expired or activated without a sign-in");
        self.give_up().await;
    }

    /// Check whether the device code has been activated. A failed check leaves
    /// the attempt pending; the next poll or `AUTHORIZATION_DONE` retries it.
    ///
    /// Returns whether another user turned out to be signed in.
    async fn complete_device_auth(&self) -> bool {
        let params = {
            let state = self.state.lock().await;
            if state.authenticated {
                return false;
            }
            state.identity.clone()
        };
        match self.api.check_session(&params).await {
            Ok(result) => !self.finish(&result).await && result.user.is_some(),
            Err(error) => {
                tracing::warn!(%error, "device auth check failed");
                false
            }
        }
    }

    async fn broadcast(&self, message: ViaplayResponse) {
        self.ctx.broadcast_custom(NS_VIAPLAY, message).await;
    }
}

/// Whether a login step succeeded; a failure moves on to the next strategy.
fn logged_in(result: Result<bool, ViaplayError>) -> bool {
    result.unwrap_or_else(|error| {
        tracing::warn!(%error, "viaplay login step failed");
        false
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn display_name(user: &ViaplayUser) -> String {
    format!("{} {}", user.first_name, user.last_name)
        .trim()
        .to_string()
}

/// The position update for `playback`. On-demand media needs a known duration.
fn posdur(
    playback: &PlaybackState,
    stream_type: StreamType,
    receiver_state: &ViaplayReceiverState,
) -> Option<ViaplayResponse> {
    let duration = playback.duration.unwrap_or(0.0).max(0.0);
    if stream_type != StreamType::Live && duration <= 0.0 {
        return None;
    }
    Some(ViaplayResponse::Posdur {
        position: playback.current_time.max(0.0) as i64,
        duration: duration as i64,
        receiver_state: receiver_state.clone(),
    })
}

fn get_string(data: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    match data.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn names_credential(key: &str) -> bool {
    const WORDS: &[&str] = &[
        "token",
        "credential",
        "password",
        "secret",
        "jwt",
        "authorization",
    ];
    let key = key.to_ascii_lowercase();
    WORDS.iter().any(|word| key.contains(word))
}

/// Drop entries whose key names a credential, at any depth, and blank such
/// parameters in URLs: every connected sender sees the customData this is for.
/// Other values are not inspected.
fn without_credentials(value: Value) -> Value {
    match value {
        Value::Object(map) => map
            .into_iter()
            .filter(|(key, _)| !names_credential(key))
            .map(|(key, value)| (key, without_credentials(value)))
            .collect(),
        Value::Array(items) => items.into_iter().map(without_credentials).collect(),
        Value::String(text) => Value::String(without_url_credentials(text)),
        other => other,
    }
}

/// Blank the values of credential parameters in a URL's query or fragment. The
/// rest stays as it is: re-encoding would break a URL template.
fn without_url_credentials(text: String) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(separator) = rest.find(['?', '&', '#']) {
        let (before, after) = rest.split_at(separator + 1);
        kept.push_str(before);
        rest = after;
        let Some(end) = rest.find(['=', '?', '&', '#', ' ']) else {
            break;
        };
        let (key, value) = rest.split_at(end);
        if value.starts_with('=') && names_credential(key) {
            kept.push_str(key);
            kept.push('=');
            // A template expression follows its value, or is the value.
            rest = &value[value.find(['{', '&', '#']).unwrap_or(value.len())..];
        }
    }
    kept.push_str(rest);
    kept
}

fn map_viaplay_error(error: ViaplayError, detail: &str) -> MediaResolveError {
    tracing::warn!(%error, detail, "viaplay request failed");
    match error {
        ViaplayError::NoStreamUrl => MediaResolveError::content_unavailable("NO_STREAM_URL"),
        ViaplayError::UntrustedUrl => MediaResolveError::invalid_request(detail),
        ViaplayError::NoContentRoot | ViaplayError::NoDeviceCode => {
            MediaResolveError::internal(detail)
        }
        ViaplayError::BodyRead
        | ViaplayError::Decode
        | ViaplayError::TimedOut
        | ViaplayError::TooManyRedirects => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, detail)
        }
        ViaplayError::Http(error) => {
            let mut mapped = MediaResolveError::from(error);
            mapped.detail_code = Some(detail.to_string());
            mapped
        }
        ViaplayError::LoginRefused => {
            MediaResolveError::from_http_status(401, Some(detail.to_string()))
        }
        ViaplayError::HttpStatus(status) => {
            MediaResolveError::from_http_status(status, Some(detail.to_string()))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex as StdMutex};

    use serde_json::json;
    use vibecast_sdk::{
        LicenseForwarder, LicenseRequest, LicenseResponse, LicenseRoute, MediaInfo, MediaMetadata,
        ReceiverContext, SenderChannel,
    };
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use crate::api::ViaplayApiConfig;

    use super::*;

    // -- Test helpers -------------------------------------------------------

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
            "6313CF39",
            reqwest::Client::new(),
            ReceiverContext::new(
                "Living Room",
                "Chromecast",
                "receiver-device-id",
                PathBuf::from("/tmp/vibecast-tests/apps/viaplay"),
            ),
            sender,
        )
    }

    fn session_with(
        server: &MockServer,
        authenticated: bool,
        credentials_token: Option<String>,
    ) -> ViaplaySession {
        let config = ViaplayApiConfig {
            device_code_fallback: format!("{}/api/device/code", server.uri()),
            allow_loopback: true,
        };
        ViaplaySession {
            api: ViaplayApi::with_config(
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap(),
                "receiver-device-id".to_string(),
                "test-user-agent".to_string(),
                config,
            ),
            state: Arc::new(Mutex::new(ViaplayState {
                authenticated,
                subtitle_enabled: Some(Value::Bool(true)),
                credentials_token,
                ..Default::default()
            })),
            auth_settled: Arc::new(watch::Sender::new(authenticated)),
            auth_check: Arc::new(Semaphore::new(1)),
            cancel: Mutex::new(CancellationToken::new()),
            tasks: TaskTracker::new(),
            auth_timeout: Duration::from_millis(50),
            code_lifetime: Duration::from_secs(300),
        }
    }

    fn load(custom_data: Option<Value>) -> LoadRequest {
        LoadRequest {
            request_id: 1,
            media: MediaInfo {
                content_id: "https://placeholder".into(),
                content_type: "video/mp4".into(),
                stream_type: StreamType::Buffered,
                metadata: Some(MediaMetadata {
                    title: Some("Fallback Title".into()),
                    subtitle: Some("Episode 1".into()),
                    ..Default::default()
                }),
                duration: None,
                custom_data: None,
                content_url: None,
                media_category: None,
                start_absolute_time: None,
                is_live_media: None,
            },
            autoplay: true,
            current_time: 12.5,
            playback_rate: None,
            custom_data,
        }
    }

    async fn wait_for_messages(sender: &RecordingSender, count: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if sender.messages.lock().unwrap().len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // -- Tests --------------------------------------------------------------

    #[test]
    fn app_manifest() {
        let manifest = Viaplay::new().manifest();
        assert_eq!(manifest.app_ids, APP_IDS);
        assert_eq!(manifest.display_name, "Viaplay");
        assert_eq!(manifest.app_key, "viaplay");
        assert_eq!(manifest.icon_url, Some(ICON_URL));
        assert_eq!(manifest.namespaces, &[NS_VIAPLAY]);
        assert!(manifest.settings.settings().is_empty());
    }

    // -- Auth flow: SETUP_INFO triggers session check -----------------------

    struct SessionOkRouter;

    impl Respond for SessionOkRouter {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let path = request.url.path();
            if path.contains("chromecastgoogletv4k-") {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "user": {
                        "userId": "user-1",
                        "firstName": "Test",
                        "lastName": "User",
                    }
                }));
            }
            ResponseTemplate::new(404)
        }
    }

    #[tokio::test]
    async fn setup_info_runs_auth_and_broadcasts_session_ok() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(SessionOkRouter)
            .mount(&server)
            .await;

        let recorder = RecordingSender::default();
        let ctx = context(Arc::new(recorder.clone()));
        let session = session_with(&server, false, None);

        session
            .on_message(
                &ctx,
                NS_VIAPLAY,
                &json!({
                    "type": "SETUP_INFO",
                    "contentRoot": server.uri(),
                    "countryCode": "se",
                    "userId": "user-1",
                    "profileId": "profile-1",
                }),
            )
            .await;

        wait_for_messages(&recorder, 1).await;

        let messages = recorder.messages.lock().unwrap();
        let session_ok = messages
            .iter()
            .find(|(_, v)| v["type"] == "SESSION_OK")
            .expect("SESSION_OK should be broadcast");
        assert_eq!(session_ok.0, NS_VIAPLAY);
        assert_eq!(session_ok.1["userId"], "user-1");
        assert_eq!(session_ok.1["profileId"], "profile-1");
    }

    // -- Resolve media: stream with DRM ------------------------------------

    struct StreamRouter;

    impl Respond for StreamRouter {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let path = request.url.path();
            if path.starts_with("/play/") {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "duration": 3600.0,
                    "product": {
                        "content": {"title": "Live Match"},
                        "streamType": "LIVE"
                    },
                    "contentUrl": "https://cdn.example.com/manifest.mpd",
                    "contentType": "application/dash+xml",
                    "_links": {
                        "viaplay:widevineLicense": {
                            "href": "https://drm.example.com/license"
                        }
                    }
                }));
            }
            ResponseTemplate::new(404)
        }
    }

    #[tokio::test]
    async fn resolves_stream_and_returns_playback_media() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(StreamRouter)
            .mount(&server)
            .await;

        let ctx = context(Arc::new(RecordingSender::default()));
        let session = session_with(&server, true, None);

        let media = session
            .resolve_media(
                &ctx,
                &load(Some(json!({
                    "playUrl": format!("{}/play/123", server.uri())
                }))),
            )
            .await
            .expect("resolve should succeed");

        assert_eq!(media.session_id, "sess-1");
        assert_eq!(media.stream_type, StreamType::Live);
        assert_eq!(media.streams.len(), 1);
        assert_eq!(
            media.streams[0].source.as_url(),
            Some("https://cdn.example.com/manifest.mpd")
        );
        assert_eq!(media.streams[0].content_type, "application/dash+xml");
        assert_eq!(media.duration, Some(3600.0));
        assert_eq!(media.title.as_deref(), Some("Live Match"));
        assert_eq!(media.subtitle.as_deref(), Some("Episode 1"));
        assert_eq!(media.start_time, 12.5);

        let drm = media.streams[0].drm.as_ref().expect("DRM should be set");
        assert_eq!(drm.system, DrmSystem::Widevine);
        assert_eq!(drm.license_url, "https://drm.example.com/license");
        assert!(
            drm.headers.contains_key("Origin"),
            "DRM headers should include Origin"
        );
    }

    // -- Resolve media: auth required --------------------------------------

    #[tokio::test]
    async fn missing_auth_returns_auth_required() {
        let server = MockServer::start().await;
        let session = session_with(&server, false, None);
        let ctx = context(Arc::new(RecordingSender::default()));
        let result = session
            .resolve_media(
                &ctx,
                &load(Some(
                    json!({"playUrl": "https://content.viaplay.se/play/123"}),
                )),
            )
            .await;

        let error = result.unwrap_err();
        assert_eq!(error.reason(), "AUTH_REQUIRED");
        assert_eq!(error.detail_code.as_deref(), Some("NOT_AUTHENTICATED"));
    }

    // -- Playback update: RECEIVER_STATE + POSDUR --------------------------

    #[tokio::test]
    async fn playback_update_broadcasts_receiver_state_and_posdur() {
        let server = MockServer::start().await;
        let session = session_with(&server, false, None);

        let recorder = RecordingSender::default();
        let ctx = context(Arc::new(recorder.clone()));

        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: None,
                    player_state: PlayerState::Playing,
                    current_time: 260.9,
                    duration: Some(2535.48),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;

        let messages = recorder.messages.lock().unwrap();
        assert_eq!(messages.len(), 2);

        let (ns1, payload1) = &messages[0];
        assert_eq!(ns1, NS_VIAPLAY);
        assert_eq!(payload1["type"], "RECEIVER_STATE");
        assert_eq!(payload1["receiverState"]["status"], "CASTING");

        let (ns2, payload2) = &messages[1];
        assert_eq!(ns2, NS_VIAPLAY);
        assert_eq!(payload2["type"], "POSDUR");
        assert_eq!(payload2["position"], 260);
        assert_eq!(payload2["duration"], 2535);
    }

    // -- Resolve license: default forwarding -------------------------------

    #[derive(Default)]
    struct TestForwarder(StdMutex<Option<(LicenseRequest, LicenseRoute)>>);

    #[async_trait]
    impl LicenseForwarder for TestForwarder {
        async fn forward(&self, request: LicenseRequest, route: LicenseRoute) -> LicenseResponse {
            *self.0.lock().unwrap() = Some((request, route));
            LicenseResponse {
                body: b"license-bytes".to_vec(),
                content_type: "application/octet-stream".to_string(),
                status: 403,
            }
        }
    }

    #[tokio::test]
    async fn resolve_license_forwards_unchanged() {
        let server = MockServer::start().await;
        let session = session_with(&server, true, None);
        let ctx = context(Arc::new(RecordingSender::default()));

        let request = LicenseRequest {
            session_id: "sess-1".to_string(),
            body: b"challenge".to_vec(),
            content_type: "application/octet-stream".to_string(),
            route_id: Some("r0".to_string()),
            headers: vibecast_sdk::HeaderMap::new(),
        };
        let route = LicenseRoute {
            route_id: "r0".to_string(),
            system: DrmSystem::Widevine,
            upstream_url: "https://drm.example.com/license".to_string(),
            headers: vibecast_sdk::HeaderMap::from_iter([(
                vibecast_sdk::HeaderName::from_static("x-drm"),
                vibecast_sdk::HeaderValue::from_static("1"),
            )]),
        };

        let forwarder = TestForwarder::default();
        let response = session
            .resolve_license(&ctx, request, route, &forwarder)
            .await;
        let (request, route) = forwarder.0.into_inner().unwrap().expect("not forwarded");
        assert_eq!(request.body, b"challenge");
        assert_eq!(request.content_type, "application/octet-stream");
        assert_eq!(route.upstream_url, "https://drm.example.com/license");
        assert_eq!(route.headers["x-drm"], "1");
        assert_eq!(response.body, b"license-bytes");
        assert_eq!(response.content_type, "application/octet-stream");
        assert_eq!(response.status, 403);
    }

    // -- Device auth: AUTHORIZATION_REQUIRED broadcast ---------------------

    struct DeviceAuthRouter {
        base: String,
    }

    impl Respond for DeviceAuthRouter {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let path = request.url.path();
            if path.contains("chromecastgoogletv4k-") {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "_links": {
                        "viaplay:deviceAuthorization": {
                            "href": format!("{}/device-auth", self.base)
                        }
                    }
                }));
            }
            if path == "/device-auth" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "userCode": "ABCD",
                    "deviceToken": "token",
                    "verificationUrl": "https://viaplay.com/activate",
                    "_links": {
                        "viaplay:activate": {
                            "href": "https://viaplay.com/activate?userCode=ABCD"
                        },
                        "viaplay:authorized": {
                            "href": format!("{}/authorized", self.base)
                        }
                    }
                }));
            }
            if path == "/authorized" {
                return ResponseTemplate::new(403);
            }
            ResponseTemplate::new(404)
        }
    }

    #[tokio::test]
    async fn device_auth_emits_authorization_required() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(DeviceAuthRouter { base: server.uri() })
            .mount(&server)
            .await;

        let recorder = RecordingSender::default();
        let ctx = context(Arc::new(recorder.clone()));
        let session = session_with(&server, false, None);

        session
            .on_message(
                &ctx,
                NS_VIAPLAY,
                &json!({
                    "type": "SETUP_INFO",
                    "contentRoot": server.uri(),
                    "countryCode": "se",
                    "userId": "user-1",
                    "profileId": "profile-1",
                }),
            )
            .await;

        wait_for_messages(&recorder, 2).await;

        let messages = recorder.messages.lock().unwrap();
        let auth_msg = messages
            .iter()
            .find(|(_, v)| v["type"] == "AUTHORIZATION_REQUIRED")
            .expect("AUTHORIZATION_REQUIRED should be broadcast");
        assert_eq!(auth_msg.0, NS_VIAPLAY);
        assert_eq!(
            auth_msg.1["authorizationUrl"],
            "https://viaplay.com/activate?userCode=ABCD"
        );
    }

    // -- Auth and playback behaviour against a scripted service -------------

    /// The scripted Viaplay service. `signed_in` is the user the content root
    /// reports; the login steps set it.
    #[derive(Clone, Default)]
    struct Service {
        base: String,
        signed_in: Arc<StdMutex<Option<&'static str>>>,
        /// Overrides the content root's response.
        root: Arc<StdMutex<Option<ResponseTemplate>>>,
        links: Arc<StdMutex<Value>>,
        activated: Arc<StdMutex<bool>>,
        /// Leave the link to poll out of the device code response.
        no_poll_link: Arc<StdMutex<bool>>,
        /// Fail the login link that an activated code yields.
        login_link_down: Arc<StdMutex<bool>>,
        /// Whether streams are refused until the next login step.
        expired: Arc<StdMutex<bool>>,
        device_auth_delay: Arc<StdMutex<Duration>>,
        seen: Arc<StdMutex<Vec<String>>>,
    }

    impl Service {
        async fn start() -> (MockServer, Self) {
            let server = MockServer::start().await;
            let service = Self {
                base: server.uri(),
                ..Default::default()
            };
            *service.links.lock().unwrap() = json!({"viaplay:deviceAuthorization": {
                "href": format!("{}/device-auth", server.uri())
            }});
            Mock::given(wiremock::matchers::any())
                .respond_with(service.clone())
                .mount(&server)
                .await;
            (server, service)
        }

        fn count(&self, needle: &str) -> usize {
            let seen = self.seen.lock().unwrap();
            seen.iter().filter(|url| url.contains(needle)).count()
        }
    }

    impl Respond for Service {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            self.seen.lock().unwrap().push(request.url.to_string());
            let path = request.url.path();
            let ok = ResponseTemplate::new(200);
            if path.starts_with("/play/") && *self.expired.lock().unwrap() {
                return ResponseTemplate::new(401);
            }
            if path.contains("chromecastgoogletv4k-") {
                if let Some(root) = self.root.lock().unwrap().clone() {
                    return root;
                }
                let user = self
                    .signed_in
                    .lock()
                    .unwrap()
                    .map(|id| json!({"userId": id}));
                return ok.set_body_json(
                    json!({"user": user, "_links": self.links.lock().unwrap().clone()}),
                );
            }
            match path {
                // Login endpoints answer 200 with an empty body.
                "/persistent" if *self.login_link_down.lock().unwrap() => {
                    ResponseTemplate::new(503)
                }
                "/persistent" | "/token" => {
                    *self.expired.lock().unwrap() = false;
                    *self.signed_in.lock().unwrap() = Some("user-1");
                    ok
                }
                "/authorized" if *self.login_link_down.lock().unwrap() => {
                    ok.set_body_json(json!({"_links": {"viaplay:persistentLogin": {
                        "href": format!("{}/persistent", self.base)
                    }}}))
                }
                "/authorized" if *self.activated.lock().unwrap() => {
                    *self.signed_in.lock().unwrap() = Some("user-1");
                    ok
                }
                "/authorized" => ResponseTemplate::new(403),
                "/device-auth" if *self.no_poll_link.lock().unwrap() => {
                    ok.set_body_json(json!({"userCode": "ABCD", "deviceToken": "token"}))
                }
                "/device-auth" => DeviceAuthRouter {
                    base: self.base.clone(),
                }
                .respond(request)
                .set_delay(*self.device_auth_delay.lock().unwrap()),
                "/play/refused-late" => {
                    ResponseTemplate::new(401).set_delay(Duration::from_millis(500))
                }
                "/play/elsewhere" => ResponseTemplate::new(302).insert_header(
                    "location",
                    format!(
                        "{}/play/refused-late",
                        self.base.replace("127.0.0.1", "localhost")
                    ),
                ),
                "/play/gone" => ResponseTemplate::new(404).set_body_string("<html>gone</html>"),
                "/play/plugin" => ok.set_body_json(json!({
                    "contentUrl": "plugin://some.addon/?run", "contentType": "video/mp4",
                    "_links": {"viaplay:fallbackMedia": [
                        {"href": "file:///etc/passwd", "streamingFormat": "DASH"}
                    ]}
                })),
                "/play/huge" => ok.set_body_string(format!(
                    r#"{{"contentUrl": "https://cdn.example.com/x"}}{}"#,
                    " ".repeat(2 * 1024 * 1024)
                )),
                "/play/mixed" => ok.set_body_json(json!({
                    "streamingFormat": "HLS",
                    "_links": {
                        "viaplay:playlist": {"href": "https://cdn.example.com/main"},
                        "viaplay:fallbackMedia": [
                            {"href": "https://cdn.example.com/b", "streamingFormat": "DASH"},
                            {"href": "https://cdn.example.com/c", "streamingFormat": "HLS"},
                        ],
                        "viaplay:widevineLicense": {
                            "href": "https://drm.example.com/l{?deviceId}",
                            "templated": true
                        }
                    }
                })),
                _ => DeviceAuthRouter {
                    base: self.base.clone(),
                }
                .respond(request),
            }
        }
    }

    fn recording() -> (RecordingSender, AppContext) {
        let recorder = RecordingSender::default();
        let ctx = context(Arc::new(recorder.clone()));
        (recorder, ctx)
    }

    fn sent(recorder: &RecordingSender, kind: &str) -> Vec<Value> {
        let messages = recorder.messages.lock().unwrap();
        let of_kind = messages.iter().filter(|(_, v)| v["type"] == kind);
        of_kind.map(|(_, v)| v.clone()).collect()
    }

    async fn eventually(what: &str, condition: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "never happened: {what}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn setup(session: &ViaplaySession, ctx: &AppContext, root: &str, user: &str) {
        let message = json!({
            "type": "SETUP_INFO", "contentRoot": root, "countryCode": "se", "userId": user,
        });
        session.on_message(ctx, NS_VIAPLAY, &message).await;
    }

    async fn authorization_done(session: &ViaplaySession, ctx: &AppContext) {
        session
            .on_message(ctx, NS_VIAPLAY, &json!({"type": "AUTHORIZATION_DONE"}))
            .await;
    }

    #[tokio::test]
    async fn launch_credentials_never_reach_a_sender_chosen_host() {
        let (server, service) = Service::start().await;
        *service.links.lock().unwrap() = json!({"viaplay:tokenLogin": {"href": format!("{}/token{{?accessToken}}", server.uri())}});
        let mut session = session_with(&server, false, Some("launch-secret".into()));
        // The production host rules: the mock server is not a Viaplay host.
        session.api = ViaplayApi::new(
            reqwest::Client::new(),
            "device".into(),
            "test-agent".into(),
            Duration::ZERO,
        );
        let (_recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        let mut settled = session.auth_settled.subscribe();
        tokio::time::timeout(Duration::from_secs(5), settled.wait_for(|v| *v))
            .await
            .expect("the attempt should end")
            .unwrap();
        assert!(service.seen.lock().unwrap().is_empty());
        assert!(!session.state.lock().await.authenticated);
    }

    #[tokio::test]
    async fn each_receiver_has_its_own_login_cookies() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).insert_header("Set-Cookie", "login=one"))
            .mount(&server)
            .await;
        let app = Viaplay::new();
        let for_device = |id: &str| {
            let mut ctx = context(Arc::new(RecordingSender::default()));
            ctx.receiver.device_id = id.to_string();
            ctx
        };
        for device in ["one", "two", "one"] {
            let mut ctx = for_device(device);
            ctx.receiver.user_agent = "agent".into();
            let client = app.client_for(&ctx).await.unwrap();
            client.get(server.uri()).send().await.unwrap();
        }
        let sent_cookie: Vec<bool> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| request.headers.contains_key("cookie"))
            .collect();
        assert_eq!(sent_cookie, [false, false, true]);
        for n in 0..200 {
            app.client_for(&for_device(&n.to_string())).await.unwrap();
        }
        assert!(app.clients.lock().await.len() <= MAX_CLIENTS);
    }

    #[tokio::test]
    async fn production_client_leaves_redirects_to_the_api() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(302).insert_header("Location", "/elsewhere"))
            .mount(&server)
            .await;
        let (_recorder, ctx) = recording();
        let client = Viaplay::new().client_for(&ctx).await.unwrap();
        let response = client.get(server.uri()).send().await.unwrap();
        assert_eq!(response.status(), 302);
    }

    #[tokio::test]
    async fn null_setup_info_fields_read_as_missing() {
        let (server, _service) = Service::start().await;
        let session = session_with(&server, false, None);
        let (_recorder, ctx) = recording();
        for (name, language) in [(json!("TV"), json!("sv")), (Value::Null, Value::Null)] {
            let message = json!({
                "type": "SETUP_INFO", "contentRoot": server.uri(), "userId": null,
                "receiverName": name, "receiverLanguageCode": language,
            });
            let handled = session.on_message(&ctx, NS_VIAPLAY, &message).await;
            assert_eq!(handled, MessageDisposition::Handled);
        }
        let state = session.state.lock().await;
        assert_eq!(state.receiver_name, "TV");
        assert_eq!(state.receiver_language_code, "en");
    }

    #[test]
    fn credentials_are_dropped_from_keys_and_urls_only() {
        let data = json!({
            "accessToken": "a", "nested": [{"JWT": "b", "kept": 1}],
            "playUrl": "https://x.viaplay.se/p?a=1&access_token=c&b=2",
            "relative": "/p?authToken=d?e#id_token=f",
            "expression": "https://x.viaplay.se/p?access_token=f{&profileId}&t={profileId}",
            "placeholder": "https://x.viaplay.se/p?token={token}",
            "template": "https://x.viaplay.se/p{?accessToken}",
            "plain": "https://x.viaplay.se/p?q=%C3%A5+b",
            "text": "Why? A token = thanks",
        });
        let expected = json!({
            "nested": [{"kept": 1}],
            "playUrl": "https://x.viaplay.se/p?a=1&access_token=&b=2",
            "relative": "/p?authToken=#id_token=",
            "expression": "https://x.viaplay.se/p?access_token={&profileId}&t={profileId}",
            "placeholder": "https://x.viaplay.se/p?token={token}",
            "template": "https://x.viaplay.se/p{?accessToken}",
            "plain": "https://x.viaplay.se/p?q=%C3%A5+b",
            "text": "Why? A token = thanks",
        });
        assert_eq!(without_credentials(data), expected);
    }

    #[test]
    fn blanking_url_credentials_takes_linear_time() {
        let text = "&".repeat(64 * 1024) + "=";
        let started = std::time::Instant::now();
        assert_eq!(without_url_credentials(text.clone()), text);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn sign_in_gives_up_after_its_attempts() {
        let (server, service) = Service::start().await;
        *service.root.lock().unwrap() = Some(ResponseTemplate::new(503));
        let session = session_with(&server, false, None);
        let (_recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("the end", || *session.auth_settled.borrow()).await;
        assert_eq!(
            service.count("chromecastgoogletv4k-"),
            SIGN_IN_ATTEMPTS as usize
        );
    }

    #[tokio::test]
    async fn code_activated_by_another_account_is_given_up() {
        let (server, service) = Service::start().await;
        *service.activated.lock().unwrap() = true;
        let session = session_with(&server, false, None);
        let (_recorder, ctx) = recording();
        // Activation signs in user-1.
        setup(&session, &ctx, &server.uri(), "user-2").await;
        let mut settled = session.auth_settled.subscribe();
        tokio::time::timeout(Duration::from_secs(15), settled.wait_for(|v| *v))
            .await
            .expect("polling must end")
            .unwrap();
        assert!(!session.state.lock().await.authenticated);
        assert_eq!(service.count("/authorized"), MAX_ACTIVATION_CHECKS as usize);
    }

    #[tokio::test]
    async fn activation_survives_an_outage() {
        // Either the session check fails, or the login before it.
        for login_link_down in [false, true] {
            let (server, service) = Service::start().await;
            let session = session_with(&server, false, None);
            let (_recorder, ctx) = recording();
            setup(&session, &ctx, &server.uri(), "user-1").await;
            eventually("the device code", || service.count("/device-auth") == 1).await;
            if !login_link_down {
                *service.root.lock().unwrap() = Some(ResponseTemplate::new(503));
            }
            *service.login_link_down.lock().unwrap() = login_link_down;
            *service.activated.lock().unwrap() = true;
            let enough = MAX_ACTIVATION_CHECKS as usize + 1;
            tokio::time::timeout(Duration::from_secs(20), async {
                while service.count("/authorized") < enough {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("polling must go on");
            assert_eq!(service.count("/persistent") > 0, login_link_down);
            *service.root.lock().unwrap() = None;
            *service.login_link_down.lock().unwrap() = false;
            let mut settled = session.auth_settled.subscribe();
            tokio::time::timeout(Duration::from_secs(10), settled.wait_for(|v| *v))
                .await
                .expect("signed in once the outage is over")
                .unwrap();
            assert!(session.state.lock().await.authenticated);
        }
    }

    #[tokio::test]
    async fn stopped_session_starts_no_sign_in() {
        let (server, service) = Service::start().await;
        let session = session_with(&server, false, None);
        let (_recorder, ctx) = recording();
        session.on_stop(&ctx).await;
        setup(&session, &ctx, &server.uri(), "user-1").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(service.seen.lock().unwrap().is_empty());
        assert!(session.tasks.is_empty());
    }

    #[tokio::test]
    async fn persistent_login_with_an_empty_body_signs_in_and_releases_a_waiting_load() {
        let (server, service) = Service::start().await;
        *service.links.lock().unwrap() =
            json!({"viaplay:persistentLogin": {"href": format!("{}/persistent", server.uri())}});
        let mut session = session_with(&server, false, None);
        session.auth_timeout = Duration::from_secs(10);
        let (recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        session
            .resolve_media(
                &ctx,
                &load(Some(
                    json!({"playUrl": format!("{}/play/mixed", server.uri())}),
                )),
            )
            .await
            .expect("LOAD should wait for the login");
        eventually("SESSION_OK", || sent(&recorder, "SESSION_OK").len() == 1).await;
    }

    #[tokio::test]
    async fn token_login_uses_the_launch_credentials() {
        let (server, service) = Service::start().await;
        *service.links.lock().unwrap() = json!({"viaplay:tokenLogin": {"href": format!("{}/token{{?accessToken}}", server.uri())}});
        let session = session_with(&server, false, Some("launch-token".into()));
        let (recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("SESSION_OK", || sent(&recorder, "SESSION_OK").len() == 1).await;
        assert_eq!(service.count("/token?accessToken=launch-token"), 1);
    }

    #[tokio::test]
    async fn activation_reaches_senders_that_joined_while_it_was_pending() {
        let (server, service) = Service::start().await;
        let session = session_with(&server, false, None);
        let (first, first_ctx) = recording();
        setup(&session, &first_ctx, &server.uri(), "user-1").await;
        eventually("prompt", || {
            !sent(&first, "AUTHORIZATION_REQUIRED").is_empty()
        })
        .await;

        // A joining sender is told about the pending code, also when it
        // introduces itself as the same user, which must not void the code.
        let (second, second_ctx) = recording();
        session.on_sender_connected(&second_ctx, "sender-2").await;
        setup(&session, &second_ctx, &server.uri(), "user-1").await;
        let prompts = sent(&second, "AUTHORIZATION_REQUIRED");
        assert_eq!(prompts.len(), 2);
        for prompt in prompts {
            assert_eq!(prompt["receiverState"]["userCode"], "ABCD");
        }
        assert_eq!(
            sent(&second, "RECEIVER_STATE")[0]["receiverState"]["status"],
            "AUTHORIZATION_REQUIRED"
        );
        assert_eq!(service.count("/device-auth"), 1);

        // The poll then signs in and tells everyone.
        *service.activated.lock().unwrap() = true;
        eventually("SESSION_OK", || sent(&first, "SESSION_OK").len() == 1).await;
        assert_eq!(
            sent(&first, "SESSION_OK")[0]["receiverState"]["userCode"],
            Value::Null
        );

        // A repeated SETUP_INFO is answered without signing in again.
        let checks = service.count("chromecastgoogletv4k-");
        setup(&session, &second_ctx, &server.uri(), "user-1").await;
        assert_eq!(sent(&second, "SESSION_OK").len(), 1);
        assert!(session.state.lock().await.authenticated);
        assert_eq!(service.count("chromecastgoogletv4k-"), checks);
    }

    #[tokio::test]
    async fn expired_device_code_fails_loads_at_once_and_the_next_setup_starts_over() {
        for no_poll_link in [false, true] {
            let (server, service) = Service::start().await;
            *service.no_poll_link.lock().unwrap() = no_poll_link;
            let mut session = session_with(&server, false, None);
            session.auth_timeout = Duration::from_secs(20);
            session.code_lifetime = Duration::from_millis(1);
            let (recorder, ctx) = recording();
            setup(&session, &ctx, &server.uri(), "user-1").await;
            let request = load(Some(json!({"playUrl": "https://content.viaplay.se/x"})));
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                session.resolve_media(&ctx, &request),
            );
            let error = result.await.expect("must not wait on").unwrap_err();
            assert_eq!(error.reason(), "AUTH_REQUIRED");
            eventually("idle", || {
                let states = sent(&recorder, "RECEIVER_STATE");
                states
                    .last()
                    .is_some_and(|m| m["receiverState"]["status"] == "IDLE")
            })
            .await;
            setup(&session, &ctx, &server.uri(), "user-1").await;
            eventually("second code", || service.count("/device-auth") == 2).await;
        }
    }

    #[tokio::test]
    async fn sign_in_survives_a_failing_session_check() {
        let (server, service) = Service::start().await;
        *service.signed_in.lock().unwrap() = Some("user-1");
        *service.root.lock().unwrap() = Some(ResponseTemplate::new(503));
        let session = session_with(&server, false, None);
        let (recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("check", || service.count("chromecastgoogletv4k-") == 1).await;
        *service.root.lock().unwrap() = None;
        eventually("SESSION_OK", || sent(&recorder, "SESSION_OK").len() == 1).await;
        assert_eq!(service.count("/device-auth"), 0);
    }

    #[tokio::test]
    async fn expired_login_is_renewed_by_the_load_that_finds_out() {
        let (server, service) = Service::start().await;
        *service.links.lock().unwrap() =
            json!({"viaplay:persistentLogin": {"href": format!("{}/persistent", server.uri())}});
        let mut session = session_with(&server, false, None);
        session.auth_timeout = Duration::from_secs(10);
        let (_recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        let url = format!("{}/play/mixed", server.uri());
        let request = load(Some(json!({"playUrl": url, "productUrl": "p"})));
        session.resolve_media(&ctx, &request).await.unwrap();

        *service.signed_in.lock().unwrap() = None;
        *service.expired.lock().unwrap() = true;
        session
            .resolve_media(&ctx, &request)
            .await
            .expect("the LOAD should sign in again");
        assert_eq!(service.count("/persistent"), 2);
    }

    #[tokio::test]
    async fn refusal_by_another_host_does_not_restart_the_sign_in() {
        let (server, service) = Service::start().await;
        *service.signed_in.lock().unwrap() = Some("user-1");
        let mut session = session_with(&server, false, None);
        session.auth_timeout = Duration::from_secs(5);
        let (_recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        // Directly, and through a redirect from a login host.
        let elsewhere = server.uri().replace("127.0.0.1", "localhost");
        for url in [
            format!("{elsewhere}/play/refused-late"),
            format!("{}/play/elsewhere", server.uri()),
        ] {
            let request = load(Some(json!({"playUrl": url})));
            let error = session.resolve_media(&ctx, &request).await.unwrap_err();
            assert_eq!(error.reason(), "AUTH_REQUIRED");
        }
        assert_eq!(service.count("/play/refused-late"), 2);
        assert_eq!(service.count("chromecastgoogletv4k-"), 1);
    }

    #[tokio::test]
    async fn refusal_for_a_replaced_user_leaves_the_new_sign_in_alone() {
        let (server, service) = Service::start().await;
        *service.signed_in.lock().unwrap() = Some("user-1");
        let mut session = session_with(&server, false, None);
        session.auth_timeout = Duration::from_secs(2);
        let (recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("SESSION_OK", || !sent(&recorder, "SESSION_OK").is_empty()).await;

        let request = load(Some(
            json!({"playUrl": format!("{}/play/refused-late", server.uri())}),
        ));
        let (result, ()) = tokio::join!(session.resolve_media(&ctx, &request), async {
            eventually("request", || service.count("/play/refused-late") == 1).await;
            setup(&session, &ctx, &server.uri(), "user-2").await;
            eventually("prompt", || service.count("/device-auth") == 1).await;
        });
        assert_eq!(result.unwrap_err().reason(), "AUTH_REQUIRED");
        assert_eq!(service.count("/device-auth"), 1);
        assert!(session.state.lock().await.pending_auth.is_some());
    }

    #[tokio::test]
    async fn hostile_login_link_is_not_followed_with_the_launch_token() {
        let (server, service) = Service::start().await;
        *service.links.lock().unwrap() = json!({
            "viaplay:tokenLogin": {"href": "https://evil.invalid/{?accessToken}"},
            "viaplay:deviceAuthorization": {"href": format!("{}/device-auth", server.uri())},
        });
        let session = session_with(&server, false, Some("launch-token".into()));
        let (recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        // Refused at once, so the flow moves on to a device code.
        eventually("prompt", || {
            !sent(&recorder, "AUTHORIZATION_REQUIRED").is_empty()
        })
        .await;
        assert_eq!(service.count("launch-token"), 0);
    }

    #[tokio::test]
    async fn check_for_the_previous_user_does_not_sign_in_the_next() {
        let (server, service) = Service::start().await;
        let session = session_with(&server, false, None);
        let (recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("prompt", || {
            !sent(&recorder, "AUTHORIZATION_REQUIRED").is_empty()
        })
        .await;

        *service.root.lock().unwrap() = Some(
            ResponseTemplate::new(200)
                .set_body_json(json!({"user": {"userId": "user-1"}}))
                .set_delay(Duration::from_millis(300)),
        );
        let before = service.count("chromecastgoogletv4k-");
        authorization_done(&session, &ctx).await;
        eventually("check", || service.count("chromecastgoogletv4k-") > before).await;
        *service.root.lock().unwrap() = None;
        setup(&session, &ctx, &server.uri(), "user-2").await;

        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(sent(&recorder, "SESSION_OK").is_empty());
        assert!(!session.state.lock().await.authenticated);
    }

    #[tokio::test]
    async fn authorization_done_runs_one_check_and_a_failed_one_keeps_loads_waiting() {
        let (server, service) = Service::start().await;
        let session = session_with(&server, false, None);
        let (recorder, ctx) = recording();
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("prompt", || {
            !sent(&recorder, "AUTHORIZATION_REQUIRED").is_empty()
        })
        .await;

        *service.root.lock().unwrap() = Some(
            ResponseTemplate::new(200)
                .set_body_string("not json")
                .set_delay(Duration::from_millis(200)),
        );
        let before = service.count("chromecastgoogletv4k-");
        for _ in 0..5 {
            authorization_done(&session, &ctx).await;
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(service.count("chromecastgoogletv4k-") - before, 1);
        assert!(!*session.auth_settled.borrow());
    }

    #[tokio::test]
    async fn stop_ends_a_check_in_flight() {
        let (server, service) = Service::start().await;
        let session = session_with(&server, false, None);
        let (recorder, ctx) = recording();
        *service.root.lock().unwrap() = Some(
            ResponseTemplate::new(200)
                .set_body_json(json!({"user": {"userId": "user-1"}}))
                .set_delay(Duration::from_millis(500)),
        );
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("check", || service.count("chromecastgoogletv4k-") == 1).await;
        tokio::time::timeout(Duration::from_millis(400), session.on_stop(&ctx))
            .await
            .expect("stop must not wait for the request");
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(recorder.messages.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn device_code_arriving_after_sign_in_is_not_prompted() {
        let (server, service) = Service::start().await;
        let session = session_with(&server, false, None);
        let (recorder, ctx) = recording();
        *service.device_auth_delay.lock().unwrap() = Duration::from_millis(400);
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("device-auth", || service.count("/device-auth") == 1).await;
        *service.signed_in.lock().unwrap() = Some("user-1");
        authorization_done(&session, &ctx).await;
        eventually("SESSION_OK", || sent(&recorder, "SESSION_OK").len() == 1).await;

        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(sent(&recorder, "AUTHORIZATION_REQUIRED").is_empty());
        assert_eq!(session.state.lock().await.status(), "IDLE");
    }

    #[tokio::test]
    async fn goto_idle_stops_only_the_current_media() {
        #[derive(Default)]
        struct Playback(StdMutex<u32>);
        #[async_trait]
        impl vibecast_sdk::PlaybackController for Playback {
            async fn load(&self, _media: PlaybackMedia) {}
            async fn play(&self) {}
            async fn pause(&self) {}
            async fn seek(&self, _position: f64) {}
            async fn stop(&self) {
                panic!("could stop a LOAD sent after GOTO_IDLE");
            }
            async fn stop_current(&self) {
                *self.0.lock().unwrap() += 1;
            }
        }
        let server = MockServer::start().await;
        let session = session_with(&server, true, None);
        let playback = Arc::new(Playback::default());
        let (recorder, ctx) = recording();
        let ctx = ctx.with_playback_controller(playback.clone());
        let playing = PlaybackState {
            content_id: Some("load-2".into()),
            player_state: PlayerState::Playing,
            current_time: 10.0,
            duration: Some(60.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        session.on_playback_update(&ctx, playing).await;
        let before = sent(&recorder, "RECEIVER_STATE").len();
        session
            .on_message(&ctx, NS_VIAPLAY, &json!({"type": "GOTO_IDLE"}))
            .await;
        assert_eq!(*playback.0.lock().unwrap(), 1);
        // When `stop_current` is dropped as stale, Viaplay stays CASTING until
        // the hub reports IDLE via `on_playback_update`.
        assert!(session.state.lock().await.is_casting());
        assert_eq!(sent(&recorder, "RECEIVER_STATE").len(), before);

        // When already idle, GOTO_IDLE still broadcasts the IDLE state.
        let idle = PlaybackState {
            content_id: Some("load-2".into()),
            player_state: PlayerState::Idle,
            current_time: 10.0,
            duration: Some(60.0),
            idle_reason: Some(vibecast_sdk::IdleReason::Cancelled),
            playback_rate: 1.0,
            media_dropped: true,
        };
        session.on_playback_update(&ctx, idle).await;
        let before_idle = sent(&recorder, "RECEIVER_STATE").len();
        session
            .on_message(&ctx, NS_VIAPLAY, &json!({"type": "GOTO_IDLE"}))
            .await;
        assert_eq!(sent(&recorder, "RECEIVER_STATE").len(), before_idle + 1);
    }

    #[tokio::test]
    async fn session_ok_reports_paused_playback_as_casting() {
        let (server, service) = Service::start().await;
        *service.signed_in.lock().unwrap() = Some("user-1");
        let session = session_with(&server, false, None);
        let (recorder, ctx) = recording();
        let paused = PlaybackState {
            content_id: None,
            player_state: PlayerState::Paused,
            current_time: 5.0,
            duration: Some(60.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        session.on_playback_update(&ctx, paused).await;
        setup(&session, &ctx, &server.uri(), "user-1").await;
        eventually("SESSION_OK", || sent(&recorder, "SESSION_OK").len() == 1).await;
        assert_eq!(
            sent(&recorder, "SESSION_OK")[0]["receiverState"]["status"],
            "CASTING"
        );
    }

    #[tokio::test]
    async fn streams_carry_their_own_type_and_an_expanded_license_url() {
        let (server, _service) = Service::start().await;
        let session = session_with(&server, true, None);
        let (_recorder, ctx) = recording();
        let custom = json!({
            "playUrl": format!("{}/play/mixed", server.uri()),
            "accessToken": "secret",
            "productUrl": "https://content.viaplay.se/p?token=secret&a=1",
        });
        let media = session
            .resolve_media(&ctx, &load(Some(custom)))
            .await
            .unwrap();
        let types: Vec<_> = media
            .streams
            .iter()
            .map(|s| s.content_type.as_str())
            .collect();
        assert_eq!(
            types,
            [
                "application/x-mpegURL",
                "application/dash+xml",
                "application/x-mpegURL"
            ]
        );
        assert_eq!(
            media.streams[0].drm.as_ref().unwrap().license_url,
            "https://drm.example.com/l?deviceId=receiver-device-id"
        );
        assert!(!media.custom_data.unwrap().to_string().contains("secret"));
        let product_url = session.state.lock().await.current_product_url.clone();
        assert_eq!(
            product_url.as_deref(),
            Some("https://content.viaplay.se/p?token=&a=1")
        );
    }

    #[tokio::test]
    async fn stream_errors_keep_their_status_and_bodies_are_bounded() {
        let (server, _service) = Service::start().await;
        let session = session_with(&server, true, None);
        let (_recorder, ctx) = recording();
        for (path, reason) in [
            ("gone", "CONTENT_UNAVAILABLE"),
            ("plugin", "CONTENT_UNAVAILABLE"),
            ("huge", "UPSTREAM_FAILURE"),
        ] {
            let custom = json!({
                "playUrl": format!("{}/play/{path}", server.uri()), "productUrl": "p",
            });
            let error = session
                .resolve_media(&ctx, &load(Some(custom)))
                .await
                .unwrap_err();
            assert_eq!(error.reason(), reason, "{path}");
            assert!(session.state.lock().await.current_product_url.is_none());
        }
    }
}

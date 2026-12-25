//! YouTube Lounge pairing and BrowserChannel command transport.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{mpsc, watch, Notify};
use url::Url;
use vibecast_sdk::{IdleReason, PlaybackState, PlayerState, ReceiverContext, VolumeState};

#[derive(Default)]
struct PlaybackQueueState {
    queue: VecDeque<PlaybackState>,
    closed: bool,
}

struct PlaybackQueueInner {
    capacity: usize,
    state: Mutex<PlaybackQueueState>,
    notify: Notify,
}

/// Bounded FIFO playback-state sender that never blocks. When full, it evicts
/// the oldest non-`Idle` report, else the oldest non-terminal `Idle` report
/// (not `Finished`/`Cancelled`/`Error`), else the oldest queued report.
pub(crate) struct PlaybackSender {
    inner: Arc<PlaybackQueueInner>,
}

/// Receiver paired with [`PlaybackSender`].
pub(crate) struct PlaybackReceiver {
    inner: Arc<PlaybackQueueInner>,
}

pub(crate) fn playback_channel(capacity: usize) -> (PlaybackSender, PlaybackReceiver) {
    let inner = Arc::new(PlaybackQueueInner {
        capacity: capacity.max(1),
        state: Mutex::new(PlaybackQueueState::default()),
        notify: Notify::new(),
    });
    (
        PlaybackSender {
            inner: Arc::clone(&inner),
        },
        PlaybackReceiver { inner },
    )
}

impl PlaybackSender {
    pub(crate) fn send(&self, item: PlaybackState) {
        {
            let mut state = self.inner.state.lock().unwrap();
            if state.closed {
                return;
            }
            if state.queue.len() >= self.inner.capacity {
                // Evict the oldest non-Idle report first, then the oldest non-terminal
                // Idle report (bare/Interrupted), and only drop the oldest terminal Idle
                // transition (Finished/Cancelled/Error) when every slot is one.
                let evict = state
                    .queue
                    .iter()
                    .position(|s| s.player_state != PlayerState::Idle)
                    .or_else(|| {
                        state.queue.iter().position(|s| {
                            !matches!(
                                s.idle_reason,
                                Some(
                                    IdleReason::Finished
                                        | IdleReason::Cancelled
                                        | IdleReason::Error
                                )
                            )
                        })
                    })
                    .unwrap_or(0);
                state.queue.remove(evict);
            }
            state.queue.push_back(item);
        }
        self.inner.notify.notify_one();
    }
}

impl Drop for PlaybackSender {
    fn drop(&mut self) {
        self.inner.state.lock().unwrap().closed = true;
        self.inner.notify.notify_waiters();
    }
}

impl PlaybackReceiver {
    pub(crate) async fn recv(&mut self) -> Option<PlaybackState> {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.inner.state.lock().unwrap();
                if let Some(item) = state.queue.pop_front() {
                    return Some(item);
                }
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Option<PlaybackState> {
        self.inner.state.lock().unwrap().queue.pop_front()
    }
}

const LOUNGE_BASE: &str = "https://www.youtube.com/api/lounge";
const USER_AGENT: &str =
    "Mozilla/5.0 (Linux; Android 11) AppleWebKit/537.36 Chrome/120 Safari/537.36 CrKey/1.56";
const MAX_FRAME_LENGTH: usize = 1024 * 1024;
/// Used when the token response carries no refresh interval.
const DEFAULT_TOKEN_REFRESH: Duration = Duration::from_secs(24 * 60 * 60);
/// Floor for the server's interval, and the retry delay after a failed refresh.
const MIN_TOKEN_REFRESH: Duration = Duration::from_secs(60);
/// Position change between player reports (~1 s apart) treated as a seek.
const POSITION_JUMP_SECS: f64 = 3.0;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum LoungeCommand {
    SetPlaylist {
        video_ids: Vec<String>,
        current_index: usize,
        current_time: f64,
        list_id: Option<String>,
        ctt: Option<String>,
        player_params: Option<String>,
        autoplay: bool,
    },
    UpdatePlaylist {
        video_ids: Vec<String>,
        list_id: Option<String>,
    },
    SetVideo {
        video_id: String,
        current_time: f64,
        list_id: Option<String>,
        ctt: Option<String>,
        player_params: Option<String>,
        autoplay: bool,
    },
    AddVideo {
        video_id: String,
    },
    InsertVideo {
        video_id: String,
        index: Option<usize>,
        insert_before: Option<String>,
    },
    RemoveVideo {
        video_id: Option<String>,
        index: Option<usize>,
    },
    MoveVideo {
        video_id: Option<String>,
        index: Option<usize>,
        new_index: usize,
    },
    ClearPlaylist,
    SetVolume {
        volume: Option<u8>,
        delta: Option<i16>,
        muted: Option<bool>,
    },
    Play,
    Pause,
    Seek(f64),
    Next,
    Previous,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoveOutcome {
    Unchanged,
    Updated,
    LoadCurrent,
    Emptied,
}

pub(crate) fn insert_video(
    video_ids: &mut Vec<String>,
    current_index: &mut usize,
    selected: bool,
    video_id: String,
    index: Option<usize>,
    insert_before: Option<&str>,
) {
    let pos = insert_before
        .and_then(|target| video_ids.iter().position(|id| id == target))
        .or_else(|| index.map(|i| i.min(video_ids.len())))
        .unwrap_or(video_ids.len());
    if selected && pos <= *current_index {
        *current_index += 1;
    }
    video_ids.insert(pos, video_id);
}

fn find_video_index(
    video_ids: &[String],
    video_id: Option<&str>,
    index: Option<usize>,
) -> Option<usize> {
    if let Some(i) = index.filter(|i| *i < video_ids.len()) {
        match video_id {
            Some(id) if video_ids[i] != id => video_ids.iter().position(|v| v == id),
            _ => Some(i),
        }
    } else {
        video_id.and_then(|id| video_ids.iter().position(|v| v == id))
    }
}

pub(crate) fn remove_video(
    video_ids: &mut Vec<String>,
    current_index: &mut usize,
    selected: bool,
    video_id: Option<&str>,
    index: Option<usize>,
) -> RemoveOutcome {
    let Some(remove_idx) = find_video_index(video_ids, video_id, index) else {
        return RemoveOutcome::Unchanged;
    };
    video_ids.remove(remove_idx);
    if video_ids.is_empty() {
        *current_index = 0;
        RemoveOutcome::Emptied
    } else if !selected {
        RemoveOutcome::Updated
    } else if remove_idx < *current_index {
        *current_index -= 1;
        RemoveOutcome::Updated
    } else if remove_idx == *current_index {
        *current_index = (*current_index).min(video_ids.len() - 1);
        RemoveOutcome::LoadCurrent
    } else {
        RemoveOutcome::Updated
    }
}

pub(crate) fn move_video(
    video_ids: &mut Vec<String>,
    current_index: &mut usize,
    selected: bool,
    video_id: Option<&str>,
    index: Option<usize>,
    new_index: usize,
) -> bool {
    let Some(from) = find_video_index(video_ids, video_id, index) else {
        return false;
    };
    let to = new_index.min(video_ids.len() - 1);
    if from == to {
        return false;
    }
    let item = video_ids.remove(from);
    video_ids.insert(to, item);
    if selected {
        if from == *current_index {
            *current_index = to;
        } else if from < *current_index && to >= *current_index {
            *current_index -= 1;
        } else if from > *current_index && to <= *current_index {
            *current_index += 1;
        }
    }
    true
}

pub(crate) fn next_video_index(selected: bool, current_index: usize, len: usize) -> Option<usize> {
    let next = if selected { current_index + 1 } else { 0 };
    (next < len).then_some(next)
}

/// Resolve a Lounge `setVolume` payload against the last known output volume.
///
/// Returns `None` when both `base` and `volume` are `None` (even if `muted` is
/// set). When both `volume` and `delta` are supplied, applies `delta` on top
/// of `volume`. When `muted` is omitted, preserves `base.muted` if known and
/// defaults to `false` otherwise.
pub(crate) fn resolve_volume(
    base: Option<VolumeState>,
    volume: Option<u8>,
    delta: Option<i16>,
    muted: Option<bool>,
) -> Option<VolumeState> {
    let percent = if let Some(v) = volume {
        i16::from(v.min(100))
    } else {
        i16::from(lounge_volume(base?).0)
    };
    let percent = match delta {
        Some(d) => percent.saturating_add(d).clamp(0, 100),
        None => percent.clamp(0, 100),
    };
    let level = f64::from(percent) / 100.0;
    let muted = muted.unwrap_or_else(|| base.is_some_and(|b| b.muted));
    Some(VolumeState { level, muted })
}

pub(crate) struct LoungeConnection {
    http: reqwest::Client,
    headers: HeaderMap,
    base: Url,
    bind_url: Url,
    bound: BoundSession,
    screen_id: String,
    device_id: String,
    lounge_token: String,
    refresh_interval_ms: Option<u64>,
    token_refresh_at: tokio::time::Instant,
    discovery_device_id: String,
    current: CurrentMedia,
    pending_incoming: Vec<Incoming>,
    /// The receiver's output volume, once the hub has reported it.
    volume: Option<VolumeState>,
    /// The Lounge volume the remote last heard pushed. The next bind pushes
    /// the current level if it differs from this, which covers a failed push
    /// or a change while unbound.
    pushed_volume: Option<(u8, bool)>,
    /// True when an auto-advance started or a previous `Outbound::HasPreviousNext`
    /// post failed, so the next bind's opening batch resends it.
    pending_has_previous_next: bool,
}

#[derive(Clone)]
pub(crate) struct LoungeIdentity {
    pub(crate) screen_id: String,
    pub(crate) device_id: String,
    pub(crate) lounge_token: String,
    pub(crate) refresh_interval_ms: Option<u64>,
}

#[derive(Clone)]
struct BoundSession {
    sid: String,
    gsession_id: String,
    aid: u64,
    rid: u64,
    ofs: u64,
}

#[derive(Default)]
struct CurrentMedia {
    video_ids: Vec<String>,
    video_id: Option<String>,
    list_id: Option<String>,
    /// Track-scoped `ctt` echoed in `nowPlaying` only for the track explicitly
    /// selected by `setPlaylist` or `setVideo`. `select_fresh` clears it so
    /// unconfirmed tokens are never echoed, while `QueueState::credential` in
    /// `lib.rs` retains the token for `/player` resolution across tracks from
    /// that command.
    ctt: Option<String>,
    player_params: Option<String>,
    /// Client playback nonce, fresh per video like the TV client's.
    cpn: String,
    current_index: usize,
    selected: bool,
    next_pending: bool,
    /// True once a non-stale `Playing` or `Paused` report has arrived for the
    /// currently selected track (ignoring the hub's synthetic pre-load
    /// `Buffering`); prevents a duplicate or trailing `Idle(Finished)` from
    /// double-advancing before the new track actually begins playing.
    reported_active: bool,
    state: Option<PlaybackState>,
}

impl CurrentMedia {
    fn select(&mut self, index: usize) {
        self.current_index = index;
        self.video_id = self.video_ids.get(index).cloned();
        self.selected = self.video_id.is_some();
        self.cpn = new_cpn();
    }

    fn select_fresh(&mut self, index: usize, current_time: f64) {
        self.select(index);
        self.ctt = None;
        self.player_params = None;
        self.next_pending = false;
        self.reported_active = false;
        self.state = Some(PlaybackState {
            content_id: None,
            player_state: PlayerState::Buffering,
            current_time,
            duration: None,
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        });
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn has_previous(&self) -> bool {
        self.selected && self.current_index > 0
    }

    fn next_index(&self) -> Option<usize> {
        next_video_index(self.selected, self.current_index, self.video_ids.len())
    }

    fn has_next(&self) -> bool {
        self.next_index().is_some()
    }
}

fn new_cpn() -> String {
    use base64::Engine as _;
    let bytes = uuid::Uuid::new_v4().into_bytes();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes[..12])
}

/// Returns `id` only when it matches the 11-character YouTube video-id format
/// (`[A-Za-z0-9_-]{11}`); otherwise returns `"<redacted>"` so URLs, paths,
/// query strings, and tokens from `LOAD` or Lounge responses never hit logs.
fn sanitize_content_id_for_log(id: &str) -> &str {
    if crate::resolver::valid_video_id(id) {
        id
    } else {
        "<redacted>"
    }
}

#[derive(Debug, Error)]
pub(crate) enum LoungeError {
    #[error("YouTube Lounge HTTP request failed")]
    Http(#[from] reqwest::Error),
    #[error("YouTube Lounge JSON response was invalid")]
    Json(#[from] serde_json::Error),
    #[error("YouTube Lounge state could not be stored")]
    Io(#[from] std::io::Error),
    #[error("YouTube Lounge protocol error: {0}")]
    Protocol(&'static str),
}

impl LoungeError {
    /// The Lounge server refused the request (as opposed to a transient failure).
    fn is_rejection(&self) -> bool {
        match self {
            Self::Http(error) => error
                .status()
                .is_some_and(|status| status.is_client_error()),
            Self::Protocol(_) => true,
            Self::Json(_) | Self::Io(_) => false,
        }
    }
}

impl LoungeConnection {
    pub(crate) async fn establish(
        http: reqwest::Client,
        receiver: &ReceiverContext,
        app_id: &str,
    ) -> Result<Self, LoungeError> {
        Self::establish_at(http, receiver, app_id, LOUNGE_BASE).await
    }

    async fn establish_at(
        http: reqwest::Client,
        receiver: &ReceiverContext,
        app_id: &str,
        base: &str,
    ) -> Result<Self, LoungeError> {
        let base = Url::parse(base).map_err(|_| LoungeError::Protocol("invalid base URL"))?;
        // Like a real TV, keep one screen per receiver so a returning phone finds
        // the same Lounge; only the token is refreshed.
        let screen_path = receiver
            .data_dir
            .join(format!("lounge-{}.json", receiver.device_id));
        let stored = load_screen(&screen_path);
        let stored_token = match &stored {
            Some(screen) => match lounge_token(&http, &base, &screen.screen_id).await {
                Ok(token) => Some((screen.clone(), token)),
                Err(error) if error.is_rejection() => {
                    tracing::warn!(%error, "stored YouTube screen rejected; pairing a new one");
                    None
                }
                Err(error) => return Err(error),
            },
            None => None,
        };
        let (screen, token) = match stored_token {
            Some(paired) => paired,
            None => {
                let screen = generate_screen(&http, &base).await?;
                let token = lounge_token(&http, &base, &screen.screen_id).await?;
                (screen, token)
            }
        };
        if stored.as_ref() != Some(&screen) {
            if let Err(error) = save_screen(&screen_path, &screen) {
                tracing::warn!(%error, "failed to persist YouTube screen");
            }
        }
        let lounge_token = token.lounge_token;
        let device_id = screen.device_id.clone();
        let discovery_device_id = cast_cloud_device_id(&receiver.device_id);
        let bind_url = build_bind_url(
            &base,
            &screen.screen_id_secret,
            &lounge_token,
            &device_id,
            receiver,
        )?;
        let headers = lounge_headers(receiver, &discovery_device_id, app_id);
        let (bound, pending_incoming) = initial_bind(&http, &headers, &bind_url).await?;

        Ok(Self {
            http,
            headers,
            base,
            bind_url,
            bound,
            screen_id: screen.screen_id,
            device_id,
            lounge_token,
            refresh_interval_ms: token.refresh_interval_ms,
            token_refresh_at: token_refresh_at(token.refresh_interval_ms),
            discovery_device_id,
            current: CurrentMedia::default(),
            pending_incoming,
            volume: None,
            pushed_volume: None,
            pending_has_previous_next: false,
        })
    }

    pub(crate) fn identity(&self) -> LoungeIdentity {
        LoungeIdentity {
            screen_id: self.screen_id.clone(),
            device_id: self.device_id.clone(),
            lounge_token: self.lounge_token.clone(),
            refresh_interval_ms: self.refresh_interval_ms,
        }
    }

    /// Serves the Lounge until cancelled, publishing the identity (and every
    /// refreshed lounge token) on `identity_tx`.
    pub(crate) async fn run(
        mut self,
        command_tx: mpsc::Sender<LoungeCommand>,
        mut playback_rx: PlaybackReceiver,
        mut volume_rx: watch::Receiver<Option<VolumeState>>,
        identity_tx: watch::Sender<Option<LoungeIdentity>>,
        mut cancel: watch::Receiver<bool>,
    ) {
        let _ = identity_tx.send(Some(self.identity()));
        loop {
            if *cancel.borrow() {
                return;
            }

            match self
                .run_bound(
                    &command_tx,
                    &mut playback_rx,
                    &mut volume_rx,
                    &identity_tx,
                    &mut cancel,
                )
                .await
            {
                Ok(()) => return,
                Err(error) => tracing::warn!(%error, "YouTube Lounge session interrupted"),
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                result = cancel.changed() => {
                    if result.is_err() || *cancel.borrow() {
                        return;
                    }
                }
            }

            match initial_bind(&self.http, &self.headers, &self.bind_url).await {
                Ok((bound, pending)) => {
                    self.bound = bound;
                    self.pending_incoming = pending;
                }
                Err(error) => {
                    tracing::warn!(%error, "YouTube Lounge rebind failed");
                }
            }
        }
    }

    async fn run_bound(
        &mut self,
        command_tx: &mpsc::Sender<LoungeCommand>,
        playback_rx: &mut PlaybackReceiver,
        volume_rx: &mut watch::Receiver<Option<VolumeState>>,
        identity_tx: &watch::Sender<Option<LoungeIdentity>>,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), LoungeError> {
        // Same opening batch as the Shield, plus `HasPreviousNext` if an
        // auto-advance or prior push did not reach the remote, and the latest
        // volume if the remote has not heard it.
        let heard = self.pushed_volume;
        let mut opening = vec![
            Outbound::AutoplayMode,
            Outbound::NowPlaying,
            Outbound::NowPlayingShorts,
            Outbound::DiscoveryDeviceId,
        ];
        if self.pending_has_previous_next {
            opening.push(Outbound::HasPreviousNext);
        }
        opening.extend(self.handle_volume(*volume_rx.borrow_and_update()));
        if let Err(error) = self.post(&opening).await {
            self.pushed_volume = heard;
            return Err(error);
        }

        // The server delivers loungeStatus/getNowPlaying/getDiscoveryDeviceId inside the
        // bind response and never resends them, so drain those before the poll loop.
        let pending = std::mem::take(&mut self.pending_incoming);
        if self.dispatch(&pending, command_tx).await?.is_break() {
            return Ok(());
        }

        // One long-poll stays open across the other arms: dropping it on every
        // volume or playback push would reconnect and delay remote commands.
        let mut poll = Box::pin(self.next_poll());
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(self.token_refresh_at) => {
                    self.refresh_token(identity_tx).await;
                }
                result = cancel.changed() => {
                    if result.is_err() || *cancel.borrow() {
                        return Ok(());
                    }
                }
                state = playback_rx.recv() => {
                    let Some(state) = state else { return Ok(()); };
                    if self.process_playback(state, command_tx).await?.is_break() {
                        return Ok(());
                    }
                }
                result = volume_rx.changed() => {
                    if result.is_err() {
                        return Ok(());
                    }
                    let heard = self.pushed_volume;
                    let outbound = self.handle_volume(*volume_rx.borrow_and_update());
                    if !outbound.is_empty() {
                        if let Err(error) = self.post(&outbound).await {
                            // Not heard: the next bind pushes it again.
                            self.pushed_volume = heard;
                            return Err(error);
                        }
                    }
                }
                result = &mut poll => {
                    match result {
                        Ok(batch) => {
                            self.bound.aid = self.bound.aid.max(batch.aid);
                            if self.dispatch(&batch.messages, command_tx).await?.is_break() {
                                return Ok(());
                            }
                        }
                        Err(LoungeError::Http(error)) if error.is_timeout() => {}
                        Err(error) => return Err(error),
                    }
                    poll = Box::pin(self.next_poll());
                }
            }
        }
    }

    /// The next long-poll for remote commands, owning what it needs so it can
    /// stay open while `run_bound` handles other events. Posts change only
    /// `rid`/`ofs`, which the poll does not send.
    fn next_poll(&self) -> impl std::future::Future<Output = Result<IncomingBatch, LoungeError>> {
        let (http, headers) = (self.http.clone(), self.headers.clone());
        let (bind_url, bound) = (self.bind_url.clone(), self.bound.clone());
        async move { poll_commands(&http, &headers, &bind_url, &bound).await }
    }

    /// Renews the lounge token before it expires, as the TV receiver does, so a
    /// long-lived session stays joinable and can still rebind. The current bind
    /// keeps working; the new token is used from the next (re)bind on.
    async fn refresh_token(&mut self, identity_tx: &watch::Sender<Option<LoungeIdentity>>) {
        match lounge_token(&self.http, &self.base, &self.screen_id).await {
            Ok(token) => {
                set_query_param(&mut self.bind_url, "loungeIdToken", &token.lounge_token);
                self.lounge_token = token.lounge_token;
                self.refresh_interval_ms = token.refresh_interval_ms;
                self.token_refresh_at = token_refresh_at(token.refresh_interval_ms);
                let _ = identity_tx.send(Some(self.identity()));
                tracing::debug!("refreshed YouTube lounge token");
            }
            Err(error) => {
                tracing::warn!(%error, "YouTube lounge token refresh failed; retrying");
                self.token_refresh_at = tokio::time::Instant::now() + MIN_TOKEN_REFRESH;
            }
        }
    }

    /// Applies one received batch. The server never resends it, so every command
    /// reaches the player even when a post to the Lounge fails; only the replies
    /// after the failure are skipped, and the next bind's opening batch announces
    /// the resulting state.
    async fn dispatch(
        &mut self,
        messages: &[Incoming],
        command_tx: &mpsc::Sender<LoungeCommand>,
    ) -> Result<std::ops::ControlFlow<()>, LoungeError> {
        let mut posted = Ok(());
        for incoming in messages {
            tracing::debug!(incoming = %incoming.summary(), "YouTube Lounge message received");
            let outbound = self.handle_internal(incoming);
            if let Incoming::Command(command) = incoming {
                if command_tx.send(command.clone()).await.is_err() {
                    return Ok(std::ops::ControlFlow::Break(()));
                }
            }
            if posted.is_ok() && !outbound.is_empty() {
                posted = self.post(&outbound).await;
            } else if outbound
                .iter()
                .any(|item| matches!(item, Outbound::HasPreviousNext))
            {
                self.pending_has_previous_next = true;
            }
        }
        posted.map(|()| std::ops::ControlFlow::Continue(()))
    }

    fn handle_internal(&mut self, incoming: &Incoming) -> Vec<Outbound> {
        match incoming {
            Incoming::Command(LoungeCommand::SetPlaylist {
                video_ids,
                current_index,
                current_time,
                list_id,
                ctt,
                player_params,
                ..
            }) => {
                self.current.video_ids.clone_from(video_ids);
                let index = (*current_index).min(self.current.video_ids.len().saturating_sub(1));
                self.current.select_fresh(index, *current_time);
                self.current.list_id.clone_from(list_id);
                self.current.ctt.clone_from(ctt);
                self.current.player_params.clone_from(player_params);
                vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
            }
            Incoming::Command(LoungeCommand::UpdatePlaylist { video_ids, list_id }) => {
                self.current.video_ids.clone_from(video_ids);
                self.current.list_id.clone_from(list_id);
                self.advance_if_next_pending()
            }
            Incoming::Command(LoungeCommand::SetVideo {
                video_id,
                current_time,
                list_id,
                ctt,
                player_params,
                ..
            }) => {
                self.current.video_ids = vec![video_id.clone()];
                self.current.select_fresh(0, *current_time);
                self.current.list_id.clone_from(list_id);
                self.current.ctt.clone_from(ctt);
                self.current.player_params.clone_from(player_params);
                vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
            }
            Incoming::Command(LoungeCommand::AddVideo { video_id }) => {
                self.current.video_ids.push(video_id.clone());
                self.advance_if_next_pending()
            }
            Incoming::Command(LoungeCommand::InsertVideo {
                video_id,
                index,
                insert_before,
            }) => {
                insert_video(
                    &mut self.current.video_ids,
                    &mut self.current.current_index,
                    self.current.selected,
                    video_id.clone(),
                    *index,
                    insert_before.as_deref(),
                );
                self.advance_if_next_pending()
            }
            Incoming::Command(LoungeCommand::RemoveVideo { video_id, index }) => {
                match remove_video(
                    &mut self.current.video_ids,
                    &mut self.current.current_index,
                    self.current.selected,
                    video_id.as_deref(),
                    *index,
                ) {
                    RemoveOutcome::Unchanged => Vec::new(),
                    RemoveOutcome::Updated => vec![Outbound::HasPreviousNext],
                    RemoveOutcome::LoadCurrent => {
                        self.current.select_fresh(self.current.current_index, 0.0);
                        vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
                    }
                    RemoveOutcome::Emptied => {
                        self.current.clear();
                        vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
                    }
                }
            }
            Incoming::Command(LoungeCommand::MoveVideo {
                video_id,
                index,
                new_index,
            }) => {
                if move_video(
                    &mut self.current.video_ids,
                    &mut self.current.current_index,
                    self.current.selected,
                    video_id.as_deref(),
                    *index,
                    *new_index,
                ) {
                    vec![Outbound::HasPreviousNext]
                } else {
                    Vec::new()
                }
            }
            Incoming::Command(LoungeCommand::ClearPlaylist) => {
                self.current.clear();
                vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
            }
            Incoming::Command(LoungeCommand::Next) => {
                if let Some(next_idx) = self.current.next_index() {
                    self.current.select_fresh(next_idx, 0.0);
                    vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
                } else {
                    self.current.next_pending = true;
                    Vec::new()
                }
            }
            Incoming::Command(LoungeCommand::Previous) => {
                if self.current.selected && self.current.current_index > 0 {
                    self.current
                        .select_fresh(self.current.current_index - 1, 0.0);
                    vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
                } else {
                    Vec::new()
                }
            }
            Incoming::GetNowPlaying => vec![Outbound::NowPlaying, Outbound::NowPlayingShorts],
            Incoming::GetPlaybackSpeed => vec![Outbound::PlaybackSpeed],
            Incoming::GetVolume => vec![Outbound::Volume(self.volume)],
            Incoming::GetPartyGamesMode => vec![Outbound::PartyGamesMode],
            Incoming::SetDiscoveryDeviceId => vec![Outbound::DiscoveryDeviceId],
            // The Shield answers a remote joining with its queue state and
            // castMatchResolved, which ties the Lounge to the Cast session.
            Incoming::RemoteConnected => {
                vec![Outbound::HasPreviousNext, Outbound::CastMatchResolved]
            }
            Incoming::Command(_) | Incoming::Ignored => Vec::new(),
        }
    }

    fn advance_if_next_pending(&mut self) -> Vec<Outbound> {
        if self.current.next_pending {
            if let Some(next_idx) = self.current.next_index() {
                self.current.select_fresh(next_idx, 0.0);
                return vec![Outbound::HasPreviousNext, Outbound::NowPlaying];
            }
        }
        vec![Outbound::HasPreviousNext]
    }

    /// Like the TV receiver, push `onVolumeChanged` when the output volume
    /// changes, so the remote's volume control tracks the real level. Pushes
    /// only when the whole percentage or the mute flag differs from what the
    /// remote last heard pushed, and records it as heard; a caller whose post
    /// fails restores [`Self::pushed_volume`].
    fn handle_volume(&mut self, volume: Option<VolumeState>) -> Vec<Outbound> {
        let Some(volume) = volume else {
            return Vec::new();
        };
        self.volume = Some(volume);
        let lounge = lounge_volume(volume);
        if self.pushed_volume == Some(lounge) {
            return Vec::new();
        }
        self.pushed_volume = Some(lounge);
        vec![Outbound::Volume(Some(volume))]
    }

    async fn process_playback(
        &mut self,
        state: PlaybackState,
        command_tx: &mpsc::Sender<LoungeCommand>,
    ) -> Result<std::ops::ControlFlow<()>, LoungeError> {
        match self.handle_playback(state) {
            PlaybackAction::Post(outbound) => {
                if !outbound.is_empty() {
                    self.post(&outbound).await?;
                }
            }
            PlaybackAction::Advance {
                finished,
                next_index,
            } => {
                // Build `onStateChange(0)` while `self.current` still carries the
                // finished track's `cpn`, then immediately advance local state and
                // notify `run_commands` so track N+1 begins resolving without
                // waiting on the Lounge HTTP round-trip.
                let (finished_url, finished_body) = self.prepare_post(&[Outbound::State(finished)]);
                self.current.select_fresh(next_index, 0.0);
                self.pending_has_previous_next = true;
                if command_tx.send(LoungeCommand::Next).await.is_err() {
                    return Ok(std::ops::ControlFlow::Break(()));
                }
                self.send_post(finished_url, finished_body).await?;
                self.post(&[Outbound::HasPreviousNext, Outbound::NowPlaying])
                    .await?;
            }
        }
        Ok(std::ops::ControlFlow::Continue(()))
    }

    fn handle_playback(&mut self, state: PlaybackState) -> PlaybackAction {
        if let (Some(reported), Some(expected)) = (
            state.content_id.as_deref(),
            self.current.video_id.as_deref(),
        ) {
            if reported != expected {
                tracing::debug!(
                    reported = sanitize_content_id_for_log(reported),
                    expected = sanitize_content_id_for_log(expected),
                    player_state = ?state.player_state,
                    "ignoring stale YouTube playback report"
                );
                return PlaybackAction::Post(Vec::new());
            }
        }
        // Stopped (or failed) playback is abandoned: like the TV receiver, clear
        // nowPlaying so the remote drops its Now playing view. On a transition
        // from non-`Idle` into `Idle(Finished)` for an active track, keep
        // nowPlaying on the last item (so Replay/Previous still work) or
        // auto-advance when another item follows in the queue.
        let abandoned = state.player_state == PlayerState::Idle
            && matches!(
                state.idle_reason,
                Some(IdleReason::Cancelled | IdleReason::Error)
            );
        let was_active = self.current.reported_active;
        if matches!(
            state.player_state,
            PlayerState::Playing | PlayerState::Paused
        ) {
            self.current.reported_active = true;
        }
        // Ignore a trailing/duplicate `Idle(Finished)` before the currently
        // selected track has actually reported Playing/Paused (e.g. across
        // consecutive duplicate video IDs or after the hub's synthetic
        // pre-load `Buffering`).
        if !was_active
            && state.player_state == PlayerState::Idle
            && state.idle_reason == Some(IdleReason::Finished)
        {
            return PlaybackAction::Post(Vec::new());
        }
        // Like the TV receiver, announce state transitions only; the remote
        // extrapolates the position itself. Omit `content_id` from the cached
        // snapshot since only timing/state fields are ever read from it.
        let snapshot = PlaybackState {
            content_id: None,
            player_state: state.player_state,
            current_time: state.current_time,
            duration: state.duration,
            idle_reason: state.idle_reason,
            playback_rate: 1.0,
            media_dropped: false,
        };
        let previous = self.current.state.replace(snapshot);
        let finished_transition = state.player_state == PlayerState::Idle
            && state.idle_reason == Some(IdleReason::Finished)
            && previous
                .as_ref()
                .is_some_and(|previous| previous.player_state != PlayerState::Idle);
        if finished_transition && self.current.video_id.is_some() {
            if let Some(next_index) = self.current.next_index() {
                return PlaybackAction::Advance {
                    finished: state,
                    next_index,
                };
            }
        }
        // A position jump (e.g. a seek the player reports late) is announced
        // too, or the remote keeps extrapolating from the stale position.
        let changed = previous.as_ref().is_none_or(|previous| {
            previous.player_state != state.player_state
                || previous.idle_reason != state.idle_reason
                || (state.current_time - previous.current_time).abs() > POSITION_JUMP_SECS
        });
        let duration_learned = state.duration.is_some()
            && previous
                .as_ref()
                .is_none_or(|previous| previous.duration.is_none());
        let mut outbound = Vec::new();
        if changed {
            outbound.push(Outbound::State(state));
        }
        if (abandoned && self.current.video_id.take().is_some()) || duration_learned {
            outbound.push(Outbound::NowPlaying);
        }
        PlaybackAction::Post(outbound)
    }

    fn prepare_post(&mut self, batch: &[Outbound]) -> (Url, String) {
        self.bound.rid += 1;
        let mut url = self.bind_url.clone();
        append_bound_query(&mut url, &self.bound, self.bound.rid.to_string().as_str());
        url.query_pairs_mut()
            .append_pair("zx", &uuid::Uuid::new_v4().simple().to_string());

        tracing::debug!(
            batch = %batch
                .iter()
                .map(|outbound| outbound.summary(&self.current))
                .collect::<Vec<_>>()
                .join("; "),
            "YouTube Lounge batch sent"
        );
        let body = form_body(
            batch,
            self.bound.ofs,
            &self.current,
            &self.discovery_device_id,
            &self.device_id,
        );
        self.bound.ofs += batch.len() as u64;
        (url, body)
    }

    async fn send_post(&self, url: Url, body: String) -> Result<(), LoungeError> {
        self.http
            .post(url)
            .headers(self.headers.clone())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        Ok(())
    }

    async fn post(&mut self, batch: &[Outbound]) -> Result<(), LoungeError> {
        let includes_hpn = batch
            .iter()
            .any(|item| matches!(item, Outbound::HasPreviousNext));
        let (url, body) = self.prepare_post(batch);
        let result = self.send_post(url, body).await;
        if includes_hpn {
            self.pending_has_previous_next = result.is_err();
        }
        result
    }
}

enum PlaybackAction {
    Post(Vec<Outbound>),
    Advance {
        finished: PlaybackState,
        next_index: usize,
    },
}

enum Outbound {
    AutoplayMode,
    NowPlaying,
    NowPlayingShorts,
    State(PlaybackState),
    HasPreviousNext,
    CastMatchResolved,
    PlaybackSpeed,
    /// The output volume; `None` until the hub reports it.
    Volume(Option<VolumeState>),
    PartyGamesMode,
    DiscoveryDeviceId,
}

/// Encodes `batch` as one BrowserChannel POST body (`count`, `ofs`, `reqN_*`).
fn form_body(
    batch: &[Outbound],
    ofs: u64,
    current: &CurrentMedia,
    discovery_id: &str,
    lounge_device_id: &str,
) -> String {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("count", &batch.len().to_string())
        .append_pair("ofs", &ofs.to_string());
    for (index, outbound) in batch.iter().enumerate() {
        outbound.append(
            &mut form,
            &format!("req{index}_"),
            current,
            discovery_id,
            lounge_device_id,
        );
    }
    form.finish()
}

impl Outbound {
    fn name(&self) -> &'static str {
        match self {
            Self::AutoplayMode => "onAutoplayModeChanged",
            Self::NowPlaying => "nowPlaying",
            Self::NowPlayingShorts => "nowPlayingShorts",
            Self::State(_) => "onStateChange",
            Self::HasPreviousNext => "onHasPreviousNextChanged",
            Self::CastMatchResolved => "castMatchResolved",
            Self::PlaybackSpeed => "onPlaybackSpeedChanged",
            Self::Volume(_) => "onVolumeChanged",
            Self::PartyGamesMode => "onPartyGamesModeChanged",
            Self::DiscoveryDeviceId => "setDiscoveryDeviceId",
        }
    }

    /// The message name plus its playback fields, for debug logs. Omits the
    /// remote's `ctt`/`playerParams` and the device ids.
    fn summary(&self, current: &CurrentMedia) -> String {
        let state = match self {
            Self::State(state) => Some(state),
            Self::NowPlaying => current.state.as_ref(),
            _ => None,
        };
        if let Self::Volume(volume) = self {
            let (level, muted) = lounge_volume_fields(*volume);
            return format!("{} volume={level} muted={muted}", self.name());
        }
        match state {
            Some(state) => format!(
                "{} state={} currentTime={} duration={} loadedTime={}",
                self.name(),
                lounge_state(state),
                state.current_time,
                state.duration.unwrap_or_default(),
                loaded_time(state),
            ),
            None => self.name().to_owned(),
        }
    }

    fn append(
        &self,
        form: &mut url::form_urlencoded::Serializer<'_, String>,
        prefix: &str,
        current: &CurrentMedia,
        discovery_id: &str,
        lounge_device_id: &str,
    ) {
        let key = |name: &str| format!("{prefix}{name}");
        match self {
            // vibecast plays only what the remote queues; it never autoplays related videos.
            Self::AutoplayMode => {
                form.append_pair(&key("_sc"), "onAutoplayModeChanged")
                    .append_pair(&key("autoplayMode"), "UNSUPPORTED");
            }
            Self::NowPlaying => {
                form.append_pair(&key("_sc"), "nowPlaying");
                let Some(video_id) = &current.video_id else {
                    return;
                };
                form.append_pair(&key("videoId"), video_id);
                if let Some(state) = &current.state {
                    append_state_fields(form, prefix, state, &current.cpn);
                }
                for (name, value) in [
                    ("listId", &current.list_id),
                    ("ctt", &current.ctt),
                    ("playerParams", &current.player_params),
                ] {
                    if let Some(value) = value {
                        form.append_pair(&key(name), value);
                    }
                }
                form.append_pair(&key("currentIndex"), &current.current_index.to_string());
                if !current.video_ids.is_empty()
                    && (current.list_id.as_deref().is_some_and(|id| !id.is_empty())
                        || current.video_ids.len() > 1)
                {
                    form.append_pair(
                        &key("mdxExpandedReceiverVideoIdList"),
                        &current.video_ids.join(","),
                    );
                }
            }
            Self::NowPlayingShorts => {
                form.append_pair(&key("_sc"), "nowPlayingShorts");
            }
            Self::State(state) => {
                form.append_pair(&key("_sc"), "onStateChange");
                append_state_fields(form, prefix, state, &current.cpn);
            }
            Self::HasPreviousNext => {
                form.append_pair(&key("_sc"), "onHasPreviousNextChanged")
                    .append_pair(&key("hasPrevious"), bool_str(current.has_previous()))
                    .append_pair(&key("hasNext"), bool_str(current.has_next()));
            }
            Self::CastMatchResolved => {
                form.append_pair(&key("_sc"), "castMatchResolved");
            }
            Self::PlaybackSpeed => {
                form.append_pair(&key("_sc"), "onPlaybackSpeedChanged")
                    .append_pair(&key("playbackSpeed"), "1")
                    .append_pair(
                        &key("playbackSpeedInfo"),
                        r#"{"playbackSpeed":1,"isContentSupportVSP":false}"#,
                    );
            }
            Self::Volume(volume) => {
                let (level, muted) = lounge_volume_fields(*volume);
                form.append_pair(&key("_sc"), "onVolumeChanged")
                    .append_pair(&key("volume"), &level.to_string())
                    .append_pair(&key("muted"), bool_str(muted));
            }
            Self::PartyGamesMode => {
                form.append_pair(&key("_sc"), "onPartyGamesModeChanged")
                    .append_pair(&key("isActive"), "false");
            }
            Self::DiscoveryDeviceId => {
                form.append_pair(&key("_sc"), "setDiscoveryDeviceId")
                    .append_pair(&key("discoveryDeviceId"), discovery_id)
                    .append_pair(&key("loungeDeviceId"), lounge_device_id)
                    .append_pair(&key("castCloudDeviceId"), discovery_id);
            }
        }
    }
}

/// The Lounge's volume: a whole percentage plus the mute flag.
pub(crate) fn lounge_volume(volume: VolumeState) -> (u8, bool) {
    let level = if volume.level.is_finite() {
        volume.level.clamp(0.0, 1.0)
    } else {
        1.0
    };
    // `level` is in [0, 1], so `level * 100` fits in u8.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let percent = (level * 100.0).round() as u8;
    (percent, volume.muted)
}

/// [`lounge_volume`], or full and unmuted before the hub reports a level.
fn lounge_volume_fields(volume: Option<VolumeState>) -> (u8, bool) {
    volume.map_or((100, false), lounge_volume)
}

fn bool_str(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

fn lounge_state(state: &PlaybackState) -> &'static str {
    match state.player_state {
        PlayerState::Playing => "1",
        PlayerState::Paused => "2",
        PlayerState::Buffering => "3",
        PlayerState::Idle => "0",
    }
}

/// How far the media is loaded. vibecast's sinks fetch the whole stream, so
/// once the duration is known all of it counts as loaded; reporting the
/// playhead instead tells the remote nothing is buffered.
fn loaded_time(state: &PlaybackState) -> f64 {
    state.duration.map_or(state.current_time, |duration| {
        duration.max(state.current_time)
    })
}

fn append_state_fields(
    form: &mut url::form_urlencoded::Serializer<'_, String>,
    prefix: &str,
    state: &PlaybackState,
    cpn: &str,
) {
    form.append_pair(&format!("{prefix}state"), lounge_state(state))
        .append_pair(
            &format!("{prefix}currentTime"),
            &state.current_time.to_string(),
        )
        .append_pair(
            &format!("{prefix}duration"),
            &state.duration.unwrap_or_default().to_string(),
        )
        .append_pair(
            &format!("{prefix}loadedTime"),
            &loaded_time(state).to_string(),
        )
        .append_pair(&format!("{prefix}seekableStartTime"), "0")
        .append_pair(
            &format!("{prefix}seekableEndTime"),
            &state.duration.unwrap_or_default().to_string(),
        )
        .append_pair(&format!("{prefix}cpn"), cpn)
        .append_pair(&format!("{prefix}playabilityStatus"), "OK");
}

async fn initial_bind(
    http: &reqwest::Client,
    headers: &HeaderMap,
    bind_url: &Url,
) -> Result<(BoundSession, Vec<Incoming>), LoungeError> {
    let mut url = bind_url.clone();
    url.query_pairs_mut()
        .append_pair("RID", "1")
        .append_pair("CVER", "1")
        .append_pair("TYPE", "xmlhttp")
        .append_pair("zx", &uuid::Uuid::new_v4().simple().to_string());
    let bytes = http
        .post(url)
        .headers(headers.clone())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("count=0")
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    parse_initial_bind(&bytes)
}

fn for_each_channel_message(
    bytes: &[u8],
    mut visit: impl FnMut(&[Value]),
) -> Result<u64, LoungeError> {
    let mut aid = 0;
    for frame in decode_frames(bytes)? {
        let Some(entries) = frame.as_array() else {
            continue;
        };
        for entry in entries {
            let Some(parts) = entry.as_array() else {
                continue;
            };
            aid = aid.max(parts.first().and_then(Value::as_u64).unwrap_or_default());
            if let Some(message) = parts.get(1).and_then(Value::as_array) {
                visit(message);
            }
        }
    }
    Ok(aid)
}

fn parse_initial_bind(bytes: &[u8]) -> Result<(BoundSession, Vec<Incoming>), LoungeError> {
    let mut sid = None;
    let mut gsession_id = None;
    let mut messages = Vec::new();
    let aid = for_each_channel_message(bytes, |message| {
        match message.first().and_then(Value::as_str) {
            Some("c") => sid = message.get(1).and_then(Value::as_str).map(str::to_string),
            Some("S") => gsession_id = message.get(1).and_then(Value::as_str).map(str::to_string),
            // The server embeds initial control messages (loungeStatus, getNowPlaying,
            // getDiscoveryDeviceId) in the bind response and never resends them.
            _ => messages.push(parse_message(message)),
        }
    })?;
    let bound = BoundSession {
        sid: sid.ok_or(LoungeError::Protocol("initial bind omitted SID"))?,
        gsession_id: gsession_id.ok_or(LoungeError::Protocol("initial bind omitted gsessionid"))?,
        aid,
        rid: 1,
        ofs: 0,
    };
    Ok((bound, messages))
}

async fn poll_commands(
    http: &reqwest::Client,
    headers: &HeaderMap,
    bind_url: &Url,
    bound: &BoundSession,
) -> Result<IncomingBatch, LoungeError> {
    let mut url = bind_url.clone();
    append_bound_query(&mut url, bound, "rpc");
    url.query_pairs_mut()
        .append_pair("CI", "1")
        .append_pair("TYPE", "xmlhttp")
        .append_pair("zx", &uuid::Uuid::new_v4().simple().to_string());
    let bytes = http
        .get(url)
        .headers(headers.clone())
        .timeout(Duration::from_secs(60))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    parse_incoming(&bytes)
}

fn append_bound_query(url: &mut Url, bound: &BoundSession, rid: &str) {
    url.query_pairs_mut()
        .append_pair("RID", rid)
        .append_pair("SID", &bound.sid)
        .append_pair("AID", &bound.aid.to_string())
        .append_pair("gsessionid", &bound.gsession_id);
}

struct IncomingBatch {
    aid: u64,
    messages: Vec<Incoming>,
}

enum Incoming {
    Command(LoungeCommand),
    GetNowPlaying,
    GetPlaybackSpeed,
    GetVolume,
    GetPartyGamesMode,
    SetDiscoveryDeviceId,
    RemoteConnected,
    Ignored,
}

impl Incoming {
    /// Describes the message for debug logs. Omits `setPlaylist`/`setVideo`
    /// `ctt` (a credential transfer token) and `playerParams`.
    fn summary(&self) -> String {
        match self {
            Self::Command(LoungeCommand::SetPlaylist {
                video_ids,
                current_index,
                current_time,
                ..
            }) => format!(
                "setPlaylist videoIds={} currentIndex={current_index} currentTime={current_time}",
                video_ids.join(",")
            ),
            Self::Command(LoungeCommand::UpdatePlaylist { video_ids, .. }) => {
                format!("updatePlaylist videoIds={}", video_ids.join(","))
            }
            Self::Command(LoungeCommand::SetVideo {
                video_id,
                current_time,
                ..
            }) => format!("setVideo videoId={video_id} currentTime={current_time}"),
            Self::Command(command) => format!("{command:?}"),
            Self::GetNowPlaying => "getNowPlaying".to_owned(),
            Self::GetPlaybackSpeed => "getPlaybackSpeed".to_owned(),
            Self::GetVolume => "getVolume".to_owned(),
            Self::GetPartyGamesMode => "getPartyGamesMode".to_owned(),
            Self::SetDiscoveryDeviceId => "getDiscoveryDeviceId".to_owned(),
            Self::RemoteConnected => "remoteConnected".to_owned(),
            Self::Ignored => "ignored".to_owned(),
        }
    }
}

fn parse_incoming(bytes: &[u8]) -> Result<IncomingBatch, LoungeError> {
    let mut messages = Vec::new();
    let aid = for_each_channel_message(bytes, |message| messages.push(parse_message(message)))?;
    Ok(IncomingBatch { aid, messages })
}

fn parse_message(message: &[Value]) -> Incoming {
    let Some(name) = message.first().and_then(Value::as_str) else {
        return Incoming::Ignored;
    };
    let params = message.get(1);
    let command = match name {
        "setPlaylist" => parse_set_playlist(params),
        "updatePlaylist" => parse_update_playlist(params),
        "setVideo" => parse_set_video(params),
        "addVideo" => parse_add_video(params),
        "insertVideo" => parse_insert_video(params),
        "removeVideo" => parse_remove_video(params),
        "moveVideo" => parse_move_video(params),
        "clearPlaylist" => Some(LoungeCommand::ClearPlaylist),
        "setVolume" => parse_set_volume(params),
        "play" => Some(LoungeCommand::Play),
        "pause" => Some(LoungeCommand::Pause),
        "next" => Some(LoungeCommand::Next),
        "previous" => Some(LoungeCommand::Previous),
        "stopVideo" => Some(LoungeCommand::Stop),
        // Matches the TV client: parseFloat(currentTime || newTime), clamping
        // NaN/negative to 0 (`b=isNaN(b)||b<0?void 0:b;this.player.seekTo(b||0)`).
        "seekTo" => Some(LoungeCommand::Seek(parse_seek_time(params))),
        _ => None,
    };
    if let Some(command) = command {
        return Incoming::Command(command);
    }
    match name {
        "getNowPlaying" => Incoming::GetNowPlaying,
        "getPlaybackSpeed" => Incoming::GetPlaybackSpeed,
        "getVolume" => Incoming::GetVolume,
        "getPartyGamesMode" => Incoming::GetPartyGamesMode,
        "getDiscoveryDeviceId" => Incoming::SetDiscoveryDeviceId,
        "remoteConnected" => Incoming::RemoteConnected,
        _ => {
            tracing::debug!(message = ?name, "ignored YouTube Lounge message");
            Incoming::Ignored
        }
    }
}

fn parse_autoplay(params: &Value) -> bool {
    !params
        .get("playbackState")
        .and_then(Value::as_str)
        .is_some_and(|state| state.eq_ignore_ascii_case("PAUSED"))
}

fn clamp_non_negative_time(value: Option<&Value>) -> f64 {
    value
        .and_then(value_as_f64)
        .filter(|time| time.is_finite() && *time >= 0.0)
        .map(|time| if time == 0.0 { 0.0 } else { time })
        .unwrap_or_default()
}

fn parse_start_time(params: &Value) -> f64 {
    clamp_non_negative_time(params.get("currentTime"))
}

fn parse_set_playlist(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let event_video_id = params
        .get("eventDetails")
        .and_then(Value::as_str)
        .and_then(|json| serde_json::from_str::<Value>(json).ok())
        .and_then(|event| event.get("videoId")?.as_str().map(str::to_string));
    let primary = params
        .get("videoId")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or(event_video_id);
    let mut video_ids = parse_video_ids(params);
    if video_ids.is_empty() {
        video_ids.extend(primary);
    }
    if video_ids.is_empty() {
        return None;
    }
    let current_index = params
        .get("currentIndex")
        .and_then(value_as_usize)
        .unwrap_or_default()
        .min(video_ids.len() - 1);
    Some(LoungeCommand::SetPlaylist {
        video_ids,
        current_index,
        current_time: parse_start_time(params),
        list_id: string_param(params, "listId"),
        ctt: string_param(params, "ctt"),
        player_params: string_param(params, "playerParams"),
        autoplay: parse_autoplay(params),
    })
}

fn string_param(params: &Value, key: &str) -> Option<String> {
    params.get(key).and_then(Value::as_str).map(str::to_string)
}

fn non_empty_string_param(params: &Value, key: &str) -> Option<String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn parse_update_playlist(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let video_ids = parse_video_ids(params);
    (!video_ids.is_empty()).then(|| LoungeCommand::UpdatePlaylist {
        video_ids,
        list_id: string_param(params, "listId"),
    })
}

fn parse_set_video(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let video_id = non_empty_string_param(params, "videoId")?;
    Some(LoungeCommand::SetVideo {
        video_id,
        current_time: parse_start_time(params),
        list_id: string_param(params, "listId"),
        ctt: string_param(params, "ctt"),
        player_params: string_param(params, "playerParams"),
        autoplay: parse_autoplay(params),
    })
}

fn parse_add_video(params: Option<&Value>) -> Option<LoungeCommand> {
    let video_id = non_empty_string_param(params?, "videoId")?;
    Some(LoungeCommand::AddVideo { video_id })
}

fn parse_insert_video(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let video_id = non_empty_string_param(params, "videoId")?;
    let index = params
        .get("currentIndex")
        .and_then(value_as_usize)
        .or_else(|| params.get("index").and_then(value_as_usize));
    let insert_before = non_empty_string_param(params, "insertBefore");
    Some(LoungeCommand::InsertVideo {
        video_id,
        index,
        insert_before,
    })
}

fn parse_remove_video(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let video_id = non_empty_string_param(params, "videoId");
    let index = params.get("index").and_then(value_as_usize);
    if video_id.is_none() && index.is_none() {
        return None;
    }
    Some(LoungeCommand::RemoveVideo { video_id, index })
}

fn parse_move_video(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let video_id = non_empty_string_param(params, "videoId");
    let (index, new_index) = match params.get("newIndex") {
        Some(target) => {
            let index = params.get("index").and_then(value_as_usize);
            if video_id.is_none() && index.is_none() {
                return None;
            }
            (index, value_as_usize(target)?)
        }
        None => {
            video_id.as_ref()?;
            (None, params.get("index").and_then(value_as_usize)?)
        }
    };
    Some(LoungeCommand::MoveVideo {
        video_id,
        index,
        new_index,
    })
}

fn parse_set_volume(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let volume = params.get("volume").and_then(parse_volume_percent);
    let delta = params.get("delta").and_then(parse_volume_delta);
    let muted = params.get("muted").and_then(value_as_bool);
    if volume.is_none() && delta.is_none() && muted.is_none() {
        return None;
    }
    Some(LoungeCommand::SetVolume {
        volume,
        delta,
        muted,
    })
}

fn parse_volume_percent(value: &Value) -> Option<u8> {
    let raw = value_as_f64(value)?;
    if !raw.is_finite() {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(raw.round().clamp(0.0, 100.0) as u8)
}

fn parse_volume_delta(value: &Value) -> Option<i16> {
    let raw = value_as_f64(value)?;
    if !raw.is_finite() {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    Some(raw.round().clamp(-100.0, 100.0) as i16)
}

fn value_as_bool(value: &Value) -> Option<bool> {
    value.as_bool().or_else(|| match value.as_str()? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    })
}

fn parse_seek_time(params: Option<&Value>) -> f64 {
    clamp_non_negative_time(
        params.and_then(|value| value.get("currentTime").or_else(|| value.get("newTime"))),
    )
}

fn parse_video_ids(params: &Value) -> Vec<String> {
    params
        .get("videoIds")
        .and_then(Value::as_str)
        .into_iter()
        .flat_map(|ids| ids.split(','))
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .collect()
}

fn value_as_f64(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
}

fn value_as_usize(value: &Value) -> Option<usize> {
    value
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
}

fn decode_frames(bytes: &[u8]) -> Result<Vec<Value>, LoungeError> {
    let mut decoder = FrameDecoder::default();
    decoder.push(bytes);
    let mut frames = Vec::new();
    while let Some(frame) = decoder.next()? {
        frames.push(frame);
    }
    if !decoder.is_empty() {
        return Err(LoungeError::Protocol("truncated BrowserChannel frame"));
    }
    Ok(frames)
}

#[derive(Default)]
struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    fn next(&mut self) -> Result<Option<Value>, LoungeError> {
        while matches!(self.buffer.first(), Some(b'\n' | b'\r' | b' ' | b'\t')) {
            self.buffer.remove(0);
        }
        let Some(newline) = self.buffer.iter().position(|byte| *byte == b'\n') else {
            return Ok(None);
        };
        let length = std::str::from_utf8(&self.buffer[..newline])
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .ok_or(LoungeError::Protocol("invalid BrowserChannel length"))?;
        if length > MAX_FRAME_LENGTH {
            return Err(LoungeError::Protocol("BrowserChannel frame is too large"));
        }
        let payload_start = newline + 1;
        let payload_end = payload_start + length;
        if self.buffer.len() < payload_end {
            return Ok(None);
        }
        let value = serde_json::from_slice(&self.buffer[payload_start..payload_end])?;
        self.buffer.drain(..payload_end);
        Ok(Some(value))
    }

    fn is_empty(&self) -> bool {
        self.buffer
            .iter()
            .all(|byte| matches!(byte, b'\n' | b'\r' | b' ' | b'\t'))
    }
}

/// The persisted Lounge screen identity (`screenIdSecret` is never logged).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct StoredScreen {
    #[serde(rename = "screenId")]
    screen_id: String,
    #[serde(rename = "screenIdSecret")]
    screen_id_secret: String,
    #[serde(rename = "deviceId")]
    device_id: String,
}

fn load_screen(path: &Path) -> Option<StoredScreen> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes)
        .inspect_err(|error| tracing::warn!(%error, "ignoring invalid stored YouTube screen"))
        .ok()
}

fn save_screen(path: &Path, screen: &StoredScreen) -> Result<(), LoungeError> {
    std::fs::write(path, serde_json::to_vec(screen)?)?;
    Ok(())
}

async fn generate_screen(http: &reqwest::Client, base: &Url) -> Result<StoredScreen, LoungeError> {
    let screen: ScreenIdResponse = http
        .get(join(base, "pairing/generate_screen_id")?)
        .query(&[("enable_screen_id_secret_generation", "true")])
        .header("User-Agent", USER_AGENT)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(StoredScreen {
        screen_id: screen.screen_id,
        screen_id_secret: screen.screen_id_secret,
        device_id: uuid::Uuid::new_v4().to_string(),
    })
}

async fn lounge_token(
    http: &reqwest::Client,
    base: &Url,
    screen_id: &str,
) -> Result<LoungeTokenScreen, LoungeError> {
    let body = {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("screen_ids", screen_id);
        serializer.finish()
    };
    let response: LoungeTokenResponse = http
        .post(join(base, "pairing/get_lounge_token_batch")?)
        .header("User-Agent", USER_AGENT)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    response
        .screens
        .into_iter()
        .find(|item| item.screen_id == screen_id)
        .ok_or(LoungeError::Protocol("token response omitted screen"))
}

fn token_refresh_at(refresh_interval_ms: Option<u64>) -> tokio::time::Instant {
    let interval = refresh_interval_ms
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_TOKEN_REFRESH)
        .max(MIN_TOKEN_REFRESH);
    tokio::time::Instant::now() + interval
}

fn set_query_param(url: &mut Url, key: &str, value: &str) {
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(name, current)| {
            let current = if name == key {
                value.into()
            } else {
                current.into_owned()
            };
            (name.into_owned(), current)
        })
        .collect();
    url.query_pairs_mut().clear().extend_pairs(pairs);
}

fn build_bind_url(
    base: &Url,
    screen_secret: &str,
    lounge_token: &str,
    device_id: &str,
    receiver: &ReceiverContext,
) -> Result<Url, LoungeError> {
    let mut url = join(base, "bc/bind")?;
    let device_info = serde_json::json!({
        "brand": "vibecast",
        "model": receiver.device_model,
        "year": 0,
        "os": "Android",
        "osVersion": "11.0",
        "chipset": "",
        "clientName": "TVHTML5_CAST",
        "dialAdditionalDataSupportLevel": "unsupported",
        "mdxDialServerType": "MDX_DIAL_SERVER_TYPE_UNKNOWN"
    });
    url.query_pairs_mut()
        .append_pair("device", "LOUNGE_SCREEN")
        .append_pair("id", device_id)
        .append_pair("name", "YouTube on TV")
        .append_pair("app", "lb-v4")
        .append_pair("theme", "cl")
        // Mirrors the Cast-hosted TV receiver (captured from a SHIELD).
        .append_pair("capabilities", "dsp,dpa,ads,asw,apw,pas,dcn,dcp,drq")
        .append_pair("cst", "m")
        .append_pair("mdxVersion", "2")
        .append_pair("screenIdSecret", screen_secret)
        .append_pair("enforce_screen_id_secret_validation", "true")
        .append_pair("loungeIdToken", lounge_token)
        .append_pair("VER", "8")
        .append_pair("v", "2")
        .append_pair("t", "1")
        .append_pair("deviceInfo", &device_info.to_string())
        .append_pair("discoveryDeviceId", device_id);
    Ok(url)
}

/// Headers the Cast-hosted YouTube TV page sends on every Lounge request.
/// Uses `app_id` for `cast-app-id`, falling back to `crate::APP_IDS[0]` when empty.
fn lounge_headers(receiver: &ReceiverContext, cast_device_id: &str, app_id: &str) -> HeaderMap {
    let user_agent = if receiver.user_agent.is_empty() {
        USER_AGENT
    } else {
        receiver.user_agent.as_str()
    };
    let cast_app_id = if app_id.is_empty() {
        crate::APP_IDS[0]
    } else {
        app_id
    };
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("user-agent", user_agent),
        ("origin", "https://www.youtube.com"),
        ("referer", "https://www.youtube.com/tv?castv=2.0"),
        ("cast-app-id", cast_app_id),
        ("cast-app-device-id", cast_device_id),
        (
            "cast-device-capabilities",
            receiver.cast_device_capabilities.as_str(),
        ),
    ] {
        if let Ok(value) = HeaderValue::from_str(value) {
            if !value.is_empty() {
                headers.insert(HeaderName::from_static(name), value);
            }
        }
    }
    headers
}

fn cast_cloud_device_id(device_id: &str) -> String {
    uuid::Uuid::parse_str(device_id)
        .map(|id| id.simple().to_string().to_ascii_uppercase())
        .unwrap_or_else(|_| device_id.to_string())
}

fn join(base: &Url, path: &str) -> Result<Url, LoungeError> {
    base.join(&format!("{}/{}", base.path().trim_end_matches('/'), path))
        .map_err(|_| LoungeError::Protocol("invalid Lounge endpoint"))
}

#[derive(Deserialize)]
struct ScreenIdResponse {
    #[serde(rename = "screenId")]
    screen_id: String,
    #[serde(rename = "screenIdSecret")]
    screen_id_secret: String,
}

#[derive(Deserialize)]
struct LoungeTokenResponse {
    screens: Vec<LoungeTokenScreen>,
}

#[derive(Deserialize)]
struct LoungeTokenScreen {
    #[serde(rename = "screenId")]
    screen_id: String,
    #[serde(rename = "loungeToken")]
    lounge_token: String,
    #[serde(rename = "refreshIntervalMs", default)]
    refresh_interval_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn frame(value: &str) -> String {
        format!("{}\n{}\n", value.len(), value)
    }

    #[test]
    fn decoder_retains_partial_and_uses_declared_byte_length() {
        let first = r#"[[5,["noop"]]]"#;
        let second = r#"[[6,["seekTo",{"note":"[inside]","newTime":"12"}]]]"#;
        let encoded = format!("{}{}", frame(first), frame(second));
        let split = frame(first).len() + 8;

        let mut decoder = FrameDecoder::default();
        decoder.push(&encoded.as_bytes()[..split]);
        assert_eq!(decoder.next().unwrap().unwrap()[0][0], 5);
        assert!(decoder.next().unwrap().is_none());
        decoder.push(&encoded.as_bytes()[split..]);
        assert_eq!(decoder.next().unwrap().unwrap()[0][0], 6);
        assert!(decoder.is_empty());
    }

    #[test]
    fn parses_captured_playlist_and_controls() {
        let body = [
            frame(r#"[[15,["setPlaylist",{"listId":"queue","eventDetails":"{\"videoId\":\"dQw4w9WgXcQ\"}","videoIds":"dQw4w9WgXcQ","currentIndex":"0","currentTime":"7.5"}]]]"#),
            frame(r#"[[16,["pause"]],[17,["play"]],[18,["seekTo",{"newTime":"111"}]]]"#),
        ]
        .concat();
        let batch = parse_incoming(body.as_bytes()).unwrap();

        assert_eq!(batch.aid, 18);
        assert!(matches!(
            &batch.messages[0],
            Incoming::Command(LoungeCommand::SetPlaylist {
                video_ids,
                current_time,
                ..
            }) if video_ids == &["dQw4w9WgXcQ"] && *current_time == 7.5
        ));
        assert!(matches!(
            batch.messages[1],
            Incoming::Command(LoungeCommand::Pause)
        ));
        assert!(matches!(
            batch.messages[2],
            Incoming::Command(LoungeCommand::Play)
        ));
        assert!(matches!(
            batch.messages[3],
            Incoming::Command(LoungeCommand::Seek(111.0))
        ));
    }

    #[test]
    fn seek_prefers_current_time_and_clamps_negatives() {
        // Real TV client: parseFloat(currentTime || newTime), NaN/negative -> 0.
        let with_current = parse_message(
            &serde_json::from_str::<Vec<Value>>(
                r#"["seekTo",{"currentTime":"30.5","newTime":"9"}]"#,
            )
            .unwrap(),
        );
        assert!(matches!(
            with_current,
            Incoming::Command(LoungeCommand::Seek(time)) if time == 30.5
        ));

        let fallback = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["seekTo",{"newTime":"9"}]"#).unwrap(),
        );
        assert!(matches!(
            fallback,
            Incoming::Command(LoungeCommand::Seek(time)) if time == 9.0
        ));

        let negative = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["seekTo",{"newTime":"-5"}]"#).unwrap(),
        );
        assert!(matches!(
            negative,
            Incoming::Command(LoungeCommand::Seek(time)) if time == 0.0 && time.is_sign_positive()
        ));

        for raw in [r#""Infinity""#, r#""-0""#, "-0.0"] {
            let clamped = parse_message(
                &serde_json::from_str::<Vec<Value>>(&format!(
                    r#"["seekTo",{{"currentTime":{raw}}}]"#
                ))
                .unwrap(),
            );
            assert!(
                matches!(
                    clamped,
                    Incoming::Command(LoungeCommand::Seek(time))
                        if time == 0.0 && time.is_sign_positive()
                ),
                "raw={raw}"
            );
        }
    }

    #[test]
    fn stop_and_previous_controls_are_parsed() {
        let stop = parse_message(&serde_json::from_str::<Vec<Value>>(r#"["stopVideo"]"#).unwrap());
        assert!(matches!(stop, Incoming::Command(LoungeCommand::Stop)));

        let previous =
            parse_message(&serde_json::from_str::<Vec<Value>>(r#"["previous"]"#).unwrap());
        assert!(matches!(
            previous,
            Incoming::Command(LoungeCommand::Previous)
        ));
    }

    #[test]
    fn initial_bind_requires_both_session_ids() {
        let valid = frame(r#"[[0,["c","SID","",8]],[1,["S","GSID"]]]"#);
        let (bound, _) = parse_initial_bind(valid.as_bytes()).unwrap();
        assert_eq!(bound.sid, "SID");
        assert_eq!(bound.gsession_id, "GSID");
        assert_eq!(bound.aid, 1);

        let missing = frame(r#"[[0,["c","SID","",8]]]"#);
        assert!(matches!(
            parse_initial_bind(missing.as_bytes()),
            Err(LoungeError::Protocol("initial bind omitted gsessionid"))
        ));
    }

    #[test]
    fn initial_bind_captures_embedded_control_messages() {
        let body = frame(
            r#"[[0,["c","SID","",8]],[1,["S","GSID"]],[2,["loungeStatus",{}]],[3,["getNowPlaying"]],[4,["getDiscoveryDeviceId"]]]"#,
        );
        let (bound, pending) = parse_initial_bind(body.as_bytes()).unwrap();
        assert_eq!(bound.aid, 4);
        assert!(matches!(pending[0], Incoming::Ignored));
        assert!(matches!(pending[1], Incoming::GetNowPlaying));
        assert!(matches!(pending[2], Incoming::SetDiscoveryDeviceId));
    }

    #[test]
    fn playback_state_is_encoded_for_lounge() {
        let current = CurrentMedia::default();
        let body = form_body(
            &[Outbound::State(PlaybackState {
                content_id: None,
                player_state: PlayerState::Paused,
                current_time: 42.5,
                duration: Some(120.0),
                idle_reason: None,
                playback_rate: 1.0,
                media_dropped: false,
            })],
            3,
            &current,
            "device",
            "lounge-device",
        );
        let values: std::collections::HashMap<_, _> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(
            values.get("req0__sc").map(String::as_str),
            Some("onStateChange")
        );
        assert_eq!(values.get("req0_state").map(String::as_str), Some("2"));
        assert_eq!(
            values.get("req0_currentTime").map(String::as_str),
            Some("42.5")
        );
    }

    #[test]
    fn playing_state_reports_the_whole_track_as_loaded() {
        // The ~1 s-in YouTube Music report: playing, barely started, duration known.
        let body = form_body(
            &[Outbound::State(PlaybackState {
                content_id: None,
                player_state: PlayerState::Playing,
                current_time: 0.129,
                duration: Some(225.715),
                idle_reason: None,
                playback_rate: 1.0,
                media_dropped: false,
            })],
            0,
            &CurrentMedia::default(),
            "",
            "",
        );
        let values = form(&body);
        assert_eq!(values["req0__sc"], "onStateChange");
        assert_eq!(values["req0_state"], "1");
        assert_eq!(values["req0_currentTime"], "0.129");
        assert_eq!(values["req0_duration"], "225.715");
        assert_eq!(values["req0_loadedTime"], "225.715");
        assert_eq!(values["req0_seekableEndTime"], "225.715");
    }

    #[test]
    fn loaded_time_is_the_position_until_the_duration_is_known() {
        let state = |current_time, duration| PlaybackState {
            content_id: None,
            player_state: PlayerState::Buffering,
            current_time,
            duration,
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        assert_eq!(loaded_time(&state(12.0, None)), 12.0);
        assert_eq!(loaded_time(&state(12.0, Some(200.0))), 200.0);
        // A live or misreported duration never reports less than the playhead.
        assert_eq!(loaded_time(&state(12.0, Some(5.0))), 12.0);
    }

    #[test]
    fn set_playlist_summary_omits_the_credential_token() {
        // Captured SHIELD setPlaylist (ctt/playerParams shortened).
        let set_playlist = frame(
            r#"[[9,["setPlaylist",{"listId":"RQ_list","ctt":"APmki7T7","playerParams":"YADIAQCQAgE=","videoIds":"Az9BrdBTKpo,yUbu5YuZEnw","currentIndex":"0","currentTime":"0"}]]]"#,
        );
        let incoming = parse_incoming(set_playlist.as_bytes())
            .unwrap()
            .messages
            .remove(0);
        let summary = incoming.summary();
        assert!(summary.starts_with("setPlaylist"), "{summary}");
        assert!(summary.contains("Az9BrdBTKpo,yUbu5YuZEnw"), "{summary}");
        assert!(!summary.contains("APmki7T7"), "ctt leaked: {summary}");
        assert!(
            !summary.contains("YADIAQCQAgE="),
            "playerParams leaked: {summary}"
        );
    }

    fn test_connection() -> LoungeConnection {
        LoungeConnection {
            http: reqwest::Client::new(),
            headers: HeaderMap::new(),
            base: Url::parse("https://example.test").unwrap(),
            bind_url: Url::parse("https://example.test/bc/bind").unwrap(),
            bound: BoundSession {
                sid: String::new(),
                gsession_id: String::new(),
                aid: 0,
                rid: 1,
                ofs: 0,
            },
            screen_id: String::new(),
            device_id: String::new(),
            lounge_token: String::new(),
            refresh_interval_ms: None,
            token_refresh_at: token_refresh_at(None),
            discovery_device_id: String::new(),
            current: CurrentMedia::default(),
            pending_incoming: Vec::new(),
            volume: None,
            pushed_volume: None,
            pending_has_previous_next: false,
        }
    }

    #[test]
    fn stopped_playback_clears_now_playing() {
        let mut connection = test_connection();
        connection.current.video_ids = vec!["Az9BrdBTKpo".to_string()];
        connection.current.select(0);
        let idle = |idle_reason| PlaybackState {
            content_id: Some("Az9BrdBTKpo".to_string()),
            player_state: PlayerState::Idle,
            current_time: 10.0,
            duration: Some(100.0),
            idle_reason,
            playback_rate: 1.0,
            media_dropped: false,
        };

        connection.current.reported_active = true;
        connection.current.state = Some(PlaybackState {
            player_state: PlayerState::Playing,
            ..idle(None)
        });
        let PlaybackAction::Post(outbound) =
            connection.handle_playback(idle(Some(IdleReason::Finished)))
        else {
            panic!("last item should not auto-advance");
        };
        assert_eq!(outbound.len(), 1, "finished playback keeps nowPlaying");

        let PlaybackAction::Post(outbound) =
            connection.handle_playback(idle(Some(IdleReason::Cancelled)))
        else {
            panic!("cancelled playback should not auto-advance");
        };
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["count"], "2");
        assert_eq!(values["req0__sc"], "onStateChange");
        assert_eq!(values["req0_state"], "0");
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert!(!values.contains_key("req1_videoId"));

        // Only the transition is announced; a repeated idle report is silent.
        let PlaybackAction::Post(outbound) =
            connection.handle_playback(idle(Some(IdleReason::Cancelled)))
        else {
            panic!("repeated idle should not auto-advance");
        };
        assert!(outbound.is_empty());
    }

    #[test]
    fn playback_reports_announce_transitions_and_known_duration() {
        let mut connection = test_connection();
        connection.current.video_ids = vec!["Az9BrdBTKpo".to_string()];
        connection.current.select(0);
        let report = |player_state, current_time, duration| PlaybackState {
            content_id: Some("Az9BrdBTKpo".to_string()),
            player_state,
            current_time,
            duration,
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        let names = |action: PlaybackAction| -> Vec<&'static str> {
            match action {
                PlaybackAction::Post(outbound) => outbound.iter().map(Outbound::name).collect(),
                PlaybackAction::Advance { .. } => panic!("unexpected auto-advance"),
            }
        };

        let outbound = connection.handle_playback(report(PlayerState::Buffering, 0.0, None));
        assert_eq!(names(outbound), ["onStateChange"]);
        // Duration becomes known: the TV receiver re-sends nowPlaying.
        let outbound = connection.handle_playback(report(PlayerState::Buffering, 0.0, Some(9.0)));
        assert_eq!(names(outbound), ["nowPlaying"]);
        let outbound = connection.handle_playback(report(PlayerState::Playing, 0.1, Some(9.0)));
        assert_eq!(names(outbound), ["onStateChange"]);
        // Position-only progress is not posted.
        let outbound = connection.handle_playback(report(PlayerState::Playing, 1.1, Some(9.0)));
        assert!(names(outbound).is_empty());
        // The player reports a seek's new position late, while still playing.
        let outbound = connection.handle_playback(report(PlayerState::Playing, 7.5, Some(9.0)));
        assert_eq!(names(outbound), ["onStateChange"]);
    }

    #[test]
    fn discovery_status_includes_cast_and_lounge_identities() {
        let body = form_body(
            &[Outbound::DiscoveryDeviceId],
            0,
            &CurrentMedia::default(),
            "CAST-ID",
            "lounge-id",
        );
        let values: std::collections::HashMap<_, _> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(values.get("req0_discoveryDeviceId").unwrap(), "CAST-ID");
        assert_eq!(values.get("req0_castCloudDeviceId").unwrap(), "CAST-ID");
        assert_eq!(values.get("req0_loungeDeviceId").unwrap(), "lounge-id");
    }

    fn form(body: &str) -> std::collections::HashMap<String, String> {
        url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect()
    }

    #[test]
    fn opening_batch_matches_the_captured_shield_post() {
        let body = form_body(
            &[
                Outbound::AutoplayMode,
                Outbound::NowPlaying,
                Outbound::NowPlayingShorts,
                Outbound::DiscoveryDeviceId,
            ],
            0,
            &CurrentMedia::default(),
            "CAST-ID",
            "lounge-id",
        );
        let values = form(&body);
        assert_eq!(values["count"], "4");
        assert_eq!(values["ofs"], "0");
        assert_eq!(values["req0__sc"], "onAutoplayModeChanged");
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert!(
            !values.contains_key("req1_videoId"),
            "idle nowPlaying is empty"
        );
        assert_eq!(values["req2__sc"], "nowPlayingShorts");
        assert_eq!(values["req3__sc"], "setDiscoveryDeviceId");
        assert_eq!(values["req3_castCloudDeviceId"], "CAST-ID");
    }

    fn volume_body(batch: &[Outbound]) -> std::collections::HashMap<String, String> {
        form(&form_body(
            batch,
            0,
            &CurrentMedia::default(),
            "CAST-ID",
            "lounge-id",
        ))
    }

    #[test]
    fn get_volume_reports_the_receiver_volume() {
        let mut connection = test_connection();

        // Before the hub reports a level, the TV receiver's default.
        let values = volume_body(&connection.handle_internal(&Incoming::GetVolume));
        assert_eq!(values["req0__sc"], "onVolumeChanged");
        assert_eq!(values["req0_volume"], "100");
        assert_eq!(values["req0_muted"], "false");

        connection.handle_volume(Some(VolumeState {
            level: 0.48,
            muted: false,
        }));
        let values = volume_body(&connection.handle_internal(&Incoming::GetVolume));
        assert_eq!(values["req0_volume"], "48");
        assert_eq!(values["req0_muted"], "false");

        connection.handle_volume(Some(VolumeState {
            level: 0.48,
            muted: true,
        }));
        let values = volume_body(&connection.handle_internal(&Incoming::GetVolume));
        assert_eq!(values["req0_muted"], "true");
    }

    #[test]
    fn volume_changes_are_pushed_once_per_whole_percent() {
        let mut connection = test_connection();
        let at = |level: f64, muted: bool| Some(VolumeState { level, muted });

        let pushed = connection.handle_volume(at(0.48, false));
        assert_eq!(volume_body(&pushed)["req0_volume"], "48");
        // Rounds to the same percentage: nothing new for the remote.
        assert!(connection.handle_volume(at(0.4810, false)).is_empty());
        let pushed = connection.handle_volume(at(0.52, false));
        assert_eq!(volume_body(&pushed)["req0_volume"], "52");
        let pushed = connection.handle_volume(at(0.52, true));
        assert_eq!(volume_body(&pushed)["req0_muted"], "true");
        // Out-of-range levels clamp to [0, 100]; non-finite levels read as 100.
        let pushed = connection.handle_volume(at(1.7, true));
        assert_eq!(volume_body(&pushed)["req0_volume"], "100");
        let pushed = connection.handle_volume(at(f64::NAN, false));
        assert_eq!(volume_body(&pushed)["req0_volume"], "100");
        assert!(connection.handle_volume(None).is_empty());
    }

    #[test]
    fn now_playing_echoes_the_remote_playlist_context() {
        // Captured SHIELD setPlaylist (ctt/playerParams shortened).
        let set_playlist = frame(
            r#"[[9,["setPlaylist",{"listId":"RQ_list","ctt":"APmki7T7","eventDetails":"{\"eventType\":\"VIDEO_ADDED\",\"videoId\":\"Az9BrdBTKpo\"}","playerParams":"YADIAQCQAgE=","videoIds":"Az9BrdBTKpo,yUbu5YuZEnw","currentIndex":"0","csn":"csn","currentTime":"0"}]]]"#,
        );
        let incoming = parse_incoming(set_playlist.as_bytes())
            .unwrap()
            .messages
            .remove(0);
        let mut connection = test_connection();
        let outbound = connection.handle_internal(&incoming);
        let values = form(&form_body(&outbound, 4, &connection.current, "", ""));

        assert_eq!(values["count"], "2");
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "false");
        assert_eq!(values["req0_hasNext"], "true");
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert_eq!(values["req1_videoId"], "Az9BrdBTKpo");
        assert_eq!(values["req1_state"], "3");
        assert_eq!(values["req1_listId"], "RQ_list");
        assert_eq!(values["req1_ctt"], "APmki7T7");
        assert_eq!(values["req1_playerParams"], "YADIAQCQAgE=");
        assert_eq!(values["req1_currentIndex"], "0");
        assert_eq!(values["req1_cpn"].len(), 16);
        assert_eq!(values["req1_playabilityStatus"], "OK");
        assert_eq!(
            values["req1_mdxExpandedReceiverVideoIdList"],
            "Az9BrdBTKpo,yUbu5YuZEnw"
        );

        let remote = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["remoteConnected",{"id":"x"}]"#).unwrap(),
        );
        let outbound = connection.handle_internal(&remote);
        let values = form(&form_body(&outbound, 6, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req1__sc"], "castMatchResolved");

        let party =
            parse_message(&serde_json::from_str::<Vec<Value>>(r#"["getPartyGamesMode"]"#).unwrap());
        let values = form(&form_body(
            &connection.handle_internal(&party),
            8,
            &connection.current,
            "",
            "",
        ));
        assert_eq!(values["req0__sc"], "onPartyGamesModeChanged");
        assert_eq!(values["req0_isActive"], "false");
    }

    #[test]
    fn cast_cloud_identity_normalizes_uuid_device_ids() {
        assert_eq!(
            cast_cloud_device_id("123e4567-e89b-12d3-a456-426614174000"),
            "123E4567E89B12D3A456426614174000"
        );
    }

    #[tokio::test]
    async fn establish_pairs_and_requires_a_valid_initial_bind() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/lounge/pairing/generate_screen_id"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "screenId": "screen-id",
                "screenIdSecret": "screen-secret"
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/lounge/pairing/get_lounge_token_batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "screens": [{
                    "screenId": "screen-id",
                    "loungeToken": "lounge-token",
                    "refreshIntervalMs": 1123200000
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/lounge/bc/bind"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(frame(r#"[[0,["c","SID","",8]],[1,["S","GSID"]]]"#)),
            )
            .mount(&server)
            .await;

        let data_dir =
            std::env::temp_dir().join(format!("vibecast-lounge-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&data_dir).unwrap();
        let receiver = ReceiverContext::new("Living Room", "Model", "device-1", data_dir.clone());
        let mut connection = LoungeConnection::establish_at(
            reqwest::Client::new(),
            &receiver,
            "2DB7CC49",
            &format!("{}/api/lounge", server.uri()),
        )
        .await
        .unwrap();

        let identity = connection.identity();
        assert_eq!(identity.screen_id, "screen-id");
        assert!(!identity.device_id.is_empty());
        assert_eq!(identity.lounge_token, "lounge-token");
        assert_eq!(identity.refresh_interval_ms, Some(1_123_200_000));
        assert_eq!(connection.bound.sid, "SID");
        assert_eq!(connection.bound.gsession_id, "GSID");

        connection.bound.aid = 4;
        connection.post(&[Outbound::NowPlaying]).await.unwrap();
        assert_eq!(connection.bound.aid, 4, "forward ACK must not advance AID");

        let bind_requests: Vec<_> = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.url.path().ends_with("bc/bind"))
            .collect();
        assert!(!bind_requests.is_empty());
        for request in bind_requests {
            assert_eq!(
                request
                    .headers
                    .get("cast-app-id")
                    .and_then(|v| v.to_str().ok()),
                Some("2DB7CC49")
            );
        }

        // A second pairing reuses the persisted screen and lounge device id.
        let again = LoungeConnection::establish_at(
            reqwest::Client::new(),
            &receiver,
            crate::APP_IDS[0],
            &format!("{}/api/lounge", server.uri()),
        )
        .await
        .unwrap()
        .identity();
        assert_eq!(again.screen_id, identity.screen_id);
        assert_eq!(again.device_id, identity.device_id);
        let generated = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path().ends_with("generate_screen_id"))
            .count();
        assert_eq!(generated, 1);
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[tokio::test]
    async fn due_lounge_token_is_refreshed_and_published() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/lounge/pairing/get_lounge_token_batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "screens": [{
                    "screenId": "screen-id",
                    "loungeToken": "fresh-token",
                    "refreshIntervalMs": 1123200000
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/lounge/bc/bind"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/lounge/bc/bind"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;

        let mut connection = LoungeConnection {
            http: reqwest::Client::new(),
            headers: HeaderMap::new(),
            base: Url::parse(&format!("{}/api/lounge", server.uri())).unwrap(),
            bind_url: Url::parse(&format!(
                "{}/api/lounge/bc/bind?device=LOUNGE_SCREEN&loungeIdToken=stale-token&VER=8",
                server.uri()
            ))
            .unwrap(),
            bound: BoundSession {
                sid: "SID".to_string(),
                gsession_id: "GSID".to_string(),
                aid: 0,
                rid: 1,
                ofs: 0,
            },
            screen_id: "screen-id".to_string(),
            device_id: "lounge-device".to_string(),
            lounge_token: "stale-token".to_string(),
            refresh_interval_ms: Some(1),
            token_refresh_at: tokio::time::Instant::now(),
            discovery_device_id: "CAST-ID".to_string(),
            current: CurrentMedia::default(),
            pending_incoming: Vec::new(),
            volume: None,
            pushed_volume: None,
            pending_has_previous_next: false,
        };
        let (command_tx, _command_rx) = mpsc::channel(1);
        let (_playback_tx, mut playback_rx) = playback_channel(1);
        let (_volume_tx, mut volume_rx) = watch::channel(None);
        let (identity_tx, mut identity_rx) = watch::channel(None);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let result = connection
                .run_bound(
                    &command_tx,
                    &mut playback_rx,
                    &mut volume_rx,
                    &identity_tx,
                    &mut cancel_rx,
                )
                .await;
            (result, connection)
        });

        tokio::time::timeout(Duration::from_secs(2), identity_rx.changed())
            .await
            .expect("refreshed identity was not published")
            .unwrap();
        let identity = identity_rx.borrow().clone().unwrap();
        assert_eq!(identity.lounge_token, "fresh-token");
        assert_eq!(identity.refresh_interval_ms, Some(1_123_200_000));

        cancel_tx.send(true).unwrap();
        let (result, connection) = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("Lounge loop did not stop after cancellation")
            .unwrap();
        result.unwrap();
        // The next (re)bind presents the fresh token; other params are untouched.
        let query: Vec<(String, String)> = connection
            .bind_url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        assert_eq!(
            query,
            [
                ("device".to_string(), "LOUNGE_SCREEN".to_string()),
                ("loungeIdToken".to_string(), "fresh-token".to_string()),
                ("VER".to_string(), "8".to_string()),
            ]
        );
        assert!(connection.token_refresh_at > tokio::time::Instant::now() + MIN_TOKEN_REFRESH);
    }

    fn bound_connection(server: &MockServer) -> LoungeConnection {
        let mut connection = test_connection();
        connection.base = Url::parse(&format!("{}/api/lounge", server.uri())).unwrap();
        connection.bind_url = Url::parse(&format!("{}/api/lounge/bc/bind", server.uri())).unwrap();
        connection
    }

    async fn posted_volumes(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .flat_map(|request| {
                form(std::str::from_utf8(&request.body).unwrap())
                    .into_iter()
                    .filter(|(key, _)| key.ends_with("_volume"))
                    .map(|(_, value)| value)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[tokio::test]
    async fn a_volume_change_while_unbound_is_pushed_at_the_next_bind() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        // The poll fails, so run_bound returns once the opening batch is sent.
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&server)
            .await;
        let mut connection = bound_connection(&server);
        let (command_tx, _command_rx) = mpsc::channel(1);
        let (_playback_tx, mut playback_rx) = playback_channel(1);
        let (identity_tx, _identity_rx) = watch::channel(None);
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        let at = |level| {
            Some(VolumeState {
                level,
                muted: false,
            })
        };

        // The remote heard 48%, then the level moved to 30% while unbound.
        connection.handle_volume(at(0.48));
        let (_volume_tx, mut volume_rx) = watch::channel(at(0.3));
        let bind = connection
            .run_bound(
                &command_tx,
                &mut playback_rx,
                &mut volume_rx,
                &identity_tx,
                &mut cancel_rx,
            )
            .await;
        assert!(bind.is_err(), "the failing poll ends the bind");
        assert_eq!(posted_volumes(&server).await, ["30"]);

        // Already heard: the next bind does not push it again.
        let _ = connection
            .run_bound(
                &command_tx,
                &mut playback_rx,
                &mut volume_rx,
                &identity_tx,
                &mut cancel_rx,
            )
            .await;
        assert_eq!(posted_volumes(&server).await, ["30"]);
    }

    #[tokio::test]
    async fn volume_pushes_keep_the_long_poll_open() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        let count = |method_name: &'static str| {
            let server = &server;
            async move {
                server
                    .received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .filter(|request| request.method.as_str() == method_name)
                    .count()
            }
        };
        let mut connection = bound_connection(&server);
        let at = |level| {
            Some(VolumeState {
                level,
                muted: false,
            })
        };
        let (volume_tx, mut volume_rx) = watch::channel(at(0.48));
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let (command_tx, _command_rx) = mpsc::channel(1);
            let (_playback_tx, mut playback_rx) = playback_channel(1);
            let (identity_tx, _identity_rx) = watch::channel(None);
            connection
                .run_bound(
                    &command_tx,
                    &mut playback_rx,
                    &mut volume_rx,
                    &identity_tx,
                    &mut cancel_rx,
                )
                .await
        });
        let wait_for = |method_name: &'static str, n: usize| {
            let count = &count;
            async move {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while count(method_name).await < n {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("request sent");
            }
        };
        wait_for("GET", 1).await;
        for (pushes, level) in [(2, 0.3), (3, 0.5), (4, 0.7)] {
            volume_tx.send_replace(at(level));
            wait_for("POST", pushes).await;
            // Time for a reopened poll to reach the server.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        cancel_tx.send_replace(true);
        task.await.unwrap().unwrap();
        assert_eq!(
            count("GET").await,
            1,
            "a volume push reopened the long-poll"
        );
    }

    #[tokio::test]
    async fn a_failed_volume_push_is_pushed_again_at_the_next_bind() {
        let server = MockServer::start().await;
        // The opening batch succeeds; the volume push after it fails.
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&server)
            .await;
        // The poll hangs, so only the volume push can end the bind.
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        let mut connection = bound_connection(&server);
        let at = |level| {
            Some(VolumeState {
                level,
                muted: false,
            })
        };
        connection.handle_volume(at(0.48));
        let (volume_tx, mut volume_rx) = watch::channel(at(0.48));
        let task = tokio::spawn(async move {
            let (command_tx, _command_rx) = mpsc::channel(1);
            let (_playback_tx, mut playback_rx) = playback_channel(1);
            let (identity_tx, _identity_rx) = watch::channel(None);
            let (_cancel_tx, mut cancel_rx) = watch::channel(false);
            let result = connection
                .run_bound(
                    &command_tx,
                    &mut playback_rx,
                    &mut volume_rx,
                    &identity_tx,
                    &mut cancel_rx,
                )
                .await;
            (result, connection, volume_rx)
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while server.received_requests().await.unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the opening batch was posted");
        volume_tx.send_replace(at(0.3));
        let (result, mut connection, mut volume_rx) =
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the failed push ends the bind")
                .unwrap();
        assert!(result.is_err());

        // The rebind pushes the level the remote never heard.
        server.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&server)
            .await;
        let (command_tx, _command_rx) = mpsc::channel(1);
        let (_playback_tx, mut playback_rx) = playback_channel(1);
        let (identity_tx, _identity_rx) = watch::channel(None);
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        let _ = connection
            .run_bound(
                &command_tx,
                &mut playback_rx,
                &mut volume_rx,
                &identity_tx,
                &mut cancel_rx,
            )
            .await;
        assert_eq!(posted_volumes(&server).await, ["30"]);
    }

    #[tokio::test]
    async fn discovery_identity_follows_the_server_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/lounge/bc/bind"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/lounge/bc/bind"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(frame(r#"[[5,["getDiscoveryDeviceId"]]]"#)),
            )
            .mount(&server)
            .await;

        let mut connection = LoungeConnection {
            http: reqwest::Client::new(),
            headers: HeaderMap::new(),
            base: Url::parse(&format!("{}/api/lounge", server.uri())).unwrap(),
            bind_url: Url::parse(&format!("{}/api/lounge/bc/bind", server.uri())).unwrap(),
            bound: BoundSession {
                sid: "SID".to_string(),
                gsession_id: "GSID".to_string(),
                aid: 0,
                rid: 1,
                ofs: 0,
            },
            screen_id: "screen-id".to_string(),
            device_id: "lounge-device".to_string(),
            lounge_token: "lounge-token".to_string(),
            refresh_interval_ms: None,
            token_refresh_at: token_refresh_at(None),
            discovery_device_id: "CAST-ID".to_string(),
            current: CurrentMedia::default(),
            pending_incoming: Vec::new(),
            volume: None,
            pushed_volume: None,
            pending_has_previous_next: false,
        };
        let (command_tx, _command_rx) = mpsc::channel(1);
        let (_playback_tx, mut playback_rx) = playback_channel(1);
        let (_volume_tx, mut volume_rx) = watch::channel(None);
        let (identity_tx, _identity_rx) = watch::channel(None);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            connection
                .run_bound(
                    &command_tx,
                    &mut playback_rx,
                    &mut volume_rx,
                    &identity_tx,
                    &mut cancel_rx,
                )
                .await
        });

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if server.received_requests().await.unwrap().len() >= 3 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("discovery response was not sent");

        cancel_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("Lounge loop did not stop after cancellation")
            .unwrap()
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let sequence = requests[..3]
            .iter()
            .map(|request| {
                if request.method.as_str() == "GET" {
                    "poll"
                } else if String::from_utf8_lossy(&request.body).starts_with("count=4") {
                    "opening"
                } else {
                    "setDiscoveryDeviceId"
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(sequence, &["opening", "poll", "setDiscoveryDeviceId"]);
    }

    #[test]
    fn parses_set_volume_variants() {
        let abs_str = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["setVolume",{"volume":"42","muted":"true"}]"#)
                .unwrap(),
        );
        assert!(matches!(
            abs_str,
            Incoming::Command(LoungeCommand::SetVolume {
                volume: Some(42),
                delta: None,
                muted: Some(true),
            })
        ));

        let abs_num = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["setVolume",{"volume":150,"muted":false}]"#)
                .unwrap(),
        );
        assert!(matches!(
            abs_num,
            Incoming::Command(LoungeCommand::SetVolume {
                volume: Some(100),
                delta: None,
                muted: Some(false),
            })
        ));

        let delta_neg = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["setVolume",{"delta":"-5"}]"#).unwrap(),
        );
        assert!(matches!(
            delta_neg,
            Incoming::Command(LoungeCommand::SetVolume {
                volume: None,
                delta: Some(-5),
                muted: None,
            })
        ));

        let mute_only = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["setVolume",{"muted":"true"}]"#).unwrap(),
        );
        assert!(matches!(
            mute_only,
            Incoming::Command(LoungeCommand::SetVolume {
                volume: None,
                delta: None,
                muted: Some(true),
            })
        ));

        let empty =
            parse_message(&serde_json::from_str::<Vec<Value>>(r#"["setVolume",{}]"#).unwrap());
        assert!(matches!(empty, Incoming::Ignored));
    }

    #[test]
    fn parses_queue_editing_commands() {
        let set_video = parse_message(
            &serde_json::from_str::<Vec<Value>>(
                r#"["setVideo",{"videoId":"vid1","currentTime":"12.5","listId":"PL1","ctt":"secret-ctt","playerParams":"pp"}]"#,
            )
            .unwrap(),
        );
        let summary = set_video.summary();
        assert!(!summary.contains("secret-ctt"), "ctt leaked: {summary}");
        assert!(!summary.contains("pp"), "playerParams leaked: {summary}");
        assert!(matches!(
            set_video,
            Incoming::Command(LoungeCommand::SetVideo {
                video_id,
                current_time,
                list_id: Some(list_id),
                ctt: Some(ctt),
                player_params: Some(player_params),
                autoplay: true,
            }) if video_id == "vid1" && current_time == 12.5 && list_id == "PL1" && ctt == "secret-ctt" && player_params == "pp"
        ));

        let add = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["addVideo",{"videoId":"vid2"}]"#).unwrap(),
        );
        assert!(matches!(
            add,
            Incoming::Command(LoungeCommand::AddVideo { video_id }) if video_id == "vid2"
        ));

        let insert = parse_message(
            &serde_json::from_str::<Vec<Value>>(
                r#"["insertVideo",{"videoId":"vid3","currentIndex":"1","insertBefore":"vid2"}]"#,
            )
            .unwrap(),
        );
        assert!(matches!(
            insert,
            Incoming::Command(LoungeCommand::InsertVideo {
                video_id,
                index: Some(1),
                insert_before: Some(before),
            }) if video_id == "vid3" && before == "vid2"
        ));

        let remove_by_id = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["removeVideo",{"videoId":"vid2"}]"#).unwrap(),
        );
        assert!(matches!(
            remove_by_id,
            Incoming::Command(LoungeCommand::RemoveVideo {
                video_id: Some(id),
                index: None,
            }) if id == "vid2"
        ));

        let remove_by_idx = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["removeVideo",{"index":"2"}]"#).unwrap(),
        );
        assert!(matches!(
            remove_by_idx,
            Incoming::Command(LoungeCommand::RemoveVideo {
                video_id: None,
                index: Some(2),
            })
        ));

        let move_with_new_index = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["moveVideo",{"index":"1","newIndex":"3"}]"#)
                .unwrap(),
        );
        assert!(matches!(
            move_with_new_index,
            Incoming::Command(LoungeCommand::MoveVideo {
                video_id: None,
                index: Some(1),
                new_index: 3,
            })
        ));

        let move_by_id_target_index = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["moveVideo",{"videoId":"vid2","index":"0"}]"#)
                .unwrap(),
        );
        assert!(matches!(
            move_by_id_target_index,
            Incoming::Command(LoungeCommand::MoveVideo {
                video_id: Some(id),
                index: None,
                new_index: 0,
            }) if id == "vid2"
        ));

        let clear =
            parse_message(&serde_json::from_str::<Vec<Value>>(r#"["clearPlaylist"]"#).unwrap());
        assert!(matches!(
            clear,
            Incoming::Command(LoungeCommand::ClearPlaylist)
        ));
    }

    #[test]
    fn current_media_tracks_queue_edits_and_emits_lounge_events() {
        let mut connection = test_connection();

        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::SetVideo {
            video_id: "a".into(),
            current_time: 5.0,
            list_id: Some("L1".into()),
            ctt: Some("ctt-a".into()),
            player_params: Some("pp-a".into()),
            autoplay: true,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "false");
        assert_eq!(values["req0_hasNext"], "false");
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert_eq!(values["req1_videoId"], "a");
        assert_eq!(values["req1_currentTime"], "5");
        assert_eq!(values["req1_ctt"], "ctt-a");

        // addVideo appends and flips hasNext to true.
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::AddVideo {
            video_id: "b".into(),
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "false");
        assert_eq!(values["req0_hasNext"], "true");
        assert_eq!(connection.current.video_ids, ["a", "b"]);

        // insertVideo before current shifts current_index right and flips hasPrevious to true.
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::InsertVideo {
            video_id: "z".into(),
            index: None,
            insert_before: Some("a".into()),
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "true");
        assert_eq!(values["req0_hasNext"], "true");
        assert_eq!(connection.current.video_ids, ["z", "a", "b"]);
        assert_eq!(connection.current.current_index, 1);

        // moveVideo moves "b" before "z" and shifts current_index to 2.
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::MoveVideo {
            video_id: Some("b".into()),
            index: None,
            new_index: 0,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "true");
        assert_eq!(values["req0_hasNext"], "false");
        assert_eq!(connection.current.video_ids, ["b", "z", "a"]);
        assert_eq!(connection.current.current_index, 2);

        // removeVideo on currently playing "a" selects remaining "z" and emits nowPlaying.
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::RemoveVideo {
            video_id: Some("a".into()),
            index: None,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "true");
        assert_eq!(values["req0_hasNext"], "false");
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert_eq!(values["req1_videoId"], "z");
        assert!(!values.contains_key("req1_ctt"));
        assert_eq!(connection.current.video_ids, ["b", "z"]);
        assert_eq!(connection.current.current_index, 1);

        // clearPlaylist empties queue and emits empty nowPlaying.
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::ClearPlaylist));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "false");
        assert_eq!(values["req0_hasNext"], "false");
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert!(!values.contains_key("req1_videoId"));
        assert!(connection.current.video_ids.is_empty());
        assert_eq!(connection.current.current_index, 0);
        assert!(!connection.current.selected);

        // Adding videos to an empty queue keeps index 0 unselected so Next
        // loads the first video rather than skipping to the second.
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::AddVideo {
            video_id: "first".into(),
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0_hasPrevious"], "false");
        assert_eq!(values["req0_hasNext"], "true");
        assert!(connection.current.video_id.is_none());

        connection.handle_internal(&Incoming::Command(LoungeCommand::AddVideo {
            video_id: "second".into(),
        }));
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::RemoveVideo {
            video_id: Some("first".into()),
            index: None,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["count"], "1");
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert!(!connection.current.selected);

        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::Next));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req1_videoId"], "second");
        assert!(connection.current.selected);

        // next_pending fulfillment clears stale ctt/playerParams/state.
        connection.handle_internal(&Incoming::Command(LoungeCommand::SetVideo {
            video_id: "tok".into(),
            current_time: 42.0,
            list_id: None,
            ctt: Some("stale-ctt".into()),
            player_params: Some("stale-pp".into()),
            autoplay: true,
        }));
        assert!(connection
            .handle_internal(&Incoming::Command(LoungeCommand::Next))
            .is_empty());
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::AddVideo {
            video_id: "after".into(),
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert_eq!(values["req1_videoId"], "after");
        assert_eq!(values["req1_currentTime"], "0");
        assert!(!values.contains_key("req1_ctt"));
        assert!(!values.contains_key("req1_playerParams"));
    }

    #[test]
    fn resolve_volume_handles_absolute_delta_mute_and_missing_base() {
        let base = Some(VolumeState {
            level: 0.4,
            muted: false,
        });
        assert_eq!(
            resolve_volume(None, Some(50), None, None),
            Some(VolumeState {
                level: 0.5,
                muted: false,
            })
        );
        assert_eq!(resolve_volume(None, None, Some(5), None), None);
        assert_eq!(resolve_volume(None, None, None, Some(true)), None);
        assert_eq!(
            resolve_volume(base, None, Some(-15), None),
            Some(VolumeState {
                level: 0.25,
                muted: false,
            })
        );
        assert_eq!(
            resolve_volume(base, None, Some(90), None),
            Some(VolumeState {
                level: 1.0,
                muted: false,
            })
        );
        assert_eq!(
            resolve_volume(base, None, None, Some(true)),
            Some(VolumeState {
                level: 0.4,
                muted: true,
            })
        );
        assert_eq!(
            resolve_volume(
                Some(VolumeState {
                    level: 0.4,
                    muted: true,
                }),
                Some(20),
                None,
                None,
            ),
            Some(VolumeState {
                level: 0.2,
                muted: true,
            })
        );
    }

    async fn posted_forms(server: &MockServer) -> Vec<std::collections::HashMap<String, String>> {
        server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.method.as_str() == "POST")
            .map(|request| form(std::str::from_utf8(&request.body).unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn finished_track_mid_playlist_auto_advances_and_notifies_lounge() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut connection = bound_connection(&server);
        connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-1".into(), "vid-2".into(), "vid-3".into()],
            current_index: 0,
            current_time: 0.0,
            list_id: Some("PL1".into()),
            ctt: Some("ctt-1".into()),
            player_params: Some("pp-1".into()),
            autoplay: true,
        }));
        let old_cpn = connection.current.cpn.clone();
        connection.current.reported_active = true;
        connection.current.state = Some(PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Playing,
            current_time: 180.0,
            duration: Some(180.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        });

        let (command_tx, mut command_rx) = mpsc::channel(4);
        let finished = PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Idle,
            current_time: 180.0,
            duration: Some(180.0),
            idle_reason: Some(IdleReason::Finished),
            playback_rate: 1.0,
            media_dropped: false,
        };
        let flow = connection
            .process_playback(finished, &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert_eq!(command_rx.try_recv().unwrap(), LoungeCommand::Next);

        assert_eq!(connection.current.current_index, 1);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));
        assert!(!connection.pending_has_previous_next);
        assert!(connection.current.ctt.is_none());
        assert!(connection.current.player_params.is_none());
        let new_cpn = connection.current.cpn.clone();
        assert_ne!(new_cpn, old_cpn);

        let posts = posted_forms(&server).await;
        assert_eq!(posts.len(), 2);

        // First POST: onStateChange(state=0) with the finished track's cpn.
        assert_eq!(posts[0]["req0__sc"], "onStateChange");
        assert_eq!(posts[0]["req0_state"], "0");
        assert_eq!(posts[0]["req0_cpn"], old_cpn);

        // Second POST: onHasPreviousNextChanged + nowPlaying for the next track.
        assert_eq!(posts[1]["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(posts[1]["req0_hasPrevious"], "true");
        assert_eq!(posts[1]["req0_hasNext"], "true");
        assert_eq!(posts[1]["req1__sc"], "nowPlaying");
        assert_eq!(posts[1]["req1_videoId"], "vid-2");
        assert_eq!(posts[1]["req1_state"], "3");
        assert_eq!(posts[1]["req1_currentIndex"], "1");
        assert_eq!(posts[1]["req1_cpn"], new_cpn);
        assert!(!posts[1].contains_key("req1_ctt"));
        assert!(!posts[1].contains_key("req1_playerParams"));

        // Stale Idle(Finished) from the previous track is ignored by the content_id guard.
        let dup = PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Idle,
            current_time: 180.0,
            duration: Some(180.0),
            idle_reason: Some(IdleReason::Finished),
            playback_rate: 1.0,
            media_dropped: false,
        };
        let flow = connection.process_playback(dup, &command_tx).await.unwrap();
        assert!(flow.is_continue());
        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.current_index, 1);
        assert_eq!(posted_forms(&server).await.len(), 2);
    }

    #[tokio::test]
    async fn finished_track_on_last_item_does_not_auto_advance() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut connection = bound_connection(&server);
        connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-1".into(), "vid-2".into()],
            current_index: 1,
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: true,
        }));
        connection.current.reported_active = true;
        connection.current.state = Some(PlaybackState {
            content_id: Some("vid-2".into()),
            player_state: PlayerState::Playing,
            current_time: 120.0,
            duration: Some(120.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        });

        let (command_tx, mut command_rx) = mpsc::channel(4);
        let finished = PlaybackState {
            content_id: Some("vid-2".into()),
            player_state: PlayerState::Idle,
            current_time: 120.0,
            duration: Some(120.0),
            idle_reason: Some(IdleReason::Finished),
            playback_rate: 1.0,
            media_dropped: false,
        };
        let flow = connection
            .process_playback(finished.clone(), &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));

        let posts = posted_forms(&server).await;
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0]["count"], "1");
        assert_eq!(posts[0]["req0__sc"], "onStateChange");
        assert_eq!(posts[0]["req0_state"], "0");

        // Duplicate Idle(Finished) even without content_id is ignored.
        let flow = connection
            .process_playback(
                PlaybackState {
                    content_id: None,
                    ..finished
                },
                &command_tx,
            )
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert!(command_rx.try_recv().is_err());
        assert_eq!(posted_forms(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn stale_reports_from_previous_track_are_ignored() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut connection = bound_connection(&server);
        connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-1".into(), "vid-2".into(), "vid-3".into()],
            current_index: 1,
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: true,
        }));

        let (command_tx, mut command_rx) = mpsc::channel(4);
        let stale_playing = PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Playing,
            current_time: 95.0,
            duration: Some(180.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        let stale_finished = PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Idle,
            current_time: 180.0,
            duration: Some(180.0),
            idle_reason: Some(IdleReason::Finished),
            playback_rate: 1.0,
            media_dropped: false,
        };

        let flow = connection
            .process_playback(stale_playing, &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        let flow = connection
            .process_playback(stale_finished, &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());

        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.current_index, 1);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));
        assert!(!connection.pending_has_previous_next);
        assert!(posted_forms(&server).await.is_empty());
        assert_eq!(
            connection.current.state.as_ref().unwrap().player_state,
            PlayerState::Buffering
        );
        assert_eq!(connection.current.state.as_ref().unwrap().duration, None);
    }

    #[tokio::test]
    async fn cancelled_and_error_never_auto_advance() {
        for reason in [IdleReason::Cancelled, IdleReason::Error] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut connection = bound_connection(&server);
            connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
                video_ids: vec!["vid-1".into(), "vid-2".into()],
                current_index: 0,
                current_time: 0.0,
                list_id: None,
                ctt: None,
                player_params: None,
                autoplay: true,
            }));
            connection.current.state = Some(PlaybackState {
                content_id: Some("vid-1".into()),
                player_state: PlayerState::Playing,
                current_time: 12.0,
                duration: Some(100.0),
                idle_reason: None,
                playback_rate: 1.0,
                media_dropped: false,
            });

            let (command_tx, mut command_rx) = mpsc::channel(4);
            let flow = connection
                .process_playback(
                    PlaybackState {
                        content_id: Some("vid-1".into()),
                        player_state: PlayerState::Idle,
                        current_time: 12.0,
                        duration: Some(100.0),
                        idle_reason: Some(reason),
                        playback_rate: 1.0,
                        media_dropped: false,
                    },
                    &command_tx,
                )
                .await
                .unwrap();
            assert!(flow.is_continue(), "{reason:?}");

            assert!(command_rx.try_recv().is_err(), "{reason:?}");
            assert!(connection.current.video_id.is_none(), "{reason:?}");
            let posts = posted_forms(&server).await;
            assert_eq!(posts.len(), 1, "{reason:?}");
            assert_eq!(posts[0]["req0__sc"], "onStateChange");
            assert_eq!(posts[0]["req0_state"], "0");
            assert_eq!(posts[0]["req1__sc"], "nowPlaying");
            assert!(!posts[0].contains_key("req1_videoId"));
        }
    }

    #[tokio::test]
    async fn auto_advance_still_advances_and_emits_next_on_post_failure() {
        for (label, first_ok) in [("first post fails", false), ("second post fails", true)] {
            let server = MockServer::start().await;
            if first_ok {
                Mock::given(method("POST"))
                    .respond_with(ResponseTemplate::new(200))
                    .up_to_n_times(1)
                    .mount(&server)
                    .await;
            }
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(500))
                .mount(&server)
                .await;

            let mut connection = bound_connection(&server);
            connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
                video_ids: vec!["vid-1".into(), "vid-2".into()],
                current_index: 0,
                current_time: 0.0,
                list_id: None,
                ctt: None,
                player_params: None,
                autoplay: true,
            }));
            let old_cpn = connection.current.cpn.clone();
            connection.current.reported_active = true;
            connection.current.state = Some(PlaybackState {
                content_id: Some("vid-1".into()),
                player_state: PlayerState::Playing,
                current_time: 100.0,
                duration: Some(100.0),
                idle_reason: None,
                playback_rate: 1.0,
                media_dropped: false,
            });

            let (command_tx, mut command_rx) = mpsc::channel(4);
            let result = connection
                .process_playback(
                    PlaybackState {
                        content_id: Some("vid-1".into()),
                        player_state: PlayerState::Idle,
                        current_time: 100.0,
                        duration: Some(100.0),
                        idle_reason: Some(IdleReason::Finished),
                        playback_rate: 1.0,
                        media_dropped: false,
                    },
                    &command_tx,
                )
                .await;
            assert!(result.is_err(), "{label}");
            assert_eq!(connection.current.current_index, 1, "{label}");
            assert_eq!(
                connection.current.video_id.as_deref(),
                Some("vid-2"),
                "{label}"
            );
            assert!(connection.pending_has_previous_next, "{label}");
            assert_eq!(
                command_rx.try_recv().unwrap(),
                LoungeCommand::Next,
                "{label}"
            );

            let posts = posted_forms(&server).await;
            assert_eq!(posts[0]["req0__sc"], "onStateChange", "{label}");
            assert_eq!(posts[0]["req0_state"], "0", "{label}");
            assert_eq!(posts[0]["req0_cpn"], old_cpn, "{label}");
            if first_ok {
                assert_eq!(posts.len(), 2, "{label}");
                assert_eq!(posts[1]["req0__sc"], "onHasPreviousNextChanged", "{label}");
                assert_eq!(posts[1]["req1__sc"], "nowPlaying", "{label}");
                assert_eq!(posts[1]["req1_videoId"], "vid-2", "{label}");
                assert_eq!(posts[1]["req1_cpn"], connection.current.cpn, "{label}");
            } else {
                assert_eq!(posts.len(), 1, "{label}");
            }
        }
    }

    #[tokio::test]
    async fn a_failed_post_does_not_drop_the_batch_commands() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let mut connection = bound_connection(&server);
        let commands = [
            LoungeCommand::SetPlaylist {
                video_ids: vec!["vid-1".into(), "vid-2".into(), "vid-3".into()],
                current_index: 0,
                current_time: 0.0,
                list_id: None,
                ctt: None,
                player_params: None,
                autoplay: true,
            },
            LoungeCommand::Next,
        ];
        let batch = commands.clone().map(Incoming::Command);

        let (command_tx, mut command_rx) = mpsc::channel(4);
        assert!(connection.dispatch(&batch, &command_tx).await.is_err());

        // The player got both commands, so it agrees with the Lounge state.
        for command in commands {
            assert_eq!(command_rx.try_recv().unwrap(), command);
        }
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));
        assert!(connection.pending_has_previous_next);
        // Replies after the failed one wait for the rebind.
        assert_eq!(posted_forms(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn rebind_opening_batch_resends_has_previous_next_after_failed_advance() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let mut connection = bound_connection(&server);
        connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-1".into(), "vid-2".into()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: true,
        }));
        connection.current.reported_active = true;
        connection.current.state = Some(PlaybackState {
            content_id: None,
            player_state: PlayerState::Playing,
            current_time: 100.0,
            duration: Some(100.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        });

        let (command_tx, mut command_rx) = mpsc::channel(4);
        let (_playback_tx, mut playback_rx) = playback_channel(4);
        let (_volume_tx, mut volume_rx) = watch::channel(None);
        let (identity_tx, _identity_rx) = watch::channel(None);
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);

        let advance = connection
            .process_playback(
                PlaybackState {
                    content_id: Some("vid-1".into()),
                    player_state: PlayerState::Idle,
                    current_time: 100.0,
                    duration: Some(100.0),
                    idle_reason: Some(IdleReason::Finished),
                    playback_rate: 1.0,
                    media_dropped: false,
                },
                &command_tx,
            )
            .await;
        assert!(advance.is_err());
        assert_eq!(command_rx.try_recv().unwrap(), LoungeCommand::Next);
        assert!(connection.pending_has_previous_next);

        let result = connection
            .run_bound(
                &command_tx,
                &mut playback_rx,
                &mut volume_rx,
                &identity_tx,
                &mut cancel_rx,
            )
            .await;
        assert!(result.is_err(), "failing poll ends the bind");
        assert!(!connection.pending_has_previous_next);

        let posts = posted_forms(&server).await;
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[1]["req4__sc"], "onHasPreviousNextChanged");
        assert_eq!(posts[1]["req4_hasPrevious"], "true");
        assert_eq!(posts[1]["req4_hasNext"], "false");
    }

    #[test]
    fn sanitize_content_id_for_log_allowlists_video_ids() {
        assert_eq!(sanitize_content_id_for_log("dQw4w9WgXcQ"), "dQw4w9WgXcQ");
        assert_eq!(sanitize_content_id_for_log("abc_123-XYZ"), "abc_123-XYZ");
        for sensitive in [
            "https://cdn.example/video.mpd?sig=secret",
            "//cdn.example/secret-token/manifest.mpd",
            "data:application/dash+xml;base64,AAAA",
            "dQw4w9WgXcQ?sig=secret",
            "opaque-bearer-token-value",
        ] {
            assert_eq!(
                sanitize_content_id_for_log(sensitive),
                "<redacted>",
                "{sensitive}"
            );
        }
    }

    #[tokio::test]
    async fn playback_channel_preserves_idle_transitions_when_full() {
        let (tx, mut rx) = playback_channel(3);
        let playing = |t: f64| PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Playing,
            current_time: t,
            duration: Some(10.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        let idle = |t: f64, reason: Option<IdleReason>| PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Idle,
            current_time: t,
            duration: Some(10.0),
            idle_reason: reason,
            playback_rate: 1.0,
            media_dropped: false,
        };
        let finished = idle(10.0, Some(IdleReason::Finished));

        tx.send(playing(1.0));
        tx.send(playing(2.0));
        tx.send(playing(3.0));
        tx.send(finished.clone());
        tx.send(playing(0.0));

        assert_eq!(rx.recv().await.unwrap().current_time, 3.0);
        assert_eq!(rx.recv().await.unwrap(), finished);
        assert_eq!(rx.recv().await.unwrap().current_time, 0.0);

        // When every slot is Idle, evict non-terminal Idle (None/Interrupted) before
        // terminal Idle (Finished/Cancelled/Error).
        let bare_idle = idle(1.0, None);
        let interrupted = idle(2.0, Some(IdleReason::Interrupted));
        let cancelled = idle(3.0, Some(IdleReason::Cancelled));
        let error = idle(4.0, Some(IdleReason::Error));
        tx.send(finished.clone());
        tx.send(bare_idle);
        tx.send(interrupted);
        tx.send(cancelled.clone());
        tx.send(error.clone());

        assert_eq!(rx.recv().await.unwrap(), finished);
        assert_eq!(rx.recv().await.unwrap(), cancelled);
        assert_eq!(rx.recv().await.unwrap(), error);

        // When all entries are terminal Idle, evict the oldest (index 0).
        let finished_2 = idle(5.0, Some(IdleReason::Finished));
        tx.send(finished);
        tx.send(cancelled.clone());
        tx.send(error.clone());
        tx.send(finished_2.clone());

        assert_eq!(rx.recv().await.unwrap(), cancelled);
        assert_eq!(rx.recv().await.unwrap(), error);
        assert_eq!(rx.recv().await.unwrap(), finished_2);

        drop(tx);
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn duplicate_finished_with_matching_content_id_does_not_auto_advance() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut connection = bound_connection(&server);
        connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-1".into()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: true,
        }));
        connection.current.reported_active = true;
        connection.current.state = Some(PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Playing,
            current_time: 60.0,
            duration: Some(60.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        });

        let (command_tx, mut command_rx) = mpsc::channel(4);
        let finished = PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Idle,
            current_time: 60.0,
            duration: Some(60.0),
            idle_reason: Some(IdleReason::Finished),
            playback_rate: 1.0,
            media_dropped: false,
        };
        let flow = connection
            .process_playback(finished.clone(), &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-1"));
        let posts = posted_forms(&server).await;
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0]["req0__sc"], "onStateChange");
        assert_eq!(posts[0]["req0_state"], "0");

        // Now append a next track while still in Idle(Finished); repeated
        // Idle(Finished) with the same content_id (or None) must not advance.
        connection.handle_internal(&Incoming::Command(LoungeCommand::AddVideo {
            video_id: "vid-2".into(),
        }));
        assert!(connection.current.has_next());
        let flow = connection
            .process_playback(finished.clone(), &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        let flow = connection
            .process_playback(
                PlaybackState {
                    content_id: None,
                    ..finished
                },
                &command_tx,
            )
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.current_index, 0);
        assert_eq!(posted_forms(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn duplicate_video_ids_do_not_double_advance_before_next_track_reports_active() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut connection = bound_connection(&server);
        connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-1".into(), "vid-1".into(), "vid-3".into()],
            current_index: 0,
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: true,
        }));
        connection.current.reported_active = true;
        connection.current.state = Some(PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Playing,
            current_time: 60.0,
            duration: Some(60.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        });

        let (command_tx, mut command_rx) = mpsc::channel(4);
        let finished = PlaybackState {
            content_id: Some("vid-1".into()),
            player_state: PlayerState::Idle,
            current_time: 60.0,
            duration: Some(60.0),
            idle_reason: Some(IdleReason::Finished),
            playback_rate: 1.0,
            media_dropped: false,
        };
        let flow = connection
            .process_playback(finished.clone(), &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert_eq!(command_rx.try_recv().unwrap(), LoungeCommand::Next);
        assert_eq!(connection.current.current_index, 1);

        // Synthetic Buffering from start_resolved_media must not arm auto-advance.
        let flow = connection
            .process_playback(
                PlaybackState {
                    content_id: Some("vid-1".into()),
                    player_state: PlayerState::Buffering,
                    current_time: 0.0,
                    duration: Some(60.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
                &command_tx,
            )
            .await
            .unwrap();
        assert!(flow.is_continue());
        let posts_before_dup = posted_forms(&server).await.len();

        // Second forced Idle(Finished) from track 0 before track 1 reports active.
        let flow = connection
            .process_playback(finished.clone(), &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.current_index, 1);
        assert_eq!(posted_forms(&server).await.len(), posts_before_dup);

        // Once track 1 actually plays and finishes, it advances to track 2.
        let flow = connection
            .process_playback(
                PlaybackState {
                    content_id: Some("vid-1".into()),
                    player_state: PlayerState::Playing,
                    current_time: 1.0,
                    duration: Some(60.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
                &command_tx,
            )
            .await
            .unwrap();
        assert!(flow.is_continue());
        let flow = connection
            .process_playback(finished, &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert_eq!(command_rx.try_recv().unwrap(), LoungeCommand::Next);
        assert_eq!(connection.current.current_index, 2);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-3"));
    }

    #[test]
    fn remote_next_and_out_of_range_set_playlist_match_queue_state() {
        let mut connection = test_connection();
        connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-1".into(), "vid-2".into()],
            current_index: 99,
            current_time: 0.0,
            list_id: None,
            ctt: Some("ctt-1".into()),
            player_params: Some("pp-1".into()),
            autoplay: true,
        }));
        assert_eq!(connection.current.current_index, 1);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));
        assert!(!connection.pending_has_previous_next);

        connection.handle_internal(&Incoming::Command(LoungeCommand::SetPlaylist {
            video_ids: vec!["vid-1".into(), "vid-2".into()],
            current_index: 0,
            current_time: 5.0,
            list_id: None,
            ctt: Some("ctt-1".into()),
            player_params: Some("pp-1".into()),
            autoplay: true,
        }));
        connection.current.reported_active = true;
        connection.handle_internal(&Incoming::Command(LoungeCommand::Next));
        assert_eq!(connection.current.current_index, 1);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));
        assert!(!connection.pending_has_previous_next);
        assert!(connection.current.ctt.is_none());
        assert!(connection.current.player_params.is_none());
        assert!(!connection.current.reported_active);

        connection.current.reported_active = true;
        connection.current.ctt = Some("ctt-2".into());
        connection.current.player_params = Some("pp-2".into());
        connection.handle_internal(&Incoming::Command(LoungeCommand::Previous));
        assert_eq!(connection.current.current_index, 0);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-1"));
        assert!(connection.current.ctt.is_none());
        assert!(connection.current.player_params.is_none());
        assert!(!connection.current.reported_active);
    }

    #[test]
    fn parses_autoplay_and_clamps_start_time_for_playlist_and_video() {
        for (raw_state, expected) in [
            (r#""PAUSED""#, false),
            (r#""paused""#, false),
            (r#""PLAYING""#, true),
        ] {
            let pl = parse_message(
                &serde_json::from_str::<Vec<Value>>(&format!(
                    r#"["setPlaylist",{{"videoIds":"v1,v2","currentTime":"-5","playbackState":{raw_state}}}]"#
                ))
                .unwrap(),
            );
            assert!(matches!(
                pl,
                Incoming::Command(LoungeCommand::SetPlaylist {
                    current_time,
                    autoplay,
                    ..
                }) if current_time == 0.0 && autoplay == expected
            ));

            let vid = parse_message(
                &serde_json::from_str::<Vec<Value>>(&format!(
                    r#"["setVideo",{{"videoId":"v1","currentTime":"NaN","playbackState":{raw_state}}}]"#
                ))
                .unwrap(),
            );
            assert!(matches!(
                vid,
                Incoming::Command(LoungeCommand::SetVideo {
                    current_time,
                    autoplay,
                    ..
                }) if current_time == 0.0 && autoplay == expected
            ));
        }

        let omitted = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["setPlaylist",{"videoIds":"v1"}]"#).unwrap(),
        );
        assert!(matches!(
            omitted,
            Incoming::Command(LoungeCommand::SetPlaylist { autoplay: true, .. })
        ));

        let omitted_vid = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["setVideo",{"videoId":"v1"}]"#).unwrap(),
        );
        assert!(matches!(
            omitted_vid,
            Incoming::Command(LoungeCommand::SetVideo { autoplay: true, .. })
        ));

        for raw in [r#""Infinity""#, r#""-0""#, "-0.0"] {
            let pl = parse_message(
                &serde_json::from_str::<Vec<Value>>(&format!(
                    r#"["setPlaylist",{{"videoIds":"v1","currentTime":{raw}}}]"#
                ))
                .unwrap(),
            );
            assert!(
                matches!(
                    pl,
                    Incoming::Command(LoungeCommand::SetPlaylist { current_time, .. })
                        if current_time == 0.0 && current_time.is_sign_positive()
                ),
                "playlist raw={raw}"
            );

            let vid = parse_message(
                &serde_json::from_str::<Vec<Value>>(&format!(
                    r#"["setVideo",{{"videoId":"v1","currentTime":{raw}}}]"#
                ))
                .unwrap(),
            );
            assert!(
                matches!(
                    vid,
                    Incoming::Command(LoungeCommand::SetVideo { current_time, .. })
                        if current_time == 0.0 && current_time.is_sign_positive()
                ),
                "video raw={raw}"
            );
        }
    }

    #[test]
    fn now_playing_includes_expanded_list_only_for_playlists_or_multi_item_queues() {
        let mut connection = test_connection();
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::SetVideo {
            video_id: "solo".into(),
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: false,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req1_playabilityStatus"], "OK");
        assert!(!values.contains_key("req1_mdxExpandedReceiverVideoIdList"));

        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::AddVideo {
            video_id: "second".into(),
        }));
        let mut batch = outbound;
        batch.push(Outbound::NowPlaying);
        let values = form(&form_body(&batch, 0, &connection.current, "", ""));
        assert_eq!(values["req1_mdxExpandedReceiverVideoIdList"], "solo,second");

        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::SetVideo {
            video_id: "solo-empty-list".into(),
            current_time: 0.0,
            list_id: Some(String::new()),
            ctt: None,
            player_params: None,
            autoplay: false,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert!(!values.contains_key("req1_mdxExpandedReceiverVideoIdList"));

        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::SetVideo {
            video_id: "single-list".into(),
            current_time: 0.0,
            list_id: Some("PL1".into()),
            ctt: None,
            player_params: None,
            autoplay: true,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req1_mdxExpandedReceiverVideoIdList"], "single-list");
    }

    #[test]
    fn lounge_headers_uses_app_id_and_falls_back_when_empty() {
        let receiver = ReceiverContext::new(
            "Living Room",
            "Model",
            "device-1",
            std::path::PathBuf::from("/tmp"),
        );
        let ytm = lounge_headers(&receiver, "CAST-ID", "2DB7CC49");
        assert_eq!(ytm["cast-app-id"], "2DB7CC49");

        let fallback = lounge_headers(&receiver, "CAST-ID", "");
        assert_eq!(fallback["cast-app-id"], crate::APP_IDS[0]);
    }
}

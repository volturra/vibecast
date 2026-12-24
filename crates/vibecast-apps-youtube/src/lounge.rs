//! YouTube Lounge pairing and BrowserChannel command transport.

use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::Write as _;
use std::ops::ControlFlow;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{mpsc, watch, Notify};
use url::Url;
use vibecast_sdk::{
    try_read_body_bounded, BodyError, IdleReason, PlaybackController, PlaybackState, PlayerState,
    ReceiverContext, VolumeState,
};

use crate::{cancelled, plausible_progress, QueueAction, QueueState};

/// What the session tells the Lounge about playback, in order.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum PlaybackEvent {
    /// A playback report from the hub.
    Report(PlaybackState),
    /// A Cast sender is loading this video directly, without the Lounge.
    Loaded {
        load: u64,
        video_id: String,
        start_time: f64,
    },
    /// That load resolved (`failure` is `None`), failed or was given up.
    LoadEnded {
        load: u64,
        failure: Option<IdleReason>,
    },
    /// The first `count` commands from the Lounge have been carried out, or
    /// were superseded by a later one. If `failed`, the video the last of them
    /// picked could not be resolved, and playback is being stopped, unless a
    /// newer Cast LOAD arrived.
    CommandsDone { count: u64, failed: bool },
}

#[derive(Default)]
struct PlaybackQueueState {
    handover: Handover,
    queue: VecDeque<PlaybackEvent>,
    /// Number of `Loaded` events sent; the latest is numbered with it.
    loads: u64,
    /// The controller the latest of those LOADs came with.
    controller: Option<Arc<dyn PlaybackController>>,
    closed: bool,
}

struct PlaybackQueueInner {
    capacity: usize,
    state: Mutex<PlaybackQueueState>,
    notify: Notify,
}

/// FIFO playback-event sender that never blocks. When the queue is full, a
/// report evicts the oldest non-`Idle` report, else the oldest non-terminal
/// `Idle` report (not `Finished`/`Cancelled`/`Error`), else the oldest queued
/// report. Other events are never evicted and ignore the capacity; there are
/// few of them, at most one per command and two per Cast LOAD. A `Loaded` event
/// replaces everything queued before it.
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

/// How far a `Buffering` report may be from where the replaced video can have
/// played to and still have that video's position: about two report intervals.
const REPLACED_POSITION_TOLERANCE_SECONDS: f64 = 2.5;
/// How long reports about the replaced video may still arrive after the hub was
/// given the next one. The hub sends none while it prepares that one.
const LATE_REPORT_SECONDS: f64 = 1.0;

/// What a report said about a video.
#[derive(Clone, Copy)]
struct Progress {
    position: f64,
    duration: Option<f64>,
    /// When it was reported, if it was playing.
    playing_at: Option<Instant>,
}

impl Progress {
    fn new(report: &PlaybackState) -> Self {
        Self {
            position: report.current_time,
            duration: report.duration,
            playing_at: (report.player_state == PlayerState::Playing).then(Instant::now),
        }
    }

    /// Whether the video can be reported at `position` after playing on for at
    /// most `played` seconds.
    fn is_near(&self, position: f64, played: f64) -> bool {
        let moved = position - self.position;
        moved >= -REPLACED_POSITION_TOLERANCE_SECONDS
            && moved <= played + REPLACED_POSITION_TOLERANCE_SECONDS
    }
}

/// Tells reports about the video the hub starts next from reports about the
/// one it replaces. A report names a video, but that can be the same one again.
/// Also, the browser player's first `Buffering` report about a video still has
/// the replaced one's position and duration, or 0. The hub keeps both, so it
/// can repeat them, until the player reports the new ones.
#[derive(Default)]
struct Handover {
    /// The last report about the current video.
    latest: Option<Progress>,
    /// The next video, until it is reported to play.
    next: Option<NextVideo>,
}

struct NextVideo {
    replaced: Option<Progress>,
    start: f64,
    expected_at: Instant,
    /// When the hub started it.
    started_at: Option<Instant>,
    /// Its duration as the hub first reported it.
    duration: Option<f64>,
    /// The position that the player reported for it, but that is not its own.
    misplaced: Option<f64>,
    /// Where the remote moved it, and when.
    moved: Option<(f64, Instant)>,
    /// Whether the player has reported a position of its own after that, or
    /// the video was moved while paused.
    placed: bool,
}

impl Handover {
    /// Whether `report` is about the replaced video. If not, corrects what the
    /// player has not updated yet: a position that is the replaced video's, or
    /// 0, becomes where the next video is, and the replaced video's duration
    /// becomes the one the hub first gave for the next video. Once the next
    /// video has started, `Idle` is always about it: the hub drops reports that
    /// name an earlier load.
    fn is_stale(&mut self, report: &mut PlaybackState) -> bool {
        if report.content_id.is_none() {
            // Playback was stopped, or the next video failed to load.
            *self = Self::default();
            return false;
        }
        if let Some(next) = &mut self.next {
            let position = report.current_time;
            let buffering = report.player_state == PlayerState::Buffering;
            let (from, since) = next
                .moved
                .unwrap_or((next.start, next.started_at.unwrap_or(next.expected_at)));
            if let Some(started_at) = next.started_at {
                let own = plausible_progress(position - from, since.elapsed().as_secs_f64());
                let misplaced = if buffering {
                    // The hub is silent while it prepares a video, but the
                    // replaced one can play on until the next one starts.
                    let near_replaced = next.replaced.is_some_and(|replaced| {
                        let played = replaced
                            .playing_at
                            .map_or(Duration::ZERO, |at| started_at.duration_since(at));
                        replaced.is_near(position, played.as_secs_f64())
                    });
                    near_replaced || position == 0.0
                } else {
                    next.misplaced == Some(position)
                };
                if misplaced && !own && !next.placed && report.player_state != PlayerState::Idle {
                    next.misplaced = Some(position);
                    report.current_time = from;
                } else {
                    // A seek while paused shows as `Paused` away from the start.
                    next.placed |= next.misplaced.is_some()
                        || (report.player_state == PlayerState::Paused && position != next.start);
                }
            } else {
                // The hub reports a start as `Buffering`, at the start position
                // unless a seek moved it in the meantime.
                let near_replaced =
                    (next.replaced).is_some_and(|replaced| replaced.is_near(position, 0.0));
                let starts = buffering && (position == next.start || !near_replaced);
                if !starts && next.expected_at.elapsed().as_secs_f64() < LATE_REPORT_SECONDS {
                    next.replaced = Some(Progress::new(report));
                    return true;
                }
                next.start = position;
                next.started_at = Some(Instant::now());
                next.duration = report.duration;
            }
            // `Paused` does not prove that it plays: the browser player reports
            // it while loading.
            if report.player_state == PlayerState::Playing
                && ![from, next.start].contains(&report.current_time)
            {
                self.next = None;
            } else if next
                .replaced
                .is_some_and(|replaced| replaced.duration == report.duration)
            {
                report.duration = next.duration;
            }
        }
        self.latest = Some(Progress::new(report));
        false
    }
}

impl PlaybackSender {
    /// Expects the hub to start a video at `start_time`. Call this before the
    /// hub gets it.
    pub(crate) fn expect_start(&self, start_time: f64) {
        let handover = &mut self.inner.state.lock().unwrap().handover;
        handover.next = Some(NextVideo {
            replaced: handover.latest,
            start: start_time,
            expected_at: Instant::now(),
            started_at: None,
            duration: None,
            misplaced: None,
            moved: None,
            placed: false,
        });
    }

    /// Expects the next video at `position`, if it has yet to play. Call this
    /// before the hub gets the seek.
    pub(crate) fn expect_seek(&self, position: f64) {
        if let Some(next) = &mut self.inner.state.lock().unwrap().handover.next {
            next.moved = Some((position, Instant::now()));
        }
    }

    /// Corrects and queues a report, unless it is about a video that is being
    /// replaced (see [`Handover`]). Returns whether it is about the current one
    /// and had that one's position.
    pub(crate) fn send(&self, item: &mut PlaybackState) -> bool {
        let position = item.current_time;
        {
            let mut state = self.inner.state.lock().unwrap();
            if state.handover.is_stale(item) {
                return false;
            }
            if state.closed {
                return item.current_time == position;
            }
            if state.queue.len() >= self.inner.capacity {
                // Eviction order: see [`PlaybackSender`].
                let evict = |keep: fn(&PlaybackState) -> bool| {
                    state.queue.iter().position(
                        |event| matches!(event, PlaybackEvent::Report(report) if !keep(report)),
                    )
                };
                let index = evict(|report| report.player_state == PlayerState::Idle)
                    .or_else(|| {
                        evict(|report| {
                            matches!(
                                report.idle_reason,
                                Some(
                                    IdleReason::Finished
                                        | IdleReason::Cancelled
                                        | IdleReason::Error
                                )
                            )
                        })
                    })
                    .or_else(|| evict(|_| false));
                if let Some(index) = index {
                    state.queue.remove(index);
                }
            }
            state.queue.push_back(PlaybackEvent::Report(item.clone()));
        }
        self.inner.notify.notify_one();
        item.current_time == position
    }

    /// Announces a video a Cast sender is loading directly, and returns the
    /// number to pass to [`Self::send_load_ended`]. Invokes `record` with the
    /// assigned load number under the channel lock before the event becomes
    /// visible to [`PlaybackReceiver::recv`], dropping queued events about
    /// media it replaced. `controller` is the one that came with the LOAD.
    pub(crate) fn send_loaded_with(
        &self,
        video_id: String,
        start_time: f64,
        controller: Arc<dyn PlaybackController>,
        record: impl FnOnce(u64),
    ) -> u64 {
        let load = {
            let mut state = self.inner.state.lock().unwrap();
            state.loads += 1;
            state.controller = Some(controller);
            let load = state.loads;
            record(load);
            if state.closed {
                return load;
            }
            state.queue.clear();
            state.queue.push_back(PlaybackEvent::Loaded {
                load,
                video_id,
                start_time,
            });
            load
        };
        self.inner.notify.notify_one();
        load
    }

    #[cfg(test)]
    pub(crate) fn send_loaded(
        &self,
        video_id: String,
        start_time: f64,
        controller: Arc<dyn PlaybackController>,
    ) -> u64 {
        self.send_loaded_with(video_id, start_time, controller, |_| {})
    }

    /// The number of the last Cast LOAD announced, or 0.
    pub(crate) fn loads(&self) -> u64 {
        self.inner.state.lock().unwrap().loads
    }

    /// The number of the last Cast LOAD announced and the controller it came
    /// with, or 0 and `None`.
    pub(crate) fn latest_load(&self) -> (u64, Option<Arc<dyn PlaybackController>>) {
        let state = self.inner.state.lock().unwrap();
        (state.loads, state.controller.clone())
    }

    pub(crate) fn send_load_ended(&self, load: u64, failure: Option<IdleReason>) {
        self.push(PlaybackEvent::LoadEnded { load, failure });
    }

    /// Enqueues [`PlaybackEvent::CommandsDone`] only if no Cast `LOAD` newer
    /// than `expected_load` has been announced. Returns `true` when queued.
    pub(crate) fn send_commands_done_if_current(
        &self,
        count: u64,
        failed: bool,
        expected_load: u64,
    ) -> bool {
        {
            let mut state = self.inner.state.lock().unwrap();
            if state.closed || state.loads > expected_load {
                return false;
            }
            state
                .queue
                .push_back(PlaybackEvent::CommandsDone { count, failed });
        }
        self.inner.notify.notify_one();
        true
    }

    fn push(&self, event: PlaybackEvent) {
        {
            let mut state = self.inner.state.lock().unwrap();
            if state.closed {
                return;
            }
            state.queue.push_back(event);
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
    pub(crate) async fn recv(&mut self) -> Option<PlaybackEvent> {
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
    pub(crate) fn try_recv(&mut self) -> Option<PlaybackEvent> {
        self.inner.state.lock().unwrap().queue.pop_front()
    }
}

const LOUNGE_BASE: &str = "https://www.youtube.com/api/lounge";
const USER_AGENT: &str =
    "Mozilla/5.0 (Linux; Android 11) AppleWebKit/537.36 Chrome/120 Safari/537.36 CrKey/1.56";
/// Limit on one response, which can hold many messages.
const MAX_BODY_LENGTH: usize = 4 * 1024 * 1024;
/// Maximum outbound messages packed into one BrowserChannel POST batch.
const MAX_OUTBOX_MESSAGES: usize = 64;
/// Maximum encoded form bytes accumulated before starting a new batch (or dropping when full).
const MAX_OUTBOX_BYTES: usize = 1024 * 1024;
/// Used when the token response carries no refresh interval.
const DEFAULT_TOKEN_REFRESH: Duration = Duration::from_secs(24 * 60 * 60);
/// Floor for the server's interval, and the retry delay after a failed refresh.
const MIN_TOKEN_REFRESH: Duration = Duration::from_secs(60);
/// Pause before the first attempt to pair again or to restore a lost bind; see
/// [`next_rebind_delay`].
pub(crate) const REBIND_DELAY: Duration = Duration::from_secs(2);
const MAX_REBIND_DELAY: Duration = Duration::from_secs(30);
/// Attempts at one batch or long-poll before the bind is given up.
const MAX_ATTEMPTS: u32 = 3;
/// Pause before the first retry of a request; the next one waits twice as long.
const RETRY_DELAY: Duration = Duration::from_millis(500);
/// How far the position may be from where the remote extrapolates it to be
/// before the remote is told. Some players report whole seconds.
const POSITION_DRIFT_SECS: f64 = 2.0;

/// `RID` of the request that opens a bind; each POST after it counts up.
const FIRST_RID: u64 = 1;

/// The pause after an attempt that followed a pause of `delay` failed too.
pub(crate) fn next_rebind_delay(delay: Duration) -> Duration {
    (delay * 2).min(MAX_REBIND_DELAY)
}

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
    /// A Cast sender started to load this video directly, which replaces the
    /// queue.
    LoadedBySender {
        load: u64,
        video_id: String,
        current_time: f64,
    },
    /// Replaces the queue; empty clears it. What plays goes on, unless a `Next`
    /// waits for a video.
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
    /// Without a position, appends the video like `AddVideo`.
    InsertVideo {
        video_id: String,
        index: Option<usize>,
        insert_before: Option<String>,
    },
    RemoveVideo {
        video_id: Option<String>,
        index: Option<usize>,
        /// Nothing plays, so removing the selected video starts no other.
        idle: bool,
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
    /// Playback was stopped, but not through the Lounge. This ends a `Next`
    /// that waits for a video.
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoveOutcome {
    Unchanged,
    Updated,
    LoadCurrent,
    Emptied,
}

/// Replaces the queue with `new`, keeping `current_index` on the selected
/// video. A repeated video is found at its occurrence nearest the old position,
/// the later one of two equally near.
///
/// In a [`QueueState`], `current_index` is the playing video while `selected`,
/// else the position `Next` plays. The playing video may be missing from `new`:
/// it then plays on, nothing is selected, and the first remaining video that
/// followed it comes next. If none remains, the position is just after the last
/// remaining video that preceded it, or 0 if no old video remains.
pub(crate) fn replace_videos(
    video_ids: &mut Vec<String>,
    current_index: &mut usize,
    selected: &mut bool,
    new: &[String],
) {
    let old = std::mem::replace(video_ids, new.to_vec());
    let index = *current_index;
    let mut positions: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, id) in new.iter().enumerate() {
        positions.entry(id).or_default().push(i);
    }
    let relocate = |id: &String| {
        let positions = positions.get(id.as_str())?.iter().copied();
        positions.min_by_key(|i| (i.abs_diff(index), Reverse(*i)))
    };
    if *selected {
        if let Some(relocated) = old.get(index).and_then(relocate) {
            *current_index = relocated;
            return;
        }
    }
    let (preceding, following) = old.split_at(index.min(old.len()));
    let mut following = following.iter().skip(usize::from(*selected));
    *selected = false;
    *current_index = following
        .find_map(relocate)
        .or_else(|| {
            let last = preceding.iter().rev().find_map(relocate);
            last.map(|last| last + 1)
        })
        .unwrap_or(0);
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
    if pos < *current_index || (selected && pos == *current_index) {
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
    selected: &mut bool,
    video_id: Option<&str>,
    index: Option<usize>,
    idle: bool,
) -> RemoveOutcome {
    let Some(remove_idx) = find_video_index(video_ids, video_id, index) else {
        return RemoveOutcome::Unchanged;
    };
    video_ids.remove(remove_idx);
    if remove_idx < *current_index {
        *current_index -= 1;
        RemoveOutcome::Updated
    } else if !*selected {
        // What plays, if anything, is not in the queue.
        RemoveOutcome::Updated
    } else if video_ids.is_empty() {
        *current_index = 0;
        *selected = false;
        RemoveOutcome::Emptied
    } else if remove_idx == *current_index && idle {
        *selected = false;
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
    } else {
        let next = *current_index;
        *current_index = next - usize::from(from < next) + usize::from(to < next);
    }
    true
}

pub(crate) fn next_video_index(selected: bool, current_index: usize, len: usize) -> Option<usize> {
    let next = current_index + usize::from(selected);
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
    /// The Lounge volume last pushed to the remote. The next bind pushes
    /// the current level if it differs from this, which covers a failed push
    /// or a change while unbound.
    pushed_volume: Option<(u8, bool)>,
    /// True while the server has not accepted the latest
    /// `Outbound::HasPreviousNext`, so the next bind's opening batch resends it.
    pending_has_previous_next: bool,
    /// True when an `Outbound::HasPreviousNext` was dropped due to a full
    /// outbox after any currently queued batch, so confirming older batches
    /// must not clear [`Self::pending_has_previous_next`] and the next empty
    /// outbox re-queues it.
    dropped_has_previous_next: bool,
    /// Batches not yet confirmed by the server, oldest first. Posted one at a
    /// time, since their `ofs` values must arrive in order.
    outbox: VecDeque<PendingPost>,
    /// Failed attempts to send the oldest batch.
    post_failures: u32,
    /// Where the screen is persisted.
    screen_path: PathBuf,
    /// Number of commands sent to the player so far.
    commands_sent: u64,
    /// `CurrentMedia::cpn` of the last selection sent to the player.
    sent_cpn: String,
    /// True from the moment this app stops playback until the hub reports that it
    /// has no media or a Cast sender loads a video.
    stopping: bool,
    /// Whether the hub has media a sender can stop: its last report named a
    /// video, or a Cast LOAD was announced since.
    hub_has_media: bool,
}

/// The field of `nowPlaying` with the ids of the whole queue.
const QUEUE_LIST_FIELD: &str = "mdxExpandedReceiverVideoIdList";

/// One encoded batch waiting to reach the server.
struct PendingPost {
    url: Url,
    ofs: u64,
    count: usize,
    /// The messages' form fields.
    fields: String,
    /// Where `fields` lists the whole queue.
    queue_list: Option<Range<usize>>,
    has_previous_next: bool,
    volume: bool,
}

/// Network work that owns its inputs, so the Lounge loop keeps handling
/// commands and playback while it runs.
type Work<T> = Pin<Box<dyn Future<Output = Result<T, LoungeError>> + Send>>;

/// Polls `work` when there is any; `select!` guards the empty case.
async fn pending_work<T>(work: &mut Option<Work<T>>) -> Result<T, LoungeError> {
    match work {
        Some(work) => work.await,
        None => std::future::pending().await,
    }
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
    queue: QueueState,
    /// The video shown to the remote. It plays on after leaving the queue.
    video_id: Option<String>,
    /// Whether a `setPlaylist` or `setVideo` selected this track. `nowPlaying`
    /// then echoes its `ctt`, while the queue still has a credential for it.
    echoes_ctt: bool,
    /// The `playerParams` of that command.
    player_params: Option<String>,
    /// Client playback nonce, fresh per video like the TV client's.
    cpn: String,
    /// True once a non-stale `Playing` or `Paused` report has arrived for the
    /// currently selected track (ignoring the hub's synthetic pre-load
    /// `Buffering`); prevents a duplicate or trailing `Idle(Finished)` from
    /// double-advancing before the new track actually begins playing.
    reported_active: bool,
    /// Set while the selected video resolves. Until the hub is told to load
    /// it, every report is about the video it replaces, even one that names the
    /// new video: the same video may have been selected again.
    loading: Option<Loading>,
    state: Option<PlaybackState>,
    /// The position the remote was last told, and when.
    announced: Option<(f64, Instant)>,
}

/// What resolves the selected video.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Loading {
    /// The Cast LOAD with this number (see [`PlaybackEvent::Loaded`]).
    Cast(u64),
    /// The Lounge command with this number, as counted by
    /// [`PlaybackEvent::CommandsDone`].
    Command(u64),
}

impl CurrentMedia {
    /// Shows a video that the queue just selected.
    fn select(&mut self, video_id: String, start_time: f64) {
        self.video_id = Some(video_id);
        self.echoes_ctt = false;
        self.player_params = None;
        self.cpn = new_cpn();
        self.reported_active = false;
        self.loading = None;
        self.state = Some(PlaybackState {
            content_id: None,
            player_state: PlayerState::Buffering,
            current_time: start_time,
            duration: None,
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        });
    }

    fn has_previous(&self) -> bool {
        self.queue.current_index > 0
    }

    fn has_next(&self) -> bool {
        self.queue.next_index().is_some()
    }

    /// The `ctt` to echo in `nowPlaying`.
    fn ctt(&self) -> Option<&str> {
        let video_id = self.video_id.as_deref().filter(|_| self.echoes_ctt)?;
        self.queue.credential(video_id)
    }

    /// True when no video is shown to the remote, or the current one ended,
    /// failed or was stopped.
    fn is_idle(&self) -> bool {
        self.video_id.is_none()
            || self
                .state
                .as_ref()
                .is_some_and(|state| state.player_state == PlayerState::Idle)
    }
}

fn new_cpn() -> String {
    use base64::Engine as _;
    let bytes = uuid::Uuid::new_v4().into_bytes();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes[..12])
}

/// Returns `id` only when it matches the 11-character YouTube video-id format
/// (`[A-Za-z0-9_-]{11}`); otherwise returns `"<redacted>"`. Every log of an id
/// from `LOAD` or the Lounge must go through it: such an id can be any string,
/// including a URL with a token or control characters.
pub(crate) fn sanitize_content_id_for_log(id: &str) -> &str {
    if crate::resolver::valid_video_id(id) {
        id
    } else {
        "<redacted>"
    }
}

fn sanitize_content_ids_for_log(ids: &[String]) -> String {
    let ids: Vec<&str> = ids
        .iter()
        .map(|id| sanitize_content_id_for_log(id))
        .collect();
    ids.join(",")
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
    #[error("YouTube Lounge response was incomplete or malformed: {0}")]
    Framing(&'static str),
}

impl From<BodyError> for LoungeError {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::TooLarge(_) => Self::Framing("the response is too large"),
            BodyError::Read(error) => Self::Http(error),
        }
    }
}

impl LoungeError {
    /// The Lounge server refused the request, or left what was asked for out of
    /// its reply. Repeating the request would not help, unlike after a transient
    /// failure, which includes timeouts, rate limiting, unreadable replies and
    /// local errors.
    fn is_rejection(&self) -> bool {
        match self {
            Self::Http(error) => error.status().is_some_and(|status| {
                status.is_client_error()
                    && status != StatusCode::REQUEST_TIMEOUT
                    && status != StatusCode::TOO_MANY_REQUESTS
            }),
            Self::Protocol(_) => true,
            Self::Json(_) | Self::Io(_) | Self::Framing(_) => false,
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
        let stored_token = match load_screen(&screen_path).await {
            Some(screen) => match lounge_token(&http, &base, &screen.screen_id).await {
                Ok(token) => Some((screen, token)),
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
            None => pair_screen(&http, &base, &screen_path).await?,
        };
        let lounge_token = token.lounge_token;
        let bind_url = build_bind_url(&base, &screen, &lounge_token, receiver)?;
        let headers = lounge_headers(receiver, app_id);
        let (bound, pending_incoming) = initial_bind(&http, &headers, &bind_url).await?;

        Ok(Self {
            http,
            headers,
            base,
            bind_url,
            bound,
            screen_id: screen.screen_id,
            device_id: screen.device_id,
            lounge_token,
            refresh_interval_ms: token.refresh_interval_ms,
            token_refresh_at: token_refresh_at(token.refresh_interval_ms),
            discovery_device_id: receiver.cloud_device_id.clone(),
            current: CurrentMedia::default(),
            pending_incoming,
            volume: None,
            pushed_volume: None,
            pending_has_previous_next: false,
            dropped_has_previous_next: false,
            outbox: VecDeque::new(),
            post_failures: 0,
            screen_path,
            commands_sent: 0,
            sent_cpn: String::new(),
            stopping: false,
            hub_has_media: false,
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

            if self
                .rebind(&command_tx, &mut playback_rx, &identity_tx, &mut cancel)
                .await
                .is_break()
            {
                return;
            }
        }
    }

    /// Retries until a new bind succeeds, with a growing pause (see
    /// [`next_rebind_delay`]). Renews the lounge token when it is due or the
    /// server refused the last bind. Like [`Self::establish`], pairs
    /// a new screen if the server refuses this one a token. Breaks once the
    /// session ends.
    async fn rebind(
        &mut self,
        command_tx: &mpsc::Sender<LoungeCommand>,
        playback_rx: &mut PlaybackReceiver,
        identity_tx: &watch::Sender<Option<LoungeIdentity>>,
        cancel: &mut watch::Receiver<bool>,
    ) -> ControlFlow<()> {
        let mut refused = false;
        let mut delay = REBIND_DELAY;
        loop {
            let pause = tokio::time::sleep(delay);
            self.while_unbound(pause, command_tx, playback_rx, cancel)
                .await?;
            delay = next_rebind_delay(delay);
            if refused || tokio::time::Instant::now() >= self.token_refresh_at {
                let token = self.next_token();
                let mut token = self
                    .while_unbound(token, command_tx, playback_rx, cancel)
                    .await?;
                if token.as_ref().is_err_and(LoungeError::is_rejection) {
                    tracing::warn!("YouTube screen rejected; pairing a new one");
                    let (http, base) = (self.http.clone(), self.base.clone());
                    let path = self.screen_path.clone();
                    let pair = async move { pair_screen(&http, &base, &path).await };
                    token = self
                        .while_unbound(pair, command_tx, playback_rx, cancel)
                        .await?
                        .map(|(screen, token)| {
                            self.adopt_screen(screen);
                            token
                        });
                }
                self.apply_token(token, identity_tx);
            }
            let bind = {
                let (http, headers) = (self.http.clone(), self.headers.clone());
                let bind_url = self.bind_url.clone();
                async move { initial_bind(&http, &headers, &bind_url).await }
            };
            match self
                .while_unbound(bind, command_tx, playback_rx, cancel)
                .await?
            {
                Ok((bound, pending)) => {
                    self.bound = bound;
                    self.pending_incoming = pending;
                    return ControlFlow::Continue(());
                }
                Err(error) => {
                    tracing::warn!(%error, "YouTube Lounge rebind failed");
                    refused = error.is_rejection();
                }
            }
        }
    }

    /// Waits for `work` while still following playback, so finished tracks
    /// advance without the Lounge. Breaks once the session ends.
    async fn while_unbound<T>(
        &mut self,
        work: impl Future<Output = T>,
        command_tx: &mpsc::Sender<LoungeCommand>,
        playback_rx: &mut PlaybackReceiver,
        cancel: &mut watch::Receiver<bool>,
    ) -> ControlFlow<(), T> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                output = &mut work => return ControlFlow::Continue(output),
                () = cancelled(cancel) => return ControlFlow::Break(()),
                event = playback_rx.recv() => {
                    let Some(event) = event else { return ControlFlow::Break(()); };
                    self.process_event(event, command_tx).await?;
                    // The next bind's opening batch reports the current state.
                    self.abandon_outbox();
                }
            }
        }
    }

    /// Serves one bind until it fails (`Err`) or the session ends (`Ok`).
    async fn run_bound(
        &mut self,
        command_tx: &mpsc::Sender<LoungeCommand>,
        playback_rx: &mut PlaybackReceiver,
        volume_rx: &mut watch::Receiver<Option<VolumeState>>,
        identity_tx: &watch::Sender<Option<LoungeIdentity>>,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), LoungeError> {
        let result = self
            .serve_bound(command_tx, playback_rx, volume_rx, identity_tx, cancel)
            .await;
        self.abandon_outbox();
        result
    }

    async fn serve_bound(
        &mut self,
        command_tx: &mpsc::Sender<LoungeCommand>,
        playback_rx: &mut PlaybackReceiver,
        volume_rx: &mut watch::Receiver<Option<VolumeState>>,
        identity_tx: &watch::Sender<Option<LoungeIdentity>>,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), LoungeError> {
        // Same opening batch as the Shield, plus `HasPreviousNext` if the server
        // has not accepted the latest one, and the volume if it differs from
        // `pushed_volume`.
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
        self.enqueue(&opening);

        // The server delivers loungeStatus/getNowPlaying/getDiscoveryDeviceId inside the
        // bind response and never resends them, so drain those before the poll loop.
        for incoming in std::mem::take(&mut self.pending_incoming) {
            if self.dispatch(incoming, command_tx).await.is_break() {
                return Ok(());
            }
        }

        // No arm waits for the network: a slow post or token request must not
        // delay remote commands. The long-poll opens once the server has the
        // opening batch and stays open across the other arms, since dropping it
        // on every push would reconnect.
        let mut poll: Option<Work<IncomingBatch>> = None;
        let mut post: Option<Work<()>> = None;
        let mut poll_failures = 0;
        let mut token: Option<Work<LoungeTokenScreen>> = None;
        loop {
            if post.is_none() {
                post = self.next_post();
            }
            tokio::select! {
                result = pending_work(&mut post), if post.is_some() => {
                    post = None;
                    if let Err(error) = result {
                        self.post_failures += 1;
                        // Only this bind can deliver the commands sent to it, so
                        // a transient failure does not give it up at once. But
                        // none arrive until the opening batch is through, so a
                        // server that stalls on that one is not waited for again.
                        let stalled = matches!(&error, LoungeError::Http(error) if error.is_timeout());
                        if error.is_rejection()
                            || self.post_failures >= MAX_ATTEMPTS
                            || (stalled && poll.is_none())
                        {
                            return Err(error);
                        }
                        tracing::debug!(%error, "YouTube Lounge post failed; retrying");
                        continue;
                    }
                    self.confirm_post();
                    if self.outbox.is_empty() && self.dropped_has_previous_next {
                        self.enqueue(&[Outbound::HasPreviousNext]);
                    }
                    if poll.is_none() {
                        poll = Some(self.next_poll(poll_failures));
                    }
                }
                result = pending_work(&mut token), if token.is_some() => {
                    token = None;
                    // `rebind` asks again, and pairs a new screen if the server
                    // still refuses this one.
                    if result.as_ref().is_err_and(LoungeError::is_rejection) {
                        return result.map(|_| ());
                    }
                    self.apply_token(result, identity_tx);
                }
                () = tokio::time::sleep_until(self.token_refresh_at), if token.is_none() => {
                    token = Some(self.next_token());
                }
                () = cancelled(cancel) => return Ok(()),
                event = playback_rx.recv() => {
                    let Some(event) = event else { return Ok(()); };
                    if self.process_event(event, command_tx).await.is_break() {
                        return Ok(());
                    }
                }
                // Waits for earlier posts, so a volume drag sends only the
                // latest level instead of queueing every step.
                result = volume_rx.changed(), if self.outbox.is_empty() => {
                    if result.is_err() {
                        return Ok(());
                    }
                    let outbound = self.handle_volume(*volume_rx.borrow_and_update());
                    self.enqueue(&outbound);
                }
                result = pending_work(&mut poll), if poll.is_some() => {
                    let mut empty = false;
                    match result {
                        Ok(batch) => {
                            poll_failures = 0;
                            empty = batch.messages.is_empty();
                            self.bound.aid = self.bound.aid.max(batch.aid);
                            for incoming in batch.messages {
                                if self.dispatch(incoming, command_tx).await.is_break() {
                                    return Ok(());
                                }
                            }
                        }
                        Err(LoungeError::Http(error)) if error.is_timeout() => poll_failures = 0,
                        // Only this bind can still deliver the commands sent
                        // to it, so a transient failure polls it again.
                        Err(error) => {
                            poll_failures += 1;
                            if error.is_rejection() || poll_failures >= MAX_ATTEMPTS {
                                return Err(error);
                            }
                            tracing::debug!(%error, "YouTube Lounge poll failed; retrying");
                        }
                    }
                    // Even a quiet poll ends with a `noop`, so an empty reply
                    // was not held open: do not ask again at once.
                    poll = Some(self.next_poll(poll_failures.max(u32::from(empty))));
                }
            }
        }
    }

    /// Returns the next long-poll for remote commands. It owns its inputs, so it
    /// stays open while `serve_bound` handles other events. Posts change only
    /// `rid`/`ofs`, which the poll does not send. It first waits `delays` times
    /// [`RETRY_DELAY`].
    fn next_poll(&self, delays: u32) -> Work<IncomingBatch> {
        let (http, headers) = (self.http.clone(), self.headers.clone());
        let (bind_url, bound) = (self.bind_url.clone(), self.bound.clone());
        Box::pin(async move {
            tokio::time::sleep(RETRY_DELAY * delays).await;
            poll_commands(&http, &headers, &bind_url, &bound).await
        })
    }

    /// Returns the work that sends the oldest queued batch, if any. The batch
    /// stays in the outbox until [`Self::confirm_post`]. A retry repeats its
    /// `RID` and `ofs`, so the server can tell it from a new batch.
    fn next_post(&self) -> Option<Work<()>> {
        let post = self.outbox.front()?;
        let (http, headers) = (self.http.clone(), self.headers.clone());
        let (url, body) = (post.url.clone(), post.body());
        let delay = RETRY_DELAY * self.post_failures;
        Some(Box::pin(async move {
            tokio::time::sleep(delay).await;
            send_post(&http, headers, url, body).await
        }))
    }

    fn next_token(&self) -> Work<LoungeTokenScreen> {
        let (http, base) = (self.http.clone(), self.base.clone());
        let screen_id = self.screen_id.clone();
        Box::pin(async move { lounge_token(&http, &base, &screen_id).await })
    }

    /// Applies a lounge token renewed before it expires, as the TV receiver
    /// does, so a long-lived session stays joinable and can still rebind. The
    /// open long-poll and the batches already queued keep the old token; every
    /// later batch, poll and (re)bind sends the new one.
    fn apply_token(
        &mut self,
        token: Result<LoungeTokenScreen, LoungeError>,
        identity_tx: &watch::Sender<Option<LoungeIdentity>>,
    ) {
        match token {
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

    /// Switches to a newly paired screen, from the next bind on.
    fn adopt_screen(&mut self, screen: StoredScreen) {
        for (key, value) in screen_params(&screen) {
            set_query_param(&mut self.bind_url, key, value);
        }
        self.screen_id = screen.screen_id;
        self.device_id = screen.device_id;
    }

    async fn dispatch(
        &mut self,
        incoming: Incoming,
        command_tx: &mpsc::Sender<LoungeCommand>,
    ) -> ControlFlow<()> {
        tracing::debug!(incoming = %incoming.summary(), "YouTube Lounge message received");
        let incoming = match incoming {
            Incoming::RemoveVideo { video_id, index } => {
                Incoming::Command(LoungeCommand::RemoveVideo {
                    video_id,
                    index,
                    idle: self.current.is_idle(),
                })
            }
            incoming => incoming,
        };
        let outbound = self.handle_internal(&incoming);
        self.enqueue(&outbound);
        match incoming {
            Incoming::Command(command) => self.send_command(command, command_tx).await,
            _ => ControlFlow::Continue(()),
        }
    }

    /// Passes `command`, already applied to `current`, on to the player.
    async fn send_command(
        &mut self,
        command: LoungeCommand,
        command_tx: &mpsc::Sender<LoungeCommand>,
    ) -> ControlFlow<()> {
        self.commands_sent += 1;
        if self.current.video_id.is_some() && self.current.cpn != self.sent_cpn {
            self.sent_cpn.clone_from(&self.current.cpn);
            self.current.loading = Some(Loading::Command(self.commands_sent));
        }
        match command_tx.send(command).await {
            Ok(()) => ControlFlow::Continue(()),
            Err(_) => ControlFlow::Break(()),
        }
    }

    fn handle_internal(&mut self, incoming: &Incoming) -> Vec<Outbound> {
        match incoming {
            Incoming::Command(command) => self.apply_command(command),
            Incoming::GetNowPlaying => vec![Outbound::NowPlaying, Outbound::NowPlayingShorts],
            Incoming::GetPlaybackSpeed => vec![Outbound::PlaybackSpeed],
            Incoming::GetVolume => vec![Outbound::Volume(self.volume)],
            Incoming::GetPartyGamesMode => vec![Outbound::PartyGamesMode],
            Incoming::GetDiscoveryDeviceId => vec![Outbound::DiscoveryDeviceId],
            // The Shield answers a remote joining with its queue state and
            // castMatchResolved, which ties the Lounge to the Cast session.
            Incoming::RemoteConnected => {
                vec![Outbound::HasPreviousNext, Outbound::CastMatchResolved]
            }
            // `dispatch` has turned `RemoveVideo` into a command.
            Incoming::RemoveVideo { .. } | Incoming::Ignored => Vec::new(),
        }
    }

    /// Applies a command to the queue and the video shown, and returns what to
    /// tell the remote.
    fn apply_command(&mut self, command: &LoungeCommand) -> Vec<Outbound> {
        match self.current.queue.advance(command) {
            QueueAction::None => Vec::new(),
            QueueAction::Edited => vec![Outbound::HasPreviousNext],
            QueueAction::Load {
                video_id,
                start_time,
                ..
            } => {
                self.current.select(video_id, start_time);
                match command {
                    LoungeCommand::SetPlaylist { player_params, .. }
                    | LoungeCommand::SetVideo { player_params, .. } => {
                        self.current.echoes_ctt = true;
                        self.current.player_params.clone_from(player_params);
                    }
                    // The report of an earlier stop may have been dropped.
                    LoungeCommand::LoadedBySender { .. } => self.stopping = false,
                    _ => {}
                }
                vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
            }
            QueueAction::Stop => {
                // What arrives before the hub reports the stop, such as
                // `removeVideo`, must not start another video.
                self.stopping = true;
                if *command != LoungeCommand::Stop {
                    self.current = CurrentMedia::default();
                    vec![Outbound::HasPreviousNext, Outbound::NowPlaying]
                } else if self.current.video_id.take().is_some() {
                    vec![Outbound::NowPlaying]
                } else {
                    Vec::new()
                }
            }
        }
    }

    /// Like the TV receiver, push `onVolumeChanged` when the output volume
    /// changes, so the remote's volume control tracks the real level. Returns
    /// a push only when the whole percentage or the mute flag differs from
    /// [`Self::pushed_volume`], and updates that field;
    /// [`Self::abandon_outbox`] clears it if the post fails.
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

    async fn process_event(
        &mut self,
        event: PlaybackEvent,
        command_tx: &mpsc::Sender<LoungeCommand>,
    ) -> ControlFlow<()> {
        match event {
            PlaybackEvent::Report(state) => {
                // After a Cast LOAD failed, the hub first reports the end of the
                // video which that LOAD had interrupted.
                if state.idle_reason == Some(IdleReason::Cancelled)
                    && state.content_id.is_some()
                    && state.content_id != self.current.video_id
                    && self.current.loading.is_none()
                {
                    return ControlFlow::Continue(());
                }
                if let Some(command) = self.command_for_stop(&state) {
                    self.dispatch(Incoming::Command(command), command_tx)
                        .await?;
                }
                self.process_playback(state, command_tx).await
            }
            PlaybackEvent::Loaded {
                load,
                video_id,
                start_time,
            } => {
                let command = LoungeCommand::LoadedBySender {
                    load,
                    video_id,
                    current_time: start_time,
                };
                let flow = self.dispatch(Incoming::Command(command), command_tx).await;
                self.current.loading = Some(Loading::Cast(load));
                // The hub reports nothing yet, but already accepts a STOP.
                self.hub_has_media = true;
                flow
            }
            // A later selection, perhaps of the same video, is unaffected.
            PlaybackEvent::LoadEnded { load, failure } => {
                if self.current.loading == Some(Loading::Cast(load)) {
                    self.finish_loading(failure);
                }
                ControlFlow::Continue(())
            }
            PlaybackEvent::CommandsDone { count, failed } => {
                // The hub drops a stop that is older than a Cast LOAD.
                self.stopping |= failed && !matches!(self.current.loading, Some(Loading::Cast(_)));
                if matches!(self.current.loading, Some(Loading::Command(sent)) if sent <= count) {
                    self.finish_loading(failed.then_some(IdleReason::Error));
                }
                ControlFlow::Continue(())
            }
        }
    }

    /// Ends the loading of the selected video. Without a `failure`, later
    /// reports are about it. Otherwise withdraws it here, because the hub's
    /// report of the failure reaches this without its video.
    fn finish_loading(&mut self, failure: Option<IdleReason>) {
        self.current.loading = None;
        if failure.is_none() {
            return;
        }
        let failed = PlaybackState {
            content_id: self.current.video_id.clone(),
            player_state: PlayerState::Idle,
            current_time: 0.0,
            duration: None,
            idle_reason: failure,
            playback_rate: 1.0,
            media_dropped: false,
        };
        if let PlaybackAction::Post(outbound) = self.handle_playback(failed) {
            self.enqueue(&outbound);
        }
    }

    /// The command for the player if `state` reports that something other than
    /// this app stopped playback. The session clears `content_id` when a sender
    /// or this app stops playback, and the player confirms with another report
    /// lacking `content_id`. A stop at the player itself names the video.
    fn command_for_stop(&mut self, state: &PlaybackState) -> Option<LoungeCommand> {
        let hub_stop = state.content_id.is_none();
        let had_media = std::mem::replace(&mut self.hub_has_media, !hub_stop);
        let own = self.stopping;
        // Also if a LOAD failed: the hub dropped a stop that was older than it.
        self.stopping &= !hub_stop;
        if state.idle_reason != Some(IdleReason::Cancelled) {
            return None;
        }
        if own || !had_media {
            return None;
        }
        match self.current.loading {
            // The hub does not know of the video the remote selected, so it has
            // to be stopped here.
            Some(Loading::Command(_)) if hub_stop => Some(LoungeCommand::Stop),
            // About the video that is being replaced.
            Some(_) if !hub_stop => None,
            _ => (self.current.queue.next_pending).then_some(LoungeCommand::Stopped),
        }
    }

    async fn process_playback(
        &mut self,
        state: PlaybackState,
        command_tx: &mpsc::Sender<LoungeCommand>,
    ) -> ControlFlow<()> {
        match self.handle_playback(state) {
            PlaybackAction::Post(outbound) => self.enqueue(&outbound),
            PlaybackAction::Advance { finished } => {
                // `onStateChange(0)` carries the finished track's `cpn`, so
                // encode it before selecting the next track.
                self.enqueue(&[Outbound::State(finished)]);
                let next = Incoming::Command(LoungeCommand::Next);
                return self.dispatch(next, command_tx).await;
            }
        }
        ControlFlow::Continue(())
    }

    fn handle_playback(&mut self, state: PlaybackState) -> PlaybackAction {
        if self.current.loading.is_some() {
            return PlaybackAction::Post(Vec::new());
        }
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
        // Playback can go on after an error, so show the video again. `Paused`
        // does not prove that: the browser player reports it after a failed load.
        let resumed = self.current.video_id.is_none()
            && self.current.queue.selected
            && !self.stopping
            && state.player_state == PlayerState::Playing
            && state.content_id.is_some()
            && state.content_id.as_ref()
                == (self.current.queue.video_ids).get(self.current.queue.current_index);
        if resumed {
            self.current.video_id.clone_from(&state.content_id);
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
        if finished_transition && self.current.video_id.is_some() && self.current.has_next() {
            return PlaybackAction::Advance { finished: state };
        }
        // A position jump (e.g. a seek the player reports late) is announced
        // too, or the remote keeps extrapolating from the stale position. The
        // hub also repeats the last position, e.g. after a volume change.
        let repeated = previous.as_ref().is_some_and(|previous| {
            previous.player_state == state.player_state
                && previous.current_time == state.current_time
        });
        let moved = self.current.announced.filter(|_| !repeated);
        let drifted = moved.is_some_and(|(position, at)| {
            let played = if state.player_state == PlayerState::Playing {
                at.elapsed().as_secs_f64()
            } else {
                0.0
            };
            (state.current_time - position - played).abs() > POSITION_DRIFT_SECS
        });
        let changed = drifted
            || previous.as_ref().is_none_or(|previous| {
                previous.player_state != state.player_state
                    || previous.idle_reason != state.idle_reason
            });
        let duration_learned = state.duration.is_some()
            && previous
                .as_ref()
                .is_none_or(|previous| previous.duration.is_none());
        let mut outbound = Vec::new();
        if changed {
            outbound.push(Outbound::State(state));
        }
        if (abandoned && self.current.video_id.take().is_some()) || duration_learned || resumed {
            outbound.push(Outbound::NowPlaying);
        }
        PlaybackAction::Post(outbound)
    }

    /// Encodes `batch` against the current state and queues it for
    /// [`Self::next_post`]. Ignores an empty batch.
    fn enqueue(&mut self, batch: &[Outbound]) {
        if batch.is_empty() {
            return;
        }
        tracing::debug!(
            batch = %batch
                .iter()
                .map(|outbound| outbound.summary(&self.current))
                .collect::<Vec<_>>()
                .join("; "),
            "YouTube Lounge batch queued"
        );
        // The oldest batch may be on its way already; one behind it takes more
        // messages up to MAX_OUTBOX_MESSAGES / MAX_OUTBOX_BYTES.
        if self.outbox.len() < 2 {
            self.bound.rid += 1;
            let mut url = self.bind_url.clone();
            append_bound_query(&mut url, &self.bound, &self.bound.rid.to_string());
            url.query_pairs_mut()
                .append_pair("zx", &uuid::Uuid::new_v4().simple().to_string());
            self.outbox.push_back(PendingPost {
                url,
                ofs: self.bound.ofs,
                count: 0,
                fields: String::new(),
                queue_list: None,
                has_previous_next: false,
                volume: false,
            });
        }
        let post = self.outbox.back_mut().expect("the outbox holds a batch");
        let mut dropped = 0usize;
        for outbound in batch {
            if post.count >= MAX_OUTBOX_MESSAGES || post.fields.len() >= MAX_OUTBOX_BYTES {
                match outbound {
                    Outbound::Volume(_) => self.pushed_volume = None,
                    Outbound::HasPreviousNext => {
                        self.pending_has_previous_next = true;
                        self.dropped_has_previous_next = true;
                    }
                    _ => {}
                }
                dropped += 1;
                continue;
            }
            post.push(
                outbound,
                &self.current,
                &self.discovery_device_id,
                &self.device_id,
            );
            if matches!(outbound, Outbound::HasPreviousNext) {
                self.dropped_has_previous_next = false;
            }
            self.bound.ofs += 1;
            self.pending_has_previous_next |= post.has_previous_next;
            let told = match outbound {
                Outbound::State(state) => Some(state),
                Outbound::NowPlaying if self.current.video_id.is_some() => {
                    self.current.state.as_ref()
                }
                _ => None,
            };
            if let Some(state) = told {
                self.current.announced = Some((state.current_time, Instant::now()));
            }
        }
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "YouTube Lounge outbox full; dropping excess outbound messages"
            );
        }
    }

    /// Records that the server accepted the oldest queued batch.
    fn confirm_post(&mut self) {
        self.post_failures = 0;
        if let Some(post) = self.outbox.pop_front() {
            if post.has_previous_next {
                self.pending_has_previous_next = self.dropped_has_previous_next
                    || self.outbox.iter().any(|post| post.has_previous_next);
            }
        }
    }

    /// Drops the batches the server never confirmed. The next bind's opening
    /// batch restores now-playing, previous/next and volume; one-off replies
    /// such as `castMatchResolved` are lost.
    fn abandon_outbox(&mut self) {
        if self.outbox.iter().any(|post| post.volume) {
            self.pushed_volume = None;
        }
        self.post_failures = 0;
        self.outbox.clear();
    }
}

impl PendingPost {
    fn push(
        &mut self,
        outbound: &Outbound,
        current: &CurrentMedia,
        discovery_id: &str,
        lounge_device_id: &str,
    ) {
        // Only the newest `nowPlaying` lists the queue, so a batch that waits
        // does not grow by a whole queue per message.
        if matches!(outbound, Outbound::NowPlaying) {
            if let Some(superseded) = self.queue_list.take() {
                self.fields.replace_range(superseded, "");
            }
        }
        let start = self.fields.len();
        let mut form = url::form_urlencoded::Serializer::new(std::mem::take(&mut self.fields));
        outbound.append(
            &mut form,
            &format!("req{}_", self.count),
            current,
            discovery_id,
            lounge_device_id,
        );
        self.fields = form.finish();
        // The list is the last field of its message.
        let list = format!("&req{}_{QUEUE_LIST_FIELD}=", self.count);
        if let Some(at) = self.fields[start..].find(&list) {
            self.queue_list = Some(start + at..self.fields.len());
        }
        self.count += 1;
        self.has_previous_next |= matches!(outbound, Outbound::HasPreviousNext);
        self.volume |= matches!(outbound, Outbound::Volume(_));
    }

    /// The BrowserChannel POST body (`count`, `ofs`, `reqN_*`).
    fn body(&self) -> String {
        format!("count={}&ofs={}&{}", self.count, self.ofs, self.fields)
    }
}

async fn send_post(
    http: &reqwest::Client,
    headers: HeaderMap,
    url: Url,
    body: String,
) -> Result<(), LoungeError> {
    let request = http
        .post(url)
        .headers(headers)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body);
    fetch(request).await?;
    Ok(())
}

/// Sends a request and reads the body of a successful response.
async fn fetch(request: reqwest::RequestBuilder) -> Result<Vec<u8>, LoungeError> {
    let response = request.send().await?.error_for_status()?;
    Ok(try_read_body_bounded(response, MAX_BODY_LENGTH).await?)
}

enum PlaybackAction {
    Post(Vec<Outbound>),
    Advance { finished: PlaybackState },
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
        form.append_pair(&key("_sc"), self.name());
        match self {
            // vibecast plays only what the remote queues; it never autoplays related videos.
            Self::AutoplayMode => {
                form.append_pair(&key("autoplayMode"), "UNSUPPORTED");
            }
            Self::NowPlaying => {
                let Some(video_id) = &current.video_id else {
                    return;
                };
                form.append_pair(&key("videoId"), video_id);
                if let Some(state) = &current.state {
                    append_state_fields(form, prefix, state, &current.cpn);
                }
                for (name, value) in [
                    ("listId", current.queue.list_id.as_deref()),
                    ("ctt", current.ctt()),
                    ("playerParams", current.player_params.as_deref()),
                ] {
                    if let Some(value) = value {
                        form.append_pair(&key(name), value);
                    }
                }
                if current.queue.selected {
                    let index = current.queue.current_index.to_string();
                    form.append_pair(&key("currentIndex"), &index);
                }
                let video_ids = &current.queue.video_ids;
                let in_list = current
                    .queue
                    .list_id
                    .as_deref()
                    .is_some_and(|id| !id.is_empty());
                if video_ids.len() > 1 || (in_list && !video_ids.is_empty()) {
                    form.append_pair(&key(QUEUE_LIST_FIELD), &video_ids.join(","));
                }
            }
            Self::State(state) => append_state_fields(form, prefix, state, &current.cpn),
            Self::HasPreviousNext => {
                form.append_pair(&key("hasPrevious"), bool_str(current.has_previous()))
                    .append_pair(&key("hasNext"), bool_str(current.has_next()));
            }
            Self::NowPlayingShorts | Self::CastMatchResolved => {}
            Self::PlaybackSpeed => {
                form.append_pair(&key("playbackSpeed"), "1").append_pair(
                    &key("playbackSpeedInfo"),
                    r#"{"playbackSpeed":1,"isContentSupportVSP":false}"#,
                );
            }
            Self::Volume(volume) => {
                let (level, muted) = lounge_volume_fields(*volume);
                form.append_pair(&key("volume"), &level.to_string())
                    .append_pair(&key("muted"), bool_str(muted));
            }
            Self::PartyGamesMode => {
                form.append_pair(&key("isActive"), "false");
            }
            Self::DiscoveryDeviceId => {
                form.append_pair(&key("discoveryDeviceId"), discovery_id)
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

/// How far the media is loaded, as told to the remote. Players do not report
/// it, so once the duration is known all of it counts as loaded; the playhead
/// would tell the remote that nothing is buffered.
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
    let playability = match state.idle_reason {
        Some(IdleReason::Error) => "ERROR",
        _ => "OK",
    };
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
        .append_pair(&format!("{prefix}playabilityStatus"), playability);
}

async fn initial_bind(
    http: &reqwest::Client,
    headers: &HeaderMap,
    bind_url: &Url,
) -> Result<(BoundSession, Vec<Incoming>), LoungeError> {
    let mut url = bind_url.clone();
    url.query_pairs_mut()
        .append_pair("RID", &FIRST_RID.to_string())
        .append_pair("CVER", "1")
        .append_pair("TYPE", "xmlhttp")
        .append_pair("zx", &uuid::Uuid::new_v4().simple().to_string());
    let request = http
        .post(url)
        .headers(headers.clone())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("count=0");
    parse_initial_bind(&fetch(request).await?)
}

fn parse_initial_bind(bytes: &[u8]) -> Result<(BoundSession, Vec<Incoming>), LoungeError> {
    let (aid, decoded) = decode_messages(bytes)?;
    let mut sid = None;
    let mut gsession_id = None;
    let mut messages = Vec::new();
    for message in decoded {
        let value = || message.get(1).and_then(Value::as_str).map(str::to_string);
        match message.first().and_then(Value::as_str) {
            Some("c") => sid = value(),
            Some("S") => gsession_id = value(),
            // The server embeds initial control messages (loungeStatus, getNowPlaying,
            // getDiscoveryDeviceId) in the bind response and never resends them.
            _ => messages.push(parse_message(&message)),
        }
    }
    let bound = BoundSession {
        sid: sid.ok_or(LoungeError::Protocol("initial bind omitted SID"))?,
        gsession_id: gsession_id.ok_or(LoungeError::Protocol("initial bind omitted gsessionid"))?,
        aid,
        rid: FIRST_RID,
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
    let request = http
        .get(url)
        .headers(headers.clone())
        .timeout(Duration::from_secs(60));
    parse_incoming(&fetch(request).await?)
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
    /// Becomes a [`LoungeCommand::RemoveVideo`] when it is dispatched.
    RemoveVideo {
        video_id: Option<String>,
        index: Option<usize>,
    },
    GetNowPlaying,
    GetPlaybackSpeed,
    GetVolume,
    GetPartyGamesMode,
    GetDiscoveryDeviceId,
    RemoteConnected,
    Ignored,
}

impl Incoming {
    /// Describes the message for debug logs. Omits `setPlaylist`/`setVideo`
    /// `ctt` (a credential transfer token) and `playerParams`, and redacts
    /// anything that is not a video id.
    fn summary(&self) -> String {
        match self {
            Self::Command(LoungeCommand::SetPlaylist {
                video_ids,
                current_index,
                current_time,
                ..
            }) => format!(
                "setPlaylist videoIds={} currentIndex={current_index} currentTime={current_time}",
                sanitize_content_ids_for_log(video_ids)
            ),
            Self::Command(LoungeCommand::UpdatePlaylist { video_ids, .. }) => {
                format!(
                    "updatePlaylist videoIds={}",
                    sanitize_content_ids_for_log(video_ids)
                )
            }
            Self::Command(LoungeCommand::SetVideo {
                video_id,
                current_time,
                ..
            }) => format!(
                "setVideo videoId={} currentTime={current_time}",
                sanitize_content_id_for_log(video_id)
            ),
            Self::Command(LoungeCommand::LoadedBySender {
                video_id,
                current_time,
                ..
            }) => format!(
                "loadedBySender videoId={} currentTime={current_time}",
                sanitize_content_id_for_log(video_id)
            ),
            Self::Command(LoungeCommand::AddVideo { video_id }) => {
                format!("addVideo videoId={}", sanitize_content_id_for_log(video_id))
            }
            Self::Command(LoungeCommand::InsertVideo {
                video_id,
                index,
                insert_before,
            }) => format!(
                "insertVideo videoId={} index={index:?} insertBefore={:?}",
                sanitize_content_id_for_log(video_id),
                insert_before.as_deref().map(sanitize_content_id_for_log)
            ),
            Self::RemoveVideo { video_id, index }
            | Self::Command(LoungeCommand::RemoveVideo {
                video_id, index, ..
            }) => format!(
                "removeVideo videoId={:?} index={index:?}",
                video_id.as_deref().map(sanitize_content_id_for_log)
            ),
            Self::Command(LoungeCommand::MoveVideo {
                video_id,
                index,
                new_index,
            }) => format!(
                "moveVideo videoId={:?} index={index:?} newIndex={new_index}",
                video_id.as_deref().map(sanitize_content_id_for_log)
            ),
            Self::Command(
                command @ (LoungeCommand::ClearPlaylist
                | LoungeCommand::SetVolume { .. }
                | LoungeCommand::Play
                | LoungeCommand::Pause
                | LoungeCommand::Seek(_)
                | LoungeCommand::Next
                | LoungeCommand::Previous
                | LoungeCommand::Stop
                | LoungeCommand::Stopped),
            ) => format!("{command:?}"),
            Self::GetNowPlaying => "getNowPlaying".to_owned(),
            Self::GetPlaybackSpeed => "getPlaybackSpeed".to_owned(),
            Self::GetVolume => "getVolume".to_owned(),
            Self::GetPartyGamesMode => "getPartyGamesMode".to_owned(),
            Self::GetDiscoveryDeviceId => "getDiscoveryDeviceId".to_owned(),
            Self::RemoteConnected => "remoteConnected".to_owned(),
            Self::Ignored => "ignored".to_owned(),
        }
    }
}

fn parse_incoming(bytes: &[u8]) -> Result<IncomingBatch, LoungeError> {
    let (aid, messages) = decode_messages(bytes)?;
    Ok(IncomingBatch {
        aid,
        messages: messages
            .iter()
            .map(|message| parse_message(message))
            .collect(),
    })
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
        "removeVideo" => return parse_remove_video(params).unwrap_or(Incoming::Ignored),
        "moveVideo" => parse_move_video(params),
        "clearPlaylist" => Some(LoungeCommand::ClearPlaylist),
        "setVolume" => parse_set_volume(params),
        "play" => Some(LoungeCommand::Play),
        "pause" => Some(LoungeCommand::Pause),
        "next" => Some(LoungeCommand::Next),
        "previous" => Some(LoungeCommand::Previous),
        "stopVideo" => Some(LoungeCommand::Stop),
        // Matches the TV client: parseFloat(currentTime || newTime), or 0 if that
        // is NaN or negative.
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
        "getDiscoveryDeviceId" => Incoming::GetDiscoveryDeviceId,
        "remoteConnected" => Incoming::RemoteConnected,
        _ => {
            tracing::debug!(message = ?name, "ignored YouTube Lounge message");
            Incoming::Ignored
        }
    }
}

/// Whether the video starts playing: the remote can select it paused.
fn parse_autoplay(params: &Value) -> bool {
    !params
        .get("playbackState")
        .and_then(Value::as_str)
        .is_some_and(|state| state.eq_ignore_ascii_case("PAUSED"))
}

/// The position that a video starts at, or 0.
fn parse_start_time(params: &Value) -> f64 {
    params
        .get("currentTime")
        .and_then(value_as_position)
        .unwrap_or_default()
}

fn parse_set_playlist(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let event_video_id = params
        .get("eventDetails")
        .and_then(Value::as_str)
        .and_then(|json| serde_json::from_str::<Value>(json).ok())
        .and_then(|event| event.get("videoId")?.as_str().map(str::to_string));
    let primary = string_param(params, "videoId").or(event_video_id);
    let mut video_ids = parse_video_ids(params);
    if video_ids.is_empty() {
        video_ids.extend(primary.clone());
    }
    if video_ids.is_empty() {
        return None;
    }
    let current_index = params
        .get("currentIndex")
        .and_then(value_as_usize)
        .or_else(|| video_ids.iter().position(|id| Some(id) == primary.as_ref()))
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

/// A parameter that is not empty: the remote sends `""` for one it lacks.
fn string_param(params: &Value, key: &str) -> Option<String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn parse_update_playlist(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    // An empty list clears the queue; a missing one is malformed.
    params.get("videoIds").and_then(Value::as_str)?;
    Some(LoungeCommand::UpdatePlaylist {
        video_ids: parse_video_ids(params),
        list_id: string_param(params, "listId"),
    })
}

fn parse_set_video(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let video_id = string_param(params, "videoId")?;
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
    let video_id = string_param(params?, "videoId")?;
    Some(LoungeCommand::AddVideo { video_id })
}

fn parse_insert_video(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let video_id = string_param(params, "videoId")?;
    let index = params
        .get("currentIndex")
        .and_then(value_as_usize)
        .or_else(|| params.get("index").and_then(value_as_usize));
    let insert_before = string_param(params, "insertBefore");
    Some(LoungeCommand::InsertVideo {
        video_id,
        index,
        insert_before,
    })
}

fn parse_remove_video(params: Option<&Value>) -> Option<Incoming> {
    let params = params?;
    let video_id = string_param(params, "videoId");
    let index = params.get("index").and_then(value_as_usize);
    if video_id.is_none() && index.is_none() {
        return None;
    }
    Some(Incoming::RemoveVideo { video_id, index })
}

fn parse_move_video(params: Option<&Value>) -> Option<LoungeCommand> {
    let params = params?;
    let video_id = string_param(params, "videoId");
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
    let truthy =
        |value: &&Value| !matches!(value.as_str(), Some("")) && value.as_f64() != Some(0.0);
    params
        .and_then(|params| {
            let current = params.get("currentTime").filter(truthy);
            current
                .filter(|value| !value.is_null())
                .or_else(|| params.get("newTime"))
        })
        .and_then(value_as_position)
        .unwrap_or_default()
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

/// A position in a video, in seconds. "-0" counts as 0.
fn value_as_position(value: &Value) -> Option<f64> {
    value_as_f64(value)
        .filter(|position| position.is_finite() && *position >= 0.0)
        .map(f64::abs)
}

fn value_as_usize(value: &Value) -> Option<usize> {
    value
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
}

/// Decodes a BrowserChannel response: the highest array id in it, and the
/// messages.
fn decode_messages(bytes: &[u8]) -> Result<(u64, Vec<Vec<Value>>), LoungeError> {
    let mut aid = 0;
    let mut messages = Vec::new();
    for frame in decode_frames(bytes)? {
        let Value::Array(entries) = frame else {
            continue;
        };
        for entry in entries {
            let Value::Array(entry) = entry else {
                continue;
            };
            let mut entry = entry.into_iter();
            let id = entry.next().and_then(|id| id.as_u64());
            aid = aid.max(id.unwrap_or_default());
            if let Some(Value::Array(message)) = entry.next() {
                messages.push(message);
            }
        }
    }
    Ok((aid, messages))
}

/// Decodes the frames, each a length on a line of its own and a JSON array of
/// `[id, message]` entries. The length counts UTF-16 units or bytes; it is not
/// needed, because the end of an array is plain to see.
fn decode_frames(mut rest: &[u8]) -> Result<Vec<Value>, LoungeError> {
    let mut frames = Vec::new();
    loop {
        rest = rest.trim_ascii_start();
        if rest.is_empty() {
            return Ok(frames);
        }
        let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
        if digits == 0 || rest.get(digits).is_some_and(|byte| *byte != b'\n') {
            return Err(LoungeError::Framing("invalid frame length"));
        }
        let mut values = serde_json::Deserializer::from_slice(&rest[digits..]).into_iter();
        let frame = values
            .next()
            .ok_or(LoungeError::Framing("truncated frame"))?;
        frames.push(frame?);
        rest = &rest[digits + values.byte_offset()..];
    }
}

/// The persisted Lounge screen identity (`screenIdSecret` is never logged).
#[derive(Serialize, Deserialize)]
struct StoredScreen {
    #[serde(rename = "screenId")]
    screen_id: String,
    #[serde(rename = "screenIdSecret")]
    screen_id_secret: String,
    #[serde(rename = "deviceId")]
    device_id: String,
}

async fn load_screen(path: &Path) -> Option<StoredScreen> {
    let path = path.to_owned();
    let read = tokio::task::spawn_blocking(move || read_screen(&path)).await;
    read.unwrap_or_default()
}

fn read_screen(path: &Path) -> Option<StoredScreen> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(%error, "could not read the stored YouTube screen");
            }
            return None;
        }
    };
    #[cfg(unix)]
    if let Err(error) = restrict_screen(path) {
        tracing::warn!(%error, "could not restrict access to the stored YouTube screen");
    }
    // The error's text can quote the file, which holds a secret.
    serde_json::from_slice(&bytes)
        .inspect_err(|error| {
            tracing::warn!(
                kind = ?error.classify(),
                line = error.line(),
                column = error.column(),
                "ignoring invalid stored YouTube screen"
            );
        })
        .ok()
}

/// Replaces the stored screen in one step, readable only by this user: it holds
/// everything needed to bind as this receiver.
async fn save_screen(path: &Path, screen: &StoredScreen) -> Result<(), LoungeError> {
    let bytes = serde_json::to_vec(screen)?;
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || write_screen(&path, &bytes))
        .await
        .map_err(std::io::Error::from)??;
    Ok(())
}

fn write_screen(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut temp_name = path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_else(|| std::ffi::OsString::from("screen.json"));
    temp_name.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let temp = path.with_file_name(temp_name);
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Restricts a screen file written by a version that used default permissions.
#[cfg(unix)]
fn restrict_screen(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Pairs a new screen and persists it.
async fn pair_screen(
    http: &reqwest::Client,
    base: &Url,
    screen_path: &Path,
) -> Result<(StoredScreen, LoungeTokenScreen), LoungeError> {
    let screen = generate_screen(http, base).await?;
    let token = lounge_token(http, base, &screen.screen_id).await?;
    if let Err(error) = save_screen(screen_path, &screen).await {
        tracing::warn!(%error, "failed to persist YouTube screen");
    }
    Ok((screen, token))
}

async fn generate_screen(http: &reqwest::Client, base: &Url) -> Result<StoredScreen, LoungeError> {
    let request = http
        .get(join(base, "pairing/generate_screen_id")?)
        .query(&[("enable_screen_id_secret_generation", "true")])
        .header("User-Agent", USER_AGENT);
    let screen: ScreenIdResponse = serde_json::from_slice(&fetch(request).await?)?;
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
    let request = http
        .post(join(base, "pairing/get_lounge_token_batch")?)
        .header("User-Agent", USER_AGENT)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body);
    let response: LoungeTokenResponse = serde_json::from_slice(&fetch(request).await?)?;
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

/// The query parameters of a bind that identify the screen.
fn screen_params(screen: &StoredScreen) -> [(&'static str, &str); 3] {
    [
        ("screenIdSecret", &screen.screen_id_secret),
        ("id", &screen.device_id),
        ("discoveryDeviceId", &screen.device_id),
    ]
}

/// Replaces a query parameter in place, or appends it.
fn set_query_param(url: &mut Url, key: &str, value: &str) {
    let mut pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    match pairs.iter_mut().find(|(name, _)| name == key) {
        Some((_, current)) => value.clone_into(current),
        None => pairs.push((key.to_owned(), value.to_owned())),
    }
    url.query_pairs_mut().clear().extend_pairs(pairs);
}

fn build_bind_url(
    base: &Url,
    screen: &StoredScreen,
    lounge_token: &str,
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
        .append_pair("name", "YouTube on TV")
        .append_pair("app", "lb-v4")
        .append_pair("theme", "cl")
        // Mirrors the Cast-hosted TV receiver (captured from a SHIELD).
        .append_pair("capabilities", "dsp,dpa,ads,asw,apw,pas,dcn,dcp,drq")
        .append_pair("cst", "m")
        .append_pair("mdxVersion", "2")
        .append_pair("enforce_screen_id_secret_validation", "true")
        .append_pair("loungeIdToken", lounge_token)
        .append_pair("VER", "8")
        .append_pair("v", "2")
        .append_pair("t", "1")
        .append_pair("deviceInfo", &device_info.to_string())
        .extend_pairs(screen_params(screen));
    Ok(url)
}

/// Headers the Cast-hosted YouTube TV page sends on every bind, post and poll.
/// Without an `app_id`, they name the YouTube app.
fn lounge_headers(receiver: &ReceiverContext, app_id: &str) -> HeaderMap {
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
        ("cast-app-device-id", receiver.cloud_device_id.as_str()),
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
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn frame(value: &str) -> String {
        format!("{}\n{}\n", value.len(), value)
    }

    /// The body of a POST that carries `batch`.
    fn form_body(
        batch: &[Outbound],
        ofs: u64,
        current: &CurrentMedia,
        discovery_id: &str,
        lounge_device_id: &str,
    ) -> String {
        let mut post = PendingPost {
            url: Url::parse("https://example.test").unwrap(),
            ofs,
            count: 0,
            fields: String::new(),
            queue_list: None,
            has_previous_next: false,
            volume: false,
        };
        for outbound in batch {
            post.push(outbound, current, discovery_id, lounge_device_id);
        }
        post.body()
    }

    #[test]
    fn decoder_accepts_non_ascii_text_counted_in_utf16_units_or_bytes() {
        let first = r#"[[5,["remoteConnected",{"name":"Zoë ]] 📱"}]]]"#;
        let second = r#"[[6,["pause"]]]"#;
        for length in [first.encode_utf16().count(), first.len()] {
            let encoded = format!("{length}\n{first}{}", frame(second));
            let frames = decode_frames(encoded.as_bytes()).unwrap();
            let expected: Vec<Value> = [first, second]
                .iter()
                .map(|text| serde_json::from_str(text).unwrap())
                .collect();
            assert_eq!(frames, expected);
        }
        assert!(decode_frames(b"5\n[[5,[").is_err());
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
        assert!(matches!(pending[2], Incoming::GetDiscoveryDeviceId));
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
            dropped_has_previous_next: false,
            outbox: VecDeque::new(),
            post_failures: 0,
            screen_path: PathBuf::new(),
            commands_sent: 0,
            sent_cpn: String::new(),
            stopping: false,
            hub_has_media: false,
        }
    }

    #[test]
    fn stopped_playback_clears_now_playing() {
        let mut connection = test_connection();
        connection.handle_internal(&Incoming::Command(set_playlist(&["Az9BrdBTKpo"], 0)));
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
        connection.handle_internal(&Incoming::Command(set_playlist(&["Az9BrdBTKpo"], 0)));
        let report = |player_state, current_time, duration| PlaybackState {
            content_id: Some("Az9BrdBTKpo".to_string()),
            player_state,
            current_time,
            duration,
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        };
        let mut post = |state: PlaybackState| -> Vec<&'static str> {
            let PlaybackAction::Post(outbound) = connection.handle_playback(state) else {
                panic!("unexpected auto-advance");
            };
            connection.enqueue(&outbound);
            outbound.iter().map(Outbound::name).collect()
        };

        use PlayerState::{Buffering, Playing};
        // The duration becomes known: the TV receiver re-sends nowPlaying.
        assert_eq!(post(report(Buffering, 0.0, Some(9.0))), ["nowPlaying"]);
        assert_eq!(post(report(Playing, 0.1, Some(9.0))), ["onStateChange"]);
        // Position-only progress is not posted.
        assert!(post(report(Playing, 1.1, Some(9.0))).is_empty());
        // The player reports a seek's new position late, while still playing.
        assert_eq!(post(report(Playing, 7.5, Some(9.0))), ["onStateChange"]);
        // Two short skips: only together do they exceed `POSITION_DRIFT_SECS`.
        assert!(post(report(Playing, 9.3, None)).is_empty());
        assert_eq!(post(report(Playing, 11.1, None)), ["onStateChange"]);

        // The remote moves the position on by itself, from what it was told
        // last, whichever message told it.
        let told = |at: u64, position| {
            let at = Instant::now().checked_sub(Duration::from_secs(at)).unwrap();
            Some((position, at))
        };
        connection.current.announced = told(5, 11.1);
        connection.handle_playback(report(Playing, 14.5, None));
        connection.enqueue(&[Outbound::NowPlaying]);
        assert_eq!(connection.current.announced.unwrap().0, 14.5);
        connection.current.announced = told(5, 14.5);
        let action = connection.handle_playback(report(Playing, 19.5, None));
        assert!(matches!(action, PlaybackAction::Post(outbound) if outbound.is_empty()));
        // The hub repeats a report, e.g. after a volume change.
        connection.current.announced = told(5, 19.5);
        let action = connection.handle_playback(report(Playing, 19.5, None));
        assert!(matches!(action, PlaybackAction::Post(outbound) if outbound.is_empty()));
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
        let mut receiver =
            ReceiverContext::new("Living Room", "Model", "device-1", data_dir.clone());
        receiver.cloud_device_id = "cloud-1".into();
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
        connection.enqueue(&[Outbound::NowPlaying]);
        connection.flush().await.unwrap();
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
        let requests = server.received_requests().await.unwrap();
        let mut binds = requests
            .iter()
            .filter(|request| request.url.path().ends_with("bc/bind"));
        for bind in binds.clone() {
            assert_eq!(bind.headers["cast-app-device-id"], "cloud-1");
        }
        let last = binds.next_back().unwrap();
        assert_eq!(last.headers["cast-app-id"], crate::APP_IDS[0]);
        let generated = requests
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
            dropped_has_previous_next: false,
            outbox: VecDeque::new(),
            post_failures: 0,
            screen_path: PathBuf::new(),
            commands_sent: 0,
            sent_cpn: String::new(),
            stopping: false,
            hub_has_media: false,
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

    impl LoungeConnection {
        /// Handles one report and sends the resulting batches.
        async fn play_and_post(
            &mut self,
            state: PlaybackState,
            command_tx: &mpsc::Sender<LoungeCommand>,
        ) -> Result<ControlFlow<()>, LoungeError> {
            let flow = self.process_playback(state, command_tx).await;
            self.flush().await?;
            Ok(flow)
        }

        /// Sends every queued batch.
        async fn flush(&mut self) -> Result<(), LoungeError> {
            while let Some(post) = self.next_post() {
                if let Err(error) = post.await {
                    self.abandon_outbox();
                    return Err(error);
                }
                self.confirm_post();
            }
            Ok(())
        }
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
            dropped_has_previous_next: false,
            outbox: VecDeque::new(),
            post_failures: 0,
            screen_path: PathBuf::new(),
            commands_sent: 0,
            sent_cpn: String::new(),
            stopping: false,
            hub_has_media: false,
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
                if posted_forms(&server).await.len() >= 2 {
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

        // The poll opens only after the opening batch; the reply to its request
        // may overtake or follow the next poll.
        let requests = server.received_requests().await.unwrap();
        let is_post = |request: &wiremock::Request| request.method.as_str() == "POST";
        assert!(String::from_utf8_lossy(&requests[0].body).starts_with("count=4"));
        assert!(!is_post(&requests[1]));
        let reply = requests[1..]
            .iter()
            .find(|request| is_post(request))
            .unwrap();
        assert_eq!(
            form(std::str::from_utf8(&reply.body).unwrap())["req0__sc"],
            "setDiscoveryDeviceId"
        );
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
            Incoming::RemoveVideo { video_id: Some(id), index: None } if id == "vid2"
        ));

        let remove_by_idx = parse_message(
            &serde_json::from_str::<Vec<Value>>(r#"["removeVideo",{"index":"2"}]"#).unwrap(),
        );
        assert!(matches!(
            remove_by_idx,
            Incoming::RemoveVideo {
                video_id: None,
                index: Some(2)
            }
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
        assert_eq!(connection.current.queue.video_ids, ["a", "b"]);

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
        assert_eq!(connection.current.queue.video_ids, ["z", "a", "b"]);
        assert_eq!(connection.current.queue.current_index, 1);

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
        assert_eq!(connection.current.queue.video_ids, ["b", "z", "a"]);
        assert_eq!(connection.current.queue.current_index, 2);

        // removeVideo on currently playing "a" selects remaining "z" and emits nowPlaying.
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::RemoveVideo {
            video_id: Some("a".into()),
            index: None,
            idle: false,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "true");
        assert_eq!(values["req0_hasNext"], "false");
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert_eq!(values["req1_videoId"], "z");
        assert!(!values.contains_key("req1_ctt"));
        assert_eq!(connection.current.queue.video_ids, ["b", "z"]);
        assert_eq!(connection.current.queue.current_index, 1);

        // clearPlaylist empties queue and emits empty nowPlaying.
        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::ClearPlaylist));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert_eq!(values["req0_hasPrevious"], "false");
        assert_eq!(values["req0_hasNext"], "false");
        assert_eq!(values["req1__sc"], "nowPlaying");
        assert!(!values.contains_key("req1_videoId"));
        assert!(connection.current.queue.video_ids.is_empty());
        assert_eq!(connection.current.queue.current_index, 0);
        assert!(!connection.current.queue.selected);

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
            idle: false,
        }));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["count"], "1");
        assert_eq!(values["req0__sc"], "onHasPreviousNextChanged");
        assert!(!connection.current.queue.selected);

        let outbound = connection.handle_internal(&Incoming::Command(LoungeCommand::Next));
        let values = form(&form_body(&outbound, 0, &connection.current, "", ""));
        assert_eq!(values["req1_videoId"], "second");
        assert!(connection.current.queue.selected);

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
            .play_and_post(finished, &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert_eq!(command_rx.try_recv().unwrap(), LoungeCommand::Next);

        assert_eq!(connection.current.queue.current_index, 1);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));
        assert!(!connection.pending_has_previous_next);
        assert!(connection.current.ctt().is_none());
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
        let flow = connection.play_and_post(dup, &command_tx).await.unwrap();
        assert!(flow.is_continue());
        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.queue.current_index, 1);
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
            .play_and_post(finished.clone(), &command_tx)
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
            .play_and_post(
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
            .play_and_post(stale_playing, &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        let flow = connection
            .play_and_post(stale_finished, &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());

        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.queue.current_index, 1);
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
                .play_and_post(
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
                .play_and_post(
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
            assert_eq!(connection.current.queue.current_index, 1, "{label}");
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

        let (command_tx, mut command_rx) = mpsc::channel(4);
        for command in commands.clone() {
            let flow = connection
                .dispatch(Incoming::Command(command), &command_tx)
                .await;
            assert!(flow.is_continue());
        }
        assert!(connection.flush().await.is_err());

        // The player got both commands, so it agrees with the Lounge state.
        for command in commands {
            assert_eq!(command_rx.try_recv().unwrap(), command);
        }
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));
        // The next bind announces it.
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
            .play_and_post(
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
        async fn next(rx: &mut PlaybackReceiver) -> PlaybackState {
            match rx.recv().await.unwrap() {
                PlaybackEvent::Report(state) => state,
                event => panic!("expected a report, got {event:?}"),
            }
        }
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
        let mut finished = idle(10.0, Some(IdleReason::Finished));

        tx.send(&mut playing(1.0));
        tx.send(&mut playing(2.0));
        tx.send(&mut playing(3.0));
        tx.send(&mut finished.clone());
        tx.send(&mut playing(0.0));

        assert_eq!(next(&mut rx).await.current_time, 3.0);
        assert_eq!(next(&mut rx).await, finished);
        assert_eq!(next(&mut rx).await.current_time, 0.0);

        // When every slot is Idle, evict non-terminal Idle (None/Interrupted) before
        // terminal Idle (Finished/Cancelled/Error).
        let mut bare_idle = idle(1.0, None);
        let mut interrupted = idle(2.0, Some(IdleReason::Interrupted));
        let cancelled = idle(3.0, Some(IdleReason::Cancelled));
        let error = idle(4.0, Some(IdleReason::Error));
        tx.send(&mut finished.clone());
        tx.send(&mut bare_idle);
        tx.send(&mut interrupted);
        tx.send(&mut cancelled.clone());
        tx.send(&mut error.clone());

        assert_eq!(next(&mut rx).await, finished);
        assert_eq!(next(&mut rx).await, cancelled);
        assert_eq!(next(&mut rx).await, error);

        // When all entries are terminal Idle, evict the oldest (index 0).
        let finished_2 = idle(5.0, Some(IdleReason::Finished));
        tx.send(&mut finished);
        tx.send(&mut cancelled.clone());
        tx.send(&mut error.clone());
        tx.send(&mut finished_2.clone());

        assert_eq!(next(&mut rx).await, cancelled);
        assert_eq!(next(&mut rx).await, error);
        assert_eq!(next(&mut rx).await, finished_2);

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
            .play_and_post(finished.clone(), &command_tx)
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
            .play_and_post(finished.clone(), &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        let flow = connection
            .play_and_post(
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
        assert_eq!(connection.current.queue.current_index, 0);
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
            .play_and_post(finished.clone(), &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert_eq!(command_rx.try_recv().unwrap(), LoungeCommand::Next);
        assert_eq!(connection.current.queue.current_index, 1);
        let done = PlaybackEvent::CommandsDone {
            count: 1,
            failed: false,
        };
        let _ = connection.process_event(done, &command_tx).await;

        // Synthetic Buffering from start_resolved_media must not arm auto-advance.
        let flow = connection
            .play_and_post(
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
            .play_and_post(finished.clone(), &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert!(command_rx.try_recv().is_err());
        assert_eq!(connection.current.queue.current_index, 1);
        assert_eq!(posted_forms(&server).await.len(), posts_before_dup);

        // Once track 1 actually plays and finishes, it advances to track 2.
        let flow = connection
            .play_and_post(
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
            .play_and_post(finished, &command_tx)
            .await
            .unwrap();
        assert!(flow.is_continue());
        assert_eq!(command_rx.try_recv().unwrap(), LoungeCommand::Next);
        assert_eq!(connection.current.queue.current_index, 2);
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
        assert_eq!(connection.current.queue.current_index, 1);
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
        assert_eq!(connection.current.queue.current_index, 1);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-2"));
        assert!(!connection.pending_has_previous_next);
        assert!(connection.current.ctt().is_none());
        assert!(connection.current.player_params.is_none());
        assert!(!connection.current.reported_active);

        connection.current.reported_active = true;
        connection.current.echoes_ctt = true;
        connection.current.player_params = Some("pp-2".into());
        connection.handle_internal(&Incoming::Command(LoungeCommand::Previous));
        assert_eq!(connection.current.queue.current_index, 0);
        assert_eq!(connection.current.video_id.as_deref(), Some("vid-1"));
        assert!(connection.current.ctt().is_none());
        assert!(connection.current.player_params.is_none());
        assert!(!connection.current.reported_active);
    }

    fn set_playlist(ids: &[&str], current_index: usize) -> LoungeCommand {
        LoungeCommand::SetPlaylist {
            video_ids: ids.iter().map(|id| (*id).to_owned()).collect(),
            current_index,
            current_time: 0.0,
            list_id: None,
            ctt: None,
            player_params: None,
            autoplay: true,
        }
    }

    fn update_playlist(ids: &[&str]) -> LoungeCommand {
        LoungeCommand::UpdatePlaylist {
            video_ids: ids.iter().map(|id| (*id).to_owned()).collect(),
            list_id: None,
        }
    }

    fn report(
        content_id: Option<&str>,
        player_state: PlayerState,
        idle_reason: Option<IdleReason>,
    ) -> PlaybackState {
        PlaybackState {
            content_id: content_id.map(str::to_owned),
            player_state,
            current_time: 10.0,
            duration: Some(100.0),
            idle_reason,
            playback_rate: 1.0,
            media_dropped: false,
        }
    }

    /// A connection after these commands.
    fn after_commands(commands: &[LoungeCommand]) -> LoungeConnection {
        let mut connection = test_connection();
        for command in commands {
            connection.handle_internal(&Incoming::Command(command.clone()));
        }
        connection
    }

    #[test]
    fn update_playlist_keeps_the_playing_video_selected() {
        // (old queue, index, new queue, video that Next then plays)
        for (old, index, new, next) in [
            (&["a", "b", "c"][..], 1, &["b", "c"][..], Some("c")),
            (&["a", "b", "c"], 1, &["z", "a", "b", "c"], Some("c")),
            (&["a", "b", "c"], 2, &["c"], None),
            (&["a", "b", "a", "c"], 2, &["b", "a", "c"], Some("c")),
            // The playing video is gone: what followed it comes next.
            (&["a", "b", "c"], 1, &["a", "c"], Some("c")),
            (&["a", "b", "c"], 0, &["b", "c"], Some("b")),
            (&["a", "b", "c"], 2, &["a", "b"], None),
            (&["a", "b"], 1, &["a", "c"], Some("c")),
            (&["a", "b", "c"], 1, &["x", "y"], Some("x")),
        ] {
            let mut connection = after_commands(&[set_playlist(old, index), update_playlist(new)]);
            assert_eq!(
                connection.current.video_id.as_deref(),
                Some(old[index]),
                "{old:?} -> {new:?} keeps playing"
            );
            connection.handle_internal(&Incoming::Command(LoungeCommand::Next));
            let playing = connection.current.video_id.as_deref();
            assert_eq!(playing, next.or(Some(old[index])), "{old:?} -> {new:?}");
        }
    }

    #[test]
    fn the_follower_of_a_dropped_video_is_not_an_earlier_repeat_of_it() {
        let connection = after_commands(&[
            set_playlist(&["c", "a", "b", "c", "d"], 2),
            update_playlist(&["c", "a", "c", "d"]),
            LoungeCommand::Next,
            LoungeCommand::Next,
        ]);
        assert_eq!(connection.current.video_id.as_deref(), Some("d"));
    }

    #[test]
    fn edits_around_the_next_position_keep_what_was_passed_behind_it() {
        // c leaves the end of the queue, then d is appended.
        let commands = [
            set_playlist(&["a", "b", "c"], 2),
            update_playlist(&["a", "b"]),
            update_playlist(&["a", "b", "d"]),
            LoungeCommand::Next,
        ];
        let connection = after_commands(&commands);
        assert_eq!(connection.current.video_id.as_deref(), Some("d"));

        // b leaves the queue, then a and x, both already passed, swap places.
        let commands = [
            set_playlist(&["a", "x", "b", "c"], 2),
            update_playlist(&["a", "x", "c"]),
            LoungeCommand::MoveVideo {
                video_id: Some("a".into()),
                index: None,
                new_index: 1,
            },
            LoungeCommand::Next,
        ];
        let connection = after_commands(&commands);
        assert_eq!(connection.current.video_id.as_deref(), Some("c"));
    }

    #[test]
    fn edits_after_the_playing_video_left_the_queue_do_not_interrupt_it() {
        let remove = |id: &str| LoungeCommand::RemoveVideo {
            video_id: Some(id.into()),
            index: None,
            idle: false,
        };
        let playing_b = [
            set_playlist(&["a", "b", "c"], 1),
            update_playlist(&["a", "c"]),
        ];
        // (edits, video that Next then plays, video that Previous then plays)
        for (edits, next, previous) in [
            (vec![], "c", "a"),
            (vec![remove("a")], "c", "b"),
            (vec![remove("c")], "b", "a"),
            (vec![remove("a"), remove("c")], "b", "b"),
            (vec![update_playlist(&["a", "b", "c"])], "c", "b"),
            (
                vec![LoungeCommand::InsertVideo {
                    video_id: "d".into(),
                    index: Some(1),
                    insert_before: None,
                }],
                "d",
                "a",
            ),
            (
                vec![LoungeCommand::MoveVideo {
                    video_id: Some("a".into()),
                    index: None,
                    new_index: 1,
                }],
                "c",
                "b",
            ),
        ] {
            for (step, expected) in [
                (LoungeCommand::Next, next),
                (LoungeCommand::Previous, previous),
            ] {
                let mut commands = playing_b.to_vec();
                commands.extend(edits.clone());
                let connection = after_commands(&commands);
                assert_eq!(connection.current.video_id.as_deref(), Some("b"));

                commands.push(step);
                let connection = after_commands(&commands);
                assert_eq!(
                    connection.current.video_id.as_deref(),
                    Some(expected),
                    "{commands:?}"
                );
            }
        }
    }

    #[test]
    fn a_pending_next_plays_the_next_video_added_unless_stopped() {
        let connection = after_commands(&[
            set_playlist(&["a", "b"], 1),
            LoungeCommand::Next,
            LoungeCommand::MoveVideo {
                video_id: Some("b".into()),
                index: None,
                new_index: 0,
            },
            LoungeCommand::Next,
            LoungeCommand::AddVideo {
                video_id: "c".into(),
            },
        ]);
        assert_eq!(connection.current.video_id.as_deref(), Some("a"));

        // After a stop, adding a video must not start it.
        let connection = after_commands(&[
            set_playlist(&["a"], 0),
            LoungeCommand::Next,
            LoungeCommand::Stop,
            LoungeCommand::AddVideo {
                video_id: "b".into(),
            },
        ]);
        assert_eq!(connection.current.queue.current_index, 0);

        let connection = after_commands(&[
            set_playlist(&["a", "b", "c"], 2),
            update_playlist(&["c"]),
            LoungeCommand::Previous,
            LoungeCommand::Next,
            update_playlist(&[]),
            LoungeCommand::AddVideo {
                video_id: "d".into(),
            },
            LoungeCommand::Next,
            LoungeCommand::LoadedBySender {
                load: 1,
                video_id: "e".into(),
                current_time: 3.0,
            },
            LoungeCommand::Previous,
        ]);
        assert_eq!(connection.current.video_id.as_deref(), Some("e"));
        assert_eq!(connection.current.queue.video_ids, ["e"]);
    }

    #[test]
    fn of_two_equally_near_copies_the_later_one_is_current() {
        // An earlier copy would play again what was already passed.
        let commands = [
            set_playlist(&["a", "b", "c"], 1),
            update_playlist(&["b", "a", "b", "c"]),
        ];
        let connection = after_commands(&commands);
        assert_eq!(connection.current.queue.current_index, 2);
    }

    #[test]
    fn an_empty_update_playlist_clears_the_queue() {
        let parse = |json: &str| parse_message(&serde_json::from_str::<Vec<Value>>(json).unwrap());
        assert!(matches!(
            parse(r#"["updatePlaylist",{"videoIds":""}]"#),
            Incoming::Command(LoungeCommand::UpdatePlaylist { video_ids, .. }) if video_ids.is_empty()
        ));
        assert!(matches!(
            parse(r#"["updatePlaylist",{"listId":"L"}]"#),
            Incoming::Ignored
        ));
        assert!(matches!(
            parse(r#"["updatePlaylist",{"videoIds":"a","listId":""}]"#),
            Incoming::Command(LoungeCommand::UpdatePlaylist { list_id: None, .. })
        ));

        let connection = after_commands(&[set_playlist(&["a", "b"], 0), update_playlist(&[])]);
        assert!(!connection.current.has_next());
        assert_eq!(connection.current.video_id.as_deref(), Some("a"));
    }

    struct Running {
        commands: mpsc::Receiver<LoungeCommand>,
        _playback: PlaybackSender,
        identity: watch::Receiver<Option<LoungeIdentity>>,
        _volume: watch::Sender<Option<VolumeState>>,
        _cancel: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Running {
        async fn next_command(&mut self) -> LoungeCommand {
            tokio::time::timeout(Duration::from_secs(15), self.commands.recv())
                .await
                .expect("the command arrived")
                .unwrap()
        }
    }

    fn run_connection(connection: LoungeConnection) -> Running {
        let (command_tx, commands) = mpsc::channel(8);
        let (playback, playback_rx) = playback_channel(8);
        let (volume, volume_rx) = watch::channel(None);
        let (identity_tx, identity) = watch::channel(None);
        let (cancel, cancel_rx) = watch::channel(false);
        let task = tokio::spawn(connection.run(
            command_tx,
            playback_rx,
            volume_rx,
            identity_tx,
            cancel_rx,
        ));
        Running {
            commands,
            _playback: playback,
            identity,
            _volume: volume,
            _cancel: cancel,
            task,
        }
    }

    async fn mount_posts(server: &MockServer, response: ResponseTemplate, limit: Option<u64>) {
        let mock = Mock::given(method("POST")).respond_with(response);
        match limit {
            Some(limit) => mock.up_to_n_times(limit).mount(server).await,
            None => mock.mount(server).await,
        }
    }

    async fn mount_polls(server: &MockServer, batch: &str) {
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(frame(batch)))
            .up_to_n_times(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn commands_reach_the_player_when_their_posts_fail_or_stall() {
        for second_post in [
            ResponseTemplate::new(500),
            ResponseTemplate::new(200).set_delay(Duration::from_secs(60)),
        ] {
            let server = MockServer::start().await;
            mount_posts(&server, ResponseTemplate::new(200), Some(1)).await;
            mount_posts(&server, second_post, None).await;
            mount_polls(
                &server,
                r#"[[5,["getNowPlaying"]],[6,["setPlaylist",{"videoIds":"a,b"}]],[7,["pause"]]]"#,
            )
            .await;

            let mut running = run_connection(bound_connection(&server));
            assert_eq!(running.next_command().await, set_playlist(&["a", "b"], 0));
            assert_eq!(running.next_command().await, LoungeCommand::Pause);
        }
    }

    #[tokio::test]
    async fn a_finished_track_advances_while_unbound() {
        let mut connection = after_commands(&[set_playlist(&["a", "b"], 0)]);
        let (command_tx, mut commands) = mpsc::channel(8);
        let (playback, mut playback_rx) = playback_channel(8);
        let (_cancel, mut cancelled) = watch::channel(false);
        for (state, reason) in [
            (PlayerState::Playing, None),
            (PlayerState::Idle, Some(IdleReason::Finished)),
        ] {
            playback.send(&mut report(Some("a"), state, reason));
        }
        // The work, e.g. a bind, ends only once the next track was requested.
        let work = connection.while_unbound(
            commands.recv(),
            &command_tx,
            &mut playback_rx,
            &mut cancelled,
        );
        let flow = tokio::time::timeout(Duration::from_secs(5), work).await;
        assert_eq!(
            flow.unwrap(),
            ControlFlow::Continue(Some(LoungeCommand::Next))
        );
        assert!(connection.outbox.is_empty());
    }

    #[tokio::test]
    async fn a_refused_rebind_renews_the_lounge_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/lounge/pairing/get_lounge_token_batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "screens": [{"screenId": "screen-id", "loungeToken": "fresh"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/lounge/bc/bind"))
            .and(query_param("loungeIdToken", "fresh"))
            .and(query_param("RID", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_string(frame(
                r#"[[0,["c","NEW-SID"]],[1,["S","NEW-GSID"]],[2,["pause"]]]"#,
            )))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param("loungeIdToken", "fresh"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
            .mount(&server)
            .await;
        mount_posts(&server, ResponseTemplate::new(401), None).await;

        let mut connection = bound_connection(&server);
        connection.screen_id = "screen-id".into();
        connection
            .bind_url
            .query_pairs_mut()
            .append_pair("loungeIdToken", "expired");
        let mut running = run_connection(connection);

        assert_eq!(running.next_command().await, LoungeCommand::Pause);
        let identity = running.identity.borrow().clone().unwrap();
        assert_eq!(identity.lounge_token, "fresh");
    }

    #[tokio::test]
    async fn only_a_refused_screen_is_replaced() {
        for (status, kept) in [(429, true), (408, true), (503, true), (404, false)] {
            let server = MockServer::start().await;
            Mock::given(path("/api/lounge/pairing/get_lounge_token_batch"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            Mock::given(path("/api/lounge/pairing/generate_screen_id"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "screenId": "new", "screenIdSecret": "new-secret"
                })))
                .expect(u64::from(!kept))
                .mount(&server)
                .await;
            let dir = std::env::temp_dir().join(format!("vibecast-lounge-{}", new_cpn()));
            std::fs::create_dir_all(&dir).unwrap();
            let stored = StoredScreen {
                screen_id: "old".into(),
                screen_id_secret: "old-secret".into(),
                device_id: "device".into(),
            };
            save_screen(&dir.join("lounge-test-device.json"), &stored)
                .await
                .unwrap();
            let receiver = ReceiverContext::new("Test", "Test", "test-device", dir.clone());

            let result = LoungeConnection::establish_at(
                reqwest::Client::new(),
                &receiver,
                "app-id",
                &format!("{}/api/lounge", server.uri()),
            )
            .await;

            assert!(result.is_err(), "{status}");
            let screen = load_screen(&dir.join("lounge-test-device.json"))
                .await
                .unwrap();
            assert_eq!(screen.screen_id, "old", "{status}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[tokio::test]
    async fn a_refused_screen_is_replaced_at_launch() {
        let server = MockServer::start().await;
        mount_new_screen(&server).await;
        let dir = std::env::temp_dir().join(format!("vibecast-lounge-{}", new_cpn()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lounge-test-device.json");
        let stored = StoredScreen {
            screen_id: "old".into(),
            screen_id_secret: "old-secret".into(),
            device_id: "device".into(),
        };
        save_screen(&path, &stored).await.unwrap();
        let receiver = ReceiverContext::new("Test", "Test", "test-device", dir.clone());

        let connection = LoungeConnection::establish_at(
            reqwest::Client::new(),
            &receiver,
            "app-id",
            &format!("{}/api/lounge", server.uri()),
        )
        .await
        .unwrap();

        assert_eq!(connection.identity().screen_id, "new-screen");
        assert_eq!(load_screen(&path).await.unwrap().screen_id, "new-screen");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_stored_screen_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vibecast-lounge-{}", new_cpn()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lounge-test.json");
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let screen = StoredScreen {
            screen_id: "id".into(),
            screen_id_secret: "secret".into(),
            device_id: "device".into(),
        };

        save_screen(&path, &screen).await.unwrap();
        assert_eq!(mode(), 0o600);

        // A file from a version that used default permissions is tightened.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_screen(&path).await.is_some());
        assert_eq!(mode(), 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn concurrent_save_screen_calls_do_not_collide_or_leave_temp_files() {
        let dir = std::env::temp_dir().join(format!("vibecast-lounge-{}", new_cpn()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lounge-concurrent.json");

        let mut tasks = Vec::new();
        for index in 0..16 {
            let path = path.clone();
            tasks.push(tokio::spawn(async move {
                let screen = StoredScreen {
                    screen_id: format!("screen-{index}"),
                    screen_id_secret: format!("secret-{index}"),
                    device_id: "device".into(),
                };
                save_screen(&path, &screen).await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        assert!(load_screen(&path).await.is_some());
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            entries,
            vec![std::ffi::OsString::from("lounge-concurrent.json")]
        );

        // Error path (target is a directory) cleans up its temp file.
        let dir_target = dir.join("as-dir.json");
        std::fs::create_dir(&dir_target).unwrap();
        assert!(write_screen(&dir_target, b"{}").is_err());
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!entries.iter().any(|name| name.ends_with(".tmp")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn enqueue_bounds_outbox_batch_and_tracks_exact_ofs() {
        let mut connection = test_connection();
        let initial_ofs = connection.bound.ofs;
        let batch: Vec<Outbound> = (0..(MAX_OUTBOX_MESSAGES * 3))
            .map(|_| Outbound::HasPreviousNext)
            .collect();
        connection.enqueue(&[Outbound::HasPreviousNext]);
        connection.enqueue(&batch);
        assert_eq!(connection.outbox.len(), 2);
        assert_eq!(connection.outbox[0].count, 1);
        assert_eq!(connection.outbox[1].count, MAX_OUTBOX_MESSAGES);
        assert_eq!(connection.outbox[0].ofs, initial_ofs);
        assert_eq!(connection.outbox[1].ofs, initial_ofs + 1);
        assert_eq!(
            connection.bound.ofs,
            initial_ofs + 1 + MAX_OUTBOX_MESSAGES as u64
        );

        // Byte cap also stops growth on large repeated NowPlaying payloads.
        let mut connection = test_connection();
        let big_queue: Vec<String> = (0..1_000).map(|i| format!("vid{i:08}")).collect();
        connection.current.queue.video_ids = big_queue;
        connection.current.video_id = Some("vid00000000".into());
        let batch: Vec<Outbound> = (0..300).map(|_| Outbound::NowPlaying).collect();
        connection.enqueue(&[Outbound::HasPreviousNext]);
        connection.enqueue(&batch);
        assert_eq!(connection.outbox.len(), 2);
        let kept = (connection.outbox[0].count + connection.outbox[1].count) as u64;
        assert!(kept < 300);
        assert_eq!(connection.bound.ofs, kept);
        assert!(connection.outbox[1].fields.len() < MAX_OUTBOX_BYTES + 128 * 1024);
    }

    #[test]
    fn dropping_has_previous_next_preserves_pending_flag_across_confirm() {
        let mut connection = test_connection();
        connection.enqueue(&[Outbound::HasPreviousNext]);
        let batch: Vec<Outbound> = (0..=MAX_OUTBOX_MESSAGES)
            .map(|_| Outbound::HasPreviousNext)
            .collect();
        connection.enqueue(&batch);
        assert!(connection.pending_has_previous_next);
        assert!(connection.dropped_has_previous_next);

        connection.confirm_post();
        connection.confirm_post();
        assert!(connection.outbox.is_empty());
        assert!(connection.pending_has_previous_next);
        assert!(connection.dropped_has_previous_next);

        // Once the outbox drains and a fresh HasPreviousNext is queued, it clears the
        // dropped flag and behaves normally upon confirmation.
        connection.enqueue(&[Outbound::HasPreviousNext]);
        assert!(!connection.dropped_has_previous_next);
        assert!(connection.pending_has_previous_next);
        connection.confirm_post();
        assert!(!connection.pending_has_previous_next);
    }

    #[test]
    fn send_loaded_with_records_load_even_when_closed() {
        let (tx, rx) = playback_channel(4);
        drop(rx);
        // Simulate sender closed (e.g. session stopped / lounge exited).
        tx.inner.state.lock().unwrap().closed = true;
        let mut recorded = None;
        let load = tx.send_loaded_with(
            "vid".into(),
            3.0,
            Arc::new(crate::tests::RecordingPlayback::default()),
            |load| {
                recorded = Some(load);
            },
        );
        assert_eq!(recorded, Some(load));
    }

    #[test]
    fn summaries_redact_everything_but_video_ids() {
        const HOSTILE: &str = "https://cdn.example/v?sig=secret\n2026 WARN forged";
        let id = || Some(HOSTILE.to_owned());
        for command in [
            set_playlist(&[HOSTILE], 0),
            update_playlist(&[HOSTILE]),
            LoungeCommand::SetVideo {
                video_id: HOSTILE.into(),
                current_time: 0.0,
                list_id: None,
                ctt: None,
                player_params: None,
                autoplay: true,
            },
            LoungeCommand::LoadedBySender {
                load: 1,
                video_id: HOSTILE.into(),
                current_time: 0.0,
            },
            LoungeCommand::AddVideo {
                video_id: HOSTILE.into(),
            },
            LoungeCommand::InsertVideo {
                video_id: HOSTILE.into(),
                index: None,
                insert_before: id(),
            },
            LoungeCommand::RemoveVideo {
                video_id: id(),
                index: None,
                idle: false,
            },
            LoungeCommand::MoveVideo {
                video_id: id(),
                index: None,
                new_index: 0,
            },
        ] {
            let summary = Incoming::Command(command).summary();
            assert!(!summary.contains("secret"), "{summary}");
            assert!(summary.contains("<redacted>"), "{summary}");
        }
    }

    #[test]
    fn a_direct_load_replaces_queued_reports_and_is_never_evicted() {
        let (tx, mut rx) = playback_channel(2);
        tx.send(&mut report(Some("a"), PlayerState::Playing, None));
        tx.send_loaded(
            "b".into(),
            4.0,
            Arc::new(crate::tests::RecordingPlayback::default()),
        );
        for _ in 0..3 {
            tx.send(&mut report(
                Some("b"),
                PlayerState::Idle,
                Some(IdleReason::Finished),
            ));
        }
        assert_eq!(
            rx.try_recv(),
            Some(PlaybackEvent::Loaded {
                load: 1,
                video_id: "b".into(),
                start_time: 4.0
            })
        );
        assert!(matches!(rx.try_recv(), Some(PlaybackEvent::Report(_))));
        assert_eq!(rx.try_recv(), None);
    }

    /// A Cast LOAD of "b" is resolving while "a" plays.
    async fn loading_b_over_a() -> (LoungeConnection, mpsc::Sender<LoungeCommand>) {
        let mut connection = after_commands(&[set_playlist(&["a"], 0)]);
        connection.handle_playback(report(Some("a"), PlayerState::Playing, None));
        let (command_tx, mut command_rx) = mpsc::channel(8);
        tokio::spawn(async move { while command_rx.recv().await.is_some() {} });
        let loaded = PlaybackEvent::Loaded {
            load: 1,
            video_id: "b".into(),
            start_time: 0.0,
        };
        let _ = connection.process_event(loaded, &command_tx).await;
        (connection, command_tx)
    }

    #[tokio::test]
    async fn reports_while_a_cast_load_resolves_are_not_about_the_new_video() {
        let (mut connection, command_tx) = loading_b_over_a().await;
        let queued = connection.outbox.len();
        // The hub labels the reports of "a" with "b" from the LOAD on.
        for (state, reason) in [
            (PlayerState::Playing, None),
            (PlayerState::Idle, Some(IdleReason::Finished)),
        ] {
            let event = PlaybackEvent::Report(report(Some("b"), state, reason));
            let _ = connection.process_event(event, &command_tx).await;
        }
        assert_eq!(connection.outbox.len(), queued);
        assert!(!connection.current.reported_active);

        let resolved = PlaybackEvent::LoadEnded {
            load: 1,
            failure: None,
        };
        let _ = connection.process_event(resolved, &command_tx).await;
        let playing = PlaybackEvent::Report(report(Some("b"), PlayerState::Playing, None));
        let _ = connection.process_event(playing, &command_tx).await;
        assert!(connection.current.reported_active);
        assert_eq!(connection.current.video_id.as_deref(), Some("b"));
    }

    #[tokio::test]
    async fn an_abandoned_cast_load_withdraws_only_its_own_selection() {
        let abandoned = || PlaybackEvent::LoadEnded {
            load: 1,
            failure: Some(IdleReason::Cancelled),
        };
        let (mut connection, command_tx) = loading_b_over_a().await;
        let _ = connection.process_event(abandoned(), &command_tx).await;
        assert_eq!(connection.current.video_id, None);
        // It was stopped, so the remote must not hear of an error.
        let stopped = connection.current.state.as_ref().unwrap();
        assert_eq!(stopped.idle_reason, Some(IdleReason::Cancelled));

        // The remote selected the same video while the LOAD was resolving.
        let (mut connection, command_tx) = loading_b_over_a().await;
        connection.handle_internal(&Incoming::Command(set_playlist(&["b", "c"], 0)));
        let _ = connection.process_event(abandoned(), &command_tx).await;
        assert_eq!(connection.current.video_id.as_deref(), Some("b"));
        connection.handle_playback(report(Some("b"), PlayerState::Playing, None));
        assert!(matches!(
            connection.handle_playback(report(
                Some("b"),
                PlayerState::Idle,
                Some(IdleReason::Finished)
            )),
            PlaybackAction::Advance { .. }
        ));
    }

    /// The hub drops a stop that is older than a Cast LOAD, so it reports none.
    #[tokio::test]
    async fn a_stop_the_hub_dropped_is_not_awaited() {
        // The video the remote picked failed just after that LOAD arrived.
        let (mut connection, command_tx) = loading_b_over_a().await;
        let failed = PlaybackEvent::CommandsDone {
            count: 1,
            failed: true,
        };
        let _ = connection.process_event(failed, &command_tx).await;
        assert!(!connection.stopping);

        // The remote stopped, and the LOAD failed before it was announced.
        let mut connection = after_commands(&[set_playlist(&["a"], 0), LoungeCommand::Stop]);
        assert!(connection.stopping);
        let error = report(None, PlayerState::Idle, Some(IdleReason::Error));
        let event = PlaybackEvent::Report(error);
        let _ = connection.process_event(event, &command_tx).await;
        assert!(!connection.stopping);
    }

    /// The remote selects `video_ids[0]` while "a" plays; its resolve runs.
    async fn resolving_after_a(
        video_ids: &[&str],
    ) -> (
        LoungeConnection,
        mpsc::Sender<LoungeCommand>,
        mpsc::Receiver<LoungeCommand>,
    ) {
        let mut connection = test_connection();
        let (command_tx, mut command_rx) = mpsc::channel(8);
        for (count, ids) in [(1, &["a"][..]), (2, video_ids)] {
            let select = Incoming::Command(set_playlist(ids, 0));
            let _ = connection.dispatch(select, &command_tx).await;
            command_rx.recv().await.unwrap();
            if count == 1 {
                for event in [
                    commands_done(1, false),
                    PlaybackEvent::Report(report(Some("a"), PlayerState::Playing, None)),
                ] {
                    let _ = connection.process_event(event, &command_tx).await;
                }
            }
        }
        (connection, command_tx, command_rx)
    }

    fn commands_done(count: u64, failed: bool) -> PlaybackEvent {
        PlaybackEvent::CommandsDone { count, failed }
    }

    fn idle(content_id: Option<&str>, reason: IdleReason) -> PlaybackEvent {
        PlaybackEvent::Report(report(content_id, PlayerState::Idle, Some(reason)))
    }

    #[tokio::test]
    async fn reports_while_a_remote_selection_resolves_are_about_the_replaced_video() {
        // A Cast LOAD the selection replaced fails; the hub's report names no
        // video.
        let (mut connection, command_tx, _rx) = resolving_after_a(&["b", "c"]).await;
        let _ = connection
            .process_event(idle(None, IdleReason::Error), &command_tx)
            .await;
        assert_eq!(connection.current.video_id.as_deref(), Some("b"));

        // The player stops the old video. A `Next` waits for what follows "b".
        let (mut connection, command_tx, _rx) = resolving_after_a(&["b"]).await;
        let next = Incoming::Command(LoungeCommand::Next);
        let _ = connection.dispatch(next, &command_tx).await;
        let _ = connection
            .process_event(idle(Some("a"), IdleReason::Cancelled), &command_tx)
            .await;
        assert!(connection.current.queue.next_pending);

        // The remote restarts "a", and the old playback ends first.
        let (mut connection, command_tx, mut commands) = resolving_after_a(&["a", "c"]).await;
        for event in [
            PlaybackEvent::Report(report(Some("a"), PlayerState::Playing, None)),
            idle(Some("a"), IdleReason::Finished),
        ] {
            let _ = connection.process_event(event, &command_tx).await;
        }
        assert!(commands.try_recv().is_err(), "the restart was not skipped");

        // Once it plays, its end does advance.
        for event in [
            commands_done(2, false),
            PlaybackEvent::Report(report(Some("a"), PlayerState::Playing, None)),
            idle(Some("a"), IdleReason::Finished),
        ] {
            let _ = connection.process_event(event, &command_tx).await;
        }
        assert_eq!(commands.try_recv(), Ok(LoungeCommand::Next));
    }

    #[tokio::test]
    async fn a_video_that_fails_to_resolve_is_withdrawn_unless_replaced() {
        let (mut connection, command_tx, _rx) = resolving_after_a(&["b"]).await;
        let _ = connection
            .process_event(commands_done(1, true), &command_tx)
            .await;
        assert_eq!(connection.current.video_id.as_deref(), Some("b"));
        let _ = connection
            .process_event(commands_done(2, true), &command_tx)
            .await;
        assert_eq!(connection.current.video_id, None);
    }

    #[tokio::test]
    async fn a_stop_before_the_selected_video_starts_clears_now_playing() {
        let (mut connection, command_tx, _rx) = resolving_after_a(&["b"]).await;
        let stop = Incoming::Command(LoungeCommand::Stop);
        let _ = connection.dispatch(stop, &command_tx).await;
        assert_eq!(connection.current.video_id, None);

        // The hub was told to load "b", and a Cast sender stops it before any
        // report names it.
        let (mut connection, command_tx, _rx) = resolving_after_a(&["b"]).await;
        for event in [commands_done(2, false), idle(None, IdleReason::Cancelled)] {
            let _ = connection.process_event(event, &command_tx).await;
        }
        assert_eq!(connection.current.video_id, None);
    }

    #[tokio::test]
    async fn a_cast_stop_while_a_remote_selection_resolves_stops_it() {
        let (mut connection, command_tx, mut commands) = resolving_after_a(&["b", "c"]).await;
        let stopped = || idle(None, IdleReason::Cancelled);
        let _ = connection.process_event(stopped(), &command_tx).await;
        assert_eq!(commands.try_recv(), Ok(LoungeCommand::Stop));
        assert_eq!(connection.current.video_id, None);

        // Also if the hub never had more than a Cast LOAD that still resolves.
        let mut connection = test_connection();
        let (command_tx, mut commands) = mpsc::channel(8);
        let cast_load = PlaybackEvent::Loaded {
            load: 1,
            video_id: "a".into(),
            start_time: 0.0,
        };
        let _ = connection.process_event(cast_load, &command_tx).await;
        let selection = Incoming::Command(set_playlist(&["b"], 0));
        let _ = connection.dispatch(selection, &command_tx).await;
        let _ = connection.process_event(stopped(), &command_tx).await;
        assert!(commands.try_recv().is_ok() && commands.try_recv().is_ok());
        assert_eq!(commands.try_recv(), Ok(LoungeCommand::Stop));

        // A stop the remote sent before its new selection is not the sender's.
        let (mut connection, command_tx, mut commands) = resolving_after_a(&["b"]).await;
        for command in [LoungeCommand::Stop, set_playlist(&["d"], 0)] {
            let _ = connection
                .dispatch(Incoming::Command(command), &command_tx)
                .await;
            commands.recv().await.unwrap();
        }
        let _ = connection.process_event(stopped(), &command_tx).await;
        assert!(commands.try_recv().is_err());
        assert_eq!(connection.current.video_id.as_deref(), Some("d"));
    }

    #[tokio::test]
    async fn a_stop_outside_the_lounge_ends_a_pending_next() {
        // A Cast sender's stop, and one made at the player itself.
        for content_id in [None, Some("b")] {
            let (mut connection, command_tx, mut commands) = resolving_after_a(&["b"]).await;
            let _ = connection
                .process_event(commands_done(2, false), &command_tx)
                .await;
            let next = Incoming::Command(LoungeCommand::Next);
            let _ = connection.dispatch(next, &command_tx).await;
            let mut queue = crate::QueueState::default();
            queue.advance(&set_playlist(&["b"], 0));
            queue.advance(&commands.try_recv().unwrap());

            let _ = connection
                .process_event(idle(content_id, IdleReason::Cancelled), &command_tx)
                .await;
            assert_eq!(connection.current.video_id, None);
            let add = LoungeCommand::AddVideo {
                video_id: "c".into(),
            };
            let _ = connection
                .dispatch(Incoming::Command(add), &command_tx)
                .await;
            assert_eq!(connection.current.queue.current_index, 0);
            // Another stop could end a LOAD the sender sent since.
            while let Ok(command) = commands.try_recv() {
                assert!(!matches!(
                    queue.advance(&command),
                    crate::QueueAction::Load { .. } | crate::QueueAction::Stop
                ));
            }
            assert_eq!(queue.video_ids, ["b", "c"]);
        }
    }

    #[tokio::test]
    async fn the_stop_after_a_failed_resolve_keeps_a_pending_next() {
        let (mut connection, command_tx, mut commands) = resolving_after_a(&["b"]).await;
        let next = Incoming::Command(LoungeCommand::Next);
        let _ = connection.dispatch(next, &command_tx).await;
        // The hub reports the stop, and then so does the player.
        for event in [
            commands_done(2, true),
            idle(None, IdleReason::Cancelled),
            idle(None, IdleReason::Cancelled),
        ] {
            let _ = connection.process_event(event, &command_tx).await;
        }
        let add = LoungeCommand::AddVideo {
            video_id: "c".into(),
        };
        let _ = connection
            .dispatch(Incoming::Command(add.clone()), &command_tx)
            .await;
        assert_eq!(connection.current.video_id.as_deref(), Some("c"));
        assert_eq!(commands.try_recv(), Ok(LoungeCommand::Next));
        assert_eq!(commands.try_recv(), Ok(add));
    }

    #[tokio::test]
    async fn the_end_of_the_video_a_failed_cast_load_interrupted_is_no_stop() {
        // The LOAD fails in this app, or later in the hub.
        for failure in [Some(IdleReason::Error), None] {
            let (mut connection, command_tx, _commands) = resolving_after_a(&["a"]).await;
            for event in [
                commands_done(2, false),
                PlaybackEvent::Report(report(Some("a"), PlayerState::Playing, None)),
                PlaybackEvent::Loaded {
                    load: 1,
                    video_id: "b".into(),
                    start_time: 0.0,
                },
            ] {
                let _ = connection.process_event(event, &command_tx).await;
            }
            let next = Incoming::Command(LoungeCommand::Next);
            let _ = connection.dispatch(next, &command_tx).await;
            for event in [
                PlaybackEvent::LoadEnded { load: 1, failure },
                idle(Some("a"), IdleReason::Cancelled),
                idle(None, IdleReason::Error),
            ] {
                let _ = connection.process_event(event, &command_tx).await;
                let shown = connection.current.state.as_ref();
                let reason = shown.and_then(|state| state.idle_reason);
                assert_ne!(reason, Some(IdleReason::Cancelled));
            }
            assert!(connection.current.queue.next_pending, "{failure:?}");
        }
    }

    #[tokio::test]
    async fn nothing_starts_after_a_stop_the_hub_has_not_reported() {
        let remove = || Incoming::RemoveVideo {
            video_id: Some("b".into()),
            index: None,
        };
        let playing = || PlaybackEvent::Report(report(Some("b"), PlayerState::Playing, None));
        for removes in [true, false] {
            let (mut connection, command_tx, mut commands) = resolving_after_a(&["b", "c"]).await;
            let mut queue = crate::QueueState::default();
            queue.advance(&set_playlist(&["b", "c"], 0));
            for event in [commands_done(2, false), playing()] {
                let _ = connection.process_event(event, &command_tx).await;
            }
            let stop = Incoming::Command(LoungeCommand::Stop);
            let _ = connection.dispatch(stop, &command_tx).await;
            assert_eq!(commands.try_recv(), Ok(LoungeCommand::Stop));
            // Reports sent before the stop.
            let _ = connection.process_event(playing(), &command_tx).await;
            assert_eq!(connection.current.video_id, None);
            if removes {
                let _ = connection.dispatch(remove(), &command_tx).await;
            } else {
                let _ = connection
                    .process_event(idle(Some("b"), IdleReason::Finished), &command_tx)
                    .await;
            }
            while let Ok(command) = commands.try_recv() {
                assert!(!matches!(
                    queue.advance(&command),
                    crate::QueueAction::Load { .. } | crate::QueueAction::Stop
                ));
            }
            assert_eq!(connection.current.video_id, None);
        }
    }

    #[tokio::test]
    async fn removing_the_last_video_after_it_ended_starts_no_other() {
        for reason in [IdleReason::Finished, IdleReason::Cancelled] {
            let (mut connection, command_tx, mut commands) = resolving_after_a(&["a", "b"]).await;
            let mut queue = crate::QueueState::default();
            queue.advance(&set_playlist(&["a", "b"], 0));
            let mut sent = Vec::new();
            for event in [LoungeCommand::Next].map(Incoming::Command) {
                let _ = connection.dispatch(event, &command_tx).await;
            }
            for event in [
                commands_done(3, false),
                PlaybackEvent::Report(report(Some("b"), PlayerState::Playing, None)),
                idle(Some("b"), reason),
            ] {
                let _ = connection.process_event(event, &command_tx).await;
            }
            let remove = Incoming::RemoveVideo {
                video_id: Some("b".into()),
                index: None,
            };
            let _ = connection.dispatch(remove, &command_tx).await;
            while let Ok(command) = commands.try_recv() {
                sent.push(queue.advance(&command));
            }
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[1], crate::QueueAction::Edited, "{reason:?}");
            assert_eq!(connection.current.queue.video_ids, ["a"]);
            assert!(connection.current.has_previous(), "Previous plays a");
            assert_eq!(queue.current_index, connection.current.queue.current_index);
        }
    }

    #[tokio::test]
    async fn a_transient_post_failure_is_retried_on_the_same_bind() {
        let server = MockServer::start().await;
        mount_posts(&server, ResponseTemplate::new(500), Some(2)).await;
        mount_posts(&server, ResponseTemplate::new(200), None).await;
        mount_polls(&server, r#"[[5,["pause"]]]"#).await;

        let mut running = run_connection(bound_connection(&server));
        assert_eq!(running.next_command().await, LoungeCommand::Pause);

        let posts: Vec<_> = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.method.as_str() == "POST")
            .map(|request| (request.url.query().unwrap().to_owned(), request.body))
            .collect();
        assert_eq!(posts.len(), 3);
        assert!(posts.iter().all(|post| *post == posts[0]));
    }

    #[tokio::test]
    async fn a_transient_poll_failure_is_retried_on_the_same_bind() {
        for failure in [
            ResponseTemplate::new(502),
            // The connection broke inside a frame.
            ResponseTemplate::new(200).set_body_string("15\n[[5,[\"pau"),
        ] {
            let server = MockServer::start().await;
            mount_posts(&server, ResponseTemplate::new(200), None).await;
            Mock::given(method("GET"))
                .respond_with(failure)
                .up_to_n_times(2)
                .mount(&server)
                .await;
            mount_polls(&server, r#"[[5,["pause"]]]"#).await;

            let mut running = run_connection(bound_connection(&server));
            assert_eq!(running.next_command().await, LoungeCommand::Pause);
            assert_eq!(new_binds(&server).await, 0);
        }
    }

    /// How many requests opened a bind.
    async fn new_binds(server: &MockServer) -> usize {
        let requests = server.received_requests().await.unwrap();
        let opens = |request: &&wiremock::Request| {
            (request.url.query_pairs()).any(|(key, value)| key == "RID" && value == "1")
        };
        requests.iter().filter(opens).count()
    }

    #[tokio::test]
    async fn a_poll_that_is_not_held_open_is_not_repeated_at_once() {
        let server = MockServer::start().await;
        mount_posts(&server, ResponseTemplate::new(200), None).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let _running = run_connection(bound_connection(&server));
        tokio::time::sleep(RETRY_DELAY * 2).await;
        let requests = server.received_requests().await.unwrap();
        let polls = (requests.iter())
            .filter(|request| request.method.as_str() == "GET")
            .count();
        assert!((1..=3).contains(&polls), "{polls} polls");
    }

    #[tokio::test]
    async fn a_bind_whose_opening_batch_stalls_is_replaced_at_once() {
        let server = MockServer::start().await;
        let stalled = ResponseTemplate::new(200).set_delay(Duration::from_secs(60));
        mount_posts(&server, stalled, None).await;
        let mut connection = bound_connection(&server);
        connection.http = reqwest::Client::builder()
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let _running = run_connection(connection);
        tokio::time::timeout(Duration::from_secs(10), async {
            while new_binds(&server).await == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a new bind was opened");
        assert_eq!(posted_forms(&server).await.len(), 2, "the batch, the bind");
    }

    #[test]
    fn rebinding_slows_down_up_to_a_limit() {
        let mut delay = REBIND_DELAY;
        let delays: Vec<u64> = std::iter::repeat_with(|| {
            let current = delay.as_secs();
            delay = next_rebind_delay(delay);
            current
        })
        .take(6)
        .collect();
        assert_eq!(delays, [2, 4, 8, 16, 30, 30]);
    }

    #[test]
    fn messages_queued_behind_a_batch_in_flight_share_one_post() {
        let mut connection = test_connection();
        let player = PlayerState::Playing;
        connection.enqueue(&[Outbound::NowPlaying, Outbound::NowPlayingShorts]);
        connection.enqueue(&[Outbound::State(report(None, player, None))]);
        connection.enqueue(&[Outbound::HasPreviousNext, Outbound::Volume(None)]);
        let posts: Vec<_> = (connection.outbox.iter())
            .map(|post| form(&post.body()))
            .collect();
        assert_eq!(posts.len(), 2);
        assert_eq!((&*posts[0]["count"], &*posts[0]["ofs"]), ("2", "0"));
        assert_eq!((&*posts[1]["count"], &*posts[1]["ofs"]), ("3", "2"));
        assert_eq!(posts[1]["req0__sc"], "onStateChange");
        assert_eq!(posts[1]["req1__sc"], "onHasPreviousNextChanged");
        assert_eq!(posts[1]["req2__sc"], "onVolumeChanged");

        connection.confirm_post();
        assert!(connection.pending_has_previous_next);
        connection.confirm_post();
        assert!(!connection.pending_has_previous_next);
        connection.enqueue(&[Outbound::NowPlaying]);
        assert_eq!(connection.outbox[0].ofs, 5);
    }

    #[test]
    fn a_waiting_batch_lists_the_queue_once() {
        let mut connection = after_commands(&[set_playlist(&["a", "b", "c"], 0)]);
        connection.outbox.clear();
        for _ in 0..4 {
            connection.enqueue(&[Outbound::NowPlaying]);
        }
        connection.enqueue(&[Outbound::HasPreviousNext]);
        let lists: Vec<Vec<_>> = (connection.outbox.iter())
            .map(|post| {
                let mut lists: Vec<_> = form(&post.body())
                    .into_iter()
                    .filter(|(key, _)| key.ends_with("_mdxExpandedReceiverVideoIdList"))
                    .collect();
                lists.sort();
                lists
            })
            .collect();
        let list = |key: &str| vec![(key.to_owned(), "a,b,c".to_owned())];
        assert_eq!(
            lists,
            [
                list("req0_mdxExpandedReceiverVideoIdList"),
                list("req2_mdxExpandedReceiverVideoIdList")
            ]
        );
        let waiting = form(&connection.outbox[1].body());
        assert_eq!(waiting["req1_currentIndex"], "0");
        assert_eq!(waiting["req3__sc"], "onHasPreviousNextChanged");

        // A `nowPlaying` without a list also replaces the one before it.
        connection.handle_internal(&Incoming::Command(set_playlist(&["d"], 0)));
        for _ in 0..2 {
            connection.enqueue(&[Outbound::NowPlaying]);
            let body = connection.outbox[1].body();
            assert!(!body.contains(QUEUE_LIST_FIELD), "{body}");
        }
        let waiting = form(&connection.outbox[1].body());
        assert_eq!(waiting["req2_currentIndex"], "0");
        assert_eq!(waiting["req5_videoId"], "d");
    }

    #[test]
    fn positions_and_indexes_from_the_remote_are_checked() {
        let parse = |json: &str| parse_message(&serde_json::from_str::<Vec<Value>>(json).unwrap());
        for time in ["\"NaN\"", "\"inf\"", "\"-5\"", "-5", "null"] {
            for command in [
                format!(r#"["setPlaylist",{{"videoIds":"a","currentTime":{time}}}]"#),
                format!(r#"["setVideo",{{"videoId":"a","currentTime":{time}}}]"#),
                format!(r#"["seekTo",{{"currentTime":{time}}}]"#),
            ] {
                let Incoming::Command(
                    LoungeCommand::SetPlaylist { current_time, .. }
                    | LoungeCommand::SetVideo { current_time, .. }
                    | LoungeCommand::Seek(current_time),
                ) = parse(&command)
                else {
                    panic!("{command}");
                };
                assert_eq!(current_time, 0.0, "{command}");
            }
        }
        for falsy in ["0", "\"\"", "null"] {
            let seek = parse(&format!(
                r#"["seekTo",{{"currentTime":{falsy},"newTime":"9"}}]"#
            ));
            assert!(matches!(seek, Incoming::Command(LoungeCommand::Seek(9.0))));
        }
        for index in ["", r#","currentIndex":"-1""#] {
            let set = parse(&format!(
                r#"["setPlaylist",{{"videoIds":"a,b","videoId":"b","listId":""{index}}}]"#
            ));
            let Incoming::Command(set) = set else {
                panic!("setPlaylist was ignored");
            };
            assert_eq!(set, set_playlist(&["a", "b"], 1));
        }
    }

    #[test]
    fn now_playing_echoes_only_the_credential_in_use() {
        let mut set = set_playlist(&["a", "b"], 0);
        let LoungeCommand::SetPlaylist { ctt, list_id, .. } = &mut set else {
            unreachable!();
        };
        *ctt = Some(" secret-ctt ".into());
        *list_id = Some("list".into());
        let mut connection = after_commands(&[set]);
        let now_playing = |connection: &LoungeConnection| {
            let batch = [Outbound::NowPlaying];
            form(&form_body(&batch, 0, &connection.current, "", ""))
        };
        assert_eq!(now_playing(&connection)["req0_ctt"], "secret-ctt");
        let summary = Outbound::NowPlaying.summary(&connection.current);
        assert!(!summary.contains("secret"), "{summary}");

        connection.handle_internal(&Incoming::Command(LoungeCommand::UpdatePlaylist {
            video_ids: vec!["a".into()],
            list_id: Some("other".into()),
        }));
        assert!(!now_playing(&connection).contains_key("req0_ctt"));
    }

    #[test]
    fn a_video_that_failed_is_not_reported_as_playable() {
        for (reason, expected) in [(IdleReason::Error, "ERROR"), (IdleReason::Finished, "OK")] {
            let state = Outbound::State(report(None, PlayerState::Idle, Some(reason)));
            let values = form(&form_body(&[state], 0, &CurrentMedia::default(), "", ""));
            assert_eq!(values["req0_playabilityStatus"], expected);
        }
    }

    #[tokio::test]
    async fn a_failed_token_refresh_keeps_the_token_and_is_tried_again_soon() {
        let mut connection = test_connection();
        connection.lounge_token = "current".into();
        let url = connection.bind_url.clone();
        let (identity_tx, identity) = watch::channel(None);
        connection.apply_token(Err(LoungeError::Protocol("refused")), &identity_tx);
        assert_eq!(connection.lounge_token, "current");
        assert_eq!(connection.bind_url, url);
        assert!(!identity.has_changed().unwrap());
        let delay = connection.token_refresh_at - tokio::time::Instant::now();
        assert!(delay <= MIN_TOKEN_REFRESH, "{delay:?}");
        assert!(delay > MIN_TOKEN_REFRESH / 2, "{delay:?}");
    }

    #[tokio::test]
    async fn an_endless_response_is_given_up() {
        let server = MockServer::start().await;
        let body = vec![b' '; MAX_BODY_LENGTH + 1];
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&server)
            .await;
        let error = fetch(reqwest::Client::new().get(server.uri()))
            .await
            .unwrap_err();
        assert!(matches!(error, LoungeError::Framing(_)), "{error}");
        assert!(!error.is_rejection());
    }

    #[tokio::test]
    async fn a_cast_load_ends_the_wait_for_the_report_of_an_earlier_stop() {
        let (mut connection, command_tx, mut commands) = resolving_after_a(&["b"]).await;
        let stop = Incoming::Command(LoungeCommand::Stop);
        let _ = connection.dispatch(stop, &command_tx).await;
        // `Loaded` drops the queued report of that stop.
        let loaded = PlaybackEvent::Loaded {
            load: 1,
            video_id: "c".into(),
            start_time: 0.0,
        };
        let _ = connection.process_event(loaded, &command_tx).await;
        let select = Incoming::Command(set_playlist(&["d"], 0));
        let _ = connection.dispatch(select, &command_tx).await;
        while commands.try_recv().is_ok() {}
        // A Cast STOP while "d" resolves.
        let _ = connection
            .process_event(idle(None, IdleReason::Cancelled), &command_tx)
            .await;
        assert_eq!(commands.try_recv(), Ok(LoungeCommand::Stop));
        assert_eq!(connection.current.video_id, None);
    }

    #[tokio::test]
    async fn a_video_cleared_by_a_late_stop_report_is_shown_once_it_plays() {
        let (mut connection, command_tx, _commands) = resolving_after_a(&["b"]).await;
        for event in [
            commands_done(2, false),
            // About "a": the hub starts "b" after it.
            idle(None, IdleReason::Cancelled),
            PlaybackEvent::Report(report(Some("b"), PlayerState::Playing, None)),
        ] {
            let _ = connection.process_event(event, &command_tx).await;
        }
        assert_eq!(connection.current.video_id.as_deref(), Some("b"));
    }

    #[tokio::test]
    async fn a_video_that_plays_on_after_an_error_is_shown_again_and_advances() {
        let (mut connection, command_tx, mut commands) = resolving_after_a(&["b", "c"]).await;
        let playing = || PlaybackEvent::Report(report(Some("b"), PlayerState::Playing, None));
        for event in [
            commands_done(2, false),
            playing(),
            idle(Some("b"), IdleReason::Error),
            PlaybackEvent::Report(report(Some("b"), PlayerState::Paused, None)),
        ] {
            let _ = connection.process_event(event, &command_tx).await;
        }
        assert_eq!(connection.current.video_id, None);

        let _ = connection.process_event(playing(), &command_tx).await;
        assert_eq!(connection.current.video_id.as_deref(), Some("b"));
        assert!(connection
            .outbox
            .back()
            .unwrap()
            .body()
            .contains("nowPlaying"));

        let _ = connection
            .process_event(idle(Some("b"), IdleReason::Finished), &command_tx)
            .await;
        assert_eq!(commands.try_recv(), Ok(LoungeCommand::Next));
    }

    #[tokio::test]
    async fn a_screen_refused_during_a_session_is_replaced() {
        // The server refuses the bind, or only the renewal of the token.
        for (post, renews) in [(401, false), (200, true)] {
            let server = MockServer::start().await;
            mount_new_screen(&server).await;
            mount_posts(&server, ResponseTemplate::new(post), None).await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
                .mount(&server)
                .await;

            let dir = std::env::temp_dir().join(format!("vibecast-lounge-{}", new_cpn()));
            std::fs::create_dir_all(&dir).unwrap();
            let mut connection = bound_connection(&server);
            connection.screen_id = "old-screen".into();
            connection.screen_path = dir.join("screen.json");
            connection.bind_url.query_pairs_mut().extend_pairs([
                ("id", "old-device"),
                ("screenIdSecret", "old-secret"),
                ("loungeIdToken", "old-token"),
            ]);
            if renews {
                connection.token_refresh_at = tokio::time::Instant::now();
            }
            let path = connection.screen_path.clone();
            let mut running = run_connection(connection);

            assert_eq!(running.next_command().await, LoungeCommand::Pause);
            let identity = running.identity.borrow().clone().unwrap();
            assert_eq!(identity.screen_id, "new-screen");
            let stored = load_screen(&path).await.unwrap();
            assert_eq!(stored.screen_id, "new-screen");
            assert_eq!(stored.device_id, identity.device_id);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// Refuses every stored screen, and pairs "new-screen".
    async fn mount_new_screen(server: &MockServer) {
        let token_path = "/api/lounge/pairing/get_lounge_token_batch";
        Mock::given(path(token_path))
            .and(wiremock::matchers::body_string_contains("new-screen"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "screens": [{"screenId": "new-screen", "loungeToken": "new-token"}]
            })))
            .mount(server)
            .await;
        Mock::given(path(token_path))
            .respond_with(ResponseTemplate::new(404))
            .mount(server)
            .await;
        Mock::given(path("/api/lounge/pairing/generate_screen_id"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "screenId": "new-screen", "screenIdSecret": "new-secret"
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(query_param("screenIdSecret", "new-secret"))
            .and(query_param("loungeIdToken", "new-token"))
            .and(query_param("RID", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_string(frame(
                r#"[[0,["c","NEW-SID"]],[1,["S","NEW-GSID"]],[2,["pause"]]]"#,
            )))
            .mount(server)
            .await;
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
        let ytm = lounge_headers(&receiver, "2DB7CC49");
        assert_eq!(ytm["cast-app-id"], "2DB7CC49");

        let fallback = lounge_headers(&receiver, "");
        assert_eq!(fallback["cast-app-id"], crate::APP_IDS[0]);
    }
}

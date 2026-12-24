//! SponsorBlock segment lookup and per-video skip state.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::sync::{oneshot, Mutex};
use url::Url;
use vibecast_sdk::{
    try_read_body_bounded, BodyError, PlaybackState, PlayerState, SettingDescriptor, SettingKey,
    SettingScope, SettingsSnapshot,
};

use crate::plausible_progress;

const API_ENDPOINT: &str = "https://sponsor.ajay.app/api/skipSegments";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
/// Limit on one response, which holds the segments of every video with the
/// same hash prefix.
const MAX_BODY_LENGTH: usize = 4 * 1024 * 1024;
/// How far a video can play after a stall before its player reports it.
const RESUME_REPORT_DELAY_SECONDS: f64 = 2.0;
/// A skip lands at least this long before the end of the video. The stream can
/// be a little shorter than reported, and a UPnP speaker may refuse a seek past
/// its end, which would stop the queue instead of playing its next video.
const END_MARGIN_SECONDS: f64 = 1.0;

const ENABLED_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_enabled");
const ENABLED_DEFAULT: bool = false;
const SPONSOR_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_sponsor");
const SELF_PROMO_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_selfpromo");
const INTERACTION_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_interaction");
const INTRO_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_intro");
const OUTRO_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_outro");
const PREVIEW_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_preview");
const HOOK_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_hook");
const MUSIC_OFFTOPIC_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_music_offtopic");
const FILLER_KEY: SettingKey<bool> = SettingKey::new("sponsorblock_filler");

struct CategorySetting {
    key: SettingKey<bool>,
    category: &'static str,
    label: &'static str,
    description: &'static str,
    default: bool,
}

const CATEGORY_SETTINGS: &[CategorySetting] = &[
    CategorySetting {
        key: SPONSOR_KEY,
        category: "sponsor",
        label: "Sponsors",
        description: "Paid promotions, referrals, and direct advertisements.",
        default: true,
    },
    CategorySetting {
        key: SELF_PROMO_KEY,
        category: "selfpromo",
        label: "Unpaid self-promotion",
        description: "Promotions for the creator's own products or services.",
        default: false,
    },
    CategorySetting {
        key: INTERACTION_KEY,
        category: "interaction",
        label: "Interaction reminders",
        description: "Requests to like, subscribe, or follow.",
        default: false,
    },
    CategorySetting {
        key: INTRO_KEY,
        category: "intro",
        label: "Intros",
        description: "Intermission and introductory animations without content.",
        default: false,
    },
    CategorySetting {
        key: OUTRO_KEY,
        category: "outro",
        label: "Outros",
        description: "Endcards, credits, and concluding material without content.",
        default: false,
    },
    CategorySetting {
        key: PREVIEW_KEY,
        category: "preview",
        label: "Previews and recaps",
        description: "Previews of upcoming content and recaps of earlier content.",
        default: false,
    },
    CategorySetting {
        key: HOOK_KEY,
        category: "hook",
        label: "Hooks",
        description: "Opening clips used to hook viewers before the main content.",
        default: false,
    },
    CategorySetting {
        key: MUSIC_OFFTOPIC_KEY,
        category: "music_offtopic",
        label: "Non-music sections",
        description: "Non-music sections in music videos.",
        default: false,
    },
    CategorySetting {
        key: FILLER_KEY,
        category: "filler",
        label: "Filler",
        description: "Tangents and filler that are not essential to the content.",
        default: false,
    },
];

pub(crate) fn setting_descriptors() -> Vec<SettingDescriptor> {
    let mut settings = Vec::with_capacity(CATEGORY_SETTINGS.len() + 1);
    settings.push(SettingDescriptor::Boolean {
        key: ENABLED_KEY.as_str().to_owned(),
        label: "SponsorBlock".to_owned(),
        description: Some(
            "Automatically skip selected community-submitted segments. Changes apply from the \
             next video."
                .to_owned(),
        ),
        scope: SettingScope::AppPlayer,
        default: ENABLED_DEFAULT,
    });
    settings.extend(
        CATEGORY_SETTINGS
            .iter()
            .map(|setting| SettingDescriptor::Boolean {
                key: setting.key.as_str().to_owned(),
                label: setting.label.to_owned(),
                description: Some(setting.description.to_owned()),
                scope: SettingScope::AppPlayer,
                default: setting.default,
            }),
    );
    settings
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SponsorBlockConfig {
    enabled: bool,
    categories: Vec<&'static str>,
}

impl SponsorBlockConfig {
    fn from_snapshot(snapshot: &SettingsSnapshot) -> Self {
        Self::from_settings(|key, default| bool_setting(snapshot, key, default))
    }

    /// `read` takes a setting's key and default.
    fn from_settings(read: impl Fn(SettingKey<bool>, bool) -> bool) -> Self {
        let enabled = read(ENABLED_KEY, ENABLED_DEFAULT);
        let categories = CATEGORY_SETTINGS
            .iter()
            .filter(|setting| read(setting.key, setting.default))
            .map(|setting| setting.category)
            .collect();
        Self {
            enabled,
            categories,
        }
    }
}

fn bool_setting(snapshot: &SettingsSnapshot, key: SettingKey<bool>, default: bool) -> bool {
    snapshot
        .get(key)
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "invalid SponsorBlock setting; using its default");
            None
        })
        .unwrap_or(default)
}

#[derive(Clone)]
pub(crate) struct SponsorBlock {
    http: reqwest::Client,
    endpoint: String,
    request_timeout: Duration,
    active: Arc<Mutex<ActiveVideo>>,
}

impl SponsorBlock {
    pub(crate) fn new(http: reqwest::Client) -> Self {
        Self {
            http,
            endpoint: API_ENDPOINT.to_owned(),
            request_timeout: REQUEST_TIMEOUT,
            active: Arc::new(Mutex::new(ActiveVideo::default())),
        }
    }

    #[cfg(test)]
    fn with_endpoint(http: reqwest::Client, endpoint: String) -> Self {
        Self {
            endpoint,
            ..Self::new(http)
        }
    }

    #[cfg(test)]
    fn with_endpoint_and_timeout(
        http: reqwest::Client,
        endpoint: String,
        request_timeout: Duration,
    ) -> Self {
        Self {
            request_timeout,
            ..Self::with_endpoint(http, endpoint)
        }
    }

    /// Starts looking up `video_id`'s segments in the background, so a slow
    /// lookup never delays playback. The settings apply to the whole video.
    pub(crate) fn prepare(&self, video_id: &str, snapshot: &SettingsSnapshot) -> PreparedSegments {
        self.prepare_with_config(video_id, SponsorBlockConfig::from_snapshot(snapshot))
    }

    fn prepare_with_config(&self, video_id: &str, config: SponsorBlockConfig) -> PreparedSegments {
        if !config.enabled || config.categories.is_empty() {
            return PreparedSegments::default();
        }

        let (mut segments_tx, lookup) = oneshot::channel();
        let this = self.clone();
        let video_id = video_id.to_owned();
        tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                // The video was superseded: nobody waits for its segments.
                () = segments_tx.closed() => return,
                result = this.fetch(&video_id, &config.categories) => result,
            };
            match result {
                Ok(segments) => {
                    let _ = segments_tx.send(segments);
                }
                Err(error) => {
                    tracing::warn!(%error, "SponsorBlock lookup failed; continuing without skips");
                }
            }
        });
        PreparedSegments {
            lookup: Some(lookup),
        }
    }

    /// Makes `content_id` the video whose playback reports are checked for
    /// skips. Its segments apply once their lookup completes.
    pub(crate) async fn activate(
        &self,
        prepared: PreparedSegments,
        content_id: Option<&str>,
        start_time: f64,
    ) {
        *self.active.lock().await = ActiveVideo {
            content_id: content_id.map(str::to_owned),
            lookup: prepared.lookup,
            ..ActiveVideo::new(Vec::new(), start_time)
        };
    }

    #[cfg(test)]
    pub(crate) async fn activate_for_test(&self, content_id: &str, segments: &[(f64, f64)]) {
        let segments = segments
            .iter()
            .map(|(start, end)| Segment {
                start: *start,
                end: *end,
            })
            .collect();
        *self.active.lock().await = ActiveVideo {
            content_id: Some(content_id.to_owned()),
            ..ActiveVideo::new(segments, 0.0)
        };
    }

    #[cfg(test)]
    pub(crate) async fn active_video_id(&self) -> Option<String> {
        self.active.lock().await.content_id.clone()
    }

    /// Where to seek if `state` just entered a segment of the active video.
    /// Reports for any other video are ignored.
    pub(crate) async fn skip_target(&self, state: &PlaybackState) -> Option<f64> {
        if !state.current_time.is_finite() {
            return None;
        }
        let mut active = self.active.lock().await;
        if state.content_id.is_none() || state.content_id != active.content_id {
            return None;
        }
        active.poll_lookup();
        let end = active.skip_target(state.player_state, state.current_time, Instant::now())?;
        let latest = state.duration.unwrap_or(f64::INFINITY) - END_MARGIN_SECONDS;
        Some(end.min(latest)).filter(|target| *target > state.current_time)
    }

    async fn fetch(
        &self,
        video_id: &str,
        categories: &[&str],
    ) -> Result<Vec<Segment>, SponsorBlockError> {
        let mut url = Url::parse(&self.endpoint)?;
        url.path_segments_mut()
            .map_err(|_| SponsorBlockError::InvalidEndpoint)?
            .push(&hash_prefix(video_id));
        {
            let mut query = url.query_pairs_mut();
            for category in categories {
                query.append_pair("category", category);
            }
            query
                .append_pair("actionType", "skip")
                .append_pair("service", "YouTube");
        }

        let response = self
            .http
            .get(url)
            .timeout(self.request_timeout)
            .send()
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        let body = try_read_body_bounded(response.error_for_status()?, MAX_BODY_LENGTH).await?;
        let videos: Vec<ApiVideo> = serde_json::from_slice(&body)?;
        let requested_categories = categories.iter().copied().collect::<HashSet<_>>();
        let segments = videos
            .into_iter()
            .find(|video| video.video_id == video_id)
            .map(|video| normalize_segments(video.segments, &requested_categories))
            .unwrap_or_default();
        Ok(segments)
    }
}

/// The segment lookup for one video. `lookup` is `None` when SponsorBlock is
/// off or no category is selected.
#[derive(Debug, Default)]
pub(crate) struct PreparedSegments {
    lookup: Option<oneshot::Receiver<Vec<Segment>>>,
}

#[derive(Debug, Default)]
struct ActiveVideo {
    content_id: Option<String>,
    lookup: Option<oneshot::Receiver<Vec<Segment>>>,
    segments: Vec<Segment>,
    last_playback: Option<PlaybackSample>,
    /// Where the stretch not yet checked for segments begins, if before
    /// `last_playback`. Only a playing report made after the lookup checks
    /// it. It begins before 0 for a video played from the start, so a segment
    /// at 0 is skipped too. A seek drops it.
    unchecked_from: Option<f64>,
}

impl ActiveVideo {
    fn new(segments: Vec<Segment>, start_time: f64) -> Self {
        // Playing from the beginning skips a segment starting at 0, while
        // resuming inside a segment is respected.
        let unchecked_from = if start_time > 0.0 {
            start_time
        } else {
            f64::NEG_INFINITY
        };
        Self {
            content_id: None,
            lookup: None,
            segments,
            last_playback: Some(PlaybackSample {
                player_state: PlayerState::Buffering,
                current_time: start_time.max(0.0),
                observed_at: Instant::now(),
                lag: 0.0,
            }),
            unchecked_from: Some(unchecked_from),
        }
    }

    /// Takes over the segments of a completed lookup.
    fn poll_lookup(&mut self) {
        let Some(lookup) = &mut self.lookup else {
            return;
        };
        match lookup.try_recv() {
            Ok(segments) => self.segments = segments,
            Err(oneshot::error::TryRecvError::Empty) => return,
            // The lookup failed: play without skips.
            Err(oneshot::error::TryRecvError::Closed) => {}
        }
        self.lookup = None;
    }

    fn skip_target(
        &mut self,
        player_state: PlayerState,
        current_time: f64,
        observed_at: Instant,
    ) -> Option<f64> {
        let last = self.last_playback?;
        // `Idle` says nothing about the position. The hub also repeats the last
        // position when something else changed (e.g. the volume); timing the
        // next one from the repeat would make it look like a seek. While a video
        // loads, the browser player's position is not the start position yet.
        if player_state == PlayerState::Idle
            || (last.player_state == player_state
                && (last.current_time == current_time || player_state == PlayerState::Buffering))
        {
            return None;
        }
        let elapsed = observed_at
            .saturating_duration_since(last.observed_at)
            .as_secs_f64();
        let playable = match last.player_state {
            PlayerState::Paused => last.lag,
            PlayerState::Buffering => elapsed.min(RESUME_REPORT_DELAY_SECONDS),
            _ => elapsed,
        };
        // The hub reports a pause at the last known position, and the player
        // then reports where it really paused.
        let repeats_position = player_state == PlayerState::Paused
            && last.player_state == PlayerState::Playing
            && last.current_time == current_time;
        self.last_playback = Some(PlaybackSample {
            player_state,
            current_time,
            observed_at,
            lag: if repeats_position { elapsed } else { 0.0 },
        });

        let media_elapsed = current_time - last.current_time;
        if !plausible_progress(media_elapsed, playable) {
            // A seek: respect where the user went.
            self.unchecked_from = None;
            return None;
        }
        let previous_time = *self.unchecked_from.get_or_insert(last.current_time);
        if player_state != PlayerState::Playing || self.lookup.is_some() {
            return None;
        }
        self.unchecked_from = None;

        self.segments
            .iter()
            .find(|segment| {
                previous_time < segment.start
                    && current_time >= segment.start
                    && current_time < segment.end
            })
            .map(|segment| segment.end)
    }
}

#[derive(Debug, Clone, Copy)]
struct PlaybackSample {
    player_state: PlayerState,
    current_time: f64,
    observed_at: Instant,
    /// How far the player may really be past `current_time` when paused.
    lag: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Segment {
    start: f64,
    end: f64,
}

#[derive(Debug, Deserialize)]
struct ApiVideo {
    #[serde(rename = "videoID")]
    video_id: String,
    segments: Vec<ApiSegment>,
}

#[derive(Debug, Deserialize)]
struct ApiSegment {
    category: String,
    #[serde(rename = "actionType")]
    action_type: String,
    segment: Vec<f64>,
}

fn normalize_segments(
    segments: Vec<ApiSegment>,
    requested_categories: &HashSet<&str>,
) -> Vec<Segment> {
    let mut normalized = segments
        .into_iter()
        .filter_map(|segment| {
            if segment.action_type != "skip"
                || !requested_categories.contains(segment.category.as_str())
                || segment.segment.len() != 2
            {
                return None;
            }
            let start = segment.segment[0];
            let end = segment.segment[1];
            (start.is_finite() && end.is_finite() && start >= 0.0 && end > start)
                .then_some(Segment { start, end })
        })
        .collect::<Vec<_>>();
    normalized.sort_by(|left, right| left.start.total_cmp(&right.start));

    let mut merged: Vec<Segment> = Vec::with_capacity(normalized.len());
    for segment in normalized {
        if let Some(previous) = merged.last_mut() {
            if segment.start <= previous.end {
                previous.end = previous.end.max(segment.end);
                continue;
            }
        }
        merged.push(segment);
    }
    merged
}

fn hash_prefix(video_id: &str) -> String {
    let digest = Sha256::digest(video_id.as_bytes());
    format!("{:02x}{:02x}", digest[0], digest[1])
}

#[derive(Debug, Error)]
enum SponsorBlockError {
    #[error("invalid SponsorBlock endpoint")]
    Url(#[from] url::ParseError),
    #[error("SponsorBlock endpoint cannot accept a hash path")]
    InvalidEndpoint,
    #[error("SponsorBlock HTTP request failed")]
    Http(#[from] reqwest::Error),
    #[error("SponsorBlock response could not be read")]
    Body(#[from] BodyError),
    #[error("SponsorBlock JSON response was invalid")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn empty_snapshot() -> Arc<SettingsSnapshot> {
        let context = crate::tests::sender_context(Arc::new(vibecast_sdk::NoopSenderChannel));
        context.settings.snapshot()
    }

    const VIDEO_ID: &str = "dQw4w9WgXcQ";

    fn playing(content_id: &str, current_time: f64) -> PlaybackState {
        PlaybackState {
            content_id: Some(content_id.to_owned()),
            player_state: PlayerState::Playing,
            current_time,
            duration: Some(100.0),
            idle_reason: None,
            playback_rate: 1.0,
            media_dropped: false,
        }
    }

    fn sponsors_enabled() -> SponsorBlockConfig {
        SponsorBlockConfig {
            enabled: true,
            categories: vec!["sponsor"],
        }
    }

    async fn sponsor_server(segment: [f64; 2], delay: Duration) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(delay).set_body_json(
                serde_json::json!([{
                    "videoID": VIDEO_ID,
                    "segments": [{
                        "category": "sponsor", "actionType": "skip", "segment": segment
                    }]
                }]),
            ))
            .mount(&server)
            .await;
        server
    }

    fn sponsorblock_for(server: &MockServer) -> SponsorBlock {
        SponsorBlock::with_endpoint(
            reqwest::Client::new(),
            format!("{}/api/skipSegments", server.uri()),
        )
    }

    async fn wait_for_lookup(sponsorblock: &SponsorBlock) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while {
                let mut active = sponsorblock.active.lock().await;
                active.poll_lookup();
                active.lookup.is_some()
            } {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the lookup finished");
    }

    #[tokio::test]
    async fn a_skip_to_the_end_of_the_video_stays_inside_it() {
        // At 0.4 s, in a segment that covers the whole video.
        for (duration, expected) in [(100.0, Some(99.0)), (1.2, None)] {
            let sponsorblock = SponsorBlock::new(reqwest::Client::new());
            sponsorblock
                .activate_for_test(VIDEO_ID, &[(0.0, duration)])
                .await;
            let report = PlaybackState {
                duration: Some(duration),
                ..playing(VIDEO_ID, 0.4)
            };
            assert_eq!(sponsorblock.skip_target(&report).await, expected);
        }
    }

    #[tokio::test]
    async fn a_lookup_that_outlasts_the_start_still_skips_the_opening_segment() {
        let server = sponsor_server([0.0, 8.0], Duration::from_millis(200)).await;
        let sponsorblock = sponsorblock_for(&server);

        let prepared = sponsorblock.prepare_with_config(VIDEO_ID, sponsors_enabled());
        sponsorblock.activate(prepared, Some(VIDEO_ID), 0.0).await;
        assert_eq!(
            sponsorblock.skip_target(&playing(VIDEO_ID, 0.1)).await,
            None
        );
        wait_for_lookup(&sponsorblock).await;
        assert_eq!(
            sponsorblock.skip_target(&playing(VIDEO_ID, 0.5)).await,
            Some(8.0)
        );
    }

    #[tokio::test]
    async fn reports_of_the_previous_video_do_not_use_the_new_segments() {
        let sponsorblock = SponsorBlock::new(reqwest::Client::new());
        sponsorblock
            .activate_for_test(VIDEO_ID, &[(0.0, 8.0), (90.0, 120.0)])
            .await;

        assert_eq!(
            sponsorblock
                .skip_target(&playing("previous-id", 100.0))
                .await,
            None
        );
        assert_eq!(
            sponsorblock.skip_target(&playing(VIDEO_ID, 0.4)).await,
            Some(8.0)
        );
    }

    #[test]
    fn hash_prefix_uses_the_first_four_sha256_characters() {
        assert_eq!(hash_prefix("dQw4w9WgXcQ"), "5f6b");
    }

    #[test]
    fn defaults_to_disabled_with_only_sponsors_selected() {
        let config = SponsorBlockConfig::from_snapshot(&empty_snapshot());

        assert!(!config.enabled);
        assert_eq!(config.categories, ["sponsor"]);
    }

    #[test]
    fn each_setting_selects_its_own_category() {
        let config = SponsorBlockConfig::from_settings(|_, default| !default);
        assert!(config.enabled);
        assert_eq!(config.categories.len(), CATEGORY_SETTINGS.len() - 1);
        for setting in CATEGORY_SETTINGS {
            let only = |key: SettingKey<bool>, _| key.as_str() == setting.key.as_str();
            let config = SponsorBlockConfig::from_settings(only);
            assert!(!config.enabled);
            assert_eq!(config.categories, [setting.category]);
        }
    }

    #[test]
    fn normalizes_valid_segments_and_merges_overlaps() {
        let requested = HashSet::from(["sponsor", "intro"]);
        let segments = normalize_segments(
            vec![
                ApiSegment {
                    category: "sponsor".into(),
                    action_type: "skip".into(),
                    segment: vec![20.0, 30.0],
                },
                ApiSegment {
                    category: "intro".into(),
                    action_type: "skip".into(),
                    segment: vec![10.0, 22.0],
                },
                ApiSegment {
                    category: "outro".into(),
                    action_type: "skip".into(),
                    segment: vec![40.0, 50.0],
                },
                ApiSegment {
                    category: "sponsor".into(),
                    action_type: "mute".into(),
                    segment: vec![60.0, 70.0],
                },
                ApiSegment {
                    category: "sponsor".into(),
                    action_type: "skip".into(),
                    segment: vec![f64::NAN, 80.0],
                },
                ApiSegment {
                    category: "sponsor".into(),
                    action_type: "skip".into(),
                    segment: vec![90.0],
                },
            ],
            &requested,
        );

        assert_eq!(
            segments,
            [Segment {
                start: 10.0,
                end: 30.0
            }]
        );
    }

    #[tokio::test]
    async fn fetches_hash_collision_response_and_selects_the_exact_video() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/skipSegments/5f6b"))
            .and(query_param("category", "sponsor"))
            .and(query_param("category", "intro"))
            .and(query_param("actionType", "skip"))
            .and(query_param("service", "YouTube"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "videoID": "collision01",
                    "segments": [{
                        "category": "sponsor", "actionType": "skip", "segment": [1.0, 2.0]
                    }]
                },
                {
                    "videoID": "dQw4w9WgXcQ",
                    "segments": [{
                        "category": "sponsor", "actionType": "skip", "segment": [12.0, 24.0]
                    }]
                }
            ])))
            .mount(&server)
            .await;
        let sponsorblock = SponsorBlock::with_endpoint(
            reqwest::Client::new(),
            format!("{}/api/skipSegments", server.uri()),
        );

        let segments = sponsorblock
            .fetch("dQw4w9WgXcQ", &["sponsor", "intro"])
            .await
            .unwrap();

        assert_eq!(
            segments,
            [Segment {
                start: 12.0,
                end: 24.0
            }]
        );
    }

    #[tokio::test]
    async fn not_found_is_an_empty_segment_list() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let sponsorblock = SponsorBlock::with_endpoint(
            reqwest::Client::new(),
            format!("{}/api/skipSegments", server.uri()),
        );

        assert!(sponsorblock
            .fetch("dQw4w9WgXcQ", &["sponsor"])
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn disabled_setting_does_not_make_a_request() {
        // The lookup would be spawned: without it there is nothing to wait for.
        let sponsorblock = SponsorBlock::new(reqwest::Client::new());
        assert!(sponsorblock
            .prepare(VIDEO_ID, &empty_snapshot())
            .lookup
            .is_none());
    }

    #[tokio::test]
    async fn failed_lookups_leave_no_segments() {
        let segments = serde_json::json!([{
            "videoID": VIDEO_ID,
            "segments": [{"category": "sponsor", "actionType": "skip", "segment": [11.0, 24.0]}]
        }]);
        let found = ResponseTemplate::new(200).set_body_json(&segments);
        let padded = format!("{}{segments}", " ".repeat(MAX_BODY_LENGTH));
        for (response, timeout, expected) in [
            (found.clone(), 5000, Some(24.0)),
            (found.set_delay(Duration::from_secs(5)), 50, None),
            (
                ResponseTemplate::new(500).set_body_json(&segments),
                5000,
                None,
            ),
            (
                ResponseTemplate::new(200).set_body_string("not json"),
                5000,
                None,
            ),
            (
                ResponseTemplate::new(200).set_body_string(padded),
                5000,
                None,
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(response)
                .mount(&server)
                .await;
            let sponsorblock = SponsorBlock::with_endpoint_and_timeout(
                reqwest::Client::new(),
                format!("{}/api/skipSegments", server.uri()),
                Duration::from_millis(timeout),
            );
            let prepared = sponsorblock.prepare_with_config(VIDEO_ID, sponsors_enabled());
            sponsorblock.activate(prepared, Some(VIDEO_ID), 10.5).await;
            wait_for_lookup(&sponsorblock).await;
            assert_eq!(
                sponsorblock.skip_target(&playing(VIDEO_ID, 11.0)).await,
                expected
            );
        }
    }

    fn segment_video(start_time: f64) -> ActiveVideo {
        ActiveVideo::new(
            vec![Segment {
                start: 10.0,
                end: 20.0,
            }],
            start_time,
        )
    }

    fn active_video() -> ActiveVideo {
        segment_video(0.0)
    }

    #[test]
    fn crossing_again_after_rewind_skips_again() {
        let mut active = active_video();
        let started_at = Instant::now();

        assert_eq!(
            active.skip_target(PlayerState::Playing, 9.8, started_at),
            None
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                10.2,
                started_at + Duration::from_secs(1)
            ),
            Some(20.0)
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                20.0,
                started_at + Duration::from_secs(2)
            ),
            None
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                9.8,
                started_at + Duration::from_secs(3)
            ),
            None
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                10.2,
                started_at + Duration::from_secs(4)
            ),
            Some(20.0)
        );
    }

    #[test]
    fn seeking_or_starting_inside_a_segment_does_not_skip() {
        let started_at = Instant::now();
        let mut active = active_video();

        assert_eq!(
            active.skip_target(PlayerState::Playing, 9.0, started_at),
            None
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                12.0,
                started_at + Duration::from_millis(100)
            ),
            None
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                13.0,
                started_at + Duration::from_millis(1100)
            ),
            None
        );

        let mut active = segment_video(12.0);
        assert_eq!(
            active.skip_target(PlayerState::Buffering, 12.0, started_at),
            None
        );
        assert_eq!(
            active.skip_target(PlayerState::Playing, 12.0, started_at),
            None
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                13.0,
                started_at + Duration::from_secs(1)
            ),
            None
        );
    }

    #[test]
    fn segment_at_the_start_is_skipped_once_playback_begins() {
        let started_at = Instant::now();
        let mut active = ActiveVideo::new(
            vec![Segment {
                start: 0.0,
                end: 8.0,
            }],
            0.0,
        );

        assert_eq!(
            active.skip_target(PlayerState::Buffering, 0.0, started_at),
            None
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                0.4,
                started_at + Duration::from_millis(500)
            ),
            Some(8.0)
        );
        // Seeking back into the segment afterwards is respected.
        assert_eq!(
            active.skip_target(
                PlayerState::Paused,
                2.0,
                started_at + Duration::from_secs(5)
            ),
            None
        );
        assert_eq!(
            active.skip_target(
                PlayerState::Playing,
                2.0,
                started_at + Duration::from_secs(6)
            ),
            None
        );
    }

    /// Feeds `(state, position, seconds since this call)` and returns
    /// the skip each report triggers.
    fn skips(active: &mut ActiveVideo, reports: &[(PlayerState, f64, f64)]) -> Vec<Option<f64>> {
        let started_at = Instant::now();
        reports
            .iter()
            .map(|(state, position, at)| {
                active.skip_target(*state, *position, started_at + Duration::from_secs_f64(*at))
            })
            .collect()
    }

    #[test]
    fn a_repeated_position_does_not_make_the_next_report_look_like_a_seek() {
        let mut active = segment_video(8.0);
        // The volume changes at 1.7 s, which repeats the report of 1.0 s.
        assert_eq!(
            skips(
                &mut active,
                &[
                    (PlayerState::Playing, 8.2, 0.0),
                    (PlayerState::Playing, 9.2, 1.0),
                    (PlayerState::Playing, 9.2, 1.7),
                    (PlayerState::Playing, 10.2, 2.0),
                ]
            ),
            [None, None, None, Some(20.0)]
        );
    }

    #[test]
    fn a_late_report_or_a_position_correction_is_not_a_seek() {
        for reports in [
            // The report of 9.6 arrives 0.6 s late.
            [
                (PlayerState::Playing, 9.6, 0.6),
                (PlayerState::Playing, 10.6, 1.0),
            ],
            // A speaker that lagged by almost a second catches up.
            [
                (PlayerState::Playing, 9.0, 0.0),
                (PlayerState::Playing, 10.95, 1.0),
            ],
        ] {
            let mut active = segment_video(9.0);
            assert_eq!(skips(&mut active, &reports), [None, Some(20.0)]);
        }
    }

    #[test]
    fn the_previous_videos_position_while_loading_is_not_a_seek() {
        let mut active = ActiveVideo::new(
            vec![Segment {
                start: 0.0,
                end: 8.0,
            }],
            0.0,
        );
        assert_eq!(
            skips(
                &mut active,
                &[
                    (PlayerState::Buffering, 0.0, 0.0),
                    (PlayerState::Buffering, 200.0, 0.1),
                    (PlayerState::Playing, 0.1, 0.9),
                ]
            ),
            [None, None, Some(8.0)]
        );
    }

    #[test]
    fn a_segment_entered_after_a_stall_or_a_pause_is_skipped() {
        for state in [PlayerState::Buffering, PlayerState::Paused] {
            let mut active = segment_video(9.0);
            assert_eq!(
                skips(
                    &mut active,
                    &[
                        (PlayerState::Playing, 9.4, 0.4),
                        (state, 9.8, 0.8),
                        (PlayerState::Playing, 10.1, 60.0),
                    ]
                ),
                [None, None, Some(20.0)]
            );
        }

        // The stall or pause can also begin just inside the segment. The hub
        // first reports a pause at the last known position.
        for reports in [
            &[(PlayerState::Buffering, 10.3, 1.3)][..],
            &[(PlayerState::Paused, 10.3, 1.3)],
            &[
                (PlayerState::Paused, 9.4, 1.2),
                (PlayerState::Paused, 10.3, 1.3),
            ],
        ] {
            let mut active = segment_video(9.0);
            let mut all = vec![(PlayerState::Playing, 9.4, 0.4)];
            all.extend(reports);
            all.push((PlayerState::Playing, 10.3, 60.0));
            assert_eq!(skips(&mut active, &all).last(), Some(&Some(20.0)));
        }

        // A seek made while paused is respected.
        let mut active = segment_video(9.0);
        assert_eq!(
            skips(
                &mut active,
                &[
                    (PlayerState::Paused, 9.0, 0.4),
                    (PlayerState::Paused, 12.0, 30.0),
                    (PlayerState::Playing, 12.0, 60.0),
                ]
            ),
            [None, None, None]
        );
    }

    #[test]
    fn only_a_seek_longer_than_the_tolerance_is_respected() {
        for state in [PlayerState::Playing, PlayerState::Paused] {
            for (position, expected) in [(10.9, Some(20.0)), (11.1, None)] {
                let mut active = segment_video(9.0);
                let skips = skips(
                    &mut active,
                    &[
                        (PlayerState::Playing, 9.5, 0.0),
                        (state, position, 0.0),
                        (PlayerState::Playing, position + 0.1, 0.1),
                    ],
                );
                let first = skips.into_iter().flatten().next();
                assert_eq!(first, expected, "{state:?} at {position}");
            }
        }
    }

    #[test]
    fn a_seek_while_the_video_buffers_is_respected() {
        // Before the first frame, and during a stall.
        for (start, position) in [(0.0, 0.0), (9.0, 9.4)] {
            let mut active = segment_video(start);
            assert_eq!(
                skips(
                    &mut active,
                    &[
                        (PlayerState::Playing, position, 0.0),
                        (PlayerState::Buffering, position, 0.1),
                        (PlayerState::Buffering, 15.0, 5.0),
                        (PlayerState::Playing, 15.0, 30.0),
                        (PlayerState::Playing, 16.0, 31.0),
                    ][usize::from(position == 0.0)..]
                )
                .into_iter()
                .flatten()
                .next(),
                None
            );
        }
    }

    #[tokio::test]
    async fn a_seek_while_the_lookup_runs_is_respected() {
        let server = sponsor_server([90.0, 120.0], Duration::from_millis(100)).await;
        let sponsorblock = sponsorblock_for(&server);

        let prepared = sponsorblock.prepare_with_config(VIDEO_ID, sponsors_enabled());
        sponsorblock.activate(prepared, Some(VIDEO_ID), 0.0).await;
        for position in [0.1, 105.0] {
            let report = playing(VIDEO_ID, position);
            assert_eq!(sponsorblock.skip_target(&report).await, None);
        }
        wait_for_lookup(&sponsorblock).await;
        assert_eq!(
            sponsorblock.skip_target(&playing(VIDEO_ID, 105.3)).await,
            None
        );
    }
}

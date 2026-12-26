//! Bundled Audible Cast application (`25456794`).
//!
//! Audible's Android sender uses standard `urn:x-cast:com.google.cast.media`
//! `LOAD` requests with `MediaInfo.customData` carrying `asin`,
//! `access_token` (optional; the service decides what needs it), `marketplace`,
//! `loading_type`, `artists`, `title`, and `narration_speed`. When `customData` is absent or `loading_type` is a
//! catalog sample, the stream URL passes through directly without calling the Audible Content License Service (ACLS).
//! Otherwise the session resolves playback streams via
//! `POST /1.0/content/{asin}/licenserequest`, exchanges Widevine challenges
//! via `POST /1.0/content/{asin}/drmlicense`, reports progress via
//! `PUT /1.0/lastpositions/{asin}`, and uploads listening events via
//! `PUT /1.0/stats/events`.

#![forbid(unsafe_code)]

mod api;
mod models;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use url::Url;
use vibecast_sdk::{
    is_valid_playback_rate, mime_from_url_path, normalize_stream_type,
    validate_outbound_parsed_url, AppContext, AppManifest, AppProvider, AppSession, DrmInfo,
    DrmSystem, IdleReason, LaunchCredentials, LaunchError, LicenseForwarder, LicenseRequest,
    LicenseResponse, LicenseRoute, LoadRequest, MediaResolveCode, MediaResolveError, PlaybackMedia,
    PlaybackState, PlaybackStream, PlayerState,
};

use crate::api::{content_endpoint_url, is_valid_access_token, AudibleApi, AudibleError};
use crate::models::{
    convert_chapters, detect_local_timezone, find_chapter_index, format_chapter_title,
    format_utc_iso8601, is_catalog_sample_loading_type, resolve_marketplace, validate_asin,
    Chapter, ContentLicense, ContentLicenseRequest, LastPositionRequest, LoadCustomData,
    StatsEvent, StatsEventsRequest, SupportedMediaFeatures, STATS_DEVICE_TYPE_ID,
    STATS_SECONDARY_DEVICE_TYPE_ID, STATS_STORE,
};

/// Cast application ID from `AudiblePlayerCastOptionsProvider`.
pub const AUDIBLE_APP_ID: &str = "25456794";
/// Stable app key used in settings and per-app data directories.
pub const AUDIBLE_APP_KEY: &str = "audible";
/// Human-readable app name advertised to senders.
pub const AUDIBLE_DISPLAY_NAME: &str = "Audible";

const APP_IDS: &[&str] = &[AUDIBLE_APP_ID];
const RESPONSE_GROUPS: &str =
    "chapter_info,content_reference,last_position_heard,certificate,narration_speed";
const DASH_CONTENT_TYPE: &str = "application/dash+xml";
const HLS_CONTENT_TYPE: &str = "application/x-mpegURL";
const MPEG_CONTENT_TYPE: &str = "audio/mpeg";
const LPH_UPDATE_INTERVAL_SECS: f64 = 60.0;
const LISTENING_STATS_MIN_SECS: f64 = 3.0;
const TELEMETRY_QUEUE_CAPACITY: usize = 16;
const TELEMETRY_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
const WIDEVINE_AUDIO_ROBUSTNESS: &[&str] = &["HW_SECURE_CRYPTO", "SW_SECURE_CRYPTO"];

/// Audible Cast app provider.
#[derive(Debug, Default)]
pub struct AudibleApp {
    api_base_override: Option<String>,
}

impl AudibleApp {
    /// Construct the provider targeting Audible's production marketplace hosts.
    #[must_use]
    pub fn new() -> Self {
        Self {
            api_base_override: None,
        }
    }

    /// Construct the provider with a fixed API base URL (used in tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_api_base(api_base: impl Into<String>) -> Self {
        Self {
            api_base_override: Some(api_base.into()),
        }
    }
}

#[async_trait]
impl AppProvider for AudibleApp {
    fn manifest(&self) -> AppManifest {
        AppManifest::without_settings(AUDIBLE_APP_KEY, APP_IDS, AUDIBLE_DISPLAY_NAME)
    }

    async fn launch(
        &self,
        ctx: &AppContext,
        _credentials: LaunchCredentials,
    ) -> Result<Arc<dyn AppSession>, LaunchError> {
        let allow_loopback = self.api_base_override.is_some();
        let http = ctx
            .build_hardened_http_client(allow_loopback, 0)
            .map_err(|err| LaunchError::with_source("failed to build Audible HTTP client", err))?;
        let api = Arc::new(AudibleApi::new(http));
        let (telemetry_tx, telemetry_rx) = mpsc::channel(TELEMETRY_QUEUE_CAPACITY);
        let worker = tokio::spawn(run_telemetry_worker(api.clone(), telemetry_rx));
        Ok(Arc::new(AudibleSession {
            api,
            telemetry_tx,
            telemetry_worker: Mutex::new(Some(worker)),
            api_base_override: self.api_base_override.clone(),
            state: Mutex::new(AudibleSessionState::default()),
        }))
    }
}

/// Active Widevine license exchange context bound to the current stream.
struct ActiveLicense {
    license_url: String,
    access_token: Option<String>,
}

impl std::fmt::Debug for ActiveLicense {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveLicense")
            .field("license_url", &self.license_url)
            .field(
                "access_token",
                &self.access_token.as_deref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Active audiobook metadata & telemetry state for LPH, stats, and chapters.
struct ActiveBook {
    api_base: String,
    marketplace_id: String,
    asin: String,
    request_content_id: String,
    access_token: Option<String>,
    acr: String,
    version: String,
    license_id: String,
    audio_type: String,
    length_of_book_ms: u64,
    chapters: Vec<Chapter>,
    current_chapter_index: Option<usize>,
    playback_speed: f64,
    last_position_sec: f64,
    last_updated_position_sec: f64,
    last_lph_attempt: Option<Instant>,
    first_play: bool,
    listening_dirty: bool,
    event_start_position_ms: u64,
    event_start_instant: Option<Instant>,
    event_start_timestamp: Option<String>,
    session_flushed: bool,
    mark_as_finished_sent: bool,
    pending_mark_as_finished: bool,
    ended: bool,
}

impl ActiveBook {
    fn matches_content_id(&self, content_id: Option<&str>) -> bool {
        match content_id {
            Some(cid) => cid == self.asin || cid == self.request_content_id,
            // Only an empty initial `contentId` (before playback starts) can
            // produce `content_id: None` for the active book itself; non-empty
            // or already-playing books continue rejecting untagged events.
            None => self.request_content_id.is_empty() && self.first_play,
        }
    }

    fn has_position_delta(&self) -> bool {
        (self.last_position_sec - self.last_updated_position_sec).abs() > 0.0
    }

    fn has_pending_end_flush(&self) -> bool {
        if self.access_token.is_none() {
            return false;
        }
        if self.pending_mark_as_finished && !self.mark_as_finished_sent {
            return true;
        }
        if self.session_flushed {
            return false;
        }
        self.has_position_delta() || (!self.first_play && self.listening_dirty)
    }

    fn lph_flush(&self, position_ms: u64) -> LphFlush {
        LphFlush {
            api_base: self.api_base.clone(),
            asin: self.asin.clone(),
            access_token: self.access_token.clone(),
            acr: self.acr.clone(),
            version: self.version.clone(),
            position_ms,
        }
    }

    fn event_start_timestamp_or_now(&self) -> String {
        self.event_start_timestamp
            .clone()
            .unwrap_or_else(|| format_utc_iso8601(SystemTime::now()))
    }

    fn stats_flush(
        &self,
        event_type: &'static str,
        event_start_position_ms: u64,
        event_start_timestamp: String,
        event_end_timestamp: Option<String>,
    ) -> StatsFlush {
        StatsFlush {
            api_base: self.api_base.clone(),
            marketplace_id: self.marketplace_id.clone(),
            asin: self.asin.clone(),
            access_token: self.access_token.clone(),
            event_start_position_ms,
            event_start_timestamp,
            event_end_timestamp,
            event_type,
            length_of_book_ms: self.length_of_book_ms,
            license_id: self.license_id.clone(),
            narration_speed: self.playback_speed,
            audio_type: self.audio_type.clone(),
        }
    }
}

#[derive(Default)]
struct AudibleSessionState {
    active_license: Option<ActiveLicense>,
    /// License for the previous title, kept until the hub swaps media.
    previous_license: Option<ActiveLicense>,
    active_book: Option<ActiveBook>,
    is_catalog_sample: bool,
    pending_session_rate: Option<f64>,
    stopped: bool,
}

/// Owned snapshot of last-position-heard (LPH) parameters extracted under the session mutex.
struct LphFlush {
    api_base: String,
    asin: String,
    access_token: Option<String>,
    acr: String,
    version: String,
    position_ms: u64,
}

struct StatsFlush {
    api_base: String,
    marketplace_id: String,
    asin: String,
    access_token: Option<String>,
    event_start_position_ms: u64,
    event_start_timestamp: String,
    event_end_timestamp: Option<String>,
    event_type: &'static str,
    length_of_book_ms: u64,
    license_id: String,
    narration_speed: f64,
    audio_type: String,
}

enum TelemetryItem {
    Pair(Box<(Option<LphFlush>, Option<StatsFlush>)>),
    Barrier(oneshot::Sender<()>),
    Shutdown,
}

async fn run_telemetry_worker(api: Arc<AudibleApi>, mut rx: mpsc::Receiver<TelemetryItem>) {
    while let Some(item) = rx.recv().await {
        match item {
            TelemetryItem::Pair(pair) => {
                let (lph, stats) = *pair;
                send_telemetry_pair(&api, lph, stats).await;
            }
            TelemetryItem::Barrier(done) => {
                let _ = done.send(());
            }
            TelemetryItem::Shutdown => break,
        }
    }
}

async fn send_telemetry_pair(api: &AudibleApi, lph: Option<LphFlush>, stats: Option<StatsFlush>) {
    let lph_fut = async {
        if let Some(lph) = lph {
            send_lph(api, lph).await;
        }
    };
    let stats_fut = async {
        if let Some(stats) = stats {
            send_stats(api, stats).await;
        }
    };
    tokio::join!(lph_fut, stats_fut);
}

async fn send_lph(api: &AudibleApi, lph: LphFlush) {
    let body = LastPositionRequest {
        acr: &lph.acr,
        asin: &lph.asin,
        version: &lph.version,
        position_ms: lph.position_ms,
    };
    if let Err(error) = api
        .update_last_position(&lph.api_base, &lph.asin, lph.access_token.as_deref(), &body)
        .await
    {
        tracing::warn!(
            asin = %lph.asin,
            status = ?error.status(),
            "failed to upload Audible last position"
        );
    }
}

async fn send_stats(api: &AudibleApi, s: StatsFlush) {
    let narration_speed = if is_valid_playback_rate(s.narration_speed) {
        s.narration_speed
    } else {
        1.0
    };
    let event = StatsEvent {
        asin: &s.asin,
        event_start_position: s.event_start_position_ms,
        event_timestamp: &s.event_start_timestamp,
        event_end_timestamp: s.event_end_timestamp.as_deref(),
        event_type: s.event_type,
        length_of_book: s.length_of_book_ms,
        license_id: &s.license_id,
        local_timezone: detect_local_timezone(),
        narration_speed,
        store: STATS_STORE,
        device_type_id: STATS_DEVICE_TYPE_ID,
        secondary_device_type_id: STATS_SECONDARY_DEVICE_TYPE_ID,
        audio_type: &s.audio_type,
    };
    let body = StatsEventsRequest {
        stats: vec![event],
        device_type_id: STATS_DEVICE_TYPE_ID,
        marketplace: &s.marketplace_id,
    };
    if let Err(error) = api
        .put_stats_events(&s.api_base, s.access_token.as_deref(), &body)
        .await
    {
        tracing::warn!(
            asin = %s.asin,
            event_type = s.event_type,
            status = ?error.status(),
            "failed to upload Audible stats event"
        );
    }
}

/// A running Audible session owning its API client and active license context.
struct AudibleSession {
    api: Arc<AudibleApi>,
    telemetry_tx: mpsc::Sender<TelemetryItem>,
    telemetry_worker: Mutex<Option<JoinHandle<()>>>,
    api_base_override: Option<String>,
    state: Mutex<AudibleSessionState>,
}

impl Drop for AudibleSession {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.telemetry_worker.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl AudibleSession {
    async fn enqueue_and_wait(
        &self,
        lph: Option<LphFlush>,
        stats: Option<StatsFlush>,
        shutdown_worker: bool,
    ) {
        let deadline = tokio::time::Instant::now() + TELEMETRY_FLUSH_TIMEOUT;
        let result = tokio::time::timeout_at(deadline, async {
            if (lph.is_some() || stats.is_some())
                && self
                    .telemetry_tx
                    .send(TelemetryItem::Pair(Box::new((lph, stats))))
                    .await
                    .is_err()
            {
                return;
            }
            let (tx, rx) = oneshot::channel();
            if self
                .telemetry_tx
                .send(TelemetryItem::Barrier(tx))
                .await
                .is_ok()
            {
                let _ = rx.await;
            }
            if shutdown_worker {
                let _ = self.telemetry_tx.send(TelemetryItem::Shutdown).await;
            }
        })
        .await;
        if result.is_err() {
            tracing::warn!(
                timeout_ms = TELEMETRY_FLUSH_TIMEOUT.as_millis() as u64,
                "timed out waiting for Audible telemetry flush"
            );
        }
        if shutdown_worker {
            if let Some(mut handle) = self.telemetry_worker.lock().await.take() {
                if tokio::time::timeout_at(deadline, &mut handle)
                    .await
                    .is_err()
                {
                    handle.abort();
                }
            }
        }
    }

    fn take_end_flush(book: &mut ActiveBook) -> (Option<LphFlush>, Option<StatsFlush>) {
        if !book.has_pending_end_flush() {
            return (None, None);
        }
        book.session_flushed = true;
        let position_ms = position_to_ms(book.last_position_sec);
        let lph = book.has_position_delta().then(|| {
            book.last_updated_position_sec = book.last_position_sec;
            book.lph_flush(position_ms)
        });
        let stats = if book.pending_mark_as_finished && !book.mark_as_finished_sent {
            book.mark_as_finished_sent = true;
            book.pending_mark_as_finished = false;
            book.listening_dirty = false;
            Some(book.stats_flush(
                "MarkAsFinished",
                book.event_start_position_ms,
                book.event_start_timestamp_or_now(),
                None,
            ))
        } else if !book.first_play && book.listening_dirty {
            book.listening_dirty = false;
            let start_ts = book.event_start_timestamp_or_now();
            let end_ts = format_utc_iso8601(SystemTime::now());
            Some(book.stats_flush(
                "Listening",
                book.event_start_position_ms,
                start_ts,
                Some(end_ts),
            ))
        } else {
            None
        };
        (lph, stats)
    }

    async fn reserve_telemetry_permit(&self) -> Option<mpsc::Permit<'_, TelemetryItem>> {
        match self.telemetry_tx.try_reserve() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Closed(())) => None,
            Err(mpsc::error::TrySendError::Full(())) => {
                match tokio::time::timeout(TELEMETRY_FLUSH_TIMEOUT, self.telemetry_tx.reserve())
                    .await
                {
                    Ok(Ok(permit)) => Some(permit),
                    Ok(Err(_)) => None,
                    Err(_) => {
                        tracing::warn!(
                            timeout_ms = TELEMETRY_FLUSH_TIMEOUT.as_millis() as u64,
                            "timed out reserving telemetry slot for displaced book flush"
                        );
                        None
                    }
                }
            }
        }
    }

    async fn commit_active_media(
        &self,
        is_catalog_sample: bool,
        active_license: Option<ActiveLicense>,
        active_book: Option<ActiveBook>,
    ) {
        let mut permit = self.telemetry_tx.try_reserve().ok();
        if permit.is_none() {
            let mut state = self.state.lock().await;
            if state.stopped {
                return;
            }
            let needs_flush = !state.is_catalog_sample
                && state
                    .active_book
                    .as_ref()
                    .is_some_and(ActiveBook::has_pending_end_flush);
            if !needs_flush {
                state.pending_session_rate = None;
                state.is_catalog_sample = is_catalog_sample;
                state.previous_license =
                    std::mem::replace(&mut state.active_license, active_license);
                state.active_book = active_book;
                return;
            }
            drop(state);
            // Only wait for a queue slot when a displaced book actually needs flushing.
            permit = self.reserve_telemetry_permit().await;
        }
        let mut state = self.state.lock().await;
        if state.stopped {
            return;
        }
        state.pending_session_rate = None;
        let was_sample = state.is_catalog_sample;
        state.is_catalog_sample = is_catalog_sample;
        state.previous_license = std::mem::replace(&mut state.active_license, active_license);
        let displaced = match active_book {
            Some(book) => state.active_book.replace(book),
            None => state.active_book.take(),
        };
        if let Some(mut prev) = displaced.filter(|_| !was_sample) {
            let (lph, stats) = Self::take_end_flush(&mut prev);
            if lph.is_some() || stats.is_some() {
                if let Some(permit) = permit {
                    permit.send(TelemetryItem::Pair(Box::new((lph, stats))));
                } else {
                    tracing::warn!(
                        "dropped displaced Audible book flush because telemetry queue is unavailable"
                    );
                }
            }
        }
    }
}

#[async_trait]
impl AppSession for AudibleSession {
    async fn resolve_media(
        &self,
        ctx: &AppContext,
        request: &LoadRequest,
    ) -> Result<PlaybackMedia, MediaResolveError> {
        let pending_rate = {
            let state = self.state.lock().await;
            state.pending_session_rate
        };
        let allow_loopback = self.api_base_override.is_some();

        // Mirror Audible's web receiver (`dist/app.js`): missing `customData` or exact `CATALOG_SAMPLE` `loading_type` plays directly
        // without calling `licenserequest`, LPH, or stats endpoints.
        let custom = match request.media.custom_data.as_ref() {
            None | Some(serde_json::Value::Null) => None,
            Some(value)
                if is_catalog_sample_loading_type(
                    value
                        .get("loading_type")
                        .and_then(serde_json::Value::as_str),
                ) =>
            {
                None
            }
            Some(value) => Some(parse_custom_data(value)?),
        };
        let Some(custom) = custom else {
            let media = build_direct_media(ctx, request, allow_loopback, pending_rate)?;
            self.commit_active_media(true, None, None).await;
            return Ok(media);
        };

        let asin = extract_asin(&custom, &request.media.content_id)
            .ok_or_else(|| MediaResolveError::invalid_request("INVALID_ASIN"))?;
        let (marketplace_id, default_api_base) = resolve_marketplace(custom.marketplace.as_deref())
            .ok_or_else(|| MediaResolveError::invalid_request("UNSUPPORTED_MARKETPLACE"))?;
        let api_base = self
            .api_base_override
            .as_deref()
            .unwrap_or(default_api_base);
        let access_token = custom
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        if access_token.is_some_and(|token| !is_valid_access_token(token)) {
            return Err(MediaResolveError::invalid_request("INVALID_ACCESS_TOKEN"));
        }
        let supports_widevine = ctx.receiver.capabilities.supports_drm(DrmSystem::Widevine);

        let mut supported_drm_types = Vec::with_capacity(2);
        if supports_widevine {
            supported_drm_types.push("Widevine");
        }
        supported_drm_types.push("Mpeg");

        tracing::info!(
            session_id = %ctx.session_id,
            asin = %asin,
            supports_widevine,
            has_token = access_token.is_some(),
            "resolving Audible content license"
        );

        let license_request = ContentLicenseRequest {
            supported_drm_types,
            response_groups: RESPONSE_GROUPS,
            chapter_titles_type: "Flat",
            supported_media_features: SupportedMediaFeatures {
                previews: true,
                catalog_samples: true,
            },
            consumption_type: "Streaming",
        };

        let response = self
            .api
            .request_content_license(api_base, &asin, access_token, &license_request)
            .await
            .map_err(map_audible_error)?;

        let license = response
            .content_license
            .ok_or_else(|| MediaResolveError::content_unavailable("MISSING_CONTENT_LICENSE"))?;

        check_status_code(license.status_code.as_deref())?;

        let (stream, active_license) =
            build_stream(api_base, &asin, access_token, &license, supports_widevine)?;

        let effective_rate = if ctx.receiver.capabilities.playback_rate {
            let license_rate = license
                .playback_info
                .as_ref()
                .and_then(|p| p.narration_speed.as_ref())
                .and_then(|s| s.value)
                .filter(|v| is_valid_playback_rate(*v));
            let custom_rate = custom
                .narration_speed
                .filter(|v| is_valid_playback_rate(*v));
            let request_rate = request.playback_rate.filter(|v| is_valid_playback_rate(*v));
            custom_rate
                .or(request_rate)
                .or(pending_rate)
                .or(license_rate)
        } else {
            None
        };

        let version = license.version_hint();
        let chapters = license
            .content_metadata
            .and_then(|m| m.chapter_info)
            .map(|info| {
                let len = info.duration_ms();
                let secs = info.duration_secs();
                (convert_chapters(info.chapters), len, secs)
            });
        let (chapters, length_of_book_ms, chapter_duration_secs) = match chapters {
            Some((chapters, len, secs)) => (chapters, len, secs),
            None => (Vec::new(), 0, None),
        };
        let start_time = sanitize_start_time(request.current_time);
        let initial_chapter_index = find_chapter_index(&chapters, position_to_ms(start_time));
        let initial_chapter_title = initial_chapter_index
            .and_then(|idx| chapters.get(idx))
            .and_then(|ch| non_empty(Some(&ch.title)))
            .map(|t| format_chapter_title(&t));

        let book = ActiveBook {
            api_base: api_base.to_string(),
            marketplace_id: marketplace_id.to_string(),
            asin: asin.clone(),
            request_content_id: request.media.content_id.trim().to_string(),
            access_token: access_token.map(str::to_string),
            acr: license.acr.clone().unwrap_or_default(),
            version,
            license_id: license.license_id.clone().unwrap_or_default(),
            audio_type: license.license_response_type.clone().unwrap_or_default(),
            length_of_book_ms,
            chapters,
            current_chapter_index: initial_chapter_index,
            playback_speed: effective_rate.unwrap_or(1.0),
            last_position_sec: start_time,
            last_updated_position_sec: start_time,
            last_lph_attempt: None,
            first_play: true,
            listening_dirty: false,
            event_start_position_ms: position_to_ms(start_time),
            event_start_instant: None,
            event_start_timestamp: None,
            session_flushed: false,
            mark_as_finished_sent: false,
            pending_mark_as_finished: false,
            ended: false,
        };

        self.commit_active_media(false, active_license, Some(book))
            .await;

        let metadata = request.media.metadata.as_ref();
        let book_title = non_empty(metadata.and_then(|m| m.book_title.as_deref()))
            .or_else(|| non_empty(metadata.and_then(|m| m.title.as_deref())))
            .or_else(|| non_empty(custom.title.as_deref()));
        let artists = non_empty(custom.artists.as_deref())
            .or_else(|| non_empty(metadata.and_then(|m| m.artist.as_deref())));
        let (title, artist, album_name) = if let Some(artist_name) = artists {
            (
                initial_chapter_title.or_else(|| book_title.clone()),
                Some(artist_name),
                book_title.or_else(|| non_empty(metadata.and_then(|m| m.album_name.as_deref()))),
            )
        } else {
            (
                initial_chapter_title.or(book_title),
                None,
                non_empty(metadata.and_then(|m| m.album_name.as_deref())),
            )
        };
        let duration = chapter_duration_secs
            .or_else(|| request.media.duration.filter(|d| d.is_finite() && *d > 0.0));

        Ok(PlaybackMedia {
            session_id: ctx.session_id.clone(),
            streams: vec![stream],
            stream_type: normalize_stream_type(request.media.stream_type),
            content_id: Some(asin),
            title,
            subtitle: non_empty(metadata.and_then(|m| m.subtitle.as_deref())),
            artist,
            album_artist: non_empty(metadata.and_then(|m| m.album_artist.as_deref())),
            album_name,
            track_number: metadata.and_then(|m| m.track_number),
            disc_number: metadata.and_then(|m| m.disc_number),
            images: validated_images(metadata),
            duration,
            autoplay: request.autoplay,
            start_time,
            playback_rate: effective_rate,
            custom_data: None,
        })
    }

    async fn resolve_license(
        &self,
        _ctx: &AppContext,
        request: LicenseRequest,
        route: LicenseRoute,
        _forward: &dyn LicenseForwarder,
    ) -> LicenseResponse {
        let state = self.state.lock().await;
        let active = [&state.active_license, &state.previous_license]
            .into_iter()
            .flatten()
            .find(|active| active.license_url == route.upstream_url)
            .map(|active| active.access_token.clone());
        drop(state);
        let Some(access_token) = active else {
            return LicenseResponse::error(409, "license session unavailable");
        };
        if route.system != DrmSystem::Widevine {
            return LicenseResponse::error(400, "unsupported DRM system");
        }
        match self
            .api
            .request_drm_license(&route.upstream_url, access_token.as_deref(), &request.body)
            .await
        {
            Ok(license_bytes) => LicenseResponse::ok(license_bytes),
            Err(error) => {
                tracing::warn!(
                    status = ?error.status(),
                    "Audible Widevine license request failed"
                );
                let status = error
                    .status()
                    .filter(|s| (400..=599).contains(s))
                    .unwrap_or(502);
                LicenseResponse::error(status, "license request failed")
            }
        }
    }

    async fn on_playback_rate_changed(&self, _ctx: &AppContext, rate: f64) {
        if !is_valid_playback_rate(rate) {
            return;
        }
        let mut state = self.state.lock().await;
        if state.is_catalog_sample {
            return;
        }
        match state.active_book.as_mut() {
            Some(book) if !book.ended => book.playback_speed = rate,
            _ => state.pending_session_rate = Some(rate),
        }
    }

    async fn on_playback_update(&self, ctx: &AppContext, update: PlaybackState) {
        // Reserve a telemetry queue slot before locking so we commit state flags
        // only when enqueue is guaranteed (no silently dropped events).
        let reserve = self.telemetry_tx.try_reserve();
        let queue_full = matches!(reserve, Err(mpsc::error::TrySendError::Full(())));
        let permit = reserve.ok();
        let (lph, stats, new_title, deferred) = {
            let mut state = self.state.lock().await;
            if state.is_catalog_sample {
                if update.idle_reason.is_some() || update.media_dropped {
                    // Of the book that the sample replaced.
                    state.previous_license = None;
                }
                return;
            }
            let Some(book) = state.active_book.as_mut() else {
                return;
            };
            // Drop queued updates belonging to a displaced book unless the hub
            // dropped its media (e.g. a superseding load failed before committing).
            let matches_book = book.matches_content_id(update.content_id.as_deref());
            if !matches_book && !update.media_dropped {
                return;
            }
            if matches_book {
                if update.current_time.is_finite()
                    && update.current_time >= 0.0
                    && (update.player_state != PlayerState::Idle
                        || (update.idle_reason == Some(IdleReason::Finished)
                            && update.current_time > 0.0))
                {
                    book.last_position_sec = update.current_time;
                }
                if is_valid_playback_rate(update.playback_rate) {
                    book.playback_speed = update.playback_rate;
                }
            }
            let pos_ms = position_to_ms(book.last_position_sec);

            let new_title = if matches_book
                && update.player_state != PlayerState::Idle
                && !book.chapters.is_empty()
            {
                let next_idx = find_chapter_index(&book.chapters, pos_ms);
                if next_idx.is_some() && next_idx != book.current_chapter_index {
                    book.current_chapter_index = next_idx;
                    next_idx
                        .and_then(|idx| book.chapters.get(idx))
                        .and_then(|ch| non_empty(Some(&ch.title)))
                        .map(|t| format_chapter_title(&t))
                } else {
                    None
                }
            } else {
                None
            };

            let can_enqueue = permit.is_some();
            let mut deferred = false;
            let mut require_slot = || {
                if !can_enqueue {
                    deferred = true;
                }
                can_enqueue
            };
            let mut lph: Option<LphFlush> = None;
            let mut stats: Option<StatsFlush> = None;
            let has_token = book.access_token.is_some();

            let mut maybe_lph = |book: &mut ActiveBook, ignore_timer: bool| -> Option<LphFlush> {
                if !has_token {
                    return None;
                }
                let timer_ok = ignore_timer
                    || book
                        .last_lph_attempt
                        .is_none_or(|t| t.elapsed().as_secs_f64() >= LPH_UPDATE_INTERVAL_SECS);
                if timer_ok
                    && book.last_position_sec > 0.0
                    && (book.last_position_sec - book.last_updated_position_sec).abs()
                        > LPH_UPDATE_INTERVAL_SECS
                    && require_slot()
                {
                    book.last_updated_position_sec = book.last_position_sec;
                    book.last_lph_attempt = Some(Instant::now());
                    Some(book.lph_flush(pos_ms))
                } else {
                    None
                }
            };

            match update.player_state {
                PlayerState::Playing => {
                    book.session_flushed = false;
                    book.listening_dirty = true;
                    if book.first_play {
                        if !has_token || require_slot() {
                            book.first_play = false;
                            let now_ts = format_utc_iso8601(SystemTime::now());
                            book.event_start_position_ms = pos_ms;
                            book.event_start_instant = Some(Instant::now());
                            book.event_start_timestamp = Some(now_ts.clone());
                            book.last_lph_attempt = Some(Instant::now());
                            if has_token {
                                stats =
                                    Some(book.stats_flush("StartListening", pos_ms, now_ts, None));
                            }
                        }
                    } else {
                        lph = maybe_lph(book, false);
                    }
                }
                PlayerState::Paused => {
                    lph = maybe_lph(book, true);
                    let elapsed_ok = book
                        .event_start_instant
                        .is_some_and(|t| t.elapsed().as_secs_f64() > LISTENING_STATS_MIN_SECS);
                    if has_token
                        && !book.first_play
                        && book.listening_dirty
                        && elapsed_ok
                        && require_slot()
                    {
                        let start_ts = book.event_start_timestamp_or_now();
                        let end_ts = format_utc_iso8601(SystemTime::now());
                        book.listening_dirty = false;
                        stats = Some(book.stats_flush(
                            "Listening",
                            book.event_start_position_ms,
                            start_ts,
                            Some(end_ts),
                        ));
                    }
                }
                PlayerState::Idle if update.idle_reason == Some(IdleReason::Finished) => {
                    if has_token
                        && book.last_position_sec > 0.0
                        && book.has_position_delta()
                        && require_slot()
                    {
                        book.last_updated_position_sec = book.last_position_sec;
                        book.last_lph_attempt = Some(Instant::now());
                        lph = Some(book.lph_flush(pos_ms));
                    }
                    if has_token && !book.mark_as_finished_sent {
                        if require_slot() {
                            book.mark_as_finished_sent = true;
                            book.pending_mark_as_finished = false;
                            book.session_flushed = true;
                            book.listening_dirty = false;
                            stats = Some(book.stats_flush(
                                "MarkAsFinished",
                                book.event_start_position_ms,
                                book.event_start_timestamp_or_now(),
                                None,
                            ));
                        } else {
                            book.pending_mark_as_finished = true;
                        }
                    }
                    if deferred {
                        book.session_flushed = false;
                        book.ended = true;
                        state.active_license = None;
                        state.previous_license = None;
                    } else {
                        state.active_book = None;
                        state.active_license = None;
                        state.previous_license = None;
                    }
                }
                PlayerState::Idle
                    if update.media_dropped
                        || (matches!(
                            update.idle_reason,
                            Some(IdleReason::Cancelled | IdleReason::Error)
                        ) && matches_book) =>
                {
                    let nothing_to_flush = !book.has_pending_end_flush();
                    if nothing_to_flush {
                        state.active_book = None;
                    } else if require_slot() {
                        let (end_lph, end_stats) = Self::take_end_flush(book);
                        lph = end_lph;
                        stats = end_stats;
                        state.active_book = None;
                    } else {
                        book.ended = true;
                    }
                    state.active_license = None;
                    state.previous_license = None;
                }
                _ => {}
            }

            (lph, stats, new_title, deferred)
        };

        if let Some(permit) = permit {
            if lph.is_some() || stats.is_some() {
                permit.send(TelemetryItem::Pair(Box::new((lph, stats))));
            }
        } else if deferred {
            if queue_full {
                tracing::warn!(
                    "deferring Audible telemetry update because queue is full; state kept for retry"
                );
            } else {
                tracing::warn!("dropped Audible telemetry update because worker channel is closed");
            }
        }
        if let Some(title) = new_title {
            ctx.playback_controller().update_title(title).await;
        }
    }

    async fn on_sender_disconnected(&self, _ctx: &AppContext, _sender_id: &str) {
        let reserve = self.telemetry_tx.try_reserve();
        let queue_full = matches!(reserve, Err(mpsc::error::TrySendError::Full(())));
        let permit = reserve.ok();
        let (lph, stats, dropped) = {
            let mut state = self.state.lock().await;
            if state.is_catalog_sample {
                return;
            }
            let Some(book) = state.active_book.as_mut() else {
                return;
            };
            if permit.is_some() {
                let (lph, stats) = Self::take_end_flush(book);
                (lph, stats, false)
            } else {
                (None, None, book.has_pending_end_flush())
            }
        };
        if let Some(permit) = permit {
            if lph.is_some() || stats.is_some() {
                permit.send(TelemetryItem::Pair(Box::new((lph, stats))));
            }
        } else if dropped {
            if queue_full {
                tracing::warn!(
                    "deferring Audible disconnect telemetry flush because queue is full; state kept for retry"
                );
            } else {
                tracing::warn!(
                    "dropped Audible disconnect telemetry flush because worker channel is closed"
                );
            }
        }
    }

    async fn on_stop(&self, _ctx: &AppContext) {
        let (lph, stats) = {
            let mut state = self.state.lock().await;
            state.stopped = true;
            state.active_license = None;
            state.previous_license = None;
            let was_sample = state.is_catalog_sample;
            match state.active_book.take().filter(|_| !was_sample) {
                Some(mut book) => Self::take_end_flush(&mut book),
                None => (None, None),
            }
        };
        self.enqueue_and_wait(lph, stats, true).await;
    }
}

fn sanitize_start_time(secs: f64) -> f64 {
    if secs.is_finite() && secs >= 0.0 {
        secs
    } else {
        0.0
    }
}

fn position_to_ms(secs: f64) -> u64 {
    if secs.is_finite() && secs > 0.0 {
        (secs * 1000.0).floor() as u64
    } else {
        0
    }
}

fn build_direct_media(
    ctx: &AppContext,
    request: &LoadRequest,
    allow_loopback: bool,
    pending_rate: Option<f64>,
) -> Result<PlaybackMedia, MediaResolveError> {
    let candidate = non_empty(request.media.content_url.as_deref())
        .or_else(|| non_empty(Some(request.media.content_id.as_str())))
        .ok_or_else(|| MediaResolveError::content_unavailable("MISSING_STREAM_URL"))?;
    let parsed = Url::parse(&candidate)
        .map_err(|_| MediaResolveError::content_unavailable("INVALID_STREAM_URL"))?;
    validate_outbound_parsed_url(&parsed, allow_loopback)
        .map_err(|_| MediaResolveError::content_unavailable("INVALID_STREAM_URL"))?;
    let content_type = non_empty(Some(request.media.content_type.as_str())).unwrap_or_else(|| {
        mime_from_url_path(parsed.as_str())
            .unwrap_or(MPEG_CONTENT_TYPE)
            .to_string()
    });
    let metadata = request.media.metadata.as_ref();
    let title = non_empty(metadata.and_then(|m| m.book_title.as_deref()))
        .or_else(|| non_empty(metadata.and_then(|m| m.title.as_deref())));
    let start_time = sanitize_start_time(request.current_time);
    Ok(PlaybackMedia {
        session_id: ctx.session_id.clone(),
        streams: vec![PlaybackStream::url(parsed.to_string(), content_type)],
        stream_type: normalize_stream_type(request.media.stream_type),
        content_id: non_empty(Some(request.media.content_id.as_str())),
        title,
        subtitle: non_empty(metadata.and_then(|m| m.subtitle.as_deref())),
        artist: non_empty(metadata.and_then(|m| m.artist.as_deref())),
        album_artist: non_empty(metadata.and_then(|m| m.album_artist.as_deref())),
        album_name: non_empty(metadata.and_then(|m| m.album_name.as_deref())),
        track_number: metadata.and_then(|m| m.track_number),
        disc_number: metadata.and_then(|m| m.disc_number),
        images: validated_images(metadata),
        duration: request.media.duration.filter(|d| d.is_finite() && *d > 0.0),
        autoplay: request.autoplay,
        start_time,
        playback_rate: ctx
            .receiver
            .capabilities
            .playback_rate
            .then(|| {
                request
                    .playback_rate
                    .filter(|v| is_valid_playback_rate(*v))
                    .or(pending_rate)
            })
            .flatten(),
        custom_data: None,
    })
}

fn parse_custom_data(value: &serde_json::Value) -> Result<LoadCustomData, MediaResolveError> {
    serde_json::from_value::<LoadCustomData>(value.clone())
        .map_err(|_| MediaResolveError::invalid_request("INVALID_CUSTOM_DATA"))
}

fn extract_asin(custom: &LoadCustomData, content_id: &str) -> Option<String> {
    if let Some(raw) = custom
        .asin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        // An explicit `custom_data.asin` must be valid; never fall back past a malformed one.
        return validate_asin(raw);
    }
    validate_asin(content_id)
}

fn check_status_code(status_code: Option<&str>) -> Result<(), MediaResolveError> {
    match status_code {
        Some("Granted") => Ok(()),
        Some("Denied") => Err(MediaResolveError::new(
            MediaResolveCode::AccessDenied,
            "LICENSE_DENIED",
        )),
        _ => Err(MediaResolveError::new(
            MediaResolveCode::ContentUnavailable,
            "PRODUCT_NOT_OWNED",
        )),
    }
}

fn build_stream(
    api_base: &str,
    asin: &str,
    access_token: Option<&str>,
    license: &ContentLicense,
    supports_widevine: bool,
) -> Result<(PlaybackStream, Option<ActiveLicense>), MediaResolveError> {
    let drm_type = license
        .drm_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    match drm_type.as_deref() {
        Some("widevine") => {
            if !supports_widevine {
                return Err(MediaResolveError::content_unavailable(
                    "WIDEVINE_UNSUPPORTED",
                ));
            }
            let media_url = extract_stream_url(license, false)?;
            let drm_license_url = content_endpoint_url(api_base, asin, "drmlicense")
                .map_err(map_audible_error)?
                .to_string();
            let mut drm = DrmInfo::new(DrmSystem::Widevine, drm_license_url.clone())
                .with_audio_robustness(
                    WIDEVINE_AUDIO_ROBUSTNESS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                );
            if let Some(cert) = non_empty(license.certificate.as_deref()) {
                drm = drm.with_server_certificate(cert);
            }
            let stream = stream(media_url, DASH_CONTENT_TYPE).with_drm(drm);
            let active = ActiveLicense {
                license_url: drm_license_url,
                access_token: access_token.map(str::to_string),
            };
            Ok((stream, Some(active)))
        }
        Some("hls") => Ok((
            stream(extract_stream_url(license, false)?, HLS_CONTENT_TYPE),
            None,
        )),
        Some("dash") => Ok((
            stream(extract_stream_url(license, false)?, DASH_CONTENT_TYPE),
            None,
        )),
        Some("mpeg") => Ok((
            stream(extract_stream_url(license, true)?, MPEG_CONTENT_TYPE),
            None,
        )),
        None => Ok((
            stream(extract_stream_url(license, false)?, MPEG_CONTENT_TYPE),
            None,
        )),
        Some(_) => Err(MediaResolveError::content_unavailable(
            "UNSUPPORTED_DRM_TYPE",
        )),
    }
}

/// Build a stream typed by its URL path extension, falling back to `labelled`:
/// the selected license URL can point to a different container than the grant advertises.
fn stream(url: String, labelled: &str) -> PlaybackStream {
    let content_type = mime_from_url_path(&url).unwrap_or(labelled);
    PlaybackStream::url(url.clone(), content_type)
}

fn extract_stream_url(
    license: &ContentLicense,
    prefer_offline_url: bool,
) -> Result<String, MediaResolveError> {
    let license_response = non_empty(license.license_response.as_deref());
    let offline_url = license
        .content_metadata
        .as_ref()
        .and_then(|meta| meta.content_url.as_ref())
        .and_then(|url| non_empty(url.offline_url.as_deref()));

    // For `DrmType.MPEG`, Audible's APK (`Lw05;->a`) reads `offline_url` as the
    // media URI while `license_response` may hold a base64 voucher string.
    let ordered = if prefer_offline_url {
        [offline_url, license_response]
    } else {
        [license_response, offline_url]
    };

    let mut saw_candidate = false;
    for candidate in ordered.into_iter().flatten() {
        saw_candidate = true;
        if let Ok(parsed) = Url::parse(&candidate) {
            if validate_outbound_parsed_url(&parsed, false).is_ok() {
                return Ok(parsed.to_string());
            }
        }
    }
    let detail = if saw_candidate {
        "INVALID_STREAM_URL"
    } else {
        "MISSING_STREAM_URL"
    };
    Err(MediaResolveError::content_unavailable(detail))
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn validated_images(
    metadata: Option<&vibecast_sdk::MediaMetadata>,
) -> Vec<vibecast_sdk::MediaImage> {
    metadata
        .map(|m| {
            m.images
                .iter()
                .filter_map(|img| {
                    let trimmed = img.url.trim();
                    let parsed = Url::parse(trimmed).ok()?;
                    validate_outbound_parsed_url(&parsed, false).ok()?;
                    Some(vibecast_sdk::MediaImage {
                        url: parsed.to_string(),
                        height: img.height,
                        width: img.width,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn map_audible_error(error: AudibleError) -> MediaResolveError {
    match error {
        AudibleError::Status(status) => MediaResolveError::from_http_status(status, None),
        AudibleError::Http(_) => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, "HTTP_ERROR")
        }
        AudibleError::BodyRead => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, "RESPONSE_READ_ERROR")
        }
        AudibleError::Decode => {
            MediaResolveError::new(MediaResolveCode::UpstreamFailure, "DECODE_ERROR")
        }
        AudibleError::InvalidUrl => MediaResolveError::invalid_request("INVALID_URL"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde_json::json;
    use vibecast_sdk::{
        DrmCapability, DrmSecurityLevel, HeaderMap, MediaImage, MediaInfo, MediaMetadata,
        PlayerCapabilities, ReceiverContext, StreamSource, StreamType,
    };
    use wiremock::matchers::{body_json, header, header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn resolve_marketplace_base(marketplace: Option<&str>) -> Option<&'static str> {
        resolve_marketplace(marketplace).map(|(_id, base)| base)
    }

    fn context(with_widevine: bool) -> AppContext {
        let mut receiver = ReceiverContext::new(
            "Living Room",
            "Chromecast",
            "receiver-device-id",
            PathBuf::from("/tmp/vibecast-tests/apps/audible"),
        );
        receiver.capabilities = if with_widevine {
            PlayerCapabilities {
                drm: vec![DrmCapability::new(
                    DrmSystem::Widevine,
                    Some(DrmSecurityLevel::L3),
                )],
                playback_rate: true,
                ..PlayerCapabilities::default()
            }
        } else {
            PlayerCapabilities {
                playback_rate: true,
                ..PlayerCapabilities::default()
            }
        };
        AppContext::new(
            "sess-1",
            "pid-1",
            AUDIBLE_APP_ID,
            reqwest::Client::new(),
            receiver,
            Arc::new(vibecast_sdk::NoopSenderChannel),
        )
    }

    async fn launch_session(server: &MockServer, ctx: &AppContext) -> Arc<dyn AppSession> {
        let app = AudibleApp::with_api_base(server.uri());
        app.launch(ctx, LaunchCredentials::default())
            .await
            .expect("launch should succeed")
    }

    fn load_request(
        content_id: &str,
        custom_data: Option<serde_json::Value>,
        metadata: Option<MediaMetadata>,
    ) -> LoadRequest {
        LoadRequest {
            request_id: 1,
            media: MediaInfo {
                content_id: content_id.into(),
                content_type: "audio/mpeg".into(),
                stream_type: StreamType::Buffered,
                metadata,
                duration: None,
                custom_data,
                content_url: None,
                media_category: None,
                start_absolute_time: None,
                is_live_media: None,
            },
            autoplay: true,
            current_time: 42.5,
            playback_rate: None,
            custom_data: None,
        }
    }

    struct RecordingForwarder {
        called: AtomicBool,
    }

    #[async_trait]
    impl LicenseForwarder for RecordingForwarder {
        async fn forward(&self, _request: LicenseRequest, _route: LicenseRoute) -> LicenseResponse {
            self.called.store(true, Ordering::SeqCst);
            LicenseResponse::ok(b"forwarded".to_vec())
        }
    }

    #[test]
    fn manifest_matches_audible_identity_and_has_no_custom_namespaces() {
        let manifest = AudibleApp::new().manifest();
        assert_eq!(manifest.app_key, "audible");
        assert_eq!(manifest.app_ids, &["25456794"]);
        assert_eq!(manifest.display_name, "Audible");
        assert!(manifest.namespaces.is_empty());
        assert!(manifest.settings.settings().is_empty());
    }

    #[test]
    fn marketplace_mapping_allowlists_known_values_and_rejects_hostile_input() {
        assert_eq!(
            resolve_marketplace_base(None),
            Some("https://api.audible.com/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("   ")),
            Some("https://api.audible.com/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AF2M0KC94RCEA")),
            Some("https://api.audible.com/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A2I9A3Q2GNFNGQ")),
            Some("https://api.audible.co.uk/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AN7V1F1VY261K")),
            Some("https://api.audible.de/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A2728XDNODOQ8T")),
            Some("https://api.audible.fr/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AN7EY7DTAW63G")),
            Some("https://api.audible.com.au/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("a1qap3mou4173j")),
            Some("https://api.audible.co.jp/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A2N7FU2W2BU2ZC")),
            Some("https://api.audible.it/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AJO3FBRUE6J4S")),
            Some("https://api.audible.in/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A2CQZ5RBY40XE")),
            Some("https://api.audible.ca/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("ALMIKO4SZCSAR")),
            Some("https://api.audible.es/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("A10J1VAYUDTYRN")),
            Some("https://api.audible.com.br/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("co.uk")),
            Some("https://api.audible.co.uk/1.0")
        );
        assert_eq!(
            resolve_marketplace_base(Some("AUDIBLE_DE")),
            Some("https://api.audible.de/1.0")
        );

        for hostile in [
            "evil.example.com",
            "127.0.0.1:8080",
            "com@evil.example",
            "de/../../admin",
            "http://169.254.169.254",
            "unknown",
        ] {
            assert_eq!(
                resolve_marketplace_base(Some(hostile)),
                None,
                "expected {hostile:?} to be rejected"
            );
        }
    }

    #[test]
    fn asin_validation_rejects_traversal_and_injection() {
        assert_eq!(validate_asin("B08G9PRS1K").as_deref(), Some("B08G9PRS1K"));
        assert_eq!(validate_asin(" 012345678X ").as_deref(), Some("012345678X"));
        assert_eq!(validate_asin("pod_123-abc").as_deref(), Some("pod_123-abc"));
        for bad in [
            "",
            "   ",
            "..",
            "../secret",
            "B08/foo",
            "B08?token=x",
            "B08#frag",
            "B08%2Ffoo",
            "B08\nfoo",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert_eq!(validate_asin(bad), None, "expected {bad:?} to be rejected");
        }
    }

    #[test]
    fn debug_redacts_access_token_and_challenge() {
        let custom = LoadCustomData {
            asin: Some("B08G9PRS1K".into()),
            access_token: Some("super-secret-token".into()),
            marketplace: Some("AF2M0KC94RCEA".into()),
            loading_type: Some("Streaming".into()),
            artists: Some("Narrator".into()),
            title: Some("Book".into()),
            narration_speed: Some(1.25),
        };
        let dbg = format!("{custom:?}");
        assert!(!dbg.contains("super-secret-token"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");

        let drm_req = crate::models::DrmLicenseRequest {
            consumption_type: "Streaming",
            drm_type: "Widevine",
            license_challenge: "secret-challenge-b64".into(),
        };
        let drm_dbg = format!("{drm_req:?}");
        assert!(!drm_dbg.contains("secret-challenge-b64"), "{drm_dbg}");
        assert!(drm_dbg.contains("[REDACTED]"), "{drm_dbg}");

        let license_resp = crate::models::AclsDrmLicenseResponse {
            license: Some("secret-license-b64".into()),
        };
        assert!(!format!("{license_resp:?}").contains("secret-license-b64"));

        let content_resp = crate::models::ContentLicense {
            license_response: Some("https://secret.example/voucher".into()),
            license_id: Some("secret-license-id".into()),
            certificate: Some("secret-cert-b64".into()),
            acr: Some("secret-acr-id".into()),
            content_metadata: Some(crate::models::ContentMetadata {
                chapter_info: None,
                content_reference: None,
                content_url: Some(crate::models::ContentUrl {
                    offline_url: Some("https://secret-cdn.example/signed-offline.mp3".into()),
                }),
            }),
            ..Default::default()
        };
        let content_dbg = format!("{content_resp:?}");
        assert!(!content_dbg.contains("secret.example"), "{content_dbg}");
        assert!(!content_dbg.contains("secret-license-id"), "{content_dbg}");
        assert!(!content_dbg.contains("secret-cert-b64"), "{content_dbg}");
        assert!(!content_dbg.contains("secret-acr-id"), "{content_dbg}");
        assert!(!content_dbg.contains("secret-cdn.example"), "{content_dbg}");
        assert!(
            content_dbg.contains("has_offline_url: true"),
            "{content_dbg}"
        );
        assert!(
            content_dbg.contains("has_certificate: true"),
            "{content_dbg}"
        );
        assert!(content_dbg.contains("has_acr: true"), "{content_dbg}");

        let active = ActiveLicense {
            license_url: "https://api.audible.com/1.0/content/B08G9PRS1K/drmlicense".into(),
            access_token: Some("secret-active-token".into()),
        };
        let active_dbg = format!("{active:?}");
        assert!(!active_dbg.contains("secret-active-token"), "{active_dbg}");
        assert!(active_dbg.contains("[REDACTED]"), "{active_dbg}");
    }

    #[tokio::test]
    async fn catalog_sample_and_missing_custom_data_pass_through_without_acls() {
        let server = MockServer::start().await;
        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;

        let metadata = MediaMetadata {
            metadata_type: 3,
            book_title: Some("Project Hail Mary".into()),
            artist: Some("Andy Weir".into()),
            images: vec![MediaImage {
                url: "https://cdn.example/cover.jpg".into(),
                width: Some(500),
                height: Some(500),
            }],
            ..Default::default()
        };

        for custom in [None, Some(json!({ "loading_type": "CATALOG_SAMPLE" }))] {
            let mut req = load_request(
                "https://cdn.example/sample.mp3",
                custom,
                Some(metadata.clone()),
            );
            req.media.content_type = "audio/mpeg".into();
            let media = session
                .resolve_media(&ctx, &req)
                .await
                .expect("sample/direct load should pass through");
            assert_eq!(
                media.streams[0].source,
                StreamSource::Url("https://cdn.example/sample.mp3".into())
            );
            assert_eq!(media.streams[0].content_type, "audio/mpeg");
            assert!(media.streams[0].drm.is_none());
            assert_eq!(media.title.as_deref(), Some("Project Hail Mary"));
        }

        // No ACLS call may be made for samples or absent customData.
        assert!(server.received_requests().await.unwrap().is_empty());

        // Hostile loopback sample URL is still rejected when api_base_override is absent.
        let prod_session = AudibleApp::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();
        let err = prod_session
            .resolve_media(
                &ctx,
                &load_request(
                    "http://127.0.0.1/secret.mp3",
                    Some(json!({ "loading_type": "CATALOG_SAMPLE" })),
                    None,
                ),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
        assert_eq!(err.detail_code.as_deref(), Some("INVALID_STREAM_URL"));
    }

    #[tokio::test]
    async fn resolves_widevine_media_exact_wire_contract_and_proxies_license_challenge() {
        let server = MockServer::start().await;
        let raw_challenge = b"widevine-challenge-bytes";
        let raw_license = b"widevine-license-bytes";
        let server_cert_b64 = STANDARD.encode(b"widevine-service-cert");

        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/licenserequest"))
            .and(header("x-amz-access-token", "tok-xyz"))
            .and(header("accept", "application/json"))
            .and(header("content-type", "application/json"))
            .and(body_json(json!({
                "supported_drm_types": ["Widevine", "Mpeg"],
                "response_groups": RESPONSE_GROUPS,
                "chapter_titles_type": "Flat",
                "supported_media_features": {
                    "previews": true,
                    "catalog_samples": true
                },
                "consumption_type": "Streaming"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "license_id": "lic-42",
                    "status_code": "Granted",
                    "certificate": server_cert_b64,
                    "acr": "acr-99",
                    "license_response_type": "DASH",
                    "license_response": "https://cdn.example/book.mpd",
                    "playback_info": {
                        "narration_speed": { "value": "1.25" }
                    },
                    "content_metadata": {
                        "content_reference": { "version": "12345" },
                        "chapter_info": {
                            "runtime_length_sec": 36000.0,
                            "chapters": [
                                { "title": "Opening Credits", "start_offset_ms": 0, "length_ms": 60000 },
                                { "title": "Chapter One", "start_offset_ms": 60000, "length_ms": 120000 }
                            ]
                        }
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/drmlicense"))
            .and(header("x-amz-access-token", "tok-xyz"))
            .and(header("client-id", "AudibleWebGoogleCastReceiver"))
            .and(header("cache-control", "no-cache"))
            .and(header("pragma", "no-cache"))
            .and(body_json(json!({
                "consumption_type": "Streaming",
                "drm_type": "Widevine",
                "licenseChallenge": STANDARD.encode(raw_challenge)
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "license": STANDARD.encode(raw_license)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let req = load_request(
            "B09ABC1234",
            Some(json!({
                "access_token": "tok-xyz",
                "marketplace": "AF2M0KC94RCEA",
                "loading_type": "Streaming",
                "artists": "Ray Porter"
            })),
            Some(MediaMetadata {
                metadata_type: 3,
                book_title: Some("Dune".into()),
                ..Default::default()
            }),
        );

        let media = session
            .resolve_media(&ctx, &req)
            .await
            .expect("Widevine resolve should succeed");
        assert_eq!(media.content_id.as_deref(), Some("B09ABC1234"));
        assert_eq!(media.title.as_deref(), Some("Opening Credits"));
        assert_eq!(media.artist.as_deref(), Some("Ray Porter"));
        assert_eq!(media.album_name.as_deref(), Some("Dune"));
        assert_eq!(media.duration, Some(36000.0));
        assert_eq!(media.playback_rate, Some(1.25));
        assert_eq!(media.streams[0].content_type, "application/dash+xml");
        let drm = media.streams[0].drm.as_ref().expect("drm info expected");
        assert_eq!(drm.system, DrmSystem::Widevine);
        assert_eq!(
            drm.license_url,
            format!("{}/content/B09ABC1234/drmlicense", server.uri())
        );
        assert_eq!(
            drm.server_certificate.as_deref(),
            Some(server_cert_b64.as_str())
        );
        assert_eq!(
            drm.audio_robustness,
            vec!["HW_SECURE_CRYPTO", "SW_SECURE_CRYPTO"]
        );

        let requests = server.received_requests().await.unwrap();
        assert!(requests[0].headers.get("authorization").is_none());

        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let license_resp = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: raw_challenge.to_vec(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: drm.license_url.clone(),
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;

        assert!(!forwarder.called.load(Ordering::SeqCst));
        assert_eq!(license_resp.status, 200);
        assert_eq!(license_resp.body, raw_license);

        // Unrelated route fails closed with 409 instead of forwarding raw challenge bytes.
        let other = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: vec![1, 2, 3],
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r1".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r1".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: "https://other.example/license".into(),
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert!(!forwarder.called.load(Ordering::SeqCst));
        assert_eq!(other.status, 409);
        assert_eq!(other.body, b"license session unavailable");
    }

    #[tokio::test]
    async fn narration_speed_precedence_and_pre_load_set_playback_rate() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09RATE000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mp3",
                    "playback_info": { "narration_speed": { "value": "1.1" } }
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;

        // Pre-LOAD SET_PLAYBACK_RATE beats license narration_speed.
        session.on_playback_rate_changed(&ctx, 1.5).await;
        let media = session
            .resolve_media(
                &ctx,
                &load_request("B09RATE000", Some(json!({ "asin": "B09RATE000" })), None),
            )
            .await
            .unwrap();
        assert_eq!(media.playback_rate, Some(1.5));

        // Explicit customData.narration_speed beats pending_session_rate and license value
        // on a fresh session (no active_book yet).
        let fresh_session = launch_session(&server, &ctx).await;
        fresh_session.on_playback_rate_changed(&ctx, 1.75).await;
        let media2 = fresh_session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09RATE000",
                    Some(json!({ "asin": "B09RATE000", "narration_speed": "2.0" })),
                    None,
                ),
            )
            .await
            .unwrap();
        assert_eq!(media2.playback_rate, Some(2.0));
    }

    #[tokio::test]
    async fn reports_lph_stats_and_chapter_title_updates() {
        #[derive(Default)]
        struct RecordingPlayback {
            titles: Mutex<Vec<String>>,
        }
        #[async_trait]
        impl vibecast_sdk::PlaybackController for RecordingPlayback {
            async fn load(&self, _media: PlaybackMedia) {}
            async fn play(&self) {}
            async fn pause(&self) {}
            async fn seek(&self, _position: f64) {}
            async fn stop(&self) {}
            async fn update_title(&self, title: String) {
                self.titles.lock().await.push(title);
            }
        }

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09STAT000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "license_id": "lic-stat",
                    "acr": "acr-stat",
                    "status_code": "Granted",
                    "license_response_type": "DASH",
                    "license_response": "https://cdn.example/book.mpd",
                    "content_metadata": {
                        "content_reference": { "version": "999" },
                        "chapter_info": {
                            "runtime_length_sec": 300.0,
                            "chapters": [
                                { "title": "Ch 1", "start_offset_ms": 0, "length_ms": 60000 },
                                {
                                    "title": "A Very Long Chapter Title That Definitely Exceeds Forty Five Characters",
                                    "start_offset_ms": 60000,
                                    "length_ms": 240000
                                }
                            ]
                        }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .and(header("x-amz-access-token", "tok-stat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09STAT000"))
            .and(header("x-amz-access-token", "tok-stat"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let recorder = Arc::new(RecordingPlayback::default());
        let ctx = context(true).with_playback_controller(recorder.clone());
        let session = launch_session(&server, &ctx).await;
        let mut req = load_request(
            "B09STAT000",
            Some(json!({
                "asin": "B09STAT000",
                "access_token": "tok-stat",
                "marketplace": "AF2M0KC94RCEA"
            })),
            None,
        );
        req.current_time = 0.0;
        session.resolve_media(&ctx, &req).await.unwrap();

        // First Playing emits StartListening (no event_end_timestamp).
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STAT000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 5.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.5,
                    media_dropped: false,
                },
            )
            .await;

        // Jumping from 5s to 75s crosses the 60s chapter boundary (truncated at 45 chars + "...").
        // Pause bypasses the 60s wall-clock timer and sends LPH when |pos - last_updated| > 60s.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STAT000".into()),
                    player_state: PlayerState::Paused,
                    current_time: 75.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.5,
                    media_dropped: false,
                },
            )
            .await;

        let titles = recorder.titles.lock().await.clone();
        assert_eq!(titles.len(), 1);
        assert_eq!(
            titles[0],
            format!(
                "{}...",
                "A Very Long Chapter Title That Definitely Exceeds Forty Five Characters"
                    .chars()
                    .take(45)
                    .collect::<String>()
            )
        );

        // Resume at 75s (unchanged) -> disconnect flushes Listening without duplicating LPH(75s);
        // advancing to 76s before disconnect verifies the updated LPH upload and that on_stop does not double-flush.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STAT000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 76.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.5,
                    media_dropped: false,
                },
            )
            .await;
        session.on_sender_disconnected(&ctx, "sender-1").await;
        session.on_stop(&ctx).await;

        let reqs = server.received_requests().await.unwrap();
        let license_req = reqs
            .iter()
            .find(|r| r.url.path() == "/content/B09STAT000/licenserequest")
            .expect("licenserequest");
        assert_eq!(
            license_req
                .headers
                .get("accept-language")
                .and_then(|v| v.to_str().ok()),
            Some("en-US")
        );
        let lph_reqs: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/lastpositions/B09STAT000")
            .collect();
        assert_eq!(lph_reqs.len(), 2);
        let lph_body: serde_json::Value = serde_json::from_slice(&lph_reqs[0].body).unwrap();
        assert_eq!(lph_body["acr"], "acr-stat");
        assert_eq!(lph_body["asin"], "B09STAT000");
        assert_eq!(lph_body["version"], "999");
        assert_eq!(lph_body["position_ms"], 75000);
        let lph_final: serde_json::Value = serde_json::from_slice(&lph_reqs[1].body).unwrap();
        assert_eq!(lph_final["position_ms"], 76000);

        let stat_reqs: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/stats/events")
            .collect();
        assert_eq!(stat_reqs.len(), 2);
        let start_body: serde_json::Value = serde_json::from_slice(&stat_reqs[0].body).unwrap();
        assert_eq!(start_body["device_type_id"], "A10KISP2GWF0E4");
        assert_eq!(start_body["marketplace"], "AF2M0KC94RCEA");
        assert_eq!(start_body["stats"][0]["event_type"], "StartListening");
        assert_eq!(start_body["stats"][0]["license_id"], "lic-stat");
        assert_eq!(start_body["stats"][0]["store"], "Audible");
        assert_eq!(start_body["stats"][0]["event_start_position"], 5000);
        assert_eq!(
            start_body["stats"][0]["local_timezone"],
            detect_local_timezone()
        );
        assert!(start_body["stats"][0].get("event_end_timestamp").is_none());
        assert_eq!(start_body["stats"][0]["narration_speed"], 1.5);
        assert_eq!(start_body["stats"][0]["audio_type"], "DASH");
        assert_eq!(
            start_body["stats"][0]["secondary_device_type_id"],
            "GoogleCast"
        );

        let listen_body: serde_json::Value = serde_json::from_slice(&stat_reqs[1].body).unwrap();
        assert_eq!(listen_body["stats"][0]["event_type"], "Listening");
        assert!(listen_body["stats"][0].get("event_end_timestamp").is_some());
    }

    #[tokio::test]
    async fn rejects_widevine_response_when_sink_lacks_widevine() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted"
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(
                &ctx,
                &load_request("B09ABC1234", Some(json!({ "asin": "B09ABC1234" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
        assert_eq!(err.detail_code.as_deref(), Some("WIDEVINE_UNSUPPORTED"));
    }

    #[tokio::test]
    async fn rejects_hostile_marketplace_without_network_call() {
        let ctx = context(true);
        let session = AudibleApp::new()
            .launch(&ctx, LaunchCredentials::default())
            .await
            .unwrap();
        let req = load_request(
            "B09ABC1234",
            Some(json!({ "marketplace": "attacker.example.com" })),
            None,
        );
        let err = session.resolve_media(&ctx, &req).await.unwrap_err();
        assert_eq!(err.code, MediaResolveCode::InvalidRequest);
        assert_eq!(err.detail_code.as_deref(), Some("UNSUPPORTED_MARKETPLACE"));
    }

    #[tokio::test]
    async fn rejects_invalid_asin_without_fallback_to_content_id() {
        let server = MockServer::start().await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(
                &ctx,
                &load_request("B09ABC1234", Some(json!({ "asin": "../evil" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::InvalidRequest);
        assert_eq!(err.detail_code.as_deref(), Some("INVALID_ASIN"));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn maps_upstream_errors_and_malformed_json_without_leaking_secrets() {
        for (status, expected_code) in [
            (401, MediaResolveCode::AuthRequired),
            (403, MediaResolveCode::AccessDenied),
            (500, MediaResolveCode::UpstreamFailure),
        ] {
            let server = MockServer::start().await;
            let secret = "do-not-leak-token-value";
            Mock::given(method("POST"))
                .and(path("/content/B09ABC1234/licenserequest"))
                .and(header_exists("x-amz-access-token"))
                .respond_with(
                    ResponseTemplate::new(status).set_body_string(format!("bad body {secret}")),
                )
                .mount(&server)
                .await;
            let ctx = context(true);
            let session = launch_session(&server, &ctx).await;
            let err = session
                .resolve_media(
                    &ctx,
                    &load_request("B09ABC1234", Some(json!({ "access_token": secret })), None),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, expected_code, "status {status}");
            assert!(!err.to_string().contains(secret));
        }

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json-secret"))
            .mount(&server)
            .await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(
                &ctx,
                &load_request("B09ABC1234", Some(json!({ "asin": "B09ABC1234" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(err.detail_code.as_deref(), Some("DECODE_ERROR"));
        assert!(!err.to_string().contains("not-json-secret"));
    }

    #[tokio::test]
    async fn license_exchange_clears_on_stop_and_redacts_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09ABC1234/drmlicense"))
            .respond_with(ResponseTemplate::new(403).set_body_string("secret-server-error"))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09ABC1234"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let media = session
            .resolve_media(
                &ctx,
                &load_request("B09ABC1234", Some(json!({ "access_token": "tok" })), None),
            )
            .await
            .unwrap();
        let license_url = media.streams[0].drm.as_ref().unwrap().license_url.clone();

        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let failed = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: b"challenge".to_vec(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: license_url.clone(),
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert_eq!(failed.status, 403);
        assert_eq!(failed.body, b"license request failed");

        session.on_stop(&ctx).await;
        let stopped_resp = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: b"challenge".to_vec(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: license_url,
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert!(!forwarder.called.load(Ordering::SeqCst));
        assert_eq!(stopped_resp.status, 409);
        assert_eq!(stopped_resp.body, b"license session unavailable");
    }

    #[tokio::test]
    async fn title_being_replaced_can_still_fetch_its_license() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path_regex("/licenserequest$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path_regex("/drmlicense$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"license": "bGlj"})))
            .mount(&server)
            .await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let mut first_url = None;
        for (asin, status) in [
            ("B09ABC1234", 200),
            ("B09ABC1235", 200),
            ("B09ABC1236", 409),
        ] {
            let media = session
                .resolve_media(&ctx, &load_request(asin, Some(json!({"asin": asin})), None))
                .await
                .unwrap();
            let url = media.streams[0].drm.as_ref().unwrap().license_url.clone();
            let license = LicenseRequest {
                session_id: "sess-1".into(),
                body: b"challenge".to_vec(),
                content_type: "application/octet-stream".into(),
                route_id: Some("r0".into()),
                headers: HeaderMap::new(),
            };
            let route = LicenseRoute {
                route_id: "r0".into(),
                system: DrmSystem::Widevine,
                upstream_url: first_url.get_or_insert(url).clone(),
                headers: HeaderMap::new(),
            };
            let response = session
                .resolve_license(&ctx, license, route, &forwarder)
                .await;
            assert_eq!(response.status, status, "the first title, after {asin}");
        }
    }

    #[tokio::test]
    async fn an_ended_title_leaves_no_license_token_of_an_earlier_load() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path_regex("/licenserequest$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd"
                }
            })))
            .mount(&server)
            .await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let book = load_request("B09ABC1234", Some(json!({"asin": "B09ABC1234"})), None);
        // Another sender plays the same title, which has the same license URL.
        let sample = load_request("https://cdn.example/sample.mp3", None, None);
        for replacement in [&book, &sample] {
            let media = session.resolve_media(&ctx, &book).await.unwrap();
            let license_url = media.streams[0].drm.as_ref().unwrap().license_url.clone();
            let media = session.resolve_media(&ctx, replacement).await.unwrap();
            let stopped = PlaybackState {
                content_id: media.content_id,
                player_state: PlayerState::Idle,
                current_time: 0.0,
                duration: None,
                idle_reason: Some(IdleReason::Cancelled),
                playback_rate: 0.0,
                media_dropped: true,
            };
            session.on_playback_update(&ctx, stopped).await;
            let license = LicenseRequest {
                session_id: "sess-1".into(),
                body: b"challenge".to_vec(),
                content_type: "application/octet-stream".into(),
                route_id: Some("r0".into()),
                headers: HeaderMap::new(),
            };
            let route = LicenseRoute {
                route_id: "r0".into(),
                system: DrmSystem::Widevine,
                upstream_url: license_url,
                headers: HeaderMap::new(),
            };
            let forwarder = RecordingForwarder {
                called: AtomicBool::new(false),
            };
            let response = session
                .resolve_license(&ctx, license, route, &forwarder)
                .await;
            assert_eq!(response.status, 409);
        }
    }

    #[tokio::test]
    async fn dropped_unrelated_load_clears_committed_book_and_licenses() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path_regex("/licenserequest$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd"
                }
            })))
            .mount(&server)
            .await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let book_a = load_request("B09ABC1111", Some(json!({"asin": "B09ABC1111"})), None);
        let book_b = load_request("B09ABC2222", Some(json!({"asin": "B09ABC2222"})), None);
        let media_a = session.resolve_media(&ctx, &book_a).await.unwrap();
        let license_a = media_a.streams[0].drm.as_ref().unwrap().license_url.clone();
        let media_b = session.resolve_media(&ctx, &book_b).await.unwrap();
        let license_b = media_b.streams[0].drm.as_ref().unwrap().license_url.clone();

        // A superseding load C fails before committing, so the hub reports
        // `media_dropped: true` with C's content_id.
        let dropped = PlaybackState {
            content_id: Some("B09OTHER99".into()),
            player_state: PlayerState::Idle,
            current_time: 999.0,
            duration: None,
            idle_reason: Some(IdleReason::Error),
            playback_rate: 2.0,
            media_dropped: true,
        };
        session.on_playback_update(&ctx, dropped).await;
        for url in [license_a, license_b] {
            let license = LicenseRequest {
                session_id: "sess-1".into(),
                body: b"challenge".to_vec(),
                content_type: "application/octet-stream".into(),
                route_id: Some("r0".into()),
                headers: HeaderMap::new(),
            };
            let route = LicenseRoute {
                route_id: "r0".into(),
                system: DrmSystem::Widevine,
                upstream_url: url,
                headers: HeaderMap::new(),
            };
            let forwarder = RecordingForwarder {
                called: AtomicBool::new(false),
            };
            let response = session
                .resolve_license(&ctx, license, route, &forwarder)
                .await;
            assert_eq!(response.status, 409);
        }
    }

    #[tokio::test]
    async fn mpeg_prefers_offline_url_over_voucher_license_response() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09MPEG000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "base64-voucher-not-a-url",
                    "content_metadata": {
                        "content_url": {
                            "offline_url": "https://cdn.example/sample.mp3"
                        }
                    }
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let media = session
            .resolve_media(
                &ctx,
                &load_request("B09MPEG000", Some(json!({ "asin": "B09MPEG000" })), None),
            )
            .await
            .expect("Mpeg should resolve offline_url");
        assert_eq!(
            media.streams[0].source,
            StreamSource::Url("https://cdn.example/sample.mp3".into())
        );
        assert_eq!(media.streams[0].content_type, "audio/mpeg");
    }

    #[tokio::test]
    async fn failed_subsequent_load_preserves_active_license_context() {
        let server = MockServer::start().await;
        let raw_license = b"still-valid-license";
        Mock::given(method("POST"))
            .and(path("/content/B09FIRST00/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/first.mpd"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09FIRST00/drmlicense"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "license": STANDARD.encode(raw_license)
            })))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let first = session
            .resolve_media(
                &ctx,
                &load_request("B09FIRST00", Some(json!({ "access_token": "tok" })), None),
            )
            .await
            .unwrap();
        let license_url = first.streams[0].drm.as_ref().unwrap().license_url.clone();

        // Failing second load must not clear the first stream's active license.
        let err = session
            .resolve_media(
                &ctx,
                &load_request("B09BAD", Some(json!({ "asin": "../invalid" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::InvalidRequest);

        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let renewed = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: b"challenge".to_vec(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                    headers: HeaderMap::new(),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: license_url,
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert!(!forwarder.called.load(Ordering::SeqCst));
        assert_eq!(renewed.status, 200);
        assert_eq!(renewed.body, raw_license);
    }

    #[tokio::test]
    async fn dedicated_http_client_does_not_share_cookies_or_follow_redirects() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09COOKIE1/licenserequest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("set-cookie", "session=secret-cookie; Path=/")
                    .set_body_json(json!({
                        "content_license": {
                            "drm_type": "Mpeg",
                            "status_code": "Granted",
                            "license_response": "https://cdn.example/one.mp3"
                        }
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09COOKIE2/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/two.mp3"
                        }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09REDIR00/licenserequest"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/redirect-target", server.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = context(false);
        // Like the shared client in production.
        ctx.http = reqwest::Client::builder()
            .cookie_store(true)
            .build()
            .unwrap();
        let session = launch_session(&server, &ctx).await;
        session
            .resolve_media(
                &ctx,
                &load_request("B09COOKIE1", Some(json!({ "access_token": "tok" })), None),
            )
            .await
            .unwrap();
        session
            .resolve_media(
                &ctx,
                &load_request("B09COOKIE2", Some(json!({ "asin": "B09COOKIE2" })), None),
            )
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        assert!(reqs[1].headers.get("cookie").is_none());

        let redir_err = session
            .resolve_media(
                &ctx,
                &load_request("B09REDIR00", Some(json!({ "asin": "B09REDIR00" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(redir_err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn rejects_adrm_and_denied_licenses() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09ADRM000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Adrm",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.aax"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09DENIED0/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Denied"
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(
                &ctx,
                &load_request("B09ADRM000", Some(json!({ "asin": "B09ADRM000" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
        assert_eq!(err.detail_code.as_deref(), Some("UNSUPPORTED_DRM_TYPE"));

        let err = session
            .resolve_media(
                &ctx,
                &load_request("B09DENIED0", Some(json!({ "asin": "B09DENIED0" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::AccessDenied);
        assert_eq!(err.detail_code.as_deref(), Some("LICENSE_DENIED"));
    }

    #[tokio::test]
    async fn rejects_oversized_license_response_body() {
        let server = MockServer::start().await;
        let oversized = vec![b'a'; crate::api::MAX_RESPONSE_BYTES + 64];
        Mock::given(method("POST"))
            .and(path("/content/B09BIG0000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(oversized))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let err = session
            .resolve_media(
                &ctx,
                &load_request("B09BIG0000", Some(json!({ "asin": "B09BIG0000" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(err.detail_code.as_deref(), Some("RESPONSE_READ_ERROR"));
    }

    #[tokio::test]
    async fn propagates_context_user_agent_and_http_timeout() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09UA00000/licenserequest"))
            .and(header("user-agent", "CustomCastUA/1.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/ua.mp3"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09SLOW000/licenserequest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(1_000))
                    .set_body_json(json!({
                        "content_license": {
                            "drm_type": "Mpeg",
                            "status_code": "Granted",
                            "license_response": "https://cdn.example/slow.mp3"
                        }
                    })),
            )
            .mount(&server)
            .await;

        let mut ua_ctx = context(false);
        ua_ctx.receiver.user_agent = "CustomCastUA/1.0".into();
        let ua_session = launch_session(&server, &ua_ctx).await;

        ua_session
            .resolve_media(
                &ua_ctx,
                &load_request("B09UA00000", Some(json!({ "asin": "B09UA00000" })), None),
            )
            .await
            .expect("custom user-agent should be sent");

        let timeout_ctx = context(false).with_http_timeout(std::time::Duration::from_millis(150));
        let timeout_session = launch_session(&server, &timeout_ctx).await;

        let err = timeout_session
            .resolve_media(
                &timeout_ctx,
                &load_request("B09SLOW000", Some(json!({ "asin": "B09SLOW000" })), None),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::UpstreamFailure);
        assert_eq!(err.detail_code.as_deref(), Some("HTTP_ERROR"));
    }

    #[tokio::test]
    async fn rejects_invalid_access_token_header_bytes_without_network_call() {
        assert!(!is_valid_access_token(""));
        let server = MockServer::start().await;
        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        for bad_token in [
            "bad\r\ntoken",
            "tok\nen",
            "bad\ttoken",
            "bad token",
            "non-ascii-\u{00e9}",
        ] {
            let err = session
                .resolve_media(
                    &ctx,
                    &load_request(
                        "B09TOK0000",
                        Some(json!({ "access_token": bad_token })),
                        None,
                    ),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, MediaResolveCode::InvalidRequest);
            assert_eq!(err.detail_code.as_deref(), Some("INVALID_ACCESS_TOKEN"));
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ignores_non_positive_sender_duration_and_rejects_ssrf_stream_urls() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09DUR0000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mp3"
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        for bad_dur in [0.0, -10.0, f64::NAN, f64::INFINITY] {
            let mut req = load_request("B09DUR0000", Some(json!({ "asin": "B09DUR0000" })), None);
            req.media.duration = Some(bad_dur);
            let media = session.resolve_media(&ctx, &req).await.unwrap();
            assert_eq!(media.duration, None);
        }

        for bad_url in [
            "http://127.0.0.1/internal.mp3",
            "https://user:pass@cdn.example/book.mp3",
        ] {
            let license = ContentLicense {
                drm_type: Some("Mpeg".into()),
                license_response: Some(bad_url.into()),
                ..Default::default()
            };
            let err = extract_stream_url(&license, false).unwrap_err();
            assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
            assert_eq!(err.detail_code.as_deref(), Some("INVALID_STREAM_URL"));
        }
    }

    #[tokio::test]
    async fn covers_status_code_drm_type_custom_data_and_license_error_branches() {
        // parse_custom_data malformed payload
        let err = parse_custom_data(&json!({ "asin": 12345 })).unwrap_err();
        assert_eq!(err.code, MediaResolveCode::InvalidRequest);
        assert_eq!(err.detail_code.as_deref(), Some("INVALID_CUSTOM_DATA"));

        // check_status_code: exact case-sensitive match against Audible's web receiver `dist/app.js`
        // (`"Granted" === status_code` / `"Denied" === status_code`).
        assert!(check_status_code(Some("Granted")).is_ok());
        assert!(check_status_code(Some("granted")).is_err());
        let err = check_status_code(Some("Denied")).unwrap_err();
        assert_eq!(err.code, MediaResolveCode::AccessDenied);
        assert_eq!(err.detail_code.as_deref(), Some("LICENSE_DENIED"));
        for not_owned in [
            None,
            Some(""),
            Some("   "),
            Some("denied"),
            Some("Degraded"),
            Some("Error"),
            Some("Revoked"),
        ] {
            let err = check_status_code(not_owned).unwrap_err();
            assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
            assert_eq!(err.detail_code.as_deref(), Some("PRODUCT_NOT_OWNED"));
        }

        // build_stream: Hls, Dash, None/empty inference, PlayReady rejection
        let make_license = |drm: Option<&str>, url: &str| ContentLicense {
            drm_type: drm.map(str::to_string),
            license_response: Some(url.into()),
            ..Default::default()
        };
        let (hls, active) = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(Some("Hls"), "https://cdn.example/book.m3u8"),
            false,
        )
        .unwrap();
        assert_eq!(hls.content_type, HLS_CONTENT_TYPE);
        assert!(active.is_none());

        let (dash, active) = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(Some("Dash"), "https://cdn.example/book.mpd"),
            false,
        )
        .unwrap();
        assert_eq!(dash.content_type, DASH_CONTENT_TYPE);
        assert!(active.is_none());

        // The path of an `offline_url` may name another type than the label.
        for (drm, url, expected) in [
            ("Hls", "https://cdn.example/book.mp3", MPEG_CONTENT_TYPE),
            (
                "Widevine",
                "https://cdn.example/book.mp3",
                MPEG_CONTENT_TYPE,
            ),
            ("Mpeg", "https://cdn.example/book.m3u8", HLS_CONTENT_TYPE),
        ] {
            let (other, _) = build_stream(
                "https://api.audible.com/1.0",
                "B09TEST000",
                None,
                &make_license(Some(drm), url),
                true,
            )
            .unwrap();
            assert_eq!(other.content_type, expected, "{drm}");
        }

        let (inferred_hls, _) = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(Some("   "), "https://cdn.example/stream.m3u8"),
            false,
        )
        .unwrap();
        assert_eq!(inferred_hls.content_type, HLS_CONTENT_TYPE);

        let (inferred_dash, _) = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(None, "https://cdn.example/stream.mpd"),
            false,
        )
        .unwrap();
        assert_eq!(inferred_dash.content_type, DASH_CONTENT_TYPE);

        let err = build_stream(
            "https://api.audible.com/1.0",
            "B09TEST000",
            None,
            &make_license(Some("PlayReady"), "https://cdn.example/stream.mpd"),
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, MediaResolveCode::ContentUnavailable);
        assert_eq!(err.detail_code.as_deref(), Some("UNSUPPORTED_DRM_TYPE"));

        // resolve_license: non-Widevine route (400), invalid/empty base64 (502), 3xx without Location (502)
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09LIC0000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/book.mpd"
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let media = session
            .resolve_media(
                &ctx,
                &load_request("B09LIC0000", Some(json!({ "asin": "B09LIC0000" })), None),
            )
            .await
            .unwrap();
        let license_url = media.streams[0].drm.as_ref().unwrap().license_url.clone();
        let forwarder = RecordingForwarder {
            called: AtomicBool::new(false),
        };
        let make_req = || LicenseRequest {
            session_id: "sess-1".into(),
            body: b"challenge".to_vec(),
            content_type: "application/octet-stream".into(),
            route_id: Some("r0".into()),
            headers: HeaderMap::new(),
        };

        let non_wv = session
            .resolve_license(
                &ctx,
                make_req(),
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::PlayReady,
                    upstream_url: license_url.clone(),
                    headers: HeaderMap::new(),
                },
                &forwarder,
            )
            .await;
        assert_eq!(non_wv.status, 400);

        for bad_resp in [
            ResponseTemplate::new(200).set_body_json(json!({ "license": "not!!valid!!b64" })),
            ResponseTemplate::new(200).set_body_json(json!({ "license": "   " })),
            ResponseTemplate::new(302),
        ] {
            let err_server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/content/B09LICERR0/licenserequest"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "drm_type": "Widevine",
                        "status_code": "Granted",
                        "license_response": "https://cdn.example/book.mpd"
                    }
                })))
                .mount(&err_server)
                .await;
            Mock::given(method("POST"))
                .and(path("/content/B09LICERR0/drmlicense"))
                .respond_with(bad_resp)
                .mount(&err_server)
                .await;
            let err_session = launch_session(&err_server, &ctx).await;
            let m = err_session
                .resolve_media(
                    &ctx,
                    &load_request("B09LICERR0", Some(json!({ "asin": "B09LICERR0" })), None),
                )
                .await
                .unwrap();
            let url = m.streams[0].drm.as_ref().unwrap().license_url.clone();
            let resp = err_session
                .resolve_license(
                    &ctx,
                    make_req(),
                    LicenseRoute {
                        route_id: "r0".into(),
                        system: DrmSystem::Widevine,
                        upstream_url: url,
                        headers: HeaderMap::new(),
                    },
                    &forwarder,
                )
                .await;
            assert_eq!(resp.status, 502);
        }
    }

    #[tokio::test]
    async fn idle_cancelled_preserves_last_position_on_flush() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09STOP000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "license_id": "lic-stop",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/stop.mp3",
                    "acr": "acr-stop",
                    "content_metadata": {
                        "content_reference": { "version": "1" },
                        "chapter_info": { "runtime_length_sec": 3600 }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09STOP000"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09STOP000",
                    Some(json!({ "asin": "B09STOP000", "access_token": "tok-stop" })),
                    None,
                ),
            )
            .await
            .unwrap();
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STOP000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 1234.5,
                    duration: Some(3600.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        // Hub / player reset current_time to 0.0 on Cancelled/Error teardown.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STOP000".into()),
                    player_state: PlayerState::Idle,
                    current_time: 0.0,
                    duration: Some(3600.0),
                    idle_reason: Some(IdleReason::Cancelled),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_stop(&ctx).await;

        let reqs = server.received_requests().await.unwrap();
        let lph: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/lastpositions/B09STOP000")
            .collect();
        assert_eq!(lph.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&lph[0].body).unwrap();
        assert_eq!(body["position_ms"], 1_234_500);
    }

    #[tokio::test]
    async fn failed_direct_sample_load_preserves_active_license_and_book() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09KEEP000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Widevine",
                    "license_id": "lic-keep",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/keep.mpd",
                    "acr": "acr-keep",
                    "content_metadata": {
                        "content_reference": { "version": "1" },
                        "chapter_info": { "runtime_length_sec": 300 }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/content/B09KEEP000/drmlicense"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "license": STANDARD.encode(b"kept-license")
            })))
            .mount(&server)
            .await;

        let ctx = context(true);
        let session = launch_session(&server, &ctx).await;
        let media = session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09KEEP000",
                    Some(json!({ "asin": "B09KEEP000", "access_token": "tok-keep" })),
                    None,
                ),
            )
            .await
            .unwrap();
        let license_url = media.streams[0].drm.as_ref().unwrap().license_url.clone();

        // Failing CATALOG_SAMPLE LOAD (missing URL) must not wipe active_license.
        let mut bad_sample =
            load_request("", Some(json!({ "loading_type": "CATALOG_SAMPLE" })), None);
        bad_sample.media.content_url = None;
        bad_sample.media.content_id = String::new();
        assert!(session.resolve_media(&ctx, &bad_sample).await.is_err());

        // Failing absent-customData LOAD must not wipe active_license either.
        let mut bad_direct = load_request("", None, None);
        bad_direct.media.content_url = None;
        bad_direct.media.content_id = String::new();
        assert!(session.resolve_media(&ctx, &bad_direct).await.is_err());

        struct LocalNoopForwarder;
        #[async_trait]
        impl LicenseForwarder for LocalNoopForwarder {
            async fn forward(
                &self,
                _request: LicenseRequest,
                _route: LicenseRoute,
            ) -> LicenseResponse {
                panic!("forwarder must not be called")
            }
        }
        let resp = session
            .resolve_license(
                &ctx,
                LicenseRequest {
                    session_id: "sess-1".into(),
                    body: b"challenge".to_vec(),
                    headers: HeaderMap::new(),
                    content_type: "application/octet-stream".into(),
                    route_id: Some("r0".into()),
                },
                LicenseRoute {
                    route_id: "r0".into(),
                    system: DrmSystem::Widevine,
                    upstream_url: license_url,
                    headers: HeaderMap::new(),
                },
                &LocalNoopForwarder,
            )
            .await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"kept-license");

        // Verify Book A's active_book telemetry state was preserved too.
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09KEEP000"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09KEEP000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 15.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_stop(&ctx).await;
        let reqs = server.received_requests().await.unwrap();
        assert!(
            reqs.iter()
                .any(|r| r.url.path() == "/lastpositions/B09KEEP000"),
            "expected preserved active_book to flush LPH on on_stop"
        );
    }

    #[tokio::test]
    async fn resume_past_60s_skips_immediate_lph_and_finished_flushes_final_lph() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09RESM000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "license_id": "lic-resm",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/resm.mp3",
                    "license_response_type": "FullTitle",
                    "acr": "acr-resm",
                    "content_metadata": {
                        "content_reference": { "version": "7" },
                        "chapter_info": {
                            "runtime_length_ms": 37_512_243,
                            "runtime_length_sec": 37_512
                        }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09RESM000"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let mut req = load_request(
            "B09RESM000",
            Some(json!({ "asin": "B09RESM000", "access_token": "tok-resm" })),
            None,
        );
        req.current_time = 80.583;
        session.resolve_media(&ctx, &req).await.unwrap();

        // First two Playing ticks right after resume (including a >60s seek jump before
        // 60s of wall-clock time elapses) must emit StartListening only (no LPH).
        for t in [80.6, 150.0] {
            session
                .on_playback_update(
                    &ctx,
                    PlaybackState {
                        content_id: Some("B09RESM000".into()),
                        player_state: PlayerState::Playing,
                        current_time: t,
                        duration: Some(37_512.0),
                        idle_reason: None,
                        playback_rate: 1.0,
                        media_dropped: false,
                    },
                )
                .await;
        }
        // Finishing within 60s of start_time must still flush final LPH + MarkAsFinished.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09RESM000".into()),
                    player_state: PlayerState::Idle,
                    current_time: 160.0,
                    duration: Some(37_512.0),
                    idle_reason: Some(IdleReason::Finished),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_stop(&ctx).await;

        let reqs = server.received_requests().await.unwrap();
        let lph: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/lastpositions/B09RESM000")
            .collect();
        assert_eq!(lph.len(), 1);
        let lph_body: serde_json::Value = serde_json::from_slice(&lph[0].body).unwrap();
        assert_eq!(lph_body["position_ms"], 160_000);

        let stats: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/stats/events")
            .collect();
        assert_eq!(stats.len(), 2);
        let start_body: serde_json::Value = serde_json::from_slice(&stats[0].body).unwrap();
        assert_eq!(start_body["stats"][0]["event_type"], "StartListening");
        assert_eq!(start_body["stats"][0]["length_of_book"], 37_512_000);
        let finish_body: serde_json::Value = serde_json::from_slice(&stats[1].body).unwrap();
        assert_eq!(finish_body["stats"][0]["event_type"], "MarkAsFinished");
        assert_eq!(finish_body["stats"][0]["length_of_book"], 37_512_000);
    }

    #[tokio::test]
    async fn replace_active_book_flushes_previous_book_and_rejects_invalid_narration_speed() {
        let server = MockServer::start().await;
        for (asin, url) in [
            ("B09BOOKA00", "https://cdn.example/a.mp3"),
            ("B09BOOKB00", "https://cdn.example/b.mp3"),
        ] {
            Mock::given(method("POST"))
                .and(path(format!("/content/{asin}/licenserequest")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "drm_type": "Mpeg",
                        "license_id": format!("lic-{asin}"),
                        "status_code": "Granted",
                        "license_response": url,
                        "acr": format!("acr-{asin}"),
                        "playback_info": { "narration_speed": { "value": "5.0" } },
                        "content_metadata": {
                            "content_reference": { "version": "1" },
                            "chapter_info": { "runtime_length_sec": 300 }
                        }
                    }
                })))
                .mount(&server)
                .await;
        }
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09BOOKA00"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        let media_a = session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09BOOKA00",
                    Some(json!({
                        "asin": "B09BOOKA00",
                        "access_token": "tok-a",
                        "narration_speed": 0.0
                    })),
                    None,
                ),
            )
            .await
            .unwrap();
        // Both 0.0 (customData) and 5.0 (license > MAX_PLAYBACK_RATE) are rejected.
        assert_eq!(media_a.playback_rate, None);

        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09BOOKA00".into()),
                    player_state: PlayerState::Playing,
                    current_time: 42.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;

        // Loading Book B enqueues Book A's flush synchronously without blocking on a barrier;
        // on_stop drains the FIFO telemetry worker before inspecting requests.
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09BOOKB00",
                    Some(json!({ "asin": "B09BOOKB00", "access_token": "tok-b" })),
                    None,
                ),
            )
            .await
            .unwrap();
        session.on_stop(&ctx).await;

        let reqs = server.received_requests().await.unwrap();
        let lph_a: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/lastpositions/B09BOOKA00")
            .collect();
        assert_eq!(lph_a.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&lph_a[0].body).unwrap();
        assert_eq!(body["position_ms"], 42_000);

        let stats_a: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/stats/events")
            .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
            .collect();
        assert!(stats_a
            .iter()
            .any(|v| v["stats"][0]["asin"] == "B09BOOKA00"
                && v["stats"][0]["event_type"] == "Listening"));

        // Non-positive values deserialize to None in LoadCustomData.
        let parsed: LoadCustomData =
            serde_json::from_value(json!({ "narration_speed": -1.5 })).unwrap();
        assert_eq!(parsed.narration_speed, None);
    }

    #[tokio::test]
    async fn pause_after_resume_emits_listening_and_disconnect_does_not_duplicate() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09PAUS000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "license_id": "lic-paus",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/paus.mp3",
                    "acr": "acr-paus",
                    "content_metadata": {
                        "content_reference": { "version": "1" },
                        "chapter_info": { "runtime_length_sec": 300 }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09PAUS000"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09PAUS000",
                    Some(json!({ "asin": "B09PAUS000", "access_token": "tok-paus" })),
                    None,
                ),
            )
            .await
            .unwrap();

        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09PAUS000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 10.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;

        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_millis(3100)).await;

        // First pause emits Listening #1.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09PAUS000".into()),
                    player_state: PlayerState::Paused,
                    current_time: 13.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        tokio::time::resume();
        // Resume and pause again emits Listening #2 with same event_timestamp.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09PAUS000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 14.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09PAUS000".into()),
                    player_state: PlayerState::Paused,
                    current_time: 15.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        // Disconnecting while already paused must NOT emit Listening #3.
        session.on_sender_disconnected(&ctx, "sender-1").await;
        session.on_stop(&ctx).await;

        let stats: Vec<_> = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.url.path() == "/stats/events")
            .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
            .collect();
        let types: Vec<&str> = stats
            .iter()
            .map(|v| v["stats"][0]["event_type"].as_str().unwrap())
            .collect();
        assert_eq!(types, vec!["StartListening", "Listening", "Listening"]);
        assert_eq!(
            stats[0]["stats"][0]["event_timestamp"],
            stats[1]["stats"][0]["event_timestamp"]
        );
        assert_eq!(
            stats[1]["stats"][0]["event_timestamp"],
            stats[2]["stats"][0]["event_timestamp"]
        );
    }

    #[tokio::test]
    async fn flush_active_book_times_out_when_telemetry_endpoint_hangs() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09HANG000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "license_id": "lic-hang",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/hang.mp3",
                    "acr": "acr-hang",
                    "content_metadata": {
                        "content_reference": { "version": "1" },
                        "chapter_info": { "runtime_length_sec": 300 }
                    }
                }
            })))
            .mount(&server)
            .await;

        let ctx = context(false);
        let http = ctx.build_hardened_http_client(true, 0).unwrap();
        let (telemetry_tx, mut telemetry_rx) = mpsc::channel(1);
        // Simulate a hung telemetry worker that never drains the queue.
        let worker = tokio::spawn(async move {
            std::future::pending::<()>().await;
            let _ = telemetry_rx.recv().await;
        });
        let session = AudibleSession {
            api: Arc::new(AudibleApi::new(http)),
            telemetry_tx,
            telemetry_worker: Mutex::new(Some(worker)),
            api_base_override: Some(server.uri()),
            state: Mutex::new(AudibleSessionState::default()),
        };
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09HANG000",
                    Some(json!({ "asin": "B09HANG000", "access_token": "tok-hang" })),
                    None,
                ),
            )
            .await
            .unwrap();
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09HANG000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 10.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        tokio::time::pause();
        let started = Instant::now();
        session.on_stop(&ctx).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= TELEMETRY_FLUSH_TIMEOUT && elapsed < std::time::Duration::from_secs(4),
            "flush did not time out at TELEMETRY_FLUSH_TIMEOUT: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn full_telemetry_queue_preserves_flags_for_retry() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09FULL000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "license_id": "lic-full",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/full.mp3",
                    "acr": "acr-full",
                    "content_metadata": {
                        "content_reference": { "version": "1" },
                        "chapter_info": { "runtime_length_sec": 300 }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09FULL000"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let http = ctx.build_hardened_http_client(true, 0).unwrap();
        let (telemetry_tx, mut telemetry_rx) = mpsc::channel(1);
        // Saturate the queue so try_reserve() fails.
        let (blocker_tx, blocker_rx) = oneshot::channel();
        telemetry_tx
            .send(TelemetryItem::Barrier(blocker_tx))
            .await
            .unwrap();

        let session = AudibleSession {
            api: Arc::new(AudibleApi::new(http)),
            telemetry_tx,
            telemetry_worker: Mutex::new(None),
            api_base_override: Some(server.uri()),
            state: Mutex::new(AudibleSessionState::default()),
        };
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09FULL000",
                    Some(json!({ "asin": "B09FULL000", "access_token": "tok-full" })),
                    None,
                ),
            )
            .await
            .unwrap();
        // Queue is full: StartListening cannot reserve, so first_play must stay true.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09FULL000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 10.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        assert!(
            session
                .state
                .lock()
                .await
                .active_book
                .as_ref()
                .unwrap()
                .first_play
        );

        // Drain blocker and start the worker; retrying Playing now emits StartListening.
        let _ = telemetry_rx.recv().await;
        drop(blocker_rx);
        let worker_api = session.api.clone();
        tokio::spawn(run_telemetry_worker(worker_api, telemetry_rx));

        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09FULL000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 11.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_stop(&ctx).await;

        let stats: Vec<_> = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.url.path() == "/stats/events")
            .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
            .collect();
        assert_eq!(stats.len(), 2);
        assert_eq!(stats[0]["stats"][0]["event_type"], "StartListening");
        assert_eq!(stats[1]["stats"][0]["event_type"], "Listening");
    }

    #[tokio::test]
    async fn media_stop_flushes_active_book_and_routes_rate_to_pending_session() {
        let server = MockServer::start().await;
        for (asin, url) in [
            ("B09STPA000", "https://cdn.example/a.mp3"),
            ("B09STPB000", "https://cdn.example/b.mp3"),
        ] {
            Mock::given(method("POST"))
                .and(path(format!("/content/{asin}/licenserequest")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "drm_type": "Mpeg",
                        "license_id": format!("lic-{asin}"),
                        "status_code": "Granted",
                        "license_response": url,
                        "acr": format!("acr-{asin}"),
                        "content_metadata": {
                            "content_reference": { "version": "1" },
                            "chapter_info": { "runtime_length_sec": 300 }
                        }
                    }
                })))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(path(format!("/lastpositions/{asin}")))
                .respond_with(ResponseTemplate::new(204))
                .mount(&server)
                .await;
        }
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09STPA000",
                    Some(json!({ "asin": "B09STPA000", "access_token": "tok-a" })),
                    None,
                ),
            )
            .await
            .unwrap();
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STPA000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 55.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        // Media STOP emits Idle(Cancelled) and must clear active_book/flush Book A.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STPA000".into()),
                    player_state: PlayerState::Idle,
                    current_time: 0.0,
                    duration: Some(300.0),
                    idle_reason: Some(IdleReason::Cancelled),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        // Rate change after STOP must land in pending_session_rate for Book B, not Book A.
        session.on_playback_rate_changed(&ctx, 1.75).await;

        let media_b = session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09STPB000",
                    Some(json!({ "asin": "B09STPB000", "access_token": "tok-b" })),
                    None,
                ),
            )
            .await
            .unwrap();
        assert_eq!(media_b.playback_rate, Some(1.75));
        // Stale Playing tick for Book A arriving after Book B is active must be ignored.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STPA000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 222.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        // Stale or untagged Idle(Cancelled) must NOT wipe Book B's active_book.
        for stale_cid in [None, Some("B09STPA000".to_string())] {
            session
                .on_playback_update(
                    &ctx,
                    PlaybackState {
                        content_id: stale_cid,
                        player_state: PlayerState::Idle,
                        current_time: 0.0,
                        duration: Some(300.0),
                        idle_reason: Some(IdleReason::Cancelled),
                        playback_rate: 0.0,
                        media_dropped: false,
                    },
                )
                .await;
        }
        // Playing Book B at 12s and stopping must emit LPH for Book B at 12s
        // (proving neither stale tick 222s nor stale Idle(Cancelled) wiped Book B).
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09STPB000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 12.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.75,
                    media_dropped: false,
                },
            )
            .await;
        session.on_stop(&ctx).await;

        let reqs = server.received_requests().await.unwrap();
        let lph_b: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/lastpositions/B09STPB000")
            .collect();
        assert_eq!(lph_b.len(), 1);
        let lph_b_body: serde_json::Value = serde_json::from_slice(&lph_b[0].body).unwrap();
        assert_eq!(lph_b_body["position_ms"], 12_000);
        let lph_a: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/lastpositions/B09STPA000")
            .collect();
        assert_eq!(lph_a.len(), 1);
        let lph_body: serde_json::Value = serde_json::from_slice(&lph_a[0].body).unwrap();
        assert_eq!(lph_body["position_ms"], 55_000);

        let listen_a: serde_json::Value = reqs
            .iter()
            .filter(|r| r.url.path() == "/stats/events")
            .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
            .find(|v| {
                v["stats"][0]["asin"] == "B09STPA000" && v["stats"][0]["event_type"] == "Listening"
            })
            .expect("Book A Listening event");
        assert_eq!(listen_a["stats"][0]["narration_speed"], 1.0);
    }

    #[tokio::test]
    async fn disconnect_before_finished_still_emits_mark_as_finished() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09FIN0000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "license_id": "lic-fin",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/fin.mp3",
                    "acr": "acr-fin",
                    "content_metadata": {
                        "content_reference": { "version": "1" },
                        "chapter_info": { "runtime_length_sec": 300 }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09FIN0000"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09FIN0000",
                    Some(json!({ "asin": "B09FIN0000", "access_token": "tok-fin" })),
                    None,
                ),
            )
            .await
            .unwrap();
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09FIN0000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 295.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_sender_disconnected(&ctx, "sender-1").await;
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09FIN0000".into()),
                    player_state: PlayerState::Idle,
                    current_time: 300.0,
                    duration: Some(300.0),
                    idle_reason: Some(IdleReason::Finished),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_stop(&ctx).await;

        let event_types: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.url.path() == "/stats/events")
            .map(|r| {
                let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                v["stats"][0]["event_type"].as_str().unwrap().to_string()
            })
            .collect();
        assert!(
            event_types.iter().any(|t| t == "MarkAsFinished"),
            "expected MarkAsFinished after disconnect, got {event_types:?}"
        );
    }

    #[tokio::test]
    async fn non_catalog_sample_loading_types_still_call_acls() {
        let server = MockServer::start().await;
        for asin in ["B09SMP1000", "B09SMP2000", "B09SMP3000"] {
            Mock::given(method("POST"))
                .and(path(format!("/content/{asin}/licenserequest")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "drm_type": "Mpeg",
                        "license_id": format!("lic-{asin}"),
                        "status_code": "Granted",
                        "license_response": format!("https://cdn.example/{asin}.mp3"),
                        "acr": "acr-sample",
                        "content_metadata": {
                            "content_reference": { "version": "1" },
                            "chapter_info": { "runtime_length_sec": 60 }
                        }
                    }
                })))
                .mount(&server)
                .await;
        }
        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;

        for (asin, loading_type) in [
            ("B09SMP1000", "Sample"),
            ("B09SMP2000", "Preview"),
            ("B09SMP3000", "CatalogSample"),
        ] {
            let media = session
                .resolve_media(
                    &ctx,
                    &load_request(
                        asin,
                        Some(json!({ "asin": asin, "loading_type": loading_type })),
                        None,
                    ),
                )
                .await
                .unwrap_or_else(|e| panic!("{loading_type} should resolve via ACLS: {e}"));
            assert_eq!(
                media.streams[0].source,
                StreamSource::Url(format!("https://cdn.example/{asin}.mp3"))
            );
        }

        let paths: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(
            paths,
            vec![
                "/content/B09SMP1000/licenserequest",
                "/content/B09SMP2000/licenserequest",
                "/content/B09SMP3000/licenserequest",
            ]
        );
    }

    #[tokio::test]
    async fn post_finished_rate_routes_to_pending_session_rate() {
        let server = MockServer::start().await;
        for asin in ["B09PFA0000", "B09PFB0000"] {
            Mock::given(method("POST"))
                .and(path(format!("/content/{asin}/licenserequest")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "drm_type": "Mpeg",
                        "license_id": format!("lic-{asin}"),
                        "status_code": "Granted",
                        "license_response": format!("https://cdn.example/{asin}.mp3"),
                        "acr": "acr-pf",
                        "content_metadata": {
                            "content_reference": { "version": "1" },
                            "chapter_info": { "runtime_length_sec": 300 }
                        }
                    }
                })))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(path(format!("/lastpositions/{asin}")))
                .respond_with(ResponseTemplate::new(204))
                .mount(&server)
                .await;
        }
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09PFA0000",
                    Some(json!({ "asin": "B09PFA0000", "access_token": "tok-a" })),
                    None,
                ),
            )
            .await
            .unwrap();
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09PFA0000".into()),
                    player_state: PlayerState::Idle,
                    current_time: 300.0,
                    duration: Some(300.0),
                    idle_reason: Some(IdleReason::Finished),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_playback_rate_changed(&ctx, 2.0).await;
        let media_b = session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09PFB0000",
                    Some(json!({ "asin": "B09PFB0000", "access_token": "tok-b" })),
                    None,
                ),
            )
            .await
            .unwrap();
        assert_eq!(media_b.playback_rate, Some(2.0));
        session.on_stop(&ctx).await;
    }

    #[tokio::test]
    async fn cancelled_and_errored_load_with_mismatched_content_id_clear_active_book() {
        let server = MockServer::start().await;
        for asin in ["B09MSMA000", "B09MSMB000", "B09MSMC000"] {
            Mock::given(method("POST"))
                .and(path(format!("/content/{asin}/licenserequest")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "drm_type": "Mpeg",
                        "license_id": format!("lic-{asin}"),
                        "status_code": "Granted",
                        "license_response": format!("https://cdn.example/{asin}.mp3"),
                        "acr": "acr-msm",
                        "content_metadata": {
                            "content_reference": { "version": "1" },
                            "chapter_info": { "runtime_length_sec": 300 }
                        }
                    }
                })))
                .mount(&server)
                .await;
        }
        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;

        // Request content_id differs from customData.asin; STOP emits request content_id.
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "https://sender.example/opaque-a",
                    Some(json!({ "asin": "B09MSMA000", "access_token": "tok-a" })),
                    None,
                ),
            )
            .await
            .unwrap();
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("https://sender.example/opaque-a".into()),
                    player_state: PlayerState::Idle,
                    current_time: 0.0,
                    duration: None,
                    idle_reason: Some(IdleReason::Cancelled),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_playback_rate_changed(&ctx, 1.75).await;
        let media_b = session
            .resolve_media(
                &ctx,
                &load_request(
                    "https://sender.example/opaque-b",
                    Some(json!({ "asin": "B09MSMB000", "access_token": "tok-b" })),
                    None,
                ),
            )
            .await
            .unwrap();
        assert_eq!(media_b.playback_rate, Some(1.75));

        // Pipeline failure emits Idle(Error) with request content_id.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("https://sender.example/opaque-b".into()),
                    player_state: PlayerState::Idle,
                    current_time: 0.0,
                    duration: None,
                    idle_reason: Some(IdleReason::Error),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        session.on_playback_rate_changed(&ctx, 1.25).await;
        let media_c = session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09MSMC000",
                    Some(json!({ "asin": "B09MSMC000", "access_token": "tok-c" })),
                    None,
                ),
            )
            .await
            .unwrap();
        assert_eq!(media_c.playback_rate, Some(1.25));
        session.on_stop(&ctx).await;
    }

    #[tokio::test]
    async fn disconnect_and_fresh_load_do_not_block_on_saturated_telemetry_queue() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09QFULL00/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "license_id": "lic-qfull",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/qfull.mp3",
                    "acr": "acr-qfull",
                    "content_metadata": {
                        "content_reference": { "version": "1" },
                        "chapter_info": { "runtime_length_sec": 300 }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09QFULL00"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let http = ctx.build_hardened_http_client(true, 0).unwrap();
        let (telemetry_tx, mut telemetry_rx) = mpsc::channel(1);
        let (blocker_tx, blocker_rx) = oneshot::channel();
        telemetry_tx
            .send(TelemetryItem::Barrier(blocker_tx))
            .await
            .unwrap();
        let session = AudibleSession {
            api: Arc::new(AudibleApi::new(http)),
            telemetry_tx,
            telemetry_worker: Mutex::new(None),
            api_base_override: Some(server.uri()),
            state: Mutex::new(AudibleSessionState::default()),
        };

        // Fresh resolve_media with no displaced book must not wait 2s for a queue slot.
        let started = Instant::now();
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09QFULL00",
                    Some(json!({ "asin": "B09QFULL00", "access_token": "tok-qf" })),
                    None,
                ),
            )
            .await
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fresh resolve_media stalled for {:?}",
            started.elapsed()
        );

        // Give the active book an unflushed position change, then disconnect while queue is full.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09QFULL00".into()),
                    player_state: PlayerState::Playing,
                    current_time: 45.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        let disc_started = Instant::now();
        session.on_sender_disconnected(&ctx, "sender-1").await;
        assert!(
            disc_started.elapsed() < Duration::from_millis(500),
            "on_sender_disconnected stalled for {:?}",
            disc_started.elapsed()
        );

        // Unblock queue and start worker: because disconnect kept flags uncommitted, on_stop retries LPH.
        drop(blocker_rx);
        let worker_api = session.api.clone();
        let worker = tokio::spawn(async move {
            let _ = telemetry_rx.recv().await;
            run_telemetry_worker(worker_api, telemetry_rx).await;
        });
        session.on_stop(&ctx).await;
        drop(session);
        let _ = worker.await;

        let reqs = server.received_requests().await.unwrap();
        assert!(
            reqs.iter()
                .any(|r| r.url.path() == "/lastpositions/B09QFULL00"),
            "expected on_stop to retry LPH after saturated disconnect"
        );
    }

    #[tokio::test]
    async fn periodic_lph_empty_chapter_sample_rate_and_deferred_finish() {
        let server = MockServer::start().await;
        for asin in ["B09LOWS000", "B09DFIN000"] {
            Mock::given(method("POST"))
                .and(path(format!("/content/{asin}/licenserequest")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "drm_type": "Mpeg",
                        "license_id": format!("lic-{asin}"),
                        "status_code": "Granted",
                        "license_response": format!("https://cdn.example/{asin}.mp3"),
                        "acr": "acr-lows",
                        "content_metadata": {
                            "content_reference": { "version": "1" },
                            "chapter_info": {
                                "runtime_length_sec": 300,
                                "chapters": [
                                    { "title": "   ", "start_offset_ms": 0, "length_ms": 60000 },
                                    { "title": "Ch 2", "start_offset_ms": 60000, "length_ms": 240000 }
                                ]
                            }
                        }
                    }
                })))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(path(format!("/lastpositions/{asin}")))
                .respond_with(ResponseTemplate::new(204))
                .mount(&server)
                .await;
        }
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let session = launch_session(&server, &ctx).await;

        // CATALOG_SAMPLE with non-numeric narration_speed still bypasses ACLS;
        // content_url is preferred over content_id; rate change during sample does not leak.
        let mut sample = load_request(
            "https://cdn.example/fallback.mp3",
            Some(json!({ "loading_type": "CATALOG_SAMPLE", "narration_speed": true })),
            None,
        );
        sample.media.content_url = Some("https://cdn.example/preferred.mp3".into());
        let sample_media = session.resolve_media(&ctx, &sample).await.unwrap();
        assert_eq!(
            sample_media.streams[0].source,
            StreamSource::Url("https://cdn.example/preferred.mp3".into())
        );
        session.on_playback_rate_changed(&ctx, 2.25).await;

        // Empty initial chapter title falls back to metadata.book_title, and sample rate did not leak.
        let meta = MediaMetadata {
            book_title: Some("Fallback Book".into()),
            ..Default::default()
        };
        let book_media = session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09LOWS000",
                    Some(json!({ "asin": "B09LOWS000", "access_token": "tok-lows" })),
                    Some(meta),
                ),
            )
            .await
            .unwrap();
        assert_eq!(book_media.title.as_deref(), Some("Fallback Book"));
        assert_eq!(book_media.playback_rate, None);

        // First Playing emits StartListening; after 60s wall-clock + >60s delta, Playing emits periodic LPH.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09LOWS000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 1.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09LOWS000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 65.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        tokio::time::resume();
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09LOWS000".into()),
                    player_state: PlayerState::Paused,
                    current_time: 65.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        // Disconnect right after pause with unchanged position must NOT upload duplicate LPH(65s).
        session.on_sender_disconnected(&ctx, "sender-1").await;
        session.on_stop(&ctx).await;

        let reqs = server.received_requests().await.unwrap();
        let lph_lows: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/lastpositions/B09LOWS000")
            .collect();
        assert_eq!(lph_lows.len(), 1);

        // Deferred Idle(Finished) on full queue must retry MarkAsFinished on on_stop.
        let http = ctx.build_hardened_http_client(true, 0).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let (btx, brx) = oneshot::channel();
        tx.send(TelemetryItem::Barrier(btx)).await.unwrap();
        let df_session = AudibleSession {
            api: Arc::new(AudibleApi::new(http)),
            telemetry_tx: tx,
            telemetry_worker: Mutex::new(None),
            api_base_override: Some(server.uri()),
            state: Mutex::new(AudibleSessionState::default()),
        };
        df_session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09DFIN000",
                    Some(json!({ "asin": "B09DFIN000", "access_token": "tok-df" })),
                    None,
                ),
            )
            .await
            .unwrap();
        df_session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09DFIN000".into()),
                    player_state: PlayerState::Idle,
                    current_time: 300.0,
                    duration: Some(300.0),
                    idle_reason: Some(IdleReason::Finished),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        drop(brx);
        let wapi = df_session.api.clone();
        let w = tokio::spawn(async move {
            let _ = rx.recv().await;
            run_telemetry_worker(wapi, rx).await;
        });
        df_session.on_stop(&ctx).await;
        drop(df_session);
        let _ = w.await;

        let reqs2 = server.received_requests().await.unwrap();
        assert!(
            reqs2
                .iter()
                .filter(|r| r.url.path() == "/stats/events")
                .any(|r| {
                    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                    v["stats"][0]["asin"] == "B09DFIN000"
                        && v["stats"][0]["event_type"] == "MarkAsFinished"
                }),
            "expected on_stop to retry deferred MarkAsFinished"
        );
    }

    #[tokio::test]
    async fn deferred_finished_after_disconnect_retries_mark_as_finished_and_final_lph() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09DFDC000/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "drm_type": "Mpeg",
                    "license_id": "lic-dfdc",
                    "status_code": "Granted",
                    "license_response": "https://cdn.example/dfdc.mp3",
                    "acr": "acr-dfdc",
                    "content_metadata": {
                        "content_reference": { "version": "1" },
                        "chapter_info": { "runtime_length_sec": 300 }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/lastpositions/B09DFDC000"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let ctx = context(false);
        let http = ctx.build_hardened_http_client(true, 0).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let session = AudibleSession {
            api: Arc::new(AudibleApi::new(http)),
            telemetry_tx: tx.clone(),
            telemetry_worker: Mutex::new(None),
            api_base_override: Some(server.uri()),
            state: Mutex::new(AudibleSessionState::default()),
        };
        session
            .resolve_media(
                &ctx,
                &load_request(
                    "B09DFDC000",
                    Some(json!({ "asin": "B09DFDC000", "access_token": "tok-dfdc" })),
                    None,
                ),
            )
            .await
            .unwrap();
        // Playing(250.0) followed by sender disconnect sets session_flushed = true.
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09DFDC000".into()),
                    player_state: PlayerState::Playing,
                    current_time: 250.0,
                    duration: Some(300.0),
                    idle_reason: None,
                    playback_rate: 1.0,
                    media_dropped: false,
                },
            )
            .await;
        let _ = rx.recv().await;
        session.on_sender_disconnected(&ctx, "sender-1").await;
        let _ = rx.recv().await;

        // Saturate telemetry queue so Idle(Finished, 300.0) is deferred while session_flushed is true.
        let (btx, brx) = oneshot::channel();
        tx.send(TelemetryItem::Barrier(btx)).await.unwrap();
        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("B09DFDC000".into()),
                    player_state: PlayerState::Idle,
                    current_time: 300.0,
                    duration: Some(300.0),
                    idle_reason: Some(IdleReason::Finished),
                    playback_rate: 0.0,
                    media_dropped: false,
                },
            )
            .await;
        drop(brx);
        let wapi = session.api.clone();
        let worker = tokio::spawn(async move {
            let _ = rx.recv().await;
            run_telemetry_worker(wapi, rx).await;
        });
        session.on_stop(&ctx).await;
        drop(session);
        let _ = worker.await;

        let reqs = server.received_requests().await.unwrap();
        assert!(
            reqs.iter().any(|r| {
                r.url.path() == "/lastpositions/B09DFDC000"
                    && serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["position_ms"]
                        == 300_000
            }),
            "expected on_stop to retry final LPH(300000ms) after deferred Idle(Finished)"
        );
        assert!(
            reqs.iter().any(|r| {
                r.url.path() == "/stats/events"
                    && serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["stats"][0]
                        ["event_type"]
                        == "MarkAsFinished"
            }),
            "expected on_stop to retry MarkAsFinished after deferred Idle(Finished)"
        );
    }

    #[tokio::test]
    async fn live_capture_queue_data_load_uses_playback_rate_and_filters_empty_images() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/1705009050/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "acr": "CR!TESTACR",
                    "asin": "1705009050",
                    "drm_type": "Widevine",
                    "license_id": "lic-1",
                    "license_response": "https://cdn.example/book.mpd",
                    "license_response_type": "FullTitle",
                    "status_code": "Granted",
                    "playback_info": {"narration_speed": {"value": 1.1}},
                    "content_metadata": {
                        "content_reference": {"version": "116572121"},
                        "chapter_info": {
                            "runtime_length_sec": 37512,
                            "runtime_length_ms": 37512243,
                            "chapters": [
                                {"title": "Chapter 1", "start_offset_ms": 0, "length_ms": 3367403}
                            ]
                        }
                    }
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/stats/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "stats_response": {"stats_posted_timestamp": "2026-12-23T15:56:09.960Z"}
            })))
            .mount(&server)
            .await;

        let request: LoadRequest = serde_json::from_value(json!({
            "type": "LOAD",
            "requestId": 646110001,
            "autoplay": true,
            "currentTime": 417.848,
            "playbackRate": 1.25,
            "queueData": {
                "items": [{
                    "autoplay": true,
                    "media": {
                        "contentId": "1705009050",
                        "contentType": "audio/mpeg",
                        "contentUrl": "https://cdn.example/direct.mpd",
                        "customData": {
                            "access_token": "tok-test-value",
                            "artists": "",
                            "asin": "1705009050",
                            "loading_type": "STREAMING",
                            "marketplace": "AF2M0KC94RCEA",
                            "title": ""
                        },
                        "duration": null,
                        "metadata": {
                            "images": [{"height": 0, "url": "", "width": 0}],
                            "metadataType": 5,
                            "title": ""
                        },
                        "streamType": "BUFFERED"
                    },
                    "preloadTime": 0
                }],
                "repeatMode": "REPEAT_OFF",
                "shuffle": false,
                "startIndex": 0,
                "startTime": 417.848
            }
        }))
        .unwrap();

        let app = AudibleApp::with_api_base(server.uri());
        let ctx = context(true);
        let session = app
            .launch(
                &ctx,
                LaunchCredentials {
                    credentials: None,
                    credentials_type: None,
                },
            )
            .await
            .unwrap();

        let media = session.resolve_media(&ctx, &request).await.unwrap();
        assert_eq!(media.playback_rate, Some(1.25));
        assert!(media.images.is_empty());
        assert_eq!(media.start_time, 417.848);

        session
            .on_playback_update(
                &ctx,
                PlaybackState {
                    content_id: Some("1705009050".into()),
                    player_state: PlayerState::Playing,
                    current_time: 417.848,
                    duration: Some(37512.243),
                    idle_reason: None,
                    playback_rate: 1.25,
                    media_dropped: false,
                },
            )
            .await;
        session.on_stop(&ctx).await;

        let reqs = server.received_requests().await.unwrap();
        let start_stats = reqs
            .iter()
            .filter(|r| r.url.path() == "/stats/events")
            .find_map(|r| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).ok()?;
                (body["stats"][0]["event_type"] == "StartListening").then_some(body)
            })
            .expect("StartListening stats event");
        assert_eq!(start_stats["stats"][0]["narration_speed"], 1.25);
        assert_eq!(start_stats["marketplace"], "AF2M0KC94RCEA");
    }

    #[tokio::test]
    async fn playback_rate_precedence_and_image_filtering() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/content/B09PRERATE/licenserequest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content_license": {
                    "acr": "CR!TESTACR",
                    "asin": "B09PRERATE",
                    "drm_type": "Widevine",
                    "license_id": "lic-2",
                    "license_response": "https://cdn.example/book.mpd",
                    "license_response_type": "FullTitle",
                    "status_code": "Granted",
                    "playback_info": {"narration_speed": {"value": 1.1}},
                    "content_metadata": {
                        "content_reference": {"version": "1"}
                    }
                }
            })))
            .mount(&server)
            .await;

        let app = AudibleApp::with_api_base(server.uri());
        let ctx = context(true);
        let session = app
            .launch(
                &ctx,
                LaunchCredentials {
                    credentials: None,
                    credentials_type: None,
                },
            )
            .await
            .unwrap();

        let images_meta = Some(MediaMetadata {
            images: vec![
                MediaImage {
                    url: "   ".into(),
                    height: Some(0),
                    width: Some(0),
                },
                MediaImage {
                    url: "http://127.0.0.1:8080/internal.png".into(),
                    height: Some(100),
                    width: Some(100),
                },
                MediaImage {
                    url: "http://169.254.169.254/latest/meta-data".into(),
                    height: Some(100),
                    width: Some(100),
                },
                MediaImage {
                    url: "file:///etc/passwd".into(),
                    height: Some(100),
                    width: Some(100),
                },
                MediaImage {
                    url: "smb://host/share/cover.jpg".into(),
                    height: Some(100),
                    width: Some(100),
                },
                MediaImage {
                    url: "  https://cdn.example/cover.jpg  ".into(),
                    height: Some(500),
                    width: Some(500),
                },
            ],
            ..MediaMetadata::default()
        });

        // customData.narration_speed overrides LoadRequest.playback_rate.
        let mut custom_wins = load_request(
            "B09PRERATE",
            Some(json!({"asin": "B09PRERATE", "narration_speed": 1.75})),
            images_meta.clone(),
        );
        custom_wins.playback_rate = Some(1.25);
        let media = session.resolve_media(&ctx, &custom_wins).await.unwrap();
        assert_eq!(media.playback_rate, Some(1.75));
        assert_eq!(media.images.len(), 1);
        assert_eq!(media.images[0].url, "https://cdn.example/cover.jpg");

        // LoadRequest.playback_rate overrides license.playback_info.narration_speed.
        let mut request_wins = load_request(
            "B09PRERATE",
            Some(json!({"asin": "B09PRERATE"})),
            images_meta.clone(),
        );
        request_wins.playback_rate = Some(1.5);
        let media = session.resolve_media(&ctx, &request_wins).await.unwrap();
        assert_eq!(media.playback_rate, Some(1.5));

        // When player capability playback_rate is false, LoadRequest.playback_rate is ignored.
        let mut no_rate_ctx = ctx.clone();
        no_rate_ctx.receiver.capabilities.playback_rate = false;
        let media = session
            .resolve_media(&no_rate_ctx, &request_wins)
            .await
            .unwrap();
        assert_eq!(media.playback_rate, None);
        assert_eq!(media.images.len(), 1);
        assert_eq!(media.images[0].url, "https://cdn.example/cover.jpg");

        // Hostile image URLs are also rejected on direct/sample playback.
        let mut direct_req = load_request(
            "https://cdn.example/sample.mp3",
            Some(json!({"loading_type": "CATALOG_SAMPLE"})),
            images_meta,
        );
        direct_req.playback_rate = Some(1.5);
        let direct = session
            .resolve_media(&no_rate_ctx, &direct_req)
            .await
            .unwrap();
        assert_eq!(direct.playback_rate, None);
        assert_eq!(direct.images.len(), 1);
        assert_eq!(direct.images[0].url, "https://cdn.example/cover.jpg");

        session.on_stop(&ctx).await;
    }
}

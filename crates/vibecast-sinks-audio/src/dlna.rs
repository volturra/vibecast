//! Pure-Rust DLNA / UPnP Digital Media Renderer audio sink.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use url::Url;
use vibecast_player_api::{PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload};
use xot::{Node, Xot};

use vibecast_audio_common::same_origin_url;

use crate::state::{
    is_valid_initial_volume, validate_sink_media_url, AudioBackend, PlaybackSnapshot, SinkError,
    SinkMetadata, StatusCallback, DEFAULT_VOLUME, INIT_VOLUME_TIMEOUT,
};
use crate::upnp::{
    cancel_upnp_polling, current_upnp_snapshot, direct_child_text, fetch_description,
    parse_protocol_info_mimes, read_upnp_volume_checked, read_upnp_volume_checked_with_budget,
    set_upnp_volume_checked, soap_action, start_upnp_polling, upnp_load_common, upnp_pause_common,
    upnp_play_common, upnp_seek_common, upnp_stop_common, visit_elements_named, xml_first_text,
    SoapError, UpnpState, UpnpTransportProfile, AV_TRANSPORT_URN, CONNECTION_MANAGER_URN,
    MEDIA_RENDERER_PREFIX, MP3_PROTOCOL_INFO, OTHER_PROTOCOL_INFO, RENDERING_CONTROL_URN,
};

/// Must stay well below the driver's `VOLUME_READ_TIMEOUT` and `VOLUME_WRITE_TIMEOUT`,
/// because a volume command may wait for this before it is sent.
const SCPD_TIMEOUT: Duration = Duration::from_secs(2);
const SCPD_RETRY_DELAY: Duration = Duration::from_secs(30);
/// Backoff after a failed device-description fetch so offline renderers are not
/// hammered on every 2 s volume-mirror poll.
const ENDPOINT_RETRY_DELAY: Duration = Duration::from_secs(10);
const AV_TRANSPORT_MISSING: &str = "DLNA device description has no valid AVTransport service";

const DLNA_PROFILE: UpnpTransportProfile = UpnpTransportProfile {
    seek_units: &["REL_TIME", "ABS_TIME"],
    enforce_buffering_timeout: true,
};

#[derive(Debug, Clone)]
struct DlnaEndpoints {
    av_transport: Option<String>,
    rendering_control: Option<String>,
    connection_manager: Option<String>,
    /// Description of the RenderingControl service, which states its range.
    rendering_control_scpd: Option<String>,
}

impl DlnaEndpoints {
    fn av_transport_url(&self) -> Result<&str, SinkError> {
        self.av_transport
            .as_deref()
            .ok_or_else(|| AV_TRANSPORT_MISSING.into())
    }
}

/// The highest volume of a renderer.
struct VolumeRange {
    scpd_url: Option<String>,
    max: f64,
    /// Set if its description could not be fetched: `max` is then assumed, and
    /// worth another request from this time on.
    retry_at: Option<Instant>,
}

/// UPnP DLNA MediaRenderer backend (`SetAVTransportURI`,
/// `RenderingControl`, `ConnectionManager::GetProtocolInfo`).
pub struct DlnaSink {
    description_url: String,
    allow_loopback: bool,
    require_av_transport: bool,
    http: reqwest::Client,
    cmd_lock: Arc<AsyncMutex<()>>,
    endpoints: AsyncMutex<Option<DlnaEndpoints>>,
    endpoint_retry_at: AsyncMutex<Option<Instant>>,
    /// MIME types the renderer listed at registration.
    listed: Mutex<BTreeSet<String>>,
    volume_range: AsyncMutex<Option<VolumeRange>>,
    state: Arc<Mutex<UpnpState>>,
    poll_task: Mutex<Option<JoinHandle<()>>>,
}

impl DlnaSink {
    /// Create a DLNA sink pointing at a renderer's UPnP device description URL,
    /// rejecting one with credentials or a restricted host, such as loopback or link-local.
    pub fn new(description_url: impl Into<String>) -> Result<Self, SinkError> {
        Self::with_options(description_url, false, true)
    }

    /// Create a DLNA handle used strictly for `RenderingControl` volume mirroring,
    /// allowing descriptions that expose `RenderingControl` without `AVTransport`.
    pub fn new_volume_only(description_url: impl Into<String>) -> Result<Self, SinkError> {
        Self::with_options(description_url, false, false)
    }

    /// Construct with explicit loopback policy (intended for `wiremock` tests).
    pub fn with_allow_loopback(
        description_url: impl Into<String>,
        allow_loopback: bool,
    ) -> Result<Self, SinkError> {
        Self::with_options(description_url, allow_loopback, true)
    }

    fn with_options(
        description_url: impl Into<String>,
        allow_loopback: bool,
        require_av_transport: bool,
    ) -> Result<Self, SinkError> {
        let raw = description_url.into();
        vibecast_sdk::validate_outbound_url(raw.trim(), allow_loopback)
            .map_err(|reason| format!("invalid DLNA description URL: {reason}"))?;
        let http = vibecast_sdk::build_hardened_http_client(
            None,
            allow_loopback,
            0,
            Duration::from_secs(5),
        )
        .map_err(|e| format!("failed building DLNA HTTP client: {e}"))?;
        Ok(Self {
            description_url: raw.trim().to_string(),
            allow_loopback,
            require_av_transport,
            http,
            cmd_lock: Arc::new(AsyncMutex::new(())),
            endpoints: AsyncMutex::new(None),
            endpoint_retry_at: AsyncMutex::new(None),
            listed: Mutex::default(),
            volume_range: AsyncMutex::new(None),
            state: Arc::new(Mutex::new(UpnpState::default())),
            poll_task: Mutex::new(None),
        })
    }

    /// Build a [`PlayerRegistration`] payload from the renderer's `GetProtocolInfo`
    /// supported containers. If it names none that we know, common defaults apply; if it
    /// does not answer, only MP3: the processor, if enabled, then converts other formats.
    pub async fn registration(
        &self,
        player_id: impl Into<String>,
        name: impl Into<String>,
        model: Option<String>,
    ) -> PlayerRegistration {
        let (mimes, answered) = match self.probe_sink_mimes().await {
            Ok(mimes) => (mimes, true),
            Err(err) => {
                tracing::warn!(%err, "DLNA renderer did not list its formats; assuming MP3 only");
                (BTreeSet::new(), false)
            }
        };
        let mut containers = BTreeSet::new();
        // `video/mp4` support says nothing about audio-only MP4.
        for mime in mimes
            .iter()
            .filter(|mime| !vibecast_sdk::is_video_mime(mime))
        {
            if let Some(token) = vibecast_sdk::infer_container(mime) {
                if matches!(token, "mp3" | "mp4" | "aac" | "flac" | "wav" | "ogg") {
                    containers.insert(token.to_string());
                }
            }
        }
        if !answered {
            containers.insert("mp3".to_string());
        } else if containers.is_empty() {
            for fallback in ["mp3", "mp4", "aac", "flac", "wav"] {
                containers.insert(fallback.to_string());
            }
        }
        let mut audio_codecs: Vec<String> = ["flac", "mp3", "aac", "wav", "vorbis"]
            .map(Into::into)
            .into();
        if mimes.contains("audio/opus") {
            audio_codecs.push("opus".into());
            if !mimes.contains("audio/ogg") && !mimes.contains("application/ogg") {
                audio_codecs.retain(|codec| codec != "vorbis");
            }
        }
        *self.listed.lock().unwrap() = mimes;
        PlayerRegistration {
            player_id: player_id.into(),
            name: name.into(),
            kind: SinkKindPayload::Audio,
            model: model.or_else(|| Some("DLNA Renderer".into())),
            capabilities: PlayerCapabilitiesPayload {
                platform: Some("dlna".into()),
                audio_codecs,
                containers: containers.into_iter().collect(),
                ..PlayerCapabilitiesPayload::default()
            },
        }
    }

    /// The MIME types that the renderer lists through `ConnectionManager::GetProtocolInfo`:
    /// none if it lacks that service or action.
    pub async fn probe_sink_mimes(&self) -> Result<BTreeSet<String>, SinkError> {
        let ep = self.resolve_endpoints().await?;
        let Some(cm_url) = ep.connection_manager else {
            return Ok(BTreeSet::new());
        };
        let action = "GetProtocolInfo";
        let xml = match soap_action(&self.http, &cm_url, CONNECTION_MANAGER_URN, action, &[]).await
        {
            Err(SoapError::Refused { .. }) => return Ok(BTreeSet::new()),
            answer => answer?,
        };
        Ok(xml_first_text(&xml, "Sink")
            .map(|csv| parse_protocol_info_mimes(&csv))
            .unwrap_or_default())
    }

    async fn clear_endpoint_backoff(&self) {
        *self.endpoint_retry_at.lock().await = None;
    }

    async fn set_endpoint_backoff(&self) {
        *self.endpoint_retry_at.lock().await = Some(Instant::now() + ENDPOINT_RETRY_DELAY);
    }

    async fn resolve_endpoints(&self) -> Result<DlnaEndpoints, SinkError> {
        let mut guard = self.endpoints.lock().await;
        if let Some(ep) = guard.as_ref() {
            return Ok(ep.clone());
        }
        {
            let retry_at = self.endpoint_retry_at.lock().await;
            if retry_at.is_some_and(|at| Instant::now() < at) {
                return Err(SinkError::OutputUnavailable(
                    "DLNA device description fetch in backoff".into(),
                ));
            }
        }
        let result = async {
            let base_url =
                vibecast_sdk::validate_outbound_url(&self.description_url, self.allow_loopback)
                    .map_err(|reason| format!("invalid description URL: {reason}"))?;
            vibecast_sdk::validate_outbound_dns(&base_url, self.allow_loopback)
                .await
                .map_err(|reason| format!("blocked DLNA description host: {reason}"))?;

            let xml = fetch_description(&self.http, base_url.as_str()).await?;
            parse_dlna_endpoints(
                &xml,
                &base_url,
                self.allow_loopback,
                self.require_av_transport,
            )
        }
        .await;
        match result {
            Ok(parsed) => {
                self.clear_endpoint_backoff().await;
                *guard = Some(parsed.clone());
                Ok(parsed)
            }
            Err(err) => {
                self.set_endpoint_backoff().await;
                Err(err)
            }
        }
    }

    /// The renderer's highest volume: 100 if it states none or if its description
    /// cannot be fetched; that is tried again after [`SCPD_RETRY_DELAY`] or at the
    /// next `initialize_volume`.
    async fn volume_max(&self, ep: &DlnaEndpoints) -> f64 {
        let mut range = self.volume_range.lock().await;
        if let Some(VolumeRange {
            scpd_url,
            max,
            retry_at,
        }) = &*range
        {
            if scpd_url == &ep.rendering_control_scpd
                && retry_at.is_none_or(|at| Instant::now() < at)
            {
                return *max;
            }
        }
        let mut found = VolumeRange {
            scpd_url: ep.rendering_control_scpd.clone(),
            max: 100.0,
            retry_at: None,
        };
        if let Some(scpd_url) = &ep.rendering_control_scpd {
            let fetch = tokio::time::timeout(SCPD_TIMEOUT, fetch_description(&self.http, scpd_url));
            match fetch.await.unwrap_or_else(|_| Err("timed out".into())) {
                Ok(scpd) => found.max = parse_volume_max(&scpd).unwrap_or(100.0),
                Err(err) => {
                    tracing::warn!(%err, "DLNA volume range unknown; assuming 0-100");
                    found.retry_at = Some(Instant::now() + SCPD_RETRY_DELAY);
                }
            }
        }
        range.insert(found).max
    }

    /// Resolve endpoints and volume range within `deadline`.
    ///
    /// When `clear_scpd_backoff` is true, discard any backoff-only cached `volume_range`
    /// before reading `volume_max` so `initialize_volume` probes an assumed range again.
    async fn resolve_rc_and_max(
        &self,
        deadline: Instant,
        clear_scpd_backoff: bool,
    ) -> Result<Option<(String, f64)>, SinkError> {
        let ep = match tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            self.resolve_endpoints(),
        )
        .await
        {
            Ok(Ok(ep)) => ep,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                self.set_endpoint_backoff().await;
                return Err(SinkError::OutputUnavailable(
                    "DLNA endpoint resolution timed out".into(),
                ));
            }
        };
        let Some(rc_url) = ep.rendering_control.clone() else {
            return Ok(None);
        };
        if clear_scpd_backoff {
            // Before this sets a safe level, ask again for a range that was only assumed.
            self.volume_range
                .lock()
                .await
                .take_if(|range| range.retry_at.is_some());
        }
        let max = tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            self.volume_max(&ep),
        )
        .await
        .map_err(|_| SinkError::OutputUnavailable("DLNA volume range lookup timed out".into()))?;
        Ok(Some((rc_url, max)))
    }

    async fn initialize_volume_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<(f64, bool)>, SinkError> {
        self.clear_endpoint_backoff().await;
        let deadline = Instant::now() + timeout;
        let Some((mut rc_url, mut max)) = self.resolve_rc_and_max(deadline, true).await? else {
            return Ok(Some(crate::state::FIXED_VOLUME));
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        let current = match tokio::time::timeout(
            remaining,
            read_upnp_volume_checked_with_budget(&self.http, &rc_url, max, remaining),
        )
        .await
        {
            Ok(Ok(vol)) => Some(vol),
            Ok(Err(err)) if err.stale_endpoint && !err.timed_out => {
                self.forget_endpoints().await;
                let Some((fresh_rc, fresh_max)) = self.resolve_rc_and_max(deadline, false).await?
                else {
                    return Ok(Some(crate::state::FIXED_VOLUME));
                };
                rc_url = fresh_rc;
                max = fresh_max;
                let remaining = deadline.saturating_duration_since(Instant::now());
                tokio::time::timeout(
                    remaining,
                    read_upnp_volume_checked_with_budget(&self.http, &rc_url, max, remaining),
                )
                .await
                .ok()
                .and_then(Result::ok)
            }
            Ok(Err(_)) | Err(_) => None,
        };
        let valid = current.filter(|&v| is_valid_initial_volume(v));
        if valid.is_none() {
            if let Err(err) =
                set_upnp_volume_checked(&self.http, &rc_url, max, DEFAULT_VOLUME, false).await
            {
                // The driver does not go on to `load`, which would do this too.
                self.forget_endpoints().await;
                return Err(err.error);
            }
        }
        Ok(valid)
    }

    /// Read the control URLs anew at the next use: after an update of the renderer, they
    /// may differ from the ones that just failed. Clears any previously fetched
    /// `volume_range` so a renderer update can advertise a new maximum, while keeping
    /// an active failure backoff (`retry_at.is_some()`), which [`Self::volume_max`]
    /// compares against the SCPD URL.
    async fn forget_endpoints(&self) {
        *self.endpoints.lock().await = None;
        self.volume_range
            .lock()
            .await
            .take_if(|range| range.retry_at.is_none());
    }
}

/// The name the renderer `listed` for the format of `content_type`, or
/// `content_type` itself if it listed none. A renderer may refuse an alias it did
/// not list.
fn listed_type(content_type: &str, listed: &BTreeSet<String>) -> String {
    let base = vibecast_sdk::base_mime(content_type).to_ascii_lowercase();
    let container = vibecast_sdk::infer_container(&base);
    if container.is_none() || listed.contains(&base) {
        return content_type.to_string();
    }
    let is_opus = vibecast_sdk::is_opus_mime(content_type);
    if is_opus && container == Some("ogg") && listed.contains("audio/opus") {
        return "audio/opus".to_string();
    }
    let mut same_format = listed.iter().filter(|mime| {
        vibecast_sdk::infer_container(mime) == container
            && !vibecast_sdk::is_video_mime(mime)
            && (is_opus || *mime != "audio/opus")
    });
    same_format
        .next()
        .map_or_else(|| content_type.to_string(), Clone::clone)
}

fn validate_same_origin_control_url(
    base_url: &Url,
    raw_control: &str,
    allow_loopback: bool,
) -> Option<String> {
    let resolved = base_url.join(raw_control.trim()).ok()?;
    if vibecast_sdk::validate_outbound_parsed_url(&resolved, allow_loopback).is_err() {
        return None;
    }
    same_origin_url(&resolved, base_url).then(|| resolved.to_string())
}

/// The highest volume in a RenderingControl service description.
fn parse_volume_max(scpd: &str) -> Option<f64> {
    visit_elements_named(scpd, "stateVariable", |xot, variable| {
        if direct_child_text(xot, variable, "name")?.trim() != "Volume" {
            return None;
        }
        let range = child_elements(xot, variable, "allowedValueRange").next()?;
        direct_child_text(xot, range, "maximum")?
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|max| max.is_finite() && *max >= 1.0)
    })
}

fn child_elements<'a>(
    xot: &'a Xot,
    parent: Node,
    name: &'a str,
) -> impl Iterator<Item = Node> + 'a {
    xot.children(parent).filter(move |child| {
        xot.element(*child)
            .is_some_and(|el| xot.local_name_str(el.name()) == name)
    })
}

/// Take the services of the first MediaRenderer with an AVTransport service. A
/// description without one gives the first service of each kind.
fn parse_dlna_endpoints(
    xml: &str,
    description_url: &Url,
    allow_loopback: bool,
    require_av_transport: bool,
) -> Result<DlnaEndpoints, SinkError> {
    let base_url = xml_first_text(xml, "URLBase")
        .and_then(|base| Url::parse(base.trim()).ok())
        .filter(|base| same_origin_url(base, description_url))
        .unwrap_or_else(|| description_url.clone());
    let all_usable = std::cell::Cell::new(true);
    let read_service = |xot: &Xot, service: Node, found: &mut ServiceUrls| {
        let usable = found.add(xot, service, &base_url, allow_loopback);
        all_usable.set(all_usable.get() && usable);
    };
    let renderer = visit_elements_named(xml, "device", |xot, device| {
        let kind = direct_child_text(xot, device, "deviceType")?;
        if !kind.trim().starts_with(MEDIA_RENDERER_PREFIX) {
            return None;
        }
        let mut found = ServiceUrls::default();
        for list in child_elements(xot, device, "serviceList") {
            for service in child_elements(xot, list, "service") {
                read_service(xot, service, &mut found);
            }
        }
        found.into_endpoints(require_av_transport)
    });
    let endpoints = renderer.or_else(|| {
        let mut found = ServiceUrls::default();
        let _ = visit_elements_named::<()>(xml, "service", |xot, service| {
            read_service(xot, service, &mut found);
            None
        });
        found.into_endpoints(require_av_transport)
    });
    if !all_usable.get() {
        tracing::warn!("ignored DLNA services without a controlURL on the renderer's origin");
    }
    endpoints.ok_or_else(|| {
        if require_av_transport {
            AV_TRANSPORT_MISSING.into()
        } else {
            "DLNA device description has no valid RenderingControl service".into()
        }
    })
}

/// The first usable URLs of each service kind.
#[derive(Default)]
struct ServiceUrls {
    av_transport: Option<String>,
    rendering_control: Option<(String, Option<String>)>,
    connection_manager: Option<String>,
}

impl ServiceUrls {
    /// Returns `false` if `service` states a type but no usable control URL.
    fn add(&mut self, xot: &Xot, service: Node, base_url: &Url, allow_loopback: bool) -> bool {
        let Some(kind) = direct_child_text(xot, service, "serviceType") else {
            return true;
        };
        let url = |name| {
            let raw = direct_child_text(xot, service, name)?;
            validate_same_origin_control_url(base_url, &raw, allow_loopback)
        };
        let Some(control) = url("controlURL") else {
            return false;
        };
        let kind = kind.trim();
        fn urn_prefix(urn: &str) -> &str {
            urn.rsplit_once(':').map_or(urn, |(prefix, _)| prefix)
        }
        if kind
            .strip_prefix(urn_prefix(AV_TRANSPORT_URN))
            .is_some_and(|rest| rest.starts_with(':'))
        {
            self.av_transport.get_or_insert(control);
        } else if kind
            .strip_prefix(urn_prefix(RENDERING_CONTROL_URN))
            .is_some_and(|rest| rest.starts_with(':'))
        {
            self.rendering_control
                .get_or_insert_with(|| (control, url("SCPDURL")));
        } else if kind
            .strip_prefix(urn_prefix(CONNECTION_MANAGER_URN))
            .is_some_and(|rest| rest.starts_with(':'))
        {
            self.connection_manager.get_or_insert(control);
        }
        true
    }

    fn into_endpoints(self, require_av_transport: bool) -> Option<DlnaEndpoints> {
        let (rendering_control, rendering_control_scpd) = self.rendering_control.unzip();
        if require_av_transport {
            self.av_transport.as_ref()?;
        } else {
            rendering_control.as_ref()?;
        }
        Some(DlnaEndpoints {
            av_transport: self.av_transport,
            rendering_control,
            connection_manager: self.connection_manager,
            rendering_control_scpd: rendering_control_scpd.flatten(),
        })
    }
}

#[async_trait]
impl AudioBackend for DlnaSink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.state.lock().unwrap().callback = Some(cb);
    }

    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        let ep = self.resolve_endpoints().await?;
        let Some(rc_url) = &ep.rendering_control else {
            return Ok(Some(crate::state::FIXED_VOLUME));
        };
        let max = self.volume_max(&ep).await;
        match read_upnp_volume_checked(&self.http, rc_url, max).await {
            Ok(volume) => Ok(Some(volume)),
            Err(err) => {
                if err.stale_endpoint {
                    self.forget_endpoints().await;
                    self.set_endpoint_backoff().await;
                }
                Err(err.error)
            }
        }
    }

    async fn initialize_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        self.initialize_volume_with_timeout(INIT_VOLUME_TIMEOUT)
            .await
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
        self.clear_endpoint_backoff().await;
        let ep = self.resolve_endpoints().await?;
        let Some(rc_url) = &ep.rendering_control else {
            tracing::debug!("DLNA device has no RenderingControl service; ignoring volume command");
            return Ok(());
        };
        let max = self.volume_max(&ep).await;
        match set_upnp_volume_checked(&self.http, rc_url, max, level, muted).await {
            Ok(()) => Ok(()),
            Err(err) => {
                if err.stale_endpoint {
                    self.forget_endpoints().await;
                }
                Err(err.error)
            }
        }
    }

    async fn load(
        &self,
        url: &str,
        content_type: &str,
        _headers: &HashMap<String, String>,
        autoplay: bool,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), SinkError> {
        let valid_url = validate_sink_media_url(url, self.allow_loopback)?;
        // The poll may hold the lock, so cancel it first; a command that had the lock may
        // have started a new one.
        cancel_upnp_polling(&self.poll_task).await;
        let _guard = self.cmd_lock.lock().await;
        cancel_upnp_polling(&self.poll_task).await;

        self.clear_endpoint_backoff().await;
        let ep = self.resolve_endpoints().await?;
        let av_transport = ep.av_transport_url()?.to_string();
        let content_type = listed_type(content_type, &self.listed.lock().unwrap());
        let dlna_extra = if vibecast_sdk::infer_container(&content_type) == Some("mp3") {
            MP3_PROTOCOL_INFO
        } else {
            OTHER_PROTOCOL_INFO
        };
        let loaded = upnp_load_common(
            &self.http,
            &av_transport,
            &valid_url,
            &content_type,
            autoplay,
            start_time,
            metadata,
            dlna_extra,
            DLNA_PROFILE,
            self.allow_loopback,
            &self.state,
        )
        .await;
        if loaded.is_err() {
            self.forget_endpoints().await;
        }
        loaded?;
        start_upnp_polling(
            self.http.clone(),
            av_transport,
            Arc::clone(&self.state),
            &self.poll_task,
            Arc::clone(&self.cmd_lock),
            DLNA_PROFILE,
        );
        Ok(())
    }

    async fn play(&self) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        self.clear_endpoint_backoff().await;
        let ep = self.resolve_endpoints().await?;
        let av_transport = ep.av_transport_url()?;
        upnp_play_common(
            &self.http,
            av_transport,
            &self.state,
            &self.poll_task,
            Arc::clone(&self.cmd_lock),
            DLNA_PROFILE,
        )
        .await
    }

    async fn pause(&self) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        self.clear_endpoint_backoff().await;
        let ep = self.resolve_endpoints().await?;
        upnp_pause_common(&self.http, ep.av_transport_url()?, &self.state).await
    }

    async fn seek(&self, position: f64) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        self.clear_endpoint_backoff().await;
        let ep = self.resolve_endpoints().await?;
        upnp_seek_common(
            &self.http,
            ep.av_transport_url()?,
            position,
            &self.state,
            DLNA_PROFILE,
        )
        .await
    }

    async fn stop(&self) -> Result<(), SinkError> {
        // First: the poll may hold the lock while it waits for the renderer.
        cancel_upnp_polling(&self.poll_task).await;
        let _guard = self.cmd_lock.lock().await;
        // Without media to stop, do not wait for a renderer that may be off.
        let loaded = self.state.lock().unwrap().loaded;
        let ep_res = if loaded {
            self.clear_endpoint_backoff().await;
            self.resolve_endpoints().await.map(Some)
        } else {
            Ok(None)
        };
        let av_ref = match &ep_res {
            Ok(Some(ep)) => ep.av_transport.as_deref(),
            _ => None,
        };
        let stop_res = upnp_stop_common(&self.http, av_ref, &self.state, &self.poll_task).await;
        ep_res?;
        stop_res
    }

    async fn shutdown(&self) {
        let _ = self.stop().await;
    }

    fn status(&self) -> PlaybackSnapshot {
        current_upnp_snapshot(&self.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upnp::tests::wait_until;
    use vibecast_messages::{IdleReason, PlayerState};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct DlnaResponder {
        actions: Arc<Mutex<Vec<String>>>,
        fail_set_mute: bool,
    }

    impl Respond for DlnaResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let action = req
                .headers
                .get("SOAPAction")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            self.actions.lock().unwrap().push(action.clone());
            if action.contains("#SetMute") && self.fail_set_mute {
                return ResponseTemplate::new(500).set_body_string("SOAP Fault");
            }
            if action.contains("#GetProtocolInfo") {
                ResponseTemplate::new(200).set_body_string(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetProtocolInfoResponse xmlns:u="urn:schemas-upnp-org:service:ConnectionManager:1"><Source/><Sink>http-get:*:audio/flac:*,http-get:*:audio/mpeg:*,http-get:*:video/mp4:*,http-get:*:audio/opus:*</Sink></u:GetProtocolInfoResponse></s:Body></s:Envelope>"#,
                )
            } else if action.contains("#GetTransportInfo") {
                ResponseTemplate::new(200).set_body_string(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetTransportInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><CurrentTransportState>PLAYING</CurrentTransportState></u:GetTransportInfoResponse></s:Body></s:Envelope>"#,
                )
            } else if action.contains("#GetPositionInfo") {
                ResponseTemplate::new(200).set_body_string(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetPositionInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><RelTime>0:00:05</RelTime><TrackDuration>0:02:00</TrackDuration></u:GetPositionInfoResponse></s:Body></s:Envelope>"#,
                )
            } else {
                ResponseTemplate::new(200).set_body_string("<ok/>")
            }
        }
    }

    #[test]
    fn an_alias_is_announced_under_the_name_the_renderer_listed() {
        let listed = |mimes: &[&str]| mimes.iter().map(|mime| mime.to_string()).collect();
        for (given, list, announced) in [
            ("audio/mp3", ["audio/mpeg", "audio/x-flac"], "audio/mpeg"),
            ("audio/flac", ["audio/mpeg", "audio/x-flac"], "audio/x-flac"),
            (
                "audio/x-flac",
                ["audio/flac", "audio/x-flac"],
                "audio/x-flac",
            ),
            (
                "audio/ogg; codecs=opus",
                ["audio/mpeg", "audio/opus"],
                "audio/opus",
            ),
            (
                "audio/ogg; codecs=opus",
                ["application/ogg", "audio/opus"],
                "audio/opus",
            ),
            ("audio/ogg", ["audio/mpeg", "audio/opus"], "audio/ogg"),
            ("audio/mp4", ["audio/mpeg", "video/mp4"], "audio/mp4"),
            (
                "audio/aacp",
                ["audio/mpeg", "audio/vnd.dlna.adts"],
                "audio/vnd.dlna.adts",
            ),
            ("", ["audio/mpeg", "audio/x-flac"], ""),
        ] {
            assert_eq!(listed_type(given, &listed(&list)), announced, "{given}");
        }
    }

    #[test]
    fn rejects_cross_origin_control_url_and_ssrf_description() {
        assert!(DlnaSink::new("http://169.254.169.254/desc.xml").is_err());
        assert!(DlnaSink::new("http://127.0.0.1:8011/desc.xml").is_err());

        let base = Url::parse("http://192.168.1.42:49152/desc.xml").unwrap();
        let bad_xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
        <controlURL>http://169.254.169.254/latest/meta-data/</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;
        assert!(parse_dlna_endpoints(bad_xml, &base, false, true).is_err());
    }

    #[tokio::test]
    async fn dlna_parses_endpoints_drives_soap_and_propagates_mute_error() {
        let server = MockServer::start().await;
        let desc = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
        <controlURL>/upnp/control/AVTransport1</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>
        <controlURL>/upnp/control/RenderingControl1</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:ConnectionManager:1</serviceType>
        <controlURL>/upnp/control/ConnectionManager1</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;
        Mock::given(method("GET"))
            .and(path("/desc.xml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(desc))
            .mount(&server)
            .await;

        let actions = Arc::new(Mutex::new(Vec::new()));
        for p in [
            "/upnp/control/AVTransport1",
            "/upnp/control/ConnectionManager1",
        ] {
            Mock::given(method("POST"))
                .and(path(p))
                .respond_with(DlnaResponder {
                    actions: Arc::clone(&actions),
                    fail_set_mute: false,
                })
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/upnp/control/RenderingControl1"))
            .respond_with(DlnaResponder {
                actions: Arc::clone(&actions),
                fail_set_mute: true,
            })
            .mount(&server)
            .await;

        let sink =
            DlnaSink::with_allow_loopback(format!("{}/desc.xml", server.uri()), true).unwrap();
        let reg = sink
            .registration("dlna-1", "Living Room DLNA", Some("WiiM".into()))
            .await;
        assert!(reg.capabilities.containers.contains(&"flac".to_string()));
        assert!(reg.capabilities.containers.contains(&"mp3".to_string()));
        assert!(reg.capabilities.containers.contains(&"ogg".to_string()));
        assert!(reg.capabilities.audio_codecs.contains(&"opus".to_string()));
        // It lists no other Ogg type.
        assert!(!reg
            .capabilities
            .audio_codecs
            .contains(&"vorbis".to_string()));
        // It lists only `video/mp4`.
        assert!(!reg.capabilities.containers.contains(&"mp4".to_string()));

        // An unreachable renderer is offered MP3 only.
        let unreachable =
            DlnaSink::with_allow_loopback(format!("{}/missing.xml", server.uri()), true).unwrap();
        let reg = unreachable.registration("dlna-2", "Bedroom", None).await;
        assert_eq!(reg.capabilities.containers, ["mp3"]);

        sink.load(
            "http://192.168.1.10:8080/song.mp3",
            "audio/mpeg",
            &HashMap::new(),
            true,
            0.0,
            SinkMetadata::default(),
        )
        .await
        .unwrap();
        // It lists `audio/flac`.
        sink.load(
            "http://192.168.1.10:8080/song.flac",
            "audio/x-flac",
            &HashMap::new(),
            true,
            0.0,
            SinkMetadata::default(),
        )
        .await
        .unwrap();
        let requests = server.received_requests().await.unwrap();
        let bodies: String = requests
            .iter()
            .map(|request| String::from_utf8_lossy(&request.body))
            .collect();
        assert!(bodies.contains("http-get:*:audio/flac:"));
        assert!(!bodies.contains("audio/x-flac"));
        // set_volume must return the SetMute SOAP fault.
        assert!(sink.set_volume(0.5, true).await.is_err());
        sink.stop().await.unwrap();
    }

    #[tokio::test]
    async fn dlna_without_rendering_control_succeeds_volume_init() {
        let server = MockServer::start().await;
        let desc = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
        <controlURL>/upnp/control/AVTransport1</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;
        Mock::given(method("GET"))
            .and(path("/desc.xml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(desc))
            .mount(&server)
            .await;

        let sink =
            DlnaSink::with_allow_loopback(format!("{}/desc.xml", server.uri()), true).unwrap();
        sink.initialize_volume().await.unwrap();
        sink.set_volume(0.5, false).await.unwrap();
        // Tells senders that the level they set was not applied.
        assert_eq!(sink.read_volume().await.unwrap(), Some((1.0, false)));
    }

    /// Wait until the sink has applied `times` polls in all.
    async fn polled(server: &MockServer, times: usize) {
        for _ in 0..200 {
            let requests = server.received_requests().await.unwrap();
            let action = |r: &Request| format!("{:?}", r.headers.get("SOAPAction"));
            let polls = requests
                .iter()
                .filter(|r| action(r).contains("GetPositionInfo"));
            let done = polls.count() >= times;
            tokio::time::sleep(Duration::from_millis(100)).await;
            if done {
                return;
            }
        }
        panic!("the sink does not poll");
    }

    #[tokio::test]
    async fn dlna_slow_start_remains_buffering_and_pause_preserves_awaiting_play() {
        let server = MockServer::start().await;
        let desc = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
        <controlURL>/upnp/control/AVTransport1</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;
        Mock::given(method("GET"))
            .and(path("/desc.xml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(desc))
            .mount(&server)
            .await;

        struct StoppedPollResponder;
        impl Respond for StoppedPollResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let action = req
                    .headers
                    .get("SOAPAction")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if action.contains("#GetTransportInfo") {
                    ResponseTemplate::new(200).set_body_string(
                        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetTransportInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><CurrentTransportState>STOPPED</CurrentTransportState></u:GetTransportInfoResponse></s:Body></s:Envelope>"#,
                    )
                } else if action.contains("#GetPositionInfo") {
                    ResponseTemplate::new(200).set_body_string(
                        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetPositionInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><RelTime>0:00:00</RelTime><TrackDuration>0:02:00</TrackDuration></u:GetPositionInfoResponse></s:Body></s:Envelope>"#,
                    )
                } else {
                    ResponseTemplate::new(200).set_body_string("<ok/>")
                }
            }
        }
        Mock::given(method("POST"))
            .and(path("/upnp/control/AVTransport1"))
            .respond_with(StoppedPollResponder)
            .mount(&server)
            .await;

        let sink =
            DlnaSink::with_allow_loopback(format!("{}/desc.xml", server.uri()), true).unwrap();
        // 1. Slow-starting DLNA renderer must remain Buffering across initial STOPPED poll.
        sink.load(
            "http://192.168.1.10:8080/song.mp3",
            "audio/mpeg",
            &HashMap::new(),
            true,
            0.0,
            SinkMetadata::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            sink.status().state,
            vibecast_messages::PlayerState::Buffering
        );
        polled(&server, 1).await;
        assert_eq!(
            sink.status().state,
            vibecast_messages::PlayerState::Buffering
        );

        // 2. autoplay = false then pause() preserves awaiting_play so STOPPED poll stays Paused.
        sink.load(
            "http://192.168.1.10:8080/song2.mp3",
            "audio/mpeg",
            &HashMap::new(),
            false,
            0.0,
            SinkMetadata::default(),
        )
        .await
        .unwrap();
        sink.pause().await.unwrap();
        polled(&server, 2).await;
        assert_eq!(sink.status().state, vibecast_messages::PlayerState::Paused);
        sink.stop().await.unwrap();
    }

    /// A renderer whose transport the test controls.
    #[derive(Default)]
    struct Renderer {
        transport: &'static str,
        rel_time: &'static str,
        duration: &'static str,
        uri: &'static str,
        /// The URL that `GetMediaInfo` tells, if it is not `uri`.
        media_uri: Option<&'static str>,
        /// Refuse an action whose name and body contain one of these pairs.
        refuse: Vec<(&'static str, &'static str)>,
        /// Override HTTP status for an action (e.g. 404/410 stale endpoint).
        status_override: Vec<(&'static str, u16)>,
        /// Volume reported by `GetVolume` (`None` uses 15).
        volume: Option<u32>,
        calls: Vec<String>,
        reply_delay: Duration,
    }

    #[derive(Clone)]
    struct FakeRenderer(Arc<Mutex<Renderer>>);

    impl Respond for FakeRenderer {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let header = req.headers["SOAPAction"].to_str().unwrap();
            let action = header.split_once('#').unwrap().1.trim_end_matches('"');
            let body = String::from_utf8_lossy(&req.body);
            let mut r = self.0.lock().unwrap();
            r.calls.push(format!("{action} {body}"));
            if let Some((_, status)) = r.status_override.iter().find(|(name, _)| *name == action) {
                return ResponseTemplate::new(*status);
            }
            if r.refuse
                .iter()
                .any(|(name, part)| *name == action && body.contains(part))
            {
                return ResponseTemplate::new(500)
                    .set_body_string("<UPnPError><errorCode>701</errorCode></UPnPError>");
            }
            let fields = match action {
                "GetTransportInfo" => {
                    return ResponseTemplate::new(200)
                        .set_body_string(format!(
                            "<r><CurrentTransportState>{}</CurrentTransportState></r>",
                            r.transport
                        ))
                        .set_delay(r.reply_delay)
                }
                "GetPositionInfo" => format!(
                    "<TrackURI>{}</TrackURI><RelTime>{}</RelTime><TrackDuration>{}</TrackDuration>",
                    r.uri, r.rel_time, r.duration
                ),
                "GetMediaInfo" => {
                    let uri = r.media_uri.unwrap_or(r.uri);
                    format!("<CurrentURI>{uri}</CurrentURI>")
                }
                "GetVolume" => {
                    format!("<CurrentVolume>{}</CurrentVolume>", r.volume.unwrap_or(15))
                }
                "GetMute" => "<CurrentMute>0</CurrentMute>".to_string(),
                _ => String::new(),
            };
            ResponseTemplate::new(200).set_body_string(format!(
                "<r><{action}Response>{fields}</{action}Response></r>"
            ))
        }
    }

    impl FakeRenderer {
        fn set(&self, change: impl FnOnce(&mut Renderer)) {
            change(&mut self.0.lock().unwrap());
        }

        /// The bodies of the calls to `action` so far.
        fn calls(&self, action: &str) -> Vec<String> {
            let r = self.0.lock().unwrap();
            r.calls
                .iter()
                .filter_map(|call| call.strip_prefix(&format!("{action} ")))
                .map(ToString::to_string)
                .collect()
        }
    }

    /// A sink for a fake renderer that is stopped at 0:00:00.
    async fn fake_renderer() -> (MockServer, FakeRenderer, DlnaSink) {
        let server = MockServer::start().await;
        let desc = r#"<root><device>
  <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
  <serviceList>
    <service>
      <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
      <controlURL>/av</controlURL>
    </service>
    <service>
      <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>
      <controlURL>/rc</controlURL>
      <SCPDURL>/rc.xml</SCPDURL>
    </service>
  </serviceList>
</device></root>"#;
        let scpd = "<scpd><serviceStateTable>
  <stateVariable><name>Loudness</name></stateVariable>
  <stateVariable><name>Volume</name><allowedValueRange>
    <minimum>0</minimum><maximum>30</maximum>
  </allowedValueRange></stateVariable>
</serviceStateTable></scpd>";
        // The first request for the volume range fails.
        Mock::given(method("GET"))
            .and(path("/rc.xml"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        for (p, body) in [("/desc.xml", desc), ("/rc.xml", scpd)] {
            Mock::given(method("GET"))
                .and(path(p))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&server)
                .await;
        }
        let renderer = FakeRenderer(Arc::new(Mutex::new(Renderer {
            transport: "STOPPED",
            rel_time: "0:00:00",
            ..Renderer::default()
        })));
        Mock::given(method("POST"))
            .respond_with(renderer.clone())
            .mount(&server)
            .await;
        let sink =
            DlnaSink::with_allow_loopback(format!("{}/desc.xml", server.uri()), true).unwrap();
        (server, renderer, sink)
    }

    async fn load(sink: &DlnaSink, autoplay: bool, start: f64, duration: f64) {
        sink.load(
            "http://192.168.1.10:8080/song.mp3",
            "audio/mpeg",
            &HashMap::new(),
            autoplay,
            start,
            SinkMetadata {
                duration: Some(duration),
                ..SinkMetadata::default()
            },
        )
        .await
        .unwrap();
    }

    // A deadlock blocks the thread, so the timeout needs a second one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cued_track_takes_seek_and_pause_without_asking_the_renderer() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.refuse = vec![("Pause", ""), ("Seek", "")]);
        load(&sink, false, 0.0, 120.0).await;
        let sink = Arc::new(sink);
        let seeking = Arc::clone(&sink);
        let seek = tokio::spawn(async move { seeking.seek(42.0).await });
        tokio::time::timeout(Duration::from_secs(5), seek)
            .await
            .expect("seek on a cued track hangs")
            .unwrap()
            .unwrap();
        sink.pause().await.unwrap();
        assert_eq!(sink.status().current_time, 42.0);
        assert!(renderer.calls("Pause").is_empty());
        assert!(renderer.calls("Seek").is_empty());
    }

    #[tokio::test]
    async fn a_start_position_refused_during_startup_is_sent_again_once_playing() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            r.transport = "TRANSITIONING";
            r.refuse = vec![("Seek", "")];
        });
        load(&sink, true, 60.0, 120.0).await;
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.refuse.clear();
            r.calls.clear();
        });
        wait_until("a second seek", || !renderer.calls("Seek").is_empty()).await;
        assert!(renderer.calls("Seek")[0].contains("0:01:00"));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn seek_falls_back_to_abs_time_and_a_refused_seek_is_not_fatal() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.refuse = vec![("Seek", "REL_TIME")];
        });
        load(&sink, true, 0.0, 120.0).await;
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        sink.seek(30.0).await.unwrap();
        let seeks = renderer.calls("Seek");
        assert!(seeks[0].contains("REL_TIME") && seeks[1].contains("ABS_TIME"));

        renderer.set(|r| r.refuse = vec![("Seek", "")]);
        sink.seek(90.0).await.unwrap();
        assert_eq!(sink.status().state, PlayerState::Playing);
        assert!(sink.status().current_time < 60.0);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_renderer_without_rel_time_still_reaches_the_end() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.rel_time = "NOT_IMPLEMENTED";
        });
        load(&sink, true, 100.0, 103.5).await;
        wait_until("progress", || sink.status().current_time > 101.6).await;
        renderer.set(|r| r.transport = "STOPPED");
        wait_until("the end", || sink.status().state == PlayerState::Idle).await;
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Finished));
    }

    #[tokio::test]
    async fn a_track_that_ends_before_a_poll_sees_it_play_is_finished() {
        let (_server, _renderer, sink) = fake_renderer().await;
        load(&sink, true, 118.5, 120.0).await;
        // The first poll comes too early for the track to have ended.
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert_eq!(sink.status().state, PlayerState::Buffering);
        wait_until("the end", || sink.status().state == PlayerState::Idle).await;
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Finished));
    }

    #[tokio::test]
    async fn a_renderer_that_was_given_up_on_is_stopped_once_it_answers() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.refuse = vec![("GetTransportInfo", ""), ("Stop", "")]);
        load(&sink, true, 0.0, 120.0).await;
        wait_until("a first Stop", || !renderer.calls("Stop").is_empty()).await;
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
        renderer.set(|r| r.refuse.clear());
        wait_until("a second Stop", || renderer.calls("Stop").len() == 2).await;
    }

    #[tokio::test]
    async fn volume_uses_the_renderer_range_and_mute_is_optional() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.refuse = vec![("GetMute", ""), ("SetMute", "")]);
        assert_eq!(sink.read_volume().await, Ok(Some((0.15, false))));
        assert_eq!(sink.read_volume().await, Ok(Some((0.15, false))));
        sink.volume_range.lock().await.as_mut().unwrap().retry_at = Some(Instant::now());
        assert_eq!(sink.read_volume().await, Ok(Some((0.5, false))));
        sink.set_volume(0.2, false).await.unwrap();
        assert!(renderer.calls("SetVolume")[0].contains("<DesiredVolume>6</DesiredVolume>"));
        assert!(sink.set_volume(0.2, true).await.is_err());
    }

    #[tokio::test]
    async fn a_refused_position_does_not_hide_the_end_of_the_track() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.rel_time = "0:01:59";
        });
        load(&sink, true, 0.0, 120.0).await;
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        renderer.set(|r| {
            r.transport = " NO_MEDIA_PRESENT ";
            r.refuse = vec![("GetPositionInfo", "")];
        });
        wait_until("the end", || sink.status().state == PlayerState::Idle).await;
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Finished));
    }

    #[tokio::test]
    async fn stop_leaves_playback_of_other_controllers_alone() {
        let (_server, renderer, sink) = fake_renderer().await;
        load(&sink, true, 0.0, 120.0).await;
        // Refused, but the renderer is stopped already.
        renderer.set(|r| r.refuse = vec![("Stop", "")]);
        sink.stop().await.unwrap();
        assert_eq!(renderer.calls("Stop").len(), 1);
        sink.stop().await.unwrap();
        sink.shutdown().await;
        assert_eq!(renderer.calls("Stop").len(), 1);
    }

    #[test]
    fn endpoints_come_from_the_first_media_renderer() {
        let service = |kind: &str, url: &str| {
            format!(
                "<service><serviceType>urn:schemas-upnp-org:service:{kind}:1</serviceType>\
                 <controlURL>{url}</controlURL></service>"
            )
        };
        let device = |kind: &str, services: String| {
            format!(
                "<device><deviceType>urn:schemas-upnp-org:device:{kind}:1</deviceType>\
                 <serviceList>{services}</serviceList></device>"
            )
        };
        let xml = format!(
            "<root><URLBase>http://192.168.1.9:80/dmr/</URLBase><device><deviceList>{}{}{}</deviceList></device></root>",
            device("MediaServer", service("ConnectionManager", "server/cm")),
            device("MediaRenderer", service("AVTransport", "zone1/av")),
            device(
                "MediaRenderer",
                service("AVTransport", "zone2/av") + &service("RenderingControl", "zone2/rc")
            ),
        );
        let base = Url::parse("http://192.168.1.9:80/desc.xml").unwrap();
        let ep = parse_dlna_endpoints(&xml, &base, false, true).unwrap();
        assert_eq!(
            ep.av_transport.as_deref(),
            Some("http://192.168.1.9/dmr/zone1/av")
        );
        assert_eq!(ep.rendering_control, None);
        assert_eq!(ep.connection_manager, None);
    }

    #[tokio::test]
    async fn a_pause_refused_during_startup_is_sent_again_once_playing() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            r.transport = "TRANSITIONING";
            r.refuse = vec![("Pause", "")];
        });
        load(&sink, true, 0.0, 120.0).await;
        sink.pause().await.unwrap();
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.refuse.clear();
        });
        wait_until("a second pause", || renderer.calls("Pause").len() == 2).await;
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_second_pause_that_the_renderer_refuses_is_not_fatal() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.transport = "PLAYING");
        load(&sink, true, 0.0, 120.0).await;
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        sink.pause().await.unwrap();
        renderer.set(|r| {
            r.transport = "PAUSED_PLAYBACK";
            r.refuse = vec![("Pause", "")];
        });
        sink.pause().await.unwrap();
        assert_eq!(sink.status().state, PlayerState::Paused);
        renderer.set(|r| r.transport = "PLAYING");
        assert!(sink.pause().await.is_err());
        // The track ended since the last poll, and the next one reports it.
        renderer.set(|r| r.transport = "STOPPED");
        sink.pause().await.unwrap();
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_track_paused_before_a_poll_saw_it_play_counts_as_started() {
        let (_server, renderer, sink) = fake_renderer().await;
        load(&sink, true, 0.0, 120.0).await;
        sink.pause().await.unwrap();
        renderer.set(|r| r.transport = "PAUSED_PLAYBACK");
        wait_until("a poll", || !renderer.calls("GetPositionInfo").is_empty()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.state.lock().unwrap().load_started =
            Instant::now().checked_sub(Duration::from_secs(20));
        renderer.set(|r| r.transport = "TRANSITIONING");
        wait_until("a poll", || sink.status().state == PlayerState::Buffering).await;
        renderer.set(|r| r.transport = "STOPPED");
        wait_until("the end", || sink.status().state == PlayerState::Idle).await;
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Cancelled));
    }

    #[tokio::test]
    async fn a_cued_track_stops_the_old_one_and_does_not_time_out() {
        let (_server, renderer, sink) = fake_renderer().await;
        load(&sink, false, 0.0, 120.0).await;
        assert_eq!(renderer.calls("Stop").len(), 1);
        sink.state.lock().unwrap().load_started =
            Instant::now().checked_sub(Duration::from_secs(20));
        for transport in ["STOPPED", "TRANSITIONING"] {
            renderer.set(|r| r.transport = transport);
            let polls = || renderer.calls("GetTransportInfo").len();
            let before = polls();
            wait_until("two polls", || polls() >= before + 2).await;
            assert_eq!(sink.status().state, PlayerState::Paused, "{transport}");
        }
        renderer.set(|r| r.transport = "PLAYING");
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn playback_that_another_controller_started_is_not_stopped() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.uri = "http://192.168.1.10:8080/song.mp3";
        });
        load(&sink, true, 0.0, 120.0).await;
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        renderer.set(|r| r.uri = "http://192.168.1.77/other.mp3");
        wait_until("the end", || sink.status().state == PlayerState::Idle).await;
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Cancelled));
        sink.stop().await.unwrap();
        assert!(renderer.calls("Stop").is_empty());
    }

    #[tokio::test]
    async fn an_unreachable_renderer_is_registered_for_mp3_only() {
        let sink = DlnaSink::with_allow_loopback("http://127.0.0.1:9/desc.xml", true).unwrap();
        let reg = sink.registration("p", "n", None).await;
        assert_eq!(reg.capabilities.containers, ["mp3"]);
        // One that has no format list may play all common ones.
        let (_server, _renderer, sink) = fake_renderer().await;
        let reg = sink.registration("p", "n", None).await;
        assert!(reg.capabilities.containers.len() > 1);
    }

    #[tokio::test]
    async fn a_volume_command_does_not_wait_long_for_the_range() {
        let (server, renderer, sink) = fake_renderer().await;
        Mock::given(method("GET"))
            .and(path("/rc.xml"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .with_priority(1)
            .mount(&server)
            .await;
        // The driver gives up on a volume command after 5 s.
        tokio::time::timeout(Duration::from_secs(4), sink.set_volume(0.2, false))
            .await
            .expect("the volume range blocks the command")
            .unwrap();
        assert!(renderer.calls("SetVolume")[0].contains("<DesiredVolume>20</DesiredVolume>"));
    }

    #[tokio::test]
    async fn a_play_refused_while_the_renderer_loads_is_sent_again() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            r.transport = "TRANSITIONING";
            r.refuse = vec![("Play", "")];
        });
        load(&sink, true, 30.0, 120.0).await;
        assert_eq!(sink.status().state, PlayerState::Buffering);
        renderer.set(|r| {
            r.transport = "STOPPED";
            r.refuse.clear();
        });
        wait_until("a second Play", || renderer.calls("Play").len() == 2).await;
        renderer.set(|r| r.transport = "PLAYING");
        wait_until("the start position", || !renderer.calls("Seek").is_empty()).await;
        assert_eq!(sink.status().state, PlayerState::Playing);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn play_after_a_refused_pause_cancels_the_pause() {
        let (_server, renderer, sink) = fake_renderer().await;
        load(&sink, true, 0.0, 120.0).await;
        renderer.set(|r| {
            r.transport = "TRANSITIONING";
            r.refuse = vec![("Pause", ""), ("Play", "")];
        });
        sink.pause().await.unwrap();
        sink.play().await.unwrap();
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.refuse.clear();
        });
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        assert_eq!(renderer.calls("Pause").len(), 1);
        assert_eq!(renderer.calls("Play").len(), 2);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_play_that_a_stopped_renderer_refuses_fails_the_load() {
        let (server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.refuse = vec![("Play", "")]);
        let (headers, meta) = (HashMap::new(), SinkMetadata::default());
        let url = "http://192.168.1.10:8080/song.mp3";
        let load = sink.load(url, "audio/mpeg", &headers, true, 0.0, meta);
        assert!(load.await.is_err());
        // The control URLs are read anew after a failed load.
        renderer.set(|r| r.refuse.clear());
        self::load(&sink, true, 0.0, 120.0).await;
        let requests = server.received_requests().await.unwrap();
        let reads = requests.iter().filter(|r| r.url.path() == "/desc.xml");
        assert_eq!(reads.count(), 2);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn changed_control_urls_are_read_again_after_a_failed_volume_setup() {
        let (server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.refuse = vec![("GetVolume", ""), ("SetVolume", "")]);
        assert!(sink.initialize_volume().await.is_err());
        renderer.set(|r| r.refuse.clear());
        sink.initialize_volume().await.unwrap();
        let requests = server.received_requests().await.unwrap();
        let reads = requests.iter().filter(|r| r.url.path() == "/desc.xml");
        assert_eq!(reads.count(), 2);
    }

    #[tokio::test]
    async fn stop_without_media_does_not_ask_the_renderer() {
        let (server, _renderer, sink) = fake_renderer().await;
        sink.stop().await.unwrap();
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_poll_answer_from_before_a_pause_is_ignored() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.transport = "PLAYING");
        load(&sink, true, 0.0, 120.0).await;
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        renderer.set(|r| r.reply_delay = Duration::from_millis(600));
        let polls = renderer.calls("GetTransportInfo").len();
        let asked = || renderer.calls("GetTransportInfo").len() > polls;
        wait_until("a poll", asked).await;
        sink.pause().await.unwrap();
        // The poll now hears PLAYING, from before the pause.
        renderer.set(|r| r.transport = "PAUSED_PLAYBACK");
        for _ in 0..20 {
            assert_eq!(sink.status().state, PlayerState::Paused);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_renderer_that_never_starts_is_given_up_and_stopped() {
        for transport in ["TRANSITIONING", "STOPPED"] {
            let (_server, renderer, sink) = fake_renderer().await;
            renderer.set(|r| r.transport = transport);
            load(&sink, true, 0.0, 120.0).await;
            sink.state.lock().unwrap().load_started =
                Instant::now().checked_sub(Duration::from_secs(20));
            wait_until("the end", || sink.status().state == PlayerState::Idle).await;
            assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
            wait_until("Stop", || !renderer.calls("Stop").is_empty()).await;
        }
    }

    #[tokio::test]
    async fn a_redirected_track_url_is_not_another_controller() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.uri = "http://192.168.1.10:8080/song.mp3";
            r.media_uri = Some("http://192.168.1.10:8080/song.mp3");
        });
        load(&sink, true, 0.0, 120.0).await;
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        renderer.set(|r| r.uri = "http://192.168.1.10:8081/redirected.mp3");
        let asked = || !renderer.calls("GetMediaInfo").is_empty();
        wait_until("a check", asked).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(sink.status().state, PlayerState::Playing);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_pause_refused_during_a_resume_is_sent_again() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.transport = "PLAYING");
        load(&sink, true, 0.0, 120.0).await;
        wait_until("PLAYING", || sink.status().state == PlayerState::Playing).await;
        sink.pause().await.unwrap();
        renderer.set(|r| {
            r.transport = "PAUSED_PLAYBACK";
            r.refuse = vec![("Pause", "")];
        });
        sink.play().await.unwrap();
        sink.pause().await.unwrap();
        assert_eq!(sink.status().state, PlayerState::Paused);
        renderer.set(|r| {
            r.transport = "PLAYING";
            r.refuse.clear();
        });
        wait_until("a third pause", || renderer.calls("Pause").len() == 3).await;
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn a_live_stream_has_no_length_even_if_the_renderer_names_one() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| {
            (r.transport, r.rel_time, r.duration) = ("PLAYING", "0:00:07", "0:02:00");
        });
        for (live, duration) in [(true, None), (false, Some(120.0))] {
            sink.load(
                "http://192.168.1.10:8080/song.mp3",
                "audio/mpeg",
                &HashMap::new(),
                true,
                0.0,
                SinkMetadata {
                    live,
                    ..SinkMetadata::default()
                },
            )
            .await
            .unwrap();
            wait_until("the position", || sink.status().current_time >= 7.0).await;
            assert_eq!(sink.status().duration, duration);
        }
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn read_and_set_volume_forget_cached_endpoints_only_on_stale_errors() {
        let (_server, renderer, sink) = fake_renderer().await;
        assert!(sink.read_volume().await.unwrap().is_some());
        assert!(sink.endpoints.lock().await.is_some());

        // HTTP 500 UPnP refusal keeps cached endpoints and SCPD backoff intact.
        renderer.set(|r| r.refuse = vec![("GetVolume", "")]);
        assert!(sink.read_volume().await.is_err());
        assert!(sink.endpoints.lock().await.is_some());

        renderer.set(|r| r.refuse = vec![("SetVolume", "")]);
        assert!(sink.set_volume(0.5, false).await.is_err());
        assert!(sink.endpoints.lock().await.is_some());

        // HTTP 404/410 on GetVolume/SetVolume invalidate cached endpoints.
        for (action, status) in [
            ("GetVolume", 404),
            ("GetVolume", 410),
            ("SetVolume", 404),
            ("SetVolume", 410),
        ] {
            sink.clear_endpoint_backoff().await;
            assert!(sink.resolve_endpoints().await.is_ok());
            renderer.set(|r| {
                r.refuse.clear();
                r.status_override = vec![(action, status)];
            });
            let res = if action == "GetVolume" {
                sink.read_volume().await.map(|_| ())
            } else {
                sink.set_volume(0.5, false).await
            };
            assert!(res.is_err(), "{action} HTTP {status} should fail");
            assert!(
                sink.endpoints.lock().await.is_none(),
                "{action} HTTP {status} should forget cached endpoints"
            );
            renderer.set(|r| r.status_override.clear());
        }

        // Non-backoff cached `volume_range` is cleared on stale invalidation.
        sink.clear_endpoint_backoff().await;
        assert!(sink.resolve_endpoints().await.is_ok());
        *sink.volume_range.lock().await = Some(VolumeRange {
            scpd_url: Some("http://127.0.0.1/rc.xml".to_string()),
            max: 30.0,
            retry_at: None,
        });
        sink.forget_endpoints().await;
        assert!(sink.volume_range.lock().await.is_none());

        // Seed a future SCPD backoff matching the endpoint's SCPD URL and verify
        // stale endpoint errors forget `endpoints` without discarding it.
        let scpd_url = sink
            .resolve_endpoints()
            .await
            .unwrap()
            .rendering_control_scpd
            .clone();
        *sink.volume_range.lock().await = Some(VolumeRange {
            scpd_url,
            max: 100.0,
            retry_at: Some(Instant::now() + SCPD_RETRY_DELAY),
        });
        {
            let mut ep = sink.endpoints.lock().await;
            ep.as_mut().unwrap().rendering_control = Some("http://127.0.0.1:1/rc".to_string());
        }
        assert!(sink.read_volume().await.is_err());
        assert!(sink.endpoints.lock().await.is_none());
        assert!(sink.volume_range.lock().await.is_some());

        sink.shutdown().await;
    }

    #[tokio::test]
    async fn stale_rendering_control_with_200_description_engages_poll_backoff() {
        let server = MockServer::start().await;
        let desc_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&desc_hits);
        let uri = server.uri();
        let desc_xml = format!(
            "<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>\
             <serviceList><service>\
             <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>\
             <controlURL>{uri}/rc</controlURL>\
             </service></serviceList></device></root>"
        );
        Mock::given(method("GET"))
            .and(path("/desc.xml"))
            .respond_with(move |_req: &Request| {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ResponseTemplate::new(200).set_body_string(desc_xml.clone())
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/rc"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let sink =
            DlnaSink::with_allow_loopback(format!("{}/desc.xml", server.uri()), true).unwrap();
        assert!(sink.read_volume().await.is_err());
        assert!(sink.read_volume().await.is_err());
        assert!(sink.read_volume().await.is_err());
        assert_eq!(desc_hits.load(std::sync::atomic::Ordering::Relaxed), 1);

        // Explicit action clears the backoff and retries description resolution.
        let _ = sink.set_volume(0.5, false).await;
        assert_eq!(desc_hits.load(std::sync::atomic::Ordering::Relaxed), 2);
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn offline_description_fetch_backs_off_until_explicit_action() {
        let server = MockServer::start().await;
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        Mock::given(method("GET"))
            .and(path("/desc.xml"))
            .respond_with(move |_req: &Request| {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ResponseTemplate::new(503)
            })
            .mount(&server)
            .await;
        let sink =
            DlnaSink::with_allow_loopback(format!("{}/desc.xml", server.uri()), true).unwrap();
        assert!(sink.read_volume().await.is_err());
        assert!(sink.read_volume().await.is_err());
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);

        // User-initiated actions clear the poll backoff and retry immediately.
        let mut expected = 1;
        for _ in 0..5 {
            assert!(sink.read_volume().await.is_err());
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), expected);

        let _ = sink.initialize_volume().await;
        expected += 1;
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), expected);

        let _ = sink.set_volume(0.5, false).await;
        expected += 1;
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), expected);

        let _ = sink.pause().await;
        expected += 1;
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), expected);

        let _ = sink.seek(1.0).await;
        expected += 1;
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), expected);

        let _ = sink.play().await;
        expected += 1;
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), expected);

        let _ = sink
            .load(
                "http://192.168.1.10:8080/song.mp3",
                "audio/mpeg",
                &HashMap::new(),
                false,
                0.0,
                SinkMetadata::default(),
            )
            .await;
        expected += 1;
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), expected);

        sink.state.lock().unwrap().loaded = true;
        let _ = sink.stop().await;
        expected += 1;
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), expected);
    }

    #[test]
    fn volume_only_dlna_accepts_rendering_control_without_av_transport() {
        let xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>
        <controlURL>/rc</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;
        let base = Url::parse("http://192.168.1.9:80/desc.xml").unwrap();
        assert!(parse_dlna_endpoints(xml, &base, false, true).is_err());
        let ep = parse_dlna_endpoints(xml, &base, false, false).unwrap();
        assert_eq!(ep.av_transport, None);
        assert_eq!(
            ep.rendering_control.as_deref(),
            Some("http://192.168.1.9/rc")
        );
    }

    #[tokio::test]
    async fn initialize_volume_refreshes_stale_control_url_before_fallback_set() {
        let (_server, renderer, sink) = fake_renderer().await;
        renderer.set(|r| r.volume = Some(0));
        // Populate endpoints, then point rendering_control at an unreachable URL.
        assert!(sink.read_volume().await.unwrap().is_some());
        {
            let mut ep = sink.endpoints.lock().await;
            ep.as_mut().unwrap().rendering_control = Some("http://127.0.0.1:1/stale".to_string());
        }
        // `initialize_volume` should detect the stale read error, re-resolve
        // the live description URL, see volume 0, and run fallback SetVolume.
        assert_eq!(sink.initialize_volume().await.unwrap(), None);
        assert_eq!(renderer.calls("SetVolume").len(), 1);
        assert!(sink
            .endpoints
            .lock()
            .await
            .as_ref()
            .unwrap()
            .rendering_control
            .as_deref()
            .is_some_and(|u| !u.contains("/stale")));
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn initialize_volume_returns_error_without_set_volume_when_refresh_times_out() {
        fn media_renderer_desc(uri: &str, rc: &str, scpd: &str) -> String {
            format!(
                "<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>\
                 <serviceList>\
                 <service>\
                 <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>\
                 <controlURL>{uri}/avt</controlURL>\
                 </service>\
                 <service>\
                 <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>\
                 <controlURL>{uri}/{rc}</controlURL>\
                 <SCPDURL>{uri}/{scpd}</SCPDURL>\
                 </service></serviceList></device></root>"
            )
        }
        fn counting_rc_handler(
            counter: Arc<std::sync::atomic::AtomicUsize>,
            status: u16,
        ) -> impl Fn(&Request) -> ResponseTemplate + Send + Sync + 'static {
            move |req: &Request| {
                if req
                    .headers
                    .get("soapaction")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|a| a.contains("SetVolume"))
                {
                    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                ResponseTemplate::new(status)
            }
        }

        for slow_scpd in [false, true] {
            let server = MockServer::start().await;
            let uri = server.uri();
            let desc_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let desc_hits_c = Arc::clone(&desc_hits);
            let set_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));

            let first_desc = media_renderer_desc(&uri, "stale", "scpd1.xml");
            let fresh_desc = media_renderer_desc(&uri, "fresh", "scpd2.xml");

            Mock::given(method("GET"))
                .and(path("/desc.xml"))
                .respond_with(move |_req: &Request| {
                    let hit = desc_hits_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if hit == 0 {
                        ResponseTemplate::new(200).set_body_string(first_desc.clone())
                    } else if slow_scpd {
                        ResponseTemplate::new(200).set_body_string(fresh_desc.clone())
                    } else {
                        ResponseTemplate::new(200)
                            .set_delay(Duration::from_millis(500))
                            .set_body_string(fresh_desc.clone())
                    }
                })
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/scpd1.xml"))
                .respond_with(ResponseTemplate::new(200).set_body_string(
                    "<scpd><serviceStateTable><stateVariable><name>Volume</name>\
                     <allowedValueRange><minimum>0</minimum><maximum>100</maximum>\
                     </allowedValueRange></stateVariable></serviceStateTable></scpd>",
                ))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/scpd2.xml"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(500))
                        .set_body_string(
                            "<scpd><serviceStateTable><stateVariable><name>Volume</name>\
                             <allowedValueRange><minimum>0</minimum><maximum>30</maximum>\
                             </allowedValueRange></stateVariable></serviceStateTable></scpd>",
                        ),
                )
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/stale"))
                .respond_with(counting_rc_handler(Arc::clone(&set_hits), 404))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/fresh"))
                .respond_with(counting_rc_handler(Arc::clone(&set_hits), 200))
                .mount(&server)
                .await;

            let sink =
                DlnaSink::with_allow_loopback(format!("{}/desc.xml", server.uri()), true).unwrap();
            let res = sink
                .initialize_volume_with_timeout(Duration::from_millis(250))
                .await;
            let expected_msg = if slow_scpd {
                "DLNA volume range lookup timed out"
            } else {
                "DLNA endpoint resolution timed out"
            };
            assert!(
                matches!(res, Err(SinkError::OutputUnavailable(ref msg)) if msg == expected_msg),
                "slow_scpd={slow_scpd}: expected {expected_msg:?}, got {res:?}"
            );
            assert_eq!(
                desc_hits.load(std::sync::atomic::Ordering::Relaxed),
                2,
                "slow_scpd={slow_scpd}: must reach refresh description fetch"
            );
            assert_eq!(
                sink.endpoint_retry_at.lock().await.is_some(),
                !slow_scpd,
                "slow_scpd={slow_scpd}: description timeout must engage endpoint backoff"
            );
            assert_eq!(
                set_hits.load(std::sync::atomic::Ordering::Relaxed),
                0,
                "slow_scpd={slow_scpd}: must not send SetVolume with stale or torn (rc_url, max)"
            );
            sink.shutdown().await;
        }
    }
}

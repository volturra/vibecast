//! Pure-Rust DLNA / UPnP Digital Media Renderer audio sink (parity with `dlna.py`).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use url::Url;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{
    PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload,
};
use xot::Xot;

use crate::state::{AudioBackend, PlaybackSnapshot, SinkMetadata, StatusCallback, WallclockPosition};
use crate::upnp::{
    build_didl_track, format_upnp_timestamp, parse_protocol_info_mimes, parse_upnp_timestamp,
    soap_action, xml_first_text, AV_TRANSPORT_URN, CONNECTION_MANAGER_URN, RENDERING_CONTROL_URN,
};

const MAX_DESC_XML_BYTES: usize = 256 * 1024;
const MAX_XML_DEPTH: usize = 256;
const BUFFERING_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_POLL_FAILURES: u32 = 3;

#[derive(Debug, Clone)]
struct DlnaEndpoints {
    av_transport: String,
    rendering_control: Option<String>,
    connection_manager: Option<String>,
}

#[derive(Default)]
struct DlnaState {
    playback: PlaybackSnapshot,
    pos: WallclockPosition,
    metadata: SinkMetadata,
    active: bool,
    seen_playing: bool,
    awaiting_play: bool,
    load_started: Option<Instant>,
    callback: Option<StatusCallback>,
}

/// Pure-Rust UPnP DLNA MediaRenderer backend (`SetAVTransportURI`,
/// `RenderingControl`, `ConnectionManager::GetProtocolInfo`).
pub struct DlnaSink {
    description_url: String,
    http: reqwest::Client,
    cmd_lock: AsyncMutex<()>,
    endpoints: AsyncMutex<Option<DlnaEndpoints>>,
    state: Arc<Mutex<DlnaState>>,
    poll_task: Mutex<Option<JoinHandle<()>>>,
}

impl DlnaSink {
    /// Create a DLNA sink pointing at a renderer's UPnP device description URL.
    pub fn new(description_url: impl Into<String>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| format!("failed building DLNA HTTP client: {e}"))?;
        Ok(Self {
            description_url: description_url.into(),
            http,
            cmd_lock: AsyncMutex::new(()),
            endpoints: AsyncMutex::new(None),
            state: Arc::new(Mutex::new(DlnaState::default())),
            poll_task: Mutex::new(None),
        })
    }

    /// Build a [`PlayerRegistration`] payload from the renderer's `GetProtocolInfo`
    /// supported containers (falling back to conservative defaults if unreachable).
    pub async fn registration(
        &self,
        player_id: impl Into<String>,
        name: impl Into<String>,
        model: Option<String>,
    ) -> PlayerRegistration {
        let mimes = self.probe_sink_mimes().await;
        let mut containers = BTreeSet::new();
        for mime in &mimes {
            match mime.as_str() {
                "audio/mpeg" | "audio/mp3" => {
                    containers.insert("mp3".to_string());
                }
                "audio/mp4" | "audio/aac" | "audio/x-m4a" => {
                    containers.insert("mp4".to_string());
                }
                "audio/flac" | "audio/x-flac" => {
                    containers.insert("flac".to_string());
                }
                "audio/wav" | "audio/x-wav" => {
                    containers.insert("wav".to_string());
                }
                "audio/ogg" => {
                    containers.insert("ogg".to_string());
                }
                _ => {}
            }
        }
        if containers.is_empty() {
            for fallback in ["mp3", "mp4", "flac", "wav"] {
                containers.insert(fallback.to_string());
            }
        }
        PlayerRegistration {
            player_id: player_id.into(),
            name: name.into(),
            kind: SinkKindPayload::Audio,
            model: model.or_else(|| Some("DLNA Renderer".into())),
            capabilities: PlayerCapabilitiesPayload {
                platform: Some("dlna".into()),
                audio_codecs: vec![
                    "flac".into(),
                    "mp3".into(),
                    "aac".into(),
                    "wav".into(),
                    "vorbis".into(),
                ],
                containers: containers.into_iter().collect(),
                ..PlayerCapabilitiesPayload::default()
            },
        }
    }

    /// Query `ConnectionManager::GetProtocolInfo` if available.
    pub async fn probe_sink_mimes(&self) -> BTreeSet<String> {
        let Ok(ep) = self.resolve_endpoints().await else {
            return BTreeSet::new();
        };
        let Some(cm_url) = ep.connection_manager else {
            return BTreeSet::new();
        };
        let Ok(xml) = soap_action(
            &self.http,
            &cm_url,
            CONNECTION_MANAGER_URN,
            "GetProtocolInfo",
            &[],
        )
        .await
        else {
            return BTreeSet::new();
        };
        xml_first_text(&xml, "Sink")
            .map(|csv| parse_protocol_info_mimes(&csv))
            .unwrap_or_default()
    }

    async fn resolve_endpoints(&self) -> Result<DlnaEndpoints, String> {
        let mut guard = self.endpoints.lock().await;
        if let Some(ep) = guard.as_ref() {
            return Ok(ep.clone());
        }
        let base_url =
            Url::parse(&self.description_url).map_err(|e| format!("invalid description URL: {e}"))?;
        let resp = self
            .http
            .get(base_url.clone())
            .send()
            .await
            .map_err(|e| format!("failed fetching DLNA device description: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "DLNA description fetch returned HTTP {}",
                resp.status().as_u16()
            ));
        }
        let bytes = vibecast_sdk::read_body_bounded(resp, MAX_DESC_XML_BYTES).await?;
        let xml = String::from_utf8_lossy(&bytes);
        let parsed = parse_dlna_endpoints(&xml, &base_url)?;
        *guard = Some(parsed.clone());
        Ok(parsed)
    }

    fn emit(&self, snap: PlaybackSnapshot) {
        let cb = self.state.lock().unwrap().callback.clone();
        if let Some(cb) = cb {
            cb(snap);
        }
    }

    async fn cancel_polling(&self) {
        let handle = self.poll_task.lock().unwrap().take();
        if let Some(h) = handle {
            h.abort();
            let _ = h.await;
        }
    }

    fn start_polling(&self, av_url: String) {
        let mut guard = self.poll_task.lock().unwrap();
        if guard.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let http = self.http.clone();
        let state_ref = Arc::clone(&self.state);
        *guard = Some(tokio::spawn(async move {
            let mut failures = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if !state_ref.lock().unwrap().active {
                    break;
                }
                let tr_res = soap_action(
                    &http,
                    &av_url,
                    AV_TRANSPORT_URN,
                    "GetTransportInfo",
                    &[("InstanceID", "0")],
                )
                .await;
                let pos_res = soap_action(
                    &http,
                    &av_url,
                    AV_TRANSPORT_URN,
                    "GetPositionInfo",
                    &[("InstanceID", "0")],
                )
                .await;

                match (tr_res, pos_res) {
                    (Ok(tr_xml), Ok(pos_xml)) => {
                        failures = 0;
                        let tr_state = xml_first_text(&tr_xml, "CurrentTransportState")
                            .unwrap_or_default();
                        let rel_time = xml_first_text(&pos_xml, "RelTime")
                            .and_then(|s| parse_upnp_timestamp(&s));

                        let maybe_emit = {
                            let mut st = state_ref.lock().unwrap();
                            if let Some(pos) = rel_time {
                                if matches!(tr_state.as_str(), "PLAYING" | "PAUSED_PLAYBACK") {
                                    st.pos.reset(pos, tr_state == "PLAYING");
                                    st.playback.current_time = pos;
                                }
                            }
                            let elapsed = st
                                .load_started
                                .map(|t| t.elapsed())
                                .unwrap_or(Duration::ZERO);
                            match tr_state.as_str() {
                                "PLAYING" => {
                                    st.seen_playing = true;
                                    st.awaiting_play = false;
                                    if st.playback.state != PlayerState::Playing {
                                        st.playback.state = PlayerState::Playing;
                                        st.playback.idle_reason = None;
                                        Some((st.playback.clone(), st.callback.clone()))
                                    } else {
                                        None
                                    }
                                }
                                "TRANSITIONING" => {
                                    if !st.seen_playing && elapsed >= BUFFERING_TIMEOUT {
                                        st.active = false;
                                        st.playback.state = PlayerState::Idle;
                                        st.playback.idle_reason = Some(IdleReason::Error);
                                        Some((st.playback.clone(), st.callback.clone()))
                                    } else if st.playback.state != PlayerState::Buffering {
                                        st.playback.state = PlayerState::Buffering;
                                        Some((st.playback.clone(), st.callback.clone()))
                                    } else {
                                        None
                                    }
                                }
                                "PAUSED_PLAYBACK" => {
                                    if st.playback.state != PlayerState::Paused {
                                        st.playback.state = PlayerState::Paused;
                                        Some((st.playback.clone(), st.callback.clone()))
                                    } else {
                                        None
                                    }
                                }
                                "STOPPED" | "NO_MEDIA_PRESENT"
                                    if st.playback.state != PlayerState::Idle =>
                                {
                                    if tr_state == "STOPPED" && st.awaiting_play {
                                        if st.playback.state != PlayerState::Paused {
                                            st.playback.state = PlayerState::Paused;
                                            Some((st.playback.clone(), st.callback.clone()))
                                        } else {
                                            None
                                        }
                                    } else if !st.seen_playing
                                        && st.playback.state == PlayerState::Buffering
                                    {
                                        if elapsed >= BUFFERING_TIMEOUT {
                                            st.active = false;
                                            st.playback.state = PlayerState::Idle;
                                            st.playback.idle_reason = Some(IdleReason::Error);
                                            Some((st.playback.clone(), st.callback.clone()))
                                        } else {
                                            None
                                        }
                                    } else {
                                        let dur = st.playback.duration.or(st.metadata.duration);
                                        let finished =
                                            dur.is_some_and(|d| st.pos.current() >= d - 2.0);
                                        st.active = false;
                                        st.pos.set_playing(false);
                                        st.playback.state = PlayerState::Idle;
                                        st.playback.idle_reason = Some(if finished {
                                            IdleReason::Finished
                                        } else {
                                            IdleReason::Cancelled
                                        });
                                        Some((st.playback.clone(), st.callback.clone()))
                                    }
                                }
                                _ => None,
                            }
                        };
                        if let Some((snap, Some(cb))) = maybe_emit {
                            cb(snap);
                        }
                        if !state_ref.lock().unwrap().active {
                            break;
                        }
                    }
                    (Err(_), _) | (_, Err(_)) => {
                        failures += 1;
                        if failures >= MAX_POLL_FAILURES {
                            let maybe_emit = {
                                let mut st = state_ref.lock().unwrap();
                                st.active = false;
                                st.pos.set_playing(false);
                                st.playback.state = PlayerState::Idle;
                                st.playback.idle_reason = Some(IdleReason::Error);
                                Some((st.playback.clone(), st.callback.clone()))
                            };
                            if let Some((snap, Some(cb))) = maybe_emit {
                                cb(snap);
                            }
                            break;
                        }
                    }
                }
            }
        }));
    }
}

fn parse_dlna_endpoints(xml: &str, base_url: &Url) -> Result<DlnaEndpoints, String> {
    let mut xot = Xot::new();
    let root = xot
        .parse(xml)
        .map_err(|e| format!("invalid DLNA description XML: {e}"))?;
    let doc_el = xot
        .document_element(root)
        .map_err(|e| format!("missing root element in DLNA XML: {e}"))?;

    let mut av_transport = None;
    let mut rendering_control = None;
    let mut connection_manager = None;

    let mut stack = vec![(doc_el, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_XML_DEPTH {
            return Err("DLNA XML exceeded depth limit".to_string());
        }
        if let Some(el) = xot.element(node) {
            if xot.local_name_str(el.name()) == "service" {
                let mut stype = None;
                let mut ctrl = None;
                for child in xot.children(node) {
                    if let Some(cel) = xot.element(child) {
                        match xot.local_name_str(cel.name()) {
                            "serviceType" => {
                                stype = xot.text_content_str(child).map(|s| s.trim().to_string());
                            }
                            "controlURL" => {
                                ctrl = xot.text_content_str(child).map(|s| s.trim().to_string());
                            }
                            _ => {}
                        }
                    }
                }
                if let (Some(st), Some(c)) = (stype, ctrl) {
                    if let Ok(resolved) = base_url.join(&c) {
                        if st == AV_TRANSPORT_URN || st.starts_with("urn:schemas-upnp-org:service:AVTransport:") {
                            av_transport = Some(resolved.to_string());
                        } else if st == RENDERING_CONTROL_URN
                            || st.starts_with("urn:schemas-upnp-org:service:RenderingControl:")
                        {
                            rendering_control = Some(resolved.to_string());
                        } else if st == CONNECTION_MANAGER_URN
                            || st.starts_with("urn:schemas-upnp-org:service:ConnectionManager:")
                        {
                            connection_manager = Some(resolved.to_string());
                        }
                    }
                }
            }
        }
        for child in xot.children(node) {
            if xot.element(child).is_some() {
                stack.push((child, depth + 1));
            }
        }
    }

    let av_transport = av_transport
        .ok_or_else(|| "DLNA device description has no AVTransport service".to_string())?;
    Ok(DlnaEndpoints {
        av_transport,
        rendering_control,
        connection_manager,
    })
}

#[async_trait]
impl AudioBackend for DlnaSink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.state.lock().unwrap().callback = Some(cb);
    }

    async fn read_volume(&self) -> Result<Option<(f64, bool)>, String> {
        let ep = self.resolve_endpoints().await?;
        let Some(rc_url) = ep.rendering_control else {
            return Ok(None);
        };
        let vol_xml = soap_action(
            &self.http,
            &rc_url,
            RENDERING_CONTROL_URN,
            "GetVolume",
            &[("InstanceID", "0"), ("Channel", "Master")],
        )
        .await?;
        let level: f64 = xml_first_text(&vol_xml, "CurrentVolume")
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| "DLNA GetVolume missing CurrentVolume".to_string())?;
        let muted = soap_action(
            &self.http,
            &rc_url,
            RENDERING_CONTROL_URN,
            "GetMute",
            &[("InstanceID", "0"), ("Channel", "Master")],
        )
        .await
        .ok()
        .and_then(|xml| xml_first_text(&xml, "CurrentMute"))
        .is_some_and(|m| matches!(m.trim(), "1" | "true" | "TRUE"));
        Ok(Some(((level / 100.0).clamp(0.0, 1.0), muted)))
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        let ep = self.resolve_endpoints().await?;
        let rc_url = ep
            .rendering_control
            .ok_or_else(|| "DLNA device has no RenderingControl service".to_string())?;
        let pct = (level.clamp(0.0, 1.0) * 100.0).round() as u32;
        let pct_str = pct.to_string();
        soap_action(
            &self.http,
            &rc_url,
            RENDERING_CONTROL_URN,
            "SetVolume",
            &[
                ("InstanceID", "0"),
                ("Channel", "Master"),
                ("DesiredVolume", &pct_str),
            ],
        )
        .await?;
        let mute_str = if muted { "1" } else { "0" };
        let _ = soap_action(
            &self.http,
            &rc_url,
            RENDERING_CONTROL_URN,
            "SetMute",
            &[
                ("InstanceID", "0"),
                ("Channel", "Master"),
                ("DesiredMute", mute_str),
            ],
        )
        .await;
        Ok(())
    }

    async fn load(
        &self,
        url: &str,
        content_type: &str,
        _headers: &HashMap<String, String>,
        autoplay: bool,
        start_time: f64,
        metadata: SinkMetadata,
    ) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        self.cancel_polling().await;
        let ep = self.resolve_endpoints().await?;
        let av = ep.av_transport;

        // Best-effort stop prior transport before loading.
        if let Ok(tr_xml) = soap_action(
            &self.http,
            &av,
            AV_TRANSPORT_URN,
            "GetTransportInfo",
            &[("InstanceID", "0")],
        )
        .await
        {
            let cur = xml_first_text(&tr_xml, "CurrentTransportState").unwrap_or_default();
            if matches!(cur.as_str(), "PLAYING" | "PAUSED_PLAYBACK" | "TRANSITIONING") {
                let _ = soap_action(
                    &self.http,
                    &av,
                    AV_TRANSPORT_URN,
                    "Stop",
                    &[("InstanceID", "0")],
                )
                .await;
            }
        }

        {
            let mut st = self.state.lock().unwrap();
            st.metadata = metadata.clone();
            st.active = true;
            st.seen_playing = false;
            st.awaiting_play = !autoplay;
            st.load_started = Some(Instant::now());
            st.pos.reset(start_time, false);
            st.playback = PlaybackSnapshot {
                state: PlayerState::Buffering,
                current_time: start_time.max(0.0),
                duration: metadata.duration,
                idle_reason: None,
            };
        }
        self.emit(self.status());

        let didl = build_didl_track(url, content_type, &metadata, "*");
        soap_action(
            &self.http,
            &av,
            AV_TRANSPORT_URN,
            "SetAVTransportURI",
            &[
                ("InstanceID", "0"),
                ("CurrentURI", url),
                ("CurrentURIMetaData", &didl),
            ],
        )
        .await?;

        if autoplay {
            soap_action(
                &self.http,
                &av,
                AV_TRANSPORT_URN,
                "Play",
                &[("InstanceID", "0"), ("Speed", "1")],
            )
            .await?;
        }
        if start_time > 0.0 {
            let ts = format_upnp_timestamp(start_time);
            soap_action(
                &self.http,
                &av,
                AV_TRANSPORT_URN,
                "Seek",
                &[("InstanceID", "0"), ("Unit", "ABS_TIME"), ("Target", &ts)],
            )
            .await?;
        }

        {
            let mut st = self.state.lock().unwrap();
            st.playback.state = if autoplay {
                PlayerState::Buffering
            } else {
                PlayerState::Paused
            };
        }
        self.emit(self.status());
        self.start_polling(av);
        Ok(())
    }

    async fn play(&self) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        let ep = self.resolve_endpoints().await?;
        soap_action(
            &self.http,
            &ep.av_transport,
            AV_TRANSPORT_URN,
            "Play",
            &[("InstanceID", "0"), ("Speed", "1")],
        )
        .await?;
        {
            let mut st = self.state.lock().unwrap();
            st.awaiting_play = false;
            st.seen_playing = false;
            st.load_started = Some(Instant::now());
            st.playback.state = PlayerState::Buffering;
            st.playback.idle_reason = None;
        }
        self.emit(self.status());
        self.start_polling(ep.av_transport);
        Ok(())
    }

    async fn pause(&self) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        let ep = self.resolve_endpoints().await?;
        soap_action(
            &self.http,
            &ep.av_transport,
            AV_TRANSPORT_URN,
            "Pause",
            &[("InstanceID", "0")],
        )
        .await?;
        {
            let mut st = self.state.lock().unwrap();
            st.pos.set_playing(false);
            st.playback.state = PlayerState::Paused;
        }
        self.emit(self.status());
        Ok(())
    }

    async fn seek(&self, position: f64) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        let ep = self.resolve_endpoints().await?;
        let ts = format_upnp_timestamp(position);
        soap_action(
            &self.http,
            &ep.av_transport,
            AV_TRANSPORT_URN,
            "Seek",
            &[("InstanceID", "0"), ("Unit", "ABS_TIME"), ("Target", &ts)],
        )
        .await?;
        {
            let mut st = self.state.lock().unwrap();
            let playing = st.playback.state == PlayerState::Playing;
            st.pos.reset(position, playing);
            st.playback.current_time = position.max(0.0);
        }
        self.emit(self.status());
        Ok(())
    }

    async fn stop(&self) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        self.cancel_polling().await;
        {
            let mut st = self.state.lock().unwrap();
            st.awaiting_play = false;
            st.active = false;
        }
        if let Ok(ep) = self.resolve_endpoints().await {
            let _ = soap_action(
                &self.http,
                &ep.av_transport,
                AV_TRANSPORT_URN,
                "Stop",
                &[("InstanceID", "0")],
            )
            .await;
        }
        {
            let mut st = self.state.lock().unwrap();
            st.pos.reset(0.0, false);
            st.playback.state = PlayerState::Idle;
            st.playback.current_time = 0.0;
            st.playback.idle_reason = Some(IdleReason::Cancelled);
        }
        self.emit(self.status());
        Ok(())
    }

    async fn shutdown(&self) {
        let _ = self.stop().await;
    }

    fn status(&self) -> PlaybackSnapshot {
        let st = self.state.lock().unwrap();
        let mut s = st.playback.clone();
        s.current_time = st.pos.current();
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct DlnaResponder {
        actions: Arc<Mutex<Vec<String>>>,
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
            if action.contains("#GetProtocolInfo") {
                ResponseTemplate::new(200).set_body_string(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetProtocolInfoResponse xmlns:u="urn:schemas-upnp-org:service:ConnectionManager:1"><Source/><Sink>http-get:*:audio/flac:*,http-get:*:audio/mpeg:*</Sink></u:GetProtocolInfoResponse></s:Body></s:Envelope>"#,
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

    #[tokio::test]
    async fn dlna_parses_endpoints_and_drives_soap() {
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
            "/upnp/control/RenderingControl1",
            "/upnp/control/ConnectionManager1",
        ] {
            Mock::given(method("POST"))
                .and(path(p))
                .respond_with(DlnaResponder {
                    actions: Arc::clone(&actions),
                })
                .mount(&server)
                .await;
        }

        let sink = DlnaSink::new(format!("{}/desc.xml", server.uri())).unwrap();
        let reg = sink
            .registration("dlna-1", "Living Room DLNA", Some("WiiM".into()))
            .await;
        assert!(reg.capabilities.containers.contains(&"flac".to_string()));
        assert!(reg.capabilities.containers.contains(&"mp3".to_string()));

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
        sink.set_volume(0.5, true).await.unwrap();
        sink.stop().await.unwrap();

        let seen = actions.lock().unwrap();
        assert!(seen.iter().any(|a| a.contains("SetAVTransportURI")));
        assert!(seen.iter().any(|a| a.contains("Play")));
        assert!(seen.iter().any(|a| a.contains("SetMute")));
        assert!(seen.iter().any(|a| a.contains("Stop")));
    }
}

//! Direct Sonos UPnP SOAP audio sink (parity with `cast_audio_lab/sonos.py`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::{
    PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload,
};

use crate::state::{AudioBackend, PlaybackSnapshot, SinkMetadata, StatusCallback, WallclockPosition};
use crate::upnp::{
    build_didl_track, format_upnp_timestamp, parse_upnp_timestamp, soap_action, xml_first_text,
    AV_TRANSPORT_URN, RENDERING_CONTROL_URN,
};

const VOLUME_POLL_INTERVAL_TICKS: u32 = 5;
const MAX_POLL_FAILURES: u32 = 3;

#[derive(Default)]
struct SonosState {
    playback: PlaybackSnapshot,
    pos: WallclockPosition,
    metadata: SinkMetadata,
    active: bool,
    volume: f64,
    muted: bool,
    callback: Option<StatusCallback>,
}

/// Direct Sonos UPnP audio backend speaking `AVTransport:1` and
/// `RenderingControl:1` on `http://{host}:1400`.
pub struct SonosSink {
    base_url: String,
    http: reqwest::Client,
    cmd_lock: AsyncMutex<()>,
    state: Arc<Mutex<SonosState>>,
    poll_task: Mutex<Option<JoinHandle<()>>>,
}

impl SonosSink {
    /// Connect to a Sonos speaker by hostname/IP on port `1400`.
    pub fn new(host: &str) -> Result<Self, String> {
        let base_url = format!("http://{}:1400", vibecast_sdk::format_url_host(host.trim()));
        Self::with_base_url(base_url)
    }

    /// Construct targeting an explicit base URL (primarily for tests / mocks).
    pub fn with_base_url(base_url: impl Into<String>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| format!("failed building Sonos HTTP client: {e}"))?;
        let mut init = SonosState::default();
        init.volume = 0.25;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
            cmd_lock: AsyncMutex::new(()),
            state: Arc::new(Mutex::new(init)),
            poll_task: Mutex::new(None),
        })
    }

    /// Recommended [`PlayerRegistration`] payload for a Sonos audio speaker.
    #[must_use]
    pub fn registration(
        player_id: impl Into<String>,
        name: impl Into<String>,
        model: Option<String>,
    ) -> PlayerRegistration {
        PlayerRegistration {
            player_id: player_id.into(),
            name: name.into(),
            kind: SinkKindPayload::Audio,
            model: model.or_else(|| Some("Sonos Speaker".into())),
            capabilities: PlayerCapabilitiesPayload {
                platform: Some("sonos".into()),
                audio_codecs: vec![
                    "flac".into(),
                    "mp3".into(),
                    "aac".into(),
                    "alac".into(),
                    "wav".into(),
                ],
                containers: vec![
                    "flac".into(),
                    "mp3".into(),
                    "mp4".into(),
                    "wav".into(),
                ],
                ..PlayerCapabilitiesPayload::default()
            },
        }
    }

    fn av_url(&self) -> String {
        format!("{}/MediaRenderer/AVTransport/Control", self.base_url)
    }

    fn rc_url(&self) -> String {
        format!("{}/MediaRenderer/RenderingControl/Control", self.base_url)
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

    fn start_polling(&self) {
        let mut guard = self.poll_task.lock().unwrap();
        if guard.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let http = self.http.clone();
        let av_url = self.av_url();
        let rc_url = self.rc_url();
        let state_ref = Arc::clone(&self.state);
        *guard = Some(tokio::spawn(async move {
            let mut failures = 0u32;
            let mut tick = 0u32;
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
                        tick = tick.wrapping_add(1);
                        let rel_time = xml_first_text(&pos_xml, "RelTime")
                            .and_then(|s| parse_upnp_timestamp(&s));
                        let track_dur = xml_first_text(&pos_xml, "TrackDuration")
                            .and_then(|s| parse_upnp_timestamp(&s));
                        let tr_state = xml_first_text(&tr_xml, "CurrentTransportState")
                            .unwrap_or_default();

                        if tick % VOLUME_POLL_INTERVAL_TICKS == 0 {
                            if let Ok((level, muted)) = fetch_sonos_volume(&http, &rc_url).await {
                                let mut st = state_ref.lock().unwrap();
                                st.volume = level;
                                st.muted = muted;
                            }
                        }

                        let maybe_emit = {
                            let mut st = state_ref.lock().unwrap();
                            if let Some(pos) = rel_time {
                                let playing = tr_state == "PLAYING";
                                st.pos.reset(pos, playing);
                                st.playback.current_time = pos;
                            }
                            if let Some(d) = track_dur.filter(|&d| d > 0.0) {
                                st.playback.duration = Some(d);
                            }
                            let mapped = match tr_state.as_str() {
                                "PLAYING" => Some(PlayerState::Playing),
                                "TRANSITIONING" => Some(PlayerState::Buffering),
                                "PAUSED_PLAYBACK" => Some(PlayerState::Paused),
                                _ => None,
                            };
                            if let Some(next_state) = mapped {
                                if st.playback.state != next_state {
                                    st.playback.state = next_state;
                                    st.playback.idle_reason = None;
                                    Some((st.playback.clone(), st.callback.clone()))
                                } else {
                                    None
                                }
                            } else if tr_state == "STOPPED" && st.playback.state != PlayerState::Idle
                            {
                                let dur = st.playback.duration.or(st.metadata.duration);
                                let pos = st.pos.current();
                                let finished = dur.is_some_and(|d| pos >= d - 2.0);
                                st.pos.reset(pos, false);
                                st.playback.state = PlayerState::Idle;
                                st.playback.idle_reason = Some(if finished {
                                    IdleReason::Finished
                                } else {
                                    IdleReason::Cancelled
                                });
                                st.active = false;
                                Some((st.playback.clone(), st.callback.clone()))
                            } else {
                                None
                            }
                        };
                        if let Some((snap, Some(cb))) = maybe_emit {
                            cb(snap);
                        }
                    }
                    (Err(_), _) | (_, Err(_)) => {
                        failures += 1;
                        if failures >= MAX_POLL_FAILURES {
                            let maybe_emit = {
                                let mut st = state_ref.lock().unwrap();
                                st.pos.set_playing(false);
                                st.playback.state = PlayerState::Idle;
                                st.playback.idle_reason = Some(IdleReason::Error);
                                st.active = false;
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

async fn fetch_sonos_volume(http: &reqwest::Client, rc_url: &str) -> Result<(f64, bool), String> {
    let vol_xml = soap_action(
        http,
        rc_url,
        RENDERING_CONTROL_URN,
        "GetVolume",
        &[("InstanceID", "0"), ("Channel", "Master")],
    )
    .await?;
    let mute_xml = soap_action(
        http,
        rc_url,
        RENDERING_CONTROL_URN,
        "GetMute",
        &[("InstanceID", "0"), ("Channel", "Master")],
    )
    .await?;
    let raw_vol: f64 = xml_first_text(&vol_xml, "CurrentVolume")
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| "Sonos GetVolume missing CurrentVolume".to_string())?;
    let muted = xml_first_text(&mute_xml, "CurrentMute")
        .is_some_and(|m| matches!(m.trim(), "1" | "true" | "TRUE"));
    Ok(((raw_vol / 100.0).clamp(0.0, 1.0), muted))
}

#[async_trait]
impl AudioBackend for SonosSink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.state.lock().unwrap().callback = Some(cb);
    }

    async fn read_volume(&self) -> Result<Option<(f64, bool)>, String> {
        fetch_sonos_volume(&self.http, &self.rc_url()).await.map(Some)
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        let clamped = level.clamp(0.0, 1.0);
        let pct = (clamped * 100.0).round() as u32;
        let pct_str = pct.to_string();
        soap_action(
            &self.http,
            &self.rc_url(),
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
        soap_action(
            &self.http,
            &self.rc_url(),
            RENDERING_CONTROL_URN,
            "SetMute",
            &[
                ("InstanceID", "0"),
                ("Channel", "Master"),
                ("DesiredMute", mute_str),
            ],
        )
        .await?;
        let mut st = self.state.lock().unwrap();
        st.volume = (pct as f64) / 100.0;
        st.muted = muted;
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
        {
            let mut st = self.state.lock().unwrap();
            st.metadata = metadata.clone();
            st.active = true;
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
        let av = self.av_url();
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

        if start_time > 0.0 {
            let ts = format_upnp_timestamp(start_time);
            soap_action(
                &self.http,
                &av,
                AV_TRANSPORT_URN,
                "Seek",
                &[("InstanceID", "0"), ("Unit", "REL_TIME"), ("Target", &ts)],
            )
            .await?;
        }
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
        {
            let mut st = self.state.lock().unwrap();
            st.pos.reset(start_time, autoplay);
            st.playback.state = if autoplay {
                PlayerState::Playing
            } else {
                PlayerState::Paused
            };
        }
        self.emit(self.status());
        self.start_polling();
        Ok(())
    }

    async fn play(&self) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        soap_action(
            &self.http,
            &self.av_url(),
            AV_TRANSPORT_URN,
            "Play",
            &[("InstanceID", "0"), ("Speed", "1")],
        )
        .await?;
        {
            let mut st = self.state.lock().unwrap();
            st.pos.set_playing(true);
            st.playback.state = PlayerState::Playing;
            st.playback.idle_reason = None;
        }
        self.emit(self.status());
        self.start_polling();
        Ok(())
    }

    async fn pause(&self) -> Result<(), String> {
        let _guard = self.cmd_lock.lock().await;
        soap_action(
            &self.http,
            &self.av_url(),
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
        let ts = format_upnp_timestamp(position);
        soap_action(
            &self.http,
            &self.av_url(),
            AV_TRANSPORT_URN,
            "Seek",
            &[("InstanceID", "0"), ("Unit", "REL_TIME"), ("Target", &ts)],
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
        let res = soap_action(
            &self.http,
            &self.av_url(),
            AV_TRANSPORT_URN,
            "Stop",
            &[("InstanceID", "0")],
        )
        .await;
        {
            let mut st = self.state.lock().unwrap();
            st.active = false;
            st.pos.reset(0.0, false);
            st.playback.state = PlayerState::Idle;
            st.playback.current_time = 0.0;
            st.playback.idle_reason = Some(IdleReason::Cancelled);
        }
        self.emit(self.status());
        res.map(|_| ())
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

    struct SonosResponder {
        actions: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl Respond for SonosResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let action = req
                .headers
                .get("SOAPAction")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = String::from_utf8_lossy(&req.body).to_string();
            self.actions.lock().unwrap().push((action.clone(), body));
            if action.contains("#GetVolume") {
                ResponseTemplate::new(200).set_body_string(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetVolumeResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1"><CurrentVolume>35</CurrentVolume></u:GetVolumeResponse></s:Body></s:Envelope>"#,
                )
            } else if action.contains("#GetMute") {
                ResponseTemplate::new(200).set_body_string(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetMuteResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1"><CurrentMute>0</CurrentMute></u:GetMuteResponse></s:Body></s:Envelope>"#,
                )
            } else if action.contains("#GetTransportInfo") {
                ResponseTemplate::new(200).set_body_string(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetTransportInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><CurrentTransportState>PLAYING</CurrentTransportState></u:GetTransportInfoResponse></s:Body></s:Envelope>"#,
                )
            } else if action.contains("#GetPositionInfo") {
                ResponseTemplate::new(200).set_body_string(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetPositionInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><RelTime>0:00:12</RelTime><TrackDuration>0:03:00</TrackDuration></u:GetPositionInfoResponse></s:Body></s:Envelope>"#,
                )
            } else {
                ResponseTemplate::new(200).set_body_string("<ok/>")
            }
        }
    }

    #[tokio::test]
    async fn sonos_soap_lifecycle() {
        let server = MockServer::start().await;
        let recorded = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/MediaRenderer/AVTransport/Control"))
            .respond_with(SonosResponder {
                actions: Arc::clone(&recorded),
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/MediaRenderer/RenderingControl/Control"))
            .respond_with(SonosResponder {
                actions: Arc::clone(&recorded),
            })
            .mount(&server)
            .await;

        let sink = SonosSink::with_base_url(server.uri()).unwrap();
        sink.load(
            "http://192.168.1.10:8080/track.flac",
            "audio/flac",
            &HashMap::new(),
            true,
            10.0,
            SinkMetadata {
                title: "Track One".into(),
                artist: "Artist".into(),
                album: "Album".into(),
                artwork_url: String::new(),
                duration: Some(180.0),
            },
        )
        .await
        .unwrap();
        sink.set_volume(0.4, false).await.unwrap();
        sink.pause().await.unwrap();
        sink.seek(25.0).await.unwrap();
        sink.stop().await.unwrap();

        let calls: Vec<String> = recorded
            .lock()
            .unwrap()
            .iter()
            .map(|(a, _)| a.clone())
            .collect();
        assert!(calls.iter().any(|a| a.contains("SetAVTransportURI")));
        assert!(calls.iter().any(|a| a.contains("Seek")));
        assert!(calls.iter().any(|a| a.contains("Play")));
        assert!(calls.iter().any(|a| a.contains("SetVolume")));
        assert!(calls.iter().any(|a| a.contains("Pause")));
        assert!(calls.iter().any(|a| a.contains("Stop")));
    }
}

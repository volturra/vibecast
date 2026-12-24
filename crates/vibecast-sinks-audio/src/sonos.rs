//! Direct Sonos UPnP SOAP audio sink.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use vibecast_player_api::{PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload};

use crate::state::{
    validate_sink_media_url, validate_target_host, AudioBackend, PlaybackSnapshot, SinkError,
    SinkMetadata, StatusCallback,
};
use crate::upnp::{
    cancel_upnp_polling, current_upnp_snapshot, read_upnp_volume, set_upnp_volume,
    start_upnp_polling, upnp_load_common, upnp_pause_common, upnp_play_common, upnp_seek_common,
    upnp_stop_common, UpnpState, UpnpTransportProfile, MP3_PROTOCOL_INFO,
};

const SONOS_MAX_VOLUME: f64 = 100.0;

const SONOS_PROFILE: UpnpTransportProfile = UpnpTransportProfile {
    seek_units: &["REL_TIME"],
    enforce_buffering_timeout: false,
};

/// Direct Sonos UPnP audio backend speaking `AVTransport:1` and
/// `RenderingControl:1` on `http://{host}:1400`.
pub struct SonosSink {
    base_url: String,
    allow_loopback: bool,
    http: reqwest::Client,
    cmd_lock: Arc<AsyncMutex<()>>,
    state: Arc<Mutex<UpnpState>>,
    poll_task: Mutex<Option<JoinHandle<()>>>,
}

impl SonosSink {
    /// Create a sink for the Sonos speaker at a hostname or IP, on port `1400`.
    /// Rejects hosts that carry URL syntax or are restricted addresses. Does
    /// not contact the speaker.
    pub fn new(host: &str) -> Result<Self, SinkError> {
        let trimmed = validate_target_host(host).map_err(|e| e.to_string())?;
        let formatted_host = vibecast_sdk::format_url_host(&trimmed);
        let base_url = format!("http://{formatted_host}:1400");
        Self::with_base_url_and_policy(base_url, false)
    }

    /// Create a sink for an explicit base URL, for tests. Skips the host checks
    /// of [`Self::new`] and accepts loopback media URLs.
    pub fn with_base_url(base_url: impl Into<String>) -> Result<Self, SinkError> {
        Self::with_base_url_and_policy(base_url, true)
    }

    fn with_base_url_and_policy(
        base_url: impl Into<String>,
        allow_loopback: bool,
    ) -> Result<Self, SinkError> {
        let http = vibecast_sdk::build_hardened_http_client(
            None,
            allow_loopback,
            0,
            Duration::from_secs(5),
        )
        .map_err(|e| format!("failed building Sonos HTTP client: {e}"))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            allow_loopback,
            http,
            cmd_lock: Arc::new(AsyncMutex::new(())),
            state: Arc::new(Mutex::new(UpnpState::default())),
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
                containers: ["flac", "mp3", "mp4", "aac", "wav"].map(Into::into).into(),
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
}

#[async_trait]
impl AudioBackend for SonosSink {
    async fn set_status_callback(&self, cb: StatusCallback) {
        self.state.lock().unwrap().callback = Some(cb);
    }

    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        let volume = read_upnp_volume(&self.http, &self.rc_url(), SONOS_MAX_VOLUME).await?;
        Ok(Some(volume))
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
        set_upnp_volume(&self.http, &self.rc_url(), SONOS_MAX_VOLUME, level, muted).await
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
        // As in the DLNA sink: the poll may hold the lock.
        cancel_upnp_polling(&self.poll_task).await;
        let _guard = self.cmd_lock.lock().await;
        cancel_upnp_polling(&self.poll_task).await;

        // Announce the alias `audio/mp3` as `audio/mpeg`.
        let (content_type, proto_extra) = match vibecast_sdk::infer_container(content_type) {
            Some("mp3") => ("audio/mpeg", MP3_PROTOCOL_INFO),
            _ => (content_type, "*"),
        };
        let av = self.av_url();
        upnp_load_common(
            &self.http,
            &av,
            &valid_url,
            content_type,
            autoplay,
            start_time,
            metadata,
            proto_extra,
            SONOS_PROFILE,
            self.allow_loopback,
            &self.state,
        )
        .await?;
        start_upnp_polling(
            self.http.clone(),
            av,
            Arc::clone(&self.state),
            &self.poll_task,
            Arc::clone(&self.cmd_lock),
            SONOS_PROFILE,
        );
        Ok(())
    }

    async fn play(&self) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        upnp_play_common(
            &self.http,
            &self.av_url(),
            &self.state,
            &self.poll_task,
            Arc::clone(&self.cmd_lock),
            SONOS_PROFILE,
        )
        .await
    }

    async fn pause(&self) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        upnp_pause_common(&self.http, &self.av_url(), &self.state).await
    }

    async fn seek(&self, position: f64) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        upnp_seek_common(
            &self.http,
            &self.av_url(),
            position,
            &self.state,
            SONOS_PROFILE,
        )
        .await
    }

    async fn stop(&self) -> Result<(), SinkError> {
        // First: the poll may hold the lock while it waits for the renderer.
        cancel_upnp_polling(&self.poll_task).await;
        let _guard = self.cmd_lock.lock().await;
        upnp_stop_common(
            &self.http,
            Some(&self.av_url()),
            &self.state,
            &self.poll_task,
        )
        .await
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use vibecast_messages::{IdleReason, PlayerState};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct SonosResponder {
        actions: Arc<Mutex<Vec<(String, String)>>>,
        transport_state: Arc<Mutex<String>>,
        rel_time: Arc<Mutex<String>>,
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
                let ts = self.transport_state.lock().unwrap().clone();
                ResponseTemplate::new(200).set_body_string(format!(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetTransportInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><CurrentTransportState>{ts}</CurrentTransportState></u:GetTransportInfoResponse></s:Body></s:Envelope>"#
                ))
            } else if action.contains("#GetPositionInfo") {
                let rt = self.rel_time.lock().unwrap().clone();
                ResponseTemplate::new(200).set_body_string(format!(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetPositionInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><RelTime>{rt}</RelTime><TrackDuration>0:03:00</TrackDuration></u:GetPositionInfoResponse></s:Body></s:Envelope>"#
                ))
            } else {
                ResponseTemplate::new(200).set_body_string("<ok/>")
            }
        }
    }

    #[test]
    fn rejects_invalid_and_ssrf_sonos_hosts() {
        assert!(SonosSink::new("evil.com@attacker.com").is_err());
        assert!(SonosSink::new("192.168.1.5:8080/path").is_err());
        assert!(SonosSink::new("169.254.169.254").is_err());
        assert!(SonosSink::new("127.0.0.1").is_err());
        assert!(SonosSink::new("192.168.1.40").is_ok());
        assert!(SonosSink::new("fd00::1").is_err());
    }

    #[tokio::test]
    async fn sonos_soap_lifecycle_natural_finish_and_autoplay_false() {
        let server = MockServer::start().await;
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let transport_state = Arc::new(Mutex::new("PLAYING".to_string()));
        let rel_time = Arc::new(Mutex::new("0:02:59".to_string()));
        for p in [
            "/MediaRenderer/AVTransport/Control",
            "/MediaRenderer/RenderingControl/Control",
        ] {
            Mock::given(method("POST"))
                .and(path(p))
                .respond_with(SonosResponder {
                    actions: Arc::clone(&recorded),
                    transport_state: Arc::clone(&transport_state),
                    rel_time: Arc::clone(&rel_time),
                })
                .mount(&server)
                .await;
        }

        let sink = SonosSink::with_base_url(server.uri()).unwrap();
        let finished_seen = Arc::new(AtomicBool::new(false));
        let f_ref = Arc::clone(&finished_seen);
        sink.set_status_callback(Arc::new(move |snap| {
            if snap.state == PlayerState::Idle && snap.idle_reason == Some(IdleReason::Finished) {
                f_ref.store(true, Ordering::SeqCst);
            }
        }))
        .await;

        sink.load(
            "http://192.168.1.10:8080/track.flac",
            "audio/flac",
            &HashMap::new(),
            true,
            179.0,
            SinkMetadata {
                title: "Track One".into(),
                artist: "Artist".into(),
                album: "Album".into(),
                artwork_url: String::new(),
                duration: Some(180.0),
                live: false,
            },
        )
        .await
        .unwrap();

        // Simulate track reaching end and Sonos resetting RelTime to 0:00:00 with STOPPED.
        let polled = || {
            let calls = recorded.lock().unwrap();
            calls.iter().any(|(a, _)| a.contains("#GetPositionInfo"))
        };
        wait_until("a poll", polled).await;
        *transport_state.lock().unwrap() = "STOPPED".to_string();
        *rel_time.lock().unwrap() = "0:00:00".to_string();
        wait_until("the end", || finished_seen.load(Ordering::SeqCst)).await;

        // Verify autoplay = false stays Paused across polls (does not abort after 1s).
        sink.load(
            "http://192.168.1.10:8080/track2.mp3",
            "audio/mp3",
            &HashMap::new(),
            false,
            0.0,
            SinkMetadata {
                duration: Some(180.0),
                ..SinkMetadata::default()
            },
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(sink.status().state, PlayerState::Paused);

        sink.set_volume(0.4, false).await.unwrap();
        sink.stop().await.unwrap();

        assert!(recorded
            .lock()
            .unwrap()
            .iter()
            .any(|(_, body)| body.contains("audio/mpeg:DLNA.ORG_PN=MP3")));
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
        assert!(calls.iter().any(|a| a.contains("Stop")));
    }

    #[tokio::test]
    async fn a_track_that_never_starts_ends_with_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(SonosResponder {
                actions: Arc::default(),
                transport_state: Arc::new(Mutex::new("STOPPED".to_string())),
                rel_time: Arc::new(Mutex::new("0:00:00".to_string())),
            })
            .mount(&server)
            .await;
        let sink = SonosSink::with_base_url(server.uri()).unwrap();
        sink.load(
            "http://192.168.1.10:8080/track.flac",
            "audio/flac",
            &HashMap::new(),
            true,
            0.0,
            SinkMetadata::default(),
        )
        .await
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while sink.status().state != PlayerState::Idle && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(sink.status().idle_reason, Some(IdleReason::Error));
    }
}

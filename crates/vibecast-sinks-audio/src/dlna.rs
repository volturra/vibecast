//! Pure-Rust DLNA / UPnP Digital Media Renderer audio sink (parity with `dlna.py`).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use url::Url;
use vibecast_player_api::{PlayerCapabilitiesPayload, PlayerRegistration, SinkKindPayload};

use vibecast_audio_common::same_origin_url;

use crate::state::{
    default_initialize_volume, validate_sink_media_url, AudioBackend, PlaybackSnapshot, SinkError,
    SinkMetadata, StatusCallback,
};
use crate::upnp::{
    cancel_upnp_polling, current_upnp_snapshot, parse_protocol_info_mimes, read_upnp_volume,
    set_upnp_volume, soap_action, start_upnp_polling, upnp_load_common, upnp_pause_common,
    upnp_play_common, upnp_seek_common, upnp_stop_common, visit_elements_named, xml_first_text,
    UpnpState, UpnpTransportProfile, AV_TRANSPORT_URN, CONNECTION_MANAGER_URN,
    RENDERING_CONTROL_URN,
};

const MAX_DESC_XML_BYTES: usize = 256 * 1024;

const DLNA_PROFILE: UpnpTransportProfile = UpnpTransportProfile {
    seek_unit: "ABS_TIME",
    enforce_buffering_timeout: true,
};

#[derive(Debug, Clone)]
struct DlnaEndpoints {
    av_transport: String,
    rendering_control: Option<String>,
    connection_manager: Option<String>,
}

/// Pure-Rust UPnP DLNA MediaRenderer backend (`SetAVTransportURI`,
/// `RenderingControl`, `ConnectionManager::GetProtocolInfo`).
pub struct DlnaSink {
    description_url: String,
    allow_loopback: bool,
    http: reqwest::Client,
    cmd_lock: AsyncMutex<()>,
    endpoints: AsyncMutex<Option<DlnaEndpoints>>,
    /// MIME types the renderer listed at registration.
    listed: Mutex<BTreeSet<String>>,
    state: Arc<Mutex<UpnpState>>,
    poll_task: Mutex<Option<JoinHandle<()>>>,
}

impl DlnaSink {
    /// Create a DLNA sink pointing at a renderer's UPnP device description URL,
    /// validating against metadata/loopback/userinfo SSRF targets.
    pub fn new(description_url: impl Into<String>) -> Result<Self, String> {
        let raw = description_url.into();
        vibecast_sdk::validate_outbound_url(raw.trim(), false)
            .map_err(|reason| format!("invalid DLNA description URL: {reason}"))?;
        Self::with_policy(raw, false)
    }

    /// Construct with explicit loopback policy (intended for `wiremock` tests).
    pub fn with_allow_loopback(
        description_url: impl Into<String>,
        allow_loopback: bool,
    ) -> Result<Self, String> {
        let raw = description_url.into();
        vibecast_sdk::validate_outbound_url(raw.trim(), allow_loopback)
            .map_err(|reason| format!("invalid DLNA description URL: {reason}"))?;
        Self::with_policy(raw, allow_loopback)
    }

    fn with_policy(description_url: String, allow_loopback: bool) -> Result<Self, String> {
        let http = vibecast_sdk::build_hardened_http_client(
            None,
            allow_loopback,
            0,
            Duration::from_secs(5),
        )
        .map_err(|e| format!("failed building DLNA HTTP client: {e}"))?;
        Ok(Self {
            description_url: description_url.trim().to_string(),
            allow_loopback,
            http,
            cmd_lock: AsyncMutex::new(()),
            endpoints: AsyncMutex::new(None),
            listed: Mutex::default(),
            state: Arc::new(Mutex::new(UpnpState::default())),
            poll_task: Mutex::new(None),
        })
    }

    /// Build a [`PlayerRegistration`] payload from the renderer's `GetProtocolInfo`
    /// supported containers (falling back to conservative defaults if unreachable or
    /// if it lists no audio type we know).
    pub async fn registration(
        &self,
        player_id: impl Into<String>,
        name: impl Into<String>,
        model: Option<String>,
    ) -> PlayerRegistration {
        let mimes = self.probe_sink_mimes().await;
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
        if containers.is_empty() {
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
            vibecast_sdk::validate_outbound_url(&self.description_url, self.allow_loopback)
                .map_err(|reason| format!("invalid description URL: {reason}"))?;
        vibecast_sdk::validate_outbound_dns(&base_url, self.allow_loopback)
            .await
            .map_err(|reason| format!("blocked DLNA description host: {reason}"))?;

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
        let parsed = parse_dlna_endpoints(&xml, &base_url, self.allow_loopback)?;
        *guard = Some(parsed.clone());
        Ok(parsed)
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

fn parse_dlna_endpoints(
    xml: &str,
    base_url: &Url,
    allow_loopback: bool,
) -> Result<DlnaEndpoints, String> {
    let mut av_transport = None;
    let mut rendering_control = None;
    let mut connection_manager = None;

    let _ = visit_elements_named::<()>(xml, "service", |xot, node| {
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
            if let Some(validated) = validate_same_origin_control_url(base_url, &c, allow_loopback)
            {
                if st == AV_TRANSPORT_URN
                    || st.starts_with("urn:schemas-upnp-org:service:AVTransport:")
                {
                    av_transport = Some(validated);
                } else if st == RENDERING_CONTROL_URN
                    || st.starts_with("urn:schemas-upnp-org:service:RenderingControl:")
                {
                    rendering_control = Some(validated);
                } else if st == CONNECTION_MANAGER_URN
                    || st.starts_with("urn:schemas-upnp-org:service:ConnectionManager:")
                {
                    connection_manager = Some(validated);
                }
            } else {
                tracing::warn!(control_url = %c, "ignoring DLNA service controlURL outside renderer origin");
            }
        }
        None
    });

    let av_transport = av_transport
        .ok_or_else(|| "DLNA device description has no valid AVTransport service".to_string())?;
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

    async fn read_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        let ep = self.resolve_endpoints().await?;
        let Some(rc_url) = ep.rendering_control else {
            return Ok(Some(crate::state::FIXED_VOLUME));
        };
        Ok(Some(read_upnp_volume(&self.http, &rc_url).await?))
    }

    async fn initialize_volume(&self) -> Result<Option<(f64, bool)>, SinkError> {
        let ep = self.resolve_endpoints().await?;
        if ep.rendering_control.is_none() {
            return Ok(Some(crate::state::FIXED_VOLUME));
        }
        default_initialize_volume(self).await
    }

    async fn set_volume(&self, level: f64, muted: bool) -> Result<(), SinkError> {
        let ep = self.resolve_endpoints().await?;
        let Some(rc_url) = ep.rendering_control else {
            tracing::debug!("DLNA device has no RenderingControl service; ignoring volume command");
            return Ok(());
        };
        Ok(set_upnp_volume(&self.http, &rc_url, level, muted).await?)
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
        let _guard = self.cmd_lock.lock().await;
        cancel_upnp_polling(&self.poll_task).await;

        let ep = self.resolve_endpoints().await?;
        let content_type = listed_type(content_type, &self.listed.lock().unwrap());
        let mime = vibecast_sdk::base_mime(&content_type);
        let dlna_extra = if mime.eq_ignore_ascii_case("audio/mpeg") {
            "DLNA.ORG_PN=MP3;DLNA.ORG_OP=01;DLNA.ORG_CI=0;DLNA.ORG_FLAGS=01700000000000000000000000000000"
        } else {
            "DLNA.ORG_OP=01;DLNA.ORG_FLAGS=01700000000000000000000000000000"
        };
        upnp_load_common(
            &self.http,
            &ep.av_transport,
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
        .await?;
        start_upnp_polling(
            self.http.clone(),
            ep.av_transport,
            Arc::clone(&self.state),
            &self.poll_task,
            DLNA_PROFILE,
        );
        Ok(())
    }

    async fn play(&self) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        let ep = self.resolve_endpoints().await?;
        upnp_play_common(
            &self.http,
            &ep.av_transport,
            &self.state,
            &self.poll_task,
            DLNA_PROFILE,
        )
        .await?;
        Ok(())
    }

    async fn pause(&self) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        let ep = self.resolve_endpoints().await?;
        Ok(upnp_pause_common(&self.http, &ep.av_transport, &self.state).await?)
    }

    async fn seek(&self, position: f64) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        let ep = self.resolve_endpoints().await?;
        upnp_seek_common(
            &self.http,
            &ep.av_transport,
            DLNA_PROFILE.seek_unit,
            position,
            &self.state,
        )
        .await?;
        Ok(())
    }

    async fn stop(&self) -> Result<(), SinkError> {
        let _guard = self.cmd_lock.lock().await;
        let ep_res = self.resolve_endpoints().await;
        let av_ref = ep_res.as_ref().ok().map(|e| e.av_transport.as_str());
        let stop_res = upnp_stop_common(&self.http, av_ref, &self.state, &self.poll_task).await;
        ep_res?;
        Ok(stop_res?)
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
        assert!(parse_dlna_endpoints(bad_xml, &base, false).is_err());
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

        // An unreachable renderer is still offered raw AAC directly.
        let unreachable =
            DlnaSink::with_allow_loopback(format!("{}/missing.xml", server.uri()), true).unwrap();
        let reg = unreachable.registration("dlna-2", "Bedroom", None).await;
        assert!(reg.capabilities.containers.contains(&"aac".to_string()));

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
        // SetMute SOAP fault must NOT be swallowed!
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
        tokio::time::sleep(Duration::from_millis(1200)).await;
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
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(sink.status().state, vibecast_messages::PlayerState::Paused);
        sink.stop().await.unwrap();
    }
}

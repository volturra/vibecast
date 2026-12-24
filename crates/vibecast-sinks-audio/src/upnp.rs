//! Shared pure-Rust UPnP SOAP, DIDL-Lite, bounded XML traversal, and common
//! AVTransport / RenderingControl state machine for Sonos and DLNA DMR sinks.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::header::CONTENT_TYPE;
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use xot::{Node, Xot};

use crate::state::{
    clamp_non_negative, clamp_volume, PlaybackSnapshot, SinkMetadata, StatusCallback,
    WallclockPosition,
};

pub const AV_TRANSPORT_URN: &str = "urn:schemas-upnp-org:service:AVTransport:1";
pub const RENDERING_CONTROL_URN: &str = "urn:schemas-upnp-org:service:RenderingControl:1";
pub const CONNECTION_MANAGER_URN: &str = "urn:schemas-upnp-org:service:ConnectionManager:1";

const MAX_XML_BYTES: usize = 256 * 1024;
const MAX_XML_DEPTH: usize = 256;
const BUFFERING_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_POLL_FAILURES: u32 = 3;

/// Format seconds as `H:MM:SS` for UPnP `Seek(REL_TIME / ABS_TIME)`.
#[must_use]
pub fn format_upnp_timestamp(seconds: f64) -> String {
    let total = clamp_non_negative(seconds).floor() as u64;
    let h = total / 3600;
    let m = (total % 3600) / 60;
    let s = total % 60;
    format!("{h}:{m:02}:{s:02}")
}

/// Parse UPnP `H:MM:SS` (or `HH:MM:SS.fff`) strings into seconds.
#[must_use]
pub fn parse_upnp_timestamp(raw: &str) -> Option<f64> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let h: f64 = parts[0].parse().ok()?;
    let m: f64 = parts[1].parse().ok()?;
    let s: f64 = parts[2].parse().ok()?;
    if !h.is_finite() || !m.is_finite() || !s.is_finite() || h < 0.0 || m < 0.0 || s < 0.0 {
        return None;
    }
    let secs = h * 3600.0 + m * 60.0 + s;
    secs.is_finite().then_some(secs)
}

/// Classify whether a `STOPPED` / `NO_MEDIA_PRESENT` poll transition represents
/// natural end-of-track rather than premature cancellation.
fn is_natural_finish(duration: Option<f64>, pos: f64, seen_playing: bool) -> bool {
    let Some(d) = duration.filter(|d| d.is_finite() && *d > 0.0) else {
        return false;
    };
    if d > 2.0 {
        pos >= d - 2.0
    } else {
        seen_playing && pos >= d * 0.5
    }
}

/// Escape text/attribute values safely for SOAP and DIDL-Lite XML.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// Build DIDL-Lite track metadata matching `sonos.py::_track_didl` / DLNA DMR.
#[must_use]
pub fn build_didl_track(
    url: &str,
    mime_type: &str,
    metadata: &SinkMetadata,
    protocol_info_extra: &str,
) -> String {
    let mime = vibecast_sdk::base_mime(mime_type);
    let mime = if mime.is_empty() { "audio/mpeg" } else { mime };
    let title = if metadata.title.trim().is_empty() {
        "Cast audio"
    } else {
        metadata.title.trim()
    };
    let proto = format!("http-get:*:{mime}:{protocol_info_extra}");

    let mut didl = String::from(
        r#"<DIDL-Lite xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/" xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/"><item id="0" parentID="0" restricted="1">"#,
    );
    didl.push_str(&format!("<dc:title>{}</dc:title>", xml_escape(title)));
    if !metadata.artist.trim().is_empty() {
        didl.push_str(&format!(
            "<dc:creator>{}</dc:creator><upnp:artist>{}</upnp:artist>",
            xml_escape(metadata.artist.trim()),
            xml_escape(metadata.artist.trim())
        ));
    }
    if !metadata.album.trim().is_empty() {
        didl.push_str(&format!(
            "<upnp:album>{}</upnp:album>",
            xml_escape(metadata.album.trim())
        ));
    }
    if !metadata.artwork_url.trim().is_empty() {
        didl.push_str(&format!(
            "<upnp:albumArtURI>{}</upnp:albumArtURI>",
            xml_escape(metadata.artwork_url.trim())
        ));
    }
    didl.push_str("<upnp:class>object.item.audioItem.musicTrack</upnp:class>");
    didl.push_str("<res");
    didl.push_str(&format!(" protocolInfo=\"{}\"", xml_escape(&proto)));
    if let Some(dur) = metadata.duration.filter(|d| d.is_finite() && *d > 0.0) {
        didl.push_str(&format!(" duration=\"{}\"", format_upnp_timestamp(dur)));
    }
    didl.push_str(&format!(">{}</res></item></DIDL-Lite>", xml_escape(url)));
    didl
}

/// Issue one UPnP SOAP action and return its bounded XML body (`<= 256 KiB`).
pub async fn soap_action(
    http: &reqwest::Client,
    control_url: &str,
    service_urn: &str,
    action: &str,
    args: &[(&str, &str)],
) -> Result<String, String> {
    let mut inner = String::new();
    for (k, v) in args {
        inner.push('<');
        inner.push_str(k);
        inner.push('>');
        inner.push_str(&xml_escape(v));
        inner.push_str("</");
        inner.push_str(k);
        inner.push('>');
    }
    let body = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{service_urn}">{inner}</u:{action}></s:Body></s:Envelope>"#,
    );
    let soap_header = format!("\"{service_urn}#{action}\"");
    let resp = http
        .post(control_url)
        .header(CONTENT_TYPE, "text/xml; charset=\"utf-8\"")
        .header("SOAPAction", soap_header)
        .body(body)
        .send()
        .await
        .map_err(|err| format!("UPnP {action} request failed: {err}"))?;
    let status = resp.status();
    let bytes = vibecast_sdk::read_body_bounded(resp, MAX_XML_BYTES).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !status.is_success() {
        return Err(format!(
            "UPnP {action} returned HTTP {}: {}",
            status.as_u16(),
            text.chars().take(240).collect::<String>()
        ));
    }
    Ok(text)
}

/// Walk elements with matching `local_name` inside an XML document bounded by `MAX_XML_DEPTH`.
pub fn visit_elements_named<T>(
    xml: &str,
    target_local_name: &str,
    mut visitor: impl FnMut(&Xot, Node) -> Option<T>,
) -> Option<T> {
    let mut xot = Xot::new();
    let root = xot.parse(xml).ok()?;
    let doc_el = xot.document_element(root).ok()?;
    let mut stack = vec![(doc_el, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_XML_DEPTH {
            return None;
        }
        if let Some(el) = xot.element(node) {
            if xot.local_name_str(el.name()) == target_local_name {
                if let Some(found) = visitor(&xot, node) {
                    return Some(found);
                }
            }
        }
        let children: Vec<Node> = xot.children(node).collect();
        for child in children.into_iter().rev() {
            if xot.element(child).is_some() {
                stack.push((child, depth + 1));
            }
        }
    }
    None
}

/// Extract text from direct child element matching `local_name`.
#[must_use]
pub fn direct_child_text(xot: &Xot, parent: Node, local_name: &str) -> Option<String> {
    for child in xot.children(parent) {
        if let Some(el) = xot.element(child) {
            if xot.local_name_str(el.name()) == local_name {
                return Some(xot.text_content_str(child).unwrap_or("").to_string());
            }
        }
    }
    None
}

/// Parse the text of the first XML element matching `local_name` using `xot`.
#[must_use]
pub fn xml_first_text(xml: &str, local_name: &str) -> Option<String> {
    visit_elements_named(xml, local_name, |xot, node| {
        Some(xot.text_content_str(node).unwrap_or("").to_string())
    })
}

/// Extract supported container tokens / MIME types from a `GetProtocolInfo` `Sink`
/// CSV string (e.g. `http-get:*:audio/flac:*,http-get:*:audio/mpeg:*`).
#[must_use]
pub fn parse_protocol_info_mimes(sink_csv: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in sink_csv.split(',') {
        let mut parts = entry.trim().splitn(4, ':');
        let _proto = parts.next();
        let _net = parts.next();
        let Some(fmt) = parts.next() else {
            continue;
        };
        if parts.next().is_none() {
            continue;
        }
        let mime = vibecast_sdk::base_mime(fmt).to_ascii_lowercase();
        if !mime.is_empty() {
            out.insert(mime);
        }
    }
    out
}

/// Shared runtime state for Sonos and DLNA UPnP AVTransport + RenderingControl sinks.
#[derive(Default)]
pub struct UpnpState {
    pub playback: PlaybackSnapshot,
    pub pos: WallclockPosition,
    pub metadata: SinkMetadata,
    pub active: bool,
    pub seen_playing: bool,
    pub awaiting_play: bool,
    pub pending_seek: Option<f64>,
    pub load_started: Option<Instant>,
    pub callback: Option<StatusCallback>,
}

/// Configuration knobs differentiating Sonos and generic DLNA UPnP quirks.
#[derive(Debug, Clone, Copy)]
pub struct UpnpTransportProfile {
    pub seek_unit: &'static str,
    pub enforce_buffering_timeout: bool,
}

pub fn emit_upnp_status(state: &Arc<Mutex<UpnpState>>, snap: PlaybackSnapshot) {
    let cb = state.lock().unwrap().callback.clone();
    if let Some(cb) = cb {
        cb(snap);
    }
}

pub fn current_upnp_snapshot(state: &Arc<Mutex<UpnpState>>) -> PlaybackSnapshot {
    let st = state.lock().unwrap();
    let mut s = st.playback.clone();
    s.current_time = st.pos.current();
    s
}

pub async fn cancel_upnp_polling(poll_task: &Mutex<Option<JoinHandle<()>>>) {
    let handle = poll_task.lock().unwrap().take();
    if let Some(h) = handle {
        h.abort();
        let _ = h.await;
    }
}

pub fn start_upnp_polling(
    http: reqwest::Client,
    av_url: String,
    state: Arc<Mutex<UpnpState>>,
    poll_task: &Mutex<Option<JoinHandle<()>>>,
    profile: UpnpTransportProfile,
) {
    let mut guard = poll_task.lock().unwrap();
    if guard.as_ref().is_some_and(|h| !h.is_finished()) {
        return;
    }
    *guard = Some(tokio::spawn(async move {
        let mut failures = 0u32;
        let mut last_tr_state = String::new();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if !state.lock().unwrap().active {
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
                    let tr_state =
                        xml_first_text(&tr_xml, "CurrentTransportState").unwrap_or_default();
                    if tr_state != last_tr_state {
                        tracing::debug!(
                            from = %last_tr_state,
                            to = %tr_state,
                            "UPnP transport state changed"
                        );
                        last_tr_state.clone_from(&tr_state);
                    }
                    let rel_time =
                        xml_first_text(&pos_xml, "RelTime").and_then(|s| parse_upnp_timestamp(&s));
                    let track_dur = xml_first_text(&pos_xml, "TrackDuration")
                        .and_then(|s| parse_upnp_timestamp(&s));

                    let maybe_emit = {
                        let mut st = state.lock().unwrap();
                        if let Some(pos) = rel_time {
                            if matches!(tr_state.as_str(), "PLAYING" | "PAUSED_PLAYBACK") {
                                st.pos.reset(pos, tr_state == "PLAYING");
                                st.playback.current_time = pos;
                            }
                        }
                        if let Some(d) = track_dur.filter(|&d| d.is_finite() && d > 0.0) {
                            st.playback.duration = Some(d);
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
                                if profile.enforce_buffering_timeout
                                    && !st.seen_playing
                                    && elapsed >= BUFFERING_TIMEOUT
                                {
                                    st.active = false;
                                    st.pos.set_playing(false);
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
                                } else if profile.enforce_buffering_timeout
                                    && !st.seen_playing
                                    && st.playback.state == PlayerState::Buffering
                                {
                                    if elapsed >= BUFFERING_TIMEOUT {
                                        st.active = false;
                                        st.pos.set_playing(false);
                                        st.playback.state = PlayerState::Idle;
                                        st.playback.idle_reason = Some(IdleReason::Error);
                                        Some((st.playback.clone(), st.callback.clone()))
                                    } else {
                                        None
                                    }
                                } else {
                                    let dur = st.playback.duration.or(st.metadata.duration);
                                    let pos = st.pos.current();
                                    let finished = is_natural_finish(dur, pos, st.seen_playing);
                                    st.active = false;
                                    st.pos.reset(pos, false);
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
                    if !state.lock().unwrap().active {
                        break;
                    }
                }
                (Err(err), _) | (_, Err(err)) => {
                    failures += 1;
                    tracing::debug!(
                        %err,
                        failures,
                        max = MAX_POLL_FAILURES,
                        "UPnP status poll failed"
                    );
                    if failures >= MAX_POLL_FAILURES {
                        tracing::warn!(
                            %err,
                            failures,
                            "UPnP output unreachable; ending playback with an error"
                        );
                        let maybe_emit = {
                            let mut st = state.lock().unwrap();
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

pub async fn read_upnp_volume(http: &reqwest::Client, rc_url: &str) -> Result<(f64, bool), String> {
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
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| "UPnP GetVolume missing or invalid CurrentVolume".to_string())?;
    let raw_mute = xml_first_text(&mute_xml, "CurrentMute")
        .ok_or_else(|| "UPnP GetMute missing CurrentMute".to_string())?;
    let muted = matches!(
        raw_mute.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    );
    Ok(((raw_vol / 100.0).clamp(0.0, 1.0), muted))
}

pub async fn set_upnp_volume(
    http: &reqwest::Client,
    rc_url: &str,
    level: f64,
    muted: bool,
) -> Result<(), String> {
    let clamped = clamp_volume(level);
    let vol_int = (clamped * 100.0).round() as u32;
    soap_action(
        http,
        rc_url,
        RENDERING_CONTROL_URN,
        "SetVolume",
        &[
            ("InstanceID", "0"),
            ("Channel", "Master"),
            ("DesiredVolume", &vol_int.to_string()),
        ],
    )
    .await?;
    soap_action(
        http,
        rc_url,
        RENDERING_CONTROL_URN,
        "SetMute",
        &[
            ("InstanceID", "0"),
            ("Channel", "Master"),
            ("DesiredMute", if muted { "1" } else { "0" }),
        ],
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn upnp_load_common(
    http: &reqwest::Client,
    av_url: &str,
    url: &str,
    content_type: &str,
    autoplay: bool,
    start_time: f64,
    mut metadata: SinkMetadata,
    protocol_info_extra: &str,
    profile: UpnpTransportProfile,
    allow_loopback: bool,
    state: &Arc<Mutex<UpnpState>>,
) -> Result<(), String> {
    if !metadata.artwork_url.is_empty()
        && crate::state::validate_sink_media_url(&metadata.artwork_url, allow_loopback).is_err()
    {
        metadata.artwork_url.clear();
    }
    let didl = build_didl_track(url, content_type, &metadata, protocol_info_extra);
    soap_action(
        http,
        av_url,
        AV_TRANSPORT_URN,
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", url),
            ("CurrentURIMetaData", &didl),
        ],
    )
    .await?;

    let clamped_start = clamp_non_negative(start_time);
    if autoplay {
        soap_action(
            http,
            av_url,
            AV_TRANSPORT_URN,
            "Play",
            &[("InstanceID", "0"), ("Speed", "1")],
        )
        .await?;
        if clamped_start > 0.0 {
            let ts = format_upnp_timestamp(clamped_start);
            let _ = soap_action(
                http,
                av_url,
                AV_TRANSPORT_URN,
                "Seek",
                &[
                    ("InstanceID", "0"),
                    ("Unit", profile.seek_unit),
                    ("Target", &ts),
                ],
            )
            .await;
        }
    }

    let initial_state = if !autoplay {
        PlayerState::Paused
    } else if profile.enforce_buffering_timeout {
        PlayerState::Buffering
    } else {
        PlayerState::Playing
    };

    {
        let mut st = state.lock().unwrap();
        st.metadata = metadata.clone();
        st.active = true;
        st.seen_playing = false;
        st.awaiting_play = !autoplay;
        st.pending_seek = if !autoplay && clamped_start > 0.0 {
            Some(clamped_start)
        } else {
            None
        };
        st.load_started = Some(Instant::now());
        st.pos.reset(
            clamped_start,
            autoplay && !profile.enforce_buffering_timeout,
        );
        st.playback = PlaybackSnapshot {
            state: initial_state,
            current_time: clamped_start,
            duration: metadata.duration,
            idle_reason: None,
        };
    }
    emit_upnp_status(state, current_upnp_snapshot(state));
    Ok(())
}

pub async fn upnp_play_common(
    http: &reqwest::Client,
    av_url: &str,
    state: &Arc<Mutex<UpnpState>>,
    poll_task: &Mutex<Option<JoinHandle<()>>>,
    profile: UpnpTransportProfile,
) -> Result<(), String> {
    {
        let st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
    }
    soap_action(
        http,
        av_url,
        AV_TRANSPORT_URN,
        "Play",
        &[("InstanceID", "0"), ("Speed", "1")],
    )
    .await?;
    let deferred_seek = {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        st.awaiting_play = false;
        st.seen_playing = false;
        st.load_started = Some(Instant::now());
        st.pending_seek.take()
    };
    if let Some(pos) = deferred_seek {
        let ts = format_upnp_timestamp(pos);
        let _ = soap_action(
            http,
            av_url,
            AV_TRANSPORT_URN,
            "Seek",
            &[
                ("InstanceID", "0"),
                ("Unit", profile.seek_unit),
                ("Target", &ts),
            ],
        )
        .await;
    }
    {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        let next_state = if profile.enforce_buffering_timeout {
            st.pos.set_playing(false);
            PlayerState::Buffering
        } else {
            st.pos.set_playing(true);
            PlayerState::Playing
        };
        st.playback.state = next_state;
        st.playback.idle_reason = None;
    }
    start_upnp_polling(
        http.clone(),
        av_url.to_string(),
        Arc::clone(state),
        poll_task,
        profile,
    );
    emit_upnp_status(state, current_upnp_snapshot(state));
    Ok(())
}

pub async fn upnp_pause_common(
    http: &reqwest::Client,
    av_url: &str,
    state: &Arc<Mutex<UpnpState>>,
) -> Result<(), String> {
    {
        let st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
    }
    soap_action(
        http,
        av_url,
        AV_TRANSPORT_URN,
        "Pause",
        &[("InstanceID", "0")],
    )
    .await?;
    {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        if st.seen_playing {
            st.awaiting_play = false;
        }
        st.pos.set_playing(false);
        st.playback.state = PlayerState::Paused;
    }
    emit_upnp_status(state, current_upnp_snapshot(state));
    Ok(())
}

pub async fn upnp_seek_common(
    http: &reqwest::Client,
    av_url: &str,
    seek_unit: &str,
    position: f64,
    state: &Arc<Mutex<UpnpState>>,
) -> Result<(), String> {
    let clamped = clamp_non_negative(position);
    let awaiting = {
        let st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        st.awaiting_play
    };
    if awaiting {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        st.pending_seek = Some(clamped);
        st.pos.reset(clamped, false);
        st.playback.current_time = clamped;
        emit_upnp_status(state, current_upnp_snapshot(state));
        return Ok(());
    }
    let ts = format_upnp_timestamp(clamped);
    soap_action(
        http,
        av_url,
        AV_TRANSPORT_URN,
        "Seek",
        &[("InstanceID", "0"), ("Unit", seek_unit), ("Target", &ts)],
    )
    .await?;
    {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        let playing = st.playback.state == PlayerState::Playing;
        st.pos.reset(clamped, playing);
        st.playback.current_time = clamped;
    }
    emit_upnp_status(state, current_upnp_snapshot(state));
    Ok(())
}

pub async fn upnp_stop_common(
    http: &reqwest::Client,
    av_url: Option<&str>,
    state: &Arc<Mutex<UpnpState>>,
    poll_task: &Mutex<Option<JoinHandle<()>>>,
) -> Result<(), String> {
    cancel_upnp_polling(poll_task).await;
    let res = match av_url {
        Some(url) => soap_action(http, url, AV_TRANSPORT_URN, "Stop", &[("InstanceID", "0")]).await,
        None => Ok(String::new()),
    };
    {
        let mut st = state.lock().unwrap();
        st.active = false;
        st.awaiting_play = false;
        st.pending_seek = None;
        st.pos.reset(0.0, false);
        st.playback.state = PlayerState::Idle;
        st.playback.current_time = 0.0;
        st.playback.idle_reason = Some(IdleReason::Cancelled);
    }
    emit_upnp_status(state, current_upnp_snapshot(state));
    res.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_roundtrips_and_xml_escapes_safely() {
        assert_eq!(format_upnp_timestamp(3725.9), "1:02:05");
        assert_eq!(parse_upnp_timestamp("1:02:05"), Some(3725.0));
        assert_eq!(parse_upnp_timestamp("bad"), None);

        let didl = build_didl_track(
            "http://192.168.1.2:8080/a.mp3?x=1&y=2",
            "audio/mpeg",
            &SinkMetadata {
                title: "Rock & <Roll>".into(),
                artist: "Artist \"One\"".into(),
                album: "Album".into(),
                artwork_url: "".into(),
                duration: Some(120.0),
                live: false,
            },
            "*",
        );
        assert!(didl.contains("Rock &amp; &lt;Roll&gt;"));
        assert!(didl.contains("http://192.168.1.2:8080/a.mp3?x=1&amp;y=2"));
    }

    #[test]
    fn parses_protocol_info_and_soap_fields() {
        let mimes = parse_protocol_info_mimes(
            "http-get:*:audio/flac:DLNA.ORG_OP=01,http-get:*:audio/mpeg;rate=44100:*",
        );
        assert!(mimes.contains("audio/flac"));
        assert!(mimes.contains("audio/mpeg"));

        let soap = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetTransportInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><CurrentTransportState>PLAYING</CurrentTransportState></u:GetTransportInfoResponse></s:Body></s:Envelope>"#;
        assert_eq!(
            xml_first_text(soap, "CurrentTransportState").as_deref(),
            Some("PLAYING")
        );
    }

    #[test]
    fn parse_upnp_timestamp_rejects_negative_and_non_finite_fields() {
        assert_eq!(parse_upnp_timestamp("-1:90:00"), None);
        assert_eq!(parse_upnp_timestamp("1:-5:00"), None);
        assert_eq!(parse_upnp_timestamp("0:00:-1"), None);
        assert_eq!(parse_upnp_timestamp("0:00:NaN"), None);
        assert_eq!(parse_upnp_timestamp("inf:00:00"), None);
        assert_eq!(parse_upnp_timestamp("0:01:23.5"), Some(83.5));
    }

    #[test]
    fn is_natural_finish_handles_short_and_normal_durations() {
        // Normal tracks (>2s): within 2s tail window.
        assert!(is_natural_finish(Some(10.0), 8.0, false));
        assert!(!is_natural_finish(Some(10.0), 7.5, true));
        // Short tracks (<=2s): finished when seen_playing and past 50%.
        assert!(is_natural_finish(Some(1.5), 0.9, true));
        assert!(!is_natural_finish(Some(1.5), 0.9, false));
        assert!(!is_natural_finish(Some(1.5), 0.4, true));
        // Zero/missing/non-finite durations are never finished.
        assert!(!is_natural_finish(Some(0.0), 0.0, true));
        assert!(!is_natural_finish(None, 5.0, true));
        assert!(!is_natural_finish(Some(f64::NAN), 5.0, true));
    }

    #[tokio::test]
    async fn read_upnp_volume_rejects_nan_and_negative_values() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for body in [
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetVolumeResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1"><CurrentVolume>NaN</CurrentVolume></u:GetVolumeResponse></s:Body></s:Envelope>"#,
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetMuteResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1"><CurrentMute>0</CurrentMute></u:GetMuteResponse></s:Body></s:Envelope>"#,
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetVolumeResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1"><CurrentVolume>-5</CurrentVolume></u:GetVolumeResponse></s:Body></s:Envelope>"#,
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetMuteResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1"><CurrentMute>0</CurrentMute></u:GetMuteResponse></s:Body></s:Envelope>"#,
            ] {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let client = reqwest::Client::new();
        let rc_url = format!("http://127.0.0.1:{}/rc", addr.port());
        assert!(read_upnp_volume(&client, &rc_url).await.is_err());
        assert!(read_upnp_volume(&client, &rc_url).await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn upnp_load_common_strips_unsafe_artwork_urls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_srv = Arc::clone(&captured);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    captured_srv
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 5\r\nConnection: close\r\n\r\n<ok/>";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let client = reqwest::Client::new();
        let av_url = format!("http://127.0.0.1:{}/av", addr.port());
        let state = Arc::new(Mutex::new(UpnpState::default()));
        for bad_art in [
            "file:///etc/passwd",
            "http://169.254.169.254/latest/meta-data/",
        ] {
            upnp_load_common(
                &client,
                &av_url,
                "http://192.168.1.10:8080/track.mp3",
                "audio/mpeg",
                false,
                0.0,
                SinkMetadata {
                    title: "Test".into(),
                    artwork_url: bad_art.into(),
                    ..SinkMetadata::default()
                },
                "*",
                UpnpTransportProfile {
                    seek_unit: "REL_TIME",
                    enforce_buffering_timeout: false,
                },
                false,
                &state,
            )
            .await
            .unwrap();
        }
        let bodies = captured.lock().unwrap();
        assert!(
            bodies.iter().all(|b| !b.contains("albumArtURI")),
            "{bodies:?}"
        );
        server.abort();
    }
}

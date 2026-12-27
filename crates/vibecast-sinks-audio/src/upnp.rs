//! Shared UPnP SOAP, DIDL-Lite, bounded XML traversal, and common
//! AVTransport / RenderingControl state machine for Sonos and DLNA DMR sinks.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::header::CONTENT_TYPE;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use vibecast_messages::{IdleReason, PlayerState};
use vibecast_player_api::manifest::xml_within_limits;
use xot::{Node, Xot};

use crate::state::{
    clamp_non_negative, clamp_volume, escape_markup_attr, PlaybackSnapshot, SinkError,
    SinkMetadata, StatusCallback, WallclockPosition, VOLUME_READ_TIMEOUT, VOLUME_WRITE_TIMEOUT,
};

pub const AV_TRANSPORT_URN: &str = "urn:schemas-upnp-org:service:AVTransport:1";
pub const RENDERING_CONTROL_URN: &str = "urn:schemas-upnp-org:service:RenderingControl:1";
pub const CONNECTION_MANAGER_URN: &str = "urn:schemas-upnp-org:service:ConnectionManager:1";

/// The most XML that is read from a device.
pub(crate) const MAX_XML_BYTES: usize = 256 * 1024;
const BUFFERING_TIMEOUT: Duration = Duration::from_secs(15);
/// How long after Play a renderer may still report the state from before: a pause, or
/// `STOPPED` unless its profile enforces the longer [`BUFFERING_TIMEOUT`].
const PLAY_GRACE: Duration = Duration::from_secs(3);
const MAX_POLL_FAILURES: u32 = 3;
/// Most times Stop is sent to a renderer that was given up on, and the pause
/// between two tries.
const GIVE_UP_STOPS: u32 = 10;
const GIVE_UP_STOP_DELAY: Duration = Duration::from_secs(2);

/// Why a SOAP action failed.
#[derive(Debug, thiserror::Error)]
pub enum SoapError {
    /// The device answered and refused the action.
    #[error("UPnP {action} refused with HTTP {status}, UPnP error {code:?}")]
    Refused {
        action: String,
        status: u16,
        code: Option<u32>,
    },
    /// No usable answer arrived.
    #[error("UPnP {action} failed: {reason}")]
    NoAnswer {
        action: String,
        reason: String,
        timed_out: bool,
    },
}

impl From<SoapError> for SinkError {
    fn from(err: SoapError) -> Self {
        Self::Failed(err.to_string())
    }
}

pub(crate) const MEDIA_RENDERER_PREFIX: &str = "urn:schemas-upnp-org:device:MediaRenderer:";

macro_rules! dlna_flags {
    () => {
        "DLNA.ORG_FLAGS=01700000000000000000000000000000"
    };
}
/// The fourth `protocolInfo` field for MP3, with its DLNA profile.
pub(crate) const MP3_PROTOCOL_INFO: &str = concat!(
    "DLNA.ORG_PN=MP3;DLNA.ORG_OP=01;DLNA.ORG_CI=0;",
    dlna_flags!()
);
/// The same field for other formats.
pub(crate) const OTHER_PROTOCOL_INFO: &str = concat!("DLNA.ORG_OP=01;", dlna_flags!());

/// Fetch a UPnP description, of at most [`MAX_XML_BYTES`].
pub(crate) async fn fetch_description(
    http: &reqwest::Client,
    url: &str,
) -> Result<String, SinkError> {
    let resp = http
        .get(url)
        .send()
        .await
        .map_err(|e| format!("failed fetching a UPnP description: {}", e.without_url()))?;
    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        return Err(format!("UPnP description fetch returned HTTP {status}").into());
    }
    let bytes = vibecast_sdk::read_body_bounded(resp, MAX_XML_BYTES).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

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
/// natural end-of-track rather than premature cancellation. Without a duration the
/// two look alike, and it counts as a stop at the renderer.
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

/// Escape a text or attribute value for SOAP and DIDL-Lite XML. Drops U+FFFE, U+FFFF and
/// all control characters but tab, LF and CR.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    escape_markup_attr(input)
}

/// Build DIDL-Lite track metadata for `SetAVTransportURI`.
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
) -> Result<String, SoapError> {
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
    let no_answer = |reason: String, timed_out: bool| SoapError::NoAnswer {
        action: action.to_string(),
        reason,
        timed_out,
    };
    let resp = http
        .post(control_url)
        .header(CONTENT_TYPE, "text/xml; charset=\"utf-8\"")
        .header("SOAPAction", soap_header)
        .body(body)
        .send()
        .await
        .map_err(|err| no_answer(err.to_string(), err.is_timeout()))?;
    let status = resp.status();
    let bytes = vibecast_sdk::try_read_body_bounded(resp, MAX_XML_BYTES)
        .await
        .map_err(|err| {
            let timed_out = matches!(&err, vibecast_sdk::BodyError::Read(e) if e.is_timeout());
            no_answer(err.to_string(), timed_out)
        })?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !status.is_success() {
        return Err(SoapError::Refused {
            action: action.to_string(),
            status: status.as_u16(),
            code: xml_first_text(&text, "errorCode").and_then(|code| code.trim().parse().ok()),
        });
    }
    Ok(text)
}

/// Call `visitor` on each element named `target_local_name`, in document order, until it
/// returns a value. Skips documents outside the limits of [`xml_within_limits`].
pub fn visit_elements_named<T>(
    xml: &str,
    target_local_name: &str,
    mut visitor: impl FnMut(&Xot, Node) -> Option<T>,
) -> Option<T> {
    if !xml_within_limits(xml) {
        return None;
    }
    let mut xot = Xot::new();
    let root = xot.parse(xml).ok()?;
    let doc_el = xot.document_element(root).ok()?;
    let mut stack = vec![doc_el];
    while let Some(node) = stack.pop() {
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
                stack.push(child);
            }
        }
    }
    None
}

/// The text of the first direct child element named `local_name`.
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

/// Extract the lowercase MIME types from a `GetProtocolInfo` `Sink` CSV string
/// (e.g. `http-get:*:audio/flac:*,http-get:*:audio/mpeg:*`).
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
    /// A live stream has no length, even if the renderer names one.
    pub live: bool,
    pub active: bool,
    /// The transport may still hold media that this sink set.
    pub loaded: bool,
    /// The renderer has played, or paused, since the last Play.
    pub seen_playing: bool,
    /// The same since the track was loaded.
    pub has_started: bool,
    pub awaiting_play: bool,
    /// The URL of the track, and whether the renderer has named exactly it as what
    /// it plays. Only then does another URL mean that another controller took over.
    pub uri: String,
    pub uri_confirmed: bool,
    /// A seek to send once the renderer plays: made before Play, or refused
    /// while it was starting.
    pub pending_seek: Option<f64>,
    /// Pause once the renderer plays: it refused to while it was starting.
    pub pending_pause: bool,
    /// Play once the renderer has loaded the track or ended a seek: it refused to before.
    pub pending_play: bool,
    /// Transport commands being sent now, and how many have ended.
    commands_in_flight: u32,
    commands_ended: u64,
    pub load_started: Option<Instant>,
    pub callback: Option<StatusCallback>,
}

/// Transport settings that differ between Sonos and DLNA renderers.
#[derive(Debug, Clone, Copy)]
pub struct UpnpTransportProfile {
    /// `Seek` units to try in order until the renderer accepts one.
    pub seek_units: &'static [&'static str],
    pub enforce_buffering_timeout: bool,
}

/// Marks a transport command as being sent, until dropped. The poll ignores
/// what it read before the command ended: that may be the older state.
struct CommandInFlight(Arc<Mutex<UpnpState>>);

impl CommandInFlight {
    fn start(state: &Arc<Mutex<UpnpState>>) -> Self {
        state.lock().unwrap().commands_in_flight += 1;
        Self(Arc::clone(state))
    }
}

impl Drop for CommandInFlight {
    fn drop(&mut self) {
        let mut st = self.0.lock().unwrap();
        st.commands_in_flight -= 1;
        st.commands_ended += 1;
    }
}

/// Send `Seek` with the first unit that the renderer accepts.
async fn send_seek(
    http: &reqwest::Client,
    av_url: &str,
    units: &[&str],
    position: f64,
) -> Result<(), SoapError> {
    let target = format_upnp_timestamp(position);
    let mut refused = None;
    for unit in units {
        let args = [("InstanceID", "0"), ("Unit", *unit), ("Target", &*target)];
        match soap_action(http, av_url, AV_TRANSPORT_URN, "Seek", &args).await {
            Ok(_) => return Ok(()),
            Err(err @ SoapError::Refused { .. }) => refused = Some(err),
            Err(err) => return Err(err),
        }
    }
    refused.map_or(Ok(()), Err)
}

/// Send Play. Returns whether the renderer took it or plays already; if not, it is
/// still loading the track or seeking, and Play is due once it has ended that.
async fn send_play(http: &reqwest::Client, av_url: &str) -> Result<bool, SoapError> {
    let args = [("InstanceID", "0"), ("Speed", "1")];
    let Err(err) = soap_action(http, av_url, AV_TRANSPORT_URN, "Play", &args).await else {
        return Ok(true);
    };
    if matches!(err, SoapError::Refused { .. }) {
        match transport_state(http, av_url).await.as_deref() {
            Ok("PLAYING") => return Ok(true),
            Ok("TRANSITIONING") => return Ok(false),
            _ => {}
        }
    }
    Err(err)
}

/// Seek right after Play. Returns the position to try again once the renderer
/// plays: many refuse a seek while they are still starting.
async fn seek_after_play(
    http: &reqwest::Client,
    av_url: &str,
    units: &[&str],
    position: f64,
) -> Option<f64> {
    let err = send_seek(http, av_url, units, position).await.err()?;
    tracing::debug!(%err, "start position not taken yet; trying again once playing");
    Some(position)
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

/// What the poll does after one answer.
enum PollStep {
    Continue,
    /// Send the pending Play, else the pending seek, else the pending pause: the renderer
    /// takes it now.
    SendPending,
    /// The track ended or never started, or another controller stopped it or took over.
    Ended,
    /// The renderer did not start in time.
    GiveUp,
}

struct PollAnswer {
    state: String,
    track_uri: Option<String>,
    position: Option<f64>,
    duration: Option<f64>,
}

async fn poll_transport(http: &reqwest::Client, av_url: &str) -> Result<PollAnswer, SoapError> {
    let state = transport_state(http, av_url).await?;
    let args = [("InstanceID", "0")];
    let position = match soap_action(http, av_url, AV_TRANSPORT_URN, "GetPositionInfo", &args).await
    {
        // The state alone still tells whether the track goes on.
        Err(SoapError::Refused { .. }) => String::new(),
        answer => answer?,
    };
    let fields = ["TrackURI", "RelTime", "TrackDuration"];
    let [track_uri, position, duration] =
        visit_elements_named(&position, "GetPositionInfoResponse", |xot, node| {
            Some(fields.map(|name| direct_child_text(xot, node, name)))
        })
        .unwrap_or_default();
    let time = |text: Option<String>| text.and_then(|s| parse_upnp_timestamp(&s));
    Ok(PollAnswer {
        state,
        track_uri,
        position: time(position),
        duration: time(duration).filter(|&d| d > 0.0),
    })
}

async fn transport_state(http: &reqwest::Client, av_url: &str) -> Result<String, SoapError> {
    let action = "GetTransportInfo";
    let args = [("InstanceID", "0")];
    let answer = soap_action(http, av_url, AV_TRANSPORT_URN, action, &args).await?;
    xml_first_text(&answer, "CurrentTransportState")
        // The state names of the standard have at most 16 characters.
        .map(|state| state.trim().chars().take(32).collect())
        .ok_or_else(|| SoapError::NoAnswer {
            action: action.to_string(),
            reason: "no CurrentTransportState in the answer".to_string(),
            timed_out: false,
        })
}

/// Whether another controller has given the renderer other media. The URL of the
/// current track is not enough: it may name where our URL redirects to.
async fn taken_over(http: &reqwest::Client, av_url: &str, state: &Arc<Mutex<UpnpState>>) -> bool {
    let (uri, confirmed) = {
        let st = state.lock().unwrap();
        (st.uri.clone(), st.uri_confirmed)
    };
    if !confirmed {
        return false;
    }
    let args = [("InstanceID", "0")];
    soap_action(http, av_url, AV_TRANSPORT_URN, "GetMediaInfo", &args)
        .await
        .ok()
        .and_then(|answer| xml_first_text(&answer, "CurrentURI"))
        .is_some_and(|current| is_other_uri(&current, &uri))
}

/// Whether the renderer plays another URL than ours, after it has named ours.
fn names_other_uri(st: &mut UpnpState, answer: &PollAnswer) -> bool {
    let Some(uri) = answer.track_uri.as_deref() else {
        return false;
    };
    st.uri_confirmed |= uri.trim() == st.uri;
    st.uri_confirmed && is_other_uri(uri, &st.uri)
}

fn is_other_uri(reported: &str, ours: &str) -> bool {
    let reported = reported.trim();
    !matches!(reported, "" | "NOT_IMPLEMENTED") && reported != ours
}

/// Send Stop. A renderer that refuses it because it is already stopped is fine.
async fn send_stop(http: &reqwest::Client, av_url: &str) -> Result<(), SoapError> {
    let args = [("InstanceID", "0")];
    let Err(err) = soap_action(http, av_url, AV_TRANSPORT_URN, "Stop", &args).await else {
        return Ok(());
    };
    if matches!(err, SoapError::Refused { .. }) {
        let state = transport_state(http, av_url).await;
        if state.is_ok_and(|s| matches!(s.as_str(), "STOPPED" | "NO_MEDIA_PRESENT")) {
            return Ok(());
        }
    }
    Err(err)
}

/// Apply one poll answer. Returns the next step and whether to report the state.
fn apply_poll(
    st: &mut UpnpState,
    answer: &PollAnswer,
    profile: UpnpTransportProfile,
) -> (PollStep, bool) {
    let playing = answer.state == "PLAYING";
    // The position of a cued track is the one that Play will start at.
    if playing || (answer.state == "PAUSED_PLAYBACK" && !st.awaiting_play) {
        // Without RelTime (NOT_IMPLEMENTED) the clock runs on its own.
        match answer.position {
            Some(pos) => st.pos.reset(pos, playing),
            None => st.pos.set_playing(playing),
        }
        st.playback.current_time = st.pos.current();
    }
    if answer.duration.is_some() && !st.live {
        st.playback.duration = answer.duration;
    }
    let elapsed = st.load_started.map_or(Duration::ZERO, |t| t.elapsed());
    let before = st.playback.state;
    match answer.state.as_str() {
        "PLAYING" => {
            (st.seen_playing, st.has_started) = (true, true);
            st.awaiting_play = false;
            st.pending_play = false;
            st.playback.state = PlayerState::Playing;
            st.playback.idle_reason = None;
            if st.pending_seek.is_some() || st.pending_pause {
                return (PollStep::SendPending, before != PlayerState::Playing);
            }
        }
        // The renderer loads the cued track, or is started at the renderer itself.
        "TRANSITIONING" if st.awaiting_play => {}
        "TRANSITIONING" => {
            if profile.enforce_buffering_timeout && !st.seen_playing && elapsed >= BUFFERING_TIMEOUT
            {
                end_playback(st, IdleReason::Error);
                return (PollStep::GiveUp, true);
            }
            st.pos.set_playing(false);
            st.playback.state = PlayerState::Buffering;
        }
        "STOPPED" | "PAUSED_PLAYBACK"
            if st.pending_play
                && elapsed < BUFFERING_TIMEOUT
                && !(answer.state == "STOPPED" && at_end(st)) =>
        {
            return (PollStep::SendPending, false);
        }
        "PAUSED_PLAYBACK" if st.pending_play => {
            end_playback(st, IdleReason::Error);
            return (PollStep::GiveUp, true);
        }
        "PAUSED_PLAYBACK" => {
            if !st.awaiting_play && elapsed >= PLAY_GRACE {
                (st.seen_playing, st.has_started) = (true, true);
            }
            // A pause that is newer than the last Play waits until the grace is over.
            st.pending_pause &= elapsed < PLAY_GRACE;
            st.playback.state = PlayerState::Paused;
        }
        "STOPPED" if st.awaiting_play => st.playback.state = PlayerState::Paused,
        "STOPPED" | "NO_MEDIA_PRESENT" if before != PlayerState::Idle => {
            let dur = st.playback.duration;
            let pos = st.pos.current();
            // A track that no poll saw playing must have had the time to end.
            // The position runs on only while the state is Playing.
            let run_time = match before {
                PlayerState::Playing => 0.0,
                _ => elapsed.as_secs_f64(),
            };
            let had_time = st.seen_playing || dur.is_some_and(|d| pos + run_time >= d);
            let finished = had_time
                && st.pending_seek.is_none()
                && is_natural_finish(dur, pos, st.seen_playing);
            if !finished {
                let buffering = profile.enforce_buffering_timeout
                    && before == PlayerState::Buffering
                    && !st.seen_playing;
                if buffering && elapsed >= BUFFERING_TIMEOUT {
                    end_playback(st, IdleReason::Error);
                    return (PollStep::GiveUp, true);
                }
                if buffering || elapsed < PLAY_GRACE {
                    return (PollStep::Continue, false);
                }
            }
            st.loaded = false;
            end_playback(
                st,
                if finished {
                    IdleReason::Finished
                } else if !st.has_started {
                    IdleReason::Error
                } else {
                    IdleReason::Cancelled
                },
            );
            return (PollStep::Ended, true);
        }
        _ => {}
    }
    (PollStep::Continue, st.playback.state != before)
}

/// Whether a track that has played is at its end: it stopped there, and Play would
/// start it anew.
fn at_end(st: &UpnpState) -> bool {
    let dur = st.playback.duration;
    st.has_started && is_natural_finish(dur, st.pos.current(), true)
}

fn end_playback(st: &mut UpnpState, reason: IdleReason) {
    st.active = false;
    st.pos.set_playing(false);
    st.playback.state = PlayerState::Idle;
    st.playback.idle_reason = Some(reason);
}

/// Send the Play that the renderer refused, else the seek that it did not take while
/// starting, else the pause: after each it may refuse the next until it plays.
async fn send_pending(
    http: &reqwest::Client,
    av_url: &str,
    units: &[&str],
    state: &Arc<Mutex<UpnpState>>,
) {
    if state.lock().unwrap().pending_play {
        let result = send_play(http, av_url).await;
        let mut st = state.lock().unwrap();
        st.pending_play = matches!(result, Ok(false));
        match result {
            Ok(true) => st.load_started = Some(Instant::now()),
            Ok(false) => {}
            Err(err) => tracing::warn!(%err, "UPnP output refused to play"),
        }
        return;
    }
    let (seek, pause) = {
        let mut st = state.lock().unwrap();
        let seek = st.pending_seek.take();
        let pause = seek.is_none() && std::mem::take(&mut st.pending_pause);
        (seek, pause)
    };
    if let Some(position) = seek {
        if let Err(err) = send_seek(http, av_url, units, position).await {
            tracing::warn!(%err, "UPnP output refused the start position");
        }
    }
    if pause {
        let args = [("InstanceID", "0")];
        if let Err(err) = soap_action(http, av_url, AV_TRANSPORT_URN, "Pause", &args).await {
            tracing::warn!(%err, "UPnP output refused to pause");
        }
    }
}

/// Stop a renderer that was given up on: its session has ended, so no STOP
/// from a sender would reach it if it plays after all.
async fn stop_given_up(http: &reqwest::Client, av_url: &str, state: &Arc<Mutex<UpnpState>>) {
    for _ in 0..GIVE_UP_STOPS {
        if taken_over(http, av_url, state).await {
            state.lock().unwrap().loaded = false;
            return;
        }
        match send_stop(http, av_url).await {
            Ok(()) => {
                state.lock().unwrap().loaded = false;
                return;
            }
            Err(err) => tracing::debug!(%err, "stopping the renderer failed"),
        }
        tokio::time::sleep(GIVE_UP_STOP_DELAY).await;
    }
}

/// Poll the transport once a second until the track ends. `cmd_lock` is the
/// lock that the sink holds while it sends commands.
pub fn start_upnp_polling(
    http: reqwest::Client,
    av_url: String,
    state: Arc<Mutex<UpnpState>>,
    poll_task: &Mutex<Option<JoinHandle<()>>>,
    cmd_lock: Arc<AsyncMutex<()>>,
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
            let commands_ended = {
                let st = state.lock().unwrap();
                if !st.active {
                    return;
                }
                if st.commands_in_flight > 0 {
                    continue;
                }
                st.commands_ended
            };
            let answer = match poll_transport(&http, &av_url).await {
                Ok(answer) => answer,
                Err(err) => {
                    failures += 1;
                    tracing::debug!(
                        %err,
                        failures,
                        max = MAX_POLL_FAILURES,
                        "UPnP status poll failed"
                    );
                    if failures < MAX_POLL_FAILURES {
                        continue;
                    }
                    tracing::warn!(
                        %err,
                        failures,
                        "UPnP output unreachable; ending playback with an error"
                    );
                    end_playback(&mut state.lock().unwrap(), IdleReason::Error);
                    emit_upnp_status(&state, current_upnp_snapshot(&state));
                    stop_given_up(&http, &av_url, &state).await;
                    return;
                }
            };
            failures = 0;
            if answer.state != last_tr_state {
                tracing::debug!(
                    from = ?last_tr_state,
                    to = ?answer.state,
                    "UPnP transport state changed"
                );
                last_tr_state.clone_from(&answer.state);
            }
            let is_stale =
                |st: &UpnpState| st.commands_in_flight > 0 || st.commands_ended != commands_ended;
            let other_uri = {
                let mut st = state.lock().unwrap();
                if is_stale(&st) {
                    continue;
                }
                names_other_uri(&mut st, &answer)
            };
            let taken_over = other_uri && taken_over(&http, &av_url, &state).await;
            let (step, report) = {
                let mut st = state.lock().unwrap();
                if is_stale(&st) {
                    continue;
                }
                if taken_over {
                    tracing::debug!("another controller took over the UPnP output");
                    st.loaded = false;
                    end_playback(&mut st, IdleReason::Cancelled);
                    (PollStep::Ended, true)
                } else {
                    apply_poll(&mut st, &answer, profile)
                }
            };
            if report {
                emit_upnp_status(&state, current_upnp_snapshot(&state));
            }
            match step {
                PollStep::Continue => {}
                PollStep::SendPending => {
                    let _guard = cmd_lock.lock().await;
                    send_pending(&http, &av_url, profile.seek_units, &state).await;
                }
                PollStep::Ended => return,
                PollStep::GiveUp => {
                    tracing::warn!("UPnP output did not start in time");
                    stop_given_up(&http, &av_url, &state).await;
                    return;
                }
            }
        }
    }));
}

/// Error from a RenderingControl volume read or write, carrying whether the
/// caller should invalidate its cached control endpoint URL and whether the
/// underlying request timed out.
#[derive(Debug)]
pub(crate) struct UpnpVolumeError {
    pub error: SinkError,
    pub stale_endpoint: bool,
    pub timed_out: bool,
}

impl UpnpVolumeError {
    fn non_stale(error: SinkError) -> Self {
        Self {
            error,
            stale_endpoint: false,
            timed_out: false,
        }
    }
}

fn map_soap_err(err: SoapError) -> UpnpVolumeError {
    let stale_endpoint = soap_error_stale_endpoint(&err);
    let timed_out = matches!(
        err,
        SoapError::NoAnswer {
            timed_out: true,
            ..
        }
    );
    UpnpVolumeError {
        error: err.into(),
        stale_endpoint,
        timed_out,
    }
}

/// Whether a SOAP error indicates the cached control URL may be stale (network/no-answer
/// failure or HTTP 404/410), rather than a transient or semantic refusal.
pub(crate) fn soap_error_stale_endpoint(err: &SoapError) -> bool {
    matches!(
        err,
        SoapError::NoAnswer { .. }
            | SoapError::Refused {
                status: 404 | 410,
                ..
            }
    )
}

async fn soap_action_with_timeout(
    http: &reqwest::Client,
    url: &str,
    urn: &str,
    action: &str,
    args: &[(&str, &str)],
    timeout: Duration,
    exhausted_reason: &str,
) -> Result<String, SoapError> {
    if timeout.is_zero() {
        return Err(SoapError::NoAnswer {
            action: action.into(),
            reason: exhausted_reason.into(),
            timed_out: true,
        });
    }
    tokio::time::timeout(timeout, soap_action(http, url, urn, action, args))
        .await
        .unwrap_or_else(|_| {
            Err(SoapError::NoAnswer {
                action: action.into(),
                reason: "timed out".into(),
                timed_out: true,
            })
        })
}

/// Same as [`read_upnp_volume_checked`], bounding sequential retries by `budget`.
pub(crate) async fn read_upnp_volume_checked_with_budget(
    http: &reqwest::Client,
    rc_url: &str,
    max: f64,
    budget: Duration,
) -> Result<(f64, bool), UpnpVolumeError> {
    let read_start = Instant::now();
    let args = [("InstanceID", "0"), ("Channel", "Master")];
    let (vol_res, mute_res) = tokio::join!(
        soap_action(http, rc_url, RENDERING_CONTROL_URN, "GetVolume", &args),
        soap_action(http, rc_url, RENDERING_CONTROL_URN, "GetMute", &args),
    );
    // Some connection-limited embedded renderers reset whichever concurrent socket
    // arrives second (`GetVolume` or `GetMute`); retry a non-timeout `NoAnswer`
    // once sequentially when the sibling proved the endpoint is alive and budget remains.
    let vol_alive = matches!(&mute_res, Ok(_) | Err(SoapError::Refused { .. }));
    let vol_res = match vol_res {
        Err(SoapError::NoAnswer {
            timed_out: false, ..
        }) if vol_alive => {
            soap_action_with_timeout(
                http,
                rc_url,
                RENDERING_CONTROL_URN,
                "GetVolume",
                &args,
                budget.saturating_sub(read_start.elapsed()),
                "read timeout budget exhausted before retry",
            )
            .await
        }
        other => other,
    };
    let vol_xml = vol_res.map_err(map_soap_err)?;
    let raw_vol: f64 = xml_first_text(&vol_xml, "CurrentVolume")
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| {
            UpnpVolumeError::non_stale(SinkError::from(
                "UPnP GetVolume missing or invalid CurrentVolume".to_string(),
            ))
        })?;
    let mute_res = match mute_res {
        Err(SoapError::NoAnswer {
            timed_out: false, ..
        }) => {
            soap_action_with_timeout(
                http,
                rc_url,
                RENDERING_CONTROL_URN,
                "GetMute",
                &args,
                budget.saturating_sub(read_start.elapsed()),
                "read timeout budget exhausted before retry",
            )
            .await
        }
        other => other,
    };
    let muted = match mute_res {
        Ok(xml) => {
            let raw_mute = xml_first_text(&xml, "CurrentMute").ok_or_else(|| {
                UpnpVolumeError::non_stale(SinkError::from(
                    "UPnP GetMute missing CurrentMute".to_string(),
                ))
            })?;
            matches!(
                raw_mute.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        }
        Err(SoapError::Refused { .. }) => false,
        Err(err) => return Err(map_soap_err(err)),
    };
    Ok(((raw_vol / max).clamp(0.0, 1.0), muted))
}

/// Same as [`read_upnp_volume`], returning an [`UpnpVolumeError`] that flags
/// when the caller should invalidate the cached control endpoint.
pub(crate) async fn read_upnp_volume_checked(
    http: &reqwest::Client,
    rc_url: &str,
    max: f64,
) -> Result<(f64, bool), UpnpVolumeError> {
    read_upnp_volume_checked_with_budget(http, rc_url, max, VOLUME_READ_TIMEOUT).await
}

/// Read the normalized level and mute state of a renderer whose highest volume is `max`.
/// A renderer that refuses `GetMute` (an optional action) counts as unmuted.
pub async fn read_upnp_volume(
    http: &reqwest::Client,
    rc_url: &str,
    max: f64,
) -> Result<(f64, bool), SinkError> {
    read_upnp_volume_checked(http, rc_url, max)
        .await
        .map_err(|err| err.error)
}

/// Same as [`set_upnp_volume`], returning an [`UpnpVolumeError`] that flags
/// when the caller should invalidate the cached control endpoint.
pub(crate) async fn set_upnp_volume_checked(
    http: &reqwest::Client,
    rc_url: &str,
    max: f64,
    level: f64,
    muted: bool,
) -> Result<(), UpnpVolumeError> {
    // Bound each sequential SOAP call to half of `VOLUME_WRITE_TIMEOUT` so a
    // slow `SetVolume` cannot starve `SetMute` past the outer write timeout.
    let per_call = VOLUME_WRITE_TIMEOUT / 2;
    let volume = (clamp_volume(level) * max).round().to_string();
    soap_action_with_timeout(
        http,
        rc_url,
        RENDERING_CONTROL_URN,
        "SetVolume",
        &[
            ("InstanceID", "0"),
            ("Channel", "Master"),
            ("DesiredVolume", &volume),
        ],
        per_call,
        "timed out",
    )
    .await
    .map_err(map_soap_err)?;
    let mute = soap_action_with_timeout(
        http,
        rc_url,
        RENDERING_CONTROL_URN,
        "SetMute",
        &[
            ("InstanceID", "0"),
            ("Channel", "Master"),
            ("DesiredMute", if muted { "1" } else { "0" }),
        ],
        per_call,
        "timed out",
    )
    .await;
    match mute {
        Err(err @ SoapError::Refused { .. }) if !muted => {
            tracing::debug!(%err, "renderer cannot unmute");
        }
        // `SetVolume` just succeeded on `rc_url`, so a `Refused` (even 404/410)
        // on the optional `SetMute` action does not mean `rc_url` is stale.
        Err(err @ SoapError::Refused { .. }) => {
            return Err(UpnpVolumeError::non_stale(err.into()));
        }
        Err(err) => return Err(map_soap_err(err)),
        Ok(_) => {}
    }
    Ok(())
}

/// Set the level and mute state of a renderer whose highest volume is `max`. The mute
/// state may have been changed at the renderer, so it is sent every time, and after the
/// level: unmuting first would let the old level sound.
/// A refused `SetMute` (an optional action) is an error only when muting.
pub async fn set_upnp_volume(
    http: &reqwest::Client,
    rc_url: &str,
    max: f64,
    level: f64,
    muted: bool,
) -> Result<(), SinkError> {
    set_upnp_volume_checked(http, rc_url, max, level, muted)
        .await
        .map_err(|err| err.error)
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
) -> Result<(), SinkError> {
    if !metadata.artwork_url.is_empty()
        && crate::state::validate_sink_media_url(&metadata.artwork_url, allow_loopback).is_err()
    {
        metadata.artwork_url.clear();
    }
    if !autoplay {
        // Else a renderer that is playing may go on with the new track.
        match send_stop(http, av_url).await {
            Err(err @ SoapError::Refused { .. }) => {
                tracing::warn!(%err, "UPnP output refused to stop before a cued track");
            }
            res => res?,
        }
    }
    let didl = build_didl_track(url, content_type, &metadata, protocol_info_extra);
    state.lock().unwrap().loaded = true;
    if let Err(err) = soap_action(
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
    .await
    {
        if matches!(err, SoapError::Refused { .. }) {
            state.lock().unwrap().loaded = false;
        }
        return Err(err.into());
    }

    let clamped_start = clamp_non_negative(start_time);
    let mut pending_seek = (!autoplay && clamped_start > 0.0).then_some(clamped_start);
    let mut pending_play = false;
    if autoplay {
        pending_play = !send_play(http, av_url).await?;
        if clamped_start > 0.0 {
            pending_seek = if pending_play {
                Some(clamped_start)
            } else {
                seek_after_play(http, av_url, profile.seek_units, clamped_start).await
            };
        }
    }

    let initial_state = if !autoplay {
        PlayerState::Paused
    } else if profile.enforce_buffering_timeout || pending_play {
        PlayerState::Buffering
    } else {
        PlayerState::Playing
    };

    {
        let mut st = state.lock().unwrap();
        st.live = metadata.live;
        st.uri = url.to_string();
        st.uri_confirmed = false;
        st.has_started = false;
        st.active = true;
        st.seen_playing = false;
        st.awaiting_play = !autoplay;
        st.pending_seek = pending_seek;
        st.pending_pause = false;
        st.pending_play = pending_play;
        st.load_started = Some(Instant::now());
        st.pos
            .reset(clamped_start, initial_state == PlayerState::Playing);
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
    cmd_lock: Arc<AsyncMutex<()>>,
    profile: UpnpTransportProfile,
) -> Result<(), SinkError> {
    {
        let st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
    }
    let command = CommandInFlight::start(state);
    let pending_play = !send_play(http, av_url).await?;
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
    let mut retry_seek = None;
    if let Some(pos) = deferred_seek {
        retry_seek = if pending_play {
            Some(pos)
        } else {
            seek_after_play(http, av_url, profile.seek_units, pos).await
        };
    }
    {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        let next_state = if profile.enforce_buffering_timeout || pending_play {
            st.pos.set_playing(false);
            PlayerState::Buffering
        } else {
            st.pos.set_playing(true);
            PlayerState::Playing
        };
        st.playback.state = next_state;
        st.playback.idle_reason = None;
        st.pending_seek = retry_seek;
        st.pending_pause = false;
        st.pending_play = pending_play;
    }
    drop(command);
    start_upnp_polling(
        http.clone(),
        av_url.to_string(),
        Arc::clone(state),
        poll_task,
        cmd_lock,
        profile,
    );
    emit_upnp_status(state, current_upnp_snapshot(state));
    Ok(())
}

pub async fn upnp_pause_common(
    http: &reqwest::Client,
    av_url: &str,
    state: &Arc<Mutex<UpnpState>>,
) -> Result<(), SinkError> {
    {
        let st = state.lock().unwrap();
        // A track that has not been played yet is stopped: Pause would be refused.
        if !st.active || st.playback.state == PlayerState::Idle || st.awaiting_play {
            return Ok(());
        }
    }
    let _command = CommandInFlight::start(state);
    let mut pending_pause = false;
    let args = [("InstanceID", "0")];
    if let Err(err) = soap_action(http, av_url, AV_TRANSPORT_URN, "Pause", &args).await {
        if !matches!(err, SoapError::Refused { .. }) {
            return Err(err.into());
        }
        let transport = transport_state(http, av_url).await;
        let mut st = state.lock().unwrap();
        let starting = !st.seen_playing || st.playback.state == PlayerState::Buffering;
        match transport.as_deref() {
            // It was paused at the renderer, or before: then it may still go on to play.
            Ok("PAUSED_PLAYBACK") => {
                let since_play = st.load_started.map_or(PLAY_GRACE, |t| t.elapsed());
                pending_pause = !st.seen_playing && since_play < PLAY_GRACE;
            }
            state if starting || matches!(state, Ok("TRANSITIONING")) => {
                st.pending_pause = true;
                return Ok(());
            }
            // The next poll reports the end of the track.
            Ok("STOPPED" | "NO_MEDIA_PRESENT") => return Ok(()),
            _ => return Err(err.into()),
        }
    }
    {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        (st.seen_playing, st.has_started) = (!pending_pause, true);
        st.pending_pause = pending_pause;
        st.pending_play = false;
        st.pos.set_playing(false);
        st.playback.state = PlayerState::Paused;
    }
    emit_upnp_status(state, current_upnp_snapshot(state));
    Ok(())
}

/// Seek to `position`. A renderer that refuses keeps playing where it is; one that
/// was still starting gets the seek again once it plays.
pub async fn upnp_seek_common(
    http: &reqwest::Client,
    av_url: &str,
    position: f64,
    state: &Arc<Mutex<UpnpState>>,
    profile: UpnpTransportProfile,
) -> Result<(), SinkError> {
    let clamped = clamp_non_negative(position);
    let cued = {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        st.pending_seek = st.awaiting_play.then_some(clamped);
        if st.awaiting_play {
            st.pos.reset(clamped, false);
            st.playback.current_time = clamped;
        }
        st.awaiting_play
    };
    if cued {
        emit_upnp_status(state, current_upnp_snapshot(state));
        return Ok(());
    }
    let _command = CommandInFlight::start(state);
    let refused = match send_seek(http, av_url, profile.seek_units, clamped).await {
        Ok(()) => false,
        Err(err @ SoapError::Refused { .. }) => {
            tracing::warn!(%err, "UPnP output refused a seek");
            true
        }
        Err(err) => return Err(err.into()),
    };
    {
        let mut st = state.lock().unwrap();
        if !st.active || st.playback.state == PlayerState::Idle {
            return Ok(());
        }
        if !refused {
            let playing = st.playback.state == PlayerState::Playing;
            st.pos.reset(clamped, playing);
            st.playback.current_time = clamped;
        } else if !st.seen_playing || st.playback.state == PlayerState::Buffering {
            st.pending_seek = Some(clamped);
        }
    }
    emit_upnp_status(state, current_upnp_snapshot(state));
    Ok(())
}

/// Stop the transport if it may hold media of this sink. Playback goes on
/// if the poll saw that another controller took over.
pub async fn upnp_stop_common(
    http: &reqwest::Client,
    av_url: Option<&str>,
    state: &Arc<Mutex<UpnpState>>,
    poll_task: &Mutex<Option<JoinHandle<()>>>,
) -> Result<(), SinkError> {
    cancel_upnp_polling(poll_task).await;
    let loaded = state.lock().unwrap().loaded;
    let res = match av_url.filter(|_| loaded) {
        Some(url) => send_stop(http, url).await,
        None => Ok(()),
    };
    {
        let mut st = state.lock().unwrap();
        st.active = false;
        st.loaded &= av_url.is_none() || res.is_err();
        st.awaiting_play = false;
        st.pending_seek = None;
        st.pending_pause = false;
        st.pending_play = false;
        st.pos.reset(0.0, false);
        st.playback.state = PlayerState::Idle;
        st.playback.current_time = 0.0;
        st.playback.idle_reason = Some(IdleReason::Cancelled);
    }
    emit_upnp_status(state, current_upnp_snapshot(state));
    res?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) async fn wait_until(what: &str, condition: impl Fn() -> bool) {
        for _ in 0..200 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting: {what}");
    }

    #[test]
    fn timestamp_roundtrips_and_xml_escapes_safely() {
        assert_eq!(format_upnp_timestamp(3725.9), "1:02:05");
        assert_eq!(parse_upnp_timestamp("1:02:05"), Some(3725.0));
        assert_eq!(parse_upnp_timestamp("bad"), None);

        let didl = build_didl_track(
            "http://192.168.1.2:8080/a.mp3?x=1&y=2",
            "audio/mpeg",
            &SinkMetadata {
                title: "Rock & \u{fffe}\u{ffff}\u{7}<Roll>".into(),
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
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetVolumeResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1"><CurrentVolume>-5</CurrentVolume></u:GetVolumeResponse></s:Body></s:Envelope>"#,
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
        assert!(read_upnp_volume(&client, &rc_url, 100.0).await.is_err());
        assert!(read_upnp_volume(&client, &rc_url, 100.0).await.is_err());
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
            loop {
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
        for art in [
            "file:///etc/passwd",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.10:8080/cover.jpg",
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
                    artwork_url: art.into(),
                    ..SinkMetadata::default()
                },
                "*",
                UpnpTransportProfile {
                    seek_units: &["REL_TIME"],
                    enforce_buffering_timeout: false,
                },
                false,
                &state,
            )
            .await
            .unwrap();
        }
        let bodies = captured.lock().unwrap();
        let with_art: Vec<bool> = bodies
            .iter()
            .filter(|b| b.contains("#SetAVTransportURI"))
            .map(|b| b.contains("albumArtURI"))
            .collect();
        assert_eq!(with_art, [false, false, true], "{bodies:?}");
        server.abort();
    }

    #[test]
    fn xml_that_takes_too_long_to_parse_is_skipped() {
        let attributes: String = (0..1000).map(|i| format!(" a{i}=\"\"")).collect();
        let xml = format!("<r><x{attributes}/><RelTime>0:00:01</RelTime></r>");
        assert_eq!(xml_first_text(&xml, "RelTime"), None);
    }

    fn poll(st: &mut UpnpState, state: &str, profile: UpnpTransportProfile) {
        let answer = PollAnswer {
            state: state.to_string(),
            track_uri: None,
            position: Some(0.0),
            duration: None,
        };
        apply_poll(st, &answer, profile);
    }

    const SONOS_LIKE: UpnpTransportProfile = UpnpTransportProfile {
        seek_units: &["REL_TIME"],
        enforce_buffering_timeout: false,
    };

    /// A track of 180 s that Play started at `position`, `ago` seconds ago.
    fn started(position: f64, ago: u64) -> UpnpState {
        let mut st = UpnpState {
            active: true,
            load_started: Instant::now().checked_sub(Duration::from_secs(ago)),
            ..UpnpState::default()
        };
        st.playback.state = PlayerState::Playing;
        st.playback.duration = Some(180.0);
        st.pos.reset(position, true);
        st
    }

    #[test]
    fn a_track_that_no_poll_saw_playing_needs_its_time_to_finish() {
        // Started at 176 s: the clock has run for the 2 s too.
        let mut st = started(178.0, 2);
        poll(&mut st, "STOPPED", SONOS_LIKE);
        assert_eq!(st.playback.state, PlayerState::Playing);
        let mut st = started(180.0, 4);
        poll(&mut st, "STOPPED", SONOS_LIKE);
        assert_eq!(st.playback.idle_reason, Some(IdleReason::Finished));
    }

    #[test]
    fn a_pause_from_before_play_does_not_count_as_started() {
        let mut st = started(0.0, 1);
        poll(&mut st, "PAUSED_PLAYBACK", SONOS_LIKE);
        poll(&mut st, "PAUSED_PLAYBACK", SONOS_LIKE);
        assert!(!st.has_started && !st.seen_playing);
        st.load_started = Instant::now().checked_sub(PLAY_GRACE);
        poll(&mut st, "PAUSED_PLAYBACK", SONOS_LIKE);
        assert!(st.has_started && st.seen_playing);
    }

    #[test]
    fn a_refused_play_is_not_sent_again_at_the_end() {
        let step = |state: &str, position: f64| {
            let mut st = started(position, 2);
            (st.pending_play, st.has_started) = (true, true);
            let answer = PollAnswer {
                state: state.into(),
                track_uri: None,
                position: None,
                duration: None,
            };
            apply_poll(&mut st, &answer, SONOS_LIKE).0
        };
        assert!(matches!(step("STOPPED", 90.0), PollStep::SendPending));
        assert!(!matches!(step("STOPPED", 179.5), PollStep::SendPending));
        let paused = step("PAUSED_PLAYBACK", 179.5);
        assert!(matches!(paused, PollStep::SendPending));
    }

    #[test]
    fn a_refused_play_on_paused_gives_up_after_buffering_timeout() {
        let mut st = started(0.0, 2);
        st.pending_play = true;
        st.playback.state = PlayerState::Buffering;
        st.load_started = Instant::now().checked_sub(BUFFERING_TIMEOUT);
        let answer = PollAnswer {
            state: "PAUSED_PLAYBACK".into(),
            track_uri: None,
            position: None,
            duration: None,
        };
        let (step, report) = apply_poll(&mut st, &answer, SONOS_LIKE);
        assert!(matches!(step, PollStep::GiveUp));
        assert!(report);
        assert_eq!(st.playback.state, PlayerState::Idle);
        assert_eq!(st.playback.idle_reason, Some(IdleReason::Error));
        assert!(!st.has_started);
    }

    #[test]
    fn a_cued_track_keeps_its_start_position() {
        let mut st = started(0.0, 1);
        st.awaiting_play = true;
        st.playback.state = PlayerState::Paused;
        st.pos.reset(60.0, false);
        poll(&mut st, "PAUSED_PLAYBACK", SONOS_LIKE);
        assert_eq!(st.pos.current(), 60.0);
    }

    #[tokio::test]
    async fn upnp_load_common_clears_loaded_when_set_uri_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/xml\r\nContent-Length: 7\r\nConnection: close\r\n\r\n<err/> ";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let state = Arc::new(Mutex::new(UpnpState::default()));
        let err = upnp_load_common(
            &reqwest::Client::new(),
            &format!("http://127.0.0.1:{}/av", addr.port()),
            "http://192.168.1.10:8080/track.mp3",
            "audio/mpeg",
            true,
            0.0,
            SinkMetadata::default(),
            "*",
            UpnpTransportProfile {
                seek_units: &["REL_TIME"],
                enforce_buffering_timeout: false,
            },
            false,
            &state,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("500"), "{err}");
        assert!(!state.lock().unwrap().loaded);
        server.abort();
    }

    #[tokio::test]
    async fn read_upnp_volume_checked_retries_either_reset_after_concurrent_read() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for drop_action in ["GetMute", "GetVolume"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let dropped_attempts = Arc::new(AtomicUsize::new(0));
            let dropped_attempts_srv = Arc::clone(&dropped_attempts);
            let server = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let dropped_attempts = Arc::clone(&dropped_attempts_srv);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.contains(drop_action)
                            && dropped_attempts.fetch_add(1, Ordering::SeqCst) == 0
                        {
                            drop(sock);
                            return;
                        }
                        if !req.contains(drop_action) {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        let body = if req.contains("GetMute") {
                            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:GetMuteResponse xmlns:u=\"urn:schemas-upnp-org:service:RenderingControl:1\"><CurrentMute>1</CurrentMute></u:GetMuteResponse></s:Body></s:Envelope>"
                        } else {
                            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:GetVolumeResponse xmlns:u=\"urn:schemas-upnp-org:service:RenderingControl:1\"><CurrentVolume>42</CurrentVolume></u:GetVolumeResponse></s:Body></s:Envelope>"
                        };
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
            let rc_url = format!("http://127.0.0.1:{}/rc", addr.port());
            let (level, muted) = read_upnp_volume_checked(&reqwest::Client::new(), &rc_url, 100.0)
                .await
                .unwrap_or_else(|e| {
                    panic!("sequential retry after {drop_action} reset failed: {e:?}")
                });
            assert!((level - 0.42).abs() < 1e-6);
            assert!(muted);
            assert_eq!(dropped_attempts.load(Ordering::SeqCst), 2, "{drop_action}");
            server.abort();
        }
    }

    fn soap_ok_response(inner_body: &str) -> String {
        let body = format!(
            r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>{inner_body}</s:Body></s:Envelope>"#
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    }

    #[tokio::test]
    async fn set_upnp_volume_checked_bounds_each_call_to_half_write_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for hang_action in ["SetVolume", "SetMute"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.contains(hang_action) {
                            tokio::time::sleep(VOLUME_WRITE_TIMEOUT).await;
                        } else {
                            let resp = soap_ok_response(&format!(
                                r#"<u:SetVolumeResponse xmlns:u="{RENDERING_CONTROL_URN}"/>"#
                            ));
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    });
                }
            });
            let rc_url = format!("http://127.0.0.1:{}/rc", addr.port());
            let started = Instant::now();
            let err = set_upnp_volume_checked(&reqwest::Client::new(), &rc_url, 100.0, 0.5, false)
                .await
                .unwrap_err();
            let elapsed = started.elapsed();
            assert!(err.timed_out, "{hang_action}");
            assert!(err.stale_endpoint, "{hang_action}");
            assert!(
                elapsed < Duration::from_secs(4),
                "{hang_action} should time out at VOLUME_WRITE_TIMEOUT / 2, took {elapsed:?}"
            );
            server.abort();
        }
    }

    #[tokio::test]
    async fn read_upnp_volume_checked_with_budget_caps_sequential_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_c = Arc::clone(&attempts);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let attempts_c = Arc::clone(&attempts_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("GetMute") {
                        let attempt = attempts_c.fetch_add(1, Ordering::SeqCst);
                        if attempt == 0 {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            return; // drop socket after consuming most of budget
                        }
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        return;
                    }
                    let resp = soap_ok_response(&format!(
                        r#"<u:GetVolumeResponse xmlns:u="{RENDERING_CONTROL_URN}"><CurrentVolume>40</CurrentVolume></u:GetVolumeResponse>"#
                    ));
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let rc_url = format!("http://127.0.0.1:{}/rc", addr.port());
        let started = Instant::now();
        let err = read_upnp_volume_checked_with_budget(
            &reqwest::Client::new(),
            &rc_url,
            100.0,
            Duration::from_millis(250),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        assert!(err.timed_out);
        assert!(
            elapsed < Duration::from_millis(550),
            "retry should stop at remaining budget, took {elapsed:?}"
        );
        server.abort();
    }
}

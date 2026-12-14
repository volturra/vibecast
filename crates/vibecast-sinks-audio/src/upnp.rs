//! Shared pure-Rust UPnP SOAP + DIDL-Lite helpers for Sonos and DLNA DMR sinks.

use std::collections::BTreeSet;
use std::time::Duration;

use reqwest::header::CONTENT_TYPE;
use xot::{Node, Xot};

use crate::state::SinkMetadata;

pub const AV_TRANSPORT_URN: &str = "urn:schemas-upnp-org:service:AVTransport:1";
pub const RENDERING_CONTROL_URN: &str = "urn:schemas-upnp-org:service:RenderingControl:1";
pub const CONNECTION_MANAGER_URN: &str = "urn:schemas-upnp-org:service:ConnectionManager:1";

const MAX_XML_BYTES: usize = 256 * 1024;
const MAX_XML_DEPTH: usize = 256;

/// Format seconds as `H:MM:SS` for UPnP `Seek(REL_TIME / ABS_TIME)`.
#[must_use]
pub fn format_upnp_timestamp(seconds: f64) -> String {
    let total = if seconds.is_finite() {
        seconds.max(0.0).floor() as u64
    } else {
        0
    };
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
    let secs = h * 3600.0 + m * 60.0 + s;
    (secs.is_finite() && secs >= 0.0).then_some(secs)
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

    let mut xml = String::new();
    xml.push_str(r#"<DIDL-Lite xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/" xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/">"#);
    xml.push_str(r#"<item id="-1" parentID="-1" restricted="true">"#);
    xml.push_str("<dc:title>");
    xml.push_str(&xml_escape(title));
    xml.push_str("</dc:title>");
    xml.push_str("<upnp:class>object.item.audioItem.musicTrack</upnp:class>");
    if !metadata.artist.trim().is_empty() {
        let artist = xml_escape(metadata.artist.trim());
        xml.push_str("<dc:creator>");
        xml.push_str(&artist);
        xml.push_str("</dc:creator>");
        xml.push_str("<upnp:artist>");
        xml.push_str(&artist);
        xml.push_str("</upnp:artist>");
    }
    if !metadata.album.trim().is_empty() {
        xml.push_str("<upnp:album>");
        xml.push_str(&xml_escape(metadata.album.trim()));
        xml.push_str("</upnp:album>");
    }
    if !metadata.artwork_url.trim().is_empty() {
        xml.push_str("<upnp:albumArtURI>");
        xml.push_str(&xml_escape(metadata.artwork_url.trim()));
        xml.push_str("</upnp:albumArtURI>");
    }
    xml.push_str(&format!(
        r#"<res protocolInfo="{}">{}</res>"#,
        xml_escape(&proto),
        xml_escape(url)
    ));
    xml.push_str("</item></DIDL-Lite>");
    xml
}

/// Issue a UPnP SOAP action and extract direct text values of named response tags.
pub async fn soap_action(
    http: &reqwest::Client,
    control_url: &str,
    service_urn: &str,
    action: &str,
    args: &[(&str, &str)],
) -> Result<String, String> {
    let mut body = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>"#,
    );
    body.push_str(&format!(r#"<u:{action} xmlns:u="{service_urn}">"#));
    for (k, v) in args {
        body.push('<');
        body.push_str(k);
        body.push('>');
        body.push_str(&xml_escape(v));
        body.push_str("</");
        body.push_str(k);
        body.push('>');
    }
    body.push_str(&format!("</u:{action}></s:Body></s:Envelope>"));

    let soap_action_hdr = format!(r#""{service_urn}#{action}""#);
    let resp = http
        .post(control_url)
        .timeout(Duration::from_secs(5))
        .header(CONTENT_TYPE, r#"text/xml; charset="utf-8""#)
        .header("SOAPACTION", soap_action_hdr)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("UPnP {action} request failed: {e}"))?;
    let status = resp.status();
    let bytes = vibecast_sdk::read_body_bounded(resp, MAX_XML_BYTES).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !status.is_success() {
        return Err(format!("UPnP {action} returned HTTP {}", status.as_u16()));
    }
    Ok(text)
}

/// Find the text content of the first XML element matching `local_name` (depth-bounded).
#[must_use]
pub fn xml_first_text(xml: &str, local_name: &str) -> Option<String> {
    let mut xot = Xot::new();
    let root = xot.parse(xml).ok()?;
    let doc_el = xot.document_element(root).ok()?;
    let mut stack = vec![(doc_el, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_XML_DEPTH {
            return None;
        }
        if let Some(el) = xot.element(node) {
            if xot.local_name_str(el.name()) == local_name {
                return Some(xot.text_content_str(node).unwrap_or("").to_string());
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
}

//! LAN discovery for AirPlay (`_raop._tcp` / `_airplay._tcp` mDNS),
//! DLNA (`MediaRenderer` SSDP), and Sonos (`ZonePlayer` SSDP).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use mdns_sd::{ServiceDaemon, ServiceEvent};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout_at, Instant};
use url::Url;
use xot::{Node, Xot};

use crate::airplay::{AirPlayProtocol, AirPlayTarget};

pub const RAOP_SERVICE: &str = "_raop._tcp.local.";
pub const AIRPLAY_SERVICE: &str = "_airplay._tcp.local.";
pub const DLNA_SEARCH_TARGET: &str = "urn:schemas-upnp-org:device:MediaRenderer:1";
pub const SONOS_SEARCH_TARGET: &str = "urn:schemas-upnp-org:device:ZonePlayer:1";

const SSDP_MULTICAST_V4: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const MAX_SSDP_LOCATIONS: usize = 32;
const MAX_DESC_BYTES: usize = 256 * 1024;
const MAX_XML_DEPTH: usize = 128;

/// Individual mDNS advertisement (`_raop._tcp` or `_airplay._tcp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirPlayService {
    pub service_type: String,
    pub instance: String,
    pub host: String,
    pub address: String,
    pub port: u16,
    pub properties: BTreeMap<String, String>,
}

impl AirPlayService {
    /// Stable hardware identity derived from TXT records or RAOP `<mac>@` prefix.
    #[must_use]
    pub fn device_id(&self) -> String {
        service_device_id(&self.service_type, &self.instance, &self.properties)
    }

    /// Best human-readable speaker name from TXT records or mDNS instance label.
    #[must_use]
    pub fn display_name(&self) -> String {
        if let Some(explicit) = self
            .properties
            .get("name")
            .filter(|s| !s.is_empty())
            .or_else(|| self.properties.get("fn").filter(|s| !s.is_empty()))
        {
            return explicit.clone();
        }
        let label = self.instance.split('.').next().unwrap_or(&self.instance);
        label
            .split_once('@')
            .map_or(label, |(_, rhs)| rhs)
            .to_string()
    }

    /// True if advertised by virtual bridges like `aircast` / `airupnp`.
    #[must_use]
    pub fn bridge_generated(&self) -> bool {
        let model = self
            .properties
            .get("am")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let host = self.host.to_ascii_lowercase();
        model == "aircast" || model == "airupnp" || host.ends_with("-aircast")
    }
}

/// Physical AirPlay receiver combining RAOP and AirPlay services by `device_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredAirPlayDevice {
    pub device_id: String,
    pub name: String,
    pub raop: Option<AirPlayService>,
    pub airplay: Option<AirPlayService>,
}

impl DiscoveredAirPlayDevice {
    #[must_use]
    pub fn bridge_generated(&self) -> bool {
        self.raop
            .as_ref()
            .is_some_and(AirPlayService::bridge_generated)
            || self
                .airplay
                .as_ref()
                .is_some_and(AirPlayService::bridge_generated)
    }

    /// Convert to [`AirPlayTarget`] matching `airplay_discovery.py::to_target`.
    pub fn to_target(&self) -> Result<AirPlayTarget, String> {
        let (service, protocol) = match (&self.airplay, &self.raop) {
            (Some(ap), _) => (ap, AirPlayProtocol::Auto),
            (None, Some(raop)) => (raop, AirPlayProtocol::Raop),
            (None, None) => {
                return Err("discovered device contains no usable service".to_string())
            }
        };
        Ok(AirPlayTarget {
            host: service.address.clone(),
            port: service.port,
            protocol,
            device_id: self.device_id.clone(),
            name: self.name.clone(),
            txt: service.properties.clone(),
            ..AirPlayTarget::default()
        })
    }
}

/// Discovered DLNA MediaRenderer (`urn:schemas-upnp-org:device:MediaRenderer:*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDlnaDevice {
    pub device_id: String,
    pub name: String,
    pub description_url: String,
    pub model_name: Option<String>,
    pub manufacturer: Option<String>,
}

/// Discovered Sonos ZonePlayer (`urn:schemas-upnp-org:device:ZonePlayer:*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSonosDevice {
    pub host: String,
    pub name: String,
    pub room_name: Option<String>,
    pub model_name: Option<String>,
    pub udn: String,
}

fn is_hex12(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn format_colon_mac(compact_upper: &str) -> String {
    let mut out = String::with_capacity(17);
    for (idx, chunk) in compact_upper.as_bytes().chunks_exact(2).enumerate() {
        if idx > 0 {
            out.push(':');
        }
        out.push(chunk[0] as char);
        out.push(chunk[1] as char);
    }
    out
}

/// Normalize AirPlay/RAOP identity matching `airplay_discovery.py::service_device_id`.
#[must_use]
pub fn service_device_id(
    service_type: &str,
    instance: &str,
    properties: &BTreeMap<String, String>,
) -> String {
    let lowered: HashMap<String, &str> = properties
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
        .collect();
    let mut candidate = lowered
        .get("deviceid")
        .or_else(|| lowered.get("device_id"))
        .map(|s| (*s).to_string());

    if candidate.as_deref().is_none_or(str::is_empty) && service_type == RAOP_SERVICE {
        if let Some((prefix_raw, _)) = instance.split_once('@') {
            let prefix = prefix_raw.replace([':', '-'], "");
            if is_hex12(&prefix) {
                candidate = Some(prefix);
            }
        }
    }

    if let Some(cand) = candidate.filter(|s| !s.is_empty()) {
        let compact = cand.replace([':', '-'], "").to_ascii_uppercase();
        if is_hex12(&compact) {
            return format_colon_mac(&compact);
        }
        return cand;
    }

    format!("mdns:{}", instance.to_ascii_lowercase())
}

/// Merge RAOP and AirPlay services by `device_id`, preferring AirPlay display name.
#[must_use]
pub fn merge_services(services: Vec<AirPlayService>) -> Vec<DiscoveredAirPlayDevice> {
    let mut devices: HashMap<String, DiscoveredAirPlayDevice> = HashMap::new();
    for service in services {
        let device_id = service.device_id();
        let entry = devices
            .entry(device_id.clone())
            .or_insert_with(|| DiscoveredAirPlayDevice {
                device_id,
                name: service.display_name(),
                raop: None,
                airplay: None,
            });
        if service.service_type == AIRPLAY_SERVICE {
            entry.name = service.display_name();
            entry.airplay = Some(service);
        } else if service.service_type == RAOP_SERVICE {
            if entry.name.is_empty() {
                entry.name = service.display_name();
            }
            entry.raop = Some(service);
        }
    }

    let mut result: Vec<DiscoveredAirPlayDevice> = devices.into_values().collect();
    result.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    result
}

/// Browse `_raop._tcp.local.` and `_airplay._tcp.local.` via mDNS.
pub async fn discover_airplay(
    timeout: Duration,
    include_virtual: bool,
) -> Result<Vec<DiscoveredAirPlayDevice>, String> {
    let mdns = ServiceDaemon::new().map_err(|e| format!("failed starting mDNS browser: {e}"))?;
    let raop_rx = mdns
        .browse(RAOP_SERVICE)
        .map_err(|e| format!("failed browsing {RAOP_SERVICE}: {e}"))?;
    let airplay_rx = mdns
        .browse(AIRPLAY_SERVICE)
        .map_err(|e| format!("failed browsing {AIRPLAY_SERVICE}: {e}"))?;

    let mut found: HashMap<(String, String), AirPlayService> = HashMap::new();
    let deadline = Instant::now() + timeout.max(Duration::from_millis(200));

    loop {
        if Instant::now() >= deadline {
            break;
        }
        let mut progressed = false;
        while let Ok(event) = raop_rx.try_recv() {
            progressed = true;
            handle_mdns_event(RAOP_SERVICE, event, &mut found);
        }
        while let Ok(event) = airplay_rx.try_recv() {
            progressed = true;
            handle_mdns_event(AIRPLAY_SERVICE, event, &mut found);
        }
        if !progressed {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            sleep(remaining.min(Duration::from_millis(50))).await;
        }
    }

    let _ = mdns.stop_browse(RAOP_SERVICE);
    let _ = mdns.stop_browse(AIRPLAY_SERVICE);
    if let Ok(shutdown_rx) = mdns.shutdown() {
        let _ = shutdown_rx.recv_timeout(Duration::from_millis(250));
    }

    let merged = merge_services(found.into_values().collect());
    Ok(merged
        .into_iter()
        .filter(|dev| include_virtual || !dev.bridge_generated())
        .collect())
}

fn handle_mdns_event(
    service_type: &str,
    event: ServiceEvent,
    found: &mut HashMap<(String, String), AirPlayService>,
) {
    match event {
        ServiceEvent::ServiceResolved(info) => {
            let fullname = info.get_fullname().to_string();
            let host = info.get_hostname().trim_end_matches('.').to_string();
            let port = info.get_port();

            // Prefer IPv4 address if present, otherwise first IPv6 address.
            let address = info
                .get_addresses_v4()
                .into_iter()
                .next()
                .map(IpAddr::V4)
                .or_else(|| {
                    info.get_addresses()
                        .iter()
                        .next()
                        .map(|scoped| scoped.to_ip_addr())
                })
                .map(|ip| ip.to_string());
            let Some(address) = address else {
                return;
            };

            let mut properties = BTreeMap::new();
            for prop in info.get_properties().iter() {
                properties.insert(prop.key().to_string(), prop.val_str().to_string());
            }

            found.insert(
                (service_type.to_string(), fullname.clone()),
                AirPlayService {
                    service_type: service_type.to_string(),
                    instance: fullname,
                    host,
                    address,
                    port,
                    properties,
                },
            );
        }
        ServiceEvent::ServiceRemoved(_, fullname) => {
            found.remove(&(service_type.to_string(), fullname));
        }
        _ => {}
    }
}

/// Discover DLNA MediaRenderers via SSDP multicast + bounded XML description fetch.
pub async fn discover_dlna(timeout: Duration) -> Result<Vec<DiscoveredDlnaDevice>, String> {
    let hits = ssdp_search(DLNA_SEARCH_TARGET, timeout).await?;
    let locs: BTreeSet<String> = hits.into_iter().map(|(loc, _)| loc).collect();
    let http = build_discovery_http_client()?;
    let sem = Arc::new(Semaphore::new(4));

    let mut tasks = Vec::with_capacity(locs.len());
    for location in locs {
        let http = http.clone();
        let sem = Arc::clone(&sem);
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let xml = fetch_bounded_text(&http, &location).await?;
            parse_dlna_renderer(&xml, &location)
        }));
    }

    let mut unique: HashMap<String, DiscoveredDlnaDevice> = HashMap::new();
    for handle in tasks {
        if let Ok(Some(dev)) = handle.await {
            unique.entry(dev.device_id.clone()).or_insert(dev);
        }
    }

    let mut list: Vec<DiscoveredDlnaDevice> = unique.into_values().collect();
    list.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    Ok(list)
}

/// Discover Sonos ZonePlayers via SSDP multicast + bounded XML description fetch.
pub async fn discover_sonos(timeout: Duration) -> Result<Vec<DiscoveredSonosDevice>, String> {
    let hits = ssdp_search(SONOS_SEARCH_TARGET, timeout).await?;
    let mut by_loc: BTreeMap<String, IpAddr> = BTreeMap::new();
    for (loc, sender_ip) in hits {
        by_loc.entry(loc).or_insert(sender_ip);
    }

    let http = build_discovery_http_client()?;
    let sem = Arc::new(Semaphore::new(4));

    let mut tasks = Vec::with_capacity(by_loc.len());
    for (location, sender_ip) in by_loc {
        let http = http.clone();
        let sem = Arc::clone(&sem);
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let xml = fetch_bounded_text(&http, &location).await?;
            parse_sonos_zone_player(&xml, &sender_ip.to_string())
        }));
    }

    let mut unique: HashMap<String, DiscoveredSonosDevice> = HashMap::new();
    for handle in tasks {
        if let Ok(Some(dev)) = handle.await {
            let key = if dev.udn.is_empty() {
                dev.host.clone()
            } else {
                dev.udn.clone()
            };
            unique.entry(key).or_insert(dev);
        }
    }

    let mut list: Vec<DiscoveredSonosDevice> = unique.into_values().collect();
    list.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    Ok(list)
}

fn build_discovery_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| format!("failed building SSDP HTTP client: {e}"))
}

async fn fetch_bounded_text(http: &reqwest::Client, location: &str) -> Option<String> {
    let mut resp = http.get(location).send().await.ok()?;
    if resp.status() != reqwest::StatusCode::OK {
        return None;
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len().saturating_add(chunk.len()) > MAX_DESC_BYTES {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).ok()
}

/// Strict SSRF gate matching `dlna_discovery.py::description_location`.
#[must_use]
pub fn validate_description_location(location: &str, sender: IpAddr) -> Option<String> {
    let trimmed = location.trim();
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host_ip: IpAddr = parsed.host_str()?.trim_matches(['[', ']']).parse().ok()?;
    let host_ip = normalize_ip(host_ip);
    let sender = normalize_ip(sender);

    if host_ip != sender || !is_local_lan_ip(host_ip) {
        return None;
    }
    Some(trimmed.to_string())
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

fn is_local_lan_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            is_ula || is_link_local
        }
    }
}

async fn ssdp_search(
    search_target: &str,
    duration: Duration,
) -> Result<Vec<(String, IpAddr)>, String> {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .await
        .map_err(|e| format!("failed binding SSDP UDP socket: {e}"))?;
    let mx = duration.as_secs().clamp(1, 5);
    let probe = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\nST: {search_target}\r\n\r\n"
    );

    sock.send_to(probe.as_bytes(), SSDP_MULTICAST_V4)
        .await
        .map_err(|e| format!("failed sending SSDP M-SEARCH: {e}"))?;
    // Second probe improves UDP reliability over Wi-Fi without flooding.
    let _ = sock.send_to(probe.as_bytes(), SSDP_MULTICAST_V4).await;

    let deadline = Instant::now() + duration.max(Duration::from_millis(300));
    let mut buf = [0u8; 4096];
    let mut hits = Vec::new();
    let mut seen_locs = BTreeSet::new();

    loop {
        match timeout_at(deadline, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, peer))) => {
                let Ok(packet) = std::str::from_utf8(&buf[..n]) else {
                    continue;
                };
                let Some(loc_raw) = parse_ssdp_location(packet) else {
                    continue;
                };
                if let Some(validated) = validate_description_location(&loc_raw, peer.ip()) {
                    if seen_locs.insert(validated.clone()) {
                        hits.push((validated, normalize_ip(peer.ip())));
                        if hits.len() >= MAX_SSDP_LOCATIONS {
                            break;
                        }
                    }
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    Ok(hits)
}

fn parse_ssdp_location(packet: &str) -> Option<String> {
    for line in packet.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("location") {
                let loc = val.trim();
                if !loc.is_empty() {
                    return Some(loc.to_string());
                }
            }
        }
    }
    None
}

/// Parse a UPnP device description XML document for `MediaRenderer` devices.
#[must_use]
pub fn parse_dlna_renderer(xml: &str, location: &str) -> Option<DiscoveredDlnaDevice> {
    let mut xot = Xot::new();
    let root = xot.parse(xml).ok()?;
    let doc_el = xot.document_element(root).ok()?;

    let mut stack = vec![(doc_el, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_XML_DEPTH {
            return None;
        }
        if let Some(el) = xot.element(node) {
            if xot.local_name_str(el.name()) == "device" {
                let kind = direct_child_text(&xot, node, "deviceType").unwrap_or_default();
                if kind.starts_with("urn:schemas-upnp-org:device:MediaRenderer:") {
                    let friendly = direct_child_text(&xot, node, "friendlyName")
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "DLNA renderer".to_string());
                    let truncated_name: String = friendly.trim().chars().take(80).collect();
                    let udn = direct_child_text(&xot, node, "UDN")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let device_id = udn.unwrap_or_else(|| location.to_string());
                    let model_name = direct_child_text(&xot, node, "modelName")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let manufacturer = direct_child_text(&xot, node, "manufacturer")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    return Some(DiscoveredDlnaDevice {
                        device_id,
                        name: truncated_name,
                        description_url: location.to_string(),
                        model_name,
                        manufacturer,
                    });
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

/// Parse a Sonos UPnP device description XML document for `ZonePlayer` speakers.
#[must_use]
pub fn parse_sonos_zone_player(xml: &str, host: &str) -> Option<DiscoveredSonosDevice> {
    let mut xot = Xot::new();
    let root = xot.parse(xml).ok()?;
    let doc_el = xot.document_element(root).ok()?;

    let mut stack = vec![(doc_el, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_XML_DEPTH {
            return None;
        }
        if let Some(el) = xot.element(node) {
            if xot.local_name_str(el.name()) == "device" {
                let kind = direct_child_text(&xot, node, "deviceType").unwrap_or_default();
                let manufacturer = direct_child_text(&xot, node, "manufacturer").unwrap_or_default();
                if kind.starts_with("urn:schemas-upnp-org:device:ZonePlayer:")
                    || manufacturer.to_ascii_lowercase().contains("sonos")
                {
                    let room_name = direct_child_text(&xot, node, "roomName")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let friendly = direct_child_text(&xot, node, "friendlyName")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let name = room_name
                        .clone()
                        .or(friendly)
                        .unwrap_or_else(|| format!("Sonos ({host})"))
                        .chars()
                        .take(80)
                        .collect();
                    let model_name = direct_child_text(&xot, node, "modelName")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let udn = direct_child_text(&xot, node, "UDN")
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    return Some(DiscoveredSonosDevice {
                        host: host.to_string(),
                        name,
                        room_name,
                        model_name,
                        udn,
                    });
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

fn direct_child_text(xot: &Xot, parent: Node, local_name: &str) -> Option<String> {
    for child in xot.children(parent) {
        if let Some(el) = xot.element(child) {
            if xot.local_name_str(el.name()) == local_name {
                return Some(xot.text_content_str(child).unwrap_or("").to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_raop_and_airplay_and_filters_bridges() {
        let raop = AirPlayService {
            service_type: RAOP_SERVICE.into(),
            instance: "AABBCCDDEEFF@Living Room._raop._tcp.local.".into(),
            host: "homepod.local".into(),
            address: "192.168.1.50".into(),
            port: 7000,
            properties: BTreeMap::new(),
        };
        let mut ap_props = BTreeMap::new();
        ap_props.insert("deviceid".into(), "aa:bb:cc:dd:ee:ff".into());
        ap_props.insert("fn".into(), "Living Room Stereo".into());
        let airplay = AirPlayService {
            service_type: AIRPLAY_SERVICE.into(),
            instance: "Living Room._airplay._tcp.local.".into(),
            host: "homepod.local".into(),
            address: "192.168.1.50".into(),
            port: 7000,
            properties: ap_props,
        };

        let mut bridge_props = BTreeMap::new();
        bridge_props.insert("am".into(), "AirCast".into());
        bridge_props.insert("deviceid".into(), "112233445566".into());
        let bridge = AirPlayService {
            service_type: AIRPLAY_SERVICE.into(),
            instance: "Kitchen._airplay._tcp.local.".into(),
            host: "kitchen-aircast.local".into(),
            address: "192.168.1.51".into(),
            port: 7001,
            properties: bridge_props,
        };

        let merged = merge_services(vec![raop, airplay, bridge]);
        assert_eq!(merged.len(), 2);

        let physical = merged
            .iter()
            .find(|d| d.device_id == "AA:BB:CC:DD:EE:FF")
            .unwrap();
        assert_eq!(physical.name, "Living Room Stereo");
        assert!(!physical.bridge_generated());
        let target = physical.to_target().unwrap();
        assert_eq!(target.protocol, AirPlayProtocol::Auto);
        assert_eq!(target.host, "192.168.1.50");

        let bridged = merged
            .iter()
            .find(|d| d.device_id == "11:22:33:44:55:66")
            .unwrap();
        assert!(bridged.bridge_generated());
    }

    #[test]
    fn falls_back_to_mdns_instance_when_device_id_missing() {
        let id = service_device_id(
            AIRPLAY_SERVICE,
            "Custom Speaker._airplay._tcp.local.",
            &BTreeMap::new(),
        );
        assert_eq!(id, "mdns:custom speaker._airplay._tcp.local.");
    }

    #[test]
    fn validates_ssdp_location_strictly() {
        let sender: IpAddr = "192.168.1.25".parse().unwrap();
        assert_eq!(
            validate_description_location("http://192.168.1.25:49152/desc.xml", sender).as_deref(),
            Some("http://192.168.1.25:49152/desc.xml")
        );
        // Rejects mismatched IP
        assert_eq!(
            validate_description_location("http://192.168.1.26:49152/desc.xml", sender),
            None
        );
        // Rejects loopback, userinfo, non-http, and public IPs
        assert_eq!(
            validate_description_location(
                "http://127.0.0.1:49152/desc.xml",
                "127.0.0.1".parse().unwrap()
            ),
            None
        );
        assert_eq!(
            validate_description_location("http://user:pass@192.168.1.25:49152/desc.xml", sender),
            None
        );
        assert_eq!(
            validate_description_location("https://192.168.1.25:49152/desc.xml", sender),
            None
        );
        assert_eq!(
            validate_description_location(
                "http://8.8.8.8:80/desc.xml",
                "8.8.8.8".parse().unwrap()
            ),
            None
        );
    }

    #[test]
    fn parses_dlna_and_sonos_descriptions() {
        let dlna_xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <friendlyName>Living Room Receiver</friendlyName>
    <manufacturer>WiiM</manufacturer>
    <modelName>WiiM Pro</modelName>
    <UDN>uuid:12345678-1111-2222-3333-444455556666</UDN>
  </device>
</root>"#;
        let dlna = parse_dlna_renderer(dlna_xml, "http://192.168.1.40:49152/desc.xml").unwrap();
        assert_eq!(dlna.name, "Living Room Receiver");
        assert_eq!(
            dlna.device_id,
            "uuid:12345678-1111-2222-3333-444455556666"
        );
        assert_eq!(dlna.model_name.as_deref(), Some("WiiM Pro"));

        let sonos_xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType>
    <friendlyName>192.168.1.41 - Sonos Era 100</friendlyName>
    <manufacturer>Sonos, Inc.</manufacturer>
    <modelName>Sonos Era 100</modelName>
    <roomName>Office</roomName>
    <UDN>uuid:RINCON_ABCDEF12345601400</UDN>
  </device>
</root>"#;
        let sonos = parse_sonos_zone_player(sonos_xml, "192.168.1.41").unwrap();
        assert_eq!(sonos.name, "Office");
        assert_eq!(sonos.room_name.as_deref(), Some("Office"));
        assert_eq!(sonos.model_name.as_deref(), Some("Sonos Era 100"));
        assert_eq!(sonos.udn, "uuid:RINCON_ABCDEF12345601400");
    }
}

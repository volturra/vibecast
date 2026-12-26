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
use tokio::time::{timeout_at, Instant};
use url::Url;
use vibecast_audio_common::strip_host_brackets;
use xot::{Node, Xot};

use crate::airplay::{AirPlayProtocol, AirPlayTarget};
use crate::state::{normalize_ip, truncated, SinkError};
use crate::upnp::{
    direct_child_text, fetch_description, visit_elements_named, MEDIA_RENDERER_PREFIX,
};

pub const RAOP_SERVICE: &str = "_raop._tcp.local.";
pub const AIRPLAY_SERVICE: &str = "_airplay._tcp.local.";
pub const DLNA_SEARCH_TARGET: &str = "urn:schemas-upnp-org:device:MediaRenderer:1";
pub const SONOS_SEARCH_TARGET: &str = "urn:schemas-upnp-org:device:ZonePlayer:1";

const ZONE_PLAYER_PREFIX: &str = "urn:schemas-upnp-org:device:ZonePlayer:";

/// How many AirPlay services one search keeps.
const MAX_MDNS_SERVICES: usize = 512;
/// How many of them may have one address: a bridge offers many speakers.
const MAX_MDNS_SERVICES_PER_ADDRESS: usize = 64;
const SSDP_MULTICAST_V4: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const MAX_SSDP_LOCATIONS: usize = 32;
/// So that one responder cannot use up the locations of all others.
const MAX_SSDP_LOCATIONS_PER_HOST: usize = 4;
/// The name of an AirPlay speaker that states none.
const UNNAMED_SPEAKER: &str = "AirPlay speaker";
/// The longest name or model of a device. The daemon's config takes 200 bytes, but
/// only 128 for the sink id that is made from the name.
const MAX_LABEL_BYTES: usize = 100;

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
    /// The identity of the speaker (see [`service_device_id`]).
    #[must_use]
    pub fn device_id(&self) -> String {
        service_device_id(&self.service_type, &self.instance, &self.properties)
    }

    /// The speaker's name from its TXT records, else from its mDNS instance label.
    /// `None` if neither has a printable one.
    #[must_use]
    pub fn display_name(&self) -> Option<String> {
        let txt = |key: &str| self.properties.get(key).map(|s| label(s));
        let named = |name: &String| !name.is_empty();
        if let Some(name) = txt("name")
            .filter(named)
            .or_else(|| txt("fn").filter(named))
        {
            return Some(name);
        }
        let instance = self
            .instance
            .strip_suffix(&self.service_type)
            .and_then(|label| label.strip_suffix('.'))
            .unwrap_or(&self.instance);
        let name = match instance.split_once('@') {
            Some((_, name)) if self.service_type == RAOP_SERVICE => name,
            _ => instance,
        };
        Some(label(name)).filter(named)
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
        let host = host.strip_suffix(".local").unwrap_or(&host);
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

    /// Convert to an [`AirPlayTarget`], preferring the AirPlay service to RAOP. TXT
    /// records that only the RAOP service has are kept: `cliairplay` may choose RAOP.
    pub fn to_target(&self) -> Result<AirPlayTarget, SinkError> {
        let (service, protocol) = match (&self.airplay, &self.raop) {
            (Some(ap), _) => (ap, AirPlayProtocol::Auto),
            (None, Some(raop)) => (raop, AirPlayProtocol::Raop),
            (None, None) => return Err("discovered device contains no usable service".into()),
        };
        if let Some(raop) = self.raop.as_ref().filter(|raop| raop.port != service.port) {
            // `cliairplay` takes one port only.
            tracing::warn!(
                name = %self.name,
                port = service.port,
                raop_port = raop.port,
                "speaker has RAOP on another port; if it does not play, set protocol = \"raop\" \
                 and the RAOP port"
            );
        }
        let mut txt = service.properties.clone();
        for (key, value) in self.raop.iter().flat_map(|raop| &raop.properties) {
            txt.entry(key.clone()).or_insert_with(|| value.clone());
        }
        Ok(AirPlayTarget {
            host: service.address.clone(),
            port: service.port,
            protocol,
            device_id: self.device_id.clone(),
            name: self.name.clone(),
            txt,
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

/// Discovered Sonos speaker (see [`parse_sonos_zone_player`]).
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

/// The identity of an AirPlay/RAOP service: its `deviceid` TXT record or the MAC in a
/// RAOP instance name, else `mdns:<instance>`. A MAC is returned as `AA:BB:CC:DD:EE:FF`.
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
                name: String::new(),
                raop: None,
                airplay: None,
            });
        if let Some(other) = entry.raop.as_ref().or(entry.airplay.as_ref()) {
            if other.address != service.address {
                tracing::warn!(
                    device_id = ?entry.device_id,
                    first = %other.address,
                    second = %service.address,
                    "two addresses advertise the same AirPlay device id"
                );
            }
        }
        if service.service_type == AIRPLAY_SERVICE {
            entry.airplay = Some(service);
        } else if service.service_type == RAOP_SERVICE {
            entry.raop = Some(service);
        }
    }
    for device in devices.values_mut() {
        device.name = [&device.airplay, &device.raop]
            .into_iter()
            .flatten()
            .find_map(AirPlayService::display_name)
            .unwrap_or_else(|| UNNAMED_SPEAKER.to_string());
    }

    let mut result: Vec<DiscoveredAirPlayDevice> = devices.into_values().collect();
    result.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    result
}

/// Browse `_raop._tcp.local.` and `_airplay._tcp.local.` via mDNS for `timeout` (at
/// least 200 ms). Leaves out speakers without a private IPv4 address, and those of bridges
/// unless `include_virtual`.
pub async fn discover_airplay(
    timeout: Duration,
    include_virtual: bool,
) -> Result<Vec<DiscoveredAirPlayDevice>, SinkError> {
    tokio::task::spawn_blocking(move || discover_airplay_blocking(timeout, include_virtual))
        .await
        .map_err(|e| format!("AirPlay mDNS discovery task failed: {e}"))?
}

fn discover_airplay_blocking(
    timeout: Duration,
    include_virtual: bool,
) -> Result<Vec<DiscoveredAirPlayDevice>, SinkError> {
    let mdns = ServiceDaemon::new().map_err(|e| format!("failed starting mDNS browser: {e}"))?;
    let raop_rx = mdns
        .browse(RAOP_SERVICE)
        .map_err(|e| format!("failed browsing {RAOP_SERVICE}: {e}"))?;
    let airplay_rx = mdns
        .browse(AIRPLAY_SERVICE)
        .map_err(|e| format!("failed browsing {AIRPLAY_SERVICE}: {e}"))?;

    let mut found: BTreeMap<(String, String), AirPlayService> = BTreeMap::new();
    let deadline = std::time::Instant::now() + timeout.max(Duration::from_millis(200));

    while std::time::Instant::now() < deadline {
        let mut progressed = false;
        for (service_type, rx) in [(RAOP_SERVICE, &raop_rx), (AIRPLAY_SERVICE, &airplay_rx)] {
            if let Ok(event) = rx.try_recv() {
                progressed = true;
                handle_mdns_event(service_type, event, &mut found);
            }
        }
        if !progressed {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            std::thread::sleep(remaining.min(Duration::from_millis(50)));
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
    found: &mut BTreeMap<(String, String), AirPlayService>,
) {
    match event {
        ServiceEvent::ServiceResolved(info) => {
            let fullname = info.get_fullname().to_string();
            let host = info.get_hostname().trim_end_matches('.').to_string();
            let port = info.get_port();
            let key = (service_type.to_string(), fullname.clone());
            if port == 0 {
                return;
            }

            let address = info
                .get_addresses_v4()
                .into_iter()
                .find(Ipv4Addr::is_private)
                .map(|ip| ip.to_string());
            let Some(address) = address else {
                return;
            };
            let same_address = || found.values().filter(|s| s.address == address).count();
            if !found.contains_key(&key)
                && (found.len() >= MAX_MDNS_SERVICES
                    || same_address() >= MAX_MDNS_SERVICES_PER_ADDRESS)
            {
                return;
            }

            let mut properties = BTreeMap::new();
            for prop in info.get_properties().iter() {
                properties.insert(printable(prop.key()), printable(prop.val_str()));
            }

            found.insert(
                key,
                AirPlayService {
                    service_type: service_type.to_string(),
                    instance: printable(&fullname),
                    host: printable(&host),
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

/// `raw` without surrounding whitespace, and with spaces for control characters: these
/// texts come from devices and end up in a terminal and in the config.
fn printable(raw: &str) -> String {
    raw.trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn label(raw: &str) -> String {
    truncated(printable(raw).trim(), MAX_LABEL_BYTES)
        .trim_end()
        .to_string()
}

async fn discover_ssdp_common<T>(
    search_target: &str,
    timeout: Duration,
    parse_fn: impl Fn(&str, &str, IpAddr) -> Option<(String, T)> + Send + Sync + 'static,
    name_fn: impl Fn(&T) -> &str,
) -> Result<Vec<T>, SinkError>
where
    T: Send + 'static,
{
    let hits = ssdp_search(search_target, timeout).await?;
    let mut by_loc: BTreeMap<String, IpAddr> = BTreeMap::new();
    for (loc, sender_ip) in hits {
        by_loc.entry(loc).or_insert(sender_ip);
    }

    let http = build_discovery_http_client()?;
    let sem = Arc::new(Semaphore::new(8));
    let parser = Arc::new(parse_fn);

    let mut tasks = Vec::with_capacity(by_loc.len());
    for (location, sender_ip) in by_loc {
        let http = http.clone();
        let sem = Arc::clone(&sem);
        let parser = Arc::clone(&parser);
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let xml = match fetch_description(&http, &location).await {
                Ok(xml) => xml,
                Err(err) => {
                    tracing::debug!(from = %sender_ip, %err, "UPnP description fetch failed");
                    return None;
                }
            };
            let device = parser(&xml, &location, sender_ip);
            if device.is_none() {
                tracing::debug!(from = %sender_ip, "UPnP description names no such device");
            }
            device
        }));
    }

    let mut unique: HashMap<String, T> = HashMap::new();
    for handle in tasks {
        if let Ok(Some((key, dev))) = handle.await {
            unique.entry(key).or_insert(dev);
        }
    }

    let mut list: Vec<T> = unique.into_values().collect();
    list.sort_by(|a, b| {
        name_fn(a)
            .to_ascii_lowercase()
            .cmp(&name_fn(b).to_ascii_lowercase())
    });
    Ok(list)
}

/// Discover DLNA MediaRenderers via SSDP multicast + bounded XML description fetch.
pub async fn discover_dlna(timeout: Duration) -> Result<Vec<DiscoveredDlnaDevice>, SinkError> {
    discover_ssdp_common(
        DLNA_SEARCH_TARGET,
        timeout,
        |xml, loc, _| parse_dlna_renderer(xml, loc).map(|d| (d.device_id.clone(), d)),
        |d| &d.name,
    )
    .await
}

/// Discover Sonos ZonePlayers via SSDP multicast + bounded XML description fetch.
pub async fn discover_sonos(timeout: Duration) -> Result<Vec<DiscoveredSonosDevice>, SinkError> {
    discover_ssdp_common(
        SONOS_SEARCH_TARGET,
        timeout,
        |xml, _, sender_ip| {
            parse_sonos_zone_player(xml, &sender_ip.to_string()).map(|d| {
                let key = if d.udn.is_empty() {
                    d.host.clone()
                } else {
                    d.udn.clone()
                };
                (key, d)
            })
        },
        |d| &d.name,
    )
    .await
}

fn build_discovery_http_client() -> Result<reqwest::Client, SinkError> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| format!("failed building SSDP HTTP client: {e}").into())
}

/// Return `location`, normalized, if it is an `http` URL without credentials whose host is
/// the literal address of `sender`, and that is a private or link-local IPv4 address other
/// than the cloud metadata address.
#[must_use]
pub fn validate_description_location(location: &str, sender: IpAddr) -> Option<String> {
    let trimmed = location.trim();
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host_ip: IpAddr = strip_host_brackets(parsed.host_str()?).parse().ok()?;
    let host_ip = normalize_ip(host_ip);
    let sender = normalize_ip(sender);

    if host_ip != sender || !is_local_lan_ip(host_ip) {
        return None;
    }
    // As parsed: that escapes control characters.
    Some(parsed.to_string())
}

fn is_local_lan_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return false;
    }
    // The search is IPv4 only. 169.254/16 is allowed but for the cloud metadata address.
    match ip {
        IpAddr::V4(v4) => {
            v4 != Ipv4Addr::new(169, 254, 169, 254) && (v4.is_private() || v4.is_link_local())
        }
        IpAddr::V6(_) => false,
    }
}

async fn ssdp_search(
    search_target: &str,
    duration: Duration,
) -> Result<Vec<(String, IpAddr)>, SinkError> {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .await
        .map_err(|e| format!("failed binding SSDP UDP socket: {e}"))?;
    // Devices wait up to MX seconds, at least 1, before they answer. A search of 2 s or
    // more leaves time for the last ones.
    let mx = duration.as_secs().saturating_sub(1).clamp(1, 5);
    let probe = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\nST: {search_target}\r\n\r\n"
    );

    sock.send_to(probe.as_bytes(), SSDP_MULTICAST_V4)
        .await
        .map_err(|e| format!("failed sending SSDP M-SEARCH: {e}"))?;
    let _ = sock.send_to(probe.as_bytes(), SSDP_MULTICAST_V4).await;

    let deadline = Instant::now() + duration.max(Duration::from_millis(300));
    let mut buf = [0u8; 4096];
    let mut hits = Vec::new();
    let mut seen_locs = BTreeSet::new();

    while let Ok(Ok((n, peer))) = timeout_at(deadline, sock.recv_from(&mut buf)).await {
        let Ok(packet) = std::str::from_utf8(&buf[..n]) else {
            continue;
        };
        let Some(loc_raw) = parse_ssdp_location(packet) else {
            continue;
        };
        if let Some(validated) = validate_description_location(&loc_raw, peer.ip()) {
            let sender = normalize_ip(peer.ip());
            let from_sender = hits.iter().filter(|(_, ip)| *ip == sender).count();
            if from_sender >= MAX_SSDP_LOCATIONS_PER_HOST {
                tracing::debug!(%sender, "ignoring further UPnP devices of this host");
                continue;
            }
            if seen_locs.insert(validated.clone()) {
                hits.push((validated, sender));
                if hits.len() >= MAX_SSDP_LOCATIONS {
                    break;
                }
            }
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

/// The text of `name` in a device description, unless it is missing or empty.
fn child_label(xot: &Xot, node: Node, name: &str) -> Option<String> {
    direct_child_text(xot, node, name)
        .map(|text| label(&text))
        .filter(|text| !text.is_empty())
}

/// Parse a UPnP device description for the first device that is a `MediaRenderer`.
#[must_use]
pub fn parse_dlna_renderer(xml: &str, location: &str) -> Option<DiscoveredDlnaDevice> {
    visit_elements_named(xml, "device", |xot, node| {
        let kind = direct_child_text(xot, node, "deviceType").unwrap_or_default();
        if !kind.trim().starts_with(MEDIA_RENDERER_PREFIX) {
            return None;
        }
        let device_id = direct_child_text(xot, node, "UDN")
            .map(|s| printable(&s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| location.to_string());
        Some(DiscoveredDlnaDevice {
            device_id,
            name: child_label(xot, node, "friendlyName")
                .unwrap_or_else(|| "DLNA renderer".to_string()),
            description_url: location.to_string(),
            model_name: child_label(xot, node, "modelName"),
            manufacturer: child_label(xot, node, "manufacturer"),
        })
    })
}

/// Parse a UPnP device description for the first device that is a `ZonePlayer` or whose
/// manufacturer is Sonos.
#[must_use]
pub fn parse_sonos_zone_player(xml: &str, host: &str) -> Option<DiscoveredSonosDevice> {
    visit_elements_named(xml, "device", |xot, node| {
        let kind = direct_child_text(xot, node, "deviceType").unwrap_or_default();
        let manufacturer = direct_child_text(xot, node, "manufacturer").unwrap_or_default();
        if !(kind.trim().starts_with(ZONE_PLAYER_PREFIX)
            || manufacturer.to_ascii_lowercase().contains("sonos"))
        {
            return None;
        }
        let room_name = child_label(xot, node, "roomName");
        Some(DiscoveredSonosDevice {
            host: host.to_string(),
            name: room_name
                .clone()
                .or_else(|| child_label(xot, node, "friendlyName"))
                .unwrap_or_else(|| format!("Sonos ({host})")),
            room_name,
            model_name: child_label(xot, node, "modelName"),
            udn: direct_child_text(xot, node, "UDN")
                .map(|s| printable(&s))
                .unwrap_or_default(),
        })
    })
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
    fn validates_ssdp_location_strictly_including_metadata_block() {
        let sender: IpAddr = "192.168.1.25".parse().unwrap();
        assert_eq!(
            validate_description_location("http://192.168.1.25:49152/desc.xml", sender).as_deref(),
            Some("http://192.168.1.25:49152/desc.xml")
        );
        assert_eq!(
            validate_description_location("http://192.168.1.26:49152/desc.xml", sender),
            None
        );
        assert_eq!(
            validate_description_location(
                "http://169.254.169.254/latest/meta-data/",
                "169.254.169.254".parse().unwrap()
            ),
            None
        );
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
            validate_description_location("http://8.8.8.8:80/desc.xml", "8.8.8.8".parse().unwrap()),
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
        assert_eq!(dlna.device_id, "uuid:12345678-1111-2222-3333-444455556666");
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

    #[test]
    fn labels_from_devices_are_short_and_printable() {
        let long = "\u{4e00}".repeat(300);
        let xml = format!(
            "<device><deviceType> urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>\
             <friendlyName>Den\u{9b}1\nTV</friendlyName><modelName>{long}</modelName></device>"
        );
        let dlna = parse_dlna_renderer(&xml, "http://192.168.1.40/d.xml").unwrap();
        assert_eq!(dlna.name, "Den 1 TV");
        assert_eq!(dlna.model_name.unwrap().len(), 99);
    }

    #[test]
    fn a_speaker_with_both_services_keeps_the_records_of_each() {
        let service = |service_type: &str, instance: &str, txt: &[(&str, &str)]| AirPlayService {
            service_type: service_type.into(),
            instance: format!("{instance}.{service_type}"),
            host: "speaker.local".into(),
            address: "192.168.1.50".into(),
            port: 7000,
            properties: txt
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        let id = ("deviceid", "AA:BB:CC:DD:EE:FF");
        let merged = merge_services(vec![
            service(
                RAOP_SERVICE,
                "AABBCCDDEEFF@Den",
                &[("et", "0,1"), ("am", "old")],
            ),
            service(AIRPLAY_SERVICE, "Studio@Home", &[id, ("am", "new")]),
        ]);
        assert_eq!(merged[0].name, "Studio@Home");
        let txt = merged[0].to_target().unwrap().txt;
        assert_eq!((txt["et"].as_str(), txt["am"].as_str()), ("0,1", "new"));
    }

    #[test]
    fn a_name_keeps_its_dots() {
        let service = AirPlayService {
            service_type: RAOP_SERVICE.into(),
            instance: "AABBCCDDEEFF@Living Room 2.0._raop._tcp.local.".into(),
            host: "speaker.local".into(),
            address: "192.168.1.50".into(),
            port: 7000,
            properties: BTreeMap::new(),
        };
        assert_eq!(merge_services(vec![service])[0].name, "Living Room 2.0");
    }

    #[test]
    fn a_speaker_without_a_usable_name_gets_one() {
        let service = |instance: &str, name: &str| AirPlayService {
            service_type: RAOP_SERVICE.into(),
            instance: format!("{instance}._raop._tcp.local."),
            host: "speaker.local".into(),
            address: "192.168.1.50".into(),
            port: 7000,
            properties: BTreeMap::from([("fn".to_string(), name.to_string())]),
        };
        let name = |service| merge_services(vec![service])[0].name.clone();
        assert_eq!(name(service("AABBCCDDEEFF@", "")), UNNAMED_SPEAKER);
        assert_eq!(name(service("AABBCCDDEEFF@", "\u{1}")), UNNAMED_SPEAKER);
        assert_eq!(name(service("AABBCCDDEEFF@Den", "\u{1}")), "Den");
    }

    #[test]
    fn mdns_answers_need_a_port_and_a_private_address() {
        let add = |addresses: &str, port: u16, found: &mut BTreeMap<_, _>| {
            let info = mdns_sd::ServiceInfo::new(
                AIRPLAY_SERVICE,
                "Den",
                "speaker.local.",
                addresses,
                port,
                &[("model", "One\nTwo")][..],
            )
            .unwrap();
            let event = ServiceEvent::ServiceResolved(Box::new(info.as_resolved_service()));
            handle_mdns_event(AIRPLAY_SERVICE, event, found);
        };
        let found = |addresses: &str, port: u16| {
            let mut found = BTreeMap::new();
            add(addresses, port, &mut found);
            found
        };
        let speakers = found("fd00::5,192.168.1.50", 7000);
        let speaker = speakers.values().next().unwrap();
        assert_eq!(speaker.address, "192.168.1.50");
        assert_eq!(speaker.properties["model"], "One Two");
        assert!(found("192.168.1.50", 0).is_empty());
        assert!(found("203.0.113.5", 7000).is_empty());
        assert!(found("127.0.0.1", 7000).is_empty());

        // Hosts that advertise any number of services neither fill the memory nor keep
        // the others out.
        for (count, address, listed) in [
            (MAX_MDNS_SERVICES, "192.168.1.9", false),
            (MAX_MDNS_SERVICES_PER_ADDRESS, "192.168.1.50", false),
            (MAX_MDNS_SERVICES_PER_ADDRESS, "192.168.1.9", true),
        ] {
            let service = AirPlayService {
                address: address.into(),
                ..speaker.clone()
            };
            let mut many: BTreeMap<_, _> = (0..count)
                .map(|i| ((String::new(), i.to_string()), service.clone()))
                .collect();
            add("192.168.1.50", 7000, &mut many);
            assert_eq!(many.len() > count, listed, "{count} at {address}");
        }

        let mut speakers = speakers;
        let name = speakers.keys().next().unwrap().1.clone();
        let removed = ServiceEvent::ServiceRemoved(AIRPLAY_SERVICE.into(), name);
        handle_mdns_event(AIRPLAY_SERVICE, removed, &mut speakers);
        assert!(speakers.is_empty());
    }

    #[test]
    fn the_location_is_read_from_the_headers_only() {
        let answer = "HTTP/1.1 200 OK\r\nlocation : http://192.168.1.5/d.xml \r\n\r\n";
        let location = parse_ssdp_location(answer);
        assert_eq!(location.as_deref(), Some("http://192.168.1.5/d.xml"));
        let body = "HTTP/1.1 200 OK\r\nST: x\r\n\r\nLOCATION: http://192.168.1.5/d.xml";
        assert_eq!(parse_ssdp_location(body), None);
        assert_eq!(
            parse_ssdp_location("LOCATION: http://192.168.1.5/d.xml"),
            None
        );
    }
}

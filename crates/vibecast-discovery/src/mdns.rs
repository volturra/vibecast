//! Cast advertisement identity plus the (feature-gated) mDNS responder.
//!
//! [`CastAdvertisement`] is the **portable** half: it computes the service
//! instance label, SRV host target, and TXT record that identify the receiver
//! as a `_googlecast._tcp` device. It has no networking dependency and is
//! compiled on every platform — a frontend that owns discovery (Android
//! `NsdManager`, iOS `NWListener`) consumes its [`instance`](CastAdvertisement::instance)
//! and [`txt`](CastAdvertisement::txt) to register the service itself.
//!
//! [`MdnsResponder`] is the desktop half: it actually announces the service
//! over multicast DNS via `mdns-sd`. It lives behind the `mdns` cargo feature
//! so platforms that advertise through a native API never link `mdns-sd`.

use md5::{Digest, Md5};

#[cfg(feature = "mdns")]
use crate::error::DiscoveryError;
use crate::eureka::cloud_device_id;

const SERVICE_TYPE: &str = "_googlecast._tcp.local.";
const INSTANCE_PREFIX: &str = "vibecast-";
const MAX_LABEL_LENGTH: usize = 63;

/// Cast capability bit indicating video output (`VIDEO_OUT`).
pub const CAP_VIDEO_OUT: u32 = 1 << 0;
/// Cast capability bit indicating Cast Connect support (`0x40000`).
pub const CAP_CAST_CONNECT: u32 = 1 << 18;
/// Default mDNS `ca` bitfield advertised by video receivers (`CAP_VIDEO_OUT` set,
/// `CAP_CAST_CONNECT` cleared).
pub const DEFAULT_VIDEO_CAPS: u32 = 463_365 & !CAP_CAST_CONNECT;
/// Default mDNS `ca` bitfield advertised by audio-only receivers (`VIDEO_OUT` cleared).
pub const DEFAULT_AUDIO_CAPS: u32 = DEFAULT_VIDEO_CAPS & !CAP_VIDEO_OUT;

/// Structured Cast TXT record payload (short keys are the on-wire names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastServiceTxt {
    /// `ve` — TXT version.
    pub ve: String,
    /// `md` — device model.
    pub md: String,
    /// `fn` — friendly name.
    pub friendly_name: String,
    /// `id` — device id (dashes stripped).
    pub id: String,
    /// `cd` — cloud device id (uppercase hex). Real devices advertise their
    /// cloud id here (not a certificate digest); senders match it against the
    /// id a receiver's app reports, so it must be per receiver.
    pub cd: String,
    /// `ca` — capabilities bitfield.
    pub ca: String,
    /// `bs` — hashed device id.
    pub bs: String,
    /// `st` — status.
    pub st: String,
    /// `nf` — notification flag.
    pub nf: String,
    /// `ic` — icon path.
    pub ic: String,
    /// `rs` — receiver status text.
    pub rs: String,
    /// `rm` — reserved.
    pub rm: String,
}

fn sanitize_txt_value(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw.trim().chars().filter(|ch| !ch.is_control()).collect();
    if cleaned.len() <= max_bytes {
        return cleaned;
    }
    let mut end = max_bytes;
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_string()
}

impl CastServiceTxt {
    fn new(model: &str, friendly_name: &str, clean_id: &str, cd: String, bs: &str) -> Self {
        Self {
            ve: "05".into(),
            md: sanitize_txt_value(model, 200),
            friendly_name: sanitize_txt_value(friendly_name, 200),
            id: clean_id.into(),
            cd,
            ca: DEFAULT_VIDEO_CAPS.to_string(),
            bs: bs.into(),
            st: "0".into(),
            nf: "1".into(),
            ic: "/setup/icon.png".into(),
            rs: String::new(),
            rm: String::new(),
        }
    }

    /// TXT key/value pairs in a stable order.
    #[must_use]
    pub fn pairs(&self) -> Vec<(&'static str, String)> {
        vec![
            ("ve", self.ve.clone()),
            ("md", self.md.clone()),
            ("fn", self.friendly_name.clone()),
            ("id", self.id.clone()),
            ("cd", self.cd.clone()),
            ("ca", self.ca.clone()),
            ("bs", self.bs.clone()),
            ("st", self.st.clone()),
            ("nf", self.nf.clone()),
            ("ic", self.ic.clone()),
            ("rs", self.rs.clone()),
            ("rm", self.rm.clone()),
        ]
    }
}

fn clean_device_id(device_id: &str) -> String {
    device_id.replace('-', "")
}

fn instance_name(clean_id: &str) -> String {
    let max_id_len = MAX_LABEL_LENGTH - INSTANCE_PREFIX.len();
    let truncated: String = clean_id.chars().take(max_id_len).collect();
    if truncated.is_empty() {
        "vibecast".into()
    } else {
        format!("{INSTANCE_PREFIX}{truncated}")
    }
}

fn compute_bs(device_id: &str) -> String {
    let digest = Md5::digest(device_id.as_bytes());
    hex::encode_upper(&digest[..6])
}

/// Canonical `<uuid>.local.` host target, or a sanitized fallback.
fn server_name(device_id: &str, clean_id: &str) -> String {
    if let Some(uuid) = format_uuid(clean_id) {
        return format!("{uuid}.local.");
    }
    let safe = device_id.trim().trim_matches('.');
    let safe = if safe.is_empty() { "vibecast" } else { safe };
    format!("{safe}.local.")
}

/// Format 32 hex chars as canonical lowercase UUID (8-4-4-4-12), else `None`.
fn format_uuid(clean_id: &str) -> Option<String> {
    if clean_id.len() != 32 || !clean_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lower = clean_id.to_ascii_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &lower[0..8],
        &lower[8..12],
        &lower[12..16],
        &lower[16..20],
        &lower[20..32],
    ))
}

/// The portable identity of a Cast advertisement: the service instance label,
/// SRV host target, port, TXT record, and any opted-in app-ID subtypes.
///
/// This carries no networking state. On desktop it feeds `MdnsResponder`; on
/// platforms with native discovery it feeds the frontend's own registration
/// (via [`instance`](Self::instance) and [`txt`](Self::txt)).
pub struct CastAdvertisement {
    instance: String,
    server: String,
    port: u16,
    txt: CastServiceTxt,
    subtypes: Vec<String>,
}

/// Validate a single DNS-SD Cast app-ID subtype label (without leading `_` or
/// `._sub._googlecast._tcp.local.`).
///
/// The full DNS label on the wire is `_{label}`, which must fit within the
/// 63-byte RFC 1035 label limit, so `label` may be 1..=62 ASCII alphanumeric
/// or hyphen characters and cannot start or end with `-`.
fn validate_subtype_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() >= MAX_LABEL_LENGTH {
        return None;
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(trimmed.to_string())
}

impl CastAdvertisement {
    /// Compute the advertisement identity for a receiver.
    pub fn new(friendly_name: &str, device_model: &str, device_id: &str, port: u16) -> Self {
        let clean_id = clean_device_id(device_id);
        Self {
            instance: instance_name(&clean_id),
            server: server_name(device_id, &clean_id),
            port,
            txt: CastServiceTxt::new(
                device_model,
                friendly_name,
                &clean_id,
                cloud_device_id(device_id),
                &compute_bs(device_id),
            ),
            subtypes: Vec::new(),
        }
    }

    /// Override the advertised `ca` capability bitfield (for example
    /// [`DEFAULT_AUDIO_CAPS`] on audio-only sinks).
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: u32) -> Self {
        self.txt.ca = capabilities.to_string();
        self
    }

    /// Replace the advertised Cast app-ID mDNS subtypes
    /// (`_<ID>._sub._googlecast._tcp.local.`). Leading/trailing whitespace is
    /// trimmed, invalid labels are dropped, and duplicates are ignored
    /// case-insensitively while preserving order.
    #[must_use]
    pub fn with_subtypes<I, S>(mut self, subtypes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut seen = std::collections::HashSet::new();
        let mut validated = Vec::new();
        for raw in subtypes {
            match validate_subtype_label(raw.as_ref()) {
                Some(label) => {
                    if seen.insert(label.to_ascii_lowercase()) {
                        validated.push(label);
                    }
                }
                None => {
                    tracing::warn!(
                        subtype = %raw.as_ref(),
                        "ignoring invalid mDNS Cast subtype label"
                    );
                }
            }
        }
        self.subtypes = validated;
        self
    }

    /// Validated, deduplicated Cast app-ID subtype labels (without leading `_`).
    #[must_use]
    pub fn subtypes(&self) -> &[String] {
        &self.subtypes
    }

    /// Full DNS-SD subtype service domains (`_<ID>._sub._googlecast._tcp.local.`).
    #[must_use]
    pub fn subtype_domains(&self) -> Vec<String> {
        self.subtypes
            .iter()
            .map(|id| format!("_{id}._sub.{SERVICE_TYPE}"))
            .collect()
    }

    /// The advertised TXT record.
    #[must_use]
    pub fn txt(&self) -> &CastServiceTxt {
        &self.txt
    }

    /// The bare service instance label (e.g. `vibecast-<id>`), without the
    /// service type — what a foreign discovery registrar (e.g. Android's
    /// `NsdManager`) uses as the service name.
    #[must_use]
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Fully-qualified base service instance name.
    #[must_use]
    pub fn fullname(&self) -> String {
        format!("{}.{SERVICE_TYPE}", self.instance)
    }

    /// The SRV host target advertised.
    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    /// The advertised port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Build the mDNS `ServiceInfo` for the given service domain (either the base
/// `_googlecast._tcp.local.` or a subtype `_<ID>._sub._googlecast._tcp.local.`).
///
/// TXT pairs are passed as an ordered slice (never a `HashMap`) so every
/// daemon emits byte-identical TXT rdata and never triggers self-conflict
/// renaming during probing when multiple subtype daemons share one fullname.
#[cfg(feature = "mdns")]
fn service_info_for(
    advertisement: &CastAdvertisement,
    ty_domain: &str,
) -> Result<mdns_sd::ServiceInfo, DiscoveryError> {
    let pairs = advertisement.txt.pairs();
    let ordered: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let info = mdns_sd::ServiceInfo::new(
        ty_domain,
        &advertisement.instance,
        &advertisement.server,
        "",
        advertisement.port,
        ordered.as_slice(),
    )
    .map_err(|e| DiscoveryError::Mdns(e.to_string()))?
    .enable_addr_auto();
    Ok(info)
}

#[cfg(feature = "mdns")]
fn shutdown_daemons(daemons: impl IntoIterator<Item = mdns_sd::ServiceDaemon>) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut pending = Vec::new();
    for daemon in daemons {
        match daemon.shutdown() {
            Ok(status) => pending.push(status),
            Err(error) => tracing::warn!(%error, "failed to request mDNS responder shutdown"),
        }
    }
    for status in pending {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if let Err(error) = status.recv_timeout(remaining) {
            tracing::warn!(%error, "timed out waiting for mDNS responder to stop");
        }
    }
}

/// A live mDNS responder announcing a [`CastAdvertisement`] over multicast DNS.
///
/// Only available with the `mdns` cargo feature. Dropping it stops advertising.
#[cfg(feature = "mdns")]
pub struct MdnsResponder {
    daemons: Vec<mdns_sd::ServiceDaemon>,
}

#[cfg(feature = "mdns")]
impl MdnsResponder {
    /// Start advertising the base `_googlecast._tcp` service and any opted-in
    /// app-ID subtypes (`_<ID>._sub._googlecast._tcp.local.`).
    pub fn start(advertisement: &CastAdvertisement) -> Result<Self, DiscoveryError> {
        use mdns_sd::ServiceDaemon;

        // `mdns-sd` 0.20.1 holds only one `sub_domain` per `ServiceInfo` and
        // keys `my_services` by lowercase `fullname`:
        // - 0 subtypes: 1 daemon registering `_googlecast._tcp.local.`
        // - 1 subtype: 1 daemon registering `_<ID>._sub._googlecast._tcp.local.`
        //   (answers both base and subtype PTR records)
        // - 2+ subtypes: 1 daemon per subtype with identical instance name and
        //   byte-identical ordered TXT rdata so probing never triggers rename.
        // Known `mdns-sd` 0.20.1 limits: subtype matching is case-sensitive
        // (Cast app IDs are uppercase hex), and known-answer suppression of the
        // base PTR also suppresses the subtype PTR additional record.
        let domains = advertisement.subtype_domains();
        let target_domains: Vec<String> = if domains.is_empty() {
            vec![SERVICE_TYPE.to_string()]
        } else {
            domains
        };

        // Build and validate all ServiceInfos before spawning any daemon.
        let infos: Vec<mdns_sd::ServiceInfo> = target_domains
            .iter()
            .map(|domain| service_info_for(advertisement, domain))
            .collect::<Result<_, _>>()?;

        let mut responder = Self {
            daemons: Vec::with_capacity(infos.len()),
        };
        for info in infos {
            let daemon = ServiceDaemon::new().map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
            let registered = daemon.register(info);
            responder.daemons.push(daemon);
            registered.map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        }

        tracing::info!(
            service = %advertisement.fullname(),
            subtypes = ?advertisement.subtypes(),
            daemons = responder.daemons.len(),
            "mDNS advertisement started"
        );
        Ok(responder)
    }

    /// Stop advertising and shut down every responder daemon in parallel
    /// against a single shared 2s deadline.
    pub fn stop(&mut self) {
        if self.daemons.is_empty() {
            return;
        }
        shutdown_daemons(self.daemons.drain(..));
    }
}

#[cfg(feature = "mdns")]
impl Drop for MdnsResponder {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_and_builds_instance_and_bs() {
        assert_eq!(clean_device_id("ab-cd-ef"), "abcdef");
        assert_eq!(instance_name("deadbeef"), "vibecast-deadbeef");
        assert_eq!(instance_name(""), "vibecast");
        // bs = uppercase hex of first 6 md5 bytes of the raw device id.
        assert_eq!(compute_bs("device-1").len(), 12);
        assert!(compute_bs("device-1")
            .bytes()
            .all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn server_name_prefers_canonical_uuid() {
        let clean = "12345678123412341234123456789abc";
        assert_eq!(
            server_name("12345678-1234-1234-1234-123456789abc", clean),
            "12345678-1234-1234-1234-123456789abc.local."
        );
        // Non-UUID id falls back to sanitized form.
        assert_eq!(
            server_name("living-room", "livingroom"),
            "living-room.local."
        );
        assert_eq!(server_name("", ""), "vibecast.local.");
    }

    #[test]
    fn txt_record_matches_cast_layout() {
        let ad = CastAdvertisement::new(
            "Living Room",
            "Chromecast",
            "12345678-1234-1234-1234-123456789abc",
            8009,
        );
        let txt = ad.txt();
        assert_eq!(txt.ve, "05");
        assert_eq!(txt.md, "Chromecast");
        assert_eq!(txt.friendly_name, "Living Room");
        assert_eq!(txt.id, "12345678123412341234123456789abc");
        // cd is the per-receiver cloud id, matching eureka_info's cloud_device_id.
        assert_eq!(txt.cd, "12345678123412341234123456789ABC");
        assert_eq!(txt.ca, "201221");
        assert_eq!(txt.st, "0");
        assert_eq!(txt.ic, "/setup/icon.png");
        assert_eq!(
            txt.pairs().iter().map(|(key, _)| *key).collect::<Vec<_>>(),
            vec!["ve", "md", "fn", "id", "cd", "ca", "bs", "st", "nf", "ic", "rs", "rm"]
        );
        // "fn" key is present in the on-wire pairs.
        assert!(txt
            .pairs()
            .iter()
            .any(|(k, v)| *k == "fn" && v == "Living Room"));
    }

    #[cfg(feature = "mdns")]
    #[test]
    fn base_service_info_constructs_correctly() {
        let ad = CastAdvertisement::new(
            "Living Room",
            "Chromecast",
            "12345678-1234-1234-1234-123456789abc",
            8009,
        );

        let base = service_info_for(&ad, SERVICE_TYPE).unwrap();
        assert_eq!(base.get_type(), SERVICE_TYPE);
        assert_eq!(base.get_port(), 8009);
        assert!(base.get_fullname().starts_with("vibecast-"));
        assert_eq!(base.get_property_val_str("md").unwrap(), "Chromecast");
        // Only the base service is advertised; no DNS-SD subtypes.
        assert_eq!(base.get_subtype().as_deref(), None);
    }

    #[test]
    fn capability_masks_toggle_video_out_bit() {
        assert_eq!(DEFAULT_VIDEO_CAPS, 201_221);
        assert_ne!(DEFAULT_VIDEO_CAPS & CAP_VIDEO_OUT, 0);
        assert_eq!(DEFAULT_AUDIO_CAPS & CAP_VIDEO_OUT, 0);
        assert_eq!(DEFAULT_VIDEO_CAPS & CAP_CAST_CONNECT, 0);
        assert_eq!(DEFAULT_AUDIO_CAPS & CAP_CAST_CONNECT, 0);
        let ad = CastAdvertisement::new("Kitchen", "Cast Audio", "dev-audio", 8009)
            .with_capabilities(DEFAULT_AUDIO_CAPS);
        assert_eq!(ad.txt().ca, "201220");
    }

    #[test]
    fn subtypes_validate_deduplicate_and_format_domains() {
        let too_long = "A".repeat(63);
        let ad = CastAdvertisement::new("Living Room", "Chromecast", "dev-sub", 8009)
            .with_subtypes([
                "CC32E753",
                "cc32e753",
                "",
                "-bad",
                "bad-",
                "has_underscore",
                "has.dot",
                too_long.as_str(),
                "DEADBEEF",
            ]);
        assert_eq!(ad.subtypes(), &["CC32E753", "DEADBEEF"]);
        assert_eq!(
            ad.subtype_domains(),
            vec![
                "_CC32E753._sub._googlecast._tcp.local.",
                "_DEADBEEF._sub._googlecast._tcp.local.",
            ]
        );
    }

    #[cfg(feature = "mdns")]
    #[test]
    fn subtype_service_info_keeps_base_instance_name() {
        let ad = CastAdvertisement::new("Living Room", "Chromecast", "dev-sub", 8009)
            .with_subtypes(["CC32E753"]);
        let domains = ad.subtype_domains();
        let info = service_info_for(&ad, &domains[0]).unwrap();
        assert_eq!(info.get_type(), SERVICE_TYPE);
        assert_eq!(
            info.get_subtype().as_deref(),
            Some("_CC32E753._sub._googlecast._tcp.local.")
        );
        assert_eq!(info.get_fullname(), ad.fullname());
    }

    #[cfg(feature = "mdns")]
    #[test]
    fn mdns_responder_handles_single_and_multiple_subtypes_lifecycle() {
        let single = CastAdvertisement::new("Single", "Chromecast", "dev-single", 8009)
            .with_subtypes(["CC32E753"]);
        let mut responder = MdnsResponder::start(&single).unwrap();
        assert_eq!(responder.daemons.len(), 1);
        responder.stop();
        assert!(responder.daemons.is_empty());

        let multi = CastAdvertisement::new("Multi", "Chromecast", "dev-multi", 8009)
            .with_subtypes(["CC32E753", "DEADBEEF"]);
        let mut responder = MdnsResponder::start(&multi).unwrap();
        assert_eq!(responder.daemons.len(), 2);
        responder.stop();
        assert!(responder.daemons.is_empty());
    }

    #[cfg(feature = "mdns")]
    #[test]
    fn service_info_txt_order_is_deterministic_across_daemons() {
        let ad = CastAdvertisement::new("Living Room", "Chromecast", "dev-det", 8009)
            .with_subtypes(["CC32E753", "DEADBEEF"]);
        let domains = ad.subtype_domains();
        let a = service_info_for(&ad, &domains[0]).unwrap();
        let b = service_info_for(&ad, &domains[1]).unwrap();
        let a_keys: Vec<_> = a.get_properties().iter().map(|p| p.key()).collect();
        let b_keys: Vec<_> = b.get_properties().iter().map(|p| p.key()).collect();
        assert_eq!(a_keys, b_keys);
        assert_eq!(
            a_keys,
            vec!["ve", "md", "fn", "id", "cd", "ca", "bs", "st", "nf", "ic", "rs", "rm"]
        );
    }
}

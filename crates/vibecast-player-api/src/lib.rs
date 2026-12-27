//! The neutral API between the generic Cast receiver runtime and a concrete
//! player implementation.
//!
//! The receiver core (`vibecast-core`) drives playback purely through the
//! seams defined here — it hands media to a [`Player`] and registers
//! license, manifest and media proxy handlers through a [`ProxyRegistrar`] — without
//! depending on any particular player (the bundled Shaka bridge, a native
//! player, or a test double). This crate carries:
//!
//! - the WebSocket wire protocol ([`ServerMessage`] / [`ClientMessage`]),
//! - the [`Player`] command sink and [`ProxyRegistrar`] proxy seam,
//! - the proxy request/response contracts and typed [`RouteId`] selectors,
//! - manifest normalization and HTTP header filtering used by proxy handlers.

#![forbid(unsafe_code)]

pub mod headers;
pub mod manifest;
mod player;
pub mod protocol;
pub mod proxy;

pub use manifest::{
    append_segment_query, default_manifest_content_type, infer_manifest_kind,
    manifest_route_suffix, normalize_dash_with_query, normalize_manifest_bytes, proxy_hls_children,
    xml_within_limits, ManifestKind, NormalizedManifest,
};
pub use player::Player;
pub use protocol::{
    normalize_and_validate_registration, AppSettingsPayload, ClientMessage, DrmCapabilityPayload,
    DrmPayload, DrmSystem, InvalidRegistration, PlaybackMediaPayload, PlaybackStreamPayload,
    PlayerCapabilitiesPayload, PlayerCommand, PlayerRegistration, PlayerReport, ResolutionPayload,
    ServerMessage, SettingOptionPayload, SettingPayload, SettingsSnapshotMessage,
    SettingsUpdateResultMessage, SettingsUpdateStatus, SinkKindPayload, CLOSE_CODE_REJECTED,
    CLOSE_CODE_SUPERSEDED,
};
pub use proxy::{
    LicenseHandler, LicenseRequest, LicenseResponse, ManifestHandler, ManifestProxyRequest,
    ManifestProxyResponse, MediaHandler, MediaProxyMeta, MediaProxyRequest, MediaProxyResponse,
    ProxyError, ProxyRegistrar, ProxyResult, RouteId, RouteIdParseError, RouteKind,
};
pub use vibecast_net::with_missing_query;

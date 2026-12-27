#![forbid(unsafe_code)]
//! Audio output sinks (`Sonos`, `DLNA`, `AirPlay`, `mpv`, `command`, `browser`),
//! external volume mirroring, and LAN discovery for `vibecast`.

pub mod airplay;
pub mod browser;
pub mod command;
pub mod dacp;
pub mod discovery;
pub mod dlna;
pub mod mpv;
mod process;
pub mod sonos;
pub mod state;
pub mod upnp;
pub mod volume_mirror;

pub use airplay::{
    cliairplay_argv, dacp_identity, ffmpeg_pcm_argv_with_headers, parse_cliairplay_line,
    AirPlayOptions, AirPlayProtocol, AirPlaySink, AirPlayTarget,
};
pub use browser::{
    build_chrome_args, build_player_url, default_profile_dir, generate_auth_token,
    resolve_chrome_bin, validate_browser_config, BrowserConfig, BrowserSupervisor,
};
pub use command::{split_argv, CommandSink};
pub use dacp::{DacpAction, DacpServer};
pub use discovery::{
    discover_airplay, discover_dlna, discover_sonos, merge_services, parse_dlna_renderer,
    parse_sonos_zone_player, service_device_id, validate_description_location, AirPlayService,
    DiscoveredAirPlayDevice, DiscoveredDlnaDevice, DiscoveredSonosDevice,
};
pub use dlna::DlnaSink;
pub use mpv::MpvSink;
pub use sonos::SonosSink;
pub use state::{
    has_control_chars, is_trusted_loopback_origin, normalize_ip, sanitize_http_headers,
    sanitize_label, validate_clean_field, validate_sink_media_url,
    validate_sink_media_url_with_origins, validate_target_host, AudioBackend, PlaybackSnapshot,
    SinkDriver, SinkError, SinkMetadata,
};
pub use volume_mirror::{
    parse_pactl_mute, parse_pactl_volume, wrap_player_with_volume_mirror, BackendVolumeTarget,
    PulseVolumeTarget, VolumeTarget,
};

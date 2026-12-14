#![forbid(unsafe_code)]
//! Audio output sinks (`Sonos`, `DLNA`, `AirPlay`, `mpv`, `command`) and LAN
//! discovery for `vibecast` (parity with `cast-audio-receiver-lab`).

pub mod airplay;
pub mod command;
pub mod dacp;
pub mod discovery;
pub mod dlna;
pub mod mpv;
pub mod sonos;
pub mod state;
pub mod upnp;

pub use airplay::{
    cliairplay_argv, dacp_identity, ffmpeg_pcm_argv_with_headers, parse_cliairplay_line,
    AirPlayOptions, AirPlayProtocol, AirPlaySink, AirPlayTarget,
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
    is_trusted_loopback_origin, normalize_ip, sanitize_http_headers, validate_sink_media_url,
    validate_sink_media_url_with_origins, validate_target_host, AudioBackend, PlaybackSnapshot,
    SinkDriver, SinkMetadata,
};

#![forbid(unsafe_code)]
//! Shared SSRF-safe reverse proxy, HTTP/host validation, networking,
//! subprocess hygiene, and artwork helpers used across `vibecast` audio crates.

pub mod artwork;
pub mod http;
pub mod net;
pub mod process;
pub mod proxy;

pub use artwork::{
    build_artwork_http_client, embedded_bar_inset, prepare_square_artwork,
    prepare_square_artwork_checked, prepare_square_artwork_checked_with_client,
    prepare_square_artwork_with_policy, ArtworkHttpClient, ArtworkPrepOutcome,
};
pub use http::{
    apply_headers, format_ffmpeg_headers, origin_key, sanitize_http_headers,
    send_validated_request, validate_target_host, ProbeMode, ValidatedHttpResponse,
};
pub use net::{
    constant_time_eq, hosts_match_normalized, is_trusted_origin, is_trusted_parsed_origin,
    local_address_for, normalize_ip, parse_ip_ignoring_zone, same_origin_url, strip_host_brackets,
    GuardedListener, GuardedStream,
};
pub use process::{
    collect_stderr, confine_http, drain_capped, drain_tail_capped, strip_proxy_env,
    AUDIO_STREAM_DEMUXERS,
};
pub use proxy::{ProxyGrantGuard, SsrfSafeProxy};

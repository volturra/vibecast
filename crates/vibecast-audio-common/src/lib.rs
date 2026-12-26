#![forbid(unsafe_code)]
//! Helpers shared by the `vibecast` audio crates: SSRF-safe reverse proxy, HTTP and host
//! validation, networking, child-process environment and `stderr`, and artwork.

pub mod artwork;
pub mod http;
pub mod net;
pub mod process;
pub mod proxy;

pub use artwork::{
    prepare_square_artwork_with_policy, write_square_artwork, ArtworkError, ArtworkHttpClient,
    ARTWORK_MAX_PIXELS,
};
pub use http::{
    apply_headers, format_ffmpeg_headers, origin_key, parse_content_range, sanitize_http_headers,
    send_validated_request, validate_target_host, with_query, FetchError, OriginKey,
    TargetHostError, ValidatedHttpClient, ValidatedHttpResponse,
};
pub use net::{
    constant_time_eq, hosts_match_normalized, is_trusted_origin, is_trusted_parsed_origin,
    local_address_for, normalize_ip, parse_ip_ignoring_zone, same_origin_url, strip_host_brackets,
    GuardedListener, GuardedStream,
};
pub use process::{
    collect_stderr, confine_http, drain_capped, drain_tail_capped, http_proxy_for, redact_urls,
    strip_proxy_env, AUDIO_STREAM_DEMUXERS, PROXIED_PROTOCOLS, REDACTED_URL,
};
pub use proxy::{
    could_be_manifest_prefix, dash_xml_within_limits, manifest_header_or_ext, starts_like_manifest,
    strip_bom_and_ws, AudioStream, ManifestError, ProxyGrantGuard, SsrfSafeProxy, MAX_URL_BYTES,
    PROXY_READ_TIMEOUT, SNIFF_WINDOW_BYTES,
};

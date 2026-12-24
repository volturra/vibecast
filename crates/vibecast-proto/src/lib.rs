//! CastV2 protobuf types and length-prefixed message framing.
//!
//! The protobuf types are generated at build time from `proto/cast_channel.proto`
//! by `protox` + `prost` (see `build.rs`). Framing helpers live in `framing`.

#![forbid(unsafe_code)]

/// Generated CastV2 protobuf types (`package cast_channel`).
pub mod cast_channel {
    include!(concat!(env!("OUT_DIR"), "/cast_channel.rs"));
}

mod framing;

/// CastV2 transport-level namespace for device authentication.
pub const DEVICE_AUTH_NAMESPACE: &str = "urn:x-cast:com.google.cast.tp.deviceauth";

pub use cast_channel::{
    AuthChallenge, AuthError, AuthResponse, CastMessage, DeviceAuthMessage, HashAlgorithm,
    SignatureAlgorithm,
};
pub use framing::{
    decode_frame, encode_frame, parse_frame, CastCodec, FramingError, MAX_MESSAGE_SIZE,
};

//! Cast device-authentication material and TLS certificate handling.
//!
//! - [`CertificateStore`] loads the manifest JSON and selects the active
//!   [`CertificateBundle`], rotating as certificates expire.
//! - [`build_auth_response`] / [`build_auth_error`] build the binary
//!   `DeviceAuthMessage` for the deviceauth namespace (static signatures);
//!   [`answer_challenge`] picks one for a sender's challenge.
//! - [`CertResolver`] / [`server_config`] provide a rustls TLS server config
//!   with lock-free, hot-swappable certificates.

#![forbid(unsafe_code)]

mod auth;
mod bundle;
mod error;
mod store;
mod tls;
mod token;

#[cfg(test)]
mod tests;

pub use auth::{answer_challenge, build_auth_error, build_auth_response, parse_challenge};
pub use bundle::{now_unix, sha256_hex, CertificateBundle};
pub use error::SecurityError;
pub use store::{CertificateStore, ROTATE_BEFORE_EXPIRY_SECS};
pub use tls::{server_config, server_config_for_bundle, CertResolver};
pub use token::{normalize_bearer_token, TokenError};

// Re-export the deviceauth enums so callers configure auth without depending on
// vibecast-proto directly.
pub use vibecast_proto::cast_channel::auth_error::ErrorType as AuthErrorType;
pub use vibecast_proto::{HashAlgorithm, SignatureAlgorithm};

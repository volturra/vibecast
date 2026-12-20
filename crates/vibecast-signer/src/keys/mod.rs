//! Private-key, TLS certificate PEM, bearer-token, and ADB bootstrap helpers.

mod adb;
mod spki;
mod store;

pub use adb::{bootstrap_adb_key, DEFAULT_CAST_SHELL_CONF_PATH};
pub(crate) use spki::key_spki_sha256_bytes;
pub use spki::{
    cert_spki_sha256, encode_pem, ensure_key_matches_cert, key_spki_sha256, KeyBootstrapReport,
};
pub(crate) use store::write_cert_pem_atomic_with_expected_spki;
pub use store::{
    extract_pkcs8_key_from_cast_shell_conf, load_or_create_token_file, write_bytes_atomic,
    write_cert_pem_atomic, CertSyncReport,
};

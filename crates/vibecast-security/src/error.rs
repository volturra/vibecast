//! Error type for certificate loading and TLS setup.

impl From<serde_json::Error> for SecurityError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json {
            line: error.line(),
            column: error.column(),
        }
    }
}

/// Errors raised while loading certificate material or configuring TLS.
#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    /// Reading the manifest file failed.
    #[error("manifest i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// The manifest was not valid JSON of the expected shape. Only the position
    /// is kept: `serde_json` quotes the offending value, which may be a key.
    #[error("manifest JSON is invalid at line {line}, column {column}")]
    Json {
        /// Line of the error, starting at 1.
        line: usize,
        /// Column of the error.
        column: usize,
    },
    /// A manifest field was missing, empty, or otherwise invalid.
    #[error("manifest field `{field}` invalid: {reason}")]
    Manifest {
        /// The offending field name.
        field: &'static str,
        /// Why it was rejected.
        reason: String,
    },
    /// A base64 value in the manifest could not be decoded.
    #[error("invalid base64 in `{field}`: {source}")]
    Base64 {
        /// The offending field name.
        field: &'static str,
        /// The underlying decode error.
        #[source]
        source: base64::DecodeError,
    },
    /// A certificate could not be parsed, or is outside its validity window.
    #[error("invalid certificate in `{field}`: {reason}")]
    Cert {
        /// The offending field name.
        field: &'static str,
        /// Why it was rejected.
        reason: String,
    },
    /// The manifest contains no certificate valid at the current time.
    #[error("no currently valid certificate in manifest")]
    NoValidCert,
    /// TLS configuration (key loading, provider setup) failed.
    #[error("tls configuration error: {0}")]
    Tls(String),
}

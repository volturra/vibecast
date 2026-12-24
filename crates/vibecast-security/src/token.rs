//! Bearer tokens for the services that supply device-auth signatures.

/// Why a bearer token was rejected. Each variant names the token's source, never
/// the token.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// Nothing but whitespace.
    #[error("{0} is empty")]
    Empty(String),
    /// A control character inside the token.
    #[error("{0} contains invalid control characters")]
    ControlCharacters(String),
}

/// Normalize a bearer token by trimming surrounding whitespace, stripping a
/// leading UTF-8 BOM (`\u{feff}`), trimming again, and rejecting empty values
/// or embedded control characters.
pub fn normalize_bearer_token(
    raw: &str,
    source_label: impl std::fmt::Display,
) -> Result<String, TokenError> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(TokenError::Empty(source_label.to_string()));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(TokenError::ControlCharacters(source_label.to_string()));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::normalize_bearer_token;

    #[test]
    fn normalize_bearer_token_trims_and_strips_bom() {
        assert_eq!(
            normalize_bearer_token("  \u{feff}  my-secret-token\r\n", "token file").unwrap(),
            "my-secret-token"
        );
        assert_eq!(
            normalize_bearer_token("\u{feff}abc", "bearer_token").unwrap(),
            "abc"
        );
    }

    #[test]
    fn normalize_bearer_token_rejects_empty_and_control_chars() {
        assert_eq!(
            normalize_bearer_token("   \u{feff}\r\n ", "token file x")
                .unwrap_err()
                .to_string(),
            "token file x is empty"
        );
        assert_eq!(
            normalize_bearer_token("bad\x00token\n", "bearer_token")
                .unwrap_err()
                .to_string(),
            "bearer_token contains invalid control characters"
        );
        assert_eq!(
            normalize_bearer_token("bad\x1btoken", "bearer_token")
                .unwrap_err()
                .to_string(),
            "bearer_token contains invalid control characters"
        );
    }
}

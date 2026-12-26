//! What the command-line bindings share: the default data directory, and flags
//! that override the config file.

use std::path::PathBuf;

use crate::config::{AuthProviderKind, Config};

/// `$HOME/.vibecast`, or `None` without a home directory.
#[must_use]
pub fn default_data_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty())?;
    Some(PathBuf::from(home).join(".vibecast"))
}

/// Values from the command line. Each one that is set replaces the matching
/// setting of a [`Config`].
#[derive(Debug, Clone, Default)]
pub struct ConfigOverrides {
    /// `[device].model`
    pub model: Option<String>,
    /// `[network].bind_host`
    pub bind_host: Option<String>,
    /// `[network].player_port`
    pub player_port: Option<u16>,
    /// `[auth].provider`
    pub auth_provider: Option<AuthProviderKind>,
    /// `[auth].url`
    pub auth_url: Option<String>,
    /// `[auth].tls_key`
    pub auth_tls_key: Option<String>,
    /// `[auth].token_file`
    pub auth_token_file: Option<String>,
    /// `[auth].allow_cert_mismatch`, which this can only turn on.
    pub auth_allow_cert_mismatch: bool,
}

impl ConfigOverrides {
    /// Whether any external-bridge CLI flag is set (requiring `provider = "external"`).
    #[must_use]
    pub fn has_external_auth(&self) -> bool {
        self.auth_url.is_some()
            || self.auth_tls_key.is_some()
            || self.auth_token_file.is_some()
            || self.auth_allow_cert_mismatch
    }

    /// Put the values into `config`.
    pub fn apply(self, config: &mut Config) {
        fn set<T>(target: &mut T, value: Option<T>) {
            if let Some(value) = value {
                *target = value;
            }
        }
        set(&mut config.device.model, self.model);
        set(&mut config.network.bind_host, self.bind_host);
        set(&mut config.network.player_port, self.player_port);
        set(&mut config.auth.provider, self.auth_provider);
        set(&mut config.auth.url, self.auth_url.map(Some));
        set(&mut config.auth.tls_key, self.auth_tls_key.map(Some));
        set(&mut config.auth.token_file, self.auth_token_file.map(Some));
        config.auth.allow_cert_mismatch |= self.auth_allow_cert_mismatch;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_values_that_are_set_replace_settings() {
        let mut config = Config::default();
        config.auth.url = Some("http://127.0.0.1:1".into());
        config.auth.allow_cert_mismatch = true;
        ConfigOverrides {
            model: Some("TV".into()),
            player_port: Some(9010),
            ..ConfigOverrides::default()
        }
        .apply(&mut config);
        assert_eq!(config.device.model, "TV");
        assert_eq!(config.network.player_port, 9010);
        assert_eq!(
            config.network.bind_host,
            Config::default().network.bind_host
        );
        assert_eq!(config.auth.url.as_deref(), Some("http://127.0.0.1:1"));
        assert!(config.auth.allow_cert_mismatch);
    }
}

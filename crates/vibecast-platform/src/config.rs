//! Typed receiver configuration.
//!
//! serde derives handle validation: `#[serde(default)]` gives per-field
//! fallbacks (a missing file or key uses the Chromecast-like defaults) and
//! `deny_unknown_fields` rejects unknown keys with clear errors.
//!
//! This is the canonical settings type shared by every platform binding. The
//! desktop CLI populates it from `config.toml` via [`Config::load`]; other
//! frontends (e.g. the Android FFI) build it programmatically.

use std::path::Path;

use serde::{Deserialize, Serialize};
use vibecast_discovery::DeviceCapabilities;

const CONFIG_FILE: &str = "config.toml";

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Linux; Android 11.0; Build/RQ1A.210105.003) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.0 Safari/537.36 \
CrKey/1.56.500000 DeviceType/AndroidTV";

/// Failure loading `config.toml`.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The config file could not be read.
    #[error("reading {path}")]
    Read {
        /// Config file path.
        path: String,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// The config file was not valid TOML / violated the schema.
    #[error("parsing {path}: {reason}")]
    Parse {
        /// Config file path.
        path: String,
        /// Where and why, without the file's text: it may hold a misplaced secret.
        reason: String,
    },
}

/// Describe a TOML error without the source line and values that its own text quotes.
pub fn describe_toml_error(error: &toml::de::Error, text: &str) -> String {
    let start = error.span().map_or(0, |span| span.start);
    let line = text.bytes().take(start).filter(|&b| b == b'\n').count() + 1;
    let names_keys_only = ["missing field", "unknown field", "duplicate key"]
        .iter()
        .any(|prefix| error.message().starts_with(prefix));
    let what = if names_keys_only {
        error.message().to_owned()
    } else {
        // The part after this names what is allowed, not what was found.
        match error.message().rsplit_once(", expected ") {
            Some((_, expected)) => format!("invalid TOML or value, expected {expected}"),
            None => "invalid TOML or value".to_owned(),
        }
    };
    format!("line {line}: {what}")
}

/// Top-level receiver configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Device identity + display + eureka capabilities.
    pub device: DeviceConfig,
    /// Network binding, ports, and timeouts.
    pub network: NetworkConfig,
    /// Initial volume.
    pub volume: VolumeConfig,
    /// Cast firmware identity + streaming-API capabilities.
    pub cast: CastConfig,
    /// Cast device-authentication / TLS identity provider configuration.
    pub auth: AuthConfig,
}

/// `[auth].provider` backend selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthProviderKind {
    /// Static manifest (`certs.json`) with pre-signed entries (default).
    #[default]
    Manifest,
    /// External loopback HTTP identity + challenge-signing bridge.
    External,
}

/// `[auth]` section.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Identity provider backend (`"manifest"` or `"external"`).
    pub provider: AuthProviderKind,
    /// Loopback HTTP base URL for `provider = "external"` (e.g. `http://127.0.0.1:8011`).
    pub url: Option<String>,
    /// Local PEM private-key path matching the external TLS cert (relative paths
    /// resolve from the data dir). Required unless the bridge sends `tls_key_pem`
    /// (`vibecast-signer` does not); accepting `tls_key_pem` requires `token_file`.
    pub tls_key: Option<String>,
    /// File holding the shared bearer token sent to the external bridge
    /// (relative paths resolve from the data dir).
    pub token_file: Option<String>,
    /// Allow signing when the receiver TLS cert differs from the signer's peer cert.
    pub allow_cert_mismatch: bool,
}

impl AuthConfig {
    /// Whether any external-bridge option is set (requiring `provider = "external"`).
    #[must_use]
    pub fn has_external_fields(&self) -> bool {
        self.url.is_some()
            || self.tls_key.is_some()
            || self.token_file.is_some()
            || self.allow_cert_mismatch
    }
}

/// `[device]` section.
///
/// Each player supplies its own name (vibecast appends `[vibecast]`) and
/// capabilities (including max resolution) when it registers, so neither is
/// configured here.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceConfig {
    /// Default device model, for players that do not report their own.
    pub model: String,
    /// Manufacturer reported in eureka_info.
    pub manufacturer: String,
    /// Locale reported in eureka_info.
    pub locale: String,
    /// Country code reported in eureka_info.
    pub country_code: String,
    /// Certificate bundle path (relative paths resolve from the data dir).
    /// [`run`](crate::run) ignores this field and reads
    /// [`PlatformInputs::certs_path`](crate::PlatformInputs::certs_path); bindings
    /// that use `device.certs` must resolve it into `PlatformInputs::certs_path`.
    pub certs: String,
    /// Eureka device-capability flags (reused from the discovery crate).
    /// `display_supported` has no effect: the kind of each player decides it.
    pub capabilities: DeviceCapabilities,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            model: "Chromecast".into(),
            manufacturer: "Google Inc.".into(),
            locale: "en-US".into(),
            country_code: "US".into(),
            certs: "certs.json".into(),
            capabilities: DeviceCapabilities::default(),
        }
    }
}

/// `[network]` section.
///
/// Each per-player receiver binds OS-assigned ports (the CastV2 one is advertised
/// over mDNS), so only the shared player-bridge port is configured here.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Host/interface to bind all listeners to.
    pub bind_host: String,
    /// Player bridge port (players connect here to register).
    pub player_port: u16,
    /// HTTP client timeout (seconds). The default replaces a value below 0.001;
    /// the maximum is 24 hours.
    pub http_timeout: f64,
    /// Certificate-rotation poll interval (seconds). The default replaces a value
    /// below 1, so this cannot turn polling off; the maximum is 1800.
    pub cert_rotation_poll: f64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            bind_host: "0.0.0.0".into(),
            player_port: 8010,
            http_timeout: vibecast_sdk::AppContext::DEFAULT_HTTP_TIMEOUT.as_secs_f64(),
            cert_rotation_poll: 60.0,
        }
    }
}

/// `[volume]` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VolumeConfig {
    /// Initial level in `[0.0, 1.0]`. The default replaces a value outside it, here
    /// and in `step_interval`.
    pub level: f64,
    /// Whether the receiver starts muted.
    pub muted: bool,
    /// Volume step granularity in `[0.0, 1.0]`.
    pub step_interval: f64,
}

impl Default for VolumeConfig {
    fn default() -> Self {
        Self {
            level: 1.0,
            muted: false,
            step_interval: 0.05,
        }
    }
}

/// `[cast]` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CastConfig {
    /// Firmware build version reported in eureka_info.
    pub build_version: String,
    /// Firmware build revision reported in eureka_info.
    pub build_revision: String,
    /// User-Agent apps send to streaming APIs.
    pub user_agent: String,
    /// Capabilities sent in the `CAST-DEVICE-CAPABILITIES` HTTP header.
    pub device_capabilities: CastDeviceCapabilities,
}

impl Default for CastConfig {
    fn default() -> Self {
        Self {
            build_version: vibecast_discovery::DEFAULT_BUILD_VERSION.into(),
            build_revision: vibecast_discovery::DEFAULT_BUILD_REVISION.into(),
            user_agent: DEFAULT_USER_AGENT.into(),
            device_capabilities: CastDeviceCapabilities::default(),
        }
    }
}

/// `[cast.device_capabilities]` — the streaming-API capability header.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CastDeviceCapabilities {
    /// Display output supported. Has no effect in the config: the kind of each
    /// player (video or audio) decides it.
    pub display_supported: bool,
    /// Hi-res audio supported.
    pub hi_res_audio_supported: bool,
    /// Remote-control input supported.
    pub remote_control_input_supported: bool,
    /// Touch input supported.
    pub touch_input_supported: bool,
}

impl Default for CastDeviceCapabilities {
    fn default() -> Self {
        Self {
            display_supported: true,
            hi_res_audio_supported: false,
            remote_control_input_supported: true,
            touch_input_supported: false,
        }
    }
}

impl CastDeviceCapabilities {
    /// The compact JSON value for the `CAST-DEVICE-CAPABILITIES` header.
    #[must_use]
    pub fn header_value(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

impl Config {
    /// Load `{data_dir}/config.toml`. A missing file yields all defaults.
    pub fn load(data_dir: &Path) -> Result<Self, ConfigError> {
        let path = data_dir.join(CONFIG_FILE);
        match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).map_err(|source| ConfigError::Parse {
                path: path.display().to_string(),
                reason: describe_toml_error(&source, &text),
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Read {
                path: path.display().to_string(),
                source,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_all_defaults() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.device.model, "Chromecast");
        assert_eq!(config.network.player_port, 8010);
        assert_eq!(config.volume.level, 1.0);
        assert!(config.cast.user_agent.contains("CrKey"));
        assert!(!config.device.capabilities.cast_connect_supported);
    }

    #[test]
    fn partial_config_overrides_only_named_fields() {
        let config: Config = toml::from_str(
            r#"
            [device]
            model = "Nest Hub"
            [device.capabilities]
            multizone_supported = false
            [network]
            player_port = 9010
            "#,
        )
        .unwrap();
        assert_eq!(config.device.model, "Nest Hub");
        assert_eq!(config.device.manufacturer, "Google Inc."); // default preserved
        assert!(!config.device.capabilities.multizone_supported); // overridden
        assert!(!config.device.capabilities.cast_connect_supported); // default preserved
        assert_eq!(config.network.player_port, 9010);
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        assert!(toml::from_str::<Config>("[bogus]\nx = 1\n").is_err());
    }

    #[test]
    fn a_parse_error_names_the_line_but_quotes_nothing() {
        let dir = std::env::temp_dir().join(format!("vibecast-config-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        for (text, expected) in [
            ("[auth]\ntoken = hunter2\n", "line 2: "),
            (
                "[network]\nplayer_port = \"hunter2\"\n",
                "line 2: invalid TOML or value, expected u16",
            ),
            ("[auth]\nprovider = \"hunter2\"\n", "`external`"),
            (
                "\n[auth]\npassword = \"hunter2\"\n",
                "line 3: unknown field `password`",
            ),
        ] {
            std::fs::write(dir.join("config.toml"), text).unwrap();
            let error = Config::load(&dir).unwrap_err();
            let shown = format!("{error} {error:?}");
            assert!(shown.contains(expected), "{shown}");
            assert!(!shown.contains("hunter2"), "{shown}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cast_capabilities_header_is_compact_json() {
        let header = CastDeviceCapabilities::default().header_value();
        assert_eq!(
            header,
            r#"{"display_supported":true,"hi_res_audio_supported":false,"remote_control_input_supported":true,"touch_input_supported":false}"#
        );
    }

    #[test]
    fn auth_config_defaults_and_parses_external_provider() {
        let default_cfg: Config = toml::from_str("").unwrap();
        assert_eq!(default_cfg.auth.provider, AuthProviderKind::Manifest);
        assert_eq!(default_cfg.auth.url, None);
        assert_eq!(default_cfg.auth.tls_key, None);
        assert_eq!(default_cfg.auth.token_file, None);
        assert!(!default_cfg.auth.allow_cert_mismatch);

        let ext_cfg: Config = toml::from_str(
            r#"
            [auth]
            provider = "external"
            url = "http://127.0.0.1:8011"
            tls_key = "key.pem"
            token_file = "signer.token"
            allow_cert_mismatch = true
            "#,
        )
        .unwrap();
        assert_eq!(ext_cfg.auth.provider, AuthProviderKind::External);
        assert_eq!(ext_cfg.auth.url.as_deref(), Some("http://127.0.0.1:8011"));
        assert_eq!(ext_cfg.auth.tls_key.as_deref(), Some("key.pem"));
        assert_eq!(ext_cfg.auth.token_file.as_deref(), Some("signer.token"));
        assert!(ext_cfg.auth.allow_cert_mismatch);

        assert!(toml::from_str::<Config>("[auth]\nprovider = \"bogus\"\n").is_err());
    }
}

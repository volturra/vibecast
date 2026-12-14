//! Configuration schema and secret/path resolution for `vibecast-audio-daemon`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use serde::Deserialize;
use vibecast_platform::{
    AuthConfig, CastConfig, Config, DeviceConfig, NetworkConfig, VolumeConfig,
};
use vibecast_processor_ffmpeg::FfmpegProcessorConfig;
use vibecast_sinks_audio::AirPlayProtocol;

fn default_true() -> bool {
    true
}

fn default_ffmpeg_bin() -> String {
    "ffmpeg".to_string()
}

fn default_mpv_bin() -> String {
    "mpv".to_string()
}

fn default_cliairplay_bin() -> String {
    "cliairplay".to_string()
}

fn default_bind_host() -> String {
    "0.0.0.0".to_string()
}

fn default_max_media_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_prepare_timeout_secs() -> u64 {
    90
}

fn default_airplay_port() -> u16 {
    7000
}

/// `[processor]` configuration driving [`vibecast_processor_ffmpeg::FfmpegAudioProcessor`].
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessorConfig {
    /// Enable the FFmpeg audio processor stage + internal HTTP relay (default `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Path or binary name of `ffmpeg` (default `"ffmpeg"`).
    #[serde(default = "default_ffmpeg_bin")]
    pub ffmpeg_bin: String,
    /// Host/interface the HTTP relay binds to (default `"0.0.0.0"`).
    #[serde(default = "default_bind_host")]
    pub bind_host: String,
    /// Explicit LAN IP or hostname advertised in relay URLs (optional).
    pub public_host: Option<String>,
    /// Fixed HTTP relay TCP port (`0` selects an ephemeral port).
    pub relay_port: u16,
    /// Maximum finite prepared audio file size in bytes (default 64 MiB).
    #[serde(default = "default_max_media_bytes")]
    pub max_media_bytes: u64,
    /// Preparation timeout in seconds (default 90).
    #[serde(default = "default_prepare_timeout_secs")]
    pub prepare_timeout_secs: u64,
    /// Allow `ffmpeg` preparation against loopback URLs (default `false`).
    pub allow_loopback_sources: bool,
}

impl Default for ProcessorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ffmpeg_bin: default_ffmpeg_bin(),
            bind_host: default_bind_host(),
            public_host: None,
            relay_port: 0,
            max_media_bytes: default_max_media_bytes(),
            prepare_timeout_secs: default_prepare_timeout_secs(),
            allow_loopback_sources: false,
        }
    }
}

impl ProcessorConfig {
    /// Convert into [`FfmpegProcessorConfig`].
    #[must_use]
    pub fn to_ffmpeg_config(&self) -> FfmpegProcessorConfig {
        FfmpegProcessorConfig {
            ffmpeg_bin: self.ffmpeg_bin.clone(),
            bind_host: self.bind_host.clone(),
            public_host: self.public_host.clone(),
            relay_port: self.relay_port,
            max_media_bytes: self.max_media_bytes.max(1024),
            prepare_timeout: Duration::from_secs(self.prepare_timeout_secs.max(5)),
            allow_loopback_sources: self.allow_loopback_sources,
        }
    }
}

/// One `[[sinks]]` entry selecting a concrete audio backend.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SinkEntry {
    /// Local or networked `mpv` JSON-IPC player.
    Mpv {
        id: String,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        model: Option<String>,
        #[serde(default = "default_mpv_bin")]
        mpv_bin: String,
        #[serde(default)]
        extra_args: Vec<String>,
    },
    /// Generic subprocess command sink using `{url}` (and optional `{start_time}`).
    Command {
        id: String,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        model: Option<String>,
        command: String,
    },
    /// Direct Sonos UPnP speaker (`http://{host}:1400`).
    Sonos {
        id: String,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        model: Option<String>,
        host: String,
    },
    /// Generic UPnP DLNA MediaRenderer referenced by its device description XML URL.
    Dlna {
        id: String,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        model: Option<String>,
        description_url: String,
    },
    /// AirPlay / RAOP target driven via `cliairplay` + `ffmpeg` PCM + DACP.
    Airplay {
        id: String,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        model: Option<String>,
        host: String,
        #[serde(default = "default_airplay_port")]
        port: u16,
        #[serde(default)]
        protocol: AirPlayProtocol,
        device_id: Option<String>,
        credentials: Option<String>,
        credentials_file: Option<String>,
        legacy_secret: Option<String>,
        legacy_secret_file: Option<String>,
        password: Option<String>,
        password_file: Option<String>,
        interface: Option<String>,
        #[serde(default = "default_cliairplay_bin")]
        cliairplay_bin: String,
        #[serde(default = "default_ffmpeg_bin")]
        ffmpeg_bin: String,
        latency_ms: Option<u32>,
        persistent_stream: Option<bool>,
    },
}

impl SinkEntry {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Mpv { id, .. }
            | Self::Command { id, .. }
            | Self::Sonos { id, .. }
            | Self::Dlna { id, .. }
            | Self::Airplay { id, .. } => id,
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Mpv { name, .. }
            | Self::Command { name, .. }
            | Self::Sonos { name, .. }
            | Self::Dlna { name, .. }
            | Self::Airplay { name, .. } => name,
        }
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        match self {
            Self::Mpv { enabled, .. }
            | Self::Command { enabled, .. }
            | Self::Sonos { enabled, .. }
            | Self::Dlna { enabled, .. }
            | Self::Airplay { enabled, .. } => *enabled,
        }
    }
}

/// Top-level TOML configuration for `vibecast-audio-daemon`.
///
/// Extends [`vibecast_platform::Config`] with `[processor]` and `[[sinks]]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AudioDaemonConfig {
    pub device: DeviceConfig,
    pub network: NetworkConfig,
    pub volume: VolumeConfig,
    pub cast: CastConfig,
    pub auth: AuthConfig,
    pub processor: ProcessorConfig,
    pub sinks: Vec<SinkEntry>,
}

impl AudioDaemonConfig {
    /// Load explicit `--config <path>` (fails if missing), or probe
    /// `{data_dir}/config.audio.toml` then `{data_dir}/config.toml` (falling
    /// back to defaults when neither exists).
    pub fn load(explicit_path: Option<&Path>, data_dir: &Path) -> anyhow::Result<Self> {
        let path: Option<PathBuf> = match explicit_path {
            Some(p) => {
                if !p.exists() {
                    bail!("config file not found: {}", p.display());
                }
                Some(p.to_path_buf())
            }
            None => {
                let audio_toml = data_dir.join("config.audio.toml");
                let base_toml = data_dir.join("config.toml");
                if audio_toml.exists() {
                    Some(audio_toml)
                } else if base_toml.exists() {
                    Some(base_toml)
                } else {
                    None
                }
            }
        };

        let Some(path) = path else {
            return Ok(Self::default());
        };
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("reading config {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("parsing config {}", path.display()))
    }

    /// Extract the core [`vibecast_platform::Config`] subset.
    #[must_use]
    pub fn to_platform_config(&self) -> Config {
        Config {
            device: self.device.clone(),
            network: self.network.clone(),
            volume: self.volume.clone(),
            cast: self.cast.clone(),
            auth: self.auth.clone(),
        }
    }

    /// Validate sink IDs, target fields, and secret options before startup.
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut seen_ids = HashSet::new();
        for sink in &self.sinks {
            let id = sink.id().trim();
            let name = sink.name().trim();
            if id.is_empty() || has_control_chars(id) {
                bail!("invalid sink id {:?}: must be non-empty without control characters", sink.id());
            }
            if name.is_empty() || has_control_chars(name) {
                bail!("invalid sink name for id {id:?}");
            }
            if !seen_ids.insert(id.to_string()) {
                bail!("duplicate sink id: {id:?}");
            }
            match sink {
                SinkEntry::Command { command, .. } => {
                    if !command.contains("{url}") {
                        bail!("command sink {id:?} must include a {{url}} placeholder");
                    }
                }
                SinkEntry::Sonos { host, .. } => {
                    let h = host.trim();
                    if h.is_empty() || h.chars().any(char::is_whitespace) {
                        bail!("sonos sink {id:?} has invalid host {host:?}");
                    }
                }
                SinkEntry::Dlna {
                    description_url, ..
                } => {
                    let u = description_url.trim();
                    if !(u.starts_with("http://") || u.starts_with("https://")) {
                        bail!("dlna sink {id:?} description_url must be http(s): {description_url:?}");
                    }
                }
                SinkEntry::Airplay {
                    host,
                    port,
                    credentials,
                    credentials_file,
                    legacy_secret,
                    legacy_secret_file,
                    password,
                    password_file,
                    ..
                } => {
                    let h = host.trim();
                    if h.is_empty() || h.chars().any(char::is_whitespace) {
                        bail!("airplay sink {id:?} has invalid host {host:?}");
                    }
                    if *port == 0 {
                        bail!("airplay sink {id:?} port must be >= 1");
                    }
                    check_secret_pair(id, "credentials", credentials.as_deref(), credentials_file.as_deref())?;
                    check_secret_pair(id, "legacy_secret", legacy_secret.as_deref(), legacy_secret_file.as_deref())?;
                    check_secret_pair(id, "password", password.as_deref(), password_file.as_deref())?;
                }
                SinkEntry::Mpv { .. } => {}
            }
        }
        Ok(())
    }
}

fn check_secret_pair(
    sink_id: &str,
    field: &str,
    inline_val: Option<&str>,
    file_val: Option<&str>,
) -> anyhow::Result<()> {
    if inline_val.is_some_and(|s| !s.is_empty()) && file_val.is_some_and(|s| !s.is_empty()) {
        bail!("airplay sink {sink_id:?}: specify only one of `{field}` or `{field}_file`");
    }
    Ok(())
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Resolve an optional inline secret or file-backed secret (relative paths resolve
/// against `data_dir`).
pub async fn resolve_secret(
    sink_id: &str,
    field: &str,
    inline_val: Option<&str>,
    file_path: Option<&str>,
    data_dir: &Path,
) -> anyhow::Result<Option<String>> {
    if let Some(val) = inline_val.filter(|s| !s.is_empty()) {
        return Ok(Some(val.to_string()));
    }
    let Some(rel_or_abs) = file_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let resolved = vibecast_platform::resolve_path(data_dir, Path::new(rel_or_abs));
    let raw = tokio::fs::read_to_string(&resolved).await.with_context(|| {
        format!(
            "reading `{field}_file` for sink {sink_id:?} from {}",
            resolved.display()
        )
    })?;
    let trimmed = raw.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        bail!(
            "`{field}_file` for sink {sink_id:?} ({}) is empty",
            resolved.display()
        );
    }
    Ok(Some(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_sink_variants_and_processor_and_auth() {
        let raw = r#"
[device]
model = "Cast Audio Lab"

[auth]
provider = "external"
url = "http://127.0.0.1:8011"
tls_key = "device.key.pem"
token_file = "signer.token"
allow_cert_mismatch = true

[processor]
enabled = true
relay_port = 8099

[[sinks]]
type = "mpv"
id = "mpv-desk"
name = "Desk Speakers"
extra_args = ["--audio-device=auto"]

[[sinks]]
type = "sonos"
id = "sonos-office"
name = "Office"
host = "192.168.1.41"

[[sinks]]
type = "dlna"
id = "dlna-denon"
name = "Living Room AVR"
description_url = "http://192.168.1.42:49152/desc.xml"

[[sinks]]
type = "command"
id = "cmd-pipe"
name = "Custom Pipe"
command = "ffplay -nodisp -autoexit {url}"

[[sinks]]
type = "airplay"
id = "airplay-homepod"
name = "HomePod"
host = "192.168.1.50"
port = 7000
protocol = "airplay2"
credentials_file = "homepod.creds"
latency_ms = 600
persistent_stream = true
"#;
        let cfg: AudioDaemonConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.sinks.len(), 5);
        assert_eq!(cfg.processor.relay_port, 8099);
        assert_eq!(
            cfg.auth.provider,
            vibecast_platform::AuthProviderKind::External
        );
    }

    #[test]
    fn rejects_duplicate_sink_ids_and_conflicting_secrets() {
        let dup = r#"
[[sinks]]
type = "sonos"
id = "dup"
name = "A"
host = "192.168.1.10"

[[sinks]]
type = "sonos"
id = "dup"
name = "B"
host = "192.168.1.11"
"#;
        let cfg: AudioDaemonConfig = toml::from_str(dup).unwrap();
        assert!(cfg.validate().is_err());

        let conflict = r#"
[[sinks]]
type = "airplay"
id = "ap"
name = "Ap"
host = "192.168.1.12"
credentials = "abc"
credentials_file = "creds.txt"
"#;
        let cfg2: AudioDaemonConfig = toml::from_str(conflict).unwrap();
        assert!(cfg2.validate().is_err());
    }

    #[tokio::test]
    async fn resolves_relative_secret_file() {
        let dir = tempfile::tempdir().unwrap();
        let secret_path = dir.path().join("ap.creds");
        std::fs::write(&secret_path, "deadbeefcafe\n").unwrap();
        let val = resolve_secret("ap", "credentials", None, Some("ap.creds"), dir.path())
            .await
            .unwrap();
        assert_eq!(val.as_deref(), Some("deadbeefcafe"));
    }
}

//! Configuration schema and secret/path resolution for `vibecast-audio-daemon`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use serde::Deserialize;
use vibecast_platform::{
    AuthConfig, CastConfig, Config, DeviceConfig, NetworkConfig, VolumeConfig,
};
use vibecast_player_api::protocol::{MAX_PLAYER_ID_LEN, MAX_PLAYER_LABEL_LEN};
use vibecast_processor_ffmpeg::FfmpegProcessorConfig;
use vibecast_sinks_audio::{validate_target_host, AirPlayProtocol, CommandSink};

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

fn default_airplay_port() -> u16 {
    7000
}

/// `[processor]` configuration driving [`vibecast_processor_ffmpeg::FfmpegAudioProcessor`].
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessorConfig {
    /// Enable the FFmpeg audio processor stage + internal HTTP relay (default `true`).
    pub enabled: bool,
    /// Path or binary name of `ffmpeg` (default `"ffmpeg"`).
    pub ffmpeg_bin: String,
    /// Host/interface the HTTP relay binds to (default `"0.0.0.0"`).
    pub bind_host: String,
    /// Explicit LAN IP or hostname advertised in relay URLs (optional).
    pub public_host: Option<String>,
    /// Fixed HTTP relay TCP port (`0` selects an ephemeral port).
    pub relay_port: u16,
    /// Maximum finite prepared audio file size in bytes (default 64 MiB, at
    /// least 1024). A larger track is refused. All files together may take eight
    /// times as much, or 512 MiB if that is more.
    pub max_media_bytes: u64,
    /// Limit in seconds for the download of a track, and again for its conversion
    /// (default 90, at least 5).
    pub prepare_timeout_secs: u64,
    /// Allow loopback URLs in media (default `false`): `ffmpeg` preparation, the
    /// receiver's own check, its manifest and license proxies, and the local sinks.
    /// Has no effect unless `enabled` is true.
    pub allow_loopback_sources: bool,
}

impl Default for ProcessorConfig {
    fn default() -> Self {
        let defaults = FfmpegProcessorConfig::default();
        Self {
            enabled: true,
            ffmpeg_bin: defaults.ffmpeg_bin,
            bind_host: defaults.bind_host,
            public_host: defaults.public_host,
            relay_port: defaults.relay_port,
            max_media_bytes: defaults.max_media_bytes,
            prepare_timeout_secs: defaults.prepare_timeout.as_secs(),
            allow_loopback_sources: defaults.allow_loopback_sources,
        }
    }
}

impl ProcessorConfig {
    /// Whether the receiver and its sinks may use loopback media URLs.
    #[must_use]
    pub fn allows_loopback(&self) -> bool {
        self.enabled && self.allow_loopback_sources
    }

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
///
/// Secrets (`credentials`, `legacy_secret`, `password`) are redacted in `Debug`.
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // parsed once from config; size doesn't matter
pub enum SinkEntry {
    /// `mpv` on this machine, controlled over its JSON IPC socket.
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
        /// TXT records of the speaker, as `discover` prints them.
        #[serde(default)]
        txt: BTreeMap<String, String>,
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

impl std::fmt::Debug for SinkEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mpv {
                id, name, enabled, ..
            } => f
                .debug_struct("SinkEntry::Mpv")
                .field("id", id)
                .field("name", name)
                .field("enabled", enabled)
                .finish(),
            Self::Command {
                id, name, enabled, ..
            } => f
                .debug_struct("SinkEntry::Command")
                .field("id", id)
                .field("name", name)
                .field("enabled", enabled)
                .finish(),
            Self::Sonos {
                id,
                name,
                enabled,
                host,
                ..
            } => f
                .debug_struct("SinkEntry::Sonos")
                .field("id", id)
                .field("name", name)
                .field("enabled", enabled)
                .field("host", host)
                .finish(),
            Self::Dlna {
                id,
                name,
                enabled,
                description_url,
                ..
            } => f
                .debug_struct("SinkEntry::Dlna")
                .field("id", id)
                .field("name", name)
                .field("enabled", enabled)
                .field("description_url", description_url)
                .finish(),
            Self::Airplay {
                id,
                name,
                enabled,
                host,
                port,
                protocol,
                credentials,
                legacy_secret,
                password,
                ..
            } => f
                .debug_struct("SinkEntry::Airplay")
                .field("id", id)
                .field("name", name)
                .field("enabled", enabled)
                .field("host", host)
                .field("port", port)
                .field("protocol", protocol)
                .field("has_credentials", &credentials.is_some())
                .field("has_legacy_secret", &legacy_secret.is_some())
                .field("has_password", &password.is_some())
                .finish(),
        }
    }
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
    pub fn model(&self) -> Option<&str> {
        match self {
            Self::Mpv { model, .. }
            | Self::Command { model, .. }
            | Self::Sonos { model, .. }
            | Self::Dlna { model, .. }
            | Self::Airplay { model, .. } => model.as_deref(),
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
/// Reuses [`vibecast_platform`] section structs with `deny_unknown_fields`
/// preserved alongside `[processor]` and `[[sinks]]`.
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
    /// `{data_dir}/config.audio.toml` then `{data_dir}/config.toml` asynchronously,
    /// propagating permission/I/O errors instead of falling back silently.
    /// Without any of these files, all settings have their defaults and there
    /// are no sinks.
    pub async fn load_async(explicit_path: Option<&Path>, data_dir: &Path) -> anyhow::Result<Self> {
        let (path, raw) = match explicit_path {
            Some(p) => {
                let contents = tokio::fs::read_to_string(p)
                    .await
                    .with_context(|| format!("reading config {}", p.display()))?;
                (p.to_path_buf(), contents)
            }
            None => {
                let mut loaded: Option<(PathBuf, String)> = None;
                for candidate in [
                    data_dir.join("config.audio.toml"),
                    data_dir.join("config.toml"),
                ] {
                    match tokio::fs::read_to_string(&candidate).await {
                        Ok(contents) => {
                            loaded = Some((candidate, contents));
                            break;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(err) => {
                            return Err(err).with_context(|| {
                                format!("reading config {}", candidate.display())
                            });
                        }
                    }
                }
                let Some(found) = loaded else {
                    return Ok(Self::default());
                };
                found
            }
        };
        toml::from_str(&raw).map_err(|err| {
            anyhow!(
                "parsing config {}: {}",
                path.display(),
                describe(&err, &raw)
            )
        })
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

    /// Validate sink IDs, metadata bounds, and active (`enabled = true`) target fields.
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut seen_ids = HashSet::new();
        for sink in &self.sinks {
            let id = sink.id().trim();
            let name = sink.name().trim();
            if id.is_empty() || id.len() > MAX_PLAYER_ID_LEN || has_control_chars(id) {
                bail!(
                    "invalid sink id {:?}: must be 1..={MAX_PLAYER_ID_LEN} bytes without control characters",
                    sink.id()
                );
            }
            if name.is_empty() || name.len() > MAX_PLAYER_LABEL_LEN || has_control_chars(name) {
                bail!("invalid sink name for id {id:?}");
            }
            if let Some(m) = sink.model() {
                if m.trim().len() > MAX_PLAYER_LABEL_LEN || has_control_chars(m) {
                    bail!("invalid sink model for id {id:?}");
                }
            }
            if !seen_ids.insert(id.to_string()) {
                bail!("duplicate sink id: {id:?}");
            }
            if !sink.enabled() {
                continue;
            }

            match sink {
                SinkEntry::Command { command, .. } => {
                    CommandSink::new(command)
                        .map_err(|e| anyhow::anyhow!("command sink {id:?}: {e}"))?;
                }
                SinkEntry::Sonos { host, .. } => {
                    validate_target_host(host)
                        .map_err(|e| anyhow::anyhow!("sonos sink {id:?}: {e}"))?;
                }
                SinkEntry::Dlna {
                    description_url, ..
                } => {
                    vibecast_sdk::validate_outbound_url(description_url.trim(), false).map_err(
                        |e| anyhow::anyhow!("dlna sink {id:?} invalid description_url: {e}"),
                    )?;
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
                    validate_target_host(host)
                        .map_err(|e| anyhow::anyhow!("airplay sink {id:?}: {e}"))?;
                    if *port == 0 {
                        bail!("airplay sink {id:?} port must be >= 1");
                    }
                    for (field, inline, file) in [
                        (
                            "credentials",
                            credentials.as_deref(),
                            credentials_file.as_deref(),
                        ),
                        (
                            "legacy_secret",
                            legacy_secret.as_deref(),
                            legacy_secret_file.as_deref(),
                        ),
                        ("password", password.as_deref(), password_file.as_deref()),
                    ] {
                        if inline.is_some_and(|s| !s.is_empty())
                            && file.is_some_and(|s| !s.is_empty())
                        {
                            bail!("airplay sink {id:?}: specify only one of `{field}` or `{field}_file`");
                        }
                    }
                }
                SinkEntry::Mpv { .. } => {}
            }
        }
        Ok(())
    }
}

/// Describe a TOML error without quoting the file, which may hold inline
/// secrets: the error's own text shows the source line, and some messages
/// repeat the value.
fn describe(err: &toml::de::Error, raw: &str) -> String {
    let line = err
        .span()
        .and_then(|span| raw.get(..span.start))
        .map_or(0, |before| before.matches('\n').count() + 1);
    let names_keys_only = ["missing field", "unknown field", "duplicate key"]
        .iter()
        .any(|prefix| err.message().starts_with(prefix));
    match (line, names_keys_only) {
        (0, true) => err.message().to_string(),
        (0, false) => "invalid TOML or value".to_string(),
        (line, true) => format!("line {line}: {}", err.message()),
        (line, false) => format!("line {line}: invalid TOML or value"),
    }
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
    let raw = tokio::fs::read_to_string(&resolved)
        .await
        .with_context(|| {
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
    fn loopback_needs_the_option_and_the_processor() {
        for (enabled, allow_loopback_sources, allowed) in [
            (true, true, true),
            (true, false, false),
            (false, true, false),
        ] {
            let config = ProcessorConfig {
                enabled,
                allow_loopback_sources,
                ..ProcessorConfig::default()
            };
            assert_eq!(config.allows_loopback(), allowed);
        }
    }

    #[test]
    fn parses_all_sink_variants_and_redacts_secrets_in_debug() {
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
credentials = "super-secret-hap-key"
latency_ms = 600
persistent_stream = true

# Disabled template placeholder is allowed without failing validation
[[sinks]]
type = "sonos"
id = "sonos-placeholder"
name = "Placeholder"
enabled = false
host = ""
"#;
        let cfg: AudioDaemonConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.sinks.len(), 6);
        assert_eq!(cfg.processor.relay_port, 8099);
        assert_eq!(
            cfg.auth.provider,
            vibecast_platform::AuthProviderKind::External
        );
        let debug_str = format!("{:?}", cfg.sinks[4]);
        assert!(!debug_str.contains("super-secret-hap-key"));
    }

    #[test]
    fn rejects_duplicate_ids_ssrf_and_conflicting_secrets() {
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

        let bad_dlna = r#"
[[sinks]]
type = "dlna"
id = "dlna-bad"
name = "Bad"
description_url = "http://169.254.169.254/desc.xml"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(bad_dlna)
            .unwrap()
            .validate()
            .is_err());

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

    #[tokio::test]
    async fn parse_errors_name_the_line_but_never_quote_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.audio.toml");
        for (raw, expected) in [
            (
                "[device]\npassword = hunter2\n",
                "line 2: invalid TOML or value",
            ),
            (
                "[processor]\nrelay_port = \"hunter2\"\n",
                "line 2: invalid TOML or value",
            ),
            ("[processor]\nport = 1\n", "line 2: unknown field `port`"),
        ] {
            std::fs::write(&path, raw).unwrap();
            let err = AudioDaemonConfig::load_async(None, dir.path())
                .await
                .unwrap_err();
            let shown = format!("{err:?}");
            assert!(shown.contains(expected), "{shown}");
            assert!(!shown.contains("hunter2"), "secret shown for {raw:?}");
        }
    }

    #[test]
    fn the_shipped_example_config_is_valid_with_every_sink_enabled() {
        let raw = include_str!("../../../config.audio.example.toml")
            .replace("enabled = false", "enabled = true");
        let cfg: AudioDaemonConfig = toml::from_str(&raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.sinks.len(), 5);
        assert!(cfg.sinks.iter().all(SinkEntry::enabled));
    }
}

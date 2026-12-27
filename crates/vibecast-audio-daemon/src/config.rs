//! Configuration schema and secret/path resolution for `vibecast-audio-daemon`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use serde::Deserialize;
use vibecast_platform::{
    AuthConfig, CastConfig, Config, DeviceConfig, NetworkConfig, VolumeConfig,
};
use vibecast_player_api::protocol::{MAX_PLAYER_ID_LEN, MAX_PLAYER_LABEL_LEN};
use vibecast_player_api::SinkKindPayload;
use vibecast_processor_ffmpeg::FfmpegProcessorConfig;
use vibecast_sinks_audio::{
    has_control_chars, validate_clean_field, validate_target_host, AirPlayProtocol, CommandSink,
    PulseVolumeTarget,
};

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

fn default_pactl_bin() -> String {
    "pactl".to_string()
}

fn default_audio_kind() -> SinkKindPayload {
    SinkKindPayload::Audio
}

/// Optional external control-plane volume mirroring target for a `browser` sink.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VolumeMirrorConfig {
    /// Mirror volume/mute to a Sonos speaker's `RenderingControl:1`.
    Sonos { host: String },
    /// Mirror volume/mute to a DLNA MediaRenderer's `RenderingControl:1`.
    Dlna { description_url: String },
    /// Mirror volume/mute to a PulseAudio / PipeWire-Pulse sink via `pactl`.
    Pulse {
        sink: Option<String>,
        #[serde(default = "default_pactl_bin")]
        pactl_bin: String,
    },
}

impl VolumeMirrorConfig {
    /// Resolve the effective PulseAudio / PipeWire-Pulse sink name, preferring
    /// an explicit `[sinks.volume].sink`, then the browser sink's `pulse_sink`,
    /// then `"@DEFAULT_SINK@"`.
    #[must_use]
    pub fn resolve_pulse_sink<'a>(
        sink: Option<&'a str>,
        browser_pulse_sink: Option<&'a str>,
    ) -> &'a str {
        sink.or(browser_pulse_sink).unwrap_or("@DEFAULT_SINK@")
    }
}

/// Return the loopback host Chromium should open for `bind_host`, or an error if
/// `bind_host` is empty/whitespace, bracketed wildcard (`"[::]"`), or not
/// wildcard/loopback (EME/Widevine requires a secure context). Maps unbracketed `"::"`
/// to `"::1"` and `"0.0.0.0"` to `"127.0.0.1"`, strips brackets from IPv6 loopback
/// (`"[::1]"`), and normalizes IPv4-mapped loopback (`"::ffff:127.0.0.1"`) to its IPv4 form.
pub fn browser_bridge_host(bind_host: &str) -> anyhow::Result<String> {
    let trimmed = bind_host.trim();
    if trimmed.is_empty() {
        bail!("browser sink requires `[network].bind_host` to be non-empty wildcard or loopback");
    }
    vibecast_sdk::resolve_loopback_host(trimmed).ok_or_else(|| {
        anyhow::anyhow!(
            "browser sink requires `[network].bind_host` to be wildcard or loopback for Widevine EME secure context, got {trimmed:?}"
        )
    })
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
    /// Managed headless Chromium browser player (`player.js` / Shaka + Widevine EME)
    /// playing to local OS audio output, with optional external volume mirroring.
    Browser {
        id: String,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        model: Option<String>,
        #[serde(default = "default_audio_kind")]
        kind: SinkKindPayload,
        chrome_bin: Option<String>,
        user_data_dir: Option<String>,
        pulse_sink: Option<String>,
        alsa_device: Option<String>,
        #[serde(default)]
        extra_args: Vec<String>,
        volume: Option<VolumeMirrorConfig>,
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
            Self::Browser {
                id,
                name,
                enabled,
                kind,
                volume,
                ..
            } => f
                .debug_struct("SinkEntry::Browser")
                .field("id", id)
                .field("name", name)
                .field("enabled", enabled)
                .field("kind", kind)
                .field("has_volume_mirror", &volume.is_some())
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
            | Self::Airplay { id, .. }
            | Self::Browser { id, .. } => id,
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Mpv { name, .. }
            | Self::Command { name, .. }
            | Self::Sonos { name, .. }
            | Self::Dlna { name, .. }
            | Self::Airplay { name, .. }
            | Self::Browser { name, .. } => name,
        }
    }

    #[must_use]
    pub fn model(&self) -> Option<&str> {
        match self {
            Self::Mpv { model, .. }
            | Self::Command { model, .. }
            | Self::Sonos { model, .. }
            | Self::Dlna { model, .. }
            | Self::Airplay { model, .. }
            | Self::Browser { model, .. } => model.as_deref(),
        }
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        match self {
            Self::Mpv { enabled, .. }
            | Self::Command { enabled, .. }
            | Self::Sonos { enabled, .. }
            | Self::Dlna { enabled, .. }
            | Self::Airplay { enabled, .. }
            | Self::Browser { enabled, .. } => *enabled,
        }
    }

    /// Build a normalized [`vibecast_sinks_audio::BrowserConfig`] for a `browser`
    /// sink entry, returning `None` for other sink types.
    #[must_use]
    pub(crate) fn to_browser_config(
        &self,
        bridge_host: String,
        player_port: u16,
        user_data_dir: PathBuf,
        auth_token: Option<String>,
    ) -> Option<vibecast_sinks_audio::BrowserConfig> {
        let Self::Browser {
            id,
            name,
            model,
            kind,
            chrome_bin,
            pulse_sink,
            alsa_device,
            extra_args,
            volume,
            ..
        } = self
        else {
            return None;
        };
        Some(vibecast_sinks_audio::BrowserConfig {
            player_id: id.trim().to_string(),
            name: name.trim().to_string(),
            model: model
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(ToOwned::to_owned),
            kind: *kind,
            bridge_host,
            player_port,
            chrome_bin: chrome_bin.as_deref().map(|s| s.trim().to_string()),
            user_data_dir,
            pulse_sink: pulse_sink.as_deref().map(|s| s.trim().to_string()),
            alsa_device: alsa_device.as_deref().map(|s| s.trim().to_string()),
            extra_args: extra_args.clone(),
            fixed_volume: volume.is_some(),
            auth_token,
        })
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

pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => out.push(comp.as_os_str()),
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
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

    #[cfg(test)]
    pub fn validate(&self) -> anyhow::Result<()> {
        self.validate_with_bind_host(&self.network.bind_host)
    }

    /// Validate sink IDs, metadata bounds, and active (`enabled = true`) target
    /// fields, checking browser sink loopback/wildcard constraints against the
    /// effective post-CLI-override `bind_host`.
    pub fn validate_with_bind_host(&self, bind_host: &str) -> anyhow::Result<()> {
        let mut seen_ids = HashSet::new();
        let mut seen_profile_dirs = HashSet::new();
        for sink in &self.sinks {
            let id = sink.id().trim();
            let name = sink.name().trim();
            if id.is_empty() || id.len() > MAX_PLAYER_ID_LEN || has_control_chars(sink.id()) {
                bail!(
                    "invalid sink id {:?}: must be 1..={MAX_PLAYER_ID_LEN} bytes without control characters",
                    sink.id()
                );
            }
            if name.is_empty()
                || name.len() > MAX_PLAYER_LABEL_LEN
                || has_control_chars(sink.name())
            {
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
                SinkEntry::Browser {
                    chrome_bin,
                    user_data_dir,
                    pulse_sink,
                    alsa_device,
                    volume,
                    ..
                } => {
                    let bridge_host = browser_bridge_host(bind_host)
                        .with_context(|| format!("browser sink {id:?}"))?;
                    for (field, val) in [
                        ("chrome_bin", chrome_bin.as_deref()),
                        ("user_data_dir", user_data_dir.as_deref()),
                    ] {
                        if let Some(raw) = val {
                            validate_clean_field(field, raw)
                                .map_err(|e| anyhow::anyhow!("browser sink {id:?}: {e}"))?;
                        }
                    }
                    if let Some(raw) = user_data_dir.as_deref() {
                        let norm = normalize_lexical_path(Path::new(raw.trim()));
                        if !seen_profile_dirs.insert(norm) {
                            bail!("browser sink {id:?}: duplicate `user_data_dir` {raw:?}");
                        }
                    }
                    for (field, val) in [
                        ("pulse_sink", pulse_sink.as_deref()),
                        ("alsa_device", alsa_device.as_deref()),
                    ] {
                        if let Some(raw) = val {
                            if has_control_chars(raw) {
                                bail!("browser sink {id:?}: browser {field} must be non-empty without control characters");
                            }
                        }
                    }
                    let browser_cfg = sink
                        .to_browser_config(bridge_host, 1, PathBuf::new(), None)
                        .expect("browser sink variant");
                    vibecast_sinks_audio::validate_browser_config(&browser_cfg)
                        .map_err(|e| anyhow::anyhow!("browser sink {id:?}: {e}"))?;
                    if let Some(vol) = volume {
                        match vol {
                            VolumeMirrorConfig::Sonos { host } => {
                                validate_target_host(host).map_err(|e| {
                                    anyhow::anyhow!("browser sink {id:?} volume sonos: {e}")
                                })?;
                            }
                            VolumeMirrorConfig::Dlna { description_url } => {
                                vibecast_sdk::validate_outbound_url(description_url.trim(), false)
                                    .map_err(|e| {
                                        anyhow::anyhow!(
                                            "browser sink {id:?} volume dlna description_url: {e}"
                                        )
                                    })?;
                            }
                            VolumeMirrorConfig::Pulse { sink, pactl_bin } => {
                                let target_sink = VolumeMirrorConfig::resolve_pulse_sink(
                                    sink.as_deref(),
                                    pulse_sink.as_deref(),
                                );
                                PulseVolumeTarget::new(pactl_bin, target_sink).map_err(|e| {
                                    anyhow::anyhow!("browser sink {id:?} volume pulse: {e}")
                                })?;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Describe a TOML error without quoting the file, which may hold inline
/// secrets: the error's own text shows the source line, and some messages
/// repeat the value.
fn describe(err: &toml::de::Error, raw: &str) -> String {
    vibecast_platform::describe_toml_error(err, raw)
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
        assert_eq!(cfg.sinks.len(), 6);
        assert!(cfg.sinks.iter().all(SinkEntry::enabled));
    }

    #[test]
    fn parses_browser_sink_with_all_volume_mirror_variants() {
        let raw = r#"
[network]
bind_host = "0.0.0.0"

[[sinks]]
type = "browser"
id = "browser-sonos"
name = "Line Out Sonos"
pulse_sink = "dac_out"
extra_args = ["--no-sandbox"]

[sinks.volume]
type = "sonos"
host = "192.168.1.41"

[[sinks]]
type = "browser"
id = "browser-dlna"
name = "Line Out DLNA"
kind = "video"

[sinks.volume]
type = "dlna"
description_url = "http://192.168.1.42:49152/desc.xml"

[[sinks]]
type = "browser"
id = "browser-pulse"
name = "Line Out Pulse"
alsa_device = "default"

[sinks.volume]
type = "pulse"
sink = "line_out"
"#;
        let cfg: AudioDaemonConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.sinks.len(), 3);
        let debug_str = format!("{:?}", cfg.sinks[0]);
        assert!(debug_str.contains("has_volume_mirror: true"), "{debug_str}");

        assert_eq!(
            VolumeMirrorConfig::resolve_pulse_sink(Some("explicit"), Some("browser_sink")),
            "explicit"
        );
        assert_eq!(
            VolumeMirrorConfig::resolve_pulse_sink(None, Some("browser_sink")),
            "browser_sink"
        );
        assert_eq!(
            VolumeMirrorConfig::resolve_pulse_sink(None, None),
            "@DEFAULT_SINK@"
        );

        assert!(browser_bridge_host("").is_err());
        assert!(browser_bridge_host("   ").is_err());
        assert_eq!(browser_bridge_host("0.0.0.0").unwrap(), "127.0.0.1");
        assert_eq!(browser_bridge_host("::").unwrap(), "::1");
        assert!(browser_bridge_host("[::]").is_err());
        assert_eq!(browser_bridge_host("::1").unwrap(), "::1");
        assert_eq!(browser_bridge_host("[::1]").unwrap(), "::1");
        assert_eq!(
            browser_bridge_host("::ffff:127.0.0.1").unwrap(),
            "127.0.0.1"
        );
    }

    #[test]
    fn rejects_invalid_browser_sink_bind_host_ssrf_and_flags() {
        let bad_bind = r#"
[network]
bind_host = "192.168.1.10"

[[sinks]]
type = "browser"
id = "b1"
name = "B1"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(bad_bind)
            .unwrap()
            .validate()
            .is_err());

        let ssrf_sonos = r#"
[[sinks]]
type = "browser"
id = "b2"
name = "B2"

[sinks.volume]
type = "sonos"
host = "127.0.0.1"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(ssrf_sonos)
            .unwrap()
            .validate()
            .is_err());

        let ssrf_dlna = r#"
[[sinks]]
type = "browser"
id = "b3"
name = "B3"

[sinks.volume]
type = "dlna"
description_url = "http://169.254.169.254/desc.xml"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(ssrf_dlna)
            .unwrap()
            .validate()
            .is_err());

        let bad_pulse = r#"
[[sinks]]
type = "browser"
id = "b4"
name = "B4"

[sinks.volume]
type = "pulse"
sink = "--evil"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(bad_pulse)
            .unwrap()
            .validate()
            .is_err());

        let bad_alsa = r#"
[[sinks]]
type = "browser"
id = "b5"
name = "B5"
alsa_device = "-evil"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(bad_alsa)
            .unwrap()
            .validate()
            .is_err());

        let blank_model = r#"
[[sinks]]
type = "browser"
id = "b_blank_model"
name = "BBlank"
model = "   "
"#;
        toml::from_str::<AudioDaemonConfig>(blank_model)
            .unwrap()
            .validate()
            .unwrap();

        let dup_profile = r#"
[[sinks]]
type = "browser"
id = "b6"
name = "B6"
user_data_dir = "./browser/shared"

[[sinks]]
type = "browser"
id = "b7"
name = "B7"
user_data_dir = "browser/shared"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(dup_profile)
            .unwrap()
            .validate()
            .is_err());

        assert_ne!(
            normalize_lexical_path(Path::new("../../a")),
            normalize_lexical_path(Path::new("a"))
        );
        assert_eq!(
            normalize_lexical_path(Path::new("foo/../bar")),
            normalize_lexical_path(Path::new("bar"))
        );

        for arg in [
            "--user-data-dir=/tmp/override",
            "--user-data-dir",
            "--headless",
            "--headless=old",
        ] {
            let raw = format!(
                "[[sinks]]\ntype = \"browser\"\nid = \"b8\"\nname = \"B8\"\nextra_args = [{arg:?}]\n"
            );
            assert!(
                toml::from_str::<AudioDaemonConfig>(&raw)
                    .unwrap()
                    .validate_with_bind_host("127.0.0.1")
                    .is_err(),
                "expected validate_with_bind_host to reject {arg:?}"
            );
        }
    }

    #[test]
    fn browser_bridge_host_accepts_only_wildcard_or_loopback() {
        assert!(browser_bridge_host("").is_err());
        assert_eq!(browser_bridge_host("0.0.0.0").unwrap(), "127.0.0.1");
        assert_eq!(browser_bridge_host("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(browser_bridge_host("127.0.0.2").unwrap(), "127.0.0.2");
        assert_eq!(browser_bridge_host("::").unwrap(), "::1");
        assert_eq!(browser_bridge_host("::1").unwrap(), "::1");
        assert_eq!(browser_bridge_host("[::1]").unwrap(), "::1");
        assert_eq!(browser_bridge_host("LOCALHOST").unwrap(), "LOCALHOST");
        assert_eq!(
            browser_bridge_host("app.localhost").unwrap(),
            "app.localhost"
        );
        assert!(browser_bridge_host("[::]").is_err());
        assert!(browser_bridge_host("192.168.1.10").is_err());
        assert!(browser_bridge_host("example.com").is_err());
    }

    #[test]
    fn browser_sink_validate_with_bind_host_allows_cli_override() {
        let raw = r#"
[network]
bind_host = "192.168.1.10"

[[sinks]]
type = "browser"
id = "b1"
name = "B1"
"#;
        let cfg: AudioDaemonConfig = toml::from_str(raw).unwrap();
        assert!(cfg.validate().is_err());
        cfg.validate_with_bind_host("127.0.0.1").unwrap();
        cfg.validate_with_bind_host("0.0.0.0").unwrap();
    }

    #[test]
    fn browser_sink_rejects_control_chars_before_trimming() {
        let bad_bin = r#"
[[sinks]]
type = "browser"
id = "b-ctrl"
name = "Browser"
chrome_bin = "chromium\n"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(bad_bin)
            .unwrap()
            .validate()
            .is_err());

        let bad_pulse_sink = r#"
[[sinks]]
type = "browser"
id = "b-ctrl-2"
name = "Browser"
pulse_sink = "dac\t"
"#;
        assert!(toml::from_str::<AudioDaemonConfig>(bad_pulse_sink)
            .unwrap()
            .validate()
            .is_err());

        for bad in [
            "[[sinks]]\ntype = \"browser\"\nid = \"browser\\n\"\nname = \"Browser\"\n",
            "[[sinks]]\ntype = \"browser\"\nid = \"b-ctrl-3\"\nname = \"Living Room\\r\"\n",
        ] {
            assert!(
                toml::from_str::<AudioDaemonConfig>(bad)
                    .unwrap()
                    .validate_with_bind_host("127.0.0.1")
                    .is_err(),
                "expected validate_with_bind_host to reject {bad:?}"
            );
        }
    }
}

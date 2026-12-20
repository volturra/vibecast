# Audio Receiver Daemon (`vibecast-audio-daemon`)

`vibecast-audio-daemon` runs the `vibecast-platform` Google Cast receiver stack in-process alongside an FFmpeg audio `MediaProcessor` (`vibecast-processor-ffmpeg`) and native Rust audio output sinks (`vibecast-sinks-audio`).

Each enabled `[[sinks]]` entry is advertised as an independent Google Cast receiver over mDNS (`<Name> [vibecast]`) and driven directly through `vibecast_platform::RunningReceiver::register_sink`.

## Architecture

| Crate | Responsibility |
| --- | --- |
| `vibecast-audio-common` | Shared loopback SSRF-safe reverse proxy (`SsrfSafeProxy`), validated redirect-aware HTTP helpers (`send_validated_request`, `validate_target_host`), `GuardedListener`/`GuardedStream`, subprocess proxy-env hygiene, and square cover artwork preparation. |
| `vibecast-processor-ffmpeg` | Implements `vibecast_sdk::MediaProcessor` (`FfmpegAudioProcessor`). Extracts highest-bitrate `<BaseURL>` audio streams from YouTube inline DASH manifests, remuxes (`-c:a copy`) or transcodes (`libmp3lame` 192 kbps CBR) incompatible / HTTPS / loopback / header-authenticated streams into bounded temporary files, serves `GET`/`HEAD` HTTP `Range` (`200`/`206`/`416`) requests from a LAN-reachable relay (`MediaRelayServer`), and cancels active `ffmpeg` jobs cleanly on session stop. |
| `vibecast-sinks-audio` | Pure-Rust audio backends (`SonosSink`, `DlnaSink`, `MpvSink`, `CommandSink`), AirPlay backend (`AirPlaySink` driving `cliairplay` + `ffmpeg` s16le PCM pipe + `DacpServer`), async `SinkDriver` actor (`vibecast_player_api::Player`), and LAN speaker discovery (`discover_sonos`, `discover_dlna`, `discover_airplay`). |
| `vibecast-audio-daemon` | Host binary assembling `vibecast_platform::run`, `FfmpegAudioProcessor`, configured `[[sinks]]`, signal handling (`SIGINT`/`SIGTERM`), and the `discover` CLI subcommand. |

All four crates enforce `#![forbid(unsafe_code)]`.

## Quick Start

1. Discover speakers on your LAN and save a starter config:

```bash
vibecast-audio-daemon discover > ~/.vibecast/config.audio.toml
```

Or copy [config.audio.example.toml](../config.audio.example.toml) to `~/.vibecast/config.audio.toml` and edit `[[sinks]]`.

2. Start the daemon:

```bash
vibecast-audio-daemon --data-dir ~/.vibecast
```

Use `--config /path/to/config.toml` to point at an explicit configuration file.

## Discovery CLI

```bash
# Discover all speaker types (Sonos SSDP, DLNA MediaRenderer SSDP, AirPlay mDNS)
vibecast-audio-daemon discover

# Filter protocol, extend timeout, or inspect JSON output
vibecast-audio-daemon discover --kind airplay --timeout 6 --json
vibecast-audio-daemon discover --kind sonos
vibecast-audio-daemon discover --kind dlna
```

AirPlay virtual bridges (`am=aircast` / `am=airupnp` or `*-aircast` hostnames) are filtered by default; pass `--include-virtual` to include them. DLNA/Sonos SSDP discovery enforces that each `LOCATION` description URL is plain `http://`, points to the responding peer's literal private/link-local IP address, and returns <= 256 KiB of XML without redirects.

## Audio Processing & LAN HTTP Relay (`[processor]`)

Cast apps often resolve streams that hardware speakers cannot fetch directly (inline YouTube `StreamSource::InlineManifest` DASH manifests, `webm`/Opus streams on older Sonos/DLNA firmware, expiring signed HTTPS URLs, or custom `User-Agent`/`Referer` headers).

When `[processor].enabled = true`, `FfmpegAudioProcessor::process`:

1. Extracts direct audio streams from inline DASH manifests when present.
2. Checks whether the sink's `PlayerCapabilities` + URL scheme allow direct playback.
3. Otherwise downloads/remuxes (`-c:a copy`) or transcodes (`libmp3lame` 192 kbps) to a temporary file bounded by `max_media_bytes` (default `64 MiB`) and rewrites `PlaybackStream` to `MediaRelayServer` over the routed LAN IP (or `[processor].public_host`).
4. Removes temporary session media immediately when `on_session_stop` fires.

## Supported Sink Types (`[[sinks]]`)

- **`sonos`**: Pure-Rust UPnP `AVTransport:1` / `RenderingControl:1` client targeting `http://{host}:1400`, with DIDL-Lite metadata and safe volume initialization.
- **`dlna`**: Pure-Rust UPnP MediaRenderer client reading `description_url`, probing `ConnectionManager::GetProtocolInfo` capabilities, and driving `AVTransport` / `RenderingControl`.
- **`airplay`**: Wraps `cliairplay` + `ffmpeg` PCM feeder (`s16le`, `44100 Hz`, stereo) + authenticated loopback/LAN `DacpServer` (`_dacp._tcp.local.`), supporting `--cmdpipe` flush/pause (`persistent_stream = true`, `latency_ms`) and best-effort square cover artwork delivery. Secrets can be loaded from `credentials_file`, `legacy_secret_file`, or `password_file`. Note: `cliairplay` only accepts secrets via CLI arguments (`--auth`, `--secret`, `--password`), so on multi-user Linux hosts mount `/proc` with `hidepid=2` if local secret confidentiality is required.
- **`mpv`**: Manages a persistent `--idle=yes` `mpv` instance via Unix domain JSON IPC (`loadfile`, `paused-for-cache`, seek clamping, and race-free track replacement).
- **`command`**: Spawns a direct argv subprocess (`exec`-style, no shell) replacing `{url}` and `{start_time}`, with `SIGSTOP`/`SIGCONT` pause/resume.

## Cast Device Authentication (`[auth]`)

By default `[auth].provider = "manifest"` reads `[device].certs` (`certs.json`).

To delegate Cast challenge signing to an external loopback signer bridge (for example, [`vibecast-signer`](signer.md) backed by a donor Android TV receiver):

```toml
[auth]
provider = "external"
url = "http://127.0.0.1:8011"
tls_key = "device.key.pem"
token_file = "signer.token"
```

Equivalent CLI flags (`--auth-provider external`, `--auth-url`, `--auth-tls-key`, `--auth-token-file`, `--auth-allow-cert-mismatch`) override config values at launch.

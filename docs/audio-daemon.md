# Audio Receiver Daemon (`vibecast-audio-daemon`)

`vibecast-audio-daemon` runs the `vibecast-platform` Google Cast receiver stack in-process alongside an FFmpeg audio `MediaProcessor` (`vibecast-processor-ffmpeg`) and native Rust audio output sinks (`vibecast-sinks-audio`).

The daemon registers each enabled `[[sinks]]` entry through `vibecast_platform::RunningReceiver::register_sink` and advertises it over mDNS as its own Google Cast receiver (`<Name> [vibecast]`).

## Architecture

| Crate | Responsibility |
| --- | --- |
| `vibecast-audio-common` | Shared loopback SSRF-safe reverse proxy (`SsrfSafeProxy`), an HTTP helper that validates each redirect (`send_validated_request`), a check for configured speaker hosts (`validate_target_host`), `GuardedListener`/`GuardedStream`, subprocess proxy-env hygiene, and square cover artwork preparation. |
| `vibecast-processor-ffmpeg` | Implements `vibecast_sdk::MediaProcessor` (`FfmpegAudioProcessor`). Extracts one `<BaseURL>` audio file from YouTube inline DASH manifests (the main track first, then a codec the sink supports, then the highest bitrate), remuxes (`-c:a copy`) or transcodes (`libmp3lame` 192 kbps CBR) streams that the sink cannot fetch or play into bounded temporary files, serves `GET`/`HEAD` HTTP `Range` (`200`/`206`/`416`) requests from a LAN-reachable relay (`MediaRelayServer`), and cancels active `ffmpeg` jobs on session stop. |
| `vibecast-sinks-audio` | Audio backends (`SonosSink`, `DlnaSink`, `MpvSink`, `CommandSink`), AirPlay backend (`AirPlaySink` driving `cliairplay` + `ffmpeg` s16le PCM pipe + `DacpServer`), managed headless Chromium supervisor (`BrowserSupervisor`), external volume mirroring (`volume_mirror`), async `SinkDriver` actor (`vibecast_player_api::Player`), and LAN speaker discovery (`discover_sonos`, `discover_dlna`, `discover_airplay`). |
| `vibecast-audio-daemon` | Host binary assembling `vibecast_platform::run`, `FfmpegAudioProcessor`, configured `[[sinks]]`, signal handling (`SIGINT`/`SIGTERM`, and `SIGHUP` unless ignored, as under `nohup`), and the `discover` CLI subcommand. |

All four crates enforce `#![forbid(unsafe_code)]`.

## Quick Start

1. Discover speakers on your LAN and save a starter config:

```bash
mkdir -p ~/.vibecast
vibecast-audio-daemon discover > ~/.vibecast/config.audio.toml
```

Or copy [config.audio.example.toml](../config.audio.example.toml) to `~/.vibecast/config.audio.toml` and edit `[[sinks]]`.

2. Put `certs.json` in `~/.vibecast` (see [Certificates](../README.md#certificates)), or configure an external provider under `[auth]`. The daemon does not start without device credentials.

3. Start the daemon:

```bash
vibecast-audio-daemon --data-dir ~/.vibecast
```

Use `--config /path/to/config.toml` to point at an explicit configuration file. Without it, the daemon reads `config.audio.toml` from the data directory, or `config.toml` if that does not exist.

## Discovery CLI

```bash
# Discover all speaker types (Sonos SSDP, DLNA MediaRenderer SSDP, AirPlay mDNS)
vibecast-audio-daemon discover

# Filter protocol, extend timeout, or inspect JSON output
vibecast-audio-daemon discover --kind airplay --timeout 6 --json
vibecast-audio-daemon discover --kind sonos
vibecast-audio-daemon discover --kind dlna
```

By default, `discover` filters out AirPlay virtual bridges (`am=aircast`, `am=airupnp`, or `*-aircast` hostnames); pass `--include-virtual` to include them. Discovery lists only AirPlay speakers with a private IPv4 address. Add one with a public address by hand; `host` does not accept link-local or IPv6 unique local addresses. DLNA/Sonos SSDP discovery enforces that each `LOCATION` description URL is plain `http://`, points to the responding peer's literal private/link-local IP address, and returns <= 256 KiB of XML without redirects. The printed config leaves out devices at link-local addresses, because sinks cannot use them.

For AirPlay speakers, `discover` also prints a `txt` table with the speaker's TXT records. Keep it: it tells `cliairplay` which encryption and metadata the speaker supports. `port` is the port of the AirPlay service. Without `--json`, `discover` warns if the speaker has RAOP on another port. If the speaker then does not play, set `protocol = "raop"` and `port` to the `raop_port` of the warning.

## Audio Processing & LAN HTTP Relay (`[processor]`)

Cast apps often resolve streams that hardware speakers cannot fetch directly (inline YouTube `StreamSource::InlineManifest` DASH manifests, `webm`/Opus streams on older Sonos/DLNA firmware, expiring signed HTTPS URLs, or custom `User-Agent`/`Referer` headers).

When `[processor].enabled = true`, `FfmpegAudioProcessor::process`:

1. Extracts direct audio streams from inline DASH manifests when present.
2. Checks whether the sink can play the stream directly. It cannot if it does not support the container or the codec, or if the stream is a buffered source without a URL, unless it is live and the sink is on this host. A speaker that fetches the URL itself (Sonos, DLNA) also cannot if the URL comes from an inline manifest, needs request headers or has a loopback address, and a DLNA renderer cannot if it has HTTPS.
3. Otherwise downloads/remuxes (`-c:a copy`) or transcodes (`libmp3lame` 192 kbps) to a temporary file and rewrites `PlaybackStream` to `MediaRelayServer` over the routed LAN IP (or `[processor].public_host`).
4. Removes temporary session media immediately when `on_session_stop` fires.

The processor refuses (does not cut) a track larger than `max_media_bytes` (default 64 MiB, at least 1024 bytes) after preparation. Its source may be twice as large, and all files together may take eight times as much, or 512 MiB if that is more. `prepare_timeout_secs` (default 90, at least 5) limits the download, and then again the conversion. If a buffered source cannot be prepared, a sink on this host that supports its format gets it unprepared. It refuses any live stream that the sink cannot play directly.

`ffmpeg` gets the URL of a manifest as a loopback proxy URL with a token. Other local users can read it from `/proc`, but not the stream's own URL.

## Supported Sink Types (`[[sinks]]`)

- **`sonos`**: UPnP `AVTransport:1` / `RenderingControl:1` client targeting `http://{host}:1400`, with DIDL-Lite metadata and a starting volume of 25% when the speaker is muted, at 0 or unreadable.
- **`dlna`**: UPnP MediaRenderer client reading `description_url`, probing `ConnectionManager::GetProtocolInfo` capabilities, and driving `AVTransport` / `RenderingControl`.
- **`airplay`**: Wraps `cliairplay` + `ffmpeg` PCM feeder (`s16le`, `44100 Hz`, stereo) + authenticated loopback/LAN `DacpServer` (`_dacp._tcp.local.`), with pause and volume over `--cmdpipe`, `latency_ms` (clamped to `100..=3000`), `persistent_stream` (keeps the connection to the speaker open between tracks) and best-effort square cover artwork delivery. Secrets can be loaded from `credentials_file`, `legacy_secret_file`, or `password_file`. Note: `cliairplay` accepts secrets only as CLI arguments (`--auth`, `--secret`, `--password`), so other local users can read them from `/proc`; on multi-user Linux hosts, mount `/proc` with `hidepid=2`.
- **`mpv`**: Manages a persistent `--idle=yes` `mpv` instance via Unix domain JSON IPC (`loadfile`, `paused-for-cache`, seek clamping, and track replacement that ignores events from the replaced track). mpv reports a broken connection as a normal end. So if the track's length is known, an end before half of what was left when it started counts as an error, except in the last second, in a playlist, or while a seek has not begun.
- **`command`**: Spawns a direct argv subprocess (`exec`-style, no shell) replacing `{url}` (required) and `{start_time}` (seconds), sending `SIGSTOP`/`SIGCONT` to the command's process group for pause/resume. On resume after more than 30 s paused, the sink restarts the command at its position (because media servers may drop idle connections). Without `{start_time}`, seeks are ignored, every track starts at 0, and a long pause can end the track early. Volume is fixed and reported as 100%. The command should exit with an error if it cannot play the track; `ffplay` exits with 0, so if the track's length is known, an exit before half of what was left when the command started counts as an error too, except in the last second. Until the proxy has the first answer for the track, the sink reports it as buffering. `http_proxy` in the command's environment points at the loopback proxy, which serves only the track and its rewritten playlist entries, so a hostile playlist cannot make a player that honours `http_proxy` open other `http://` hosts. A script that needs plain HTTP for something else must unset it for that request. Other protocols (such as RTP and RTSP) are for the command to block: give FFmpeg-based players `-protocol_whitelist http,tcp,crypto -format_whitelist aac,ac3,aiff,amr,ape,asf,au,caf,dash,eac3,flac,hls,matroska,mov,mp3,mpegts,ogg,tta,w64,wav,wv` (`-protocol_whitelist` alone does not block `rtsp://`, because RTSP opens raw `tcp`), and use the `mpv` sink rather than `mpv` as a command. To use a shell pipeline, pass the URL as an argument instead of placing `{url}` inside the script, so that the shell never parses it: `command = '''sh -c 'ffmpeg -protocol_whitelist http,tcp,crypto -format_whitelist aac,ac3,aiff,amr,ape,asf,au,caf,dash,eac3,flac,hls,matroska,mov,mp3,mpegts,ogg,tta,w64,wav,wv -i "$1" -f wav - | aplay' _ {url}'''`. Other local users can read the command's arguments, and so the proxy URL with its token, from `/proc`; `hidepid=2` prevents that here too.
- **`browser`**: Supervises a headless Chromium subprocess (`BrowserSupervisor`) playing to local OS audio output (line-out / DAC / HDMI / `PULSE_SINK` / ALSA via `pulse_sink` or `alsa_device`). Chromium loads the daemon's embedded Shaka Player page over HTTP from the local player bridge and registers over its loopback `/player` WebSocket, so `[network].bind_host` must be wildcard or loopback (empty strings and `"[::]"` are rejected) to preserve a secure browser context (required for EME/Widevine). Each launch generates a random `authToken`, restricts the sink `id` to loopback connections, and writes a `0o600` bootstrap HTML file inside the `0o700` profile directory (`user_data_dir`, defaulting under `{data_dir}/browser/`) that redirects via URL fragment (`#...`) so the token never appears on Chromium's command line or in HTTP requests. Optional `[sinks.volume]` mirroring pins the browser's own volume at 100% (`fixedVolume=1`) and mirrors Cast volume/mute commands and external read-backs against a `sonos` (`RenderingControl:1`), `dlna` (`RenderingControl:1`), or `pulse` (`pactl`, defaulting to `pulse_sink` or `@DEFAULT_SINK@`) target; `pulse` listens for changes via `pactl subscribe` and falls back to 2 s polling if unavailable.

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

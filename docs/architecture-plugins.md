# Pluggable Plugin Architecture (Sources, Processing, Sinks, Identity)

`vibecast` separates Cast protocol handling from media resolution, stream adaptation, hardware playback, and cryptographic identity across four independent plugin seams:

```text
[Cast Sender (Phone / Chrome / Home Assistant)]
        │  Cast V2 TLS + DeviceAuth + mDNS + /setup/eureka_info
        ▼
┌─────────────────────────────────────────────────────────────┐
│ 1. IdentityProvider (`vibecast-platform`)                   │
│    • ManifestIdentityProvider (certs.json)                  │
│    • ExternalIdentityProvider (loopback HTTP + bearer auth) │
└─────────────────────────────────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────────────────────────────────┐
│ 2. Source (`AppProvider` / `AppSession` in `vibecast-sdk`)  │
│    • DefaultMedia (CC1AD845), YouTube, PrimeVideo, DAZN...  │
│    • Extensible via `PlatformInputs::extra_apps`            │
└──────────────────────────┬──────────────────────────────────┘
                           │ PlaybackMedia (candidate streams)
                           ▼
┌─────────────────────────────────────────────────────────────┐
│ 3. Processing Pipeline (`vibecast-sdk::pipeline`)             │
│    • Custom stages via `PlatformInputs::media_processors`   │
│    • ProfileNegotiator (built-in): runs after custom stages │
└──────────────────────────┬──────────────────────────────────┘
                           │ Adapted streams + SessionProxy
                           ▼
┌─────────────────────────────────────────────────────────────┐
│ 4. Sinks (`Player` + `PlayerCapabilities` / `SinkKind`)     │
│    • WebSocket `/player` external sinks                     │
│    • In-process sinks via `RunningReceiver::register_sink`  │
│    • Each sink gets its own UUID, ports, mDNS `ca` & Eureka │
└─────────────────────────────────────────────────────────────┘
```

## 1. Identity (`IdentityProvider`)
- **`ManifestIdentityProvider`** (default): reads `certs.json` with pre-signed responses.
- **`ExternalIdentityProvider`**: configured via `[auth] provider = "external"` (or `--auth-provider external`), fetches live TLS certs over `GET /identity` and delegates `AuthChallenge` signing to `POST /sign` with `Authorization: Bearer` from `token_file`.

## 2. Sources (`AppProvider` / `AppSession`)
Sources resolve a Cast `LOAD` into canonical `PlaybackMedia` candidates without knowing what speaker or display will play them. Register additional sources at runtime with `PlatformInputs::extra_apps`.

Built-in sources include `DefaultMedia` (`CC1AD845`) and `Audiobookshelf` (`FD1F76C5`) — both block loopback, unspecified, and link-local/metadata URLs by default via `::new()`, or allow loopback when the embedder sets `PlatformInputs::allow_loopback_proxy` — plus `YouTube`, `PrimeVideo`, `DAZN`, `SVT Play`, `TV4 Play`, `Viaplay`, `Spotify`, and `Audible`. Extra sources supplied via `PlatformInputs::extra_apps` can override built-in providers claiming the same `app_key` or `app_id`.

## 3. Media Processing Pipeline (`vibecast-sdk::pipeline`)
Off the `DeviceHub` mailbox, before the hub points stream URLs at the `SessionProxy` and sends `PlayerCommand::Load`, resolved streams pass through `MediaPipeline` (`(ProcessingContext { session_id, app_id, capabilities, http }, PlaybackMedia)`):
- Custom `PlatformInputs::media_processors` stages execute first so adapters/transcoders can inspect or rewrite all source candidates, and receive `MediaProcessor::on_session_stop` once a load's media ends, fails, is stopped or is replaced.
- **`ProfileNegotiator`** (appended by default):
  - When `capabilities.is_audio_only()` is true (`SinkKind::Audio` or empty `video_codecs`), strips pure `video/*` streams and streams whose DRM system the sink lacks, fails with `IncompatibleMedia` if no stream is left, and ranks `audio/*` streams ahead of adaptive manifests.
  - When `capabilities.has_container_preferences()` is true, puts matching containers first within each tier and otherwise keeps the app's order.

## 4. Sinks (`Video` and `Audio`)
A single `vibecast` instance can advertise and drive any mix of video and audio sinks simultaneously:

### External WebSocket Sink (`/player`)
```json
{
  "type": "register",
  "player": {
    "playerId": "kitchen-speaker",
    "name": "Kitchen",
    "kind": "audio",
    "model": "Cast Audio",
    "capabilities": {
      "platform": "linux",
      "videoCodecs": [],
      "audioCodecs": ["flac", "mp3", "aac"],
      "containers": ["flac", "mp3", "mp4"]
    }
  }
}
```
- `containers` names the formats the player takes: `mp3`, `mp4`, `aac` (raw ADTS, not part of `mp4`), `flac`, `ogg`, `wav`, `webm`, `hls` and `dash`. Streams of these play first; leave it empty for no preference.
- `kind: "audio"` clears `VIDEO_OUT` (`ca = 201220` in mDNS) and sets `display_supported: false` in `/setup/eureka_info` and `CAST-DEVICE-CAPABILITIES`.
- `kind: "video"` (default when omitted) sets `VIDEO_OUT` (`ca = 201221`) and `display_supported: true`. If `videoCodecs` is empty, vibecast assumes H.264 and HEVC, so an audio player must send `kind: "audio"`.

### In-Process Rust Sink
Implement `vibecast_player_api::Player` and register directly without WebSockets:
```rust
let handle = receiver.register_sink(registration, player, reports_rx).await?;
// ... later on shutdown:
handle.unregister().await;
```

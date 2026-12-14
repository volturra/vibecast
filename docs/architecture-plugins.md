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
│ 3. Processing Pipeline (`MediaPipeline` / `MediaProcessor`) │
│    • ProfileNegotiator (built-in): audio/container ranking  │
│    • Custom stages via `PlatformInputs::media_processors`   │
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

Built-in sources include `DefaultMedia` (`CC1AD845`), `YouTube`, `PrimeVideo`, `DAZN`, `SVT Play`, `TV4 Play`, and `Viaplay`.

## 3. Media Processing Pipeline (`MediaProcessor` / `MediaPipeline`)
Before `SessionProxy` rewrites stream URLs and sends `PlayerCommand::Load`, `DeviceHub` passes `(ProcessingContext { session_id, app_id, capabilities }, PlaybackMedia)` through `MediaPipeline`:
- **`ProfileNegotiator`** (enabled by default):
  - When `capabilities.is_audio_only()` is true (`SinkKind::Audio` or empty `video_codecs`), filters out pure `video/*` streams if any `audio/*` stream exists and ranks `audio/*` streams first.
  - When `capabilities.containers` is non-empty, promotes matching containers ahead of unsupported ones.
- Add custom remux/transcode or header-enrichment stages once in core via `PlatformInputs::media_processors` instead of duplicating `ffmpeg`/HTTP logic inside individual sinks.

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
- `kind: "audio"` clears `VIDEO_OUT` (`ca = 463364` in mDNS) and sets `display_supported: false` in `/setup/eureka_info` and `CAST-DEVICE-CAPABILITIES`.
- `kind: "video"` (default when omitted) sets `VIDEO_OUT` (`ca = 463365`) and `display_supported: true`.

### In-Process Rust Sink
Implement `vibecast_player_api::Player` and register directly without WebSockets:
```rust
let handle = receiver.register_sink(registration, player, reports_rx).await?;
// ... later on shutdown:
handle.unregister().await;
```

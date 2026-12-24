# service.vibecast

Kodi service add-on that bridges Kodi playback to a vibecast receiver.

It connects to vibecast's player WebSocket endpoint (`/player`), **registers**
its identity and capabilities (name, platform, codecs, resolution, DRM), then
executes playback commands and reports Kodi playback state back to vibecast.
vibecast gives this player its own Cast device named `<player name> [vibecast]`
(the `[vibecast]` suffix is added by the server; the base name defaults to
`Kodi` and is configurable under the add-on's **Player** settings, along with
platform, resolution, codecs, HDR, Widevine level, and HDMI HDCP level).

By default, the add-on detects the platform and the resolution. It cannot detect
the rest: it reports H.264, HEVC, AAC, AC-3 and E-AC-3, no HDR, and the Widevine
level that is usual for the platform (`L1` on Android, else `L3`). Change these
settings if the device differs.

The **HDMI HDCP level** cannot be auto-detected (Kodi cannot read the
negotiated link), so `auto` assumes 2.2 on Android and 1.4 on other platforms. If Prime Video fails
to start playback on an older TV — typically a 1080p panel with an HDCP
1.4 link — set it to `1.4`: Prime embeds the claimed level in its
Widevine keys, and UHD keys (HDCP 2.2 policy) are unusable on such a
link. Prime never serves UHD to a 1.4 link regardless.
Server-provided app settings are available through **Player** -> **App settings...**.
They remain server-authoritative and become read-only while disconnected.

## Requirements

- Kodi `21.3+` (Kodi does not check this when it installs the add-on)
- vibecast running with player server enabled (default port `8010`)
- Dependencies from Kodi repo:
  - `script.module.inputstreamhelper`
  - `script.module.websocket`

## Limits

The add-on refuses streams that Kodi would open as a playlist or a disc image, because
Kodi would then open the entries, whatever their protocol. This includes an HLS stream
whose URL ends in `.m3u` instead of `.m3u8`.

## Install

1. Zip the add-on directory:

   ```bash
   cd kodi
   zip -r service.vibecast.zip service.vibecast
   ```

2. In Kodi: `Add-ons` -> `Install from zip file` -> select
   `service.vibecast.zip`.

3. Configure add-on settings:
   - `vibecast host`: host where vibecast player server is reachable
   - `vibecast port`: usually `8010`

   Changed settings need no restart. A change to the address or to a **Player**
   setting makes the add-on reconnect, which stops the current playback. After
   another player took over this one's id, only a changed address does. Changed
   ping settings apply from the next connection.

## vibecast side

Start the vibecast receiver so Kodi can reach the player server endpoint. The
player bridge is on by default at `:8010` — no separate flag is needed:

```bash
cargo run -p vibecast-cli
```

or, after `cargo build -p vibecast-cli --release`:

```bash
./target/release/vibecast
```

If you run vibecast and Kodi on different machines, ensure firewall/network rules
allow Kodi to reach `http://<vibecast-host>:8010` and
`ws://<vibecast-host>:8010/player`.

# vibecast capture (dev tool)

A standalone developer tool for reverse-engineering Google Cast apps. It is
**not** part of the vibecast binary or its build: it is a separate
[uv](https://docs.astral.sh/uv/)-managed project that uses the
`vibecast-primitives-ffi` Rust crate through generated Python bindings.

In one process, it runs:

- **Multi-target Cast MITM daemon** — shadows only the real receivers you add
  via CLI (e.g. an Onn 4K Pro or Shield), each with its own stable `device_id`,
  OS-assigned CastV2 port, and mDNS advertisement (`<name> [capture]`).
- **Session-gated HTTP/HTTPS recording** — runs [mitmproxy](https://mitmproxy.org)
  as a library in **WireGuard mode** (one peer at a time). Between Cast
  sessions, mitmproxy still decrypts non-`ignore_hosts` HTTPS traffic. While a
  shadow has `--http`, it keeps the latest flows in a bounded in-memory ring buffer
  (capped by age, count, and bytes) and writes
  `http.jsonl` only while an HTTP-enabled shadow has an active session. The recorder
  stores text bodies up to 256 KiB; for larger ones it keeps only the start or the size.
  Streaming types (`text/event-stream`, NDJSON/JSON-seq), non-textual responses (for
  example media or binary API payloads), and request/response bodies over 1 MB stream
  through and record a `{"_binary": true, "streamed": true, ...}` or
  `{"_truncated": true, "streamed": true, ...}` placeholder object in `http.jsonl`. The
  recorder drops WebSocket messages without recording them.
- **Auto-segmented timelines** — ignores routine LAN probes and creates a
  private (`0700`/`0600`) session directory (`captures/<ts>_<shadow>_<appId>/`)
  when a sender launches an app, when the device first reports a running app (even
  one that another sender started), or when an app message passes in either direction
  while no session is open. It holds `cast.jsonl`, optional
  `http.jsonl`, `meta.json`, and a merged `timeline.jsonl` on close.

## One-time host setup

On the host running the capture daemon (e.g. colocated with `vibecast` on
`10.0.30.21`):

1. Install [uv](https://docs.astral.sh/uv/).
2. Build the Rust bindings into `./generated`:
   ```sh
   ./regenerate-bindings.sh
   ```
3. Run `uv sync` to install the Python dependencies, including `mitmproxy`.

## Daemon + CLI workflow

Start the daemon (defaults: `--certs ~/.vibecast/certs.json`,
`--state-dir` (`$VIBECAST_CAPTURE_STATE_DIR` or `~/.vibecast/capture`),
`--out <state-dir>/captures`, `--socket <state-dir>/capture.sock`,
WireGuard `:51820`):

```sh
uv run capture.py daemon
```

Add/remove shadow targets live without restarting the daemon. mitmproxy's
WireGuard listener serves one peer at a time, so at most one shadow may enable
`--http` concurrently. An `--http` shadow without `--wg-client-ip` records only
flows from `10.0.0.1`, the IP of the default `export-device-bundle --address
10.0.0.1/32`; if you exported with another `--address`, pass its bare IP as
`--wg-client-ip`, and to `daemon` as `--tunnel-ip` so that `status` finds the
tunnel:

```sh
# Shadow the rooted Onn with HTTPS capture enabled
uv run capture.py add onn --upstream 10.0.30.40 --model "Chromecast" --http

# Cast-only shadow of any stock Chromecast/TV on the LAN
uv run capture.py add living-room --upstream 10.0.30.50

# Force app availability or spoof DEVICE_INFO fields
uv run capture.py add netflix-test --upstream 10.0.30.40 \
  --model "Chromecast" --available CA5E8412 --spoof deviceCapabilities=2115

# Inspect and manage
uv run capture.py list
uv run capture.py status
uv run capture.py sessions
uv run capture.py remove living-room
uv run capture.py merge ~/.vibecast/capture/captures/<session>
```

To run under systemd (emits `User=`, `Environment=HOME=`, `UMask=0077`, and
the resolved `uv` binary path so the service shares your `~/.mitmproxy` and
`~/.vibecast` directories without running as root):

```sh
uv run capture.py systemd-unit | sudo tee /etc/systemd/system/vibecast-capture.service >/dev/null
sudo systemctl daemon-reload && sudo systemctl enable --now vibecast-capture
```

If an executable named `vibecast-capture` is next to `capture.py`, such as your own
launcher, the unit runs it instead of `uv run capture.py`, with `daemon` and its options
as arguments. With another `--uv-bin` than `uv`, the unit uses that one.

If your host runs `vibecast-signer` instead of a static `certs.json` manifest,
replace `--certs` with `--auth-url` and `--auth-tls-key` (the signer's
`--sync-key-path`), plus `--auth-token-file` if the signer runs with `--token-file`.
The signer's files are `0600` and owned by `vibecast`, so this example runs the
daemon as that user. Before you run it:

- Give `vibecast` a home directory. The setup in `docs/signer.md` creates none:
  ```sh
  sudo install -d -m 700 -o vibecast -g vibecast "$(getent passwd vibecast | cut -d: -f6)"
  ```
- Run it from a checkout (with `generated/`) that `vibecast` can read, and where it
  can write `tools/capture/.venv`. The unit uses the path of this checkout.
- Install `uv` where `vibecast` can execute it, such as `/usr/local/bin`. The unit
  uses the `uv` on your `PATH`, or the one from `--uv-bin`.

```sh
uv run capture.py systemd-unit \
  --user vibecast \
  --auth-url http://127.0.0.1:8011 \
  --auth-tls-key /var/lib/cast-bridge/device.key.pem \
  --auth-token-file /var/lib/cast-bridge/signer.token \
  | sudo tee /etc/systemd/system/vibecast-capture.service >/dev/null
```

With `--user vibecast`, the daemon's state directory, control socket and
`~/.mitmproxy` (its CA and WireGuard keys) are in `vibecast`'s home, not yours,
and the control socket accepts only that user. Run the one-time
`export-device-bundle` and every CLI command as that user, for example
`sudo -u vibecast -H uv run capture.py list`. A bundle exported as your own user
carries a different CA and WireGuard key, so the device cannot use it. Give the
export an `--out` directory that `vibecast` can create, such as
`--out ~vibecast/device-bundle`, and copy the files out with `sudo`: only
`vibecast` can read that directory.

By default, `daemon` passes pinned Google hosts
(`^clients[0-9]*\.google\.com:443$`,
`^connectivitycheck\.gstatic\.com:443$`) through without TLS interception;
use `daemon --ignore-host REGEX` (repeatable) to add more or
`daemon --no-default-ignore-hosts` to disable the defaults.

## One-time rooted Android 14+ setup (for HTTPS capture)

On the capture host, after running `uv run capture.py daemon` (without
`--no-http`) once (so `~/.mitmproxy/mitmproxy-ca-cert.pem` and
`~/.mitmproxy/wireguard.conf` exist):

```sh
uv run capture.py export-device-bundle --endpoint 10.0.30.21:51820
```

This writes two files into `./device-bundle/`:

1. **`vibecast-mitm-ca-magisk.zip`** — Magisk module that injects the
   mitmproxy CA into Android 14+'s `/apex/com.android.conscrypt/cacerts` (via a
   `0755` `tmpfs` staged inside root-only `/data/adb`, plus `nsenter` into the mount
   namespaces of init, `zygote` and every process that runs at boot), legacy
   `/system/etc/security/cacerts`, and the user CA store
   (`/data/misc/user/0/cacerts-added`, for Chrome 140+). Install in Magisk Manager
   and reboot once. When you finish capturing, remove the module and reboot; this
   also deletes the CA from the user store. If you installed the module before this
   cleanup existed, export it again, install it over the old one and reboot; then
   remove it and reboot again.
2. **`wg_mitm.conf`** (mode `0600`) — WireGuard client profile with
   `AllowedIPs` excluding `10.0.0.0/8` by default while always re-including
   the tunnel `DNS` IP (`10.0.0.53/32`). Passing `--exclude-cidr` replaces the
   default `10.0.0.0/8` rather than adding to it; on `192.168.0.0/16` or
   `172.16.0.0/12` LANs, pass `--exclude-cidr` for your LAN subnet (repeat
   `--exclude-cidr 10.0.0.0/8` if you also want `10/8` excluded, and optionally
   pass `--exclude-cidr 224.0.0.0/4` if mDNS multicast is affected).
   Install the WireGuard app, import `wg_mitm.conf`, and **toggle it on/off
   manually** when capturing. This tool never toggles the tunnel — `status`
   only prints a read-only adb hint. The tunnel carries only IPv4: on a network
   with IPv6, apps can bypass it, and their requests are missing from
   `http.jsonl`. Capture on a network without IPv6.

## Legacy single-shot mode

Invoke without a subcommand to run a single foreground session:

```sh
uv run capture.py --certs ~/.vibecast/certs.json --upstream 192.168.2.6
uv run capture.py --certs ~/.vibecast/certs.json --upstream 192.168.2.6 --no-http
```

## Layout

```
auth.py                  # device auth: certs.json manifest, or vibecast-signer (/identity + /sign)
capture.py               # CLI + daemon entrypoint + Cast MITM proxy
common.py                # stdlib-only private-file, atomic-write, and host:port helpers
daemon.py                # multi-target runtime, SessionTracker, Unix RPC, systemd
device_bundle.py         # Android 14+ Magisk CA module + wg_mitm.conf exporter
mitm_addon.py            # HttpJsonl (legacy) + SessionHttpRouter (ring-buffered)
regenerate-bindings.sh   # build cdylib + generate ./generated bindings
tests/                   # unit tests (stdlib unittest)
generated/               # git-ignored: vibecast_primitives_ffi.py + native lib
state/                   # git-ignored: optional local daemon state
captures/                # git-ignored: output of the single-shot mode (the daemon uses <state-dir>)
device-bundle/           # git-ignored: exported Magisk ZIP + wg_mitm.conf
```

Re-run `./regenerate-bindings.sh` after changing `crates/vibecast-primitives-ffi`.

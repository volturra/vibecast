# vibecast capture (dev tool)

A standalone developer tool for reverse-engineering Google Cast apps. It is
**not** part of the vibecast binary and pulls in no Python at build time — it is
a separate [uv](https://docs.astral.sh/uv/)-managed project that consumes the
`vibecast-primitives-ffi` Rust crate through its generated Python bindings.

What it does, in one process:

- **Multi-target Cast MITM daemon** — shadows only the real receivers you add
  via CLI (e.g. an Onn 4K Pro or Shield), each with its own stable `device_id`,
  OS-assigned CastV2 port, and mDNS advertisement (`<name> [capture]`).
- **Session-gated HTTP/HTTPS capture** — runs [mitmproxy](https://mitmproxy.org)
  as a library in **WireGuard mode**; stays idle in pass-through between Cast
  sessions and writes `http.jsonl` (with a short pre-launch ring buffer) only
  while an HTTP-enabled shadow has an active session.
- **Auto-segmented timelines** — ignores routine LAN probes and creates a
  session directory (`captures/<ts>_<shadow>_<appId>/`) per launched app,
  writing `cast.jsonl`, optional `http.jsonl`, `meta.json`, and a merged
  `timeline.jsonl` on close.

## One-time host setup

On the host running the capture daemon (e.g. colocated with `vibecast` on
`10.0.30.21`):

1. Install [uv](https://docs.astral.sh/uv/). `mitmproxy` is installed
   automatically by `uv sync` from `pyproject.toml`.
2. Build the Rust bindings into `./generated`:
   ```sh
   ./regenerate-bindings.sh
   ```
3. `uv sync`.

## Daemon + CLI workflow

Start the daemon (defaults: `--certs ~/.vibecast/certs.json`,
`--state-dir ~/.vibecast/capture`, `--out <state-dir>/captures`,
`--socket <state-dir>/capture.sock`, WireGuard `:51820`):

```sh
uv run capture.py daemon
```

Add/remove shadow targets live without restarting the daemon:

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

To run under systemd:

```sh
uv run capture.py systemd-unit --write /etc/systemd/system/vibecast-capture.service
sudo systemctl daemon-reload && sudo systemctl enable --now vibecast-capture
```

Pinned Google hosts (`clients*.google.com:443`,
`connectivitycheck.gstatic.com:443`) are passed through untouched by default;
use `--ignore-host REGEX` (repeatable) to add more or
`--no-default-ignore-hosts` to disable the defaults.

## One-time rooted Android 14+ setup (for HTTPS capture)

On the capture host, after running `uv run capture.py daemon` once (so
`~/.mitmproxy/mitmproxy-ca-cert.pem` and `~/.mitmproxy/wireguard.conf` exist):

```sh
uv run capture.py export-device-bundle --endpoint 10.0.30.21:51820
```

This writes two files into `./device-bundle/`:

1. **`vibecast-mitm-ca-magisk.zip`** — Magisk module that injects the
   mitmproxy CA into Android 14+'s `/apex/com.android.conscrypt/cacerts` (via
   `tmpfs` + `nsenter` into `zygote`/`mediashell` mount namespaces) and legacy
   `/system/etc/security/cacerts`. Install in Magisk Manager and reboot once.
2. **`wg_mitm.conf`** (mode `0600`) — WireGuard client profile with
   `AllowedIPs` excluding `10.0.0.0/8` (override with `--exclude-cidr`) so LAN
   CastV2/mDNS stay local. Install the WireGuard app, import `wg_mitm.conf`, and
   **toggle it on/off manually** when capturing. This tool never toggles the
   tunnel — `status` only prints a read-only adb hint.

## Legacy single-shot mode

Invoking without a subcommand still runs a single foreground session:

```sh
uv run capture.py --certs ~/.vibecast/certs.json --upstream 192.168.2.6
uv run capture.py --certs ~/.vibecast/certs.json --upstream 192.168.2.6 --no-http
```

## Layout

```
capture.py               # CLI + daemon entrypoint + Cast MITM proxy
daemon.py                # multi-target runtime, SessionTracker, Unix RPC, systemd
device_bundle.py         # Android 14+ Magisk CA module + wg_mitm.conf exporter
mitm_addon.py            # HttpJsonl (legacy) + SessionHttpRouter (ring-buffered)
regenerate-bindings.sh   # build cdylib + generate ./generated bindings
tests/                   # unit tests (stdlib unittest)
generated/               # git-ignored: vibecast_primitives_ffi.py + native lib
state/                   # git-ignored: optional local daemon state
captures/                # git-ignored: per-session capture output
device-bundle/           # git-ignored: exported Magisk ZIP + wg_mitm.conf
```

Re-run `./regenerate-bindings.sh` after changing `crates/vibecast-primitives-ffi`.

"""Developer capture tool for reverse-engineering Google Cast apps.

Sits between Cast senders (phones) and genuine receivers (e.g. an Onn 4K Pro or
NVIDIA Shield), relaying CastV2 messages and logging them to ``cast.jsonl``. It
answers device auth itself.
In parallel it runs mitmproxy (as a library, in WireGuard mode) so a rooted
receiver's decrypted HTTP/HTTPS egress is logged to ``http.jsonl``.

Recommended usage (multi-target daemon + CLI)::

    uv run capture.py daemon
    uv run capture.py add onn --upstream 10.0.30.40 --model "Chromecast" --http
    uv run capture.py list
    uv run capture.py status
    uv run capture.py sessions
    uv run capture.py export-device-bundle --endpoint 10.0.30.21:51820

Invoke without a subcommand to run legacy single-shot mode::

    uv run capture.py --certs ~/.vibecast/certs.json --upstream 192.168.2.6

See README.md for setup details.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import ipaddress
import json
import os
import pwd
import shutil
import signal
import ssl
import subprocess
import sys
import zlib
from collections.abc import Callable
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import Any

from auth import (
    ExternalAuthBundle,
    ManifestAuthBundle,
    check_auth_options,
    warn_if_permissive,
)
from common import (
    CONNECTION_NAMESPACE as CONNECTION,
    DEFAULT_MODEL,
    DEFAULT_WG_ADDRESS,
    DEFAULT_WG_CLIENT_IP,
    DEFAULT_WG_DNS,
    DEVICE_AUTH_NAMESPACE as DEVICE_AUTH,
    DISCOVERY_NAMESPACE as DISCOVERY,
    LISTEN_HOST,
    RECEIVER_NAMESPACE as RECEIVER,
    close_file_safely,
    ensure_private_dir,
    json_text,
    normalize_device_id,
    open_private_append,
    parse_upstream_spec,
    sanitize_console,
)
from daemon import (
    DEFAULT_IGNORE_HOSTS,
    CaptureDaemon,
    DaemonNotRunningError,
    SessionTracker,
    ShadowConfig,
    check_spoof_keys,
    list_sessions,
    merge_session,
    render_systemd_unit,
    rpc_call,
    start_cast_server,
    teardown_tasks,
    wait_server_closed,
)

_PRIMITIVES: Any = None


def load_primitives() -> Any:
    """Lazily import the generated ``vibecast_primitives_ffi`` bindings."""
    global _PRIMITIVES
    if _PRIMITIVES is not None:
        return _PRIMITIVES
    generated = str(Path(__file__).parent / "generated")
    if generated not in sys.path:
        sys.path.insert(0, generated)
    try:
        import vibecast_primitives_ffi as vc
    except ImportError as exc:  # pragma: no cover - setup guard
        sys.exit(
            f"Could not import the vibecast primitives bindings ({exc}).\n"
            "Generate them first:  ./regenerate-bindings.sh   (see README.md)."
        )
    _PRIMITIVES = vc
    return vc


def default_state_dir(*, home: Path | None = None) -> Path:
    if home is not None:
        return home / ".vibecast" / "capture"
    env = os.environ.get("VIBECAST_CAPTURE_STATE_DIR")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".vibecast" / "capture"


def default_certs_path(*, home: Path | None = None) -> Path:
    base = home if home is not None else Path.home()
    return base / ".vibecast" / "certs.json"


def _expand_for_home(path: Path, home: Path | None) -> Path:
    raw = str(path)
    if home is not None and (raw == "~" or raw.startswith("~/")):
        return home / raw[2:] if raw.startswith("~/") else home
    # Absolute, because the service runs in another directory.
    return path.expanduser().absolute()


_UPSTREAM_CONNECT_SECONDS = 10.0
_MAX_FALLBACK_DECOMPRESS_BYTES = 1024 * 1024
_MAX_UNKNOWN_PROTO_FIELDS = 16
_MAX_VARINT_BYTES = 10


def _read_varint(data: bytes, pos: int) -> tuple[int, int] | None:
    """Decode a bounded protobuf base-128 varint starting at ``pos``."""
    value = 0
    shift = 0
    for idx in range(_MAX_VARINT_BYTES):
        if pos + idx >= len(data):
            return None
        byte = data[pos + idx]
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos + idx + 1
        shift += 7
    return None


def _inspect_raw_cast_protobuf(body: bytes) -> tuple[int | None, int | None, dict[str, Any]]:
    """Scan a raw CastMessage protobuf body for header fields and unknown fields >= 8."""
    raw_proto_version: int | None = None
    raw_payload_type: int | None = None
    unknown_fields: dict[str, Any] = {}
    # One limit for the whole frame, or many small compressed fields could fill the memory.
    budget = _MAX_FALLBACK_DECOMPRESS_BYTES
    pos = 0
    end = len(body)

    while pos < end:
        tag_res = _read_varint(body, pos)
        if tag_res is None:
            break
        tag, pos = tag_res
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            break

        if wire_type == 0:
            val_res = _read_varint(body, pos)
            if val_res is None:
                break
            val, pos = val_res
            if field_num == 1:
                raw_proto_version = val
            elif field_num == 5:
                raw_payload_type = val
            elif field_num >= 8 and len(unknown_fields) < _MAX_UNKNOWN_PROTO_FIELDS:
                unknown_fields[str(field_num)] = val
        elif wire_type == 1:
            if pos + 8 > end:
                break
            if field_num >= 8 and len(unknown_fields) < _MAX_UNKNOWN_PROTO_FIELDS:
                unknown_fields[str(field_num)] = int.from_bytes(body[pos : pos + 8], "little")
            pos += 8
        elif wire_type == 2:
            len_res = _read_varint(body, pos)
            if len_res is None:
                break
            length, pos = len_res
            if pos + length > end:
                break
            val_bytes = body[pos : pos + length]
            pos += length
            if field_num >= 8 and len(unknown_fields) < _MAX_UNKNOWN_PROTO_FIELDS:
                value, inflated_len = _decode_fallback_binary(val_bytes, budget)
                unknown_fields[str(field_num)] = value
                budget -= inflated_len
        elif wire_type == 5:
            if pos + 4 > end:
                break
            if field_num >= 8 and len(unknown_fields) < _MAX_UNKNOWN_PROTO_FIELDS:
                unknown_fields[str(field_num)] = int.from_bytes(body[pos : pos + 4], "little")
            pos += 4
        else:
            break

    return raw_proto_version, raw_payload_type, unknown_fields


def _decode_fallback_binary(
    raw: bytes, limit: int = _MAX_FALLBACK_DECOMPRESS_BYTES
) -> tuple[Any, int]:
    """Decode a non-deviceauth binary payload (e.g. CastV2 v3 compressed/UTF-8 JSON).

    Inflates at most ``limit`` bytes. Returns the value and the number of bytes inflated.
    """
    inflated_len = 0
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        return _json_or_text(text), 0

    wbits: int | None = None
    if raw.startswith(b"\x1f\x8b"):
        wbits = 16 + zlib.MAX_WBITS
    elif raw[:1] == b"\x78":
        wbits = zlib.MAX_WBITS

    if wbits is not None:
        try:
            decomp = zlib.decompressobj(wbits=wbits)
            inflated = decomp.decompress(raw, limit + 1)
            inflated_len = min(len(inflated), limit)
            if len(inflated) <= limit and decomp.eof:
                return _json_or_text(inflated.decode("utf-8")), inflated_len
        except (zlib.error, UnicodeDecodeError):
            pass

    return {"_binary_len": len(raw), "_binary_hex_prefix": raw[:32].hex()}, inflated_len


def _json_or_text(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return text


def _decode_cast_frame(msg: Any, raw_frame: bytes | None = None) -> tuple[str, Any]:
    vc = load_primitives()
    payload_type = "binary" if msg.payload_type == vc.PayloadType.BINARY else "string"
    payload = json.loads(vc.decode_payload_json(msg))
    if (
        (payload is None or payload_type == "binary")
        and msg.payload_binary
        and msg.namespace != DEVICE_AUTH
    ):
        payload, _inflated_len = _decode_fallback_binary(bytes(msg.payload_binary))
    if (
        payload is None
        and msg.namespace != DEVICE_AUTH
        and raw_frame is not None
        and len(raw_frame) > 4
    ):
        raw_proto_version, raw_payload_type, unknown_fields = _inspect_raw_cast_protobuf(
            raw_frame[4:]
        )
        if raw_payload_type is not None and raw_payload_type not in (0, 1):
            payload_type = f"unknown({raw_payload_type})"
        if len(unknown_fields) == 1:
            only_val = next(iter(unknown_fields.values()))
            if isinstance(only_val, dict) and "_binary_len" not in only_val:
                return payload_type, only_val
        diag: dict[str, Any] = {}
        if raw_proto_version not in (None, 0):
            diag["_raw_proto_version"] = raw_proto_version
        if raw_payload_type not in (None, 0, 1):
            diag["_raw_payload_type"] = raw_payload_type
        if unknown_fields:
            diag["_unknown_fields"] = unknown_fields
        if diag:
            payload = diag
    return payload_type, payload


def _build_cast_entry(
    conn_id: int, direction: str, msg: Any, payload_type: str, payload: Any
) -> dict[str, Any]:
    return {
        "layer": "cast",
        "direction": direction,
        "connection_id": conn_id,
        "source_id": msg.source_id,
        "destination_id": msg.destination_id,
        "namespace": msg.namespace,
        "payload_type": payload_type,
        "payload": payload,
    }


def _print_cast_frame(
    direction: str, namespace: str, payload: Any, *, shadow_name: str | None = None
) -> None:
    ns = sanitize_console(namespace.removeprefix("urn:x-cast:"))
    label = sanitize_console(_cast_label(payload))
    prefix = f"{sanitize_console(shadow_name):<12} " if shadow_name is not None else ""
    print(f"  cast  {prefix}{direction:<16} {ns:<28} {label}", flush=True)


# ---------------------------------------------------------------------------
# JSONL recorder (legacy single-shot cast stream)
# ---------------------------------------------------------------------------


def _cast_label(payload: Any) -> str:
    """A concise one-line label for a decoded Cast payload (console output).

    Without the content, which can hold access tokens: this can go to the system journal.
    """
    if isinstance(payload, dict):
        for key in ("type", "responseType", "_decoded"):
            if isinstance(payload.get(key), str) and payload[key]:
                return payload[key][:40]
        return ",".join(payload)[:80] or "{}"
    return "" if payload is None else f"({type(payload).__name__})"


class CastLog:
    """Append-only ``cast.jsonl`` writer with a monotonic sequence."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._file = open_private_append(self._path)
        self._seq = count(1)

    def close(self) -> None:
        close_file_safely(self._file, str(self._path))

    def _write(self, entry: dict[str, Any]) -> None:
        now = datetime.now(tz=UTC)
        record = {
            "seq": next(self._seq),
            "ts": now.isoformat(),
            "ts_unix_ms": int(now.timestamp() * 1000),
            **entry,
        }
        self._file.write(json_text(record) + "\n")

    def meta(self, event: str, **fields: Any) -> None:
        self._write({"layer": "meta", "event": event, **fields})

    def cast(
        self, conn_id: int, direction: str, msg: Any, raw_frame: bytes | None = None
    ) -> None:
        payload_type, payload = _decode_cast_frame(msg, raw_frame=raw_frame)
        self._write(_build_cast_entry(conn_id, direction, msg, payload_type, payload))
        _print_cast_frame(direction, msg.namespace, payload)


# ---------------------------------------------------------------------------
# TLS contexts
# ---------------------------------------------------------------------------


def build_client_ctx() -> ssl.SSLContext:
    """Client context for the upstream leg (senders never verify receivers)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


# ---------------------------------------------------------------------------
# Cast MITM proxy
# ---------------------------------------------------------------------------


async def _frames(reader: asyncio.StreamReader):
    """Yield decoded CastMessages from a stream using the FFI framing."""
    vc = load_primitives()
    buf = bytearray()
    while True:
        chunk = await reader.read(65536)
        if not chunk:
            return
        buf += chunk
        while True:
            # Pass one frame at a time: the call copies its whole argument. A frame that
            # is still incomplete goes as its length prefix, whose size limit is checked.
            end = 4 + int.from_bytes(buf[:4], "big")
            parsed = vc.try_parse_frame(bytes(buf[: end if len(buf) >= end else 4]))
            if parsed is None:
                break
            raw_frame = bytes(buf[: parsed.consumed])
            del buf[: parsed.consumed]
            yield parsed.message, raw_frame


def _parse_obj(payload_utf8: str) -> dict[str, Any] | None:
    """Parse a string payload as a JSON object, or None if it isn't one."""
    try:
        data = json.loads(payload_utf8)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _with_payload(msg: Any, data: dict[str, Any]) -> Any:
    """Return a copy of `msg` carrying `data` as its (string) JSON payload."""
    vc = load_primitives()
    return vc.CastMessage(
        protocol_version=msg.protocol_version,
        source_id=msg.source_id,
        destination_id=msg.destination_id,
        namespace=msg.namespace,
        payload_type=vc.PayloadType.STRING,
        payload_utf8=json.dumps(data),
        payload_binary=None,
    )


class CastProxy:
    def __init__(
        self,
        bundle: Any,
        upstream: str,
        upstream_port: int,
        log: CastLog | None = None,
        device_info: dict[str, Any] | None = None,
        available_apps: set[str] | None = None,
        all_apps_available: bool = False,
        tracker: SessionTracker | None = None,
    ) -> None:
        self._bundle = bundle
        self._upstream = upstream
        self._upstream_port = upstream_port
        self._log = log
        self._tracker = tracker
        # DEVICE_INFO field overrides applied to device->sender messages so
        # senders see a spoofed model/name/capabilities while the real receiver
        # still handles everything (lets apps that block "unsupported" platforms
        # cast anyway).
        self._device_info = device_info or {}
        # App IDs to force APP_AVAILABLE in GET_APP_AVAILABILITY replies (some
        # senders hide the device for an app the receiver reports unavailable).
        self._available_apps = available_apps or set()
        self._all_apps_available = all_apps_available
        self._client_ctx = build_client_ctx()
        self._conn_ids = count(1)
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._active_tasks: set[asyncio.Task[Any]] = set()

    async def close_clients(self) -> None:
        """Close all active CastV2 sockets and cancel their relay tasks."""
        for writer in list(self._active_writers):
            with contextlib.suppress(OSError, ssl.SSLError):
                writer.close()
        for task in list(self._active_tasks):
            task.cancel()
        if self._active_tasks:
            await asyncio.gather(*list(self._active_tasks), return_exceptions=True)

    def _meta(self, event: str, **fields: Any) -> None:
        if self._tracker is not None:
            self._tracker.meta(event, **fields)
        elif self._log is not None:
            try:
                self._log.meta(event, **fields)
            except OSError as exc:
                self._warn_not_recorded(exc)

    def _warn_not_recorded(self, exc: Exception) -> None:
        target = self._tracker.shadow.name if self._tracker is not None else self._upstream
        print(
            f"warning: Cast capture recording failed for {target}: {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )

    def _record_cast(
        self, conn_id: int, direction: str, msg: Any, raw_frame: bytes | None = None
    ) -> None:
        try:
            if self._tracker is not None:
                payload_type, payload = _decode_cast_frame(msg, raw_frame=raw_frame)
                self._tracker.cast_record(
                    conn_id,
                    direction,
                    msg.source_id,
                    msg.destination_id,
                    msg.namespace,
                    payload_type,
                    payload,
                )
                _print_cast_frame(
                    direction, msg.namespace, payload, shadow_name=self._tracker.shadow.name
                )
            elif self._log is not None:
                self._log.cast(conn_id, direction, msg, raw_frame=raw_frame)
        except Exception as exc:  # noqa: BLE001 — a frame that cannot be recorded is still relayed
            self._warn_not_recorded(exc)

    async def handle_sender(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        conn_id = next(self._conn_ids)
        peer = str(writer.get_extra_info("peername"))
        if self._tracker is not None:
            self._tracker.on_connect(conn_id, peer)
        else:
            self._meta("sender_connected", connection_id=conn_id, peer=peer)
        self._active_writers.add(writer)
        try:
            async with asyncio.timeout(_UPSTREAM_CONNECT_SECONDS):
                up_reader, up_writer = await asyncio.open_connection(
                    self._upstream, self._upstream_port, ssl=self._client_ctx
                )
        except OSError as exc:  # TimeoutError too
            self._active_writers.discard(writer)
            self._meta("upstream_connect_failed", connection_id=conn_id, error=str(exc) or "timed out")
            if self._tracker is not None:
                self._tracker.on_disconnect(conn_id)
            writer.close()
            return
        except BaseException:
            self._active_writers.discard(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except (asyncio.CancelledError, OSError, ssl.SSLError):
                pass
            if self._tracker is not None:
                self._tracker.on_disconnect(conn_id)
            else:
                self._meta("sender_disconnected", connection_id=conn_id)
            raise

        s2u = asyncio.create_task(self._sender_to_upstream(conn_id, reader, writer, up_writer))
        u2s = asyncio.create_task(self._upstream_to_sender(conn_id, up_reader, writer))
        self._active_writers.add(up_writer)
        self._active_tasks.update((s2u, u2s))
        outer_cancelled = False
        current = asyncio.current_task()
        try:
            await asyncio.wait({s2u, u2s}, return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:
            outer_cancelled = True
        finally:
            for task in (s2u, u2s):
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    if current is not None and current.cancelling() > 0:
                        outer_cancelled = True
                except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
                    pass
                except Exception as exc:  # noqa: BLE001 — log relay/capture errors instead of hiding
                    print(
                        f"warning: Cast relay task failed (conn={conn_id}): "
                        f"{type(exc).__name__}: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
                self._active_tasks.discard(task)
            for w in (writer, up_writer):
                self._active_writers.discard(w)
                w.close()
                try:
                    await w.wait_closed()
                except asyncio.CancelledError:
                    outer_cancelled = True
                except (OSError, ssl.SSLError):
                    pass
            if self._tracker is not None:
                self._tracker.on_disconnect(conn_id)
            else:
                self._meta("sender_disconnected", connection_id=conn_id)
        if outer_cancelled:
            raise asyncio.CancelledError

    async def _sender_to_upstream(self, conn_id, reader, writer, up_writer) -> None:
        vc = load_primitives()
        async for msg, raw_frame in _frames(reader):
            if msg.namespace == DEVICE_AUTH:
                # Answer device auth here (harvested signature or vibecast-signer); the
                # real receiver's response binds *its* cert and can't be relayed.
                self._record_cast(conn_id, "sender_to_proxy", msg, raw_frame=raw_frame)
                ssl_object = writer.get_extra_info("ssl_object")
                reply = await self._bundle.device_auth_reply(
                    msg, ssl_object.context if ssl_object is not None else None, vc
                )
                if reply is None:
                    continue
                self._record_cast(conn_id, "proxy_to_sender", reply)
                writer.write(vc.serialize_frame(reply))
                await writer.drain()
            else:
                self._record_cast(conn_id, "sender_to_device", msg, raw_frame=raw_frame)
                out = self._rewrite_connect(conn_id, msg)
                up_writer.write(raw_frame if out is msg else vc.serialize_frame(out))
                await up_writer.drain()

    def _rewrite_connect(self, conn_id: int, msg: Any) -> Any:
        """Strip ``protocolVersion`` from CONNECT so receivers emit UTF-8 JSON payloads."""
        if msg.namespace != CONNECTION or not msg.payload_utf8:
            return msg
        data = _parse_obj(msg.payload_utf8)
        if data is None or data.get("type") != "CONNECT" or "protocolVersion" not in data:
            return msg
        downgraded = dict(data)
        orig_ver = downgraded.pop("protocolVersion")
        self._meta(
            "connect_protocol_downgraded",
            connection_id=conn_id,
            original_protocol_version=orig_ver,
        )
        return _with_payload(msg, downgraded)

    async def _upstream_to_sender(self, conn_id, up_reader, writer) -> None:
        vc = load_primitives()
        async for msg, raw_frame in _frames(up_reader):
            self._record_cast(conn_id, "device_to_sender", msg, raw_frame=raw_frame)
            out = self._rewrite_device_info(conn_id, msg)
            out = self._rewrite_app_availability(conn_id, out)
            writer.write(raw_frame if out is msg else vc.serialize_frame(out))
            await writer.drain()

    def _rewrite_device_info(self, conn_id: int, msg: Any) -> Any:
        """Apply DEVICE_INFO field overrides to a device->sender message."""
        if not self._device_info or msg.namespace != DISCOVERY or not msg.payload_utf8:
            return msg
        data = _parse_obj(msg.payload_utf8)
        if data is None or data.get("type") != "DEVICE_INFO":
            return msg

        changes = {k: v for k, v in self._device_info.items() if data.get(k) != v}
        if not changes:
            return msg
        data.update(changes)
        self._meta("device_info_rewritten", connection_id=conn_id, changes=changes)
        print(
            "  edit  DEVICE_INFO  "
            + sanitize_console(", ".join(f"{k}={v!r}" for k, v in changes.items())),
            flush=True,
        )
        return _with_payload(msg, data)

    def _rewrite_app_availability(self, conn_id: int, msg: Any) -> Any:
        """Flip configured app ids (or all apps when ``all_apps_available``) to ``APP_AVAILABLE``."""
        if not self._all_apps_available and not self._available_apps:
            return msg
        if msg.namespace != RECEIVER or not msg.payload_utf8:
            return msg
        data = _parse_obj(msg.payload_utf8)
        if data is None or data.get("responseType") != "GET_APP_AVAILABILITY":
            return msg
        availability = data.get("availability")
        if not isinstance(availability, dict):
            return msg

        changed = {}
        for app_id, status in availability.items():
            if (
                self._all_apps_available or app_id in self._available_apps
            ) and status != "APP_AVAILABLE":
                changed[app_id] = status
                availability[app_id] = "APP_AVAILABLE"
        if not changed:
            return msg
        self._meta("app_availability_rewritten", connection_id=conn_id, changed=changed)
        print(
            "  edit  APP_AVAILABILITY  "
            + sanitize_console(", ".join(f"{a}:{s}->APP_AVAILABLE" for a, s in changed.items())),
            flush=True,
        )
        return _with_payload(msg, data)


# ---------------------------------------------------------------------------
# WireGuard tunnel status (read-only; the user enables/disables the tunnel)
# ---------------------------------------------------------------------------


class Tunnel:
    """Read-only view of the on-device WireGuard tunnel that routes egress to
    mitmproxy. This tool never enables, disables, or otherwise changes the
    tunnel — the user controls it in the WireGuard app. Detection is a best-effort
    convenience and requires adb + root; capture works regardless.
    """

    def __init__(self, tunnel: str, tunnel_ip: str, serial: str | None) -> None:
        self.tunnel = tunnel
        self.tunnel_ip = tunnel_ip
        self.serial = serial

    def _adb(self, *args: str) -> subprocess.CompletedProcess[str]:
        cmd = ["adb"] + (["-s", self.serial] if self.serial else []) + list(args)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=4, check=False)

    def adb_available(self) -> bool:
        try:
            return self._adb("get-state").stdout.strip() == "device"
        except (OSError, subprocess.SubprocessError):
            return False

    def is_up(self) -> bool | None:
        """Whether the tunnel interface is present (read-only; may need root).

        None if the device did not say, for example because it refused root.
        """
        try:
            out = self._adb("shell", "su", "-c", "ip -o addr show").stdout
        except (OSError, subprocess.SubprocessError):
            return None
        if not out.strip():
            return None  # Every device has a loopback address.
        return self.tunnel_ip in (word.split("/", 1)[0] for word in out.split())

    def status_dict(self) -> dict[str, Any]:
        reachable = self.adb_available()
        return {
            "tunnel": self.tunnel,
            "tunnel_ip": self.tunnel_ip,
            "adb_reachable": reachable,
            "up": self.is_up() if reachable else False,
        }


def print_tunnel_banner(tunnel: str, host_ip: str, wg_port: int) -> None:
    print(
        "\n"
        "  ┌─ HTTP/HTTPS capture requires the WireGuard tunnel to be ON ───────────\n"
        f"  │ Enable tunnel '{tunnel}' yourself in the WireGuard app on the device.\n"
        f"  │ It routes the receiver's egress to mitmproxy at {host_ip}:{wg_port}.\n"
        "  │ This tool never toggles the tunnel — you control it.\n"
        "  │ Requirements: mitmproxy CA trusted in the device SYSTEM store, and\n"
        "  │ the tunnel's AllowedIPs must exclude this LAN so Cast/mDNS stay local.\n"
        "  └───────────────────────────────────────────────────────────────────────\n"
    )


def report_tunnel(tunnel: Tunnel, host_ip: str, wg_port: int) -> None:
    """Print the tunnel requirement and a read-only status hint. Never mutates."""
    print_tunnel_banner(tunnel.tunnel, host_ip, wg_port)
    if not tunnel.adb_available():
        print("  · adb not reachable; make sure you have enabled the tunnel.")
        return
    up = tunnel.is_up()
    if up:
        print(f"  ✓ WireGuard tunnel '{tunnel.tunnel}' detected up.")
        return
    state = "could not be checked" if up is None else "not detected up"
    print(f"  · Tunnel '{tunnel.tunnel}' {state} — HTTP is recorded only while it is on.")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def parse_spoof_items(items: list[str]) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for item in items:
        key, sep, raw = item.partition("=")
        if not sep:
            raise ValueError(f"--spoof expects KEY=VALUE, got: {item!r}")
        try:
            value: Any = json.loads(raw)
        except json.JSONDecodeError:
            value = raw
        parsed[key] = value
    return parsed


def _make_device_info(
    device_id: str, model: str, friendly_name: str, spoof: dict[str, Any]
) -> dict[str, Any]:
    check_spoof_keys(spoof)
    return {
        **spoof,
        "deviceId": device_id,
        "deviceModel": model,
        "friendlyName": friendly_name,
    }


def build_device_info(args: argparse.Namespace, device_id: str, friendly_name: str) -> dict[str, Any]:
    """The coherent identity the proxy presents in DEVICE_INFO."""
    try:
        spoof = parse_spoof_items(args.spoof)
        return _make_device_info(device_id, args.model, friendly_name, spoof)
    except ValueError as exc:
        sys.exit(str(exc))


def local_ip_towards(target: str) -> str:
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target, 9))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def load_or_create_device_id(path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    from uuid import uuid4

    device_id = uuid4().hex
    path.write_text(device_id, encoding="utf-8")
    return device_id


# ---------------------------------------------------------------------------
# Daemon + CLI subcommands
# ---------------------------------------------------------------------------


def _resolve_paths(args: argparse.Namespace) -> tuple[Path, Path, Path]:
    state_dir = (args.state_dir or default_state_dir()).expanduser()
    socket_path = (args.socket or (state_dir / "capture.sock")).expanduser()
    out_dir = (getattr(args, "out", None) or (state_dir / "captures")).expanduser()
    return state_dir, socket_path, out_dir


def _add_auth_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--auth-url",
        default=None,
        help="Loopback vibecast-signer HTTP URL (e.g. http://127.0.0.1:8011); alternative to --certs",
    )
    parser.add_argument(
        "--auth-tls-key",
        type=Path,
        default=None,
        help=(
            "PEM private key for the /identity cert. vibecast-signer needs it; only a "
            "signer whose /identity returns the key works without, with --auth-token-file"
        ),
    )
    parser.add_argument(
        "--auth-token-file",
        type=Path,
        default=None,
        help=(
            "Bearer token file (e.g. /var/lib/cast-bridge/signer.token); needed if "
            "vibecast-signer runs with --token-file"
        ),
    )


def _load_auth_bundle_or_exit(args: argparse.Namespace, vc: Any, *, allow_default_certs: bool):
    try:
        return _load_auth_bundle(args, vc, allow_default_certs=allow_default_certs)
    except ValueError as exc:
        sys.exit(f"error: {exc}")


def _load_auth_bundle(
    args: argparse.Namespace,
    vc: Any,
    *,
    allow_default_certs: bool,
) -> tuple[Any, Callable[[], ssl.SSLContext], Path | None, str | None]:
    auth_url = getattr(args, "auth_url", None)
    auth_tls_key = getattr(args, "auth_tls_key", None)
    auth_token_file = getattr(args, "auth_token_file", None)
    certs_arg = getattr(args, "certs", None)

    check_auth_options(certs_arg, auth_url, auth_tls_key, auth_token_file)

    if auth_url is not None:
        tls_key = auth_tls_key.expanduser() if auth_tls_key is not None else None
        token_file = auth_token_file.expanduser() if auth_token_file is not None else None
        bundle = ExternalAuthBundle.connect(
            auth_url,
            tls_key=tls_key,
            token_file=token_file,
        )
        return bundle, bundle.server_ssl_ctx, None, bundle.canonical_url

    if certs_arg is not None:
        certs_path = certs_arg.expanduser()
    elif allow_default_certs:
        certs_path = default_certs_path()
    else:
        raise ValueError("must specify either --certs or --auth-url")
    warn_if_permissive(certs_path, "certificate manifest")
    manifest = ManifestAuthBundle(lambda: vc.CertBundle.load(str(certs_path)))
    return manifest, manifest.server_ssl_ctx, certs_path, None


def _protect_mitmproxy_keys() -> None:
    """mitmproxy writes its WireGuard private keys with the process umask."""
    os.umask(0o077)
    with contextlib.suppress(OSError):
        os.chmod(Path.home() / ".mitmproxy" / "wireguard.conf", 0o600)


async def _run_daemon(args: argparse.Namespace) -> None:
    vc = load_primitives()
    state_dir, socket_path, out_dir = _resolve_paths(args)
    bundle, ssl_ctx, certs_path, auth_url = _load_auth_bundle_or_exit(
        args, vc, allow_default_certs=True
    )
    tunnel = Tunnel(args.tunnel, args.tunnel_ip, args.adb_serial)

    ignore_hosts = (
        tuple(args.ignore_host)
        if args.no_default_ignore_hosts
        else DEFAULT_IGNORE_HOSTS + tuple(args.ignore_host)
    )

    def make_proxy(cfg: ShadowConfig, tracker: SessionTracker) -> CastProxy:
        device_info = _make_device_info(
            cfg.device_id, cfg.model, cfg.friendly_name, cfg.spoof
        )
        return CastProxy(
            bundle,
            cfg.upstream,
            cfg.upstream_port,
            device_info=device_info,
            available_apps=set(cfg.available),
            all_apps_available=cfg.all_available,
            tracker=tracker,
        )

    daemon = CaptureDaemon(
        state_dir=state_dir,
        out_dir=out_dir,
        socket_path=socket_path,
        certs_path=certs_path,
        auth_url=auth_url,
        proxy_factory=make_proxy,
        ssl_ctx=ssl_ctx,
        advertiser_factory=vc.CastAdvertiser.start,
        wg_port=args.wg_port,
        no_http=args.no_http,
        ignore_hosts=ignore_hosts,
        idle_timeout=args.idle_timeout,
        ring_seconds=args.ring_seconds,
        tunnel_status_fn=tunnel.status_dict,
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)

    start_task = asyncio.create_task(daemon.start(start_mitm=True))
    stop_wait_task = asyncio.create_task(stop.wait())
    try:
        done, pending = await asyncio.wait(
            {start_task, stop_wait_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if stop.is_set() and start_task not in done:
            return
        start_task.result()

        print(
            f"Capture daemon started (pid={os.getpid()})\n"
            f"  state:   {state_dir}\n"
            f"  socket:  {socket_path}\n"
            f"  output:  {out_dir}\n"
            f"  http:    {'disabled' if args.no_http else f'wireguard@{args.wg_port}'}\n"
            f"  shadows: {daemon.shadow_count}",
            flush=True,
        )
        if not args.no_http and not stop.is_set():
            host_ip = args.local_ip or local_ip_towards("1.1.1.1")
            report_task = asyncio.create_task(
                asyncio.to_thread(report_tunnel, tunnel, host_ip, args.wg_port)
            )
            stop_task = asyncio.create_task(stop.wait())
            done, pending = await asyncio.wait(
                {report_task, stop_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            if report_task in done:
                report_task.result()
        if not stop.is_set():
            await stop.wait()
    except KeyboardInterrupt:
        pass
    finally:
        print("\nShutting down capture daemon…", flush=True)
        await daemon.stop()


def _rpc_or_exit(socket_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    try:
        resp = rpc_call(socket_path, payload)
    except RuntimeError as exc:
        sys.exit(f"error: {exc}")
    if not resp.get("ok"):
        sys.exit(f"error: {resp.get('error', 'unknown error')}")
    return resp


def _add_control_socket_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="Daemon state directory (default: $VIBECAST_CAPTURE_STATE_DIR or ~/.vibecast/capture)",
    )
    parser.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="Daemon Unix control socket path (default: <state-dir>/capture.sock)",
    )


def _add_daemon_args(parser: argparse.ArgumentParser) -> None:
    """The options of ``daemon``, which ``systemd-unit`` puts into the unit."""
    parser.add_argument(
        "--certs",
        type=Path,
        default=None,
        help="Certificate manifest JSON path (default: ~/.vibecast/certs.json)",
    )
    _add_auth_args(parser)
    _add_control_socket_args(parser)
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Session output dir root (default: <state-dir>/captures)",
    )
    parser.add_argument("--wg-port", type=int, default=51820, help="mitmproxy WireGuard listen port")
    parser.add_argument("--no-http", action="store_true", help="Cast-only; skip mitmproxy + WireGuard")
    parser.add_argument(
        "--ignore-host",
        action="append",
        default=[],
        metavar="REGEX",
        help="Additional mitmproxy ignore_hosts regex for TLS passthrough (repeatable)",
    )
    parser.add_argument(
        "--no-default-ignore-hosts",
        action="store_true",
        help="Disable default pinned Google host passthrough regexes",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=15.0,
        help=(
            "Seconds to keep a session open after its last sender left, after a STOP, or "
            "after the device reported the end of the app (default: 15)"
        ),
    )
    parser.add_argument(
        "--ring-seconds",
        type=float,
        default=15.0,
        help="Pre-session HTTP ring buffer window in seconds (default: 15)",
    )
    parser.add_argument("--tunnel", default="wg_mitm", help="WireGuard tunnel name on the device")
    parser.add_argument("--tunnel-ip", default=DEFAULT_WG_CLIENT_IP, help="Tunnel interface IP (for up-detection)")
    parser.add_argument("--local-ip", default=None, help="This host's LAN IP for the WireGuard banner")
    parser.add_argument("--adb-serial", default=None, help="Target adb serial (multi-device hosts)")


def _build_cli_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="capture.py",
        description=(
            "Multi-target Google Cast + HTTPS capture daemon and CLI. "
            "Invoke without a subcommand for legacy single-shot mode."
        ),
    )
    sub = p.add_subparsers(dest="command", required=True)

    # daemon
    pd = sub.add_parser("daemon", help="Run the persistent multi-target capture daemon")
    _add_daemon_args(pd)

    # add
    pa = sub.add_parser("add", help="Add and immediately start shadowing a Cast target")
    pa.add_argument("name", help="Short unique shadow name (e.g. onn, shield)")
    pa.add_argument(
        "--upstream",
        required=True,
        help="Target Cast receiver IP/host or host:port",
    )
    pa.add_argument("--upstream-port", type=int, default=None, help="Override upstream Cast port")
    pa.add_argument(
        "--friendly-name",
        default=None,
        help="Advertised Cast name (default: '<name> [capture]')",
    )
    pa.add_argument("--model", default=DEFAULT_MODEL, help="Advertised Cast model")
    pa.add_argument("--device-id", default=None, help="Stable device id (default: generated UUID)")
    pa.add_argument(
        "--spoof",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Override additional DEVICE_INFO field (repeatable)",
    )
    pa.add_argument(
        "--available",
        action="append",
        default=[],
        metavar="APPID",
        help="Force GET_APP_AVAILABILITY to APP_AVAILABLE for this app id (repeatable)",
    )
    pa.add_argument(
        "--all-available",
        action="store_true",
        help="Force every queried app id to APP_AVAILABLE",
    )
    pa.add_argument(
        "--http",
        action="store_true",
        help="Attach mitmproxy HTTPS recording (single WireGuard peer at a time)",
    )
    pa.add_argument(
        "--wg-client-ip",
        default=None,
        help=(
            "Filter attached HTTP flows to this bare WireGuard client IP "
            f"(not CIDR; defaults to {DEFAULT_WG_CLIENT_IP} when --http is set)"
        ),
    )
    _add_control_socket_args(pa)

    # remove
    pr = sub.add_parser("remove", help="Stop and remove a shadowed Cast target")
    pr.add_argument("name", help="Shadow name to remove")
    _add_control_socket_args(pr)

    # list
    pl = sub.add_parser("list", help="List configured shadows and their live state")
    pl.add_argument("--json", action="store_true", help="Print JSON output")
    _add_control_socket_args(pl)

    # status
    ps = sub.add_parser("status", help="Show daemon, WireGuard, and active session status")
    ps.add_argument("--json", action="store_true", help="Print JSON output")
    _add_control_socket_args(ps)

    # sessions
    pse = sub.add_parser("sessions", help="List captured sessions (newest first)")
    pse.add_argument("--limit", type=int, default=20, help="Maximum sessions to show")
    pse.add_argument("--out", type=Path, default=None, help="Session output dir root")
    pse.add_argument("--json", action="store_true", help="Print JSON output")
    _add_control_socket_args(pse)

    # merge
    pm = sub.add_parser("merge", help="Merge cast.jsonl + http.jsonl into timeline.jsonl")
    pm.add_argument("session_dir", type=Path, help="Path to a capture session directory")

    # export-device-bundle
    pe = sub.add_parser(
        "export-device-bundle",
        help="Export Android 14+ Magisk CA module ZIP and wg_mitm.conf",
    )
    pe.add_argument(
        "--endpoint",
        required=True,
        help="Capture host WireGuard endpoint host:port (e.g. 10.0.30.21:51820)",
    )
    pe.add_argument(
        "--mitmproxy-dir",
        type=Path,
        default=Path.home() / ".mitmproxy",
        help="Directory holding mitmproxy-ca-cert.pem and wireguard.conf",
    )
    pe.add_argument(
        "--out",
        type=Path,
        default=Path("device-bundle"),
        help="Destination directory for exported files (default: ./device-bundle)",
    )
    pe.add_argument(
        "--exclude-cidr",
        action="append",
        default=[],
        metavar="CIDR",
        help=(
            "IPv4 CIDR to exclude from WireGuard AllowedIPs (repeatable; replaces default "
            "10.0.0.0/8 — repeat --exclude-cidr 10.0.0.0/8 to keep it excluded)"
        ),
    )
    pe.add_argument(
        "--address",
        default=DEFAULT_WG_ADDRESS,
        help=(
            "Client tunnel address (CIDR); if changed, pass its bare IP to "
            "`add --http --wg-client-ip` and `daemon --tunnel-ip` "
            f"(default: {DEFAULT_WG_ADDRESS})"
        ),
    )
    pe.add_argument("--dns", default=DEFAULT_WG_DNS, help="Client tunnel DNS server")

    # systemd-unit
    psu = sub.add_parser("systemd-unit", help="Print or write a systemd unit for the daemon")
    _add_daemon_args(psu)
    # The unit leaves out what is not given, so that the daemon's defaults apply.
    psu.set_defaults(idle_timeout=None, ring_seconds=None, tunnel=None, tunnel_ip=None)
    psu.add_argument("--uv-bin", default="uv", help="Path to uv executable (default: resolved uv)")
    psu.add_argument(
        "--user",
        default=None,
        help=(
            "Service User= (default: current user, keeping HOME and ~/.mitmproxy aligned). "
            "The defaults of --certs and --state-dir and a leading ~ then mean its home"
        ),
    )
    psu.add_argument("--write", type=Path, default=None, help="Write unit file to this path")

    return p


def _handle_subcommand(args: argparse.Namespace) -> None:
    cmd = args.command
    if cmd == "daemon":
        with contextlib.suppress(KeyboardInterrupt):
            _protect_mitmproxy_keys()
            asyncio.run(_run_daemon(args))
        return

    if cmd == "add":
        _state_dir, socket_path, _out_dir = _resolve_paths(args)
        try:
            host, port = parse_upstream_spec(args.upstream)
            if args.upstream_port is not None:
                port = args.upstream_port
            spoof = parse_spoof_items(args.spoof)
            cfg = ShadowConfig(
                name=args.name,
                upstream=host,
                upstream_port=port,
                friendly_name=args.friendly_name or "",
                model=args.model,
                device_id=args.device_id or "",
                spoof=spoof,
                available=list(args.available),
                all_available=args.all_available,
                capture_http=args.http,
                wg_client_ip=args.wg_client_ip,
            )
        except ValueError as exc:
            sys.exit(f"error: {exc}")
        resp = _rpc_or_exit(socket_path, {"cmd": "add", "shadow": cfg.to_dict()})
        shadow = resp["shadow"]
        print(
            f"Added shadow {shadow['name']} -> {shadow['upstream']}:{shadow['upstream_port']} "
            f"(listening :{shadow['listen_port']}, name={shadow['friendly_name']!r}, "
            f"http={'on' if shadow['capture_http'] else 'off'})"
        )
        return

    if cmd == "remove":
        _state_dir, socket_path, _out_dir = _resolve_paths(args)
        resp = _rpc_or_exit(socket_path, {"cmd": "remove", "name": args.name})
        print(f"Removed shadow {resp['removed']}")
        return

    if cmd == "list":
        _state_dir, socket_path, _out_dir = _resolve_paths(args)
        resp = _rpc_or_exit(socket_path, {"cmd": "list"})
        if args.json:
            print(json.dumps(resp["shadows"], indent=2))
            return
        shadows = resp["shadows"]
        if not shadows:
            print("No shadows configured.")
            return
        for s in shadows:
            sess = s.get("active_session")
            sess_str = f" session={sess['session_id']}" if sess else ""
            http_on = s.get("effective_capture_http", s["capture_http"])
            print(
                f"{s['name']:<16} :{s['listen_port']} -> {s['upstream']}:{s['upstream_port']}  "
                f"http={'on' if http_on else 'off'}  "
                f"conns={s['active_connections']}  name={s['friendly_name']!r}{sess_str}"
            )
        return

    if cmd == "status":
        _state_dir, socket_path, _out_dir = _resolve_paths(args)
        resp = _rpc_or_exit(socket_path, {"cmd": "status"})
        if args.json:
            print(json.dumps(resp, indent=2))
            return
        if resp["http_enabled"]:
            if resp.get("http_running", True):
                http_str = f"wireguard@{resp['wg_port']}"
            else:
                http_str = f"ERROR ({resp.get('http_error') or 'stopped'})"
        else:
            http_str = "disabled"
        auth_line = (
            f"  auth:     {resp['auth_url']}\n"
            if resp.get("auth_url")
            else f"  certs:    {resp['certs']}\n"
        )
        print(
            f"Capture daemon pid={resp['pid']} uptime={resp['uptime_seconds']}s\n"
            f"{auth_line}"
            f"  output:   {resp['out_dir']}\n"
            f"  socket:   {resp['socket']}\n"
            f"  http:     {http_str}\n"
            f"  shadows:  {resp['shadow_count']}\n"
            f"  sessions: {len(resp['active_sessions'])} active"
        )
        tunnel = resp.get("tunnel")
        if isinstance(tunnel, dict):
            if not tunnel.get("adb_reachable"):
                print(f"  tunnel:   adb not reachable ({tunnel.get('tunnel')})")
            elif tunnel.get("up"):
                print(f"  tunnel:   {tunnel.get('tunnel')} UP ({tunnel.get('tunnel_ip')})")
            elif tunnel.get("up") is None:
                print(f"  tunnel:   {tunnel.get('tunnel')} unknown (the check needs root on the device)")
            else:
                print(f"  tunnel:   {tunnel.get('tunnel')} down (enable manually on device)")
        return

    if cmd == "sessions":
        _state_dir, socket_path, out_dir = _resolve_paths(args)
        sessions: list[dict[str, Any]]
        if args.out is not None:
            sessions = list_sessions(args.out.expanduser(), limit=args.limit)
        else:
            try:
                resp = rpc_call(socket_path, {"cmd": "sessions", "limit": args.limit})
                if not resp.get("ok"):
                    sys.exit(f"error: {resp.get('error', 'unknown error')}")
                sessions = resp["sessions"]
            except DaemonNotRunningError:
                sessions = list_sessions(out_dir, limit=args.limit)
            except RuntimeError as exc:
                sys.exit(f"error: {exc}")
        if args.json:
            print(json.dumps(sessions, indent=2))
            return
        if not sessions:
            print("No captured sessions.")
            return
        for s in sessions:
            cast_n = s.get("cast_count", "?")
            http_n = s.get("http_count", "?")
            print(f"{s['session_id']}  cast={cast_n}  http={http_n}  {s['directory']}")
        return

    if cmd == "merge":
        try:
            out = merge_session(args.session_dir.expanduser())
        except (OSError, ValueError) as exc:
            sys.exit(f"error: {exc}")
        print(f"Wrote {out}")
        return

    if cmd == "export-device-bundle":
        from device_bundle import (
            DEFAULT_EXCLUDE_CIDRS,
            endpoint_in_tunnel,
            export_device_bundle,
        )

        excludes = tuple(args.exclude_cidr) if args.exclude_cidr else DEFAULT_EXCLUDE_CIDRS
        try:
            result = export_device_bundle(
                args.mitmproxy_dir,
                endpoint=args.endpoint,
                out_dir=args.out.expanduser(),
                exclude_cidrs=excludes,
                address=args.address,
                dns=args.dns,
            )
        except (FileNotFoundError, ValueError, OSError) as exc:
            sys.exit(f"error: {exc}")
        print(
            f"Exported device bundle:\n"
            f"  Magisk CA module: {result['magisk_zip']} ({result['cert_name']})\n"
            f"  WireGuard config: {result['wg_conf']} (mode 0600)\n"
            "  Note: the tunnel carries only IPv4. On a network with IPv6, apps can bypass it."
        )
        if endpoint_in_tunnel(args.endpoint, excludes):
            print(
                "  Warning: the tunnel also takes the traffic to the LAN of --endpoint, so "
                "Cast stops working while it is on. Pass --exclude-cidr with your LAN subnet."
            )
        client_ip = str(ipaddress.ip_interface(args.address.strip()).ip)
        if client_ip != DEFAULT_WG_CLIENT_IP:
            print(
                f"  Note: pass --wg-client-ip {client_ip} to `add --http` and "
                f"--tunnel-ip {client_ip} to `daemon`; both default to {DEFAULT_WG_CLIENT_IP}."
            )
        return

    if cmd == "systemd-unit":
        try:
            check_auth_options(args.certs, args.auth_url, args.auth_tls_key, args.auth_token_file)
        except ValueError as exc:
            sys.exit(f"error: {exc}")
        user = args.user or getpass.getuser()
        target_home: Path | None = None
        if args.user:
            try:
                home_dir = Path(pwd.getpwnam(user).pw_dir)
            except KeyError as exc:
                sys.exit(f"error: unknown user {user!r}: {exc}")
            target_home = home_dir
            state_dir = (
                _expand_for_home(args.state_dir, target_home)
                if args.state_dir is not None
                else default_state_dir(home=target_home)
            )
            if args.auth_url is not None:
                certs_path = None
            else:
                certs_path = (
                    _expand_for_home(args.certs, target_home)
                    if args.certs is not None
                    else default_certs_path(home=target_home)
                )
        else:
            home_dir = Path.home()
            state_dir = _expand_for_home(args.state_dir or default_state_dir(), None)
            certs_path = (
                None
                if args.auth_url is not None
                else _expand_for_home(args.certs or default_certs_path(), None)
            )
        auth_tls_key = (
            _expand_for_home(args.auth_tls_key, target_home) if args.auth_tls_key else None
        )
        auth_token_file = (
            _expand_for_home(args.auth_token_file, target_home) if args.auth_token_file else None
        )
        out_dir = _expand_for_home(args.out, target_home) if args.out else None
        socket_path = _expand_for_home(args.socket, target_home) if args.socket else None
        capture_dir = Path(__file__).resolve().parent
        launcher = capture_dir / "vibecast-capture"
        exec_bin: Path | None = None
        if args.uv_bin == "uv" and launcher.is_file() and os.access(launcher, os.X_OK):
            exec_bin = launcher
        found_uv = shutil.which(args.uv_bin)
        # Absolute, because the service runs in another directory.
        uv_bin = found_uv or args.uv_bin
        if "/" in uv_bin:
            uv_bin = str(Path(uv_bin).absolute())
        try:
            unit = render_systemd_unit(
                capture_dir=capture_dir,
                certs_path=certs_path,
                auth_url=args.auth_url,
                auth_tls_key=auth_tls_key,
                auth_token_file=auth_token_file,
                state_dir=state_dir,
                out_dir=out_dir,
                socket_path=socket_path,
                wg_port=args.wg_port,
                no_http=args.no_http,
                ignore_hosts=tuple(args.ignore_host),
                no_default_ignore_hosts=args.no_default_ignore_hosts,
                idle_timeout=args.idle_timeout,
                ring_seconds=args.ring_seconds,
                local_ip=args.local_ip,
                tunnel=args.tunnel,
                tunnel_ip=args.tunnel_ip,
                adb_serial=args.adb_serial,
                exec_bin=exec_bin,
                uv_bin=uv_bin,
                user=user,
                home=home_dir,
            )
        except ValueError as exc:
            sys.exit(f"error: {exc}")
        if args.write is not None:
            args.write.expanduser().write_text(unit, encoding="utf-8")
            print(f"Wrote {args.write}")
        else:
            print(unit, end="")
        return


# ---------------------------------------------------------------------------
# Legacy single-shot CLI
# ---------------------------------------------------------------------------


def parse_legacy_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument(
        "--certs",
        type=Path,
        default=None,
        help="Certificate manifest JSON path (alternative to --auth-url)",
    )
    _add_auth_args(p)
    p.add_argument("--upstream", required=True, help="Genuine receiver IP/host to relay to")
    p.add_argument("--upstream-port", type=int, default=8009)
    p.add_argument("--listen-port", type=int, default=8009, help="Local port senders connect to")
    p.add_argument("--out", type=Path, default=Path("captures"), help="Session output dir root")
    p.add_argument("--name", default=None, help="Session name (default: UTC timestamp)")
    p.add_argument(
        "--friendly-name",
        default=None,
        help="Device name shown to senders — mDNS 'fn' AND DEVICE_INFO friendlyName "
        "(default: the upstream host)",
    )
    p.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help="Device model shown to senders — mDNS 'md' AND DEVICE_INFO deviceModel. "
        "Set e.g. 'Chromecast' so apps that hide other models still discover it.",
    )
    p.add_argument(
        "--device-id",
        default=None,
        help="Stable device id (default: persisted in --out; two captures that run at once "
        "need different ones)",
    )
    p.add_argument("--tunnel", default="wg_mitm", help="WireGuard tunnel name on the device")
    p.add_argument("--tunnel-ip", default=DEFAULT_WG_CLIENT_IP, help="Tunnel interface IP (for up-detection)")
    p.add_argument("--wg-port", type=int, default=51820, help="mitmproxy WireGuard listen port")
    p.add_argument("--adb-serial", default=None, help="Target adb serial (multi-device hosts)")
    p.add_argument("--local-ip", default=None, help="This host's LAN IP (default: auto-detected)")
    p.add_argument("--no-http", action="store_true", help="Cast-only; skip mitmproxy + WireGuard")
    p.add_argument(
        "--spoof",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Override any additional DEVICE_INFO field (repeatable; value parsed as "
        "JSON, else string), e.g. --spoof deviceCapabilities=2115",
    )
    p.add_argument(
        "--available",
        action="append",
        default=[],
        metavar="APPID",
        help="Force GET_APP_AVAILABILITY to report this app id as APP_AVAILABLE "
        "(repeatable), e.g. --available CA5E8412 (Netflix)",
    )
    p.add_argument(
        "--all-available",
        action="store_true",
        help="Report every app queried via GET_APP_AVAILABILITY as APP_AVAILABLE",
    )
    return p.parse_args()


async def amain(args: argparse.Namespace) -> None:
    vc = load_primitives()
    bundle, ssl_ctx, _certs_path, _auth_url = _load_auth_bundle_or_exit(
        args, vc, allow_default_certs=False
    )

    name = args.name or datetime.now(tz=UTC).strftime("%Y%m%d_%H%M%S")
    ensure_private_dir(args.out, chmod_existing=False)
    session_dir = args.out / name
    ensure_private_dir(session_dir, chmod_existing=False)
    cast_log = CastLog(session_dir / "cast.jsonl")
    http_path = session_dir / "http.jsonl"
    print(f"Capture session: {session_dir}")

    host_ip = args.local_ip or local_ip_towards(args.upstream)
    friendly_name = args.friendly_name or args.upstream
    device_id = normalize_device_id(
        args.device_id or load_or_create_device_id(args.out / "device_id")
    )

    cast_log.meta(
        "capture_start",
        upstream=f"{args.upstream}:{args.upstream_port}",
        listen_port=args.listen_port,
        capture_http=not args.no_http,
        cert_digest=bundle.cert_digest_md5(),
    )

    device_info = build_device_info(args, device_id, friendly_name)
    cast_log.meta("device_info_identity", identity=device_info)
    print(f"Presenting as: model={args.model!r}, name={friendly_name!r}, deviceId={device_id}")

    available_apps = set(args.available)
    if args.all_available:
        print("App availability: forcing ALL queried apps to APP_AVAILABLE")
    elif available_apps:
        print(f"App availability: forcing APP_AVAILABLE for {sorted(available_apps)}")

    proxy = CastProxy(
        bundle,
        args.upstream,
        args.upstream_port,
        cast_log,
        device_info,
        available_apps,
        args.all_available,
    )
    client_tasks: set[asyncio.Task[Any]] = set()
    try:
        server = await start_cast_server(proxy, ssl_ctx, args.listen_port, client_tasks)
    except OSError as exc:
        cast_log.close()
        sys.exit(f"error: cannot listen on port {args.listen_port}: {exc}")
    advertiser = vc.CastAdvertiser.start(
        friendly_name, args.model, device_id, LISTEN_HOST, args.listen_port
    )
    print(f'mDNS: advertising "{friendly_name}" (model {args.model})')

    master: Any = None
    addon: Any = None
    master_task: asyncio.Task[str | None] | None = None
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    if not args.no_http:
        from mitm_addon import HttpJsonl, build_master, run_master

        addon = HttpJsonl(http_path)
        master = build_master(addon, args.wg_port, DEFAULT_IGNORE_HOSTS)
        master_task = asyncio.create_task(run_master(master))
        master_task.add_done_callback(lambda _task: stop.set())
        # In a thread: it waits for adb, and senders can connect already.
        tunnel = Tunnel(args.tunnel, args.tunnel_ip, args.adb_serial)
        reporting = asyncio.create_task(
            asyncio.to_thread(report_tunnel, tunnel, host_ip, args.wg_port)
        )
        stopping = asyncio.create_task(stop.wait())
        await asyncio.wait({reporting, stopping}, return_when=asyncio.FIRST_COMPLETED)
        stopping.cancel()

    print(f'\nReady. Cast to "{friendly_name}" from your sender. Ctrl-C to stop.\n')

    try:
        await stop.wait()
    except KeyboardInterrupt:
        pass

    print("\nShutting down…")
    server.close()
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(proxy.close_clients(), timeout=3.0)
    await teardown_tasks(list(client_tasks), "client")
    await wait_server_closed(server, "Cast")
    if master is not None:
        master.shutdown()
    if master_task is not None:
        await asyncio.wait({master_task}, timeout=5.0)
    if addon is not None:
        addon.done()
    advertiser.stop()
    proxy._meta("capture_end")
    cast_log.close()
    print(f"Saved to {session_dir}")
    if master_task is not None and master_task.done() and master_task.result():
        sys.exit("error: HTTP capture failed; see the mitmproxy error above")


def _subcommand_names() -> frozenset[str]:
    parser = _build_cli_parser()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return frozenset(action.choices.keys())
    return frozenset()


def main() -> None:
    argv = sys.argv[1:]
    if not argv or argv[0] in _subcommand_names() or argv[0] in ("-h", "--help"):
        parser = _build_cli_parser()
        args = parser.parse_args(argv)
        _handle_subcommand(args)
        return
    args = parse_legacy_args()
    _protect_mitmproxy_keys()
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(amain(args))


if __name__ == "__main__":
    main()

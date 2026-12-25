"""Multi-target Cast + HTTPS capture daemon, session tracker, and Unix-socket CLI RPC.

Manages user-selected shadow targets (each with its own stable ``device_id``,
OS-assigned CastV2 port, mDNS advertisement, and ``CastProxy``), shares one
optional ``mitmproxy`` WireGuard listener gated by active Cast sessions, and
exposes a local Unix control socket for live ``add``/``remove``/``list``/
``status``/``sessions`` management.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import shlex
import socket
import ssl
import struct
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import Any, TextIO
from uuid import uuid4

from auth import check_auth_options, normalize_loopback_base_url
from common import (
    CONNECTION_NAMESPACE,
    DEFAULT_MODEL,
    DEFAULT_WG_CLIENT_IP,
    DEVICE_AUTH_NAMESPACE,
    DISCOVERY_NAMESPACE,
    LISTEN_HOST,
    MULTIZONE_NAMESPACE,
    RECEIVER_NAMESPACE,
    atomic_temp_file,
    atomic_write_private,
    close_file_safely,
    ensure_private_dir,
    json_text,
    normalize_device_id,
    open_private_append,
    validate_upstream,
)
from mitm_addon import SessionHttpRouter, build_master, run_master

INFRA_NAMESPACES = frozenset(
    {
        CONNECTION_NAMESPACE,
        "urn:x-cast:com.google.cast.tp.heartbeat",
        DEVICE_AUTH_NAMESPACE,
        DISCOVERY_NAMESPACE,
        MULTIZONE_NAMESPACE,
        RECEIVER_NAMESPACE,
    }
)

_RESERVED_SPOOF_KEYS = frozenset({"deviceId", "deviceModel", "friendlyName"})
_MAX_META_JSON_BYTES = 64 * 1024
_MAX_PRELAUNCH_BYTES = 4 * 1024 * 1024

DEFAULT_IGNORE_HOSTS: tuple[str, ...] = (
    r"^clients[0-9]*\.google\.com:443$",
    r"^connectivitycheck\.gstatic\.com:443$",
)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_APP_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_RPC_BYTES = 1024 * 1024


def check_spoof_keys(spoof: dict[str, Any]) -> None:
    """Raise ``ValueError`` if ``spoof`` has fields that have options of their own."""
    reserved = sorted(_RESERVED_SPOOF_KEYS.intersection(spoof))
    if reserved:
        raise ValueError(
            f"spoof cannot override reserved identity field(s): {', '.join(reserved)}; "
            "use --device-id, --model, or --friendly-name instead"
        )


class DaemonNotRunningError(RuntimeError):
    """Raised by ``rpc_call`` when the daemon socket does not exist or refuses connections."""


def validate_shadow_name(name: str) -> str:
    """Validate a shadow target name used in config and session directory paths."""
    cleaned = name.strip()
    if not _NAME_RE.match(cleaned):
        raise ValueError(
            f"invalid shadow name {name!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$"
        )
    return cleaned


def _validate_wg_client_ip(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(f"wg_client_ip must be a bare IP address (not CIDR): {raw!r}") from exc


def _sanitize_app_id(app_id: str | None) -> str:
    if not app_id:
        return "app"
    cleaned = _APP_ID_SAFE_RE.sub("_", app_id.strip())[:32]
    return cleaned or "app"


@dataclass
class ShadowConfig:
    """Persisted configuration for a single shadowed Cast receiver."""

    name: str
    upstream: str
    upstream_port: int = 8009
    friendly_name: str = ""
    model: str = DEFAULT_MODEL
    device_id: str = field(default_factory=lambda: uuid4().hex)
    spoof: dict[str, Any] = field(default_factory=dict)
    available: list[str] = field(default_factory=list)
    all_available: bool = False
    capture_http: bool = False
    wg_client_ip: str | None = None

    def __post_init__(self) -> None:
        self.name = validate_shadow_name(self.name)
        self.upstream, self.upstream_port = validate_upstream(self.upstream, self.upstream_port)
        if not self.friendly_name:
            self.friendly_name = f"{self.name} [capture]"
        self.device_id = normalize_device_id(str(self.device_id or uuid4().hex))
        if not isinstance(self.spoof, dict):
            raise ValueError("spoof must be a dict")
        check_spoof_keys(self.spoof)
        if not isinstance(self.available, list) or not all(
            isinstance(item, str) for item in self.available
        ):
            raise ValueError("available must be a list of strings")
        self.wg_client_ip = _validate_wg_client_ip(self.wg_client_ip)
        if self.capture_http and self.wg_client_ip is None:
            self.wg_client_ip = DEFAULT_WG_CLIENT_IP

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ShadowConfig:
        if not isinstance(data, dict):
            raise ValueError("shadow config must be a JSON object")
        raw_port = data.get("upstream_port", 8009)
        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            raise ValueError("upstream_port must be an integer")
        raw_available = data.get("available")
        if raw_available is None:
            available: list[str] = []
        elif isinstance(raw_available, list):
            available = raw_available
        else:
            raise ValueError("available must be a list of strings")
        raw_spoof = data.get("spoof")
        if raw_spoof is None:
            spoof: dict[str, Any] = {}
        elif isinstance(raw_spoof, dict):
            spoof = raw_spoof
        else:
            raise ValueError("spoof must be a dict")
        raw_name = data.get("name")
        if not isinstance(raw_name, str):
            raise ValueError("name must be a string")
        raw_upstream = data.get("upstream")
        if not isinstance(raw_upstream, str):
            raise ValueError("upstream must be a string")
        raw_all_available = data.get("all_available", False)
        if not isinstance(raw_all_available, bool):
            raise ValueError("all_available must be a boolean")
        raw_capture_http = data.get("capture_http", False)
        if not isinstance(raw_capture_http, bool):
            raise ValueError("capture_http must be a boolean")
        for opt_key in ("friendly_name", "model", "device_id", "wg_client_ip"):
            opt_val = data.get(opt_key)
            if opt_val is not None and not isinstance(opt_val, str):
                raise ValueError(f"{opt_key} must be a string or null")
        return cls(
            name=raw_name,
            upstream=raw_upstream,
            upstream_port=raw_port,
            friendly_name=data.get("friendly_name") or "",
            model=data.get("model") or DEFAULT_MODEL,
            device_id=data.get("device_id") or uuid4().hex,
            spoof=dict(spoof),
            available=list(available),
            all_available=raw_all_available,
            capture_http=raw_capture_http,
            wg_client_ip=data.get("wg_client_ip"),
        )


class TargetStore:
    """Atomic JSON persistence for configured shadow targets."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> dict[str, ShadowConfig]:
        if not self.path.exists():
            return {}
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError(f"{self.path}: expected JSON list of shadow configs")
        targets: dict[str, ShadowConfig] = {}
        for item in raw:
            spoof = item.get("spoof") if isinstance(item, dict) else None
            if isinstance(spoof, dict) and _RESERVED_SPOOF_KEYS.intersection(spoof):
                dropped = sorted(_RESERVED_SPOOF_KEYS.intersection(spoof))
                # State saved before reserved keys were rejected must not stop the daemon.
                print(
                    f"warning: {self.path}: shadow {item.get('name')!r}: ignoring reserved "
                    f"spoof field(s) {', '.join(dropped)}",
                    file=sys.stderr,
                    flush=True,
                )
                item = {**item, "spoof": {k: v for k, v in spoof.items() if k not in dropped}}
            cfg = ShadowConfig.from_dict(item)
            targets[cfg.name] = cfg
        return targets

    def save(self, targets: dict[str, ShadowConfig]) -> None:
        ensure_private_dir(self.path.parent, chmod_existing=True)
        payload = json.dumps(
            [targets[k].to_dict() for k in sorted(targets)],
            indent=2,
            ensure_ascii=False,
        )
        atomic_write_private(self.path, payload.encode("utf-8"), 0o600)


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _index_jsonl(path: Path, source_idx: int) -> list[tuple[int, int, int, int, int]]:
    """Index JSONL byte offsets as ``(ts_unix_ms, layer_rank, seq, source_idx, offset)``.

    Avoids keeping decoded JSON bodies in memory while sorting large session logs.
    """
    if not path.is_file():
        return []
    entries: list[tuple[int, int, int, int, int]] = []
    unreadable = 0
    with path.open("rb") as fh:
        while True:
            offset = fh.tell()
            raw = fh.readline()
            if not raw:
                break
            text = raw.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except (json.JSONDecodeError, UnicodeDecodeError):
                obj = None
            if not isinstance(obj, dict):
                unreadable += 1
                continue
            ts_ms = _safe_int(obj.get("ts_unix_ms", 0))
            layer_rank = 0 if obj.get("layer") in ("cast", "meta") else 1
            seq = _safe_int(obj.get("seq", 0))
            # Keep exact byte offset so readline() replays the original JSONL bytes.
            entries.append((ts_ms, layer_rank, seq, source_idx, offset))
    if unreadable:
        print(
            f"warning: {path}: {unreadable} unreadable record(s) left out of the timeline",
            file=sys.stderr,
            flush=True,
        )
    return entries


def merge_session(session_dir: Path) -> Path:
    """Merge ``cast.jsonl`` and optional ``http.jsonl`` into ``timeline.jsonl`` (mode ``0600``)."""
    session_dir = Path(session_dir)
    if not session_dir.is_dir():
        raise FileNotFoundError(f"session directory not found: {session_dir}")
    sources = (session_dir / "cast.jsonl", session_dir / "http.jsonl")
    if not any(src.is_file() for src in sources):
        raise FileNotFoundError(f"no cast.jsonl or http.jsonl found in {session_dir}")
    index = _index_jsonl(sources[0], 0) + _index_jsonl(sources[1], 1)
    index.sort()

    out_path = session_dir / "timeline.jsonl"
    readers: list[Any] = []
    try:
        for src in sources:
            readers.append(src.open("rb") if src.is_file() else None)
        with atomic_temp_file(out_path, 0o600) as tmp_path:
            with tmp_path.open("wb") as out_fh:
                for _ts_ms, _rank, _seq, source_idx, offset in index:
                    reader = readers[source_idx]
                    if reader is None:
                        continue
                    reader.seek(offset)
                    raw = reader.readline()
                    out_fh.write(raw if raw.endswith(b"\n") else raw + b"\n")
                out_fh.flush()
    finally:
        for reader in readers:
            if reader is not None:
                with contextlib.suppress(OSError):
                    reader.close()
    return out_path


def _extract_app_trigger(
    namespace: str, payload: Any, active_connections: int
) -> tuple[str | None, bool, bool]:
    """Classify a Cast message for session lifecycle tracking.

    Returns ``(app_id, is_launch, is_stop)``. ``app_id`` is the app that a LAUNCH asks
    for, or that a receiver status shows as running while a sender is connected. It is
    "" for a message on a namespace of an app, which does not say which app that is, and
    None for all else, also for a STOP.
    """
    if namespace not in INFRA_NAMESPACES:
        return ("", False, False)
    if namespace != RECEIVER_NAMESPACE or not isinstance(payload, dict):
        return (None, False, False)
    msg_type = payload.get("type")
    if msg_type == "LAUNCH":
        app_id = payload.get("appId")
        return (str(app_id) if isinstance(app_id, str) and app_id else "app", True, False)
    if msg_type == "STOP":
        return (None, False, True)
    if msg_type == "RECEIVER_STATUS" and active_connections > 0:
        app = _running_app(payload)
        if app is not None:
            return (app[0], False, False)
    return (None, False, False)


def _running_app(payload: dict[str, Any]) -> tuple[str, Any] | None:
    """Return the app id and Cast session id of the first app in a ``RECEIVER_STATUS``
    that is not the idle screen, or None."""
    status = payload.get("status")
    apps = status.get("applications") if isinstance(status, dict) else None
    for app in apps if isinstance(apps, list) else ():
        if isinstance(app, dict) and not app.get("isIdleScreen"):
            app_id = app.get("appId")
            if isinstance(app_id, str) and app_id:
                return app_id, app.get("sessionId")
    return None


def _is_launch_error(namespace: str, payload: Any) -> bool:
    return (
        namespace == RECEIVER_NAMESPACE
        and isinstance(payload, dict)
        and payload.get("type") == "LAUNCH_ERROR"
    )


def _shows_no_app(namespace: str, payload: Any) -> bool:
    """Whether a Cast message is a receiver status without a running app."""
    return (
        namespace == RECEIVER_NAMESPACE
        and isinstance(payload, dict)
        and payload.get("type") == "RECEIVER_STATUS"
        and isinstance(payload.get("status"), dict)
        and _extract_app_trigger(namespace, payload, 1)[0] is None
    )


@dataclass
class _ActiveSession:
    session_id: str
    app_id: str
    directory: Path
    started_at: str
    cast_file: TextIO
    cast_seq: Any = field(default_factory=lambda: count(1))
    cast_count: int = 0
    http_attached: bool = False
    # The device reported this app as running, or its LAUNCH as failed. Until then, its
    # status messages can still be about the time before the LAUNCH.
    app_seen: bool = False
    # The device then reported that no app runs, or that the LAUNCH failed.
    app_ended: bool = False
    # The device refused the LAUNCH. Traffic of an app is then not about this session.
    launch_failed: bool = False


class SessionTracker:
    """Auto-segments Cast + HTTP captures per app session for one shadow target.

    Infrastructure-only LAN probes (``CONNECT``, ``GET_STATUS``, ``PING``/``PONG``,
    ``GET_APP_AVAILABILITY``, ``DEVICE_AUTH``, ``DEVICE_INFO``) stay in a bounded
    in-memory ring buffer and never create empty session directories. A receiver status
    opens a session only the first time that it shows a run of an app.
    """

    def __init__(
        self,
        shadow: ShadowConfig,
        out_dir: Path,
        http_router: SessionHttpRouter | None = None,
        idle_timeout: float = 15.0,
        prelaunch_seconds: float = 30.0,
        prelaunch_max: int = 100,
        max_rotations_per_minute: int = 20,
        max_pending_merges: int = 16,
        merge_executor: ThreadPoolExecutor | None = None,
    ) -> None:
        self.shadow = shadow
        self.out_dir = Path(out_dir)
        self.http_router = http_router
        self.idle_timeout = idle_timeout
        self._prelaunch_ms = max(0, int(prelaunch_seconds * 1000))
        self._prelaunch_max = max(0, prelaunch_max)
        self._max_rotations_per_minute = max(0, max_rotations_per_minute)
        self._max_pending_merges = max(0, max_pending_merges)
        self._merge_executor = merge_executor
        self._rotation_times: deque[float] = deque()
        self._last_rotation_warn = 0.0
        # (ts_unix_ms, JSON text) of each record: decoded payloads take far more memory.
        self._prelaunch: deque[tuple[int, str]] = deque()
        self._prelaunch_bytes = 0
        self._connections: set[int] = set()
        self._session_conn_ids: set[int] = set()
        self._session: _ActiveSession | None = None
        # The run of an app that the device reported last.
        self._reported_app: tuple[str, Any] | None = None
        self._idle_handle: asyncio.TimerHandle | None = None
        self._merge_tasks: set[asyncio.Future[Any]] = set()

    @property
    def active_connections(self) -> int:
        return len(self._connections)

    @property
    def active_session_info(self) -> dict[str, Any] | None:
        sess = self._session
        if sess is None:
            return None
        return {
            "session_id": sess.session_id,
            "app_id": sess.app_id,
            "directory": str(sess.directory),
            "started_at": sess.started_at,
            "cast_count": sess.cast_count,
            "http_attached": sess.http_attached,
        }

    def _now_pair(self) -> tuple[str, int]:
        now = datetime.now(tz=UTC)
        return now.isoformat(), int(now.timestamp() * 1000)

    def _prune_prelaunch(self, now_ms: int) -> None:
        cutoff = now_ms - self._prelaunch_ms
        while self._prelaunch and (
            self._prelaunch[0][0] < cutoff
            or len(self._prelaunch) > self._prelaunch_max
            or self._prelaunch_bytes > _MAX_PRELAUNCH_BYTES
        ):
            _ts_ms, text = self._prelaunch.popleft()
            self._prelaunch_bytes -= len(text)

    def _cancel_idle(self) -> None:
        if self._idle_handle is not None:
            self._idle_handle.cancel()
            self._idle_handle = None

    def _schedule_idle_close(self) -> None:
        self._cancel_idle()
        if self._session is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._idle_handle = loop.call_later(self.idle_timeout, self.close_active)

    def _buffer_record(self, record: dict[str, Any]) -> None:
        if self._prelaunch_max <= 0:
            return
        text = json_text(record)
        self._prelaunch.append((record["ts_unix_ms"], text))
        self._prelaunch_bytes += len(text)
        self._prune_prelaunch(record["ts_unix_ms"])

    def _write_to_session(self, sess: _ActiveSession, record: dict[str, Any]) -> None:
        out = dict(record)
        out["seq"] = next(sess.cast_seq)
        sess.cast_file.write(json_text(out) + "\n")
        sess.cast_count += 1

    def _can_rotate(self) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        while self._rotation_times and self._rotation_times[0] < cutoff:
            self._rotation_times.popleft()
        if (
            self._max_rotations_per_minute > 0
            and len(self._rotation_times) >= self._max_rotations_per_minute
        ):
            if now - self._last_rotation_warn >= 10.0:
                self._last_rotation_warn = now
                print(
                    f"warning: session rotation cap reached for {self.shadow.name} "
                    f"({self._max_rotations_per_minute}/min); staying on active session",
                    file=sys.stderr,
                    flush=True,
                )
            return False
        if self._max_pending_merges > 0 and len(self._merge_tasks) >= self._max_pending_merges:
            if now - self._last_rotation_warn >= 10.0:
                self._last_rotation_warn = now
                print(
                    f"warning: pending merge cap reached for {self.shadow.name} "
                    f"({self._max_pending_merges}); staying on active session",
                    file=sys.stderr,
                    flush=True,
                )
            return False
        self._rotation_times.append(now)
        return True

    def _open_session(self, app_id: str, *, conn_id: int | None = None) -> _ActiveSession:
        self._cancel_idle()
        now = datetime.now(tz=UTC)
        ts_slug = now.strftime("%Y%m%d_%H%M%S")
        app_slug = _sanitize_app_id(app_id)
        base_name = f"{ts_slug}_{self.shadow.name}_{app_slug}"
        ensure_private_dir(self.out_dir)
        suffix = 0
        while True:
            name = base_name if suffix == 0 else f"{base_name}_{suffix}"
            session_dir = self.out_dir / name
            try:
                os.mkdir(session_dir, 0o700)
                break
            except FileExistsError:
                suffix += 1
        os.chmod(session_dir, 0o700)
        cast_path = session_dir / "cast.jsonl"
        http_path = session_dir / "http.jsonl"
        cast_fh: TextIO | None = None
        http_attached = False
        try:
            cast_fh = open_private_append(cast_path)
            sess = _ActiveSession(
                session_id=session_dir.name,
                app_id=app_id or "app",
                directory=session_dir,
                started_at=now.isoformat(),
                cast_file=cast_fh,
            )
            now_ms = int(now.timestamp() * 1000)
            self._prune_prelaunch(now_ms)
            for _ts_ms, text in self._prelaunch:
                self._write_to_session(sess, json.loads(text))
            cast_fh.flush()

            if self.shadow.capture_http and self.http_router is not None:
                self.http_router.attach(
                    sess.session_id,
                    http_path,
                    client_ip=self.shadow.wg_client_ip,
                )
                http_attached = True
                sess.http_attached = True
        except BaseException:
            if http_attached and self.http_router is not None:
                with contextlib.suppress(Exception):
                    self.http_router.detach(session_dir.name)
            if cast_fh is not None:
                close_file_safely(cast_fh, str(cast_path))
            for leftover in (cast_path, http_path):
                with contextlib.suppress(OSError):
                    leftover.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                session_dir.rmdir()
            raise

        self._prelaunch.clear()
        self._prelaunch_bytes = 0
        self._session = sess
        self._session_conn_ids.clear()
        if conn_id is not None:
            self._session_conn_ids.add(conn_id)
        print(f"  session open   {self.shadow.name} -> {session_dir.name}", flush=True)
        return sess

    def _open_or_buffer(
        self, app_id: str, record: dict[str, Any], *, conn_id: int | None = None
    ) -> _ActiveSession:
        try:
            return self._open_session(app_id, conn_id=conn_id)
        except BaseException:
            self._buffer_record(record)
            if record["namespace"] == RECEIVER_NAMESPACE:
                # So that the next status of this run tries again.
                self._reported_app = None
            raise

    def _finalize_session_files(self, directory: Path, meta: dict[str, Any]) -> None:
        atomic_write_private(
            directory / "meta.json",
            json_text(meta, indent=2).encode("utf-8"),
            0o600,
        )
        merge_session(directory)

    def close_active(self) -> dict[str, Any] | None:
        """Close the active session (if any), detach HTTP, and merge timeline/meta.

        When invoked inside a running event loop, offloads ``merge_session`` and ``meta.json``
        persistence to a background thread tracked for ``wait_pending_merges``.
        """
        self._cancel_idle()
        sess = self._session
        if sess is None:
            return None
        self._session = None
        self._session_conn_ids.clear()

        http_count = 0
        if sess.http_attached and self.http_router is not None:
            http_count = self.http_router.detach(sess.session_id)

        close_file_safely(sess.cast_file, str(sess.directory / "cast.jsonl"))

        ended_at = datetime.now(tz=UTC).isoformat()
        meta = {
            "session_id": sess.session_id,
            "shadow": self.shadow.name,
            "app_id": sess.app_id,
            "upstream": f"{self.shadow.upstream}:{self.shadow.upstream_port}",
            "started_at": sess.started_at,
            "ended_at": ended_at,
            "cast_count": sess.cast_count,
            "http_count": http_count,
        }
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._finalize_session_files(sess.directory, meta)
        else:
            if self._merge_executor is not None:
                fut = loop.run_in_executor(
                    self._merge_executor, self._finalize_session_files, sess.directory, meta
                )
                task: asyncio.Future[Any] = asyncio.ensure_future(fut)
            else:
                task = loop.create_task(
                    asyncio.to_thread(self._finalize_session_files, sess.directory, meta)
                )
            self._merge_tasks.add(task)
            task.add_done_callback(self._on_merge_done)

        print(
            f"  session close  {sess.session_id} "
            f"(cast={sess.cast_count}, http={http_count})",
            flush=True,
        )
        return meta

    def _on_merge_done(self, task: asyncio.Future[Any]) -> None:
        self._merge_tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            print(f"warning: session merge failed: {exc}", file=sys.stderr, flush=True)

    async def wait_pending_merges(self) -> None:
        """Await any background timeline merge tasks without cancelling them on caller cancel."""
        while self._merge_tasks:
            pending = list(self._merge_tasks)
            await asyncio.wait(pending)

    def on_connect(self, conn_id: int, peer: str) -> None:
        self._connections.add(conn_id)
        self.meta("sender_connected", connection_id=conn_id, peer=peer)

    def on_disconnect(self, conn_id: int) -> None:
        self._connections.discard(conn_id)
        self._session_conn_ids.discard(conn_id)
        self.meta("sender_disconnected", connection_id=conn_id)
        # A pending close keeps its time: other senders may come and go.
        if (
            self._session is not None
            and not self._session_conn_ids
            and self._idle_handle is None
        ):
            self._schedule_idle_close()

    def meta(self, event: str, **fields: Any) -> None:
        ts, ts_ms = self._now_pair()
        record = {
            "seq": 0,
            "ts": ts,
            "ts_unix_ms": ts_ms,
            "layer": "meta",
            "event": event,
            **fields,
        }
        if self._session is not None:
            try:
                self._write_to_session(self._session, record)
            except OSError as exc:
                print(
                    f"warning: Cast capture recording failed for {self.shadow.name}: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
        else:
            self._buffer_record(record)

    def cast_record(
        self,
        conn_id: int,
        direction: str,
        source_id: str,
        destination_id: str,
        namespace: str,
        payload_type: str,
        payload: Any,
    ) -> None:
        ts, ts_ms = self._now_pair()
        record = {
            "seq": 0,
            "ts": ts,
            "ts_unix_ms": ts_ms,
            "layer": "cast",
            "direction": direction,
            "connection_id": conn_id,
            "source_id": source_id,
            "destination_id": destination_id,
            "namespace": namespace,
            "payload_type": payload_type,
            "payload": payload,
        }

        app_id, is_launch, is_stop = _extract_app_trigger(
            namespace, payload, len(self._connections)
        )
        seen_before = self._reported_app
        if app_id and not is_launch:
            self._reported_app = _running_app(payload)
        elif _shows_no_app(namespace, payload):
            self._reported_app = None

        if self._session is None:
            if app_id and not is_launch and self._reported_app == seen_before:
                # Only a probe, for example, after the senders of the app have left.
                self._buffer_record(record)
            elif app_id is not None:
                if not app_id and seen_before is not None:
                    app_id = seen_before[0]
                sess = self._open_or_buffer(app_id or "app", record, conn_id=conn_id)
                sess.app_seen = bool(app_id) and not is_launch
                self._write_to_session(sess, record)
            else:
                self._buffer_record(record)
            return

        if (
            app_id
            and app_id != self._session.app_id
            and (is_launch or self._session.app_seen)
        ):
            if self._can_rotate():
                self.close_active()
                sess = self._open_or_buffer(app_id, record, conn_id=conn_id)
                sess.app_seen = not is_launch
                self._write_to_session(sess, record)
                return
            if is_launch:
                self._session_conn_ids.add(conn_id)
                self._session.app_ended = self._session.launch_failed = False
                self._cancel_idle()
            self._write_to_session(self._session, record)
            return

        if self._session.app_id == "app" and app_id and app_id != "app":
            self._session.app_id = app_id
        if not is_launch and app_id and app_id == self._session.app_id:
            self._session.app_seen = True
            self._session.launch_failed = False
            if self._session.app_ended:
                # The app runs again, for every sender: which one started it is unknown.
                self._session.app_ended = False
                self._session_conn_ids |= self._connections
                self._cancel_idle()
        elif is_launch:
            self._session.app_seen = self._session.app_ended = False
            self._session.launch_failed = False

        launch_failed = not self._session.app_seen and _is_launch_error(namespace, payload)
        if launch_failed:
            # No status will ever name the app of this session.
            self._session.app_seen = self._session.launch_failed = True

        # Only the first report: later ones must not put the close off.
        no_app = (
            self._session.app_seen
            and not self._session.app_ended
            and (launch_failed or _shows_no_app(namespace, payload))
        )
        if no_app:
            self._session.app_ended = True
        if is_stop or no_app:
            # The app ends for every sender.
            self._session_conn_ids.clear()
            self._schedule_idle_close()
        elif direction == "sender_to_device" and (
            is_launch or (app_id == "" and not self._session.launch_failed)
        ):
            # Only a sender's LAUNCH or app-namespace traffic joins it to the session;
            # heartbeats, receiver status and device replies do not.
            self._session_conn_ids.add(conn_id)
            self._session.app_ended = False
            self._cancel_idle()
        # Last, because a full disk makes it fail.
        self._write_to_session(self._session, record)


async def teardown_tasks(
    tasks: list[asyncio.Task[Any]],
    label: str,
    timeout: float = 3.0,
) -> None:
    """Cancel ``tasks``, wait with a bounded timeout, and log unexpected errors."""
    for task in tasks:
        task.cancel()
    if not tasks:
        return
    try:
        results = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True),
            timeout=timeout,
        )
    except TimeoutError:
        print(f"warning: timed out waiting for {label} tasks to stop", file=sys.stderr, flush=True)
        return
    except Exception as exc:  # noqa: BLE001 — keep tearing down remaining resources
        print(f"warning: {label} task teardown failed: {exc}", file=sys.stderr, flush=True)
        return
    for result in results:
        if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
            print(
                f"warning: {label} task exited with error during teardown: "
                f"{type(result).__name__}: {result}",
                file=sys.stderr,
                flush=True,
            )


async def wait_server_closed(
    server: asyncio.AbstractServer, label: str, timeout: float = 3.0
) -> None:
    try:
        await asyncio.wait_for(server.wait_closed(), timeout=timeout)
    except TimeoutError:
        print(f"warning: timed out waiting for {label} server to close", file=sys.stderr, flush=True)
    except Exception as exc:  # noqa: BLE001 — keep tearing down remaining resources
        print(f"warning: {label} server close failed: {exc}", file=sys.stderr, flush=True)


async def start_cast_server(
    proxy: Any,
    ssl_ctx: Callable[[], ssl.SSLContext] | None,
    port: int,
    client_tasks: set[asyncio.Task[Any]],
) -> asyncio.Server:
    """Accept senders for ``proxy``, tracking their tasks in ``client_tasks``.

    ``ssl_ctx`` is called for each connection, because the certificate changes over time.
    """

    async def _serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        client_tasks.add(task)
        try:
            if ssl_ctx is not None:
                # The first bytes of the handshake must wait for start_tls.
                writer.transport.pause_reading()
                try:
                    # In a thread: it can read files or ask the signer.
                    ctx = await asyncio.to_thread(ssl_ctx)
                    await writer.start_tls(ctx, ssl_handshake_timeout=15.0)
                except (OSError, ssl.SSLError, TimeoutError) as exc:
                    peer = writer.get_extra_info("peername")
                    print(
                        f"warning: TLS handshake with {peer} failed: {type(exc).__name__}: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
                    writer.close()
                    with contextlib.suppress(OSError, ssl.SSLError):
                        await writer.wait_closed()
                    return
            await proxy.handle_sender(reader, writer)
        finally:
            client_tasks.discard(task)

    return await asyncio.start_server(_serve, host=LISTEN_HOST, port=port)


class ShadowRuntime:
    """Running CastV2 proxy + mDNS advertiser for one :class:`ShadowConfig`."""

    def __init__(
        self,
        config: ShadowConfig,
        tracker: SessionTracker,
        proxy_factory: Callable[[ShadowConfig, SessionTracker], Any],
        ssl_ctx: Callable[[], ssl.SSLContext] | None,
        advertiser_factory: Callable[[str, str, str, str, int], Any],
        *,
        effective_capture_http: bool = False,
    ) -> None:
        self.config = config
        self.tracker = tracker
        self._proxy_factory = proxy_factory
        self._ssl_ctx = ssl_ctx
        self._advertiser_factory = advertiser_factory
        self.effective_capture_http = effective_capture_http
        self._proxy: Any = None
        self._server: asyncio.AbstractServer | None = None
        self._advertiser: Any = None
        self._client_tasks: set[asyncio.Task[Any]] = set()
        self._stop_lock = asyncio.Lock()
        self.listen_port: int | None = None

    async def start(self) -> None:
        self._proxy = self._proxy_factory(self.config, self.tracker)
        server = await start_cast_server(self._proxy, self._ssl_ctx, 0, self._client_tasks)
        sock = server.sockets[0]
        port = int(sock.getsockname()[1])
        # In a thread: it waits for the mDNS responder, and other shadows are relaying.
        starting = asyncio.ensure_future(
            asyncio.to_thread(
                self._advertiser_factory,
                self.config.friendly_name,
                self.config.model,
                self.config.device_id,
                LISTEN_HOST,
                port,
            )
        )
        try:
            advertiser = await asyncio.shield(starting)
        except BaseException:
            # If cancelled, the thread goes on, and must not leave an advertisement.
            def _stop_late(fut: asyncio.Future[Any]) -> None:
                if fut.cancelled() or fut.exception() is not None:
                    return
                with contextlib.suppress(Exception):
                    fut.result().stop()

            stopped = False
            try:
                with contextlib.suppress(Exception):
                    advertiser = await asyncio.shield(starting)
                    stopped = True
                    await asyncio.to_thread(advertiser.stop)
            except BaseException:
                if not stopped:
                    starting.add_done_callback(
                        lambda fut: threading.Thread(
                            target=_stop_late, args=(fut,), daemon=True
                        ).start()
                    )
            finally:
                server.close()
                with contextlib.suppress(BaseException):
                    await wait_server_closed(server, f"shadow {self.config.name} rollback")
            raise
        self._server = server
        self._advertiser = advertiser
        self.listen_port = port

    async def stop(self, *, wait_merges: bool = True) -> None:
        async with self._stop_lock:
            if self._advertiser is not None:
                advertiser, self._advertiser = self._advertiser, None
                try:
                    await asyncio.to_thread(advertiser.stop)
                except Exception as exc:  # noqa: BLE001 — keep tearing down remaining resources
                    print(
                        f"warning: advertiser stop failed for {self.config.name}: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
            if self._server is not None:
                self._server.close()
            if self._proxy is not None and hasattr(self._proxy, "close_clients"):
                try:
                    await asyncio.wait_for(self._proxy.close_clients(), timeout=3.0)
                except TimeoutError:
                    print(
                        f"warning: timed out closing clients for {self.config.name}",
                        file=sys.stderr,
                        flush=True,
                    )
                except Exception as exc:  # noqa: BLE001 — keep tearing down remaining resources
                    print(
                        f"warning: close_clients failed for {self.config.name}: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
            await teardown_tasks(list(self._client_tasks), f"shadow {self.config.name} client")
            if self._server is not None:
                await wait_server_closed(self._server, f"shadow {self.config.name}")
                self._server = None
            self.tracker.close_active()
        if wait_merges:
            await self.tracker.wait_pending_merges()

    def status_dict(self) -> dict[str, Any]:
        return {
            **self.config.to_dict(),
            "effective_capture_http": self.effective_capture_http,
            "listen_port": self.listen_port,
            "active_connections": self.tracker.active_connections,
            "active_session": self.tracker.active_session_info,
        }


def list_sessions(out_dir: Path, limit: int = 50) -> list[dict[str, Any]]:
    """Return recent session directories under ``out_dir``, newest first."""
    out_dir = Path(out_dir)
    if not out_dir.is_dir():
        return []
    dirs = [p for p in out_dir.iterdir() if p.is_dir()]
    dirs.sort(key=lambda p: p.name, reverse=True)
    sessions: list[dict[str, Any]] = []
    for path in dirs[: max(0, limit)]:
        meta_path = path / "meta.json"
        entry: dict[str, Any] = {"session_id": path.name, "directory": str(path)}
        if meta_path.is_file():
            with contextlib.suppress(OSError, json.JSONDecodeError, UnicodeDecodeError):
                with meta_path.open("rb") as fh:
                    raw = fh.read(_MAX_META_JSON_BYTES + 1)
                if len(raw) <= _MAX_META_JSON_BYTES:
                    loaded = json.loads(raw.decode("utf-8"))
                    if isinstance(loaded, dict):
                        entry.update(loaded)
        sessions.append(entry)
    return sessions


class _MitmReadyAddon:
    """Signals an ``asyncio.Event`` once mitmproxy finishes setting up its servers."""

    def __init__(self, ready: asyncio.Event) -> None:
        self._ready = ready

    def running(self) -> None:
        self._ready.set()


class CaptureDaemon:
    """Coordinates multiple shadow runtimes, mitmproxy, and the Unix control socket."""

    def __init__(
        self,
        *,
        state_dir: Path,
        out_dir: Path,
        socket_path: Path,
        certs_path: Path | None = None,
        auth_url: str | None = None,
        proxy_factory: Callable[[ShadowConfig, SessionTracker], Any],
        ssl_ctx: Callable[[], ssl.SSLContext] | None,
        advertiser_factory: Callable[[str, str, str, str, int], Any],
        wg_port: int = 51820,
        no_http: bool = False,
        ignore_hosts: tuple[str, ...] = DEFAULT_IGNORE_HOSTS,
        idle_timeout: float = 15.0,
        ring_seconds: float = 15.0,
        http_router: SessionHttpRouter | None = None,
        tunnel_status_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.out_dir = Path(out_dir)
        self.socket_path = Path(socket_path)
        self.certs_path = Path(certs_path) if certs_path is not None else None
        self.auth_url = auth_url
        self._proxy_factory = proxy_factory
        self._ssl_ctx = ssl_ctx
        self._advertiser_factory = advertiser_factory
        self.wg_port = wg_port
        self.no_http = no_http
        self.ignore_hosts = tuple(ignore_hosts)
        self.idle_timeout = idle_timeout
        self.http_router = http_router or SessionHttpRouter(ring_seconds=ring_seconds)
        self._tunnel_status_fn = tunnel_status_fn

        self.store = TargetStore(self.state_dir / "targets.json")
        self._configs: dict[str, ShadowConfig] = {}
        self._runtimes: dict[str, ShadowRuntime] = {}
        self._stopping_runtimes: set[ShadowRuntime] = set()
        self._lock = asyncio.Lock()
        self._lock_fd: int | None = None
        self._socket_bound = False
        self._rpc_server: asyncio.AbstractServer | None = None
        self._rpc_tasks: set[asyncio.Task[Any]] = set()
        self._master: Any = None
        self._master_task: asyncio.Task[None] | None = None
        self._master_error: str | None = None
        self._merge_executor: ThreadPoolExecutor | None = None
        self._started_at: float = 0.0

    @property
    def shadow_count(self) -> int:
        return len(self._runtimes)

    def _http_unavailable_reason(self) -> str | None:
        if self.no_http:
            return "daemon is running with --no-http"
        if self._master_error is not None:
            return f"mitmproxy failed: {self._master_error}"
        if self._master_task is not None and self._master_task.done():
            return "mitmproxy is not running"
        return None

    @property
    def http_running(self) -> bool:
        if self._master_task is None:
            return False
        return self._http_unavailable_reason() is None

    def _acquire_instance_lock(self) -> None:
        lock_path = self.state_dir / "daemon.lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise RuntimeError(f"capture daemon already running (locked: {lock_path})") from exc
        except Exception:
            os.close(fd)
            raise
        self._lock_fd = fd

    def _release_instance_lock(self) -> None:
        if self._lock_fd is not None:
            fd = self._lock_fd
            self._lock_fd = None
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)

    def _claim_socket_path(self) -> None:
        """Remove the socket that a daemon left behind, unless one still listens on it:
        with another state directory, it does not hold our instance lock."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(1.0)
            try:
                probe.connect(str(self.socket_path))
            except (FileNotFoundError, ConnectionRefusedError):
                self.socket_path.unlink(missing_ok=True)
                return
        raise RuntimeError(f"another daemon listens on {self.socket_path}")

    def _update_buffering(self) -> None:
        self.http_router.set_buffering(any(cfg.capture_http for cfg in self._configs.values()))

    async def _run_master(self, master: Any, ready: asyncio.Event | None = None) -> None:
        try:
            self._master_error = await run_master(master)
        finally:
            if ready is not None:
                ready.set()

    def _validate_loaded_configs(self) -> None:
        if len({cfg.device_id for cfg in self._configs.values()}) < len(self._configs):
            print(
                f"warning: two shadows in {self.state_dir} have the same device id; "
                "senders see only one of them",
                file=sys.stderr,
                flush=True,
            )
        if self.no_http:
            return
        http_shadows = [name for name, cfg in sorted(self._configs.items()) if cfg.capture_http]
        if len(http_shadows) > 1:
            raise ValueError(
                f"multiple shadows have capture_http=True ({', '.join(http_shadows)}); "
                "mitmproxy WireGuard mode serves one peer at a time"
            )

    def _check_rpc_peer(self, writer: asyncio.StreamWriter) -> bool:
        so_peercred = getattr(socket, "SO_PEERCRED", None)
        if so_peercred is None:
            return True
        sock = writer.get_extra_info("socket")
        if sock is None:
            return False
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, 12)
        except OSError:
            return False
        if len(raw) < 12:
            return False
        _pid, uid, _gid = struct.unpack("iII", raw[:12])
        return uid == os.geteuid()

    async def start(self, start_mitm: bool = True) -> None:
        ensure_private_dir(self.state_dir, chmod_existing=True)
        ensure_private_dir(self.socket_path.parent, chmod_existing=False)
        ensure_private_dir(self.out_dir, chmod_existing=False)
        self._acquire_instance_lock()

        try:
            self._claim_socket_path()

            self._started_at = time.monotonic()
            self._master_error = None
            if self._merge_executor is None:
                self._merge_executor = ThreadPoolExecutor(
                    max_workers=2, thread_name_prefix="vibecast-merge"
                )
            self._configs = self.store.load()
            self._validate_loaded_configs()
            self._update_buffering()
            for cfg in self._configs.values():
                await self._start_runtime(cfg)

            # Again: another daemon can have started meanwhile.
            self._claim_socket_path()
            prev_umask = os.umask(0o077)
            try:
                self._rpc_server = await asyncio.start_unix_server(
                    self._handle_rpc_client,
                    path=str(self.socket_path),
                    limit=_MAX_RPC_BYTES + 1,
                )
                self._socket_bound = True
            finally:
                os.umask(prev_umask)
            os.chmod(self.socket_path, 0o600)

            if start_mitm and not self.no_http:
                ready = asyncio.Event()
                master = build_master(self.http_router, self.wg_port, self.ignore_hosts)
                master.addons.add(_MitmReadyAddon(ready))
                self._master = master
                self._master_task = asyncio.create_task(self._run_master(master, ready))
                await asyncio.wait_for(ready.wait(), timeout=10.0)
                await asyncio.sleep(0)
                if self._master_error is not None:
                    raise RuntimeError(f"mitmproxy failed to start: {self._master_error}")
                if self._master_task.done():
                    raise RuntimeError("mitmproxy exited immediately during startup")
        except BaseException:
            await self.stop()
            raise

    async def stop(self) -> None:
        if self._rpc_server is not None:
            self._rpc_server.close()
        await teardown_tasks(list(self._rpc_tasks), "rpc")
        if self._rpc_server is not None:
            await wait_server_closed(self._rpc_server, "rpc")
            self._rpc_server = None
        if self._socket_bound and self._lock_fd is not None:
            if self.socket_path.exists() or self.socket_path.is_symlink():
                with contextlib.suppress(OSError):
                    self.socket_path.unlink()
            self._socket_bound = False

        await asyncio.gather(
            *(
                runtime.stop()
                for runtime in list(self._runtimes.values()) + list(self._stopping_runtimes)
            )
        )
        self._runtimes.clear()
        self._stopping_runtimes.clear()

        if self._master is not None:
            try:
                self._master.shutdown()
            except BaseException as exc:  # noqa: BLE001 — keep tearing down remaining resources
                print(
                    f"warning: mitmproxy shutdown() failed: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
            self._master = None
        if self._master_task is not None:
            try:
                await asyncio.wait_for(self._master_task, timeout=5.0)
            except TimeoutError:
                print(
                    "warning: timed out waiting for mitmproxy task; cancelling",
                    file=sys.stderr,
                    flush=True,
                )
                self._master_task.cancel()
                try:
                    await asyncio.wait_for(self._master_task, timeout=2.0)
                except asyncio.CancelledError:
                    pass
                except BaseException as cancel_exc:  # noqa: BLE001 — keep tearing down
                    print(
                        f"warning: mitmproxy task failed after cancel: "
                        f"{type(cancel_exc).__name__}: {cancel_exc}",
                        file=sys.stderr,
                        flush=True,
                    )
            except BaseException as exc:  # noqa: BLE001 — includes SystemExit from mitmproxy ErrorCheck
                if not isinstance(exc, asyncio.CancelledError):
                    self._master_error = self._master_error or f"{type(exc).__name__}: {exc}"
                    print(
                        f"error: mitmproxy shutdown failed: {self._master_error}",
                        file=sys.stderr,
                        flush=True,
                    )
            self._master_task = None
        self.http_router.done()
        if self._merge_executor is not None:
            self._merge_executor.shutdown(wait=False, cancel_futures=False)
            self._merge_executor = None
        self._release_instance_lock()

    async def _start_runtime(self, cfg: ShadowConfig) -> ShadowRuntime:
        effective_http = cfg.capture_http and not self.no_http
        tracker = SessionTracker(
            cfg,
            self.out_dir,
            http_router=self.http_router if effective_http else None,
            idle_timeout=self.idle_timeout,
            merge_executor=self._merge_executor,
        )
        runtime = ShadowRuntime(
            config=cfg,
            tracker=tracker,
            proxy_factory=self._proxy_factory,
            ssl_ctx=self._ssl_ctx,
            advertiser_factory=self._advertiser_factory,
            effective_capture_http=effective_http,
        )
        await runtime.start()
        self._runtimes[cfg.name] = runtime
        return runtime

    async def _handle_rpc_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._rpc_tasks.add(task)
        try:
            if not self._check_rpc_peer(writer):
                response: dict[str, Any] = {"ok": False, "error": "unauthorized peer uid"}
            else:
                try:
                    line = await asyncio.wait_for(reader.readline(), timeout=10.0)
                except ValueError:
                    response = {"ok": False, "error": "request too large"}
                else:
                    if not line:
                        return
                    if len(line) > _MAX_RPC_BYTES:
                        response = {"ok": False, "error": "request too large"}
                    else:
                        try:
                            req = json.loads(line.decode("utf-8"))
                            if not isinstance(req, dict):
                                raise ValueError("RPC request must be a JSON object")
                            response = await self.dispatch(req)
                        except Exception as exc:  # noqa: BLE001 — return stringified error over RPC
                            response = {"ok": False, "error": str(exc)}
            writer.write((json_text(response) + "\n").encode("utf-8"))
            await writer.drain()
        except (TimeoutError, OSError, asyncio.CancelledError):
            pass
        finally:
            if task is not None:
                self._rpc_tasks.discard(task)
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def dispatch(self, req: dict[str, Any]) -> dict[str, Any]:
        cmd = req.get("cmd")
        if cmd == "add":
            cfg = ShadowConfig.from_dict(req.get("shadow") or {})
            async with self._lock:
                if cfg.name in self._configs:
                    return {"ok": False, "error": f"shadow {cfg.name!r} already exists"}
                for name, other in self._configs.items():
                    if other.device_id == cfg.device_id:
                        return {"ok": False, "error": f"shadow {name!r} has this device id"}
                if cfg.capture_http:
                    unavail = self._http_unavailable_reason()
                    if unavail is not None:
                        return {"ok": False, "error": f"cannot enable --http: {unavail}"}
                    existing_http = [
                        name for name, other in self._configs.items() if other.capture_http
                    ]
                    if existing_http:
                        return {
                            "ok": False,
                            "error": (
                                f"HTTP capture is already attached to {existing_http[0]!r}; "
                                "mitmproxy WireGuard mode serves one peer at a time"
                            ),
                        }
                runtime = await self._start_runtime(cfg)
                self._configs[cfg.name] = cfg
                try:
                    self.store.save(self._configs)
                except Exception:
                    self._configs.pop(cfg.name, None)
                    self._runtimes.pop(cfg.name, None)
                    self._stopping_runtimes.add(runtime)
                    await runtime.stop()
                    self._stopping_runtimes.discard(runtime)
                    raise
                self._update_buffering()
                return {"ok": True, "shadow": runtime.status_dict()}

        if cmd == "remove":
            name = validate_shadow_name(str(req.get("name") or ""))
            runtime: ShadowRuntime | None = None
            async with self._lock:
                if name not in self._runtimes and name not in self._configs:
                    return {"ok": False, "error": f"shadow {name!r} not found"}
                # Persist removal before stopping the runtime so save failures never diverge state.
                new_configs = dict(self._configs)
                new_configs.pop(name, None)
                self.store.save(new_configs)
                self._configs = new_configs
                self._update_buffering()
                runtime = self._runtimes.pop(name, None)
                if runtime is not None:
                    # Leave in _stopping_runtimes if cancelled so CaptureDaemon.stop() finalizes it.
                    self._stopping_runtimes.add(runtime)
                    await runtime.stop(wait_merges=False)
            if runtime is not None:
                await runtime.tracker.wait_pending_merges()
                self._stopping_runtimes.discard(runtime)
            return {"ok": True, "removed": name}

        if cmd == "list":
            http_unavailable = self._http_unavailable_reason() is not None
            shadows = []
            for k in sorted(self._runtimes):
                item = self._runtimes[k].status_dict()
                if http_unavailable:
                    item["effective_capture_http"] = False
                shadows.append(item)
            return {"ok": True, "shadows": shadows}

        if cmd == "status":
            active_sessions = [
                rt.tracker.active_session_info
                for rt in self._runtimes.values()
                if rt.tracker.active_session_info is not None
            ]
            tunnel = (
                await asyncio.to_thread(self._tunnel_status_fn)
                if self._tunnel_status_fn is not None
                else None
            )
            status: dict[str, Any] = {
                "ok": True,
                "pid": os.getpid(),
                "uptime_seconds": round(max(0.0, time.monotonic() - self._started_at), 1),
                "certs": str(self.certs_path) if self.certs_path is not None else None,
                "state_dir": str(self.state_dir),
                "out_dir": str(self.out_dir),
                "socket": str(self.socket_path),
                "wg_port": self.wg_port,
                "http_enabled": not self.no_http,
                "http_running": self.http_running,
                "http_error": self._master_error,
                "ignore_hosts": list(self.ignore_hosts),
                "shadow_count": len(self._runtimes),
                "active_sessions": active_sessions,
                "tunnel": tunnel,
            }
            if self.auth_url is not None:
                status["auth_url"] = self.auth_url
            return status

        if cmd == "sessions":
            limit = int(req.get("limit", 50))
            sessions = await asyncio.to_thread(list_sessions, self.out_dir, limit=limit)
            return {"ok": True, "sessions": sessions}

        return {"ok": False, "error": f"unknown command: {cmd!r}"}


_RPC_TIMEOUT_SECONDS = 10.0
# The daemon replies after it has merged the last session, which can be large.
_REMOVE_TIMEOUT_SECONDS = 600.0


def rpc_call(socket_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Send one JSON-line request to the running capture daemon over Unix socket."""
    path = Path(socket_path)
    if not path.exists():
        raise DaemonNotRunningError(
            f"capture daemon is not running (socket not found: {path}). "
            "Start it with `uv run capture.py daemon`."
        )
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(
        _REMOVE_TIMEOUT_SECONDS if payload.get("cmd") == "remove" else _RPC_TIMEOUT_SECONDS
    )
    try:
        try:
            sock.connect(str(path))
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            raise DaemonNotRunningError(
                f"capture daemon is not running ({path}): {exc}"
            ) from exc
        send_err: OSError | None = None
        try:
            sock.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        except (BrokenPipeError, ConnectionResetError) as exc:
            send_err = exc
        except (OSError, TimeoutError) as exc:
            raise RuntimeError(f"capture daemon RPC failed ({path}): {exc}") from exc
        try:
            chunks: list[bytes] = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
            raw = b"".join(chunks).split(b"\n", 1)[0]
            if not raw:
                if send_err is not None:
                    raise RuntimeError(f"capture daemon RPC failed ({path}): {send_err}") from send_err
                raise RuntimeError("capture daemon closed connection without replying")
            resp = json.loads(raw.decode("utf-8"))
        except (OSError, TimeoutError, json.JSONDecodeError) as exc:
            if send_err is not None:
                raise RuntimeError(f"capture daemon RPC failed ({path}): {send_err}") from exc
            raise RuntimeError(f"capture daemon RPC failed ({path}): {exc}") from exc
        if not isinstance(resp, dict):
            raise RuntimeError("invalid response from capture daemon")
        return resp
    finally:
        sock.close()


def _check_systemd_value(value: str, label: str, *, exec_arg: bool = False) -> str:
    if _CONTROL_RE.search(value):
        raise ValueError(f"invalid control character in systemd {label}: {value!r}")
    escaped = value.replace("%", "%%")
    if exec_arg:
        escaped = escaped.replace("\\", "\\\\").replace("$", "$$")
    return escaped


def _format_systemd_env(key: str, value: str) -> str:
    if any(ch in value for ch in (" ", "\t", '"', "\\")):
        quoted = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'Environment="{key}={quoted}"'
    return f"Environment={key}={value}"


def render_systemd_unit(
    *,
    capture_dir: Path,
    certs_path: Path | None = None,
    auth_url: str | None = None,
    auth_tls_key: Path | None = None,
    auth_token_file: Path | None = None,
    state_dir: Path,
    out_dir: Path | None = None,
    socket_path: Path | None = None,
    wg_port: int = 51820,
    no_http: bool = False,
    ignore_hosts: Sequence[str] = (),
    no_default_ignore_hosts: bool = False,
    idle_timeout: float | None = None,
    ring_seconds: float | None = None,
    local_ip: str | None = None,
    tunnel: str | None = None,
    tunnel_ip: str | None = None,
    adb_serial: str | None = None,
    exec_bin: Path | None = None,
    uv_bin: str = "uv",
    user: str | None = None,
    home: Path | None = None,
    umask: str = "0077",
    description: str = "vibecast Cast/HTTPS capture daemon",
) -> str:
    """Render a systemd unit file for ``uv run capture.py daemon`` or a standalone launcher."""
    check_auth_options(certs_path, auth_url, auth_tls_key, auth_token_file)
    if certs_path is None and auth_url is None:
        raise ValueError("must specify either certs_path or auth_url")

    if exec_bin is not None:
        args = [
            _check_systemd_value(str(exec_bin), "exec_bin", exec_arg=True),
            "daemon",
        ]
    else:
        args = [
            _check_systemd_value(uv_bin, "uv_bin", exec_arg=True),
            "run",
            "capture.py",
            "daemon",
        ]
    if auth_url is not None:
        _host, _port, canonical_url = normalize_loopback_base_url(auth_url)
        args.extend(["--auth-url", _check_systemd_value(canonical_url, "auth_url", exec_arg=True)])
        if auth_tls_key is not None:
            args.extend(
                [
                    "--auth-tls-key",
                    _check_systemd_value(str(auth_tls_key), "auth_tls_key", exec_arg=True),
                ]
            )
        if auth_token_file is not None:
            args.extend(
                [
                    "--auth-token-file",
                    _check_systemd_value(str(auth_token_file), "auth_token_file", exec_arg=True),
                ]
            )
    else:
        assert certs_path is not None
        args.extend(
            ["--certs", _check_systemd_value(str(certs_path), "certs_path", exec_arg=True)]
        )
    args.extend(
        [
            "--state-dir",
            _check_systemd_value(str(state_dir), "state_dir", exec_arg=True),
            "--wg-port",
            str(wg_port),
        ]
    )
    if socket_path is not None:
        args.extend(
            ["--socket", _check_systemd_value(str(socket_path), "socket_path", exec_arg=True)]
        )
    if out_dir is not None:
        args.extend(["--out", _check_systemd_value(str(out_dir), "out_dir", exec_arg=True)])
    if no_http:
        args.append("--no-http")
    for pat in ignore_hosts:
        args.extend(["--ignore-host", _check_systemd_value(pat, "ignore_host", exec_arg=True)])
    if no_default_ignore_hosts:
        args.append("--no-default-ignore-hosts")
    if idle_timeout is not None:
        args.extend(["--idle-timeout", str(idle_timeout)])
    if ring_seconds is not None:
        args.extend(["--ring-seconds", str(ring_seconds)])
    if local_ip is not None:
        args.extend(["--local-ip", _check_systemd_value(local_ip, "local_ip", exec_arg=True)])
    if tunnel is not None:
        args.extend(["--tunnel", _check_systemd_value(tunnel, "tunnel", exec_arg=True)])
    if tunnel_ip is not None:
        args.extend(
            ["--tunnel-ip", _check_systemd_value(tunnel_ip, "tunnel_ip", exec_arg=True)]
        )
    if adb_serial is not None:
        args.extend(
            ["--adb-serial", _check_systemd_value(adb_serial, "adb_serial", exec_arg=True)]
        )
    exec_start = shlex.join(args)
    safe_desc = _check_systemd_value(description, "description")
    safe_dir = _check_systemd_value(str(capture_dir), "capture_dir")
    safe_umask = _check_systemd_value(umask, "umask")

    service_lines = ["[Service]", "Type=simple"]
    if user:
        service_lines.append(f"User={_check_systemd_value(user, 'user')}")
    if home is not None:
        service_lines.append(_format_systemd_env("HOME", _check_systemd_value(str(home), "home")))
    service_lines.extend(
        [
            f"UMask={safe_umask}",
            f"WorkingDirectory={safe_dir}",
            f"ExecStart={exec_start}",
            "Restart=on-failure",
            "RestartSec=5",
        ]
    )
    return (
        "[Unit]\n"
        f"Description={safe_desc}\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        + "\n".join(service_lines)
        + "\n\n[Install]\n"
        "WantedBy=multi-user.target\n"
    )

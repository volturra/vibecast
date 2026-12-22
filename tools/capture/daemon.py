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
import json
import os
import re
import shlex
import socket
import ssl
import tempfile
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import Any, TextIO
from uuid import uuid4

from mitm_addon import SessionHttpRouter

INFRA_NAMESPACES = frozenset(
    {
        "urn:x-cast:com.google.cast.tp.connection",
        "urn:x-cast:com.google.cast.tp.heartbeat",
        "urn:x-cast:com.google.cast.tp.deviceauth",
        "urn:x-cast:com.google.cast.receiver.discovery",
        "urn:x-cast:com.google.cast.receiver",
    }
)
RECEIVER_NAMESPACE = "urn:x-cast:com.google.cast.receiver"

DEFAULT_IGNORE_HOSTS: tuple[str, ...] = (
    r"^clients[0-9]*\.google\.com:443$",
    r"^connectivitycheck\.gstatic\.com:443$",
)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_APP_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
_MAX_RPC_BYTES = 1024 * 1024


def validate_shadow_name(name: str) -> str:
    """Validate a shadow target name used in config and session directory paths."""
    cleaned = name.strip()
    if not _NAME_RE.match(cleaned):
        raise ValueError(
            f"invalid shadow name {name!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$"
        )
    return cleaned


def validate_upstream(upstream: str, upstream_port: int) -> tuple[str, int]:
    """Validate upstream host and TCP port."""
    host = upstream.strip()
    if not host or any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise ValueError(f"invalid upstream host: {upstream!r}")
    if not isinstance(upstream_port, int) or not (1 <= upstream_port <= 65535):
        raise ValueError(f"upstream_port must be 1..65535, got {upstream_port!r}")
    return host, upstream_port


def parse_upstream_spec(spec: str, default_port: int = 8009) -> tuple[str, int]:
    """Parse ``host`` or ``host:port`` (including ``[ipv6]:port``) into ``(host, port)``."""
    raw = spec.strip()
    if not raw:
        raise ValueError("upstream must not be empty")
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise ValueError(f"unclosed bracket in upstream: {spec!r}")
        host = raw[1:end]
        rest = raw[end + 1 :]
        if not rest:
            return validate_upstream(host, default_port)
        if not rest.startswith(":"):
            raise ValueError(f"invalid upstream spec: {spec!r}")
        return validate_upstream(host, _parse_port(rest[1:]))
    if raw.count(":") == 1:
        host, port_str = raw.split(":", 1)
        return validate_upstream(host, _parse_port(port_str))
    return validate_upstream(raw, default_port)


def _parse_port(raw: str) -> int:
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"invalid port: {raw!r}") from exc


def _sanitize_app_id(app_id: str | None) -> str:
    if not app_id:
        return "app"
    cleaned = _APP_ID_SAFE_RE.sub("_", app_id.strip())[:32]
    return cleaned or "app"


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)


@dataclass
class ShadowConfig:
    """Persisted configuration for a single shadowed Cast receiver."""

    name: str
    upstream: str
    upstream_port: int = 8009
    friendly_name: str = ""
    model: str = "SHIELD Android TV"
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
        if not self.device_id:
            self.device_id = uuid4().hex
        if not isinstance(self.spoof, dict):
            raise ValueError("spoof must be a dict")
        if not isinstance(self.available, list):
            raise ValueError("available must be a list")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ShadowConfig:
        if not isinstance(data, dict):
            raise ValueError("shadow config must be a JSON object")
        return cls(
            name=str(data["name"]),
            upstream=str(data["upstream"]),
            upstream_port=int(data.get("upstream_port", 8009)),
            friendly_name=str(data.get("friendly_name") or ""),
            model=str(data.get("model") or "SHIELD Android TV"),
            device_id=str(data.get("device_id") or uuid4().hex),
            spoof=dict(data.get("spoof") or {}),
            available=list(data.get("available") or []),
            all_available=bool(data.get("all_available", False)),
            capture_http=bool(data.get("capture_http", False)),
            wg_client_ip=(
                str(data["wg_client_ip"]) if data.get("wg_client_ip") is not None else None
            ),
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
            cfg = ShadowConfig.from_dict(item)
            targets[cfg.name] = cfg
        return targets

    def save(self, targets: dict[str, ShadowConfig]) -> None:
        _ensure_private_dir(self.path.parent)
        payload = json.dumps(
            [targets[k].to_dict() for k in sorted(targets)],
            indent=2,
            ensure_ascii=False,
        )
        fd, tmp_name = tempfile.mkstemp(prefix=".targets.", suffix=".tmp", dir=self.path.parent)
        tmp_path = Path(tmp_name)
        try:
            os.write(fd, payload.encode("utf-8"))
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.path)
        finally:
            if fd != -1:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if tmp_path.exists():
                with contextlib.suppress(OSError):
                    tmp_path.unlink()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            text = line.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                records.append(obj)
    return records


def merge_session(session_dir: Path) -> Path:
    """Merge ``cast.jsonl`` and optional ``http.jsonl`` into ``timeline.jsonl``."""
    session_dir = Path(session_dir)
    records = _read_jsonl(session_dir / "cast.jsonl") + _read_jsonl(session_dir / "http.jsonl")
    records.sort(
        key=lambda r: (
            int(r.get("ts_unix_ms", 0)),
            0 if r.get("layer") == "cast" else 1,
            int(r.get("seq", 0)),
        )
    )
    out_path = session_dir / "timeline.jsonl"
    with out_path.open("w", encoding="utf-8") as fh:
        for entry in records:
            fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
    return out_path


def _extract_app_trigger(
    namespace: str, payload: Any, active_connections: int
) -> tuple[str | None, bool, bool]:
    """Classify a Cast message for session lifecycle tracking.

    Returns ``(app_id, is_launch, is_stop)``. Non-infrastructure namespaces return
    ``("active", False, False)`` when no explicit app id is known.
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
        status = payload.get("status")
        if isinstance(status, dict):
            apps = status.get("applications")
            if isinstance(apps, list):
                for app in apps:
                    if isinstance(app, dict):
                        app_id = app.get("appId")
                        if isinstance(app_id, str) and app_id:
                            return (app_id, False, False)
    return (None, False, False)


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


class SessionTracker:
    """Auto-segments Cast + HTTP captures per app session for one shadow target.

    Infrastructure-only LAN probes (``CONNECT``, ``GET_STATUS``, ``PING``/``PONG``,
    ``GET_APP_AVAILABILITY``, ``DEVICE_AUTH``, ``DEVICE_INFO``) stay in a bounded
    in-memory ring buffer and never create empty session directories.
    """

    def __init__(
        self,
        shadow: ShadowConfig,
        out_dir: Path,
        http_router: SessionHttpRouter | None = None,
        idle_timeout: float = 15.0,
        prelaunch_seconds: float = 30.0,
        prelaunch_max: int = 100,
    ) -> None:
        self.shadow = shadow
        self.out_dir = Path(out_dir)
        self.http_router = http_router
        self.idle_timeout = idle_timeout
        self._prelaunch_ms = max(0, int(prelaunch_seconds * 1000))
        self._prelaunch_max = max(0, prelaunch_max)
        self._prelaunch: deque[dict[str, Any]] = deque()
        self._active_connections = 0
        self._session: _ActiveSession | None = None
        self._idle_handle: asyncio.TimerHandle | None = None

    @property
    def active_connections(self) -> int:
        return self._active_connections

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
            int(self._prelaunch[0].get("ts_unix_ms", 0)) < cutoff
            or len(self._prelaunch) > self._prelaunch_max
        ):
            self._prelaunch.popleft()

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
        self._prelaunch.append(record)
        self._prune_prelaunch(int(record["ts_unix_ms"]))

    def _write_to_session(self, sess: _ActiveSession, record: dict[str, Any]) -> None:
        out = dict(record)
        out["seq"] = next(sess.cast_seq)
        sess.cast_file.write(json.dumps(out, ensure_ascii=False, default=str) + "\n")
        sess.cast_count += 1

    def _open_session(self, app_id: str) -> _ActiveSession:
        self._cancel_idle()
        now = datetime.now(tz=UTC)
        ts_slug = now.strftime("%Y%m%d_%H%M%S")
        app_slug = _sanitize_app_id(app_id)
        base_name = f"{ts_slug}_{self.shadow.name}_{app_slug}"
        session_dir = self.out_dir / base_name
        suffix = 1
        while session_dir.exists():
            session_dir = self.out_dir / f"{base_name}_{suffix}"
            suffix += 1
        session_dir.mkdir(parents=True, exist_ok=True)
        cast_fh = (session_dir / "cast.jsonl").open("a", buffering=1, encoding="utf-8")  # noqa: SIM115
        sess = _ActiveSession(
            session_id=session_dir.name,
            app_id=app_id or "app",
            directory=session_dir,
            started_at=now.isoformat(),
            cast_file=cast_fh,
        )
        self._session = sess

        now_ms = int(now.timestamp() * 1000)
        self._prune_prelaunch(now_ms)
        while self._prelaunch:
            self._write_to_session(sess, self._prelaunch.popleft())

        if self.shadow.capture_http and self.http_router is not None:
            self.http_router.attach(
                sess.session_id,
                session_dir / "http.jsonl",
                client_ip=self.shadow.wg_client_ip,
            )
            sess.http_attached = True

        print(f"  session open   {self.shadow.name} -> {session_dir.name}", flush=True)
        return sess

    def close_active(self) -> dict[str, Any] | None:
        """Close the active session (if any), detach HTTP, merge timeline, write meta."""
        self._cancel_idle()
        sess = self._session
        if sess is None:
            return None
        self._session = None

        http_count = 0
        if sess.http_attached and self.http_router is not None:
            http_count = self.http_router.detach(sess.session_id)

        with contextlib.suppress(Exception):
            sess.cast_file.flush()
            sess.cast_file.close()

        merge_session(sess.directory)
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
        (sess.directory / "meta.json").write_text(
            json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(
            f"  session close  {sess.session_id} "
            f"(cast={sess.cast_count}, http={http_count})",
            flush=True,
        )
        return meta

    def on_connect(self, conn_id: int, peer: str) -> None:
        self._active_connections += 1
        self._cancel_idle()
        self.meta("sender_connected", connection_id=conn_id, peer=peer)

    def on_disconnect(self, conn_id: int) -> None:
        self._active_connections = max(0, self._active_connections - 1)
        self.meta("sender_disconnected", connection_id=conn_id)
        if self._active_connections == 0 and self._session is not None:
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
            self._write_to_session(self._session, record)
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
            namespace, payload, self._active_connections
        )

        if self._session is None:
            if app_id is not None:
                sess = self._open_session(app_id or "app")
                self._write_to_session(sess, record)
            else:
                self._buffer_record(record)
            return

        if is_launch and app_id and app_id != self._session.app_id:
            self.close_active()
            sess = self._open_session(app_id)
            self._write_to_session(sess, record)
            return

        if self._session.app_id == "app" and app_id and app_id != "app":
            self._session.app_id = app_id

        self._cancel_idle()
        self._write_to_session(self._session, record)
        if is_stop and self._active_connections == 0:
            self._schedule_idle_close()


class ShadowRuntime:
    """Running CastV2 proxy + mDNS advertiser for one :class:`ShadowConfig`."""

    def __init__(
        self,
        config: ShadowConfig,
        tracker: SessionTracker,
        proxy_factory: Callable[[ShadowConfig, SessionTracker], Any],
        ssl_ctx: ssl.SSLContext | None,
        advertiser_factory: Callable[[str, str, str, int], Any],
    ) -> None:
        self.config = config
        self.tracker = tracker
        self._proxy_factory = proxy_factory
        self._ssl_ctx = ssl_ctx
        self._advertiser_factory = advertiser_factory
        self._server: asyncio.AbstractServer | None = None
        self._advertiser: Any = None
        self.listen_port: int | None = None

    async def start(self) -> None:
        proxy = self._proxy_factory(self.config, self.tracker)
        server = await asyncio.start_server(
            proxy.handle_sender,
            host="0.0.0.0",
            port=0,
            ssl=self._ssl_ctx,
        )
        sock = server.sockets[0]
        port = int(sock.getsockname()[1])
        try:
            advertiser = self._advertiser_factory(
                self.config.friendly_name,
                self.config.model,
                self.config.device_id,
                port,
            )
        except Exception:
            server.close()
            with contextlib.suppress(Exception):
                await server.wait_closed()
            raise
        self._server = server
        self._advertiser = advertiser
        self.listen_port = port

    async def stop(self) -> None:
        if self._advertiser is not None:
            with contextlib.suppress(Exception):
                self._advertiser.stop()
            self._advertiser = None
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None
        self.tracker.close_active()

    def status_dict(self) -> dict[str, Any]:
        return {
            **self.config.to_dict(),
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
            with contextlib.suppress(OSError, json.JSONDecodeError):
                loaded = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    entry.update(loaded)
        sessions.append(entry)
    return sessions


def _probe_existing_socket(socket_path: Path) -> bool:
    """Return True if another daemon is actively listening on ``socket_path``."""
    if not socket_path.exists():
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(0.5)
        sock.connect(str(socket_path))
        return True
    except OSError:
        return False
    finally:
        sock.close()


class CaptureDaemon:
    """Coordinates multiple shadow runtimes, mitmproxy, and the Unix control socket."""

    def __init__(
        self,
        *,
        state_dir: Path,
        out_dir: Path,
        socket_path: Path,
        certs_path: Path,
        proxy_factory: Callable[[ShadowConfig, SessionTracker], Any],
        ssl_ctx: ssl.SSLContext | None,
        advertiser_factory: Callable[[str, str, str, int], Any],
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
        self.certs_path = Path(certs_path)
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
        self._lock = asyncio.Lock()
        self._rpc_server: asyncio.AbstractServer | None = None
        self._master: Any = None
        self._master_task: asyncio.Task[None] | None = None
        self._started_at: float = 0.0

    async def start(self, start_mitm: bool = True) -> None:
        _ensure_private_dir(self.state_dir)
        _ensure_private_dir(self.socket_path.parent)
        self.out_dir.mkdir(parents=True, exist_ok=True)

        if _probe_existing_socket(self.socket_path):
            raise RuntimeError(f"capture daemon already running at {self.socket_path}")
        if self.socket_path.exists():
            self.socket_path.unlink()

        self._started_at = time.monotonic()
        self._configs = self.store.load()
        for cfg in self._configs.values():
            await self._start_runtime(cfg)

        self._rpc_server = await asyncio.start_unix_server(
            self._handle_rpc_client, path=str(self.socket_path)
        )
        with contextlib.suppress(OSError):
            os.chmod(self.socket_path, 0o600)

        if start_mitm and not self.no_http:
            from mitmproxy import options
            from mitmproxy.tools.dump import DumpMaster

            opts = options.Options(
                mode=[f"wireguard@{self.wg_port}"],
                ignore_hosts=list(self.ignore_hosts),
            )
            master = DumpMaster(opts, with_termlog=False, with_dumper=False)
            master.addons.add(self.http_router)
            self._master = master
            self._master_task = asyncio.create_task(master.run())

    async def stop(self) -> None:
        if self._rpc_server is not None:
            self._rpc_server.close()
            with contextlib.suppress(Exception):
                await self._rpc_server.wait_closed()
            self._rpc_server = None
        if self.socket_path.exists():
            with contextlib.suppress(OSError):
                self.socket_path.unlink()

        for runtime in list(self._runtimes.values()):
            await runtime.stop()
        self._runtimes.clear()

        if self._master is not None:
            self._master.shutdown()
            self._master = None
        if self._master_task is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._master_task
            self._master_task = None
        self.http_router.done()

    async def _start_runtime(self, cfg: ShadowConfig) -> ShadowRuntime:
        tracker = SessionTracker(
            cfg,
            self.out_dir,
            http_router=None if self.no_http else self.http_router,
            idle_timeout=self.idle_timeout,
        )
        runtime = ShadowRuntime(
            config=cfg,
            tracker=tracker,
            proxy_factory=self._proxy_factory,
            ssl_ctx=self._ssl_ctx,
            advertiser_factory=self._advertiser_factory,
        )
        await runtime.start()
        self._runtimes[cfg.name] = runtime
        return runtime

    async def _handle_rpc_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not line:
                return
            if len(line) > _MAX_RPC_BYTES:
                response: dict[str, Any] = {"ok": False, "error": "request too large"}
            else:
                try:
                    req = json.loads(line.decode("utf-8"))
                    if not isinstance(req, dict):
                        raise ValueError("RPC request must be a JSON object")
                    response = await self.dispatch(req)
                except Exception as exc:  # noqa: BLE001 — return typed message over RPC
                    response = {"ok": False, "error": str(exc)}
            writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
            await writer.drain()
        except (TimeoutError, OSError):
            pass
        finally:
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
                runtime = await self._start_runtime(cfg)
                self._configs[cfg.name] = cfg
                try:
                    self.store.save(self._configs)
                except Exception:
                    self._configs.pop(cfg.name, None)
                    self._runtimes.pop(cfg.name, None)
                    await runtime.stop()
                    raise
                return {"ok": True, "shadow": runtime.status_dict()}

        if cmd == "remove":
            name = validate_shadow_name(str(req.get("name") or ""))
            async with self._lock:
                runtime = self._runtimes.pop(name, None)
                cfg = self._configs.pop(name, None)
                if runtime is None and cfg is None:
                    return {"ok": False, "error": f"shadow {name!r} not found"}
                if runtime is not None:
                    await runtime.stop()
                self.store.save(self._configs)
                return {"ok": True, "removed": name}

        if cmd == "list":
            shadows = [self._runtimes[k].status_dict() for k in sorted(self._runtimes)]
            return {"ok": True, "shadows": shadows}

        if cmd == "status":
            active_sessions = [
                rt.tracker.active_session_info
                for rt in self._runtimes.values()
                if rt.tracker.active_session_info is not None
            ]
            tunnel = self._tunnel_status_fn() if self._tunnel_status_fn is not None else None
            return {
                "ok": True,
                "pid": os.getpid(),
                "uptime_seconds": round(max(0.0, time.monotonic() - self._started_at), 1),
                "certs": str(self.certs_path),
                "state_dir": str(self.state_dir),
                "out_dir": str(self.out_dir),
                "socket": str(self.socket_path),
                "wg_port": self.wg_port,
                "http_enabled": not self.no_http,
                "ignore_hosts": list(self.ignore_hosts),
                "shadow_count": len(self._runtimes),
                "active_sessions": active_sessions,
                "tunnel": tunnel,
            }

        if cmd == "sessions":
            limit = int(req.get("limit", 50))
            return {"ok": True, "sessions": list_sessions(self.out_dir, limit=limit)}

        return {"ok": False, "error": f"unknown command: {cmd!r}"}


def rpc_call(socket_path: Path, payload: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    """Send one JSON-line request to the running capture daemon over Unix socket."""
    path = Path(socket_path)
    if not path.exists():
        raise RuntimeError(
            f"capture daemon is not running (socket not found: {path}). "
            "Start it with `uv run capture.py daemon`."
        )
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        try:
            sock.connect(str(path))
        except OSError as exc:
            raise RuntimeError(
                f"could not connect to capture daemon at {path}: {exc}. "
                "Start it with `uv run capture.py daemon`."
            ) from exc
        sock.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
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
            raise RuntimeError("capture daemon closed connection without replying")
        resp = json.loads(raw.decode("utf-8"))
        if not isinstance(resp, dict):
            raise RuntimeError("invalid response from capture daemon")
        return resp
    finally:
        sock.close()


def render_systemd_unit(
    *,
    capture_dir: Path,
    certs_path: Path,
    state_dir: Path,
    out_dir: Path | None = None,
    wg_port: int = 51820,
    no_http: bool = False,
    uv_bin: str = "uv",
    description: str = "vibecast Cast/HTTPS capture daemon",
) -> str:
    """Render a systemd unit file running ``uv run capture.py daemon``."""
    args = [
        uv_bin,
        "run",
        "capture.py",
        "daemon",
        "--certs",
        str(certs_path),
        "--state-dir",
        str(state_dir),
        "--wg-port",
        str(wg_port),
    ]
    if out_dir is not None:
        args.extend(["--out", str(out_dir)])
    if no_http:
        args.append("--no-http")
    exec_start = shlex.join(args)
    return (
        "[Unit]\n"
        f"Description={description}\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={capture_dir}\n"
        f"ExecStart={exec_start}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )

"""mitmproxy addon that records each HTTP flow to a JSON Lines file.

Loaded in-process by ``capture.py`` (mitmproxy runs as a library via
``DumpMaster``), so the output path is passed to the constructor rather than
read from the environment. Each completed request/response pair becomes one
``\\n``-terminated JSON line, matching the shape of the Cast log so the two
streams (``cast.jsonl`` + ``http.jsonl``) can be merged and ordered by ``ts``.

This deliberately records sensitive data (auth flows, license/manifest
requests). Its output is git-ignored and never touches any logging framework.
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import Any, TextIO

#: Response/request bodies larger than this are summarized, not stored inline.
_MAX_BODY_SIZE = 256 * 1024

_TEXTUAL_HINTS = ("json", "xml", "javascript", "x-www-form-urlencoded")


def _is_textual(content_type: str) -> bool:
    base = content_type.split(";")[0].strip().lower()
    if base.startswith("text/"):
        return True
    if base in ("application/dash+xml", "application/vnd.apple.mpegurl"):
        return True
    return any(hint in base for hint in _TEXTUAL_HINTS)


def _decode_body(raw: bytes | None, content_type: str) -> Any:
    if not raw:
        return None
    if not _is_textual(content_type):
        return {"_binary": True, "content_type": content_type, "size": len(raw)}
    if len(raw) > _MAX_BODY_SIZE:
        return {
            "_truncated": True,
            "size": len(raw),
            "content_type": content_type,
            "preview": raw[:2048].decode("utf-8", errors="replace"),
        }
    text = raw.decode("utf-8", errors="replace")
    if "json" in content_type.split(";")[0].strip().lower():
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    return text


def _extract_client_ip(flow: Any) -> str | None:
    client_conn = getattr(flow, "client_conn", None)
    peername = getattr(client_conn, "peername", None)
    if isinstance(peername, (tuple, list)) and peername:
        host = peername[0]
        if isinstance(host, str) and host:
            return host
    return None


def _build_http_entry(flow: Any, seq: int) -> tuple[dict[str, Any], str | None]:
    response = flow.response
    request = flow.request
    req_ct = request.headers.get("content-type", "")
    resp_ct = response.headers.get("content-type", "")
    now = datetime.now(tz=UTC)
    client_ip = _extract_client_ip(flow)

    entry: dict[str, Any] = {
        "seq": seq,
        "ts": now.isoformat(),
        "ts_unix_ms": int(now.timestamp() * 1000),
        "layer": "http",
        "method": request.method,
        "url": request.pretty_url,
        "host": request.pretty_host,
        "status": response.status_code,
        "request_headers": dict(request.headers),
        "request_body": _decode_body(request.get_content(), req_ct),
        "response_headers": dict(response.headers),
        "response_body": _decode_body(response.get_content(), resp_ct),
    }
    if client_ip is not None:
        entry["client_ip"] = client_ip
    return entry, client_ip


class HttpJsonl:
    """Writes each completed HTTP flow to ``http.jsonl``."""

    def __init__(self, path: Path) -> None:
        # Line-buffered append so the file stays readable during a session.
        self._file = Path(path).open("a", buffering=1, encoding="utf-8")  # noqa: SIM115
        self._seq = count(1)

    def done(self) -> None:
        try:
            self._file.flush()
            self._file.close()
        except Exception:  # noqa: BLE001 — best-effort close on shutdown
            pass

    def response(self, flow: Any) -> None:
        response = getattr(flow, "response", None)
        if response is None:
            return

        request = flow.request
        entry, _ = _build_http_entry(flow, next(self._seq))
        self._file.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")

        path = request.path.split("?", 1)[0]
        print(
            f"  http  {request.method:<6} [{response.status_code}]  {request.pretty_host}{path}",
            flush=True,
        )


@dataclass
class _SessionSink:
    file: TextIO
    client_ip: str | None
    seq: Any = field(default_factory=lambda: count(1))
    written: int = 0


class SessionHttpRouter:
    """mitmproxy addon that buffers recent flows and records only during active sessions.

    While no session sink is attached, traffic still passes through mitmproxy
    normally and only a bounded in-memory ring buffer is kept. When a Cast
    session opens and calls :meth:`attach`, matching buffered entries from the
    last ``ring_seconds`` are flushed immediately so startup requests are kept.
    """

    def __init__(self, ring_seconds: float = 15.0, max_buffered: int = 300) -> None:
        self._ring_ms = max(0, int(ring_seconds * 1000))
        self._max_buffered = max(0, max_buffered)
        self._ring: deque[tuple[int, str | None, dict[str, Any]]] = deque()
        self._sinks: dict[str, _SessionSink] = {}

    def _prune(self, now_ms: int) -> None:
        cutoff = now_ms - self._ring_ms
        while self._ring and (
            self._ring[0][0] < cutoff or len(self._ring) > self._max_buffered
        ):
            self._ring.popleft()

    def _write_entry(self, sink: _SessionSink, entry: dict[str, Any]) -> None:
        record = dict(entry)
        record["seq"] = next(sink.seq)
        sink.file.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        sink.written += 1

    def attach(self, session_id: str, http_path: Path, client_ip: str | None = None) -> int:
        """Open ``http_path`` for ``session_id`` and flush recent matching flows."""
        if session_id in self._sinks:
            self.detach(session_id)
        path = Path(http_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = path.open("a", buffering=1, encoding="utf-8")  # noqa: SIM115
        sink = _SessionSink(file=fh, client_ip=client_ip)
        self._sinks[session_id] = sink

        now_ms = int(datetime.now(tz=UTC).timestamp() * 1000)
        self._prune(now_ms)
        flushed = 0
        for _ts_ms, entry_ip, entry in self._ring:
            if client_ip is None or entry_ip == client_ip:
                self._write_entry(sink, entry)
                flushed += 1
        return flushed

    def detach(self, session_id: str) -> int:
        """Close the sink for ``session_id`` and return total entries written."""
        sink = self._sinks.pop(session_id, None)
        if sink is None:
            return 0
        try:
            sink.file.flush()
            sink.file.close()
        except Exception:  # noqa: BLE001 — best-effort close on session end
            pass
        return sink.written

    def response(self, flow: Any) -> None:
        response = getattr(flow, "response", None)
        if response is None:
            return

        entry, client_ip = _build_http_entry(flow, 0)
        ts_ms = int(entry["ts_unix_ms"])
        if self._max_buffered > 0 and self._ring_ms > 0:
            self._ring.append((ts_ms, client_ip, entry))
            self._prune(ts_ms)

        if not self._sinks:
            return
        for sink in list(self._sinks.values()):
            if sink.client_ip is None or sink.client_ip == client_ip:
                self._write_entry(sink, entry)

        path = flow.request.path.split("?", 1)[0]
        print(
            f"  http  {flow.request.method:<6} [{response.status_code}]  "
            f"{flow.request.pretty_host}{path}",
            flush=True,
        )

    def done(self) -> None:
        for session_id in list(self._sinks):
            self.detach(session_id)

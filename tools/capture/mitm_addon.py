"""mitmproxy addons that record HTTP flows to JSON Lines files.

Loaded in-process by ``capture.py`` (mitmproxy runs as a library via
``DumpMaster``). Each completed request/response pair becomes one
``\\n``-terminated JSON line, matching the shape of the Cast log so the two
streams (``cast.jsonl`` + ``http.jsonl``) can be merged and ordered by
``(ts_unix_ms, layer_rank, seq)`` (keeping ``cast``/``meta`` before ``http``).

This deliberately records sensitive data (auth flows, license/manifest
requests). The addons write mode ``0600`` output to a git-ignored path and
never touch any logging framework.
"""

from __future__ import annotations

import io
import json
import zlib
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import Any, TextIO

from common import close_file_safely, ensure_private_dir, open_private_append

#: Response/request bodies larger than this are summarized, not stored inline.
_MAX_BODY_SIZE = 256 * 1024

#: Default upper bound on total serialized bytes held in ``SessionHttpRouter._ring``.
DEFAULT_RING_MAX_BYTES = 16 * 1024 * 1024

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


def _zlib_decompress_bounded(
    raw: bytes,
    wbits: int,
    limit: int,
    *,
    multi_member: bool = False,
) -> tuple[bytes, bool]:
    """Bounded zlib/gzip decompression, optionally iterating multi-member gzip streams."""
    cap = limit + 1
    chunks: list[bytes] = []
    total = 0
    remaining = raw
    while True:
        dec = zlib.decompressobj(wbits)
        part = dec.decompress(remaining, cap - total)
        if part:
            chunks.append(part)
            total += len(part)
        if total < cap:
            flushed = dec.flush(cap - total)
            if flushed:
                chunks.append(flushed)
                total += len(flushed)
        if total >= cap or dec.unconsumed_tail:
            return b"".join(chunks)[:limit], True
        if multi_member and dec.unused_data[:2] == b"\x1f\x8b":
            remaining = dec.unused_data
            continue
        return b"".join(chunks)[:limit], False


def _decompress_single_bounded(raw: bytes, enc: str, limit: int) -> tuple[bytes, bool]:
    """Decompress one content-encoding stage up to ``limit`` bytes."""
    cap = limit + 1
    if enc in ("gzip", "x-gzip"):
        return _zlib_decompress_bounded(raw, 47, limit, multi_member=True)
    if enc == "deflate":
        try:
            return _zlib_decompress_bounded(raw, zlib.MAX_WBITS, limit)
        except zlib.error:
            return _zlib_decompress_bounded(raw, -zlib.MAX_WBITS, limit)
    if enc == "br":
        import brotli

        dec = brotli.Decompressor()
        chunks: list[bytes] = []
        total = 0
        chunk = dec.process(raw, output_buffer_limit=cap)
        if chunk:
            chunks.append(chunk)
            total += len(chunk)
        while total < cap and not dec.can_accept_more_data():
            chunk = dec.process(b"", output_buffer_limit=cap - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        out = b"".join(chunks)
        return out[:limit], len(out) > limit or not dec.is_finished()
    if enc == "zstd":
        import zstandard

        dctx = zstandard.ZstdDecompressor()
        with dctx.stream_reader(io.BytesIO(raw)) as reader:
            out = reader.read(cap)
        return out[:limit], len(out) > limit
    raise ValueError(f"unsupported content-encoding: {enc!r}")


def _decompress_bounded(raw: bytes, content_encoding: str, limit: int) -> tuple[bytes, bool]:
    """Decompress at most ``limit`` bytes of ``raw``, returning ``(data, truncated)``.

    Handles chained comma-separated encodings in reverse order (last applied decoded first)
    and multi-member gzip streams.
    """
    tokens = [
        tok.strip().lower()
        for tok in content_encoding.split(",")
        if tok.strip() and tok.strip().lower() != "identity"
    ]
    if not tokens:
        return raw[:limit], len(raw) > limit
    data = raw
    for enc in reversed(tokens):
        data, truncated = _decompress_single_bounded(data, enc, limit)
        if truncated:
            return data, True
    return data, False


def _read_body_for_log(msg: Any, content_type: str) -> Any:
    """Avoid unbounded decompression and never let corrupt encodings drop a flow."""
    headers = getattr(msg, "headers", None) or {}
    content_encoding = ""
    if hasattr(headers, "get"):
        content_encoding = str(headers.get("content-encoding", "")).strip()
    is_compressed = bool(content_encoding and content_encoding.lower() != "identity")
    if hasattr(msg, "raw_content"):
        raw = msg.raw_content
        if not raw:
            if getattr(msg, "stream", False):
                cl = headers.get("content-length") if hasattr(headers, "get") else None
                kind = "_truncated" if _is_textual(content_type) else "_binary"
                entry: dict[str, Any] = {kind: True, "streamed": True, "content_type": content_type}
                if cl is not None:
                    entry["content_length"] = cl
                return entry
            return None
        if not _is_textual(content_type):
            return {"_binary": True, "content_type": content_type, "size": len(raw)}
        if is_compressed:
            if len(raw) > _MAX_BODY_SIZE:
                return {
                    "_truncated": True,
                    "compressed": True,
                    "size": len(raw),
                    "content_type": content_type,
                }
            try:
                decoded, truncated = _decompress_bounded(raw, content_encoding, _MAX_BODY_SIZE)
            except Exception as exc:  # noqa: BLE001 — preserve flow metadata on corrupt encoding
                return {
                    "_decode_error": True,
                    "content_encoding": content_encoding,
                    "content_type": content_type,
                    "size": len(raw),
                    "error": type(exc).__name__,
                }
            if truncated:
                return {
                    "_truncated": True,
                    "compressed": True,
                    "size": len(decoded),
                    "content_type": content_type,
                    "preview": decoded[:2048].decode("utf-8", errors="replace"),
                }
            return _decode_body(decoded, content_type)
        return _decode_body(raw, content_type)
    try:
        content = msg.get_content()
    except ValueError as exc:
        return {
            "_decode_error": True,
            "content_encoding": content_encoding,
            "content_type": content_type,
            "error": type(exc).__name__,
        }
    return _decode_body(content, content_type)


def _extract_client_ip(flow: Any) -> str | None:
    client_conn = getattr(flow, "client_conn", None)
    peername = getattr(client_conn, "peername", None)
    if isinstance(peername, (tuple, list)) and peername:
        host = peername[0]
        if isinstance(host, str) and host:
            return host
    return None


def _build_http_entry_tail(flow: Any) -> tuple[str, int, str | None]:
    """Serialize one HTTP flow once (without ``seq``) and return ``(tail_json, ts_ms, client_ip)``.

    ``tail_json`` starts with ``"ts": ...`` and ends with ``}``, allowing callers to
    prepend ``{"seq": <n>, `` per sink without re-running ``json.dumps``.
    """
    response = flow.response
    request = flow.request
    req_ct = request.headers.get("content-type", "")
    resp_ct = response.headers.get("content-type", "")
    now = datetime.now(tz=UTC)
    ts_ms = int(now.timestamp() * 1000)
    client_ip = _extract_client_ip(flow)

    body: dict[str, Any] = {
        "ts": now.isoformat(),
        "ts_unix_ms": ts_ms,
        "layer": "http",
        "method": request.method,
        "url": request.pretty_url,
        "host": request.pretty_host,
        "status": response.status_code,
        "request_headers": dict(request.headers),
        "request_body": _read_body_for_log(request, req_ct),
        "response_headers": dict(response.headers),
        "response_body": _read_body_for_log(response, resp_ct),
    }
    if client_ip is not None:
        body["client_ip"] = client_ip
    serialized = json.dumps(body, ensure_ascii=False, default=str)
    # Strip leading '{' so each sink prepends its own monotonic "seq".
    return serialized[1:], ts_ms, client_ip


def _format_seq_line(seq: int, tail_json: str) -> str:
    return f'{{"seq": {seq}, {tail_json}\n'


def _stream_non_textual_headers(flow: Any) -> None:
    response = getattr(flow, "response", None)
    if response is None:
        return
    ct = response.headers.get("content-type", "")
    if ct and not _is_textual(ct):
        response.stream = True


def _print_http_flow(request: Any, response: Any) -> None:
    path = request.path.split("?", 1)[0]
    print(
        f"  http  {request.method:<6} [{response.status_code}]  {request.pretty_host}{path}",
        flush=True,
    )


class HttpJsonl:
    """Writes each completed HTTP flow to ``http.jsonl``."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._file = open_private_append(self._path)
        self._seq = count(1)

    def done(self) -> None:
        close_file_safely(self._file, str(self._path))

    def responseheaders(self, flow: Any) -> None:
        _stream_non_textual_headers(flow)

    def response(self, flow: Any) -> None:
        response = getattr(flow, "response", None)
        if response is None:
            return

        request = flow.request
        tail_json, _ts_ms, _client_ip = _build_http_entry_tail(flow)
        self._file.write(_format_seq_line(next(self._seq), tail_json))
        _print_http_flow(request, response)


@dataclass
class _SessionSink:
    path: Path
    file: TextIO
    client_ip: str | None
    seq: Any = field(default_factory=lambda: count(1))
    written: int = 0


@dataclass
class _RingEntry:
    ts_ms: int
    client_ip: str | None
    tail_json: str
    size_bytes: int


class SessionHttpRouter:
    """mitmproxy addon that buffers recent flows and records only during active sessions.

    Whenever no attached sink matches a flow (no session open, or excluded by a
    sink's ``client_ip`` filter), traffic passes through mitmproxy normally and
    the addon keeps only a bounded in-memory ring buffer (capped by age, entry
    count, and serialized byte size). When a Cast session opens and calls
    :meth:`attach`, matching buffered entries are flushed and removed from the ring
    so subsequent sessions never replay already-recorded flows.
    """

    def __init__(
        self,
        ring_seconds: float = 15.0,
        max_buffered: int = 300,
        max_bytes: int = DEFAULT_RING_MAX_BYTES,
    ) -> None:
        self._ring_ms = max(0, int(ring_seconds * 1000))
        self._max_buffered = max(0, max_buffered)
        self._max_bytes = max(0, max_bytes)
        self._ring: deque[_RingEntry] = deque()
        self._ring_bytes = 0
        self._sinks: dict[str, _SessionSink] = {}

    @property
    def ring_bytes(self) -> int:
        return self._ring_bytes

    def _prune(self, now_ms: int) -> None:
        cutoff = now_ms - self._ring_ms
        while self._ring and (
            self._ring[0].ts_ms < cutoff
            or len(self._ring) > self._max_buffered
            or self._ring_bytes > self._max_bytes
        ):
            dropped = self._ring.popleft()
            self._ring_bytes -= dropped.size_bytes

    def _write_tail(self, sink: _SessionSink, tail_json: str) -> None:
        sink.file.write(_format_seq_line(next(sink.seq), tail_json))
        sink.written += 1

    def attach(self, session_id: str, http_path: Path, client_ip: str | None = None) -> int:
        """Open ``http_path`` (mode ``0600``) for ``session_id`` and consume buffered matches."""
        if session_id in self._sinks:
            self.detach(session_id)
        path = Path(http_path)
        ensure_private_dir(path.parent)
        fh = open_private_append(path)
        sink = _SessionSink(path=path, file=fh, client_ip=client_ip)

        now_ms = int(datetime.now(tz=UTC).timestamp() * 1000)
        self._prune(now_ms)
        flushed = 0
        lines: list[str] = []
        kept: deque[_RingEntry] = deque()
        kept_bytes = 0
        try:
            for item in self._ring:
                if client_ip is None or item.client_ip == client_ip:
                    lines.append(_format_seq_line(next(sink.seq), item.tail_json))
                    flushed += 1
                else:
                    kept.append(item)
                    kept_bytes += item.size_bytes
            if lines:
                sink.file.write("".join(lines))
                sink.written += flushed
        except BaseException:
            close_file_safely(sink.file, str(sink.path))
            raise
        self._ring = kept
        self._ring_bytes = kept_bytes
        self._sinks[session_id] = sink
        return flushed

    def detach(self, session_id: str) -> int:
        """Close the sink for ``session_id`` and return total entries written."""
        sink = self._sinks.pop(session_id, None)
        if sink is None:
            return 0
        close_file_safely(sink.file, str(sink.path))
        return sink.written

    def responseheaders(self, flow: Any) -> None:
        _stream_non_textual_headers(flow)

    def response(self, flow: Any) -> None:
        response = getattr(flow, "response", None)
        if response is None:
            return

        client_ip = _extract_client_ip(flow)
        matching_sinks = [
            sink
            for sink in list(self._sinks.values())
            if sink.client_ip is None or sink.client_ip == client_ip
        ]
        can_buffer = self._max_buffered > 0 and self._ring_ms > 0 and self._max_bytes > 0
        if not matching_sinks and not can_buffer:
            return

        tail_json, ts_ms, client_ip = _build_http_entry_tail(flow)
        for sink in matching_sinks:
            self._write_tail(sink, tail_json)

        if not matching_sinks:
            size_bytes = len(tail_json) if tail_json.isascii() else len(tail_json.encode("utf-8"))
            if size_bytes <= self._max_bytes:
                self._ring.append(
                    _RingEntry(
                        ts_ms=ts_ms,
                        client_ip=client_ip,
                        tail_json=tail_json,
                        size_bytes=size_bytes,
                    )
                )
                self._ring_bytes += size_bytes
                self._prune(ts_ms)
            return

        _print_http_flow(flow.request, response)

    def done(self) -> None:
        for session_id in list(self._sinks):
            self.detach(session_id)

"""Shared stdlib-only filesystem hardening and host:port validation helpers."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any, TextIO

_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")

DEFAULT_MODEL = "SHIELD Android TV"

DEFAULT_WG_ADDRESS = "10.0.0.1/32"
DEFAULT_WG_CLIENT_IP = DEFAULT_WG_ADDRESS.split("/", 1)[0]
DEFAULT_WG_DNS = "10.0.0.53"

# What the Cast listeners bind to and the advertiser is told.
LISTEN_HOST = "0.0.0.0"

CONNECTION_NAMESPACE = "urn:x-cast:com.google.cast.tp.connection"
DEVICE_AUTH_NAMESPACE = "urn:x-cast:com.google.cast.tp.deviceauth"
DISCOVERY_NAMESPACE = "urn:x-cast:com.google.cast.receiver.discovery"
MULTIZONE_NAMESPACE = "urn:x-cast:com.google.cast.multizone"
RECEIVER_NAMESPACE = "urn:x-cast:com.google.cast.receiver"

# Lone surrogates too: the console cannot encode them.
_CONSOLE_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")


def sanitize_console(text: str) -> str:
    """Escape what captured text could do to the terminal it is printed on."""
    return _CONSOLE_CONTROL_RE.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)


def json_text(value: Any, *, indent: int | None = None) -> str:
    """Serialize captured data to JSON that UTF-8 can encode.

    Captured strings can hold lone surrogates; those texts come out ASCII-escaped.
    """
    text = json.dumps(value, ensure_ascii=False, default=str, indent=indent)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(value, default=str, indent=indent)
    return text


def validate_upstream(upstream: str, upstream_port: int) -> tuple[str, int]:
    """Validate upstream host and TCP port."""
    host = upstream.strip()
    if not host or _CONTROL_OR_SPACE_RE.search(host):
        raise ValueError(f"invalid upstream host: {upstream!r}")
    if (
        isinstance(upstream_port, bool)
        or not isinstance(upstream_port, int)
        or not (1 <= upstream_port <= 65535)
    ):
        raise ValueError(f"upstream_port must be 1..65535, got {upstream_port!r}")
    return host, upstream_port


def _parse_port(raw: str) -> int:
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"invalid port: {raw!r}")
    return int(raw)


def parse_host_port(
    spec: str,
    *,
    require_port: bool = False,
    default_port: int = 8009,
) -> tuple[str, int]:
    """Parse ``host`` or ``host:port`` (including ``[ipv6]:port``) into ``(host, port)``.

    With ``require_port=True``, rejects bare hosts, bracketed IPv6 without ``:port``,
    and unbracketed IPv6 addresses.
    """
    raw = spec.strip()
    if not raw or _CONTROL_OR_SPACE_RE.search(raw):
        raise ValueError(f"invalid host/endpoint: {spec!r}")
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise ValueError(f"unclosed bracket in host/endpoint: {spec!r}")
        host = raw[1:end]
        rest = raw[end + 1 :]
        if not rest:
            if require_port:
                raise ValueError(f"endpoint must include :port, got: {spec!r}")
            return validate_upstream(host, default_port)
        if not rest.startswith(":"):
            raise ValueError(f"invalid host/endpoint spec: {spec!r}")
        return validate_upstream(host, _parse_port(rest[1:]))
    colon_count = raw.count(":")
    if colon_count == 1:
        host, port_str = raw.split(":", 1)
        return validate_upstream(host, _parse_port(port_str))
    if colon_count > 1:
        if require_port:
            raise ValueError(f"IPv6 endpoint must be bracketed as [addr]:port, got: {spec!r}")
        return validate_upstream(raw, default_port)
    if require_port:
        raise ValueError(f"endpoint must be host:port, got: {spec!r}")
    return validate_upstream(raw, default_port)


def parse_upstream_spec(spec: str, default_port: int = 8009) -> tuple[str, int]:
    """Parse ``host`` or ``host:port`` (including ``[ipv6]:port``) into ``(host, port)``."""
    return parse_host_port(spec, require_port=False, default_port=default_port)


def normalize_device_id(device_id: str) -> str:
    """``device_id`` without dashes, as mDNS advertises it."""
    return device_id.replace("-", "")


def _open_dir(target: Path) -> int:
    """Open the directory ``target`` without following a symlink."""
    try:
        return os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OSError(f"refusing to use symlink directory: {target}") from exc
        if exc.errno == errno.ENOTDIR:
            raise NotADirectoryError(f"expected directory at {target}") from exc
        raise


def _harden_dir_fd(target: Path, *, check_owner: bool) -> None:
    """Verify ``target`` is a real directory (no symlink race) and ``fchmod(0o700)``."""
    fd = _open_dir(target)
    try:
        st = os.fstat(fd)
        if check_owner and st.st_uid != os.geteuid():
            raise PermissionError(f"directory {target} is not owned by uid {os.geteuid()}")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def ensure_private_dir(path: Path, *, chmod_existing: bool = False) -> None:
    """Create ``path`` with mode ``0700`` without loosening or altering shared parents.

    Refuses symlinks (``OSError``) and non-directories (``NotADirectoryError``).
    When ``chmod_existing=True`` and ``path`` already exists, requires
    ``st_uid == os.geteuid()`` (raising ``PermissionError`` otherwise) and sets
    its mode to ``0700``.
    """
    target = Path(path)
    if target.is_symlink():
        raise OSError(f"refusing to use symlink directory: {target}")
    if target.exists():
        if not target.is_dir():
            raise NotADirectoryError(f"expected directory at {target}")
        if chmod_existing:
            _harden_dir_fd(target, check_owner=True)
        else:
            # Verify via dirfd without changing mode of existing shared dirs.
            os.close(_open_dir(target))
        return
    target.mkdir(parents=True, mode=0o700, exist_ok=True)
    _harden_dir_fd(target, check_owner=False)


def open_private_append(path: Path) -> TextIO:
    """Open ``path`` for line-buffered UTF-8 append with mode ``0600`` (no symlinks)."""
    target = Path(path)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "a", buffering=1, encoding="utf-8")


def close_file_safely(fh: TextIO, label: str) -> None:
    """Flush and always close ``fh``, reporting any flush/close ``OSError`` to stderr."""
    try:
        fh.flush()
    except OSError as exc:
        print(f"warning: flush failed for {label}: {exc}", file=sys.stderr, flush=True)
    finally:
        try:
            fh.close()
        except OSError as exc:
            print(f"warning: close failed for {label}: {exc}", file=sys.stderr, flush=True)


@contextlib.contextmanager
def atomic_temp_file(path: Path, mode: int = 0o600) -> Iterator[Path]:
    """Yield a temp file next to ``path`` created with ``mode``, then ``fsync`` and replace."""
    target = Path(path)
    ensure_private_dir(target.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        yield tmp_path
        with tmp_path.open("rb") as fh:
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    finally:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_path.exists():
            with contextlib.suppress(OSError):
                tmp_path.unlink()


def atomic_write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write ``data`` to ``path`` with ``mode`` and ``fsync``."""
    with atomic_temp_file(path, mode) as tmp_path:
        with tmp_path.open("wb") as fh:
            fh.write(data)
            fh.flush()

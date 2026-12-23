"""Stdlib-only loopback client for ``vibecast-signer`` (``GET /identity`` + ``POST /sign``)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from common import DEVICE_AUTH_NAMESPACE

_MAX_AUTH_RESPONSE_BYTES = 1024 * 1024
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


def normalize_loopback_base_url(raw: str) -> tuple[str, int, str]:
    """Validate a loopback ``http://`` signer base URL.

    Returns ``(hostname, port, canonical_url)``.
    """
    trimmed = raw.strip()
    if not trimmed or _CONTROL_RE.search(trimmed):
        raise ValueError(f"invalid auth URL: {raw!r}")
    if "?" in trimmed or "#" in trimmed:
        raise ValueError("external auth URL must not contain a query or fragment")
    parsed = urlsplit(trimmed)
    if parsed.scheme != "http":
        raise ValueError("external auth URL must use http://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("external auth URL must not contain credentials")
    if parsed.path not in ("", "/"):
        raise ValueError("external auth URL must not contain a path")
    host = parsed.hostname
    if not host:
        raise ValueError("external auth URL missing host")
    is_loopback = host.lower() == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback:
        raise ValueError("external auth URL host must be loopback")
    port = parsed.port if parsed.port is not None else 80
    if not (1 <= port <= 65535):
        raise ValueError(f"invalid auth URL port: {port}")
    host_repr = f"[{host}]" if ":" in host else host
    canonical = f"http://{host_repr}:{port}"
    return host, port, canonical


def load_cert_chain_pem(ctx: ssl.SSLContext, cert_pem: bytes, key_pem: bytes) -> None:
    """Load an in-memory PEM certificate/key pair into ``ctx`` via mode-``0600`` temp files."""
    cert_path = key_path = None
    try:
        for data, kind in ((cert_pem, "cert"), (key_pem, "key")):
            fd, tmp_name = tempfile.mkstemp(prefix=f"vc_{kind}_", suffix=".pem")
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, data)
            finally:
                os.close(fd)
            if kind == "cert":
                cert_path = tmp_name
            else:
                key_path = tmp_name
        assert cert_path is not None and key_path is not None
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    finally:
        for path in (cert_path, key_path):
            if path:
                with contextlib.suppress(OSError):
                    os.unlink(path)


def build_tls_server_ctx(cert_pem: bytes, key_pem: bytes) -> ssl.SSLContext:
    """Build a TLS 1.2+ server context with session tickets disabled."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_TICKET
    ctx.num_tickets = 0
    load_cert_chain_pem(ctx, cert_pem, key_pem)
    return ctx


def _warn_if_permissive(path: Path, label: str) -> None:
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return
    if mode & 0o077:
        print(
            f"warning: {label} ({path}) has permissive mode {mode:03o}; recommend chmod 0600",
            file=sys.stderr,
            flush=True,
        )


def _read_bearer_token(token_file: Path | None) -> str | None:
    if token_file is None:
        return None
    raw = token_file.read_text(encoding="utf-8").strip()
    if not raw:
        raise ValueError(f"external auth token file is empty: {token_file}")
    if _CONTROL_RE.search(raw):
        raise ValueError(f"external auth token file contains control characters: {token_file}")
    return raw


def _extract_first_cert_der(cert_pem: bytes) -> bytes:
    match = _PEM_CERT_RE.search(cert_pem)
    if match is None:
        raise ValueError("external /identity response missing PEM certificate block")
    return ssl.PEM_cert_to_DER_cert(match.group(0).decode("ascii"))


def _resolve_loopback_ips(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise RuntimeError(f"external auth host {host!r} did not resolve")
    ips: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0])
        # Strip IPv6 zone ID if present (e.g. fe80::1%eth0).
        bare = ip_str.split("%", 1)[0]
        if not ipaddress.ip_address(bare).is_loopback:
            raise RuntimeError(
                f"external auth host {host!r} resolved to non-loopback address {ip_str!r}"
            )
        if bare not in ips:
            ips.append(bare)
    return ips


def _read_bounded_response(resp: http.client.HTTPResponse) -> bytes:
    data = resp.read(_MAX_AUTH_RESPONSE_BYTES + 1)
    if len(data) > _MAX_AUTH_RESPONSE_BYTES:
        raise RuntimeError("external auth response exceeded 1 MiB limit")
    return data


class ExternalAuthBundle:
    """TLS identity and Cast ``DEVICE_AUTH`` client backed by ``vibecast-signer``."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        canonical_url: str,
        tls_key: Path | None,
        token_file: Path | None,
        allow_cert_mismatch: bool,
        timeout: float,
        cert_pem: bytes,
        key_pem: bytes,
        cert_der: bytes,
    ) -> None:
        self._host = host
        self._port = port
        self.canonical_url = canonical_url
        self._host_header = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        self._tls_key = tls_key
        self._token_file = token_file
        self._allow_cert_mismatch = allow_cert_mismatch
        self._timeout = timeout
        self._lock = threading.Lock()
        self._cert_pem = cert_pem
        self._key_pem = key_pem
        self._cert_der = cert_der
        self._sha256_hex = hashlib.sha256(cert_der).hexdigest()
        self._md5_hex = hashlib.md5(cert_der).hexdigest()
        self._ssl_ctx: ssl.SSLContext | None = None

    @classmethod
    def connect(
        cls,
        url: str,
        *,
        tls_key: Path | None = None,
        token_file: Path | None = None,
        allow_cert_mismatch: bool = False,
        timeout: float = 5.0,
    ) -> ExternalAuthBundle:
        host, port, canonical_url = normalize_loopback_base_url(url)
        key_path = Path(tls_key) if tls_key is not None else None
        tok_path = Path(token_file) if token_file is not None else None
        if key_path is not None:
            _warn_if_permissive(key_path, "external auth TLS key")
        if tok_path is not None:
            _warn_if_permissive(tok_path, "external auth token file")
        # Validate token_file eagerly so missing/malformed files fail startup.
        _read_bearer_token(tok_path)

        bundle = cls(
            host=host,
            port=port,
            canonical_url=canonical_url,
            tls_key=key_path,
            token_file=tok_path,
            allow_cert_mismatch=allow_cert_mismatch,
            timeout=timeout,
            cert_pem=b"",
            key_pem=b"",
            cert_der=b"",
        )
        cert_pem, key_pem, cert_der, ssl_ctx = bundle._fetch_identity_with_retry()
        bundle._cert_pem = cert_pem
        bundle._key_pem = key_pem
        bundle._cert_der = cert_der
        bundle._sha256_hex = hashlib.sha256(cert_der).hexdigest()
        bundle._md5_hex = hashlib.md5(cert_der).hexdigest()
        bundle._ssl_ctx = ssl_ctx
        return bundle

    def _http_request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
    ) -> tuple[int, bytes]:
        token = _read_bearer_token(self._token_file)
        ip_addrs = _resolve_loopback_ips(self._host, self._port)
        headers: dict[str, str] = {"Host": self._host_header}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        # `localhost` may resolve to ::1 first while the signer listens only on 127.0.0.1.
        for i, ip_addr in enumerate(ip_addrs):
            conn = http.client.HTTPConnection(ip_addr, self._port, timeout=self._timeout)
            try:
                conn.connect()
                break
            except OSError:
                conn.close()
                if i == len(ip_addrs) - 1:
                    raise
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = _read_bounded_response(resp)
            return resp.status, raw
        finally:
            conn.close()

    def _fetch_identity(self) -> tuple[bytes, bytes, bytes, ssl.SSLContext]:
        status, raw = self._http_request("GET", "/identity")
        if status < 200 or status >= 300:
            raise RuntimeError(f"{self.canonical_url}/identity returned HTTP {status}")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"invalid JSON from {self.canonical_url}/identity: {exc}") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("tls_cert_pem"), str):
            raise RuntimeError(f"{self.canonical_url}/identity missing tls_cert_pem")
        cert_pem = payload["tls_cert_pem"].encode("utf-8")
        cert_der = _extract_first_cert_der(cert_pem)

        if self._tls_key is not None:
            key_pem = self._tls_key.read_bytes()
        else:
            if self._token_file is None:
                raise RuntimeError(
                    "receiving tls_key_pem over HTTP requires --auth-token-file"
                )
            raw_key = payload.get("tls_key_pem")
            if not isinstance(raw_key, str) or not raw_key.strip():
                raise RuntimeError(
                    "external auth requires --auth-tls-key or tls_key_pem from /identity"
                )
            key_pem = raw_key.encode("utf-8")

        ssl_ctx = build_tls_server_ctx(cert_pem, key_pem)
        return cert_pem, key_pem, cert_der, ssl_ctx

    def _fetch_identity_with_retry(self) -> tuple[bytes, bytes, bytes, ssl.SSLContext]:
        try:
            return self._fetch_identity()
        except ssl.SSLError:
            if self._tls_key is None:
                raise
            # Retry once to ride out a transient key/cert mismatch during signer rotation.
            time.sleep(0.05)
            return self._fetch_identity()

    def server_ssl_ctx(self) -> ssl.SSLContext:
        """Return the active TLS server context (replaced atomically on cert rotation)."""
        with self._lock:
            if self._ssl_ctx is None:
                raise RuntimeError("external auth TLS context is not initialized")
            return self._ssl_ctx

    def peer_cert_pem(self) -> bytes:
        with self._lock:
            return self._cert_pem

    def peer_key_pem(self) -> bytes:
        with self._lock:
            return self._key_pem

    def cert_digest_md5(self) -> str:
        with self._lock:
            return self._md5_hex

    def cert_sha256(self) -> str:
        with self._lock:
            return self._sha256_hex

    def refresh(self) -> bool:
        """Re-fetch ``/identity`` and swap in a fresh TLS context if changed."""
        cert_pem, key_pem, cert_der, next_ctx = self._fetch_identity_with_retry()
        with self._lock:
            if cert_der == self._cert_der and key_pem == self._key_pem:
                return False
            self._ssl_ctx = next_ctx
            self._cert_pem = cert_pem
            self._key_pem = key_pem
            self._cert_der = cert_der
            self._sha256_hex = hashlib.sha256(cert_der).hexdigest()
            self._md5_hex = hashlib.md5(cert_der).hexdigest()
            return True

    def sign_challenge(self, challenge_payload: bytes) -> bytes:
        """Forward a Cast ``AuthChallenge`` payload to ``POST /sign``."""
        with self._lock:
            expected_sha = None if self._allow_cert_mismatch else self._sha256_hex
        req_body: dict[str, str] = {
            "challenge_b64": base64.b64encode(challenge_payload).decode("ascii"),
        }
        if expected_sha is not None:
            req_body["expected_tls_cert_sha256"] = expected_sha
        status, raw = self._http_request("POST", "/sign", json.dumps(req_body).encode("utf-8"))
        if status == 409:
            try:
                self.refresh()
            except Exception as exc:
                raise RuntimeError(
                    "external signer reported certificate rotation (409); "
                    f"identity refresh failed: {exc}"
                ) from exc
            raise RuntimeError(
                "external signer reported certificate rotation (409); retry after identity refresh"
            )
        if status < 200 or status >= 300:
            raise RuntimeError(f"{self.canonical_url}/sign returned HTTP {status}")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"invalid JSON from {self.canonical_url}/sign: {exc}") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("response_b64"), str):
            raise RuntimeError(f"{self.canonical_url}/sign missing response_b64")
        encoded = payload["response_b64"].strip()
        if not encoded:
            raise RuntimeError(f"{self.canonical_url}/sign returned empty response_b64")
        try:
            return base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise RuntimeError(f"invalid response_b64 from {self.canonical_url}/sign: {exc}") from exc

    async def device_auth_reply_async(self, challenge: Any, vc: Any) -> Any:
        """Async CastV2 ``DEVICE_AUTH`` reply via ``POST /sign`` (off the event loop)."""
        payload = bytes(challenge.payload_binary or b"")
        reply_bytes = await asyncio.to_thread(self.sign_challenge, payload)
        return vc.CastMessage(
            protocol_version=challenge.protocol_version,
            source_id=challenge.destination_id,
            destination_id=challenge.source_id,
            namespace=DEVICE_AUTH_NAMESPACE,
            payload_type=vc.PayloadType.BINARY,
            payload_utf8=None,
            payload_binary=reply_bytes,
        )

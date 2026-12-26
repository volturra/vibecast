"""Device auth: a certificate manifest, or ``vibecast-signer`` on the loopback interface."""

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
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple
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
    paths: list[str] = []
    try:
        for data, kind in ((cert_pem, "cert"), (key_pem, "key")):
            fd, tmp_name = tempfile.mkstemp(prefix=f"vc_{kind}_", suffix=".pem")
            paths.append(tmp_name)
            with os.fdopen(fd, "wb") as fh:
                os.fchmod(fd, 0o600)
                fh.write(data)
        ctx.load_cert_chain(certfile=paths[0], keyfile=paths[1])
    finally:
        for path in paths:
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


def check_auth_options(
    certs: Path | None,
    auth_url: str | None,
    auth_tls_key: Path | None,
    auth_token_file: Path | None,
) -> None:
    """Raise ``ValueError`` if both ``certs`` and ``auth_url`` are given, or an option of
    the signer without ``auth_url``."""
    if auth_url is not None and certs is not None:
        raise ValueError("cannot specify both --certs and --auth-url")
    if auth_url is None and (auth_tls_key is not None or auth_token_file is not None):
        raise ValueError("--auth-tls-key and --auth-token-file require --auth-url")


def warn_if_permissive(path: Path, label: str) -> None:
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


class _TwoSlotAuthBundle:
    """Atomically swaps a ``(current, previous)`` identity pair so in-flight connections
    opened just before a certificate rotation still get their matching signature."""

    def __init__(self, initial: Any) -> None:
        self._lock = threading.Lock()
        self._identities: tuple[Any, Any] = (initial, initial)

    def _swap_if_changed(self, candidate: Any, *, key: Callable[[Any], Any]) -> None:
        with self._lock:
            current = self._identities[0]
            if key(candidate) != key(current):
                self._identities = (candidate, current)

    def _select_for_ctx(
        self, ssl_ctx: ssl.SSLContext | None, *, ctx_of: Callable[[Any], ssl.SSLContext]
    ) -> Any:
        current, previous = self._identities
        return previous if ctx_of(previous) is ssl_ctx else current


class ManifestAuthBundle(_TwoSlotAuthBundle):
    """Device auth from a ``certs.json`` manifest that keeps up with certificate expiry.

    ``load`` reads the manifest and returns the certificate bundle to use now.
    """

    # The loader stops choosing a certificate an hour before it expires.
    _RELOAD_SECONDS = 600.0

    def __init__(self, load: Callable[[], Any]) -> None:
        self._load = load
        super().__init__(self._activate(load()))
        self._loaded_at = time.time()

    @staticmethod
    def _activate(bundle: Any) -> tuple[ssl.SSLContext, Any]:
        return build_tls_server_ctx(bundle.peer_cert_pem(), bundle.peer_key_pem()), bundle

    def server_ssl_ctx(self) -> ssl.SSLContext:
        """Return the TLS context for a new connection. May read the manifest."""
        with self._lock:
            now = time.time()
            due = abs(now - self._loaded_at) >= self._RELOAD_SECONDS
            if due:
                self._loaded_at = now
        if due:
            try:
                bundle = self._load()
                if bundle.peer_cert_pem() != self._identities[0][1].peer_cert_pem():
                    self._swap_if_changed(
                        self._activate(bundle), key=lambda entry: entry[1].peer_cert_pem()
                    )
            except Exception as exc:  # noqa: BLE001 — keep serving the certificate in use
                print(
                    f"warning: could not reload the certificate manifest: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
        return self._identities[0][0]

    def cert_digest_md5(self) -> str:
        return self._identities[0][1].cert_digest_md5()

    async def device_auth_reply(
        self, challenge: Any, ssl_ctx: ssl.SSLContext | None, _vc: Any
    ) -> Any:
        """Answer ``challenge`` with the signature for the certificate of ``ssl_ctx``."""
        _, bundle = self._select_for_ctx(ssl_ctx, ctx_of=lambda entry: entry[0])
        return bundle.device_auth_reply(challenge)


class _SignerIdentity(NamedTuple):
    """The certificate from ``GET /identity``, its private key (from ``--auth-tls-key``, or
    else from the same reply) and the TLS context made of them."""

    ssl_ctx: ssl.SSLContext
    cert_der: bytes
    key_pem: bytes

    @property
    def cert_sha256(self) -> str:
        return hashlib.sha256(self.cert_der).hexdigest()


class ExternalAuthBundle(_TwoSlotAuthBundle):
    """TLS identity and Cast ``DEVICE_AUTH`` client backed by ``vibecast-signer``."""

    # As often as vibecast itself asks its signer.
    _CHECK_SECONDS = 60.0

    def __init__(
        self,
        *,
        host: str,
        port: int,
        canonical_url: str,
        tls_key: Path | None,
        token_file: Path | None,
        timeout: float,
    ) -> None:
        self._host = host
        self._port = port
        self.canonical_url = canonical_url
        self._host_header = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        self._tls_key = tls_key
        self._token_file = token_file
        self._timeout = timeout
        self._refresh_lock = threading.Lock()
        super().__init__(self._fetch_identity_with_retry())
        self._checked_at = time.time()

    @classmethod
    def connect(
        cls,
        url: str,
        *,
        tls_key: Path | None = None,
        token_file: Path | None = None,
        timeout: float = 5.0,
    ) -> ExternalAuthBundle:
        host, port, canonical_url = normalize_loopback_base_url(url)
        key_path = Path(tls_key) if tls_key is not None else None
        tok_path = Path(token_file) if token_file is not None else None
        if key_path is not None:
            warn_if_permissive(key_path, "external auth TLS key")
        if tok_path is not None:
            warn_if_permissive(tok_path, "external auth token file")
        return cls(
            host=host,
            port=port,
            canonical_url=canonical_url,
            tls_key=key_path,
            token_file=tok_path,
            timeout=timeout,
        )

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

    def _fetch_identity(self) -> _SignerIdentity:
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

        return _SignerIdentity(build_tls_server_ctx(cert_pem, key_pem), cert_der, key_pem)

    def _fetch_identity_with_retry(self) -> _SignerIdentity:
        try:
            return self._fetch_identity()
        except ssl.SSLError:
            if self._tls_key is None:
                raise
            # Retry once to ride out a transient key/cert mismatch during signer rotation.
            time.sleep(0.05)
            return self._fetch_identity()

    def server_ssl_ctx(self) -> ssl.SSLContext:
        """Return the TLS context for a new connection. May ask the signer for its
        certificate, which changes over time."""
        with self._lock:
            now = time.time()
            due = abs(now - self._checked_at) >= self._CHECK_SECONDS
            if due:
                self._checked_at = now
        if due:
            try:
                self.refresh()
            except Exception as exc:  # noqa: BLE001 — keep serving the certificate in use
                print(
                    f"warning: could not refresh the signer identity: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
        return self._identities[0].ssl_ctx

    def cert_digest_md5(self) -> str:
        return hashlib.md5(self._identities[0].cert_der).hexdigest()

    def refresh(self) -> None:
        """Re-fetch ``/identity`` and swap in a fresh TLS context if changed."""
        # Serialize refreshes so a slow fetch cannot revert a newer rotation.
        with self._refresh_lock:
            identity = self._fetch_identity_with_retry()
            self._swap_if_changed(
                identity, key=lambda entry: (entry.cert_der, entry.key_pem)
            )

    def sign_challenge(self, challenge_payload: bytes, ssl_ctx: ssl.SSLContext | None) -> bytes:
        """Have ``POST /sign`` answer a Cast ``AuthChallenge`` payload for the certificate
        of ``ssl_ctx``. The signer refuses if that is not its certificate any more."""
        identity = self._select_for_ctx(ssl_ctx, ctx_of=lambda entry: entry.ssl_ctx)
        req_body: dict[str, str] = {
            "challenge_b64": base64.b64encode(challenge_payload).decode("ascii"),
            "expected_tls_cert_sha256": identity.cert_sha256,
        }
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

    async def device_auth_reply(
        self, challenge: Any, ssl_ctx: ssl.SSLContext | None, vc: Any
    ) -> Any:
        """CastV2 ``DEVICE_AUTH`` reply via ``POST /sign`` (off the event loop)."""
        payload = bytes(challenge.payload_binary or b"")
        reply_bytes = await asyncio.to_thread(self.sign_challenge, payload, ssl_ctx)
        return vc.CastMessage(
            protocol_version=challenge.protocol_version,
            source_id=challenge.destination_id,
            destination_id=challenge.source_id,
            namespace=DEVICE_AUTH_NAMESPACE,
            payload_type=vc.PayloadType.BINARY,
            payload_utf8=None,
            payload_binary=reply_bytes,
        )

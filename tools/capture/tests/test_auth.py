from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import hashlib
import http.client
import io
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import auth  # noqa: E402
import capture as cap  # noqa: E402
import daemon as dm  # noqa: E402


def _make_key_and_cert(cn: str) -> tuple[bytes, bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    return key_pem, cert_pem, cert_der


class _MockSignerServer:
    def __init__(self, cert_pem: bytes, key_pem: bytes | None, token: str) -> None:
        self.cert_pem = cert_pem
        self.key_pem = key_pem
        self.token = token
        self.rotate_next_sign = False
        self.next_cert_pem: bytes | None = None
        self.seen_sign_payloads: list[dict[str, object]] = []
        self.seen_auth_headers: list[str | None] = []
        self._lock = threading.Lock()
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _check_auth(self) -> bool:
                hdr = self.headers.get("Authorization")
                owner.seen_auth_headers.append(hdr)
                if hdr != f"Bearer {owner.token}":
                    self.send_response(401)
                    self.end_headers()
                    return False
                return True

            def _send_json(self, code: int, obj: dict[str, object]) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/identity":
                    self.send_response(404)
                    self.end_headers()
                    return
                if not self._check_auth():
                    return
                with owner._lock:
                    resp: dict[str, object] = {"tls_cert_pem": owner.cert_pem.decode("utf-8")}
                    if owner.key_pem is not None:
                        resp["tls_key_pem"] = owner.key_pem.decode("utf-8")
                self._send_json(200, resp)

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/sign":
                    self.send_response(404)
                    self.end_headers()
                    return
                if not self._check_auth():
                    return
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                with owner._lock:
                    owner.seen_sign_payloads.append(req)
                    if owner.rotate_next_sign:
                        owner.rotate_next_sign = False
                        if owner.next_cert_pem is not None:
                            owner.cert_pem = owner.next_cert_pem
                        self._send_json(409, {"error": "cert rotated"})
                        return
                challenge = base64.b64decode(req["challenge_b64"])
                sig_reply = b"signed:" + challenge
                self._send_json(200, {"response_b64": base64.b64encode(sig_reply).decode("ascii")})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)


class TestManifestAuth(unittest.TestCase):
    def test_certificate_follows_the_manifest(self) -> None:
        def _bundle(cn: str) -> mock.Mock:
            key, cert, _der = _make_key_and_cert(cn)
            bundle = mock.Mock()
            bundle.peer_cert_pem.return_value = cert
            bundle.peer_key_pem.return_value = key
            bundle.device_auth_reply.return_value = cn
            return bundle

        old, new = _bundle("old"), _bundle("new")
        load = mock.Mock(return_value=old)
        with mock.patch.object(auth.time, "time", return_value=0.0) as now:
            manifest = auth.ManifestAuthBundle(load)
            old_ctx = manifest.server_ssl_ctx()

            load.side_effect = OSError("unreadable")
            now.return_value = 700.0
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertIs(manifest.server_ssl_ctx(), old_ctx)

            load.side_effect = None
            load.return_value = new
            now.return_value = 701.0
            self.assertIs(manifest.server_ssl_ctx(), old_ctx)
            now.return_value = 1400.0
            new_ctx = manifest.server_ssl_ctx()
            self.assertIsNot(new_ctx, old_ctx)

            def reply(ctx: ssl.SSLContext) -> object:
                return asyncio.run(manifest.device_auth_reply(None, ctx, None))

            # A connection made with the old certificate needs the old signature.
            self.assertEqual(reply(old_ctx), "old")
            self.assertEqual(reply(new_ctx), "new")


class TestAuthOptions(unittest.TestCase):
    def test_a_wrong_combination_of_options_is_a_clean_error(self) -> None:
        for argv in (
            ["--auth-token-file", "t", "--certs", "c"],
            ["--auth-url", "http://127.0.0.1:1", "--certs", "c"],
            ["--auth-url", "http://10.0.30.2:1"],
        ):
            args = cap._build_cli_parser().parse_args(["daemon", *argv])
            with self.assertRaisesRegex(SystemExit, "^error: "):
                cap._load_auth_bundle_or_exit(args, mock.Mock(), allow_default_certs=True)

    def test_a_manifest_that_others_can_read_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            certs = Path(tmp) / "certs.json"
            certs.write_text("{}")
            args = cap._build_cli_parser().parse_args(["daemon", "--certs", str(certs)])
            for mode, warned in ((0o644, True), (0o600, False)):
                certs.chmod(mode)
                err = io.StringIO()
                with (
                    contextlib.redirect_stderr(err),
                    mock.patch.object(cap, "ManifestAuthBundle"),
                ):
                    cap._load_auth_bundle(args, mock.Mock(), allow_default_certs=True)
                self.assertEqual("permissive" in err.getvalue(), warned)

    def test_no_private_key_stays_behind_after_a_failed_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(tempfile, "tempdir", tmp):
            with mock.patch.object(auth.os, "fchmod", side_effect=[None, OSError(28, "full")]):
                with self.assertRaises(OSError):
                    auth.load_cert_chain_pem(mock.Mock(), b"cert", b"key")
            self.assertEqual(os.listdir(tmp), [])


class TestExternalAuth(unittest.TestCase):
    def test_normalize_loopback_base_url(self) -> None:
        self.assertEqual(
            auth.normalize_loopback_base_url("http://127.0.0.1:8011/"),
            ("127.0.0.1", 8011, "http://127.0.0.1:8011"),
        )
        self.assertEqual(
            auth.normalize_loopback_base_url("  http://localhost:9000  "),
            ("localhost", 9000, "http://localhost:9000"),
        )
        self.assertEqual(
            auth.normalize_loopback_base_url("http://[::1]:8011"),
            ("::1", 8011, "http://[::1]:8011"),
        )
        for bad in (
            "",
            "https://127.0.0.1:8011",
            "http://10.0.30.21:8011",
            "http://127.0.0.1:8011/?q=1",
            "http://127.0.0.1:8011/#frag",
            "http://127.0.0.1:8011?",
            "http://user:pass@127.0.0.1:8011",
            "http://127.0.0.1:8011/subpath",
        ):
            with self.assertRaises(ValueError, msg=bad):
                auth.normalize_loopback_base_url(bad)

    def test_connect_sign_rotation_and_key_modes(self) -> None:
        key_pem, cert1_pem, cert1_der = _make_key_and_cert("cast-donor-1")
        # Pair cert2 with same key_pem to mirror real Cast donor rotation.
        now = datetime.datetime.now(datetime.UTC)
        priv_key = serialization.load_pem_private_key(key_pem, password=None)
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cast-donor-rotated")])
        cert2 = (
            x509.CertificateBuilder()
            .subject_name(subj)
            .issuer_name(subj)
            .public_key(priv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(priv_key, hashes.SHA256())
        )
        cert2_pem = cert2.public_bytes(serialization.Encoding.PEM)
        cert2_der = cert2.public_bytes(serialization.Encoding.DER)

        sha1 = hashlib.sha256(cert1_der).hexdigest()
        md5_1 = hashlib.md5(cert1_der).hexdigest()
        sha2 = hashlib.sha256(cert2_der).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_file = tmp_dir / "device.key.pem"
            tok_file = tmp_dir / "signer.token"
            key_file.write_bytes(key_pem)
            tok_file.write_text("secret-token-value\n", encoding="utf-8")
            os.chmod(key_file, 0o600)
            os.chmod(tok_file, 0o600)

            signer = _MockSignerServer(cert1_pem, key_pem=None, token="secret-token-value")
            signer.start()
            try:
                bundle = auth.ExternalAuthBundle.connect(
                    signer.url, tls_key=key_file, token_file=tok_file
                )
                self.assertEqual(bundle.cert_digest_md5(), md5_1)
                ctx1 = bundle.server_ssl_ctx()
                self.assertIsInstance(ctx1, ssl.SSLContext)

                # Async DEVICE_AUTH reply swaps source/destination and verifies expected SHA-256.
                fake_vc = SimpleNamespace(
                    PayloadType=SimpleNamespace(BINARY="BINARY"),
                    CastMessage=lambda **kw: SimpleNamespace(**kw),
                )
                challenge = SimpleNamespace(
                    protocol_version=0,
                    source_id="sender-0",
                    destination_id="receiver-0",
                    payload_binary=b"nonce-123",
                )
                reply = asyncio.run(bundle.device_auth_reply(challenge, ctx1, fake_vc))
                self.assertEqual(reply.source_id, "receiver-0")
                self.assertEqual(reply.destination_id, "sender-0")
                self.assertEqual(reply.namespace, "urn:x-cast:com.google.cast.tp.deviceauth")
                self.assertEqual(reply.payload_binary, b"signed:nonce-123")
                self.assertEqual(signer.seen_auth_headers[-1], "Bearer secret-token-value")
                self.assertEqual(signer.seen_sign_payloads[-1]["expected_tls_cert_sha256"], sha1)

                # 409 triggers refresh() and swaps in a fresh SSLContext; next sign uses sha2.
                signer.next_cert_pem = cert2_pem
                signer.rotate_next_sign = True
                with self.assertRaises(RuntimeError) as ctx_409:
                    bundle.sign_challenge(b"nonce-456", ctx1)
                self.assertIn("409", str(ctx_409.exception))
                self.assertEqual(bundle.cert_digest_md5(), hashlib.md5(cert2_der).hexdigest())
                ctx2 = bundle.server_ssl_ctx()
                self.assertIsNot(ctx2, ctx1)

                reply2 = bundle.sign_challenge(b"nonce-789", ctx2)
                self.assertEqual(reply2, b"signed:nonce-789")
                self.assertEqual(signer.seen_sign_payloads[-1]["expected_tls_cert_sha256"], sha2)
            finally:
                signer.stop()

            # Receiving tls_key_pem over HTTP without token_file must be refused; with token_file succeeds.
            signer_with_key = _MockSignerServer(cert1_pem, key_pem=key_pem, token="tok2")
            signer_with_key.start()
            try:
                tok2 = tmp_dir / "tok2"
                tok2.write_text("tok2", encoding="utf-8")
                os.chmod(tok2, 0o600)
                with self.assertRaises(RuntimeError):
                    auth.ExternalAuthBundle.connect(signer_with_key.url)
                b2 = auth.ExternalAuthBundle.connect(signer_with_key.url, token_file=tok2)
                self.assertEqual(b2.cert_digest_md5(), md5_1)
            finally:
                signer_with_key.stop()

    def test_localhost_falls_back_to_ipv4_when_ipv6_loopback_refuses(self) -> None:
        key_pem, cert_pem, _der = _make_key_and_cert("cast-donor-1")
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "device.key.pem"
            key_file.write_bytes(key_pem)
            tok_file = Path(tmp) / "signer.token"
            tok_file.write_text("tok\n", encoding="utf-8")
            os.chmod(key_file, 0o600)
            os.chmod(tok_file, 0o600)
            signer = _MockSignerServer(cert_pem, key_pem=None, token="tok")
            signer.start()
            try:
                port = signer.port
                real_getaddrinfo = socket.getaddrinfo

                def ipv6_first(host, *args, **kwargs):  # type: ignore[no-untyped-def]
                    if host == "localhost":
                        v6 = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0))
                        return [v6, *real_getaddrinfo("127.0.0.1", *args, **kwargs)]
                    return real_getaddrinfo(host, *args, **kwargs)

                real_connect = http.client.HTTPConnection.connect

                def refuse_v6(conn):  # type: ignore[no-untyped-def]
                    if conn.host == "::1":
                        raise ConnectionRefusedError(111, "refused")
                    return real_connect(conn)

                with (
                    mock.patch.object(socket, "getaddrinfo", side_effect=ipv6_first),
                    mock.patch.object(http.client.HTTPConnection, "connect", refuse_v6),
                ):
                    bundle = auth.ExternalAuthBundle.connect(
                        f"http://localhost:{port}", tls_key=key_file, token_file=tok_file
                    )
                self.assertIsInstance(bundle.server_ssl_ctx(), ssl.SSLContext)
            finally:
                signer.stop()

    def test_systemd_unit_with_auth_url_and_validation(self) -> None:
        fake_pw = SimpleNamespace(pw_dir="/var/lib/cast-bridge")
        args = cap._build_cli_parser().parse_args(
            [
                "systemd-unit",
                "--user",
                "vibecast",
                "--auth-url",
                "http://127.0.0.1:8011/",
                "--auth-tls-key",
                "/var/lib/cast-bridge/device.key.pem",
                "--auth-token-file",
                "/var/lib/cast-bridge/signer.token",
            ]
        )
        buf = io.StringIO()
        with (
            mock.patch.object(cap.pwd, "getpwnam", return_value=fake_pw),
            mock.patch.object(cap.shutil, "which", return_value="/usr/bin/uv"),
            redirect_stdout(buf),
        ):
            cap._handle_subcommand(args)
        unit = buf.getvalue()
        self.assertIn("User=vibecast", unit)
        self.assertIn("--auth-url http://127.0.0.1:8011", unit)
        self.assertIn("--auth-tls-key /var/lib/cast-bridge/device.key.pem", unit)
        self.assertIn("--auth-token-file /var/lib/cast-bridge/signer.token", unit)
        self.assertNotIn("--certs", unit)

        with self.assertRaises(ValueError):
            dm.render_systemd_unit(
                capture_dir=Path("/opt/capture"),
                state_dir=Path("/var/lib/cast-bridge/capture"),
                auth_url="http://10.0.30.21:8011",
            )
        with self.assertRaises(ValueError):
            dm.render_systemd_unit(
                capture_dir=Path("/opt/capture"),
                state_dir=Path("/var/lib/cast-bridge/capture"),
                certs_path=Path("/var/lib/cast-bridge/certs.json"),
                auth_url="http://127.0.0.1:8011",
            )

    def test_new_connections_get_a_rotated_certificate(self) -> None:
        old, new = object(), object()
        with (
            mock.patch.object(auth.time, "time", return_value=1000.0) as now,
            mock.patch.object(auth.ExternalAuthBundle, "_fetch_identity") as fetch,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            fetch.return_value = auth._SignerIdentity(old, b"1", b"k")
            bundle = auth.ExternalAuthBundle.connect("http://127.0.0.1:1")
            fetch.return_value = auth._SignerIdentity(new, b"2", b"k")
            self.assertIs(bundle.server_ssl_ctx(), old)
            now.return_value += 60
            self.assertIs(bundle.server_ssl_ctx(), new)
            # A signer that is down leaves the certificate in use.
            now.return_value += 60
            fetch.side_effect = OSError("refused")
            self.assertIs(bundle.server_ssl_ctx(), new)
            # Each connection gets the signature for the certificate it was opened with.
            for ctx, cert in ((old, b"1"), (new, b"2")):
                with mock.patch.object(bundle, "_http_request") as request:
                    request.return_value = (200, b'{"response_b64": "eA=="}')
                    bundle.sign_challenge(b"c", ctx)
                self.assertEqual(
                    json.loads(request.call_args.args[2])["expected_tls_cert_sha256"],
                    hashlib.sha256(cert).hexdigest(),
                )

    def test_rotation_prevents_tls_session_resumption(self) -> None:
        key_pem, cert1_pem, cert1_der = _make_key_and_cert("cast-donor-1")
        now = datetime.datetime.now(datetime.UTC)
        priv_key = serialization.load_pem_private_key(key_pem, password=None)
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cast-donor-2")])
        cert2 = (
            x509.CertificateBuilder()
            .subject_name(subj)
            .issuer_name(subj)
            .public_key(priv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(priv_key, hashes.SHA256())
        )
        cert2_pem = cert2.public_bytes(serialization.Encoding.PEM)
        cert2_der = cert2.public_bytes(serialization.Encoding.DER)

        for max_ver in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(max_version=max_ver.name), tempfile.TemporaryDirectory() as tmp:
                key_file = Path(tmp) / "device.key.pem"
                tok_file = Path(tmp) / "signer.token"
                key_file.write_bytes(key_pem)
                tok_file.write_text("tok\n", encoding="utf-8")
                os.chmod(key_file, 0o600)
                os.chmod(tok_file, 0o600)

                signer = _MockSignerServer(cert1_pem, key_pem=None, token="tok")
                signer.start()
                try:
                    bundle = auth.ExternalAuthBundle.connect(
                        signer.url, tls_key=key_file, token_file=tok_file
                    )

                    async def _run_case() -> tuple[bytes, bytes, bool]:
                        def _ctx_for_version() -> ssl.SSLContext:
                            ctx = bundle.server_ssl_ctx()
                            ctx.maximum_version = max_ver
                            return ctx

                        async def _handler(
                            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
                        ) -> None:
                            try:
                                await writer.start_tls(_ctx_for_version(), ssl_handshake_timeout=5.0)
                                await reader.read(1)
                                writer.write(b"y")
                                await writer.drain()
                            except OSError:
                                pass
                            finally:
                                writer.close()

                        srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
                        port = int(srv.sockets[0].getsockname()[1])
                        cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        cctx.check_hostname = False
                        cctx.verify_mode = ssl.CERT_NONE
                        cctx.maximum_version = max_ver

                        def _connect(sess: ssl.SSLSession | None = None) -> tuple[bytes, ssl.SSLSession | None, bool]:
                            with socket.create_connection(("127.0.0.1", port)) as sock:
                                with cctx.wrap_socket(
                                    sock, server_hostname=None, session=sess
                                ) as ssock:
                                    ssock.sendall(b"x")
                                    ssock.recv(1)
                                    peer_der = ssock.getpeercert(binary_form=True)
                                    assert peer_der is not None
                                    return peer_der, ssock.session, bool(ssock.session_reused)

                        try:
                            peer1, sess, _ = await asyncio.to_thread(_connect, None)
                            signer.next_cert_pem = cert2_pem
                            signer.rotate_next_sign = True
                            with self.assertRaises(RuntimeError):
                                bundle.sign_challenge(b"rotate", None)
                            peer2, _, reused = await asyncio.to_thread(_connect, sess)
                            return peer1, peer2, reused
                        finally:
                            srv.close()
                            await srv.wait_closed()

                    peer1, peer2, reused = asyncio.run(_run_case())
                    self.assertEqual(peer1, cert1_der)
                    self.assertEqual(peer2, cert2_der)
                    self.assertFalse(reused)
                finally:
                    signer.stop()


class TestExternalAuthRefreshSerialization(unittest.TestCase):
    def test_concurrent_refresh_is_serialized(self) -> None:
        key_pem, cert1_pem, cert1_der = _make_key_and_cert("c1")
        _, cert2_pem, cert2_der = _make_key_and_cert("c2")
        ctx1 = mock.MagicMock()
        id1 = auth._SignerIdentity(ssl_ctx=ctx1, cert_der=cert1_der, key_pem=key_pem)
        id2 = auth._SignerIdentity(ssl_ctx=ctx1, cert_der=cert2_der, key_pem=key_pem)
        bundle = object.__new__(auth.ExternalAuthBundle)
        bundle._lock = threading.Lock()
        bundle._refresh_lock = threading.Lock()
        bundle._identities = (id1, id1)
        bundle._checked_at = 0.0

        entered = threading.Event()
        release = threading.Event()
        second_started = threading.Event()
        active = 0
        max_active = 0
        calls = 0
        count_lock = threading.Lock()

        def fake_fetch() -> auth._SignerIdentity:
            nonlocal active, max_active, calls
            with count_lock:
                calls += 1
                my_call = calls
                active += 1
                max_active = max(max_active, active)
            if my_call == 1:
                entered.set()
                release.wait(timeout=5)
            else:
                second_started.set()
            with count_lock:
                active -= 1
            return id2

        bundle._fetch_identity_with_retry = fake_fetch  # type: ignore[method-assign]
        t1 = threading.Thread(target=bundle.refresh)
        t2 = threading.Thread(target=bundle.refresh)
        t1.start()
        self.assertTrue(entered.wait(timeout=5))
        t2.start()
        self.assertFalse(second_started.wait(timeout=0.05))
        release.set()
        t1.join(timeout=5)
        t2.join(timeout=5)
        self.assertTrue(second_started.is_set())
        self.assertEqual(max_active, 1)
        self.assertIs(bundle._identities[0], id2)


if __name__ == "__main__":
    unittest.main()

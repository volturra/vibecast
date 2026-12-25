from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import daemon as dm  # noqa: E402
from common import parse_host_port, parse_upstream_spec  # noqa: E402
from mitm_addon import SessionHttpRouter, build_master, close_file_safely  # noqa: E402


def _fake_flow(
    url: str = "https://api.audible.com/1.0/content/B001/licenserequest",
    method: str = "POST",
    status: int = 200,
    peer_ip: str = "10.0.0.1",
    resp_body: bytes = b'{"result":"ok"}',
) -> SimpleNamespace:
    host = url.split("/", 3)[2]
    path = "/" + url.split("/", 3)[3]
    return SimpleNamespace(
        client_conn=SimpleNamespace(peername=(peer_ip, 54321)),
        request=SimpleNamespace(
            method=method,
            pretty_url=url,
            pretty_host=host,
            path=path,
            headers={"content-type": "application/json"},
            raw_content=b'{"ok":true}',
        ),
        response=SimpleNamespace(
            status_code=status,
            headers={"content-type": "application/json"},
            raw_content=resp_body,
        ),
    )


def _fake_addons(add) -> SimpleNamespace:
    return SimpleNamespace(add=add, get=lambda _name: SimpleNamespace())


class _FakeAdvertiser:
    def __init__(self, *args) -> None:
        self.args = args
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True


class _FakeProxy:
    def __init__(self, cfg: dm.ShadowConfig, tracker: dm.SessionTracker) -> None:
        self.cfg = cfg
        self.tracker = tracker

    async def handle_sender(self, reader, writer) -> None:
        writer.close()


class _BlockingProxy:
    """Models a CastV2 sender holding a TLS connection open until close_clients()."""

    def __init__(self, cfg: dm.ShadowConfig, tracker: dm.SessionTracker) -> None:
        self.cfg = cfg
        self.tracker = tracker
        self.connected = asyncio.Event()
        self._writers: set[asyncio.StreamWriter] = set()
        self._tasks: set[asyncio.Task[None]] = set()

    async def close_clients(self) -> None:
        for w in list(self._writers):
            w.close()
        for t in list(self._tasks):
            t.cancel()
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    async def handle_sender(self, reader, writer) -> None:
        task = asyncio.current_task()
        self._writers.add(writer)
        if task is not None:
            self._tasks.add(task)
        self.connected.set()
        try:
            await reader.read()
        except asyncio.CancelledError:
            pass
        finally:
            self._writers.discard(writer)
            if task is not None:
                self._tasks.discard(task)
            writer.close()


class TestTargetStoreAndHelpers(unittest.TestCase):
    def test_store_roundtrip_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = dm.TargetStore(Path(tmp) / "state" / "targets.json")
            self.assertEqual(store.load(), {})
            cfg = dm.ShadowConfig(
                name="onn",
                upstream="10.0.30.40",
                model="Chromecast",
                available=["25456794"],
                capture_http=True,
                wg_client_ip="10.0.0.1",
            )
            store.save({"onn": cfg})
            mode = stat.S_IMODE(store.path.stat().st_mode)
            self.assertEqual(mode, 0o600)
            loaded = store.load()
            self.assertIn("onn", loaded)
            self.assertEqual(loaded["onn"].upstream, "10.0.30.40")
            self.assertEqual(loaded["onn"].friendly_name, "onn [capture]")
            self.assertEqual(loaded["onn"].available, ["25456794"])
            self.assertTrue(loaded["onn"].capture_http)
            self.assertEqual(loaded["onn"].wg_client_ip, "10.0.0.1")

    def test_store_load_drops_reserved_spoof_keys_from_old_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = dm.TargetStore(Path(tmp) / "targets.json")
            store.path.write_text(
                json.dumps(
                    [
                        {
                            "name": "onn",
                            "upstream": "10.0.30.40",
                            "spoof": {"friendlyName": "Kitchen", "buildVersion": "1"},
                        }
                    ]
                ),
                encoding="utf-8",
            )
            with contextlib.redirect_stderr(io.StringIO()) as err:
                loaded = store.load()
            self.assertEqual(loaded["onn"].spoof, {"buildVersion": "1"})
            self.assertIn("friendlyName", err.getvalue())
            with self.assertRaises(ValueError):
                dm.ShadowConfig(name="x", upstream="10.0.30.40", spoof={"deviceId": "a"})

    def test_validation_and_parse_upstream(self) -> None:
        self.assertEqual(parse_upstream_spec("10.0.30.40"), ("10.0.30.40", 8009))
        self.assertEqual(parse_upstream_spec("10.0.30.40:8012"), ("10.0.30.40", 8012))
        self.assertEqual(parse_upstream_spec("[::1]:8009"), ("::1", 8009))
        self.assertEqual(parse_host_port("[::1]:51820", require_port=True), ("::1", 51820))
        for bad_name in ("", "../escape", "has space", "-dash"):
            with self.assertRaises(ValueError):
                dm.validate_shadow_name(bad_name)
        with self.assertRaises(ValueError):
            parse_upstream_spec("10.0.30.40:70000")
        with self.assertRaises(ValueError):
            parse_upstream_spec("10.0.30.40\x7f:8009")
        with self.assertRaises(ValueError):
            parse_host_port("::1:51820", require_port=True)
        with self.assertRaises(ValueError):
            dm.ShadowConfig.from_dict(
                {"name": "bad", "upstream": "10.0.30.40", "upstream_port": True}
            )
        with self.assertRaises(ValueError):
            dm.ShadowConfig.from_dict(
                {"name": "bad", "upstream": "10.0.30.40", "upstream_port": 8009.5}
            )
        with self.assertRaises(ValueError):
            parse_upstream_spec("10.0.30.40:٠١")
        with self.assertRaises(ValueError):
            dm.ShadowConfig.from_dict(
                {"name": "bad", "upstream": "10.0.30.40", "capture_http": "false"}
            )
        with self.assertRaises(ValueError):
            dm.ShadowConfig.from_dict(
                {"name": "bad", "upstream": "10.0.30.40", "all_available": "false"}
            )
        with self.assertRaises(ValueError):
            dm.ShadowConfig.from_dict({"name": None, "upstream": "10.0.30.40"})
        with self.assertRaises(ValueError):
            dm.ShadowConfig.from_dict({"name": "bad", "upstream": None})
        with self.assertRaises(ValueError):
            dm.ShadowConfig.from_dict(
                {"name": "bad", "upstream": "10.0.30.40", "available": "CA5E8412"}
            )
        with self.assertRaises(ValueError):
            dm.ShadowConfig(name="bad", upstream="10.0.30.40", wg_client_ip="10.0.0.1/32")

    def test_ensure_private_dir_leaves_existing_shared_dir_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shared = Path(tmp) / "shared"
            shared.mkdir(mode=0o755)
            dm.ensure_private_dir(shared, chmod_existing=False)
            self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o755)

            private = Path(tmp) / "private"
            dm.ensure_private_dir(private)
            self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o700)

    def test_render_systemd_unit_hardening(self) -> None:
        unit = dm.render_systemd_unit(
            capture_dir=Path("/opt/vibecast/tools/capture"),
            certs_path=Path("/home/alice/.vibecast/certs.json"),
            state_dir=Path("/home/alice/.vibecast/capture"),
            wg_port=51820,
            uv_bin="/home/alice/.local/bin/uv",
            user="alice",
            home=Path("/home/alice"),
            description="100% capture",
        )
        self.assertIn("User=alice", unit)
        self.assertIn("Environment=HOME=/home/alice", unit)
        self.assertIn("UMask=0077", unit)
        self.assertIn("Description=100%% capture", unit)
        self.assertIn("WorkingDirectory=/opt/vibecast/tools/capture", unit)
        self.assertIn("/home/alice/.local/bin/uv run capture.py daemon", unit)
        self.assertIn("--wg-port 51820", unit)
        unit_spaces = dm.render_systemd_unit(
            capture_dir=Path("/opt/vibecast/tools/capture"),
            certs_path=Path("/home/alice/$DIR/certs.json"),
            state_dir=Path("/home/alice smith/state"),
            home=Path("/home/alice smith"),
        )
        self.assertIn('Environment="HOME=/home/alice smith"', unit_spaces)
        self.assertIn("$$DIR/certs.json", unit_spaces)
        unit_launcher = dm.render_systemd_unit(
            capture_dir=Path("/opt/vibecast-capture"),
            certs_path=Path("/var/lib/cast-bridge/certs.json"),
            state_dir=Path("/var/lib/cast-bridge/capture"),
            exec_bin=Path("/opt/vibecast-capture/vibecast-capture"),
        )
        self.assertIn(
            "ExecStart=/opt/vibecast-capture/vibecast-capture daemon",
            unit_launcher,
        )
        self.assertNotIn("uv run capture.py", unit_launcher)
        with self.assertRaises(ValueError):
            dm.render_systemd_unit(
                capture_dir=Path("/tmp/bad\nExecStart=/bin/sh"),
                certs_path=Path("/tmp/certs.json"),
                state_dir=Path("/tmp/state"),
            )

    def test_mitmproxy_options_and_ignore_hosts_regex(self) -> None:
        import re

        from mitmproxy import options

        opts = options.Options(
            mode=["wireguard@51820"],
            ignore_hosts=list(dm.DEFAULT_IGNORE_HOSTS),
        )
        self.assertEqual(opts.mode, ["wireguard@51820"])
        self.assertTrue(any(re.search(p, "clients3.google.com:443") for p in opts.ignore_hosts))
        self.assertTrue(
            any(re.search(p, "connectivitycheck.gstatic.com:443") for p in opts.ignore_hosts)
        )
        self.assertFalse(any(re.search(p, "api.audible.com:443") for p in opts.ignore_hosts))


class TestSessionHttpRouterAndTracker(unittest.TestCase):
    def test_http_router_consumes_ring_enforces_bytes_and_mode_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            router = SessionHttpRouter(ring_seconds=15.0, max_buffered=10, max_bytes=1200)
            http1 = Path(tmp) / "http1.jsonl"
            http2 = Path(tmp) / "http2.jsonl"

            # Idle flows stay in memory only and evict when exceeding byte cap.
            router.response(_fake_flow(url="https://old.example/1", resp_body=b'"' + b"x" * 600 + b'"'))
            router.response(_fake_flow(url="https://new.example/2", resp_body=b'"' + b"y" * 600 + b'"'))
            self.assertLessEqual(router.ring_bytes, 1200)
            self.assertFalse(http1.exists())

            flushed1 = router.attach("s1", http1, client_ip="10.0.0.1")
            self.assertEqual(flushed1, 1)
            self.assertEqual(stat.S_IMODE(http1.stat().st_mode), 0o600)

            # Live matching flow written to s1 and NOT buffered for s2.
            router.response(_fake_flow(url="https://cdn.example/a.mp4", peer_ip="10.0.0.1"))
            router.response(_fake_flow(url="https://cdn.example/b.mp4", peer_ip="10.0.0.2"))
            total1 = router.detach("s1")
            self.assertEqual(total1, 2)

            # s2 must NOT receive s1's pre-launch or live flows.
            flushed2 = router.attach("s2", http2, client_ip="10.0.0.1")
            self.assertEqual(flushed2, 0)
            router.detach("s2")

            lines = [json.loads(line) for line in http1.read_text().splitlines()]
            self.assertEqual([r["seq"] for r in lines], [1, 2])
            self.assertIn("new.example/2", lines[0]["url"])
            self.assertIn("a.mp4", lines[1]["url"])

    def test_close_file_safely_closes_even_when_flush_raises(self) -> None:
        closed = False

        class _FailingFile:
            def flush(self) -> None:
                raise OSError("ENOSPC")

            def close(self) -> None:
                nonlocal closed
                closed = True

        close_file_safely(_FailingFile(), "test.jsonl")  # type: ignore[arg-type]
        self.assertTrue(closed)

    def test_session_tracker_filters_idle_screen_and_rotates_without_http_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "captures"
            router = SessionHttpRouter(ring_seconds=15.0)
            shadow = dm.ShadowConfig(
                name="onn",
                upstream="10.0.30.40",
                capture_http=True,
                wg_client_ip="10.0.0.1",
            )
            tracker = dm.SessionTracker(shadow, out_dir, http_router=router, idle_timeout=60.0)

            tracker.on_connect(1, "10.0.10.50:12345")
            tracker.cast_record(
                1,
                "sender_to_device",
                "sender-0",
                "receiver-0",
                "urn:x-cast:com.google.cast.tp.connection",
                "string",
                {"type": "CONNECT"},
            )
            tracker.cast_record(
                1,
                "sender_to_device",
                "sender-0",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {"type": "GET_STATUS"},
            )
            # Idle Backdrop RECEIVER_STATUS must NOT open a session.
            tracker.cast_record(
                1,
                "device_to_sender",
                "receiver-0",
                "sender-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {
                    "type": "RECEIVER_STATUS",
                    "status": {"applications": [{"appId": "E8C28D3C", "isIdleScreen": True}]},
                },
            )
            self.assertIsNone(tracker.active_session_info)
            self.assertFalse(out_dir.exists())

            # Buffered pre-launch HTTP flow.
            router.response(_fake_flow(peer_ip="10.0.0.1"))

            # LAUNCH materializes session 1 (0700 dir, 0600 files).
            tracker.cast_record(
                1,
                "sender_to_device",
                "sender-0",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {"type": "LAUNCH", "appId": "25456794"},
            )
            info1 = tracker.active_session_info
            assert info1 is not None
            dir1 = Path(info1["directory"])
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(dir1.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((dir1 / "cast.jsonl").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((dir1 / "http.jsonl").stat().st_mode), 0o600)

            # Live HTTP flow during session 1.
            router.response(_fake_flow(url="https://api.audible.com/live", peer_ip="10.0.0.1"))

            # Rotating to session 2 closes session 1 without replaying HTTP flows into session 2.
            tracker.cast_record(
                1,
                "sender_to_device",
                "sender-0",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {"type": "LAUNCH", "appId": "CC32E753"},
            )
            meta1 = json.loads((dir1 / "meta.json").read_text())
            self.assertEqual(meta1["app_id"], "25456794")
            self.assertEqual(meta1["http_count"], 2)
            cast1 = [json.loads(line) for line in (dir1 / "cast.jsonl").read_text().splitlines()]
            self.assertTrue(
                any(
                    r.get("layer") == "cast" and r.get("payload", {}).get("appId") == "25456794"
                    for r in cast1
                )
            )
            timeline1 = [
                json.loads(line) for line in (dir1 / "timeline.jsonl").read_text().splitlines()
            ]
            self.assertEqual(len(timeline1), meta1["cast_count"] + meta1["http_count"])
            self.assertEqual(stat.S_IMODE((dir1 / "meta.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((dir1 / "timeline.jsonl").stat().st_mode), 0o600)

            meta2 = tracker.close_active()
            assert meta2 is not None
            self.assertEqual(meta2["app_id"], "CC32E753")
            self.assertEqual(meta2["http_count"], 0)

    def test_merge_session_tie_breaks_cast_before_http(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp)
            (sdir / "http.jsonl").write_text(
                json.dumps({"layer": "http", "ts_unix_ms": 1000, "seq": 1}) + "\n",
                encoding="utf-8",
            )
            (sdir / "cast.jsonl").write_text(
                json.dumps({"layer": "meta", "event": "sender_connected", "ts_unix_ms": 1000, "seq": 1})
                + "\n"
                + json.dumps({"layer": "cast", "ts_unix_ms": 1000, "seq": 2})
                + "\n"
                + json.dumps({"layer": "cast", "ts_unix_ms": None, "seq": "bad"})
                + "\n",
                encoding="utf-8",
            )
            out = dm.merge_session(sdir)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            rows = [json.loads(line) for line in out.read_text().splitlines()]
            self.assertEqual(
                [(r["layer"], r.get("ts_unix_ms"), r.get("seq")) for r in rows],
                [
                    ("cast", None, "bad"),
                    ("meta", 1000, 1),
                    ("cast", 1000, 2),
                    ("http", 1000, 1),
                ],
            )

    def test_http_router_skips_eager_serialize_and_decompression(self) -> None:
        # No session and nothing to buffer for: the flow is not even serialized.
        router_off = SessionHttpRouter(ring_seconds=0.0, max_buffered=10, max_bytes=1024)
        router_idle = SessionHttpRouter()
        router_idle.set_buffering(False)
        with mock.patch("mitm_addon._build_http_entry_tail") as build:
            router_off.response(_fake_flow())
            router_idle.response(_fake_flow())
        build.assert_not_called()

        # Non-textual and oversized compressed payloads must skip decompression.
        with tempfile.TemporaryDirectory() as tmp:
            router = SessionHttpRouter(ring_seconds=15.0)
            http_path = Path(tmp) / "sess" / "http.jsonl"
            router.attach("s1", http_path, client_ip="10.0.0.1")
            self.assertEqual(stat.S_IMODE(http_path.parent.stat().st_mode), 0o700)

            bin_flow = _fake_flow(url="https://cdn.example/video.m4s", peer_ip="10.0.0.1")
            bin_flow.response.headers = {
                "content-type": "application/octet-stream",
                "content-encoding": "gzip",
            }
            bin_flow.response.raw_content = b"\x1f\x8b" + b"x" * 100
            router.response(bin_flow)

            big_flow = _fake_flow(url="https://api.example/huge.json", peer_ip="10.0.0.1")
            big_flow.response.headers = {
                "content-type": "application/json",
                "content-encoding": "br",
            }
            big_flow.response.raw_content = b"z" * (300 * 1024)
            router.response(big_flow)
            router.detach("s1")

            rows = [json.loads(line) for line in http_path.read_text().splitlines()]
            self.assertTrue(rows[0]["response_body"]["_binary"])
            self.assertTrue(rows[1]["response_body"]["_truncated"])
            self.assertTrue(rows[1]["response_body"]["compressed"])

    def test_http_router_attach_write_failure_preserves_ring_and_no_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            router = SessionHttpRouter(ring_seconds=15.0, max_buffered=10, max_bytes=16384)
            router.response(_fake_flow(url="https://a.example/1", peer_ip="10.0.0.1"))
            router.response(_fake_flow(url="https://b.example/2", peer_ip="10.0.0.1"))
            before_bytes = router.ring_bytes
            self.assertGreater(before_bytes, 0)

            import mitm_addon

            closed = False

            class _FailWriteFile:
                def write(self, _data: str) -> int:
                    raise OSError("ENOSPC")

                def flush(self) -> None:
                    pass

                def close(self) -> None:
                    nonlocal closed
                    closed = True

            with (
                mock.patch.object(mitm_addon, "open_private_append", return_value=_FailWriteFile()),
                self.assertRaises(OSError),
            ):
                router.attach("s1", Path(tmp) / "http.jsonl", client_ip="10.0.0.1")

            self.assertTrue(closed)
            self.assertEqual(router.ring_bytes, before_bytes)
            self.assertEqual(len(router._ring), 2)
            self.assertNotIn("s1", router._sinks)

    def test_session_tracker_rollback_on_attach_error_and_rotation_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "captures"

            class _FailingRouter:
                def attach(self, session_id, http_path, client_ip=None) -> int:
                    raise OSError("ENOSPC on http.jsonl")

                def detach(self, session_id) -> int:
                    return 0

            shadow = dm.ShadowConfig(name="onn", upstream="10.0.30.40", capture_http=True)
            tracker = dm.SessionTracker(shadow, out_dir, http_router=_FailingRouter())  # type: ignore[arg-type]
            tracker.on_connect(1, "10.0.10.50:12345")
            with self.assertRaises(OSError):
                tracker.cast_record(
                    1,
                    "sender_to_device",
                    "sender-0",
                    "receiver-0",
                    "urn:x-cast:com.google.cast.receiver",
                    "string",
                    {"type": "LAUNCH", "appId": "25456794"},
                )
            self.assertIsNone(tracker.active_session_info)
            self.assertGreater(len(tracker._prelaunch), 0)
            self.assertEqual(list(out_dir.iterdir()), [])

            # Rotation cap prevents unbounded session directory creation.
            shadow2 = dm.ShadowConfig(name="onn", upstream="10.0.30.40")
            tracker2 = dm.SessionTracker(shadow2, out_dir, max_rotations_per_minute=2)
            for app_id in ("A", "B", "C", "D", "E"):
                tracker2.cast_record(
                    1,
                    "sender_to_device",
                    "sender-0",
                    "receiver-0",
                    "urn:x-cast:com.google.cast.receiver",
                    "string",
                    {"type": "LAUNCH", "appId": app_id},
                )
            tracker2.close_active()
            # Initial open (A) + 2 allowed rotations (B, C) = 3 dirs max.
            self.assertEqual(len([p for p in out_dir.iterdir() if p.is_dir()]), 3)


class TestCaptureDaemonRpc(unittest.IsolatedAsyncioTestCase):
    async def test_shadow_runtime_stop_unblocks_open_connection(self) -> None:
        tmp = tempfile.mkdtemp(prefix="vc_stop_")
        try:
            cfg = dm.ShadowConfig(name="onn", upstream="10.0.30.40")
            tracker = dm.SessionTracker(cfg, Path(tmp) / "captures")
            proxy_holder: list[_BlockingProxy] = []

            def factory(c: dm.ShadowConfig, t: dm.SessionTracker) -> _BlockingProxy:
                p = _BlockingProxy(c, t)
                proxy_holder.append(p)
                return p

            rt = dm.ShadowRuntime(cfg, tracker, factory, None, _FakeAdvertiser)
            await rt.start()
            assert rt.listen_port is not None
            _r, w = await asyncio.open_connection("127.0.0.1", rt.listen_port)
            await asyncio.wait_for(proxy_holder[0].connected.wait(), timeout=2.0)

            start = time.monotonic()
            await asyncio.wait_for(rt.stop(), timeout=2.0)
            self.assertLess(time.monotonic() - start, 1.5)
            w.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_daemon_rpc_lifecycle_guards_and_reload(self) -> None:
        tmp = tempfile.mkdtemp(prefix="vc_cap_")
        try:
            root = Path(tmp)
            state_dir = root / "state"
            out_dir = root / "captures"
            sock_path = root / "c.sock"
            certs_path = root / "certs.json"
            certs_path.write_text("{}", encoding="utf-8")

            daemon1 = dm.CaptureDaemon(
                state_dir=state_dir,
                out_dir=out_dir,
                socket_path=sock_path,
                certs_path=certs_path,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=True,
            )
            await daemon1.start(start_mitm=False)
            try:
                # Duplicate daemon fails via exclusive flock.
                daemon_dup = dm.CaptureDaemon(
                    state_dir=state_dir,
                    out_dir=out_dir,
                    socket_path=sock_path,
                    certs_path=certs_path,
                    proxy_factory=_FakeProxy,
                    ssl_ctx=None,
                    advertiser_factory=_FakeAdvertiser,
                    no_http=True,
                )
                with self.assertRaises(RuntimeError):
                    await daemon_dup.start(start_mitm=False)

                # --no-http daemon rejects capture_http=True.
                reject_http = await asyncio.to_thread(
                    dm.rpc_call,
                    sock_path,
                    {
                        "cmd": "add",
                        "shadow": {
                            "name": "onn",
                            "upstream": "10.0.30.40",
                            "capture_http": True,
                        },
                    },
                )
                self.assertFalse(reject_http["ok"])

                add_resp = await asyncio.to_thread(
                    dm.rpc_call,
                    sock_path,
                    {
                        "cmd": "add",
                        "shadow": {
                            "name": "onn",
                            "upstream": "10.0.30.40",
                            "model": "Chromecast",
                        },
                    },
                )
                self.assertTrue(add_resp["ok"])
                self.assertGreater(add_resp["shadow"]["listen_port"], 0)
                self.assertEqual(daemon1.shadow_count, 1)

                # Save failure during remove must NOT stop or drop the live shadow.
                with mock.patch.object(daemon1.store, "save", side_effect=OSError("disk full")):
                    rem_fail = await asyncio.to_thread(
                        dm.rpc_call, sock_path, {"cmd": "remove", "name": "onn"}
                    )
                self.assertFalse(rem_fail["ok"])
                list_still = await asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "list"})
                self.assertEqual([s["name"] for s in list_still["shadows"]], ["onn"])

                # Status offloads blocking tunnel_status_fn without stalling the event loop.
                entered_tunnel = threading.Event()
                release_tunnel = threading.Event()

                def gated_tunnel() -> dict[str, object]:
                    entered_tunnel.set()
                    release_tunnel.wait(timeout=2.0)
                    return {"tunnel": "wg_mitm", "adb_reachable": False, "up": False}

                daemon1._tunnel_status_fn = gated_tunnel
                status_task = asyncio.create_task(
                    asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "status"})
                )
                entered = await asyncio.to_thread(entered_tunnel.wait, 2.0)
                self.assertTrue(entered, "slow tunnel callback was never entered")
                try:
                    # Event loop must still service another RPC while gated_tunnel blocks.
                    list_while_blocked = await asyncio.to_thread(
                        dm.rpc_call, sock_path, {"cmd": "list"}
                    )
                    self.assertTrue(list_while_blocked["ok"])
                finally:
                    release_tunnel.set()
                status_resp = await status_task
                self.assertTrue(status_resp["ok"])
                self.assertFalse(status_resp["http_enabled"])
                self.assertFalse(status_resp["http_running"])
            finally:
                await daemon1.stop()

            # Restart with HTTP enabled (no mitm task) enforces single --http shadow.
            daemon2 = dm.CaptureDaemon(
                state_dir=state_dir,
                out_dir=out_dir,
                socket_path=sock_path,
                certs_path=certs_path,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=False,
            )
            await daemon2.start(start_mitm=False)
            try:
                add_h1 = await asyncio.to_thread(
                    dm.rpc_call,
                    sock_path,
                    {
                        "cmd": "add",
                        "shadow": {
                            "name": "h1",
                            "upstream": "10.0.30.40",
                            "capture_http": True,
                        },
                    },
                )
                self.assertTrue(add_h1["ok"])
                add_h2 = await asyncio.to_thread(
                    dm.rpc_call,
                    sock_path,
                    {
                        "cmd": "add",
                        "shadow": {
                            "name": "h2",
                            "upstream": "10.0.30.41",
                            "capture_http": True,
                        },
                    },
                )
                self.assertFalse(add_h2["ok"])

                rem_resp = await asyncio.to_thread(
                    dm.rpc_call, sock_path, {"cmd": "remove", "name": "onn"}
                )
                self.assertTrue(rem_resp["ok"])

                # Simulate mitmproxy ErrorCheck calling sys.exit(1) inside _master_task.
                async def _die_sys_exit() -> None:
                    raise SystemExit(1)

                fake_master = SimpleNamespace(run=_die_sys_exit, shutdown=lambda: None)
                daemon2._master = fake_master
                daemon2._master_task = asyncio.create_task(daemon2._run_master(fake_master))
                await daemon2._master_task
                self.assertFalse(daemon2.http_running)
                self.assertIn("SystemExit", daemon2._master_error or "")

                # After _master_error, add --http must reject and list must report http=off.
                reject_after_err = await asyncio.to_thread(
                    dm.rpc_call,
                    sock_path,
                    {
                        "cmd": "add",
                        "shadow": {
                            "name": "h3",
                            "upstream": "10.0.30.42",
                            "capture_http": True,
                        },
                    },
                )
                self.assertFalse(reject_after_err["ok"])
                list_after_err = await asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "list"})
                h1_entry = next(s for s in list_after_err["shadows"] if s["name"] == "h1")
                self.assertFalse(h1_entry["effective_capture_http"])

                # RPC lines > 64 KiB (< 1 MiB) and > 1 MiB return clean JSON errors.
                mid_payload = {"cmd": "unknown", "pad": "x" * 70000}
                mid_resp = await asyncio.to_thread(dm.rpc_call, sock_path, mid_payload)
                self.assertFalse(mid_resp["ok"])
                self.assertIn("unknown command", mid_resp["error"])

                big_payload = {"cmd": "unknown", "pad": "x" * (dm._MAX_RPC_BYTES + 1024)}
                big_resp = await asyncio.to_thread(dm.rpc_call, sock_path, big_payload)
                self.assertFalse(big_resp["ok"])
                self.assertEqual(big_resp["error"], "request too large")
            finally:
                await daemon2.stop()

            # rpc_call raises DaemonNotRunningError when socket is absent.
            with self.assertRaises(dm.DaemonNotRunningError):
                dm.rpc_call(sock_path, {"cmd": "list"})

            # rpc_call wraps post-connect errors (e.g. silent close) into RuntimeError.
            async def _drop_conn(reader, writer) -> None:
                writer.close()
                await writer.wait_closed()

            drop_srv = await asyncio.start_unix_server(_drop_conn, path=str(sock_path))
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    await asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "list"})
                self.assertNotIsInstance(ctx.exception, dm.DaemonNotRunningError)
            finally:
                drop_srv.close()
                await drop_srv.wait_closed()
                sock_path.unlink(missing_ok=True)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_daemon_start_rolls_back_on_partial_failure(self) -> None:
        tmp = tempfile.mkdtemp(prefix="vc_rb_")
        try:
            root = Path(tmp)
            state_dir = root / "state"
            out_dir = root / "captures"
            sock_path = root / "c.sock"
            certs_path = root / "certs.json"
            certs_path.write_text("{}", encoding="utf-8")

            ads: list[_FakeAdvertiser] = []
            calls = 0

            def flaky_adv(*args) -> _FakeAdvertiser:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise RuntimeError("mdns boom")
                ad = _FakeAdvertiser(*args)
                ads.append(ad)
                return ad

            store = dm.TargetStore(state_dir / "targets.json")
            store.save(
                {
                    "a": dm.ShadowConfig(name="a", upstream="10.0.30.40"),
                    "b": dm.ShadowConfig(name="b", upstream="10.0.30.41"),
                }
            )
            daemon = dm.CaptureDaemon(
                state_dir=state_dir,
                out_dir=out_dir,
                socket_path=sock_path,
                certs_path=certs_path,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=flaky_adv,
                no_http=True,
            )
            with self.assertRaises(RuntimeError):
                await daemon.start(start_mitm=False)
            self.assertEqual(len(ads), 1)
            self.assertTrue(ads[0].stopped)
            self.assertEqual(daemon.shadow_count, 0)
            self.assertFalse(sock_path.exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_stop_finalizes_runtime_from_cancelled_remove_rpc(self) -> None:
        tmp = tempfile.mkdtemp(prefix="vc_rmcancel_")
        try:
            root = Path(tmp)
            state_dir = root / "state"
            out_dir = root / "captures"
            sock_path = root / "c.sock"
            certs_path = root / "certs.json"
            certs_path.write_text("{}", encoding="utf-8")

            daemon = dm.CaptureDaemon(
                state_dir=state_dir,
                out_dir=out_dir,
                socket_path=sock_path,
                certs_path=certs_path,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=True,
            )
            await daemon.start(start_mitm=False)
            await daemon.dispatch(
                {"cmd": "add", "shadow": {"name": "onn", "upstream": "10.0.30.40"}}
            )
            rt = daemon._runtimes["onn"]
            # Name, model, id, bind address and port, as CastAdvertiser.start takes them.
            advertised = rt._advertiser.args
            self.assertEqual(len(advertised), 5)
            self.assertEqual(advertised[3:], ("0.0.0.0", rt.listen_port))
            rt.tracker.on_connect(1, "10.0.10.50:12345")
            rt.tracker.cast_record(
                1,
                "sender_to_device",
                "sender-0",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {"type": "LAUNCH", "appId": "25456794"},
            )
            info = rt.tracker.active_session_info
            assert info is not None
            sess_dir = Path(info["directory"])

            entered_stop = asyncio.Event()
            orig_stop = rt.stop

            async def gated_stop(*, wait_merges: bool = True) -> None:
                entered_stop.set()
                await asyncio.sleep(5.0)
                await orig_stop(wait_merges=wait_merges)

            rt.stop = gated_stop  # type: ignore[method-assign]
            rm_task = asyncio.create_task(daemon.dispatch({"cmd": "remove", "name": "onn"}))
            daemon._rpc_tasks.add(rm_task)
            await asyncio.wait_for(entered_stop.wait(), timeout=2.0)

            # Restore real stop so daemon.stop() finalizes the interrupted runtime.
            rt.stop = orig_stop  # type: ignore[method-assign]
            await daemon.stop()
            self.assertTrue((sess_dir / "meta.json").is_file())
            self.assertTrue((sess_dir / "timeline.jsonl").is_file())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_capture_cli_list_effective_http_and_systemd_user_home(self) -> None:
        import io
        from contextlib import redirect_stdout

        import capture as cap

        # `list` must print http=off when effective_capture_http is False.
        fake_list = {
            "ok": True,
            "shadows": [
                {
                    "name": "onn",
                    "listen_port": 40000,
                    "upstream": "10.0.30.40",
                    "upstream_port": 8009,
                    "capture_http": True,
                    "effective_capture_http": False,
                    "active_connections": 0,
                    "friendly_name": "onn [capture]",
                }
            ],
        }
        buf = io.StringIO()
        args = cap._build_cli_parser().parse_args(["list"])
        with mock.patch.object(cap, "rpc_call", return_value=fake_list), redirect_stdout(buf):
            cap._handle_subcommand(args)
        self.assertIn("http=off", buf.getvalue())

        # `systemd-unit --user alice` must resolve default --certs/--state-dir from alice's home.
        fake_pw = SimpleNamespace(pw_dir="/home/alice")
        buf2 = io.StringIO()
        args2 = cap._build_cli_parser().parse_args(["systemd-unit", "--user", "alice"])
        with (
            mock.patch.object(cap.pwd, "getpwnam", return_value=fake_pw),
            redirect_stdout(buf2),
        ):
            cap._handle_subcommand(args2)
        out = buf2.getvalue()
        self.assertIn("User=alice", out)
        self.assertIn("Environment=HOME=/home/alice", out)
        self.assertIn("--certs /home/alice/.vibecast/certs.json", out)
        self.assertIn("--state-dir /home/alice/.vibecast/capture", out)

        # Without --user, systemd-unit preserves $VIBECAST_CAPTURE_STATE_DIR.
        buf3 = io.StringIO()
        args3 = cap._build_cli_parser().parse_args(["systemd-unit"])
        with (
            mock.patch.dict(cap.os.environ, {"VIBECAST_CAPTURE_STATE_DIR": "/srv/vc-state"}),
            redirect_stdout(buf3),
        ):
            cap._handle_subcommand(args3)
        self.assertIn("--state-dir /srv/vc-state", buf3.getvalue())

    async def test_daemon_start_rejects_multiple_persisted_http_and_dangling_symlink(self) -> None:
        tmp = tempfile.mkdtemp(prefix="vc_persisted_")
        try:
            root = Path(tmp)
            state_dir = root / "state"
            out_dir = root / "captures"
            sock_path = root / "c.sock"
            certs_path = root / "certs.json"
            certs_path.write_text("{}", encoding="utf-8")

            store = dm.TargetStore(state_dir / "targets.json")
            store.save(
                {
                    "a": dm.ShadowConfig(name="a", upstream="10.0.30.40", capture_http=True),
                    "b": dm.ShadowConfig(name="b", upstream="10.0.30.41", capture_http=True),
                }
            )
            daemon = dm.CaptureDaemon(
                state_dir=state_dir,
                out_dir=out_dir,
                socket_path=sock_path,
                certs_path=certs_path,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=False,
            )
            with self.assertRaises(ValueError):
                await daemon.start(start_mitm=False)

            # Dangling symlink at socket_path is unlinked cleanly.
            store.save({"a": dm.ShadowConfig(name="a", upstream="10.0.30.40", capture_http=False)})
            sock_path.symlink_to(root / "nonexistent-target")
            self.assertTrue(sock_path.is_symlink())
            daemon_ok = dm.CaptureDaemon(
                state_dir=state_dir,
                out_dir=out_dir,
                socket_path=sock_path,
                certs_path=certs_path,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=False,
            )
            await daemon_ok.start(start_mitm=False)
            try:
                self.assertEqual(stat.S_IMODE(sock_path.stat().st_mode), 0o600)
                with mock.patch.object(daemon_ok, "_check_rpc_peer", return_value=False):
                    denied = await asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "list"})
                self.assertFalse(denied["ok"])
                self.assertIn("unauthorized", denied["error"])
            finally:
                await daemon_ok.stop()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_daemon_start_catches_slow_mitmproxy_failure(self) -> None:
        tmp = tempfile.mkdtemp(prefix="vc_slowmitm_")
        try:
            root = Path(tmp)
            certs_path = root / "certs.json"
            certs_path.write_text("{}", encoding="utf-8")

            class _SlowFailMaster:
                def __init__(self, opts, with_termlog=False, with_dumper=False) -> None:
                    self.options = SimpleNamespace(update=lambda **kw: None)
                    self.addons = _fake_addons(lambda addon: None)

                async def run(self) -> None:
                    await asyncio.sleep(0.12)
                    raise SystemExit(1)

                def shutdown(self) -> None:
                    pass

            daemon = dm.CaptureDaemon(
                state_dir=root / "state",
                out_dir=root / "captures",
                socket_path=root / "c.sock",
                certs_path=certs_path,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=False,
            )
            with mock.patch("mitmproxy.tools.dump.DumpMaster", _SlowFailMaster):
                with self.assertRaises(RuntimeError) as ctx:
                    await daemon.start(start_mitm=True)
            self.assertIn("SystemExit", str(ctx.exception))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_teardown_logs_errors_and_cast_proxy_cancel_during_connect(self) -> None:
        import io
        from contextlib import redirect_stderr

        import capture as cap

        # teardown_tasks logs unexpected non-CancelledError exceptions.
        async def _boom() -> None:
            raise RuntimeError("boom during teardown")

        task = asyncio.create_task(_boom())
        await asyncio.sleep(0)
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            await dm.teardown_tasks([task], "test")
        self.assertIn("boom during teardown", stderr_buf.getvalue())

        # CastProxy.handle_sender cancelled during open_connection closes writer and calls on_disconnect.
        cfg = dm.ShadowConfig(name="onn", upstream="10.0.30.40")
        with tempfile.TemporaryDirectory() as tmp:
            tracker = dm.SessionTracker(cfg, Path(tmp) / "captures")
            proxy = cap.CastProxy(None, "10.0.30.40", 8009, tracker=tracker)
            entered = asyncio.Event()

            async def _hang_connect(*args, **kwargs):
                entered.set()
                await asyncio.sleep(10.0)

            class _FakeWriter:
                def __init__(self) -> None:
                    self.closed = False

                def get_extra_info(self, name: str):
                    return ("127.0.0.1", 5555)

                def close(self) -> None:
                    self.closed = True

                async def wait_closed(self) -> None:
                    pass

            fw = _FakeWriter()
            with mock.patch.object(cap.asyncio, "open_connection", _hang_connect):
                sender_task = asyncio.create_task(proxy.handle_sender(None, fw))  # type: ignore[arg-type]
                await asyncio.wait_for(entered.wait(), timeout=2.0)
                sender_task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await sender_task
            self.assertTrue(fw.closed)
            self.assertEqual(tracker.active_connections, 0)
            self.assertEqual(len(proxy._active_writers), 0)

        # Relay task OSError (e.g. ENOSPC from attach/write) is logged to stderr, not swallowed.
        with tempfile.TemporaryDirectory() as tmp:
            tracker2 = dm.SessionTracker(cfg, Path(tmp) / "captures")
            proxy2 = cap.CastProxy(None, "10.0.30.40", 8009, tracker=tracker2)

            class _ClosableWriter:
                def get_extra_info(self, name: str):
                    return ("127.0.0.1", 5556)

                def close(self) -> None:
                    pass

                async def wait_closed(self) -> None:
                    pass

            async def _fake_open_conn(*args, **kwargs):
                return (None, _ClosableWriter())

            async def _enospc_s2u(*args, **kwargs) -> None:
                raise OSError("ENOSPC during http_router.attach")

            async def _idle_u2s(*args, **kwargs) -> None:
                await asyncio.sleep(5.0)

            stderr_buf2 = io.StringIO()
            with (
                mock.patch.object(cap.asyncio, "open_connection", _fake_open_conn),
                mock.patch.object(proxy2, "_sender_to_upstream", _enospc_s2u),
                mock.patch.object(proxy2, "_upstream_to_sender", _idle_u2s),
                redirect_stderr(stderr_buf2),
            ):
                await proxy2.handle_sender(None, _ClosableWriter())  # type: ignore[arg-type]
            self.assertIn("ENOSPC during http_router.attach", stderr_buf2.getvalue())

    async def test_run_daemon_signal_during_report_tunnel_calls_stop(self) -> None:
        import capture as cap

        tmp = tempfile.mkdtemp(prefix="vc_sig_")
        try:
            root = Path(tmp)
            certs = root / "certs.json"
            certs.write_text("{}", encoding="utf-8")
            stop_called = False

            class _FakeDaemon:
                def __init__(self, **kwargs) -> None:
                    self.shadow_count = 0

                async def start(self, start_mitm: bool = True) -> None:
                    pass

                async def stop(self) -> None:
                    nonlocal stop_called
                    stop_called = True

            entered_report = threading.Event()
            release_report = threading.Event()
            seen_host_ips: list[str] = []

            def _slow_report(tunnel, host_ip: str, wg_port: int) -> None:
                seen_host_ips.append(host_ip)
                entered_report.set()
                release_report.wait(timeout=2.0)

            registered: dict[int, object] = {}
            loop = asyncio.get_running_loop()

            def _fake_add_sig(sig, cb) -> None:
                registered[sig] = cb

            args = cap._build_cli_parser().parse_args(
                [
                    "daemon",
                    "--certs",
                    str(certs),
                    "--state-dir",
                    str(root / "state"),
                    "--local-ip",
                    "192.168.50.10",
                ]
            )
            fake_vc = SimpleNamespace(
                CertBundle=SimpleNamespace(load=lambda p: object()),
                CastAdvertiser=SimpleNamespace(start=lambda *a: None),
            )
            with (
                mock.patch.object(cap, "load_primitives", return_value=fake_vc),
                mock.patch.object(cap, "ManifestAuthBundle"),
                mock.patch.object(cap, "CaptureDaemon", _FakeDaemon),
                mock.patch.object(cap, "report_tunnel", _slow_report),
                mock.patch.object(loop, "add_signal_handler", _fake_add_sig),
            ):
                run_task = asyncio.create_task(cap._run_daemon(args))
                self.assertTrue(await asyncio.to_thread(entered_report.wait, 2.0))
                cb = registered[cap.signal.SIGTERM]
                cb()  # type: ignore[operator]
                await asyncio.wait_for(run_task, timeout=2.0)
                release_report.set()
            self.assertTrue(stop_called)
            self.assertEqual(seen_host_ips, ["192.168.50.10"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_merge_session_missing_dir_truncated_and_invalid_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            with self.assertRaises(FileNotFoundError):
                dm.merge_session(missing)
            self.assertFalse(missing.exists())

            sdir = Path(tmp) / "sess"
            sdir.mkdir()
            (sdir / "cast.jsonl").write_bytes(
                b'{"seq": 1, "ts": "2026-01-01T00:00:00+00:00", "ts_unix_ms": 1000, "layer": "meta", "event": "open"}\n'
                b'{"seq": 2, "ts": "2026-01-01T00:00:00+00:00", "ts_unix_ms": 1000, "layer": "cast", "payload": "ok"}\n'
                b'{"seq": 3, "bad": "\xff\xfe"}\n'
                b'{"seq": 4, "ts": "2026-01-01T00:00:00+00:00", "ts_unix_ms": 1000, "layer": "cast", "payload": "trunc\n'
                b'{"seq": 5, "ts": "2026-01-01T00:00:00+00:00", "ts_unix_ms": 1000, "layer": "cast", "payload": "'
                + (b"x" * 600)
                + b'\xff\xfe"}\n'
            )
            (sdir / "http.jsonl").write_bytes(
                b'{"seq": 1, "ts": "2026-01-01T00:00:00+00:00", "ts_unix_ms": 1000, "layer": "http", "body": "'
                + (b"a" * 2048)
                + b'"}\n'
            )
            out = dm.merge_session(sdir)
            rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(
                [(r["layer"], r["seq"]) for r in rows],
                [("meta", 1), ("cast", 2), ("http", 1)],
            )

    def test_http_bounded_decompression_decode_error_and_binary_streaming(self) -> None:
        import gzip

        import brotli

        try:
            from backports.zstd import compress as zstd_compress
        except ImportError:
            from zstandard import compress as zstd_compress

        router = SessionHttpRouter(ring_seconds=15.0)
        # Binary response must stream without buffering in RAM.
        bin_flow = SimpleNamespace(
            response=SimpleNamespace(headers={"content-type": "video/mp4"}, stream=False)
        )
        router.responseheaders(bin_flow)
        self.assertTrue(bin_flow.response.stream)

        txt_flow = SimpleNamespace(
            response=SimpleNamespace(headers={"content-type": "application/json"}, stream=False)
        )
        router.responseheaders(txt_flow)
        self.assertFalse(txt_flow.response.stream)

        empty_ct_flow = SimpleNamespace(
            response=SimpleNamespace(headers={}, stream=False)
        )
        router.responseheaders(empty_ct_flow)
        self.assertFalse(empty_ct_flow.response.stream)

        # Small compressed payloads expanding > 256 KiB must be truncated, not expanded in full.
        import zlib

        bomb = b"A" * (1024 * 1024)
        for enc, payload in (
            ("gzip", gzip.compress(bomb)),
            ("deflate", zlib.compress(bomb)),
            ("br", brotli.compress(bomb)),
            ("zstd", zstd_compress(bomb)),
        ):
            self.assertLess(len(payload), 64 * 1024)
            with tempfile.TemporaryDirectory() as tmp:
                hp = Path(tmp) / "http.jsonl"
                router.attach("s", hp, client_ip="10.0.0.1")
                flow = _fake_flow(url="https://api.example/bomb.json", peer_ip="10.0.0.1")
                flow.response.headers = {"content-type": "application/json", "content-encoding": enc}
                flow.response.raw_content = payload
                router.response(flow)
                router.detach("s")
                row = json.loads(hp.read_text(encoding="utf-8"))
                self.assertTrue(row["response_body"]["_truncated"])
                self.assertTrue(row["response_body"]["compressed"])
                self.assertLessEqual(row["response_body"]["size"], 256 * 1024)

        # Streamed empty-body responses summarize as streamed instead of None.
        with tempfile.TemporaryDirectory() as tmp:
            hp = Path(tmp) / "http.jsonl"
            router.attach("s_stream", hp, client_ip="10.0.0.1")
            sflow = _fake_flow(url="https://cdn.example/seg.mp4", peer_ip="10.0.0.1")
            sflow.response.headers = {"content-type": "video/mp4", "content-length": "9999999"}
            sflow.response.raw_content = None
            sflow.response.stream = True
            router.response(sflow)
            router.detach("s_stream")
            row = json.loads(hp.read_text(encoding="utf-8"))
            self.assertTrue(row["response_body"]["_binary"])
            self.assertTrue(row["response_body"]["streamed"])
            self.assertEqual(row["response_body"]["content_length"], "9999999")

        # Corrupt content-encoding must record _decode_error instead of dropping the flow.
        with tempfile.TemporaryDirectory() as tmp:
            hp = Path(tmp) / "http.jsonl"
            router.attach("s2", hp, client_ip="10.0.0.1")
            bad_flow = _fake_flow(url="https://api.example/bad.json", peer_ip="10.0.0.1")
            bad_flow.response.headers = {
                "content-type": "application/json",
                "content-encoding": "gzip",
            }
            bad_flow.response.raw_content = b"not-valid-gzip"
            router.response(bad_flow)
            router.detach("s2")
            row = json.loads(hp.read_text(encoding="utf-8"))
            self.assertTrue(row["response_body"]["_decode_error"])

    def test_open_session_prelaunch_failure_preserves_http_ring_and_cleans_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "captures"
            router = SessionHttpRouter(ring_seconds=15.0)
            router.response(_fake_flow(url="https://pre.example/1", peer_ip="10.0.0.1"))
            before_bytes = router.ring_bytes
            self.assertGreater(before_bytes, 0)

            shadow = dm.ShadowConfig(
                name="onn", upstream="10.0.30.40", capture_http=True, wg_client_ip="10.0.0.1"
            )
            tracker = dm.SessionTracker(shadow, out_dir, http_router=router)
            tracker.on_connect(1, "10.0.10.50:12345")
            with (
                mock.patch.object(tracker, "_write_to_session", side_effect=OSError("ENOSPC")),
                self.assertRaises(OSError),
            ):
                tracker.cast_record(
                    1,
                    "sender_to_device",
                    "sender-0",
                    "receiver-0",
                    "urn:x-cast:com.google.cast.receiver",
                    "string",
                    {"type": "LAUNCH", "appId": "25456794"},
                )
            # HTTP ring entries MUST NOT be drained if Cast prelaunch write failed,
            # no partial session directory may remain, and LAUNCH must be buffered.
            self.assertEqual(router.ring_bytes, before_bytes)
            self.assertEqual(len(router._ring), 1)
            self.assertEqual(list(out_dir.iterdir()), [])
            self.assertIsNone(tracker.active_session_info)
            self.assertTrue(
                any(
                    json.loads(text).get("payload", {}).get("type") == "LAUNCH"
                    for _ts_ms, text in tracker._prelaunch
                )
            )

    async def test_daemon_clean_master_exit_and_ready_addon_happy_path(self) -> None:
        tmp = tempfile.mkdtemp(prefix="vc_ready_")
        try:
            root = Path(tmp)
            certs = root / "certs.json"
            certs.write_text("{}", encoding="utf-8")

            class _GoodMaster:
                def __init__(self, opts, with_termlog=False, with_dumper=False) -> None:
                    self._addons: list[Any] = []
                    self.options = SimpleNamespace(
                        updated={},
                        update=lambda **kw: self.options.updated.update(kw),
                    )
                    self.addons = _fake_addons(self._addons.append)
                    self._stop = asyncio.Event()

                async def run(self) -> None:
                    for addon in self._addons:
                        if hasattr(addon, "running"):
                            addon.running()
                    await self._stop.wait()

                def shutdown(self) -> None:
                    self._stop.set()

            holder: list[_GoodMaster] = []

            def _make_master(*args, **kwargs) -> _GoodMaster:
                m = _GoodMaster(*args, **kwargs)
                holder.append(m)
                return m

            daemon = dm.CaptureDaemon(
                state_dir=root / "state",
                out_dir=root / "captures",
                socket_path=root / "c.sock",
                certs_path=certs,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=False,
            )
            with mock.patch("mitmproxy.tools.dump.DumpMaster", _make_master):
                await daemon.start(start_mitm=True)
            try:
                self.assertTrue(daemon.http_running)
                self.assertEqual(holder[0].options.updated.get("stream_large_bodies"), "1m")
                await daemon.dispatch(
                    {
                        "cmd": "add",
                        "shadow": {"name": "h1", "upstream": "10.0.30.40", "capture_http": True},
                    }
                )
                # Clean master exit (no exception, _master_error stays None) must disable HTTP.
                holder[0].shutdown()
                assert daemon._master_task is not None
                await daemon._master_task
                self.assertFalse(daemon.http_running)
                list_resp = await daemon.dispatch({"cmd": "list"})
                self.assertFalse(list_resp["shadows"][0]["effective_capture_http"])
                add_resp = await daemon.dispatch(
                    {
                        "cmd": "add",
                        "shadow": {"name": "h2", "upstream": "10.0.30.41", "capture_http": True},
                    }
                )
                self.assertFalse(add_resp["ok"])
            finally:
                await daemon.stop()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_cast_proxy_outer_cancel_propagates_and_close_clients_and_sigterm_start(
        self,
    ) -> None:
        import capture as cap

        # Direct CastProxy.close_clients() closes active writers and cancels tasks.
        cfg = dm.ShadowConfig(name="onn", upstream="10.0.30.40")
        with tempfile.TemporaryDirectory() as tmp:
            tracker = dm.SessionTracker(cfg, Path(tmp) / "captures")
            proxy = cap.CastProxy(None, "10.0.30.40", 8009, tracker=tracker)
            closed_flag = False

            class _ClosableWriter:
                def get_extra_info(self, name: str):
                    return ("127.0.0.1", 5557)

                def close(self) -> None:
                    nonlocal closed_flag
                    closed_flag = True

                async def wait_closed(self) -> None:
                    pass

            async def _fake_open_conn(*args, **kwargs):
                return (None, _ClosableWriter())

            entered_relay = asyncio.Event()

            async def _hang_relay(*args, **kwargs) -> None:
                entered_relay.set()
                await asyncio.sleep(10.0)

            with (
                mock.patch.object(cap.asyncio, "open_connection", _fake_open_conn),
                mock.patch.object(proxy, "_sender_to_upstream", _hang_relay),
                mock.patch.object(proxy, "_upstream_to_sender", _hang_relay),
            ):
                handle_task = asyncio.create_task(
                    proxy.handle_sender(None, _ClosableWriter())  # type: ignore[arg-type]
                )
                await asyncio.wait_for(entered_relay.wait(), timeout=2.0)
                await proxy.close_clients()
                await asyncio.wait_for(handle_task, timeout=2.0)
                self.assertTrue(closed_flag)
                self.assertEqual(tracker.active_connections, 0)

                # Outer cancellation of handle_sender propagates CancelledError AND calls on_disconnect.
                entered_relay.clear()
                handle_task2 = asyncio.create_task(
                    proxy.handle_sender(None, _ClosableWriter())  # type: ignore[arg-type]
                )
                await asyncio.wait_for(entered_relay.wait(), timeout=2.0)
                handle_task2.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await handle_task2
                self.assertEqual(tracker.active_connections, 0)

        # SIGTERM during daemon.start() still calls daemon.stop().
        tmp = tempfile.mkdtemp(prefix="vc_sigstart_")
        try:
            root = Path(tmp)
            certs = root / "certs.json"
            certs.write_text("{}", encoding="utf-8")
            stop_called = False
            start_entered = asyncio.Event()

            class _SlowStartDaemon:
                def __init__(self, **kwargs) -> None:
                    self.shadow_count = 0

                async def start(self, start_mitm: bool = True) -> None:
                    start_entered.set()
                    await asyncio.sleep(10.0)

                async def stop(self) -> None:
                    nonlocal stop_called
                    stop_called = True

            registered: dict[int, object] = {}
            loop = asyncio.get_running_loop()
            args = cap._build_cli_parser().parse_args(
                ["daemon", "--certs", str(certs), "--state-dir", str(root / "state")]
            )
            fake_vc = SimpleNamespace(
                CertBundle=SimpleNamespace(load=lambda p: object()),
                CastAdvertiser=SimpleNamespace(start=lambda *a: None),
            )
            with (
                mock.patch.object(cap, "load_primitives", return_value=fake_vc),
                mock.patch.object(cap, "ManifestAuthBundle"),
                mock.patch.object(cap, "CaptureDaemon", _SlowStartDaemon),
                mock.patch.object(loop, "add_signal_handler", lambda sig, cb: registered.update({sig: cb})),
            ):
                t = asyncio.create_task(cap._run_daemon(args))
                await asyncio.wait_for(start_entered.wait(), timeout=2.0)
                registered[cap.signal.SIGTERM]()  # type: ignore[operator]
                await asyncio.wait_for(t, timeout=2.0)
            self.assertTrue(stop_called)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_capture_cli_subcommands_sessions_fallback_and_lazy_imports(self) -> None:
        import io
        import subprocess
        from contextlib import redirect_stdout

        import capture as cap

        # Lazy imports: importing capture.py must NOT load vibecast_primitives_ffi or device_bundle.
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, '.'); import capture; "
                "assert 'vibecast_primitives_ffi' not in sys.modules; "
                "assert 'device_bundle' not in sys.modules; "
                "assert 'cryptography' not in sys.modules",
            ],
            cwd=str(Path(__file__).resolve().parent.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)

        # parse_spoof_items
        self.assertEqual(cap.parse_spoof_items(["a=1", "b=text"]), {"a": 1, "b": "text"})
        with self.assertRaises(ValueError):
            cap.parse_spoof_items(["missing-equals"])

        # sessions falls back on DaemonNotRunningError, but exits with error on post-connect RuntimeError.
        args_sess = cap._build_cli_parser().parse_args(["sessions"])
        buf = io.StringIO()
        with (
            mock.patch.object(cap, "rpc_call", side_effect=dm.DaemonNotRunningError("no sock")),
            mock.patch.object(cap, "list_sessions", return_value=[]),
            redirect_stdout(buf),
        ):
            cap._handle_subcommand(args_sess)
        self.assertIn("No captured sessions.", buf.getvalue())

        with (
            mock.patch.object(cap, "rpc_call", side_effect=RuntimeError("timeout")),
            self.assertRaises(SystemExit) as ctx_exit,
        ):
            cap._handle_subcommand(args_sess)
        self.assertIn("timeout", str(ctx_exit.exception))

        # add / remove / status / merge / export-device-bundle OSError
        buf = io.StringIO()
        args_add = cap._build_cli_parser().parse_args(["add", "onn", "--upstream", "10.0.30.40"])
        fake_add = {
            "ok": True,
            "shadow": {
                "name": "onn",
                "upstream": "10.0.30.40",
                "upstream_port": 8009,
                "listen_port": 40001,
                "friendly_name": "onn [capture]",
                "capture_http": False,
            },
        }
        with mock.patch.object(cap, "rpc_call", return_value=fake_add), redirect_stdout(buf):
            cap._handle_subcommand(args_add)
        self.assertIn("Added shadow onn", buf.getvalue())

        buf = io.StringIO()
        args_rem = cap._build_cli_parser().parse_args(["remove", "onn"])
        with (
            mock.patch.object(cap, "rpc_call", return_value={"ok": True, "removed": "onn"}),
            redirect_stdout(buf),
        ):
            cap._handle_subcommand(args_rem)
        self.assertIn("Removed shadow onn", buf.getvalue())

        buf = io.StringIO()
        args_st = cap._build_cli_parser().parse_args(["status"])
        fake_st = {
            "ok": True,
            "pid": 123,
            "uptime_seconds": 1.0,
            "certs": "/c",
            "out_dir": "/o",
            "socket": "/s",
            "http_enabled": True,
            "http_running": True,
            "wg_port": 51820,
            "shadow_count": 1,
            "active_sessions": [],
            "tunnel": {"tunnel": "wg_mitm", "adb_reachable": False, "up": False},
        }
        with mock.patch.object(cap, "rpc_call", return_value=fake_st), redirect_stdout(buf):
            cap._handle_subcommand(args_st)
        self.assertIn("wireguard@51820", buf.getvalue())

        # merge missing dir exits cleanly without traceback.
        args_merge = cap._build_cli_parser().parse_args(["merge", "/nonexistent/vibecast-session"])
        with self.assertRaises(SystemExit) as ctx_merge:
            cap._handle_subcommand(args_merge)
        self.assertIn("not found", str(ctx_merge.exception).lower())

        # export-device-bundle catches OSError (e.g., symlink out_dir).
        args_exp = cap._build_cli_parser().parse_args(
            ["export-device-bundle", "--endpoint", "10.0.30.21:51820"]
        )
        with (
            mock.patch("device_bundle.export_device_bundle", side_effect=OSError("symlink refused")),
            self.assertRaises(SystemExit) as ctx_exp,
        ):
            cap._handle_subcommand(args_exp)
        self.assertIn("symlink refused", str(ctx_exp.exception))

        # main() routes legacy flags to parse_legacy_args() and subcommands to _build_cli_parser().
        with (
            mock.patch.object(sys, "argv", ["capture.py", "--certs", "c.json", "--upstream", "1.2.3.4"]),
            mock.patch.object(cap, "amain", new=mock.AsyncMock()) as m_amain,
            mock.patch.object(cap, "_protect_mitmproxy_keys"),
        ):
            cap.main()
            m_amain.assert_awaited_once()
        with (
            mock.patch.object(sys, "argv", ["capture.py", "status"]),
            mock.patch.object(cap, "_handle_subcommand") as m_sub,
        ):
            cap.main()
            m_sub.assert_called_once()

    async def test_duplicate_daemon_start_does_not_unlink_live_socket(self) -> None:
        tmp = tempfile.mkdtemp(prefix="vc_dup_")
        try:
            root = Path(tmp)
            certs = root / "certs.json"
            certs.write_text("{}", encoding="utf-8")
            sock = root / "capture.sock"
            state = root / "state"
            out = root / "captures"

            first = dm.CaptureDaemon(
                state_dir=state,
                out_dir=out,
                socket_path=sock,
                certs_path=certs,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=True,
            )
            await first.start(start_mitm=False)
            try:
                second = dm.CaptureDaemon(
                    state_dir=state,
                    out_dir=out,
                    socket_path=sock,
                    certs_path=certs,
                    proxy_factory=_FakeProxy,
                    ssl_ctx=None,
                    advertiser_factory=_FakeAdvertiser,
                    no_http=True,
                )
                with self.assertRaises(RuntimeError):
                    await second.start(start_mitm=False)
                # Calling stop() on the failed duplicate (as _run_daemon's finally does)
                # must NOT unlink the live first daemon's socket.
                await second.stop()
                self.assertTrue(sock.exists())
                resp = await asyncio.to_thread(dm.rpc_call, sock, {"cmd": "list"})
                self.assertTrue(resp["ok"])
            finally:
                await first.stop()
            self.assertFalse(sock.exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_helpers_and_command_line(self) -> None:
        import gzip
        import io
        import socket as std_socket
        import zlib
        from contextlib import redirect_stdout

        import brotli

        import capture as cap
        from common import DEFAULT_WG_CLIENT_IP, ensure_private_dir
        from mitm_addon import _decompress_bounded

        # capture_http=True defaults wg_client_ip to 10.0.0.1.
        cfg_http = dm.ShadowConfig(name="onn", upstream="10.0.30.40", capture_http=True)
        self.assertEqual(cfg_http.wg_client_ip, DEFAULT_WG_CLIENT_IP)

        # reserved spoof keys rejected by ShadowConfig and _make_device_info.
        for bad_key in ("deviceId", "deviceModel", "friendlyName"):
            with self.assertRaises(ValueError):
                dm.ShadowConfig(name="onn", upstream="10.0.30.40", spoof={bad_key: "x"})
            with self.assertRaises(ValueError):
                cap._make_device_info("id", "model", "name", {bad_key: "x"})

        # _print_cast_frame escapes ANSI/control chars.
        buf = io.StringIO()
        with redirect_stdout(buf):
            cap._print_cast_frame(
                "device_to_sender",
                "urn:x-cast:bad\x1b[31mns",
                {"type": "HI\x1b]0;pwn\x07"},
                shadow_name="s\n1",
            )
        out = buf.getvalue()
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertIn("\\x1b", out)

        # stacked encodings (gzip, br) and multi-member gzip streams.
        multi_gz = gzip.compress(b"hello ") + gzip.compress(b"world")
        data, trunc = _decompress_bounded(multi_gz, "gzip", 1024)
        self.assertEqual((data, trunc), (b"hello world", False))
        stacked = brotli.compress(gzip.compress(b'{"ok":true}'))
        data2, trunc2 = _decompress_bounded(stacked, "gzip, br", 1024)
        self.assertEqual((data2, trunc2), (b'{"ok":true}', False))
        chained_bomb = zlib.compress(gzip.compress(b"Z" * (4096)))
        data3, trunc3 = _decompress_bounded(chained_bomb, "gzip, deflate", 128)
        self.assertTrue(trunc3)
        self.assertEqual(len(data3), 128)

        # merge_session on empty existing directory raises FileNotFoundError.
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp) / "empty_sess"
            empty_dir.mkdir()
            with self.assertRaises(FileNotFoundError):
                dm.merge_session(empty_dir)
            self.assertFalse((empty_dir / "timeline.jsonl").exists())

            # list_sessions lists the session but ignores a meta.json over 64 KiB.
            sess_dir = Path(tmp) / "sessions"
            s_ok = sess_dir / "20260101_000001_onn_a"
            s_big = sess_dir / "20260101_000002_onn_b"
            s_ok.mkdir(parents=True)
            s_big.mkdir(parents=True)
            (s_ok / "meta.json").write_text(json.dumps({"app_id": "ok"}), encoding="utf-8")
            (s_big / "meta.json").write_text("x" * (70 * 1024), encoding="utf-8")
            items = dm.list_sessions(sess_dir, limit=10)
            by_id = {it["session_id"]: it for it in items}
            self.assertEqual(by_id["20260101_000001_onn_a"]["app_id"], "ok")
            self.assertNotIn("app_id", by_id["20260101_000002_onn_b"])

            # ensure_private_dir refuses symlinks and regular files.
            reg = Path(tmp) / "file"
            reg.write_text("x", encoding="utf-8")
            with self.assertRaises(NotADirectoryError):
                ensure_private_dir(reg)
            sym = Path(tmp) / "sym"
            sym.symlink_to(empty_dir)
            with self.assertRaises(OSError):
                ensure_private_dir(sym)

            # _open_session allocates unique _1 directory atomically.
            tracker = dm.SessionTracker(
                dm.ShadowConfig(name="onn", upstream="10.0.30.40"), Path(tmp) / "out"
            )
            fake_now = dm.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dm.UTC)
            with mock.patch.object(dm, "datetime") as m_dt:
                m_dt.now.return_value = fake_now
                s1 = tracker._open_session("APP", conn_id=1)
                tracker.close_active()
                s2 = tracker._open_session("APP", conn_id=1)
                tracker.close_active()
            self.assertNotEqual(s1.directory, s2.directory)
            self.assertTrue(s2.directory.name.endswith("_1"))

        # rpc_call still reads JSON error reply when sendall raises BrokenPipeError.
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = Path(tmp) / "fake.sock"
            sock_path.write_text("", encoding="utf-8")

            class _EarlyReplySock:
                def settimeout(self, _t: float) -> None:
                    pass

                def connect(self, _p: str) -> None:
                    pass

                def sendall(self, _b: bytes) -> None:
                    raise BrokenPipeError("EPIPE")

                def recv(self, _n: int) -> bytes:
                    if not hasattr(self, "_sent"):
                        self._sent = True
                        return b'{"ok": false, "error": "request too large"}\n'
                    return b""

                def close(self) -> None:
                    pass

            with mock.patch.object(std_socket, "socket", return_value=_EarlyReplySock()):
                resp = dm.rpc_call(sock_path, {"cmd": "add"})
            self.assertFalse(resp["ok"])
            self.assertEqual(resp["error"], "request too large")

        # _subcommand_names() tracks parser subcommands dynamically.
        self.assertIn("daemon", cap._subcommand_names())
        self.assertIn("systemd-unit", cap._subcommand_names())

        # build_master() passes ignore_hosts and stream_large_bodies="1m".
        with tempfile.TemporaryDirectory() as tmp:
            seen_opts: dict[str, Any] = {}

            class _StubMaster:
                def __init__(self, opts, with_termlog=False, with_dumper=False) -> None:
                    seen_opts["ignore_hosts"] = opts.ignore_hosts
                    self.options = SimpleNamespace(
                        update=lambda **kw: seen_opts.update(kw),
                    )
                    self.addons = _fake_addons(lambda addon: None)

            with mock.patch("mitmproxy.tools.dump.DumpMaster", _StubMaster):
                build_master(object(), 51820, dm.DEFAULT_IGNORE_HOSTS)
            self.assertEqual(seen_opts["ignore_hosts"], list(dm.DEFAULT_IGNORE_HOSTS))
            self.assertEqual(seen_opts["stream_large_bodies"], "1m")

        # systemd-unit --user expands ~ against user's home and forwards flags.
        fake_pw = SimpleNamespace(pw_dir="/home/alice")
        args_su = cap._build_cli_parser().parse_args(
            [
                "systemd-unit",
                "--user",
                "alice",
                "--certs",
                "~/custom/certs.json",
                "--socket",
                "~/run/cap.sock",
                "--ignore-host",
                "^foo\\.bar:443$",
                "--no-default-ignore-hosts",
                "--idle-timeout",
                "30",
                "--ring-seconds",
                "20",
                "--local-ip",
                "10.0.30.21",
                "--tunnel",
                "wg_custom",
                "--tunnel-ip",
                "10.0.0.2",
                "--adb-serial",
                "ABC123",
            ]
        )
        su_buf = io.StringIO()
        with (
            mock.patch.object(cap.pwd, "getpwnam", return_value=fake_pw),
            mock.patch.object(cap.shutil, "which", return_value="/usr/bin/uv"),
            redirect_stdout(su_buf),
        ):
            cap._handle_subcommand(args_su)
        unit_txt = su_buf.getvalue()
        self.assertIn("/home/alice/custom/certs.json", unit_txt)
        self.assertIn("/home/alice/run/cap.sock", unit_txt)
        self.assertIn("--no-default-ignore-hosts", unit_txt)
        self.assertIn("--idle-timeout 30.0", unit_txt)
        self.assertIn("--ring-seconds 20.0", unit_txt)
        self.assertIn("--local-ip 10.0.30.21", unit_txt)
        self.assertIn("--tunnel wg_custom", unit_txt)
        self.assertIn("--tunnel-ip 10.0.0.2", unit_txt)
        self.assertIn("--adb-serial ABC123", unit_txt)

    async def test_session_end_and_worker_threads(self) -> None:
        import threading

        tmp = tempfile.mkdtemp(prefix="vc_end_")
        try:
            root = Path(tmp)
            certs = root / "certs.json"
            certs.write_text("{}", encoding="utf-8")

            # STOP from session conn schedules idle close even with idle second conn.
            tracker = dm.SessionTracker(
                dm.ShadowConfig(name="onn", upstream="10.0.30.40"),
                root / "c1",
                idle_timeout=60.0,
            )
            tracker.on_connect(1, "10.0.10.1:1111")
            tracker.cast_record(
                1,
                "sender_to_device",
                "s1",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {"type": "LAUNCH", "appId": "APP1"},
            )
            tracker.on_connect(2, "10.0.10.2:2222")  # idle second probe connection
            tracker.cast_record(
                1,
                "sender_to_device",
                "s1",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {"type": "STOP"},
            )
            self.assertIsNotNone(tracker._idle_handle)
            tracker.close_active()
            await tracker.wait_pending_merges()

            # cancelling wait_pending_merges preserves pending merge task.
            gate = threading.Event()
            entered = threading.Event()
            t2 = dm.SessionTracker(
                dm.ShadowConfig(name="onn", upstream="10.0.30.40"),
                root / "c2",
                idle_timeout=60.0,
            )
            t2.on_connect(1, "10.0.10.1:1111")
            t2.cast_record(
                1,
                "sender_to_device",
                "s1",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {"type": "LAUNCH", "appId": "APP2"},
            )

            def _slow_finalize(_dir: Path, _meta: dict[str, Any]) -> None:
                entered.set()
                gate.wait(timeout=5.0)

            with mock.patch.object(t2, "_finalize_session_files", _slow_finalize):
                t2.close_active()
                self.assertTrue(await asyncio.to_thread(entered.wait, 2.0))
                waiter = asyncio.create_task(t2.wait_pending_merges())
                await asyncio.sleep(0.02)
                waiter.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await waiter
                self.assertEqual(len(t2._merge_tasks), 1)
                gate.set()
                await t2.wait_pending_merges()
                self.assertEqual(len(t2._merge_tasks), 0)

            # dedicated merge executor, remove releases lock
            # before wait_pending_merges finishes, and executor shuts down on stop().
            daemon = dm.CaptureDaemon(
                state_dir=root / "state",
                out_dir=root / "caps",
                socket_path=root / "c.sock",
                certs_path=certs,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=True,
            )
            await daemon.start(start_mitm=False)
            self.assertIsNotNone(daemon._merge_executor)
            await daemon.dispatch(
                {"cmd": "add", "shadow": {"name": "a", "upstream": "10.0.30.40"}}
            )
            rt = daemon._runtimes["a"]
            self.assertIs(rt.tracker._merge_executor, daemon._merge_executor)
            wait_started = asyncio.Event()
            release_wait = asyncio.Event()

            async def _slow_wait() -> None:
                wait_started.set()
                await release_wait.wait()

            with mock.patch.object(rt.tracker, "wait_pending_merges", _slow_wait):
                rm_task = asyncio.create_task(daemon.dispatch({"cmd": "remove", "name": "a"}))
                await asyncio.wait_for(wait_started.wait(), timeout=2.0)
                # Lock must be free so a concurrent add succeeds immediately.
                add_b = await asyncio.wait_for(
                    daemon.dispatch(
                        {"cmd": "add", "shadow": {"name": "b", "upstream": "10.0.30.41"}}
                    ),
                    timeout=2.0,
                )
                self.assertTrue(add_b["ok"])
                release_wait.set()
                rm_resp = await asyncio.wait_for(rm_task, timeout=2.0)
                self.assertTrue(rm_resp["ok"])

            # dispatch("sessions") offloads list_sessions to a worker thread.
            seen_thread = threading.current_thread().ident
            worker_threads: list[int | None] = []

            def _probe_list(out_dir: Path, limit: int = 50):
                worker_threads.append(threading.current_thread().ident)
                return []

            with mock.patch.object(dm, "list_sessions", _probe_list):
                s_resp = await daemon.dispatch({"cmd": "sessions", "limit": 5})
            self.assertTrue(s_resp["ok"])
            self.assertNotEqual(worker_threads[0], seen_thread)

            await daemon.stop()
            self.assertIsNone(daemon._merge_executor)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_stop_idle_close_survives_infra_frames_and_idle_peers(self) -> None:
        # after STOP, the device's idle RECEIVER_STATUS reply, heartbeats from an
        # idle peer, and a new probe connection must not keep the session open.
        rx = "urn:x-cast:com.google.cast.receiver"
        hb = "urn:x-cast:com.google.cast.tp.heartbeat"
        tmp = tempfile.mkdtemp(prefix="vc_w4r_")
        try:
            out = Path(tmp) / "c"
            tracker = dm.SessionTracker(
                dm.ShadowConfig(name="onn", upstream="10.0.30.40"), out, idle_timeout=0.05
            )
            tracker.on_connect(1, "10.0.10.1:1111")
            tracker.cast_record(
                1, "sender_to_device", "s1", "receiver-0", rx, "string",
                {"type": "LAUNCH", "appId": "APP1"},
            )
            tracker.on_connect(2, "10.0.10.2:2222")
            tracker.cast_record(2, "sender_to_device", "s2", "receiver-0", hb, "string",
                                {"type": "PING"})
            tracker.cast_record(
                2, "device_to_sender", "receiver-0", "s2", rx, "string",
                {"type": "RECEIVER_STATUS", "status": {"applications": [{"appId": "APP1"}]}},
            )
            tracker.cast_record(1, "sender_to_device", "s1", "receiver-0", rx, "string",
                                {"type": "STOP"})
            tracker.cast_record(
                1, "device_to_sender", "receiver-0", "s1", rx, "string",
                {
                    "type": "RECEIVER_STATUS",
                    "status": {"applications": [{"appId": "E8C28D3C", "isIdleScreen": True}]},
                },
            )
            tracker.cast_record(2, "sender_to_device", "s2", "receiver-0", hb, "string",
                                {"type": "PING"})
            tracker.on_connect(3, "10.0.10.3:3333")
            await asyncio.sleep(0.3)
            await tracker.wait_pending_merges()
            sessions = [d for d in out.iterdir() if d.is_dir()]
            self.assertEqual(len(sessions), 1)
            self.assertTrue((sessions[0] / "timeline.jsonl").exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_gzip_trailing_padding_decodes(self) -> None:
        # bytes after the last gzip member that are not a gzip header are ignored.
        import gzip

        from mitm_addon import _decompress_bounded

        padded = gzip.compress(b'{"a":1}') + b"\x00" * 8
        self.assertEqual(_decompress_bounded(padded, "gzip", 1024), (b'{"a":1}', False))
        two = gzip.compress(b"a") + gzip.compress(b"b") + b"\x00\x00"
        self.assertEqual(_decompress_bounded(two, "gzip", 1024), (b"ab", False))

    def test_systemd_unit_escapes_backslashes_in_exec_args(self) -> None:
        # systemd C-unescapes ExecStart= words, so regex backslashes are doubled.
        unit = dm.render_systemd_unit(
            capture_dir=Path("/opt/cap"),
            certs_path=Path("/home/alice/.vibecast/certs.json"),
            state_dir=Path("/home/alice/.vibecast/capture"),
            uv_bin="/usr/bin/uv",
            ignore_hosts=[r"^foo\.bar:443$"],
        )
        self.assertIn(r"--ignore-host '^foo\\.bar:443$$'", unit)

    def test_systemd_unit_paths_are_absolute(self) -> None:
        import capture as cap

        args = cap._build_cli_parser().parse_args(
            ["systemd-unit", "--certs", "certs.json", "--state-dir", "state", "--out", "out",
             "--uv-bin", "./bin/uv"]
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cap._handle_subcommand(args)
        for name in ("certs.json", "state", "out", "bin/uv"):
            self.assertIn(str(Path.cwd() / name), out.getvalue())

    def test_export_device_bundle_warns_on_non_default_address(self) -> None:
        # a non-default --address tells the user which --wg-client-ip to pass.
        import io
        from contextlib import redirect_stdout

        import capture as cap

        fake = {"magisk_zip": "m.zip", "cert_name": "c.0", "wg_conf": "wg_mitm.conf"}
        for address, expect in (("10.0.0.5/32", True), ("10.0.0.1/32", False)):
            args = cap._build_cli_parser().parse_args(
                ["export-device-bundle", "--endpoint", "10.0.30.21:51820", "--address", address]
            )
            buf = io.StringIO()
            with (
                mock.patch("device_bundle.export_device_bundle", return_value=fake),
                redirect_stdout(buf),
            ):
                cap._handle_subcommand(args)
            self.assertNotIn("Warning", buf.getvalue())
            self.assertEqual("--wg-client-ip 10.0.0.5" in buf.getvalue(), expect)
            self.assertEqual("--tunnel-ip 10.0.0.5" in buf.getvalue(), expect)

        for endpoint, extra, warned in (
            ("192.168.2.3:51820", [], True),
            ("192.168.2.3:51820", ["--exclude-cidr", "192.168.2.0/24"], False),
            ("capture.example:51820", [], False),
        ):
            args = cap._build_cli_parser().parse_args(
                ["export-device-bundle", "--endpoint", endpoint, *extra]
            )
            buf = io.StringIO()
            with (
                mock.patch("device_bundle.export_device_bundle", return_value=fake),
                redirect_stdout(buf),
            ):
                cap._handle_subcommand(args)
            self.assertEqual("Warning" in buf.getvalue(), warned, endpoint)


class TestLegacyCapture(unittest.TestCase):
    def test_senders_get_the_current_certificate_and_do_not_block_shutdown(self) -> None:
        import socket
        import ssl

        import capture as cap
        from auth import build_tls_server_ctx
        from test_auth import _make_key_and_cert

        certs = [_make_key_and_cert("one"), _make_key_and_cert("two")]
        contexts = [build_tls_server_ctx(cert, key) for key, cert, _der in certs]
        remaining = list(contexts)
        connect = asyncio.open_connection
        start_server = cap.start_cast_server
        servers: list[asyncio.Server] = []

        async def _start(*args: object) -> asyncio.Server:
            servers.append(await start_server(*args))  # type: ignore[arg-type]
            return servers[-1]

        client_ctx = ssl.create_default_context()
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE

        async def _hang(*_args: object, **_kwargs: object) -> None:
            await asyncio.Event().wait()

        async def _run(args: object) -> None:
            handlers: dict[int, object] = {}
            loop = asyncio.get_running_loop()
            with mock.patch.object(
                loop, "add_signal_handler", lambda sig, cb: handlers.update({sig: cb})
            ):
                task = asyncio.create_task(cap.amain(args))  # type: ignore[arg-type]
                while not servers:
                    self.assertFalse(task.done())
                    await asyncio.sleep(0.01)
            port = servers[0].sockets[0].getsockname()[1]
            writers = []
            for _key, _cert, der in certs:
                _reader, writer = await connect("127.0.0.1", port, ssl=client_ctx)
                writers.append(writer)
                peer = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                self.assertEqual(peer, der)
            handlers[cap.signal.SIGINT]()  # type: ignore[operator]
            _done, pending = await asyncio.wait({task}, timeout=8.0)
            for writer in writers:
                writer.close()
            task.cancel()
            self.assertFalse(pending, "a connected sender blocked the shutdown")
            await task

        bundle = mock.Mock()
        bundle.cert_digest_md5.return_value = "00"
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                sys,
                "argv",
                ["capture.py", "--auth-url", "http://127.0.0.1:8011", "--upstream", "10.0.30.40",
                 "--out", tmp, "--local-ip", "10.0.30.2", "--no-http",
                 "--listen-port", "0"],
            ),
            mock.patch.object(cap, "start_cast_server", _start),
            mock.patch.object(cap, "load_primitives", return_value=mock.Mock()),
            mock.patch.object(
                cap,
                "_load_auth_bundle",
                return_value=(bundle, lambda: remaining.pop(0), None, "u"),
            ),
            mock.patch.object(cap.asyncio, "open_connection", _hang),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            asyncio.run(_run(cap.parse_legacy_args()))

    def test_a_port_in_use_is_a_clean_error_and_is_not_advertised(self) -> None:
        import capture as cap

        vc = mock.Mock()
        bundle = mock.Mock()
        bundle.cert_digest_md5.return_value = "00"
        with (
            tempfile.TemporaryDirectory() as tmp,
            socket.socket() as sock,
            mock.patch.object(cap, "load_primitives", return_value=vc),
            mock.patch.object(cap, "_load_auth_bundle", return_value=(bundle, None, None, "u")),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            sock.bind(("0.0.0.0", 0))
            sock.listen()
            argv = ["capture.py", "--auth-url", "http://127.0.0.1:8011", "--upstream",
                    "10.0.30.40", "--out", tmp, "--local-ip", "10.0.30.2", "--no-http",
                    "--device-id", "ab-cd", "--listen-port", str(sock.getsockname()[1])]
            with mock.patch.object(sys, "argv", argv):
                with self.assertRaisesRegex(SystemExit, "^error: cannot listen on port"):
                    asyncio.run(cap.amain(cap.parse_legacy_args()))
            vc.CastAdvertiser.start.assert_not_called()

            # As mDNS advertises it.
            argv[-1] = "0"
            vc.CastAdvertiser.start.side_effect = RuntimeError("stop here")
            with mock.patch.object(sys, "argv", argv):
                with self.assertRaisesRegex(RuntimeError, "stop here"):
                    asyncio.run(cap.amain(cap.parse_legacy_args()))
            self.assertEqual(vc.CastAdvertiser.start.call_args.args[2], "abcd")

    def test_mitmproxy_failure_ends_the_capture_in_order(self) -> None:
        import capture as cap

        class _FailingMaster:
            async def run(self) -> None:
                raise SystemExit(1)

            def shutdown(self) -> None:
                pass

        bundle = mock.Mock()
        bundle.cert_digest_md5.return_value = "00"
        vc = mock.Mock()
        server = mock.Mock(wait_closed=mock.AsyncMock())
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                sys,
                "argv",
                ["capture.py", "--auth-url", "http://127.0.0.1:8011", "--upstream", "10.0.30.40",
                 "--out", tmp, "--local-ip", "10.0.30.2"],
            ),
            mock.patch.object(cap, "load_primitives", return_value=vc),
            mock.patch.object(cap, "_load_auth_bundle", return_value=(bundle, None, None, "u")),
            mock.patch.object(cap, "start_cast_server", new=mock.AsyncMock(return_value=server)),
            mock.patch.object(cap, "report_tunnel"),
            mock.patch("mitm_addon.build_master", return_value=_FailingMaster()),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(SystemExit, "HTTP capture failed"):
                asyncio.run(cap.amain(cap.parse_legacy_args()))
            [log] = Path(tmp).glob("*/cast.jsonl")
            self.assertIn("capture_end", log.read_text(encoding="utf-8"))
        vc.CastAdvertiser.start.return_value.stop.assert_called_once()

    def test_http_log_can_be_closed_twice(self) -> None:
        # mitmproxy calls done() when it stops, and amain calls it again.
        from mitm_addon import HttpJsonl

        with tempfile.TemporaryDirectory() as tmp:
            addon = HttpJsonl(Path(tmp) / "http.jsonl")
            addon.done()
            addon.done()

    def test_mitmproxy_keys_are_private(self) -> None:
        import capture as cap

        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / ".mitmproxy" / "wireguard.conf"
            conf.parent.mkdir()
            conf.write_text("{}")
            conf.chmod(0o644)
            before = os.umask(0o022)
            try:
                with mock.patch.dict(os.environ, {"HOME": tmp}):
                    cap._protect_mitmproxy_keys()
                new = Path(tmp) / "new"
                new.write_text("key")
            finally:
                os.umask(before)
            self.assertEqual(stat.S_IMODE(conf.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(new.stat().st_mode), 0o600)

    def test_tunnel_is_up_only_for_its_own_address(self) -> None:
        import capture as cap

        tunnel = cap.Tunnel("wg0", "10.0.0.1", None)
        for inet, up in (("10.0.0.1/32", True), ("10.0.0.12/32", False), ("110.0.0.1/32", False)):
            with mock.patch.object(
                tunnel,
                "_adb",
                return_value=SimpleNamespace(stdout=f"5: wg0    inet {inet} scope global wg0"),
            ):
                self.assertIs(tunnel.is_up(), up)
        # Root was refused.
        with mock.patch.object(tunnel, "_adb", return_value=SimpleNamespace(stdout="")):
            self.assertIsNone(tunnel.is_up())
            out = io.StringIO()
            with (
                contextlib.redirect_stdout(out),
                mock.patch.object(tunnel, "adb_available", return_value=True),
            ):
                cap.report_tunnel(tunnel, "10.0.30.2", 51820)
            self.assertIn("could not be checked", out.getvalue())


class TestCapturedInput(unittest.IsolatedAsyncioTestCase):
    """Frames and flows from senders, devices and apps, in shapes that real ones never have."""

    MEDIA = "urn:x-cast:com.google.cast.media"
    HEARTBEAT = "urn:x-cast:com.google.cast.tp.heartbeat"

    def _tracker(self, tmp: str, **kwargs: object) -> dm.SessionTracker:
        shadow = dm.ShadowConfig(name="onn", upstream="10.0.30.40")
        return dm.SessionTracker(shadow, Path(tmp) / "c", **kwargs)  # type: ignore[arg-type]

    @staticmethod
    def _launch(tracker: dm.SessionTracker) -> None:
        tracker.cast_record(
            1, "sender_to_device", "s1", "receiver-0",
            "urn:x-cast:com.google.cast.receiver", "string",
            {"type": "LAUNCH", "appId": "APP1"},
        )

    def _rows(self, tmp: str) -> list[dict]:
        [path] = (Path(tmp) / "c").glob("*/cast.jsonl")
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    async def test_a_frame_that_cannot_be_recorded_is_still_relayed(self) -> None:
        import capture as cap

        vc = cap.load_primitives()
        frames = b"".join(
            vc.serialize_frame(
                vc.CastMessage(
                    protocol_version=0, source_id="s", destination_id="d", namespace=self.MEDIA,
                    payload_type=vc.PayloadType.STRING, payload_utf8=text, payload_binary=None,
                )
            )
            for text in ('{"type": 5}', '{"type": ["a"]}', '{"type": "\\ud800"}', '{"type": "OK"}')
        )
        writer = mock.Mock()
        writer.drain = mock.AsyncMock()
        sent: list[bytes] = []
        writer.write = sent.append
        with tempfile.TemporaryDirectory() as tmp:
            broken = mock.Mock()
            broken.shadow.name = "onn"
            broken.cast_record.side_effect = RuntimeError("broken")
            working = self._tracker(tmp)
            for tracker in (working, broken):
                sent.clear()
                reader = asyncio.StreamReader()
                reader.feed_data(frames)
                reader.feed_eof()
                proxy = cap.CastProxy(mock.Mock(), "10.0.30.40", 8009, tracker=tracker)
                with (
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    await proxy._upstream_to_sender(1, reader, writer)
                self.assertEqual(b"".join(sent), frames)
            working.close_active()
            await working.wait_pending_merges()

    async def test_oversized_frame_is_refused_from_its_length(self) -> None:
        import capture as cap

        vc = cap.load_primitives()
        reader = asyncio.StreamReader()
        reader.feed_data(b"\xff\xff\xff\xff" + b"x" * 100)
        with self.assertRaises(vc.PrimitivesError):
            async for _frame in cap._frames(reader):
                self.fail("no frame is complete")

    async def test_unencodable_text_reaches_the_session_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp)
            tracker.cast_record(1, "sender_to_device", "s1", "d", self.HEARTBEAT, "string",
                                {"type": "\ud800"})
            self._launch(tracker)
            tracker.close_active()
            self.assertIn("\ud800", [r.get("payload", {}).get("type") for r in self._rows(tmp)
                                     if isinstance(r.get("payload"), dict)])
            await tracker.wait_pending_merges()

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "http.jsonl"
            router = SessionHttpRouter()
            router.attach("s", path, client_ip="10.0.0.1")
            flow = _fake_flow(url="https://api.example/x", peer_ip="10.0.0.1")
            flow.response.headers = {"x-name": b"caf\xe9".decode("utf-8", "surrogateescape")}
            router.response(flow)
            router.detach("s")
            self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 1)

    async def test_prelaunch_buffer_has_a_byte_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp)
            for i in range(50):
                tracker.cast_record(1, "sender_to_device", "s1", "d", self.HEARTBEAT, "string",
                                    {"n": i, "fill": "x" * 1_000_000})
            self._launch(tracker)
            tracker.close_active()
            kept = [r["payload"]["n"] for r in self._rows(tmp) if "n" in (r.get("payload") or {})]
            self.assertLess(len(kept), 5)
            self.assertEqual(kept[-1], 49)
            await tracker.wait_pending_merges()

    async def test_multizone_frames_do_not_open_a_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp)
            tracker.cast_record(1, "sender_to_device", "s1", "receiver-0",
                                "urn:x-cast:com.google.cast.multizone", "string",
                                {"type": "GET_STATUS"})
            self.assertIsNone(tracker.active_session_info)

    async def test_other_disconnects_do_not_delay_the_idle_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp, idle_timeout=0.2)
            tracker.on_connect(1, "10.0.10.1:1111")
            self._launch(tracker)
            tracker.on_disconnect(1)
            for conn_id in range(2, 8):
                await asyncio.sleep(0.1)
                tracker.on_connect(conn_id, "10.0.10.2:2222")
                tracker.on_disconnect(conn_id)
            self.assertIsNone(tracker.active_session_info)
            await tracker.wait_pending_merges()

    async def test_full_disk_does_not_stop_the_session_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp, idle_timeout=0.05)
            tracker.on_connect(1, "10.0.10.1:1111")
            self._launch(tracker)
            with (
                mock.patch.object(tracker, "_write_to_session", side_effect=OSError("ENOSPC")),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                tracker.on_connect(2, "10.0.10.2:2222")
                with self.assertRaises(OSError):
                    tracker.cast_record(1, "sender_to_device", "s1", "receiver-0",
                                        "urn:x-cast:com.google.cast.receiver", "string",
                                        {"type": "STOP"})
                await asyncio.sleep(0.2)
                self.assertIsNone(tracker.active_session_info)
            await tracker.wait_pending_merges()

    @staticmethod
    def _status(*app_ids: str) -> dict:
        return {
            "type": "RECEIVER_STATUS",
            "status": {"applications": [{"appId": app_id} for app_id in app_ids]},
        }

    def _device_status(self, tracker: dm.SessionTracker, *app_ids: str) -> None:
        tracker.cast_record(
            1, "device_to_sender", "receiver-0", "*",
            "urn:x-cast:com.google.cast.receiver", "string", self._status(*app_ids),
        )

    async def test_session_follows_the_app_that_the_device_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp, idle_timeout=0.05)
            tracker.on_connect(1, "10.0.10.1:1111")
            self._device_status(tracker, "OLD")
            self.assertEqual(tracker.active_session_info["app_id"], "OLD")
            self._launch(tracker)
            # Still about the time before the LAUNCH.
            self._device_status(tracker, "OLD")
            self._device_status(tracker)
            self.assertEqual(tracker.active_session_info["app_id"], "APP1")
            self._device_status(tracker, "APP1")
            # Started by a sender that does not use the proxy.
            self._device_status(tracker, "OTHER")
            self.assertEqual(tracker.active_session_info["app_id"], "OTHER")
            # The app ends and starts again.
            self._device_status(tracker)
            self._device_status(tracker, "OTHER")
            # Another sender comes and goes.
            tracker.on_connect(2, "10.0.10.2:2222")
            tracker.on_disconnect(2)
            await asyncio.sleep(0.2)
            self.assertEqual(tracker.active_session_info["app_id"], "OTHER")
            # Another app starts after the end of this one.
            self._device_status(tracker)
            self._device_status(tracker, "NEXT")
            self.assertEqual(tracker.active_session_info["app_id"], "NEXT")
            # The app ended on the device, with the sender still connected.
            for _ in range(8):
                self._device_status(tracker)
                await asyncio.sleep(0.02)
            self.assertIsNone(tracker.active_session_info)
            await tracker.wait_pending_merges()

    async def test_probes_of_a_running_app_open_one_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp, idle_timeout=0.01)
            for conn_id in range(1, 4):
                tracker.on_connect(conn_id, "10.0.10.1:1111")
                self._device_status(tracker, "APP1")
                tracker.on_disconnect(conn_id)
                await asyncio.sleep(0.05)
            self.assertEqual(len(list(Path(tmp).rglob("cast.jsonl"))), 1)
            self.assertIsNone(tracker.active_session_info)
            # A sender that joins the running app gets a session named after it.
            tracker.on_connect(5, "10.0.10.1:1111")
            tracker.cast_record(
                5, "sender_to_device", "sender-0", "web-1",
                "urn:x-cast:com.google.cast.media", "string", {"type": "GET_STATUS"},
            )
            self.assertEqual(tracker.active_session_info["app_id"], "APP1")
            tracker.close_active()
            # The app ends and starts again.
            self._device_status(tracker)
            self._device_status(tracker, "APP1")
            self.assertEqual(tracker.active_session_info["app_id"], "APP1")
            tracker.close_active()
            await tracker.wait_pending_merges()

    async def test_failed_launch_does_not_keep_its_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp, idle_timeout=0.05)
            tracker.on_connect(1, "10.0.10.1:1111")

            def fail_launch() -> None:
                self._launch(tracker)
                tracker.cast_record(
                    1, "device_to_sender", "receiver-0", "*",
                    "urn:x-cast:com.google.cast.receiver", "string",
                    {"type": "LAUNCH_ERROR", "reason": "NOT_FOUND"},
                )

            fail_launch()
            self._device_status(tracker, "OLD")
            self.assertEqual(tracker.active_session_info["app_id"], "OLD")
            fail_launch()
            await asyncio.sleep(0.2)
            self.assertIsNone(tracker.active_session_info)
            await tracker.wait_pending_merges()

    def test_remove_waits_longer_than_other_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.sock"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(path))
                server.listen()

                def answer_slowly() -> None:
                    for _ in range(2):
                        conn, _addr = server.accept()
                        with conn, contextlib.suppress(OSError):
                            time.sleep(0.3)
                            conn.sendall(b'{"ok": true}\n')

                thread = threading.Thread(target=answer_slowly, daemon=True)
                thread.start()
                with mock.patch.object(dm, "_RPC_TIMEOUT_SECONDS", 0.05):
                    with self.assertRaisesRegex(RuntimeError, "timed out"):
                        dm.rpc_call(path, {"cmd": "list"})
                    self.assertEqual(dm.rpc_call(path, {"cmd": "remove"}), {"ok": True})
                thread.join()

    def test_unrecorded_flow_is_reported(self) -> None:
        flow = _fake_flow(url="https://api.example/tok3n", peer_ip="10.0.0.1")
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(err):
            router = SessionHttpRouter()
            router.attach("s", Path(tmp) / "http.jsonl", client_ip="10.0.0.1")
            with mock.patch.object(router, "_write_tail", side_effect=OSError(28, "No space")):
                router.response(flow)
            router.detach("s")
        self.assertIn("No space", err.getvalue())
        self.assertNotIn("tok3n", err.getvalue())

    def test_device_id_has_no_dashes(self) -> None:
        config = dm.ShadowConfig(name="onn", upstream="10.0.30.40", device_id="ab-cd")
        self.assertEqual(config.device_id, "abcd")

    def test_unusual_json_bodies_are_recorded_as_text(self) -> None:
        for body in ("[" * 200_000, "9" * 5000):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "http.jsonl"
                router = SessionHttpRouter()
                router.attach("s", path, client_ip="10.0.0.1")
                flow = _fake_flow(url="https://api.example/x", peer_ip="10.0.0.1")
                flow.response.headers = {"content-type": "application/json"}
                flow.response.raw_content = body.encode()
                router.response(flow)
                router.detach("s")
                row = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(row["response_body"], body)

    def test_console_shows_no_paths_and_no_control_characters(self) -> None:
        flow = _fake_flow(url="https://api.example/tok3n/seg", peer_ip="10.0.0.1")
        flow.request.pretty_host = "a\x1b]0;x\x07"
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(out):
            router = SessionHttpRouter()
            router.attach("s", Path(tmp) / "http.jsonl", client_ip="10.0.0.1")
            router.response(flow)
            router.detach("s")
        self.assertIn("a\\x1b", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())
        self.assertNotIn("tok3n", out.getvalue())

    def test_available_apps_are_reported_as_available(self) -> None:
        import capture as cap

        vc = cap.load_primitives()

        def rewrite(payload: dict, **options: object) -> dict:
            proxy = cap.CastProxy(mock.Mock(), "10.0.30.40", 8009, **options)  # type: ignore[arg-type]
            msg = vc.CastMessage(
                protocol_version=0, source_id="receiver-0", destination_id="s",
                namespace="urn:x-cast:com.google.cast.receiver",
                payload_type=vc.PayloadType.STRING, payload_utf8=json.dumps(payload),
                payload_binary=None,
            )
            with contextlib.redirect_stdout(io.StringIO()):
                return json.loads(proxy._rewrite_app_availability(1, msg).payload_utf8)

        reply = {
            "responseType": "GET_APP_AVAILABILITY",
            "requestId": 7,
            "availability": {"A": "APP_UNAVAILABLE", "B": "APP_UNAVAILABLE"},
        }
        one = {**reply, "availability": {"A": "APP_AVAILABLE", "B": "APP_UNAVAILABLE"}}
        both = {**reply, "availability": {"A": "APP_AVAILABLE", "B": "APP_AVAILABLE"}}
        self.assertEqual(rewrite(reply), reply)
        self.assertEqual(rewrite(reply, available_apps={"A"}), one)
        self.assertEqual(rewrite(reply, all_apps_available=True), both)
        other = {"type": "RECEIVER_STATUS", "availability": {"A": "APP_UNAVAILABLE"}}
        self.assertEqual(rewrite(other, all_apps_available=True), other)

    async def test_a_device_that_does_not_answer_ends_the_connection(self) -> None:
        import capture as cap

        async def _hang(*_args: object, **_kwargs: object) -> None:
            await asyncio.Event().wait()

        writer = mock.Mock()
        proxy = cap.CastProxy(mock.Mock(), "10.0.30.40", 8009)
        with (
            mock.patch.object(cap, "_UPSTREAM_CONNECT_SECONDS", 0.01),
            mock.patch.object(cap.asyncio, "open_connection", _hang),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            await asyncio.wait_for(proxy.handle_sender(mock.Mock(), writer), timeout=2.0)
        writer.close.assert_called()

    async def test_an_app_message_does_not_keep_the_session_of_a_refused_app(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp, idle_timeout=0.05)
            tracker.on_connect(1, "10.0.10.1:1111")
            self._launch(tracker)
            tracker.cast_record(
                1, "device_to_sender", "receiver-0", "*",
                "urn:x-cast:com.google.cast.receiver", "string", {"type": "LAUNCH_ERROR"},
            )
            tracker.cast_record(
                1, "sender_to_device", "s1", "web-1", self.MEDIA, "string", {"type": "GET_STATUS"}
            )
            await asyncio.sleep(0.2)
            self.assertIsNone(tracker.active_session_info)
            await tracker.wait_pending_merges()

    async def test_a_status_opens_the_session_that_failed_to_open_before(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp)
            tracker.on_connect(1, "10.0.10.1:1111")
            with mock.patch.object(tracker, "_open_session", side_effect=OSError(28, "full")):
                with self.assertRaises(OSError):
                    self._device_status(tracker, "APP1")
            self._device_status(tracker, "APP1")
            self.assertEqual(tracker.active_session_info["app_id"], "APP1")
            tracker.close_active()
            await tracker.wait_pending_merges()

    def test_metadata_survives_a_failed_merge_and_lost_records_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            tracker = self._tracker(tmp)
            with mock.patch.object(dm, "merge_session", side_effect=OSError(28, "full")):
                with contextlib.suppress(OSError), contextlib.redirect_stderr(io.StringIO()):
                    tracker._finalize_session_files(directory, {"app_id": "APP1"})
            self.assertEqual(json.loads((directory / "meta.json").read_text())["app_id"], "APP1")

            (directory / "cast.jsonl").write_text('{"ts_ms": 1}\n{"ts_ms": 2, "cut\n[]\n')
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                dm.merge_session(directory)
            self.assertIn("2 unreadable record(s)", err.getvalue())

    async def test_a_failed_handshake_is_reported(self) -> None:
        import ssl

        from test_auth import _make_key_and_cert

        key, cert, _der = _make_key_and_cert("one")
        from auth import build_tls_server_ctx

        tasks: set[asyncio.Task[None]] = set()
        ctx = build_tls_server_ctx(cert, key)
        server = await dm.start_cast_server(mock.Mock(), lambda: ctx, 0, tasks)
        port = server.sockets[0].getsockname()[1]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"GET / HTTP/1.1\r\n\r\n")
            with contextlib.suppress(OSError, ssl.SSLError):
                await asyncio.wait_for(reader.read(), timeout=2.0)
            writer.close()
            await asyncio.gather(*tasks, return_exceptions=True)
        server.close()
        self.assertIn("handshake", err.getvalue())

    def test_a_socket_that_another_daemon_listens_on_stays(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.sock"
            daemon = dm.CaptureDaemon(
                state_dir=Path(tmp) / "state", out_dir=Path(tmp) / "out", socket_path=path,
                certs_path=Path(tmp) / "certs.json", proxy_factory=_FakeProxy, ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser, no_http=True,
            )
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(path))
                server.listen()
                with self.assertRaisesRegex(RuntimeError, "another daemon"):
                    asyncio.run(daemon.start(start_mitm=False))
                self.assertTrue(path.exists())

    async def test_advertising_does_not_hold_up_the_relays(self) -> None:
        starting = threading.Event()
        release = threading.Event()
        stopped = threading.Event()

        class _SlowAdvertiser:
            def __init__(self, *_args: object) -> None:
                starting.set()
                release.wait(5.0)

            def stop(self) -> None:
                stopped.set()

        with tempfile.TemporaryDirectory() as tmp:
            daemon = dm.CaptureDaemon(
                state_dir=Path(tmp) / "state", out_dir=Path(tmp) / "out",
                socket_path=Path(tmp) / "s.sock", certs_path=Path(tmp) / "certs.json",
                proxy_factory=_FakeProxy, ssl_ctx=None, advertiser_factory=_SlowAdvertiser,
                no_http=True,
            )
            await daemon.start(start_mitm=False)
            adding = asyncio.create_task(
                daemon.dispatch({"cmd": "add", "shadow": {"name": "a", "upstream": "10.0.30.40"}})
            )
            self.assertTrue(await asyncio.to_thread(starting.wait, 5.0))
            self.assertFalse(adding.done())
            # Cancelled while it starts: the advertisement must not stay.
            adding.cancel()
            await asyncio.sleep(0.05)
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await adding
            self.assertTrue(stopped.is_set())
            shadow = {"name": "b", "upstream": "10.0.30.41", "device_id": "ab-cd"}
            self.assertTrue((await daemon.dispatch({"cmd": "add", "shadow": shadow}))["ok"])
            self.assertFalse(daemon.http_router._buffering)
            reply = await daemon.dispatch(
                {"cmd": "add", "shadow": {**shadow, "name": "c", "device_id": "abcd"}}
            )
            self.assertIn("'b' has this device id", reply["error"])
            await daemon.dispatch({"cmd": "remove", "name": "b"})

            # Cancelled when the advertiser has just started.
            stopped.clear()
            runtime = dm.ShadowRuntime(
                dm.ShadowConfig(name="d", upstream="10.0.30.42"), mock.Mock(), _FakeProxy, None,
                _SlowAdvertiser,
            )

            async def finish_then_cancel(starting: asyncio.Future) -> None:
                await starting
                raise asyncio.CancelledError

            with mock.patch.object(dm.asyncio, "shield", finish_then_cancel):
                with self.assertRaises(asyncio.CancelledError):
                    await runtime.start()
            self.assertTrue(await asyncio.to_thread(stopped.wait, 5.0))
            await daemon.stop()

    async def test_flows_are_kept_only_while_a_shadow_records_http(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "state").mkdir()
            dm.TargetStore(Path(tmp) / "state" / "targets.json").save(
                {
                    "a": dm.ShadowConfig(
                        name="a", upstream="10.0.30.40", capture_http=True, device_id="x"
                    ),
                    "b": dm.ShadowConfig(name="b", upstream="10.0.30.41", device_id="x"),
                }
            )
            daemon = dm.CaptureDaemon(
                state_dir=Path(tmp) / "state", out_dir=Path(tmp) / "out",
                socket_path=Path(tmp) / "s.sock", certs_path=Path(tmp) / "certs.json",
                proxy_factory=_FakeProxy, ssl_ctx=None, advertiser_factory=_FakeAdvertiser,
                no_http=True,
            )
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                await daemon.start(start_mitm=False)
            self.assertIn("same device id", err.getvalue())
            daemon.http_router.response(_fake_flow())
            self.assertGreater(daemon.http_router.ring_bytes, 0)
            await daemon.dispatch({"cmd": "remove", "name": "a"})
            self.assertEqual(daemon.http_router.ring_bytes, 0)
            daemon.http_router.response(_fake_flow())
            self.assertEqual(daemon.http_router.ring_bytes, 0)
            await daemon.stop()

    async def test_an_app_that_runs_after_a_refused_launch_keeps_its_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tracker = self._tracker(tmp, idle_timeout=0.05)
            tracker.on_connect(1, "10.0.10.1:1111")
            self._launch(tracker)
            tracker.cast_record(
                1, "device_to_sender", "receiver-0", "*",
                "urn:x-cast:com.google.cast.receiver", "string", {"type": "LAUNCH_ERROR"},
            )
            self._device_status(tracker, "APP1")
            tracker.on_connect(2, "10.0.10.2:2222")
            tracker.cast_record(
                2, "sender_to_device", "s2", "web-1", self.MEDIA, "string", {"type": "LOAD"}
            )
            tracker.on_disconnect(1)
            await asyncio.sleep(0.2)
            self.assertEqual(tracker.active_session_info["app_id"], "APP1")
            tracker.close_active()
            await tracker.wait_pending_merges()

    def test_websocket_messages_are_not_kept(self) -> None:
        flow = SimpleNamespace(websocket=SimpleNamespace(messages=[b"one"]))
        SessionHttpRouter().websocket_message(flow)
        self.assertEqual(flow.websocket.messages, [])

    def test_cut_off_and_many_part_gzip_bodies(self) -> None:
        import gzip

        from mitm_addon import _decompress_bounded, _read_body_for_log

        body = os.urandom(3000).hex().encode()
        msg = SimpleNamespace(
            headers={"content-encoding": "gzip"}, raw_content=gzip.compress(body)[:-100]
        )
        entry = _read_body_for_log(msg, "text/plain")
        self.assertTrue(entry["_truncated"])
        self.assertTrue(body.decode().startswith(entry["body"]))
        self.assertGreater(len(entry["body"]), 2048)

        # Only responses can be endless.
        request = SimpleNamespace(headers={}, raw_content=b'{"event": 1}\n{"event": 2}\n')
        self.assertEqual(
            _read_body_for_log(request, "application/x-ndjson"), '{"event": 1}\n{"event": 2}\n'
        )

        many = gzip.compress(b"") * 13_000
        with mock.patch("mitm_addon.zlib.decompressobj", wraps=zlib.decompressobj) as members:
            self.assertEqual(_decompress_bounded(many, "gzip", 1024), (b"", True))
        self.assertLess(members.call_count, 1000)

    def test_console_shows_no_cast_payload_content(self) -> None:
        import capture as cap

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for payload in ("s3cret", ["auth", "s3cret"], {"type": {"t": "s3cret"}}):
                cap._print_cast_frame("->", "urn:x-cast:app", payload)
            cap._print_cast_frame("->", "urn:x-cast:app", {"type": "LOAD", "t": "s3cret"})
            cap._print_cast_frame("->", "urn:x-cast:app", {"_decoded": "AuthChallenge", "x": 1})
        self.assertNotIn("s3cret", out.getvalue())
        self.assertIn("LOAD", out.getvalue())
        self.assertRegex(out.getvalue(), r"AuthChallenge\s*\n")

    def test_event_streams_reach_the_app_at_once(self) -> None:
        for content_type in ("text/event-stream", "application/x-ndjson; charset=utf-8"):
            flow = SimpleNamespace(
                response=SimpleNamespace(headers={"content-type": content_type}, stream=False)
            )
            SessionHttpRouter().responseheaders(flow)
            self.assertTrue(flow.response.stream, content_type)

    def test_hls_playlists_are_recorded_as_text(self) -> None:
        for content_type in (
            "application/vnd.apple.mpegurl",
            "application/x-mpegURL",
            "audio/mpegurl",
            "application/dash+xml",
        ):
            flow = SimpleNamespace(
                response=SimpleNamespace(headers={"content-type": content_type}, stream=False)
            )
            SessionHttpRouter().responseheaders(flow)
            self.assertFalse(flow.response.stream, content_type)


class TestCastPayloadDecodingAndConnectDowngrade(unittest.TestCase):
    def test_rewrite_connect_strips_protocol_version_only_on_connect(self) -> None:
        import capture as cap

        vc = cap.load_primitives()
        events: list[tuple[str, dict[str, object]]] = []
        proxy = cap.CastProxy(mock.Mock(), "10.0.30.40", 8009)
        proxy._meta = lambda ev, **fields: events.append((ev, fields))  # type: ignore[method-assign]

        def _make_msg(ns: str, payload: dict[str, object]) -> object:
            return vc.CastMessage(
                protocol_version=0,
                source_id="sender-1",
                destination_id="receiver-0",
                namespace=ns,
                payload_type=vc.PayloadType.STRING,
                payload_utf8=json.dumps(payload),
                payload_binary=None,
            )

        connect_v3 = _make_msg(
            "urn:x-cast:com.google.cast.tp.connection",
            {
                "type": "CONNECT",
                "protocolVersion": 3,
                "origin": {"package": "com.audible.application"},
                "userAgent": "Android CastSDK",
                "senderInfo": {"model": "SM-S936U"},
            },
        )
        out = proxy._rewrite_connect(7, connect_v3)
        parsed = json.loads(out.payload_utf8)
        self.assertNotIn("protocolVersion", parsed)
        self.assertEqual(parsed["type"], "CONNECT")
        self.assertEqual(parsed["origin"], {"package": "com.audible.application"})
        self.assertEqual(parsed["userAgent"], "Android CastSDK")
        self.assertEqual(parsed["senderInfo"], {"model": "SM-S936U"})
        self.assertEqual(
            events,
            [
                (
                    "connect_protocol_downgraded",
                    {"connection_id": 7, "original_protocol_version": 3},
                )
            ],
        )

        # CONNECT without protocolVersion and CLOSE are untouched.
        connect_plain = _make_msg(
            "urn:x-cast:com.google.cast.tp.connection",
            {"type": "CONNECT", "origin": {}},
        )
        self.assertIs(proxy._rewrite_connect(8, connect_plain), connect_plain)
        close_msg = _make_msg(
            "urn:x-cast:com.google.cast.tp.connection",
            {"type": "CLOSE", "protocolVersion": 3},
        )
        self.assertIs(proxy._rewrite_connect(9, close_msg), close_msg)
        self.assertEqual(len(events), 1)

    def test_decode_cast_frame_handles_fallback_binary_payloads(self) -> None:
        import gzip
        import zlib
        import capture as cap

        vc = cap.load_primitives()

        def _make_bin(ns: str, data: bytes, payload_type: object = None) -> object:
            return vc.CastMessage(
                protocol_version=0,
                source_id="s",
                destination_id="d",
                namespace=ns,
                payload_type=vc.PayloadType.STRING if payload_type is None else payload_type,
                payload_utf8=None,
                payload_binary=data,
            )

        raw_json = b'{"type":"MEDIA_STATUS","status":[]}'
        pt, payload = cap._decode_cast_frame(
            _make_bin("urn:x-cast:com.google.cast.media", raw_json)
        )
        self.assertEqual(pt, "string")
        self.assertEqual(payload, {"type": "MEDIA_STATUS", "status": []})

        pt, payload = cap._decode_cast_frame(
            _make_bin("urn:x-cast:com.google.cast.media", gzip.compress(raw_json))
        )
        self.assertEqual(payload, {"type": "MEDIA_STATUS", "status": []})

        pt, payload = cap._decode_cast_frame(
            _make_bin("urn:x-cast:com.google.cast.media", zlib.compress(raw_json))
        )
        self.assertEqual(payload, {"type": "MEDIA_STATUS", "status": []})

        # The normal shape: frames typed BINARY.
        for data in (raw_json, gzip.compress(raw_json)):
            pt, payload = cap._decode_cast_frame(
                _make_bin("urn:x-cast:com.google.cast.media", data, vc.PayloadType.BINARY)
            )
            self.assertEqual(pt, "binary")
            self.assertEqual(payload, {"type": "MEDIA_STATUS", "status": []})

        opaque = bytes(range(200, 240))
        pt, payload = cap._decode_cast_frame(
            _make_bin("urn:x-cast:com.google.cast.media", opaque)
        )
        self.assertEqual(
            payload,
            {"_binary_len": len(opaque), "_binary_hex_prefix": opaque[:32].hex()},
        )

        # Oversized gzip bomb must NOT be returned as decompressed text.
        bomb = gzip.compress(b"A" * (1024 * 1024 + 64))
        _pt, payload = cap._decode_cast_frame(
            _make_bin("urn:x-cast:com.google.cast.media", bomb)
        )
        self.assertIn("_binary_len", payload)
        self.assertNotIn("A" * 32, json.dumps(payload))

        # DeviceAuth binary frames must never go through raw fallback decoding.
        auth_msg = _make_bin(
            "urn:x-cast:com.google.cast.tp.deviceauth",
            b'{"secret":"never-leak"}',
            payload_type=vc.PayloadType.BINARY,
        )
        _pt, auth_payload = cap._decode_cast_frame(auth_msg)
        self.assertNotIn("never-leak", json.dumps(auth_payload))

    @staticmethod
    def _encode_varint(val: int) -> bytes:
        out = bytearray()
        while True:
            b = val & 0x7F
            val >>= 7
            if val:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    @classmethod
    def _pb_varint(cls, field_num: int, val: int) -> bytes:
        return cls._encode_varint((field_num << 3) | 0) + cls._encode_varint(val)

    @classmethod
    def _pb_bytes(cls, field_num: int, data: bytes) -> bytes:
        return cls._encode_varint((field_num << 3) | 2) + cls._encode_varint(len(data)) + data

    @classmethod
    def _build_raw_cast_frame(
        cls,
        *,
        protocol_version: int = 0,
        source_id: str = "sender-1",
        destination_id: str = "receiver-0",
        namespace: str = "urn:x-cast:com.google.cast.media",
        payload_type: int = 0,
        extra: bytes = b"",
    ) -> bytes:
        import struct

        body = (
            cls._pb_varint(1, protocol_version)
            + cls._pb_bytes(2, source_id.encode("utf-8"))
            + cls._pb_bytes(3, destination_id.encode("utf-8"))
            + cls._pb_bytes(4, namespace.encode("utf-8"))
            + cls._pb_varint(5, payload_type)
            + extra
        )
        return struct.pack(">I", len(body)) + body

    def test_unknown_fields_share_one_decompression_limit(self) -> None:
        import zlib

        import capture as cap

        vc = cap.load_primitives()
        part = zlib.compress(b"A" * (400 * 1024))
        frame = self._build_raw_cast_frame(
            namespace="urn:x-cast:com.google.cast.media",
            payload_type=2,
            extra=b"".join(self._pb_bytes(field, part) for field in range(8, 15)),
        )
        _pt, payload = cap._decode_cast_frame(vc.try_parse_frame(frame).message, raw_frame=frame)
        self.assertLessEqual(len(json.dumps(payload)), 1024 * 1024 + 2048)

    def test_decode_cast_frame_raw_protobuf_fallback(self) -> None:
        import gzip
        import capture as cap

        vc = cap.load_primitives()

        # Unknown field 10 containing UTF-8 JSON with unknown payload_type=2.
        json_bytes = b'{"type":"LOAD","requestId":42}'
        frame_json = self._build_raw_cast_frame(
            payload_type=2,
            extra=self._pb_bytes(10, json_bytes),
        )
        parsed = vc.try_parse_frame(frame_json)
        self.assertIsNotNone(parsed)
        pt, payload = cap._decode_cast_frame(parsed.message, raw_frame=frame_json)
        self.assertEqual(pt, "unknown(2)")
        self.assertEqual(payload, {"type": "LOAD", "requestId": 42})

        # Unknown field 10 containing gzipped JSON with payload_type=2.
        frame_gz = self._build_raw_cast_frame(
            payload_type=2,
            extra=self._pb_bytes(10, gzip.compress(json_bytes)),
        )
        parsed_gz = vc.try_parse_frame(frame_gz)
        self.assertIsNotNone(parsed_gz)
        pt, payload = cap._decode_cast_frame(parsed_gz.message, raw_frame=frame_gz)
        self.assertEqual(pt, "unknown(2)")
        self.assertEqual(payload, {"type": "LOAD", "requestId": 42})

        # Unknown opaque binary field + varint field + non-zero protocol_version + unknown payload_type.
        opaque = bytes(range(100, 150))
        frame_diag = self._build_raw_cast_frame(
            protocol_version=2,
            payload_type=3,
            extra=self._pb_bytes(8, opaque) + self._pb_varint(9, 77),
        )
        parsed_diag = vc.try_parse_frame(frame_diag)
        self.assertIsNotNone(parsed_diag)
        pt, payload = cap._decode_cast_frame(parsed_diag.message, raw_frame=frame_diag)
        self.assertEqual(pt, "unknown(3)")
        self.assertEqual(payload["_raw_proto_version"], 2)
        self.assertEqual(payload["_raw_payload_type"], 3)
        self.assertEqual(payload["_unknown_fields"]["9"], 77)
        self.assertEqual(payload["_unknown_fields"]["8"]["_binary_len"], len(opaque))
        self.assertEqual(len(payload["_unknown_fields"]["8"]["_binary_hex_prefix"]), 64)
        self.assertEqual(
            payload["_unknown_fields"]["8"]["_binary_hex_prefix"], opaque[:32].hex()
        )

        # Single unknown opaque binary field still wraps in _unknown_fields (not treated as JSON).
        frame_opaque_only = self._build_raw_cast_frame(
            payload_type=0,
            extra=self._pb_bytes(8, opaque),
        )
        parsed_opaque = vc.try_parse_frame(frame_opaque_only)
        self.assertIsNotNone(parsed_opaque)
        pt, payload = cap._decode_cast_frame(parsed_opaque.message, raw_frame=frame_opaque_only)
        self.assertEqual(pt, "string")
        self.assertEqual(
            payload,
            {
                "_unknown_fields": {
                    "8": {
                        "_binary_len": len(opaque),
                        "_binary_hex_prefix": opaque[:32].hex(),
                    }
                }
            },
        )

        # DEVICE_AUTH frames must never expose raw unknown fields through the fallback scanner.
        frame_auth = self._build_raw_cast_frame(
            namespace="urn:x-cast:com.google.cast.tp.deviceauth",
            payload_type=2,
            extra=self._pb_bytes(8, b'{"secret":"never-leak-raw"}'),
        )
        parsed_auth = vc.try_parse_frame(frame_auth)
        self.assertIsNotNone(parsed_auth)
        _pt, auth_payload = cap._decode_cast_frame(parsed_auth.message, raw_frame=frame_auth)
        self.assertNotIn("never-leak-raw", json.dumps(auth_payload))

    def test_proxy_preserves_raw_frames_unless_rewritten(self) -> None:
        import capture as cap

        vc = cap.load_primitives()

        class _FakeWriter:
            def __init__(self) -> None:
                self.writes: list[bytes] = []

            def write(self, data: bytes) -> None:
                self.writes.append(data)

            async def drain(self) -> None:
                return None

            def get_extra_info(self, _name: str) -> None:
                return None

        async def _run() -> None:
            # Frame with unknown field 8 (must pass through bit-for-bit in both directions).
            raw_ext = self._build_raw_cast_frame(
                namespace="urn:x-cast:com.google.cast.media",
                payload_type=2,
                extra=self._pb_bytes(8, b'{"type":"MEDIA_STATUS","ext":true}'),
            )
            # Rewritten CONNECT frame (sender -> upstream).
            connect_frame = vc.serialize_frame(
                vc.CastMessage(
                    protocol_version=0,
                    source_id="sender-1",
                    destination_id="receiver-0",
                    namespace="urn:x-cast:com.google.cast.tp.connection",
                    payload_type=vc.PayloadType.STRING,
                    payload_utf8=json.dumps({"type": "CONNECT", "protocolVersion": 3}),
                    payload_binary=None,
                )
            )
            # Rewritten DEVICE_INFO frame (upstream -> sender).
            devinfo_frame = vc.serialize_frame(
                vc.CastMessage(
                    protocol_version=0,
                    source_id="receiver-0",
                    destination_id="sender-1",
                    namespace="urn:x-cast:com.google.cast.receiver.discovery",
                    payload_type=vc.PayloadType.STRING,
                    payload_utf8=json.dumps({"type": "DEVICE_INFO", "friendlyName": "old"}),
                    payload_binary=None,
                )
            )

            # A device auth challenge that the bundle cannot decode gets no reply.
            auth_frame = vc.serialize_frame(
                vc.CastMessage(
                    protocol_version=0,
                    source_id="sender-1",
                    destination_id="receiver-0",
                    namespace="urn:x-cast:com.google.cast.tp.deviceauth",
                    payload_type=vc.PayloadType.BINARY,
                    payload_utf8=None,
                    payload_binary=b"\xff",
                )
            )

            proxy = cap.CastProxy(
                SimpleNamespace(device_auth_reply=mock.AsyncMock(return_value=None)),
                "10.0.30.40",
                8009,
                device_info={"friendlyName": "onn [capture]"},
            )

            s_reader = asyncio.StreamReader()
            s_reader.feed_data(auth_frame + raw_ext + connect_frame)
            s_reader.feed_eof()
            s_writer = _FakeWriter()
            up_writer = _FakeWriter()
            await proxy._sender_to_upstream(1, s_reader, s_writer, up_writer)

            self.assertEqual(s_writer.writes, [])
            self.assertEqual(len(up_writer.writes), 2)
            self.assertEqual(up_writer.writes[0], raw_ext)
            rewritten_connect = vc.try_parse_frame(up_writer.writes[1])
            self.assertIsNotNone(rewritten_connect)
            self.assertEqual(
                json.loads(rewritten_connect.message.payload_utf8),
                {"type": "CONNECT"},
            )

            u_reader = asyncio.StreamReader()
            u_reader.feed_data(raw_ext + devinfo_frame)
            u_reader.feed_eof()
            s_writer_2 = _FakeWriter()
            await proxy._upstream_to_sender(2, u_reader, s_writer_2)

            self.assertEqual(len(s_writer_2.writes), 2)
            self.assertEqual(s_writer_2.writes[0], raw_ext)
            rewritten_devinfo = vc.try_parse_frame(s_writer_2.writes[1])
            self.assertIsNotNone(rewritten_devinfo)
            self.assertEqual(
                json.loads(rewritten_devinfo.message.payload_utf8)["friendlyName"],
                "onn [capture]",
            )

        asyncio.run(_run())


class TestWave1Regressions(unittest.TestCase):
    def test_rotation_cap_probe_receiver_status_does_not_cancel_idle_close(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                shadow = dm.ShadowConfig(name="onn", upstream="10.0.30.40")
                tracker = dm.SessionTracker(shadow, Path(tmp), idle_timeout=10.0)
                tracker._can_rotate = lambda: False  # type: ignore[method-assign]
                tracker.on_connect(1, "10.0.10.50:12345")
                tracker.cast_record(
                    1,
                    "sender_to_device",
                    "sender-0",
                    "receiver-0",
                    dm.RECEIVER_NAMESPACE,
                    "string",
                    {"type": "LAUNCH", "appId": "APP1"},
                )
                tracker.cast_record(
                    1,
                    "device_to_sender",
                    "receiver-0",
                    "sender-0",
                    dm.RECEIVER_NAMESPACE,
                    "string",
                    {
                        "type": "RECEIVER_STATUS",
                        "status": {"applications": [{"appId": "APP1", "sessionId": "s1"}]},
                    },
                )
                tracker.cast_record(
                    1,
                    "sender_to_device",
                    "sender-0",
                    "receiver-0",
                    dm.RECEIVER_NAMESPACE,
                    "string",
                    {"type": "STOP", "sessionId": "s1"},
                )
                self.assertIsNotNone(tracker._idle_handle)
                tracker.on_connect(99, "10.0.10.99:54321")
                tracker.cast_record(
                    99,
                    "device_to_sender",
                    "receiver-0",
                    "sender-99",
                    dm.RECEIVER_NAMESPACE,
                    "string",
                    {
                        "type": "RECEIVER_STATUS",
                        "status": {"applications": [{"appId": "APP2", "sessionId": "s2"}]},
                    },
                )
                self.assertNotIn(99, tracker._session_conn_ids)
                self.assertIsNotNone(tracker._idle_handle)
                tracker.close_active()
                await tracker.wait_pending_merges()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import asyncio
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import daemon as dm  # noqa: E402
from mitm_addon import SessionHttpRouter  # noqa: E402


def _fake_flow(
    url: str = "https://api.audible.com/1.0/content/B001/licenserequest",
    method: str = "POST",
    status: int = 200,
    peer_ip: str = "10.0.0.1",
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
            get_content=lambda: b'{"ok":true}',
        ),
        response=SimpleNamespace(
            status_code=status,
            headers={"content-type": "application/json"},
            get_content=lambda: b'{"result":"ok"}',
        ),
    )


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

    def test_validation_and_parse_upstream(self) -> None:
        self.assertEqual(dm.parse_upstream_spec("10.0.30.40"), ("10.0.30.40", 8009))
        self.assertEqual(dm.parse_upstream_spec("10.0.30.40:8012"), ("10.0.30.40", 8012))
        self.assertEqual(dm.parse_upstream_spec("[::1]:8009"), ("::1", 8009))
        for bad_name in ("", "../escape", "has space", "-dash"):
            with self.assertRaises(ValueError):
                dm.validate_shadow_name(bad_name)
        with self.assertRaises(ValueError):
            dm.parse_upstream_spec("10.0.30.40:70000")

    def test_render_systemd_unit(self) -> None:
        unit = dm.render_systemd_unit(
            capture_dir=Path("/opt/vibecast/tools/capture"),
            certs_path=Path("/root/.vibecast/certs.json"),
            state_dir=Path("/root/.vibecast/capture"),
            wg_port=51820,
        )
        self.assertIn("WorkingDirectory=/opt/vibecast/tools/capture", unit)
        self.assertIn("capture.py daemon", unit)
        self.assertIn("--wg-port 51820", unit)
        self.assertIn("Restart=on-failure", unit)

    def test_mitmproxy_options_instantiates(self) -> None:
        from mitmproxy import options

        opts = options.Options(
            mode=["wireguard@51820"],
            ignore_hosts=list(dm.DEFAULT_IGNORE_HOSTS),
        )
        self.assertEqual(opts.mode, ["wireguard@51820"])
        self.assertEqual(len(opts.ignore_hosts), len(dm.DEFAULT_IGNORE_HOSTS))


class TestSessionHttpRouterAndTracker(unittest.TestCase):
    def test_http_router_idle_ring_buffer_and_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            router = SessionHttpRouter(ring_seconds=15.0, max_buffered=10)
            http_path = Path(tmp) / "http.jsonl"

            # Idle flows stay in memory only.
            router.response(_fake_flow(peer_ip="10.0.0.1"))
            router.response(_fake_flow(peer_ip="10.0.0.2"))
            self.assertFalse(http_path.exists())

            flushed = router.attach("s1", http_path, client_ip="10.0.0.1")
            self.assertEqual(flushed, 1)

            # Live matching flow written; non-matching flow ignored.
            router.response(_fake_flow(url="https://cdn.example/a.mp4", peer_ip="10.0.0.1"))
            router.response(_fake_flow(url="https://cdn.example/b.mp4", peer_ip="10.0.0.2"))
            total = router.detach("s1")
            self.assertEqual(total, 2)

            # After detach, no more writes.
            router.response(_fake_flow(url="https://cdn.example/c.mp4", peer_ip="10.0.0.1"))
            lines = [json.loads(line) for line in http_path.read_text().splitlines()]
            self.assertEqual([r["seq"] for r in lines], [1, 2])
            self.assertIn("licenserequest", lines[0]["url"])
            self.assertIn("a.mp4", lines[1]["url"])

    def test_session_tracker_filters_probes_and_rotates_on_launch(self) -> None:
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

            # Routine LAN probes must NOT materialize a session directory.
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
            tracker.cast_record(
                1,
                "device_to_sender",
                "receiver-0",
                "sender-0",
                "urn:x-cast:com.google.cast.tp.heartbeat",
                "string",
                {"type": "PONG"},
            )
            self.assertIsNone(tracker.active_session_info)
            self.assertFalse(out_dir.exists())

            # Buffered pre-launch HTTP flow.
            router.response(_fake_flow(peer_ip="10.0.0.1"))

            # LAUNCH materializes session and flushes buffered Cast + HTTP.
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
            self.assertIsNotNone(info1)
            assert info1 is not None
            self.assertEqual(info1["app_id"], "25456794")
            self.assertTrue(info1["http_attached"])
            dir1 = Path(info1["directory"])
            self.assertIn("_onn_25456794", dir1.name)

            # Launching a different app closes session 1 and opens session 2.
            tracker.cast_record(
                1,
                "sender_to_device",
                "sender-0",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                "string",
                {"type": "LAUNCH", "appId": "CC32E753"},
            )
            info2 = tracker.active_session_info
            self.assertIsNotNone(info2)
            assert info2 is not None
            self.assertEqual(info2["app_id"], "CC32E753")

            meta1 = json.loads((dir1 / "meta.json").read_text())
            self.assertEqual(meta1["app_id"], "25456794")
            self.assertEqual(meta1["http_count"], 1)
            self.assertGreaterEqual(meta1["cast_count"], 4)
            timeline1 = [json.loads(line) for line in (dir1 / "timeline.jsonl").read_text().splitlines()]
            layers = {r["layer"] for r in timeline1}
            self.assertIn("cast", layers)
            self.assertIn("http", layers)
            timestamps = [r["ts_unix_ms"] for r in timeline1]
            self.assertEqual(timestamps, sorted(timestamps))

            tracker.close_active()

    def test_merge_session_tie_breaks_cast_before_http(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp)
            (sdir / "http.jsonl").write_text(
                json.dumps({"layer": "http", "ts_unix_ms": 1000, "seq": 1}) + "\n",
                encoding="utf-8",
            )
            (sdir / "cast.jsonl").write_text(
                json.dumps({"layer": "cast", "ts_unix_ms": 1000, "seq": 1}) + "\n",
                encoding="utf-8",
            )
            out = dm.merge_session(sdir)
            rows = [json.loads(line) for line in out.read_text().splitlines()]
            self.assertEqual([r["layer"] for r in rows], ["cast", "http"])


class TestCaptureDaemonRpc(unittest.IsolatedAsyncioTestCase):
    async def test_daemon_rpc_lifecycle_and_reload(self) -> None:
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
                tunnel_status_fn=lambda: {"tunnel": "wg_mitm", "adb_reachable": False, "up": False},
            )
            await daemon1.start(start_mitm=False)
            try:
                # Starting a second daemon on the same live socket must fail.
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

                add_resp = await asyncio.to_thread(
                    dm.rpc_call,
                    sock_path,
                    {
                        "cmd": "add",
                        "shadow": {
                            "name": "onn",
                            "upstream": "10.0.30.40",
                            "model": "Chromecast",
                            "capture_http": True,
                        },
                    },
                )
                self.assertTrue(add_resp["ok"])
                self.assertGreater(add_resp["shadow"]["listen_port"], 0)

                # Duplicate rejected.
                dup_resp = await asyncio.to_thread(
                    dm.rpc_call,
                    sock_path,
                    {"cmd": "add", "shadow": {"name": "onn", "upstream": "10.0.30.40"}},
                )
                self.assertFalse(dup_resp["ok"])

                list_resp = await asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "list"})
                self.assertEqual([s["name"] for s in list_resp["shadows"]], ["onn"])

                status_resp = await asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "status"})
                self.assertTrue(status_resp["ok"])
                self.assertEqual(status_resp["shadow_count"], 1)
                self.assertFalse(status_resp["http_enabled"])
            finally:
                await daemon1.stop()

            # Restarting reloads persisted shadow from targets.json.
            daemon2 = dm.CaptureDaemon(
                state_dir=state_dir,
                out_dir=out_dir,
                socket_path=sock_path,
                certs_path=certs_path,
                proxy_factory=_FakeProxy,
                ssl_ctx=None,
                advertiser_factory=_FakeAdvertiser,
                no_http=True,
            )
            await daemon2.start(start_mitm=False)
            try:
                list_resp = await asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "list"})
                self.assertEqual([s["name"] for s in list_resp["shadows"]], ["onn"])

                rem_resp = await asyncio.to_thread(
                    dm.rpc_call, sock_path, {"cmd": "remove", "name": "onn"}
                )
                self.assertTrue(rem_resp["ok"])
                self.assertEqual(rem_resp["removed"], "onn")

                list_after = await asyncio.to_thread(dm.rpc_call, sock_path, {"cmd": "list"})
                self.assertEqual(list_after["shadows"], [])
            finally:
                await daemon2.stop()
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

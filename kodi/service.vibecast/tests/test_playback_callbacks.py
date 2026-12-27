import queue
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

from kodi_stubs import websocket, xbmc, xbmcgui
from service import CLOSE_CODE_REJECTED, VibecastMonitor, VibecastPlayer, VibecastService


class RecordingService:
    def __init__(self):
        self.callbacks = []

    def on_av_started(self):
        self.callbacks.append("av_started")

    def on_item_opened(self):
        self.callbacks.append("item_opened")


class RecordingPlayer:
    def __init__(self):
        self.calls = []
        self.position = 10.0
        self.file = "http://a.example/new.mpd"

    def getPlayingFile(self):
        return self.file

    def isPlaying(self):
        return True

    def seekTime(self, position):
        self.calls.append(("seekTime", position))
        self.position = position

    def pause(self):
        self.calls.append(("pause",))

    def getTime(self):
        return self.position

    def getTotalTime(self):
        return 120.0


class PlaybackCallbackTests(unittest.TestCase):
    def test_startup_is_forwarded_only_when_av_is_ready(self):
        service = RecordingService()
        player = VibecastPlayer(service)

        player.onPlayBackStarted()
        self.assertEqual(service.callbacks, ["item_opened"])

        player.onAVStarted()
        self.assertEqual(service.callbacks, ["item_opened", "av_started"])

    def _make_service(self, *, is_paused):
        svc = object.__new__(VibecastService)
        svc._init_state()
        svc._config = types.SimpleNamespace(debug_logging=False)
        svc._player = RecordingPlayer()
        svc._active_session_id = "sess-1"
        svc._active_load_id = 1
        svc._newest_url = "http://a.example/new.mpd"
        svc._newest_started = True
        svc._is_paused = is_paused
        svc._state_hint = "PAUSED" if is_paused else "PLAYING"
        svc._last_known_time = 10.0
        svc._last_known_duration = 120.0
        svc._next_state_report_at = float("inf")
        svc._ws_connected = True
        svc.reports = []
        svc._send_payload = lambda payload: svc.reports.append(payload)
        svc._json_rpc = lambda *_args: None
        return svc

    def test_superseded_connection_is_not_reopened(self):
        svc = self._make_service(is_paused=False)
        svc._stop_event = threading.Event()
        svc._superseded = False
        svc._config.ws_url = "ws://test/player"
        svc._config.ping_interval = 20.0
        svc._config.ping_timeout = 10.0
        svc._config.reconnect_seconds = 0.0
        closes = [1006, 4001, 1000]
        origins_suppressed = []

        class ClosingApp:
            def __init__(self, _url, on_close, **_callbacks):
                self._on_close = on_close

            def run_forever(self, **options):
                origins_suppressed.append(options.get("suppress_origin"))
                status = closes.pop(0)
                if status == 1000:
                    svc._stop_event.set()
                self._on_close(self, status, "")

        original = websocket.WebSocketApp
        websocket.WebSocketApp = ClosingApp
        try:
            svc._ws_loop()
        finally:
            websocket.WebSocketApp = original

        self.assertEqual(closes, [1000])
        self.assertEqual(origins_suppressed, [True, True])

    def test_rejected_connection_is_not_reopened(self):
        svc = self._make_service(is_paused=False)
        svc._stop_event = threading.Event()
        svc._superseded = False
        svc._config.ws_url = "ws://test/player"
        svc._config.ping_interval = 20.0
        svc._config.ping_timeout = 10.0
        svc._config.reconnect_seconds = 0.0
        closes = [CLOSE_CODE_REJECTED, 1000]

        class ClosingApp:
            def __init__(self, _url, on_close, **_callbacks):
                self._on_close = on_close

            def run_forever(self, **_options):
                status = closes.pop(0)
                if status == 1000:
                    svc._stop_event.set()
                self._on_close(self, status, "invalid player auth token")

        original = websocket.WebSocketApp
        websocket.WebSocketApp = ClosingApp
        try:
            svc._ws_loop()
        finally:
            websocket.WebSocketApp = original

        self.assertEqual(closes, [1000])
        self.assertTrue(svc._superseded)

    def _connected_service(self):
        svc = self._make_service(is_paused=False)
        svc._config.host = "tv.local"
        svc._config.port = 8010
        svc._connection_state = "connected"
        svc._settings_catalog = mock.Mock()
        svc._refresh_settings_dialog = lambda: None
        svc._player.stop = lambda: svc._player.calls.append(("stop",))
        return svc

    def test_rejected_close_code_disconnects_and_notifies_reason(self):
        svc = self._connected_service()
        notices = []
        svc._notify = lambda message, _icon: notices.append(message)
        with (
            mock.patch("service.log"),
            mock.patch.object(xbmc, "LOGERROR", 4, create=True),
        ):
            svc._handle_ws_close_event(
                CLOSE_CODE_REJECTED, "invalid player auth token", "tv.local:8010"
            )
        self.assertEqual(svc._connection_state, "disconnected")
        self.assertIn(("stop",), svc._player.calls)
        self.assertTrue(
            any("invalid player auth token" in msg for msg in notices),
            notices,
        )

    def test_player_stops_when_its_receiver_is_gone(self):
        for status_code in (4001, 1006, None):
            with self.subTest(status_code=status_code):
                svc = self._connected_service()
                notices = []
                svc._notify = lambda message, _icon: notices.append(message)

                with (
                    mock.patch("service.log"),
                    mock.patch.object(xbmc, "LOGERROR", 4, create=True),
                    mock.patch.object(xbmc, "LOGWARNING", 3, create=True),
                ):
                    svc._handle_ws_close_event(status_code, "", "tv.local:8010")

                self.assertEqual(svc._player.calls, [("stop",)])
                self.assertEqual(len(notices), 1)

    def test_changed_settings_take_effect(self):
        for changes, reconnects in (
            ({"ws_url": "ws://new/player"}, True),
            ({"player_name": "Den"}, True),
            ({"show_notifications": False}, False),
        ):
            with self.subTest(changes=changes):
                svc = self._make_service(is_paused=False)
                old = {"ws_url": "ws://old/player", "player_name": "Kodi"}
                svc._config = types.SimpleNamespace(**old)
                new = types.SimpleNamespace(**{**old, **changes})
                svc._build_register_frame = lambda: {"name": svc._config.player_name}
                svc._ws = mock.Mock()
                svc._superseded = False
                svc._screen = (1920, 1080)
                with (
                    mock.patch("service.log"),
                    mock.patch("service.xbmcaddon.Addon"),
                    mock.patch("service.ServiceConfig.from_addon", return_value=new),
                ):
                    VibecastMonitor(svc).onSettingsChanged()
                    svc._handle_command(svc._command_queue.get_nowait())
                self.assertIs(svc._config, new)
                self.assertEqual(svc._ws.close.called, reconnects)

    def test_playback_display_mode_is_not_a_changed_setting(self):
        svc = VibecastService.__new__(VibecastService)
        addon = mock.Mock()
        addon.getSettingString.return_value = ""
        addon.getSettingBool.return_value = False
        with (
            mock.patch("service.xbmcaddon.Addon", return_value=addon),
            mock.patch.object(VibecastService, "_ensure_player_id", return_value="id"),
            mock.patch("service.log"),
            mock.patch("service._detect_platform", return_value="linux"),
            mock.patch("service._detect_resolution", return_value=(1920, 1080)) as detect,
        ):
            svc.__init__()
            svc._ws = mock.Mock()
            detect.return_value = (3840, 2160)
            svc._reload_config()
        svc._ws.close.assert_not_called()

    def test_changed_address_reconnects_after_another_player_took_over(self):
        svc = self._make_service(is_paused=False)
        svc._config = types.SimpleNamespace(ws_url="ws://old/player")
        svc._build_register_frame = dict
        svc._screen = (1920, 1080)
        svc._superseded = True
        svc._ws_thread = mock.Mock()
        svc._start_ws_thread = mock.Mock()
        new = types.SimpleNamespace(ws_url="ws://new/player")
        with (
            mock.patch("service.log"),
            mock.patch("service.xbmcaddon.Addon"),
            mock.patch("service.ServiceConfig.from_addon", return_value=new),
        ):
            svc._reload_config()
        svc._start_ws_thread.assert_called_once()
        self.assertFalse(svc._superseded)

    def test_invalid_host_does_not_end_the_websocket_thread(self):
        svc = self._make_service(is_paused=False)
        svc._stop_event = threading.Event()
        svc._superseded = False
        svc._config.ws_url = "ws://bad/player"
        svc._config.ping_interval = 20.0
        svc._config.ping_timeout = 10.0
        svc._config.reconnect_seconds = 0.0
        attempts = []

        class FailingApp:
            def __init__(self, _url, **_callbacks):
                pass

            def run_forever(self, **_options):
                attempts.append(1)
                if len(attempts) == 2:
                    svc._stop_event.set()
                raise ValueError("Port could not be cast to integer value")

        with (
            mock.patch.object(websocket, "WebSocketApp", FailingApp),
            mock.patch.object(websocket, "WebSocketException", ConnectionError),
            mock.patch("service.log"),
            mock.patch.object(xbmc, "LOGWARNING", 3, create=True),
        ):
            svc._ws_loop()
        self.assertEqual(len(attempts), 2)

    def test_seek_after_pause_is_applied(self):
        svc = self._make_service(is_paused=False)
        svc._handle_pause({"sessionId": "sess-1"})
        svc._handle_seek({"sessionId": "sess-1", "position": 55.0})
        svc.on_playback_paused()
        svc._deferred_seek_apply_at = 0.0
        svc._process_deferred_seek()
        self.assertIn(("seekTime", 55.0), svc._player.calls)

    def test_seek_when_playback_just_ended_does_not_raise(self):
        svc = self._make_service(is_paused=False)
        svc._handle_seek({"sessionId": "sess-1", "position": 55.0})
        svc._deferred_seek_apply_at = 0.0
        svc._player.seekTime = mock.Mock(side_effect=RuntimeError("not playing"))
        with mock.patch("service.log"), mock.patch.object(xbmc, "LOGDEBUG", 0, create=True):
            svc._process_deferred_seek()
        self.assertIsNone(svc._deferred_seek_position)

    def test_item_started_on_kodi_ends_the_cast(self):
        svc = self._make_service(is_paused=False)
        svc._handle_seek({"sessionId": "sess-1", "position": 1500.0})
        svc._deferred_seek_apply_at = 0.0
        svc._tick()
        svc._handle_pause({"sessionId": "sess-1"})
        svc._player.calls.clear()
        svc.reports.clear()

        svc._player.file = "/home/films/a.mkv"
        svc.on_item_opened()
        svc.on_av_started()
        svc._handle_stop({"sessionId": "sess-1"})

        self.assertEqual(svc._player.calls, [])
        [report] = svc.reports
        self.assertEqual((report["playerState"], report["idleReason"]), ("IDLE", "CANCELLED"))
        self.assertIsNone(svc._active_session_id)

    def test_film_started_while_a_cast_item_opens_ends_the_cast(self):
        svc = self._make_service(is_paused=False)
        self._load_over_playing_item(svc)
        svc.on_playback_stopped()
        svc._player.file = "/home/films/a.mkv"
        svc.on_item_opened()
        svc.on_av_started()
        self.assertEqual(svc.reports[-1]["playerState"], "IDLE")
        self.assertIsNone(svc._active_session_id)

    def test_opening_item_is_reported_at_its_start_position(self):
        svc = self._make_service(is_paused=False)
        # Kodi says that it plays while it still opens the item.
        svc._player.position = 0.0
        svc._newest_started = False
        svc._state_hint = "BUFFERING"
        svc._pending_seek = svc._last_known_time = 600.0
        svc._next_state_report_at = 0.0
        svc._tick()
        svc._handle_play({"sessionId": "sess-1"})
        svc._handle_seek({"sessionId": "sess-1", "position": 700.0})
        svc._deferred_seek_apply_at = svc._deferred_seek_report_at = 0.0
        svc._tick()
        self.assertEqual(svc._player.calls, [])
        self.assertEqual(
            [(report["playerState"], report["currentTime"]) for report in svc.reports],
            [("BUFFERING", 600.0)] * 2 + [("BUFFERING", 700.0)] * 2,
        )
        svc.on_av_started()
        self.assertEqual(svc._player.calls, [("seekTime", 700.0)])
        self.assertEqual(svc.reports[-1]["playerState"], "PLAYING")

    def test_seek_reports_the_new_position_before_it_is_applied(self):
        svc = self._make_service(is_paused=False)
        svc._handle_seek({"sessionId": "sess-1", "position": 55.0})
        self.assertEqual(svc._player.calls, [])
        self.assertEqual(svc.reports[-1]["currentTime"], 55.0)

    def test_stop_while_an_item_opens_does_not_start_the_next_candidate(self):
        svc = self._connected_service()
        svc._opening_items = 1
        svc._stream_queue.append({"url": "http://a.example/second.mpd"})
        svc._play_next_stream_candidate = mock.Mock(return_value=True)
        svc._handle_stop({"sessionId": "sess-1"})
        svc.on_playback_error()
        svc._play_next_stream_candidate.assert_not_called()
        self.assertEqual(svc.reports[-1]["idleReason"], "CANCELLED")
        self.assertIsNone(svc._active_session_id)

    def test_artwork_with_another_protocol_is_skipped(self):
        svc = self._make_service(is_paused=False)
        item = mock.Mock()
        svc._populate_metadata(
            item,
            {"images": [{"url": "smb://a.example/x.jpg"}, {"url": "HTTPS://a.example/y.jpg"}]},
        )
        item.setArt.assert_called_once()
        self.assertEqual(item.setArt.call_args.args[0]["thumb"], "HTTPS://a.example/y.jpg")

    def test_bridge_urls_are_rebased_to_the_address_the_addon_uses(self):
        svc = self._make_service(is_paused=False)
        svc._config.rewrite_loopback_urls = True
        svc._config.host = "tv.local"
        svc._config.port = 443
        svc._config.use_tls = True
        for url, expected in (
            (
                "http://192.168.1.10:8010/manifest/s1-2/m0.mpd?v=1",
                "https://tv.local:443/manifest/s1-2/m0.mpd?v=1",
            ),
            (
                "http://127.0.0.1:8010/license/s1-2?route=r0",
                "https://tv.local:443/license/s1-2?route=r0",
            ),
            ("http://127.0.0.1:9000/a.mp4", "http://tv.local:9000/a.mp4"),
            (
                f"http://192.168.1.10:8010/media/{'0a' * 16}/b0?v=1",
                f"https://tv.local:443/media/{'0a' * 16}/b0?v=1",
            ),
            ("https://cdn.example/media/other/b0", "https://cdn.example/media/other/b0"),
            (
                f"https://cdn.example/media/{'0a' * 16}/v.mp4",
                f"https://cdn.example/media/{'0a' * 16}/v.mp4",
            ),
        ):
            self.assertEqual(svc._rebase_bridge_url(url, "s1"), expected)

    def test_only_manifests_go_to_inputstream_adaptive(self):
        svc = self._make_service(is_paused=False)
        svc._config.rewrite_loopback_urls = False
        svc._populate_metadata = lambda *_args: None
        svc._configure_drm = lambda *_args: (True, "")
        played = []
        svc._player.play = lambda item, listitem: played.append((item, listitem))
        for stream, item, mime_type, adaptive in (
            (
                {"url": "http://a/m0.mpd?v=1"},
                "http://a/m0.mpd?v=1",
                "application/dash+xml",
                True,
            ),
            (
                {"url": "http://a/1", "contentType": "video/mp4", "headers": {"X-A": "b"}},
                "http://a/1|X-A=b",
                "video/mp4",
                False,
            ),
            (
                {"url": "http://a/x|verifypeer=false", "contentType": "video/mp4"},
                "http://a/x%7Cverifypeer=false",
                "video/mp4",
                False,
            ),
            (
                {"url": "http://a/4", "drm": {"system": "com.widevine.alpha"}},
                "http://a/4",
                "application/dash+xml",
                True,
            ),
            (
                {"url": "http://a/2", "contentType": "application/octet-stream"},
                "http://a/2",
                "application/octet-stream",
                False,
            ),
            ({"url": "http://a/5.mp3"}, "http://a/5.mp3", "audio/mpeg", False),
            (
                {"url": "http://a/f.ism/f-1.mp4", "contentType": "video/mp4"},
                "http://a/f.ism/f-1.mp4",
                "video/mp4",
                False,
            ),
            (
                {"url": "http://a/f.ism/Manifest", "contentType": "application/dash+xml"},
                "http://a/f.ism/Manifest",
                "application/dash+xml",
                True,
            ),
            (
                {"url": "http://a/f.ism/Manifest", "contentType": "video/mp4"},
                "http://a/f.ism/Manifest",
                "application/vnd.ms-sstr+xml",
                True,
            ),
            (
                {"url": "http://a/f.isms/a.mp4"},
                "http://a/f.isms/a.mp4",
                "video/mp4",
                False,
            ),
            (
                {"url": "http://a/f.ism/Manifest"},
                "http://a/f.ism/Manifest",
                "application/vnd.ms-sstr+xml",
                True,
            ),
            # Kodi would open the entries of a playlist, whatever their protocol.
            (
                {"url": "http://a/6", "contentType": "audio/x-scpls; charset=utf-8"},
                "http://a/6",
                "application/octet-stream",
                False,
            ),
        ):
            list_item = mock.Mock()
            with mock.patch.object(
                xbmcgui, "ListItem", lambda list_item=list_item, **_options: list_item, create=True
            ):
                self.assertEqual(
                    svc._start_stream("s1", stream, inputstream_ready=True), (True, "")
                )
            self.assertEqual(played[-1], (item, list_item))
            properties = [call.args[0] for call in list_item.setProperty.call_args_list]
            self.assertEqual("inputstream" in properties, adaptive)
            list_item.setContentLookup.assert_called_once_with(False)
            list_item.setMimeType.assert_called_once_with(mime_type)

        for path, content_type in (
            ("x.strm", "video/mp4"),
            ("x.PLS?v=1", "video/mp4"),
            ("x.xsp", "video/mp4"),
            ("x.m3u", "video/mp4"),
            ("x.iso", "video/mp4"),
            ("x.nrg", "video/mp4"),
            ("x%2estrm", "video/mp4"),
            ("x.strm;a/b.mp4", "video/mp4"),
            ("x.strm%3Ba/b.mp4", "video/mp4"),
            ("x.strm", "application/vnd.ms-sstr+xml"),
        ):
            started, _reason = svc._start_stream(
                "s1", {"url": f"http://a/{path}", "contentType": content_type}
            )
            self.assertFalse(started, path)

        for url in ("plugin://a/?b", "smb://a/b.mp4", "special://home/b.mp4", "/b.mp4"):
            started, _reason = svc._start_stream("s1", {"url": url, "contentType": "video/mp4"})
            self.assertFalse(started, url)

        drm = {"system": "com.widevine.alpha", "licenseUrl": "http://a/l"}
        started, _reason = svc._start_stream(
            "s1", {"url": "http://a/3", "contentType": "video/mp4", "drm": drm}
        )
        self.assertFalse(started)

    def test_an_image_url_cannot_carry_request_options(self):
        svc = self._make_service(is_paused=False)
        list_item = mock.Mock()
        media = {"images": [{"url": "http://a/x.jpg|customrequest=POST"}]}
        svc._populate_metadata(list_item, media)
        art = list_item.setArt.call_args.args[0]
        self.assertEqual(set(art.values()), {"http://a/x.jpg%7Ccustomrequest=POST"})

    def test_seek_followed_by_play_flushes_seek_before_resuming(self):
        svc = self._make_service(is_paused=True)
        svc._command_queue.put({"type": "seek", "sessionId": "sess-1", "position": 55.0})
        svc._command_queue.put({"type": "play", "sessionId": "sess-1"})

        svc._tick()

        self.assertEqual(svc._player.calls, [("seekTime", 55.0), ("pause",)])
        # _handle_play must not emit a second immediate report before the seek settles.
        self.assertEqual(len(svc.reports), 1)
        self.assertEqual(svc.reports[0]["playerState"], "BUFFERING")
        self.assertIsNotNone(svc._deferred_seek_report_at)

        svc._deferred_seek_report_at = 0.0
        svc._flush_settled_seek_report()
        self.assertEqual(svc.reports[-1]["playerState"], "PLAYING")
        self.assertEqual(svc.reports[-1]["currentTime"], 55.0)

    def test_seek_followed_by_pause_flushes_seek_before_pausing(self):
        svc = self._make_service(is_paused=False)
        svc._command_queue.put({"type": "seek", "sessionId": "sess-1", "position": 70.0})
        svc._command_queue.put({"type": "pause", "sessionId": "sess-1"})

        svc._tick()

        self.assertEqual(svc._player.calls, [("seekTime", 70.0), ("pause",)])
        self.assertEqual(len(svc.reports), 1)
        self.assertIsNotNone(svc._deferred_seek_report_at)

        svc._deferred_seek_report_at = 0.0
        svc._flush_settled_seek_report()
        self.assertEqual(svc.reports[-1]["playerState"], "PAUSED")
        self.assertEqual(svc.reports[-1]["currentTime"], 70.0)

    def _load_over_playing_item(self, svc, session_id="sess-1", load_id=2):
        # Kodi accepts the new item, but its callbacks have not arrived yet.
        def play(_session_id):
            svc._opening_items += 1
            svc._newest_started = False
            return True

        svc._play_next_stream_candidate = play
        svc._handle_load(
            {
                "sessionId": session_id,
                "loadId": load_id,
                "media": {"streams": [{"url": "http://a.example/b.mpd"}]},
            }
        )
        self.assertEqual(svc.reports[-1]["loadId"], load_id)

    def test_late_callbacks_of_a_replaced_item_name_its_load(self):
        for callback in ("on_playback_stopped", "on_playback_ended"):
            with self.subTest(callback):
                svc = self._make_service(is_paused=False)
                self._load_over_playing_item(svc)

                svc._report_current_state(force=True)
                self.assertEqual(svc.reports[-1]["loadId"], 1)
                getattr(svc, callback)()
                self.assertEqual(svc.reports[-1]["playerState"], "IDLE")
                self.assertEqual(svc.reports[-1]["loadId"], 1)

                # The new item is still this session's, and now owns reports.
                getattr(svc, callback)()
                self.assertEqual(svc.reports[-1]["loadId"], 2)
                self.assertIsNone(svc._active_session_id)

    def test_reports_name_the_new_load_once_it_plays(self):
        svc = self._make_service(is_paused=False)
        svc._newest_url = "http://a.example/old.mpd"
        svc.enqueue_volume_report = lambda: None
        self._load_over_playing_item(svc)
        svc._newest_url = "http://a.example/new.mpd"
        svc.on_av_started()
        self.assertEqual(svc.reports[-1]["playerState"], "PLAYING")
        self.assertEqual(svc.reports[-1]["loadId"], 2)

    def test_stopping_the_new_item_while_it_buffers_ends_its_load(self):
        # Kodi need not report the end of the replaced item.
        svc = self._make_service(is_paused=False)
        self._load_over_playing_item(svc)
        svc.on_item_opened()
        svc.on_playback_stopped()
        self.assertEqual(svc.reports[-1]["playerState"], "IDLE")
        self.assertEqual(svc.reports[-1]["loadId"], 2)
        self.assertIsNone(svc._active_session_id)

    def test_stop_then_quick_load_survives_the_late_stopped_callback(self):
        svc = self._make_service(is_paused=False)
        svc._player.stop = lambda: None
        svc._handle_stop({"sessionId": "sess-1"})
        svc._player.isPlaying = lambda: False
        self._load_over_playing_item(svc)
        svc.on_playback_stopped()
        self.assertEqual(svc.reports[-1]["loadId"], 1)
        self.assertEqual(svc._active_session_id, "sess-1")

    def test_quickly_replaced_loads_leave_the_newest_one_active(self):
        svc = self._make_service(is_paused=False)
        self._load_over_playing_item(svc, load_id=2)
        self._load_over_playing_item(svc, load_id=3)
        # Kodi: the old item, then load 2, then load 3.
        svc.on_playback_stopped()
        svc.on_item_opened()
        svc.on_playback_stopped()
        self.assertNotEqual(svc.reports[-1]["loadId"], 3)
        self.assertEqual(svc._active_session_id, "sess-1")
        svc.on_item_opened()
        svc.on_playback_stopped()
        self.assertEqual(svc.reports[-1]["loadId"], 3)
        self.assertIsNone(svc._active_session_id)

    def test_error_of_a_replaced_item_does_not_fail_the_newer_load(self):
        svc = self._make_service(is_paused=False)
        self._load_over_playing_item(svc, load_id=2)
        self._load_over_playing_item(svc, load_id=3)
        svc.on_playback_stopped()
        svc._play_next_stream_candidate = lambda _session_id: False
        svc.on_playback_error()
        self.assertFalse([r for r in svc.reports if r["type"] == "error"])
        self.assertEqual(svc._active_session_id, "sess-1")
        svc.on_playback_error()
        self.assertEqual(svc.reports[-1]["loadId"], 3)
        self.assertEqual(svc.reports[-1]["idleReason"], "ERROR")

    def test_error_after_an_item_stopped_before_opening_is_reported(self):
        svc = self._make_service(is_paused=False)
        svc._player.isPlaying = lambda: False
        svc._active_session_id = None
        self._load_over_playing_item(svc, load_id=2)
        svc._handle_stop({"sessionId": "sess-1"})
        svc.on_playback_error()
        self._load_over_playing_item(svc, load_id=3)
        svc._play_next_stream_candidate = lambda _session_id: False
        svc.on_playback_error()
        self.assertEqual(svc.reports[-1]["loadId"], 3)
        self.assertEqual(svc.reports[-1]["idleReason"], "ERROR")

    def test_stop_of_a_new_session_is_reported_after_an_old_item_failed_to_open(self):
        svc = self._make_service(is_paused=False)
        svc._player.isPlaying = lambda: False
        svc._active_session_id = None
        for opened in (False, True):
            with self.subTest(opened=opened):
                self._load_over_playing_item(svc, session_id="old")
                svc._handle_stop({"sessionId": "old"})
                self._load_over_playing_item(svc, session_id="new")
                svc.on_playback_error()
                if opened:
                    svc.on_item_opened()
                svc.on_playback_stopped()
                self.assertEqual(svc.reports[-1]["sessionId"], "new")
                self.assertEqual(svc.reports[-1]["playerState"], "IDLE")
                self.assertIsNone(svc._active_session_id)

    def test_pause_and_play_while_the_item_opens_decide_how_it_starts(self):
        for commands, calls in ((("pause",), [("pause",)]), (("pause", "play"), [])):
            with self.subTest(commands=commands):
                svc = self._make_service(is_paused=False)
                self._load_over_playing_item(svc)
                for command in commands:
                    svc._handle_command({"type": command, "sessionId": "sess-1"})
                self.assertEqual(svc._player.calls, [])
                svc.on_playback_stopped()
                svc.on_item_opened()
                svc.on_av_started()
                self.assertEqual(svc._player.calls, calls)
                state = "PAUSED" if calls else "PLAYING"
                self.assertEqual(svc.reports[-1]["playerState"], state)

    def test_error_taken_for_a_replaced_items_still_ends_the_load(self):
        # Kodi reported no end for the item that played before both loads.
        svc = self._make_service(is_paused=False)
        svc._play_next_stream_candidate = lambda _session_id: False
        self._load_over_playing_item(svc, load_id=2)
        self._load_over_playing_item(svc, load_id=3)
        svc._play_next_stream_candidate = lambda _session_id: False
        svc._player.isPlaying = lambda: False
        svc.on_playback_stopped()
        svc.on_playback_error()
        svc._tick()
        self.assertEqual(svc._active_session_id, "sess-1")

        svc._newest_due_at = 0.0
        svc._tick()
        self.assertEqual(svc.reports[-1]["loadId"], 3)
        self.assertEqual(svc.reports[-1]["idleReason"], "ERROR")
        self.assertIsNone(svc._active_session_id)

    def test_time_to_prepare_an_item_does_not_count_against_its_start(self):
        svc = self._make_service(is_paused=False)
        svc._player.isPlaying = lambda: False
        svc._player.play = lambda **_kwargs: None

        finish_check = self._load_with_slow_check(svc)
        # The replaced item ended long ago.
        svc._newest_due_at = 0.0
        svc._tick()
        finish_check(True)
        svc._tick()
        self.assertEqual(svc._active_session_id, "sess-1")
        self.assertEqual([r for r in svc.reports if r["type"] == "error"], [])
        self.assertEqual(svc._newest_url, "http://a.example/b.mpd")

    def _load_with_slow_check(self, svc, stream=None, *, wait_started=False):
        """Load a stream whose check for inputstream.adaptive takes until the
        returned function is called. Pass it one result for each check that runs."""
        svc._config.rewrite_loopback_urls = True
        svc._config.host = "10.0.0.9"
        answer = queue.Queue()
        started = threading.Event()
        svc.checks = []

        def check(*args):
            svc.checks.append(args)
            started.set()
            return answer.get(timeout=5)

        svc._ensure_inputstream = check
        patcher = mock.patch.object(xbmcgui, "ListItem", mock.MagicMock(), create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        svc._command_queue.put(
            {
                "type": "load",
                "sessionId": "sess-1",
                "loadId": 2,
                "media": {"streams": [stream or {"url": "http://a.example/b.mpd"}]},
            }
        )
        svc._tick()
        if wait_started:
            self.assertTrue(started.wait(timeout=5))

        def finish(*results):
            for result in results:
                answer.put(result)
            for thread in threading.enumerate():
                if thread.name == "vibecast-inputstream":
                    thread.join(timeout=5)

        return finish

    def test_shutdown_stops_the_cast_item_only(self):
        for session_id, calls in (("sess-1", [("stop",)]), (None, [])):
            with self.subTest(session_id=session_id):
                svc = self._make_service(is_paused=False)
                svc._active_session_id = session_id
                svc._settings_dialog = svc._ws_thread = None
                svc._close_websocket = lambda: None
                svc._player.stop = lambda svc=svc: svc._player.calls.append(("stop",))
                svc.stop()
                self.assertEqual(svc._player.calls, calls)

    def test_unusable_url_does_not_end_the_service(self):
        # Kodi gets the first one, which is odd but valid.
        for index, stream in enumerate((
            {"url": "http://93.184.216.34//[x", "contentType": ";"},
            {"url": "http://[x/a.mp4"},
            {"url": "http://localhost:99999/a.mp4"},
            {
                "url": "http://a.example/a.mpd",
                "drm": {"system": "com.widevine.alpha", "licenseUrl": "http://[x/l"},
            },
        )):
            with self.subTest(stream=stream):
                svc = self._make_service(is_paused=False)
                svc._player.isPlaying = lambda: False
                svc._player.play = lambda **_kwargs: None
                finish_check = self._load_with_slow_check(svc, stream)
                finish_check(True)
                svc._tick()
                plays = index == 0
                self.assertEqual(svc._opening_items, int(plays))
                errors = [report for report in svc.reports if report["type"] == "error"]
                self.assertEqual(len(errors), int(not plays))
                self.assertEqual(svc._active_session_id, "sess-1" if plays else None)

    WIDEVINE = {"system": "com.widevine.alpha", "licenseUrl": "http://a.example/l"}

    def _queue_load(self, svc, stream, *, session_id="sess-1", load_id=3):
        svc._command_queue.put(
            {
                "type": "load",
                "sessionId": session_id,
                "loadId": load_id,
                "media": {"streams": [stream]},
            }
        )
        svc._tick()

    def test_checks_of_replaced_loads_do_not_run(self):
        svc = self._make_service(is_paused=False)
        svc._player.play = lambda **_kwargs: None
        finish_check = self._load_with_slow_check(
            svc,
            {"url": "http://a.example/b.mpd", "drm": self.WIDEVINE},
            wait_started=True,
        )
        for load_id in (3, 4, 5):
            self._queue_load(
                svc,
                {"url": f"http://a.example/{load_id}.mpd", "drm": self.WIDEVINE},
                load_id=load_id,
            )
        finish_check(True, True, True, True)
        svc._tick()
        # The one that was running and the newest one.
        self.assertEqual(len(svc.checks), 2)
        self.assertEqual(svc._newest_url, "http://a.example/5.mpd")

    def test_stream_without_drm_does_not_wait_for_a_widevine_prompt(self):
        svc = self._make_service(is_paused=False)
        svc._player.play = lambda **_kwargs: None
        user_answers = threading.Event()
        self.addCleanup(user_answers.set)
        finish_check = self._load_with_slow_check(
            svc,
            {"url": "http://a.example/b.mpd", "drm": self.WIDEVINE},
            wait_started=True,
        )
        svc._ensure_inputstream = lambda _protocol, drm: not drm or user_answers.wait(5)
        self._queue_load(svc, {"url": "http://a.example/c.mpd"})
        svc._handle_command(svc._command_queue.get(timeout=2))
        self.assertEqual(svc._newest_url, "http://a.example/c.mpd")
        finish_check(True)

    def test_load_that_kodi_never_got_does_not_count_as_a_replaced_item(self):
        for session_id in ("sess-1", "sess-2"):
            with self.subTest(session_id=session_id):
                svc = self._make_service(is_paused=False)
                svc._active_session_id = None
                svc._player.isPlaying = lambda: False
                svc._player.play = lambda **_kwargs: None
                finish_check = self._load_with_slow_check(svc)
                self._queue_load(
                    svc, {"url": "http://a.example/c.mpd"}, session_id=session_id
                )
                finish_check(True, True)
                svc._tick()
                svc._report_current_state(force=True)
                self.assertEqual(svc.reports[-1]["loadId"], 3)
                # The user stops the item before Kodi has opened it.
                svc.on_playback_stopped()
                self.assertEqual(svc.reports[-1]["sessionId"], session_id)
                self.assertEqual(svc.reports[-1]["playerState"], "IDLE")
                self.assertIsNone(svc._active_session_id)

    def test_stop_during_a_check_keeps_the_end_of_the_interrupted_session(self):
        svc = self._make_service(is_paused=False)
        svc._player.stop = lambda: svc._player.calls.append(("stop",))
        svc._active_session_id = "old"
        finish_check = self._load_with_slow_check(svc)
        self.assertEqual(svc._player.calls, [("stop",)])
        svc._player.isPlaying = lambda: False
        svc._handle_stop({"sessionId": "sess-1"})
        self.assertEqual(
            (svc.reports[-1]["sessionId"], svc.reports[-1]["idleReason"]),
            ("sess-1", "CANCELLED"),
        )
        svc.on_playback_stopped()
        self.assertEqual(
            (svc.reports[-1]["sessionId"], svc.reports[-1]["idleReason"]),
            ("old", "INTERRUPTED"),
        )
        finish_check(True)

    def test_stop_during_a_check_stops_an_interrupted_item_that_opened_late(self):
        svc = self._make_service(is_paused=False)
        svc._player.play = lambda **_kwargs: None
        svc._player.stop = lambda: svc._player.calls.append(("stop",))
        svc._player.isPlaying = lambda: False
        svc._active_session_id = None
        svc._config.rewrite_loopback_urls = False
        with mock.patch.object(xbmcgui, "ListItem", mock.MagicMock(), create=True):
            self._queue_load(svc, {"url": "http://a.example/1.mp4"}, session_id="old")
        finish_check = self._load_with_slow_check(svc)
        self.assertEqual(svc._player.calls, [])
        svc._player.file = "http://a.example/1.mp4"
        svc._player.isPlaying = lambda: True
        svc.on_item_opened()
        svc.on_av_started()
        svc._handle_stop({"sessionId": "sess-1"})
        self.assertEqual(svc._player.calls, [("stop",)])
        self.assertIsNone(svc._active_session_id)
        finish_check(True)

    def test_item_that_ended_before_its_start_was_handled_is_not_playing(self):
        svc = self._make_service(is_paused=False)
        finish_check = self._load_with_slow_check(svc)
        svc._newest_url = None
        svc._player.getPlayingFile = mock.Mock(side_effect=RuntimeError("not playing"))
        svc.on_item_opened()
        svc.on_av_started()
        self.assertNotIn("PLAYING", [r["playerState"] for r in svc.reports])
        finish_check(True)

    def test_stop_during_a_check_stops_the_item_that_plays(self):
        svc = self._make_service(is_paused=False)
        svc._player.stop = lambda: svc._player.calls.append(("stop",))
        finish_check = self._load_with_slow_check(svc)
        svc._handle_stop({"sessionId": "sess-1"})
        self.assertEqual(svc._player.calls, [("stop",)])
        svc.on_playback_stopped()
        self.assertEqual(svc.reports[-1]["idleReason"], "CANCELLED")
        self.assertIsNone(svc._active_session_id)
        finish_check(True)

    def test_item_that_the_user_starts_during_a_check_ends_the_cast(self):
        svc = self._make_service(is_paused=False)
        finish_check = self._load_with_slow_check(svc)
        svc._player.file = "/home/films/a.mkv"
        svc.on_item_opened()
        svc.on_av_started()
        self.assertEqual(svc.reports[-1]["playerState"], "IDLE")
        finish_check(True)
        svc._tick()
        self.assertEqual(svc._player.calls, [])

    def test_failed_check_starts_the_next_candidate(self):
        svc = self._make_service(is_paused=False)
        svc._player.play = lambda **_kwargs: None
        finish_check = self._load_with_slow_check(svc)
        svc._stream_queue.append({"url": "http://a.example/b.mp4"})
        finish_check(False)
        svc._tick()
        self.assertEqual(svc._newest_url, "http://a.example/b.mp4")

    def test_exception_in_the_check_fails_the_load(self):
        svc = self._connected_service()
        finish_check = self._load_with_slow_check(svc)
        svc._ensure_inputstream = mock.Mock(side_effect=RuntimeError("no network"))
        self._queue_load(svc, {"url": "http://a.example/c.mpd"})
        finish_check(True)
        svc._tick()
        self.assertEqual(svc.reports[-1]["idleReason"], "ERROR")

    def test_waiting_for_the_check_of_the_next_candidate_is_not_playing(self):
        svc = self._make_service(is_paused=False)
        svc._config.rewrite_loopback_urls = False
        svc._ensure_inputstream = lambda *_args: False
        svc._stream_queue.append({"url": "http://a.example/second.mpd"})
        svc.on_playback_error()
        svc._report_current_state(force=True)
        self.assertEqual(svc.reports[-1]["playerState"], "BUFFERING")

    def test_drm_and_headers_reach_inputstream_adaptive(self):
        svc = self._make_service(is_paused=False)
        svc._config.rewrite_loopback_urls = False
        svc._player.play = lambda **_kwargs: None
        list_item = mock.Mock()
        stream = {
            "url": "http://a.example/b.mpd",
            "headers": {"User-Agent": "TV 1"},
            "drm": {
                "system": "com.widevine.alpha",
                "licenseUrl": "http://a.example/l?a=1|b",
                "headers": {"X-Key": "k=1"},
            },
        }
        with mock.patch.object(
            xbmcgui, "ListItem", lambda **_options: list_item, create=True
        ):
            started = svc._start_stream("sess-1", stream, inputstream_ready=True)
        self.assertEqual(started, (True, ""))
        self.assertEqual(
            dict(call.args for call in list_item.setProperty.call_args_list),
            {
                "inputstream": "inputstream.adaptive",
                "inputstream.adaptive.manifest_headers": "User-Agent=TV+1",
                "inputstream.adaptive.stream_headers": "User-Agent=TV+1",
                "inputstream.adaptive.drm_legacy": (
                    "com.widevine.alpha|http://a.example/l?a=1%7Cb|X-Key=k%3D1"
                ),
            },
        )

    def test_resumed_item_is_not_reported_at_its_beginning(self):
        svc = self._make_service(is_paused=False)
        svc._newest_started = False
        svc._pending_seek = svc._last_known_time = 600.0
        # Kodi seeks after the call returns.
        svc._player.position = 0.0
        svc._player.seekTime = lambda _position: None
        svc.on_av_started()
        self.assertEqual(svc.reports[-1]["currentTime"], 600.0)

    def test_seek_and_pause_while_the_item_opens_decide_how_it_starts(self):
        svc = self._make_service(is_paused=False)
        self._load_over_playing_item(svc)
        svc._handle_seek({"sessionId": "sess-1", "position": 55.0})
        svc._handle_pause({"sessionId": "sess-1"})
        self.assertEqual(svc._player.calls, [])
        svc.on_playback_stopped()
        svc.on_item_opened()
        svc.on_av_started()
        self.assertEqual(svc._player.calls, [("seekTime", 55.0), ("pause",)])

    def test_shutdown_stops_an_item_that_is_still_opening(self):
        svc = self._make_service(is_paused=False)
        svc._player.isPlaying = lambda: False
        svc._player.stop = lambda: svc._player.calls.append(("stop",))
        svc._opening_items = 1
        svc._settings_dialog = svc._ws_thread = None
        svc._close_websocket = lambda: None
        svc.stop()
        self.assertEqual(svc._player.calls, [("stop",)])

    def test_registration_is_the_first_frame(self):
        svc = self._make_service(is_paused=False)
        svc._ws_connected = False
        svc._build_register_frame = lambda: {"type": "register"}
        ws = mock.Mock()
        ws.send.side_effect = lambda _frame: self.assertFalse(svc._ws_connected)
        svc._on_ws_open(ws)
        ws.send.assert_called_once_with('{"type":"register"}')
        self.assertTrue(svc._ws_connected)
        ws.close.assert_not_called()

    def test_connection_that_cannot_register_is_closed(self):
        for error in (OSError("reset"), AttributeError("sock"), websocket.WebSocketException()):
            with self.subTest(error=error):
                svc = self._make_service(is_paused=False)
                svc._ws_connected = False
                svc._build_register_frame = lambda: {"type": "register"}
                ws = mock.Mock()
                ws.send.side_effect = error
                svc._on_ws_open(ws)
                self.assertFalse(svc._ws_connected)
                ws.close.assert_called_once()
                self.assertTrue(svc._command_queue.empty())

    def test_report_on_a_closing_socket_does_not_raise(self):
        svc = self._make_service(is_paused=False)
        del svc._send_payload
        svc._ws = mock.Mock()
        svc._ws.send.side_effect = AttributeError("'NoneType' object has no attribute 'send'")
        self.assertFalse(svc._send_payload({"type": "state"}))

    def test_server_cannot_send_an_internal_event(self):
        svc = self._make_service(is_paused=False)
        svc._on_ws_message(None, '{"type":"__internal__","event":"inputstream_checked"}')
        svc._on_ws_message(None, '{"type":" __internal__","event":"settings_changed"}')
        self.assertTrue(svc._command_queue.empty())
        svc._on_ws_message(None, '{"type":"play","sessionId":"sess-1"}')
        self.assertEqual(svc._command_queue.get_nowait()["type"], "play")

    def test_repeated_connection_error_is_logged_once(self):
        svc = self._make_service(is_paused=False)
        svc._build_register_frame = dict
        with mock.patch("service.log") as log:
            for error in ("refused", "refused", "timeout"):
                svc._on_ws_error(None, error)
            self.assertEqual(log.call_count, 2)
            svc._on_ws_open(mock.Mock())
            svc._on_ws_error(None, "timeout")
            self.assertEqual(log.call_count, 3)

    def test_other_changed_settings_do_not_take_the_player_id_back(self):
        svc = self._make_service(is_paused=False)
        svc._config = types.SimpleNamespace(ws_url="ws://a/player", name="Kodi")
        svc._build_register_frame = lambda: {"name": svc._config.name}
        svc._screen = (1920, 1080)
        svc._superseded = True
        svc._start_ws_thread = mock.Mock()
        new = types.SimpleNamespace(ws_url="ws://a/player", name="Den")
        with (
            mock.patch("service.xbmcaddon.Addon"),
            mock.patch("service.ServiceConfig.from_addon", return_value=new),
        ):
            svc._reload_config()
        self.assertTrue(svc._superseded)
        svc._start_ws_thread.assert_not_called()

    def test_player_id_is_kept_and_a_damaged_one_replaced(self):
        with tempfile.TemporaryDirectory() as profile:
            svc = object.__new__(VibecastService)
            svc._addon = mock.Mock()
            with mock.patch(
                "service.xbmcvfs.translatePath", return_value=profile, create=True
            ):
                player_id = svc._ensure_player_id()
                self.assertEqual(svc._ensure_player_id(), player_id)
                for damaged in (b"", b"\0" * 36, b"\xff" * 36):
                    Path(profile, "player_id").write_bytes(damaged)
                    new_id = svc._ensure_player_id()
                    self.assertTrue(new_id.isprintable())
                    self.assertEqual(svc._ensure_player_id(), new_id)

    def test_stop_while_widevine_is_installed_is_obeyed(self):
        svc = self._make_service(is_paused=False)
        svc._active_session_id = None
        svc._player.isPlaying = lambda: False
        played = []
        svc._player.play = lambda **_kwargs: played.append(1)
        finish_check = self._load_with_slow_check(svc)
        svc._command_queue.put({"type": "stop", "sessionId": "sess-1"})
        svc._tick()
        self.assertEqual(svc.reports[-1]["idleReason"], "CANCELLED")
        self.assertIsNone(svc._active_session_id)
        finish_check(True)
        svc._tick()
        self.assertEqual(played, [])

    def test_replaced_item_does_not_start_the_load_that_waits_for_widevine(self):
        svc = self._make_service(is_paused=False)
        svc._player.play = lambda **_kwargs: None
        svc._player.stop = lambda: svc._player.calls.append(("stop",))
        svc._opening_items = 1
        svc._newest_started = False
        finish_check = self._load_with_slow_check(svc)
        svc._pending_seek = 42.0
        svc.on_item_opened()
        svc.on_av_started()
        svc.on_playback_error()
        self.assertEqual(svc._player.calls, [])
        self.assertEqual(svc._pending_seek, 42.0)
        finish_check(False)
        svc._tick()
        self.assertEqual(svc.reports[-1]["idleReason"], "ERROR")
        self.assertIsNone(svc._active_session_id)
        self.assertEqual(svc._player.calls, [("stop",)])

    def test_late_start_of_a_replaced_item_is_ignored(self):
        svc = self._make_service(is_paused=False)
        svc.enqueue_volume_report = lambda: None
        self._load_over_playing_item(svc)
        svc._pending_seek = 42.0
        svc._player.file = "http://a.example/old.mpd"
        svc.on_av_started()
        svc.on_playback_stopped()
        self.assertEqual(svc.reports[-1]["loadId"], 1)
        self.assertEqual(svc._active_session_id, "sess-1")

        svc._player.file = "http://a.example/new.mpd"
        svc.on_item_opened()
        svc.on_av_started()
        self.assertEqual(svc.reports[-1]["loadId"], 2)
        self.assertEqual(svc.reports[-1]["playerState"], "PLAYING")
        self.assertEqual(svc._player.calls, [("seekTime", 42.0)])

    def test_item_stopped_before_it_opened_does_not_play(self):
        svc = self._make_service(is_paused=False)
        stops = []
        svc._player.stop = lambda: stops.append(True)
        svc._player.isPlaying = lambda: False
        self._load_over_playing_item(svc)
        svc._handle_stop({"sessionId": "sess-1"})
        self.assertEqual(stops, [])
        svc.on_av_started()
        self.assertEqual(stops, [True])

        # Something the user plays in Kodi is left alone.
        svc._player.file = "/home/films/a.mkv"
        svc.on_av_started()
        self.assertEqual(stops, [True])

    def test_first_report_of_a_load_does_not_describe_the_replaced_item(self):
        svc = self._make_service(is_paused=False)
        svc._player.position = 50.0
        self._load_over_playing_item(svc)
        self.assertEqual(svc.reports[-1]["currentTime"], 0.0)
        self.assertNotIn("duration", svc.reports[-1])

    def test_load_that_cannot_start_stops_the_replaced_item(self):
        svc = self._make_service(is_paused=False)
        stops = []
        svc._player.stop = lambda: stops.append(True)
        svc._play_next_stream_candidate = lambda _session_id: False
        svc._handle_load(
            {
                "sessionId": "sess-1",
                "loadId": 2,
                "media": {"streams": [{"url": "http://a.example/b.mpd"}]},
            }
        )
        self.assertEqual(stops, [True])
        self.assertEqual(svc.reports[-1]["idleReason"], "ERROR")
        # A load that follows at once is not ended by the late callback.
        svc._player.isPlaying = lambda: False
        self._load_over_playing_item(svc, load_id=3)
        svc.on_playback_stopped()
        self.assertNotEqual(svc.reports[-1]["loadId"], 3)
        self.assertEqual(svc._active_session_id, "sess-1")

    def test_volume_is_reported_before_a_load_starts_playing(self):
        svc = self._make_service(is_paused=False)
        svc._json_rpc = lambda *_args: {"volume": 30, "muted": False}
        svc._play_next_stream_candidate = lambda _session_id: True
        svc._handle_load(
            {
                "sessionId": "sess-1",
                "loadId": 2,
                "media": {"streams": [{"url": "http://a.example/b.mpd"}]},
            }
        )
        self.assertEqual(svc.reports[-1]["type"], "volume")
        self.assertEqual(svc.reports[-1]["level"], 0.3)

    def test_error_of_an_opened_replaced_item_does_not_fail_the_newer_load(self):
        svc = self._make_service(is_paused=False)
        svc._player.isPlaying = lambda: False
        svc._active_session_id = None
        self._load_over_playing_item(svc, load_id=1)
        self._load_over_playing_item(svc, load_id=2)
        svc.on_item_opened()
        svc._play_next_stream_candidate = lambda _session_id: False
        svc.on_playback_error()
        self.assertEqual(svc._active_session_id, "sess-1")
        self.assertEqual(svc._active_load_id, 2)
        self.assertEqual([r for r in svc.reports if r["type"] == "error"], [])

    def test_fallback_candidate_preserves_replaced_item_tracking(self):
        svc = self._make_service(is_paused=False)
        svc._active_load_id = 1
        svc._player.isPlaying = lambda: True
        svc._player.play = lambda **_kwargs: None
        svc._ensure_inputstream = lambda *_args: True
        svc._check_inputstream = lambda sid, stream, *_: svc._start_stream(
            sid, stream, inputstream_ready=True
        )
        svc._rebase_bridge_url = lambda url, _sid: url
        media = {
            "streams": [
                {"url": "http://a.example/first.mpd"},
                {"url": "http://a.example/second.mpd"},
            ]
        }
        with mock.patch.object(xbmcgui, "ListItem", mock.MagicMock(), create=True):
            svc._handle_load(
                {"sessionId": "sess-1", "loadId": 2, "media": media}
            )
            svc.on_playback_error()
        self.assertEqual(svc._active_session_id, "sess-1")
        svc.on_playback_stopped()
        self.assertEqual(svc.reports[-1]["loadId"], 1)
        self.assertEqual(svc._active_session_id, "sess-1")

    def test_identical_direct_url_does_not_match_replaced_item_on_av_started(self):
        svc = self._make_service(is_paused=False)
        svc.enqueue_volume_report = lambda: None
        svc._player.isPlaying = lambda: False
        svc._active_session_id = None
        svc._player.play = lambda **_kwargs: None
        svc._ensure_inputstream = lambda *_args: True
        svc._check_inputstream = lambda sid, stream, *_: svc._start_stream(
            sid, stream, inputstream_ready=True
        )
        svc._rebase_bridge_url = lambda url, _sid: url
        direct_url = "http://cdn.example/same.mpd"
        media = {"streams": [{"url": direct_url}]}
        with mock.patch.object(xbmcgui, "ListItem", mock.MagicMock(), create=True):
            svc._handle_load({"sessionId": "sess-1", "loadId": 1, "media": media})
            svc._handle_load({"sessionId": "sess-1", "loadId": 2, "media": media})
        svc._player.file = direct_url
        svc.on_item_opened()
        svc.on_av_started()
        self.assertFalse(
            any(r.get("playerState") == "PLAYING" for r in svc.reports), svc.reports
        )
        svc.on_playback_stopped()
        self.assertEqual(svc._active_session_id, "sess-1")
        svc.on_item_opened()
        svc.on_av_started()
        self.assertEqual(svc.reports[-1]["loadId"], 2)
        self.assertEqual(svc.reports[-1]["playerState"], "PLAYING")

    def test_opened_replaced_item_counter_is_decremented_on_stop_and_error(self):
        # 2-load case: L1 opens then errors, then L2 errors immediately.
        svc = self._make_service(is_paused=False)
        svc._player.isPlaying = lambda: False
        svc._active_session_id = None
        self._load_over_playing_item(svc, load_id=1)
        self._load_over_playing_item(svc, load_id=2)
        svc.on_item_opened()
        self.assertEqual(svc._opened_replaced_items, 1)
        svc._play_next_stream_candidate = lambda _session_id: False
        svc.on_playback_error()
        self.assertEqual(svc._opened_replaced_items, 0)
        self.assertEqual(svc._active_load_id, 2)
        svc.on_playback_error()
        self.assertEqual(svc.reports[-1]["loadId"], 2)
        self.assertEqual(svc.reports[-1]["idleReason"], "ERROR")

        # 3-load case: L1 opens then stops, L2 errors, L3 errors immediately.
        svc = self._make_service(is_paused=False)
        svc._player.isPlaying = lambda: False
        svc._active_session_id = None
        self._load_over_playing_item(svc, load_id=1)
        self._load_over_playing_item(svc, load_id=2)
        self._load_over_playing_item(svc, load_id=3)
        svc.on_item_opened()
        self.assertEqual(svc._opened_replaced_items, 1)
        svc.on_playback_stopped()
        self.assertEqual(svc._opened_replaced_items, 0)
        svc._play_next_stream_candidate = lambda _session_id: False
        svc.on_playback_error()
        self.assertEqual(svc._active_load_id, 3)
        self.assertEqual([r for r in svc.reports if r["type"] == "error"], [])
        svc.on_playback_error()
        self.assertEqual(svc.reports[-1]["loadId"], 3)
        self.assertEqual(svc.reports[-1]["idleReason"], "ERROR")

        # L1 already playing, L2 and L3 replace it, L2 opens, L1 stops, L2 errors -> L3 survives.
        svc = self._make_service(is_paused=False)
        self._load_over_playing_item(svc, load_id=2)
        self._load_over_playing_item(svc, load_id=3)
        self.assertEqual(svc._playing_replaced_items, 1)
        self.assertEqual(svc._opened_replaced_items, 0)
        svc.on_item_opened()
        self.assertEqual(svc._opened_replaced_items, 1)
        svc.on_playback_stopped()
        self.assertEqual(svc._playing_replaced_items, 0)
        self.assertEqual(svc._opened_replaced_items, 1)
        svc._play_next_stream_candidate = lambda _session_id: False
        svc.on_playback_error()
        self.assertEqual(svc._active_load_id, 3)
        self.assertEqual(svc._opened_replaced_items, 0)
        self.assertEqual([r for r in svc.reports if r["type"] == "error"], [])

    def test_stop_during_inputstream_check_preserves_interrupted_item_stop(self):
        svc = self._make_service(is_paused=False)
        svc._active_session_id = "s1"
        svc._active_load_id = 1
        svc._opening_items = 1
        svc._player.isPlaying = lambda: False
        svc._player.stop = lambda: svc._player.calls.append(("stop",))
        svc._ensure_inputstream = lambda *_args: True
        svc._rebase_bridge_url = lambda url, _sid: url
        svc._check_inputstream = lambda *_args: setattr(svc, "_inputstream_check", object())
        with mock.patch.object(xbmcgui, "ListItem", mock.MagicMock(), create=True):
            svc._handle_load(
                {
                    "sessionId": "s2",
                    "loadId": 2,
                    "media": {"streams": [{"url": "http://a.example/2.mpd"}]},
                }
            )
            svc.reports.clear()
            svc._handle_stop({"sessionId": "s2"})
        self.assertEqual(svc._expected_stop_session_id, "s1")
        self.assertEqual(
            [(r["sessionId"], r.get("playerState"), r.get("idleReason")) for r in svc.reports if r["type"] == "state"],
            [("s2", "IDLE", "CANCELLED")],
        )
        svc.reports.clear()
        svc.on_playback_stopped()
        self.assertEqual(
            [(r["sessionId"], r.get("playerState"), r.get("idleReason")) for r in svc.reports if r["type"] == "state"],
            [("s1", "IDLE", "INTERRUPTED")],
        )


if __name__ == "__main__":
    unittest.main()

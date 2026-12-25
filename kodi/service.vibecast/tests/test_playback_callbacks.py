import sys
import types
import unittest
from pathlib import Path
from unittest import mock


ADDON_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ADDON_ROOT))

STUBBED_MODULES = ("xbmc", "xbmcaddon", "xbmcgui", "xbmcvfs", "websocket", "settings_ui")
missing = object()
original_modules = {name: sys.modules.get(name, missing) for name in STUBBED_MODULES}


class Player:
    def __init__(self):
        pass


class Monitor:
    def __init__(self):
        pass


xbmc = types.ModuleType("xbmc")
xbmc.LOGINFO = 1
xbmc.Player = Player
xbmc.Monitor = Monitor
sys.modules["xbmc"] = xbmc

xbmcaddon = types.ModuleType("xbmcaddon")
xbmcaddon.Addon = object
sys.modules["xbmcaddon"] = xbmcaddon

xbmcgui = types.ModuleType("xbmcgui")
xbmcgui.NOTIFICATION_INFO = 1
xbmcgui.NOTIFICATION_WARNING = 2
sys.modules["xbmcgui"] = xbmcgui

xbmcvfs = types.ModuleType("xbmcvfs")
sys.modules["xbmcvfs"] = xbmcvfs

websocket = types.ModuleType("websocket")
websocket.WebSocketApp = object
websocket.WebSocketException = Exception
sys.modules["websocket"] = websocket

settings_ui = types.ModuleType("settings_ui")
settings_ui.AppSettingsDialog = object
sys.modules["settings_ui"] = settings_ui

from service import VibecastPlayer, VibecastService

for module_name, original in original_modules.items():
    if original is missing:
        sys.modules.pop(module_name, None)
    else:
        sys.modules[module_name] = original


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
        svc._query_json_rpc = lambda *_args: None
        return svc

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
        svc.enqueue_volume_changed = lambda: None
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

        def install_widevine(*_args):
            # The replaced item ended long ago, while this was running.
            svc._newest_due_at = 0.0
            return True

        svc._ensure_inputstream = install_widevine
        svc._rewrite_if_loopback = lambda url: url
        media = {"streams": [{"url": "http://a.example/b.mpd"}]}
        with mock.patch.object(xbmcgui, "ListItem", mock.MagicMock(), create=True):
            svc._command_queue.put(
                {"type": "load", "sessionId": "sess-1", "loadId": 2, "media": media}
            )
            svc._tick()
        self.assertEqual(svc._active_session_id, "sess-1")
        self.assertEqual([r for r in svc.reports if r["type"] == "error"], [])

    def test_late_start_of_a_replaced_item_is_ignored(self):
        svc = self._make_service(is_paused=False)
        svc.enqueue_volume_changed = lambda: None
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
        svc._query_json_rpc = lambda *_args: {"volume": 30, "muted": False}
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
        svc._rewrite_if_loopback = lambda url: url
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
        svc.enqueue_volume_changed = lambda: None
        svc._player.isPlaying = lambda: False
        svc._active_session_id = None
        svc._player.play = lambda **_kwargs: None
        svc._ensure_inputstream = lambda *_args: True
        svc._rewrite_if_loopback = lambda url: url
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


if __name__ == "__main__":
    unittest.main()

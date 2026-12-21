import queue
import sys
import threading
import types
import unittest
from pathlib import Path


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


class RecordingPlayer:
    def __init__(self):
        self.calls = []
        self.position = 10.0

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
        self.assertEqual(service.callbacks, [])

        player.onAVStarted()
        self.assertEqual(service.callbacks, ["av_started"])

    def _make_service(self, *, is_paused):
        svc = object.__new__(VibecastService)
        svc._state_lock = threading.Lock()
        svc._ws_lock = threading.Lock()
        svc._config = types.SimpleNamespace(debug_logging=False)
        svc._command_queue = queue.Queue()
        svc._player = RecordingPlayer()
        svc._active_session_id = "sess-1"
        svc._is_paused = is_paused
        svc._state_hint = "PAUSED" if is_paused else "PLAYING"
        svc._pending_seek = 0.0
        svc._last_known_time = 10.0
        svc._last_known_duration = 120.0
        svc._last_state_key = None
        svc._next_state_report_at = float("inf")
        svc._deferred_seek_session_id = None
        svc._deferred_seek_position = None
        svc._deferred_seek_apply_at = None
        svc._deferred_seek_report_at = None
        svc._ws_connected = True
        svc.reports = []
        svc._send_payload = lambda payload: svc.reports.append(payload)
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


if __name__ == "__main__":
    unittest.main()

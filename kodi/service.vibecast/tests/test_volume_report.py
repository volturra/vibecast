import sys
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
xbmc.LOGDEBUG = 0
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

import json

import service

for module_name, original in original_modules.items():
    if original is missing:
        sys.modules.pop(module_name, None)
    else:
        sys.modules[module_name] = original


class FakeSocket:
    def __init__(self):
        self.frames = []

    def send(self, message):
        self.frames.append(json.loads(message))


class FakeKodi:
    """Kodi's JSON-RPC volume state."""

    def __init__(self, volume, muted):
        self.volume = volume
        self.muted = muted

    def execute(self, request):
        call = json.loads(request)
        method, params = call["method"], call["params"]
        if method == "Application.SetVolume":
            self.volume = params["volume"]
        elif method == "Application.SetMute":
            self.muted = params["mute"]
        elif method == "Application.GetProperties":
            return json.dumps(
                {"id": 1, "jsonrpc": "2.0", "result": {"volume": self.volume, "muted": self.muted}}
            )
        return json.dumps({"id": 1, "jsonrpc": "2.0", "result": "OK"})


def make_service(kodi, session_id="s1"):
    svc = object.__new__(service.VibecastService)
    svc._init_state()
    svc._active_session_id = session_id
    svc._ws = FakeSocket()
    svc._ws_connected = True
    service.xbmc.executeJSONRPC = kodi.execute
    return svc


def volume_frames(svc):
    return [frame for frame in svc._ws.frames if frame["type"] == "volume"]


class VolumeReportTests(unittest.TestCase):
    def test_volume_command_is_confirmed_with_kodis_level(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(kodi)

        svc._handle_volume({"sessionId": "s1", "level": 0.25, "muted": False})

        self.assertEqual(kodi.volume, 25)
        self.assertEqual(
            volume_frames(svc),
            [{"type": "volume", "sessionId": "s1", "level": 0.25, "muted": False}],
        )

    def test_volume_command_after_the_media_ended_is_applied(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(kodi, session_id=None)

        svc._handle_volume({"sessionId": "s1", "level": 0.25, "muted": False})
        self.assertEqual(kodi.volume, 25)

        svc._active_session_id = "s2"
        svc._handle_volume({"sessionId": "s1", "level": 0.5, "muted": False})
        self.assertEqual(kodi.volume, 25)

    def test_volume_changed_on_kodi_is_reported(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(kodi)

        kodi.volume, kodi.muted = 60, True
        svc._handle_internal_event({"type": "internal", "event": "volume_changed"})

        self.assertEqual(
            volume_frames(svc),
            [{"type": "volume", "sessionId": "s1", "level": 0.6, "muted": True}],
        )

    def test_no_report_without_an_active_session(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(kodi, session_id=None)

        svc._handle_internal_event({"type": "internal", "event": "volume_changed"})

        self.assertEqual(volume_frames(svc), [])

    def test_playback_start_reports_the_starting_level(self):
        # This report is what lets the phone's volume keys reach Kodi.
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(kodi)
        svc._player = FakePlayer()
        svc._newest_url = "http://a.example/new.mpd"
        svc._report_state = lambda *args, **kwargs: None

        svc.on_av_started()
        while not svc._command_queue.empty():
            svc._handle_command(svc._command_queue.get())

        self.assertEqual(
            volume_frames(svc),
            [{"type": "volume", "sessionId": "s1", "level": 0.3, "muted": False}],
        )

    def test_kodi_volume_notification_queues_a_report(self):
        svc = RecordingService()
        monitor = service.VibecastMonitor(svc)

        monitor.onNotification("xbmc", "Application.OnVolumeChanged", "{}")

        self.assertEqual(svc.volume_changes, 1)


class FakePlayer:
    def isPlaying(self):  # noqa: N802
        return True

    def getPlayingFile(self):  # noqa: N802
        return "http://a.example/new.mpd"


class RecordingService:
    def __init__(self):
        self.volume_changes = 0

    def enqueue_volume_changed(self):
        self.volume_changes += 1



if __name__ == "__main__":
    unittest.main()

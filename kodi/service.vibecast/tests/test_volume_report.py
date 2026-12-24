import json
import unittest
from unittest import mock

import kodi_stubs  # noqa: F401
import service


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


def make_service(test, kodi, session_id="s1"):
    svc = object.__new__(service.VibecastService)
    svc._init_state()
    svc._active_session_id = session_id
    svc._ws = FakeSocket()
    svc._ws_connected = True
    patcher = mock.patch.object(service.xbmc, "executeJSONRPC", kodi.execute)
    patcher.start()
    test.addCleanup(patcher.stop)
    return svc


def volume_frames(svc):
    return [frame for frame in svc._ws.frames if frame["type"] == "volume"]


class VolumeReportTests(unittest.TestCase):
    def test_volume_command_is_confirmed_with_kodis_level(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(self, kodi)

        svc._handle_volume({"sessionId": "s1", "level": 0.25, "muted": False})

        self.assertEqual(kodi.volume, 25)
        self.assertEqual(
            volume_frames(svc),
            [{"type": "volume", "sessionId": "s1", "level": 0.25, "muted": False}],
        )

    def test_volume_command_after_the_media_ended_is_applied(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(self, kodi, session_id=None)

        svc._handle_volume({"sessionId": "s1", "level": 0.25, "muted": False})
        self.assertEqual(kodi.volume, 25)

        svc._active_session_id = "s2"
        svc._handle_volume({"sessionId": "s1", "level": 0.5, "muted": False})
        self.assertEqual(kodi.volume, 25)

    def test_volume_changed_on_kodi_is_reported(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(self, kodi)

        kodi.volume, kodi.muted = 60, True
        svc._handle_internal_event({"type": "internal", "event": "volume_changed"})

        self.assertEqual(
            volume_frames(svc),
            [{"type": "volume", "sessionId": "s1", "level": 0.6, "muted": True}],
        )

    def test_volume_is_reported_without_an_active_session(self):
        # The receiver still steps the volume from the last reported level.
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(self, kodi, session_id=None)

        svc._handle_internal_event({"type": "internal", "event": "volume_changed"})

        self.assertEqual(
            volume_frames(svc),
            [{"type": "volume", "sessionId": None, "level": 0.3, "muted": False}],
        )

    def test_playback_start_reports_the_starting_level(self):
        # This report is what lets the phone's volume keys reach Kodi.
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(self, kodi)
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

    def test_a_level_that_was_reported_is_reported_again_only_for_a_command(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(self, kodi)
        svc._handle_volume({"sessionId": "s1", "level": 0.25, "muted": False})
        # Kodi's notification of that change.
        svc._handle_internal_event({"event": "volume_changed"})
        self.assertEqual(len(volume_frames(svc)), 1)
        svc._handle_volume({"sessionId": "s1", "level": 0.25, "muted": False})
        self.assertEqual(len(volume_frames(svc)), 2)

    def test_successive_volume_commands_are_applied_once(self):
        svc = make_service(self, FakeKodi(volume=30, muted=False))
        svc._handle_command = handled = mock.Mock()
        svc._player = FakePlayer()
        for level in (0.1, 0.2, 0.3):
            svc._command_queue.put(
                {"type": "volume", "sessionId": "s1", "level": level, "muted": False}
            )
        svc._tick()
        self.assertEqual([call.args[0]["level"] for call in handled.call_args_list], [0.3])

    def test_level_that_is_not_a_number_is_ignored(self):
        kodi = FakeKodi(volume=30, muted=False)
        svc = make_service(self, kodi)
        for level in (float("nan"), float("inf"), 10**400):
            svc._handle_volume({"sessionId": "s1", "level": level, "muted": True})
        self.assertEqual((kodi.volume, kodi.muted), (30, True))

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

import unittest

from kodi_stubs import FakeAddon
import service
from service import ServiceConfig, VibecastService, _resolve_hdcp_level


def config_with(settings):
    return ServiceConfig.from_addon(FakeAddon(settings), service._detect_resolution())


def register_frame_for(config):
    service = VibecastService.__new__(VibecastService)
    service._player_id = "player-1"
    service._config = config
    return service._build_register_frame()


class HdcpResolutionTests(unittest.TestCase):
    def test_auto_reports_2_2_on_android_and_1_4_elsewhere(self):
        self.assertEqual(_resolve_hdcp_level("auto", "android"), "2.2")
        self.assertEqual(_resolve_hdcp_level("auto", "linux"), "1.4")

    def test_explicit_values(self):
        self.assertEqual(_resolve_hdcp_level("1.4", "android"), "1.4")
        self.assertEqual(_resolve_hdcp_level("2.2", "linux"), "2.2")
        self.assertIsNone(_resolve_hdcp_level("none", "android"))

    def test_from_addon_resolves_auto_by_detected_platform(self):
        config = config_with({})
        self.assertEqual(config.platform, "android")
        self.assertEqual(config.hdcp_level, "2.2")
        self.assertEqual(config.widevine_level, "L1")

        config = config_with({"platform": "linux"})
        self.assertEqual(config.hdcp_level, "1.4")
        self.assertEqual(config.widevine_level, "L3")

    def test_ipv6_host_is_bracketed_in_the_address(self):
        for host in ("fd00::21", "[fd00::21]"):
            config = config_with({"server_host": host})
            self.assertEqual(config.ws_url, "ws://[fd00::21]:8010/player")

    def test_emptied_text_settings_fall_back(self):
        config = config_with({"server_host": " ", "player_name": "", "reconnect_seconds": ""})
        self.assertEqual(config.ws_url, "ws://127.0.0.1:8010/player")
        self.assertEqual(config.player_name, "Kodi")
        self.assertEqual(config.reconnect_seconds, 2.0)

    def test_seconds_stay_in_a_range_that_can_be_waited_for(self):
        for value, seconds in (("inf", 2.0), ("nan", 2.0), ("1e10", 3600.0), ("0", 0.2)):
            config = config_with({"reconnect_seconds": value})
            self.assertEqual(config.reconnect_seconds, seconds, value)

    def test_from_addon_honors_explicit_hdcp_setting(self):
        config = config_with({"hdcp_level": "none"})
        self.assertIsNone(config.hdcp_level)
        config = config_with({"hdcp_level": "1.4"})
        self.assertEqual(config.hdcp_level, "1.4")


class ResolutionAndCodecTests(unittest.TestCase):
    def test_resolution_auto_follows_the_detected_screen(self):
        config = config_with({})
        self.assertEqual((config.max_width, config.max_height), (1920, 1080))

    def test_resolution_presets_override_detection(self):
        config = config_with({"max_resolution": "2160p"})
        self.assertEqual((config.max_width, config.max_height), (3840, 2160))
        config = config_with({"max_resolution": "720p"})
        self.assertEqual((config.max_width, config.max_height), (1280, 720))

    def test_codec_toggles_default_to_the_safe_set(self):
        config = config_with({})
        self.assertEqual(config.video_codecs, ["h264", "hevc"])
        self.assertEqual(config.audio_codecs, ["aac", "ac3", "eac3"])

    def test_codec_toggles_select_and_fall_back(self):
        config = config_with({
            "video_h264": "false", "video_hevc": "false",
            "video_vp9": "true", "video_av1": "true",
            "audio_aac": "false", "audio_ac3": "false",
            "audio_eac3": "false", "audio_opus": "true",
        })
        self.assertEqual(config.video_codecs, ["vp9", "av1"])
        self.assertEqual(config.audio_codecs, ["opus"])

        everything_off = config_with({
            "video_h264": "false", "video_hevc": "false",
            "video_vp9": "false", "video_av1": "false",
            "audio_aac": "false", "audio_ac3": "false",
            "audio_eac3": "false", "audio_opus": "false",
        })
        # All-off falls back to the safest codec rather than registering nothing.
        self.assertEqual(everything_off.video_codecs, ["h264"])
        self.assertEqual(everything_off.audio_codecs, ["aac"])


class RegisterFrameHdcpTests(unittest.TestCase):
    def test_register_frame_carries_hdcp_level(self):
        frame = register_frame_for(config_with({}))
        capabilities = frame["player"]["capabilities"]
        self.assertEqual(capabilities["hdcpLevel"], "2.2")

    def test_register_frame_omits_hdcp_when_not_reported(self):
        frame = register_frame_for(config_with({"hdcp_level": "none"}))
        capabilities = frame["player"]["capabilities"]
        self.assertNotIn("hdcpLevel", capabilities)

    def test_long_player_name_is_cut_to_what_the_server_accepts(self):
        frame = register_frame_for(config_with({"player_name": "x" + "\u00e9" * 150}))
        self.assertEqual(frame["player"]["name"], "x" + "\u00e9" * 99)


if __name__ == "__main__":
    unittest.main()

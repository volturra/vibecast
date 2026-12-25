import json
import types
import unittest

from kodi_stubs import xbmcaddon
from service import VibecastService


class FakeListItem:
    def __init__(self):
        self.properties = {}

    def setProperty(self, key, value):
        self.properties[key] = value


class DrmConfigTests(unittest.TestCase):
    def _make_service(self):
        service = object.__new__(VibecastService)
        service._bridge_host = "127.0.0.1"
        service._bridge_port = 8010
        service._config = types.SimpleNamespace(rewrite_loopback_urls=False)
        return service

    def test_uses_drm_legacy_without_server_certificate(self):
        original_addon = self._with_isa_version("22.1.5")
        try:
            service = self._make_service()
            item = FakeListItem()
            ok, err = service._configure_drm(
                item,
                {
                    "system": "com.widevine.alpha",
                    "licenseUrl": "https://lic.example/wv",
                    "headers": {"X-Test": "1"},
                },
                "s1",
            )
        finally:
            xbmcaddon.Addon = original_addon
        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertEqual(
            item.properties["inputstream.adaptive.drm_legacy"],
            "com.widevine.alpha|https://lic.example/wv|X-Test=1",
        )
        self.assertNotIn("inputstream.adaptive.drm", item.properties)
        self.assertNotIn("inputstream.adaptive.server_certificate", item.properties)

    def _with_isa_version(self, version_or_exc):
        class FakeAddon:
            def __init__(self, _addon_id):
                pass

            def getAddonInfo(self, _key):
                if isinstance(version_or_exc, Exception):
                    raise version_or_exc
                return version_or_exc

        original_addon = xbmcaddon.Addon
        xbmcaddon.Addon = FakeAddon
        return original_addon

    def test_uses_drm_json_with_server_certificate_on_isa_22_1_5(self):
        original_addon = self._with_isa_version("22.1.5")
        try:
            service = self._make_service()
            item = FakeListItem()
            ok, err = service._configure_drm(
                item,
                {
                    "system": "com.widevine.alpha",
                    "licenseUrl": "https://lic.example/wv",
                    "headers": {"X-Test": "1"},
                    "serverCertificate": "Y2VydA==",
                    "audioRobustness": ["HW_SECURE_CRYPTO"],
                },
                "s1",
            )
        finally:
            xbmcaddon.Addon = original_addon
        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertNotIn("inputstream.adaptive.drm_legacy", item.properties)
        self.assertNotIn("inputstream.adaptive.server_certificate", item.properties)
        parsed = json.loads(item.properties["inputstream.adaptive.drm"])
        self.assertEqual(
            parsed,
            {
                "com.widevine.alpha": {
                    "license": {
                        "server_url": "https://lic.example/wv",
                        "server_certificate": "Y2VydA==",
                        "req_headers": "X-Test=1",
                    }
                }
            },
        )

    def test_the_drm_json_license_url_is_one_this_device_can_reach(self):
        original_addon = self._with_isa_version("22.1.5")
        try:
            service = self._make_service()
            service._config = types.SimpleNamespace(
                rewrite_loopback_urls=True, host="tv.local", port=8010, use_tls=False
            )
            item = FakeListItem()
            ok, _ = service._configure_drm(
                item,
                {
                    "system": "com.widevine.alpha",
                    "licenseUrl": "http://127.0.0.1:8010/license/s1-2?a=1|b",
                    "serverCertificate": "Y2VydA==",
                },
                "s1",
            )
        finally:
            xbmcaddon.Addon = original_addon
        self.assertTrue(ok)
        parsed = json.loads(item.properties["inputstream.adaptive.drm"])
        self.assertEqual(
            parsed["com.widevine.alpha"]["license"]["server_url"],
            "http://tv.local:8010/license/s1-2?a=1%7Cb",
        )

    def test_uses_drm_legacy_and_server_certificate_on_kodi_21(self):
        for version in ("21.5.9", "22.1.4", RuntimeError("addon missing")):
            original_addon = self._with_isa_version(version)
            try:
                service = self._make_service()
                item = FakeListItem()
                ok, err = service._configure_drm(
                    item,
                    {
                        "system": "com.widevine.alpha",
                        "licenseUrl": "https://lic.example/wv",
                        "headers": {"X-Test": "1"},
                        "serverCertificate": "Y2VydA==",
                        "audioRobustness": ["HW_SECURE_CRYPTO"],
                    },
                    "s1",
                )
            finally:
                xbmcaddon.Addon = original_addon
            self.assertTrue(ok)
            self.assertEqual(err, "")
            self.assertNotIn("inputstream.adaptive.drm", item.properties)
            self.assertEqual(
                item.properties["inputstream.adaptive.drm_legacy"],
                "com.widevine.alpha|https://lic.example/wv|X-Test=1",
            )
            self.assertEqual(
                item.properties["inputstream.adaptive.server_certificate"],
                "Y2VydA==",
            )

    def test_escapes_pipe_in_drm_legacy_license_url(self):
        service = self._make_service()
        item = FakeListItem()
        ok, err = service._configure_drm(
            item,
            {
                "system": "com.widevine.alpha",
                "licenseUrl": "https://lic.example/wv?a=1|X-Injected=2",
                "headers": {"X-Test": "1"},
            },
            "sess-1",
        )
        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertEqual(
            item.properties["inputstream.adaptive.drm_legacy"],
            "com.widevine.alpha|https://lic.example/wv?a=1%7CX-Injected=2|X-Test=1",
        )


if __name__ == "__main__":
    unittest.main()

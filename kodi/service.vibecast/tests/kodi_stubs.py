"""Kodi's modules, as far as the tests need them. Import before the add-on's modules."""

import sys
import types
import xml.etree.ElementTree as ElementTree
from pathlib import Path

ADDON_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ADDON_ROOT))


class Player:
    def __init__(self):
        pass


class Monitor:
    def __init__(self):
        pass


class FakeAddon:
    """An add-on with the defaults of settings.xml, except for `settings`."""

    def __init__(self, settings=None):
        root = ElementTree.parse(ADDON_ROOT / "resources" / "settings.xml")
        self.settings = {
            setting.get("id"): setting.findtext("default") for setting in root.iter("setting")
        }
        self.settings.update(settings or {})

    def getSettingString(self, key):
        return self.settings[key]

    def getSettingBool(self, key):
        return {"true": True, "false": False}[self.settings[key]]


class WindowXMLDialog:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    def getFocusId(self):
        raise AssertionError("Back actions must close before checking focus")


class WebSocketException(Exception):
    pass


def _module(name, **contents):
    module = types.ModuleType(name)
    vars(module).update(contents)
    sys.modules[name] = module
    return module


xbmc = _module(
    "xbmc",
    LOGDEBUG=0,
    LOGINFO=1,
    LOGWARNING=2,
    LOGERROR=3,
    Player=Player,
    Monitor=Monitor,
    log=lambda _message, _level=1: None,
    getInfoLabel={"System.ScreenWidth": "1920", "System.ScreenHeight": "1080"}.get,
    getCondVisibility=lambda condition: condition == "System.Platform.Android",
    executeJSONRPC=lambda _request: "{}",
)
xbmcaddon = _module("xbmcaddon", Addon=FakeAddon)
xbmcgui = _module(
    "xbmcgui", NOTIFICATION_INFO=1, NOTIFICATION_WARNING=2, WindowXMLDialog=WindowXMLDialog
)
xbmcvfs = _module("xbmcvfs")
websocket = _module(
    "websocket",
    WebSocketApp=object,
    WebSocketException=WebSocketException,
    setdefaulttimeout=lambda _seconds: None,
)

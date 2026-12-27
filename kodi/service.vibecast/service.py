from __future__ import annotations

import contextlib
import json
import math
import mimetypes
import os
import queue
import re
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse, urlsplit, urlunparse

import websocket
import xbmc
import xbmcaddon
import xbmcgui
import xbmcvfs

from protocol import (
    SETTINGS_SNAPSHOT,
    SETTINGS_UPDATE_RESULT,
    ProtocolError,
    decode_server_message,
    error_message,
    registration_message,
    request_headers,
    state_message,
    volume_message,
)
from settings_model import SettingsCatalog
from settings_ui import AppSettingsDialog

ADDON_ID = "service.vibecast"
ADDON_NAME = "vibecast"

INTERNAL_EVENT_TYPE = "__internal__"

# Sent when a newer connection registered this player id (e.g. a copied profile).
CLOSE_CODE_SUPERSEDED = 4001
# Sent when registration was rejected (e.g. loopback-only or invalid auth token).
CLOSE_CODE_REJECTED = 4003

CONNECTION_STATE_STARTING = "starting"
CONNECTION_STATE_WAITING = "waiting"
CONNECTION_STATE_CONNECTED = "connected"
CONNECTION_STATE_DISCONNECTED = "disconnected"

PLAYER_STATE_IDLE = "IDLE"
PLAYER_STATE_PLAYING = "PLAYING"
PLAYER_STATE_PAUSED = "PAUSED"
PLAYER_STATE_BUFFERING = "BUFFERING"

IDLE_REASON_CANCELLED = "CANCELLED"
IDLE_REASON_INTERRUPTED = "INTERRUPTED"
IDLE_REASON_FINISHED = "FINISHED"
IDLE_REASON_ERROR = "ERROR"

# Paths of the bridge's proxy routes; the session id comes next.
BRIDGE_PROXY_PATHS = ("/license/", "/manifest/")
BRIDGE_MEDIA_PATH = re.compile(r"/media/[0-9a-f]{32}/b[0-9]+")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

UNKNOWN_MIME_TYPE = "application/octet-stream"
# Kodi expands these audio and video types, and files with these endings. For disc
# images, it opens what they contain.
PLAYLIST_MIME_TYPES = {
    "audio/x-pn-realaudio",
    "audio/scpls",
    "audio/x-scpls",
    "video/x-ms-asf",
    "video/x-ms-asx",
    "video/x-ms-wax",
    "video/x-ms-wfs",
    "video/x-ms-wma",
    "video/x-ms-wmv",
    "video/x-ms-wvx",
}
PLAYLIST_ENDINGS = (
    ".asx",
    ".b4s",
    ".bdmv",
    ".cue",
    ".ifo",
    ".img",
    ".iso",
    ".m3u",
    ".nrg",
    ".pls",
    ".pxml",
    ".ram",
    ".strm",
    ".udf",
    ".url",
    ".wax",
    ".wpl",
    ".wvx",
    ".xsp",
    ".xspf",
)


def _kodi_url(url: str) -> str | None:
    """`url` in the form to give to Kodi, or None if it is not an HTTP URL. Kodi
    would open any protocol it knows, such as plugin:// or smb://, and takes what
    follows a "|" for options of its request."""
    if not url.lower().startswith(("http://", "https://")):
        return None
    return url.replace("|", "%7C")


def _url_host(host: str) -> str:
    """`host` as a URL needs it: an IPv6 address in brackets."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _is_kodi_playlist(url: str) -> bool:
    # Kodi ends the file name at any ";" too; unquote first so "%3B" is caught.
    parts = unquote(urlsplit(url).path).split(";")
    return any(part.lower().endswith(PLAYLIST_ENDINGS) for part in parts)


COMMAND_TICK_SECONDS = 0.1
# Shorter than the wait for the websocket thread in stop().
CONNECT_TIMEOUT_SECONDS = 4.0
STATE_REPORT_INTERVAL_SECONDS = 1.0
SEEK_COMMAND_DEBOUNCE_SECONDS = 0.25
SEEK_SETTLE_REPORT_SECONDS = 0.4
NEWEST_ITEM_TIMEOUT_SECONDS = 30.0
MAX_SETTING_SECONDS = 3600.0


def log(message: str, level: int = xbmc.LOGINFO) -> None:
    xbmc.log(f"[{ADDON_ID}] {message}", level)


def _setting_text(addon: xbmcaddon.Addon, key: str, default: str) -> str:
    """A setting that the user types, or `default` if it was emptied."""
    return addon.getSettingString(key).strip() or default


def _resolve_hdcp_level(value: str, platform: str) -> str | None:
    """Map the hdcp_level setting to the wire vocabulary (`1.4`/`2.2`) or
    `None` when HDCP is not reported. Kodi cannot read the negotiated HDMI
    link, so `auto` assumes the platform's typical link: Android TV devices
    (Shield, CCwGTV) negotiate HDCP 2.2 on essentially every modern TV, and
    other platforms default to the safer 1.4."""
    if value == "auto":
        return "2.2" if platform == "android" else "1.4"
    return None if value == "none" else value


#: Resolution presets offered by the max_resolution setting.
RESOLUTIONS: dict[str, tuple[int, int]] = {
    "720p": (1280, 720),
    "1080p": (1920, 1080),
    "2160p": (3840, 2160),
}


def _resolve_max_resolution(
    value: str, detected_width: int, detected_height: int
) -> tuple[int, int]:
    """Map the max_resolution setting to output dimensions; anything other
    than a known preset (including `auto`) follows Kodi's detected screen."""
    preset = RESOLUTIONS.get(value.strip().lower())
    return preset if preset else (detected_width, detected_height)


def _enabled_codecs(
    addon: xbmcaddon.Addon, entries: tuple[tuple[str, str], ...]
) -> list[str]:
    """Collect the codec tokens whose toggle is enabled; if everything is
    switched off, fall back to the first (safest) codec."""
    codecs = [
        token for token, setting_id in entries if addon.getSettingBool(setting_id)
    ]
    return codecs or [entries[0][0]]


VIDEO_CODEC_SETTINGS: tuple[tuple[str, str], ...] = (
    ("h264", "video_h264"),
    ("hevc", "video_hevc"),
    ("vp9", "video_vp9"),
    ("av1", "video_av1"),
)

AUDIO_CODEC_SETTINGS: tuple[tuple[str, str], ...] = (
    ("aac", "audio_aac"),
    ("ac3", "audio_ac3"),
    ("eac3", "audio_eac3"),
    ("opus", "audio_opus"),
)


def _parse_float(value: str, default: float, *, minimum: float) -> float:
    parsed = _coerce_float(value, default=default)
    return min(max(parsed, minimum), MAX_SETTING_SECONDS)


def _parse_port(value: str, default: int) -> int:
    try:
        parsed = int(value)
    except ValueError:
        return default
    if parsed < 1:
        return 1
    if parsed > 65535:
        return 65535
    return parsed


def _parse_int(value: str, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _detect_platform() -> str:
    checks = (
        ("System.Platform.Android", "android"),
        ("System.Platform.Windows", "windows"),
        ("System.Platform.OSX", "macos"),
        ("System.Platform.IOS", "ios"),
        ("System.Platform.Linux", "linux"),
    )
    for condition, name in checks:
        if xbmc.getCondVisibility(condition):
            return name
    return "linux"


def _detect_resolution() -> tuple[int, int]:
    width = _parse_int(xbmc.getInfoLabel("System.ScreenWidth"), 0)
    height = _parse_int(xbmc.getInfoLabel("System.ScreenHeight"), 0)
    return width, height


def _coerce_float(value: Any, *, default: float | None = None) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return default
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return default
    return number if math.isfinite(number) else default


def _coerce_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped:
        return None
    return stripped


def _coerce_url(value: Any) -> str | None:
    url = _coerce_str(value)
    if url is None:
        return None
    try:
        _ = urlparse(url).port
    except ValueError:
        return None
    return url


@dataclass(slots=True, frozen=True)
class ServiceConfig:
    host: str
    port: int
    use_tls: bool
    reconnect_seconds: float
    ping_interval: float
    ping_timeout: float
    rewrite_loopback_urls: bool
    show_notifications: bool
    debug_logging: bool
    player_name: str
    platform: str
    max_width: int
    max_height: int
    video_codecs: list[str]
    audio_codecs: list[str]
    hdr_enabled: bool
    widevine_level: str
    hdcp_level: str | None

    @classmethod
    def from_addon(
        cls, addon: xbmcaddon.Addon, screen: tuple[int, int]
    ) -> ServiceConfig:
        host = _setting_text(addon, "server_host", "127.0.0.1")
        port = _parse_port(_setting_text(addon, "server_port", "8010"), 8010)
        use_tls = addon.getSettingBool("use_tls")
        reconnect_seconds = _parse_float(
            addon.getSettingString("reconnect_seconds"),
            2.0,
            minimum=0.2,
        )
        ping_timeout = _parse_float(
            addon.getSettingString("ping_timeout"),
            10.0,
            minimum=1.0,
        )
        ping_interval = _parse_float(
            addon.getSettingString("ping_interval"),
            20.0,
            minimum=1.0,
        )
        if ping_interval <= ping_timeout:
            ping_interval = ping_timeout + 1.0

        # Player identity + capabilities: auto-detect, overridable in settings.
        platform = addon.getSettingString("platform")
        if platform == "auto":
            platform = _detect_platform()
        max_width, max_height = _resolve_max_resolution(
            addon.getSettingString("max_resolution"),
            *screen,
        )
        video_codecs = _enabled_codecs(addon, VIDEO_CODEC_SETTINGS)
        audio_codecs = _enabled_codecs(addon, AUDIO_CODEC_SETTINGS)
        widevine_level = addon.getSettingString("widevine_level")
        if widevine_level == "auto":
            widevine_level = "L1" if platform == "android" else "L3"
        hdcp_level = _resolve_hdcp_level(
            addon.getSettingString("hdcp_level"), platform
        )

        return cls(
            host=host,
            port=port,
            use_tls=use_tls,
            reconnect_seconds=reconnect_seconds,
            ping_interval=ping_interval,
            ping_timeout=ping_timeout,
            rewrite_loopback_urls=addon.getSettingBool("rewrite_loopback_urls"),
            show_notifications=addon.getSettingBool("show_notifications"),
            debug_logging=addon.getSettingBool("debug_logging"),
            player_name=_setting_text(addon, "player_name", "Kodi"),
            platform=platform,
            max_width=max_width or 1920,
            max_height=max_height or 1080,
            video_codecs=video_codecs,
            audio_codecs=audio_codecs,
            hdr_enabled=addon.getSettingBool("hdr"),
            widevine_level=widevine_level,
            hdcp_level=hdcp_level,
        )

    @property
    def ws_url(self) -> str:
        scheme = "wss" if self.use_tls else "ws"
        return f"{scheme}://{_url_host(self.host)}:{self.port}/player"


class VibecastPlayer(xbmc.Player):
    def __init__(self, service: VibecastService) -> None:
        super().__init__()
        self._service = service

    def onAVStarted(self) -> None:  # noqa: N802
        self._service.on_av_started()

    def onPlayBackStarted(self) -> None:  # noqa: N802
        # InputStream is not seekable until onAVStarted fires.
        self._service.on_item_opened()

    def onPlayBackPaused(self) -> None:  # noqa: N802
        self._service.on_playback_paused()

    def onPlayBackResumed(self) -> None:  # noqa: N802
        self._service.on_playback_resumed()

    def onPlayBackSeek(self, _time: int, _seek_offset: int) -> None:  # noqa: N802
        self._service.on_playback_seek()

    def onPlayBackSeekChapter(self, _chapter: int) -> None:  # noqa: N802
        self._service.on_playback_seek()

    def onPlayBackStopped(self) -> None:  # noqa: N802
        self._service.on_playback_stopped()

    def onPlayBackEnded(self) -> None:  # noqa: N802
        self._service.on_playback_ended()

    def onPlayBackError(self) -> None:  # noqa: N802
        self._service.on_playback_error()


class VibecastMonitor(xbmc.Monitor):
    def __init__(self, service: VibecastService) -> None:
        super().__init__()
        self._service = service

    def onSettingsChanged(self) -> None:  # noqa: N802
        self._service.enqueue_settings_changed()

    def onNotification(self, sender: str, method: str, _data: str) -> None:  # noqa: N802
        if method == "Application.OnVolumeChanged":
            self._service.enqueue_volume_changed()
            return
        if sender != ADDON_ID or method.rsplit(".", 1)[-1] != "open_app_settings":
            return
        self._service.enqueue_open_app_settings()


class VibecastService:
    def __init__(self) -> None:
        self._addon = xbmcaddon.Addon(id=ADDON_ID)
        # Detected once: playback can switch the display mode, which must not look
        # like a changed setting.
        self._screen = _detect_resolution()
        self._config = ServiceConfig.from_addon(self._addon, self._screen)
        self._player_id = self._ensure_player_id()
        self._settings_catalog = SettingsCatalog()
        self._settings_dialog: AppSettingsDialog | None = None
        self._monitor = VibecastMonitor(self)
        self._player = VibecastPlayer(self)
        self._init_state()

    def _init_state(self) -> None:
        self._state_lock = threading.RLock()
        self._ws_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._superseded = False

        self._ws: websocket.WebSocketApp | None = None
        self._ws_connected = False
        self._ws_thread: threading.Thread | None = None
        # Host and port of the latest connection attempt.
        self._ws_endpoint = ""
        self._last_ws_error: str | None = None
        # So that attempts that fail in the same way are logged once.
        self._logged_ws_error: str | None = None
        self._connection_state = CONNECTION_STATE_STARTING

        self._active_session_id: str | None = None
        # Echoed in reports so the receiver knows which load they are about.
        self._active_load_id: Any = None
        # Items that newer LOADs replaced and whose end Kodi has not reported.
        # Until it has, or it opens the newest item, callbacks and reports are
        # about a replaced item, so they carry a replaced load's id.
        self._replaced_items = 0
        # Replaced items that were already playing (onAVStarted fired).
        self._playing_replaced_items = 0
        # Replaced items for which Kodi already fired on_item_opened() (not AVStarted).
        self._opened_replaced_items = 0
        # Items passed to play() that Kodi has not reported as opened.
        self._opening_items = 0
        self._newest_url: str | None = None
        # URLs of replaced items so identical direct URLs do not match early.
        self._replaced_urls: set[str] = set()
        self._replaced_load_id: Any = None
        # When to give up on Kodi opening the newest item; set once an item that
        # counted as a replaced one ended.
        self._newest_due_at: float | None = None
        # Whether the newest item plays, so that pause() toggles it.
        self._newest_started = False
        # Identifies the check for inputstream.adaptive that the newest load waits for.
        self._inputstream_check: object | None = None
        self._inputstream_lock = threading.Lock()
        # Kodi opened an item that this add-on did not start.
        self._other_item_opened = False
        self._active_media: dict[str, Any] | None = None
        self._stream_queue: deque[dict[str, Any]] = deque()
        self._command_queue: queue.Queue[dict[str, Any]] = queue.Queue()

        self._state_hint = PLAYER_STATE_IDLE
        self._is_paused = False
        self._pending_seek = 0.0
        self._autoplay_enabled = True

        self._expected_stop_session_id: str | None = None
        self._expected_stop_reason: str | None = None

        self._last_state_key: tuple[Any, ...] | None = None
        self._last_known_time = 0.0
        self._last_known_duration: float | None = None
        self._next_state_report_at = 0.0
        # The latest volume report that this connection sent.
        self._last_volume_report: dict[str, Any] | None = None

        self._deferred_seek_session_id: str | None = None
        self._deferred_seek_position: float | None = None
        self._deferred_seek_apply_at: float | None = None
        self._deferred_seek_report_at: float | None = None

    def run(self) -> None:
        log(
            f"starting ({ADDON_NAME}) ws={self._config.ws_url} "
            f"reconnect={self._config.reconnect_seconds:.1f}s"
        )
        self._start_ws_thread()

        while not self._monitor.waitForAbort(COMMAND_TICK_SECONDS):
            self._tick()

        self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        # Without this add-on, no sender could stop the item.
        self._handle_stop({"sessionId": self._active_session_id})
        if self._opening_items and not self._player.isPlaying():
            self._player.stop()
        if self._settings_dialog is not None:
            self._settings_dialog.close()
        self._close_websocket()
        ws_thread = self._ws_thread
        if ws_thread is not None and ws_thread.is_alive():
            ws_thread.join(timeout=5.0)
        log("stopped")

    def _start_ws_thread(self) -> None:
        self._ws_thread = threading.Thread(
            target=self._ws_loop,
            name="vibecast-ws",
            daemon=True,
        )
        self._ws_thread.start()

    def _ws_loop(self) -> None:
        # Closing the socket does not interrupt a connection attempt.
        websocket.setdefaulttimeout(CONNECT_TIMEOUT_SECONDS)
        while not self._stop_event.is_set():
            ws_url = self._config.ws_url
            self._ws_endpoint = urlsplit(ws_url).netloc
            ws = websocket.WebSocketApp(
                ws_url,
                on_open=self._on_ws_open,
                on_message=self._on_ws_message,
                on_error=self._on_ws_error,
                on_close=self._on_ws_close,
            )

            with self._ws_lock:
                self._ws = ws

            try:
                ws.run_forever(
                    ping_interval=self._config.ping_interval,
                    ping_timeout=self._config.ping_timeout,
                    ping_payload="vibecast",
                    # vibecast applies its browser checks to any Origin, and they
                    # refuse a server named by a plain host name.
                    suppress_origin=True,
                )
            except (OSError, ValueError, websocket.WebSocketException) as exc:
                # ValueError: the configured host is not valid in a URL.
                self._log_ws_error(str(exc))
            finally:
                with self._ws_lock:
                    if self._ws is ws:
                        self._ws = None
                        self._ws_connected = False

            # Reconnecting would evict the other player, which would do the same.
            if self._superseded or self._stop_event.wait(
                self._config.reconnect_seconds
            ):
                break

    def _ensure_player_id(self) -> str:
        """Load a stable player id from the add-on profile, creating one once."""
        profile = xbmcvfs.translatePath(self._addon.getAddonInfo("profile"))
        try:
            os.makedirs(profile, exist_ok=True)
        except OSError:
            pass
        path = os.path.join(profile, "player_id")
        try:
            with open(path, "r", encoding="utf-8") as handle:
                existing = handle.read().strip()
            # A power loss can leave a file of the right size without its content.
            if existing and existing.isprintable():
                return existing
        except (OSError, UnicodeDecodeError):
            pass
        new_id = str(uuid.uuid4())
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(new_id)
        except OSError:
            log("could not persist player id", xbmc.LOGWARNING)
        return new_id

    def _build_register_frame(self) -> dict[str, Any]:
        cfg = self._config
        capabilities: dict[str, Any] = {
            "platform": cfg.platform,
            "drm": [
                {
                    "system": "com.widevine.alpha",
                    "securityLevel": cfg.widevine_level,
                },
                {"system": "org.w3.clearkey"},
            ],
            "videoCodecs": cfg.video_codecs,
            "audioCodecs": cfg.audio_codecs,
            "maxResolution": {"width": cfg.max_width, "height": cfg.max_height},
            "hdrFormats": ["hdr10"] if cfg.hdr_enabled else [],
            "frameRates": [24, 25, 30, 50, 60],
            "subtitleFormats": ["ttml", "vtt"],
        }
        if cfg.hdcp_level:
            capabilities["hdcpLevel"] = cfg.hdcp_level
        return registration_message(
            self._player_id,
            cfg.player_name,
            capabilities,
        )

    def _on_ws_open(self, ws: websocket.WebSocketApp) -> None:
        # The first frame must be the registration announcing this player's
        # identity + capabilities, before any state report. The server drops any
        # socket whose first frame isn't a valid `register`, so a failed send
        # means the connection is unusable: close it and let the loop reconnect
        # rather than marking it connected and sending reports into the void.
        try:
            ws.sock.settimeout(None)
            ws.send(json.dumps(self._build_register_frame(), separators=(",", ":")))
        except (AttributeError, OSError, websocket.WebSocketException) as exc:
            # AttributeError: the socket closed during the call.
            log(f"failed to send register frame: {exc}", xbmc.LOGWARNING)
            with self._ws_lock:
                self._last_ws_error = str(exc)
            ws.close()
            return
        with self._ws_lock:
            self._ws_connected = True
            self._last_ws_error = None
        self._logged_ws_error = None
        self._enqueue_internal_event("ws_open")
        if self._config.debug_logging:
            log(
                f"websocket connected; registered as "
                f"{self._config.player_name} ({self._player_id})",
                xbmc.LOGDEBUG,
            )

    def _on_ws_message(self, _ws: websocket.WebSocketApp, message: Any) -> None:
        if not isinstance(message, str):
            return

        try:
            payload = decode_server_message(message)
        except ProtocolError:
            log("ignoring malformed websocket payload", xbmc.LOGWARNING)
            return

        # Only this add-on may queue its internal events.
        if payload["type"].strip() != INTERNAL_EVENT_TYPE:
            self._command_queue.put(payload)

    def _on_ws_error(self, _ws: websocket.WebSocketApp, error: Any) -> None:
        error_text = str(error)
        with self._ws_lock:
            self._last_ws_error = error_text
        self._enqueue_internal_event("ws_error", error=error_text)
        self._log_ws_error(error_text)

    def _log_ws_error(self, error_text: str) -> None:
        if error_text != self._logged_ws_error:
            self._logged_ws_error = error_text
            log(f"websocket error: {error_text}", xbmc.LOGWARNING)

    def _on_ws_close(
        self,
        _ws: websocket.WebSocketApp,
        status_code: Any,
        close_message: Any,
    ) -> None:
        with self._ws_lock:
            self._ws_connected = False
        if status_code in (CLOSE_CODE_SUPERSEDED, CLOSE_CODE_REJECTED):
            self._superseded = True
        if self._stop_event.is_set():
            return
        self._enqueue_internal_event(
            "ws_close",
            statusCode=status_code,
            closeMessage=close_message,
            endpoint=self._ws_endpoint,
        )
        if self._config.debug_logging:
            log(
                f"websocket closed status={status_code} message={close_message}",
                xbmc.LOGDEBUG,
            )

    def _close_websocket(self) -> None:
        with self._ws_lock:
            ws = self._ws
        if ws is None:
            return
        try:
            ws.close()
        except (OSError, RuntimeError):
            return

    def _enqueue_internal_event(self, event: str, **data: Any) -> None:
        payload: dict[str, Any] = {
            "type": INTERNAL_EVENT_TYPE,
            "event": event,
        }
        payload.update(data)
        self._command_queue.put(payload)

    def enqueue_open_app_settings(self) -> None:
        self._enqueue_internal_event("open_app_settings")

    def enqueue_settings_changed(self) -> None:
        self._enqueue_internal_event("settings_changed")

    def enqueue_volume_changed(self) -> None:
        self._enqueue_internal_event("volume_changed")

    def enqueue_volume_report(self) -> None:
        self._enqueue_internal_event("volume_report")

    def _handle_command(self, payload: dict[str, Any]) -> None:
        command_type = _coerce_str(payload.get("type"))
        if command_type is None:
            return

        if command_type == INTERNAL_EVENT_TYPE:
            self._handle_internal_event(payload)
            return

        if command_type == SETTINGS_SNAPSHOT:
            self._handle_settings_snapshot(payload)
            return
        if command_type == SETTINGS_UPDATE_RESULT:
            self._handle_settings_update_result(payload)
            return

        if self._config.debug_logging:
            log(f"command: {command_type}", xbmc.LOGDEBUG)

        if command_type == "load":
            self._handle_load(payload)
            return
        if command_type == "play":
            self._handle_play(payload)
            return
        if command_type == "pause":
            self._handle_pause(payload)
            return
        if command_type == "seek":
            self._handle_seek(payload)
            return
        if command_type == "stop":
            self._handle_stop(payload)
            return
        if command_type == "volume":
            self._handle_volume(payload)

    def _handle_internal_event(self, payload: dict[str, Any]) -> None:
        event_name = _coerce_str(payload.get("event"))
        if event_name is None:
            return

        if event_name == "ws_open":
            self._handle_ws_open_event()
            return
        if event_name == "ws_close":
            status_code = payload.get("statusCode")
            close_message = payload.get("closeMessage")
            self._handle_ws_close_event(
                status_code, close_message, payload["endpoint"]
            )
            return
        if event_name == "open_app_settings":
            self._open_app_settings()
            return
        if event_name == "app_setting_edited":
            self._submit_settings_change(
                payload["appKey"], payload["settingKey"], payload["value"]
            )
            return
        if event_name == "inputstream_checked":
            self._handle_inputstream_checked(payload)
            return
        if event_name == "settings_changed":
            self._reload_config()
            return
        if event_name == "volume_changed":
            self._report_current_volume(only_if_changed=True)
            return
        if event_name == "volume_report":
            self._report_current_volume()
            return
        if event_name == "ws_error" and self._config.debug_logging:
            error_text = _coerce_str(payload.get("error"))
            if error_text is not None:
                log(f"websocket transient error: {error_text}", xbmc.LOGDEBUG)

    def _reload_config(self) -> None:
        """Apply changed add-on settings. The server learns the address and the
        capabilities of a player only when it connects, so those need a new
        connection."""
        previous = (self._config.ws_url, self._build_register_frame())
        self._config = ServiceConfig.from_addon(
            xbmcaddon.Addon(id=ADDON_ID), self._screen
        )
        if (self._config.ws_url, self._build_register_frame()) == previous:
            return
        if self._superseded and self._config.ws_url == previous[0]:
            # Reconnecting would evict the other player with this id.
            return
        log(f"settings changed; reconnecting to {self._config.ws_url}")
        if self._superseded:
            # The websocket thread ended when the other player took over.
            self._ws_thread.join()
            self._superseded = False
            self._start_ws_thread()
        else:
            self._close_websocket()

    def _handle_ws_open_event(self) -> None:
        self._last_volume_report = None
        if self._connection_state == CONNECTION_STATE_CONNECTED:
            return

        self._connection_state = CONNECTION_STATE_CONNECTED
        self._settings_catalog.set_connected(False)
        self._refresh_settings_dialog()
        endpoint = self._ws_endpoint
        log(f"connected to vibecast player endpoint {endpoint}")
        self._notify(
            f"Connected to vibecast ({endpoint})",
            xbmcgui.NOTIFICATION_INFO,
        )

    def _handle_ws_close_event(
        self, status_code: Any, close_message: Any, endpoint: str
    ) -> None:
        self._settings_catalog.set_connected(False)
        self._refresh_settings_dialog()
        last_error: str | None
        with self._ws_lock:
            last_error = self._last_ws_error
            self._last_ws_error = None

        # The receiver that owned the session is gone, so no sender could stop it.
        self._handle_stop({"sessionId": self._active_session_id})

        if status_code == CLOSE_CODE_SUPERSEDED:
            self._connection_state = CONNECTION_STATE_DISCONNECTED
            log(
                "another player registered this player id; not reconnecting. "
                "If this add-on profile was copied, delete its player_id file "
                "and restart the add-on.",
                xbmc.LOGERROR,
            )
            self._notify(
                "Another player uses this player's id. See the Kodi log.",
                xbmcgui.NOTIFICATION_WARNING,
            )
            return

        if status_code == CLOSE_CODE_REJECTED:
            self._connection_state = CONNECTION_STATE_DISCONNECTED
            reason = close_message or "player registration rejected"
            log(
                f"player registration rejected ({reason}); not reconnecting.",
                xbmc.LOGERROR,
            )
            self._notify(
                f"Player registration rejected: {reason}",
                xbmcgui.NOTIFICATION_WARNING,
            )
            return

        details = f" status={status_code} message={close_message}"
        if last_error:
            details = f"{details} error={last_error}"

        if self._connection_state == CONNECTION_STATE_CONNECTED:
            self._connection_state = CONNECTION_STATE_DISCONNECTED
            log(
                f"disconnected from vibecast player endpoint {endpoint}; retrying.{details}",
                xbmc.LOGWARNING,
            )
            self._notify(
                f"Disconnected from vibecast ({endpoint}); retrying.",
                xbmcgui.NOTIFICATION_WARNING,
            )
            return

        if self._connection_state == CONNECTION_STATE_STARTING:
            self._connection_state = CONNECTION_STATE_WAITING
            log(
                f"unable to connect to vibecast player endpoint {endpoint} yet; retrying.{details}",
                xbmc.LOGWARNING,
            )
            self._notify(
                f"Could not connect to vibecast yet ({endpoint}).",
                xbmcgui.NOTIFICATION_WARNING,
            )

    def _handle_settings_snapshot(self, payload: dict[str, Any]) -> None:
        try:
            self._settings_catalog.replace_snapshot(payload)
        except ProtocolError as exc:
            log(f"ignoring invalid settings snapshot: {exc}", xbmc.LOGWARNING)
            return
        self._refresh_settings_dialog()

    def _handle_settings_update_result(self, payload: dict[str, Any]) -> None:
        try:
            status = self._settings_catalog.apply_update_result(payload)
        except ProtocolError as exc:
            log(f"ignoring invalid settings update result: {exc}", xbmc.LOGWARNING)
            return
        self._refresh_settings_dialog()
        if self._config.debug_logging:
            log(f"settings update result: {status}", xbmc.LOGDEBUG)
        self._notify(f"App settings update: {status}", xbmcgui.NOTIFICATION_INFO)

    def _open_app_settings(self) -> None:
        if self._settings_dialog is None:
            addon_path = self._addon.getAddonInfo("path")
            dialog = AppSettingsDialog(
                "AppSettings.xml",
                addon_path,
                "Default",
                "1080i",
            )
            dialog.bind(self._settings_catalog, self._enqueue_app_setting)
            self._settings_dialog = dialog

        self._settings_dialog.show()
        self._settings_dialog.refresh()

    def _refresh_settings_dialog(self) -> None:
        if self._settings_dialog is not None:
            self._settings_dialog.refresh()

    def _enqueue_app_setting(self, app_key: str, setting_key: str, value: Any) -> None:
        self._enqueue_internal_event(
            "app_setting_edited", appKey=app_key, settingKey=setting_key, value=value
        )

    def _submit_settings_change(
        self,
        app_key: str,
        setting_key: str,
        value: Any,
    ) -> None:
        try:
            payload = self._settings_catalog.begin_update(
                str(uuid.uuid4()),
                app_key,
                setting_key,
                value,
            )
        except ProtocolError as exc:
            log(f"settings update rejected locally: {exc}", xbmc.LOGWARNING)
            return

        if not self._send_payload(payload):
            self._settings_catalog.set_connected(False)
        self._refresh_settings_dialog()

    def _notify(self, message: str, icon: int) -> None:
        if not self._config.show_notifications:
            return
        xbmcgui.Dialog().notification(
            ADDON_NAME,
            message,
            icon,
            4000,
            sound=False,
        )

    def _handle_load(self, payload: dict[str, Any]) -> None:
        session_id = _coerce_str(payload.get("sessionId"))
        if session_id is None:
            return
        load_id = payload.get("loadId")

        media = payload.get("media")
        if not isinstance(media, dict):
            self._report_error(
                session_id,
                "PLAYBACK_INVALID_LOAD",
                "Missing media object.",
                load_id=load_id,
            )
            return

        raw_streams = media.get("streams")
        if not isinstance(raw_streams, list):
            self._report_error(
                session_id,
                "PLAYBACK_INVALID_LOAD",
                "Missing streams list.",
                load_id=load_id,
            )
            return

        stream_queue = deque(
            stream for stream in raw_streams if isinstance(stream, dict)
        )
        if not stream_queue:
            self._report_error(
                session_id,
                "PLAYBACK_INVALID_LOAD",
                "No valid stream entries.",
                load_id=load_id,
            )
            return

        with self._state_lock:
            previous_session_id = self._active_session_id
            # The load that this one replaces never reached Kodi, so Kodi reports
            # no end for it. What that load replaced has been counted.
            never_opened = self._inputstream_check is not None
            if never_opened:
                pass
            elif (
                self._player.isPlaying()
                or previous_session_id is not None
                or self._expected_stop_session_id is not None
            ):
                self._replaced_items += 1
                if self._opening_items == 0:
                    if self._newest_started:
                        self._playing_replaced_items += 1
                    else:
                        self._opened_replaced_items += 1
                if self._newest_url is not None:
                    self._replaced_urls.add(self._newest_url)
            else:
                self._opening_items = 0
            # Load ids restart with each session; 0 matches no load.
            if previous_session_id != session_id:
                self._replaced_load_id = 0
            elif not never_opened:
                self._replaced_load_id = self._active_load_id
            if previous_session_id is not None and previous_session_id != session_id:
                self._interrupt_session(previous_session_id, never_opened=never_opened)

            self._active_session_id = session_id
            self._active_load_id = load_id
            self._inputstream_check = None
            self._newest_started = False
            self._newest_due_at = None
            self._active_media = media
            self._stream_queue = stream_queue
            self._state_hint = PLAYER_STATE_BUFFERING
            self._is_paused = False
            self._pending_seek = max(
                _coerce_float(media.get("startTime"), default=0.0) or 0.0, 0.0
            )
            self._autoplay_enabled = media.get("autoplay") is not False
            self._last_state_key = None
            self._last_known_time = self._pending_seek
            self._last_known_duration = _coerce_float(
                media.get("duration"), default=None
            )
            self._clear_deferred_seek_locked()

        self._report_state(
            session_id, PLAYER_STATE_BUFFERING, force=True, load_id=load_id
        )
        # A sender may change the volume before playback starts, and the
        # receiver must know the level that change is relative to.
        self._report_current_volume()
        if not self._play_next_stream_candidate(session_id):
            self._fail_load(session_id)

    def _handle_inputstream_checked(self, payload: dict[str, Any]) -> None:
        session_id = payload["sessionId"]
        with self._state_lock:
            if self._inputstream_check is not payload["check"]:
                # A stop or a newer load came first.
                return
            self._inputstream_check = None

        if payload["ready"]:
            started, reason = self._start_stream(
                session_id, payload["stream"], inputstream_ready=True
            )
            if started:
                return
            self._log_rejected_stream(reason)
        if not self._play_next_stream_candidate(session_id):
            self._fail_load(session_id)

    def _fail_load(self, session_id: str) -> None:
        with self._state_lock:
            self._forget_replaced_items_locked()
        self._report_error(
            session_id,
            "PLAYBACK_LOAD_FAILED",
            "No stream candidate could be started.",
        )
        self._report_state(
            session_id,
            PLAYER_STATE_IDLE,
            idle_reason=IDLE_REASON_ERROR,
            force=True,
        )
        self._clear_active_session(session_id)
        # The item this load was to replace may still be playing.
        if self._player.isPlaying():
            with self._state_lock:
                if self._expected_stop_session_id is None:
                    self._expected_stop_session_id = session_id
                    self._expected_stop_reason = IDLE_REASON_ERROR
            self._player.stop()

    def _handle_play(self, payload: dict[str, Any]) -> None:
        session_id = _coerce_str(payload.get("sessionId"))
        if not self._is_active_session(session_id):
            return

        with self._state_lock:
            is_playing = self._player.isPlaying()
            self._state_hint = PLAYER_STATE_PLAYING
            should_toggle = self._is_paused and is_playing and self._newest_started
            self._is_paused = False
            # For an item that is still opening.
            self._autoplay_enabled = True
            pending_seek = self._take_deferred_seek_for_playback_locked(
                session_id, is_playing and self._newest_started
            )

        if pending_seek is not None:
            self._seek_player(pending_seek)
        if should_toggle:
            self._player.pause()
        if pending_seek is None:
            self._report_current_state(force=True)

    def _handle_pause(self, payload: dict[str, Any]) -> None:
        session_id = _coerce_str(payload.get("sessionId"))
        if not self._is_active_session(session_id):
            return

        with self._state_lock:
            is_playing = self._player.isPlaying()
            self._state_hint = PLAYER_STATE_PAUSED
            should_toggle = (
                not self._is_paused and is_playing and self._newest_started
            )
            self._is_paused = True
            # For an item that is still opening.
            self._autoplay_enabled = False
            pending_seek = self._take_deferred_seek_for_playback_locked(
                session_id, is_playing and self._newest_started
            )

        if pending_seek is not None:
            self._seek_player(pending_seek)
        if should_toggle:
            self._player.pause()
        if pending_seek is None:
            self._report_current_state(force=True)

    def _handle_seek(self, payload: dict[str, Any]) -> None:
        session_id = _coerce_str(payload.get("sessionId"))
        if not self._is_active_session(session_id):
            return
        if session_id is None:
            return

        position = _coerce_float(payload.get("position"), default=0.0)
        if position is None:
            position = 0.0
        if position < 0:
            position = 0.0

        now = time.monotonic()
        with self._state_lock:
            self._pending_seek = position
            self._last_known_time = position
            self._state_hint = PLAYER_STATE_BUFFERING
            self._deferred_seek_session_id = session_id
            self._deferred_seek_position = position
            self._deferred_seek_apply_at = now + SEEK_COMMAND_DEBOUNCE_SECONDS
            self._deferred_seek_report_at = now + SEEK_SETTLE_REPORT_SECONDS

        # Report position immediately so the sender UI tracks the drag.
        # The actual Kodi seekTime() is deferred until the drag settles.
        self._report_state(session_id, PLAYER_STATE_BUFFERING, force=True)

    def _handle_stop(self, payload: dict[str, Any]) -> None:
        session_id = _coerce_str(payload.get("sessionId"))
        if not self._is_active_session(session_id):
            return
        if session_id is None:
            return

        with self._state_lock:
            preparing = self._inputstream_check is not None
            # Kodi is still ending an item of the session that this one interrupted.
            other_ends = preparing and self._expected_stop_session_id not in (
                None,
                session_id,
            )
            self._inputstream_check = None
            if not other_ends:
                self._expected_stop_session_id = session_id
                self._expected_stop_reason = IDLE_REASON_CANCELLED
            self._forget_replaced_items_locked()
            self._clear_deferred_seek_locked()

        if self._player.isPlaying():
            # Also if it is the item that ends: Kodi may have opened it only now.
            self._player.stop()
            if not other_ends:
                return

        if preparing and not other_ends:
            # Kodi has no item whose end it could report.
            with self._state_lock:
                self._expected_stop_session_id = None
                self._expected_stop_reason = None
        self._report_state(
            session_id,
            PLAYER_STATE_IDLE,
            idle_reason=IDLE_REASON_CANCELLED,
            force=True,
        )
        self._clear_active_session(session_id)

    def _handle_volume(self, payload: dict[str, Any]) -> None:
        session_id = _coerce_str(payload.get("sessionId"))
        # vibecast sends the volume once, also after the session's media ended.
        if self._active_session_id is not None and not self._is_active_session(
            session_id
        ):
            return

        level = _coerce_float(payload.get("level"), default=None)
        if level is not None:
            if level < 0:
                level = 0.0
            if level > 1:
                level = 1.0
            volume_percent = int(round(level * 100))
            self._json_rpc("Application.SetVolume", {"volume": volume_percent})

        muted = payload.get("muted")
        if isinstance(muted, bool):
            self._json_rpc("Application.SetMute", {"mute": muted})

        # Confirm the command with the level Kodi reached.
        self._report_current_volume()

    def _play_next_stream_candidate(self, session_id: str) -> bool:
        while True:
            with self._state_lock:
                if not self._is_active_session(session_id):
                    return False
                if not self._stream_queue:
                    return False
                candidate = self._stream_queue.popleft()

            ok, error_message = self._start_stream(session_id, candidate)
            if ok:
                return True

            self._log_rejected_stream(error_message)

    def _log_rejected_stream(self, reason: str) -> None:
        if self._config.debug_logging:
            log(f"stream candidate rejected: {reason}", xbmc.LOGDEBUG)

    def _start_stream(
        self,
        session_id: str,
        stream: dict[str, Any],
        *,
        inputstream_ready: bool = False,
    ) -> tuple[bool, str]:
        """Start `stream`, or first the check that inputstream.adaptive can play it."""
        stream_url = _coerce_url(stream.get("url"))
        if stream_url is None:
            return False, "missing or malformed stream URL"

        stream_url = _kodi_url(self._rebase_bridge_url(stream_url, session_id))
        if stream_url is None:
            return False, "not an HTTP URL"

        content_type = _coerce_str(stream.get("contentType"))
        protocol, mime_type = self._infer_protocol(stream_url, content_type)
        if _is_kodi_playlist(stream_url):
            return False, "playlist files are not supported"

        drm = stream.get("drm")
        if protocol is None and isinstance(drm, dict):
            if content_type and mime_type != UNKNOWN_MIME_TYPE:
                return False, f"no DRM support for {mime_type}"
            # Kodi cannot play a protected file by itself, so assume DASH.
            protocol, mime_type = "mpd", "application/dash+xml"
        if protocol is not None and not inputstream_ready:
            self._check_inputstream(session_id, stream, protocol, drm)
            return True, ""

        # Headers the stream's CDN requires (e.g. a User-Agent its token is
        # bound to).
        headers = request_headers(stream)
        item_url = stream_url
        if protocol is None and headers:
            item_url = f"{stream_url}|{headers}"

        list_item = xbmcgui.ListItem(path=item_url, offscreen=True)
        # Kodi would ask the stream's server for a missing type, and open the
        # entries of a playlist, which can have any protocol it knows.
        list_item.setMimeType(mime_type)
        list_item.setContentLookup(False)
        if protocol is not None:
            list_item.setProperty("inputstream", "inputstream.adaptive")

        with self._state_lock:
            media = self._active_media

        self._populate_metadata(list_item, media)

        # Kodi 21+ splits manifest and segment headers.
        if protocol is not None and headers:
            list_item.setProperty("inputstream.adaptive.manifest_headers", headers)
            list_item.setProperty("inputstream.adaptive.stream_headers", headers)

        if isinstance(drm, dict):
            success, reason = self._configure_drm(list_item, drm, session_id)
            if not success:
                return False, reason

        if self._config.debug_logging:
            # The path can hold a proxy token and the query a signature.
            log(
                f"starting playback host={urlparse(stream_url).netloc.rpartition('@')[2]} "
                f"protocol={protocol} session={session_id}",
                xbmc.LOGDEBUG,
            )

        with self._state_lock:
            self._opening_items += 1
            self._newest_url = item_url
            self._newest_started = False
            if self._newest_due_at is not None:
                # Preparing the item may have taken most of the time allowed.
                self._newest_due_at = time.monotonic() + NEWEST_ITEM_TIMEOUT_SECONDS
        self._player.play(item=item_url, listitem=list_item)
        return True, ""

    def _check_inputstream(
        self, session_id: str, stream: dict[str, Any], protocol: str, drm: Any
    ) -> None:
        # In its own thread: it can ask the user and download the Widevine module,
        # and the service must go on handling commands.
        check = object()
        with self._state_lock:
            self._inputstream_check = check
            self._newest_started = False
        # One at a time, so that Kodi shows one Widevine prompt. A stream without DRM
        # does not wait for the user's answer to it.
        lock = self._inputstream_lock if drm else contextlib.nullcontext()

        def run() -> None:
            try:
                with lock:
                    if self._inputstream_check is not check:
                        # Do not ask the user for a load that has ended.
                        return
                    ready = self._ensure_inputstream(protocol, drm)
            except Exception as exc:  # noqa: BLE001 - errors of another add-on
                log(f"inputstream check failed: {exc}", xbmc.LOGERROR)
                ready = False
            if not ready:
                log("inputstream.adaptive cannot play this stream", xbmc.LOGWARNING)
            self._enqueue_internal_event(
                "inputstream_checked",
                check=check,
                sessionId=session_id,
                stream=stream,
                ready=ready,
            )

        threading.Thread(target=run, name="vibecast-inputstream", daemon=True).start()

    def _ensure_inputstream(self, protocol: str, drm: Any) -> bool:
        try:
            from inputstreamhelper import (
                Helper,  # pylint: disable=import-outside-toplevel
            )
        except ImportError:
            log("inputstreamhelper import failed", xbmc.LOGERROR)
            return False

        drm_argument: str | None = None
        if isinstance(drm, dict):
            drm_system = _coerce_str(drm.get("system"))
            if drm_system == "com.widevine.alpha":
                drm_argument = "com.widevine.alpha"

        helper = (
            Helper(protocol, drm=drm_argument) if drm_argument else Helper(protocol)
        )
        return bool(helper.check_inputstream())

    def _isa_supports_drm_json(self) -> bool:
        try:
            version = _coerce_str(
                xbmcaddon.Addon("inputstream.adaptive").getAddonInfo("version")
            )
        except Exception:
            return False
        if version is None:
            return False
        parts = []
        for token in version.split("."):
            match = re.match(r"(\d+)", token)
            if match is None:
                break
            parts.append(int(match.group(1)))
            if len(parts) == 3:
                break
        if not parts:
            return False
        while len(parts) < 3:
            parts.append(0)
        return tuple(parts) >= (22, 1, 5)

    def _configure_drm(
        self,
        list_item: xbmcgui.ListItem,
        drm: dict[str, Any],
        session_id: str | None = None,
    ) -> tuple[bool, str]:
        drm_system = _coerce_str(drm.get("system"))
        if drm_system is None:
            return False, "missing DRM system"

        license_url = _coerce_url(drm.get("licenseUrl"))
        if license_url is None:
            return False, "missing or malformed DRM license URL"

        license_url = _kodi_url(self._rebase_bridge_url(license_url, session_id or ""))
        if license_url is None:
            return False, "the DRM license URL is not an HTTP URL"

        headers_value = request_headers(drm)

        server_certificate = _coerce_str(drm.get("serverCertificate"))
        audio_robustness = drm.get("audioRobustness")
        if isinstance(audio_robustness, list) and audio_robustness:
            log(
                f"ignoring audioRobustness on Kodi InputStream Adaptive: {audio_robustness}",
                xbmc.LOGDEBUG,
            )

        if server_certificate is not None and self._isa_supports_drm_json():
            license_cfg: dict[str, Any] = {
                "server_url": license_url,
                "server_certificate": server_certificate,
            }
            if headers_value:
                license_cfg["req_headers"] = headers_value
            list_item.setProperty(
                "inputstream.adaptive.drm",
                json.dumps({drm_system: {"license": license_cfg}}),
            )
            return True, ""

        # Kodi 21+ (InputStream Adaptive < 22.1.5) ignores `inputstream.adaptive.drm`;
        # configure license URL/headers via `drm_legacy` and pass any server certificate
        # through the legacy property.
        drm_legacy_parts = [
            drm_system.replace("|", "%7C"),
            license_url.replace("|", "%7C"),
        ]
        if headers_value:
            drm_legacy_parts.append(headers_value)
        list_item.setProperty(
            "inputstream.adaptive.drm_legacy",
            "|".join(drm_legacy_parts),
        )
        if server_certificate is not None:
            list_item.setProperty(
                "inputstream.adaptive.server_certificate",
                server_certificate,
            )
        return True, ""

    def _populate_metadata(
        self,
        list_item: xbmcgui.ListItem,
        media: dict[str, Any] | None,
    ) -> None:
        if media is None:
            return

        title = _coerce_str(media.get("title"))
        subtitle = _coerce_str(media.get("subtitle"))

        if title is not None or subtitle is not None:
            tag = list_item.getVideoInfoTag()
            if title is not None:
                tag.setTitle(title)
            if subtitle is not None:
                tag.setPlot(subtitle)

        images = media.get("images")
        if not isinstance(images, list):
            return

        for image in images:
            if not isinstance(image, dict):
                continue
            image_url = _kodi_url(_coerce_str(image.get("url")) or "")
            if image_url is None:
                continue
            list_item.setArt(
                {
                    "thumb": image_url,
                    "icon": image_url,
                    "fanart": image_url,
                }
            )
            return

    def _infer_protocol(
        self, stream_url: str, content_type: str | None
    ) -> tuple[str | None, str]:
        """The inputstream.adaptive protocol, or None for a single media file
        that Kodi plays by itself, and the MIME type."""
        lowered_type = (content_type or "").partition(";")[0].strip().lower()
        lowered_url = urlparse(stream_url).path.lower()

        if "mpegurl" in lowered_type or lowered_url.endswith(".m3u8"):
            return "hls", "application/vnd.apple.mpegurl"
        if "dash" in lowered_type or lowered_url.endswith(".mpd"):
            return "mpd", "application/dash+xml"
        # Servers of Smooth Streaming also have single files below an .ism path.
        if "ms-sstr" in lowered_type or (
            re.search(r"\.isml?(/|$)", lowered_url)
            and (
                lowered_url.endswith("/manifest")
                or not lowered_type.startswith(("audio/", "video/"))
            )
        ):
            return "ism", "application/vnd.ms-sstr+xml"
        if not lowered_type:
            # Only the file name: guess_type fails on some paths, such as "//[x".
            file_name = lowered_url.rpartition("/")[2]
            lowered_type = mimetypes.guess_type(file_name)[0] or ""
        if (
            not lowered_type.startswith(("audio/", "video/"))
            or lowered_type in PLAYLIST_MIME_TYPES
        ):
            return None, UNKNOWN_MIME_TYPE
        return None, lowered_type

    def _is_active_session(self, session_id: str | None) -> bool:
        if session_id is None:
            return False
        with self._state_lock:
            return session_id == self._active_session_id

    def _interrupt_session(
        self, previous_session_id: str, *, never_opened: bool
    ) -> None:
        playing = self._player.isPlaying()
        if never_opened and (
            not playing or self._expected_stop_session_id is not None
        ):
            # Kodi has no item of this session, or is ending an older session's.
            playing = False
        else:
            self._expected_stop_session_id = previous_session_id
            self._expected_stop_reason = IDLE_REASON_INTERRUPTED

        if playing:
            self._player.stop()
        else:
            self._report_state(
                previous_session_id,
                PLAYER_STATE_IDLE,
                idle_reason=IDLE_REASON_INTERRUPTED,
                force=True,
            )

    def _clear_active_session(self, session_id: str | None) -> None:
        with self._state_lock:
            if session_id is not None and self._active_session_id != session_id:
                return

            self._active_session_id = None
            self._inputstream_check = None
            self._forget_replaced_items_locked()
            self._active_media = None
            self._stream_queue.clear()
            self._state_hint = PLAYER_STATE_IDLE
            self._is_paused = False
            self._pending_seek = 0.0
            self._autoplay_enabled = True
            self._last_state_key = None
            self._clear_deferred_seek_locked()

    def _reported_load_id(self) -> Any:
        with self._state_lock:
            if self._replaced_items:
                return self._replaced_load_id
            return self._active_load_id

    def _report_error(
        self, session_id: str, code: str, message: str, *, load_id: Any = None
    ) -> None:
        if load_id is None:
            load_id = self._reported_load_id()
        self._send_payload(error_message(session_id, load_id, code, message))

    def _report_current_volume(self, *, only_if_changed: bool = False) -> None:
        """Report Kodi's volume, so the receiver shows the real level and
        forwards receiver-level volume changes (phone keys, device slider)
        here. Also without a session: the receiver keeps sending the volume
        after a session's media ended."""
        with self._state_lock:
            session_id = self._active_session_id
        result = self._json_rpc(
            "Application.GetProperties", {"properties": ["volume", "muted"]}
        )
        if not isinstance(result, dict):
            return
        volume = _coerce_float(result.get("volume"), default=None)
        muted = result.get("muted")
        if volume is None or not isinstance(muted, bool):
            return
        report = volume_message(session_id, min(max(volume / 100.0, 0.0), 1.0), muted)
        if only_if_changed and report == self._last_volume_report:
            return
        if self._send_payload(report):
            self._last_volume_report = report

    def _report_current_state(self, *, force: bool) -> None:
        with self._state_lock:
            session_id = self._active_session_id

        if session_id is None:
            return

        state = self._current_player_state()
        self._report_state(session_id, state, force=force)

    def _current_player_state(self) -> str:
        with self._state_lock:
            state = self._state_hint
            is_paused = self._is_paused
            started = self._newest_started

        if not started:
            # Kodi can say that it plays an item that it is still opening.
            return PLAYER_STATE_BUFFERING if state == PLAYER_STATE_PLAYING else state
        if self._player.isPlaying():
            return PLAYER_STATE_PAUSED if is_paused else PLAYER_STATE_PLAYING
        return state

    def _report_state(
        self,
        session_id: str,
        player_state: str,
        *,
        idle_reason: str | None = None,
        force: bool,
        load_id: Any = None,
    ) -> None:
        current_time, duration = self._player_metrics(player_state)
        rounded_duration: float | str = (
            "none" if duration is None else round(duration, 1)
        )

        state_key = (
            session_id,
            player_state,
            idle_reason,
            round(current_time, 1),
            rounded_duration,
        )

        with self._state_lock:
            if not force and state_key == self._last_state_key:
                return
            self._last_state_key = state_key

        if load_id is None:
            load_id = self._reported_load_id()
        self._send_payload(
            state_message(
                session_id, load_id, player_state, current_time, duration, idle_reason
            )
        )

    def _player_metrics(self, player_state: str) -> tuple[float, float | None]:
        # While an item is being replaced or opened, the player does not describe it.
        # Until a seek settles, the player can still be at the old position.
        if (
            player_state == PLAYER_STATE_IDLE
            or self._replaced_items
            or not self._newest_started
            or self._deferred_seek_report_at is not None
        ):
            return self._last_known_time, self._last_known_duration

        if not self._player.isPlaying():
            return self._last_known_time, self._last_known_duration

        current_time = self._safe_player_time()
        if current_time is not None:
            self._last_known_time = current_time

        duration = self._safe_player_duration()
        if duration is not None and duration > 0:
            self._last_known_duration = duration

        return self._last_known_time, self._last_known_duration

    def _safe_player_time(self) -> float | None:
        try:
            return max(self._player.getTime(), 0.0)
        except RuntimeError:
            return None

    def _safe_player_duration(self) -> float | None:
        try:
            duration = self._player.getTotalTime()
        except RuntimeError:
            return None
        if duration <= 0:
            return None
        return duration

    def _send_payload(self, payload: dict[str, Any]) -> bool:
        message = json.dumps(payload, separators=(",", ":"))
        with self._ws_lock:
            ws = self._ws
            connected = self._ws_connected
        if ws is None or not connected:
            return False

        try:
            ws.send(message)
        except (AttributeError, OSError, websocket.WebSocketException):
            # AttributeError: the socket closed during the call.
            return False
        return True

    def _json_rpc(self, method: str, params: dict[str, Any]) -> Any:
        """Call Kodi and return its result, or None if it refused the call."""
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }
        try:
            response = json.loads(xbmc.executeJSONRPC(json.dumps(payload)))
        except (TypeError, ValueError):
            response = None
        if not isinstance(response, dict) or "result" not in response:
            log(f"Kodi refused {method}", xbmc.LOGWARNING)
            return None
        return response["result"]

    def _rebase_bridge_url(self, url: str, session_id: str) -> str:
        """Replace the bridge's own address, which it takes from its bind
        address, with the one this add-on reaches it at. In other URLs, replace
        only a loopback host."""
        if not self._config.rewrite_loopback_urls:
            return url

        parsed = urlparse(url)
        # The receiver's proxy key starts with the session id, but media has a
        # random token.
        is_proxied = parsed.path.startswith(
            tuple(path + session_id for path in BRIDGE_PROXY_PATHS)
        ) or bool(BRIDGE_MEDIA_PATH.fullmatch(parsed.path))
        if not is_proxied and parsed.hostname not in LOOPBACK_HOSTS:
            return url

        replacement_host = self._config.host
        if not replacement_host:
            return url

        netloc_host = _url_host(replacement_host)
        scheme = parsed.scheme
        port = parsed.port
        if is_proxied:
            scheme = "https" if self._config.use_tls else "http"
            port = self._config.port
        if port is not None:
            netloc_host = f"{netloc_host}:{port}"

        rewritten = parsed._replace(scheme=scheme, netloc=netloc_host)
        return urlunparse(rewritten)

    def _coalesce_commands(
        self, commands: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Keep only the last one of successive seek or volume commands."""
        reduced: list[dict[str, Any]] = []
        for command in commands:
            command_type = _coerce_str(command.get("type"))
            if command_type not in ("seek", "volume"):
                reduced.append(command)
                continue

            session_id = _coerce_str(command.get("sessionId"))
            if session_id is None or not reduced:
                reduced.append(command)
                continue

            previous = reduced[-1]
            previous_type = _coerce_str(previous.get("type"))
            previous_session = _coerce_str(previous.get("sessionId"))
            if previous_type == command_type and previous_session == session_id:
                reduced[-1] = command
                continue

            reduced.append(command)
        return reduced

    def _seek_player(self, position: float) -> None:
        # Playback can end after the caller checked it; Kodi then raises.
        try:
            self._player.seekTime(position)
        except RuntimeError as exc:
            log(f"seek failed: {exc}", xbmc.LOGDEBUG)

    def _process_deferred_seek(self) -> None:
        now = time.monotonic()
        with self._state_lock:
            session_id = self._deferred_seek_session_id
            position = self._deferred_seek_position
            apply_at = self._deferred_seek_apply_at

        if session_id is None or position is None or apply_at is None:
            return
        if now < apply_at:
            return
        if not self._is_active_session(session_id):
            with self._state_lock:
                self._clear_deferred_seek_locked()
            return

        # An item that is still opening starts at _pending_seek.
        if self._newest_started and self._player.isPlaying():
            self._seek_player(position)

        with self._state_lock:
            self._deferred_seek_position = None
            self._deferred_seek_apply_at = None

    def _flush_settled_seek_report(self) -> None:
        now = time.monotonic()
        with self._state_lock:
            report_at = self._deferred_seek_report_at
            session_id = self._active_session_id

        if report_at is None or now < report_at:
            return

        if session_id is None:
            with self._state_lock:
                self._deferred_seek_report_at = None
            return

        with self._state_lock:
            self._deferred_seek_report_at = None
        self._report_state(session_id, self._current_player_state(), force=True)

    def _take_deferred_seek_for_playback_locked(
        self, session_id: str | None, is_playing: bool
    ) -> float | None:
        pending_session = self._deferred_seek_session_id
        pending_position = self._deferred_seek_position
        if (
            is_playing
            and pending_session is not None
            and pending_session == session_id
            and pending_position is not None
        ):
            # Flush the seek now but keep _deferred_seek_report_at so the
            # settled report carries the post-seek time and target state.
            self._deferred_seek_session_id = None
            self._deferred_seek_position = None
            self._deferred_seek_apply_at = None
            return pending_position
        self._clear_deferred_seek_locked()
        return None

    def _clear_deferred_seek_locked(self) -> None:
        self._deferred_seek_session_id = None
        self._deferred_seek_position = None
        self._deferred_seek_apply_at = None
        self._deferred_seek_report_at = None

    def _tick(self) -> None:
        queued_commands: list[dict[str, Any]] = []
        while True:
            try:
                queued_commands.append(self._command_queue.get_nowait())
            except queue.Empty:
                break

        for command in self._coalesce_commands(queued_commands):
            self._handle_command(command)

        self._process_deferred_seek()
        self._flush_settled_seek_report()
        self._fail_missing_newest_item()

        with self._ws_lock:
            connected = self._ws_connected
        if not connected:
            return

        with self._state_lock:
            seeking = (
                self._deferred_seek_report_at is not None
                or self._deferred_seek_apply_at is not None
            )
        if seeking:
            return

        now = time.monotonic()
        if now < self._next_state_report_at:
            return
        self._next_state_report_at = now + STATE_REPORT_INTERVAL_SECONDS
        self._report_current_state(force=False)

    def on_item_opened(self) -> None:
        """Track whether Kodi opened the newest item, or one started elsewhere."""
        with self._state_lock:
            self._other_item_opened = self._opening_items == 0
            if self._other_item_opened:
                self._newest_started = False
            self._opening_items = max(self._opening_items - 1, 0)
            if self._opening_items == 0 and self._inputstream_check is None:
                self._forget_older_items_locked()
            elif (
                self._replaced_items
                > self._playing_replaced_items + self._opened_replaced_items
            ):
                self._opened_replaced_items += 1

    def _playing_file(self) -> str | None:
        try:
            return self._player.getPlayingFile()
        except RuntimeError:  # nothing is playing
            return None

    def on_av_started(self) -> None:
        playing_file = self._playing_file()
        plays_newest = playing_file is not None and playing_file == self._newest_url
        # This add-on starts only HTTP URLs. Kodi may have opened the user's item
        # before ours, which then counted as ours.
        not_cast = playing_file is not None and _kodi_url(playing_file) is None
        with self._state_lock:
            ambiguous_direct_url = (
                self._opening_items > 0 and self._newest_url in self._replaced_urls
            )
            preparing = self._inputstream_check is not None
            if (self._opening_items and (not plays_newest or ambiguous_direct_url)) or (
                preparing and not self._other_item_opened
            ):
                # Late, from an item that a newer load is replacing. An item that
                # the user started ends the cast, also while the load waits.
                return
            self._forget_older_items_locked()
            other_item = not_cast or (self._other_item_opened and not plays_newest)
            self._other_item_opened = False

        if other_item:
            # The user started it, and Kodi need not report the end of ours.
            self.on_playback_stopped()
            return

        with self._state_lock:
            session_id = self._active_session_id
            pending_seek = self._pending_seek
            autoplay_enabled = self._autoplay_enabled
            self._clear_deferred_seek_locked()
            self._pending_seek = 0.0
            self._state_hint = PLAYER_STATE_PLAYING
            self._is_paused = False
            self._newest_started = True

        if session_id is None:
            if plays_newest:
                # It was stopped before Kodi had opened it.
                self._player.stop()
            return

        if pending_seek > 0 and self._player.isPlaying():
            self._seek_player(pending_seek)
            with self._state_lock:
                self._deferred_seek_report_at = (
                    time.monotonic() + SEEK_SETTLE_REPORT_SECONDS
                )

        if not autoplay_enabled and self._player.isPlaying():
            self._player.pause()
            with self._state_lock:
                self._state_hint = PLAYER_STATE_PAUSED
                self._is_paused = True
            self._report_state(session_id, PLAYER_STATE_PAUSED, force=True)
            self.enqueue_volume_report()
            return

        self._report_state(session_id, PLAYER_STATE_PLAYING, force=True)
        # Queued so it is ordered with volume commands, not raced against them.
        self.enqueue_volume_report()

    def on_playback_paused(self) -> None:
        with self._state_lock:
            session_id = self._active_session_id
            self._state_hint = PLAYER_STATE_PAUSED
            self._is_paused = True
        if session_id is not None:
            self._report_state(session_id, PLAYER_STATE_PAUSED, force=True)

    def on_playback_resumed(self) -> None:
        with self._state_lock:
            session_id = self._active_session_id
            self._state_hint = PLAYER_STATE_PLAYING
            self._is_paused = False
        if session_id is not None:
            self._report_state(session_id, PLAYER_STATE_PLAYING, force=True)

    def on_playback_seek(self) -> None:
        with self._state_lock:
            session_id = self._active_session_id
            self._state_hint = PLAYER_STATE_BUFFERING
            if session_id is not None:
                self._deferred_seek_report_at = (
                    time.monotonic() + SEEK_SETTLE_REPORT_SECONDS
                )

    def on_playback_stopped(self) -> None:
        with self._state_lock:
            session_id = self._expected_stop_session_id or self._active_session_id
            idle_reason = self._expected_stop_reason or IDLE_REASON_CANCELLED
            self._expected_stop_session_id = None
            self._expected_stop_reason = None

        if session_id is None:
            return

        self._report_state(
            session_id,
            PLAYER_STATE_IDLE,
            idle_reason=idle_reason,
            force=True,
        )
        if not self._finish_replacement(opened=True):
            self._clear_active_session(session_id)

    def _finish_replacement(self, *, opened: bool = False) -> bool:
        """Count off an ended item. Return whether a newer load had replaced it."""
        with self._state_lock:
            if self._replaced_items == 0:
                return False
            self._replaced_items -= 1
            if opened:
                if self._playing_replaced_items > 0:
                    self._playing_replaced_items -= 1
                elif self._opened_replaced_items > 0:
                    self._opened_replaced_items -= 1
            self._playing_replaced_items = min(
                self._playing_replaced_items, self._replaced_items
            )
            self._opened_replaced_items = min(
                self._opened_replaced_items,
                self._replaced_items - self._playing_replaced_items,
            )
            self._newest_due_at = time.monotonic() + NEWEST_ITEM_TIMEOUT_SECONDS
            if self._replaced_items == 0:
                self._replaced_urls.clear()
                self._expected_stop_session_id = None
                self._expected_stop_reason = None
            return True

    def _fail_missing_newest_item(self) -> None:
        """Fail the load if nothing plays by `_newest_due_at`. Kodi need not report
        the end of every replaced item, so the newest one's may have been counted
        as an older one's. A load that waits for its inputstream check does not fail
        here: the time allowed starts when Kodi gets its item."""
        with self._state_lock:
            due_at = self._newest_due_at
            if self._inputstream_check is not None:
                return
            if due_at is None or time.monotonic() < due_at or self._player.isPlaying():
                return
            self._forget_older_items_locked()
        self.on_playback_error()

    def _forget_replaced_items_locked(self) -> None:
        self._replaced_items = 0
        self._playing_replaced_items = 0
        self._opened_replaced_items = 0
        self._replaced_urls.clear()
        self._newest_due_at = None

    def _forget_older_items_locked(self) -> None:
        """Kodi has opened the newest item or failed to, so older ones are over."""
        self._opening_items = 0
        self._forget_replaced_items_locked()
        self._expected_stop_session_id = None
        self._expected_stop_reason = None

    def on_playback_ended(self) -> None:
        with self._state_lock:
            session_id = self._active_session_id
        if session_id is None:
            return

        self._report_state(
            session_id,
            PLAYER_STATE_IDLE,
            idle_reason=IDLE_REASON_FINISHED,
            force=True,
        )
        if not self._finish_replacement(opened=True):
            self._clear_active_session(session_id)

    def on_playback_error(self) -> None:
        with self._state_lock:
            session_id = self._active_session_id
            if session_id is None:
                # The item was stopped before it opened; this ends it.
                self._forget_older_items_locked()
            stopped = (
                self._expected_stop_session_id == session_id
                and self._replaced_items == 0
            )
            if stopped:
                self._opening_items = 0
        if session_id is None:
            return
        if stopped:
            # Stopping an item that is still opening ends it with an error.
            self.on_playback_stopped()
            return

        # Kodi reports an error for the item it was opening, or an already-opened
        # replaced item whose stop has not arrived yet.
        with self._state_lock:
            if self._opened_replaced_items > 0:
                self._opened_replaced_items -= 1
                if self._finish_replacement():
                    return
            if self._inputstream_check is not None:
                # The newest item has not been passed to Kodi yet.
                self._opening_items = max(self._opening_items - 1, 0)
                self._finish_replacement()
                return
            # It opens items in order, so the error is about the older one.
            if self._opening_items > 1 and self._finish_replacement():
                self._opening_items -= 1
                return
            self._opening_items = max(self._opening_items - 1, 0)

        if self._play_next_stream_candidate(session_id):
            self._report_state(session_id, PLAYER_STATE_BUFFERING, force=True)
            return

        with self._state_lock:
            self._forget_older_items_locked()

        self._report_error(
            session_id, "PLAYBACK_ERROR", "Kodi player reported an error."
        )
        self._report_state(
            session_id,
            PLAYER_STATE_IDLE,
            idle_reason=IDLE_REASON_ERROR,
            force=True,
        )
        self._clear_active_session(session_id)


if __name__ == "__main__":
    VibecastService().run()

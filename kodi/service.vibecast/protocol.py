from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlencode


SETTINGS_SNAPSHOT = "settingsSnapshot"
SETTINGS_UPDATE_RESULT = "settingsUpdateResult"

# The server refuses a player with a longer name, in UTF-8.
MAX_NAME_BYTES = 200


class ProtocolError(ValueError):
    pass


def decode_server_message(message: str) -> dict[str, Any]:
    """Decode a server message.

    Raise `ProtocolError` if it is not a JSON object with a non-empty `type`.
    """
    try:
        payload = json.loads(message)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ProtocolError("message is not valid JSON") from exc

    if not isinstance(payload, dict):
        raise ProtocolError("message must be an object")

    message_type = payload.get("type")
    if not isinstance(message_type, str) or not message_type:
        raise ProtocolError("message type must be a non-empty string")

    return payload


def request_headers(source: dict[str, Any]) -> str:
    """Encode the request headers of a stream or its DRM for inputstream.adaptive.

    Returns the URL-encoded ``name=value&...`` form ISA expects for its
    properties, or ``""`` when none.
    """
    raw = source.get("headers")
    if not isinstance(raw, dict):
        return ""
    headers = {
        key: value
        for key, value in raw.items()
        if isinstance(key, str) and key and isinstance(value, str) and value
    }
    return urlencode(headers)


def registration_message(
    player_id: str,
    name: str,
    capabilities: dict[str, Any],
) -> dict[str, Any]:
    return {
        "type": "register",
        "player": {
            "playerId": player_id,
            "name": name.encode()[:MAX_NAME_BYTES].decode(errors="ignore"),
            "capabilities": capabilities,
        },
    }


def state_message(
    session_id: str,
    load_id: Any,
    player_state: str,
    current_time: float,
    duration: float | None,
    idle_reason: str | None,
) -> dict[str, Any]:
    message = {
        "type": "state",
        "sessionId": session_id,
        "loadId": load_id,
        "playerState": player_state,
        "currentTime": current_time,
    }
    if duration is not None:
        message["duration"] = duration
    if idle_reason is not None:
        message["idleReason"] = idle_reason
    return message


def error_message(session_id: str, load_id: Any, code: str, message: str) -> dict[str, Any]:
    return {
        "type": "error",
        "sessionId": session_id,
        "loadId": load_id,
        "code": code,
        "message": message,
    }


def volume_message(session_id: str | None, level: float, muted: bool) -> dict[str, Any]:
    return {"type": "volume", "sessionId": session_id, "level": level, "muted": muted}


def settings_update_message(
    request_id: str,
    app_key: str,
    expected_revision: int,
    changes: dict[str, Any],
) -> dict[str, Any]:
    if not request_id or not app_key:
        raise ProtocolError("request and app identifiers must not be empty")
    if (
        isinstance(expected_revision, bool)
        or not isinstance(expected_revision, int)
        or expected_revision < 0
    ):
        raise ProtocolError("expected revision must be a non-negative integer")
    if not changes or any(not isinstance(key, str) or not key for key in changes):
        raise ProtocolError("changes must contain non-empty setting keys")

    return {
        "type": "settingsUpdate",
        "requestId": request_id,
        "appKey": app_key,
        "expectedRevision": expected_revision,
        "changes": dict(changes),
    }

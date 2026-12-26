//! Spotify Cast JSON envelope (`urn:x-cast:com.spotify.chromecast.secure.v1`).
//!
//! Matches the `{"type": "...", "payload": {...}}` framing spoken by both
//! Spotify Mobile (`ArtisanalCast`/`castbasic`) and Spotify TV
//! (`com.spotify.androidtv.castconnect.*`).

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::backend::{SpotifyAddUserRequest, SpotifyConnectError, SpotifyConnectInfo, STATUS_OK};

/// Cast application ID claimed by Spotify.
pub const SPOTIFY_APP_ID: &str = "CC32E753";
/// Stable app key used in settings and app registries.
pub const SPOTIFY_APP_KEY: &str = "spotify";
/// Human-readable display name.
pub const SPOTIFY_DISPLAY_NAME: &str = "Spotify";
/// Custom Cast namespace used for Spotify Connect discovery and auth handshakes.
pub const SPOTIFY_NAMESPACE: &str = "urn:x-cast:com.spotify.chromecast.secure.v1";

/// Decoded inbound message on [`SPOTIFY_NAMESPACE`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InboundMessage {
    GetInfo { interaction_ids: Vec<String> },
    AddUser(SpotifyAddUserRequest),
    Unknown { message_type: String },
}

/// Errors parsing an inbound Spotify Cast message envelope.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ParseError {
    #[error("invalid message envelope")]
    InvalidEnvelope,
    #[error("invalid addUser payload")]
    InvalidAddUserPayload,
}

pub(crate) fn extract_interaction_ids(payload: Option<&Map<String, Value>>) -> Vec<String> {
    let Some(Value::Array(items)) = payload.and_then(|p| p.get("interactionIDs")) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| item.as_str().map(str::to_string))
        .collect()
}

fn optional_non_empty_string(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, ParseError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ParseError::InvalidAddUserPayload),
    }
}

/// Parse an inbound JSON message on [`SPOTIFY_NAMESPACE`].
pub(crate) fn parse_inbound(data: &Value) -> Result<InboundMessage, ParseError> {
    let obj = data.as_object().ok_or(ParseError::InvalidEnvelope)?;
    let message_type = obj
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::InvalidEnvelope)?;

    let payload = match obj.get("payload") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) if message_type == "addUser" => return Err(ParseError::InvalidAddUserPayload),
        Some(_) => return Err(ParseError::InvalidEnvelope),
    };

    match message_type {
        "getInfo" => Ok(InboundMessage::GetInfo {
            interaction_ids: extract_interaction_ids(payload),
        }),
        "addUser" => {
            let map = payload.ok_or(ParseError::InvalidAddUserPayload)?;
            let user_name = optional_non_empty_string(map, "userName")?;
            let hashed_user_name = optional_non_empty_string(map, "hashedUserName")?;
            let blob = optional_non_empty_string(map, "blob")?;
            let token_type = optional_non_empty_string(map, "tokenType")?;
            if blob.is_none() && user_name.is_none() {
                return Err(ParseError::InvalidAddUserPayload);
            }
            Ok(InboundMessage::AddUser(SpotifyAddUserRequest {
                user_name,
                hashed_user_name,
                blob,
                token_type,
                interaction_ids: extract_interaction_ids(Some(map)),
            }))
        }
        other => Ok(InboundMessage::Unknown {
            message_type: other.to_string(),
        }),
    }
}

#[derive(Serialize)]
struct GetInfoResponsePayload<'a> {
    #[serde(rename = "deviceID")]
    device_id: &'a str,
    #[serde(rename = "remoteName")]
    remote_name: &'a str,
    #[serde(rename = "publicKey")]
    public_key: &'a str,
    #[serde(rename = "clientID")]
    client_id: &'a str,
    #[serde(rename = "tokenType")]
    token_type: &'a str,
    scope: &'a str,
    #[serde(rename = "brandDisplayName")]
    brand_display_name: &'a str,
    #[serde(rename = "modelDisplayName")]
    model_display_name: &'a str,
    #[serde(rename = "deviceType")]
    device_type: &'a str,
    #[serde(rename = "libraryVersion")]
    library_version: &'a str,
    version: &'a str,
    #[serde(rename = "resolverVersion")]
    resolver_version: &'a str,
    #[serde(rename = "productID")]
    product_id: u32,
    availability: &'a str,
    #[serde(rename = "groupStatus")]
    group_status: &'a str,
    #[serde(rename = "deviceAPI_isGroup")]
    device_api_is_group: bool,
    status: u32,
    #[serde(rename = "statusString")]
    status_string: &'a str,
    #[serde(rename = "spotifyError")]
    spotify_error: u32,
    #[serde(rename = "interactionIDs", skip_serializing_if = "Option::is_none")]
    interaction_ids: Option<&'a [String]>,
}

fn non_empty_ids(ids: &[String]) -> Option<&[String]> {
    (!ids.is_empty()).then_some(ids)
}

/// Build a `getInfoResponse` envelope.
pub(crate) fn get_info_response(info: &SpotifyConnectInfo, interaction_ids: &[String]) -> Value {
    let payload = GetInfoResponsePayload {
        device_id: &info.device_id,
        remote_name: &info.remote_name,
        public_key: &info.public_key,
        client_id: &info.client_id,
        token_type: &info.token_type,
        scope: &info.scope,
        brand_display_name: &info.brand_display_name,
        model_display_name: &info.model_display_name,
        device_type: &info.device_type,
        library_version: &info.library_version,
        version: &info.version,
        resolver_version: &info.resolver_version,
        product_id: info.product_id,
        availability: &info.availability,
        group_status: &info.group_status,
        device_api_is_group: info.device_api_is_group,
        status: info.status,
        status_string: &info.status_string,
        spotify_error: info.spotify_error,
        interaction_ids: non_empty_ids(interaction_ids),
    };
    json!({
        "type": "getInfoResponse",
        "payload": payload,
    })
}

fn status_envelope(
    message_type: &str,
    status: u32,
    status_string: &str,
    spotify_error: u32,
    interaction_ids: &[String],
) -> Value {
    let mut payload = Map::new();
    payload.insert("status".to_string(), json!(status));
    payload.insert("statusString".to_string(), json!(status_string));
    payload.insert("spotifyError".to_string(), json!(spotify_error));
    if let Some(ids) = non_empty_ids(interaction_ids) {
        payload.insert("interactionIDs".to_string(), json!(ids));
    }
    json!({
        "type": message_type,
        "payload": Value::Object(payload),
    })
}

/// Build an `addUserResponse` envelope.
pub(crate) fn add_user_response(interaction_ids: &[String]) -> Value {
    status_envelope("addUserResponse", STATUS_OK, "OK", 0, interaction_ids)
}

/// Build a `transferSuccess` envelope.
pub(crate) fn transfer_success(interaction_ids: &[String]) -> Value {
    status_envelope("transferSuccess", STATUS_OK, "OK", 0, interaction_ids)
}

/// Build an `addUserError` envelope from a Connect backend error.
pub(crate) fn add_user_error(error: &SpotifyConnectError, interaction_ids: &[String]) -> Value {
    status_envelope(
        "addUserError",
        error.wire_code(),
        error.wire_message(),
        error.wire_code(),
        interaction_ids,
    )
}

/// Build an `addUserError` envelope for a malformed `addUser` payload.
pub(crate) fn invalid_add_user_error(interaction_ids: &[String]) -> Value {
    status_envelope(
        "addUserError",
        400,
        "invalid addUser payload",
        400,
        interaction_ids,
    )
}

/// Build a `transferError` envelope from a Connect backend error.
pub(crate) fn transfer_error(error: &SpotifyConnectError, interaction_ids: &[String]) -> Value {
    status_envelope(
        "transferError",
        error.wire_code(),
        error.wire_message(),
        error.wire_code(),
        interaction_ids,
    )
}

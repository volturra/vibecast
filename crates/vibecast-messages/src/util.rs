//! Small helpers for working with raw Cast JSON payloads.

use std::str::FromStr;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// Extract a request id from a raw payload, accepting `requestId` or
/// `request_id`, defaulting to 0 (used when building error responses for
/// payloads that failed typed validation).
#[must_use]
pub fn extract_request_id(raw: &Value) -> i64 {
    raw.get("requestId")
        .or_else(|| raw.get("request_id"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

/// Treat an explicit `null` like an omitted field. Senders may serialize unset
/// optionals as `null`, which `#[serde(default)]` alone rejects.
pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// A flag that only a JSON `false` clears. VLC 3 sends `"autoplay":"false"` as a
/// string, expects playback to start and sends no PLAY after the load.
pub(crate) fn flag_or_true<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(Value::deserialize(deserializer)? != Value::Bool(false))
}

/// A value that this crate does not know counts as absent, instead of failing the
/// whole message.
pub(crate) fn known_or_none<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Ok(serde_json::from_value(Value::deserialize(deserializer)?).ok())
}

/// A number that only describes the media, so an unusable value is dropped
/// instead of failing the whole message. VLC sends track and disc numbers as
/// strings, which may be empty.
pub(crate) fn descriptive_number<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + FromStr,
{
    Ok(match Value::deserialize(deserializer)? {
        Value::String(text) => text.trim().parse().ok(),
        value => serde_json::from_value(value).ok(),
    })
}

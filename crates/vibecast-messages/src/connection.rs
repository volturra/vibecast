//! Connection namespace messages (CONNECT / CLOSE).

use serde::{Deserialize, Serialize};

/// Virtual connection close sent by the receiver.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseMessage {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Optional reason code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<i64>,
}

impl CloseMessage {
    /// Build a CLOSE message with no reason code.
    #[must_use]
    pub fn new() -> Self {
        Self {
            kind: "CLOSE",
            reason_code: None,
        }
    }
}

impl Default for CloseMessage {
    fn default() -> Self {
        Self::new()
    }
}

/// Connection namespace messages from a sender. Their other fields differ between
/// senders and nothing needs them, so none is read.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum ConnectionMessage {
    /// Virtual connection request.
    #[serde(rename = "CONNECT")]
    Connect,
    /// Virtual connection close.
    #[serde(rename = "CLOSE")]
    Close,
}

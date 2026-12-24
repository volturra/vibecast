//! The player command sink.

use async_trait::async_trait;

use crate::protocol::PlayerCommand;

/// A player that plays media in response to commands from its receiver.
///
/// `vibecast-bridge` implements it for each `/player` WebSocket, and
/// `vibecast-sinks-audio` for speakers that run in the same process.
#[async_trait]
pub trait Player: Send + Sync {
    /// Deliver a command to the player.
    async fn send(&self, command: PlayerCommand);
}

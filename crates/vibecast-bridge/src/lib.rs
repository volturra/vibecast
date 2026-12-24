//! Player bridge: the HTTP/WebSocket seam between the receivers and external
//! players (browser / Kodi).
//!
//! The bridge serves the embedded Shaka Player page, relays [`PlayerCommand`]s
//! to each player over its WebSocket, forwards each player's [`PlayerReport`]s to
//! that player's receiver, and passes DRM license, manifest and media byte requests
//! to the proxy handlers that the receivers register.
//!
//! The wire protocol, player/proxy seams, and manifest/header helpers live in
//! [`vibecast_player_api`]; settings schemas and player-scoped persistence live
//! in [`vibecast_settings`]. This crate connects both to one concrete
//! [`vibecast_player_api::Player`] plus [`vibecast_player_api::ProxyRegistrar`]
//! implementation.
//!
//! [`PlayerCommand`]: vibecast_player_api::PlayerCommand
//! [`PlayerReport`]: vibecast_player_api::PlayerReport

#![forbid(unsafe_code)]

mod bridge;
mod listener;
mod web;

pub use bridge::{PlayerBridge, PlayerEvent, MAX_WS_CONNECTIONS};
pub use vibecast_player_api::PlayerRegistration;

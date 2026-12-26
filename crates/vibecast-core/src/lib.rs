//! Receiver runtime: the device hub, per-session coordinator, and app wiring.
//!
//! [`DeviceHub`] is a single-task actor fed through a [`DeviceHubHandle`] (Cast
//! transport events and player reports). It answers the `receiver-0` platform
//! namespaces, launches app sessions, routes media messages to their per-session
//! coordinator state, drives the player, and registers the DRM-license,
//! manifest and media proxy handlers. App callbacks run on per-session tasks so a slow
//! one never stalls routing; only `AppProvider::launch` runs on the hub task and
//! must return promptly.

#![forbid(unsafe_code)]

mod coordinator;
mod hub;
mod identity;
mod jobs;
mod media_urls;
mod outbox;
mod pipeline;
mod proxy;
mod queue;
mod registry;

#[cfg(test)]
mod tests;

pub use hub::{DeviceHub, DeviceHubHandle, HubClosed, HubConfig};
pub use identity::DeviceIdentity;
pub use pipeline::{
    base_mime, infer_container, is_audio_mime, is_video_mime, MediaPipeline, MediaProcessError,
    MediaProcessor, ProcessingContext, ProfileNegotiator,
};
pub use registry::{AppRegistry, RegisteredApp, RegistryError};
pub use vibecast_player_api::ProxyRegistrar;

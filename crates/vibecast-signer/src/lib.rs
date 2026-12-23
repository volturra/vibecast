//! Native Rust Cast V2 `AuthChallenge` donor-signing bridge.
//!
//! Serves the loopback HTTP routes `GET /identity` and `POST /sign`, which
//! `vibecast-platform`'s `ExternalIdentityProvider` consumes, and `GET /health` for
//! operators.

#![forbid(unsafe_code)]

pub mod config;
pub mod donor;
pub mod error;
pub mod http;
pub mod keys;
pub mod proto;
pub mod selftest;

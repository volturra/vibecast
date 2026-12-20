//! Native Rust Cast V2 `AuthChallenge` donor-signing bridge.
//!
//! Serves the loopback HTTP contract (`GET /health`, `GET /identity`,
//! `POST /sign`) consumed by `vibecast-platform`'s `ExternalIdentityProvider`.

#![forbid(unsafe_code)]

pub mod config;
pub mod donor;
pub mod error;
pub mod http;
pub mod keys;
pub mod proto;
pub mod selftest;

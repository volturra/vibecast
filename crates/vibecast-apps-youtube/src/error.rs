//! What can go wrong while resolving a video.

use thiserror::Error;

use crate::challenge::ChallengeError;

#[derive(Debug, Error)]
pub(crate) enum ResolveError {
    #[error("YouTube HTTP request failed")]
    Http(#[from] reqwest::Error),
    #[error("YouTube protocol error: {0}")]
    Protocol(&'static str),
    #[error("video is unavailable: {0}")]
    Unplayable(String),
    #[error("no compatible stream is available")]
    NoCompatibleStream,
    // Per-challenge errors, which can quote a challenge, never get here:
    // `LoadedPlayer::solve_all` only counts them.
    #[error("could not solve the YouTube player challenges: {0}")]
    Challenge(#[from] ChallengeError),
    /// `transient`: a network or server failure, timeout or rate limit. The
    /// next resolve after a short wait tries again.
    #[error("the YouTube player failed to load recently; try again later")]
    PlayerUnavailable { transient: bool },
    /// `transient`: a network or server failure, timeout or rate limit. The
    /// next resolve after a short wait tries again.
    #[error("the YouTube TV config could not be fetched recently; try again later")]
    ConfigUnavailable { transient: bool },
}

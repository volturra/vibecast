//! Error type for the transport layer.

/// Errors raised while sending on a Cast connection.
#[derive(Debug, thiserror::Error)]
pub enum CastError {
    /// The peer connection has been closed (writer task gone).
    #[error("connection closed")]
    Closed,
    /// The message exceeds the frame size limit and was dropped.
    #[error("message exceeds the frame size limit")]
    TooLarge,
}

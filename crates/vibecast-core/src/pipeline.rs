//! Re-exports the SDK media pipeline surface for runtime consumers.

pub use vibecast_sdk::pipeline::{
    base_mime, infer_container, is_audio_mime, is_video_mime, MediaPipeline, MediaProcessError,
    MediaProcessor, ProcessingContext, ProfileNegotiator,
};

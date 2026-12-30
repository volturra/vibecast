//! Shared direct-URL media resolution for pass-through Cast receivers.

use crate::{
    base_mime, infer_container, infer_manifest_token, mime_from_extension, normalize_stream_type,
    validate_outbound_url, AppContext, LoadRequest, MediaResolveError, PlaybackMedia,
    PlaybackStream,
};

/// An `.opus` file is Ogg. Browsers do not play `audio/opus`, the type of the
/// bare codec.
const OGG_OPUS: &str = "audio/ogg; codecs=opus";

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The MIME type to give the player for media a sender calls `given`. Empty if
/// it is unknown, so the player detects it.
fn content_type_for(given: &str, path: &str) -> String {
    let inferred = infer_mime_from_path(path);
    let base = base_mime(given).to_ascii_lowercase();
    // Senders also send "music" or a generic type.
    if !base.contains('/') || base.ends_with("/octet-stream") || base.ends_with("/*") {
        return inferred.unwrap_or_default().to_string();
    }
    // The receiver proxies a playlist URL as a playlist whatever its type says.
    let is_playlist = |mime: &str| infer_manifest_token(Some(mime), "").is_some();
    if let Some(playlist) = inferred.filter(|mime| is_playlist(mime) && !is_playlist(&base)) {
        return playlist.to_string();
    }
    // M4B audiobooks use the MP4 container; browsers expect `audio/mp4`.
    if matches!(base.as_str(), "audio/m4b" | "audio/x-m4b") {
        return "audio/mp4".to_string();
    }
    // Senders often call an `.opus` file just Ogg, which hides the codec.
    let names_no_codec =
        infer_container(&base) == Some("ogg") && !given.to_ascii_lowercase().contains("codecs");
    if base == "audio/opus" && inferred == Some("video/webm") {
        return "audio/webm; codecs=opus".to_string();
    }
    if base == "audio/opus" || (inferred == Some(OGG_OPUS) && names_no_codec) {
        return OGG_OPUS.to_string();
    }
    given.to_string()
}

fn infer_mime_from_path(path: &str) -> Option<&'static str> {
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|file| file.rsplit_once('.'))
        .map(|(_, ext)| ext.to_ascii_lowercase())?;
    mime_from_extension(&ext)
}

/// Resolve a direct HTTP(S) media `LOAD` request into [`PlaybackMedia`].
///
/// Prefers `request.media.content_url` over `request.media.content_id`, validates
/// the URL with [`validate_outbound_url`] (honoring `allow_loopback`), normalizes
/// MIME types (including `.m4b`, `audio/m4b`, `audio/x-m4b`, `.opus`, and
/// HLS/DASH playlists), strips query/fragment when deriving `content_id` from
/// `content_url`, and copies `MediaMetadata` with `book_title` and
/// `chapter_title` fallbacks.
pub fn resolve_direct_media(
    ctx: &AppContext,
    request: &LoadRequest,
    allow_loopback: bool,
) -> Result<PlaybackMedia, MediaResolveError> {
    let raw_url = request
        .media
        .content_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| request.media.content_id.trim());

    if raw_url.is_empty() {
        return Err(MediaResolveError::invalid_request(
            "LOAD missing contentId and contentUrl",
        ));
    }

    // The receiver also checks where the host name leads.
    let url = validate_outbound_url(raw_url, allow_loopback)
        .map_err(MediaResolveError::invalid_request)?;

    let content_type = content_type_for(request.media.content_type.trim(), url.path());

    let mut media = PlaybackMedia::new(
        ctx.session_id.clone(),
        vec![PlaybackStream::url(url.clone(), content_type)],
        normalize_stream_type(request.media.stream_type),
    );
    let requested_id = request.media.content_id.trim();
    media.content_id = if requested_id.is_empty() || requested_id == raw_url {
        // Every sender sees the id, and the query may hold an access token.
        let mut id = url;
        id.set_query(None);
        id.set_fragment(None);
        Some(id.into())
    } else if requested_id.contains("://") {
        let id = requested_id
            .split(['?', '#'])
            .next()
            .unwrap_or(requested_id);
        Some(id.to_string())
    } else {
        Some(request.media.content_id.clone())
    };
    media.duration = request.media.duration;
    media.autoplay = request.autoplay;
    media.start_time = request.current_time;
    media.custom_data = request.media.custom_data.clone();
    if let Some(meta) = &request.media.metadata {
        media.title =
            non_empty(meta.title.as_deref()).or_else(|| non_empty(meta.book_title.as_deref()));
        media.subtitle = non_empty(meta.subtitle.as_deref())
            .or_else(|| non_empty(meta.chapter_title.as_deref()));
        media.artist = meta.artist.clone();
        media.album_artist = meta.album_artist.clone();
        media.album_name = meta.album_name.clone();
        media.track_number = meta.track_number;
        media.disc_number = meta.disc_number;
        media.images = meta.images.clone();
    }
    Ok(media)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::{NoopSenderChannel, ReceiverContext, StreamType};

    fn test_ctx() -> AppContext {
        AppContext::new(
            "sess-direct",
            "sess-direct",
            "TESTAPP",
            reqwest::Client::new(),
            ReceiverContext::new("Speaker", "Cast Audio", "dev-1", std::env::temp_dir()),
            Arc::new(NoopSenderChannel),
        )
    }

    #[test]
    fn resolves_m4b_metadata_fallbacks_and_strips_content_url_query_for_content_id() {
        let ctx = test_ctx();

        // `bookTitle` fills `title` when `title` is blank, `subtitle` wins over `chapterTitle`,
        // `audio/m4b` (without `x-`) normalizes to `audio/mp4`, and empty `contentId` strips
        // query/fragment from `contentUrl`.
        let req: LoadRequest = serde_json::from_value(json!({
            "requestId": 1,
            "media": {
                "contentId": "",
                "contentUrl": "https://93.184.216.34/book.m4b?token=secret#frag",
                "contentType": "audio/m4b",
                "streamType": "NONE",
                "metadata": {
                    "metadataType": 5,
                    "title": "   ",
                    "bookTitle": "Dune",
                    "subtitle": "Explicit Subtitle",
                    "chapterTitle": "Chapter 1"
                }
            }
        }))
        .unwrap();

        let media = resolve_direct_media(&ctx, &req, false).unwrap();
        assert_eq!(
            media.streams[0].source.as_url(),
            Some("https://93.184.216.34/book.m4b?token=secret#frag")
        );
        assert_eq!(
            media.content_id.as_deref(),
            Some("https://93.184.216.34/book.m4b")
        );
        assert_eq!(media.streams[0].content_type, "audio/mp4");
        assert_eq!(media.stream_type, StreamType::Buffered);
        assert_eq!(media.title.as_deref(), Some("Dune"));
        assert_eq!(media.subtitle.as_deref(), Some("Explicit Subtitle"));

        // Blank `subtitle` falls back to `chapterTitle`, and `audio/x-m4b` normalizes to `audio/mp4`.
        let chapter_req: LoadRequest = serde_json::from_value(json!({
            "requestId": 2,
            "media": {
                "contentId": "https://93.184.216.34/track/1",
                "contentType": "audio/x-m4b",
                "metadata": {
                    "metadataType": 5,
                    "title": "Dune",
                    "subtitle": "",
                    "chapterTitle": "Chapter 1"
                }
            }
        }))
        .unwrap();
        let chapter_media = resolve_direct_media(&ctx, &chapter_req, false).unwrap();
        assert_eq!(chapter_media.streams[0].content_type, "audio/mp4");
        assert_eq!(chapter_media.title.as_deref(), Some("Dune"));
        assert_eq!(chapter_media.subtitle.as_deref(), Some("Chapter 1"));
    }

    #[test]
    fn enforces_loopback_flag() {
        let ctx = test_ctx();
        let req: LoadRequest = serde_json::from_value(json!({
            "requestId": 3,
            "media": {
                "contentId": "http://127.0.0.1:8080/book.m4b",
                "contentType": "audio/m4b"
            }
        }))
        .unwrap();
        assert!(resolve_direct_media(&ctx, &req, false).is_err());
        assert!(resolve_direct_media(&ctx, &req, true).is_ok());
    }
}

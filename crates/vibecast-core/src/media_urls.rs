//! Checks the URLs in resolved media before a processor or player gets them.
//!
//! An app may copy them from a sender's LOAD, so they are untrusted for every app.

use std::time::Duration;

use futures_util::future::join_all;
use tokio::sync::Semaphore;
use vibecast_messages::MediaImage;
use vibecast_sdk::{
    check_outbound_dns, validate_outbound_url, MediaResolveError, OutboundDnsError, PlaybackMedia,
    PlaybackStream, StreamSource,
};

use crate::proxy::manifest_kind_for;

/// How many artwork images are checked; the rest are dropped.
const MAX_IMAGES: usize = 8;
const IMAGE_DNS_TIMEOUT: Duration = Duration::from_secs(1);
/// Longer than the 5 s after which a system resolver usually asks its next server.
const STREAM_DNS_TIMEOUT: Duration = Duration::from_secs(8);
/// A lookup occupies a thread until the system resolver gives up, which may be long
/// after our timeout. Keep both pools bounded so slow or aborted loads cannot
/// exhaust the blocking pool, and separate them so artwork cannot starve streams.
const MAX_STREAM_LOOKUPS: usize = 32;
static STREAM_LOOKUPS: Semaphore = Semaphore::const_new(MAX_STREAM_LOOKUPS);
const MAX_IMAGE_LOOKUPS: usize = 16;
static IMAGE_LOOKUPS: Semaphore = Semaphore::const_new(MAX_IMAGE_LOOKUPS);

/// Drop streams and images whose URL is not permitted, and reject `media` if no
/// stream is left.
///
/// Artwork is optional, so a slow lookup drops its image and holds up playback for
/// [`IMAGE_DNS_TIMEOUT`] at most.
pub(crate) async fn check_media_urls(
    media: &mut PlaybackMedia,
    allow_loopback: bool,
) -> Result<(), MediaResolveError> {
    let streams = join_all(
        media
            .streams
            .drain(..)
            .map(|stream| check_stream(stream, allow_loopback)),
    );
    let images = join_all(
        media
            .images
            .iter()
            .take(MAX_IMAGES)
            .map(|image| check_image(image, allow_loopback)),
    );
    let (streams, images) = tokio::join!(streams, images);
    let mut refused = None;
    for stream in streams {
        match stream {
            Ok(stream) => media.streams.push(stream),
            Err(reason) => {
                tracing::debug!(%reason, "dropping stream");
                // Of several reasons, report the one that a retry may remove.
                if refused != Some(OutboundDnsError::LookupFailed) {
                    refused = Some(reason);
                }
            }
        }
    }
    // Media that had no stream to begin with is for the pipeline to reject.
    if let (true, Some(reason)) = (media.streams.is_empty(), refused) {
        return Err(reason.into());
    }
    media.images = images.into_iter().flatten().collect();
    Ok(())
}

async fn check_stream(
    mut stream: PlaybackStream,
    allow_loopback: bool,
) -> Result<PlaybackStream, OutboundDnsError> {
    // The manifest proxy checks the address it connects to.
    let is_proxied = manifest_kind_for(&stream).is_some();
    let StreamSource::Url(url) = &mut stream.source else {
        return Ok(stream);
    };
    if is_proxied {
        validate_outbound_url(url, allow_loopback).map_err(OutboundDnsError::Refused)?;
    } else {
        let parsed =
            validate_outbound_url(url, allow_loopback).map_err(OutboundDnsError::Refused)?;
        let checked =
            bounded_dns_check(parsed, allow_loopback, &STREAM_LOOKUPS, STREAM_DNS_TIMEOUT)
                .await
                .inspect_err(|err| {
                    if *err == OutboundDnsError::LookupFailed {
                        tracing::debug!("stream lookup failed or timed out");
                    }
                })?;
        // As parsed for the check, so the player cannot read it differently.
        *url = checked;
    }
    Ok(stream)
}

async fn check_image(image: &MediaImage, allow_loopback: bool) -> Option<MediaImage> {
    match check_image_url(&image.url, allow_loopback).await {
        Ok(url) => Some(MediaImage {
            url,
            ..image.clone()
        }),
        Err(reason) => {
            // The URL may hold credentials.
            tracing::debug!(%reason, "dropping metadata image");
            None
        }
    }
}

async fn check_image_url(raw: &str, allow_loopback: bool) -> Result<String, OutboundDnsError> {
    let url = validate_outbound_url(raw, allow_loopback).map_err(OutboundDnsError::Refused)?;
    bounded_dns_check(url, allow_loopback, &IMAGE_LOOKUPS, IMAGE_DNS_TIMEOUT).await
}

async fn bounded_dns_check(
    url: reqwest::Url,
    allow_loopback: bool,
    lookups: &'static Semaphore,
    wait: Duration,
) -> Result<String, OutboundDnsError> {
    if url.domain().is_none() {
        return Ok(url.into());
    }
    let checked = url.clone();
    let lookup = async {
        // Wait here, so that a load that gives up also leaves the queue.
        let permit = lookups.acquire().await.ok()?;
        // In a task of its own, which keeps the permit until the lookup really ends.
        let lookup = tokio::spawn(async move {
            let _permit = permit;
            check_outbound_dns(&url, allow_loopback).await
        });
        lookup.await.ok()
    };
    match tokio::time::timeout(wait, lookup).await {
        Ok(Some(result)) => result.map(|()| checked.into()),
        _ => Err(OutboundDnsError::LookupFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vibecast_sdk::{MediaResolveCode, StreamType};

    fn media(urls: &[&str]) -> PlaybackMedia {
        let streams = urls
            .iter()
            .map(|url| PlaybackStream::url(*url, "video/mp4"))
            .collect();
        PlaybackMedia::new("s", streams, StreamType::Buffered)
    }

    #[tokio::test]
    async fn a_restricted_stream_is_dropped_and_media_without_any_is_rejected() {
        // A label over 63 bytes cannot be looked up, so no resolver is asked.
        let unresolvable = format!("https://{}.example/x.mp4", "a".repeat(64));
        for bad in [
            "http://127.0.0.1:8080/admin",
            "http://169.254.169.254/x.mp4",
            "http://127.0.0.1/live.m3u8",
            "https://user:pass@93.184.216.34/x.mp4",
            "smb://93.184.216.34/x.mp4",
            unresolvable.as_str(),
        ] {
            let good = "https://93.184.216.34/x.mp4";
            let mut mixed = media(&[bad, good]);
            check_media_urls(&mut mixed, false).await.unwrap();
            assert_eq!(mixed.streams, media(&[good]).streams, "{bad}");
            let refused = check_media_urls(&mut media(&[bad]), false)
                .await
                .unwrap_err();
            let failed_lookup = bad == unresolvable;
            assert_eq!(refused.retryable, failed_lookup, "{bad}");
            assert_eq!(
                refused.code == MediaResolveCode::UpstreamFailure,
                failed_lookup,
                "{bad}"
            );
        }
        assert!(
            check_media_urls(&mut media(&["http://127.0.0.1/x.mp4"]), true)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_failed_lookup_is_the_error_even_if_another_stream_is_refused() {
        let unresolvable = format!("https://{}.example/x.mp4", "a".repeat(64));
        let refused = "http://169.254.169.254/x.mp4";
        for urls in [[&*unresolvable, refused], [refused, &*unresolvable]] {
            let error = check_media_urls(&mut media(&urls), false)
                .await
                .unwrap_err();
            assert_eq!(error.code, MediaResolveCode::UpstreamFailure, "{urls:?}");
        }
    }

    #[tokio::test]
    async fn only_a_manifest_url_is_left_as_the_app_gave_it() {
        // The manifest proxy looks its host up itself, when it connects.
        let manifest = format!("https://{}.example/a.mpd", "a".repeat(64));
        let mut checked = media(&[&manifest, "https:\\\\93.184.216.34\\x.mp4"]);
        check_media_urls(&mut checked, false).await.unwrap();
        let expected = media(&[&manifest, "https://93.184.216.34/x.mp4"]);
        assert_eq!(checked.streams, expected.streams);
    }

    #[tokio::test(start_paused = true)]
    async fn artwork_that_waits_for_a_lookup_is_dropped_with_its_place_in_the_queue() {
        let all = IMAGE_LOOKUPS.acquire_many(MAX_IMAGE_LOOKUPS as u32).await;
        let mut media = media(&["https://93.184.216.34/x.mp4"]);
        let image = |url: &str| MediaImage {
            url: url.into(),
            height: None,
            width: None,
        };
        // An address needs no lookup.
        let address = image("https://93.184.216.34/cover.jpg");
        media.images = vec![image("https://cover.invalid/a.jpg"), address.clone()];
        check_media_urls(&mut media, false).await.unwrap();
        assert_eq!(media.images, [address]);
        drop(all);
        assert_eq!(IMAGE_LOOKUPS.available_permits(), MAX_IMAGE_LOOKUPS);
    }

    #[tokio::test]
    async fn artwork_is_filtered_in_order_and_capped() {
        let image = |url: String| MediaImage {
            url,
            height: Some(300),
            width: None,
        };
        let mut images = vec![
            image("smb://attacker/share/x.jpg".into()),
            image("http://169.254.169.254/1.jpg".into()),
        ];
        images.extend((2..20).map(|i| image(format!("https://93.184.216.34/{i}.jpg"))));
        let mut media = media(&["https://93.184.216.34/x.mp4"]);
        media.images = images.clone();
        check_media_urls(&mut media, false).await.unwrap();
        assert_eq!(media.images, images[2..MAX_IMAGES]);
    }

    #[tokio::test(start_paused = true)]
    async fn stream_lookup_times_out_when_pool_is_exhausted() {
        static TEST_LOOKUPS: Semaphore = Semaphore::const_new(2);
        let all = TEST_LOOKUPS.acquire_many(2).await;
        let url = reqwest::Url::parse("https://stream.invalid/x.mp4").unwrap();
        let error = bounded_dns_check(url, false, &TEST_LOOKUPS, STREAM_DNS_TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(error, OutboundDnsError::LookupFailed);
        drop(all);
        assert_eq!(TEST_LOOKUPS.available_permits(), 2);
    }
}

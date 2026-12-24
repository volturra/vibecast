//! Inline DASH MPD audio extraction using `xot`.

use url::Url;
use vibecast_player_api::xml_within_limits;
use vibecast_sdk::{is_audio_mime, is_video_mime, validate_outbound_url, PlayerCapabilities};
use xot::{Node, Xot};

#[derive(Debug, Clone)]
struct AudioCandidate {
    is_main: bool,
    codecs: Option<String>,
    mime_type: String,
    bandwidth: u64,
    url: String,
}

/// Extract the best direct HTTP(S) audio rendition `(url, mime_type)` from an
/// inline DASH MPD XML document, validating outbound URLs with `allow_loopback = false`.
#[must_use]
pub fn extract_audio_from_inline_mpd(
    manifest_xml: &str,
    capabilities: &PlayerCapabilities,
) -> Option<(String, String)> {
    extract_audio_from_inline_mpd_with_policy(manifest_xml, capabilities, false)
}

/// Extract the best direct HTTP(S) audio rendition `(url, mime_type)` from an
/// inline DASH MPD XML document using the specified SSRF loopback policy.
#[must_use]
pub fn extract_audio_from_inline_mpd_with_policy(
    manifest_xml: &str,
    capabilities: &PlayerCapabilities,
    allow_loopback: bool,
) -> Option<(String, String)> {
    if !xml_within_limits(manifest_xml) {
        return None;
    }
    let mut xot = Xot::new();
    let root = xot.parse(manifest_xml).ok()?;
    let doc_el = xot.document_element(root).ok()?;

    let mpd_base = direct_base_url(&xot, doc_el, None);
    let mut candidates = Vec::new();

    for period in child_elements_named(&xot, doc_el, "Period") {
        let period_base = direct_base_url(&xot, period, mpd_base.as_deref()).or(mpd_base.clone());
        for adap in child_elements_named(&xot, period, "AdaptationSet") {
            let adap_content_type = attr_str(&xot, adap, "contentType");
            let adap_mime = attr_str(&xot, adap, "mimeType");
            let adap_codecs = attr_str(&xot, adap, "codecs");
            let is_audio_set = adap_content_type
                .as_deref()
                .is_some_and(|ct| ct.eq_ignore_ascii_case("audio"))
                || adap_mime.as_deref().is_some_and(is_audio_mime);

            let is_main = child_elements_named(&xot, adap, "Role")
                .into_iter()
                .any(|role| attr_str(&xot, role, "value").as_deref() == Some("main"));
            let adap_base =
                direct_base_url(&xot, adap, period_base.as_deref()).or(period_base.clone());

            for rep in child_elements_named(&xot, adap, "Representation") {
                let rep_mime = attr_str(&xot, rep, "mimeType").or_else(|| adap_mime.clone());
                let Some(mime_type) = rep_mime else {
                    continue;
                };
                if !is_audio_set && !is_audio_mime(&mime_type) {
                    continue;
                }
                if is_video_mime(&mime_type) {
                    continue;
                }
                // Only accept an explicit `<BaseURL>` belonging to `<Representation>` itself
                // (resolved against any inherited base URL). Never promote a parent
                // `<MPD>`/`<Period>`/`<AdaptationSet>` directory `<BaseURL>` when `<Representation>`
                // omits `<BaseURL>` (e.g. `<SegmentTemplate>` manifests).
                let Some(url) = direct_base_url(&xot, rep, adap_base.as_deref()) else {
                    continue;
                };
                if validate_outbound_url(&url, allow_loopback).is_err() {
                    continue;
                }
                let codecs = attr_str(&xot, rep, "codecs").or_else(|| adap_codecs.clone());
                let bandwidth = attr_str(&xot, rep, "bandwidth")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .unwrap_or(0);

                candidates.push(AudioCandidate {
                    is_main,
                    codecs,
                    mime_type,
                    bandwidth,
                    url,
                });
            }
        }
    }

    if candidates.is_empty() {
        return None;
    }

    candidates.sort_by(|a, b| {
        let a_codec = codec_matches(a.codecs.as_deref(), capabilities);
        let b_codec = codec_matches(b.codecs.as_deref(), capabilities);
        b.is_main
            .cmp(&a.is_main)
            .then_with(|| b_codec.cmp(&a_codec))
            .then_with(|| b.bandwidth.cmp(&a.bandwidth))
    });

    candidates.into_iter().next().map(|best| {
        (
            best.url,
            vibecast_sdk::base_mime(&best.mime_type).to_string(),
        )
    })
}

fn codec_matches(codecs: Option<&str>, capabilities: &PlayerCapabilities) -> bool {
    if capabilities.audio_codecs.is_empty() {
        return true;
    }
    let Some(raw) = codecs else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    for token in &capabilities.audio_codecs {
        let t = token.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        let matched = match t.as_str() {
            "aac" => lower.contains("mp4a.40") || lower.contains("aac"),
            "opus" => lower.contains("opus"),
            "flac" => lower.contains("flac"),
            "mp3" => {
                lower.contains("mp3") || lower.contains("mp4a.69") || lower.contains("mp4a.6b")
            }
            "vorbis" => lower.contains("vorbis"),
            "alac" => lower.contains("alac"),
            "ac3" => lower.contains("ac-3"),
            "eac3" => lower.contains("ec-3"),
            other => lower.contains(other),
        };
        if matched {
            return true;
        }
    }
    false
}

fn is_http_url(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|parsed| {
        matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()
    })
}

fn child_elements_named(xot: &Xot, parent: Node, local: &str) -> Vec<Node> {
    xot.children(parent)
        .filter(|&child| {
            xot.element(child)
                .is_some_and(|el| xot.local_name_str(el.name()) == local)
        })
        .collect()
}

fn attr_str(xot: &Xot, node: Node, name: &str) -> Option<String> {
    xot.attributes(node)
        .iter()
        .find(|(k, _)| xot.local_name_str(*k) == name)
        .map(|(_, v)| v.to_string())
}

fn direct_base_url(xot: &Xot, parent: Node, inherited: Option<&str>) -> Option<String> {
    let base_node = child_elements_named(xot, parent, "BaseURL")
        .into_iter()
        .next()?;
    let raw = xot.text_content_str(base_node)?.trim().to_string();
    if raw.is_empty() {
        return None;
    }
    if is_http_url(&raw) {
        return Some(raw);
    }
    inherited
        .and_then(|base| Url::parse(base).ok())
        .and_then(|base| base.join(&raw).ok())
        .map(|u| u.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_beyond_the_shared_xml_limits_are_not_parsed() {
        let mpd = |attributes: usize| {
            let attributes: String = (0..attributes).map(|i| format!(" a{i}=\"\"")).collect();
            format!(
                r#"<MPD{attributes}><Period><AdaptationSet contentType="audio"><Representation mimeType="audio/mp4"><BaseURL>https://cdn.example/a.mp4</BaseURL></Representation></AdaptationSet></Period></MPD>"#
            )
        };
        let extract =
            |mpd: &str| extract_audio_from_inline_mpd(mpd, &PlayerCapabilities::default());
        assert!(extract(&mpd(1)).is_some());
        assert!(extract(&mpd(100_000)).is_none());
    }

    #[test]
    fn rejects_metadata_and_loopback_base_urls_and_segment_template_prefixes() {
        let mpd_ssrf = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">
  <Period>
    <AdaptationSet contentType="audio" mimeType="audio/mp4">
      <Representation id="1" bandwidth="128000">
        <BaseURL>http://169.254.169.254/latest/meta-data/</BaseURL>
      </Representation>
      <Representation id="2" bandwidth="64000">
        <BaseURL>http://127.0.0.1:8011/sign</BaseURL>
      </Representation>
      <Representation id="3" bandwidth="64000">
        <BaseURL>https://user:pass@cdn.example/a.m4a</BaseURL>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;
        assert!(extract_audio_from_inline_mpd(mpd_ssrf, &PlayerCapabilities::default()).is_none());

        let mpd_dir_prefix = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">
  <BaseURL>https://cdn.example/dash/</BaseURL>
  <Period>
    <AdaptationSet contentType="audio" mimeType="audio/mp4">
      <SegmentTemplate media="$RepresentationID$/$Number$.m4s" />
      <Representation id="140" bandwidth="128000" />
    </AdaptationSet>
  </Period>
</MPD>"#;
        assert!(
            extract_audio_from_inline_mpd(mpd_dir_prefix, &PlayerCapabilities::default()).is_none()
        );
    }
}

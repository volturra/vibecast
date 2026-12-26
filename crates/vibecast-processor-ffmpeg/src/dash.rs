//! Inline DASH MPD audio extraction using `xot`.

use url::Url;
use vibecast_audio_common::dash_xml_within_limits;
use vibecast_sdk::{
    base_mime, is_audio_mime, is_opus_mime, is_video_mime, validate_outbound_url,
    PlayerCapabilities,
};
use xot::{Node, Xot};

/// Base URLs longer than this are not followed, because every Representation copies them.
const MAX_URL_BYTES: usize = 8 * 1024;

/// Pick a direct HTTP(S) audio rendition `(url, mime_type)` from an inline DASH MPD: `main`
/// role first, then a codec in `capabilities`, then the highest bandwidth. The type names the
/// codec only for Opus. `allow_loopback` decides whether loopback URLs are accepted; other
/// restricted ones never are.
///
/// `None` if no rendition is a single file, or if several Periods have audio, because one URL
/// can only play one of them.
#[must_use]
pub(crate) fn extract_audio_from_inline_mpd(
    manifest_xml: &str,
    capabilities: &PlayerCapabilities,
    allow_loopback: bool,
) -> Option<(String, String)> {
    if !dash_xml_within_limits(manifest_xml) {
        return None;
    }
    let mut xot = Xot::new();
    let root = xot.parse(manifest_xml).ok()?;
    let doc_el = xot.document_element(root).ok()?;

    let mpd_base = direct_base_url(&xot, doc_el, None);
    let mut best: Option<((bool, bool, u64), String, String)> = None;
    let mut period_with_audio = None;

    for period in child_elements_named(&xot, doc_el, "Period") {
        let period_base = direct_base_url(&xot, period, mpd_base.as_deref()).or(mpd_base.clone());
        let period_segmented = is_segmented(&xot, period);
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

            let adap_segmented = period_segmented || is_segmented(&xot, adap);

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
                if period_with_audio
                    .replace(period)
                    .is_some_and(|other| other != period)
                {
                    return None;
                }
                if adap_segmented || is_segmented(&xot, rep) {
                    // Its URLs are only a base for those of the segments.
                    continue;
                }
                // Only accept an explicit `<BaseURL>` belonging to `<Representation>` itself
                // (resolved against any inherited base URL). Never promote a parent
                // `<MPD>`/`<Period>`/`<AdaptationSet>` directory `<BaseURL>` when `<Representation>`
                // omits `<BaseURL>` (e.g. `<SegmentTemplate>` manifests).
                let Some(url) = direct_base_url(&xot, rep, adap_base.as_deref()) else {
                    continue;
                };
                if url.ends_with('/') || validate_outbound_url(&url, allow_loopback).is_err() {
                    continue;
                }
                let codecs = attr_str(&xot, rep, "codecs").or_else(|| adap_codecs.clone());
                let bandwidth = attr_str(&xot, rep, "bandwidth")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .unwrap_or(0);

                let rank = (
                    is_main,
                    codec_matches(codecs.as_deref(), capabilities),
                    bandwidth,
                );
                if best
                    .as_ref()
                    .is_some_and(|(best_rank, ..)| *best_rank >= rank)
                {
                    continue;
                }
                let base = base_mime(&mime_type);
                let is_opus = is_opus_mime(&mime_type)
                    || codecs.is_some_and(|codecs| codecs.eq_ignore_ascii_case("opus"));
                let mime_type = if is_opus {
                    format!("{base}; codecs=opus")
                } else {
                    base.to_string()
                };
                best = Some((rank, url, mime_type));
            }
        }
    }

    best.map(|(_, url, mime_type)| (url, mime_type))
}

/// Whether `node` describes its media as segments.
fn is_segmented(xot: &Xot, node: Node) -> bool {
    ["SegmentTemplate", "SegmentList"]
        .iter()
        .any(|name| !child_elements_named(xot, node, name).is_empty())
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
    if raw.is_empty() || raw.len() > MAX_URL_BYTES {
        return None;
    }
    if is_http_url(&raw) {
        return Some(raw);
    }
    inherited
        .and_then(|base| Url::parse(base).ok())
        .and_then(|base| base.join(&raw).ok())
        .map(|u| u.to_string())
        .filter(|url| url.len() <= MAX_URL_BYTES)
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
            |mpd: &str| extract_audio_from_inline_mpd(mpd, &PlayerCapabilities::default(), false);
        assert!(extract(&mpd(1)).is_some());
        assert!(extract(&mpd(100_000)).is_none());
    }

    fn extract(period: &str) -> Option<(String, String)> {
        let mpd = format!("<MPD><BaseURL>https://cdn.example/</BaseURL>{period}</MPD>");
        extract_audio_from_inline_mpd(&mpd, &PlayerCapabilities::default(), false)
    }

    /// An AdaptationSet with one Representation in the file `name`.
    fn audio(name: &str, bandwidth: u32, role: &str, inside: &str) -> String {
        format!(
            r#"<AdaptationSet mimeType="audio/mp4"><Role value="{role}"/>
                <Representation bandwidth="{bandwidth}" codecs="mp4a.40.2">
                    <BaseURL>{name}</BaseURL>{inside}
                </Representation></AdaptationSet>"#
        )
    }

    #[test]
    fn the_main_role_counts_more_than_the_bandwidth() {
        let sets = [
            audio("low", 64, "main", ""),
            audio("high", 128, "main", ""),
            audio("commentary", 256, "commentary", ""),
        ];
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
            let sets = order.map(|i| sets[i].as_str()).concat();
            let (url, mime) = extract(&format!("<Period>{sets}</Period>")).unwrap();
            assert_eq!(url, "https://cdn.example/high");
            assert_eq!(mime, "audio/mp4");
        }
    }

    #[test]
    fn segments_and_several_periods_are_not_taken_for_one_file() {
        let period = |set: String| format!("<Period>{set}</Period>");
        let one = period(audio("a.mp4", 1, "main", ""));
        assert!(extract(&one).is_some());
        assert!(extract(&format!("{one}{one}")).is_none());
        let silent = r#"<Period><AdaptationSet mimeType="video/mp4"/></Period>"#;
        assert!(extract(&format!("{silent}{one}")).is_some());
        for inside in ["<SegmentTemplate/>", "<SegmentList/>"] {
            assert!(extract(&period(audio("a.mp4", 1, "main", inside))).is_none());
        }
        assert!(extract(&period(audio("a/", 1, "main", ""))).is_none());
        assert!(extract(&period(audio(&"a".repeat(9000), 1, "main", ""))).is_none());
    }

    #[test]
    fn the_type_of_opus_names_the_codec() {
        let set = audio("a", 1, "main", "").replace("mp4a.40.2", "opus");
        let (_, mime) = extract(&format!("<Period>{set}</Period>")).unwrap();
        assert_eq!(mime, "audio/mp4; codecs=opus");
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
        let caps = PlayerCapabilities::default();
        assert!(extract_audio_from_inline_mpd(mpd_ssrf, &caps, false).is_none());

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
        assert!(extract_audio_from_inline_mpd(mpd_dir_prefix, &caps, false).is_none());
    }
}

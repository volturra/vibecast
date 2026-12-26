//! Manifest normalization transforms for the proxy.
//!
//! Players receive manifests through the bridge, so this module resolves relative
//! URLs against the upstream URL. It removes what would lead a player around the
//! proxy or past it: DASH `<Location>` and `<PatchLocation>`, and the HLS offer
//! of blocking reloads. It also expands DASH `<SegmentTimeline>`
//! `<Pattern>` shorthand (a nonstandard extension some CDNs emit) into plain
//! `<S>` runs. DASH manipulation uses the `xot` mutable XML
//! tree; HLS is a line-oriented text rewrite.

use std::collections::HashMap;

use url::Url;
use xmlparser::{ElementEnd, Token, Tokenizer};
use xot::{NameId, Node, Xot};

/// Cap on the nodes `<Pattern r="...">` expansion adds to one manifest, over all
/// its timelines and including cloned descendants. Two-second segments need one
/// node each: 200,000 are 111 hours, or six tracks of 18 hours.
const MAX_PATTERN_NODES: usize = 200_000;
/// Cap on the serialized bytes `<Pattern>` expansion adds to one manifest.
const MAX_EXPANDED_PATTERN_BYTES: usize = 16 * 1024 * 1024;
/// Cap on the cumulative bytes copied to absolutize the URLs of one manifest. A
/// short relative reference grows by the whole upstream base URL, and joining
/// `../x` copies the base path even though it then drops it.
const MAX_ABSOLUTIZED_URL_BYTES: usize = 32 * 1024 * 1024;
/// Cap on the bytes that appending a query to its URLs adds to one manifest.
const MAX_APPENDED_QUERY_BYTES: usize = 32 * 1024 * 1024;
/// Maximum XML nesting depth permitted during DASH normalization.
const MAX_XML_DEPTH: usize = 256;
/// Maximum attributes on one element and its ancestors, where a namespace
/// declaration counts as [`XML_NAMESPACE_WEIGHT`] attributes. `xot` compares each
/// new attribute with the element's earlier ones and searches every namespace
/// declaration in scope, so its parse time grows with their product.
const MAX_XML_ATTRIBUTES_IN_SCOPE: usize = 256;
/// One namespace declaration counts as this many attributes in
/// [`MAX_XML_ATTRIBUTES_IN_SCOPE`]: `xot` compares all declarations in scope with
/// each other whenever it serializes an element, and `<Pattern>` expansion
/// measures every segment that way.
const XML_NAMESPACE_WEIGHT: usize = 8;

/// Known manifest container types handled by the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestKind {
    /// MPEG-DASH (`.mpd`).
    Dash,
    /// HLS (`.m3u8`).
    Hls,
    /// Anything else — passed through untouched.
    Unknown,
}

/// Infer the manifest kind from the content type and URL.
#[must_use]
pub fn infer_manifest_kind(content_type: Option<&str>, url: &str) -> ManifestKind {
    let lowered_content_type = content_type.unwrap_or("").to_ascii_lowercase();
    let lowered_path = Url::parse(url)
        .map(|parsed| parsed.path().to_ascii_lowercase())
        .unwrap_or_else(|_| url.to_ascii_lowercase());

    if lowered_content_type.contains("dash") || lowered_path.ends_with(".mpd") {
        ManifestKind::Dash
    } else if lowered_content_type.contains("mpegurl") || lowered_path.ends_with(".m3u8") {
        ManifestKind::Hls
    } else {
        ManifestKind::Unknown
    }
}

/// The default content type for a manifest kind.
#[must_use]
pub fn default_manifest_content_type(kind: ManifestKind) -> &'static str {
    match kind {
        ManifestKind::Dash => "application/dash+xml",
        ManifestKind::Hls => "application/vnd.apple.mpegurl",
        ManifestKind::Unknown => "application/octet-stream",
    }
}

/// The deterministic proxy-route filename suffix for a manifest kind.
#[must_use]
pub fn manifest_route_suffix(kind: ManifestKind) -> &'static str {
    match kind {
        ManifestKind::Dash => ".mpd",
        ManifestKind::Hls => ".m3u8",
        ManifestKind::Unknown => ".manifest",
    }
}

/// A manifest rewritten for the player by [`normalize_manifest_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedManifest {
    /// The rewritten bytes.
    pub body: Vec<u8>,
    /// The absolute URL a DASH `<Location>` names for later refreshes.
    /// Normalization removes `<Location>` from `body` so the player refreshes
    /// through the proxy; the proxy must fetch this URL for those refreshes.
    pub refresh_url: Option<String>,
}

/// Normalize one manifest body of the given kind. A DASH manifest that is not
/// well-formed or exceeds the limits of this module, and an HLS playlist whose
/// URLs would grow past them, come back unchanged.
///
/// `upstream_url` is the URL the body was finally retrieved from (after
/// redirects): relative references resolve against it.
#[must_use]
pub fn normalize_manifest_bytes(
    body: &[u8],
    upstream_url: &str,
    kind: ManifestKind,
) -> NormalizedManifest {
    let text = String::from_utf8_lossy(body);
    // An HLS parser, this one included, would take the mark for part of a URI.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let (body, refresh_url) = match kind {
        ManifestKind::Dash => {
            let (text, refresh_url) = transform_dash(text, upstream_url, "");
            (text.into_bytes(), refresh_url)
        }
        ManifestKind::Hls => (transform_hls(text, upstream_url).into_bytes(), None),
        ManifestKind::Unknown => (body.to_vec(), None),
    };
    NormalizedManifest { body, refresh_url }
}

/// [`normalize_manifest_bytes`] and [`append_segment_query`] for a DASH manifest,
/// parsing it only once.
#[must_use]
pub fn normalize_dash_with_query(
    body: &[u8],
    upstream_url: &str,
    query: &str,
) -> NormalizedManifest {
    let (text, refresh_url) = transform_dash(&String::from_utf8_lossy(body), upstream_url, query);
    NormalizedManifest {
        body: text.into_bytes(),
        refresh_url,
    }
}

/// Append `query` (`name=value[&...]`, already URL-encoded) to every media
/// segment and initialization URL a normalized manifest references, for CDNs
/// that authorize each media request with a token parameter. A URL keeps its own
/// value of a parameter it already has. A manifest that would grow by more than
/// 32 MiB comes back unchanged.
///
/// DASH: `SegmentTemplate@media`/`@initialization`, `SegmentURL@media`,
/// `Initialization@sourceURL`, `RepresentationIndex@sourceURL`, and non-directory
/// `BaseURL`s (single-file representations). HLS media playlists: segment URI
/// lines and the `URI="..."` of `EXT-X-MAP`/`EXT-X-PART`/`EXT-X-PRELOAD-HINT`
/// (key URIs are left alone). Master playlists need their child playlists
/// proxied instead; see [`proxy_hls_children`]. Other kinds are returned
/// unchanged.
#[must_use]
pub fn append_segment_query(body: &[u8], kind: ManifestKind, query: &str) -> Vec<u8> {
    if query.is_empty() {
        return body.to_vec();
    }
    let text = String::from_utf8_lossy(body);
    match kind {
        ManifestKind::Dash => append_dash_segment_query(&text, query).into_bytes(),
        ManifestKind::Hls => append_hls_segment_query(&text, query).into_bytes(),
        ManifestKind::Unknown => body.to_vec(),
    }
}

/// Append the parameters of `query` that `url` does not already carry, so a URL
/// the CDN tokenized itself keeps its own token.
#[must_use]
pub fn with_missing_query(url: &str, query: &str) -> String {
    let (path, fragment) = url.split_at(url.find('#').unwrap_or(url.len()));
    let present = path.split_once('?').map_or("", |(_, present)| present);
    let name = |pair: &str| pair.split('=').next().unwrap_or(pair).to_owned();
    let present: Vec<String> = present.split('&').map(name).collect();
    let missing: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !present.contains(&name(pair)))
        .collect();
    if missing.is_empty() {
        return url.to_owned();
    }
    let separator = if path.contains('?') { '&' } else { '?' };
    format!("{path}{separator}{}{fragment}", missing.join("&"))
}

/// Appends `query` to the URLs of one manifest, within [`MAX_APPENDED_QUERY_BYTES`].
struct QueryAppender<'a> {
    query: &'a str,
    /// `None` once the budget is spent: later URLs stay as they are.
    remaining_bytes: Option<usize>,
}

impl<'a> QueryAppender<'a> {
    fn new(query: &'a str) -> Self {
        Self {
            query,
            remaining_bytes: Some(MAX_APPENDED_QUERY_BYTES),
        }
    }

    fn append(&mut self, url: &str) -> String {
        if let Some(remaining) = self.remaining_bytes {
            let queried = with_missing_query(url, self.query);
            self.remaining_bytes = remaining.checked_sub(queried.len() - url.len());
            return queried;
        }
        url.to_string()
    }

    fn is_exhausted(&self) -> bool {
        if self.remaining_bytes.is_none() {
            tracing::warn!("manifest has too many URLs for its query; passing it on without");
        }
        self.remaining_bytes.is_none()
    }
}

fn parse_dash_doc(manifest: &str) -> Option<(Xot, Node)> {
    if !xml_within_limits(manifest) {
        tracing::warn!(
            "DASH manifest is malformed or over the XML limits; passing it on unchanged"
        );
        return None;
    }
    let mut xot = Xot::new();
    let parsed = xot
        .parse(manifest)
        .ok()
        .and_then(|root| xot.document_element(root).ok());
    let Some(doc_el) = parsed else {
        tracing::warn!("DASH manifest does not parse; passing it on unchanged");
        return None;
    };
    // Merging the text around each removed node would copy it every time.
    xot.set_text_consolidation(false);
    Some((xot, doc_el))
}

fn append_dash_segment_query(manifest: &str, query: &str) -> String {
    let Some((mut xot, doc_el)) = parse_dash_doc(manifest) else {
        return manifest.to_string();
    };
    if !add_dash_segment_query(&mut xot, doc_el, query) {
        return manifest.to_string();
    }
    serialize_dash(&xot, doc_el).unwrap_or_else(|| manifest.to_string())
}

fn serialize_dash(xot: &Xot, doc_el: Node) -> Option<String> {
    xot.to_string(doc_el)
        .inspect_err(|_| {
            tracing::warn!("DASH manifest does not serialize; passing it on unchanged");
        })
        .ok()
}

fn add_dash_segment_query(xot: &mut Xot, doc_el: Node, query: &str) -> bool {
    let mut attributes = Vec::new();
    let mut base_urls = Vec::new();
    for node in xot.descendants(doc_el) {
        let names: &[&str] = match local_name(xot, node) {
            Some("SegmentTemplate") => &["media", "initialization"],
            Some("SegmentURL") => &["media"],
            Some("Initialization" | "RepresentationIndex") => &["sourceURL"],
            Some("BaseURL") => {
                base_urls.push(node);
                continue;
            }
            _ => continue,
        };
        attributes.extend(names.iter().map(|name| (node, *name)));
    }

    let mut urls = QueryAppender::new(query);
    let mut queried = Vec::new();
    for (node, name) in attributes {
        let name = xot.add_name(name);
        if let Some(value) = xot.attributes(node).get(name) {
            if !value.is_empty() {
                queried.push((node, Some(name), urls.append(value)));
            }
        }
    }
    for node in base_urls {
        let text = xot.text_content_str(node).unwrap_or_default().trim();
        let path = text.split(['?', '#']).next().unwrap_or(text);
        if !text.is_empty() && !path.ends_with('/') {
            queried.push((node, None, urls.append(text)));
        }
    }
    if queried.is_empty() || urls.is_exhausted() {
        return false;
    }
    for (node, attribute, url) in queried {
        match attribute {
            Some(name) => {
                xot.attributes_mut(node).insert(name, url);
            }
            None => set_element_text(xot, node, &url),
        }
    }
    true
}

fn append_hls_segment_query(manifest: &str, query: &str) -> String {
    let mut urls = QueryAppender::new(query);
    let out = map_hls_lines(manifest, |line| match line {
        HlsLine::Tag(tag) if starts_with_any(tag, &HLS_MEDIA_URI_TAGS) => {
            Some(map_hls_uri_attrs(tag, |uri| urls.append(uri)))
        }
        HlsLine::Tag(_) => None,
        HlsLine::Uri(uri) => Some(urls.append(uri)),
    });
    if urls.is_exhausted() {
        return manifest.to_string();
    }
    out
}

/// HLS media-playlist tags whose `URI` names segment or initialization data.
const HLS_MEDIA_URI_TAGS: [&str; 3] = ["#EXT-X-MAP:", "#EXT-X-PART:", "#EXT-X-PRELOAD-HINT:"];

const HLS_STREAM_TAG: &str = "#EXT-X-STREAM-INF:";
const HLS_I_FRAME_STREAM_TAG: &str = "#EXT-X-I-FRAME-STREAM-INF:";

/// HLS master-playlist tags whose `URI` names a child playlist.
const HLS_CHILD_URI_TAGS: [&str; 2] = ["#EXT-X-MEDIA:", HLS_I_FRAME_STREAM_TAG];

fn starts_with_any(line: &str, tags: &[&str]) -> bool {
    tags.iter().any(|tag| line.trim_start().starts_with(tag))
}

/// Rewrite the child-playlist URIs of a normalized HLS master playlist to
/// `{route_file}?child={n}`, where `n` is the index `register` assigns to the
/// absolute child URL (with any `query` appended, as for segments). Relative to the
/// proxied master playlist, that keeps the children on the same proxy route so
/// the proxy fetches them with the stream's headers and can tokenize their segments.
/// A child that `register` refuses keeps its own URL.
///
/// Returns `None` when the body is not a master playlist.
#[must_use]
pub fn proxy_hls_children(
    body: &[u8],
    route_file: &str,
    query: Option<&str>,
    mut register: impl FnMut(&str) -> Option<usize>,
) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(body);
    if !split_lines_keepends(&text)
        .iter()
        .any(|line| starts_with_any(line, &[HLS_STREAM_TAG, HLS_I_FRAME_STREAM_TAG]))
    {
        return None;
    }
    let mut child = |uri: &str| {
        let index = match query {
            Some(query) => register(&with_missing_query(uri, query)),
            None => register(uri),
        };
        index.map_or_else(
            || uri.to_string(),
            |index| format!("{route_file}?child={index}"),
        )
    };
    let out = map_hls_lines(&text, |line| match line {
        HlsLine::Tag(tag) => {
            starts_with_any(tag, &HLS_CHILD_URI_TAGS).then(|| map_hls_uri_attrs(tag, &mut child))
        }
        HlsLine::Uri(uri) => Some(child(uri)),
    });
    Some(out.into_bytes())
}

/// A line of an HLS playlist that is not blank.
enum HlsLine<'a> {
    /// A tag or comment, with any surrounding whitespace.
    Tag(&'a str),
    Uri(&'a str),
}

/// `manifest` with each line that `map` returns `Some` for replaced. Blank lines
/// and line endings stay.
fn map_hls_lines(manifest: &str, mut map: impl FnMut(HlsLine<'_>) -> Option<String>) -> String {
    let mut out = String::with_capacity(manifest.len());
    for line in split_lines_keepends(manifest) {
        let (body, ending) = split_line_ending(line);
        let stripped = body.trim();
        let mapped = if stripped.is_empty() {
            None
        } else if stripped.starts_with('#') {
            map(HlsLine::Tag(body))
        } else {
            map(HlsLine::Uri(stripped))
        };
        out.push_str(mapped.as_deref().unwrap_or(body));
        out.push_str(ending);
    }
    out
}

fn map_hls_uri_attrs(line: &str, mut map: impl FnMut(&str) -> String) -> String {
    const MARKER: &str = "URI=\"";
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(position) = rest.find(MARKER) {
        let (before, after) = rest.split_at(position);
        out.push_str(before);
        out.push_str(MARKER);
        let after = &after[MARKER.len()..];
        if let Some(end) = after.find('"') {
            out.push_str(&map(&after[..end]));
            out.push('"');
            rest = &after[end + 1..];
        } else {
            out.push_str(after);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

// -- DASH ------------------------------------------------------------------

fn transform_dash(manifest: &str, upstream_url: &str, query: &str) -> (String, Option<String>) {
    let Some((mut xot, doc_el)) = parse_dash_doc(manifest) else {
        return (manifest.to_string(), None);
    };

    let expanded = expand_dash_patterns(&mut xot, doc_el);
    let based = apply_dash_base_url(&mut xot, doc_el, upstream_url);
    let refresh_url = dash_location(&xot, doc_el, upstream_url);
    let delocated = remove_dash_locations(&mut xot, doc_el);
    let queried = !query.is_empty() && add_dash_segment_query(&mut xot, doc_el, query);
    if !expanded && !based && !delocated && !queried {
        return (manifest.to_string(), None);
    }
    match serialize_dash(&xot, doc_el) {
        Some(text) => (text, refresh_url),
        None => (manifest.to_string(), None),
    }
}

/// The absolute URL of the first non-empty MPD-level `<Location>`.
fn dash_location(xot: &Xot, doc_el: Node, upstream_url: &str) -> Option<String> {
    xot.children(doc_el)
        .filter(|child| local_name(xot, *child) == Some("Location"))
        .filter_map(|node| xot.text_content_str(node))
        .map(str::trim)
        .find(|text| !text.is_empty())
        .map(|text| Absolutizer::new(upstream_url).absolutize(text))
}

/// Drop MPD-level `<Location>` and `<PatchLocation>`: a player that followed
/// them would refresh a live manifest around the proxy.
fn remove_dash_locations(xot: &mut Xot, doc_el: Node) -> bool {
    let locations: Vec<Node> = xot
        .children(doc_el)
        .filter(|child| matches!(local_name(xot, *child), Some("Location" | "PatchLocation")))
        .collect();
    for &node in &locations {
        let _ = xot.remove(node);
    }
    !locations.is_empty()
}

/// The `<Pattern>` budgets of one manifest are spent.
struct PatternsOverBudget;

fn expand_dash_patterns(xot: &mut Xot, doc_el: Node) -> bool {
    let r_name = xot.add_name("r");
    let t_name = xot.add_name("t");

    let mut timelines = Vec::new();
    collect_by_local(xot, doc_el, "SegmentTimeline", &mut timelines);

    let mut remaining_nodes = MAX_PATTERN_NODES;
    let mut remaining_bytes = MAX_EXPANDED_PATTERN_BYTES;
    let mut changed = false;
    for timeline in timelines {
        let patterns: Vec<Node> = xot
            .children(timeline)
            .filter(|child| local_name(xot, *child) == Some("Pattern"))
            .collect();
        for pattern in patterns {
            let expanded = match expand_pattern(
                xot,
                pattern,
                r_name,
                t_name,
                &mut remaining_nodes,
                &mut remaining_bytes,
            ) {
                Ok(Some(expanded)) => expanded,
                Ok(None) => continue,
                Err(PatternsOverBudget) => {
                    // Measuring costs time too, so the later patterns stay as well.
                    tracing::warn!("DASH <Pattern> expansion is over its limits; leaving the rest");
                    return changed;
                }
            };
            for segment in expanded {
                let _ = xot.insert_before(pattern, segment);
            }
            let _ = xot.remove(pattern);
            changed = true;
        }
    }
    changed
}

/// The segments `pattern` stands for, or `None` if it is not one this module can
/// expand.
fn expand_pattern(
    xot: &mut Xot,
    pattern: Node,
    r_name: NameId,
    t_name: NameId,
    remaining_nodes: &mut usize,
    remaining_bytes: &mut usize,
) -> Result<Option<Vec<Node>>, PatternsOverBudget> {
    let raw_repeat = xot
        .attributes(pattern)
        .get(r_name)
        .and_then(|value| value.trim().parse::<i64>().ok())
        .unwrap_or(0);
    let Ok(raw_repeat) = usize::try_from(raw_repeat) else {
        return Ok(None);
    };
    let repeat = raw_repeat.saturating_add(1);

    let pattern_time: Option<String> = xot
        .attributes(pattern)
        .get(t_name)
        .map(|value| value.to_string());
    let segments: Vec<Node> = xot
        .children(pattern)
        .filter(|child| local_name(xot, *child) == Some("S"))
        .collect();
    if segments.is_empty() {
        return Ok(None);
    }

    let mut nodes_per_repeat: usize = 0;
    let mut bytes_per_repeat: usize = 0;
    for &segment in &segments {
        nodes_per_repeat += subtree_node_count(xot, segment);
        if nodes_per_repeat > *remaining_nodes {
            return Err(PatternsOverBudget);
        }
        let Ok(serialized) = xot.to_string(segment) else {
            return Err(PatternsOverBudget);
        };
        bytes_per_repeat += serialized.len();
    }

    let total_nodes = repeat.saturating_mul(nodes_per_repeat);
    let total_bytes = repeat.saturating_mul(bytes_per_repeat);
    if total_nodes > *remaining_nodes || total_bytes > *remaining_bytes {
        return Err(PatternsOverBudget);
    }
    *remaining_nodes -= total_nodes;
    *remaining_bytes -= total_bytes;

    let mut expanded = Vec::with_capacity(repeat * segments.len());
    for repeat_index in 0..repeat {
        for (segment_index, &segment) in segments.iter().enumerate() {
            let copy = xot.clone_node(segment);
            let needs_time = repeat_index == 0
                && segment_index == 0
                && xot.attributes(copy).get(t_name).is_none();
            if let (true, Some(time)) = (needs_time, &pattern_time) {
                xot.attributes_mut(copy).insert(t_name, time.clone());
            }
            expanded.push(copy);
        }
    }
    Ok(Some(expanded))
}

fn apply_dash_base_url(xot: &mut Xot, doc_el: Node, upstream_url: &str) -> bool {
    let base_url = directory_base_url(upstream_url);
    let root_base_urls: Vec<Node> = xot
        .children(doc_el)
        .filter(|child| local_name(xot, *child) == Some("BaseURL"))
        .collect();

    if !root_base_urls.is_empty() {
        let mut changed = false;
        let mut urls = Absolutizer::new(&base_url);
        for node in root_base_urls {
            let text = xot.text_content_str(node).unwrap_or_default().to_string();
            let trimmed = text.trim();
            if has_scheme(trimmed) {
                continue;
            }
            let joined = urls.join(trimmed);
            if urls.is_exhausted() {
                break;
            }
            set_element_text(xot, node, &joined);
            changed = true;
        }
        return changed;
    }

    let name = base_url_name(xot, doc_el);
    let element = xot.new_element(name);
    let text_node = xot.new_text(&base_url);
    let _ = xot.append(element, text_node);
    match xot.first_child(doc_el) {
        Some(first) => {
            let _ = xot.insert_before(first, element);
        }
        None => {
            let _ = xot.append(doc_el, element);
        }
    }
    true
}

fn base_url_name(xot: &mut Xot, doc_el: Node) -> NameId {
    let namespace = match xot.node_name(doc_el) {
        Some(name) => xot.name_ns_str(name).1.to_string(),
        None => String::new(),
    };
    if namespace.is_empty() {
        xot.add_name("BaseURL")
    } else {
        let namespace_id = xot.add_namespace(&namespace);
        xot.add_name_ns("BaseURL", namespace_id)
    }
}

fn set_element_text(xot: &mut Xot, node: Node, value: &str) {
    let children: Vec<Node> = xot.children(node).collect();
    for child in children {
        let _ = xot.remove(child);
    }
    let text_node = xot.new_text(value);
    let _ = xot.append(node, text_node);
}

/// Whether `manifest` is well-formed enough to parse and stays within the limits on
/// element depth and on attributes in scope, beyond which parsing it into a tree
/// takes too long. Check this before parsing untrusted XML.
#[must_use]
pub fn xml_within_limits(manifest: &str) -> bool {
    // The attribute weight of each open element.
    let mut open = Vec::new();
    let mut in_scope = 0usize;
    for token in Tokenizer::from(manifest) {
        match token {
            Ok(Token::ElementStart { .. }) => open.push(0usize),
            Ok(Token::Attribute { prefix, local, .. }) => {
                let namespace = prefix == "xmlns" || (prefix.is_empty() && local == "xmlns");
                let weight = if namespace { XML_NAMESPACE_WEIGHT } else { 1 };
                in_scope += weight;
                if let Some(count) = open.last_mut() {
                    *count += weight;
                }
            }
            Ok(Token::ElementEnd {
                end: ElementEnd::Close(..) | ElementEnd::Empty,
                ..
            }) => in_scope -= open.pop().unwrap_or(0),
            Ok(_) => {}
            Err(_) => return false,
        }
        if open.len() > MAX_XML_DEPTH || in_scope > MAX_XML_ATTRIBUTES_IN_SCOPE {
            return false;
        }
    }
    true
}

fn subtree_node_count(xot: &Xot, root: Node) -> usize {
    let mut count = 0usize;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        count = count.saturating_add(1);
        stack.extend(xot.children(node));
    }
    count
}

/// Collect the outermost elements named `target`. Those DASH elements never nest,
/// and handling an inner one again would repeat the work of the outer one.
fn collect_by_local(xot: &Xot, root: Node, target: &str, out: &mut Vec<Node>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let mut children: Vec<Node> = xot.children(node).collect();
        children.retain(|&child| {
            let matches = local_name(xot, child) == Some(target);
            if matches {
                out.push(child);
            }
            !matches
        });
        children.reverse();
        stack.extend(children);
    }
}

fn local_name(xot: &Xot, node: Node) -> Option<&str> {
    let name = xot.node_name(node)?;
    Some(xot.name_ns_str(name).0)
}

fn directory_base_url(url: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return url.to_string();
    };
    let path = parsed.path().to_string();
    let directory = if path.is_empty() {
        "/".to_string()
    } else if path.ends_with('/') {
        path
    } else if let Some(index) = path.rfind('/') {
        format!("{}/", &path[..index])
    } else {
        "/".to_string()
    };
    parsed.set_path(&directory);
    parsed.set_query(None);
    parsed.set_fragment(None);
    parsed.to_string()
}

// -- HLS -------------------------------------------------------------------

fn transform_hls(manifest: &str, base_url: &str) -> String {
    let mut urls = Absolutizer::new(base_url);
    let out = map_hls_lines(manifest, |line| match line {
        HlsLine::Tag(tag) => urls
            .define_variable(tag.trim())
            .or_else(|| without_blocking_reload(tag.trim()))
            .or_else(|| Some(map_hls_uri_attrs(tag, |uri| urls.absolutize(uri)))),
        HlsLine::Uri(uri) => Some(urls.absolutize(uri)),
    });
    if urls.is_exhausted() {
        return manifest.to_string();
    }
    out
}

/// `line` without the attributes that offer blocking reloads and delta updates,
/// if it is an `EXT-X-SERVER-CONTROL`. A player asks for both with query
/// parameters, which the proxy does not pass on, so the reloads would not block.
fn without_blocking_reload(line: &str) -> Option<String> {
    const TAG: &str = "#EXT-X-SERVER-CONTROL:";
    let kept: Vec<&str> = line
        .strip_prefix(TAG)?
        .split(',')
        .filter(|attribute| {
            let name = attribute.trim_start();
            !name.starts_with("CAN-BLOCK-RELOAD") && !name.starts_with("CAN-SKIP-")
        })
        .collect();
    if kept.is_empty() {
        // A comment: the tag requires an attribute.
        return Some("#".to_string());
    }
    Some(format!("{TAG}{}", kept.join(",")))
}

fn split_lines_keepends(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\n' => {
                lines.push(&text[start..=index]);
                index += 1;
                start = index;
            }
            b'\r' => {
                let end = if index + 1 < bytes.len() && bytes[index + 1] == b'\n' {
                    index + 1
                } else {
                    index
                };
                lines.push(&text[start..=end]);
                index = end + 1;
                start = index;
            }
            _ => index += 1,
        }
    }
    if start < bytes.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn split_line_ending(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else if let Some(body) = line.strip_suffix('\r') {
        (body, "\r")
    } else {
        (line, "")
    }
}

// -- shared URL helpers ----------------------------------------------------

/// Resolves the references of one manifest, within [`MAX_ABSOLUTIZED_URL_BYTES`].
struct Absolutizer {
    base: Option<Url>,
    /// `None` once the budget is spent: later references stay as they are.
    remaining_bytes: Option<usize>,
    /// The HLS variables (`EXT-X-DEFINE`) defined so far.
    variables: HashMap<String, String>,
}

impl Absolutizer {
    fn new(base_url: &str) -> Self {
        Self {
            base: Url::parse(base_url).ok(),
            remaining_bytes: Some(MAX_ABSOLUTIZED_URL_BYTES),
            variables: HashMap::new(),
        }
    }

    fn is_exhausted(&self) -> bool {
        if self.remaining_bytes.is_none() {
            tracing::warn!("manifest URLs are over the size limit; leaving them unresolved");
        }
        self.remaining_bytes.is_none()
    }

    fn absolutize(&mut self, uri: &str) -> String {
        // An HLS `{$name}` reference stands for text that may include the scheme
        // and host, and the proxy itself has to fetch child playlists.
        let substituted = uri.contains("{$").then(|| self.substitute(uri)).flatten();
        let uri = substituted.as_deref().unwrap_or(uri);
        // What is left are variables that a media playlist imports from its
        // master playlist. Only the player knows those.
        if uri.is_empty() || has_scheme(uri) || uri.starts_with("{$") {
            uri.to_string()
        } else if uri.contains("{$") {
            restore_references(&self.join(uri))
        } else {
            self.join(uri)
        }
    }

    /// `uri` with the values of its variables; `None` if one is not defined here.
    fn substitute(&mut self, uri: &str) -> Option<String> {
        let mut out = String::new();
        let mut rest = uri;
        while let Some(start) = rest.find("{$") {
            let (name, after) = rest[start + 2..].split_once('}')?;
            let value = self.variables.get(name)?;
            self.remaining_bytes = self.remaining_bytes?.checked_sub(start + value.len());
            self.remaining_bytes?;
            out.push_str(&rest[..start]);
            out.push_str(value);
            rest = after;
        }
        out.push_str(rest);
        Some(out)
    }

    /// Note the variable that an `EXT-X-DEFINE` line defines. Returns the line
    /// with `NAME`/`VALUE` for one with `QUERYPARAM`: its value comes from the
    /// upstream URL, and the proxy's URL, where the player would look, lacks it.
    /// The search counts against the budget.
    fn define_variable(&mut self, line: &str) -> Option<String> {
        let attributes = line.strip_prefix("#EXT-X-DEFINE:")?;
        if let Some(name) = quoted_attribute(attributes, "NAME") {
            let value = quoted_attribute(attributes, "VALUE")?;
            self.variables.insert(name.to_string(), value.to_string());
            return None;
        }
        let name = quoted_attribute(attributes, "QUERYPARAM")?;
        let (base, remaining) = (self.base.as_ref()?, self.remaining_bytes?);
        self.remaining_bytes = remaining.checked_sub(base.as_str().len());
        // Unlike in a form, a `+` in a playlist URL is not a space.
        let query = base.query()?.replace('+', "%2B");
        let (_, value) =
            url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == name)?;
        // A quoted attribute value cannot hold these.
        if value.contains(['"', '\r', '\n']) {
            return None;
        }
        let line = format!("#EXT-X-DEFINE:NAME=\"{name}\",VALUE=\"{value}\"");
        self.variables.insert(name.to_string(), value.into_owned());
        Some(line)
    }

    fn join(&mut self, reference: &str) -> String {
        if let (Some(base), Some(remaining)) = (&self.base, self.remaining_bytes) {
            if let Ok(joined) = base.join(reference) {
                let copied = joined.as_str().len().max(base.path().len());
                self.remaining_bytes = remaining.checked_sub(copied);
                return joined.into();
            }
        }
        reference.to_string()
    }
}

/// The quoted value of attribute `name` in an HLS attribute list.
fn quoted_attribute<'a>(mut attributes: &'a str, name: &str) -> Option<&'a str> {
    loop {
        let (key, rest) = attributes.split_once('=')?;
        let (value, rest) = match rest.strip_prefix('"') {
            Some(quoted) => {
                let (value, rest) = quoted.split_once('"')?;
                (Some(value), rest.strip_prefix(',').unwrap_or(rest))
            }
            None => (None, rest.split_once(',').map_or("", |(_, rest)| rest)),
        };
        if key.trim() == name {
            return value;
        }
        attributes = rest;
    }
}

/// Undo the percent-encoding of the braces of `{$name}` references, which the
/// player looks for. Braces the upstream encoded itself stay as they are.
fn restore_references(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    let mut rest = url;
    while let Some(start) = rest.find("%7B$") {
        let after = &rest[start + 4..];
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
            .unwrap_or(after.len());
        out.push_str(&rest[..start]);
        match after[end..].strip_prefix("%7D") {
            Some(tail) => {
                out.push_str("{$");
                out.push_str(&after[..end]);
                out.push('}');
                rest = tail;
            }
            None => {
                out.push_str("%7B$");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn has_scheme(value: &str) -> bool {
    let Some(colon) = value.find(':') else {
        return false;
    };
    let scheme = &value[..colon];
    !scheme.is_empty()
        && scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_manifest_kind_from_url_and_content_type() {
        assert_eq!(
            infer_manifest_kind(Some("application/dash+xml"), "https://example.com/manifest"),
            ManifestKind::Dash
        );
        assert_eq!(
            infer_manifest_kind(None, "https://example.com/live/master.m3u8"),
            ManifestKind::Hls
        );
        assert_eq!(
            infer_manifest_kind(Some("video/mp4"), "https://example.com/video.mp4"),
            ManifestKind::Unknown
        );
    }

    #[test]
    fn manifest_route_suffix_matches_kind() {
        assert_eq!(manifest_route_suffix(ManifestKind::Dash), ".mpd");
        assert_eq!(manifest_route_suffix(ManifestKind::Hls), ".m3u8");
        assert_eq!(manifest_route_suffix(ManifestKind::Unknown), ".manifest");
    }

    #[test]
    fn normalize_dash_pattern_and_base_url() {
        let manifest = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic">
  <Period>
    <AdaptationSet mimeType="audio/mp4">
      <Representation id="a1" codecs="mp4a.40.2">
        <SegmentTemplate media="a_$Number$.m4s" initialization="a_init.mp4" timescale="32000">
          <SegmentTimeline>
            <Pattern t="0" r="1">
              <S d="64512"/>
              <S d="63488"/>
            </Pattern>
          </SegmentTimeline>
        </SegmentTemplate>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>
"#;

        let normalized = normalize_manifest_bytes(
            manifest.as_bytes(),
            "https://cdn.example.com/live/manifest.mpd?token=abc",
            ManifestKind::Dash,
        )
        .body;
        let text = String::from_utf8(normalized).unwrap();

        // <Pattern> shorthand fully expanded (r=1 -> repeat 2) into 2x2 <S> runs.
        assert!(!text.contains("<Pattern"), "pattern not expanded: {text}");
        assert_eq!(text.matches(r#"d="64512""#).count(), 2, "{text}");
        assert_eq!(text.matches(r#"d="63488""#).count(), 2, "{text}");
        // The pattern's `t` is applied to the first expanded segment only.
        assert!(text.contains(r#"t="0""#), "start time not applied: {text}");
        // A directory BaseURL is injected (query stripped).
        assert!(
            text.contains(">https://cdn.example.com/live/</BaseURL>"),
            "base url not injected: {text}"
        );
    }

    #[test]
    fn normalize_dash_absolutizes_existing_relative_base_url() {
        let manifest =
            r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"><BaseURL>sub/</BaseURL><Period/></MPD>"#;
        let normalized = normalize_manifest_bytes(
            manifest.as_bytes(),
            "https://cdn.example.com/live/manifest.mpd",
            ManifestKind::Dash,
        )
        .body;
        let text = String::from_utf8(normalized).unwrap();
        assert!(
            text.contains(">https://cdn.example.com/live/sub/</BaseURL>"),
            "relative base url not absolutized: {text}"
        );
    }

    #[test]
    fn normalize_hls_absolutizes_relative_uris() {
        let playlist = "#EXTM3U\n\
#EXT-X-VERSION:6\n\
#EXT-X-KEY:METHOD=AES-128,URI=\"keys/key.bin\"\n\
#EXTINF:4.0,\n\
segment-1.ts\n\
#EXTINF:4.0,\n\
segment-2.ts\n";

        let normalized = normalize_manifest_bytes(
            playlist.as_bytes(),
            "https://cdn.example.com/hls/master.m3u8",
            ManifestKind::Hls,
        )
        .body;
        let text = String::from_utf8(normalized).unwrap();

        assert!(
            text.contains(r#"URI="https://cdn.example.com/hls/keys/key.bin""#),
            "{text}"
        );
        assert!(
            text.contains("https://cdn.example.com/hls/segment-1.ts"),
            "{text}"
        );
        assert!(
            text.contains("https://cdn.example.com/hls/segment-2.ts"),
            "{text}"
        );
    }

    #[test]
    fn only_undefined_hls_variable_references_survive_absolutizing() {
        let out = normalize_manifest_bytes(
            b"#EXTM3U\n#EXT-X-DEFINE:NAME=\"base\",VALUE=\"https://cdn2/x\"\n\
              {$base}/s1.ts\nseg-{$id}.ts?t={$token}\n",
            "https://cdn.example.com/hls/media.m3u8",
            ManifestKind::Hls,
        );
        let text = String::from_utf8(out.body).unwrap();
        assert!(text.contains("\nhttps://cdn2/x/s1.ts\n"), "{text}");
        assert!(
            text.contains("\nhttps://cdn.example.com/hls/seg-{$id}.ts?t={$token}\n"),
            "{text}"
        );
    }

    #[test]
    fn hls_query_variables_get_their_value_from_the_upstream_url() {
        let normalize = |url: &str, definition: &str| {
            let playlist = format!("#EXTM3U\n{definition}\nhi.m3u8?t={{$tok}}\n");
            let out = normalize_manifest_bytes(playlist.as_bytes(), url, ManifestKind::Hls);
            String::from_utf8(out.body).unwrap()
        };
        let query = "#EXT-X-DEFINE:QUERYPARAM=\"tok\"";
        assert_eq!(
            normalize("https://cdn.example.com/a.m3u8?x=1&tok=b%3Dc", query),
            "#EXTM3U\n#EXT-X-DEFINE:NAME=\"tok\",VALUE=\"b=c\"\n\
             https://cdn.example.com/hi.m3u8?t=b=c\n"
        );
        // Without a usable value the tag stays as it is.
        for url in [
            "https://cdn.example.com/a.m3u8",
            "https://cdn.example.com/a.m3u8?tok=b%22c",
            "https://cdn.example.com/a.m3u8?tok=b%0A%23c",
        ] {
            assert!(normalize(url, query).contains(query), "{url}");
        }
    }

    #[test]
    fn protocol_relative_urls_take_the_upstream_scheme() {
        let hls = normalize_manifest_bytes(
            b"#EXTM3U\n#EXTINF:4,\n//cdn2.example.com/s1.ts\n",
            "https://cdn.example.com/hls/master.m3u8",
            ManifestKind::Hls,
        )
        .body;
        let text = String::from_utf8(hls).unwrap();
        assert!(
            text.contains("\nhttps://cdn2.example.com/s1.ts\n"),
            "{text}"
        );

        let dash = normalize_manifest_bytes(
            b"<MPD><BaseURL>//cdn2.example.com/v/</BaseURL><Period/></MPD>",
            "https://cdn.example.com/live/manifest.mpd",
            ManifestKind::Dash,
        )
        .body;
        let text = String::from_utf8(dash).unwrap();
        assert!(
            text.contains(">https://cdn2.example.com/v/</BaseURL>"),
            "{text}"
        );
    }

    #[test]
    fn an_empty_root_base_url_means_the_upstream_directory() {
        for empty in ["<BaseURL/>", "<BaseURL> </BaseURL>"] {
            let mpd = format!("<MPD>{empty}<Period/></MPD>");
            let out = normalize_manifest_bytes(
                mpd.as_bytes(),
                "https://cdn.example.com/live/a.mpd?t=1",
                ManifestKind::Dash,
            );
            assert_eq!(
                String::from_utf8(out.body).unwrap(),
                "<MPD><BaseURL>https://cdn.example.com/live/</BaseURL><Period/></MPD>"
            );
        }
    }

    #[test]
    fn dash_locations_are_dropped_so_refreshes_stay_on_the_proxy() {
        let manifest = r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic"><Location>../session/7.mpd</Location><PatchLocation ttl="60">p.mpp</PatchLocation><Period/></MPD>"#;
        let out = normalize_manifest_bytes(
            manifest.as_bytes(),
            "https://cdn.example.com/live/manifest.mpd",
            ManifestKind::Dash,
        );
        assert_eq!(
            out.refresh_url.as_deref(),
            Some("https://cdn.example.com/session/7.mpd")
        );
        let text = String::from_utf8(out.body).unwrap();
        assert!(!text.contains("Location"), "{text}");
        assert!(text.contains("<Period"), "{text}");
    }

    #[test]
    fn absolutizing_urls_respects_the_output_budget() {
        // 4,000 two-byte lines against a 16 KiB base would grow to ~64 MiB.
        let url = format!("https://example.com/{}/x", "p".repeat(16 * 1024));
        let playlist = "a\n".repeat(4_000);
        let out = normalize_manifest_bytes(playlist.as_bytes(), &url, ManifestKind::Hls).body;
        assert_eq!(out, playlist.as_bytes());

        let attrs = format!("#EXT-X-MAP:{}\n", "URI=\"a\",".repeat(4_000));
        let out = normalize_manifest_bytes(attrs.as_bytes(), &url, ManifestKind::Hls).body;
        assert_eq!(out, attrs.as_bytes());

        let mpd = format!("<MPD>{}</MPD>", "<BaseURL>a/</BaseURL>".repeat(4_000));
        let out = normalize_manifest_bytes(mpd.as_bytes(), &url, ManifestKind::Dash).body;
        assert!(out.len() < 34 * 1024 * 1024, "{}", out.len());
    }

    #[test]
    fn segment_query_is_appended_to_dash_media_urls() {
        let manifest = r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"><BaseURL>https://cdn.example.com/live/</BaseURL><Period>
  <AdaptationSet><SegmentTemplate media="v_$Number$.m4s" initialization="v-init.dash"/>
    <Representation id="v"/></AdaptationSet>
  <AdaptationSet><Representation id="a"><BaseURL>audio.mp4?x=1</BaseURL>
    <SegmentList><Initialization sourceURL="a-init.mp4"/><SegmentURL media="a1.m4s"/></SegmentList>
  </Representation></AdaptationSet>
</Period></MPD>"#;
        let out = append_segment_query(manifest.as_bytes(), ManifestKind::Dash, "hdntl=a%2Fb");
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(r#"media="v_$Number$.m4s?hdntl=a%2Fb""#),
            "{text}"
        );
        assert!(
            text.contains(r#"initialization="v-init.dash?hdntl=a%2Fb""#),
            "{text}"
        );
        assert!(
            text.contains(r#"sourceURL="a-init.mp4?hdntl=a%2Fb""#),
            "{text}"
        );
        assert!(text.contains(r#"media="a1.m4s?hdntl=a%2Fb""#), "{text}");
        assert!(
            text.contains(">audio.mp4?x=1&amp;hdntl=a%2Fb</BaseURL>"),
            "{text}"
        );
        // Directory BaseURLs stay untouched (segments carry the token).
        assert!(
            text.contains(">https://cdn.example.com/live/</BaseURL>"),
            "{text}"
        );
    }

    #[test]
    fn segment_query_is_appended_to_hls_uris() {
        let playlist = "#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"https://key.example/k\"\n\
            #EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:4.0,\nhttps://cdn.example.com/s1.m4s\n";
        let out = append_segment_query(playlist.as_bytes(), ManifestKind::Hls, "t=1");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(r#"URI="init.mp4?t=1""#), "{text}");
        assert!(
            text.contains(
                r#"URI="https://key.example/k"
"#
            ),
            "{text}"
        );
        assert!(
            text.contains("https://cdn.example.com/s1.m4s?t=1\n"),
            "{text}"
        );
        assert!(text.starts_with("#EXTM3U\n"), "{text}");
    }

    #[test]
    fn hls_master_children_are_routed_back_through_the_proxy() {
        let master = "#EXTM3U\n\
            #EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI=\"https://key.example/k\"\n\
            #EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",URI=\"https://cdn.example.com/audio.m3u8\"\n\
            #EXT-X-STREAM-INF:BANDWIDTH=1,AUDIO=\"a\"\n\
            https://cdn.example.com/hi.m3u8\n\
            #EXT-X-STREAM-INF:BANDWIDTH=2,AUDIO=\"a\"\n\
            https://cdn.example.com/hi.m3u8?t=1\n";
        let mut children: Vec<String> = Vec::new();
        let out = proxy_hls_children(master.as_bytes(), "m0.m3u8", Some("t=1"), |uri| {
            Some(children.iter().position(|c| c == uri).unwrap_or_else(|| {
                children.push(uri.to_string());
                children.len() - 1
            }))
        })
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            children,
            [
                "https://cdn.example.com/audio.m3u8?t=1",
                "https://cdn.example.com/hi.m3u8?t=1"
            ]
        );
        assert!(text.contains(r#"URI="m0.m3u8?child=0""#), "{text}");
        assert_eq!(text.matches("\nm0.m3u8?child=1\n").count(), 2, "{text}");
        assert!(text.contains(r#"URI="https://key.example/k""#), "{text}");

        let media = b"#EXTM3U\n#EXTINF:4.0,\ns1.m4s\n";
        assert!(proxy_hls_children(media, "m0.m3u8", Some("t=1"), |_| Some(0)).is_none());

        // A lone CR ends a line too. A child the proxy has no room for stays direct.
        let old_mac = b"#EXTM3U\r#EXT-X-I-FRAME-STREAM-INF:BANDWIDTH=1,URI=\"https://a/i\"\r";
        let out = proxy_hls_children(old_mac, "m0.m3u8", None, |_| Some(7)).unwrap();
        assert!(String::from_utf8(out)
            .unwrap()
            .contains(r#"URI="m0.m3u8?child=7""#));
        let out = proxy_hls_children(old_mac, "m0.m3u8", None, |_| None).unwrap();
        assert_eq!(out, old_mac);
    }

    #[test]
    fn unknown_manifest_is_passed_through_untouched() {
        let body = b"not a manifest";
        let normalized =
            normalize_manifest_bytes(body, "https://example.com/video.mp4", ManifestKind::Unknown)
                .body;
        assert_eq!(normalized, body);
    }

    #[test]
    fn dash_pattern_rejects_i64_max_overflow_and_bounds_total_nodes() {
        let overflow_mpd = r#"<MPD><Period><AdaptationSet><Representation><SegmentTemplate><SegmentTimeline><Pattern r="9223372036854775807"><S d="1"/></Pattern></SegmentTimeline></SegmentTemplate></Representation></AdaptationSet></Period></MPD>"#;
        let out = normalize_manifest_bytes(
            overflow_mpd.as_bytes(),
            "https://example.com/manifest.mpd",
            ManifestKind::Dash,
        )
        .body;
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("<Pattern"));

        // 50 <S/> segments * (5000 + 1) = 250,050 > MAX_PATTERN_NODES (200,000), must not expand.
        let s_elems = "<S d=\"1\"/>".repeat(50);
        let bomb_mpd = format!(
            r#"<MPD><Period><AdaptationSet><Representation><SegmentTemplate><SegmentTimeline><Pattern r="5000">{s_elems}</Pattern></SegmentTimeline></SegmentTemplate></Representation></AdaptationSet></Period></MPD>"#
        );
        let bomb_out = normalize_manifest_bytes(
            bomb_mpd.as_bytes(),
            "https://example.com/manifest.mpd",
            ManifestKind::Dash,
        )
        .body;
        let bomb_text = String::from_utf8(bomb_out).unwrap();
        assert!(bomb_text.contains("<Pattern"));

        // Nested child bloat inside <S> must also respect node and byte amplification budgets.
        let nested_children = "<C/>".repeat(10);
        let child_bomb_mpd = format!(
            r#"<MPD><Period><AdaptationSet><Representation><SegmentTemplate><SegmentTimeline><Pattern r="25000"><S d="1">{nested_children}</S></Pattern></SegmentTimeline></SegmentTemplate></Representation></AdaptationSet></Period></MPD>"#
        );
        let child_out = normalize_manifest_bytes(
            child_bomb_mpd.as_bytes(),
            "https://example.com/manifest.mpd",
            ManifestKind::Dash,
        )
        .body;
        assert!(String::from_utf8(child_out).unwrap().contains("<Pattern"));

        let fat_attr = "a".repeat(2048);
        let byte_bomb_mpd = format!(
            r#"<MPD><Period><AdaptationSet><Representation><SegmentTemplate><SegmentTimeline><Pattern r="10000"><S d="1" x="{fat_attr}"/></Pattern></SegmentTimeline></SegmentTemplate></Representation></AdaptationSet></Period></MPD>"#
        );
        let byte_out = normalize_manifest_bytes(
            byte_bomb_mpd.as_bytes(),
            "https://example.com/manifest.mpd",
            ManifestKind::Dash,
        )
        .body;
        assert!(String::from_utf8(byte_out).unwrap().contains("<Pattern"));
    }

    #[test]
    fn dash_normalization_handles_deeply_nested_xml_without_stack_overflow() {
        let depth = 10_000;
        let deep_mpd = format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth));
        let out = normalize_manifest_bytes(
            deep_mpd.as_bytes(),
            "https://example.com/deep.mpd",
            ManifestKind::Dash,
        )
        .body;
        assert_eq!(out, deep_mpd.as_bytes());
    }

    #[test]
    fn every_track_of_a_long_manifest_is_expanded() {
        let track = "<SegmentTimeline><Pattern r=\"3599\"><S d=\"2\"/></Pattern></SegmentTimeline>";
        let mpd = format!("<MPD>{}</MPD>", track.repeat(6));
        let out = normalize_manifest_bytes(
            mpd.as_bytes(),
            "https://cdn.example/a.mpd",
            ManifestKind::Dash,
        );
        let text = String::from_utf8(out.body).unwrap();
        assert!(!text.contains("<Pattern"));
        assert_eq!(text.matches("<S ").count(), 6 * 3600);
    }

    #[test]
    fn a_timeline_nested_in_another_is_not_walked_again() {
        let mpd = "<MPD><SegmentTimeline><Pattern r=\"999999\"><S><SegmentTimeline>\
                   <Pattern r=\"1\"><S d=\"1\"/></Pattern>\
                   </SegmentTimeline></S></Pattern></SegmentTimeline></MPD>";
        let out = normalize_manifest_bytes(
            mpd.as_bytes(),
            "https://cdn.example/a.mpd",
            ManifestKind::Dash,
        );
        let text = String::from_utf8(out.body).unwrap();
        assert_eq!(text.matches("<Pattern").count(), 2, "{text}");
    }

    #[test]
    fn joining_short_references_to_a_long_base_is_bounded() {
        let url = format!("https://cdn.example/{}/a.m3u8", "p".repeat(60_000));
        let normalize = |lines: usize| {
            let playlist = "../x\n".repeat(lines);
            let out = normalize_manifest_bytes(playlist.as_bytes(), &url, ManifestKind::Hls);
            (playlist.into_bytes(), out.body)
        };
        let (playlist, body) = normalize(10);
        assert_ne!(body, playlist);
        let (playlist, body) = normalize(1000);
        assert_eq!(body, playlist);
    }

    #[test]
    fn dash_with_too_many_attributes_in_scope_is_not_parsed() {
        let mpd = |attributes: usize| {
            let nested: String = (0..attributes / 2).map(|n| format!(" b{n}=\"\"")).collect();
            format!("<MPD{nested}><Period{nested}><BaseURL>seg/</BaseURL></Period></MPD>")
        };
        let normalize = |mpd: &str| {
            let out = normalize_manifest_bytes(
                mpd.as_bytes(),
                "https://cdn.example/a.mpd",
                ManifestKind::Dash,
            );
            String::from_utf8(out.body).unwrap()
        };
        assert_ne!(normalize(&mpd(200)), mpd(200));
        let hostile = mpd(400);
        assert_eq!(normalize(&hostile), hostile);
        let namespaces = |count: usize| {
            let declared: String = (0..count).map(|n| format!(" xmlns:n{n}=\"u\"")).collect();
            format!("<MPD{declared}><BaseURL>seg/</BaseURL></MPD>")
        };
        assert_ne!(normalize(&namespaces(16)), namespaces(16));
        assert_eq!(normalize(&namespaces(64)), namespaces(64));
        // Siblings are not in each other's scope.
        let siblings = format!(
            "<MPD><BaseURL>seg/</BaseURL>{}</MPD>",
            "<Period id=\"\"/>".repeat(1000)
        );
        assert_ne!(normalize(&siblings), siblings);
    }

    #[test]
    fn a_pattern_over_the_budget_ends_expansion() {
        let small = r#"<Pattern r="1"><S d="1"/></Pattern>"#;
        let large = format!(
            "<Pattern>{}</Pattern>",
            "<S/>".repeat(MAX_PATTERN_NODES + 1)
        );
        let small_segments = |patterns: &str| {
            let mpd = format!(
                r#"<MPD xmlns:a="u" xmlns:a="v"><SegmentTimeline>{patterns}</SegmentTimeline></MPD>"#
            );
            let mut xot = Xot::new();
            let root = xot.parse(&mpd).unwrap();
            let doc_el = xot.document_element(root).unwrap();
            expand_dash_patterns(&mut xot, doc_el);
            let mut segments = Vec::new();
            collect_by_local(&xot, doc_el, "S", &mut segments);
            let d_name = xot.add_name("d");
            segments.retain(|segment| xot.attributes(*segment).get(d_name).is_some());
            segments.len()
        };
        assert_eq!(small_segments(small), 2);
        assert_eq!(small_segments(&format!("{large}{small}")), 1);
        let endless = r#"<Pattern r="9223372036854775806"><S/></Pattern>"#;
        assert_eq!(small_segments(&format!("{endless}{small}")), 1);
        // xot cannot serialize a prefix that was declared twice.
        let unserializable = "<Pattern><S/><a:S/></Pattern>";
        assert_eq!(small_segments(&format!("{unserializable}{small}")), 1);
    }

    fn normalize_hls(playlist: &str, url: &str) -> String {
        let out = normalize_manifest_bytes(playlist.as_bytes(), url, ManifestKind::Hls);
        String::from_utf8(out.body).unwrap()
    }

    #[test]
    fn a_byte_order_mark_does_not_become_a_uri() {
        let out = normalize_hls("\u{feff}#EXTM3U\ns.ts\n", "https://a/x.m3u8");
        assert_eq!(out, "#EXTM3U\nhttps://a/s.ts\n");
    }

    #[test]
    fn hls_variables_defined_in_the_playlist_are_filled_in() {
        let playlist = "#EXT-X-DEFINE:NAME=\"cdn\",VALUE=\"https://b/p\"\n\
            #EXT-X-DEFINE:QUERYPARAM=\"tok\"\n\
            {$cdn}/v.m3u8\nv.m3u8?t={$tok}\n{$later}/v.m3u8\nd%7Bx%7D/{$later}.m3u8\n";
        let out = normalize_hls(playlist, "https://a/x.m3u8?tok=1+2%2F3");
        let uris: Vec<&str> = out.lines().skip(1).collect();
        assert_eq!(
            uris,
            [
                "#EXT-X-DEFINE:NAME=\"tok\",VALUE=\"1+2/3\"",
                "https://b/p/v.m3u8",
                "https://a/v.m3u8?t=1+2/3",
                "{$later}/v.m3u8",
                "https://a/d%7Bx%7D/{$later}.m3u8",
            ]
        );
    }

    #[test]
    fn hls_variables_count_against_the_output_budget() {
        let value = "v".repeat(1024 * 1024);
        let define = format!("#EXT-X-DEFINE:NAME=\"a\",VALUE=\"{value}\"\n");
        let playlist = format!("{define}{}\n", "{$a}".repeat(64));
        assert!(normalize_hls(&playlist, "https://a/x.m3u8") == playlist);

        let url = format!("https://a/x.m3u8?long={}", "q".repeat(64 * 1024));
        let playlist = "#EXT-X-DEFINE:QUERYPARAM=\"none\"\n".repeat(1000) + "s.ts\n";
        assert_eq!(normalize_hls(&playlist, &url), playlist);
    }

    #[test]
    fn hls_reloads_that_the_proxy_cannot_block_are_not_offered() {
        for (line, expected) in [
            (
                "#EXT-X-SERVER-CONTROL:CAN-BLOCK-RELOAD=YES,PART-HOLD-BACK=1.0,CAN-SKIP-UNTIL=12.0",
                "#EXT-X-SERVER-CONTROL:PART-HOLD-BACK=1.0",
            ),
            ("#EXT-X-SERVER-CONTROL:CAN-BLOCK-RELOAD=YES", "#"),
        ] {
            assert_eq!(normalize_hls(line, "https://a/x.m3u8"), expected);
        }
    }

    #[test]
    fn segment_query_reaches_low_latency_parts_and_index_segments() {
        let playlist = "#EXT-X-PART:DURATION=1,URI=\"p.mp4\"\n\
            #EXT-X-PRELOAD-HINT:TYPE=PART,URI=\"q.mp4\"\ns.ts?t=2\n";
        let out = append_segment_query(playlist.as_bytes(), ManifestKind::Hls, "t=1");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "#EXT-X-PART:DURATION=1,URI=\"p.mp4?t=1\"\n\
             #EXT-X-PRELOAD-HINT:TYPE=PART,URI=\"q.mp4?t=1\"\ns.ts?t=2\n"
        );
        let mpd = "<MPD><RepresentationIndex sourceURL=\"i.sidx\"/>\
                   <BaseURL>v.mp4?path=a/</BaseURL></MPD>";
        let out = append_segment_query(mpd.as_bytes(), ManifestKind::Dash, "t=1");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "<MPD><RepresentationIndex sourceURL=\"i.sidx?t=1\"/>\
             <BaseURL>v.mp4?path=a/&amp;t=1</BaseURL></MPD>"
        );
    }

    #[test]
    fn a_segment_query_that_would_flood_the_manifest_is_left_out() {
        let query = format!("t={}", "q".repeat(8 * 1024));
        let playlist = "a\n".repeat(5_000);
        let out = append_segment_query(playlist.as_bytes(), ManifestKind::Hls, &query);
        assert_eq!(out, playlist.as_bytes());
        let mpd = format!("<MPD>{}</MPD>", "<SegmentURL media=\"a\"/>".repeat(5_000));
        let out = append_segment_query(mpd.as_bytes(), ManifestKind::Dash, &query);
        assert_eq!(out, mpd.as_bytes());
    }

    #[test]
    fn with_missing_query_keeps_parameters_the_url_already_has() {
        for (url, expected) in [
            ("https://a/m.mpd", "https://a/m.mpd?tok=1&e=2"),
            ("https://a/m.mpd?tok=9#t", "https://a/m.mpd?tok=9&e=2#t"),
            ("https://a/m.mpd?e=3&tok=9", "https://a/m.mpd?e=3&tok=9"),
        ] {
            assert_eq!(with_missing_query(url, "tok=1&e=2"), expected);
        }
    }
}

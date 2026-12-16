//! Post-fetch payload classification for historical captures: decide
//! whether fetched bytes are plausibly JavaScript before hunting.
//!
//! Generalizes the old Wayback interstitial check
//! (`archive::looks_like_interstitial`): markup-shaped payloads,
//! pure-JSON bodies and binary garbage are rejected by the scan
//! driver instead of being hunted as JS.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    JavaScript,
    Markup,
    JsonLike,
    Empty,
    Garbage,
}

/// Classify fetched text. `content_type` is the replay's HTTP
/// Content-Type when the provider surfaces it (Common Crawl embedded
/// response); Wayback/Arquivo replays pass `None` and rely on
/// sniffing.
pub fn classify_payload(text: &str, content_type: Option<&str>) -> PayloadKind {
    // A UTF-8 BOM is not whitespace to `trim_start`; strip it first so
    // BOM-led markup/JS is classified by its real head.
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return PayloadKind::Empty;
    }
    if trimmed.starts_with('\u{0}') {
        return PayloadKind::Garbage;
    }
    if let Some(ct) = content_type {
        let ct = ct.to_ascii_lowercase();
        if ct.contains("text/html") || ct.contains("application/xhtml") {
            return PayloadKind::Markup;
        }
    }
    if looks_like_markup(trimmed) {
        return PayloadKind::Markup;
    }
    // Pure JSON object/array payloads are not JS bundles (JSONP still passes).
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
    {
        return PayloadKind::JsonLike;
    }
    PayloadKind::JavaScript
}

/// True when the text head looks like an HTML page rather than data:
/// starts (after whitespace, already trimmed by caller) with a
/// doctype or `<html`, or an XML prolog followed by `<html`, or
/// contains the Wayback outage phrase in an HTML-looking context.
/// Char-based (first 1024 chars), so multi-byte characters can never
/// split a slice and panic. A JS bundle that merely contains the
/// string "<html" later in the file is not flagged.
fn looks_like_markup(trimmed: &str) -> bool {
    let head: String = trimmed
        .chars()
        .take(1024)
        .collect::<String>()
        .to_ascii_lowercase();
    if head.starts_with("<!doctype") || head.starts_with("<html") {
        return true;
    }
    if head.starts_with("<?xml") && head.contains("<html") {
        return true;
    }
    head.contains("temporarily offline") && (head.starts_with('<') || head.contains("wayback"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_detection_prefix_based() {
        // Genuine Wayback interstitial shapes (ported from archive.rs).
        assert_eq!(
            classify_payload(
                "<!DOCTYPE html><html><head><title>Wayback Machine</title>",
                None
            ),
            PayloadKind::Markup
        );
        assert_eq!(
            classify_payload("  \n\t<HTML lang=\"en\"><body>temporarily offline", None),
            PayloadKind::Markup
        );
        assert_eq!(
            classify_payload(
                "<?xml version=\"1.0\"?><html><body>offline</body></html>",
                None
            ),
            PayloadKind::Markup
        );
        assert_eq!(
            classify_payload(
                "<html><body>Wayback is temporarily offline, retrying...",
                None
            ),
            PayloadKind::Markup
        );

        // Ordinary JS that merely mentions markup later is not flagged.
        assert_eq!(
            classify_payload(
                "const tpl = \"<html><body>hi</body></html>\"; export default tpl;",
                None
            ),
            PayloadKind::JavaScript
        );
        assert_eq!(
            classify_payload("(()=>{const s=\"<!doctype deadbeef>\";})();", None),
            PayloadKind::JavaScript
        );
        // The outage phrase inside a JS error string, without HTML
        // context, is not enough (documented trade-off).
        assert_eq!(
            classify_payload(
                "const msg = \"service temporarily offline, please retry\";",
                None
            ),
            PayloadKind::JavaScript
        );
        assert_eq!(
            classify_payload("(()=>{\"use strict\";})();", None),
            PayloadKind::JavaScript
        );
    }

    #[test]
    fn markup_detection_survives_multibyte_boundary() {
        // Regression: the old check sliced text[..512] by bytes and could
        // panic when a multi-byte char straddled byte 512. U+00FC (2 bytes)
        // placed so byte 512 splits it must not panic and must not flag.
        let text = format!("{}ü{}", "a".repeat(511), "b".repeat(600));
        assert_eq!(classify_payload(&text, None), PayloadKind::JavaScript);
    }

    #[test]
    fn html_content_type_wins_over_body() {
        assert_eq!(
            classify_payload("{\"a\":1}", Some("text/html")),
            PayloadKind::Markup
        );
        assert_eq!(
            classify_payload("const x = 1;", Some("application/xhtml+xml")),
            PayloadKind::Markup
        );
        assert_eq!(
            classify_payload("const x = 1;", Some("text/javascript")),
            PayloadKind::JavaScript
        );
    }

    #[test]
    fn pure_json_is_not_javascript() {
        assert_eq!(
            classify_payload("{\"key\":\"value\"}", None),
            PayloadKind::JsonLike
        );
        assert_eq!(classify_payload("[1,2,3]", None), PayloadKind::JsonLike);
        // JSONP still passes as JavaScript.
        assert_eq!(
            classify_payload("callback({\"a\":1});", None),
            PayloadKind::JavaScript
        );
        // A JS object literal is not valid JSON (unquoted keys) — passes.
        assert_eq!(
            classify_payload("const o = {a: 1};", None),
            PayloadKind::JavaScript
        );
    }

    #[test]
    fn empty_and_garbage() {
        assert_eq!(classify_payload("", None), PayloadKind::Empty);
        assert_eq!(classify_payload("  \n ", None), PayloadKind::Empty);
        assert_eq!(
            classify_payload("\u{0}\u{1}binary", None),
            PayloadKind::Garbage
        );
    }

    #[test]
    fn bom_prefix_is_stripped_before_classification() {
        assert_eq!(
            classify_payload("\u{feff}<html><body>x</body></html>", None),
            PayloadKind::Markup
        );
        assert_eq!(
            classify_payload("\u{feff}  <!DOCTYPE html><html></html>", None),
            PayloadKind::Markup
        );
        assert_eq!(
            classify_payload("\u{feff}const x = 1;", None),
            PayloadKind::JavaScript
        );
        assert_eq!(classify_payload("\u{feff}", None), PayloadKind::Empty);
    }
}

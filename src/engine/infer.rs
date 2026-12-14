//! Related-endpoint inference (Task 20), pure generation only.
//!
//! Operates on the *observed* endpoint inventory (`path_template` +
//! `method` + provenance of already-stored endpoints) and emits
//! candidate endpoints that appear in **no** bundle. No I/O, no scope
//! knowledge: `scan.rs` re-normalizes every candidate through
//! `Normalizer` (scope check + noise drop) before storage.
//!
//! ## Rules (v1, deliberately small)
//! - `sibling-action`: observed `POST …/cancel` => `POST` siblings with
//!   the other verbs in [`ACTION_VERBS`] under the same parent template.
//! - `twin-method`: a `path_template` observed with exactly one method
//!   (on its origin) => the other methods among GET/POST/PUT/DELETE on
//!   that template.
//! - `version-twin`: a `vN` segment (N in 1..=3) => same path with other
//!   version prefixes, but **only** prefixes observed on the same
//!   origin (evidence the version exists there).
//!
//! ## Placeholder substitution in candidate URLs
//! Observed endpoints carry templates such as `/orders/{id}/cancel`.
//! A candidate *display* URL needs concrete segments, so each template
//! segment is rewritten before building the URL:
//! - `{id}` and `{param}` -> `1`
//! - `{uuid}` -> `00000000-0000-0000-0000-000000000001`
//! - `{hex}`  -> `0123456789ab`
//!
//! These are inert stand-ins: the stored `normalized` string keeps the
//! `{...}` placeholder form (origin + candidate `path_template`), and
//! `scan.rs` immediately re-normalizes the display URL, collapsing the
//! stand-ins back to `{id}`/`{uuid}`/`{hex}`/`{param}` in the stored
//! template. Generation knows nothing about scope or hosts beyond the
//! observed endpoint's own origin.
//!
//! Query strings are not carried over (generation is purely
//! path-template based); re-normalization in `scan.rs` applies the
//! usual tracking-param stripping to whatever the display URL has.
//!
//! ## Scoring
//! `priority = heuristic_endpoint(url, method).priority * rule_factor`
//! and `confidence = 0.35 * rule_factor` (heuristic confidence is
//! always 0.35), with factors sibling 0.8 / twin 0.85 / version 0.7.
//! Candidates are sorted by score desc (deterministic tie-breaks on
//! normalized URL, then method) and truncated to the caller's budget.
//! Dedup runs against observed `(method, normalized)` pairs and,
//! because a candidate's normalized form is template-based while an
//! observed normalized URL keeps concrete ids (`…/123/cancel` vs
//! `…/{id}/cancel`), also against observed
//! `(method, origin, path_template)`. All keys are origin-scoped, so
//! the same template on different hosts never suppresses or merges
//! inference evidence across hosts.

use std::collections::{HashMap, HashSet};

use url::Url;

use crate::core::Endpoint;
use crate::engine::decision::heuristic_endpoint;

/// Action verbs whose POST siblings are inferred (plan Task 20).
pub const ACTION_VERBS: &[&str] = &[
    "cancel", "refund", "confirm", "ship", "approve", "reject", "archive", "restore",
];

pub const RULE_SIBLING_ACTION: &str = "sibling-action";
pub const RULE_TWIN_METHOD: &str = "twin-method";
pub const RULE_VERSION_TWIN: &str = "version-twin";

const TWIN_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE"];

fn rule_factor(rule: &str) -> f32 {
    match rule {
        RULE_SIBLING_ACTION => 0.8,
        RULE_TWIN_METHOD => 0.85,
        RULE_VERSION_TWIN => 0.7,
        _ => 1.0,
    }
}

/// One inferred candidate (pre-normalization display URL + evidence).
#[derive(Debug, Clone, PartialEq)]
pub struct InferredCandidate {
    pub method: String,
    /// Display URL with placeholder stand-ins substituted (see module
    /// docs); `scan.rs` re-normalizes + scope-checks before storage.
    pub url: String,
    /// Template-form normalized URL: observed origin + `path_template`.
    pub normalized: String,
    pub path_template: String,
    /// Placeholder names appearing in `path_template` (`id`, `uuid`, …).
    pub params: Vec<String>,
    pub rule: &'static str,
    pub from_method: String,
    pub from_normalized: String,
    pub from_source_asset: Option<String>,
    pub priority: f32,
    pub confidence: f32,
}

/// Generate inferred candidates from the observed inventory, scored
/// desc, truncated to `max` (0 => empty).
pub fn generate(observed: &[Endpoint], max: usize) -> Vec<InferredCandidate> {
    if max == 0 || observed.is_empty() {
        return Vec::new();
    }

    // Dedup keys for already-observed endpoints. `(method, normalized)`
    // is the spec key; `(method, origin, path_template)` is required in
    // practice because a candidate's normalized form is template-based
    // (`…/{id}/refund`) while an observed normalized URL keeps the
    // concrete id (`…/123/refund`) — exact-string dedup alone would
    // miss every templated repeat. Origin-scoping matters: the same
    // template on two hosts must not suppress each other's candidates
    // or merge their method sets / version evidence.
    let mut observed_pairs: HashSet<(String, String)> = HashSet::new();
    let mut observed_templates: HashSet<(String, String, String)> = HashSet::new();
    let mut methods_by_template: HashMap<(String, String), HashSet<String>> = HashMap::new();
    let mut versions_seen: HashSet<(String, u32)> = HashSet::new();
    for ep in observed {
        let method = ep.method.to_ascii_uppercase();
        let origin = origin_of(&ep.normalized).or_else(|| origin_of(&ep.url));
        observed_pairs.insert((method.clone(), ep.normalized.clone()));
        if let Some(origin) = &origin {
            observed_templates.insert((method.clone(), origin.clone(), ep.path_template.clone()));
            methods_by_template
                .entry((origin.clone(), ep.path_template.clone()))
                .or_default()
                .insert(method.clone());
        }
        for segment in template_segments(&ep.path_template) {
            if let (Some(n), Some(origin)) = (version_number(&segment), &origin) {
                versions_seen.insert((origin.clone(), n));
            }
        }
    }

    // Keyed by (method, normalized); on collision (same candidate from
    // two rules/sources) keep the higher-scored one.
    let mut by_key: HashMap<(String, String), InferredCandidate> = HashMap::new();
    let mut emit = |candidate: InferredCandidate| {
        // Origin is derived from the candidate's own normalized URL so
        // the template dedup is origin-scoped exactly like the index.
        let candidate_origin = origin_of(&candidate.normalized).unwrap_or_default();
        if observed_pairs.contains(&(candidate.method.clone(), candidate.normalized.clone()))
            || observed_templates.contains(&(
                candidate.method.clone(),
                candidate_origin,
                candidate.path_template.clone(),
            ))
        {
            return;
        }
        let key = (candidate.method.clone(), candidate.normalized.clone());
        match by_key.get(&key) {
            Some(existing) if existing.priority >= candidate.priority => {}
            _ => {
                by_key.insert(key, candidate);
            }
        }
    };

    for ep in observed {
        let method = ep.method.to_ascii_uppercase();
        let segments = template_segments(&ep.path_template);
        if segments.is_empty() {
            continue;
        }
        let Some(origin) = origin_of(&ep.normalized).or_else(|| origin_of(&ep.url)) else {
            continue;
        };

        // sibling-action: POST …/<verb> => POST siblings, other verbs.
        if method == "POST"
            && let Some(last) = segments.last()
            && ACTION_VERBS.contains(&last.as_str())
        {
            for verb in ACTION_VERBS {
                if verb == last {
                    continue;
                }
                let mut segs = segments.clone();
                *segs.last_mut().expect("non-empty segments") = (*verb).to_string();
                emit(build_candidate(
                    &method,
                    &origin,
                    &segs,
                    RULE_SIBLING_ACTION,
                    ep,
                ));
            }
        }

        // twin-method: template with exactly one observed method (on
        // THIS origin) => the other GET/POST/PUT/DELETE methods.
        if methods_by_template
            .get(&(origin.clone(), ep.path_template.clone()))
            .is_some_and(|methods| methods.len() == 1)
        {
            for twin in TWIN_METHODS {
                if *twin == method {
                    continue;
                }
                emit(build_candidate(
                    twin,
                    &origin,
                    &segments,
                    RULE_TWIN_METHOD,
                    ep,
                ));
            }
        }

        // version-twin: swap a vN segment (N in 1..=3) to another
        // version prefix observed on THIS origin.
        for (idx, segment) in segments.iter().enumerate() {
            let Some(current) = version_number(segment) else {
                continue;
            };
            for (seen_origin, other) in &versions_seen {
                if *other == current || *seen_origin != origin {
                    continue;
                }
                let mut segs = segments.clone();
                segs[idx] = format!("v{other}");
                emit(build_candidate(
                    &method,
                    &origin,
                    &segs,
                    RULE_VERSION_TWIN,
                    ep,
                ));
            }
        }
    }

    let mut out: Vec<InferredCandidate> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        b.priority
            .total_cmp(&a.priority)
            .then_with(|| a.normalized.cmp(&b.normalized))
            .then_with(|| a.method.cmp(&b.method))
    });
    out.truncate(max);
    out
}

fn build_candidate(
    method: &str,
    origin: &str,
    segs: &[String],
    rule: &'static str,
    from: &Endpoint,
) -> InferredCandidate {
    let path_template = format!("/{}", segs.join("/"));
    let normalized = format!("{origin}{path_template}");
    let display_path = segs
        .iter()
        .map(|s| substitute_segment(s))
        .collect::<Vec<_>>()
        .join("/");
    let url = format!("{origin}/{display_path}");
    let params: Vec<String> = segs
        .iter()
        .filter_map(|s| placeholder_name(s).map(str::to_string))
        .collect();
    let factor = rule_factor(rule);
    let heuristic = heuristic_endpoint(&url, method);
    InferredCandidate {
        method: method.to_string(),
        url,
        normalized,
        path_template,
        params,
        rule,
        from_method: from.method.to_ascii_uppercase(),
        from_normalized: from.normalized.clone(),
        from_source_asset: from.source_asset.clone(),
        priority: heuristic.priority * factor,
        confidence: heuristic.confidence * factor,
    }
}

// --- helpers ------------------------------------------------------------

fn origin_of(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    Some(match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    })
}

fn template_segments(path_template: &str) -> Vec<String> {
    path_template
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn version_number(segment: &str) -> Option<u32> {
    let rest = segment.strip_prefix('v')?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: u32 = rest.parse().ok()?;
    (1..=3).contains(&n).then_some(n)
}

fn placeholder_name(segment: &str) -> Option<&'static str> {
    match segment {
        "{id}" => Some("id"),
        "{param}" => Some("param"),
        "{uuid}" => Some("uuid"),
        "{hex}" => Some("hex"),
        _ => None,
    }
}

/// Concrete stand-in for a template segment (see module docs).
fn substitute_segment(segment: &str) -> String {
    segment
        .replace("{uuid}", "00000000-0000-0000-0000-000000000001")
        .replace("{hex}", "0123456789ab")
        .replace("{id}", "1")
        .replace("{param}", "1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn obs(method: &str, url: &str, template: &str) -> Endpoint {
        Endpoint {
            id: Uuid::nil(),
            scan_id: Uuid::nil(),
            method: method.into(),
            url: url.into(),
            normalized: url.into(),
            path_template: template.into(),
            params: Vec::new(),
            source_asset: Some("https://example.test/app.js".into()),
            origin: "live".into(),
            archive_timestamp: None,
            inferred_from: None,
            source_line: None,
            context: None,
            role: "api".into(),
            sensitivity: 0.55,
            auth_required: Some(false),
            verify_safe: Some(method == "GET"),
            priority: 0.65,
            confidence: 0.35,
            provider: "heuristic".into(),
            discovered_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn sibling_action_from_post_cancel_generates_refund_and_excludes_observed_cancel() {
        let observed = vec![obs(
            "POST",
            "https://example.test/api/v2/orders/123/cancel",
            "/api/v2/orders/{id}/cancel",
        )];
        let out = generate(&observed, 20);
        let refund = out
            .iter()
            .find(|c| c.url.ends_with("/refund"))
            .expect("sibling refund candidate");
        assert_eq!(refund.rule, "sibling-action");
        assert_eq!(refund.method, "POST");
        assert_eq!(refund.url, "https://example.test/api/v2/orders/1/refund");
        assert_eq!(
            refund.normalized,
            "https://example.test/api/v2/orders/{id}/refund"
        );
        assert_eq!(refund.path_template, "/api/v2/orders/{id}/refund");
        assert_eq!(refund.from_method, "POST");
        assert_eq!(
            refund.from_source_asset.as_deref(),
            Some("https://example.test/app.js")
        );
        // Heuristic api priority 0.65 * 0.8; confidence 0.35 * 0.8.
        assert!((refund.priority - 0.52).abs() < 1e-6, "{}", refund.priority);
        assert!(
            (refund.confidence - 0.28).abs() < 1e-6,
            "{}",
            refund.confidence
        );
        assert!(
            out.iter()
                .all(|c| !(c.method == "POST" && c.url.ends_with("/cancel"))),
            "observed POST cancel must be deduped: {out:?}"
        );
        assert!(
            out.iter()
                .any(|c| c.rule == "sibling-action" && c.url.ends_with("/ship"))
        );
    }

    #[test]
    fn version_twin_only_when_other_version_prefix_observed() {
        let v2 = obs(
            "POST",
            "https://example.test/api/v2/orders/123/cancel",
            "/api/v2/orders/{id}/cancel",
        );
        let only_v2 = generate(std::slice::from_ref(&v2), 50);
        assert!(
            only_v2.iter().all(|c| c.rule != "version-twin"),
            "no v1/v3 anywhere => no version twins: {only_v2:?}"
        );

        let v1_users = obs("GET", "https://example.test/api/v1/users", "/api/v1/users");
        let out = generate(&[v2, v1_users], 50);
        let twins: Vec<&InferredCandidate> =
            out.iter().filter(|c| c.rule == "version-twin").collect();
        assert!(
            twins.iter().any(|c| c.method == "POST"
                && c.normalized == "https://example.test/api/v1/orders/{id}/cancel"),
            "v1 observed elsewhere => v1 twin of the v2 cancel: {twins:?}"
        );
        assert!(
            twins.iter().all(|c| !c.normalized.contains("/v3/")),
            "v3 never observed => no v3 twin: {twins:?}"
        );
    }

    #[test]
    fn budget_truncation_keeps_highest_scored_first() {
        let observed = vec![obs(
            "POST",
            "https://example.test/api/v2/orders/123/cancel",
            "/api/v2/orders/{id}/cancel",
        )];
        let full = generate(&observed, 100);
        assert!(full.len() > 2, "fixture inventory generates >2: {full:?}");
        assert!(
            full.windows(2).all(|w| w[0].priority >= w[1].priority),
            "sorted by score desc: {full:?}"
        );
        // Twin factor (0.85) beats sibling factor (0.8) at equal
        // heuristic priority, so the head of the list is a twin.
        assert_eq!(full[0].rule, "twin-method");

        let key = |c: &InferredCandidate| (c.method.clone(), c.normalized.clone());
        let top2 = generate(&observed, 2);
        assert_eq!(top2.len(), 2);
        assert_eq!(
            top2.iter().map(key).collect::<Vec<_>>(),
            full.iter().take(2).map(key).collect::<Vec<_>>(),
            "budget keeps the highest-scored prefix"
        );
        assert!(generate(&observed, 0).is_empty(), "budget 0 => off");
    }

    #[test]
    fn dedup_skips_already_observed_method_and_template_pairs() {
        let observed = vec![
            obs(
                "POST",
                "https://example.test/api/v2/orders/123/cancel",
                "/api/v2/orders/{id}/cancel",
            ),
            obs(
                "POST",
                "https://example.test/api/v2/orders/123/refund",
                "/api/v2/orders/{id}/refund",
            ),
            obs(
                "GET",
                "https://example.test/api/v2/orders/123/cancel",
                "/api/v2/orders/{id}/cancel",
            ),
        ];
        let out = generate(&observed, 50);
        assert!(
            out.iter()
                .all(|c| !(c.method == "POST" && c.url.ends_with("/refund"))),
            "observed POST refund must not be regenerated as a sibling: {out:?}"
        );
        assert!(
            out.iter().all(|c| c.rule != "twin-method"
                || c.path_template != "/api/v2/orders/{id}/cancel"),
            "cancel template observed with two methods => no twins: {out:?}"
        );
        assert!(
            out.iter()
                .any(|c| c.rule == "sibling-action" && c.url.ends_with("/ship")),
            "unobserved siblings are still generated: {out:?}"
        );
    }

    #[test]
    fn placeholder_substitution_builds_concrete_candidate_urls() {
        let observed = vec![
            obs(
                "POST",
                "https://example.test/api/v2/things/9f8e7d6c5b4a3210/cancel",
                "/api/v2/things/{hex}/cancel",
            ),
            obs(
                "GET",
                "https://example.test/api/v2/files/123e4567-e89b-12d3-a456-426614174000",
                "/api/v2/files/{uuid}",
            ),
        ];
        let out = generate(&observed, 50);
        let sibling = out
            .iter()
            .find(|c| c.rule == "sibling-action" && c.url.ends_with("/refund"))
            .expect("hex sibling candidate");
        assert!(sibling.url.contains("/0123456789ab/"), "{}", sibling.url);
        assert!(
            sibling.normalized.contains("/{hex}/"),
            "{}",
            sibling.normalized
        );

        let twin = out
            .iter()
            .find(|c| {
                c.rule == "twin-method" && c.method == "POST" && c.path_template.contains("{uuid}")
            })
            .expect("uuid twin candidate");
        assert!(
            twin.url.contains("00000000-0000-0000-0000-000000000001"),
            "{}",
            twin.url
        );
    }

    #[test]
    fn same_template_on_two_hosts_infers_per_origin() {
        // B6: the same path template observed with GET on a.test and
        // POST on b.test. Origin-blind keys merged the method sets
        // (2 methods => no twins) and would suppress b.test's GET
        // twin via a.test's observed GET. Origin-scoped keys keep
        // each host's evidence separate.
        let observed = vec![
            obs("GET", "https://a.test/api/items", "/api/items"),
            obs("POST", "https://b.test/api/items", "/api/items"),
        ];
        let out = generate(&observed, 50);
        assert!(
            out.iter().any(|c| c.method == "GET"
                && c.rule == "twin-method"
                && c.normalized == "https://b.test/api/items"),
            "b.test must still get a GET twin-method candidate: {out:?}"
        );
        assert!(
            out.iter().any(|c| c.method == "POST"
                && c.rule == "twin-method"
                && c.normalized == "https://a.test/api/items"),
            "a.test must still get a POST twin-method candidate: {out:?}"
        );
        assert!(
            out.iter()
                .all(|c| !(c.method == "GET" && c.normalized == "https://a.test/api/items")),
            "observed GET on a.test must not be regenerated: {out:?}"
        );
    }
}

//! Provider-agnostic scoring + selection for historical JS candidates.
//! Replaces the three duplicated newest-per-URL `select_*` implementations.

/// One historical capture, normalized across providers before ranking.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub source: &'static str, // ORIGIN_* constant
    pub timestamp: String,    // YYYYMMDDHHMMSS (validated)
    pub original_url: String, // canonicalized (no userinfo/fragment)
    pub group_key: String,    // original_url minus cache-buster params
    pub digest: Option<String>,
    pub mime_is_js: bool, // capture mimetype said javascript/ecmascript
    pub has_js_extension: bool,
    /// Distinct capture timestamps seen for this URL group (>=1).
    pub capture_count: usize,
    /// URLs sharing this digest (vendor duplication signal); 1 = unique.
    pub digest_group_size: usize,
}

/// Default distinct digests retained per URL group when the caller does
/// not pick a version depth.
pub const DEFAULT_VERSIONS_PER_URL: usize = 2;
/// Cache-buster query params ignored when computing `group_key`.
pub const CACHE_BUSTER_PARAMS: &[&str] = &[
    "v",
    "ver",
    "version",
    "hash",
    "h",
    "cb",
    "t",
    "_",
    "timestamp",
];

/// Path substrings that mark tracker/vendor/test payloads (lowercase match).
pub const JUNK_PATH_TOKENS: &[&str] = &[
    "__utm",
    "analytics",
    "tracking",
    "beacon",
    "pixel",
    "telemetry",
    "googletagmanager",
    "gtag",
    "doubleclick",
    "/test/",
    "/demo",
    "/example",
    "vendor/",
    "jquery",
    "modernizr",
];

/// URL group key: canonical URL with cache-buster params removed.
/// Other params are kept (they may select genuinely different resources).
pub fn group_key(canonical_url: &str) -> String {
    let Ok(mut u) = url::Url::parse(canonical_url) else {
        return canonical_url.to_string();
    };
    let kept: Vec<(String, String)> = u
        .query_pairs()
        .filter(|(k, _)| !CACHE_BUSTER_PARAMS.contains(&k.as_ref()))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut pairs = u.query_pairs_mut();
        pairs.clear();
        for (k, v) in &kept {
            pairs.append_pair(k, v);
        }
    }
    u.to_string()
}

/// Recency component in (0, 1]: newest ≈ 1.0, decays with capture age.
/// Age is computed from the 4-digit year prefix only (timestamps are
/// validated 14-digit strings everywhere upstream).
pub fn recency_score(timestamp: &str, now_year: u32) -> f32 {
    let year: u32 = timestamp
        .get(..4)
        .and_then(|y| y.parse().ok())
        .unwrap_or(now_year);
    let age = now_year.saturating_sub(year) as f32;
    1.0 / (1.0 + 0.35 * age)
}

/// Certainty that the capture really is JS, from index metadata.
pub fn certainty_score(mime_is_js: bool, has_js_extension: bool) -> f32 {
    match (mime_is_js, has_js_extension) {
        (true, true) => 1.0,
        (true, false) => 0.7,
        (false, true) => 0.5,
        (false, false) => 0.0,
    }
}

/// Path-quality adjustment: junk tokens penalize, recognizable app
/// bundles reward. Applied once (any junk token ⇒ flat penalty).
pub fn path_score(original_url: &str) -> f32 {
    let lower = original_url.to_ascii_lowercase();
    let full = lower.split('?').next().unwrap_or(&lower);
    // Junk tokens and bundle names describe the path, not the host:
    // match only path segments (everything after the authority).
    let path = match full.find("://") {
        Some(i) => match full[i + 3..].find('/') {
            Some(j) => &full[i + 3 + j..],
            None => "/",
        },
        None => full,
    };
    if JUNK_PATH_TOKENS.iter().any(|t| path.contains(t)) {
        return -0.6;
    }
    let mut s = 0.0f32;
    // Hashed bundle names look like `main.a1b2c3d4.js` / `chunk-9f8e7d6c.js`.
    let base = path.rsplit('/').next().unwrap_or(path);
    let hex_run = base
        .split(|c: char| !c.is_ascii_hexdigit())
        .filter(|r| r.len() >= 8)
        .count();
    if hex_run > 0 && (base.ends_with(".js") || base.contains("bundle") || base.contains("chunk")) {
        s += 0.15;
    }
    if [
        "app.js",
        "main.js",
        "index.js",
        "bundle.js",
        "main.bundle.js",
    ]
    .iter()
    .any(|n| base == *n || base.starts_with(&format!("{n}.")))
    {
        s += 0.1;
    }
    s
}

pub fn frequency_score(captures: usize) -> f32 {
    match captures {
        0 | 1 => 0.0,
        2 => 0.1,
        _ => 0.2,
    }
}

pub fn digest_score(group_size: usize) -> f32 {
    if group_size <= 2 {
        0.0
    } else {
        -0.15 * ((group_size - 2).min(3) as f32)
    }
}

/// Total ranking score. Higher hunts first. Deterministic; no I/O.
pub fn score(c: &Candidate, now_year: u32) -> f32 {
    let mut s = recency_score(&c.timestamp, now_year) // 0..1
        + 0.5 * certainty_score(c.mime_is_js, c.has_js_extension) // 0..0.5
        + path_score(&c.original_url) // -0.6..0.25
        + frequency_score(c.capture_count) // 0..0.2
        + digest_score(c.digest_group_size); // -0.45..0
    if s.is_nan() {
        s = 0.0;
    }
    s
}

/// Source priority for cross-source (group, digest) dedupe: earlier wins.
/// Matches `enabled_sources` dispatch order.
pub const SOURCE_PRIORITY: &[&str] = &["archive", "arquivo", "commoncrawl"];

fn source_rank(source: &str) -> usize {
    SOURCE_PRIORITY
        .iter()
        .position(|s| *s == source)
        .unwrap_or(usize::MAX)
}

/// Select the candidates to hunt: per group keep the newest capture of
/// each distinct digest (at most `versions_per_url` digests, newest
/// first); drop cross-source (group, digest) duplicates keeping the
/// highest-priority source; sort by score desc (timestamp desc, URL asc,
/// source-priority tiebreaks); truncate to `cap` (at least 1 when
/// non-empty input).
pub fn rank_candidates(
    mut cands: Vec<Candidate>,
    now_year: u32,
    cap: usize,
    versions_per_url: usize,
) -> Vec<Candidate> {
    // A version depth of 0 would keep nothing; treat it as 1 (the
    // newest capture per group is always hunt-worthy).
    let versions_per_url = versions_per_url.max(1);
    // capture_count / digest_group_size are filled by callers that can
    // see all rows; default them here from the candidate set itself.
    fill_group_stats(&mut cands);

    // 1) Newest capture per (group, digest); digest-less rows are kept
    //    per-group up to `versions_per_url` (they cannot be proven identical).
    let mut best: std::collections::HashMap<(String, Option<String>), Candidate> =
        Default::default();
    let mut no_digest: Vec<Candidate> = Vec::new();
    for c in cands {
        match &c.digest {
            Some(_) => {
                let key = (c.group_key.clone(), c.digest.clone());
                match best.get(&key) {
                    Some(cur)
                        if cur.timestamp >= c.timestamp
                            && source_rank(cur.source) <= source_rank(c.source) => {}
                    _ => {
                        best.insert(key, c);
                    }
                }
            }
            None => no_digest.push(c),
        }
    }
    let mut pool: Vec<Candidate> = best.into_values().collect();
    pool.extend(no_digest);

    // 2) Per group: newest-first, keep at most `versions_per_url`
    //    candidates. Kept-count (not distinct-digest count): step 1
    //    already left at most one row per distinct digest, and `None`
    //    rows cannot be proven identical, so every kept row occupies
    //    one version slot.
    let mut by_group: std::collections::HashMap<String, Vec<Candidate>> = Default::default();
    for c in pool {
        by_group.entry(c.group_key.clone()).or_default().push(c);
    }
    let mut pool: Vec<Candidate> = Vec::new();
    for (_, mut g) in by_group {
        // Digest + group_key tie-breaks give a total order, so the
        // kept set never depends on HashMap iteration / input order.
        g.sort_by(|a, b| {
            b.timestamp
                .cmp(&a.timestamp)
                .then_with(|| a.original_url.cmp(&b.original_url))
                .then_with(|| a.digest.cmp(&b.digest))
                .then_with(|| a.group_key.cmp(&b.group_key))
        });
        pool.extend(g.into_iter().take(versions_per_url));
    }

    // 3) Global score order + cap.
    pool.sort_by(|a, b| {
        score(b, now_year)
            .partial_cmp(&score(a, now_year))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.timestamp.cmp(&a.timestamp))
            .then_with(|| a.original_url.cmp(&b.original_url))
            .then_with(|| source_rank(a.source).cmp(&source_rank(b.source)))
            // Total-order tie-breaks: equal on every field above must
            // still order identically regardless of HashMap iteration.
            .then_with(|| a.digest.cmp(&b.digest))
            .then_with(|| a.group_key.cmp(&b.group_key))
    });
    pool.truncate(cap.max(1));
    pool
}

/// Fill capture_count (timestamps per group) and digest_group_size
/// (groups per digest) from the candidate set when callers left them 1.
fn fill_group_stats(cands: &mut [Candidate]) {
    use std::collections::{HashMap, HashSet};
    let mut per_group: HashMap<String, HashSet<String>> = Default::default();
    let mut per_digest: HashMap<String, HashSet<String>> = Default::default();
    for c in cands.iter() {
        per_group
            .entry(c.group_key.clone())
            .or_default()
            .insert(c.timestamp.clone());
        if let Some(d) = &c.digest {
            per_digest
                .entry(d.clone())
                .or_default()
                .insert(c.group_key.clone());
        }
    }
    for c in cands.iter_mut() {
        if c.capture_count <= 1 {
            c.capture_count = per_group
                .get(c.group_key.as_str())
                .map(|s| s.len())
                .unwrap_or(1);
        }
        if c.digest_group_size <= 1
            && let Some(d) = &c.digest
        {
            c.digest_group_size = per_digest.get(d).map(|s| s.len()).unwrap_or(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(url: &str, ts: &str, mime: bool, ext: bool) -> Candidate {
        Candidate {
            source: "archive",
            timestamp: ts.into(),
            original_url: url.into(),
            group_key: group_key(url),
            digest: None,
            mime_is_js: mime,
            has_js_extension: ext,
            capture_count: 1,
            digest_group_size: 1,
        }
    }

    #[test]
    fn group_key_strips_only_cache_busters() {
        assert_eq!(
            group_key("https://example.com/app.js?v=3"),
            "https://example.com/app.js?"
        );
        // url crate renders an empty query as trailing '?'; normalize expectation:
        assert_eq!(
            group_key("https://example.com/app.js?v=3&id=7"),
            "https://example.com/app.js?id=7"
        );
        assert_eq!(
            group_key("https://example.com/app.js?id=7"),
            "https://example.com/app.js?id=7"
        );
    }

    #[test]
    fn old_substantive_bundle_beats_new_tracker() {
        let tracker = cand("https://example.com/__utm.js", "20260101120000", true, true);
        let bundle = cand(
            "https://example.com/js/main.a1b2c3d4.js",
            "20210101120000",
            true,
            true,
        );
        assert!(
            score(&bundle, 2026) > score(&tracker, 2026),
            "bundle {} vs tracker {}",
            score(&bundle, 2026),
            score(&tracker, 2026)
        );
    }

    fn digest_cand(url: &str, ts: &str, digest: &str) -> Candidate {
        let mut c = cand(url, ts, true, true);
        c.digest = Some(digest.into());
        c
    }

    #[test]
    fn versions_per_url_one_keeps_only_newest_digest() {
        // versions=1 reproduces legacy newest-only selection.
        let cands = vec![
            digest_cand("https://example.com/app.js", "20190101120000", "D2019"),
            digest_cand("https://example.com/app.js", "20210101120000", "D2021"),
            digest_cand("https://example.com/app.js", "20240101120000", "D2024"),
        ];
        let out = rank_candidates(cands, 2026, 25, 1);
        let digests: Vec<&str> = out.iter().filter_map(|c| c.digest.as_deref()).collect();
        assert_eq!(digests, vec!["D2024"], "{digests:?}");
    }

    #[test]
    fn versions_per_url_three_keeps_three_digests() {
        let cands = vec![
            digest_cand("https://example.com/app.js", "20190101120000", "D2019"),
            digest_cand("https://example.com/app.js", "20210101120000", "D2021"),
            digest_cand("https://example.com/app.js", "20240101120000", "D2024"),
        ];
        let out = rank_candidates(cands, 2026, 25, 3);
        let digests: Vec<&str> = out.iter().filter_map(|c| c.digest.as_deref()).collect();
        assert_eq!(digests, vec!["D2024", "D2021", "D2019"], "{digests:?}");
    }

    #[test]
    fn certainty_ordering() {
        let both = cand("https://example.com/a.js", "20240101120000", true, true);
        let mime_only = cand("https://example.com/bundle", "20240101120000", true, false);
        let ext_only = cand("https://example.com/c.js", "20240101120000", false, true);
        assert!(score(&both, 2026) > score(&mime_only, 2026));
        assert!(score(&mime_only, 2026) > score(&ext_only, 2026));
    }

    #[test]
    fn none_digest_rows_count_toward_version_cap() {
        // Step-2 kept-counter: None-digest rows occupy version slots
        // like any digest. [D2024, None2023, None2022, D2021] at v=2
        // keeps exactly the newest two.
        let cands = vec![
            digest_cand("https://example.com/app.js", "20240101120000", "D2024"),
            cand("https://example.com/app.js", "20230101120000", true, true),
            cand("https://example.com/app.js", "20220101120000", true, true),
            digest_cand("https://example.com/app.js", "20210101120000", "D2021"),
        ];
        let out = rank_candidates(cands, 2026, 25, 2);
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].digest.as_deref(), Some("D2024"));
        assert_eq!(out[1].digest, None);
        assert_eq!(out[1].timestamp, "20230101120000");
    }

    #[test]
    fn pure_none_group_keeps_one_at_versions_one() {
        let mk = || {
            vec![
                cand("https://example.com/app.js", "20220101120000", true, true),
                cand("https://example.com/app.js", "20240101120000", true, true),
                cand("https://example.com/app.js", "20230101120000", true, true),
            ]
        };
        let out = rank_candidates(mk(), 2026, 25, 1);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].timestamp, "20240101120000");
        // versions_per_url = 0 clamps to 1.
        let out = rank_candidates(mk(), 2026, 25, 0);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].timestamp, "20240101120000");
    }

    #[test]
    fn same_key_tie_break_is_deterministic_across_input_order() {
        // Two candidates identical except digest (same ts/url/source),
        // versions=1: the winner must not depend on input order.
        let mk = |digest: &str| digest_cand("https://example.com/app.js", "20240101120000", digest);
        let fwd = rank_candidates(vec![mk("AAA"), mk("ZZZ")], 2026, 25, 1);
        let rev = rank_candidates(vec![mk("ZZZ"), mk("AAA")], 2026, 25, 1);
        let digests = |v: &[Candidate]| -> Vec<Option<String>> {
            v.iter().map(|c| c.digest.clone()).collect()
        };
        assert_eq!(
            digests(&fwd),
            digests(&rev),
            "winner must not depend on input order"
        );
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].digest.as_deref(), Some("AAA"));
    }
}

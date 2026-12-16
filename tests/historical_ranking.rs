//! Characterization tests for historical-JS selection/ranking.
//! Fixture: tests/fixtures/historical/busy_host_rows.json (Wayback CDX shape).
use std::path::Path;

fn fixture_rows() -> Vec<serde_json::Value> {
    let p =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/historical/busy_host_rows.json");
    let text = std::fs::read_to_string(&p).expect("busy_host_rows.json fixture");
    serde_json::from_str(&text).expect("fixture must be a JSON array")
}

#[test]
fn fixture_is_well_formed() {
    let rows = fixture_rows();
    assert!(rows.len() >= 30, "fixture shrank: {}", rows.len());
    for r in &rows {
        assert!(r.get("timestamp").is_some_and(|v| {
            v.as_str()
                .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit()))
        }));
    }
}

#[test]
fn ranking_keeps_two_distinct_digests_per_url_and_dedupes_query_variants() {
    // Build candidates directly (provider mapping is covered in Task 4).
    use pscon::engine::sources::rank::{Candidate, rank_candidates};
    let mk = |url: &str, ts: &str, d: &str| Candidate {
        source: "archive",
        timestamp: ts.into(),
        original_url: url.into(),
        group_key: pscon::engine::sources::rank::group_key(url),
        digest: Some(d.into()),
        mime_is_js: true,
        has_js_extension: true,
        capture_count: 3,
        digest_group_size: 1,
    };
    let cands = vec![
        mk("https://example.com/app.js", "20240101120000", "D2024"),
        mk("https://example.com/app.js?v=2", "20240101120000", "D2024"), // dup content+group
        mk("https://example.com/app.js", "20210101120000", "D2021"), // older distinct digest: kept
        mk("https://example.com/app.js", "20190101120000", "D2019"), // third digest: dropped by versions_per_url=2
    ];
    let out = rank_candidates(cands, 2026, 25, 2);
    let digests: Vec<&str> = out.iter().filter_map(|c| c.digest.as_deref()).collect();
    assert_eq!(digests, vec!["D2024", "D2021"], "{digests:?}");
}

#[test]
fn ranking_cross_source_dedupe_keeps_first_dispatch_source() {
    use pscon::engine::sources::rank::{Candidate, rank_candidates};
    let mk = |source: &'static str| Candidate {
        source,
        timestamp: "20240101120000".into(),
        original_url: "https://example.com/app.js".into(),
        group_key: "https://example.com/app.js".into(),
        digest: Some("SAME".into()),
        mime_is_js: true,
        has_js_extension: true,
        capture_count: 1,
        digest_group_size: 1,
    };
    let out = rank_candidates(vec![mk("arquivo"), mk("archive")], 2026, 25, 2);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].source, "archive",
        "dispatch order archive > arquivo wins"
    );
}

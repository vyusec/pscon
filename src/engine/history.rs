//! Cross-version history for one scan's assets: per URL group, the
//! ordered list of captured versions and what changed between them.
//!
//! Output is `schemas/history.v1.json`-shaped JSON (see the reports
//! wiring in `engine::report`, which writes `versions.json` beside
//! `report.json`). The artifact is designed to be fed wholesale to an
//! AI model for pattern-mining: stable group keys, explicit deltas,
//! masked secret values only — raw secret values never enter this
//! module (it reads `SecretFinding.masked_value` exclusively).
//!
//! # Attribution rule
//!
//! Assets group by `rank::group_key(asset.url)` (cache-buster params
//! stripped). Version label = `archive_timestamp` or `"live"` when
//! absent; versions sort by (timestamp, origin) with live LAST
//! (origin `live` or missing timestamp sorts after all captures).
//!
//! An observed endpoint/secret is attributed to a version when its
//! provenance matches that version exactly: same `origin` and same
//! version label (live = origin `live` + no timestamp), and the
//! source asset (`Endpoint.source_asset` / `SecretFinding.asset_url`)
//! groups to the timeline's group key. Rows that match no version go
//! to the scan-level `unattributed` bucket instead of being dropped.
//! Inferred endpoints (`provider` starts with `inferred:` or
//! `inferred_from` present) are excluded entirely: change events are
//! observed-only, so guesses never masquerade as evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::core::model::{Asset, Endpoint, ORIGIN_LIVE, SecretFinding};
use crate::engine::sources::rank;

/// Schema version emitted in every `HistoryDocument`.
pub const SCHEMA_VERSION: &str = "1.0";

/// One captured version of an asset (live counts as the final version).
#[derive(Debug, Clone, Serialize)]
pub struct VersionRecord {
    /// Capture timestamp, or `"live"`.
    pub timestamp: String,
    /// `live` | `archive` | `arquivo` | `commoncrawl`.
    pub origin: String,
    pub sha256: Option<String>,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct UrlTimeline {
    /// Cache-buster-stripped URL (`rank::group_key`).
    pub group_key: String,
    /// Oldest -> newest; live last.
    pub versions: Vec<VersionRecord>,
    pub endpoint_changes: Vec<EndpointChange>,
    pub secret_changes: Vec<SecretChange>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointChange {
    /// `added` | `removed` | `method_changed` | `role_changed`.
    pub kind: String,
    /// For `method_changed`: the `after` methods joined with `,`.
    pub method: String,
    /// Sorted methods before the transition (non-empty only for
    /// `method_changed`).
    pub methods_before: Vec<String>,
    /// Sorted methods after the transition (non-empty only for
    /// `method_changed`).
    pub methods_after: Vec<String>,
    pub normalized: String,
    pub path_template: String,
    /// Version labels; `None` = absent on that side.
    pub from_version: Option<String>,
    pub to_version: Option<String>,
    pub role_before: Option<String>,
    pub role_after: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretChange {
    /// `appeared` | `disappeared` | `persisted`.
    pub kind: String,
    pub rule_id: String,
    /// Masked value only, never raw.
    pub masked_value: String,
    pub exposure_class: String,
    /// First version label the secret was seen in.
    pub first_seen: String,
    /// Last version label the secret was seen in.
    pub last_seen: String,
}

/// Minimal observed-endpoint summary for rows that could not be
/// attributed to any asset version.
#[derive(Debug, Clone, Serialize)]
pub struct UnattributedEndpoint {
    pub method: String,
    pub normalized: String,
    pub path_template: String,
    pub origin: String,
    pub archive_timestamp: Option<String>,
    pub source_asset: Option<String>,
}

/// Scan-level bucket for observed rows whose provenance matches no
/// asset version. Secrets are grouped by `(rule_id, masked_value)`
/// with first/last set from their own timestamp labels.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Unattributed {
    pub endpoints: Vec<UnattributedEndpoint>,
    pub secrets: Vec<SecretChange>,
}

/// Pure-computation result of [`build`]: timelines plus the
/// unattributed bucket, without scan identity. Callers wrap it via
/// [`BuiltHistory::into_document`] (or read the fields directly).
#[derive(Debug, Clone, Default, Serialize)]
pub struct BuiltHistory {
    pub timelines: Vec<UrlTimeline>,
    pub unattributed: Unattributed,
}

impl BuiltHistory {
    /// Attach scan identity for serialization as `versions.json`.
    pub fn into_document(self, scan_id: Uuid, generated_at: DateTime<Utc>) -> HistoryDocument {
        HistoryDocument {
            schema_version: SCHEMA_VERSION.into(),
            scan_id,
            generated_at,
            timelines: self.timelines,
            unattributed: self.unattributed,
        }
    }
}

/// The `versions.json` artifact contract (`schemas/history.v1.json`).
#[derive(Debug, Clone, Serialize)]
pub struct HistoryDocument {
    pub schema_version: String,
    pub scan_id: Uuid,
    pub generated_at: DateTime<Utc>,
    pub timelines: Vec<UrlTimeline>,
    pub unattributed: Unattributed,
}

impl Default for HistoryDocument {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION.into(),
            scan_id: Uuid::nil(),
            generated_at: DateTime::<Utc>::from_timestamp(0, 0)
                .expect("epoch is a valid timestamp"),
            timelines: Vec::new(),
            unattributed: Unattributed::default(),
        }
    }
}

/// Group assets into version timelines and diff consecutive versions.
///
/// Version label for a captured row: its capture timestamp, or
/// `"live"` when no timestamp is recorded.
fn version_label(origin: &str, archive_timestamp: Option<&str>) -> String {
    match archive_timestamp {
        Some(ts) if !ts.is_empty() => ts.to_string(),
        _ if origin == ORIGIN_LIVE => ORIGIN_LIVE.to_string(),
        _ => ORIGIN_LIVE.to_string(),
    }
}

/// Sort key for versions: captures first (by timestamp, then origin),
/// live (or timestamp-less) rows last.
fn version_sort_key(v: &VersionRecord) -> (bool, String, String) {
    let is_live = v.origin == ORIGIN_LIVE || v.timestamp == ORIGIN_LIVE;
    (is_live, v.timestamp.clone(), v.origin.clone())
}

/// True for inferred endpoints, which never enter change events:
/// `provider` prefix `inferred:` or a recorded evidence chain.
fn is_inferred(ep: &Endpoint) -> bool {
    ep.provider.starts_with("inferred:") || ep.inferred_from.is_some()
}

/// Per-version endpoint inventory: `(method, normalized)` -> row bits.
#[derive(Default, Clone)]
struct VersionEndpoints {
    by_key: BTreeMap<(String, String), (String, String)>, // key -> (path_template, role)
    by_normalized: BTreeMap<String, BTreeSet<String>>,    // normalized -> methods
}

fn endpoint_changes_for(
    versions: &[VersionRecord],
    per_version: &[VersionEndpoints],
) -> Vec<EndpointChange> {
    let mut out: Vec<EndpointChange> = Vec::new();
    for i in 1..versions.len() {
        let from = &versions[i - 1];
        let to = &versions[i];
        let before = &per_version[i - 1];
        let after = &per_version[i];

        // Normalized paths present on exactly one side with disjoint
        // method sets are method changes, not add+remove pairs.
        let mut method_changed_paths: BTreeSet<&str> = BTreeSet::new();
        for (normalized, before_methods) in &before.by_normalized {
            let Some(after_methods) = after.by_normalized.get(normalized) else {
                continue;
            };
            if before_methods != after_methods {
                method_changed_paths.insert(normalized.as_str());
                out.push(EndpointChange {
                    kind: "method_changed".into(),
                    method: after_methods.iter().cloned().collect::<Vec<_>>().join(","),
                    methods_before: before_methods.iter().cloned().collect(),
                    methods_after: after_methods.iter().cloned().collect(),
                    normalized: normalized.clone(),
                    path_template: after
                        .by_key
                        .iter()
                        .find(|(_, _)| {
                            after_methods.iter().any(|m| {
                                after.by_key.contains_key(&(m.clone(), normalized.clone()))
                            })
                        })
                        .map(|(_, (template, _))| template.clone())
                        .unwrap_or_else(|| normalized.clone()),
                    from_version: Some(from.timestamp.clone()),
                    to_version: Some(to.timestamp.clone()),
                    role_before: None,
                    role_after: None,
                });
            }
        }

        // Added keys (method, normalized) not explained by method change.
        for ((method, normalized), (template, role)) in &after.by_key {
            if before
                .by_key
                .contains_key(&(method.clone(), normalized.clone()))
            {
                continue;
            }
            if method_changed_paths.contains(normalized.as_str()) {
                continue;
            }
            out.push(EndpointChange {
                kind: "added".into(),
                method: method.clone(),
                methods_before: Vec::new(),
                methods_after: Vec::new(),
                normalized: normalized.clone(),
                path_template: template.clone(),
                from_version: Some(from.timestamp.clone()),
                to_version: Some(to.timestamp.clone()),
                role_before: None,
                role_after: Some(role.clone()),
            });
        }

        // Removed keys.
        for ((method, normalized), (template, role)) in &before.by_key {
            if after
                .by_key
                .contains_key(&(method.clone(), normalized.clone()))
            {
                continue;
            }
            if method_changed_paths.contains(normalized.as_str()) {
                continue;
            }
            out.push(EndpointChange {
                kind: "removed".into(),
                method: method.clone(),
                methods_before: Vec::new(),
                methods_after: Vec::new(),
                normalized: normalized.clone(),
                path_template: template.clone(),
                from_version: Some(from.timestamp.clone()),
                to_version: None,
                role_before: Some(role.clone()),
                role_after: None,
            });
        }

        // Role drift on identical keys.
        for ((method, normalized), (_, before_role)) in &before.by_key {
            if method_changed_paths.contains(normalized.as_str()) {
                continue;
            }
            let Some((after_template, after_role)) =
                after.by_key.get(&(method.clone(), normalized.clone()))
            else {
                continue;
            };
            if before_role != after_role {
                out.push(EndpointChange {
                    kind: "role_changed".into(),
                    method: method.clone(),
                    methods_before: Vec::new(),
                    methods_after: Vec::new(),
                    normalized: normalized.clone(),
                    path_template: after_template.clone(),
                    from_version: Some(from.timestamp.clone()),
                    to_version: Some(to.timestamp.clone()),
                    role_before: Some(before_role.clone()),
                    role_after: Some(after_role.clone()),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        a.normalized
            .cmp(&b.normalized)
            .then_with(|| a.method.cmp(&b.method))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.from_version.cmp(&b.from_version))
            .then_with(|| a.to_version.cmp(&b.to_version))
    });
    out
}

/// Span events for one secret key across a timeline's version labels.
///
/// Emits ONE `SecretChange` per contiguous run of present-version
/// indices, so a gap splits history instead of being silently
/// bridged. Kind per run: a run covering from some start through the
/// LAST version with run length >= 2 => `persisted`; the final run if
/// it ends before the last version => `disappeared`; otherwise
/// `appeared`. (E.g. {0,2} in 3 versions => run[0]=appeared,
/// run[2]=appeared; {1} alone => disappeared; {1,2} => persisted;
/// {0,1,2} => persisted.)
fn secret_spans(
    labels: &[String],
    seen_at: &BTreeMap<String, BTreeSet<usize>>, // key -> version indices
    times: &BTreeMap<String, String>,            // key -> last exposure observed
) -> Vec<SecretChange> {
    let mut out = Vec::new();
    for (rule_id, masked) in seen_at.keys().map(|k| {
        let mut it = k.splitn(2, '\u{0}');
        (
            it.next().unwrap_or_default().to_string(),
            it.next().unwrap_or_default().to_string(),
        )
    }) {
        let key = key(rule_id.as_str(), masked.as_str());
        let Some(indices) = seen_at.get(&key) else {
            continue;
        };
        let last_version = labels.len().saturating_sub(1);
        let mut it = indices.iter().copied();
        while let Some(start) = it.next() {
            let mut end = start;
            let mut count = 1usize;
            while let Some(next) = it.clone().next().filter(|&n| n == end + 1) {
                it.next();
                end = next;
                count += 1;
            }
            let kind = if end == last_version && count >= 2 {
                "persisted"
            } else if end < last_version {
                // Includes non-final runs: by the rule above only a
                // run reaching the last version can be persisted,
                // and the final run ending early means disappeared.
                "disappeared"
            } else {
                "appeared"
            };
            // Runs that end before the last version but are not the
            // final run re-appeared later, so they read as appeared;
            // only the final early-ending run is disappeared.
            let kind = if kind == "disappeared" && indices.iter().any(|&i| i > end) {
                "appeared"
            } else {
                kind
            };
            let first_seen = labels.get(start).cloned().unwrap_or_else(|| "live".into());
            let last_seen = labels.get(end).cloned().unwrap_or_else(|| "live".into());
            out.push(SecretChange {
                kind: kind.into(),
                rule_id: rule_id.clone(),
                masked_value: masked.clone(),
                exposure_class: times
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string()),
                first_seen,
                last_seen,
            });
        }
    }
    out
}

fn key(rule_id: &str, masked: &str) -> String {
    format!("{rule_id}\u{0}{masked}")
}

/// Group assets into version timelines and diff consecutive versions.
///
/// Pure and deterministic (BTreeMap-backed): equal inputs always
/// produce byte-identical outputs. Empty inputs yield empty
/// timelines and an empty unattributed bucket.
pub fn build(assets: &[Asset], endpoints: &[Endpoint], secrets: &[SecretFinding]) -> BuiltHistory {
    // 1) Group assets by cache-buster-stripped URL group.
    let mut groups: BTreeMap<String, Vec<VersionRecord>> = BTreeMap::new();
    for asset in assets {
        let group = rank::group_key(&asset.url);
        groups.entry(group).or_default().push(VersionRecord {
            timestamp: version_label(&asset.origin, asset.archive_timestamp.as_deref()),
            origin: if asset.origin.is_empty() {
                ORIGIN_LIVE.to_string()
            } else {
                asset.origin.clone()
            },
            sha256: asset.sha256.clone(),
            size: asset.size,
        });
    }
    for versions in groups.values_mut() {
        versions.sort_by_key(version_sort_key);
        versions.dedup_by(|a, b| a.timestamp == b.timestamp && a.origin == b.origin);
    }

    // Lookup: (group, origin, version label) -> index. Origin+label
    // is the ONLY match: a (group, label) fallback would silently
    // attribute a finding to a same-labelled version from a different
    // origin (e.g. two sources capturing at the same timestamp).
    let mut origin_index: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for (group, versions) in &groups {
        for (idx, v) in versions.iter().enumerate() {
            origin_index
                .entry((group.clone(), v.origin.clone(), v.timestamp.clone()))
                .or_insert(idx);
        }
    }
    let find_version = |group: &str, origin: &str, label: &str| -> Option<usize> {
        origin_index
            .get(&(group.to_string(), origin.to_string(), label.to_string()))
            .copied()
    };

    // 2) Attribute observed endpoints to versions; inferred excluded.
    let mut per_group_endpoints: BTreeMap<String, Vec<VersionEndpoints>> = BTreeMap::new();
    for (group, versions) in &groups {
        per_group_endpoints.insert(
            group.clone(),
            vec![VersionEndpoints::default(); versions.len()],
        );
    }
    let mut unattributed_endpoints: Vec<UnattributedEndpoint> = Vec::new();
    for ep in endpoints {
        if is_inferred(ep) {
            continue; // observed-only artifact: never emit, never bucket
        }
        let label = version_label(&ep.origin, ep.archive_timestamp.as_deref());
        let attributed = ep.source_asset.as_deref().and_then(|src| {
            let group = rank::group_key(src);
            let idx = find_version(&group, &ep.origin, &label)?;
            Some((group, idx))
        });
        match attributed {
            Some((group, idx)) => {
                let inserted = per_group_endpoints.get_mut(&group).and_then(|per_version| {
                    per_version.get_mut(idx).map(|ve| {
                        ve.by_normalized
                            .entry(ep.normalized.clone())
                            .or_default()
                            .insert(ep.method.clone());
                        ve.by_key
                            .entry((ep.method.clone(), ep.normalized.clone()))
                            .or_insert_with(|| (ep.path_template.clone(), ep.role.clone()));
                    })
                });
                if inserted.is_none() {
                    unattributed_endpoints.push(UnattributedEndpoint {
                        method: ep.method.clone(),
                        normalized: ep.normalized.clone(),
                        path_template: ep.path_template.clone(),
                        origin: ep.origin.clone(),
                        archive_timestamp: ep.archive_timestamp.clone(),
                        source_asset: ep.source_asset.clone(),
                    });
                }
            }
            None => unattributed_endpoints.push(UnattributedEndpoint {
                method: ep.method.clone(),
                normalized: ep.normalized.clone(),
                path_template: ep.path_template.clone(),
                origin: ep.origin.clone(),
                archive_timestamp: ep.archive_timestamp.clone(),
                source_asset: ep.source_asset.clone(),
            }),
        }
    }
    unattributed_endpoints.sort_by(|a, b| {
        a.normalized
            .cmp(&b.normalized)
            .then_with(|| a.method.cmp(&b.method))
            .then_with(|| a.origin.cmp(&b.origin))
            .then_with(|| a.archive_timestamp.cmp(&b.archive_timestamp))
    });

    // 3) Attribute secrets to versions.
    let mut per_group_secret_seen: BTreeMap<String, BTreeMap<String, BTreeSet<usize>>> =
        BTreeMap::new();
    let mut per_group_secret_exposure: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut unattributed_secret_seen: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut unattributed_secret_exposure: BTreeMap<String, String> = BTreeMap::new();
    for secret in secrets {
        let label = version_label(&secret.origin, secret.archive_timestamp.as_deref());
        let secret_key = key(&secret.rule_id, &secret.masked_value);
        let group = rank::group_key(&secret.asset_url);
        let attributed = groups.get(&group).and_then(|versions| {
            find_version(&group, &secret.origin, &label).filter(|&idx| idx < versions.len())
        });
        match attributed {
            Some(idx) => {
                per_group_secret_seen
                    .entry(group.clone())
                    .or_default()
                    .entry(secret_key.clone())
                    .or_default()
                    .insert(idx);
                per_group_secret_exposure
                    .entry(group)
                    .or_default()
                    .entry(secret_key)
                    .or_insert_with(|| secret.exposure_class.clone());
            }
            None => {
                unattributed_secret_seen
                    .entry(secret_key.clone())
                    .or_default()
                    .insert(label);
                unattributed_secret_exposure
                    .entry(secret_key)
                    .or_insert_with(|| secret.exposure_class.clone());
            }
        }
    }

    // 4) Assemble timelines deterministically (BTreeMap key order).
    let mut timelines: Vec<UrlTimeline> = Vec::new();
    for (group, versions) in &groups {
        let labels: Vec<String> = versions.iter().map(|v| v.timestamp.clone()).collect();
        let per_version = per_group_endpoints.get(group).cloned().unwrap_or_default();
        // VersionEndpoints is not Clone; rebuild the borrow view below.
        let _ = per_version;
        let empty_seen: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
        let empty_times: BTreeMap<String, String> = BTreeMap::new();
        let seen = per_group_secret_seen.get(group).unwrap_or(&empty_seen);
        let times = per_group_secret_exposure.get(group).unwrap_or(&empty_times);
        timelines.push(UrlTimeline {
            group_key: group.clone(),
            versions: versions.clone(),
            endpoint_changes: Vec::new(), // filled below via owned map
            secret_changes: secret_spans(&labels, seen, times),
        });
    }

    let mut built = BuiltHistory {
        timelines,
        unattributed: Unattributed {
            endpoints: unattributed_endpoints,
            secrets: unattributed_secret_changes(
                &unattributed_secret_seen,
                &unattributed_secret_exposure,
            ),
        },
    };
    // Fill endpoint changes from the owned per-version maps.
    for timeline in &mut built.timelines {
        if let Some(per_version) = per_group_endpoints.remove(&timeline.group_key) {
            timeline.endpoint_changes = endpoint_changes_for(&timeline.versions, &per_version);
        }
    }
    built
}

fn unattributed_secret_changes(
    seen: &BTreeMap<String, BTreeSet<String>>,
    exposure: &BTreeMap<String, String>,
) -> Vec<SecretChange> {
    let mut out = Vec::new();
    for (secret_key, labels) in seen {
        let mut it = secret_key.splitn(2, '\u{0}');
        let rule_id = it.next().unwrap_or_default();
        let masked = it.next().unwrap_or_default();
        let mut sorted: Vec<String> = labels.iter().cloned().collect();
        sorted.sort_by_key(|l| (l == "live", l.clone()));
        let first_seen = sorted.first().cloned().unwrap_or_else(|| "live".into());
        let last_seen = sorted.last().cloned().unwrap_or_else(|| "live".into());
        let kind = if sorted.len() > 1 {
            "persisted"
        } else {
            "appeared"
        };
        out.push(SecretChange {
            kind: kind.into(),
            rule_id: rule_id.to_string(),
            masked_value: masked.to_string(),
            exposure_class: exposure
                .get(secret_key)
                .cloned()
                .unwrap_or_else(|| "unknown".to_string()),
            first_seen,
            last_seen,
        });
    }
    out.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.masked_value.cmp(&b.masked_value))
    });
    out
}

/// Markdown rendering of a history document (the `versions.md`
/// artifact; secondary to `versions.json`).
pub fn render_markdown(doc: &HistoryDocument) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# pscon version history");
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Scan:** `{}`", doc.scan_id);
    let _ = writeln!(out, "- **Generated:** {}", doc.generated_at.to_rfc3339());
    let _ = writeln!(out, "- **Schema:** {}", doc.schema_version);
    let _ = writeln!(out);
    if doc.timelines.is_empty() {
        let _ = writeln!(
            out,
            "No version timelines (no assets with multiple captures, or no assets captured)."
        );
        let _ = writeln!(out);
    }
    for tl in &doc.timelines {
        let _ = writeln!(out, "## `{}`", escape_md_code(&tl.group_key));
        let _ = writeln!(out);
        let _ = writeln!(out, "| Version | Origin | Size | SHA-256 |");
        let _ = writeln!(out, "|---|---|---:|---|");
        for v in &tl.versions {
            let sha = v.sha256.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "| {} | {} | {} | `{}` |",
                escape_md(&v.timestamp),
                escape_md(&v.origin),
                v.size,
                escape_md_code(sha)
            );
        }
        let _ = writeln!(out);
        if !tl.endpoint_changes.is_empty() {
            let _ = writeln!(out, "### Endpoint changes");
            let _ = writeln!(out);
            let _ = writeln!(out, "| Kind | Method | Normalized | From | To | Role |");
            let _ = writeln!(out, "|---|---|---|---|---|---|");
            for c in &tl.endpoint_changes {
                let role = match (&c.role_before, &c.role_after) {
                    (Some(b), Some(a)) => format!("{} -> {}", escape_md(b), escape_md(a)),
                    (Some(b), None) => escape_md(b),
                    (None, Some(a)) => escape_md(a),
                    (None, None) => String::new(),
                };
                let _ = writeln!(
                    out,
                    "| {} | {} | `{}` | {} | {} | {} |",
                    escape_md(&c.kind),
                    escape_md(&c.method),
                    escape_md_code(&c.normalized),
                    escape_md(c.from_version.as_deref().unwrap_or("-")),
                    escape_md(c.to_version.as_deref().unwrap_or("-")),
                    role
                );
            }
            let _ = writeln!(out);
        }
        if !tl.secret_changes.is_empty() {
            let _ = writeln!(out, "### Secret changes");
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "| Kind | Rule | Masked value | Class | First seen | Last seen |"
            );
            let _ = writeln!(out, "|---|---|---|---|---|---|");
            for c in &tl.secret_changes {
                let _ = writeln!(
                    out,
                    "| {} | {} | `{}` | {} | {} | {} |",
                    escape_md(&c.kind),
                    escape_md(&c.rule_id),
                    escape_md_code(&c.masked_value),
                    escape_md(&c.exposure_class),
                    escape_md(&c.first_seen),
                    escape_md(&c.last_seen)
                );
            }
            let _ = writeln!(out);
        }
    }
    if !doc.unattributed.endpoints.is_empty() || !doc.unattributed.secrets.is_empty() {
        let _ = writeln!(out, "## Unattributed");
        let _ = writeln!(out);
        for ep in &doc.unattributed.endpoints {
            let ts = ep.archive_timestamp.as_deref().unwrap_or("live");
            let _ = writeln!(
                out,
                "- endpoint `{} {}` ({} {}, source: {})",
                escape_md(&ep.method),
                escape_md_code(&ep.normalized),
                escape_md(&ep.origin),
                escape_md(ts),
                escape_md(ep.source_asset.as_deref().unwrap_or("-"))
            );
        }
        for sc in &doc.unattributed.secrets {
            let _ = writeln!(
                out,
                "- secret {} `{}` {} .. {} ({})",
                escape_md(&sc.rule_id),
                escape_md_code(&sc.masked_value),
                escape_md(&sc.first_seen),
                escape_md(&sc.last_seen),
                escape_md(&sc.exposure_class)
            );
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(
        out,
        "---\nGenerated by pscon. Secret values are masked; endpoint changes are observed-only (inferred rows excluded)."
    );
    out
}

fn escape_md(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
}

fn escape_md_code(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "'")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{AssetKind, ORIGIN_ARCHIVE, ORIGIN_LIVE};

    const APP: &str = "https://example.test/app.js";
    const T2019: &str = "20190101120000";
    const T2021: &str = "20210101120000";

    fn asset(url: &str, origin: &str, ts: Option<&str>, sha: Option<&str>, size: usize) -> Asset {
        Asset {
            id: Uuid::new_v4(),
            scan_id: Uuid::nil(),
            url: url.into(),
            kind: AssetKind::JavaScript,
            content_type: Some("application/javascript".into()),
            status: Some(200),
            size,
            sha256: sha.map(str::to_string),
            source: None,
            fetched_at: DateTime::<Utc>::from_timestamp(0, 0).unwrap(),
            origin: origin.into(),
            archive_timestamp: ts.map(str::to_string),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn endpoint(
        method: &str,
        normalized: &str,
        origin: &str,
        ts: Option<&str>,
        source_asset: Option<&str>,
        role: &str,
        provider: &str,
        inferred_from: Option<&str>,
    ) -> Endpoint {
        Endpoint {
            id: Uuid::new_v4(),
            scan_id: Uuid::nil(),
            method: method.into(),
            url: format!("https://example.test{normalized}"),
            normalized: normalized.into(),
            path_template: normalized.into(),
            params: Vec::new(),
            source_asset: source_asset.map(str::to_string),
            origin: origin.into(),
            archive_timestamp: ts.map(str::to_string),
            inferred_from: inferred_from.map(str::to_string),
            source_line: None,
            context: None,
            role: role.into(),
            sensitivity: 0.5,
            auth_required: None,
            verify_safe: None,
            priority: 0.5,
            confidence: 0.5,
            provider: provider.into(),
            discovered_at: DateTime::<Utc>::from_timestamp(0, 0).unwrap(),
        }
    }

    fn observed(
        method: &str,
        normalized: &str,
        origin: &str,
        ts: Option<&str>,
        role: &str,
    ) -> Endpoint {
        endpoint(
            method,
            normalized,
            origin,
            ts,
            Some(APP),
            role,
            "heuristic",
            None,
        )
    }

    fn secret(asset_url: &str, origin: &str, ts: Option<&str>, masked: &str) -> SecretFinding {
        SecretFinding {
            id: Uuid::new_v4(),
            scan_id: Uuid::nil(),
            asset_url: asset_url.into(),
            line: 1,
            column: 1,
            rule_id: "stripe_secret".into(),
            provider: "stripe".into(),
            description: "Stripe live secret key".into(),
            severity: "high".into(),
            masked_value: masked.into(),
            entropy: 4.0,
            is_real: Some(true),
            risk: 0.9,
            validated: None,
            context: None,
            discovered_at: DateTime::<Utc>::from_timestamp(0, 0).unwrap(),
            origin: origin.into(),
            archive_timestamp: ts.map(str::to_string),
            original_url: Some(asset_url.into()),
            exposure_class: "live_credential".into(),
            exposure_reason: "test".into(),
            validation_status: "not_checked".into(),
            validation_detail: String::new(),
        }
    }

    fn three_version_fixture() -> (Vec<Asset>, Vec<Endpoint>, Vec<SecretFinding>) {
        let assets = vec![
            asset(APP, ORIGIN_ARCHIVE, Some(T2019), Some("sha2019"), 100),
            asset(APP, ORIGIN_ARCHIVE, Some(T2021), Some("sha2021"), 200),
            asset(APP, ORIGIN_LIVE, None, Some("shalive"), 300),
        ];
        let endpoints = vec![
            observed("GET", "/api/items", ORIGIN_ARCHIVE, Some(T2019), "read"),
            observed("GET", "/api/items", ORIGIN_ARCHIVE, Some(T2021), "read"),
            observed(
                "POST",
                "/api/v2/orders/{id}/cancel",
                ORIGIN_ARCHIVE,
                Some(T2021),
                "write",
            ),
            observed("GET", "/api/items", ORIGIN_LIVE, None, "read"),
        ];
        let masked = "sk_live\u{2026}1234";
        let secrets = vec![
            // Assemble via runtime fragments is unnecessary here: the
            // ellipsis breaks any provider-shaped literal, and this
            // is a masked value, never a raw credential.
            secret(APP, ORIGIN_ARCHIVE, Some(T2021), masked),
            secret(APP, ORIGIN_LIVE, None, masked),
        ];
        (assets, endpoints, secrets)
    }

    #[test]
    fn three_version_timeline_added_removed_and_secret_persisted() {
        let (assets, endpoints, secrets) = three_version_fixture();
        let built = build(&assets, &endpoints, &secrets);
        assert_eq!(built.timelines.len(), 1, "one group: {:?}", built.timelines);
        let tl = &built.timelines[0];
        let labels: Vec<&str> = tl.versions.iter().map(|v| v.timestamp.as_str()).collect();
        assert_eq!(
            labels,
            vec![T2019, T2021, "live"],
            "versions oldest->newest, live last"
        );
        let origins: Vec<&str> = tl.versions.iter().map(|v| v.origin.as_str()).collect();
        assert_eq!(origins, vec!["archive", "archive", "live"]);

        let added: Vec<_> = tl
            .endpoint_changes
            .iter()
            .filter(|c| c.kind == "added")
            .collect();
        assert_eq!(
            added.len(),
            1,
            "exactly one added: {:?}",
            tl.endpoint_changes
        );
        assert_eq!(added[0].method, "POST");
        assert_eq!(added[0].normalized, "/api/v2/orders/{id}/cancel");
        assert_eq!(added[0].from_version.as_deref(), Some(T2019));
        assert_eq!(added[0].to_version.as_deref(), Some(T2021));

        let removed: Vec<_> = tl
            .endpoint_changes
            .iter()
            .filter(|c| c.kind == "removed")
            .collect();
        assert_eq!(
            removed.len(),
            1,
            "exactly one removed: {:?}",
            tl.endpoint_changes
        );
        assert_eq!(removed[0].method, "POST");
        assert_eq!(removed[0].normalized, "/api/v2/orders/{id}/cancel");
        assert_eq!(removed[0].from_version.as_deref(), Some(T2021));
        assert_eq!(removed[0].to_version, None, "removed: absent afterwards");

        assert_eq!(tl.endpoint_changes.len(), 2, "no other changes");

        assert_eq!(tl.secret_changes.len(), 1, "{:?}", tl.secret_changes);
        let sc = &tl.secret_changes[0];
        assert_eq!(sc.kind, "persisted");
        assert_eq!(sc.rule_id, "stripe_secret");
        assert_eq!(sc.masked_value, "sk_live\u{2026}1234");
        assert_eq!(sc.first_seen, T2021);
        assert_eq!(sc.last_seen, "live");
        assert!(built.unattributed.endpoints.is_empty());
        assert!(built.unattributed.secrets.is_empty());
    }

    #[test]
    fn empty_input_yields_empty_history() {
        let built = build(&[], &[], &[]);
        assert!(built.timelines.is_empty());
        assert!(built.unattributed.endpoints.is_empty());
        assert!(built.unattributed.secrets.is_empty());
        let doc = built.into_document(Uuid::nil(), DateTime::<Utc>::from_timestamp(0, 0).unwrap());
        let md = render_markdown(&doc);
        assert!(md.contains("version history"), "{md}");
    }

    #[test]
    fn inferred_endpoints_are_excluded_from_changes() {
        let assets = vec![
            asset(APP, ORIGIN_ARCHIVE, Some(T2021), Some("sha2021"), 200),
            asset(APP, ORIGIN_LIVE, None, Some("shalive"), 300),
        ];
        let endpoints = vec![
            observed("GET", "/api/items", ORIGIN_ARCHIVE, Some(T2021), "read"),
            observed("GET", "/api/items", ORIGIN_LIVE, None, "read"),
            // Inferred via provider prefix.
            endpoint(
                "POST",
                "/api/v2/orders/{id}/refund",
                ORIGIN_ARCHIVE,
                Some(T2021),
                Some(APP),
                "write",
                "inferred:sibling-action",
                Some("[{\"rule\":\"sibling-action\"}]"),
            ),
            // Inferred via evidence chain only.
            endpoint(
                "GET",
                "/api/v1/items",
                ORIGIN_LIVE,
                None,
                Some(APP),
                "read",
                "heuristic",
                Some("[{\"rule\":\"version-twin\"}]"),
            ),
        ];
        let built = build(&assets, &endpoints, &[]);
        assert_eq!(built.timelines.len(), 1);
        assert!(
            built.timelines[0].endpoint_changes.is_empty(),
            "inferred rows must not produce changes: {:?}",
            built.timelines[0].endpoint_changes
        );
        assert!(
            built.unattributed.endpoints.is_empty(),
            "inferred rows are excluded entirely, not bucketed: {:?}",
            built.unattributed.endpoints
        );
    }

    #[test]
    fn method_and_role_changes_are_detected() {
        let assets = vec![
            asset(APP, ORIGIN_ARCHIVE, Some(T2021), Some("sha2021"), 200),
            asset(APP, ORIGIN_LIVE, None, Some("shalive"), 300),
        ];
        let endpoints = vec![
            observed("GET", "/api/x", ORIGIN_ARCHIVE, Some(T2021), "read"),
            observed("GET", "/api/y", ORIGIN_ARCHIVE, Some(T2021), "read"),
            observed("POST", "/api/x", ORIGIN_LIVE, None, "write"),
            observed("GET", "/api/y", ORIGIN_LIVE, None, "billing"),
        ];
        let built = build(&assets, &endpoints, &[]);
        let changes = &built.timelines[0].endpoint_changes;
        let mc: Vec<_> = changes
            .iter()
            .filter(|c| c.kind == "method_changed")
            .collect();
        assert_eq!(mc.len(), 1, "{changes:?}");
        assert_eq!(mc[0].normalized, "/api/x");
        assert_eq!(mc[0].methods_before, vec!["GET".to_string()]);
        assert_eq!(mc[0].methods_after, vec!["POST".to_string()]);
        assert_eq!(mc[0].from_version.as_deref(), Some(T2021));
        assert_eq!(mc[0].to_version.as_deref(), Some("live"));
        let rc: Vec<_> = changes
            .iter()
            .filter(|c| c.kind == "role_changed")
            .collect();
        assert_eq!(rc.len(), 1, "{changes:?}");
        assert_eq!(rc[0].normalized, "/api/y");
        assert_eq!(rc[0].method, "GET");
        assert_eq!(rc[0].role_before.as_deref(), Some("read"));
        assert_eq!(rc[0].role_after.as_deref(), Some("billing"));
        assert_eq!(changes.len(), 2, "no added/removed noise: {changes:?}");
    }

    #[test]
    fn orphan_rows_land_in_unattributed_buckets() {
        let assets = vec![asset(APP, ORIGIN_LIVE, None, Some("shalive"), 300)];
        let endpoints = vec![endpoint(
            "GET",
            "/api/ghost",
            ORIGIN_ARCHIVE,
            Some(T2019),
            Some("https://example.test/other.js"),
            "read",
            "heuristic",
            None,
        )];
        let secrets = vec![
            secret(
                "https://example.test/other.js",
                ORIGIN_ARCHIVE,
                Some(T2019),
                "mask\u{2026}9999",
            ),
            secret(
                "https://example.test/other.js",
                ORIGIN_LIVE,
                None,
                "mask\u{2026}9999",
            ),
        ];
        let built = build(&assets, &endpoints, &secrets);
        assert_eq!(built.unattributed.endpoints.len(), 1);
        let ep = &built.unattributed.endpoints[0];
        assert_eq!(ep.method, "GET");
        assert_eq!(ep.normalized, "/api/ghost");
        assert_eq!(ep.origin, "archive");
        assert_eq!(ep.archive_timestamp.as_deref(), Some(T2019));
        assert_eq!(built.unattributed.secrets.len(), 1);
        let sc = &built.unattributed.secrets[0];
        assert_eq!(sc.kind, "persisted");
        assert_eq!(sc.first_seen, T2019);
        assert_eq!(sc.last_seen, "live");
        // The live-only timeline itself has no changes.
        assert_eq!(built.timelines.len(), 1);
        assert!(built.timelines[0].endpoint_changes.is_empty());
        assert!(built.timelines[0].secret_changes.is_empty());
    }

    #[test]
    fn secret_gap_yields_one_event_per_contiguous_run() {
        // B4: present at versions {0,2} of 3 => two runs, each a
        // singleton touching the last version or not => both appeared,
        // never a single bridged "persisted".
        let assets = vec![
            asset(APP, ORIGIN_ARCHIVE, Some(T2019), Some("sha2019"), 100),
            asset(APP, ORIGIN_ARCHIVE, Some(T2021), Some("sha2021"), 200),
            asset(APP, ORIGIN_LIVE, None, Some("shalive"), 300),
        ];
        let masked = "gap\u{2026}0002";
        let secrets = vec![
            secret(APP, ORIGIN_ARCHIVE, Some(T2019), masked),
            secret(APP, ORIGIN_LIVE, None, masked),
        ];
        let built = build(&assets, &[], &secrets);
        assert_eq!(built.timelines.len(), 1);
        let changes = &built.timelines[0].secret_changes;
        assert_eq!(changes.len(), 2, "one event per run: {changes:?}");
        assert_eq!(changes[0].kind, "appeared");
        assert_eq!(changes[0].first_seen, T2019);
        assert_eq!(changes[0].last_seen, T2019);
        assert_eq!(changes[1].kind, "appeared");
        assert_eq!(changes[1].first_seen, "live");
        assert_eq!(changes[1].last_seen, "live");
        assert!(built.unattributed.secrets.is_empty());
    }

    #[test]
    fn secret_singleton_middle_version_disappeared() {
        // B4: present only at the middle version {1} of 3 => a single
        // run ending before the last version => disappeared.
        let assets = vec![
            asset(APP, ORIGIN_ARCHIVE, Some(T2019), Some("sha2019"), 100),
            asset(APP, ORIGIN_ARCHIVE, Some(T2021), Some("sha2021"), 200),
            asset(APP, ORIGIN_LIVE, None, Some("shalive"), 300),
        ];
        let masked = "mid\u{2026}0001";
        let secrets = vec![secret(APP, ORIGIN_ARCHIVE, Some(T2021), masked)];
        let built = build(&assets, &[], &secrets);
        assert_eq!(built.timelines.len(), 1);
        let changes = &built.timelines[0].secret_changes;
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(changes[0].kind, "disappeared");
        assert_eq!(changes[0].first_seen, T2021);
        assert_eq!(changes[0].last_seen, T2021);
        assert!(built.unattributed.secrets.is_empty());
    }

    #[test]
    fn render_markdown_contains_versions_and_changes() {
        let (assets, endpoints, secrets) = three_version_fixture();
        let doc = build(&assets, &endpoints, &secrets)
            .into_document(Uuid::nil(), DateTime::<Utc>::from_timestamp(0, 0).unwrap());
        let md = render_markdown(&doc);
        assert!(md.contains("app.js"), "group key in md:\n{md}");
        assert!(md.contains(T2019), "2019 version in md:\n{md}");
        assert!(md.contains("cancel"), "change in md:\n{md}");
        assert!(md.contains("added"), "added kind in md:\n{md}");
        assert!(md.contains("persisted"), "secret kind in md:\n{md}");
    }

    #[test]
    fn document_default_is_empty_and_serializable() {
        let doc = HistoryDocument::default();
        assert_eq!(doc.schema_version, "1.0");
        assert!(doc.timelines.is_empty());
        let v = serde_json::to_value(&doc).expect("history doc serializes");
        for field in [
            "schema_version",
            "scan_id",
            "generated_at",
            "timelines",
            "unattributed",
        ] {
            assert!(v.get(field).is_some(), "missing {field}: {v}");
        }
    }
}

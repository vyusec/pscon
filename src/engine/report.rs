use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::core::model::{
    EXPOSURE_CLIENT_SAFE, EXPOSURE_PLACEHOLDER, EXPOSURE_PUBLIC_IDENTIFIER, ORIGINS,
};
use crate::core::{Config, ScanReport, Store};
use anyhow::{Context, Result};
use serde_json::json;
use uuid::Uuid;

/// True for any known non-live (`live`) origin: archive, arquivo, or
/// commoncrawl captures render with their capture timestamp.
fn is_historical_origin(origin: &str) -> bool {
    ORIGINS.contains(&origin) && origin != crate::core::model::ORIGIN_LIVE
}

pub fn write_reports(store: &Store, scan_id: Uuid, config: &Config) -> Result<PathBuf> {
    let scan = store
        .load_scan(scan_id)?
        .context("scan not found for report")?;
    let assets = store.assets_for_scan(scan_id)?;
    let endpoints = store.endpoints_for_scan(scan_id)?;
    let secrets = store.secrets_for_scan(scan_id)?;
    let verifications = store.verifications_for_scan(scan_id)?;
    let decisions = store.decisions_for_scan(scan_id)?;

    let mut stats = BTreeMap::new();
    stats.insert("assets".into(), assets.len());
    stats.insert("endpoints".into(), endpoints.len());
    stats.insert("secrets".into(), secrets.len());
    stats.insert("verifications".into(), verifications.len());
    stats.insert("decisions".into(), decisions.len());
    stats.insert(
        "high_risk".into(),
        endpoints.iter().filter(|e| e.priority >= 0.8).count(),
    );

    let report = ScanReport {
        schema_version: "1.0".into(),
        scan: scan.clone(),
        assets: assets.clone(),
        endpoints: endpoints.clone(),
        secrets: secrets.clone(),
        verifications,
        decisions,
        stats,
    };

    let dir = config.scans_dir().join(scan_id.to_string());
    std::fs::create_dir_all(&dir)?;
    let json_path = dir.join("report.json");
    std::fs::write(&json_path, serde_json::to_string_pretty(&report)?)?;

    // Cross-version history artifact (Task 22): gated by
    // recon.emit_version_history so cautious users can opt out;
    // default on because masked-only AI-mining is the point.
    let history_doc = if config.recon.emit_version_history {
        let built = crate::engine::history::build(&assets, &endpoints, &secrets);
        let doc = built.into_document(scan_id, chrono::Utc::now());
        std::fs::write(
            dir.join("versions.json"),
            serde_json::to_string_pretty(&doc)?,
        )?;
        std::fs::write(
            dir.join("versions.md"),
            crate::engine::history::render_markdown(&doc),
        )?;
        Some(doc)
    } else {
        None
    };

    let md = render_markdown(&report, history_doc.as_ref());
    let md_path = dir.join("report.md");
    std::fs::write(&md_path, md)?;

    let html = render_html(&report);
    std::fs::write(dir.join("report.html"), html)?;

    let sarif = render_sarif(&report);
    std::fs::write(
        dir.join("report.sarif"),
        serde_json::to_string_pretty(&sarif)?,
    )?;

    Ok(md_path)
}

fn render_markdown(
    report: &ScanReport,
    history: Option<&crate::engine::history::HistoryDocument>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# pscon report — {}",
        escape_md_text(&report.scan.target)
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Scan ID:** `{}`", report.scan.id);
    let _ = writeln!(out, "- **Status:** {}", report.scan.status.as_str());
    let _ = writeln!(
        out,
        "- **Started:** {}",
        report.scan.started_at.to_rfc3339()
    );
    if let Some(finished) = report.scan.finished_at {
        let _ = writeln!(out, "- **Finished:** {}", finished.to_rfc3339());
    }
    let _ = writeln!(
        out,
        "- **Duration:** {} ms",
        report.scan.summary.duration_ms
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Count |");
    let _ = writeln!(out, "|---|---:|");
    for (key, value) in &report.stats {
        let _ = writeln!(out, "| {} | {} |", escape_md(key), value);
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## High-priority endpoints");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Priority | Method | Endpoint | Role | Sensitivity | Auth | Status |"
    );
    let _ = writeln!(out, "|---:|---|---|---|---|---|---|");
    for ep in report
        .endpoints
        .iter()
        .filter(|e| e.priority >= 0.5)
        .take(100)
    {
        let verification = report
            .verifications
            .iter()
            .find(|v| v.endpoint_id == ep.id)
            .map(|v| format!("{} {}", v.status.unwrap_or(0), v.classification))
            .unwrap_or_else(|| "-".into());
        let _ = writeln!(
            out,
            "| {:.2} | {} | `{}` | {} | {:.2} | {} | {} |",
            ep.priority,
            escape_md(&ep.method),
            escape_md_code(&ep.path_template),
            escape_md(&ep.role),
            ep.sensitivity,
            ep.auth_required
                .map(|v| if v { "yes" } else { "no" })
                .unwrap_or("?"),
            escape_md(&verification)
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Secrets & PII");
    let _ = writeln!(out);
    if report.secrets.is_empty() {
        let _ = writeln!(out, "No secret/PII candidates detected.");
    } else {
        let _ = writeln!(
            out,
            "| Risk | Rule | Provider | Class | Origin | Masked value | Location |"
        );
        let _ = writeln!(out, "|---:|---|---|---|---|---|---|");
        for secret in report.secrets.iter().take(100) {
            let origin = if is_historical_origin(&secret.origin) {
                format!(
                    "{} {}",
                    escape_md(&secret.origin),
                    escape_md(secret.archive_timestamp.as_deref().unwrap_or("?"))
                )
            } else {
                "live".into()
            };
            let _ = writeln!(
                out,
                "| {:.2} | {} | {} | {} | {} | `{}` | {}:{} |",
                secret.risk,
                escape_md(&secret.rule_id),
                escape_md(&secret.provider),
                escape_md(&secret.exposure_class),
                origin,
                escape_md_code(&secret.masked_value),
                escape_md(&secret.asset_url),
                secret.line
            );
        }
        // Verification outcomes summary.
        let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
        for s in &report.secrets {
            *verdicts.entry(s.validation_status.clone()).or_default() += 1;
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "### Verification");
        let _ = writeln!(out);
        for (status, count) in &verdicts {
            let _ = writeln!(out, "- **{}:** {}", escape_md(status), count);
        }
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Values are masked. `client_safe`/`public_identifier` classes are \
             browser-public by design (e.g. Firebase web config, Google Maps \
             keys); `live_credential` classes grant real access."
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Decision models");
    let _ = writeln!(out);
    let mut providers: BTreeMap<String, usize> = BTreeMap::new();
    for decision in &report.decisions {
        *providers.entry(decision.provider.clone()).or_default() += 1;
    }
    if providers.is_empty() {
        let _ = writeln!(out, "No decision-model calls were made (heuristics only).");
    } else {
        for (provider, count) in providers {
            let _ = writeln!(out, "- **{}:** {} decisions", escape_md(&provider), count);
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Verification");
    let _ = writeln!(out);
    let mut classes: BTreeMap<String, usize> = BTreeMap::new();
    for verification in &report.verifications {
        *classes
            .entry(verification.classification.clone())
            .or_default() += 1;
    }
    if classes.is_empty() {
        let _ = writeln!(out, "No active verification was performed.");
    } else {
        for (class, count) in classes {
            let _ = writeln!(out, "- **{}:** {}", escape_md(&class), count);
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Assets");
    let _ = writeln!(out);
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for asset in &report.assets {
        *kinds.entry(asset.kind.as_str().to_string()).or_default() += 1;
    }
    for (kind, count) in kinds {
        let _ = writeln!(out, "- **{}:** {}", escape_md(&kind), count);
    }
    let _ = writeln!(out);

    // Version history: top cross-version events only (cap 50 rows
    // total); full artifact lives in versions.json / versions.md.
    if let Some(doc) = history {
        let _ = writeln!(out, "## Version history");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Cross-version changes for this scan. Full timelines: `versions.json` (schema `schemas/history.v1.json`); rendered: `versions.md`. Secret values are masked."
        );
        let _ = writeln!(out);
        let mut rows: Vec<String> = Vec::new();
        for tl in &doc.timelines {
            for c in &tl.endpoint_changes {
                rows.push(format!(
                    "- endpoint {} `{} {}` ({} -> {})",
                    escape_md(&c.kind),
                    escape_md(&c.method),
                    escape_md_code(&c.normalized),
                    escape_md(c.from_version.as_deref().unwrap_or("-")),
                    escape_md(c.to_version.as_deref().unwrap_or("-"))
                ));
            }
            for c in &tl.secret_changes {
                rows.push(format!(
                    "- secret {} `{}` {} [{} .. {}] ({})",
                    escape_md(&c.kind),
                    escape_md_code(&c.masked_value),
                    escape_md(&c.rule_id),
                    escape_md(&c.first_seen),
                    escape_md(&c.last_seen),
                    escape_md(&c.exposure_class)
                ));
            }
        }
        if rows.is_empty() {
            let _ = writeln!(out, "No cross-version changes detected.");
        } else {
            let total = rows.len();
            for row in rows.iter().take(50) {
                let _ = writeln!(out, "{row}");
            }
            if total > 50 {
                let _ = writeln!(out, "- _…and {} more (see `versions.json`)_", total - 50);
            }
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "---");
    let _ = writeln!(
        out,
        "Generated by pscon. Secret values are masked. Only test systems you are authorized to test."
    );
    out
}

fn render_html(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("<!doctype html><html><head><meta charset=\"utf-8\"><title>pscon report</title>");
    out.push_str("<style>body{font-family:system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem;background:#0d1117;color:#c9d1d9}table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #30363d;padding:.4rem .6rem;text-align:left}th{background:#161b22}code{color:#7ee787}.high{color:#ff7b72}.med{color:#d29922}.low{color:#8b949e}</style></head><body>");
    out.push_str(&format!(
        "<h1>pscon report — {}</h1>",
        html_escape(&report.scan.target)
    ));
    out.push_str(&format!(
        "<p>Scan <code>{}</code> · status <b>{}</b> · {} assets · {} endpoints · {} secrets</p>",
        report.scan.id,
        report.scan.status.as_str(),
        report.stats.get("assets").copied().unwrap_or(0),
        report.stats.get("endpoints").copied().unwrap_or(0),
        report.stats.get("secrets").copied().unwrap_or(0),
    ));
    out.push_str("<h2>Endpoints</h2><table><tr><th>Priority</th><th>Method</th><th>Endpoint</th><th>Role</th><th>Sensitivity</th></tr>");
    for ep in report.endpoints.iter().take(500) {
        let class = if ep.priority >= 0.8 {
            "high"
        } else if ep.priority >= 0.5 {
            "med"
        } else {
            "low"
        };
        out.push_str(&format!(
            "<tr><td class=\"{class}\">{:.2}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{:.2}</td></tr>",
            ep.priority,
            html_escape(&ep.method),
            html_escape(&ep.path_template),
            html_escape(&ep.role),
            ep.sensitivity
        ));
    }
    out.push_str("<h2>Secrets &amp; PII</h2><table><tr><th>Risk</th><th>Rule</th><th>Provider</th><th>Class</th><th>Exposure reason</th><th>Origin</th><th>Masked value</th><th>Location</th><th>Validation</th></tr>");
    for secret in &report.secrets {
        let origin = if is_historical_origin(&secret.origin) {
            let ts = secret.archive_timestamp.as_deref().unwrap_or("?");
            let original = secret.original_url.as_deref().unwrap_or("");
            let origin_name = html_escape(&secret.origin);
            if original.is_empty() || original == secret.asset_url {
                format!("{} {}", origin_name, html_escape(ts))
            } else {
                format!(
                    "{} {} — {}",
                    origin_name,
                    html_escape(ts),
                    html_escape(original)
                )
            }
        } else {
            html_escape(crate::core::model::ORIGIN_LIVE)
        };
        out.push_str(&format!(
            "<tr><td>{:.2}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}:{}</td><td>{} — {}</td></tr>",
            secret.risk,
            html_escape(&secret.rule_id),
            html_escape(&secret.provider),
            html_escape(&secret.exposure_class),
            html_escape(&secret.exposure_reason),
            origin,
            html_escape(&secret.masked_value),
            html_escape(&secret.asset_url),
            secret.line,
            html_escape(&secret.validation_status),
            html_escape(&secret.validation_detail)
        ));
    }
    out.push_str("</table><p>Generated by pscon. Secret values are masked.</p></body></html>");
    out
}

/// SARIF tool driver name (emitted in `tool.driver.rules[].id`).
const SARIF_DRIVER: &str = "pscon";

fn render_sarif(report: &ScanReport) -> serde_json::Value {
    let mut results = Vec::new();
    let mut rule_ids: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    let endpoint_rule = "pscon/high-priority-endpoint".to_string();
    for ep in report.endpoints.iter().filter(|e| e.priority >= 0.8) {
        rule_ids.entry(endpoint_rule.clone()).or_insert_with(|| {
            json!({
                "id": endpoint_rule,
                "name": "HighPriorityEndpoint",
                "shortDescription": { "text": "High-priority endpoint discovered in the target's frontend code." },
                "fullDescription": { "text": "Endpoints scored at or above 0.8 priority during the scan; review for authorization and data-exposure issues." },
                "defaultConfiguration": { "level": "warning" },
            })
        });
        results.push(json!({
            "ruleId": endpoint_rule,
            "level": "warning",
            "message": { "text": format!("High-priority endpoint: {} {} ({})", ep.method, ep.path_template, ep.role) },
            "locations": [{ "physicalLocation": { "artifactLocation": { "uri": ep.url } } }],
        }));
    }
    for secret in &report.secrets {
        // Client-safe/public placeholders are not SARIF errors: they're
        // expected in browser code. PII and credentials surface as results.
        let level = match secret.exposure_class.as_str() {
            EXPOSURE_CLIENT_SAFE | EXPOSURE_PUBLIC_IDENTIFIER | EXPOSURE_PLACEHOLDER => "note",
            _ if secret.risk >= 0.8 || secret.validation_status == "valid" => "error",
            _ => "warning",
        };
        let mut message = format!(
            "{}: {} [class={}, origin={}, validation={}]",
            secret.description,
            secret.asset_url,
            secret.exposure_class,
            secret.origin,
            secret.validation_status
        );
        if is_historical_origin(&secret.origin) {
            message.push_str(&format!(
                " (captured {} {} — {})",
                secret.origin,
                secret.archive_timestamp.as_deref().unwrap_or("?"),
                secret.original_url.as_deref().unwrap_or("")
            ));
        }
        if !secret.exposure_reason.is_empty() {
            message.push_str(&format!(" — {}", secret.exposure_reason));
        }
        if !secret.validation_detail.is_empty() {
            message.push_str(&format!(" ({})", secret.validation_detail));
        }
        let rule_id = format!("pscon/secret/{}", secret.rule_id);
        rule_ids.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": secret.rule_id,
                "shortDescription": { "text": secret.description },
                "fullDescription": { "text": format!("{} (provider: {})", secret.description, secret.provider) },
                "defaultConfiguration": { "level": level },
            })
        });
        // SARIF regions are 1-based and consumers reject 0; findings from
        // the hunters are 1-based, but clamp defensively at the boundary.
        let start_line = secret.line.max(1);
        let start_column = secret.column.max(1);
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": message },
            "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": secret.asset_url },
                "region": { "startLine": start_line, "startColumn": start_column }
            }}],
        }));
    }
    // Declare every emitted ruleId in `tool.driver.rules`: SARIF consumers
    // warn on (or drop) results whose ruleId is not declared there.
    let rules: Vec<serde_json::Value> = rule_ids.into_values().collect();
    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": { "driver": {
                "name": SARIF_DRIVER,
                "informationUri": "https://github.com/vyusec/pscon",
                "rules": rules,
            } },
            "results": results,
        }]
    })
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
        .replace(['\n', '\r'], " ")
        .replace('`', "'")
}

fn escape_md_text(value: &str) -> String {
    value.replace(['\n', '\r'], " ")
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn report_path(config: &Config, scan_id: Uuid) -> PathBuf {
    config
        .scans_dir()
        .join(scan_id.to_string())
        .join("report.md")
}

pub fn ensure_report_dir(config: &Config, scan_id: Uuid) -> Result<PathBuf> {
    let dir = config.scans_dir().join(scan_id.to_string());
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn write_text(path: &Path, content: &str) -> Result<()> {
    std::fs::write(path, content)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{
        Asset, AssetKind, EXPOSURE_CLASSES, EXPOSURE_UNKNOWN, Endpoint, Finding, ORIGIN_ARCHIVE,
        ORIGIN_LIVE, ORIGINS, ScanRecord, ScanStatus, ScanSummary, SecretFinding,
        VALIDATION_NOT_CHECKED, VALIDATION_SKIPPED_CLIENT_SAFE, VALIDATION_STATUSES, Verification,
    };
    use chrono::Utc;

    /// Hand-check a serialized `ScanReport` against
    /// `schemas/report.v1.json` (no jsonschema crate in this project):
    /// required top-level keys present, secret-item enums in vocabulary.
    fn assert_report_json_valid(v: &serde_json::Value) {
        let obj = v.as_object().expect("report must be an object");
        for field in [
            "schema_version",
            "scan",
            "assets",
            "endpoints",
            "secrets",
            "verifications",
            "decisions",
            "stats",
        ] {
            assert!(obj.contains_key(field), "report missing {field}");
        }
        assert_eq!(obj["schema_version"], "1.0");
        for s in obj["secrets"].as_array().expect("secrets array") {
            let so = s.as_object().expect("secret object");
            for field in [
                "origin",
                "archive_timestamp",
                "original_url",
                "exposure_class",
                "exposure_reason",
                "validation_status",
                "validation_detail",
            ] {
                assert!(so.contains_key(field), "secret missing {field}");
            }
            assert!(ORIGINS.contains(&so["origin"].as_str().unwrap()));
            assert!(EXPOSURE_CLASSES.contains(&so["exposure_class"].as_str().unwrap()));
            assert!(VALIDATION_STATUSES.contains(&so["validation_status"].as_str().unwrap()));
        }
    }

    /// Hand-check a serialized `Finding` against `schemas/finding.v1.json`.
    fn assert_finding_json_valid(v: &serde_json::Value) {
        let obj = v.as_object().expect("finding must be an object");
        for field in ["id", "kind", "risk", "title"] {
            assert!(obj.contains_key(field), "finding missing {field}");
        }
        assert!(
            ["endpoint", "secret", "asset", "verification"]
                .contains(&obj["kind"].as_str().unwrap())
        );
        let risk = obj["risk"].as_f64().expect("risk number");
        assert!((0.0..=1.0).contains(&risk));
        if !obj["origin"].is_null() {
            assert!(ORIGINS.contains(&obj["origin"].as_str().unwrap()));
        }
        if !obj["exposure_class"].is_null() {
            assert!(EXPOSURE_CLASSES.contains(&obj["exposure_class"].as_str().unwrap()));
        }
        if !obj["validation_status"].is_null() {
            assert!(VALIDATION_STATUSES.contains(&obj["validation_status"].as_str().unwrap()));
        }
    }

    const EVIL: &str = "a|b`c\nd\r\ne\\f\"g'h<i>&j";

    fn evil_secret(scan_id: Uuid) -> SecretFinding {
        SecretFinding {
            id: Uuid::new_v4(),
            scan_id,
            asset_url: format!("https://example.test/{EVIL}.js"),
            line: 0,
            column: 0,
            rule_id: format!("rule{EVIL}"),
            provider: format!("prov{EVIL}"),
            description: format!("desc{EVIL}"),
            severity: "high".into(),
            masked_value: format!("mask{EVIL}"),
            entropy: 4.0,
            is_real: Some(true),
            risk: 0.95,
            validated: None,
            context: Some("ctx".into()),
            discovered_at: Utc::now(),
            origin: ORIGIN_ARCHIVE.into(),
            archive_timestamp: Some(format!("20240101{EVIL}")),
            original_url: Some(format!("https://orig.test/{EVIL}.js")),
            exposure_class: "live_credential".into(),
            exposure_reason: format!("reason{EVIL}"),
            validation_status: "valid".into(),
            validation_detail: format!("detail{EVIL}"),
        }
    }

    fn sample_report(secret: SecretFinding) -> ScanReport {
        let scan_id = secret.scan_id;
        let ep_id = Uuid::new_v4();
        ScanReport {
            schema_version: "1.0".into(),
            scan: ScanRecord {
                id: scan_id,
                target: format!("https://example.test/{EVIL}"),
                status: ScanStatus::Completed,
                started_at: Utc::now(),
                finished_at: None,
                summary: ScanSummary::default(),
            },
            assets: vec![Asset {
                id: Uuid::new_v4(),
                scan_id,
                url: "https://example.test/app.js".into(),
                kind: AssetKind::JavaScript,
                content_type: None,
                status: Some(200),
                size: 10,
                sha256: None,
                source: None,
                fetched_at: Utc::now(),
                origin: ORIGIN_ARCHIVE.into(),
                archive_timestamp: Some("20240102030405".into()),
            }],
            endpoints: vec![Endpoint {
                id: ep_id,
                scan_id,
                method: format!("GET{EVIL}"),
                url: "https://example.test/api".into(),
                normalized: "/api".into(),
                path_template: format!("/api/{EVIL}"),
                params: vec![],
                source_asset: None,
                origin: ORIGIN_ARCHIVE.into(),
                archive_timestamp: Some("20240102030405".into()),
                inferred_from: None,
                source_line: None,
                context: None,
                role: format!("role{EVIL}"),
                sensitivity: 0.9,
                auth_required: Some(true),
                verify_safe: None,
                priority: 0.9,
                confidence: 0.9,
                provider: "test".into(),
                discovered_at: Utc::now(),
            }],
            secrets: vec![secret],
            verifications: vec![Verification {
                id: Uuid::new_v4(),
                scan_id,
                endpoint_id: ep_id,
                method: "GET".into(),
                status: Some(200),
                content_type: None,
                content_length: None,
                body_hash: None,
                body_snippet: None,
                redirects: vec![],
                duration_ms: 1,
                error: None,
                classification: format!("class{EVIL}"),
                checked_at: Utc::now(),
            }],
            decisions: vec![],
            stats: BTreeMap::from([("assets".to_string(), 1usize)]),
        }
    }

    #[test]
    fn markdown_escapes_pipes_newlines_and_backticks_in_cells() {
        let report = sample_report(evil_secret(Uuid::new_v4()));
        let md = render_markdown(&report, None);
        // No raw newline from a value survives inside a table row: every
        // line of the secrets/endpoint tables is a single physical line.
        for line in md.lines() {
            assert!(
                !line.contains("maska|b"),
                "unescaped pipe in md line: {line}"
            );
        }
        // Backticks inside the inline-code masked-value span are
        // neutralized (a literal backtick would close the span).
        let secret_row = md
            .lines()
            .find(|l| l.contains("maska\\|b"))
            .expect("secrets table row");
        let span_start = secret_row.rfind('`').expect("closing backtick");
        let open = secret_row[..span_start]
            .rfind('`')
            .expect("opening backtick");
        let code_span = &secret_row[open..span_start];
        assert!(
            !code_span.contains("`c"),
            "unescaped backtick in code span: {secret_row}"
        );
        assert!(md.contains("maska\\|b'c d  e\\\\f\"g'h<i>&j"));
        // Header (target) cannot inject a new heading line.
        assert!(!md.contains("\ne<"));
        assert!(md.contains("archive 20240101a"));
    }

    #[test]
    fn html_escapes_every_interpolated_field() {
        let report = sample_report(evil_secret(Uuid::new_v4()));
        let html = render_html(&report);
        let raws: Vec<String> = vec![
            "<i>".into(),
            "\"g'".into(),
            format!("rule{EVIL}"),
            format!("prov{EVIL}"),
            format!("reason{EVIL}"),
            format!("https://orig.test/{EVIL}.js"),
            format!("20240101{EVIL}"),
            "<script".into(),
        ];
        for raw in &raws {
            assert!(
                !html.contains(raw.as_str()),
                "unescaped HTML payload: {raw}"
            );
        }
        assert!(html.contains("&lt;i&gt;"));
        assert!(html.contains("&quot;g&#39;"));
        assert!(html.contains("&amp;j"));
        // New fields reach the page (escaped).
        assert!(html.contains("Exposure reason"));
        assert!(html.contains(&html_escape("reason")));
    }

    #[test]
    fn sarif_deep_checks_rules_levels_regions_and_messages() {
        let mut secret = evil_secret(Uuid::new_v4());
        secret.line = 0;
        secret.column = 0;
        let report = sample_report(secret);
        let sarif = render_sarif(&report);
        let run = &sarif["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], SARIF_DRIVER);
        let rules = run["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules array");
        let declared: Vec<&str> = rules
            .iter()
            .map(|r| r["id"].as_str().expect("rule id"))
            .collect();
        let results = run["results"].as_array().expect("results array");
        assert!(!results.is_empty());
        for r in results {
            let rid = r["ruleId"].as_str().unwrap();
            assert!(declared.contains(&rid), "undeclared ruleId {rid}");
            assert!(!r["message"]["text"].as_str().unwrap().is_empty());
            for loc in r["locations"].as_array().unwrap() {
                if let Some(region) = loc["physicalLocation"]["region"].as_object() {
                    // SARIF regions are 1-based: never 0.
                    assert!(
                        region["startLine"].as_u64().unwrap() >= 1,
                        "startLine must be >= 1"
                    );
                    assert!(region["startColumn"].as_u64().unwrap() >= 1);
                }
            }
        }
        // client_safe -> note mapping is exercised against the const vocab.
        let mut cs = evil_secret(Uuid::new_v4());
        cs.exposure_class = EXPOSURE_CLIENT_SAFE.into();
        cs.risk = 0.99;
        let mut cs_report = sample_report(cs);
        cs_report.endpoints.clear();
        let cs_sarif = render_sarif(&cs_report);
        let cs_results = cs_sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(cs_results[0]["level"], "note");
        // exposure_reason + archived provenance reach the message.
        let secret_result = results
            .iter()
            .find(|r| r["ruleId"].as_str().unwrap().contains("pscon/secret/"))
            .expect("secret result");
        let msg = secret_result["message"]["text"].as_str().unwrap();
        assert!(msg.contains(&format!("reason{EVIL}")), "reason in message");
        assert!(msg.contains("captured archive 20240101"));
        assert!(msg.contains("https://orig.test/"));
    }

    #[test]
    fn schemas_match_model_vocabulary() {
        // Pinning the JSON files to the model consts: if a schema enum
        // drifts from the code vocabulary, this test fails.
        let report_schema: serde_json::Value =
            serde_json::from_str(include_str!("../../schemas/report.v1.json")).unwrap();
        let finding_schema: serde_json::Value =
            serde_json::from_str(include_str!("../../schemas/finding.v1.json")).unwrap();
        let secret_props = &report_schema["properties"]["secrets"]["items"]["properties"];
        let enum_strs = |v: &serde_json::Value| -> Vec<String> {
            v["enum"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap_or("<null>").to_string())
                .collect()
        };
        assert_eq!(
            enum_strs(&secret_props["origin"]),
            ORIGINS.iter().map(|s| s.to_string()).collect::<Vec<_>>()
        );
        assert_eq!(
            enum_strs(&secret_props["exposure_class"]),
            EXPOSURE_CLASSES
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            enum_strs(&secret_props["validation_status"]),
            VALIDATION_STATUSES
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            enum_strs(&finding_schema["properties"]["origin"]),
            vec![
                "live".to_string(),
                "archive".to_string(),
                "arquivo".to_string(),
                "commoncrawl".to_string(),
                "<null>".to_string()
            ]
        );
        assert!(finding_schema["properties"]["exposure_class"]["enum"].is_array());
        assert!(finding_schema["properties"]["validation_status"]["enum"].is_array());
        assert!(secret_props["origin"].is_object());
        // The pre-fix schema carried the *string* "null" as an origin
        // enum value, which no Option<String> ever serializes to.
        let origin_enum = &finding_schema["properties"]["origin"]["enum"];
        assert!(
            !origin_enum
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some("null")),
            "string-null origin enum"
        );
    }

    #[test]
    fn serialized_report_and_finding_pass_hand_checks() {
        let report = sample_report(evil_secret(Uuid::new_v4()));
        let v = serde_json::to_value(&report).unwrap();
        assert_report_json_valid(&v);
        for secret in &report.secrets {
            let f = Finding::from_secret(secret);
            assert_finding_json_valid(&serde_json::to_value(&f).unwrap());
        }
    }

    #[test]
    fn finding_from_secret_archive_url_semantics() {
        // Archive: Finding.url prefers original_url; asset_url (the stored
        // location used by md/html/SARIF) already carries the original URL
        // for archive findings (see scan.rs), so they agree. When they
        // differ, Finding follows original_url by design.
        let mut secret = evil_secret(Uuid::new_v4());
        secret.origin = ORIGIN_LIVE.into();
        secret.asset_url = "https://example.test/app.js".into();
        secret.original_url = Some("https://example.test/app.js".into());
        secret.exposure_class = EXPOSURE_UNKNOWN.into();
        secret.risk = 2.0;
        let f = Finding::from_secret(&secret);
        assert_eq!(f.url.as_deref(), Some("https://example.test/app.js"));
        assert_eq!(f.risk, 1.0, "risk clamped to schema range");
        assert_eq!(f.origin.as_deref(), Some(ORIGIN_LIVE));
        // `origin` field on the secret drives the projection, not the URL.
        secret.origin = ORIGIN_ARCHIVE.into();
        secret.original_url = Some("https://orig.test/different.js".into());
        let f2 = Finding::from_secret(&secret);
        assert_eq!(f2.url.as_deref(), Some("https://orig.test/different.js"));
        assert_eq!(f2.origin.as_deref(), Some(ORIGIN_ARCHIVE));
        assert_eq!(f2.evidence.as_deref(), Some(secret.masked_value.as_str()));
        assert_eq!(f2.confidence, None);
        // Any other historical origin is preserved the same way.
        secret.origin = "arquivo".into();
        let f3 = Finding::from_secret(&secret);
        assert_eq!(f3.origin.as_deref(), Some("arquivo"));
        secret.origin = "commoncrawl".into();
        let f4 = Finding::from_secret(&secret);
        assert_eq!(f4.origin.as_deref(), Some("commoncrawl"));
    }

    #[test]
    fn finding_from_secret_drops_unknown_enums_and_clamps_risk() {
        let mut secret = evil_secret(Uuid::new_v4());
        secret.exposure_class = "bogus_class".into();
        secret.validation_status = "bogus_status".into();
        secret.risk = f32::NAN;
        secret.origin = "weird".into();
        let f = Finding::from_secret(&secret);
        assert_eq!(f.exposure_class, None);
        assert_eq!(f.validation_status, None);
        assert_eq!(f.risk, 0.0);
        assert_eq!(f.origin.as_deref(), Some(ORIGIN_LIVE));
        assert_finding_json_valid(&serde_json::to_value(&f).unwrap());
    }

    #[test]
    fn old_defaults_secret_serializes_to_valid_report_item() {
        // A pre-migration finding (serde defaults) must serialize with
        // every required report.v1 field and in-vocabulary enums.
        let mut secret = evil_secret(Uuid::new_v4());
        secret.origin = ORIGIN_LIVE.into();
        secret.archive_timestamp = None;
        secret.original_url = None;
        secret.exposure_class = EXPOSURE_UNKNOWN.into();
        secret.exposure_reason = String::new();
        secret.validation_status = VALIDATION_NOT_CHECKED.into();
        secret.validation_detail = String::new();
        let report = sample_report(secret);
        assert_report_json_valid(&serde_json::to_value(&report).unwrap());
        let _ = VALIDATION_SKIPPED_CLIENT_SAFE;
    }

    /// Hand-check a serialized `HistoryDocument` against
    /// `schemas/history.v1.json` (same hand-check style as
    /// `assert_report_json_valid`: required keys + enum vocabularies).
    fn assert_history_json_valid(v: &serde_json::Value) {
        let obj = v.as_object().expect("history must be an object");
        for field in [
            "schema_version",
            "scan_id",
            "generated_at",
            "timelines",
            "unattributed",
        ] {
            assert!(obj.contains_key(field), "history missing {field}");
        }
        assert_eq!(obj["schema_version"], "1.0");
        let timelines = obj["timelines"].as_array().expect("timelines array");
        for tl in timelines {
            let tl = tl.as_object().expect("timeline object");
            for field in [
                "group_key",
                "versions",
                "endpoint_changes",
                "secret_changes",
            ] {
                assert!(tl.contains_key(field), "timeline missing {field}");
            }
            for ver in tl["versions"].as_array().expect("versions array") {
                let vo = ver.as_object().expect("version object");
                for field in ["timestamp", "origin", "sha256", "size"] {
                    assert!(vo.contains_key(field), "version missing {field}");
                }
                assert!(ORIGINS.contains(&vo["origin"].as_str().unwrap()));
            }
            for change in tl["endpoint_changes"].as_array().expect("endpoint changes") {
                let co = change.as_object().expect("endpoint change object");
                for field in [
                    "kind",
                    "method",
                    "methods_before",
                    "methods_after",
                    "normalized",
                    "path_template",
                    "from_version",
                    "to_version",
                    "role_before",
                    "role_after",
                ] {
                    assert!(co.contains_key(field), "endpoint change missing {field}");
                }
                assert!(
                    ["added", "removed", "method_changed", "role_changed"]
                        .contains(&co["kind"].as_str().unwrap()),
                    "bad endpoint change kind: {}",
                    co["kind"]
                );
            }
            for change in tl["secret_changes"].as_array().expect("secret changes") {
                let co = change.as_object().expect("secret change object");
                for field in [
                    "kind",
                    "rule_id",
                    "masked_value",
                    "exposure_class",
                    "first_seen",
                    "last_seen",
                ] {
                    assert!(co.contains_key(field), "secret change missing {field}");
                }
                assert!(
                    ["appeared", "disappeared", "persisted"]
                        .contains(&co["kind"].as_str().unwrap()),
                    "bad secret change kind: {}",
                    co["kind"]
                );
            }
        }
        let un = obj["unattributed"]
            .as_object()
            .expect("unattributed object");
        assert!(un.contains_key("endpoints") && un.contains_key("secrets"));
    }

    #[test]
    fn schemas_match_history_vocabulary() {
        let history_schema: serde_json::Value =
            serde_json::from_str(include_str!("../../schemas/history.v1.json")).unwrap();
        let origin_enum = &history_schema["properties"]["timelines"]["items"]["properties"]["versions"]
            ["items"]["properties"]["origin"]["enum"];
        let origins: Vec<&str> = origin_enum
            .as_array()
            .expect("origin enum array")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(origins, ORIGINS.to_vec());
    }

    fn history_fixture_config(dir: &std::path::Path) -> crate::core::Config {
        let mut config = crate::core::Config::default();
        config.general.data_dir = Some(dir.to_path_buf());
        config
    }

    fn history_fixture_scan(store: &crate::core::Store, scan_id: Uuid) {
        let app = "https://example.test/app.js";
        let mk_asset = |origin: &str, ts: Option<&str>, size: usize| Asset {
            id: Uuid::new_v4(),
            scan_id,
            url: app.into(),
            kind: AssetKind::JavaScript,
            content_type: Some("application/javascript".into()),
            status: Some(200),
            size,
            sha256: Some(format!("sha-{origin}")),
            source: None,
            fetched_at: Utc::now(),
            origin: origin.into(),
            archive_timestamp: ts.map(str::to_string),
        };
        let mk_ep = |method: &str,
                     normalized: &str,
                     origin: &str,
                     ts: Option<&str>,
                     role: &str|
         -> Endpoint {
            Endpoint {
                id: Uuid::new_v4(),
                scan_id,
                method: method.into(),
                url: format!("https://example.test{normalized}"),
                normalized: normalized.into(),
                path_template: normalized.into(),
                params: Vec::new(),
                source_asset: Some(app.into()),
                origin: origin.into(),
                archive_timestamp: ts.map(str::to_string),
                inferred_from: None,
                source_line: None,
                context: None,
                role: role.into(),
                sensitivity: 0.5,
                auth_required: None,
                verify_safe: None,
                priority: 0.5,
                confidence: 0.5,
                provider: "heuristic".into(),
                discovered_at: Utc::now(),
            }
        };
        for asset in [
            mk_asset(ORIGIN_ARCHIVE, Some("20190101120000"), 100),
            mk_asset(ORIGIN_ARCHIVE, Some("20210101120000"), 200),
            mk_asset(ORIGIN_LIVE, None, 300),
        ] {
            store.insert_asset(&asset).expect("insert asset");
        }
        for ep in [
            mk_ep(
                "GET",
                "/api/items",
                ORIGIN_ARCHIVE,
                Some("20190101120000"),
                "read",
            ),
            mk_ep(
                "GET",
                "/api/items",
                ORIGIN_ARCHIVE,
                Some("20210101120000"),
                "read",
            ),
            mk_ep(
                "POST",
                "/api/v2/orders/{id}/cancel",
                ORIGIN_ARCHIVE,
                Some("20210101120000"),
                "write",
            ),
            mk_ep("GET", "/api/items", ORIGIN_LIVE, None, "read"),
        ] {
            store.insert_endpoint(&ep).expect("insert endpoint");
        }
        // Raw credential assembled at runtime (like sources_e2e); only
        // its masked form is ever stored.
        let raw = format!("sk_{}{}", "live_", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        let masked = crate::engine::hunter::secrets::mask(&raw);
        for (origin, ts) in [
            (ORIGIN_ARCHIVE, Some("20210101120000")),
            (ORIGIN_LIVE, None),
        ] {
            store
                .insert_secret(&SecretFinding {
                    id: Uuid::new_v4(),
                    scan_id,
                    asset_url: app.into(),
                    line: 1,
                    column: 1,
                    rule_id: "stripe_secret".into(),
                    provider: "stripe".into(),
                    description: "Stripe live secret key".into(),
                    severity: "high".into(),
                    masked_value: masked.clone(),
                    entropy: 4.0,
                    is_real: Some(true),
                    risk: 0.9,
                    validated: None,
                    context: None,
                    discovered_at: Utc::now(),
                    origin: origin.into(),
                    archive_timestamp: ts.map(str::to_string),
                    original_url: Some(app.into()),
                    exposure_class: "live_credential".into(),
                    exposure_reason: "test".into(),
                    validation_status: "not_checked".into(),
                    validation_detail: String::new(),
                })
                .expect("insert secret");
        }
    }

    #[test]
    fn write_reports_emits_versions_json_and_md_validated_and_masked() {
        let dir =
            std::env::temp_dir().join(format!("pscon-history-report-test-{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = history_fixture_config(&dir);
        let store = crate::core::Store::open(&dir.join("pscon.db")).expect("store");
        let scan = store.create_scan("https://example.test/").expect("scan");
        history_fixture_scan(&store, scan.id);
        store
            .finish_scan(
                scan.id,
                crate::core::model::ScanStatus::Completed,
                &store.count_for_scan(scan.id).unwrap(),
            )
            .expect("finish");

        let out = write_reports(&store, scan.id, &config).expect("write reports");
        let report_dir = out.parent().expect("report dir").to_path_buf();

        // Validated against schemas/history.v1.json by hand-check.
        let versions_text =
            std::fs::read_to_string(report_dir.join("versions.json")).expect("versions.json");
        let versions: serde_json::Value =
            serde_json::from_str(&versions_text).expect("versions json parses");
        assert_history_json_valid(&versions);
        assert_eq!(versions["scan_id"], scan.id.to_string());

        let timelines = versions["timelines"].as_array().expect("timelines");
        assert_eq!(timelines.len(), 1, "{versions}");
        let tl = &timelines[0];
        let labels: Vec<&str> = tl["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["timestamp"].as_str().unwrap())
            .collect();
        assert_eq!(labels, vec!["20190101120000", "20210101120000", "live"]);
        let changes = tl["endpoint_changes"].as_array().unwrap();
        let kinds: Vec<&str> = changes
            .iter()
            .map(|c| c["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds.iter().filter(|k| **k == "added").count(),
            1,
            "{changes:?}"
        );
        assert_eq!(
            kinds.iter().filter(|k| **k == "removed").count(),
            1,
            "{changes:?}"
        );
        assert_eq!(changes.len(), 2, "{changes:?}");
        let secret_changes = tl["secret_changes"].as_array().unwrap();
        assert_eq!(secret_changes.len(), 1, "{secret_changes:?}");
        assert_eq!(secret_changes[0]["kind"], "persisted");
        assert_eq!(secret_changes[0]["first_seen"], "20210101120000");
        assert_eq!(secret_changes[0]["last_seen"], "live");

        // report.md carries the capped section + link.
        let md = std::fs::read_to_string(report_dir.join("report.md")).expect("report.md");
        assert!(md.contains("## Version history"), "{md}");
        assert!(md.contains("versions.json"), "{md}");
        assert!(md.contains("persisted"), "{md}");

        // Secret-safety: raw assembled key absent from both artifacts.
        let raw = format!("sk_{}{}", "live_", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        let versions_md =
            std::fs::read_to_string(report_dir.join("versions.md")).expect("versions.md");
        assert!(
            !versions_text.contains(&raw),
            "versions.json leaked raw secret"
        );
        assert!(!versions_md.contains(&raw), "versions.md leaked raw secret");
        assert!(!md.contains(&raw), "report.md leaked raw secret");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_reports_skips_versions_when_emit_disabled() {
        let dir = std::env::temp_dir().join(format!("pscon-history-report-off-{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = history_fixture_config(&dir);
        config.recon.emit_version_history = false;
        let store = crate::core::Store::open(&dir.join("pscon.db")).expect("store");
        let scan = store.create_scan("https://example.test/").expect("scan");
        history_fixture_scan(&store, scan.id);
        store
            .finish_scan(
                scan.id,
                crate::core::model::ScanStatus::Completed,
                &store.count_for_scan(scan.id).unwrap(),
            )
            .expect("finish");

        let out = write_reports(&store, scan.id, &config).expect("write reports");
        let report_dir = out.parent().expect("report dir");
        assert!(
            !report_dir.join("versions.json").exists(),
            "versions.json must be absent when emit_version_history=false"
        );
        assert!(!report_dir.join("versions.md").exists());
        let md = std::fs::read_to_string(report_dir.join("report.md")).expect("report.md");
        assert!(!md.contains("## Version history"), "{md}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

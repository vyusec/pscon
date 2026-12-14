use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl ScanStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanStatus::Running => "running",
            ScanStatus::Completed => "completed",
            ScanStatus::Failed => "failed",
            ScanStatus::Cancelled => "cancelled",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "completed" => ScanStatus::Completed,
            "failed" => ScanStatus::Failed,
            "cancelled" => ScanStatus::Cancelled,
            _ => ScanStatus::Running,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub id: Uuid,
    pub target: String,
    pub status: ScanStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub summary: ScanSummary,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    pub assets: usize,
    pub endpoints: usize,
    pub secrets: usize,
    pub verified: usize,
    pub high_risk: usize,
    pub decisions: usize,
    pub duration_ms: u64,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Html,
    JavaScript,
    Css,
    Json,
    Xml,
    GraphQl,
    SourceMap,
    Wasm,
    Text,
    Image,
    Font,
    Media,
    Other,
}

impl AssetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AssetKind::Html => "html",
            AssetKind::JavaScript => "javascript",
            AssetKind::Css => "css",
            AssetKind::Json => "json",
            AssetKind::Xml => "xml",
            AssetKind::GraphQl => "graphql",
            AssetKind::SourceMap => "source_map",
            AssetKind::Wasm => "wasm",
            AssetKind::Text => "text",
            AssetKind::Image => "image",
            AssetKind::Font => "font",
            AssetKind::Media => "media",
            AssetKind::Other => "other",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "html" => AssetKind::Html,
            "javascript" => AssetKind::JavaScript,
            "css" => AssetKind::Css,
            "json" => AssetKind::Json,
            "xml" => AssetKind::Xml,
            "graphql" => AssetKind::GraphQl,
            "source_map" => AssetKind::SourceMap,
            "wasm" => AssetKind::Wasm,
            "text" => AssetKind::Text,
            "image" => AssetKind::Image,
            "font" => AssetKind::Font,
            "media" => AssetKind::Media,
            _ => AssetKind::Other,
        }
    }

    pub fn is_text(self) -> bool {
        matches!(
            self,
            AssetKind::Html
                | AssetKind::JavaScript
                | AssetKind::Css
                | AssetKind::Json
                | AssetKind::Xml
                | AssetKind::GraphQl
                | AssetKind::SourceMap
                | AssetKind::Text
        )
    }

    pub fn is_script(self) -> bool {
        matches!(self, AssetKind::JavaScript)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub url: String,
    pub kind: AssetKind,
    pub content_type: Option<String>,
    pub status: Option<u16>,
    pub size: usize,
    pub sha256: Option<String>,
    pub source: Option<String>,
    pub fetched_at: DateTime<Utc>,
    /// `live` for a current file, otherwise the historical source name
    /// (`archive` / `arquivo` / `commoncrawl`).
    #[serde(default = "default_origin")]
    pub origin: String,
    /// Capture timestamp (`YYYYMMDDHHMMSS`) for any historical source.
    #[serde(default)]
    pub archive_timestamp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub method: String,
    pub url: String,
    pub normalized: String,
    pub path_template: String,
    pub params: Vec<String>,
    pub source_asset: Option<String>,
    /// Historical provenance (mirrors `Asset`/`SecretFinding`): "live"
    /// for current bundles, else the capturing source name.
    #[serde(default = "default_origin")]
    pub origin: String,
    /// Capture timestamp of the bundle this endpoint was seen in.
    #[serde(default)]
    pub archive_timestamp: Option<String>,
    /// Evidence chain for inferred endpoints: JSON array of
    /// `{rule, from_method, from_normalized, from_source_asset}`.
    /// Empty/absent for directly observed endpoints.
    #[serde(default)]
    pub inferred_from: Option<String>,
    pub source_line: Option<u32>,
    pub context: Option<String>,
    pub role: String,
    pub sensitivity: f32,
    pub auth_required: Option<bool>,
    pub verify_safe: Option<bool>,
    pub priority: f32,
    pub confidence: f32,
    pub provider: String,
    pub discovered_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub asset_url: String,
    pub line: u32,
    pub column: u32,
    pub rule_id: String,
    pub provider: String,
    pub description: String,
    pub severity: String,
    pub masked_value: String,
    pub entropy: f32,
    pub is_real: Option<bool>,
    pub risk: f32,
    pub validated: Option<bool>,
    pub context: Option<String>,
    pub discovered_at: DateTime<Utc>,
    /// `live` for a current file, otherwise the historical source name
    /// (`archive` / `arquivo` / `commoncrawl`).
    #[serde(default = "default_origin")]
    pub origin: String,
    /// Capture timestamp (`YYYYMMDDHHMMSS`) for any historical source.
    #[serde(default)]
    pub archive_timestamp: Option<String>,
    /// Original archived URL, preserved distinctly from `asset_url`
    /// (which may carry the same URL for historical findings).
    #[serde(default)]
    pub original_url: Option<String>,
    /// Smart exposure classification (see `engine::verifier`): e.g.
    /// `client_safe`, `public_identifier`, `live_credential`,
    /// `likely_credential`, `session_token`, `jwt`, `pii`, `placeholder`.
    #[serde(default = "default_exposure")]
    pub exposure_class: String,
    /// Human-readable reason for the exposure classification.
    #[serde(default)]
    pub exposure_reason: String,
    /// Live provider validation outcome when `--verify-secrets` was used:
    /// `valid` / `invalid` / `unknown` / `not_checked` / `skipped_client_safe`.
    #[serde(default = "default_validation_status")]
    pub validation_status: String,
    /// Short provider response detail (never the raw secret).
    #[serde(default)]
    pub validation_detail: String,
}

/// Canonical `origin` values: `live` for a current file; `archive`,
/// `arquivo`, and `commoncrawl` for content captured by the respective
/// historical source. Must stay in sync with `schemas/*.json` (pinned by a
/// test in `engine::report`).
pub const ORIGIN_LIVE: &str = "live";
pub const ORIGIN_ARCHIVE: &str = "archive";
pub const ORIGIN_ARQUIVO: &str = "arquivo";
pub const ORIGIN_COMMONCRAWL: &str = "commoncrawl";
pub const ORIGINS: [&str; 4] = [
    ORIGIN_LIVE,
    ORIGIN_ARCHIVE,
    ORIGIN_ARQUIVO,
    ORIGIN_COMMONCRAWL,
];

/// Canonical exposure classes emitted by the offline verifier
/// (`engine::verifier::CLASS_*`). Must stay in sync with the JSON schemas.
pub const EXPOSURE_CLIENT_SAFE: &str = "client_safe";
pub const EXPOSURE_PUBLIC_IDENTIFIER: &str = "public_identifier";
pub const EXPOSURE_LIVE_CREDENTIAL: &str = "live_credential";
pub const EXPOSURE_LIKELY_CREDENTIAL: &str = "likely_credential";
pub const EXPOSURE_SESSION_TOKEN: &str = "session_token";
pub const EXPOSURE_JWT: &str = "jwt";
pub const EXPOSURE_PII: &str = "pii";
pub const EXPOSURE_PLACEHOLDER: &str = "placeholder";
pub const EXPOSURE_UNKNOWN: &str = "unknown";
pub const EXPOSURE_CLASSES: [&str; 9] = [
    EXPOSURE_CLIENT_SAFE,
    EXPOSURE_PUBLIC_IDENTIFIER,
    EXPOSURE_LIVE_CREDENTIAL,
    EXPOSURE_LIKELY_CREDENTIAL,
    EXPOSURE_SESSION_TOKEN,
    EXPOSURE_JWT,
    EXPOSURE_PII,
    EXPOSURE_PLACEHOLDER,
    EXPOSURE_UNKNOWN,
];

/// Canonical validation outcomes for a secret finding. Must stay in sync
/// with the JSON schemas.
pub const VALIDATION_VALID: &str = "valid";
pub const VALIDATION_INVALID: &str = "invalid";
pub const VALIDATION_UNKNOWN: &str = "unknown";
pub const VALIDATION_NOT_CHECKED: &str = "not_checked";
pub const VALIDATION_PENDING: &str = "pending";
pub const VALIDATION_SKIPPED_CLIENT_SAFE: &str = "skipped_client_safe";
pub const VALIDATION_STATUSES: [&str; 6] = [
    VALIDATION_VALID,
    VALIDATION_INVALID,
    VALIDATION_UNKNOWN,
    VALIDATION_NOT_CHECKED,
    VALIDATION_PENDING,
    VALIDATION_SKIPPED_CLIENT_SAFE,
];

fn default_origin() -> String {
    ORIGIN_LIVE.into()
}

fn default_exposure() -> String {
    EXPOSURE_UNKNOWN.into()
}

fn default_validation_status() -> String {
    VALIDATION_NOT_CHECKED.into()
}

/// Unified per-item export shape (see `schemas/finding.v1.json`): one
/// finding per secret/endpoint/asset/verification so external consumers
/// don't need a kind-specific shape per record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    /// `secret` / `endpoint` / `asset` / `verification`.
    pub kind: String,
    pub risk: f32,
    pub title: String,
    pub url: Option<String>,
    /// Masked evidence only — never a raw secret value.
    pub evidence: Option<String>,
    pub provider: Option<String>,
    pub confidence: Option<f32>,
    pub origin: Option<String>,
    pub exposure_class: Option<String>,
    pub validation_status: Option<String>,
}

impl Finding {
    /// Project a stored secret finding into the unified v1 shape.
    ///
    /// `url` decision: prefer `original_url` (the pre-capture URL) and fall
    /// back to `asset_url`. For historical findings `asset_url` already
    /// carries the original URL (see `engine::scan`), so this agrees with
    /// the Location/URI used in the markdown/HTML/SARIF reports and with
    /// the TUI's original-URL display. A source replay URL
    /// (`<source-host>/web/<ts>id_/...` etc.) is never stored or emitted.
    ///
    /// `risk` is clamped to `0.0..=1.0` (non-finite becomes `0.0`) so the
    /// projection always satisfies `finding.v1.json`. `evidence` is the
    /// masked value, never raw. `confidence` is `None`: `SecretFinding`
    /// carries no calibrated confidence (its `risk` is the score).
    /// Unknown enum strings are dropped to `None` rather than emitted, so
    /// the projection never violates the v1 schema enums — except
    /// `origin`, where any known historical origin is preserved and only
    /// unknown values fall back to `live`.
    pub fn from_secret(secret: &SecretFinding) -> Self {
        let risk = if secret.risk.is_finite() {
            secret.risk.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let url = match &secret.original_url {
            Some(u) if !u.is_empty() => Some(u.clone()),
            _ => (!secret.asset_url.is_empty()).then(|| secret.asset_url.clone()),
        };
        let origin = if ORIGINS.contains(&secret.origin.as_str()) {
            Some(secret.origin.clone())
        } else {
            Some(ORIGIN_LIVE.to_string())
        };
        Self {
            id: secret.id,
            kind: "secret".to_string(),
            risk,
            title: secret.description.clone(),
            url,
            evidence: (!secret.masked_value.is_empty()).then(|| secret.masked_value.clone()),
            provider: (!secret.provider.is_empty()).then(|| secret.provider.clone()),
            confidence: None,
            origin,
            exposure_class: EXPOSURE_CLASSES
                .contains(&secret.exposure_class.as_str())
                .then(|| secret.exposure_class.clone()),
            validation_status: VALIDATION_STATUSES
                .contains(&secret.validation_status.as_str())
                .then(|| secret.validation_status.clone()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verification {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub endpoint_id: Uuid,
    pub method: String,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub body_hash: Option<String>,
    pub body_snippet: Option<String>,
    pub redirects: Vec<String>,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub classification: String,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub subject_kind: String,
    pub subject_id: String,
    pub question: String,
    pub answer: serde_json::Value,
    pub confidence: f32,
    pub provider: String,
    pub model: String,
    pub latency_ms: u64,
    pub cost_usd: f64,
    pub cached: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    Started {
        scan_id: Uuid,
        target: String,
    },
    Stage {
        scan_id: Uuid,
        stage: String,
        message: String,
        progress: f32,
    },
    Asset {
        scan_id: Uuid,
        asset: Asset,
    },
    Endpoint {
        scan_id: Uuid,
        endpoint: Endpoint,
    },
    Secret {
        scan_id: Uuid,
        secret: SecretFinding,
    },
    Decision {
        scan_id: Uuid,
        decision: DecisionRecord,
    },
    Verification {
        scan_id: Uuid,
        verification: Verification,
    },
    Log {
        scan_id: Uuid,
        level: String,
        message: String,
    },
    Completed {
        scan_id: Uuid,
        summary: ScanSummary,
    },
    Failed {
        scan_id: Uuid,
        error: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BridgeEvent {
    Hello {
        extension_version: String,
        browser: String,
        tab_url: Option<String>,
    },
    Snapshot {
        snapshot: ScanSnapshot,
    },
    Resource {
        url: String,
        status: u16,
        content_type: Option<String>,
        body_base64: String,
    },
    ScanProgress {
        scan_id: String,
        stage: String,
        message: String,
        progress: f32,
    },
    Disconnected,
    Log {
        level: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub target: String,
    pub page_url: String,
    pub title: Option<String>,
    pub html: Option<String>,
    pub resources: Vec<SnapshotResource>,
    pub network: Vec<NetworkRequest>,
    pub inline_scripts: Vec<String>,
    pub storage_keys: Vec<String>,
    pub extension_version: Option<String>,
    pub captured_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotResource {
    pub url: String,
    pub kind: String,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub initiator: Option<String>,
    pub size: Option<usize>,
    pub inline: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkRequest {
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    pub resource_type: Option<String>,
    pub initiator: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub scan: ScanRecord,
    pub assets: Vec<Asset>,
    pub endpoints: Vec<Endpoint>,
    pub secrets: Vec<SecretFinding>,
    pub verifications: Vec<Verification>,
    pub decisions: Vec<DecisionRecord>,
    pub stats: BTreeMap<String, usize>,
}

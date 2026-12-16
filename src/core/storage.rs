use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::core::model::{
    Asset, AssetKind, DecisionRecord, Endpoint, ScanRecord, ScanStatus, ScanSummary, SecretFinding,
    Verification,
};

#[derive(Debug, Clone)]
pub struct CachedDecision {
    pub provider: String,
    pub model: String,
    pub response_json: String,
    pub confidence: f32,
    pub cost_usd: f64,
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    /// Wait up to 5s for a lock instead of failing with `SQLITE_BUSY`
    /// when the TUI/CLI run concurrently against the same database.
    pub const BUSY_TIMEOUT_MS: i64 = 5_000;

    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_millis(
            Self::BUSY_TIMEOUT_MS as u64,
        ))?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.migrate()?;
        Ok(store)
    }

    pub fn open_in_memory() -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(std::time::Duration::from_millis(
            Self::BUSY_TIMEOUT_MS as u64,
        ))?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                summary_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS assets (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                url TEXT NOT NULL,
                kind TEXT NOT NULL,
                content_type TEXT,
                status INTEGER,
                size INTEGER NOT NULL,
                sha256 TEXT,
                source TEXT,
                fetched_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_assets_scan ON assets(scan_id);
            CREATE INDEX IF NOT EXISTS idx_assets_url ON assets(scan_id, url);

            CREATE TABLE IF NOT EXISTS endpoints (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                method TEXT NOT NULL,
                url TEXT NOT NULL,
                normalized TEXT NOT NULL,
                path_template TEXT NOT NULL,
                params_json TEXT NOT NULL,
                source_asset TEXT,
                source_line INTEGER,
                context TEXT,
                role TEXT NOT NULL,
                sensitivity REAL NOT NULL,
                auth_required INTEGER,
                verify_safe INTEGER,
                priority REAL NOT NULL,
                confidence REAL NOT NULL,
                provider TEXT NOT NULL,
                discovered_at TEXT NOT NULL,
                origin TEXT NOT NULL DEFAULT 'live',
                archive_timestamp TEXT,
                inferred_from TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_endpoints_scan ON endpoints(scan_id);
            CREATE INDEX IF NOT EXISTS idx_endpoints_norm ON endpoints(scan_id, normalized);

            CREATE TABLE IF NOT EXISTS secrets (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                asset_url TEXT NOT NULL,
                line INTEGER NOT NULL,
                column INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                masked_value TEXT NOT NULL,
                entropy REAL NOT NULL,
                is_real INTEGER,
                risk REAL NOT NULL,
                validated INTEGER,
                context TEXT,
                discovered_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_secrets_scan ON secrets(scan_id);

            CREATE TABLE IF NOT EXISTS verifications (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                method TEXT NOT NULL,
                status INTEGER,
                content_type TEXT,
                content_length INTEGER,
                body_hash TEXT,
                body_snippet TEXT,
                redirects_json TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                error TEXT,
                classification TEXT NOT NULL,
                checked_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_verifications_scan ON verifications(scan_id);

            CREATE TABLE IF NOT EXISTS decisions (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                subject_kind TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                question TEXT NOT NULL,
                answer_json TEXT NOT NULL,
                confidence REAL NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                latency_ms INTEGER NOT NULL,
                cost_usd REAL NOT NULL,
                cached INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_decisions_scan ON decisions(scan_id);

            CREATE TABLE IF NOT EXISTS decision_cache (
                cache_key TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                response_json TEXT NOT NULL,
                confidence REAL NOT NULL,
                cost_usd REAL NOT NULL,
                created_at TEXT NOT NULL
            );
            "#,
        )?;
        // Additive columns for archive provenance + smart verification.
        //
        // The base `CREATE TABLE` statements above define the v0.1.2
        // shape, so pre-existing databases are missing these columns.
        // Each column is added only when `PRAGMA table_info` says it is
        // absent — never by matching rusqlite/SQLite error text
        // ("duplicate column name"), which is brittle across SQLite
        // builds and locales. Existence checks also make migration
        // idempotent under concurrent TUI/CLI opens: the loser sees the
        // column already present instead of taking an error path.
        // A failure mid-list leaves earlier columns in place (each
        // ADD COLUMN is its own implicit transaction), so the database
        // stays usable and a later open simply resumes the remainder.
        add_missing_columns(&conn, "secrets", SECRETS_ADDITIONS)?;
        add_missing_columns(&conn, "assets", ASSETS_ADDITIONS)?;
        add_missing_columns(&conn, "endpoints", ENDPOINTS_ADDITIONS)?;
        Ok(())
    }

    pub fn create_scan(&self, target: &str) -> anyhow::Result<ScanRecord> {
        let record = ScanRecord {
            id: Uuid::new_v4(),
            target: target.to_string(),
            status: ScanStatus::Running,
            started_at: Utc::now(),
            finished_at: None,
            summary: ScanSummary::default(),
        };
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT INTO scans (id, target, status, started_at, finished_at, summary_json)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            params![
                record.id.to_string(),
                record.target,
                record.status.as_str(),
                record.started_at.to_rfc3339(),
                serde_json::to_string(&record.summary)?,
            ],
        )?;
        Ok(record)
    }

    pub fn finish_scan(
        &self,
        id: Uuid,
        status: ScanStatus,
        summary: &ScanSummary,
    ) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "UPDATE scans SET status = ?1, finished_at = ?2, summary_json = ?3 WHERE id = ?4",
            params![
                status.as_str(),
                Utc::now().to_rfc3339(),
                serde_json::to_string(summary)?,
                id.to_string(),
            ],
        )?;
        Ok(())
    }

    pub fn load_scan(&self, id: Uuid) -> anyhow::Result<Option<ScanRecord>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let row = conn
            .query_row(
                "SELECT id, target, status, started_at, finished_at, summary_json FROM scans WHERE id = ?1",
                params![id.to_string()],
                row_to_scan,
            )
            .optional()?;
        Ok(row)
    }

    pub fn latest_scan(&self) -> anyhow::Result<Option<ScanRecord>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let row = conn
            .query_row(
                "SELECT id, target, status, started_at, finished_at, summary_json FROM scans ORDER BY started_at DESC LIMIT 1",
                [],
                row_to_scan,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_scans(&self, limit: usize) -> anyhow::Result<Vec<ScanRecord>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, target, status, started_at, finished_at, summary_json FROM scans ORDER BY started_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], row_to_scan)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn insert_asset(&self, asset: &Asset) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO assets
             (id, scan_id, url, kind, content_type, status, size, sha256, source, fetched_at, origin, archive_timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                asset.id.to_string(),
                asset.scan_id.to_string(),
                asset.url,
                asset.kind.as_str(),
                asset.content_type,
                asset.status.map(|s| s as i64),
                asset.size as i64,
                asset.sha256,
                asset.source,
                asset.fetched_at.to_rfc3339(),
                asset.origin,
                asset.archive_timestamp,
            ],
        )?;
        Ok(())
    }

    pub fn insert_endpoint(&self, endpoint: &Endpoint) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO endpoints
             (id, scan_id, method, url, normalized, path_template, params_json, source_asset, source_line,
              context, role, sensitivity, auth_required, verify_safe, priority, confidence, provider, discovered_at,
              origin, archive_timestamp, inferred_from)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            params![
                endpoint.id.to_string(),
                endpoint.scan_id.to_string(),
                endpoint.method,
                endpoint.url,
                endpoint.normalized,
                endpoint.path_template,
                serde_json::to_string(&endpoint.params)?,
                endpoint.source_asset,
                endpoint.source_line.map(|v| v as i64),
                endpoint.context,
                endpoint.role,
                endpoint.sensitivity,
                endpoint.auth_required.map(|v| v as i64),
                endpoint.verify_safe.map(|v| v as i64),
                endpoint.priority,
                endpoint.confidence,
                endpoint.provider,
                endpoint.discovered_at.to_rfc3339(),
                endpoint.origin,
                endpoint.archive_timestamp,
                endpoint.inferred_from,
            ],
        )?;
        Ok(())
    }

    pub fn insert_secret(&self, secret: &SecretFinding) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO secrets
             (id, scan_id, asset_url, line, column, rule_id, provider, description, severity,
              masked_value, entropy, is_real, risk, validated, context, discovered_at,
              origin, archive_timestamp, original_url, exposure_class, exposure_reason,
              validation_status, validation_detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
            params![
                secret.id.to_string(),
                secret.scan_id.to_string(),
                secret.asset_url,
                secret.line as i64,
                secret.column as i64,
                secret.rule_id,
                secret.provider,
                secret.description,
                secret.severity,
                secret.masked_value,
                secret.entropy,
                secret.is_real.map(|v| v as i64),
                secret.risk,
                secret.validated.map(|v| v as i64),
                secret.context,
                secret.discovered_at.to_rfc3339(),
                secret.origin,
                secret.archive_timestamp,
                secret.original_url,
                secret.exposure_class,
                secret.exposure_reason,
                secret.validation_status,
                secret.validation_detail,
            ],
        )?;
        Ok(())
    }

    pub fn insert_verification(&self, verification: &Verification) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO verifications
             (id, scan_id, endpoint_id, method, status, content_type, content_length, body_hash,
              body_snippet, redirects_json, duration_ms, error, classification, checked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                verification.id.to_string(),
                verification.scan_id.to_string(),
                verification.endpoint_id.to_string(),
                verification.method,
                verification.status.map(|s| s as i64),
                verification.content_type,
                verification.content_length.map(|v| v as i64),
                verification.body_hash,
                verification.body_snippet,
                serde_json::to_string(&verification.redirects)?,
                verification.duration_ms as i64,
                verification.error,
                verification.classification,
                verification.checked_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// Apply a verification verdict to a stored endpoint's
    /// priority/confidence (Task 20 rescoring for inferred endpoints).
    pub fn update_endpoint_verdict(
        &self,
        id: Uuid,
        priority: f32,
        confidence: f32,
    ) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "UPDATE endpoints SET priority = ?1, confidence = ?2 WHERE id = ?3",
            params![priority, confidence, id.to_string()],
        )?;
        Ok(())
    }

    pub fn insert_decision(&self, decision: &DecisionRecord) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO decisions
             (id, scan_id, subject_kind, subject_id, question, answer_json, confidence, provider,
              model, latency_ms, cost_usd, cached, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                decision.id.to_string(),
                decision.scan_id.to_string(),
                decision.subject_kind,
                decision.subject_id,
                decision.question,
                serde_json::to_string(&decision.answer)?,
                decision.confidence,
                decision.provider,
                decision.model,
                decision.latency_ms as i64,
                decision.cost_usd,
                decision.cached as i64,
                decision.created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn assets_for_scan(&self, scan_id: Uuid) -> anyhow::Result<Vec<Asset>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, url, kind, content_type, status, size, sha256, source, fetched_at, origin, archive_timestamp
             FROM assets WHERE scan_id = ?1 ORDER BY url",
        )?;
        let rows = stmt.query_map(params![scan_id.to_string()], row_to_asset)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn endpoints_for_scan(&self, scan_id: Uuid) -> anyhow::Result<Vec<Endpoint>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, method, url, normalized, path_template, params_json, source_asset,
                    source_line, context, role, sensitivity, auth_required, verify_safe, priority,
                    confidence, provider, discovered_at, origin, archive_timestamp, inferred_from
             FROM endpoints WHERE scan_id = ?1 ORDER BY priority DESC, url",
        )?;
        let rows = stmt.query_map(params![scan_id.to_string()], row_to_endpoint)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn secrets_for_scan(&self, scan_id: Uuid) -> anyhow::Result<Vec<SecretFinding>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, asset_url, line, column, rule_id, provider, description, severity,
                    masked_value, entropy, is_real, risk, validated, context, discovered_at,
                    origin, archive_timestamp, original_url, exposure_class, exposure_reason,
                    validation_status, validation_detail
             FROM secrets WHERE scan_id = ?1 ORDER BY risk DESC",
        )?;
        let rows = stmt.query_map(params![scan_id.to_string()], row_to_secret)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn verifications_for_scan(&self, scan_id: Uuid) -> anyhow::Result<Vec<Verification>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, endpoint_id, method, status, content_type, content_length, body_hash,
                    body_snippet, redirects_json, duration_ms, error, classification, checked_at
             FROM verifications WHERE scan_id = ?1",
        )?;
        let rows = stmt.query_map(params![scan_id.to_string()], row_to_verification)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn decisions_for_scan(&self, scan_id: Uuid) -> anyhow::Result<Vec<DecisionRecord>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, subject_kind, subject_id, question, answer_json, confidence, provider,
                    model, latency_ms, cost_usd, cached, created_at
             FROM decisions WHERE scan_id = ?1 ORDER BY created_at",
        )?;
        let rows = stmt.query_map(params![scan_id.to_string()], row_to_decision)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_cached_decision(&self, key: &str) -> anyhow::Result<Option<CachedDecision>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let row = conn
            .query_row(
                "SELECT provider, model, response_json, confidence, cost_usd FROM decision_cache WHERE cache_key = ?1",
                params![key],
                |row| {
                    Ok(CachedDecision {
                        provider: row.get(0)?,
                        model: row.get(1)?,
                        response_json: row.get(2)?,
                        confidence: row.get(3)?,
                        cost_usd: row.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn put_cached_decision(
        &self,
        key: &str,
        provider: &str,
        model: &str,
        response_json: &str,
        confidence: f32,
        cost_usd: f64,
    ) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO decision_cache
             (cache_key, provider, model, response_json, confidence, cost_usd, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                key,
                provider,
                model,
                response_json,
                confidence,
                cost_usd,
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn count_for_scan(&self, scan_id: Uuid) -> anyhow::Result<ScanSummary> {
        let assets = self.count("assets", scan_id)?;
        let endpoints = self.count("endpoints", scan_id)?;
        let secrets = self.count("secrets", scan_id)?;
        let verified = self.count("verifications", scan_id)?;
        let decisions = self.count("decisions", scan_id)?;
        let high_risk: i64 = {
            let conn = self.conn.lock().expect("store mutex poisoned");
            conn.query_row(
                "SELECT COUNT(*) FROM endpoints WHERE scan_id = ?1 AND priority >= 0.8",
                params![scan_id.to_string()],
                |row| row.get(0),
            )?
        };
        Ok(ScanSummary {
            assets,
            endpoints,
            secrets,
            verified,
            high_risk: high_risk as usize,
            decisions,
            duration_ms: 0,
            cost_usd: 0.0,
        })
    }

    fn count(&self, table: &str, scan_id: Uuid) -> anyhow::Result<usize> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let sql = format!("SELECT COUNT(*) FROM {table} WHERE scan_id = ?1");
        let count: i64 = conn.query_row(&sql, params![scan_id.to_string()], |row| row.get(0))?;
        Ok(count as usize)
    }
}

/// Columns added after v0.1.2 to `secrets` (archive provenance + smart
/// verification), as `(name, full column definition for ADD COLUMN)`.
/// Defaults are part of the definition so rows predating the column read
/// back with sane values (`live` / `unknown` / `not_checked`).
const SECRETS_ADDITIONS: &[(&str, &str)] = &[
    ("origin", "origin TEXT NOT NULL DEFAULT 'live'"),
    ("archive_timestamp", "archive_timestamp TEXT"),
    ("original_url", "original_url TEXT"),
    (
        "exposure_class",
        "exposure_class TEXT NOT NULL DEFAULT 'unknown'",
    ),
    (
        "exposure_reason",
        "exposure_reason TEXT NOT NULL DEFAULT ''",
    ),
    (
        "validation_status",
        "validation_status TEXT NOT NULL DEFAULT 'not_checked'",
    ),
    (
        "validation_detail",
        "validation_detail TEXT NOT NULL DEFAULT ''",
    ),
];

/// Columns added after v0.1.2 to `assets`.
const ASSETS_ADDITIONS: &[(&str, &str)] = &[
    ("origin", "origin TEXT NOT NULL DEFAULT 'live'"),
    ("archive_timestamp", "archive_timestamp TEXT"),
];

/// Columns added after v0.1.2 to `endpoints` (Task 19 provenance).
const ENDPOINTS_ADDITIONS: &[(&str, &str)] = &[
    ("origin", "origin TEXT NOT NULL DEFAULT 'live'"),
    ("archive_timestamp", "archive_timestamp TEXT"),
    ("inferred_from", "inferred_from TEXT"),
];

/// Column names present on `table`, via `PRAGMA table_info`.
/// `table` is a compile-time constant in this module (never user input),
/// so interpolating it is safe; it cannot be bound as a parameter.
fn table_columns(conn: &Connection, table: &str) -> anyhow::Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// `ALTER TABLE … ADD COLUMN` for every `(name, definition)` in
/// `additions` whose name is absent from `table`. A `duplicate column`
/// failure (a racing connection added it between the check and the
/// ALTER) is tolerated as already-migrated; every other error aborts.
fn add_missing_columns(
    conn: &Connection,
    table: &str,
    additions: &[(&str, &str)],
) -> anyhow::Result<usize> {
    debug_assert!(table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    let existing = table_columns(conn, table)?;
    let mut added = 0usize;
    for (name, definition) in additions {
        if existing.iter().any(|c| c == name) {
            continue;
        }
        match conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {definition}"), []) {
            Ok(_) => added += 1,
            Err(err) => {
                // Existence was checked moments ago, so a duplicate here
                // can only be a concurrent writer racing us; the column
                // now exists, which is exactly the desired end state.
                if err.to_string().contains("duplicate column") {
                    continue;
                }
                return Err(err.into());
            }
        }
    }
    Ok(added)
}

fn row_to_scan(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScanRecord> {
    let id: String = row.get(0)?;
    let target: String = row.get(1)?;
    let status: String = row.get(2)?;
    let started: String = row.get(3)?;
    let finished: Option<String> = row.get(4)?;
    let summary: String = row.get(5)?;
    Ok(ScanRecord {
        id: Uuid::parse_str(&id).map_err(to_sql_err)?,
        target,
        status: ScanStatus::parse(&status),
        started_at: DateTime::parse_from_rfc3339(&started)
            .map(|d| d.with_timezone(&Utc))
            .map_err(to_sql_err)?,
        finished_at: finished
            .as_deref()
            .map(|s| {
                DateTime::parse_from_rfc3339(s)
                    .map(|d| d.with_timezone(&Utc))
                    .map_err(to_sql_err)
            })
            .transpose()?,
        summary: serde_json::from_str(&summary).map_err(to_sql_err)?,
    })
}

fn row_to_asset(row: &rusqlite::Row<'_>) -> rusqlite::Result<Asset> {
    Ok(Asset {
        id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(to_sql_err)?,
        scan_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(to_sql_err)?,
        url: row.get(2)?,
        kind: AssetKind::parse(&row.get::<_, String>(3)?),
        content_type: row.get(4)?,
        status: row.get::<_, Option<i64>>(5)?.map(|v| v as u16),
        size: row.get::<_, i64>(6)? as usize,
        sha256: row.get(7)?,
        source: row.get(8)?,
        fetched_at: DateTime::parse_from_rfc3339(&row.get::<_, String>(9)?)
            .map(|d| d.with_timezone(&Utc))
            .map_err(to_sql_err)?,
        origin: row
            .get::<_, Option<String>>(10)?
            .unwrap_or_else(|| "live".into()),
        archive_timestamp: row.get(11)?,
    })
}

fn row_to_endpoint(row: &rusqlite::Row<'_>) -> rusqlite::Result<Endpoint> {
    Ok(Endpoint {
        id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(to_sql_err)?,
        scan_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(to_sql_err)?,
        method: row.get(2)?,
        url: row.get(3)?,
        normalized: row.get(4)?,
        path_template: row.get(5)?,
        params: serde_json::from_str(&row.get::<_, String>(6)?).map_err(to_sql_err)?,
        source_asset: row.get(7)?,
        source_line: row.get::<_, Option<i64>>(8)?.map(|v| v as u32),
        context: row.get(9)?,
        role: row.get(10)?,
        sensitivity: row.get(11)?,
        auth_required: row.get::<_, Option<i64>>(12)?.map(|v| v != 0),
        verify_safe: row.get::<_, Option<i64>>(13)?.map(|v| v != 0),
        priority: row.get(14)?,
        confidence: row.get(15)?,
        provider: row.get(16)?,
        discovered_at: DateTime::parse_from_rfc3339(&row.get::<_, String>(17)?)
            .map(|d| d.with_timezone(&Utc))
            .map_err(to_sql_err)?,
        origin: row
            .get::<_, Option<String>>(18)?
            .unwrap_or_else(|| "live".into()),
        archive_timestamp: row.get(19)?,
        inferred_from: row.get(20)?,
    })
}

fn row_to_secret(row: &rusqlite::Row<'_>) -> rusqlite::Result<SecretFinding> {
    Ok(SecretFinding {
        id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(to_sql_err)?,
        scan_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(to_sql_err)?,
        asset_url: row.get(2)?,
        line: row.get::<_, i64>(3)? as u32,
        column: row.get::<_, i64>(4)? as u32,
        rule_id: row.get(5)?,
        provider: row.get(6)?,
        description: row.get(7)?,
        severity: row.get(8)?,
        masked_value: row.get(9)?,
        entropy: row.get(10)?,
        is_real: row.get::<_, Option<i64>>(11)?.map(|v| v != 0),
        risk: row.get(12)?,
        validated: row.get::<_, Option<i64>>(13)?.map(|v| v != 0),
        context: row.get(14)?,
        discovered_at: DateTime::parse_from_rfc3339(&row.get::<_, String>(15)?)
            .map(|d| d.with_timezone(&Utc))
            .map_err(to_sql_err)?,
        origin: row
            .get::<_, Option<String>>(16)?
            .unwrap_or_else(|| "live".into()),
        archive_timestamp: row.get(17)?,
        original_url: row.get(18)?,
        exposure_class: row
            .get::<_, Option<String>>(19)?
            .unwrap_or_else(|| "unknown".into()),
        exposure_reason: row.get::<_, Option<String>>(20)?.unwrap_or_default(),
        validation_status: row
            .get::<_, Option<String>>(21)?
            .unwrap_or_else(|| "not_checked".into()),
        validation_detail: row.get::<_, Option<String>>(22)?.unwrap_or_default(),
    })
}

fn row_to_verification(row: &rusqlite::Row<'_>) -> rusqlite::Result<Verification> {
    Ok(Verification {
        id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(to_sql_err)?,
        scan_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(to_sql_err)?,
        endpoint_id: Uuid::parse_str(&row.get::<_, String>(2)?).map_err(to_sql_err)?,
        method: row.get(3)?,
        status: row.get::<_, Option<i64>>(4)?.map(|v| v as u16),
        content_type: row.get(5)?,
        content_length: row.get::<_, Option<i64>>(6)?.map(|v| v as u64),
        body_hash: row.get(7)?,
        body_snippet: row.get(8)?,
        redirects: serde_json::from_str(&row.get::<_, String>(9)?).map_err(to_sql_err)?,
        duration_ms: row.get::<_, i64>(10)? as u64,
        error: row.get(11)?,
        classification: row.get(12)?,
        checked_at: DateTime::parse_from_rfc3339(&row.get::<_, String>(13)?)
            .map(|d| d.with_timezone(&Utc))
            .map_err(to_sql_err)?,
    })
}

fn row_to_decision(row: &rusqlite::Row<'_>) -> rusqlite::Result<DecisionRecord> {
    Ok(DecisionRecord {
        id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(to_sql_err)?,
        scan_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(to_sql_err)?,
        subject_kind: row.get(2)?,
        subject_id: row.get(3)?,
        question: row.get(4)?,
        answer: serde_json::from_str(&row.get::<_, String>(5)?).map_err(to_sql_err)?,
        confidence: row.get(6)?,
        provider: row.get(7)?,
        model: row.get(8)?,
        latency_ms: row.get::<_, i64>(9)? as u64,
        cost_usd: row.get(10)?,
        cached: row.get::<_, i64>(11)? != 0,
        created_at: DateTime::parse_from_rfc3339(&row.get::<_, String>(12)?)
            .map(|d| d.with_timezone(&Utc))
            .map_err(to_sql_err)?,
    })
}

fn to_sql_err(err: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::other(err.to_string())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{
        EXPOSURE_CLASSES, EXPOSURE_UNKNOWN, ORIGIN_ARCHIVE, ORIGIN_LIVE, VALIDATION_NOT_CHECKED,
        VALIDATION_STATUSES,
    };

    /// v0.1.2 `secrets`/`assets` shape, verbatim: the columns added by
    /// the archive/PII/verifier work do not exist here.
    const OLD_SCHEMA: &str = r#"
        CREATE TABLE scans (
            id TEXT PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL,
            started_at TEXT NOT NULL, finished_at TEXT, summary_json TEXT NOT NULL
        );
        CREATE TABLE assets (
            id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, url TEXT NOT NULL,
            kind TEXT NOT NULL, content_type TEXT, status INTEGER,
            size INTEGER NOT NULL, sha256 TEXT, source TEXT, fetched_at TEXT NOT NULL
        );
        CREATE TABLE secrets (
            id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, asset_url TEXT NOT NULL,
            line INTEGER NOT NULL, column INTEGER NOT NULL, rule_id TEXT NOT NULL,
            provider TEXT NOT NULL, description TEXT NOT NULL, severity TEXT NOT NULL,
            masked_value TEXT NOT NULL, entropy REAL NOT NULL, is_real INTEGER,
            risk REAL NOT NULL, validated INTEGER, context TEXT, discovered_at TEXT NOT NULL
        );
        CREATE TABLE endpoints (
            id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, method TEXT NOT NULL,
            url TEXT NOT NULL, normalized TEXT NOT NULL, path_template TEXT NOT NULL,
            params_json TEXT NOT NULL, source_asset TEXT, source_line INTEGER,
            context TEXT, role TEXT NOT NULL, sensitivity REAL NOT NULL,
            auth_required INTEGER, verify_safe INTEGER, priority REAL NOT NULL,
            confidence REAL NOT NULL, provider TEXT NOT NULL, discovered_at TEXT NOT NULL
        );
    "#;

    fn sample_secret(scan_id: Uuid) -> SecretFinding {
        SecretFinding {
            id: Uuid::new_v4(),
            scan_id,
            asset_url: "https://example.test/app.js".into(),
            line: 3,
            column: 9,
            rule_id: "generic_secret_assignment".into(),
            provider: "generic".into(),
            description: "Hardcoded secret-like assignment".into(),
            severity: "high".into(),
            masked_value: "abcd…wxyz".into(),
            entropy: 4.2,
            is_real: Some(true),
            risk: 0.9,
            validated: None,
            context: Some("key = …".into()),
            discovered_at: Utc::now(),
            origin: ORIGIN_ARCHIVE.into(),
            archive_timestamp: Some("20240102030405".into()),
            original_url: Some("https://example.test/app.js".into()),
            exposure_class: EXPOSURE_CLASSES[2].into(),
            exposure_reason: "test reason".into(),
            validation_status: VALIDATION_STATUSES[0].into(),
            validation_detail: "test detail".into(),
        }
    }

    fn sample_asset(scan_id: Uuid) -> Asset {
        Asset {
            id: Uuid::new_v4(),
            scan_id,
            url: "https://example.test/app.js".into(),
            kind: AssetKind::JavaScript,
            content_type: Some("application/javascript".into()),
            status: Some(200),
            size: 1234,
            sha256: Some("deadbeef".into()),
            source: Some("test".into()),
            fetched_at: Utc::now(),
            origin: ORIGIN_ARCHIVE.into(),
            archive_timestamp: Some("20240102030405".into()),
        }
    }

    fn sample_endpoint(scan_id: Uuid) -> Endpoint {
        Endpoint {
            id: Uuid::new_v4(),
            scan_id,
            method: "POST".into(),
            url: "https://example.test/api/x".into(),
            normalized: "/api/x".into(),
            path_template: "/api/x".into(),
            params: vec![],
            source_asset: Some("arquivo:20240102030405".into()),
            origin: "arquivo".into(),
            archive_timestamp: Some("20240102030405".into()),
            inferred_from: Some(r#"[{"rule":"sibling-action"}]"#.into()),
            source_line: Some(3),
            context: Some("fetch('/api/x')".into()),
            role: "api".into(),
            sensitivity: 0.5,
            auth_required: Some(false),
            verify_safe: Some(true),
            priority: 0.7,
            confidence: 0.3,
            provider: "inferred:sibling-action".into(),
            discovered_at: Utc::now(),
        }
    }

    /// Hand-check the serialized finding against `schemas/report.v1.json`
    /// (secret items): required fields present, enums in vocabulary.
    fn assert_secret_json_valid(v: &serde_json::Value) {
        let obj = v.as_object().expect("secret must serialize as object");
        for field in [
            "origin",
            "archive_timestamp",
            "original_url",
            "exposure_class",
            "exposure_reason",
            "validation_status",
            "validation_detail",
        ] {
            assert!(obj.contains_key(field), "missing field {field}");
        }
        let origin = obj["origin"].as_str().expect("origin string");
        assert!(
            origin == ORIGIN_LIVE || origin == ORIGIN_ARCHIVE,
            "bad origin {origin}"
        );
        let exposure = obj["exposure_class"].as_str().expect("exposure string");
        assert!(
            EXPOSURE_CLASSES.contains(&exposure),
            "bad exposure_class {exposure}"
        );
        let validation = obj["validation_status"].as_str().expect("status string");
        assert!(
            VALIDATION_STATUSES.contains(&validation),
            "bad validation_status {validation}"
        );
    }

    #[test]
    fn old_schema_round_trip_and_pre_migration_row_reads() {
        // Build a v0.1.2-shaped DB file, insert rows with raw SQL (the
        // pre-migration shape), then reopen with the new code.
        let dir = std::env::temp_dir().join(format!("pscon-old-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("old.db");
        let scan_id = Uuid::new_v4();
        let old_secret_id = Uuid::new_v4();
        let old_asset_id = Uuid::new_v4();
        let old_endpoint_id = Uuid::new_v4();
        let ts = "2024-01-01T00:00:00+00:00";
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(OLD_SCHEMA).unwrap();
            conn.execute(
                "INSERT INTO scans (id, target, status, started_at, finished_at, summary_json)
                 VALUES (?1, 'https://example.test', 'completed', ?2, ?2, '{}')",
                params![scan_id.to_string(), ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO secrets (id, scan_id, asset_url, line, column, rule_id, provider,
                    description, severity, masked_value, entropy, is_real, risk, validated,
                    context, discovered_at)
                 VALUES (?1, ?2, 'https://example.test/old.js', 7, 2, 'generic_secret_assignment',
                    'generic', 'old finding', 'medium', 'old…alue', 3.5, 1, 0.5, NULL, NULL, ?3)",
                params![old_secret_id.to_string(), scan_id.to_string(), ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO assets (id, scan_id, url, kind, content_type, status, size,
                    sha256, source, fetched_at)
                 VALUES (?1, ?2, 'https://example.test/old.js', 'javascript', NULL, 200, 99,
                    NULL, NULL, ?3)",
                params![old_asset_id.to_string(), scan_id.to_string(), ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO endpoints (id, scan_id, method, url, normalized, path_template,
                    params_json, source_asset, source_line, context, role, sensitivity,
                    auth_required, verify_safe, priority, confidence, provider, discovered_at)
                 VALUES (?1, ?2, 'GET', 'https://example.test/api/old', '/api/old', '/api/old',
                    '[]', NULL, 1, NULL, 'api', 0.5, NULL, 1, 0.4, 0.9, 'heuristic', ?3)",
                params![old_endpoint_id.to_string(), scan_id.to_string(), ts],
            )
            .unwrap();
        }

        let store = Store::open(&db_path).expect("old DB must open with new code");

        // Pre-migration row: column defaults applied, no panic.
        let secrets = store.secrets_for_scan(scan_id).unwrap();
        assert_eq!(secrets.len(), 1);
        let old = &secrets[0];
        assert_eq!(old.id, old_secret_id);
        assert_eq!(old.origin, ORIGIN_LIVE);
        assert_eq!(old.archive_timestamp, None);
        assert_eq!(old.original_url, None);
        assert_eq!(old.exposure_class, EXPOSURE_UNKNOWN);
        assert_eq!(old.exposure_reason, "");
        assert_eq!(old.validation_status, VALIDATION_NOT_CHECKED);
        assert_eq!(old.validation_detail, "");
        assert_secret_json_valid(&serde_json::to_value(old).unwrap());

        let assets = store.assets_for_scan(scan_id).unwrap();
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].origin, ORIGIN_LIVE);
        assert_eq!(assets[0].archive_timestamp, None);

        let endpoints = store.endpoints_for_scan(scan_id).unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].id, old_endpoint_id);
        assert_eq!(endpoints[0].origin, ORIGIN_LIVE);
        assert_eq!(endpoints[0].archive_timestamp, None);
        assert_eq!(endpoints[0].inferred_from, None);

        // New-code round trip with every new field populated.
        let secret = sample_secret(scan_id);
        store.insert_secret(&secret).unwrap();
        let asset = sample_asset(scan_id);
        store.insert_asset(&asset).unwrap();
        let endpoint = sample_endpoint(scan_id);
        store.insert_endpoint(&endpoint).unwrap();
        let secrets = store.secrets_for_scan(scan_id).unwrap();
        let got = secrets
            .iter()
            .find(|s| s.id == secret.id)
            .expect("new secret round-trips");
        assert_eq!(got.origin, ORIGIN_ARCHIVE);
        assert_eq!(got.archive_timestamp.as_deref(), Some("20240102030405"));
        assert_eq!(
            got.original_url.as_deref(),
            Some("https://example.test/app.js")
        );
        assert_eq!(got.exposure_class, secret.exposure_class);
        assert_eq!(got.exposure_reason, "test reason");
        assert_eq!(got.validation_status, VALIDATION_STATUSES[0]);
        assert_eq!(got.validation_detail, "test detail");
        assert_secret_json_valid(&serde_json::to_value(got).unwrap());

        let assets = store.assets_for_scan(scan_id).unwrap();
        let got_asset = assets.iter().find(|a| a.id == asset.id).unwrap();
        assert_eq!(got_asset.origin, ORIGIN_ARCHIVE);
        assert_eq!(
            got_asset.archive_timestamp.as_deref(),
            Some("20240102030405")
        );

        let endpoints = store.endpoints_for_scan(scan_id).unwrap();
        let got_endpoint = endpoints
            .iter()
            .find(|e| e.id == endpoint.id)
            .expect("new endpoint round-trips");
        assert_eq!(got_endpoint.origin, "arquivo");
        assert_eq!(
            got_endpoint.archive_timestamp.as_deref(),
            Some("20240102030405")
        );
        assert_eq!(
            got_endpoint.inferred_from.as_deref(),
            endpoint.inferred_from.as_deref()
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn endpoint_provenance_round_trips_on_fresh_db() {
        let dir = std::env::temp_dir().join(format!("pscon-ep-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("ep.db")).unwrap();
        let scan = store.create_scan("https://example.test").unwrap();
        let endpoint = sample_endpoint(scan.id);
        store.insert_endpoint(&endpoint).unwrap();
        let got = store.endpoints_for_scan(scan.id).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, endpoint.id);
        assert_eq!(got[0].origin, "arquivo");
        assert_eq!(got[0].archive_timestamp.as_deref(), Some("20240102030405"));
        assert_eq!(got[0].inferred_from, endpoint.inferred_from);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_is_idempotent_across_reopens() {
        let dir = std::env::temp_dir().join(format!("pscon-idem-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("idem.db");
        for _ in 0..3 {
            let store = Store::open(&db_path).unwrap();
            let conn = store.conn.lock().unwrap();
            let cols = table_columns(&conn, "secrets").unwrap();
            for (name, _) in SECRETS_ADDITIONS {
                assert_eq!(
                    cols.iter().filter(|c| *c == name).count(),
                    1,
                    "column {name} exactly once"
                );
            }
            // busy_timeout is configured for concurrent TUI/CLI access.
            let busy: i64 = conn
                .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
                .unwrap();
            assert_eq!(busy, Store::BUSY_TIMEOUT_MS);
            drop(conn);
        }
        // Manual re-run of the migration body is also a no-op.
        let store = Store::open(&db_path).unwrap();
        store.migrate().unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_migration_leaves_database_usable_and_resumes() {
        // Simulate an interrupted migration: only the first secrets
        // addition is present. Reopening must add the rest and keep
        // pre-existing rows readable.
        let dir = std::env::temp_dir().join(format!("pscon-partial-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("partial.db");
        let scan_id = Uuid::new_v4();
        let ts = "2024-01-01T00:00:00+00:00";
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(OLD_SCHEMA).unwrap();
            conn.execute_batch(
                "ALTER TABLE secrets ADD COLUMN origin TEXT NOT NULL DEFAULT 'live';",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO scans (id, target, status, started_at, finished_at, summary_json)
                 VALUES (?1, 'https://example.test', 'completed', ?2, ?2, '{}')",
                params![scan_id.to_string(), ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO secrets (id, scan_id, asset_url, line, column, rule_id, provider,
                    description, severity, masked_value, entropy, is_real, risk, validated,
                    context, discovered_at)
                 VALUES (?1, ?2, 'https://example.test/p.js', 1, 1, 'r', 'p', 'd', 'low',
                    'm…sked', 1.0, NULL, 0.1, NULL, NULL, ?3)",
                params![Uuid::new_v4().to_string(), scan_id.to_string(), ts],
            )
            .unwrap();
        }
        let store = Store::open(&db_path).expect("partial DB must open");
        let secrets = store.secrets_for_scan(scan_id).unwrap();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].origin, ORIGIN_LIVE);
        assert_eq!(secrets[0].exposure_class, EXPOSURE_UNKNOWN);
        assert_eq!(secrets[0].validation_status, VALIDATION_NOT_CHECKED);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Old-format JSON (v0.1.2 keys only) deserializes with sane defaults,
    /// and re-serializes with every new field present.
    #[test]
    fn old_json_row_deserializes_with_defaults() {
        let json = format!(
            r#"{{"id":"{}","scan_id":"{}","asset_url":"https://example.test/x.js",
                "line":1,"column":1,"rule_id":"r","provider":"p","description":"d",
                "severity":"low","masked_value":"m…sked","entropy":1.0,"is_real":null,
                "risk":0.1,"validated":null,"context":null,
                "discovered_at":"2024-01-01T00:00:00Z"}}"#,
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let finding: SecretFinding = serde_json::from_str(&json).unwrap();
        assert_eq!(finding.origin, ORIGIN_LIVE);
        assert_eq!(finding.exposure_class, EXPOSURE_UNKNOWN);
        assert_eq!(finding.validation_status, VALIDATION_NOT_CHECKED);
        assert_eq!(finding.exposure_reason, "");
        assert_eq!(finding.validation_detail, "");
        assert_secret_json_valid(&serde_json::to_value(&finding).unwrap());

        let asset_json = format!(
            r#"{{"id":"{}","scan_id":"{}","url":"https://example.test/x.js",
                "kind":"java_script","content_type":null,"status":200,"size":5,
                "sha256":null,"source":null,"fetched_at":"2024-01-01T00:00:00Z"}}"#,
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let asset: Asset = serde_json::from_str(&asset_json).unwrap();
        assert_eq!(asset.origin, ORIGIN_LIVE);
        assert_eq!(asset.archive_timestamp, None);

        let endpoint_json = format!(
            r#"{{"id":"{}","scan_id":"{}","method":"GET","url":"https://example.test/api",
                "normalized":"/api","path_template":"/api","params":[],"source_asset":null,
                "source_line":null,"context":null,"role":"api","sensitivity":0.5,
                "auth_required":null,"verify_safe":null,"priority":0.4,"confidence":0.9,
                "provider":"heuristic","discovered_at":"2024-01-01T00:00:00Z"}}"#,
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let endpoint: Endpoint = serde_json::from_str(&endpoint_json).unwrap();
        assert_eq!(endpoint.origin, ORIGIN_LIVE);
        assert_eq!(endpoint.archive_timestamp, None);
        assert_eq!(endpoint.inferred_from, None);
    }

    #[test]
    fn concurrent_opens_of_same_file_both_succeed() {
        let dir = std::env::temp_dir().join(format!("pscon-conc-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("conc.db");
        let a = Store::open(&db_path).unwrap();
        let b = Store::open(&db_path).unwrap();
        let scan = a.create_scan("https://example.test").unwrap();
        b.insert_secret(&sample_secret(scan.id)).unwrap();
        assert_eq!(a.secrets_for_scan(scan.id).unwrap().len(), 1);
        drop(a);
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

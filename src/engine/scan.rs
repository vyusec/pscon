use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::core::{
    Asset, AssetKind, Config, Endpoint, EventBus, Notifier, ORIGIN_LIVE, ScanEvent, ScanRecord,
    ScanSnapshot, ScanStatus, Scope, SecretFinding, Store, Verification,
};
use anyhow::{Context, Result};
use futures_util::future::join_all;
use reqwest::Method;
use reqwest::header::{COOKIE, HeaderMap, HeaderName, HeaderValue};
use serde_json::json;
use tokio::sync::Semaphore;
use tracing::info;
use url::Url;
use uuid::Uuid;

use crate::engine::classify::{classify_content_type, is_static};
use crate::engine::decision::{
    DecisionEngine, EndpointTriage, SecretTriage, heuristic_endpoint, heuristic_secret,
};
use crate::engine::http::{Fetched, HttpClient};
use crate::engine::hunter;
use crate::engine::hunter::secrets::SecretCandidate;
use crate::engine::normalize::{Normalizer, is_page_url};
use crate::engine::parse::{self, Extracted};
use crate::engine::report;
use crate::engine::sources::{HistoricalSource, SourceSnapshot, enabled_sources_from_config};
use crate::engine::verifier;

#[derive(Clone)]
pub struct ScanOptions {
    pub crawl_depth: usize,
    pub max_pages: usize,
    pub max_assets: usize,
    pub max_model_endpoints: usize,
    pub max_model_secrets: usize,
    pub max_verify: usize,
    pub verify: bool,
    pub unsafe_verify: bool,
    pub decisions: bool,
    pub notify: bool,
    pub scope_file: Option<PathBuf>,
    pub headers: Vec<(String, String)>,
    pub cookie: Option<String>,
    /// Opt-in Wayback hunting for historical JS of this target.
    pub archive_enabled: bool,
    /// Opt-in Arquivo.pt hunting for historical JS of this target.
    pub arquivo_enabled: bool,
    /// Opt-in Common Crawl hunting for historical JS of this target.
    pub commoncrawl_enabled: bool,
    /// Per-source discovery pool size (per enabled historical source).
    /// Defaults to 2x the shared success cap so failed fetches (which do
    /// not consume the cap) can be replaced by alternates; see
    /// `ScanSession::hunt_historical`.
    pub archive_discovery_size: usize,
    /// Shared cap on historical JS snapshots *successfully fetched and
    /// hunted* per scan, across ALL enabled sources. Failed fetches do
    /// NOT consume this budget; see `ScanSession::hunt_historical`.
    pub archive_max_snapshots: usize,
    /// Test/integration seam: explicit historical-source list overriding
    /// the config-derived `enabled_sources` dispatch. `None` in
    /// production (sources are built from the `*_enabled` flags).
    pub historical_sources_override: Option<Vec<Arc<dyn HistoricalSource>>>,
    /// Also hunt PII in live + historical JS.
    pub scan_pii: bool,
    /// Opt-in live provider verification of classified credentials.
    pub verify_secrets: bool,
    /// Cap on live secret verifications per scan. Counts only candidates
    /// that are actually checkable (classified `live_checkable` AND a
    /// safe provider check exists); uncheckable or skipped candidates
    /// never consume the budget. Candidates are spent on in descending
    /// risk order (the list is risk-sorted before verification).
    pub max_secret_verifications: usize,
    /// Historical-JS selection strategy: "scored" (cross-source
    /// ranking, default) or "newest" (legacy per-source newest-first).
    /// Unknown values are treated as "scored" with a warning.
    pub historical_ranking: String,
    /// Max distinct digests retained per URL group during historical
    /// selection (1 = newest-only; default 2). Threaded through
    /// `discover_js` into provider selection and the cross-source merge.
    pub historical_versions_per_url: usize,
    /// Opt-in related-endpoint inference (Task 20). `false` (default)
    /// disables generation entirely; `max_inferred_endpoints` = 0
    /// also disables it regardless of this flag.
    pub infer_related_endpoints: bool,
    /// Cap on inferred endpoints stored per scan (Task 20).
    pub max_inferred_endpoints: usize,
}

impl std::fmt::Debug for ScanOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `historical_sources_override` holds trait objects (not Debug);
        // render their names instead.
        let override_names: Option<Vec<&'static str>> = self
            .historical_sources_override
            .as_ref()
            .map(|list| list.iter().map(|s| s.name()).collect());
        f.debug_struct("ScanOptions")
            .field("crawl_depth", &self.crawl_depth)
            .field("max_pages", &self.max_pages)
            .field("max_assets", &self.max_assets)
            .field("max_model_endpoints", &self.max_model_endpoints)
            .field("max_model_secrets", &self.max_model_secrets)
            .field("max_verify", &self.max_verify)
            .field("verify", &self.verify)
            .field("unsafe_verify", &self.unsafe_verify)
            .field("decisions", &self.decisions)
            .field("notify", &self.notify)
            .field("scope_file", &self.scope_file)
            .field("headers", &self.headers)
            .field("cookie", &self.cookie)
            .field("archive_enabled", &self.archive_enabled)
            .field("arquivo_enabled", &self.arquivo_enabled)
            .field("commoncrawl_enabled", &self.commoncrawl_enabled)
            .field("archive_discovery_size", &self.archive_discovery_size)
            .field("archive_max_snapshots", &self.archive_max_snapshots)
            .field("historical_sources_override", &override_names)
            .field("scan_pii", &self.scan_pii)
            .field("verify_secrets", &self.verify_secrets)
            .field("max_secret_verifications", &self.max_secret_verifications)
            .field("historical_ranking", &self.historical_ranking)
            .field(
                "historical_versions_per_url",
                &self.historical_versions_per_url,
            )
            .field("infer_related_endpoints", &self.infer_related_endpoints)
            .field("max_inferred_endpoints", &self.max_inferred_endpoints)
            .finish()
    }
}

impl ScanOptions {
    pub fn from_config(config: &Config) -> Self {
        Self {
            crawl_depth: config.recon.crawl_depth,
            max_pages: config.recon.max_pages,
            max_assets: config.recon.max_assets,
            max_model_endpoints: 150,
            max_model_secrets: 50,
            max_verify: 200,
            verify: config.recon.verify,
            unsafe_verify: false,
            decisions: config.decisions.enabled,
            notify: true,
            scope_file: config.scope.file.clone(),
            headers: Vec::new(),
            cookie: None,
            archive_enabled: config.recon.archive_enabled,
            arquivo_enabled: config.recon.arquivo_enabled,
            commoncrawl_enabled: config.recon.commoncrawl_enabled,
            // Discover a wider-than-cap pool so failed fetches (which do
            // not consume the success cap) can be replaced by alternates.
            archive_discovery_size: config
                .recon
                .archive_max_snapshots
                .saturating_mul(2)
                .max(config.recon.archive_max_snapshots)
                .max(1),
            archive_max_snapshots: config.recon.archive_max_snapshots,
            historical_sources_override: None,
            scan_pii: config.recon.scan_pii,
            verify_secrets: config.recon.verify_secrets,
            max_secret_verifications: config.recon.max_secret_verifications,
            historical_ranking: config.recon.historical_ranking.clone(),
            historical_versions_per_url: config.recon.historical_versions_per_url,
            infer_related_endpoints: config.recon.infer_related_endpoints,
            max_inferred_endpoints: config.recon.max_inferred_endpoints,
        }
    }
}

/// Bounded concurrency for live secret verification. Provider identity
/// checks are cheap read-only GETs; a small fixed fan-out keeps total
/// wall-clock bounded without hammering providers. The cap is applied
/// by *selection* (top-N checkable in risk order), not by completion
/// order, so concurrency cannot change which candidates get verified.
const SECRET_VERIFY_CONCURRENCY: usize = 4;

/// Per-snapshot wall-clock bound for one historical replay fetch. The
/// source client's own request timeout also applies; this bounds the
/// whole `fetch_text` future (including stream reads) so one stuck
/// snapshot cannot stall the historical phase indefinitely.
const ARCHIVE_SNAPSHOT_FETCH_TIMEOUT_SECS: u64 = 60;

/// Dedupe key for a secret candidate within one scan. `asset_url` is the
/// file the text came from (live final URL, or the *original* URL for
/// historical snapshots — deliberately NOT the replay URL, so the same file
/// discovered at two timestamps with identical content is one finding,
/// while live vs each historical source remain distinct findings via
/// `origin` (the origin string distinguishes sources).
fn secret_dedupe_key(candidate: &SecretCandidate, asset_url: &str, origin: &str) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        candidate.rule_id, candidate.masked_value, candidate.line, asset_url, origin
    )
}

/// Historical findings dedupe on the cache-buster-stripped group key so
/// query variants of one file (`app.js?v=1` vs `app.js?v=2`) collapse
/// to a single finding.
fn historical_dedupe_key(candidate: &SecretCandidate, asset_url: &str, origin: &str) -> String {
    let group = crate::engine::sources::rank::group_key(asset_url);
    format!(
        "{}:{}:{}:{}:{}",
        candidate.rule_id, candidate.masked_value, candidate.line, group, origin
    )
}

/// Candidate is eligible for the live-verify budget: it was classified
/// `live_checkable` (so a provider check is safe to attempt) AND a safe
/// check exists for its rule. Uncheckable candidates (client-safe, PII,
/// placeholders, rules without a provider endpoint) never consume the
/// `max_secret_verifications` budget.
/// Rules with a safe read-only provider identity check in
/// `verifier::validate_live` (network-verifiable). Kept in sync with
/// `validate_live_with`'s match arms; `verifier.rs` should expose this
/// natively (see task summary — interface need). Rules classified
/// `live_checkable` but absent here (e.g. AWS access-key id alone, DB
/// URLs, private keys, likely-credential generics) have no safe live
/// probe and must not consume the verification budget.
fn has_safe_live_check(candidate: &SecretCandidate) -> bool {
    matches!(
        candidate.rule_id.as_str(),
        "github_pat"
            | "github_fine_grained"
            | "github_oauth"
            | "stripe_secret"
            | "stripe_restricted"
            | "slack_token"
            | "openai_key"
            | "sendgrid_key"
            | "discord_webhook"
    )
}

fn is_live_checkable(
    candidate: &SecretCandidate,
    classification: &verifier::Classification,
) -> bool {
    classification.live_checkable && has_safe_live_check(candidate)
}

/// Select the findings `verify_secrets_live` will spend budget on.
///
/// Ordering is deterministic: descending risk, ties broken by
/// (`rule_id`, `asset_url`, `line`, `masked_value`) — so the cap always
/// spends on highest-risk first and the selection (not just the order)
/// is reproducible. Only checkable findings (classification says
/// `live_checkable` and a safe provider check exists) are selected, up
/// to `cap`; everything else is skipped without consuming budget.
fn select_live_verify_targets(
    secrets: &[SecretFinding],
    raws: &HashMap<String, SecretCandidate>,
    cap: usize,
) -> Vec<usize> {
    let mut idx: Vec<usize> = secrets
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            if s.validation_status != "pending" {
                return None;
            }
            let raw = lookup_raw_candidate(raws, s)?;
            let classification = verifier::classify(&raw);
            if !is_live_checkable(&raw, &classification) {
                return None;
            }
            Some(i)
        })
        .collect();
    idx.sort_by(|&a, &b| {
        let (sa, sb) = (&secrets[a], &secrets[b]);
        sb.risk
            .total_cmp(&sa.risk)
            .then_with(|| sa.rule_id.cmp(&sb.rule_id))
            .then_with(|| sa.asset_url.cmp(&sb.asset_url))
            .then_with(|| sa.line.cmp(&sb.line))
            .then_with(|| sa.masked_value.cmp(&sb.masked_value))
            .then_with(|| sa.id.cmp(&sb.id))
    });
    idx.truncate(cap.max(1));
    idx
}

/// Find the in-memory raw candidate matching a finding, preferring the
/// exact dedupe key (rule+masked+line+asset+origin) and falling back to
/// the first (deterministically ordered) rule+masked match. The two
/// origins of the same file keep distinct raw values only if they
/// differ; identical content yields identical candidates, so the
/// fallback is safe for the actual live check.
fn lookup_raw_candidate(
    raws: &HashMap<String, SecretCandidate>,
    secret: &SecretFinding,
) -> Option<SecretCandidate> {
    let exact = format!(
        "{}:{}:{}:{}:{}",
        secret.rule_id, secret.masked_value, secret.line, secret.asset_url, secret.origin
    );
    if let Some(c) = raws.get(&exact) {
        return Some(c.clone());
    }
    let mut matches: Vec<&SecretCandidate> = raws
        .values()
        .filter(|c| c.rule_id == secret.rule_id && c.masked_value == secret.masked_value)
        .collect();
    matches.sort_by(|a, b| {
        a.raw_value
            .cmp(&b.raw_value)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
    });
    matches.first().map(|c| (*c).clone())
}

/// Provenance of hunted text: `live` content passes `None`; historical
/// content passes the source origin plus capture timestamp and original
/// URL. The origin string distinguishes sources in dedupe keys and
/// findings (archive vs arquivo vs commoncrawl stay separate).
#[derive(Debug, Clone, Copy)]
struct HistoricalProvenance<'a> {
    origin: &'a str,
    timestamp: &'a str,
    original_url: &'a str,
}

/// Whether a historical snapshot's *original* URL is in scope. Checked
/// before `fetch_text` is ever called: an out-of-scope original must
/// never be fetched via the source's replay mechanism.
fn snapshot_in_scope(scope: &Scope, snap: &SourceSnapshot) -> bool {
    Url::parse(&snap.original_url)
        .map(|u| scope.is_allowed(&u))
        .unwrap_or(false)
}

/// Cheap JS-signal heuristic over the first 4 KiB: enough to rescue
/// parseable-but-OXC-rejected dialects (loose scripts) while still
/// rejecting prose/markup fragments in the historical content gate.
fn looks_like_js(text: &str) -> bool {
    let head: String = text.chars().take(4096).collect();
    const SIGNALS: &[&str] = &[
        "function",
        "var ",
        "let ",
        "const ",
        "=>",
        "import ",
        "export ",
        "window.",
        "document.",
        "return ",
    ];
    SIGNALS.iter().filter(|s| head.contains(**s)).count() >= 2 || head.contains(';')
}

/// Fairness floor for the scored historical fetch order: take each
/// contributing source's best (first in rank order) remaining
/// candidate — in `SOURCE_PRIORITY` order — before the rest, in
/// global rank order. Guarantees every source that produced
/// in-scope candidates gets at least one fetch attempt before any
/// source's tail fills the shared cap; a rejected head costs
/// nothing (Task 7) and the next candidate simply moves up.
fn fairness_interleave(
    ranked: Vec<crate::engine::sources::rank::Candidate>,
) -> Vec<crate::engine::sources::rank::Candidate> {
    use crate::engine::sources::rank::SOURCE_PRIORITY;
    let prio = |s: &'static str| {
        SOURCE_PRIORITY
            .iter()
            .position(|p| *p == s)
            .unwrap_or(usize::MAX)
    };
    // Index of each source's first (best) candidate in rank order.
    let mut head_idx: Vec<usize> = Vec::new();
    for (i, c) in ranked.iter().enumerate() {
        if !head_idx.iter().any(|&j| ranked[j].source == c.source) {
            head_idx.push(i);
        }
    }
    head_idx.sort_by_key(|&i| prio(ranked[i].source));
    let head_set: std::collections::HashSet<usize> = head_idx.iter().copied().collect();
    let mut out: Vec<crate::engine::sources::rank::Candidate> =
        head_idx.into_iter().map(|i| ranked[i].clone()).collect();
    for (i, c) in ranked.into_iter().enumerate() {
        if !head_set.contains(&i) {
            out.push(c);
        }
    }
    out
}

pub struct ScanEngine {
    config: Config,
    store: Store,
    events: EventBus,
    notifier: Notifier,
}

impl ScanEngine {
    pub fn new(config: Config, store: Store, events: EventBus) -> Self {
        let notifier = Notifier::new(config.notify.clone());
        Self {
            config,
            store,
            events,
            notifier,
        }
    }

    pub async fn run(&self, target: Url, options: ScanOptions) -> Result<ScanRecord> {
        let mut session = self.session(target.clone(), options.clone()).await?;
        let scan_id = session.scan_id;
        let result = async {
            let fetched = session
                .http
                .fetch(&target, Method::GET, Some(session.request_headers()), None)
                .await
                .with_context(|| format!("fetching target {target}"))?;
            let kind =
                classify_content_type(fetched.content_type.as_deref(), Some(&fetched.final_url));
            if kind == AssetKind::Html {
                session.ingest_html(
                    &fetched.final_url,
                    &fetched.text(),
                    Some(fetched.final_url.to_string()),
                );
            } else {
                session.ingest_text(
                    &fetched.final_url,
                    kind,
                    &fetched.text(),
                    Some(fetched.final_url.to_string()),
                );
            }
            session.enqueue_well_known();
            session.enqueue_page_links(0);
            session.drain_pages().await?;
            session.drain_assets().await?;
            session.hunt_historical().await;
            session.finalize().await
        }
        .await;
        if let Err(err) = &result {
            self.mark_failed(scan_id, err);
        }
        result
    }

    pub async fn run_snapshot(
        &self,
        snapshot: ScanSnapshot,
        options: ScanOptions,
    ) -> Result<ScanRecord> {
        let target = Url::parse(&snapshot.page_url)
            .or_else(|_| Url::parse(&snapshot.target))
            .context("snapshot has no valid target URL")?;
        let mut session = self.session(target.clone(), options.clone()).await?;
        let scan_id = session.scan_id;
        let result = async {
            if let Some(html) = &snapshot.html {
                session.ingest_html(&target, html, Some("extension snapshot".into()));
            }
            for script in &snapshot.inline_scripts {
                session.ingest_text(
                    &target,
                    AssetKind::JavaScript,
                    script,
                    Some("inline script".into()),
                );
            }
            for resource in &snapshot.resources {
                if let Ok(url) = Url::parse(&resource.url) {
                    if let Some(inline) = &resource.inline {
                        let kind = AssetKind::parse(&resource.kind);
                        session.ingest_text(
                            &url,
                            kind,
                            inline,
                            Some("extension inline resource".into()),
                        );
                    } else {
                        let kind = AssetKind::parse(&resource.kind);
                        session.enqueue_asset(url, kind, Some("extension resource".into()));
                    }
                }
            }
            for request in &snapshot.network {
                if let Ok(url) = Url::parse(&request.url) {
                    session.add_endpoint(
                        &url,
                        &request.method,
                        Some("browser network".into()),
                        None,
                    );
                }
            }
            session.enqueue_well_known();
            session.enqueue_page_links(0);
            session.drain_pages().await?;
            session.drain_assets().await?;
            session.hunt_historical().await;
            session.finalize().await
        }
        .await;
        if let Err(err) = &result {
            self.mark_failed(scan_id, err);
        }
        result
    }

    fn mark_failed(&self, scan_id: Uuid, err: &anyhow::Error) {
        let summary = self.store.count_for_scan(scan_id).unwrap_or_default();
        let _ = self
            .store
            .finish_scan(scan_id, ScanStatus::Failed, &summary);
        self.events.scan(ScanEvent::Failed {
            scan_id,
            error: err.to_string(),
        });
    }

    async fn session(&self, target: Url, options: ScanOptions) -> Result<ScanSession> {
        let scope = match options.scope_file.as_deref() {
            Some(path) if path.exists() => Scope::from_file(path, &target)?,
            _ => Scope::from_target(&target),
        };
        let scope = Arc::new(scope);
        let http = Arc::new(HttpClient::new(self.config.clone(), scope.clone())?);
        let mut decision_config = self.config.decisions.clone();
        if !options.decisions {
            decision_config.enabled = false;
        }
        let decisions = Arc::new(DecisionEngine::new(decision_config, self.store.clone()).await?);
        let scan = self.store.create_scan(target.as_str())?;
        self.events.scan(ScanEvent::Started {
            scan_id: scan.id,
            target: target.to_string(),
        });
        self.events.scan(ScanEvent::Stage {
            scan_id: scan.id,
            stage: "init".into(),
            message: format!("starting scan of {target}"),
            progress: 0.0,
        });
        Ok(ScanSession {
            scan_id: scan.id,
            target,
            scope,
            http,
            decisions,
            notifier: self.notifier.clone(),
            store: self.store.clone(),
            events: self.events.clone(),
            config: self.config.clone(),
            options,
            pages: VecDeque::new(),
            assets: VecDeque::new(),
            seen_assets: HashSet::new(),
            seen_pages: HashSet::new(),
            endpoints: HashMap::new(),
            secrets: HashMap::new(),
            raw_secrets: HashMap::new(),
            asset_count: 0,
            page_count: 0,
            started: Instant::now(),
        })
    }
}

#[derive(Clone)]
struct PendingAsset {
    url: Url,
    kind: AssetKind,
    source: Option<String>,
    inline: Option<String>,
}

struct ScanSession {
    scan_id: Uuid,
    target: Url,
    scope: Arc<Scope>,
    http: Arc<HttpClient>,
    decisions: Arc<DecisionEngine>,
    notifier: Notifier,
    store: Store,
    events: EventBus,
    config: Config,
    options: ScanOptions,
    pages: VecDeque<(Url, usize)>,
    assets: VecDeque<PendingAsset>,
    seen_assets: HashSet<String>,
    seen_pages: HashSet<String>,
    endpoints: HashMap<String, Endpoint>,
    secrets: HashMap<String, SecretFinding>,
    /// Raw matched values keyed like `secrets`, held in memory only so the
    /// opt-in live verifier can use them. Never written to storage/reports.
    raw_secrets: HashMap<String, SecretCandidate>,
    asset_count: usize,
    page_count: usize,
    started: Instant,
}

impl ScanSession {
    fn request_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in &self.options.headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.insert(name, value);
            }
        }
        if let Some(cookie) = &self.options.cookie
            && let Ok(value) = HeaderValue::from_str(cookie)
        {
            headers.insert(COOKIE, value);
        }
        headers
    }

    fn ingest_html(&mut self, base: &Url, html: &str, source: Option<String>) {
        self.ingest_html_origin(base, html, source, None);
    }

    /// HTML ingest with an explicit origin. Live pages pass `None`;
    /// historical content is never fed as HTML today, but the origin is
    /// threaded so inline `<script>` hunting keeps the caller's origin
    /// instead of silently becoming "live".
    fn ingest_html_origin(
        &mut self,
        base: &Url,
        html: &str,
        source: Option<String>,
        provenance: Option<HistoricalProvenance<'_>>,
    ) {
        self.seen_pages.insert(base.to_string());
        let extracted = parse::html::parse(html, base);
        self.process_extracted_origin(extracted, base, source.clone(), provenance);
        let (origin, archive_timestamp) = match provenance {
            Some(p) => (p.origin, Some(p.timestamp.to_string())),
            None => (ORIGIN_LIVE, None),
        };
        self.add_endpoint_with_context(
            base,
            "GET",
            source,
            Some("page".into()),
            None,
            origin,
            archive_timestamp,
        );
    }

    fn ingest_text(&mut self, base: &Url, kind: AssetKind, text: &str, source: Option<String>) {
        self.ingest_text_origin(base, kind, text, source, None);
    }

    /// Like `ingest_text` but tags findings/assets with historical
    /// provenance when `provenance` is `Some(..)`.
    fn ingest_text_origin(
        &mut self,
        base: &Url,
        kind: AssetKind,
        text: &str,
        source: Option<String>,
        provenance: Option<HistoricalProvenance<'_>>,
    ) {
        let extracted = parse::parse(kind, text, base);
        let is_source_map = kind == AssetKind::SourceMap;
        // Source-map embedded sources are hunted as JS text below; the
        // map blob itself is never hunted directly (VLQ noise + duplicated
        // minified content). process_extracted would also re-ingest them
        // as inline scripts under the map base — that path is suppressed
        // for source maps so hunting happens exactly once, here.
        let hunt_extracted = if is_source_map {
            let mut stripped = extracted.clone();
            stripped.inline_scripts.clear();
            stripped
        } else {
            extracted.clone()
        };
        self.process_extracted_origin(hunt_extracted, base, source.clone(), provenance);
        if is_source_map {
            self.hunt_source_map_contents(&extracted, base, provenance);
        } else if Self::is_huntable_text_kind(kind) {
            self.scan_secrets_origin(base, text, provenance);
        }
    }

    fn process_extracted_origin(
        &mut self,
        extracted: Extracted,
        base: &Url,
        source: Option<String>,
        provenance: Option<HistoricalProvenance<'_>>,
    ) {
        for asset in extracted.assets {
            if let Ok(url) = Url::parse(&asset.url) {
                self.enqueue_asset(url, asset.kind, source.clone());
            }
        }
        for endpoint in extracted.endpoints {
            if let Ok(url) = self.resolve(&endpoint.url, base) {
                let method = endpoint.method.as_deref().unwrap_or("GET");
                let (origin, archive_timestamp) = match provenance {
                    Some(p) => (p.origin, Some(p.timestamp.to_string())),
                    None => (ORIGIN_LIVE, None),
                };
                self.add_endpoint_with_context(
                    &url,
                    method,
                    source.clone(),
                    endpoint.context.clone(),
                    endpoint.source_line,
                    origin,
                    archive_timestamp,
                );
            }
        }
        for map in extracted.source_map_urls {
            if !self.config.recon.fetch_source_maps {
                continue;
            }
            if let Ok(url) = self.resolve(&map, base) {
                self.enqueue_asset(url, AssetKind::SourceMap, source.clone());
            }
        }
        for script in extracted.inline_scripts {
            if script.len() <= self.config.general.max_body_bytes {
                self.ingest_text_origin(
                    base,
                    AssetKind::JavaScript,
                    &script,
                    source.clone(),
                    provenance,
                );
            }
        }
        for _comment in extracted.comments {
            // Comments are already scanned by the raw extractor. Keeping this loop
            // makes the intent explicit for future comment-specific rules.
        }
    }

    fn resolve(&self, raw: &str, base: &Url) -> Result<Url> {
        if raw.starts_with("http://")
            || raw.starts_with("https://")
            || raw.starts_with("ws://")
            || raw.starts_with("wss://")
        {
            Ok(Url::parse(raw)?)
        } else {
            Ok(base.join(raw)?)
        }
    }

    fn enqueue_well_known(&mut self) {
        for path in [
            "/robots.txt",
            "/sitemap.xml",
            "/.well-known/security.txt",
            "/manifest.json",
            "/asset-manifest.json",
            "/webpack-manifest.json",
        ] {
            if let Ok(url) = self.target.join(path) {
                let kind = crate::engine::classify::classify_url(&url);
                self.enqueue_asset(url, kind, Some("well-known".into()));
            }
        }
    }

    fn enqueue_asset(&mut self, url: Url, kind: AssetKind, source: Option<String>) {
        if self.asset_count >= self.options.max_assets {
            return;
        }
        if !self.scope.is_allowed(&url) {
            return;
        }
        let key = url.to_string();
        if !self.seen_assets.insert(key) {
            return;
        }
        self.assets.push_back(PendingAsset {
            url,
            kind,
            source,
            inline: None,
        });
    }

    fn add_endpoint(
        &mut self,
        url: &Url,
        method: &str,
        source: Option<String>,
        context: Option<String>,
    ) {
        self.add_endpoint_with_context(url, method, source, context, None, ORIGIN_LIVE, None);
    }

    #[allow(clippy::too_many_arguments)]
    fn add_endpoint_with_context(
        &mut self,
        url: &Url,
        method: &str,
        source: Option<String>,
        context: Option<String>,
        line: Option<u32>,
        origin: &str,
        archive_timestamp: Option<String>,
    ) {
        self.add_endpoint_provenance(
            url,
            method,
            source,
            context,
            line,
            origin,
            archive_timestamp,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn add_endpoint_provenance(
        &mut self,
        url: &Url,
        method: &str,
        source: Option<String>,
        context: Option<String>,
        line: Option<u32>,
        origin: &str,
        archive_timestamp: Option<String>,
    ) {
        let normalizer = Normalizer::new(self.target.clone(), (*self.scope).clone());
        let raw = crate::engine::parse::ExtractedEndpoint {
            url: url.to_string(),
            method: Some(method.to_ascii_uppercase()),
            source_line: line,
            context: context.clone(),
        };
        let Some(normalized) = normalizer.normalize_endpoint(&raw, source.clone()) else {
            return;
        };
        // Provenance-scoped dedupe key: live vs historical captures of
        // the same endpoint (and distinct archive timestamps) coexist
        // as separate rows instead of silently collapsing.
        let ts_scope = archive_timestamp.as_deref().unwrap_or("");
        let key = format!(
            "{} {} {} {}",
            normalized.method, normalized.normalized, origin, ts_scope
        );
        if self.endpoints.contains_key(&key) {
            return;
        }
        let generic_context = normalized
            .context
            .as_deref()
            .map(|ctx| {
                ctx.contains("fetch")
                    || ctx.contains("axios")
                    || ctx.contains(".open")
                    || ctx.contains("sendBeacon")
                    || ctx.is_empty()
            })
            .unwrap_or(true);
        if normalized.method == "GET" && generic_context {
            let has_other_method = ["POST", "PUT", "PATCH", "DELETE"].iter().any(|method| {
                self.endpoints.contains_key(&format!(
                    "{} {} {} {}",
                    method, normalized.normalized, origin, ts_scope
                ))
            });
            if has_other_method {
                return;
            }
        }
        if normalized.method != "GET" {
            let get_key = format!("GET {} {} {}", normalized.normalized, origin, ts_scope);
            let remove_generic_get = self
                .endpoints
                .get(&get_key)
                .map(|existing| {
                    existing
                        .context
                        .as_deref()
                        .map(|ctx| {
                            ctx.contains("fetch")
                                || ctx.contains("axios")
                                || ctx.contains(".open")
                                || ctx.contains("sendBeacon")
                                || ctx.is_empty()
                        })
                        .unwrap_or(true)
                })
                .unwrap_or(false);
            if remove_generic_get {
                self.endpoints.remove(&get_key);
            }
        }
        let heuristic = heuristic_endpoint(&normalized.url, &normalized.method);
        let endpoint = Endpoint {
            id: Uuid::new_v4(),
            scan_id: self.scan_id,
            method: normalized.method,
            url: normalized.url,
            normalized: normalized.normalized,
            path_template: normalized.path_template,
            params: normalized.params,
            source_asset: source,
            origin: origin.to_string(),
            archive_timestamp,
            inferred_from: None,
            source_line: normalized.source_line,
            context: normalized.context,
            role: heuristic.role,
            sensitivity: heuristic.sensitivity,
            auth_required: heuristic.auth_required,
            verify_safe: heuristic.verify_safe,
            priority: heuristic.priority,
            confidence: heuristic.confidence,
            provider: heuristic.provider,
            discovered_at: chrono::Utc::now(),
        };
        self.endpoints.insert(key, endpoint);
    }

    /// Whether this kind's text is hunted for secrets/PII. Only script-like
    /// text is hunted: JavaScript, JSON, GraphQL. Source maps are NOT
    /// hunted as a whole-map blob (see `ingest_text_origin`); their
    /// embedded `sourcesContent` is hunted separately as JavaScript.
    fn is_huntable_text_kind(kind: AssetKind) -> bool {
        matches!(
            kind,
            AssetKind::JavaScript | AssetKind::Json | AssetKind::GraphQl
        )
    }

    /// Hunt one map's embedded `sourcesContent`: each embedded source is
    /// original JS from the same in-scope host tree as the map itself, so
    /// it is hunted as JavaScript under the map's asset URL and origin.
    /// Findings keep the map's `asset_url` (the unit that was fetched) and
    /// carry the map's origin (live or the historical source).
    fn hunt_source_map_contents(
        &mut self,
        extracted: &Extracted,
        base: &Url,
        provenance: Option<HistoricalProvenance<'_>>,
    ) {
        let asset_url = base.to_string();
        for (i, content) in extracted.inline_scripts.iter().enumerate() {
            if content.trim().is_empty() {
                continue;
            }
            // Attribute to the map asset with a stable line offset so the
            // same embedded source reported twice dedupes; scanner line
            // numbers are relative to the embedded source, which is the
            // useful location for a source-map finding.
            let _ = i;
            self.scan_secrets_origin_text(&asset_url, content, provenance);
        }
    }

    fn scan_secrets_origin(
        &mut self,
        base: &Url,
        text: &str,
        provenance: Option<HistoricalProvenance<'_>>,
    ) {
        let asset_url = base.to_string();
        self.scan_secrets_origin_text(&asset_url, text, provenance);
    }

    fn scan_secrets_origin_text(
        &mut self,
        asset_url: &str,
        text: &str,
        provenance: Option<HistoricalProvenance<'_>>,
    ) {
        if !self.config.recon.scan_secrets && !self.options.scan_pii {
            return;
        }
        let candidates = hunter::hunt_with(
            text,
            asset_url,
            self.config.recon.scan_secrets,
            self.options.scan_pii,
        );
        for candidate in candidates {
            // Age discount (historical only): captured year read
            // before `provenance` is matched below. Live findings
            // (None) are never discounted.
            let capture_age_years = provenance.map(|prov| {
                crate::engine::archive::current_year().saturating_sub(
                    prov.timestamp
                        .get(..4)
                        .and_then(|y| y.parse::<u32>().ok())
                        .unwrap_or(crate::engine::archive::current_year()),
                )
            });
            let (origin, archive_ts, original_url) = match provenance {
                Some(prov) => (
                    prov.origin.to_string(),
                    Some(prov.timestamp.to_string()),
                    Some(prov.original_url.to_string()),
                ),
                None => ("live".to_string(), None, None),
            };
            let key = if provenance.is_some() {
                historical_dedupe_key(&candidate, asset_url, &origin)
            } else {
                secret_dedupe_key(&candidate, asset_url, &origin)
            };
            if self.secrets.contains_key(&key) {
                continue;
            }
            let classification = verifier::classify(&candidate);
            let heuristic = heuristic_secret(&candidate.severity, candidate.entropy);
            let mut adjusted_risk =
                verifier::adjusted_risk(heuristic.risk, &classification).clamp(0.0, 1.0);
            if let Some(age_years) = capture_age_years {
                // A credential in a 10-year-old capture is far less
                // likely live than the same string in current code.
                adjusted_risk = (adjusted_risk / (1.0 + 0.15 * age_years as f32)).clamp(0.0, 1.0);
            }
            let is_real = if classification.class == verifier::CLASS_PLACEHOLDER {
                Some(false)
            } else {
                heuristic.is_real
            };
            let finding = SecretFinding {
                id: Uuid::new_v4(),
                scan_id: self.scan_id,
                asset_url: asset_url.to_string(),
                line: candidate.line,
                column: candidate.column,
                rule_id: candidate.rule_id.clone(),
                provider: candidate.provider.clone(),
                description: candidate.description.clone(),
                severity: candidate.severity.clone(),
                masked_value: candidate.masked_value.clone(),
                entropy: candidate.entropy,
                is_real,
                risk: adjusted_risk,
                validated: None,
                context: Some(candidate.context.clone()),
                discovered_at: chrono::Utc::now(),
                origin,
                archive_timestamp: archive_ts,
                original_url,
                exposure_class: classification.class.clone(),
                exposure_reason: classification.reason.clone(),
                validation_status: if classification.live_checkable && self.options.verify_secrets {
                    "pending".into()
                } else if classification.live_checkable {
                    "not_checked".into()
                } else {
                    // Never sent to a provider: client-safe/public/placeholder/PII.
                    "skipped_client_safe".into()
                },
                validation_detail: String::new(),
            };
            self.raw_secrets.insert(key.clone(), candidate);
            self.secrets.insert(key, finding);
        }
    }

    /// Opt-in historical hunting (legacy newest-first, per-source
    /// sequential): discover captured JS for the target host across
    /// every enabled source (archive / arquivo / commoncrawl, in that
    /// order), fetch newest snapshot per unique file, hunt
    /// secrets+PII in it. Findings are tagged with the source origin +
    /// timestamp + original URL. A per-source failure is logged and
    /// hunting continues with the remaining sources; nothing here is
    /// fatal to the scan.
    ///
    /// Cap semantics: `archive_max_snapshots` is a SHARED success cap
    /// across all sources - it counts snapshots *successfully fetched
    /// and hunted*, whichever source they came from. Failed fetches do
    /// not consume the budget. Discovery therefore asks each source for
    /// a wider pool (`archive_discovery_size`, default 2x the cap) so a
    /// failure can be replaced by the next-oldest alternate snapshot;
    /// once the shared success cap is reached no further snapshots are
    /// fetched and remaining sources are not even queried. Fetches run
    /// concurrently bounded by the configured asset concurrency
    /// (`general.concurrency`), same as live asset fetching, and each
    /// snapshot fetch has its own wall-clock timeout.
    ///
    /// Termination guard: each source's pool is finite (at most
    /// `archive_discovery_size` attempts per source), so permanently
    /// failing sources cannot loop.
    /// Legacy per-source sequential behavior, preserved for the
    /// `historical_ranking = "newest"` rollback switch (Task 15).
    /// Legacy dispatch order is preserved (sources queried and
    /// fetched one at a time, in order), but discovery is the scored
    /// selection (`historical_versions_per_url` applies), and the
    /// shared payload gate plus cap-on-success accounting apply
    /// exactly as in the scored path.
    async fn hunt_historical_legacy(&mut self) {
        let sources = match &self.options.historical_sources_override {
            Some(list) => list.clone(),
            None => enabled_sources_from_config(&self.options, &self.config),
        };
        if sources.is_empty() {
            return;
        }
        let cap = self.options.archive_max_snapshots.max(1);
        let discovery = self.options.archive_discovery_size.max(cap).max(1);
        let concurrency = self.config.general.concurrency.max(1);
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let mut hunted = 0usize;
        for source in &sources {
            if hunted >= cap {
                break;
            }
            let name = source.name();
            self.emit_stage(
                "historical",
                format!("querying {name} for captured JS of {}", self.target),
                0.70,
            );
            let snaps = match source
                .discover_js(
                    &self.target,
                    discovery,
                    self.config.recon.archive_from_year,
                    self.config.recon.archive_to_year,
                    self.options.historical_versions_per_url,
                )
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    self.log(
                        "warn",
                        format!("{name} discovery failed for {}: {err}", self.target),
                    );
                    continue;
                }
            };
            if snaps.is_empty() {
                self.log(
                    "info",
                    format!("no captured JS snapshots from {name} for {}", self.target),
                );
                continue;
            }
            // Scope filter BEFORE any fetch: out-of-scope originals are
            // dropped from the pool here, so their replay URLs are never
            // requested. (record_historical_snapshot re-checks defensively.)
            let mut pending: Vec<Arc<SourceSnapshot>> = snaps
                .into_iter()
                .filter(|s| snapshot_in_scope(&self.scope, s))
                .map(Arc::new)
                .collect();
            if pending.is_empty() {
                continue;
            }
            // Newest-first is preserved by discover_js; keep that order so
            // the shared success cap also prefers the newest snapshots.
            while hunted < cap && !pending.is_empty() {
                let batch_size = concurrency.min(pending.len());
                let mut batch: Vec<Arc<SourceSnapshot>> = pending.drain(..batch_size).collect();
                let mut futures = Vec::new();
                for snap in batch.drain(..) {
                    let permit = semaphore
                        .clone()
                        .acquire_owned()
                        .await
                        .expect("historical semaphore closed");
                    let source = source.clone();
                    let snap_clone = snap.clone();
                    futures.push(async move {
                        let _permit = permit;
                        let result = tokio::time::timeout(
                            Duration::from_secs(ARCHIVE_SNAPSHOT_FETCH_TIMEOUT_SECS),
                            source.fetch_text(&snap_clone),
                        )
                        .await;
                        (snap_clone, result)
                    });
                }
                let results = join_all(futures).await;
                for (snap, result) in results {
                    if hunted >= cap {
                        break;
                    }
                    let text = match result {
                        Ok(Ok(t)) => t,
                        Ok(Err(err)) => {
                            self.log(
                                "warn",
                                format!(
                                    "{name} fetch failed {} @{}: {err}",
                                    snap.original_url, snap.timestamp
                                ),
                            );
                            continue;
                        }
                        Err(_elapsed) => {
                            self.log(
                                "warn",
                                format!(
                                    "{name} fetch timed out {} @{} after {}s",
                                    snap.original_url,
                                    snap.timestamp,
                                    ARCHIVE_SNAPSHOT_FETCH_TIMEOUT_SECS
                                ),
                            );
                            continue;
                        }
                    };
                    if self.record_historical_snapshot(&snap, &text) {
                        hunted += 1;
                    }
                }
            }
        }
        if hunted > 0 {
            self.log(
                "info",
                format!("hunted {hunted} historical snapshot(s) (shared cap {cap})"),
            );
        }
    }

    /// Opt-in historical hunting, scored across all enabled sources:
    /// discover captured JS from EVERY source first, merge + dedupe +
    /// rank globally (`rank::rank_candidates`), apply the per-source
    /// fairness floor (`fairness_interleave`), then fetch in that
    /// order under the shared success cap. Findings are tagged with
    /// the source origin + timestamp + original URL. A per-source
    /// discovery failure is logged and hunting continues with the
    /// remaining sources; nothing here is fatal to the scan.
    /// `hunt_historical_legacy` (selected by
    /// `recon.historical_ranking = "newest"`, Task 15) keeps the
    /// legacy per-source sequential dispatch order; everything else
    /// (scored discovery selection, shared payload gate,
    /// cap-on-success accounting) is shared with this path.
    ///
    /// Cap semantics: `archive_max_snapshots` is a SHARED success cap
    /// across all sources — it counts snapshots *successfully fetched
    /// and hunted*, whichever source they came from. Failed fetches do
    /// not consume the budget. Discovery asks each source for a wider
    /// pool (`archive_discovery_size`, default 2x the cap) so a failure
    /// can be replaced by the next-ranked alternate; remaining
    /// candidates are not fetched once the cap is reached. Fetches run
    /// concurrently bounded by the configured asset concurrency
    /// (`general.concurrency`), same as live asset fetching, and each
    /// snapshot fetch has its own wall-clock timeout.
    ///
    /// Termination guard: each source's pool is finite (at most
    /// `archive_discovery_size` attempts per source), so permanently
    /// failing sources cannot loop.
    async fn hunt_historical(&mut self) {
        if self.options.historical_ranking == "newest" {
            return self.hunt_historical_legacy().await;
        }
        if self.options.historical_ranking != "scored" {
            self.log(
                "warn",
                format!(
                    "unknown historical_ranking {:?}; falling back to \"scored\"",
                    self.options.historical_ranking
                ),
            );
        }
        let sources = match &self.options.historical_sources_override {
            Some(list) => list.clone(),
            None => enabled_sources_from_config(&self.options, &self.config),
        };
        if sources.is_empty() {
            return;
        }
        let cap = self.options.archive_max_snapshots.max(1);
        let discovery = self.options.archive_discovery_size.max(cap).max(1);
        let concurrency = self.config.general.concurrency.max(1);
        let semaphore = Arc::new(Semaphore::new(concurrency));

        // Phase A: discover from every enabled source BEFORE fetching
        // any, so the shared cap is spent by global rank, not source
        // order. Scope is enforced here, before any fetch.
        let mut pool: Vec<crate::engine::sources::rank::Candidate> = Vec::new();
        let mut by_key: std::collections::HashMap<
            String,
            (Arc<dyn HistoricalSource>, SourceSnapshot),
        > = std::collections::HashMap::new();
        for source in &sources {
            let name = source.name();
            self.emit_stage(
                "historical",
                format!("querying {name} for captured JS of {}", self.target),
                0.70,
            );
            let snaps = match source
                .discover_js(
                    &self.target,
                    discovery,
                    self.config.recon.archive_from_year,
                    self.config.recon.archive_to_year,
                    self.options.historical_versions_per_url,
                )
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    self.log(
                        "warn",
                        format!("{name} discovery failed for {}: {err}", self.target),
                    );
                    continue;
                }
            };
            if snaps.is_empty() {
                let _ = name;
                continue;
            }
            for s in snaps {
                if !snapshot_in_scope(&self.scope, &s) {
                    continue;
                }
                let key = format!("{}|{}|{}", s.source, s.timestamp, s.original_url);
                pool.push(crate::engine::sources::rank::Candidate {
                    source: s.source,
                    timestamp: s.timestamp.clone(),
                    group_key: crate::engine::sources::rank::group_key(&s.original_url),
                    original_url: s.original_url.clone(),
                    digest: s.digest.clone(),
                    mime_is_js: s.mime_is_js,
                    has_js_extension: s.has_js_extension,
                    capture_count: 1,
                    digest_group_size: 1,
                });
                by_key.insert(key, (source.clone(), s));
            }
        }
        if pool.is_empty() {
            return;
        }
        let ranked = crate::engine::sources::rank::rank_candidates(
            pool,
            crate::engine::archive::current_year(),
            discovery,
            self.options.historical_versions_per_url,
        );
        let ordered = fairness_interleave(ranked);

        // Phase B: fetch in rank order (with fairness heads first);
        // only successful hunts consume the shared cap. Failed reads
        // fall through to the next-ranked candidate.
        let mut pending: VecDeque<(Arc<dyn HistoricalSource>, SourceSnapshot)> = ordered
            .into_iter()
            .filter_map(|c| {
                by_key.remove(&format!("{}|{}|{}", c.source, c.timestamp, c.original_url))
            })
            .collect();
        let mut hunted = 0usize;
        while hunted < cap && !pending.is_empty() {
            let batch_size = concurrency.min(pending.len());
            let mut batch: Vec<(Arc<dyn HistoricalSource>, SourceSnapshot)> =
                pending.drain(..batch_size).collect();
            let mut futures = Vec::new();
            for (source, snap) in batch.drain(..) {
                let permit = semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("historical semaphore closed");
                let snap_clone = snap.clone();
                futures.push(async move {
                    let _permit = permit;
                    let result = tokio::time::timeout(
                        Duration::from_secs(ARCHIVE_SNAPSHOT_FETCH_TIMEOUT_SECS),
                        source.fetch_text(&snap_clone),
                    )
                    .await;
                    (snap_clone, result)
                });
            }
            let results = join_all(futures).await;
            for (snap, result) in results {
                if hunted >= cap {
                    break;
                }
                let name = snap.source;
                let text = match result {
                    Ok(Ok(t)) => t,
                    Ok(Err(err)) => {
                        self.log(
                            "warn",
                            format!(
                                "{name} fetch failed {} @{}: {err}",
                                snap.original_url, snap.timestamp
                            ),
                        );
                        continue;
                    }
                    Err(_elapsed) => {
                        self.log(
                            "warn",
                            format!(
                                "{name} fetch timed out {} @{} after {}s",
                                snap.original_url,
                                snap.timestamp,
                                ARCHIVE_SNAPSHOT_FETCH_TIMEOUT_SECS
                            ),
                        );
                        continue;
                    }
                };
                if self.record_historical_snapshot(&snap, &text) {
                    hunted += 1;
                }
            }
        }
        if hunted > 0 {
            self.log(
                "info",
                format!("hunted {hunted} historical snapshot(s) (shared cap {cap})"),
            );
        }
    }

    /// Scope-check, record, and hunt one already-fetched historical
    /// snapshot. Scope is enforced *before* any fetch happens in
    /// `hunt_historical`: the fetch loop never calls `fetch_text` for a
    /// snapshot whose original URL is out of scope (filtered in
    /// `hunt_historical` before the semaphore batch is built via
    /// `snapshot_in_scope`). This function re-checks defensively so
    /// direct callers cannot hunt an out-of-scope original either.
    ///
    /// Asset provenance: `origin` is the snapshot's source, the asset
    /// `source` is `"{source}:{timestamp}"`, and the content type is
    /// `"application/javascript ({source})"`. Endpoints parsed from the
    /// payload instead carry the asset `source` as the snapshot's
    /// original URL, so history attribution (by source-asset URL group)
    /// can match them to the stored asset version.
    ///
    /// Returns true only when the payload was actually recorded and
    /// hunted; rejected payloads (non-JS gate, empty, out-of-scope)
    /// return false so batch callers do not spend the shared success
    /// cap on them.
    fn record_historical_snapshot(&mut self, snap: &SourceSnapshot, text: &str) -> bool {
        let Ok(orig_url) = Url::parse(&snap.original_url) else {
            return false;
        };
        if !self.scope.is_allowed(&orig_url) {
            return false;
        }
        // Content gate (before any asset insert): reused captured
        // bytes that are markup/JSON/garbage — or text that neither
        // parses as JS nor carries JS signals — are never hunted.
        let kind = crate::engine::sources::payload::classify_payload(text, None);
        let reject = match kind {
            crate::engine::sources::payload::PayloadKind::JavaScript => {
                !text.is_empty()
                    && !crate::engine::parse::js::parses_as_javascript(text)
                    && !looks_like_js(text)
            }
            _ => true,
        };
        if reject {
            self.log(
                "warn",
                format!(
                    "skipping non-JS historical payload {} @{}: {:?}",
                    snap.original_url, snap.timestamp, kind
                ),
            );
            return false;
        }
        let asset = Asset {
            id: Uuid::new_v4(),
            scan_id: self.scan_id,
            url: snap.original_url.clone(),
            kind: AssetKind::JavaScript,
            content_type: Some(format!("application/javascript ({})", snap.source)),
            status: Some(snap.status),
            size: text.len(),
            sha256: Some(sha256_hex(text.as_bytes())),
            source: Some(format!("{}:{}", snap.source, snap.timestamp)),
            fetched_at: chrono::Utc::now(),
            origin: snap.source.to_string(),
            archive_timestamp: Some(snap.timestamp.clone()),
        };
        if let Err(err) = self.store.insert_asset(&asset) {
            self.log("warn", format!("failed to store historical asset: {err}"));
        }
        self.events.scan(ScanEvent::Asset {
            scan_id: self.scan_id,
            asset,
        });
        self.asset_count += 1;
        // Parse endpoints from historical JS too, then hunt secrets+PII.
        // The source origin is propagated so findings from historical
        // endpoints/assets are tagged with that origin instead of live.
        let provenance = HistoricalProvenance {
            origin: snap.source,
            timestamp: &snap.timestamp,
            original_url: &snap.original_url,
        };
        self.ingest_text_origin(
            &orig_url,
            AssetKind::JavaScript,
            text,
            Some(snap.original_url.clone()),
            Some(provenance),
        );
        true
    }

    /// Single-snapshot path (scope-check, timed fetch, record). The
    /// batch path in `hunt_historical` inlines the same steps for
    /// bounded concurrency; this helper remains for targeted/single use
    /// and is exercised by unit tests.
    #[allow(dead_code)]
    async fn hunt_one_snapshot(
        &mut self,
        source: &Arc<dyn HistoricalSource>,
        snap: &SourceSnapshot,
    ) {
        // Scope: the *original* URL must belong to the target scope.
        // Checked BEFORE any fetch: an out-of-scope original is never
        // fetched via its replay mechanism.
        let Ok(orig_url) = Url::parse(&snap.original_url) else {
            return;
        };
        if !self.scope.is_allowed(&orig_url) {
            return;
        }
        let name = source.name();
        let text = match tokio::time::timeout(
            Duration::from_secs(ARCHIVE_SNAPSHOT_FETCH_TIMEOUT_SECS),
            source.fetch_text(snap),
        )
        .await
        {
            Ok(Ok(t)) => t,
            Ok(Err(err)) => {
                self.log(
                    "warn",
                    format!(
                        "{name} fetch failed {} @{}: {err}",
                        snap.original_url, snap.timestamp
                    ),
                );
                return;
            }
            Err(_) => {
                self.log(
                    "warn",
                    format!(
                        "{name} fetch timed out {} @{}",
                        snap.original_url, snap.timestamp
                    ),
                );
                return;
            }
        };
        let _ = self.record_historical_snapshot(snap, &text);
    }

    async fn drain_pages(&mut self) -> Result<()> {
        while let Some((url, depth)) = self.pages.pop_front() {
            if self.page_count >= self.options.max_pages {
                break;
            }
            if depth > self.options.crawl_depth {
                continue;
            }
            self.page_count += 1;
            self.emit_stage(
                "crawl",
                format!("fetching page {url}"),
                (self.page_count as f32 / self.options.max_pages.max(1) as f32).min(0.35),
            );
            match self
                .http
                .fetch(&url, Method::GET, Some(self.request_headers()), None)
                .await
            {
                Ok(fetched) => {
                    let kind = classify_content_type(
                        fetched.content_type.as_deref(),
                        Some(&fetched.final_url),
                    );
                    if kind == AssetKind::Html {
                        self.ingest_html(
                            &fetched.final_url,
                            &fetched.text(),
                            Some(fetched.final_url.to_string()),
                        );
                    } else {
                        self.ingest_text(
                            &fetched.final_url,
                            kind,
                            &fetched.text(),
                            Some(fetched.final_url.to_string()),
                        );
                    }
                    self.enqueue_page_links(depth);
                }
                Err(err) => self.log("warn", format!("page fetch failed: {err}")),
            }
        }
        Ok(())
    }

    fn enqueue_page_links(&mut self, depth: usize) {
        if depth >= self.options.crawl_depth {
            return;
        }
        // Page links are enqueued by the HTML parser as endpoints, but only URLs
        // that look like pages are promoted to crawl targets here.
        let page_candidates: Vec<Url> = self
            .endpoints
            .values()
            .filter(|ep| {
                ep.method.eq_ignore_ascii_case("GET")
                    && ep.context.as_deref().is_some_and(|ctx| {
                        ctx.contains("a[href]")
                            || ctx.contains("iframe")
                            || ctx.contains("form[action]")
                            || ctx == "page"
                    })
            })
            .filter_map(|ep| Url::parse(&ep.url).ok())
            .filter(|url| is_page_url(url) && self.scope.is_allowed(url))
            .collect();
        for url in page_candidates {
            self.enqueue_page(url, depth + 1);
        }
    }

    fn enqueue_page(&mut self, url: Url, depth: usize) {
        if depth > self.options.crawl_depth {
            return;
        }
        if !self.scope.is_allowed(&url) {
            return;
        }
        let key = url.to_string();
        if self.seen_pages.insert(key) {
            self.pages.push_back((url, depth));
        }
    }

    async fn drain_assets(&mut self) -> Result<()> {
        let concurrency = self.config.general.concurrency.max(1);
        let semaphore = Arc::new(Semaphore::new(concurrency));
        while !self.assets.is_empty() {
            if self.asset_count >= self.options.max_assets {
                break;
            }
            let mut batch = Vec::new();
            for _ in 0..concurrency {
                if let Some(asset) = self.assets.pop_front() {
                    batch.push(asset);
                }
            }
            let mut futures = Vec::new();
            for pending in batch {
                let permit = semaphore.clone().acquire_owned().await?;
                let http = self.http.clone();
                let headers = self.request_headers();
                futures.push(async move {
                    let _permit = permit;
                    let inline = pending.inline.clone();
                    if let Some(inline) = inline {
                        return (pending, Ok(None), Some(inline));
                    }
                    let result = http
                        .fetch(&pending.url, Method::GET, Some(headers), None)
                        .await;
                    (pending, result.map(Some), None)
                });
            }
            let results = join_all(futures).await;
            for (pending, result, inline) in results {
                self.asset_count += 1;
                let fetched = match result {
                    Ok(fetched) => fetched,
                    Err(err) => {
                        self.log("warn", format!("asset fetch failed {}: {err}", pending.url));
                        continue;
                    }
                };
                if let Some(text) = inline {
                    self.ingest_text(&pending.url, pending.kind, &text, pending.source);
                    continue;
                }
                if let Some(fetched) = fetched {
                    self.process_fetched(pending, fetched).await;
                }
            }
            self.emit_stage(
                "assets",
                format!("processed {} assets", self.asset_count),
                0.35 + 0.35
                    * (self.asset_count as f32 / self.options.max_assets.max(1) as f32).min(1.0),
            );
        }
        Ok(())
    }

    async fn process_fetched(&mut self, pending: PendingAsset, fetched: Fetched) {
        let kind = if pending.kind == AssetKind::Other {
            classify_content_type(fetched.content_type.as_deref(), Some(&fetched.final_url))
        } else {
            pending.kind
        };
        let text = if kind.is_text() {
            Some(fetched.text())
        } else {
            None
        };
        let asset = Asset {
            id: Uuid::new_v4(),
            scan_id: self.scan_id,
            url: fetched.final_url.to_string(),
            kind,
            content_type: fetched.content_type.clone(),
            status: Some(fetched.status),
            size: fetched.body.len(),
            sha256: Some(sha256_hex(&fetched.body)),
            source: pending.source.clone(),
            fetched_at: chrono::Utc::now(),
            origin: "live".into(),
            archive_timestamp: None,
        };
        if let Err(err) = self.store.insert_asset(&asset) {
            self.log("warn", format!("failed to store asset: {err}"));
        }
        self.events.scan(ScanEvent::Asset {
            scan_id: self.scan_id,
            asset: asset.clone(),
        });
        if is_static(kind) {
            return;
        }
        if let Some(text) = text {
            self.ingest_text(
                &fetched.final_url,
                kind,
                &text,
                Some(fetched.final_url.to_string()),
            );
        }
    }

    /// Task 20: generate related-endpoint candidates from the stored
    /// observed inventory and store them as `inferred:<rule>` rows.
    /// Generation is pure (`infer::generate`); every candidate is
    /// re-normalized (scope-checked, noise-dropped) here before
    /// storage. Provenance (`origin`/`archive_timestamp`) is copied
    /// from the observed endpoint the candidate was derived from, and
    /// the evidence chain lands in `inferred_from`.
    fn infer_related_endpoints(&self) {
        let observed = match self.store.endpoints_for_scan(self.scan_id) {
            Ok(endpoints) => endpoints,
            Err(err) => {
                self.log(
                    "warn",
                    format!("related-endpoint inference skipped, load failed: {err}"),
                );
                return;
            }
        };
        // Never generate from inferred rows (would chain guesses).
        let observed: Vec<&Endpoint> = observed.iter().filter(|e| !is_inferred(e)).collect();
        // Keyed by (method, normalized): the same normalized URL can
        // exist under several methods, and provenance must come from
        // the exact endpoint the candidate was derived from.
        let by_normalized: HashMap<(String, &str), &Endpoint> = observed
            .iter()
            .map(|e| ((e.method.to_ascii_uppercase(), e.normalized.as_str()), *e))
            .collect();
        let candidates = crate::engine::infer::generate(
            &clone_endpoints(&observed),
            self.options.max_inferred_endpoints,
        );
        let normalizer = Normalizer::new(self.target.clone(), (*self.scope).clone());
        let mut stored = 0usize;
        for candidate in candidates {
            if stored >= self.options.max_inferred_endpoints {
                break;
            }
            let raw = crate::engine::parse::ExtractedEndpoint {
                url: candidate.url.clone(),
                method: Some(candidate.method.clone()),
                source_line: None,
                context: None,
            };
            let Some(normalized) =
                normalizer.normalize_endpoint(&raw, candidate.from_source_asset.clone())
            else {
                continue; // out of scope or noise: drop silently
            };
            let source = by_normalized
                .get(&(
                    candidate.from_method.to_ascii_uppercase(),
                    candidate.from_normalized.as_str(),
                ))
                .copied();
            let heuristic = heuristic_endpoint(&normalized.url, &normalized.method);
            let endpoint = Endpoint {
                id: Uuid::new_v4(),
                scan_id: self.scan_id,
                method: normalized.method,
                url: normalized.url,
                normalized: normalized.normalized,
                path_template: normalized.path_template,
                params: normalized.params,
                source_asset: candidate.from_source_asset.clone(),
                origin: source
                    .map(|s| s.origin.clone())
                    .unwrap_or_else(|| "live".into()),
                archive_timestamp: source.and_then(|s| s.archive_timestamp.clone()),
                inferred_from: Some(
                    json!([{
                        "rule": candidate.rule,
                        "from_method": candidate.from_method,
                        "from_normalized": candidate.from_normalized,
                        "from_source_asset": candidate.from_source_asset,
                    }])
                    .to_string(),
                ),
                source_line: None,
                context: None,
                role: heuristic.role,
                sensitivity: heuristic.sensitivity,
                auth_required: heuristic.auth_required,
                verify_safe: heuristic.verify_safe,
                priority: candidate.priority,
                confidence: candidate.confidence,
                provider: format!("inferred:{}", candidate.rule),
                discovered_at: chrono::Utc::now(),
            };
            if let Err(err) = self.store.insert_endpoint(&endpoint) {
                self.log("warn", format!("failed to store inferred endpoint: {err}"));
                continue;
            }
            stored += 1;
            self.events.scan(ScanEvent::Endpoint {
                scan_id: self.scan_id,
                endpoint,
            });
        }
        if stored > 0 {
            self.log(
                "info",
                format!(
                    "inferred {stored} related endpoint(s) (budget {})",
                    self.options.max_inferred_endpoints
                ),
            );
        }
    }

    async fn finalize(mut self) -> Result<ScanRecord> {
        self.emit_stage(
            "decisions",
            "triaging endpoints and secrets".to_string(),
            0.72,
        );
        let mut endpoints: Vec<Endpoint> = self.endpoints.drain().map(|(_, v)| v).collect();
        endpoints.sort_by(|a, b| b.priority.total_cmp(&a.priority));

        for (idx, endpoint) in endpoints.iter_mut().enumerate() {
            if idx < self.options.max_model_endpoints {
                let state = json!({
                    "target": self.target.to_string(),
                    "endpoint": {
                        "method": endpoint.method,
                        "url": endpoint.url,
                        "path_template": endpoint.path_template,
                        "params": endpoint.params,
                        "source": endpoint.source_asset,
                        "context": endpoint.context,
                    },
                    "heuristic": {
                        "role": endpoint.role,
                        "sensitivity": endpoint.sensitivity,
                    }
                });
                if let Some(triage) = self
                    .decisions
                    .triage_endpoint(self.scan_id, &endpoint.id.to_string(), state)
                    .await
                {
                    apply_endpoint_triage(endpoint, triage);
                }
            }
            if let Err(err) = self.store.insert_endpoint(endpoint) {
                self.log("warn", format!("failed to store endpoint: {err}"));
            }
            self.events.scan(ScanEvent::Endpoint {
                scan_id: self.scan_id,
                endpoint: endpoint.clone(),
            });
        }

        // Task 20: related-endpoint inference. Runs AFTER observed
        // endpoints are stored (so generation sees the full inventory
        // incl. model triage) and BEFORE verification (so inferred
        // candidates compete in priority order and get rescored).
        if self.options.infer_related_endpoints && self.options.max_inferred_endpoints > 0 {
            self.infer_related_endpoints();
        }

        let mut secrets: Vec<SecretFinding> = self.secrets.drain().map(|(_, v)| v).collect();
        secrets.sort_by(|a, b| b.risk.total_cmp(&a.risk));

        // Opt-in live validation (read-only provider identity checks).
        // Only classified credentials are sent; client_safe/public/PII/
        // placeholders are never transmitted. Raw values live only in
        // `self.raw_secrets` (in-memory) and are dropped at end of scan.
        if self.options.verify_secrets {
            self.verify_secrets_live(&mut secrets).await;
            secrets.sort_by(|a, b| b.risk.total_cmp(&a.risk));
        }

        for (idx, secret) in secrets.iter_mut().enumerate() {
            if idx < self.options.max_model_secrets
                && !matches!(
                    secret.exposure_class.as_str(),
                    verifier::CLASS_PII | verifier::CLASS_PLACEHOLDER | verifier::CLASS_CLIENT_SAFE
                )
            {
                let state = json!({
                    "target": self.target.to_string(),
                    "secret": {
                        "rule": secret.rule_id,
                        "provider": secret.provider,
                        "severity": secret.severity,
                        "masked_value": secret.masked_value,
                        "entropy": secret.entropy,
                        "context": secret.context,
                        "asset": secret.asset_url,
                        "origin": secret.origin,
                        "exposure_class": secret.exposure_class,
                        "exposure_reason": secret.exposure_reason,
                        "validation_status": secret.validation_status,
                    }
                });
                if let Some(triage) = self
                    .decisions
                    .triage_secret(self.scan_id, &secret.id.to_string(), state)
                    .await
                {
                    apply_secret_triage(secret, triage);
                }
            }
            if let Err(err) = self.store.insert_secret(secret) {
                self.log("warn", format!("failed to store secret: {err}"));
            }
            self.events.scan(ScanEvent::Secret {
                scan_id: self.scan_id,
                secret: secret.clone(),
            });
        }

        if self.options.verify {
            self.emit_stage("verify", "verifying endpoints".to_string(), 0.82);
            self.verify_endpoints().await;
        }

        let mut summary = self.store.count_for_scan(self.scan_id)?;
        summary.duration_ms = self.started.elapsed().as_millis() as u64;
        let status = ScanStatus::Completed;
        self.store.finish_scan(self.scan_id, status, &summary)?;

        let report_path = report::write_reports(&self.store, self.scan_id, &self.config).ok();
        self.events.scan(ScanEvent::Completed {
            scan_id: self.scan_id,
            summary: summary.clone(),
        });
        if self.options.notify {
            let errors = self
                .notifier
                .notify_scan(
                    self.target.as_str(),
                    &summary,
                    report_path.as_deref(),
                    "complete",
                )
                .await;
            for error in errors {
                self.log("warn", format!("notification failed: {error}"));
            }
        }
        info!(scan_id = %self.scan_id, "scan complete");
        self.store
            .load_scan(self.scan_id)?
            .context("scan disappeared after completion")
    }

    /// Opt-in live secret validation for findings already drained into
    /// `secrets`. Only `live_checkable` classes (credentials/likely) are
    /// sent to providers; capped by `max_secret_verifications`.
    ///
    /// Cap semantics (explicit): the budget counts only candidates that
    /// are actually checkable — classified `live_checkable` AND with a
    /// safe provider check (`has_safe_live_check`). Candidates
    /// without a safe check, placeholders, client-safe keys and PII are
    /// never counted and never transmitted. Selection is deterministic
    /// (descending risk, stable tie-breaks) BEFORE any network call, so
    /// the cap always spends on highest-risk checkable candidates first.
    /// Checks then run with bounded concurrency
    /// (`SECRET_VERIFY_CONCURRENCY`); selection, not completion order,
    /// decides who is verified. Findings left unselected keep
    /// `pending` → normalized to `not_checked` below with a detail note.
    async fn verify_secrets_live(&mut self, secrets: &mut [SecretFinding]) {
        let cap = self.options.max_secret_verifications.max(1);
        let targets = select_live_verify_targets(secrets, &self.raw_secrets, cap);
        if targets.is_empty() {
            // Nothing checkable: normalize any stray pending markers.
            for secret in secrets.iter_mut() {
                if secret.validation_status == "pending" {
                    secret.validation_status = "not_checked".into();
                    secret.validation_detail =
                        "no safe live check within the verification budget".into();
                }
            }
            return;
        }
        let target_set: HashSet<usize> = targets.iter().copied().collect();
        type PendingCheck = (usize, SecretCandidate);
        let jobs: Vec<PendingCheck> = targets
            .iter()
            .map(|&i| {
                let secret = &secrets[i];
                let candidate = lookup_raw_candidate(&self.raw_secrets, secret)
                    .expect("selected target must have a raw candidate");
                (i, candidate)
            })
            .collect();
        let semaphore = Arc::new(Semaphore::new(SECRET_VERIFY_CONCURRENCY));
        let mut futures = Vec::new();
        for (idx, candidate) in jobs {
            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .expect("verify semaphore closed");
            futures.push(async move {
                let _permit = permit;
                (idx, verifier::validate_live(&candidate).await)
            });
        }
        let results = join_all(futures).await;
        for (idx, verdict) in results {
            let secret = &mut secrets[idx];
            match verdict {
                Some(verdict) => {
                    secret.validation_status = verdict.status.clone();
                    secret.validation_detail = verdict.detail.clone();
                    secret.validated = match verdict.status.as_str() {
                        "valid" => Some(true),
                        "invalid" => Some(false),
                        _ => None,
                    };
                    match verdict.status.as_str() {
                        // Confirmed live credential: boost hard.
                        "valid" => {
                            secret.risk = secret.risk.clamp(0.9, 1.0);
                            secret.is_real = Some(true);
                        }
                        // Provider rejected it: demote so noise sinks.
                        "invalid" => {
                            secret.risk = (secret.risk * 0.3).clamp(0.0, 1.0);
                            secret.is_real = Some(false);
                        }
                        _ => {}
                    }
                }
                None => {
                    secret.validation_status = "unknown".into();
                    secret.validation_detail = "no safe live check for this provider".into();
                }
            }
        }
        // Selected targets are resolved; any other `pending` finding was
        // beyond the cap or uncheckable — mark it honestly.
        let mut checked = 0usize;
        for (i, secret) in secrets.iter_mut().enumerate() {
            if target_set.contains(&i) {
                checked += 1;
            } else if secret.validation_status == "pending" {
                secret.validation_status = "not_checked".into();
                secret.validation_detail =
                    "beyond max_secret_verifications budget or not live-checkable".into();
            }
        }
        if checked > 0 {
            self.log(
                "info",
                format!("live-verified {checked} secret candidate(s) (opt-in)"),
            );
        }
    }

    async fn verify_endpoints(&mut self) {
        let endpoints: Vec<Endpoint> = self
            .store
            .endpoints_for_scan(self.scan_id)
            .unwrap_or_default();
        let safe_methods = &self.config.recon.safe_methods;
        let mut verified = 0;
        for endpoint in endpoints {
            if verified >= self.options.max_verify {
                break;
            }
            let method = endpoint.method.to_ascii_uppercase();
            // Task 20: inferred candidates are probed too — but only
            // ever via the safe GET conversion below. Observed
            // endpoints keep today's skip behavior exactly
            // (verify_safe=false or a non-safe method without
            // unsafe_verify).
            let inferred = is_inferred(&endpoint);
            if !inferred && endpoint.verify_safe == Some(false) {
                continue;
            }
            if !self.options.unsafe_verify
                && !inferred
                && !safe_methods.iter().any(|m| m == &method)
            {
                continue;
            }
            let Ok(url) = Url::parse(&endpoint.url) else {
                continue;
            };
            if !self.scope.is_allowed(&url) {
                continue;
            }
            let method = if safe_methods.iter().any(|m| m == &method) {
                method
            } else {
                "GET".to_string()
            };
            let Ok(method) = Method::from_bytes(method.as_bytes()) else {
                continue;
            };
            verified += 1;
            let result = self
                .http
                .fetch(&url, method.clone(), Some(self.request_headers()), None)
                .await;
            let verification = match result {
                Ok(fetched) => {
                    build_verification(self.scan_id, endpoint.id, method.as_str(), &fetched)
                }
                Err(err) => Verification {
                    id: Uuid::new_v4(),
                    scan_id: self.scan_id,
                    endpoint_id: endpoint.id,
                    method: method.to_string(),
                    status: None,
                    content_type: None,
                    content_length: None,
                    body_hash: None,
                    body_snippet: None,
                    redirects: Vec::new(),
                    duration_ms: 0,
                    error: Some(err.to_string()),
                    classification: "error".into(),
                    checked_at: chrono::Utc::now(),
                },
            };
            if let Err(err) = self.store.insert_verification(&verification) {
                self.log("warn", format!("failed to store verification: {err}"));
            }
            let classification = verification.classification.clone();
            self.events.scan(ScanEvent::Verification {
                scan_id: self.scan_id,
                verification,
            });
            // Task 20 rescoring: feed the verdict back into inferred
            // endpoints only (observed rows keep today's behavior).
            if inferred {
                let (priority, confidence) =
                    rescore_inferred(endpoint.priority, endpoint.confidence, &classification);
                if let Err(err) =
                    self.store
                        .update_endpoint_verdict(endpoint.id, priority, confidence)
                {
                    self.log(
                        "warn",
                        format!("failed to rescore inferred endpoint: {err}"),
                    );
                }
            }
        }
    }

    fn emit_stage(&self, stage: &str, message: String, progress: f32) {
        self.events.scan(ScanEvent::Stage {
            scan_id: self.scan_id,
            stage: stage.to_string(),
            message,
            progress,
        });
    }

    fn log(&self, level: &str, message: String) {
        self.events.scan(ScanEvent::Log {
            scan_id: self.scan_id,
            level: level.to_string(),
            message,
        });
    }
}

fn clone_endpoints(endpoints: &[&Endpoint]) -> Vec<Endpoint> {
    endpoints.iter().map(|e| (*e).clone()).collect()
}

fn is_inferred(endpoint: &Endpoint) -> bool {
    endpoint.provider.starts_with("inferred:")
}

/// Task 20 rescoring table (plan §Task 20): a live verdict promotes a
/// confirmed relation and demotes a wrong guess. Applied to inferred
/// endpoints only; observed rows are never rescored.
fn rescore_inferred(priority: f32, confidence: f32, classification: &str) -> (f32, f32) {
    match classification {
        "accessible" | "accessible_html" => (
            (priority * 1.5).clamp(0.0, 1.0),
            (confidence + 0.3).clamp(0.0, 1.0),
        ),
        "auth_required" => (
            (priority * 1.4).clamp(0.0, 1.0),
            (confidence + 0.25).clamp(0.0, 1.0),
        ),
        "not_found" | "method_not_allowed" => (priority * 0.5, confidence * 0.5),
        _ => (priority, confidence),
    }
}

fn apply_endpoint_triage(endpoint: &mut Endpoint, triage: EndpointTriage) {
    endpoint.role = triage.role;
    endpoint.sensitivity = triage.sensitivity;
    endpoint.auth_required = triage.auth_required;
    endpoint.verify_safe = triage.verify_safe;
    endpoint.priority = triage.priority;
    endpoint.confidence = triage.confidence;
    endpoint.provider = triage.provider;
}

fn apply_secret_triage(secret: &mut SecretFinding, triage: SecretTriage) {
    // A live provider verdict is stronger than a model opinion: never let
    // triage downgrade a confirmed-valid credential or upgrade a rejected one.
    if secret.validation_status == "valid" {
        secret.is_real = Some(true);
        secret.risk = secret.risk.max(0.9);
        return;
    }
    if secret.validation_status == "invalid" {
        secret.is_real = Some(false);
        secret.risk = (secret.risk * 0.3).clamp(0.0, 1.0);
        return;
    }
    // Offline classes that are client-safe placeholders stay demoted.
    if matches!(
        secret.exposure_class.as_str(),
        verifier::CLASS_PLACEHOLDER | verifier::CLASS_CLIENT_SAFE
    ) {
        secret.is_real = Some(false);
        return;
    }
    secret.is_real = triage.is_real;
    secret.risk = triage.risk;
    secret.validated = None;
    if secret.severity == "medium" && triage.risk >= 0.8 {
        secret.severity = "high".into();
    }
}

fn build_verification(
    scan_id: Uuid,
    endpoint_id: Uuid,
    method: &str,
    fetched: &Fetched,
) -> Verification {
    let classification = classify_status(fetched.status, fetched.content_type.as_deref());
    let body_snippet = if fetched.body.is_empty() {
        None
    } else {
        Some(redact_snippet(&fetched.text()))
    };
    Verification {
        id: Uuid::new_v4(),
        scan_id,
        endpoint_id,
        method: method.to_string(),
        status: Some(fetched.status),
        content_type: fetched.content_type.clone(),
        content_length: Some(fetched.body.len() as u64),
        body_hash: Some(sha256_hex(&fetched.body)),
        body_snippet,
        redirects: fetched.redirects.clone(),
        duration_ms: fetched.duration_ms,
        error: None,
        classification,
        checked_at: chrono::Utc::now(),
    }
}

fn classify_status(status: u16, content_type: Option<&str>) -> String {
    match status {
        200..=299 => {
            if content_type.unwrap_or("").contains("html") {
                "accessible_html".into()
            } else {
                "accessible".into()
            }
        }
        300..=399 => "redirect".into(),
        401 | 403 => "auth_required".into(),
        404 => "not_found".into(),
        405 => "method_not_allowed".into(),
        429 => "rate_limited".into(),
        500..=599 => "server_error".into(),
        _ => "other".into(),
    }
}

fn redact_snippet(text: &str) -> String {
    let mut out: String = text.chars().take(512).collect();
    for pattern in ["Bearer ", "sk-", "ghp_", "xoxb-", "AKIA"] {
        if let Some(idx) = out.find(pattern) {
            let end = (idx + pattern.len() + 12).min(out.len());
            out.replace_range(idx..end, "[redacted]");
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod scan_tests {
    use super::*;
    use crate::core::Scope as CoreScope;
    use crate::engine::hunter::secrets::SecretCandidate;

    #[test]
    fn fairness_interleave_puts_each_source_head_first_in_priority_order() {
        use crate::engine::sources::rank::Candidate;
        let cand = |source: &'static str, url: &str| Candidate {
            source,
            timestamp: "20240101120000".into(),
            original_url: url.into(),
            group_key: url.into(),
            digest: None,
            mime_is_js: true,
            has_js_extension: true,
            capture_count: 1,
            digest_group_size: 1,
        };
        // Rank order deliberately interleaves sources; arquivo's best
        // is at index 2, archive's best at 1, commoncrawl's at 3.
        let ranked = vec![
            cand("arquivo", "https://example.test/a-best.js"),
            cand("archive", "https://example.test/w-best.js"),
            cand("arquivo", "https://example.test/a-second.js"),
            cand("commoncrawl", "https://example.test/c-best.js"),
            cand("archive", "https://example.test/w-second.js"),
        ];
        let out = fairness_interleave(ranked);
        let urls: Vec<&str> = out.iter().map(|c| c.original_url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://example.test/w-best.js",   // archive head (priority 0)
                "https://example.test/a-best.js",   // arquivo head (priority 1)
                "https://example.test/c-best.js",   // commoncrawl head (priority 2)
                "https://example.test/a-second.js", // rest, rank order
                "https://example.test/w-second.js",
            ],
            "{urls:?}"
        );
        assert_eq!(out.len(), 5, "no candidate lost or duplicated");
    }

    fn test_candidate(rule: &str, raw: &str, line: u32) -> SecretCandidate {
        SecretCandidate {
            line,
            column: 1,
            rule_id: rule.into(),
            provider: "test".into(),
            description: "t".into(),
            severity: "high".into(),
            masked_value: crate::engine::hunter::secrets::mask(raw),
            entropy: 4.0,
            context: String::new(),
            raw_value: raw.into(),
            context_hints: String::new(),
        }
    }

    fn test_finding(
        candidate: &SecretCandidate,
        asset_url: &str,
        origin: &str,
        risk: f32,
    ) -> SecretFinding {
        SecretFinding {
            id: Uuid::new_v4(),
            scan_id: Uuid::nil(),
            asset_url: asset_url.into(),
            line: candidate.line,
            column: candidate.column,
            rule_id: candidate.rule_id.clone(),
            provider: candidate.provider.clone(),
            description: candidate.description.clone(),
            severity: candidate.severity.clone(),
            masked_value: candidate.masked_value.clone(),
            entropy: candidate.entropy,
            is_real: Some(true),
            risk,
            validated: None,
            context: Some(candidate.context.clone()),
            discovered_at: chrono::Utc::now(),
            origin: origin.into(),
            archive_timestamp: None,
            original_url: None,
            exposure_class: String::new(),
            exposure_reason: String::new(),
            validation_status: "pending".into(),
            validation_detail: String::new(),
        }
    }

    fn raws_map(items: &[(&SecretCandidate, &str, &str)]) -> HashMap<String, SecretCandidate> {
        items
            .iter()
            .map(|(c, asset, origin)| (secret_dedupe_key(c, asset, origin), (*c).clone()))
            .collect()
    }

    fn snapshot(source: &'static str, ts: &str, original: &str) -> SourceSnapshot {
        SourceSnapshot {
            source,
            timestamp: ts.into(),
            original_url: original.into(),
            digest: None,
            status: 200,
            mime_is_js: false,
            has_js_extension: false,
        }
    }

    fn prov<'a>(origin: &'a str, ts: &'a str, orig: &'a str) -> HistoricalProvenance<'a> {
        HistoricalProvenance {
            origin,
            timestamp: ts,
            original_url: orig,
        }
    }

    #[test]
    fn config_defaults_match_scan_options_and_example() {
        let config = Config::default();
        assert!(!config.recon.archive_enabled);
        assert!(!config.recon.arquivo_enabled);
        assert!(!config.recon.commoncrawl_enabled);
        assert_eq!(config.recon.archive_max_snapshots, 25);
        assert!(config.recon.scan_pii);
        assert!(!config.recon.verify_secrets);
        assert_eq!(config.recon.max_secret_verifications, 25);
        let options = ScanOptions::from_config(&config);
        assert!(!options.archive_enabled);
        assert!(!options.arquivo_enabled);
        assert!(!options.commoncrawl_enabled);
        assert_eq!(options.archive_max_snapshots, 25);
        assert!(options.scan_pii);
        assert!(!options.verify_secrets);
        assert_eq!(options.max_secret_verifications, 25);
        assert_eq!(options.archive_discovery_size, 50);
    }

    #[test]
    fn config_custom_values_flow_into_options() {
        let mut config = Config::default();
        config.recon.archive_enabled = true;
        config.recon.arquivo_enabled = true;
        config.recon.commoncrawl_enabled = true;
        config.recon.archive_max_snapshots = 7;
        config.recon.scan_pii = false;
        config.recon.verify_secrets = true;
        config.recon.max_secret_verifications = 3;
        config.recon.historical_ranking = "newest".into();
        config.recon.historical_versions_per_url = 3;
        config.recon.infer_related_endpoints = true;
        config.recon.max_inferred_endpoints = 7;
        let options = ScanOptions::from_config(&config);
        assert!(options.archive_enabled);
        assert!(options.arquivo_enabled);
        assert!(options.commoncrawl_enabled);
        assert_eq!(options.archive_max_snapshots, 7);
        assert!(!options.scan_pii);
        assert!(options.verify_secrets);
        assert_eq!(options.max_secret_verifications, 3);
        assert_eq!(options.archive_discovery_size, 14);
        assert_eq!(options.historical_ranking, "newest");
        assert_eq!(options.historical_versions_per_url, 3);
        assert!(options.infer_related_endpoints);
        assert_eq!(options.max_inferred_endpoints, 7);
    }

    #[test]
    fn rescore_inferred_table_and_clamp() {
        // accessible: priority *1.5, confidence +0.3 (both clamped 0..1).
        assert_eq!(rescore_inferred(0.4, 0.3, "accessible"), (0.6, 0.6));
        assert_eq!(rescore_inferred(0.4, 0.3, "accessible_html"), (0.6, 0.6));
        // auth_required: priority *1.4, confidence +0.25.
        assert_eq!(rescore_inferred(0.4, 0.3, "auth_required"), (0.56, 0.55));
        // not_found (and method_not_allowed): both halved.
        assert_eq!(rescore_inferred(0.4, 0.3, "not_found"), (0.2, 0.15));
        assert_eq!(
            rescore_inferred(0.4, 0.3, "method_not_allowed"),
            (0.2, 0.15)
        );
        // error / unrecognized verdicts: unchanged.
        assert_eq!(rescore_inferred(0.4, 0.3, "error"), (0.4, 0.3));
        assert_eq!(rescore_inferred(0.4, 0.3, "server_error"), (0.4, 0.3));
        // Clamp: 0.9 * 1.5 = 1.35 -> 1.0; confidence 0.9 + 0.3 -> 1.0.
        assert_eq!(rescore_inferred(0.9, 0.3, "accessible"), (1.0, 0.6));
        assert_eq!(rescore_inferred(0.9, 0.9, "accessible"), (1.0, 1.0));
    }

    #[tokio::test]
    async fn record_historical_snapshot_rejects_unparseable_no_signals_js() {
        // Gate branch: payload classified JavaScript but OXC-unparseable
        // AND without >=2 JS signals (and no ';') => rejected (false);
        // the parseable sibling is accepted (true) so the branch
        // distinction is pinned, not just the reject.
        let mut session = test_session().await;
        let bad = snapshot("archive", "20240101000000", "https://example.test/bad.js");
        // "@@@ $$$ %%% ^^^" classifies JavaScript (not markup/JSON/
        // garbage), has zero looks_like_js signals and no ';', and
        // fails OXC parsing.
        assert_eq!(
            crate::engine::sources::payload::classify_payload("@@@ $$$ %%% ^^^", None),
            crate::engine::sources::payload::PayloadKind::JavaScript
        );
        assert!(!looks_like_js("@@@ $$$ %%% ^^^"));
        assert!(!crate::engine::parse::js::parses_as_javascript(
            "@@@ $$$ %%% ^^^"
        ));
        assert!(!session.record_historical_snapshot(&bad, "@@@ $$$ %%% ^^^"));
        assert_eq!(session.secrets.len(), 0, "rejected payload hunts nothing");

        let good = snapshot("archive", "20240101000000", "https://example.test/good.js");
        assert!(session.record_historical_snapshot(&good, "const x = fetch('/api/y')"));
    }

    #[test]
    fn dedupe_key_ignores_replay_timestamp_but_splits_origin() {
        let c = test_candidate("stripe_secret", &format!("sk_live_{}", "a".repeat(20)), 3);
        let asset = "https://example.test/app.js";
        // Same file + same origin: one key regardless of which archived
        // timestamp discovered it (identity by original URL, not replay).
        let a = secret_dedupe_key(&c, asset, "archive");
        let b = secret_dedupe_key(&c, asset, "archive");
        assert_eq!(a, b);
        // Live vs archive stay distinct (intended: origin differs).
        assert_ne!(a, secret_dedupe_key(&c, asset, "live"));
        // Each historical source is distinct: same file captured by
        // arquivo is a separate finding from the archive capture.
        assert_ne!(a, secret_dedupe_key(&c, asset, "arquivo"));
        assert_ne!(
            secret_dedupe_key(&c, asset, "arquivo"),
            secret_dedupe_key(&c, asset, "commoncrawl")
        );
        // Different file stays distinct.
        assert_ne!(
            a,
            secret_dedupe_key(&c, "https://example.test/other.js", "archive")
        );
    }

    #[test]
    fn archive_scope_filter_rejects_out_of_scope_originals() {
        let scope = CoreScope::from_target(&Url::parse("https://example.test/").unwrap());
        assert!(snapshot_in_scope(
            &scope,
            &snapshot("archive", "20240101000000", "https://example.test/app.js")
        ));
        assert!(snapshot_in_scope(
            &scope,
            &snapshot(
                "arquivo",
                "20240101000000",
                "https://cdn.example.test/app.js"
            )
        ));
        assert!(!snapshot_in_scope(
            &scope,
            &snapshot("commoncrawl", "20240101000000", "https://evil.test/app.js")
        ));
        assert!(!snapshot_in_scope(
            &scope,
            &snapshot("archive", "20240101000000", "not a url")
        ));
    }

    #[test]
    fn live_verify_selection_caps_checkable_in_risk_order() {
        // Checkable: stripe key (has a safe check + live_checkable).
        let stripe = format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        let c_high = test_candidate("stripe_secret", &stripe, 1);
        let c_low = test_candidate("stripe_secret", &stripe, 2);
        let c_mid = test_candidate("stripe_secret", &stripe, 3);
        let asset = "https://example.test/app.js";
        let secrets = vec![
            test_finding(&c_low, asset, "live", 0.2),
            test_finding(&c_high, asset, "live", 0.9),
            test_finding(&c_mid, asset, "live", 0.5),
        ];
        let raws = raws_map(&[
            (&c_low, asset, "live"),
            (&c_high, asset, "live"),
            (&c_mid, asset, "live"),
        ]);
        let picked = select_live_verify_targets(&secrets, &raws, 2);
        assert_eq!(picked, vec![1, 2], "highest-risk checkable first");
    }

    #[test]
    fn live_verify_selection_skips_uncheckable_without_spending_cap() {
        // aws_access_key classifies live_checkable but has NO safe live
        // check; a PII candidate and a client-safe firebase candidate are
        // never checkable either. None may consume the budget.
        let aws = test_candidate("aws_access_key", &format!("AKIA{}", "IOSFODNN7EXAMP"), 1);
        let pii = test_candidate("pii_email", "someone@fixture.example", 2);
        let firebase = test_candidate("firebase_url", "https://demo-1.firebaseio.com", 3);
        let stripe = format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        let c_stripe = test_candidate("stripe_secret", &stripe, 4);
        let asset = "https://example.test/app.js";
        let secrets = vec![
            test_finding(&aws, asset, "live", 0.99),
            test_finding(&pii, asset, "live", 0.98),
            test_finding(&firebase, asset, "live", 0.97),
            test_finding(&c_stripe, asset, "live", 0.1),
        ];
        let raws = raws_map(&[
            (&aws, asset, "live"),
            (&pii, asset, "live"),
            (&firebase, asset, "live"),
            (&c_stripe, asset, "live"),
        ]);
        let picked = select_live_verify_targets(&secrets, &raws, 1);
        assert_eq!(
            picked,
            vec![3],
            "only the checkable stripe candidate is selected"
        );
    }

    #[test]
    fn huntable_kinds_exclude_source_maps_and_static_text() {
        assert!(ScanSession::is_huntable_text_kind(AssetKind::JavaScript));
        assert!(ScanSession::is_huntable_text_kind(AssetKind::Json));
        assert!(ScanSession::is_huntable_text_kind(AssetKind::GraphQl));
        assert!(!ScanSession::is_huntable_text_kind(AssetKind::SourceMap));
        assert!(!ScanSession::is_huntable_text_kind(AssetKind::Html));
        assert!(!ScanSession::is_huntable_text_kind(AssetKind::Css));
        assert!(!ScanSession::is_huntable_text_kind(AssetKind::Text));
    }

    /// Build a minimal in-memory session for hunt/dedupe tests. No network:
    /// decisions disabled, notify off, in-memory store.
    async fn test_session() -> ScanSession {
        let store = Store::open_in_memory().unwrap();
        let mut config = Config::default();
        config.decisions.enabled = false;
        let target = Url::parse("https://example.test/").unwrap();
        let scope = Arc::new(CoreScope::from_target(&target));
        let http = Arc::new(HttpClient::new(config.clone(), scope.clone()).unwrap());
        let decisions = Arc::new(
            DecisionEngine::new(config.decisions.clone(), store.clone())
                .await
                .unwrap(),
        );
        let scan = store.create_scan(target.as_str()).unwrap();
        let mut options = ScanOptions::from_config(&config);
        options.decisions = false;
        options.notify = false;
        ScanSession {
            scan_id: scan.id,
            target,
            scope,
            http,
            decisions,
            notifier: Notifier::new(config.notify.clone()),
            store,
            events: EventBus::new(64),
            config,
            options,
            pages: VecDeque::new(),
            assets: VecDeque::new(),
            seen_assets: HashSet::new(),
            seen_pages: HashSet::new(),
            endpoints: HashMap::new(),
            secrets: HashMap::new(),
            raw_secrets: HashMap::new(),
            asset_count: 0,
            page_count: 0,
            started: Instant::now(),
        }
    }

    #[tokio::test]
    async fn same_secret_live_and_archive_two_findings_two_archive_one() {
        let mut session = test_session().await;
        let stripe = format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        let js = format!("const k = '{stripe}';");
        let base = Url::parse("https://example.test/app.js").unwrap();
        session.ingest_text_origin(&base, AssetKind::JavaScript, &js, None, None);
        let live_count = session.secrets.len();
        assert_eq!(
            live_count,
            1,
            "live hunt finds the stripe key once: {:?}",
            session.secrets.keys().collect::<Vec<_>>()
        );
        // Same file from archive at two timestamps: still one archive finding.
        session.ingest_text_origin(
            &base,
            AssetKind::JavaScript,
            &js,
            None,
            Some(prov(
                "archive",
                "20240101000000",
                "https://example.test/app.js",
            )),
        );
        session.ingest_text_origin(
            &base,
            AssetKind::JavaScript,
            &js,
            None,
            Some(prov(
                "archive",
                "20250101000000",
                "https://example.test/app.js",
            )),
        );
        assert_eq!(session.secrets.len(), 2, "live + one archive finding");
        // Same file from arquivo is a third, distinct finding (origin
        // distinguishes sources); a second arquivo timestamp dedupes.
        session.ingest_text_origin(
            &base,
            AssetKind::JavaScript,
            &js,
            None,
            Some(prov(
                "arquivo",
                "20240101000000",
                "https://example.test/app.js",
            )),
        );
        session.ingest_text_origin(
            &base,
            AssetKind::JavaScript,
            &js,
            None,
            Some(prov(
                "arquivo",
                "20250101000000",
                "https://example.test/app.js",
            )),
        );
        assert_eq!(
            session.secrets.len(),
            3,
            "live + archive + arquivo findings"
        );
        let origins: Vec<&str> = session
            .secrets
            .values()
            .map(|s| s.origin.as_str())
            .collect();
        assert!(origins.contains(&"live"));
        assert!(origins.contains(&"archive"));
        assert!(origins.contains(&"arquivo"));
    }

    #[tokio::test]
    async fn source_map_sources_content_hunted_once_not_blob() {
        let mut session = test_session().await;
        let stripe = format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        // Minimal valid source map carrying one embedded source.
        let embedded = format!("const k = '{stripe}';");
        let map = serde_json::json!({
            "version": 3,
            "sources": ["original.js"],
            "names": [],
            "mappings": "",
            "sourcesContent": [embedded],
        })
        .to_string();
        let base = Url::parse("https://example.test/app.js.map").unwrap();
        session.ingest_text_origin(&base, AssetKind::SourceMap, &map, None, None);
        assert_eq!(
            session.secrets.len(),
            1,
            "sourcesContent secret found exactly once: {:?}",
            session.secrets.keys().collect::<Vec<_>>()
        );
        let finding = session.secrets.values().next().unwrap();
        assert_eq!(finding.asset_url, "https://example.test/app.js.map");
        assert_eq!(finding.origin, "live");
    }

    #[tokio::test]
    async fn record_historical_snapshot_dedupes_across_timestamps_per_source() {
        let mut session = test_session().await;
        let stripe = format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        let js = format!("const k = '{stripe}';");
        let s1 = snapshot("archive", "20240101000000", "https://example.test/app.js");
        let s2 = snapshot("archive", "20250101000000", "https://example.test/app.js");
        session.record_historical_snapshot(&s1, &js);
        session.record_historical_snapshot(&s2, &js);
        assert_eq!(
            session.secrets.len(),
            1,
            "same source + file dedupes across timestamps"
        );
        // Same file from a different source is a distinct finding.
        let a1 = snapshot("arquivo", "20240101000000", "https://example.test/app.js");
        session.record_historical_snapshot(&a1, &js);
        assert_eq!(session.secrets.len(), 2, "arquivo capture stays distinct");
        let finding = session
            .secrets
            .values()
            .find(|f| f.origin == "arquivo")
            .expect("arquivo finding");
        assert_eq!(finding.archive_timestamp.as_deref(), Some("20240101000000"));
        assert_eq!(
            finding.original_url.as_deref(),
            Some("https://example.test/app.js")
        );
        // Out-of-scope original: never recorded/hunted even if fetched text is handed in.
        let evil = snapshot("commoncrawl", "20240101000000", "https://evil.test/app.js");
        session.record_historical_snapshot(&evil, &js);
        assert_eq!(session.secrets.len(), 2);
        // Asset provenance recorded per source in the store.
        let assets = session
            .store
            .assets_for_scan(session.scan_id)
            .expect("assets");
        let arq = assets
            .iter()
            .find(|a| a.origin == "arquivo")
            .expect("arquivo asset");
        assert_eq!(arq.source.as_deref(), Some("arquivo:20240101000000"));
        assert_eq!(
            arq.content_type.as_deref(),
            Some("application/javascript (arquivo)")
        );
        let arc = assets
            .iter()
            .find(|a| a.origin == "archive")
            .expect("archive asset");
        assert!(
            matches!(
                arc.source.as_deref(),
                Some("archive:20240101000000") | Some("archive:20250101000000")
            ),
            "archive asset source: {:?}",
            arc.source
        );
        assert_eq!(
            arc.content_type.as_deref(),
            Some("application/javascript (archive)")
        );
    }

    #[tokio::test]
    async fn historical_risk_decays_with_capture_age() {
        // Task 11: the same credential in a 2011 capture must carry
        // strictly lower risk than in a 2024 capture, and both stay
        // positive (discount, not deletion).
        let stripe = format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        let js = format!("const k = '{stripe}';");
        let mut session = test_session().await;
        let old = snapshot("archive", "20110101000000", "https://example.test/old.js");
        let new = snapshot("archive", "20240101000000", "https://example.test/new.js");
        assert!(session.record_historical_snapshot(&old, &js));
        assert!(session.record_historical_snapshot(&new, &js));
        let risk = |url: &str| {
            session
                .secrets
                .values()
                .find(|f| f.asset_url == url)
                .unwrap_or_else(|| panic!("finding for {url}"))
                .risk
        };
        let (old_risk, new_risk) = (
            risk("https://example.test/old.js"),
            risk("https://example.test/new.js"),
        );
        assert!(old_risk > 0.0 && new_risk > 0.0, "{old_risk} vs {new_risk}");
        assert!(
            old_risk < new_risk,
            "2011 capture risk {old_risk} must be below 2024 risk {new_risk}"
        );
    }

    #[tokio::test]
    async fn historical_findings_dedupe_across_cache_buster_variants() {
        // Task 12: ?v=1 / ?v=2 of one historical file collapse to one
        // finding (group-key dedupe); the live path keeps them apart.
        let stripe = format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO");
        let js = format!("const k = '{stripe}';");
        let mut session = test_session().await;
        let v1 = snapshot(
            "archive",
            "20240101000000",
            "https://example.test/app.js?v=1",
        );
        let v2 = snapshot(
            "archive",
            "20240101000000",
            "https://example.test/app.js?v=2",
        );
        assert!(session.record_historical_snapshot(&v1, &js));
        assert!(session.record_historical_snapshot(&v2, &js));
        assert_eq!(
            session.secrets.len(),
            1,
            "cache-buster variants of one historical file = one finding: {:?}",
            session.secrets.keys().collect::<Vec<_>>()
        );
        // Live path (no provenance): full-URL keys stay distinct.
        let live_url = Url::parse("https://example.test/live.js?v=1").unwrap();
        let live_url2 = Url::parse("https://example.test/live.js?v=2").unwrap();
        session.ingest_text_origin(&live_url, AssetKind::JavaScript, &js, None, None);
        session.ingest_text_origin(&live_url2, AssetKind::JavaScript, &js, None, None);
        assert_eq!(
            session.secrets.len(),
            3,
            "live variants remain distinct findings: {:?}",
            session.secrets.keys().collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn endpoint_live_and_historical_captures_coexist_in_session() {
        // B2: the session dedupe key is provenance-scoped, so the same
        // endpoint captured live and historically survives as two rows
        // instead of the first capture swallowing the second.
        let mut session = test_session().await;
        let base = Url::parse("https://example.test/app.js").unwrap();
        let js = "fetch('/api/items', { method: 'GET' });\n";
        session.ingest_text_origin(&base, AssetKind::JavaScript, js, None, None);
        let live = session
            .endpoints
            .get("GET https://example.test/api/items live ")
            .expect("live endpoint row");
        assert_eq!(live.origin, "live");
        assert_eq!(live.archive_timestamp, None);
        session.ingest_text_origin(
            &base,
            AssetKind::JavaScript,
            js,
            None,
            Some(prov(
                "archive",
                "20240101000000",
                "https://example.test/app.js",
            )),
        );
        assert_eq!(
            session.endpoints.len(),
            2,
            "live + historical captures must coexist: {:?}",
            session.endpoints.keys().collect::<Vec<_>>()
        );
        let hist = session
            .endpoints
            .get("GET https://example.test/api/items archive 20240101000000")
            .expect("historical endpoint row");
        assert_eq!(hist.origin, "archive");
        assert_eq!(hist.archive_timestamp.as_deref(), Some("20240101000000"));
        // Re-ingesting the same historical capture still dedupes.
        session.ingest_text_origin(
            &base,
            AssetKind::JavaScript,
            js,
            None,
            Some(prov(
                "archive",
                "20240101000000",
                "https://example.test/app.js",
            )),
        );
        assert_eq!(session.endpoints.len(), 2, "identical provenance dedupes");
    }

    #[tokio::test]
    async fn inferred_noise_candidates_are_dropped_at_scan_level() {
        // Out-of-scope inferred candidates cannot arise by construction
        // (candidates inherit the observed endpoint's origin, which is
        // in-scope), so the droppable half of the re-normalization gate
        // is the normalizer noise filter: an observed `GET /img.png`
        // endpoint generates a twin-method candidate whose normalized
        // URL is noise, and it must be dropped by
        // `infer_related_endpoints` — never stored. The ingest path
        // applies the same filter, so this seeds the store directly
        // (which is exactly what production inference reads) to pin
        // the inference-side gate.
        let mut session = test_session().await;
        let observed = Endpoint {
            id: Uuid::new_v4(),
            scan_id: session.scan_id,
            method: "GET".into(),
            url: "https://example.test/img.png".into(),
            normalized: "https://example.test/img.png".into(),
            path_template: "/img.png".into(),
            params: Vec::new(),
            source_asset: Some("https://example.test/app.js".into()),
            origin: "live".into(),
            archive_timestamp: None,
            inferred_from: None,
            source_line: None,
            context: None,
            role: "api".into(),
            sensitivity: 0.5,
            auth_required: Some(false),
            verify_safe: Some(true),
            priority: 0.5,
            confidence: 0.35,
            provider: "heuristic".into(),
            discovered_at: chrono::Utc::now(),
        };
        session
            .store
            .insert_endpoint(&observed)
            .expect("seed observed endpoint");
        session.options.infer_related_endpoints = true;
        session.options.max_inferred_endpoints = 10;
        session.infer_related_endpoints();
        let stored = session
            .store
            .endpoints_for_scan(session.scan_id)
            .expect("stored endpoints");
        assert!(
            stored.iter().all(|e| !e.provider.starts_with("inferred:")),
            "noise candidate must be dropped, nothing inferred stored: {stored:?}"
        );
    }
}

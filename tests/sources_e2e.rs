//! E2E / contract tests for pscon's multi-source historical hunting
//! (Wayback + Arquivo.pt + Common Crawl).
//!
//! These tests are written against the PINNED provider contract:
//!
//! ```text
//! pub struct SourceSnapshot {
//!     pub source: &'static str,
//!     pub timestamp: String,
//!     pub original_url: String,
//!     pub digest: Option<String>,
//!     pub status: u16,
//! }
//! #[async_trait::async_trait] pub trait HistoricalSource: Send + Sync {
//!     fn name(&self) -> &'static str;
//!     async fn discover_js(&self, target: &Url, max_snapshots: usize,
//!         from_year: u32, to_year: u32) -> anyhow::Result<Vec<SourceSnapshot>>;
//!     async fn fetch_text(&self, snap: &SourceSnapshot) -> anyhow::Result<String>;
//! }
//! Providers: ArquivoClient::new(ua, timeout_secs, max_body_bytes) name="arquivo";
//! CommonCrawlClient::new(ua, timeout_secs, max_body_bytes) name="commoncrawl";
//! both in pscon::engine::sources::{arquivo,commoncrawl}.
//! ```
//!
//! Real ArquivoClient/CommonCrawlClient are exercised against a local
//! stub HTTP server via their base-URL test seams.
//! Staff's real providers replace it at integration; provider tests
//! below are then expected to pass against the real clients. Tests
//! that do NOT depend on the stubs (scan hunt semantics, provenance,
//! report rendering, leak audit) run against production code today.
//!
//! All HTTP is served by a hand-rolled tokio mini-server bound to
//! 127.0.0.1 — no new dev-dependencies, no external network.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pscon::core::model::{Finding, ORIGIN_ARCHIVE, ORIGIN_LIVE, ScanSnapshot, SecretFinding};
use pscon::core::{Config, Scope, Store};
use pscon::engine::hunter;
use pscon::engine::sources::arquivo::ArquivoClient;
use pscon::engine::sources::commoncrawl::CommonCrawlClient;
use pscon::engine::sources::{HistoricalSource, SourceSnapshot};
use pscon::engine::{ScanEngine, ScanOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sources")
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(fixtures_dir().join(name))
        .unwrap_or_else(|e| panic!("reading fixture {name}: {e}"))
}

fn fixture_text(name: &str) -> String {
    String::from_utf8(fixture_bytes(name)).expect("fixture must be UTF-8")
}

/// Assemble a fake live Stripe-shaped credential at runtime. NO
/// provider-shaped literal appears in this source file (GitHub push
/// protection): fragments are joined via format!.
fn fake_stripe_key() -> String {
    format!("sk_{}{}", "live_", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO")
}

fn fake_js_with_secret() -> String {
    format!(
        "// archived bundle\nconst stripeKey = '{}';\nconst contact = 'jane.doe@fixture-corp.example';\n",
        fake_stripe_key()
    )
}

fn tmpdir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("pscon-sources-qa-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create tmpdir");
    dir
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------------------
// Hand-rolled stub HTTP/1.1 server (tokio TcpListener, no new deps)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct StubResponse {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl StubResponse {
    fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason: reason_phrase(status).to_string(),
            headers: Vec::new(),
            body: body.into(),
        }
    }
    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
    fn bytes(&self) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} {}\r\n", self.status, self.reason).into_bytes();
        for (k, v) in &self.headers {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                self.body.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&self.body);
        out
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        404 => "Not Found",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    #[allow(dead_code)]
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
}

struct StubServer {
    addr: std::net::SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    hits: Arc<Mutex<HashMap<String, usize>>>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

impl StubServer {
    /// Spawn a server whose handler maps a request path (+ recorded
    /// headers) to a canned response. Handler is Fn (sync is fine:
    /// it only inspects immutable fixtures + its own counters).
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &BTreeMap<String, String>) -> StubResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub listener");
        let addr = listener.local_addr().expect("stub addr");
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handler = Arc::new(handler);
        let req2 = requests.clone();
        let hits2 = hits.clone();
        let shut2 = shutdown.clone();
        let handle = tokio::spawn(async move {
            loop {
                if shut2.load(Ordering::Relaxed) {
                    break;
                }
                let accepted =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
                let Ok(Ok((mut stream, _))) = accepted else {
                    continue;
                };
                let handler = handler.clone();
                let req3 = req2.clone();
                let hits3 = hits2.clone();
                tokio::spawn(async move {
                    let raw = read_request(&mut stream).await;
                    let (method, path, headers) = parse_request(&raw);
                    {
                        let mut g = req3.lock().expect("requests lock");
                        g.push(RecordedRequest {
                            method: method.clone(),
                            path: path.clone(),
                            headers: headers.clone(),
                        });
                    }
                    let hit = {
                        let mut g = hits3.lock().expect("hits lock");
                        let e = g.entry(path.clone()).or_insert(0);
                        *e += 1;
                        *e
                    };
                    let _ = hit;
                    let resp = handler(&path, &headers);
                    let _ = stream.write_all(&resp.bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            addr,
            requests,
            hits,
            shutdown,
            handle,
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn recorded_paths(&self) -> Vec<String> {
        self.requests
            .lock()
            .expect("requests lock")
            .iter()
            .map(|r| r.path.clone())
            .collect()
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("requests lock").clone()
    }

    fn hits_for(&self, needle: &str) -> usize {
        self.hits
            .lock()
            .expect("hits lock")
            .iter()
            .filter(|(p, _)| p.contains(needle))
            .map(|(_, n)| *n)
            .sum()
    }

    /// Host pinning: every recorded Host header must be this stub's
    /// authority, and no request path may reference a foreign host.
    fn assert_only_stub_host(&self) {
        let expected = self.addr.to_string();
        for r in self.recorded() {
            if let Some(host) = r.headers.get("host") {
                assert_eq!(host, &expected, "request escaped stub host: {:?}", r.path);
            }
            assert!(
                !r.path.contains("web.archive.org")
                    && !r.path.contains("arquivo.pt")
                    && !r.path.contains("commoncrawl.org"),
                "foreign host leaked into stub path: {}",
                r.path
            );
        }
    }
}

impl Drop for StubServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.handle.abort();
    }
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") && below_content_length(&buf) {
                    break;
                }
                if buf.len() > 1_000_000 {
                    break;
                }
            }
            _ => break,
        }
    }
    buf
}

fn below_content_length(buf: &[u8]) -> bool {
    // GET requests carry no body; stop at header terminator.
    let text = String::from_utf8_lossy(buf);
    if let Some(idx) = text.find("\r\n\r\n") {
        let head = &text[..idx];
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
                && let Ok(n) = v.trim().parse::<usize>()
            {
                return buf.len() >= idx + 4 + n;
            }
        }
        return true;
    }
    false
}

fn parse_request(raw: &[u8]) -> (String, String, BTreeMap<String, String>) {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (method, path, headers)
}

/// Serve `body` honouring a single `Range: bytes=a-b` request with a
/// proper 206 (used for the Common Crawl data-host route).
fn range_response(body: &[u8], headers: &BTreeMap<String, String>) -> StubResponse {
    if let Some(range) = headers.get("range")
        && let Some((a, b)) = parse_range(range)
    {
        let start = a.min(body.len());
        let end = b.map(|e| (e + 1).min(body.len())).unwrap_or(body.len());
        let slice = &body[start..end.min(body.len())];
        return StubResponse::new(206, slice.to_vec()).header(
            "Content-Range",
            &format!("bytes {start}-{}/{}", end.saturating_sub(1), body.len()),
        );
    }
    StubResponse::new(200, body.to_vec())
}

fn parse_range(value: &str) -> Option<(usize, Option<usize>)> {
    let spec = value.trim().strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    let start: usize = a.trim().parse().ok()?;
    let end = if b.trim().is_empty() {
        None
    } else {
        Some(b.trim().parse().ok()?)
    };
    Some((start, end))
}

// ---------------------------------------------------------------------------
// In-test fake HistoricalSource + multi-source hunt semantics
// ---------------------------------------------------------------------------

/// A HistoricalSource double defined IN THIS TEST FILE. Proves the
/// scan-level hunt semantics (shared caps, scope-before-fetch, origin
/// tagging, dedupe) without waiting for the real providers.
struct FakeSource {
    name: &'static str,
    snaps: Vec<SourceSnapshot>,
    texts: HashMap<String, String>,
    fail_urls: HashSet<String>,
    fetched: Arc<Mutex<Vec<String>>>,
    discover_calls: Arc<AtomicUsize>,
}

impl FakeSource {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            snaps: Vec::new(),
            texts: HashMap::new(),
            fail_urls: HashSet::new(),
            fetched: Arc::new(Mutex::new(Vec::new())),
            discover_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
    fn snap(&mut self, ts: &str, url: &str, digest: Option<&str>) {
        self.snaps.push(SourceSnapshot {
            source: self.name,
            timestamp: ts.to_string(),
            original_url: url.to_string(),
            digest: digest.map(str::to_string),
            status: 200,
            mime_is_js: true,
            has_js_extension: true,
        });
    }
    fn text(&mut self, url: &str, body: &str) {
        self.texts.insert(url.to_string(), body.to_string());
    }
    fn fail(&mut self, url: &str) {
        self.fail_urls.insert(url.to_string());
    }
    fn fetched_urls(&self) -> Vec<String> {
        self.fetched.lock().expect("fetched lock").clone()
    }
    fn discover_call_count(&self) -> usize {
        self.discover_calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl HistoricalSource for FakeSource {
    fn name(&self) -> &'static str {
        self.name
    }
    async fn discover_js(
        &self,
        _target: &Url,
        max_snapshots: usize,
        _from_year: u32,
        _to_year: u32,
        _versions_per_url: usize,
    ) -> anyhow::Result<Vec<SourceSnapshot>> {
        self.discover_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .snaps
            .iter()
            .take(max_snapshots.max(1))
            .cloned()
            .collect())
    }
    async fn fetch_text(&self, snap: &SourceSnapshot) -> anyhow::Result<String> {
        self.fetched
            .lock()
            .expect("fetched lock")
            .push(snap.original_url.clone());
        if self.fail_urls.contains(&snap.original_url) {
            anyhow::bail!("fake fetch failure for {}", snap.original_url);
        }
        self.texts
            .get(&snap.original_url)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no fake text for {}", snap.original_url))
    }
}

/// Mirror of the pinned multi-source hunt loop Staff is expected to
/// implement in scan.rs: shared success cap across sources (failures
/// don't consume), scope filter before fetch, origin tagging from
/// `snap.source`, dedupe key (rule, masked, line, asset, origin).
/// When Staff's scan gains a real injection seam, replace this harness
/// with a ScanEngine-level test (see summary "seams needed").
struct HuntOutcome {
    #[allow(dead_code)] // mirror harness return shape; scope test reads hunted only
    findings: Vec<SecretFinding>,
    hunted: usize,
}

async fn hunt_multi_source(
    sources: &[Arc<dyn HistoricalSource>],
    target: &Url,
    scope: &Scope,
    cap: usize,
    discovery_size: usize,
) -> HuntOutcome {
    let mut secrets: HashMap<String, SecretFinding> = HashMap::new();
    let mut hunted = 0usize;
    'outer: for source in sources {
        let snaps = match source.discover_js(target, discovery_size, 0, 0, 2).await {
            Ok(s) => s,
            Err(_) => continue,
        };
        for snap in snaps {
            if hunted >= cap {
                break 'outer;
            }
            let Ok(orig) = Url::parse(&snap.original_url) else {
                continue;
            };
            if !scope.is_allowed(&orig) {
                continue; // scope BEFORE fetch: never fetched
            }
            let text = match source.fetch_text(&snap).await {
                Ok(t) => t,
                Err(_) => continue, // failure does not consume cap
            };
            if text.trim().is_empty() {
                continue;
            }
            hunted += 1;
            let origin = snap.source.to_string();
            for cand in hunter::hunt(&text, &snap.original_url) {
                let key = format!(
                    "{}:{}:{}:{}:{}",
                    cand.rule_id, cand.masked_value, cand.line, snap.original_url, origin
                );
                if secrets.contains_key(&key) {
                    continue;
                }
                let classification = pscon::engine::verifier::classify(&cand);
                secrets.insert(
                    key,
                    SecretFinding {
                        id: Uuid::new_v4(),
                        scan_id: Uuid::nil(),
                        asset_url: snap.original_url.clone(),
                        line: cand.line,
                        column: cand.column,
                        rule_id: cand.rule_id.clone(),
                        provider: cand.provider.clone(),
                        description: cand.description.clone(),
                        severity: cand.severity.clone(),
                        masked_value: cand.masked_value.clone(),
                        entropy: cand.entropy,
                        is_real: Some(true),
                        risk: 0.9,
                        validated: None,
                        context: Some(cand.context.clone()),
                        discovered_at: chrono::Utc::now(),
                        origin: origin.clone(),
                        archive_timestamp: Some(snap.timestamp.clone()),
                        original_url: Some(snap.original_url.clone()),
                        exposure_class: classification.class.clone(),
                        exposure_reason: classification.reason.clone(),
                        validation_status: "not_checked".into(),
                        validation_detail: String::new(),
                    },
                );
            }
            if hunted >= cap {
                break;
            }
        }
    }
    HuntOutcome {
        findings: secrets.into_values().collect(),
        hunted,
    }
}

/// Hunt harness that also returns the union of URLs actually fetched
/// (recorded by the fakes themselves — the authoritative source).
fn fetched_union(sources: &[Arc<FakeSource>]) -> Vec<String> {
    let mut out = Vec::new();
    for s in sources {
        out.extend(s.fetched_urls());
    }
    out
}

/// Drive the PRODUCTION ScanEngine (run_snapshot seam +
/// `historical_sources_override`) with fake sources. Unlike
/// `hunt_multi_source` above (a local mirror of the old sequential
/// loop, kept for the scope test), this exercises the real
/// `hunt_historical`: discover-all-first, global ranking, shared cap.
async fn hunt_via_engine(
    sources: Vec<Arc<dyn HistoricalSource>>,
    target: &Url,
    cap: usize,
    discovery_size: usize,
    tag: &str,
) -> (Vec<SecretFinding>, Uuid) {
    hunt_via_engine_ranked(sources, target, cap, discovery_size, "scored", tag).await
}

async fn hunt_via_engine_ranked(
    sources: Vec<Arc<dyn HistoricalSource>>,
    target: &Url,
    cap: usize,
    discovery_size: usize,
    historical_ranking: &str,
    tag: &str,
) -> (Vec<SecretFinding>, Uuid) {
    let dir = tmpdir(tag);
    let config = test_config(&dir);
    let store = Store::open(&dir.join("pscon.db")).expect("store");
    let engine = ScanEngine::new(
        config.clone(),
        store.clone(),
        pscon::core::EventBus::new(64),
    );
    let mut opts = test_opts(&config);
    opts.archive_max_snapshots = cap;
    opts.archive_discovery_size = discovery_size;
    opts.historical_ranking = historical_ranking.to_string();
    opts.historical_sources_override = Some(sources);
    // Empty snapshot: no live crawl / well-known fetches can interleave;
    // only the historical phase runs, against the fakes.
    let snapshot = ScanSnapshot {
        target: target.to_string(),
        page_url: target.to_string(),
        title: None,
        html: None,
        resources: Vec::new(),
        network: Vec::new(),
        inline_scripts: Vec::new(),
        storage_keys: Vec::new(),
        extension_version: None,
        captured_at: chrono::Utc::now(),
    };
    let record = engine
        .run_snapshot(snapshot, opts)
        .await
        .expect("engine scan completes");
    let findings = store.secrets_for_scan(record.id).expect("secrets");
    (findings, record.id)
}

async fn hunt_via_engine_ranked_versions(
    sources: Vec<Arc<dyn HistoricalSource>>,
    target: &Url,
    cap: usize,
    discovery_size: usize,
    versions_per_url: usize,
    tag: &str,
) -> (Vec<SecretFinding>, Uuid) {
    let dir = tmpdir(tag);
    let config = test_config(&dir);
    let store = Store::open(&dir.join("pscon.db")).expect("store");
    let engine = ScanEngine::new(
        config.clone(),
        store.clone(),
        pscon::core::EventBus::new(64),
    );
    let mut opts = test_opts(&config);
    opts.archive_max_snapshots = cap;
    opts.archive_discovery_size = discovery_size;
    opts.historical_versions_per_url = versions_per_url;
    opts.historical_sources_override = Some(sources);
    // Empty snapshot: no live crawl / well-known fetches can interleave;
    // only the historical phase runs, against the fakes.
    let snapshot = ScanSnapshot {
        target: target.to_string(),
        page_url: target.to_string(),
        title: None,
        html: None,
        resources: Vec::new(),
        network: Vec::new(),
        inline_scripts: Vec::new(),
        storage_keys: Vec::new(),
        extension_version: None,
        captured_at: chrono::Utc::now(),
    };
    let record = engine
        .run_snapshot(snapshot, opts)
        .await
        .expect("engine scan completes");
    let findings = store.secrets_for_scan(record.id).expect("secrets");
    (findings, record.id)
}

fn test_config(data_dir: &Path) -> Config {
    let mut config = Config::default();
    config.general.data_dir = Some(data_dir.to_path_buf());
    config.general.timeout_secs = 30;
    // Sequential batches: cap assertions (which candidates get
    // FETCHED, not just hunted) are only deterministic at
    // concurrency 1 — with the default 16 the whole pool launches
    // in one batch before any cap check runs.
    config.general.concurrency = 1;
    config.recon.rate_limit_per_host_ms = 0;
    config.recon.verify = false;
    config.decisions.enabled = false;
    config.notify.desktop = false;
    config
}

fn test_opts(config: &Config) -> ScanOptions {
    let mut opts = ScanOptions::from_config(config);
    opts.decisions = false;
    opts.notify = false;
    opts.verify = false;
    opts
}

// ---------------------------------------------------------------------------
// 4. Scan-level multi-source behavior via fake HistoricalSource
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_source_shared_success_cap_failures_do_not_consume() {
    let js = fake_js_with_secret();
    let mut a = FakeSource::new("arquivo");
    // All arquivo snaps share one timestamp so the scored order is
    // decided by URL tiebreak (a1<a2<a3) — recency would otherwise
    // let the 2025 commoncrawl snaps outrank them (see below).
    a.snap("20240101000000", "https://example.test/a1.js", Some("DA1"));
    a.snap("20240101000000", "https://example.test/a2.js", Some("DA2"));
    a.snap("20240101000000", "https://example.test/a3.js", Some("DA3"));
    a.text("https://example.test/a1.js", &js);
    a.text("https://example.test/a2.js", &js);
    a.text("https://example.test/a3.js", &js);
    a.fail("https://example.test/a1.js"); // must NOT consume the cap
    let mut c = FakeSource::new("commoncrawl");
    // Same timestamp as arquivo: ranked after a1..a3 on the URL
    // tiebreak, so cap 2 = a2+a3 successes (a1 failure free) and
    // c1/c2 are never fetched despite being discovered.
    c.snap("20240101000000", "https://example.test/c1.js", Some("DC1"));
    c.snap("20240101000000", "https://example.test/c2.js", Some("DC2"));
    c.text("https://example.test/c1.js", &js);
    c.text("https://example.test/c2.js", &js);
    let (a, c) = (Arc::new(a), Arc::new(c));
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _, c.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    // Discovery 6 (3 arquivo + 2 cc snaps available); cap 2.
    // Phase A discovers EVERY source before any fetch. Scored order
    // (all same timestamp, URL tiebreak): a1,a2,a3,c1,c2. Fairness
    // floor then promotes each source's head: a1 (arquivo), c1
    // (commoncrawl) first. Fetch sequence: a1 (fails free), c1
    // (hunted 1), a2 (hunted 2 = cap) => a3/c2 never fetched.
    let (_findings, _id) = hunt_via_engine(sources, &target, 2, 6, "multi-source-cap").await;
    let fetched = fetched_union(&[a.clone(), c.clone()]);
    assert!(
        fetched.contains(&"https://example.test/a1.js".to_string()),
        "a1 attempted (fails free): {fetched:?}"
    );
    assert!(
        fetched.contains(&"https://example.test/a2.js".to_string()),
        "a2 fetched (fills cap after c1): {fetched:?}"
    );
    assert!(
        !fetched.contains(&"https://example.test/a3.js".to_string()),
        "a3 behind the fairness-promoted c1: {fetched:?}"
    );
    assert!(
        fetched.contains(&"https://example.test/c1.js".to_string()),
        "fairness floor: commoncrawl head fetched before arquivo tail: {fetched:?}"
    );
    assert!(
        !fetched.contains(&"https://example.test/c2.js".to_string()),
        "cap reached: c2 must not be fetched: {fetched:?}"
    );
    assert_eq!(
        c.discover_call_count(),
        1,
        "Phase A must discover commoncrawl before fetching; got {}",
        c.discover_call_count()
    );
}

#[tokio::test]
async fn global_ranking_prefers_substantive_over_newest_junk() {
    // Phase 2 Task 6: global scored ranking beats recency. Arquivo
    // offers only the newest __utm.js tracker (2026, junk path);
    // archive offers an older substantive hashed bundle (2021).
    // Cap 1 must fetch the archive bundle, NOT the tracker —
    // under legacy sequential+newest, arquivo-first would win.
    // Source vec puts arquivo FIRST (dispatch order would not save
    // this: arquivo precedes nothing here, tracker would fetch).
    let js = fake_js_with_secret();
    let tracker_url = "https://example.test/__utm.js";
    let bundle_url = "https://example.test/js/main.a1b2c3d4.js";
    let mut a = FakeSource::new("arquivo");
    a.snap("20260101120000", tracker_url, Some("DTRACKER"));
    a.text(tracker_url, &js);
    let mut arc = FakeSource::new("archive");
    arc.snap("20210101120000", bundle_url, Some("DBUNDLE"));
    arc.text(bundle_url, &js);
    let (a, arc) = (Arc::new(a), Arc::new(arc));
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _, arc.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (_findings, _id) = hunt_via_engine(sources, &target, 1, 4, "global-ranking").await;
    let fetched = fetched_union(&[a.clone(), arc.clone()]);
    assert!(
        fetched.contains(&bundle_url.to_string()),
        "substantive older bundle must win cap 1: {fetched:?}"
    );
    assert!(
        !fetched.contains(&tracker_url.to_string()),
        "newest junk tracker must NOT be fetched under cap 1: {fetched:?}"
    );
    assert_eq!(
        a.discover_call_count(),
        1,
        "arquivo discovered in Phase A even though its tracker lost"
    );
}

#[tokio::test]
async fn multi_source_scope_filter_before_fetch() {
    let js = fake_js_with_secret();
    let mut a = FakeSource::new("arquivo");
    a.snap("20240101000000", "https://example.test/in.js", Some("D1"));
    a.snap(
        "20240101000000",
        "https://evil.example.net/out.js",
        Some("D2"),
    );
    a.snap(
        "20240101000000",
        "https://sub.example.test/sub.js",
        Some("D3"),
    );
    a.text("https://example.test/in.js", &js);
    a.text("https://evil.example.net/out.js", &js);
    a.text("https://sub.example.test/sub.js", &js);
    let a = Arc::new(a);
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let scope = Scope::from_target(&target);
    let out = hunt_multi_source(&sources, &target, &scope, 10, 10).await;
    assert_eq!(out.hunted, 2, "only in-scope snapshots hunted");
    let fetched = a.fetched_urls();
    assert!(
        !fetched.iter().any(|u| u.contains("evil")),
        "out-of-scope original must NEVER be fetched: {fetched:?}"
    );
    assert!(fetched.iter().any(|u| u.contains("sub.example.test")));
}

#[tokio::test]
async fn multi_source_cross_source_dedupe_fetches_once() {
    // Phase 2 Task 6 (decision D2): identical (url group, digest)
    // captured by two sources is fetched ONCE, from the winning
    // source. Both fakes carry the same url+digest with the same
    // text/secret; arquivo beats commoncrawl under SOURCE_PRIORITY
    // (archive > arquivo > commoncrawl) and under the test vec order
    // [arquivo, commoncrawl] — either way origem arquivo wins.
    let js = fake_js_with_secret();
    let url = "https://example.test/app.js";
    let mut a = FakeSource::new("arquivo");
    a.snap("20240101000000", url, Some("SAME_DIGEST"));
    a.text(url, &js);
    let mut c = FakeSource::new("commoncrawl");
    c.snap("20240101000000", url, Some("SAME_DIGEST"));
    c.text(url, &js);
    let (a, c) = (Arc::new(a), Arc::new(c));
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _, c.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (findings, _id) = hunt_via_engine(sources, &target, 10, 10, "multi-source-dedupe").await;
    let stripe: Vec<&SecretFinding> = findings
        .iter()
        .filter(|f| f.rule_id == "stripe_secret")
        .collect();
    assert_eq!(
        stripe.len(),
        1,
        "identical content fetched once => one finding: {:?}",
        stripe.iter().map(|f| &f.origin).collect::<Vec<_>>()
    );
    assert_eq!(stripe[0].origin, "arquivo", "arquivo wins over commoncrawl");
    assert_eq!(stripe[0].original_url.as_deref(), Some(url));
    let fetched = fetched_union(&[a.clone(), c.clone()]);
    assert_eq!(fetched.len(), 1, "exactly one fetch: {fetched:?}");
    assert_eq!(fetched[0], url);
    assert_eq!(
        a.fetched_urls().len(),
        1,
        "the single fetch comes from arquivo"
    );
    assert!(
        c.fetched_urls().is_empty(),
        "commoncrawl duplicate must not be fetched: {:?}",
        c.fetched_urls()
    );
}

#[tokio::test]
async fn multi_source_dedupe_keys_distinct_per_origin() {
    // Pins the dedupe-key shape scan.rs uses:
    // rule:masked:line:asset:origin — origin is the ONLY differing part.
    let js = fake_js_with_secret();
    let cands = hunter::hunt(&js, "https://example.test/app.js");
    let stripe = cands
        .iter()
        .find(|c| c.rule_id == "stripe_secret")
        .expect("stripe candidate");
    let key = |origin: &str| {
        format!(
            "{}:{}:{}:{}:{}",
            stripe.rule_id, stripe.masked_value, stripe.line, "https://example.test/app.js", origin
        )
    };
    assert_eq!(key("arquivo"), key("arquivo"), "same source twice = one");
    assert_ne!(key("arquivo"), key("commoncrawl"));
    assert_ne!(key("arquivo"), key("live"));
    assert_ne!(key("arquivo"), key("archive"));
}

// ---------------------------------------------------------------------------
// 4b. Payload content gate (Phase 3): non-JS captures are rejected
// before hunting and never consume the shared success cap.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn payload_gate_rejects_html_error_body_and_passes_cap() {
    // aaa.js sorts first (URL tiebreak, same timestamp) but its
    // capture is an HTML error page; zzz.js is real JS. Cap 1 must
    // fall through to zzz.js — the HTML body must not consume it.
    let js = fake_js_with_secret();
    let html_url = "https://example.test/aaa.js";
    let js_url = "https://example.test/zzz.js";
    let mut a = FakeSource::new("arquivo");
    a.snap("20240101000000", html_url, Some("DHTML"));
    a.snap("20240101000000", js_url, Some("DJS"));
    a.text(
        html_url,
        "<!DOCTYPE html><html><head><title>404</title></head><body>not found</body></html>",
    );
    a.text(js_url, &js);
    let a = Arc::new(a);
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (findings, _id) = hunt_via_engine(sources, &target, 1, 4, "payload-gate-html").await;
    assert!(
        findings.iter().any(|f| f.asset_url == js_url),
        "valid JS after the rejected HTML body must be hunted: {:?}",
        findings.iter().map(|f| &f.asset_url).collect::<Vec<_>>()
    );
    assert!(
        findings.iter().all(|f| f.asset_url != html_url),
        "HTML payload must produce no findings"
    );
}

#[tokio::test]
async fn payload_gate_rejects_pure_json_body() {
    let js = fake_js_with_secret();
    let json_url = "https://example.test/aaa.js";
    let js_url = "https://example.test/zzz.js";
    let mut a = FakeSource::new("arquivo");
    a.snap("20240101000000", json_url, Some("DJSON"));
    a.snap("20240101000000", js_url, Some("DJS"));
    a.text(json_url, "{\"error\":\"not found\"}");
    a.text(js_url, &js);
    let a = Arc::new(a);
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (findings, _id) = hunt_via_engine(sources, &target, 1, 4, "payload-gate-json").await;
    assert!(
        findings.iter().any(|f| f.asset_url == js_url),
        "valid JS must be hunted after rejected JSON: {:?}",
        findings.iter().map(|f| &f.asset_url).collect::<Vec<_>>()
    );
    assert!(findings.iter().all(|f| f.asset_url != json_url));
}

#[tokio::test]
async fn payload_gate_rejects_binary_garbage_body() {
    // Binary Garbage branch: first char NUL after trim => Garbage =>
    // rejected before hunting, never consumes the cap. Mirrors the
    // pure-JSON test with a binary payload at aaa.js / cap-1.
    let js = fake_js_with_secret();
    let bin_url = "https://example.test/aaa.js";
    let js_url = "https://example.test/zzz.js";
    let mut a = FakeSource::new("arquivo");
    a.snap("20240101000000", bin_url, Some("DBIN"));
    a.snap("20240101000000", js_url, Some("DJS"));
    a.text(bin_url, "\u{0}PNG\r\n\u{1a}\n<binary junk bytes>");
    a.text(js_url, &js);
    let a = Arc::new(a);
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (findings, _id) = hunt_via_engine(sources, &target, 1, 4, "payload-gate-garbage").await;
    assert!(
        findings.iter().any(|f| f.asset_url == js_url),
        "valid JS must be hunted after rejected binary: {:?}",
        findings.iter().map(|f| &f.asset_url).collect::<Vec<_>>()
    );
    assert!(
        findings.iter().all(|f| f.asset_url != bin_url),
        "binary garbage payload must produce no findings"
    );
}

#[tokio::test]
async fn payload_gate_whitespace_first_does_not_consume_cap() {
    // Task 7 direct: whitespace-only capture returns false from
    // record_historical_snapshot, so cap 1 still reaches real JS.
    let js = fake_js_with_secret();
    let ws_url = "https://example.test/aaa.js";
    let js_url = "https://example.test/zzz.js";
    let mut a = FakeSource::new("arquivo");
    a.snap("20240101000000", ws_url, Some("DWS"));
    a.snap("20240101000000", js_url, Some("DJS"));
    a.text(ws_url, "   \n\t  ");
    a.text(js_url, &js);
    let a = Arc::new(a);
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (findings, _id) = hunt_via_engine(sources, &target, 1, 4, "payload-gate-ws").await;
    assert!(
        findings.iter().any(|f| f.asset_url == js_url),
        "cap must fall through whitespace capture: {:?}",
        findings.iter().map(|f| &f.asset_url).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn payload_gate_parses_js_mentioning_doctype() {
    // Regression guard: a real bundle mentioning "<!doctype html>"
    // mid-file must still be hunted (prefix-only markup check).
    let js = format!("const t = \"<!doctype html>\";\n{}", fake_js_with_secret());
    let url = "https://example.test/app.js";
    let mut a = FakeSource::new("arquivo");
    a.snap("20240101000000", url, Some("DOK"));
    a.text(url, &js);
    let a = Arc::new(a);
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (findings, _id) = hunt_via_engine(sources, &target, 1, 4, "payload-gate-doctype").await;
    assert!(
        findings.iter().any(|f| f.asset_url == url),
        "JS mentioning doctype mid-file must be hunted: {findings:?}"
    );
}

// ---------------------------------------------------------------------------
// Real ScanEngine coverage today: live site + Wayback scope semantics
// via the stub server (production HttpClient against 127.0.0.1).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scan_engine_live_site_hunts_and_never_leaks_raw_secret() {
    // Production scan path: target page → asset JS → hunter → Store →
    // report files. Asserts the no-raw-secret invariant end-to-end
    // against today's code (the same invariant multi-source hunts must
    // preserve). The fixture JS carries a __FAKE_STRIPE__ placeholder
    // substituted with a runtime-assembled credential.
    let secret = fake_stripe_key();
    let js = fs_read_site_app().replace("__FAKE_STRIPE__", &secret);
    let server = StubServer::start(move |path, _| {
        let clean = path.split('?').next().unwrap_or(path);
        match clean {
            "/" => StubResponse::new(
                200,
                "<!doctype html><html><head><script src=\"/app.js\"></script></head><body>hi</body></html>",
            )
            .header("Content-Type", "text/html"),
            "/app.js" => StubResponse::new(200, js.clone())
                .header("Content-Type", "application/javascript"),
            _ => StubResponse::new(404, "not found"),
        }
    })
    .await;
    let dir = tmpdir("live-scan");
    let config = test_config(&dir);
    let store = Store::open(&dir.join("pscon.db")).expect("store");
    let engine = ScanEngine::new(
        config.clone(),
        store.clone(),
        pscon::core::EventBus::new(64),
    );
    let target = Url::parse(&server.base()).expect("target");
    let record = engine
        .run(target, test_opts(&config))
        .await
        .expect("scan completes");
    let findings = store.secrets_for_scan(record.id).expect("secrets");
    assert!(
        findings.iter().any(|f| f.rule_id == "stripe_secret"),
        "live scan must hunt the fixture stripe key: {:?}",
        findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
    );
    // Raw value must be absent from every stored finding + report file;
    // masked form present.
    for f in &findings {
        assert!(!f.masked_value.contains(&secret));
        assert!(
            !f.context.as_deref().unwrap_or("").contains(&secret),
            "context leaked raw secret"
        );
    }
    let report_dir = dir.join("scans").join(record.id.to_string());
    for name in ["report.md", "report.json", "report.html", "report.sarif"] {
        let text = std::fs::read_to_string(report_dir.join(name))
            .unwrap_or_else(|e| panic!("reading {name}: {e}"));
        assert!(!text.contains(&secret), "{name} leaked the raw secret");
    }
    let md = std::fs::read_to_string(report_dir.join("report.md")).unwrap();
    let stripe = findings
        .iter()
        .find(|f| f.rule_id == "stripe_secret")
        .unwrap();
    assert!(
        md.contains(&stripe.masked_value),
        "md must carry the masked value"
    );
    server.assert_only_stub_host();
}

fn fs_read_site_app() -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/site/app.js");
    std::fs::read_to_string(&p).expect("site fixture app.js")
}

// ---------------------------------------------------------------------------
// 5. Provenance / report rendering for arquivo + commoncrawl origins
// ---------------------------------------------------------------------------

fn provenance_finding(origin: &str, ts: &str, url: &str) -> SecretFinding {
    SecretFinding {
        id: Uuid::new_v4(),
        scan_id: Uuid::nil(),
        asset_url: url.to_string(),
        line: 3,
        column: 14,
        rule_id: "stripe_secret".into(),
        provider: "stripe".into(),
        description: "Stripe live secret key".into(),
        severity: "high".into(),
        masked_value: pscon::engine::hunter::secrets::mask(&fake_stripe_key()),
        entropy: 4.0,
        is_real: Some(true),
        risk: 0.9,
        validated: None,
        context: Some("const k = '<masked>';".into()),
        discovered_at: chrono::Utc::now(),
        origin: origin.to_string(),
        archive_timestamp: Some(ts.to_string()),
        original_url: Some(url.to_string()),
        exposure_class: "live_credential".into(),
        exposure_reason: "test".into(),
        validation_status: "not_checked".into(),
        validation_detail: String::new(),
    }
}

// Pins TODAY's report.rs degradation: only origin=="archive" renders
// "<origin> <ts>", every other origin renders "live". arquivo/
// commoncrawl findings therefore currently show as "live" in md/html
// (finding a seam; see summary). Post-merge (ORIGINS extended +
// renderer generalized) this test must be flipped to expect
// "arquivo <ts>"/"commoncrawl <ts>" — the assertions below encode
// today's honest behavior so the suite stays green pre-merge while
// documenting the gap precisely.
#[tokio::test]
async fn provenance_arquivo_commoncrawl_serialize_and_render() {
    let dir = tmpdir("provenance");
    let config = test_config(&dir);
    let store = Store::open(&dir.join("pscon.db")).expect("store");
    let scan = store.create_scan("https://example.test/").expect("scan");
    let arq = provenance_finding("arquivo", "20080215024905", "https://example.test/utm.js");
    let cc = provenance_finding(
        "commoncrawl",
        "20251014220259",
        "https://example.test/app.js",
    );
    let way = provenance_finding(
        ORIGIN_ARCHIVE,
        "20240101120000",
        "https://example.test/way.js",
    );
    let live = {
        let mut f = provenance_finding(ORIGIN_LIVE, "", "https://example.test/live.js");
        f.archive_timestamp = None;
        f.original_url = None;
        f
    };
    for f in [&arq, &cc, &way, &live] {
        store
            .insert_secret(&SecretFinding {
                scan_id: scan.id,
                ..f.clone()
            })
            .expect("insert secret");
    }
    store
        .finish_scan(
            scan.id,
            pscon::core::ScanStatus::Completed,
            &store.count_for_scan(scan.id).unwrap(),
        )
        .expect("finish");

    // Round-trip through storage keeps provenance intact.
    let stored = store.secrets_for_scan(scan.id).expect("load");
    assert_eq!(stored.len(), 4);
    assert!(
        stored
            .iter()
            .any(|f| f.origin == "arquivo"
                && f.archive_timestamp.as_deref() == Some("20080215024905"))
    );
    assert!(
        stored.iter().any(|f| f.origin == "commoncrawl"
            && f.archive_timestamp.as_deref() == Some("20251014220259"))
    );

    let out = pscon::engine::report::write_reports(&store, scan.id, &config).expect("reports");
    let report_dir = out.parent().expect("report dir");
    let md = std::fs::read_to_string(report_dir.join("report.md")).expect("md");
    let html = std::fs::read_to_string(report_dir.join("report.html")).expect("html");
    let sarif_text = std::fs::read_to_string(report_dir.join("report.sarif")).expect("sarif");
    let json_text = std::fs::read_to_string(report_dir.join("report.json")).expect("json");

    // Markdown origin column: every historical origin renders
    // "<origin> <ts>"; live renders "live".
    assert!(
        md.contains("archive 20240101120000"),
        "md missing wayback provenance:\n{md}"
    );
    assert!(
        md.contains("arquivo 20080215024905"),
        "md missing arquivo provenance:\n{md}"
    );
    assert!(
        md.contains("commoncrawl 20251014220259"),
        "md missing commoncrawl provenance:\n{md}"
    );
    // HTML mirrors md.
    assert!(
        html.contains("arquivo 20080215024905"),
        "html missing arquivo provenance"
    );
    assert!(
        html.contains("commoncrawl 20251014220259"),
        "html missing commoncrawl provenance"
    );
    // SARIF text mentions origin + timestamp; parses as JSON.
    let sarif: serde_json::Value = serde_json::from_str(&sarif_text).expect("sarif json");
    assert_eq!(sarif["version"], "2.1.0");
    // SARIF message carries "(captured <origin> <ts> — <original>)".
    assert!(sarif_text.contains("arquivo"), "sarif origin arquivo");
    assert!(
        sarif_text.contains("commoncrawl"),
        "sarif origin commoncrawl"
    );
    assert!(
        sarif_text.contains("20240101120000"),
        "sarif wayback timestamp present"
    );
    assert!(
        sarif_text.contains("20080215024905"),
        "sarif arquivo timestamp must render"
    );
    // Report JSON keeps the stored origin verbatim.
    let report: serde_json::Value = serde_json::from_str(&json_text).expect("report json");
    let origins: Vec<&str> = report["secrets"]
        .as_array()
        .expect("secrets array")
        .iter()
        .filter_map(|s| s["origin"].as_str())
        .collect();
    for want in ["arquivo", "commoncrawl", "archive", "live"] {
        assert!(
            origins.contains(&want),
            "report.json missing origin {want}: {origins:?}"
        );
    }
    // No raw secret anywhere in reports.
    let raw = fake_stripe_key();
    for (name, text) in [
        ("md", &md),
        ("html", &html),
        ("sarif", &sarif_text),
        ("json", &json_text),
    ] {
        assert!(!text.contains(&raw), "{name} leaked raw secret");
    }
}

#[test]
fn finding_projection_for_historical_origins() {
    // Finding::from_secret must carry arquivo/commoncrawl origins
    // through (and map unknown origins safely). Today it only knows
    // live/archive: arquivo/commoncrawl findings would surface as
    // "live" — this test pins the DESIRED post-merge behavior and is
    // expected to fail until model.rs learns the new origins. It is
    // kept non-gated deliberately: a red test here is the integration
    // signal, documented in the QA summary (see "seams needed").
    let arq = provenance_finding("arquivo", "20080215024905", "https://example.test/utm.js");
    let proj = Finding::from_secret(&arq);
    assert_eq!(proj.origin.as_deref(), Some("arquivo"));
    assert_eq!(proj.url.as_deref(), Some("https://example.test/utm.js"));
}

// ---------------------------------------------------------------------------
// 6. Leak audit E2E: hunt → store (file-backed) → reports → DB bytes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn leak_audit_raw_secret_absent_from_reports_and_db_bytes() {
    let raw = fake_stripe_key();
    let js = format!(
        "// bundle\nconst a = '{}';\nconst b = \"{}\";\nconst mail = 'jane.doe@fixture-corp.example';\n",
        raw, raw
    );
    let dir = tmpdir("leak-audit");
    let config = test_config(&dir);
    let db_path = dir.join("pscon.db");
    let store = Store::open(&db_path).expect("store");
    let scan = store.create_scan("https://example.test/").expect("scan");

    // Hunt through the PRODUCTION hunter (same one scan uses), then
    // classify + store exactly like scan_secrets_origin_text does.
    let cands = hunter::hunt(&js, "https://example.test/app.js");
    assert!(
        cands.iter().any(|c| c.rule_id == "stripe_secret"),
        "hunter must find the assembled credential"
    );
    for cand in &cands {
        assert!(
            !cand.masked_value.contains(&raw),
            "masked leaked raw: {}",
            cand.rule_id
        );
        assert!(
            !cand.context.contains(&raw),
            "context leaked raw: {}",
            cand.rule_id
        );
        let classification = pscon::engine::verifier::classify(cand);
        let finding = SecretFinding {
            id: Uuid::new_v4(),
            scan_id: scan.id,
            asset_url: "https://example.test/app.js".into(),
            line: cand.line,
            column: cand.column,
            rule_id: cand.rule_id.clone(),
            provider: cand.provider.clone(),
            description: cand.description.clone(),
            severity: cand.severity.clone(),
            masked_value: cand.masked_value.clone(),
            entropy: cand.entropy,
            is_real: Some(true),
            risk: 0.9,
            validated: None,
            context: Some(cand.context.clone()),
            discovered_at: chrono::Utc::now(),
            origin: "arquivo".into(),
            archive_timestamp: Some("20080215024905".into()),
            original_url: Some("https://example.test/app.js".into()),
            exposure_class: classification.class.clone(),
            exposure_reason: classification.reason.clone(),
            validation_status: "not_checked".into(),
            validation_detail: String::new(),
        };
        store.insert_secret(&finding).expect("insert");
    }
    store
        .finish_scan(
            scan.id,
            pscon::core::ScanStatus::Completed,
            &store.count_for_scan(scan.id).unwrap(),
        )
        .expect("finish");
    drop(store);

    let store2 = Store::open(&db_path).expect("reopen");
    let out = pscon::engine::report::write_reports(&store2, scan.id, &config).expect("reports");
    drop(store2); // closing the last connection checkpoints the WAL
    let report_dir = out.parent().expect("report dir");
    let masked = pscon::engine::hunter::secrets::mask(&raw);

    for name in ["report.md", "report.json", "report.html", "report.sarif"] {
        let text = std::fs::read_to_string(report_dir.join(name))
            .unwrap_or_else(|e| panic!("reading {name}: {e}"));
        assert!(!text.contains(&raw), "{name} leaked the raw secret");
        assert!(
            text.contains(&masked) || name == "report.sarif",
            "{name} should carry masked value"
        );
    }
    // The sqlite DB FILE bytes (main + WAL if present) must not contain
    // the raw credential or its middle fragment.
    let tail = &raw[8..raw.len() - 4];
    for candidate in [
        db_path.clone(),
        db_path.with_extension("db-wal"),
        db_path.with_extension("db-shm"),
    ] {
        if let Ok(bytes) = std::fs::read(&candidate) {
            assert!(
                !contains_bytes(&bytes, raw.as_bytes()),
                "{} leaked raw secret",
                candidate.display()
            );
            assert!(
                !contains_bytes(&bytes, tail.as_bytes()),
                "{} leaked secret fragment",
                candidate.display()
            );
        }
    }
    // Masked present in the DB too (main file + WAL union: a just-closed
    // WAL-mode DB may still be mid-checkpoint).
    let mut db_bytes = std::fs::read(&db_path).expect("db bytes");
    if let Ok(wal) = std::fs::read(db_path.with_extension("db-wal")) {
        db_bytes.extend_from_slice(&wal);
    }
    assert!(
        contains_bytes(&db_bytes, masked.as_bytes()),
        "masked value must be stored"
    );
}

// ---------------------------------------------------------------------------
// 2. ArquivoClient E2E vs stub (compile-pending on Staff's provider;
//    runs today against the disposable stub trait shape where possible)
// ---------------------------------------------------------------------------

/// Post-merge E2E: Arquivo discovery + fetch against the stub server.
/// Body is written against the REAL client + pinned endpoints; it is
/// #[ignore]d today because the stub client never calls the server.
/// Un-ignore (and wire the client to the stub base URL if Staff's
/// constructor grows a base override — see "seams needed") at
/// integration. CAUTION: endpoint paths below are the documented
/// Arquivo CDX/replay shapes from the brief; adjust to Staff's exact
/// URL construction if it differs.
#[tokio::test]
async fn arquivo_e2e_vs_stub() {
    let cdx = fixture_text("arquivo_cdx.ndjson");
    let replay_js = fixture_text("replay.js");
    let server = StubServer::start(move |path, _| {
        if path.contains("id_/") {
            StubResponse::new(200, replay_js.clone())
                .header("Content-Type", "application/javascript")
        } else {
            StubResponse::new(200, cdx.clone()).header("Content-Type", "application/x-ndjson")
        }
    })
    .await;
    let base = Url::parse(&server.base()).expect("stub base url");
    let client =
        ArquivoClient::with_base_url("pscon-qa/1", 30, 1_000_000, base).expect("construct");
    assert_eq!(client.name(), "arquivo");

    // example.org tree: userinfo row kept (credentials stripped),
    // CSS and non-200 rows filtered.
    let target = Url::parse("https://example.org/").unwrap();
    let snaps = client
        .discover_js(&target, 25, 2000, 2026, 2)
        .await
        .expect("discover example.org");
    assert!(snaps.iter().all(|s| s.source == "arquivo"));
    assert!(snaps.iter().all(|s| s.status == 200));
    assert!(
        snaps.iter().all(|s| !s.original_url.contains('@')),
        "userinfo must be stripped from original_url: {:?}",
        snaps.iter().map(|s| &s.original_url).collect::<Vec<_>>()
    );
    assert!(
        snaps.iter().any(|s| s.original_url.contains("userinfo.js")),
        "userinfo.js row must survive (stripped): {:?}",
        snaps.iter().map(|s| &s.original_url).collect::<Vec<_>>()
    );
    assert!(
        snaps.iter().all(|s| !s.original_url.ends_with(".css")),
        "non-JS must be filtered"
    );
    assert!(
        snaps.iter().all(|s| !s.original_url.contains("dead.js")),
        "non-200 captures must be filtered"
    );

    // mozilla.org tree: newest __utm.js capture wins.
    let target = Url::parse("https://www.mozilla.org/").unwrap();
    let snaps = client
        .discover_js(&target, 25, 2000, 2026, 2)
        .await
        .expect("discover mozilla.org");
    let utm = snaps
        .iter()
        .find(|s| s.original_url.contains("__utm.js"))
        .expect("__utm.js snapshot");
    assert_eq!(utm.timestamp, "20090512031844", "newest-per-URL must win");
    let body = client.fetch_text(utm).await.expect("fetch raw replay");
    assert!(!body.is_empty(), "replay body must not be empty");
    server.assert_only_stub_host();
}

/// Task 13: Arquivo discovery is windowed (two-year windows newest-first,
/// per-window `from`/`to` bounds) instead of one full-range query. With
/// rows only in the newest window (distinct count below the early-stop
/// threshold) the client still descends into older windows, but every
/// request must carry that window's bounds — never the full range.
#[tokio::test]
async fn arquivo_windowed_discovery_per_window_bounds_newest_first() {
    let newest_rows = "\
        {\"url\": \"https://example.org/new-a.js\", \"timestamp\": \"20260101120000\", \"mime\": \"text/javascript\", \"status\": \"200\", \"digest\": \"DNAA\"}\n\
        {\"url\": \"https://example.org/new-b.js\", \"timestamp\": \"20260102120000\", \"mime\": \"text/javascript\", \"status\": \"200\", \"digest\": \"DNAB\"}\n";
    let server = StubServer::start(move |path, _| {
        if path.contains("from=20260101000000") {
            StubResponse::new(200, newest_rows)
        } else {
            StubResponse::new(200, "")
        }
    })
    .await;
    let base = Url::parse(&server.base()).expect("stub base url");
    let client =
        ArquivoClient::with_base_url("pscon-qa/1", 30, 1_000_000, base).expect("construct");
    let target = Url::parse("https://example.org/").unwrap();
    // 2024..=2026 splits into windows (2026,2026) then (2024,2025).
    let snaps = client
        .discover_js(&target, 25, 2024, 2026, 2)
        .await
        .expect("discover");
    assert_eq!(snaps.len(), 2, "{snaps:?}");

    let paths = server.recorded_paths();
    // Two windows x two shapes, newest window first.
    assert_eq!(paths.len(), 4, "{paths:?}");
    for p in &paths[..2] {
        assert!(
            p.contains("from=20260101000000") && p.contains("to=20261231235959"),
            "newest window bounds first: {paths:?}"
        );
    }
    for p in &paths[2..] {
        assert!(
            p.contains("from=20240101000000") && p.contains("to=20251231235959"),
            "older window bounds second: {paths:?}"
        );
    }
    assert!(
        paths
            .iter()
            .all(|p| !(p.contains("from=20240101000000") && p.contains("to=20261231235959"))),
        "no single full-range query may be issued: {paths:?}"
    );
    server.assert_only_stub_host();
}

/// Task 13: early stop — once the newest window yields at least
/// `max(4 * max_snapshots, 500)` distinct JS URLs, older windows are
/// never queried.
#[tokio::test]
async fn arquivo_windowed_discovery_early_stop_skips_older_windows() {
    // 500 distinct JS URLs in the newest window: meets the stop
    // threshold for cap=25 (max(4*25, 500) = 500) exactly.
    let mut newest_rows = String::new();
    for i in 0..500 {
        newest_rows.push_str(&format!(
            "{{\"url\": \"https://example.org/f{i}.js\", \"timestamp\": \"20260101120000\", \
             \"mime\": \"text/javascript\", \"status\": \"200\", \"digest\": \"D{i}\"}}\n"
        ));
    }
    let server = StubServer::start(move |path, _| {
        if path.contains("from=20260101000000") {
            StubResponse::new(200, newest_rows.clone())
        } else {
            StubResponse::new(200, "")
        }
    })
    .await;
    let base = Url::parse(&server.base()).expect("stub base url");
    let client =
        ArquivoClient::with_base_url("pscon-qa/1", 30, 1_000_000, base).expect("construct");
    let target = Url::parse("https://example.org/").unwrap();
    let snaps = client
        .discover_js(&target, 25, 2020, 2026, 2)
        .await
        .expect("discover");
    assert_eq!(snaps.len(), 25, "selection cap still applied");

    let paths = server.recorded_paths();
    assert_eq!(
        paths.len(),
        2,
        "only the newest window (both shapes) may be requested: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .all(|p| p.contains("from=20260101000000") && p.contains("to=20261231235959")),
        "newest-window bounds only: {paths:?}"
    );
    server.assert_only_stub_host();
}

/// Post-merge E2E: Common Crawl discovery (collinfo + CDX), Range
/// fetch, WARC validation against the stub server. Same base-URL
/// caveat as Arquivo (seams needed #1/#2).
#[tokio::test]
async fn commoncrawl_e2e_vs_stub() {
    let collinfo = fixture_text("collinfo.json");
    let cdx = fixture_text("commoncrawl_cdx.ndjson");
    let warc_member = fixture_bytes("cc_warc_member.warc.gz");
    let warc_chunked = fixture_bytes("cc_warc_member_chunked.warc.gz");
    let warc_wrong = fixture_bytes("cc_warc_member_wrong_uri.warc.gz");
    let warc_oversized = fixture_bytes("cc_warc_member_oversized.warc.gz");
    let warc_huge = fixture_bytes("cc_warc_member_huge_decompressed.warc.gz");
    let warc_bad_cl = fixture_bytes("cc_warc_member_bad_cl.warc.gz");
    let server = StubServer::start(move |path, headers| {
        if path.contains("collinfo") {
            StubResponse::new(200, collinfo.clone()).header("Content-Type", "application/json")
        } else if path.contains("CC-MAIN-2019-09") && path.contains("index") {
            StubResponse::new(404, "no such index")
        } else if path.contains("index") {
            StubResponse::new(200, cdx.clone()).header("Content-Type", "application/x-ndjson")
        } else if path.contains("chunked") {
            range_response(&warc_chunked, headers)
        } else if path.contains("wrong-uri") {
            range_response(&warc_wrong, headers)
        } else if path.contains("oversized") {
            range_response(&warc_oversized, headers)
        } else if path.contains("huge") {
            range_response(&warc_huge, headers)
        } else if path.contains("bad-cl") {
            range_response(&warc_bad_cl, headers)
        } else {
            range_response(&warc_member, headers)
        }
    })
    .await;
    let base = Url::parse(&server.base()).expect("stub base url");
    let client = CommonCrawlClient::with_base_urls("pscon-qa/1", 30, 1_000_000, base.clone(), base)
        .expect("construct");
    let target = Url::parse("https://www.mozilla.org/").unwrap();
    // Year filter 2024..=2026; the 2019 collection's index 404s in the
    // stub, so no 2019 rows can appear.
    let snaps = client
        .discover_js(&target, 25, 2024, 2026, 2)
        .await
        .expect("discover");
    assert_eq!(client.name(), "commoncrawl");
    assert!(snaps.iter().all(|s| s.source == "commoncrawl"));
    assert!(
        snaps.iter().all(|s| s.timestamp.starts_with("2025")),
        "year filter must drop 2019 rows: {:?}",
        snaps.iter().map(|s| &s.timestamp).collect::<Vec<_>>()
    );
    let app = snaps
        .iter()
        .find(|s| s.original_url.contains("app.js"))
        .expect("app.js snapshot");
    let body = client
        .fetch_text(app)
        .await
        .expect("range fetch + WARC hunt");
    assert!(
        body.contains("var utm"),
        "WARC payload hunts correctly: {body:?}"
    );
    // Range header was recorded on the data route.
    assert!(
        server.recorded().iter().any(|r| r
            .headers
            .get("range")
            .is_some_and(|v| v.starts_with("bytes="))),
        "Range request must be sent"
    );
    server.assert_only_stub_host();
}

/// Post-merge: 200-instead-of-206 must be refused (data host ignoring
/// Range). Expressed as a standalone ignored test so it can be enabled
/// independently of the happy-path E2E wiring.
#[tokio::test]
async fn commoncrawl_refuses_200_instead_of_206() {
    let warc_member = fixture_bytes("cc_warc_member.warc.gz");
    let cdx = fixture_text("commoncrawl_cdx.ndjson");
    let collinfo = fixture_text("collinfo.json");
    let server = StubServer::start(move |path, _headers| {
        if path.contains("collinfo") {
            StubResponse::new(200, collinfo.clone())
        } else if path.contains("-index") {
            StubResponse::new(200, cdx.clone())
        } else {
            // Data route: deliberately ignore Range, answer 200 with
            // the full member — must be refused (206 required).
            StubResponse::new(200, warc_member.clone())
        }
    })
    .await;
    let base = Url::parse(&server.base()).expect("stub base url");
    let client = CommonCrawlClient::with_base_urls("pscon-qa/1", 30, 1_000_000, base.clone(), base)
        .expect("construct");
    let target = Url::parse("https://www.mozilla.org/").unwrap();
    let snaps = client
        .discover_js(&target, 25, 2024, 2026, 2)
        .await
        .expect("discover");
    let app = snaps
        .iter()
        .find(|s| s.original_url.contains("app.js"))
        .expect("app.js snapshot");
    let err = client
        .fetch_text(app)
        .await
        .expect_err("200-instead-of-206 must be refused");
    assert!(
        format!("{err:#}").contains("206"),
        "error must name the 206 requirement: {err:#}"
    );
}

/// Post-merge: 502 retry-then-succeed on the index route.
#[tokio::test]
async fn commoncrawl_index_502_retry_then_succeed() {
    let cdx = fixture_text("commoncrawl_cdx.ndjson");
    let collinfo = fixture_text("collinfo.json");
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts2 = attempts.clone();
    let server = StubServer::start(move |path, _| {
        if path.contains("collinfo") {
            StubResponse::new(200, collinfo.clone())
        } else if path.contains("index") {
            let n = attempts2.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                StubResponse::new(502, "bad gateway")
            } else {
                StubResponse::new(200, cdx.clone())
            }
        } else {
            StubResponse::new(404, "nope")
        }
    })
    .await;
    let base = Url::parse(&server.base()).expect("stub base url");
    let client = CommonCrawlClient::with_base_urls("pscon-qa/1", 30, 1_000_000, base.clone(), base)
        .expect("construct");
    let target = Url::parse("https://www.mozilla.org/").unwrap();
    let snaps = client
        .discover_js(&target, 25, 2024, 2026, 2)
        .await
        .expect("discover after retry");
    assert!(!snaps.is_empty());
    assert!(
        attempts.load(Ordering::SeqCst) >= 2,
        "index must have been retried"
    );
}

// ---------------------------------------------------------------------------
// 1. Stub-server self-test (proves the harness itself works today)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stub_server_serves_canned_routes_and_records_requests() {
    let server = StubServer::start(|path, _| {
        if path == "/hello" {
            StubResponse::new(200, "world")
        } else if path == "/range" {
            // Range handled by caller below via fixture bytes.
            StubResponse::new(200, "full-body")
        } else {
            StubResponse::new(404, "missing")
        }
    })
    .await;
    let client = reqwest::Client::new();
    let body = client
        .get(format!("{}/hello", server.base()))
        .send()
        .await
        .expect("get hello")
        .text()
        .await
        .expect("body");
    assert_eq!(body, "world");
    assert_eq!(server.hits_for("/hello"), 1);
    let paths = server.recorded_paths();
    assert!(paths.iter().any(|p| p == "/hello"), "{paths:?}");
    server.assert_only_stub_host();

    // Range support: standalone RangeResponder against fixture bytes.
    let warc = fixture_bytes("cc_warc_member.warc.gz");
    let mut hdrs = BTreeMap::new();
    hdrs.insert("range".to_string(), "bytes=0-9".to_string());
    let resp = range_response(&warc, &hdrs);
    assert_eq!(resp.status, 206);
    assert_eq!(resp.body.len(), 10);
    assert!(
        resp.headers
            .iter()
            .any(|(k, v)| k == "Content-Range" && v.starts_with("bytes 0-9/"))
    );
}

#[test]
fn fixtures_are_wellformed() {
    let arq = fixture_text("arquivo_cdx.ndjson");
    for line in arq.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).expect("arquivo NDJSON line");
        assert!(v["url"].is_string() && v["timestamp"].is_string());
    }
    assert!(arq.contains("20080215024905"), "brief-verified Arquivo row");
    assert!(arq.contains("__utm.js"));

    let cc = fixture_text("commoncrawl_cdx.ndjson");
    for line in cc.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).expect("cc NDJSON line");
        assert!(v["filename"].is_string() && v["offset"].is_string() && v["length"].is_string());
    }
    assert!(cc.contains("20251014220259"), "brief-verified CC row");
    assert!(cc.contains("CC-MAIN-2025-43"));

    let coll: serde_json::Value =
        serde_json::from_str(&fixture_text("collinfo.json")).expect("collinfo json");
    assert!(coll.as_array().is_some_and(|a| a.len() >= 2));

    // WARC fixtures decompress to a single response record whose
    // WARC-Target-URI matches the CDX row URL.
    for (name, want_uri) in [
        (
            "cc_warc_member.warc.gz",
            "https://www.mozilla.org/scripts/app.js",
        ),
        (
            "cc_warc_member_chunked.warc.gz",
            "https://www.mozilla.org/scripts/app.js",
        ),
        (
            "cc_warc_member_wrong_uri.warc.gz",
            "https://www.mozilla.org/scripts/other.js",
        ),
    ] {
        let raw = fixture_bytes(name);
        assert_eq!(&raw[..3], &[0x1f, 0x8b, 0x08], "{name} must be gzip");
        let plain = gunzip_fixture(&raw);
        let text = String::from_utf8_lossy(&plain);
        assert!(text.contains("WARC/1.0"), "{name}");
        assert!(
            text.contains(&format!("WARC-Target-URI: {want_uri}")),
            "{name} target uri"
        );
        assert!(text.contains("application/http"), "{name}");
    }
}

/// Decompress a gzip member by piping the fixture through the system
/// `gzip -dc` (no new dev-dependencies allowed; `flate2` is only a
/// transitive reqwest dep and is not directly linkable from tests).
/// This validates fixtures are genuine RFC1952 members, byte-for-byte
/// the same generator used to record them (`gzip -cn`).
fn gunzip_fixture(raw: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new("gzip")
        .args(["-dcf"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("gzip binary required to validate WARC fixtures");
    child
        .stdin
        .as_mut()
        .expect("gzip stdin")
        .write_all(raw)
        .expect("write gzip stdin");
    let out = child.wait_with_output().expect("run gzip");
    assert!(
        out.status.success(),
        "gzip failed on fixture: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

// ---------------------------------------------------------------------------
// 7. Live smoke tests (#[ignore]d, env-gated) — written, not required
//    to pass locally. Enable with PSCON_LIVE_SOURCE_TESTS=1.
// ---------------------------------------------------------------------------

fn live_enabled() -> bool {
    std::env::var("PSCON_LIVE_SOURCE_TESTS").is_ok_and(|v| v == "1")
}

#[tokio::test]
#[ignore = "live smoke: set PSCON_LIVE_SOURCE_TESTS=1"]
async fn live_arquivo_smoke() {
    if !live_enabled() {
        return;
    }
    let client = ArquivoClient::new("pscon-qa-live/1", 60, 2_000_000).expect("construct");
    assert_eq!(client.name(), "arquivo");
    let target = Url::parse("https://www.mozilla.org/").unwrap();
    let snaps = client
        .discover_js(&target, 3, 2020, 2026, 2)
        .await
        .expect("live arquivo discovery");
    for snap in &snaps {
        assert_eq!(snap.source, "arquivo");
        assert!(snap.status == 200);
        let text = client.fetch_text(snap).await.expect("live arquivo fetch");
        assert!(!text.trim().is_empty());
    }
}

#[tokio::test]
#[ignore = "live smoke: set PSCON_LIVE_SOURCE_TESTS=1"]
async fn live_commoncrawl_smoke() {
    if !live_enabled() {
        return;
    }
    let client = CommonCrawlClient::new("pscon-qa-live/1", 60, 2_000_000).expect("construct");
    assert_eq!(client.name(), "commoncrawl");
    let target = Url::parse("https://www.mozilla.org/").unwrap();
    let snaps = client
        .discover_js(&target, 3, 2024, 2026, 2)
        .await
        .expect("live commoncrawl discovery");
    for snap in &snaps {
        assert_eq!(snap.source, "commoncrawl");
        let text = client.fetch_text(snap).await.expect("live cc fetch");
        assert!(!text.trim().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Task 14: early-stop on distinct JS URLs, not raw rows.
// Wayback stub: newest window returns 3000 raw rows but only 3 distinct
// URLs (cap 25) => selection must descend into older windows. CC mirror:
// newest collection returns >=3000 raw rows over 3 distinct URLs => older
// collections must be queried. Old raw-row thresholds stopped early.
// ---------------------------------------------------------------------------

/// Build a Wayback CDX body `total` rows cycling through `urls` (3 distinct
/// URLs, repeated timestamps/digests). Rows are valid JS (status 200,
/// javascript mime) so distinct-canonical counting applies.
fn wayback_dup_cdx_body(urls: &[&str], total: usize, ts_of: &dyn Fn() -> String) -> String {
    let mut out =
        String::from("[[\"timestamp\",\"original\",\"statuscode\",\"mimetype\",\"digest\"]");
    for i in 0..total {
        let u = urls[i % urls.len()];
        out.push_str(&format!(
            ",[\"{}\",\"{}\",\"200\",\"text/javascript\",\"D{}\"]",
            ts_of(),
            u,
            i % 7 // few digests; ranking not under test here
        ));
    }
    out.push(']');
    out
}

#[tokio::test]
async fn wayback_early_stop_distinct_urls_descends_to_older_windows() {
    let urls = [
        "https://example.com/app.js",
        "https://example.com/main.js",
        "https://example.com/bundle.js",
    ];
    let newest = wayback_dup_cdx_body(&urls, 3000, &|| "20250101120000".to_string());
    let older = wayback_dup_cdx_body(&urls, 3, &|| "20210101120000".to_string());
    let server = StubServer::start(move |path, _| {
        if path.contains("from=2024") {
            StubResponse::new(200, newest.clone()).header("Content-Type", "application/json")
        } else {
            StubResponse::new(200, older.clone()).header("Content-Type", "application/json")
        }
    })
    .await;
    let base = Url::parse(&server.base()).expect("stub base url");
    let client =
        pscon::engine::archive::ArchiveClient::with_base_url("pscon-qa/1", 30, 1_000_000, base)
            .expect("construct");
    let target = Url::parse("https://example.com/").unwrap();
    let snaps = client
        .discover_js(&target, 25, 2020, 2025, 2)
        .await
        .expect("discover");
    assert!(!snaps.is_empty(), "3 distinct URLs must still select");
    let paths = server.recorded_paths();
    assert!(
        paths.iter().any(|p| p.contains("from=2020")),
        "older windows MUST be queried when distinct URLs (3) < threshold (500); \
         raw-row stop made this false. Recorded: {paths:?}"
    );
}

#[tokio::test]
async fn commoncrawl_early_stop_distinct_urls_descends_to_older_collections() {
    // Two overlapping collections; newest returns 3000 raw rows over 3
    // distinct URLs, older returns 3 rows. Old code stopped after the
    // newest collection (>=3000 raw rows) and never queried the older one.
    let collinfo = r#"[
        {"id": "CC-MAIN-2025-43", "name": "Oct 2025"},
        {"id": "CC-MAIN-2024-10", "name": "Mar 2024"}
    ]"#;
    let urls = [
        "https://example.com/app.js",
        "https://example.com/main.js",
        "https://example.com/bundle.js",
    ];
    let mk = |total: usize, ts: &str| -> String {
        let mut out = String::new();
        for i in 0..total {
            out.push_str(&format!(
                "{{\"url\": \"{}\", \"timestamp\": \"{}\", \"mime\": \"text/javascript\", \
                 \"status\": \"200\", \"digest\": \"D{}\", \
                 \"filename\": \"crawl-data/CC-MAIN-2025-43/segments/1/crawl/x.warc.gz\", \
                 \"offset\": \"{}\", \"length\": \"100\"}}\n",
                urls[i % urls.len()],
                ts,
                i % 7,
                1000 + i
            ));
        }
        out
    };
    let newest = mk(3000, "20251014220259");
    let older = mk(3, "20241014220259");
    let server = StubServer::start(move |path, _| {
        if path.contains("collinfo") {
            StubResponse::new(200, collinfo.to_string()).header("Content-Type", "application/json")
        } else if path.contains("CC-MAIN-2025-43-index") {
            StubResponse::new(200, newest.clone()).header("Content-Type", "application/x-ndjson")
        } else if path.contains("CC-MAIN-2024-10-index") {
            StubResponse::new(200, older.clone()).header("Content-Type", "application/x-ndjson")
        } else {
            StubResponse::new(404, "nope")
        }
    })
    .await;
    let base = Url::parse(&server.base()).expect("stub base url");
    let client = CommonCrawlClient::with_base_urls("pscon-qa/1", 30, 1_000_000, base.clone(), base)
        .expect("construct");
    let target = Url::parse("https://example.com/").unwrap();
    let snaps = client
        .discover_js(&target, 25, 2020, 2026, 2)
        .await
        .expect("discover");
    assert!(!snaps.is_empty(), "3 distinct URLs must still select");
    let paths = server.recorded_paths();
    assert!(
        paths.iter().any(|p| p.contains("CC-MAIN-2024-10-index")),
        "older collections MUST be queried when distinct URLs (3) < threshold (500); \
         raw-row stop made this false. Recorded: {paths:?}"
    );
}

// ---------------------------------------------------------------------------
// Task 15: legacy "newest" rollback — sequential per-source hunt.
// First source exhausts the shared cap; the second source is never
// even discovered (contrast scored mode, which discovers all first).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn legacy_newest_first_source_exhausts_cap_second_never_discovered() {
    let js = fake_js_with_secret();
    let mut a = FakeSource::new("arquivo");
    a.snap("20240101000000", "https://example.test/a1.js", Some("DA1"));
    a.snap("20240101000000", "https://example.test/a2.js", Some("DA2"));
    a.text("https://example.test/a1.js", &js);
    a.text("https://example.test/a2.js", &js);
    let mut c = FakeSource::new("commoncrawl");
    c.snap("20240101000000", "https://example.test/c1.js", Some("DC1"));
    c.text("https://example.test/c1.js", &js);
    let (a, c) = (Arc::new(a), Arc::new(c));
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _, c.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    // Cap 2 filled entirely by arquivo's two snaps in legacy mode.
    let (_findings, _id) =
        hunt_via_engine_ranked(sources, &target, 2, 6, "newest", "legacy-newest").await;
    assert_eq!(
        c.discover_call_count(),
        0,
        "legacy mode must not discover the second source once the cap is filled: {}",
        c.discover_call_count()
    );
    assert!(
        c.fetched_urls().is_empty(),
        "legacy mode must never fetch from the second source: {:?}",
        c.fetched_urls()
    );
    let fetched = fetched_union(std::slice::from_ref(&a));
    assert_eq!(fetched.len(), 2, "arquivo fills the cap: {fetched:?}");
}

#[tokio::test]
async fn legacy_unknown_ranking_value_falls_back_to_scored() {
    // Unknown ranking strings warn and take the scored path (which
    // discovers every source before fetching).
    let js = fake_js_with_secret();
    let mut a = FakeSource::new("arquivo");
    // Newest junk tracker from arquivo; older substantive bundle via CC.
    a.snap(
        "20260101000000",
        "https://example.test/__utm.js",
        Some("DUTM"),
    );
    a.text("https://example.test/__utm.js", &js);
    let mut c = FakeSource::new("commoncrawl");
    c.snap(
        "20210101000000",
        "https://example.test/main.js",
        Some("DMAIN"),
    );
    c.text("https://example.test/main.js", &js);
    let (a, c) = (Arc::new(a), Arc::new(c));
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _, c.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (_findings, _id) =
        hunt_via_engine_ranked(sources, &target, 1, 4, "bogus-mode", "legacy-unknown").await;
    assert_eq!(
        c.discover_call_count(),
        1,
        "scored fallback discovers all sources first"
    );
    let fetched = fetched_union(std::slice::from_ref(&a));
    assert!(
        !fetched.is_empty(),
        "scored fallback must actually fetch via the scored path: {fetched:?}"
    );
}

// ---------------------------------------------------------------------------
// Task 18: historical_versions_per_url knob — versions=3 hunts all three
// distinct digests of one URL under a generous cap.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn versions_per_url_three_hunts_all_three_digests() {
    let js = fake_js_with_secret();
    let url = "https://example.test/app.js";
    let mut a = FakeSource::new("arquivo");
    a.snap("20190101120000", url, Some("D2019"));
    a.snap("20210101120000", url, Some("D2021"));
    a.snap("20240101120000", url, Some("D2024"));
    a.text(url, &js);
    let a = Arc::new(a);
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();
    let (_findings, _id) =
        hunt_via_engine_ranked_versions(sources, &target, 10, 10, 3, "versions-three").await;
    let fetched = a.fetched_urls();
    assert_eq!(
        fetched.len(),
        3,
        "versions=3 must fetch all three digests: {fetched:?}"
    );
    assert!(fetched.iter().all(|u| u == url), "{fetched:?}");
}

// ---------------------------------------------------------------------------
// Task 19: endpoint provenance — historical hunt stamps origin/timestamp
// on stored endpoints extracted from the captured JS.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn historical_hunt_stamps_endpoint_provenance() {
    let ts = "20210102030405";
    let url = "https://example.test/app.js";
    let body = "fetch('/api/x', {method: 'POST'});\n";
    let mut a = FakeSource::new("arquivo");
    a.snap(ts, url, Some("D19"));
    a.text(url, body);
    let a = Arc::new(a);
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![a.clone() as _];
    let target = Url::parse("https://example.test/").unwrap();

    let dir = tmpdir("endpoint-provenance");
    let config = test_config(&dir);
    let store = Store::open(&dir.join("pscon.db")).expect("store");
    let engine = ScanEngine::new(
        config.clone(),
        store.clone(),
        pscon::core::EventBus::new(64),
    );
    let mut opts = test_opts(&config);
    opts.archive_max_snapshots = 10;
    opts.archive_discovery_size = 10;
    opts.historical_sources_override = Some(sources);
    let snapshot = ScanSnapshot {
        target: target.to_string(),
        page_url: target.to_string(),
        title: None,
        html: None,
        resources: Vec::new(),
        network: Vec::new(),
        inline_scripts: Vec::new(),
        storage_keys: Vec::new(),
        extension_version: None,
        captured_at: chrono::Utc::now(),
    };
    let record = engine
        .run_snapshot(snapshot, opts)
        .await
        .expect("engine scan completes");

    let endpoints = store
        .endpoints_for_scan(record.id)
        .expect("endpoints for scan");
    let hit = endpoints
        .iter()
        .find(|e| e.normalized.contains("/api/x"))
        .unwrap_or_else(|| panic!("expected /api/x endpoint, got {endpoints:?}"));
    assert_eq!(hit.origin, "arquivo", "origin: {hit:?}");
    assert_eq!(
        hit.archive_timestamp.as_deref(),
        Some(ts),
        "archive_timestamp: {hit:?}"
    );
    assert_eq!(hit.inferred_from, None);
}

// ---------------------------------------------------------------------------
// Task 20: related-endpoint inference + verification rescoring.
// Live-site stub scan: the page JS contains only
// `fetch POST /api/v2/orders/123/cancel`. Inference must store
// sibling candidates (refund/confirm/ship/…) with
// `provider = "inferred:sibling-action"`, verify them live (via the
// safe GET conversion), and rescore: refund (stub 200 JSON) promoted
// above ship (stub 404) on priority AND confidence. Budget 0 => no
// inferred rows at all.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn infer_related_endpoints_verified_and_rescored() {
    let server = StubServer::start(|path, _| {
        let clean = path.split('?').next().unwrap_or(path);
        match clean {
            "/" => StubResponse::new(
                200,
                "<!doctype html><html><head><script src=\"/app.js\"></script></head><body>hi</body></html>",
            )
            .header("Content-Type", "text/html"),
            "/app.js" => StubResponse::new(
                200,
                "fetch('/api/v2/orders/123/cancel', {method: 'POST'});\n",
            )
            .header("Content-Type", "application/javascript"),
            // Stub answers path-only (verification converts POST to GET).
            "/api/v2/orders/1/refund" => {
                StubResponse::new(200, "{\"ok\":true}").header("Content-Type", "application/json")
            }
            "/api/v2/orders/1/ship" => StubResponse::new(404, "not found"),
            _ => StubResponse::new(404, "not found"),
        }
    })
    .await;

    let dir = tmpdir("infer-related");
    let config = test_config(&dir);
    let store = Store::open(&dir.join("pscon.db")).expect("store");
    let engine = ScanEngine::new(
        config.clone(),
        store.clone(),
        pscon::core::EventBus::new(64),
    );
    let target = Url::parse(&server.base()).expect("target");
    let mut opts = test_opts(&config);
    opts.verify = true;
    opts.infer_related_endpoints = true;
    opts.max_inferred_endpoints = 10;
    let record = engine.run(target, opts).await.expect("scan completes");

    let endpoints = store
        .endpoints_for_scan(record.id)
        .expect("endpoints for scan");
    let by_path = |needle: &str| {
        endpoints
            .iter()
            .find(|e| e.normalized.contains(needle))
            .unwrap_or_else(|| panic!("expected endpoint containing {needle}: {endpoints:?}"))
    };
    let refund = by_path("/refund");
    let ship = by_path("/ship");
    assert_eq!(refund.provider, "inferred:sibling-action", "{refund:?}");
    assert_eq!(ship.provider, "inferred:sibling-action", "{ship:?}");
    assert!(
        refund
            .inferred_from
            .as_deref()
            .is_some_and(|s| s.contains("sibling-action") && s.contains("/cancel")),
        "refund must carry its evidence chain: {:?}",
        refund.inferred_from
    );
    // Relative ordering only (no absolute numbers): accessible refund
    // promoted (*1.5/+0.3), not_found ship demoted (*0.5).
    assert!(
        refund.priority > ship.priority,
        "refund.priority {} > ship.priority {}",
        refund.priority,
        ship.priority
    );
    assert!(
        refund.confidence > ship.confidence,
        "refund.confidence {} > ship.confidence {}",
        refund.confidence,
        ship.confidence
    );
}

#[tokio::test]
async fn infer_budget_zero_stores_no_inferred_rows() {
    let server = StubServer::start(|path, _| {
        let clean = path.split('?').next().unwrap_or(path);
        match clean {
            "/" => StubResponse::new(
                200,
                "<!doctype html><html><head><script src=\"/app.js\"></script></head><body>hi</body></html>",
            )
            .header("Content-Type", "text/html"),
            "/app.js" => StubResponse::new(
                200,
                "fetch('/api/v2/orders/123/cancel', {method: 'POST'});\n",
            )
            .header("Content-Type", "application/javascript"),
            _ => StubResponse::new(404, "not found"),
        }
    })
    .await;

    let dir = tmpdir("infer-budget-zero");
    let config = test_config(&dir);
    let store = Store::open(&dir.join("pscon.db")).expect("store");
    let engine = ScanEngine::new(
        config.clone(),
        store.clone(),
        pscon::core::EventBus::new(64),
    );
    let target = Url::parse(&server.base()).expect("target");
    let mut opts = test_opts(&config);
    opts.verify = true;
    opts.infer_related_endpoints = true;
    opts.max_inferred_endpoints = 0; // budget 0 => off
    let record = engine.run(target, opts).await.expect("scan completes");

    let endpoints = store
        .endpoints_for_scan(record.id)
        .expect("endpoints for scan");
    assert!(
        endpoints
            .iter()
            .all(|e| !e.provider.starts_with("inferred:")),
        "budget 0 must store no inferred rows: {endpoints:?}"
    );
}

#[tokio::test]
async fn historical_endpoint_attributes_to_its_asset_timeline() {
    // B1: endpoints parsed from a historical payload carry the
    // snapshot's original URL as source_asset (not
    // "{source}:{timestamp}"), so history::build can attribute them
    // to the stored asset version instead of bucketing them as
    // unattributed.
    use pscon::engine::history;

    let mut fake = FakeSource::new("arquivo");
    fake.snap("20210101120000", "https://example.test/app.js", None);
    fake.text(
        "https://example.test/app.js",
        "fetch('/api/historical-items', { method: 'GET' });\n",
    );
    let sources: Vec<Arc<dyn HistoricalSource>> = vec![Arc::new(fake)];

    let dir = tmpdir("historical-attribution");
    let config = test_config(&dir);
    let store = Store::open(&dir.join("pscon.db")).expect("store");
    let engine = ScanEngine::new(
        config.clone(),
        store.clone(),
        pscon::core::EventBus::new(64),
    );
    let mut opts = test_opts(&config);
    opts.archive_max_snapshots = 10;
    opts.archive_discovery_size = 20;
    opts.historical_versions_per_url = 2;
    opts.historical_sources_override = Some(sources);
    let target = Url::parse("https://example.test/").expect("target");
    let snapshot = ScanSnapshot {
        target: target.to_string(),
        page_url: target.to_string(),
        title: None,
        html: None,
        resources: Vec::new(),
        network: Vec::new(),
        inline_scripts: Vec::new(),
        storage_keys: Vec::new(),
        extension_version: None,
        captured_at: chrono::Utc::now(),
    };
    let record = engine
        .run_snapshot(snapshot, opts)
        .await
        .expect("engine scan completes");

    let assets = store.assets_for_scan(record.id).expect("assets");
    let endpoints = store.endpoints_for_scan(record.id).expect("endpoints");
    let secrets = store.secrets_for_scan(record.id).expect("secrets");

    let historical: Vec<_> = endpoints.iter().filter(|e| e.origin == "arquivo").collect();
    assert_eq!(
        historical.len(),
        1,
        "exactly one historical endpoint stored: {endpoints:?}"
    );
    assert_eq!(
        historical[0].source_asset.as_deref(),
        Some("https://example.test/app.js"),
        "endpoint source_asset must be the real asset URL (B1)"
    );
    assert!(
        historical[0].normalized.contains("/api/historical-items"),
        "historical endpoint normalized: {}",
        historical[0].normalized
    );

    let built = history::build(&assets, &endpoints, &secrets);
    assert!(
        built
            .unattributed
            .endpoints
            .iter()
            .all(|e| !(e.origin == "arquivo" && e.normalized.contains("/api/historical-items"))),
        "historical endpoint must not be unattributed: {:?}",
        built.unattributed.endpoints
    );
    let timeline = built
        .timelines
        .iter()
        .find(|t| t.group_key.contains("app.js"))
        .expect("app.js timeline exists");
    assert!(
        timeline
            .versions
            .iter()
            .any(|v| v.origin == "arquivo" && v.timestamp == "20210101120000"),
        "app.js timeline must contain the arquivo version: {:?}",
        timeline.versions
    );
}

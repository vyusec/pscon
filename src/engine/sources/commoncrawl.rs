//! Common Crawl hunting for historical JavaScript.
//!
//! Discovery walks Common Crawl collections newest-first (capped at
//! `MAX_COLLECTIONS` queried collections) and, per collection, runs
//! two CDX index shapes against `index.commoncrawl.org`: a
//! `filter=mime:javascript` shape and an unfiltered shape cut down
//! client-side by JS extension/mimetype checks — mirroring the
//! Wayback provider's two-shape `discover_js`. Rows are NDJSON; a
//! prefix page is never trusted to be complete (JS rows can sit past
//! the SURT-sort page edge), so a full page is logged as possibly
//! truncated and selections proceed with what arrived. No
//! `matchType=domain` mega-scans.
//!
//! Fetch is a ranged read of one gzip WARC member from
//! `data.commoncrawl.org`: the `206` response and its
//! `Content-Range` are required to match the requested byte span
//! exactly (a `200` full-file answer is refused, never streamed),
//! both the compressed and the decompressed bodies are capped at
//! `max_body_bytes`, and the decompressed member is parsed as a
//! WARC record whose embedded HTTP response must be a `200` for the
//! exact `WARC-Target-URI` the snapshot names. Any mismatch is an
//! error — the hunter never runs over the wrong record or a
//! truncated body.
//!
//! The pinned [`SourceSnapshot`] has no room for the
//! filename/offset/length a ranged fetch needs, so this client keeps
//! an internal map from `"{timestamp}|{original_url}|{digest}"` to the index
//! locator, populated by `discover_js`; `fetch_text` on a snapshot
//! this client did not discover is an explicit error. The map is
//! behind a mutex and safe for concurrent fetches.
//!
//! Both hosts are pinned: discovery only ever talks to
//! `index.commoncrawl.org` and fetch only to
//! `data.commoncrawl.org`, with manual redirect re-validation on
//! every hop (see `get_final`), mirroring `archive.rs`.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Datelike;
use futures_util::StreamExt;
use reqwest::header::{HeaderValue, LOCATION, RANGE, USER_AGENT};
use tracing::{debug, warn};
use url::Url;

use super::{HistoricalSource, SourceSnapshot};

/// Ranged-fetch locator for one snapshot: `(filename, offset,
/// length)` in the WARC file.
type Locator = (String, u64, u64);

/// Host serving the collection list and CDX index.
pub const INDEX_HOST: &str = "index.commoncrawl.org";
/// Host serving ranged WARC member reads.
pub const DATA_HOST: &str = "data.commoncrawl.org";

/// Max redirects followed per request. Every hop is re-validated
/// against the pinned host pair over HTTPS (see `get_final`).
const MAX_REDIRECTS: usize = 5;
/// Bounded attempts per index request before the collection/shape is
/// failed (502/504/429/timeouts are the common transient shape).
const INDEX_MAX_ATTEMPTS: u32 = 3;
/// Per-request timeout for index calls. The Common Crawl index is
/// slow even when healthy; this is intentionally generous.
const INDEX_TIMEOUT: Duration = Duration::from_secs(120);
/// Rows requested per collection/shape. A full page means the
/// collection may be truncated server-side, so completeness is only
/// claimed below it (and even then only logged, never trusted).
const INDEX_LIMIT: usize = 5000;
/// Max collections queried per discovery. Older collections are
/// walked only while the newest ones have not already returned enough
/// distinct JS URLs; the cap bounds the worst case on busy hosts.
const MAX_COLLECTIONS: usize = 12;
/// Oldest capture year queried when the config leaves `from_year`
/// unset (0).
const DEFAULT_FROM_YEAR: u32 = 1996;

/// One collection from `collinfo.json` (newest first). Only the
/// fields discovery needs are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Collection {
    id: String,
    from_year: Option<u32>,
    to_year: Option<u32>,
}

/// One parsed NDJSON index row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexRow {
    url: String,
    timestamp: String,
    mime: String,
    /// Raw status field, string- or number-typed in the JSON.
    status: String,
    digest: String,
    filename: String,
    offset: Option<u64>,
    length: Option<u64>,
}

/// How one index response should be treated by the retry loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexOutcome {
    /// HTTP 200 with an NDJSON body.
    Ok,
    /// HTTP 404 "No Captures" — empty for this collection/shape. Not
    /// an error and never worth retrying.
    Empty,
    /// Transient overload (429/5xx/timeout, interstitials): retry.
    Retryable,
    /// Permanent failure (other 4xx): retrying cannot help.
    Permanent,
}

/// One index query shape (see `discover_js`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexShape {
    /// Server-side `mime:javascript` filter.
    Mime,
    /// No mime filter; rows are cut down client-side.
    Extension,
}

/// Response body read under the size cap, with the headers the
/// ranged-fetch validation needs. `truncated` means the body was
/// larger than the cap and only a prefix was kept.
struct CappedBody {
    status: u16,
    body: Vec<u8>,
    truncated: bool,
    content_range: Option<String>,
}

/// Client for Common Crawl (`index.` + `data.` hosts), implementing
/// [`HistoricalSource`]. Only ever used for URLs built by this
/// module, and never follows a redirect off the pinned host pair.
pub struct CommonCrawlClient {
    client: reqwest::Client,
    max_body_bytes: usize,
    /// Index API base (`https://index.commoncrawl.org` in production).
    index_base: Url,
    /// Data host base (`https://data.commoncrawl.org` in production).
    data_base: Url,
    /// Collection list, fetched lazily once per client instance.
    collections: Mutex<Option<Vec<Collection>>>,
    /// Snapshot key (`"{timestamp}|{original_url}|{digest}"`) → ranged-fetch
    /// locator `(filename, offset, length)`, populated by discovery.
    locators: Mutex<HashMap<String, Locator>>,
}

impl CommonCrawlClient {
    /// Build a client with the given user-agent, per-request timeout
    /// (seconds, floored at 5) and body-size cap.
    pub fn new(user_agent: &str, timeout_secs: u64, max_body_bytes: usize) -> Result<Self> {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(user_agent).unwrap_or_else(|_| HeaderValue::from_static("pscon")),
        );
        let client = reqwest::Client::builder()
            .default_headers(headers)
            // Redirects are followed manually in `get_final` so every
            // hop can be re-validated against the pinned hosts.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(timeout_secs.max(5)))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .context("building Common Crawl client")?;
        Ok(Self {
            client,
            max_body_bytes,
            index_base: Url::parse("https://index.commoncrawl.org")
                .expect("static CC index base must parse"),
            data_base: Url::parse("https://data.commoncrawl.org")
                .expect("static CC data base must parse"),
            collections: Mutex::new(None),
            locators: Mutex::new(HashMap::new()),
        })
    }

    /// Build a client against custom index/data bases (tests/stubs).
    /// Pinning follows the bases' scheme/host/port exactly.
    pub fn with_base_urls(
        user_agent: &str,
        timeout_secs: u64,
        max_body_bytes: usize,
        index_base: Url,
        data_base: Url,
    ) -> Result<Self> {
        for (label, base) in [("index", &index_base), ("data", &data_base)] {
            if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
                bail!("invalid Common Crawl {label} base URL: {base}");
            }
        }
        let mut client = Self::new(user_agent, timeout_secs, max_body_bytes)?;
        client.index_base = index_base;
        client.data_base = data_base;
        Ok(client)
    }

    /// True only for URLs on this client's index or data base (scheme,
    /// host, and port must match one of the bases exactly).
    fn allowed(&self, url: &Url) -> bool {
        [self.index_base.clone(), self.data_base.clone()]
            .iter()
            .any(|base| {
                url.scheme() == base.scheme()
                    && url.port() == base.port()
                    && url.host_str().is_some_and(|h| {
                        normalize_host(h) == normalize_host(base.host_str().unwrap_or_default())
                    })
            })
    }

    fn build_index_url_at(&self, collection_id: &str, base: &str, shape: IndexShape) -> Url {
        build_index_url_at_base(&self.index_base, collection_id, base, shape)
    }

    fn data_url_at(&self, filename: &str) -> Result<Url> {
        data_url_at_base(&self.data_base, filename)
    }

    /// Fetch `url`, following up to `MAX_REDIRECTS` redirects
    /// manually. The initial URL and every redirect target must be
    /// HTTPS URLs on one of the pinned Common Crawl hosts; anything
    /// else is refused before it is requested. `extra_headers`
    /// (e.g. `Range`) are re-sent on every hop. Returns the final
    /// URL actually fetched plus the capped body.
    async fn get_final(
        &self,
        url: &Url,
        timeout: Option<Duration>,
        extra_headers: &[(reqwest::header::HeaderName, HeaderValue)],
    ) -> Result<(Url, CappedBody)> {
        if !self.allowed(url) {
            bail!("refusing non-Common-Crawl URL: {url}");
        }
        let mut current = url.clone();
        for hop in 0..=MAX_REDIRECTS {
            let mut builder = self.client.get(current.clone());
            for (name, value) in extra_headers {
                builder = builder.header(name.clone(), value.clone());
            }
            if let Some(t) = timeout {
                builder = builder.timeout(t);
            }
            let resp = builder
                .send()
                .await
                .with_context(|| format!("requesting {current}"))?;
            if !resp.status().is_redirection() {
                let body = self.read_capped(resp).await?;
                return Ok((current, body));
            }
            let Some(location) = resp.headers().get(LOCATION) else {
                // 3xx without a Location header: surface it as the
                // final response and let the caller classify it.
                let body = self.read_capped(resp).await?;
                return Ok((current, body));
            };
            if hop == MAX_REDIRECTS {
                bail!("too many redirects fetching Common Crawl URL (>{MAX_REDIRECTS})");
            }
            let location = location
                .to_str()
                .context("non-UTF8 redirect Location from Common Crawl")?;
            let next = current
                .join(location)
                .with_context(|| format!("resolving Common Crawl redirect {location}"))?;
            if !self.allowed(&next) {
                bail!("refusing redirect off Common Crawl hosts: {next}");
            }
            debug!(from = %current, to = %next, "commoncrawl redirect");
            current = next;
        }
        bail!("too many redirects fetching Common Crawl URL (>{MAX_REDIRECTS})")
    }

    /// Read a response body up to `max_body_bytes`. A body larger
    /// than the cap is cut at the cap and flagged `truncated` —
    /// callers must decide explicitly what that means (index bodies
    /// mark their collection/shape incomplete; ranged WARC bodies
    /// are refused outright). Never hunts silently.
    async fn read_capped(&self, resp: reqwest::Response) -> Result<CappedBody> {
        let status = resp.status().as_u16();
        let content_range = resp
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let mut stream = resp.bytes_stream();
        let mut out = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("reading Common Crawl response body")?;
            if out.len() + chunk.len() > self.max_body_bytes {
                // Invariant: `out.len() <= max_body_bytes`, so `keep`
                // is in bounds for `chunk` (which is longer than it).
                let keep = self.max_body_bytes - out.len();
                out.extend_from_slice(&chunk[..keep]);
                truncated = true;
                break;
            }
            out.extend_from_slice(&chunk);
        }
        Ok(CappedBody {
            status,
            body: out,
            truncated,
            content_range,
        })
    }

    /// The collection list, fetched once per client instance and
    /// cached. A failed fetch is not cached (the next discovery
    /// retries), mirroring the index retry policy.
    async fn collections(&self) -> Result<Vec<Collection>> {
        {
            let cached = self
                .collections
                .lock()
                .map_err(|_| anyhow::anyhow!("collection cache lock poisoned"))?;
            if let Some(c) = cached.as_ref() {
                return Ok(c.clone());
            }
        }
        let url = self
            .index_base
            .join("/collinfo.json")
            .expect("static collinfo path must join");
        let (_, capped) = self
            .fetch_index(&url, "collinfo")
            .await
            .context("fetching Common Crawl collections")?;
        let collections = parse_collinfo(&capped.body);
        let mut slot = self
            .collections
            .lock()
            .map_err(|_| anyhow::anyhow!("collection cache lock poisoned"))?;
        *slot = Some(collections.clone());
        Ok(collections)
    }

    /// One index request with bounded retries. Transient failures
    /// (429/5xx, timeouts) are retried with backoff; a 404
    /// "No Captures" body is an empty result, not an error.
    async fn fetch_index(&self, url: &Url, what: &str) -> Result<(Vec<IndexRow>, CappedBody)> {
        let mut last_msg = String::new();
        for attempt in 1..=INDEX_MAX_ATTEMPTS {
            match self.get_final(url, Some(INDEX_TIMEOUT), &[]).await {
                Ok((_, capped)) => match classify_index(capped.status, &capped.body) {
                    IndexOutcome::Ok => {
                        let rows = parse_ndjson(&capped.body);
                        return Ok((rows, capped));
                    }
                    IndexOutcome::Empty => {
                        return Ok((Vec::new(), capped));
                    }
                    IndexOutcome::Retryable => {
                        last_msg = format!("index transient HTTP {} for {what}", capped.status);
                    }
                    IndexOutcome::Permanent => {
                        bail!(
                            "index query failed permanently HTTP {} for {what}",
                            capped.status
                        );
                    }
                },
                Err(err) => {
                    last_msg = format!("{err:#}");
                }
            }
            if attempt < INDEX_MAX_ATTEMPTS {
                let delay = index_backoff(attempt);
                warn!(attempt, delay_secs = delay.as_secs(), reason = %last_msg, "commoncrawl index retrying");
                tokio::time::sleep(delay).await;
            }
        }
        bail!("{last_msg}")
    }

    /// Query one collection/shape and return its rows plus whether
    /// the page is known-complete. A full page (size-truncated or at
    /// the row limit) is logged as possibly-truncated: prefix pages
    /// are SURT-sorted, so JS rows may sit beyond the edge.
    async fn fetch_collection(
        &self,
        id: &str,
        base: &str,
        shape: IndexShape,
    ) -> Result<(Vec<IndexRow>, bool)> {
        let url = self.build_index_url_at(id, base, shape);
        let (rows, capped) = self
            .fetch_index(&url, &format!("collection {id}"))
            .await
            .with_context(|| format!("querying Common Crawl collection {id}"))?;
        let complete = !capped.truncated && rows.len() < INDEX_LIMIT;
        if !complete {
            warn!(
                collection = id,
                shape = ?shape,
                rows = rows.len(),
                truncated = capped.truncated,
                "commoncrawl index page may be truncated; JS rows can sit beyond the prefix page edge"
            );
        }
        Ok((rows, complete))
    }
}

#[async_trait::async_trait]
impl HistoricalSource for CommonCrawlClient {
    fn name(&self) -> &'static str {
        "commoncrawl"
    }

    /// Discover JS captures under `target`'s host (exact host +
    /// subdomains), newest first.
    ///
    /// Collections overlapping `[from_year, to_year]` (0 = defaults)
    /// are walked newest→oldest, at most `MAX_COLLECTIONS` of them,
    /// stopping early once the newest collections returned enough
    /// *distinct* canonical JS URLs (`max(4 × max_snapshots, 500)`):
    /// raw-row counts inflate with duplicate shapes/collections and
    /// would starve older captures. Collections/shapes that fail are
    /// logged and skipped; if every query failed the error is
    /// explicit rather than an empty result masquerading as
    /// "no captures".
    async fn discover_js(
        &self,
        target: &Url,
        max_snapshots: usize,
        from_year: u32,
        to_year: u32,
        versions_per_url: usize,
    ) -> Result<Vec<SourceSnapshot>> {
        let host = normalize_host(
            target
                .host_str()
                .context("target has no host for Common Crawl lookup")?,
        );
        if host.is_empty() {
            bail!("target has empty host for Common Crawl lookup");
        }
        let to_year = if to_year == 0 {
            current_year()
        } else {
            to_year
        };
        let from_year = if from_year == 0 {
            DEFAULT_FROM_YEAR
        } else {
            from_year
        };
        if from_year > to_year {
            bail!("invalid Common Crawl year range {from_year}..={to_year}");
        }
        let collections = select_collections(&self.collections().await?, from_year, to_year);
        if collections.is_empty() {
            bail!("no Common Crawl collections overlap {from_year}..={to_year}");
        }
        // Prefix query on the www-stripped base: index prefix matching
        // canonicalizes the host, so `example.com/*` also returns
        // `www.example.com` rows. (Scope is re-checked per original
        // URL before any fetch, against the *target* host.)
        let base = cdx_base_host(&host);

        let mut all_rows: Vec<IndexRow> = Vec::new();
        let mut failed = 0usize;
        let mut incomplete = 0usize;
        // Early-stop on *distinct* canonical JS URLs, not raw rows:
        // duplicate shapes/collections inflate raw counts and starve
        // older captures. Rows failing canonicalization are skipped by
        // selection anyway, so only Ok canonicals count.
        let mut distinct_js_urls: HashSet<String> = HashSet::new();
        let stop_after = max_snapshots.saturating_mul(4).max(500);
        for (queried, collection) in collections.iter().enumerate() {
            if queried >= MAX_COLLECTIONS {
                debug!(
                    host,
                    queried, "commoncrawl collection cap reached; stopping descent"
                );
                break;
            }
            for shape in [IndexShape::Mime, IndexShape::Extension] {
                match self.fetch_collection(&collection.id, &base, shape).await {
                    Ok((rows, complete)) => {
                        debug!(host, collection = %collection.id, shape = ?shape, rows = rows.len(), complete, "commoncrawl index");
                        if !complete {
                            incomplete += 1;
                        }
                        for row in &rows {
                            // Count only rows selection would keep:
                            // JS, canonicalizable, plausible timestamp,
                            // in-tree — mirroring `select_snapshots`.
                            if is_js_row(row)
                                && normalize_timestamp(&row.timestamp).is_some()
                                && let Some(canonical) = canonicalize_original(&row.url)
                                && host_belongs(&canonical, &host)
                            {
                                distinct_js_urls.insert(canonical);
                            }
                        }
                        all_rows.extend(rows);
                    }
                    Err(err) => {
                        failed += 1;
                        warn!(host, collection = %collection.id, shape = ?shape, %err, "commoncrawl index failed");
                    }
                }
            }
            if distinct_js_urls.len() >= stop_after {
                debug!(
                    host,
                    distinct = distinct_js_urls.len(),
                    rows = all_rows.len(),
                    "commoncrawl early stop: newest collections returned ample distinct JS URLs"
                );
                break;
            }
        }

        if all_rows.is_empty() && failed > 0 {
            bail!(
                "Common Crawl discovery for {host} retrieved nothing: {failed} index querie(s) failed, {incomplete} incomplete"
            );
        }
        if failed > 0 || incomplete > 0 {
            warn!(
                host,
                failed,
                incomplete,
                rows = all_rows.len(),
                "commoncrawl discovery partial"
            );
        }

        // Defense in depth: drop rows whose capture year falls outside
        // the requested range even if their collection overlapped it
        // (mixed/poisoned index pages must not leak out-of-window rows).
        all_rows.retain(|row| {
            row.timestamp
                .get(..4)
                .and_then(|y| y.parse::<u32>().ok())
                .is_some_and(|year| (from_year..=to_year).contains(&year))
        });

        let (snaps, locators) = select_snapshots(&all_rows, &host, max_snapshots, versions_per_url);
        {
            let mut map = self
                .locators
                .lock()
                .map_err(|_| anyhow::anyhow!("locator map lock poisoned"))?;
            map.extend(locators);
        }
        debug!(host, snaps = snaps.len(), "commoncrawl snapshots selected");
        Ok(snaps)
    }

    /// Fetch one snapshot's JS payload via a ranged WARC-member
    /// read. Refuses non-206 responses, mismatched `Content-Range`s,
    /// oversized compressed/decompressed bodies, WARC/HTTP target
    /// mismatches and non-200 payloads instead of hunting them.
    async fn fetch_text(&self, snap: &SourceSnapshot) -> Result<String> {
        let key = snapshot_key(snap);
        let (filename, offset, length) = {
            let map = self
                .locators
                .lock()
                .map_err(|_| anyhow::anyhow!("locator map lock poisoned"))?;
            map.get(&key)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown snapshot (discover first): {key}"))?
        };
        validate_filename(&filename)
            .with_context(|| format!("invalid WARC filename for {}", snap.original_url))?;
        let end = offset
            .checked_add(length)
            .and_then(|e| e.checked_sub(1))
            .context("WARC byte range overflow")?;
        let url = self.data_url_at(&filename)?;
        let range_value = HeaderValue::from_str(&format!("bytes={offset}-{end}"))
            .context("building Range header")?;
        let headers = [(RANGE, range_value)];
        let (final_url, capped) = self.get_final(&url, None, &headers).await?;
        if !self.allowed(&final_url) {
            bail!(
                "WARC fetch for {} redirected off Common Crawl hosts: {final_url}",
                snap.original_url
            );
        }
        validate_range_response(capped.status, capped.content_range.as_deref(), offset, end)
            .with_context(|| format!("ranged WARC fetch for {}", snap.original_url))?;
        if capped.truncated || capped.body.len() as u64 != length {
            bail!(
                "ranged WARC body for {} is {}; refusing to hunt a partial member",
                snap.original_url,
                if capped.truncated {
                    format!(
                        "truncated at {} bytes (expected {length})",
                        capped.body.len()
                    )
                } else {
                    format!("{} bytes (expected {length})", capped.body.len())
                }
            );
        }
        let warc = gunzip_capped(&capped.body, self.max_body_bytes)
            .with_context(|| format!("decompressing WARC member for {}", snap.original_url))?;
        let payload = parse_warc_payload(&warc, &snap.original_url, self.max_body_bytes)
            .with_context(|| format!("parsing WARC record for {}", snap.original_url))?;
        Ok(String::from_utf8_lossy(&payload).into_owned())
    }
}

/// Lowercase a host and strip trailing dots (`EXAMPLE.com.` →
/// `example.com`). Ports and userinfo are not part of
/// `Url::host_str`, so callers comparing hosts never see them.
fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// True only for HTTPS URLs on one of the pinned Common Crawl hosts
/// (case- and trailing-dot-insensitive).
#[cfg(test)]
fn is_cc_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url
            .host_str()
            .is_some_and(|h| matches!(normalize_host(h).as_str(), INDEX_HOST | DATA_HOST))
}

/// True when `original`'s host equals `host` or is a subdomain of
/// it. `host` is normalized first, so callers may pass any casing.
fn host_belongs(original: &str, host: &str) -> bool {
    let Ok(u) = Url::parse(original) else {
        return false;
    };
    let Some(h) = u.host_str() else {
        return false;
    };
    let h = normalize_host(h);
    let host = normalize_host(host);
    h == host || h.ends_with(&format!(".{host}"))
}

/// The prefix-query base for a host: `www.` stripped (index prefix
/// matching canonicalizes, so the apex prefix also returns `www.`
/// rows).
fn cdx_base_host(host: &str) -> String {
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

/// Canonical form of an archived original URL, or `None` if it is
/// not an absolute http(s) URL with a host. Mirrors the Wayback
/// provider: the `url` parser normalizes (spaces/unicode become
/// percent-encoded, pre-encoded escapes are preserved, default
/// ports drop), the fragment and any userinfo are removed, and a
/// domain host is lowercased with trailing dots stripped.
fn canonicalize_original(raw: &str) -> Option<String> {
    let mut u = Url::parse(raw).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.host_str()?;
    u.set_fragment(None);
    let _ = u.set_username("");
    let _ = u.set_password(None);
    if let Some(url::Host::Domain(domain)) = u.host() {
        let domain = domain.to_string();
        let normalized = normalize_host(&domain);
        if u.set_host(Some(&normalized)).is_err() {
            return None;
        }
    }
    Some(u.to_string())
}

/// Validate and normalize a Common Crawl timestamp
/// (`YYYYMMDDHHMMSS`). Returns the trimmed timestamp, or `None` if
/// it is not a plausible 14-digit capture time. (Per-month day
/// counts are not checked; the timestamp is only ever compared
/// lexicographically and echoed back.)
fn normalize_timestamp(ts: &str) -> Option<String> {
    let ts = ts.trim();
    if ts.len() != 14 || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: u32 = ts[..4].parse().ok()?;
    let month: u32 = ts[4..6].parse().ok()?;
    let day: u32 = ts[6..8].parse().ok()?;
    let hour: u32 = ts[8..10].parse().ok()?;
    let minute: u32 = ts[10..12].parse().ok()?;
    let second: u32 = ts[12..14].parse().ok()?;
    // Second 60 tolerated for leap-second captures.
    let plausible = (1970..=2100).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second <= 60;
    plausible.then(|| ts.to_string())
}

/// Current UTC year, for `to_year = 0` ("up to now") configs.
fn current_year() -> u32 {
    u32::try_from(chrono::Utc::now().year()).unwrap_or(1970)
}

/// True for HTTP statuses worth retrying after a pause: request
/// timeout, too-early / too-many-requests, and server/gateway
/// errors.
fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429) || (500..=599).contains(&status)
}

/// Backoff before the next index attempt: 3s, 6s, 12s, capped at 24s.
fn index_backoff(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(3);
    Duration::from_secs(3 * 2u64.pow(shift))
}

/// Classify an index response for the retry loop. Index failure
/// modes under load: 429/502/504 and HTML gateway pages; a 404
/// "No Captures" JSON body is a clean empty result.
fn classify_index(status: u16, body: &[u8]) -> IndexOutcome {
    if status == 404 {
        return IndexOutcome::Empty;
    }
    if status != 200 {
        if is_retryable_status(status) {
            return IndexOutcome::Retryable;
        }
        return IndexOutcome::Permanent;
    }
    if body.is_empty() {
        return IndexOutcome::Retryable;
    }
    // A 200 index body is NDJSON rows; an HTML gateway/interstitial
    // page (starts with `<`) means transient overload.
    if body.trim_ascii().first() == Some(&b'<') {
        return IndexOutcome::Retryable;
    }
    IndexOutcome::Ok
}

/// Build one index URL for a collection and shape. The collection
/// id comes from the (trusted-shape) collection list, but it is
/// still percent-encoded into the path segment so a poisoned list
/// entry cannot walk the URL off the index host.
#[cfg(test)]
fn build_index_url(collection_id: &str, base: &str, shape: IndexShape) -> Url {
    let prod =
        Url::parse("https://index.commoncrawl.org").expect("static CC index base must parse");
    build_index_url_at_base(&prod, collection_id, base, shape)
}

fn build_index_url_at_base(
    index_base: &Url,
    collection_id: &str,
    base: &str,
    shape: IndexShape,
) -> Url {
    let segment = urlencoding_segment(collection_id);
    let mut url = index_base
        .join(&format!("/{segment}-index"))
        .expect("index endpoint must parse");
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("url", &format!("{base}/*"));
        q.append_pair("output", "json");
        q.append_pair(
            "fl",
            "url,timestamp,mime,status,digest,filename,offset,length",
        );
        q.append_pair("filter", "status:200");
        if shape == IndexShape::Mime {
            q.append_pair("filter", "mime:javascript");
        }
        q.append_pair("limit", &INDEX_LIMIT.to_string());
    }
    url
}

/// Percent-encode one path segment (everything outside the RFC 3986
/// unreserved set). Used for the collection id so a hostile list
/// entry (`../x?y`) cannot reshape the index URL.
fn urlencoding_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Parse a `collinfo.json` body into collections, newest first (the
/// endpoint's order is preserved). Entries without a parseable
/// `id` are dropped; unparseable `from`/`to` years stay `None`
/// (treated as overlapping everything by `collection_overlaps`).
fn parse_collinfo(body: &[u8]) -> Vec<Collection> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(rows) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for row in rows {
        let Some(id) = row.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let id = id.trim();
        if id.is_empty() {
            continue;
        }
        out.push(Collection {
            id: id.to_string(),
            from_year: row
                .get("from")
                .and_then(|v| v.as_str())
                .and_then(year_of_iso),
            to_year: row.get("to").and_then(|v| v.as_str()).and_then(year_of_iso),
        });
    }
    out
}

/// Year of an ISO-ish timestamp (`2026-11-06T12:17:38`), or `None`
/// when the first four bytes are not a plausible year.
fn year_of_iso(ts: &str) -> Option<u32> {
    let ts = ts.trim();
    if ts.len() < 4 || !ts[..4].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: u32 = ts[..4].parse().ok()?;
    (1900..=2200).contains(&year).then_some(year)
}

/// True when a collection's `[from_year, to_year]` window overlaps
/// the requested range. A missing bound is open-ended.
fn collection_overlaps(c: &Collection, from_year: u32, to_year: u32) -> bool {
    let c_from = c.from_year.unwrap_or(0);
    let c_to = c.to_year.unwrap_or(u32::MAX);
    c_from <= to_year && from_year <= c_to
}

/// Collections overlapping `[from_year, to_year]`, newest first
/// (input order), with no cap applied here — the walk cap lives in
/// `discover_js`.
fn select_collections(all: &[Collection], from_year: u32, to_year: u32) -> Vec<Collection> {
    all.iter()
        .filter(|c| collection_overlaps(c, from_year, to_year))
        .cloned()
        .collect()
}

/// Read a JSON value as a string-or-number integer-ish field.
/// Index rows normally carry strings; numbers are accepted too.
fn value_as_string(value: Option<&serde_json::Value>) -> String {
    match value {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// Parse a u64 from a string-or-number JSON field.
fn value_as_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    match value {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_f64().and_then(|f| u64::try_from(f as i64).ok())),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Parse NDJSON index rows (one JSON object per line). Blank lines
/// and unparseable lines are skipped; lines missing `url` or
/// `timestamp` are dropped here, the rest are filtered at selection.
fn parse_ndjson(body: &[u8]) -> Vec<IndexRow> {
    let text = String::from_utf8_lossy(body);
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if !value.is_object() {
            continue;
        }
        let url = value_as_string(value.get("url"));
        let timestamp = value_as_string(value.get("timestamp"));
        if url.trim().is_empty() || timestamp.trim().is_empty() {
            continue;
        }
        out.push(IndexRow {
            url,
            timestamp,
            mime: value_as_string(value.get("mime")),
            status: value_as_string(value.get("status")),
            digest: value_as_string(value.get("digest")),
            filename: value_as_string(value.get("filename")),
            offset: value_as_u64(value.get("offset")),
            length: value_as_u64(value.get("length")),
        });
    }
    out
}

fn js_extension(original: &str) -> bool {
    let path_end = original.find(['?', '#']).unwrap_or(original.len());
    let lower = original[..path_end].to_ascii_lowercase();
    lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".jsx")
}

fn is_js_row(row: &IndexRow) -> bool {
    let mime = row.mime.to_ascii_lowercase();
    mime.contains("javascript") || mime.contains("ecmascript") || js_extension(&row.url)
}

fn is_status_200(status: &str) -> bool {
    status.trim() == "200"
}

/// Internal-map key for one snapshot.
fn snapshot_key(snap: &SourceSnapshot) -> String {
    locator_key(&snap.timestamp, &snap.original_url, snap.digest.as_deref())
}

/// Locator-map key: `"{timestamp}|{original_url}|{digest}"` (digest =
/// trimmed digest string, empty when `None`). The digest component
/// keeps two same-second captures of one URL with different content
/// from colliding on a single ranged-fetch locator.
fn locator_key(timestamp: &str, original_url: &str, digest: Option<&str>) -> String {
    format!(
        "{}|{}|{}",
        timestamp,
        original_url,
        digest.map(str::trim).unwrap_or_default()
    )
}

/// Merge index rows from all collections/shapes into the snapshots
/// to hunt: HTTP-200 JS captures in the target host tree with a
/// valid ranged-fetch locator, handed to the shared
/// [`crate::engine::sources::rank::rank_candidates`] for
/// multi-version retention + score ordering (top
/// `max_snapshots` at least 1). Returns the snapshots plus the
/// locator map entries (`filename`/`offset`/`length`) for the kept
/// ones only, keyed by `snapshot_key`.
fn select_snapshots(
    rows: &[IndexRow],
    host: &str,
    max_snapshots: usize,
    versions_per_url: usize,
) -> (Vec<SourceSnapshot>, Vec<(String, Locator)>) {
    let mut cands: Vec<crate::engine::sources::rank::Candidate> = Vec::new();
    let mut locator_map: HashMap<String, Locator> = HashMap::new();
    for row in rows {
        if !is_js_row(row) {
            continue;
        }
        // Status is required when present; a missing status rides
        // along (the WARC payload's own 200 check still gates it).
        if !row.status.trim().is_empty() && !is_status_200(&row.status) {
            continue;
        }
        let Some(timestamp) = normalize_timestamp(&row.timestamp) else {
            continue;
        };
        let Some(original) = canonicalize_original(&row.url) else {
            continue;
        };
        if !host_belongs(&original, host) {
            continue;
        }
        let Ok(filename) = validate_filename(&row.filename) else {
            continue;
        };
        let (Some(offset), Some(length)) = (row.offset, row.length) else {
            continue;
        };
        if length == 0 {
            continue;
        }
        let mime_lower = row.mime.to_ascii_lowercase();
        let mime_is_js = mime_lower.contains("javascript") || mime_lower.contains("ecmascript");
        let has_js_extension = js_extension(&row.url);
        let digest = {
            let d = row.digest.trim();
            (!d.is_empty()).then(|| d.to_string())
        };
        // Keyed exactly like `snapshot_key` so a kept candidate
        // always resolves its locator in `fetch_text`.
        locator_map.insert(
            locator_key(&timestamp, &original, digest.as_deref()),
            (filename, offset, length),
        );
        cands.push(crate::engine::sources::rank::Candidate {
            source: "commoncrawl",
            timestamp,
            original_url: original.clone(),
            group_key: crate::engine::sources::rank::group_key(&original),
            digest,
            mime_is_js,
            has_js_extension,
            capture_count: 1,
            digest_group_size: 1,
        });
    }

    let ranked = crate::engine::sources::rank::rank_candidates(
        cands,
        current_year(),
        max_snapshots,
        versions_per_url,
    );

    let mut snaps = Vec::with_capacity(ranked.len());
    let mut locators = Vec::with_capacity(ranked.len());
    for c in ranked {
        let key = locator_key(&c.timestamp, &c.original_url, c.digest.as_deref());
        // A kept candidate without a locator cannot be fetched;
        // drop it defensively rather than returning an unfetchable
        // snapshot.
        let Some(locator) = locator_map.remove(&key) else {
            continue;
        };
        let snap = SourceSnapshot {
            source: "commoncrawl",
            timestamp: c.timestamp,
            original_url: c.original_url,
            digest: c.digest,
            status: 200,
            mime_is_js: c.mime_is_js,
            has_js_extension: c.has_js_extension,
        };
        locators.push((snapshot_key(&snap), locator));
        snaps.push(snap);
    }
    (snaps, locators)
}

/// Validate a WARC filename from an index row before it is used to
/// build a data URL (SSRF-ish guard against poisoned index rows):
/// must be a relative path with no `..`, no absolute/leading-slash
/// shape, no backslashes, no scheme-like colon, no empty segments
/// and no control characters. Returns the trimmed filename.
fn validate_filename(filename: &str) -> Result<String> {
    let f = filename.trim();
    if f.is_empty() {
        bail!("empty WARC filename");
    }
    if f.starts_with('/') || f.starts_with('\\') {
        bail!("absolute WARC filename refused: {f}");
    }
    if f.contains('\\') {
        bail!("backslash in WARC filename refused: {f}");
    }
    if f.contains(':') {
        bail!("scheme-like WARC filename refused: {f}");
    }
    if f.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("control character in WARC filename refused");
    }
    for segment in f.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            bail!("unsafe segment in WARC filename refused: {f}");
        }
    }
    Ok(f.to_string())
}

/// Data URL for a validated WARC filename on the pinned data host.
/// Each path segment is percent-encoded so no segment can reshape
/// the URL.
#[cfg(test)]
fn data_url(filename: &str) -> Result<Url> {
    let prod = Url::parse("https://data.commoncrawl.org").expect("static CC data base must parse");
    data_url_at_base(&prod, filename)
}

fn data_url_at_base(data_base: &Url, filename: &str) -> Result<Url> {
    let encoded: Vec<String> = filename.split('/').map(urlencoding_segment).collect();
    let raw = format!(
        "{}/{}",
        data_base.as_str().trim_end_matches('/'),
        encoded.join("/")
    );
    Url::parse(&raw).with_context(|| format!("building data URL for {filename}"))
}

/// Validate a ranged-read response: status must be `206` and, when
/// a `Content-Range` is present, it must match the requested
/// `start-end` span exactly. A `200` full-file answer is refused.
fn validate_range_response(
    status: u16,
    content_range: Option<&str>,
    want_start: u64,
    want_end: u64,
) -> Result<()> {
    if status != 206 {
        bail!("expected HTTP 206 for ranged read, got {status}");
    }
    if let Some(cr) = content_range {
        let (start, end) =
            parse_content_range(cr).with_context(|| format!("unparseable Content-Range: {cr}"))?;
        if start != want_start || end != want_end {
            bail!("Content-Range {cr} does not match requested bytes {want_start}-{want_end}");
        }
    }
    Ok(())
}

/// Parse `bytes <start>-<end>/<total|*>` into `(start, end)`.
fn parse_content_range(value: &str) -> Result<(u64, u64)> {
    let v = value.trim();
    let rest = v
        .strip_prefix("bytes ")
        .with_context(|| format!("Content-Range without bytes unit: {value}"))?;
    let slash = rest
        .find('/')
        .with_context(|| format!("Content-Range without '/': {value}"))?;
    let (span, _total) = rest.split_at(slash);
    let dash = span
        .find('-')
        .with_context(|| format!("Content-Range without '-': {value}"))?;
    let start: u64 = span[..dash]
        .trim()
        .parse()
        .with_context(|| format!("bad Content-Range start: {value}"))?;
    let end: u64 = span[dash + 1..]
        .trim()
        .parse()
        .with_context(|| format!("bad Content-Range end: {value}"))?;
    if end < start {
        bail!("Content-Range end before start: {value}");
    }
    Ok((start, end))
}

/// Decompress one gzip WARC member under the cap. The read is
/// streamed through `take(cap + 1)` so a zip-bomb member costs at
/// most cap+1 decompressed bytes before refusal; the compressed
/// input was already capped by the ranged read (and re-checked via
/// the exact-length match in `fetch_text`).
fn gunzip_capped(compressed: &[u8], cap: usize) -> Result<Vec<u8>> {
    if cap != 0 && compressed.len() > cap {
        bail!(
            "compressed WARC member {} bytes exceeds {}-byte cap",
            compressed.len(),
            cap
        );
    }
    let mut decoder = flate2::read::GzDecoder::new(compressed);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = decoder
            .read(&mut buf)
            .context("decompressing gzip WARC member")?;
        if n == 0 {
            break;
        }
        if cap != 0 && out.len() + n > cap {
            bail!("decompressed WARC member exceeds {cap}-byte cap");
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Split a byte slice at the first CRLFCRLF (WARC/HTTP header block
/// terminator). Returns `(head, rest)`; `rest` starts after the
/// terminator. HTTP also tolerates LFLF — accepted as a fallback.
fn split_header_block(data: &[u8]) -> Result<(&[u8], &[u8])> {
    if let Some(pos) = find_subslice(data, b"\r\n\r\n") {
        return Ok((&data[..pos], &data[pos + 4..]));
    }
    if let Some(pos) = find_subslice(data, b"\n\n") {
        return Ok((&data[..pos], &data[pos + 2..]));
    }
    bail!("header block not terminated by a blank line")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse `Name: value` header lines (lossy UTF-8, names lowercased).
/// Continuation lines (leading space/tab) are unfolded onto the
/// previous header per HTTP. Malformed lines are skipped.
fn parse_headers(block: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(block);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        let name = line[..colon].trim().to_ascii_lowercase();
        let value = line[colon + 1..].trim().to_string();
        if !name.is_empty() {
            out.push((name, value));
        }
    }
    out
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn header_first<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Parse and validate a decompressed WARC member and return the
/// embedded HTTP payload bytes.
///
/// Pure function (no I/O beyond the given bytes): the WARC header
/// block must name `WARC-Type: response` with
/// `Content-Type: application/http` and a `WARC-Target-URI`, the
/// body must hold at least `Content-Length` bytes, and the embedded
/// HTTP response must carry status 200 for exactly `expected_url`
/// (compared after canonicalization). Payload framing follows the
/// HTTP response's `Content-Length`, chunked transfer-encoding, or
/// the remaining body. A gzip `Content-Encoding` payload is
/// gunzipped (again under `cap`); `br` is refused explicitly.
fn parse_warc_payload(warc: &[u8], expected_url: &str, cap: usize) -> Result<Vec<u8>> {
    let (head, rest) = split_header_block(warc).context("parsing WARC header block")?;
    // First line is the WARC version line (e.g. `WARC/1.0`).
    let head_text = String::from_utf8_lossy(head);
    let (version, header_lines) = head_text.split_once('\n').unwrap_or((&head_text, ""));
    let version = version.trim();
    if !version.starts_with("WARC/") {
        bail!("not a WARC record (bad version line: {version:?})");
    }
    let headers = parse_headers(header_lines.as_bytes());
    let warc_type = header_first(&headers, "warc-type").unwrap_or("").trim();
    if !warc_type.eq_ignore_ascii_case("response") {
        bail!("refusing non-response WARC record (WARC-Type: {warc_type:?})");
    }
    let content_type = header_first(&headers, "content-type")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    if media_type != "application/http" {
        bail!("refusing WARC record with non-http Content-Type: {content_type:?}");
    }
    // `msgtype=response` is part of the contract; when a msgtype
    // param is present it must name a response.
    for param in content_type.split(';').skip(1) {
        let param = param.trim();
        if let Some(v) = param.strip_prefix("msgtype=")
            && !v.trim().eq_ignore_ascii_case("response")
        {
            bail!("refusing WARC record with msgtype {v:?} (expected response)");
        }
    }
    let target_uri = header_first(&headers, "warc-target-uri")
        .context("WARC record without WARC-Target-URI")?
        .trim();
    let canon_target = canonicalize_original(target_uri)
        .with_context(|| format!("unparseable WARC-Target-URI: {target_uri}"))?;
    let canon_expected = canonicalize_original(expected_url)
        .with_context(|| format!("unparseable snapshot URL: {expected_url}"))?;
    if canon_target != canon_expected {
        bail!(
            "WARC-Target-URI {canon_target} does not match snapshot URL {canon_expected}; refusing to hunt the wrong record"
        );
    }
    let content_length_raw =
        header_first(&headers, "content-length").context("WARC record without Content-Length")?;
    let content_length: usize = content_length_raw
        .trim()
        .parse()
        .with_context(|| format!("bad WARC Content-Length: {content_length_raw:?}"))?;
    if rest.len() < content_length {
        bail!(
            "truncated WARC member: Content-Length {content_length} but only {} body bytes",
            rest.len()
        );
    }
    let http_block = &rest[..content_length];
    parse_http_payload(http_block, cap)
}

/// Parse an embedded HTTP response and return its payload bytes,
/// gunzipping a gzip `Content-Encoding` payload under `cap`.
fn parse_http_payload(http: &[u8], cap: usize) -> Result<Vec<u8>> {
    let (head, rest) = split_header_block(http).context("parsing HTTP response head")?;
    let head_text = String::from_utf8_lossy(head);
    let (status_line, header_lines) = head_text.split_once('\n').unwrap_or((&head_text, ""));
    let status_line = status_line.trim();
    let status = parse_http_status(status_line)
        .with_context(|| format!("bad HTTP status line: {status_line:?}"))?;
    if status != 200 {
        bail!("embedded HTTP response is {status}, expected 200");
    }
    let headers = parse_headers(header_lines.as_bytes());
    let is_html_ct = header_first(&headers, "content-type").is_some_and(|ct| {
        let lower = ct.to_ascii_lowercase();
        lower.contains("text/html") || lower.contains("application/xhtml")
    });
    // Framing happens first so the body check sees the real payload
    // bytes (chunked / Content-Length), not the raw remainder.
    let payload = frame_http_body(&headers, rest).context("framing HTTP payload")?;
    // An HTML Content-Type alone no longer refuses the payload: JS
    // served under a (mislabelled) HTML type is hunted and the scan
    // gate arbitrates content. Only HTML-CT *and* a markup-shaped
    // body is refused early here.
    if is_html_ct && body_looks_like_markup(&payload) {
        bail!("refusing non-JS WARC payload Content-Type: text/html with markup body");
    }
    decode_content_encoded(&headers, &payload, cap)
}

/// True when a payload head is markup-shaped: after leading
/// whitespace/BOM-stripping over the first 1024 bytes it starts with
/// `<`, or contains `<html` (case-insensitive) in that window. Lossy
/// UTF-8 conversion keeps this panic-free on arbitrary bytes.
fn body_looks_like_markup(body: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&body[..body.len().min(1024)]);
    let trimmed = head.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('<') {
        return true;
    }
    trimmed.to_ascii_lowercase().contains("<html")
}

/// Parse the status code out of `HTTP/1.1 200 OK` (or HTTP/2 forms
/// without a reason phrase handling differences).
fn parse_http_status(line: &str) -> Result<u16> {
    let mut parts = line.split_whitespace();
    let version = parts.next().context("empty HTTP status line")?;
    if !version.starts_with("HTTP/") {
        bail!("not an HTTP response status line: {line:?}");
    }
    let code = parts
        .next()
        .context("HTTP status line without a status code")?;
    code.parse::<u16>()
        .with_context(|| format!("bad HTTP status code: {code:?}"))
}

/// Frame an HTTP response body: chunked transfer-encoding wins,
/// then `Content-Length`, else the remaining bytes.
fn frame_http_body(headers: &[(String, String)], rest: &[u8]) -> Result<Vec<u8>> {
    let transfer_encoding = header_values(headers, "transfer-encoding")
        .join(",")
        .to_ascii_lowercase();
    if transfer_encoding.split(',').any(|t| t.trim() == "chunked") {
        return decode_chunked(rest);
    }
    if let Some(cl) = header_first(headers, "content-length") {
        let len: usize = cl
            .trim()
            .parse()
            .with_context(|| format!("bad HTTP Content-Length: {cl:?}"))?;
        if rest.len() < len {
            bail!(
                "truncated HTTP payload: Content-Length {len} but only {} body bytes",
                rest.len()
            );
        }
        return Ok(rest[..len].to_vec());
    }
    Ok(rest.to_vec())
}

/// Decode an HTTP chunked body. Strict about framing (sizes,
/// CRLF after each chunk, terminating zero chunk); chunk extensions
/// and trailers are tolerated.
fn decode_chunked(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        // Chunk-size line ends at CRLF (bare LF tolerated).
        let line_end = find_subslice(&data[pos..], b"\n")
            .map(|i| pos + i)
            .with_context(|| "truncated chunked body (no chunk-size line)")?;
        let size_line = String::from_utf8_lossy(&data[pos..line_end]);
        let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .with_context(|| format!("bad chunk size: {size_str:?}"))?;
        pos = if data[line_end..].starts_with(b"\r\n") {
            line_end + 2
        } else {
            line_end + 1
        };
        if size == 0 {
            // Optional trailer lines until a blank line (or EOF).
            break;
        }
        if data.len() < pos + size {
            bail!("truncated chunked body: chunk of {size} bytes overruns input");
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size;
        // Chunk data is followed by CRLF (bare LF tolerated).
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if data[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            bail!("chunked body missing CRLF after chunk data");
        }
    }
    Ok(out)
}

/// Undo an HTTP `Content-Encoding` on the payload: gzip via
/// `flate2` (capped), `br` refused explicitly, anything else
/// (identity/absent) passes through. A gzip-encoded payload is
/// recognized by its magic bytes as well as the header.
fn decode_content_encoded(
    headers: &[(String, String)],
    payload: &[u8],
    cap: usize,
) -> Result<Vec<u8>> {
    let encoding = header_values(headers, "content-encoding")
        .join(",")
        .to_ascii_lowercase();
    let tokens: Vec<&str> = encoding
        .split(',')
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.contains(&"br") {
        bail!("brotli Content-Encoding is unsupported; refusing payload");
    }
    let is_gzip = tokens.iter().any(|t| *t == "gzip" || *t == "x-gzip")
        || (payload.len() >= 2 && payload[0] == 0x1f && payload[1] == 0x8b);
    if is_gzip && tokens.iter().any(|t| *t == "gzip" || *t == "x-gzip") {
        return gunzip_capped(payload, cap).context("decompressing gzip Content-Encoding payload");
    }
    if is_gzip && header_first(headers, "content-encoding").is_none() {
        // Magic-only gzip payload: also decompress (defensive).
        return gunzip_capped(payload, cap).context("decompressing gzip payload (magic bytes)");
    }
    Ok(payload.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).expect("gzip write");
        enc.finish().expect("gzip finish")
    }

    fn warc_member(target: &str, warc_type: &str, content_type: &str, http: &[u8]) -> Vec<u8> {
        warc_member_cl(target, warc_type, content_type, http.len(), http)
    }

    fn warc_member_cl(
        target: &str,
        warc_type: &str,
        content_type: &str,
        declared_len: usize,
        http: &[u8],
    ) -> Vec<u8> {
        let head = format!(
            "WARC/1.0\r\nWARC-Type: {warc_type}\r\nContent-Type: {content_type}\r\n\
             WARC-Target-URI: {target}\r\nContent-Length: {declared_len}\r\n\r\n"
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(http);
        out
    }

    fn http_response(status: u16, body: &[u8], extra: &str, chunked: bool) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {status} OK\r\nContent-Type: text/javascript\r\n{extra}");
        if chunked {
            head.push_str("Transfer-Encoding: chunked\r\n");
        } else {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        if chunked {
            out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\r\n0\r\n\r\n");
        } else {
            out.extend_from_slice(body);
        }
        out
    }

    #[test]
    fn parse_warc_payload_rejects_html_embedded_type() {
        let http = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 29\r\n\r\n<html><body>404</body></html>";
        let warc = warc_member(
            "https://example.com/app.js",
            "response",
            "application/http",
            http,
        );
        let err = parse_warc_payload(&warc, "https://example.com/app.js", 1 << 20)
            .expect_err("HTML-typed WARC payload must be refused");
        assert!(
            format!("{err:#}").contains("non-JS WARC payload"),
            "{err:#}"
        );

        // JavaScript-typed payloads still parse.
        let http_js = http_response(200, b"console.log(1);", "", false);
        let warc_js = warc_member(
            "https://example.com/app.js",
            "response",
            "application/http",
            &http_js,
        );
        let payload = parse_warc_payload(&warc_js, "https://example.com/app.js", 1 << 20)
            .expect("JS payload parses");
        assert_eq!(payload, b"console.log(1);");

        // JS body under an HTML Content-Type now passes (the scan gate
        // arbitrates); only HTML-CT + markup body is refused early.
        let js_body = b"console.log(1);";
        let mut html_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
            js_body.len()
        )
        .into_bytes();
        html_head.extend_from_slice(js_body);
        let warc_html_ct_js = warc_member(
            "https://example.com/app.js",
            "response",
            "application/http",
            &html_head,
        );
        let payload = parse_warc_payload(&warc_html_ct_js, "https://example.com/app.js", 1 << 20)
            .expect("JS body under HTML CT parses");
        assert_eq!(payload, js_body);

        // Missing Content-Type still parses (sniffing upstream gates it).
        let http_bare = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nconsole.log(1);";
        let warc_bare = warc_member(
            "https://example.com/app.js",
            "response",
            "application/http",
            http_bare,
        );
        assert!(parse_warc_payload(&warc_bare, "https://example.com/app.js", 1 << 20).is_ok());
    }

    // ---- NDJSON / collinfo parsing ---------------------------------

    #[test]
    fn ndjson_parses_recorded_style_lines() {
        let body = concat!(
            "{\"url\":\"https://example.com/app.js\",\"timestamp\":\"20261107050438\",\"mime\":\"application/javascript\",\"status\":\"200\",\"digest\":\"AAA111\",\"filename\":\"crawl-data/CC-MAIN-2026-47/segments/1/warc/x.warc.gz\",\"offset\":\"133591730\",\"length\":\"12946\"}\n",
            "{\"url\":\"https://example.com/app.js\",\"timestamp\":\"20251101000000\",\"mime\":\"text/javascript\",\"status\":200,\"digest\":\"BBB222\",\"filename\":\"crawl-data/CC-MAIN-2025-47/segments/1/warc/y.warc.gz\",\"offset\":42,\"length\":100}\n",
            "\n",
            "not json at all\n",
            "{\"url\":\"https://example.com/nodate.js\"}\n",
            "{\"timestamp\":\"20240101120000\"}\n",
            "[1,2,3]\n",
            "{\"url\":\"https://example.com/plain.js\",\"timestamp\":\"20240101120000\"}\n",
        );
        let rows = parse_ndjson(body.as_bytes());
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(rows[0].offset, Some(133_591_730));
        assert_eq!(rows[0].length, Some(12_946));
        assert_eq!(rows[0].status, "200");
        // Numeric status/offset/length accepted.
        assert_eq!(rows[1].status, "200");
        assert_eq!(rows[1].offset, Some(42));
        assert_eq!(rows[1].digest, "BBB222");
        // Missing optional fields read as empty/None.
        assert_eq!(rows[2].mime, "");
        assert_eq!(rows[2].offset, None);
    }

    #[test]
    fn collinfo_parses_and_filters_years() {
        let body = br#"[
            {"id":"CC-MAIN-2026-47","from":"2026-11-06T12:17:38","to":"2026-11-19T07:53:09"},
            {"id":"CC-MAIN-2025-30","from":"2025-07-01T00:00:00","to":"2025-07-14T00:00:00"},
            {"id":"CC-MAIN-2020-05","from":"2020-01-15T00:00:00","to":"2020-01-29T00:00:00"},
            {"from":"2024-01-01T00:00:00"},
            {"id":"  ","from":"2024-01-01T00:00:00"},
            {"id":"CC-MAIN-1999-99","from":"bogus","to":""}
        ]"#;
        let all = parse_collinfo(body);
        assert_eq!(all.len(), 4, "{all:?}");
        assert_eq!(all[0].from_year, Some(2026));
        assert_eq!(all[0].to_year, Some(2026));
        assert_eq!(all[3].from_year, None);
        assert_eq!(all[3].to_year, None);

        let ids = |v: &[Collection]| -> Vec<String> { v.iter().map(|c| c.id.clone()).collect() };
        assert_eq!(
            ids(&select_collections(&all, 2026, 2026)),
            vec!["CC-MAIN-2026-47".to_string(), "CC-MAIN-1999-99".to_string()]
        );
        assert_eq!(
            ids(&select_collections(&all, 2025, 2026)),
            vec![
                "CC-MAIN-2026-47".to_string(),
                "CC-MAIN-2025-30".to_string(),
                "CC-MAIN-1999-99".to_string()
            ]
        );
        // Open-ended bounds overlap any requested range.
        assert!(
            select_collections(&all, 1900, 1901)
                .iter()
                .any(|c| c.id == "CC-MAIN-1999-99")
        );
        assert!(parse_collinfo(b"not json").is_empty());
        assert!(parse_collinfo(b"").is_empty());
        assert!(parse_collinfo(br#"{"id":"x"}"#).is_empty());
    }

    #[test]
    fn year_of_iso_cases() {
        assert_eq!(year_of_iso("2026-11-06T12:17:38"), Some(2026));
        assert_eq!(year_of_iso(" 2024-01-01 "), Some(2024));
        assert_eq!(year_of_iso("bogus"), None);
        assert_eq!(year_of_iso("202"), None);
        assert_eq!(year_of_iso("1880-01-01"), None);
    }

    // ---- selection --------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn row(
        url: &str,
        ts: &str,
        mime: &str,
        status: &str,
        digest: &str,
        filename: &str,
        offset: Option<u64>,
        length: Option<u64>,
    ) -> IndexRow {
        IndexRow {
            url: url.to_string(),
            timestamp: ts.to_string(),
            mime: mime.to_string(),
            status: status.to_string(),
            digest: digest.to_string(),
            filename: filename.to_string(),
            offset,
            length,
        }
    }

    fn good_row(url: &str, ts: &str, digest: &str) -> IndexRow {
        row(
            url,
            ts,
            "application/javascript",
            "200",
            digest,
            "crawl-data/CC-MAIN-2026-47/segments/1/warc/x.warc.gz",
            Some(100),
            Some(200),
        )
    }

    #[test]
    fn select_newest_per_url_and_digest_dedupe() {
        let rows = vec![
            good_row("https://example.com/app.js", "20200101120000", "D0"),
            good_row("https://example.com/app.js", "20240101120000", "D2"),
            good_row("https://example.com/app.js", "20220101120000", "D1"),
            // Same digest as the app.js winner under a second URL: under
            // ranked selection this is a distinct group, so it is kept
            // (digest_score penalizes but does not drop cross-group
            // duplicates at selection time).
            good_row("https://example.com/other.js", "20230101120000", "D2"),
            // Canonical variants of app.js collapse to one URL.
            good_row("HTTPS://EXAMPLE.COM/app.js#frag", "20210101120000", "D0b"),
            good_row(
                "https://user@example.com:443/app.js",
                "20190101120000",
                "D0c",
            ),
        ];
        let (snaps, locators) = select_snapshots(&rows, "example.com", 25, 2);
        // Ranked selection keeps the two newest distinct digests of
        // app.js (2024 D2 + 2022 D1; the 2021/2020/2019 captures are
        // dropped by the per-group version cap) plus other.js (2023 D2),
        // which is a different group sharing digest D2.
        assert_eq!(snaps.len(), 3, "{snaps:?}");
        assert_eq!(snaps[0].source, "commoncrawl");
        assert_eq!(snaps[0].original_url, "https://example.com/app.js");
        assert_eq!(snaps[0].timestamp, "20240101120000");
        assert_eq!(snaps[0].digest.as_deref(), Some("D2"));
        assert_eq!(snaps[0].status, 200);
        assert_eq!(snaps[1].original_url, "https://example.com/app.js");
        assert_eq!(snaps[1].timestamp, "20220101120000");
        assert_eq!(snaps[1].digest.as_deref(), Some("D1"));
        assert_eq!(snaps[2].original_url, "https://example.com/other.js");
        assert_eq!(snaps[2].timestamp, "20230101120000");
        assert_eq!(snaps[2].digest.as_deref(), Some("D2"));
        assert_eq!(locators.len(), 3);
        for (snap, (key, _)) in snaps.iter().zip(&locators) {
            assert_eq!(&snapshot_key(snap), key);
        }
        assert_eq!(
            locators[0].0,
            "20240101120000|https://example.com/app.js|D2"
        );
        assert_eq!(locators[0].1.1, 100);
        assert_eq!(locators[0].1.2, 200);
    }

    #[test]
    fn select_keeps_two_distinct_digests_per_url() {
        let file = "crawl-data/CC-MAIN-2026-47/segments/1/warc/x.warc.gz";
        let mk = |ts: &str, digest: &str, offset: u64| {
            row(
                "https://example.com/app.js",
                ts,
                "application/javascript",
                "200",
                digest,
                file,
                Some(offset),
                Some(200),
            )
        };
        let rows = vec![
            mk("20190101120000", "D2019", 1),
            mk("20210101120000", "D2021", 2),
            mk("20240101120000", "D2024", 3),
        ];
        let (snaps, locators) = select_snapshots(&rows, "example.com", 25, 2);
        // Ranked selection keeps the two newest distinct digests of the
        // URL (2024 + 2021); the 2019 digest is dropped.
        assert_eq!(snaps.len(), 2, "{snaps:?}");
        assert_eq!(snaps[0].timestamp, "20240101120000");
        assert_eq!(snaps[0].digest.as_deref(), Some("D2024"));
        assert_eq!(snaps[1].timestamp, "20210101120000");
        assert_eq!(snaps[1].digest.as_deref(), Some("D2021"));
        // Locators stay aligned with the returned snapshots.
        assert_eq!(locators.len(), 2);
        for (snap, (key, _)) in snaps.iter().zip(&locators) {
            assert_eq!(&snapshot_key(snap), key);
        }
        assert_eq!(
            locators[0].0,
            "20240101120000|https://example.com/app.js|D2024"
        );
        assert_eq!(locators[0].1.1, 3);
        assert_eq!(
            locators[1].0,
            "20210101120000|https://example.com/app.js|D2021"
        );
        assert_eq!(locators[1].1.1, 2);
    }

    #[test]
    fn select_keeps_same_ts_url_rows_with_distinct_digests() {
        // Regression: locator keys used to be "{ts}|{url}", so two rows
        // for the same capture second with different digests collided —
        // the second overwrote the first's locator and one kept
        // candidate was dropped as unfetchable.
        let file = "crawl-data/CC-MAIN-2026-47/segments/1/warc/x.warc.gz";
        let mk = |digest: &str, offset: u64| {
            row(
                "https://example.com/app.js",
                "20240101120000",
                "application/javascript",
                "200",
                digest,
                file,
                Some(offset),
                Some(200),
            )
        };
        let rows = vec![mk("D1", 111), mk("D2", 222)];
        let (snaps, locators) = select_snapshots(&rows, "example.com", 25, 2);
        assert_eq!(snaps.len(), 2, "{snaps:?}");
        assert_eq!(locators.len(), 2);
        let offset_for = |digest: &str| -> u64 {
            let snap = snaps
                .iter()
                .find(|s| s.digest.as_deref() == Some(digest))
                .unwrap_or_else(|| panic!("missing snap for {digest}"));
            locators
                .iter()
                .find(|(k, _)| k == &snapshot_key(snap))
                .unwrap_or_else(|| panic!("missing locator for {digest}"))
                .1
                .1
        };
        assert_eq!(offset_for("D1"), 111);
        assert_eq!(offset_for("D2"), 222);
    }

    #[test]
    fn select_filters_status_mime_tree_locator_and_timestamp() {
        let file = "crawl-data/CC-MAIN-2026-47/segments/1/warc/x.warc.gz";
        let mk = |url: &str, mime: &str, status: &str, ts: &str, digest: &str| {
            row(url, ts, mime, status, digest, file, Some(1), Some(2))
        };
        let rows = vec![
            // Non-200 dropped.
            mk(
                "https://example.com/dead.js",
                "text/javascript",
                "404",
                "20240101120000",
                "DDEAD",
            ),
            // JS via extension with text/plain mime kept.
            mk(
                "https://example.com/plain.js",
                "text/plain",
                "200",
                "20240101120000",
                "DPLAIN",
            ),
            // JS via mime on a non-.js path kept.
            mk(
                "https://example.com/bundle",
                "application/javascript",
                "200",
                "20240101120000",
                "DBUNDLE",
            ),
            // CSS dropped.
            mk(
                "https://example.com/style.css",
                "text/css",
                "200",
                "20240101120000",
                "DCSS",
            ),
            // Missing status rides along (WARC gate still applies).
            mk(
                "https://example.com/nostatus.js",
                "text/javascript",
                "",
                "20240101120000",
                "DNOST",
            ),
            // Off-tree hosts (incl. suffix lookalikes) dropped.
            mk(
                "https://example.com.evil.com/a.js",
                "text/javascript",
                "200",
                "20240101120000",
                "DEV1",
            ),
            mk(
                "https://evil.com/a.js",
                "text/javascript",
                "200",
                "20240101120000",
                "DEV2",
            ),
            mk(
                "https://notexample.com/a.js",
                "text/javascript",
                "200",
                "20240101120000",
                "DEV3",
            ),
            // Subdomain in tree.
            mk(
                "https://cdn.example.com/lib.js",
                "text/javascript",
                "200",
                "20240101120000",
                "DLIB",
            ),
            // Malformed timestamp dropped.
            mk(
                "https://example.com/short.js",
                "text/javascript",
                "200",
                "2024010112000",
                "DSHORT",
            ),
            // Missing locator pieces dropped.
            row(
                "https://example.com/nooff.js",
                "20240101120000",
                "text/javascript",
                "200",
                "D1",
                file,
                None,
                Some(2),
            ),
            row(
                "https://example.com/nolen.js",
                "20240101120000",
                "text/javascript",
                "200",
                "D2",
                file,
                Some(1),
                None,
            ),
            row(
                "https://example.com/zerolen.js",
                "20240101120000",
                "text/javascript",
                "200",
                "D3",
                file,
                Some(1),
                Some(0),
            ),
            row(
                "https://example.com/nofile.js",
                "20240101120000",
                "text/javascript",
                "200",
                "D4",
                "",
                Some(1),
                Some(2),
            ),
            row(
                "https://example.com/evilpath.js",
                "20240101120000",
                "text/javascript",
                "200",
                "D5",
                "../etc/passwd",
                Some(1),
                Some(2),
            ),
        ];
        let (snaps, _) = select_snapshots(&rows, "example.com", 25, 2);
        let urls: Vec<&str> = snaps.iter().map(|s| s.original_url.as_str()).collect();
        assert!(urls.contains(&"https://example.com/plain.js"), "{urls:?}");
        assert!(urls.contains(&"https://example.com/bundle"), "{urls:?}");
        assert!(
            urls.contains(&"https://example.com/nostatus.js"),
            "{urls:?}"
        );
        assert!(urls.contains(&"https://cdn.example.com/lib.js"), "{urls:?}");
        assert_eq!(snaps.len(), 4, "{urls:?}");
    }

    #[test]
    fn select_sorts_caps_and_keeps_locators_aligned() {
        let rows = vec![
            good_row("https://example.com/old.js", "20200101120000", "D1"),
            good_row("https://example.com/z-new.js", "20240101120000", "D2"),
            good_row("https://example.com/a-new.js", "20240101120000", "D3"),
            good_row("https://example.com/mid.js", "20220101120000", "D4"),
        ];
        // Distinct locators per row.
        let rows: Vec<IndexRow> = rows
            .into_iter()
            .enumerate()
            .map(|(i, mut r)| {
                r.offset = Some(1000 + i as u64);
                r
            })
            .collect();
        let (snaps, locators) = select_snapshots(&rows, "example.com", 2, 2);
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].original_url, "https://example.com/a-new.js");
        assert_eq!(snaps[1].original_url, "https://example.com/z-new.js");
        assert_eq!(locators.len(), 2);
        for (snap, (key, _)) in snaps.iter().zip(&locators) {
            assert_eq!(&snapshot_key(snap), key);
        }
        // Empty digests never dedupe against each other.
        let rows = vec![
            row(
                "https://example.com/a.js",
                "20240101120000",
                "text/javascript",
                "200",
                "",
                "crawl-data/x/y.warc.gz",
                Some(1),
                Some(2),
            ),
            row(
                "https://example.com/b.js",
                "20240101120000",
                "text/javascript",
                "200",
                "",
                "crawl-data/x/y.warc.gz",
                Some(3),
                Some(4),
            ),
        ];
        let (snaps, _) = select_snapshots(&rows, "example.com", 25, 2);
        assert_eq!(snaps.len(), 2);
        // Cap 0 still yields one.
        let (snaps, _) = select_snapshots(&rows, "example.com", 0, 2);
        assert_eq!(snaps.len(), 1);
    }

    #[test]
    fn select_keeps_mime_only_and_extension_only_rows() {
        let file = "crawl-data/CC-MAIN-2026-47/segments/1/warc/x.warc.gz";
        let rows = vec![
            // Mime-only: JS mimetype, no `.js` path.
            row(
                "https://example.com/bundle",
                "20240101120000",
                "application/javascript",
                "200",
                "DMIME",
                file,
                Some(1),
                Some(2),
            ),
            // Extension-only: `.js` path, non-JS mimetype.
            row(
                "https://example.com/legacy.js",
                "20240101120000",
                "text/plain",
                "200",
                "DEXT",
                file,
                Some(3),
                Some(4),
            ),
        ];
        let (snaps, locators) = select_snapshots(&rows, "example.com", 25, 2);
        assert_eq!(snaps.len(), 2, "{snaps:?}");
        assert_eq!(locators.len(), 2);
        let by_url = |u: &str| {
            snaps
                .iter()
                .find(|s| s.original_url == u)
                .unwrap_or_else(|| panic!("missing snapshot for {u}"))
        };
        assert_eq!(
            by_url("https://example.com/bundle").digest.as_deref(),
            Some("DMIME")
        );
        assert_eq!(
            by_url("https://example.com/legacy.js").digest.as_deref(),
            Some("DEXT")
        );
        // Pins for the two flag computations threaded onto the candidates:
        let mime_row = &rows[0];
        let ext_row = &rows[1];
        let mime_lower = mime_row.mime.to_ascii_lowercase();
        assert!(mime_lower.contains("javascript") || mime_lower.contains("ecmascript"));
        assert!(!js_extension(&mime_row.url));
        let ext_lower = ext_row.mime.to_ascii_lowercase();
        assert!(!(ext_lower.contains("javascript") || ext_lower.contains("ecmascript")));
        assert!(js_extension(&ext_row.url));
        // Flags carried onto the returned snapshots.
        let mime_snap = by_url("https://example.com/bundle");
        assert!(mime_snap.mime_is_js && !mime_snap.has_js_extension);
        let ext_snap = by_url("https://example.com/legacy.js");
        assert!(!ext_snap.mime_is_js && ext_snap.has_js_extension);
    }

    // ---- host / URL helpers ----------------------------------------

    #[test]
    fn host_tree_and_base_cases() {
        assert!(host_belongs("https://app.example.com/a.js", "example.com"));
        assert!(host_belongs("https://example.com/a.js", "example.com"));
        assert!(!host_belongs(
            "https://example.com.evil.com/a.js",
            "example.com"
        ));
        assert!(!host_belongs("https://notexample.com/a.js", "example.com"));
        assert!(host_belongs("https://EXAMPLE.COM./a.js", "EXAMPLE.COM."));
        assert!(!host_belongs("https://user@evil.com/a.js", "example.com"));
        assert!(host_belongs("https://user@example.com/a.js", "example.com"));
        assert_eq!(cdx_base_host("www.example.com"), "example.com");
        assert_eq!(cdx_base_host("example.com"), "example.com");
        assert_eq!(cdx_base_host("app.example.com"), "app.example.com");
        assert_eq!(cdx_base_host("wwwexample.com"), "wwwexample.com");
    }

    #[test]
    fn cc_url_pinning_cases() {
        let check = |s: &str| Url::parse(s).ok().is_some_and(|u| is_cc_url(&u));
        assert!(check("https://index.commoncrawl.org/CC-MAIN-2026-47-index"));
        assert!(check("https://data.commoncrawl.org/crawl-data/x.warc.gz"));
        assert!(check("https://INDEX.COMMONCRAWL.ORG/x"));
        assert!(check("https://data.commoncrawl.org./x"));
        assert!(!check("http://data.commoncrawl.org/x"));
        assert!(!check("https://data.commoncrawl.org.evil.com/x"));
        assert!(!check("https://evilcommoncrawl.org/x"));
        assert!(!check("https://example.com/x"));
        assert!(check("https://user@data.commoncrawl.org/x"));
    }

    #[test]
    fn index_url_shapes() {
        let pairs = |url: &Url| -> Vec<(String, String)> {
            url.query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        };
        let get = |pairs: &[(String, String)], name: &str| -> Vec<String> {
            pairs
                .iter()
                .filter(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .collect()
        };
        let mime = build_index_url("CC-MAIN-2026-47", "example.com", IndexShape::Mime);
        assert!(is_cc_url(&mime));
        assert!(
            mime.path().ends_with("CC-MAIN-2026-47-index"),
            "{}",
            mime.path()
        );
        let p = pairs(&mime);
        assert_eq!(get(&p, "url"), vec!["example.com/*"]);
        assert_eq!(get(&p, "output"), vec!["json"]);
        assert_eq!(get(&p, "limit"), vec![INDEX_LIMIT.to_string()]);
        let filters = get(&p, "filter");
        assert!(filters.contains(&"status:200".to_string()), "{filters:?}");
        assert!(
            filters.contains(&"mime:javascript".to_string()),
            "{filters:?}"
        );

        let ext = build_index_url("CC-MAIN-2026-47", "example.com", IndexShape::Extension);
        let filters = get(&pairs(&ext), "filter");
        assert_eq!(filters, vec!["status:200".to_string()]);

        // A hostile collection id cannot reshape the URL.
        let evil = build_index_url("../evil?x=1", "example.com", IndexShape::Mime);
        assert!(is_cc_url(&evil), "{evil}");
        assert!(evil.query_pairs().all(|(k, _)| k != "x"), "{evil}");
    }

    #[test]
    fn filename_validation_cases() {
        for ok in [
            "crawl-data/CC-MAIN-2026-47/segments/1793.27/warc/CC-MAIN-20261106-00000.warc.gz",
            "x.warc.gz",
            "  crawl-data/x.warc.gz  ",
        ] {
            assert!(validate_filename(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "   ",
            "/etc/passwd",
            "../etc/passwd",
            "crawl-data/../../etc/passwd",
            "crawl-data//x.warc.gz",
            "https://evil.example/x.warc.gz",
            "crawl-data\\x.warc.gz",
            "./x.warc.gz",
            "crawl-data/./x.warc.gz",
            "crawl-data/x.warc.gz",
        ] {
            assert!(validate_filename(bad).is_err(), "{bad:?}");
        }
    }

    // ---- range validation ------------------------------------------

    #[test]
    fn content_range_parse_and_match() {
        assert_eq!(
            parse_content_range("bytes 100-199/988131318").expect("parse"),
            (100, 199)
        );
        assert_eq!(parse_content_range("bytes 0-0/*").expect("parse"), (0, 0));
        assert!(parse_content_range("bytes 199-100/1000").is_err());
        assert!(parse_content_range("items 0-1/2").is_err());
        assert!(parse_content_range("bytes x-y/2").is_err());
        assert!(parse_content_range("garbage").is_err());

        assert!(validate_range_response(206, Some("bytes 100-199/988"), 100, 199).is_ok());
        assert!(validate_range_response(206, None, 100, 199).is_ok());
        // 200 full-file answer refused even with a matching range.
        assert!(validate_range_response(200, Some("bytes 0-987/988"), 100, 199).is_err());
        assert!(validate_range_response(206, Some("bytes 0-199/988"), 100, 199).is_err());
        assert!(validate_range_response(206, Some("bytes 100-200/988"), 100, 199).is_err());
        assert!(validate_range_response(206, Some("garbage"), 100, 199).is_err());
        assert!(validate_range_response(404, None, 100, 199).is_err());
        assert!(validate_range_response(416, None, 100, 199).is_err());
    }

    #[test]
    fn data_url_encodes_segments() {
        let url = data_url("crawl-data/CC-MAIN-2026-47/x y.warc.gz").expect("data url");
        assert!(is_cc_url(&url));
        assert_eq!(url.path(), "/crawl-data/CC-MAIN-2026-47/x%20y.warc.gz");
    }

    // ---- classification / backoff ----------------------------------

    #[test]
    fn classify_index_cases() {
        let ndjson = b"{\"url\":\"https://example.com/a.js\"}\n";
        assert_eq!(classify_index(200, ndjson), IndexOutcome::Ok);
        // 404 "No Captures" is empty, not an error.
        assert_eq!(
            classify_index(404, br#"{"message":"No Captures found"}"#),
            IndexOutcome::Empty
        );
        assert_eq!(classify_index(200, b""), IndexOutcome::Retryable);
        assert_eq!(
            classify_index(200, b"<html><body>502 Bad Gateway</body></html>"),
            IndexOutcome::Retryable
        );
        for status in [408u16, 425, 429, 500, 502, 504, 599] {
            assert_eq!(
                classify_index(status, b""),
                IndexOutcome::Retryable,
                "{status}"
            );
        }
        for status in [400u16, 401, 403, 418] {
            assert_eq!(
                classify_index(status, b""),
                IndexOutcome::Permanent,
                "{status}"
            );
        }
    }

    #[test]
    fn backoff_and_retryable_units() {
        assert_eq!(index_backoff(1), Duration::from_secs(3));
        assert_eq!(index_backoff(2), Duration::from_secs(6));
        assert_eq!(index_backoff(3), Duration::from_secs(12));
        assert_eq!(index_backoff(99), Duration::from_secs(24));
        assert!(is_retryable_status(502));
        assert!(!is_retryable_status(200));
        assert!(!is_retryable_status(404));
    }

    // ---- gzip caps ---------------------------------------------------

    #[test]
    fn gunzip_cap_enforcement() {
        let payload = b"hello common crawl hello common crawl";
        let good = gz(payload);
        assert_eq!(gunzip_capped(&good, 1024).expect("gunzip"), payload);
        // Compressed-side cap.
        assert!(gunzip_capped(&good, 4).is_err());
        // Decompressed-side cap (bomb): tiny compressed, huge output.
        let bomb = gz(&vec![b'A'; 100_000]);
        assert!(gunzip_capped(&bomb, 1024).is_err());
        // Garbage is an error, not an empty payload.
        assert!(gunzip_capped(b"not gzip at all", 1024).is_err());
        assert!(gunzip_capped(&[], 1024).is_err());
    }

    // ---- WARC parsing ------------------------------------------------

    #[test]
    fn warc_roundtrip_content_length_payload() {
        let js = b"console.log('hello');\n";
        let http = http_response(200, js, "", false);
        let warc = warc_member(
            "https://example.com/app.js",
            "response",
            "application/http; msgtype=response",
            &http,
        );
        let out = parse_warc_payload(&warc, "https://example.com/app.js", 1 << 20).expect("parse");
        assert_eq!(out, js);
        // Full gzip-member path used by fetch_text.
        let member = gz(&warc);
        let decoded = gunzip_capped(&member, 1 << 20).expect("gunzip");
        let out =
            parse_warc_payload(&decoded, "https://example.com/app.js", 1 << 20).expect("parse gz");
        assert_eq!(out, js);
    }

    #[test]
    fn warc_chunked_payload_decodes() {
        let js = b"chunked-js-payload";
        let http = http_response(200, js, "", true);
        let warc = warc_member(
            "https://example.com/chunked.js",
            "response",
            "application/http; msgtype=response",
            &http,
        );
        let out = parse_warc_payload(&warc, "https://example.com/chunked.js", 1 << 20)
            .expect("parse chunked");
        assert_eq!(out, js);

        // Multi-chunk with extension and trailers tolerated.
        let mut body = Vec::new();
        body.extend_from_slice(b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n");
        let mut http2 =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/javascript\r\n\r\n"
                .to_vec();
        http2.extend_from_slice(&body);
        let warc2 = warc_member(
            "https://example.com/chunked.js",
            "response",
            "application/http",
            &http2,
        );
        let out = parse_warc_payload(&warc2, "https://example.com/chunked.js", 1 << 20)
            .expect("parse chunked ext");
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn warc_gzip_content_encoding_payload_decompresses() {
        let js = b"compressed-js-body();";
        let gz_body = gz(js);
        let http = http_response(200, &gz_body, "Content-Encoding: gzip\r\n", false);
        let warc = warc_member(
            "https://example.com/gz.js",
            "response",
            "application/http; msgtype=response",
            &http,
        );
        let out =
            parse_warc_payload(&warc, "https://example.com/gz.js", 1 << 20).expect("parse gzip CE");
        assert_eq!(out, js);
    }

    #[test]
    fn warc_br_content_encoding_refused() {
        let http = http_response(200, b"raw-bytes", "Content-Encoding: br\r\n", false);
        let warc = warc_member(
            "https://example.com/br.js",
            "response",
            "application/http",
            &http,
        );
        let err = parse_warc_payload(&warc, "https://example.com/br.js", 1 << 20)
            .expect_err("br must be refused");
        assert!(format!("{err:#}").contains("brotli"), "{err:#}");
    }

    #[test]
    fn warc_rejects_wrong_target_and_non200_and_nonhttp() {
        let js = b"x();";
        // Wrong target URI: never hunt the wrong record.
        let http = http_response(200, js, "", false);
        let warc = warc_member(
            "https://example.com/other.js",
            "response",
            "application/http; msgtype=response",
            &http,
        );
        assert!(parse_warc_payload(&warc, "https://example.com/app.js", 1 << 20).is_err());

        // Non-200 embedded HTTP status.
        let http404 = http_response(404, js, "", false);
        let warc404 = warc_member(
            "https://example.com/app.js",
            "response",
            "application/http",
            &http404,
        );
        let err = parse_warc_payload(&warc404, "https://example.com/app.js", 1 << 20)
            .expect_err("404 payload must fail");
        assert!(format!("{err:#}").contains("404"), "{err:#}");

        // Non-response WARC type.
        let warc_req = warc_member(
            "https://example.com/app.js",
            "request",
            "application/http; msgtype=request",
            &http_response(200, js, "", false),
        );
        assert!(parse_warc_payload(&warc_req, "https://example.com/app.js", 1 << 20).is_err());

        // Non-http WARC content type.
        let warc_dns = warc_member("https://example.com/app.js", "response", "text/dns", js);
        assert!(parse_warc_payload(&warc_dns, "https://example.com/app.js", 1 << 20).is_err());

        // Canonical-equivalent target (case/port/fragment/userinfo) OK.
        let warc_canon = warc_member(
            "https://user@EXAMPLE.com:443/app.js#v1",
            "response",
            "application/http",
            &http_response(200, js, "", false),
        );
        let out = parse_warc_payload(&warc_canon, "https://example.com/app.js", 1 << 20)
            .expect("canonical target matches");
        assert_eq!(out, js);
    }

    #[test]
    fn warc_rejects_truncated_and_malformed_members() {
        let js = b"truncated-body";
        let http = http_response(200, js, "", false);
        // Declared WARC Content-Length beyond the actual body.
        let warc = warc_member_cl(
            "https://example.com/app.js",
            "response",
            "application/http",
            http.len() + 100,
            &http,
        );
        assert!(parse_warc_payload(&warc, "https://example.com/app.js", 1 << 20).is_err());

        // No header terminator at all.
        assert!(
            parse_warc_payload(
                b"WARC/1.0\r\nWARC-Type: response\r\n",
                "https://example.com/app.js",
                1 << 20
            )
            .is_err()
        );
        // Not a WARC record.
        assert!(
            parse_warc_payload(
                b"HTTP/1.1 200 OK\r\n\r\nx",
                "https://example.com/app.js",
                1 << 20
            )
            .is_err()
        );
        // Truncated HTTP payload (Content-Length beyond body).
        let mut truncated_http = http_response(200, js, "", false);
        truncated_http.truncate(truncated_http.len() - 3);
        let warc2 = warc_member(
            "https://example.com/app.js",
            "response",
            "application/http",
            &truncated_http,
        );
        assert!(parse_warc_payload(&warc2, "https://example.com/app.js", 1 << 20).is_err());
        // Truncated chunked body.
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        let warc3 = warc_member(
            "https://example.com/app.js",
            "response",
            "application/http",
            chunked,
        );
        assert!(parse_warc_payload(&warc3, "https://example.com/app.js", 1 << 20).is_err());
    }

    #[test]
    fn warc_payload_until_end_and_lf_headers() {
        // No Content-Length / chunked: payload runs to WARC body end.
        let http = b"HTTP/1.1 200 OK\nContent-Type: text/javascript\n\nbare-lf-body();";
        let warc = warc_member(
            "https://example.com/bare.js",
            "response",
            "application/http",
            http,
        );
        let out = parse_warc_payload(&warc, "https://example.com/bare.js", 1 << 20)
            .expect("bare LF + until-end");
        assert_eq!(out, b"bare-lf-body();");
    }

    #[test]
    fn client_name_and_unknown_snapshot() {
        let client = CommonCrawlClient::new("pscon-test", 5, 1024).expect("client");
        assert_eq!(client.name(), "commoncrawl");
        assert_eq!(
            <CommonCrawlClient as HistoricalSource>::name(&client),
            "commoncrawl"
        );
        let snap = SourceSnapshot {
            source: "commoncrawl",
            timestamp: "20240101120000".to_string(),
            original_url: "https://example.com/never-discovered.js".to_string(),
            digest: Some("D1".to_string()),
            status: 200,
            mime_is_js: true,
            has_js_extension: true,
        };
        // fetch on an un-discovered snapshot is an explicit error.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let err = rt
            .block_on(client.fetch_text(&snap))
            .expect_err("unknown snapshot must fail");
        assert!(
            format!("{err:#}").contains("unknown snapshot (discover first)"),
            "{err:#}"
        );
    }
}

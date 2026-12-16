//! Arquivo.pt (arquivo.pt) hunting for historical JavaScript.
//!
//! Opt-in (`--arquivo` / `recon.arquivo_enabled`). Discovery queries
//! Arquivo's CDX endpoint twice per query (mirroring the Wayback two-shape
//! approach):
//!
//! - a JavaScript-mimetype-filtered shape
//!   (`filter=mime:javascript`, `filter=status:200`), cheap but misses JS
//!   served as e.g. `text/plain`;
//! - an unfiltered shape whose rows are cut down client-side by the
//!   `.js` extension / mimetype check.
//!
//! Arquivo CDX answers NDJSON (one JSON object per line, fields
//! `url,timestamp,mime,status,digest`); an empty result is HTTP 200 with
//! an empty body. Rows are merged and newest-per-URL selection runs
//! client-side (see `select_rows`), then digest dedupe keeps the newest
//! occurrence — the same policy as `archive::select_snapshots`.
//!
//! Replay (`https://arquivo.pt/wayback/{ts}id_/{original}`) uses the
//! `id_` modifier, which serves the raw captured bytes without Arquivo's
//! injected frame/banner (the `if_` modifier rewrites the page and must
//! not be hunted). Downloads are host-pinned to `arquivo.pt` over HTTPS
//! with manual redirects (same policy as `ArchiveClient::get_final`).
//!
//! Rows may carry URL userinfo (`user:pass@host`): originals pass through
//! `archive::canonicalize_original`, which strips credentials before the
//! URL is scope-checked, stored, or fetched — credentials must never
//! reach findings or logs.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use reqwest::header::{HeaderValue, LOCATION, USER_AGENT};
use tracing::{debug, warn};
use url::Url;

use crate::core::model::ORIGIN_ARQUIVO;
use crate::engine::archive::{
    CDX_MAX_ATTEMPTS, CappedBody, DEFAULT_FROM_YEAR, MAX_REDIRECTS, canonicalize_original,
    cdx_backoff, current_year, host_belongs, is_retryable_status, js_extension, normalize_host,
    normalize_timestamp,
};

use super::rank::{Candidate, group_key, rank_candidates};
use super::{HistoricalSource, SourceSnapshot};

pub const ARQUIVO_HOST: &str = "arquivo.pt";
/// Rows requested per CDX query. A full page means the result may be
/// truncated server-side, so completeness is only claimed below it
/// (mirrors the Wayback `CDX_LIMIT` policy).
const CDX_LIMIT: usize = 2000;
/// Per-request timeout for CDX calls (applied per redirect hop).
const CDX_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ArqRow {
    timestamp: String,
    original: String,
    status: String,
    mime: String,
    digest: String,
}

/// How one CDX HTTP response should be treated by the retry loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CdxOutcome {
    Ok,
    Retryable,
    Permanent,
}

/// One CDX query shape (see `discover`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CdxShape {
    /// Server-side `filter=mime:javascript`.
    Mime,
    /// No mime filter; rows are cut down client-side.
    Extension,
}

/// Client for arquivo.pt. Only ever used for `arquivo.pt` URLs built by
/// this module; manual redirects stay host-pinned.
pub struct ArquivoClient {
    client: reqwest::Client,
    max_body_bytes: usize,
    /// API base (`https://arquivo.pt` in production). Tests point this
    /// at a local stub via [`ArquivoClient::with_base_url`]; host
    /// pinning always derives from it, never from response data.
    base: Url,
}

impl ArquivoClient {
    pub fn new(user_agent: &str, timeout_secs: u64, max_body_bytes: usize) -> Result<Self> {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(user_agent).unwrap_or_else(|_| HeaderValue::from_static("pscon")),
        );
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(timeout_secs.max(5)))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .context("building arquivo.pt client")?;
        Ok(Self {
            client,
            max_body_bytes,
            base: Url::parse("https://arquivo.pt").expect("static arquivo base must parse"),
        })
    }

    /// Build a client against a custom base URL (tests/stubs). The base
    /// must be http(s) with a host; pinning follows the base's
    /// scheme/host/port exactly.
    pub fn with_base_url(
        user_agent: &str,
        timeout_secs: u64,
        max_body_bytes: usize,
        base: Url,
    ) -> Result<Self> {
        if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
            bail!("invalid arquivo base URL: {base}");
        }
        let mut client = Self::new(user_agent, timeout_secs, max_body_bytes)?;
        client.base = base;
        Ok(client)
    }

    /// True only for URLs on this client's configured base (scheme,
    /// host, and port must match the base exactly).
    fn allowed(&self, url: &Url) -> bool {
        url.scheme() == self.base.scheme()
            && url.port() == self.base.port()
            && url.host_str().is_some_and(|h| {
                normalize_host(h) == normalize_host(self.base.host_str().unwrap_or_default())
            })
    }

    fn build_cdx_url_at(&self, base: &str, shape: CdxShape, from: &str, to: &str) -> Url {
        build_cdx_url_at_base(&self.base, base, shape, from, to)
    }

    fn replay_at(&self, timestamp: &str, original: &str) -> String {
        replay_at_base(&self.base, timestamp, original)
    }

    /// Fetch `url`, following redirects manually. The initial URL and
    /// every redirect target must be HTTPS URLs on `arquivo.pt`.
    async fn get_final(&self, url: &Url, timeout: Option<Duration>) -> Result<(Url, CappedBody)> {
        if !self.allowed(url) {
            bail!("refusing non-arquivo URL: {url}");
        }
        let mut current = url.clone();
        for hop in 0..=MAX_REDIRECTS {
            let mut builder = self.client.get(current.clone());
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
                let body = self.read_capped(resp).await?;
                return Ok((current, body));
            };
            if hop == MAX_REDIRECTS {
                bail!("too many redirects fetching arquivo URL (>{MAX_REDIRECTS})");
            }
            let location = location
                .to_str()
                .context("non-UTF8 redirect Location from arquivo.pt")?;
            let next = current
                .join(location)
                .with_context(|| format!("resolving arquivo redirect {location}"))?;
            if !self.allowed(&next) {
                bail!("refusing redirect off arquivo host: {next}");
            }
            debug!(from = %current, to = %next, "arquivo redirect");
            current = next;
        }
        bail!("too many redirects fetching arquivo URL (>{MAX_REDIRECTS})")
    }

    async fn read_capped(&self, resp: reqwest::Response) -> Result<CappedBody> {
        let status = resp.status().as_u16();
        let mut stream = resp.bytes_stream();
        let mut out = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("reading arquivo response body")?;
            if out.len() + chunk.len() > self.max_body_bytes {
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
        })
    }

    /// One CDX query with bounded retries (Arquivo transient 429/5xx and
    /// timeouts are retried; other failures fail fast). `from`/`to` carry
    /// the window bounds as `YYYYMMDDhhmmss` (see `window_bounds`).
    async fn fetch_cdx(&self, url: &Url, host: &str) -> Result<(Vec<ArqRow>, bool)> {
        let mut last_msg = String::new();
        for attempt in 1..=CDX_MAX_ATTEMPTS {
            match self.get_final(url, Some(CDX_TIMEOUT)).await {
                Ok((_, capped)) => match classify_cdx(capped.status, &capped.body) {
                    CdxOutcome::Ok => {
                        let rows = parse_ndjson(&capped.body);
                        let complete = !capped.truncated && rows.len() < CDX_LIMIT;
                        return Ok((rows, complete));
                    }
                    CdxOutcome::Retryable => {
                        last_msg =
                            format!("arquivo CDX transient HTTP {} for {host}", capped.status);
                    }
                    CdxOutcome::Permanent => {
                        bail!(
                            "arquivo CDX query failed permanently HTTP {} for {host}",
                            capped.status
                        );
                    }
                },
                Err(err) => {
                    last_msg = format!("{err:#}");
                }
            }
            if attempt < CDX_MAX_ATTEMPTS {
                let delay = cdx_backoff(attempt);
                warn!(host, attempt, delay_secs = delay.as_secs(), reason = %last_msg, "arquivo CDX retrying");
                tokio::time::sleep(delay).await;
            }
        }
        bail!("{last_msg}")
    }

    /// Fetch replay bytes for one snapshot. The replay URL is rebuilt
    /// from the (canonical) snapshot fields, so a tampered snapshot
    /// cannot redirect the fetch off `arquivo.pt`. Replay 404 (and any
    /// other non-retryable status) is a hard error for that snapshot:
    /// callers must not fall back to another modifier or to live text.
    async fn fetch_snapshot_text(&self, snap: &SourceSnapshot) -> Result<String> {
        if snap.source != ORIGIN_ARQUIVO {
            bail!(
                "arquivo fetch called for non-arquivo snapshot {}",
                snap.source
            );
        }
        let url = Url::parse(&self.replay_at(&snap.timestamp, &snap.original_url))
            .context("invalid arquivo replay url")?;
        if !self.allowed(&url) {
            bail!("refusing non-arquivo replay URL for {}", snap.original_url);
        }
        let mut last_reason = String::new();
        for attempt in 1..=2u32 {
            let (final_url, capped) = self.get_final(&url, None).await?;
            if capped.truncated {
                bail!(
                    "replay body for {} exceeds {}-byte cap; refusing to hunt a partial capture",
                    snap.original_url,
                    self.max_body_bytes
                );
            }
            if !self.allowed(&final_url) {
                bail!(
                    "replay for {} redirected off arquivo.pt: {final_url}",
                    snap.original_url
                );
            }
            if capped.status == 200 && !capped.body.is_empty() {
                return Ok(String::from_utf8_lossy(&capped.body).into_owned());
            }
            if capped.status == 200 {
                last_reason = "empty replay body".to_string();
            } else if is_retryable_status(capped.status) {
                last_reason = format!("replay fetch failed HTTP {}", capped.status);
            } else {
                bail!(
                    "replay fetch failed HTTP {} for {}",
                    capped.status,
                    snap.original_url
                );
            }
            if attempt < 2 {
                warn!(original = %snap.original_url, attempt, "arquivo replay retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        bail!("{last_reason} for {}", snap.original_url)
    }
}

#[async_trait::async_trait]
impl HistoricalSource for ArquivoClient {
    fn name(&self) -> &'static str {
        ORIGIN_ARQUIVO
    }

    /// Discover JS captures for `target`'s host tree, newest first.
    /// The range is split into two-year windows (`archive::year_windows`,
    /// newest first) and both CDX shapes are queried per window with
    /// that window's `from=`/`to=` bounds (`YYYYMMDDhhmmss`): busy hosts
    /// stay under the per-query row limit instead of losing the tail of
    /// one oversized page. Descent stops once at least
    /// `max(4 * max_snapshots, 500)` distinct canonical JS URLs have been
    /// seen (only `is_js_row` rows whose original canonicalizes count;
    /// canonicalization runs again in `select_rows`). If nothing at all was retrieved and at least one
    /// query failed or was incomplete, the error is explicit rather
    /// than an empty result masquerading as "no captures".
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
                .context("target has no host for arquivo lookup")?,
        );
        if host.is_empty() {
            bail!("target has empty host for arquivo lookup");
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
            bail!("invalid arquivo year range {from_year}..={to_year}");
        }
        let windows = crate::engine::archive::year_windows(from_year, to_year);
        let base = host.strip_prefix("www.").unwrap_or(&host).to_string();

        let mut all_rows: Vec<ArqRow> = Vec::new();
        let mut incomplete = 0usize;
        let mut failed = 0usize;
        // Early stop after a window once discovery has ample distinct
        // JS URLs to rank from. Counted on canonical forms of
        // `is_js_row` rows (rows that fail canonicalization are dropped
        // by `select_rows` anyway, so the count matches what selection
        // can actually keep).
        let stop_after = max_snapshots.saturating_mul(4).max(500);
        for &(wfrom, wto) in &windows {
            let (from, to) = window_bounds(wfrom, wto);
            for shape in [CdxShape::Mime, CdxShape::Extension] {
                let url = self.build_cdx_url_at(&base, shape, &from, &to);
                match self.fetch_cdx(&url, &host).await {
                    Ok((rows, complete)) => {
                        debug!(host, wfrom, wto, shape = ?shape, rows = rows.len(), complete, "arquivo CDX window");
                        if !complete {
                            incomplete += 1;
                        }
                        all_rows.extend(rows);
                    }
                    Err(err) => {
                        failed += 1;
                        warn!(host, wfrom, wto, shape = ?shape, %err, "arquivo CDX window failed");
                    }
                }
            }
            let distinct: std::collections::HashSet<String> = all_rows
                .iter()
                .filter(|r| is_js_row(r))
                .filter_map(|r| canonicalize_original(&r.original))
                .collect();
            if distinct.len() >= stop_after {
                debug!(
                    host,
                    distinct = distinct.len(),
                    stop_after,
                    "arquivo CDX early stop: newest windows returned ample captures"
                );
                break;
            }
        }
        if all_rows.is_empty() && (failed > 0 || incomplete > 0) {
            bail!(
                "arquivo CDX discovery for {host} retrieved nothing: \
                 {failed} window quer(ies) failed, {incomplete} incomplete"
            );
        }
        if failed > 0 || incomplete > 0 {
            warn!(
                host,
                failed,
                incomplete,
                windows = windows.len(),
                rows = all_rows.len(),
                "arquivo CDX discovery partial"
            );
        }
        let snaps = select_rows(&all_rows, &host, max_snapshots, versions_per_url);
        debug!(host, snaps = snaps.len(), "arquivo snapshots selected");
        Ok(snaps)
    }

    async fn fetch_text(&self, snap: &SourceSnapshot) -> Result<String> {
        ArquivoClient::fetch_snapshot_text(self, snap).await
    }
}

/// Query bounds for `from_year..=to_year` as CDX `from=`/`to=` values
/// (`YYYYMMDDhhmmss`): Jan 1 00:00:00 of `from_year` through
/// Dec 31 23:59:59 of `to_year`.
fn window_bounds(from_year: u32, to_year: u32) -> (String, String) {
    (
        format!("{from_year:04}0101000000"),
        format!("{to_year:04}1231235959"),
    )
}

/// Build one Arquivo CDX search URL for `base` (www-stripped host)
/// against the production endpoint.
#[cfg(test)]
fn build_cdx_url(base: &str, shape: CdxShape, from: &str, to: &str) -> Url {
    let prod = Url::parse("https://arquivo.pt").expect("static arquivo base must parse");
    build_cdx_url_at_base(&prod, base, shape, from, to)
}

/// Build one Arquivo CDX search URL against an explicit API base.
fn build_cdx_url_at_base(api_base: &Url, base: &str, shape: CdxShape, from: &str, to: &str) -> Url {
    let mut url = api_base
        .join("/wayback/cdx")
        .expect("static CDX path must join");
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("url", &format!("{base}/*"));
        q.append_pair("output", "json");
        q.append_pair("fl", "url,timestamp,mime,status,digest");
        q.append_pair("filter", "status:200");
        if shape == CdxShape::Mime {
            q.append_pair("filter", "mime:javascript");
        }
        q.append_pair("limit", &CDX_LIMIT.to_string());
        q.append_pair("from", from);
        q.append_pair("to", to);
    }
    url
}

/// Arquivo replay URL for a capture. `id_` serves the raw captured bytes
/// (no frame/banner rewrite); `if_` would rewrite the page and must not
/// be hunted. The original is canonicalized first (userinfo stripped,
/// fragment dropped), so credentials in CDX rows never reach the
/// replay URL either.
pub fn replay_url(timestamp: &str, original: &str) -> String {
    let prod = Url::parse("https://arquivo.pt").expect("static arquivo base must parse");
    replay_at_base(&prod, timestamp, original)
}

/// Replay URL against an explicit API base.
fn replay_at_base(api_base: &Url, timestamp: &str, original: &str) -> String {
    let original = canonicalize_original(original).unwrap_or_else(|| original.to_string());
    format!(
        "{}/wayback/{timestamp}id_/{original}",
        api_base.as_str().trim_end_matches('/')
    )
}

/// True only for HTTPS URLs whose host is exactly `arquivo.pt`
/// (case- and trailing-dot-insensitive).
#[cfg(test)]
fn is_arquivo_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url
            .host_str()
            .is_some_and(|h| normalize_host(h) == ARQUIVO_HOST)
}

/// Classify a CDX response for the retry loop. An empty body with
/// HTTP 200 is a valid "no captures" answer; HTML error pages served
/// with 200 are transient overload.
fn classify_cdx(status: u16, body: &[u8]) -> CdxOutcome {
    if status != 200 {
        if is_retryable_status(status) {
            return CdxOutcome::Retryable;
        }
        return CdxOutcome::Permanent;
    }
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return CdxOutcome::Ok;
    }
    let head = String::from_utf8_lossy(&body[..body.len().min(1024)]);
    let trimmed = head.trim_start().to_ascii_lowercase();
    if trimmed.starts_with('{') {
        return CdxOutcome::Ok;
    }
    if trimmed.starts_with("<!doctype") || trimmed.starts_with("<html") {
        return CdxOutcome::Retryable;
    }
    CdxOutcome::Permanent
}

fn is_js_row(row: &ArqRow) -> bool {
    let (mime_is_js, has_js_extension) = js_certainty(row);
    mime_is_js || has_js_extension
}

/// JS certainty components of one CDX row: `(mime_is_js,
/// has_js_extension)` — the two signals `is_js_row` used to collapse
/// into one bool, kept separate so selection can carry them into
/// `SourceSnapshot` for ranking (plan Task 4).
fn js_certainty(row: &ArqRow) -> (bool, bool) {
    let mime = row.mime.to_ascii_lowercase();
    let mime_is_js = mime.contains("javascript") || mime.contains("ecmascript");
    (mime_is_js, js_extension(&row.original))
}

/// Merge CDX rows into the snapshots to hunt: HTTP-200 JS captures in
/// the target host tree, scored by `rank::rank_candidates` (keeps up to
/// `versions_per_url` distinct digests per URL group, orders by
/// score, capped at `max_snapshots`). Originals are canonicalized here,
/// which strips any userinfo present in CDX rows before the URL is
/// stored or scope-checked downstream; credentials never survive.
fn select_rows(
    rows: &[ArqRow],
    host: &str,
    max_snapshots: usize,
    versions_per_url: usize,
) -> Vec<SourceSnapshot> {
    let mut cands: Vec<Candidate> = Vec::new();
    for row in rows {
        if row.status.trim() != "200" || !is_js_row(row) {
            continue;
        }
        let Some(timestamp) = normalize_timestamp(&row.timestamp) else {
            continue;
        };
        let Some(original) = canonicalize_original(&row.original) else {
            continue;
        };
        if !host_belongs(&original, host) {
            continue;
        }
        let (mime_is_js, has_js_extension) = js_certainty(row);
        cands.push(Candidate {
            source: ORIGIN_ARQUIVO,
            group_key: group_key(&original),
            timestamp,
            original_url: original,
            digest: (!row.digest.is_empty()).then(|| row.digest.clone()),
            mime_is_js,
            has_js_extension,
            capture_count: 1,
            digest_group_size: 1,
        });
    }
    rank_candidates(cands, current_year(), max_snapshots, versions_per_url)
        .into_iter()
        .map(|c| SourceSnapshot {
            source: ORIGIN_ARQUIVO,
            timestamp: c.timestamp,
            original_url: c.original_url,
            digest: c.digest,
            status: 200,
            mime_is_js: c.mime_is_js,
            has_js_extension: c.has_js_extension,
        })
        .collect()
}

/// Parse Arquivo NDJSON: one JSON object per non-empty line. Malformed
/// lines are skipped (selection drops their rows); a body that is not
/// NDJSON at all parses to no rows.
fn parse_ndjson(body: &[u8]) -> Vec<ArqRow> {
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
        let get = |name: &str| -> String {
            value
                .get(name)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        out.push(ArqRow {
            timestamp: get("timestamp"),
            original: get("url"),
            status: get("status"),
            mime: get("mime"),
            digest: get("digest"),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ts: &str, orig: &str, status: &str, mime: &str, digest: &str) -> ArqRow {
        ArqRow {
            timestamp: ts.to_string(),
            original: orig.to_string(),
            status: status.to_string(),
            mime: mime.to_string(),
            digest: digest.to_string(),
        }
    }

    /// NDJSON fixture mirroring arquivo.pt output (recorded shape):
    /// userinfo row, JS mime rows, a dup digest, an off-tree row and a
    /// non-JS row. Values are assembled from fragments, never literals.
    fn fixture_ndjson() -> String {
        let (s, u) = ("https://", "example.test");
        format!(
            "{{\"url\": \"{s}user:pass@{u}/app.js\", \"timestamp\": \"20200101120000\", \"mime\": \"text/html\", \"status\": \"200\", \"digest\": \"D0\"}}\n\
             {{\"url\": \"{s}{u}/app.js\", \"timestamp\": \"20240101120000\", \"mime\": \"text/javascript\", \"status\": \"200\", \"digest\": \"D2\"}}\n\
             {{\"url\": \"{s}{u}/app.js\", \"timestamp\": \"20220101120000\", \"mime\": \"text/javascript\", \"status\": \"200\", \"digest\": \"D1\"}}\n\
             {{\"url\": \"{s}{u}/old.js\", \"timestamp\": \"20230101120000\", \"mime\": \"text/javascript\", \"status\": \"200\", \"digest\": \"SHARED\"}}\n\
             {{\"url\": \"{s}{u}/new.js\", \"timestamp\": \"20250101120000\", \"mime\": \"application/javascript\", \"status\": \"200\", \"digest\": \"SHARED\"}}\n\
             {{\"url\": \"{s}evil.test/x.js\", \"timestamp\": \"20260101120000\", \"mime\": \"text/javascript\", \"status\": \"200\", \"digest\": \"DX\"}}\n\
             {{\"url\": \"{s}{u}/style.css\", \"timestamp\": \"20260101120000\", \"mime\": \"text/css\", \"status\": \"200\", \"digest\": \"DC\"}}\n\
             {{\"url\": \"{s}{u}/dead.js\", \"timestamp\": \"20260101120000\", \"mime\": \"text/javascript\", \"status\": \"404\", \"digest\": \"DD\"}}\n"
        )
    }

    #[test]
    fn parse_ndjson_reads_lines_and_skips_garbage() {
        let body = "{\"url\": \"https://example.test/a.js\", \"timestamp\": \"20240101120000\", \"mime\": \"text/javascript\", \"status\": \"200\", \"digest\": \"D1\"}\n\nnot json\n{\"url\": \"https://example.test/b.js\"}\n".to_string();
        let rows = parse_ndjson(body.as_bytes());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].original, "https://example.test/a.js");
        assert_eq!(rows[0].digest, "D1");
        // Missing fields read as empty and are filtered by selection.
        assert_eq!(rows[1].status, "");
        assert!(parse_ndjson(b"").is_empty());
        assert!(parse_ndjson(b"  \n\n").is_empty());
    }

    #[test]
    fn parse_ndjson_numeric_status_is_dropped_by_selection() {
        // Arquivo emits status as a string; a numeric cell reads as ""
        // and the row is dropped rather than misparsed as 200.
        let body = br#"{"url":"https://example.test/a.js","timestamp":"20240101120000","mime":"text/javascript","status":200,"digest":"D1"}"#;
        let rows = parse_ndjson(body);
        let snaps = select_rows(&rows, "example.test", 25, 2);
        assert!(snaps.is_empty());
    }

    #[test]
    fn select_newest_per_url_strips_userinfo_and_dedupes_digest() {
        let rows = parse_ndjson(fixture_ndjson().as_bytes());
        let snaps = select_rows(&rows, "example.test", 25, 2);
        // Scored selection (rank_candidates, DEFAULT_VERSIONS_PER_URL=2):
        // - app.js keeps its two newest DISTINCT digests (2024/D2 and
        //   2022/D1). The 2020 userinfo row (html mime but .js extension)
        //   canonicalizes to the same URL/group and is the third distinct
        //   digest, so it drops on the per-group version cap.
        // - old.js is NO LONGER dropped: it shares the SHARED digest with
        //   new.js, but under the new semantics digest dedupe is per
        //   (URL group, digest), not across unrelated URLs. The shared
        //   digest only feeds digest_group_size scoring (penalised, not
        //   eliminated), so both old.js and new.js survive.
        // - Evil host, css and 404 rows are still dropped by the existing
        //   filters. Exact order is score-dependent (recency decays with
        //   the current year), so assert the selected SET here.
        let mut urls: Vec<&str> = snaps.iter().map(|s| s.original_url.as_str()).collect();
        urls.sort_unstable();
        assert_eq!(
            urls,
            vec![
                "https://example.test/app.js",
                "https://example.test/app.js",
                "https://example.test/new.js",
                "https://example.test/old.js",
            ],
            "{urls:?}"
        );
        let mut app_ts: Vec<&str> = snaps
            .iter()
            .filter(|s| s.original_url.ends_with("/app.js"))
            .map(|s| s.timestamp.as_str())
            .collect();
        app_ts.sort_unstable();
        assert_eq!(
            app_ts,
            vec!["20220101120000", "20240101120000"],
            "{app_ts:?}"
        );
        assert!(snaps.iter().all(|s| s.source == ORIGIN_ARQUIVO));
        // Credentials from the userinfo row never survive selection.
        for s in &snaps {
            assert!(!s.original_url.contains("pass@"), "{}", s.original_url);
            assert!(!s.original_url.contains("user:"), "{}", s.original_url);
        }
        // Cap keeps the top-scored entry: app.js 2024 (both JS signals,
        // app-bundle path bonus, and a 3-timestamp capture group outweigh
        // new.js's one-year recency edge).
        let capped = select_rows(&rows, "example.test", 1, 2);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].original_url, "https://example.test/app.js");
        assert_eq!(capped[0].timestamp, "20240101120000");
    }

    #[test]
    fn select_keeps_js_as_text_plain_via_extension() {
        let rows = vec![row(
            "20240101120000",
            "https://example.test/plain.js",
            "200",
            "text/plain",
            "D2",
        )];
        let snaps = select_rows(&rows, "example.test", 25, 2);
        assert_eq!(snaps.len(), 1);
    }

    #[test]
    fn js_certainty_splits_mime_and_extension_only_signals() {
        let mime_only = row(
            "20240101120000",
            "https://example.test/bundle",
            "200",
            "application/javascript",
            "DMIME",
        );
        let ext_only = row(
            "20240101120000",
            "https://example.test/legacy.js",
            "200",
            "text/plain",
            "DEXT",
        );
        let both = row(
            "20240101120000",
            "https://example.test/app.js",
            "200",
            "Text/JavaScript",
            "DBOTH",
        );
        assert_eq!(js_certainty(&mime_only), (true, false));
        assert_eq!(js_certainty(&ext_only), (false, true));
        assert_eq!(js_certainty(&both), (true, true));

        // Both signal kinds still survive selection end-to-end, with the
        // certainty flags carried onto the returned snapshots.
        let snaps = select_rows(&[mime_only, ext_only, both], "example.test", 25, 2);
        let urls: Vec<&str> = snaps.iter().map(|s| s.original_url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://example.test/app.js",
                "https://example.test/bundle",
                "https://example.test/legacy.js",
            ],
            "{urls:?}"
        );
        let by_url = |u: &str| {
            snaps
                .iter()
                .find(|s| s.original_url == u)
                .unwrap_or_else(|| panic!("missing snapshot for {u}"))
        };
        assert!(by_url("https://example.test/bundle").mime_is_js);
        assert!(!by_url("https://example.test/bundle").has_js_extension);
        assert!(!by_url("https://example.test/legacy.js").mime_is_js);
        assert!(by_url("https://example.test/legacy.js").has_js_extension);
        assert!(by_url("https://example.test/app.js").mime_is_js);
        assert!(by_url("https://example.test/app.js").has_js_extension);
    }

    #[test]
    fn window_bounds_pad_to_full_timestamps() {
        let (from, to) = window_bounds(2020, 2024);
        assert_eq!(from, "20200101000000");
        assert_eq!(to, "20241231235959");
    }

    #[test]
    fn build_cdx_url_shapes() {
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
        let mime = build_cdx_url(
            "example.test",
            CdxShape::Mime,
            "20200101000000",
            "20241231235959",
        );
        assert!(is_arquivo_url(&mime));
        let mp = pairs(&mime);
        assert_eq!(get(&mp, "url"), vec!["example.test/*"]);
        assert_eq!(get(&mp, "output"), vec!["json"]);
        assert_eq!(get(&mp, "fl"), vec!["url,timestamp,mime,status,digest"]);
        assert_eq!(get(&mp, "from"), vec!["20200101000000"]);
        assert_eq!(get(&mp, "to"), vec!["20241231235959"]);
        let filters = get(&mp, "filter");
        assert!(filters.contains(&"status:200".to_string()), "{filters:?}");
        assert!(
            filters.contains(&"mime:javascript".to_string()),
            "{filters:?}"
        );

        let ext = build_cdx_url(
            "example.test",
            CdxShape::Extension,
            "20200101000000",
            "20241231235959",
        );
        let ep = pairs(&ext);
        assert_eq!(get(&ep, "filter"), vec!["status:200".to_string()]);
    }

    #[test]
    fn classify_cdx_outcomes() {
        // Empty body = valid "no captures".
        assert_eq!(classify_cdx(200, b""), CdxOutcome::Ok);
        assert_eq!(classify_cdx(200, b"  \n"), CdxOutcome::Ok);
        assert_eq!(classify_cdx(200, b"{\"url\":\"x\"}"), CdxOutcome::Ok);
        // HTML interstitials with 200 are transient.
        assert_eq!(
            classify_cdx(200, b"<html><body>busy</body></html>"),
            CdxOutcome::Retryable
        );
        assert_eq!(classify_cdx(200, b"garbage"), CdxOutcome::Permanent);
        for status in [429u16, 503, 504] {
            assert_eq!(classify_cdx(status, b""), CdxOutcome::Retryable, "{status}");
        }
        for status in [400u16, 404] {
            assert_eq!(classify_cdx(status, b""), CdxOutcome::Permanent, "{status}");
        }
    }

    #[test]
    fn replay_url_uses_id_modifier_and_strips_credentials() {
        let url = replay_url(
            "20240101120000",
            "https://user:pass@example.test/app.js#frag",
        );
        assert_eq!(
            url,
            "https://arquivo.pt/wayback/20240101120000id_/https://example.test/app.js"
        );
        assert!(!url.contains("if_/"), "must use id_ (raw), not if_: {url}");
        let parsed = Url::parse(&url).unwrap();
        assert!(is_arquivo_url(&parsed));
    }

    #[test]
    fn arquivo_url_host_pinning() {
        let check = |s: &str| Url::parse(s).ok().is_some_and(|u| is_arquivo_url(&u));
        assert!(check(
            "https://arquivo.pt/wayback/2024id_/https://x.test/a.js"
        ));
        assert!(check("https://ARQUIVO.PT/wayback/cdx"));
        assert!(check("https://arquivo.pt./wayback/cdx"));
        assert!(!check("http://arquivo.pt/wayback/cdx"));
        assert!(!check("https://arquivo.pt.evil.test/x"));
        assert!(!check("https://evil-arquivo.pt/x"));
        assert!(!check("https://example.test/x"));
    }

    #[test]
    fn client_name_is_arquivo_origin() {
        let client = ArquivoClient::new("pscon-test", 5, 1024).unwrap();
        assert_eq!(client.name(), ORIGIN_ARQUIVO);
        assert_eq!(client.name(), "arquivo");
    }
}

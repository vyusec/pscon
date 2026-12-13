//! Wayback Machine (web.archive.org) hunting for historical JavaScript.
//!
//! One of the `engine::sources` historical providers (the `archive`
//! source). Opt-in (`--archive` / `recon.archive_enabled`). For the scan
//! target's host (and subdomains) we query the CDX API for captures of
//! `.js` URLs, dedupe by content digest, then fetch the newest snapshot
//! per unique file through the `if_` replay modifier (original bytes, no
//! Wayback rewrite banner) and run the same secret+PII hunters over it.
//!
//! Discovery runs as two query shapes per two-year window (newest first),
//! without server-side `collapse` (which keeps the *oldest* capture per
//! URL): a mimetype-filtered shape and a shape without a mimetype filter
//! whose rows get the client-side extension filter. Newest-per-URL
//! selection happens client-side over the merged rows. See `discover_js`.
//!
//! Archive.org is contacted with a *dedicated* client that does not apply
//! the target scope: the host being fetched is `web.archive.org`, while the
//! *original* URL is what gets scope-checked (it must match the target host
//! or its subdomains). This keeps `scope.txt` authoritative for what is
//! hunted while still allowing the archive host itself. The client never
//! follows a redirect off `web.archive.org`, and refuses to hunt partial
//! (size-capped) bodies.
//!
//! The `HistoricalSource` impl adapts `ArchiveClient` onto the shared
//! source trait; the inherent `discover_js`/`fetch_snapshot` API is kept
//! (internal fetch paths still use it via one bridge helper).
//!
//! Helpers shared with the other historical-source providers live here
//! and are `pub(crate)`: host normalization, timestamp validation,
//! JS-extension and tree checks, original-URL canonicalization (userinfo
//! stripping included), and the retry/backoff policy constants. New
//! providers should reuse them instead of duplicating subtly different
//! copies.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Datelike;
use futures_util::StreamExt;
use reqwest::header::{HeaderValue, LOCATION, USER_AGENT};
use tracing::{debug, warn};
use url::Url;

pub const ARCHIVE_HOST: &str = "web.archive.org";

/// Max redirects followed per archive fetch. Every hop is re-validated to
/// stay on `web.archive.org` over HTTPS (see `get_final`).
pub(crate) const MAX_REDIRECTS: usize = 5;
/// Rows requested per CDX window/shape. A full page means the window may
/// be truncated server-side, so completeness is only claimed below it.
const CDX_LIMIT: usize = 2000;
/// Bounded attempts per CDX window request before the window is failed.
pub(crate) const CDX_MAX_ATTEMPTS: u32 = 3;
/// Per-request timeout for CDX calls (applied per redirect hop). CDX is
/// slow even when healthy; this is intentionally generous.
const CDX_TIMEOUT: Duration = Duration::from_secs(120);
/// Stop descending into older windows once the newest windows have already
/// returned this many raw rows: selection keeps the newest captures anyway,
/// so older windows would only contribute low-rank tail entries.
const CDX_EARLY_STOP_ROWS: usize = 3000;
/// Even-year boundaries used to split the queried range into two-year
/// windows (newest first). Smaller windows keep busy hosts under the CDX
/// row limit instead of silently losing the tail of an oversized page.
pub(crate) const WINDOW_BOUNDARIES: &[u32] = &[
    2026, 2024, 2022, 2020, 2018, 2016, 2014, 2012, 2010, 2008, 2006, 2004, 2002, 2000, 1998,
];
/// Oldest capture year queried when the config leaves `from_year` unset (0).
pub(crate) const DEFAULT_FROM_YEAR: u32 = 1996;

#[derive(Debug, Clone)]
pub struct ArchivedSnapshot {
    /// Wayback timestamp, e.g. `20240101120000`.
    pub timestamp: String,
    /// Original (live) URL that was archived.
    pub original_url: String,
    /// Full replay URL (`…/web/<ts>if_/<original>`).
    pub replay_url: String,
    pub status: u16,
    pub digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CdxRow {
    timestamp: String,
    original: String,
    statuscode: String,
    mimetype: String,
    digest: String,
}

/// How one CDX HTTP response should be treated by the retry loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CdxOutcome {
    /// HTTP 200 with a JSON-array body.
    Ok,
    /// Transient overload (429/5xx, or an HTTP-200 HTML interstitial):
    /// worth retrying with backoff.
    Retryable,
    /// Permanent failure (4xx client error, or a 200 body that is neither
    /// CDX JSON nor a known interstitial): retrying cannot help.
    Permanent,
}

/// One CDX query shape (see `discover_js`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CdxShape {
    /// Server-side mimetype filter for JavaScript types.
    Mime,
    /// No mimetype filter; the larger result set is cut down client-side
    /// by the `.js` extension / mimetype check in `is_js_row`.
    Extension,
}

/// Response body read under the size cap. `truncated` means the body was
/// larger than the cap and only a prefix was kept.
pub(crate) struct CappedBody {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
    pub(crate) truncated: bool,
}

/// Client for archive.org that intentionally bypasses target scope.
/// Only ever used for `web.archive.org` URLs built by this module.
pub struct ArchiveClient {
    client: reqwest::Client,
    max_body_bytes: usize,
}

impl ArchiveClient {
    pub fn new(user_agent: &str, timeout_secs: u64, max_body_bytes: usize) -> Result<Self> {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(user_agent).unwrap_or_else(|_| HeaderValue::from_static("pscon")),
        );
        let client = reqwest::Client::builder()
            .default_headers(headers)
            // Redirects are followed manually in `get_final` so every hop
            // can be re-validated against the archive host. reqwest's own
            // redirect handling would happily leave `web.archive.org`.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(timeout_secs.max(5)))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .context("building archive.org client")?;
        Ok(Self {
            client,
            max_body_bytes,
        })
    }

    /// Fetch `url`, following up to [`MAX_REDIRECTS`] redirects manually.
    ///
    /// The initial URL and every redirect target must be HTTPS URLs on
    /// `web.archive.org`; anything else is refused before it is requested.
    /// Returns the final URL actually fetched plus the capped body.
    pub(crate) async fn get_final(
        &self,
        url: &Url,
        timeout: Option<Duration>,
    ) -> Result<(Url, CappedBody)> {
        if !is_archive_url(url) {
            bail!("refusing non-archive URL: {url}");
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
                // 3xx without a Location header: surface it as the final
                // response and let the caller classify the status.
                let body = self.read_capped(resp).await?;
                return Ok((current, body));
            };
            if hop == MAX_REDIRECTS {
                bail!("too many redirects fetching archive URL (>{MAX_REDIRECTS})");
            }
            let location = location
                .to_str()
                .context("non-UTF8 redirect Location from archive.org")?;
            let next = current
                .join(location)
                .with_context(|| format!("resolving archive redirect {location}"))?;
            if !is_archive_url(&next) {
                bail!("refusing redirect off archive host: {next}");
            }
            debug!(from = %current, to = %next, "archive redirect");
            current = next;
        }
        bail!("too many redirects fetching archive URL (>{MAX_REDIRECTS})")
    }

    /// Read a response body up to `max_body_bytes`. A body larger than the
    /// cap is cut at the cap and flagged `truncated` — callers must decide
    /// explicitly what that means (replay bodies are refused outright;
    /// CDX bodies mark their window incomplete). Never hunts silently.
    pub(crate) async fn read_capped(&self, resp: reqwest::Response) -> Result<CappedBody> {
        let status = resp.status().as_u16();
        let mut stream = resp.bytes_stream();
        let mut out = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("reading archive response body")?;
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
        })
    }

    /// Query CDX for JS captures under `target`'s host (exact host +
    /// subdomains), newest first.
    ///
    /// Two shapes are queried per two-year window, newest window first:
    ///
    /// - `CdxShape::Mime`: server-side `mimetype:.*[Jj]avascript.*`
    ///   filter — cheap, but misses JS served as e.g. `text/plain`.
    /// - `CdxShape::Extension`: no mimetype filter, larger result set;
    ///   rows are cut down client-side by extension/mimetype checks.
    ///
    /// Deliberately *no* server-side `collapse=urlkey`: CDX collapse keeps
    /// the first (oldest) capture per URL, which biases "newest snapshot"
    /// selection towards ancient captures. Instead the uncollapsed rows
    /// from both shapes are merged and newest-per-URL selection runs
    /// client-side in `select_snapshots`. Descending stops early once the
    /// newest windows returned `CDX_EARLY_STOP_ROWS` raw rows.
    ///
    /// Windows that fail or come back truncated are logged and skipped;
    /// if nothing at all was retrieved the error is explicit rather than
    /// an empty result masquerading as "no captures".
    pub async fn discover_js(
        &self,
        target: &Url,
        max_snapshots: usize,
        from_year: u32,
        to_year: u32,
    ) -> Result<Vec<ArchivedSnapshot>> {
        let host = normalize_host(
            target
                .host_str()
                .context("target has no host for archive lookup")?,
        );
        if host.is_empty() {
            bail!("target has empty host for archive lookup");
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
            bail!("invalid archive year range {from_year}..={to_year}");
        }
        let windows = year_windows(from_year, to_year);
        // Prefix query on the www-stripped base: CDX prefix matching
        // canonicalizes the host, so `example.com/*` also returns
        // `www.example.com` rows — and, unlike `matchType=domain`, it
        // completes in seconds instead of timing out at their gateway.
        // (Scope is re-checked per original URL before any fetch, and the
        // host-tree match below uses the *target* host, not this base.)
        let base = cdx_base_host(&host);

        let mut all_rows: Vec<CdxRow> = Vec::new();
        let mut incomplete_windows = 0usize;
        let mut failed_windows = 0usize;
        for &(wfrom, wto) in &windows {
            for shape in [CdxShape::Mime, CdxShape::Extension] {
                let url = build_cdx_url(&base, shape, wfrom, wto);
                match self.fetch_cdx_window(&url, &host).await {
                    Ok((rows, complete)) => {
                        debug!(host, wfrom, wto, shape = ?shape, rows = rows.len(), complete, "archive CDX window");
                        if !complete {
                            incomplete_windows += 1;
                        }
                        all_rows.extend(rows);
                    }
                    Err(err) => {
                        failed_windows += 1;
                        warn!(host, wfrom, wto, shape = ?shape, %err, "archive CDX window failed");
                    }
                }
            }
            if all_rows.len() >= CDX_EARLY_STOP_ROWS {
                debug!(
                    host,
                    rows = all_rows.len(),
                    "archive CDX early stop: newest windows returned ample captures"
                );
                break;
            }
        }

        if all_rows.is_empty() && (failed_windows > 0 || incomplete_windows > 0) {
            bail!(
                "archive CDX discovery for {host} retrieved nothing: \
                 {failed_windows} window(s) failed, {incomplete_windows} incomplete"
            );
        }
        if failed_windows > 0 || incomplete_windows > 0 {
            warn!(
                host,
                failed_windows,
                incomplete_windows,
                rows = all_rows.len(),
                "archive CDX discovery partial"
            );
        }

        let snaps = select_snapshots(&all_rows, &host, max_snapshots);
        debug!(host, snaps = snaps.len(), "archive snapshots selected");
        Ok(snaps)
    }

    /// One CDX window query with bounded retries and exponential backoff.
    /// Transient failures (429/5xx, timeouts, HTTP-200 interstitials) are
    /// retried up to [`CDX_MAX_ATTEMPTS`] times; permanent ones fail fast.
    /// Returns the parsed rows and whether the page is known-complete
    /// (not size-truncated, ends with `]`, below the row limit).
    async fn fetch_cdx_window(&self, url: &Url, host: &str) -> Result<(Vec<CdxRow>, bool)> {
        let mut last_msg = String::new();
        for attempt in 1..=CDX_MAX_ATTEMPTS {
            match self.get_final(url, Some(CDX_TIMEOUT)).await {
                Ok((_, capped)) => match classify_cdx(capped.status, &capped.body) {
                    CdxOutcome::Ok => {
                        let rows = parse_cdx(&capped.body);
                        let complete = !capped.truncated
                            && cdx_body_complete(&capped.body)
                            && rows.len() < CDX_LIMIT;
                        return Ok((rows, complete));
                    }
                    CdxOutcome::Retryable => {
                        last_msg = format!("CDX transient HTTP {} for {host}", capped.status);
                    }
                    CdxOutcome::Permanent => {
                        bail!(
                            "CDX query failed permanently HTTP {} for {host}",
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
                warn!(host, attempt, delay_secs = delay.as_secs(), reason = %last_msg, "archive CDX retrying");
                tokio::time::sleep(delay).await;
            }
        }
        bail!("{last_msg}")
    }

    /// Fetch replay bytes for a snapshot. Returns the body as text.
    ///
    /// Refuses oversized bodies instead of hunting a truncated prefix, and
    /// retries once on transient Wayback overload (429/5xx, HTTP-200 HTML
    /// interstitials, empty bodies).
    pub async fn fetch_snapshot(&self, snap: &ArchivedSnapshot) -> Result<String> {
        let url = Url::parse(&snap.replay_url).context("invalid replay url")?;
        if !is_archive_url(&url) {
            bail!("refusing non-archive replay URL for {}", snap.original_url);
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
            if !is_archive_url(&final_url) {
                bail!(
                    "replay for {} redirected off archive.org: {final_url}",
                    snap.original_url
                );
            }
            if capped.status == 200 && !capped.body.is_empty() {
                let text = String::from_utf8_lossy(&capped.body).into_owned();
                if !looks_like_interstitial(&text) {
                    return Ok(text);
                }
                last_reason = "wayback returned an HTML interstitial".to_string();
            } else if capped.status == 200 {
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
                warn!(original = %snap.original_url, attempt, "archive replay retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        bail!("{last_reason} for {}", snap.original_url)
    }
}

/// Lowercase a host and strip trailing dots (`EXAMPLE.com.` → `example.com`).
/// Ports and userinfo are not part of `Url::host_str`, so callers comparing
/// hosts never see them.
pub(crate) fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// True only for HTTPS URLs whose host is exactly `web.archive.org`
/// (case- and trailing-dot-insensitive).
pub(crate) fn is_archive_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url
            .host_str()
            .is_some_and(|h| normalize_host(h) == ARCHIVE_HOST)
}

/// True when `original`'s host equals `host` or is a subdomain of it.
/// `host` is normalized first, so callers may pass any casing.
pub(crate) fn host_belongs(original: &str, host: &str) -> bool {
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

/// The CDX prefix-query base for a host: `www.` stripped (CDX prefix
/// matching canonicalizes, so the apex prefix also returns `www.` rows).
pub(crate) fn cdx_base_host(host: &str) -> String {
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

/// Validate and normalize a Wayback timestamp (`YYYYMMDDHHMMSS`).
/// Returns the trimmed timestamp, or `None` if it is not a plausible
/// 14-digit capture time. (Per-month day counts are not checked; the
/// timestamp is only ever compared lexicographically and echoed back.)
pub(crate) fn normalize_timestamp(ts: &str) -> Option<String> {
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
pub(crate) fn current_year() -> u32 {
    u32::try_from(chrono::Utc::now().year()).unwrap_or(1970)
}

/// Split `from_year..=to_year` into two-year windows, newest first, aligned
/// to [`WINDOW_BOUNDARIES`]. Adjacent windows tile the range exactly.
/// Returns an empty vec when `from_year > to_year`.
pub(crate) fn year_windows(from_year: u32, to_year: u32) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut end = to_year;
    loop {
        if end < from_year {
            break;
        }
        // Largest boundary <= end; if that boundary falls below the
        // requested range (or there is none), clamp to from_year.
        let start = WINDOW_BOUNDARIES
            .iter()
            .copied()
            .filter(|&b| b <= end)
            .max()
            .filter(|&b| b >= from_year)
            .unwrap_or(from_year);
        out.push((start, end));
        if start <= from_year {
            break;
        }
        end = start - 1;
    }
    out
}

/// Build one CDX search URL for `base` (`www.`-stripped host) and window.
/// No `collapse` parameter: see `discover_js`.
fn build_cdx_url(base: &str, shape: CdxShape, from_year: u32, to_year: u32) -> Url {
    let mut url = Url::parse("https://web.archive.org/cdx/search/cdx")
        .expect("static CDX endpoint must parse");
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("url", &format!("{base}/*"));
        q.append_pair("output", "json");
        q.append_pair("fl", "timestamp,original,statuscode,mimetype,digest");
        q.append_pair("filter", "statuscode:200");
        if shape == CdxShape::Mime {
            q.append_pair("filter", "mimetype:.*[Jj]avascript.*");
        }
        q.append_pair("limit", &CDX_LIMIT.to_string());
        q.append_pair("from", &from_year.to_string());
        q.append_pair("to", &to_year.to_string());
    }
    url
}

/// Classify a CDX response for the retry loop. CDX failure modes under
/// load: 429/503/504, and HTML interstitials served with HTTP 200.
fn classify_cdx(status: u16, body: &[u8]) -> CdxOutcome {
    if status != 200 {
        if is_retryable_status(status) {
            return CdxOutcome::Retryable;
        }
        return CdxOutcome::Permanent;
    }
    if body.trim_ascii().first() == Some(&b'[') {
        return CdxOutcome::Ok;
    }
    if is_wayback_interstitial(body) {
        return CdxOutcome::Retryable;
    }
    CdxOutcome::Permanent
}

/// True for HTTP statuses worth retrying after a pause: request timeout,
/// too-early / too-many-requests, and server/gateway errors.
pub(crate) fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429) || (500..=599).contains(&status)
}

/// Backoff before the next CDX attempt: 3s, 6s, 12s, capped at 24s.
pub(crate) fn cdx_backoff(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(3);
    Duration::from_secs(3 * 2u64.pow(shift))
}

/// A complete CDX JSON body ends with `]` (after trailing whitespace);
/// a size-truncated one ends mid-row.
fn cdx_body_complete(body: &[u8]) -> bool {
    body.trim_ascii().last() == Some(&b']')
}

/// True when the body looks like a Wayback HTML page rather than data:
/// it starts (after whitespace) with a doctype or `<html`, or it is an
/// XML prolog followed by HTML. Byte-sliced lossily — never panics.
fn is_wayback_interstitial(body: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&body[..body.len().min(1024)]);
    looks_like_interstitial(&head)
}

/// True when JS-looking text is actually a Wayback HTML interstitial.
///
/// The old check scanned the first 512 chars for `<html` anywhere, which
/// false-positived on JS merely *mentioning* markup. Instead: the
/// lowercased text (first 1024 *chars*, so multi-byte characters can
/// never split a slice) must *start* with `<!doctype`/`<html`, or an
/// `<?xml` prolog followed by `<html`, or contain "temporarily offline"
/// in an HTML-looking context (leading `<`, or a "wayback" mention).
/// A JS bundle that merely contains the string "<html" in a template
/// literal later in the file is not flagged.
fn looks_like_interstitial(text: &str) -> bool {
    let head: String = text
        .chars()
        .take(1024)
        .collect::<String>()
        .to_ascii_lowercase();
    let trimmed = head.trim_start();
    if trimmed.starts_with("<!doctype") || trimmed.starts_with("<html") {
        return true;
    }
    if trimmed.starts_with("<?xml") && head.contains("<html") {
        return true;
    }
    head.contains("temporarily offline") && (trimmed.starts_with('<') || head.contains("wayback"))
}

/// Canonical form of an archived original URL, or `None` if it is not an
/// absolute http(s) URL with a host. Normalization uses the `url` parser
/// itself, so spaces/unicode become percent-encoded, pre-encoded escapes
/// are preserved (never double-encoded), and default ports drop. The
/// fragment is removed (fragments are never sent to a server, and in a
/// replay URL `#` would silently truncate the archived URL), as is any
/// userinfo.
pub(crate) fn canonicalize_original(raw: &str) -> Option<String> {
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

/// Wayback replay URL for a capture. The original is canonicalized first
/// (see `canonicalize_original`), so spaces, unicode, fragments and
/// pre-encoded characters cannot break the constructed URL or change
/// which capture is fetched. Unparseable originals fall back to the raw
/// string (selection only ever passes canonical ones).
pub fn replay_url(timestamp: &str, original: &str) -> String {
    let original = canonicalize_original(original).unwrap_or_else(|| original.to_string());
    // `if_` = original bytes without Wayback's injected toolbar/banner.
    format!("https://web.archive.org/web/{timestamp}if_/{original}")
}

pub(crate) fn js_extension(original: &str) -> bool {
    let path_end = original.find(['?', '#']).unwrap_or(original.len());
    let lower = original[..path_end].to_ascii_lowercase();
    lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".jsx")
}

pub(crate) fn is_status_200(statuscode: &str) -> bool {
    statuscode.trim() == "200"
}

fn is_js_row(row: &CdxRow) -> bool {
    let mime = row.mimetype.to_ascii_lowercase();
    mime.contains("javascript") || mime.contains("ecmascript") || js_extension(&row.original)
}

/// Merge CDX rows from all windows/shapes into the snapshots to hunt:
/// HTTP-200 JS captures in the target host tree, newest capture per
/// canonical URL (raw string equality would miss case/port/fragment
/// variants of the same file), then deduped by content digest keeping
/// the newest occurrence, sorted newest-first (URL tiebreak for
/// determinism) and capped at `max_snapshots` (at least 1).
fn select_snapshots(rows: &[CdxRow], host: &str, max_snapshots: usize) -> Vec<ArchivedSnapshot> {
    let mut best: HashMap<String, (String, String)> = HashMap::new();
    for row in rows {
        if !is_status_200(&row.statuscode) || !is_js_row(row) {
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
        // Fixed-width timestamps compare correctly lexicographically.
        let entry = best.entry(original).or_default();
        if timestamp > entry.0 {
            *entry = (timestamp, row.digest.clone());
        }
    }

    let mut snaps: Vec<ArchivedSnapshot> = best
        .into_iter()
        .map(|(original_url, (timestamp, digest))| ArchivedSnapshot {
            replay_url: replay_url(&timestamp, &original_url),
            timestamp,
            original_url,
            status: 200,
            digest: (!digest.is_empty()).then_some(digest),
        })
        .collect();
    snaps.sort_by(|a, b| {
        b.timestamp
            .cmp(&a.timestamp)
            .then_with(|| a.original_url.cmp(&b.original_url))
    });
    let mut seen_digests: HashSet<String> = HashSet::new();
    snaps.retain(|s| match &s.digest {
        Some(d) => seen_digests.insert(d.clone()),
        None => true,
    });
    snaps.truncate(max_snapshots.max(1));
    snaps
}

fn parse_cdx(body: &[u8]) -> Vec<CdxRow> {
    // CDX JSON output: [["timestamp","original",...],[row...],...]
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(rows) = value.as_array() else {
        return Vec::new();
    };
    if rows.is_empty() {
        return Vec::new();
    }
    let headers: Vec<String> = rows[0]
        .as_array()
        .map(|h| {
            h.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default();
    let idx = |name: &str| headers.iter().position(|h| h == name);
    let (i_ts, i_orig, i_status, i_mime, i_digest) = (
        idx("timestamp"),
        idx("original"),
        idx("statuscode"),
        idx("mimetype"),
        idx("digest"),
    );
    let mut out = Vec::new();
    for row in rows.iter().skip(1) {
        let Some(cells) = row.as_array() else {
            continue;
        };
        // CDX emits strings; non-string cells (e.g. a numeric statuscode)
        // read as empty and are filtered out by selection.
        let get = |i: Option<usize>| -> String {
            i.and_then(|i| cells.get(i))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        out.push(CdxRow {
            timestamp: get(i_ts),
            original: get(i_orig),
            statuscode: get(i_status),
            mimetype: get(i_mime),
            digest: get(i_digest),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ts: &str, orig: &str, status: &str, mime: &str, digest: &str) -> CdxRow {
        CdxRow {
            timestamp: ts.to_string(),
            original: orig.to_string(),
            statuscode: status.to_string(),
            mimetype: mime.to_string(),
            digest: digest.to_string(),
        }
    }

    #[test]
    fn parses_cdx_rows() {
        let body = br#"[["timestamp","original","statuscode","mimetype","digest"],["20240101120000","https://example.com/app.js","200","text/javascript","ABC123"],["20230101120000","https://example.com/old.js","200","application/javascript","DEF456"]]"#;
        let rows = parse_cdx(body);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].original, "https://example.com/app.js");
        assert_eq!(rows[1].digest, "DEF456");
    }

    #[test]
    fn parses_cdx_reordered_missing_and_short() {
        // Shuffled header order must still land in the right fields.
        let body = br#"[["original","timestamp","digest","mimetype","statuscode"],["https://example.com/a.js","20240101120000","D1","text/javascript","200"]]"#;
        let rows = parse_cdx(body);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].timestamp, "20240101120000");
        assert_eq!(rows[0].statuscode, "200");
        assert_eq!(rows[0].digest, "D1");

        // Missing digest column reads as empty.
        let body = br#"[["timestamp","original","statuscode","mimetype"],["20240101120000","https://example.com/a.js","200","text/javascript"]]"#;
        let rows = parse_cdx(body);
        assert_eq!(rows[0].digest, "");

        // Short data row: missing trailing cells read as empty.
        let body = br#"[["timestamp","original","statuscode","mimetype","digest"],["20240101120000","https://example.com/a.js"]]"#;
        let rows = parse_cdx(body);
        assert_eq!(rows[0].statuscode, "");
        assert_eq!(rows[0].mimetype, "");

        // Header-only and garbage bodies parse to no rows.
        assert!(parse_cdx(br#"[["timestamp","original"]]"#).is_empty());
        assert!(parse_cdx(b"not json").is_empty());
        assert!(parse_cdx(b"").is_empty());
        assert!(parse_cdx(br#"{"a":1}"#).is_empty());
    }

    #[test]
    fn parses_cdx_statuscode_must_be_string() {
        // CDX JSON emits strings; a numeric cell reads as "" and the row
        // is later dropped by is_status_200 rather than misparsed.
        let body = br#"[["timestamp","original","statuscode","mimetype","digest"],["20240101120000","https://example.com/a.js",200,"text/javascript","D1"]]"#;
        let rows = parse_cdx(body);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].statuscode, "");
        assert!(!is_status_200(&rows[0].statuscode));
        assert!(is_status_200("200"));
        assert!(is_status_200(" 200 "));
        assert!(!is_status_200("404"));
        assert!(!is_status_200("-"));
    }

    #[test]
    fn js_and_host_filters() {
        assert!(js_extension("https://x.com/a.js?v=2"));
        assert!(js_extension("https://x.com/a.MJS"));
        assert!(js_extension("https://x.com/a.jsx#frag"));
        assert!(!js_extension("https://x.com/style.css"));
        assert!(!js_extension("https://x.com/a.json?next=.js"));
        assert!(host_belongs("https://app.example.com/a.js", "example.com"));
        assert!(host_belongs("https://example.com/a.js", "example.com"));
        assert!(!host_belongs(
            "https://example.com.evil.com/a.js",
            "example.com"
        ));
        assert!(!host_belongs("https://notexample.com/a.js", "example.com"));
    }

    #[test]
    fn host_belongs_normalizes_case_port_dot_and_userinfo() {
        // Uppercase host, default port and trailing dot all normalize away.
        assert!(host_belongs("https://EXAMPLE.COM/a.js", "example.com"));
        assert!(host_belongs("https://example.com.:443/a.js", "example.com"));
        assert!(host_belongs(
            "http://user:pass@example.com:80/a.js",
            "example.com"
        ));
        assert!(host_belongs("https://example.com/a.js", "EXAMPLE.COM."));
        // Userinfo cannot smuggle a foreign host into the tree...
        assert!(!host_belongs(
            "https://example.com@evil.com/a.js",
            "example.com"
        ));
        // ...and the real host behind userinfo still matches.
        assert!(host_belongs(
            "https://evil.com@example.com/a.js",
            "example.com"
        ));
        // IP-literal targets match exactly (no suffix games).
        assert!(host_belongs("http://192.0.2.1/a.js", "192.0.2.1"));
        assert!(!host_belongs("http://192.0.2.1/a.js", "example.com"));
        assert!(!host_belongs("not a url", "example.com"));
        assert!(!host_belongs("/relative/a.js", "example.com"));
    }

    #[test]
    fn canonicalize_original_cases() {
        let canon = |s: &str| canonicalize_original(s).unwrap_or_default();
        // Fragment stripped (never sent to a server; in a replay URL it
        // would silently truncate the archived URL).
        assert_eq!(
            canon("https://example.com/a.js#frag"),
            "https://example.com/a.js"
        );
        // Scheme/host case normalized, path case preserved.
        assert_eq!(
            canon("HTTPS://EXAMPLE.COM/A.JS"),
            "https://example.com/A.JS"
        );
        // Spaces and unicode percent-encode; pre-encoded escapes survive
        // without double-encoding.
        assert_eq!(
            canon("https://example.com/a b.js"),
            "https://example.com/a%20b.js"
        );
        assert_eq!(
            canon("https://example.com/a%20b.js"),
            "https://example.com/a%20b.js"
        );
        assert_eq!(
            canon("https://example.com/\u{00fc}.js"),
            "https://example.com/%C3%BC.js"
        );
        // Userinfo stripped; default ports dropped, custom ports kept.
        assert_eq!(
            canon("https://user:pass@example.com/a.js"),
            "https://example.com/a.js"
        );
        assert_eq!(
            canon("https://example.com:443/a.js"),
            "https://example.com/a.js"
        );
        assert_eq!(
            canon("https://example.com:8443/a.js"),
            "https://example.com:8443/a.js"
        );
        // Trailing-dot host normalized.
        assert_eq!(
            canon("https://example.com./a.js"),
            "https://example.com/a.js"
        );
        // Non-http(s), hostless and relative inputs are refused.
        assert!(canonicalize_original("ftp://example.com/a.js").is_none());
        assert!(canonicalize_original("javascript:alert(1)").is_none());
        assert!(canonicalize_original("/a.js").is_none());
        assert!(canonicalize_original("").is_none());
    }

    #[test]
    fn replay_url_shape_and_encoding() {
        assert_eq!(
            replay_url("20240101120000", "https://example.com/app.js"),
            "https://web.archive.org/web/20240101120000if_/https://example.com/app.js"
        );
        // Spaces in the original are percent-encoded, so the replay URL
        // still parses and addresses the same capture.
        let replay = replay_url("20240101120000", "https://example.com/a b.js");
        assert!(replay.contains("/a%20b.js"), "{replay}");
        // Unicode originals percent-encode as UTF-8.
        let replay = replay_url("20240101120000", "https://example.com/\u{00fc}.js");
        assert!(replay.contains("/%C3%BC.js"), "{replay}");
        // A fragment in the original must not leak into the replay URL,
        // where it would silently truncate the archived address.
        let replay = replay_url("20240101120000", "https://example.com/a.js#section");
        assert!(!replay.contains('#'), "{replay}");
        assert!(replay.ends_with("/https://example.com/a.js"), "{replay}");
        // Pre-encoded escapes are preserved, not double-encoded.
        let replay = replay_url("20240101120000", "https://example.com/a%20b.js");
        assert!(replay.contains("/a%20b.js"), "{replay}");
        assert!(!replay.contains("%2520"), "{replay}");
    }

    /// Extract the archived original from a replay URL path
    /// (`/web/<ts>if_/https://…`). Test helper for the roundtrip test:
    /// production code builds replay URLs, it never needs to parse them back.
    fn extract_original(replay_path: &str) -> Option<String> {
        let rest = replay_path.strip_prefix("/web/")?;
        let slash = rest.find('/')?;
        let after = &rest[slash + 1..];
        (!after.is_empty()).then(|| after.to_string())
    }

    #[test]
    fn replay_url_roundtrips_through_parse() {
        for original in [
            "https://example.com/app.js",
            "https://example.com/a b.js",
            "https://example.com/\u{00fc}.js?v=1#frag",
            "https://EXAMPLE.com:443/a.js",
            "https://user:pass@app.example.com/lib.mjs?x=1&y=2",
        ] {
            let replay = replay_url("20240101120000", original);
            let parsed =
                Url::parse(&replay).unwrap_or_else(|e| panic!("replay must parse: {e}: {replay}"));
            assert!(is_archive_url(&parsed), "{replay}");
            // Rebuild the embedded original from path + query: Url::path()
            // excludes the query, which lives in parsed.query().
            let mut extracted = extract_original(parsed.path())
                .unwrap_or_else(|| panic!("replay path must carry original: {replay}"));
            if let Some(q) = parsed.query() {
                extracted.push('?');
                extracted.push_str(q);
            }
            assert_eq!(
                extracted,
                canonicalize_original(original).expect("test originals canonicalize"),
                "roundtrip for {original}"
            );
        }
        assert!(extract_original("/other/path").is_none());
        assert!(extract_original("/web/").is_none());
        assert_eq!(
            extract_original("/web/20240101120000if_/https://example.com/a.js"),
            Some("https://example.com/a.js".to_string())
        );
    }

    #[test]
    fn normalize_timestamp_cases() {
        assert_eq!(
            normalize_timestamp("20240101120000").as_deref(),
            Some("20240101120000")
        );
        // Surrounding whitespace trimmed.
        assert_eq!(
            normalize_timestamp(" 20240101120000 ").as_deref(),
            Some("20240101120000")
        );
        // Leap-second capture tolerated.
        assert!(normalize_timestamp("20240630235960").is_some());
        for bad in [
            "",
            "2024010112000",   // 13 digits
            "202401011200000", // 15 digits
            "20241301120000",  // month 13
            "20240001120000",  // month 00
            "20240100120000",  // day 00
            "20240132235959",  // day 32
            "20240101240000",  // hour 24
            "20240101126000",  // minute 60
            "20240101120061",  // second 61
            "19690101120000",  // before epoch floor
            "21010101120000",  // past ceiling
            "2024010112000a",  // non-digit
            "not-a-timestamp",
        ] {
            assert!(normalize_timestamp(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn year_windows_tile_the_range_newest_first() {
        assert_eq!(
            year_windows(2019, 2026),
            vec![
                (2026, 2026),
                (2024, 2025),
                (2022, 2023),
                (2020, 2021),
                (2019, 2019),
            ]
        );
        assert_eq!(year_windows(2026, 2026), vec![(2026, 2026)]);
        assert_eq!(year_windows(2024, 2026), vec![(2026, 2026), (2024, 2025)]);
        assert!(year_windows(2020, 2019).is_empty());

        let windows = year_windows(1996, 2026);
        assert_eq!(windows.first(), Some(&(2026, 2026)));
        assert_eq!(windows.last(), Some(&(1996, 1997)));
        // Windows chain exactly: each start is the previous end + 1.
        for pair in windows.windows(2) {
            assert_eq!(pair[0].0, pair[1].1 + 1, "{windows:?}");
        }
        assert!(current_year() >= 2020 && current_year() <= 2100);
    }

    #[test]
    fn cdx_base_host_strips_www() {
        assert_eq!(cdx_base_host("www.example.com"), "example.com");
        assert_eq!(cdx_base_host("example.com"), "example.com");
        assert_eq!(cdx_base_host("app.example.com"), "app.example.com");
        assert_eq!(cdx_base_host("wwwexample.com"), "wwwexample.com");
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

        let mime = build_cdx_url("example.com", CdxShape::Mime, 2024, 2025);
        let mime_pairs = pairs(&mime);
        assert_eq!(get(&mime_pairs, "url"), vec!["example.com/*"]);
        assert_eq!(get(&mime_pairs, "output"), vec!["json"]);
        assert_eq!(get(&mime_pairs, "limit"), vec![CDX_LIMIT.to_string()]);
        assert_eq!(get(&mime_pairs, "from"), vec!["2024"]);
        assert_eq!(get(&mime_pairs, "to"), vec!["2025"]);
        let filters = get(&mime_pairs, "filter");
        assert!(
            filters.contains(&"statuscode:200".to_string()),
            "{filters:?}"
        );
        assert!(
            filters.contains(&"mimetype:.*[Jj]avascript.*".to_string()),
            "{filters:?}"
        );
        // No collapse in either shape: collapse=urlkey keeps the OLDEST
        // capture per URL server-side, defeating newest selection.
        assert!(get(&mime_pairs, "collapse").is_empty());

        let ext = build_cdx_url("example.com", CdxShape::Extension, 2024, 2025);
        let ext_pairs = pairs(&ext);
        let filters = get(&ext_pairs, "filter");
        assert_eq!(filters, vec!["statuscode:200".to_string()]);
        assert!(get(&ext_pairs, "collapse").is_empty());
        assert!(is_archive_url(&ext));
    }

    #[test]
    fn select_newest_per_url_wins_over_oldest() {
        // Regression: with collapse=urlkey the server returned only the
        // oldest row per URL; client-side selection must pick the newest
        // capture actually present in the rows.
        let rows = vec![
            row(
                "20200101120000",
                "https://example.com/app.js",
                "200",
                "text/javascript",
                "D0",
            ),
            row(
                "20240101120000",
                "https://example.com/app.js",
                "200",
                "text/javascript",
                "D2",
            ),
            row(
                "20220101120000",
                "https://example.com/app.js",
                "200",
                "text/javascript",
                "D1",
            ),
        ];
        let snaps = select_snapshots(&rows, "example.com", 25);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].timestamp, "20240101120000");
        assert_eq!(snaps[0].digest.as_deref(), Some("D2"));
        assert_eq!(
            snaps[0].replay_url,
            "https://web.archive.org/web/20240101120000if_/https://example.com/app.js"
        );

        // Identical rows arriving from both query shapes collapse to one.
        let rows = vec![
            row(
                "20240101120000",
                "https://example.com/app.js",
                "200",
                "text/javascript",
                "D1",
            ),
            row(
                "20240101120000",
                "https://example.com/app.js",
                "200",
                "text/plain",
                "D1",
            ),
        ];
        assert_eq!(select_snapshots(&rows, "example.com", 25).len(), 1);
    }

    #[test]
    fn select_dedupes_by_content_keeping_newest() {
        // Same content digest under two URLs: hunt the newer capture once.
        let rows = vec![
            row(
                "20220101120000",
                "https://example.com/old-name.js",
                "200",
                "text/javascript",
                "SAME",
            ),
            row(
                "20240101120000",
                "https://example.com/new-name.js",
                "200",
                "text/javascript",
                "SAME",
            ),
        ];
        let snaps = select_snapshots(&rows, "example.com", 25);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].original_url, "https://example.com/new-name.js");

        // Reversed ages: the other URL is the newer occurrence.
        let rows = vec![
            row(
                "20240101120000",
                "https://example.com/old-name.js",
                "200",
                "text/javascript",
                "SAME",
            ),
            row(
                "20220101120000",
                "https://example.com/new-name.js",
                "200",
                "text/javascript",
                "SAME",
            ),
        ];
        let snaps = select_snapshots(&rows, "example.com", 25);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].original_url, "https://example.com/old-name.js");

        // Missing digests never dedupe against each other.
        let rows = vec![
            row(
                "20220101120000",
                "https://example.com/a.js",
                "200",
                "text/javascript",
                "",
            ),
            row(
                "20240101120000",
                "https://example.com/b.js",
                "200",
                "text/javascript",
                "",
            ),
        ];
        assert_eq!(select_snapshots(&rows, "example.com", 25).len(), 2);
    }

    #[test]
    fn select_filters_status_mime_timestamp_and_tree() {
        let rows = vec![
            // Non-200 capture dropped even with a JS mimetype.
            row(
                "20240101120000",
                "https://example.com/dead.js",
                "404",
                "text/javascript",
                "D1",
            ),
            // JS served as text/plain kept via .js extension (the reason
            // the Extension shape/unfiltered rows exist).
            row(
                "20240101120000",
                "https://example.com/plain.js",
                "200",
                "text/plain",
                "D2",
            ),
            // JS mimetype on a non-.js path kept via the Mime shape.
            row(
                "20240101120000",
                "https://example.com/bundle",
                "200",
                "application/javascript",
                "D3",
            ),
            // Neither JS mime nor extension: dropped (would be shape noise).
            row(
                "20240101120000",
                "https://example.com/style.css",
                "200",
                "text/css",
                "D4",
            ),
            // Malformed timestamps dropped.
            row(
                "2024010112000",
                "https://example.com/short.js",
                "200",
                "text/javascript",
                "D5",
            ),
            row(
                "garbage",
                "https://example.com/bad.js",
                "200",
                "text/javascript",
                "D6",
            ),
            // Off-tree hosts dropped, including suffix lookalikes.
            row(
                "20240101120000",
                "https://example.com.evil.com/a.js",
                "200",
                "text/javascript",
                "D7",
            ),
            row(
                "20240101120000",
                "https://evil.com/a.js",
                "200",
                "text/javascript",
                "D8",
            ),
            row(
                "20240101120000",
                "https://notexample.com/a.js",
                "200",
                "text/javascript",
                "D9",
            ),
            // Subdomains are in the tree.
            row(
                "20240101120000",
                "https://cdn.example.com/lib.js",
                "200",
                "text/javascript",
                "DA",
            ),
            // Whitespace-padded statuscode accepted after trim.
            row(
                "20240101120000",
                "https://example.com/spaced.js",
                " 200 ",
                "text/javascript",
                "DB",
            ),
        ];
        let snaps = select_snapshots(&rows, "example.com", 25);
        let urls: Vec<&str> = snaps.iter().map(|s| s.original_url.as_str()).collect();
        assert!(urls.contains(&"https://example.com/plain.js"), "{urls:?}");
        assert!(urls.contains(&"https://example.com/bundle"), "{urls:?}");
        assert!(urls.contains(&"https://cdn.example.com/lib.js"), "{urls:?}");
        assert!(urls.contains(&"https://example.com/spaced.js"), "{urls:?}");
        assert_eq!(snaps.len(), 4, "{urls:?}");
    }

    #[test]
    fn select_uses_target_host_tree_not_cdx_base() {
        // Target www.example.com: the CDX base is the apex (queries return
        // apex rows too), but tree matching follows target-host semantics,
        // matching how scope treats the apex for a www target.
        let rows = vec![
            row(
                "20240101120000",
                "https://example.com/apex.js",
                "200",
                "text/javascript",
                "D1",
            ),
            row(
                "20240101120000",
                "https://www.example.com/www.js",
                "200",
                "text/javascript",
                "D2",
            ),
            row(
                "20240101120000",
                "https://deep.www.example.com/d.js",
                "200",
                "text/javascript",
                "D3",
            ),
            row(
                "20240101120000",
                "https://other.example.com/o.js",
                "200",
                "text/javascript",
                "D4",
            ),
        ];
        let snaps = select_snapshots(&rows, "www.example.com", 25);
        let urls: Vec<&str> = snaps.iter().map(|s| s.original_url.as_str()).collect();
        assert!(urls.contains(&"https://www.example.com/www.js"), "{urls:?}");
        assert!(
            urls.contains(&"https://deep.www.example.com/d.js"),
            "{urls:?}"
        );
        assert!(!urls.contains(&"https://example.com/apex.js"), "{urls:?}");
        assert!(
            !urls.contains(&"https://other.example.com/o.js"),
            "{urls:?}"
        );
    }

    #[test]
    fn select_canonicalizes_variants_to_one_url() {
        // Same file under case/port/fragment/userinfo variants: one
        // snapshot, canonical URL, newest capture.
        let rows = vec![
            row(
                "20200101120000",
                "HTTPS://EXAMPLE.COM/app.js",
                "200",
                "text/javascript",
                "D0",
            ),
            row(
                "20240101120000",
                "https://example.com/app.js#v2",
                "200",
                "text/javascript",
                "D2",
            ),
            row(
                "20220101120000",
                "https://user@example.com:443/app.js",
                "200",
                "text/javascript",
                "D1",
            ),
        ];
        let snaps = select_snapshots(&rows, "example.com", 25);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].original_url, "https://example.com/app.js");
        assert_eq!(snaps[0].timestamp, "20240101120000");
        assert_eq!(snaps[0].status, 200);
    }

    #[test]
    fn select_sorts_newest_first_caps_and_tiebreaks() {
        let rows = vec![
            row(
                "20200101120000",
                "https://example.com/old.js",
                "200",
                "text/javascript",
                "D1",
            ),
            row(
                "20240101120000",
                "https://example.com/z-new.js",
                "200",
                "text/javascript",
                "D2",
            ),
            row(
                "20240101120000",
                "https://example.com/a-new.js",
                "200",
                "text/javascript",
                "D3",
            ),
            row(
                "20220101120000",
                "https://example.com/mid.js",
                "200",
                "text/javascript",
                "D4",
            ),
        ];
        let snaps = select_snapshots(&rows, "example.com", 25);
        let urls: Vec<&str> = snaps.iter().map(|s| s.original_url.as_str()).collect();
        // Newest first; equal timestamps break ties by URL ascending.
        assert_eq!(
            urls,
            vec![
                "https://example.com/a-new.js",
                "https://example.com/z-new.js",
                "https://example.com/mid.js",
                "https://example.com/old.js",
            ]
        );
        // Cap keeps the newest entries.
        let snaps = select_snapshots(&rows, "example.com", 2);
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].original_url, "https://example.com/a-new.js");
        // Cap of 0 still yields one (max(1) guard, as before).
        assert_eq!(select_snapshots(&rows, "example.com", 0).len(), 1);
        // No rows, no snapshots.
        assert!(select_snapshots(&[], "example.com", 25).is_empty());
    }

    #[test]
    fn interstitial_detection_prefix_based() {
        // Genuine Wayback interstitial shapes.
        assert!(looks_like_interstitial(
            "<!DOCTYPE html><html><head><title>Wayback Machine</title>"
        ));
        assert!(looks_like_interstitial(
            "  \n\t<HTML lang=\"en\"><body>temporarily offline"
        ));
        assert!(looks_like_interstitial(
            "<?xml version=\"1.0\"?><html><body>offline</body></html>"
        ));
        assert!(looks_like_interstitial(
            "<html><body>Wayback is temporarily offline, retrying..."
        ));
        assert!(is_wayback_interstitial(
            b"<html><head><title>Wayback Machine</title></head>"
        ));

        // Ordinary JS that merely mentions markup later is not flagged.
        assert!(!looks_like_interstitial(
            "const tpl = \"<html><body>hi</body></html>\"; export default tpl;"
        ));
        assert!(!looks_like_interstitial(
            "(()=>{const s=\"<!doctype deadbeef>\";})();"
        ));
        // The outage phrase inside a JS error string, without HTML
        // context, is not enough (documented trade-off).
        assert!(!looks_like_interstitial(
            "const msg = \"service temporarily offline, please retry\";"
        ));
        assert!(!looks_like_interstitial("(()=>{\"use strict\";})();"));
        assert!(!looks_like_interstitial(""));
        assert!(!is_wayback_interstitial(b"[[\"2024\"]]"));
    }

    #[test]
    fn interstitial_detection_survives_multibyte_boundary() {
        // Regression: the old check sliced text[..512] by bytes and could
        // panic when a multi-byte char straddled byte 512. U+00FC (2 bytes)
        // placed so byte 512 splits it must not panic and must not flag.
        let text = format!("{}ü{}", "a".repeat(511), "b".repeat(600));
        assert!(!looks_like_interstitial(&text));
        let bytes = text.as_bytes();
        assert!(!is_wayback_interstitial(bytes));
    }

    #[test]
    fn classify_cdx_statuses() {
        let json = br#"[["timestamp"],["20240101120000"]]"#;
        assert_eq!(classify_cdx(200, json), CdxOutcome::Ok);
        assert_eq!(classify_cdx(200, b"  [[\"timestamp\"]]"), CdxOutcome::Ok);
        // HTTP 200 interstitials are transient overload, worth retrying.
        assert_eq!(
            classify_cdx(200, b"<html><body>temporarily offline</body></html>"),
            CdxOutcome::Retryable
        );
        // 200 with neither JSON nor interstitial shape: permanent.
        assert_eq!(classify_cdx(200, b"garbage"), CdxOutcome::Permanent);
        assert_eq!(classify_cdx(200, b""), CdxOutcome::Permanent);
        // Transient statuses.
        for status in [408u16, 425, 429, 500, 502, 503, 504] {
            assert_eq!(classify_cdx(status, b""), CdxOutcome::Retryable, "{status}");
        }
        // Permanent statuses (incl. a bare 3xx with no Location to follow).
        for status in [301u16, 400, 401, 403, 404, 410, 418] {
            assert_eq!(classify_cdx(status, b""), CdxOutcome::Permanent, "{status}");
        }
    }

    #[test]
    fn backoff_and_retryable_units() {
        assert_eq!(cdx_backoff(1), Duration::from_secs(3));
        assert_eq!(cdx_backoff(2), Duration::from_secs(6));
        assert_eq!(cdx_backoff(3), Duration::from_secs(12));
        assert_eq!(cdx_backoff(99), Duration::from_secs(24));
        for status in [408u16, 425, 429, 500, 502, 503, 504, 599] {
            assert!(is_retryable_status(status), "{status}");
        }
        for status in [200u16, 204, 301, 302, 400, 401, 403, 404, 418, 499] {
            assert!(!is_retryable_status(status), "{status}");
        }
    }

    #[test]
    fn cdx_body_complete_cases() {
        assert!(cdx_body_complete(br#"[["timestamp"]]"#));
        assert!(cdx_body_complete(b"  [[\"timestamp\"]]\n"));
        assert!(!cdx_body_complete(br#"[["20240101"#));
        assert!(!cdx_body_complete(b""));
        assert!(!cdx_body_complete(b"   "));
    }

    #[test]
    fn archive_url_host_pinning() {
        let check = |s: &str| Url::parse(s).ok().is_some_and(|u| is_archive_url(&u));
        assert!(check(
            "https://web.archive.org/web/2024if_/https://x.com/a.js"
        ));
        assert!(check("https://WEB.ARCHIVE.ORG/web/x"));
        assert!(check("https://web.archive.org./web/x"));
        assert!(!check("http://web.archive.org/web/x"));
        assert!(!check("https://web.archive.org.evil.com/web/x"));
        assert!(!check("https://evilweb.archive.org/web/x"));
        assert!(!check("https://example.com/web/x"));
        // Userinfo does not change the host the request goes to.
        assert!(check("https://user@web.archive.org/web/x"));
    }
}

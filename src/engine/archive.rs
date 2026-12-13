//! Wayback Machine (web.archive.org) hunting for historical JavaScript.
//!
//! Opt-in (`--archive` / `recon.archive_enabled`). For the scan target's
//! host (and subdomains) we query the CDX API for captures of `.js` URLs,
//! dedupe by content digest, then fetch the newest snapshot per unique
//! file through the `id_` replay modifier (original bytes, no Wayback
//! rewrite banner) and run the same secret+PII hunters over it.
//!
//! Archive.org is contacted with a *dedicated* client that does not apply
//! the target scope: the host being fetched is `web.archive.org`, while the
//! *original* URL is what gets scope-checked (it must match the target host
//! or its subdomains). This keeps `scope.txt` authoritative for what is
//! hunted while still allowing the archive host itself.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::StreamExt;
use reqwest::header::{HeaderValue, USER_AGENT};
use serde::Deserialize;
use tracing::{debug, warn};
use url::Url;

pub const ARCHIVE_HOST: &str = "web.archive.org";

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

#[derive(Debug, Deserialize)]
struct CdxRow {
    #[serde(default)]
    timestamp: String,
    #[serde(default)]
    original: String,
    #[serde(default)]
    statuscode: String,
    #[serde(default)]
    mimetype: String,
    #[serde(default)]
    digest: String,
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
            .redirect(reqwest::redirect::Policy::limited(5))
            .timeout(Duration::from_secs(timeout_secs.max(5)))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .context("building archive.org client")?;
        Ok(Self {
            client,
            max_body_bytes,
        })
    }

    async fn get_capped(&self, url: &Url) -> Result<(u16, Vec<u8>)> {
        self.get_capped_timeout(url, None).await
    }

    async fn get_capped_timeout(
        &self,
        url: &Url,
        timeout: Option<Duration>,
    ) -> Result<(u16, Vec<u8>)> {
        if url.host_str() != Some(ARCHIVE_HOST) {
            bail!("refusing non-archive host: {url}");
        }
        let mut builder = self.client.get(url.clone());
        if let Some(t) = timeout {
            builder = builder.timeout(t);
        }
        let resp = builder
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        let status = resp.status().as_u16();
        let mut stream = resp.bytes_stream();
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk: Bytes = chunk?;
            if out.len() + chunk.len() > self.max_body_bytes {
                let remaining = self.max_body_bytes.saturating_sub(out.len());
                out.extend_from_slice(&chunk[..remaining]);
                warn!(%url, "archive response truncated");
                break;
            }
            out.extend_from_slice(&chunk);
        }
        Ok((status, out))
    }

    /// Query CDX for JS captures under `host` (exact host + subdomains).
    pub async fn discover_js(
        &self,
        target: &Url,
        max_snapshots: usize,
        from_year: u32,
        to_year: u32,
    ) -> Result<Vec<ArchivedSnapshot>> {
        let host = target
            .host_str()
            .context("target has no host for archive lookup")?
            .to_ascii_lowercase();

        // Prefix query on the base domain (`www.` stripped): CDX prefix
        // matching canonicalizes the host, so `mozilla.org/*` also returns
        // `www.mozilla.org` rows — and, unlike `matchType=domain`, it
        // completes in seconds instead of timing out at their gateway.
        // The mimetype filter prunes server-side; client-side we again
        // keep .js/.mjs URLs + HTTP 200 captures in the target host tree.
        // (Scope is re-checked per original URL before any fetch.)
        let base = host.strip_prefix("www.").unwrap_or(&host).to_string();
        let prefix = format!("{base}/*");
        let mut cdx = Url::parse("https://web.archive.org/cdx/search/cdx")?;
        {
            let mut q = cdx.query_pairs_mut();
            q.append_pair("url", &prefix);
            q.append_pair("output", "json");
            q.append_pair("fl", "timestamp,original,statuscode,mimetype,digest");
            q.append_pair("filter", "statuscode:200");
            q.append_pair("filter", "mimetype:.*[Jj]avascript.*");
            q.append_pair("collapse", "urlkey");
            // Generous page; client-side caps still apply.
            q.append_pair("limit", "2000");
            if from_year > 0 {
                q.append_pair("from", &from_year.to_string());
            }
            if to_year > 0 {
                q.append_pair("to", &to_year.to_string());
            }
        }

        // CDX under load returns 429/503 or an HTML interstitial; one
        // retry after a short pause covers most transient failures.
        // CDX itself is slow even when healthy, hence the longer timeout.
        let mut attempt = 0u32;
        let (_status, body) = loop {
            attempt += 1;
            match self
                .get_capped_timeout(&cdx, Some(Duration::from_secs(120)))
                .await
            {
                Ok((status, body)) if status == 200 && body.first() == Some(&b'[') => {
                    break (status, body);
                }
                Ok((status, _)) => {
                    if attempt >= 2 {
                        bail!("CDX query failed with HTTP {status} for {host}");
                    }
                    warn!(host, status, attempt, "archive CDX retrying");
                }
                Err(err) => {
                    if attempt >= 2 {
                        return Err(err);
                    }
                    warn!(host, %err, attempt, "archive CDX retrying");
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        };
        let rows = parse_cdx(&body);
        debug!(host, rows = rows.len(), "archive CDX rows");

        // Keep only JS-ish originals that belong to this host tree.
        let mut snaps: Vec<ArchivedSnapshot> = Vec::new();
        let mut seen_digest: HashSet<String> = HashSet::new();
        // CDX returns oldest-first; prefer newest per unique URL by
        // collecting then deduping on (original, digest).
        rows.into_iter()
            .filter(|r| {
                r.statuscode == "200"
                    && (r.mimetype.contains("javascript")
                        || r.mimetype.contains("ecmascript")
                        || js_extension(&r.original))
                    && !r.timestamp.is_empty()
                    && !r.original.is_empty()
            })
            .filter(|r| host_belongs(&r.original, &host))
            .for_each(|r| {
                if !r.digest.is_empty() && !seen_digest.insert(r.digest.clone()) {
                    return;
                }
                let replay = replay_url(&r.timestamp, &r.original);
                snaps.push(ArchivedSnapshot {
                    timestamp: r.timestamp.clone(),
                    original_url: r.original.clone(),
                    replay_url: replay,
                    status: 200,
                    digest: if r.digest.is_empty() {
                        None
                    } else {
                        Some(r.digest)
                    },
                });
            });

        // Newest first, then cap. Prefer one snapshot per original URL.
        snaps.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        let mut seen_urls: HashSet<String> = HashSet::new();
        snaps.retain(|s| seen_urls.insert(s.original_url.clone()));
        snaps.truncate(max_snapshots.max(1));
        Ok(snaps)
    }

    /// Fetch replay bytes for a snapshot. Returns (status, text).
    pub async fn fetch_snapshot(&self, snap: &ArchivedSnapshot) -> Result<String> {
        let url = Url::parse(&snap.replay_url).context("invalid replay url")?;
        let (status, body) = self.get_capped(&url).await?;
        if status != 200 {
            bail!(
                "replay fetch failed HTTP {status} for {}",
                snap.original_url
            );
        }
        if body.is_empty() {
            bail!("empty replay body for {}", snap.original_url);
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        // Wayback serves an HTML "temporarily offline" interstitial with
        // HTTP 200 under load; never hunt that as JavaScript.
        let head = text[..text.len().min(512)].to_ascii_lowercase();
        if head.contains("<html")
            || head.contains("<!doctype")
            || head.contains("temporarily offline")
        {
            bail!(
                "wayback returned an HTML interstitial for {}",
                snap.original_url
            );
        }
        Ok(text)
    }
}

fn js_extension(original: &str) -> bool {
    let lower = original.to_ascii_lowercase();
    let path = lower.split(['?', '#']).next().unwrap_or(&lower);
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".jsx")
}

fn host_belongs(original: &str, host: &str) -> bool {
    match Url::parse(original) {
        Ok(u) => match u.host_str() {
            Some(h) => {
                let h = h.to_ascii_lowercase();
                h == host || h.ends_with(&format!(".{host}"))
            }
            None => false,
        },
        Err(_) => false,
    }
}

pub fn replay_url(timestamp: &str, original: &str) -> String {
    // `if_` = original bytes without Wayback's injected toolbar/banner.
    format!("https://web.archive.org/web/{timestamp}if_/{original}")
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
                .filter_map(|v| v.as_str().map(str::to_string))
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

    #[test]
    fn parses_cdx_rows() {
        let body = br#"[["timestamp","original","statuscode","mimetype","digest"],["20240101120000","https://example.com/app.js","200","text/javascript","ABC123"],["20230101120000","https://example.com/old.js","200","application/javascript","DEF456"]]"#;
        let rows = parse_cdx(body);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].original, "https://example.com/app.js");
        assert_eq!(rows[1].digest, "DEF456");
    }

    #[test]
    fn js_and_host_filters() {
        assert!(js_extension("https://x.com/a.js?v=2"));
        assert!(js_extension("https://x.com/a.MJS"));
        assert!(!js_extension("https://x.com/style.css"));
        assert!(host_belongs("https://app.example.com/a.js", "example.com"));
        assert!(host_belongs("https://example.com/a.js", "example.com"));
        assert!(!host_belongs(
            "https://example.com.evil.com/a.js",
            "example.com"
        ));
        assert!(!host_belongs("https://notexample.com/a.js", "example.com"));
    }

    #[test]
    fn replay_url_shape() {
        assert_eq!(
            replay_url("20240101120000", "https://example.com/app.js"),
            "https://web.archive.org/web/20240101120000if_/https://example.com/app.js"
        );
    }
}

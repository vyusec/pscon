//! Historical JS sources (Wayback, Arquivo.pt, Common Crawl).
//!
//! Each provider discovers captured `.js` URLs for a target host and
//! fetches raw replay bytes. `scan.rs` drives providers through
//! [`HistoricalSource`]: discovery is scoped to the target host tree,
//! fetches are scope-checked on the *original* URL before any request,
//! and a single success cap is shared across every enabled source.
//!
//! Origin strings are the model constants (`ORIGIN_ARCHIVE`,
//! `ORIGIN_ARQUIVO`, `ORIGIN_COMMONCRAWL`); provider [`HistoricalSource::name`]
//! values must match them exactly.

pub mod arquivo;

use std::sync::Arc;

use anyhow::Result;
use url::Url;

use crate::core::Config;
use crate::engine::archive::ArchiveClient;

/// One captured file in a historical source, ready to fetch and hunt.
/// `source` is the origin string (`archive` / `arquivo` / `commoncrawl`);
/// `timestamp` is the source's capture timestamp (`YYYYMMDDHHMMSS` for
/// archive/arquivo; Common Crawl uses its crawl `YYYYMMDDHHMMSS` id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSnapshot {
    pub source: &'static str,
    pub timestamp: String,
    pub original_url: String,
    pub digest: Option<String>,
    pub status: u16,
}

/// A historical JS provider. Implementations must:
/// - discover only captures in the target host tree, newest-per-URL
///   selection and digest dedupe performed client-side;
/// - strip any userinfo from discovered original URLs;
/// - fetch replay bytes only from the provider's own HTTPS host
///   (manual, host-pinned redirects) and refuse size-capped bodies;
/// - treat transient failures (429/5xx/timeouts) with bounded retries
///   and hard failures (e.g. replay 404) as errors for that snapshot.
#[async_trait::async_trait]
pub trait HistoricalSource: Send + Sync {
    fn name(&self) -> &'static str;
    async fn discover_js(
        &self,
        target: &Url,
        max_snapshots: usize,
        from_year: u32,
        to_year: u32,
    ) -> Result<Vec<SourceSnapshot>>;
    async fn fetch_text(&self, snap: &SourceSnapshot) -> Result<String>;
}

/// Build the enabled historical sources for a scan, in dispatch order:
/// archive (Wayback), arquivo, commoncrawl. A source whose client fails
/// to build is skipped (warn-logged) rather than failing the scan.
/// Common Crawl is wired through a stub (`UnavailableCommonCrawl`)
/// until its provider module lands; swapping in the real client is a
/// one-line change at the marked site.
pub fn enabled_sources(
    options: &crate::engine::scan::ScanOptions,
    user_agent: &str,
    timeout_secs: u64,
    max_body_bytes: usize,
) -> Vec<Arc<dyn HistoricalSource>> {
    let mut sources: Vec<Arc<dyn HistoricalSource>> = Vec::new();
    if options.archive_enabled {
        match ArchiveClient::new(user_agent, timeout_secs, max_body_bytes) {
            Ok(client) => sources.push(Arc::new(client)),
            Err(err) => {
                tracing::warn!(%err, "archive source unavailable; skipping");
            }
        }
    }
    if options.arquivo_enabled {
        match arquivo::ArquivoClient::new(user_agent, timeout_secs, max_body_bytes) {
            Ok(client) => sources.push(Arc::new(client)),
            Err(err) => {
                tracing::warn!(%err, "arquivo source unavailable; skipping");
            }
        }
    }
    if options.commoncrawl_enabled {
        // INTEGRATION POINT (Senior B): replace `UnavailableCommonCrawl`
        // with `commoncrawl::CommonCrawlClient` (and add
        // `pub mod commoncrawl;` above) once that provider lands. The
        // constructor is expected to mirror ArquivoClient::new:
        // (user_agent, timeout_secs, max_body_bytes). The stub fails
        // discovery explicitly so the scan logs per-source and continues.
        sources.push(Arc::new(UnavailableCommonCrawl));
    }
    sources
}

/// Convenience wrapper reading transport settings from `Config`.
pub fn enabled_sources_from_config(
    options: &crate::engine::scan::ScanOptions,
    config: &Config,
) -> Vec<Arc<dyn HistoricalSource>> {
    enabled_sources(
        options,
        &config.general.user_agent,
        config.general.timeout_secs,
        config.general.max_body_bytes,
    )
}

/// Placeholder for the Common Crawl provider until its module lands
/// (see `enabled_sources`). Fails discovery explicitly so the scan
/// logs per-source and continues instead of silently skipping.
struct UnavailableCommonCrawl;

#[async_trait::async_trait]
impl HistoricalSource for UnavailableCommonCrawl {
    fn name(&self) -> &'static str {
        crate::core::model::ORIGIN_COMMONCRAWL
    }

    async fn discover_js(
        &self,
        _target: &Url,
        _max_snapshots: usize,
        _from_year: u32,
        _to_year: u32,
    ) -> Result<Vec<SourceSnapshot>> {
        anyhow::bail!("commoncrawl source is not available in this build")
    }

    async fn fetch_text(&self, _snap: &SourceSnapshot) -> Result<String> {
        anyhow::bail!("commoncrawl source is not available in this build")
    }
}

#[async_trait::async_trait]
impl HistoricalSource for ArchiveClient {
    fn name(&self) -> &'static str {
        "archive"
    }

    async fn discover_js(
        &self,
        target: &Url,
        max_snapshots: usize,
        from_year: u32,
        to_year: u32,
    ) -> Result<Vec<SourceSnapshot>> {
        let snaps =
            ArchiveClient::discover_js(self, target, max_snapshots, from_year, to_year).await?;
        Ok(snaps
            .into_iter()
            .map(|s| SourceSnapshot {
                source: "archive",
                timestamp: s.timestamp,
                original_url: s.original_url,
                digest: s.digest,
                status: s.status,
            })
            .collect())
    }

    async fn fetch_text(&self, snap: &SourceSnapshot) -> Result<String> {
        let archived = crate::engine::archive::ArchivedSnapshot {
            timestamp: snap.timestamp.clone(),
            original_url: snap.original_url.clone(),
            replay_url: crate::engine::archive::replay_url(&snap.timestamp, &snap.original_url),
            status: snap.status,
            digest: snap.digest.clone(),
        };
        ArchiveClient::fetch_snapshot(self, &archived).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_snapshot_carries_origin_fields() {
        let snap = SourceSnapshot {
            source: "arquivo",
            timestamp: "20240101120000".into(),
            original_url: "https://example.test/app.js".into(),
            digest: Some("D1".into()),
            status: 200,
        };
        assert_eq!(snap.source, "arquivo");
        assert_eq!(snap.status, 200);
    }

    #[test]
    fn enabled_sources_empty_when_all_disabled() {
        let mut config = Config::default();
        config.recon.archive_enabled = false;
        config.recon.arquivo_enabled = false;
        config.recon.commoncrawl_enabled = false;
        let options = crate::engine::scan::ScanOptions::from_config(&config);
        let sources = enabled_sources_from_config(&options, &config);
        assert!(sources.is_empty());
    }

    #[test]
    fn enabled_sources_order_archive_arquivo_commoncrawl() {
        let mut config = Config::default();
        config.recon.archive_enabled = true;
        config.recon.arquivo_enabled = true;
        config.recon.commoncrawl_enabled = true;
        let options = crate::engine::scan::ScanOptions::from_config(&config);
        let sources = enabled_sources_from_config(&options, &config);
        let names: Vec<&str> = sources.iter().map(|s| s.name()).collect();
        assert_eq!(names, vec!["archive", "arquivo", "commoncrawl"]);
        // Names must be the model origin constants (schema-pinned).
        assert_eq!(names[0], crate::core::model::ORIGIN_ARCHIVE);
        assert_eq!(names[1], crate::core::model::ORIGIN_ARQUIVO);
        assert_eq!(names[2], crate::core::model::ORIGIN_COMMONCRAWL);
    }

    #[test]
    fn enabled_sources_respects_individual_flags() {
        let mut config = Config::default();
        config.recon.archive_enabled = false;
        config.recon.arquivo_enabled = true;
        config.recon.commoncrawl_enabled = false;
        let options = crate::engine::scan::ScanOptions::from_config(&config);
        let sources = enabled_sources_from_config(&options, &config);
        let names: Vec<&str> = sources.iter().map(|s| s.name()).collect();
        assert_eq!(names, vec!["arquivo"]);
    }
}

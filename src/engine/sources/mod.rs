//! Historical JS sources (Wayback, Common Crawl, …) behind one trait.

pub mod commoncrawl;

use async_trait::async_trait;
use url::Url;

/// One historical capture of a JS file, as returned by a
/// [`HistoricalSource`]'s discovery.
#[derive(Debug, Clone)]
pub struct SourceSnapshot {
    /// Provider name, e.g. `"commoncrawl"`.
    pub source: &'static str,
    /// Capture timestamp (`YYYYMMDDHHMMSS`).
    pub timestamp: String,
    /// Original (live) URL that was archived.
    pub original_url: String,
    /// Content digest, when the index reports one.
    pub digest: Option<String>,
    /// HTTP status of the original capture (normally 200).
    pub status: u16,
}

/// A historical-JS provider: discover captures of JS URLs under a
/// target host, then fetch one capture's body as text.
#[async_trait]
pub trait HistoricalSource: Send + Sync {
    /// Short provider name (also stamped on every snapshot).
    fn name(&self) -> &'static str;
    /// Discover JS captures under `target`'s host (exact host +
    /// subdomains), newest first, capped at `max_snapshots`.
    /// `from_year`/`to_year` of 0 mean "default" / "now".
    async fn discover_js(
        &self,
        target: &Url,
        max_snapshots: usize,
        from_year: u32,
        to_year: u32,
    ) -> anyhow::Result<Vec<SourceSnapshot>>;
    /// Fetch one discovered capture's payload as text.
    async fn fetch_text(&self, snap: &SourceSnapshot) -> anyhow::Result<String>;
}

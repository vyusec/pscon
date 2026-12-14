use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::paths::{config_path, data_dir, ensure_dirs};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub general: GeneralConfig,
    pub scope: ScopeConfig,
    pub recon: ReconConfig,
    pub bridge: BridgeConfig,
    pub decisions: DecisionsConfig,
    pub notify: NotifyConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub data_dir: Option<PathBuf>,
    pub concurrency: usize,
    pub timeout_secs: u64,
    pub max_body_bytes: usize,
    pub user_agent: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            concurrency: 16,
            timeout_secs: 20,
            max_body_bytes: 5_000_000,
            user_agent: format!(
                "pscon/{} (+https://github.com/vyusec/pscon)",
                env!("CARGO_PKG_VERSION")
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScopeConfig {
    pub file: Option<PathBuf>,
    pub allow_private_ips: bool,
    pub respect_robots: bool,
}

impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            file: None,
            allow_private_ips: true,
            respect_robots: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReconConfig {
    pub crawl_depth: usize,
    pub max_pages: usize,
    pub max_assets: usize,
    pub fetch_source_maps: bool,
    pub scan_secrets: bool,
    /// Also hunt PII (email/phone/card/SSN/IBAN/private IP) in JS/text.
    pub scan_pii: bool,
    /// Opt-in live verification of credential-shaped findings against
    /// read-only provider identity endpoints. Off by default: found keys
    /// are classified offline by default and never sent anywhere unless
    /// the user explicitly enables this for their authorized assessment.
    pub verify_secrets: bool,
    /// Cap on live secret verifications per scan (checkable candidates
    /// only; see `ScanOptions::max_secret_verifications`).
    pub max_secret_verifications: usize,
    pub verify: bool,
    pub safe_methods: Vec<String>,
    pub rate_limit_per_host_ms: u64,
    pub max_redirects: usize,
    pub include_third_party: bool,
    /// Opt-in: also hunt historical JS served for this target on arquivo.pt.
    /// Off by default because it costs extra requests and third-party bandwidth.
    pub arquivo_enabled: bool,
    /// Opt-in: also hunt historical JS served for this target on Common Crawl.
    /// Off by default because it costs extra requests and third-party bandwidth.
    pub commoncrawl_enabled: bool,
    /// Opt-in: also hunt historical JS served for this target on web.archive.org.
    /// Off by default because it costs extra requests and third-party bandwidth.
    pub archive_enabled: bool,
    /// Max archived JS snapshots fetched per scan.
    pub archive_max_snapshots: usize,
    /// Only use Wayback snapshots from this year onward (0 = all years).
    pub archive_from_year: u32,
    /// Only use Wayback snapshots up to this year (0 = all years).
    pub archive_to_year: u32,
    /// Historical-JS selection strategy: "scored" (cross-source
    /// ranking, default) or "newest" (legacy per-source newest-first).
    #[serde(default = "default_historical_ranking")]
    pub historical_ranking: String,
    /// Max distinct digests retained per URL group during historical
    /// selection (1 = newest-only; default 2).
    #[serde(default = "default_historical_versions_per_url")]
    pub historical_versions_per_url: usize,
    /// Opt-in related-endpoint inference (Task 20): generate candidate
    /// endpoints absent from every bundle (sibling verbs, twin
    /// methods, version twins) and store them as `inferred:*` rows.
    /// Off by default; `max_inferred_endpoints` also gates generation.
    #[serde(default)]
    pub infer_related_endpoints: bool,
    /// Cap on inferred endpoints stored per scan (0 = off regardless
    /// of `infer_related_endpoints`).
    #[serde(default)]
    pub max_inferred_endpoints: usize,
    /// Emit the cross-version history artifact (`versions.json` /
    /// `versions.md`) beside `report.json` on every report write.
    /// Masked secret values only; safe to share with AI providers.
    /// On by default; `--no-version-history` opts out per scan.
    #[serde(default = "default_true")]
    pub emit_version_history: bool,
}

fn default_true() -> bool {
    true
}

fn default_historical_ranking() -> String {
    "scored".into()
}

fn default_historical_versions_per_url() -> usize {
    2
}

impl Default for ReconConfig {
    fn default() -> Self {
        Self {
            crawl_depth: 2,
            max_pages: 200,
            max_assets: 1000,
            fetch_source_maps: true,
            scan_secrets: true,
            scan_pii: true,
            verify_secrets: false,
            max_secret_verifications: 25,
            verify: true,
            safe_methods: vec!["GET".into(), "HEAD".into(), "OPTIONS".into()],
            rate_limit_per_host_ms: 120,
            max_redirects: 5,
            include_third_party: false,
            arquivo_enabled: false,
            commoncrawl_enabled: false,
            archive_enabled: false,
            archive_max_snapshots: 25,
            archive_from_year: 0,
            archive_to_year: 0,
            historical_ranking: default_historical_ranking(),
            historical_versions_per_url: default_historical_versions_per_url(),
            infer_related_endpoints: false,
            max_inferred_endpoints: 0,
            emit_version_history: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BridgeConfig {
    pub bind: String,
    pub port: u16,
    pub token: Option<String>,
    pub allowed_origins: Vec<String>,
    pub auto_start_laya: bool,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: 8787,
            token: None,
            allowed_origins: vec!["chrome-extension://*".into(), "moz-extension://*".into()],
            auto_start_laya: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DecisionsConfig {
    pub enabled: bool,
    pub provider_order: Vec<String>,
    pub confidence_threshold: f32,
    pub high_impact_threshold: f32,
    pub max_cost_usd: f64,
    pub max_calls: usize,
    pub cache_ttl_days: i64,
    pub redact_cloud: bool,
    pub laya: LayaConfig,
    pub jev: JevConfig,
    pub luna: LunaConfig,
}

impl Default for DecisionsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider_order: vec!["laya".into(), "jev".into(), "luna".into()],
            confidence_threshold: 0.75,
            high_impact_threshold: 0.9,
            max_cost_usd: 0.50,
            max_calls: 5000,
            cache_ttl_days: 30,
            redact_cloud: true,
            laya: LayaConfig::default(),
            jev: JevConfig::default(),
            luna: LunaConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LayaConfig {
    pub base_url: String,
    pub autostart: bool,
    pub venv: PathBuf,
    pub python: String,
    pub api_key_env: String,
}

impl Default for LayaConfig {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:8766".into(),
            autostart: true,
            venv: data_dir().join("laya-venv"),
            python: "python3.12".into(),
            api_key_env: "LAYA_API_KEY".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct JevConfig {
    pub base_url: String,
    pub api_key_env: String,
    pub model: String,
}

impl Default for JevConfig {
    fn default() -> Self {
        Self {
            base_url: "https://jevtypesafeai.com/api/v1/decide".into(),
            api_key_env: "JEV_API_KEY".into(),
            model: "jev-latest".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LunaConfig {
    pub base_url: String,
    pub api_key_env: String,
    pub model: String,
}

impl Default for LunaConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.openai.com/v1/decisions".into(),
            api_key_env: "OPENAI_API_KEY".into(),
            model: "gpt-6-luna".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifyConfig {
    pub desktop: bool,
    pub ntfy_topic: String,
    pub ntfy_server: String,
    pub ntfy_token_env: String,
    pub webhook_url: String,
    pub webhook_kind: String,
    pub telegram_bot_token_env: String,
    pub telegram_chat_id: String,
    pub on: Vec<String>,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            desktop: true,
            ntfy_topic: String::new(),
            ntfy_server: "https://ntfy.sh".into(),
            ntfy_token_env: "NTFY_TOKEN".into(),
            webhook_url: String::new(),
            webhook_kind: "generic".into(),
            telegram_bot_token_env: "TELEGRAM_BOT_TOKEN".into(),
            telegram_chat_id: String::new(),
            on: vec!["complete".into(), "critical".into(), "failed".into()],
        }
    }
}

impl Config {
    pub fn load() -> anyhow::Result<Self> {
        let path = config_path();
        if path.exists() {
            let text = std::fs::read_to_string(&path)?;
            let cfg: Config = toml::from_str(&text)?;
            Ok(cfg)
        } else {
            let cfg = Config::default();
            cfg.save()?;
            Ok(cfg)
        }
    }

    pub fn load_from(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let cfg: Config = toml::from_str(&text)?;
        Ok(cfg)
    }

    pub fn save_to(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        std::fs::write(path, text)?;
        Ok(())
    }

    pub fn save(&self) -> anyhow::Result<()> {
        ensure_dirs()?;
        let path = config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        std::fs::write(&path, text)?;
        Ok(())
    }

    pub fn init() -> anyhow::Result<PathBuf> {
        let path = config_path();
        if !path.exists() {
            Config::default().save()?;
        }
        Ok(path)
    }

    pub fn data_dir(&self) -> PathBuf {
        self.general.data_dir.clone().unwrap_or_else(data_dir)
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir().join("pscon.db")
    }

    pub fn scans_dir(&self) -> PathBuf {
        self.data_dir().join("scans")
    }

    pub fn scope_file(&self) -> Option<&Path> {
        self.scope.file.as_deref()
    }

    pub fn bridge_token(&self) -> Option<String> {
        self.bridge
            .token
            .clone()
            .or_else(|| std::env::var("PSCON_BRIDGE_TOKEN").ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_ranking_defaults_to_scored_when_absent() {
        // Old configs without the key must still parse (struct-level
        // `#[serde(default)]` on ReconConfig + field default fn).
        let old: ReconConfig =
            toml::from_str("crawl_depth = 2\n").expect("old recon table without key parses");
        assert_eq!(old.historical_ranking, "scored");
        // A completely empty config parses too.
        let cfg: Config = toml::from_str("").expect("empty config parses");
        assert_eq!(cfg.recon.historical_ranking, "scored");
    }

    #[test]
    fn historical_versions_per_url_defaults_to_two_when_absent() {
        // Old configs without the key must still parse (struct-level
        // `#[serde(default)]` on ReconConfig + field default fn).
        let old: ReconConfig =
            toml::from_str("crawl_depth = 2\n").expect("old recon table without key parses");
        assert_eq!(old.historical_versions_per_url, 2);
        let cfg: Config = toml::from_str("").expect("empty config parses");
        assert_eq!(cfg.recon.historical_versions_per_url, 2);
        assert_eq!(ReconConfig::default().historical_versions_per_url, 2);
    }

    #[test]
    fn historical_ranking_parses_explicit_newest() {
        let cfg: Config =
            toml::from_str("[recon]\nhistorical_ranking = \"newest\"\n").expect("parse");
        assert_eq!(cfg.recon.historical_ranking, "newest");
        assert_eq!(ReconConfig::default().historical_ranking, "scored");
    }

    #[test]
    fn infer_knobs_default_off_when_absent() {
        // Task 20: inference is off by default and budget 0.
        let old: ReconConfig =
            toml::from_str("crawl_depth = 2\n").expect("old recon table without key parses");
        assert!(!old.infer_related_endpoints);
        assert_eq!(old.max_inferred_endpoints, 0);
        let cfg: Config = toml::from_str("").expect("empty config parses");
        assert!(!cfg.recon.infer_related_endpoints);
        assert_eq!(cfg.recon.max_inferred_endpoints, 0);
        assert!(!ReconConfig::default().infer_related_endpoints);
        assert_eq!(ReconConfig::default().max_inferred_endpoints, 0);
    }

    #[test]
    fn emit_version_history_defaults_on_when_absent() {
        let old: ReconConfig =
            toml::from_str("crawl_depth = 2\n").expect("old recon table without key parses");
        assert!(old.emit_version_history);
        let cfg: Config = toml::from_str("").expect("empty config parses");
        assert!(cfg.recon.emit_version_history);
        assert!(ReconConfig::default().emit_version_history);
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use pscon::core::{
    AppEvent, BridgeEvent, Config, EventBus, ScanEvent, ScanSnapshot, Store, paths::config_path,
};
use pscon::engine::{ScanEngine, ScanOptions, report, setup_laya, start_bridge};
use tracing_subscriber::EnvFilter;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "pscon",
    version,
    about = "Browser-assisted reconnaissance console for bug hunters"
)]
struct Cli {
    /// Path to a pscon config file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
// The `Scan` variant carries every scan flag (clap derive needs the
// fields inline); it is constructed once per process, so boxing the
// payload would be churn for no runtime win.
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Scan a URL headlessly.
    Scan {
        url: String,
        #[arg(long)]
        depth: Option<usize>,
        #[arg(long)]
        max_pages: Option<usize>,
        #[arg(long)]
        max_assets: Option<usize>,
        #[arg(long)]
        max_model_endpoints: Option<usize>,
        #[arg(long)]
        max_verify: Option<usize>,
        #[arg(long)]
        no_verify: bool,
        #[arg(long)]
        unsafe_verify: bool,
        #[arg(long)]
        no_decisions: bool,
        #[arg(long)]
        no_notify: bool,
        /// Also hunt historical JS for this target on web.archive.org.
        #[arg(long)]
        archive: bool,
        /// Also hunt historical JS for this target on arquivo.pt.
        #[arg(long)]
        arquivo: bool,
        /// Also hunt historical JS for this target on Common Crawl.
        #[arg(long)]
        commoncrawl: bool,
        /// Max historical JS snapshots to fetch successfully per scan,
        /// shared across all enabled historical sources
        /// (--archive/--arquivo/--commoncrawl). Failed fetches do not
        /// consume this cap.
        #[arg(long)]
        archive_max: Option<usize>,
        /// Historical-JS ranking strategy: scored|newest (default from config).
        #[arg(long = "archive-rank", value_parser = ["scored", "newest"])]
        archive_rank: Option<String>,
        /// Max distinct digests kept per URL during historical selection
        /// (default from config; 1 = newest-only).
        #[arg(long = "archive-versions")]
        archive_versions: Option<usize>,
        /// Infer related endpoints absent from every bundle
        /// (sibling verbs / twin methods / version twins) and verify
        /// them live. Off unless --max-inferred is given too.
        #[arg(long = "infer-related")]
        infer_related: bool,
        /// Max inferred endpoints stored per scan (0 = off).
        #[arg(long = "max-inferred")]
        max_inferred: Option<usize>,
        /// Skip PII hunting in JS/text (emails/phones/cards/SSN/IBAN/IPs).
        #[arg(long)]
        no_pii: bool,
        /// Skip writing versions.json/versions.md beside report.json
        /// (config recon.emit_version_history defaults to true).
        #[arg(long = "no-version-history")]
        no_version_history: bool,
        /// Opt-in live validation of classified credentials against
        /// read-only provider identity endpoints (GitHub/Stripe/Slack/…).
        /// Client-safe keys and PII are never sent.
        #[arg(long)]
        verify_secrets: bool,
        #[arg(long = "max-secret-verifications")]
        max_secret_verifications: Option<usize>,
        #[arg(long)]
        scope: Option<PathBuf>,
        /// Extra HTTP header, e.g. "Authorization: Bearer ***".
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        cookie: Option<String>,
    },
    /// Open the interactive TUI.
    Tui {
        url: Option<String>,
        #[arg(long)]
        no_bridge: bool,
    },
    /// Run or manage the browser bridge.
    Bridge {
        #[command(subcommand)]
        command: BridgeCommands,
    },
    /// Import a JSner snapshot or a raw JSner export.
    Ingest {
        file: PathBuf,
        /// Target URL for raw JSner exports that do not contain one.
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        decisions: bool,
    },
    /// Regenerate reports for a scan.
    Report { scan_id: String },
    /// Compare two scans.
    Diff {
        a: String,
        b: String,
        #[arg(long, default_value = "md")]
        format: String,
        /// Also summarize each scan's version history (versions.json)
        /// when present; missing history is noted, never fatal.
        #[arg(long)]
        history: bool,
    },
    /// List scans.
    Scans,
    /// Decision-model commands.
    Decisions {
        #[command(subcommand)]
        command: DecisionCommands,
    },
    /// Notification commands.
    Notify {
        #[command(subcommand)]
        command: NotifyCommands,
    },
    /// Config commands.
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
}

#[derive(Debug, Subcommand)]
enum BridgeCommands {
    /// Start the local WebSocket/HTTP bridge.
    Serve,
    /// Print the current bridge token (for the extension popup).
    Token,
}

#[derive(Debug, Subcommand)]
enum DecisionCommands {
    /// Show configured providers and whether Laya is reachable.
    Test,
    /// Create a Python 3.12 venv and install laya[serve].
    SetupLaya,
    /// Evaluate a labels JSONL file (placeholder for the full eval harness).
    Eval { labels: PathBuf },
}

#[derive(Debug, Subcommand)]
enum NotifyCommands {
    /// Send a test notification.
    Test,
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Write a default config file.
    Init,
    /// Print the effective config.
    Show,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Commands::Tui {
        url: None,
        no_bridge: false,
    });
    let is_tui = matches!(command, Commands::Tui { .. });
    if is_tui {
        // The TUI owns the terminal. Send tracing output to a file instead of
        // stderr so background scan warnings cannot corrupt the rendered frame.
        let log_path = pscon::core::data_dir().join("pscon.log");
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
                )
                .with_target(false)
                .with_writer(std::sync::Arc::new(file))
                .init();
        } else {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::new("off"))
                .init();
        }
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
            )
            .with_target(false)
            .init();
    }

    let mut config = match &cli.config {
        Some(path) => Config::load_from(path)?,
        None => Config::load()?,
    };
    pscon::core::paths::ensure_dirs()?;

    match command {
        Commands::Scan {
            url,
            depth,
            max_pages,
            max_assets,
            max_model_endpoints,
            max_verify,
            no_verify,
            unsafe_verify,
            no_decisions,
            no_notify,
            archive,
            arquivo,
            commoncrawl,
            archive_max,
            archive_rank,
            archive_versions,
            infer_related,
            max_inferred,
            no_pii,
            no_version_history,
            verify_secrets,
            max_secret_verifications,
            scope,
            headers,
            cookie,
        } => {
            let target = parse_target(&url)?;
            let mut options = ScanOptions::from_config(&config);
            if let Some(value) = depth {
                options.crawl_depth = value;
            }
            if let Some(value) = max_pages {
                options.max_pages = value;
            }
            if let Some(value) = max_assets {
                options.max_assets = value;
            }
            if let Some(value) = max_model_endpoints {
                options.max_model_endpoints = value;
            }
            if let Some(value) = max_verify {
                options.max_verify = value;
            }
            options.verify = !no_verify;
            options.unsafe_verify = unsafe_verify;
            options.decisions = !no_decisions;
            options.notify = !no_notify;
            // --archive / --arquivo / --commoncrawl ENABLE historical
            // hunting for this scan only. The config's
            // archive_max_snapshots is never overwritten unless
            // --archive-max is explicitly given, so a config-disabled cap
            // (e.g. a custom small budget) survives. The cap is SHARED
            // across every enabled historical source, and --archive-max
            // alone enables nothing (it only sizes the budget).
            if archive {
                options.archive_enabled = true;
            }
            if arquivo {
                options.arquivo_enabled = true;
            }
            if commoncrawl {
                options.commoncrawl_enabled = true;
            }
            if let Some(value) = archive_max {
                options.archive_max_snapshots = value;
                options.archive_discovery_size = value.saturating_mul(2).max(value).max(1);
            }
            if let Some(v) = archive_rank {
                options.historical_ranking = v;
            }
            if let Some(v) = archive_versions {
                options.historical_versions_per_url = v;
            }
            // Same posture as --archive-max: the enable flag only
            // gates generation, the budget only sizes it. Either one
            // alone keeps inference off (flag false, or budget 0).
            if infer_related {
                options.infer_related_endpoints = true;
            }
            if let Some(v) = max_inferred {
                options.max_inferred_endpoints = v;
            }
            // --no-pii is an explicit opt-out; without it the config
            // default (scan_pii) is honored rather than forced on.
            if no_pii {
                options.scan_pii = false;
            }
            // Same opt-out posture for the versions artifact: reports
            // read config.recon.emit_version_history directly, so the
            // flag must mutate the config handed to the engine (and
            // to the post-scan report_path lookup).
            if no_version_history {
                config.recon.emit_version_history = false;
            }
            if verify_secrets {
                options.verify_secrets = true;
            }
            if let Some(value) = max_secret_verifications {
                options.max_secret_verifications = value;
            }
            if scope.is_some() {
                options.scope_file = scope;
            }
            options.headers = parse_headers(&headers)?;
            options.cookie = cookie;

            let events = EventBus::new(1024);
            spawn_event_printer(events.clone());
            let store = Store::open(&config.db_path())?;
            let engine = ScanEngine::new(config.clone(), store.clone(), events.clone());
            let scan = engine.run(target, options).await?;
            let report_path = report::report_path(&config, scan.id);
            println!("scan:   {}", scan.id);
            println!("status: {}", scan.status.as_str());
            println!(
                "found:  {} assets, {} endpoints, {} secrets/PII, {} decisions",
                scan.summary.assets,
                scan.summary.endpoints,
                scan.summary.secrets,
                scan.summary.decisions
            );
            println!("report: {}", report_path.display());
        }
        Commands::Tui { url, no_bridge } => {
            let target = match url {
                Some(url) => Some(parse_target(&url)?),
                None => None,
            };
            let events = EventBus::new(2048);
            let store = Store::open(&config.db_path())?;
            let engine = Arc::new(ScanEngine::new(
                config.clone(),
                store.clone(),
                events.clone(),
            ));
            let bridge = if no_bridge {
                None
            } else {
                Some(start_bridge(&config, events.clone()).await?)
            };
            pscon::tui::run(engine, store, events, config, target, bridge).await?;
        }
        Commands::Bridge { command } => match command {
            BridgeCommands::Token => {
                let token = config.bridge_token().or_else(|| {
                    std::fs::read_to_string(pscon::core::paths::bridge_token_path())
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                });
                match token {
                    Some(token) => println!("{token}"),
                    None => eprintln!(
                        "no bridge token yet; run `pscon bridge serve` or `pscon tui` first"
                    ),
                }
            }
            BridgeCommands::Serve => {
                let events = EventBus::new(1024);
                spawn_event_printer(events.clone());
                let mut receiver = events.subscribe();
                let store = Store::open(&config.db_path())?;
                let engine = Arc::new(ScanEngine::new(config.clone(), store, events.clone()));
                let bridge = start_bridge(&config, events.clone()).await?;
                if let Some(requested_port) = bridge.fallback_from {
                    println!(
                        "bridge listening on {} (port {requested_port} was in use)",
                        bridge.addr
                    );
                } else {
                    println!("bridge listening on {}", bridge.addr);
                }
                println!("websocket: ws://{}/ws?token={}", bridge.addr, bridge.token);
                println!("ingest:    http://{}/ingest", bridge.addr);
                println!("token:     {}", bridge.token);
                println!("Browser snapshots start scans automatically. Press Ctrl-C to stop.");
                let mut scans: tokio::task::JoinSet<Result<pscon::core::ScanRecord>> =
                    tokio::task::JoinSet::new();
                let mut pending = None;
                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => break,
                        event = receiver.recv() => match event {
                            Ok(AppEvent::Bridge(BridgeEvent::Snapshot { snapshot })) => {
                                // Match the TUI: keep the newest snapshot while a scan runs.
                                pending = Some(snapshot);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            _ => {},
                        },
                        Some(result) = scans.join_next(), if !scans.is_empty() => {
                            match result {
                                Ok(Ok(scan)) => println!("scan complete: {}", scan.id),
                                Ok(Err(error)) => events.scan(ScanEvent::Failed { scan_id: Uuid::nil(), error: error.to_string() }),
                                Err(error) => events.scan(ScanEvent::Failed { scan_id: Uuid::nil(), error: error.to_string() }),
                            }
                        }
                    }
                    if scans.is_empty()
                        && let Some(snapshot) = pending.take()
                    {
                        let engine = engine.clone();
                        let options = ScanOptions::from_config(&config);
                        scans.spawn(async move { engine.run_snapshot(snapshot, options).await });
                    }
                }
            }
        },
        Commands::Ingest {
            file,
            target,
            verify,
            decisions,
        } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let snapshot = parse_snapshot(&text, target.as_deref())?;
            let events = EventBus::new(1024);
            spawn_event_printer(events.clone());
            let store = Store::open(&config.db_path())?;
            let engine = ScanEngine::new(config.clone(), store, events);
            let mut options = ScanOptions::from_config(&config);
            options.verify = verify;
            options.decisions = decisions;
            options.notify = false;
            let scan = engine.run_snapshot(snapshot, options).await?;
            println!("scan:   {}", scan.id);
            println!(
                "report: {}",
                report::report_path(&config, scan.id).display()
            );
        }
        Commands::Report { scan_id } => {
            let id = parse_uuid(&scan_id)?;
            let store = Store::open(&config.db_path())?;
            let path = report::write_reports(&store, id, &config)?;
            println!("{}", path.display());
        }
        Commands::Diff {
            a,
            b,
            format,
            history,
        } => {
            let a = parse_uuid(&a)?;
            let b = parse_uuid(&b)?;
            let store = Store::open(&config.db_path())?;
            print_diff(&store, &config.scans_dir(), a, b, &format, history)?;
        }
        Commands::Scans => {
            let store = Store::open(&config.db_path())?;
            for scan in store.list_scans(50)? {
                println!(
                    "{}  {:<10}  {:>5} ep  {:>5} sec  {}",
                    scan.id,
                    scan.status.as_str(),
                    scan.summary.endpoints,
                    scan.summary.secrets,
                    scan.target
                );
            }
        }
        Commands::Decisions { command } => match command {
            DecisionCommands::Test => {
                let store = Store::open(&config.db_path())?;
                let engine =
                    pscon::engine::DecisionEngine::new(config.decisions.clone(), store).await?;
                println!("providers: {:?}", engine.provider_names());
                println!("laya: {}", config.decisions.laya.base_url);
                println!(
                    "jev key: {}",
                    if std::env::var(&config.decisions.jev.api_key_env).is_ok() {
                        "set"
                    } else {
                        "missing"
                    }
                );
                println!(
                    "luna key: {}",
                    if std::env::var(&config.decisions.luna.api_key_env).is_ok() {
                        "set"
                    } else {
                        "missing"
                    }
                );
            }
            DecisionCommands::SetupLaya => {
                setup_laya(&config.decisions.laya).await?;
                println!(
                    "Laya venv ready at {}",
                    config.decisions.laya.venv.display()
                );
            }
            DecisionCommands::Eval { labels } => {
                let store = Store::open(&config.db_path())?;
                let engine =
                    pscon::engine::DecisionEngine::new(config.decisions.clone(), store).await?;
                let text = std::fs::read_to_string(&labels)
                    .with_context(|| format!("reading {}", labels.display()))?;
                let mut total = 0usize;
                let mut correct = 0usize;
                let mut confidence_sum = 0.0f32;
                let mut cost = 0.0f64;
                for (line_no, line) in text.lines().enumerate() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let value: serde_json::Value = serde_json::from_str(line)
                        .with_context(|| format!("labels line {}", line_no + 1))?;
                    let state = value
                        .get("state")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    let gold = value
                        .get("gold")
                        .and_then(|g| {
                            g.as_str().map(str::to_string).or_else(|| {
                                g.get("role").and_then(|r| r.as_str()).map(str::to_string)
                            })
                        })
                        .unwrap_or_default();
                    let response = engine
                        .decide(
                            Uuid::new_v4(),
                            "eval",
                            &format!("line-{}", line_no + 1),
                            state,
                            &pscon::engine::endpoint_triage(),
                        )
                        .await;
                    if let Some(response) = response {
                        cost += response.cost_usd;
                        if let Some((choice, confidence)) = response
                            .answer("role")
                            .and_then(|answer| answer.as_choice())
                        {
                            total += 1;
                            confidence_sum += confidence;
                            if choice == gold {
                                correct += 1;
                            }
                        }
                    }
                }
                if total == 0 {
                    println!("no decisions produced; check provider configuration");
                } else {
                    println!("decisions: {total}");
                    println!("accuracy:  {:.1}%", correct as f32 / total as f32 * 100.0);
                    println!("mean conf: {:.2}", confidence_sum / total as f32);
                    println!("cost:      ${cost:.4}");
                }
            }
        },
        Commands::Notify { command } => match command {
            NotifyCommands::Test => {
                let notifier = pscon::core::Notifier::new(config.notify.clone());
                let errors = notifier.test().await;
                if errors.is_empty() {
                    println!("notification sent");
                } else {
                    for error in errors {
                        eprintln!("notification error: {error}");
                    }
                }
            }
        },
        Commands::Config { command } => match command {
            ConfigCommands::Init => {
                let path = cli.config.unwrap_or_else(config_path);
                Config::default().save_to(&path)?;
                println!("{}", path.display());
            }
            ConfigCommands::Show => {
                config = match &cli.config {
                    Some(path) => Config::load_from(path)?,
                    None => Config::load()?,
                };
                println!("{}", toml::to_string_pretty(&config)?);
            }
        },
    }

    Ok(())
}

fn parse_target(raw: &str) -> Result<Url> {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        Ok(Url::parse(raw)?)
    } else {
        Ok(Url::parse(&format!("https://{raw}"))?)
    }
}

fn parse_uuid(raw: &str) -> Result<Uuid> {
    Uuid::parse_str(raw).with_context(|| format!("invalid scan id: {raw}"))
}

fn parse_headers(headers: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for header in headers {
        let (name, value) = header
            .split_once(':')
            .with_context(|| format!("invalid header (expected Name: Value): {header}"))?;
        out.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(out)
}

fn spawn_event_printer(events: EventBus) {
    tokio::spawn(async move {
        let mut rx = events.subscribe();
        while let Ok(event) = rx.recv().await {
            if let AppEvent::Scan(event) = event {
                match event {
                    ScanEvent::Stage {
                        stage,
                        message,
                        progress,
                        ..
                    } => eprintln!("[{stage:>9}] {:>3.0}% {message}", progress * 100.0),
                    ScanEvent::Log { level, message, .. } => eprintln!("[{level}] {message}"),
                    ScanEvent::Completed { summary, .. } => eprintln!(
                        "[complete] {} assets, {} endpoints, {} secrets, {} decisions",
                        summary.assets, summary.endpoints, summary.secrets, summary.decisions
                    ),
                    ScanEvent::Failed { error, .. } => eprintln!("[failed] {error}"),
                    _ => {}
                }
            }
        }
    });
}

fn parse_snapshot(text: &str, target: Option<&str>) -> Result<ScanSnapshot> {
    if let Ok(snapshot) = serde_json::from_str::<ScanSnapshot>(text) {
        return Ok(snapshot);
    }
    let value: serde_json::Value = serde_json::from_str(text).context("parsing snapshot JSON")?;
    let target = target
        .map(parse_target)
        .transpose()?
        .or_else(|| {
            value
                .get("target")
                .and_then(|v| v.as_str())
                .and_then(|s| Url::parse(s).ok())
        })
        .context("raw JSner export needs --target")?;
    let mut network = Vec::new();
    for key in ["endpoints", "apis", "graphql", "config", "other"] {
        if let Some(items) = value.get(key).and_then(|v| v.as_array()) {
            for item in items {
                if let Some(url) = item.as_str()
                    && let Ok(url) = target.join(url)
                {
                    network.push(pscon::core::NetworkRequest {
                        url: url.to_string(),
                        method: "GET".into(),
                        status: None,
                        resource_type: Some(key.into()),
                        initiator: Some("jsner-export".into()),
                    });
                }
            }
        }
    }
    Ok(ScanSnapshot {
        target: target.to_string(),
        page_url: target.to_string(),
        title: None,
        html: None,
        resources: Vec::new(),
        network,
        inline_scripts: Vec::new(),
        storage_keys: Vec::new(),
        extension_version: Some("jsner-export".into()),
        captured_at: chrono::Utc::now(),
    })
}

/// Max normalized paths listed in the cross-scan history section;
/// the total count is always shown.
const HISTORY_CROSS_SCAN_CAP: usize = 20;

/// Loadings for one scan's `versions.json` history artifact.
enum HistoryLoad {
    /// Parsed document (as generic JSON; the lib type is
    /// Serialize-only, and diff only reads a stable subset).
    Present(serde_json::Value),
    /// Missing or unparseable: `reason` says which.
    Missing { reason: String },
}

/// Read + parse `scans_dir/<scan_id>/versions.json`. Never errors:
/// a missing/unparseable file yields [`HistoryLoad::Missing`] so
/// `--history` degrades to a note instead of failing the diff.
fn load_history(scans_dir: &Path, scan_id: Uuid) -> HistoryLoad {
    let path = scans_dir.join(scan_id.to_string()).join("versions.json");
    match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(value) if value.is_object() => HistoryLoad::Present(value),
            Ok(_) => HistoryLoad::Missing {
                reason: "versions.json is not a JSON object".to_string(),
            },
            Err(err) => HistoryLoad::Missing {
                reason: format!("versions.json is unparseable ({err})"),
            },
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => HistoryLoad::Missing {
            reason: "no versions.json found".to_string(),
        },
        Err(err) => HistoryLoad::Missing {
            reason: format!("versions.json could not be read ({err})"),
        },
    }
}

/// Count `kind` values in a change array, returning a
/// `BTreeMap` so rendering order is deterministic.
fn kind_counts(changes: &[serde_json::Value]) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for change in changes {
        if let Some(kind) = change.get("kind").and_then(|k| k.as_str()) {
            *counts.entry(kind.to_string()).or_insert(0) += 1;
        }
    }
    counts
}

/// `"kind=n, kind2=m"` summary for a change-count map.
fn format_kind_counts(counts: &BTreeMap<String, usize>) -> String {
    if counts.is_empty() {
        return "none".to_string();
    }
    counts
        .iter()
        .map(|(kind, n)| format!("{kind}={n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Distinct endpoint `normalized` paths mentioned anywhere in a
/// history document (timeline changes + unattributed rows).
fn history_normalized_set(doc: &serde_json::Value) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(timelines) = doc.get("timelines").and_then(|t| t.as_array()) {
        for tl in timelines {
            if let Some(changes) = tl.get("endpoint_changes").and_then(|c| c.as_array()) {
                for change in changes {
                    if let Some(normalized) = change.get("normalized").and_then(|n| n.as_str()) {
                        set.insert(normalized.to_string());
                    }
                }
            }
        }
    }
    if let Some(eps) = doc
        .get("unattributed")
        .and_then(|u| u.get("endpoints"))
        .and_then(|e| e.as_array())
    {
        for ep in eps {
            if let Some(normalized) = ep.get("normalized").and_then(|n| n.as_str()) {
                set.insert(normalized.to_string());
            }
        }
    }
    set
}

/// JSON summary of one scan's history for `--format json`: per-timeline
/// group key, version labels, and endpoint/secret change counts by
/// kind. `None` (missing/unparseable) serializes as `null` upstream.
fn history_summary_json(doc: &serde_json::Value) -> serde_json::Value {
    let timelines = doc
        .get("timelines")
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();
    let timelines_json: Vec<serde_json::Value> = timelines
        .iter()
        .map(|tl| {
            let group_key = tl
                .get("group_key")
                .and_then(|g| g.as_str())
                .unwrap_or_default()
                .to_string();
            let versions: Vec<String> = tl
                .get("versions")
                .and_then(|v| v.as_array())
                .map(|vers| {
                    vers.iter()
                        .filter_map(|v| v.get("timestamp").and_then(|t| t.as_str()))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let endpoint_changes = tl
                .get("endpoint_changes")
                .and_then(|c| c.as_array())
                .cloned()
                .unwrap_or_default();
            let secret_changes = tl
                .get("secret_changes")
                .and_then(|c| c.as_array())
                .cloned()
                .unwrap_or_default();
            serde_json::json!({
                "group_key": group_key,
                "versions": versions,
                "endpoint_changes_by_kind": kind_counts(&endpoint_changes),
                "endpoint_change_count": endpoint_changes.len(),
                "secret_changes_by_kind": kind_counts(&secret_changes),
                "secret_change_count": secret_changes.len(),
            })
        })
        .collect();
    serde_json::json!({ "timelines": timelines_json })
}

/// Markdown history section for `--history` (md format): per-scan
/// timeline summaries (after the base sections), then the cross-scan
/// endpoints present in B's history but not A's. Missing scans get a
/// note line naming `emit_version_history` and the base diff stands.
fn render_history_markdown(out: &mut String, label: &str, scan_id: Uuid, load: &HistoryLoad) {
    match load {
        HistoryLoad::Present(doc) => {
            let _ = writeln!(out, "\n## Version history — scan {label} (`{scan_id}`)");
            let timelines = doc
                .get("timelines")
                .and_then(|t| t.as_array())
                .cloned()
                .unwrap_or_default();
            if timelines.is_empty() {
                let _ = writeln!(out, "\n(no version timelines recorded)");
                return;
            }
            for tl in &timelines {
                let group_key = tl
                    .get("group_key")
                    .and_then(|g| g.as_str())
                    .unwrap_or_default();
                let versions: Vec<String> = tl
                    .get("versions")
                    .and_then(|v| v.as_array())
                    .map(|vers| {
                        vers.iter()
                            .filter_map(|v| v.get("timestamp").and_then(|t| t.as_str()))
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let endpoint_changes = tl
                    .get("endpoint_changes")
                    .and_then(|c| c.as_array())
                    .cloned()
                    .unwrap_or_default();
                let secret_changes = tl
                    .get("secret_changes")
                    .and_then(|c| c.as_array())
                    .cloned()
                    .unwrap_or_default();
                let _ = writeln!(out, "\n### `{group_key}`");
                let _ = writeln!(
                    out,
                    "- versions ({}): {}",
                    versions.len(),
                    versions.join(", ")
                );
                let _ = writeln!(
                    out,
                    "- endpoint changes ({}): {}",
                    endpoint_changes.len(),
                    format_kind_counts(&kind_counts(&endpoint_changes))
                );
                let _ = writeln!(
                    out,
                    "- secret changes ({}): {}",
                    secret_changes.len(),
                    format_kind_counts(&kind_counts(&secret_changes))
                );
            }
        }
        HistoryLoad::Missing { reason } => {
            let _ = writeln!(out, "\n## Version history — scan {label} (`{scan_id}`)\n");
            let _ = writeln!(
                out,
                "_no version history for scan {label} ({scan_id}): {reason} \
                 (run with recon.emit_version_history to emit versions.json)_"
            );
        }
    }
}

/// Cross-scan history section: normalized endpoints present in B's
/// history timelines but not A's ("new in B history"). Counts always
/// shown; listing capped at [`HISTORY_CROSS_SCAN_CAP`].
fn render_history_cross_scan(out: &mut String, history_a: &HistoryLoad, history_b: &HistoryLoad) {
    let (HistoryLoad::Present(doc_a), HistoryLoad::Present(doc_b)) = (history_a, history_b) else {
        let _ = writeln!(
            out,
            "\n## Version history — cross-scan\n\n\
             _(skipped: both scans need versions.json)_"
        );
        return;
    };
    let set_a = history_normalized_set(doc_a);
    let set_b = history_normalized_set(doc_b);
    let new_in_b: Vec<&String> = set_b.difference(&set_a).collect();
    let _ = writeln!(
        out,
        "\n## Version history — cross-scan\n\n\
         Endpoints in B's history but not A's ({}):",
        new_in_b.len()
    );
    for normalized in new_in_b.iter().take(HISTORY_CROSS_SCAN_CAP) {
        let _ = writeln!(out, "- `{normalized}` (new in B history)");
    }
    if new_in_b.len() > HISTORY_CROSS_SCAN_CAP {
        let _ = writeln!(
            out,
            "- _…and {} more ({} total)_",
            new_in_b.len() - HISTORY_CROSS_SCAN_CAP,
            new_in_b.len()
        );
    }
}

fn print_diff(
    store: &Store,
    scans_dir: &Path,
    a: Uuid,
    b: Uuid,
    format: &str,
    history: bool,
) -> Result<()> {
    print!("{}", render_diff(store, scans_dir, a, b, format, history)?);
    Ok(())
}

/// Base scan-to-scan diff (endpoint set new/removed/changed), plus —
/// when `history` is set — per-scan `versions.json` timeline summaries
/// and a cross-scan history comparison. Returns the full output text;
/// `history = false` output is byte-identical to the pre-`--history`
/// command.
fn render_diff(
    store: &Store,
    scans_dir: &Path,
    a: Uuid,
    b: Uuid,
    format: &str,
    history: bool,
) -> Result<String> {
    let scan_a = store.load_scan(a)?.context("scan A not found")?;
    let scan_b = store.load_scan(b)?.context("scan B not found")?;
    let eps_a = store.endpoints_for_scan(a)?;
    let eps_b = store.endpoints_for_scan(b)?;
    let set_a: BTreeSet<(String, String)> = eps_a
        .iter()
        .map(|e| (e.method.clone(), e.normalized.clone()))
        .collect();
    let set_b: BTreeSet<(String, String)> = eps_b
        .iter()
        .map(|e| (e.method.clone(), e.normalized.clone()))
        .collect();
    let new: Vec<_> = set_b.difference(&set_a).cloned().collect();
    let removed: Vec<_> = set_a.difference(&set_b).cloned().collect();
    let map_a: BTreeMap<_, _> = eps_a
        .iter()
        .map(|e| ((e.method.clone(), e.normalized.clone()), e))
        .collect();
    let map_b: BTreeMap<_, _> = eps_b
        .iter()
        .map(|e| ((e.method.clone(), e.normalized.clone()), e))
        .collect();
    let mut changed = Vec::new();
    for key in set_a.intersection(&set_b) {
        if let (Some(a), Some(b)) = (map_a.get(key), map_b.get(key))
            && (a.role != b.role || (a.priority - b.priority).abs() > 0.15)
        {
            changed.push((
                key.clone(),
                a.role.clone(),
                b.role.clone(),
                a.priority,
                b.priority,
            ));
        }
    }
    // History enrichment is additive and never fatal: missing or
    // unparseable versions.json degrades to a note / null summary.
    let (history_a, history_b) = if history {
        (load_history(scans_dir, a), load_history(scans_dir, b))
    } else {
        (
            HistoryLoad::Missing {
                reason: String::new(),
            },
            HistoryLoad::Missing {
                reason: String::new(),
            },
        )
    };
    let mut out = String::new();
    if format == "json" {
        let mut value = serde_json::json!({
            "a": scan_a.id,
            "b": scan_b.id,
            "new": new,
            "removed": removed,
            "changed": changed,
        });
        if history {
            let summary_a = match &history_a {
                HistoryLoad::Present(doc) => history_summary_json(doc),
                HistoryLoad::Missing { .. } => serde_json::Value::Null,
            };
            let summary_b = match &history_b {
                HistoryLoad::Present(doc) => history_summary_json(doc),
                HistoryLoad::Missing { .. } => serde_json::Value::Null,
            };
            value["history"] = serde_json::json!({ "a": summary_a, "b": summary_b });
        }
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&value)?);
    } else {
        let _ = writeln!(out, "# pscon diff\n");
        let _ = writeln!(
            out,
            "A: {} ({})\nB: {} ({})\n",
            scan_a.target, scan_a.id, scan_b.target, scan_b.id
        );
        let _ = writeln!(out, "## New endpoints ({})", new.len());
        for (method, url) in &new {
            let _ = writeln!(out, "- `{method} {url}`");
        }
        let _ = writeln!(out, "\n## Removed endpoints ({})", removed.len());
        for (method, url) in &removed {
            let _ = writeln!(out, "- `{method} {url}`");
        }
        let _ = writeln!(out, "\n## Changed endpoints ({})", changed.len());
        for (key, old_role, new_role, old_priority, new_priority) in &changed {
            let _ = writeln!(
                out,
                "- `{} {}` role {} -> {}, priority {:.2} -> {:.2}",
                key.0, key.1, old_role, new_role, old_priority, new_priority
            );
        }
        if history {
            render_history_markdown(&mut out, "A", a, &history_a);
            render_history_markdown(&mut out, "B", b, &history_b);
            render_history_cross_scan(&mut out, &history_a, &history_b);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pscon::core::Endpoint;

    /// Temp data dir with two scans (A: /api/items; B: /api/items +
    /// /api/v2/orders/{id}/cancel) and hand-written versions.json
    /// files matching the history.v1 shape. `with_a`/`with_b` control
    /// which scans get a versions.json; `corrupt_b` writes garbage
    /// instead of valid JSON for B.
    fn fixture(with_a: bool, with_b: bool, corrupt_b: bool) -> (PathBuf, Store, Uuid, Uuid) {
        let dir = std::env::temp_dir().join(format!("pscon-diff-history-test-{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let scans_dir = dir.join("scans");
        let store = Store::open(&dir.join("pscon.db")).expect("store");
        let scan_a = store.create_scan("https://example.test/").expect("scan A");
        let scan_b = store.create_scan("https://example.test/").expect("scan B");
        let mk_ep = |scan_id: Uuid, method: &str, normalized: &str| Endpoint {
            id: Uuid::new_v4(),
            scan_id,
            method: method.into(),
            url: format!("https://example.test{normalized}"),
            normalized: normalized.into(),
            path_template: normalized.into(),
            params: Vec::new(),
            source_asset: Some("https://example.test/app.js".into()),
            origin: "live".into(),
            archive_timestamp: None,
            inferred_from: None,
            source_line: None,
            context: None,
            role: "read".into(),
            sensitivity: 0.5,
            auth_required: None,
            verify_safe: None,
            priority: 0.5,
            confidence: 0.5,
            provider: "heuristic".into(),
            discovered_at: chrono::Utc::now(),
        };
        store
            .insert_endpoint(&mk_ep(scan_a.id, "GET", "/api/items"))
            .expect("insert A endpoint");
        store
            .insert_endpoint(&mk_ep(scan_b.id, "GET", "/api/items"))
            .expect("insert B endpoint 1");
        store
            .insert_endpoint(&mk_ep(scan_b.id, "POST", "/api/v2/orders/{id}/cancel"))
            .expect("insert B endpoint 2");

        let doc_a = serde_json::json!({
            "schema_version": "1.0",
            "scan_id": scan_a.id,
            "generated_at": "2026-01-01T00:00:00Z",
            "timelines": [{
                "group_key": "https://example.test/app.js",
                "versions": [
                    {"timestamp": "20190101120000", "origin": "archive", "sha256": null, "size": 100},
                    {"timestamp": "live", "origin": "live", "sha256": null, "size": 300},
                ],
                "endpoint_changes": [{
                    "kind": "added", "method": "GET", "methods_before": [], "methods_after": ["GET"],
                    "normalized": "/api/items", "path_template": "/api/items",
                    "from_version": "20190101120000", "to_version": "live",
                    "role_before": null, "role_after": "read",
                }],
                "secret_changes": [],
            }],
            "unattributed": {"endpoints": [], "secrets": []},
        });
        let doc_b = serde_json::json!({
            "schema_version": "1.0",
            "scan_id": scan_b.id,
            "generated_at": "2026-01-01T00:00:00Z",
            "timelines": [{
                "group_key": "https://example.test/app.js",
                "versions": [
                    {"timestamp": "20190101120000", "origin": "archive", "sha256": null, "size": 100},
                    {"timestamp": "20210101120000", "origin": "archive", "sha256": null, "size": 200},
                    {"timestamp": "live", "origin": "live", "sha256": null, "size": 300},
                ],
                "endpoint_changes": [
                    {
                        "kind": "added", "method": "POST", "methods_before": [], "methods_after": ["POST"],
                        "normalized": "/api/v2/orders/{id}/cancel", "path_template": "/api/v2/orders/{id}/cancel",
                        "from_version": "20190101120000", "to_version": "20210101120000",
                        "role_before": null, "role_after": "write",
                    },
                    {
                        "kind": "removed", "method": "POST", "methods_before": ["POST"], "methods_after": [],
                        "normalized": "/api/v2/orders/{id}/cancel", "path_template": "/api/v2/orders/{id}/cancel",
                        "from_version": "20210101120000", "to_version": null,
                        "role_before": "write", "role_after": null,
                    },
                ],
                "secret_changes": [{
                    "kind": "persisted", "rule_id": "stripe_secret",
                    "masked_value": "sk_live…1234", "exposure_class": "live_credential",
                    "first_seen": "20210101120000", "last_seen": "live",
                }],
            }],
            "unattributed": {"endpoints": [], "secrets": []},
        });
        if with_a {
            let d = scans_dir.join(scan_a.id.to_string());
            std::fs::create_dir_all(&d).expect("scan A dir");
            std::fs::write(
                d.join("versions.json"),
                serde_json::to_string_pretty(&doc_a).unwrap(),
            )
            .expect("write A versions.json");
        }
        if with_b {
            let d = scans_dir.join(scan_b.id.to_string());
            std::fs::create_dir_all(&d).expect("scan B dir");
            let text = if corrupt_b {
                "{not json".to_string()
            } else {
                serde_json::to_string_pretty(&doc_b).unwrap()
            };
            std::fs::write(d.join("versions.json"), text).expect("write B versions.json");
        }
        (dir, store, scan_a.id, scan_b.id)
    }

    #[test]
    fn diff_history_shows_timelines_and_cross_scan() {
        let (dir, store, a, b) = fixture(true, true, false);
        let out = render_diff(&store, &dir.join("scans"), a, b, "md", true).expect("render diff");
        // Base sections still present.
        assert!(out.contains("## New endpoints (1)"), "{out}");
        assert!(out.contains("/api/v2/orders/{id}/cancel"), "{out}");
        // Per-scan timeline summaries: group key + version labels + counts.
        assert!(
            out.contains("https://example.test/app.js"),
            "group key:\n{out}"
        );
        assert!(out.contains("20190101120000"), "version label:\n{out}");
        assert!(
            out.contains("endpoint changes (2): added=1, removed=1"),
            "endpoint counts:\n{out}"
        );
        assert!(
            out.contains("secret changes (1): persisted=1"),
            "secret counts:\n{out}"
        );
        // Cross-scan: endpoint only in B history.
        assert!(
            out.contains("(new in B history)"),
            "cross-scan section:\n{out}"
        );
        assert!(
            out.contains("`/api/v2/orders/{id}/cancel` (new in B history)"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_history_missing_file_notes_and_keeps_base() {
        let (dir, store, a, b) = fixture(false, false, false);
        let out = render_diff(&store, &dir.join("scans"), a, b, "md", true).expect("render diff");
        assert!(
            out.contains("## New endpoints (1)"),
            "base diff printed:\n{out}"
        );
        assert!(
            out.contains("no version history for scan A"),
            "missing-A note:\n{out}"
        );
        assert!(
            out.contains("no version history for scan B"),
            "missing-B note:\n{out}"
        );
        assert!(
            out.contains("emit_version_history"),
            "hint names the config knob:\n{out}"
        );
        assert!(
            out.contains("skipped: both scans need versions.json"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_history_corrupt_file_notes_and_keeps_base() {
        let (dir, store, a, b) = fixture(true, true, true);
        let out = render_diff(&store, &dir.join("scans"), a, b, "md", true).expect("render diff");
        assert!(
            out.contains("## New endpoints (1)"),
            "base diff printed:\n{out}"
        );
        assert!(
            out.contains("https://example.test/app.js"),
            "A timeline still shown:\n{out}"
        );
        assert!(
            out.contains("no version history for scan B"),
            "corrupt-B note:\n{out}"
        );
        assert!(out.contains("unparseable"), "corrupt reason:\n{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_history_json_adds_history_key_only() {
        let (dir, store, a, b) = fixture(true, false, false);
        let plain =
            render_diff(&store, &dir.join("scans"), a, b, "json", false).expect("plain json");
        let plain_value: serde_json::Value = serde_json::from_str(&plain).expect("plain parses");
        assert!(
            plain_value.get("history").is_none(),
            "no history key without flag: {plain}"
        );

        let rich =
            render_diff(&store, &dir.join("scans"), a, b, "json", true).expect("history json");
        let value: serde_json::Value = serde_json::from_str(&rich).expect("parses");
        // Existing keys unchanged.
        assert_eq!(value["a"], plain_value["a"]);
        assert_eq!(value["b"], plain_value["b"]);
        assert_eq!(value["new"], plain_value["new"]);
        assert_eq!(value["removed"], plain_value["removed"]);
        assert_eq!(value["changed"], plain_value["changed"]);
        // History key: A summary present, B null (file missing).
        let hist_a = &value["history"]["a"];
        assert_eq!(
            hist_a["timelines"][0]["group_key"],
            "https://example.test/app.js"
        );
        assert_eq!(
            hist_a["timelines"][0]["versions"],
            serde_json::json!(["20190101120000", "live"])
        );
        assert_eq!(
            hist_a["timelines"][0]["endpoint_changes_by_kind"]["added"],
            1
        );
        assert!(
            value["history"]["b"].is_null(),
            "missing B history is null: {value}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_without_history_is_byte_identical_to_legacy() {
        let (dir, store, a, b) = fixture(true, true, false);
        let md = render_diff(&store, &dir.join("scans"), a, b, "md", false).expect("md");
        let expected_md = format!(
            "# pscon diff\n\nA: https://example.test/ ({a})\nB: https://example.test/ ({b})\n\n\
             ## New endpoints (1)\n- `POST /api/v2/orders/{{id}}/cancel`\n\
             \n## Removed endpoints (0)\n\n## Changed endpoints (0)\n"
        );
        assert_eq!(md, expected_md);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

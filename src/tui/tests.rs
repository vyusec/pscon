use super::*;
use crate::core::ScanStatus;
use ratatui::{Terminal, backend::TestBackend};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pscon-tui-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn app() -> App {
    let store = Store::open_in_memory().unwrap();
    let mut config = Config::default();
    config.decisions.enabled = false;
    let events = EventBus::new(2048);
    let engine = Arc::new(ScanEngine::new(
        config.clone(),
        store.clone(),
        events.clone(),
    ));
    App::new(engine, store, events, config, None)
}
fn key(app: &mut App, code: KeyCode) {
    app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
}
fn render(app: &mut App, width: u16, height: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| ui::draw(f, app)).unwrap();
    let mut result = String::new();
    for y in 0..height {
        for x in 0..width {
            result.push_str(term.backend().buffer()[(x, y)].symbol());
        }
        result.push('\n');
    }
    result
}
fn endpoint(app: &App, name: &str, priority: f32) -> Endpoint {
    serde_json::from_value(serde_json::json!({
        "id": Uuid::new_v4(), "scan_id": app.scan.as_ref().unwrap().id,
        "method": "GET", "url": format!("https://example.test/{name}"),
        "normalized": name, "path_template": name, "params": [], "source_asset": "https://example.test/app.js",
        "origin": "live", "archive_timestamp": null, "inferred_from": null,
        "source_line": 42, "context": "fetch('/api')", "role": "api", "sensitivity": priority,
        "auth_required": true, "verify_safe": true, "priority": priority, "confidence": 0.9,
        "provider": "heuristic", "discovered_at": app.scan.as_ref().unwrap().started_at,
    })).unwrap()
}
fn seeded() -> App {
    let mut a = app();
    let scan = a.store.create_scan("https://example.test").unwrap();
    a.load_scan(scan);
    a.endpoints = vec![endpoint(&a, "users", 0.9), endpoint(&a, "health", 0.2)];
    a.set_screen(Screen::Endpoints);
    a
}

#[test]
fn editor_handles_unicode_cursors_deletion_paste_and_horizontal_scroll() {
    let mut input = Input::new("a界éz");
    input.key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    input.key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert_eq!(input.text, "a界z");
    input.insert("ø\n\u{1b}\t");
    assert_eq!(input.text, "a界øz");
    input.key(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE));
    input.key(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE));
    assert_eq!(input.text, "界øz");
    input.key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
    let (visible, cursor) = input.visible(3);
    assert_eq!(visible, "øz");
    assert_eq!(cursor, 2);
    input.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    assert!(input.text.is_empty());
    assert_eq!(input.cursor, 0);
}
#[test]
fn validates_form_without_changing_committed_options() {
    let mut a = app();
    a.open_form(None);
    let Modal::Form(form) = &mut a.modal else {
        panic!()
    };
    form.fields = [
        Input::new("file:///etc/passwd"),
        Input::new("-1"),
        Input::new("0"),
        Input::new("NaN"),
    ];
    assert!(!form.validate());
    assert!(form.errors.iter().all(|e| !e.is_empty()));
    form.fields = [
        Input::new("https://example.test"),
        Input::new("0"),
        Input::new("1"),
        Input::new("1"),
    ];
    assert!(form.validate());
    key(&mut a, KeyCode::Esc);
    assert!(a.target.is_none());
    assert_eq!(a.scan_options.max_pages, a.config.recon.max_pages);
}
#[test]
fn form_text_and_paste_cannot_trigger_global_actions() {
    let mut a = app();
    key(&mut a, KeyCode::Char('s'));
    a.on_paste("https://example.test/s?q=one\n");
    key(&mut a, KeyCode::Char('q'));
    key(&mut a, KeyCode::Char('1'));
    assert!(!a.should_quit);
    assert!(!a.scan_running);
    assert_eq!(a.screen, Screen::Home);
    let Modal::Form(form) = &a.modal else {
        panic!()
    };
    assert_eq!(form.fields[0].text, "https://example.test/s?q=oneq1");
    key(&mut a, KeyCode::BackTab);
    let Modal::Form(form) = &a.modal else {
        panic!()
    };
    assert_eq!(form.focus, 12);
}
#[test]
fn cli_target_opens_prefilled_form_and_no_target_opens_welcome() {
    let a = app();
    assert_eq!(a.screen, Screen::Home);
    assert!(matches!(a.modal, Modal::None));
    let a = App::new(
        a.engine.clone(),
        a.store.clone(),
        a.events.clone(),
        a.config.clone(),
        Some(Url::parse("https://example.test").unwrap()),
    );
    let Modal::Form(form) = a.modal else { panic!() };
    assert_eq!(form.fields[0].text, "https://example.test/");
}
#[test]
fn search_is_live_cancelable_and_retained_per_view() {
    let mut a = seeded();
    let original = a.selected_record();
    key(&mut a, KeyCode::Char('/'));
    a.on_paste("health");
    assert_eq!(a.records().len(), 1);
    assert!(a.records()[0].cells[2].contains("health"));
    key(&mut a, KeyCode::Esc);
    assert_eq!(a.records().len(), 2);
    key(&mut a, KeyCode::Char('/'));
    a.on_paste("users");
    key(&mut a, KeyCode::Enter);
    assert_eq!(a.view().filter, "users");
    a.set_screen(Screen::Assets);
    assert!(a.view().filter.is_empty());
    a.set_screen(Screen::Endpoints);
    assert_eq!(a.records().len(), 1);
    assert_eq!(a.selected_record(), original);
    key(&mut a, KeyCode::Esc);
    assert_eq!(a.records().len(), 2);
}
#[test]
fn sorting_is_numeric_and_selection_survives_live_updates() {
    let mut a = seeded();
    let selected = a.selected_record().unwrap();
    let ep = endpoint(&a, "new", 0.99);
    a.on_event(AppEvent::Scan(ScanEvent::Endpoint {
        scan_id: ep.scan_id,
        endpoint: ep,
    }));
    assert_eq!(a.selected_record(), Some(selected));
    assert_eq!(a.view().position, 1);
    key(&mut a, KeyCode::Char('O'));
    assert_eq!(a.selected_record(), Some(selected));
    assert_eq!(a.records()[0].cells[0], "0.20");
    key(&mut a, KeyCode::Char('o'));
    key(&mut a, KeyCode::Down);
    key(&mut a, KeyCode::Enter);
    assert_eq!(a.view().sort, 1);
    a.view_mut().sort = 0;
    a.view_mut().descending = false;
    assert_eq!(a.records()[2].cells[0], "0.99");
}
#[test]
fn details_include_evidence_and_verification_and_mask_secrets() {
    let mut a = seeded();
    key(&mut a, KeyCode::Enter);
    let Modal::Details { body, .. } = &a.modal else {
        panic!()
    };
    assert!(body.contains("app.js"));
    assert!(body.contains("VERIFICATION RESULTS"));
    let scan = a.scan.as_ref().unwrap();
    a.secrets.push(serde_json::from_value(serde_json::json!({
        "id": Uuid::new_v4(), "scan_id": scan.id, "asset_url": "https://example.test/app.js", "line": 1, "column": 1,
        "rule_id": "test", "provider": "test", "description": "Test credential", "severity": "high", "masked_value": "abc***xyz",
        "entropy": 3.0, "is_real": null, "risk": 0.8, "validated": null, "context": "RAW_SECRET_SHOULD_NOT_RENDER", "discovered_at": scan.started_at,
    })).unwrap());
    a.set_screen(Screen::Secrets);
    a.open_details();
    let output = render(&mut a, 100, 30);
    assert!(output.contains("abc***xyz"));
    assert!(!output.contains("RAW_SECRET_SHOULD_NOT_RENDER"));
}
#[test]
fn palette_filters_dispatches_and_isolates_shortcuts() {
    let mut a = app();
    a.on_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL));
    a.on_paste("recent");
    key(&mut a, KeyCode::Enter);
    assert_eq!(a.screen, Screen::History);
    a.on_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL));
    key(&mut a, KeyCode::Char('q'));
    assert!(!a.should_quit);
    key(&mut a, KeyCode::Esc);
    assert!(matches!(a.modal, Modal::None));
}
#[test]
fn active_scan_disables_new_scan_history_load_and_export() {
    let mut a = seeded();
    a.refresh_history();
    a.scan_running = true;
    a.open_form(None);
    assert!(matches!(a.modal, Modal::None));
    a.set_screen(Screen::History);
    key(&mut a, KeyCode::Enter);
    assert_eq!(a.screen, Screen::History);
    a.start_export();
    assert!(a.export.is_none());
    assert!(a.status.contains("finish"));
}
#[test]
fn renders_all_screens_and_dialogs_at_supported_sizes() {
    let mut a = seeded();
    for (width, height) in [(140, 45), (90, 28), (60, 18)] {
        for screen in Screen::ALL {
            a.set_screen(screen);
            let text = render(&mut a, width, height);
            assert!(text.contains("PSCON"));
            assert!(
                text.contains(screen.title()) || screen == Screen::Home,
                "{screen:?} at {width}x{height}:\n{text}"
            );
        }
        a.open_form(None);
        assert!(render(&mut a, width, height).contains("NEW SCAN"));
        a.modal = Modal::Help { scroll: 0 };
        assert!(render(&mut a, width, height).contains("HELP"));
        a.modal = Modal::Palette {
            input: Input::new("no such command"),
            selected: 0,
        };
        assert!(render(&mut a, width, height).contains("No matching commands"));
        a.modal = Modal::Details {
            title: "Evidence".into(),
            body: "long line\n".repeat(100),
            scroll: u16::MAX,
        };
        assert!(render(&mut a, width, height).contains("Evidence"));
        a.modal = Modal::None;
    }
    assert!(render(&mut a, 40, 10).contains("Resize terminal"));
    render(&mut a, 1, 1);
}

#[tokio::test]
async fn local_scan_form_to_results_history_and_four_report_exports() {
    let temp = TempDir::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                let _ = socket.read(&mut buf).await;
                let body = "<html><a href='/api/users'>Users</a><script>fetch('/api/session')</script></html>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let mut a = app();
    a.config.general.data_dir = Some(temp.0.clone());
    a.config.general.timeout_secs = 2;
    a.config.recon.rate_limit_per_host_ms = 0;
    a.engine = Arc::new(ScanEngine::new(
        a.config.clone(),
        a.store.clone(),
        a.events.clone(),
    ));
    let mut rx = a.events.subscribe();
    a.open_form(Some(format!("http://{addr}/")));
    let Modal::Form(form) = &mut a.modal else {
        panic!()
    };
    form.fields[1] = Input::new("0");
    form.fields[2] = Input::new("1");
    form.fields[3] = Input::new("1");
    form.toggles = [false; 8];
    form.focus = 12;
    key(&mut a, KeyCode::Enter);
    assert!(a.scan_running);
    assert_eq!(a.screen, Screen::Overview);
    let mut stages = 0;
    tokio::time::timeout(Duration::from_secs(15), async {
        while a.scan_running {
            let event = rx.recv().await.unwrap();
            if matches!(event, AppEvent::Scan(ScanEvent::Stage { .. })) {
                stages += 1;
            }
            a.on_event(event);
        }
    })
    .await
    .unwrap();
    assert!(stages > 0);
    assert!(!a.endpoints.is_empty());
    assert_eq!(a.scan.as_ref().unwrap().status, ScanStatus::Completed);
    let id = a.scan.as_ref().unwrap().id;
    a.open_details();
    assert!(matches!(a.modal, Modal::Details { .. }));
    a.set_screen(Screen::History);
    assert_eq!(a.history.len(), 1);
    a.open_details();
    assert_eq!(a.scan.as_ref().unwrap().id, id);
    assert_eq!(a.screen, Screen::Overview);
    a.start_export();
    assert!(a.export.is_some());
    a.start_export();
    assert!(a.status.contains("already running"));
    tokio::time::timeout(Duration::from_secs(5), async {
        while a.export.is_some() {
            a.poll_tasks().await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(a.export_message.contains("Exported reports"));
    for ext in ["json", "md", "html", "sarif"] {
        let path = a
            .config
            .scans_dir()
            .join(id.to_string())
            .join(format!("report.{ext}"));
        assert!(std::fs::metadata(path).unwrap().len() > 0);
    }
    server.abort();
}

#[tokio::test]
async fn snapshot_starts_workspace_and_queues_without_changing_active_target() {
    let mut a = app();
    a.scan_running = true;
    a.target = Some(Url::parse("http://127.0.0.1:9/active").unwrap());
    let snapshot: ScanSnapshot = serde_json::from_value(serde_json::json!({
        "target": "http://127.0.0.1:9/queued", "page_url": "http://127.0.0.1:9/queued", "html": "", "title": null,
        "resources": [], "network": [], "inline_scripts": [], "storage_keys": [], "extension_version": null,
        "captured_at": a.store.create_scan("http://127.0.0.1:9/").unwrap().started_at,
    })).unwrap();
    a.on_event(AppEvent::Bridge(BridgeEvent::Snapshot { snapshot }));
    assert!(a.pending_snapshot.is_some());
    assert!(a.target.as_ref().unwrap().path().contains("active"));
    a.modal = Modal::Help { scroll: 0 };
    a.on_event(AppEvent::Scan(ScanEvent::Failed {
        scan_id: Uuid::nil(),
        error: "test failure".into(),
    }));
    assert!(a.pending_snapshot.is_none());
    assert_eq!(a.screen, Screen::Overview);
    assert!(matches!(a.modal, Modal::None));
    assert_eq!(a.target.as_ref().unwrap().path(), "/queued");
    a.scan_task.take().unwrap().abort();
}

#[tokio::test]
async fn failed_export_is_visible_and_does_not_block_navigation() {
    let temp = TempDir::new();
    let mut a = seeded();
    let file = temp.0.join("not-a-directory");
    std::fs::write(&file, "test").unwrap();
    a.config.general.data_dir = Some(file);
    a.start_export();
    a.set_screen(Screen::Home);
    tokio::time::timeout(Duration::from_secs(5), async {
        while a.export.is_some() {
            a.poll_tasks().await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(a.export_message.contains("Export failed"));
    assert_eq!(a.screen, Screen::Home);
}

#[test]
fn minimum_layout_shows_home_actions_results_and_scrollable_help() {
    let mut a = seeded();
    a.set_screen(Screen::Home);
    let home = render(&mut a, 60, 18);
    for text in [
        "New scan",
        "Recent scans",
        "Resume latest",
        "Help and shortcuts",
    ] {
        assert!(home.contains(text), "{home}");
    }
    a.set_screen(Screen::Overview);
    assert!(render(&mut a, 60, 18).contains("users"));
    a.modal = Modal::Help { scroll: 0 };
    key(&mut a, KeyCode::PageDown);
    assert!(render(&mut a, 60, 18).contains("Ctrl+U clear"));
}

#[test]
fn compact_scan_form_keeps_target_visible_while_selecting_options() {
    let mut a = app();
    a.open_form(Some("https://example.test/".into()));
    for _ in 0..4 {
        key(&mut a, KeyCode::Tab);
    }
    let screen = render(&mut a, 60, 18);
    assert!(screen.contains("Target URL"), "{screen}");
    assert!(screen.contains("https://example.test/"), "{screen}");
    assert!(screen.contains("Safe endpoint verification"), "{screen}");
}
#[test]
fn asset_size_sort_uses_bytes_and_history_target_can_seed_form() {
    let mut a = seeded();
    for size in [10_240, 2_048] {
        a.assets.push(serde_json::from_value(serde_json::json!({
            "id": Uuid::new_v4(), "scan_id": a.scan.as_ref().unwrap().id, "url": format!("https://example.test/{size}.js"),
            "kind": "java_script", "content_type": "application/javascript", "status": 200, "size": size,
            "sha256": null, "source": null, "fetched_at": a.scan.as_ref().unwrap().started_at,
        })).unwrap());
    }
    a.set_screen(Screen::Assets);
    a.view_mut().sort = 2;
    assert_eq!(a.records()[0].cells[2], "2.0 KiB");
    a.set_screen(Screen::History);
    key(&mut a, KeyCode::Char('n'));
    let Modal::Form(form) = &a.modal else {
        panic!()
    };
    assert_eq!(form.fields[0].text, "https://example.test");
}
#[tokio::test]
async fn ctrl_enter_submits_from_toggle_without_changing_its_value() {
    let mut a = app();
    a.open_form(Some("http://127.0.0.1:9/".into()));
    let Modal::Form(form) = &mut a.modal else {
        panic!()
    };
    form.focus = 4;
    form.toggles = [false; 8];
    a.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::CONTROL));
    assert!(a.scan_running);
    assert!(!a.scan_options.verify);
    a.scan_task.take().unwrap().abort();
}
#[test]
fn scan_events_continue_while_a_dialog_is_open() {
    let mut a = seeded();
    a.modal = Modal::Help { scroll: 0 };
    a.on_event(AppEvent::Scan(ScanEvent::Stage {
        scan_id: a.scan.as_ref().unwrap().id,
        stage: "parse".into(),
        message: "Reading scripts".into(),
        progress: 0.5,
    }));
    assert_eq!(a.progress, 0.5);
    assert_eq!(a.stage, "parse");
    assert!(matches!(a.modal, Modal::Help { .. }));
}
#[test]
fn refined_header_shows_sort_arrow_and_overview_counts() {
    let mut a = seeded();
    let endpoints = render(&mut a, 140, 40);
    assert!(endpoints.contains("PSCON"), "{endpoints}");
    assert!(endpoints.contains("Priority ↓"), "{endpoints}");
    assert!(endpoints.contains("JSner"), "{endpoints}");
    a.set_screen(Screen::Overview);
    let overview = render(&mut a, 140, 40);
    // stat cards must show their counts on the visible content line
    assert!(overview.contains("ASSETS"), "{overview}");
    assert!(overview.contains("ENDPOINTS"), "{overview}");
    assert!(overview.contains("SECRETS"), "{overview}");
    assert!(overview.contains("running · 0%"), "{overview}");
}
#[test]
fn refined_secrets_table_renders_risk_and_severity() {
    let mut a = seeded();
    let scan = a.scan.as_ref().unwrap();
    a.secrets.push(serde_json::from_value(serde_json::json!({
        "id": Uuid::new_v4(), "scan_id": scan.id, "asset_url": "https://example.test/app.js", "line": 1, "column": 1,
        "rule_id": "aws-key", "provider": "test", "description": "AWS key", "severity": "high", "masked_value": "AKIA***99",
        "entropy": 4.0, "is_real": null, "risk": 0.85, "validated": null, "context": "x", "discovered_at": scan.started_at,
    })).unwrap());
    a.set_screen(Screen::Secrets);
    let text = render(&mut a, 140, 40);
    assert!(text.contains("Risk ↓"), "{text}");
    assert!(text.contains("0.85"), "{text}");
    assert!(text.contains("high"), "{text}");
    assert!(text.contains("AKIA***99"), "{text}");
}
#[test]
fn refined_form_uses_field_boxes_and_resize_prompt_is_clear() {
    let mut a = app();
    a.open_form(Some("https://example.test/".into()));
    let form = render(&mut a, 140, 40);
    assert!(form.contains("Target URL"), "{form}");
    assert!(form.contains("Start scan"), "{form}");
    assert!(form.contains("Safe endpoint verification"), "{form}");
    let tiny = render(&mut a, 40, 10);
    assert!(tiny.contains("Resize terminal"), "{tiny}");
    assert!(tiny.contains("60 × 18"), "{tiny}");
}
#[test]
fn form_toggles_round_trip_through_apply_and_reopen() {
    let mut a = app();
    // Distinct pattern so order mistakes are caught.
    a.scan_options.verify = true;
    a.scan_options.decisions = false;
    a.scan_options.notify = true;
    a.scan_options.archive_enabled = false;
    a.scan_options.arquivo_enabled = true;
    a.scan_options.commoncrawl_enabled = false;
    a.scan_options.scan_pii = true;
    a.scan_options.verify_secrets = false;
    a.open_form(Some("https://example.test/".into()));
    let Modal::Form(form) = &a.modal else {
        panic!()
    };
    assert_eq!(
        form.toggles,
        [true, false, true, false, true, false, true, false]
    );
    // Flip every toggle, apply, reopen: toggles must reflect the new state.
    let next = [false, true, false, true, false, true, false, true];
    let mut scratch = a.scan_options.clone();
    form.apply_toggles(&mut scratch);
    // (form.toggles still holds the first pattern here)
    assert_eq!(
        (
            scratch.verify,
            scratch.decisions,
            scratch.notify,
            scratch.archive_enabled,
            scratch.arquivo_enabled,
            scratch.commoncrawl_enabled,
            scratch.scan_pii,
            scratch.verify_secrets
        ),
        (true, false, true, false, true, false, true, false)
    );
    let Modal::Form(form) = &mut a.modal else {
        panic!()
    };
    form.toggles = next;
    form.apply_toggles(&mut a.scan_options);
    a.open_form(Some("https://example.test/".into()));
    let Modal::Form(form) = &a.modal else {
        panic!()
    };
    assert_eq!(form.toggles, next);
}
#[test]
fn snapshot_scan_uses_config_defaults_not_form_toggles() {
    let mut a = app();
    // Operator enables the sensitive toggles in the manual form state.
    a.scan_options.archive_enabled = true;
    a.scan_options.arquivo_enabled = true;
    a.scan_options.commoncrawl_enabled = true;
    a.scan_options.verify_secrets = true;
    a.config.recon.archive_enabled = false;
    a.config.recon.arquivo_enabled = false;
    a.config.recon.commoncrawl_enabled = false;
    a.config.recon.verify_secrets = false;
    let snapshot_options = crate::engine::ScanOptions::from_config(&a.config);
    assert!(!snapshot_options.archive_enabled);
    assert!(!snapshot_options.arquivo_enabled);
    assert!(!snapshot_options.commoncrawl_enabled);
    assert!(!snapshot_options.verify_secrets);
    assert!(snapshot_options.scan_pii);
    // And the config defaults themselves are the documented ones.
    assert_eq!(a.config.recon.archive_max_snapshots, 25);
    assert_eq!(a.config.recon.max_secret_verifications, 25);
}

#[test]
fn help_title_has_explicit_contrast() {
    use ratatui::style::Color;
    let mut a = app();
    key(&mut a, KeyCode::Char('?'));
    let mut term = Terminal::new(TestBackend::new(60, 18)).unwrap();
    term.draw(|f| ui::draw(f, &mut a)).unwrap();
    let buf = term.backend().buffer();
    let x = (0..60u16).find(|&x| buf[(x, 0)].symbol() == "H").unwrap();
    assert_eq!(buf[(x, 0)].fg, Color::Rgb(79, 222, 219));
}

#[test]
fn single_line_header_keeps_the_right_edge() {
    use ratatui::style::Modifier;
    let mut a = app();
    a.target = Some(Url::parse(&format!("https://example.test/{}", "a".repeat(120))).unwrap());
    a.scan_running = true;
    a.bridge_connected = true;
    a.bridge_addr = Some("127.0.0.1:8788".parse().unwrap());
    for w in [60, 80, 100, 140] {
        let text = render(&mut a, w, 24);
        let top = text.lines().next().unwrap();
        assert!(top.starts_with(" PSCON  SCANNING"), "{top}");
        let expected = if w >= 100 {
            "JSner connected port 8788 "
        } else {
            "JSner port 8788 "
        };
        assert!(top.contains('…') && top.ends_with(expected), "{top}");
    }
    let mut term = Terminal::new(TestBackend::new(60, 18)).unwrap();
    term.draw(|f| ui::draw(f, &mut a)).unwrap();
    assert!(
        !term.backend().buffer()[(8, 0)]
            .modifier
            .contains(Modifier::RAPID_BLINK)
    );
    a.bridge_connected = false;
    a.bridge_status = "listening on 127.0.0.1:8787".into();
    a.bridge_addr = Some("127.0.0.1:8787".parse().unwrap());
    assert!(
        render(&mut a, 60, 18)
            .lines()
            .next()
            .unwrap()
            .ends_with("JSner port 8787 ")
    );
    assert!(
        render(&mut a, 100, 18)
            .lines()
            .next()
            .unwrap()
            .contains("127.0.0.1:8787")
    );
}

#[test]
fn fallback_bridge_port_is_visible_in_header_and_status() {
    let mut a = app();
    let bridge = BridgeHandle {
        addr: "127.0.0.1:8788".parse().unwrap(),
        fallback_from: Some(8787),
        token: "test".into(),
        events: EventBus::new(8),
        connected: Arc::new(AtomicBool::new(false)),
    };

    a.attach_bridge(&bridge);

    assert_eq!(a.status, "Bridge port 8787 was in use; using 8788");
    let narrow = render(&mut a, 60, 18);
    assert!(narrow.contains("JSner port 8788 "), "{narrow}");
    assert!(
        narrow.contains("Bridge port 8787 was in use; using 8788"),
        "{narrow}"
    );
    let wide = render(&mut a, 100, 18);
    assert!(
        wide.contains("JSner listening on 127.0.0.1:8788 "),
        "{wide}"
    );

    a.bridge_connected = true;
    let connected = render(&mut a, 60, 18);
    assert!(connected.contains("JSner port 8788 "), "{connected}");
}

#[test]
fn navigation_marks_the_current_destination_without_clipping() {
    let mut a = app();
    assert!(
        render(&mut a, 60, 18)
            .lines()
            .nth(1)
            .unwrap()
            .contains("[h Home]")
    );
    key(&mut a, KeyCode::Char('H'));
    assert!(
        render(&mut a, 60, 18)
            .lines()
            .nth(1)
            .unwrap()
            .contains("[H Recent scans]")
    );
    key(&mut a, KeyCode::Char('6'));
    for w in [60, 79] {
        let t = render(&mut a, w, 18);
        let nav = t.lines().nth(1).unwrap();
        assert!(nav.contains("6/6  Report") && nav.contains("Shift+Tab back"));
    }
    for w in [80, 99, 100, 140] {
        let t = render(&mut a, w, 18);
        let nav = t.lines().nth(1).unwrap();
        assert!(nav.contains("1 Overview") && nav.contains("[6 Report]"));
    }
    for &screen in &Screen::ALL[..6] {
        key(&mut a, KeyCode::Tab);
        let text = render(&mut a, 80, 18);
        let nav = text.lines().nth(1).unwrap();
        assert_eq!(nav.matches('[').count(), 1);
        for (i, &tab) in Screen::ALL[..6].iter().enumerate() {
            let label = format!("{} {}", i + 1, tab.title());
            assert!(nav.contains(&label));
            assert_eq!(nav.contains(&format!("[{label}]")), screen == tab);
        }
    }
    key(&mut a, KeyCode::Tab);
    assert!(
        render(&mut a, 80, 18)
            .lines()
            .nth(1)
            .unwrap()
            .contains("[1 Overview]")
    );
}

#[test]
fn shortcut_groups_are_whole_and_contextual() {
    let mut a = seeded();
    let narrow = render(&mut a, 60, 18);
    let row = narrow
        .lines()
        .find(|l| l.contains("Enter details"))
        .unwrap();
    assert_eq!(
        row.trim_end(),
        "  ↑↓ move  Enter details  / search  o sort  ? help  q quit"
    );
    let wide = render(&mut a, 80, 24);
    assert!(wide.lines().any(|l| l.contains("q quit  Ctrl+P commands")));
    key(&mut a, KeyCode::Char('H'));
    a.scan_running = true;
    let history = render(&mut a, 80, 24);
    assert!(!history.lines().any(|l| l.contains("Enter open")));
    key(&mut a, KeyCode::Char('6'));
    assert!(
        !render(&mut a, 80, 24)
            .lines()
            .any(|l| l.contains("q quit") && l.contains("e export"))
    );
}

#[test]
fn table_shortcuts_keep_their_columns_when_rows_arrive() {
    let mut a = seeded();
    let records = std::mem::take(&mut a.endpoints);
    a.reconcile_selection();
    let empty = render(&mut a, 80, 18);
    a.endpoints = records;
    a.reconcile_selection();
    let populated = render(&mut a, 80, 18);
    let hints = |s: &str| {
        s.lines()
            .last()
            .unwrap()
            .chars()
            .skip_while(|&c| c != '/')
            .collect::<String>()
    };
    assert!(!empty.contains("Enter details"));
    assert!(populated.contains("Enter details"));
    assert_eq!(hints(&empty), hints(&populated));
}

#[test]
fn search_uses_the_last_row_and_preserves_body_and_status() {
    let mut a = seeded();
    a.status = "Test status".into();
    let initial = render(&mut a, 60, 18);
    assert!(initial.lines().nth(2).unwrap().contains("Endpoints"));
    assert!(initial.lines().nth(16).unwrap().contains("Test status"));
    key(&mut a, KeyCode::Char('/'));
    a.on_paste("界é");
    let mut term = Terminal::new(TestBackend::new(60, 18)).unwrap();
    term.draw(|f| ui::draw(f, &mut a)).unwrap();
    let pos = term.get_cursor_position().unwrap();
    assert_eq!((pos.x, pos.y), (7, 17));
    a.on_paste(&"界".repeat(80));
    let text = render(&mut a, 60, 18);
    assert!(text.lines().nth(16).unwrap().contains("Test status"));
    assert!(
        text.lines()
            .last()
            .unwrap()
            .ends_with("Enter apply  Esc restore")
    );
    assert!(
        render(&mut a, 80, 24)
            .lines()
            .last()
            .unwrap()
            .ends_with("Ctrl+U clear")
    );
    key(&mut a, KeyCode::Esc);
    assert_eq!(render(&mut a, 60, 18), initial);
    key(&mut a, KeyCode::Char('?'));
    assert!(!render(&mut a, 140, 45).contains("Enter details"));
}

#[test]
fn home_shows_the_whole_menu_and_the_latest_region() {
    let mut a = app();
    for (w, h) in [(60, 18), (80, 24), (99, 24), (100, 18), (140, 45)] {
        let text = render(&mut a, w, h);
        assert!(
            text.contains("› New scan             s    Enter a URL"),
            "{text}"
        );
        assert!(text.contains("LATEST SCAN") && text.contains("No saved scans yet."));
        let top = text.lines().find(|s| s.contains("START HERE")).unwrap();
        assert_eq!(top.contains("LATEST SCAN"), w >= 100);
        assert_eq!(text.contains("____  ____"), h >= 24);
    }
    key(&mut a, KeyCode::Down);
    assert!(render(&mut a, 60, 18).contains("› Recent scans"));
    key(&mut a, KeyCode::Enter);
    assert_eq!(a.screen, Screen::History);
}

#[test]
fn home_does_not_advertise_enter_as_a_resume_shortcut() {
    let mut a = seeded();
    a.refresh_history();
    a.history[0].target = format!("https://example.test/{}", "x".repeat(100));
    a.history[0].summary.endpoints = 123;
    a.history[0].summary.secrets = 12;
    a.history[0].summary.assets = 123;
    a.bridge_connected = true;
    key(&mut a, KeyCode::Char('h'));
    let text = render(&mut a, 100, 24);
    assert!(
        text.lines()
            .any(|s| s.contains("example.test") && s.contains('…'))
    );
    assert!(text.contains("Connected: snapshots start scans."));
    assert!(
        text.contains("123 endpoints")
            && text.contains("12 secrets")
            && text.contains("123 assets")
    );
    assert!(!text.contains("Enter to open"));
    key(&mut a, KeyCode::Enter);
    assert!(matches!(a.modal, Modal::Form(_)));
    key(&mut a, KeyCode::Esc);
    assert!(!a.scan_running);
}

#[test]
fn overview_has_aligned_counts_and_one_progress_row() {
    let mut a = seeded();
    key(&mut a, KeyCode::Char('1'));
    for w in [60, 80, 109, 110, 140] {
        let text = render(&mut a, w, 18);
        let lines: Vec<_> = text.lines().collect();
        assert!(lines[2].contains("ASSETS") && lines[2].contains("DECISIONS"));
        assert!(lines[2].contains("SECRETS/PII"));
        assert!(!lines[2].contains('╭'));
        assert_eq!(
            lines[3].split_whitespace().collect::<Vec<_>>(),
            ["0", "2", "0", "0", "0"]
        );
        assert!(lines[4].contains("running · 0%"));
        assert!(lines[5].contains("Overview") && text.contains("users"));
    }
    a.stage = "x".repeat(100);
    for (progress, pct) in [(f32::NAN, "0%"), (-1.0, "0%"), (0.5, "50%"), (1.5, "100%")] {
        a.progress = progress;
        assert!(
            render(&mut a, 60, 18)
                .lines()
                .nth(4)
                .unwrap()
                .contains(&format!("… · {pct}"))
        );
    }
}

#[test]
fn empty_messages_follow_the_actual_escape_action() {
    let mut a = app();
    key(&mut a, KeyCode::Char('H'));
    assert!(render(&mut a, 60, 18).contains("No saved scans yet."));
    let mut a = seeded();
    key(&mut a, KeyCode::Char('/'));
    a.on_paste("never-matches");
    let editing = render(&mut a, 60, 18);
    assert!(editing.contains("Esc restores the previous filter."));
    assert!(!editing.contains("Esc clears this filter."));
    key(&mut a, KeyCode::Enter);
    assert!(render(&mut a, 60, 18).contains("Esc clears this filter."));
    key(&mut a, KeyCode::Esc);
    assert!(render(&mut a, 60, 18).contains("users"));
}

#[test]
fn palette_down_moves_the_marker_not_the_first_row() {
    let mut a = app();
    a.on_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL));
    let before = render(&mut a, 60, 18);
    let first = before
        .lines()
        .position(|l| l.contains("› New scan"))
        .unwrap();
    key(&mut a, KeyCode::Down);
    let after = render(&mut a, 60, 18);
    assert!(after.lines().nth(first).unwrap().contains("New scan"));
    assert!(
        after
            .lines()
            .nth(first + 1)
            .unwrap()
            .contains("› Recent scans")
    );
    for _ in 0..20 {
        key(&mut a, KeyCode::Down);
    }
    let last = render(&mut a, 60, 18);
    assert!(last.contains("› Quit") && last.contains("Help and shortcuts"));
    let last_row = last.lines().position(|l| l.contains("› Quit")).unwrap();
    key(&mut a, KeyCode::Up);
    let up = render(&mut a, 60, 18);
    assert!(
        up.lines()
            .nth(last_row - 1)
            .unwrap()
            .contains("› Help and shortcuts")
    );
    assert!(up.lines().nth(last_row).unwrap().contains("Quit"));
    a.on_paste("no such command");
    key(&mut a, KeyCode::Enter);
    assert!(render(&mut a, 60, 18).contains("No matching commands"));
    assert!(!a.should_quit);
}

#[test]
fn validation_does_not_push_the_controls_down() {
    let mut a = app();
    key(&mut a, KeyCode::Char('s'));
    for h in [18, 19, 20, 26, 27, 30, 36] {
        let Modal::Form(form) = &mut a.modal else {
            panic!()
        };
        form.errors = Default::default();
        let before = render(&mut a, 60, h);
        let Modal::Form(form) = &mut a.modal else {
            panic!()
        };
        form.fields = std::array::from_fn(|_| Input::new("invalid"));
        assert!(!form.validate());
        let after = render(&mut a, 60, h);
        assert!(after.contains("Target URL: Enter a full"));
        for label in ["Safe endpoint verification", "Start scan", "Esc cancel"] {
            let row = |t: &str| t.lines().position(|l| l.contains(label)).unwrap();
            assert_eq!(row(&before), row(&after), "{label} at height {h}");
        }
    }
    key(&mut a, KeyCode::Tab);
    assert!(render(&mut a, 60, 18).contains("Crawl depth: Use a non-negative"));
    key(&mut a, KeyCode::Esc);
    assert!(a.target.is_none() && !a.scan_running);
}

#[test]
fn all_form_fields_stay_visible_through_the_tab_cycle() {
    let mut a = app();
    a.open_form(Some("https://example.test/".into()));
    for focus in 0..13 {
        for (w, h) in [(60, 18), (60, 19), (60, 20), (80, 24), (140, 45)] {
            let t = render(&mut a, w, h);
            for label in [
                "Target URL",
                "https://example.test/",
                "Depth",
                "Pages",
                "Assets",
                "Start scan",
                "Esc cancel",
            ] {
                assert!(t.contains(label), "{focus} {w}×{h}: {label}\n{t}");
            }
            if focus < 4 {
                let name = ["Target URL", "Depth", "Pages", "Assets"][focus];
                assert!(t.contains(&format!("› {name}")), "{t}");
                assert!(t.contains("Ctrl+U clear"));
            } else if focus < 12 {
                assert!(t.contains("Space toggle") && (t.contains("› ▢") || t.contains("› ▣")));
                let first = t
                    .lines()
                    .position(|l| l.contains("Safe endpoint verification"))
                    .unwrap();
                let current = t.lines().nth(first + focus - 4).unwrap();
                assert!(
                    current.contains("› ▢") || current.contains("› ▣"),
                    "{current}"
                );
            } else {
                assert!(t.contains("Enter start") && t.contains("› Start scan"));
            }
        }
        key(&mut a, KeyCode::Tab);
    }
    assert!(matches!(&a.modal, Modal::Form(f) if f.focus == 0));
}

#[test]
fn blurred_fields_use_the_full_width_and_keep_the_prefix() {
    let mut a = app();
    let prefix = "https://example.test/";
    let exact = format!("{prefix}{}", "x".repeat(54 - prefix.len()));
    a.open_form(Some(exact.clone()));
    key(&mut a, KeyCode::Tab);
    assert!(render(&mut a, 60, 18).contains(&exact));
    key(&mut a, KeyCode::BackTab);
    a.on_paste("extra");
    key(&mut a, KeyCode::Tab);
    assert!(
        render(&mut a, 60, 18)
            .lines()
            .any(|line| line.contains(prefix) && line.contains('…'))
    );
    for i in 1..4 {
        a.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        a.on_paste("123");
        for h in [18, 20] {
            let mut term = Terminal::new(TestBackend::new(60, h)).unwrap();
            term.draw(|f| ui::draw(f, &mut a)).unwrap();
            let pos = term.get_cursor_position().unwrap();
            assert_eq!(pos.y, if h == 18 { 4 } else { 5 });
            let buf = term.backend().buffer();
            let value: String = (pos.x - 3..pos.x)
                .map(|x| buf[(x, pos.y)].symbol())
                .collect();
            assert_eq!(value, "123");
            assert_eq!((pos.x - 2) / 19, i - 1);
        }
        key(&mut a, KeyCode::Tab);
    }
}

#[test]
fn detail_tail_survives_a_real_backend_resize() {
    let mut a = seeded();
    let id = a.selected_record();
    a.modal = Modal::Details {
        title: "Notes".into(),
        body: format!("Note: {}END", "界".repeat(30)),
        scroll: 0,
    };
    let mut term = Terminal::new(TestBackend::new(140, 45)).unwrap();
    for (w, h) in [(140, 45), (59, 18), (60, 17), (60, 18), (80, 24), (140, 45)] {
        term.backend_mut().resize(w, h);
        term.draw(|f| ui::draw(f, &mut a)).unwrap();
        let buf = term.backend().buffer();
        let needle = if w < 60 || h < 18 {
            "Resize terminal"
        } else {
            "END"
        };
        assert!(
            (0..h).any(|y| (0..w)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
                .contains(needle)),
            "missing {needle} at {w}×{h}"
        );
        assert!(matches!(a.modal, Modal::Details { .. }));
    }
    key(&mut a, KeyCode::Esc);
    assert_eq!(a.selected_record(), id);
}

#[test]
fn report_advertises_export_once_and_only_when_available() {
    let mut empty = app();
    key(&mut empty, KeyCode::Char('6'));
    assert!(!render(&mut empty, 80, 24).contains("e export"));
    let mut a = seeded();
    key(&mut a, KeyCode::Char('6'));
    let ready = render(&mut a, 60, 18);
    assert_eq!(ready.matches("e export").count(), 1);
    for kind in ["JSON", "Markdown", "HTML", "SARIF"] {
        assert!(ready.contains(kind));
    }
    a.scan_running = true;
    let busy = render(&mut a, 60, 18);
    assert!(!busy.contains("e export") && !busy.contains("regenerate all four"));
    assert!(busy.contains("Available after completion."));
}

#[tokio::test]
async fn report_keeps_filenames_visible_and_hides_export_while_writing() {
    let mut a = seeded();
    a.config.general.data_dir = Some(std::path::PathBuf::from("long-directory/".repeat(10)));
    key(&mut a, KeyCode::Char('6'));
    a.export = Some(tokio::spawn(std::future::pending()));
    let text = render(&mut a, 60, 18);
    a.export.take().unwrap().abort();
    assert!(text.contains("Writing reports…") && !text.contains("e export"));
    for file in ["report.json", "report.md", "report.html", "report.sarif"] {
        assert!(text.contains(file), "{file} missing: {text}");
    }
}

use super::*;
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, Gauge, Paragraph, Row, Table, TableState, Tabs,
        Wrap,
    },
};
use unicode_width::UnicodeWidthChar;

/// Theme — refined navy/cyan identity. Semantic colours are kept for status and risk only;
/// everything else derives from TEXT → MUTED → FAINT so hierarchy reads at a glance.
const BG: Color = Color::Rgb(11, 17, 27);
const PANEL: Color = Color::Rgb(17, 26, 40);
const PANEL_RAISED: Color = Color::Rgb(23, 35, 53);
const LINE: Color = Color::Rgb(42, 60, 82);
const LINE_SOFT: Color = Color::Rgb(29, 42, 60);
const TEXT: Color = Color::Rgb(226, 235, 245);
const MUTED: Color = Color::Rgb(148, 166, 188);
const FAINT: Color = Color::Rgb(102, 120, 142);
const CYAN: Color = Color::Rgb(79, 222, 219);
const CYAN_DIM: Color = Color::Rgb(45, 145, 150);
const SELECTED: Color = Color::Rgb(16, 52, 71);
const SELECTED_TEXT: Color = Color::Rgb(160, 240, 238);
const AMBER: Color = Color::Rgb(249, 196, 94);
const RED: Color = Color::Rgb(251, 115, 140);
const GREEN: Color = Color::Rgb(110, 223, 160);
const VIOLET: Color = Color::Rgb(178, 161, 255);

const LOGO: &str = r" ____  ____   ____ ___  _   _
|  _ \/ ___| / ___/ _ \| \ | |
| |_) \___ \| |  | | | |  \| |
|  __/ ___) | |__| |_| | |\  |
|_|   |____/ \____\___/|_| \_|";

fn block(title: impl Into<String>) -> Block<'static> {
    Block::default()
        .title(format!(" {} ", title.into()))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(LINE))
        .style(Style::default().fg(TEXT).bg(PANEL))
}

fn header_block() -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(CYAN_DIM))
        .style(Style::default().fg(TEXT).bg(PANEL_RAISED))
}

fn accent() -> Style {
    Style::default().fg(CYAN).add_modifier(Modifier::BOLD)
}

fn muted() -> Style {
    Style::default().fg(MUTED)
}

fn faint() -> Style {
    Style::default().fg(FAINT)
}

fn label_style() -> Style {
    Style::default().fg(MUTED).add_modifier(Modifier::BOLD)
}

fn selected_style() -> Style {
    Style::default()
        .fg(SELECTED_TEXT)
        .bg(SELECTED)
        .add_modifier(Modifier::BOLD)
}

fn risk_fg(value: f32) -> Color {
    if value >= 0.8 {
        RED
    } else if value >= 0.5 {
        AMBER
    } else if value > 0.0 {
        MUTED
    } else {
        FAINT
    }
}

fn risk(value: f32) -> Style {
    Style::default().fg(risk_fg(value))
}

fn severity_style(severity: &str) -> Style {
    match severity.to_lowercase().as_str() {
        "critical" | "high" => Style::default().fg(RED).add_modifier(Modifier::BOLD),
        "medium" => Style::default().fg(AMBER),
        "low" => Style::default().fg(GREEN),
        _ => Style::default().fg(MUTED),
    }
}

fn status_style(status: &str, running: bool) -> Style {
    if running {
        return Style::default()
            .fg(CYAN)
            .add_modifier(Modifier::BOLD | Modifier::RAPID_BLINK);
    }
    match status.to_lowercase().as_str() {
        "completed" | "success" | "ok" => Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        "failed" | "error" => Style::default().fg(RED).add_modifier(Modifier::BOLD),
        "running" => Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        _ => Style::default().fg(MUTED),
    }
}

fn rows(area: Rect, sizes: impl IntoIterator<Item = Constraint>) -> std::rc::Rc<[Rect]> {
    Layout::default()
        .direction(Direction::Vertical)
        .constraints(sizes)
        .split(area)
}

fn cols(area: Rect, sizes: impl IntoIterator<Item = Constraint>) -> std::rc::Rc<[Rect]> {
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints(sizes)
        .split(area)
}

fn inset(area: Rect, x: u16, y: u16) -> Rect {
    Rect {
        x: area.x + x.min(area.width),
        y: area.y + y.min(area.height),
        width: area.width.saturating_sub(x * 2),
        height: area.height.saturating_sub(y * 2),
    }
}

fn popup(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

fn truncate(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let mut buf = String::new();
    let mut used = 0usize;
    for c in text.chars() {
        let w = c.width().unwrap_or(0);
        if used + w > width {
            break;
        }
        buf.push(c);
        used += w;
    }
    if used < unicode_width::UnicodeWidthStr::width(text) && width >= 1 {
        // leave the last cell for an ellipsis when we actually truncated
        let mut out = String::new();
        let mut u = 0usize;
        for c in buf.chars() {
            let w = c.width().unwrap_or(0);
            if u + w >= width {
                break;
            }
            out.push(c);
            u += w;
        }
        out.push('…');
        out
    } else {
        buf
    }
}

// Top-level draw ---------------------------------------------------------------

pub(super) fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    frame.render_widget(
        Block::default().style(Style::default().bg(BG).fg(TEXT)),
        area,
    );
    if area.width < 60 || area.height < 18 {
        let lines = vec![
            Line::from(Span::styled("PSCON", accent())),
            Line::from(""),
            Line::from(Span::styled(
                format!(
                    "Resize terminal · currently {}×{}.",
                    area.width, area.height
                ),
                muted(),
            )),
            Line::from(Span::styled("Minimum size is 60 × 18.", muted())),
            Line::from(""),
            Line::from(vec![
                Span::styled(
                    "Ctrl+C",
                    Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                ),
                Span::styled(" exit", muted()),
            ]),
        ];
        frame.render_widget(
            Paragraph::new(lines)
                .alignment(Alignment::Center)
                .wrap(Wrap { trim: true }),
            inset(area, 1, 2),
        );
        return;
    }

    let layout = rows(
        area,
        [
            Constraint::Length(3), // header
            Constraint::Length(2), // tabs / breadcrumb
            Constraint::Min(1),    // body
            Constraint::Length(3), // footer (status + 2 hint lines)
        ],
    );

    draw_header(frame, app, layout[0]);
    draw_tabs(frame, app, layout[1]);
    match app.screen {
        Screen::Home => home(frame, app, layout[2]),
        Screen::Overview => overview(frame, app, layout[2]),
        Screen::Report => report(frame, app, layout[2]),
        _ => table(frame, app, layout[2]),
    }
    draw_footer(frame, app, layout[3]);
    modal(frame, app, area);
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let state = if app.scan_running {
        "SCANNING"
    } else if app.scan.is_some() {
        "READY"
    } else {
        "IDLE"
    };
    let state_style = if app.scan_running {
        Style::default()
            .fg(BG)
            .bg(CYAN)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(if app.scan.is_some() { GREEN } else { MUTED })
            .add_modifier(Modifier::BOLD)
    };
    let target = target_label(app);
    let bridge_label = if app.bridge_connected {
        "JSner ● connected".to_string()
    } else if app.bridge_status.is_empty() || app.bridge_status == "bridge unavailable" {
        "JSner ○ offline".to_string()
    } else {
        format!("JSner ○ {}", truncate(&app.bridge_status, 28))
    };
    let bridge_style = if app.bridge_connected {
        Style::default().fg(GREEN)
    } else {
        muted()
    };

    let inner = inset(area, 1, 1);
    let cols_row = cols(
        inner,
        [
            Constraint::Length(7),  // brand
            Constraint::Length(13), // state chip
            Constraint::Min(0),     // target
            Constraint::Length(30), // bridge
        ],
    );
    let line = Line::from(vec![
        Span::styled(" PSCON ", accent()),
        Span::styled(format!(" {state:<10}"), state_style),
        Span::styled("  ", muted()),
        Span::styled(
            truncate(&target, cols_row[2].width as usize),
            Style::default().fg(TEXT),
        ),
        Span::styled("   ", muted()),
        Span::styled(bridge_label, bridge_style),
    ]);
    frame.render_widget(Paragraph::new(line).block(header_block()), area);
}

fn target_label(app: &App) -> String {
    if app.scan_running {
        app.target
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "Browser-assisted recon".into())
    } else {
        app.scan
            .as_ref()
            .map(|s| s.target.clone())
            .or_else(|| app.target.as_ref().map(ToString::to_string))
            .unwrap_or_else(|| "Browser-assisted recon".into())
    }
}

fn draw_tabs(frame: &mut Frame, app: &App, area: Rect) {
    match app.screen {
        Screen::Home => {
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled("  Home", accent().bg(SELECTED)),
                    Span::styled("    ", muted()),
                    Span::styled("Recent scans", muted()),
                    Span::styled("   ", muted()),
                    Span::styled("Ctrl+P", Style::default().fg(CYAN)),
                    Span::styled(" commands", muted()),
                ])),
                area,
            );
        }
        Screen::History => {
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled("  Home", muted()),
                    Span::styled("    ", muted()),
                    Span::styled("Recent scans", accent().bg(SELECTED)),
                    Span::styled("   ", muted()),
                    Span::styled("Ctrl+P", Style::default().fg(CYAN)),
                    Span::styled(" commands", muted()),
                ])),
                area,
            );
        }
        _ => {
            if area.width < 100 {
                frame.render_widget(
                    Paragraph::new(Line::from(vec![
                        Span::styled(format!("  {}/6  ", app.screen.index().min(5) + 1), accent()),
                        Span::styled(app.screen.title().to_string(), accent().bg(SELECTED)),
                        Span::styled(format!("   ·   {}", tab_hint(app)), muted()),
                    ])),
                    area,
                );
            } else {
                let titles: Vec<_> = Screen::ALL[..6]
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        let label = format!(" {} {} ", i + 1, s.title());
                        if s.index() == app.screen.index() {
                            Line::from(Span::styled(label, accent().bg(SELECTED)))
                        } else {
                            Line::from(Span::styled(label, muted()))
                        }
                    })
                    .collect();
                frame.render_widget(
                    Tabs::new(titles)
                        .select(app.screen.index().min(5))
                        .style(muted())
                        .highlight_style(accent().bg(SELECTED))
                        .divider(" │ "),
                    area,
                );
            }
        }
    }
}

fn tab_hint(app: &App) -> String {
    match app.screen {
        Screen::Overview => "Tab next · / search · Enter details".into(),
        Screen::Endpoints => "Tab next · / search · Enter details".into(),
        Screen::Secrets => "Tab next · / search · Enter details".into(),
        Screen::Assets => "Tab next · / search · Enter details".into(),
        Screen::Decisions => "Tab next · / search · Enter details".into(),
        Screen::Report => "e export · s new scan · h home".into(),
        Screen::Home | Screen::History => "Enter open · s new scan".into(),
    }
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    let foot = rows(
        area,
        [
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ],
    );
    // status line
    let is_error = app.status.to_lowercase().contains("fail")
        || app.status.to_lowercase().contains("error")
        || app.status.to_lowercase().contains("could not");
    let status_style = if is_error {
        Style::default().fg(RED).add_modifier(Modifier::BOLD)
    } else {
        muted()
    };
    let status_prefix = if is_error { "✗ " } else { "• " };
    let status_text = format!("{}{}", status_prefix, app.status);
    frame.render_widget(
        Paragraph::new(truncate(&status_text, area.width as usize)).style(status_style),
        foot[0],
    );

    if let Some(search) = &app.search {
        let line = Line::from(vec![Span::styled("  /  ", accent()), Span::raw("")]);
        frame.render_widget(Paragraph::new(line), foot[1]);
        input(
            frame,
            search,
            Rect::new(foot[1].x + 4, foot[1].y, foot[1].width.saturating_sub(4), 1),
            true,
        );
        frame.render_widget(
            Paragraph::new("Enter apply · Esc restore · Ctrl+U clear").style(faint()),
            foot[2],
        );
    } else {
        fn flatten(lines: Vec<Line<'static>>) -> Line<'static> {
            let mut spans: Vec<Span<'static>> = Vec::new();
            for l in lines {
                spans.extend(l.spans);
            }
            Line::from(spans)
        }
        let hints: Vec<Line<'static>> = match app.screen {
            Screen::Home => vec![
                hint_span("↑↓", "choose"),
                hint_span("Enter", "open"),
                hint_span("s", "new scan"),
                hint_span("H", "history"),
                hint_span("?", "help"),
                hint_span("q", "quit"),
            ],
            Screen::Report => vec![
                hint_span("e", "export"),
                hint_span("s", "new scan"),
                hint_span("h", "home"),
                hint_span("Ctrl+P", "commands"),
                hint_span("q", "quit"),
            ],
            Screen::History => vec![
                hint_span("Enter", "open"),
                hint_span("n", "scan target"),
                hint_span("/", "search"),
                hint_span("o", "sort"),
                hint_span("O", "reverse"),
                hint_span("r", "refresh"),
            ],
            _ => vec![
                hint_span("Enter", "details"),
                hint_span("/", "search"),
                hint_span("o", "sort"),
                hint_span("O", "reverse"),
                hint_span("s", "new scan"),
                hint_span("e", "export"),
                hint_span("?", "help"),
            ],
        };
        frame.render_widget(Paragraph::new(flatten(hints)), foot[1]);
        let nav: Vec<Line<'static>> = vec![
            hint_span("1–6", "views"),
            hint_span("Tab", "next"),
            hint_span("h", "home"),
            hint_span("H", "history"),
            hint_span("Ctrl+P", "commands"),
        ];
        frame.render_widget(Paragraph::new(flatten(nav)).style(faint()), foot[2]);
    }
}

fn hint_span(key: &str, action: &str) -> Line<'static> {
    Line::from(vec![
        Span::raw("  "),
        Span::styled(
            key.to_string(),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!(" {action}"), muted()),
    ])
}

// Home -------------------------------------------------------------------------

fn home(frame: &mut Frame, app: &App, area: Rect) {
    let compact = area.height < 14;
    let content = inset(area, if area.width >= 100 { 4 } else { 1 }, 0);
    let sections = rows(
        content,
        [
            Constraint::Length(if compact {
                2
            } else if area.height < 20 {
                6
            } else {
                7
            }),
            Constraint::Min(6),
            Constraint::Length(if compact { 0 } else { 3 }),
        ],
    );

    // logo + tagline
    if compact {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("PSCON", accent()),
                Span::styled("  Browser-assisted reconnaissance", muted()),
            ])),
            sections[0],
        );
    } else {
        let mut lines: Vec<Line> = LOGO
            .lines()
            .map(|l| Line::from(Span::styled(l.to_string(), accent())))
            .collect();
        lines.push(Line::from(Span::styled(
            "Browser-assisted reconnaissance console",
            muted(),
        )));
        frame.render_widget(Paragraph::new(lines), sections[0]);
    }

    let panes = if area.width >= 100 {
        cols(
            sections[1],
            [Constraint::Percentage(42), Constraint::Percentage(58)],
        )
    } else {
        rows(
            sections[1],
            [
                Constraint::Min(6),
                Constraint::Length(if area.height < 22 { 0 } else { 5 }),
            ],
        )
    };

    // action menu with short descriptions
    let actions = [
        ("New scan", "enter a target URL", "s"),
        ("Recent scans", "open a saved scan", "H"),
        ("Resume latest scan", "continue where you left off", "Enter"),
        ("Help and shortcuts", "keys and workflow", "?"),
    ];
    let menu: Vec<Line> = actions
        .iter()
        .enumerate()
        .map(|(i, (label, desc, key))| {
            let selected = app.home_selected == i;
            let marker = if selected { "›" } else { " " };
            let label_style = if selected {
                Style::default()
                    .fg(SELECTED_TEXT)
                    .bg(SELECTED)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT)
            };
            let desc_style = if selected {
                Style::default().fg(SELECTED_TEXT).bg(SELECTED)
            } else {
                faint()
            };
            Line::from(vec![
                Span::styled(format!(" {marker} "), label_style),
                Span::styled(format!("{label:<22}"), label_style),
                Span::styled(format!("{desc:<28}"), desc_style),
                Span::styled(
                    format!("  {key}"),
                    if selected { accent() } else { faint() },
                ),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(menu).block(block("START HERE")), panes[0]);

    // latest scan / status panel
    let latest_lines = latest_scan_lines(app);
    frame.render_widget(
        Paragraph::new(latest_lines).block(block("LATEST SCAN")),
        panes[1],
    );

    if sections[2].height > 0 {
        let connected = app.bridge_connected;
        let body = if connected {
            vec![Line::from(vec![
                Span::styled(
                    "● JSner connected — snapshots start scans automatically.  ",
                    Style::default().fg(GREEN),
                ),
                Span::styled("Press s for a manual target.", muted()),
            ])]
        } else {
            vec![Line::from(vec![
                Span::styled("○ JSner offline  ", muted()),
                Span::styled(
                    "Connect the browser extension to send snapshots, or press ",
                    muted(),
                ),
                Span::styled("s", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" to enter a target URL.", muted()),
            ])]
        };
        frame.render_widget(
            Paragraph::new(body).block(block("GET CONNECTED")),
            sections[2],
        );
    }
}

fn latest_scan_lines(app: &App) -> Vec<Line<'static>> {
    match app.history.first() {
        None => vec![
            Line::from(Span::styled("No saved scans yet.", muted())),
            Line::from(Span::styled(
                "Enter a target to build your first asset inventory.",
                faint(),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled("s", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
                Span::styled("  new scan", muted()),
                Span::styled(
                    "    H",
                    Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                ),
                Span::styled("  history", muted()),
            ]),
        ],
        Some(s) => {
            let status = s.status.as_str();
            vec![
                Line::from(Span::styled(
                    truncate(&s.target, 60),
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
                )),
                Line::from(vec![
                    Span::styled(format!("{status:<12}"), status_style(status, false)),
                    Span::styled(
                        s.started_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                        faint(),
                    ),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled(
                        format!("{} endpoints", s.summary.endpoints),
                        Style::default().fg(CYAN),
                    ),
                    Span::styled("   ·   ", faint()),
                    Span::styled(
                        format!("{} secrets", s.summary.secrets),
                        if s.summary.secrets > 0 {
                            Style::default().fg(RED).add_modifier(Modifier::BOLD)
                        } else {
                            muted()
                        },
                    ),
                    Span::styled("   ·   ", faint()),
                    Span::styled(format!("{} assets", s.summary.assets), muted()),
                ]),
                Line::from(Span::styled("Enter to open · H for all scans", faint())),
            ]
        }
    }
}

// Overview ---------------------------------------------------------------------

fn overview(frame: &mut Frame, app: &mut App, area: Rect) {
    let compact = area.height < 15;
    let parts = rows(
        area,
        [
            Constraint::Length(if compact { 1 } else { 3 }),
            Constraint::Length(if compact { 1 } else { 3 }),
            Constraint::Min(1),
        ],
    );
    if compact {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" Assets ", accent()),
                Span::raw(app.assets.len().to_string()),
                Span::styled("  Endpoints ", accent()),
                Span::raw(app.endpoints.len().to_string()),
                Span::styled(
                    "  Secrets ",
                    if app.secrets.is_empty() {
                        accent()
                    } else {
                        Style::default().fg(RED).add_modifier(Modifier::BOLD)
                    },
                ),
                Span::raw(app.secrets.len().to_string()),
                Span::styled("  Checks ", accent()),
                Span::raw(app.verifications.len().to_string()),
                Span::styled("  AI ", accent()),
                Span::raw(app.decisions.len().to_string()),
            ])),
            parts[0],
        );
    } else {
        let cards = cols(parts[0], [Constraint::Ratio(1, 5); 5]);
        let items: [(&str, usize, Style); 5] = [
            ("ASSETS", app.assets.len(), accent()),
            ("ENDPOINTS", app.endpoints.len(), accent()),
            (
                "SECRETS/PII",
                app.secrets.len(),
                if app.secrets.is_empty() {
                    accent()
                } else {
                    Style::default().fg(RED).add_modifier(Modifier::BOLD)
                },
            ),
            ("VERIFIED", app.verifications.len(), accent()),
            ("DECISIONS", app.decisions.len(), accent()),
        ];
        for (i, (title, count, value_style)) in items.into_iter().enumerate() {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    count.to_string(),
                    value_style.add_modifier(Modifier::BOLD),
                )))
                .block(block(title)),
                cards[i],
            );
        }
    }

    let pct = if app.progress.is_finite() {
        (app.progress.clamp(0., 1.) * 100.) as u32
    } else {
        0
    };
    let gauge_label = format!("{} · {}%", app.stage, pct);
    let gauge = Gauge::default()
        .gauge_style(
            Style::default()
                .fg(if app.scan_running { CYAN } else { CYAN_DIM })
                .bg(LINE_SOFT),
        )
        .ratio(if app.progress.is_finite() {
            app.progress.clamp(0., 1.) as f64
        } else {
            0.
        })
        .label(gauge_label);
    frame.render_widget(
        if compact {
            gauge
        } else {
            gauge.block(block(format!("SCAN / {}", app.stage)))
        },
        parts[1],
    );

    let panels = if area.width >= 110 {
        cols(
            parts[2],
            [Constraint::Percentage(65), Constraint::Percentage(35)],
        )
    } else {
        rows(
            parts[2],
            [
                Constraint::Min(3),
                Constraint::Length(if area.height >= 18 { 6 } else { 0 }),
            ],
        )
    };
    table(frame, app, panels[0]);
    if panels[1].height > 0 {
        let height = panels[1].height.saturating_sub(2) as usize;
        let end = app.logs.len().saturating_sub(app.log_scroll);
        let start = end.saturating_sub(height);
        let lines: Vec<Line> = app.logs[start..end]
            .iter()
            .map(|l| Line::from(Span::styled(l.clone(), muted())))
            .collect();
        frame.render_widget(
            Paragraph::new(lines).block(block("ACTIVITY / [ older  ] newer")),
            panels[1],
        );
    }
}

// Tables -----------------------------------------------------------------------

fn table(frame: &mut Frame, app: &mut App, area: Rect) {
    if area.height == 0 {
        return;
    }
    let records = app.records();
    let headers = app.screen.headers();
    let state = app.view();
    let filter = app
        .search
        .as_ref()
        .map_or(state.filter.as_str(), |i| &i.text);
    let sort_name = headers.get(state.sort).unwrap_or(&"");
    let arrow = if state.descending { "↓" } else { "↑" };
    let title = if filter.is_empty() {
        format!(
            "{} · {} results · {} {}",
            app.screen.title(),
            records.len(),
            sort_name,
            arrow
        )
    } else {
        format!(
            "{} · {} results · {} {} · filter: {}",
            app.screen.title(),
            records.len(),
            sort_name,
            arrow,
            filter
        )
    };

    if records.is_empty() {
        let (head, body) = if filter.is_empty() {
            (
                "No results yet.".to_string(),
                "Press s to start a scan, H for saved scans, or send a JSner snapshot.".to_string(),
            )
        } else {
            (
                "No matching results.".to_string(),
                "Press / to edit the filter or Esc to clear it.".to_string(),
            )
        };
        let lines = vec![
            Line::from(Span::styled(
                head,
                Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(body, muted())),
            Line::from(""),
            Line::from(vec![
                Span::styled("s", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" new scan    ", muted()),
                Span::styled("H", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" history    ", muted()),
                Span::styled("/", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" search", muted()),
            ]),
        ];
        frame.render_widget(Paragraph::new(lines).block(block(&title)), area);
        return;
    }

    let wide = area.width >= 105;
    let columns: Vec<usize> = match app.screen {
        Screen::Overview | Screen::Endpoints => {
            if wide {
                vec![0, 1, 2, 3, 4, 5]
            } else {
                vec![0, 1, 2]
            }
        }
        Screen::Secrets => {
            if wide {
                vec![0, 1, 2, 3, 4, 5, 6, 7, 8]
            } else {
                vec![0, 1, 2, 4, 8]
            }
        }
        Screen::Assets => vec![0, 1, 2, 3],
        Screen::Decisions => {
            if wide {
                vec![0, 1, 2, 3, 4, 5]
            } else {
                vec![0, 2, 3]
            }
        }
        Screen::History => {
            if wide {
                vec![0, 1, 2, 3, 4, 5]
            } else {
                vec![1, 2, 3, 4]
            }
        }
        _ => vec![],
    };
    let flexible = match app.screen {
        Screen::Assets => 3,
        Screen::Secrets if !wide => 8,
        Screen::History if !wide => 2,
        _ => 2,
    };

    // numeric / short columns get fixed widths; the flexible column absorbs the rest.
    let widths: Vec<_> = columns
        .iter()
        .map(|&i| {
            if i == flexible {
                Constraint::Min(12)
            } else {
                Constraint::Length(match (app.screen, i) {
                    (Screen::History, 0) => 21,
                    (Screen::History, 1) => 11,
                    (Screen::History, 3..=5) => 9,
                    (Screen::Secrets, 0) => 7,
                    (Screen::Secrets, 1) => 10,
                    (Screen::Secrets, 2) => 20,
                    (Screen::Secrets, 3) => 12,
                    (Screen::Secrets, 4) => 16,
                    (Screen::Secrets, 5) => 14,
                    (Screen::Secrets, 6) => 13,
                    (Screen::Secrets, 7) => 18,
                    (Screen::Decisions, 0) => 11,
                    (Screen::Decisions, 3) => 12,
                    (Screen::Decisions, 4) => 10,
                    (Screen::Decisions, 5) => 10,
                    (_, 0)
                        if matches!(
                            app.screen,
                            Screen::Overview | Screen::Endpoints | Screen::Secrets
                        ) =>
                    {
                        8
                    }
                    (_, 1) => 10,
                    _ => 11,
                })
            }
        })
        .collect();

    let header_row = Row::new(
        columns
            .iter()
            .map(|&i| {
                let name = headers[i];
                let is_sorted = i == state.sort;
                let label = if is_sorted {
                    format!("{name} {arrow}")
                } else {
                    name.to_string()
                };
                let style = if is_sorted {
                    Style::default().fg(CYAN).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(MUTED).add_modifier(Modifier::BOLD)
                };
                Cell::from(Line::from(Span::styled(label, style)))
            })
            .collect::<Vec<_>>(),
    )
    .style(Style::default().fg(MUTED).add_modifier(Modifier::BOLD))
    .bottom_margin(1);

    let table_rows: Vec<Row> = records
        .iter()
        .map(|record| {
            let cells: Vec<Cell> = columns
                .iter()
                .map(|&i| {
                    let raw = &record.cells[i];
                    let style = cell_style(app.screen, i, raw, record.risk);
                    Cell::from(Line::from(Span::styled(raw.clone(), style)))
                })
                .collect();
            Row::new(cells).style(Style::default().fg(TEXT))
        })
        .collect();

    let table = Table::new(table_rows, widths)
        .header(header_row)
        .block(block(title))
        .column_spacing(1)
        .highlight_symbol("› ")
        .row_highlight_style(selected_style());
    let mut selection = TableState::default()
        .with_offset(state.offset)
        .with_selected(Some(state.position.min(records.len() - 1)));
    frame.render_stateful_widget(table, area, &mut selection);
    app.view_mut().offset = selection.offset();
}

fn cell_style(screen: Screen, col: usize, raw: &str, risk_value: f32) -> Style {
    match screen {
        Screen::Overview | Screen::Endpoints => match col {
            0 => risk(risk_value).add_modifier(Modifier::BOLD),
            1 => Style::default().fg(VIOLET).add_modifier(Modifier::BOLD),
            3 => Style::default().fg(CYAN_DIM),
            4 => Style::default().fg(if raw == "required" { AMBER } else { MUTED }),
            _ => Style::default().fg(TEXT),
        },
        Screen::Secrets => match col {
            0 => risk(risk_value).add_modifier(Modifier::BOLD),
            1 => severity_style(raw),
            2 => Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
            4 => Style::default().fg(match raw {
                "live_credential" => RED,
                "client_safe" | "public_identifier" => GREEN,
                "pii" => AMBER,
                _ => TEXT,
            }),
            6 => Style::default().fg(match raw {
                "valid" => GREEN,
                "invalid" => MUTED,
                _ => TEXT,
            }),
            7 => Style::default().fg(AMBER),
            _ => Style::default().fg(TEXT),
        },
        Screen::Assets => match col {
            0 => Style::default().fg(CYAN_DIM).add_modifier(Modifier::BOLD),
            1 => Style::default().fg(match raw {
                "200" | "201" | "204" => GREEN,
                _ if raw.starts_with('4') || raw.starts_with('5') => RED,
                _ => MUTED,
            }),
            _ => Style::default().fg(TEXT),
        },
        Screen::Decisions => match col {
            0 => Style::default().fg(VIOLET).add_modifier(Modifier::BOLD),
            3 => Style::default().fg(CYAN),
            _ => Style::default().fg(TEXT),
        },
        Screen::History => match col {
            1 => status_style(raw, false),
            3..=5 => Style::default().fg(TEXT),
            _ => Style::default().fg(TEXT),
        },
        _ => Style::default().fg(TEXT),
    }
}

// Report -----------------------------------------------------------------------

fn report(frame: &mut Frame, app: &App, area: Rect) {
    let lines: Vec<Line> = match &app.scan {
        Some(scan) => {
            let dir = app.config.scans_dir().join(scan.id.to_string());
            let files = [
                ("JSON", dir.join("report.json")),
                ("Markdown", dir.join("report.md")),
                ("HTML", dir.join("report.html")),
                ("SARIF", dir.join("report.sarif")),
            ];
            let mut v: Vec<Line> = vec![
                Line::from(vec![
                    Span::styled("Scan  ", label_style()),
                    Span::styled(scan.id.to_string(), Style::default().fg(TEXT)),
                ]),
                Line::from(vec![
                    Span::styled("Target  ", label_style()),
                    Span::styled(scan.target.clone(), Style::default().fg(TEXT)),
                ]),
                Line::from(vec![
                    Span::styled("Status  ", label_style()),
                    Span::styled(
                        scan.status.as_str().to_string(),
                        status_style(scan.status.as_str(), false),
                    ),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled("e", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
                    Span::styled("  regenerate all four reports", muted()),
                ]),
                Line::from(""),
            ];
            for (label, path) in files {
                let exists = path.exists();
                let mark = if exists { "●" } else { "○" };
                let mark_style = if exists {
                    Style::default().fg(GREEN)
                } else {
                    faint()
                };
                v.push(Line::from(vec![
                    Span::styled(format!(" {mark} "), mark_style),
                    Span::styled(
                        format!("{label:<10}"),
                        Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(path.display().to_string(), faint()),
                ]));
            }
            if !app.export_message.is_empty() {
                let is_fail = app.export_message.to_lowercase().contains("fail");
                v.push(Line::from(""));
                v.push(Line::from(Span::styled(
                    app.export_message.clone(),
                    if is_fail {
                        Style::default().fg(RED).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(GREEN)
                    },
                )));
            }
            v
        }
        None => vec![
            Line::from(Span::styled(
                "No scan available.",
                Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                "Press s to start a scan or H to open saved results.",
                muted(),
            )),
        ],
    };
    frame.render_widget(
        Paragraph::new(lines).block(block("REPORTS / e export")),
        area,
    );
}

// Inputs -----------------------------------------------------------------------

fn input(frame: &mut Frame, value: &Input, area: Rect, focused: bool) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let (text, cursor) = value.visible(area.width);
    let style = if focused {
        Style::default().fg(TEXT).bg(PANEL_RAISED)
    } else {
        Style::default().fg(TEXT).bg(PANEL)
    };
    frame.render_widget(Paragraph::new(text).style(style), area);
    if focused {
        frame.set_cursor_position((area.x + cursor.min(area.width.saturating_sub(1)), area.y));
    }
}

fn field_block(title: &str, focused: bool) -> Block<'static> {
    let border = if focused { CYAN } else { LINE };
    Block::default()
        .title(format!(" {} ", title))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border))
        .style(Style::default().fg(TEXT).bg(PANEL))
}

/// Wrap by terminal cell width so scroll offsets and cursor placement agree with rendering.
fn wrap_lines(text: &str, width: u16) -> Vec<Line<'static>> {
    let mut result = vec![];
    for line in text.lines() {
        let mut buf = String::new();
        let mut used = 0;
        for c in line.chars().filter(|c| !c.is_control()) {
            let w = c.width().unwrap_or(0);
            if used + w > width as usize && !buf.is_empty() {
                result.push(Line::from(std::mem::take(&mut buf)));
                used = 0;
            }
            buf.push(c);
            used += w;
        }
        result.push(Line::from(buf));
    }
    result
}

// Modals -----------------------------------------------------------------------

fn modal(frame: &mut Frame, app: &mut App, area: Rect) {
    match &mut app.modal {
        Modal::None => {}
        Modal::Form(form) => {
            let outer = popup(area, 84, 36);
            frame.render_widget(Clear, outer);
            frame.render_widget(block("NEW SCAN / session settings"), outer);
            let content = inset(outer, 2, 1);
            let compact = content.height < 25;
            let indices: Vec<usize> = if compact {
                vec![if form.focus < 4 { form.focus } else { 0 }]
            } else {
                (0..4).collect()
            };
            let labels = [
                "Target URL",
                "Crawl depth",
                "Maximum pages",
                "Maximum assets",
            ];
            let mut y = content.y;
            for i in indices {
                let focused = form.focus == i;
                let field_area = Rect::new(content.x, y, content.width, 3);
                frame.render_widget(field_block(labels[i], focused), field_area);
                let inner = inset(field_area, 1, 1);
                input(frame, &form.fields[i], inner, focused);
                if !form.errors[i].is_empty() {
                    frame.render_widget(
                        Paragraph::new(Line::from(vec![
                            Span::styled(
                                "✗ ",
                                Style::default().fg(RED).add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(form.errors[i].clone(), Style::default().fg(RED)),
                        ])),
                        Rect::new(content.x + 1, y + 3, content.width.saturating_sub(1), 1),
                    );
                    y += 4;
                } else {
                    y += 3;
                }
                if !compact {
                    y += 1;
                }
            }
            // toggles as compact rows with a real checkbox feel
            let toggle_labels = [
                "Safe endpoint verification",
                "Decision providers",
                "Notifications",
                "Archive.org history (Wayback JS)",
                "Arquivo.pt history (JS)",
                "Common Crawl history (JS)",
                "PII hunting (email/phone/card/SSN/IBAN)",
                "Verify secrets live (read-only, opt-in)",
            ];
            for (i, label) in toggle_labels.iter().enumerate() {
                let focused = form.focus == i + 4;
                let on = form.toggles[i];
                let box_glyph = if on { "▣" } else { "▢" };
                let box_style = if on {
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD)
                } else {
                    faint()
                };
                let label_style = if focused {
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD)
                } else {
                    muted()
                };
                let row_area = Rect::new(content.x, y, content.width, 1);
                let marker = if focused { "›" } else { " " };
                frame.render_widget(
                    Paragraph::new(Line::from(vec![
                        Span::styled(format!("{marker} {box_glyph} "), box_style),
                        Span::styled(label.to_string(), label_style),
                        Span::styled(
                            if on { "  on" } else { "  off" },
                            if on {
                                Style::default().fg(GREEN)
                            } else {
                                faint()
                            },
                        ),
                    ]))
                    .style(if focused {
                        Style::default().bg(PANEL_RAISED)
                    } else {
                        Style::default()
                    }),
                    row_area,
                );
                y += 1;
            }
            y += 1;
            let submit_focused = form.focus == 12;
            let submit_style = if app.scan_running {
                faint()
            } else if submit_focused {
                Style::default()
                    .fg(BG)
                    .bg(CYAN)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD)
            };
            let submit_text = if app.scan_running {
                "  Scan in progress…  "
            } else {
                "  ▶  Start scan  "
            };
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    submit_text.to_string(),
                    submit_style,
                ))),
                Rect::new(content.x, y, content.width, 1),
            );
            frame.render_widget(
                Paragraph::new("Tab / Shift+Tab focus · Space toggle · Ctrl+Enter start · Esc cancel · Ctrl+U clear · HTTP/HTTPS targets")
                    .style(faint()),
                Rect::new(content.x, y + 2, content.width, 1),
            );
        }
        Modal::Palette {
            input: editor,
            selected,
        } => {
            let outer = popup(area, 72, 20);
            frame.render_widget(Clear, outer);
            frame.render_widget(block("COMMANDS / Esc close"), outer);
            let content = inset(outer, 2, 1);
            // search box
            let search_area = Rect::new(content.x, content.y, content.width, 3);
            frame.render_widget(field_block("Search", true), search_area);
            input(frame, editor, inset(search_area, 1, 1), true);
            let actions = App::palette_actions(editor);
            let visible_h = content.height.saturating_sub(5) as usize;
            // keep the selected row visible with a simple window
            let mut start = *selected;
            if visible_h > 0 {
                if start >= visible_h {
                    start = *selected + 1 - visible_h;
                }
            } else {
                start = *selected;
            }
            let lines: Vec<Line> = if actions.is_empty() {
                vec![Line::from(Span::styled("  No matching commands", faint()))]
            } else {
                actions
                    .iter()
                    .enumerate()
                    .skip(start)
                    .take(visible_h.max(1))
                    .map(|(i, a)| {
                        let is_sel = i == *selected;
                        let label = a.label();
                        if is_sel {
                            Line::from(vec![
                                Span::styled(
                                    " › ",
                                    Style::default()
                                        .fg(SELECTED_TEXT)
                                        .bg(SELECTED)
                                        .add_modifier(Modifier::BOLD),
                                ),
                                Span::styled(
                                    format!("{label:<34}"),
                                    Style::default()
                                        .fg(SELECTED_TEXT)
                                        .bg(SELECTED)
                                        .add_modifier(Modifier::BOLD),
                                ),
                            ])
                        } else {
                            Line::from(vec![Span::raw("   "), Span::styled(label, muted())])
                        }
                    })
                    .collect()
            };
            frame.render_widget(
                Paragraph::new(lines),
                Rect::new(
                    content.x,
                    content.y + 4,
                    content.width,
                    content.height.saturating_sub(5),
                ),
            );
            frame.render_widget(
                Paragraph::new("↑↓ move · Enter run · Esc close").style(faint()),
                Rect::new(
                    content.x,
                    content.y + content.height.saturating_sub(1),
                    content.width,
                    1,
                ),
            );
        }
        Modal::Details {
            title,
            body,
            scroll,
        } => {
            let outer = popup(area, 110, area.height.saturating_sub(2));
            frame.render_widget(Clear, outer);
            let content = inset(outer, 2, 1);
            let lines = styled_body_lines(body, content.width);
            *scroll = (*scroll).min(
                lines
                    .len()
                    .saturating_sub(content.height as usize)
                    .min(u16::MAX as usize) as u16,
            );
            frame.render_widget(
                block(title.clone()).title_bottom(" ↑↓ PgUp PgDn scroll · Esc close "),
                outer,
            );
            frame.render_widget(Paragraph::new(lines).scroll((*scroll, 0)), content);
        }
        Modal::Sort { selected } => {
            let outer = popup(area, 48, 13);
            frame.render_widget(Clear, outer);
            let mut lines = vec![
                Line::from(Span::styled(
                    "Enter choose · O reverses in workspace",
                    faint(),
                )),
                Line::from(""),
            ];
            lines.extend(app.screen.headers().iter().enumerate().map(|(i, label)| {
                let is_sel = *selected == i;
                let marker = if is_sel { "›" } else { " " };
                Line::from(vec![
                    Span::styled(
                        format!(" {marker} "),
                        if is_sel { accent() } else { faint() },
                    ),
                    Span::styled(
                        label.to_string(),
                        if is_sel {
                            Style::default().fg(TEXT).add_modifier(Modifier::BOLD)
                        } else {
                            muted()
                        },
                    ),
                    Span::styled(if is_sel { "  Enter to apply" } else { "" }, faint()),
                ])
            }));
            frame.render_widget(
                Paragraph::new(lines).block(block("SORT BY / Esc cancel")),
                outer,
            );
        }
        Modal::Help { scroll } => {
            let outer = popup(area, 88, 27);
            frame.render_widget(Clear, outer);
            let content = inset(outer, 2, 1);
            let lines = styled_help_lines(content.width);
            *scroll = (*scroll).min(lines.len().saturating_sub(content.height as usize) as u16);
            frame.render_widget(
                block("HELP").title_bottom(" ↑↓ PgUp PgDn scroll · Esc close "),
                outer,
            );
            frame.render_widget(Paragraph::new(lines).scroll((*scroll, 0)), content);
        }
    }
}

/// Style details body: section headers and `key: value` lines get hierarchy, JSON stays plain.
fn styled_body_lines(body: &str, width: u16) -> Vec<Line<'static>> {
    let mut out: Vec<Line> = Vec::new();
    for raw in body.lines() {
        // wrap long lines by width (same helper semantics as before)
        if raw.is_empty() {
            out.push(Line::from(""));
            continue;
        }
        let is_section = raw
            .chars()
            .all(|c| c.is_uppercase() || c.is_ascii_punctuation() || c == ' ')
            && raw.chars().any(|c| c.is_uppercase())
            && raw.len() > 3
            && !raw.contains(':');
        if is_section {
            for l in wrap_lines(raw, width) {
                out.push(Line::from(Span::styled(
                    l.spans
                        .iter()
                        .map(|s| s.content.clone())
                        .collect::<String>(),
                    Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                )));
            }
            continue;
        }
        if let Some((k, v)) = raw.split_once(": ")
            && !k.contains(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != ' ')
            && k.len() <= 28
        {
            // wrap value onto following lines if needed by falling back to plain wrap for long lines
            let combined = format!("{k}: {v}");
            if (combined.chars().count() as u16) <= width {
                out.push(Line::from(vec![
                    Span::styled(format!("{k}: "), label_style()),
                    Span::styled(v.to_string(), Style::default().fg(TEXT)),
                ]));
            } else {
                for l in wrap_lines(&combined, width) {
                    let s: String = l.spans.iter().map(|x| x.content.clone()).collect();
                    out.push(Line::from(Span::styled(s, Style::default().fg(TEXT))));
                }
            }
            continue;
        }
        for l in wrap_lines(raw, width) {
            let s: String = l.spans.iter().map(|x| x.content.clone()).collect();
            out.push(Line::from(Span::styled(s, Style::default().fg(TEXT))));
        }
    }
    out
}

fn styled_help_lines(width: u16) -> Vec<Line<'static>> {
    let sections: &[(&str, &[(&str, &str)])] = &[
        (
            "WORKFLOW",
            &[
                ("s", "New scan form"),
                ("h / H", "Home / Recent scans"),
                ("1–6", "Switch view"),
                ("Tab", "Next view (Shift+Tab reverses)"),
                ("Ctrl+P", "Command palette"),
                ("Enter", "Inspect / open selection"),
            ],
        ),
        (
            "RESULTS",
            &[
                ("/", "Live search"),
                ("Esc", "Cancel search / clear filter"),
                ("o / O", "Sort column / reverse order"),
                ("j/k ↑↓", "Move"),
                ("g / G", "First / last"),
                ("PgUp/Dn", "Move ten rows"),
                ("[ / ]", "Older / newer activity"),
                ("r", "Reload / refresh"),
                ("e", "Export four report formats"),
                ("n", "New scan from selected history target"),
            ],
        ),
        (
            "INPUT",
            &[
                ("Tab / Shift+Tab", "Next / previous field"),
                ("Space", "Toggle option"),
                ("Ctrl+Enter", "Start scan"),
                ("←→ Home End", "Move cursor · Delete/Backspace edit"),
                ("Ctrl+U clear", "field · Paste supported"),
            ],
        ),
        ("EXIT", &[("q / Ctrl+C", "Quit · Esc closes dialogs")]),
    ];
    let mut out: Vec<Line> = Vec::new();
    for (title, rows) in sections {
        out.push(Line::from(Span::styled(
            title.to_string(),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        )));
        for (key, desc) in *rows {
            let plain = format!("{key}  {desc}");
            if (plain.chars().count() as u16) <= width {
                out.push(Line::from(vec![
                    Span::styled(
                        key.to_string(),
                        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!("  {desc}"), muted()),
                ]));
            } else {
                for l in wrap_lines(&plain, width) {
                    let s: String = l.spans.iter().map(|x| x.content.clone()).collect();
                    out.push(Line::from(Span::styled(s, muted())));
                }
            }
        }
        out.push(Line::from(""));
    }
    // trailing blank trimmed by caller scroll math; keep one for breathing room
    out
}

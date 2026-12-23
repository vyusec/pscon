use super::*;
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, Gauge, Paragraph, Row, Table, TableState, Wrap,
    },
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Theme — refined navy/cyan identity. Semantic colours are kept for status and risk only;
/// everything else derives from TEXT → MUTED → FAINT so hierarchy reads at a glance.
const BG: Color = Color::Rgb(11, 17, 27);
const PANEL: Color = Color::Rgb(17, 26, 40);
const PANEL_RAISED: Color = Color::Rgb(23, 35, 53);
const LINE: Color = Color::Rgb(42, 60, 82);
const LINE_SOFT: Color = Color::Rgb(29, 42, 60);
const TEXT: Color = Color::Rgb(226, 235, 245);
const MUTED: Color = Color::Rgb(148, 166, 188);
const FAINT: Color = Color::Rgb(136, 155, 179);
const CYAN: Color = Color::Rgb(79, 222, 219);
const CYAN_DIM: Color = Color::Rgb(65, 180, 185);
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
        .title_style(accent())
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(LINE))
        .style(Style::default().fg(TEXT).bg(PANEL))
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
        return Style::default().fg(CYAN).add_modifier(Modifier::BOLD);
    }
    match status.to_lowercase().as_str() {
        "completed" | "success" | "ok" | "ready" => {
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD)
        }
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
    if used < text.width() && width >= 1 {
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
            Constraint::Length(1), // header
            Constraint::Length(1), // navigation
            Constraint::Min(1),    // body
            Constraint::Length(2), // status and context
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
    let wide = area.width >= 100;
    let bridge = if app.bridge_connected {
        match (wide, app.bridge_addr) {
            (true, Some(addr)) => format!("connected port {}", addr.port()),
            (false, Some(addr)) => format!("port {}", addr.port()),
            _ => "connected".into(),
        }
    } else if app.bridge_status.is_empty() || app.bridge_status == "bridge unavailable" {
        "offline".into()
    } else if !wide {
        match app.bridge_addr {
            Some(addr) => format!("port {}", addr.port()),
            None if app.bridge_status.starts_with("listening on ") => "listening".into(),
            None => app.bridge_status.clone(),
        }
    } else {
        app.bridge_status.clone()
    };
    let slots = cols(
        area,
        [
            Constraint::Length(18),
            Constraint::Min(1),
            Constraint::Length(if wide { 38 } else { 17 }),
        ],
    );
    frame.render_widget(
        Block::default().style(Style::default().bg(PANEL_RAISED)),
        area,
    );
    let brand = Line::from(vec![
        Span::styled(" PSCON  ", accent()),
        Span::styled(
            format!("{state:<10}"),
            status_style(state, app.scan_running),
        ),
    ]);
    frame.render_widget(Paragraph::new(brand), slots[0]);
    let title = truncate(&target_label(app), usize::from(slots[1].width));
    frame.render_widget(
        Paragraph::new(title).style(Style::default().fg(TEXT)),
        slots[1],
    );
    let label = truncate(
        &format!("JSner {bridge}"),
        usize::from(slots[2].width.saturating_sub(2)),
    );
    let style = if app.bridge_connected {
        Style::default().fg(GREEN)
    } else {
        muted()
    };
    frame.render_widget(
        Paragraph::new(format!("{label} "))
            .alignment(Alignment::Right)
            .style(style),
        slots[2],
    );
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
    let home = matches!(app.screen, Screen::Home | Screen::History);
    let line = if !home && area.width < 80 {
        Line::from(vec![
            Span::styled(
                format!(" {}/6  {}", app.screen.index() + 1, app.screen.title()),
                accent(),
            ),
            Span::styled("   Tab next  Shift+Tab back", muted()),
        ])
    } else {
        let screens = if home {
            &Screen::ALL[6..]
        } else {
            &Screen::ALL[..6]
        };
        let mut line = Line::default();
        for &screen in screens {
            let key = match screen {
                Screen::Home => "h".to_string(),
                Screen::History => "H".to_string(),
                _ => (screen.index() + 1).to_string(),
            };
            let text = format!("{key} {}", screen.title());
            line.push_span(" ");
            line.push_span(if screen == app.screen {
                Span::styled(format!("[{text}]"), selected_style())
            } else {
                Span::styled(format!(" {text} "), muted())
            });
        }
        line
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    if !matches!(app.modal, Modal::None) {
        return;
    }
    let foot = rows(area, [Constraint::Length(1), Constraint::Length(1)]);
    let status = app.status.to_lowercase();
    let error = ["fail", "error", "could not"]
        .iter()
        .any(|s| status.contains(*s));
    let (prefix, style) = if error {
        (
            "  ! ",
            Style::default().fg(RED).add_modifier(Modifier::BOLD),
        )
    } else {
        ("  • ", muted())
    };
    let message = truncate(&format!("{prefix}{}", app.status), usize::from(area.width));
    frame.render_widget(Paragraph::new(message).style(style), foot[0]);
    frame.render_widget(Block::default().style(Style::default().bg(PANEL)), foot[1]);
    if let Some(editor) = &app.search {
        let help = if area.width >= 80 {
            "  Enter apply  Esc restore  Ctrl+U clear"
        } else {
            "  Enter apply  Esc restore"
        };
        let fields = cols(
            foot[1],
            [
                Constraint::Length(4),
                Constraint::Min(1),
                Constraint::Length(help.width() as u16),
            ],
        );
        frame.render_widget(Paragraph::new("  / ").style(accent()), fields[0]);
        input(frame, editor, fields[1], true);
        frame.render_widget(Paragraph::new(help).style(muted()), fields[2]);
    } else {
        frame.render_widget(Paragraph::new(shortcuts(app, area.width)), foot[1]);
    }
}

fn shortcuts(app: &App, width: u16) -> Line<'static> {
    let mut line = Line::default();
    let mut pairs: Vec<(&'static str, &'static str)> = Vec::new();
    match app.screen {
        Screen::Home => pairs.extend([("↑↓", "choose"), ("Enter", "open"), ("Ctrl+P", "commands")]),
        Screen::Report => {
            if app.scan.is_some() && !app.scan_running && app.export.is_none() {
                pairs.push(("e", "export"));
            }
            pairs.extend([("h", "home"), ("Ctrl+P", "commands")]);
        }
        screen => {
            // Keep search and navigation stationary as the first row arrives.
            let movement = hint_span("↑↓", "move");
            let history = screen == Screen::History;
            let enter = hint_span("Enter", if history { "open" } else { "details" });
            let reserved = movement.width() + enter.width();
            if app.view().selected.is_some() {
                line.spans.extend(movement.spans);
                if history && app.scan_running {
                    line.push_span(Span::styled("  View only", muted()));
                } else {
                    line.spans.extend(enter.spans);
                }
            } else {
                line.push_span(Span::styled("  No selection", muted()));
            }
            line.push_span(" ".repeat(reserved.saturating_sub(line.width())));
            pairs.extend([("/", "search"), ("o", "sort")]);
        }
    }
    pairs.extend([("?", "help"), ("q", "quit")]);
    if !app.screen.headers().is_empty() {
        pairs.extend([("Ctrl+P", "commands"), ("h", "home"), ("O", "reverse")]);
    }
    for (key, action) in pairs {
        let hint = hint_span(key, action);
        if line.width() + hint.width() > usize::from(width) {
            break;
        }
        line.spans.extend(hint.spans);
    }
    line
}

fn hint_span(key: &'static str, action: &str) -> Line<'static> {
    Line::from(vec![
        Span::raw("  "),
        Span::styled(key, Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {action}"), muted()),
    ])
}

// Home -------------------------------------------------------------------------

fn home(frame: &mut Frame, app: &App, area: Rect) {
    let split = area.width >= 100;
    let banner = if area.height >= 20 { 6 } else { 0 };
    let content = inset(popup(area, 110, banner + if split { 6 } else { 12 }), 2, 0);
    let regions = rows(content, [Constraint::Length(banner), Constraint::Min(1)]);
    if banner > 0 {
        frame.render_widget(Paragraph::new(LOGO).style(accent()), regions[0]);
    }
    let panes = if split {
        cols(
            regions[1],
            [
                Constraint::Length(56),
                Constraint::Length(3),
                Constraint::Min(1),
            ],
        )
    } else {
        rows(
            regions[1],
            [
                Constraint::Length(5),
                Constraint::Length(1),
                Constraint::Length(6),
            ],
        )
    };
    let resume = if app.scan_running {
        "Return to Overview"
    } else if app.history.is_empty() {
        "No saved session"
    } else {
        "Open the newest session"
    };
    let actions = [
        (
            Action::NewScan,
            "s",
            if app.scan_running {
                "Busy"
            } else {
                "Enter a URL"
            },
        ),
        (Action::History, "H", "Browse saved sessions"),
        (Action::Resume, "", resume),
        (Action::Help, "?", "See all shortcuts"),
    ];
    let mut menu = vec![Line::styled("START HERE", label_style())];
    for (i, (action, key, description)) in actions.into_iter().enumerate() {
        let active = app.home_selected == i;
        let marker = if active { "›" } else { " " };
        let label = format!("{marker} {:<20}", action.label());
        let line = if active {
            Line::styled(
                format!("{label}{key:>2}    {description}"),
                selected_style(),
            )
        } else {
            Line::from(vec![
                Span::styled(label, Style::default().fg(TEXT)),
                Span::styled(format!("{key:>2}    "), accent()),
                Span::styled(description, muted()),
            ])
        };
        menu.push(line);
    }
    frame.render_widget(Paragraph::new(menu), panes[0]);
    let mut latest = vec![Line::styled("LATEST SCAN", label_style())];
    latest.extend(latest_scan_lines(app, panes[2].width));
    frame.render_widget(Paragraph::new(latest), panes[2]);
}

fn latest_scan_lines(app: &App, width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if let Some(scan) = app.history.first() {
        let status = scan.status.as_str();
        lines.push(Line::styled(
            truncate(&scan.target, usize::from(width)),
            Style::default().fg(TEXT),
        ));
        lines.push(Line::from(vec![
            Span::styled(format!("{status:<12}"), status_style(status, false)),
            Span::styled(
                scan.started_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                muted(),
            ),
        ]));
        let s = &scan.summary;
        let results = format!("{} endpoints · {} secrets", s.endpoints, s.secrets);
        let assets = format!("{} assets", s.assets);
        let counts = format!("{results} · {assets}");
        if counts.width() <= usize::from(width) {
            lines.push(Line::styled(counts, muted()));
            lines.push(Line::styled("H opens the full history.", faint()));
        } else {
            lines.push(Line::styled(results, muted()));
            lines.push(Line::styled(assets, muted()));
        }
    } else {
        lines.push(Line::styled("No saved scans yet.", muted()));
    }
    if app.bridge_connected {
        lines.push(Line::styled(
            "Connected: snapshots start scans.",
            Style::default().fg(GREEN),
        ));
    }
    lines
}

// Overview ---------------------------------------------------------------------

fn overview(frame: &mut Frame, app: &mut App, area: Rect) {
    let parts = rows(
        area,
        [
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(1),
        ],
    );
    let emphasis = if app.secrets.is_empty() {
        accent()
    } else {
        Style::default().fg(RED).add_modifier(Modifier::BOLD)
    };
    let metrics = [
        ("ASSETS", app.assets.len(), accent()),
        ("ENDPOINTS", app.endpoints.len(), accent()),
        ("SECRETS/PII", app.secrets.len(), emphasis),
        ("CHECKS", app.verifications.len(), accent()),
        ("DECISIONS", app.decisions.len(), accent()),
    ];
    let slots = cols(parts[0], [Constraint::Ratio(1, 5); 5]);
    for ((label, count, style), &slot) in metrics.into_iter().zip(slots.iter()) {
        let value = truncate(
            &count.to_string(),
            usize::from(slot.width.saturating_sub(1)),
        );
        let lines = vec![
            Line::styled(format!(" {label}"), muted()),
            Line::styled(format!(" {value}"), style),
        ];
        frame.render_widget(
            Paragraph::new(lines).style(Style::default().bg(PANEL)),
            slot,
        );
    }
    let progress = if app.progress.is_finite() {
        app.progress.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let pct = (progress * 100.0) as u32;
    let rail = cols(parts[1], [Constraint::Length(26), Constraint::Min(1)]);
    let label = format!(" {} · {pct}%", truncate(&app.stage, 17));
    frame.render_widget(Paragraph::new(label).style(label_style()), rail[0]);
    let gauge = Gauge::default()
        .ratio(f64::from(progress))
        .label("")
        .gauge_style(
            Style::default()
                .fg(if app.scan_running { CYAN } else { CYAN_DIM })
                .bg(LINE_SOFT),
        );
    frame.render_widget(gauge, inset(rail[1], 1, 0));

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
        let (head, hint) = if app.search.is_some() {
            (
                if filter.is_empty() {
                    "No results yet."
                } else {
                    "No matching results."
                },
                "Esc restores the previous filter.",
            )
        } else if !filter.is_empty() {
            (
                "No matching results.",
                "/ edits the search. Esc clears this filter.",
            )
        } else if app.screen == Screen::History {
            ("No saved scans yet.", "h returns home.")
        } else if app.scan_running {
            ("No results yet.", "This view updates automatically.")
        } else {
            ("No results yet.", "H opens recent scans. h returns home.")
        };
        let lines = vec![
            Line::from(""),
            Line::styled(format!("  {head}"), label_style()),
            Line::styled(format!("  {hint}"), muted()),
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
                Line::styled(
                    if app.scan_running {
                        "Available after completion."
                    } else if app.export.is_some() {
                        "Writing reports…"
                    } else {
                        "Report files"
                    },
                    label_style(),
                ),
                Line::from(""),
            ];
            let path_width = usize::from(area.width.saturating_sub(15)); // borders, marker, label
            for (label, path) in files {
                let exists = path.exists();
                let filename = path.file_name().unwrap_or_default().to_string_lossy();
                let parent = truncate(
                    &dir.to_string_lossy(),
                    path_width.saturating_sub(filename.width() + 1),
                );
                let display = format!("{parent}{}{filename}", std::path::MAIN_SEPARATOR);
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
                    Span::styled(display, faint()),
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
                if app.scan_running {
                    "In progress."
                } else {
                    "No scan available."
                },
                Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                if app.scan_running {
                    "Available after completion."
                } else {
                    "H opens recent scans. h returns home."
                },
                muted(),
            )),
        ],
    };
    frame.render_widget(Paragraph::new(lines).block(block("Reports")), area);
}

// Inputs -----------------------------------------------------------------------

fn input(frame: &mut Frame, value: &Input, area: Rect, focused: bool) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    if focused {
        let (text, cursor) = value.visible(area.width);
        frame.render_widget(
            Paragraph::new(text).style(Style::default().fg(TEXT).bg(PANEL_RAISED)),
            area,
        );
        frame.set_cursor_position((area.x + cursor.min(area.width.saturating_sub(1)), area.y));
    } else {
        let text = truncate(&value.text, area.width.into());
        frame.render_widget(
            Paragraph::new(text).style(Style::default().fg(TEXT).bg(PANEL)),
            area,
        );
    }
}

fn field_block(title: &str, focused: bool) -> Block<'static> {
    let border = if focused { CYAN } else { LINE };
    Block::default()
        .title(if focused {
            format!(" › {title} ")
        } else {
            format!(" {title} ")
        })
        .title_style(if focused { accent() } else { label_style() })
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

fn draw_form_fields(frame: &mut Frame, form: &Form, target: Rect, limits: Rect, feedback: Rect) {
    let labels = [
        "Target URL",
        "Crawl depth",
        "Maximum pages",
        "Maximum assets",
    ];
    frame.render_widget(field_block(labels[0], form.focus == 0), target);
    input(frame, &form.fields[0], inset(target, 1, 1), form.focus == 0);
    let fields = cols(limits, [Constraint::Ratio(1, 3); 3]);
    for (n, name) in ["Depth", "Pages", "Assets"].into_iter().enumerate() {
        let focused = form.focus == n + 1;
        let area = fields[n];
        let editor = if limits.height == 3 {
            frame.render_widget(field_block(name, focused), area);
            inset(area, 1, 1)
        } else {
            let marker = if focused { "›" } else { " " };
            let parts = cols(area, [Constraint::Length(9), Constraint::Min(1)]);
            let label = format!("{marker} {name}");
            frame.render_widget(
                Paragraph::new(label).style(if focused { accent() } else { muted() }),
                parts[0],
            );
            parts[1]
        };
        input(frame, &form.fields[n + 1], editor, focused);
    }
    let error = (0..form.errors.len())
        .filter(|&i| !form.errors[i].is_empty())
        .min_by_key(|&i| (i != form.focus, i));
    if let Some(i) = error {
        let message = format!("! {}: {}", labels[i], form.errors[i]);
        frame.render_widget(
            Paragraph::new(message).style(Style::default().fg(RED)),
            feedback,
        );
    }
}

fn modal(frame: &mut Frame, app: &mut App, area: Rect) {
    match &mut app.modal {
        Modal::None => {}
        Modal::Form(form) => {
            let outer = popup(area, 84, 20);
            frame.render_widget(Clear, outer);
            frame.render_widget(block("NEW SCAN / session settings"), outer);
            let content = inset(outer, 2, 1);
            // 16 rows at the minimum height. Preserve the feedback slot even with no error.
            let sections = rows(
                content,
                [
                    Constraint::Length(3),                                        // target
                    Constraint::Length(if content.height >= 18 { 3 } else { 1 }), // limits
                    Constraint::Min(1),                                           // validation
                    Constraint::Length(form.toggles.len() as u16),
                    Constraint::Length(1), // gap
                    Constraint::Length(1), // submit
                    Constraint::Length(1), // help
                ],
            );
            draw_form_fields(frame, form, sections[0], sections[1], sections[2]);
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
                let row = Rect::new(content.x, sections[3].y + i as u16, content.width, 1);
                let marker = if focused { "›" } else { " " };
                let state = if on { "on" } else { "off" };
                let width = usize::from(row.width.saturating_sub(9));
                let line = Line::from(vec![
                    Span::styled(format!("{marker} "), accent()),
                    Span::styled(format!("{box_glyph} "), box_style),
                    Span::styled(format!("{label:<width$}"), label_style),
                    Span::styled(format!("{state:>4}"), box_style),
                ]);
                let bg = if focused { SELECTED } else { PANEL };
                frame.render_widget(Paragraph::new(line).style(Style::default().bg(bg)), row);
            }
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
            } else if submit_focused {
                "  › Start scan  "
            } else {
                "    Start scan  "
            };
            frame.render_widget(Paragraph::new(submit_text).style(submit_style), sections[5]);
            let help = match form.focus {
                0..=3 => "Tab/Shift+Tab focus · Ctrl+U clear · Esc cancel",
                4..=11 => "Tab/Shift+Tab focus · Space toggle · Esc cancel",
                _ => "Tab/Shift+Tab focus · Enter start · Esc cancel",
            };
            frame.render_widget(Paragraph::new(help).style(muted()), sections[6]);
        }
        Modal::Palette {
            input: editor,
            selected,
        } => {
            let outer = popup(area, 72, 21);
            frame.render_widget(Clear, outer);
            frame.render_widget(block("COMMANDS"), outer);
            let content = inset(outer, 2, 1);
            // Fit all commands even at 60×18; a compact prompt frees two rows.
            let compact = content.height < 18;
            let sections = rows(
                content,
                [
                    Constraint::Length(if compact { 1 } else { 3 }),
                    Constraint::Min(1),
                    Constraint::Length(1),
                ],
            );
            let search = if compact {
                let prompt = cols(sections[0], [Constraint::Length(9), Constraint::Min(1)]);
                frame.render_widget(Paragraph::new(" Search").style(accent()), prompt[0]);
                prompt[1]
            } else {
                frame.render_widget(field_block("Search", true), sections[0]);
                inset(sections[0], 1, 1)
            };
            input(frame, editor, search, true);
            let actions = App::palette_actions(editor);
            let visible_h = usize::from(sections[1].height);
            let start = (*selected).saturating_add(1).saturating_sub(visible_h);
            let lines: Vec<Line> = if actions.is_empty() {
                vec![Line::styled("  No matching commands", muted())]
            } else {
                actions
                    .iter()
                    .enumerate()
                    .skip(start)
                    .take(visible_h)
                    .map(|(i, action)| {
                        if i == *selected {
                            Line::styled(format!(" › {}", action.label()), selected_style())
                        } else {
                            Line::styled(format!("   {}", action.label()), muted())
                        }
                    })
                    .collect()
            };
            frame.render_widget(Paragraph::new(lines), sections[1]);
            frame.render_widget(
                Paragraph::new("↑↓ move · Enter run · Esc close").style(faint()),
                sections[2],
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
            if combined.width() <= usize::from(width) {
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
            if plain.width() <= usize::from(width) {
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

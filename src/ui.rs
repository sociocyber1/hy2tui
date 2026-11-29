//! Rendering (ratatui). Layout and colours are modelled on btop.

use crate::app::{App, Popup, Screen, Status, Tab};
use crate::core::Level;
use crate::uri::Hy2Uri;
use anyhow::Result;
use crossterm::{
    event::{DisableBracketedPaste, EnableBracketedPaste},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    symbols::Marker,
    text::{Line, Span},
    widgets::{
        Axis, Block, BorderType, Cell, Chart, Clear, Dataset, GraphType, List, ListItem, ListState,
        Paragraph, Row, Sparkline, Table, Wrap,
    },
    Frame, Terminal,
};
use std::io::Stdout;

pub type Term = Terminal<CrosstermBackend<Stdout>>;

// btop-ish palette
const BORDER: Color = Color::Rgb(88, 91, 112);
const TITLE: Color = Color::Rgb(137, 180, 250);
const DIM: Color = Color::Rgb(127, 132, 156);
const TEXT: Color = Color::Rgb(205, 214, 244);
const DOWN: Color = Color::Rgb(166, 227, 161);
const UP: Color = Color::Rgb(245, 194, 231);
const WARN: Color = Color::Rgb(249, 226, 175);
const ERR: Color = Color::Rgb(243, 139, 168);
const ACCENT: Color = Color::Rgb(203, 166, 247);
const SEL_BG: Color = Color::Rgb(49, 50, 68);

pub fn setup_terminal() -> Result<Term> {
    enable_raw_mode()?;
    let mut out = std::io::stdout();
    execute!(out, EnterAlternateScreen, EnableBracketedPaste)?;
    let mut t = Terminal::new(CrosstermBackend::new(out))?;
    t.clear()?;
    Ok(t)
}

pub fn restore_terminal(t: &mut Term) -> Result<()> {
    disable_raw_mode()?;
    execute!(t.backend_mut(), DisableBracketedPaste, LeaveAlternateScreen)?;
    t.show_cursor()?;
    Ok(())
}

pub fn restore_terminal_raw() {
    let _ = disable_raw_mode();
    let _ = execute!(std::io::stdout(), DisableBracketedPaste, LeaveAlternateScreen);
}

fn panel(title: &str) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(BORDER))
        .title(Line::from(vec![
            Span::styled("┤ ", Style::new().fg(BORDER)),
            Span::styled(title.to_string(), Style::new().fg(TITLE).bold()),
            Span::styled(" ├", Style::new().fg(BORDER)),
        ]))
}

pub fn fmt_bytes(b: f64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{v:.0} {}", U[i]) } else { format!("{v:.1} {}", U[i]) }
}

pub fn fmt_rate(bps: f64) -> String {
    format!("{}/s", fmt_bytes(bps))
}

fn fmt_mbit(bps: f64) -> String {
    let m = bps * 8.0 / 1_000_000.0;
    if m >= 100.0 { format!("{m:.0} Mbit/s") } else { format!("{m:.1} Mbit/s") }
}

fn fmt_dur(s: u64) -> String {
    let (h, m, sec) = (s / 3600, (s / 60) % 60, s % 60);
    if h >= 24 { format!("{}d {:02}:{:02}:{:02}", h / 24, h % 24, m, sec) } else { format!("{h:02}:{m:02}:{sec:02}") }
}

fn status_span(st: &Status, frame: u64) -> Span<'static> {
    let spin = SPIN[(frame % 10) as usize];
    let beat = if frame % 12 < 6 { "●" } else { "◉" };
    match st {
        Status::Disconnected => Span::styled(" ○ DISCONNECTED ", Style::new().fg(DIM).bold()),
        Status::Connecting => Span::styled(format!(" {spin} CONNECTING "), Style::new().fg(Color::Black).bg(WARN).bold()),
        Status::Connected => Span::styled(format!(" {beat} CONNECTED "), Style::new().fg(Color::Black).bg(DOWN).bold()),
        Status::Reconnecting(n) => Span::styled(format!(" {spin} RECONNECTING #{n} "), Style::new().fg(Color::Black).bg(WARN).bold()),
        Status::Failed(_) => Span::styled(" ✕ FAILED ", Style::new().fg(Color::Black).bg(ERR).bold()),
    }
}

pub fn draw(f: &mut Frame, app: &App) {
    let [header, body, footer] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(5), Constraint::Length(1)]).areas(f.area());
    draw_header(f, header, app);
    match app.screen {
        Screen::Profiles => draw_profiles(f, body, app),
        Screen::Dashboard => draw_dashboard(f, body, app),
    }
    draw_footer(f, footer, app);
    if !app.downloads.is_empty() && !matches!(app.popup, Popup::Engine) {
        draw_download_strip(f, body, app);
    }
    draw_popup(f, app);
}

/// Animated download bar: gradient fill, a light running over the filled
/// part, a pulsing head; unknown size → a bouncing block.
fn dl_bar(frac: Option<f64>, w: usize, frame: u64) -> Vec<Span<'static>> {
    let grad = |t: f64| {
        // ACCENT (purple) → TITLE (blue) → DOWN (green)
        let (a, b, k) = if t < 0.5 { ((203.0, 166.0, 247.0), (137.0, 180.0, 250.0), t * 2.0) } else { ((137.0, 180.0, 250.0), (166.0, 227.0, 161.0), (t - 0.5) * 2.0) };
        let m = |x: f64, y: f64| (x + (y - x) * k) as u8;
        Color::Rgb(m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
    };
    let mut v = vec![];
    match frac {
        Some(fr) => {
            let cells = fr.clamp(0.0, 1.0) * w as f64;
            let full = cells.floor() as usize;
            let shine = (frame as usize) % (full.max(1) + 6);
            for i in 0..w {
                if i < full {
                    let glow = shine >= 3 && i + 3 == shine || i + 2 == shine || i + 4 == shine && shine >= 4;
                    let c = if glow { Color::Rgb(245, 245, 255) } else { grad(i as f64 / w as f64) };
                    v.push(Span::styled("█", Style::new().fg(c)));
                } else if i == full && fr < 1.0 {
                    let parts = ["▏", "▎", "▍", "▌", "▋", "▊", "▉"];
                    let p = ((cells - full as f64) * 7.0) as usize;
                    let c = if frame % 4 < 2 { grad(i as f64 / w as f64) } else { Color::Rgb(245, 245, 255) };
                    v.push(Span::styled(parts[p.min(6)], Style::new().fg(c)));
                } else {
                    v.push(Span::styled("░", Style::new().fg(BORDER)));
                }
            }
        }
        None => {
            let span = 6usize;
            let period = (w - span) * 2;
            let t = (frame as usize) % period.max(1);
            let pos = if t < w - span { t } else { period - t };
            for i in 0..w {
                let on = i >= pos && i < pos + span;
                v.push(if on { Span::styled("█", Style::new().fg(grad(i as f64 / w as f64))) } else { Span::styled("░", Style::new().fg(BORDER)) });
            }
        }
    }
    v
}

fn dl_lines(app: &App, w: usize) -> Vec<Line<'static>> {
    use std::sync::atomic::Ordering::Relaxed;
    let via = if app.store.settings.download_via == "direct" { "noVPN" } else { "VPN" };
    let spin = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"][(app.frame % 10) as usize];
    let mut l = vec![];
    for (name, p, t0) in &app.downloads {
        let (total, have, speed, streams) = (p.total.load(Relaxed), p.have.load(Relaxed), p.speed.load(Relaxed), p.streams.load(Relaxed));
        let frac = (total > 0).then(|| have as f64 / total as f64);
        let mut s = vec![Span::styled(format!("  {spin} "), Style::new().fg(ACCENT).bold()), Span::styled(format!("{name:<12}"), Style::new().fg(TEXT).bold())];
        s.extend(dl_bar(frac, w, app.frame));
        let info = match frac {
            Some(fr) => {
                let eta = if speed > 0 { format!("{}s", total.saturating_sub(have) / speed.max(1)) } else { "…".into() };
                format!("  {:>3.0}%  {}/s  {} streams  {via}  eta {eta}", fr * 100.0, fmt_bytes(speed as f64), streams)
            }
            None => format!("  asking GitHub… {}s  {via}", t0.elapsed().as_secs()),
        };
        s.push(Span::styled(info, Style::new().fg(DIM)));
        l.push(Line::from(s));
    }
    l
}

fn draw_download_strip(f: &mut Frame, body: Rect, app: &App) {
    let n = app.downloads.len() as u16;
    let h = n + 2;
    if body.height < h + 2 || body.width < 60 {
        return;
    }
    let r = Rect { x: body.x + 1, y: body.y + body.height - h, width: body.width - 2, height: h };
    f.render_widget(Clear, r);
    let w = (r.width as usize).saturating_sub(70).clamp(10, 40);
    f.render_widget(Paragraph::new(dl_lines(app, w)).block(panel("downloading cores · e engine").border_style(Style::new().fg(ACCENT))), r);
}

fn draw_engine(f: &mut Frame, app: &App) {
    let s = &app.store.settings;
    let xr = s.engine == "xray";
    let xver = app.xray_installed.clone();
    let pick = |on: bool| if on { Span::styled(" ● ", Style::new().fg(DOWN).bold()) } else { Span::styled(" ○ ", Style::new().fg(DIM)) };
    let mut l = vec![Line::raw("")];
    l.push(Line::from(vec![
        Span::raw("  "), pick(xr), Span::styled("1  Xray", Style::new().fg(if xr { TEXT } else { DIM }).bold()),
        Span::styled("      like v2rayNG: Chrome-like QUIC, harder for the ISP to spot", Style::new().fg(DIM)),
    ]));
    l.push(Line::from(vec![
        Span::raw("        "),
        match &xver {
            Some(v) => Span::styled(format!("installed: Xray {v}"), Style::new().fg(DOWN)),
            None if app.downloads.iter().any(|(n, _, _)| n == "Xray") => Span::styled("downloading…", Style::new().fg(WARN)),
            None if crate::embedded::xray_version().is_some() => Span::styled("built into hy2tui — unpacked on the first connect", Style::new().fg(DOWN)),
            None => Span::styled("not installed yet — press u to download", Style::new().fg(WARN)),
        },
        Span::styled(crate::embedded::xray_version().map(|v| format!("   built-in {v} · updates from GitHub")).unwrap_or_default(), Style::new().fg(DIM)),
    ]));
    l.push(Line::raw(""));
    l.push(Line::from(vec![
        Span::raw("  "), pick(!xr), Span::styled("2  hysteria", Style::new().fg(if !xr { TEXT } else { DIM }).bold()),
        Span::styled("  the official core (also the automatic stand-in for Xray)", Style::new().fg(DIM)),
    ]));
    l.push(Line::from(vec![Span::raw("        "), Span::styled(format!("installed: {}", app.core_version), Style::new().fg(DOWN))]));
    l.push(Line::raw(""));
    if app.session.is_some() {
        l.push(Line::from(vec![Span::styled("  now: ", Style::new().fg(DIM)), Span::styled(app.engine_note.clone(), Style::new().fg(TEXT))]));
        l.push(Line::raw(""));
    }
    let direct = s.download_via == "direct";
    l.push(Line::from(vec![
        Span::styled("  downloads go ", Style::new().fg(DIM)),
        Span::styled(if direct { " noVPN " } else { " VPN " }, Style::new().fg(Color::Black).bg(if direct { WARN } else { DOWN }).bold()),
        Span::styled(if direct { "  straight over Wi-Fi/Ethernet, around the tunnel" } else { "  through the tunnel when connected" }, Style::new().fg(DIM)),
    ]));
    l.push(Line::raw(""));
    if !app.downloads.is_empty() {
        l.extend(dl_lines(app, 24));
        l.push(Line::raw(""));
    }
    let mut keys = vec![Span::raw("  ")];
    for (k, t) in [("1/2", "engine"), ("←→", "switch"), ("u", "download / update cores"), ("v", "VPN / noVPN"), ("Esc", "close")] {
        keys.extend(key(k, t));
    }
    l.push(Line::from(keys));
    let r = centered(f.area(), 96, l.len() as u16 + 3);
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(l).block(panel("engine").border_style(Style::new().fg(ACCENT))), r);
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let mut spans = vec![
        Span::styled(" hy2tui ", Style::new().fg(Color::Black).bg(ACCENT).bold()),
        Span::raw(" "),
        status_span(&app.status, app.frame),
    ];
    if let Some(s) = &app.session {
        spans.push(Span::styled(format!("  {}", s.profile.name), Style::new().fg(TEXT).bold()));
        if let Some(t) = s.connected_at {
            spans.push(Span::styled(format!("  ⏱ {}", fmt_dur(t.elapsed().as_secs())), Style::new().fg(DIM)));
        }
        if app.status == Status::Connected {
            let (g, c) = grade(app);
            spans.push(Span::raw("  "));
            spans.push(Span::styled(format!(" {g} "), Style::new().fg(Color::Black).bg(c).bold()));
            spans.push(Span::styled(format!("  ▼ {}", fmt_rate(app.disp_down)), Style::new().fg(DOWN)));
            spans.push(Span::styled(format!("  ▲ {}", fmt_rate(app.disp_up)), Style::new().fg(UP)));
        }
    }
    let engine = match app.session.as_ref().map(|s| s.engine) {
        Some(crate::app::Engine::Xray) => format!("xray {} ", app.xray_ver),
        _ => format!("core {} ", app.core_version),
    };
    let right = Span::styled(engine, Style::new().fg(DIM));
    let w = right.width() as u16;
    f.render_widget(Paragraph::new(Line::from(spans)), area);
    if area.width > w + 40 {
        f.render_widget(Paragraph::new(right).alignment(Alignment::Right), area);
    }
}

fn key(k: &str, label: &str) -> Vec<Span<'static>> {
    vec![
        Span::styled(format!(" {k} "), Style::new().fg(Color::Black).bg(TITLE).bold()),
        Span::styled(format!(" {label}  "), Style::new().fg(DIM)),
    ]
}

fn draw_footer(f: &mut Frame, area: Rect, app: &App) {
    if let Some((msg, err, _)) = &app.toast {
        let st = if *err { Style::new().fg(Color::Black).bg(ERR) } else { Style::new().fg(Color::Black).bg(DOWN) };
        f.render_widget(Paragraph::new(Span::styled(format!(" {msg} "), st.bold())), area);
        return;
    }
    let mut s: Vec<Span> = vec![];
    match app.screen {
        Screen::Profiles => {
            for (k, l) in [("⏎", "connect"), ("v", "paste link"), ("R", "new key"), ("m", "mode"), ("+", "site → direct"), ("n", "white list"), ("D", "DNS"),
                           ("L", "health"), ("e", "engine"), ("u", "usage"), ("b", "bandwidth"), ("r", "rename"), ("d", "delete"), ("Tab", "dashboard"), ("q", "quit")] {
                s.extend(key(k, l));
            }
        }
        Screen::Dashboard => {
            let mut keys = vec![("1-4", "tabs"), ("s", "speed test"), ("L", "health"), ("e", "engine"), ("u", "usage"), ("R", "new key"), ("x", "disconnect")];
            match app.tab {
                Tab::Overview => keys.push(("i", "refresh IP")),
                Tab::Connections => { keys.push(("↑↓", "scroll")); keys.push(("b", "top site → direct")); keys.push(("o", "open only")); }
                Tab::Dns => { keys.push(("↑↓", "scroll")); keys.push(("b", "top site → direct")); keys.push(("C", "clear")); }
                Tab::Log => { keys.push(("↑↓", "scroll")); keys.push(("C", "clear")); }
            }
            keys.extend([("Tab", "profiles"), ("?", "help"), ("q", "quit")]);
            for (k, l) in keys {
                s.extend(key(k, l));
            }
        }
    }
    f.render_widget(Paragraph::new(Line::from(s)), area);
}

// ---------------------------------------------------------------- profiles

fn mask(s: &str) -> String {
    let n = s.chars().count();
    if n <= 4 { "••••".into() } else { format!("{}••••••", s.chars().take(3).collect::<String>()) }
}

fn draw_profiles(f: &mut Frame, area: Rect, app: &App) {
    let [left, right] = Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)]).areas(area);

    let active = app.session.as_ref().map(|s| s.profile.uri.clone());
    let items: Vec<ListItem> = app
        .store
        .profiles
        .iter()
        .map(|p| {
            let u = Hy2Uri::parse(&p.uri).ok();
            let is_active = active.as_deref() == Some(p.uri.as_str());
            let dot = if is_active { Span::styled("● ", Style::new().fg(DOWN)) } else { Span::styled("  ", Style::new()) };
            let addr = u.as_ref().map(|u| format!("{}:{}", u.host, u.ports)).unwrap_or_else(|| "invalid link".into());
            let bw = match (p.up_mbps, p.down_mbps) {
                (Some(a), Some(b)) => format!(" ↑{a} ↓{b}"),
                _ => String::new(),
            };
            ListItem::new(vec![
                Line::from(vec![dot, Span::styled(p.name.clone(), Style::new().fg(TEXT).bold())]),
                Line::from(vec![
                    Span::raw("  "),
                    Span::styled(addr, Style::new().fg(DIM)),
                    Span::styled(bw, Style::new().fg(ACCENT)),
                ]),
            ])
        })
        .collect();

    let title = format!("profiles ({})", app.store.profiles.len());
    if items.is_empty() {
        let p = Paragraph::new(vec![
            Line::raw(""),
            Line::styled("  No profiles yet.", Style::new().fg(TEXT).bold()),
            Line::raw(""),
            Line::styled("  1. Copy your hy2:// link", Style::new().fg(DIM)),
            Line::styled("  2. Press  v  (or Ctrl+Shift+V)", Style::new().fg(DIM)),
            Line::styled("  3. Press  Enter  to connect", Style::new().fg(DIM)),
        ])
        .block(panel(&title));
        f.render_widget(p, left);
    } else {
        let list = List::new(items)
            .block(panel(&title))
            .highlight_style(Style::new().bg(SEL_BG))
            .highlight_symbol("▌");
        let mut st = ListState::default().with_selected(Some(app.sel));
        f.render_stateful_widget(list, left, &mut st);
    }

    // details of selected profile
    let mut lines: Vec<Line> = vec![];
    if let Some(p) = app.store.profiles.get(app.sel) {
        match Hy2Uri::parse(&p.uri) {
            Ok(u) => {
                let kv = |k: &str, v: String| {
                    Line::from(vec![
                        Span::styled(format!(" {k:<11}"), Style::new().fg(DIM)),
                        Span::styled(v, Style::new().fg(TEXT)),
                    ])
                };
                lines.push(kv("name", p.name.clone()));
                lines.push(kv("server", u.host.clone()));
                lines.push(kv("port(s)", u.ports.clone()));
                lines.push(kv("auth", mask(&u.auth)));
                lines.push(kv("sni", u.sni_or_host().to_string()));
                lines.push(kv("obfs", match &u.obfs {
                    Some(o) => format!("{o} ({})", mask(u.obfs_password.as_deref().unwrap_or(""))),
                    None => "none".into(),
                }));
                lines.push(kv("tls verify", if u.insecure { "OFF (insecure)".into() } else { "on".into() }));
                if u.pin_sha256.is_some() {
                    lines.push(kv("pinned", "sha256".into()));
                }
                lines.push(kv("bandwidth", match (p.up_mbps, p.down_mbps) {
                    (Some(a), Some(b)) => format!("↑ {a}  ↓ {b} Mbit/s  (Brutal)"),
                    _ => "auto (BBR) — press b to set".into(),
                }));
            }
            Err(e) => lines.push(Line::styled(format!(" invalid link: {e}"), Style::new().fg(ERR))),
        }
    }
    let s = &app.store.settings;
    lines.push(Line::raw(""));
    lines.push(Line::styled(" settings", Style::new().fg(TITLE).bold()));
    let flag = |b: bool| if b { "on" } else { "off" };
    let mode = match (s.tun, !s.proxy.trim().is_empty()) {
        (true, true) => format!("TUN (whole system) + browser proxy {}", s.proxy.trim()),
        (true, false) => "TUN (whole system)".to_string(),
        (false, true) => format!("proxy only {} — no root", s.proxy.trim()),
        (false, false) => "nothing enabled — press m".to_string(),
    };
    lines.push(Line::from(vec![
        Span::styled(" mode       ", Style::new().fg(DIM)),
        Span::styled(mode, Style::new().fg(ACCENT).bold()),
        Span::styled("  [m]", Style::new().fg(DIM)),
    ]));
    let ntv = if s.not_to_vpn {
        format!("on — {}", s.not_to_vpn_domains.join(", "))
    } else {
        "off".to_string()
    };
    lines.push(Line::from(vec![
        Span::styled(" notToVPN   ", Style::new().fg(DIM)),
        Span::styled(ntv, Style::new().fg(if s.not_to_vpn { DOWN } else { DIM })),
        Span::styled("  [n] edit  [N] on/off", Style::new().fg(DIM)),
    ]));
    lines.push(Line::styled(
        format!(" TUN {} mtu {}   bypass LAN {}   fastOpen {}", s.tun_name, s.mtu, flag(s.bypass_lan), flag(s.fast_open)),
        Style::new().fg(DIM),
    ));
    lines.push(Line::from(vec![
        Span::styled(" DNS        ", Style::new().fg(DIM)),
        Span::styled(if s.override_dns { s.dns.join(" → ") } else { "system".into() }, Style::new().fg(TEXT)),
        Span::styled("  [D]", Style::new().fg(DIM)),
    ]));
    let v6 = match (s.ipv6.as_str(), app.session.as_ref().and_then(|x| x.dns_server.as_ref()).map(|d| d.ipv6_on())) {
        ("off", _) => "off".to_string(),
        ("on", _) => "on".to_string(),
        (_, Some(true)) => "auto: on".to_string(),
        (_, Some(false)) => "auto: hidden (server has no IPv6)".to_string(),
        _ => "auto".to_string(),
    };
    lines.push(Line::styled(format!(" IPv6 {v6}   sysctl tuning {}", flag(s.tune_sysctl)), Style::new().fg(DIM)));
    lines.push(Line::styled(format!(" {}", app.paths.config_file.display()), Style::new().fg(DIM).italic()));
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(panel("details")), right);
}

// ---------------------------------------------------------------- dashboard

const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

fn tabs_line(app: &App) -> Line<'static> {
    let (open_t, open_u) = app.traffic.open_count();
    let names = [
        "Overview".to_string(),
        format!("Connections {}", open_t + open_u),
        format!("DNS {}", app.dns_log.len()),
        "Log".to_string(),
    ];
    let mut spans = vec![Span::raw(" ")];
    for (i, n) in names.iter().enumerate() {
        let sel = app.tab.idx() == i;
        let st = if sel { Style::new().fg(Color::Black).bg(ACCENT).bold() } else { Style::new().fg(DIM) };
        spans.push(Span::styled(format!(" {} ", i + 1), if sel { st } else { Style::new().fg(TITLE).bold() }));
        spans.push(Span::styled(format!("{n} "), st));
        spans.push(Span::raw("  "));
    }
    Line::from(spans)
}

fn draw_dashboard(f: &mut Frame, area: Rect, app: &App) {
    let Some(sess) = &app.session else {
        let pulse = ["·", "•", "●", "•"][(app.frame / 4 % 4) as usize];
        let p = Paragraph::new(vec![
            Line::raw(""),
            Line::styled(format!("{pulse}  Not connected  {pulse}"), Style::new().fg(TEXT).bold()),
            Line::styled("Tab → profiles, Enter → connect", Style::new().fg(DIM)),
        ])
        .alignment(Alignment::Center)
        .block(panel("dashboard"));
        f.render_widget(p, area);
        return;
    };
    let [tabs, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(area);
    f.render_widget(Paragraph::new(tabs_line(app)), tabs);

    if sess.connected_at.is_none() && app.tab == Tab::Overview {
        let [anim, rest] = Layout::vertical([Constraint::Length(9), Constraint::Min(3)]).areas(body);
        draw_connecting(f, anim, app);
        draw_logs(f, rest, app);
        return;
    }
    match app.tab {
        Tab::Overview => draw_overview(f, body, app),
        Tab::Connections => draw_conn_table(f, body, app),
        Tab::Dns => draw_dns_table(f, body, app),
        Tab::Log => draw_logs(f, body, app),
    }
}

/// "you ──●──── server" with a packet travelling back and forth.
fn draw_connecting(f: &mut Frame, area: Rect, app: &App) {
    let Some(s) = &app.session else { return };
    let block = panel("establishing tunnel");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let w = inner.width.saturating_sub(24).max(10) as usize;
    let t = (app.frame % (2 * w as u64)) as usize;
    let pos = if t < w { t } else { 2 * w - t - 1 };
    let mut path = String::new();
    for i in 0..w {
        path.push(if i == pos { '◆' } else if (i + app.frame as usize / 2).is_multiple_of(3) { '┄' } else { '─' });
    }
    let spin = SPIN[(app.frame % 10) as usize];
    let what = match &app.status {
        Status::Reconnecting(n) => format!("reconnecting, attempt {n}"),
        _ => "connecting".into(),
    };
    let lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled("   ◉ you ", Style::new().fg(TEXT).bold()),
            Span::styled(path, Style::new().fg(ACCENT)),
            Span::styled(" ◎ server", Style::new().fg(TEXT).bold()),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::styled(format!("   {spin} "), Style::new().fg(WARN).bold()),
            Span::styled(format!("{what} to {}:{}", s.uri.host, s.uri.ports), Style::new().fg(TEXT)),
            Span::styled(format!("   {}s", s.started.elapsed().as_secs()), Style::new().fg(DIM)),
        ]),
        Line::styled(
            format!("     QUIC + {} obfs · sni {}", s.uri.obfs.as_deref().unwrap_or("no"), s.uri.sni_or_host()),
            Style::new().fg(DIM),
        ),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_overview(f: &mut Frame, area: Rect, app: &App) {
    let [net, flow, mid, bottom] = Layout::vertical([
        Constraint::Percentage(40),
        Constraint::Length(4),
        Constraint::Length(9),
        Constraint::Min(5),
    ])
    .areas(area);
    draw_net(f, net, app);
    draw_flow(f, flow, app);
    let [pk, lat, ses] = Layout::horizontal([Constraint::Ratio(1, 3), Constraint::Ratio(1, 3), Constraint::Ratio(1, 3)]).areas(mid);
    draw_packets(f, pk, app);
    draw_latency(f, lat, app);
    draw_sessions(f, ses, app);
    let [live, top] = Layout::horizontal([Constraint::Percentage(62), Constraint::Percentage(38)]).areas(bottom);
    draw_live(f, live, app);
    draw_top(f, top, app);
}

fn graph(f: &mut Frame, area: Rect, data: &std::collections::VecDeque<f64>, color: Color, label: &str, now: f64) {
    let width = (area.width as usize * 2).max(2); // braille: 2 columns per cell
    let n = data.len().min(width);
    let pts: Vec<(f64, f64)> = data
        .iter()
        .skip(data.len() - n)
        .enumerate()
        .map(|(i, v)| ((width - n + i) as f64, *v))
        .collect();
    let max = pts.iter().map(|p| p.1).fold(0.0f64, f64::max).max(16.0 * 1024.0) * 1.15;
    let ds = Dataset::default()
        .marker(Marker::Braille)
        .graph_type(GraphType::Bar)
        .style(Style::new().fg(color))
        .data(&pts);
    let chart = Chart::new(vec![ds])
        .x_axis(Axis::default().bounds([0.0, width as f64]))
        .y_axis(Axis::default().bounds([0.0, max]));
    f.render_widget(chart, area);
    let tag = Line::from(vec![
        Span::styled(format!(" {label} "), Style::new().fg(color).bold()),
        Span::styled(format!("{} ", fmt_rate(now)), Style::new().fg(TEXT)),
        Span::styled(format!("max {} ", fmt_rate(max / 1.15)), Style::new().fg(DIM)),
    ]);
    f.render_widget(Paragraph::new(tag), Rect { height: 1, ..area });
}

fn draw_net(f: &mut Frame, area: Rect, app: &App) {
    let st = &app.stats;
    let block = panel(&format!("net · {}", app.store.settings.tun_name));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let [graphs, side] = Layout::horizontal([Constraint::Min(20), Constraint::Length(28)]).areas(inner);
    let [g1, g2] = Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(graphs);
    graph(f, g1, &st.down, DOWN, "▼ download", app.disp_down);
    graph(f, g2, &st.up, UP, "▲ upload", app.disp_up);

    let big = |arrow: &str, v: f64, c: Color| {
        Line::from(vec![
            Span::styled(format!(" {arrow} "), Style::new().fg(c).bold()),
            Span::styled(fmt_rate(v), Style::new().fg(c).bold()),
        ])
    };
    let small = |k: &str, v: String| {
        Line::from(vec![Span::styled(format!("   {k:<6}"), Style::new().fg(DIM)), Span::styled(v, Style::new().fg(TEXT))])
    };
    let lines = vec![
        big("▼", app.disp_down, DOWN),
        small("", fmt_mbit(app.disp_down)),
        small("peak", fmt_rate(st.down_peak)),
        small("total", fmt_bytes(st.down_total as f64)),
        Line::raw(""),
        big("▲", app.disp_up, UP),
        small("", fmt_mbit(app.disp_up)),
        small("peak", fmt_rate(st.up_peak)),
        small("total", fmt_bytes(st.up_total as f64)),
    ];
    let sideblock = Block::new().borders(ratatui::widgets::Borders::LEFT).border_style(Style::new().fg(BORDER));
    f.render_widget(Paragraph::new(lines).block(sideblock), side);
}

/// Animated data flow: arrows move faster when there is more traffic.
fn draw_flow(f: &mut Frame, area: Rect, app: &App) {
    let block = panel("flow");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let exit = app
        .stats
        .public_ip
        .as_deref()
        .and_then(|s| s.split_once("  ").map(|x| x.1.to_string()))
        .unwrap_or_else(|| "server".into());
    let ip = app.session.as_ref().and_then(|s| s.server_ips.first()).map(|i| format!(" {i}")).unwrap_or_default();
    let exit = format!("{exit}{ip}");
    let label_w = 8usize;
    let right = format!(" ◎ {}", exit);
    let w = (inner.width as usize).saturating_sub(label_w + right.chars().count() + 2).max(6);
    let lane = |offset: f64, rev: bool, active: bool, c: Color| -> Span<'static> {
        let off = offset as usize;
        let s: String = (0..w)
            .map(|i| {
                let k = if rev { (i + off) % 6 } else { (w - i + off) % 6 };
                if !active { '┄' } else if k == 0 { if rev { '◂' } else { '▸' } } else if k == 1 { '━' } else { '─' }
            })
            .collect();
        Span::styled(s, Style::new().fg(if active { c } else { BORDER }))
    };
    let lines = vec![
        Line::from(vec![
            Span::styled(" ◉ you   ", Style::new().fg(TEXT).bold()),
            lane(app.flow_up, false, app.disp_up > 512.0, UP),
            Span::styled(right.clone(), Style::new().fg(TEXT).bold()),
        ]),
        Line::from(vec![
            Span::styled("         ", Style::new()),
            lane(app.flow_down, true, app.disp_down > 512.0, DOWN),
            Span::styled(format!("  ▼ {}", fmt_rate(app.disp_down)), Style::new().fg(DOWN)),
        ]),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

fn spark_line(data: &std::collections::VecDeque<u64>, w: usize) -> Vec<u64> {
    data.iter().rev().take(w).rev().copied().collect()
}

fn kvline(k: &str, v: String, c: Color) -> Line<'static> {
    Line::from(vec![Span::styled(format!(" {k:<9}"), Style::new().fg(DIM)), Span::styled(v, Style::new().fg(c))])
}

fn fmt_num(n: u64) -> String {
    if n >= 1_000_000 { format!("{:.1}M", n as f64 / 1e6) } else if n >= 10_000 { format!("{:.1}k", n as f64 / 1e3) } else { n.to_string() }
}

fn draw_packets(f: &mut Frame, area: Rect, app: &App) {
    let st = &app.stats;
    let block = panel("packets");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let [txt, s1, s2] = Layout::vertical([Constraint::Length(3), Constraint::Length(2), Constraint::Min(1)]).areas(inner);
    let errc = if st.if_errors + st.if_dropped > 0 { WARN } else { TEXT };
    f.render_widget(
        Paragraph::new(vec![
            kvline("▼ in", format!("{}/s  Σ {}", fmt_num(st.rx_pps_now), fmt_num(st.rx_packets)), DOWN),
            kvline("▲ out", format!("{}/s  Σ {}", fmt_num(st.tx_pps_now), fmt_num(st.tx_packets)), UP),
            kvline("err/drop", format!("{} / {}", st.if_errors, st.if_dropped), errc),
        ]),
        txt,
    );
    let w = inner.width as usize;
    f.render_widget(Sparkline::default().data(spark_line(&st.rx_pps, w)).style(Style::new().fg(DOWN)), s1);
    f.render_widget(Sparkline::default().data(spark_line(&st.tx_pps, w)).style(Style::new().fg(UP)), s2);
}

fn draw_latency(f: &mut Frame, area: Rect, app: &App) {
    let Some(s) = &app.session else { return };
    let st = &app.stats;
    let (lat_txt, lat_col) = match st.latency {
        Some(ms) if ms < 150 => (format!("{ms} ms"), DOWN),
        Some(ms) if ms < 400 => (format!("{ms} ms"), WARN),
        Some(ms) => (format!("{ms} ms"), ERR),
        None if st.lat_fail > 0 => ("timeout".into(), ERR),
        None => ("…".into(), DIM),
    };
    let block = panel("latency · core");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let [txt, sp] = Layout::vertical([Constraint::Length(4), Constraint::Min(1)]).areas(inner);
    let (mn, mx) = st.lat.iter().fold((u64::MAX, 0), |(a, b), &v| (a.min(v), b.max(v)));
    let jitter = if st.lat.len() > 1 { format!("  min {mn} max {mx}") } else { String::new() };
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(" rtt      ", Style::new().fg(DIM)),
                Span::styled(lat_txt, Style::new().fg(lat_col).bold()),
                Span::styled(jitter, Style::new().fg(DIM)),
            ]),
            kvline("cpu/mem", format!("{:.1}%  {}", st.cpu, fmt_bytes(st.rss_kb as f64 * 1024.0)), TEXT),
            kvline("reconn.", format!("{} quic · {} core", s.reconnects, s.restarts), TEXT),
            kvline("exit", st.public_ip.clone().unwrap_or_else(|| "…".into()), ACCENT),
        ]),
        txt,
    );
    f.render_widget(Sparkline::default().data(spark_line(&st.lat, sp.width as usize)).style(Style::new().fg(lat_col)), sp);
}

fn draw_sessions(f: &mut Frame, area: Rect, app: &App) {
    let t = &app.traffic;
    let st = &app.stats;
    let (ot, ou) = t.open_count();
    let block = panel("sessions");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let [txt, sp] = Layout::vertical([Constraint::Length(4), Constraint::Min(1)]).areas(inner);
    let avg = st.dns_ms_sum.checked_div(st.dns_queries).unwrap_or(0);
    let new_s: u64 = st.conn_rate.iter().rev().take(2).sum();
    f.render_widget(
        Paragraph::new(vec![
            kvline("open", format!("{ot} tcp · {ou} udp   +{new_s}/s"), TEXT),
            kvline("total", format!("{} tcp · {} udp", fmt_num(t.total_tcp), fmt_num(t.total_udp)), TEXT),
            kvline("errors", t.errors.to_string(), if t.errors > 0 { WARN } else { TEXT }),
            match app.session.as_ref().and_then(|s| s.mixed.as_ref()) {
                Some(m) => kvline("proxy", format!("{} · {} active · {} total", m.listen,
                    m.c.active.load(std::sync::atomic::Ordering::Relaxed),
                    m.c.total.load(std::sync::atomic::Ordering::Relaxed)), ACCENT),
                None => match app.session.as_ref().and_then(|s| s.bypass.as_ref()) {
                    Some(b) => kvline("direct", format!("{} IPs outside the tunnel (notToVPN)", b.count()), DOWN),
                    None => kvline("dns", format!("{} q · {} ms avg · {} fail", fmt_num(st.dns_queries), avg, st.dns_fail), TEXT),
                },
            },
        ]),
        txt,
    );
    f.render_widget(Sparkline::default().data(spark_line(&st.conn_rate, sp.width as usize)).style(Style::new().fg(TITLE)), sp);
}

fn conn_dest(app: &App, c: &crate::traffic::Conn) -> (String, String) {
    let dst = c.dst.clone().unwrap_or_else(|| "(udp session)".into());
    let name = c.domain.clone().unwrap_or_default();
    let _ = app;
    (dst, name)
}

fn draw_live(f: &mut Frame, area: Rect, app: &App) {
    let h = area.height.saturating_sub(2) as usize;
    let w = area.width.saturating_sub(2) as usize;
    let lines: Vec<Line> = app
        .traffic
        .conns
        .iter()
        .rev()
        .take(h)
        .map(|c| {
            let (dot, dc) = match (c.is_open(), &c.error) {
                (true, _) => ("●", DOWN),
                (false, Some(_)) => ("✕", ERR),
                (false, None) => ("○", DIM),
            };
            let fresh = c.opened.elapsed().as_millis() < 1200;
            let (dst, name) = conn_dest(app, c);
            let who = if name.is_empty() { dst.clone() } else { format!("{name}  {dst}") };
            let app_s = c.app.clone().unwrap_or_default();
            let mut s = vec![
                Span::styled(format!(" {dot} "), Style::new().fg(dc)),
                Span::styled(format!("{} ", c.time), Style::new().fg(DIM)),
                Span::styled(format!("{:<5}", match (c.via, c.proto) { ("socks", _) => "SOCK", ("http", _) => "HTTP", (_, crate::traffic::Proto::Tcp) => "TCP", _ => "UDP" }), Style::new().fg(TITLE)),
                Span::styled(format!("{app_s:<12.12} "), Style::new().fg(ACCENT)),
            ];
            let rest = w.saturating_sub(30);
            let who: String = who.chars().take(rest).collect();
            s.push(Span::styled(who, if fresh { Style::new().fg(Color::White).bold() } else { Style::new().fg(TEXT) }));
            Line::from(s)
        })
        .collect();
    f.render_widget(Paragraph::new(lines).block(panel("live connections")), area);
}

fn draw_top(f: &mut Frame, area: Rect, app: &App) {
    let h = area.height.saturating_sub(2) as usize;
    let w = area.width.saturating_sub(2) as usize;
    let top = app.traffic.top_domains(h);
    let max = top.first().map(|x| x.1).unwrap_or(1).max(1);
    let bar_w = (w / 3).max(4);
    let name_w = w.saturating_sub(bar_w + 7);
    let lines: Vec<Line> = top
        .iter()
        .map(|(d, n)| {
            let filled = ((*n as f64 / max as f64) * bar_w as f64).ceil() as usize;
            let name: String = if d.chars().count() > name_w {
                let tail: String = d.chars().rev().take(name_w.saturating_sub(1)).collect::<Vec<_>>().into_iter().rev().collect();
                format!("…{tail}")
            } else {
                d.clone()
            };
            Line::from(vec![
                Span::styled(format!(" {name:<name_w$} "), Style::new().fg(TEXT)),
                Span::styled("▆".repeat(filled), Style::new().fg(ACCENT)),
                Span::styled("▁".repeat(bar_w - filled.min(bar_w)), Style::new().fg(BORDER)),
                Span::styled(format!(" {n:>3}"), Style::new().fg(DIM)),
            ])
        })
        .collect();
    let body = if lines.is_empty() { vec![Line::styled(" waiting for traffic…", Style::new().fg(DIM))] } else { lines };
    f.render_widget(Paragraph::new(body).block(panel("top destinations")), area);
}

fn draw_conn_table(f: &mut Frame, area: Rect, app: &App) {
    let rows_h = area.height.saturating_sub(3) as usize;
    let list: Vec<&crate::traffic::Conn> =
        app.traffic.conns.iter().rev().filter(|c| !app.only_open || c.is_open()).collect();
    let rows: Vec<Row> = list
        .iter()
        .skip(app.conn_scroll)
        .take(rows_h)
        .map(|c| {
            let (state, sc) = match (c.is_open(), &c.error) {
                (true, _) => ("● open".to_string(), DOWN),
                (false, Some(e)) => (format!("✕ {}", e.chars().take(24).collect::<String>()), ERR),
                (false, None) => ("○ closed".to_string(), DIM),
            };
            let dur = c.closed.unwrap_or_else(std::time::Instant::now).duration_since(c.opened).as_secs();
            let (dst, name) = conn_dest(app, c);
            Row::new(vec![
                Cell::from(c.time.clone()).style(Style::new().fg(DIM)),
                Cell::from(match (c.via, c.proto) { ("socks", _) => "SOCK", ("http", _) => "HTTP", (_, crate::traffic::Proto::Tcp) => "TCP", _ => "UDP" }).style(Style::new().fg(TITLE)),
                Cell::from(c.app.clone().unwrap_or_else(|| "·".into())).style(Style::new().fg(ACCENT)),
                Cell::from(dst).style(Style::new().fg(TEXT)),
                Cell::from(name).style(Style::new().fg(Color::White)),
                Cell::from(fmt_dur(dur)).style(Style::new().fg(DIM)),
                Cell::from(state).style(Style::new().fg(sc)),
            ])
        })
        .collect();
    let (ot, ou) = app.traffic.open_count();
    let title = format!(
        "connections · {} open ({ot} tcp, {ou} udp) · {}{}",
        ot + ou,
        if app.only_open { "open only [o]" } else { "all [o]" },
        if app.conn_scroll > 0 { format!(" · ↑{}", app.conn_scroll) } else { String::new() }
    );
    let t = Table::new(
        rows,
        [
            Constraint::Length(8), Constraint::Length(5), Constraint::Length(14), Constraint::Length(24),
            Constraint::Min(16), Constraint::Length(8), Constraint::Length(26),
        ],
    )
    .header(
        Row::new(["time", "", "app", "destination", "domain", "dur", "state"])
            .style(Style::new().fg(DIM).add_modifier(Modifier::UNDERLINED)),
    )
    .block(panel(&title));
    f.render_widget(t, area);
}

fn draw_dns_table(f: &mut Frame, area: Rect, app: &App) {
    let rows_h = area.height.saturating_sub(3) as usize;
    let rows: Vec<Row> = app
        .dns_log
        .iter()
        .rev()
        .skip(app.dns_scroll)
        .take(rows_h)
        .map(|e| {
            let sc = if e.status == "NOERROR" { DOWN } else if e.status == "NXDOMAIN" { WARN } else { ERR };
            let ans = if !e.ips.is_empty() {
                let mut a = e.ips.iter().take(2).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
                if e.ips.len() > 2 { a.push_str(&format!(" +{}", e.ips.len() - 2)); }
                a
            } else if let Some(c) = &e.cname {
                format!("→ {c}")
            } else {
                "—".into()
            };
            let msc = if e.ms < 80 { DOWN } else if e.ms < 300 { WARN } else { ERR };
            Row::new(vec![
                Cell::from(e.time.clone()).style(Style::new().fg(DIM)),
                Cell::from(format!("{:>4}ms", e.ms)).style(Style::new().fg(msc)),
                Cell::from(if e.direct { format!("{}⇢", e.qtype) } else if e.tcp { format!("{}/t", e.qtype) } else { e.qtype.clone() })
                    .style(Style::new().fg(if e.direct { DOWN } else { TITLE })),
                Cell::from(e.name.clone()).style(Style::new().fg(Color::White)),
                Cell::from(ans).style(Style::new().fg(TEXT)),
                Cell::from(e.status.clone()).style(Style::new().fg(sc)),
            ])
        })
        .collect();
    let st = &app.stats;
    let avg = st.dns_ms_sum.checked_div(st.dns_queries).unwrap_or(0);
    let title = format!("dns · {} queries · avg {avg} ms · {} failed{}", st.dns_queries, st.dns_fail,
        if app.dns_scroll > 0 { format!(" · ↑{}", app.dns_scroll) } else { String::new() });
    let t = Table::new(
        rows,
        [Constraint::Length(8), Constraint::Length(7), Constraint::Length(7), Constraint::Min(20), Constraint::Length(36), Constraint::Length(9)],
    )
    .header(Row::new(["time", "rtt", "type", "domain", "answer", "status"]).style(Style::new().fg(DIM).add_modifier(Modifier::UNDERLINED)))
    .block(panel(&title));
    if app.dns_log.is_empty() {
        let msg = if app.session.as_ref().map(|s| s.dns_server.is_some()).unwrap_or(false) {
            " no DNS queries yet"
        } else {
            " DNS logging is off (override_dns = false in config)"
        };
        f.render_widget(Paragraph::new(Line::styled(msg, Style::new().fg(DIM))).block(panel("dns")), area);
    } else {
        f.render_widget(t, area);
    }
}

fn draw_logs(f: &mut Frame, area: Rect, app: &App) {
    let h = area.height.saturating_sub(2) as usize;
    let total = app.logs.len();
    let end = total.saturating_sub(app.log_scroll);
    let start = end.saturating_sub(h);
    let lines: Vec<Line> = app
        .logs
        .iter()
        .skip(start)
        .take(end - start)
        .map(|l| {
            let (tag, c) = match l.level {
                Level::Debug => ("DBG", DIM),
                Level::Info => ("INF", TITLE),
                Level::Warn => ("WRN", WARN),
                Level::Error => ("ERR", ERR),
            };
            Line::from(vec![
                Span::styled(format!(" {} ", l.time), Style::new().fg(DIM)),
                Span::styled(format!("{tag} "), Style::new().fg(c).bold()),
                Span::styled(l.msg.clone(), Style::new().fg(TEXT)),
                Span::styled(if l.fields.is_empty() { String::new() } else { format!("  {}", l.fields) }, Style::new().fg(DIM)),
            ])
        })
        .collect();
    let title = if app.log_scroll > 0 { format!("log  (↑{} — End to follow)", app.log_scroll) } else { "log".into() };
    f.render_widget(Paragraph::new(lines).block(panel(&title)), area);
}

// ---------------------------------------------------------------- popups

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width.saturating_sub(2));
    let h = h.min(area.height.saturating_sub(2));
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}

fn draw_popup(f: &mut Frame, app: &App) {
    match &app.popup {
        Popup::None => {}
        Popup::Input { title, hint, buf, .. } => {
            let r = centered(f.area(), 90, 7);
            f.render_widget(Clear, r);
            let inner_w = r.width.saturating_sub(4) as usize;
            let chars: Vec<char> = buf.chars().collect();
            let shown: String = chars.iter().skip(chars.len().saturating_sub(inner_w.saturating_sub(1))).collect();
            let p = Paragraph::new(vec![
                Line::styled(hint.clone(), Style::new().fg(DIM)),
                Line::raw(""),
                Line::from(vec![
                    Span::styled(shown, Style::new().fg(TEXT)),
                    Span::styled("█", Style::new().fg(ACCENT).add_modifier(Modifier::SLOW_BLINK)),
                ]),
            ])
            .block(panel(title.trim()).border_style(Style::new().fg(ACCENT)));
            f.render_widget(p, r);
        }
        Popup::Dns { sel, adding, reset_armed } => {
            let list = &app.store.settings.dns;
            let bench = if app.dns_benching || !app.dns_bench.is_empty() { app.dns_bench.len().min(8) as u16 + 2 } else { 0 };
            let h = (list.len() as u16 + 12 + bench).min(f.area().height.saturating_sub(2));
            let r = centered(f.area(), 74, h);
            f.render_widget(Clear, r);
            let mut lines = vec![
                Line::styled(" Order = priority: the first server is asked first, the next one if it fails.", Style::new().fg(DIM)),
                Line::raw(""),
            ];
            for (i, ip) in list.iter().enumerate() {
                let selected = i == *sel;
                let ms = match app.dns_times.get(ip) {
                    Some(Some(ms)) => Span::styled(format!("{ms:>5} ms"), Style::new().fg(if *ms < 80 { DOWN } else if *ms < 250 { WARN } else { ERR })),
                    Some(None) => Span::styled("  no answer", Style::new().fg(ERR)),
                    None => Span::raw(""),
                };
                let mark = if selected { "▶" } else { " " };
                let st = if selected { Style::new().fg(Color::Black).bg(TITLE).bold() } else { Style::new().fg(TEXT) };
                lines.push(Line::from(vec![
                    Span::styled(format!(" {mark} {}. ", i + 1), Style::new().fg(DIM)),
                    Span::styled(format!(" {ip:<18} "), st),
                    Span::styled(format!(" {:<11}", crate::dns::provider_of(ip)), Style::new().fg(DIM)),
                    ms,
                    if i == 0 { Span::styled("  primary", Style::new().fg(ACCENT)) } else { Span::raw("") },
                ]));
            }
            if app.dns_benching || !app.dns_bench.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::styled(if app.dns_benching { " testing all providers through the tunnel…" } else { " all providers, fastest first (f = use the top 2):" }, Style::new().fg(ACCENT)));
                for (name, ip, t) in app.dns_bench.iter().take(8) {
                    let (txt, col) = match t {
                        Some(ms) => (format!("{ms:>5} ms"), if *ms < 80 { DOWN } else if *ms < 250 { WARN } else { ERR }),
                        None => ("  no answer".to_string(), ERR),
                    };
                    let used = if list.contains(ip) { "  ✓ in use" } else { "" };
                    lines.push(Line::from(vec![
                        Span::styled(format!("   {name:<11} {ip:<16}"), Style::new().fg(TEXT)),
                        Span::styled(txt, Style::new().fg(col)),
                        Span::styled(used, Style::new().fg(DIM)),
                    ]));
                }
            }
            lines.push(Line::raw(""));
            if let Some(buf) = adding {
                lines.push(Line::from(vec![
                    Span::styled(" add: ", Style::new().fg(ACCENT).bold()),
                    Span::styled(buf.clone(), Style::new().fg(TEXT)),
                    Span::styled("█", Style::new().fg(ACCENT)),
                ]));
                lines.push(Line::styled(" IP(s) or: cloudflare google quad9 dnssb uncensored dns4eu adguard opendns", Style::new().fg(DIM)));
            } else {
                let k = |key: &str, l: &str| vec![Span::styled(format!(" {key} "), Style::new().fg(Color::Black).bg(TITLE).bold()), Span::styled(format!(" {l} "), Style::new().fg(DIM))];
                let mut l1 = vec![];
                for (a, b) in [("a", "add"), ("d", "delete"), ("K/J", "priority ↑↓"), ("t", "test mine")] { l1.extend(k(a, b)); }
                let mut l2 = vec![];
                for (a, b) in [("b", "test all providers"), ("f", "use fastest"), ("r r", "reset"), ("Esc", "close")] { l2.extend(k(a, b)); }
                lines.push(Line::from(l1));
                lines.push(Line::from(l2));
                if *reset_armed {
                    lines.push(Line::styled(" press r again to reset to 1.1.1.1, 8.8.8.8", Style::new().fg(WARN).bold()));
                }
            }
            let live = app.session.as_ref().is_some_and(|s| s.dns_server.is_some());
            let title = if live { "DNS servers — changes apply live" } else { "DNS servers — saved for next runs" };
            f.render_widget(Paragraph::new(lines).block(panel(title).border_style(Style::new().fg(ACCENT))), r);
        }
        Popup::Confirm { text, .. } => {
            let r = centered(f.area(), (text.chars().count() as u16 + 6).max(30), 3);
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(Span::styled(text.clone(), Style::new().fg(TEXT).bold()))
                    .alignment(Alignment::Center)
                    .block(panel("confirm").border_style(Style::new().fg(ERR))),
                r,
            );
        }
        Popup::Health => draw_health(f, app),
        Popup::Engine => draw_engine(f, app),
        Popup::Direct { sel, adding } => draw_direct(f, app, *sel, adding.as_deref()),
        Popup::Usage { view, since } => draw_usage(f, app, *view, *since),
        Popup::Speed => draw_speed(f, app),
        Popup::Help => {
            let r = centered(f.area(), 76, 34);
            f.render_widget(Clear, r);
            let h = |k: &str, d: &str| {
                Line::from(vec![Span::styled(format!("  {k:<16}"), Style::new().fg(TITLE).bold()), Span::styled(d.to_string(), Style::new().fg(TEXT))])
            };
            let lines = vec![
                Line::styled(" profiles", Style::new().fg(ACCENT).bold()),
                h("Enter / c", "connect selected profile (full-system VPN)"),
                h("v / p", "add link(s) from system clipboard"),
                h("Ctrl+Shift+V", "paste anywhere — links are added instantly"),
                h("a", "add by typing / pasting into a box"),
                h("m", "mode: TUN+proxy / proxy only / TUN only"),
                h("n / + / N", "white list (notToVPN) / add a site now / on-off"),
                h("D", "DNS servers: add, delete, priority, reset"),
                h("b", "bandwidth up/down Mbit/s (Brutal = faster)"),
                h("R", "fresh key for this computer from the server"),
                h("L / u", "health check / traffic per day"),
                h("r / d", "rename / delete"),
                Line::raw(""),
                Line::styled(" dashboard", Style::new().fg(ACCENT).bold()),
                h("1 2 3 4 / ← →", "overview · connections · DNS · log"),
                h("o", "connections: only open / all"),
                h("x", "disconnect (DNS + routes restored)"),
                h("r", "reconnect"),
                h("i", "refresh exit IP"),
                h("s", "speed test through the VPN"),
                h("b", "connections/DNS: the top site goes direct (notToVPN)"),
                h("↑ ↓ PgUp/Dn End", "scroll current table / follow"),
                h("C", "clear current table"),
                Line::raw(""),
                h("Tab", "switch screen"),
                h("q / Ctrl+C", "quit (always disconnects cleanly)"),
                Line::raw(""),
                Line::styled("  any key closes this help", Style::new().fg(DIM)),
            ];
            f.render_widget(Paragraph::new(lines).block(panel("help").border_style(Style::new().fg(ACCENT))), r);
        }
    }
}

#[cfg(test)]
mod render_tests {
    use super::*;
    use crate::app::{App, Screen, Session, Status, Tab};
    use crate::store::{Paths, Profile, Store};
    use ratatui::backend::TestBackend;
    use std::time::{Duration, Instant};

    fn dump(app: &App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        let buf = t.backend().buffer().clone();
        (0..h)
            .map(|y| (0..w).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn demo() -> App {
        let mut store = Store::default();
        store.profiles.push(Profile {
            name: "lab (Netherlands)".into(),
            uri: "hy2://secretpass@vpn.example.com:45765?obfs=salamander&obfs-password=obfspw&sni=vpn.example.com#lab".into(),
            up_mbps: Some(50),
            down_mbps: Some(200),
            ..Default::default()
        });
        store.profiles.push(Profile { name: "backup".into(), uri: "hy2://pw@203.0.113.9:443".into(), ..Default::default() });
        App::new(Paths::detect(), store, None)
    }

    /// The engine popup and the download strip, with downloads running.
    #[test]
    fn engine_popup_and_download_bars() {
        use std::sync::atomic::Ordering::Relaxed;
        let mut app = demo();
        let p = std::sync::Arc::new(crate::download::Progress::default());
        p.total.store(30_000_000, Relaxed);
        p.have.store(12_600_000, Relaxed);
        p.speed.store(4_200_000, Relaxed);
        p.streams.store(8, Relaxed);
        let q = std::sync::Arc::new(crate::download::Progress::default());
        app.downloads = vec![("Xray".into(), p, Instant::now()), ("hysteria".into(), q, Instant::now())];
        app.frame = 7;
        app.popup = Popup::Engine;
        let s = dump(&app, 120, 32);
        if std::env::var("SHOW").is_ok() {
            println!("{s}");
        }
        assert!(s.contains("1  Xray") && s.contains("2  hysteria"));
        assert!(s.contains(" VPN ") && s.contains("42%") && s.contains("8 streams"));
        assert!(s.contains("asking GitHub"));
        app.popup = Popup::None;
        let d = dump(&app, 120, 32);
        if std::env::var("SHOW").is_ok() {
            println!("{d}");
        }
        assert!(d.contains("downloading cores"));
        app.store.settings.download_via = "direct".into();
        app.popup = Popup::Engine;
        assert!(dump(&app, 120, 32).contains(" noVPN "));
    }

    #[test]
    #[ignore]
    fn show_screens() {
        let mut app = demo();
        println!("{}\n", dump(&app, 120, 24));
        let p = app.store.profiles[0].clone();
        app.session = Some(Session {
            uri: crate::uri::Hy2Uri::parse(&p.uri).unwrap(),
            profile: p,
            server_ips: vec!["203.0.113.7".parse().unwrap()],
            cfg_path: "/nonexistent".into(),
            child: None,
            started: Instant::now() - Duration::from_secs(3725),
            connected_at: Some(Instant::now() - Duration::from_secs(3720)),
            restarts: 0, reconnects: 1, next_restart: None, dns: None, dns_server: None, mixed: None, bypass: None, sysctl_restore: vec![], quic_blocked: None, engine: crate::app::Engine::Hysteria, xray_routes: None,
        });
        app.status = Status::Connected;
        app.screen = Screen::Dashboard;
        for i in 0..400 {
            let x = i as f64 / 9.0;
            app.stats.down.push_back((x.sin().abs() * 9.0 + (i % 17) as f64 * 0.3) * 1024.0 * 1024.0);
            app.stats.up.push_back(((x * 0.7).cos().abs() * 1.5) * 1024.0 * 1024.0);
        }
        app.stats.down_now = 8.4 * 1024.0 * 1024.0; app.stats.up_now = 1.1 * 1024.0 * 1024.0;
        app.stats.down_peak = 11.2 * 1024.0 * 1024.0; app.stats.up_peak = 2.0 * 1024.0 * 1024.0;
        app.stats.down_total = 3_400_000_000; app.stats.up_total = 220_000_000;
        app.stats.latency = Some(96); app.stats.cpu = 7.5; app.stats.rss_kb = 41_000;
        app.stats.lat.extend([90, 95, 120, 96, 101, 93, 96, 140, 98, 96]);
        app.stats.public_ip = Some("203.0.113.7  Netherlands, Amsterdam".into());
        app.log(crate::core::Level::Info, "DNS → 1.1.1.1, 8.8.8.8 (through tunnel), queries logged");
        app.push_test_log(crate::core::parse_log(r#"{"level":"info","msg":"connected to server","addr":"203.0.113.7:45765","udpEnabled":true,"count":2}"#));
        let names = [("github.com","140.82.121.4"),("www.youtube.com","142.250.74.14"),("api.telegram.org","149.154.167.220"),("rr3---sn-4g5e6nsz.googlevideo.com","173.194.18.40"),("discord.com","162.159.137.232")];
        for (i,(n,ip)) in names.iter().enumerate() {
            app.dns_log.push_back(crate::dns::DnsEvent{ time:"09:58:0".to_string()+&i.to_string(), name:n.to_string(), qtype:"A".into(), ips:vec![ip.parse().unwrap()], cname:None, ms: 40+i as u64*37, status:"NOERROR".into(), tcp: i==3, direct: i==2 });
            app.traffic.learn_dns(n, &[ip.parse().unwrap()]);
        }
        app.dns_log.push_back(crate::dns::DnsEvent{ time:"09:58:09".into(), name:"nonexistent.example".into(), qtype:"AAAA".into(), ips:vec![], cname:None, ms: 120, status:"NXDOMAIN".into(), tcp:false, direct:false });
        for (i, (_, ip)) in names.iter().cycle().take(14).enumerate() {
            let ev = format!(r#"{{"level":"debug","msg":"TUN TCP request","addr":"100.100.100.101:{}","reqAddr":"{}:443"}}"#, 40000+i, ip);
            app.traffic.on_log(&crate::core::parse_log(&ev));
            if i % 3 == 0 {
                let ev = format!(r#"{{"level":"debug","msg":"TUN TCP closed","addr":"100.100.100.101:{}","reqAddr":"{}:443"}}"#, 40000+i, ip);
                app.traffic.on_log(&crate::core::parse_log(&ev));
            }
        }
        app.traffic.on_log(&crate::core::parse_log(r#"{"level":"warn","msg":"TUN TCP error","addr":"100.100.100.101:40013","reqAddr":"162.159.137.232:443","error":"connection reset"}"#));
        app.traffic.on_log(&crate::core::parse_log(r#"{"level":"debug","msg":"TUN UDP request","addr":"100.100.100.101:5353"}"#));
        let apps: std::collections::HashMap<u16,String> = (0..14u16).map(|i| (40000+i, ["firefox","telegram-deskto","curl","mpv"][i as usize % 4].to_string())).collect();
        app.traffic.set_apps(&apps);
        for i in 0..300u64 { app.stats.rx_pps.push_back(800 + (i*37)%900); app.stats.tx_pps.push_back(300+(i*13)%400); app.stats.conn_rate.push_back((i*7)%5); }
        app.stats.rx_pps_now = 1340; app.stats.tx_pps_now = 512; app.stats.rx_packets = 2_340_000; app.stats.tx_packets = 910_000;
        app.stats.dns_queries = 6; app.stats.dns_ms_sum = 6*95; app.stats.dns_fail = 1;
        app.disp_down = app.stats.down_now; app.disp_up = app.stats.up_now; app.flow_down = 7.0; app.flow_up = 3.0; app.frame = 30;
        for t in [Tab::Overview, Tab::Connections, Tab::Dns] {
            app.tab = t;
            println!("{}\n", dump(&app, 130, 44));
        }
        // connecting animation
        if let Some(s) = &mut app.session { s.connected_at = None; }
        app.status = Status::Connecting; app.tab = Tab::Overview;
        println!("{}", dump(&app, 130, 16));
        app.session = None; // avoid Drop side effects mattering
        app.speed = Some(Ok(47.3));
        app.usage.add(1_200_000_000, 90_000_000);
        app.popup = Popup::Health;
        println!("{}\n", dump(&app, 120, 30));
        app.popup = Popup::Usage { view: 1, since: 0 }; app.frame = 50;
        println!("{}\n", dump(&app, 120, 30));
        app.popup = Popup::Speed;
        println!("{}\n", dump(&app, 120, 30));
        app.store.settings.not_to_vpn = true;
        app.store.settings.not_to_vpn_domains = vec!["ru".into(), "example.com".into(), "gosuslugi.ru".into()];
        app.popup = Popup::Direct { sel: 1, adding: None };
        println!("{}\n", dump(&app, 120, 30));
    }
}

// ---------------------------------------------------------------- extras

/// Connection grade from latency and failed probes: A+ … F.
fn grade(app: &App) -> (&'static str, Color) {
    let st = &app.stats;
    if st.lat_fail >= 3 {
        return ("F", ERR);
    }
    let n = st.lat.len().min(10);
    if n == 0 {
        return ("…", DIM);
    }
    let last: Vec<u64> = st.lat.iter().rev().take(n).copied().collect();
    let avg = last.iter().sum::<u64>() as f64 / n as f64;
    let jitter = last.iter().map(|v| (*v as f64 - avg).abs()).sum::<f64>() / n as f64;
    let score = avg + jitter * 2.0;
    match score as u64 {
        0..=70 => ("A+", DOWN),
        71..=140 => ("A", DOWN),
        141..=240 => ("B", TITLE),
        241..=400 => ("C", WARN),
        _ => ("D", ERR),
    }
}

fn check(ok: Option<bool>, label: &str, detail: String) -> Line<'static> {
    let (m, c) = match ok {
        Some(true) => ("✓", DOWN),
        Some(false) => ("✗", ERR),
        None => ("•", WARN),
    };
    Line::from(vec![
        Span::styled(format!("  {m} "), Style::new().fg(c).bold()),
        Span::styled(format!("{label:<31}"), Style::new().fg(TEXT)),
        Span::styled(detail, Style::new().fg(DIM)),
    ])
}

fn draw_health(f: &mut Frame, app: &App) {
    let r = centered(f.area(), 100, 24);
    f.render_widget(Clear, r);
    let s = &app.store.settings;
    let sess = app.session.as_ref();
    let on = app.status == Status::Connected;
    let mut l = vec![Line::styled("  Is everything protected? (live)", Style::new().fg(DIM)), Line::raw("")];
    l.push(check(Some(on), "VPN connected", sess.map(|x| x.profile.name.clone()).unwrap_or_else(|| "off".into())));
    if sess.is_some() {
        let xray = sess.is_some_and(|x| x.engine == crate::app::Engine::Xray);
        l.push(check(xray.then_some(true), "engine", app.engine_note.clone()));
    }
    l.push(match &app.last_auto {
        None => check(Some(true), "auto-reconnects", "none this run".into()),
        Some((t, why)) => check(None, "auto-reconnects", format!("{} — last at {t}: {why}", app.auto_reconnects)),
    });
    if app.call_active() {
        l.push(check(Some(true), "call in progress", "auto-repair paused while it runs".into()));
    }
    l.push(if s.tun {
        check(Some(on && crate::net::iface_exists(&s.tun_name)), "whole system (TUN)", format!("device {}", s.tun_name))
    } else {
        check(None, "proxy only", format!("apps must use {}", s.proxy))
    });
    let dns_in = sess.is_some_and(|x| x.dns.is_some());
    let fwd = sess.is_some_and(|x| x.dns_server.is_some());
    l.push(check(Some(dns_in || !s.tun), "DNS through the tunnel", if dns_in && fwd {
        format!("{} → {}   [f] hy2tui DNS off", crate::dns::LISTEN_IP, s.dns.join(", "))
    } else if dns_in {
        format!("{} directly, IPv6 off (hy2tui DNS off, like the phone)   [f] on", s.dns.join(", "))
    } else {
        "system DNS".into()
    }));
    let srv = sess.and_then(|x| x.dns_server.as_ref());
    l.push(check(Some(srv.is_some()), "browser DNS-over-HTTPS off", if srv.is_some() { "Firefox told to use our DNS".into() } else { "—".into() }));
    l.push(match srv.map(|d| d.ipv6_on()) {
        Some(true) => check(Some(true), "IPv6", "works through the server".into()),
        Some(false) => check(Some(true), "IPv6", "hidden (server has none) — no leaks".into()),
        None => check(None, "IPv6", "—".into()),
    });
    l.push(match app.udp_ok {
        Some((_, true)) => check(Some(true), "UDP (calls, Discord, games)", "works through the server".into()),
        Some((true, false)) => check(Some(false), "UDP (calls, Discord, games)", "server passes only DNS — fix on the server".into()),
        Some((false, false)) => check(Some(false), "UDP (calls, Discord, games)", "blocked by the server — enable UDP there".into()),
        None => check(None, "UDP (calls, Discord, games)", if s.tun { "checking…".into() } else { "TUN mode only".into() }),
    });
    l.push(match &app.discord {
        Some(Ok(m)) => check(Some(true), "Discord route", m.clone()),
        Some(Err(e)) => check(Some(false), "Discord route", e.clone()),
        None => check(None, "Discord route", "[v] test".into()),
    });
    l.push(match (app.voice_testing, app.voice) {
        (true, _) => check(None, "voice quality", "testing… (2 s)".into()),
        (_, Some((loss, rtt, jit))) => {
            let ok = loss < 3.0 && jit < 30.0;
            let verdict = if loss < 3.0 && jit < 30.0 { "good for calls" } else if loss < 10.0 { "calls stutter" } else { "too much loss for calls" };
            check(Some(ok), "voice quality", format!("loss {loss:.0}% · {rtt:.0} ms · jitter {jit:.0} ms — {verdict}   [v] again"))
        }
        _ => check(None, "voice quality", "[v] test".into()),
    });
    let quic = sess.is_some_and(|x| x.quic_blocked.is_some());
    l.push(check(Some(quic || !s.block_quic), "QUIC → TCP (Cloudflare fix)", if quic { "web HTTP/3 → TCP; calls keep UDP   [q] off".into() } else if s.block_quic { "not active".into() } else { "off   [q] on".into() }));
    let bp = sess.and_then(|x| x.bypass.as_ref()).map(|b| b.patterns().len());
    l.push(check(if s.not_to_vpn { Some(bp.is_some()) } else { None }, "notToVPN", match bp {
        Some(n) => format!("{n} domains direct, DNS of your router"),
        None if s.not_to_vpn => "reconnect to apply".into(),
        None => "off".into(),
    }));
    l.push(check(app.stats.public_ip.as_ref().map(|_| true), "exit IP", app.stats.public_ip.clone().unwrap_or_else(|| "checking…".into())));
    let managed = app.store.managed().is_some();
    l.push(check(if managed { Some(true) } else { None }, "own key", if managed { format!("id {}…", &s.user_id.chars().take(8).collect::<String>()) } else { "imported links only".into() }));
    l.push(check(app.speed.as_ref().map(|r| r.is_ok()), "speed", match &app.speed {
        Some(Ok(m)) => format!("{m:.1} Mbit/s"),
        Some(Err(e)) => e.clone(),
        None => "press s on the dashboard".into(),
    }));
    let (g, c) = grade(app);
    l.push(Line::raw(""));
    l.push(Line::from(vec![Span::styled("  connection grade ", Style::new().fg(DIM)), Span::styled(format!(" {g} "), Style::new().fg(Color::Black).bg(c).bold())]));
    f.render_widget(Paragraph::new(l).block(panel("health check").border_style(Style::new().fg(ACCENT))), r);
}

fn draw_usage(f: &mut Frame, app: &App, view: u8, since: u64) {
    use ratatui::widgets::{Bar, BarChart, BarGroup};
    let r = centered(f.area(), 96, 24);
    f.render_widget(Clear, r);
    let (title, data): (&str, Vec<(String, u64, u64)>) = match view {
        0 => ("last 24 hours", app.usage.last_hours()),
        1 => ("last 30 days", app.usage.last(30).into_iter().map(|(d, a, b)| (d[8..].to_string(), a, b)).collect()),
        _ => ("last 12 months", app.usage.last_months().into_iter().map(|(m, a, b)| (month_name(&m), a, b)).collect()),
    };
    // bars grow in when the view opens
    let t = ((app.frame.wrapping_sub(since)) as f64 / 7.0).min(1.0);
    let ease = 1.0 - (1.0 - t).powi(3);
    let block = panel(&format!("traffic · {title}")).border_style(Style::new().fg(ACCENT));
    let inner = block.inner(r);
    f.render_widget(block, r);
    let [tabs, chart, foot] = Layout::vertical([Constraint::Length(2), Constraint::Min(8), Constraint::Length(3)]).areas(inner);
    let tab = |k: &str, name: &str, on: bool| {
        vec![
            Span::styled(format!(" {k} "), if on { Style::new().fg(Color::Black).bg(ACCENT).bold() } else { Style::new().fg(Color::Black).bg(DIM) }),
            Span::styled(format!(" {name}   "), Style::new().fg(if on { TEXT } else { DIM })),
        ]
    };
    let mut tl = vec![Span::raw(" ")];
    tl.extend(tab("h", "hours", view == 0));
    tl.extend(tab("d", "days", view == 1));
    tl.extend(tab("m", "months", view == 2));
    tl.push(Span::styled("  ▮ download  ", Style::new().fg(DOWN)));
    tl.push(Span::styled("▮ upload", Style::new().fg(UP)));
    tl.push(Span::styled("     ← → switch · other key closes", Style::new().fg(DIM)));
    f.render_widget(Paragraph::new(Line::from(tl)), tabs);

    let n = data.len().max(1) as u16;
    let bw = ((chart.width.saturating_sub(n)) / (n * 2)).clamp(1, 4);
    let max = data.iter().map(|(_, a, b)| (*a).max(*b)).max().unwrap_or(0).max(1);
    let groups: Vec<BarGroup> = data
        .iter()
        .map(|(lbl, a, b)| {
            let v = |x: u64| ((x as f64 / max as f64) * 1000.0 * ease) as u64;
            BarGroup::default().label(Line::from(lbl.clone()).centered()).bars(&[
                Bar::default().value(v(*a)).text_value(String::new()).style(Style::new().fg(DOWN)),
                Bar::default().value(v(*b)).text_value(String::new()).style(Style::new().fg(UP)),
            ])
        })
        .collect();
    let mut bc = BarChart::default().bar_width(bw).bar_gap(0).group_gap(1).max(1000);
    for g in groups {
        bc = bc.data(g);
    }
    f.render_widget(bc, chart);

    let (td, tu) = app.usage.today();
    let month = crate::extras::today()[..7].to_string();
    let (md, mu) = app.usage.sum(&month);
    let (pd, pu) = data.iter().fold((0, 0), |s, (_, a, b)| (s.0 + a, s.1 + b));
    let peak = data.iter().max_by_key(|(_, a, b)| a + b).filter(|(_, a, b)| a + b > 0).map(|(l, a, b)| format!("busiest {l}: {}", fmt_bytes((a + b) as f64))).unwrap_or_default();
    let lines = vec![
        Line::from(vec![
            Span::styled("  shown ", Style::new().fg(DIM)),
            Span::styled(format!("▼ {}  ▲ {}", fmt_bytes(pd as f64), fmt_bytes(pu as f64)), Style::new().fg(TEXT).bold()),
            Span::styled(format!("    {peak}"), Style::new().fg(DIM)),
        ]),
        Line::from(vec![
            Span::styled("  today ", Style::new().fg(DIM)),
            Span::styled(format!("▼ {}  ▲ {}", fmt_bytes(td as f64), fmt_bytes(tu as f64)), Style::new().fg(TEXT)),
            Span::styled("    this month ", Style::new().fg(DIM)),
            Span::styled(format!("▼ {}  ▲ {}", fmt_bytes(md as f64), fmt_bytes(mu as f64)), Style::new().fg(TEXT)),
        ]),
    ];
    f.render_widget(Paragraph::new(lines), foot);
}

fn month_name(ym: &str) -> String {
    const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    ym.get(5..7).and_then(|m| m.parse::<usize>().ok()).and_then(|m| M.get(m - 1)).map(|s| s.to_string()).unwrap_or_default()
}

fn draw_speed(f: &mut Frame, app: &App) {
    let r = centered(f.area(), 64, 12);
    f.render_widget(Clear, r);
    let mut l = vec![Line::raw("")];
    if app.speed_running {
        use std::sync::atomic::Ordering::Relaxed;
        let p = &app.speed_progress;
        let (bytes, ms) = (p.bytes.load(Relaxed), p.ms.load(Relaxed));
        let mbit = if ms > 150 { bytes as f64 * 8.0 / ms as f64 / 1000.0 } else { 0.0 };
        let src = p.source.lock().map(|s| s.clone()).unwrap_or_default();
        let spin = ["◐", "◓", "◑", "◒"][(app.frame / 2 % 4) as usize];
        l.push(Line::from(vec![
            Span::styled(format!("   {spin} "), Style::new().fg(ACCENT).bold()),
            Span::styled(if ms == 0 { format!("connecting to {src}…") } else { format!("downloading from {src} · {:.1}s", ms as f64 / 1000.0) }, Style::new().fg(TEXT)),
        ]));
        l.push(Line::raw(""));
        l.push(speed_gauge(mbit, app.frame));
        l.push(Line::from(vec![
            Span::styled("   ", Style::new()),
            Span::styled(format!("{mbit:.1} Mbit/s"), Style::new().fg(DOWN).bold()),
            Span::styled(format!("   {}", fmt_bytes(bytes as f64)), Style::new().fg(DIM)),
        ]));
    } else {
        match &app.speed {
            Some(Ok(m)) => {
                let (verdict, c) = match *m as u64 {
                    0..=2 => ("slow — try [R] new key or another network", ERR),
                    3..=15 => ("fine for web and music", WARN),
                    16..=60 => ("good — HD video flies", DOWN),
                    _ => ("excellent", DOWN),
                };
                l.push(speed_gauge(*m, u64::MAX));
                l.push(Line::from(vec![
                    Span::styled("   ▼ ", Style::new().fg(DOWN).bold()),
                    Span::styled(format!("{m:.1} Mbit/s"), Style::new().fg(c).bold()),
                    Span::styled(format!("   ({:.1} MB/s)", m / 8.0), Style::new().fg(DIM)),
                ]));
                l.push(Line::raw(""));
                l.push(Line::styled(format!("   {verdict}"), Style::new().fg(c)));
            }
            Some(Err(e)) => l.push(Line::styled(format!("   ✗ {e}"), Style::new().fg(ERR))),
            None => l.push(Line::styled("   press s to start", Style::new().fg(DIM))),
        }
    }
    l.push(Line::raw(""));
    l.push(Line::styled("   s again · any key closes", Style::new().fg(DIM)));
    f.render_widget(Paragraph::new(l).block(panel("speed test").border_style(Style::new().fg(ACCENT))), r);
}

fn draw_direct(f: &mut Frame, app: &App, sel: usize, adding: Option<&str>) {
    let s = &app.store.settings;
    let list = &s.not_to_vpn_domains;
    let h = (list.len() as u16 + 10).min(f.area().height.saturating_sub(2));
    let r = centered(f.area(), 74, h);
    f.render_widget(Clear, r);
    let live = app.session.as_ref().is_some_and(|x| x.bypass.is_some());
    let mut l = vec![
        Line::from(vec![
            Span::styled("  status ", Style::new().fg(DIM)),
            if s.not_to_vpn {
                Span::styled(" ON ", Style::new().fg(Color::Black).bg(DOWN).bold())
            } else {
                Span::styled(" OFF ", Style::new().fg(Color::Black).bg(DIM).bold())
            },
            Span::styled(
                if live { "   applies right away" } else { "   applies on the next connect" },
                Style::new().fg(DIM),
            ),
        ]),
        Line::styled("  These sites skip the VPN (direct, router DNS). The rest stays protected.", Style::new().fg(DIM)),
        Line::raw(""),
    ];
    if list.is_empty() {
        l.push(Line::styled("   (empty — press a to add example.com or a zone like kz)", Style::new().fg(DIM)));
    }
    for (i, d) in list.iter().enumerate() {
        let zone = !d.contains('.');
        let st = if i == sel && adding.is_none() { Style::new().fg(Color::Black).bg(TITLE).bold() } else { Style::new().fg(TEXT) };
        l.push(Line::from(vec![
            Span::styled(if i == sel { "  ▶ " } else { "    " }, Style::new().fg(ACCENT)),
            Span::styled(format!(" {d:<32} "), st),
            Span::styled(if zone { format!("  zone: every *.{d}") } else { format!("  site + *.{d}") }, Style::new().fg(DIM)),
        ]));
    }
    l.push(Line::raw(""));
    if let Some(buf) = adding {
        l.push(Line::from(vec![
            Span::styled("  add: ", Style::new().fg(ACCENT).bold()),
            Span::styled(buf.to_string(), Style::new().fg(TEXT)),
            Span::styled("█", Style::new().fg(ACCENT)),
        ]));
        l.push(Line::styled("  example.com, https://site.ru/page, kz … several: spaces/commas · paste works · Enter", Style::new().fg(DIM)));
    } else {
        let mut keys = vec![];
        for (k, d) in [("a", "add"), ("d", "delete"), ("N", "on / off"), ("Esc", "close")] {
            keys.extend(key(k, d));
        }
        l.push(Line::from(keys));
        l.push(Line::styled("  tips: + anywhere = add a site at once · b on Connections/DNS = that site", Style::new().fg(DIM)));
    }
    f.render_widget(Paragraph::new(l).block(panel("notToVPN — white list").border_style(Style::new().fg(ACCENT))), r);
}

/// A speedometer bar on a log scale (1 … 1000 Mbit/s); `frame` makes the
/// tip shimmer while measuring (u64::MAX = still).
fn speed_gauge(mbit: f64, frame: u64) -> Line<'static> {
    let w = 48usize;
    let frac = ((mbit.max(0.5)).log10() / 3.0).clamp(0.0, 1.0);
    let fill = (frac * w as f64).round() as usize;
    let mut spans = vec![Span::raw("   ")];
    for i in 0..w {
        let c = if i < fill {
            let t = i as f64 / w as f64;
            if t < 0.33 { ERR } else if t < 0.6 { WARN } else { DOWN }
        } else {
            BORDER
        };
        let ch = if i < fill {
            if frame != u64::MAX && i + 1 == fill && frame % 4 < 2 { "▓" } else { "█" }
        } else {
            "░"
        };
        spans.push(Span::styled(ch, Style::new().fg(c)));
    }
    spans.push(Span::styled("  1 · 10 · 100 · 1000", Style::new().fg(DIM)));
    Line::from(spans)
}

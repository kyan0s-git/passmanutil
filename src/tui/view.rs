//! Drawing. Every piece of vault-controlled text goes through `clean()` so a
//! malicious import cannot inject terminal escape sequences.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, Paragraph, Wrap};

use super::app::{App, Filter, Focus, Level, Modal, Screen};
use super::form::{Form, Input};
use crate::model::{Entry, EntryKind, mask_card};
use crate::util::{self, sanitize_for_terminal};

const MASK: &str = "••••••••";
const ACCENT: Color = Color::Cyan;

fn clean(s: &str) -> String {
    sanitize_for_terminal(s).replace('\t', "    ")
}

fn one_line(s: &str) -> String {
    clean(s).replace('\n', " ⏎ ")
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    match &app.screen {
        Screen::Unlock(_) => draw_unlock(f, app, area),
        Screen::Main => draw_main(f, app, area),
    }
    if let Some((_, msg)) = &app.deferred {
        let r = centered(area, 60, 5);
        f.render_widget(Clear, r);
        f.render_widget(
            Paragraph::new(vec![Line::from(""), Line::from(msg.clone()).centered()])
                .block(Block::bordered().border_type(BorderType::Rounded).title(" Working ")),
            r,
        );
    }
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width.saturating_sub(2)).max(10.min(area.width));
    let h = h.min(area.height.saturating_sub(2)).max(3.min(area.height));
    Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    }
}

fn status_line(app: &App) -> Line<'static> {
    match &app.status {
        Some(s) if s.at.elapsed().as_secs() < 12 => {
            let style = match s.level {
                Level::Ok => Style::new().fg(Color::Green),
                Level::Error => Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
                Level::Info => Style::new().fg(Color::Yellow),
            };
            Line::from(Span::styled(format!(" {}", s.text), style))
        }
        _ => Line::from(""),
    }
}

// ---------------------------------------------------------------- unlock

fn draw_unlock(f: &mut Frame, app: &App, area: Rect) {
    let Screen::Unlock(st) = &app.screen else { return };
    let [_, mid, status] =
        Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(1)]).areas(area);
    let box_area = centered(mid, 84, 18);
    let title = Line::from(vec![Span::styled(" 🔐 passmanutil ", Style::new().fg(ACCENT).bold())]);
    let block = Block::bordered().border_type(BorderType::Rounded).title(title);
    let inner = block.inner(box_area);
    f.render_widget(Clear, box_area);
    f.render_widget(block, box_area);
    let mut lines = vec![Line::from(Span::styled(st.form.title.clone(), Style::new().bold())), Line::from("")];
    lines.extend(form_lines(&st.form, inner.width));
    if let Some(e) = &st.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(clean(e), Style::new().fg(Color::Red).bold())));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("Enter: {} · Tab: next field · Ctrl-R: show password · Esc: quit", st.form.submit_label),
        Style::new().dark_gray(),
    )));
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    f.render_widget(Paragraph::new(status_line(app)), status);
}

// ---------------------------------------------------------------- main

fn kind_icon(k: EntryKind) -> &'static str {
    match k {
        EntryKind::Login => "🔑",
        EntryKind::Note => "📝",
        EntryKind::Card => "💳",
        EntryKind::Identity => "🪪",
        EntryKind::SshKey => "🗝",
        EntryKind::Other => "📦",
    }
}

fn draw_main(f: &mut Frame, app: &mut App, area: Rect) {
    let [top, body, bottom] =
        Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(1)]).areas(area);
    // Header.
    let s = app.session.as_ref();
    let name = s.and_then(|s| s.path.file_name()).map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let live = app.entries().iter().filter(|e| !e.is_trashed()).count();
    let mut header = vec![
        Span::styled(" passmanutil ", Style::new().fg(Color::Black).bg(ACCENT).bold()),
        Span::raw(format!(" {}  ·  {live} items", clean(&name))),
    ];
    if let Some(left) = app.clipboard.seconds_left() {
        header.push(Span::styled(format!("  ·  📋 clears in {left}s"), Style::new().fg(Color::Yellow)));
    }
    if let Some(s) = s {
        let secs = s.vault.settings.auto_lock_secs;
        if secs > 0 {
            let left = secs.saturating_sub(app.last_input.elapsed().as_secs());
            if left <= 60 {
                header.push(Span::styled(format!("  ·  🔒 locks in {left}s"), Style::new().fg(Color::Yellow)));
            }
        }
    }
    if !app.marked.is_empty() {
        header.push(Span::styled(
            format!("  ·  {} marked (m: merge)", app.marked.len()),
            Style::new().fg(Color::Magenta),
        ));
    }
    f.render_widget(Paragraph::new(Line::from(header)), top);

    let [side, list, detail] =
        Layout::horizontal([Constraint::Length(24), Constraint::Percentage(38), Constraint::Fill(1)]).areas(body);
    draw_sidebar(f, app, side);
    draw_list(f, app, list);
    draw_detail(f, app, detail);

    // Footer: status or hints.
    let st = status_line(app);
    if st.spans.is_empty() || st.width() == 0 {
        let hints = if app.searching {
            " type to search · Enter: done · Esc: clear".to_string()
        } else if app.current_filter() == Filter::Trash {
            " R restore · d delete forever · E empty trash · ? help".to_string()
        } else {
            " n new · e edit · c copy · u user · t 2FA · r reveal · / search · i import · x export · D dupes · a audit · ? help".to_string()
        };
        f.render_widget(Paragraph::new(Line::from(Span::styled(hints, Style::new().dark_gray()))), bottom);
    } else {
        f.render_widget(Paragraph::new(st), bottom);
    }

    if let Some(m) = &app.modal {
        draw_modal(f, m, area);
    }
}

fn panel(title: &str, focused: bool) -> Block<'static> {
    let b = Block::bordered().border_type(BorderType::Rounded).title(format!(" {title} "));
    if focused { b.border_style(Style::new().fg(ACCENT)) } else { b.border_style(Style::new().dark_gray()) }
}

fn draw_sidebar(f: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .sidebar
        .iter()
        .enumerate()
        .map(|(i, (flt, n))| {
            let label = one_line(&flt.label());
            let w = area.width.saturating_sub(4) as usize;
            let count = n.to_string();
            let name_w = w.saturating_sub(count.len() + 1);
            let name: String = if label.chars().count() > name_w {
                label.chars().take(name_w.saturating_sub(1)).collect::<String>() + "…"
            } else {
                label
            };
            let pad = w.saturating_sub(name.chars().count() + count.len());
            let style = if i == app.sidebar_idx {
                if app.focus == Focus::Sidebar {
                    Style::new().fg(Color::Black).bg(ACCENT)
                } else {
                    Style::new().fg(ACCENT).bold()
                }
            } else if *n == 0 {
                Style::new().dark_gray()
            } else {
                Style::new()
            };
            ListItem::new(Line::from(format!("{name}{}{count}", " ".repeat(pad)))).style(style)
        })
        .collect();
    f.render_widget(List::new(items).block(panel("Vault", app.focus == Focus::Sidebar)), area);
}

fn draw_list(f: &mut Frame, app: &mut App, area: Rect) {
    let title = if app.searching || !app.search.is_empty() {
        format!("{} — /{}{}", app.current_filter().label(), one_line(&app.search), if app.searching { "▏" } else { "" })
    } else {
        format!("{} ({})", app.current_filter().label(), app.visible.len())
    };
    let entries = app.session.as_ref().map(|s| &s.vault.entries);
    let items: Vec<ListItem> = app
        .visible
        .iter()
        .filter_map(|&i| entries.map(|e| &e[i]))
        .map(|e| {
            let mark = if app.marked.contains(&e.id) { "● " } else { "  " };
            let fav = if e.favorite { "★" } else { " " };
            let sub = match e.kind {
                EntryKind::Card => e.card.as_ref().map(|c| mask_card(&c.number)).unwrap_or_default(),
                _ => e.login_name().to_string(),
            };
            let mut spans = vec![
                Span::styled(mark, Style::new().fg(Color::Magenta)),
                Span::styled(fav, Style::new().fg(Color::Yellow)),
                Span::raw(format!("{} ", kind_icon(e.kind))),
                Span::raw(one_line(&e.label())),
            ];
            if !sub.is_empty() {
                spans.push(Span::styled(format!("  {}", one_line(&sub)), Style::new().dark_gray()));
            }
            if !e.passkeys.is_empty() {
                spans.push(Span::styled(" ⛁", Style::new().fg(Color::Green)));
            }
            if e.tags.iter().any(|t| t == crate::merge::CONFLICT_TAG || t == crate::merge::POSSIBLE_DUP_TAG) {
                spans.push(Span::styled(" ⚠", Style::new().fg(Color::Yellow)));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();
    let empty = items.is_empty();
    let list = List::new(items)
        .block(panel(&title, app.focus == Focus::List))
        .highlight_style(if app.focus == Focus::List {
            Style::new().bg(Color::DarkGray).add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        })
        .highlight_symbol("▌");
    f.render_stateful_widget(list, area, &mut app.list_state);
    if empty {
        let inner = Block::bordered().inner(area);
        let msg = if app.entries().is_empty() { "Empty vault — n: new item · i: import" } else { "Nothing here" };
        f.render_widget(
            Paragraph::new(Line::from(msg).dark_gray().centered()),
            Rect { y: inner.y + 1, height: 1, ..inner },
        );
    }
}

struct Detail {
    lines: Vec<Line<'static>>,
    reveal: bool,
}

impl Detail {
    fn kv(&mut self, k: &str, v: &str) {
        if v.trim().is_empty() {
            return;
        }
        let mut first = true;
        for part in clean(v).split('\n') {
            let key = if first { format!("{k:<15}") } else { " ".repeat(15) };
            first = false;
            self.lines.push(Line::from(vec![Span::styled(key, Style::new().dark_gray()), Span::raw(part.to_string())]));
        }
    }
    fn secret(&mut self, k: &str, v: &str) {
        if v.is_empty() {
            return;
        }
        if self.reveal {
            let mut first = true;
            for part in clean(v).split('\n') {
                let key = if first { format!("{k:<15}") } else { " ".repeat(15) };
                first = false;
                self.lines.push(Line::from(vec![
                    Span::styled(key, Style::new().dark_gray()),
                    Span::styled(part.to_string(), Style::new().fg(Color::LightRed)),
                ]));
            }
        } else {
            self.lines
                .push(Line::from(vec![Span::styled(format!("{k:<15}"), Style::new().dark_gray()), Span::raw(MASK)]));
        }
    }
    fn heading(&mut self, h: &str) {
        self.lines.push(Line::from(""));
        self.lines.push(Line::from(Span::styled(h.to_string(), Style::new().fg(ACCENT).bold())));
    }
}

pub fn detail_lines(e: &Entry, reveal: bool) -> Vec<Line<'static>> {
    let mut d = Detail { lines: Vec::new(), reveal };
    d.lines.push(Line::from(vec![
        Span::raw(format!("{} ", kind_icon(e.kind))),
        Span::styled(one_line(&e.label()), Style::new().bold()),
        Span::styled(format!("  {}", e.kind.display()), Style::new().dark_gray()),
        Span::styled(if e.favorite { "  ★" } else { "" }, Style::new().fg(Color::Yellow)),
    ]));
    if e.is_trashed() {
        d.lines.push(Line::from(Span::styled(
            format!("In trash since {}", e.deleted.map(util::fmt_date).unwrap_or_default()),
            Style::new().fg(Color::Red),
        )));
    }
    if e.reprompt {
        d.lines.push(Line::from(Span::styled("Master password re-prompt on", Style::new().fg(Color::Yellow))));
    }
    d.lines.push(Line::from(""));
    d.kv("Username", &e.username);
    d.kv("Email", &e.email);
    d.secret("Password", &e.password);
    for (i, u) in e.urls.iter().enumerate() {
        d.kv(if i == 0 { "Website" } else { "" }, u);
    }
    if !e.totp.is_empty() {
        match crate::totp::parse(&e.totp) {
            Ok(cfg) if !e.reprompt || reveal => {
                let (code, left) = crate::totp::totp_at(&cfg, util::now().max(0) as u64);
                let (a, b) = code.split_at(code.len() / 2);
                let bar = "▮".repeat((left as usize * 10 / cfg.period.max(1) as usize).min(10));
                d.lines.push(Line::from(vec![
                    Span::styled(format!("{:<15}", "2FA code"), Style::new().dark_gray()),
                    Span::styled(format!("{a} {b}"), Style::new().fg(Color::Green).bold()),
                    Span::styled(format!("  {bar} {left}s"), Style::new().dark_gray()),
                ]));
                if reveal {
                    d.secret("2FA secret", &e.totp);
                }
            }
            Ok(_) => d.secret("2FA code", "x"),
            Err(_) => d.kv("2FA", "(invalid secret)"),
        }
    }
    if let Some(c) = &e.card {
        d.heading("Card");
        d.kv("Cardholder", &c.holder);
        d.kv("Brand", &c.brand);
        if reveal {
            d.secret("Number", &c.number)
        } else {
            d.kv("Number", &mask_card(&c.number))
        }
        let exp = match (c.exp_month.is_empty(), c.exp_year.is_empty()) {
            (false, false) => format!("{}/{}", c.exp_month, c.exp_year),
            _ => format!("{}{}", c.exp_month, c.exp_year),
        };
        d.kv("Expires", &exp);
        d.secret("Security code", &c.code);
        d.secret("PIN", &c.pin);
    }
    if let Some(i) = &e.identity {
        d.heading("Identity");
        d.kv(
            "Name",
            &[i.title.as_str(), &i.full_name()].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(" "),
        );
        d.kv("Company", &i.company);
        d.kv("Job title", &i.job_title);
        d.kv("Email", &i.email);
        d.kv("Phone", &i.phone);
        let addr: Vec<&str> =
            [&i.address1, &i.address2, &i.address3].iter().map(|s| s.as_str()).filter(|s| !s.is_empty()).collect();
        d.kv("Address", &addr.join("\n"));
        let city = [i.postal_code.as_str(), &i.city, &i.state]
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        d.kv("", &city);
        d.kv("Country", &i.country);
        d.kv("Username", &i.username);
        d.kv("Birth date", &i.birth_date);
        d.kv("Website", &i.website);
        d.secret("SSN / ID", &i.ssn);
        d.secret("Passport", &i.passport_number);
        d.secret("License", &i.license_number);
    }
    if let Some(k) = &e.ssh_key {
        d.heading("SSH key");
        d.kv("Fingerprint", &k.fingerprint);
        d.kv("Public key", &k.public_key);
        d.secret("Private key", &k.private_key);
    }
    if !e.passkeys.is_empty() {
        d.heading(&format!("Passkeys ({})", e.passkeys.len()));
        for p in &e.passkeys {
            let who = if !p.user_name.is_empty() { &p.user_name } else { &p.user_display_name };
            d.kv(
                "Site",
                &format!(
                    "{} {}",
                    p.rp_id,
                    if p.rp_name.is_empty() || p.rp_name == p.rp_id {
                        String::new()
                    } else {
                        format!("({})", p.rp_name)
                    }
                ),
            );
            d.kv("User", who);
            let cid: String = p.credential_id.chars().take(24).collect();
            d.kv("Credential", &format!("{cid}{}", if p.credential_id.chars().count() > 24 { "…" } else { "" }));
            d.kv(
                "Private key",
                &if p.has_private_key() {
                    format!("stored ({})", if p.key_format.is_empty() { "unknown format" } else { &p.key_format })
                } else {
                    "not included".into()
                },
            );
            if let Some(c) = p.created {
                d.kv("Created", &util::fmt_date(c));
            }
        }
    }
    if !e.fields.is_empty() {
        d.heading("Fields");
        for fld in &e.fields {
            let name: String = fld.name.chars().take(14).collect();
            if fld.hidden { d.secret(&name, &fld.value) } else { d.kv(&name, &fld.value) }
        }
    }
    if !e.notes.is_empty() {
        d.heading("Notes");
        if e.kind == EntryKind::Note && e.reprompt && !reveal {
            d.lines.push(Line::from(MASK));
        } else {
            for l in clean(&e.notes).split('\n') {
                d.lines.push(Line::from(l.to_string()));
            }
        }
    }
    d.heading("Details");
    d.kv("Folder", &e.folder);
    d.kv("Tags", &e.tags.join(", "));
    d.kv("Created", &e.created.map(util::fmt_time).unwrap_or_default());
    d.kv("Modified", &e.modified.map(util::fmt_time).unwrap_or_default());
    d.kv("Pw changed", &e.password_changed.map(util::fmt_time).unwrap_or_default());
    d.kv("Last used", &e.last_used.map(util::fmt_time).unwrap_or_default());
    if !e.password_history.is_empty() {
        d.kv(
            "History",
            &format!("{} previous password(s){}", e.password_history.len(), if reveal { " — y to view" } else { "" }),
        );
    }
    d.kv("Sources", &e.sources.join(", "));
    d.lines
}

fn draw_detail(f: &mut Frame, app: &App, area: Rect) {
    let block = panel("Details", false);
    let Some(e) = app.selected() else {
        f.render_widget(block, area);
        return;
    };
    let lines = detail_lines(e, app.is_revealed(&e.id));
    f.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }).scroll((app.detail_scroll, 0)), area);
}

// ---------------------------------------------------------------- forms & modals

pub fn form_lines(form: &Form, width: u16) -> Vec<Line<'static>> {
    let label_w = form.fields.iter().map(|f| f.label.chars().count()).max().unwrap_or(10).min(34) + 2;
    let mut out = Vec::new();
    for (i, fld) in form.fields.iter().enumerate() {
        let focused = i == form.focus && fld.editable();
        let lstyle = if focused { Style::new().fg(ACCENT).bold() } else { Style::new().dark_gray() };
        let label = format!("{:<w$}", fld.label, w = label_w);
        let cursor = if focused && !matches!(fld.input, Input::Bool | Input::Choice(_)) { "▏" } else { "" };
        let value: String = match &fld.input {
            Input::Secret | Input::MultiSecret if !form.reveal => {
                if fld.value.is_empty() {
                    String::new()
                } else {
                    MASK.into()
                }
            }
            Input::Bool => (if fld.bool_value() { "[x] yes" } else { "[ ] no" }).into(),
            Input::Choice(_) => format!("◂ {} ▸", fld.value.as_str()),
            _ => clean(&fld.value),
        };
        let vstyle = if fld.input == Input::Info { Style::new().fg(Color::Gray) } else { Style::new() };
        let parts: Vec<&str> = value.split('\n').collect();
        let max_w = (width as usize).saturating_sub(label_w + 1).max(8);
        for (j, p) in parts.iter().enumerate() {
            let shown: String = if p.chars().count() > max_w {
                // Keep the end visible while typing.
                let skip = p.chars().count() - max_w + 1;
                "…".to_string() + &p.chars().skip(skip + 1).collect::<String>()
            } else {
                p.to_string()
            };
            let lab = if j == 0 { label.clone() } else { " ".repeat(label_w) };
            let mut spans = vec![Span::styled(lab, lstyle), Span::styled(shown, vstyle)];
            if j + 1 == parts.len() {
                spans.push(Span::styled(cursor, Style::new().fg(ACCENT)));
            }
            out.push(Line::from(spans));
        }
        if focused && !fld.help.is_empty() {
            out.push(Line::from(Span::styled(
                format!("{}{}", " ".repeat(label_w), fld.help),
                Style::new().dark_gray().italic(),
            )));
        }
    }
    if !form.footer.is_empty() {
        out.push(Line::from(""));
        for l in &form.footer {
            out.push(Line::from(Span::styled(clean(l), Style::new().fg(Color::Yellow))));
        }
    }
    out
}

fn draw_modal(f: &mut Frame, m: &Modal, area: Rect) {
    match m {
        Modal::Form(form, _) => {
            let mut lines = form_lines(form, 96);
            let focus_line = {
                // Approximate line of the focused field, for scrolling.
                let mut n = 0usize;
                for (i, fld) in form.fields.iter().enumerate() {
                    if i == form.focus {
                        break;
                    }
                    n += fld.value.split('\n').count().max(1);
                }
                n
            };
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "Ctrl-S: {} · Tab/↑↓: move · Ctrl-R: show secrets · Ctrl-G: generate · Esc: cancel",
                    form.submit_label
                ),
                Style::new().dark_gray(),
            )));
            let h = (lines.len() as u16 + 2).min(area.height.saturating_sub(2));
            let r = centered(area, 100, h);
            let visible = r.height.saturating_sub(2) as usize;
            let scroll = focus_line.saturating_sub(visible.saturating_sub(4));
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(lines)
                    .block(
                        Block::bordered()
                            .border_type(BorderType::Rounded)
                            .title(format!(" {} ", form.title))
                            .border_style(Style::new().fg(ACCENT)),
                    )
                    .scroll((scroll as u16, 0)),
                r,
            );
        }
        Modal::Text { title, lines, scroll, accept } => {
            let r = centered(area, 110, (lines.len() as u16 + 4).max(8));
            f.render_widget(Clear, r);
            let mut body: Vec<Line> = lines.iter().map(|l| Line::from(clean(l))).collect();
            body.push(Line::from(""));
            let hint = if accept.is_some() {
                "Enter: apply · Esc: cancel · ↑↓ PgUp/PgDn: scroll"
            } else {
                "Esc: close · ↑↓ PgUp/PgDn: scroll"
            };
            let block = Block::bordered()
                .border_type(BorderType::Rounded)
                .title(format!(" {} ", clean(title)))
                .title_bottom(Line::from(format!(" {hint} ")).dark_gray())
                .border_style(Style::new().fg(ACCENT));
            f.render_widget(
                Paragraph::new(body).block(block).wrap(Wrap { trim: false }).scroll((*scroll as u16, 0)),
                r,
            );
        }
        Modal::Confirm { title, message, word, input, danger, .. } => {
            let mut body: Vec<Line> = message.iter().map(|l| Line::from(clean(l))).collect();
            body.push(Line::from(""));
            match word {
                Some(w) => body.push(Line::from(vec![
                    Span::raw(format!("Type {w} to confirm: ")),
                    Span::styled(clean(input), Style::new().bold()),
                    Span::styled("▏", Style::new().fg(ACCENT)),
                ])),
                None => body.push(Line::from(Span::styled("y / Enter: yes · n / Esc: no", Style::new().bold()))),
            }
            let r = centered(area, 90, body.len() as u16 + 4);
            f.render_widget(Clear, r);
            let color = if *danger { Color::Red } else { ACCENT };
            f.render_widget(
                Paragraph::new(body)
                    .block(
                        Block::bordered()
                            .border_type(BorderType::Double)
                            .title(format!(" {} ", clean(title)))
                            .border_style(Style::new().fg(color)),
                    )
                    .wrap(Wrap { trim: false }),
                r,
            );
        }
        Modal::Picker { title, options, idx, .. } => {
            let r = centered(area, 34, options.len() as u16 + 2);
            f.render_widget(Clear, r);
            let items: Vec<ListItem> = options
                .iter()
                .enumerate()
                .map(|(i, o)| {
                    let st = if i == *idx { Style::new().fg(Color::Black).bg(ACCENT) } else { Style::new() };
                    ListItem::new(format!(" {o}")).style(st)
                })
                .collect();
            f.render_widget(
                List::new(items).block(
                    Block::bordered()
                        .border_type(BorderType::Rounded)
                        .title(format!(" {title} "))
                        .border_style(Style::new().fg(ACCENT)),
                ),
                r,
            );
        }
        Modal::Reprompt { input, .. } => {
            let r = centered(area, 60, 6);
            f.render_widget(Clear, r);
            let body = vec![
                Line::from("This item asks for the master password."),
                Line::from(""),
                Line::from(vec![
                    Span::raw("Master password: "),
                    Span::raw(if input.is_empty() { "" } else { MASK }),
                    Span::styled("▏", Style::new().fg(ACCENT)),
                ]),
            ];
            f.render_widget(
                Paragraph::new(body).block(
                    Block::new()
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .title(" Re-enter master password ")
                        .border_style(Style::new().fg(Color::Yellow)),
                ),
                r,
            );
        }
    }
}

/// Plain-text rendering of an item (used by the CLI `show` command).
pub fn detail_text(e: &Entry, reveal: bool) -> Vec<String> {
    detail_lines(e, reveal)
        .into_iter()
        .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>().trim_end().to_string())
        .collect()
}

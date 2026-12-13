//! TUI state and behaviour (no drawing here; see `view.rs`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::ListState;
use zeroize::Zeroizing;

use super::editor;
use super::form::{Form, FormEvent, FormField, Input};
use crate::clipboard::SecureClipboard;
use crate::crypto::KdfParams;
use crate::formats::{self, ExportOptions, Format};
use crate::generator;
use crate::insights;
use crate::merge::{self, ConflictPolicy, MergeOptions};
use crate::model::{ALL_KINDS, Entry, EntryKind};
use crate::shred;
use crate::storage;
use crate::util;
use crate::vaultfile::VaultSession;

/// Secrets shown with `r` are hidden again after this long.
pub const REVEAL_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    All,
    Favorites,
    Kind(EntryKind),
    Totp,
    Passkeys,
    Conflicts,
    Folder(String),
    Trash,
}

impl Filter {
    pub fn label(&self) -> String {
        match self {
            Filter::All => "All items".into(),
            Filter::Favorites => "Favorites".into(),
            Filter::Kind(k) => k.display().to_string() + "s",
            Filter::Totp => "With 2FA (TOTP)".into(),
            Filter::Passkeys => "With passkeys".into(),
            Filter::Conflicts => "Needs review".into(),
            Filter::Folder(f) => format!("▸ {f}"),
            Filter::Trash => "Trash".into(),
        }
    }

    pub fn matches(&self, e: &Entry) -> bool {
        if *self == Filter::Trash {
            return e.is_trashed();
        }
        if e.is_trashed() {
            return false;
        }
        match self {
            Filter::All => true,
            Filter::Favorites => e.favorite,
            Filter::Kind(k) => e.kind == *k,
            Filter::Totp => !e.totp.is_empty(),
            Filter::Passkeys => !e.passkeys.is_empty(),
            Filter::Conflicts => e.tags.iter().any(|t| t == merge::CONFLICT_TAG || t == merge::POSSIBLE_DUP_TAG),
            Filter::Folder(f) => &e.folder == f,
            Filter::Trash => unreachable!(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Sidebar,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Ok,
    Error,
}

pub struct Status {
    pub text: String,
    pub level: Level,
    pub at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyWhat {
    Secret,
    Login,
    Totp,
    Url,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Copy(CopyWhat),
    Reveal,
    ApplyImport,
    WriteExport,
    ApplyDedupe,
    ShredFile(PathBuf),
    DeleteForever(String),
    EmptyTrash,
    MergeMarked(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormPurpose {
    Edit { id: Option<String>, kind: EntryKind },
    Import,
    Export,
    Dedupe,
    Audit,
    Generator,
    Settings,
    ChangePassword,
    Shred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickPurpose {
    NewItem,
}

pub enum Modal {
    Form(Form, FormPurpose),
    /// Scrollable text. With `accept`, Enter performs the action.
    Text {
        title: String,
        lines: Vec<String>,
        scroll: usize,
        accept: Option<Action>,
    },
    /// Yes/no confirmation; with `word`, the user must type it.
    Confirm {
        title: String,
        message: Vec<String>,
        word: Option<&'static str>,
        input: String,
        action: Action,
        danger: bool,
    },
    Picker {
        title: String,
        options: Vec<String>,
        idx: usize,
        purpose: PickPurpose,
    },
    /// Re-enter the master password before `then` (items with reprompt).
    Reprompt {
        input: Zeroizing<String>,
        then: Action,
        id: String,
    },
}

pub struct UnlockState {
    pub form: Form,
    pub create: bool,
    pub error: Option<String>,
}

pub enum Screen {
    Unlock(UnlockState),
    Main,
}

/// Slow work run after the next frame is drawn, so the UI can show "busy".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deferred {
    Unlock,
    ChangePassword,
    Audit,
    ImportPreview,
    Reprompt,
}

pub struct PendingImport {
    path: PathBuf,
    entries: Vec<Entry>,
    opts: MergeOptions,
    shred_after: bool,
}

pub struct App {
    pub screen: Screen,
    pub session: Option<VaultSession>,
    pub kdf_for_new: KdfParams,
    pub sidebar: Vec<(Filter, usize)>,
    pub sidebar_idx: usize,
    pub focus: Focus,
    pub search: String,
    pub searching: bool,
    pub visible: Vec<usize>,
    pub list_state: ListState,
    pub marked: BTreeSet<String>,
    pub revealed: Option<(String, Instant)>,
    pub reprompt_ok: Option<String>,
    pub modal: Option<Modal>,
    pub status: Option<Status>,
    pub clipboard: SecureClipboard,
    pub last_input: Instant,
    pub quit: bool,
    pub detail_scroll: u16,
    pub deferred: Option<(Deferred, String)>,
    pub failures: u32,
    /// Base delay after a wrong master password (doubles per failure).
    pub fail_delay_ms: u64,
    pending_import: Option<PendingImport>,
    pending_export: Option<(PathBuf, Zeroizing<Vec<u8>>)>,
    pending_dedupe: Option<Vec<Entry>>,
}

fn ctrl(k: &KeyEvent, c: char) -> bool {
    k.code == KeyCode::Char(c) && k.modifiers.contains(KeyModifiers::CONTROL)
}

/// True if a key was pressed within `t` (used by the CLI `copy` command).
pub fn poll_any_key(t: Duration) -> bool {
    use ratatui::crossterm::event::{self, Event, KeyEventKind};
    matches!(event::poll(t), Ok(true)) && matches!(event::read(), Ok(Event::Key(k)) if k.kind == KeyEventKind::Press)
}

pub fn matches_search(e: &Entry, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    let q = q.to_lowercase();
    let hit = |s: &str| s.to_lowercase().contains(&q);
    hit(&e.label())
        || hit(&e.title)
        || hit(&e.username)
        || hit(&e.email)
        || hit(&e.folder)
        || hit(&e.notes)
        || e.urls.iter().any(|u| hit(u))
        || e.tags.iter().any(|t| hit(t))
        || e.passkeys.iter().any(|p| hit(&p.rp_id) || hit(&p.user_name))
        || e.identity.as_ref().is_some_and(|i| hit(&i.full_name()) || hit(&i.email) || hit(&i.company))
        || e.card.as_ref().is_some_and(|c| hit(&c.holder) || hit(&c.brand))
        || e.id.starts_with(&q)
}

/// The value `c` copies for each kind of item.
pub fn primary_secret(e: &Entry) -> Option<(&'static str, String)> {
    let nz = |s: &str| if s.is_empty() { None } else { Some(s.to_string()) };
    match e.kind {
        EntryKind::Card => e.card.as_ref().and_then(|c| nz(&c.number)).map(|v| ("card number", v)),
        EntryKind::SshKey => e.ssh_key.as_ref().and_then(|k| nz(&k.private_key)).map(|v| ("private key", v)),
        EntryKind::Identity => e
            .identity
            .as_ref()
            .and_then(|i| nz(&i.ssn).or_else(|| nz(&i.passport_number)).or_else(|| nz(&i.license_number)))
            .map(|v| ("ID number", v)),
        EntryKind::Note if e.password.is_empty() => nz(&e.notes).map(|v| ("note", v)),
        _ => nz(&e.password).map(|v| ("password", v)),
    }
}

fn login_value(e: &Entry) -> Option<(&'static str, String)> {
    let nz = |s: &str| if s.trim().is_empty() { None } else { Some(s.to_string()) };
    match e.kind {
        EntryKind::Card => e.card.as_ref().and_then(|c| nz(&c.holder)).map(|v| ("cardholder", v)),
        EntryKind::SshKey => e.ssh_key.as_ref().and_then(|k| nz(&k.public_key)).map(|v| ("public key", v)),
        EntryKind::Identity => {
            e.identity.as_ref().and_then(|i| nz(&i.email).or_else(|| nz(&i.full_name()))).map(|v| ("email", v))
        }
        _ => nz(e.login_name()).map(|v| ("username", v)),
    }
}

fn unlock_form(path: &Path) -> UnlockState {
    let mut st = UnlockState {
        form: Form::new(
            "Unlock vault",
            vec![
                FormField::new("path", "Vault file", path.display().to_string(), Input::Text),
                FormField::new("password", "Master password", "", Input::Secret),
            ],
        )
        .submit_label("unlock"),
        create: false,
        error: None,
    };
    st.form.focus = 1;
    refresh_unlock_mode(&mut st);
    st
}

fn refresh_unlock_mode(st: &mut UnlockState) {
    let exists = Path::new(st.form.get("path")).exists();
    st.create = !exists && !st.form.get("path").trim().is_empty();
    let has_repeat = st.form.fields.len() == 3;
    if st.create && !has_repeat {
        st.form.fields.push(FormField::new("repeat", "Repeat password", "", Input::Secret));
        st.form.title = "Create a new vault".into();
        st.form.submit_label = "create".into();
    } else if !st.create && has_repeat {
        st.form.fields.pop();
        st.form.title = "Unlock vault".into();
        st.form.submit_label = "unlock".into();
        st.form.focus = st.form.focus.min(1);
    }
    st.form.footer.clear();
    if st.create {
        let pw = st.form.get("password");
        if !pw.is_empty() {
            let a = insights::analyze_password(pw, &["passmanutil", "vault", "password"]);
            st.form.footer.push(format!(
                "Strength: {} ({}/4, ≈{:.0} bits, {} chars) — needs 3/4 and 12+ characters",
                ["very weak", "weak", "fair", "strong", "very strong"][a.score as usize],
                a.score,
                a.bits,
                a.length
            ));
        }
        st.form.footer.push("There is no way to recover a vault without its master password.".into());
        st.form
            .footer
            .push("Tip: a 6-word passphrase (press `p` later for the generator) is strong and memorable.".into());
    }
}

impl App {
    pub fn new(path: PathBuf) -> Self {
        App {
            screen: Screen::Unlock(unlock_form(&path)),
            session: None,
            kdf_for_new: KdfParams::default(),
            sidebar: Vec::new(),
            sidebar_idx: 0,
            focus: Focus::List,
            search: String::new(),
            searching: false,
            visible: Vec::new(),
            list_state: ListState::default(),
            marked: BTreeSet::new(),
            revealed: None,
            reprompt_ok: None,
            modal: None,
            status: None,
            clipboard: SecureClipboard::new(),
            last_input: Instant::now(),
            quit: false,
            detail_scroll: 0,
            deferred: None,
            failures: 0,
            fail_delay_ms: 500,
            pending_import: None,
            pending_export: None,
            pending_dedupe: None,
        }
    }

    // ------------------------------------------------------------ helpers

    pub fn set_status(&mut self, level: Level, text: impl Into<String>) {
        self.status = Some(Status {
            text: util::sanitize_for_terminal(&text.into()).replace('\n', " "),
            level,
            at: Instant::now(),
        });
    }

    fn ok(&mut self, t: impl Into<String>) {
        self.set_status(Level::Ok, t);
    }

    fn err(&mut self, t: impl Into<String>) {
        self.set_status(Level::Error, t);
    }

    pub fn entries(&self) -> &[Entry] {
        self.session.as_ref().map(|s| s.vault.entries.as_slice()).unwrap_or(&[])
    }

    pub fn current_filter(&self) -> Filter {
        self.sidebar.get(self.sidebar_idx).map(|(f, _)| f.clone()).unwrap_or(Filter::All)
    }

    pub fn selected_index(&self) -> Option<usize> {
        let n = self.entries().len();
        self.list_state.selected().and_then(|i| self.visible.get(i).copied()).filter(|&i| i < n)
    }

    pub fn selected(&self) -> Option<&Entry> {
        self.selected_index().map(|i| &self.entries()[i])
    }

    pub fn selected_id(&self) -> Option<String> {
        self.selected().map(|e| e.id.clone())
    }

    pub fn is_revealed(&self, id: &str) -> bool {
        self.revealed.as_ref().is_some_and(|(r, _)| r == id)
    }

    /// Recompute sidebar counts and the visible list, keeping the selection.
    pub fn refresh(&mut self) {
        let keep = self.selected_id();
        let entries = self.entries();
        let mut sidebar: Vec<Filter> = vec![Filter::All, Filter::Favorites];
        sidebar.extend(ALL_KINDS.iter().map(|k| Filter::Kind(*k)));
        sidebar.extend([Filter::Totp, Filter::Passkeys, Filter::Conflicts]);
        let mut folders: Vec<String> =
            entries.iter().filter(|e| !e.is_trashed() && !e.folder.is_empty()).map(|e| e.folder.clone()).collect();
        folders.sort_by_key(|f| f.to_lowercase());
        folders.dedup();
        sidebar.extend(folders.into_iter().map(Filter::Folder));
        sidebar.push(Filter::Trash);
        let counted: Vec<(Filter, usize)> = sidebar
            .into_iter()
            .map(|f| {
                let n = entries.iter().filter(|e| f.matches(e)).count();
                (f, n)
            })
            .collect();
        let cur = self.current_filter();
        self.sidebar = counted;
        self.sidebar_idx = self.sidebar.iter().position(|(f, _)| *f == cur).unwrap_or(0);
        let filter = self.current_filter();
        let entries = self.entries();
        let mut vis: Vec<usize> = (0..entries.len())
            .filter(|&i| filter.matches(&entries[i]) && matches_search(&entries[i], &self.search))
            .collect();
        vis.sort_by_cached_key(|&i| (entries[i].label().to_lowercase(), entries[i].login_name().to_lowercase()));
        self.visible = vis;
        let sel = keep.and_then(|id| self.visible.iter().position(|&i| self.entries()[i].id == id)).or(
            if self.visible.is_empty() {
                None
            } else {
                Some(self.list_state.selected().unwrap_or(0).min(self.visible.len() - 1))
            },
        );
        self.list_state.select(sel);
        let live: BTreeSet<String> = self.entries().iter().map(|e| e.id.clone()).collect();
        self.marked.retain(|id| live.contains(id));
    }

    /// Save after a change; report errors in the status line.
    fn commit(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.refresh();
        let Some(s) = self.session.as_mut() else { return };
        match s.save() {
            Ok(()) => self.ok(msg),
            Err(e) => self.err(format!("NOT SAVED: {e:#}")),
        }
    }

    fn select_id(&mut self, id: &str) {
        if let Some(p) = self.visible.iter().position(|&i| self.entries()[i].id == id) {
            self.list_state.select(Some(p));
        }
    }

    /// Lock: forget the decrypted vault and key, clear the clipboard.
    pub fn lock(&mut self, why: &str) {
        let path = self.session.as_ref().map(|s| s.path.clone()).unwrap_or_default();
        self.clipboard.clear_now();
        self.session = None; // Vault and key are zeroized on drop.
        self.modal = None;
        self.pending_import = None;
        self.pending_export = None;
        self.pending_dedupe = None;
        self.revealed = None;
        self.reprompt_ok = None;
        self.marked.clear();
        self.visible.clear();
        self.sidebar.clear();
        self.search.clear();
        self.searching = false;
        self.screen = Screen::Unlock(unlock_form(&path));
        self.set_status(Level::Info, why);
    }

    /// Periodic housekeeping: clipboard clearing, auto-hide, auto-lock.
    pub fn tick(&mut self) {
        if self.clipboard.tick() {
            self.set_status(Level::Info, "Clipboard cleared");
        }
        if let Some((_, t)) = &self.revealed
            && t.elapsed() > Duration::from_secs(REVEAL_SECS)
        {
            self.revealed = None;
        }
        if matches!(self.screen, Screen::Main) {
            let secs = self.session.as_ref().map(|s| s.vault.settings.auto_lock_secs).unwrap_or(0);
            if secs > 0 && self.last_input.elapsed() >= Duration::from_secs(secs) {
                self.lock(&format!("Locked after {secs} s without input"));
            }
        }
    }

    // ------------------------------------------------------------ input

    pub fn on_paste(&mut self, text: &str) {
        self.last_input = Instant::now();
        match (&mut self.screen, &mut self.modal) {
            (Screen::Unlock(st), _) => {
                st.form.paste(text);
                refresh_unlock_mode(st);
            }
            (Screen::Main, Some(Modal::Form(f, _))) => f.paste(text),
            (Screen::Main, Some(Modal::Reprompt { input, .. })) => input.push_str(text.trim_end_matches(['\r', '\n'])),
            (Screen::Main, Some(Modal::Confirm { input, .. })) => input.push_str(text.trim()),
            (Screen::Main, None) if self.searching => {
                self.search.push_str(&text.replace(['\r', '\n'], " "));
                self.refresh();
            }
            _ => {}
        }
    }

    pub fn on_key(&mut self, k: KeyEvent) {
        self.last_input = Instant::now();
        if self.deferred.is_some() {
            return; // busy
        }
        if ctrl(&k, 'c') {
            self.quit = true;
            return;
        }
        match self.screen {
            Screen::Unlock(_) => self.unlock_key(k),
            Screen::Main => {
                if self.modal.is_some() {
                    self.modal_key(k);
                } else {
                    self.main_key(k);
                }
            }
        }
    }

    fn unlock_key(&mut self, k: KeyEvent) {
        let Screen::Unlock(st) = &mut self.screen else { return };
        match st.form.handle_key(k) {
            FormEvent::Cancel => self.quit = true,
            FormEvent::Submit => {
                st.error = None;
                let msg = if st.create {
                    "Creating vault (deriving key with Argon2id)…"
                } else {
                    "Unlocking (deriving key with Argon2id)…"
                };
                self.deferred = Some((Deferred::Unlock, msg.into()));
            }
            FormEvent::Changed => refresh_unlock_mode(st),
            _ => {}
        }
    }

    fn do_unlock(&mut self) {
        let Screen::Unlock(st) = &mut self.screen else { return };
        let path = PathBuf::from(st.form.get("path").trim());
        let pw = Zeroizing::new(st.form.get("password").to_string());
        if path.as_os_str().is_empty() {
            st.error = Some("enter the path of a vault file".into());
            return;
        }
        if pw.is_empty() {
            st.error = Some("enter the master password".into());
            return;
        }
        let result = if st.create {
            if st.form.get("repeat") != pw.as_str() {
                st.error = Some("the passwords do not match".into());
                return;
            }
            let a = insights::analyze_password(&pw, &["passmanutil", "vault", "password"]);
            if a.score < 3 || a.length < 12 {
                st.error =
                    Some("that master password is too weak (needs zxcvbn 3/4 and at least 12 characters)".into());
                return;
            }
            VaultSession::create(&path, &pw, self.kdf_for_new)
        } else {
            VaultSession::open(&path, &pw)
        };
        match result {
            Ok(s) => {
                let created = st.create;
                self.session = Some(s);
                self.failures = 0;
                self.screen = Screen::Main;
                self.sidebar_idx = 0;
                self.list_state = ListState::default();
                self.refresh();
                let n = self.entries().iter().filter(|e| !e.is_trashed()).count();
                if created {
                    self.ok(format!("Created {} — press n to add an item, i to import, ? for help", path.display()));
                } else {
                    self.ok(format!("Unlocked {} ({n} items) — press ? for help", path.display()));
                }
                // Expired trash is purged on unlock.
                let days = self.session.as_ref().map(|s| s.vault.settings.trash_retention_days).unwrap_or(0);
                if days > 0 {
                    self.visible.clear();
                    let purged = self.session.as_mut().map(|s| s.vault.purge_trash(days)).unwrap_or(0);
                    if purged > 0 {
                        self.commit(format!("Removed {purged} item(s) older than {days} days from the trash"));
                    } else {
                        self.refresh();
                    }
                }
            }
            Err(e) => {
                self.failures += 1;
                let msg = format!("{e:#}");
                // Slow down repeated guessing (on top of the Argon2id cost).
                let delay = self.fail_delay_ms.saturating_mul(1 << self.failures.min(4));
                std::thread::sleep(Duration::from_millis(delay));
                if let Screen::Unlock(st) = &mut self.screen {
                    st.form.set("password", "");
                    st.form.set("repeat", "");
                    st.error = Some(format!("{msg} (attempt {})", self.failures));
                }
            }
        }
    }

    /// Run deferred slow work (called by the event loop after drawing).
    pub fn run_deferred(&mut self) {
        let Some((d, _)) = self.deferred.take() else { return };
        match d {
            Deferred::Unlock => self.do_unlock(),
            Deferred::ChangePassword => self.do_change_password(),
            Deferred::Audit => self.do_audit(),
            Deferred::ImportPreview => self.do_import_preview(),
            Deferred::Reprompt => self.do_reprompt(),
        }
    }

    fn move_sel(&mut self, delta: isize) {
        match self.focus {
            Focus::Sidebar => {
                let n = self.sidebar.len() as isize;
                if n > 0 {
                    self.sidebar_idx = (self.sidebar_idx as isize + delta).clamp(0, n - 1) as usize;
                    self.list_state.select(Some(0));
                    self.refresh();
                }
            }
            Focus::List => {
                let n = self.visible.len() as isize;
                if n > 0 {
                    let cur = self.list_state.selected().unwrap_or(0) as isize;
                    self.list_state.select(Some((cur + delta).clamp(0, n - 1) as usize));
                    self.detail_scroll = 0;
                }
            }
        }
    }

    fn main_key(&mut self, k: KeyEvent) {
        if self.searching {
            match k.code {
                KeyCode::Esc => {
                    self.searching = false;
                    self.search.clear();
                }
                KeyCode::Enter => self.searching = false,
                KeyCode::Backspace => {
                    self.search.pop();
                }
                KeyCode::Down => self.move_sel(1),
                KeyCode::Up => self.move_sel(-1),
                KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => self.search.push(c),
                _ => {}
            }
            self.refresh();
            return;
        }
        let in_trash = self.current_filter() == Filter::Trash;
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('l') if k.modifiers.contains(KeyModifiers::CONTROL) => self.lock("Locked"),
            KeyCode::Char('L') => self.lock("Locked"),
            KeyCode::Char('s') if k.modifiers.contains(KeyModifiers::CONTROL) => self.commit("Saved"),
            KeyCode::Tab | KeyCode::BackTab => {
                self.focus = if self.focus == Focus::List { Focus::Sidebar } else { Focus::List };
            }
            KeyCode::Left | KeyCode::Char('h') => self.focus = Focus::Sidebar,
            KeyCode::Right | KeyCode::Enter if self.focus == Focus::Sidebar => self.focus = Focus::List,
            KeyCode::Char('l') => self.focus = Focus::List,
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::PageDown => self.move_sel(10),
            KeyCode::PageUp => self.move_sel(-10),
            KeyCode::Home | KeyCode::Char('g') => self.move_sel(-100_000),
            KeyCode::End | KeyCode::Char('G') => self.move_sel(100_000),
            KeyCode::Char('J') => self.detail_scroll = self.detail_scroll.saturating_add(3),
            KeyCode::Char('K') => self.detail_scroll = self.detail_scroll.saturating_sub(3),
            KeyCode::Char('/') => {
                self.searching = true;
                self.focus = Focus::List;
            }
            KeyCode::Esc => {
                self.search.clear();
                self.marked.clear();
                self.revealed = None;
                self.refresh();
            }
            KeyCode::Char('?') | KeyCode::F(1) => self.show_help(),
            KeyCode::Char('n') => {
                let options = ALL_KINDS.iter().map(|k| k.display().to_string()).collect();
                self.modal =
                    Some(Modal::Picker { title: "New item".into(), options, idx: 0, purpose: PickPurpose::NewItem });
            }
            KeyCode::Char('e') | KeyCode::Enter if self.selected().is_some() && !in_trash => self.open_editor(),
            KeyCode::Char('r') => self.require(Action::Reveal),
            KeyCode::Char('c') => self.require(Action::Copy(CopyWhat::Secret)),
            KeyCode::Char('u') => self.copy(CopyWhat::Login),
            KeyCode::Char('t') => self.require(Action::Copy(CopyWhat::Totp)),
            KeyCode::Char('o') => self.copy(CopyWhat::Url),
            KeyCode::Char('f') => self.toggle_favorite(),
            KeyCode::Char(' ') => {
                if let Some(id) = self.selected_id() {
                    if !self.marked.remove(&id) {
                        self.marked.insert(id);
                    }
                    self.move_sel(1);
                }
            }
            KeyCode::Char('m') => self.ask_merge_marked(),
            KeyCode::Char('d') | KeyCode::Delete => self.delete_selected(),
            KeyCode::Char('R') => self.restore_selected(),
            KeyCode::Char('E') => self.ask_empty_trash(),
            KeyCode::Char('D') => self.open_dedupe(),
            KeyCode::Char('a') => self.open_audit(),
            KeyCode::Char('i') => self.open_import(),
            KeyCode::Char('x') => self.open_export(),
            KeyCode::Char('p') => self.open_generator(),
            KeyCode::Char('S') => self.open_shred(),
            KeyCode::Char('P') => self.open_change_password(),
            KeyCode::Char(',') => self.open_settings(),
            KeyCode::Char('F') => self.show_formats(),
            KeyCode::Char('y') => self.show_history(),
            _ => {}
        }
    }

    // ------------------------------------------------------------ actions on items

    /// Run `a`, asking for the master password first if the item needs it.
    fn require(&mut self, a: Action) {
        let Some(e) = self.selected() else { return };
        let id = e.id.clone();
        if e.reprompt && self.reprompt_ok.as_deref() != Some(&id) {
            self.modal = Some(Modal::Reprompt { input: Zeroizing::new(String::new()), then: a, id });
            return;
        }
        self.perform(a);
    }

    fn do_reprompt(&mut self) {
        let Some(Modal::Reprompt { input, then, id }) = self.modal.take() else { return };
        let ok = self.session.as_ref().is_some_and(|s| s.verify_password(&input));
        drop(input);
        if ok {
            self.failures = 0;
            self.reprompt_ok = Some(id);
            self.perform(then);
        } else {
            self.failures += 1;
            std::thread::sleep(Duration::from_millis(self.fail_delay_ms.saturating_mul(1 << self.failures.min(4))));
            self.err(format!("Wrong master password (attempt {})", self.failures));
            if self.failures >= 5 {
                self.lock("Locked after 5 wrong master passwords");
            }
        }
    }

    fn perform(&mut self, a: Action) {
        match a {
            Action::Copy(w) => self.copy(w),
            Action::Reveal => {
                if let Some(id) = self.selected_id() {
                    if self.is_revealed(&id) {
                        self.revealed = None;
                    } else {
                        self.revealed = Some((id, Instant::now()));
                        self.set_status(Level::Info, format!("Secrets shown for {REVEAL_SECS} s (r to hide)"));
                    }
                }
            }
            Action::ApplyImport => self.apply_import(),
            Action::WriteExport => self.write_export(),
            Action::ApplyDedupe => self.apply_dedupe(),
            Action::ShredFile(p) => self.shred_file(&p),
            Action::DeleteForever(id) => {
                self.visible.clear();
                if let Some(s) = self.session.as_mut() {
                    s.vault.entries.retain(|e| e.id != id);
                }
                self.commit("Deleted permanently");
            }
            Action::EmptyTrash => {
                self.visible.clear();
                let n = self.session.as_mut().map(|s| s.vault.purge_trash(0)).unwrap_or(0);
                self.commit(format!("Emptied the trash ({n} item(s) deleted)"));
            }
            Action::MergeMarked(ids) => {
                self.visible.clear();
                let Some(s) = self.session.as_mut() else { return };
                match merge::merge_selected(&mut s.vault.entries, &ids, ConflictPolicy::Newest) {
                    Ok(conflict) => {
                        self.marked.clear();
                        self.refresh();
                        self.select_id(&ids[0]);
                        self.commit(if conflict {
                            format!(
                                "Merged {} items (conflicting values kept in history / notes; tagged {})",
                                ids.len(),
                                merge::CONFLICT_TAG
                            )
                        } else {
                            format!("Merged {} items", ids.len())
                        });
                    }
                    Err(e) => {
                        self.refresh();
                        self.err(format!("{e:#}"));
                    }
                }
            }
        }
    }

    fn copy(&mut self, what: CopyWhat) {
        let Some(e) = self.selected() else { return };
        if e.reprompt && what != CopyWhat::Url && what != CopyWhat::Login && self.reprompt_ok.as_deref() != Some(&e.id)
        {
            self.require(Action::Copy(what));
            return;
        }
        let value: Option<(&'static str, Zeroizing<String>)> = match what {
            CopyWhat::Secret => primary_secret(e).map(|(l, v)| (l, Zeroizing::new(v))),
            CopyWhat::Login => login_value(e).map(|(l, v)| (l, Zeroizing::new(v))),
            CopyWhat::Url => e.primary_url().map(|u| ("URL", Zeroizing::new(u.to_string()))),
            CopyWhat::Totp => {
                if e.totp.is_empty() {
                    None
                } else {
                    match crate::totp::parse(&e.totp) {
                        Ok(cfg) => {
                            let (code, _) = crate::totp::totp_at(&cfg, util::now().max(0) as u64);
                            Some(("2FA code", Zeroizing::new(code)))
                        }
                        Err(err) => {
                            let msg = format!("invalid TOTP secret: {err}");
                            self.err(msg);
                            return;
                        }
                    }
                }
            }
        };
        let Some((label, v)) = value else {
            self.err("Nothing to copy");
            return;
        };
        let secs = self.session.as_ref().map(|s| s.vault.settings.clipboard_clear_secs).unwrap_or(20);
        let secret = matches!(what, CopyWhat::Secret | CopyWhat::Totp);
        match self.clipboard.copy(&v, if secret { secs } else { 0 }) {
            Ok(()) if secret && secs > 0 => self.ok(format!("Copied {label}; clipboard clears in {secs} s")),
            Ok(()) => self.ok(format!("Copied {label}")),
            Err(err) => self.err(format!("{err:#}")),
        }
        if let Some(id) = self.selected_id()
            && let Some(s) = self.session.as_mut()
            && let Some(i) = s.vault.find_by_id(&id)
        {
            s.vault.entries[i].last_used = Some(util::now());
        }
    }

    fn toggle_favorite(&mut self) {
        let Some(i) = self.selected_index() else { return };
        let Some(s) = self.session.as_mut() else { return };
        let e = &mut s.vault.entries[i];
        e.favorite = !e.favorite;
        let msg = if e.favorite { "Added to favorites" } else { "Removed from favorites" };
        self.commit(msg);
    }

    fn delete_selected(&mut self) {
        let Some(i) = self.selected_index() else { return };
        let e = &self.entries()[i];
        if e.is_trashed() {
            let (id, label) = (e.id.clone(), e.label());
            self.modal = Some(Modal::Confirm {
                title: "Delete permanently".into(),
                message: vec![format!("Permanently delete '{label}'?"), "This cannot be undone.".into()],
                word: None,
                input: String::new(),
                action: Action::DeleteForever(id),
                danger: true,
            });
            return;
        }
        if let Some(s) = self.session.as_mut() {
            s.vault.entries[i].deleted = Some(util::now());
        }
        self.commit("Moved to trash (open Trash and press R to restore)");
    }

    fn restore_selected(&mut self) {
        let Some(i) = self.selected_index() else { return };
        if !self.entries()[i].is_trashed() {
            return;
        }
        if let Some(s) = self.session.as_mut() {
            s.vault.entries[i].deleted = None;
        }
        self.commit("Restored");
    }

    fn ask_empty_trash(&mut self) {
        let n = self.entries().iter().filter(|e| e.is_trashed()).count();
        if n == 0 {
            self.set_status(Level::Info, "The trash is empty");
            return;
        }
        self.modal = Some(Modal::Confirm {
            title: "Empty trash".into(),
            message: vec![format!("Permanently delete {n} item(s) in the trash?"), "This cannot be undone.".into()],
            word: None,
            input: String::new(),
            action: Action::EmptyTrash,
            danger: true,
        });
    }

    fn ask_merge_marked(&mut self) {
        let mut ids: Vec<String> = self.marked.iter().cloned().collect();
        if ids.len() < 2 {
            self.err("Mark two or more items with Space, then press m to merge them");
            return;
        }
        // The highlighted item (if marked) becomes the one kept.
        if let Some(sel) = self.selected_id()
            && let Some(p) = ids.iter().position(|i| *i == sel)
        {
            ids.swap(0, p);
        }
        let labels: Vec<String> = ids
            .iter()
            .filter_map(|id| self.entries().iter().find(|e| &e.id == id))
            .map(|e| format!("  • {} {}", e.label(), e.login_name()))
            .collect();
        let mut message = vec![format!("Merge these {} items into the first one?", ids.len())];
        message.extend(labels);
        message.push(String::new());
        message.push("Nothing is lost: differing passwords go to history, other values become".into());
        message.push("'Alternate …' fields, notes are combined, URLs/tags/passkeys are unioned.".into());
        self.modal = Some(Modal::Confirm {
            title: "Merge items".into(),
            message,
            word: None,
            input: String::new(),
            action: Action::MergeMarked(ids),
            danger: false,
        });
    }

    fn open_editor(&mut self) {
        let Some(e) = self.selected() else { return };
        if e.reprompt && self.reprompt_ok.as_deref() != Some(&e.id) {
            // Editing shows secrets: re-ask first, then open via reveal.
            self.require(Action::Reveal);
            return;
        }
        let form = editor::entry_form(e, false);
        let purpose = FormPurpose::Edit { id: Some(e.id.clone()), kind: e.kind };
        self.modal = Some(Modal::Form(form, purpose));
    }

    // ------------------------------------------------------------ modals

    fn modal_key(&mut self, k: KeyEvent) {
        let Some(modal) = self.modal.take() else { return };
        match modal {
            Modal::Text { title, lines, mut scroll, accept } => match k.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    if accept.is_some() {
                        self.pending_import = None;
                        self.pending_dedupe = None;
                        self.set_status(Level::Info, "Cancelled; nothing changed");
                    }
                }
                KeyCode::Enter | KeyCode::Char('y') if accept.is_some() => self.perform(accept.expect("checked")),
                KeyCode::Enter if accept.is_none() => {}
                _ => {
                    match k.code {
                        KeyCode::Down | KeyCode::Char('j') => scroll = scroll.saturating_add(1),
                        KeyCode::Up | KeyCode::Char('k') => scroll = scroll.saturating_sub(1),
                        KeyCode::PageDown | KeyCode::Char(' ') => scroll = scroll.saturating_add(15),
                        KeyCode::PageUp => scroll = scroll.saturating_sub(15),
                        KeyCode::Home | KeyCode::Char('g') => scroll = 0,
                        KeyCode::End | KeyCode::Char('G') => scroll = lines.len().saturating_sub(5),
                        _ => {}
                    }
                    scroll = scroll.min(lines.len().saturating_sub(1));
                    self.modal = Some(Modal::Text { title, lines, scroll, accept });
                }
            },
            Modal::Confirm { title, message, word, mut input, action, danger } => match (word, k.code) {
                (_, KeyCode::Esc) => {
                    self.pending_export = None;
                    self.set_status(Level::Info, "Cancelled");
                }
                (None, KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter) => self.perform(action),
                (None, KeyCode::Char('n') | KeyCode::Char('N')) => {
                    self.pending_export = None;
                    self.set_status(Level::Info, "Cancelled");
                }
                (Some(w), KeyCode::Enter) => {
                    if input == w {
                        self.perform(action);
                    } else {
                        self.err(format!("Type {w} exactly to confirm"));
                        self.modal =
                            Some(Modal::Confirm { title, message, word, input: String::new(), action, danger });
                    }
                }
                (Some(_), KeyCode::Backspace) => {
                    input.pop();
                    self.modal = Some(Modal::Confirm { title, message, word, input, action, danger });
                }
                (Some(_), KeyCode::Char(c)) => {
                    if input.len() < 32 {
                        input.push(c);
                    }
                    self.modal = Some(Modal::Confirm { title, message, word, input, action, danger });
                }
                _ => self.modal = Some(Modal::Confirm { title, message, word, input, action, danger }),
            },
            Modal::Picker { title, options, mut idx, purpose } => match k.code {
                KeyCode::Esc => {}
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                    idx = (idx + 1) % options.len().max(1);
                    self.modal = Some(Modal::Picker { title, options, idx, purpose });
                }
                KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => {
                    idx = (idx + options.len().max(1) - 1) % options.len().max(1);
                    self.modal = Some(Modal::Picker { title, options, idx, purpose });
                }
                KeyCode::Enter => match purpose {
                    PickPurpose::NewItem => {
                        let kind = ALL_KINDS[idx.min(ALL_KINDS.len() - 1)];
                        let mut e = Entry::new_kind(kind);
                        if let Filter::Folder(f) = self.current_filter() {
                            e.folder = f;
                        }
                        let form = editor::entry_form(&e, true);
                        self.modal = Some(Modal::Form(form, FormPurpose::Edit { id: None, kind }));
                    }
                },
                _ => self.modal = Some(Modal::Picker { title, options, idx, purpose }),
            },
            Modal::Reprompt { mut input, then, id } => match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    self.modal = Some(Modal::Reprompt { input, then, id });
                    self.deferred = Some((Deferred::Reprompt, "Checking master password…".into()));
                }
                KeyCode::Backspace => {
                    input.pop();
                    self.modal = Some(Modal::Reprompt { input, then, id });
                }
                KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => {
                    input.push(c);
                    self.modal = Some(Modal::Reprompt { input, then, id });
                }
                _ => self.modal = Some(Modal::Reprompt { input, then, id }),
            },
            Modal::Form(mut form, purpose) => {
                let ev = form.handle_key(k);
                match ev {
                    FormEvent::Cancel => {
                        if purpose == FormPurpose::Generator {
                            self.set_status(Level::Info, "Generator closed");
                        }
                    }
                    FormEvent::Submit => self.submit_form(form, purpose),
                    FormEvent::Generate => {
                        self.fill_generated(&mut form, &purpose);
                        self.modal = Some(Modal::Form(form, purpose));
                    }
                    FormEvent::Changed => {
                        if purpose == FormPurpose::Generator {
                            regenerate(&mut form);
                        }
                        self.modal = Some(Modal::Form(form, purpose));
                    }
                    FormEvent::None => self.modal = Some(Modal::Form(form, purpose)),
                }
            }
        }
    }

    fn fill_generated(&mut self, form: &mut Form, purpose: &FormPurpose) {
        if *purpose == FormPurpose::Generator {
            regenerate(form);
            return;
        }
        let key = form.focused_key();
        if !matches!(key, "password" | "pin" | "code" | "new" | "repeat")
            || matches!(purpose, FormPurpose::ChangePassword) && key != "new"
        {
            self.err("Ctrl-G works on a password field");
            return;
        }
        let len = self.session.as_ref().map(|s| s.vault.settings.generator_length).unwrap_or(20);
        let generated = if key == "new" {
            generator::passphrase(&generator::PassphraseSpec {
                words: 6,
                separator: "-".into(),
                capitalize: false,
                add_number: false,
            })
        } else if matches!(key, "pin" | "code") {
            generator::pin(if key == "pin" { 6 } else { 4 })
        } else {
            generator::password(&generator::PasswordSpec { length: len, ..Default::default() })
        };
        match generated {
            Ok((pw, bits)) => {
                let pw = Zeroizing::new(pw);
                form.set(key, &pw);
                if key == "new" {
                    form.set("repeat", &pw);
                    form.reveal = true;
                }
                self.ok(format!("Generated ({bits:.0} bits). Ctrl-R shows it."));
            }
            Err(e) => self.err(format!("{e:#}")),
        }
    }

    fn submit_form(&mut self, mut form: Form, purpose: FormPurpose) {
        match purpose.clone() {
            FormPurpose::Edit { id, kind } => {
                let mut e = match &id {
                    Some(id) => match self.entries().iter().find(|e| &e.id == id) {
                        Some(e) => e.clone(),
                        None => return self.err("item no longer exists"),
                    },
                    None => {
                        let mut e = Entry::new_kind(kind);
                        e.add_source("manual");
                        e
                    }
                };
                if let Err(msg) = editor::apply_form(&form, &mut e) {
                    self.err(msg);
                    self.modal = Some(Modal::Form(form, purpose));
                    return;
                }
                let new_id = e.id.clone();
                let weak = (e.kind == EntryKind::Login && !e.password.is_empty())
                    .then(|| insights::analyze_password(&e.password, &[&e.title, &e.username]).score)
                    .filter(|s| *s < 3);
                let Some(s) = self.session.as_mut() else { return };
                match s.vault.find_by_id(&new_id) {
                    Some(i) => s.vault.entries[i] = e,
                    None => s.vault.entries.push(e),
                }
                self.refresh();
                self.select_id(&new_id);
                self.commit(match weak {
                    Some(sc) => format!("Saved — warning: the password is weak (zxcvbn {sc}/4)"),
                    None => "Saved".into(),
                });
            }
            FormPurpose::Generator => {
                let v = Zeroizing::new(form.get("_result").to_string());
                let secs = self.session.as_ref().map(|s| s.vault.settings.clipboard_clear_secs).unwrap_or(20);
                match self.clipboard.copy(&v, secs) {
                    Ok(()) => self.ok(format!("Copied generated value; clipboard clears in {secs} s")),
                    Err(e) => {
                        self.err(format!("{e:#}"));
                        self.modal = Some(Modal::Form(form, purpose));
                    }
                }
            }
            FormPurpose::Settings => {
                let parse =
                    |k: &str| form.get(k).trim().parse::<u64>().map_err(|_| format!("'{}' must be a whole number", k));
                let res = (|| -> Result<crate::model::Settings, String> {
                    let st = crate::model::Settings {
                        auto_lock_secs: parse("auto_lock")?,
                        clipboard_clear_secs: parse("clip")?,
                        max_password_age_days: parse("age")?.min(100_000) as u32,
                        generator_length: parse("genlen")?.clamp(8, 256) as usize,
                        trash_retention_days: parse("trash")?.min(100_000) as u32,
                    };
                    if st.auto_lock_secs != 0 && st.auto_lock_secs < 30 {
                        return Err("auto-lock must be 0 (off) or at least 30 seconds".into());
                    }
                    Ok(st)
                })();
                match res {
                    Ok(st) => {
                        if let Some(s) = self.session.as_mut() {
                            s.vault.settings = st;
                        }
                        self.commit("Settings saved");
                    }
                    Err(m) => {
                        self.err(m);
                        self.modal = Some(Modal::Form(form, purpose));
                    }
                }
            }
            FormPurpose::ChangePassword => {
                self.modal = Some(Modal::Form(form, purpose));
                self.deferred =
                    Some((Deferred::ChangePassword, "Re-encrypting the vault with the new password…".into()));
            }
            FormPurpose::Audit => {
                self.modal = Some(Modal::Form(form, purpose));
                self.deferred = Some((Deferred::Audit, "Analysing passwords…".into()));
            }
            FormPurpose::Import => {
                self.modal = Some(Modal::Form(form, purpose));
                self.deferred = Some((Deferred::ImportPreview, "Reading and merging (preview)…".into()));
            }
            FormPurpose::Dedupe => {
                let opts = match merge_opts(&form) {
                    Ok(o) => o,
                    Err(e) => return self.err(e),
                };
                let entries = self.entries().to_vec();
                let before = entries.iter().filter(|e| !e.is_trashed()).count();
                let (out, report) = merge::dedupe(entries, opts);
                let after = out.iter().filter(|e| !e.is_trashed()).count();
                let mut lines = vec![format!("{before} items → {after} items"), report.summary(), String::new()];
                lines.extend(report.details.iter().map(|d| format!("• {d}")));
                lines.push(String::new());
                if report.merged_identical + report.merged_conflicts == 0 && report.kept_separate == 0 {
                    lines.push("No duplicates found.".into());
                    self.modal = Some(Modal::Text { title: "Find duplicates".into(), lines, scroll: 0, accept: None });
                    return;
                }
                lines.push("Press Enter to apply, Esc to cancel. (The previous vault is kept as .bak)".into());
                self.pending_dedupe = Some(out);
                self.modal = Some(Modal::Text {
                    title: "Find duplicates — preview".into(),
                    lines,
                    scroll: 0,
                    accept: Some(Action::ApplyDedupe),
                });
            }
            FormPurpose::Export => match self.prepare_export(&form) {
                Ok(()) => {}
                Err(m) => {
                    self.err(m);
                    self.modal = Some(Modal::Form(form, purpose));
                }
            },
            FormPurpose::Shred => {
                let path = PathBuf::from(form.get("path").trim());
                let passes: u32 = match form.get("passes").trim().parse() {
                    Ok(p) if (1..=shred::MAX_PASSES).contains(&p) => p,
                    _ => {
                        self.err(format!("passes must be 1-{}", shred::MAX_PASSES));
                        self.modal = Some(Modal::Form(form, purpose));
                        return;
                    }
                };
                form.set("passes", &passes.to_string());
                match self.shred_confirm(&path, passes) {
                    Ok(m) => self.modal = Some(m),
                    Err(e) => {
                        self.err(e);
                        self.modal = Some(Modal::Form(form, purpose));
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------ dialogs

    fn show_help(&mut self) {
        let lines = HELP.lines().map(String::from).collect();
        self.modal = Some(Modal::Text { title: "Help".into(), lines, scroll: 0, accept: None });
    }

    fn show_formats(&mut self) {
        let mut lines = vec![format!(
            "{:<16} {}",
            "format",
            formats::MATRIX_HEADER.iter().map(|h| format!("{h:<8}")).collect::<String>()
        )];
        for f in formats::ALL_FORMATS {
            let row = formats::matrix_row(*f);
            lines.push(format!("{:<16} {}", f.id(), row.iter().map(|c| format!("{c:<8}")).collect::<String>()));
        }
        lines.push(String::new());
        lines.push(
            "✓ supported  · not supported  note = secure-note items  ident = identities  urls+ = several URLs".into(),
        );
        lines.push("passkey: ✓ = including the private key, meta = metadata only".into());
        lines.push(String::new());
        lines.push("When the target cannot hold something, it is folded into the notes (unless".into());
        lines.push("disabled in the export dialog) and the export report lists what was skipped.".into());
        lines.push("Private passkey keys are only written to formats that use the same key encoding.".into());
        lines.push(String::new());
        for f in formats::ALL_FORMATS {
            lines.push(format!("{:<16} {}", f.id(), f.description()));
        }
        self.modal = Some(Modal::Text { title: "Formats & capabilities".into(), lines, scroll: 0, accept: None });
    }

    fn show_history(&mut self) {
        let Some(e) = self.selected() else { return };
        if !self.is_revealed(&e.id) {
            self.err("Reveal the item first (r), then press y for its password history");
            return;
        }
        let mut lines = Vec::new();
        for h in &e.password_history {
            lines.push(format!(
                "{}  {}",
                h.retired.map(util::fmt_date).unwrap_or_else(|| "unknown date".into()),
                h.password
            ));
        }
        if lines.is_empty() {
            lines.push("No previous passwords.".into());
        }
        let title = format!("Password history — {}", e.label());
        self.modal = Some(Modal::Text { title, lines, scroll: 0, accept: None });
    }

    fn open_generator(&mut self) {
        let len = self.session.as_ref().map(|s| s.vault.settings.generator_length).unwrap_or(20);
        let mut form = Form::new(
            "Password generator",
            vec![
                FormField::new(
                    "mode",
                    "Type",
                    "password",
                    Input::Choice(vec!["password".into(), "passphrase".into(), "pin".into()]),
                ),
                FormField::new("length", "Length", len.to_string(), Input::Text),
                FormField::new("words", "Words (passphrase)", "6", Input::Text),
                FormField::new("upper", "Uppercase A-Z", "yes", Input::Bool),
                FormField::new("lower", "Lowercase a-z", "yes", Input::Bool),
                FormField::new("digits", "Digits 0-9", "yes", Input::Bool),
                FormField::new("symbols", "Symbols", "yes", Input::Bool),
                FormField::new("ambiguous", "Avoid look-alikes (l 1 I O 0)", "no", Input::Bool),
                FormField::new("sep", "Word separator", "-", Input::Text),
                FormField::new("cap", "Capitalize words", "no", Input::Bool),
                FormField::new("num", "Add a number", "no", Input::Bool),
                FormField::new("_result", "Result", "", Input::Info),
            ],
        )
        .submit_label("copy");
        regenerate(&mut form);
        self.modal = Some(Modal::Form(form, FormPurpose::Generator));
    }

    fn open_settings(&mut self) {
        let Some(s) = self.session.as_ref() else { return };
        let st = &s.vault.settings;
        let p = s.params();
        let form = Form::new(
            "Settings",
            vec![
                FormField::new(
                    "auto_lock",
                    "Auto-lock after idle seconds (0 = off)",
                    st.auto_lock_secs.to_string(),
                    Input::Text,
                ),
                FormField::new(
                    "clip",
                    "Clear clipboard after seconds (0 = off)",
                    st.clipboard_clear_secs.to_string(),
                    Input::Text,
                ),
                FormField::new(
                    "age",
                    "Report passwords older than days (0 = off)",
                    st.max_password_age_days.to_string(),
                    Input::Text,
                ),
                FormField::new(
                    "genlen",
                    "Default generated password length",
                    st.generator_length.to_string(),
                    Input::Text,
                ),
                FormField::new(
                    "trash",
                    "Delete trash older than days (0 = keep)",
                    st.trash_retention_days.to_string(),
                    Input::Text,
                ),
                FormField::new(
                    "_kdf",
                    "Encryption",
                    format!("XChaCha20-Poly1305, Argon2id m={} MiB t={} p={}", p.m_cost_kib / 1024, p.t_cost, p.p_cost),
                    Input::Info,
                ),
                FormField::new("_path", "Vault file", s.path.display().to_string(), Input::Info),
            ],
        );
        self.modal = Some(Modal::Form(form, FormPurpose::Settings));
    }

    fn open_change_password(&mut self) {
        let p = self.session.as_ref().map(|s| s.params()).unwrap_or_default();
        let form = Form::new(
            "Change master password",
            vec![
                FormField::new("current", "Current password", "", Input::Secret),
                FormField::new("new", "New password", "", Input::Secret).help("Ctrl-G suggests a 6-word passphrase"),
                FormField::new("repeat", "Repeat new password", "", Input::Secret),
                FormField::new("mem", "Argon2id memory (MiB)", (p.m_cost_kib / 1024).to_string(), Input::Text),
                FormField::new("iter", "Argon2id iterations", p.t_cost.to_string(), Input::Text),
            ],
        )
        .submit_label("change");
        self.modal = Some(Modal::Form(form, FormPurpose::ChangePassword));
    }

    fn do_change_password(&mut self) {
        let Some(Modal::Form(form, purpose)) = self.modal.take() else { return };
        let res = (|| -> Result<PathBuf, String> {
            let s = self.session.as_mut().ok_or("locked")?;
            if !s.verify_password(form.get("current")) {
                return Err("the current password is wrong".into());
            }
            let new = form.get("new");
            if new != form.get("repeat") {
                return Err("the new passwords do not match".into());
            }
            let a = insights::analyze_password(new, &["passmanutil", "vault", "password"]);
            if a.score < 3 || a.length < 12 {
                return Err(format!(
                    "the new password is too weak (zxcvbn {}/4, {} chars; need 3/4 and 12+)",
                    a.score, a.length
                ));
            }
            let mut params = s.params();
            let mem: u32 = form.get("mem").trim().parse().map_err(|_| "memory must be a number")?;
            params.m_cost_kib = mem.checked_mul(1024).ok_or("memory too large")?;
            params.t_cost = form.get("iter").trim().parse().map_err(|_| "iterations must be a number")?;
            s.change_password(new, params).map_err(|e| format!("{e:#}"))?;
            Ok(storage::backup_path(&s.path))
        })();
        match res {
            Ok(bak) => {
                self.reprompt_ok = None;
                if bak.exists() {
                    self.modal = Some(Modal::Confirm {
                        title: "Master password changed".into(),
                        message: vec![
                            "The master password was changed.".into(),
                            format!("The backup {} still opens with the OLD password.", bak.display()),
                            "Shred it now? (y/n)".into(),
                        ],
                        word: None,
                        input: String::new(),
                        action: Action::ShredFile(bak),
                        danger: true,
                    });
                } else {
                    self.ok("Master password changed");
                }
            }
            Err(m) => {
                self.err(m);
                self.modal = Some(Modal::Form(form, purpose));
            }
        }
    }

    fn open_audit(&mut self) {
        let hibp = std::env::var("PASSMANUTIL_HIBP_FILE").unwrap_or_default();
        let form = Form::new(
            "Password health check",
            vec![
                FormField::new("hibp", "HIBP Pwned Passwords file (optional)", hibp, Input::Text)
                    .help("SHA-1, ordered by hash; checked offline with a binary search"),
                FormField::new("blocklist", "Blocklist file (optional)", "", Input::Text).help("one password per line"),
            ],
        )
        .submit_label("analyse");
        self.modal = Some(Modal::Form(form, FormPurpose::Audit));
    }

    fn do_audit(&mut self) {
        let Some(Modal::Form(form, purpose)) = self.modal.take() else { return };
        let opt = |k: &str| {
            let v = form.get(k).trim();
            if v.is_empty() { None } else { Some(PathBuf::from(v)) }
        };
        let max_age = self.session.as_ref().map(|s| s.vault.settings.max_password_age_days).unwrap_or(365);
        let opts =
            insights::InsightOptions { hibp_file: opt("hibp"), blocklist: opt("blocklist"), max_age_days: max_age };
        match insights::report(self.entries(), &opts) {
            Ok(r) => {
                let lines = audit_lines(&r);
                self.modal = Some(Modal::Text {
                    title: format!("Password health: {}/100", r.health_score),
                    lines,
                    scroll: 0,
                    accept: None,
                });
            }
            Err(e) => {
                self.err(format!("{e:#}"));
                self.modal = Some(Modal::Form(form, purpose));
            }
        }
    }

    fn open_import(&mut self) {
        let mut fmts = vec!["auto".to_string()];
        fmts.extend(formats::ALL_FORMATS.iter().map(|f| f.id().to_string()));
        let form = Form::new(
            "Import from another password manager",
            vec![
                FormField::new("path", "Export file", "", Input::Text).help("CSV, JSON, .1pux or Proton Pass .zip"),
                FormField::new("format", "Format", "auto", Input::Choice(fmts)),
                FormField::new("policy", "When passwords differ", "newest", Input::Choice(policies())),
                FormField::new("loose", "Match subdomains as one site", "no", Input::Bool),
                FormField::new("shred", "Shred the export file afterwards", "yes", Input::Bool),
            ],
        )
        .submit_label("preview");
        self.modal = Some(Modal::Form(form, FormPurpose::Import));
    }

    fn do_import_preview(&mut self) {
        let Some(Modal::Form(form, purpose)) = self.modal.take() else { return };
        let res = (|| -> Result<(PendingImport, Vec<String>), String> {
            let path = PathBuf::from(form.get("path").trim());
            if path.as_os_str().is_empty() {
                return Err("enter the path of the export file".into());
            }
            if self.session.as_ref().is_some_and(|s| same_file(&s.path, &path)) {
                return Err("that is the open vault itself".into());
            }
            let fmt = match form.get("format") {
                "auto" => None,
                f => Some(Format::parse(f).map_err(|e| e.to_string())?),
            };
            let opts = merge_opts(&form)?;
            let bytes = Zeroizing::new(storage::read_file_limited(&path).map_err(|e| format!("{e:#}"))?);
            let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let imp = formats::import(&bytes, fmt, &name).map_err(|e| format!("{e:#}"))?;
            let mut preview = self.entries().to_vec();
            let n = imp.entries.len();
            let report = merge::merge_into(&mut preview, imp.entries.clone(), opts);
            let mut lines = vec![
                format!(
                    "Read {n} item(s) from {} (format: {})",
                    path.display(),
                    imp.detected.map(|f| f.id()).unwrap_or("?")
                ),
                String::new(),
                report.summary(),
            ];
            let kinds: Vec<String> = ALL_KINDS
                .iter()
                .map(|k| (k, imp.entries.iter().filter(|e| e.kind == *k).count()))
                .filter(|(_, c)| *c > 0)
                .map(|(k, c)| format!("{c} {}", k.display().to_lowercase()))
                .collect();
            lines.push(format!("Contents: {}", kinds.join(", ")));
            let pk: usize = imp.entries.iter().map(|e| e.passkeys.len()).sum();
            if pk > 0 {
                lines.push(format!("Passkeys: {pk}"));
            }
            for w in &imp.warnings {
                lines.push(format!("warning: {w}"));
            }
            lines.push(String::new());
            lines.extend(report.details.iter().take(200).map(|d| format!("• {d}")));
            lines.push(String::new());
            lines.push("Press Enter to import, Esc to cancel.".into());
            Ok((PendingImport { path, entries: imp.entries, opts, shred_after: form.get_bool("shred") }, lines))
        })();
        match res {
            Ok((p, lines)) => {
                self.pending_import = Some(p);
                self.modal = Some(Modal::Text {
                    title: "Import preview".into(),
                    lines,
                    scroll: 0,
                    accept: Some(Action::ApplyImport),
                });
            }
            Err(m) => {
                self.err(m);
                self.modal = Some(Modal::Form(form, purpose));
            }
        }
    }

    fn apply_import(&mut self) {
        let Some(p) = self.pending_import.take() else { return };
        let Some(s) = self.session.as_mut() else { return };
        let report = merge::merge_into(&mut s.vault.entries, p.entries, p.opts);
        self.commit(format!("Imported: {}", report.summary()));
        if matches!(self.status.as_ref().map(|s| s.level), Some(Level::Error)) {
            return; // not saved: keep the source file
        }
        if p.shred_after {
            match self.shred_confirm(&p.path, shred::DEFAULT_PASSES) {
                Ok(m) => self.modal = Some(m),
                Err(e) => self.err(e),
            }
        }
    }

    fn open_export(&mut self) {
        let fmts: Vec<String> =
            formats::ALL_FORMATS.iter().filter(|f| f.can_export()).map(|f| f.id().to_string()).collect();
        let scope = vec!["all items".into(), "current view".into(), "marked items".into()];
        let form = Form::new(
            "Export (writes an UNENCRYPTED file)",
            vec![
                FormField::new("format", "Format", "bitwarden-json", Input::Choice(fmts)),
                FormField::new("path", "Output file", "", Input::Text),
                FormField::new(
                    "scope",
                    "Items",
                    if self.marked.is_empty() { "all items" } else { "marked items" },
                    Input::Choice(scope),
                ),
                FormField::new("fold", "Fold unsupported data into notes", "yes", Input::Bool),
                FormField::new("history", "Include password history in notes", "no", Input::Bool),
                FormField::new("trash", "Include items in the trash", "no", Input::Bool),
            ],
        )
        .submit_label("export");
        self.modal = Some(Modal::Form(form, FormPurpose::Export));
    }

    fn prepare_export(&mut self, form: &Form) -> Result<(), String> {
        let fmt = Format::parse(form.get("format")).map_err(|e| e.to_string())?;
        let mut path = PathBuf::from(form.get("path").trim());
        if path.as_os_str().is_empty() {
            return Err("enter an output file".into());
        }
        if path.extension().is_none() {
            path.set_extension(fmt.default_extension().trim_start_matches('.'));
        }
        if path.exists() {
            return Err(format!("{} already exists; choose another name", path.display()));
        }
        let entries: Vec<Entry> = match form.get("scope") {
            "current view" => self.visible.iter().map(|&i| self.entries()[i].clone()).collect(),
            "marked items" => self.entries().iter().filter(|e| self.marked.contains(&e.id)).cloned().collect(),
            _ => self.entries().to_vec(),
        };
        if entries.is_empty() {
            return Err("nothing to export".into());
        }
        let o = ExportOptions {
            fold_extras: form.get_bool("fold"),
            include_history: form.get_bool("history"),
            include_trash: form.get_bool("trash"),
        };
        let (data, report) = formats::export(&entries, fmt, o).map_err(|e| format!("{e:#}"))?;
        let data = Zeroizing::new(data);
        let mut message = vec![
            format!("Write {} item(s) to {} as {}?", report.written, path.display(), fmt.id()),
            String::new(),
            "The file is NOT encrypted: anyone who can read it can read your passwords.".into(),
            "Shred it (S) once you have imported it elsewhere.".into(),
        ];
        if !report.skipped.is_empty() {
            message.push(String::new());
            message.push(format!(
                "{} item(s) cannot be represented in this format and are skipped:",
                report.skipped.len()
            ));
            for (l, r) in report.skipped.iter().take(8) {
                message.push(format!("  • {l}: {r}"));
            }
        }
        for w in report.warnings.iter().take(8) {
            message.push(format!("warning: {w}"));
        }
        self.pending_export = Some((path, data));
        self.modal = Some(Modal::Confirm {
            title: "Confirm plaintext export".into(),
            message,
            word: Some("EXPORT"),
            input: String::new(),
            action: Action::WriteExport,
            danger: true,
        });
        Ok(())
    }

    fn write_export(&mut self) {
        let Some((path, data)) = self.pending_export.take() else { return };
        match storage::write_new_file(&path, &data, false) {
            Ok(()) => self.ok(format!("Exported to {} — shred it when done (S)", path.display())),
            Err(e) => self.err(format!("{e:#}")),
        }
    }

    fn open_dedupe(&mut self) {
        let form = Form::new(
            "Find & merge duplicates",
            vec![
                FormField::new("policy", "When passwords / note texts differ", "newest", Input::Choice(policies())),
                FormField::new("loose", "Match subdomains as one site", "no", Input::Bool),
            ],
        )
        .submit_label("preview");
        self.modal = Some(Modal::Form(form, FormPurpose::Dedupe));
    }

    fn apply_dedupe(&mut self) {
        let Some(out) = self.pending_dedupe.take() else { return };
        let before = self.entries().len();
        let keep = self.selected_id();
        self.visible.clear();
        if let Some(s) = self.session.as_mut() {
            s.vault.entries = out;
        }
        let after = self.entries().len();
        self.commit(format!("Merged duplicates: {before} → {after} items"));
        if let Some(id) = keep {
            self.select_id(&id);
        }
    }

    fn open_shred(&mut self) {
        let form = Form::new(
            "Secure delete (shred) a file",
            vec![
                FormField::new("path", "File", "", Input::Text),
                FormField::new("passes", "Overwrite passes", shred::DEFAULT_PASSES.to_string(), Input::Text),
            ],
        )
        .submit_label("continue");
        self.modal = Some(Modal::Form(form, FormPurpose::Shred));
    }

    fn shred_confirm(&self, path: &Path, passes: u32) -> Result<Modal, String> {
        if path.as_os_str().is_empty() {
            return Err("enter a file to shred".into());
        }
        if self.session.as_ref().is_some_and(|s| same_file(&s.path, path)) {
            return Err("refusing to shred the open vault".into());
        }
        let warnings = shred::preflight(path).map_err(|e| format!("{e:#}"))?;
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let mut message = vec![
            format!("Permanently destroy {} ({size} bytes)?", path.display()),
            String::new(),
            format!("It will be overwritten {passes} time(s), renamed and deleted. This CANNOT be undone."),
            String::new(),
        ];
        message.extend(shred::caveats().lines().map(String::from));
        for w in warnings {
            message.push(format!("warning: {w}"));
        }
        message.push(String::new());
        message.push("Type SHRED and press Enter to confirm, Esc to cancel.".into());
        Ok(Modal::Confirm {
            title: "Confirm secure delete".into(),
            message,
            word: Some("SHRED"),
            input: String::new(),
            action: Action::ShredFile(path.to_path_buf()),
            danger: true,
        })
    }

    fn shred_file(&mut self, path: &Path) {
        if self.session.as_ref().is_some_and(|s| same_file(&s.path, path)) {
            return self.err("refusing to shred the open vault");
        }
        match shred::shred_file(path, shred::DEFAULT_PASSES) {
            Ok(o) => {
                let extra = if o.warnings.is_empty() { String::new() } else { format!(" ({})", o.warnings.join("; ")) };
                self.ok(format!("Shredded {} ({} bytes){extra}", path.display(), o.bytes));
            }
            Err(e) => self.err(format!("shred failed: {e:#}")),
        }
    }
}

fn policies() -> Vec<String> {
    vec!["newest".into(), "existing".into(), "keep-both".into()]
}

fn merge_opts(form: &Form) -> Result<MergeOptions, String> {
    Ok(MergeOptions {
        policy: ConflictPolicy::parse(form.get("policy")).map_err(|e| e.to_string())?,
        loose: form.get_bool("loose"),
    })
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Re-run the generator from the generator form's options.
fn regenerate(form: &mut Form) {
    let num = |k: &str, d: usize| form.get(k).trim().parse::<usize>().unwrap_or(d);
    let res = match form.get("mode") {
        "passphrase" => generator::passphrase(&generator::PassphraseSpec {
            words: num("words", 6),
            separator: form.get("sep").to_string(),
            capitalize: form.get_bool("cap"),
            add_number: form.get_bool("num"),
        }),
        "pin" => generator::pin(num("length", 6)),
        _ => generator::password(&generator::PasswordSpec {
            length: num("length", 20),
            lower: form.get_bool("lower"),
            upper: form.get_bool("upper"),
            digits: form.get_bool("digits"),
            symbols: form.get_bool("symbols"),
            avoid_ambiguous: form.get_bool("ambiguous"),
        }),
    };
    form.footer.clear();
    match res {
        Ok((v, bits)) => {
            let v = Zeroizing::new(v);
            let a = insights::analyze_password(&v, &[]);
            form.set("_result", &v);
            form.footer.push(format!(
                "≈{bits:.0} bits of entropy (OS CSPRNG) · zxcvbn {}/4 · offline fast-hash crack time: {}",
                a.score, a.crack_time_offline_fast
            ));
            form.footer.push("Ctrl-G: new value · Enter/Ctrl-S: copy to clipboard · Esc: close".into());
        }
        Err(e) => {
            form.set("_result", "");
            form.footer.push(format!("error: {e:#}"));
        }
    }
}

fn audit_lines(r: &insights::Report) -> Vec<String> {
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    let mut l = vec![
        format!("Logins analysed: {} ({} with 2FA/TOTP stored)", r.total_logins, r.with_totp),
        format!("Breach check: {}", r.breach_check),
        format!(
            "{} breached · {} blocklisted · {} weak · {} fair · {} reused · {} similar · {} short · {} contain names · {} http · {} empty · {} old",
            c("breached"),
            c("blocklisted"),
            c("weak"),
            c("fair"),
            c("reused"),
            c("similar"),
            c("short"),
            c("personal"),
            c("http"),
            c("empty"),
            c("old")
        ),
        String::new(),
    ];
    if !r.reused_groups.is_empty() {
        l.push(format!("Reused passwords ({} groups):", r.reused_groups.len()));
        l.extend(r.reused_groups.iter().map(|g| format!("  • {}", g.join(" | "))));
        l.push(String::new());
    }
    if !r.similar_groups.is_empty() {
        l.push(format!("Near-identical passwords ({} groups):", r.similar_groups.len()));
        l.extend(r.similar_groups.iter().map(|g| format!("  • {}", g.join(" | "))));
        l.push(String::new());
    }
    l.push("Items (most severe first):".into());
    for e in &r.entries {
        let issues: Vec<&insights::Issue> =
            e.issues.iter().filter(|i| i.severity != insights::Severity::Info).collect();
        if issues.is_empty() {
            continue;
        }
        let score = e.analysis.as_ref().map(|a| format!("{}/4, {} chars", a.score, a.length)).unwrap_or_default();
        l.push(format!("{} ({}) [{score}]", e.label, e.login));
        for i in issues {
            l.push(format!("    {:<8} {}", i.severity.as_str(), i.message));
        }
    }
    l.push(String::new());
    l.push("Method: zxcvbn guess estimation (Wheeler, USENIX Security 2016); length and".into());
    l.push("blocklist rules from NIST SP 800-63B-4. Everything runs offline.".into());
    l
}

pub const HELP: &str = "\
Navigation
  ↑/↓ j/k        move            PgUp/PgDn  page        g/G  first/last
  Tab ←/→ h/l    sidebar ⇄ list  /          search      Esc  clear search/marks
  J/K            scroll details

Items
  n  new item (login, note, card, identity, SSH key, other)
  e  Enter  edit         f  favorite        d  move to trash / delete forever
  r  reveal secrets      y  password history (after r)
  c  copy password / card number / private key / note   (clipboard auto-clears)
  u  copy username       t  copy 2FA code   o  copy URL
  Space  mark            m  merge marked items into the highlighted one
  R  restore from trash  E  empty trash

Vault
  i  import (any supported format; preview before applying)
  x  export / convert to another manager's format
  D  find & merge duplicates (logins, notes, cards, identities, SSH keys, passkeys)
  a  password health audit (strength, reuse, breaches, age)
  p  password / passphrase / PIN generator
  S  shred (securely delete) a file
  P  change master password      ,  settings      F  formats & capabilities
  L  Ctrl-L  lock                Ctrl-S  save     q  Ctrl-C  quit

Forms
  Tab/↑/↓ move between fields · Enter next field (newline in multi-line fields)
  Ctrl-S save · Ctrl-R show/hide secrets · Ctrl-G generate · Ctrl-U clear · Esc cancel
  Custom fields: one per line as `name: value`; prefix * for a hidden field.

Security
  The vault is encrypted with XChaCha20-Poly1305 using a key derived by Argon2id.
  Every change is saved immediately (the previous version is kept as .bak).
  The vault locks itself after the idle time set in settings and wipes the
  decrypted data from memory. Copied secrets are hidden from clipboard history
  where supported and cleared automatically. Items marked 're-ask master
  password' need the password again before their secrets are shown or copied.";

#[cfg(test)]
pub(crate) fn test_app(dir: &Path) -> App {
    let path = dir.join("t.pmv");
    let mut app = App::new(path);
    app.kdf_for_new = KdfParams::testing();
    app.fail_delay_ms = 1;
    app
}

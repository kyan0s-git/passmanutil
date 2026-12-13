//! Terminal user interface (ratatui).
//!
//! `run` owns the terminal; all state lives in [`app::App`] and all drawing in
//! [`view`]. The terminal is restored on every exit path, including panics
//! (ratatui installs a panic hook that leaves raw mode / the alternate screen).

pub mod app;
pub mod editor;
pub mod form;
pub mod view;

use anyhow::Result;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::Duration;

use ratatui::crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyEventKind};
use ratatui::crossterm::execute;

pub use app::App;

/// Run the TUI on `vault` (creating it if it does not exist).
pub fn run(vault: PathBuf) -> Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        anyhow::bail!("the interactive interface needs a terminal; use the subcommands (see --help) for scripting");
    }
    let mut terminal = ratatui::try_init()?;
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    let mut app = App::new(vault);
    let result = event_loop(&mut terminal, &mut app);
    // Wipe decrypted data and the clipboard before handing the terminal back.
    app.clipboard.clear_now();
    app.session = None;
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    result
}

fn event_loop(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> Result<()> {
    loop {
        terminal.draw(|f| view::draw(f, app))?;
        if app.deferred.is_some() {
            app.run_deferred();
            // Discard keys typed while busy (e.g. repeated Enter presses).
            while event::poll(Duration::ZERO)? {
                let _ = event::read()?;
            }
            continue;
        }
        if event::poll(Duration::from_millis(250))? {
            match event::read()? {
                Event::Key(k) if k.kind == KeyEventKind::Press || k.kind == KeyEventKind::Repeat => app.on_key(k),
                Event::Paste(s) => app.on_paste(&s),
                _ => {}
            }
        }
        app.tick();
        if app.quit {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::app::{Filter, Modal, Screen, test_app};
    use super::*;
    use crate::model::EntryKind;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn press(app: &mut App, c: KeyCode) {
        app.on_key(KeyEvent::new(c, KeyModifiers::NONE));
        app.run_deferred();
    }
    fn ctrl(app: &mut App, c: char) {
        app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
        app.run_deferred();
    }
    fn typ(app: &mut App, s: &str) {
        for c in s.chars() {
            press(app, KeyCode::Char(c));
        }
    }
    fn render(app: &mut App) -> String {
        let mut t = Terminal::new(TestBackend::new(140, 40)).unwrap();
        t.draw(|f| view::draw(f, app)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut s = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    }

    const MASTER: &str = "correct horse battery staple 42";

    fn unlocked(dir: &std::path::Path) -> App {
        let mut app = test_app(dir);
        typ(&mut app, MASTER);
        press(&mut app, KeyCode::Tab);
        typ(&mut app, MASTER);
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.screen, Screen::Main), "vault not created");
        app
    }

    fn add_login(app: &mut App, title: &str, user: &str, pw: &str) {
        press(app, KeyCode::Char('n'));
        press(app, KeyCode::Enter); // Login
        typ(app, title);
        press(app, KeyCode::Tab);
        typ(app, user);
        press(app, KeyCode::Tab);
        press(app, KeyCode::Tab);
        typ(app, pw);
        ctrl(app, 's');
        assert!(app.modal.is_none(), "form still open");
    }

    #[test]
    fn create_add_edit_trash_lock_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = unlocked(dir.path());
        assert!(dir.path().join("t.pmv").exists());
        render(&mut app);
        add_login(&mut app, "Example\x1b[2J", "alice", "hunter2-very-long-pass");
        assert_eq!(app.entries().len(), 1);
        let screen = render(&mut app);
        assert!(screen.contains("alice"));
        assert!(!screen.contains("hunter2"), "password visible without reveal");
        assert!(!screen.contains('\x1b'));
        press(&mut app, KeyCode::Char('r'));
        assert!(render(&mut app).contains("hunter2-very-long-pass"));
        // Edit: change the password; the old one goes to history.
        press(&mut app, KeyCode::Char('e'));
        let Some(Modal::Form(form, _)) = &mut app.modal else { panic!("no editor") };
        form.set("password", "new-password-123456");
        ctrl(&mut app, 's');
        assert_eq!(app.entries()[0].password_history.len(), 1);
        // Secure note.
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        typ(&mut app, "Wifi");
        press(&mut app, KeyCode::Tab);
        typ(&mut app, "ssid: home");
        ctrl(&mut app, 's');
        assert_eq!(app.entries().len(), 2);
        assert_eq!(app.entries()[1].kind, EntryKind::Note);
        // Trash and restore.
        press(&mut app, KeyCode::Char('d'));
        assert_eq!(app.entries().iter().filter(|e| e.is_trashed()).count(), 1);
        app.sidebar_idx = app.sidebar.iter().position(|(f, _)| *f == Filter::Trash).unwrap();
        app.refresh();
        assert_eq!(app.visible.len(), 1);
        press(&mut app, KeyCode::Char('R'));
        assert_eq!(app.entries().iter().filter(|e| e.is_trashed()).count(), 0);
        // Lock wipes the session; unlock again with the right password.
        ctrl(&mut app, 'l');
        assert!(app.session.is_none());
        typ(&mut app, "wrong");
        press(&mut app, KeyCode::Enter);
        assert!(app.session.is_none());
        assert_eq!(app.failures, 1);
        typ(&mut app, MASTER);
        press(&mut app, KeyCode::Enter);
        assert!(app.session.is_some());
        assert_eq!(app.entries().len(), 2);
    }

    #[test]
    fn search_merge_dedupe_and_reprompt() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = unlocked(dir.path());
        add_login(&mut app, "Site", "bob", "pw-one-xxxxxxxx");
        add_login(&mut app, "Site", "bob", "pw-one-xxxxxxxx");
        add_login(&mut app, "Other", "carol", "pw-two-xxxxxxxx");
        press(&mut app, KeyCode::Char('/'));
        typ(&mut app, "carol");
        assert_eq!(app.visible.len(), 1);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.visible.len(), 3);
        // Dedupe preview, then apply.
        press(&mut app, KeyCode::Char('D'));
        ctrl(&mut app, 's');
        assert!(matches!(app.modal, Some(Modal::Text { accept: Some(_), .. })));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.entries().len(), 2);
        // Manual merge of the two remaining items.
        press(&mut app, KeyCode::Char('g'));
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Char('m'));
        press(&mut app, KeyCode::Char('y'));
        assert_eq!(app.entries().len(), 1);
        // Reprompt protects reveal.
        let id = app.entries()[0].id.clone();
        app.session.as_mut().unwrap().vault.entries[0].reprompt = true;
        app.refresh();
        press(&mut app, KeyCode::Char('r'));
        assert!(matches!(app.modal, Some(Modal::Reprompt { .. })));
        typ(&mut app, "nope");
        press(&mut app, KeyCode::Enter);
        assert!(!app.is_revealed(&id));
        press(&mut app, KeyCode::Char('r'));
        typ(&mut app, MASTER);
        press(&mut app, KeyCode::Enter);
        assert!(app.is_revealed(&id));
    }

    #[test]
    fn import_export_shred_flow() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = unlocked(dir.path());
        let src = dir.path().join("chrome.csv");
        std::fs::write(&src, "name,url,username,password,note\nEx,https://example.com,alice,pw1,hi\n").unwrap();
        press(&mut app, KeyCode::Char('i'));
        typ(&mut app, src.to_str().unwrap());
        ctrl(&mut app, 's');
        assert!(matches!(app.modal, Some(Modal::Text { accept: Some(_), .. })), "no preview");
        assert_eq!(app.entries().len(), 0, "preview must not change the vault");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.entries().len(), 1);
        // Shred confirmation requires typing SHRED.
        assert!(matches!(app.modal, Some(Modal::Confirm { word: Some("SHRED"), .. })));
        typ(&mut app, "nope");
        press(&mut app, KeyCode::Enter);
        assert!(src.exists());
        typ(&mut app, "SHRED");
        press(&mut app, KeyCode::Enter);
        assert!(!src.exists(), "source not shredded");
        // Export to Bitwarden JSON.
        let out = dir.path().join("bw.json");
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Tab);
        typ(&mut app, out.to_str().unwrap());
        ctrl(&mut app, 's');
        assert!(matches!(app.modal, Some(Modal::Confirm { word: Some("EXPORT"), .. })));
        typ(&mut app, "EXPORT");
        press(&mut app, KeyCode::Enter);
        let data = std::fs::read_to_string(&out).unwrap();
        assert!(data.contains("example.com"));
        // Refuses to shred the vault itself.
        press(&mut app, KeyCode::Char('S'));
        typ(&mut app, dir.path().join("t.pmv").to_str().unwrap());
        ctrl(&mut app, 's');
        assert!(matches!(app.modal, Some(Modal::Form(..))));
        press(&mut app, KeyCode::Esc);
        // Every dialog renders.
        for k in ['?', 'F', 'p', ',', 'P', 'a', 'D', 'i', 'x', 'S', 'n'] {
            press(&mut app, KeyCode::Char(k));
            render(&mut app);
            press(&mut app, KeyCode::Esc);
            assert!(app.modal.is_none(), "dialog {k} did not close");
        }
    }

    #[test]
    fn settings_and_password_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = unlocked(dir.path());
        press(&mut app, KeyCode::Char(','));
        let Some(Modal::Form(form, _)) = &mut app.modal else { panic!() };
        form.set("auto_lock", "5");
        ctrl(&mut app, 's');
        assert!(app.modal.is_some(), "invalid auto-lock accepted");
        let Some(Modal::Form(form, _)) = &mut app.modal else { panic!() };
        form.set("auto_lock", "60");
        form.set("clip", "10");
        ctrl(&mut app, 's');
        assert_eq!(app.session.as_ref().unwrap().vault.settings.auto_lock_secs, 60);
        // Change the master password.
        press(&mut app, KeyCode::Char('P'));
        let Some(Modal::Form(form, _)) = &mut app.modal else { panic!() };
        form.set("current", MASTER);
        form.set("new", "a much better master passphrase 99");
        form.set("repeat", "a much better master passphrase 99");
        form.set("mem", "8");
        form.set("iter", "1");
        ctrl(&mut app, 's');
        // Offers to shred the .bak that still opens with the old password.
        assert!(matches!(app.modal, Some(Modal::Confirm { .. })), "{:?}", app.status.as_ref().map(|s| &s.text));
        press(&mut app, KeyCode::Char('y'));
        assert!(!crate::storage::backup_path(&dir.path().join("t.pmv")).exists());
        crate::vaultfile::VaultSession::open(&dir.path().join("t.pmv"), "a much better master passphrase 99").unwrap();
    }

    #[test]
    fn auto_lock_wipes_session() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = unlocked(dir.path());
        app.session.as_mut().unwrap().vault.settings.auto_lock_secs = 30;
        app.tick();
        assert!(app.session.is_some());
        app.last_input = std::time::Instant::now() - std::time::Duration::from_secs(31);
        app.tick();
        assert!(app.session.is_none());
        assert!(matches!(app.screen, Screen::Unlock(_)));
    }

    #[test]
    fn weak_master_password_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = test_app(dir.path());
        typ(&mut app, "password1");
        press(&mut app, KeyCode::Tab);
        typ(&mut app, "password1");
        press(&mut app, KeyCode::Enter);
        assert!(app.session.is_none());
        assert!(!dir.path().join("t.pmv").exists());
    }
}

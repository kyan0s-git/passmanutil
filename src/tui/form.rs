//! A small, generic form widget used by every dialog in the TUI
//! (item editor, import/export wizards, settings, generator...).

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Text,
    /// Masked unless the user reveals it with Ctrl-R.
    Secret,
    /// Multi-line text: Enter inserts a newline.
    Multi,
    /// Multi-line and masked.
    MultiSecret,
    Bool,
    Choice(Vec<String>),
    /// Read-only information line.
    Info,
}

pub struct FormField {
    pub key: &'static str,
    pub label: String,
    pub value: Zeroizing<String>,
    pub input: Input,
    pub help: String,
}

impl FormField {
    pub fn new(key: &'static str, label: impl Into<String>, value: impl Into<String>, input: Input) -> Self {
        FormField { key, label: label.into(), value: Zeroizing::new(value.into()), input, help: String::new() }
    }
    pub fn help(mut self, h: impl Into<String>) -> Self {
        self.help = h.into();
        self
    }
    pub fn is_secret(&self) -> bool {
        matches!(self.input, Input::Secret | Input::MultiSecret)
    }
    pub fn is_multi(&self) -> bool {
        matches!(self.input, Input::Multi | Input::MultiSecret)
    }
    pub fn editable(&self) -> bool {
        self.input != Input::Info
    }
    pub fn bool_value(&self) -> bool {
        self.value.as_str() == "yes"
    }
}

pub fn yn(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// What a key press did to the form.
#[derive(Debug, PartialEq, Eq)]
pub enum FormEvent {
    None,
    Changed,
    Submit,
    Cancel,
    /// Ctrl-G on a field: the owner may fill in a generated value.
    Generate,
}

pub struct Form {
    pub title: String,
    pub fields: Vec<FormField>,
    pub focus: usize,
    pub reveal: bool,
    /// Extra text shown under the fields (results, warnings).
    pub footer: Vec<String>,
    pub submit_label: String,
    pub scroll: usize,
}

impl Form {
    pub fn new(title: impl Into<String>, fields: Vec<FormField>) -> Self {
        let mut f = Form {
            title: title.into(),
            fields,
            focus: 0,
            reveal: false,
            footer: Vec::new(),
            submit_label: "save".into(),
            scroll: 0,
        };
        if !f.fields.is_empty() && !f.fields[0].editable() {
            f.move_focus(1);
        }
        f
    }

    pub fn submit_label(mut self, s: &str) -> Self {
        self.submit_label = s.into();
        self
    }

    pub fn get(&self, key: &str) -> &str {
        self.fields.iter().find(|f| f.key == key).map(|f| f.value.as_str()).unwrap_or("")
    }

    pub fn get_bool(&self, key: &str) -> bool {
        self.get(key) == "yes"
    }

    pub fn set(&mut self, key: &str, v: &str) {
        if let Some(f) = self.fields.iter_mut().find(|f| f.key == key) {
            f.value.zeroize();
            f.value.push_str(v);
        }
    }

    pub fn focused_key(&self) -> &'static str {
        self.fields.get(self.focus).map(|f| f.key).unwrap_or("")
    }

    fn move_focus(&mut self, delta: isize) {
        let n = self.fields.len();
        if n == 0 {
            return;
        }
        let mut i = self.focus;
        for _ in 0..n {
            i = ((i as isize + delta).rem_euclid(n as isize)) as usize;
            if self.fields[i].editable() {
                self.focus = i;
                return;
            }
        }
    }

    pub fn handle_key(&mut self, k: KeyEvent) -> FormEvent {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let Some(field) = self.fields.get_mut(self.focus) else {
            return match k.code {
                KeyCode::Esc => FormEvent::Cancel,
                KeyCode::Enter => FormEvent::Submit,
                _ => FormEvent::None,
            };
        };
        match (k.code, ctrl) {
            (KeyCode::Esc, _) => return FormEvent::Cancel,
            (KeyCode::Char('s'), true) => return FormEvent::Submit,
            (KeyCode::Char('r'), true) => {
                self.reveal = !self.reveal;
                return FormEvent::None;
            }
            (KeyCode::Char('g'), true) => return FormEvent::Generate,
            (KeyCode::Char('u'), true)
                if field.editable() && !matches!(field.input, Input::Bool | Input::Choice(_)) =>
            {
                field.value.zeroize();
                field.value.clear();
                return FormEvent::Changed;
            }
            (KeyCode::Tab | KeyCode::Down, _) => {
                self.move_focus(1);
                return FormEvent::None;
            }
            (KeyCode::BackTab | KeyCode::Up, _) => {
                self.move_focus(-1);
                return FormEvent::None;
            }
            _ => {}
        }
        match &field.input {
            Input::Info => FormEvent::None,
            Input::Bool => match k.code {
                KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right | KeyCode::Char('y') | KeyCode::Char('n') => {
                    let v = match k.code {
                        KeyCode::Char('y') => true,
                        KeyCode::Char('n') => false,
                        _ => !field.bool_value(),
                    };
                    *field.value = yn(v).to_string();
                    FormEvent::Changed
                }
                KeyCode::Enter => self.enter_next(),
                _ => FormEvent::None,
            },
            Input::Choice(opts) => {
                let cur = opts.iter().position(|o| o == field.value.as_str()).unwrap_or(0);
                let n = opts.len().max(1);
                let next = match k.code {
                    KeyCode::Right | KeyCode::Char(' ') => Some((cur + 1) % n),
                    KeyCode::Left => Some((cur + n - 1) % n),
                    KeyCode::Enter => return self.enter_next(),
                    _ => None,
                };
                match next {
                    Some(i) if !opts.is_empty() => {
                        *field.value = opts[i].clone();
                        FormEvent::Changed
                    }
                    _ => FormEvent::None,
                }
            }
            Input::Text | Input::Secret | Input::Multi | Input::MultiSecret => {
                let multi = field.is_multi();
                match k.code {
                    KeyCode::Enter if multi => {
                        field.value.push('\n');
                        FormEvent::Changed
                    }
                    KeyCode::Enter => self.enter_next(),
                    KeyCode::Backspace => {
                        field.value.pop();
                        FormEvent::Changed
                    }
                    KeyCode::Char(c) if !ctrl && !c.is_control() => {
                        if field.value.len() < 64 * 1024 {
                            field.value.push(c);
                        }
                        FormEvent::Changed
                    }
                    _ => FormEvent::None,
                }
            }
        }
    }

    /// Enter on a single-line field: go to the next field, or submit on the last.
    fn enter_next(&mut self) -> FormEvent {
        let last_editable = self.fields.iter().rposition(|f| f.editable()).unwrap_or(0);
        if self.focus >= last_editable {
            FormEvent::Submit
        } else {
            self.move_focus(1);
            FormEvent::None
        }
    }

    /// Paste text into the focused field.
    pub fn paste(&mut self, text: &str) {
        if let Some(f) = self.fields.get_mut(self.focus) {
            if !f.editable() || matches!(f.input, Input::Bool | Input::Choice(_)) {
                return;
            }
            let t: String = if f.is_multi() {
                text.replace("\r\n", "\n").chars().filter(|c| *c == '\n' || !c.is_control()).collect()
            } else {
                text.chars().filter(|c| !c.is_control()).collect()
            };
            f.value.push_str(&t);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn typing_navigation_submit() {
        let mut f = Form::new(
            "t",
            vec![
                FormField::new("info", "i", "x", Input::Info),
                FormField::new("a", "A", "", Input::Text),
                FormField::new("b", "B", "no", Input::Bool),
                FormField::new("c", "C", "one", Input::Choice(vec!["one".into(), "two".into()])),
                FormField::new("n", "N", "", Input::Multi),
            ],
        );
        assert_eq!(f.focused_key(), "a");
        f.handle_key(key(KeyCode::Char('h')));
        f.handle_key(key(KeyCode::Char('i')));
        f.handle_key(key(KeyCode::Backspace));
        assert_eq!(f.get("a"), "h");
        assert_eq!(f.handle_key(key(KeyCode::Enter)), FormEvent::None);
        f.handle_key(key(KeyCode::Char(' ')));
        assert!(f.get_bool("b"));
        f.handle_key(key(KeyCode::Tab));
        f.handle_key(key(KeyCode::Right));
        assert_eq!(f.get("c"), "two");
        f.handle_key(key(KeyCode::Tab));
        f.handle_key(key(KeyCode::Char('x')));
        f.handle_key(key(KeyCode::Enter));
        f.handle_key(key(KeyCode::Char('y')));
        assert_eq!(f.get("n"), "x\ny");
        assert_eq!(f.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL)), FormEvent::Submit);
        // Tab wraps and skips the info field.
        f.handle_key(key(KeyCode::Tab));
        assert_eq!(f.focused_key(), "a");
        f.paste("p\x1b[2Jq");
        assert_eq!(f.get("a"), "hp[2Jq");
    }
}

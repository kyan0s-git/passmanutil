//! Confirmation prompts: native GUI dialog boxes with a terminal fallback.
//!
//! * Windows: `MessageBoxW` (Yes/No, warning icon, "No" is the default).
//! * macOS: AppleScript `display dialog` via `osascript`; the message is
//!   passed as an argv item, never interpolated into the script.
//! * Linux/BSD: `zenity` (with `--no-markup`) or `kdialog`, when a graphical
//!   session is present.
//!
//! No shell is ever involved: arguments go straight to the program, so file
//! names cannot inject commands. If no dialog can be shown, a terminal prompt
//! asks the user to type a confirmation word. With neither a GUI nor a
//! terminal, the answer is "no".

use std::io::{BufRead, IsTerminal, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    /// No dialog mechanism was available.
    Unavailable,
}

/// Show a native Yes/No dialog. Default button is "No"/"Cancel".
pub fn gui_confirm(title: &str, message: &str, yes_label: &str) -> Answer {
    platform::confirm(title, message, yes_label)
}

/// Ask on the terminal: the user must type `word` exactly.
pub fn terminal_confirm(message: &str, word: &str) -> Answer {
    if !std::io::stdin().is_terminal() {
        return Answer::Unavailable;
    }
    eprintln!("{message}");
    eprint!("Type '{word}' to confirm, anything else cancels: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(_) if line.trim() == word => Answer::Yes,
        Ok(_) => Answer::No,
        Err(_) => Answer::No,
    }
}

/// Confirm with a GUI dialog if possible, otherwise on the terminal.
pub fn confirm(title: &str, message: &str, yes_label: &str, word: &str, allow_gui: bool) -> bool {
    if allow_gui {
        match gui_confirm(title, message, yes_label) {
            Answer::Yes => return true,
            Answer::No => return false,
            Answer::Unavailable => {}
        }
    }
    matches!(terminal_confirm(message, word), Answer::Yes)
}

/// Simple y/N terminal question (for less destructive actions).
pub fn yes_no(question: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("{question} [y/N]: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(windows)]
mod platform {
    use super::Answer;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, MessageBoxW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().filter(|&c| c != 0).chain(std::iter::once(0)).collect()
    }

    pub fn confirm(title: &str, message: &str, _yes: &str) -> Answer {
        let t = wide(title);
        let m = wide(message);
        // SAFETY: both buffers are valid, NUL-terminated UTF-16 strings that
        // outlive the call; a null owner window is allowed.
        let r = unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                m.as_ptr(),
                t.as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
            )
        };
        match r {
            0 => Answer::Unavailable,
            x if x == IDYES => Answer::Yes,
            _ => Answer::No,
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::Answer;
    use std::process::{Command, Stdio};

    pub fn confirm(title: &str, message: &str, yes: &str) -> Answer {
        // The script reads title/message/button from argv: no interpolation.
        let script = [
            "on run argv",
            "set r to display dialog (item 2 of argv) with title (item 1 of argv) buttons {\"Cancel\", (item 3 of argv)} default button \"Cancel\" cancel button \"Cancel\" with icon caution",
            "return button returned of r",
            "end run",
        ];
        let mut cmd = Command::new("/usr/bin/osascript");
        for line in script {
            cmd.arg("-e").arg(line);
        }
        cmd.arg(title).arg(message).arg(yes);
        match cmd.stdin(Stdio::null()).stderr(Stdio::null()).output() {
            Ok(o) if o.status.success() => {
                if String::from_utf8_lossy(&o.stdout).trim() == yes {
                    Answer::Yes
                } else {
                    Answer::No
                }
            }
            Ok(_) => Answer::No, // Cancel exits non-zero
            Err(_) => Answer::Unavailable,
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use super::Answer;
    use std::process::{Command, Stdio};

    fn has_display() -> bool {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }

    fn run(cmd: &mut Command) -> Option<i32> {
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        cmd.status().ok().and_then(|s| s.code())
    }

    pub fn confirm(title: &str, message: &str, yes: &str) -> Answer {
        if !has_display() {
            return Answer::Unavailable;
        }
        // zenity: exit 0 = OK, 1 = Cancel/closed, -1/5 = error/timeout.
        let z = run(Command::new("zenity")
            .args(["--question", "--no-markup", "--icon-name=dialog-warning", "--default-cancel"])
            .arg(format!("--title={title}"))
            .arg(format!("--text={message}"))
            .arg(format!("--ok-label={yes}"))
            .arg("--cancel-label=Cancel"));
        match z {
            Some(0) => return Answer::Yes,
            Some(1) => return Answer::No,
            _ => {}
        }
        // kdialog: 0 = Continue, 2 = Cancel.
        let k = run(Command::new("kdialog")
            .arg("--title")
            .arg(title)
            .arg("--warningcontinuecancel")
            .arg(message)
            .arg("--continue-label")
            .arg(yes));
        match k {
            Some(0) => Answer::Yes,
            Some(_) => Answer::No,
            None => Answer::Unavailable,
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::Answer;
    pub fn confirm(_t: &str, _m: &str, _y: &str) -> Answer {
        Answer::Unavailable
    }
}

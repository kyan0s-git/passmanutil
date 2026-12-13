//! Clipboard access for secrets with automatic clearing.
//!
//! * Secrets are placed on the clipboard with the platform's "do not record"
//!   hints: `ExcludeClipboardContentFromMonitorProcessing` / no history / no
//!   cloud sync on Windows, `org.nspasteboard.ConcealedType` on macOS, and the
//!   `x-kde-passwordManagerHint` on Linux. Clipboard managers that honour these
//!   hints will not store the password.
//! * After a timeout the clipboard is cleared, but only if it still holds the
//!   value we put there (so we never wipe something the user copied later).
//! * The copy we keep for that comparison is zeroized.

use anyhow::{Context, Result};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub struct SecureClipboard {
    cb: Option<arboard::Clipboard>,
    pending: Option<(Instant, Zeroizing<String>)>,
}

impl Default for SecureClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureClipboard {
    /// Connect lazily: a missing display server is only an error when the
    /// user actually tries to copy.
    pub fn new() -> Self {
        SecureClipboard { cb: None, pending: None }
    }

    fn handle(&mut self) -> Result<&mut arboard::Clipboard> {
        if self.cb.is_none() {
            self.cb =
                Some(arboard::Clipboard::new().context("no clipboard available (is a desktop session running?)")?);
        }
        Ok(self.cb.as_mut().expect("set above"))
    }

    /// Copy `text`; clear it after `clear_after_secs` (0 = never).
    pub fn copy(&mut self, text: &str, clear_after_secs: u64) -> Result<()> {
        let cb = self.handle()?;
        set_concealed(cb, text).context("cannot write to the clipboard")?;
        self.pending = if clear_after_secs > 0 {
            Some((Instant::now() + Duration::from_secs(clear_after_secs), Zeroizing::new(text.to_string())))
        } else {
            None
        };
        Ok(())
    }

    /// Seconds until the pending clear, if any.
    pub fn seconds_left(&self) -> Option<u64> {
        self.pending.as_ref().map(|(t, _)| t.saturating_duration_since(Instant::now()).as_secs() + 1)
    }

    /// Clear the clipboard if the timeout passed. Returns true if it cleared.
    pub fn tick(&mut self) -> bool {
        match &self.pending {
            Some((due, _)) if Instant::now() >= *due => {
                self.clear_now();
                true
            }
            _ => false,
        }
    }

    /// Clear now if the clipboard still holds the value we copied.
    pub fn clear_now(&mut self) {
        let Some((_, ours)) = self.pending.take() else { return };
        if let Some(cb) = self.cb.as_mut() {
            let still_ours = cb.get_text().map(Zeroizing::new).map(|t| *t == *ours).unwrap_or(true);
            if still_ours {
                // Overwrite first (some managers ignore clear()), then clear.
                let _ = set_concealed(cb, "");
                let _ = cb.clear();
            }
        }
    }

    /// Whether a clear is pending.
    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }
}

impl Drop for SecureClipboard {
    fn drop(&mut self) {
        self.clear_now();
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "emscripten"))))]
fn set_concealed(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtLinux;
    cb.set().exclude_from_history().text(text.to_string())
}

#[cfg(target_os = "macos")]
fn set_concealed(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtApple;
    cb.set().exclude_from_history().text(text.to_string())
}

#[cfg(windows)]
fn set_concealed(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtWindows;
    cb.set().exclude_from_monitoring().exclude_from_history().exclude_from_cloud().text(text.to_string())
}

#[cfg(not(any(unix, windows)))]
fn set_concealed(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    cb.set_text(text.to_string())
}

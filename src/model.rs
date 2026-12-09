//! Core data model shared by every importer, exporter and tool.
//!
//! All secret-bearing structs zeroize their memory on drop so that plaintext
//! passwords do not linger in freed heap allocations longer than necessary.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// What kind of item an entry represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    #[default]
    Login,
    Note,
    Card,
    Identity,
    Other,
}

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryKind::Login => "login",
            EntryKind::Note => "note",
            EntryKind::Card => "card",
            EntryKind::Identity => "identity",
            EntryKind::Other => "other",
        }
    }

    pub fn parse(s: &str) -> EntryKind {
        match s.trim().to_ascii_lowercase().as_str() {
            "note" | "notes" | "securenote" | "secure note" | "secure_note" | "2" => EntryKind::Note,
            "card" | "creditcard" | "credit card" | "credit_card" | "payment card" | "3" => {
                EntryKind::Card
            }
            "identity" | "4" => EntryKind::Identity,
            "login" | "password" | "1" | "" => EntryKind::Login,
            _ => EntryKind::Other,
        }
    }
}

/// An extra (custom) field attached to an entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Field {
    pub name: String,
    pub value: String,
    /// True if the value is secret (concealed / hidden field).
    #[serde(default)]
    pub hidden: bool,
}

impl Field {
    pub fn new(name: impl Into<String>, value: impl Into<String>, hidden: bool) -> Self {
        Field { name: name.into(), value: value.into(), hidden }
    }
}

/// A previous password for an entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HistoryItem {
    pub password: String,
    /// Unix timestamp (seconds) when the password was retired, if known.
    #[serde(default)]
    pub retired: Option<i64>,
}

/// A single vault item.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    pub id: String,
    #[serde(default)]
    pub kind: EntryKind,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub notes: String,
    /// TOTP secret or full `otpauth://` URI.
    #[serde(default)]
    pub totp: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub password_history: Vec<HistoryItem>,
    /// Unix timestamps (seconds).
    #[serde(default)]
    pub created: Option<i64>,
    #[serde(default)]
    pub modified: Option<i64>,
    #[serde(default)]
    pub password_changed: Option<i64>,
    #[serde(default)]
    pub last_used: Option<i64>,
    /// Where this entry came from (e.g. "chrome:passwords.csv").
    #[serde(default)]
    pub sources: Vec<String>,
}

impl Entry {
    pub fn new() -> Self {
        let mut e = Entry::default();
        e.id = new_id();
        e
    }

    /// The URL that best identifies the entry (first non-empty URL).
    pub fn primary_url(&self) -> Option<&str> {
        self.urls.iter().map(|u| u.as_str()).find(|u| !u.trim().is_empty())
    }

    /// A human-friendly label for listings.
    pub fn label(&self) -> String {
        if !self.title.trim().is_empty() {
            return self.title.clone();
        }
        if let Some(u) = self.primary_url() {
            if let Some(h) = crate::util::host_of(u) {
                return h;
            }
            return u.to_string();
        }
        if !self.username.is_empty() {
            return self.username.clone();
        }
        "(untitled)".to_string()
    }

    /// Username, falling back to e-mail.
    pub fn login_name(&self) -> &str {
        if !self.username.trim().is_empty() { &self.username } else { &self.email }
    }

    /// Last time the password is known to have changed.
    pub fn password_age_ref(&self) -> Option<i64> {
        self.password_changed.or(self.modified).or(self.created)
    }

    /// Add a URL if not already present (normalized comparison).
    pub fn add_url(&mut self, url: &str) {
        let url = url.trim();
        if url.is_empty() {
            return;
        }
        let n = crate::util::normalize_url(url);
        if !self.urls.iter().any(|u| crate::util::normalize_url(u) == n) {
            self.urls.push(url.to_string());
        }
    }

    pub fn add_tag(&mut self, tag: &str) {
        let tag = tag.trim();
        if !tag.is_empty() && !self.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
            self.tags.push(tag.to_string());
        }
    }

    pub fn add_field(&mut self, f: Field) {
        if f.value.is_empty() && f.name.is_empty() {
            return;
        }
        if !self.fields.iter().any(|x| x.name == f.name && x.value == f.value) {
            self.fields.push(f);
        }
    }

    pub fn add_history(&mut self, password: &str, retired: Option<i64>) {
        if password.is_empty() || password == self.password {
            return;
        }
        if let Some(h) = self.password_history.iter_mut().find(|h| h.password == password) {
            if h.retired.is_none() {
                h.retired = retired;
            }
            return;
        }
        self.password_history.push(HistoryItem { password: password.to_string(), retired });
    }

    pub fn add_source(&mut self, s: &str) {
        if !s.is_empty() && !self.sources.iter().any(|x| x == s) {
            self.sources.push(s.to_string());
        }
    }

    /// Returns true if the entry contains no meaningful data at all.
    pub fn is_empty(&self) -> bool {
        self.title.trim().is_empty()
            && self.username.trim().is_empty()
            && self.email.trim().is_empty()
            && self.password.is_empty()
            && self.urls.iter().all(|u| u.trim().is_empty())
            && self.notes.trim().is_empty()
            && self.totp.trim().is_empty()
            && self.fields.iter().all(|f| f.value.is_empty())
    }

    /// Look up a custom field value by (case-insensitive) name.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|f| f.name.eq_ignore_ascii_case(name)).map(|f| f.value.as_str())
    }
}

/// The decrypted contents of a vault file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Vault {
    pub format_version: u32,
    #[serde(default)]
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub created: Option<i64>,
    #[serde(default)]
    pub modified: Option<i64>,
}

pub const VAULT_FORMAT_VERSION: u32 = 1;

impl Vault {
    pub fn new() -> Self {
        let now = crate::util::now();
        Vault {
            format_version: VAULT_FORMAT_VERSION,
            entries: Vec::new(),
            created: Some(now),
            modified: Some(now),
        }
    }

    pub fn touch(&mut self) {
        self.modified = Some(crate::util::now());
    }

    pub fn find_by_id(&self, id: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.id == id)
    }
}

/// Generate a random 128-bit identifier as lowercase hex.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    crate::rng::fill(&mut b);
    crate::util::hex(&b)
}

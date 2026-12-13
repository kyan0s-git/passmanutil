//! Core data model shared by every importer, exporter and tool.
//!
//! The model is a superset of what the supported password managers can
//! store: logins (with any number of URLs, custom fields, password history,
//! TOTP and passkeys), secure notes, payment cards, identities and SSH keys.
//! Converting between managers goes *through* this model, so anything one
//! manager exports can be represented here without loss.
//!
//! All secret-bearing structs zeroize their memory on drop so that plaintext
//! secrets do not linger in freed heap allocations.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// What kind of item an entry represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    #[default]
    Login,
    Note,
    Card,
    Identity,
    #[serde(rename = "sshkey")]
    SshKey,
    Other,
}

pub const ALL_KINDS: &[EntryKind] =
    &[EntryKind::Login, EntryKind::Note, EntryKind::Card, EntryKind::Identity, EntryKind::SshKey, EntryKind::Other];

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryKind::Login => "login",
            EntryKind::Note => "note",
            EntryKind::Card => "card",
            EntryKind::Identity => "identity",
            EntryKind::SshKey => "sshkey",
            EntryKind::Other => "other",
        }
    }

    pub fn display(&self) -> &'static str {
        match self {
            EntryKind::Login => "Login",
            EntryKind::Note => "Secure note",
            EntryKind::Card => "Payment card",
            EntryKind::Identity => "Identity",
            EntryKind::SshKey => "SSH key",
            EntryKind::Other => "Other",
        }
    }

    pub fn parse(s: &str) -> EntryKind {
        let n: String = s.trim().to_ascii_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        match n.as_str() {
            "note" | "notes" | "securenote" | "2" | "encryptednotes" => EntryKind::Note,
            "card" | "creditcard" | "paymentcard" | "bankcard" | "3" => EntryKind::Card,
            "identity" | "4" | "address" | "contact" => EntryKind::Identity,
            "sshkey" | "ssh" | "5" => EntryKind::SshKey,
            "login" | "password" | "1" | "" | "credential" | "logins" | "website" => EntryKind::Login,
            _ => EntryKind::Other,
        }
    }
}

/// Semantic type of a custom field (used to convert between managers that
/// distinguish e.g. hidden, TOTP or URL fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    #[default]
    Text,
    Hidden,
    Totp,
    Url,
    Email,
    Phone,
    Date,
    Boolean,
}

impl FieldKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FieldKind::Text => "text",
            FieldKind::Hidden => "hidden",
            FieldKind::Totp => "totp",
            FieldKind::Url => "url",
            FieldKind::Email => "email",
            FieldKind::Phone => "phone",
            FieldKind::Date => "date",
            FieldKind::Boolean => "boolean",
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
    #[serde(default)]
    pub kind: FieldKind,
}

impl Field {
    pub fn new(name: impl Into<String>, value: impl Into<String>, hidden: bool) -> Self {
        Field {
            name: name.into(),
            value: value.into(),
            hidden,
            kind: if hidden { FieldKind::Hidden } else { FieldKind::Text },
        }
    }

    pub fn typed(name: impl Into<String>, value: impl Into<String>, kind: FieldKind) -> Self {
        Field {
            name: name.into(),
            value: value.into(),
            hidden: matches!(kind, FieldKind::Hidden | FieldKind::Totp),
            kind,
        }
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

/// A WebAuthn / FIDO2 passkey.
///
/// Private key material is only portable between formats that use the same
/// key encoding (`key_format`); metadata is always kept.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Passkey {
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    #[serde(default)]
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    /// Private key (secret). Empty when the source did not export it.
    #[serde(default)]
    pub key_value: String,
    /// Encoding of `key_value`: `pkcs8-b64` (Bitwarden), `protonpass`, or empty.
    #[serde(default)]
    pub key_format: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub key_algorithm: String,
    #[serde(default)]
    pub key_curve: String,
    #[serde(default)]
    pub counter: String,
    #[serde(default)]
    pub discoverable: Option<bool>,
    #[serde(default)]
    pub created: Option<i64>,
    /// Attributes we do not model, preserved verbatim.
    #[serde(default)]
    pub extra: Vec<Field>,
}

impl Passkey {
    pub fn has_private_key(&self) -> bool {
        !self.key_value.is_empty()
    }

    /// Identity of a passkey for de-duplication.
    pub fn key(&self) -> String {
        if self.credential_id.is_empty() {
            format!("{}|{}|{}", self.rp_id.to_lowercase(), self.user_name.to_lowercase(), self.user_handle)
        } else {
            self.credential_id.trim_end_matches('=').replace(['+', '/'], "").to_string()
        }
    }
}

/// Payment card.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Card {
    #[serde(default)]
    pub holder: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub number: String,
    #[serde(default)]
    pub exp_month: String,
    #[serde(default)]
    pub exp_year: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub pin: String,
}

/// Personal identity / address record.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub middle_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub job_title: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub address1: String,
    #[serde(default)]
    pub address2: String,
    #[serde(default)]
    pub address3: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub postal_code: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub ssn: String,
    #[serde(default)]
    pub passport_number: String,
    #[serde(default)]
    pub license_number: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub birth_date: String,
    #[serde(default)]
    pub website: String,
}

impl Identity {
    pub fn full_name(&self) -> String {
        [&self.title, &self.first_name, &self.middle_name, &self.last_name]
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Split a "First [Middle] Last" string into parts.
    pub fn set_full_name(&mut self, full: &str) {
        let parts: Vec<&str> = full.split_whitespace().collect();
        match parts.len() {
            0 => {}
            1 => self.first_name = parts[0].to_string(),
            2 => {
                self.first_name = parts[0].to_string();
                self.last_name = parts[1].to_string();
            }
            n => {
                self.first_name = parts[0].to_string();
                self.middle_name = parts[1..n - 1].join(" ");
                self.last_name = parts[n - 1].to_string();
            }
        }
    }
}

/// SSH key pair.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SshKey {
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub fingerprint: String,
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
    /// Require the master password again before revealing/copying secrets.
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub password_history: Vec<HistoryItem>,
    #[serde(default)]
    pub passkeys: Vec<Passkey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<Card>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<SshKey>,
    /// Unix timestamps (seconds).
    #[serde(default)]
    pub created: Option<i64>,
    #[serde(default)]
    pub modified: Option<i64>,
    #[serde(default)]
    pub password_changed: Option<i64>,
    #[serde(default)]
    pub last_used: Option<i64>,
    /// Set when the entry is in the trash.
    #[serde(default)]
    pub deleted: Option<i64>,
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

    pub fn new_kind(kind: EntryKind) -> Self {
        let mut e = Entry::new();
        e.kind = kind;
        match kind {
            EntryKind::Card => e.card = Some(Card::default()),
            EntryKind::Identity => e.identity = Some(Identity::default()),
            EntryKind::SshKey => e.ssh_key = Some(SshKey::default()),
            _ => {}
        }
        e
    }

    pub fn card_mut(&mut self) -> &mut Card {
        self.card.get_or_insert_with(Card::default)
    }
    pub fn identity_mut(&mut self) -> &mut Identity {
        self.identity.get_or_insert_with(Identity::default)
    }
    pub fn ssh_mut(&mut self) -> &mut SshKey {
        self.ssh_key.get_or_insert_with(SshKey::default)
    }

    pub fn is_trashed(&self) -> bool {
        self.deleted.is_some()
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
        if let Some(p) = self.passkeys.first()
            && !p.rp_id.is_empty()
        {
            return p.rp_id.clone();
        }
        if let Some(i) = &self.identity {
            let n = i.full_name();
            if !n.is_empty() {
                return n;
            }
        }
        if let Some(c) = &self.card
            && !c.number.is_empty()
        {
            return format!("{} {}", c.brand, mask_card(&c.number)).trim().to_string();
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

    pub fn remove_tag(&mut self, tag: &str) {
        self.tags.retain(|t| !t.eq_ignore_ascii_case(tag));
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

    /// Add a passkey, merging with an existing one with the same credential.
    pub fn add_passkey(&mut self, p: Passkey) {
        let k = p.key();
        if let Some(existing) = self.passkeys.iter_mut().find(|x| x.key() == k) {
            macro_rules! fill {
                ($($f:ident),*) => {$( if existing.$f.is_empty() && !p.$f.is_empty() { existing.$f = p.$f.clone(); } )*};
            }
            fill!(
                credential_id,
                rp_id,
                rp_name,
                user_handle,
                user_name,
                user_display_name,
                key_type,
                key_algorithm,
                key_curve,
                counter
            );
            if existing.key_value.is_empty() && !p.key_value.is_empty() {
                existing.key_value = p.key_value.clone();
                existing.key_format = p.key_format.clone();
            } else if !p.key_value.is_empty()
                && p.key_value != existing.key_value
                && p.key_format != existing.key_format
            {
                // Same credential exported in another encoding: keep both encodings.
                existing.extra.push(Field::new(format!("key_value ({})", p.key_format), p.key_value.clone(), true));
            }
            existing.discoverable = existing.discoverable.or(p.discoverable);
            existing.created = match (existing.created, p.created) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            for f in &p.extra {
                if !existing.extra.iter().any(|x| x.name == f.name && x.value == f.value) {
                    existing.extra.push(f.clone());
                }
            }
        } else {
            self.passkeys.push(p);
        }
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
            && self.passkeys.is_empty()
            && self.card.as_ref().is_none_or(|c| *c == Card::default())
            && self.identity.as_ref().is_none_or(|i| *i == Identity::default())
            && self.ssh_key.as_ref().is_none_or(|s| *s == SshKey::default())
    }

    /// Look up a custom field value by (case-insensitive) name.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|f| f.name.eq_ignore_ascii_case(name)).map(|f| f.value.as_str())
    }

    /// Does this entry hold a secret that the "reprompt" flag protects?
    pub fn has_secrets(&self) -> bool {
        !self.password.is_empty()
            || !self.totp.is_empty()
            || self.fields.iter().any(|f| f.hidden)
            || self.card.is_some()
            || self.ssh_key.is_some()
            || self.passkeys.iter().any(|p| p.has_private_key())
            || self.identity.as_ref().is_some_and(|i| !i.ssn.is_empty() || !i.passport_number.is_empty())
    }
}

/// "•••• 1234" style masking for card numbers.
pub fn mask_card(number: &str) -> String {
    let digits: String = number.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 4 {
        format!("•••• {}", &digits[digits.len() - 4..])
    } else if number.is_empty() {
        String::new()
    } else {
        "••••".to_string()
    }
}

/// User-tunable settings, stored encrypted inside the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct Settings {
    /// Lock the TUI after this many seconds without input (0 = never).
    #[serde(default = "default_auto_lock")]
    pub auto_lock_secs: u64,
    /// Clear copied secrets from the clipboard after this many seconds (0 = never).
    #[serde(default = "default_clip_clear")]
    pub clipboard_clear_secs: u64,
    /// Days after which a password is reported as old in insights (0 = off).
    #[serde(default = "default_max_age")]
    pub max_password_age_days: u32,
    /// Default generated password length.
    #[serde(default = "default_gen_len")]
    pub generator_length: usize,
    /// Days to keep entries in the trash before `empty-trash --expired` removes them.
    #[serde(default = "default_trash_days")]
    pub trash_retention_days: u32,
}

fn default_auto_lock() -> u64 {
    300
}
fn default_clip_clear() -> u64 {
    20
}
fn default_max_age() -> u32 {
    365
}
fn default_gen_len() -> usize {
    20
}
fn default_trash_days() -> u32 {
    30
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_lock_secs: default_auto_lock(),
            clipboard_clear_secs: default_clip_clear(),
            max_password_age_days: default_max_age(),
            generator_length: default_gen_len(),
            trash_retention_days: default_trash_days(),
        }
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
    #[serde(default)]
    pub settings: Settings,
}

/// Version 2 added passkeys, cards, identities, SSH keys, trash and settings.
/// Version 1 vaults load unchanged (all new attributes default to empty).
pub const VAULT_FORMAT_VERSION: u32 = 2;

impl Vault {
    pub fn new() -> Self {
        let now = crate::util::now();
        Vault {
            format_version: VAULT_FORMAT_VERSION,
            entries: Vec::new(),
            created: Some(now),
            modified: Some(now),
            settings: Settings::default(),
        }
    }

    pub fn touch(&mut self) {
        self.format_version = VAULT_FORMAT_VERSION;
        self.modified = Some(crate::util::now());
    }

    pub fn find_by_id(&self, id: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.id == id)
    }

    /// Entries not in the trash.
    pub fn live(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| !e.is_trashed())
    }

    /// Permanently remove trashed entries older than `days` (all if 0).
    pub fn purge_trash(&mut self, days: u32) -> usize {
        let cutoff = crate::util::now() - i64::from(days) * 86_400;
        let before = self.entries.len();
        self.entries.retain(|e| match e.deleted {
            Some(t) => days > 0 && t > cutoff,
            None => true,
        });
        before - self.entries.len()
    }
}

/// Generate a random 128-bit identifier as lowercase hex.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    crate::rng::fill(&mut b);
    crate::util::hex(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_vault_loads() {
        let v1 = r#"{"format_version":1,"entries":[{"id":"a","title":"x","password":"p"}]}"#;
        let v: Vault = serde_json::from_str(v1).unwrap();
        assert_eq!(v.entries[0].password, "p");
        assert_eq!(v.settings, Settings::default());
        assert!(v.entries[0].passkeys.is_empty());
    }

    #[test]
    fn passkey_merge() {
        let mut e = Entry::new();
        let mut a = Passkey::default();
        a.credential_id = "abc".into();
        a.rp_id = "example.com".into();
        a.user_name = "alice".into();
        e.add_passkey(a.clone());
        let mut b = a.clone();
        b.key_value = "PRIVATE".into();
        b.key_format = "pkcs8-b64".into();
        e.add_passkey(b);
        assert_eq!(e.passkeys.len(), 1);
        assert_eq!(e.passkeys[0].key_value, "PRIVATE");
        let mut c = Passkey::default();
        c.credential_id = "other".into();
        e.add_passkey(c);
        assert_eq!(e.passkeys.len(), 2);
    }

    #[test]
    fn trash_purge() {
        let mut v = Vault::new();
        let mut a = Entry::new();
        a.deleted = Some(crate::util::now() - 40 * 86_400);
        let mut b = Entry::new();
        b.deleted = Some(crate::util::now());
        v.entries = vec![a, b, Entry::new()];
        assert_eq!(v.purge_trash(30), 1);
        assert_eq!(v.purge_trash(0), 1);
        assert_eq!(v.entries.len(), 1);
    }

    #[test]
    fn names() {
        let mut i = Identity::default();
        i.set_full_name("Ada Augusta King Lovelace");
        assert_eq!(i.middle_name, "Augusta King");
        assert_eq!(i.full_name(), "Ada Augusta King Lovelace");
    }
}

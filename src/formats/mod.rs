//! Import / export of third-party password manager formats.
//!
//! Supported (see `passmanutil formats` for the live list):
//!
//! | id               | import | export | notes                                   |
//! |------------------|--------|--------|-----------------------------------------|
//! | chrome           | yes    | yes    | also Edge, Brave, Opera, Vivaldi        |
//! | firefox          | yes    | yes    |                                         |
//! | bitwarden-csv    | yes    | yes    |                                         |
//! | bitwarden-json   | yes    | yes    | unencrypted JSON only                   |
//! | 1password-csv    | yes    | yes    |                                         |
//! | 1password-1pux   | yes    | no     | 1Password 8 `.1pux` archive             |
//! | protonpass-csv   | yes    | yes    |                                         |
//! | nordpass-csv     | yes    | yes    |                                         |
//! | keeper-csv       | yes    | yes    | headerless; must be selected explicitly |
//! | keeper-json      | yes    | yes    |                                         |
//! | apple-csv        | yes    | yes    | Apple Passwords / iCloud Keychain/Safari|
//! | generic-csv      | yes    | yes    | any CSV with recognisable headers       |
//! | native-json      | yes    | yes    | lossless plaintext dump of this tool    |

pub mod bitwarden;
pub mod csvfmt;
pub mod keeper;
pub mod onepassword;

use anyhow::{Result, bail};

use crate::model::Entry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Chrome,
    Firefox,
    BitwardenCsv,
    BitwardenJson,
    OnePasswordCsv,
    OnePassword1pux,
    ProtonPassCsv,
    NordPassCsv,
    KeeperCsv,
    KeeperJson,
    AppleCsv,
    GenericCsv,
    NativeJson,
}

pub const ALL_FORMATS: &[Format] = &[
    Format::Chrome,
    Format::Firefox,
    Format::BitwardenCsv,
    Format::BitwardenJson,
    Format::OnePasswordCsv,
    Format::OnePassword1pux,
    Format::ProtonPassCsv,
    Format::NordPassCsv,
    Format::KeeperCsv,
    Format::KeeperJson,
    Format::AppleCsv,
    Format::GenericCsv,
    Format::NativeJson,
];

impl Format {
    pub fn id(&self) -> &'static str {
        match self {
            Format::Chrome => "chrome",
            Format::Firefox => "firefox",
            Format::BitwardenCsv => "bitwarden-csv",
            Format::BitwardenJson => "bitwarden-json",
            Format::OnePasswordCsv => "1password-csv",
            Format::OnePassword1pux => "1password-1pux",
            Format::ProtonPassCsv => "protonpass-csv",
            Format::NordPassCsv => "nordpass-csv",
            Format::KeeperCsv => "keeper-csv",
            Format::KeeperJson => "keeper-json",
            Format::AppleCsv => "apple-csv",
            Format::GenericCsv => "generic-csv",
            Format::NativeJson => "native-json",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Format::Chrome => "Google Chrome / Edge / Brave / Opera / Vivaldi password CSV",
            Format::Firefox => "Mozilla Firefox logins CSV",
            Format::BitwardenCsv => "Bitwarden CSV export",
            Format::BitwardenJson => "Bitwarden JSON export (unencrypted)",
            Format::OnePasswordCsv => "1Password CSV export",
            Format::OnePassword1pux => "1Password 8 .1pux archive (import only)",
            Format::ProtonPassCsv => "Proton Pass CSV export",
            Format::NordPassCsv => "NordPass CSV export",
            Format::KeeperCsv => "Keeper CSV export (no header row)",
            Format::KeeperJson => "Keeper JSON export",
            Format::AppleCsv => "Apple Passwords / iCloud Keychain / Safari CSV",
            Format::GenericCsv => "Generic CSV with recognisable column names",
            Format::NativeJson => "passmanutil native JSON (lossless, plaintext)",
        }
    }

    pub fn can_export(&self) -> bool {
        !matches!(self, Format::OnePassword1pux)
    }

    pub fn default_extension(&self) -> &'static str {
        match self {
            Format::BitwardenJson | Format::KeeperJson | Format::NativeJson => "json",
            Format::OnePassword1pux => "1pux",
            _ => "csv",
        }
    }

    pub fn parse(s: &str) -> Result<Format> {
        let k = s.trim().to_ascii_lowercase().replace(['_', ' '], "-");
        let f = match k.as_str() {
            "chrome" | "chromium" | "edge" | "brave" | "opera" | "vivaldi" | "google" => {
                Format::Chrome
            }
            "firefox" | "mozilla" => Format::Firefox,
            "bitwarden" | "bitwarden-csv" | "vaultwarden" => Format::BitwardenCsv,
            "bitwarden-json" => Format::BitwardenJson,
            "1password" | "1password-csv" | "onepassword" | "onepassword-csv" | "1p" => {
                Format::OnePasswordCsv
            }
            "1password-1pux" | "1pux" | "onepassword-1pux" => Format::OnePassword1pux,
            "protonpass" | "proton" | "proton-pass" | "protonpass-csv" | "proton-pass-csv" => {
                Format::ProtonPassCsv
            }
            "nordpass" | "nordpass-csv" => Format::NordPassCsv,
            "keeper" | "keeper-csv" => Format::KeeperCsv,
            "keeper-json" => Format::KeeperJson,
            "apple" | "apple-csv" | "safari" | "icloud" | "keychain" | "apple-passwords" => {
                Format::AppleCsv
            }
            "generic" | "csv" | "generic-csv" => Format::GenericCsv,
            "native" | "json" | "native-json" | "passmanutil" => Format::NativeJson,
            _ => bail!("unknown format '{s}'; run `passmanutil formats` to list supported formats"),
        };
        Ok(f)
    }
}

/// Result of an import.
#[derive(Debug, Default)]
pub struct Imported {
    pub entries: Vec<Entry>,
    pub warnings: Vec<String>,
    pub detected: Option<Format>,
}

/// Detect the format of input bytes.
pub fn detect(bytes: &[u8]) -> Result<Format> {
    if bytes.starts_with(b"PK\x03\x04") {
        return Ok(Format::OnePassword1pux);
    }
    if crate::crypto::is_vault(bytes) {
        bail!("this is an encrypted passmanutil vault, not an export file; use it with --vault");
    }
    let text = crate::storage::decode_text(bytes)?;
    let t = text.trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        let v: serde_json::Value = serde_json::from_str(t)
            .map_err(|e| anyhow::anyhow!("file looks like JSON but does not parse: {e}"))?;
        if v.get("items").is_some() && (v.get("encrypted").is_some() || v.get("folders").is_some()) {
            return Ok(Format::BitwardenJson);
        }
        if v.get("records").is_some() {
            return Ok(Format::KeeperJson);
        }
        if v.get("format_version").is_some() && v.get("entries").is_some() {
            return Ok(Format::NativeJson);
        }
        if v.get("accounts").is_some() {
            return Ok(Format::OnePassword1pux);
        }
        bail!("unrecognised JSON export; pass --format explicitly");
    }
    csvfmt::detect_csv(&text)
}

/// Import entries from raw bytes.
pub fn import(bytes: &[u8], format: Option<Format>, source: &str) -> Result<Imported> {
    let fmt = match format {
        Some(f) => f,
        None => detect(bytes)?,
    };
    let label = format!("{}:{}", fmt.id(), source);
    let mut out = match fmt {
        Format::OnePassword1pux => onepassword::import_1pux(bytes)?,
        Format::BitwardenJson => bitwarden::import_json(&crate::storage::decode_text(bytes)?)?,
        Format::KeeperJson => keeper::import_json(&crate::storage::decode_text(bytes)?)?,
        Format::KeeperCsv => keeper::import_csv(&crate::storage::decode_text(bytes)?)?,
        Format::NativeJson => {
            let v: crate::model::Vault = serde_json::from_slice(bytes)
                .map_err(|e| anyhow::anyhow!("invalid native JSON: {e}"))?;
            Imported { entries: v.entries.clone(), ..Default::default() }
        }
        _ => csvfmt::import_csv(&crate::storage::decode_text(bytes)?, fmt)?,
    };
    out.detected = Some(fmt);
    let before = out.entries.len();
    out.entries.retain(|e| !e.is_empty());
    let dropped = before - out.entries.len();
    if dropped > 0 {
        out.warnings.push(format!("skipped {dropped} completely empty row(s)"));
    }
    for e in &mut out.entries {
        if e.id.is_empty() {
            e.id = crate::model::new_id();
        }
        e.add_source(&label);
    }
    Ok(out)
}

/// Options controlling export.
#[derive(Debug, Clone, Copy)]
pub struct ExportOptions {
    /// Fold data the target format cannot represent (extra URLs, custom
    /// fields, tags, TOTP...) into the notes so nothing is lost.
    pub fold_extras: bool,
    /// Also fold old passwords (password history) into notes.
    pub include_history: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        ExportOptions { fold_extras: true, include_history: false }
    }
}

/// Which attributes a target format can store natively.
#[derive(Debug, Clone, Copy, Default)]
pub struct Supports {
    pub multi_url: bool,
    pub email: bool,
    pub totp: bool,
    pub fields: bool,
    pub tags: bool,
    pub folder: bool,
    pub history: bool,
    pub notes: bool,
}

/// Native capabilities of each export format.
pub fn supports(fmt: Format) -> Supports {
    let all = Supports { multi_url: true, email: true, totp: true, fields: true, tags: true, folder: true, history: true, notes: true };
    let none = Supports { notes: true, ..Default::default() };
    match fmt {
        Format::NativeJson => all,
        Format::GenericCsv => Supports { history: false, ..all },
        Format::BitwardenJson => Supports { email: false, tags: false, ..all },
        Format::BitwardenCsv => Supports { multi_url: true, totp: true, fields: true, folder: true, ..none },
        Format::OnePasswordCsv => Supports { totp: true, tags: true, ..none },
        Format::ProtonPassCsv => Supports { email: true, totp: true, folder: true, ..none },
        Format::NordPassCsv => Supports { email: true, folder: true, ..none },
        Format::KeeperCsv | Format::KeeperJson => Supports { totp: true, fields: true, folder: true, ..none },
        Format::AppleCsv => Supports { totp: true, ..none },
        Format::Chrome => none,
        Format::Firefox => Supports::default(),
        Format::OnePassword1pux => all,
    }
}

/// Build the notes text for formats that cannot hold everything natively.
/// Returns the notes to write and whether anything was lost because the
/// format has no notes column at all.
pub fn notes_with_extras(e: &Entry, s: Supports, o: ExportOptions) -> String {
    let mut notes = e.notes.clone();
    if !o.fold_extras {
        return notes;
    }
    let mut extra: Vec<String> = Vec::new();
    if !s.multi_url && e.urls.len() > 1 {
        for u in e.urls.iter().skip(1) {
            extra.push(format!("Additional URL: {u}"));
        }
    }
    if !s.email && !e.email.is_empty() && e.email != e.username {
        extra.push(format!("Email: {}", e.email));
    }
    if !s.totp && !e.totp.is_empty() {
        extra.push(format!("TOTP: {}", e.totp));
    }
    if !s.fields {
        for f in &e.fields {
            extra.push(format!("{}: {}", f.name, f.value));
        }
    }
    if !s.tags && !e.tags.is_empty() {
        extra.push(format!("Tags: {}", e.tags.join(", ")));
    }
    if !s.folder && !e.folder.is_empty() {
        extra.push(format!("Folder: {}", e.folder));
    }
    if (!s.history && o.include_history) && !e.password_history.is_empty() {
        for h in &e.password_history {
            match h.retired {
                Some(t) => extra.push(format!("Previous password ({}): {}", crate::util::fmt_date(t), h.password)),
                None => extra.push(format!("Previous password: {}", h.password)),
            }
        }
    }
    if !extra.is_empty() {
        crate::util::append_paragraph(&mut notes, &extra.join("\n"));
    }
    notes
}

/// Export entries to bytes in the given format.
pub fn export(entries: &[Entry], fmt: Format, o: ExportOptions) -> Result<(Vec<u8>, Vec<String>)> {
    let mut warnings = Vec::new();
    let data = match fmt {
        Format::OnePassword1pux => bail!("exporting to .1pux is not supported; use 1password-csv"),
        Format::BitwardenJson => bitwarden::export_json(entries, o)?,
        Format::KeeperJson => keeper::export_json(entries, o)?,
        Format::KeeperCsv => keeper::export_csv(entries, o)?,
        Format::NativeJson => {
            let mut v = crate::model::Vault::new();
            v.entries = entries.to_vec();
            serde_json::to_vec_pretty(&v)?
        }
        _ => csvfmt::export_csv(entries, fmt, o)?,
    };
    let hist = entries.iter().filter(|e| !e.password_history.is_empty()).count();
    if hist > 0
        && !o.include_history
        && !matches!(fmt, Format::NativeJson | Format::BitwardenJson)
    {
        warnings.push(format!(
            "{hist} entr{} password history that {} cannot store; it was NOT exported (use --include-history to fold it into notes)",
            if hist == 1 { "y has" } else { "ies have" },
            fmt.id()
        ));
    }
    if !supports(fmt).notes {
        let lost = entries
            .iter()
            .filter(|e| !notes_with_extras(e, supports(fmt), o).trim().is_empty())
            .count();
        if lost > 0 {
            warnings.push(format!(
                "{} has no notes column: notes / extra data of {lost} entr{} cannot be exported to it",
                fmt.id(),
                if lost == 1 { "y" } else { "ies" }
            ));
        }
    }
    if !o.fold_extras && fmt != Format::NativeJson {
        warnings.push("--no-fold: data the target format cannot store (extra URLs, custom fields, tags...) may be dropped".into());
    }
    if !matches!(fmt, Format::NativeJson | Format::BitwardenJson | Format::KeeperJson) {
        let risky = entries.iter().any(|e| {
            [&e.title, &e.username, &e.password, &e.notes]
                .iter()
                .any(|s| s.starts_with(['=', '+', '-', '@']))
        });
        if risky {
            warnings.push("some values start with = + - or @; do not open this CSV in a spreadsheet program (formula-injection risk). Import it directly into the password manager.".into());
        }
    }
    Ok((data, warnings))
}

/// A random RFC 4122 version-4 UUID string (for formats that need UUIDs).
pub fn uuid4() -> String {
    let mut b = [0u8; 16];
    crate::rng::fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = crate::util::hex(&b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Heuristic: does a field name suggest a secret value?
pub fn looks_secret(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["password", "secret", "pin", "cvv", "cvc", "code", "cardnumber", "card number", "key", "token", "security answer", "passphrase", "seed"]
        .iter()
        .any(|k| n.contains(k))
}

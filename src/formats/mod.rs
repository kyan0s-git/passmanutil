//! Import / export of third-party password manager formats.
//!
//! Every conversion goes through the internal model (`crate::model`), which
//! is a superset of all supported schemas: logins, secure notes, payment
//! cards, identities, SSH keys, passkeys, custom fields, password history,
//! TOTP, folders, tags and timestamps. Each format declares what it can store
//! natively ([`Capabilities`]); anything else is either folded into the notes
//! (so it survives the move) or, when the target cannot hold the item at all,
//! skipped with an explicit reason in the [`ExportReport`].
//!
//! Run `passmanutil formats --matrix` for the live capability table.

pub mod bitwarden;
pub mod csvfmt;
pub mod keeper;
pub mod onepassword;
pub mod protonpass;

use anyhow::{Result, bail};

use crate::model::{Entry, EntryKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    Chrome,
    Firefox,
    BitwardenCsv,
    BitwardenJson,
    OnePasswordCsv,
    OnePassword1pux,
    ProtonPassCsv,
    ProtonPassJson,
    NordPassCsv,
    KeeperCsv,
    KeeperJson,
    AppleCsv,
    LastPassCsv,
    DashlaneCsv,
    KeePassXcCsv,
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
    Format::ProtonPassJson,
    Format::NordPassCsv,
    Format::KeeperCsv,
    Format::KeeperJson,
    Format::AppleCsv,
    Format::LastPassCsv,
    Format::DashlaneCsv,
    Format::KeePassXcCsv,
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
            Format::ProtonPassJson => "protonpass-json",
            Format::NordPassCsv => "nordpass-csv",
            Format::KeeperCsv => "keeper-csv",
            Format::KeeperJson => "keeper-json",
            Format::AppleCsv => "apple-csv",
            Format::LastPassCsv => "lastpass-csv",
            Format::DashlaneCsv => "dashlane-csv",
            Format::KeePassXcCsv => "keepassxc-csv",
            Format::GenericCsv => "generic-csv",
            Format::NativeJson => "native-json",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Format::Chrome => "Google Chrome / Edge / Brave / Opera / Vivaldi password CSV",
            Format::Firefox => "Mozilla Firefox logins CSV",
            Format::BitwardenCsv => "Bitwarden CSV export",
            Format::BitwardenJson => "Bitwarden JSON export (unencrypted) — most complete",
            Format::OnePasswordCsv => "1Password CSV export",
            Format::OnePassword1pux => "1Password 8 .1pux archive (import only)",
            Format::ProtonPassCsv => "Proton Pass CSV export",
            Format::ProtonPassJson => "Proton Pass JSON export (unencrypted, .json or .zip)",
            Format::NordPassCsv => "NordPass CSV export",
            Format::KeeperCsv => "Keeper CSV export (no header row)",
            Format::KeeperJson => "Keeper JSON export",
            Format::AppleCsv => "Apple Passwords / iCloud Keychain / Safari CSV",
            Format::LastPassCsv => "LastPass CSV export",
            Format::DashlaneCsv => "Dashlane credentials CSV",
            Format::KeePassXcCsv => "KeePassXC CSV export",
            Format::GenericCsv => "Generic CSV with recognisable column names",
            Format::NativeJson => "passmanutil native JSON (lossless, plaintext)",
        }
    }

    pub fn can_export(&self) -> bool {
        !matches!(self, Format::OnePassword1pux)
    }

    pub fn is_json(&self) -> bool {
        matches!(self, Format::BitwardenJson | Format::KeeperJson | Format::NativeJson | Format::ProtonPassJson)
    }

    pub fn default_extension(&self) -> &'static str {
        match self {
            f if f.is_json() => "json",
            Format::OnePassword1pux => "1pux",
            _ => "csv",
        }
    }

    pub fn parse(s: &str) -> Result<Format> {
        let k = s.trim().to_ascii_lowercase().replace(['_', ' '], "-");
        let f = match k.as_str() {
            "chrome" | "chromium" | "edge" | "brave" | "opera" | "vivaldi" | "google" => Format::Chrome,
            "firefox" | "mozilla" => Format::Firefox,
            "bitwarden" | "bitwarden-csv" | "vaultwarden" => Format::BitwardenCsv,
            "bitwarden-json" | "vaultwarden-json" => Format::BitwardenJson,
            "1password" | "1password-csv" | "onepassword" | "onepassword-csv" | "1p" => Format::OnePasswordCsv,
            "1password-1pux" | "1pux" | "onepassword-1pux" => Format::OnePassword1pux,
            "protonpass" | "proton" | "proton-pass" | "protonpass-csv" | "proton-pass-csv" => Format::ProtonPassCsv,
            "protonpass-json" | "proton-json" | "proton-pass-json" => Format::ProtonPassJson,
            "nordpass" | "nordpass-csv" => Format::NordPassCsv,
            "keeper" | "keeper-csv" => Format::KeeperCsv,
            "keeper-json" => Format::KeeperJson,
            "apple" | "apple-csv" | "safari" | "icloud" | "keychain" | "apple-passwords" => Format::AppleCsv,
            "lastpass" | "lastpass-csv" => Format::LastPassCsv,
            "dashlane" | "dashlane-csv" => Format::DashlaneCsv,
            "keepassxc" | "keepassxc-csv" | "keepass" | "keepass-csv" => Format::KeePassXcCsv,
            "generic" | "csv" | "generic-csv" => Format::GenericCsv,
            "native" | "json" | "native-json" | "passmanutil" => Format::NativeJson,
            _ => bail!("unknown format '{s}'; run `passmanutil formats` to list supported formats"),
        };
        Ok(f)
    }
}

/// What a format can store natively.
#[derive(Debug, Clone, Copy, Default)]
pub struct Capabilities {
    pub notes: bool,
    pub multi_url: bool,
    pub email: bool,
    pub totp: bool,
    pub fields: bool,
    pub tags: bool,
    pub folder: bool,
    pub history: bool,
    pub favorite: bool,
    /// Secure notes as standalone items.
    pub note_items: bool,
    pub cards: bool,
    pub identities: bool,
    pub ssh_keys: bool,
    /// Passkey metadata (rp id, user, credential id).
    pub passkey_meta: bool,
    /// Passkey private-key encodings the format can carry.
    pub passkey_keys: &'static [&'static str],
    /// Logins must have a URL to be importable by the target.
    pub url_required: bool,
}

impl Capabilities {
    fn none() -> Self {
        Capabilities { notes: true, ..Default::default() }
    }
    fn all() -> Self {
        Capabilities {
            notes: true,
            multi_url: true,
            email: true,
            totp: true,
            fields: true,
            tags: true,
            folder: true,
            history: true,
            favorite: true,
            note_items: true,
            cards: true,
            identities: true,
            ssh_keys: true,
            passkey_meta: true,
            passkey_keys: &["*"],
            url_required: false,
        }
    }

    pub fn holds_kind(&self, k: EntryKind) -> bool {
        match k {
            EntryKind::Login | EntryKind::Other => true,
            EntryKind::Note => self.note_items,
            EntryKind::Card => self.cards,
            EntryKind::Identity => self.identities,
            EntryKind::SshKey => self.ssh_keys,
        }
    }

    pub fn carries_key(&self, key_format: &str) -> bool {
        self.passkey_keys.iter().any(|k| *k == "*" || *k == key_format)
    }
}

/// Native capabilities of each format.
pub fn capabilities(fmt: Format) -> Capabilities {
    let all = Capabilities::all();
    let none = Capabilities::none();
    match fmt {
        Format::NativeJson | Format::OnePassword1pux => all,
        Format::BitwardenJson => Capabilities { email: false, tags: false, passkey_keys: &["pkcs8-b64"], ..all },
        Format::ProtonPassJson => {
            Capabilities { tags: false, history: false, ssh_keys: false, passkey_keys: &["protonpass"], ..all }
        }
        Format::GenericCsv => Capabilities {
            history: false,
            passkey_meta: false,
            passkey_keys: &[],
            cards: false,
            identities: false,
            ssh_keys: false,
            ..all
        },
        Format::BitwardenCsv => Capabilities {
            multi_url: true,
            totp: true,
            fields: true,
            folder: true,
            favorite: true,
            note_items: true,
            ..none
        },
        Format::OnePasswordCsv => Capabilities { totp: true, tags: true, favorite: true, note_items: true, ..none },
        Format::ProtonPassCsv => Capabilities { email: true, totp: true, folder: true, note_items: true, ..none },
        Format::NordPassCsv => {
            Capabilities { email: true, folder: true, note_items: true, cards: true, identities: true, ..none }
        }
        Format::KeeperCsv => Capabilities { totp: true, fields: true, folder: true, note_items: true, ..none },
        Format::KeeperJson => {
            Capabilities { totp: true, fields: true, folder: true, note_items: true, cards: true, ..none }
        }
        Format::AppleCsv => Capabilities { totp: true, url_required: true, ..none },
        Format::LastPassCsv => Capabilities { totp: true, folder: true, favorite: true, note_items: true, ..none },
        Format::DashlaneCsv => Capabilities { totp: true, email: true, folder: true, ..none },
        Format::KeePassXcCsv => Capabilities { totp: true, folder: true, note_items: true, ..none },
        Format::Chrome => Capabilities { url_required: true, ..none },
        Format::Firefox => Capabilities { notes: false, url_required: true, ..Default::default() },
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
        return if zip_has(bytes, "export.data") {
            Ok(Format::OnePassword1pux)
        } else if zip_has_suffix(bytes, "data.json") {
            Ok(Format::ProtonPassJson)
        } else {
            bail!("unrecognised ZIP archive (expected a 1Password .1pux or a Proton Pass export)")
        };
    }
    if crate::crypto::is_vault(bytes) {
        bail!("this is an encrypted passmanutil vault, not an export file; use it with --vault");
    }
    let text = crate::storage::decode_text(bytes)?;
    let t = text.trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        let v: serde_json::Value =
            serde_json::from_str(t).map_err(|e| anyhow::anyhow!("file looks like JSON but does not parse: {e}"))?;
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
        if v.get("vaults").map(|x| x.is_object()).unwrap_or(false) {
            return Ok(Format::ProtonPassJson);
        }
        bail!("unrecognised JSON export; pass --format explicitly");
    }
    csvfmt::detect_csv(&text)
}

fn zip_names(bytes: &[u8]) -> Vec<String> {
    zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map(|z| z.file_names().filter_map(|r| r.ok()).map(|s| s.to_string()).collect())
        .unwrap_or_default()
}
fn zip_has(bytes: &[u8], name: &str) -> bool {
    zip_names(bytes).iter().any(|n| n == name)
}
fn zip_has_suffix(bytes: &[u8], suffix: &str) -> bool {
    zip_names(bytes).iter().any(|n| n.ends_with(suffix))
}

/// Read one file out of a ZIP archive with a decompression-size cap.
pub(crate) fn read_zip_entry(bytes: &[u8], pick: impl Fn(&str) -> bool, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut z =
        zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| anyhow::anyhow!("invalid ZIP archive: {e}"))?;
    let name = z
        .file_names()
        .filter_map(|r| r.ok())
        .find(|n| pick(n))
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("archive does not contain the expected data file"))?;
    let mut f = z.by_name(&name)?;
    if f.size() > max {
        bail!("{name} is unreasonably large ({} bytes); refusing", f.size());
    }
    let mut buf = Vec::new();
    f.by_ref().take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        bail!("{name} decompresses beyond the safety limit; refusing");
    }
    Ok(buf)
}

/// Import entries from raw bytes.
pub fn import(bytes: &[u8], format: Option<Format>, source: &str) -> Result<Imported> {
    let fmt = match format {
        Some(f) => f,
        None => detect(bytes)?,
    };
    let label = format!("{}:{}", fmt.id(), source);
    let text = || crate::storage::decode_text(bytes);
    let mut out = match fmt {
        Format::OnePassword1pux => onepassword::import_1pux(bytes)?,
        Format::ProtonPassJson => protonpass::import(bytes)?,
        Format::BitwardenJson => bitwarden::import_json(&text()?)?,
        Format::KeeperJson => keeper::import_json(&text()?)?,
        Format::KeeperCsv => keeper::import_csv(&text()?)?,
        Format::NativeJson => {
            let v = crate::crypto::parse_vault_json(bytes).map_err(|e| anyhow::anyhow!("invalid native JSON: {e}"))?;
            Imported { entries: v.entries.clone(), ..Default::default() }
        }
        _ => csvfmt::import_csv(&text()?, fmt)?,
    };
    out.detected = Some(fmt);
    let before = out.entries.len();
    out.entries.retain(|e| !e.is_empty());
    let dropped = before - out.entries.len();
    if dropped > 0 {
        out.warnings.push(format!("skipped {dropped} completely empty item(s)"));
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
    /// fields, tags, card/identity details, passkey metadata...) into the
    /// notes so nothing is lost.
    pub fold_extras: bool,
    /// Also fold old passwords (password history) into notes.
    pub include_history: bool,
    /// Also export entries that are in the trash.
    pub include_trash: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        ExportOptions { fold_extras: true, include_history: false, include_trash: false }
    }
}

/// Outcome of an export.
#[derive(Debug, Default)]
pub struct ExportReport {
    pub written: usize,
    /// (entry label, reason) for entries the target cannot hold.
    pub skipped: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

fn push_kv(out: &mut Vec<String>, k: &str, v: &str) {
    if !v.trim().is_empty() {
        out.push(format!("{k}: {v}"));
    }
}

/// Human-readable lines for structured data (card / identity / SSH key).
pub fn structured_lines(e: &Entry, c: &Capabilities) -> Vec<String> {
    let mut x = Vec::new();
    if let (Some(card), false) = (&e.card, c.cards) {
        push_kv(&mut x, "Cardholder", &card.holder);
        push_kv(&mut x, "Card brand", &card.brand);
        push_kv(&mut x, "Card number", &card.number);
        if !card.exp_month.is_empty() || !card.exp_year.is_empty() {
            x.push(format!("Expiry: {}/{}", card.exp_month, card.exp_year));
        }
        push_kv(&mut x, "Security code", &card.code);
        push_kv(&mut x, "Card PIN", &card.pin);
    }
    if let (Some(i), false) = (&e.identity, c.identities) {
        push_kv(&mut x, "Name", &i.full_name());
        for (k, v) in [
            ("Company", &i.company),
            ("Job title", &i.job_title),
            ("Email", &i.email),
            ("Phone", &i.phone),
            ("Address", &i.address1),
            ("Address 2", &i.address2),
            ("Address 3", &i.address3),
            ("City", &i.city),
            ("State", &i.state),
            ("Postal code", &i.postal_code),
            ("Country", &i.country),
            ("SSN", &i.ssn),
            ("Passport", &i.passport_number),
            ("License", &i.license_number),
            ("Username", &i.username),
            ("Birth date", &i.birth_date),
            ("Website", &i.website),
        ] {
            push_kv(&mut x, k, v);
        }
    }
    if let (Some(s), false) = (&e.ssh_key, c.ssh_keys) {
        push_kv(&mut x, "SSH public key", &s.public_key);
        push_kv(&mut x, "SSH fingerprint", &s.fingerprint);
        push_kv(&mut x, "SSH private key", &s.private_key);
    }
    x
}

/// Build the notes text for formats that cannot hold everything natively.
pub fn notes_with_extras(e: &Entry, c: &Capabilities, o: ExportOptions) -> String {
    let mut notes = e.notes.clone();
    if !o.fold_extras {
        return notes;
    }
    let mut extra: Vec<String> = structured_lines(e, c);
    if !c.multi_url && e.urls.len() > 1 {
        for u in e.urls.iter().skip(1) {
            extra.push(format!("Additional URL: {u}"));
        }
    }
    if !c.email && !e.email.is_empty() && e.email != e.username && !e.username.is_empty() {
        extra.push(format!("Email: {}", e.email));
    }
    if !c.totp && !e.totp.is_empty() {
        extra.push(format!("TOTP: {}", e.totp));
    }
    if !c.fields {
        for f in &e.fields {
            extra.push(format!("{}: {}", f.name, f.value));
        }
    }
    if !c.tags && !e.tags.is_empty() {
        extra.push(format!("Tags: {}", e.tags.join(", ")));
    }
    if !c.folder && !e.folder.is_empty() {
        extra.push(format!("Folder: {}", e.folder));
    }
    if !c.passkey_meta {
        for p in &e.passkeys {
            extra.push(format!(
                "Passkey: {} / {} (credential {}; private key not transferable to this format — re-register the passkey)",
                p.rp_id, p.user_name, p.credential_id
            ));
        }
    }
    if !c.history && o.include_history {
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

/// Decide whether (and how) an entry can be written to a target format.
fn plan_entry(e: &Entry, c: &Capabilities, o: &ExportOptions) -> Result<(), String> {
    if e.is_trashed() && !o.include_trash {
        return Err("in the trash".into());
    }
    if !c.holds_kind(e.kind) {
        // Without item types, the target can only take it as a login. If
        // logins there need a URL, it cannot be imported at all.
        if c.url_required && e.primary_url().is_none() {
            return Err(format!("{} items are not supported by this format", e.kind.display()));
        }
        if !c.notes && !c.fields {
            return Err(format!("{} items cannot be represented (no notes column)", e.kind.display()));
        }
    }
    if c.url_required && e.primary_url().is_none() {
        return Err("has no URL, which this format requires".into());
    }
    Ok(())
}

/// Export entries to bytes in the given format.
pub fn export(entries: &[Entry], fmt: Format, o: ExportOptions) -> Result<(Vec<u8>, ExportReport)> {
    if !fmt.can_export() {
        bail!("exporting to {} is not supported", fmt.id());
    }
    let c = capabilities(fmt);
    let mut report = ExportReport::default();
    let mut selected: Vec<Entry> = Vec::new();
    for e in entries {
        match plan_entry(e, &c, &o) {
            Ok(()) => selected.push(e.clone()),
            Err(reason) => {
                if reason != "in the trash" {
                    report.skipped.push((crate::util::sanitize_for_terminal(&e.label()), reason));
                }
            }
        }
    }
    let data = match fmt {
        Format::BitwardenJson => bitwarden::export_json(&selected, o)?,
        Format::ProtonPassJson => protonpass::export(&selected, o)?,
        Format::KeeperJson => keeper::export_json(&selected, o)?,
        Format::KeeperCsv => keeper::export_csv(&selected, o)?,
        Format::NativeJson => {
            let mut v = crate::model::Vault::new();
            v.entries = selected.clone();
            serde_json::to_vec_pretty(&v)?
        }
        _ => csvfmt::export_csv(&selected, fmt, o)?,
    };
    report.written = selected.len();

    // Warnings about information that could not be carried.
    let count = |f: &dyn Fn(&Entry) -> bool| selected.iter().filter(|e| f(e)).count();
    let plural = |n: usize| if n == 1 { "entry" } else { "entries" };
    let n = count(&|e| !e.password_history.is_empty());
    if n > 0 && !c.history && !o.include_history {
        report.warnings.push(format!(
            "{n} {} have password history that {} cannot store; it was NOT exported (use --include-history to fold it into notes)",
            plural(n),
            fmt.id()
        ));
    }
    let lost_keys: usize = selected
        .iter()
        .flat_map(|e| e.passkeys.iter())
        .filter(|p| p.has_private_key() && !c.carries_key(&p.key_format))
        .count();
    if lost_keys > 0 {
        report.warnings.push(format!(
            "{lost_keys} passkey private key(s) use an encoding {} cannot import; only their metadata was exported. Passkeys generally have to be re-registered after moving managers unless both support the same export format",
            fmt.id()
        ));
    }
    if !c.notes {
        let n = count(&|e| !notes_with_extras(e, &c, o).trim().is_empty());
        if n > 0 {
            report.warnings.push(format!(
                "{} has no notes column: notes / extra data of {n} {} cannot be exported to it",
                fmt.id(),
                plural(n)
            ));
        }
    }
    if !o.fold_extras && fmt != Format::NativeJson {
        report.warnings.push(
            "--no-fold: data the target format cannot store (extra URLs, custom fields, tags...) may be dropped".into(),
        );
    }
    if !fmt.is_json() {
        let risky = selected.iter().any(|e| {
            [&e.title, &e.username, &e.password, &e.notes].iter().any(|s| s.starts_with(['=', '+', '-', '@']))
        });
        if risky {
            report.warnings.push("some values start with = + - or @; do not open this CSV in a spreadsheet program (formula-injection risk). Import it directly into the password manager.".into());
        }
    }
    if !report.skipped.is_empty() {
        report.warnings.push(format!(
            "{} item(s) were skipped because {} cannot hold them (see list)",
            report.skipped.len(),
            fmt.id()
        ));
    }
    Ok((data, report))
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
    [
        "password",
        "secret",
        "pin",
        "cvv",
        "cvc",
        "code",
        "cardnumber",
        "card number",
        "ccnum",
        "key",
        "token",
        "security answer",
        "passphrase",
        "seed",
        "ssn",
        "social security",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// One row of the capability matrix (for `formats --matrix`).
pub fn matrix_row(fmt: Format) -> Vec<&'static str> {
    let c = capabilities(fmt);
    let y = |b: bool| if b { "✓" } else { "·" };
    vec![
        y(true),
        y(fmt.can_export()),
        y(c.note_items),
        y(c.cards),
        y(c.identities),
        y(c.ssh_keys),
        if !c.passkey_meta {
            "·"
        } else if c.passkey_keys.is_empty() {
            "meta"
        } else {
            "✓"
        },
        y(c.totp),
        y(c.fields),
        y(c.multi_url),
        y(c.history),
        y(c.folder),
        y(c.tags),
    ]
}

pub const MATRIX_HEADER: &[&str] = &[
    "import", "export", "note", "cards", "ident", "ssh", "passkey", "totp", "fields", "urls+", "history", "folder",
    "tags",
];

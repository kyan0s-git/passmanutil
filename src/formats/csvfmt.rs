//! CSV importers/exporters for browsers and password managers.
//!
//! Import is header-driven: every column is mapped to a semantic attribute
//! through a table of known aliases, including payment-card and identity
//! columns, which populate the typed `Card` / `Identity` records. Any
//! non-empty column that is *not* recognised is preserved as a custom field,
//! so importing never silently discards data.

use anyhow::{Context, Result, bail};
use std::collections::HashSet;

use super::{Capabilities, ExportOptions, Format, Imported, capabilities, notes_with_extras};
use crate::model::{Entry, EntryKind, Field};
use crate::util::{parse_time, truthy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Col {
    Title,
    Url,
    Username,
    Email,
    Password,
    Notes,
    Totp,
    Folder,
    Tags,
    Favorite,
    Archived,
    Kind,
    Created,
    Modified,
    PwChanged,
    LastUsed,
    AdditionalUrls,
    BitwardenFields,
    CardHolder,
    CardNumber,
    CardCode,
    CardPin,
    CardExpiry,
    CardBrand,
    IdFullName,
    IdPhone,
    IdAddress1,
    IdAddress2,
    IdCity,
    IdState,
    IdPostal,
    IdCountry,
    IdCompany,
    Ignore,
}

fn norm(h: &str) -> String {
    h.chars().filter(|c| c.is_alphanumeric()).flat_map(|c| c.to_lowercase()).collect()
}

fn classify(h: &str, fmt: Format) -> Option<Col> {
    let n = norm(h);
    match (fmt, n.as_str()) {
        (Format::ProtonPassCsv, "vault") => return Some(Col::Folder),
        (Format::Firefox, "guid") => return Some(Col::Ignore),
        (Format::BitwardenCsv, "fields") => return Some(Col::BitwardenFields),
        (Format::KeePassXcCsv, "icon") => return Some(Col::Ignore),
        (Format::LastPassCsv, "extra") => return Some(Col::Notes),
        _ => {}
    }
    let c = match n.as_str() {
        "name" | "title" | "itemname" | "accountname" | "account" | "entry" | "sitename" | "entryname" => Col::Title,
        "url" | "website" | "websiteaddress" | "loginuri" | "uri" | "origin" | "siteurl" | "link" | "web" | "urls"
        | "loginurl" => Col::Url,
        "username" | "login" | "loginusername" | "user" | "userid" | "usernameoremail" | "loginname" => Col::Username,
        "email" | "emailaddress" | "mail" => Col::Email,
        "password" | "loginpassword" | "pass" | "pwd" | "passwd" => Col::Password,
        "note" | "notes" | "comment" | "comments" | "extra" | "remarks" => Col::Notes,
        "totp" | "otpauth" | "onetimepassword" | "otp" | "logintotp" | "2fa" | "authenticatorkey"
        | "twofactorsecret" | "mfa" | "otpsecret" | "totpsecret" | "otpurl" => Col::Totp,
        "folder" | "group" | "grouping" | "category" | "path" | "foldername" => Col::Folder,
        "tags" | "tag" | "labels" => Col::Tags,
        "favorite" | "favourite" | "favoritestatus" | "fav" => Col::Favorite,
        "archived" | "archivedstatus" => Col::Archived,
        "type" | "kind" | "itemtype" | "recordtype" => Col::Kind,
        "created" | "createtime" | "timecreated" | "creationdate" | "createdat" | "datecreated" => Col::Created,
        "modified" | "modifytime" | "revisiondate" | "updatedat" | "lastmodified" | "datemodified" | "updated" => {
            Col::Modified
        }
        "timepasswordchanged" | "passwordchanged" | "passwordrevisiondate" | "passwordlastchanged" => Col::PwChanged,
        "timelastused" | "lastused" | "lastaccessed" | "lastusedat" => Col::LastUsed,
        "additionalurls" | "additionalurl" | "otherurls" => Col::AdditionalUrls,
        "cardholdername" | "cardholder" | "nameoncard" => Col::CardHolder,
        "cardnumber" | "ccnumber" | "number" => Col::CardNumber,
        "cvc" | "cvv" | "securitycode" | "cardsecuritycode" | "verificationnumber" => Col::CardCode,
        "pin" | "cardpin" => Col::CardPin,
        "expirydate" | "expirationdate" | "expiry" | "expdate" | "cardexpiration" => Col::CardExpiry,
        "cardtype" | "cardbrand" | "brand" => Col::CardBrand,
        "fullname" => Col::IdFullName,
        "phonenumber" | "phone" | "mobile" | "telephone" => Col::IdPhone,
        "address1" | "address" | "streetaddress" | "address1line" => Col::IdAddress1,
        "address2" => Col::IdAddress2,
        "city" | "town" => Col::IdCity,
        "state" | "province" | "stateorprovince" | "region" => Col::IdState,
        "zipcode" | "zip" | "postalcode" | "postcode" | "zipcodeorpostalcode" => Col::IdPostal,
        "country" | "countryorregion" => Col::IdCountry,
        "company" | "organization" | "organisation" => Col::IdCompany,
        "guid" => Col::Ignore,
        _ => return None,
    };
    Some(c)
}

/// Detect which CSV dialect a file uses from its header row.
pub fn detect_csv(text: &str) -> Result<Format> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(text.as_bytes());
    let headers = rdr.headers().context("cannot read CSV header row")?.clone();
    let set: HashSet<String> = headers.iter().map(norm).collect();
    let has = |k: &str| set.contains(k);
    if has("httprealm") && has("formactionorigin") {
        return Ok(Format::Firefox);
    }
    if has("loginuri") && has("loginpassword") {
        return Ok(Format::BitwardenCsv);
    }
    if has("vault") && has("createtime") && has("totp") {
        return Ok(Format::ProtonPassCsv);
    }
    if has("additionalurls") || has("cardholdername") || has("customfields") && has("fullname") {
        return Ok(Format::NordPassCsv);
    }
    if has("extra") && has("grouping") {
        return Ok(Format::LastPassCsv);
    }
    if has("username2") || (has("otpsecret") || has("otpurl")) && has("category") {
        return Ok(Format::DashlaneCsv);
    }
    if has("group") && has("icon") && has("title") {
        return Ok(Format::KeePassXcCsv);
    }
    if has("otpauth") && (has("archived") || has("favorite")) || has("onetimepassword") || has("archivedstatus") {
        return Ok(Format::OnePasswordCsv);
    }
    if has("title") && has("url") && has("otpauth") && has("notes") {
        return Ok(Format::AppleCsv);
    }
    if has("name") && has("url") && has("username") && has("password") && set.len() <= 5 {
        return Ok(Format::Chrome);
    }
    let mapped = headers.iter().filter(|h| classify(h, Format::GenericCsv).is_some()).count();
    if headers.iter().any(|h| classify(h, Format::GenericCsv) == Some(Col::Password)) && mapped >= 2 {
        return Ok(Format::GenericCsv);
    }
    bail!(
        "could not recognise this CSV's columns ({}). If it is a Keeper export (no header row) use --format keeper-csv, otherwise pass --format explicitly",
        headers.iter().take(8).collect::<Vec<_>>().join(", ")
    )
}

fn split_list(s: &str) -> Vec<String> {
    let t = s.trim();
    if t.starts_with('[')
        && let Ok(v) = serde_json::from_str::<Vec<serde_json::Value>>(t)
    {
        return v
            .into_iter()
            .filter_map(|x| match x {
                serde_json::Value::String(s) => Some(s),
                serde_json::Value::Object(o) => {
                    o.get("url").or_else(|| o.get("uri")).and_then(|u| u.as_str()).map(|s| s.to_string())
                }
                _ => None,
            })
            .collect();
    }
    t.split([',', '\n', ';', '|']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

/// Parse Bitwarden's "name: value" newline-separated custom field cell.
fn parse_bw_fields(cell: &str, e: &mut Entry) {
    for line in cell.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match line.split_once(": ") {
            Some((k, v)) => e.add_field(Field::new(k.trim(), v, super::looks_secret(k))),
            None => e.add_field(Field::new("Field", line, false)),
        }
    }
}

fn parse_custom_fields_json(cell: &str, e: &mut Entry) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(cell.trim()) else { return false };
    match v {
        serde_json::Value::Array(items) => {
            for it in items {
                let name = it.get("label").or_else(|| it.get("name")).and_then(|x| x.as_str()).unwrap_or("Field");
                let value = match it.get("value") {
                    Some(serde_json::Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                    None => continue,
                };
                let hidden = it.get("type").and_then(|t| t.as_str()).map(|t| t == "hidden").unwrap_or(false)
                    || super::looks_secret(name);
                e.add_field(Field::new(name, value, hidden));
            }
            true
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let value = v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string());
                e.add_field(Field::new(k.clone(), value, super::looks_secret(&k)));
            }
            true
        }
        _ => false,
    }
}

/// Parse "MM/YY", "MM/YYYY", "YYYY-MM", "MMYY" or "Month,Year" card expiries.
pub fn parse_expiry(s: &str) -> (String, String) {
    let t = s.trim();
    if t.is_empty() {
        return (String::new(), String::new());
    }
    let parts: Vec<&str> = t.split(['/', '-', ',', ' ', '.']).filter(|p| !p.is_empty()).collect();
    let fix_year = |y: &str| if y.len() == 2 { format!("20{y}") } else { y.to_string() };
    let month_name = |m: &str| -> Option<String> {
        const M: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
        let l = m.to_ascii_lowercase();
        M.iter().position(|x| l.starts_with(x)).map(|i| format!("{:02}", i + 1))
    };
    match parts.as_slice() {
        [a, b] if a.len() == 4 && a.chars().all(|c| c.is_ascii_digit()) => (format!("{:0>2}", b), a.to_string()),
        [a, b] => (month_name(a).unwrap_or_else(|| format!("{:0>2}", a)), fix_year(b)),
        [one] if one.len() == 4 && one.chars().all(|c| c.is_ascii_digit()) => {
            (one[..2].to_string(), fix_year(&one[2..]))
        }
        [one] if one.len() == 6 && one.chars().all(|c| c.is_ascii_digit()) => {
            (one[4..].to_string(), one[..4].to_string())
        }
        _ => (String::new(), t.to_string()),
    }
}

/// LastPass stores cards/addresses as secure notes whose text starts with
/// "NoteType:...". Turn those into typed records.
fn parse_lastpass_note(e: &mut Entry) {
    if !e.notes.starts_with("NoteType:") {
        return;
    }
    let text = std::mem::take(&mut e.notes);
    let mut rest = Vec::new();
    let mut note_type = String::new();
    let mut in_notes = false;
    for line in text.lines() {
        if in_notes {
            rest.push(line.to_string());
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            rest.push(line.to_string());
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "NoteType" => note_type = v.to_string(),
            "Language" => {}
            "Notes" => {
                in_notes = true;
                if !v.is_empty() {
                    rest.push(v.to_string());
                }
            }
            "Name on Card" => e.card_mut().holder = v.into(),
            "Type" if note_type == "Credit Card" => e.card_mut().brand = v.into(),
            "Number" if note_type == "Credit Card" => e.card_mut().number = v.into(),
            "Security Code" => e.card_mut().code = v.into(),
            "Expiration Date" => {
                let (m, y) = parse_expiry(v);
                e.card_mut().exp_month = m;
                e.card_mut().exp_year = y;
            }
            "First Name" => e.identity_mut().first_name = v.into(),
            "Middle Name" => e.identity_mut().middle_name = v.into(),
            "Last Name" => e.identity_mut().last_name = v.into(),
            "Address 1" => e.identity_mut().address1 = v.into(),
            "Address 2" => e.identity_mut().address2 = v.into(),
            "Address 3" => e.identity_mut().address3 = v.into(),
            "City / Town" => e.identity_mut().city = v.into(),
            "State" => e.identity_mut().state = v.into(),
            "Zip / Postal Code" => e.identity_mut().postal_code = v.into(),
            "Country" => e.identity_mut().country = v.into(),
            "Email Address" => e.identity_mut().email = v.into(),
            "Phone" => e.identity_mut().phone = v.into(),
            "Company" => e.identity_mut().company = v.into(),
            other if !v.is_empty() => e.add_field(Field::new(other, v, super::looks_secret(other))),
            _ => {}
        }
    }
    e.notes = rest.join("\n");
    e.kind = match note_type.as_str() {
        "Credit Card" => EntryKind::Card,
        "Address" => EntryKind::Identity,
        "SSH Key" => EntryKind::SshKey,
        _ => EntryKind::Note,
    };
    if !note_type.is_empty() && !matches!(note_type.as_str(), "Credit Card" | "Address") {
        e.add_field(Field::new("LastPass note type", note_type, false));
    }
}

/// Import any header-based CSV dialect.
pub fn import_csv(text: &str, fmt: Format) -> Result<Imported> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).trim(csv::Trim::None).from_reader(text.as_bytes());
    let headers = rdr.headers().context("cannot read CSV header row")?.clone();
    let mut seen = HashSet::new();
    let map: Vec<Option<Col>> = headers
        .iter()
        .map(|h| {
            let c = classify(h, fmt)?;
            // First column wins; later duplicates become custom fields.
            if c != Col::Ignore && !seen.insert(c) { None } else { Some(c) }
        })
        .collect();
    if !map.iter().any(|c| matches!(c, Some(Col::Password) | Some(Col::Notes) | Some(Col::Title))) {
        bail!("CSV has no password, notes or title column; is --format correct?");
    }
    let mut out = Imported::default();
    for (i, rec) in rdr.records().enumerate() {
        let rec = match rec {
            Ok(r) => r,
            Err(err) => {
                out.warnings.push(format!("row {}: unreadable CSV record skipped ({err})", i + 2));
                continue;
            }
        };
        if rec.len() != headers.len() {
            out.warnings.push(format!(
                "row {}: has {} columns, expected {}; extra/missing cells handled best-effort",
                i + 2,
                rec.len(),
                headers.len()
            ));
        }
        let mut e = Entry::new();
        let mut kind_raw = String::new();
        for (idx, cell) in rec.iter().enumerate() {
            if cell.is_empty() {
                continue;
            }
            let header = headers.get(idx).unwrap_or("extra");
            match map.get(idx).copied().flatten() {
                Some(Col::Title) => e.title = cell.to_string(),
                Some(Col::Url) => {
                    if fmt == Format::LastPassCsv && cell.trim() == "http://sn" {
                        kind_raw = "note".into();
                    } else if fmt == Format::BitwardenCsv || cell.contains('\n') {
                        for u in split_list(cell) {
                            e.add_url(&u);
                        }
                    } else {
                        e.add_url(cell);
                    }
                }
                Some(Col::AdditionalUrls) => {
                    for u in split_list(cell) {
                        e.add_url(&u);
                    }
                }
                Some(Col::Username) => e.username = cell.to_string(),
                Some(Col::Email) => e.email = cell.to_string(),
                Some(Col::Password) => e.password = cell.to_string(),
                Some(Col::Notes) => e.notes = cell.to_string(),
                Some(Col::Totp) => e.totp = cell.trim().to_string(),
                Some(Col::Folder) => e.folder = cell.to_string(),
                Some(Col::Tags) => {
                    for t in split_list(cell) {
                        e.add_tag(&t);
                    }
                }
                Some(Col::Favorite) => e.favorite = truthy(cell),
                Some(Col::Archived) => e.archived = truthy(cell),
                Some(Col::Kind) => kind_raw = cell.to_string(),
                Some(Col::Created) => e.created = parse_time(cell),
                Some(Col::Modified) => e.modified = parse_time(cell),
                Some(Col::PwChanged) => e.password_changed = parse_time(cell),
                Some(Col::LastUsed) => e.last_used = parse_time(cell),
                Some(Col::BitwardenFields) => parse_bw_fields(cell, &mut e),
                Some(Col::CardHolder) => e.card_mut().holder = cell.into(),
                Some(Col::CardNumber) => e.card_mut().number = cell.into(),
                Some(Col::CardCode) => e.card_mut().code = cell.into(),
                Some(Col::CardPin) => e.card_mut().pin = cell.into(),
                Some(Col::CardBrand) => e.card_mut().brand = cell.into(),
                Some(Col::CardExpiry) => {
                    let (m, y) = parse_expiry(cell);
                    e.card_mut().exp_month = m;
                    e.card_mut().exp_year = y;
                }
                Some(Col::IdFullName) => e.identity_mut().set_full_name(cell),
                Some(Col::IdPhone) => e.identity_mut().phone = cell.into(),
                Some(Col::IdAddress1) => e.identity_mut().address1 = cell.into(),
                Some(Col::IdAddress2) => e.identity_mut().address2 = cell.into(),
                Some(Col::IdCity) => e.identity_mut().city = cell.into(),
                Some(Col::IdState) => e.identity_mut().state = cell.into(),
                Some(Col::IdPostal) => e.identity_mut().postal_code = cell.into(),
                Some(Col::IdCountry) => e.identity_mut().country = cell.into(),
                Some(Col::IdCompany) => e.identity_mut().company = cell.into(),
                Some(Col::Ignore) => {}
                None => {
                    let n = norm(header);
                    if n == "customfields" || n == "fields" {
                        if !parse_custom_fields_json(cell, &mut e) {
                            parse_bw_fields(cell, &mut e);
                        }
                        continue;
                    }
                    if n == "reprompt" {
                        e.reprompt = truthy(cell);
                        continue;
                    }
                    if n == "formactionorigin" || n == "httprealm" {
                        let same = e
                            .primary_url()
                            .map(|u| crate::util::host_of(u) == crate::util::host_of(cell))
                            .unwrap_or(false);
                        if same {
                            continue;
                        }
                    }
                    e.add_field(Field::new(header, cell, super::looks_secret(header)));
                }
            }
        }
        if fmt == Format::LastPassCsv && e.notes.starts_with("NoteType:") {
            parse_lastpass_note(&mut e);
        } else if !kind_raw.is_empty() {
            e.kind = EntryKind::parse(&kind_raw);
            if e.kind == EntryKind::Other {
                e.add_field(Field::new("Original type", kind_raw.clone(), false));
            }
        } else if e.card.is_some() && e.password.is_empty() {
            e.kind = EntryKind::Card;
        } else if e.identity.is_some() && e.password.is_empty() && e.kind == EntryKind::Login {
            e.kind = EntryKind::Identity;
        } else if e.kind == EntryKind::Login
            && e.password.is_empty()
            && e.username.is_empty()
            && e.urls.is_empty()
            && !e.notes.is_empty()
        {
            e.kind = EntryKind::Note;
        }
        // Card/identity columns on a plain login row belong to the login only
        // if they hold something.
        if e.kind == EntryKind::Identity && !e.email.is_empty() && e.identity_mut().email.is_empty() {
            e.identity_mut().email = std::mem::take(&mut e.email);
        }
        out.entries.push(e);
    }
    Ok(out)
}

fn otpauth(e: &Entry) -> String {
    if e.totp.is_empty() {
        return String::new();
    }
    crate::totp::to_otpauth_uri(&e.totp, &e.label(), e.login_name())
}

fn ms(t: Option<i64>) -> String {
    t.map(|s| (s * 1000).to_string()).unwrap_or_default()
}

fn bw_fields_cell(e: &Entry) -> String {
    e.fields.iter().map(|f| format!("{}: {}", f.name, f.value)).collect::<Vec<_>>().join("\n")
}

fn first_url(e: &Entry) -> String {
    e.primary_url().unwrap_or("").to_string()
}

fn is_note_like(e: &Entry) -> bool {
    e.kind != EntryKind::Login && e.kind != EntryKind::Other && e.password.is_empty()
}

/// Export to one of the CSV dialects.
pub fn export_csv(entries: &[Entry], fmt: Format, o: ExportOptions) -> Result<Vec<u8>> {
    let c: Capabilities = capabilities(fmt);
    let notes = |e: &Entry| notes_with_extras(e, &c, o);
    let mut w = csv::WriterBuilder::new().from_writer(Vec::new());
    match fmt {
        Format::Chrome => {
            w.write_record(["name", "url", "username", "password", "note"])?;
            for e in entries {
                w.write_record([e.label(), first_url(e), e.login_name().into(), e.password.clone(), notes(e)])?;
            }
        }
        Format::Firefox => {
            w.write_record([
                "url",
                "username",
                "password",
                "httpRealm",
                "formActionOrigin",
                "guid",
                "timeCreated",
                "timeLastUsed",
                "timePasswordChanged",
            ])?;
            for e in entries {
                let url = first_url(e);
                let origin =
                    crate::util::parse_url_lenient(&url).map(|u| u.origin().ascii_serialization()).unwrap_or_default();
                w.write_record([
                    url.clone(),
                    e.login_name().into(),
                    e.password.clone(),
                    String::new(),
                    if origin == "null" { String::new() } else { origin },
                    format!("{{{}}}", super::uuid4()),
                    ms(e.created),
                    ms(e.last_used),
                    ms(e.password_changed.or(e.modified)),
                ])?;
            }
        }
        Format::BitwardenCsv => {
            w.write_record([
                "folder",
                "favorite",
                "type",
                "name",
                "notes",
                "fields",
                "reprompt",
                "login_uri",
                "login_username",
                "login_password",
                "login_totp",
            ])?;
            for e in entries {
                let note = is_note_like(e);
                w.write_record([
                    e.folder.clone(),
                    if e.favorite { "1".into() } else { String::new() },
                    if note { "note".into() } else { "login".into() },
                    e.label(),
                    notes(e),
                    bw_fields_cell(e),
                    if e.reprompt { "1".into() } else { "0".into() },
                    e.urls.join(","),
                    e.login_name().into(),
                    e.password.clone(),
                    e.totp.clone(),
                ])?;
            }
        }
        Format::OnePasswordCsv => {
            w.write_record([
                "Title", "Url", "Username", "Password", "OTPAuth", "Favorite", "Archived", "Tags", "Notes",
            ])?;
            for e in entries {
                w.write_record([
                    e.label(),
                    first_url(e),
                    e.login_name().into(),
                    e.password.clone(),
                    otpauth(e),
                    e.favorite.to_string(),
                    e.archived.to_string(),
                    e.tags.join(","),
                    notes(e),
                ])?;
            }
        }
        Format::ProtonPassCsv => {
            w.write_record([
                "type",
                "name",
                "url",
                "email",
                "username",
                "password",
                "note",
                "totp",
                "createTime",
                "modifyTime",
                "vault",
            ])?;
            for e in entries {
                w.write_record([
                    if is_note_like(e) { "note" } else { "login" }.to_string(),
                    e.label(),
                    first_url(e),
                    e.email.clone(),
                    e.username.clone(),
                    e.password.clone(),
                    notes(e),
                    otpauth(e),
                    e.created.map(|t| t.to_string()).unwrap_or_default(),
                    e.modified.map(|t| t.to_string()).unwrap_or_default(),
                    e.folder.clone(),
                ])?;
            }
        }
        Format::NordPassCsv => {
            w.write_record([
                "name",
                "url",
                "additional_urls",
                "username",
                "password",
                "note",
                "cardholdername",
                "cardnumber",
                "cvc",
                "pin",
                "expirydate",
                "zipcode",
                "folder",
                "full_name",
                "phone_number",
                "email",
                "address1",
                "address2",
                "city",
                "country",
                "state",
                "type",
                "custom_fields",
            ])?;
            for e in entries {
                let kind = match e.kind {
                    EntryKind::Card => "credit_card",
                    EntryKind::Identity => "identity",
                    _ if is_note_like(e) => "note",
                    _ => "password",
                };
                let card = e.card.clone().unwrap_or_default();
                let id = e.identity.clone().unwrap_or_default();
                let exp = if card.exp_month.is_empty() && card.exp_year.is_empty() {
                    String::new()
                } else {
                    let y = card.exp_year.clone();
                    format!("{}/{}", card.exp_month, if y.len() == 4 { y[2..].to_string() } else { y })
                };
                let email = if e.kind == EntryKind::Identity && !id.email.is_empty() {
                    id.email.clone()
                } else {
                    e.email.clone()
                };
                w.write_record([
                    e.label(),
                    first_url(e),
                    String::new(),
                    e.username.clone(),
                    e.password.clone(),
                    notes(e),
                    card.holder.clone(),
                    card.number.clone(),
                    card.code.clone(),
                    card.pin.clone(),
                    exp,
                    id.postal_code.clone(),
                    e.folder.clone(),
                    id.full_name(),
                    id.phone.clone(),
                    email,
                    id.address1.clone(),
                    id.address2.clone(),
                    id.city.clone(),
                    id.country.clone(),
                    id.state.clone(),
                    kind.to_string(),
                    String::new(),
                ])?;
            }
        }
        Format::AppleCsv => {
            w.write_record(["Title", "URL", "Username", "Password", "Notes", "OTPAuth"])?;
            for e in entries {
                w.write_record([
                    e.label(),
                    first_url(e),
                    e.login_name().into(),
                    e.password.clone(),
                    notes(e),
                    otpauth(e),
                ])?;
            }
        }
        Format::LastPassCsv => {
            w.write_record(["url", "username", "password", "totp", "extra", "name", "grouping", "fav"])?;
            for e in entries {
                let note = is_note_like(e) || (e.password.is_empty() && e.urls.is_empty());
                w.write_record([
                    if note { "http://sn".to_string() } else { first_url(e) },
                    e.login_name().into(),
                    e.password.clone(),
                    e.totp.clone(),
                    notes(e),
                    e.label(),
                    e.folder.clone(),
                    if e.favorite { "1".into() } else { "0".into() },
                ])?;
            }
        }
        Format::DashlaneCsv => {
            w.write_record([
                "username",
                "username2",
                "username3",
                "title",
                "password",
                "note",
                "url",
                "category",
                "otpSecret",
            ])?;
            for e in entries {
                let (u1, u2) = if !e.username.is_empty() && !e.email.is_empty() && e.username != e.email {
                    (e.username.clone(), e.email.clone())
                } else {
                    (e.login_name().to_string(), String::new())
                };
                w.write_record([
                    u1,
                    u2,
                    String::new(),
                    e.label(),
                    e.password.clone(),
                    notes(e),
                    first_url(e),
                    e.folder.clone(),
                    e.totp.clone(),
                ])?;
            }
        }
        Format::KeePassXcCsv => {
            w.write_record([
                "Group",
                "Title",
                "Username",
                "Password",
                "URL",
                "Notes",
                "TOTP",
                "Icon",
                "Last Modified",
                "Created",
            ])?;
            let t = |x: Option<i64>| x.map(crate::util::fmt_time).unwrap_or_default();
            for e in entries {
                w.write_record([
                    if e.folder.is_empty() { "Root".to_string() } else { format!("Root/{}", e.folder) },
                    e.label(),
                    e.login_name().into(),
                    e.password.clone(),
                    first_url(e),
                    notes(e),
                    otpauth(e),
                    "0".into(),
                    t(e.modified),
                    t(e.created),
                ])?;
            }
        }
        Format::GenericCsv => {
            w.write_record([
                "kind",
                "title",
                "username",
                "email",
                "password",
                "url",
                "additional_urls",
                "notes",
                "totp",
                "folder",
                "tags",
                "favorite",
                "archived",
                "fields",
                "created",
                "modified",
                "password_changed",
            ])?;
            let t = |x: Option<i64>| x.map(crate::util::fmt_time).unwrap_or_default();
            for e in entries {
                w.write_record([
                    e.kind.as_str().to_string(),
                    e.title.clone(),
                    e.username.clone(),
                    e.email.clone(),
                    e.password.clone(),
                    first_url(e),
                    e.urls.iter().skip(1).cloned().collect::<Vec<_>>().join("\n"),
                    notes(e),
                    e.totp.clone(),
                    e.folder.clone(),
                    e.tags.join(","),
                    e.favorite.to_string(),
                    e.archived.to_string(),
                    bw_fields_cell(e),
                    t(e.created),
                    t(e.modified),
                    t(e.password_changed),
                ])?;
            }
        }
        other => bail!("{} is not a CSV format", other.id()),
    }
    w.flush()?;
    w.into_inner().map_err(|e| anyhow::anyhow!("CSV writer error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::{detect, import};

    const CHROME: &str = "name,url,username,password,note\nexample.com,https://example.com/login,alice,pw1,hello\n,https://foo.org,bob,pw2,\n";
    const FIREFOX: &str = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://example.com\",\"alice\",\"pw1\",,\"https://example.com\",\"{abc}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\n";
    const BITWARDEN: &str = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,1,login,Example,some note,\"PIN: 1234\nColor: blue\",0,\"https://a.com,https://b.com\",alice,pw1,JBSWY3DPEHPK3PXP\n,,note,Secret Note,the note body,,0,,,,\n";
    const ONEPASSWORD: &str = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nExample,https://example.com,alice,pw1,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,true,false,\"a,b\",note\n";
    const PROTON: &str = "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,Example,https://example.com,alice@example.com,alice,pw1,n,,1700000000,1700000001,Personal\n";
    const NORDPASS: &str = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields\nExample,https://example.com,\"[\"\"https://x.example.com\"\"]\",alice,pw1,,,,,,,,Fold,,,,,,,,,password,\nVisa,,,,,,Ada L,4111111111111111,123,9999,12/29,,,,,,,,,,,credit_card,\nMe,,,,,,,,,,,10115,,Ada Lovelace,+49 1,ada@x.org,Main St 1,,Berlin,DE,,identity,\n";
    const APPLE: &str =
        "Title,URL,Username,Password,Notes,OTPAuth\nexample.com (alice),https://example.com/,alice,pw1,,\n";
    const LASTPASS: &str = "url,username,password,totp,extra,name,grouping,fav\nhttps://example.com,alice,pw1,,note,Example,Work,1\nhttp://sn,,,,\"NoteType:Credit Card\nLanguage:en-US\nName on Card:Ada\nType:Visa\nNumber:4111111111111111\nSecurity Code:123\nStart Date:,\nExpiration Date:December,2029\nNotes:keep safe\",My Visa,,0\nhttp://sn,,,,plain secure note,Wifi,,0\n";
    const DASHLANE: &str = "username,username2,username3,title,password,note,url,category,otpSecret\nalice,alice@example.com,,Example,pw1,n,https://example.com,Work,JBSWY3DPEHPK3PXP\n";
    const KEEPASSXC: &str = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\"Root/Work\",\"Example\",\"alice\",\"pw1\",\"https://example.com\",\"n\",\"\",\"0\",\"2023-11-14T22:13:20Z\",\"2023-01-01T00:00:00Z\"\n";

    #[test]
    fn detection() {
        assert_eq!(detect(CHROME.as_bytes()).unwrap(), Format::Chrome);
        assert_eq!(detect(FIREFOX.as_bytes()).unwrap(), Format::Firefox);
        assert_eq!(detect(BITWARDEN.as_bytes()).unwrap(), Format::BitwardenCsv);
        assert_eq!(detect(ONEPASSWORD.as_bytes()).unwrap(), Format::OnePasswordCsv);
        assert_eq!(detect(PROTON.as_bytes()).unwrap(), Format::ProtonPassCsv);
        assert_eq!(detect(NORDPASS.as_bytes()).unwrap(), Format::NordPassCsv);
        assert_eq!(detect(APPLE.as_bytes()).unwrap(), Format::AppleCsv);
        assert_eq!(detect(LASTPASS.as_bytes()).unwrap(), Format::LastPassCsv);
        assert_eq!(detect(DASHLANE.as_bytes()).unwrap(), Format::DashlaneCsv);
        assert_eq!(detect(KEEPASSXC.as_bytes()).unwrap(), Format::KeePassXcCsv);
        assert!(detect(b"a,b,c\n1,2,3\n").is_err());
    }

    #[test]
    fn chrome_import() {
        let r = import(CHROME.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries.len(), 2);
        assert_eq!(r.entries[0].notes, "hello");
        assert_eq!(r.entries[1].label(), "foo.org");
    }

    #[test]
    fn firefox_import() {
        let r = import(FIREFOX.as_bytes(), None, "t").unwrap();
        let e = &r.entries[0];
        assert_eq!(e.password, "pw1");
        assert_eq!(e.created, Some(1_700_000_000));
        assert!(e.fields.is_empty(), "redundant formActionOrigin / guid must not become fields: {:?}", e.fields);
    }

    #[test]
    fn bitwarden_import() {
        let r = import(BITWARDEN.as_bytes(), None, "t").unwrap();
        let e = &r.entries[0];
        assert_eq!(e.urls.len(), 2);
        assert!(e.favorite);
        assert_eq!(e.folder, "Work");
        assert_eq!(e.field("PIN"), Some("1234"));
        assert!(e.fields.iter().find(|f| f.name == "PIN").unwrap().hidden);
        assert_eq!(r.entries[1].kind, EntryKind::Note);
    }

    #[test]
    fn nordpass_structured() {
        let r = import(NORDPASS.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].urls.len(), 2);
        assert_eq!(r.entries[0].folder, "Fold");
        assert!(r.entries[0].card.is_none() && r.entries[0].identity.is_none());
        let c = &r.entries[1];
        assert_eq!(c.kind, EntryKind::Card);
        let card = c.card.as_ref().unwrap();
        assert_eq!(
            (card.number.as_str(), card.exp_month.as_str(), card.exp_year.as_str()),
            ("4111111111111111", "12", "2029")
        );
        let i = &r.entries[2];
        assert_eq!(i.kind, EntryKind::Identity);
        let id = i.identity.as_ref().unwrap();
        assert_eq!(id.last_name, "Lovelace");
        assert_eq!(id.email, "ada@x.org");
        assert_eq!(id.postal_code, "10115");
        // Round trip.
        let (data, _) = crate::formats::export(&r.entries, Format::NordPassCsv, ExportOptions::default()).unwrap();
        let back = import(&data, Some(Format::NordPassCsv), "rt").unwrap();
        assert_eq!(back.entries[1].card, r.entries[1].card);
        assert_eq!(back.entries[2].identity.as_ref().unwrap().city, "Berlin");
    }

    #[test]
    fn lastpass_notes_and_cards() {
        let r = import(LASTPASS.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].folder, "Work");
        assert!(r.entries[0].favorite);
        let card = &r.entries[1];
        assert_eq!(card.kind, EntryKind::Card);
        let c = card.card.as_ref().unwrap();
        assert_eq!((c.number.as_str(), c.exp_month.as_str(), c.exp_year.as_str()), ("4111111111111111", "12", "2029"));
        assert_eq!(card.notes, "keep safe");
        assert_eq!(r.entries[2].kind, EntryKind::Note);
        assert!(r.entries[2].urls.is_empty());
    }

    #[test]
    fn misc_imports() {
        let r = import(ONEPASSWORD.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].tags, vec!["a", "b"]);
        assert!(r.entries[0].totp.starts_with("otpauth://"));
        let r = import(PROTON.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].email, "alice@example.com");
        assert_eq!(r.entries[0].folder, "Personal");
        assert_eq!(r.entries[0].modified, Some(1_700_000_001));
        let r = import(DASHLANE.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(r.entries[0].field("username2"), Some("alice@example.com"));
        let r = import(KEEPASSXC.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].folder, "Root/Work");
        assert_eq!(r.entries[0].modified, Some(1_700_000_000));
    }

    #[test]
    fn expiry_forms() {
        assert_eq!(parse_expiry("12/29"), ("12".into(), "2029".into()));
        assert_eq!(parse_expiry("1/2030"), ("01".into(), "2030".into()));
        assert_eq!(parse_expiry("2030-07"), ("07".into(), "2030".into()));
        assert_eq!(parse_expiry("0729"), ("07".into(), "2029".into()));
        assert_eq!(parse_expiry("July,2031"), ("07".into(), "2031".into()));
    }

    #[test]
    fn unknown_columns_preserved() {
        let csv = "title,password,security question\nBank,pw,first pet?\n";
        let r = import(csv.as_bytes(), Some(Format::GenericCsv), "t").unwrap();
        assert_eq!(r.entries[0].field("security question"), Some("first pet?"));
    }

    #[test]
    fn export_import_roundtrip_all_csv() {
        let r = import(BITWARDEN.as_bytes(), None, "t").unwrap();
        for fmt in [
            Format::Chrome,
            Format::BitwardenCsv,
            Format::OnePasswordCsv,
            Format::ProtonPassCsv,
            Format::NordPassCsv,
            Format::AppleCsv,
            Format::LastPassCsv,
            Format::DashlaneCsv,
            Format::KeePassXcCsv,
            Format::GenericCsv,
        ] {
            let (data, _) = crate::formats::export(&r.entries, fmt, ExportOptions::default()).unwrap();
            let back = import(&data, Some(fmt), "rt").unwrap();
            let e = back.entries.iter().find(|e| e.password == "pw1").unwrap_or_else(|| panic!("{fmt:?} lost entry"));
            let all = format!("{} {:?} {:?}", e.notes, e.fields, e.urls);
            assert!(all.contains("https://b.com"), "{fmt:?} lost extra url: {all}");
            assert!(all.contains("1234"), "{fmt:?} lost custom field: {all}");
        }
    }

    #[test]
    fn quotes_newlines_unicode() {
        let mut e = Entry::new();
        e.title = "Ünïcødé, \"quoted\"".into();
        e.password = "p,a\"s\ns".into();
        e.urls.push("https://example.com".into());
        let (data, _) = crate::formats::export(&[e], Format::GenericCsv, ExportOptions::default()).unwrap();
        let back = import(&data, Some(Format::GenericCsv), "t").unwrap();
        assert_eq!(back.entries[0].password, "p,a\"s\ns");
        assert_eq!(back.entries[0].title, "Ünïcødé, \"quoted\"");
    }
}

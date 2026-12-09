//! CSV importers/exporters for browsers and password managers.
//!
//! Import is header-driven: every column is mapped to a semantic attribute
//! through a table of known aliases. Any non-empty column that is *not*
//! recognised is preserved as a custom field, so importing never silently
//! discards data.

use anyhow::{Context, Result, bail};
use std::collections::HashSet;

use super::{ExportOptions, Format, Imported, notes_with_extras, supports};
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
    Ignore,
}

fn norm(h: &str) -> String {
    h.chars().filter(|c| c.is_alphanumeric()).flat_map(|c| c.to_lowercase()).collect()
}

fn classify(h: &str, fmt: Format) -> Option<Col> {
    let n = norm(h);
    // Format-specific overrides first.
    match (fmt, n.as_str()) {
        (Format::ProtonPassCsv, "vault") => return Some(Col::Folder),
        (Format::Firefox, "guid") => return Some(Col::Ignore),
        (Format::BitwardenCsv, "fields") => return Some(Col::BitwardenFields),
        _ => {}
    }
    let c = match n.as_str() {
        "name" | "title" | "itemname" | "accountname" | "account" | "entry" | "sitename" | "entryname" => Col::Title,
        "url" | "website" | "websiteaddress" | "loginuri" | "uri" | "origin" | "siteurl" | "link" | "web" | "urls" | "loginurl" => Col::Url,
        "username" | "login" | "loginusername" | "user" | "userid" | "usernameoremail" | "loginname" => Col::Username,
        "email" | "emailaddress" | "mail" => Col::Email,
        "password" | "loginpassword" | "pass" | "pwd" | "passwd" => Col::Password,
        "note" | "notes" | "comment" | "comments" | "extra" | "remarks" => Col::Notes,
        "totp" | "otpauth" | "onetimepassword" | "otp" | "logintotp" | "2fa" | "authenticatorkey" | "twofactorsecret" | "mfa" | "otpsecret" | "totpsecret" => Col::Totp,
        "folder" | "group" | "grouping" | "category" | "path" | "foldername" => Col::Folder,
        "tags" | "tag" | "labels" => Col::Tags,
        "favorite" | "favourite" | "favoritestatus" | "fav" => Col::Favorite,
        "archived" | "archivedstatus" => Col::Archived,
        "type" | "kind" | "itemtype" | "recordtype" => Col::Kind,
        "created" | "createtime" | "timecreated" | "creationdate" | "createdat" | "datecreated" => Col::Created,
        "modified" | "modifytime" | "revisiondate" | "updatedat" | "lastmodified" | "datemodified" | "updated" => Col::Modified,
        "timepasswordchanged" | "passwordchanged" | "passwordrevisiondate" | "passwordlastchanged" => Col::PwChanged,
        "timelastused" | "lastused" | "lastaccessed" | "lastusedat" => Col::LastUsed,
        "additionalurls" | "additionalurl" | "otherurls" => Col::AdditionalUrls,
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
    if t.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<Vec<serde_json::Value>>(t) {
            return v
                .into_iter()
                .filter_map(|x| match x {
                    serde_json::Value::String(s) => Some(s),
                    serde_json::Value::Object(o) => o
                        .get("url")
                        .or_else(|| o.get("uri"))
                        .and_then(|u| u.as_str())
                        .map(|s| s.to_string()),
                    _ => None,
                })
                .collect();
        }
    }
    t.split([',', '\n', ';', '|'])
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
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
                    if fmt == Format::BitwardenCsv || cell.contains('\n') {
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
                Some(Col::Ignore) => {}
                None => {
                    let n = norm(header);
                    if n == "customfields" || n == "fields" {
                        if !parse_custom_fields_json(cell, &mut e) {
                            parse_bw_fields(cell, &mut e);
                        }
                        continue;
                    }
                    // Values that carry no information.
                    if n == "reprompt" && cell == "0" {
                        continue;
                    }
                    if n == "formactionorigin" || n == "httprealm" {
                        let same = e.primary_url().map(|u| crate::util::host_of(u) == crate::util::host_of(cell)).unwrap_or(false);
                        if same {
                            continue;
                        }
                    }
                    e.add_field(Field::new(header, cell, super::looks_secret(header)));
                }
            }
        }
        if !kind_raw.is_empty() {
            e.kind = EntryKind::parse(&kind_raw);
            if e.kind == EntryKind::Other {
                e.add_field(Field::new("Original type", kind_raw.clone(), false));
            }
        } else if e.password.is_empty() && e.username.is_empty() && e.urls.is_empty() && !e.notes.is_empty() {
            e.kind = EntryKind::Note;
        }
        out.entries.push(e);
    }
    Ok(out)
}

fn otpauth_or_raw(e: &Entry) -> String {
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

fn username_or_email(e: &Entry) -> String {
    e.login_name().to_string()
}

/// Export to one of the CSV dialects.
pub fn export_csv(entries: &[Entry], fmt: Format, o: ExportOptions) -> Result<Vec<u8>> {
    let s = supports(fmt);
    let mut w = csv::WriterBuilder::new().from_writer(Vec::new());
    let first_url = |e: &Entry| e.primary_url().unwrap_or("").to_string();
    match fmt {
        Format::Chrome => {
            w.write_record(["name", "url", "username", "password", "note"])?;
            for e in entries {
                w.write_record([e.label(), first_url(e), username_or_email(e), e.password.clone(), notes_with_extras(e, s, o)])?;
            }
        }
        Format::Firefox => {
            w.write_record(["url", "username", "password", "httpRealm", "formActionOrigin", "guid", "timeCreated", "timeLastUsed", "timePasswordChanged"])?;
            for e in entries {
                let url = first_url(e);
                // Firefox requires an origin; entries without one cannot be imported there.
                let origin = crate::util::parse_url_lenient(&url)
                    .map(|u| u.origin().ascii_serialization())
                    .unwrap_or_default();
                w.write_record([
                    url.clone(),
                    username_or_email(e),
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
            w.write_record(["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"])?;
            for e in entries {
                let is_login = !matches!(e.kind, EntryKind::Note | EntryKind::Card | EntryKind::Identity)
                    || !e.password.is_empty();
                w.write_record([
                    e.folder.clone(),
                    if e.favorite { "1".into() } else { String::new() },
                    if is_login { "login".into() } else { "note".into() },
                    e.label(),
                    notes_with_extras(e, s, o),
                    bw_fields_cell(e),
                    "0".into(),
                    e.urls.join(","),
                    username_or_email(e),
                    e.password.clone(),
                    e.totp.clone(),
                ])?;
            }
        }
        Format::OnePasswordCsv => {
            w.write_record(["Title", "Url", "Username", "Password", "OTPAuth", "Favorite", "Archived", "Tags", "Notes"])?;
            for e in entries {
                w.write_record([
                    e.label(),
                    first_url(e),
                    username_or_email(e),
                    e.password.clone(),
                    otpauth_or_raw(e),
                    if e.favorite { "true".into() } else { "false".into() },
                    if e.archived { "true".into() } else { "false".into() },
                    e.tags.join(","),
                    notes_with_extras(e, s, o),
                ])?;
            }
        }
        Format::ProtonPassCsv => {
            w.write_record(["type", "name", "url", "email", "username", "password", "note", "totp", "createTime", "modifyTime", "vault"])?;
            for e in entries {
                let kind = match e.kind {
                    EntryKind::Note if e.password.is_empty() => "note",
                    EntryKind::Card => "creditCard",
                    EntryKind::Identity => "identity",
                    _ => "login",
                };
                w.write_record([
                    kind.to_string(),
                    e.label(),
                    first_url(e),
                    e.email.clone(),
                    e.username.clone(),
                    e.password.clone(),
                    notes_with_extras(e, s, o),
                    otpauth_or_raw(e),
                    e.created.map(|t| t.to_string()).unwrap_or_default(),
                    e.modified.map(|t| t.to_string()).unwrap_or_default(),
                    e.folder.clone(),
                ])?;
            }
        }
        Format::NordPassCsv => {
            w.write_record(["name", "url", "additional_urls", "username", "password", "note", "cardholdername", "cardnumber", "cvc", "pin", "expirydate", "zipcode", "folder", "full_name", "phone_number", "email", "address1", "address2", "city", "country", "state", "type", "custom_fields"])?;
            for e in entries {
                let kind = match e.kind {
                    EntryKind::Note if e.password.is_empty() => "note",
                    EntryKind::Card => "credit_card",
                    EntryKind::Identity => "identity",
                    _ => "password",
                };
                let f = |n: &str| e.field(n).unwrap_or("").to_string();
                w.write_record([
                    e.label(),
                    first_url(e),
                    String::new(),
                    e.username.clone(),
                    e.password.clone(),
                    notes_with_extras(e, s, o),
                    f("cardholdername"),
                    f("cardnumber"),
                    f("cvc"),
                    f("pin"),
                    f("expirydate"),
                    f("zipcode"),
                    e.folder.clone(),
                    f("full_name"),
                    f("phone_number"),
                    e.email.clone(),
                    f("address1"),
                    f("address2"),
                    f("city"),
                    f("country"),
                    f("state"),
                    kind.to_string(),
                    String::new(),
                ])?;
            }
        }
        Format::AppleCsv => {
            w.write_record(["Title", "URL", "Username", "Password", "Notes", "OTPAuth"])?;
            for e in entries {
                w.write_record([e.label(), first_url(e), username_or_email(e), e.password.clone(), notes_with_extras(e, s, o), otpauth_or_raw(e)])?;
            }
        }
        Format::GenericCsv => {
            w.write_record(["kind", "title", "username", "email", "password", "url", "additional_urls", "notes", "totp", "folder", "tags", "favorite", "archived", "fields", "created", "modified", "password_changed"])?;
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
                    notes_with_extras(e, s, o),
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
    const NORDPASS: &str = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields\nExample,https://example.com,\"[\"\"https://x.example.com\"\"]\",alice,pw1,,,,,,,,Fold,,,,,,,,,password,\n";
    const APPLE: &str = "Title,URL,Username,Password,Notes,OTPAuth\nexample.com (alice),https://example.com/,alice,pw1,,\n";

    #[test]
    fn detection() {
        assert_eq!(detect(CHROME.as_bytes()).unwrap(), Format::Chrome);
        assert_eq!(detect(FIREFOX.as_bytes()).unwrap(), Format::Firefox);
        assert_eq!(detect(BITWARDEN.as_bytes()).unwrap(), Format::BitwardenCsv);
        assert_eq!(detect(ONEPASSWORD.as_bytes()).unwrap(), Format::OnePasswordCsv);
        assert_eq!(detect(PROTON.as_bytes()).unwrap(), Format::ProtonPassCsv);
        assert_eq!(detect(NORDPASS.as_bytes()).unwrap(), Format::NordPassCsv);
        assert_eq!(detect(APPLE.as_bytes()).unwrap(), Format::AppleCsv);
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
    fn misc_imports() {
        let r = import(ONEPASSWORD.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].tags, vec!["a", "b"]);
        assert!(r.entries[0].totp.starts_with("otpauth://"));
        let r = import(PROTON.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].email, "alice@example.com");
        assert_eq!(r.entries[0].folder, "Personal");
        assert_eq!(r.entries[0].modified, Some(1_700_000_001));
        let r = import(NORDPASS.as_bytes(), None, "t").unwrap();
        assert_eq!(r.entries[0].urls.len(), 2);
        assert_eq!(r.entries[0].folder, "Fold");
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
        for fmt in [Format::Chrome, Format::BitwardenCsv, Format::OnePasswordCsv, Format::ProtonPassCsv, Format::NordPassCsv, Format::AppleCsv, Format::GenericCsv] {
            let (data, _) = crate::formats::export(&r.entries, fmt, ExportOptions::default()).unwrap();
            let back = import(&data, Some(fmt), "rt").unwrap();
            let e = back.entries.iter().find(|e| e.password == "pw1").unwrap_or_else(|| panic!("{fmt:?} lost entry"));
            // Extras folded into notes or kept natively: nothing lost.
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

//! 1Password 8 `.1pux` import.
//!
//! A `.1pux` file is a ZIP archive containing `export.data`, a JSON document:
//! `accounts[].vaults[].items[]`, where each item has `overview` (title,
//! urls, tags) and `details` (loginFields, notesPlain, sections, password
//! history). Attachments in `files/` are not imported (we warn about them).

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::io::Read;

use super::Imported;
use crate::model::{Entry, EntryKind, Field};

/// Hard cap on the decompressed size of `export.data` (zip-bomb guard).
const MAX_EXPORT_DATA: u64 = 128 * 1024 * 1024;

fn value_to_string(v: &Value) -> Option<(String, bool, bool)> {
    // Returns (text, hidden, is_totp)
    let obj = v.as_object()?;
    let (k, inner) = obj.iter().next()?;
    let hidden = k == "concealed" || k == "creditCardNumber";
    let is_totp = k == "totp";
    let text = match inner {
        Value::Null => return None,
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Object(m) => {
            if k == "email" {
                m.get("email_address").and_then(|x| x.as_str()).unwrap_or("").to_string()
            } else {
                m.iter()
                    .filter_map(|(kk, vv)| {
                        let s = vv.as_str().map(|x| x.to_string()).unwrap_or_else(|| vv.to_string());
                        if s.is_empty() || s == "null" { None } else { Some(format!("{kk}: {s}")) }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        other => other.to_string(),
    };
    if text.is_empty() { None } else { Some((text, hidden, is_totp)) }
}

pub fn import_data_json(text: &str) -> Result<Imported> {
    let root: Value = serde_json::from_str(text).context("invalid 1Password export.data JSON")?;
    let mut out = Imported::default();
    for acct in root.get("accounts").and_then(|v| v.as_array()).into_iter().flatten() {
        for vault in acct.get("vaults").and_then(|v| v.as_array()).into_iter().flatten() {
            let vname = vault.pointer("/attrs/name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            for it in vault.get("items").and_then(|v| v.as_array()).into_iter().flatten() {
                let mut e = Entry::new();
                e.folder = vname.clone();
                let ov = it.get("overview").cloned().unwrap_or(Value::Null);
                let det = it.get("details").cloned().unwrap_or(Value::Null);
                e.title = ov.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if let Some(u) = ov.get("url").and_then(|v| v.as_str()) {
                    e.add_url(u);
                }
                for u in ov.get("urls").and_then(|v| v.as_array()).into_iter().flatten() {
                    if let Some(s) = u.get("url").and_then(|v| v.as_str()) {
                        e.add_url(s);
                    }
                }
                for t in ov.get("tags").and_then(|v| v.as_array()).into_iter().flatten() {
                    if let Some(s) = t.as_str() {
                        e.add_tag(s);
                    }
                }
                e.favorite = it.get("favIndex").and_then(|v| v.as_i64()).unwrap_or(0) > 0;
                e.archived = it.get("state").and_then(|v| v.as_str()) == Some("archived");
                e.created = it.get("createdAt").and_then(|v| v.as_i64());
                e.modified = it.get("updatedAt").and_then(|v| v.as_i64());
                e.kind = match it.get("categoryUuid").and_then(|v| v.as_str()).unwrap_or("001") {
                    "001" | "005" => EntryKind::Login,
                    "003" => EntryKind::Note,
                    "002" => EntryKind::Card,
                    "004" => EntryKind::Identity,
                    _ => EntryKind::Other,
                };
                e.notes = det.get("notesPlain").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if let Some(p) = det.get("password").and_then(|v| v.as_str()) {
                    e.password = p.to_string();
                }
                for lf in det.get("loginFields").and_then(|v| v.as_array()).into_iter().flatten() {
                    let val = lf.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if val.is_empty() {
                        continue;
                    }
                    match lf.get("designation").and_then(|v| v.as_str()) {
                        Some("username") if e.username.is_empty() => e.username = val,
                        Some("password") if e.password.is_empty() => e.password = val,
                        _ => {
                            let name = lf.get("name").and_then(|v| v.as_str()).unwrap_or("field").to_string();
                            let hidden = lf.get("fieldType").and_then(|v| v.as_str()) == Some("P");
                            e.add_field(Field::new(name, val, hidden));
                        }
                    }
                }
                for sec in det.get("sections").and_then(|v| v.as_array()).into_iter().flatten() {
                    let stitle = sec.get("title").and_then(|v| v.as_str()).unwrap_or("");
                    for f in sec.get("fields").and_then(|v| v.as_array()).into_iter().flatten() {
                        let Some((text, hidden, is_totp)) = f.get("value").and_then(value_to_string) else { continue };
                        if is_totp && e.totp.is_empty() {
                            e.totp = text;
                            continue;
                        }
                        let ftitle = f.get("title").and_then(|v| v.as_str()).unwrap_or("");
                        let name = match (stitle.is_empty(), ftitle.is_empty()) {
                            (true, true) => f.get("id").and_then(|v| v.as_str()).unwrap_or("field").to_string(),
                            (true, false) => ftitle.to_string(),
                            (false, true) => stitle.to_string(),
                            (false, false) => format!("{stitle} / {ftitle}"),
                        };
                        e.add_field(Field::new(name, text, hidden));
                    }
                }
                for h in det.get("passwordHistory").and_then(|v| v.as_array()).into_iter().flatten() {
                    if let Some(p) = h.get("value").and_then(|v| v.as_str()) {
                        e.add_history(p, h.get("time").and_then(|v| v.as_i64()));
                    }
                }
                if det.get("documentAttributes").is_some() {
                    out.warnings.push(format!("'{}' has a file attachment; attachments are not imported", e.title));
                }
                out.entries.push(e);
            }
        }
    }
    Ok(out)
}

pub fn import_1pux(bytes: &[u8]) -> Result<Imported> {
    if !bytes.starts_with(b"PK") {
        // Allow passing the bare export.data JSON as well.
        return import_data_json(&crate::storage::decode_text(bytes)?);
    }
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).context("not a valid .1pux (ZIP) archive")?;
    let mut f = match zip.by_name("export.data") {
        Ok(f) => f,
        Err(_) => bail!("archive does not contain export.data; is this a 1Password .1pux file?"),
    };
    if f.size() > MAX_EXPORT_DATA {
        bail!("export.data is unreasonably large ({} bytes); refusing", f.size());
    }
    let mut buf = Vec::new();
    f.by_ref().take(MAX_EXPORT_DATA + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_EXPORT_DATA {
        bail!("export.data decompresses beyond the safety limit; refusing");
    }
    let text = String::from_utf8(buf).context("export.data is not UTF-8")?;
    import_data_json(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const DATA: &str = r#"{"accounts":[{"attrs":{},"vaults":[{"attrs":{"name":"Private"},"items":[
      {"uuid":"x","favIndex":1,"createdAt":1600000000,"updatedAt":1700000000,"state":"active","categoryUuid":"001",
       "details":{"loginFields":[{"value":"alice","name":"username","fieldType":"T","designation":"username"},
                                 {"value":"pw1","name":"password","fieldType":"P","designation":"password"}],
                  "notesPlain":"hello",
                  "sections":[{"title":"","fields":[{"title":"one-time password","id":"otp","value":{"totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"}},
                                                    {"title":"recovery","id":"r","value":{"concealed":"abc-def"}}]}],
                  "passwordHistory":[{"value":"old","time":1650000000}]},
       "overview":{"title":"Example","url":"https://example.com","urls":[{"url":"https://example.com"},{"url":"https://alt.example.com"}],"tags":["web"]}}]}]}]}"#;

    #[test]
    fn parse_1pux() {
        let mut buf = Vec::new();
        {
            let mut z = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            z.start_file("export.data", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(DATA.as_bytes()).unwrap();
            z.finish().unwrap();
        }
        let r = import_1pux(&buf).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.username, "alice");
        assert_eq!(e.password, "pw1");
        assert_eq!(e.urls.len(), 2);
        assert!(e.totp.starts_with("otpauth://"));
        assert_eq!(e.field("recovery"), Some("abc-def"));
        assert_eq!(e.password_history[0].password, "old");
        assert_eq!(e.folder, "Private");
        assert!(e.favorite);
    }
}

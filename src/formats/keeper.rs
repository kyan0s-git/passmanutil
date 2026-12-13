//! Keeper exports.
//!
//! * CSV: no header row. Columns are
//!   `Folder, Title, Login, Password, Website Address, Notes, Shared Folder`
//!   followed by any number of `custom field name, custom field value` pairs.
//! * JSON: `{"records": [{"title","login","password","login_url","notes",
//!   "custom_fields": {...}, "folders": [{"folder": ...}]}]}`.

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use super::{ExportOptions, Imported, capabilities, notes_with_extras};
use crate::model::{Entry, EntryKind, Field};

fn is_totp_key(k: &str) -> bool {
    let l = k.to_ascii_lowercase();
    l.contains("onetimecode") || l.starts_with("tfc:") || l == "totp" || l.contains("2fa") || l == "$otp"
}

/// Strip Keeper's typed key prefixes: "$text:Label" -> "Label", "$oneTimeCode" -> "oneTimeCode".
fn clean_key(k: &str) -> String {
    let k = k.trim_start_matches('$');
    match k.split_once(':') {
        Some((_, label)) if !label.is_empty() => label.split(':').next().unwrap_or(label).to_string(),
        _ => k.to_string(),
    }
}

pub fn import_csv(text: &str) -> Result<Imported> {
    let mut rdr = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(text.as_bytes());
    let mut out = Imported::default();
    for (i, rec) in rdr.records().enumerate() {
        let rec = match rec {
            Ok(r) => r,
            Err(err) => {
                out.warnings.push(format!("row {}: unreadable record skipped ({err})", i + 1));
                continue;
            }
        };
        let g = |n: usize| rec.get(n).unwrap_or("").to_string();
        if i == 0 && g(1).eq_ignore_ascii_case("title") && g(3).eq_ignore_ascii_case("password") {
            continue; // someone added a header row
        }
        let mut e = Entry::new();
        e.folder = g(0);
        e.title = g(1);
        e.username = g(2);
        e.password = g(3);
        e.add_url(&g(4));
        e.notes = g(5);
        let shared = g(6);
        if !shared.is_empty() {
            e.add_field(Field::new("Keeper shared folder", shared, false));
        }
        let mut idx = 7;
        while idx < rec.len() {
            let k = g(idx);
            let v = g(idx + 1);
            idx += 2;
            if v.is_empty() {
                continue;
            }
            if is_totp_key(&k) && e.totp.is_empty() {
                e.totp = v;
            } else {
                let name = if k.is_empty() { "Field".to_string() } else { clean_key(&k) };
                let hidden = super::looks_secret(&name);
                e.add_field(Field::new(name, v, hidden));
            }
        }
        if e.password.is_empty() && e.username.is_empty() && e.urls.is_empty() && !e.notes.is_empty() {
            e.kind = EntryKind::Note;
        }
        out.entries.push(e);
    }
    Ok(out)
}

pub fn import_json(text: &str) -> Result<Imported> {
    let root: Value = serde_json::from_str(text).context("invalid Keeper JSON")?;
    let mut out = Imported::default();
    let recs = root.get("records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    for r in recs {
        let s = |k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut e = Entry::new();
        e.title = s("title");
        e.username = s("login");
        e.password = s("password");
        e.add_url(&s("login_url"));
        e.notes = s("notes");
        let ty = s("$type");
        if !ty.is_empty() {
            e.kind = match ty.as_str() {
                "login" => EntryKind::Login,
                "encryptedNotes" | "note" => EntryKind::Note,
                "bankCard" | "card" => EntryKind::Card,
                _ => EntryKind::Other,
            };
            if e.kind == EntryKind::Other {
                e.add_field(Field::new("Keeper type", ty.clone(), false));
            }
        }
        if let Some(folders) = r.get("folders").and_then(|v| v.as_array()) {
            for (n, f) in folders.iter().enumerate() {
                let path = [f.get("shared_folder"), f.get("folder")]
                    .iter()
                    .filter_map(|x| x.and_then(|v| v.as_str()))
                    .collect::<Vec<_>>()
                    .join("/");
                if n == 0 {
                    e.folder = path;
                } else if !path.is_empty() {
                    e.add_field(Field::new("Keeper folder", path, false));
                }
            }
        }
        if let Some(cf) = r.get("custom_fields").and_then(|v| v.as_object()) {
            for (k, v) in cf {
                // Typed Keeper card fields.
                if k.starts_with("$paymentCard")
                    && let Some(o) = v.as_object()
                {
                    let g = |n: &str| o.get(n).and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let (m, y) = super::csvfmt::parse_expiry(&g("cardExpirationDate"));
                    let c = e.card_mut();
                    c.number = g("cardNumber");
                    c.code = g("cardSecurityCode");
                    c.exp_month = m;
                    c.exp_year = y;
                    e.kind = EntryKind::Card;
                    continue;
                }
                if k.starts_with("$pinCode")
                    && e.kind == EntryKind::Card
                    && let Some(p) = v.as_str()
                {
                    e.card_mut().pin = p.to_string();
                    continue;
                }
                if (k.starts_with("$text:cardholderName") || k == "$name:cardholderName")
                    && let Some(p) = v.as_str()
                {
                    e.card_mut().holder = p.to_string();
                    continue;
                }
                let val = v.as_str().map(|x| x.to_string()).unwrap_or_else(|| v.to_string());
                if val.is_empty() {
                    continue;
                }
                if is_totp_key(k) && e.totp.is_empty() {
                    e.totp = val;
                } else {
                    let name = clean_key(k);
                    let hidden = super::looks_secret(&name) || k.starts_with("$secret");
                    e.add_field(Field::new(name, val, hidden));
                }
            }
        }
        out.entries.push(e);
    }
    Ok(out)
}

pub fn export_csv(entries: &[Entry], o: ExportOptions) -> Result<Vec<u8>> {
    let sup = capabilities(super::Format::KeeperCsv);
    let mut w = csv::WriterBuilder::new().flexible(true).from_writer(Vec::new());
    for e in entries {
        let mut row = vec![
            e.folder.clone(),
            e.label(),
            e.login_name().to_string(),
            e.password.clone(),
            e.primary_url().unwrap_or("").to_string(),
            notes_with_extras(e, &sup, o),
            String::new(),
        ];
        if !e.totp.is_empty() {
            row.push("TFC:Keeper".into());
            row.push(crate::totp::to_otpauth_uri(&e.totp, &e.label(), e.login_name()));
        }
        for f in &e.fields {
            row.push(f.name.clone());
            row.push(f.value.clone());
        }
        w.write_record(&row)?;
    }
    w.flush()?;
    w.into_inner().map_err(|e| anyhow::anyhow!("CSV writer error: {e}"))
}

pub fn export_json(entries: &[Entry], o: ExportOptions) -> Result<Vec<u8>> {
    let sup = capabilities(super::Format::KeeperJson);
    let records: Vec<Value> = entries
        .iter()
        .map(|e| {
            let mut cf = Map::new();
            if let (EntryKind::Card, Some(c)) = (e.kind, &e.card) {
                cf.insert(
                    "$paymentCard".into(),
                    json!({"cardNumber": c.number, "cardExpirationDate": format!("{}/{}", c.exp_month, c.exp_year), "cardSecurityCode": c.code}),
                );
                if !c.holder.is_empty() {
                    cf.insert("$text:cardholderName".into(), json!(c.holder));
                }
                if !c.pin.is_empty() {
                    cf.insert("$pinCode".into(), json!(c.pin));
                }
            }
            if !e.totp.is_empty() {
                cf.insert("$oneTimeCode".into(), json!(crate::totp::to_otpauth_uri(&e.totp, &e.label(), e.login_name())));
            }
            for f in &e.fields {
                let mut k = f.name.clone();
                let mut n = 2;
                while cf.contains_key(&k) {
                    k = format!("{} ({n})", f.name);
                    n += 1;
                }
                cf.insert(k, json!(f.value));
            }
            let mut m = Map::new();
            m.insert("title".into(), json!(e.label()));
            let ty = match e.kind {
                EntryKind::Card => "bankCard",
                EntryKind::Note if e.password.is_empty() => "encryptedNotes",
                _ if e.password.is_empty() && e.urls.is_empty() && e.kind != EntryKind::Login => "encryptedNotes",
                _ => "login",
            };
            m.insert("$type".into(), json!(ty));
            m.insert("login".into(), json!(e.login_name()));
            m.insert("password".into(), json!(e.password));
            m.insert("login_url".into(), json!(e.primary_url().unwrap_or("")));
            m.insert("notes".into(), json!(notes_with_extras(e, &sup, o)));
            m.insert("custom_fields".into(), Value::Object(cf));
            if !e.folder.is_empty() {
                m.insert("folders".into(), json!([{"folder": e.folder}]));
            }
            Value::Object(m)
        })
        .collect();
    Ok(serde_json::to_vec_pretty(&json!({ "shared_folders": [], "records": records }))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_roundtrip() {
        let csv = "Work,Example,alice,pw1,https://example.com,note,,Security Q,blue,TFC:Keeper,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n";
        let r = import_csv(csv).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.folder, "Work");
        assert_eq!(e.field("Security Q"), Some("blue"));
        assert!(e.totp.starts_with("otpauth://"));
        let data = export_csv(&r.entries, ExportOptions::default()).unwrap();
        let back = import_csv(std::str::from_utf8(&data).unwrap()).unwrap();
        assert_eq!(back.entries[0].password, "pw1");
        assert_eq!(back.entries[0].field("Security Q"), Some("blue"));
        assert_eq!(back.entries[0].totp, e.totp);
    }

    #[test]
    fn card_roundtrip() {
        let mut e = Entry::new_kind(EntryKind::Card);
        e.title = "Visa".into();
        {
            let c = e.card_mut();
            c.number = "4111111111111111".into();
            c.code = "123".into();
            c.exp_month = "12".into();
            c.exp_year = "2029".into();
            c.holder = "Ada".into();
            c.pin = "9999".into();
        }
        let data = export_json(&[e.clone()], ExportOptions::default()).unwrap();
        let back = import_json(std::str::from_utf8(&data).unwrap()).unwrap();
        assert_eq!(back.entries[0].kind, EntryKind::Card);
        assert_eq!(back.entries[0].card, e.card);
    }

    #[test]
    fn json_roundtrip() {
        let j = r#"{"records":[{"title":"Ex","login":"a","password":"p","login_url":"https://e.com","notes":"n","$type":"login","custom_fields":{"$oneTimeCode":"otpauth://totp/x?secret=AAAA","$text:Hint":"h"},"folders":[{"folder":"F"}]}]}"#;
        let r = import_json(j).unwrap();
        assert_eq!(r.entries[0].field("Hint"), Some("h"));
        assert_eq!(r.entries[0].folder, "F");
        let data = export_json(&r.entries, ExportOptions::default()).unwrap();
        let back = import_json(std::str::from_utf8(&data).unwrap()).unwrap();
        assert_eq!(back.entries[0].totp, r.entries[0].totp);
        assert_eq!(back.entries[0].field("Hint"), Some("h"));
    }
}

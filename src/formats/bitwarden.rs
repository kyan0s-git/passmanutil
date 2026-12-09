//! Bitwarden unencrypted JSON export (also produced by Vaultwarden).

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

use super::{ExportOptions, Imported, notes_with_extras, supports};
use crate::model::{Entry, EntryKind, Field};
use crate::util::parse_time;

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn flatten_into_fields(obj: &Value, prefix: &str, e: &mut Entry) {
    if let Some(m) = obj.as_object() {
        for (k, v) in m {
            let value = match v {
                Value::Null => continue,
                Value::String(x) if x.is_empty() => continue,
                Value::String(x) => x.clone(),
                other => other.to_string(),
            };
            let name = format!("{prefix}{k}");
            let hidden = super::looks_secret(k);
            e.add_field(Field::new(name, value, hidden));
        }
    }
}

pub fn import_json(text: &str) -> Result<Imported> {
    let root: Value = serde_json::from_str(text)?;
    if root.get("encrypted").and_then(|v| v.as_bool()).unwrap_or(false) {
        bail!("this Bitwarden export is encrypted; re-export it from Bitwarden as unencrypted JSON (or CSV), import it, then shred the export file");
    }
    let mut folders = HashMap::new();
    for f in root.get("folders").and_then(|v| v.as_array()).into_iter().flatten() {
        folders.insert(s(f, "id"), s(f, "name"));
    }
    let mut out = Imported::default();
    let items = root.get("items").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    for (i, it) in items.iter().enumerate() {
        let mut e = Entry::new();
        e.title = s(it, "name");
        e.notes = s(it, "notes");
        e.favorite = it.get("favorite").and_then(|v| v.as_bool()).unwrap_or(false);
        if let Some(fid) = it.get("folderId").and_then(|v| v.as_str()) {
            e.folder = folders.get(fid).cloned().unwrap_or_default();
        }
        e.created = parse_time(&s(it, "creationDate"));
        e.modified = parse_time(&s(it, "revisionDate"));
        if it.get("deletedDate").map(|v| !v.is_null()).unwrap_or(false) {
            e.archived = true;
            e.add_tag("bitwarden-trash");
        }
        let ty = it.get("type").and_then(|v| v.as_i64()).unwrap_or(1);
        e.kind = match ty {
            1 => EntryKind::Login,
            2 => EntryKind::Note,
            3 => EntryKind::Card,
            4 => EntryKind::Identity,
            _ => EntryKind::Other,
        };
        if let Some(login) = it.get("login") {
            e.username = s(login, "username");
            e.password = s(login, "password");
            e.totp = s(login, "totp");
            e.password_changed = parse_time(&s(login, "passwordRevisionDate"));
            for u in login.get("uris").and_then(|v| v.as_array()).into_iter().flatten() {
                e.add_url(&s(u, "uri"));
            }
            if let Some(fido) = login.get("fido2Credentials").and_then(|v| v.as_array()) {
                if !fido.is_empty() {
                    e.add_field(Field::new("Bitwarden passkeys (JSON)", Value::Array(fido.clone()).to_string(), true));
                }
            }
        }
        if let Some(card) = it.get("card") {
            flatten_into_fields(card, "card.", &mut e);
        }
        if let Some(id) = it.get("identity") {
            flatten_into_fields(id, "identity.", &mut e);
        }
        if let Some(k) = it.get("sshKey") {
            flatten_into_fields(k, "sshKey.", &mut e);
        }
        for f in it.get("fields").and_then(|v| v.as_array()).into_iter().flatten() {
            let ty = f.get("type").and_then(|v| v.as_i64()).unwrap_or(0);
            let value = match f.get("value") {
                Some(Value::String(x)) => x.clone(),
                Some(Value::Null) | None => String::new(),
                Some(o) => o.to_string(),
            };
            e.add_field(Field::new(s(f, "name"), value, ty == 1));
        }
        for h in it.get("passwordHistory").and_then(|v| v.as_array()).into_iter().flatten() {
            e.add_history(&s(h, "password"), parse_time(&s(h, "lastUsedDate")));
        }
        if e.is_empty() {
            out.warnings.push(format!("item {} is empty; skipped", i + 1));
            continue;
        }
        out.entries.push(e);
    }
    Ok(out)
}

pub fn export_json(entries: &[Entry], o: ExportOptions) -> Result<Vec<u8>> {
    let sup = supports(super::Format::BitwardenJson);
    let mut folder_ids: Vec<(String, String)> = Vec::new();
    for e in entries {
        if !e.folder.is_empty() && !folder_ids.iter().any(|(_, n)| n == &e.folder) {
            folder_ids.push((super::uuid4(), e.folder.clone()));
        }
    }
    let t = |x: Option<i64>| x.map(crate::util::fmt_time).map(Value::String).unwrap_or(Value::Null);
    let items: Vec<Value> = entries
        .iter()
        .map(|e| {
            let fid = folder_ids.iter().find(|(_, n)| n == &e.folder).map(|(i, _)| Value::String(i.clone())).unwrap_or(Value::Null);
            let notes = notes_with_extras(e, sup, o);
            let is_login = e.kind == EntryKind::Login || !e.password.is_empty() || !e.urls.is_empty();
            let mut m = Map::new();
            m.insert("id".into(), json!(super::uuid4()));
            m.insert("organizationId".into(), Value::Null);
            m.insert("folderId".into(), fid);
            m.insert("type".into(), json!(if is_login { 1 } else { 2 }));
            m.insert("reprompt".into(), json!(0));
            m.insert("name".into(), json!(e.label()));
            m.insert("notes".into(), if notes.is_empty() { Value::Null } else { json!(notes) });
            m.insert("favorite".into(), json!(e.favorite));
            m.insert(
                "fields".into(),
                Value::Array(
                    e.fields
                        .iter()
                        .map(|f| json!({"name": f.name, "value": f.value, "type": if f.hidden {1} else {0}, "linkedId": null}))
                        .collect(),
                ),
            );
            m.insert("creationDate".into(), t(e.created));
            m.insert("revisionDate".into(), t(e.modified));
            m.insert("collectionIds".into(), Value::Null);
            m.insert(
                "passwordHistory".into(),
                Value::Array(
                    e.password_history
                        .iter()
                        .map(|h| json!({"lastUsedDate": t(h.retired), "password": h.password}))
                        .collect(),
                ),
            );
            if is_login {
                m.insert(
                    "login".into(),
                    json!({
                        "uris": e.urls.iter().map(|u| json!({"match": null, "uri": u})).collect::<Vec<_>>(),
                        "username": e.login_name(),
                        "password": e.password,
                        "totp": if e.totp.is_empty() { Value::Null } else { json!(e.totp) },
                        "passwordRevisionDate": t(e.password_changed),
                    }),
                );
            } else {
                m.insert("secureNote".into(), json!({"type": 0}));
            }
            Value::Object(m)
        })
        .collect();
    let root = json!({
        "encrypted": false,
        "folders": folder_ids.iter().map(|(i, n)| json!({"id": i, "name": n})).collect::<Vec<_>>(),
        "items": items,
    });
    Ok(serde_json::to_vec_pretty(&root)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[
      {"id":"1","folderId":"f1","type":1,"name":"Example","notes":"n","favorite":true,
       "fields":[{"name":"PIN","value":"1234","type":1}],
       "login":{"uris":[{"uri":"https://a.com"},{"uri":"https://b.com"}],"username":"alice","password":"pw1","totp":"JBSWY3DPEHPK3PXP"},
       "passwordHistory":[{"lastUsedDate":"2023-11-14T22:13:20.000Z","password":"old1"}],
       "revisionDate":"2023-11-14T22:13:20.000Z","creationDate":"2023-01-01T00:00:00.000Z"},
      {"id":"2","type":3,"name":"Visa","card":{"cardholderName":"A","number":"4111111111111111","code":"123","brand":"Visa","expMonth":"1","expYear":"2030"}}]}"#;

    #[test]
    fn import() {
        let r = import_json(SAMPLE).unwrap();
        assert_eq!(r.entries.len(), 2);
        let e = &r.entries[0];
        assert_eq!(e.folder, "Work");
        assert_eq!(e.urls.len(), 2);
        assert_eq!(e.password_history[0].password, "old1");
        assert_eq!(e.modified, Some(1_700_000_000));
        let c = &r.entries[1];
        assert_eq!(c.kind, EntryKind::Card);
        assert_eq!(c.field("card.number"), Some("4111111111111111"));
    }

    #[test]
    fn encrypted_refused() {
        assert!(import_json(r#"{"encrypted":true,"items":[]}"#).is_err());
    }

    #[test]
    fn roundtrip() {
        let r = import_json(SAMPLE).unwrap();
        let data = export_json(&r.entries, ExportOptions::default()).unwrap();
        let back = import_json(std::str::from_utf8(&data).unwrap()).unwrap();
        assert_eq!(back.entries[0].password_history.len(), 1);
        assert_eq!(back.entries[0].folder, "Work");
        assert_eq!(back.entries[0].field("PIN"), Some("1234"));
        assert!(back.entries[1].field("card.number").is_some());
    }
}

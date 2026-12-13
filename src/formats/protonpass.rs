//! Proton Pass unencrypted JSON export (`data.json`, optionally inside a
//! `.zip`). Structure: `vaults.<id>.{name, items[]}`, where each item has
//! `data.{metadata, extraFields, type, content}`, `state` (1 active,
//! 2 trashed), `pinned`, `createTime` and `modifyTime`.

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

use super::{ExportOptions, Format, Imported, capabilities, notes_with_extras};
use crate::model::{Card, Entry, EntryKind, Field, FieldKind, Identity, Passkey};

pub const KEY_FORMAT: &str = "protonpass";
const MAX_DATA: u64 = 128 * 1024 * 1024;

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// Identity keys with a direct mapping onto our model.
const ID_MAP: &[(&str, &str)] = &[
    ("firstName", "first_name"),
    ("middleName", "middle_name"),
    ("lastName", "last_name"),
    ("email", "email"),
    ("phoneNumber", "phone"),
    ("organization", "company"),
    ("company", "company"),
    ("jobTitle", "job_title"),
    ("streetAddress", "address1"),
    ("floor", "address2"),
    ("city", "city"),
    ("stateOrProvince", "state"),
    ("zipOrPostalCode", "postal_code"),
    ("countryOrRegion", "country"),
    ("socialSecurityNumber", "ssn"),
    ("passportNumber", "passport_number"),
    ("licenseNumber", "license_number"),
    ("birthdate", "birth_date"),
    ("website", "website"),
];

fn id_slot<'a>(i: &'a mut Identity, name: &str) -> Option<&'a mut String> {
    Some(match name {
        "first_name" => &mut i.first_name,
        "middle_name" => &mut i.middle_name,
        "last_name" => &mut i.last_name,
        "email" => &mut i.email,
        "phone" => &mut i.phone,
        "company" => &mut i.company,
        "job_title" => &mut i.job_title,
        "address1" => &mut i.address1,
        "address2" => &mut i.address2,
        "city" => &mut i.city,
        "state" => &mut i.state,
        "postal_code" => &mut i.postal_code,
        "country" => &mut i.country,
        "ssn" => &mut i.ssn,
        "passport_number" => &mut i.passport_number,
        "license_number" => &mut i.license_number,
        "birth_date" => &mut i.birth_date,
        "website" => &mut i.website,
        _ => return None,
    })
}

fn parse_item(it: &Value, vault: &str) -> Option<Entry> {
    let data = it.get("data")?;
    let meta = data.get("metadata").cloned().unwrap_or(Value::Null);
    let content = data.get("content").cloned().unwrap_or(Value::Null);
    let ty = data.get("type").and_then(|v| v.as_str()).unwrap_or("login");
    let mut e = Entry::new();
    e.title = s(&meta, "name");
    e.notes = s(&meta, "note");
    e.folder = vault.to_string();
    e.favorite = it.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false);
    e.created = it.get("createTime").and_then(|v| v.as_i64());
    e.modified = it.get("modifyTime").and_then(|v| v.as_i64());
    if it.get("state").and_then(|v| v.as_i64()) == Some(2) {
        e.deleted = e.modified.or(Some(crate::util::now()));
    }
    match ty {
        "login" => {
            e.kind = EntryKind::Login;
            e.username = s(&content, "itemUsername");
            if e.username.is_empty() {
                e.username = s(&content, "username");
            }
            e.email = s(&content, "itemEmail");
            e.password = s(&content, "password");
            e.totp = s(&content, "totpUri");
            for u in content.get("urls").and_then(|v| v.as_array()).into_iter().flatten() {
                if let Some(u) = u.as_str() {
                    e.add_url(u);
                }
            }
            for p in content.get("passkeys").and_then(|v| v.as_array()).into_iter().flatten() {
                let known = [
                    "keyId",
                    "content",
                    "domain",
                    "rpId",
                    "rpName",
                    "userName",
                    "userDisplayName",
                    "userId",
                    "createTime",
                    "credentialId",
                    "userHandle",
                ];
                let mut pk = Passkey::default();
                pk.credential_id = s(p, "credentialId");
                pk.rp_id = s(p, "rpId");
                pk.rp_name = s(p, "rpName");
                pk.user_handle = s(p, "userHandle");
                if pk.user_handle.is_empty() {
                    pk.user_handle = s(p, "userId");
                }
                pk.user_name = s(p, "userName");
                pk.user_display_name = s(p, "userDisplayName");
                pk.key_value = s(p, "content");
                pk.created = p.get("createTime").and_then(|v| v.as_i64());
                if !pk.key_value.is_empty() {
                    pk.key_format = KEY_FORMAT.into();
                }
                for k in ["keyId", "domain"] {
                    let v = s(p, k);
                    if !v.is_empty() {
                        pk.extra.push(Field::new(k, v, false));
                    }
                }
                if let Some(m) = p.as_object() {
                    for (k, v) in m {
                        if !known.contains(&k.as_str()) && !v.is_null() {
                            pk.extra.push(Field::new(
                                k.clone(),
                                v.as_str().map(|x| x.to_string()).unwrap_or_else(|| v.to_string()),
                                false,
                            ));
                        }
                    }
                }
                e.add_passkey(pk);
            }
        }
        "note" => e.kind = EntryKind::Note,
        "creditCard" => {
            e.kind = EntryKind::Card;
            let (m, y) = super::csvfmt::parse_expiry(&s(&content, "expirationDate"));
            e.card = Some(Card {
                holder: s(&content, "cardholderName"),
                brand: s(&content, "cardType"),
                number: s(&content, "number"),
                exp_month: m,
                exp_year: y,
                code: s(&content, "verificationNumber"),
                pin: s(&content, "pin"),
            });
        }
        "identity" => {
            e.kind = EntryKind::Identity;
            let mut id = Identity::default();
            let full = s(&content, "fullName");
            if let Some(map) = content.as_object() {
                for (k, v) in map {
                    let val = match v {
                        Value::String(x) if !x.is_empty() => x.clone(),
                        Value::Array(a) if !a.is_empty() => v.to_string(),
                        _ => continue,
                    };
                    if k == "fullName" {
                        continue;
                    }
                    match ID_MAP.iter().find(|(pk, _)| pk == k).and_then(|(_, ours)| id_slot(&mut id, ours)) {
                        Some(slot) if slot.is_empty() => *slot = val,
                        _ => e.add_field(Field::new(k.clone(), val, super::looks_secret(k))),
                    }
                }
            }
            if id.first_name.is_empty() && id.last_name.is_empty() && !full.is_empty() {
                id.set_full_name(&full);
            }
            e.identity = Some(id);
        }
        "alias" => {
            e.kind = EntryKind::Other;
            let alias = it.get("aliasEmail").and_then(|v| v.as_str()).unwrap_or("");
            if !alias.is_empty() {
                e.email = alias.to_string();
            }
            e.add_field(Field::new("Proton type", "alias", false));
        }
        other => {
            e.kind = EntryKind::Other;
            e.add_field(Field::new("Proton type", other, false));
            if let Some(map) = content.as_object() {
                for (k, v) in map {
                    let val = v.as_str().map(|x| x.to_string()).unwrap_or_else(|| v.to_string());
                    if !val.is_empty() && val != "null" {
                        e.add_field(Field::new(k.clone(), val, super::looks_secret(k)));
                    }
                }
            }
        }
    }
    for f in data.get("extraFields").and_then(|v| v.as_array()).into_iter().flatten() {
        let name = s(f, "fieldName");
        let val = f.get("data").map(|d| s(d, "content")).unwrap_or_default();
        let kind = match s(f, "type").as_str() {
            "hidden" => FieldKind::Hidden,
            "totp" => FieldKind::Totp,
            "timestamp" => FieldKind::Date,
            _ => FieldKind::Text,
        };
        if kind == FieldKind::Totp && e.totp.is_empty() {
            e.totp = val;
        } else {
            e.add_field(Field::typed(name, val, kind));
        }
    }
    Some(e)
}

pub fn import(bytes: &[u8]) -> Result<Imported> {
    let raw = if bytes.starts_with(b"PK") {
        super::read_zip_entry(bytes, |n| n.ends_with("data.json"), MAX_DATA)?
    } else {
        bytes.to_vec()
    };
    let text = crate::storage::decode_text(&raw)?;
    let root: Value = serde_json::from_str(&text).context("invalid Proton Pass JSON")?;
    if root.get("encrypted").and_then(|v| v.as_bool()).unwrap_or(false) {
        bail!("this Proton Pass export is PGP-encrypted; export again without encryption, import it, then shred it");
    }
    let mut out = Imported::default();
    let vaults = root.get("vaults").and_then(|v| v.as_object()).context("Proton Pass export has no 'vaults'")?;
    for (_, vault) in vaults {
        let vname = s(vault, "name");
        for it in vault.get("items").and_then(|v| v.as_array()).into_iter().flatten() {
            match parse_item(it, &vname) {
                Some(e) => out.entries.push(e),
                None => out.warnings.push("an item without data was skipped".into()),
            }
        }
    }
    Ok(out)
}

pub fn export(entries: &[Entry], o: ExportOptions) -> Result<Vec<u8>> {
    let caps = capabilities(Format::ProtonPassJson);
    let mut vaults: Vec<(String, Vec<Value>)> = Vec::new();
    for e in entries {
        let vname = if e.folder.is_empty() { "Personal".to_string() } else { e.folder.clone() };
        let mut notes = notes_with_extras(e, &caps, o);
        let extra: Vec<Value> = e
            .fields
            .iter()
            .map(|f| {
                let ty = match f.kind {
                    FieldKind::Totp => "totp",
                    FieldKind::Date => "timestamp",
                    _ if f.hidden => "hidden",
                    _ => "text",
                };
                json!({"fieldName": f.name, "type": ty, "data": {"content": f.value}})
            })
            .collect();
        let (ty, content) = match e.kind {
            EntryKind::Card => {
                let c = e.card.clone().unwrap_or_default();
                let exp =
                    if c.exp_year.is_empty() { String::new() } else { format!("{}-{:0>2}", c.exp_year, c.exp_month) };
                (
                    "creditCard",
                    json!({"cardholderName": c.holder, "cardType": 0, "number": c.number, "verificationNumber": c.code, "expirationDate": exp, "pin": c.pin}),
                )
            }
            EntryKind::Identity => {
                let i = e.identity.clone().unwrap_or_default();
                let mut m = Map::new();
                m.insert("fullName".into(), json!(i.full_name()));
                let mut tmp = i.clone();
                for (pk, ours) in ID_MAP {
                    if m.contains_key(*pk) {
                        continue;
                    }
                    if let Some(v) = id_slot(&mut tmp, ours) {
                        m.insert((*pk).into(), json!(v.clone()));
                    }
                }
                for (k, v) in [
                    ("address2", &i.address2),
                    ("address3", &i.address3),
                    ("title", &i.title),
                    ("username", &i.username),
                ] {
                    if !v.is_empty() {
                        crate::util::append_paragraph(&mut notes, &format!("{k}: {v}"));
                    }
                }
                ("identity", Value::Object(m))
            }
            EntryKind::Note | EntryKind::SshKey if e.password.is_empty() && e.urls.is_empty() => ("note", json!({})),
            _ => (
                "login",
                json!({
                    "itemEmail": e.email,
                    "itemUsername": e.username,
                    "password": e.password,
                    "urls": e.urls,
                    "totpUri": crate::totp::to_otpauth_uri(&e.totp, &e.label(), e.login_name()),
                    "passkeys": e.passkeys.iter().map(|p| {
                        let carry = p.key_format == KEY_FORMAT;
                        let extra = |k: &str| p.extra.iter().find(|f| f.name == k).map(|f| f.value.clone()).unwrap_or_default();
                        let content = if carry { p.key_value.clone() } else { String::new() };
                        let domain = match extra("domain") { d if d.is_empty() => p.rp_id.clone(), d => d };
                        json!({
                            "keyId": extra("keyId"), "content": content,
                            "domain": domain,
                            "rpId": p.rp_id, "rpName": p.rp_name, "userName": p.user_name, "userDisplayName": p.user_display_name,
                            "userId": p.user_handle, "createTime": p.created, "note": "", "credentialId": p.credential_id, "userHandle": p.user_handle,
                        })
                    }).collect::<Vec<_>>(),
                }),
            ),
        };
        let item = json!({
            "itemId": super::uuid4(),
            "shareId": "",
            "data": {
                "metadata": {"name": e.label(), "note": notes, "itemUuid": super::uuid4()},
                "extraFields": extra,
                "type": ty,
                "content": content,
            },
            "state": if e.is_trashed() { 2 } else { 1 },
            "aliasEmail": null,
            "contentFormatVersion": 1,
            "createTime": e.created,
            "modifyTime": e.modified,
            "pinned": e.favorite,
        });
        match vaults.iter_mut().find(|(n, _)| *n == vname) {
            Some((_, items)) => items.push(item),
            None => vaults.push((vname, vec![item])),
        }
    }
    let mut vm = Map::new();
    for (name, items) in vaults {
        vm.insert(
            super::uuid4(),
            json!({"name": name, "description": "", "display": {"color": 0, "icon": 0}, "items": items}),
        );
    }
    Ok(serde_json::to_vec_pretty(&json!({"version": "1.0.0", "userId": "", "encrypted": false, "vaults": vm}))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{"version":"1.20.0","userId":"u","encrypted":false,"vaults":{"s1":{"name":"Personal","description":"","items":[
      {"itemId":"i1","shareId":"s1","state":1,"pinned":true,"createTime":1700000000,"modifyTime":1700000001,
       "data":{"metadata":{"name":"Example","note":"n","itemUuid":"x"},"type":"login",
               "extraFields":[{"fieldName":"Recovery","type":"hidden","data":{"content":"abc"}}],
               "content":{"itemEmail":"a@x.org","itemUsername":"alice","password":"pw1","urls":["https://example.com"],"totpUri":"",
                          "passkeys":[{"keyId":"k1","content":"UFJJVkFURQ==","domain":"example.com","rpId":"example.com","rpName":"Ex","userName":"alice","userDisplayName":"Alice","userId":"dWlk","createTime":1700000000,"note":"","credentialId":"Y3JlZA","userHandle":"dWlk"}]}}},
      {"itemId":"i2","state":2,"data":{"metadata":{"name":"Card","note":""},"type":"creditCard","extraFields":[],
               "content":{"cardholderName":"Ada","cardType":0,"number":"4111111111111111","verificationNumber":"123","expirationDate":"2029-12","pin":"9999"}}},
      {"itemId":"i3","state":1,"data":{"metadata":{"name":"Me","note":""},"type":"identity","extraFields":[],
               "content":{"fullName":"Ada Lovelace","email":"ada@x.org","city":"London","xHandle":"@ada"}}}]}}}"#;

    #[test]
    fn import_export_roundtrip() {
        let r = import(SAMPLE.as_bytes()).unwrap();
        assert_eq!(r.entries.len(), 3);
        let l = &r.entries[0];
        assert_eq!(l.email, "a@x.org");
        assert!(l.favorite);
        assert_eq!(l.passkeys[0].key_format, KEY_FORMAT);
        assert_eq!(l.field("Recovery"), Some("abc"));
        let c = &r.entries[1];
        assert!(c.is_trashed());
        assert_eq!(c.card.as_ref().unwrap().exp_month, "12");
        let i = &r.entries[2];
        assert_eq!(i.identity.as_ref().unwrap().last_name, "Lovelace");
        assert_eq!(i.field("xHandle"), Some("@ada"));

        let data = export(&r.entries, ExportOptions { include_trash: true, ..Default::default() }).unwrap();
        let back = import(&data).unwrap();
        assert_eq!(back.entries.len(), 3);
        let find = |t: &str| back.entries.iter().find(|e| e.title == t).unwrap();
        assert_eq!(find("Example").passkeys, l.passkeys);
        assert_eq!(find("Card").card, c.card);
        assert!(find("Card").is_trashed());
        assert_eq!(find("Me").identity.as_ref().unwrap().city, "London");
        assert_eq!(find("Example").field("Recovery"), Some("abc"));
    }
}

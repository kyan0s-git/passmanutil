//! Bitwarden unencrypted JSON export (also produced by Vaultwarden).
//!
//! This is the richest common format: logins (with passkeys including their
//! private keys), secure notes, cards, identities, SSH keys, custom fields,
//! password history, folders, favourites and re-prompt.

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

use super::{ExportOptions, Format, Imported, capabilities, notes_with_extras};
use crate::model::{Card, Entry, EntryKind, Field, FieldKind, Identity, Passkey, SshKey};
use crate::util::parse_time;

pub const KEY_FORMAT: &str = "pkcs8-b64";

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn opt(x: &str) -> Value {
    if x.is_empty() { Value::Null } else { json!(x) }
}

fn parse_passkey(p: &Value) -> Passkey {
    let known = [
        "credentialId",
        "keyType",
        "keyAlgorithm",
        "keyCurve",
        "keyValue",
        "rpId",
        "rpName",
        "userHandle",
        "userName",
        "userDisplayName",
        "counter",
        "discoverable",
        "creationDate",
    ];
    let mut pk = Passkey {
        credential_id: s(p, "credentialId"),
        rp_id: s(p, "rpId"),
        rp_name: s(p, "rpName"),
        user_handle: s(p, "userHandle"),
        user_name: s(p, "userName"),
        user_display_name: s(p, "userDisplayName"),
        key_value: s(p, "keyValue"),
        key_format: String::new(),
        key_type: s(p, "keyType"),
        key_algorithm: s(p, "keyAlgorithm"),
        key_curve: s(p, "keyCurve"),
        counter: s(p, "counter"),
        discoverable: match s(p, "discoverable").as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        created: parse_time(&s(p, "creationDate")),
        extra: Vec::new(),
    };
    if !pk.key_value.is_empty() {
        pk.key_format = KEY_FORMAT.into();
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
    pk
}

pub fn import_json(text: &str) -> Result<Imported> {
    let root: Value = serde_json::from_str(text)?;
    if root.get("encrypted").and_then(|v| v.as_bool()).unwrap_or(false) {
        bail!(
            "this Bitwarden export is encrypted; re-export it from Bitwarden as unencrypted JSON (or CSV), import it, then shred the export file"
        );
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
        e.reprompt = it.get("reprompt").and_then(|v| v.as_i64()).unwrap_or(0) == 1;
        if let Some(fid) = it.get("folderId").and_then(|v| v.as_str()) {
            e.folder = folders.get(fid).cloned().unwrap_or_default();
        }
        e.created = parse_time(&s(it, "creationDate"));
        e.modified = parse_time(&s(it, "revisionDate"));
        e.deleted = parse_time(&s(it, "deletedDate"));
        e.kind = match it.get("type").and_then(|v| v.as_i64()).unwrap_or(1) {
            1 => EntryKind::Login,
            2 => EntryKind::Note,
            3 => EntryKind::Card,
            4 => EntryKind::Identity,
            5 => EntryKind::SshKey,
            _ => EntryKind::Other,
        };
        if let Some(login) = it.get("login").filter(|v| v.is_object()) {
            e.username = s(login, "username");
            e.password = s(login, "password");
            e.totp = s(login, "totp");
            e.password_changed = parse_time(&s(login, "passwordRevisionDate"));
            for u in login.get("uris").and_then(|v| v.as_array()).into_iter().flatten() {
                e.add_url(&s(u, "uri"));
            }
            for p in login.get("fido2Credentials").and_then(|v| v.as_array()).into_iter().flatten() {
                e.add_passkey(parse_passkey(p));
            }
        }
        if let Some(c) = it.get("card").filter(|v| v.is_object()) {
            e.card = Some(Card {
                holder: s(c, "cardholderName"),
                brand: s(c, "brand"),
                number: s(c, "number"),
                exp_month: s(c, "expMonth"),
                exp_year: s(c, "expYear"),
                code: s(c, "code"),
                pin: String::new(),
            });
        }
        if let Some(x) = it.get("identity").filter(|v| v.is_object()) {
            e.identity = Some(Identity {
                title: s(x, "title"),
                first_name: s(x, "firstName"),
                middle_name: s(x, "middleName"),
                last_name: s(x, "lastName"),
                company: s(x, "company"),
                job_title: String::new(),
                email: s(x, "email"),
                phone: s(x, "phone"),
                address1: s(x, "address1"),
                address2: s(x, "address2"),
                address3: s(x, "address3"),
                city: s(x, "city"),
                state: s(x, "state"),
                postal_code: s(x, "postalCode"),
                country: s(x, "country"),
                ssn: s(x, "ssn"),
                passport_number: s(x, "passportNumber"),
                license_number: s(x, "licenseNumber"),
                username: s(x, "username"),
                birth_date: String::new(),
                website: String::new(),
            });
        }
        if let Some(k) = it.get("sshKey").filter(|v| v.is_object()) {
            e.ssh_key = Some(SshKey {
                private_key: s(k, "privateKey"),
                public_key: s(k, "publicKey"),
                fingerprint: s(k, "keyFingerprint"),
            });
        }
        for f in it.get("fields").and_then(|v| v.as_array()).into_iter().flatten() {
            let ty = f.get("type").and_then(|v| v.as_i64()).unwrap_or(0);
            let value = match f.get("value") {
                Some(Value::String(x)) => x.clone(),
                Some(Value::Null) | None => String::new(),
                Some(o) => o.to_string(),
            };
            let kind = match ty {
                1 => FieldKind::Hidden,
                2 => FieldKind::Boolean,
                _ => FieldKind::Text,
            };
            let mut field = Field::typed(s(f, "name"), value, kind);
            if ty == 3 {
                field.name = format!("{} (linked {})", field.name, s(f, "linkedId"));
            }
            e.add_field(field);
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

fn passkey_json(p: &Passkey, carry_key: bool, t: &dyn Fn(Option<i64>) -> Value) -> Value {
    json!({
        "credentialId": p.credential_id,
        "keyType": if p.key_type.is_empty() { "public-key" } else { &p.key_type },
        "keyAlgorithm": if p.key_algorithm.is_empty() { "ECDSA" } else { &p.key_algorithm },
        "keyCurve": if p.key_curve.is_empty() { "P-256" } else { &p.key_curve },
        "keyValue": if carry_key { p.key_value.as_str() } else { "" },
        "rpId": p.rp_id,
        "userHandle": p.user_handle,
        "userName": p.user_name,
        "counter": if p.counter.is_empty() { "0" } else { &p.counter },
        "rpName": p.rp_name,
        "userDisplayName": p.user_display_name,
        "discoverable": p.discoverable.unwrap_or(true).to_string(),
        "creationDate": t(p.created),
    })
}

pub fn export_json(entries: &[Entry], o: ExportOptions) -> Result<Vec<u8>> {
    let caps = capabilities(Format::BitwardenJson);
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
            let fid = folder_ids
                .iter()
                .find(|(_, n)| n == &e.folder)
                .map(|(i, _)| Value::String(i.clone()))
                .unwrap_or(Value::Null);
            let mut notes = notes_with_extras(e, &caps, o);
            // Passkeys whose key Bitwarden cannot import: keep their metadata.
            for p in e.passkeys.iter().filter(|p| p.has_private_key() && p.key_format != KEY_FORMAT) {
                crate::util::append_paragraph(
                    &mut notes,
                    &format!("Passkey for {} / {} was exported without its private key ({} encoding is not importable by Bitwarden)", p.rp_id, p.user_name, p.key_format),
                );
            }
            let ty = match e.kind {
                EntryKind::Note if e.password.is_empty() && e.urls.is_empty() => 2,
                EntryKind::Card => 3,
                EntryKind::Identity => 4,
                EntryKind::SshKey => 5,
                EntryKind::Note => 1,
                _ => 1,
            };
            let mut m = Map::new();
            m.insert("id".into(), json!(super::uuid4()));
            m.insert("organizationId".into(), Value::Null);
            m.insert("folderId".into(), fid);
            m.insert("type".into(), json!(ty));
            m.insert("reprompt".into(), json!(if e.reprompt { 1 } else { 0 }));
            m.insert("name".into(), json!(e.label()));
            m.insert("notes".into(), opt(&notes));
            m.insert("favorite".into(), json!(e.favorite));
            m.insert(
                "fields".into(),
                Value::Array(
                    e.fields
                        .iter()
                        .map(|f| {
                            let ty = match f.kind {
                                FieldKind::Boolean => 2,
                                _ if f.hidden => 1,
                                _ => 0,
                            };
                            json!({"name": f.name, "value": f.value, "type": ty, "linkedId": null})
                        })
                        .collect(),
                ),
            );
            m.insert("creationDate".into(), t(e.created));
            m.insert("revisionDate".into(), t(e.modified));
            m.insert("deletedDate".into(), t(e.deleted));
            m.insert("collectionIds".into(), Value::Null);
            m.insert(
                "passwordHistory".into(),
                Value::Array(e.password_history.iter().map(|h| json!({"lastUsedDate": t(h.retired), "password": h.password})).collect()),
            );
            match ty {
                1 => {
                    m.insert(
                        "login".into(),
                        json!({
                            "uris": e.urls.iter().map(|u| json!({"match": null, "uri": u})).collect::<Vec<_>>(),
                            "username": opt(e.login_name()),
                            "password": opt(&e.password),
                            "totp": opt(&e.totp),
                            "passwordRevisionDate": t(e.password_changed),
                            "fido2Credentials": e.passkeys.iter().map(|p| passkey_json(p, p.key_format == KEY_FORMAT, &t)).collect::<Vec<_>>(),
                        }),
                    );
                }
                2 => {
                    m.insert("secureNote".into(), json!({"type": 0}));
                }
                3 => {
                    let c = e.card.clone().unwrap_or_default();
                    m.insert(
                        "card".into(),
                        json!({"cardholderName": opt(&c.holder), "brand": opt(&c.brand), "number": opt(&c.number), "expMonth": opt(c.exp_month.trim_start_matches('0')), "expYear": opt(&c.exp_year), "code": opt(&c.code)}),
                    );
                    if !c.pin.is_empty()
                        && let Some(Value::Array(f)) = m.get_mut("fields") {
                            f.push(json!({"name": "PIN", "value": c.pin, "type": 1, "linkedId": null}));
                        }
                }
                4 => {
                    let i = e.identity.clone().unwrap_or_default();
                    m.insert(
                        "identity".into(),
                        json!({
                            "title": opt(&i.title), "firstName": opt(&i.first_name), "middleName": opt(&i.middle_name), "lastName": opt(&i.last_name),
                            "address1": opt(&i.address1), "address2": opt(&i.address2), "address3": opt(&i.address3), "city": opt(&i.city),
                            "state": opt(&i.state), "postalCode": opt(&i.postal_code), "country": opt(&i.country), "company": opt(&i.company),
                            "email": opt(&i.email), "phone": opt(&i.phone), "ssn": opt(&i.ssn), "username": opt(&i.username),
                            "passportNumber": opt(&i.passport_number), "licenseNumber": opt(&i.license_number),
                        }),
                    );
                    let mut extra = Vec::new();
                    for (k, v) in [("Job title", &i.job_title), ("Birth date", &i.birth_date), ("Website", &i.website)] {
                        if !v.is_empty() {
                            extra.push(json!({"name": k, "value": v, "type": 0, "linkedId": null}));
                        }
                    }
                    if let Some(Value::Array(f)) = m.get_mut("fields") {
                        f.extend(extra);
                    }
                }
                5 => {
                    let k = e.ssh_key.clone().unwrap_or_default();
                    m.insert("sshKey".into(), json!({"privateKey": k.private_key, "publicKey": k.public_key, "keyFingerprint": k.fingerprint}));
                }
                _ => {}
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

    pub const SAMPLE: &str = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[
      {"id":"1","folderId":"f1","type":1,"name":"Example","notes":"n","favorite":true,"reprompt":1,
       "fields":[{"name":"PIN","value":"1234","type":1},{"name":"Flag","value":"true","type":2}],
       "login":{"uris":[{"uri":"https://a.com"},{"uri":"https://b.com"}],"username":"alice","password":"pw1","totp":"JBSWY3DPEHPK3PXP",
         "fido2Credentials":[{"credentialId":"cred-1","keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"MIGHAgEAMBMG","rpId":"a.com","userHandle":"dXNlcg","userName":"alice","counter":"0","rpName":"A","userDisplayName":"Alice","discoverable":"true","creationDate":"2024-01-01T00:00:00.000Z"}]},
       "passwordHistory":[{"lastUsedDate":"2023-11-14T22:13:20.000Z","password":"old1"}],
       "revisionDate":"2023-11-14T22:13:20.000Z","creationDate":"2023-01-01T00:00:00.000Z"},
      {"id":"2","type":3,"name":"Visa","card":{"cardholderName":"A","number":"4111111111111111","code":"123","brand":"Visa","expMonth":"1","expYear":"2030"}},
      {"id":"3","type":4,"name":"Me","identity":{"firstName":"Ada","lastName":"Lovelace","email":"ada@x.org","ssn":"123-45-6789","city":"London"}},
      {"id":"4","type":5,"name":"Server","sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----","publicKey":"ssh-ed25519 AAAA","keyFingerprint":"SHA256:abc"}},
      {"id":"5","type":2,"name":"Wifi","notes":"pw: x","secureNote":{"type":0},"deletedDate":"2024-01-01T00:00:00.000Z"}]}"#;

    #[test]
    fn import() {
        let r = import_json(SAMPLE).unwrap();
        assert_eq!(r.entries.len(), 5);
        let e = &r.entries[0];
        assert_eq!(e.folder, "Work");
        assert!(e.reprompt);
        assert_eq!(e.urls.len(), 2);
        assert_eq!(e.password_history[0].password, "old1");
        assert_eq!(e.passkeys[0].key_value, "MIGHAgEAMBMG");
        assert_eq!(e.passkeys[0].key_format, KEY_FORMAT);
        assert_eq!(e.fields[1].kind, FieldKind::Boolean);
        assert_eq!(r.entries[1].card.as_ref().unwrap().number, "4111111111111111");
        assert_eq!(r.entries[2].identity.as_ref().unwrap().ssn, "123-45-6789");
        assert_eq!(r.entries[3].kind, EntryKind::SshKey);
        assert!(r.entries[4].is_trashed());
    }

    #[test]
    fn encrypted_refused() {
        assert!(import_json(r#"{"encrypted":true,"items":[]}"#).is_err());
    }

    #[test]
    fn lossless_roundtrip() {
        let r = import_json(SAMPLE).unwrap();
        let o = ExportOptions { include_trash: true, ..Default::default() };
        let data = export_json(&r.entries, o).unwrap();
        let back = import_json(std::str::from_utf8(&data).unwrap()).unwrap();
        assert_eq!(back.entries.len(), 5);
        for (a, b) in r.entries.iter().zip(back.entries.iter()) {
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.password, b.password);
            assert_eq!(a.passkeys, b.passkeys);
            assert_eq!(a.card, b.card);
            assert_eq!(a.identity, b.identity);
            assert_eq!(a.ssh_key, b.ssh_key);
            assert_eq!(a.password_history, b.password_history);
            assert_eq!(a.fields, b.fields);
            assert_eq!(a.reprompt, b.reprompt);
            assert_eq!(a.deleted.is_some(), b.deleted.is_some());
        }
    }
}

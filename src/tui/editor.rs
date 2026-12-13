//! Building edit forms for every item kind and applying them back.

use super::form::{Form, FormField, Input, yn};
use crate::model::{Entry, EntryKind, Field, FieldKind};

/// Custom fields are edited as lines of `name: value`; a leading `*` marks a
/// hidden (secret) field.
fn fields_to_text(fields: &[Field]) -> String {
    fields
        .iter()
        .map(|f| format!("{}{}: {}", if f.hidden { "*" } else { "" }, f.name, f.value.replace('\n', "\\n")))
        .collect::<Vec<_>>()
        .join("\n")
}

fn text_to_fields(text: &str, old: &[Field]) -> Vec<Field> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let (hidden, rest) = match line.strip_prefix('*') {
            Some(r) => (true, r),
            None => (false, line),
        };
        let (name, value) = match rest.split_once(':') {
            Some((n, v)) => (n.trim(), v.strip_prefix(' ').unwrap_or(v)),
            None => (rest.trim(), ""),
        };
        let value = value.replace("\\n", "\n");
        // Keep the original field type when name and visibility are unchanged.
        let kind = old.iter().find(|f| f.name == name).map(|f| f.kind).unwrap_or(if hidden {
            FieldKind::Hidden
        } else {
            FieldKind::Text
        });
        let mut f = Field::typed(name, value, kind);
        f.hidden = hidden;
        out.push(f);
    }
    out
}

fn t(key: &'static str, label: &str, v: &str) -> FormField {
    FormField::new(key, label, v, Input::Text)
}
fn s(key: &'static str, label: &str, v: &str) -> FormField {
    FormField::new(key, label, v, Input::Secret)
}

pub fn entry_form(e: &Entry, is_new: bool) -> Form {
    let mut f: Vec<FormField> =
        vec![FormField::new("_kind", "Type", e.kind.display(), Input::Info), t("title", "Title", &e.title)];
    match e.kind {
        EntryKind::Login | EntryKind::Other => {
            f.push(t("username", "Username", &e.username));
            f.push(t("email", "Email", &e.email));
            f.push(s("password", "Password", &e.password).help("Ctrl-G generates a strong password"));
            f.push(FormField::new("urls", "URLs (one per line)", e.urls.join("\n"), Input::Multi));
            f.push(s("totp", "TOTP secret / otpauth URI", &e.totp));
        }
        EntryKind::Card => {
            let c = e.card.clone().unwrap_or_default();
            f.push(t("holder", "Cardholder", &c.holder));
            f.push(t("brand", "Brand", &c.brand));
            f.push(s("number", "Number", &c.number));
            f.push(t("exp_month", "Expiry month (MM)", &c.exp_month));
            f.push(t("exp_year", "Expiry year (YYYY)", &c.exp_year));
            f.push(s("code", "Security code", &c.code));
            f.push(s("pin", "PIN", &c.pin));
        }
        EntryKind::Identity => {
            let i = e.identity.clone().unwrap_or_default();
            for (k, l, v, secret) in [
                ("id_title", "Title (Mr/Ms/Dr)", &i.title, false),
                ("first_name", "First name", &i.first_name, false),
                ("middle_name", "Middle name", &i.middle_name, false),
                ("last_name", "Last name", &i.last_name, false),
                ("company", "Company", &i.company, false),
                ("job_title", "Job title", &i.job_title, false),
                ("id_email", "Email", &i.email, false),
                ("phone", "Phone", &i.phone, false),
                ("address1", "Address", &i.address1, false),
                ("address2", "Address 2", &i.address2, false),
                ("address3", "Address 3", &i.address3, false),
                ("city", "City", &i.city, false),
                ("state", "State / region", &i.state, false),
                ("postal_code", "Postal code", &i.postal_code, false),
                ("country", "Country", &i.country, false),
                ("ssn", "SSN / national ID", &i.ssn, true),
                ("passport", "Passport number", &i.passport_number, true),
                ("license", "License number", &i.license_number, true),
                ("id_username", "Username", &i.username, false),
                ("birth_date", "Birth date", &i.birth_date, false),
                ("website", "Website", &i.website, false),
            ] {
                f.push(if secret { s(k, l, v) } else { t(k, l, v) });
            }
        }
        EntryKind::SshKey => {
            let k = e.ssh_key.clone().unwrap_or_default();
            f.push(FormField::new("private_key", "Private key", k.private_key.clone(), Input::MultiSecret));
            f.push(t("public_key", "Public key", &k.public_key));
            f.push(t("fingerprint", "Fingerprint", &k.fingerprint));
        }
        EntryKind::Note => {}
    }
    f.push(FormField::new("notes", "Notes", e.notes.clone(), Input::Multi));
    f.push(t("folder", "Folder", &e.folder));
    f.push(t("tags", "Tags (comma separated)", &e.tags.join(", ")));
    f.push(
        FormField::new("fields", "Custom fields", fields_to_text(&e.fields), Input::Multi)
            .help("one per line as `name: value`; prefix with * for a hidden field"),
    );
    f.push(FormField::new("favorite", "Favorite", yn(e.favorite), Input::Bool));
    f.push(
        FormField::new("reprompt", "Re-ask master password", yn(e.reprompt), Input::Bool)
            .help("require the master password before revealing or copying"),
    );
    if !e.passkeys.is_empty() {
        f.push(FormField::new(
            "_pk",
            "Passkeys",
            format!("{} stored (kept as-is; delete the item to remove)", e.passkeys.len()),
            Input::Info,
        ));
    }
    let title = if is_new { format!("New {}", e.kind.display()) } else { format!("Edit {}", e.kind.display()) };
    Form::new(title, f).submit_label("save")
}

/// Apply the form to the entry. Returns an error message if validation fails.
pub fn apply_form(form: &Form, e: &mut Entry) -> Result<(), String> {
    let now = crate::util::now();
    let title = form.get("title").trim().to_string();
    match e.kind {
        EntryKind::Login | EntryKind::Other => {
            e.username = form.get("username").trim().to_string();
            e.email = form.get("email").trim().to_string();
            let pw = form.get("password");
            if pw != e.password {
                if !e.password.is_empty() {
                    let old = std::mem::take(&mut e.password);
                    e.add_history(&old, Some(now));
                }
                e.password = pw.to_string();
                e.password_changed = Some(now);
            }
            e.urls.clear();
            for u in form.get("urls").lines() {
                e.add_url(u.trim());
            }
            let totp = form.get("totp").trim();
            if !totp.is_empty() {
                crate::totp::parse(totp).map_err(|err| format!("TOTP: {err}"))?;
            }
            e.totp = totp.to_string();
        }
        EntryKind::Card => {
            let c = e.card_mut();
            c.holder = form.get("holder").trim().into();
            c.brand = form.get("brand").trim().into();
            c.number = form.get("number").trim().into();
            c.exp_month = form.get("exp_month").trim().into();
            c.exp_year = form.get("exp_year").trim().into();
            c.code = form.get("code").trim().into();
            c.pin = form.get("pin").trim().into();
            if !c.exp_month.is_empty() {
                match c.exp_month.parse::<u32>() {
                    Ok(m) if (1..=12).contains(&m) => c.exp_month = format!("{m:02}"),
                    _ => return Err("expiry month must be 1-12".into()),
                }
            }
            if c.exp_year.len() == 2 && c.exp_year.chars().all(|ch| ch.is_ascii_digit()) {
                c.exp_year = format!("20{}", c.exp_year);
            }
        }
        EntryKind::Identity => {
            let i = e.identity_mut();
            macro_rules! set {
                ($($k:literal => $f:ident),* $(,)?) => {$( i.$f = form.get($k).trim().to_string(); )*};
            }
            set!("id_title" => title, "first_name" => first_name, "middle_name" => middle_name, "last_name" => last_name,
                 "company" => company, "job_title" => job_title, "id_email" => email, "phone" => phone,
                 "address1" => address1, "address2" => address2, "address3" => address3, "city" => city,
                 "state" => state, "postal_code" => postal_code, "country" => country, "ssn" => ssn,
                 "passport" => passport_number, "license" => license_number, "id_username" => username,
                 "birth_date" => birth_date, "website" => website);
        }
        EntryKind::SshKey => {
            let k = e.ssh_mut();
            k.private_key = form.get("private_key").to_string();
            k.public_key = form.get("public_key").trim().into();
            k.fingerprint = form.get("fingerprint").trim().into();
        }
        EntryKind::Note => {}
    }
    e.title = title;
    e.notes = form.get("notes").to_string();
    e.folder = form.get("folder").trim().to_string();
    e.tags.clear();
    for tag in form.get("tags").split(',') {
        e.add_tag(tag.trim());
    }
    e.fields = text_to_fields(form.get("fields"), &e.fields);
    e.favorite = form.get_bool("favorite");
    e.reprompt = form.get_bool("reprompt");
    if e.label() == "(untitled)" {
        return Err("please enter a title".into());
    }
    e.modified = Some(now);
    if e.created.is_none() {
        e.created = Some(now);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_every_kind() {
        for &k in crate::model::ALL_KINDS {
            let mut e = Entry::new_kind(k);
            e.title = "T".into();
            e.add_field(Field::new("pin", "1234", true));
            e.add_field(Field::new("multi", "a\nb", false));
            let mut form = entry_form(&e, true);
            form.set("notes", "hello");
            if k == EntryKind::Card {
                form.set("exp_month", "7");
                form.set("exp_year", "31");
                form.set("number", "4111");
            }
            if k == EntryKind::Login {
                form.set("password", "pw1");
                form.set("urls", "https://a.com\n\nhttps://b.com");
            }
            apply_form(&form, &mut e).unwrap();
            assert_eq!(e.notes, "hello");
            assert_eq!(e.fields.len(), 2);
            assert!(e.fields[0].hidden);
            assert_eq!(e.fields[1].value, "a\nb");
            if k == EntryKind::Card {
                let c = e.card.as_ref().unwrap();
                assert_eq!((c.exp_month.as_str(), c.exp_year.as_str()), ("07", "2031"));
            }
            if k == EntryKind::Login {
                assert_eq!(e.urls.len(), 2);
                let mut form = entry_form(&e, false);
                form.set("password", "pw2");
                apply_form(&form, &mut e).unwrap();
                assert_eq!(e.password_history[0].password, "pw1");
            }
        }
    }

    #[test]
    fn validation() {
        let mut e = Entry::new_kind(EntryKind::Login);
        let mut form = entry_form(&e, true);
        form.set("title", "x");
        form.set("totp", "not base32 !!");
        assert!(apply_form(&form, &mut e).is_err());
    }
}

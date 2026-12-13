//! Safe, lossless merging and de-duplication of every item type.
//!
//! **Matching.** Two items are considered the *same thing* when:
//! * logins: same host (or registrable site with `--loose`) — taken from the
//!   first URL, or from a passkey's relying-party id for passkey-only logins —
//!   and the same username/e-mail (case-insensitive); without any URL, the
//!   same title and username;
//! * secure notes: same title;
//! * payment cards: same card number (digits only);
//! * identities: same full name and e-mail;
//! * SSH keys: same fingerprint or public key.
//!
//! Items in the trash are never used as merge targets.
//!
//! **Merging never discards information:**
//! * URLs, tags, custom fields, passkeys, sources and password history are
//!   unioned (passkeys are matched by credential id and their attributes
//!   combined);
//! * differing notes are concatenated under a "merged from" marker, unless
//!   one already contains the other;
//! * a differing password is never dropped: depending on the policy the
//!   newer one becomes current and the other moves to password history, or
//!   both items are kept side-by-side;
//! * other differing values (title, e-mail, folder, TOTP, every card /
//!   identity / SSH attribute) are kept as "Alternate ..." custom fields;
//! * every item with a conflict (password or note text) is tagged
//!   `merge-conflict` for review.

use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::model::{Entry, EntryKind, Field};
use crate::util::{append_paragraph, host_of, site_of};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// The most recently changed value becomes current; the other is kept
    /// (password history / appended notes).
    Newest,
    /// The existing (first-seen) value stays current; the other is kept.
    PreferExisting,
    /// Do not merge items whose passwords or note texts differ; keep both.
    KeepBoth,
}

impl ConflictPolicy {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "newest" | "newer" | "latest" => ConflictPolicy::Newest,
            "existing" | "prefer-existing" | "keep-existing" | "first" => ConflictPolicy::PreferExisting,
            "keep-both" | "both" | "separate" => ConflictPolicy::KeepBoth,
            _ => anyhow::bail!("unknown conflict policy '{s}' (use newest, existing or keep-both)"),
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ConflictPolicy::Newest => "newest",
            ConflictPolicy::PreferExisting => "existing",
            ConflictPolicy::KeepBoth => "keep-both",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MergeOptions {
    pub policy: ConflictPolicy,
    /// Match on registrable site (e.g. accounts.google.com == mail.google.com)
    /// instead of exact host.
    pub loose: bool,
}

impl Default for MergeOptions {
    fn default() -> Self {
        MergeOptions { policy: ConflictPolicy::Newest, loose: false }
    }
}

#[derive(Debug, Default, Clone)]
pub struct MergeReport {
    pub added: usize,
    pub merged_identical: usize,
    pub merged_conflicts: usize,
    pub kept_separate: usize,
    /// Human-readable lines. Never contain secrets.
    pub details: Vec<String>,
}

impl MergeReport {
    pub fn summary(&self) -> String {
        format!(
            "{} added, {} duplicates merged, {} merged with a conflict (nothing dropped; tagged 'merge-conflict'), {} kept separate",
            self.added, self.merged_identical, self.merged_conflicts, self.kept_separate
        )
    }
}

pub const CONFLICT_TAG: &str = "merge-conflict";
pub const POSSIBLE_DUP_TAG: &str = "possible-duplicate";

fn fingerprint(e: &Entry) -> String {
    let mut c = e.clone();
    c.id.clear();
    c.sources.clear();
    let json = serde_json::to_vec(&c).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&json);
    crate::util::hex(&h.finalize())
}

fn lower(s: &str) -> String {
    s.trim().to_lowercase()
}

/// Identity key used to decide whether two entries describe the same thing.
pub fn identity_key(e: &Entry, loose: bool) -> String {
    let title = lower(&e.title);
    match e.kind {
        EntryKind::Note if e.password.is_empty() && !title.is_empty() => return format!("note|{title}"),
        EntryKind::Card => {
            if let Some(c) = &e.card {
                let digits: String = c.number.chars().filter(|c| c.is_ascii_digit()).collect();
                if digits.len() >= 8 {
                    return format!("card|{digits}");
                }
            }
        }
        EntryKind::Identity => {
            if let Some(i) = &e.identity {
                let name = lower(&i.full_name());
                if !name.is_empty() {
                    return format!("identity|{name}|{}", lower(&i.email));
                }
            }
        }
        EntryKind::SshKey => {
            if let Some(k) = &e.ssh_key {
                let id = if !k.fingerprint.trim().is_empty() { k.fingerprint.trim() } else { k.public_key.trim() };
                if !id.is_empty() {
                    return format!("ssh|{id}");
                }
            }
        }
        _ => {}
    }
    let login = lower(e.login_name());
    let host = e
        .primary_url()
        .and_then(|u| if loose { site_of(u) } else { host_of(u) })
        .or_else(|| e.passkeys.iter().map(|p| p.rp_id.trim().to_lowercase()).find(|r| !r.is_empty()));
    let kind = match e.kind {
        // Logins and "other" items with credentials match each other.
        EntryKind::Other | EntryKind::Login => "login",
        k => k.as_str(),
    };
    match host {
        Some(h) => format!("{kind}|host:{h}|{login}"),
        None if !title.is_empty() => format!("{kind}|title:{title}|{login}"),
        None => format!("exact|{}", fingerprint(e)),
    }
}

fn notes_compatible(a: &Entry, b: &Entry) -> bool {
    let (x, y) = (a.notes.trim(), b.notes.trim());
    x == y || x.contains(y) || y.contains(x)
}

fn add_alt(primary: &mut Entry, name: &str, value: &str, hidden: bool) {
    if !value.trim().is_empty() {
        primary.add_field(Field::new(name, value, hidden));
    }
}

/// Merge one string attribute: fill if empty, otherwise keep a differing
/// value as an "Alternate <label>" field.
fn merge_str(primary: &mut String, other: &str, alt: &mut Vec<(String, String, bool)>, label: &str, secret: bool) {
    if other.trim().is_empty() || primary.trim() == other.trim() {
        return;
    }
    if primary.trim().is_empty() {
        *primary = other.to_string();
    } else {
        alt.push((format!("Alternate {label}"), other.to_string(), secret));
    }
}

fn merge_structured(primary: &mut Entry, other: &Entry) {
    let mut alt: Vec<(String, String, bool)> = Vec::new();
    if let Some(oc) = &other.card {
        let pc = primary.card_mut();
        merge_str(&mut pc.holder, &oc.holder, &mut alt, "cardholder", false);
        merge_str(&mut pc.brand, &oc.brand, &mut alt, "card brand", false);
        merge_str(&mut pc.number, &oc.number, &mut alt, "card number", true);
        merge_str(&mut pc.exp_month, &oc.exp_month, &mut alt, "expiry month", false);
        merge_str(&mut pc.exp_year, &oc.exp_year, &mut alt, "expiry year", false);
        merge_str(&mut pc.code, &oc.code, &mut alt, "security code", true);
        merge_str(&mut pc.pin, &oc.pin, &mut alt, "card PIN", true);
    }
    if let Some(oi) = &other.identity {
        let pi = primary.identity_mut();
        macro_rules! m {
            ($($f:ident : $l:expr, $sec:expr);* $(;)?) => {$( merge_str(&mut pi.$f, &oi.$f, &mut alt, $l, $sec); )*};
        }
        m!(title: "name title", false; first_name: "first name", false; middle_name: "middle name", false;
           last_name: "last name", false; company: "company", false; job_title: "job title", false;
           email: "identity email", false; phone: "phone", false; address1: "address", false;
           address2: "address 2", false; address3: "address 3", false; city: "city", false;
           state: "state", false; postal_code: "postal code", false; country: "country", false;
           ssn: "SSN", true; passport_number: "passport number", true; license_number: "license number", true;
           username: "identity username", false; birth_date: "birth date", false; website: "website", false);
    }
    if let Some(os) = &other.ssh_key {
        let ps = primary.ssh_mut();
        merge_str(&mut ps.private_key, &os.private_key, &mut alt, "SSH private key", true);
        merge_str(&mut ps.public_key, &os.public_key, &mut alt, "SSH public key", false);
        merge_str(&mut ps.fingerprint, &os.fingerprint, &mut alt, "SSH fingerprint", false);
    }
    for (n, v, h) in alt {
        add_alt(primary, &n, &v, h);
    }
}

/// Merge `other` into `primary` without losing information.
/// Returns true if a password or note text conflicted.
pub fn merge_pair(primary: &mut Entry, other: &Entry, policy: ConflictPolicy) -> bool {
    let mut conflict = false;
    let p_time = primary.password_changed.or(primary.modified);
    let o_time = other.password_changed.or(other.modified);
    let other_newer = matches!((p_time, o_time), (Some(p), Some(o)) if o > p) || (p_time.is_none() && o_time.is_some());
    // Password.
    if primary.password.is_empty() {
        primary.password = other.password.clone();
        primary.password_changed = other.password_changed.or(primary.password_changed);
    } else if !other.password.is_empty() && other.password != primary.password {
        conflict = true;
        if policy == ConflictPolicy::Newest && other_newer {
            let old = std::mem::replace(&mut primary.password, other.password.clone());
            primary.add_history(&old, o_time);
            primary.password_changed = o_time;
        } else {
            primary.add_history(&other.password, p_time);
        }
    }
    for h in &other.password_history {
        primary.add_history(&h.password, h.retired);
    }
    // Simple scalars: fill if empty, else keep the alternative as a field.
    if primary.title.trim().is_empty() {
        primary.title = other.title.clone();
    } else if !other.title.trim().is_empty()
        && !other.title.trim().eq_ignore_ascii_case(primary.title.trim())
        && !primary
            .urls
            .iter()
            .chain(other.urls.iter())
            .any(|u| host_of(u).is_some_and(|h| h.eq_ignore_ascii_case(other.title.trim())))
    {
        add_alt(primary, "Alternate title", &other.title, false);
    }
    if primary.username.trim().is_empty() {
        primary.username = other.username.clone();
    } else if !other.username.trim().is_empty() && !other.username.trim().eq_ignore_ascii_case(primary.username.trim())
    {
        add_alt(primary, "Alternate username", &other.username, false);
    }
    if primary.email.trim().is_empty() {
        primary.email = other.email.clone();
    } else if !other.email.trim().is_empty() && !other.email.trim().eq_ignore_ascii_case(primary.email.trim()) {
        add_alt(primary, "Alternate email", &other.email, false);
    }
    if primary.folder.is_empty() {
        primary.folder = other.folder.clone();
    } else if !other.folder.is_empty() && other.folder != primary.folder {
        add_alt(primary, "Alternate folder", &other.folder, false);
    }
    if primary.totp.is_empty() {
        primary.totp = other.totp.clone();
    } else if !other.totp.is_empty() && other.totp != primary.totp {
        add_alt(primary, "Alternate TOTP", &other.totp, true);
    }
    if primary.kind == EntryKind::Other && other.kind != EntryKind::Other {
        primary.kind = other.kind;
    }
    // Notes.
    let (pn, on) = (primary.notes.trim().to_string(), other.notes.trim().to_string());
    if !on.is_empty() && pn != on {
        if on.contains(&pn) {
            primary.notes = other.notes.clone();
        } else if !pn.contains(&on) {
            let src = other.sources.last().cloned().unwrap_or_else(|| "another copy".into());
            let when = other.modified.map(crate::util::fmt_date).unwrap_or_default();
            let block = format!("--- merged from {src} {when} ---\n{}", other.notes.trim());
            if policy == ConflictPolicy::Newest && other_newer && primary.kind == EntryKind::Note {
                // Newer text first for notes.
                let old = std::mem::take(&mut primary.notes);
                primary.notes = other.notes.trim().to_string();
                append_paragraph(&mut primary.notes, &format!("--- earlier version ---\n{}", old.trim()));
            } else {
                append_paragraph(&mut primary.notes, &block);
            }
            if primary.kind == EntryKind::Note {
                conflict = true;
            }
        }
    }
    merge_structured(primary, other);
    // Collections.
    for u in &other.urls {
        primary.add_url(u);
    }
    for t in &other.tags {
        primary.add_tag(t);
    }
    for f in &other.fields {
        primary.add_field(f.clone());
    }
    for p in &other.passkeys {
        primary.add_passkey(p.clone());
    }
    for s in &other.sources {
        primary.add_source(s);
    }
    // Flags and times.
    primary.favorite |= other.favorite;
    primary.reprompt |= other.reprompt;
    primary.archived &= other.archived;
    if !other.is_trashed() {
        primary.deleted = None;
    }
    primary.created = match (primary.created, other.created) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    primary.modified = primary.modified.max(other.modified);
    primary.last_used = primary.last_used.max(other.last_used);
    if conflict {
        primary.add_tag(CONFLICT_TAG);
    }
    conflict
}

/// Merge `incoming` entries into `base`.
pub fn merge_into(base: &mut Vec<Entry>, incoming: Vec<Entry>, opts: MergeOptions) -> MergeReport {
    let mut report = MergeReport::default();
    let mut index: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, e) in base.iter().enumerate() {
        if !e.is_trashed() {
            index.entry(identity_key(e, opts.loose)).or_default().push(i);
        }
    }
    let label = |e: &Entry| {
        format!(
            "'{}'{}",
            crate::util::sanitize_for_terminal(&e.label()),
            if e.login_name().is_empty() {
                String::new()
            } else {
                format!(" ({})", crate::util::sanitize_for_terminal(e.login_name()))
            }
        )
    };
    for inc in incoming {
        if inc.is_trashed() {
            // Trashed items are carried over as-is, never merged into live ones.
            base.push(inc);
            report.added += 1;
            continue;
        }
        let key = identity_key(&inc, opts.loose);
        let candidates = index.get(&key).cloned().unwrap_or_default();
        let is_note = key.starts_with("note|");
        // 1. True duplicate: same password (or one side empty) and, for
        //    notes, compatible text.
        let same = candidates.iter().copied().find(|&i| {
            let b = &base[i];
            let pw_ok = b.password == inc.password || b.password.is_empty() || inc.password.is_empty();
            pw_ok && (!is_note || notes_compatible(b, &inc))
        });
        if let Some(i) = same {
            merge_pair(&mut base[i], &inc, opts.policy);
            report.merged_identical += 1;
            continue;
        }
        // 2. Same account / note, conflicting password or text.
        match (candidates.first().copied(), opts.policy) {
            (Some(i), ConflictPolicy::Newest | ConflictPolicy::PreferExisting) => {
                merge_pair(&mut base[i], &inc, opts.policy);
                report.merged_conflicts += 1;
                report.details.push(format!(
                    "{} merged: {} {}",
                    if is_note { "note text conflict" } else { "password conflict" },
                    label(&base[i]),
                    if is_note { "(both texts kept)" } else { "(other password kept in history)" }
                ));
            }
            (Some(i), ConflictPolicy::KeepBoth) => {
                let mut inc = inc;
                inc.add_tag(POSSIBLE_DUP_TAG);
                base[i].add_tag(POSSIBLE_DUP_TAG);
                report.kept_separate += 1;
                report.details.push(format!(
                    "kept both versions of {} because the {} differ",
                    label(&inc),
                    if is_note { "note texts" } else { "passwords" }
                ));
                index.entry(key).or_default().push(base.len());
                base.push(inc);
            }
            (None, _) => {
                index.entry(key).or_default().push(base.len());
                base.push(inc);
                report.added += 1;
            }
        }
    }
    report
}

/// De-duplicate a list of entries.
pub fn dedupe(entries: Vec<Entry>, opts: MergeOptions) -> (Vec<Entry>, MergeReport) {
    let mut base = Vec::with_capacity(entries.len());
    let report = merge_into(&mut base, entries, opts);
    (base, report)
}

/// Explicitly merge several entries chosen by the user into the first one,
/// regardless of whether they "match". The others are removed. Returns
/// whether any conflict occurred.
pub fn merge_selected(entries: &mut Vec<Entry>, ids: &[String], policy: ConflictPolicy) -> anyhow::Result<bool> {
    anyhow::ensure!(ids.len() >= 2, "select at least two items to merge");
    let primary_idx = entries.iter().position(|e| e.id == ids[0]).ok_or_else(|| anyhow::anyhow!("item not found"))?;
    let mut others = Vec::new();
    for id in &ids[1..] {
        let e = entries.iter().find(|e| &e.id == id).ok_or_else(|| anyhow::anyhow!("item not found"))?;
        others.push(e.clone());
    }
    let mut conflict = false;
    for o in &others {
        conflict |= merge_pair(&mut entries[primary_idx], o, policy);
    }
    entries[primary_idx].modified = Some(crate::util::now());
    let drop: Vec<&String> = ids[1..].iter().collect();
    entries.retain(|e| !drop.contains(&&e.id));
    Ok(conflict)
}

/// Groups of live entries that `dedupe` would merge (for previews).
pub fn duplicate_groups(entries: &[Entry], loose: bool) -> Vec<Vec<usize>> {
    let mut m: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, e) in entries.iter().enumerate().filter(|(_, e)| !e.is_trashed()) {
        m.entry(identity_key(e, loose)).or_default().push(i);
    }
    let mut g: Vec<Vec<usize>> = m.into_values().filter(|v| v.len() > 1).collect();
    g.sort();
    g
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(title: &str, url: &str, user: &str, pw: &str) -> Entry {
        let mut e = Entry::new();
        e.title = title.into();
        e.urls.push(url.into());
        e.username = user.into();
        e.password = pw.into();
        e
    }

    /// Every piece of information in `inputs` must appear somewhere in `out`.
    fn assert_lossless(inputs: &[Entry], out: &[Entry]) {
        let dump = serde_json::to_string(out).unwrap();
        for e in inputs {
            for s in [&e.password, &e.notes, &e.totp, &e.email, &e.title, &e.folder] {
                if !s.is_empty() {
                    assert!(
                        dump.contains(&serde_json::to_string(s).unwrap().trim_matches('"').to_string()),
                        "lost {s:?}"
                    );
                }
            }
            for u in &e.urls {
                assert!(dump.contains(u.as_str()), "lost url {u}");
            }
            for f in &e.fields {
                assert!(dump.contains(&f.value), "lost field {}", f.name);
            }
        }
    }

    #[test]
    fn identical_duplicates_merge() {
        let mut a = login("Example", "https://www.example.com/login", "Alice", "pw");
        a.notes = "note A".into();
        let mut b = login("example.com", "https://example.com/", "alice", "pw");
        b.notes = "note B".into();
        b.urls.push("https://m.example.com".into());
        b.fields.push(Field::new("PIN", "1234", true));
        let inputs = vec![a, b];
        let (out, r) = dedupe(inputs.clone(), MergeOptions::default());
        assert_eq!(out.len(), 1);
        assert_eq!(r.merged_identical, 1);
        assert!(out[0].notes.contains("note A") && out[0].notes.contains("note B"));
        assert_lossless(&inputs, &out);
    }

    #[test]
    fn conflict_newest_wins_old_in_history() {
        let mut a = login("Ex", "https://example.com", "alice", "old");
        a.modified = Some(100);
        let mut b = login("Ex", "https://example.com", "alice", "new");
        b.modified = Some(200);
        let inputs = vec![a, b];
        let (out, r) = dedupe(inputs.clone(), MergeOptions::default());
        assert_eq!(out.len(), 1);
        assert_eq!(r.merged_conflicts, 1);
        assert_eq!(out[0].password, "new");
        assert_eq!(out[0].password_history[0].password, "old");
        assert!(out[0].tags.contains(&CONFLICT_TAG.to_string()));
        assert_lossless(&inputs, &out);

        // Reverse order gives the same current password.
        let (out2, _) = dedupe(inputs.into_iter().rev().collect(), MergeOptions::default());
        assert_eq!(out2[0].password, "new");
    }

    #[test]
    fn conflict_keep_both() {
        let a = login("Ex", "https://example.com", "alice", "one");
        let b = login("Ex", "https://example.com", "alice", "two");
        let (out, r) = dedupe(vec![a, b], MergeOptions { policy: ConflictPolicy::KeepBoth, loose: false });
        assert_eq!(out.len(), 2);
        assert_eq!(r.kept_separate, 1);
    }

    #[test]
    fn different_users_not_merged() {
        let a = login("Ex", "https://example.com", "alice", "pw");
        let b = login("Ex", "https://example.com", "bob", "pw");
        let (out, _) = dedupe(vec![a, b], MergeOptions::default());
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn loose_matching() {
        let a = login("G", "https://accounts.google.com", "a@gmail.com", "pw");
        let b = login("G", "https://mail.google.com", "a@gmail.com", "pw");
        assert_eq!(dedupe(vec![a.clone(), b.clone()], MergeOptions::default()).0.len(), 2);
        assert_eq!(dedupe(vec![a, b], MergeOptions { loose: true, ..Default::default() }).0.len(), 1);
    }

    #[test]
    fn alt_values_kept() {
        let mut a = login("Ex", "https://example.com", "alice", "pw");
        a.totp = "AAAA".into();
        a.email = "a@x.com".into();
        let mut b = login("Ex Two", "https://example.com", "alice", "pw");
        b.totp = "BBBB".into();
        b.email = "a@y.com".into();
        let inputs = vec![a, b];
        let (out, _) = dedupe(inputs.clone(), MergeOptions::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].field("Alternate TOTP"), Some("BBBB"));
        assert_eq!(out[0].field("Alternate email"), Some("a@y.com"));
        assert_eq!(out[0].field("Alternate title"), Some("Ex Two"));
        assert_lossless(&inputs, &out);
    }

    #[test]
    fn notes_only_merge_when_compatible() {
        let mut a = Entry::new();
        a.kind = EntryKind::Note;
        a.title = "Wifi".into();
        a.notes = "ssid: home".into();
        let mut b = a.clone();
        b.notes = "totally different".into();
        // Conflicting text: merged with both texts kept and flagged...
        let (out, rep) = dedupe(vec![a.clone(), b.clone()], MergeOptions::default());
        assert_eq!(out.len(), 1);
        assert!(out[0].notes.contains("ssid: home") && out[0].notes.contains("totally different"));
        assert!(out[0].tags.iter().any(|t| t == CONFLICT_TAG));
        assert_eq!(rep.merged_conflicts, 1);
        // ...or kept apart with keep-both.
        let (out, _) = dedupe(vec![a.clone(), b], MergeOptions { policy: ConflictPolicy::KeepBoth, loose: false });
        assert_eq!(out.len(), 2);
        let mut c = a.clone();
        c.notes = "ssid: home\npass: x".into();
        let (out, _) = dedupe(vec![a, c], MergeOptions::default());
        assert_eq!(out.len(), 1);
        assert!(out[0].notes.contains("pass: x"));
    }

    #[test]
    fn history_union_and_no_dup() {
        let mut a = login("Ex", "https://example.com", "alice", "c");
        a.add_history("b", Some(1));
        let mut b = login("Ex", "https://example.com", "alice", "c");
        b.add_history("a", Some(0));
        b.add_history("b", Some(1));
        let (out, _) = dedupe(vec![a, b], MergeOptions::default());
        assert_eq!(out[0].password_history.len(), 2);
    }

    #[test]
    fn cards_merge_field_by_field() {
        let mut a = Entry::new_kind(EntryKind::Card);
        a.title = "Visa".into();
        a.card_mut().number = "4111 1111 1111 1111".into();
        a.card_mut().code = "123".into();
        let mut b = Entry::new_kind(EntryKind::Card);
        b.title = "My Visa".into();
        b.card_mut().number = "4111111111111111".into();
        b.card_mut().code = "999".into();
        b.card_mut().holder = "Ada".into();
        let (out, _) = dedupe(vec![a, b], MergeOptions::default());
        assert_eq!(out.len(), 1);
        let c = out[0].card.as_ref().unwrap();
        assert_eq!((c.code.as_str(), c.holder.as_str()), ("123", "Ada"));
        let alt = out[0].fields.iter().find(|f| f.name == "Alternate security code").unwrap();
        assert_eq!(alt.value, "999");
        assert!(alt.hidden);
    }

    #[test]
    fn passkey_only_logins_merge() {
        let mut a = Entry::new();
        a.title = "Example".into();
        a.username = "alice".into();
        let mut pk = crate::model::Passkey::default();
        pk.credential_id = "cred1".into();
        pk.rp_id = "example.com".into();
        a.add_passkey(pk);
        let b = login("Example", "https://example.com/login", "alice", "pw");
        let (out, _) = dedupe(vec![a, b], MergeOptions::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].passkeys.len(), 1);
        assert_eq!(out[0].password, "pw");
    }

    #[test]
    fn trashed_not_merge_target() {
        let mut a = login("Ex", "https://example.com", "alice", "pw");
        a.deleted = Some(1);
        let b = login("Ex", "https://example.com", "alice", "pw");
        let mut base = vec![a];
        let rep = merge_into(&mut base, vec![b], MergeOptions::default());
        assert_eq!(base.len(), 2);
        assert_eq!(rep.added, 1);
    }

    #[test]
    fn manual_merge() {
        let a = login("A", "https://a.com", "x", "1");
        let b = login("B", "https://b.com", "y", "2");
        let ids = vec![a.id.clone(), b.id.clone()];
        let mut v = vec![a, b];
        assert!(merge_selected(&mut v, &ids, ConflictPolicy::PreferExisting).unwrap());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].password, "1");
        assert_eq!(v[0].urls.len(), 2);
        assert!(v[0].password_history.iter().any(|h| h.password == "2"));
    }
}

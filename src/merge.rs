//! Safe, lossless merging and de-duplication.
//!
//! Two entries are considered the *same account* when they have the same
//! kind, the same host (or, in `--loose` mode, the same registrable site)
//! and the same username/e-mail (case-insensitive). Entries without a URL
//! fall back to their title. Secure notes only match when their content is
//! identical or one contains the other.
//!
//! Merging never discards information:
//! * URLs, tags, custom fields, sources and password history are unioned.
//! * Differing notes are concatenated (unless one already contains the other).
//! * A differing password is never dropped: depending on the policy the
//!   newer one becomes current and the other moves to password history, or
//!   both entries are kept side-by-side.
//! * Other differing scalar values (title, e-mail, folder, TOTP) are kept as
//!   "Alternate ..." custom fields.
//! * Every entry with a password conflict is tagged `merge-conflict` so you
//!   can review it.

use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::model::{Entry, EntryKind, Field};
use crate::util::{append_paragraph, host_of, site_of};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// The most recently changed password becomes current; the other goes to history.
    Newest,
    /// The existing (first-seen) password stays current; the other goes to history.
    PreferExisting,
    /// Do not merge entries whose passwords differ; keep both.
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
            "{} added, {} duplicates merged, {} merged with password conflict (old password kept in history, tagged 'merge-conflict'), {} kept separate",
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

/// Identity key used to decide whether two entries describe the same account.
pub fn identity_key(e: &Entry, loose: bool) -> String {
    let login = e.login_name().trim().to_lowercase();
    if e.kind == EntryKind::Note && e.password.is_empty() {
        return format!("note|{}", e.title.trim().to_lowercase());
    }
    let host = e.primary_url().and_then(|u| if loose { site_of(u) } else { host_of(u) });
    match host {
        Some(h) => format!("{}|host:{}|{}", e.kind.as_str(), h, login),
        None if !e.title.trim().is_empty() => format!("{}|title:{}|{}", e.kind.as_str(), e.title.trim().to_lowercase(), login),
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

/// Merge `other` into `primary` without losing information.
/// Returns true if the passwords conflicted.
pub fn merge_pair(primary: &mut Entry, other: &Entry, policy: ConflictPolicy) -> bool {
    let mut conflict = false;
    // Password.
    if primary.password.is_empty() {
        primary.password = other.password.clone();
        primary.password_changed = other.password_changed.or(primary.password_changed);
    } else if !other.password.is_empty() && other.password != primary.password {
        conflict = true;
        let p_time = primary.password_changed.or(primary.modified);
        let o_time = other.password_changed.or(other.modified);
        let other_newer = matches!((p_time, o_time), (Some(p), Some(o)) if o > p) || (p_time.is_none() && o_time.is_some());
        if policy == ConflictPolicy::Newest && other_newer {
            let old = std::mem::replace(&mut primary.password, other.password.clone());
            primary.add_history(&old, o_time);
            primary.password_changed = o_time;
        } else {
            primary.add_history(&other.password, p_time);
        }
        primary.add_tag(CONFLICT_TAG);
    }
    for h in &other.password_history {
        primary.add_history(&h.password, h.retired);
    }
    // Simple scalars: fill if empty, else keep the alternative as a field.
    if primary.title.trim().is_empty() {
        primary.title = other.title.clone();
    } else if !other.title.trim().is_empty()
        && !other.title.trim().eq_ignore_ascii_case(primary.title.trim())
        && !primary.urls.iter().chain(other.urls.iter()).any(|u| host_of(u).is_some_and(|h| h.eq_ignore_ascii_case(other.title.trim())))
    {
        add_alt(primary, "Alternate title", &other.title, false);
    }
    if primary.username.trim().is_empty() {
        primary.username = other.username.clone();
    } else if !other.username.trim().is_empty() && !other.username.trim().eq_ignore_ascii_case(primary.username.trim()) {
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
    if other.notes.trim().contains(primary.notes.trim()) {
        primary.notes = other.notes.clone();
    } else {
        append_paragraph(&mut primary.notes, &other.notes);
    }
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
    for s in &other.sources {
        primary.add_source(s);
    }
    // Flags and times.
    primary.favorite |= other.favorite;
    primary.archived &= other.archived;
    primary.created = match (primary.created, other.created) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    primary.modified = primary.modified.max(other.modified);
    primary.last_used = primary.last_used.max(other.last_used);
    conflict
}

/// Merge `incoming` entries into `base`.
pub fn merge_into(base: &mut Vec<Entry>, incoming: Vec<Entry>, opts: MergeOptions) -> MergeReport {
    let mut report = MergeReport::default();
    let mut index: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, e) in base.iter().enumerate() {
        index.entry(identity_key(e, opts.loose)).or_default().push(i);
    }
    for inc in incoming {
        let key = identity_key(&inc, opts.loose);
        let candidates = index.get(&key).cloned().unwrap_or_default();
        let is_note = key.starts_with("note|");
        // 1. Same password (or one side empty): a true duplicate.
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
        // 2. Same account, different password.
        let conflict_target = if is_note { None } else { candidates.first().copied() };
        match (conflict_target, opts.policy) {
            (Some(i), ConflictPolicy::Newest | ConflictPolicy::PreferExisting) => {
                merge_pair(&mut base[i], &inc, opts.policy);
                report.merged_conflicts += 1;
                report.details.push(format!(
                    "password conflict merged: '{}' ({})",
                    crate::util::sanitize_for_terminal(&base[i].label()),
                    crate::util::sanitize_for_terminal(base[i].login_name())
                ));
            }
            (Some(i), ConflictPolicy::KeepBoth) => {
                let mut inc = inc;
                inc.add_tag(POSSIBLE_DUP_TAG);
                base[i].add_tag(POSSIBLE_DUP_TAG);
                report.kept_separate += 1;
                report.details.push(format!(
                    "kept both versions of '{}' ({}) because the passwords differ",
                    crate::util::sanitize_for_terminal(&inc.label()),
                    crate::util::sanitize_for_terminal(inc.login_name())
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

/// De-duplicate a list of entries in place.
pub fn dedupe(entries: Vec<Entry>, opts: MergeOptions) -> (Vec<Entry>, MergeReport) {
    let mut base = Vec::with_capacity(entries.len());
    let report = merge_into(&mut base, entries, opts);
    (base, report)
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
                    assert!(dump.contains(&serde_json::to_string(s).unwrap().trim_matches('"').to_string()), "lost {s:?}");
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
        let (out, _) = dedupe(vec![a.clone(), b], MergeOptions::default());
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
}

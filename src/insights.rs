//! Offline password insights.
//!
//! Methodology (all computed locally; nothing leaves the machine):
//!
//! * **Strength** – zxcvbn (Wheeler, "zxcvbn: Low-Budget Password Strength
//!   Estimation", USENIX Security 2016). It estimates the number of guesses
//!   an attacker needs by matching dictionary words, common passwords,
//!   names, keyboard patterns, dates, repeats, sequences and l33t
//!   substitutions — far more realistic than character-class "entropy".
//! * **Length** – NIST SP 800-63B-4 (2025) requires at least 15 characters
//!   for passwords used as a single factor, and at least 8 when used with
//!   another factor. NIST explicitly recommends *against* composition rules
//!   and forced periodic rotation; the report follows that guidance.
//! * **Blocklist / breach check** – NIST requires screening against
//!   commonly-used and compromised passwords. Optionally supply the Have I
//!   Been Pwned "Pwned Passwords" SHA-1 file (ordered by hash), downloaded
//!   once with the official downloader; lookups are an offline binary
//!   search over that file. A plain-text blocklist is also supported.
//! * **Reuse & similarity** – identical passwords across different accounts,
//!   and near-identical ones (edit distance ≤ 2 or the same base after
//!   undoing common l33t/suffix tricks), which credential-stuffing and
//!   targeted-guessing attacks exploit.
//! * **Hygiene** – passwords containing the username/site name, logins over
//!   plain HTTP, empty passwords, and very old passwords (informational).

use anyhow::{Context, Result, bail};
use sha1::{Digest as _, Sha1};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

use crate::model::{Entry, EntryKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
    fn penalty(&self) -> u32 {
        match self {
            Severity::Critical => 60,
            Severity::High => 30,
            Severity::Medium => 12,
            Severity::Low => 4,
            Severity::Info => 0,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Issue {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PasswordAnalysis {
    pub score: u8,
    pub guesses_log10: f64,
    pub bits: f64,
    pub length: usize,
    pub crack_time_offline_slow: String,
    pub crack_time_offline_fast: String,
    pub crack_time_online: String,
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct EntryInsight {
    pub id: String,
    pub label: String,
    pub login: String,
    pub analysis: Option<PasswordAnalysis>,
    pub issues: Vec<Issue>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Report {
    pub entries: Vec<EntryInsight>,
    pub reused_groups: Vec<Vec<String>>,
    pub similar_groups: Vec<Vec<String>>,
    pub counts: HashMap<String, usize>,
    pub health_score: u32,
    pub total_logins: usize,
    pub with_totp: usize,
    pub breach_check: String,
}

#[derive(Debug, Clone, Default)]
pub struct InsightOptions {
    pub hibp_file: Option<std::path::PathBuf>,
    pub blocklist: Option<std::path::PathBuf>,
    /// Flag passwords unchanged for longer than this (informational).
    pub max_age_days: u32,
}

/// Analyse a single password with zxcvbn.
pub fn analyze_password(pw: &str, user_inputs: &[&str]) -> PasswordAnalysis {
    // zxcvbn's runtime grows with length; its matching is meaningful for the
    // first ~100 characters, and anything longer is strong regardless.
    let truncated: String = pw.chars().take(100).collect();
    let est = zxcvbn::zxcvbn(&truncated, user_inputs);
    let ct = est.crack_times();
    let (warning, suggestions) = match est.feedback() {
        Some(f) => (f.warning().map(|w| w.to_string()), f.suggestions().iter().map(|s| s.to_string()).collect()),
        None => (None, Vec::new()),
    };
    let score = est.score() as u8;
    PasswordAnalysis {
        score,
        guesses_log10: est.guesses_log10(),
        bits: est.guesses_log10() * std::f64::consts::LOG2_10,
        length: pw.chars().count(),
        crack_time_offline_slow: ct.offline_slow_hashing_1e4_per_second().to_string(),
        crack_time_offline_fast: ct.offline_fast_hashing_1e10_per_second().to_string(),
        crack_time_online: ct.online_no_throttling_10_per_second().to_string(),
        warning,
        suggestions,
    }
}

/// Offline lookup in the HIBP Pwned Passwords SHA-1 file (ordered by hash).
pub struct PwnedFile {
    reader: BufReader<File>,
    len: u64,
}

impl PwnedFile {
    pub fn open(path: &Path) -> Result<Self> {
        let f = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let len = f.metadata()?.len();
        let mut me = PwnedFile { reader: BufReader::new(f), len };
        let mut first = String::new();
        me.reader.read_line(&mut first)?;
        let ok = first.len() >= 42
            && first.as_bytes()[..40].iter().all(|b| b.is_ascii_hexdigit())
            && first.as_bytes()[40] == b':';
        if !ok {
            bail!(
                "{} does not look like a Pwned Passwords SHA-1 file (expected lines like 'HASH:COUNT', ordered by hash)",
                path.display()
            );
        }
        Ok(me)
    }

    /// The first complete line whose start offset is >= `pos`.
    fn line_at(&mut self, pos: u64) -> Result<Option<(u64, String)>> {
        let mut buf = String::new();
        let mut start = pos;
        if pos > 0 {
            // Back up one byte: if it is a newline, the line at `pos` is kept.
            self.reader.seek(SeekFrom::Start(pos - 1))?;
            let n = self.reader.read_line(&mut buf)?;
            start = pos - 1 + n as u64;
            buf.clear();
        } else {
            self.reader.seek(SeekFrom::Start(0))?;
        }
        let n = self.reader.read_line(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some((start, buf.trim_end().to_string())))
    }

    /// Breach count for a password, or 0 if not present.
    pub fn count(&mut self, password: &str) -> Result<u64> {
        let hash = crate::util::hex(&Sha1::digest(password.as_bytes())).to_ascii_uppercase();
        let (mut lo, mut hi) = (0u64, self.len);
        // Invariant: any matching line starts at an offset in [lo, hi).
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.line_at(mid)? {
                None => hi = mid,
                Some((start, line)) => {
                    if start >= hi {
                        hi = mid;
                        continue;
                    }
                    let h = line.get(..40).unwrap_or("").to_ascii_uppercase();
                    match h.as_str().cmp(hash.as_str()) {
                        std::cmp::Ordering::Equal => {
                            return Ok(line[41..].trim().parse().unwrap_or(1));
                        }
                        std::cmp::Ordering::Less => lo = start + line.len() as u64 + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                    }
                }
            }
        }
        // The very first line is never reached via a mid > 0 probe.
        if let Some((_, line)) = self.line_at(0)?
            && line.get(..40).map(|h| h.eq_ignore_ascii_case(&hash)).unwrap_or(false)
        {
            return Ok(line[41..].trim().parse().unwrap_or(1));
        }
        Ok(0)
    }
}

fn load_blocklist(path: &Path) -> Result<HashSet<String>> {
    let bytes = crate::storage::read_file_limited(path)?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.lines().map(|l| l.trim_end_matches('\r').to_string()).filter(|l| !l.is_empty()).collect())
}

/// Reduce a password to a "base" form to catch trivial variations
/// (Summer2023! vs summer2024?, P@ssw0rd vs password1).
pub fn base_form(pw: &str) -> String {
    let lower: String = pw
        .to_lowercase()
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | '!' | '|' => 'i',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            '8' => 'b',
            '9' => 'g',
            other => other,
        })
        .collect();
    // Undo leet first, then strip trailing digits/symbols from the original's shape.
    let orig_trimmed_len =
        pw.trim_end_matches(|c: char| c.is_ascii_digit() || c.is_ascii_punctuation()).chars().count();
    lower.chars().take(orig_trimmed_len.max(1)).collect()
}

struct Dsu(Vec<usize>);
impl Dsu {
    fn find(&mut self, x: usize) -> usize {
        let mut r = x;
        while self.0[r] != r {
            r = self.0[r];
        }
        let mut c = x;
        while self.0[c] != r {
            let n = self.0[c];
            self.0[c] = r;
            c = n;
        }
        r
    }
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.0[ra] = rb;
        }
    }
}

fn user_inputs_for(e: &Entry) -> Vec<String> {
    let mut v = Vec::new();
    for s in [&e.username, &e.email, &e.title] {
        if !s.trim().is_empty() {
            v.push(s.trim().to_lowercase());
        }
    }
    if let Some(local) = e.email.split('@').next()
        && !local.is_empty()
    {
        v.push(local.to_lowercase());
    }
    if let Some(h) = e.primary_url().and_then(crate::util::host_of) {
        for label in h.split('.') {
            if label.len() >= 3 {
                v.push(label.to_string());
            }
        }
        v.push(h);
    }
    v
}

/// Build a full report for a set of entries.
pub fn report(entries: &[Entry], opts: &InsightOptions) -> Result<Report> {
    let mut pwned = match &opts.hibp_file {
        Some(p) => Some(PwnedFile::open(p)?),
        None => None,
    };
    let blocklist = match &opts.blocklist {
        Some(p) => Some(load_blocklist(p)?),
        None => None,
    };
    let now = crate::util::now();

    // Only real credentials are analysed.
    let creds: Vec<&Entry> = entries
        .iter()
        .filter(|e| !e.is_trashed())
        .filter(|e| !e.password.is_empty() || (e.kind == EntryKind::Login && !e.urls.is_empty()))
        .collect();

    // Reuse: group by exact password.
    let mut by_pw: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, e) in creds.iter().enumerate() {
        if !e.password.is_empty() {
            by_pw.entry(e.password.as_str()).or_default().push(i);
        }
    }
    // Similarity among distinct passwords.
    let uniq: Vec<&str> = by_pw.keys().copied().collect();
    let mut dsu = Dsu((0..uniq.len()).collect());
    let mut similar_flag = vec![false; uniq.len()];
    if uniq.len() <= 20_000 {
        let bases: Vec<String> = uniq.iter().map(|p| base_form(p)).collect();
        let mut by_base: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, b) in bases.iter().enumerate() {
            if b.chars().count() >= 4 {
                by_base.entry(b.as_str()).or_default().push(i);
            }
        }
        for g in by_base.values() {
            for w in g.windows(2) {
                dsu.union(w[0], w[1]);
                similar_flag[w[0]] = true;
                similar_flag[w[1]] = true;
            }
        }
        if uniq.len() <= 5_000 {
            for i in 0..uniq.len() {
                for j in (i + 1)..uniq.len() {
                    let (a, b) = (uniq[i], uniq[j]);
                    if a.chars().count() < 6 || b.chars().count() < 6 {
                        continue;
                    }
                    if crate::util::levenshtein_bounded(a, b, 2) <= 2 {
                        dsu.union(i, j);
                        similar_flag[i] = true;
                        similar_flag[j] = true;
                    }
                }
            }
        }
    }
    let mut sim_groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, &flag) in similar_flag.iter().enumerate() {
        if flag {
            let r = dsu.find(i);
            sim_groups.entry(r).or_default().push(i);
        }
    }
    let uniq_index: HashMap<&str, usize> = uniq.iter().enumerate().map(|(i, p)| (*p, i)).collect();

    let mut out_entries = Vec::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut total_penalty: u64 = 0;
    let mut analysed = 0usize;
    let mut cache: HashMap<&str, (PasswordAnalysis, u64, bool)> = HashMap::new();

    for e in creds.iter() {
        let mut issues = Vec::new();
        let label = crate::util::sanitize_for_terminal(&e.label());
        let login = crate::util::sanitize_for_terminal(e.login_name());
        let mut analysis = None;
        if e.password.is_empty() {
            issues.push(Issue {
                severity: Severity::Low,
                code: "empty",
                message: "login has no password stored".into(),
            });
        } else {
            let inputs = user_inputs_for(e);
            let inputs_ref: Vec<&str> = inputs.iter().map(|s| s.as_str()).collect();
            // Cache zxcvbn + breach lookups per distinct password (user inputs
            // only matter for the "contains name" check, done separately).
            if !cache.contains_key(e.password.as_str()) {
                let a = analyze_password(&e.password, &[]);
                let breached = match pwned.as_mut() {
                    Some(p) => p.count(&e.password)?,
                    None => 0,
                };
                let blocked = blocklist.as_ref().map(|b| b.contains(&e.password)).unwrap_or(false);
                cache.insert(e.password.as_str(), (a, breached, blocked));
            }
            let (base_a, breached, blocked) = cache.get(e.password.as_str()).cloned().expect("cached");
            let a = if inputs_ref.is_empty() { base_a } else { analyze_password(&e.password, &inputs_ref) };
            if breached > 0 {
                issues.push(Issue {
                    severity: Severity::Critical,
                    code: "breached",
                    message: format!(
                        "appears {breached} time(s) in known data breaches (Pwned Passwords); change it now"
                    ),
                });
            }
            if blocked {
                issues.push(Issue {
                    severity: Severity::Critical,
                    code: "blocklisted",
                    message: "is on your password blocklist".into(),
                });
            }
            match a.score {
                0 | 1 => issues.push(Issue {
                    severity: Severity::High,
                    code: "weak",
                    message: format!(
                        "very guessable (zxcvbn score {}/4, ~10^{:.1} guesses){}",
                        a.score,
                        a.guesses_log10,
                        a.warning.as_ref().map(|w| format!(": {w}")).unwrap_or_default()
                    ),
                }),
                2 => issues.push(Issue {
                    severity: Severity::Medium,
                    code: "fair",
                    message: format!(
                        "only somewhat guessable (zxcvbn score 2/4){}",
                        a.warning.as_ref().map(|w| format!(": {w}")).unwrap_or_default()
                    ),
                }),
                _ => {}
            }
            let min_len = if e.totp.is_empty() { 15 } else { 8 };
            if a.length < 8 {
                issues.push(Issue {
                    severity: Severity::High,
                    code: "short",
                    message: format!("only {} characters; NIST SP 800-63B-4 minimum is 8 even with 2FA", a.length),
                });
            } else if a.length < min_len {
                issues.push(Issue {
                    severity: Severity::Low,
                    code: "short",
                    message: format!("{} characters; NIST SP 800-63B-4 asks for ≥15 when the password is the only factor (no 2FA stored)", a.length),
                });
            }
            let reuse = by_pw.get(e.password.as_str()).map(|v| v.len()).unwrap_or(1);
            if reuse > 1 {
                issues.push(Issue {
                    severity: Severity::High,
                    code: "reused",
                    message: format!(
                        "same password used by {} other entr{}",
                        reuse - 1,
                        if reuse == 2 { "y" } else { "ies" }
                    ),
                });
            }
            if let Some(&ui) = uniq_index.get(e.password.as_str())
                && similar_flag[ui]
            {
                let g = sim_groups.get(&dsu.find(ui)).map(|v| v.len()).unwrap_or(1);
                issues.push(Issue {
                    severity: Severity::Medium,
                    code: "similar",
                    message: format!(
                        "nearly identical to {} other password(s) (simple variations are easy to guess)",
                        g.saturating_sub(1)
                    ),
                });
            }
            let lowpw = e.password.to_lowercase();
            if let Some(hit) = inputs.iter().find(|s| s.chars().count() >= 4 && lowpw.contains(s.as_str())) {
                issues.push(Issue {
                    severity: Severity::Medium,
                    code: "personal",
                    message: format!("contains the account/site name '{}'", crate::util::sanitize_for_terminal(hit)),
                });
            }
            if opts.max_age_days > 0
                && let Some(t) = e.password_age_ref()
            {
                let days = (now - t) / 86_400;
                if days > opts.max_age_days as i64 {
                    issues.push(Issue {
                            severity: Severity::Info,
                            code: "old",
                            message: format!("unchanged for {days} days (NIST does not require periodic changes; rotate if you suspect exposure)"),
                        });
                }
            }
            analysis = Some(a);
        }
        if e.urls.iter().any(|u| u.trim().to_ascii_lowercase().starts_with("http://")) {
            issues.push(Issue {
                severity: Severity::Medium,
                code: "http",
                message: "login URL uses unencrypted http://".into(),
            });
        }
        let pen: u32 = issues.iter().map(|x| x.severity.penalty()).sum::<u32>().min(100);
        total_penalty += pen as u64;
        analysed += 1;
        for is in &issues {
            *counts.entry(is.code.to_string()).or_default() += 1;
        }
        issues.sort_by_key(|x| x.severity);
        out_entries.push(EntryInsight { id: e.id.clone(), label, login, analysis, issues });
    }

    let lbl = |e: &Entry| {
        format!(
            "{} ({})",
            crate::util::sanitize_for_terminal(&e.label()),
            crate::util::sanitize_for_terminal(e.login_name())
        )
    };
    let mut reused_groups: Vec<Vec<String>> =
        by_pw.values().filter(|v| v.len() > 1).map(|v| v.iter().map(|&i| lbl(creds[i])).collect()).collect();
    reused_groups.sort_by_key(|g| std::cmp::Reverse(g.len()));
    let mut similar_groups: Vec<Vec<String>> = sim_groups
        .values()
        .filter(|g| g.len() > 1)
        .map(|g| g.iter().flat_map(|&ui| by_pw[uniq[ui]].iter().map(|&i| lbl(creds[i]))).collect())
        .collect();
    similar_groups.sort_by_key(|g| std::cmp::Reverse(g.len()));

    let health = if analysed == 0 { 100 } else { 100 - (total_penalty / analysed as u64) as u32 };
    let with_totp = creds.iter().filter(|e| !e.totp.is_empty()).count();
    out_entries.sort_by_key(|e| e.issues.first().map(|x| x.severity).unwrap_or(Severity::Info));
    Ok(Report {
        entries: out_entries,
        reused_groups,
        similar_groups,
        counts,
        health_score: health,
        total_logins: creds.len(),
        with_totp,
        breach_check: match (&opts.hibp_file, &opts.blocklist) {
            (Some(_), _) => "Pwned Passwords offline file".into(),
            (None, Some(_)) => "custom blocklist only".into(),
            (None, None) => "not performed (pass --hibp <pwned-passwords-sha1-ordered-by-hash.txt>)".into(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn e(url: &str, user: &str, pw: &str) -> Entry {
        let mut x = Entry::new();
        x.urls.push(url.into());
        x.username = user.into();
        x.password = pw.into();
        x
    }

    #[test]
    fn strength_ordering() {
        assert!(analyze_password("password", &[]).score <= 1);
        assert_eq!(analyze_password("correct-horse-battery-staple-orbit-velvet", &[]).score, 4);
    }

    #[test]
    fn detects_reuse_similar_weak() {
        let v = vec![
            e("https://a.com", "alice", "Summer2023!"),
            e("https://b.com", "alice", "Summer2024!"),
            e("https://c.com", "alice", "qkF7#vP2!xR9zL4m@wT8"),
            e("https://d.com", "alice", "qkF7#vP2!xR9zL4m@wT8"),
            e("http://e.com", "bobby", "bobby2024secret"),
            e("https://f.com", "carol", "password1"),
        ];
        let r = report(&v, &InsightOptions::default()).unwrap();
        assert_eq!(r.reused_groups.len(), 1);
        assert_eq!(r.similar_groups.len(), 1);
        assert!(r.counts.get("weak").copied().unwrap_or(0) >= 1);
        assert_eq!(r.counts.get("http"), Some(&1));
        assert_eq!(r.counts.get("personal"), Some(&1));
        assert!(r.health_score < 100);
    }

    #[test]
    fn pwned_file_lookup() {
        let pws = ["password", "123456", "hunter2", "letmein", "qwerty", "dragon"];
        let mut lines: Vec<String> = pws
            .iter()
            .enumerate()
            .map(|(i, p)| format!("{}:{}", crate::util::hex(&Sha1::digest(p.as_bytes())).to_ascii_uppercase(), i + 1))
            .collect();
        for i in 0..2000u32 {
            lines.push(format!(
                "{}:7",
                crate::util::hex(&Sha1::digest(format!("filler{i}").as_bytes())).to_ascii_uppercase()
            ));
        }
        lines.sort();
        let mut f = tempfile::NamedTempFile::new().unwrap();
        for l in &lines {
            write!(f, "{l}\r\n").unwrap();
        }
        f.flush().unwrap();
        let mut pf = PwnedFile::open(f.path()).unwrap();
        for (i, p) in pws.iter().enumerate() {
            assert_eq!(pf.count(p).unwrap(), (i + 1) as u64, "{p}");
        }
        for i in (0..2000u32).step_by(97) {
            assert_eq!(pf.count(&format!("filler{i}")).unwrap(), 7);
        }
        assert_eq!(pf.count("definitely not in the list 8d7f").unwrap(), 0);
        // First and last lines.
        let first = lines.first().unwrap().clone();
        let last = lines.last().unwrap().clone();
        for l in [first, last] {
            let cnt: u64 = l[41..].parse().unwrap();
            // Find which password produced it.
            let p = pws
                .iter()
                .map(|s| s.to_string())
                .chain((0..2000).map(|i| format!("filler{i}")))
                .find(|p| crate::util::hex(&Sha1::digest(p.as_bytes())).to_ascii_uppercase() == l[..40])
                .unwrap();
            assert_eq!(pf.count(&p).unwrap(), cnt);
        }
    }

    #[test]
    fn base_forms() {
        assert_eq!(base_form("P@ssw0rd123!"), base_form("password9"));
    }
}

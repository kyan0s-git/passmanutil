//! Small helpers: time, URL normalization, hex, text utilities.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix time in seconds.
pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

/// Parse a URL leniently: bare hostnames ("example.com") are accepted.
pub fn parse_url_lenient(u: &str) -> Option<url::Url> {
    let u = u.trim();
    if u.is_empty() {
        return None;
    }
    if let Ok(p) = url::Url::parse(u) {
        if p.host_str().is_some() || p.scheme() == "android" || p.scheme() == "androidapp" {
            return Some(p);
        }
    }
    if !u.contains("://") && !u.contains(' ') && u.contains('.') {
        return url::Url::parse(&format!("https://{u}")).ok();
    }
    None
}

/// Lowercase host without a leading "www.".
pub fn host_of(u: &str) -> Option<String> {
    let p = parse_url_lenient(u)?;
    let h = p.host_str()?.to_ascii_lowercase();
    Some(h.strip_prefix("www.").map(|s| s.to_string()).unwrap_or(h))
}

/// Approximate "site" for grouping: the last two labels of the host, or the
/// last three when the second-to-last label is a common second-level suffix
/// (co.uk, com.au, ...). This is a heuristic, not a full Public Suffix List.
pub fn site_of(u: &str) -> Option<String> {
    let host = host_of(u)?;
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return Some(host);
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return Some(host);
    }
    const SLD: &[&str] = &["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob"];
    let take = if labels[n - 1].len() == 2 && SLD.contains(&labels[n - 2]) { 3 } else { 2 };
    Some(labels[n - take.min(n)..].join("."))
}

/// Normalize a URL for equality comparison (scheme+host+path, lowercase
/// host, no trailing slash, no default port, no "www.").
pub fn normalize_url(u: &str) -> String {
    match parse_url_lenient(u) {
        Some(p) => {
            let host = p.host_str().unwrap_or("").to_ascii_lowercase();
            let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
            let path = p.path().trim_end_matches('/');
            let port = p.port().map(|p| format!(":{p}")).unwrap_or_default();
            let q = p.query().map(|q| format!("?{q}")).unwrap_or_default();
            format!("{}://{}{}{}{}", p.scheme(), host, port, path, q)
        }
        None => u.trim().to_ascii_lowercase(),
    }
}

/// Parse a timestamp in many common export representations into Unix seconds:
/// epoch seconds, epoch milliseconds, epoch microseconds, RFC 3339 /
/// ISO 8601 date-times, and plain `YYYY-MM-DD`.
pub fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        if n <= 0 {
            return None;
        }
        // Heuristic on magnitude: seconds < 1e11 (year 5138), ms < 1e14, else µs.
        return Some(if n < 100_000_000_000 {
            n
        } else if n < 100_000_000_000_000 {
            n / 1000
        } else {
            n / 1_000_000
        });
    }
    if let Ok(f) = s.parse::<f64>() {
        if f.is_finite() && f > 0.0 {
            return parse_time(&format!("{}", f as i64));
        }
    }
    use time::format_description::well_known::{Iso8601, Rfc3339};
    if let Ok(t) = time::OffsetDateTime::parse(s, &Rfc3339) {
        return Some(t.unix_timestamp());
    }
    if let Ok(t) = time::OffsetDateTime::parse(s, &Iso8601::DEFAULT) {
        return Some(t.unix_timestamp());
    }
    if let Ok(t) = time::PrimitiveDateTime::parse(s, &Iso8601::DEFAULT) {
        return Some(t.assume_utc().unix_timestamp());
    }
    let fmt = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    if let Ok(t) = time::PrimitiveDateTime::parse(s, fmt) {
        return Some(t.assume_utc().unix_timestamp());
    }
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    if let Ok(d) = time::Date::parse(s, fmt) {
        return Some(d.midnight().assume_utc().unix_timestamp());
    }
    None
}

/// Format Unix seconds as RFC 3339 (UTC).
pub fn fmt_time(t: i64) -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|d| d.format(&Rfc3339).ok())
        .unwrap_or_else(|| t.to_string())
}

/// Format Unix seconds as a date only.
pub fn fmt_date(t: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(t)
        .map(|d| d.date().to_string())
        .unwrap_or_else(|_| t.to_string())
}

/// Parse a boolean-ish value from exports ("1", "true", "yes", "TRUE"...).
pub fn truthy(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "y" | "on" | "x" | "*")
}

/// Append `extra` to `base` as a new paragraph unless `base` already contains it.
pub fn append_paragraph(base: &mut String, extra: &str) {
    let extra = extra.trim();
    if extra.is_empty() || base.contains(extra) {
        return;
    }
    if base.trim().is_empty() {
        *base = extra.to_string();
    } else {
        if !base.ends_with('\n') {
            base.push('\n');
        }
        base.push('\n');
        base.push_str(extra);
    }
}

/// Levenshtein edit distance (by `char`), bounded: returns `max+1` early when
/// the distance is certainly larger than `max`.
pub fn levenshtein_bounded(a: &str, b: &str, max: usize) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > max {
        return max + 1;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            row_min = row_min.min(cur[j]);
        }
        if row_min > max {
            return max + 1;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Mask a secret for display.
pub fn mask(s: &str) -> String {
    if s.is_empty() { String::new() } else { "••••••••".to_string() }
}

/// Strip terminal control characters from untrusted text before printing it,
/// so a malicious export cannot inject escape sequences into the terminal.
pub fn sanitize_for_terminal(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != '\n' && c != '\t' { '\u{FFFD}' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_sites() {
        assert_eq!(host_of("https://www.Example.com/login").as_deref(), Some("example.com"));
        assert_eq!(host_of("example.com").as_deref(), Some("example.com"));
        assert_eq!(site_of("https://accounts.google.com/x").as_deref(), Some("google.com"));
        assert_eq!(site_of("https://login.bbc.co.uk").as_deref(), Some("bbc.co.uk"));
        assert_eq!(host_of("not a url"), None);
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_url("https://www.example.com/"), normalize_url("https://example.com"));
        assert_ne!(normalize_url("http://example.com"), normalize_url("https://example.com"));
    }

    #[test]
    fn times() {
        assert_eq!(parse_time("1700000000"), Some(1_700_000_000));
        assert_eq!(parse_time("1700000000000"), Some(1_700_000_000));
        assert_eq!(parse_time("1700000000000000"), Some(1_700_000_000));
        assert_eq!(parse_time("2023-11-14T22:13:20Z"), Some(1_700_000_000));
        assert_eq!(parse_time("2023-11-14T22:13:20.000Z"), Some(1_700_000_000));
        assert_eq!(parse_time("2023-11-14 22:13:20"), Some(1_700_000_000));
        assert!(parse_time("2023-11-14").is_some());
        assert_eq!(parse_time(""), None);
        assert_eq!(parse_time("garbage"), None);
    }

    #[test]
    fn lev() {
        assert_eq!(levenshtein_bounded("kitten", "sitting", 5), 3);
        assert_eq!(levenshtein_bounded("abc", "abc", 2), 0);
        assert_eq!(levenshtein_bounded("a", "abcdef", 2), 3);
    }

    #[test]
    fn sanitize() {
        assert_eq!(sanitize_for_terminal("a\x1b[2Jb"), "a\u{FFFD}[2Jb");
    }
}

//! Password and passphrase generation using the OS CSPRNG.
//!
//! Passphrases use the EFF Large Wordlist (7,776 words, ≈12.9 bits/word),
//! designed for dice-based generation. Entropy figures assume the attacker
//! knows the exact generation settings (Kerckhoffs's principle).

use anyhow::{Result, bail};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>/?~";
const AMBIGUOUS: &str = "Il1O0o|`'\"";

static WORDLIST_RAW: &str = include_str!("../assets/eff_large_wordlist.txt");

pub fn wordlist() -> Vec<&'static str> {
    WORDLIST_RAW.lines().filter_map(|l| l.split_whitespace().nth(1)).collect()
}

#[derive(Debug, Clone)]
pub struct PasswordSpec {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordSpec {
    fn default() -> Self {
        PasswordSpec { length: 20, lower: true, upper: true, digits: true, symbols: true, avoid_ambiguous: false }
    }
}

/// Generate a random password containing at least one character from each
/// selected class. Returns the password and its entropy in bits.
pub fn password(spec: &PasswordSpec) -> Result<(String, f64)> {
    if spec.length < 4 || spec.length > 1024 {
        bail!("length must be between 4 and 1024");
    }
    let filt =
        |s: &str| -> Vec<char> { s.chars().filter(|c| !(spec.avoid_ambiguous && AMBIGUOUS.contains(*c))).collect() };
    let mut classes: Vec<Vec<char>> = Vec::new();
    if spec.lower {
        classes.push(filt(LOWER));
    }
    if spec.upper {
        classes.push(filt(UPPER));
    }
    if spec.digits {
        classes.push(filt(DIGITS));
    }
    if spec.symbols {
        classes.push(filt(SYMBOLS));
    }
    if classes.is_empty() {
        bail!("select at least one character class");
    }
    if spec.length < classes.len() {
        bail!("length too short to include every selected character class");
    }
    let pool: Vec<char> = classes.iter().flatten().copied().collect();
    // Rejection sampling on whole passwords keeps the distribution uniform
    // over all passwords that satisfy the class constraints.
    loop {
        let pw: String = (0..spec.length).map(|_| crate::rng::choose(&pool)).collect();
        if classes.iter().all(|c| pw.chars().any(|ch| c.contains(&ch))) {
            let bits = spec.length as f64 * (pool.len() as f64).log2();
            return Ok((pw, bits));
        }
    }
}

#[derive(Debug, Clone)]
pub struct PassphraseSpec {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub add_number: bool,
}

impl Default for PassphraseSpec {
    fn default() -> Self {
        PassphraseSpec { words: 6, separator: "-".into(), capitalize: false, add_number: false }
    }
}

pub fn passphrase(spec: &PassphraseSpec) -> Result<(String, f64)> {
    if spec.words < 3 || spec.words > 64 {
        bail!("word count must be between 3 and 64");
    }
    let list = wordlist();
    debug_assert_eq!(list.len(), 7776);
    let mut words: Vec<String> = (0..spec.words)
        .map(|_| {
            let w = crate::rng::choose(&list);
            if spec.capitalize {
                let mut c = w.chars();
                match c.next() {
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                    None => String::new(),
                }
            } else {
                w.to_string()
            }
        })
        .collect();
    let mut bits = spec.words as f64 * (list.len() as f64).log2();
    if spec.add_number {
        let idx = crate::rng::below(words.len() as u64) as usize;
        let d = crate::rng::below(10);
        words[idx].push_str(&d.to_string());
        bits += 10f64.log2() + (spec.words as f64).log2();
    }
    Ok((words.join(&spec.separator), bits))
}

/// Generate a random PIN.
pub fn pin(len: usize) -> Result<(String, f64)> {
    if !(4..=64).contains(&len) {
        bail!("PIN length must be between 4 and 64");
    }
    let d: Vec<char> = DIGITS.chars().collect();
    Ok(((0..len).map(|_| crate::rng::choose(&d)).collect(), len as f64 * 10f64.log2()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_ok() {
        let w = wordlist();
        assert_eq!(w.len(), 7776);
        assert_eq!(w[0], "abacus");
    }

    #[test]
    fn password_classes() {
        for _ in 0..50 {
            let (p, bits) = password(&PasswordSpec::default()).unwrap();
            assert_eq!(p.chars().count(), 20);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| SYMBOLS.contains(c)));
            assert!(bits > 120.0);
        }
        let (p, _) = password(&PasswordSpec { avoid_ambiguous: true, length: 200, ..Default::default() }).unwrap();
        assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
        assert!(
            password(&PasswordSpec { lower: false, upper: false, digits: false, symbols: false, ..Default::default() })
                .is_err()
        );
    }

    #[test]
    fn passphrase_shape() {
        let (p, bits) = passphrase(&PassphraseSpec::default()).unwrap();
        assert_eq!(p.split('-').count(), 6);
        assert!((bits - 77.5).abs() < 0.1);
    }
}

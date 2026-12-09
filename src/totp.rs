//! TOTP (RFC 6238) / HOTP (RFC 4226) code generation, offline.

use anyhow::{Result, anyhow, bail};
use hmac::{KeyInit, Mac};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone)]
pub struct TotpConfig {
    pub secret: Zeroizing<Vec<u8>>,
    pub algo: Algo,
    pub digits: u32,
    pub period: u64,
}

fn decode_base32(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        bail!("empty TOTP secret");
    }
    data_encoding::BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| anyhow!("TOTP secret is not valid base32"))
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .next()
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| s.to_string())
}

/// Parse a bare base32 secret or an `otpauth://totp/...` URI.
pub fn parse(input: &str) -> Result<TotpConfig> {
    let input = input.trim();
    if input.to_ascii_lowercase().starts_with("otpauth://") {
        let u = url::Url::parse(input).map_err(|_| anyhow!("invalid otpauth URI"))?;
        if u.host_str().map(|h| h.eq_ignore_ascii_case("hotp")).unwrap_or(false) {
            bail!("HOTP (counter-based) codes are not supported, only TOTP");
        }
        let mut cfg = TotpConfig { secret: Zeroizing::new(Vec::new()), algo: Algo::Sha1, digits: 6, period: 30 };
        let mut have_secret = false;
        for (k, v) in u.query_pairs() {
            match k.to_ascii_lowercase().as_str() {
                "secret" => {
                    cfg.secret = Zeroizing::new(decode_base32(&v)?);
                    have_secret = true;
                }
                "algorithm" => {
                    cfg.algo = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => Algo::Sha1,
                        "SHA256" => Algo::Sha256,
                        "SHA512" => Algo::Sha512,
                        other => bail!("unsupported TOTP algorithm {other}"),
                    }
                }
                "digits" => {
                    cfg.digits = v.parse().map_err(|_| anyhow!("invalid digits"))?;
                }
                "period" => {
                    cfg.period = v.parse().map_err(|_| anyhow!("invalid period"))?;
                }
                _ => {}
            }
        }
        if !have_secret {
            bail!("otpauth URI has no secret");
        }
        if !(6..=10).contains(&cfg.digits) {
            bail!("unsupported digit count {}", cfg.digits);
        }
        if cfg.period == 0 || cfg.period > 86_400 {
            bail!("unsupported period {}", cfg.period);
        }
        return Ok(cfg);
    }
    Ok(TotpConfig { secret: Zeroizing::new(decode_base32(input)?), algo: Algo::Sha1, digits: 6, period: 30 })
}

fn hmac_digest(algo: Algo, key: &[u8], msg: &[u8]) -> Vec<u8> {
    macro_rules! run {
        ($h:ty) => {{
            let mut m = <hmac::Hmac<$h> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }};
    }
    match algo {
        Algo::Sha1 => run!(sha1::Sha1),
        Algo::Sha256 => run!(sha2::Sha256),
        Algo::Sha512 => run!(sha2::Sha512),
    }
}

/// RFC 4226 HOTP value for a counter.
pub fn hotp(cfg: &TotpConfig, counter: u64) -> String {
    let d = hmac_digest(cfg.algo, &cfg.secret, &counter.to_be_bytes());
    let off = (d[d.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(d[off]) & 0x7f) << 24)
        | (u32::from(d[off + 1]) << 16)
        | (u32::from(d[off + 2]) << 8)
        | u32::from(d[off + 3]);
    let modulus = 10u64.pow(cfg.digits);
    format!("{:0width$}", u64::from(bin) % modulus, width = cfg.digits as usize)
}

/// Current TOTP code and seconds remaining in the window.
pub fn totp_at(cfg: &TotpConfig, unix: u64) -> (String, u64) {
    let counter = unix / cfg.period;
    (hotp(cfg, counter), cfg.period - unix % cfg.period)
}

/// Turn a bare base32 secret into an `otpauth://` URI (formats such as
/// 1Password CSV and Apple Passwords expect URIs). URIs pass through.
pub fn to_otpauth_uri(secret_or_uri: &str, issuer: &str, account: &str) -> String {
    let s = secret_or_uri.trim();
    if s.to_ascii_lowercase().starts_with("otpauth://") || s.is_empty() {
        return s.to_string();
    }
    let enc = |x: &str| url::form_urlencoded::byte_serialize(x.as_bytes()).collect::<String>().replace('+', "%20");
    let secret: String = s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    let label = if account.is_empty() { enc(issuer) } else { format!("{}:{}", enc(issuer), enc(account)) };
    format!("otpauth://totp/{label}?secret={secret}&issuer={}", enc(issuer))
}

#[allow(dead_code)]
pub fn label_of(uri: &str) -> Option<String> {
    let u = url::Url::parse(uri).ok()?;
    Some(percent_decode(u.path().trim_start_matches('/')))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B test vectors.
    fn cfg(algo: Algo, key: &[u8]) -> TotpConfig {
        TotpConfig { secret: Zeroizing::new(key.to_vec()), algo, digits: 8, period: 30 }
    }

    #[test]
    fn rfc6238_vectors() {
        let k1 = b"12345678901234567890";
        let k256 = b"12345678901234567890123456789012";
        let k512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, s1, s256, s512) in cases {
            assert_eq!(totp_at(&cfg(Algo::Sha1, k1), *t).0, *s1);
            assert_eq!(totp_at(&cfg(Algo::Sha256, k256), *t).0, *s256);
            assert_eq!(totp_at(&cfg(Algo::Sha512, k512), *t).0, *s512);
        }
    }

    #[test]
    fn parse_uri_and_secret() {
        let c = parse("otpauth://totp/Ex:alice?secret=JBSWY3DPEHPK3PXP&issuer=Ex&digits=8&algorithm=SHA256").unwrap();
        assert_eq!(c.digits, 8);
        assert_eq!(c.algo, Algo::Sha256);
        let c = parse("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(&*c.secret, b"Hello!\xde\xad\xbe\xef");
        assert!(parse("not base32 !!!").is_err());
        assert!(parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
    }

    #[test]
    fn uri_building() {
        let u = to_otpauth_uri("JBSWY3DPEHPK3PXP", "My Site", "a@b.c");
        assert!(u.starts_with("otpauth://totp/My%20Site:a%40b.c?secret=JBSWY3DPEHPK3PXP"));
        parse(&u).unwrap();
    }
}

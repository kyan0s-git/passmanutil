//! Encrypted vault container.
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! offset size  field
//! 0      8     magic "PMUVAULT"
//! 8      1     container version (1)
//! 9      1     KDF id (1 = Argon2id v1.3)
//! 10     4     Argon2 memory cost in KiB
//! 14     4     Argon2 time cost (iterations)
//! 18     4     Argon2 parallelism (lanes)
//! 22     32    salt (random)
//! 54     24    XChaCha20-Poly1305 nonce (random, fresh on every save)
//! 78     ...   ciphertext || 16-byte Poly1305 tag
//! ```
//!
//! The whole 78-byte header is authenticated as AEAD associated data, so any
//! tampering with the KDF parameters, salt or nonce makes decryption fail.
//!
//! Default KDF parameters follow RFC 9106 §4 ("second recommended option":
//! Argon2id, t=3, p=4, m=64 MiB), which exceeds the OWASP Password Storage
//! Cheat Sheet minimum (m=19 MiB, t=2, p=1).

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::model::Vault;

pub const MAGIC: &[u8; 8] = b"PMUVAULT";
pub const CONTAINER_VERSION: u8 = 1;
pub const KDF_ARGON2ID: u8 = 1;
pub const HEADER_LEN: usize = 78;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Upper bounds accepted when *reading* a vault. They stop a malicious file
/// from making us allocate huge memory or spin for hours.
const MAX_M_COST_KIB: u32 = 4 * 1024 * 1024; // 4 GiB
const MIN_M_COST_KIB: u32 = 8 * 1024; // 8 MiB
const MAX_T_COST: u32 = 64;
const MAX_P_COST: u32 = 64;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("not a passmanutil vault (bad magic bytes)")]
    NotAVault,
    #[error("vault file is truncated or too small")]
    Truncated,
    #[error("unsupported vault container version {0}; please upgrade passmanutil")]
    UnsupportedVersion(u8),
    #[error("unsupported key-derivation function id {0}")]
    UnsupportedKdf(u8),
    #[error("vault KDF parameters are out of the accepted safe range (m={m} KiB, t={t}, p={p})")]
    BadParams { m: u32, t: u32, p: u32 },
    #[error("decryption failed: wrong master password, or the vault file is corrupted or has been tampered with")]
    Decrypt,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("encryption failed")]
    Encrypt,
    #[error("vault contents are not valid: {0}")]
    Payload(String),
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 4 }
    }
}

impl KdfParams {
    /// Cheap parameters for unit tests only.
    #[cfg(test)]
    pub fn testing() -> Self {
        KdfParams { m_cost_kib: MIN_M_COST_KIB, t_cost: 1, p_cost: 1 }
    }

    fn validate(&self) -> Result<(), VaultError> {
        let ok = (MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib)
            && (1..=MAX_T_COST).contains(&self.t_cost)
            && (1..=MAX_P_COST).contains(&self.p_cost)
            && self.m_cost_kib >= 8 * self.p_cost;
        if ok { Ok(()) } else { Err(VaultError::BadParams { m: self.m_cost_kib, t: self.t_cost, p: self.p_cost }) }
    }
}

fn derive_key(password: &[u8], salt: &[u8], p: &KdfParams) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    p.validate()?;
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32)).map_err(|e| VaultError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(password, salt, key.as_mut()).map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(key)
}

fn build_header(p: &KdfParams, salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN);
    h.extend_from_slice(MAGIC);
    h.push(CONTAINER_VERSION);
    h.push(KDF_ARGON2ID);
    h.extend_from_slice(&p.m_cost_kib.to_le_bytes());
    h.extend_from_slice(&p.t_cost.to_le_bytes());
    h.extend_from_slice(&p.p_cost.to_le_bytes());
    h.extend_from_slice(salt);
    h.extend_from_slice(nonce);
    debug_assert_eq!(h.len(), HEADER_LEN);
    h
}

/// Quick check whether bytes look like a vault container.
pub fn is_vault(bytes: &[u8]) -> bool {
    bytes.len() >= MAGIC.len() && &bytes[..MAGIC.len()] == MAGIC
}

/// Encrypt raw plaintext bytes into a container.
pub fn seal_bytes(plaintext: &[u8], password: &str, p: &KdfParams) -> Result<Vec<u8>, VaultError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    crate::rng::fill(&mut salt);
    crate::rng::fill(&mut nonce);
    let key = derive_key(password.as_bytes(), &salt, p)?;
    let header = build_header(p, &salt, &nonce);
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| VaultError::Encrypt)?;
    let xnonce = XNonce::from(nonce);
    let ct = cipher.encrypt(&xnonce, Payload { msg: plaintext, aad: &header }).map_err(|_| VaultError::Encrypt)?;
    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a container into raw plaintext bytes (zeroized on drop).
pub fn open_bytes(data: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if !is_vault(data) {
        return Err(VaultError::NotAVault);
    }
    if data.len() < HEADER_LEN + TAG_LEN {
        return Err(VaultError::Truncated);
    }
    let version = data[8];
    if version != CONTAINER_VERSION {
        return Err(VaultError::UnsupportedVersion(version));
    }
    if data[9] != KDF_ARGON2ID {
        return Err(VaultError::UnsupportedKdf(data[9]));
    }
    let rd = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let p = KdfParams { m_cost_kib: rd(10), t_cost: rd(14), p_cost: rd(18) };
    p.validate()?;
    let salt = &data[22..22 + SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[54..54 + NONCE_LEN]);
    let header = &data[..HEADER_LEN];
    let key = derive_key(password.as_bytes(), salt, &p)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| VaultError::Decrypt)?;
    let pt = cipher
        .decrypt(&XNonce::from(nonce), Payload { msg: &data[HEADER_LEN..], aad: header })
        .map_err(|_| VaultError::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

/// Read the KDF parameters stored in a container header (without decrypting).
pub fn params_of(data: &[u8]) -> Option<KdfParams> {
    if !is_vault(data) || data.len() < HEADER_LEN {
        return None;
    }
    let rd = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    Some(KdfParams { m_cost_kib: rd(10), t_cost: rd(14), p_cost: rd(18) })
}

/// Serialize and encrypt a vault.
pub fn seal_vault(vault: &Vault, password: &str, p: &KdfParams) -> Result<Vec<u8>, VaultError> {
    let mut json = serde_json::to_vec(vault).map_err(|e| VaultError::Payload(e.to_string()))?;
    let r = seal_bytes(&json, password, p);
    json.zeroize();
    r
}

/// Decrypt and deserialize a vault.
pub fn open_vault(data: &[u8], password: &str) -> Result<Vault, VaultError> {
    let pt = open_bytes(data, password)?;
    parse_vault_json(&pt)
}

/// Parse decrypted vault JSON, rejecting future format versions.
pub fn parse_vault_json(pt: &[u8]) -> Result<Vault, VaultError> {
    let v: Vault = serde_json::from_slice(pt).map_err(|e| VaultError::Payload(e.to_string()))?;
    if v.format_version > crate::model::VAULT_FORMAT_VERSION {
        return Err(VaultError::Payload(format!(
            "vault data format {} is newer than this program supports ({})",
            v.format_version,
            crate::model::VAULT_FORMAT_VERSION
        )));
    }
    Ok(v)
}

/// A derived vault key held for the duration of an unlocked session.
///
/// Saving re-uses the key and salt but always draws a fresh random 192-bit
/// nonce, which XChaCha20-Poly1305 is designed for. Changing the master
/// password (or KDF parameters) creates a new `VaultKey` with a new salt.
pub struct VaultKey {
    key: Zeroizing<[u8; 32]>,
    salt: [u8; SALT_LEN],
    params: KdfParams,
}

struct Header {
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
}

fn parse_header(data: &[u8]) -> Result<Header, VaultError> {
    if !is_vault(data) {
        return Err(VaultError::NotAVault);
    }
    if data.len() < HEADER_LEN + TAG_LEN {
        return Err(VaultError::Truncated);
    }
    if data[8] != CONTAINER_VERSION {
        return Err(VaultError::UnsupportedVersion(data[8]));
    }
    if data[9] != KDF_ARGON2ID {
        return Err(VaultError::UnsupportedKdf(data[9]));
    }
    let rd = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let params = KdfParams { m_cost_kib: rd(10), t_cost: rd(14), p_cost: rd(18) };
    params.validate()?;
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[22..22 + SALT_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[54..54 + NONCE_LEN]);
    Ok(Header { params, salt, nonce })
}

impl VaultKey {
    /// Derive a key for a brand-new vault (random salt).
    pub fn create(password: &str, params: KdfParams) -> Result<Self, VaultError> {
        let mut salt = [0u8; SALT_LEN];
        crate::rng::fill(&mut salt);
        let key = derive_key(password.as_bytes(), &salt, &params)?;
        Ok(VaultKey { key, salt, params })
    }

    /// Derive the key for an existing container and decrypt it.
    pub fn unlock(data: &[u8], password: &str) -> Result<(Self, Zeroizing<Vec<u8>>), VaultError> {
        let header = parse_header(data)?;
        let key = derive_key(password.as_bytes(), &header.salt, &header.params)?;
        let vk = VaultKey { key, salt: header.salt, params: header.params };
        let pt = vk.open(data)?;
        Ok((vk, pt))
    }

    pub fn params(&self) -> KdfParams {
        self.params
    }

    /// Encrypt plaintext with this key and a fresh random nonce.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        let mut nonce = [0u8; NONCE_LEN];
        crate::rng::fill(&mut nonce);
        let header = build_header(&self.params, &self.salt, &nonce);
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_ref()).map_err(|_| VaultError::Encrypt)?;
        let ct = cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: &header })
            .map_err(|_| VaultError::Encrypt)?;
        let mut out = header;
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt a container produced with this key.
    pub fn open(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let h = parse_header(data)?;
        if h.salt != self.salt || h.params != self.params {
            return Err(VaultError::Decrypt);
        }
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_ref()).map_err(|_| VaultError::Decrypt)?;
        let pt = cipher
            .decrypt(&XNonce::from(h.nonce), Payload { msg: &data[HEADER_LEN..], aad: &data[..HEADER_LEN] })
            .map_err(|_| VaultError::Decrypt)?;
        Ok(Zeroizing::new(pt))
    }

    /// Check (in constant time) that `password` derives this same key. Used
    /// to re-prompt before revealing protected entries.
    pub fn verify_password(&self, password: &str) -> bool {
        match derive_key(password.as_bytes(), &self.salt, &self.params) {
            Ok(k) => {
                let mut diff = 0u8;
                for (a, b) in k.iter().zip(self.key.iter()) {
                    diff |= a ^ b;
                }
                diff == 0
            }
            Err(_) => false,
        }
    }

    pub fn seal_vault(&self, vault: &Vault) -> Result<Vec<u8>, VaultError> {
        let mut json = serde_json::to_vec(vault).map_err(|e| VaultError::Payload(e.to_string()))?;
        let r = self.seal(&json);
        json.zeroize();
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;

    fn sample() -> Vault {
        let mut v = Vault::new();
        let mut e = Entry::new();
        e.title = "Example".into();
        e.password = "hunter2".into();
        v.entries.push(e);
        v
    }

    #[test]
    fn roundtrip() {
        let v = sample();
        let blob = seal_vault(&v, "correct horse", &KdfParams::testing()).unwrap();
        assert!(is_vault(&blob));
        let back = open_vault(&blob, "correct horse").unwrap();
        assert_eq!(back.entries[0].password, "hunter2");
    }

    #[test]
    fn wrong_password_fails() {
        let blob = seal_vault(&sample(), "a", &KdfParams::testing()).unwrap();
        assert!(matches!(open_vault(&blob, "b"), Err(VaultError::Decrypt)));
    }

    #[test]
    fn tamper_detected() {
        let mut blob = seal_vault(&sample(), "pw", &KdfParams::testing()).unwrap();
        // Flip a bit in the ciphertext.
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert!(matches!(open_vault(&blob, "pw"), Err(VaultError::Decrypt)));
        // Flip a bit in the salt (header is AAD).
        let mut blob2 = seal_vault(&sample(), "pw", &KdfParams::testing()).unwrap();
        blob2[30] ^= 1;
        assert!(open_vault(&blob2, "pw").is_err());
    }

    #[test]
    fn hostile_params_rejected() {
        let mut blob = seal_vault(&sample(), "pw", &KdfParams::testing()).unwrap();
        blob[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(open_vault(&blob, "pw"), Err(VaultError::BadParams { .. })));
    }

    #[test]
    fn truncated_and_garbage() {
        assert!(matches!(open_vault(b"hello", "pw"), Err(VaultError::NotAVault)));
        assert!(matches!(open_vault(b"PMUVAULT\x01", "pw"), Err(VaultError::Truncated)));
    }

    #[test]
    fn session_key() {
        let v = sample();
        let k = VaultKey::create("pw", KdfParams::testing()).unwrap();
        let a = k.seal_vault(&v).unwrap();
        let b = k.seal_vault(&v).unwrap();
        assert_ne!(a[54..78], b[54..78], "fresh nonce per save");
        assert_eq!(a[22..54], b[22..54], "same salt within a session");
        let (k2, pt) = VaultKey::unlock(&a, "pw").unwrap();
        assert_eq!(parse_vault_json(&pt).unwrap().entries[0].password, "hunter2");
        assert!(k2.verify_password("pw"));
        assert!(!k2.verify_password("nope"));
        assert!(VaultKey::unlock(&a, "nope").is_err());
        assert!(open_vault(&a, "pw").is_ok());
        // A container from another key is rejected by `open`.
        let other = VaultKey::create("pw", KdfParams::testing()).unwrap().seal_vault(&v).unwrap();
        assert!(k.open(&other).is_err());
    }

    #[test]
    fn nonces_differ() {
        let v = sample();
        let a = seal_vault(&v, "pw", &KdfParams::testing()).unwrap();
        let b = seal_vault(&v, "pw", &KdfParams::testing()).unwrap();
        assert_ne!(a[22..78], b[22..78]);
    }
}

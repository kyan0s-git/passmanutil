//! Loading and saving encrypted vault files on disk.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::crypto::{self, KdfParams, VaultKey};
use crate::model::Vault;
use crate::storage;

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// An unlocked vault: decrypted contents plus the derived key.
pub struct VaultSession {
    pub path: PathBuf,
    pub vault: Vault,
    key: VaultKey,
    /// Hash of the file as last read/written, to detect concurrent edits.
    disk_digest: [u8; 32],
}

impl VaultSession {
    /// Open and decrypt an existing vault.
    pub fn open(path: &Path, password: &str) -> Result<Self> {
        if !path.exists() {
            bail!("vault {} does not exist (create it with `passmanutil init`)", path.display());
        }
        let data = storage::read_file_limited(path)?;
        let (key, pt) =
            VaultKey::unlock(&data, password).with_context(|| format!("cannot open vault {}", path.display()))?;
        let vault = crypto::parse_vault_json(&pt)?;
        Ok(VaultSession { path: path.to_path_buf(), vault, key, disk_digest: digest(&data) })
    }

    /// Create a new vault file (fails if it already exists).
    pub fn create(path: &Path, password: &str, params: KdfParams) -> Result<Self> {
        if path.exists() {
            bail!("{} already exists; refusing to overwrite an existing vault", path.display());
        }
        let key = VaultKey::create(password, params)?;
        let mut s = VaultSession { path: path.to_path_buf(), vault: Vault::new(), key, disk_digest: [0; 32] };
        s.write()?;
        Ok(s)
    }

    /// In-memory session for a vault that is not on disk yet (`import --create`).
    pub fn new_unsaved(path: &Path, password: &str, params: KdfParams) -> Result<Self> {
        if path.exists() {
            bail!("{} already exists", path.display());
        }
        Ok(VaultSession {
            path: path.to_path_buf(),
            vault: Vault::new(),
            key: VaultKey::create(password, params)?,
            disk_digest: [0; 32],
        })
    }

    pub fn params(&self) -> KdfParams {
        self.key.params()
    }

    pub fn verify_password(&self, password: &str) -> bool {
        self.key.verify_password(password)
    }

    /// Has the file on disk changed since we last read or wrote it?
    pub fn changed_on_disk(&self) -> bool {
        match storage::read_file_limited(&self.path) {
            Ok(d) => digest(&d) != self.disk_digest,
            Err(_) => self.disk_digest != [0; 32],
        }
    }

    fn write(&mut self) -> Result<()> {
        let blob = self.key.seal_vault(&self.vault)?;
        // Verify that what we are about to write decrypts before replacing
        // the old file.
        drop(
            self.key
                .open(&blob)
                .context("internal error: freshly encrypted vault failed verification; nothing was written")?,
        );
        if self.path.exists() {
            let old = storage::read_file_limited(&self.path)?;
            if crypto::is_vault(&old) {
                storage::write_atomic(&storage::backup_path(&self.path), &old).context("cannot write backup copy")?;
            }
        }
        storage::write_atomic(&self.path, &blob)?;
        self.disk_digest = digest(&blob);
        Ok(())
    }

    /// Encrypt and atomically save, keeping the previous version as `.bak`.
    /// Refuses to overwrite changes made by another program since we opened it.
    pub fn save(&mut self) -> Result<()> {
        if self.changed_on_disk() {
            bail!(
                "{} was modified by another program since it was opened; refusing to overwrite it. Re-open the vault and try again",
                self.path.display()
            );
        }
        self.vault.touch();
        self.write()
    }

    /// Re-key the vault with a new master password and/or KDF parameters.
    pub fn change_password(&mut self, new_password: &str, params: KdfParams) -> Result<()> {
        if self.changed_on_disk() {
            bail!("{} was modified by another program since it was opened", self.path.display());
        }
        self.key = VaultKey::create(new_password, params)?;
        self.vault.touch();
        self.write()
    }
}

/// Open and decrypt a vault file (convenience wrapper).
pub fn load(path: &Path, password: &str) -> Result<(Vault, KdfParams)> {
    let s = VaultSession::open(path, password)?;
    let p = s.params();
    Ok((s.vault.clone(), p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_open_save_conflict() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("v.pmv");
        let params = KdfParams { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
        let mut s = VaultSession::create(&p, "pw", params).unwrap();
        s.vault.entries.push(crate::model::Entry::new());
        s.save().unwrap();
        assert!(storage::backup_path(&p).exists());
        let mut other = VaultSession::open(&p, "pw").unwrap();
        assert_eq!(other.vault.entries.len(), 1);
        other.vault.entries.clear();
        other.save().unwrap();
        // `s` is now stale and must not clobber `other`'s change.
        assert!(s.save().is_err());
        assert!(VaultSession::open(&p, "wrong").is_err());
        let mut fresh = VaultSession::open(&p, "pw").unwrap();
        fresh.change_password("new", params).unwrap();
        assert!(VaultSession::open(&p, "pw").is_err());
        assert!(VaultSession::open(&p, "new").is_ok());
    }
}

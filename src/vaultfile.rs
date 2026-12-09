//! Loading and saving encrypted vault files on disk.

use anyhow::{Context, Result, bail};
use std::path::Path;

use crate::crypto::{self, KdfParams};
use crate::model::Vault;
use crate::storage;

/// Open and decrypt a vault file.
pub fn load(path: &Path, password: &str) -> Result<(Vault, KdfParams)> {
    if !path.exists() {
        bail!("vault {} does not exist (create it with `passmanutil init`)", path.display());
    }
    let data = storage::read_file_limited(path)?;
    let params = crypto::params_of(&data).unwrap_or_default();
    let vault = crypto::open_vault(&data, password).with_context(|| format!("cannot open vault {}", path.display()))?;
    Ok((vault, params))
}

/// Encrypt and atomically save a vault, keeping the previous encrypted
/// version as `<vault>.bak`.
pub fn save(path: &Path, vault: &Vault, password: &str, params: &KdfParams) -> Result<()> {
    let blob = crypto::seal_vault(vault, password, params)?;
    // Self-check: make sure what we are about to write decrypts correctly
    // before replacing the old file.
    let check = crypto::open_bytes(&blob, password).context("internal error: freshly encrypted vault failed verification; nothing was written")?;
    drop(check);
    if path.exists() {
        let old = storage::read_file_limited(path)?;
        if crypto::is_vault(&old) {
            storage::write_atomic(&storage::backup_path(path), &old).context("cannot write backup copy")?;
        }
    }
    storage::write_atomic(path, &blob)
}

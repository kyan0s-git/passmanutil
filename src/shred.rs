//! Secure file deletion ("shredding").
//!
//! Procedure for each file:
//! 1. Refuse anything that is not a regular file (symlinks, directories,
//!    devices) and warn when other hard links would keep the data alive.
//! 2. Overwrite the full length `passes` times (random data, final pass
//!    zeros), calling fsync after every pass so the writes reach the device.
//! 3. Truncate to zero length and fsync.
//! 4. Rename the file several times to random names (scrubbing the original
//!    name from the directory entry), then delete it.
//!
//! **Limits (NIST SP 800-88 Rev. 1):** overwriting in place is effective on
//! traditional magnetic disks, but SSDs/flash (wear levelling), copy-on-write
//! or journaling filesystems (btrfs, ZFS, APFS), snapshots, cloud-synced
//! folders and backups may retain old copies. For those, rely on full-disk
//! encryption and avoid writing plaintext exports to disk in the first place.

use anyhow::{Context, Result, bail};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_PASSES: u32 = 3;
pub const MAX_PASSES: u32 = 35;

#[derive(Debug, Default)]
pub struct ShredOutcome {
    pub bytes: u64,
    pub warnings: Vec<String>,
}

/// Pre-flight checks without modifying anything. Returns warnings.
pub fn preflight(path: &Path) -> Result<Vec<String>> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("cannot access {}", path.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        bail!("{} is a symbolic link; refusing (shred the target file directly)", path.display());
    }
    if ft.is_dir() {
        bail!("{} is a directory; only files can be shredded", path.display());
    }
    if !ft.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut warnings = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            warnings.push(format!(
                "{} has {} hard links; the data stays reachable through the other link(s) until they are removed (contents will still be overwritten)",
                path.display(),
                meta.nlink()
            ));
        }
    }
    if meta.permissions().readonly() {
        warnings.push(format!("{} is read-only; it will be made writable to overwrite it", path.display()));
    }
    Ok(warnings)
}

fn overwrite(path: &Path, len: u64, passes: u32) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("cannot open {} for writing", path.display()))?;
    const CHUNK: usize = 1 << 20;
    let mut buf = vec![0u8; CHUNK];
    for pass in 0..passes {
        let last = pass + 1 == passes;
        f.seek(SeekFrom::Start(0))?;
        let mut remaining = len;
        while remaining > 0 {
            let n = remaining.min(CHUNK as u64) as usize;
            if last {
                buf[..n].fill(0);
            } else {
                crate::rng::fill(&mut buf[..n]);
            }
            f.write_all(&buf[..n]).with_context(|| format!("overwrite pass {} failed", pass + 1))?;
            remaining -= n as u64;
        }
        f.flush()?;
        f.sync_all().with_context(|| format!("fsync after pass {} failed", pass + 1))?;
    }
    f.set_len(0).context("truncate failed")?;
    f.sync_all().context("fsync after truncate failed")?;
    Ok(())
}

fn scramble_name(path: &Path) -> Result<PathBuf> {
    let mut current = path.to_path_buf();
    let len = path.file_name().map(|n| n.len()).unwrap_or(8).clamp(8, 64);
    for _ in 0..3 {
        let mut b = vec![0u8; len.div_ceil(2)];
        crate::rng::fill(&mut b);
        let mut name = crate::util::hex(&b);
        name.truncate(len);
        let next = current.with_file_name(name);
        if next.exists() {
            continue;
        }
        fs::rename(&current, &next).with_context(|| format!("rename of {} failed", current.display()))?;
        current = next;
    }
    Ok(current)
}

/// Securely shred one file. The caller must already have obtained
/// confirmation from the user.
pub fn shred_file(path: &Path, passes: u32) -> Result<ShredOutcome> {
    if passes == 0 || passes > MAX_PASSES {
        bail!("passes must be between 1 and {MAX_PASSES}");
    }
    let warnings = preflight(path)?;
    let meta = fs::metadata(path)?;
    if meta.permissions().readonly() {
        let mut p = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        fs::set_permissions(path, p).context("cannot make file writable")?;
    }
    let len = meta.len();
    overwrite(path, len, passes)?;
    let renamed = scramble_name(path)?;
    fs::remove_file(&renamed).with_context(|| format!("final delete of {} failed", renamed.display()))?;
    #[cfg(unix)]
    if let Some(dir) = renamed.parent() {
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(ShredOutcome { bytes: len, warnings })
}

/// Storage caveats to show to the user before shredding.
pub fn caveats() -> &'static str {
    "Note: on SSDs/flash storage, copy-on-write filesystems (APFS, btrfs, ZFS), \
     snapshots, cloud-synced folders and backups, old copies of the data may survive \
     overwriting. Full-disk encryption is the reliable protection there."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shreds_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("export.csv");
        fs::write(&p, b"name,url,username,password\nx,https://x,a,secret\n").unwrap();
        let out = shred_file(&p, 3).unwrap();
        assert_eq!(out.bytes, 48);
        assert!(!p.exists());
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 0, "no renamed leftovers");
    }

    #[test]
    fn refuses_dirs_and_symlinks() {
        let d = tempfile::tempdir().unwrap();
        assert!(shred_file(d.path(), 1).is_err());
        #[cfg(unix)]
        {
            let target = d.path().join("t");
            fs::write(&target, b"keep me").unwrap();
            let link = d.path().join("l");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(shred_file(&link, 1).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"keep me");
        }
    }

    #[test]
    fn empty_and_readonly() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("empty");
        fs::write(&p, b"").unwrap();
        shred_file(&p, 1).unwrap();
        let q = d.path().join("ro");
        fs::write(&q, b"data").unwrap();
        let mut perm = fs::metadata(&q).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(&q, perm).unwrap();
        shred_file(&q, 2).unwrap();
        assert!(!q.exists());
    }

    #[test]
    fn bad_passes() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, b"x").unwrap();
        assert!(shred_file(&p, 0).is_err());
        assert!(p.exists());
    }
}

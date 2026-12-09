//! Safe file I/O: size-limited reads, atomic owner-only writes, backups,
//! and process hardening.

use anyhow::{Context, Result, bail};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Largest input file we will read (256 MiB). Password exports are tiny; this
/// guards against accidentally pointing the tool at a disk image.
pub const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;

/// Read a regular file fully, refusing devices, FIFOs, directories and
/// oversized files.
pub fn read_file_limited(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::metadata(path).with_context(|| format!("cannot access {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.len() > MAX_INPUT_BYTES {
        bail!(
            "{} is {} bytes, larger than the {} byte safety limit",
            path.display(),
            meta.len(),
            MAX_INPUT_BYTES
        );
    }
    let mut f = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    Read::by_ref(&mut f)
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("cannot read {}", path.display()))?;
    if buf.len() as u64 > MAX_INPUT_BYTES {
        bail!("{} grew beyond the safety limit while reading", path.display());
    }
    Ok(buf)
}

/// Decode bytes as UTF-8 text, stripping a BOM. Falls back to UTF-16 (with
/// BOM), which some Windows tools produce.
pub fn decode_text(bytes: &[u8]) -> Result<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(rest.to_vec()).context("file is not valid UTF-8");
    }
    let utf16 = |le: bool, b: &[u8]| -> Result<String> {
        if b.len() % 2 != 0 {
            bail!("invalid UTF-16 data");
        }
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
            .collect();
        String::from_utf16(&units).context("invalid UTF-16 data")
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(true, rest);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(false, rest);
    }
    String::from_utf8(bytes.to_vec())
        .context("file is not valid UTF-8 (re-save it as UTF-8 and try again)")
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut b = [0u8; 8];
    crate::rng::fill(&mut b);
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = format!(".{}.{}.tmp", name, crate::util::hex(&b));
    path.with_file_name(tmp)
}

fn open_new_private(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

#[cfg(unix)]
fn sync_dir(path: &Path) {
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
}
#[cfg(not(unix))]
fn sync_dir(_path: &Path) {}

/// Atomically write `data` to `path` with owner-only permissions:
/// write to a temp file in the same directory, fsync, then rename over the
/// destination. A crash at any point leaves either the old or the new file
/// intact, never a half-written one.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Ok(m) = fs::symlink_metadata(path) {
        if m.file_type().is_symlink() {
            bail!("refusing to write through symbolic link {}", path.display());
        }
        if !m.is_file() {
            bail!("{} exists and is not a regular file", path.display());
        }
    }
    let tmp = temp_path_for(path);
    let result = (|| -> Result<()> {
        let mut f = open_new_private(&tmp)
            .with_context(|| format!("cannot create temporary file {}", tmp.display()))?;
        f.write_all(data).context("write failed")?;
        f.sync_all().context("fsync failed")?;
        drop(f);
        fs::rename(&tmp, path)
            .with_context(|| format!("cannot move temporary file into place at {}", path.display()))?;
        sync_dir(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Write a file that must not already exist unless `overwrite` is set.
pub fn write_new_file(path: &Path, data: &[u8], overwrite: bool) -> Result<()> {
    if path.exists() && !overwrite {
        bail!("{} already exists (use --force to overwrite)", path.display());
    }
    write_atomic(path, data)
}

/// Path of the rolling backup kept next to a vault.
pub fn backup_path(vault: &Path) -> PathBuf {
    let mut name = vault.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".bak");
    vault.with_file_name(name)
}

/// Harden the process: disable core dumps (which could contain decrypted
/// secrets) and, on Linux, mark the process non-dumpable so other processes
/// of the same user cannot ptrace it or read its memory via /proc.
pub fn harden_process() {
    #[cfg(unix)]
    unsafe {
        let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &lim);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_and_read() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("v.pmv");
        write_atomic(&p, b"one").unwrap();
        write_atomic(&p, b"two").unwrap();
        assert_eq!(read_file_limited(&p).unwrap(), b"two");
        // No temp files left behind.
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn refuse_overwrite() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.csv");
        write_new_file(&p, b"a", false).unwrap();
        assert!(write_new_file(&p, b"b", false).is_err());
        write_new_file(&p, b"b", true).unwrap();
    }

    #[test]
    fn decode_variants() {
        assert_eq!(decode_text(b"\xEF\xBB\xBFhi").unwrap(), "hi");
        assert_eq!(decode_text(&[0xFF, 0xFE, b'h', 0, b'i', 0]).unwrap(), "hi");
        assert!(decode_text(&[0xC3, 0x28]).is_err());
    }

    #[test]
    fn directory_rejected() {
        let d = tempfile::tempdir().unwrap();
        assert!(read_file_limited(d.path()).is_err());
    }
}

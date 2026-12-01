//! Writing the allowed-signers file and its revocation file as a pair (FTR-005).
//!
//! git reads both files on every check. The revocation file is renamed into place first, so a reader
//! between the two renames, or a crash there, sees the new revocation file beside the old allowed-signers
//! file: for a fixed list of user_ids the revocation file only grows, so that pair revokes at least what
//! the old pair did. The opposite order could pair a newly compromised key's entry with a revocation
//! file that lacks it.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Why the files could not be written.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("the allowed-signers file and the revocation file must be different files")]
    SamePath,
    #[error("cannot write {}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> WriteError + '_ {
    move |source| WriteError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// `<path>.sigillr-tmp.<pid>`, beside `path`, so the rename stays on one file system.
fn temp_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".sigillr-tmp.{}", std::process::id()));
    path.with_file_name(name)
}

/// Writes `text` to the temp file of `path`, flushed and synced; returns the temp path.
fn write_temp(path: &Path, text: &str) -> Result<PathBuf, WriteError> {
    let tmp = temp_path(path);
    let result = (|| {
        let mut f = File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.flush()?;
        f.sync_all()
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(path)(e));
    }
    Ok(tmp)
}

/// Syncs the directory holding `path`, so a rename into it survives a crash. Unix only: Windows cannot
/// open a directory for syncing, and its rename is already durable enough for this file.
fn sync_parent(path: &Path) -> Result<(), WriteError> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(io(path))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Writes both files so that git never reads a new allowed-signers file beside an older revocation file.
pub fn write_pair(
    signers_path: &Path,
    signers: &str,
    revocations_path: &Path,
    revocations: &str,
) -> Result<(), WriteError> {
    write_pair_inner(
        signers_path,
        signers,
        revocations_path,
        revocations,
        &mut || Ok(()),
    )
}

/// [`write_pair`] with a hook called between the two renames; an error from the hook stops the write
/// as an I/O error at that point would.
#[cfg(test)]
fn write_pair_with(
    signers_path: &Path,
    signers: &str,
    revocations_path: &Path,
    revocations: &str,
    between: &mut dyn FnMut() -> std::io::Result<()>,
) -> Result<(), WriteError> {
    write_pair_inner(
        signers_path,
        signers,
        revocations_path,
        revocations,
        between,
    )
}

fn write_pair_inner(
    signers_path: &Path,
    signers: &str,
    revocations_path: &Path,
    revocations: &str,
    between: &mut dyn FnMut() -> std::io::Result<()>,
) -> Result<(), WriteError> {
    if signers_path == revocations_path {
        return Err(WriteError::SamePath);
    }
    let rev_tmp = write_temp(revocations_path, revocations)?;
    let sig_tmp = match write_temp(signers_path, signers) {
        Ok(t) => t,
        Err(e) => {
            let _ = std::fs::remove_file(&rev_tmp);
            return Err(e);
        }
    };
    // FAULT (red-first): the allowed-signers file renamed first.
    if let Err(e) = std::fs::rename(&sig_tmp, signers_path) {
        let _ = std::fs::remove_file(&sig_tmp);
        let _ = std::fs::remove_file(&rev_tmp);
        return Err(io(signers_path)(e));
    }
    if let Err(e) = between() {
        let _ = std::fs::remove_file(&rev_tmp);
        return Err(io(revocations_path)(e));
    }
    if let Err(e) = std::fs::rename(&rev_tmp, revocations_path) {
        let _ = std::fs::remove_file(&rev_tmp);
        return Err(io(revocations_path)(e));
    }
    sync_parent(revocations_path)?;
    sync_parent(signers_path)
}

/// Writes one file by temp file, sync and rename (the revocation file when the allowed-signers file goes
/// to stdout).
pub fn write_one(path: &Path, text: &str) -> Result<(), WriteError> {
    let tmp = write_temp(path, text)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(path)(e));
    }
    sync_parent(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn paired_write_renames_revocations_first() {
        let dir = tempfile::tempdir().unwrap();
        let signers = dir.path().join("allowed");
        let revoked = dir.path().join("allowed.revoked");
        write_pair(&signers, "old signers\n", &revoked, "old revoked\n").unwrap();
        assert_eq!(read(&signers), "old signers\n");
        assert_eq!(read(&revoked), "old revoked\n");

        // Between the renames a reader sees the new revocation file beside the old allowed-signers file.
        let mut seen = None;
        write_pair_with(
            &signers,
            "new signers\n",
            &revoked,
            "new revoked\n",
            &mut || {
                seen = Some((read(&signers), read(&revoked)));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            seen,
            Some(("old signers\n".to_owned(), "new revoked\n".to_owned()))
        );
        assert_eq!(read(&signers), "new signers\n");
        assert_eq!(read(&revoked), "new revoked\n");

        // A failure before the second rename leaves the allowed-signers file unchanged and no temp file.
        let err = write_pair_with(
            &signers,
            "newer signers\n",
            &revoked,
            "newer revoked\n",
            &mut || Err(std::io::Error::other("held")),
        )
        .unwrap_err();
        assert!(matches!(err, WriteError::Io { .. }));
        assert_eq!(read(&signers), "new signers\n");
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().all(|n| !n.contains(".sigillr-tmp.")),
            "{names:?}"
        );

        assert!(matches!(
            write_pair(&signers, "x", &signers, "y"),
            Err(WriteError::SamePath)
        ));
    }

    #[test]
    fn write_one_replaces_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("r");
        write_one(&p, "a\n").unwrap();
        write_one(&p, "b\n").unwrap();
        assert_eq!(read(&p), "b\n");
        assert!(matches!(
            write_one(&dir.path().join("missing/r"), "x"),
            Err(WriteError::Io { .. })
        ));
    }
}

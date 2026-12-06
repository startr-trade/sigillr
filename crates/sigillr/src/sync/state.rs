//! `sigillr-mirror.json`, the copy's sync state (FTR-002's format, unchanged), and the
//! `sigillr-sync.lock` held for the whole sync.

use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sigillr_model::CommitId;
use sigillr_store::clone::{STATE_FILE, SYNC_LOCK_FILE};

use super::SyncError;

/// The copy's recorded state, written only after the ref moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorState {
    /// The clone address the copy follows.
    pub upstream: String,
    /// The pinned origin.
    pub instance: String,
    /// The verified head.
    pub head: CommitId,
    /// When the last sync finished, RFC 3339 UTC.
    pub synced_at: String,
    /// Commits verified over every sync of this copy.
    pub verified_commits: u64,
    /// Each restore this copy followed (DEF-008), oldest first. Absent in older state files
    /// and while empty, so FTR-002's format is unchanged for a copy that never followed one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restores: Vec<FollowedRestore>,
    /// The last full check of the copy (DEF-044): every object re-hashed and the whole chain
    /// verified, or the first clone, which verifies everything it fetches. Absent in older state
    /// files, which makes the next sync run one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_check: Option<FullCheck>,
}

/// When the copy was last fully checked, and against which pins (DEF-044).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullCheck {
    /// When, RFC 3339 UTC.
    pub at: String,
    /// The pinned instance and signers it was checked against, as text: other pins make the
    /// next sync check the whole copy again.
    pub pins: String,
}

/// Whether a full check is due: never done, done against other pins, unreadable, or at least
/// `every` ago (zero: always).
pub fn full_check_due(
    last: Option<&FullCheck>,
    pins: &str,
    every: std::time::Duration,
    now: time::OffsetDateTime,
) -> bool {
    let Some(last) = last else {
        return true;
    };
    if last.pins != pins || every.is_zero() {
        return true;
    }
    match time::OffsetDateTime::parse(&last.at, &time::format_description::well_known::Rfc3339) {
        Ok(at) => now - at >= every,
        Err(_) => true,
    }
}

/// A deliberate restore of the upstream that this copy followed (DEF-008): its head did not
/// descend from the copy's, and a valid restore notice named the copy's head or an ancestor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowedRestore {
    /// The head the restore discarded, as the notice names it.
    pub from: CommitId,
    /// The restored head: the notice's parent.
    pub to: CommitId,
    /// The notice commit.
    pub notice: CommitId,
    /// The copy's head before it followed the restore.
    pub discarded: CommitId,
}

/// Now, RFC 3339 UTC.
pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Reads the state file: `None` when it is missing; a corrupt one is `CopyInvalid`.
pub fn read(clone: &Path) -> Result<Option<MirrorState>, SyncError> {
    let path = clone.join(STATE_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SyncError::Local(format!("{}: {e}", path.display()))),
    };
    let state: MirrorState = serde_json::from_slice(&bytes)
        .map_err(|e| SyncError::CopyInvalid(format!("{STATE_FILE} is corrupt: {e}")))?;
    time::OffsetDateTime::parse(
        &state.synced_at,
        &time::format_description::well_known::Rfc3339,
    )
    .map_err(|_| SyncError::CopyInvalid(format!("{STATE_FILE} is corrupt: bad synced_at")))?;
    Ok(Some(state))
}

/// Writes the state file by temp file, `sync_all` and rename (directory fsync on Unix).
pub fn write(clone: &Path, state: &MirrorState) -> Result<(), SyncError> {
    let local = |e: std::io::Error| SyncError::Local(format!("{}: {e}", clone.display()));
    let tmp = clone.join(format!("{STATE_FILE}.tmp"));
    let mut text = serde_json::to_vec_pretty(state).map_err(|e| SyncError::Local(e.to_string()))?;
    text.push(b'\n');
    {
        let mut f = File::create(&tmp).map_err(local)?;
        f.write_all(&text).map_err(local)?;
        f.sync_all().map_err(local)?;
    }
    std::fs::rename(&tmp, clone.join(STATE_FILE)).map_err(local)?;
    #[cfg(unix)]
    if let Ok(d) = File::open(clone) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// The sync lock: an advisory lock on `<clone>/sigillr-sync.lock`, released when dropped or
/// when the process ends.
#[derive(Debug)]
pub struct SyncLock {
    file: File,
}

impl Drop for SyncLock {
    /// Unlocks before the file closes: a child forked by another thread holds a copy of the open
    /// file description until it execs, and closing alone would leave the lock held meanwhile.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl SyncLock {
    /// Takes the lock, or `Busy` at once if another sync holds it.
    pub fn take(clone: &Path) -> Result<SyncLock, SyncError> {
        let path = clone.join(SYNC_LOCK_FILE);
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| SyncError::Local(format!("{}: {e}", path.display())))?;
        match file.try_lock() {
            Ok(()) => Ok(SyncLock { file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(SyncError::Busy),
            Err(std::fs::TryLockError::Error(e)) => {
                Err(SyncError::Local(format!("{}: {e}", path.display())))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DEF-044: a full check is due when none was made, the pins differ, the time is unreadable
    /// or the interval has passed (zero: always); not otherwise.
    #[test]
    fn full_check_due_rule() {
        let now = time::OffsetDateTime::now_utc();
        let day = std::time::Duration::from_secs(24 * 3600);
        let at = |t: time::OffsetDateTime| FullCheck {
            at: t
                .format(&time::format_description::well_known::Rfc3339)
                .expect("format"),
            pins: "p".into(),
        };
        let hour_ago = at(now - time::Duration::hours(1));
        assert!(full_check_due(None, "p", day, now));
        assert!(!full_check_due(Some(&hour_ago), "p", day, now));
        assert!(full_check_due(Some(&hour_ago), "q", day, now));
        assert!(full_check_due(
            Some(&hour_ago),
            "p",
            std::time::Duration::ZERO,
            now
        ));
        assert!(full_check_due(
            Some(&at(now - time::Duration::hours(25))),
            "p",
            day,
            now
        ));
        let bad = FullCheck {
            at: "yesterday".into(),
            pins: "p".into(),
        };
        assert!(full_check_due(Some(&bad), "p", day, now));
    }

    #[test]
    fn state_file_round_trips_and_is_atomic() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(read(dir.path()).expect("missing"), None);
        let state = MirrorState {
            upstream: "https://sigillr.test/registry.git".into(),
            instance: "https://sigillr.test".into(),
            head: "0123456789abcdef0123456789abcdef01234567"
                .parse()
                .expect("id"),
            synced_at: now_rfc3339(),
            verified_commits: 7,
            restores: Vec::new(),
            full_check: None,
        };
        write(dir.path(), &state).expect("write");
        assert_eq!(read(dir.path()).expect("read"), Some(state.clone()));
        // FTR-002's field names, exactly
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join(STATE_FILE)).expect("bytes"))
                .expect("json");
        let mut keys: Vec<&str> = v
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "head",
                "instance",
                "synced_at",
                "upstream",
                "verified_commits"
            ]
        );
        // the temp file does not outlive the write
        assert!(!dir.path().join(format!("{STATE_FILE}.tmp")).exists());
        // a second write replaces the first in one rename
        let mut next = state.clone();
        next.verified_commits = 9;
        write(dir.path(), &next).expect("write");
        assert_eq!(
            read(dir.path()).expect("read").map(|s| s.verified_commits),
            Some(9)
        );
        // a corrupt file is CopyInvalid, never silently rebuilt
        std::fs::write(dir.path().join(STATE_FILE), b"{\"head\": 1").expect("corrupt");
        assert!(matches!(read(dir.path()), Err(SyncError::CopyInvalid(_))));
    }

    /// An FTR-008 state file from before DEF-008 (no `restores`) still parses; a followed
    /// restore round-trips.
    #[test]
    fn state_file_without_restores_parses() {
        let dir = tempfile::tempdir().expect("tempdir");
        let head = "0123456789abcdef0123456789abcdef01234567";
        std::fs::write(
            dir.path().join(STATE_FILE),
            format!(
                "{{\"upstream\": \"https://sigillr.test/registry.git\", \"instance\": \
                 \"https://sigillr.test\", \"head\": \"{head}\", \"synced_at\": \
                 \"2026-11-28T12:00:00Z\", \"verified_commits\": 3}}\n"
            ),
        )
        .expect("write");
        let st = read(dir.path()).expect("read").expect("present");
        assert!(st.restores.is_empty());
        assert_eq!(st.head.to_string(), head);
        let id: CommitId = head.parse().expect("id");
        let mut with = st.clone();
        with.restores.push(FollowedRestore {
            from: id,
            to: id,
            notice: id,
            discarded: id,
        });
        write(dir.path(), &with).expect("write");
        assert_eq!(read(dir.path()).expect("read"), Some(with));
    }

    #[test]
    fn lock_is_exclusive() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = SyncLock::take(dir.path()).expect("first");
        assert!(matches!(SyncLock::take(dir.path()), Err(SyncError::Busy)));
        drop(first);
        SyncLock::take(dir.path()).expect("again");
    }
}

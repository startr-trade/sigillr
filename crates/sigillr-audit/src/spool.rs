//! The durable local spool of audit events (R-2, R-5).
//!
//! Layout of the spool directory:
//! - `spool.lock`: held with an exclusive lock by the one process that owns the spool;
//! - `instance`: this instance's id (a UUIDv4), created once and kept across restarts;
//! - `head`: `<seq> <hex sha256 of that line>`, rewritten when a segment closes;
//! - `seg-<first seq:012>.jsonl`: append-only segments of event lines.
//!
//! Each line is the event's `to_json_line` with three envelope fields first:
//! `{"seq":N,"instance":"<id>","prev":"sha256:<hex>"|null,"kind":…}`. `prev` is the SHA-256 of
//! the previous line's bytes as stored, LF included.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sigillr_model::AuditEvent;
use time::OffsetDateTime;

use crate::verify::{ChainError, ChainState};
use crate::{AuditError, hex, sha256};

const LOCK_FILE: &str = "spool.lock";
const INSTANCE_FILE: &str = "instance";
const HEAD_FILE: &str = "head";

/// A segment file of the spool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// The seq of its first line; also its file name (`seg-<first_seq:012>.jsonl`).
    pub first_seq: u64,
    /// Its path.
    pub path: PathBuf,
    /// Its length in bytes.
    pub bytes: u64,
    /// The `at` of its first event, which dates the object key.
    pub first_at: OffsetDateTime,
}

#[derive(Debug)]
struct OpenSegment {
    file: File,
    seg: Segment,
    opened: Instant,
}

#[derive(Debug)]
struct State {
    head_seq: u64,
    head_hash: Option<[u8; 32]>,
    /// The `head` file is behind `head_seq`.
    head_dirty: bool,
    open: Option<OpenSegment>,
    closed: VecDeque<Segment>,
    total: u64,
    batch_max_bytes: u64,
    /// The owning sink has gone; the lock is released and nothing more is written.
    released: bool,
    lock: Option<File>,
}

/// The local spool: one writer process, append-only segments, one hash chain per instance.
#[derive(Debug)]
pub struct Spool {
    dir: PathBuf,
    instance: String,
    max_bytes: u64,
    state: Mutex<State>,
}

fn other(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

fn seg_name(first_seq: u64) -> String {
    format!("seg-{first_seq:012}.jsonl")
}

fn parse_seg_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("seg-")?.strip_suffix(".jsonl")?;
    if digits.len() != 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// fsync a directory, on Unix. Elsewhere a directory cannot be opened as a file, and the call
/// succeeds without doing anything, as the registry store's does (DEF-013).
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// fsync a directory, on Unix; here it succeeds without doing anything (DEF-013).
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Writes `contents` to `dir/name` atomically (temporary file, fsync, rename, fsync of the dir).
fn write_atomic(dir: &Path, name: &str, contents: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(name))?;
    sync_dir(dir)
}

/// The `at` of a stored line.
fn line_at(line: &[u8]) -> Option<OffsetDateTime> {
    let v: serde_json::Value = serde_json::from_slice(line).ok()?;
    let at = v.get("at")?.as_str()?;
    sigillr_model::format::parse_rfc3339(at).ok()
}

/// The stored line of `e` as seq `seq` of `instance`, chained to the line hashed `prev`.
pub(crate) fn envelope(
    seq: u64,
    instance: &str,
    prev: Option<&[u8; 32]>,
    e: &AuditEvent,
) -> Vec<u8> {
    let body = e.to_json_line();
    let mut line = Vec::with_capacity(body.len() + 128);
    line.extend_from_slice(b"{\"seq\":");
    line.extend_from_slice(seq.to_string().as_bytes());
    line.extend_from_slice(b",\"instance\":\"");
    line.extend_from_slice(instance.as_bytes());
    line.extend_from_slice(b"\",\"prev\":");
    match prev {
        Some(h) => {
            line.extend_from_slice(b"\"sha256:");
            line.extend_from_slice(hex(h).as_bytes());
            line.push(b'"');
        }
        None => line.extend_from_slice(b"null"),
    }
    // `to_json_line` is `{"kind":…}\n`: continue the object after its opening brace.
    line.push(b',');
    line.extend_from_slice(body.strip_prefix(b"{").unwrap_or(&body));
    line
}

fn parse_head(s: &str) -> Option<(u64, [u8; 32])> {
    let (seq, h) = s.trim().split_once(' ')?;
    let seq = seq.parse().ok()?;
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some((seq, out))
}

/// What `sigillr audit status` prints: read from the spool directory without taking its lock,
/// so it works beside the running service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolStatus {
    /// The instance id (`None` before the first start).
    pub instance: Option<String>,
    /// The segments waiting for upload (the open one included).
    pub segments: usize,
    /// Their bytes.
    pub bytes: u64,
    /// The first seq of the oldest waiting segment.
    pub oldest_first_seq: Option<u64>,
    /// The last seq the head file records (it is rewritten when a segment closes).
    pub head_seq: Option<u64>,
}

/// Reads [`SpoolStatus`] of the spool in `dir`.
pub fn inspect(dir: &Path) -> io::Result<SpoolStatus> {
    let instance = match fs::read_to_string(dir.join(INSTANCE_FILE)) {
        Ok(s) => Some(s.trim().to_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let head_seq = match fs::read_to_string(dir.join(HEAD_FILE)) {
        Ok(s) => parse_head(&s).map(|(seq, _)| seq),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let mut segments = 0;
    let mut bytes = 0;
    let mut oldest: Option<u64> = None;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(first) = name.to_str().and_then(parse_seg_name) else {
            continue;
        };
        segments += 1;
        bytes += entry.metadata()?.len();
        oldest = Some(oldest.map_or(first, |o: u64| o.min(first)));
    }
    Ok(SpoolStatus {
        instance,
        segments,
        bytes,
        oldest_first_seq: oldest,
        head_seq,
    })
}

impl Spool {
    /// Opens the spool in `dir` (creating it when new), or recovers it after a crash: takes the
    /// exclusive lock (a second process fails here), truncates a torn last line, re-derives the
    /// head from the last full line, and verifies the chain of the segments not yet uploaded.
    /// Every segment found is closed; the next append starts a new one. `max_bytes` bounds the
    /// whole spool.
    pub fn open(dir: &Path, max_bytes: u64) -> Result<Spool, AuditError> {
        fs::create_dir_all(dir)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(LOCK_FILE))?;
        if let Err(e) = lock.try_lock() {
            return Err(AuditError::Spool(match e {
                fs::TryLockError::WouldBlock => other(format!(
                    "the spool {} is locked by another process",
                    dir.display()
                )),
                fs::TryLockError::Error(e) => e,
            }));
        }

        let instance = match fs::read_to_string(dir.join(INSTANCE_FILE)) {
            Ok(s) => {
                let s = s.trim().to_owned();
                uuid::Uuid::parse_str(&s).map_err(|_| {
                    AuditError::Config(format!("bad instance id in {}", dir.display()))
                })?;
                s
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let id = uuid::Uuid::new_v4().to_string();
                write_atomic(dir, INSTANCE_FILE, format!("{id}\n").as_bytes())?;
                id
            }
            Err(e) => return Err(e.into()),
        };

        let head_file = match fs::read_to_string(dir.join(HEAD_FILE)) {
            Ok(s) => Some(parse_head(&s).ok_or_else(|| {
                AuditError::Config(format!("bad head file in {}", dir.display()))
            })?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };

        let mut firsts: Vec<u64> = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if let Some(first) = entry.file_name().to_str().and_then(parse_seg_name) {
                firsts.push(first);
            }
        }
        firsts.sort_unstable();

        // A crash during append leaves at most a torn last line, in the newest segment.
        if let Some(&last) = firsts.last() {
            let path = dir.join(seg_name(last));
            let mut f = OpenOptions::new().read(true).write(true).open(&path)?;
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes)?;
            let keep = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
            if keep < bytes.len() {
                tracing::warn!(
                    target: "sigillr::audit",
                    segment = last,
                    torn_bytes = bytes.len() - keep,
                    "truncating a torn last line of the audit spool"
                );
                f.set_len(keep as u64)?;
                f.sync_all()?;
            }
            if keep == 0 {
                drop(f);
                fs::remove_file(&path)?;
                sync_dir(dir)?;
                firsts.pop();
            }
        }

        let mut chain = ChainState::default();
        let mut closed = VecDeque::new();
        let mut total = 0;
        for first in firsts {
            let path = dir.join(seg_name(first));
            let f = File::open(&path)?;
            let mut reader = BufReader::new(f);
            let mut line = Vec::new();
            let mut bytes = 0u64;
            let mut first_at = None;
            let mut expect = first;
            loop {
                line.clear();
                let n = reader.read_until(b'\n', &mut line)?;
                if n == 0 {
                    break;
                }
                bytes += n as u64;
                let seq = chain.feed(&line).map_err(|e| AuditError::Chain {
                    seq: match e {
                        ChainError::Gap { expected, .. } => expected,
                        ChainError::BadPrev { seq } | ChainError::Malformed { seq } => seq,
                    },
                })?;
                if seq != expect {
                    return Err(AuditError::Chain { seq: expect });
                }
                expect += 1;
                if first_at.is_none() {
                    first_at = Some(line_at(&line).ok_or(AuditError::Chain { seq })?);
                }
            }
            let Some(first_at) = first_at else {
                // An empty closed segment holds nothing to upload.
                fs::remove_file(&path)?;
                continue;
            };
            total += bytes;
            closed.push_back(Segment {
                first_seq: first,
                path,
                bytes,
                first_at,
            });
        }

        let (head_seq, head_hash) = match (chain.last(), head_file) {
            (Some((seq, _)), Some((hseq, hhash))) if hseq > seq => {
                // The head file is ahead of every spooled line; never reuse a seq.
                tracing::warn!(target: "sigillr::audit", head = hseq, spooled = seq, "audit head file is ahead of the spool");
                (hseq, Some(hhash))
            }
            (Some((seq, hash)), _) => (seq, Some(hash)),
            (None, Some((seq, hash))) => (seq, Some(hash)),
            (None, None) => (0, None),
        };
        let head_dirty = head_file.map(|(s, _)| s) != Some(head_seq) && head_seq > 0;

        let spool = Spool {
            dir: dir.to_path_buf(),
            instance,
            max_bytes,
            state: Mutex::new(State {
                head_seq,
                head_hash,
                head_dirty,
                open: None,
                closed,
                total,
                batch_max_bytes: u64::MAX,
                released: false,
                lock: Some(lock),
            }),
        };
        {
            let mut st = spool.lock_state();
            spool.write_head(&mut st)?;
        }
        Ok(spool)
    }

    /// Sets the size at which the open segment is closed before the next line is appended
    /// (`SIGILLR_AUDIT_BATCH_MAX_BYTES`); unlimited until set.
    pub fn set_batch_max_bytes(&self, n: u64) {
        self.lock_state().batch_max_bytes = n.max(1);
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write_head(&self, st: &mut State) -> io::Result<()> {
        if !st.head_dirty {
            return Ok(());
        }
        if let Some(h) = st.head_hash {
            write_atomic(
                &self.dir,
                HEAD_FILE,
                format!("{} {}\n", st.head_seq, hex(&h)).as_bytes(),
            )?;
        }
        st.head_dirty = false;
        Ok(())
    }

    fn close_locked(&self, st: &mut State) {
        if let Some(open) = st.open.take() {
            if open.seg.bytes == 0 {
                drop(open.file);
                let _ = fs::remove_file(&open.seg.path);
                return;
            }
            st.closed.push_back(open.seg);
            if let Err(e) = self.write_head(st) {
                // `remove` rewrites it before any segment is deleted.
                tracing::error!(target: "sigillr::audit", error = %e, "cannot write the audit spool head");
            }
        }
    }

    /// This instance's id.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Appends `e` as the next line of the chain and fsyncs it before returning its seq, so an
    /// event whose append returned survives a crash. Never refuses for size: an event is never
    /// dropped (B-079), so a line that takes the spool over its `max_bytes` is still written
    /// ([`Spool::over_limit`] then says so). It fails only on an I/O error.
    pub fn append(&self, e: &AuditEvent) -> Result<u64, AuditError> {
        let mut st = self.lock_state();
        if st.released {
            return Err(other("the audit spool was released").into());
        }
        let seq = st.head_seq + 1;
        let line = envelope(seq, &self.instance, st.head_hash.as_ref(), e);
        let len = line.len() as u64;
        let batch_max = st.batch_max_bytes;
        if st
            .open
            .as_ref()
            .is_some_and(|o| o.seg.bytes > 0 && o.seg.bytes + len > batch_max)
        {
            self.close_locked(&mut st);
        }
        if st.open.is_none() {
            let path = self.dir.join(seg_name(seq));
            let file = OpenOptions::new()
                .append(true)
                .create_new(true)
                .open(&path)?;
            sync_dir(&self.dir)?;
            st.open = Some(OpenSegment {
                file,
                seg: Segment {
                    first_seq: seq,
                    path,
                    bytes: 0,
                    first_at: e.at,
                },
                opened: Instant::now(),
            });
        }
        let Some(open) = st.open.as_mut() else {
            return Err(other("no open audit segment").into());
        };
        let before = open.seg.bytes;
        let written = open
            .file
            .write_all(&line)
            .and_then(|()| open.file.sync_data());
        if let Err(err) = written {
            // Leave no partial line behind: the event was not stored.
            let _ = open.file.set_len(before);
            let _ = open.file.sync_data();
            return Err(err.into());
        }
        open.seg.bytes += len;
        st.total += len;
        st.head_seq = seq;
        st.head_hash = Some(sha256(&line));
        st.head_dirty = true;
        Ok(seq)
    }

    /// Closes the open segment if it holds at least `max_bytes` or was opened `max_age` ago.
    pub fn close_if_due(&self, max_bytes: u64, max_age: Duration) {
        let mut st = self.lock_state();
        if st.open.as_ref().is_some_and(|o| {
            o.seg.bytes > 0 && (o.seg.bytes >= max_bytes || o.opened.elapsed() >= max_age)
        }) {
            self.close_locked(&mut st);
        }
    }

    /// Closes the open segment, if any, so it can be uploaded (on shutdown).
    pub fn close_open(&self) {
        let mut st = self.lock_state();
        self.close_locked(&mut st);
    }

    /// The closed segments, oldest first; they are uploaded in this order.
    pub fn closed_segments(&self) -> Vec<Segment> {
        self.lock_state().closed.iter().cloned().collect()
    }

    /// Deletes a closed segment once its object is confirmed in the bucket.
    pub fn remove(&self, s: &Segment) -> Result<(), AuditError> {
        let mut st = self.lock_state();
        if st.released {
            return Err(other("the audit spool was released").into());
        }
        let Some(i) = st.closed.iter().position(|c| c.first_seq == s.first_seq) else {
            return Err(other(format!("segment {} is not a closed segment", s.first_seq)).into());
        };
        // The head must be on disk before the last line holding it goes, or a restart would
        // reuse sequence numbers.
        self.write_head(&mut st)?;
        let seg = st.closed.remove(i).unwrap_or_else(|| s.clone());
        match fs::remove_file(&seg.path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                st.closed.insert(i, seg);
                return Err(e.into());
            }
        }
        sync_dir(&self.dir)?;
        st.total = st.total.saturating_sub(seg.bytes);
        Ok(())
    }

    /// Bytes held in the spool, open segment included.
    pub fn spooled_bytes(&self) -> u64 {
        self.lock_state().total
    }

    /// The spool's limit (`SIGILLR_AUDIT_SPOOL_MAX`).
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Whether the spool holds more than its limit.
    pub fn over_limit(&self) -> bool {
        self.spooled_bytes() > self.max_bytes
    }

    /// The `at` of the oldest event not yet uploaded.
    pub fn oldest_unuploaded_at(&self) -> Option<OffsetDateTime> {
        let st = self.lock_state();
        st.closed.front().map(|s| s.first_at).or_else(|| {
            st.open
                .as_ref()
                .filter(|o| o.seg.bytes > 0)
                .map(|o| o.seg.first_at)
        })
    }

    /// The last seq appended.
    pub fn head_seq(&self) -> u64 {
        self.lock_state().head_seq
    }

    /// Gives the spool up: writes the head, releases the lock so another `Spool::open` (a new
    /// sink after a crash) can take it, and refuses every later append or remove.
    pub fn release(&self) {
        let mut st = self.lock_state();
        if st.released {
            return;
        }
        let _ = self.write_head(&mut st);
        st.open = None;
        st.released = true;
        if let Some(lock) = st.lock.take() {
            let _ = lock.unlock();
        }
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::verify_chain;
    use sigillr_model::{Actor, Subject, UserId};
    use time::macros::datetime;

    /// DEF-013 R-2: syncing the spool's directory succeeds on every system (on Unix it is
    /// synced, elsewhere it cannot be opened and is skipped), so the spool opens.
    #[test]
    fn spool_opens_where_a_directory_cannot_be_synced() {
        let dir = tempfile::tempdir().expect("tempdir");
        sync_dir(dir.path()).expect("the directory sync succeeds");
    }

    fn ev(i: usize) -> AuditEvent {
        AuditEvent {
            kind: "authorisation.revoked",
            at: datetime!(2026-11-22 10:00:00 UTC),
            actor: Actor::User(UserId::from_registry("alice").unwrap()),
            subjects: vec![Subject::Client(format!("client{i}"))],
            correlation_id: Some(format!("c{i}")),
        }
    }

    fn lines_of(spool: &Spool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut segs = spool.closed_segments();
        if let Some(o) = spool.lock_state().open.as_ref() {
            segs.push(o.seg.clone());
        }
        for s in segs {
            let bytes = fs::read(&s.path).unwrap();
            out.extend(bytes.split_inclusive(|&b| b == b'\n').map(<[u8]>::to_vec));
        }
        out
    }

    #[test]
    fn chain_verification_detects_gap_and_edit() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::open(dir.path(), 1 << 20).unwrap();
        spool.set_batch_max_bytes(700);
        for i in 0..10 {
            assert_eq!(spool.append(&ev(i)).unwrap(), i as u64 + 1);
        }
        assert!(spool.closed_segments().len() >= 2, "segments rolled over");
        let lines = lines_of(&spool);
        assert_eq!(lines.len(), 10);
        assert!(lines[0].starts_with(b"{\"seq\":1,\"instance\":\""));
        assert!(
            String::from_utf8_lossy(&lines[0])
                .contains("\"prev\":null,\"kind\":\"authorisation.revoked\"")
        );
        assert_eq!(verify_chain(lines.clone().into_iter()), Ok(10));

        let mut gap = lines.clone();
        gap.remove(4);
        assert_eq!(
            verify_chain(gap.into_iter()),
            Err(ChainError::Gap {
                expected: 5,
                found: 6
            })
        );

        let mut edited = lines.clone();
        let pos = edited[4].windows(7).position(|w| w == b"client4").unwrap();
        edited[4][pos] = b'C';
        assert_eq!(
            verify_chain(edited.into_iter()),
            Err(ChainError::BadPrev { seq: 6 })
        );

        let mut torn = lines;
        torn[3].truncate(10);
        assert_eq!(
            verify_chain(torn.into_iter()),
            Err(ChainError::Malformed { seq: 4 })
        );
    }

    #[test]
    fn recovery_truncates_torn_line() {
        let dir = tempfile::tempdir().unwrap();
        let instance;
        let last_path;
        {
            let spool = Spool::open(dir.path(), 1 << 20).unwrap();
            instance = spool.instance().to_owned();
            for i in 0..3 {
                spool.append(&ev(i)).unwrap();
            }
            last_path = spool.lock_state().open.as_ref().unwrap().seg.path.clone();
        }
        // A crash in the middle of the fourth append.
        let mut f = OpenOptions::new().append(true).open(&last_path).unwrap();
        f.write_all(b"{\"seq\":4,\"instance\":\"").unwrap();
        drop(f);

        let spool = Spool::open(dir.path(), 1 << 20).unwrap();
        assert_eq!(spool.instance(), instance, "the instance id is kept");
        assert_eq!(spool.head_seq(), 3);
        assert_eq!(spool.append(&ev(3)).unwrap(), 4);
        let lines = lines_of(&spool);
        assert_eq!(lines.len(), 4);
        assert_eq!(verify_chain(lines.into_iter()), Ok(4));

        // A second process cannot take the spool while it is held.
        assert!(matches!(
            Spool::open(dir.path(), 1 << 20),
            Err(AuditError::Spool(_))
        ));

        // After every segment is uploaded and removed, seqs continue from the head file.
        spool.close_open();
        for s in spool.closed_segments() {
            spool.remove(&s).unwrap();
        }
        assert_eq!(spool.spooled_bytes(), 0);
        drop(spool);
        let spool = Spool::open(dir.path(), 1 << 20).unwrap();
        assert_eq!(spool.append(&ev(4)).unwrap(), 5);
    }

    #[test]
    fn inspect_reads_without_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::open(dir.path(), 1 << 20).unwrap();
        spool.append(&ev(0)).unwrap();
        spool.append(&ev(1)).unwrap();
        let st = inspect(dir.path()).unwrap();
        assert_eq!(st.instance.as_deref(), Some(spool.instance()));
        assert_eq!(st.segments, 1);
        assert_eq!(st.bytes, spool.spooled_bytes());
        assert_eq!(st.oldest_first_seq, Some(1));
    }

    #[test]
    fn append_writes_past_max_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::open(dir.path(), 600).unwrap();
        for i in 0..3 {
            spool.append(&ev(i)).unwrap();
        }
        assert!(spool.over_limit(), "past the limit, and nothing dropped");
        assert_eq!(spool.head_seq(), 3);
    }
}

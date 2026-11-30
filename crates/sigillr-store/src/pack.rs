//! In-process packing of the registry (DEF-026): no external program.
//!
//! One pass, serialised by `pass_lock`: remove leftover temporary files; pack loose objects in
//! batches into new packs, each made durable through the registry's sync; after the grace, remove
//! the loose copies a settled pack holds, under the write lock a chunk at a time; merge old small
//! packs geometrically, moving the packs a merge replaced to [`SUPERSEDED_DIR`], where they stay
//! served for the grace; delete superseded packs older than the grace; record the metrics.
//!
//! Nothing in the history, the refs or the objects changes: only where objects are stored.
//! Objects not reachable from the head are packed like any other and never deleted.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use gix::ObjectId;
use gix_pack::data::output;

use crate::checked;
use crate::error::{StoreError, git};
use crate::reader::Reader;
use crate::registry::{STOPPED, SharedSync, WriteState};

/// Where packs a merge replaced wait out the grace, inside the repository directory.
pub const SUPERSEDED_DIR: &str = "sigillr-superseded";
/// The prefix of the pack stream being written in `objects/pack`.
const TMP_PREFIX: &str = "sigillr-tmp-";
/// Packing rounds in one pass, at most (a million objects at the default batch).
const MAX_ROUNDS: usize = 40;
/// Packs younger than `merge_min_age` kept after a pass, at most: more are merged among
/// themselves, so the object store's index slots stay bounded (see `reader.rs`).
pub(crate) const MAX_YOUNG_PACKS: usize = 8;
/// Entries handed to the pack writer at a time.
const CHUNK_ENTRIES: usize = 1_000;

/// How the registry is packed. Only `grace` is a setting; the rest are the defaults below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackPolicy {
    /// How long a loose object, or a pack a merge replaced, stays after the pack that holds it
    /// was made durable (`SIGILLR_REGISTRY_PACK_GRACE`).
    pub grace: Duration,
    /// Objects per new pack, at most (default 25 000).
    pub batch_objects: usize,
    /// Loose files removed per hold of the write lock (default 256).
    pub prune_chunk: usize,
    /// A pack younger than this is never merged (default 7 days).
    pub merge_min_age: Duration,
    /// A merge never makes a pack of more objects than this (default 2 000 000).
    pub merge_max_objects: u64,
}

impl Default for PackPolicy {
    fn default() -> Self {
        PackPolicy {
            grace: Duration::from_secs(24 * 3600),
            batch_objects: 25_000,
            prune_chunk: 256,
            merge_min_age: Duration::from_secs(7 * 24 * 3600),
            merge_max_objects: 2_000_000,
        }
    }
}

/// What one packing pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackReport {
    /// Another pass was running; nothing was done.
    pub busy: bool,
    /// Loose objects written into new packs.
    pub packed: u64,
    /// Loose objects left loose (unreadable or not matching their id).
    pub skipped: u64,
    /// Loose files removed.
    pub pruned: u64,
    /// Packs merged into one.
    pub merged: u32,
    /// Superseded packs deleted after the grace.
    pub superseded_deleted: u32,
    /// Loose objects left at the end of the pass.
    pub loose: u64,
    /// Packs in `objects/pack` at the end.
    pub packs: u64,
    /// Bytes the `objects/` and `sigillr-superseded/` trees take on disk.
    pub disk_bytes: u64,
    /// The pass's wall time.
    pub took: Duration,
}

/// The packer of one registry: shares the writer's lock, sync and stop flag.
pub(crate) struct Packer {
    path: PathBuf,
    policy: PackPolicy,
    reader: Reader,
    write: Arc<Mutex<WriteState>>,
    pub(crate) sync: SharedSync,
    stopped: Arc<AtomicBool>,
    metrics: Mutex<sigillr_telemetry::Metrics>,
    pass_lock: Mutex<()>,
    every: u32,
    since: AtomicU32,
    running: Mutex<Option<JoinHandle<()>>>,
    /// Files removed per hold of the write lock, for tests.
    #[cfg(test)]
    pub(crate) prune_holds: Mutex<Vec<usize>>,
}

/// One pack in a directory: its index path and its index.
struct PackIdx {
    idx: PathBuf,
    index: gix_pack::index::File,
    modified: SystemTime,
}

impl PackIdx {
    fn pack(&self) -> PathBuf {
        self.idx.with_extension("pack")
    }
}

/// The `.idx` files in `dir` with a `.pack` beside them, sorted by name; a missing directory
/// is no packs. An index that does not open is skipped with a `warn`.
fn packs_in(dir: &Path) -> Result<Vec<PackIdx>, StoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut idx: Vec<PathBuf> = Vec::new();
    for e in entries {
        let p = e?.path();
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned());
        if name.is_some_and(|n| n.starts_with("pack-") && n.ends_with(".idx"))
            && p.with_extension("pack").is_file()
        {
            idx.push(p);
        }
    }
    idx.sort();
    let mut out = Vec::with_capacity(idx.len());
    for p in idx {
        let modified = match fs::metadata(&p).and_then(|m| m.modified()) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        match gix_pack::index::File::at(&p, gix::hash::Kind::Sha1) {
            Ok(index) => out.push(PackIdx {
                idx: p,
                index,
                modified,
            }),
            Err(e) => {
                tracing::warn!(path = %p.display(), error = %e, "registry pack index unreadable; skipped");
            }
        }
    }
    Ok(out)
}

/// Every loose object id under `objects/<2hex>/`, sorted.
fn loose_ids(objects: &Path) -> Result<Vec<ObjectId>, StoreError> {
    let mut out = Vec::new();
    for e in fs::read_dir(objects)? {
        let e = e?;
        let name = e.file_name();
        let Some(dir) = name.to_str() else { continue };
        if dir.len() != 2 || !dir.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let files = match fs::read_dir(e.path()) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for f in files {
            let f = f?;
            let n = f.file_name();
            let Some(rest) = n.to_str() else { continue };
            if rest.len() != 38 {
                continue;
            }
            if let Ok(id) = ObjectId::from_hex(format!("{dir}{rest}").as_bytes()) {
                out.push(id);
            }
        }
    }
    out.sort_unstable();
    Ok(out)
}

fn loose_path(objects: &Path, id: &ObjectId) -> PathBuf {
    let hex = id.to_hex().to_string();
    objects.join(&hex[..2]).join(&hex[2..])
}

/// Removes `p`; `NotFound` is fine, anything else is logged at `warn`. Whether it was removed.
fn remove_quietly(p: &Path) -> bool {
    match fs::remove_file(p) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            tracing::warn!(path = %p.display(), error = %e, "registry packing could not remove a file");
            false
        }
    }
}

/// Bytes `p` and everything under it take on disk: blocks on Unix, lengths elsewhere.
fn disk_bytes(p: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return 0;
    };
    #[cfg(unix)]
    let own = {
        use std::os::unix::fs::MetadataExt as _;
        meta.blocks() * 512
    };
    #[cfg(not(unix))]
    let own = if meta.is_file() { meta.len() } else { 0 };
    if !meta.is_dir() {
        return own;
    }
    let mut total = own;
    if let Ok(entries) = fs::read_dir(p) {
        for e in entries.flatten() {
            total += disk_bytes(&e.path());
        }
    }
    total
}

/// A pack made durable by [`Packer::install`].
struct Installed {
    pack: PathBuf,
    idx: PathBuf,
}

impl Packer {
    pub(crate) fn new(
        path: &Path,
        policy: PackPolicy,
        every: u32,
        reader: Reader,
        write: Arc<Mutex<WriteState>>,
        sync: SharedSync,
        stopped: Arc<AtomicBool>,
    ) -> Packer {
        Packer {
            path: path.to_owned(),
            policy,
            reader,
            write,
            sync,
            stopped,
            metrics: Mutex::new(sigillr_telemetry::Metrics::noop()),
            pass_lock: Mutex::new(()),
            every,
            since: AtomicU32::new(0),
            running: Mutex::new(None),
            #[cfg(test)]
            prune_holds: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn set_metrics(&self, m: sigillr_telemetry::Metrics) {
        *self.metrics.lock().unwrap_or_else(|p| p.into_inner()) = m;
    }

    fn metrics(&self) -> sigillr_telemetry::Metrics {
        self.metrics
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Counts one commit; every `every` commits starts a pass in the background, unless one is
    /// running. `every == 0` starts none.
    pub(crate) fn committed(self: &Arc<Self>) {
        if self.every == 0 {
            return;
        }
        let n = self.since.fetch_add(1, Ordering::Relaxed) + 1;
        if n < self.every {
            return;
        }
        if self.in_background() {
            self.since.store(0, Ordering::Relaxed);
        }
    }

    /// Starts one pass on a background thread unless one is running; whether it started.
    pub(crate) fn in_background(self: &Arc<Self>) -> bool {
        let mut running = self.running.lock().unwrap_or_else(|p| p.into_inner());
        if running.as_ref().is_some_and(|h| !h.is_finished()) {
            return false;
        }
        if let Some(h) = running.take() {
            let _ = h.join();
        }
        let me = Arc::clone(self);
        *running = std::thread::Builder::new()
            .name("sigillr-pack".into())
            .spawn(move || {
                let _ = me.pass();
            })
            .ok();
        running.is_some()
    }

    /// Waits for a background pass in progress, if any.
    pub(crate) fn wait(&self) {
        let h = self
            .running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(h) = h {
            let _ = h.join();
        }
    }

    /// One pass, synchronously. `busy` at once if a pass is running.
    pub(crate) fn pass(&self) -> Result<PackReport, StoreError> {
        let _guard = match self.pass_lock.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return Ok(PackReport {
                    busy: true,
                    ..PackReport::default()
                });
            }
        };
        let start = Instant::now();
        match self.run(start) {
            Ok(r) => {
                self.metrics().registry_pack_finished(
                    r.took,
                    SystemTime::now(),
                    r.loose,
                    r.packs,
                    r.disk_bytes,
                );
                tracing::info!(
                    packed = r.packed,
                    skipped = r.skipped,
                    pruned = r.pruned,
                    merged = r.merged,
                    superseded_deleted = r.superseded_deleted,
                    loose = r.loose,
                    packs = r.packs,
                    disk_bytes = r.disk_bytes,
                    took_ms = r.took.as_millis() as u64,
                    "registry packing pass"
                );
                Ok(r)
            }
            Err(e) => {
                self.metrics().registry_pack_failed();
                tracing::warn!(error = %e, "registry packing pass failed");
                Err(e)
            }
        }
    }

    /// A sync through the registry's sync function; a failure stops the writer (DEF-014).
    fn sync(&self, p: &Path) -> Result<(), StoreError> {
        (self.sync)(p).map_err(|e| {
            self.stopped.store(true, Ordering::SeqCst);
            let e = io::Error::new(e.kind(), format!("sync {}: {e}", p.display()));
            tracing::error!(path = %p.display(), error = %e, "registry pack sync failed: writes stopped until restart");
            StoreError::Io(e)
        })
    }

    fn run(&self, start: Instant) -> Result<PackReport, StoreError> {
        // 1. nothing on a stopped writer or an unverified registry
        if self.stopped.load(Ordering::SeqCst) {
            return Err(StoreError::Io(io::Error::other(STOPPED)));
        }
        self.reader.integrity().check()?;
        let objects = self.path.join("objects");
        let pack_dir = objects.join("pack");
        fs::create_dir_all(&pack_dir)?;
        // 2. leftovers of an earlier pass
        for e in fs::read_dir(&pack_dir)?.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with(TMP_PREFIX) || n.starts_with(".tmp") {
                remove_quietly(&e.path());
            }
        }
        let mut rep = PackReport::default();
        // 3. pack
        for _ in 0..MAX_ROUNDS {
            let packs = packs_in(&pack_dir)?;
            let unpacked: Vec<ObjectId> = loose_ids(&objects)?
                .into_iter()
                .filter(|id| !packs.iter().any(|p| p.index.lookup(id).is_some()))
                .collect();
            if unpacked.is_empty() {
                break;
            }
            let take = unpacked.len().min(self.policy.batch_objects.max(1));
            let (packed, skipped) = self.pack_loose(&pack_dir, &unpacked[..take])?;
            rep.packed += packed;
            rep.skipped += skipped;
            if unpacked.len() - take < self.policy.batch_objects.max(1) {
                break;
            }
        }
        // 4. prune
        rep.pruned = self.prune(&objects, &pack_dir)?;
        // 5. merge
        rep.merged = self.merge(&pack_dir)?;
        // 6. delete superseded packs past the grace
        rep.superseded_deleted = self.delete_superseded()?;
        // 7. count
        rep.loose = loose_ids(&objects)?.len() as u64;
        rep.packs = packs_in(&pack_dir)?.len() as u64;
        rep.disk_bytes = disk_bytes(&objects) + disk_bytes(&self.path.join(SUPERSEDED_DIR));
        rep.took = start.elapsed();
        Ok(rep)
    }

    /// Packs `ids` (loose, in no pack): each read and checked; one that does not read is left
    /// loose and counted as skipped. Returns (packed, skipped).
    fn pack_loose(&self, pack_dir: &Path, ids: &[ObjectId]) -> Result<(u64, u64), StoreError> {
        let repo = self.reader.write_repo();
        let integrity = self.reader.integrity();
        let mut entries = Vec::with_capacity(ids.len());
        let mut taken = Vec::with_capacity(ids.len());
        let mut skipped = 0;
        for id in ids {
            match checked::find_unrecorded(&repo, *id, integrity) {
                Ok(obj) => {
                    let count = output::Count::from_data(*id, None);
                    let data = gix::objs::Data::new(&obj.data, obj.kind, gix::hash::Kind::Sha1);
                    let entry =
                        output::Entry::from_data(&count, &data, gix::zlib::Compression::DEFAULT)
                            .map_err(git)?;
                    entries.push(entry);
                    taken.push(*id);
                }
                Err(StoreError::NotVerified { fault }) => {
                    return Err(StoreError::NotVerified { fault });
                }
                Err(e) => {
                    tracing::warn!(id = %id, error = %e, "registry packing left an unreadable loose object loose");
                    skipped += 1;
                }
            }
        }
        if taken.is_empty() {
            return Ok((0, skipped));
        }
        let n = taken.len();
        let mut it = entries.into_iter();
        let chunks = std::iter::from_fn(move || {
            let c: Vec<output::Entry> = it.by_ref().take(CHUNK_ENTRIES).collect();
            (!c.is_empty()).then_some(c)
        });
        self.install(pack_dir, n, chunks, &|| false, &mut taken)?;
        Ok((n as u64, skipped))
    }

    /// Writes `count` entries from `chunks` as a pack stream, installs it with an index in
    /// `pack_dir`, checks the index lists exactly `expected`, and makes both durable. Before the
    /// install, `abandoned()` true drops the stream. A write failure deletes what it made.
    fn install(
        &self,
        pack_dir: &Path,
        count: usize,
        chunks: impl Iterator<Item = Vec<output::Entry>>,
        abandoned: &dyn Fn() -> bool,
        expected: &mut [ObjectId],
    ) -> Result<Installed, StoreError> {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp = pack_dir.join(format!("{TMP_PREFIX}{stamp}.pack"));
        let written = (|| -> Result<(), StoreError> {
            let file = fs::File::create(&tmp)?;
            let mut w = io::BufWriter::new(file);
            let count = u32::try_from(count)
                .map_err(|_| StoreError::Git("too many objects for one pack".into()))?;
            let mut stream = output::bytes::FromEntriesIter::new(
                chunks.map(Ok),
                &mut w,
                count,
                gix_pack::data::Version::V2,
                gix::hash::Kind::Sha1,
            );
            for r in &mut stream {
                r.map_err(git)?;
            }
            drop(stream);
            w.flush()?;
            Ok(())
        })();
        if let Err(e) = written {
            remove_quietly(&tmp);
            return Err(e);
        }
        if abandoned() {
            remove_quietly(&tmp);
            return Err(StoreError::Git("pack abandoned".into()));
        }
        let outcome = (|| -> Result<gix_pack::bundle::write::Outcome, StoreError> {
            let mut input = BufReader::new(fs::File::open(&tmp)?);
            gix_pack::Bundle::write_to_directory(
                &mut input,
                Some(pack_dir),
                &mut gix::progress::Discard,
                &AtomicBool::new(false),
                None::<gix::objs::find::Never>,
                gix::hash::Kind::Sha1,
                gix_pack::bundle::write::Options {
                    thread_limit: Some(1),
                    ..Default::default()
                },
            )
            .map_err(git)
        })();
        let outcome = match outcome {
            Ok(o) => o,
            Err(e) => {
                remove_quietly(&tmp);
                return Err(e);
            }
        };
        let fresh = outcome.keep_path.is_some();
        let (Some(pack), Some(idx)) = (outcome.data_path.clone(), outcome.index_path.clone())
        else {
            remove_quietly(&tmp);
            return Err(StoreError::Git("the pack was not installed".into()));
        };
        let discard = |why: String| {
            if fresh {
                remove_quietly(&pack);
                remove_quietly(&idx);
            }
            if let Some(k) = &outcome.keep_path {
                remove_quietly(k);
            }
            remove_quietly(&tmp);
            StoreError::Git(why)
        };
        // the index must list exactly the ids taken
        let listed: Vec<ObjectId> = match gix_pack::index::File::at(&idx, gix::hash::Kind::Sha1) {
            Ok(f) => f.iter().map(|e| e.oid).collect(),
            Err(e) => return Err(discard(format!("new pack index unreadable: {e}"))),
        };
        let mut listed = listed;
        listed.sort_unstable();
        expected.sort_unstable();
        if listed != expected {
            return Err(discard(format!(
                "new pack {} lists {} objects, {} were written",
                pack.display(),
                listed.len(),
                expected.len()
            )));
        }
        // durable: the pack, its index, the directory
        self.sync(&pack)?;
        self.sync(&idx)?;
        self.sync(pack_dir)?;
        if let Some(k) = &outcome.keep_path {
            remove_quietly(k);
        }
        remove_quietly(&tmp);
        Ok(Installed { pack, idx })
    }

    /// Step 4: loose copies held by a settled pack (its index at least `grace` old) are removed,
    /// `prune_chunk` at a time under the write lock, after those packs are synced once.
    fn prune(&self, objects: &Path, pack_dir: &Path) -> Result<u64, StoreError> {
        let now = SystemTime::now();
        let settled: Vec<PackIdx> = packs_in(pack_dir)?
            .into_iter()
            .filter(|p| {
                now.duration_since(p.modified)
                    .is_ok_and(|age| age >= self.policy.grace)
                    || self.policy.grace.is_zero()
            })
            .collect();
        if settled.is_empty() {
            return Ok(0);
        }
        let mut used = vec![false; settled.len()];
        let mut doomed = Vec::new();
        for id in loose_ids(objects)? {
            if let Some(i) = settled.iter().position(|p| p.index.lookup(id).is_some()) {
                used[i] = true;
                doomed.push(id);
            }
        }
        if doomed.is_empty() {
            return Ok(0);
        }
        // a restarted process cannot know these were synced
        for (p, used) in settled.iter().zip(&used) {
            if *used {
                self.sync(&p.pack())?;
                self.sync(&p.idx)?;
            }
        }
        self.sync(pack_dir)?;
        let mut pruned = 0;
        for chunk in doomed.chunks(self.policy.prune_chunk.max(1)) {
            let _state = self.write.lock().unwrap_or_else(|p| p.into_inner());
            let mut n = 0;
            for id in chunk {
                if remove_quietly(&loose_path(objects, id)) {
                    n += 1;
                }
            }
            #[cfg(test)]
            self.prune_holds
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(chunk.len());
            pruned += n;
        }
        Ok(pruned)
    }

    /// Step 5: at most one merge: of young packs (younger than `merge_min_age`) when there are
    /// more than [`MAX_YOUNG_PACKS`], else a geometric merge of packs at least `merge_min_age`
    /// old. Returns how many packs were merged (0 when none, or when the merge was abandoned).
    fn merge(&self, pack_dir: &Path) -> Result<u32, StoreError> {
        let now = SystemTime::now();
        let (mut old, mut young): (Vec<PackIdx>, Vec<PackIdx>) =
            packs_in(pack_dir)?.into_iter().partition(|p| {
                now.duration_since(p.modified)
                    .is_ok_and(|age| age >= self.policy.merge_min_age)
                    || self.policy.merge_min_age.is_zero()
            });
        old.sort_by_key(|p| p.index.num_objects());
        young.sort_by_key(|p| p.index.num_objects());
        // young packs first, once there are more than MAX_YOUNG_PACKS: geometric, then as
        // many more of the smallest as leave at most MAX_YOUNG_PACKS young packs
        let mut chosen: Vec<PackIdx> = Vec::new();
        if young.len() > MAX_YOUNG_PACKS {
            let need = young.len() - MAX_YOUNG_PACKS + 1;
            let mut k = self.geometric(&young);
            let mut total: u64 = young[..k]
                .iter()
                .map(|p| u64::from(p.index.num_objects()))
                .sum();
            while k < need.max(2) && k < young.len() {
                let n = u64::from(young[k].index.num_objects());
                if total + n > self.policy.merge_max_objects {
                    break;
                }
                total += n;
                k += 1;
            }
            if k >= 2 {
                chosen = young.drain(..k).collect();
            }
        }
        if chosen.len() < 2 {
            let k = self.geometric(&old);
            chosen = old.drain(..k).collect();
        }
        if chosen.len() < 2 {
            return Ok(0);
        }
        let ids: Vec<ObjectId> = chosen
            .iter()
            .flat_map(|p| p.index.iter().map(|e| e.oid))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let repo = self.reader.write_repo();
        let integrity = self.reader.integrity().clone();
        let failed = std::cell::Cell::new(false);
        let mut pos = 0usize;
        let chunks = std::iter::from_fn(|| {
            if failed.get() || pos >= ids.len() {
                return None;
            }
            let end = (pos + CHUNK_ENTRIES).min(ids.len());
            let mut c = Vec::with_capacity(end - pos);
            for id in &ids[pos..end] {
                let entry = checked::find_unrecorded(&repo, *id, &integrity).and_then(|obj| {
                    let count = output::Count::from_data(*id, None);
                    let data = gix::objs::Data::new(&obj.data, obj.kind, gix::hash::Kind::Sha1);
                    output::Entry::from_data(&count, &data, gix::zlib::Compression::DEFAULT)
                        .map_err(git)
                });
                match entry {
                    Ok(e) => c.push(e),
                    Err(e) => {
                        tracing::warn!(id = %id, error = %e, "registry pack merge abandoned: an object does not read");
                        failed.set(true);
                        return None;
                    }
                }
            }
            pos = end;
            Some(c)
        });
        let mut expected = ids.clone();
        let installed =
            match self.install(pack_dir, ids.len(), chunks, &|| failed.get(), &mut expected) {
                Ok(i) => i,
                Err(StoreError::Io(e)) if self.stopped.load(Ordering::SeqCst) => {
                    return Err(StoreError::Io(e));
                }
                Err(e) if failed.get() => {
                    let _ = e;
                    return Ok(0);
                }
                Err(e) => return Err(e),
            };
        // move the sources aside: index first, then data; the index's time starts the grace
        let aside = self.path.join(SUPERSEDED_DIR);
        fs::create_dir_all(&aside)?;
        for p in &chosen {
            if p.idx == installed.idx {
                continue;
            }
            let pack = p.pack();
            let (Some(idx_name), Some(pack_name)) = (p.idx.file_name(), pack.file_name()) else {
                continue;
            };
            let moved_idx = aside.join(idx_name);
            fs::rename(&p.idx, &moved_idx)?;
            fs::rename(&pack, aside.join(pack_name))?;
            if let Ok(f) = fs::File::options().write(true).open(&moved_idx) {
                let _ = f.set_modified(SystemTime::now());
            }
        }
        let _ = installed.pack;
        Ok(chosen.len() as u32)
    }

    /// How many of `sorted` (ascending by object count), from the smallest, a geometric merge
    /// takes: each next pack while it holds fewer than twice the objects already taken and the
    /// total stays within `merge_max_objects`. Fewer than 2 means no merge.
    fn geometric(&self, sorted: &[PackIdx]) -> usize {
        let mut total: u64 = 0;
        let mut k = 0;
        for p in sorted {
            let n = u64::from(p.index.num_objects());
            let fits = total + n <= self.policy.merge_max_objects;
            if !fits || (k > 0 && n >= 2 * total) {
                break;
            }
            total += n;
            k += 1;
        }
        k
    }

    /// Step 6: superseded packs whose index is at least `grace` old are deleted.
    fn delete_superseded(&self) -> Result<u32, StoreError> {
        let now = SystemTime::now();
        let mut n = 0;
        for p in packs_in(&self.path.join(SUPERSEDED_DIR))? {
            let old = now
                .duration_since(p.modified)
                .is_ok_and(|age| age >= self.policy.grace)
                || self.policy.grace.is_zero();
            if old {
                let pack = p.pack();
                let idx = p.idx.clone();
                drop(p);
                remove_quietly(&pack);
                if remove_quietly(&idx) {
                    n += 1;
                }
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use gix::objs::Write as _;

    use super::*;
    use crate::registry::tests::{add, failing, fresh};
    use crate::{Registry, RegistryConfig};

    fn reopen(cfg: &RegistryConfig, reg: Registry, policy: PackPolicy) -> Registry {
        drop(reg);
        let mut cfg = cfg.clone();
        cfg.pack = policy;
        Registry::open(&cfg).expect("reopen")
    }

    fn loose_files(cfg: &RegistryConfig) -> usize {
        loose_ids(&cfg.path.join("objects")).expect("list").len()
    }

    #[test]
    fn pack_pass_is_bounded_by_batch() {
        let (_dir, cfg, reg) = fresh();
        let reg = reopen(
            &cfg,
            reg,
            PackPolicy {
                grace: Duration::ZERO,
                batch_objects: 500,
                prune_chunk: 10,
                ..PackPolicy::default()
            },
        );
        let repo = gix::open_opts(&cfg.path, gix::open::Options::isolated()).expect("open");
        for i in 0..3_000 {
            repo.objects
                .write_buf(gix::object::Kind::Blob, format!("blob {i}\n").as_bytes())
                .expect("blob");
        }
        assert!(loose_files(&cfg) >= 3_000);
        let r = reg.housekeep().expect("pass");
        assert!(!r.busy);
        // rounds go on while a whole batch is left, so fewer than one batch stays loose
        assert!(r.packed >= 3_000, "{r:?}");
        assert!(r.loose < 500, "{r:?}");
        let packs = packs_in(&cfg.path.join("objects/pack")).expect("packs");
        assert!(packs.len() >= 6, "{} packs", packs.len());
        for p in &packs {
            assert!(p.index.num_objects() <= 500, "{}", p.idx.display());
        }
        let holds = reg
            .packer_for_tests()
            .prune_holds
            .lock()
            .expect("holds")
            .clone();
        assert!(!holds.is_empty());
        assert!(holds.iter().all(|n| *n <= 10), "{holds:?}");
    }

    #[test]
    fn pack_sync_failure_stops_writes() {
        let (_dir, cfg, reg) = fresh();
        add(&reg, "alice-1").expect("alice");
        let reg = reopen(
            &cfg,
            reg,
            PackPolicy {
                grace: Duration::ZERO,
                ..PackPolicy::default()
            },
        );
        let pack_dir = cfg.path.join("objects/pack");
        let reg = reg.with_sync(failing(Arc::new(AtomicUsize::new(0)), move |p| {
            p.starts_with(&pack_dir)
        }));
        let before = loose_files(&cfg);
        match reg.housekeep() {
            Err(StoreError::Io(_)) => {}
            other => panic!("expected Err(Io), got {other:?}"),
        }
        assert_eq!(loose_files(&cfg), before, "no loose file was removed");
        match add(&reg, "bob-2") {
            Err(StoreError::Io(e)) => assert!(e.to_string().contains("stopped"), "{e}"),
            other => panic!("expected the stopped refusal, got {other:?}"),
        }
    }

    #[test]
    fn pack_skips_corrupt_unreferenced_loose_object() {
        let (_dir, cfg, reg) = fresh();
        add(&reg, "alice-1").expect("alice");
        let reg = reopen(
            &cfg,
            reg,
            PackPolicy {
                grace: Duration::ZERO,
                ..PackPolicy::default()
            },
        );
        let repo = gix::open_opts(&cfg.path, gix::open::Options::isolated()).expect("open");
        let torn = repo
            .objects
            .write_buf(gix::object::Kind::Blob, b"torn by a crash\n")
            .expect("blob");
        sigillr_testkit::tamper::overwrite(&cfg.path, &torn, b"not zlib at all");
        let r = reg.housekeep().expect("pass");
        assert_eq!(r.skipped, 1, "{r:?}");
        assert_eq!(r.loose, 1, "only the torn object stays loose: {r:?}");
        assert!(loose_path(&cfg.path.join("objects"), &torn).is_file());
        assert_eq!(reg.reader().integrity().not_verified(), None);
        add(&reg, "bob-2").expect("writes go on");
    }
}

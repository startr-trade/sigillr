//! In-process packing of the registry (DEF-026): no external program.
//!
//! One pass, serialised by `pass_lock`: remove leftover temporary files, staging folders and
//! packs a crash left unfinished; pack loose objects in batches into new packs, with git deltas
//! chosen by the planner (`pack_plan`, FTR-025), each staged, checked and made durable through the
//! registry's sync before it takes its final name; after the grace, remove
//! the loose copies a settled pack holds, under the write lock a chunk at a time; merge old small
//! packs geometrically, moving the packs a merge replaced to [`SUPERSEDED_DIR`], where they stay
//! served for the grace; delete superseded packs older than the grace; record the metrics.
//!
//! Nothing in the history, the refs or the objects changes: only where objects are stored.
//! Objects not reachable from the head are packed like any other and never deleted.

use std::cell::Cell;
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

use crate::error::{StoreError, git};
use crate::pack_plan::{Corrupt, Plan, PlanCounts, PlanOptions, Source};
use crate::reader::Reader;
use crate::registry::{STOPPED, SharedSync, WriteState};

/// Where packs a merge replaced wait out the grace, inside the repository directory.
pub const SUPERSEDED_DIR: &str = "sigillr-superseded";
/// The prefix of the pack stream being written in `objects/pack`.
const TMP_PREFIX: &str = "sigillr-tmp-";
/// The prefix of the folder in `objects/pack` a new pack is indexed and checked in (FTR-025).
const STAGE_PREFIX: &str = "sigillr-stage-";
/// Packing rounds in one pass, at most (a million objects at the default batch).
pub(crate) const MAX_ROUNDS: usize = 40;
/// Packs younger than `merge_min_age` kept after a pass, at most: more are merged among
/// themselves, so the object store's index slots stay bounded (see `reader.rs`).
pub(crate) const MAX_YOUNG_PACKS: usize = 8;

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
    /// A merge never makes a pack of more objects than this (default 500 000, FTR-025).
    pub merge_max_objects: u64,
    /// Whether new packs carry git deltas (default true; false writes full objects only).
    pub deltas: bool,
    /// The longest delta chain a new pack holds (default 50).
    pub delta_depth: u8,
}

impl Default for PackPolicy {
    fn default() -> Self {
        PackPolicy {
            grace: Duration::from_secs(24 * 3600),
            batch_objects: 25_000,
            prune_chunk: 256,
            merge_min_age: Duration::from_secs(7 * 24 * 3600),
            merge_max_objects: 500_000,
            deltas: true,
            delta_depth: 50,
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
    /// Objects the pass's new packs hold as offset deltas (FTR-025).
    pub deltas: u64,
    /// Objects the pass's new packs hold in full (FTR-025).
    pub full: u64,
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
    /// The fault each pass's planner injects into its deltas: `Corrupt::No` unless a unit test
    /// sets it on its own packer.
    pub(crate) corrupt: Mutex<Corrupt>,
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

/// Removes what an earlier pass left in `pack_dir`: pack streams and temporary files, staging
/// folders, every `pack-*.pack` without its `.idx`, and every pack whose `.keep` file exists (a
/// pack written but not yet made durable when its process stopped). Passes are serialised and
/// only a pass installs packs, so none of these belongs to a running pass.
fn sweep(pack_dir: &Path) -> Result<(), StoreError> {
    for e in fs::read_dir(pack_dir)?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let p = e.path();
        if n.starts_with(STAGE_PREFIX) {
            if let Err(err) = fs::remove_dir_all(&p)
                && err.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(path = %p.display(), error = %err, "registry packing could not remove a staging folder");
            }
        } else if n.starts_with(TMP_PREFIX) || n.starts_with(".tmp") {
            remove_quietly(&p);
        } else if n.starts_with("pack-") && n.ends_with(".keep") {
            tracing::warn!(path = %p.display(), "registry packing removed a pack an earlier pass left unfinished");
            remove_quietly(&p.with_extension("idx"));
            remove_quietly(&p.with_extension("pack"));
            remove_quietly(&p);
        }
    }
    // after the `.keep` packs are gone: packs without their index
    for e in fs::read_dir(pack_dir)?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let p = e.path();
        if n.starts_with("pack-") && n.ends_with(".pack") && !p.with_extension("idx").exists() {
            remove_quietly(&p);
        }
    }
    Ok(())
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
            corrupt: Mutex::new(Corrupt::No),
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
                let m = self.metrics();
                m.registry_pack_finished(r.took, SystemTime::now(), r.loose, r.packs, r.disk_bytes);
                m.registry_pack_objects(r.deltas, r.full);
                tracing::info!(
                    packed = r.packed,
                    deltas = r.deltas,
                    full = r.full,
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
        sweep(&pack_dir)?;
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
            let (packed, skipped, counts) = self.pack_loose(&pack_dir, &unpacked[..take])?;
            rep.packed += packed;
            rep.skipped += skipped;
            rep.deltas += counts.deltas;
            rep.full += counts.full;
            if unpacked.len() - take < self.policy.batch_objects.max(1) {
                break;
            }
        }
        // 4. prune
        rep.pruned = self.prune(&objects, &pack_dir)?;
        // 5. merge
        let (merged, counts) = self.merge(&pack_dir)?;
        rep.merged = merged;
        rep.deltas += counts.deltas;
        rep.full += counts.full;
        // 6. delete superseded packs past the grace
        rep.superseded_deleted = self.delete_superseded()?;
        // the packs the merge read and moved aside are unmapped now, not at the next miss
        self.reader.forget_removed_packs();
        // 7. count
        rep.loose = loose_ids(&objects)?.len() as u64;
        rep.packs = packs_in(&pack_dir)?.len() as u64;
        rep.disk_bytes = disk_bytes(&objects) + disk_bytes(&self.path.join(SUPERSEDED_DIR));
        rep.took = start.elapsed();
        Ok(rep)
    }

    /// The planner's options for one pack of this pass.
    fn plan_options(&self) -> PlanOptions {
        PlanOptions {
            deltas: self.policy.deltas,
            max_depth: self.policy.delta_depth,
            corrupt: *self.corrupt.lock().unwrap_or_else(|p| p.into_inner()),
        }
    }

    /// Packs `ids` (loose, in no pack) through the planner: each read and checked; one that
    /// does not read is left loose and counted as skipped. Returns (packed, skipped, counts).
    fn pack_loose(
        &self,
        pack_dir: &Path,
        ids: &[ObjectId],
    ) -> Result<(u64, u64, PlanCounts), StoreError> {
        let mut repo = self.reader.write_repo();
        // every id is loose and in no pack, so each lookup misses every index; a handle that
        // refreshes on a miss rescans objects/pack once per object (DEF-051: 6 ms an object on
        // Windows). The pass reads only these loose objects, which need no refresh.
        repo.objects.refresh_never();
        let integrity = self.reader.integrity();
        let plan = Plan::new(&repo, integrity, ids, self.plan_options())?;
        let skipped = plan.skipped();
        let mut chosen = plan.chosen();
        if chosen.is_empty() {
            return Ok((0, skipped, PlanCounts::default()));
        }
        let counts = plan.counts();
        let failed = Cell::new(false);
        let chunks = plan.chunks().map_while(|r| match r {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!(error = %e, "registry pack abandoned: an object does not read");
                failed.set(true);
                None
            }
        });
        let n = chosen.len();
        self.install(pack_dir, n, chunks, &|| failed.get(), &mut chosen)?;
        Ok((n as u64, skipped, counts.get()))
    }

    /// Writes `count` entries from `chunks` as a pack stream, indexes it in a staging folder,
    /// checks the index lists exactly `expected`, makes both files durable there, and only then
    /// moves them into `pack_dir` (pack, then index). Before the index, `abandoned()` true drops
    /// the stream. A failure before the move deletes everything it made.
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
        let stage = pack_dir.join(format!("{STAGE_PREFIX}{stamp}"));
        let cleanup = || {
            remove_quietly(&tmp);
            if let Err(e) = fs::remove_dir_all(&stage)
                && e.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(path = %stage.display(), error = %e, "registry packing could not remove a staging folder");
            }
        };
        // 1. the stream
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
            cleanup();
            return Err(e);
        }
        if abandoned() {
            cleanup();
            return Err(StoreError::Git("pack abandoned".into()));
        }
        // 2. indexed into a fresh staging folder, which nothing reads or serves
        let outcome = (|| -> Result<gix_pack::bundle::write::Outcome, StoreError> {
            fs::create_dir(&stage)?;
            let mut input = BufReader::new(fs::File::open(&tmp)?);
            gix_pack::Bundle::write_to_directory(
                &mut input,
                Some(&stage),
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
                cleanup();
                return Err(e);
            }
        };
        let (Some(staged_pack), Some(staged_idx)) = (outcome.data_path, outcome.index_path) else {
            cleanup();
            return Err(StoreError::Git("the pack was not installed".into()));
        };
        let (Some(pack_name), Some(idx_name)) = (staged_pack.file_name(), staged_idx.file_name())
        else {
            cleanup();
            return Err(StoreError::Git("the pack was not installed".into()));
        };
        let pack = pack_dir.join(pack_name);
        let idx = pack_dir.join(idx_name);
        // 3. the index must list exactly the ids taken
        let listed: Vec<ObjectId> =
            match gix_pack::index::File::at(&staged_idx, gix::hash::Kind::Sha1) {
                Ok(f) => f.iter().map(|e| e.oid).collect(),
                Err(e) => {
                    cleanup();
                    return Err(StoreError::Git(format!("new pack index unreadable: {e}")));
                }
            };
        let mut listed = listed;
        listed.sort_unstable();
        expected.sort_unstable();
        if listed != expected {
            cleanup();
            return Err(StoreError::Git(format!(
                "new pack {} lists {} objects, {} were written",
                pack.display(),
                listed.len(),
                expected.len()
            )));
        }
        // durable where it is staged: the pack, its index, the folder
        let synced = self
            .sync(&staged_pack)
            .and_then(|()| self.sync(&staged_idx))
            .and_then(|()| self.sync(&stage));
        if let Err(e) = synced {
            cleanup();
            return Err(e);
        }
        // 4. the final names: pack, then index; then the directory
        if let Err(e) = fs::rename(&staged_pack, &pack) {
            cleanup();
            return Err(e.into());
        }
        if let Err(e) = fs::rename(&staged_idx, &idx) {
            // the next pass's sweep removes the pack without its index
            cleanup();
            return Err(e.into());
        }
        self.sync(pack_dir)?;
        cleanup();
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
    /// old. Returns how many packs were merged (0 when none, or when the merge was abandoned:
    /// an object of a source that does not read writes no pack and moves no source) and the
    /// new pack's counts.
    fn merge(&self, pack_dir: &Path) -> Result<(u32, PlanCounts), StoreError> {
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
            return Ok((0, PlanCounts::default()));
        }
        let ids: Vec<ObjectId> = chosen
            .iter()
            .flat_map(|p| p.index.iter().map(|e| e.oid))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        // read through a handle of the plan's own, so the source packs are unmapped as the
        // reads move on and gone before the new pack is indexed (DEF-044 T9)
        let integrity = self.reader.integrity();
        let plan = Plan::new(
            Source::own(&self.path)?,
            integrity,
            &ids,
            self.plan_options(),
        )?;
        if plan.skipped() > 0 {
            tracing::warn!(
                skipped = plan.skipped(),
                "registry pack merge abandoned: an object does not read"
            );
            return Ok((0, PlanCounts::default()));
        }
        let mut expected = plan.chosen();
        let counts = plan.counts();
        let failed = Cell::new(false);
        let chunks = plan.chunks().map_while(|r| match r {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!(error = %e, "registry pack abandoned: an object does not read");
                failed.set(true);
                None
            }
        });
        let installed = match self.install(
            pack_dir,
            expected.len(),
            chunks,
            &|| failed.get(),
            &mut expected,
        ) {
            Ok(i) => i,
            Err(StoreError::Io(e)) if self.stopped.load(Ordering::SeqCst) => {
                return Err(StoreError::Io(e));
            }
            Err(e) if failed.get() => {
                let _ = e;
                return Ok((0, PlanCounts::default()));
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
        Ok((chosen.len() as u32, counts.get()))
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
    use crate::checked;
    use crate::registry::tests::{add, failing, fresh};
    use crate::{Registry, RegistryConfig};

    /// Opens the registry again with `policy` and syncs off (DEF-055): a test of a sync failure
    /// sets its own sync afterwards.
    fn reopen(cfg: &RegistryConfig, reg: Registry, policy: PackPolicy) -> Registry {
        drop(reg);
        let mut cfg = cfg.clone();
        cfg.pack = policy;
        Registry::open(&cfg)
            .expect("reopen")
            .with_sync(Box::new(|_| Ok(())))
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

    /// The packs in `objects/pack` and what else is there, by file name.
    fn pack_dir_names(cfg: &RegistryConfig) -> BTreeSet<String> {
        fs::read_dir(cfg.path.join("objects/pack"))
            .expect("pack dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn no_grace() -> PackPolicy {
        PackPolicy {
            grace: Duration::ZERO,
            ..PackPolicy::default()
        }
    }

    /// FTR-025 R-2: a delta that does not rebuild its object (the last byte flipped, then the
    /// delta truncated, each injected after the planner's own check) fails the pass and leaves
    /// no new file, no staging folder and every loose object; a pass without the fault packs.
    #[test]
    fn bad_delta_is_never_installed() {
        let (_dir, cfg, reg) = fresh();
        let reg = reopen(&cfg, reg, no_grace());
        for (round, fault) in [Corrupt::FlipLastByte, Corrupt::Truncate]
            .into_iter()
            .enumerate()
        {
            for i in 0..50 {
                add(&reg, &format!("user-{round}-{i:03}")).expect("register");
            }
            let before_pack = pack_dir_names(&cfg);
            let before_loose = loose_ids(&cfg.path.join("objects")).expect("loose");
            *reg.packer_for_tests()
                .corrupt
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = fault;
            let r = reg.housekeep();
            assert!(r.is_err(), "{fault:?}: the pass must fail, got {r:?}");
            assert_eq!(pack_dir_names(&cfg), before_pack, "{fault:?}: no new file");
            assert!(
                !pack_dir_names(&cfg)
                    .iter()
                    .any(|n| n.starts_with(STAGE_PREFIX) || n.starts_with(TMP_PREFIX)),
                "{fault:?}: no staging folder"
            );
            assert_eq!(
                loose_ids(&cfg.path.join("objects")).expect("loose"),
                before_loose,
                "{fault:?}: every loose object stays"
            );
            *reg.packer_for_tests()
                .corrupt
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Corrupt::No;
            let r = reg.housekeep().expect("a pass without the fault");
            assert!(r.packed > 0 && r.deltas > 0, "{r:?}");
            assert_eq!(r.loose, 0, "{r:?}");
        }
        assert_eq!(reg.reader().integrity().not_verified(), None);
    }

    /// Writes a blob of `n` bytes no commit refers to; its id.
    fn unreferenced_blob(cfg: &RegistryConfig, seed: u64, n: usize) -> ObjectId {
        let repo = gix::open_opts(&cfg.path, gix::open::Options::isolated()).expect("open");
        let mut x = seed.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let data: Vec<u8> = (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        repo.objects
            .write_buf(gix::object::Kind::Blob, &data)
            .expect("blob")
    }

    /// FTR-025 R-2: three old packs, one object of one of them overwritten in place: the pass
    /// writes no merged pack, keeps all three sources and moves nothing aside.
    #[test]
    fn merge_abandons_when_an_object_does_not_read() {
        let (_dir, cfg, reg) = fresh();
        let keep_young = PackPolicy {
            merge_min_age: Duration::from_secs(24 * 3600),
            ..no_grace()
        };
        let mut reg = reopen(&cfg, reg, keep_young.clone());
        let mut torn = None;
        for round in 0..3 {
            for i in 0..20 {
                add(&reg, &format!("user-{round}-{i:03}")).expect("register");
            }
            if round == 0 {
                torn = Some(unreferenced_blob(&cfg, 7, 4096));
            }
            let r = reg.housekeep().expect("pass");
            assert_eq!(r.merged, 0, "{r:?}");
            reg = reopen(&cfg, reg, keep_young.clone());
        }
        let torn = torn.expect("blob");
        let pack_dir = cfg.path.join("objects/pack");
        let packs = packs_in(&pack_dir).expect("packs");
        assert_eq!(packs.len(), 3);
        drop(reg);
        // overwrite the blob's compressed bytes inside its pack
        let (pack, offset) = packs
            .iter()
            .find_map(|p| {
                p.index
                    .lookup(torn)
                    .map(|i| (p.pack(), p.index.pack_offset_at_index(i)))
            })
            .expect("the blob is packed");
        let mut bytes = fs::read(&pack).expect("pack");
        let at = usize::try_from(offset).expect("offset") + 8;
        for b in &mut bytes[at..at + 64] {
            *b ^= 0x5a;
        }
        fs::write(&pack, &bytes).expect("overwrite");
        let before = pack_dir_names(&cfg);
        drop(packs);
        let reg = Registry::open(&RegistryConfig {
            pack: PackPolicy {
                merge_min_age: Duration::ZERO,
                ..no_grace()
            },
            ..cfg.clone()
        })
        .expect("reopen");
        let r = reg.housekeep().expect("pass");
        assert_eq!(r.merged, 0, "{r:?}");
        assert_eq!(
            pack_dir_names(&cfg),
            before,
            "no merged pack, every source stays"
        );
        let aside = cfg.path.join(SUPERSEDED_DIR);
        assert!(
            !aside.exists() || fs::read_dir(&aside).expect("aside").next().is_none(),
            "nothing moved aside"
        );
    }

    /// FTR-025 R-2: a pack a v0.2.1 pass left between writing and syncing (truncated, with its
    /// index and `.keep`) and a staging folder are removed by the next pass, which packs the
    /// loose objects the planted index lists before any loose copy goes; every object reads.
    #[test]
    fn crash_between_write_and_sync_leaves_loose_objects() {
        let (_dir, cfg, reg) = fresh();
        let blobs: Vec<ObjectId> = (0..40)
            .map(|i| unreferenced_blob(&cfg, 100 + i, 300))
            .collect();
        drop(reg);
        // a pack of the 40 blobs, written elsewhere, then planted torn
        let work = tempfile::tempdir().expect("tempdir");
        let repo = gix::open_opts(&cfg.path, gix::open::Options::isolated()).expect("open");
        let entries: Vec<output::Entry> = blobs
            .iter()
            .map(|id| {
                let obj = checked::find_unrecorded(&repo, *id, &crate::Integrity::default())
                    .expect("read");
                output::Entry::from_data(
                    &output::Count::from_data(*id, None),
                    &gix::objs::Data::new(&obj.data, obj.kind, gix::hash::Kind::Sha1),
                    gix::zlib::Compression::DEFAULT,
                )
                .expect("entry")
            })
            .collect();
        let stream = work.path().join("stream.pack");
        {
            let mut f = fs::File::create(&stream).expect("stream");
            let it = output::bytes::FromEntriesIter::new(
                std::iter::once(Ok(entries)),
                &mut f,
                40,
                gix_pack::data::Version::V2,
                gix::hash::Kind::Sha1,
            );
            for r in it {
                r.expect("write");
            }
        }
        let out = gix_pack::Bundle::write_to_directory(
            &mut BufReader::new(fs::File::open(&stream).expect("open")),
            Some(work.path()),
            &mut gix::progress::Discard,
            &AtomicBool::new(false),
            None::<gix::objs::find::Never>,
            gix::hash::Kind::Sha1,
            gix_pack::bundle::write::Options::default(),
        )
        .expect("index");
        let pack_dir = cfg.path.join("objects/pack");
        fs::create_dir_all(&pack_dir).expect("pack dir");
        let pack = out.data_path.expect("pack");
        let idx = out.index_path.expect("idx");
        let planted = pack_dir.join(pack.file_name().expect("name"));
        let data = fs::read(&pack).expect("pack");
        fs::write(&planted, &data[..data.len() / 2]).expect("torn pack");
        fs::copy(&idx, planted.with_extension("idx")).expect("idx");
        fs::write(planted.with_extension("keep"), b"").expect("keep");
        fs::create_dir(pack_dir.join(format!("{STAGE_PREFIX}1"))).expect("stage");
        fs::write(pack_dir.join(format!("{STAGE_PREFIX}1/x.pack")), b"x").expect("staged");
        let reg = Registry::open(&RegistryConfig {
            pack: no_grace(),
            ..cfg.clone()
        })
        .expect("reopen");
        let r = reg.housekeep().expect("pass");
        let names = pack_dir_names(&cfg);
        assert!(!planted.exists() && !planted.with_extension("idx").exists());
        assert!(!planted.with_extension("keep").exists());
        assert!(
            !names.iter().any(|n| n.starts_with(STAGE_PREFIX)),
            "{names:?}"
        );
        assert!(r.packed >= 40, "{r:?}");
        let packs = packs_in(&pack_dir).expect("packs");
        let repo = reg.reader().write_repo();
        for id in &blobs {
            assert!(
                loose_path(&cfg.path.join("objects"), id).is_file()
                    || packs.iter().any(|p| p.index.lookup(id).is_some()),
                "{id} is in no pack of this pass and not loose"
            );
            checked::find_unrecorded(&repo, *id, reg.reader().integrity())
                .unwrap_or_else(|e| panic!("{id} does not read: {e}"));
        }
    }

    /// FTR-025 R-4: with a cap of 1,000 and old packs of about 400, 400 and 300 objects, the
    /// merged pack lists at most 1,000; the default cap is 500,000.
    #[test]
    fn merge_never_exceeds_object_cap() {
        assert_eq!(PackPolicy::default().merge_max_objects, 500_000);
        let (_dir, cfg, reg) = fresh();
        let keep_young = PackPolicy {
            merge_min_age: Duration::from_secs(24 * 3600),
            merge_max_objects: 1_000,
            ..no_grace()
        };
        let mut reg = reopen(&cfg, reg, keep_young.clone());
        for (round, n) in [400u64, 400, 300].into_iter().enumerate() {
            for i in 0..n {
                unreferenced_blob(&cfg, (round as u64) << 32 | i, 80);
            }
            let r = reg.housekeep().expect("pass");
            assert_eq!(r.merged, 0, "{r:?}");
            reg = reopen(&cfg, reg, keep_young.clone());
        }
        let sizes: Vec<u32> = packs_in(&cfg.path.join("objects/pack"))
            .expect("packs")
            .iter()
            .map(|p| p.index.num_objects())
            .collect();
        assert_eq!(sizes.len(), 3, "{sizes:?}");
        let reg = reopen(
            &cfg,
            reg,
            PackPolicy {
                merge_min_age: Duration::ZERO,
                ..keep_young
            },
        );
        let r = reg.housekeep().expect("merging pass");
        assert!(r.merged >= 2, "{r:?}");
        for p in packs_in(&cfg.path.join("objects/pack")).expect("packs") {
            assert!(p.index.num_objects() <= 1_000, "{}", p.idx.display());
        }
    }

    /// DEF-044 T9 (R-2, peak memory): a merge's reads keep at most a window of its source
    /// packs resident: reading every object of a pack through its own source leaves far less
    /// of the pack mapped than the pack's size.
    #[cfg(target_os = "linux")]
    #[test]
    fn merge_source_keeps_a_window_of_its_packs_resident() {
        let (_dir, cfg, reg) = fresh();
        let reg = reopen(&cfg, reg, no_grace());
        let ids: Vec<ObjectId> = (0..400u64)
            .map(|i| unreferenced_blob(&cfg, i, 8 << 10))
            .collect();
        reg.housekeep().expect("pack");
        let pack = packs_in(&cfg.path.join("objects/pack"))
            .expect("packs")
            .into_iter()
            .find(|p| p.index.num_objects() >= 400)
            .expect("the pack")
            .pack();
        let size = std::fs::metadata(&pack).expect("pack").len();
        let name = pack
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        let resident = || -> u64 {
            let smaps = std::fs::read_to_string("/proc/self/smaps").expect("smaps");
            let mut ours = false;
            let mut kib = 0;
            for line in smaps.lines() {
                if let Some(v) = line.strip_prefix("Rss:") {
                    if ours {
                        kib += v
                            .trim()
                            .trim_end_matches("kB")
                            .trim()
                            .parse::<u64>()
                            .unwrap_or(0);
                    }
                } else if line.split_whitespace().nth(1).is_some_and(|p| p.len() == 4)
                    && line
                        .split_whitespace()
                        .next()
                        .is_some_and(|a| a.contains('-'))
                {
                    ours = line.contains(&name);
                }
            }
            kib << 10
        };
        let src = Source::own_every(&cfg.path, 8).expect("source");
        for id in &ids {
            src.find(*id, &crate::Integrity::default()).expect("read");
        }
        let held = resident();
        assert!(
            held * 2 < size,
            "{held} of {size} bytes of the pack resident"
        );
        drop(src);
    }

    /// DEF-044 T9 (R-2, peak memory): a pass that merges packs leaves none of the packs it
    /// read and removed mapped in the process.
    #[cfg(target_os = "linux")]
    #[test]
    fn housekeeping_unmaps_the_packs_it_removed() {
        let (_dir, cfg, reg) = fresh();
        let policy = PackPolicy {
            batch_objects: 100,
            merge_min_age: Duration::ZERO,
            ..no_grace()
        };
        let reg = reopen(&cfg, reg, policy);
        for i in 0..350u64 {
            unreferenced_blob(&cfg, i, 80);
        }
        let r = reg.housekeep().expect("pass");
        assert!(r.merged >= 2 && r.superseded_deleted >= 2, "{r:?}");
        let root = std::path::absolute(&cfg.path).expect("absolute");
        let root = root.to_string_lossy();
        let maps = std::fs::read_to_string("/proc/self/maps").expect("maps");
        let stale: Vec<&str> = maps
            .lines()
            .filter(|l| l.contains(root.as_ref()))
            .filter(|l| l.contains("(deleted)") || l.contains(SUPERSEDED_DIR))
            .collect();
        assert!(stale.is_empty(), "{stale:#?}");
    }

    /// FTR-025 R-6: a pass over 100 registrations writes deltas, its counts add up to what it
    /// packed, and the recorder sees both labels.
    #[test]
    fn pack_pass_records_delta_counts() {
        use opentelemetry::metrics::MeterProvider as _;
        use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
        use opentelemetry_sdk::metrics::{
            InMemoryMetricExporter, PeriodicReader, SdkMeterProvider,
        };

        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let (_dir, cfg, reg) = fresh();
        let reg = reopen(&cfg, reg, no_grace());
        reg.packer_for_tests()
            .set_metrics(sigillr_telemetry::Metrics::new(&provider.meter("sigillr")));
        for i in 0..100 {
            add(&reg, &format!("user-{i:03}")).expect("register");
        }
        let r = reg.housekeep().expect("pass");
        assert!(r.deltas > 0, "{r:?}");
        assert_eq!(r.deltas + r.full, r.packed, "{r:?}");
        provider.force_flush().expect("flush");
        let exported = exporter.get_finished_metrics().expect("metrics");
        let rm = exported.last().expect("an export");
        let mut by_label: Vec<(String, u64)> = Vec::new();
        for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
            if m.name() != sigillr_telemetry::REGISTRY_PACK_OBJECTS {
                continue;
            }
            if let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() {
                for p in sum.data_points() {
                    let label = p
                        .attributes()
                        .find(|kv| kv.key.as_str() == "stored")
                        .map(|kv| kv.value.as_str().into_owned())
                        .unwrap_or_default();
                    by_label.push((label, p.value()));
                }
            }
        }
        by_label.sort();
        assert_eq!(
            by_label,
            vec![("delta".to_owned(), r.deltas), ("full".to_owned(), r.full)]
        );
    }
}

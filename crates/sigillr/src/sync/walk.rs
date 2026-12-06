//! The fetch walk: one sync, in the order of the Design's Algorithms (steps 1 to 8).
//!
//! Nothing is indexed, served or referenced before step 7, and every failure before step 8
//! leaves `refs/heads/main`, `sigillr-mirror.json` and `<clone>/objects` as they were.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sigillr_model::CommitId;
use sigillr_store::StoreError;
use sigillr_store::clone::{Incoming, LocalCopy, ObjectId, VerifiedObject};
use tokio::sync::Mutex;
use tokio::task::{JoinSet, block_in_place};

use super::state::{self, FollowedRestore, FullCheck, MirrorState, SyncLock};
use super::upstream::{self, RemotePath, Upstream};
use super::{
    MAX_IDX_BYTES, MAX_LIST_BYTES, MAX_LOOSE_BYTES, MAX_OBJECT_BYTES, SyncError, SyncOptions,
    SyncReport,
};

/// A store error met while reading fetched data: a refusal, unless it is local I/O.
fn refused(e: StoreError) -> SyncError {
    match e {
        StoreError::Io(io) => SyncError::Local(io.to_string()),
        other => SyncError::Refused(other.to_string()),
    }
}

/// A store error met on the copy already on disk.
fn copy_invalid(e: StoreError) -> SyncError {
    match e {
        StoreError::Io(io) => SyncError::Local(io.to_string()),
        StoreError::NotInitialised => {
            SyncError::CopyInvalid("the directory is not a bare repository".to_owned())
        }
        other => SyncError::CopyInvalid(other.to_string()),
    }
}

/// A store error met while promoting or advancing.
fn promote_err(e: StoreError) -> SyncError {
    match e {
        StoreError::Io(io) => SyncError::Local(io.to_string()),
        StoreError::NotFastForward { .. } | StoreError::ObjectMismatch { .. } => {
            SyncError::Refused(e.to_string())
        }
        other => SyncError::Local(other.to_string()),
    }
}

/// What the pack branch of `obtain` has learned so far in this sync.
#[derive(Default)]
struct Packs {
    /// `objects/info/packs`, once fetched.
    listed: Option<Vec<String>>,
    /// Downloaded `.idx` files not yet moved in, by pack hash.
    idx: HashMap<String, PathBuf>,
    /// Packs already moved into the quarantine.
    fetched: HashSet<String>,
    /// `objects/info/packs` was fetched a second time in this sync, after an object was in no
    /// pack of the first list (the upstream packed it meanwhile; DEF-026). Once per sync.
    relisted: bool,
}

/// Shared by the walk's tasks.
struct Fetcher {
    up: Upstream,
    incoming: Incoming,
    packs: Mutex<Packs>,
    objects: AtomicU64,
    max_objects: u64,
}

impl Fetcher {
    fn read(&self, id: &ObjectId) -> Result<Option<VerifiedObject>, SyncError> {
        block_in_place(|| self.incoming.object(id, MAX_OBJECT_BYTES)).map_err(refused)
    }

    fn count(&self) -> Result<(), SyncError> {
        let n = self.objects.fetch_add(1, Ordering::SeqCst) + 1;
        if n > self.max_objects {
            return Err(SyncError::Transfer(format!(
                "more than {} new objects (SIGILLR_SYNC_MAX_OBJECTS)",
                self.max_objects
            )));
        }
        Ok(())
    }

    /// The object `id`, from the quarantine, else as a loose object, else from the first pack
    /// whose index lists it. Always hash-checked and parsed by [`Incoming::object`].
    async fn obtain(&self, id: ObjectId) -> Result<VerifiedObject, SyncError> {
        // every new object counts, whether it comes loose or out of a pack fetched for another
        // (the walk asks for each id once)
        self.count()?;
        if let Some(o) = self.read(&id)? {
            return Ok(o);
        }
        if let Some(body) = self.up.get(&RemotePath::Loose(id), MAX_LOOSE_BYTES).await? {
            block_in_place(|| self.incoming.put_loose(&id, &body)).map_err(refused)?;
            return self
                .read(&id)?
                .ok_or_else(|| refused(StoreError::MissingObject { id: id.to_string() }));
        }
        self.obtain_packed(id).await
    }

    async fn obtain_packed(&self, id: ObjectId) -> Result<VerifiedObject, SyncError> {
        let mut packs = self.packs.lock().await;
        // another task may have moved in the pack that holds it
        if let Some(o) = self.read(&id)? {
            return Ok(o);
        }
        if packs.listed.is_none() {
            let body = self
                .up
                .get(&RemotePath::InfoPacks, MAX_LIST_BYTES)
                .await?
                .unwrap_or_default();
            packs.listed = Some(upstream::parse_info_packs(&body)?);
        }
        let tmp = self.incoming.tmp_dir();
        loop {
            let listed = packs.listed.clone().unwrap_or_default();
            for hash in listed {
                if packs.fetched.contains(&hash) {
                    continue;
                }
                let idx_path = match packs.idx.get(&hash) {
                    Some(p) => p.clone(),
                    None => {
                        let dest = upstream::download_path(&tmp, &hash, "idx");
                        let cap = MAX_IDX_BYTES.min(self.up.bytes_left());
                        if !self
                            .up
                            .get_to_file(&RemotePath::PackIdx(hash.clone()), cap, &dest)
                            .await?
                        {
                            return Err(SyncError::Transfer(format!(
                                "objects/info/packs lists pack-{hash} but its index is missing"
                            )));
                        }
                        packs.idx.insert(hash.clone(), dest.clone());
                        dest
                    }
                };
                let lists =
                    block_in_place(|| Incoming::idx_lists(&idx_path, &id)).map_err(refused)?;
                if !lists {
                    continue;
                }
                let pack_path = upstream::download_path(&tmp, &hash, "pack");
                let cap = self.up.bytes_left();
                if !self
                    .up
                    .get_to_file(&RemotePath::Pack(hash.clone()), cap, &pack_path)
                    .await?
                {
                    return Err(SyncError::Transfer(format!(
                        "objects/info/packs lists pack-{hash} but it is missing"
                    )));
                }
                block_in_place(|| self.incoming.put_pack(&hash, &idx_path, &pack_path))
                    .map_err(refused)?;
                packs.idx.remove(&hash);
                packs.fetched.insert(hash.clone());
                return self
                    .read(&id)?
                    .ok_or_else(|| refused(StoreError::MissingObject { id: id.to_string() }));
            }
            if packs.relisted {
                break;
            }
            // in no pack of the list read earlier: the upstream may have packed it since, and
            // pruned the loose copy after its grace
            packs.relisted = true;
            let body = self
                .up
                .get(&RemotePath::InfoPacks, MAX_LIST_BYTES)
                .await?
                .unwrap_or_default();
            packs.listed = Some(upstream::parse_info_packs(&body)?);
        }
        Err(refused(StoreError::MissingObject { id: id.to_string() }))
    }
}

/// What the content walk met (DEF-044 T9): every id once, and the links of each object it
/// fetched as four-byte indexes into `ids`. At 10^4 identities the walk fetches about 150 000
/// trees and blobs holding about 6 million links; kept as [`VerifiedObject`]s (20 bytes a link,
/// one vector each) until promotion they took about 160 MiB of the sync's memory.
#[derive(Default)]
struct Graph {
    /// The index of every id met: fetched, waiting, or found in the copy.
    index: HashMap<ObjectId, u32>,
    /// The ids, by index.
    ids: Vec<ObjectId>,
    /// For each index, where its links start in `links` and how many; `NOT_FETCHED` for an
    /// object the walk did not fetch (the copy holds it, or it is still waiting).
    span: Vec<(u32, u32)>,
    links: Vec<u32>,
}

const NOT_FETCHED: (u32, u32) = (u32::MAX, 0);

impl Graph {
    /// The index of `id`, and whether it is met here for the first time.
    fn meet(&mut self, id: ObjectId) -> Result<(u32, bool), SyncError> {
        if let Some(i) = self.index.get(&id) {
            return Ok((*i, false));
        }
        let i = u32::try_from(self.ids.len())
            .ok()
            .filter(|i| *i < u32::MAX)
            .ok_or_else(|| SyncError::Transfer("more objects than one sync can walk".into()))?;
        self.index.insert(id, i);
        self.ids.push(id);
        self.span.push(NOT_FETCHED);
        Ok((i, true))
    }

    /// Records the links of the fetched object `id` and calls `new` with each linked id met
    /// here for the first time.
    fn fetched(
        &mut self,
        id: ObjectId,
        links: &[ObjectId],
        mut new: impl FnMut(ObjectId),
    ) -> Result<(), SyncError> {
        let (at, _) = self.meet(id)?;
        let start = u32::try_from(self.links.len())
            .map_err(|_| SyncError::Transfer("more links than one sync can walk".into()))?;
        for l in links {
            let (i, first) = self.meet(*l)?;
            if first {
                new(*l);
            }
            self.links.push(i);
        }
        // a tree holds far fewer than 2^32 entries: its size is capped (MAX_OBJECT_BYTES)
        self.span[at as usize] = (start, links.len() as u32);
        Ok(())
    }

    /// Children before parents over the fetched objects reachable from `roots`.
    fn post_order(&self, roots: &[ObjectId]) -> Vec<ObjectId> {
        let fetched = |i: u32| self.span[i as usize] != NOT_FETCHED;
        let mut out = Vec::new();
        let mut done = vec![false; self.ids.len()];
        let mut stack: Vec<(u32, bool)> = Vec::new();
        for root in roots {
            let Some(r) = self.index.get(root) else {
                continue;
            };
            stack.push((*r, false));
            while let Some((i, expanded)) = stack.pop() {
                if done[i as usize] || !fetched(i) {
                    continue;
                }
                if expanded {
                    done[i as usize] = true;
                    out.push(self.ids[i as usize]);
                } else {
                    stack.push((i, true));
                    let (start, n) = self.span[i as usize];
                    for l in &self.links[start as usize..(start + n) as usize] {
                        if !done[*l as usize] && fetched(*l) {
                            stack.push((*l, false));
                        }
                    }
                }
            }
        }
        out
    }
}

/// Fetches every id of `frontier`, and every id `handle` adds to it, breadth first: an id for
/// which `skip` is true is not fetched; each fetched object goes to `handle` in the order the
/// fetches finish. At most `parallel` fetches are started and not yet handled at any time
/// (DEF-044 T9): before, the walk started a fetch whenever one finished and handled the
/// results only once the frontier was empty, so tens of thousands of fetched trees, with their
/// entries, waited in memory at once (about 115 MiB at 10^4 identities). The first error ends
/// the walk; fetches still running are cancelled.
async fn walk_bounded<T, Fut>(
    mut frontier: VecDeque<ObjectId>,
    parallel: usize,
    mut skip: impl FnMut(&ObjectId) -> Result<bool, SyncError>,
    fetch: impl Fn(ObjectId) -> Fut,
    mut handle: impl FnMut(T, &mut VecDeque<ObjectId>) -> Result<(), SyncError>,
) -> Result<(), SyncError>
where
    T: Send + 'static,
    Fut: std::future::Future<Output = Result<T, SyncError>> + Send + 'static,
{
    let mut set: JoinSet<Result<T, SyncError>> = JoinSet::new();
    let outcome: Result<(), SyncError> = async {
        loop {
            while set.len() < parallel.max(1) {
                let Some(id) = frontier.pop_front() else {
                    break;
                };
                if skip(&id)? {
                    continue;
                }
                set.spawn(fetch(id));
            }
            match set.join_next().await {
                None => return Ok(()),
                Some(joined) => {
                    let obj = joined.map_err(|e| SyncError::Local(e.to_string()))??;
                    handle(obj, &mut frontier)?;
                }
            }
        }
    }
    .await;
    set.shutdown().await;
    outcome
}

/// One sync, as in the Design's Algorithms. Never touches `refs/heads/main` or
/// `sigillr-mirror.json` unless every check passed. Gix calls run inside
/// `tokio::task::block_in_place`, so it needs a multi-thread runtime.
pub async fn sync(opts: &SyncOptions) -> Result<SyncReport, SyncError> {
    let mut clock = Steps::start();
    // 1. the lock, the copy and its check
    std::fs::create_dir_all(&opts.clone)
        .map_err(|e| SyncError::Local(format!("{}: {e}", opts.clone.display())))?;
    let _lock = SyncLock::take(&opts.clone)?;
    let copy = block_in_place(|| LocalCopy::open_or_init(&opts.clone)).map_err(copy_invalid)?;
    // DEF-044: packs a crash left half moved are taken out again, before the copy is read
    let copy = if opts
        .clone
        .join(sigillr_store::clone::PROMOTING_FILE)
        .exists()
    {
        block_in_place(|| copy.recover_promotion()).map_err(copy_invalid)?;
        drop(copy);
        block_in_place(|| LocalCopy::open_or_init(&opts.clone)).map_err(copy_invalid)?
    } else {
        copy
    };
    let local = block_in_place(|| copy.head()).map_err(copy_invalid)?;
    let prior = state::read(&opts.clone)?;
    let restores_before = prior
        .as_ref()
        .map(|s| s.restores.clone())
        .unwrap_or_default();
    let pins = pins_digest(opts);
    let mut full_check = prior.as_ref().and_then(|s| s.full_check.clone());
    let verified_before = match local {
        None => 0,
        Some(_) => {
            let st = prior.as_ref().ok_or_else(|| {
                SyncError::CopyInvalid(format!(
                    "the copy has a head but no {}",
                    sigillr_store::clone::STATE_FILE
                ))
            })?;
            if st.instance != opts.instance {
                return Err(SyncError::CopyInvalid(format!(
                    "the copy follows `{}`, not `{}`",
                    st.instance, opts.instance
                )));
            }
            // DEF-044: every object re-hashed and the chain verified when asked, when due, or
            // when the pins changed; otherwise only that the copy is at its recorded head, and
            // the sync then verifies every object it fetches
            if opts.full_check
                || state::full_check_due(
                    st.full_check.as_ref(),
                    &pins,
                    opts.full_check_every,
                    time::OffsetDateTime::now_utc(),
                )
            {
                block_in_place(|| copy.check(&opts.trusted, &opts.instance, st.head))
                    .map_err(copy_invalid)?;
                full_check = Some(FullCheck {
                    at: state::now_rfc3339(),
                    pins: pins.clone(),
                });
            } else {
                let head = block_in_place(|| copy.head()).map_err(copy_invalid)?;
                if head != Some(st.head) {
                    return Err(SyncError::CopyInvalid(format!(
                        "the copy's head is not the recorded head {}",
                        st.head
                    )));
                }
            }
            st.verified_commits
        }
    };
    clock.lap("1 copy check");

    // 2. where the upstream's main is
    let up = Upstream::new(opts).await?;
    let body = up
        .get(&RemotePath::InfoRefs, MAX_LIST_BYTES)
        .await?
        .ok_or_else(|| SyncError::Transfer("info/refs is missing".to_owned()))?;
    let remote = upstream::parse_info_refs(&body)?;
    let upstream_text = opts.upstream.as_str().to_owned();
    if Some(remote) == local {
        state::write(
            &opts.clone,
            &MirrorState {
                upstream: upstream_text,
                instance: opts.instance.clone(),
                head: remote,
                synced_at: state::now_rfc3339(),
                verified_commits: verified_before,
                restores: restores_before,
                full_check,
            },
        )?;
        tracing::info!(upstream = %opts.upstream, head = %remote, "registry copy up to date");
        return Ok(SyncReport {
            head: remote,
            up_to_date: true,
            full_clone: false,
            new_commits: 0,
            objects: 0,
            bytes: up.bytes_read(),
            restore: None,
        });
    }

    // 3. the commit walk, into the quarantine
    let incoming = block_in_place(|| copy.incoming()).map_err(promote_err)?;
    let fetcher = Arc::new(Fetcher {
        up,
        incoming,
        packs: Mutex::new(Packs::default()),
        objects: AtomicU64::new(0),
        max_objects: u64::from(opts.max_objects),
    });
    clock.lap("2 upstream head");
    let result = walk_and_verify(opts, &copy, &fetcher, local, remote, &mut clock).await;
    let fetcher = match Arc::try_unwrap(fetcher) {
        Ok(f) => f,
        Err(_) => return Err(SyncError::Local("the walk's tasks outlived it".to_owned())),
    };
    let (n, order, followed) = result?;

    // 7. promote, then move the ref
    block_in_place(|| copy.promote(&fetcher.incoming, &order)).map_err(promote_err)?;
    block_in_place(|| copy.advance(local, remote)).map_err(promote_err)?;
    clock.lap("7 promote");

    // 8. the state, then the quarantine goes
    let objects = fetcher.objects.load(Ordering::SeqCst);
    let bytes = fetcher.up.bytes_read();
    let mut restores = restores_before;
    restores.extend(followed.clone());
    state::write(
        &opts.clone,
        &MirrorState {
            upstream: upstream_text,
            instance: opts.instance.clone(),
            head: remote,
            synced_at: state::now_rfc3339(),
            verified_commits: verified_before + n,
            restores,
            // a first clone verified every object it holds
            full_check: if local.is_none() {
                Some(FullCheck {
                    at: state::now_rfc3339(),
                    pins,
                })
            } else {
                full_check
            },
        },
    )?;
    drop(fetcher);
    clock.lap("8 state and quarantine");
    block_in_place(|| warn_over_cap(opts, local, remote));
    clock.lap("9 caps");
    tracing::info!(
        upstream = %opts.upstream, head = %remote, new_commits = n, objects, bytes,
        full_clone = local.is_none(), "registry copy synced"
    );
    Ok(SyncReport {
        head: remote,
        up_to_date: false,
        full_clone: local.is_none(),
        new_commits: n,
        objects,
        bytes,
        restore: followed,
    })
}

/// The caps a record directory is over (FTR-032): never refused on reading, only reported.
fn over_cap(dir: &sigillr_store::IdentityDir) -> Vec<sigillr_model::caps::CapError> {
    use sigillr_model::caps::{self, CapError};
    let mut out = Vec::new();
    out.extend(caps::check_identity(&dir.identity).err());
    out.extend(dir.keys.iter().filter_map(|k| caps::check_key(k).err()));
    let ops = caps::ops_cap(dir.identity.kind) + caps::OPS_CLOSING_RESERVE;
    if dir.ops.len() > ops {
        out.push(CapError {
            field: "identity.ops",
            cap: ops,
            found: dir.ops.len(),
        });
    }
    if dir.keys.len() > caps::KEYS_MAX {
        out.push(CapError {
            field: "identity.keys",
            cap: caps::KEYS_MAX,
            found: dir.keys.len(),
        });
    }
    out
}

/// Logs one warning for each record directory that is over a cap and returns how many (FTR-032):
/// a mirror follows what its upstream committed, so it reads such a record and says so, once
/// per record per sync. The warning names the user_id, the first cap and the amount, never a
/// value.
fn warn_records<'a>(dirs: impl IntoIterator<Item = &'a sigillr_store::IdentityDir>) -> usize {
    let mut warned = 0;
    for dir in dirs {
        if let Some(first) = over_cap(dir).first() {
            tracing::warn!(
                user_id = %dir.identity.user_id, field = first.field, cap = first.cap,
                found = first.found, "the mirror read a record over its cap"
            );
            warned += 1;
        }
    }
    warned
}

/// After a sync: the records the new head changed (all of them on a first clone), checked
/// against the caps. A failure to read is not a sync failure.
fn warn_over_cap(opts: &SyncOptions, local: Option<CommitId>, remote: CommitId) {
    let Ok(copy) = LocalCopy::open_or_init(&opts.clone) else {
        return;
    };
    let Ok(reader) = copy.reader(&opts.trusted) else {
        return;
    };
    let Ok(snap) = reader.snapshot(remote) else {
        return;
    };
    let ids = match local {
        Some(from) => reader.changed_identities(from, remote),
        None => snap.user_ids(),
    };
    let Ok(ids) = ids else {
        return;
    };
    drop(snap);
    // DEF-044: the records are read by several threads, each through its own snapshot, and each
    // record is checked as it is read rather than all held at once: on a network block volume a
    // first clone's 10^4 records mostly miss the page cache, and one reader at a time waits on
    // each of them in turn
    let per = ids.len().div_ceil(CAP_READERS).max(1);
    std::thread::scope(|s| {
        for chunk in ids.chunks(per) {
            let reader = &reader;
            s.spawn(move || {
                // a small tree cache each: eight full ones (16 MiB each) took about 60 MiB
                // at a first clone of 10^4 identities (DEF-044 T9)
                let Ok(snap) = reader.snapshot_with_tree_cache(remote, CAP_TREE_CACHE_BYTES) else {
                    return;
                };
                for id in chunk {
                    if let Ok(Some(dir)) = snap.identity(id) {
                        warn_records([&dir]);
                    }
                }
            });
        }
    });
}

/// The pins a full check was made against, as text (DEF-044): the pinned instance, then each
/// pinned signer's principals, namespaces and key, one per line in the file's order.
fn pins_digest(opts: &SyncOptions) -> String {
    let mut out = opts.instance.clone();
    for e in opts.trusted.entries() {
        out.push('\n');
        out.push_str(&e.principals.join(","));
        out.push(' ');
        out.push_str(
            &e.namespaces
                .as_ref()
                .map(|n| n.join(","))
                .unwrap_or_default(),
        );
        out.push(' ');
        out.push_str(&e.key.to_openssh().unwrap_or_default());
    }
    out
}

/// How many threads read the records `warn_over_cap` checks (DEF-044).
const CAP_READERS: usize = 8;
/// The tree cache of each of those threads' snapshots (DEF-044 T9).
const CAP_TREE_CACHE_BYTES: usize = 1 << 20;

/// Steps 3 to 6b: the commit walk, the chain check, the content walk, the origin check, and
/// (only for a head that does not descend from the copy's) the restore notice. Returns the number
/// of verified commits, the promotion order and the restore followed, if any.
async fn walk_and_verify(
    opts: &SyncOptions,
    copy: &LocalCopy,
    fetcher: &Arc<Fetcher>,
    local: Option<CommitId>,
    remote: CommitId,
    clock: &mut Steps,
) -> Result<(u64, Vec<ObjectId>, Option<FollowedRestore>), SyncError> {
    // 3. first parents from the remote head, until the copy has one
    let mut commits = Vec::new(); // newest first
    let mut trees = Vec::new();
    let mut next = Some(remote.object_id());
    let mut met = None; // the commit the copy has, where the walk stopped
    while let Some(id) = next {
        if block_in_place(|| copy.has(&id)).map_err(local_err)? {
            met = Some(CommitId::new(id));
            break;
        }
        let obj = fetcher.obtain(id).await?;
        if obj.kind != sigillr_store::clone::Kind::Commit {
            return Err(SyncError::Refused(format!("{id} is not a commit")));
        }
        if obj.links.len() > 2 {
            return Err(SyncError::Refused(
                StoreError::MergeCommit(CommitId::new(id)).to_string(),
            ));
        }
        commits.push(id);
        trees.push(obj.links[0]);
        next = obj.links.get(1).copied();
    }

    clock.lap("3 commit walk");
    // 4. the signatures, before any tree or blob is downloaded
    block_in_place(|| fetcher.incoming.set_head(remote)).map_err(refused)?;
    let chain = block_in_place(|| {
        fetcher
            .incoming
            .reader(&opts.trusted)?
            .verify_chain(local, remote)
    });
    // a head that does not descend from the copy's may follow a restore (DEF-008): every
    // fetched commit is still verified, from the commit the copy has
    let (n, pending_restore) = match (chain, local, commits.last(), met) {
        (Ok(n), _, _, _) => (n, None),
        (Err(StoreError::NotFastForward { .. }), Some(h), Some(oldest), Some(t)) => {
            let n = block_in_place(|| {
                fetcher
                    .incoming
                    .reader(&opts.trusted)?
                    .verify_chain(Some(t), remote)
            })
            .map_err(refused)?;
            (n, Some((h, CommitId::new(*oldest), t)))
        }
        // the upstream went back to a commit the copy has, with nothing after it
        (Err(StoreError::NotFastForward { .. }), Some(h), None, Some(t)) => {
            return Err(SyncError::Refused(format!(
                "the upstream head {remote} does not descend from the copy's head {h}, and there \
                 is no restore notice after {t}"
            )));
        }
        (Err(e), _, _, _) => return Err(refused(e)),
    };

    clock.lap("4 chain");
    // 5. the content walk, breadth first, `parallel` objects in flight; each id is queued once
    let mut graph = Graph::default();
    let mut frontier: VecDeque<ObjectId> = VecDeque::new();
    for t in &trees {
        if graph.meet(*t)?.1 {
            frontier.push_back(*t);
        }
    }
    walk_bounded(
        frontier,
        opts.parallel.max(1) as usize,
        |id| block_in_place(|| copy.has(id)).map_err(local_err),
        |id| {
            let f = fetcher.clone();
            async move { f.obtain(id).await }
        },
        |obj: VerifiedObject, frontier| {
            match obj.kind {
                sigillr_store::clone::Kind::Tree | sigillr_store::clone::Kind::Blob => {}
                _ => {
                    return Err(SyncError::Refused(format!(
                        "{} is a {} where a tree entry belongs",
                        obj.id, obj.kind
                    )));
                }
            }
            // DEF-044: only links not met yet: a registry's trees share most entries with the
            // previous commit's, and queueing every entry of every tree held millions of
            // repeated ids at once (about 300 MiB at 10^4 identities)
            graph.fetched(obj.id, &obj.links, |l| frontier.push_back(l))
        },
    )
    .await?;
    clock.lap("5 content walk");

    // 6. the origin and format at the fetched head
    block_in_place(|| -> Result<(), SyncError> {
        let format = fetcher
            .incoming
            .reader(&opts.trusted)
            .and_then(|r| r.snapshot(remote)?.format())
            .map_err(refused)?;
        if format.origin != opts.instance {
            return Err(SyncError::Refused(
                StoreError::InstanceMismatch {
                    registry: format.origin,
                    configured: opts.instance.clone(),
                }
                .to_string(),
            ));
        }
        Ok(())
    })?;

    // 6b. a restore notice, signed, first after the commit the copy has, naming its head or an
    // ancestor of it as the head restored from
    let followed = match pending_restore {
        None => None,
        Some((h, notice, t)) => Some(block_in_place(|| {
            follow_restore(opts, fetcher, remote, h, notice, t)
        })?),
    };

    let mut order = graph.post_order(&trees);
    drop(graph);
    order.extend(commits.iter().rev().copied());
    clock.lap("6 origin");
    Ok((n, order, followed))
}

/// The time each step of one sync took, as debug events (`sigillr::sync::walk`, field `step`),
/// so a slow sync shows which step it spends its time in (DEF-044).
struct Steps {
    last: std::time::Instant,
}

impl Steps {
    fn start() -> Self {
        Self {
            last: std::time::Instant::now(),
        }
    }

    fn lap(&mut self, step: &'static str) {
        let now = std::time::Instant::now();
        tracing::debug!(step, ms = (now - self.last).as_millis() as u64, "sync step");
        self.last = now;
    }
}

/// Step 6b: whether `notice` (the oldest fetched commit, whose parent `t` the copy has) is a
/// valid restore notice that restores from the copy's head `h` or an ancestor of it, read
/// through the incoming reader (which sees the copy through its alternates).
fn follow_restore(
    opts: &SyncOptions,
    fetcher: &Fetcher,
    remote: CommitId,
    h: CommitId,
    notice: CommitId,
    t: CommitId,
) -> Result<FollowedRestore, SyncError> {
    let reader = fetcher.incoming.reader(&opts.trusted).map_err(refused)?;
    let refuse = |reason: String| {
        SyncError::Refused(format!(
            "the upstream head {remote} does not descend from the copy's head {h}, and {reason}"
        ))
    };
    let n = match sigillr_store::notice::restore_notice(&reader, notice) {
        Ok(Some(n)) if n.to == t => n,
        Ok(Some(n)) => {
            return Err(refuse(format!(
                "the restore notice {notice} restores to {}, not {t}",
                n.to
            )));
        }
        Ok(None) => return Err(refuse(format!("there is no restore notice after {t}"))),
        Err(e @ StoreError::BadRestoreNotice { .. }) => return Err(refuse(e.to_string())),
        Err(e) => return Err(refused(e)),
    };
    let holds = (n.from == h || reader.verify_chain(Some(n.from), h).is_ok())
        && reader.verify_chain(Some(t), n.from).is_ok();
    if !holds {
        return Err(refuse(format!(
            "the restore notice restores from {}, which the copy does not hold",
            n.from
        )));
    }
    tracing::warn!(%notice, from = %n.from, to = %t, discarded = %h, "the upstream was restored to an older head");
    Ok(FollowedRestore {
        from: n.from,
        to: t,
        notice,
        discarded: h,
    })
}

fn local_err(e: StoreError) -> SyncError {
    match e {
        StoreError::Io(io) => SyncError::Local(io.to_string()),
        other => SyncError::Local(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> ObjectId {
        ObjectId::from_bytes_or_panic(&[n; 20])
    }

    /// FTR-032: a record over a cap is read and warned about once; a record within the caps is not.
    #[test]
    fn mirror_warns_on_over_cap_record() {
        use sigillr_model::{IdentityRecord, Kind, Pseudonym, UserId};
        use sigillr_store::IdentityDir;
        let now = time::OffsetDateTime::from_unix_timestamp(1_795_000_000).unwrap();
        let dir = |name: &str, tags: usize, long_tag: bool| {
            let mut r = IdentityRecord::new(
                UserId::from_registry(name).unwrap(),
                Kind::Person,
                Pseudonym::from_registry("Quiet Heron").unwrap(),
                (0..tags).map(|i| format!("tag{i}")).collect(),
                now,
            );
            if long_tag {
                r.tags
                    .push("x".repeat(sigillr_model::caps::TAG_BYTES_MAX + 1));
            }
            IdentityDir {
                identity: r,
                keys: vec![],
                ops: vec![],
            }
        };
        let fine = dir("fine", 3, false);
        // A record over a cap gives one warning, however many of its fields break one.
        let over = dir("over", sigillr_model::caps::TAGS_MAX + 1, true);
        assert_eq!(over_cap(&over).len(), 1);
        assert_eq!(warn_records([&fine, &over, &fine]), 1);
        assert_eq!(warn_records([&fine]), 0);
    }

    #[test]
    fn post_order_puts_children_first() {
        let mut g = Graph::default();
        let none = |_| {};
        g.meet(id(1)).unwrap();
        g.fetched(id(1), &[id(2), id(4), id(3)], none).unwrap();
        g.fetched(id(2), &[id(3), id(9)], none).unwrap();
        g.fetched(id(3), &[], none).unwrap();
        g.fetched(id(4), &[], none).unwrap();
        // id(9) is met but never fetched (the copy holds it): it is not promoted
        let order = g.post_order(&[id(1)]);
        let pos = |x| order.iter().position(|o| *o == id(x)).expect("listed");
        assert_eq!(order.len(), 4);
        assert!(pos(3) < pos(2) && pos(2) < pos(1) && pos(4) < pos(1));
    }

    /// DEF-044 T9 (R-2, peak memory): the content walk holds at most `parallel` fetched
    /// objects not yet handled, however wide the frontier, and still fetches every id once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn content_walk_holds_at_most_parallel_unhandled_objects() {
        use std::sync::atomic::AtomicUsize;
        let started = Arc::new(AtomicUsize::new(0));
        let mut handled = 0usize;
        let mut most = 0usize;
        // 2 000 roots, each linking 3 children
        let frontier: VecDeque<ObjectId> = (0..2_000u32)
            .map(|i| {
                ObjectId::from_bytes_or_panic(&[[0u8; 16].as_slice(), &i.to_be_bytes()].concat())
            })
            .collect();
        let s = started.clone();
        walk_bounded(
            frontier,
            4,
            |_| Ok(false),
            move |id| {
                s.fetch_add(1, Ordering::SeqCst);
                async move { Ok::<ObjectId, SyncError>(id) }
            },
            |id: ObjectId, frontier| {
                handled += 1;
                most = most.max(started.load(Ordering::SeqCst) - handled + 1);
                if id.as_bytes()[0] == 0 {
                    for k in 1..=3u8 {
                        let mut b = id.as_bytes().to_vec();
                        b[0] = k;
                        frontier.push_back(ObjectId::from_bytes_or_panic(&b));
                    }
                }
                Ok(())
            },
        )
        .await
        .expect("walk");
        assert_eq!(handled, 8_000);
        assert_eq!(started.load(Ordering::SeqCst), 8_000);
        assert!(most <= 4, "{most} fetched objects waited at once");
    }

    /// DEF-044 T9 (R-2, peak memory): the content walk keeps each id once and a link as a
    /// four-byte index, and queues an id only the first time a tree links it.
    #[test]
    fn content_walk_keeps_each_id_once_and_links_as_indexes() {
        let mut g = Graph::default();
        let mut queued = Vec::new();
        // two root trees sharing 100 of their 101 entries, as consecutive commits' trees do
        let shared: Vec<ObjectId> = (10..110).map(id).collect();
        let mut a = shared.clone();
        a.push(id(200));
        let mut b = shared.clone();
        b.push(id(201));
        g.fetched(id(1), &a, |l| queued.push(l)).unwrap();
        g.fetched(id(2), &b, |l| queued.push(l)).unwrap();
        assert_eq!(queued.len(), 102, "a shared entry is queued once");
        assert_eq!(g.ids.len(), 104);
        assert_eq!(g.index.len(), 104);
        assert_eq!(g.links.len(), 202);
        assert_eq!(std::mem::size_of_val(&g.links[0]), 4);
    }
}

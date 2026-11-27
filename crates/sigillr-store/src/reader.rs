//! The verifying reader: chain verification, snapshots pinned to a commit, and tree diffs.
//!
//! Readers are lock-free and may run alongside the writer. A [`Snapshot`] is pinned to one commit
//! and never sees a half-written one.

use std::path::Path;
use std::sync::Arc;

use gix::ObjectId;
use sigillr_model::{
    CommitId, Fingerprint, IdentityRecord, KeyRecord, OpRecord, OpSeq, UserId, from_yaml,
};

use crate::error::{StoreError, git};
use crate::layout;
use crate::sign::{self, AllowedSigners, VerifyError};

/// The registry branch.
pub const MAIN: &str = "refs/heads/main";

/// A read-only view of a registry repository (the service's, a clone or a mirror).
#[derive(Clone)]
pub struct Reader {
    repo: gix::ThreadSafeRepository,
    trusted: Arc<AllowedSigners>,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("path", &self.repo.git_dir())
            .finish_non_exhaustive()
    }
}

/// One identity's directory at a commit.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityDir {
    /// `identity.yaml`.
    pub identity: IdentityRecord,
    /// `keys/*.yaml`, by fingerprint file name.
    pub keys: Vec<KeyRecord>,
    /// `ops/*.yaml`, by seq.
    pub ops: Vec<OpRecord>,
}

impl Reader {
    /// Opens the bare repository at `path`, trusting the keys in `trusted`.
    pub fn open(path: &Path, trusted: &AllowedSigners) -> Result<Reader, StoreError> {
        if !path.exists() {
            return Err(StoreError::NotInitialised);
        }
        let repo = gix::open_opts(path, gix::open::Options::isolated())
            .map_err(|_| StoreError::NotInitialised)?
            .into_sync();
        Ok(Reader {
            repo,
            trusted: Arc::new(trusted.clone()),
        })
    }

    /// The trusted signers.
    pub fn trusted(&self) -> &AllowedSigners {
        &self.trusted
    }

    /// The repository directory.
    pub fn path(&self) -> &Path {
        self.repo.git_dir()
    }

    pub(crate) fn repo(&self) -> gix::Repository {
        self.repo.to_thread_local()
    }

    /// Where `refs/heads/main` points now.
    pub fn head(&self) -> Result<CommitId, StoreError> {
        let repo = self.repo();
        let mut r = repo
            .try_find_reference(MAIN)
            .map_err(git)?
            .ok_or(StoreError::NotInitialised)?;
        Ok(CommitId::new(r.peel_to_id().map_err(git)?.detach()))
    }

    /// The root commit of the first-parent chain that ends at `head`.
    pub fn root(&self, head: CommitId) -> Result<CommitId, StoreError> {
        let repo = self.repo();
        let mut id = head.object_id();
        loop {
            let commit = repo.find_commit(id).map_err(git)?;
            match commit.parent_ids().next() {
                Some(p) => id = p.detach(),
                None => return Ok(CommitId::new(id)),
            }
        }
    }

    /// Verifies every first-parent commit after `from` up to and including `to`: each has at
    /// most one parent and a `gpgsig` SSHSIG (namespace `git`) by a trusted key over the commit
    /// without that header. Returns how many were checked. If the walk reaches the root without
    /// meeting `from`, `from` is not an ancestor and the history was rewritten:
    /// [`StoreError::NotFastForward`].
    pub fn verify_chain(&self, from: Option<CommitId>, to: CommitId) -> Result<u64, StoreError> {
        let repo = self.repo();
        let mut next = Some(to.object_id());
        let mut count = 0u64;
        while let Some(id) = next {
            if Some(id) == from.map(|c| c.object_id()) {
                return Ok(count);
            }
            let cid = CommitId::new(id);
            let obj = repo.find_object(id).map_err(git)?;
            if obj.kind != gix::object::Kind::Commit {
                return Err(StoreError::Git(format!("{cid} is not a commit")));
            }
            let parents: Vec<ObjectId> =
                gix::objs::CommitRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                    .map_err(git)?
                    .parents()
                    .collect();
            if parents.len() > 1 {
                return Err(StoreError::MergeCommit(cid));
            }
            verify_commit_bytes(&self.trusted, cid, &obj.data)?;
            count += 1;
            next = parents.first().copied();
        }
        match from {
            None => Ok(count),
            Some(f) => Err(StoreError::NotFastForward {
                expected: f,
                found: to,
            }),
        }
    }

    /// A snapshot of the tree at `at`.
    pub fn snapshot(&self, at: CommitId) -> Result<Snapshot, StoreError> {
        let repo = self.repo();
        let tree = repo
            .find_commit(at.object_id())
            .map_err(git)?
            .tree_id()
            .map_err(git)?
            .detach();
        Ok(Snapshot {
            commit: at,
            tree,
            repo,
        })
    }

    /// The identities whose directory differs between `from` and `to`, in path order. `from`
    /// must be an ancestor of `to`.
    pub fn changed_identities(
        &self,
        from: CommitId,
        to: CommitId,
    ) -> Result<Vec<UserId>, StoreError> {
        let a = self.snapshot(from)?;
        let b = self.snapshot(to)?;
        let ta = a.subtree(layout::IDENTITIES)?;
        let tb = b.subtree(layout::IDENTITIES)?;
        let mut out = Vec::new();
        if ta == tb {
            return Ok(out);
        }
        let ba = a.list(ta)?;
        let bb = b.list(tb)?;
        let find =
            |v: &[(String, ObjectId)], n: &str| v.iter().find(|(x, _)| x == n).map(|(_, o)| *o);
        let mut buckets: Vec<&str> = ba.iter().chain(&bb).map(|(n, _)| n.as_str()).collect();
        buckets.sort_unstable();
        buckets.dedup();
        for bucket in buckets {
            let (oa, ob) = (find(&ba, bucket), find(&bb, bucket));
            if oa == ob {
                continue;
            }
            let (ua, ub) = (a.list(oa)?, b.list(ob)?);
            let mut names: Vec<&str> = ua.iter().chain(&ub).map(|(n, _)| n.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            for name in names {
                if find(&ua, name) != find(&ub, name) {
                    out.push(UserId::from_registry(name).map_err(|e| bad_path(name, e))?);
                }
            }
        }
        out.sort_by(|x, y| x.as_str().cmp(y.as_str()));
        out.dedup();
        Ok(out)
    }
}

fn bad_path(name: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::Git(format!("bad path component `{name}`: {e}"))
}

/// Checks one raw commit object's signature against `trusted`.
pub(crate) fn verify_commit_bytes(
    trusted: &AllowedSigners,
    cid: CommitId,
    raw: &[u8],
) -> Result<(), StoreError> {
    let split = sign::split_commit(raw);
    let sig = split.signature.ok_or(StoreError::Unsigned(cid))?;
    match trusted.verify(sign::COMMIT_NAMESPACE, &split.payload, &sig) {
        Ok(()) => Ok(()),
        Err(VerifyError::Untrusted) => Err(StoreError::UntrustedSigner(cid)),
        Err(VerifyError::Bad | VerifyError::Malformed) => Err(StoreError::BadSignature(cid)),
    }
}

/// The registry's tree at one commit.
pub struct Snapshot {
    /// The commit it is pinned to.
    pub commit: CommitId,
    tree: ObjectId,
    repo: gix::Repository,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("commit", &self.commit)
            .finish_non_exhaustive()
    }
}

impl Snapshot {
    /// The id of the entry at `path`, if any.
    pub(crate) fn entry(&self, path: &str) -> Result<Option<ObjectId>, StoreError> {
        let tree = self.repo.find_tree(self.tree).map_err(git)?;
        Ok(tree
            .lookup_entry_by_path(path)
            .map_err(git)?
            .map(|e| e.object_id()))
    }

    /// The tree id at `path`, if it is there.
    pub(crate) fn subtree(&self, path: &str) -> Result<Option<ObjectId>, StoreError> {
        self.entry(path)
    }

    /// Whether anything exists at `path`.
    pub fn exists(&self, path: &str) -> Result<bool, StoreError> {
        Ok(self.entry(path)?.is_some())
    }

    /// The bytes of the blob at `path`, if any.
    pub fn read(&self, path: &str) -> Result<Option<Vec<u8>>, StoreError> {
        match self.entry(path)? {
            None => Ok(None),
            Some(id) => Ok(Some(self.repo.find_object(id).map_err(git)?.detach().data)),
        }
    }

    /// The (name, id) entries of a tree, in git's order; empty for `None`.
    pub(crate) fn list(
        &self,
        tree: Option<ObjectId>,
    ) -> Result<Vec<(String, ObjectId)>, StoreError> {
        let Some(tree) = tree else {
            return Ok(Vec::new());
        };
        let tree = self.repo.find_tree(tree).map_err(git)?;
        let mut out = Vec::new();
        for e in tree.iter() {
            let e = e.map_err(git)?;
            out.push((e.filename().to_string(), e.object_id()));
        }
        Ok(out)
    }

    /// The instance origin recorded in `.sigillr/format`.
    pub fn origin(&self) -> Result<String, StoreError> {
        Ok(self.format()?.origin)
    }

    /// `.sigillr/format`, checked: a version this reader knows.
    pub fn format(&self) -> Result<layout::FormatInfo, StoreError> {
        let bytes = self
            .read(layout::FORMAT)?
            .ok_or(sigillr_model::FormatError::MissingFormat)?;
        let text = String::from_utf8_lossy(&bytes);
        let info = layout::parse_format_file(&text)
            .ok_or_else(|| sigillr_model::FormatError::Yaml("bad .sigillr/format".into()))?;
        if info.version != layout::FORMAT_VERSION {
            return Err(sigillr_model::FormatError::UnknownVersion(info.version).into());
        }
        Ok(info)
    }

    /// The identity `id`: its record, keys and ops; `None` if it has no directory.
    pub fn identity(&self, id: &UserId) -> Result<Option<IdentityDir>, StoreError> {
        let Some(bytes) = self.read(&layout::identity_file(id))? else {
            return Ok(None);
        };
        let identity: IdentityRecord = from_yaml(&bytes)?;
        let mut keys = Vec::new();
        for (name, oid) in self.list(self.subtree(&layout::keys_dir(id))?)? {
            if name.ends_with(".yaml") {
                keys.push(from_yaml::<KeyRecord>(&self.blob(oid)?)?);
            }
        }
        let mut ops = Vec::new();
        for (name, oid) in self.list(self.subtree(&layout::ops_dir(id))?)? {
            if name.ends_with(".yaml") {
                ops.push(from_yaml::<OpRecord>(&self.blob(oid)?)?);
            }
        }
        ops.sort_by_key(|o| o.seq);
        Ok(Some(IdentityDir {
            identity,
            keys,
            ops,
        }))
    }

    /// The bytes of op `seq` of `id`, if any.
    pub fn op_bytes(&self, id: &UserId, seq: OpSeq) -> Result<Option<Vec<u8>>, StoreError> {
        self.read(&layout::op_file(id, seq))
    }

    pub(crate) fn blob(&self, id: ObjectId) -> Result<Vec<u8>, StoreError> {
        Ok(self.repo.find_object(id).map_err(git)?.detach().data)
    }

    /// The identity a key is bound to, if it was ever bound.
    pub fn owner_of(&self, fp: &Fingerprint) -> Result<Option<UserId>, StoreError> {
        match self.read(&layout::fingerprint_file(fp))? {
            None => Ok(None),
            Some(b) => {
                let s = String::from_utf8_lossy(&b);
                let s = s.trim();
                Ok(Some(UserId::from_registry(s).map_err(|e| bad_path(s, e))?))
            }
        }
    }

    /// The user_ids of every identity, in path order.
    pub fn user_ids(&self) -> Result<Vec<UserId>, StoreError> {
        let mut out = Vec::new();
        for (_, bucket) in self.list(self.subtree(layout::IDENTITIES)?)? {
            for (name, _) in self.list(Some(bucket))? {
                out.push(UserId::from_registry(&name).map_err(|e| bad_path(&name, e))?);
            }
        }
        Ok(out)
    }

    /// Every identity, in path order (deterministic).
    pub fn identities(&self) -> impl Iterator<Item = Result<IdentityDir, StoreError>> + '_ {
        let ids = self.user_ids();
        let (ids, err) = match ids {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        err.into_iter().map(Err).chain(ids.into_iter().filter_map(
            move |id| match self.identity(&id) {
                Ok(Some(d)) => Some(Ok(d)),
                Ok(None) => None,
                Err(e) => Some(Err(e)),
            },
        ))
    }
}

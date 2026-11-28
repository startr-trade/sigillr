//! [`Edit`]: the staged change of one commit, for one identity.
//!
//! An edit is built against the snapshot at head, inside `Registry::commit`, under the write
//! mutex. Records are serialised as they are staged; each op gets its `seq`, its `prev` (the
//! SHA-256 of the previous op file's bytes) and its `.sig` when it is pushed.

use std::collections::BTreeMap;

use sigillr_model::id::sha256;
use sigillr_model::{
    By, Fingerprint, IdentityRecord, IdentityStatus, KeyRecord, Mapping, OpKind, OpRecord, OpSeq,
    UserId, to_yaml,
};
use time::OffsetDateTime;

use crate::error::StoreError;
use crate::layout;
use crate::reader::Snapshot;
use crate::sign::Signer;

/// The public methods of [`Edit`] (FEAT-013 R-3 checks that none of them deletes `identity.yaml`).
/// Keep it in step with the `impl` below when a method is added.
#[doc(hidden)]
pub const EDIT_OPERATIONS: &[&str] = &[
    "user_id",
    "now",
    "snapshot",
    "identity",
    "put_identity",
    "key",
    "keys",
    "put_key",
    "push_op",
    "ops",
    "ops_head",
    "require",
];

/// A condition a write depends on, checked inside `Registry::commit`'s closure: under the write
/// mutex, against head, at the fast-forward point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Precondition {
    /// Optimistic concurrency: the plan was made from a read whose last op was this.
    OpsHeadIs(Option<OpSeq>),
    /// The key was never bound to any identity, in any status (fingerprint files are never
    /// removed, so a revoked key is never bound again).
    KeyUnbound(Fingerprint),
    /// The identity's status is this.
    IdentityStatusIs(IdentityStatus),
    /// No identity directory at head.
    IdentityAbsent,
}

/// The staged change of one commit, for one identity.
pub struct Edit<'a> {
    snap: &'a Snapshot,
    signer: &'a Signer,
    user_id: UserId,
    now: OffsetDateTime,
    identity: Option<IdentityRecord>,
    keys: BTreeMap<Fingerprint, KeyRecord>,
    ops: Vec<OpRecord>,
    ops_head: Option<OpSeq>,
    last_op_bytes: Option<Vec<u8>>,
    /// path → bytes, written into the tree on commit
    staged: BTreeMap<String, Vec<u8>>,
    /// fingerprints claimed by this edit (new fingerprint files)
    claimed: Vec<Fingerprint>,
    pushed: Vec<OpKind>,
}

impl std::fmt::Debug for Edit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Edit")
            .field("user_id", &self.user_id)
            .field("staged", &self.staged.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<'a> Edit<'a> {
    /// Loads the identity's current state from `snap`.
    pub(crate) fn new(
        snap: &'a Snapshot,
        signer: &'a Signer,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<Edit<'a>, StoreError> {
        let dir = snap.identity(&user_id)?;
        let (identity, keys, ops) = match dir {
            Some(d) => (
                Some(d.identity),
                d.keys.into_iter().map(|k| (k.fingerprint, k)).collect(),
                d.ops,
            ),
            None => (None, BTreeMap::new(), Vec::new()),
        };
        let ops_head = ops.last().map(|o| o.seq);
        let last_op_bytes = match ops_head {
            Some(seq) => snap.op_bytes(&user_id, seq)?,
            None => None,
        };
        Ok(Edit {
            snap,
            signer,
            user_id,
            now,
            identity,
            keys,
            ops,
            ops_head,
            last_op_bytes,
            staged: BTreeMap::new(),
            claimed: Vec::new(),
            pushed: Vec::new(),
        })
    }

    /// The identity this edit changes.
    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    /// The commit's time.
    pub fn now(&self) -> OffsetDateTime {
        self.now
    }

    /// The snapshot at head this edit is built on.
    pub fn snapshot(&self) -> &Snapshot {
        self.snap
    }

    /// The identity record: at head, or as staged in this edit.
    pub fn identity(&self) -> Option<&IdentityRecord> {
        self.identity.as_ref()
    }

    /// Stages `identity.yaml`. Its user_id must be the commit's (else `UnknownIdentity`).
    pub fn put_identity(&mut self, r: IdentityRecord) -> Result<(), StoreError> {
        if r.user_id != self.user_id {
            return Err(StoreError::UnknownIdentity(r.user_id));
        }
        self.staged
            .insert(layout::identity_file(&self.user_id), to_yaml(&r));
        self.identity = Some(r);
        Ok(())
    }

    /// One of the identity's keys: at head, or as staged in this edit.
    pub fn key(&self, fp: &Fingerprint) -> Option<&KeyRecord> {
        self.keys.get(fp)
    }

    /// The identity's keys, by fingerprint.
    pub fn keys(&self) -> impl Iterator<Item = &KeyRecord> {
        self.keys.values()
    }

    /// Stages `keys/<fp>.yaml`. A key new to this identity also stages its fingerprint file
    /// (and one per subkey); if any of them was ever bound, to any identity, it fails with
    /// `KeyAlreadyBound`. Fingerprint files are never deleted.
    pub fn put_key(&mut self, r: KeyRecord) -> Result<(), StoreError> {
        if !self.keys.contains_key(&r.fingerprint) {
            let mut new = Vec::with_capacity(1 + r.subkeys.len());
            for fp in std::iter::once(&r.fingerprint).chain(&r.subkeys) {
                if self.claimed.contains(fp) || new.contains(fp) {
                    return Err(StoreError::KeyAlreadyBound {
                        owner: self.user_id.clone(),
                    });
                }
                if let Some(owner) = self.snap.owner_of(fp)? {
                    return Err(StoreError::KeyAlreadyBound { owner });
                }
                new.push(*fp);
            }
            for fp in new {
                self.staged.insert(
                    layout::fingerprint_file(&fp),
                    format!("{}\n", self.user_id).into_bytes(),
                );
                self.claimed.push(fp);
            }
        }
        self.staged
            .insert(layout::key_file(&self.user_id, &r.fingerprint), to_yaml(&r));
        self.keys.insert(r.fingerprint, r);
        Ok(())
    }

    /// Appends an op: the next seq, `prev` chained to the last op's bytes, signed in namespace
    /// `sigillr-op`, written as `ops/<seq:06>.yaml` and `.yaml.sig`.
    pub fn push_op(
        &mut self,
        kind: OpKind,
        by: By,
        key: Option<Fingerprint>,
        detail: Mapping,
    ) -> Result<OpSeq, StoreError> {
        let seq = self.ops.last().map_or(OpSeq::FIRST, |o| o.seq.next());
        let op = OpRecord {
            seq,
            op: kind.clone(),
            at: self.now,
            user_id: self.user_id.clone(),
            by,
            key,
            detail,
            prev: self.last_op_bytes.as_deref().map(sha256),
        };
        let bytes = to_yaml(&op);
        let sig = self
            .signer
            .op(&bytes)
            .map_err(|e| StoreError::Git(e.to_string()))?;
        self.staged
            .insert(layout::op_sig_file(&self.user_id, seq), sig);
        self.staged
            .insert(layout::op_file(&self.user_id, seq), bytes.clone());
        self.last_op_bytes = Some(bytes);
        self.ops.push(op);
        self.pushed.push(kind);
        Ok(seq)
    }

    /// The identity's ops at head plus those pushed in this edit, by seq.
    pub fn ops(&self) -> &[OpRecord] {
        &self.ops
    }

    /// The seq of the last op at head (`None` for a new identity).
    pub fn ops_head(&self) -> Option<OpSeq> {
        self.ops_head
    }

    /// Checks `p`; `PreconditionFailed(p.clone())` when it does not hold.
    pub fn require(&self, p: &Precondition) -> Result<(), StoreError> {
        let holds = match p {
            Precondition::OpsHeadIs(seq) => self.ops_head == *seq,
            Precondition::KeyUnbound(fp) => {
                !self.claimed.contains(fp) && self.snap.owner_of(fp)?.is_none()
            }
            Precondition::IdentityStatusIs(st) => {
                self.identity.as_ref().map(|r| r.status) == Some(*st)
            }
            Precondition::IdentityAbsent => {
                !self.snap.exists(&layout::identity_dir(&self.user_id))?
            }
        };
        if holds {
            Ok(())
        } else {
            Err(StoreError::PreconditionFailed(p.clone()))
        }
    }

    /// The kinds pushed in this edit, in order.
    pub(crate) fn pushed(&self) -> &[OpKind] {
        &self.pushed
    }

    /// The staged blobs, by path.
    pub(crate) fn staged(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.staged
    }
}

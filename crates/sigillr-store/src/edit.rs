//! [`Edit`]: the staged change of one commit, for one identity.
//!
//! An edit is built against the snapshot at head, inside `Registry::commit`, under the write
//! mutex. Records are serialised as they are staged; each op gets its `seq`, its `prev` (the
//! SHA-256 of the previous op file's bytes) and its `.sig` when it is pushed.

use std::collections::{BTreeMap, BTreeSet};

use sigillr_model::caps::{self, CapError, FileKind};
use sigillr_model::id::sha256;
use sigillr_model::{
    By, Fingerprint, IdentityRecord, IdentityStatus, KeyRecord, Kind, Mapping, OpKind, OpRecord,
    OpSeq, ParkedRecord, UserId, from_yaml, to_yaml,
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
    "parked",
    "park",
    "unpark",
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
    /// The parked tombstone at head, or as staged in this edit (FTR-022).
    parked: Option<ParkedRecord>,
    /// path → bytes, written into the tree on commit
    staged: BTreeMap<String, Vec<u8>>,
    /// paths removed from the tree on commit, before the staged blobs are written (FTR-022:
    /// only `park` and `unpark` remove, and never a fingerprint file or the directory itself)
    removed: BTreeSet<String>,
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
        let mut parked = None;
        let (identity, keys, ops) = match dir {
            Some(d) => (
                Some(d.identity),
                d.keys.into_iter().map(|k| (k.fingerprint, k)).collect(),
                d.ops,
            ),
            None => {
                // a parked directory (FTR-022): its one op is the park op, the next op chains to it
                parked = snap.parked(&user_id)?;
                let mut ops = Vec::new();
                for (name, bytes) in snap.files_under(&layout::ops_dir(&user_id))? {
                    if name.ends_with(".yaml") {
                        ops.push(from_yaml::<OpRecord>(&bytes)?);
                    }
                }
                ops.sort_by_key(|o| o.seq);
                (None, BTreeMap::new(), ops)
            }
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
            parked,
            staged: BTreeMap::new(),
            removed: BTreeSet::new(),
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
        sigillr_model::check_proofing(r.proofing, r.proof.as_ref())
            .map_err(|e| StoreError::ProofingRefused(e.to_string()))?;
        if r.kind == sigillr_model::Kind::Person && r.proof.is_some() {
            // FTR-030: people stay self-asserted; only an organisation proves a domain.
            return Err(StoreError::ProofingRefused(
                "a person carries no proof".to_owned(),
            ));
        }
        caps::check_identity(&r)?;
        let bytes = to_yaml(&r);
        caps::check_file(FileKind::Identity, &bytes)?;
        self.removed.remove(&layout::identity_file(&self.user_id));
        self.staged
            .insert(layout::identity_file(&self.user_id), bytes);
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
        caps::check_key(&r)?;
        let bytes = to_yaml(&r);
        caps::check_file(FileKind::Key, &bytes)?;
        if !self.keys.contains_key(&r.fingerprint) {
            if self.keys.len() >= caps::KEYS_MAX {
                return Err(CapError {
                    field: "identity.keys",
                    cap: caps::KEYS_MAX,
                    found: self.keys.len() + 1,
                }
                .into());
            }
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
        self.removed
            .remove(&layout::key_file(&self.user_id, &r.fingerprint));
        self.staged
            .insert(layout::key_file(&self.user_id, &r.fingerprint), bytes);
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
        let held = self.ops.len();
        let ledger_kind = self.identity.as_ref().map_or(Kind::Person, |i| i.kind);
        let cap = caps::ops_cap(ledger_kind);
        let cap = if caps::is_closing(&kind) {
            cap + caps::OPS_CLOSING_RESERVE
        } else {
            cap
        };
        if held >= cap {
            return Err(CapError {
                field: "identity.ops",
                cap,
                found: held + 1,
            }
            .into());
        }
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
        caps::check_op_file(kind.as_str(), &bytes)?;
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

    /// The parked tombstone: at head, or as staged in this edit (FTR-022).
    pub fn parked(&self) -> Option<&ParkedRecord> {
        self.parked.as_ref()
    }

    /// Parks the identity (FTR-022): pushes the `park` op (`by: service`, detail
    /// `no_valid_key_since` and `parked_from`), stages `parked.yaml` with `last_op` set to that
    /// op, and removes `identity.yaml`, every `keys/*` file and every `ops/*` file but the park
    /// op's two. It never removes `parked.yaml`, a fingerprint file or the directory itself.
    /// Refuses (`PreconditionFailed`) unless the identity has `identity.yaml`.
    pub fn park(&mut self, mut rec: ParkedRecord) -> Result<OpSeq, StoreError> {
        caps::check_parked(&rec)?;
        if self.identity.is_none() || rec.user_id != self.user_id {
            return Err(StoreError::PreconditionFailed(
                Precondition::IdentityStatusIs(IdentityStatus::Active),
            ));
        }
        let mut detail = Mapping::new();
        detail.insert(
            "no_valid_key_since",
            sigillr_model::format::rfc3339(rec.no_valid_key_since)
                .map_err(|e| StoreError::Git(e.to_string()))?,
        );
        detail.insert("parked_from", rec.parked_from.to_string());
        let seq = self.push_op(OpKind::PARK, By::Service, None, detail)?;
        let keep = [
            layout::op_file(&self.user_id, seq),
            layout::op_sig_file(&self.user_id, seq),
        ];
        let mut gone = vec![layout::identity_file(&self.user_id)];
        let keys_dir = layout::keys_dir(&self.user_id);
        for (name, _) in self.snap.files_under(&keys_dir)? {
            gone.push(format!("{keys_dir}/{name}"));
        }
        for fp in self.keys.keys() {
            gone.push(layout::key_file(&self.user_id, fp));
        }
        let ops_dir = layout::ops_dir(&self.user_id);
        for (name, _) in self.snap.files_under(&ops_dir)? {
            gone.push(format!("{ops_dir}/{name}"));
        }
        let prefix = format!("{ops_dir}/");
        gone.extend(
            self.staged
                .keys()
                .filter(|p| p.starts_with(&prefix))
                .cloned()
                .collect::<Vec<_>>(),
        );
        for path in gone {
            if keep.contains(&path) {
                continue;
            }
            self.staged.remove(&path);
            self.removed.insert(path);
        }
        rec.last_op = seq;
        self.staged
            .insert(layout::parked_file(&self.user_id), to_yaml(&rec));
        self.identity = None;
        self.keys.clear();
        self.parked = Some(rec);
        Ok(seq)
    }

    /// Restores a parked identity (FTR-022): stages its `identity.yaml`, `keys/*` and `ops/*`
    /// files with the bytes they had at `from` (the `parked_from` snapshot; never re-serialised,
    /// so git stores nothing new) and removes `parked.yaml`. The caller then pushes the `unpark`
    /// op and stamps a key. Refuses (`PreconditionFailed`) unless the identity is parked.
    pub fn unpark(&mut self, from: &Snapshot) -> Result<(), StoreError> {
        if self.parked.is_none() {
            return Err(StoreError::PreconditionFailed(
                Precondition::IdentityStatusIs(IdentityStatus::Active),
            ));
        }
        let id = self.user_id.clone();
        let identity_bytes = from
            .read(&layout::identity_file(&id))?
            .ok_or_else(|| StoreError::UnknownIdentity(id.clone()))?;
        let identity: IdentityRecord = from_yaml(&identity_bytes)?;
        self.stage_raw(layout::identity_file(&id), identity_bytes);
        let keys_dir = layout::keys_dir(&id);
        for (name, bytes) in from.files_under(&keys_dir)? {
            if name.ends_with(".yaml") {
                let k: KeyRecord = from_yaml(&bytes)?;
                self.keys.insert(k.fingerprint, k);
            }
            self.stage_raw(format!("{keys_dir}/{name}"), bytes);
        }
        let ops_dir = layout::ops_dir(&id);
        let mut restored = Vec::new();
        for (name, bytes) in from.files_under(&ops_dir)? {
            if name.ends_with(".yaml") {
                restored.push(from_yaml::<OpRecord>(&bytes)?);
            }
            self.stage_raw(format!("{ops_dir}/{name}"), bytes);
        }
        restored.retain(|o| !self.ops.iter().any(|p| p.seq == o.seq));
        self.ops.extend(restored);
        self.ops.sort_by_key(|o| o.seq);
        let parked = layout::parked_file(&id);
        self.staged.remove(&parked);
        self.removed.insert(parked);
        self.identity = Some(identity);
        self.parked = None;
        Ok(())
    }

    /// Stages `bytes` at `path` as read, and takes the path off the removals.
    fn stage_raw(&mut self, path: String, bytes: Vec<u8>) {
        self.removed.remove(&path);
        self.staged.insert(path, bytes);
    }

    /// The paths this edit removes from the tree (FTR-022).
    pub(crate) fn removed(&self) -> &BTreeSet<String> {
        &self.removed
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

#[cfg(test)]
mod tests {
    use sigillr_model::{
        By, CommitId, EffectiveKeyStatus, Fingerprint, Issuer, KeyType, KeyUsage, Kind, OpKind,
        OpSeq, ParkedKey, ParkedRecord, Pseudonym, UserId,
    };
    use time::OffsetDateTime;

    use super::Edit;
    use crate::layout;
    use crate::reader::Snapshot;
    use crate::registry::tests::fresh;
    use crate::registry::{NewKey, Register, Registry};

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("time")
    }

    fn alice() -> UserId {
        UserId::from_registry("alice").expect("user id")
    }

    fn fp() -> Fingerprint {
        Fingerprint::of_spki(b"alice-spki")
    }

    fn register(reg: &Registry) -> CommitId {
        let t = now();
        reg.register(
            Register {
                user_id: alice(),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                tags: Vec::new(),
                key: NewKey {
                    fingerprint: fp(),
                    public_key: sigillr_model::format::spki_to_pem(b"alice-spki"),
                    algorithm: "ecdsa-p256".into(),
                    key_type: KeyType::X509,
                    usage: KeyUsage::Login,
                    not_before: t,
                    not_after: Some(t + time::Duration::days(3650)),
                    issuer: Issuer::SelfSigned,
                    subkeys: Vec::new(),
                },
                notice_version: Some(1),
                binding_until: Some(t + time::Duration::days(395)),
            },
            t,
        )
        .expect("register")
        .commit
    }

    fn tombstone(e: &Edit<'_>) -> ParkedRecord {
        let id = e.identity().expect("identity");
        ParkedRecord {
            user_id: id.user_id.clone(),
            kind: id.kind,
            proofing: id.proofing,
            parked_at: e.now(),
            no_valid_key_since: e.now(),
            parked_from: e.snapshot().commit,
            last_op: OpSeq::FIRST,
            keys: e
                .keys()
                .map(|k| ParkedKey {
                    fingerprint: k.fingerprint,
                    key_type: k.key_type,
                    usage: k.usage,
                    algorithm: k.algorithm.clone(),
                    public_key: k.public_key.clone(),
                    not_before: k.not_before,
                    not_after: k.not_after,
                    binding_until: k.binding_until,
                    issuer: k.issuer.clone(),
                    status: EffectiveKeyStatus::Lapsed,
                    revoked: k.revoked.clone(),
                })
                .collect(),
        }
    }

    /// Every (path, blob id) of `alice`'s `identity.yaml`, `keys/*` and `ops/*` in `snap`.
    fn blobs(snap: &Snapshot) -> Vec<(String, gix::ObjectId)> {
        let id = alice();
        let mut out = Vec::new();
        let file = layout::identity_file(&id);
        if let Some(b) = snap.entry(&file).expect("entry") {
            out.push((file, b));
        }
        for dir in [layout::keys_dir(&id), layout::ops_dir(&id)] {
            for (name, b) in snap.list(snap.subtree(&dir).expect("dir")).expect("list") {
                out.push((format!("{dir}/{name}"), b));
            }
        }
        out
    }

    /// FTR-022, written first in T2: park then unpark restores `identity.yaml`, `keys/*` and
    /// `ops/*` with the very blob ids they had at `parked_from`. Re-serialising them in
    /// `unpark` gives other ids (the key record gains nothing, but the op chain and field order
    /// would have to match byte for byte) and fails here.
    #[test]
    fn edit_park_then_unpark_restores_same_blobs() {
        let (_dir, _cfg, reg) = fresh();
        let c1 = register(&reg);
        let from = reg.reader().snapshot(c1).expect("snapshot");
        let before = blobs(&from);
        assert_eq!(before.len(), 6, "{before:?}");

        let later = now() + time::Duration::days(800);
        let parked = reg
            .commit(&alice(), later, |e| {
                let rec = tombstone(e);
                e.park(rec).map(|_| ())
            })
            .expect("park")
            .commit;
        let snap = reg.reader().snapshot(parked).expect("snapshot");
        let left: Vec<String> = blobs(&snap).into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            left,
            [
                layout::op_file(&alice(), OpSeq::new(3)),
                layout::op_sig_file(&alice(), OpSeq::new(3)),
            ]
        );
        assert!(
            snap.subtree(&layout::keys_dir(&alice()))
                .expect("keys")
                .is_none()
        );
        assert!(snap.exists(&layout::parked_file(&alice())).expect("parked"));
        assert!(
            snap.exists(&layout::fingerprint_file(&fp()))
                .expect("fingerprint")
        );

        let restored = reg
            .commit(&alice(), later, |e| {
                assert!(e.parked().is_some());
                assert_eq!(e.ops_head(), Some(OpSeq::new(3)));
                e.unpark(&from)?;
                e.push_op(OpKind::UNPARK, By::User, Some(fp()), Default::default())
                    .map(|_| ())
            })
            .expect("unpark")
            .commit;
        let snap = reg.reader().snapshot(restored).expect("snapshot");
        let after = blobs(&snap);
        for (path, id) in &before {
            assert!(
                after.iter().any(|(p, i)| p == path && i == id),
                "{path} keeps its blob id"
            );
        }
        assert!(!snap.exists(&layout::parked_file(&alice())).expect("parked"));
        let dir = snap.identity(&alice()).expect("read").expect("restored");
        let kinds: Vec<&str> = dir.ops.iter().map(|o| o.op.as_str()).collect();
        assert_eq!(kinds, ["acknowledge", "bind", "park", "unpark"]);
    }

    /// FTR-022: the removals `park` stages never include `parked.yaml`, a fingerprint file, the
    /// park op's two files or the directory itself.
    #[test]
    fn edit_park_never_removes_parked_or_fingerprints() {
        let (_dir, _cfg, reg) = fresh();
        register(&reg);
        let id = alice();
        reg.commit(&id, now(), |e| {
            let rec = tombstone(e);
            let seq = e.park(rec)?;
            let removed = e.removed();
            assert_eq!(removed.len(), 6, "{removed:?}");
            for p in removed {
                assert!(!p.ends_with("/parked.yaml"), "{p}");
                assert!(!p.starts_with(layout::FINGERPRINTS), "{p}");
                assert_ne!(*p, layout::op_file(&id, seq));
                assert_ne!(*p, layout::op_sig_file(&id, seq));
                assert_ne!(*p, layout::identity_dir(&id));
            }
            assert!(e.staged().contains_key(&layout::parked_file(&id)));
            Ok(())
        })
        .expect("park");
    }
}

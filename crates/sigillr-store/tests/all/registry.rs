//! Integration tests of the registry writer and its verifying reader, each on a `TempRegistry`.

use std::collections::BTreeMap;
use std::sync::Arc;

use gix::ObjectId;
use gix::refs::Target;
use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit, RefLog};
use sigillr_model::id::sha256;
use sigillr_model::{
    By, CommitId, IdentityStatus, KeyStatus, OpKind, OpSeq, Proofing, UserId, from_yaml,
};
use sigillr_store::sign::{AllowedSigners, COMMIT_NAMESPACE, OP_NAMESPACE, Signer, split_commit};
use sigillr_store::{MAIN, Reader, Registry, StoreError, layout, revoke_in};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_n, register_request, user_id};
use sigillr_testkit::keys::{Alg, new_key};
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-11-22 10:00:00 UTC);

fn repo(tr: &TempRegistry) -> gix::Repository {
    gix::open(tr.path()).unwrap()
}

/// Every blob path → id under a tree.
fn flatten(repo: &gix::Repository, tree: ObjectId) -> BTreeMap<String, ObjectId> {
    fn walk(
        repo: &gix::Repository,
        tree: ObjectId,
        prefix: &str,
        out: &mut BTreeMap<String, ObjectId>,
    ) {
        let tree = repo.find_tree(tree).unwrap();
        for e in tree.iter() {
            let e = e.unwrap();
            let path = format!("{prefix}{}", e.filename());
            if e.mode().is_tree() {
                walk(repo, e.object_id(), &format!("{path}/"), out);
            } else {
                out.insert(path, e.object_id());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(repo, tree, "", &mut out);
    out
}

fn tree_of(repo: &gix::Repository, c: CommitId) -> ObjectId {
    repo.find_commit(c.object_id())
        .unwrap()
        .tree_id()
        .unwrap()
        .detach()
}

fn parents_of(repo: &gix::Repository, c: ObjectId) -> Vec<ObjectId> {
    repo.find_commit(c)
        .unwrap()
        .parent_ids()
        .map(|p| p.detach())
        .collect()
}

/// Moves `refs/heads/main` outside the store, as a foreign writer would.
fn force_main(repo: &gix::Repository, to: ObjectId) {
    let who = gix::actor::Signature {
        name: "mallory".into(),
        email: "m@example.invalid".into(),
        time: gix::date::Time::new(1_795_000_000, 0),
    };
    let mut buf = gix::date::parse::TimeBuf::default();
    repo.edit_references_as(
        [RefEdit {
            change: Change::Update {
                log: LogChange {
                    mode: RefLog::AndReference,
                    force_create_reflog: false,
                    message: "foreign".into(),
                },
                expected: PreviousValue::Any,
                new: Target::Object(to),
            },
            name: MAIN.try_into().unwrap(),
            deref: false,
        }],
        Some(who.to_ref(&mut buf)),
    )
    .unwrap();
}

/// A commit on `parent` with `tree`, signed by `signer` if given.
fn foreign_commit(
    repo: &gix::Repository,
    parent: ObjectId,
    tree: ObjectId,
    signer: Option<&Signer>,
) -> ObjectId {
    let who = gix::actor::Signature {
        name: "mallory".into(),
        email: "m@example.invalid".into(),
        time: gix::date::Time::new(1_795_000_000, 0),
    };
    let mut c = gix::objs::Commit {
        tree,
        parents: std::iter::once(parent).collect(),
        author: who.clone(),
        committer: who,
        encoding: None,
        message: "foreign\n".into(),
        extra_headers: Vec::new(),
    };
    if let Some(s) = signer {
        s.commit(&mut c).unwrap();
    }
    repo.write_object(&c).unwrap().detach()
}

fn other_signer(dir: &std::path::Path) -> Signer {
    let path = dir.join("other_ed25519");
    sigillr_testkit::write_ed25519_key(&path);
    Signer::load(&path).unwrap()
}

fn trusted(tr: &TempRegistry) -> AllowedSigners {
    AllowedSigners::service(Signer::load(tr.signing_key_path()).unwrap().public_key())
}

#[test]
fn register_commits_record_key_and_bind_op() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let old = reg.head();
    let req = register_request(1, NOW);
    let alice = UserId::from_registry("alice").unwrap();
    let req = sigillr_store::Register {
        user_id: alice.clone(),
        ..req
    };
    let fp = req.key.fingerprint;
    let c = reg.register(req, NOW).unwrap();

    // head moved by exactly one commit, whose parent is the old head
    assert_eq!(c.parent, old);
    assert_eq!(reg.head(), c.commit);
    assert_eq!(reg.reader().head().unwrap(), c.commit);
    let repo = repo(&tr);
    assert_eq!(
        parents_of(&repo, c.commit.object_id()),
        vec![old.object_id()]
    );
    assert_eq!(c.changed, vec![alice.clone()]);

    // the tree diff is exactly identity.yaml, the key file, the fingerprint file, the op and .sig
    let before = flatten(&repo, tree_of(&repo, old));
    let after = flatten(&repo, tree_of(&repo, c.commit));
    let changed: Vec<String> = after
        .iter()
        .filter(|(p, id)| before.get(*p) != Some(id))
        .map(|(p, _)| p.clone())
        .collect();
    assert!(before.keys().all(|p| after.contains_key(p)));
    let one = OpSeq::FIRST;
    let mut want = vec![
        layout::identity_file(&alice),
        layout::key_file(&alice, &fp),
        layout::fingerprint_file(&fp),
        layout::op_file(&alice, one),
        layout::op_sig_file(&alice, one),
    ];
    want.sort();
    assert_eq!(changed, want);

    // the op is bind, seq 1, prev null, and its signature verifies in sigillr-op
    let snap = reg.reader().snapshot(c.commit).unwrap();
    let dir = snap.identity(&alice).unwrap().unwrap();
    assert_eq!(dir.identity.proofing, Proofing::SelfAsserted);
    assert_eq!(dir.identity.status, IdentityStatus::Active);
    assert_eq!(dir.ops.len(), 1);
    let op = &dir.ops[0];
    assert_eq!(
        (op.op.clone(), op.seq, op.prev, op.by),
        (OpKind::BIND, one, None, By::User)
    );
    assert_eq!(op.key, Some(fp));
    assert_eq!(dir.keys.len(), 1);
    assert_eq!(dir.keys[0].status, KeyStatus::Active);
    assert_eq!(dir.keys[0].bound.op, one);
    assert_eq!(snap.owner_of(&fp).unwrap(), Some(alice.clone()));
    let op_bytes = snap.read(&layout::op_file(&alice, one)).unwrap().unwrap();
    let op_sig = snap
        .read(&layout::op_sig_file(&alice, one))
        .unwrap()
        .unwrap();
    let t = trusted(&tr);
    assert_eq!(t.verify(OP_NAMESPACE, &op_bytes, &op_sig), Ok(()));

    // the commit's gpgsig verifies in namespace git against the service key
    let raw = repo
        .find_object(c.commit.object_id())
        .unwrap()
        .detach()
        .data;
    let split = split_commit(&raw);
    assert_eq!(
        t.verify(COMMIT_NAMESPACE, &split.payload, &split.signature.unwrap()),
        Ok(())
    );
    let msg = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        msg.contains("committer sigillr <registry@sigillr.test>"),
        "{msg}"
    );
    assert!(
        msg.contains("\nbind alice\n\nSigillr-Op: bind\nSigillr-User: alice\n"),
        "{msg}"
    );

    // a second registration of the same user_id or key is refused, and head stays
    let again = register_request(2, NOW);
    let dup = sigillr_store::Register {
        user_id: alice.clone(),
        ..again.clone()
    };
    assert!(matches!(reg.register(dup, NOW), Err(StoreError::UserIdTaken(u)) if u == alice));
    let mut same_key = again;
    same_key.key.fingerprint = fp;
    assert!(matches!(
        reg.register(same_key, NOW),
        Err(StoreError::KeyAlreadyBound { owner }) if owner == alice
    ));
    assert_eq!(reg.head(), c.commit);

    // a name that reads as an email address is refused before anything is written (FEAT-013)
    let mut emailish = register_request(5, NOW);
    emailish.pseudonym =
        Some(sigillr_model::Pseudonym::from_registry("alice@example.com").unwrap());
    assert!(matches!(
        reg.register(emailish, NOW),
        Err(StoreError::NameRefused(_))
    ));
    assert_eq!(reg.head(), c.commit);

    // with a notice version, op 1 is acknowledge and op 2 the bind, chained
    let mut req = register_request(3, NOW);
    req.notice_version = Some(4);
    let bob = req.user_id.clone();
    let c = reg.register(req, NOW).unwrap();
    let dir = reg
        .reader()
        .snapshot(c.commit)
        .unwrap()
        .identity(&bob)
        .unwrap()
        .unwrap();
    assert_eq!(dir.ops[0].op, OpKind::ACKNOWLEDGE);
    assert_eq!(
        dir.ops[0]
            .detail
            .get("notice_version")
            .and_then(|v| v.as_u64()),
        Some(4)
    );
    assert_eq!(dir.ops[1].op, OpKind::BIND);
    assert_eq!(dir.keys[0].bound.op, OpSeq::new(2));
    let snap = reg.reader().snapshot(c.commit).unwrap();
    let op1 = snap.op_bytes(&bob, OpSeq::FIRST).unwrap().unwrap();
    assert_eq!(dir.ops[1].prev, Some(sha256(&op1)));
    assert_eq!(reg.reader().verify_chain(None, c.commit).unwrap(), 3);
    assert_eq!(
        reg.reader()
            .changed_identities(tr.root(), c.commit)
            .unwrap(),
        {
            let mut v = vec![alice, bob];
            v.sort_by(|a, b| a.as_str().cmp(b.as_str()));
            v
        }
    );
}

#[test]
fn write_outside_service_refused() {
    let mut tr = TempRegistry::new();
    register_n(tr.registry(), 1, NOW);
    let head = tr.registry().head();
    let repo = repo(&tr);
    let tree = tree_of(&repo, head);

    for (signer, label) in [
        (None, "unsigned"),
        (Some(other_signer(tr.dir())), "other key"),
    ] {
        let foreign = foreign_commit(&repo, head.object_id(), tree, signer.as_ref());
        let fid = CommitId::new(foreign);
        force_main(&repo, foreign);
        let refused = |e: &StoreError| match (label, e) {
            ("unsigned", StoreError::Unsigned(c)) => *c == fid,
            ("other key", StoreError::UntrustedSigner(c)) => *c == fid,
            _ => false,
        };

        let reader = Reader::open(tr.path(), &trusted(&tr)).unwrap();
        let e = reader
            .verify_chain(None, reader.head().unwrap())
            .unwrap_err();
        assert!(refused(&e), "{label}: verify_chain gave {e:?}");
        tr.close();
        let e = Registry::open(tr.config()).unwrap_err();
        assert!(refused(&e), "{label}: open gave {e:?}");

        // put the ref back so the next case starts from a clean head
        force_main(&repo, head.object_id());
        tr.reopen().unwrap();
    }

    // an already open registry refuses its next commit once a foreign commit lands on top
    let foreign = foreign_commit(&repo, head.object_id(), tree, None);
    force_main(&repo, foreign);
    let e = tr
        .registry()
        .register(register_request(9, NOW), NOW)
        .unwrap_err();
    assert!(
        matches!(e, StoreError::Unsigned(c) if c == CommitId::new(foreign)),
        "{e:?}"
    );
    assert_eq!(repo.find_reference(MAIN).unwrap().id().detach(), foreign);
}

#[test]
fn store_only_fast_forwards_head() {
    // a packing pass runs every 7 commits, alongside the writers
    let mut tr = TempRegistry::new();
    tr.close();
    let mut cfg = tr.config().clone();
    cfg.gc_every = 7;
    // syncs off (DEF-055): the test checks how the head moves, not durability
    let reg = Arc::new(Registry::open(&cfg).unwrap().without_fsync());
    let root = tr.root();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let reg = Arc::clone(&reg);
            std::thread::spawn(move || {
                for i in (1..=50).filter(|i| i % 8 == t) {
                    reg.register(register_request(i, NOW), NOW).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    reg.wait_for_housekeeping();
    let packed = std::fs::read_dir(tr.path().join("objects/pack"))
        .unwrap()
        .any(|e| e.unwrap().path().extension().is_some_and(|x| x == "pack"));
    assert!(packed, "a packing pass ran");
    let repo = repo(&tr);

    // linear: 50 commits, each the parent of the next, down to the root
    let mut c = reg.head().object_id();
    let mut n = 0;
    while c != root.object_id() {
        let p = parents_of(&repo, c);
        assert_eq!(p.len(), 1);
        c = p[0];
        n += 1;
    }
    assert_eq!(n, 50);
    assert_eq!(
        reg.reader()
            .snapshot(reg.head())
            .unwrap()
            .user_ids()
            .unwrap()
            .len(),
        50
    );

    // every reflog entry is a fast-forward of the one before
    let log = std::fs::read_to_string(tr.path().join("logs").join(MAIN)).unwrap();
    let entries: Vec<(ObjectId, ObjectId)> = log
        .lines()
        .map(|l| {
            let mut it = l.split(' ');
            let old = ObjectId::from_hex(it.next().unwrap().as_bytes()).unwrap();
            let new = ObjectId::from_hex(it.next().unwrap().as_bytes()).unwrap();
            (old, new)
        })
        .collect();
    assert_eq!(entries.len(), 51);
    assert!(entries[0].0.is_null() && entries[0].1 == root.object_id());
    for w in entries.windows(2) {
        assert_eq!(w[1].0, w[0].1);
        assert_eq!(parents_of(&repo, w[1].1), vec![w[1].0]);
    }

    // the ref moved behind the store's back to a sibling: the next register is refused and
    // leaves the ref alone
    let head = reg.head().object_id();
    let parent = parents_of(&repo, head)[0];
    let signer = Signer::load(tr.signing_key_path()).unwrap();
    let sibling = foreign_commit(
        &repo,
        parent,
        repo.find_commit(parent)
            .unwrap()
            .tree_id()
            .unwrap()
            .detach(),
        Some(&signer),
    );
    force_main(&repo, sibling);
    let e = reg.register(register_request(51, NOW), NOW).unwrap_err();
    assert!(
        // the checked head (DEF-008) refuses a ref that does not descend from the floor
        matches!(e, StoreError::RolledBack { recorded, head: found } if recorded.object_id() == head && found.object_id() == sibling),
        "{e:?}"
    );
    assert_eq!(repo.find_reference(MAIN).unwrap().id().detach(), sibling);

    // the crate has no ref update other than the one in registry.rs
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let updates = [
            "edit_reference",
            "RefEdit",
            "set_target_id",
            "PreviousValue",
        ]
        .iter()
        .filter(|p| text.contains(**p))
        .count();
        if name == "registry.rs" {
            assert_eq!(text.matches("fn move_main(").count(), 1);
            assert_eq!(text.matches("edit_references_as(").count(), 1);
        } else {
            assert_eq!(updates, 0, "{name} updates a ref");
        }
    }
}

#[test]
fn registry_open_refuses_second_writer() {
    let mut tr = TempRegistry::new();
    assert!(matches!(
        Registry::open(tr.config()),
        Err(StoreError::Locked)
    ));
    tr.close();
    let second = Registry::open(tr.config()).unwrap();
    drop(second);
    tr.reopen().unwrap();
}

/// FEAT-030: `revoke_in` is the body of `Registry::revoke_key`; a revoke through either gives
/// byte-equal key records and op details.
#[test]
fn revoke_in_matches_registry_revoke_key() {
    let req = register_request(1, NOW);
    let (alice, fp) = (req.user_id.clone(), req.key.fingerprint);
    let later = NOW + time::Duration::hours(1);
    let (a, b) = (TempRegistry::new(), TempRegistry::new());
    a.registry().register(req.clone(), NOW).unwrap();
    b.registry().register(req, NOW).unwrap();
    let ca = a
        .registry()
        .revoke_key(&alice, &fp, By::User, "user", Some(&fp), later)
        .unwrap();
    let cb = b
        .registry()
        .commit(&alice, later, |e| {
            revoke_in(e, &fp, By::User, "user", Some(&fp)).map(|_| ())
        })
        .unwrap();
    let dir_a = a
        .registry()
        .reader()
        .snapshot(ca.commit)
        .unwrap()
        .identity(&alice)
        .unwrap()
        .unwrap();
    let dir_b = b
        .registry()
        .reader()
        .snapshot(cb.commit)
        .unwrap()
        .identity(&alice)
        .unwrap()
        .unwrap();
    assert_eq!(
        sigillr_model::to_yaml(&dir_a.keys[0]),
        sigillr_model::to_yaml(&dir_b.keys[0])
    );
    let (op_a, op_b) = (dir_a.ops.last().unwrap(), dir_b.ops.last().unwrap());
    assert_eq!(
        (&op_a.op, op_a.seq, op_a.by, op_a.key),
        (&op_b.op, op_b.seq, op_b.by, op_b.key)
    );
    assert_eq!(
        sigillr_model::to_yaml(&op_a.detail),
        sigillr_model::to_yaml(&op_b.detail)
    );
    // the same refusals
    let again = b.registry().commit(&alice, later, |e| {
        revoke_in(e, &fp, By::User, "user", None).map(|_| ())
    });
    assert!(matches!(again, Err(StoreError::KeyAlreadyRevoked)));
    let other = new_key(Alg::Ed25519, NOW).fingerprint;
    let unknown = b.registry().commit(&alice, later, |e| {
        revoke_in(e, &other, By::User, "user", None).map(|_| ())
    });
    assert!(matches!(unknown, Err(StoreError::UnknownKey(f)) if f == other));
}

#[test]
fn revoke_marks_key_and_pushes_op() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let req = register_request(1, NOW);
    let (alice, fp) = (req.user_id.clone(), req.key.fingerprint);
    reg.register(req, NOW).unwrap();
    let later = NOW + time::Duration::hours(1);
    let other = new_key(Alg::Ed25519, NOW).fingerprint;
    assert!(matches!(
        reg.revoke_key(&alice, &other, By::User, "user", None, later),
        Err(StoreError::UnknownKey(f)) if f == other
    ));
    assert!(matches!(
        reg.revoke_key(&user_id(2), &fp, By::User, "user", None, later),
        Err(StoreError::UnknownIdentity(_))
    ));
    let c = reg
        .revoke_key(&alice, &fp, By::User, "key_compromise", Some(&fp), later)
        .unwrap();
    let snap = reg.reader().snapshot(c.commit).unwrap();
    let dir = snap.identity(&alice).unwrap().unwrap();
    let key = &dir.keys[0];
    assert_eq!(key.status, KeyStatus::Revoked);
    let r = key.revoked.as_ref().unwrap();
    assert_eq!(
        (r.at, r.by, r.reason.as_str(), r.op),
        (later, By::User, "key_compromise", OpSeq::new(2))
    );
    let op = &dir.ops[1];
    assert_eq!(
        (op.op.clone(), op.seq, op.by, op.key),
        (OpKind::REVOKE, OpSeq::new(2), By::User, Some(fp))
    );
    assert_eq!(
        op.detail.get("reason").and_then(|v| v.as_str()),
        Some("key_compromise")
    );
    assert_eq!(
        op.detail.get("authorised_by").and_then(|v| v.as_str()),
        Some(fp.to_string().as_str())
    );
    let op1 = snap.op_bytes(&alice, OpSeq::FIRST).unwrap().unwrap();
    assert_eq!(op.prev, Some(sha256(&op1)));
    let op2 = snap.op_bytes(&alice, OpSeq::new(2)).unwrap().unwrap();
    let sig = snap
        .read(&layout::op_sig_file(&alice, OpSeq::new(2)))
        .unwrap()
        .unwrap();
    assert_eq!(trusted(&tr).verify(OP_NAMESPACE, &op2, &sig), Ok(()));
    assert_eq!(from_yaml::<sigillr_model::OpRecord>(&op2).unwrap(), *op);
    assert!(matches!(
        reg.revoke_key(&alice, &fp, By::User, "user", None, later),
        Err(StoreError::KeyAlreadyRevoked)
    ));
    assert_eq!(reg.head(), c.commit);
    // the fingerprint file stays: the key can never be bound again
    assert_eq!(snap.owner_of(&fp).unwrap(), Some(alice));
}

#[test]
fn registry_refuses_other_instance_origin() {
    let mut tr = TempRegistry::new();
    tr.close();
    let mut cfg = tr.config().clone();
    cfg.origin = "https://other.test".into();
    match Registry::open(&cfg) {
        Err(StoreError::InstanceMismatch {
            registry,
            configured,
        }) => {
            assert_eq!(registry, sigillr_testkit::TEST_ORIGIN);
            assert_eq!(configured, "https://other.test");
        }
        other => panic!("{other:?}"),
    }
    tr.reopen().unwrap();
    let snap = tr.registry().reader().snapshot(tr.root()).unwrap();
    assert_eq!(snap.origin().unwrap(), sigillr_testkit::TEST_ORIGIN);
    assert!(matches!(
        Registry::init(tr.config()),
        Err(StoreError::AlreadyInitialised)
    ));
}

#[test]
fn preconditions_checked_at_fast_forward() {
    use sigillr_model::Mapping;
    use sigillr_store::Precondition;

    let tr = TempRegistry::new();
    let reg = tr.registry();
    let a = register_request(1, NOW);
    let b = register_request(2, NOW);
    let (alice, bob_fp) = (a.user_id.clone(), b.key.fingerprint);
    let bob = b.user_id.clone();
    reg.register(a, NOW).unwrap();
    reg.register(b, NOW).unwrap();
    let edit_op = OpKind::new_static("edit");

    let attempt = |id: &UserId, p: Precondition| {
        reg.commit(id, NOW, |e| {
            e.require(&p)?;
            e.push_op(edit_op.clone(), By::User, None, Mapping::new())?;
            Ok(())
        })
    };
    let refused = |id: &UserId, p: Precondition| {
        let head = reg.head();
        match attempt(id, p.clone()) {
            Err(StoreError::PreconditionFailed(q)) => assert_eq!(q, p),
            other => panic!("{p:?}: {other:?}"),
        }
        assert_eq!(reg.head(), head, "{p:?} moved head");
        assert_eq!(reg.reader().head().unwrap(), head);
    };

    // stale or false values fail and leave head unchanged
    refused(&alice, Precondition::OpsHeadIs(None));
    refused(&alice, Precondition::OpsHeadIs(Some(OpSeq::new(2))));
    refused(&alice, Precondition::KeyUnbound(bob_fp));
    refused(
        &alice,
        Precondition::IdentityStatusIs(IdentityStatus::Disabled),
    );
    refused(&alice, Precondition::IdentityAbsent);
    // a revoked key on another identity is still bound
    reg.revoke_key(&bob, &bob_fp, By::User, "user", None, NOW)
        .unwrap();
    refused(&alice, Precondition::KeyUnbound(bob_fp));

    // fresh values go through
    let fresh = new_key(Alg::P256, NOW).fingerprint;
    for p in [
        Precondition::OpsHeadIs(Some(OpSeq::FIRST)),
        Precondition::KeyUnbound(fresh),
        Precondition::IdentityStatusIs(IdentityStatus::Active),
    ] {
        let head = reg.head();
        let c = attempt(&alice, p.clone()).unwrap_or_else(|e| panic!("{p:?}: {e:?}"));
        assert_eq!(c.parent, head);
        // the next attempt sees the op just pushed
        if let Precondition::OpsHeadIs(_) = p {
            refused(&alice, p);
        }
    }
    let carol = user_id(3);
    let c = reg
        .commit(&carol, NOW, |e| {
            e.require(&sigillr_store::Precondition::IdentityAbsent)
        })
        .unwrap();
    assert_eq!(reg.head(), c.commit);
}

#[test]
fn revoke_records_revocation_metric() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(
            PeriodicReader::builder(exporter.clone())
                .with_interval(std::time::Duration::from_secs(3600))
                .build(),
        )
        .build();
    let mut tr = TempRegistry::new();
    tr.registry_mut()
        .set_metrics(sigillr_telemetry::Metrics::new(&provider.meter("sigillr")));
    let reg = tr.registry();
    let later = NOW + time::Duration::hours(1);
    let mut fps = Vec::new();
    for i in 1..=3 {
        let req = register_request(i, NOW);
        fps.push((req.user_id.clone(), req.key.fingerprint));
        reg.register(req, NOW).unwrap();
    }
    // a failed revoke records nothing
    let other = new_key(Alg::Ed25519, NOW).fingerprint;
    assert!(
        reg.revoke_key(&fps[0].0, &other, By::User, "user", None, later)
            .is_err()
    );
    reg.revoke_key(&fps[0].0, &fps[0].1, By::User, "user", None, later)
        .unwrap();
    reg.revoke_key(&fps[1].0, &fps[1].1, By::Ca, "ca", None, later)
        .unwrap();
    reg.revoke_key(&fps[2].0, &fps[2].1, By::Service, "service", None, later)
        .unwrap();

    provider.force_flush().unwrap();
    let rm = exporter.get_finished_metrics().unwrap().pop().unwrap();
    let mut seen = Vec::new();
    for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
        if m.name() != "sigillr.revocations" {
            continue;
        }
        if let AggregatedMetrics::U64(MetricData::Sum(s)) = m.data() {
            for p in s.data_points() {
                let by: Vec<String> = p
                    .attributes()
                    .map(|kv| kv.value.as_str().to_string())
                    .collect();
                seen.push((by, p.value()));
            }
        }
    }
    let total: u64 = seen.iter().map(|(_, v)| v).sum();
    assert_eq!(total, 2, "{seen:?}");
    assert!(
        seen.iter().any(|(b, v)| b == &["user"] && *v == 1),
        "{seen:?}"
    );
    assert!(
        seen.iter().any(|(b, v)| b == &["ca"] && *v == 1),
        "{seen:?}"
    );
}

/// DEF-027 R-6: each commit records the time it held the writer in the histogram
/// `sigillr.registry.commit.duration`, labelled `result=committed`, with the fourteen designed
/// boundaries; a commit its edit refused wrote nothing and records nothing.
#[test]
fn registry_commit_duration_is_recorded() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(
            PeriodicReader::builder(exporter.clone())
                .with_interval(std::time::Duration::from_secs(3600))
                .build(),
        )
        .build();
    let mut tr = TempRegistry::new();
    tr.registry_mut()
        .set_metrics(sigillr_telemetry::Metrics::new(&provider.meter("sigillr")));
    let reg = tr.registry();
    let first = register_request(1, NOW);
    let alice = first.user_id.clone();
    reg.register(first, NOW).unwrap();
    reg.register(register_request(2, NOW), NOW).unwrap();
    // refused by its edit: nothing written, nothing recorded
    assert!(
        reg.commit(&alice, NOW, |e| e
            .require(&sigillr_store::Precondition::IdentityAbsent))
            .is_err()
    );

    provider.force_flush().unwrap();
    let rm = exporter.get_finished_metrics().unwrap().pop().unwrap();
    let mut points = Vec::new();
    for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
        if m.name() != sigillr_telemetry::REGISTRY_COMMIT_DURATION {
            continue;
        }
        assert_eq!(m.unit(), "s");
        let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() else {
            panic!("{} is not an f64 histogram", m.name());
        };
        for p in h.data_points() {
            let attrs: Vec<(String, String)> = p
                .attributes()
                .map(|kv| (kv.key.as_str().to_string(), kv.value.as_str().to_string()))
                .collect();
            let bounds: Vec<f64> = p.bounds().collect();
            points.push((attrs, p.count(), p.sum(), bounds));
        }
    }
    assert_eq!(points.len(), 1, "{points:?}");
    let (attrs, count, sum, bounds) = &points[0];
    assert_eq!(attrs, &[("result".to_string(), "committed".to_string())]);
    assert_eq!(*count, 2);
    assert!(*sum > 0.0, "sum {sum}");
    assert_eq!(
        bounds,
        &sigillr_telemetry::REGISTRY_COMMIT_BOUNDARIES.to_vec()
    );
}

/// A tombstone for the identity being edited, from its keys at head (FTR-022).
fn tombstone(e: &sigillr_store::Edit<'_>, now: OffsetDateTime) -> sigillr_model::ParkedRecord {
    let id = e.identity().expect("identity");
    sigillr_model::ParkedRecord {
        user_id: id.user_id.clone(),
        kind: id.kind,
        proofing: id.proofing,
        parked_at: now,
        no_valid_key_since: now,
        parked_from: e.snapshot().commit,
        last_op: OpSeq::FIRST,
        keys: e
            .keys()
            .map(|k| sigillr_model::ParkedKey {
                fingerprint: k.fingerprint,
                key_type: k.key_type,
                usage: k.usage,
                algorithm: k.algorithm.clone(),
                public_key: k.public_key.clone(),
                not_before: k.not_before,
                not_after: k.not_after,
                binding_until: k.binding_until,
                issuer: k.issuer.clone(),
                status: sigillr_model::EffectiveKeyStatus::Lapsed,
                revoked: k.revoked.clone(),
            })
            .collect(),
    }
}

/// FTR-022: after `Edit::park`, `Snapshot::identity` is `None` and `Snapshot::parked` is
/// `Some`, so a reader that does not know `parked.yaml` sees no identity there.
#[test]
fn parked_dir_reads_as_no_identity() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    reg.register(register_request(1, NOW), NOW).unwrap();
    reg.register(register_request(2, NOW), NOW).unwrap();
    let alice = user_id(1);
    let c = reg
        .commit(&alice, NOW, |e| {
            let rec = tombstone(e, NOW);
            e.park(rec).map(|_| ())
        })
        .unwrap();
    let snap = tr.registry().reader().snapshot(c.commit).unwrap();
    assert!(snap.identity(&alice).unwrap().is_none());
    let p = snap.parked(&alice).unwrap().expect("parked");
    assert_eq!(p.user_id, alice);
    assert_eq!(p.last_op, OpSeq::new(2));
    assert_eq!(snap.identities().filter_map(Result::ok).count(), 1);
}

/// FTR-022: the lifecycle policy is committed once; a second write is `None`.
#[test]
fn lifecycle_policy_is_written_once() {
    let tr = TempRegistry::new();
    let p = sigillr_model::LifecyclePolicy {
        legacy_binding_until: NOW + time::Duration::days(395),
        binding_life_days: 395,
        confirm_window_days: 60,
        park_after_days: 365,
        written: NOW,
    };
    let first = tr
        .registry()
        .write_lifecycle_policy(&p, NOW)
        .unwrap()
        .expect("written");
    assert!(first.changed.is_empty());
    assert!(
        tr.registry()
            .write_lifecycle_policy(&p, NOW)
            .unwrap()
            .is_none()
    );
    let snap = tr.registry().reader().snapshot(first.commit).unwrap();
    assert_eq!(snap.lifecycle().unwrap(), Some(p));
    assert!(snap.exists(layout::LIFECYCLE_SIG).unwrap());
}

/// FTR-030 R-1 (store half): a record whose level and proof disagree is refused when written,
/// and nothing is committed.
#[test]
fn verified_without_basis_refused() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let req = register_request(1, NOW);
    let alice = req.user_id.clone();
    reg.register(req, NOW).unwrap();
    let head = reg.head();
    let later = NOW + time::Duration::minutes(1);
    let r = reg.commit(&alice, later, |e| {
        let mut rec = e.identity().expect("identity").clone();
        rec.proofing = Proofing::Verified;
        e.put_identity(rec)
    });
    assert!(matches!(r, Err(StoreError::ProofingRefused(_))), "{r:?}");
    let r = reg.commit(&alice, later, |e| {
        let mut rec = e.identity().expect("identity").clone();
        rec.proof = Some(sigillr_model::Proof {
            basis: sigillr_model::ProofBasis::Domain,
            basis_ref: "example.org".into(),
            verified_at: later,
            expires_at: later + time::Duration::days(90),
        });
        e.put_identity(rec)
    });
    assert!(matches!(r, Err(StoreError::ProofingRefused(_))), "{r:?}");
    assert_eq!(reg.head(), head, "nothing was committed");
}

//! FTR-032: the registry's writes are held to the record caps. No PostgreSQL; each test runs on a
//! `TempRegistry`.

use sigillr_model::caps::{
    KEYS_MAX, OP_FILE_BYTES_MAX, OPS_CLOSING_RESERVE, OPS_MAX_ORGANISATION, OPS_MAX_PERSON,
    TAGS_MAX,
};
use sigillr_model::{Bound, By, KeyRecord, KeyStatus, Kind, Mapping, OpKind, UserId};
use sigillr_store::{Edit, Registry, StoreError};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::keys::{Alg, new_key};
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-12-03 10:00:00 UTC);

fn registered(kind: Kind) -> (TempRegistry, UserId) {
    let tr = TempRegistry::new();
    let mut req = register_request(1, NOW);
    req.kind = kind;
    let id = req.user_id.clone();
    tr.registry().register(req, NOW).expect("register");
    (tr, id)
}

fn cap_field(e: StoreError) -> (&'static str, usize, usize) {
    match e {
        StoreError::CapExceeded(c) => (c.field, c.cap, c.found),
        other => panic!("not a cap error: {other}"),
    }
}

/// A key record for a fresh key, bound by op `seq`.
fn fresh_key(seq: sigillr_model::OpSeq) -> KeyRecord {
    let key = new_key(Alg::P256, NOW);
    KeyRecord {
        fingerprint: key.fingerprint,
        key_type: key.key_type,
        usage: key.usage,
        algorithm: key.algorithm,
        public_key: key.public_key,
        not_before: key.not_before,
        not_after: key.not_after,
        issuer: key.issuer,
        status: KeyStatus::Active,
        bound: Bound { at: NOW, op: seq },
        binding_until: None,
        revoked: None,
        subkeys: key.subkeys,
    }
}

fn add_keys(reg: &Registry, id: &UserId, n: usize) -> Result<(), StoreError> {
    reg.commit(id, NOW, |ed| {
        for _ in 0..n {
            let seq = ed.ops_head().expect("an op");
            let k = fresh_key(seq);
            ed.put_key(k)?;
        }
        Ok(())
    })
    .map(|_| ())
}

#[test]
fn put_identity_over_cap_writes_nothing() {
    let (tr, id) = registered(Kind::Person);
    let reg = tr.registry();
    let head = reg.head();
    let e = reg
        .commit(&id, NOW, |ed| {
            let mut r = ed.identity().expect("identity").clone();
            r.tags = (0..=TAGS_MAX).map(|i| format!("tag{i}")).collect();
            ed.put_identity(r)
        })
        .expect_err("over the tag cap");
    assert_eq!(cap_field(e), ("identity.tags", TAGS_MAX, TAGS_MAX + 1));
    assert_eq!(reg.head(), head, "nothing was committed");
    // At the cap the same edit succeeds.
    reg.commit(&id, NOW, |ed| {
        let mut r = ed.identity().expect("identity").clone();
        r.tags = (0..TAGS_MAX).map(|i| format!("tag{i}")).collect();
        ed.put_identity(r)
    })
    .expect("a full but legal identity");
}

#[test]
fn put_key_over_the_key_count_refused() {
    let (tr, id) = registered(Kind::Person);
    let reg = tr.registry();
    // The registration bound one key; exactly KEYS_MAX is accepted.
    add_keys(reg, &id, KEYS_MAX - 1).expect("exactly the cap");
    let head = reg.head();
    let e = add_keys(reg, &id, 1).expect_err("the 101st key");
    assert_eq!(cap_field(e), ("identity.keys", KEYS_MAX, KEYS_MAX + 1));
    assert_eq!(reg.head(), head, "nothing was committed");
}

#[test]
fn push_op_over_cap_refused_but_closing_ops_allowed() {
    let (tr, id) = registered(Kind::Person);
    let reg = tr.registry();
    let head = reg.head();
    let mut seen = Vec::new();
    // Abort at the end: only the refusals matter, not a 2,200-op commit.
    let _ = reg.commit(&id, NOW, |ed| {
        let push = |ed: &mut Edit<'_>, kind: OpKind| {
            ed.push_op(kind, By::User, None, Mapping::new()).map(|_| ())
        };
        while ed.ops().len() < OPS_MAX_PERSON {
            push(ed, OpKind::new_static("profile_edit"))?;
        }
        seen.push(push(ed, OpKind::new_static("profile_edit")).is_err());
        // Closing ops go on, up to the reserve.
        let mut closing = 0;
        while push(ed, OpKind::REVOKE).is_ok() {
            closing += 1;
            if closing > OPS_CLOSING_RESERVE + 1 {
                break;
            }
        }
        seen.push(closing == OPS_CLOSING_RESERVE);
        seen.push(push(ed, OpKind::new_static("disable_requested")).is_err());
        seen.push(push(ed, OpKind::new_static("profile_edit")).is_err());
        Err::<(), _>(StoreError::UnknownIdentity(ed.user_id().clone()))
    });
    assert_eq!(seen, [true, true, true, true]);
    assert_eq!(reg.head(), head);
}

#[test]
fn organisation_may_hold_more_ops_than_a_person() {
    let (tr, org) = registered(Kind::Organisation);
    let mut accepted = 0;
    let _ = tr.registry().commit(&org, NOW, |ed| {
        while ed.ops().len() < OPS_MAX_PERSON + 1 {
            ed.push_op(
                OpKind::new_static("member-add"),
                By::User,
                None,
                Mapping::new(),
            )?;
        }
        accepted = ed.ops().len();
        Err::<(), _>(StoreError::UnknownIdentity(ed.user_id().clone()))
    });
    assert!(accepted > OPS_MAX_PERSON && accepted <= OPS_MAX_ORGANISATION);
    let (tr, person) = registered(Kind::Person);
    let mut refused = false;
    let _ = tr.registry().commit(&person, NOW, |ed| {
        while ed.ops().len() < OPS_MAX_PERSON {
            ed.push_op(
                OpKind::new_static("profile_edit"),
                By::User,
                None,
                Mapping::new(),
            )?;
        }
        refused = ed
            .push_op(
                OpKind::new_static("member-add"),
                By::User,
                None,
                Mapping::new(),
            )
            .is_err();
        Err::<(), _>(StoreError::UnknownIdentity(ed.user_id().clone()))
    });
    assert!(refused, "a person's ledger stops at its cap");
}

#[test]
fn op_file_over_size_refused() {
    let (tr, id) = registered(Kind::Person);
    let reg = tr.registry();
    let head = reg.head();
    let e = reg
        .commit(&id, NOW, |ed| {
            let mut detail = Mapping::new();
            detail.insert("note", "x".repeat(OP_FILE_BYTES_MAX));
            ed.push_op(OpKind::new_static("profile_edit"), By::User, None, detail)
                .map(|_| ())
        })
        .expect_err("an op over its size");
    let (field, cap, found) = cap_field(e);
    assert_eq!((field, cap), ("op.file", OP_FILE_BYTES_MAX));
    assert!(found > OP_FILE_BYTES_MAX);
    assert_eq!(reg.head(), head);
}

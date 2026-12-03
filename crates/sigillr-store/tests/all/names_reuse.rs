//! FEAT-013 R-3: a user_id is never reused, even after the identity is disabled, parked or the
//! registry is reopened, and no `Edit` operation removes the identity directory.

use sigillr_model::names;
use sigillr_model::{IdentityStatus, UserId};
use sigillr_store::{EDIT_OPERATIONS, StoreError};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-11-22 10:00:00 UTC);

fn request(name: &str, i: usize) -> sigillr_store::Register {
    let mut req = register_request(i, NOW);
    req.user_id = names::check_user_id(name).expect("name passes the rules");
    req
}

#[test]
fn user_id_never_reused() {
    let mut tr = TempRegistry::new();
    tr.registry().register(request("alice", 1), NOW).unwrap();

    for name in ["alice", "ALICE"] {
        let err = tr.registry().register(request(name, 2), NOW).unwrap_err();
        assert!(matches!(err, StoreError::UserIdTaken(_)), "{name}: {err:?}");
    }

    // disabled: the name stays taken
    let alice = UserId::from_registry("alice").unwrap();
    tr.registry()
        .commit(&alice, NOW, |e| {
            let mut r = e.identity().unwrap().clone();
            r.status = IdentityStatus::Disabled;
            e.put_identity(r)
        })
        .unwrap();
    let err = tr
        .registry()
        .register(request("alice", 3), NOW)
        .unwrap_err();
    assert!(matches!(err, StoreError::UserIdTaken(_)), "{err:?}");

    // closed and reopened: still taken
    tr.close();
    tr.reopen().unwrap();
    let err = tr
        .registry()
        .register(request("alice", 4), NOW)
        .unwrap_err();
    assert!(matches!(err, StoreError::UserIdTaken(_)), "{err:?}");

    // Edit offers no way to delete identity.yaml
    assert!(
        EDIT_OPERATIONS
            .iter()
            .all(|op| !op.contains("delete") && !op.contains("remove")),
        "{EDIT_OPERATIONS:?}"
    );
    assert!(EDIT_OPERATIONS.contains(&"put_identity"));
}

/// FTR-022 R-7: a parked user_id is never given to a new identity. The directory keeps
/// `parked.yaml` and the park op, so registration refuses the name, before and after a reopen.
#[test]
fn parked_user_id_never_reused() {
    let mut tr = TempRegistry::new();
    tr.registry().register(request("alice", 1), NOW).unwrap();
    let alice = UserId::from_registry("alice").unwrap();
    let parked = tr
        .registry()
        .commit(&alice, NOW, |e| {
            let id = e.identity().unwrap().clone();
            let rec = sigillr_model::ParkedRecord {
                user_id: id.user_id,
                kind: id.kind,
                proofing: id.proofing,
                parked_at: NOW,
                no_valid_key_since: NOW,
                parked_from: e.snapshot().commit,
                last_op: sigillr_model::OpSeq::FIRST,
                keys: Vec::new(),
            };
            e.park(rec).map(|_| ())
        })
        .unwrap();
    let check = |tr: &TempRegistry| {
        let head = tr.registry().head();
        let snap = tr.registry().reader().snapshot(head).unwrap();
        assert!(snap.parked(&alice).unwrap().is_some(), "parked.yaml stays");
        let park = snap
            .op_bytes(&alice, sigillr_model::OpSeq::new(2))
            .unwrap()
            .expect("the park op stays");
        assert!(String::from_utf8_lossy(&park).contains("op: park"));
        for (i, name) in ["alice", "ALICE"].into_iter().enumerate() {
            let err = tr
                .registry()
                .register(request(name, 10 + i), NOW)
                .unwrap_err();
            assert!(matches!(err, StoreError::UserIdTaken(_)), "{name}: {err:?}");
        }
    };
    assert_eq!(tr.registry().head(), parked.commit);
    check(&tr);
    tr.close();
    tr.reopen().unwrap();
    check(&tr);
}

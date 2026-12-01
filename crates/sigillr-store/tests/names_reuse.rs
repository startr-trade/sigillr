//! FEAT-013 R-3: a user_id is never reused, even after the identity is disabled or the
//! registry is reopened, and `Edit` has no operation that deletes `identity.yaml`.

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

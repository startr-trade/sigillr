//! The memberships projection against PostgreSQL (FEAT-046 T3, R-2): only active organisations
//! report their members, and a rebuild from the registry restores every membership. Run with
//! `make test-pg`.

use secrecy::SecretString;
use sigillr_index::{Index, IndexConfig, IndexError, MemberRef};
use sigillr_model::{By, IdentityStatus, Kind, Mapping, OpKind, UserId};
use sigillr_store::{Committed, Registry};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;

const MEMBER_ADD: OpKind = OpKind::new_static("member-add");

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("a time")
}

async fn index_on(db: &TestDb) -> Index {
    Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect")
}

/// Registers an organisation (1) and two persons (2, 3); `ix` follows.
async fn three(reg: &Registry, ix: &Index) -> (UserId, UserId, UserId) {
    let mut ids = Vec::new();
    for i in 1..=3 {
        let mut req = register_request(i, now());
        if i == 1 {
            req.kind = Kind::Organisation;
        }
        ids.push(req.user_id.clone());
        let c = reg.register(req, now()).expect("register");
        ix.apply(reg.reader(), c.commit).await.expect("apply");
    }
    (ids[0].clone(), ids[1].clone(), ids[2].clone())
}

/// Lists `members` (each with a member-add op at `at`) and `admins` on `org`.
fn list(
    reg: &Registry,
    org: &UserId,
    members: &[&UserId],
    admins: &[&UserId],
    at: OffsetDateTime,
) -> Committed {
    let members: Vec<UserId> = members.iter().map(|m| (*m).clone()).collect();
    let admins: Vec<UserId> = admins.iter().map(|m| (*m).clone()).collect();
    reg.commit(org, at, move |e| {
        let mut r = e.identity().expect("organisation").clone();
        let added: Vec<UserId> = members
            .iter()
            .filter(|m| !r.members.contains(m))
            .cloned()
            .collect();
        let removed: Vec<UserId> = r
            .members
            .iter()
            .filter(|m| !members.contains(m))
            .cloned()
            .collect();
        r.members = members;
        r.members.sort();
        r.admins = admins;
        r.admins.sort();
        e.put_identity(r)?;
        for m in added {
            let mut detail = Mapping::new();
            detail.insert("member", m.as_str());
            e.push_op(MEMBER_ADD, By::User, None, detail)?;
        }
        for m in removed {
            let mut detail = Mapping::new();
            detail.insert("member", m.as_str());
            e.push_op(OpKind::new_static("member-remove"), By::User, None, detail)?;
        }
        Ok(())
    })
    .expect("commit")
}

fn set_status(reg: &Registry, id: &UserId, status: IdentityStatus) -> Committed {
    reg.commit(id, now(), move |e| {
        let mut r = e.identity().expect("identity").clone();
        r.status = status;
        e.put_identity(r)
    })
    .expect("commit status")
}

fn pseudonym(reg: &Registry, id: &UserId) -> String {
    reg.reader()
        .snapshot(reg.head())
        .expect("snapshot")
        .identity(id)
        .expect("read")
        .expect("exists")
        .identity
        .pseudonym
        .expect("pseudonym")
        .as_str()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn inactive_org_not_reported() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let (org, alice, bob) = three(reg, &ix).await;
    let at = now() + time::Duration::minutes(5);
    let c = list(reg, &org, &[&alice, &bob], &[&bob], at);
    ix.apply(reg.reader(), c.commit).await.expect("apply");

    let name = pseudonym(reg, &org);
    let (of_alice, commit) = ix.memberships_of(&alice).await.expect("memberships");
    assert_eq!(commit, reg.head());
    assert_eq!(
        of_alice,
        vec![MemberRef {
            org_user_id: org.clone(),
            org_pseudonym: name.clone(),
            since: at,
            admin: false,
        }]
    );
    let (of_bob, _) = ix.memberships_of(&bob).await.expect("memberships");
    assert!(of_bob[0].admin);
    // A person lists no memberships of their own.
    assert!(ix.memberships_of(&org).await.expect("none").0.is_empty());

    // Pages of one: alice, then bob, then nothing.
    let p1 = ix.members_of(&org, None, 1).await.expect("page 1");
    assert_eq!(p1.members.len(), 1);
    assert_eq!(p1.members[0].user_id, alice);
    assert!(!p1.members[0].admin);
    assert_eq!(p1.next.as_ref(), Some(&alice));
    let p2 = ix
        .members_of(&org, p1.next.as_ref(), 1)
        .await
        .expect("page 2");
    assert_eq!(p2.members[0].user_id, bob);
    assert!(p2.members[0].admin);
    let p3 = ix
        .members_of(&org, p2.next.as_ref(), 1)
        .await
        .expect("page 3");
    assert!(p3.members.is_empty() && p3.next.is_none());
    let all = ix.members_of(&org, None, 50).await.expect("all");
    assert_eq!(all.members.len(), 2);
    assert_eq!(all.next, None);
    assert_eq!(all.commit, reg.head());
    // A person is not an organisation: no members.
    assert!(
        ix.members_of(&alice, None, 50)
            .await
            .expect("person")
            .members
            .is_empty()
    );

    // Once the organisation is disabled it reports nothing.
    let c = set_status(reg, &org, IdentityStatus::Disabled);
    ix.apply(reg.reader(), c.commit)
        .await
        .expect("apply disable");
    let (of_alice, commit) = ix.memberships_of(&alice).await.expect("memberships");
    assert!(of_alice.is_empty(), "{of_alice:?}");
    assert_eq!(commit, reg.head());
    assert!(ix.memberships_of(&bob).await.expect("bob").0.is_empty());
    let page = ix.members_of(&org, None, 50).await.expect("members");
    assert!(page.members.is_empty());
    assert_eq!(page.commit, reg.head());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rebuild_restores_memberships() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let (org, alice, bob) = three(reg, &ix).await;
    let c = list(reg, &org, &[&alice, &bob], &[&alice], now());
    ix.apply(reg.reader(), c.commit).await.expect("apply");
    // Bob is removed again: the next answer no longer reports him.
    let c = list(reg, &org, &[&alice], &[&alice], now());
    ix.apply(reg.reader(), c.commit)
        .await
        .expect("apply removal");
    assert!(ix.memberships_of(&bob).await.expect("bob").0.is_empty());

    let before_alice = ix.memberships_of(&alice).await.expect("alice");
    let before_page = ix.members_of(&org, None, 50).await.expect("page");
    let before_identity = ix.identity(&org).await.expect("org");
    assert_eq!(before_alice.0.len(), 1);
    assert!(before_alice.0[0].admin);
    assert_eq!(
        before_identity
            .0
            .as_ref()
            .expect("org")
            .identity
            .record
            .admins,
        vec![alice.clone()]
    );

    db.client()
        .await
        .batch_execute(
            "DROP SCHEMA IF EXISTS sigillr_index CASCADE; DROP SCHEMA IF EXISTS sigillr_index_next CASCADE",
        )
        .await
        .expect("drop schemas");
    assert!(matches!(ix.state().await, Err(IndexError::Empty)));
    ix.rebuild(reg.reader(), reg.head()).await.expect("rebuild");

    assert_eq!(
        ix.memberships_of(&alice).await.expect("alice"),
        before_alice
    );
    assert!(ix.memberships_of(&bob).await.expect("bob").0.is_empty());
    assert_eq!(
        ix.members_of(&org, None, 50).await.expect("page"),
        before_page
    );
    assert_eq!(ix.identity(&org).await.expect("org"), before_identity);
}
